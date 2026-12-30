package io.spiffe.helper.keystore;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.nio.file.FileSystem;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.spi.FileSystemProvider;
import java.util.Set;

import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;

/**
 * The default file system, with faults that a test sets: files that cannot grow past a size, reported when writing or
 * only when synchronizing, writes that make no progress, an interrupt that arrives at a given write or truncation, and
 * actions of another process at given moments.
 */
final class FaultyFileSystem {

    private static final long NO_LIMIT = Long.MAX_VALUE;

    private final FileSystem fileSystem;
    private final boolean supportsFileChannels;

    private volatile long maxFileSize = NO_LIMIT;
    private volatile long maxSyncedFileSize = NO_LIMIT;
    private volatile int maxBytesPerWrite = Integer.MAX_VALUE;
    private volatile RuntimeException uncheckedSyncError;
    private volatile boolean syncFails;
    private volatile boolean writesExtendAndFail;
    private volatile boolean fileKeysUnsupported;
    private volatile boolean truncateFails;
    private volatile long bytesWritten;
    private volatile int writesWithoutProgress;

    private volatile Thread threadToInterrupt;
    private volatile int changesUntilInterrupt;

    // What another process does, once, at a given moment.
    private volatile Action whenFileIsMissing;
    private volatile Action beforeWrite;
    private volatile Action afterClose;

    interface Action {
        void run() throws IOException;
    }

    FaultyFileSystem() {
        this(true);
    }

    FaultyFileSystem(boolean supportsFileChannels) {
        this.supportsFileChannels = supportsFileChannels;
        FileSystemProvider provider = mock(FileSystemProvider.class, invocation -> {
            // With varargs still in their array, as reflection expects them.
            Object[] args = invocation.getRawArguments();
            Method method = invocation.getMethod();
            switch (method.getName()) {
                case "newOutputStream":
                    // The provider's own implementation, on top of newByteChannel.
                    return CALLS_REAL_METHODS.answer(invocation);
                case "newFileChannel":
                    if (!this.supportsFileChannels) {
                        throw new UnsupportedOperationException();
                    }
                    return open(args);
                case "newByteChannel":
                    return this.supportsFileChannels ? open(args) : byteChannel(open(args));
                case "readAttributes":
                    Object attributes = call(((Path) unwrap(args[0])).getFileSystem().provider(), method, args);
                    return fileKeysUnsupported && attributes instanceof BasicFileAttributes
                            ? withoutFileKey((BasicFileAttributes) attributes) : attributes;
                default:
                    return call(((Path) unwrap(firstPath(args))).getFileSystem().provider(), method, args);
            }
        });
        this.fileSystem = mock(FileSystem.class, invocation -> {
            if (invocation.getMethod().getName().equals("provider")) {
                return provider;
            }
            throw new UnsupportedOperationException(invocation.getMethod().getName());
        });
    }

    // The same file, on this file system.
    Path wrap(Path path) {
        return (Path) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{Path.class, Wrapped.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "unwrap":
                            return path;
                        case "getFileSystem":
                            return fileSystem;
                        default:
                            Object result = call(path, method, args);
                            return result instanceof Path ? wrap((Path) result) : result;
                    }
                });
    }

    // Files cannot grow past this size.
    void limitFileSize(long maxFileSize) {
        this.maxFileSize = maxFileSize;
    }

    void removeLimit() {
        this.maxFileSize = NO_LIMIT;
    }

    // Files can grow past this size, but then cannot be synchronized: the lack of space is reported late.
    void limitSyncedFileSize(long maxSyncedFileSize) {
        this.maxSyncedFileSize = maxSyncedFileSize;
    }

    // Synchronizing always fails, whatever the size of the file.
    void failSync() {
        this.syncFails = true;
    }

    // Synchronizing is refused with this exception, as on a file system that doesn't support it.
    void rejectSync(RuntimeException error) {
        this.uncheckedSyncError = error;
    }

    // Each write adds a byte to the file and then fails, without moving the position of the channel.
    void extendAndFailWrites() {
        this.writesExtendAndFail = true;
    }

    // As on Windows.
    void hideFileKeys() {
        this.fileKeysUnsupported = true;
    }

    void rejectTruncate() {
        this.truncateFails = true;
    }

    // Writes at most this many bytes at a time, possibly none.
    void limitBytesPerWrite(int maxBytesPerWrite) {
        this.maxBytesPerWrite = maxBytesPerWrite;
    }

    long bytesWritten() {
        return bytesWritten;
    }

    void whenFileIsMissing(Action action) {
        this.whenFileIsMissing = action;
    }

    void beforeWrite(Action action) {
        this.beforeWrite = action;
    }

    void afterClose(Action action) {
        this.afterClose = action;
    }

    // Interrupts the calling thread right before the given write or truncation, counted from 1.
    void interruptAtChange(int change) {
        this.threadToInterrupt = Thread.currentThread();
        this.changesUntilInterrupt = change;
    }

    // Whether the interrupt has not been sent, because there were fewer changes. Cancels it.
    boolean cancelInterrupt() {
        boolean pending = changesUntilInterrupt > 0;
        changesUntilInterrupt = 0;
        return pending;
    }

    private void beforeChange() {
        if (changesUntilInterrupt > 0 && --changesUntilInterrupt == 0) {
            threadToInterrupt.interrupt();
        }
    }

    @SuppressWarnings("unchecked")
    private FileChannel open(Object[] args) throws IOException {
        FileAttribute<?>[] attributes = args.length > 2 && args[2] instanceof FileAttribute[]
                ? (FileAttribute<?>[]) args[2] : new FileAttribute<?>[0];
        try {
            return new FaultyChannel(
                    FileChannel.open((Path) unwrap(args[0]), (Set<? extends OpenOption>) args[1], attributes));
        } catch (NoSuchFileException e) {
            Action action = whenFileIsMissing;
            whenFileIsMissing = null;
            if (action != null) {
                action.run();
            }
            throw e;
        }
    }

    private static BasicFileAttributes withoutFileKey(BasicFileAttributes attributes) {
        return (BasicFileAttributes) Proxy.newProxyInstance(FaultyFileSystem.class.getClassLoader(),
                new Class<?>[]{BasicFileAttributes.class}, (proxy, method, args) ->
                        method.getName().equals("fileKey") ? null : call(attributes, method, args));
    }

    // The same channel, but not a FileChannel.
    private static SeekableByteChannel byteChannel(FileChannel channel) {
        return (SeekableByteChannel) Proxy.newProxyInstance(FaultyFileSystem.class.getClassLoader(),
                new Class<?>[]{SeekableByteChannel.class}, (proxy, method, args) -> call(channel, method, args));
    }

    private interface Wrapped {
        Path unwrap();
    }

    private static Object unwrap(Object arg) {
        return arg instanceof Wrapped ? ((Wrapped) arg).unwrap() : arg;
    }

    private static Object firstPath(Object[] args) {
        for (Object arg : args) {
            if (arg instanceof Path) {
                return arg;
            }
        }
        throw new UnsupportedOperationException();
    }

    private static Object call(Object target, Method method, Object[] args) throws Throwable {
        Object[] unwrapped = args == null ? new Object[0] : args.clone();
        for (int i = 0; i < unwrapped.length; i++) {
            unwrapped[i] = unwrap(unwrapped[i]);
        }
        try {
            return method.invoke(target, unwrapped);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private final class FaultyChannel extends FileChannel {

        private final FileChannel channel;

        FaultyChannel(FileChannel channel) {
            this.channel = channel;
        }

        @Override
        public int write(ByteBuffer src) throws IOException {
            beforeChange();
            Action action = beforeWrite;
            beforeWrite = null;
            if (action != null) {
                action.run();
            }
            if (writesExtendAndFail) {
                channel.write(ByteBuffer.wrap(new byte[1]), channel.position());
                throw new IOException("Input/output error");
            }
            if (maxBytesPerWrite < src.remaining()) {
                byte[] some = new byte[maxBytesPerWrite];
                src.duplicate().get(some);
                int written = writeWithinLimit(ByteBuffer.wrap(some));
                src.get(new byte[written]);
                if (written == 0 && ++writesWithoutProgress > 1000) {
                    throw new IllegalStateException("endless loop");
                }
                return written;
            }
            return writeWithinLimit(src);
        }

        private int writeWithinLimit(ByteBuffer src) throws IOException {
            int written = writeWhatFits(src);
            bytesWritten += written;
            return written;
        }

        private int writeWhatFits(ByteBuffer src) throws IOException {
            long free = maxFileSize - channel.position();
            if (src.remaining() <= free) {
                return channel.write(src);
            }
            if (free <= 0) {
                throw new IOException("No space left on device");
            }
            // Like a disk that fills up: writes what fits, and the next write fails.
            byte[] fits = new byte[(int) free];
            src.get(fits);
            return channel.write(ByteBuffer.wrap(fits));
        }

        @Override
        public FileChannel truncate(long size) throws IOException {
            beforeChange();
            if (truncateFails) {
                throw new IOException("Truncate failed");
            }
            channel.truncate(size);
            return this;
        }

        @Override
        public int read(ByteBuffer dst) throws IOException {
            return channel.read(dst);
        }

        @Override
        public long position() throws IOException {
            return channel.position();
        }

        @Override
        public FileChannel position(long newPosition) throws IOException {
            channel.position(newPosition);
            return this;
        }

        @Override
        public long size() throws IOException {
            return channel.size();
        }

        @Override
        public void force(boolean metaData) throws IOException {
            if (uncheckedSyncError != null) {
                throw uncheckedSyncError;
            }
            if (syncFails) {
                throw new IOException("Sync failed");
            }
            if (channel.size() > maxSyncedFileSize) {
                throw new IOException("No space left on device");
            }
            channel.force(metaData);
        }

        @Override
        protected void implCloseChannel() throws IOException {
            channel.close();
            Action action = afterClose;
            afterClose = null;
            if (action != null) {
                action.run();
            }
        }

        @Override
        public long read(ByteBuffer[] dsts, int offset, int length) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int read(ByteBuffer dst, long position) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int write(ByteBuffer src, long position) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long transferFrom(ReadableByteChannel src, long position, long count) {
            throw new UnsupportedOperationException();
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileLock lock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }
    }
}
