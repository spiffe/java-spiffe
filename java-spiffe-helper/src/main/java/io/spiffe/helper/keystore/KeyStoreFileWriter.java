package io.spiffe.helper.keystore;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemLoopException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.GeneralSecurityException;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;

/**
 * Writes a KeyStore file by serializing it to memory first and then writing the bytes into the file in place.
 * <p>
 * If serializing fails, the file is not touched. Writing in place follows symbolic links and keeps the file's owner,
 * group, permissions and ACLs.
 * <p>
 * The file grows before its old content is overwritten. If growing it fails, for example because there is no space, it
 * is cut back to its old content, or deleted if this write created it. An interrupt of the calling thread doesn't fail
 * the write, and its interrupt status is still set afterwards.
 * <p>
 * A failure can still leave a file that doesn't load:
 * <ul>
 * <li>A crash, or an I/O error while the old content is being overwritten, can leave a mix of old and new content. That
 * includes a lack of space that is only reported then, because the file system doesn't overwrite blocks in place or
 * doesn't support synchronizing the file, or when the file is closed.</li>
 * <li>If cutting the file back or deleting it fails too, part of the new content stays after the old one, or in the
 * created file. The exception of the cleanup is suppressed in the one that is thrown.</li>
 * </ul>
 * Nothing else should write the file at the same time. Other processes can read it while it is being written.
 * <p>
 * Package private, to be used by the KeyStore.
 */
final class KeyStoreFileWriter {

    // The limit of Linux.
    private static final int MAX_LINKS = 40;

    private KeyStoreFileWriter() {
    }

    /**
     * Writes content to an output stream.
     */
    @FunctionalInterface
    interface ContentWriter {
        void writeTo(OutputStream outputStream) throws IOException, GeneralSecurityException;
    }

    /**
     * Serializes the content written by {@code contentWriter} to memory, then writes it to {@code path}, creating the
     * file if it doesn't exist.
     *
     * @param path          the file to write
     * @param contentWriter writes the new content
     * @throws IOException              if thrown by {@code contentWriter} or the file cannot be written
     * @throws GeneralSecurityException if thrown by {@code contentWriter}
     */
    static void write(final Path path, final ContentWriter contentWriter) throws IOException, GeneralSecurityException {
        final ByteArrayOutputStream content = new ByteArrayOutputStream();
        contentWriter.writeTo(content);
        final byte[] bytes = content.toByteArray();
        runUninterrupted(new FutureTask<>(() -> {
            writeInPlace(path, bytes);
            return null;
        }));
    }

    // An interrupt closes the channel that the interrupted thread is using, which would end the write halfway, with the
    // file only reachable by a path that can lead to another one by then. So the write runs on a thread of its own, and
    // the calling thread waits for it even if it is interrupted.
    private static void runUninterrupted(final FutureTask<Void> write) throws IOException {
        try {
            new Thread(write, "java-spiffe-keystore-writer").start();
        } catch (Throwable e) {
            // Nothing has been written, whatever it is, so this is reported like any other write that fails.
            throw new IOException("Cannot start the thread that writes the file", e);
        }
        boolean interrupted = false;
        try {
            while (true) {
                try {
                    write.get();
                    return;
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
        } catch (ExecutionException e) {
            final Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            if (cause instanceof Error) {
                throw (Error) cause;
            }
            throw (IOException) cause;
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static void writeInPlace(final Path path, final byte[] content) throws IOException {
        SeekableByteChannel existingFile = openExisting(path);
        if (existingFile == null) {
            // Only a file that was created exclusively is this write's to delete. That doesn't work through a symbolic
            // link, so the file that the link leads to is created instead.
            final Path newFile = followLinks(path);
            final SeekableByteChannel createdFile = create(newFile);
            if (createdFile != null) {
                try (SeekableByteChannel channel = createdFile) {
                    writeNewFile(channel, newFile, content);
                }
                return;
            }
            // Something else has created it in the meantime.
            existingFile = open(path, StandardOpenOption.WRITE);
        }
        try (SeekableByteChannel channel = existingFile) {
            overwrite(channel, content);
        }
    }

    // Returns null if the file doesn't exist.
    private static SeekableByteChannel openExisting(final Path path) throws IOException {
        try {
            return open(path, StandardOpenOption.WRITE);
        } catch (NoSuchFileException e) {
            return null;
        }
    }

    // Returns null if the file exists.
    private static SeekableByteChannel create(final Path file) throws IOException {
        try {
            return open(file, StandardOpenOption.WRITE, StandardOpenOption.CREATE_NEW);
        } catch (FileAlreadyExistsException e) {
            return null;
        }
    }

    private static void writeNewFile(final SeekableByteChannel channel, final Path file, final byte[] content)
            throws IOException {
        final Object createdFile = fileKey(file);
        try {
            write(channel, content, 0, content.length);
        } catch (Throwable e) {
            try {
                // The channel is still open, so the key can't have been reused. Where files have no key, for example on
                // Windows, this relies on nothing having replaced the file.
                if (Objects.equals(createdFile, fileKey(file))) {
                    Files.delete(file);
                }
            } catch (IOException | RuntimeException cleanupError) {
                e.addSuppressed(cleanupError);
            }
            throw e;
        }
    }

    private static void overwrite(final SeekableByteChannel channel, final byte[] content) throws IOException {
        final long oldLength = channel.size();
        if (content.length > oldLength) {
            grow(channel, content, (int) oldLength);
        }
        write(channel, content, 0, (int) Math.min(oldLength, content.length));
        if (content.length < oldLength) {
            channel.truncate(content.length);
        }
    }

    // Writes the part of the content that is beyond the old length, or nothing if that fails.
    private static void grow(final SeekableByteChannel channel, final byte[] content, final int oldLength)
            throws IOException {
        try {
            write(channel, content, oldLength, content.length);
            // A lack of space can be reported only now.
            sync(channel);
        } catch (Throwable e) {
            try {
                channel.truncate(oldLength);
            } catch (IOException | RuntimeException cleanupError) {
                e.addSuppressed(cleanupError);
            }
            throw e;
        }
    }

    // Does nothing where synchronizing isn't supported.
    private static void sync(final SeekableByteChannel channel) throws IOException {
        if (channel instanceof FileChannel) {
            try {
                ((FileChannel) channel).force(true);
            } catch (UnsupportedOperationException e) {
                // The write has to work there too.
            }
        }
    }

    private static void write(final SeekableByteChannel channel, final byte[] content, final int start, final int end)
            throws IOException {
        if (channel.position() != start) {
            channel.position(start);
        }
        final ByteBuffer remaining = ByteBuffer.wrap(content, start, end - start);
        while (remaining.hasRemaining()) {
            if (channel.write(remaining) <= 0) {
                throw new IOException("No bytes written");
            }
        }
    }

    // Some file systems have no FileChannel. It goes first because the other channel cannot seek or truncate on all of
    // them, for example in a zip file.
    private static SeekableByteChannel open(final Path path, final OpenOption... options) throws IOException {
        try {
            return FileChannel.open(path, options);
        } catch (UnsupportedOperationException e) {
            return Files.newByteChannel(path, options);
        }
    }

    private static Path followLinks(final Path path) throws IOException {
        Path file = path;
        for (int links = 0; Files.isSymbolicLink(file); links++) {
            if (links == MAX_LINKS) {
                throw new FileSystemLoopException(path.toString());
            }
            file = file.resolveSibling(Files.readSymbolicLink(file));
        }
        return file;
    }

    // Identifies the file at the path, or null if that isn't possible.
    private static Object fileKey(final Path file) {
        try {
            return Files.readAttributes(file, BasicFileAttributes.class).fileKey();
        } catch (IOException e) {
            return null;
        }
    }
}
