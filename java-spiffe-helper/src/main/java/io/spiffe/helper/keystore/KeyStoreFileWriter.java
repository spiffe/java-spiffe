package io.spiffe.helper.keystore;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;

/**
 * Writes a KeyStore file, replacing it atomically where that can't change who can access it and otherwise writing
 * it in place with a warning; see the README's "How files are written". An atomic replacement never leaves a partial
 * file, but the in-place fallback can if it fails or is interrupted. If the replacement throws, the destination is
 * unchanged. A mount-point check that can't complete counts as a mount point, which selects the in-place write.
 * <p>
 * Package private, to be used by the KeyStore.
 */
final class KeyStoreFileWriter {

    private static final Logger log = Logger.getLogger(KeyStoreFileWriter.class.getName());

    private static final int MAX_SYMBOLIC_LINKS = 40;
    private static final int RANDOM_BYTES = 8;
    private static final String TEMPORARY_SUFFIX = ".tmp";
    // File names are limited to 255 bytes on common file systems. The temporary name adds ".", ".", the random
    // digits and the suffix to the store file's name, which is shortened to fit.
    private static final int MAX_NAME_BYTES = 255;
    private static final int MAX_BASE_NAME_BYTES =
            MAX_NAME_BYTES - 2 - 2 * RANDOM_BYTES - TEMPORARY_SUFFIX.length();
    private static final int HASH_BYTES = 4;
    // A dash and the hash of the whole name.
    private static final int HASH_NAME_BYTES = 1 + 2 * HASH_BYTES;
    private static final long STALE_AFTER_MILLIS = TimeUnit.HOURS.toMillis(1);
    private static final Set<Path> WARNED = ConcurrentHashMap.newKeySet();
    private static final SecureRandom RANDOM = new SecureRandom();

    private KeyStoreFileWriter() {
    }

    /** Writes content to an output stream. */
    @FunctionalInterface
    interface ContentWriter {
        void writeTo(OutputStream outputStream) throws IOException, GeneralSecurityException;
    }

    /** Steps that tests replace to inject failures or to skip the platform check. */
    interface Hooks {
        /** Reads the attributes of a path. */
        default BasicFileAttributes readAttributes(final Path path, final LinkOption... options) throws IOException {
            return Files.readAttributes(path, BasicFileAttributes.class, options);
        }

        /** Creates the temporary file. */
        default FileChannel openTemporaryFile(final Path temporaryFile, final FileAttribute<?>... attributes)
                throws IOException {
            return FileChannel.open(temporaryFile, EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                    attributes);
        }

        /** Why replacing the existing file could change who can access it, or null. */
        default String replacementBlocker(final Path existingFile) throws IOException {
            return KeyStoreFileWriter.replacementBlocker(existingFile);
        }

        /** Whether the existing file is a mount point, which can't be replaced by renaming; throws if unknown. */
        default boolean isMountPoint(final Path existingFile) throws IOException {
            return KeyStoreFileWriter.isMountPoint(existingFile);
        }

        /**
         * Checks that the temporary file has the existing file's owner (and group, with POSIX attributes), and gives it
         * its permissions and ACL; unsupported or denied means the file is written in place.
         */
        default void copyAttributes(final Path existingFile, final Path temporaryFile) throws IOException {
            KeyStoreFileWriter.copyAttributes(existingFile, temporaryFile);
        }

        /** Called after the temporary file is written and flushed; an exception fails the write. */
        default void afterTemporaryFileWritten(final Path temporaryFile) throws IOException {
        }

        /** Renames the temporary file over the destination. */
        default void move(final Path temporaryFile, final Path destination) throws IOException {
            Files.move(temporaryFile, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static final Hooks DEFAULT_HOOKS = new Hooks() {
    };

    /** The file can't be replaced atomically and is written in place. The destination is unchanged. */
    private static final class AtomicReplaceUnavailableException extends Exception {
        AtomicReplaceUnavailableException(final String message, final Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Serializes the content to memory, then writes it to {@code path}, creating the file if needed.
     *
     * @throws IOException              if {@code contentWriter} or the write fails
     * @throws GeneralSecurityException if {@code contentWriter} throws it
     */
    static void write(final Path path, final ContentWriter contentWriter) throws IOException, GeneralSecurityException {
        write(path, contentWriter, DEFAULT_HOOKS);
    }

    static void write(final Path path, final ContentWriter contentWriter, final Hooks hooks)
            throws IOException, GeneralSecurityException {
        final ByteArrayOutputStream serialized = new ByteArrayOutputStream();
        contentWriter.writeTo(serialized);
        final byte[] content = serialized.toByteArray();

        final Path destination = resolveSymbolicLinks(path);
        AtomicReplaceUnavailableException unavailable = null;
        try {
            if (replaceAtomically(destination, content, hooks)) {
                return;
            }
        } catch (AtomicReplaceUnavailableException e) {
            unavailable = e;
            warnOnce(destination, e);
        }

        try (OutputStream outputStream = Files.newOutputStream(path)) {
            outputStream.write(content);
        } catch (IOException e) {
            if (unavailable != null) {
                e.addSuppressed(unavailable);
            }
            throw e;
        }
    }

    /**
     * Removes temporary files of {@code path} left by an interrupted write (named like the ones this class creates,
     * modified at least an hour ago). Failures are logged.
     */
    static void removeStaleTemporaryFiles(final Path path) {
        final Path destination;
        try {
            destination = resolveSymbolicLinks(path);
        } catch (IOException e) {
            return;
        }
        final Path directory = destination.getParent();
        if (directory == null || !Files.isDirectory(directory)) {
            return;
        }
        final Pattern pattern = Pattern.compile("\\." + Pattern.quote(baseName(destination))
                + "\\.[0-9a-f]{" + (2 * RANDOM_BYTES) + "}" + Pattern.quote(TEMPORARY_SUFFIX));
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(directory)) {
            for (Path entry : entries) {
                if (pattern.matcher(entry.getFileName().toString()).matches() && isStale(entry)) {
                    try {
                        Files.deleteIfExists(entry);
                    } catch (IOException e) {
                        log.log(Level.WARNING, "Cannot remove the stale temporary file " + entry, e);
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            log.log(Level.WARNING, "Cannot look for stale temporary files in " + directory, e);
        }
    }

    private static boolean isStale(final Path entry) {
        try {
            final BasicFileAttributes attributes = Files.readAttributes(entry, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            return attributes.isRegularFile()
                    && System.currentTimeMillis() - attributes.lastModifiedTime().toMillis() >= STALE_AFTER_MILLIS;
        } catch (IOException e) {
            return false;
        }
    }

    /** Resolves symbolic links at the path itself, including dangling ones. Links in parent directories are left to the file system. */
    private static Path resolveSymbolicLinks(final Path path) throws IOException {
        Path resolved = path.toAbsolutePath();
        for (int i = 0; i <= MAX_SYMBOLIC_LINKS; i++) {
            if (!Files.isSymbolicLink(resolved)) {
                return resolved;
            }
            resolved = resolved.resolveSibling(Files.readSymbolicLink(resolved));
        }
        throw new FileSystemException(path.toString(), null, "Too many levels of symbolic links");
    }

    /**
     * @return true if replaced, false if the destination should just be written in place (a missing directory, a
     * directory or a read-only file at the path), where a failure surfaces as before
     * @throws AtomicReplaceUnavailableException if the environment doesn't allow replacing it
     */
    private static boolean replaceAtomically(final Path destination, final byte[] content, final Hooks hooks)
            throws IOException, AtomicReplaceUnavailableException {

        final Path directory = destination.getParent();
        if (directory == null) {
            return false;
        }
        // The directory is inspected following links: a store under a symbolic link to a directory is still replaced.
        final BasicFileAttributes directoryAttributes = inspect(directory, hooks);
        if (directoryAttributes == null || !directoryAttributes.isDirectory()) {
            return false;
        }
        final BasicFileAttributes existing = inspect(destination, hooks, LinkOption.NOFOLLOW_LINKS);
        if (existing != null) {
            if (!existing.isRegularFile() || !isWritable(destination)) {
                return false;
            }
            final String blocker = hooks.replacementBlocker(destination);
            if (blocker != null) {
                throw new AtomicReplaceUnavailableException(blocker, null);
            }
            if (isMountPoint(destination, hooks)) {
                throw new AtomicReplaceUnavailableException(
                        "it is, or may be, a mount point, which can't be replaced by renaming", null);
            }
        }

        final Path temporaryFile = directory.resolve(temporaryFileName(destination));
        final FileChannel channel;
        try {
            channel = createTemporaryFile(temporaryFile, existing != null, hooks);
        } catch (AccessDeniedException e) {
            // Nothing has been written.
            throw new AtomicReplaceUnavailableException("cannot create a temporary file in " + directory, e);
        }
        boolean moved = false;
        try {
            // Only a denied or unsupported attribute check or rename falls back to the in-place write, and only
            // before any key material is written or when the rename is denied. Any other failure fails the update:
            // the in-place write truncates the destination and could fail the same way, and the JDK gives no error
            // code to tell an I/O error from a busy file or a cross-device rename, whose text depends on the locale.
            try (FileChannel temporary = channel) {
                if (existing != null) {
                    try {
                        hooks.copyAttributes(destination, temporaryFile);
                    } catch (AccessDeniedException | UnsupportedOperationException | SecurityException e) {
                        throw new AtomicReplaceUnavailableException(
                                "the replacement can't have the owner, group, permissions or ACL of the file", e);
                    }
                }
                final ByteBuffer buffer = ByteBuffer.wrap(content);
                while (buffer.hasRemaining()) {
                    temporary.write(buffer);
                }
                temporary.force(true);
            }
            hooks.afterTemporaryFileWritten(temporaryFile);
            try {
                hooks.move(temporaryFile, destination);
            } catch (AccessDeniedException | AtomicMoveNotSupportedException e) {
                throw new AtomicReplaceUnavailableException("cannot rename the temporary file over it", e);
            }
            moved = true;
        } finally {
            if (!moved) {
                deleteQuietly(temporaryFile);
            }
        }
        syncDirectory(directory);
        return true;
    }

    /** The attributes of the path, or null if it doesn't exist. Any other failure to inspect it is thrown. */
    private static BasicFileAttributes inspect(final Path path, final Hooks hooks, final LinkOption... options)
            throws IOException {
        try {
            return hooks.readAttributes(path, options);
        } catch (NoSuchFileException e) {
            return null;
        }
    }

    /** Whether the process may write the file. Only a refusal means no; other failures are thrown. */
    private static boolean isWritable(final Path file) throws IOException {
        try (FileChannel ignored = FileChannel.open(file, StandardOpenOption.WRITE)) {
            return true;
        } catch (AccessDeniedException e) {
            return false;
        }
    }

    /** Unless it is shown not to be a mount point, the file is taken for one. */
    private static boolean isMountPoint(final Path destination, final Hooks hooks) {
        try {
            return hooks.isMountPoint(destination);
        } catch (IOException | RuntimeException e) {
            return true;
        }
    }

    static boolean isMountPoint(final Path destination) throws IOException {
        if (!Files.getFileStore(destination).equals(Files.getFileStore(destination.getParent()))) {
            return true;
        }
        return isLinux() && MountInfo.isMountPoint(destination);
    }

    /**
     * Creates the temporary file, owner-only when it replaces a file so that entries from the directory's default ACL
     * stay masked until the file gets its final attributes.
     */
    private static FileChannel createTemporaryFile(final Path temporaryFile, final boolean replacing,
                                                   final Hooks hooks) throws IOException {
        final boolean ownerOnly = replacing
                && temporaryFile.getFileSystem().supportedFileAttributeViews().contains("posix");
        final FileAttribute<?>[] attributes = ownerOnly
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
        return hooks.openTemporaryFile(temporaryFile, attributes);
    }

    private static boolean isLinux() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("linux");
    }

    /**
     * Why replacing the existing file could change who can access it, or null. Only where the JDK exposes ACLs, or on
     * Linux for a file with no group or other permissions, is a replacement known not to widen access; see the README.
     */
    static String replacementBlocker(final Path existingFile) throws IOException {
        if (Files.getFileAttributeView(existingFile, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS) != null) {
            return null;
        }
        if (!isLinux()) {
            return "this platform's ACLs can't be read, and a replacement could grant access the file doesn't have";
        }
        Integer mode;
        try {
            mode = (Integer) Files.getAttribute(existingFile, "unix:mode", LinkOption.NOFOLLOW_LINKS);
        } catch (UnsupportedOperationException | IllegalArgumentException e) {
            mode = null;
        }
        return blockerForMode(mode);
    }

    /** Why a file with this {@code unix:mode} (null if unavailable) can't be replaced, or null. */
    static String blockerForMode(final Integer mode) {
        if (mode == null) {
            return "its mode can't be read";
        }
        if ((mode & 07000) != 0) {
            return "it has a setuid, setgid or sticky bit, which a replacement wouldn't keep";
        }
        if ((mode & 077) != 0) {
            return "it has group or other permissions, and POSIX ACLs can't be read to tell whether "
                    + "a replacement would widen access";
        }
        return null;
    }

    /**
     * Gives the temporary file the source's ACL where the JDK exposes ACLs, otherwise its permissions. The owner and
     * group are never changed: if the temporary file doesn't already have the source's, it is an
     * {@link UnsupportedOperationException} and the file is written in place.
     */
    private static void copyAttributes(final Path source, final Path temporaryFile) throws IOException {
        final AclFileAttributeView sourceAcl =
                Files.getFileAttributeView(source, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        final AclFileAttributeView targetAcl =
                Files.getFileAttributeView(temporaryFile, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (sourceAcl != null && targetAcl != null) {
            requireSame("owner", sourceAcl.getOwner(), targetAcl.getOwner());
            targetAcl.setAcl(sourceAcl.getAcl());
            return;
        }
        final PosixFileAttributeView sourcePosix =
                Files.getFileAttributeView(source, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        final PosixFileAttributeView targetPosix =
                Files.getFileAttributeView(temporaryFile, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (sourcePosix != null && targetPosix != null) {
            copyPosix(sourcePosix, targetPosix);
        }
    }

    static void copyPosix(final PosixFileAttributeView source, final PosixFileAttributeView target)
            throws IOException {
        final PosixFileAttributes wanted = source.readAttributes();
        final PosixFileAttributes current = target.readAttributes();
        requireSame("owner", wanted.owner(), current.owner());
        requireSame("group", wanted.group(), current.group());
        target.setPermissions(wanted.permissions());
    }

    private static void requireSame(final String what, final UserPrincipal wanted, final UserPrincipal current) {
        if (!wanted.equals(current)) {
            throw new UnsupportedOperationException("the replacement has the " + what + " " + current
                    + ", the file has " + wanted);
        }
    }

    private static String temporaryFileName(final Path destination) {
        final byte[] random = new byte[RANDOM_BYTES];
        RANDOM.nextBytes(random);
        final StringBuilder name = new StringBuilder(".").append(baseName(destination)).append('.');
        for (byte b : random) {
            name.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
        }
        return name.append(TEMPORARY_SUFFIX).toString();
    }

    /**
     * The store file's name for the temporary name. A name that is too long is cut at a character boundary and gets
     * a short hash of the whole name, so that stores whose names start the same don't share temporary names.
     */
    private static String baseName(final Path destination) {
        final String name = destination.getFileName().toString();
        if (name.getBytes(StandardCharsets.UTF_8).length <= MAX_BASE_NAME_BYTES) {
            return name;
        }
        final StringBuilder base = new StringBuilder();
        int bytes = HASH_NAME_BYTES;
        for (int i = 0; i < name.length(); ) {
            final int codePoint = name.codePointAt(i);
            final String character = new String(Character.toChars(codePoint));
            bytes += character.getBytes(StandardCharsets.UTF_8).length;
            if (bytes > MAX_BASE_NAME_BYTES) {
                break;
            }
            base.append(character);
            i += character.length();
        }
        return base.append('-').append(hash(name)).toString();
    }

    private static String hash(final String name) {
        try {
            final byte[] digest = MessageDigest.getInstance("SHA-256").digest(name.getBytes(StandardCharsets.UTF_8));
            final StringBuilder hex = new StringBuilder();
            for (int i = 0; i < HASH_BYTES; i++) {
                hex.append(Character.forDigit((digest[i] >> 4) & 0xf, 16)).append(Character.forDigit(digest[i] & 0xf, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // Best effort: not every platform can open a directory.
    private static void syncDirectory(final Path directory) {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        } catch (IOException | RuntimeException e) {
            log.log(Level.FINE, "Cannot flush the directory " + directory, e);
        }
    }

    private static void deleteQuietly(final Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            log.log(Level.WARNING, "Cannot remove the temporary file " + file, e);
        }
    }

    private static void warnOnce(final Path destination, final AtomicReplaceUnavailableException reason) {
        if (WARNED.add(destination)) {
            final Throwable cause = reason.getCause();
            log.warning("Cannot replace " + destination + " atomically: " + reason.getMessage()
                    + (cause == null ? "" : " (" + cause + ")") + ". Writing it in place instead: a failure while "
                    + "writing can leave a partial file, and a reader can see it half written. "
                    + "This is logged once per file.");
        }
    }
}
