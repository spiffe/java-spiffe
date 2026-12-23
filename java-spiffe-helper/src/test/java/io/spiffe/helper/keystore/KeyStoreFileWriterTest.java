package io.spiffe.helper.keystore;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.channels.FileChannel;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.UserPrincipal;
import java.lang.reflect.Proxy;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyStoreException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static io.spiffe.utils.TestUtils.toUri;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class KeyStoreFileWriterTest {

    private static final byte[] OLD_CONTENT = "old content".getBytes(StandardCharsets.UTF_8);
    private static final byte[] NEW_CONTENT = "new content".getBytes(StandardCharsets.UTF_8);
    private static final char[] PASSWORD = "password".toCharArray();
    private static final String ALIAS = "bundle";

    @TempDir
    Path dir;

    /**
     * Hooks that skip the platform check for replacing an existing file, so the replacement itself is tested the same
     * way on every platform. The check has tests of its own, with the default hooks.
     */
    private static class ApprovingHooks implements KeyStoreFileWriter.Hooks {
        @Override
        public String replacementBlocker(Path existingFile) {
            return null;
        }
    }

    private static void write(Path path, KeyStoreFileWriter.ContentWriter writer)
            throws IOException, GeneralSecurityException {
        KeyStoreFileWriter.write(path, writer, new ApprovingHooks());
    }

    private static void write(Path path, KeyStoreFileWriter.ContentWriter writer, KeyStoreFileWriter.Hooks hooks)
            throws IOException, GeneralSecurityException {
        KeyStoreFileWriter.write(path, writer, hooks);
    }

    @Test
    void write_createsFile() throws Exception {
        Path target = dir.resolve("keystore.p12");

        write(target, out -> out.write(NEW_CONTENT));

        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_missingParentDirectory_throwsNoSuchFile() {
        Path target = dir.resolve("missing").resolve("keystore.p12");

        assertThrows(NoSuchFileException.class, () -> write(target, out -> out.write(NEW_CONTENT)));

        assertTrue(Files.notExists(dir.resolve("missing")));
    }

    @Test
    void write_serializationFailure_keepsExistingKeyStore_thenUpdates() throws Exception {
        Path target = dir.resolve("keystore.p12");
        java.security.KeyStore keyStore = java.security.KeyStore.getInstance("PKCS12");
        keyStore.load(null, PASSWORD);
        write(target, out -> keyStore.store(out, PASSWORD));
        byte[] original = Files.readAllBytes(target);

        keyStore.setCertificateEntry(ALIAS, loadCertificate());
        KeyStoreException failure = new KeyStoreException("cannot encode entry");
        GeneralSecurityException thrown = assertThrows(GeneralSecurityException.class, () -> write(target, out -> {
            keyStore.store(out, PASSWORD);
            throw failure;
        }));

        assertSame(failure, thrown);
        assertArrayEquals(original, Files.readAllBytes(target));
        assertFalse(load(target).containsAlias(ALIAS));

        write(target, out -> keyStore.store(out, PASSWORD));

        assertTrue(load(target).containsAlias(ALIAS));
    }

    @Test
    void write_ioFailureWhileSerializing_keepsExistingFileAndCreatesNothing() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        IOException failure = new IOException("encoding failed");
        KeyStoreFileWriter.ContentWriter failing = out -> {
            out.write(NEW_CONTENT, 0, 3);
            throw failure;
        };

        assertSame(failure, assertThrows(IOException.class, () -> write(target, failing)));
        assertSame(failure, assertThrows(IOException.class, () -> write(dir.resolve("new.p12"), failing)));

        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_danglingSymbolicLink_createsLinkTargetAndKeepsLink() throws Exception {
        Path link = dir.resolve("link.p12");
        createSymbolicLink(link, Paths.get("real.p12"));

        write(link, out -> out.write(NEW_CONTENT));

        assertTrue(Files.isSymbolicLink(link));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(dir.resolve("real.p12")));
    }

    @Test
    void write_existingFile_isReplacedNotModifiedInPlace() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Object before = fileKey(target);

        write(target, out -> out.write(NEW_CONTENT));

        assertNotEquals(before, fileKey(target));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_failureWhileWritingTemporaryFile_keepsPreviousFileAndRemovesTemporaryFile() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Path created = dir.resolve("new.p12");
        IOException failure = new IOException("no space left on device");
        ApprovingHooks failing = new ApprovingHooks() {
            @Override
            public void afterTemporaryFileWritten(Path temporaryFile) throws IOException {
                assertTrue(Files.exists(temporaryFile));
                throw failure;
            }
        };

        assertSame(failure, assertThrows(IOException.class, () -> write(target, out -> out.write(NEW_CONTENT), failing)));
        assertSame(failure, assertThrows(IOException.class, () -> write(created, out -> out.write(NEW_CONTENT), failing)));

        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());

        write(target, out -> out.write(NEW_CONTENT));

        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_renameDenied_fallsBackToInPlaceWriteAndWarnsOncePerDestination() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        ApprovingHooks failingRename = failingRename(source ->
                new AccessDeniedException(source.toString(), target.toString(), "Permission denied"));

        try (WarningCapture warnings = new WarningCapture()) {
            write(target, out -> out.write(NEW_CONTENT), failingRename);
            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
            assertEquals(Collections.singletonList(target), listFiles());

            write(target, out -> out.write(OLD_CONTENT), failingRename);
            assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));

            assertEquals(1, warnings.messages().size());
            assertTrue(warnings.messages().get(0).contains(target.toString()), warnings.messages().get(0));
        }
    }

    @Test
    void write_mountPointOrUnknown_writesInPlaceWithoutRenaming() throws Exception {
        // A file that is a mount point, or whose mount information can't be read or parsed.
        for (IOException unknown : new IOException[]{null, new IOException("malformed mountinfo line")}) {
            Path target = Files.write(dir.resolve("keystore" + (unknown == null ? "" : "-unknown") + ".p12"), OLD_CONTENT);
            Object before = fileKey(target);

            try (WarningCapture warnings = new WarningCapture()) {
                write(target, out -> out.write(NEW_CONTENT), new ApprovingHooks() {
                    @Override
                    public boolean isMountPoint(Path existingFile) throws IOException {
                        if (unknown != null) {
                            throw unknown;
                        }
                        return true;
                    }

                    @Override
                    public void move(Path source, Path destination) {
                        throw new AssertionError("must not rename");
                    }
                });
                assertEquals(1, warnings.messages().size());
                assertTrue(warnings.messages().get(0).contains("mount point"), warnings.messages().get(0));
            }

            assertEquals(before, fileKey(target));
            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        }
        assertEquals(2, listFiles().size());
    }

    @Test
    void write_aFileThatIsNotAMountPoint_isNotTakenForOne() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);

        assertFalse(new ApprovingHooks().isMountPoint(target), "on the file store of its directory, and not mounted");
    }

    @Test
    void write_copyingAttributesFailsWithAnIoError_failsTheUpdateAndKeepsPreviousFile() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        IOException failure = new IOException("No space left on device");

        try (WarningCapture warnings = new WarningCapture()) {
            IOException thrown = assertThrows(IOException.class, () -> write(target, out -> out.write(NEW_CONTENT),
                    new ApprovingHooks() {
                        @Override
                        public void copyAttributes(Path source, Path temporaryFile) throws IOException {
                            assertTrue(Files.exists(temporaryFile));
                            throw failure;
                        }
                    }));

            assertSame(failure, thrown);
            assertEquals(Collections.emptyList(), warnings.messages());
        }

        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_copyingAttributesDeniedOrUnsupported_fallsBackToInPlaceWrite() throws Exception {
        List<Exception> conditions = new ArrayList<>();
        conditions.add(new AccessDeniedException("owner"));
        conditions.add(new UnsupportedOperationException("no such attribute view"));
        conditions.add(new SecurityException("denied"));

        for (Exception condition : conditions) {
            Path file = Files.write(dir.resolve("keystore-" + conditions.indexOf(condition) + ".p12"), OLD_CONTENT);
            Object key = fileKey(file);
            try (WarningCapture warnings = new WarningCapture()) {
                write(file, out -> out.write(NEW_CONTENT), new ApprovingHooks() {
                    @Override
                    public void copyAttributes(Path source, Path temporaryFile) throws IOException {
                        if (condition instanceof IOException) {
                            throw (IOException) condition;
                        }
                        throw (RuntimeException) condition;
                    }
                });
                assertEquals(1, warnings.messages().size(), condition.toString());
            }
            assertEquals(key, fileKey(file));
            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(file));
        }
        assertEquals(3, listFiles().size());
    }

    @Test
    void write_renameFailsWithOtherIoError_propagatesAndKeepsPreviousFile() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        List<IOException> failures = new ArrayList<>();
        failures.add(new IOException("Input/output error"));
        failures.add(new FileSystemException(target.toString(), null, "Input/output error"));
        failures.add(new FileSystemException(target.toString(), null, "No space left on device"));
        failures.add(new FileSystemException(target.toString(), null, "Device or resource busy"));
        failures.add(new FileSystemException(target.toString(), null, "Invalid cross-device link"));
        failures.add(new FileSystemException(target.toString(), null, "Périphérique ou ressource occupé"));
        failures.add(new FileSystemException(target.toString()));
        failures.add(new NoSuchFileException(target.toString()));

        try (WarningCapture warnings = new WarningCapture()) {
            for (IOException failure : failures) {
                IOException thrown = assertThrows(IOException.class, () -> write(target,
                        out -> out.write(NEW_CONTENT), failingRename(source -> failure)), failure.toString());

                assertSame(failure, thrown);
                assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target), failure.toString());
                assertEquals(Collections.singletonList(target), listFiles(), failure.toString());
            }
            assertEquals(Collections.emptyList(), warnings.messages());
        }

        Path created = dir.resolve("new.p12");
        assertThrows(IOException.class, () -> write(created, out -> out.write(NEW_CONTENT),
                failingRename(source -> new IOException("Input/output error"))));
        assertEquals(Collections.singletonList(target), listFiles());

        write(target, out -> out.write(NEW_CONTENT));

        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_atomicMoveNotSupported_fallsBackToInPlaceWrite() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);

        write(target, out -> out.write(NEW_CONTENT), new ApprovingHooks() {
            @Override
            public void move(Path source, Path destination) throws IOException {
                throw new AtomicMoveNotSupportedException(source.toString(), destination.toString(), "cross-device");
            }
        });

        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_nonWritableDirectory_fallsBackToInPlaceWrite() throws Exception {
        assumePosix();
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Object before = fileKey(target);
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("r-x------"));
        try {
            assumeFalse(Files.isWritable(dir), "the directory is writable, for example for root");

            try (WarningCapture warnings = new WarningCapture()) {
                write(target, out -> out.write(NEW_CONTENT));
                assertEquals(1, warnings.messages().size());
            }

            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
            assertEquals(before, fileKey(target));
            assertEquals(Collections.singletonList(target), listFiles());
        } finally {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        }
    }

    @Test
    void write_readOnlyFile_failsAsBefore() throws Exception {
        assumePosix();
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("r--------"));
        assumeFalse(Files.isWritable(target), "the file is writable, for example for root");

        assertThrows(IOException.class, () -> write(target, out -> out.write(NEW_CONTENT)));

        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_directoryAtPath_throws() throws Exception {
        Path target = Files.createDirectory(dir.resolve("keystore.p12"));

        assertThrows(IOException.class, () -> write(target, out -> out.write(NEW_CONTENT)));

        assertTrue(Files.isDirectory(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_preservesPermissionsOfExistingFile() throws Exception {
        assumePosix();
        for (String mode : new String[]{"rw-------", "rw-r-----", "rw-rw-r--", "rw-rw-rw-"}) {
            Path target = Files.write(dir.resolve("keystore-" + mode + ".p12"), OLD_CONTENT);
            Set<PosixFilePermission> permissions = PosixFilePermissions.fromString(mode);
            Files.setPosixFilePermissions(target, permissions);

            write(target, out -> out.write(NEW_CONTENT));

            assertEquals(permissions, Files.getPosixFilePermissions(target), mode);
            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        }
    }

    @Test
    void write_fileOwnedByAnotherUser_isWrittenInPlaceAndKeepsItsOwner() throws Exception {
        assumePosix();
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        UserPrincipal other;
        try {
            other = FileSystems.getDefault().getUserPrincipalLookupService().lookupPrincipalByName("daemon");
            Files.setOwner(target, other);
        } catch (IOException | UnsupportedOperationException e) {
            assumeTrue(false, "cannot give the file to another user, as a non-root user: " + e);
            return;
        }
        Object before = fileKey(target);

        try (WarningCapture warnings = new WarningCapture()) {
            write(target, out -> out.write(NEW_CONTENT));
            assertEquals(1, warnings.messages().size());
        }

        assertEquals(before, fileKey(target));
        assertEquals(other, Files.getOwner(target));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_newFile_getsTheSamePermissionsAsAnOrdinaryNewFile() throws Exception {
        assumePosix();
        Path ordinary = dir.resolve("ordinary");
        Files.newOutputStream(ordinary).close();
        Path target = dir.resolve("keystore.p12");

        write(target, out -> out.write(NEW_CONTENT));

        assertEquals(Files.getPosixFilePermissions(ordinary), Files.getPosixFilePermissions(target));
    }

    @Test
    void write_symbolicLink_replacesTargetAndKeepsLink() throws Exception {
        Path realFile = Files.write(dir.resolve("real.p12"), OLD_CONTENT);
        Object before = fileKey(realFile);
        Path link = dir.resolve("link.p12");
        createSymbolicLink(link, realFile);

        write(link, out -> out.write(NEW_CONTENT));

        assertTrue(Files.isSymbolicLink(link));
        assertEquals(realFile, Files.readSymbolicLink(link));
        assertNotEquals(before, fileKey(realFile));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(realFile));
        assertEquals(new HashSet<>(java.util.Arrays.asList(realFile, link)), new HashSet<>(listFiles()));
    }

    @Test
    void write_chainOfSymbolicLinksIntoAnotherDirectory_replacesFinalTarget() throws Exception {
        Path otherDir = Files.createDirectory(dir.resolve("other"));
        Path realFile = Files.write(otherDir.resolve("real.p12"), OLD_CONTENT);
        Path inner = otherDir.resolve("inner.p12");
        createSymbolicLink(inner, Paths.get("real.p12"));
        Path outer = dir.resolve("outer.p12");
        createSymbolicLink(outer, inner);

        write(outer, out -> out.write(NEW_CONTENT));

        assertTrue(Files.isSymbolicLink(outer));
        assertTrue(Files.isSymbolicLink(inner));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(realFile));
        assertEquals(new HashSet<>(java.util.Arrays.asList(otherDir, outer)), new HashSet<>(listFiles()));
        try (Stream<Path> files = Files.list(otherDir)) {
            assertEquals(new HashSet<>(java.util.Arrays.asList(realFile, inner)), files.collect(Collectors.toSet()));
        }
    }

    @Test
    void write_symbolicLinkLoop_throws() throws Exception {
        Path a = dir.resolve("a.p12");
        Path b = dir.resolve("b.p12");
        createSymbolicLink(a, b);
        createSymbolicLink(b, a);

        assertThrows(IOException.class, () -> write(a, out -> out.write(NEW_CONTENT)));
    }

    @Test
    void removeStaleTemporaryFiles_removesOnlyTemporaryFilesOfThePath() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Path stale1 = oldFile(dir.resolve(".keystore.p12.0123456789abcdef.tmp"));
        Path stale2 = oldFile(dir.resolve(".keystore.p12.fedcba9876543210.tmp"));
        List<Path> others = new ArrayList<>();
        for (String name : new String[]{
                ".keystore.p12.tmp",
                ".keystore.p12.0123456789abcdef",
                ".keystore.p12.89ABCDEF01234567.tmp",
                ".keystore.p12.0123456789abcde.tmp",
                "keystore.p12.0123456789abcdef.tmp",
                ".truststore.p12.0123456789abcdef.tmp",
                ".xkeystore.p12.0123456789abcdef.tmp"}) {
            others.add(oldFile(dir.resolve(name)));
        }
        Path directory = Files.createDirectory(dir.resolve(".keystore.p12.aaaaaaaaaaaaaaaa.tmp"));
        others.add(directory);

        KeyStoreFileWriter.removeStaleTemporaryFiles(target);

        assertFalse(Files.exists(stale1));
        assertFalse(Files.exists(stale2));
        assertTrue(Files.exists(target));
        for (Path other : others) {
            assertTrue(Files.exists(other), other.toString());
        }
    }

    @Test
    void removeStaleTemporaryFiles_keepsRecentTemporaryFiles() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Path fresh = Files.write(dir.resolve(".keystore.p12.0123456789abcdef.tmp"), NEW_CONTENT);
        Path almostAnHour = Files.write(dir.resolve(".keystore.p12.fedcba9876543210.tmp"), NEW_CONTENT);
        Files.setLastModifiedTime(almostAnHour,
                FileTime.fromMillis(System.currentTimeMillis() - TimeUnit.MINUTES.toMillis(59)));
        Path old = Files.write(dir.resolve(".keystore.p12.aaaaaaaaaaaaaaaa.tmp"), NEW_CONTENT);
        Files.setLastModifiedTime(old, FileTime.fromMillis(System.currentTimeMillis() - TimeUnit.MINUTES.toMillis(61)));

        KeyStoreFileWriter.removeStaleTemporaryFiles(target);

        assertTrue(Files.exists(fresh));
        assertTrue(Files.exists(almostAnHour));
        assertFalse(Files.exists(old));
    }

    @Test
    void write_temporaryFileOfAnotherStoreOpeningTheSameFile_survivesItsCleanup() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);

        write(target, out -> out.write(NEW_CONTENT), new ApprovingHooks() {
            @Override
            public void afterTemporaryFileWritten(Path temporaryFile) {
                KeyStoreFileWriter.removeStaleTemporaryFiles(target);
                assertTrue(Files.exists(temporaryFile));
            }
        });

        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void removeStaleTemporaryFiles_missingDirectory_doesNothing() {
        KeyStoreFileWriter.removeStaleTemporaryFiles(dir.resolve("missing").resolve("keystore.p12"));
    }

    @Test
    void removeStaleTemporaryFiles_symbolicLink_cleansTheTargetsDirectory() throws Exception {
        Path otherDir = Files.createDirectory(dir.resolve("other"));
        Path realFile = Files.write(otherDir.resolve("real.p12"), OLD_CONTENT);
        Path stale = oldFile(otherDir.resolve(".real.p12.0123456789abcdef.tmp"));
        Path link = dir.resolve("link.p12");
        createSymbolicLink(link, realFile);

        KeyStoreFileWriter.removeStaleTemporaryFiles(link);

        assertFalse(Files.exists(stale));
        assertTrue(Files.exists(realFile));
    }

    @Test
    void write_linuxFileWithoutGroupAndOtherPermissions_isReplacedAtomically() throws Exception {
        assumeLinux();
        for (String mode : new String[]{"rw-------", "-w-------"}) {
            Path target = Files.write(dir.resolve("keystore-" + mode + ".p12"), OLD_CONTENT);
            Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-------"));
            Object before = fileKey(target);
            Files.setPosixFilePermissions(target, PosixFilePermissions.fromString(mode));

            try (WarningCapture warnings = new WarningCapture()) {
                KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT));
                assertEquals(Collections.emptyList(), warnings.messages(), mode);
            }

            assertNotEquals(before, fileKey(target), mode);
            assertEquals(PosixFilePermissions.fromString(mode), Files.getPosixFilePermissions(target), mode);
        }
    }

    @Test
    void write_linuxFileWithGroupOrOtherPermissionsOrSpecialBits_isWrittenInPlaceWithAWarning() throws Exception {
        assumeLinux();
        for (String mode : new String[]{"640", "660", "604", "644", "710", "2600", "4600", "1600", "6600"}) {
            Path target = Files.write(dir.resolve("keystore-" + mode + ".p12"), OLD_CONTENT);
            assumeTrue(run("chmod", mode, target.toString()) != null, "cannot set mode " + mode);
            int modeBefore = mode(target);
            Object before = fileKey(target);

            try (WarningCapture warnings = new WarningCapture()) {
                KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT));
                assertEquals(1, warnings.messages().size(), mode);
                assertTrue(warnings.messages().get(0).matches(".*(group or other permissions|setuid, setgid or sticky).*"),
                        warnings.messages().get(0));
            }

            assertEquals(before, fileKey(target), mode);
            // The kernel clears setuid and setgid when a process without privileges writes to the file.
            assertEquals(modeBefore & ~06000, mode(target) & ~06000, mode);
            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target), mode);
        }
    }

    @Test
    void replacementBlocker_decidesFromTheFullMode() {
        // unix:mode includes the file type bits (0100000 for a regular file).
        assertEquals(null, KeyStoreFileWriter.blockerForMode(0100600));
        assertEquals(null, KeyStoreFileWriter.blockerForMode(0100400));
        assertEquals(null, KeyStoreFileWriter.blockerForMode(0100200));
        assertEquals(null, KeyStoreFileWriter.blockerForMode(0100000));
        for (int mode : new int[]{0100640, 0100604, 0100660, 0100644, 0100610, 0100601,
                0102600, 0104600, 0101600, 0106600, 0107600}) {
            assertNotNull(KeyStoreFileWriter.blockerForMode(mode), Integer.toOctalString(mode));
        }
        assertTrue(KeyStoreFileWriter.blockerForMode(0102600).contains("setuid, setgid or sticky"));
        assertTrue(KeyStoreFileWriter.blockerForMode(0100640).contains("group or other"));
        // The attribute isn't available.
        assertNotNull(KeyStoreFileWriter.blockerForMode(null));
    }

    @Test
    void write_macOs_writesInPlaceAndAddsNoAclInheritedFromTheDirectory() throws Exception {
        assumeTrue(System.getProperty("os.name").toLowerCase().startsWith("mac"));
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-------"));
        assumeTrue(run("chmod", "+a", "user:_www allow read,file_inherit", dir.toString()) != null,
                "cannot set an ACL");
        assertFalse(run("ls", "-le", target.toString()).contains("_www"));

        write(dir.resolve("other.p12"), out -> out.write(NEW_CONTENT), new ApprovingHooks());
        assertTrue(run("ls", "-le", dir.resolve("other.p12").toString()).contains("_www"),
                "a new file inherits the directory's ACL entry, as when it is created in place");
        Object before = fileKey(target);

        try (WarningCapture warnings = new WarningCapture()) {
            KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT));
            assertEquals(1, warnings.messages().size());
            assertTrue(warnings.messages().get(0).contains("ACLs can't be read"), warnings.messages().get(0));
        }

        assertEquals(before, fileKey(target));
        assertFalse(run("ls", "-le", target.toString()).contains("_www"));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_linuxFileWithAnAcl_isWrittenInPlaceAndKeepsItsAcl() throws Exception {
        assumeLinuxAcls();
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-------"));
        run("setfacl", "-m", "u:12345:r--", target.toString());
        // The mask is now r--, so the group permission bits read r-- while the owning group has no access.
        String aclBefore = run("getfacl", "-cp", target.toString());
        assertTrue(aclBefore.contains("user:12345:r--"), aclBefore);
        Object before = fileKey(target);

        try (WarningCapture warnings = new WarningCapture()) {
            KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT));
            assertEquals(1, warnings.messages().size());
        }

        assertEquals(before, fileKey(target));
        assertEquals(aclBefore, run("getfacl", "-cp", target.toString()));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_linuxDirectoryWithDefaultAcl_neverGivesAccessDuringOrAfterTheWrite() throws Exception {
        assumeLinuxAcls();
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-------"));
        run("setfacl", "-d", "-m", "u:12345:rwx,g:12346:rwx", dir.toString());
        Object before = fileKey(target);
        List<String> seen = new ArrayList<>();
        KeyStoreFileWriter.Hooks hooks = new KeyStoreFileWriter.Hooks() {
            @Override
            public void afterTemporaryFileWritten(Path temporaryFile) throws IOException {
                // While the temporary file holds the key material.
                seen.add("written " + inspect(temporaryFile));
            }

            @Override
            public void move(Path temporaryFile, Path destination) throws IOException {
                // Just before the rename, with its final attributes.
                seen.add("renamed " + inspect(temporaryFile));
                KeyStoreFileWriter.Hooks.super.move(temporaryFile, destination);
            }
        };

        KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT), hooks);

        assertEquals(2, seen.size());
        seen.add("after " + inspect(target));
        for (String state : seen) {
            assertTrue(state.contains("mode=rw-------"), state);
            assertTrue(state.contains("effective access: none"), state);
        }
        assertNotEquals(before, fileKey(target));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    // The permissions, and whether any ACL entry beyond the owner's gives access.
    private static String inspect(Path file) throws IOException {
        String acl = run("getfacl", "-cp", file.toString());
        boolean access = false;
        for (String line : acl.split("\n")) {
            String entry = line.trim();
            if (entry.isEmpty() || entry.startsWith("user::") || entry.startsWith("other::")) {
                continue;
            }
            String effective = entry.contains("#effective:")
                    ? entry.substring(entry.indexOf("#effective:") + "#effective:".length()).trim()
                    : entry.split("\\s+")[0].substring(entry.split("\\s+")[0].lastIndexOf(':') + 1);
            if (!effective.equals("---")) {
                access = true;
            }
        }
        return "mode=" + PosixFilePermissions.toString(Files.getPosixFilePermissions(file))
                + " effective access: " + (access ? "granted to " : "none") + (access ? acl.replace('\n', ' ') : "");
    }

    private static String run(String... command) throws IOException {
        Process process;
        try {
            process = new ProcessBuilder(command).redirectErrorStream(true).start();
        } catch (IOException e) {
            // The command isn't installed.
            return null;
        }
        java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        try (InputStream in = process.getInputStream()) {
            int n;
            while ((n = in.read(buffer)) > 0) {
                output.write(buffer, 0, n);
            }
        }
        try {
            if (process.waitFor() != 0) {
                return null;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
        return new String(output.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void assumeLinux() {
        assumeTrue(System.getProperty("os.name").toLowerCase().startsWith("linux"));
        assumePosix();
    }

    // setfacl and getfacl exist, and the file system of the temporary directory supports ACLs.
    private void assumeLinuxAcls() throws IOException {
        assumeLinux();
        Path probe = Files.createFile(dir.resolve("acl-probe"));
        try {
            assumeTrue(run("setfacl", "-m", "u:12345:r--", probe.toString()) != null, "setfacl is not usable here");
            assumeTrue(run("getfacl", "-cp", probe.toString()) != null, "getfacl is not usable here");
        } finally {
            Files.delete(probe);
        }
    }

    @Test
    void write_fileBindMountedFromTheSameFileSystem_isWrittenInPlaceWithAWarning() throws Exception {
        assumeLinux();
        Path source = Files.write(dir.resolve("source.p12"), OLD_CONTENT);
        Files.setPosixFilePermissions(source, PosixFilePermissions.fromString("rw-------"));
        Path target = Files.write(dir.resolve("keystore.p12"), new byte[0]);
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-------"));
        assumeTrue(run("mount", "--bind", source.toString(), target.toString()) != null,
                "cannot bind mount a file here (needs root and CAP_SYS_ADMIN)");
        try {
            assertEquals(fileKey(source), fileKey(target));

            try (WarningCapture warnings = new WarningCapture()) {
                KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT));
                assertEquals(1, warnings.messages().size());
                assertTrue(warnings.messages().get(0).contains("mount point"), warnings.messages().get(0));
            }

            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(source));
        } finally {
            run("umount", target.toString());
        }
        assertEquals(new HashSet<>(java.util.Arrays.asList(source, target)), new HashSet<>(listFiles()));
    }

    @Test
    void write_directoryWatcher_seesTheUpdate() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        try (WatchService watcher = FileSystems.getDefault().newWatchService()) {
            // macOS and some other platforms poll every 10 seconds by default. Recorded in .pr, asserted only where
            // the platform delivers events right away.
            assumeTrue("LinuxWatchService".equals(watcher.getClass().getSimpleName()),
                    "needs an inotify based WatchService");
            dir.register(watcher, StandardWatchEventKinds.ENTRY_CREATE, StandardWatchEventKinds.ENTRY_MODIFY);

            write(target, out -> out.write(NEW_CONTENT));

            Set<WatchEvent.Kind<?>> kinds = new HashSet<>();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (System.nanoTime() < deadline) {
                WatchKey key = watcher.poll(200, TimeUnit.MILLISECONDS);
                if (key == null) {
                    continue;
                }
                for (WatchEvent<?> event : key.pollEvents()) {
                    if (target.getFileName().equals(event.context())) {
                        kinds.add(event.kind());
                    }
                }
                key.reset();
                if (!kinds.isEmpty()) {
                    break;
                }
            }
            assertTrue(kinds.contains(StandardWatchEventKinds.ENTRY_CREATE), kinds.toString());
        }
    }

    /** A view of a file owned by {@code owner} and grouped as {@code group}, whose owner and group must never be set. */
    private static PosixFileAttributeView posixView(String owner, String group) {
        UserPrincipal ownerPrincipal = principal(owner, UserPrincipal.class);
        GroupPrincipal groupPrincipal = principal(group, GroupPrincipal.class);
        PosixFileAttributes attributes = (PosixFileAttributes) Proxy.newProxyInstance(
                KeyStoreFileWriterTest.class.getClassLoader(), new Class<?>[]{PosixFileAttributes.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "owner":
                            return ownerPrincipal;
                        case "group":
                            return groupPrincipal;
                        case "permissions":
                            return PosixFilePermissions.fromString("rw-------");
                        default:
                            throw new UnsupportedOperationException(method.getName());
                    }
                });
        return (PosixFileAttributeView) Proxy.newProxyInstance(KeyStoreFileWriterTest.class.getClassLoader(),
                new Class<?>[]{PosixFileAttributeView.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "readAttributes":
                            return attributes;
                        case "setPermissions":
                            return null;
                        default:
                            throw new AssertionError(method.getName() + " must not be called");
                    }
                });
    }

    private static <T extends UserPrincipal> T principal(String name, Class<T> type) {
        return type.cast(Proxy.newProxyInstance(KeyStoreFileWriterTest.class.getClassLoader(),
                new Class<?>[]{type}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getName":
                        case "toString":
                            return name;
                        case "equals":
                            return String.valueOf(args[0]).equals(name);
                        case "hashCode":
                            return name.hashCode();
                        default:
                            throw new UnsupportedOperationException(method.getName());
                    }
                }));
    }

    @Test
    void write_inspectingThePathsFails_failsTheUpdateAndKeepsPreviousFile() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        for (Path inspected : new Path[]{target, dir}) {
            IOException failure = new FileSystemException(inspected.toString(), null, "Input/output error");

            try (WarningCapture warnings = new WarningCapture()) {
                IOException thrown = assertThrows(IOException.class, () -> write(target,
                        out -> out.write(NEW_CONTENT), new ApprovingHooks() {
                            @Override
                            public BasicFileAttributes readAttributes(Path path, LinkOption... options)
                                    throws IOException {
                                if (path.equals(inspected)) {
                                    throw failure;
                                }
                                return super.readAttributes(path, options);
                            }
                        }), inspected.toString());
                assertSame(failure, thrown);
                assertEquals(Collections.emptyList(), warnings.messages());
            }

            assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
            assertEquals(Collections.singletonList(target), listFiles());
        }
    }

    @Test
    void write_longFileNames_getTemporaryFilesThatFitTheNameLimit() throws Exception {
        // The common limit is 255 bytes. The temporary name adds a dot, a dot, 16 hex digits and ".tmp".
        for (String name : new String[]{repeat("a", 234), repeat("a", 255), repeat("\u00e9", 127),
                repeat("\u00e9", 126) + "a", repeat("\u20ac", 84) + "b", repeat("\ud83d\ude00", 63) + "abc"}) {
            assertTrue(name.getBytes(StandardCharsets.UTF_8).length <= 255, name);
            Path target;
            try {
                target = Files.write(dir.resolve(name), OLD_CONTENT);
            } catch (IOException e) {
                assumeTrue(false, "the file system doesn't allow this name: " + e);
                return;
            }
            Object before = fileKey(target);
            List<String> temporaryNames = new ArrayList<>();

            write(target, out -> out.write(NEW_CONTENT), new ApprovingHooks() {
                @Override
                public void afterTemporaryFileWritten(Path temporaryFile) {
                    temporaryNames.add(temporaryFile.getFileName().toString());
                }
            });

            assertEquals(1, temporaryNames.size(), name);
            String temporaryName = temporaryNames.get(0);
            assertTrue(temporaryName.getBytes(StandardCharsets.UTF_8).length <= 255, temporaryName);
            assertTrue(temporaryName.startsWith("."), temporaryName);
            assertTrue(temporaryName.endsWith(".tmp"), temporaryName);
            assertNotEquals(before, fileKey(target), name);
            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target), name);

            // A stale file with such a name is found and removed.
            Path stale = oldFile(dir.resolve(temporaryName));
            KeyStoreFileWriter.removeStaleTemporaryFiles(target);
            assertFalse(Files.exists(stale), name);
            Files.delete(target);
        }
    }

    @Test
    void write_accessDeniedWhileWritingTheTemporaryFile_failsTheUpdateAndKeepsPreviousFile() throws Exception {
        // Only a denied or unsupported rename, or an attribute check before the key material is written, falls back:
        // an in-place write after a failure with the key material could truncate the previous file.
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        AccessDeniedException failure = new AccessDeniedException("temporary file");

        try (WarningCapture warnings = new WarningCapture()) {
            AccessDeniedException thrown = assertThrows(AccessDeniedException.class, () -> write(target,
                    out -> out.write(NEW_CONTENT), new ApprovingHooks() {
                        @Override
                        public void afterTemporaryFileWritten(Path temporaryFile) throws IOException {
                            throw failure;
                        }
                    }));
            assertSame(failure, thrown);
            assertEquals(Collections.emptyList(), warnings.messages());
        }

        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void removeStaleTemporaryFiles_longNamesWithTheSameStart_doNotShareTemporaryFiles() throws Exception {
        Path first = Files.write(dir.resolve(repeat("a", 240) + "1"), OLD_CONTENT);
        Path second = Files.write(dir.resolve(repeat("a", 240) + "2"), OLD_CONTENT);
        List<String> temporaryNames = new ArrayList<>();
        for (Path store : new Path[]{first, second}) {
            write(store, out -> out.write(NEW_CONTENT), new ApprovingHooks() {
                @Override
                public void afterTemporaryFileWritten(Path temporaryFile) {
                    temporaryNames.add(temporaryFile.getFileName().toString());
                }
            });
        }
        Path staleOfFirst = oldFile(dir.resolve(temporaryNames.get(0)));

        KeyStoreFileWriter.removeStaleTemporaryFiles(second);
        assertTrue(Files.exists(staleOfFirst), "another store's temporary file");

        KeyStoreFileWriter.removeStaleTemporaryFiles(first);
        assertFalse(Files.exists(staleOfFirst));
    }

    @Test
    void write_storeUnderASymbolicLinkedDirectory_isReplacedAtomically() throws Exception {
        Path real = Files.createDirectory(dir.resolve("real"));
        Path link = dir.resolve("current");
        createSymbolicLink(link, real);
        Path store = Files.write(real.resolve("keystore.p12"), OLD_CONTENT);
        Object before = fileKey(store);

        try (WarningCapture warnings = new WarningCapture()) {
            write(link.resolve("keystore.p12"), out -> out.write(NEW_CONTENT));
            assertEquals(Collections.emptyList(), warnings.messages());
        }

        assertNotEquals(before, fileKey(store));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(store));
        try (Stream<Path> files = Files.list(real)) {
            assertEquals(Collections.singletonList(store), files.collect(Collectors.toList()));
        }
    }

    @Test
    void write_replacementWithAnotherOwnerOrGroup_isWrittenInPlaceWithAWarning() throws Exception {
        // The helper never changes the owner or group of the temporary file: if it doesn't already have the file's, the
        // file is written in place, before any key material is written to the temporary file.
        String[][] ownersAndGroups = {{"other", "staff"}, {"me", "wheel"}, {"other", "wheel"}};
        for (String[] ownerAndGroup : ownersAndGroups) {
            Path target = Files.write(dir.resolve("keystore-" + ownerAndGroup[0] + "-" + ownerAndGroup[1] + ".p12"),
                    OLD_CONTENT);
            Object before = fileKey(target);

            try (WarningCapture warnings = new WarningCapture()) {
                write(target, out -> out.write(NEW_CONTENT), new ApprovingHooks() {
                    @Override
                    public void copyAttributes(Path existingFile, Path temporaryFile) throws IOException {
                        KeyStoreFileWriter.copyPosix(posixView(ownerAndGroup[0], ownerAndGroup[1]),
                                posixView("me", "staff"));
                    }
                });
                assertEquals(1, warnings.messages().size(), Arrays.toString(ownerAndGroup));
            }

            assertEquals(before, fileKey(target));
            assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        }
        assertEquals(3, listFiles().size());
    }

    @Test
    void write_creatingTheTemporaryFileFails_failsTheUpdateUnlessDenied() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        IOException failure = new FileSystemException(target.toString(), null, "Input/output error");

        try (WarningCapture warnings = new WarningCapture()) {
            IOException thrown = assertThrows(IOException.class, () -> write(target, out -> out.write(NEW_CONTENT),
                    new ApprovingHooks() {
                        @Override
                        public FileChannel openTemporaryFile(Path temporaryFile, FileAttribute<?>... attributes)
                                throws IOException {
                            throw failure;
                        }
                    }));
            assertSame(failure, thrown);
            assertEquals(Collections.emptyList(), warnings.messages());
            assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));

            // A denial means nothing was written: the in-place write takes over.
            write(target, out -> out.write(NEW_CONTENT), new ApprovingHooks() {
                @Override
                public FileChannel openTemporaryFile(Path temporaryFile, FileAttribute<?>... attributes)
                        throws IOException {
                    throw new AccessDeniedException(temporaryFile.toString());
                }
            });
            assertEquals(1, warnings.messages().size());
        }

        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    private static String repeat(String s, int times) {
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < times; i++) {
            builder.append(s);
        }
        return builder.toString();
    }

    private static ApprovingHooks failingRename(java.util.function.Function<Path, IOException> failure) {
        return new ApprovingHooks() {
            @Override
            public void move(Path source, Path destination) throws IOException {
                throw failure.apply(source);
            }
        };
    }

    private static void assumePosix() {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
    }

    // A file last modified two hours ago, like one left by a run that was killed.
    private static Path oldFile(Path path) throws IOException {
        Files.write(path, NEW_CONTENT);
        Files.setLastModifiedTime(path, FileTime.fromMillis(System.currentTimeMillis() - TimeUnit.HOURS.toMillis(2)));
        return path;
    }

    private static int mode(Path path) throws IOException {
        return (Integer) Files.getAttribute(path, "unix:mode", java.nio.file.LinkOption.NOFOLLOW_LINKS);
    }

    private static Object fileKey(Path path) throws IOException {
        Object key = Files.readAttributes(path, BasicFileAttributes.class).fileKey();
        assumeTrue(key != null, "the file system has no file keys");
        assertNotNull(key);
        return key;
    }

    /**
     * Captures the warnings the writer logs.
     */
    private static final class WarningCapture extends Handler implements AutoCloseable {
        private final Logger logger = Logger.getLogger(KeyStoreFileWriter.class.getName());
        private final List<String> messages = new ArrayList<>();

        WarningCapture() {
            logger.addHandler(this);
        }

        List<String> messages() {
            synchronized (messages) {
                return new ArrayList<>(messages);
            }
        }

        @Override
        public void publish(LogRecord record) {
            if (record.getLevel().intValue() >= Level.WARNING.intValue()) {
                synchronized (messages) {
                    messages.add(record.getMessage());
                }
            }
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
            logger.removeHandler(this);
        }
    }

    private static void createSymbolicLink(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            assumeTrue(false, "symbolic links are not supported: " + e);
        }
    }

    private static Certificate loadCertificate() throws Exception {
        try (InputStream in = Files.newInputStream(Paths.get(toUri("testdata/bundle.pem")))) {
            return CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    private static java.security.KeyStore load(Path path) throws Exception {
        java.security.KeyStore keyStore = java.security.KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            keyStore.load(in, PASSWORD);
        }
        return keyStore;
    }

    private List<Path> listFiles() throws IOException {
        try (Stream<Path> files = Files.list(dir)) {
            return files.sorted().collect(Collectors.toList());
        }
    }
}
