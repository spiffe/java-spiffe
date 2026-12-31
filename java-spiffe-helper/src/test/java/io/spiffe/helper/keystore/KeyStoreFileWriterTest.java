package io.spiffe.helper.keystore;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyStoreException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static io.spiffe.utils.TestUtils.toUri;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class KeyStoreFileWriterTest {

    private static final byte[] OLD_CONTENT = "old content".getBytes(StandardCharsets.UTF_8);
    private static final byte[] NEW_CONTENT = "new content".getBytes(StandardCharsets.UTF_8);
    private static final char[] PASSWORD = "password".toCharArray();
    private static final String ALIAS = "bundle";

    private static final byte[] LONGER_CONTENT = "new and longer content".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SHORTER_CONTENT = "new".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path dir;

    @AfterEach
    void clearInterruptStatus() {
        Thread.interrupted();
    }

    @Test
    void write_createsFile() throws Exception {
        Path target = dir.resolve("keystore.p12");

        KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT));

        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_replacesExistingFile() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);

        KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT));

        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
        assertEquals(Collections.singletonList(target), listFiles());
    }

    @Test
    void write_missingParentDirectory_throwsNoSuchFile() {
        Path target = dir.resolve("missing").resolve("keystore.p12");

        assertThrows(NoSuchFileException.class, () -> KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT)));

        assertTrue(Files.notExists(dir.resolve("missing")));
    }

    @Test
    void write_serializationFailure_keepsExistingKeyStore_thenUpdates() throws Exception {
        Path target = dir.resolve("keystore.p12");
        java.security.KeyStore keyStore = java.security.KeyStore.getInstance("PKCS12");
        keyStore.load(null, PASSWORD);
        KeyStoreFileWriter.write(target, out -> keyStore.store(out, PASSWORD));
        byte[] original = Files.readAllBytes(target);

        keyStore.setCertificateEntry(ALIAS, loadCertificate());
        KeyStoreException failure = new KeyStoreException("cannot encode entry");
        GeneralSecurityException thrown = assertThrows(GeneralSecurityException.class, () -> KeyStoreFileWriter.write(target, out -> {
            keyStore.store(out, PASSWORD);
            throw failure;
        }));

        assertSame(failure, thrown);
        assertArrayEquals(original, Files.readAllBytes(target));
        assertFalse(load(target).containsAlias(ALIAS));

        KeyStoreFileWriter.write(target, out -> keyStore.store(out, PASSWORD));

        assertTrue(load(target).containsAlias(ALIAS));
    }

    @Test
    void write_ioFailureWhileSerializing_keepsExistingFile() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        IOException failure = new IOException("encoding failed");

        IOException thrown = assertThrows(IOException.class, () -> KeyStoreFileWriter.write(target, out -> {
            out.write(NEW_CONTENT, 0, 3);
            throw failure;
        }));

        assertSame(failure, thrown);
        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_failureOnNewFile_leavesNothingBehind() throws Exception {
        Path target = dir.resolve("keystore.p12");

        assertThrows(IOException.class, () -> KeyStoreFileWriter.write(target, out -> {
            throw new IOException("encoding failed");
        }));

        assertEquals(Collections.emptyList(), listFiles());
    }

    @Test
    void write_keepsOwnerOnlyPermissions() throws Exception {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));

        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Set<PosixFilePermission> permissions = PosixFilePermissions.fromString("rw-------");
        Files.setPosixFilePermissions(target, permissions);

        KeyStoreFileWriter.write(target, out -> out.write(NEW_CONTENT));

        assertEquals(permissions, Files.getPosixFilePermissions(target));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_symbolicLink_writesLinkTarget() throws Exception {
        Path realFile = Files.write(dir.resolve("real.p12"), OLD_CONTENT);
        Path link = dir.resolve("link.p12");
        createSymbolicLink(link, realFile);

        KeyStoreFileWriter.write(link, out -> out.write(NEW_CONTENT));

        assertTrue(Files.isSymbolicLink(link));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(realFile));
    }

    @Test
    void write_danglingSymbolicLink_createsLinkTargetAndKeepsLink() throws Exception {
        Path link = dir.resolve("link.p12");
        createSymbolicLink(link, Paths.get("real.p12"));

        KeyStoreFileWriter.write(link, out -> out.write(NEW_CONTENT));

        assertTrue(Files.isSymbolicLink(link));
        assertArrayEquals(NEW_CONTENT, Files.readAllBytes(dir.resolve("real.p12")));
    }

    @Test
    void write_keepsTheFileAndItsHardLinks() throws Exception {
        Path target = Files.write(dir.resolve("keystore.p12"), OLD_CONTENT);
        Path hardLink = dir.resolve("hardlink.p12");
        try {
            Files.createLink(hardLink, target);
        } catch (IOException | UnsupportedOperationException e) {
            assumeTrue(false, "hard links are not supported: " + e);
        }

        KeyStoreFileWriter.write(target, out -> out.write(LONGER_CONTENT));

        assertArrayEquals(LONGER_CONTENT, Files.readAllBytes(hardLink));
    }

    // Writing through a stream only fails this test on Java 8: recent versions ignore interrupts there.
    @ParameterizedTest
    @MethodSource("contents")
    void write_interruptedThread_writesAndKeepsTheInterruptStatus(byte[] oldContent, byte[] newContent) throws Exception {
        Path target = existing(oldContent);
        Thread.currentThread().interrupt();

        KeyStoreFileWriter.write(target, out -> out.write(newContent));

        assertTrue(Thread.interrupted(), "interrupt status lost");
        assertArrayEquals(newContent, Files.readAllBytes(target));
    }

    @ParameterizedTest
    @MethodSource("contents")
    void write_interruptedDuringAnyChange_writesAndKeepsTheInterruptStatus(byte[] oldContent, byte[] newContent)
            throws Exception {
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        int change = 1;
        while (true) {
            Path target = existing(oldContent);
            fileSystem.interruptAtChange(change);

            KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(newContent));

            // Cleared before reading the file, which fails on an interrupted thread on Java 8.
            boolean interrupted = Thread.interrupted();
            assertArrayEquals(newContent, Files.readAllBytes(target), "interrupted at change " + change);
            if (fileSystem.cancelInterrupt()) {
                break;
            }
            assertTrue(interrupted, "interrupt status lost at change " + change);
            change++;
        }
        assertTrue(change > 1, "never interrupted");
    }

    @ParameterizedTest(name = "file channels: {0}")
    @ValueSource(booleans = {true, false})
    void write_noSpace_keepsTheOldContent(boolean fileChannels) throws Exception {
        Path target = existing(OLD_CONTENT);
        FaultyFileSystem fileSystem = new FaultyFileSystem(fileChannels);
        fileSystem.limitFileSize(OLD_CONTENT.length + 2);

        IOException thrown = assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

        assertEquals("No space left on device", thrown.getMessage());
        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));

        fileSystem.removeLimit();
        KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT));
        assertArrayEquals(LONGER_CONTENT, Files.readAllBytes(target));
    }

    @ParameterizedTest(name = "file channels: {0}")
    @ValueSource(booleans = {true, false})
    void write_noSpaceAndInterruptedDuringAnyChange_keepsTheOldContentAndTheInterruptStatus(boolean fileChannels) throws Exception {
        FaultyFileSystem fileSystem = new FaultyFileSystem(fileChannels);
        fileSystem.limitFileSize(OLD_CONTENT.length + 2);
        int change = 1;
        while (true) {
            Path target = existing(OLD_CONTENT);
            fileSystem.interruptAtChange(change);

            IOException thrown = assertThrows(IOException.class,
                    () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

            boolean interrupted = Thread.interrupted();
            assertEquals("No space left on device", thrown.getMessage(), "interrupted at change " + change);
            assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target), "interrupted at change " + change);
            if (fileSystem.cancelInterrupt()) {
                break;
            }
            assertTrue(interrupted, "interrupt status lost at change " + change);
            change++;
        }
        assertTrue(change > 1, "never interrupted");
    }

    @ParameterizedTest(name = "file channels: {0}")
    @ValueSource(booleans = {true, false})
    void write_noSpaceForANewFile_leavesNothingBehind(boolean fileChannels) throws Exception {
        FaultyFileSystem fileSystem = new FaultyFileSystem(fileChannels);
        fileSystem.limitFileSize(2);

        assertThrows(IOException.class, () -> KeyStoreFileWriter.write(fileSystem.wrap(dir.resolve("keystore.p12")),
                out -> out.write(NEW_CONTENT)));

        assertEquals(Collections.emptyList(), listFiles());
    }

    @ParameterizedTest(name = "file channels: {0}")
    @ValueSource(booleans = {true, false})
    void write_noSpaceForTheTargetOfADanglingLink_leavesOnlyTheLink(boolean fileChannels) throws Exception {
        Path link = dir.resolve("link.p12");
        createSymbolicLink(link, Paths.get("real.p12"));
        FaultyFileSystem fileSystem = new FaultyFileSystem(fileChannels);
        fileSystem.limitFileSize(2);

        assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(link), out -> out.write(NEW_CONTENT)));

        assertEquals(Collections.singletonList(link), listFiles());
        assertTrue(Files.isSymbolicLink(link));
    }

    // The file system accepts the longer content and only reports the lack of space when it writes it back.
    @Test
    void write_noSpaceReportedLate_keepsTheOldContent() throws Exception {
        Path target = existing(OLD_CONTENT);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitSyncedFileSize(OLD_CONTENT.length);

        IOException thrown = assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

        assertEquals("No space left on device", thrown.getMessage());
        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_failureToSync_keepsTheOldContentAndIsReported() throws Exception {
        Path target = existing(OLD_CONTENT);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.failSync();

        IOException thrown = assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

        assertEquals("Sync failed", thrown.getMessage());
        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
    }

    @ParameterizedTest
    @MethodSource("contents")
    void write_shortWrites_writeEachByteOnce(byte[] oldContent, byte[] newContent) throws Exception {
        Path target = existing(oldContent);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitBytesPerWrite(3);

        KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(newContent));

        assertArrayEquals(newContent, Files.readAllBytes(target));
        assertEquals(newContent.length, fileSystem.bytesWritten());
    }

    @Test
    void write_noProgress_failsAndKeepsTheOldContent() throws Exception {
        Path target = existing(OLD_CONTENT);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitBytesPerWrite(0);

        assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
    }

    // Documents what a failed cleanup leaves behind.
    @Test
    void write_noSpaceAndFailedCleanup_leavesTheOldContentWithAnExtension() throws Exception {
        Path target = existing(OLD_CONTENT);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitFileSize(OLD_CONTENT.length + 2);
        fileSystem.rejectTruncate();

        IOException thrown = assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

        assertEquals("No space left on device", thrown.getMessage());
        assertEquals("Truncate failed", thrown.getSuppressed()[0].getMessage());
        byte[] left = Files.readAllBytes(target);
        assertEquals(OLD_CONTENT.length + 2, left.length);
        assertArrayEquals(OLD_CONTENT, Arrays.copyOf(left, OLD_CONTENT.length));
    }

    // Another process replaces the store once this write has closed it, also when an interrupt arrived before.
    @ParameterizedTest(name = "interrupted: {0}")
    @ValueSource(booleans = {false, true})
    void write_noSpace_leavesAReplacementAlone(boolean interrupt) throws Exception {
        Path target = existing(OLD_CONTENT);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitFileSize(OLD_CONTENT.length + 2);
        if (interrupt) {
            fileSystem.interruptAtChange(1);
        }
        fileSystem.afterClose(() -> {
            Files.delete(target);
            Files.write(target, LONGER_CONTENT);
        });

        assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

        assertEquals(interrupt, Thread.interrupted());
        assertArrayEquals(LONGER_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_noSpace_doesNotCreateAFileThatWasDeleted() throws Exception {
        Path target = existing(OLD_CONTENT);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitFileSize(OLD_CONTENT.length + 2);
        fileSystem.afterClose(() -> Files.delete(target));

        assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

        assertEquals(Collections.emptyList(), listFiles());
    }

    @Test
    void write_noSpaceForTheTargetOfADanglingLink_leavesTheTargetOfARedirectedLinkAlone() throws Exception {
        Path other = Files.write(dir.resolve("other.p12"), OLD_CONTENT);
        Path link = dir.resolve("link.p12");
        createSymbolicLink(link, Paths.get("real.p12"));
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitFileSize(2);
        fileSystem.afterClose(() -> {
            Files.delete(link);
            Files.createSymbolicLink(link, Paths.get("other.p12"));
        });

        assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(link), out -> out.write(NEW_CONTENT)));

        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(other));
        assertEquals(Arrays.asList(link, other), listFiles());
    }

    // Another process creates the store between the attempts to open and to create it.
    @Test
    void write_noSpace_doesNotDeleteAFileThatSomethingElseCreated() throws Exception {
        Path target = dir.resolve("keystore.p12");
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitFileSize(0);
        fileSystem.whenFileIsMissing(() -> Files.createFile(target));

        assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(NEW_CONTENT)));

        assertEquals(Collections.singletonList(target), listFiles());
    }

    // The created file is replaced before this write fails.
    @Test
    void write_noSpaceForANewFile_leavesAReplacementAlone() throws Exception {
        assumeTrue(Files.readAttributes(dir, BasicFileAttributes.class).fileKey() != null, "no file keys");
        Path target = dir.resolve("keystore.p12");
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitFileSize(2);
        fileSystem.beforeWrite(() -> Files.move(
                Files.write(dir.resolve("replacement"), OLD_CONTENT), target, StandardCopyOption.REPLACE_EXISTING));

        assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(NEW_CONTENT)));

        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_noSpaceForANewFileWithoutFileKeys_leavesNothingBehind() throws Exception {
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.limitFileSize(2);
        fileSystem.hideFileKeys();

        assertThrows(IOException.class, () -> KeyStoreFileWriter.write(fileSystem.wrap(dir.resolve("keystore.p12")),
                out -> out.write(NEW_CONTENT)));

        assertEquals(Collections.emptyList(), listFiles());
    }

    // The exceptions that tell a missing file from an existing one only count when the file is opened. Here another
    // process has replaced the file, and starting over would overwrite the replacement.
    @ParameterizedTest(name = "existing file: {0}")
    @ValueSource(booleans = {true, false})
    void write_failureToClose_isReportedAndNotRetried(boolean existing) throws Exception {
        Path target = existing(existing ? OLD_CONTENT : null);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        IOException failure = existing ? new NoSuchFileException("close") : new FileAlreadyExistsException("close");
        fileSystem.afterClose(() -> {
            Files.write(target, SHORTER_CONTENT);
            throw failure;
        });

        IOException thrown = assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

        assertSame(failure, thrown);
        assertArrayEquals(SHORTER_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_syncRejectedWithAnUncheckedException_writes() throws Exception {
        Path target = existing(OLD_CONTENT);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.rejectSync(new UnsupportedOperationException());

        KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT));

        assertArrayEquals(LONGER_CONTENT, Files.readAllBytes(target));
    }

    @Test
    void write_failureAfterExtendingTheFile_keepsTheOldContent() throws Exception {
        Path target = existing(OLD_CONTENT);
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.extendAndFailWrites();

        assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(target), out -> out.write(LONGER_CONTENT)));

        assertArrayEquals(OLD_CONTENT, Files.readAllBytes(target));
    }

    // The link appears after the file was found missing: opening a link to itself fails in a different way.
    @Test
    void write_linkToItself_fails() {
        Path link = dir.resolve("link.p12");
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        fileSystem.whenFileIsMissing(() -> createSymbolicLink(link, Paths.get("link.p12")));

        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertThrows(IOException.class,
                () -> KeyStoreFileWriter.write(fileSystem.wrap(link), out -> out.write(NEW_CONTENT))));

        assertTrue(Files.isSymbolicLink(link));
    }

    @ParameterizedTest
    @MethodSource("contents")
    void write_zipFileSystem(byte[] oldContent, byte[] newContent) throws Exception {
        URI zip = URI.create("jar:" + dir.resolve("stores.zip").toUri());
        try (FileSystem fileSystem = FileSystems.newFileSystem(zip, Collections.singletonMap("create", "true"))) {
            Path target = fileSystem.getPath("/keystore.p12");
            if (oldContent != null) {
                Files.write(target, oldContent);
            }
            KeyStoreFileWriter.write(target, out -> out.write(newContent));
        }

        try (FileSystem fileSystem = FileSystems.newFileSystem(zip, Collections.<String, Object>emptyMap())) {
            assertArrayEquals(newContent, Files.readAllBytes(fileSystem.getPath("/keystore.p12")));
        }
    }

    @ParameterizedTest
    @MethodSource("contents")
    void write_fileSystemWithoutFileChannels(byte[] oldContent, byte[] newContent) throws Exception {
        Path target = existing(oldContent);

        KeyStoreFileWriter.write(new FaultyFileSystem(false).wrap(target), out -> out.write(newContent));

        assertArrayEquals(newContent, Files.readAllBytes(target));
    }

    // The old content, null for a file that doesn't exist, and the new one.
    private static Stream<Arguments> contents() {
        return Stream.of(
                Arguments.of(Named.of("no file", null), Named.of("new file", NEW_CONTENT)),
                Arguments.of(OLD_CONTENT, Named.of("same length", NEW_CONTENT)),
                Arguments.of(OLD_CONTENT, Named.of("longer", LONGER_CONTENT)),
                Arguments.of(OLD_CONTENT, Named.of("shorter", SHORTER_CONTENT)));
    }

    private Path existing(byte[] content) throws IOException {
        Path target = dir.resolve("keystore.p12");
        Files.deleteIfExists(target);
        return content == null ? target : Files.write(target, content);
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
