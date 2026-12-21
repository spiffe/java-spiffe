package io.spiffe.helper.keystore;

import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.X509BundleException;
import io.spiffe.exception.X509SvidException;
import io.spiffe.internal.CertificateUtils;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import org.apache.commons.lang3.RandomStringUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static io.spiffe.utils.TestUtils.toUri;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.junit.jupiter.api.Assertions.fail;


public class KeyStoreTest {

    static final String ENTRY_ALIAS = "spiffe";

    private X509Svid x509Svid;

    private X509Bundle x509Bundle;
    private Path keyStoreFilePath;

    @TempDir
    Path tempDirectory;

    private static final String STORE_PASSWORD = "truststore123";
    private static final String PRIVATE_KEY_PASSWORD = "privatekey123";

    @BeforeEach
    void setup() throws X509SvidException, URISyntaxException, X509BundleException {
        x509Svid = X509Svid.load(
                Paths.get(toUri("testdata/svid.pem")),
                Paths.get(toUri("testdata/svid.key")));

        x509Bundle = X509Bundle.load(
                TrustDomain.parse("spiffe://example.org"),
                Paths.get(toUri("testdata/bundle.pem")));
    }

    @Test
    void testStore_PrivateKey_and_Cert_in_PKCS12_KeyStore() throws UnrecoverableKeyException, CertificateException, NoSuchAlgorithmException, KeyStoreException, IOException {
        String fileName = RandomStringUtils.randomAlphabetic(10);
        keyStoreFilePath = Paths.get(fileName);

        KeyStoreType keyStoreType = KeyStoreType.getDefaultType();
        String keyStorePassword = RandomStringUtils.randomAscii(12);
        String privateKeyPassword = RandomStringUtils.randomAlphanumeric(12);

        KeyStore keyStore = KeyStore.builder()
                .keyStoreFilePath(keyStoreFilePath)
                .keyStoreType(keyStoreType)
                .keyStorePassword(keyStorePassword)
                .build();

        PrivateKeyEntry privateKeyEntry = PrivateKeyEntry.builder()
                .alias(ENTRY_ALIAS)
                .privateKey(x509Svid.getPrivateKey())
                .certificateChain(x509Svid.getChainArray())
                .password(privateKeyPassword)
                .build();

        keyStore.storePrivateKeyEntry(privateKeyEntry);

        checkPrivateKeyEntry(keyStoreFilePath, keyStorePassword, privateKeyPassword, keyStoreType, ENTRY_ALIAS);
    }

    @Test
    void testStoreBundle_in_JKS_KeyStore() throws KeyStoreException, CertificateException, NoSuchAlgorithmException, IOException {
        String fileName = RandomStringUtils.randomAlphabetic(10);
        KeyStoreType keyStoreType = KeyStoreType.JKS;
        String keyStorePassword = RandomStringUtils.randomAlphanumeric(12);
        keyStoreFilePath = Paths.get(fileName);

        KeyStore keyStore = KeyStore.builder()
                .keyStoreFilePath(keyStoreFilePath)
                .keyStoreType(keyStoreType)
                .keyStorePassword(keyStorePassword)
                .build();

        String authority1Alias = x509Bundle.getTrustDomain().getName() + ".1";
        String authority2Alias = x509Bundle.getTrustDomain().getName() + ".2";
        AuthorityEntry entry1 = AuthorityEntry.builder()
                .alias(authority1Alias)
                .certificate(x509Bundle.getX509Authorities().iterator().next())
                .build();

        AuthorityEntry entry2 = AuthorityEntry.builder()
                .alias(authority2Alias)
                .certificate(x509Bundle.getX509Authorities().iterator().next())
                .build();

        keyStore.storeAuthorityEntry(entry1);
        keyStore.storeAuthorityEntry(entry2);

        checkBundleEntries(keyStoreFilePath, keyStorePassword, keyStoreType, authority1Alias);
        checkBundleEntries(keyStoreFilePath, keyStorePassword, keyStoreType, authority2Alias);
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testReplaceAuthorityEntries_preservesUnmanagedAliasesAndReplacesEntries(KeyStoreType type) throws Exception {
        KeyStore keyStore = newTestKeyStore(type);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        String[] managedAliases = {"example.org.0", "example.org.01", "example.org.12", "removed.org.0"};
        String[] unmanagedAliases = {"example.org.1x", "example.org.", "example.org.-1", "example.org.+1",
                "example.org.\u0661", "example.org.\uff11", "manual", ".0", "invalid/domain.0"};
        for (String alias : managedAliases) {
            keyStore.storeAuthorityEntry(authorityEntry(alias, authority));
        }
        for (String alias : unmanagedAliases) {
            keyStore.storeAuthorityEntry(authorityEntry(alias, authority));
        }
        keyStore.storeAuthorityEntry(authorityEntry("example.org.uk.0", authority));

        keyStore.replaceAuthorityEntries(Arrays.asList(
                authorityEntry("example.org.0", x509Svid.getLeaf()),
                authorityEntry("example.org.1", authority),
                authorityEntry("example.org.uk.0", authority)));

        java.security.KeyStore stored = loadTestKeyStore(type);
        assertEquals(x509Svid.getLeaf(), stored.getCertificate("example.org.0"));
        assertEquals(authority, stored.getCertificate("example.org.1"));
        assertEquals(authority, stored.getCertificate("example.org.uk.0"));
        for (String alias : unmanagedAliases) {
            assertEquals(authority, stored.getCertificate(alias), alias);
        }
        assertNull(stored.getCertificate("example.org.01"));
        assertNull(stored.getCertificate("example.org.12"));
        assertNull(stored.getCertificate("removed.org.0"));
        assertEquals(unmanagedAliases.length + 3, stored.size());
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testReplaceAuthorityEntries_successfulReplacementSurvivesLaterFlush(KeyStoreType type) throws Exception {
        KeyStore keyStore = newTestKeyStore(type);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        X509Certificate[] privateKeyChain = {x509Svid.getLeaf(), authority};
        keyStore.storeAuthorityEntry(authorityEntry("example.org.0", authority));
        keyStore.storeAuthorityEntry(authorityEntry("removed.org.0", authority));
        keyStore.storeAuthorityEntry(authorityEntry("example.org.1x", authority));
        keyStore.storePrivateKeyEntry(PrivateKeyEntry.builder().alias("private.org.0")
                .privateKey(x509Svid.getPrivateKey()).certificateChain(privateKeyChain)
                .password("privatekey123").build());

        keyStore.replaceAuthorityEntries(Arrays.asList(
                authorityEntry("example.org.0", x509Svid.getLeaf()),
                authorityEntry("other.org.0", authority)));
        keyStore.storeAuthorityEntry(authorityEntry("manual", authority));

        java.security.KeyStore stored = loadTestKeyStore(type);
        assertEquals(x509Svid.getLeaf(), stored.getCertificate("example.org.0"));
        assertEquals(authority, stored.getCertificate("other.org.0"));
        assertNull(stored.getCertificate("removed.org.0"));
        assertEquals(authority, stored.getCertificate("example.org.1x"));
        assertEquals(authority, stored.getCertificate("manual"));
        assertEquals(x509Svid.getPrivateKey(), stored.getKey("private.org.0", "privatekey123".toCharArray()));
        assertArrayEquals(privateKeyChain, stored.getCertificateChain("private.org.0"));
        assertEquals(5, stored.size());
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testReplaceAuthorityEntries_emptySetRemovesAllManagedAuthorities(KeyStoreType type) throws Exception {
        KeyStore keyStore = newTestKeyStore(type);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        keyStore.storeAuthorityEntry(authorityEntry("example.org.0", authority));
        keyStore.storeAuthorityEntry(authorityEntry("example.org.uk.0", authority));
        keyStore.storeAuthorityEntry(authorityEntry("example.org.1x", authority));
        // Even an indexed alias is not helper-managed when it contains a private key.
        keyStore.storePrivateKeyEntry(PrivateKeyEntry.builder().alias("private.org.0")
                .privateKey(x509Svid.getPrivateKey()).certificateChain(x509Svid.getChainArray())
                .password("privatekey123").build());

        keyStore.replaceAuthorityEntries(Collections.emptyList());

        java.security.KeyStore stored = loadTestKeyStore(type);
        assertNull(stored.getCertificate("example.org.0"));
        assertNull(stored.getCertificate("example.org.uk.0"));
        assertEquals(authority, stored.getCertificate("example.org.1x"));
        assertEquals(x509Svid.getPrivateKey(), stored.getKey("private.org.0", "privatekey123".toCharArray()));
        assertEquals(2, stored.size());
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testReplaceAuthorityEntries_failedInsertionDoesNotChangeLiveStore(KeyStoreType type) throws Exception {
        KeyStore keyStore = newTestKeyStore(type);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        keyStore.storeAuthorityEntry(authorityEntry("example.org.0", authority));
        keyStore.storePrivateKeyEntry(PrivateKeyEntry.builder().alias("private.org.0")
                .privateKey(x509Svid.getPrivateKey()).certificateChain(x509Svid.getChainArray())
                .password("privatekey123").build());
        byte[] original = Files.readAllBytes(keyStoreFilePath);

        assertThrows(KeyStoreException.class, () -> keyStore.replaceAuthorityEntries(Arrays.asList(
                authorityEntry("example.org.1", authority),
                authorityEntry("private.org.0", authority))));

        assertArrayEquals(original, Files.readAllBytes(keyStoreFilePath));
        // A later successful flush must not persist the failed replacement's deletions or insertions.
        keyStore.storeAuthorityEntry(authorityEntry("manual", authority));
        java.security.KeyStore stored = loadTestKeyStore(type);
        assertEquals(authority, stored.getCertificate("example.org.0"));
        assertFalse(stored.containsAlias("example.org.1"));
        assertEquals(x509Svid.getPrivateKey(), stored.getKey("private.org.0", "privatekey123".toCharArray()));
        assertEquals(3, stored.size());
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testReplaceAuthorityEntries_failedWriteDoesNotChangeLiveStore(KeyStoreType type) throws Exception {
        KeyStore keyStore = newTestKeyStore(type);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        keyStore.storeAuthorityEntry(authorityEntry("example.org.0", authority));
        byte[] original = Files.readAllBytes(keyStoreFilePath);
        Files.delete(keyStoreFilePath);
        Files.createDirectory(keyStoreFilePath);

        try {
            assertThrows(KeyStoreException.class, () -> keyStore.replaceAuthorityEntries(
                    Collections.singletonList(authorityEntry("other.org.0", authority))));
        } finally {
            Files.delete(keyStoreFilePath);
            Files.write(keyStoreFilePath, original);
        }

        keyStore.storeAuthorityEntry(authorityEntry("manual", authority));
        java.security.KeyStore stored = loadTestKeyStore(type);
        assertEquals(authority, stored.getCertificate("example.org.0"));
        assertFalse(stored.containsAlias("other.org.0"));
        assertEquals(2, stored.size());
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testStorePrivateKeyEntry_failedWriteDoesNotChangeLiveStore(KeyStoreType type) throws Exception {
        KeyStore keyStore = newTestKeyStore(type);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        keyStore.storeAuthorityEntry(authorityEntry("example.org.0", authority));
        keyStore.storeAuthorityEntry(authorityEntry("federated.org.0", authority));
        keyStore.storePrivateKeyEntry(privateKeyEntry(ENTRY_ALIAS));

        failWritesDuring(() -> assertThrows(KeyStoreException.class,
                () -> keyStore.storePrivateKeyEntry(privateKeyEntry("rejected"))));

        // A later successful write must not persist the failed update.
        keyStore.storeAuthorityEntry(authorityEntry("manual", authority));
        java.security.KeyStore stored = loadTestKeyStore(type);
        assertFalse(stored.containsAlias("rejected"));
        assertEquals(x509Svid.getPrivateKey(), stored.getKey(ENTRY_ALIAS, PRIVATE_KEY_PASSWORD.toCharArray()));
        assertEquals(authority, stored.getCertificate("example.org.0"));
        assertEquals(authority, stored.getCertificate("federated.org.0"));
        assertEquals(authority, stored.getCertificate("manual"));
        assertEquals(4, stored.size());
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testStoreAuthorityEntry_overlappingUpdatesKeepEveryEntry(KeyStoreType type) throws Exception {
        KeyStore keyStore = newTestKeyStore(type);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        int updates = 8;
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(updates);
        try {
            List<Future<?>> results = new ArrayList<>();
            for (int i = 0; i < updates; i++) {
                String alias = "domain" + i + ".org.0";
                results.add(executor.submit(() -> {
                    start.await();
                    keyStore.storeAuthorityEntry(authorityEntry(alias, authority));
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> result : results) {
                result.get(30, TimeUnit.SECONDS);
            }
        } finally {
            executor.shutdownNow();
        }

        // The file holds the same entries as the live store, so one more write keeps all of them.
        java.security.KeyStore stored = loadTestKeyStore(type);
        assertEquals(updates, stored.size());
        keyStore.storeAuthorityEntry(authorityEntry("last.org.0", authority));
        assertEquals(updates + 1, loadTestKeyStore(type).size());
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testStoreAuthorityEntry_failedWriteDoesNotChangeLiveStore(KeyStoreType type) throws Exception {
        KeyStore keyStore = newTestKeyStore(type);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        keyStore.storeAuthorityEntry(authorityEntry("example.org.0", authority));
        keyStore.storeAuthorityEntry(authorityEntry("federated.org.0", authority));
        keyStore.storePrivateKeyEntry(privateKeyEntry(ENTRY_ALIAS));

        failWritesDuring(() -> assertThrows(KeyStoreException.class,
                () -> keyStore.storeAuthorityEntry(authorityEntry("example.org.0", x509Svid.getLeaf()))));

        // A later successful write must not persist the failed update.
        keyStore.storeAuthorityEntry(authorityEntry("other.org.0", authority));
        java.security.KeyStore stored = loadTestKeyStore(type);
        assertEquals(authority, stored.getCertificate("example.org.0"));
        assertEquals(authority, stored.getCertificate("federated.org.0"));
        assertEquals(authority, stored.getCertificate("other.org.0"));
        assertEquals(x509Svid.getPrivateKey(), stored.getKey(ENTRY_ALIAS, PRIVATE_KEY_PASSWORD.toCharArray()));
        assertEquals(4, stored.size());
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testStoreAuthorityEntry_serializationFailureDoesNotChangeLiveStore(KeyStoreType type) throws Exception {
        KeyStore keyStore = newTestKeyStore(type);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        keyStore.storeAuthorityEntry(authorityEntry("example.org.0", authority));
        keyStore.storeAuthorityEntry(authorityEntry("federated.org.0", authority));
        byte[] original = Files.readAllBytes(keyStoreFilePath);

        assertThrows(KeyStoreException.class, () -> keyStore.storeAuthorityEntry(
                authorityEntry("broken.org.0", new UnencodableCertificate(authority))));

        assertArrayEquals(original, Files.readAllBytes(keyStoreFilePath));
        // If the unencodable entry stayed in the live store, every later write would fail too.
        keyStore.storeAuthorityEntry(authorityEntry("other.org.0", authority));
        java.security.KeyStore stored = loadTestKeyStore(type);
        assertFalse(stored.containsAlias("broken.org.0"));
        assertEquals(authority, stored.getCertificate("example.org.0"));
        assertEquals(authority, stored.getCertificate("federated.org.0"));
        assertEquals(authority, stored.getCertificate("other.org.0"));
        assertEquals(3, stored.size());
    }

    @Test
    void testUpdates_readerNeverSeesAPartialKeyStore() throws Exception {
        // Atomic replacement of an existing file needs Linux and a file without group and other permissions.
        assumeTrue(System.getProperty("os.name").toLowerCase().startsWith("linux"));
        KeyStore keyStore = newTestKeyStore(KeyStoreType.PKCS12);
        X509Certificate authority = x509Bundle.getX509Authorities().iterator().next();
        keyStore.storeAuthorityEntry(authorityEntry("example.org.0", authority));
        Files.setPosixFilePermissions(keyStoreFilePath, PosixFilePermissions.fromString("rw-------"));
        List<Throwable> failures = Collections.synchronizedList(new ArrayList<>());
        AtomicBoolean running = new AtomicBoolean(true);
        Thread reader = new Thread(() -> {
            while (running.get()) {
                try {
                    loadTestKeyStore(KeyStoreType.PKCS12);
                } catch (Throwable t) {
                    failures.add(t);
                    return;
                }
            }
        });
        reader.start();
        try {
            for (int i = 0; i < 150 && failures.isEmpty(); i++) {
                keyStore.storeAuthorityEntry(authorityEntry("federated.org." + i, authority));
            }
        } finally {
            running.set(false);
            reader.join();
        }

        assertEquals(Collections.emptyList(), failures);
    }

    @Test
    void testNewKeyStore_removesStaleTemporaryFilesOfItsFile() throws Exception {
        keyStoreFilePath = tempDirectory.resolve("keystore");
        Path stale = Files.write(tempDirectory.resolve(".keystore.0123456789abcdef.tmp"), new byte[]{1});
        Path unrelated = Files.write(tempDirectory.resolve(".truststore.0123456789abcdef.tmp"), new byte[]{1});
        FileTime twoHoursAgo = FileTime.fromMillis(System.currentTimeMillis() - TimeUnit.HOURS.toMillis(2));
        Files.setLastModifiedTime(stale, twoHoursAgo);
        Files.setLastModifiedTime(unrelated, twoHoursAgo);

        KeyStore.builder().keyStoreFilePath(keyStoreFilePath).keyStoreType(KeyStoreType.PKCS12)
                .keyStorePassword(STORE_PASSWORD).build();

        assertFalse(Files.exists(stale));
        assertTrue(Files.exists(unrelated));
    }

    // Swaps the store file for a directory so opening it for writing fails, then puts the original file back.
    private void failWritesDuring(Runnable action) throws IOException {
        byte[] original = Files.readAllBytes(keyStoreFilePath);
        Files.delete(keyStoreFilePath);
        Files.createDirectory(keyStoreFilePath);
        try {
            action.run();
        } finally {
            Files.delete(keyStoreFilePath);
            Files.write(keyStoreFilePath, original);
        }
    }

    private PrivateKeyEntry privateKeyEntry(String alias) {
        return PrivateKeyEntry.builder().alias(alias).privateKey(x509Svid.getPrivateKey())
                .certificateChain(x509Svid.getChainArray()).password(PRIVATE_KEY_PASSWORD).build();
    }

    private KeyStore newTestKeyStore(KeyStoreType type) throws KeyStoreException {
        keyStoreFilePath = tempDirectory.resolve("truststore");
        return KeyStore.builder().keyStoreFilePath(keyStoreFilePath).keyStoreType(type)
                .keyStorePassword(STORE_PASSWORD).build();
    }

    private java.security.KeyStore loadTestKeyStore(KeyStoreType type) throws Exception {
        java.security.KeyStore stored = java.security.KeyStore.getInstance(type.value());
        try (InputStream input = Files.newInputStream(keyStoreFilePath)) {
            stored.load(input, STORE_PASSWORD.toCharArray());
        }
        return stored;
    }

    private AuthorityEntry authorityEntry(String alias, X509Certificate certificate) {
        return AuthorityEntry.builder().alias(alias).certificate(certificate).build();
    }

    @Test
    void testNewKeyStore_from_existing_file() throws UnrecoverableKeyException, CertificateException, NoSuchAlgorithmException, KeyStoreException, IOException {
        String fileName = RandomStringUtils.randomAlphabetic(10);
        keyStoreFilePath = Paths.get(fileName);

        KeyStoreType keyStoreType = KeyStoreType.getDefaultType();
        String keyStorePassword = RandomStringUtils.randomAscii(12);
        String privateKeyPassword = RandomStringUtils.randomAlphanumeric(12);

        KeyStore keyStore = KeyStore.builder()
                .keyStoreFilePath(keyStoreFilePath)
                .keyStoreType(keyStoreType)
                .keyStorePassword(keyStorePassword)
                .build();

        PrivateKeyEntry privateKeyEntry = PrivateKeyEntry.builder()
                .alias(ENTRY_ALIAS)
                .privateKey(x509Svid.getPrivateKey())
                .certificateChain(x509Svid.getChainArray())
                .password(privateKeyPassword)
                .build();

        keyStore.storePrivateKeyEntry(privateKeyEntry);

        // create a new KeyStore using the same file
        KeyStore.builder()
                .keyStoreFilePath(keyStoreFilePath)
                .keyStoreType(keyStoreType)
                .keyStorePassword(keyStorePassword)
                .build();
    }

    @Test
    void testNewKeyStore_nullKeyStorePath_throwsException() throws KeyStoreException {
        try {
            KeyStore.builder().build();
            fail("exception expected");
        } catch (NullPointerException e) {
            assertEquals("keyStoreFilePath must not be null", e.getMessage());
        }
    }

    @Test
    void testNewKeyStore_nullKeyStoreType_throwsException() throws KeyStoreException {
        try {
            KeyStore.builder()
                    .keyStoreFilePath(Paths.get("anypath"))
                    .build();
            fail("exception expected");
        } catch (NullPointerException e) {
            assertEquals("keyStoreType must not be null", e.getMessage());
        }
    }

    @Test
    void testNewKeyStore_nullKeyStorePassword_throwsException() throws KeyStoreException {
        try {
            KeyStore.builder()
                    .keyStoreFilePath(Paths.get("anypath"))
                    .keyStoreType(KeyStoreType.PKCS12)
                    .build();
            fail("exception expected: keyStorePassword cannot be blank");
        } catch (NullPointerException e) {
            assertEquals("keyStorePassword must not be null", e.getMessage());
        }
    }

    @Test
    void testNewKeyStore_emptyKeyStorePassword_throwsException() throws KeyStoreException {
        try {
            KeyStore.builder()
                    .keyStoreFilePath(Paths.get("anypath"))
                    .keyStoreType(KeyStoreType.PKCS12)
                    .keyStorePassword("")
                    .build();
            fail("exception expected: keyStorePassword cannot be blank");
        } catch (IllegalArgumentException e) {
            assertEquals("keyStorePassword cannot be blank", e.getMessage());
        }
    }

    @Test
    void testLoadKeyStore_invalidFile() throws IOException {
        File file = new File("test.txt");
        file.createNewFile();
        try {
            KeyStore.builder()
                    .keyStoreFilePath(file.toPath())
                    .keyStoreType(KeyStoreType.PKCS12)
                    .keyStorePassword("example")
                    .build();
        } catch (KeyStoreException e) {
            assertEquals("KeyStore cannot be opened", e.getMessage());
        } finally {
            file.delete();
        }
    }

    @AfterEach
    void tearDown() {
        deleteFile(keyStoreFilePath);
    }

    private void checkPrivateKeyEntry(Path keyStoreFilePath,
                                      String keyStorePassword,
                                      String privateKeyPassword,
                                      KeyStoreType keyStoreType,
                                      String alias)
            throws IOException, KeyStoreException, CertificateException, NoSuchAlgorithmException, UnrecoverableKeyException {

        java.security.KeyStore keyStore = java.security.KeyStore.getInstance(keyStoreType.value());

        keyStore.load(Files.newInputStream(keyStoreFilePath), keyStorePassword.toCharArray());
        Certificate[] chain = keyStore.getCertificateChain(alias);
        SpiffeId spiffeId = CertificateUtils.getSpiffeId((X509Certificate) chain[0]);
        PrivateKey privateKey = (PrivateKey) keyStore.getKey(alias, privateKeyPassword.toCharArray());

        assertEquals(1, chain.length);
        assertEquals("spiffe://example.org/workload-server", spiffeId.toString());
        assertNotNull(privateKey);
    }

    private void checkBundleEntries(Path keyStoreFilePath,
                                    String keyStorePassword,
                                    KeyStoreType keyStoreType,
                                    String alias)
            throws IOException, KeyStoreException, CertificateException, NoSuchAlgorithmException {

        java.security.KeyStore keyStore = java.security.KeyStore.getInstance(keyStoreType.value());
        keyStore.load(Files.newInputStream(keyStoreFilePath), keyStorePassword.toCharArray());
        Certificate certificate = keyStore.getCertificate(alias);
        assertNotNull(certificate);

        SpiffeId spiffeId = CertificateUtils.getSpiffeId((X509Certificate) certificate);
        assertEquals(SpiffeId.parse("spiffe://example.org"), spiffeId);
    }

    private void deleteFile(Path filePath) {
        try {
            Files.delete(filePath);
        } catch (Exception e) {
            // ignore
        }
    }
}
