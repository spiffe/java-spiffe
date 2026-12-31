package io.spiffe.helper.keystore;

import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.exception.X509ContextException;
import io.spiffe.helper.exception.KeyStoreHelperException;
import io.spiffe.internal.CertificateUtils;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.utils.CertAndKeyPair;
import io.spiffe.utils.X509CertificateTestUtils;
import io.spiffe.workloadapi.Address;
import io.spiffe.workloadapi.Watcher;
import io.spiffe.workloadapi.WorkloadApiClient;
import io.spiffe.workloadapi.X509Context;
import org.apache.commons.lang3.RandomStringUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;
import uk.org.webcompere.systemstubs.environment.EnvironmentVariables;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Filter;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import java.util.logging.StreamHandler;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.withSettings;

class KeyStoreHelperTest {

    private WorkloadApiClient workloadApiClient;
    private WorkloadApiClient workloadApiClientErrorStub;
    private Path keyStoreFilePath;
    private Path trustStoreFilePath;

    @TempDir
    Path tempDirectory;

    @BeforeEach
    void setUp() {
        workloadApiClient = new WorkloadApiClientStub();
        workloadApiClientErrorStub = new WorkloadApiClientErrorStub();
    }

    @AfterEach
    void tearDown() {
        Thread.interrupted();
        deleteFile(keyStoreFilePath);
        deleteFile(trustStoreFilePath);
    }

    @Test
    void testNewHelper_certs_are_stored_successfully() throws SocketEndpointAddressException, UnrecoverableKeyException, CertificateException, NoSuchAlgorithmException, IOException, KeyStoreException {

        String keyStorefileName = RandomStringUtils.randomAlphabetic(10);
        keyStoreFilePath = Paths.get(keyStorefileName);

        String trustStoreFileName = RandomStringUtils.randomAlphabetic(10);
        trustStoreFilePath = Paths.get(trustStoreFileName);

        String trustStorePass = "truststore123";
        String keyStorePass = "keystore123";
        String keyPass = "keypass123";
        String alias = "other_alias";
        KeyStoreType keyStoreType = KeyStoreType.JKS;

        final KeyStoreHelper.KeyStoreOptions options = KeyStoreHelper.KeyStoreOptions
                .builder()
                .keyStoreType(keyStoreType)
                .keyStorePath(keyStoreFilePath)
                .keyStorePass(keyStorePass)
                .trustStorePath(trustStoreFilePath)
                .trustStorePass(trustStorePass)
                .keyPass(keyPass)
                .keyAlias(alias)
                .workloadApiClient(workloadApiClient)
                .build();

        // run KeyStoreHelper
        try (KeyStoreHelper keystoreHelper = KeyStoreHelper.create(options)) {
            keystoreHelper.run(false);
        } catch (KeyStoreHelperException e) {
            fail(e);
        }

        checkPrivateKeyEntry(keyStoreFilePath, keyStorePass, keyPass, keyStoreType, alias);
        String authority1Alias = "example.org.0";
        checkBundleEntries(trustStoreFilePath, trustStorePass, keyStoreType, authority1Alias);
    }

    @Test
    void testNewHelper_use_default_type_and_alias() throws KeyStoreException, SocketEndpointAddressException, UnrecoverableKeyException, CertificateException, NoSuchAlgorithmException, IOException {

        String keyStorefileName = RandomStringUtils.randomAlphabetic(10);
        keyStoreFilePath = Paths.get(keyStorefileName);

        String trustStoreFileName = RandomStringUtils.randomAlphabetic(10);
        trustStoreFilePath = Paths.get(trustStoreFileName);

        String trustStorePass = "truststore123";
        String keyStorePass = "keystore123";
        String keyPass = "keypass123";

        final KeyStoreHelper.KeyStoreOptions options = KeyStoreHelper.KeyStoreOptions
                .builder()
                .keyStorePath(keyStoreFilePath)
                .keyStorePass(keyStorePass)
                .trustStorePath(trustStoreFilePath)
                .trustStorePass(trustStorePass)
                .keyPass(keyPass)
                .workloadApiClient(workloadApiClient)
                .build();

        try (KeyStoreHelper keystoreHelper = KeyStoreHelper.create(options)) {
            keystoreHelper.run(false);
        } catch (KeyStoreHelperException e) {
            fail();
        }

        checkPrivateKeyEntry(keyStoreFilePath, keyStorePass, keyPass, KeyStoreType.getDefaultType(), KeyStoreHelper.DEFAULT_ALIAS);
        String authority1Alias = "example.org.0";
        checkBundleEntries(trustStoreFilePath, trustStorePass, KeyStoreType.getDefaultType(), authority1Alias);
    }

    @Test
    void testNewHelper_storesMultipleAuthoritiesForSameTrustDomain() throws Exception {
        String keyStorefileName = RandomStringUtils.randomAlphabetic(10);
        keyStoreFilePath = Paths.get(keyStorefileName);

        String trustStoreFileName = RandomStringUtils.randomAlphabetic(10);
        trustStoreFilePath = Paths.get(trustStoreFileName);

        String trustStorePass = "truststore123";
        String keyStorePass = "keystore123";
        String keyPass = "keypass123";
        KeyStoreType keyStoreType = KeyStoreType.JKS;

        Set<X509Certificate> authorities = new HashSet<>();
        authorities.add(X509CertificateTestUtils.createRootCA("CN=Root CA 1", "spiffe://example.org").getCertificate());
        authorities.add(X509CertificateTestUtils.createRootCA("CN=Root CA 2", "spiffe://example.org").getCertificate());

        WorkloadApiClient client = new WorkloadApiClientStub() {
            @Override
            public void watchX509Context(Watcher<X509Context> watcher) {
                X509Context context = fetchX509Context();
                X509Bundle bundle = new X509Bundle(TrustDomain.parse("example.org"), authorities);
                X509BundleSet bundleSet = X509BundleSet.of(Collections.singleton(bundle));
                watcher.onUpdate(X509Context.of(context.getX509Svids(), bundleSet));
            }
        };

        final KeyStoreHelper.KeyStoreOptions options = KeyStoreHelper.KeyStoreOptions
                .builder()
                .keyStoreType(keyStoreType)
                .keyStorePath(keyStoreFilePath)
                .keyStorePass(keyStorePass)
                .trustStorePath(trustStoreFilePath)
                .trustStorePass(trustStorePass)
                .keyPass(keyPass)
                .workloadApiClient(client)
                .build();

        try (KeyStoreHelper keystoreHelper = KeyStoreHelper.create(options)) {
            keystoreHelper.run(false);
        } catch (KeyStoreHelperException e) {
            fail(e);
        }

        KeyStore trustStore = java.security.KeyStore.getInstance(keyStoreType.value());
        try (InputStream trustStoreInputStream = Files.newInputStream(trustStoreFilePath)) {
            trustStore.load(trustStoreInputStream, trustStorePass.toCharArray());
        }

        Certificate authority1 = trustStore.getCertificate("example.org.0");
        Certificate authority2 = trustStore.getCertificate("example.org.1");
        assertNotNull(authority1);
        assertNotNull(authority2);
        assertEquals(2, trustStore.size());
        Set<X509Certificate> storedAuthorities = new HashSet<>();
        storedAuthorities.add((X509Certificate) authority1);
        storedAuthorities.add((X509Certificate) authority2);
        assertEquals(authorities, storedAuthorities);
    }

    @Test
    void testNewHelper_removesStaleAuthoritiesForSameTrustDomain() throws Exception {
        String keyStorefileName = RandomStringUtils.randomAlphabetic(10);
        keyStoreFilePath = Paths.get(keyStorefileName);

        String trustStoreFileName = RandomStringUtils.randomAlphabetic(10);
        trustStoreFilePath = Paths.get(trustStoreFileName);

        String trustStorePass = "truststore123";
        String keyStorePass = "keystore123";
        String keyPass = "keypass123";
        KeyStoreType keyStoreType = KeyStoreType.JKS;

        X509Certificate authority1 = X509CertificateTestUtils.createRootCA("CN=Root CA 1", "spiffe://example.org").getCertificate();
        X509Certificate authority2 = X509CertificateTestUtils.createRootCA("CN=Root CA 2", "spiffe://example.org").getCertificate();

        Set<X509Certificate> initialAuthorities = new HashSet<>();
        initialAuthorities.add(authority1);
        initialAuthorities.add(authority2);

        Set<X509Certificate> rotatedAuthorities = new HashSet<>();
        rotatedAuthorities.add(authority1);

        WorkloadApiClient client = new WorkloadApiClientStub() {
            @Override
            public void watchX509Context(Watcher<X509Context> watcher) {
                X509Context context = fetchX509Context();
                X509Bundle initialBundle = new X509Bundle(TrustDomain.parse("example.org"), initialAuthorities);
                watcher.onUpdate(X509Context.of(
                        context.getX509Svids(),
                        X509BundleSet.of(Collections.singleton(initialBundle))
                ));

                X509Bundle rotatedBundle = new X509Bundle(TrustDomain.parse("example.org"), rotatedAuthorities);
                watcher.onUpdate(X509Context.of(
                        context.getX509Svids(),
                        X509BundleSet.of(Collections.singleton(rotatedBundle))
                ));
            }
        };

        final KeyStoreHelper.KeyStoreOptions options = KeyStoreHelper.KeyStoreOptions
                .builder()
                .keyStoreType(keyStoreType)
                .keyStorePath(keyStoreFilePath)
                .keyStorePass(keyStorePass)
                .trustStorePath(trustStoreFilePath)
                .trustStorePass(trustStorePass)
                .keyPass(keyPass)
                .workloadApiClient(client)
                .build();

        try (KeyStoreHelper keystoreHelper = KeyStoreHelper.create(options)) {
            keystoreHelper.run(false);
        } catch (KeyStoreHelperException e) {
            fail(e);
        }

        KeyStore trustStore = java.security.KeyStore.getInstance(keyStoreType.value());
        try (InputStream trustStoreInputStream = Files.newInputStream(trustStoreFilePath)) {
            trustStore.load(trustStoreInputStream, trustStorePass.toCharArray());
        }

        assertEquals(authority1, trustStore.getCertificate("example.org.0"));
        assertNull(trustStore.getCertificate("example.org.1"));
        assertEquals(1, trustStore.size());
    }

    @ParameterizedTest
    @EnumSource(KeyStoreType.class)
    void testRun_replacesCompleteBundleSetWithOneWritePerUpdate(KeyStoreType type) throws Exception {
        keyStoreFilePath = tempDirectory.resolve("keystore");
        trustStoreFilePath = tempDirectory.resolve("truststore");
        String password = "truststore123";
        X509Context context = workloadApiClient.fetchX509Context();
        X509Bundle localBundle = context.getX509BundleSet().getBundleForTrustDomain(TrustDomain.parse("example.org"));
        X509Certificate federatedAuthority = X509CertificateTestUtils
                .createRootCA("CN=Federated CA", "spiffe://example.org.uk").getCertificate();
        X509Bundle federatedBundle = new X509Bundle(TrustDomain.parse("example.org.uk"),
                Collections.singleton(federatedAuthority));
        AtomicReference<X509BundleSet> bundles = new AtomicReference<>(
                X509BundleSet.of(Arrays.asList(localBundle, federatedBundle)));
        WorkloadApiClient client = new WorkloadApiClientStub() {
            @Override
            public void watchX509Context(Watcher<X509Context> watcher) {
                watcher.onUpdate(X509Context.of(context.getX509Svids(), bundles.get()));
            }
        };
        KeyStoreHelper.KeyStoreOptions options = KeyStoreHelper.KeyStoreOptions.builder()
                .keyStoreType(type).keyStorePath(keyStoreFilePath).keyStorePass(password)
                .trustStorePath(trustStoreFilePath).trustStorePass(password).keyPass(password)
                .workloadApiClient(client).build();

        try (MockedStatic<KeyStoreFileWriter> writes = mockStatic(KeyStoreFileWriter.class,
                withSettings().defaultAnswer(CALLS_REAL_METHODS).mockMaker("mock-maker-inline"));
             KeyStoreHelper helper = KeyStoreHelper.create(options)) {
            helper.run(false);
            KeyStore stored = loadTrustStore(type, password);
            assertEquals(localBundle.getX509Authorities().iterator().next(), stored.getCertificate("example.org.0"));
            assertEquals(federatedAuthority, stored.getCertificate("example.org.uk.0"));
            assertEquals(2, stored.size());
            writes.verify(() -> KeyStoreFileWriter.write(eq(trustStoreFilePath), any()), times(1));

            // Removing the shorter trust domain must preserve the longer trust domain's authorities.
            bundles.set(X509BundleSet.of(Collections.singleton(federatedBundle)));
            helper.run(false);
            stored = loadTrustStore(type, password);
            assertNull(stored.getCertificate("example.org.0"));
            assertEquals(federatedAuthority, stored.getCertificate("example.org.uk.0"));
            assertEquals(1, stored.size());
            writes.verify(() -> KeyStoreFileWriter.write(eq(trustStoreFilePath), any()), times(2));

            bundles.set(X509BundleSet.emptySet());
            helper.run(false);
            assertEquals(0, loadTrustStore(type, password).size());
            writes.verify(() -> KeyStoreFileWriter.write(eq(trustStoreFilePath), any()), times(3));
        }
    }

    private KeyStore loadTrustStore(KeyStoreType type, String password) throws Exception {
        KeyStore stored = KeyStore.getInstance(type.value());
        try (InputStream input = Files.newInputStream(trustStoreFilePath)) {
            stored.load(input, password.toCharArray());
        }
        return stored;
    }

    @Test
    void testCreateHelper_keyStore_trustStore_same_file_throwsException() throws SocketEndpointAddressException {

        String keyStorefileName = RandomStringUtils.randomAlphabetic(10);
        keyStoreFilePath = Paths.get(keyStorefileName);

        String trustStorePass = "truststore123";
        String keyStorePass = "keystore123";
        String keyPass = "keypass123";
        String alias = "other_alias";

        final KeyStoreHelper.KeyStoreOptions options = KeyStoreHelper.KeyStoreOptions
                .builder()
                .keyStorePath(keyStoreFilePath)
                .keyStorePass(keyStorePass)
                .trustStorePath(keyStoreFilePath)
                .trustStorePass(trustStorePass)
                .keyPass(keyPass)
                .keyAlias(alias)
                .workloadApiClient(workloadApiClient)
                .build();

        try {
            KeyStoreHelper.create(options);
            fail("expected exception: KeyStore and TrustStore should use different files");
        } catch (KeyStoreHelperException e) {
            assertEquals("KeyStore and TrustStore should use different files", e.getMessage());
        } catch (KeyStoreException e) {
            fail(e);
        }
    }

    @Test
    void testCreateHelper_keyStore_cannotStoreCerts() throws SocketEndpointAddressException {

        keyStoreFilePath = Paths.get("dummy://invalid");
        trustStoreFilePath = Paths.get("dummy://otherinvalid");

        String trustStorePass = "truststore123";
        String keyStorePass = "keystore123";
        String keyPass = "keypass123";
        String alias = "other_alias";

        final KeyStoreHelper.KeyStoreOptions options = KeyStoreHelper.KeyStoreOptions
                .builder()
                .keyStorePath(keyStoreFilePath)
                .keyStorePass(keyStorePass)
                .trustStorePath(trustStoreFilePath)
                .trustStorePass(trustStorePass)
                .keyPass(keyPass)
                .keyAlias(alias)
                .workloadApiClient(workloadApiClient)
                .build();

        try {
            KeyStoreHelper helper = KeyStoreHelper.create(options);
            helper.run(false);
            fail();
        } catch (KeyStoreHelperException e) {
            assertEquals("Error running KeyStoreHelper", e.getMessage());
            assertEquals("java.nio.file.NoSuchFileException: dummy:/invalid", e.getCause().getCause().getMessage());
        } catch (KeyStoreException e) {
            fail(e);
        }
    }

    @Test
    void testCreateKeyStoreHelper_createNewClient() throws Exception {
        new EnvironmentVariables(Address.SOCKET_ENV_VARIABLE, "unix:/tmp/test").execute(() -> {
            KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(null);
            try {
                KeyStoreHelper.create(options);
            } catch (KeyStoreHelperException e) {
                fail();
            }
        });
    }

    @Test
    void testCreateKeyStoreHelper_nullParameter() {
        try {
            KeyStoreHelper.create(null);
        } catch (NullPointerException e) {
            assertEquals("options must not be null", e.getMessage());
        } catch (SocketEndpointAddressException | KeyStoreHelperException | KeyStoreException e) {
            fail();
        }
    }

    @Test
    void testCreateKeyStoreHelper_cannotRunIfClosed() throws Exception {
        KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(workloadApiClient);
        try {
            KeyStoreHelper helper = KeyStoreHelper.create(options);
            helper.close();
            helper.run(true);
        } catch (IllegalStateException e) {
            assertEquals("KeyStoreHelper is closed", e.getMessage());
        } catch (KeyStoreHelperException e) {
            fail();
        }
    }

    @Test
    void testCreateKeyStoreHelper_throwsExceptionWhenNoUpdateCanBeFetched() throws Exception {
        KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(workloadApiClientErrorStub);
        try {
            KeyStoreHelper helper = KeyStoreHelper.create(options);
            helper.run(false);
            fail();
        } catch (KeyStoreHelperException e) {
            assertEquals("Error running KeyStoreHelper", e.getMessage());
        }
    }

    @Test
    void testRun_errorReportedAsynchronously_throwsException() throws Exception {
        KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(newAsyncErrorClient());
        try (KeyStoreHelper helper = KeyStoreHelper.create(options)) {
            helper.run(false);
            fail();
        } catch (KeyStoreHelperException e) {
            assertEquals("Error running KeyStoreHelper", e.getMessage());
            assertEquals("Testing exception", e.getCause().getCause().getMessage());
        }
    }

    @Test
    void testRun_keepRunning_errorReportedAsynchronously_throwsException() throws Exception {
        KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(newAsyncErrorClient());
        try (KeyStoreHelper helper = KeyStoreHelper.create(options)) {
            helper.run(true);
            fail();
        } catch (KeyStoreHelperException e) {
            assertEquals("Error running KeyStoreHelper", e.getMessage());
            assertEquals("Testing exception", e.getCause().getCause().getMessage());
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void testRun_throwingLogging_storesTheUpdateAndCloses(boolean fromFilter) throws Exception {
        KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(workloadApiClient);

        runWithThrowingLogging(fromFilter, () -> {
            try (KeyStoreHelper helper = KeyStoreHelper.create(options)) {
                helper.run(false);
            }
        });

        checkPrivateKeyEntry(keyStoreFilePath, "keystore123", "keypass123", KeyStoreType.getDefaultType(), "other_alias");
        assertFalse(Thread.currentThread().isInterrupted());
    }

    @Test
    void testRun_interruptedLogging_storesTheUpdateAndKeepsTheInterruptStatus() throws Exception {
        KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(workloadApiClient);

        runWithThrowingLogging(false, new InterruptedException(), () -> {
            try (KeyStoreHelper helper = KeyStoreHelper.create(options)) {
                helper.run(false);
            }
        });

        assertTrue(Thread.interrupted(), "interrupt status lost");
        checkPrivateKeyEntry(keyStoreFilePath, "keystore123", "keypass123", KeyStoreType.getDefaultType(), "other_alias");
    }

    // A log handler interrupts the watch's thread, and the next update runs on the same thread. Writing through a stream
    // only fails this test on Java 8: recent versions ignore interrupts there.
    @Test
    void testRun_interruptedLogging_storesTheNextUpdate() throws Exception {
        X509Context first = workloadApiClient.fetchX509Context();
        X509Context second = newX509Context(2);
        KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(new WorkloadApiClientStub() {
            @Override
            public void watchX509Context(Watcher<X509Context> watcher) {
                watcher.onUpdate(first);
                watcher.onUpdate(second);
            }
        });

        runWithThrowingLogging(false, new InterruptedException(), () -> {
            try (KeyStoreHelper helper = KeyStoreHelper.create(options)) {
                helper.run(false);
            }
        });

        assertTrue(Thread.interrupted(), "interrupt status lost");
        assertStored(second, second);
        // A restarted helper can load the files.
        KeyStoreHelper.create(options).close();
    }

    // The key store is written first, so the trust store isn't written when that fails.
    @Test
    void testRun_failedKeyStoreWrite_keepsBothStoresUntilTheNextUpdate() throws Exception {
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        FailedWrite result = runWithFailedWrite(fileSystem, new FaultyFileSystem(), fileSystem);

        assertArrayEquals(result.keyStoreBefore, result.keyStoreAfter);
        assertArrayEquals(result.trustStoreBefore, result.trustStoreAfter);
    }

    // The key store is already written by then, so the files hold different updates until the next one.
    @Test
    void testRun_failedTrustStoreWrite_keepsTheTrustStoreUntilTheNextUpdate() throws Exception {
        FaultyFileSystem fileSystem = new FaultyFileSystem();
        FailedWrite result = runWithFailedWrite(new FaultyFileSystem(), fileSystem, fileSystem);

        assertArrayEquals(result.keyStoreFailedUpdate.getEncoded(), result.keyStoreCertificateAfter.getEncoded());
        assertArrayEquals(result.trustStoreBefore, result.trustStoreAfter);
    }

    // Runs a helper that stores an update, has no space for the next one and gets another one once there is space.
    // Checks how the failure is reported, and that the last update is stored in both files.
    private FailedWrite runWithFailedWrite(FaultyFileSystem keyStoreFileSystem, FaultyFileSystem trustStoreFileSystem,
                                           FaultyFileSystem fullFileSystem) throws Exception {
        keyStoreFilePath = tempDirectory.resolve("keystore");
        trustStoreFilePath = tempDirectory.resolve("truststore");
        Path limited = fullFileSystem == keyStoreFileSystem ? keyStoreFilePath : trustStoreFilePath;
        X509Context first = workloadApiClient.fetchX509Context();
        X509Context rejected = newX509Context(2);
        X509Context last = newX509Context(3);
        FailedWrite result = new FailedWrite();
        AtomicReference<Watcher<X509Context>> watch = new AtomicReference<>();
        WorkloadApiClient client = new WorkloadApiClientStub() {
            @Override
            public void watchX509Context(Watcher<X509Context> watcher) {
                watch.set(watcher);
                watcher.onUpdate(first);
                try {
                    result.keyStoreBefore = Files.readAllBytes(keyStoreFilePath);
                    result.trustStoreBefore = Files.readAllBytes(trustStoreFilePath);
                    fullFileSystem.limitFileSize(Files.size(limited));
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
                watcher.onUpdate(rejected);
            }
        };
        KeyStoreHelper.KeyStoreOptions options = KeyStoreHelper.KeyStoreOptions.builder()
                .keyStorePath(keyStoreFileSystem.wrap(keyStoreFilePath)).keyStorePass("keystore123")
                .trustStorePath(trustStoreFileSystem.wrap(trustStoreFilePath)).trustStorePass("truststore123")
                .keyPass("keypass123").workloadApiClient(client).build();
        List<LogRecord> severe = new ArrayList<>();
        Logger logger = Logger.getLogger(KeyStoreHelper.class.getName());
        logger.setFilter(record -> {
            if (record.getLevel() == Level.SEVERE) {
                severe.add(record);
            }
            return true;
        });

        try (KeyStoreHelper helper = KeyStoreHelper.create(options)) {
            KeyStoreHelperException thrown = assertThrows(KeyStoreHelperException.class, () -> helper.run(true));

            Throwable writeError = thrown.getCause().getCause();
            assertInstanceOf(KeyStoreException.class, writeError);
            assertEquals("No space left on device", writeError.getCause().getMessage());
            assertEquals(1, severe.size());
            assertEquals(writeError.getMessage(), severe.get(0).getMessage());
            result.keyStoreAfter = Files.readAllBytes(keyStoreFilePath);
            result.trustStoreAfter = Files.readAllBytes(trustStoreFilePath);
            result.keyStoreFailedUpdate = rejected.getDefaultSvid().getChainArray()[0];
            // Only loads when the file isn't cut off.
            result.keyStoreCertificateAfter = load(keyStoreFilePath, "keystore123").getCertificate("spiffe");

            // The watch is still open after run has failed.
            fullFileSystem.removeLimit();
            watch.get().onUpdate(last);
            assertStored(last, last);
            assertEquals(1, severe.size());
        } finally {
            logger.setFilter(null);
        }
        return result;
    }

    // The thread that writes a file can't be created, here because of a thread local of the thread that delivers the
    // update. Nothing has been written then, and run has to fail instead of waiting forever.
    @ParameterizedTest
    @ValueSource(classes = {SecurityException.class, OutOfMemoryError.class})
    void testRun_noThreadToWrite_failsAndKeepsBothStoresUntilTheNextUpdate(Class<? extends Throwable> type)
            throws Exception {
        Throwable failure = type.getConstructor(String.class).newInstance("no thread");
        InheritableThreadLocal<Boolean> rejectThreads = new InheritableThreadLocal<Boolean>() {
            @Override
            protected Boolean childValue(Boolean parentValue) {
                throw KeyStoreHelperTest.<RuntimeException>unchecked(failure);
            }
        };
        X509Context last = newX509Context(2);
        FailedWrite result = new FailedWrite();
        AtomicReference<Watcher<X509Context>> watch = new AtomicReference<>();
        KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(new WorkloadApiClientStub() {
            @Override
            public void watchX509Context(Watcher<X509Context> watcher) {
                watch.set(watcher);
                Thread callbacks = new Thread(() -> {
                    watcher.onUpdate(fetchX509Context());
                    try {
                        result.keyStoreBefore = Files.readAllBytes(keyStoreFilePath);
                        result.trustStoreBefore = Files.readAllBytes(trustStoreFilePath);
                    } catch (IOException e) {
                        throw new IllegalStateException(e);
                    }
                    rejectThreads.set(true);
                    watcher.onUpdate(last);
                });
                callbacks.setDaemon(true);
                callbacks.start();
            }
        });

        try (KeyStoreHelper helper = KeyStoreHelper.create(options)) {
            KeyStoreHelperException thrown = assertTimeoutPreemptively(Duration.ofSeconds(5),
                    () -> assertThrows(KeyStoreHelperException.class, () -> helper.run(true)));

            Throwable writeError = thrown.getCause().getCause();
            assertInstanceOf(KeyStoreException.class, writeError);
            assertInstanceOf(IOException.class, writeError.getCause());
            assertSame(failure, writeError.getCause().getCause());
            assertArrayEquals(result.keyStoreBefore, Files.readAllBytes(keyStoreFilePath));
            assertArrayEquals(result.trustStoreBefore, Files.readAllBytes(trustStoreFilePath));

            watch.get().onUpdate(last);
            assertStored(last, last);
        }
    }

    private static final class FailedWrite {
        private byte[] keyStoreBefore;
        private byte[] trustStoreBefore;
        private byte[] keyStoreAfter;
        private byte[] trustStoreAfter;
        private Certificate keyStoreFailedUpdate;
        private Certificate keyStoreCertificateAfter;
    }

    private void assertStored(X509Context identity, X509Context trust) throws Exception {
        KeyStore keyStore = load(keyStoreFilePath, "keystore123");
        String alias = Collections.list(keyStore.aliases()).get(0);
        assertArrayEquals(identity.getDefaultSvid().getChainArray(), keyStore.getCertificateChain(alias));

        KeyStore trustStore = load(trustStoreFilePath, "truststore123");
        Set<Certificate> authorities = new HashSet<>();
        for (String authority : Collections.list(trustStore.aliases())) {
            authorities.add(trustStore.getCertificate(authority));
        }
        assertEquals(trust.getX509BundleSet().getBundleForTrustDomain(TrustDomain.parse("example.org")).getX509Authorities(),
                authorities);
    }

    private static KeyStore load(Path path, String password) throws Exception {
        KeyStore keyStore = KeyStore.getInstance(KeyStoreType.getDefaultType().value());
        try (InputStream input = Files.newInputStream(path)) {
            keyStore.load(input, password.toCharArray());
        }
        return keyStore;
    }

    // An SVID with intermediates and a bundle with several authorities: the stores grow with the size.
    private static X509Context newX509Context(int size) throws Exception {
        Set<X509Certificate> authorities = new HashSet<>();
        CertAndKeyPair issuer = null;
        for (int i = 0; i < size; i++) {
            issuer = X509CertificateTestUtils.createRootCA("CN=Root CA " + i, "spiffe://example.org");
            authorities.add(issuer.getCertificate());
        }
        ByteArrayOutputStream chain = new ByteArrayOutputStream();
        String issuerSubject = "CN=Root CA " + (size - 1);
        List<X509Certificate> certificates = new ArrayList<>();
        for (int i = 0; i < size; i++) {
            String subject = "CN=Intermediate " + i;
            issuer = X509CertificateTestUtils.createCertificate(subject, issuerSubject, "spiffe://example.org", issuer, true);
            certificates.add(0, issuer.getCertificate());
            issuerSubject = subject;
        }
        CertAndKeyPair leaf = X509CertificateTestUtils.createCertificate(
                "CN=Workload", issuerSubject, "spiffe://example.org/workload-server", issuer, false);
        certificates.add(0, leaf.getCertificate());
        for (X509Certificate certificate : certificates) {
            chain.write(certificate.getEncoded());
        }
        X509Svid svid = X509Svid.parseRaw(chain.toByteArray(), leaf.getKeyPair().getPrivate().getEncoded());
        return X509Context.of(Collections.singletonList(svid),
                X509BundleSet.of(Collections.singleton(new X509Bundle(TrustDomain.parse("example.org"), authorities))));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void testRun_throwingLogging_reportsTheWatchError(boolean fromFilter) throws Exception {
        KeyStoreHelper.KeyStoreOptions options = getKeyStoreValidOptions(newAsyncErrorClient());

        runWithThrowingLogging(fromFilter, () -> {
            try (KeyStoreHelper helper = KeyStoreHelper.create(options)) {
                KeyStoreHelperException e = assertTimeoutPreemptively(Duration.ofSeconds(5),
                        () -> assertThrows(KeyStoreHelperException.class, () -> helper.run(true)));
                assertEquals("Testing exception", e.getCause().getCause().getMessage());
            }
        });
    }

    // Runs the code while every log call of KeyStoreHelper throws: an unchecked exception from a filter, or a checked
    // one from a handler, as Kotlin or Scala code can.
    private static void runWithThrowingLogging(boolean fromFilter, Executable code) {
        runWithThrowingLogging(fromFilter,
                fromFilter ? new IllegalStateException("logging failed") : new IOException("logging failed"), code);
    }

    private static void runWithThrowingLogging(boolean fromFilter, Exception exception, Executable code) {
        Logger logger = Logger.getLogger(KeyStoreHelper.class.getName());
        AtomicInteger thrown = new AtomicInteger();
        Filter filter = record -> {
            thrown.incrementAndGet();
            throw KeyStoreHelperTest.<RuntimeException>unchecked(exception);
        };
        // A handler throws from its own filter when publish checks it.
        Handler handler = new StreamHandler(new ByteArrayOutputStream(), new SimpleFormatter());
        handler.setFilter(filter);
        if (fromFilter) {
            logger.setFilter(filter);
        } else {
            logger.addHandler(handler);
        }
        try {
            assertDoesNotThrow(code);
        } finally {
            logger.setFilter(null);
            logger.removeHandler(handler);
        }
        assertTrue(thrown.get() > 0, "nothing was logged");
    }

    @SuppressWarnings("unchecked")
    private static <E extends Throwable> E unchecked(Throwable t) throws E {
        throw (E) t;
    }

    @Test
    void keyStoreHelperOptions_allNull() {
        try {
            KeyStoreHelper.KeyStoreOptions.builder().build();
        } catch (NullPointerException e) {
            assertEquals("keyStorePath must not be null", e.getMessage());
        }
    }

    @Test
    void keyStoreHelperOptions_trustStorePathNull() {
        try {
            KeyStoreHelper.KeyStoreOptions
                    .builder()
                    .keyStorePath(Paths.get("test"))
                    .build();
        } catch (NullPointerException e) {
            assertEquals("trustStorePath must not be null", e.getMessage());
        }
    }

    @Test
    void keyStoreHelperOptions_keyStorePassNull() {
        try {
            KeyStoreHelper.KeyStoreOptions
                    .builder()
                    .keyStorePath(Paths.get("test"))
                    .trustStorePath(Paths.get("example"))
                    .build();
        } catch (NullPointerException e) {
            assertEquals("keyStorePass must not be null", e.getMessage());
        }
    }

    @Test
    void keyStoreHelperOptions_trustStorePassNull() {
        try {
            KeyStoreHelper.KeyStoreOptions
                    .builder()
                    .keyStorePath(Paths.get("test"))
                    .trustStorePath(Paths.get("example"))
                    .keyStorePass("example1")
                    .build();
        } catch (NullPointerException e) {
            assertEquals("trustStorePass must not be null", e.getMessage());
        }
    }

    @Test
    void keyStoreHelperOptions_keyPassNull() {
        try {
            KeyStoreHelper.KeyStoreOptions
                    .builder()
                    .keyStorePath(Paths.get("test"))
                    .trustStorePath(Paths.get("example"))
                    .keyStorePass("example1")
                    .trustStorePass("example2")
                    .build();
        } catch (NullPointerException e) {
            assertEquals("keyPass must not be null", e.getMessage());
        }
    }


    // Reports the error from another thread, as the Workload API client does for watch errors.
    private static WorkloadApiClient newAsyncErrorClient() {
        return new WorkloadApiClientErrorStub() {
            @Override
            public void watchX509Context(Watcher<X509Context> watcher) {
                new Thread(() -> watcher.onError(new X509ContextException("Testing exception"))).start();
            }
        };
    }

    private KeyStoreHelper.KeyStoreOptions getKeyStoreValidOptions(WorkloadApiClient workloadApiClient) {
        String keyStorefileName = RandomStringUtils.randomAlphabetic(10);
        keyStoreFilePath = Paths.get(keyStorefileName);
        String trustStorefileName = RandomStringUtils.randomAlphabetic(10);
        trustStoreFilePath = Paths.get(trustStorefileName);

        String trustStorePass = "truststore123";
        String keyStorePass = "keystore123";
        String keyPass = "keypass123";
        String alias = "other_alias";

        KeyStoreHelper.KeyStoreOptions.Builder options = KeyStoreHelper.KeyStoreOptions
                .builder()
                .keyStorePath(keyStoreFilePath)
                .keyStorePass(keyStorePass)
                .trustStorePath(trustStoreFilePath)
                .trustStorePass(trustStorePass)
                .keyPass(keyPass)
                .keyAlias(alias);

        if (workloadApiClient != null) {
            options.workloadApiClient(workloadApiClient);
        }

        return options.build();
    }


    private void checkPrivateKeyEntry(Path keyStoreFilePath,
                                      String keyStorePassword,
                                      String privateKeyPassword,
                                      KeyStoreType keyStoreType,
                                      String alias)
            throws IOException, KeyStoreException, CertificateException, NoSuchAlgorithmException, UnrecoverableKeyException {

        KeyStore keyStore = java.security.KeyStore.getInstance(keyStoreType.value());

        try (InputStream keyStoreInputStream = Files.newInputStream(keyStoreFilePath)) {
            keyStore.load(keyStoreInputStream, keyStorePassword.toCharArray());
        }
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

        KeyStore keyStore = java.security.KeyStore.getInstance(keyStoreType.value());
        try (InputStream keyStoreInputStream = Files.newInputStream(keyStoreFilePath)) {
            keyStore.load(keyStoreInputStream, keyStorePassword.toCharArray());
        }
        Certificate certificate = keyStore.getCertificate(alias);
        assertNotNull(certificate);

        SpiffeId spiffeId = CertificateUtils.getSpiffeId((X509Certificate) certificate);
        assertEquals(SpiffeId.parse("spiffe://example.org"), spiffeId);
    }

    private void deleteFile(Path file) {
        try {
            Files.delete(file);
        } catch (Exception e) {
            //ignore
        }
    }
}
