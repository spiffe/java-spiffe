package io.spiffe.bundle.jwtbundle;

import com.nimbusds.jose.jwk.Curve;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.utils.TestUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyFactorySpi;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.KeySpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

// A Java runtime that can't build a valid key says nothing about the key, so JwtBundle rejects the set instead of
// skipping the key. Isolated because the test changes the security providers of the JVM.
@Isolated
class JwtBundleKeyProviderFailureTest {

    private static final TrustDomain TRUST_DOMAIN = TrustDomain.parse("example.org");

    private final Provider[] originalProviders = Security.getProviders();

    @TempDir
    Path tempDir;

    @AfterEach
    void restoreProviders() {
        Security.removeProvider(FailingProvider.NAME);
        for (int i = 0; i < originalProviders.length; i++) {
            Security.insertProviderAt(originalProviders[i], i + 1); // Does nothing if it is still installed.
        }
        assertArrayEquals(originalProviders, Security.getProviders());
    }

    @ParameterizedTest
    @CsvSource({"EC, false", "EC, true", "RSA, false", "RSA, true"})
    void missingAlgorithmRejectsTheSet(String algorithm, boolean withOtherKey) throws Exception {
        byte[] jwks = usableKeys(algorithm, withOtherKey);
        Path file = Files.write(tempDir.resolve("jwks.json"), jwks);
        removeKeyFactories(algorithm);

        assertCausedBy(NoSuchAlgorithmException.class,
                assertThrows(JwtBundleException.class, () -> JwtBundle.parse(TRUST_DOMAIN, jwks)));
        assertCausedBy(NoSuchAlgorithmException.class,
                assertThrows(JwtBundleException.class, () -> JwtBundle.load(TRUST_DOMAIN, file)));
    }

    @ParameterizedTest
    @MethodSource("providerFailures")
    void failingProviderRejectsTheSet(String algorithm, boolean withOtherKey, RuntimeException failure)
            throws Exception {
        byte[] jwks = usableKeys(algorithm, withOtherKey);
        Path file = Files.write(tempDir.resolve("jwks.json"), jwks);
        removeKeyFactories(algorithm);
        Security.addProvider(new FailingProvider(algorithm, failure));

        assertSame(failure,
                assertThrows(JwtBundleException.class, () -> JwtBundle.parse(TRUST_DOMAIN, jwks)).getCause());
        assertSame(failure,
                assertThrows(JwtBundleException.class, () -> JwtBundle.load(TRUST_DOMAIN, file)).getCause());
    }

    // These keys are judged without a provider, so a missing one for their type doesn't matter.
    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("keysJudgedWithoutProvider")
    void unusableKeyIsSkippedWithoutProviderForItsType(String algorithm, String kind, String unusableKey)
            throws Exception {
        Map<String, PublicKey> usableKey = algorithm.equals("EC")
                ? Collections.singletonMap("rsa", TestUtils.generateRSAKeyPair(2048).getPublic())
                : Collections.singletonMap("ec", TestUtils.generateECKeyPair(Curve.P_256).getPublic());
        JwtBundle usable = new JwtBundle(TRUST_DOMAIN, usableKey);
        String usableSet = new String(usable.marshal(), StandardCharsets.UTF_8);
        byte[] jwks = usableSet.replaceFirst("\\[", Matcher.quoteReplacement("[" + unusableKey + ","))
                .getBytes(StandardCharsets.UTF_8);
        Path file = Files.write(tempDir.resolve("jwks.json"), jwks);
        removeKeyFactories(algorithm);

        assertEquals(usable, JwtBundle.parse(TRUST_DOMAIN, jwks));
        assertEquals(usable, JwtBundle.load(TRUST_DOMAIN, file));
    }

    static Stream<Arguments> providerFailures() {
        return Stream.of("EC", "RSA").flatMap(algorithm -> Stream.of(false, true).flatMap(withOtherKey -> Stream.of(
                Arguments.of(algorithm, withOtherKey, new ProviderException("provider failure")),
                Arguments.of(algorithm, withOtherKey, new IllegalStateException("provider failure")),
                Arguments.of(algorithm, withOtherKey, new SecurityException("provider failure")))));
    }

    // All the unusable EC keys, and the RSA ones that don't need the provider to check their values.
    static Stream<Arguments> keysJudgedWithoutProvider() {
        return JwtBundleUnusableKeysTest.unusableKeysByKind().entrySet().stream()
                .filter(key -> key.getKey().startsWith("EC ") || key.getKey().startsWith("RSA "))
                .filter(key -> !key.getKey().equals("RSA empty n") && !key.getKey().equals("RSA exponent 1"))
                .map(key -> Arguments.of(key.getKey().split(" ")[0], key.getKey(), key.getValue()));
    }

    private static void assertCausedBy(Class<? extends Throwable> expected, Throwable e) {
        Throwable cause = e.getCause();
        while (cause != null && !expected.isInstance(cause)) {
            cause = cause.getCause();
        }
        assertTrue(cause != null, () -> "no " + expected.getSimpleName() + " in the causes of " + e);
    }

    private static byte[] usableKeys(String algorithm, boolean withOtherKey) throws JwtBundleException {
        Map<String, PublicKey> keys = new HashMap<>();
        if (withOtherKey || algorithm.equals("EC")) {
            keys.put("ec", TestUtils.generateECKeyPair(Curve.P_256).getPublic());
        }
        if (withOtherKey || algorithm.equals("RSA")) {
            keys.put("rsa", TestUtils.generateRSAKeyPair(2048).getPublic());
        }
        return new JwtBundle(TRUST_DOMAIN, keys).marshal();
    }

    private static void removeKeyFactories(String algorithm) {
        Arrays.stream(Security.getProviders("KeyFactory." + algorithm))
                .forEach(provider -> Security.removeProvider(provider.getName()));
    }

    private static final class FailingProvider extends Provider {

        private static final String NAME = "Failing";

        @SuppressWarnings("deprecation") // The replacement constructor needs Java 9.
        private FailingProvider(String algorithm, RuntimeException failure) {
            super(NAME, 1.0, "KeyFactory that always fails");
            putService(new Service(this, "KeyFactory", algorithm, FailingKeyFactory.class.getName(), null, null) {
                @Override
                public Object newInstance(Object constructorParameter) {
                    return new FailingKeyFactory(failure);
                }
            });
        }
    }

    private static final class FailingKeyFactory extends KeyFactorySpi {

        private final RuntimeException failure;

        private FailingKeyFactory(RuntimeException failure) {
            this.failure = failure;
        }

        @Override
        protected PublicKey engineGeneratePublic(KeySpec keySpec) {
            throw failure;
        }

        @Override
        protected PrivateKey engineGeneratePrivate(KeySpec keySpec) {
            throw failure;
        }

        @Override
        protected <T extends KeySpec> T engineGetKeySpec(Key key, Class<T> keySpec) {
            throw failure;
        }

        @Override
        protected Key engineTranslateKey(Key key) {
            throw failure;
        }
    }
}
