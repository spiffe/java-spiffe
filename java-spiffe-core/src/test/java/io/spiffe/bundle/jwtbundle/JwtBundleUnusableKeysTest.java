package io.spiffe.bundle.jwtbundle;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.utils.TestUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECFieldFp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Filter;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

// JwtBundle skips the keys of a JWK Set that it can't use, and still rejects a set that is malformed or that has a
// usable key without a key ID. Every case runs through parse and load.
class JwtBundleUnusableKeysTest {

    private static final TrustDomain TRUST_DOMAIN = TrustDomain.parse("example.org");

    private static final PublicKey EC_KEY = TestUtils.generateECKeyPair(Curve.P_256).getPublic();
    private static final PublicKey RSA_KEY = TestUtils.generateRSAKeyPair(2048).getPublic();
    private static final String EC_JWK = ecJwk("ec");
    private static final String RSA_JWK = new RSAKey.Builder((RSAPublicKey) RSA_KEY).keyID("rsa").build().toJSONString();

    private static final BigInteger P256_PRIME =
            ((ECFieldFp) Curve.P_256.toECParameterSpec().getCurve().getField()).getP();

    @TempDir
    Path tempDir;

    private final Logger logger = Logger.getLogger(JwtBundle.class.getName());
    private final List<String> logLines = new ArrayList<>();
    private Runnable onPublish = () -> {
    };
    private final Filter originalFilter = logger.getFilter();
    private final Handler logHandler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            onPublish.run();
            logLines.add(record.getLevel() + " " + record.getMessage());
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    };

    @BeforeEach
    void captureLog() {
        logHandler.setLevel(Level.ALL);
        logger.addHandler(logHandler);
    }

    @AfterEach
    void releaseLog() {
        logger.removeHandler(logHandler);
        logger.setFilter(originalFilter);
    }

    enum Reader {
        PARSE,
        LOAD
    }

    enum FailingLogPart {
        FILTER,
        HANDLER
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("unusableKeys")
    void unusableKeyNextToUsableKeysIsSkipped(Reader reader, String kind, String unusableKey) throws Exception {
        JwtBundle bundle = read(reader, jwks(EC_JWK, unusableKey, RSA_JWK));

        assertEquals(usableAuthorities(), bundle.getJwtAuthorities());
        assertEquals(Collections.singletonList(skipped(1)), logLines);
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("unusableKeys")
    void setWithOnlyAnUnusableKeyHasNoAuthorities(Reader reader, String kind, String unusableKey) throws Exception {
        JwtBundle bundle = read(reader, jwks(unusableKey));

        assertEquals(new JwtBundle(TRUST_DOMAIN), bundle);
        assertEquals(Collections.singletonList(skipped(1)), logLines);
    }

    @ParameterizedTest
    @EnumSource(Reader.class)
    void allSkippedKeysAreReportedInOneLogLine(Reader reader) throws Exception {
        List<String> keys = new ArrayList<>(unusableKeysByKind().values());
        int unusable = keys.size();
        keys.add(EC_JWK);
        keys.add(0, RSA_JWK);

        JwtBundle bundle = read(reader, jwks(keys.toArray(new String[0])));

        assertEquals(usableAuthorities(), bundle.getJwtAuthorities());
        assertEquals(Collections.singletonList(skipped(unusable)), logLines);
    }

    @ParameterizedTest
    @CsvSource({"PARSE, FILTER", "PARSE, HANDLER", "LOAD, FILTER", "LOAD, HANDLER"})
    void exceptionFromLoggingIsContained(Reader reader, FailingLogPart failing) throws Exception {
        AtomicInteger calls = new AtomicInteger();
        failWith(failing, () -> {
            calls.incrementAndGet();
            throw new IllegalStateException("logging failure");
        });

        JwtBundle bundle = read(reader, jwks(EC_JWK, unusableKeysByKind().get("EC unknown curve"), RSA_JWK));

        assertEquals(usableAuthorities(), bundle.getJwtAuthorities());
        assertEquals(1, calls.get());
    }

    @ParameterizedTest
    @CsvSource({"PARSE, FILTER", "PARSE, HANDLER", "LOAD, FILTER", "LOAD, HANDLER"})
    void errorFromLoggingPropagates(Reader reader, FailingLogPart failing) {
        failWith(failing, () -> {
            throw new AssertionError("logging error");
        });

        AssertionError e = assertThrows(AssertionError.class,
                () -> read(reader, jwks(unusableKeysByKind().get("EC unknown curve"))));

        assertEquals("logging error", e.getMessage());
    }

    @ParameterizedTest
    @EnumSource(Reader.class)
    void unusableKeyDoesNotReplaceUsableKeyWithTheSameKeyId(Reader reader) throws Exception {
        String unusableKey = "{\"kty\":\"EC\",\"crv\":\"P-999\",\"kid\":\"ec\",\"x\":\"AQ\",\"y\":\"AQ\"}";

        JwtBundle bundle = read(reader, jwks(unusableKey, EC_JWK, unusableKey));

        assertEquals(Collections.singletonMap("ec", EC_KEY), bundle.getJwtAuthorities());
    }

    @ParameterizedTest
    @EnumSource(Reader.class)
    void emptySetHasNoAuthoritiesAndIsNotLogged(Reader reader) throws Exception {
        assertEquals(new JwtBundle(TRUST_DOMAIN), read(reader, jwks()));
        assertEquals(Collections.emptyList(), logLines);
    }

    @ParameterizedTest
    @EnumSource(Reader.class)
    void setWithOnlyUsableKeysIsNotLogged(Reader reader) throws Exception {
        assertEquals(usableAuthorities(), read(reader, jwks(EC_JWK, RSA_JWK)).getJwtAuthorities());
        assertEquals(Collections.emptyList(), logLines);
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("malformedSets")
    void malformedSetIsRejected(Reader reader, String kind, String jwks) {
        JwtBundleException e = assertThrows(JwtBundleException.class, () -> read(reader, jwks));

        String expected = reader == Reader.PARSE
                ? "Could not parse bundle from bytes"
                : "Could not load bundle from file: " + bundlePath();
        assertEquals(expected, e.getMessage());
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("usableKeysWithoutKeyId")
    void usableKeyWithoutKeyIdRejectsTheSet(Reader reader, String kind, String key) {
        String unusableKey = unusableKeysByKind().get("EC unknown curve");

        JwtBundleException e = assertThrows(JwtBundleException.class,
                () -> read(reader, jwks(EC_JWK, unusableKey, key)));

        assertEquals("Error adding authority of JWKS: keyID cannot be empty", e.getMessage());
    }

    static Stream<Arguments> unusableKeys() {
        return forEachReader(unusableKeysByKind());
    }

    static Stream<Arguments> malformedSets() {
        Map<String, String> sets = new LinkedHashMap<>();
        sets.put("empty document", "");
        sets.put("not JSON", "invalid json");
        sets.put("truncated", "{\"keys\":[" + EC_JWK);
        sets.put("null", "null");
        sets.put("no keys", "{}");
        sets.put("keys is null", "{\"keys\":null}");
        sets.put("keys is an object", "{\"keys\":" + EC_JWK + "}");
        sets.put("keys is a string", "{\"keys\":\"\"}");
        sets.put("nested too deeply", jwks(EC_JWK, repeat("[", 100_000) + repeat("]", 100_000)));
        for (String entry : Arrays.asList("null", "1", "\"key\"", "[]")) {
            sets.put("only the entry " + entry, jwks(entry));
            sets.put("usable key before the entry " + entry, jwks(EC_JWK, entry));
            sets.put("usable key after the entry " + entry, jwks(entry, EC_JWK));
        }
        return forEachReader(sets);
    }

    static Stream<Arguments> usableKeysWithoutKeyId() {
        Map<String, String> keys = new LinkedHashMap<>();
        keys.put("no kid", ecJwk(null));
        keys.put("null kid", EC_JWK.replace("\"kid\":\"ec\"", "\"kid\":null"));
        keys.put("empty kid", ecJwk(""));
        keys.put("blank kid", ecJwk("  "));
        return forEachReader(keys);
    }

    static Map<String, String> unusableKeysByKind() {
        ECKey ec = new ECKey.Builder(Curve.P_256, (ECPublicKey) EC_KEY).build();
        String x = ec.getX().toString();
        String y = ec.getY().toString();
        String n = Base64URL.encode(((RSAPublicKey) RSA_KEY).getModulus()).toString();

        Map<String, String> keys = new LinkedHashMap<>();
        keys.put("EC unknown curve", ecJwk("P-999", x, y));
        keys.put("EC curve of another key type", ecJwk("Ed25519", x, y));
        keys.put("EC point not on the curve", ecJwk("P-256", x, x));
        keys.put("EC point of another curve", ecJwk("P-384", x, y));
        keys.put("EC empty coordinate", ecJwk("P-256", "", y));
        // The curve equation holds modulo the field prime, so Nimbus accepts both of these points.
        keys.put("EC coordinate longer than the field", ecJwk("P-256", plusPrime(ec.getX()), y));
        keys.put("EC coordinate not below the field prime", ecJwkWithUnreducedCoordinate());
        keys.put("EC missing crv", "{\"kty\":\"EC\",\"kid\":\"bad\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}");
        keys.put("EC missing x", "{\"kty\":\"EC\",\"kid\":\"bad\",\"crv\":\"P-256\",\"y\":\"" + y + "\"}");
        keys.put("EC missing y", "{\"kty\":\"EC\",\"kid\":\"bad\",\"crv\":\"P-256\",\"x\":\"" + x + "\"}");
        keys.put("EC x not a string", "{\"kty\":\"EC\",\"kid\":\"bad\",\"crv\":\"P-256\",\"x\":1,\"y\":\"" + y + "\"}");
        keys.put("EC without kid", "{\"kty\":\"EC\",\"crv\":\"P-999\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}");
        keys.put("RSA missing n", "{\"kty\":\"RSA\",\"kid\":\"bad\",\"e\":\"AQAB\"}");
        keys.put("RSA missing e", "{\"kty\":\"RSA\",\"kid\":\"bad\",\"n\":\"" + n + "\"}");
        keys.put("RSA n not a string", "{\"kty\":\"RSA\",\"kid\":\"bad\",\"n\":1,\"e\":\"AQAB\"}");
        keys.put("RSA empty n", "{\"kty\":\"RSA\",\"kid\":\"bad\",\"n\":\"\",\"e\":\"AQAB\"}");
        keys.put("RSA exponent 1", "{\"kty\":\"RSA\",\"kid\":\"bad\",\"n\":\"" + n + "\",\"e\":\"AQ\"}");
        keys.put("RSA without kid", "{\"kty\":\"RSA\",\"n\":\"" + n + "\"}");
        keys.put("unknown kty", "{\"kty\":\"XX\",\"kid\":\"bad\"}");
        keys.put("OKP", "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"bad\",\"x\":\"" + x + "\"}");
        keys.put("OKP missing crv", "{\"kty\":\"OKP\",\"kid\":\"bad\",\"x\":\"" + x + "\"}");
        // Nimbus parses the key and its metadata together, so malformed metadata makes the key unusable.
        keys.put("kid not a string", EC_JWK.replace("\"kid\":\"ec\"", "\"kid\":1"));
        keys.put("use not a string", EC_JWK.replace("\"kid\":\"ec\"", "\"kid\":\"bad\",\"use\":1"));
        keys.put("missing kty", "{\"kid\":\"bad\"}");
        keys.put("kty not a string", "{\"kty\":1,\"kid\":\"bad\"}");
        return keys;
    }

    // The point of P-256 with the smallest x, written with x + p, which still fits in the 32 bytes of the field.
    private static String ecJwkWithUnreducedCoordinate() {
        BigInteger b = Curve.P_256.toECParameterSpec().getCurve().getB();
        BigInteger x = BigInteger.ZERO;
        BigInteger y;
        BigInteger ySquared;
        do {
            x = x.add(BigInteger.ONE);
            ySquared = x.pow(3).subtract(x.multiply(BigInteger.valueOf(3))).add(b).mod(P256_PRIME);
            y = ySquared.modPow(P256_PRIME.add(BigInteger.ONE).shiftRight(2), P256_PRIME);
        } while (!y.modPow(BigInteger.valueOf(2), P256_PRIME).equals(ySquared));
        return ecJwk("P-256", plusPrime(Base64URL.encode(x)), Base64URL.encode(y).toString());
    }

    private static String plusPrime(Base64URL coordinate) {
        return Base64URL.encode(coordinate.decodeToBigInteger().add(P256_PRIME)).toString();
    }

    private static String ecJwk(String curve, String x, String y) {
        return "{\"kty\":\"EC\",\"kid\":\"bad\",\"crv\":\"" + curve + "\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}";
    }

    private static String ecJwk(String keyId) {
        return new ECKey.Builder(Curve.P_256, (ECPublicKey) EC_KEY).keyID(keyId).build().toJSONString();
    }

    private static Map<String, PublicKey> usableAuthorities() {
        Map<String, PublicKey> authorities = new HashMap<>();
        authorities.put("ec", EC_KEY);
        authorities.put("rsa", RSA_KEY);
        return authorities;
    }

    private static String skipped(int count) {
        return "WARNING Skipped " + count + " unusable key(s) in the JWT bundle of trust domain example.org";
    }

    private static String jwks(String... keys) {
        return "{\"keys\":[" + String.join(",", keys) + "]}";
    }

    private static String repeat(String s, int count) {
        return String.join("", Collections.nCopies(count, s));
    }

    private static Stream<Arguments> forEachReader(Map<String, String> cases) {
        return Arrays.stream(Reader.values()).flatMap(reader ->
                cases.entrySet().stream().map(c -> Arguments.of(reader, c.getKey(), c.getValue())));
    }

    private void failWith(FailingLogPart failing, Runnable failure) {
        if (failing == FailingLogPart.HANDLER) {
            onPublish = failure;
            return;
        }
        logger.setFilter(record -> {
            failure.run();
            return true;
        });
    }

    private Path bundlePath() {
        return tempDir.resolve("jwks.json");
    }

    private JwtBundle read(Reader reader, String jwks) throws Exception {
        byte[] bytes = jwks.getBytes(StandardCharsets.UTF_8);
        if (reader == Reader.PARSE) {
            return JwtBundle.parse(TRUST_DOMAIN, bytes);
        }
        return JwtBundle.load(TRUST_DOMAIN, Files.write(bundlePath(), bytes));
    }
}
