package io.spiffe.svid.jwtsvid;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jwt.JWTClaimsSet;
import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.utils.TestUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.KeyPair;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static io.spiffe.svid.jwtsvid.JwtSvidParseInsecureTest.newJwtSvidInstance;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

class JwtSvidParseAndValidateTest {

    private static final String HS256TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImF1dGhvcml0eTEifQ." +
            "eyJzdWIiOiJzcGlmZmU6Ly90ZXN0LmRvbWFpbi9ob3N0IiwibmFtZSI6IkpvaG4gRG9lIiwiZXhwIjoxMjM0MzQzNTM0NTUsImlh" +
            "dCI6MTUxNjIzOTAyMiwiYXVkIjoiYXVkaWVuY2UifQ.wNm5pQGSLCw5N9ddgSF2hkgmQpGnG9le_gpiFmyBhao";

    @ParameterizedTest
    @MethodSource("provideSuccessScenarios")
    void parseAndValidateValidJwt(TestCase testCase) {
        try {
            String token = testCase.generateToken.get();
            JwtSvid jwtSvid = JwtSvid.parseAndValidate(token, testCase.jwtBundle, testCase.audience, testCase.hint);

            assertEquals(testCase.expectedJwtSvid.getSpiffeId(), jwtSvid.getSpiffeId());
            assertEquals(testCase.expectedJwtSvid.getAudience(), jwtSvid.getAudience());
            assertEquals(testCase.expectedJwtSvid.getHint(), jwtSvid.getHint());
            assertEquals(testCase.expectedJwtSvid.getExpiry().toInstant().getEpochSecond(), jwtSvid.getExpiry().toInstant().getEpochSecond());
            assertEquals(token, jwtSvid.getToken());
            assertEquals(token, jwtSvid.marshal());
        } catch (Exception e) {
            fail(e);
        }
    }

    @ParameterizedTest
    @MethodSource("provideFailureScenarios")
    void parseAndValidateInvalidJwt(TestCase testCase) {
        try {
            String token = testCase.generateToken.get();
            JwtSvid.parseAndValidate(token, testCase.jwtBundle, testCase.audience);
            fail("expected error: " + testCase.expectedException.getMessage());
        } catch (Exception e) {
            assertEquals(testCase.expectedException.getClass(), e.getClass());
            assertEquals(testCase.expectedException.getMessage(), e.getMessage());
        }
    }

    @Test
    void testParseAndValidate_nullToken_throwsNullPointerException() throws JwtSvidException, AuthorityNotFoundException, BundleNotFoundException {
        TrustDomain trustDomain = TrustDomain.parse("test.domain");
        JwtBundle jwtBundle = new JwtBundle(trustDomain);
        Set<String> audience = Collections.singleton("audience");

        try {
            JwtSvid.parseAndValidate(null, jwtBundle, audience);
        } catch (NullPointerException e) {
            assertEquals("token must not be null", e.getMessage());
        }
    }

    @Test
    void testParseAndValidate_emptyToken_throwsIllegalArgumentException() throws JwtSvidException, AuthorityNotFoundException, BundleNotFoundException {
        TrustDomain trustDomain = TrustDomain.parse("test.domain");
        JwtBundle jwtBundle = new JwtBundle(trustDomain);
        Set<String> audience = Collections.singleton("audience");

        try {
            JwtSvid.parseAndValidate("", jwtBundle, audience);
        } catch (IllegalArgumentException e) {
            assertEquals("token cannot be blank", e.getMessage());
        }
    }

    @Test
    void testParseAndValidate_nullBundle_throwsNullPointerException() throws JwtSvidException, AuthorityNotFoundException, BundleNotFoundException {
        Set<String> audience = Collections.singleton("audience");
        try {
            JwtSvid.parseAndValidate("token", null, audience);
        } catch (NullPointerException e) {
            assertEquals("jwtBundleSource must not be null", e.getMessage());
        }
    }

    @Test
    void testParseAndValidate_nullAudience_throwsNullPointerException() throws JwtSvidException, AuthorityNotFoundException, BundleNotFoundException {
        TrustDomain trustDomain = TrustDomain.parse("test.domain");
        JwtBundle jwtBundle = new JwtBundle(trustDomain);

        try {
            JwtSvid.parseAndValidate("token", jwtBundle, null);
        } catch (NullPointerException e) {
            assertEquals("audience must not be null", e.getMessage());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"SPIFFE", "Spiffe", "sPiFfE"})
    void parseAndValidate_subjectWithAsciiUppercaseOrMixedCaseScheme_isAccepted(String scheme) throws Exception {
        KeyPair key1 = TestUtils.generateECKeyPair(Curve.P_521);
        JwtBundle jwtBundle = new JwtBundle(TrustDomain.parse("test.domain"));
        jwtBundle.putJwtAuthority("authority1", key1.getPublic());
        Set<String> audience = Collections.singleton("audience");
        Date expiration = new Date(System.currentTimeMillis() + 3600000);
        String token = TestUtils.generateToken(
                TestUtils.buildJWTClaimSet(audience, scheme + "://test.domain/host", expiration), key1, "authority1");

        JwtSvid jwtSvid = JwtSvid.parseAndValidate(token, jwtBundle, audience);

        assertEquals(SpiffeId.parse("spiffe://test.domain/host"), jwtSvid.getSpiffeId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"\u017Fpiffe", "sp\u0130ffe", "sp\u0131ffe", "\u017FP\u0130FFE"})
    void parseAndValidate_subjectWithNonAsciiLookAlikeScheme_throwsJwtSvidException(String scheme) {
        KeyPair key1 = TestUtils.generateECKeyPair(Curve.P_521);
        JwtBundle jwtBundle = new JwtBundle(TrustDomain.parse("test.domain"));
        jwtBundle.putJwtAuthority("authority1", key1.getPublic());
        Set<String> audience = Collections.singleton("audience");
        Date expiration = new Date(System.currentTimeMillis() + 3600000);
        String subject = scheme + "://test.domain/host";
        String token = TestUtils.generateToken(TestUtils.buildJWTClaimSet(audience, subject, expiration), key1, "authority1");

        JwtSvidException e = assertThrows(JwtSvidException.class, () -> JwtSvid.parseAndValidate(token, jwtBundle, audience));

        assertEquals("Subject " + subject + " cannot be parsed as a SPIFFE ID", e.getMessage());
    }

    static Stream<Arguments> provideSuccessScenarios() {
        KeyPair key1 = TestUtils.generateECKeyPair(Curve.P_521);
        KeyPair key2 = TestUtils.generateECKeyPair(Curve.P_521);
        KeyPair key3 = TestUtils.generateRSAKeyPair(2048);

        TrustDomain trustDomain = TrustDomain.parse("test.domain");
        JwtBundle jwtBundle = new JwtBundle(trustDomain);
        jwtBundle.putJwtAuthority("authority1", key1.getPublic());
        jwtBundle.putJwtAuthority("authority2", key2.getPublic());
        jwtBundle.putJwtAuthority("authority3", key3.getPublic());

        SpiffeId spiffeId = trustDomain.newSpiffeId("host");
        Date issuedAt = new Date();
        Date expiration = new Date(System.currentTimeMillis() +  (60 * 60 * 1000));
        Set<String> audience = new HashSet<String>() {{add("audience1"); add("audience2");}};

        JWTClaimsSet claims = TestUtils.buildJWTClaimSet(audience, spiffeId.toString(), expiration);
        // 'nbf' is a NumericDate in seconds: the current second has been reached when the test runs
        Date notBefore = new Date((System.currentTimeMillis() / 1000) * 1000);
        JWTClaimsSet claimsWithNotBefore = new JWTClaimsSet.Builder(claims).notBeforeTime(notBefore).build();
        // a few seconds ahead, as when the clock checking the token is a little behind the clock that set 'nbf'
        Date notBeforeWithinLeeway = new Date(System.currentTimeMillis() + (5 * 1000));
        JWTClaimsSet claimsWithNotBeforeWithinLeeway = new JWTClaimsSet.Builder(claims).notBeforeTime(notBeforeWithinLeeway).build();

        return Stream.of(
                Arguments.of(TestCase.builder()
                        .name("using EC signature")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(Collections.singleton("audience1"))
                        .generateToken(() -> TestUtils.generateToken(claims, key1, "authority1", JwtSvid.HEADER_TYP_JOSE))
                        .expectedException(null)
                        .hint("external")
                        .expectedJwtSvid(newJwtSvidInstance(
                                trustDomain.newSpiffeId("host"),
                                audience,
                                issuedAt,
                                expiration,
                                claims.getClaims(),
                                TestUtils.generateToken(claims, key1, "authority1", JwtSvid.HEADER_TYP_JOSE),
                                "external"
                        ))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("using RSA signature")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claims, key3, "authority3", JwtSvid.HEADER_TYP_JWT))
                        .expectedException(null)
                        .hint("internal")
                        .expectedJwtSvid(newJwtSvidInstance(
                                trustDomain.newSpiffeId("host"),
                                audience,
                                issuedAt,
                                expiration,
                                claims.getClaims(), TestUtils.generateToken(claims, key3, "authority3", JwtSvid.HEADER_TYP_JWT),
                                "internal"
                        ))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("using empty typ")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claims, key3, "authority3", ""))
                        .expectedException(null)
                        .hint("")
                        .expectedJwtSvid(newJwtSvidInstance(
                                trustDomain.newSpiffeId("host"),
                                audience,
                                issuedAt,
                                expiration,
                                claims.getClaims(),
                                TestUtils.generateToken(claims, key3, "authority3"),
                                ""
                        ))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("audience contains expected - success")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(Collections.singleton("audience1"))
                        .generateToken(() -> TestUtils.generateToken(claims, key1, "authority1"))
                        .expectedException(null)
                        .expectedJwtSvid(newJwtSvidInstance(
                                trustDomain.newSpiffeId("host"),
                                audience,
                                issuedAt,
                                expiration,
                                claims.getClaims(),
                                TestUtils.generateToken(claims, key1, "authority1"),
                                null
                        ))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("not before time reached")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claimsWithNotBefore, key1, "authority1"))
                        .expectedException(null)
                        .expectedJwtSvid(newJwtSvidInstance(
                                trustDomain.newSpiffeId("host"),
                                audience,
                                issuedAt,
                                expiration,
                                claimsWithNotBefore.getClaims(),
                                TestUtils.generateToken(claimsWithNotBefore, key1, "authority1"),
                                null
                        ))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("not before time within clock skew leeway")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claimsWithNotBeforeWithinLeeway, key1, "authority1"))
                        .expectedException(null)
                        .expectedJwtSvid(newJwtSvidInstance(
                                trustDomain.newSpiffeId("host"),
                                audience,
                                issuedAt,
                                expiration,
                                claimsWithNotBeforeWithinLeeway.getClaims(),
                                TestUtils.generateToken(claimsWithNotBeforeWithinLeeway, key1, "authority1"),
                                null
                        ))
                        .build())
        );
    }

    static Stream<Arguments> provideFailureScenarios() {
        KeyPair key1 = TestUtils.generateECKeyPair(Curve.P_521);
        KeyPair key2 = TestUtils.generateECKeyPair(Curve.P_521);
        KeyPair key3 = TestUtils.generateRSAKeyPair(2048);

        TrustDomain trustDomain = TrustDomain.parse("test.domain");
        JwtBundle jwtBundle = new JwtBundle(trustDomain);
        jwtBundle.putJwtAuthority("authority1", key1.getPublic());
        jwtBundle.putJwtAuthority("authority2", key2.getPublic());
        jwtBundle.putJwtAuthority("authority3", key3.getPublic());

        SpiffeId spiffeId = trustDomain.newSpiffeId("host");
        Date expiration = new Date(System.currentTimeMillis() +  (60 * 60 * 1000));
        Set<String> audience = new HashSet<String>() {{add("audience1"); add("audience2");}};

        JWTClaimsSet claims = TestUtils.buildJWTClaimSet(audience, spiffeId.toString(), expiration);

        return Stream.of(
                Arguments.of(TestCase.builder()
                        .name("malformed")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> "invalid token")
                        .expectedException(new IllegalArgumentException("Unable to parse JWT token"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("unsupported algorithm")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(Collections.singleton("audience"))
                        .generateToken(() -> HS256TOKEN)
                        .expectedException(new JwtSvidException("Unsupported JWT algorithm: HS256"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("missing subject")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(TestUtils.buildJWTClaimSet(audience, "", expiration), key1, "authority1"))
                        .expectedException(new JwtSvidException("Token missing subject claim"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("missing expiration")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(TestUtils.buildJWTClaimSet(audience, spiffeId.toString(), null), key1, "authority1"))
                        .expectedException(new JwtSvidException("Token missing expiration claim"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("token has expired")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(TestUtils.buildJWTClaimSet(audience, spiffeId.toString(), new Date()), key1, "authority1"))
                        .expectedException(new JwtSvidException("Token has expired"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("token not yet valid")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(new JWTClaimsSet.Builder(claims)
                                .notBeforeTime(new Date(System.currentTimeMillis() + (120 * 1000)))
                                .build(), key1, "authority1"))
                        .expectedException(new JwtSvidException("Token is not yet valid"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("unexpected audience")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(Collections.singleton("another"))
                        .generateToken(() -> TestUtils.generateToken(claims, key1, "authority1"))
                        .expectedException(new JwtSvidException("expected audience in [another] (audience=[audience2, audience1])"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("empty expected audience")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(Collections.emptySet())
                        .generateToken(() -> TestUtils.generateToken(claims, key1, "authority1"))
                        .expectedException(new IllegalArgumentException("audience cannot be empty"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("missing audience claim")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(new JWTClaimsSet.Builder()
                                .subject(spiffeId.toString())
                                .expirationTime(expiration)
                                .build(), key1, "authority1"))
                        .expectedException(new JwtSvidException("Token missing audience claim"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("empty audience claim")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(new JWTClaimsSet.Builder()
                                .subject(spiffeId.toString())
                                .expirationTime(expiration)
                                .audience(Collections.emptyList())
                                .build(), key1, "authority1"))
                        .expectedException(new JwtSvidException("Token missing audience claim"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("invalid subject claim")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(TestUtils.buildJWTClaimSet(audience, "non-spiffe-subject", expiration), key1, "authority1"))
                        .expectedException(new JwtSvidException("Subject non-spiffe-subject cannot be parsed as a SPIFFE ID"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("missing key id")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claims, key1, null))
                        .expectedException(new JwtSvidException("Token header missing key id"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("key id contains an empty value")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claims, key1, "   "))
                        .expectedException(new JwtSvidException("Token header key id contains an empty value"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("no bundle for trust domain")
                        .jwtBundle(new JwtBundle(TrustDomain.parse("other.domain")))
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claims, key1, "authority1"))
                        .expectedException(new BundleNotFoundException("No JWT bundle found for trust domain test.domain"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("no authority found for key id")
                        .jwtBundle(new JwtBundle(TrustDomain.parse("test.domain")))
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claims, key1, "authority1"))
                        .expectedException(new AuthorityNotFoundException("No authority found for the trust domain test.domain and key id authority1"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("signature cannot be verified with authority")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claims, key2, "authority1"))
                        .expectedException(new JwtSvidException("Signature invalid: cannot be verified with the authority with keyId=authority1"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("authority algorithm mismatch")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claims, key3, "authority1"))
                        .expectedException(new JwtSvidException("Error verifying signature with the authority with keyId=authority1"))
                        .build()),
                Arguments.of(TestCase.builder()
                        .name("not valid header 'typ'")
                        .jwtBundle(jwtBundle)
                        .expectedAudience(audience)
                        .generateToken(() -> TestUtils.generateToken(claims, key1, "authority1", "OTHER"))
                        .expectedException(new JwtSvidException("If JWT header 'typ' is present, it must be either 'JWT' or 'JOSE'. Got: 'OTHER'."))
                        .build())
        );
    }

    static class TestCase {
        String name;
        JwtBundle jwtBundle;
        Set<String> audience;
        String hint;
        Supplier<String> generateToken;
        Exception expectedException;
        JwtSvid expectedJwtSvid;

        public TestCase(String name,
                        JwtBundle jwtBundle,
                        Set<String> expectedAudience,
                        Supplier<String> generateToken,
                        Exception expectedException,
                        JwtSvid expectedJwtSvid,
                        String hint) {
            this.name = name;
            this.jwtBundle = jwtBundle;
            this.audience = expectedAudience;
            this.generateToken = generateToken;
            this.expectedException = expectedException;
            this.expectedJwtSvid = expectedJwtSvid;
            this.hint = hint;
        }

        public static TestCaseBuilder builder() {
            return new TestCaseBuilder();
        }

        public static class TestCaseBuilder {
            private String name;
            private JwtBundle jwtBundle;
            private Set<String> audience;
            private String hint;
            private Supplier<String> generateToken;
            private Exception expectedException;
            private JwtSvid expectedJwtSvid;

            public TestCaseBuilder name(String name) {
                this.name = name;
                return this;
            }

            public TestCaseBuilder jwtBundle(JwtBundle jwtBundle) {
                this.jwtBundle = jwtBundle;
                return this;
            }

            public TestCaseBuilder expectedAudience(Set<String> audience) {
                this.audience = audience;
                return this;
            }

            public TestCaseBuilder generateToken(Supplier<String> generateToken) {
                this.generateToken = generateToken;
                return this;
            }

            public TestCaseBuilder expectedException(Exception expectedException) {
                this.expectedException = expectedException;
                return this;
            }

            public TestCaseBuilder expectedJwtSvid(JwtSvid expectedJwtSvid) {
                this.expectedJwtSvid = expectedJwtSvid;
                return this;
            }

            public TestCaseBuilder hint(String hint) {
                this.hint = hint;
                return this;
            }

            public TestCase build() {
                return new TestCase(
                        name,
                        jwtBundle,
                        audience,
                        generateToken,
                        expectedException,
                        expectedJwtSvid,
                        hint
                );
            }
        }
    }
}
