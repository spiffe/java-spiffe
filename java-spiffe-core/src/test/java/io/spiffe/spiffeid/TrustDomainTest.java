package io.spiffe.spiffeid;

import io.spiffe.exception.InvalidSpiffeIdException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Locale;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

class TrustDomainTest {


    @Test
    void testTrustDomainFromName() {
        TrustDomain trustDomain = TrustDomain.parse("trustdomain");
        assertEquals("trustdomain", trustDomain.getName());
    }

    @Test
    void testTrustDomainFromNameMixedCase_isNormalizedToLowercase() {
        TrustDomain trustDomain = TrustDomain.parse("TrUsTdOmAiN");
        assertEquals("trustdomain", trustDomain.getName());
    }

    @Test
    void testTrustDomainFromNameWithUnderscore() {
        TrustDomain trustDomain = TrustDomain.parse("trust_domain_name.example.com");
        assertEquals("trust_domain_name.example.com", trustDomain.getName());
    }

    @Test
    void testTrustDomainFromIpv4Name() {
        TrustDomain trustDomain = TrustDomain.parse("1.2.3.4");
        assertEquals("1.2.3.4", trustDomain.getName());
    }

    @ParameterizedTest
    @MethodSource("provideNonDnsShapedTrustDomains")
    void testTrustDomainFromNonDnsShapedName_isAccepted(String input) {
        TrustDomain trustDomain = TrustDomain.parse(input);
        assertEquals(input, trustDomain.getName());
    }

    @Test
    void testFromIdStringWithoutPath() {
        TrustDomain trustDomain = TrustDomain.parse("spiffe://trustdomain");
        assertEquals("trustdomain", trustDomain.getName());
    }

    @Test
    void testFromIdStringWithPath() {
        TrustDomain trustDomain = TrustDomain.parse("spiffe://trustdomain/path");
        assertEquals("trustdomain", trustDomain.getName());
    }

    @Test
    void testAllChars() {
        // Go all the way through 255, which ensures we reject UTF-8 appropriately
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            String td = "trustdomain" + c;

            char normalizedTdChar = Character.toLowerCase(c);
            if (TrustDomain.isValidTrustDomainChar(normalizedTdChar)) {
                TrustDomain trustDomain = TrustDomain.parse(td);
                assertEquals("trustdomain" + normalizedTdChar, trustDomain.getName());
            } else {
                try {
                    TrustDomain.parse(td);
                } catch (InvalidSpiffeIdException e) {
                    assertEquals(e.getMessage(), "Trust domain characters are limited to lowercase letters, numbers, dots, dashes, and underscores");
                }
            }
        }
    }

    @ParameterizedTest
    @MethodSource("provideInvalidTrustDomain")
    void testParseTrustDomain(String input, Object expected) {
        try {
            TrustDomain.parse(input);
            fail("error expected");
        } catch (Exception e) {
            assertEquals(expected, e.getMessage().trim());
        }
    }

    static Stream<Arguments> provideInvalidTrustDomain() {
        return Stream.of(
                Arguments.of("", "Trust domain is missing"),
                Arguments.of("spiffe://", "Trust domain is missing"),
                Arguments.of(null, "idOrName must not be null"),
                Arguments.of("trustdomain!", "Trust domain characters are limited to lowercase letters, numbers, dots, dashes, and underscores"),
                Arguments.of("spiffe://domain!.test", "Trust domain characters are limited to lowercase letters, numbers, dots, dashes, and underscores"),
                Arguments.of("spiffe://domain.test/spiffe://domain.test/path/element", "Path segment characters are limited to letters, numbers, dots, dashes, and underscores"),
                Arguments.of("http://domain.test", "Scheme is missing or invalid"),
                Arguments.of("spiffe:// domain.test ", "Trust domain characters are limited to lowercase letters, numbers, dots, dashes, and underscores"),
                Arguments.of("://domain.test", "Scheme is missing or invalid"),
                Arguments.of("spiffe:///path/element", "Trust domain is missing"),
                Arguments.of("/path/element", "Trust domain characters are limited to lowercase letters, numbers, dots, dashes, and underscores"),
                Arguments.of("spiffe://domain.test:80", "Trust domain characters are limited to lowercase letters, numbers, dots, dashes, and underscores"),
                Arguments.of("spiffe:/trustdomain/path", "Scheme is missing or invalid"),
                Arguments.of("spiffe://trustdomain/", "Path cannot have a trailing slash"),
                Arguments.of("spiffe://trustdomain/path/", "Path cannot have a trailing slash")
        );
    }

    static Stream<String> provideNonDnsShapedTrustDomains() {
        return Stream.of(
                "example..org",
                ".example.org",
                "example.org.",
                "-example.org",
                "example-.org"
        );
    }

    @Test
    void testNewSpiffeId() {
        TrustDomain trustDomain = TrustDomain.parse("test.domain");
        SpiffeId spiffeId = trustDomain.newSpiffeId("path1", "host");

        assertEquals(trustDomain, spiffeId.getTrustDomain());
        assertEquals("/path1/host", spiffeId.getPath());
    }

    @Test
    void testToString() {
        TrustDomain trustDomain = TrustDomain.parse("test.domain");
        assertEquals("test.domain", trustDomain.toString());
    }

    @Test
    void test_toIdString() {
        final TrustDomain trustDomain = TrustDomain.parse("domain.test");
        assertEquals("spiffe://domain.test", trustDomain.toIdString());
    }

    @Test
    void testParseFromSpiffeIdWithPath_extractsTrustDomain() {
        TrustDomain trustDomain = TrustDomain.parse("spiffe://example.org/foo");
        assertEquals("example.org", trustDomain.getName());
    }

    @Test
    void testParseFromSpiffeIdWithPath_mixedCaseSchemeAndTrustDomain_normalizesTrustDomain() {
        TrustDomain trustDomain = TrustDomain.parse("SpIfFe://ExAmPlE.OrG/foo");
        assertEquals("example.org", trustDomain.getName());
    }

    @ParameterizedTest
    @ValueSource(strings = {"SPIFFE", "Spiffe", "sPiFfE"})
    void testParseFromSpiffeId_asciiUppercaseOrMixedCaseScheme_isAccepted(String scheme) {
        assertEquals("example.org", TrustDomain.parse(scheme + "://example.org/x").getName());
    }

    @ParameterizedTest
    @MethodSource("io.spiffe.spiffeid.SpiffeIdTest#provideNonAsciiLookAlikeSchemes")
    void testParseFromSpiffeId_nonAsciiLookAlikeScheme_throwsInvalidScheme(String scheme) {
        InvalidSpiffeIdException e = assertThrows(InvalidSpiffeIdException.class,
                () -> TrustDomain.parse(scheme + "://example.org/x"));
        assertEquals("Scheme is missing or invalid", e.getMessage());
    }

    @Test
    void testParseMixedCase_turkishDefaultLocale_normalizesToAsciiLowercase() {
        Locale defaultLocale = Locale.getDefault();
        Locale.setDefault(Locale.forLanguageTag("tr-TR"));
        try {
            assertEquals("example.io", TrustDomain.parse("EXAMPLE.IO").getName());
            assertEquals("info.org", TrustDomain.parse("spiffe://INFO.ORG/service").getName());
        } finally {
            Locale.setDefault(defaultLocale);
        }
    }

    @ParameterizedTest
    @MethodSource("provideNonAsciiCharsWithAsciiLowercase")
    void testParseNonAsciiCharWithAsciiLowercase_throwsInvalidTrustDomain(String input) {
        InvalidSpiffeIdException e = assertThrows(InvalidSpiffeIdException.class, () -> TrustDomain.parse(input));
        assertEquals("Trust domain characters are limited to lowercase letters, numbers, dots, dashes, and underscores", e.getMessage());
    }

    static Stream<Arguments> provideNonAsciiCharsWithAsciiLowercase() {
        return Stream.of(
                // KELVIN SIGN, lowercases to 'k'
                Arguments.of("\u212Aexample.org"),
                Arguments.of("spiffe://\u212Aexample.org/service"),
                // LATIN CAPITAL LETTER I WITH DOT ABOVE, lowercases to 'i'
                Arguments.of("\u0130nfo.org"),
                Arguments.of("spiffe://\u0130nfo.org/service")
        );
    }

    @Test
    void testParseInvalidScheme_spiffeWithSingleSlash_throwsInvalidScheme() {
        assertThrows(InvalidSpiffeIdException.class,
                () -> TrustDomain.parse("spiffe:/example.org"));
    }

    @Test
    void testParseInvalidScheme_httpScheme_throwsInvalidScheme() {
        assertThrows(InvalidSpiffeIdException.class,
                () -> TrustDomain.parse("http://example.org"));
    }

    @Test
    void testParseIpv6TrustDomain_throwsInvalidTrustDomain() {
        assertThrows(InvalidSpiffeIdException.class,
                () -> TrustDomain.parse("[::1]"));
    }

    @Test
    void testParseColonNotFollowedBySlash_validatesAsTrustDomain() {
        assertThrows(InvalidSpiffeIdException.class,
                () -> TrustDomain.parse("trustdomain:test"));
    }
}
