package io.spiffe.bundle.jwtbundle;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.IOUtils;
import com.nimbusds.jose.util.JSONObjectUtils;
import io.spiffe.bundle.BundleSource;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.spiffeid.TrustDomain;
import org.apache.commons.lang3.StringUtils;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyException;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Represents a collection of trusted JWT authorities (Public Keys) for a trust domain.
 */
public final class JwtBundle implements BundleSource<JwtBundle> {

    private static final Logger log =
            Logger.getLogger(JwtBundle.class.getName());

    private final TrustDomain trustDomain;

    private final Map<String, PublicKey> jwtAuthorities;

    /**
     * Creates a new JWT bundle for a trust domain.
     *
     * @param trustDomain a {@link TrustDomain} to associate to the JwtBundle
     */
    public JwtBundle(TrustDomain trustDomain) {
        this.trustDomain = Objects.requireNonNull(trustDomain, "trustDomain must not be null");
        this.jwtAuthorities = new ConcurrentHashMap<>();
    }

    /**
     * Creates a new JWT bundle for a trust domain with JWT Authorities (public keys associated to keyIds).
     *
     * @param trustDomain    a {@link TrustDomain} to associate to the JwtBundle
     * @param jwtAuthorities a Map of public Keys
     */
    public JwtBundle(TrustDomain trustDomain,
                     Map<String, PublicKey> jwtAuthorities) {
        this.trustDomain = Objects.requireNonNull(trustDomain, "trustDomain must not be null");
        Objects.requireNonNull(jwtAuthorities, "jwtAuthorities must not be null");
        this.jwtAuthorities = new ConcurrentHashMap<>(jwtAuthorities);
    }

    /**
     * Loads a JWT bundle from a file on disk. The file must contain a standard RFC 7517 JWKS document.
     * <p>
     * Key Types supported are EC and RSA. Keys that can't be used are skipped, as in
     * {@link #parse(TrustDomain, byte[])}.
     *
     * @param trustDomain a {@link TrustDomain} to associate to the JWT bundle.
     * @param bundlePath  a path to a file containing the JWT authorities (public keys).
     * @return an instance of a {@link JwtBundle}
     * @throws JwtBundleException if the file can't be read, or for the reasons given in
     *                            {@link #parse(TrustDomain, byte[])}
     * @throws KeyException       never; declared for compatibility
     */
    public static JwtBundle load(TrustDomain trustDomain,
                                 Path bundlePath)
            throws KeyException, JwtBundleException {
        Objects.requireNonNull(trustDomain, "trustDomain must not be null");
        Objects.requireNonNull(bundlePath, "bundlePath must not be null");

        try {
            return toJwtBundle(trustDomain, IOUtils.readFileToString(bundlePath.toFile(), StandardCharsets.UTF_8));
        } catch (IOException | ParseException e) {
            String error = "Could not load bundle from file: %s";
            throw new JwtBundleException(String.format(error, bundlePath.toString()), e);
        }
    }

    /**
     * Parses a JWT bundle from a byte array. The bytes must be a standard RFC 7517 JWKS document.
     * <p>
     * Key Types supported are EC and RSA. A key that can't be used is skipped and the others are kept: for example, one
     * with another key type, an unknown curve, a missing parameter or a point that isn't on its curve. The number of
     * skipped keys is logged as a warning. If no key can be used, the bundle has no JWT authorities.
     *
     * @param trustDomain a {@link TrustDomain}
     * @param bundleBytes an array of bytes representing the JWT bundle.
     * @return an instance of a {@link JwtBundle}
     * @throws JwtBundleException if the bytes aren't a JWKS document, if a usable key has no key ID or a blank one, or
     *                            if the Java runtime fails to convert a key, for example because no security provider
     *                            supports its type
     */
    public static JwtBundle parse(
            TrustDomain trustDomain,
            byte[] bundleBytes)
            throws JwtBundleException {
        Objects.requireNonNull(trustDomain, "trustDomain must not be null");
        Objects.requireNonNull(bundleBytes, "bundleBytes must not be null");

        try {
            return toJwtBundle(trustDomain, new String(bundleBytes, StandardCharsets.UTF_8));
        } catch (ParseException e) {
            throw new JwtBundleException("Could not parse bundle from bytes", e);
        }
    }

    /**
     * Returns the JWT bundle for a trust domain.
     *
     * @param trustDomain a {@link TrustDomain}
     * @return a {@link JwtBundle} for the trust domain
     * @throws BundleNotFoundException if there is no bundle for the given trust domain
     */
    @Override
    public JwtBundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        Objects.requireNonNull(trustDomain, "trustDomain must not be null");
        if (this.trustDomain.equals(trustDomain)) {
            return this;
        }
        throw new BundleNotFoundException(
                String.format("No JWT bundle found for trust domain %s", trustDomain));
    }

    /**
     * Returns the JWT authorities in the bundle, keyed by key ID.
     *
     * @return the JWT authorities in the bundle, keyed by key ID
     */
    public Map<String, PublicKey> getJwtAuthorities() {
        return Collections.unmodifiableMap(jwtAuthorities);
    }

    /**
     * Finds the JWT key with the given key id from the bundle.
     *
     * @param keyId the Key ID
     * @return {@link PublicKey} representing the Authority associated to the KeyID.
     * @throws AuthorityNotFoundException if no Authority is found associated to the Key ID
     */
    public PublicKey findJwtAuthority(String keyId) throws AuthorityNotFoundException {
        Objects.requireNonNull(keyId, "keyId must not be null");
        PublicKey key = jwtAuthorities.get(keyId);
        if (key != null) {
            return key;
        }
        throw new AuthorityNotFoundException(
                String.format("No authority found for the trust domain %s and key id %s",
                        this.trustDomain, keyId));
    }

    /**
     * Looks for a JWT authority id in the JWT bundle.
     *
     * @param keyId id of a JWT Authority
     * @return true if the bundle has a JWT authority with the given key ID.
     */
    public boolean hasJwtAuthority(String keyId) {
        Objects.requireNonNull(keyId, "keyId must not be null");
        return jwtAuthorities.containsKey(keyId);
    }

    /**
     * Adds a JWT authority to the bundle. If a JWT authority already exists
     * under the given key ID, it is replaced. A key ID must be specified.
     *
     * @param keyId        Key ID to associate to the jwtAuthority
     * @param jwtAuthority a PublicKey
     */
    public void putJwtAuthority(String keyId, PublicKey jwtAuthority) {
        Objects.requireNonNull(keyId, "keyId must not be null");
        Objects.requireNonNull(jwtAuthority, "jwtAuthority must not be null");
        if (StringUtils.isBlank(keyId)) {
            throw new IllegalArgumentException("KeyId cannot be empty");
        }
        jwtAuthorities.put(keyId, jwtAuthority);
    }

    /**
     * Removes the JWT authority identified by the key ID from the bundle.
     *
     * @param keyId The key id of the JWT authority to be removed
     */
    public void removeJwtAuthority(String keyId) {
        Objects.requireNonNull(keyId, "keyId must not be null");
        jwtAuthorities.remove(keyId);
    }

    /**
     * Marshals the JWT bundle into a standard RFC 7517 JWKS document, encoded as UTF-8 JSON.
     * The result can be parsed back into a bundle with {@link #parse(TrustDomain, byte[])}.
     * <p>
     * Each JWT authority is encoded as a JWK with its key ID. The keys are ordered by key ID.
     * Key Types supported are EC and RSA.
     *
     * @return an array of bytes with the JWT authorities of the bundle encoded as a JWKS document
     * @throws JwtBundleException if a JWT authority has a key type or elliptic curve that is not supported
     */
    public byte[] marshal() throws JwtBundleException {
        List<JWK> keys = new ArrayList<>();
        for (Map.Entry<String, PublicKey> jwtAuthority : new TreeMap<>(jwtAuthorities).entrySet()) {
            keys.add(toJwk(jwtAuthority.getKey(), jwtAuthority.getValue()));
        }
        return new JWKSet(keys).toString(true).getBytes(StandardCharsets.UTF_8);
    }

    private static JWK toJwk(final String keyId, final PublicKey publicKey) throws JwtBundleException {
        if (publicKey instanceof ECPublicKey) {
            ECPublicKey ecPublicKey = (ECPublicKey) publicKey;
            Curve curve = Curve.forECParameterSpec(ecPublicKey.getParams());
            if (curve == null) {
                throw new JwtBundleException(
                        String.format("Could not marshal JWT authority %s: elliptic curve not supported", keyId));
            }
            return new ECKey.Builder(curve, ecPublicKey).keyID(keyId).build();
        }
        if (publicKey instanceof RSAPublicKey) {
            return new RSAKey.Builder((RSAPublicKey) publicKey).keyID(keyId).build();
        }
        throw new JwtBundleException(
                String.format("Could not marshal JWT authority %s: key type not supported: %s",
                        keyId, publicKey.getAlgorithm()));
    }

    // Parses the keys one by one, because JWKSet.parse fails for the whole set when it can't parse one of them. A key
    // that can't become an EC or RSA public key is skipped. The SPIFFE bundle specification requires it for unknown key
    // types.
    private static JwtBundle toJwtBundle(final TrustDomain trustDomain, final String jwks)
            throws JwtBundleException, ParseException {

        // The JSON value null is parsed to a null map.
        final Map<String, Object> jwkSet = JSONObjectUtils.parse(jwks);
        final List<Object> keys = jwkSet == null ? null : JSONObjectUtils.getJSONArray(jwkSet, "keys");
        if (keys == null) {
            throw new ParseException("Missing required \"keys\" member", 0);
        }

        final Map<String, PublicKey> authorities = new HashMap<>();
        int skipped = 0;
        for (Object key : keys) {
            if (!(key instanceof Map)) {
                throw new ParseException("The \"keys\" JSON array must contain JSON objects only", 0);
            }
            @SuppressWarnings("unchecked") final Map<String, Object> jsonObject = (Map<String, Object>) key;
            final JWK jwk = parseUsableJwk(jsonObject);
            final PublicKey publicKey = jwk == null ? null : toPublicKey(jwk);
            if (publicKey == null) {
                skipped++;
                continue;
            }
            authorities.put(getKeyId(jwk), publicKey);
        }

        if (skipped > 0) {
            logSkippedKeys(trustDomain, skipped);
        }
        return new JwtBundle(trustDomain, authorities);
    }

    // The key IDs are left out: they are arbitrary strings from the document.
    private static void logSkippedKeys(final TrustDomain trustDomain, final int skipped) {
        try {
            log.log(Level.WARNING, String.format("Skipped %d unusable key(s) in the JWT bundle of trust domain %s",
                    skipped, trustDomain));
        } catch (Exception e) {
            // A log filter or handler of the application failed. That must not reject the bundle, and logging it would
            // call the same filter or handler again.
        }
    }

    // Judges a key without the KeyFactory of a security provider, so whatever fails here is a problem of the key.
    // Returns null if the key is unusable.
    private static JWK parseUsableJwk(final Map<String, Object> jsonObject) {
        try {
            final JWK jwk = JWK.parse(jsonObject);
            if (jwk instanceof ECKey) {
                return hasValidCoordinates(jwk.toECKey()) ? jwk : null;
            }
            return jwk instanceof RSAKey ? jwk : null;
        } catch (ParseException | RuntimeException e) {
            return null;
        }
    }

    // Nimbus has checked the curve equation, but modulo the field prime p, so it accepts x + p in place of x. A valid
    // point has both coordinates below p.
    private static boolean hasValidCoordinates(final ECKey ecKey) {
        final ECParameterSpec curve = ecKey.getCurve().toECParameterSpec();
        if (curve == null) {
            return false;
        }
        final BigInteger p = ((ECFieldFp) curve.getCurve().getField()).getP();
        return ecKey.getX().decodeToBigInteger().compareTo(p) < 0
                && ecKey.getY().decodeToBigInteger().compareTo(p) < 0;
    }

    // Returns null if the provider rejects the key itself, for example for its RSA modulus or exponent. Any other
    // failure is a problem of the Java runtime, such as a missing algorithm, and says nothing about the key.
    private static PublicKey toPublicKey(final JWK jwk) throws JwtBundleException {
        try {
            return jwk instanceof ECKey ? jwk.toECKey().toECPublicKey() : jwk.toRSAKey().toRSAPublicKey();
        } catch (JOSEException | RuntimeException e) {
            if (e instanceof JOSEException && e.getCause() instanceof InvalidKeySpecException) {
                return null;
            }
            throw new JwtBundleException("Error adding authority of JWKS: could not convert the key", e);
        }
    }

    private static String getKeyId(final JWK jwk) throws JwtBundleException {
        String keyId = jwk.getKeyID();
        if (StringUtils.isBlank(keyId)) {
            throw new JwtBundleException("Error adding authority of JWKS: keyID cannot be empty");
        }
        return keyId;
    }

    public TrustDomain getTrustDomain() {
        return trustDomain;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof JwtBundle)) return false;
        JwtBundle jwtBundle = (JwtBundle) o;
        return Objects.equals(trustDomain, jwtBundle.trustDomain) &&
                Objects.equals(jwtAuthorities, jwtBundle.jwtAuthorities);
    }

    @Override
    public int hashCode() {
        return Objects.hash(trustDomain, jwtAuthorities);
    }

    @Override
    public String toString() {
        return "JwtBundle(" +
                "trustDomain=" + trustDomain +
                ", jwtAuthorities=" + jwtAuthorities +
                ')';
    }
}
