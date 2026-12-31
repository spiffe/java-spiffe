package io.spiffe.svid.x509svid;

import io.spiffe.exception.X509SvidException;
import io.spiffe.internal.AsymmetricKeyAlgorithm;
import io.spiffe.internal.CertificateUtils;
import io.spiffe.internal.KeyFileFormat;
import io.spiffe.spiffeid.SpiffeId;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Represents a SPIFFE X.509 SVID.
 * <p>
 * Contains a SPIFFE ID, a private key and a chain of X.509 certificates.
 */
public class X509Svid {

    private static final String PKCS8_FORMAT = "PKCS#8";

    SpiffeId spiffeId;

    /**
     * The X.509 certificates of the X.509-SVID. The leaf certificate is
     * the X.509-SVID certificate. Any remaining certificates (if any) chain
     * the X.509-SVID certificate back to an X.509 root for the trust domain.
     */
    List<X509Certificate> chain;

    PrivateKey privateKey;

    /**
     * Hint is an operator-specified string used to provide guidance on how this
     * identity should be used by a workload when more than one SVID is returned.
     */
    String hint;


    private X509Svid(
            final SpiffeId spiffeId,
            final List<X509Certificate> chain,
            final PrivateKey privateKey,
            final String hint
    ) {
        this.spiffeId = spiffeId;
        this.chain = chain;
        this.privateKey = privateKey;
        this.hint = hint;
    }

    public SpiffeId getSpiffeId() {
        return this.spiffeId;
    }

    public PrivateKey getPrivateKey() {
        return this.privateKey;
    }

    /**
     * Returns the Leaf X.509 certificate of the chain.
     *
     * @return the Leaf X.509 certificate of the chain
     */
    public X509Certificate getLeaf() {
        return chain.get(0);
    }

    /**
     * Returns the SVID hint.
     *
     * @return the SVID hint
     */
    public String getHint() {
        return hint;
    }


    /**
     * Returns the chain of X.509 certificates.
     *
     * @return the chain of X.509 certificates
     */
    public List<X509Certificate> getChain() {
        return Collections.unmodifiableList(chain);
    }

    /**
     * Loads the X.509 SVID from PEM encoded files on disk.
     * <p>
     * It is assumed that the leaf certificate is always the first certificate in the parsed chain.
     *
     * @param certsFilePath      path to X.509 certificate chain file
     * @param privateKeyFilePath path to private key file
     * @return an instance of {@link X509Svid}
     * @throws X509SvidException if there is an error parsing the given certsFilePath or the privateKeyFilePath
     */
    public static X509Svid load(Path certsFilePath, Path privateKeyFilePath)
            throws X509SvidException {

        Objects.requireNonNull(certsFilePath, "certsFilePath must not be null");
        Objects.requireNonNull(privateKeyFilePath, "privateKeyFilePath must not be null");

        final byte[] certsBytes;
        try {
            certsBytes = Files.readAllBytes(certsFilePath);
        } catch (IOException e) {
            throw new X509SvidException("Cannot read certificate file", e);
        }

        final byte[] privateKeyBytes;
        try {
            privateKeyBytes = Files.readAllBytes(privateKeyFilePath);
        } catch (IOException e) {
            throw new X509SvidException("Cannot read private key file", e);
        }
        return createX509Svid(certsBytes, privateKeyBytes, KeyFileFormat.PEM, null);
    }

    /**
     * Parses the X.509 SVID from PEM or DER blocks containing certificate chain and key
     * bytes. The key must be a PEM block with PKCS#8.
     * <p>
     * It is assumed that the leaf certificate is always the first certificate in the parsed chain.
     *
     * @param certsBytes      chain of certificates as a byte array
     * @param privateKeyBytes private key as byte array
     * @return a {@link X509Svid} parsed from the given certBytes and privateKeyBytes
     * @throws X509SvidException if the given certsBytes or privateKeyBytes cannot be parsed
     */
    public static X509Svid parse(byte[] certsBytes, byte[] privateKeyBytes)
            throws X509SvidException {

        Objects.requireNonNull(certsBytes, "certsBytes must not be null");
        Objects.requireNonNull(privateKeyBytes, "privateKeyBytes must not be null");
        return parse(certsBytes, privateKeyBytes, null);
    }

    /**
     * Parses the X.509 SVID from PEM or DER blocks containing certificate chain and key
     * bytes. The key must be a PEM block with PKCS#8.
     * <p>
     * It is assumed that the leaf certificate is always the first certificate in the parsed chain.
     *
     * @param certsBytes      chain of certificates as a byte array
     * @param privateKeyBytes private key as byte array
     * @param hint            a hint that can be used to provide guidance on how this identity should be used
     * @return a {@link X509Svid} parsed from the given certBytes and privateKeyBytes
     * @throws X509SvidException if the given certsBytes or privateKeyBytes cannot be parsed
     */
    public static X509Svid parse(byte[] certsBytes, byte[] privateKeyBytes, final String hint)
            throws X509SvidException {
        return createX509Svid(certsBytes, privateKeyBytes, KeyFileFormat.PEM, hint);
    }

    /**
     * Parses the X509-SVID from certificate and key bytes. The certificate must be ASN.1 DER (concatenated with
     * no intermediate padding if there are more than one certificate). The key must be a PKCS#8 ASN.1 DER.
     * <p>
     * It is assumed that the leaf certificate is always the first certificate in the parsed chain.
     *
     * @param certsBytes      chain of certificates as a byte array
     * @param privateKeyBytes private key as byte array
     * @return a {@link X509Svid} parsed from the given certBytes and privateKeyBytes
     * @throws X509SvidException if the given certsBytes or privateKeyBytes cannot be parsed
     */
    public static X509Svid parseRaw(byte[] certsBytes,
                                    byte[] privateKeyBytes) throws X509SvidException {
        Objects.requireNonNull(certsBytes, "certsBytes must not be null");
        Objects.requireNonNull(privateKeyBytes, "privateKeyBytes must not be null");
        return parseRaw(certsBytes, privateKeyBytes, null);
    }

    /**
     * Parses the X509-SVID from certificate and key bytes. The certificate must be ASN.1 DER (concatenated with
     * no intermediate padding if there are more than one certificate). The key must be a PKCS#8 ASN.1 DER.
     * <p>
     * It is assumed that the leaf certificate is always the first certificate in the parsed chain.
     *
     * @param certsBytes      chain of certificates as a byte array
     * @param privateKeyBytes private key as byte array
     * @param hint            a hint that can be used to provide guidance on how this identity should be used
     * @return a {@link X509Svid} parsed from the given certBytes and privateKeyBytes
     * @throws X509SvidException if the given certsBytes or privateKeyBytes cannot be parsed
     */
    public static X509Svid parseRaw(byte[] certsBytes,
                                    byte[] privateKeyBytes,
                                    String hint) throws X509SvidException {
        Objects.requireNonNull(certsBytes, "certsBytes must not be null");
        Objects.requireNonNull(privateKeyBytes, "privateKeyBytes must not be null");
        return createX509Svid(certsBytes, privateKeyBytes, KeyFileFormat.DER, hint);
    }

    /**
     * Returns the SPIFFE ID of an X.509 certificate.
     * <p>
     * The certificate must contain exactly one URI SAN that starts with {@code spiffe://}, and its value must be a
     * valid SPIFFE ID. URI SANs with another scheme are ignored.
     * <p>
     * Only the SPIFFE ID is extracted: the certificate is not verified against a trust bundle, and the other
     * X.509-SVID requirements (for example key usage or CA flag) are not checked. Use {@link X509SvidValidator} to
     * verify a certificate chain.
     *
     * @param certificate an X.509 certificate
     * @return the {@link SpiffeId} in the URI SAN of the certificate
     * @throws CertificateException if the certificate contains no SPIFFE ID, more than one SPIFFE ID, or an invalid
     *                              SPIFFE ID, or if its SAN extension cannot be decoded
     */
    public static SpiffeId idFromCertificate(final X509Certificate certificate) throws CertificateException {
        Objects.requireNonNull(certificate, "certificate must not be null");
        return CertificateUtils.getSpiffeId(certificate);
    }

    /**
     * Returns the chain of certificates as an array of {@link X509Certificate}.
     *
     * @return the chain of certificates as an array of {@link X509Certificate}
     */
    public X509Certificate[] getChainArray() {
        return chain.toArray(new X509Certificate[0]);
    }

    /**
     * Marshals the certificate chain of the X.509-SVID into PEM-encoded certificate blocks, one block
     * for each certificate, with the leaf certificate first.
     * <p>
     * Together with {@link #marshalPrivateKey()}, the result can be parsed back into an X.509-SVID with
     * {@link #parse(byte[], byte[])} or {@link #load(Path, Path)}. The hint is not part of the marshaled
     * material: pass it to {@link #parse(byte[], byte[], String)} to keep it.
     *
     * @return an array of bytes with the certificate chain encoded as PEM certificates
     * @throws X509SvidException if a certificate of the chain cannot be encoded
     */
    public byte[] marshalCertificates() throws X509SvidException {
        ByteArrayOutputStream pem = new ByteArrayOutputStream();
        for (X509Certificate certificate : chain) {
            byte[] der = encodeCertificate(certificate);
            byte[] pemBlock = CertificateUtils.toPemBlock(CertificateUtils.PEM_CERTIFICATE_LABEL, der);
            pem.write(pemBlock, 0, pemBlock.length);
        }
        return pem.toByteArray();
    }

    /**
     * Marshals the private key of the X.509-SVID into a PEM-encoded PKCS#8 private key block
     * ({@code PRIVATE KEY}).
     * <p>
     * Together with {@link #marshalCertificates()}, the result can be parsed back into an X.509-SVID with
     * {@link #parse(byte[], byte[])} or {@link #load(Path, Path)}.
     * <p>
     * The result contains the unencrypted private key: protect it accordingly, for example by writing it
     * to a file that only the workload can read.
     *
     * @return an array of bytes with the private key encoded as a PEM PKCS#8 private key
     * @throws X509SvidException if the private key cannot be encoded as PKCS#8
     */
    public byte[] marshalPrivateKey() throws X509SvidException {
        return CertificateUtils.toPemBlock(CertificateUtils.PEM_PRIVATE_KEY_LABEL, encodePrivateKey());
    }

    /**
     * Marshals the certificate chain of the X.509-SVID into ASN.1 DER-encoded certificates,
     * concatenated with no intermediate padding, with the leaf certificate first.
     * <p>
     * Together with {@link #marshalRawPrivateKey()}, the result can be parsed back into an X.509-SVID with
     * {@link #parseRaw(byte[], byte[])}. The hint is not part of the marshaled material: pass it to
     * {@link #parseRaw(byte[], byte[], String)} to keep it.
     *
     * @return an array of bytes with the certificate chain encoded as concatenated ASN.1 DER certificates
     * @throws X509SvidException if a certificate of the chain cannot be encoded
     */
    public byte[] marshalRawCertificates() throws X509SvidException {
        ByteArrayOutputStream der = new ByteArrayOutputStream();
        for (X509Certificate certificate : chain) {
            byte[] encoded = encodeCertificate(certificate);
            der.write(encoded, 0, encoded.length);
        }
        return der.toByteArray();
    }

    /**
     * Marshals the private key of the X.509-SVID into a PKCS#8 ASN.1 DER-encoded private key.
     * <p>
     * Together with {@link #marshalRawCertificates()}, the result can be parsed back into an X.509-SVID with
     * {@link #parseRaw(byte[], byte[])}.
     * <p>
     * The result contains the unencrypted private key: protect it accordingly, for example by writing it
     * to a file that only the workload can read.
     *
     * @return an array of bytes with the private key encoded as a PKCS#8 ASN.1 DER private key
     * @throws X509SvidException if the private key cannot be encoded as PKCS#8
     */
    public byte[] marshalRawPrivateKey() throws X509SvidException {
        return encodePrivateKey();
    }

    private static byte[] encodeCertificate(final X509Certificate certificate) throws X509SvidException {
        try {
            return certificate.getEncoded();
        } catch (CertificateEncodingException e) {
            throw new X509SvidException("Certificate could not be encoded", e);
        }
    }

    private byte[] encodePrivateKey() throws X509SvidException {
        final byte[] encoded = PKCS8_FORMAT.equals(privateKey.getFormat()) ? privateKey.getEncoded() : null;
        if (encoded == null) {
            throw new X509SvidException("Private key could not be encoded as PKCS#8");
        }
        return encoded;
    }

    private static X509Svid createX509Svid(final byte[] certsBytes,
                                           final byte[] privateKeyBytes,
                                           final KeyFileFormat keyFileFormat,
                                           final String hint) throws X509SvidException {

        final List<X509Certificate> x509Certificates = generateX509Certificates(certsBytes);
        final PrivateKey privateKey = generatePrivateKey(privateKeyBytes, keyFileFormat, x509Certificates);
        final SpiffeId spiffeId = getSpiffeId(x509Certificates);

        X509SvidProfile.validateLeafSpiffeId(spiffeId);
        validateLeafCertificate(x509Certificates.get(0));

        // there are intermediate CA certificates
        if (x509Certificates.size() > 1) {
            validateSigningCertificates(x509Certificates);
        }

        return new X509Svid(spiffeId, x509Certificates, privateKey, hint);
    }

    private static SpiffeId getSpiffeId(final List<X509Certificate> x509Certificates) throws X509SvidException {
        final SpiffeId spiffeId;
        try {
            X509Certificate leaf = x509Certificates.get(0);
            X509SvidProfile.validateLeafHasSingleUriSan(leaf);
            spiffeId = CertificateUtils.getSpiffeId(leaf);
        } catch (CertificateException e) {
            throw new X509SvidException(e.getMessage(), e);
        }
        return spiffeId;
    }

    private static PrivateKey generatePrivateKey(final byte[] privateKeyBytes,
                                                 final KeyFileFormat keyFileFormat,
                                                 final List<X509Certificate> x509Certificates)
            throws X509SvidException {

        final String publicKeyCertAlgorithm = x509Certificates.get(0).getPublicKey().getAlgorithm();
        final AsymmetricKeyAlgorithm algorithm = AsymmetricKeyAlgorithm.parse(publicKeyCertAlgorithm);
        final PrivateKey privateKey;
        try {
            privateKey = CertificateUtils.generatePrivateKey(privateKeyBytes, algorithm, keyFileFormat);
        } catch (InvalidKeySpecException | InvalidKeyException | NoSuchAlgorithmException e) {
            throw new X509SvidException("Private Key could not be parsed from key bytes", e);
        }
        return privateKey;
    }

    private static List<X509Certificate> generateX509Certificates(final byte[] certsBytes) throws X509SvidException {
        final List<X509Certificate> x509Certificates;
        try {
            x509Certificates = CertificateUtils.generateCertificates(certsBytes);
        } catch (CertificateParsingException e) {
            throw new X509SvidException("Certificate could not be parsed from cert bytes", e);
        }
        return x509Certificates;
    }

    private static void validateSigningCertificates(final List<X509Certificate> certificates) throws X509SvidException {
        for (int i = 1; i < certificates.size(); i++) {
            verifyCaCert(certificates.get(i));
        }
    }

    private static void verifyCaCert(final X509Certificate cert) throws X509SvidException {
        if (!CertificateUtils.isCA(cert)) {
            throw new X509SvidException("Signing certificate must have CA flag set to true");
        }
        if (!CertificateUtils.hasKeyUsageCertSign(cert)) {
            throw new X509SvidException("Signing certificate must have 'keyCertSign' as key usage");
        }
    }

    private static void validateLeafCertificate(final X509Certificate leaf) throws X509SvidException {
        X509SvidProfile.validateLeafCertificate(leaf);
    }
}
