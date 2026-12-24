package io.spiffe.provider;

import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.svid.x509svid.X509SvidSource;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;
import java.net.Socket;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Objects;

import static io.spiffe.provider.SpiffeProviderConstants.DEFAULT_ALIAS;

/**
 * Represents an X.509 key manager for the SPIFFE provider.
 * <p>
 * Provides the chain of X.509 certificates and the private key to be used in secure socket negotiations.
 * <p>
 * An alias returned by a {@code choose...Alias} method stands for the SVID that was current at that moment: the private
 * key and the certificate chain read with that same {@code String} instance belong to it, even if the SVID rotates in
 * between. After both have been read, and for any other alias equal to {@link SpiffeProviderConstants#DEFAULT_ALIAS},
 * the current SVID is used.
 */
public final class SpiffeKeyManager extends X509ExtendedKeyManager {

    private final X509SvidSource x509SvidSource;
    final ChosenSvids chosenSvids = new ChosenSvids();

    /**
     * Constructor.
     *
     * @param x509SvidSource source of X.509 SVIDs
     */
    public SpiffeKeyManager(X509SvidSource x509SvidSource) {
        Objects.requireNonNull(x509SvidSource, "x509SvidSource must not be null");
        this.x509SvidSource = x509SvidSource;
    }

    /**
     * Returns the X.509 certificates chain associated with the given alias.
     *
     * @return the certificate chain (ordered with the leaf certificate first and the intermediate CA certificates),
     * or an empty Array if the alias is not 'Spiffe'.
     */
    @Override
    public X509Certificate[] getCertificateChain(final String alias) {
        chosenSvids.releaseDropped();
        if (!Objects.equals(alias, DEFAULT_ALIAS)) {
            return new X509Certificate[0];
        }
        return getSvid(alias, ChosenSvids.Part.CERTIFICATE_CHAIN).getChainArray();
    }

    /**
     * Returns the private key handled by this key manager.
     *
     * @param alias a key entry, as this KeyManager only handles one identity, i.e. one SVID,
     *              it will return the PrivateKey if the given alias is 'Spiffe'.
     * @return the {@link PrivateKey} handled by this key manager, or null if the alias is not 'Spiffe'
     */
    @Override
    public PrivateKey getPrivateKey(final String alias) {
        chosenSvids.releaseDropped();
        // if the alias specified is not the alias handled by the current KeyManager, return null
        if (!Objects.equals(alias, DEFAULT_ALIAS)) {
            return null;
        }

        return getSvid(alias, ChosenSvids.Part.PRIVATE_KEY).getPrivateKey();
    }


    @Override
    public String[] getClientAliases(final String keyType, final Principal[] issuers) {
        return getAliases(keyType);
    }

    @Override
    public String chooseClientAlias(final String[] keyTypes, final Principal[] issuers, final Socket socket) {
        return chooseAlias(keyTypes);
    }

    @Override
    public String chooseEngineClientAlias(final String[] keyTypes, final Principal[] issuers, final SSLEngine sslEngine) {
        return chooseAlias(keyTypes);
    }

    @Override
    public String[] getServerAliases(final String keyType, final Principal[] issuers) {
        return getAliases(keyType);
    }

    @Override
    public String chooseEngineServerAlias(final String keyType, final Principal[] issuers, final SSLEngine sslEngine) {
        return chooseAlias(keyType);
    }

    @Override
    public String chooseServerAlias(final String keyType, final Principal[] issuers, final Socket socket) {
        return chooseAlias(keyType);
    }

    // If the algorithm of the SVID's private key is one of the key types, returns an alias that stands for that SVID.
    // Otherwise returns null.
    private String chooseAlias(final String... keyTypes) {
        chosenSvids.releaseDropped();
        final X509Svid x509Svid = x509SvidSource.getX509Svid();
        return isSupported(x509Svid, keyTypes) ? chosenSvids.choose(x509Svid) : null;
    }

    private String[] getAliases(final String keyType) {
        chosenSvids.releaseDropped();
        final String alias = isSupported(x509SvidSource.getX509Svid(), keyType) ? DEFAULT_ALIAS : null;
        return new String[]{alias};
    }

    private static boolean isSupported(final X509Svid x509Svid, final String... keyTypes) {
        return Arrays.asList(keyTypes).contains(x509Svid.getPrivateKey().getAlgorithm());
    }

    // Returns the SVID that the alias was chosen for, or the current one.
    private X509Svid getSvid(final String alias, final ChosenSvids.Part part) {
        // Also read for a chosen alias: the handshake has to fail if the source has no SVID anymore, or was closed.
        final X509Svid current = Objects.requireNonNull(x509SvidSource.getX509Svid(), "the source has no X.509 SVID");
        final X509Svid chosen = chosenSvids.read(alias, part);
        return chosen != null ? chosen : current;
    }
}
