package io.spiffe.provider;

import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.exception.X509SourceException;
import io.spiffe.provider.exception.SpiffeProviderException;
import io.spiffe.svid.x509svid.X509SvidSource;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.X509Source;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.KeyManagerFactorySpi;
import javax.net.ssl.ManagerFactoryParameters;
import java.security.KeyStore;
import java.security.Provider;

/**
 * Implementation of a {@link KeyManagerFactorySpi} to create a {@link KeyManager} that is backed by the Workload API.
 * <p>
 * The Java Security API will call <code>engineGetKeyManagers()</code> to get an instance of a KeyManager.
 * This KeyManager instance is injected with an {@link DefaultX509Source} to obtain the latest X.509 SVIDs updates
 * from the Workload API.
 *
 * @see SpiffeSslContextFactory
 * @see X509SvidSource
 * @see X509SourceManager
 * @see SpiffeSslContextFactory
 */
public final class SpiffeKeyManagerFactory extends KeyManagerFactorySpi {

    private static final Provider PROVIDER = new SpiffeProvider();

    /**
     * Creates a {@link KeyManagerFactory} whose key managers are backed by the given X.509 SVID source, for APIs
     * that accept a {@link KeyManagerFactory} rather than key managers or an {@link javax.net.ssl.SSLContext}.
     * <p>
     * Unlike a factory obtained with {@code KeyManagerFactory.getInstance("Spiffe")}, the returned factory does not
     * use the source handled by the {@link X509SourceManager}. Its {@code getKeyManagers()} method returns an array
     * holding one {@link SpiffeKeyManager} backed by the given source, the same instance on every call. Its
     * {@code init} methods do not need to be called; calls are accepted and their arguments are ignored.
     * <p>
     * An {@link javax.net.ssl.SSLContext} built from these managers does not validate the peer on resumed sessions;
     * the contexts returned by {@link SpiffeSslContextFactory} do.
     *
     * @param x509SvidSource a source of X.509 SVIDs
     * @return a {@link KeyManagerFactory} of algorithm {@value SpiffeProviderConstants#ALGORITHM} backed by the
     * given source
     * @throws NullPointerException if the source is null
     */
    public static KeyManagerFactory forSource(X509SvidSource x509SvidSource) {
        return new SourceKeyManagerFactory(new SpiffeKeyManager(x509SvidSource));
    }

    /**
     * Default method for creating the KeyManager, uses an {@link DefaultX509Source} instance
     * that is handled by the Singleton {@link X509SourceManager}
     *
     * @throws SpiffeProviderException in case there is an error setting up the X.509 source
     */
    @Override
    protected KeyManager[] engineGetKeyManagers() {
        final X509Source x509Source = getX509Source();
        final SpiffeKeyManager spiffeKeyManager = new SpiffeKeyManager(x509Source);
        return new KeyManager[]{spiffeKeyManager};
    }

    /**
     * Creates a new key manager and initializes it with the given X.509 SVID source.
     *
     * @param x509SvidSource an instance of a {@link X509SvidSource}
     * @return an array with an instance of a {@link KeyManager}
     */
    public KeyManager[] engineGetKeyManagers(X509SvidSource x509SvidSource) {
        final SpiffeKeyManager spiffeKeyManager = new SpiffeKeyManager(x509SvidSource);
        return new KeyManager[]{spiffeKeyManager};
    }

    @Override
    protected void engineInit(final KeyStore keyStore, final char[] chars) {
        //no implementation needed
    }

    @Override
    protected void engineInit(final ManagerFactoryParameters managerFactoryParameters) {
        //no implementation needed
    }

    private X509Source getX509Source() {
        try {
            return X509SourceManager.getX509Source();
        } catch (X509SourceException e) {
            throw new SpiffeProviderException("The X.509 source could not be created", e);
        } catch (SocketEndpointAddressException e) {
            throw new SpiffeProviderException("The Workload API Socket endpoint address configured is not valid", e);
        }
    }

    // KeyManagerFactory has only a protected constructor.
    private static final class SourceKeyManagerFactory extends KeyManagerFactory {

        SourceKeyManagerFactory(final SpiffeKeyManager keyManager) {
            super(new KeyManagerFactorySpi() {
                @Override
                protected void engineInit(final KeyStore keyStore, final char[] chars) {
                    // the key manager is bound to its source
                }

                @Override
                protected void engineInit(final ManagerFactoryParameters managerFactoryParameters) {
                    // the key manager is bound to its source
                }

                @Override
                protected KeyManager[] engineGetKeyManagers() {
                    return new KeyManager[]{keyManager};
                }
            }, PROVIDER, SpiffeProviderConstants.ALGORITHM);
        }
    }
}
