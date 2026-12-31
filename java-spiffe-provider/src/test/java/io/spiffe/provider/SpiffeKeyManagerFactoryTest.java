package io.spiffe.provider;

import io.spiffe.exception.X509SvidException;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.svid.x509svid.X509SvidSource;
import io.spiffe.workloadapi.X509Source;
import org.junit.jupiter.api.Test;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.ManagerFactoryParameters;
import java.lang.reflect.Field;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.X509Certificate;

import static io.spiffe.provider.SpiffeProviderConstants.DEFAULT_ALIAS;
import static io.spiffe.utils.TestUtils.toUri;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SpiffeKeyManagerFactoryTest {

    @Test
    void engineGetKeyManagers_usingX509SourceManager() throws NoSuchFieldException, IllegalAccessException {
        // init singleton with an instance
        Field field = X509SourceManager.class.getDeclaredField("x509Source");
        field.setAccessible(true);
        X509Source source = new X509SourceStub();
        field.set(null, source);

        KeyManager[] keyManagers = new SpiffeKeyManagerFactory().engineGetKeyManagers();
        SpiffeKeyManager keyManager = (SpiffeKeyManager) keyManagers[0];

        X509Certificate[] chain = keyManager.getCertificateChain(DEFAULT_ALIAS);
        X509Certificate certificate = chain[0];

        assertEquals(source.getX509Svid().getChain().get(0), certificate);
    }

    @Test
    void engineGetKeyManagers_passingAX509SvidSource() throws URISyntaxException, X509SvidException {
        Path cert = Paths.get(toUri("testdata/cert.pem"));
        Path key = Paths.get(toUri("testdata/key.pem"));
        X509Svid svid = X509Svid.load(cert, key);
        X509SvidSource x509SvidSource = () -> svid;

        KeyManager[] keyManagers = new SpiffeKeyManagerFactory().engineGetKeyManagers(x509SvidSource);
        SpiffeKeyManager keyManager = (SpiffeKeyManager) keyManagers[0];

        assertEquals(svid.getChainArray()[0], keyManager.getCertificateChain(DEFAULT_ALIAS)[0]);
    }

    @Test
    void engineGetKeyManagers_nullParameter() {
        try {
            new SpiffeKeyManagerFactory().engineGetKeyManagers(null);
        } catch (NullPointerException e) {
            assertEquals("x509SvidSource must not be null", e.getMessage());
        }
    }

    @Test
    void engineInit() {
        new SpiffeKeyManagerFactory().engineInit(null);
        new SpiffeKeyManagerFactory().engineInit(null, null);

    }

    @Test
    void forSource_returnsKeyManagerBackedByTheSource() throws Exception {
        X509Source source = new X509SourceStub();

        KeyManagerFactory factory = SpiffeKeyManagerFactory.forSource(source);
        factory.init(null, null);
        KeyManager[] keyManagers = factory.getKeyManagers();

        assertEquals(SpiffeProviderConstants.ALGORITHM, factory.getAlgorithm());
        assertEquals(1, keyManagers.length);
        SpiffeKeyManager keyManager = (SpiffeKeyManager) keyManagers[0];
        assertEquals(source.getX509Svid().getChain().get(0), keyManager.getCertificateChain(DEFAULT_ALIAS)[0]);
        assertEquals(source.getX509Svid().getPrivateKey(), keyManager.getPrivateKey(DEFAULT_ALIAS));
        assertSame(keyManager, factory.getKeyManagers()[0]);
    }

    @Test
    void forSource_initWithParametersIsIgnored() throws Exception {
        X509Source source = new X509SourceStub();

        KeyManagerFactory factory = SpiffeKeyManagerFactory.forSource(source);
        factory.init(new ManagerFactoryParameters() { });
        SpiffeKeyManager keyManager = (SpiffeKeyManager) factory.getKeyManagers()[0];

        assertEquals(source.getX509Svid().getChain().get(0), keyManager.getCertificateChain(DEFAULT_ALIAS)[0]);
    }

    @Test
    void forSource_nullSource() {
        NullPointerException e = assertThrows(NullPointerException.class,
                () -> SpiffeKeyManagerFactory.forSource(null));
        assertEquals("x509SvidSource must not be null", e.getMessage());
    }
}
