package io.spiffe.workloadapi;

import com.google.common.collect.Sets;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jwt.JWTClaimsSet;
import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.exception.JwtSourceException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.utils.TestUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import uk.org.webcompere.systemstubs.environment.EnvironmentVariables;

import java.io.IOException;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static io.spiffe.workloadapi.WorkloadApiClientStub.JWT_TTL;
import static org.junit.jupiter.api.Assertions.*;

class CachedJwtSourceTest {
    private static final SpiffeId TEST_SUBJECT = SpiffeId.parse("spiffe://example.org/workload-server");
    private static final String TEST_AUDIENCE = "aud1";

    private CachedJwtSource jwtSource;
    private WorkloadApiClientStub workloadApiClient;
    private WorkloadApiClientErrorStub workloadApiClientErrorStub;
    private Clock clock;

    @BeforeEach
    void setUp() throws JwtSourceException, SocketEndpointAddressException {
        workloadApiClient = new WorkloadApiClientStub();
        JwtSourceOptions options = JwtSourceOptions.builder().workloadApiClient(workloadApiClient).build();
        System.setProperty(CachedJwtSource.TIMEOUT_SYSTEM_PROPERTY, "PT1S");
        jwtSource = (CachedJwtSource) CachedJwtSource.newSource(options);
        workloadApiClientErrorStub = new WorkloadApiClientErrorStub();

        clock = Clock.fixed(Instant.now(), ZoneId.systemDefault());
        workloadApiClient.setClock(clock);
        jwtSource.setClock(clock);
    }

    @AfterEach
    void tearDown() throws IOException {
        jwtSource.close();
    }

    @Test
    void testGetBundleForTrustDomain() {
        try {
            JwtBundle bundle = jwtSource.getBundleForTrustDomain(TrustDomain.parse("example.org"));
            assertNotNull(bundle);
            assertEquals(TrustDomain.parse("example.org"), bundle.getTrustDomain());
        } catch (BundleNotFoundException e) {
            fail(e);
        }
    }

    @Test
    void testGetBundleForTrustDomain_nullParam() {
        try {
            jwtSource.getBundleForTrustDomain(null);
            fail();
        } catch (NullPointerException e) {
            assertEquals("trustDomain must not be null", e.getMessage());
        } catch (BundleNotFoundException e) {
            fail();
        }
    }

    @Test
    void testGetBundleForTrustDomain_SourceIsClosed_ThrowsIllegalStateException() throws IOException {
        jwtSource.close();
        try {
            jwtSource.getBundleForTrustDomain(TrustDomain.parse("example.org"));
            fail("expected exception");
        } catch (IllegalStateException e) {
            assertEquals("JWT bundle source is closed", e.getMessage());
            assertFalse(workloadApiClient.closed);
        } catch (BundleNotFoundException e) {
            fail("not expected exception", e);
        }
    }

    @Test
    void testJwtBundlesWatcherError_afterInit_keepsBundlesAndAppliesLaterUpdates() throws BundleNotFoundException {
        TrustDomain trustDomain = TrustDomain.parse("example.org");
        JwtBundle initialBundle = jwtSource.getBundleForTrustDomain(trustDomain);

        workloadApiClient.jwtBundlesWatcher.onError(new JwtBundleException("Error processing JWT bundles update"));
        assertSame(initialBundle, jwtSource.getBundleForTrustDomain(trustDomain));

        JwtBundle updatedBundle = new JwtBundle(trustDomain);
        workloadApiClient.jwtBundlesWatcher.onUpdate(JwtBundleSet.of(Collections.singleton(updatedBundle)));
        assertSame(updatedBundle, jwtSource.getBundleForTrustDomain(trustDomain));
    }

    @Test
    void testFetchJwtSvidWithSubject() {
        try {
            JwtSvid svid = jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidWithSubject_ReturnFromCache() {
        try {
            JwtSvid svid = jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/workload-server"), "aud3", "aud2", "aud1");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // call again to get from cache changing the order of the audiences
            svid = jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // call again using different subject
            svid = jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/extra-workload-server"), "aud2", "aud3", "aud1");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/extra-workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(2, workloadApiClient.getFetchJwtSvidCallCount());

            // call again using the same audiences
            svid = jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/extra-workload-server"), "aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/extra-workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(2, workloadApiClient.getFetchJwtSvidCallCount());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidWithSubject_JwtSvidExpiredInCache() {
        try {
            JwtSvid svid = jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // set clock forwards but not enough to expire the JWT SVID in the cache
            jwtSource.setClock(clock.offset(clock, JWT_TTL.dividedBy(2).minus(Duration.ofSeconds(1))));

            // call again to get from cache, fetchJwtSvid call count should not change
            svid = jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // set clock to expire the JWT SVID in the cache
            jwtSource.setClock(clock.offset(clock, JWT_TTL.dividedBy(2).plus(Duration.ofSeconds(1))));

            // call again, fetchJwtSvid call count should increase
            svid = jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(2, workloadApiClient.getFetchJwtSvidCallCount());

        } catch (JwtSvidException e) {
            fail(e);
        }
    }

   @Test
    void testFetchJwtSvidWithSubject_cachedJwtSvidWithoutIssuedAt_refetchesWithoutThrowingNullPointerException() throws JwtSvidException {
        Set<String> audience = Collections.singleton(TEST_AUDIENCE);
        Date expiration = Date.from(clock.instant().plus(JWT_TTL));
        JWTClaimsSet claims = TestUtils.buildJWTClaimSet(audience, TEST_SUBJECT.toString(), expiration);
        KeyPair keyPair = TestUtils.generateECKeyPair(Curve.P_521);
        JwtSvid svidWithoutIssuedAt = JwtSvid.parseInsecure(TestUtils.generateToken(claims, keyPair, "authority1"), audience);

        jwtSource.putCachedJwtSvidsForTest(TEST_SUBJECT, audience, Collections.singletonList(svidWithoutIssuedAt));
        int initialCallCount = workloadApiClient.getFetchJwtSvidCallCount();

        JwtSvid svid = assertDoesNotThrow(() -> jwtSource.fetchJwtSvid(TEST_SUBJECT, TEST_AUDIENCE));

        assertNotNull(svid);
        assertEquals(TEST_SUBJECT, svid.getSpiffeId());
        assertEquals(initialCallCount + 1, workloadApiClient.getFetchJwtSvidCallCount());
    }

    @Test
    void testFetchJwtSvidsWithSubject_laterCachedJwtSvidPastHalfLifetime_refetches() throws JwtSvidException {
        Set<String> audience = Collections.singleton(TEST_AUDIENCE);
        KeyPair keyPair = TestUtils.generateECKeyPair(Curve.P_521);
        Instant now = clock.instant();
        // The first JWT SVID was just issued. The second one has a shorter lifetime and is past its half lifetime.
        JwtSvid fresh = cachedJwtSvid(audience, now, now.plus(JWT_TTL), keyPair);
        JwtSvid pastHalfLifetime = cachedJwtSvid(audience, now.minus(Duration.ofMinutes(4)), now.plus(Duration.ofMinutes(1)), keyPair);

        jwtSource.putCachedJwtSvidsForTest(TEST_SUBJECT, audience, Arrays.asList(fresh, pastHalfLifetime));
        int initialCallCount = workloadApiClient.getFetchJwtSvidCallCount();

        List<JwtSvid> svids = jwtSource.fetchJwtSvids(TEST_SUBJECT, TEST_AUDIENCE);

        assertEquals(initialCallCount + 1, workloadApiClient.getFetchJwtSvidCallCount());
        assertFalse(svids.contains(pastHalfLifetime));
    }

    private static JwtSvid cachedJwtSvid(Set<String> audience, Instant issuedAt, Instant expiry, KeyPair keyPair)
            throws JwtSvidException {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(TEST_SUBJECT.toString())
                .audience(new ArrayList<>(audience))
                .issueTime(Date.from(issuedAt))
                .expirationTime(Date.from(expiry))
                .build();
        return JwtSvid.parseInsecure(TestUtils.generateToken(claims, keyPair, "authority1"), audience);
    }

    @Test
    void testFetchJwtSvidWithSubject_JwtSvidExpiredInCache_MultipleThreads() {
        // test fetchJwtSvid with several threads trying to read and write the cache
        // at the same time, the cache should be updated only once
        try {

            jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // set clock to expire the JWT SVID in the cache
            Clock offset = Clock.offset(clock, JWT_TTL.dividedBy(2).plus(Duration.ofSeconds(1)));
            jwtSource.setClock(offset);
            workloadApiClient.setClock(offset);

            // create a thread pool with 10 threads
            ExecutorService executorService = Executors.newFixedThreadPool(10);

            List<Future<JwtSvid>> futures = new ArrayList<>();

            // create 10 tasks to fetch a JWT SVID
            for (int i = 0; i < 10; i++) {
                futures.add(executorService.submit(() -> jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3")));
            }

            // wait for all tasks to finish
            for (Future<JwtSvid> future : futures) {
                future.get();
            }

            // verify that the cache was updated only once after the JWT SVID expired
            assertEquals(2, workloadApiClient.getFetchJwtSvidCallCount());

        } catch (InterruptedException | ExecutionException | JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidWithoutSubject() {
        try {
            JwtSvid svid = jwtSource.fetchJwtSvid("aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidWithoutSubject_ReturnFromCache() {
        try {
            JwtSvid svid = jwtSource.fetchJwtSvid("aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // call again to get from cache changing the order of the audiences, the call count should not change
            svid = jwtSource.fetchJwtSvid("aud3", "aud2", "aud1");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // call again using different audience, the call count should increase
            svid = jwtSource.fetchJwtSvid("other-audience");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("other-audience"), svid.getAudience());
            assertEquals(2, workloadApiClient.getFetchJwtSvidCallCount());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidWithoutSubject_JwtSvidExpiredInCache() {
        try {
            JwtSvid svid = jwtSource.fetchJwtSvid("aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // set clock forwards but not enough to expire the JWT SVID in the cache
            jwtSource.setClock(clock.offset(clock, JWT_TTL.dividedBy(2).minus(Duration.ofSeconds(1))));

            // call again to get from cache, fetchJwtSvid call count should not change
            svid = jwtSource.fetchJwtSvid("aud3", "aud2", "aud1");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // set clock forwards to expire the JWT SVID in the cache
            jwtSource.setClock(clock.offset(clock, JWT_TTL.dividedBy(2).plus(Duration.ofSeconds(1))));

            // call again, fetchJwtSvid call count should increase
            svid = jwtSource.fetchJwtSvid("aud1", "aud2", "aud3");
            assertNotNull(svid);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals(2, workloadApiClient.getFetchJwtSvidCallCount());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvid_SourceIsClosed_ThrowsIllegalStateException() throws IOException {
        jwtSource.close();
        try {
            jwtSource.fetchJwtSvid("aud1", "aud2", "aud3");
            fail("expected exception");
        } catch (IllegalStateException e) {
            assertEquals("JWT SVID source is closed", e.getMessage());
            assertFalse(workloadApiClient.closed);
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidWithSubject_SourceIsClosed_ThrowsIllegalStateException() throws IOException {
        jwtSource.close();
        try {
            jwtSource.fetchJwtSvid(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            fail("expected exception");
        } catch (IllegalStateException e) {
            assertEquals("JWT SVID source is closed", e.getMessage());
            assertFalse(workloadApiClient.closed);
        } catch (JwtSvidException e) {
            fail(e);
        }
    }


    @Test
    void testFetchJwtSvidsWithSubject() {
        try {
            List<JwtSvid> svids = jwtSource.fetchJwtSvids(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            assertNotNull(svids);
            assertEquals(1, svids.size());
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svids.get(0).getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svids.get(0).getAudience());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidsWithSubject_ReturnFromCache() {
        try {
            List<JwtSvid> svids = jwtSource.fetchJwtSvids(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            assertNotNull(svids);
            assertEquals(1, svids.size());
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svids.get(0).getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svids.get(0).getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // call again to get from cache changing the order of the audiences
            svids = jwtSource.fetchJwtSvids(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            assertNotNull(svids);
            assertEquals(1, svids.size());
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svids.get(0).getSpiffeId());
            assertEquals(Sets.newHashSet("aud3", "aud2", "aud1"), svids.get(0).getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // call again using different audience
            svids = jwtSource.fetchJwtSvids(SpiffeId.parse("spiffe://example.org/workload-server"), "other-audience");
            assertNotNull(svids);
            assertEquals(1, svids.size());
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svids.get(0).getSpiffeId());
            assertEquals(Sets.newHashSet("other-audience"), svids.get(0).getAudience());
            assertEquals(2, workloadApiClient.getFetchJwtSvidCallCount());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidsWithoutSubject() {
        try {
            List<JwtSvid> svids = jwtSource.fetchJwtSvids("aud1", "aud2", "aud3");
            assertNotNull(svids);
            assertEquals(svids.size(), 2);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svids.get(0).getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svids.get(0).getAudience());
            assertEquals(SpiffeId.parse("spiffe://example.org/extra-workload-server"), svids.get(1).getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svids.get(1).getAudience());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidsWithoutSubject_ReturnFromCache() {
        try {
            List<JwtSvid> svids = jwtSource.fetchJwtSvids("aud1", "aud2", "aud3");
            assertNotNull(svids);
            assertEquals(svids.size(), 2);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svids.get(0).getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svids.get(0).getAudience());
            assertEquals(SpiffeId.parse("spiffe://example.org/extra-workload-server"), svids.get(1).getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svids.get(1).getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // call again to get from cache changing the order of the audiences
            svids = jwtSource.fetchJwtSvids("aud2", "aud3", "aud1");
            assertNotNull(svids);
            assertEquals(svids.size(), 2);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svids.get(0).getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svids.get(0).getAudience());
            assertEquals(SpiffeId.parse("spiffe://example.org/extra-workload-server"), svids.get(1).getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svids.get(1).getAudience());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // call again using different audience
            svids = jwtSource.fetchJwtSvids("other-audience");
            assertNotNull(svids);
            assertEquals(svids.size(), 2);
            assertEquals(SpiffeId.parse("spiffe://example.org/workload-server"), svids.get(0).getSpiffeId());
            assertEquals(Sets.newHashSet("other-audience"), svids.get(0).getAudience());
            assertEquals(SpiffeId.parse("spiffe://example.org/extra-workload-server"), svids.get(1).getSpiffeId());
            assertEquals(Sets.newHashSet("other-audience"), svids.get(1).getAudience());
            assertEquals(2, workloadApiClient.getFetchJwtSvidCallCount());
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvids_SourceIsClosed_ThrowsIllegalStateException() throws IOException {
        jwtSource.close();
        try {
            jwtSource.fetchJwtSvids("aud1", "aud2", "aud3");
            fail("expected exception");
        } catch (IllegalStateException e) {
            assertEquals("JWT SVID source is closed", e.getMessage());
            assertFalse(workloadApiClient.closed);
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidsWithSubject_SourceIsClosed_ThrowsIllegalStateException() throws IOException {
        jwtSource.close();
        try {
            jwtSource.fetchJwtSvids(SpiffeId.parse("spiffe://example.org/workload-server"), "aud1", "aud2", "aud3");
            fail("expected exception");
        } catch (IllegalStateException e) {
            assertEquals("JWT SVID source is closed", e.getMessage());
            assertFalse(workloadApiClient.closed);
        } catch (JwtSvidException e) {
            fail(e);
        }
    }

    @Test
    void testFetchJwtSvidWithoutSubject_svidPicker_picksFromCachedSvids() throws Exception {
        AtomicInteger pickerCalls = new AtomicInteger();
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .workloadApiClient(workloadApiClient)
                .svidPicker(svids -> {
                    pickerCalls.incrementAndGet();
                    return svids.stream().filter(svid -> "internal".equals(svid.getHint())).findFirst().orElse(null);
                })
                .build();

        try (CachedJwtSource source = (CachedJwtSource) CachedJwtSource.newSource(options)) {
            source.setClock(clock);

            JwtSvid svid = source.fetchJwtSvid("aud1", "aud2", "aud3");
            assertEquals(SpiffeId.parse("spiffe://example.org/extra-workload-server"), svid.getSpiffeId());
            assertEquals(Sets.newHashSet("aud1", "aud2", "aud3"), svid.getAudience());
            assertEquals("internal", svid.getHint());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());

            // served from the cache: the picker chooses again from the cached JWT SVIDs
            JwtSvid cachedSvid = source.fetchJwtSvid("aud3", "aud2", "aud1");
            assertSame(svid, cachedSvid);
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());
            assertEquals(2, pickerCalls.get());
        }
    }

    @Test
    void testFetchJwtSvidWithSubject_svidPicker_picksFromCachedSvidsOfSubject() throws Exception {
        List<List<JwtSvid>> pickerCalls = new ArrayList<>();
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .workloadApiClient(workloadApiClient)
                .svidPicker(svids -> {
                    pickerCalls.add(svids);
                    return svids.get(0);
                })
                .build();

        try (CachedJwtSource source = (CachedJwtSource) CachedJwtSource.newSource(options)) {
            source.setClock(clock);

            JwtSvid svid = source.fetchJwtSvid(TEST_SUBJECT, TEST_AUDIENCE);
            assertEquals(TEST_SUBJECT, svid.getSpiffeId());
            assertEquals(1, pickerCalls.size());
            assertEquals(Collections.singletonList(svid), pickerCalls.get(0));
        }
    }

    @Test
    void testFetchJwtSvid_svidPickerReturnsNull_throwsJwtSvidException() throws Exception {
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .workloadApiClient(workloadApiClient)
                .svidPicker(svids -> null)
                .build();

        try (CachedJwtSource source = (CachedJwtSource) CachedJwtSource.newSource(options)) {
            source.setClock(clock);

            JwtSvidException e = assertThrows(JwtSvidException.class, () -> source.fetchJwtSvid(TEST_AUDIENCE));
            assertEquals("No JWT SVID was selected from the JWT SVIDs returned by the Workload API", e.getMessage());

            e = assertThrows(JwtSvidException.class, () -> source.fetchJwtSvid(TEST_SUBJECT, TEST_AUDIENCE));
            assertEquals("No JWT SVID was selected from the JWT SVIDs returned by the Workload API", e.getMessage());

            // the JWT SVIDs fetched for the audience are still cached
            assertEquals(2, source.fetchJwtSvids(TEST_AUDIENCE).size());
            assertEquals(2, workloadApiClient.getFetchJwtSvidCallCount());
        }
    }

    @Test
    void testFetchJwtSvid_svidPickerModifyingSvids_doesNotChangeCache() throws Exception {
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .workloadApiClient(workloadApiClient)
                .svidPicker(svids -> svids.remove(0))
                .build();

        try (CachedJwtSource source = (CachedJwtSource) CachedJwtSource.newSource(options)) {
            source.setClock(clock);

            JwtSvidException e = assertThrows(JwtSvidException.class, () -> source.fetchJwtSvid(TEST_AUDIENCE));
            assertEquals("Error selecting a JWT SVID from the JWT SVIDs returned by the Workload API", e.getMessage());
            assertTrue(e.getCause() instanceof UnsupportedOperationException);

            List<JwtSvid> svids = source.fetchJwtSvids(TEST_AUDIENCE);
            assertEquals(2, svids.size());
            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());
        }
    }

    @Test
    void testFetchJwtSvidWithSubject_svidPicker_pickedCachedJwtSvidExpired_refetches() throws Exception {
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .workloadApiClient(workloadApiClient)
                .svidPicker(svids -> svids.get(svids.size() - 1))
                .build();

        try (CachedJwtSource source = (CachedJwtSource) CachedJwtSource.newSource(options)) {
            Set<String> audience = Collections.singleton(TEST_AUDIENCE);
            KeyPair keyPair = TestUtils.generateECKeyPair(Curve.P_521);
            Instant now = clock.instant();
            // The picker selects the last cached JWT SVID, which has a shorter lifetime than the first one.
            JwtSvid longLived = cachedJwtSvid(audience, now, now.plus(Duration.ofHours(1)), keyPair);
            JwtSvid shortLived = cachedJwtSvid(audience, now, now.plus(JWT_TTL), keyPair);
            source.putCachedJwtSvidsForTest(TEST_SUBJECT, audience, Arrays.asList(longLived, shortLived));

            // The picked JWT SVID has expired, while the first one is still within the first half of its lifetime.
            Clock later = Clock.offset(clock, JWT_TTL.plus(Duration.ofSeconds(1)));
            source.setClock(later);
            workloadApiClient.setClock(later);

            JwtSvid svid = source.fetchJwtSvid(TEST_SUBJECT, TEST_AUDIENCE);

            assertEquals(1, workloadApiClient.getFetchJwtSvidCallCount());
            assertNotSame(shortLived, svid);
            assertTrue(svid.getExpiry().toInstant().isAfter(later.instant()));
        }
    }

    @Test
    void newSource_success() {
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .workloadApiClient(workloadApiClient)
                .initTimeout(Duration.ofSeconds(0))
                .build();
        try {
            JwtSource jwtSource = CachedJwtSource.newSource(options);
            assertNotNull(jwtSource);
        } catch (SocketEndpointAddressException | JwtSourceException e) {
            fail(e);
        }
    }

    @Test
    void newSource_nullParam() {
        try {
            CachedJwtSource.newSource(null);
            fail();
        } catch (NullPointerException e) {
            assertEquals("options must not be null", e.getMessage());
        } catch (SocketEndpointAddressException | JwtSourceException e) {
            fail();
        }
    }

    @Test
    void newSource_errorFetchingJwtBundles() {
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .workloadApiClient(workloadApiClientErrorStub)
                .spiffeSocketPath("unix:/tmp/test")
                .build();
        try {
            CachedJwtSource.newSource(options);
            fail();
        } catch (JwtSourceException e) {
            assertEquals("Error creating JWT source", e.getMessage());
            assertEquals("Error fetching JwtBundleSet", e.getCause().getMessage());
        } catch (Exception e) {
            fail();
        }
    }

    @Test
    void newSource_FailsBecauseOfTimeOut() throws Exception {
        try {
            JwtSourceOptions options = JwtSourceOptions
                    .builder()
                    .spiffeSocketPath("unix:/tmp/test")
                    .build();
            CachedJwtSource.newSource(options);
            fail();
        } catch (JwtSourceException e) {
            assertEquals("Error creating JWT source", e.getMessage());
            assertEquals("Timeout waiting for JWT bundles update", e.getCause().getMessage());
        } catch (SocketEndpointAddressException e) {
            fail();
        }
    }

    @Test
    void newSource_timeout_retryWithSameOptions_createsNewClient() {
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .spiffeSocketPath("unix:/tmp/test")
                .build();

        for (int attempt = 0; attempt < 2; attempt++) {
            JwtSourceException e = assertThrows(JwtSourceException.class, () -> CachedJwtSource.newSource(options));
            assertEquals("Timeout waiting for JWT bundles update", e.getCause().getMessage());
        }

        assertNull(options.getWorkloadApiClient());
        assertNull(options.getInitTimeout());
    }

    @Test
    void newSource_subSecondTimeout_waitsForTheWholeTimeout() {
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .spiffeSocketPath("unix:/tmp/test")
                .initTimeout(Duration.ofMillis(500))
                .build();

        long start = System.nanoTime();
        JwtSourceException e = assertThrows(JwtSourceException.class, () -> CachedJwtSource.newSource(options));
        long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

        assertEquals("Timeout waiting for JWT bundles update", e.getCause().getMessage());
        assertTrue(elapsedMillis >= 500, "newSource gave up after " + elapsedMillis + " ms, before the 500 ms timeout");
    }

    @ParameterizedTest
    @ValueSource(strings = {"PT0S", "PT5S"})
    void newSource_interruptedWhileWaiting_failsAndKeepsTheInterruptStatus(String initTimeout) {
        WorkloadApiClientStub silentClient = new WorkloadApiClientStub() {
            @Override
            public void watchJwtBundles(Watcher<JwtBundleSet> watcher) {
                // never sends an update
            }
        };
        JwtSourceOptions options = JwtSourceOptions
                .builder()
                .workloadApiClient(silentClient)
                .initTimeout(Duration.parse(initTimeout))
                .build();

        Thread.currentThread().interrupt();
        try {
            JwtSourceException e = assertThrows(JwtSourceException.class, () -> CachedJwtSource.newSource(options));
            assertEquals("Error creating JWT source", e.getMessage());
            assertTrue(e.getCause() instanceof InterruptedException);
            assertTrue(Thread.currentThread().isInterrupted());
            assertFalse(silentClient.closed);
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void newSource_DefaultSocketAddress() throws Exception {
        new EnvironmentVariables(Address.SOCKET_ENV_VARIABLE, "unix:/tmp/test").execute(() -> {
            try {
                CachedJwtSource.newSource();
                fail();
            } catch (JwtSourceException e) {
                assertEquals("Error creating JWT source", e.getMessage());
            } catch (SocketEndpointAddressException e) {
                fail();
            }
        });
    }

    @Test
    void newSource_noSocketAddress() throws Exception {
        new EnvironmentVariables(Address.SOCKET_ENV_VARIABLE, "").execute(() -> {
            try {
                CachedJwtSource.newSource();
                fail();
            } catch (SocketEndpointAddressException e) {
                fail();
            } catch (IllegalStateException e) {
                assertEquals("Endpoint Socket Address Environment Variable is not set: SPIFFE_ENDPOINT_SOCKET", e.getMessage());
            }
        });
    }

    @Test
    void testFetchJwtSvids_cacheContainsEmptyList_refetchesFromWorkloadApi() throws JwtSvidException, JwtSourceException, SocketEndpointAddressException {
        // Test that if cache somehow contains empty list (edge case), it refetches
        JwtSourceOptions options = JwtSourceOptions.builder()
                .workloadApiClient(workloadApiClient)
                .initTimeout(Duration.ofSeconds(0))
                .build();
        CachedJwtSource customJwtSource = (CachedJwtSource) CachedJwtSource.newSource(options);
        customJwtSource.setClock(clock);

        try {
            // Seed cache with empty list to simulate edge case
            Set<String> audiences = Collections.singleton(TEST_AUDIENCE);
            customJwtSource.putCachedJwtSvidsForTest(TEST_SUBJECT, audiences, Collections.emptyList());

            int initialCallCount = workloadApiClient.getFetchJwtSvidCallCount();

            // Fetch should refetch from Workload API (empty list in cache triggers refetch)
            List<JwtSvid> svids = customJwtSource.fetchJwtSvids(TEST_SUBJECT, TEST_AUDIENCE);
            assertNotNull(svids);
            assertEquals(1, svids.size());
            // Should have called Workload API
            assertEquals(initialCallCount + 1, workloadApiClient.getFetchJwtSvidCallCount());

            // Subsequent fetch should NOT call Workload API again (proves valid list was cached after refetch)
            List<JwtSvid> svids2 = customJwtSource.fetchJwtSvids(TEST_SUBJECT, TEST_AUDIENCE);
            assertNotNull(svids2);
            assertEquals(1, svids2.size());
            assertEquals(initialCallCount + 1, workloadApiClient.getFetchJwtSvidCallCount());
        } finally {
            customJwtSource.close();
        }
    }

    @Test
    void testFetchJwtSvids_workloadApiReturnsEmptyList_throwsJwtSvidException() throws JwtSourceException, SocketEndpointAddressException {
        // Create a custom client that always returns empty list
        WorkloadApiClientStub emptyListClient = new WorkloadApiClientStub() {
            @Override
            public List<JwtSvid> fetchJwtSvids(SpiffeId subject, String audience, String... extraAudience) throws JwtSvidException {
                super.fetchJwtSvids(subject, audience, extraAudience); // increment counter
                return Collections.emptyList();
            }
        };
        emptyListClient.setClock(clock);

        JwtSourceOptions options = JwtSourceOptions.builder()
                .workloadApiClient(emptyListClient)
                .initTimeout(Duration.ofSeconds(0))
                .build();
        CachedJwtSource customJwtSource = (CachedJwtSource) CachedJwtSource.newSource(options);
        customJwtSource.setClock(clock);

        try {
            JwtSvidException exception = assertThrows(JwtSvidException.class,
                    () -> customJwtSource.fetchJwtSvids(TEST_SUBJECT, TEST_AUDIENCE));
            assertEquals("Workload API returned empty JWT SVID list", exception.getMessage());
        } finally {
            customJwtSource.close();
        }
    }

    @Test
    void testFetchJwtSvids_emptyListNeverCached() throws JwtSvidException, JwtSourceException, SocketEndpointAddressException {
        // Create a custom client that returns empty list on first call, then valid SVIDs
        final int[] callCount = new int[1];
        WorkloadApiClientStub customClient = new WorkloadApiClientStub() {
            @Override
            public List<JwtSvid> fetchJwtSvids(SpiffeId subject, String audience, String... extraAudience) throws JwtSvidException {
                callCount[0]++;
                if (callCount[0] == 1) {
                    return Collections.emptyList();
                } else {
                    return super.fetchJwtSvids(subject, audience, extraAudience);
                }
            }
        };
        customClient.setClock(clock);

        JwtSourceOptions options = JwtSourceOptions.builder()
                .workloadApiClient(customClient)
                .initTimeout(Duration.ofSeconds(0))
                .build();
        CachedJwtSource customJwtSource = (CachedJwtSource) CachedJwtSource.newSource(options);
        customJwtSource.setClock(clock);

        try {
            // First call returns empty, should throw (empty list is not cached)
            JwtSvidException exception = assertThrows(JwtSvidException.class,
                    () -> customJwtSource.fetchJwtSvids(TEST_SUBJECT, TEST_AUDIENCE));
            assertEquals("Workload API returned empty JWT SVID list", exception.getMessage());

            // Verify empty list was not cached: second call should fetch again and succeed
            int callCountBeforeSecondCall = callCount[0];
            List<JwtSvid> svids = customJwtSource.fetchJwtSvids(TEST_SUBJECT, TEST_AUDIENCE);
            assertNotNull(svids);
            assertEquals(1, svids.size());
            // Verify that second call actually made a fetch (callCount increased)
            assertEquals(callCountBeforeSecondCall + 1, callCount[0]);
        } finally {
            customJwtSource.close();
        }
    }
}

