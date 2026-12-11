package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link StableSvid} runs a scenario again only when its premise failed and the SVID rotated. It must never turn
 * another failure into a pass.
 */
class StableSvidTest {

    private Authority authority;
    private Peer source;
    private final AtomicInteger runs = new AtomicInteger();

    @BeforeEach
    void createSource() throws Exception {
        authority = new Authority();
        source = new Peer(authority, authority.issueSvid("workload", Instant.now().plus(1, ChronoUnit.HOURS)));
    }

    private void rotate() throws Exception {
        source.svid = authority.issueSvid("workload", Instant.now().plus(1, ChronoUnit.HOURS));
    }

    // Such as a request that the server served after its verifier narrowed, in an attempt during which the SVID
    // happened to rotate. A second attempt would pass.
    @Test
    void anotherAssertionFailure_isReportedAtOnce_evenIfTheSvidRotated() {
        AssertionError served = new AssertionError("the server received the request");

        AssertionError reported = assertThrows(AssertionError.class, () -> StableSvid.run(source, () -> {
            if (runs.incrementAndGet() == 1) {
                rotate();
                throw served;
            }
        }));

        assertSame(served, reported);
        assertEquals(1, runs.get(), "the scenario was run again after a failure that is not about its premise");
    }

    @Test
    void failedPremise_withARotation_runsTheScenarioAgain() throws Exception {
        StableSvid.run(source, () -> {
            if (runs.incrementAndGet() == 1) {
                rotate();
                StableSvid.assertResumed(false, "the second connection made a full handshake");
            }
        });

        assertEquals(2, runs.get());
    }

    @Test
    void failedPremise_withoutARotation_isReported() {
        assertThrows(StableSvid.NotResumed.class, () -> StableSvid.run(source, () -> {
            runs.incrementAndGet();
            StableSvid.assertResumed(false, "the second connection made a full handshake");
        }));

        assertEquals(1, runs.get());
    }

    @Test
    void failedPremise_withARotationOnEveryAttempt_isReportedAfterTheThirdAttempt() {
        assertThrows(StableSvid.NotResumed.class, () -> StableSvid.run(source, () -> {
            runs.incrementAndGet();
            rotate();
            StableSvid.assertResumed(false, "the second connection made a full handshake");
        }));

        assertEquals(3, runs.get());
    }

    // A client that presents another leaf while the source's SVID stayed the same is not a rotation.
    @Test
    void firstConnections_withAnotherLeafWhileTheSourceStayedTheSame_failAtOnceAndNameTheClient() {
        Map<String, BigInteger> presented = new LinkedHashMap<>();
        presented.put("HTTP_CLIENT_HTTP2 TLSv1.2", BigInteger.valueOf(7));
        presented.put("GRPC_NETTY TLSv1.3", BigInteger.valueOf(6));

        AssertionError failure = assertThrows(AssertionError.class,
                () -> StableSvid.allPresentedTheSvid(BigInteger.valueOf(7), BigInteger.valueOf(7), presented));

        assertTrue(failure.getMessage().startsWith("GRPC_NETTY TLSv1.3 presented the leaf with serial 6"),
                failure.getMessage());
    }

    @Test
    void firstConnections_duringARotationOfTheSource_areToBeMadeAgain() {
        Map<String, BigInteger> presented = new LinkedHashMap<>();
        presented.put("HTTP_CLIENT_HTTP2 TLSv1.2", BigInteger.valueOf(7));
        presented.put("GRPC_NETTY TLSv1.3", BigInteger.valueOf(8));

        assertFalse(StableSvid.allPresentedTheSvid(BigInteger.valueOf(7), BigInteger.valueOf(8), presented));
        // Also when every client happened to present the old one: the rotation that the test waits for has passed.
        presented.put("GRPC_NETTY TLSv1.3", BigInteger.valueOf(7));
        assertFalse(StableSvid.allPresentedTheSvid(BigInteger.valueOf(7), BigInteger.valueOf(8), presented));
    }

    @Test
    void firstConnections_thatAllPresentTheSourcesSvid_areAccepted() {
        Map<String, BigInteger> presented = new LinkedHashMap<>();
        presented.put("HTTP_CLIENT_HTTP2 TLSv1.2", BigInteger.valueOf(7));
        presented.put("GRPC_NETTY TLSv1.3", BigInteger.valueOf(7));

        assertTrue(StableSvid.allPresentedTheSvid(BigInteger.valueOf(7), BigInteger.valueOf(7), presented));
    }

    @Test
    void metPremise_runsTheScenarioOnce() throws Exception {
        StableSvid.run(source, () -> {
            runs.incrementAndGet();
            rotate();
            StableSvid.assertResumed(true, "resumed");
        });

        assertEquals(1, runs.get());
    }
}
