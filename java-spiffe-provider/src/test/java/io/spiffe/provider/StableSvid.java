package io.spiffe.provider;

import io.spiffe.workloadapi.X509Source;

import java.math.BigInteger;
import java.util.Map;

/**
 * Runs a test scenario that expects a later connection to resume the session of an earlier one, against a source
 * whose X.509-SVID rotates on its own, such as SPIRE's.
 * <p>
 * SPIRE rotates the short-lived X.509-SVID of the integration tests about every 30 seconds. A client drops a session
 * that it negotiated with an SVID other than its current one. So when a rotation lands inside a handshake, after the
 * client presented the old SVID and before the handshake ended, the client drops the session it has just negotiated,
 * and its next connection is a full handshake instead of a resumption. That is what the client is meant to do, and
 * {@code TlsSessionRevalidationTest} covers it, but it breaks the premise of a scenario that is not about rotation.
 * <p>
 * A scenario reports that premise with {@link #assertResumed}: a connection that it expected to resume a session
 * made a full handshake. Only that failure, and only if the SVID rotated while the scenario ran, makes the scenario
 * run again from the start, at most twice. Every other failure is reported at once, whether or not the SVID rotated:
 * an assertion about what a rejected peer could do must never pass because a later attempt went well.
 */
final class StableSvid {

    private static final int ATTEMPTS = 3;

    interface Scenario {
        void run() throws Exception;
    }

    /** A connection that the scenario expected to resume a session made a full handshake. */
    static final class NotResumed extends AssertionError {
        private static final long serialVersionUID = 1L;

        NotResumed(String message) {
            super(message);
        }
    }

    private StableSvid() {
    }

    /**
     * States the premise of a scenario. Call it after the assertions that hold for a full handshake as well, such as
     * that a rejected peer was rejected and delivered no data, so that those are evaluated on every attempt.
     */
    static void assertResumed(boolean resumed, String message) {
        if (!resumed) {
            throw new NotResumed(message);
        }
    }

    static void run(X509Source source, Scenario scenario) throws Exception {
        for (int attempt = 1; ; attempt++) {
            BigInteger before = serial(source);
            try {
                scenario.run();
                return;
            } catch (NotResumed premise) {
                if (attempt == ATTEMPTS || serial(source).equals(before)) {
                    throw premise;
                }
            }
        }
    }

    /**
     * Decides what the first connections of several clients show, when they must all present one SVID.
     *
     * @param sourceBefore the serial of the source's SVID before the clients were created
     * @param sourceAfter  its serial after their connections
     * @param presented    for each client, by name, the serial of the leaf that its server saw
     * @return true if every client presented the source's SVID; false if the source's SVID changed meanwhile, so
     *         that the connections have to be made again with new clients
     * @throws AssertionError if the source's SVID stayed the same and a client presented another one: that is not a
     *                        rotation, and making the connections again would hide it
     */
    static boolean allPresentedTheSvid(BigInteger sourceBefore, BigInteger sourceAfter,
                                       Map<String, BigInteger> presented) {
        if (!sourceBefore.equals(sourceAfter)) {
            return false;
        }
        for (Map.Entry<String, BigInteger> client : presented.entrySet()) {
            if (!client.getValue().equals(sourceBefore)) {
                throw new AssertionError(client.getKey() + " presented the leaf with serial " + client.getValue()
                        + " while the source's SVID stayed at serial " + sourceBefore);
            }
        }
        return true;
    }

    private static BigInteger serial(X509Source source) {
        return source.getX509Svid().getLeaf().getSerialNumber();
    }
}
