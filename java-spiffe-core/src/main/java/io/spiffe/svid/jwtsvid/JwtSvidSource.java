package io.spiffe.svid.jwtsvid;

import io.spiffe.exception.JwtSvidException;
import io.spiffe.spiffeid.SpiffeId;

import java.util.List;

/**
 * Represents a source of SPIFFE JWT-SVIDs.
 */
public interface JwtSvidSource {

    /**
     * Fetches a JWT-SVID from the source with the given audiences.
     *
     * @param audience       the audience
     * @param extraAudiences a list of extra audiences as an array of String
     * @return a {@link JwtSvid}
     * @throws JwtSvidException when there is an error fetching the JWT SVID
     */
    JwtSvid fetchJwtSvid(String audience, String... extraAudiences) throws JwtSvidException;

    /**
     * Fetches a JWT-SVID from the source with the given subject and audiences.
     *
     * @param subject        a {@link SpiffeId}
     * @param audience       the audience
     * @param extraAudiences a list of extra audiences as an array of String
     * @return a {@link JwtSvid}
     * @throws JwtSvidException when there is an error fetching the JWT SVID
     */
    JwtSvid fetchJwtSvid(SpiffeId subject, String audience, String... extraAudiences) throws JwtSvidException;

    /**
     * Fetches the SPIFFE JWT-SVIDs for the given audiences on one-shot blocking call.
     * <p>
     * The sources in this library return what
     * {@link io.spiffe.workloadapi.WorkloadApiClient#fetchJwtSvids(String, String...)} returns: of the
     * JWT-SVIDs with the same non-empty hint, only the first.
     *
     * @param audience      the audience of the JWT-SVID
     * @param extraAudience the extra audience for the JWT_SVID
     * @return a list of {@link JwtSvid}s
     * @throws JwtSvidException if there is an error fetching or processing the JWT from the Workload API
     */
    List<JwtSvid> fetchJwtSvids(String audience, String... extraAudience) throws JwtSvidException;

    /**
     * Fetches the SPIFFE JWT-SVIDs for the given subject and audiences on one-shot blocking call.
     * <p>
     * The sources in this library return what
     * {@link io.spiffe.workloadapi.WorkloadApiClient#fetchJwtSvids(SpiffeId, String, String...)} returns: of the
     * JWT-SVIDs with the same non-empty hint, only the first.
     *
     * @param subject       a SPIFFE ID
     * @param audience      the audience of the JWT-SVID
     * @param extraAudience the extra audience for the JWT_SVID
     * @return a list of {@link JwtSvid}s
     * @throws JwtSvidException if there is an error fetching or processing the JWT from the Workload API
     */
    List<JwtSvid> fetchJwtSvids(SpiffeId subject, String audience, String... extraAudience) throws JwtSvidException;
}
