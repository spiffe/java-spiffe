package io.spiffe.workloadapi;

import io.spiffe.svid.jwtsvid.JwtSvid;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;

/**
 * Options to configure a {@link JwtSource}.
 * <p>
 * <code>spiffeSocketPath</code> Address to the Workload API, if it is not set, the default address will be used.
 * <p>
 * <code>initTimeout</code> Timeout for initializing the instance. If it is not defined, the timeout is read
 * from the System property `spiffe.newJwtSource.timeout'. If this is also not defined, no default timeout is applied.
 * <p>
 * <code>workloadApiClient</code> A custom instance of a {@link WorkloadApiClient}, if it is not set,
 * a new client will be created. A client set here stays owned by the caller: the source does not close it, so it
 * can be shared with other sources and reused after the source is closed. A client the source creates itself is
 * closed with the source.
 * <p>
 * <code>svidPicker</code> Function to choose the JWT-SVID that the <code>fetchJwtSvid</code> methods return, from the
 * JWT-SVIDs that the <code>fetchJwtSvids</code> methods return for the requested audiences and, if one is given,
 * subject: of those with the same non-empty hint, only the first. It is called with an unmodifiable list of these
 * JWT-SVIDs, in the order returned by the Workload API. If the picker returns null or
 * throws a {@link RuntimeException}, <code>fetchJwtSvid</code> throws a {@link io.spiffe.exception.JwtSvidException},
 * with the exception thrown by the picker as its cause. If the picker is not set, the first JWT-SVID is returned.
 * The picker doesn't change what the <code>fetchJwtSvids</code> methods return.
 */
public class JwtSourceOptions {

    private String spiffeSocketPath;
    private Duration initTimeout;
    private WorkloadApiClient workloadApiClient;
    private Function<List<JwtSvid>, JwtSvid> svidPicker;

    public JwtSourceOptions(String spiffeSocketPath,
                            WorkloadApiClient workloadApiClient,
                            Duration initTimeout) {
        this(spiffeSocketPath, workloadApiClient, initTimeout, null);
    }

    public JwtSourceOptions(String spiffeSocketPath,
                            WorkloadApiClient workloadApiClient,
                            Duration initTimeout,
                            Function<List<JwtSvid>, JwtSvid> svidPicker) {
        this.spiffeSocketPath = spiffeSocketPath;
        this.workloadApiClient = workloadApiClient;
        this.initTimeout = initTimeout;
        this.svidPicker = svidPicker;
    }

    public String getSpiffeSocketPath() {
        return spiffeSocketPath;
    }

    public Duration getInitTimeout() {
        return initTimeout;
    }

    public WorkloadApiClient getWorkloadApiClient() {
        return workloadApiClient;
    }

    public Function<List<JwtSvid>, JwtSvid> getSvidPicker() {
        return svidPicker;
    }

    public void setSpiffeSocketPath(String spiffeSocketPath) {
        this.spiffeSocketPath = spiffeSocketPath;
    }

    public void setInitTimeout(Duration initTimeout) {
        this.initTimeout = initTimeout;
    }

    public void setWorkloadApiClient(WorkloadApiClient workloadApiClient) {
        this.workloadApiClient = workloadApiClient;
    }

    public void setSvidPicker(Function<List<JwtSvid>, JwtSvid> svidPicker) {
        this.svidPicker = svidPicker;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private String spiffeSocketPath;
        private Duration initTimeout;
        private WorkloadApiClient workloadApiClient;
        private Function<List<JwtSvid>, JwtSvid> svidPicker;

        public Builder spiffeSocketPath(String spiffeSocketPath) {
            this.spiffeSocketPath = spiffeSocketPath;
            return this;
        }

        public Builder initTimeout(Duration initTimeout) {
            this.initTimeout = initTimeout;
            return this;
        }

        public Builder workloadApiClient(WorkloadApiClient workloadApiClient) {
            this.workloadApiClient = workloadApiClient;
            return this;
        }

        public Builder svidPicker(Function<List<JwtSvid>, JwtSvid> svidPicker) {
            this.svidPicker = svidPicker;
            return this;
        }

        public JwtSourceOptions build() {
            return new JwtSourceOptions(
                    spiffeSocketPath,
                    workloadApiClient,
                    initTimeout,
                    svidPicker
            );
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof JwtSourceOptions)) return false;
        JwtSourceOptions that = (JwtSourceOptions) o;
        return Objects.equals(spiffeSocketPath, that.spiffeSocketPath) &&
                Objects.equals(initTimeout, that.initTimeout) &&
                Objects.equals(workloadApiClient, that.workloadApiClient) &&
                Objects.equals(svidPicker, that.svidPicker);
    }

    @Override
    public int hashCode() {
        return Objects.hash(spiffeSocketPath, initTimeout, workloadApiClient, svidPicker);
    }

    @Override
    public String toString() {
        return "JwtSourceOptions(" +
                "spiffeSocketPath='" + spiffeSocketPath + '\'' +
                ", initTimeout=" + initTimeout +
                ", workloadApiClient=" + workloadApiClient +
                ", svidPicker=" + svidPicker +
                ')';
    }
}
