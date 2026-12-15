package io.spiffe.workloadapi;

import io.grpc.Context;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.exception.X509BundleException;
import io.spiffe.exception.X509ContextException;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.grpc.Workload;
import io.spiffe.workloadapi.retry.RetryHandler;

import java.io.EOFException;
import java.util.EnumSet;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;

final class StreamObservers {

    private static final Logger log =
            Logger.getLogger(StreamObservers.class.getName());

    private static final String STREAM_IS_COMPLETED = "Workload API stream is completed";
    // PermissionDenied is retryable, but must be reported after an update has been delivered.
    // Terminal API errors fail the watch closed. Cancelled is handled in isErrorNotRetryable: it ends the
    // watch when the client cancelled the call or when it has a cause, such as an exception from the watcher.
    private static final Set<Status.Code> NON_RETRYABLE_CODES = EnumSet.of(
            Status.Code.INVALID_ARGUMENT,
            Status.Code.UNAUTHENTICATED,
            Status.Code.UNIMPLEMENTED,
            Status.Code.FAILED_PRECONDITION);

    private StreamObservers() {
    }

    static StreamObserver<Workload.X509SVIDResponse> getX509ContextStreamObserver(
            final Watcher<X509Context> watcher,
            final RetryHandler retryHandler,
            final Context.CancellableContext cancellableContext,
            final SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIStub workloadApiAsyncStub) {

        return new StreamObserver<Workload.X509SVIDResponse>() {
            private boolean updateDelivered;
            private boolean permissionDeniedReported;

            @Override
            public void onNext(final Workload.X509SVIDResponse value) {
                // Any exception from conversion rejects the update. The watcher is called outside the try block, so an
                // exception that it throws still ends the watch.
                final X509Context x509Context;
                try {
                    x509Context = GrpcConversionUtils.toX509Context(value);
                } catch (X509ContextException | RuntimeException e) {
                    watcher.onError(new X509ContextException("Error processing X.509 Context update", e));
                    return;
                }
                watcher.onUpdate(x509Context);
                updateDelivered = true;
                permissionDeniedReported = false;
                retryHandler.reset();
            }

            @Override
            public void onError(final Throwable t) {
                if (!cancellableContext.isCancelled()) {
                    log.log(Level.SEVERE, "X.509 context observer error", t);
                }
                handleWatchX509ContextError(t);
            }

            private void handleWatchX509ContextError(final Throwable t) {
                if (isErrorNotRetryable(t, cancellableContext)) {
                    watcher.onError(new X509ContextException("Cancelling X.509 Context watch", t));
                } else {
                    if (updateDelivered && !permissionDeniedReported
                            && Status.fromThrowable(t).getCode() == Status.Code.PERMISSION_DENIED) {
                        permissionDeniedReported = true;
                        watcher.onError(new X509ContextException("Permission denied for X.509 Context watch", t));
                    }
                    handleX509ContextRetry(t);
                }
            }

            private void handleX509ContextRetry(Throwable t) {
                if (retryHandler.shouldRetry()) {
                    log.log(Level.FINE, "Retrying connecting to Workload API to register X.509 context watcher");
                    boolean retryScheduled = retryHandler.tryScheduleRetry(() ->
                            cancellableContext.run(
                                    () -> workloadApiAsyncStub.fetchX509SVID(newX509SvidRequest(),
                                            this)));
                    if (retryScheduled) {
                        return;
                    }
                }
                watcher.onError(new X509ContextException("Cancelling X.509 Context watch", t));
            }

            @Override
            public void onCompleted() {
                log.info(STREAM_IS_COMPLETED);
                handleX509ContextRetry(streamCompletedByServer());
            }
        };
    }

    static StreamObserver<Workload.X509BundlesResponse> getX509BundlesStreamObserver(
            final Watcher<X509BundleSet> watcher,
            final RetryHandler retryHandler,
            final Context.CancellableContext cancellableContext,
            final SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIStub workloadApiAsyncStub) {

        return new StreamObserver<Workload.X509BundlesResponse>() {
            private boolean updateDelivered;
            private boolean permissionDeniedReported;

            @Override
            public void onNext(final Workload.X509BundlesResponse value) {
                // Any exception from conversion rejects the update. The watcher is called outside the try block, so an
                // exception that it throws still ends the watch.
                final X509BundleSet x509BundleSet;
                try {
                    x509BundleSet = GrpcConversionUtils.toX509BundleSet(value);
                } catch (X509BundleException | RuntimeException e) {
                    watcher.onError(new X509BundleException("Error processing X.509 bundles update", e));
                    return;
                }
                watcher.onUpdate(x509BundleSet);
                updateDelivered = true;
                permissionDeniedReported = false;
                retryHandler.reset();
            }

            @Override
            public void onError(final Throwable t) {
                if (!cancellableContext.isCancelled()) {
                    log.log(Level.SEVERE, "X.509 bundles observer error", t);
                }
                handleWatchX509BundlesError(t);
            }

            private void handleWatchX509BundlesError(final Throwable t) {
                if (isErrorNotRetryable(t, cancellableContext)) {
                    watcher.onError(new X509BundleException("Cancelling X.509 bundles watch", t));
                } else {
                    if (updateDelivered && !permissionDeniedReported
                            && Status.fromThrowable(t).getCode() == Status.Code.PERMISSION_DENIED) {
                        permissionDeniedReported = true;
                        watcher.onError(new X509BundleException("Permission denied for X.509 bundles watch", t));
                    }
                    handleX509BundlesRetry(t);
                }
            }

            private void handleX509BundlesRetry(Throwable t) {
                if (retryHandler.shouldRetry()) {
                    log.log(Level.FINE, "Retrying connecting to Workload API to register X.509 bundles watcher");
                    boolean retryScheduled = retryHandler.tryScheduleRetry(() ->
                            cancellableContext.run(
                                    () -> workloadApiAsyncStub.fetchX509Bundles(newX509BundlesRequest(),
                                            this)));
                    if (retryScheduled) {
                        return;
                    }
                }
                watcher.onError(new X509BundleException("Cancelling X.509 bundles watch", t));
            }

            @Override
            public void onCompleted() {
                log.info(STREAM_IS_COMPLETED);
                handleX509BundlesRetry(streamCompletedByServer());
            }
        };
    }

    static StreamObserver<Workload.JWTBundlesResponse> getJwtBundleStreamObserver(
            final Watcher<JwtBundleSet> watcher,
            final RetryHandler retryHandler,
            final Context.CancellableContext cancellableContext,
            final SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIStub workloadApiAsyncStub) {
        return new StreamObserver<Workload.JWTBundlesResponse>() {
            private boolean updateDelivered;
            private boolean permissionDeniedReported;

            @Override
            public void onNext(final Workload.JWTBundlesResponse value) {
                // Any exception from conversion rejects the update. The watcher is called outside the try block, so an
                // exception that it throws still ends the watch.
                final JwtBundleSet jwtBundleSet;
                try {
                    jwtBundleSet = GrpcConversionUtils.toJwtBundleSet(value);
                } catch (JwtBundleException | RuntimeException e) {
                    watcher.onError(new JwtBundleException("Error processing JWT bundles update", e));
                    return;
                }
                watcher.onUpdate(jwtBundleSet);
                updateDelivered = true;
                permissionDeniedReported = false;
                retryHandler.reset();
            }

            @Override
            public void onError(final Throwable t) {
                if (!cancellableContext.isCancelled()) {
                    log.log(Level.SEVERE, "JWT observer error", t);
                }
                handleWatchJwtBundleError(t);
            }

            private void handleWatchJwtBundleError(final Throwable t) {
                if (isErrorNotRetryable(t, cancellableContext)) {
                    watcher.onError(new JwtBundleException("Cancelling JWT Bundles watch", t));
                } else {
                    if (updateDelivered && !permissionDeniedReported
                            && Status.fromThrowable(t).getCode() == Status.Code.PERMISSION_DENIED) {
                        permissionDeniedReported = true;
                        watcher.onError(new JwtBundleException("Permission denied for JWT Bundles watch", t));
                    }
                    handleJwtBundleRetry(t);
                }
            }

            private void handleJwtBundleRetry(Throwable t) {
                if (retryHandler.shouldRetry()) {
                    log.log(Level.FINE, "Retrying connecting to Workload API to register JWT Bundles watcher");
                    boolean retryScheduled = retryHandler.tryScheduleRetry(() ->
                            cancellableContext.run(() -> workloadApiAsyncStub.fetchJWTBundles(newJwtBundlesRequest(),
                                    this)));
                    if (retryScheduled) {
                        return;
                    }
                }
                watcher.onError(new JwtBundleException("Cancelling JWT Bundles watch", t));
            }

            @Override
            public void onCompleted() {
                log.info(STREAM_IS_COMPLETED);
                handleJwtBundleRetry(streamCompletedByServer());
            }
        };
    }

    // The SPIFFE Workload API says that a client should establish a new
    // connection when the server terminates one, so a watch whose stream the
    // server completes reconnects as it does after a retryable error. This
    // exception is the cause of the terminal error that the watcher receives
    // when the watch cannot be retried.
    private static EOFException streamCompletedByServer() {
        return new EOFException("Workload API stream was completed by the server");
    }

    // A Cancelled status sent by the server, for example when it resets the stream, has no cause and is retried;
    // one caused by closing the client (cancelled context) or by an exception from the watcher ends the watch.
    private static boolean isErrorNotRetryable(Throwable t, Context.CancellableContext cancellableContext) {
        Status status = Status.fromThrowable(t);
        if (status.getCode() == Status.Code.CANCELLED) {
            return cancellableContext.isCancelled() || status.getCause() != null;
        }
        return NON_RETRYABLE_CODES.contains(status.getCode());
    }

    private static Workload.X509SVIDRequest newX509SvidRequest() {
        return Workload.X509SVIDRequest.newBuilder().build();
    }

    private static Workload.X509BundlesRequest newX509BundlesRequest() {
        return Workload.X509BundlesRequest.newBuilder().build();
    }

    private static Workload.JWTBundlesRequest newJwtBundlesRequest() {
        return Workload.JWTBundlesRequest.newBuilder().build();
    }
}
