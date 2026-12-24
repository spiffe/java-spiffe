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
            private final StreamLog streamLog = new StreamLog("X.509 context", cancellableContext);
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
                streamLog.updateDelivered();
            }

            @Override
            public void onError(final Throwable t) {
                handleWatchX509ContextError(t);
            }

            private void handleWatchX509ContextError(final Throwable t) {
                if (isErrorNotRetryable(t, cancellableContext)) {
                    streamLog.watchEnded(t);
                    watcher.onError(new X509ContextException("Cancelling X.509 Context watch", t));
                } else {
                    streamLog.streamFailed(t);
                    if (updateDelivered && !permissionDeniedReported
                            && Status.fromThrowable(t).getCode() == Status.Code.PERMISSION_DENIED) {
                        permissionDeniedReported = true;
                        reportDenial(watcher, new X509ContextException("Permission denied for X.509 Context watch", t), streamLog);
                    }
                    handleX509ContextRetry(t);
                }
            }

            private void handleX509ContextRetry(Throwable t) {
                if (retryHandler.shouldRetry()) {
                    boolean retryScheduled = retryHandler.tryScheduleRetry(() ->
                            cancellableContext.run(
                                    () -> workloadApiAsyncStub.fetchX509SVID(newX509SvidRequest(),
                                            this)));
                    if (retryScheduled) {
                        return;
                    }
                }
                streamLog.watchEnded(t);
                watcher.onError(new X509ContextException("Cancelling X.509 Context watch", t));
            }

            @Override
            public void onCompleted() {
                final EOFException completed = streamCompletedByServer();
                streamLog.streamCompleted(completed);
                handleX509ContextRetry(completed);
            }
        };
    }

    static StreamObserver<Workload.X509BundlesResponse> getX509BundlesStreamObserver(
            final Watcher<X509BundleSet> watcher,
            final RetryHandler retryHandler,
            final Context.CancellableContext cancellableContext,
            final SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIStub workloadApiAsyncStub) {

        return new StreamObserver<Workload.X509BundlesResponse>() {
            private final StreamLog streamLog = new StreamLog("X.509 bundles", cancellableContext);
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
                streamLog.updateDelivered();
            }

            @Override
            public void onError(final Throwable t) {
                handleWatchX509BundlesError(t);
            }

            private void handleWatchX509BundlesError(final Throwable t) {
                if (isErrorNotRetryable(t, cancellableContext)) {
                    streamLog.watchEnded(t);
                    watcher.onError(new X509BundleException("Cancelling X.509 bundles watch", t));
                } else {
                    streamLog.streamFailed(t);
                    if (updateDelivered && !permissionDeniedReported
                            && Status.fromThrowable(t).getCode() == Status.Code.PERMISSION_DENIED) {
                        permissionDeniedReported = true;
                        reportDenial(watcher, new X509BundleException("Permission denied for X.509 bundles watch", t), streamLog);
                    }
                    handleX509BundlesRetry(t);
                }
            }

            private void handleX509BundlesRetry(Throwable t) {
                if (retryHandler.shouldRetry()) {
                    boolean retryScheduled = retryHandler.tryScheduleRetry(() ->
                            cancellableContext.run(
                                    () -> workloadApiAsyncStub.fetchX509Bundles(newX509BundlesRequest(),
                                            this)));
                    if (retryScheduled) {
                        return;
                    }
                }
                streamLog.watchEnded(t);
                watcher.onError(new X509BundleException("Cancelling X.509 bundles watch", t));
            }

            @Override
            public void onCompleted() {
                final EOFException completed = streamCompletedByServer();
                streamLog.streamCompleted(completed);
                handleX509BundlesRetry(completed);
            }
        };
    }

    static StreamObserver<Workload.JWTBundlesResponse> getJwtBundleStreamObserver(
            final Watcher<JwtBundleSet> watcher,
            final RetryHandler retryHandler,
            final Context.CancellableContext cancellableContext,
            final SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIStub workloadApiAsyncStub) {
        return new StreamObserver<Workload.JWTBundlesResponse>() {
            private final StreamLog streamLog = new StreamLog("JWT bundles", cancellableContext);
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
                streamLog.updateDelivered();
            }

            @Override
            public void onError(final Throwable t) {
                handleWatchJwtBundleError(t);
            }

            private void handleWatchJwtBundleError(final Throwable t) {
                if (isErrorNotRetryable(t, cancellableContext)) {
                    streamLog.watchEnded(t);
                    watcher.onError(new JwtBundleException("Cancelling JWT Bundles watch", t));
                } else {
                    streamLog.streamFailed(t);
                    if (updateDelivered && !permissionDeniedReported
                            && Status.fromThrowable(t).getCode() == Status.Code.PERMISSION_DENIED) {
                        permissionDeniedReported = true;
                        reportDenial(watcher, new JwtBundleException("Permission denied for JWT Bundles watch", t), streamLog);
                    }
                    handleJwtBundleRetry(t);
                }
            }

            private void handleJwtBundleRetry(Throwable t) {
                if (retryHandler.shouldRetry()) {
                    boolean retryScheduled = retryHandler.tryScheduleRetry(() ->
                            cancellableContext.run(() -> workloadApiAsyncStub.fetchJWTBundles(newJwtBundlesRequest(),
                                    this)));
                    if (retryScheduled) {
                        return;
                    }
                }
                streamLog.watchEnded(t);
                watcher.onError(new JwtBundleException("Cancelling JWT Bundles watch", t));
            }

            @Override
            public void onCompleted() {
                final EOFException completed = streamCompletedByServer();
                streamLog.streamCompleted(completed);
                handleJwtBundleRetry(completed);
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

    // The watch is retried after a denial is reported, unless the watcher throws. That ends the watch, so it is logged
    // before the exception propagates.
    private static void reportDenial(final Watcher<?> watcher, final Exception denial, final StreamLog streamLog) {
        try {
            watcher.onError(denial);
        } catch (Throwable e) {
            streamLog.watchEnded(denial.getCause());
            throw e;
        }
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

    // Logs the failures of one watch: a WARNING for each cause of an outage, FINE when a cause repeats, and INFO when an
    // update is delivered again. The cause is the status code, or the completion of the stream by the server. SEVERE is
    // only for a watch that ends. Nothing is logged once the client has cancelled the watch. The callbacks of a watch
    // run one after another, so its state isn't synchronized.
    private static final class StreamLog {

        private final String watchName;
        private final Context.CancellableContext cancellableContext;
        // The causes logged since the last update.
        private final Set<Status.Code> loggedCodes = EnumSet.noneOf(Status.Code.class);
        private boolean completionLogged;

        StreamLog(final String watchName, final Context.CancellableContext cancellableContext) {
            this.watchName = watchName;
            this.cancellableContext = cancellableContext;
        }

        void streamFailed(final Throwable t) {
            streamLost(loggedCodes.add(Status.fromThrowable(t).getCode()), t);
        }

        void streamCompleted(final Throwable t) {
            streamLost(!completionLogged, t);
            completionLogged = true;
        }

        // Logged before a retry is scheduled, so it must not say that the watch reconnects.
        private void streamLost(final boolean newCause, final Throwable t) {
            if (newCause) {
                log(Level.WARNING, "stream lost. Repeated failures with the same cause are logged at FINE", t);
            } else {
                log(Level.FINE, "stream lost again", t);
            }
        }

        void updateDelivered() {
            if (completionLogged || !loggedCodes.isEmpty()) {
                completionLogged = false;
                loggedCodes.clear();
                log(Level.INFO, "stream recovered", null);
            }
        }

        void watchEnded(final Throwable t) {
            log(Level.SEVERE, "watch ended, no further updates will arrive", t);
        }

        private void log(final Level level, final String message, final Throwable t) {
            if (!cancellableContext.isCancelled()) {
                LogGuard.run(() -> log.log(level, watchName + " " + message, t));
            }
        }
    }
}
