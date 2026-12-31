package io.spiffe.workloadapi;

import io.grpc.Context;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.exception.X509BundleException;
import io.spiffe.exception.X509ContextException;
import io.spiffe.workloadapi.grpc.Workload;
import io.spiffe.workloadapi.retry.RetryHandler;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import java.io.EOFException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class StreamObserversTest {

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings({"rawtypes", "unchecked"})
    void permissionDeniedAfterUpdateReportsOnceBeforeRetrying(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(true);
        Throwable denial = Status.PERMISSION_DENIED.asRuntimeException();

        Context.CancellableContext context = Context.current().withCancellation();
        try {
            StreamObserver<?> observer = newStreamObserver(watchType, watcher, retryHandler, context);
            deliverUpdate(watchType, observer);
            observer.onError(denial);
            observer.onError(Status.PERMISSION_DENIED.asRuntimeException());

            InOrder order = inOrder(watcher, retryHandler);
            order.verify(watcher).onUpdate(any());
            order.verify(retryHandler).reset();
            order.verify(watcher).onError(any(Throwable.class));
            order.verify(retryHandler).shouldRetry();
            order.verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            order.verify(retryHandler).shouldRetry();
            order.verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            order.verifyNoMoreInteractions();
            assertWatcherError(watcher, watchType, denial);
        } finally {
            context.close();
        }
    }

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings({"rawtypes", "unchecked"})
    void successfulUpdateAllowsAnotherPermissionDeniedNotification(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(true);
        Throwable firstDenial = Status.PERMISSION_DENIED.asRuntimeException();
        Throwable secondDenial = Status.PERMISSION_DENIED.asRuntimeException();

        Context.CancellableContext context = Context.current().withCancellation();
        try {
            StreamObserver<?> observer = newStreamObserver(watchType, watcher, retryHandler, context);
            deliverUpdate(watchType, observer);
            observer.onError(firstDenial);
            deliverUpdate(watchType, observer);
            observer.onError(secondDenial);

            ArgumentCaptor<Throwable> errors = ArgumentCaptor.forClass(Throwable.class);
            InOrder order = inOrder(watcher);
            order.verify(watcher).onUpdate(any());
            order.verify(watcher).onError(errors.capture());
            order.verify(watcher).onUpdate(any());
            order.verify(watcher).onError(errors.capture());
            order.verifyNoMoreInteractions();
            assertInstanceOf(watchType.errorType, errors.getAllValues().get(0));
            assertSame(firstDenial, errors.getAllValues().get(0).getCause());
            assertInstanceOf(watchType.errorType, errors.getAllValues().get(1));
            assertSame(secondDenial, errors.getAllValues().get(1).getCause());
            verify(retryHandler, times(2)).tryScheduleRetry(any(Runnable.class));
        } finally {
            context.close();
        }
    }

    @ParameterizedTest
    @MethodSource("retryFailureCases")
    @SuppressWarnings({"rawtypes", "unchecked"})
    void permissionDeniedRetryFailureReportsDenialAndTerminalError(WatchType watchType, boolean shouldRetry) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(shouldRetry);
        if (shouldRetry) {
            when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(false);
        }
        Throwable denial = Status.PERMISSION_DENIED.asRuntimeException();

        Context.CancellableContext context = Context.current().withCancellation();
        try {
            StreamObserver<?> observer = newStreamObserver(watchType, watcher, retryHandler, context);
            deliverUpdate(watchType, observer);
            observer.onError(denial);

            ArgumentCaptor<Throwable> errors = ArgumentCaptor.forClass(Throwable.class);
            verify(watcher, times(2)).onError(errors.capture());
            assertInstanceOf(watchType.errorType, errors.getAllValues().get(0));
            assertSame(denial, errors.getAllValues().get(0).getCause());
            assertTrue(errors.getAllValues().get(0).getMessage().startsWith("Permission denied for "));
            assertInstanceOf(watchType.errorType, errors.getAllValues().get(1));
            assertSame(denial, errors.getAllValues().get(1).getCause());
            assertTrue(errors.getAllValues().get(1).getMessage().startsWith("Cancelling "));
            InOrder order = inOrder(watcher, retryHandler);
            order.verify(watcher).onUpdate(any());
            order.verify(retryHandler).reset();
            order.verify(watcher).onError(errors.getAllValues().get(0));
            order.verify(retryHandler).shouldRetry();
            if (shouldRetry) {
                order.verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            } else {
                verify(retryHandler, never()).tryScheduleRetry(any(Runnable.class));
            }
            order.verify(watcher).onError(errors.getAllValues().get(1));
            order.verifyNoMoreInteractions();
        } finally {
            context.close();
        }
    }

    @ParameterizedTest
    @MethodSource("retryFailureCases")
    @SuppressWarnings({"rawtypes", "unchecked"})
    void repeatedDenialRetryFailureReportsTerminalError(WatchType watchType, boolean shouldRetry) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true, shouldRetry);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(true, false);
        Throwable denial = Status.PERMISSION_DENIED.asRuntimeException();
        Throwable terminalDenial = Status.PERMISSION_DENIED.asRuntimeException();

        Context.CancellableContext context = Context.current().withCancellation();
        try {
            StreamObserver<?> observer = newStreamObserver(watchType, watcher, retryHandler, context);
            deliverUpdate(watchType, observer);
            observer.onError(denial);
            observer.onError(terminalDenial);

            ArgumentCaptor<Throwable> errors = ArgumentCaptor.forClass(Throwable.class);
            verify(watcher, times(2)).onError(errors.capture());
            assertInstanceOf(watchType.errorType, errors.getAllValues().get(0));
            assertSame(denial, errors.getAllValues().get(0).getCause());
            assertTrue(errors.getAllValues().get(0).getMessage().startsWith("Permission denied for "));
            assertInstanceOf(watchType.errorType, errors.getAllValues().get(1));
            assertSame(terminalDenial, errors.getAllValues().get(1).getCause());
            assertTrue(errors.getAllValues().get(1).getMessage().startsWith("Cancelling "));
            InOrder order = inOrder(watcher, retryHandler);
            order.verify(watcher).onUpdate(any());
            order.verify(retryHandler).reset();
            order.verify(watcher).onError(errors.getAllValues().get(0));
            order.verify(retryHandler).shouldRetry();
            order.verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            order.verify(retryHandler).shouldRetry();
            if (shouldRetry) {
                order.verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            }
            order.verify(watcher).onError(errors.getAllValues().get(1));
            order.verifyNoMoreInteractions();
        } finally {
            context.close();
        }
    }

    @ParameterizedTest
    @MethodSource("retryFailureCases")
    @SuppressWarnings("rawtypes")
    void permissionDeniedBeforeUpdateReportsOnlyTerminalError(WatchType watchType, boolean shouldRetry) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(shouldRetry);
        if (shouldRetry) {
            when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(false);
        }
        Throwable denial = Status.PERMISSION_DENIED.asRuntimeException();

        Context.CancellableContext context = Context.current().withCancellation();
        try {
            StreamObserver<?> observer = newStreamObserver(watchType, watcher, retryHandler, context);
            observer.onError(denial);

            ArgumentCaptor<Throwable> errors = ArgumentCaptor.forClass(Throwable.class);
            verify(watcher).onError(errors.capture());
            assertInstanceOf(watchType.errorType, errors.getValue());
            assertSame(denial, errors.getValue().getCause());
            assertTrue(errors.getValue().getMessage().startsWith("Cancelling "));
            InOrder order = inOrder(watcher, retryHandler);
            order.verify(retryHandler).shouldRetry();
            if (shouldRetry) {
                order.verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            } else {
                verify(retryHandler, never()).tryScheduleRetry(any(Runnable.class));
            }
            order.verify(watcher).onError(errors.getValue());
            order.verifyNoMoreInteractions();
        } finally {
            context.close();
        }
    }

    @ParameterizedTest
    @MethodSource("retryFailureCases")
    @SuppressWarnings("rawtypes")
    void distinctRetryFailureAfterReportedDenialNotifiesWatcher(WatchType watchType, boolean shouldRetry) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true, shouldRetry);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(true, false);
        Throwable denial = Status.PERMISSION_DENIED.asRuntimeException();
        Throwable retryError = Status.UNAVAILABLE.asRuntimeException();

        Context.CancellableContext context = Context.current().withCancellation();
        try {
            StreamObserver<?> observer = newStreamObserver(watchType, watcher, retryHandler, context);
            deliverUpdate(watchType, observer);
            observer.onError(denial);
            observer.onError(retryError);

            ArgumentCaptor<Throwable> errors = ArgumentCaptor.forClass(Throwable.class);
            verify(watcher, times(2)).onError(errors.capture());
            assertInstanceOf(watchType.errorType, errors.getAllValues().get(0));
            assertSame(denial, errors.getAllValues().get(0).getCause());
            assertInstanceOf(watchType.errorType, errors.getAllValues().get(1));
            assertSame(retryError, errors.getAllValues().get(1).getCause());
            verify(retryHandler, times(2)).shouldRetry();
            verify(retryHandler, times(shouldRetry ? 2 : 1)).tryScheduleRetry(any(Runnable.class));
        } finally {
            context.close();
        }
    }

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings("rawtypes")
    void throwingPermissionDeniedCallbackPreventsRetry(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        RuntimeException callbackError = new RuntimeException("watcher stopped");
        doThrow(callbackError).when(watcher).onError(any(Throwable.class));
        Throwable denial = Status.PERMISSION_DENIED.asRuntimeException();
        Logger logger = Logger.getLogger(StreamObservers.class.getName());
        List<LogRecord> records = new ArrayList<>();

        Context.CancellableContext context = Context.current().withCancellation();
        try {
            StreamObserver<?> observer = newStreamObserver(watchType, watcher, retryHandler, context);
            deliverUpdate(watchType, observer);
            logger.setFilter(records::add);

            assertSame(callbackError, assertThrows(RuntimeException.class, () -> observer.onError(denial)));
            assertLostThenEnded(watchType, denial, records);
            verify(retryHandler, never()).shouldRetry();
            verify(retryHandler, never()).tryScheduleRetry(any(Runnable.class));
        } finally {
            logger.setFilter(null);
            context.close();
        }
    }

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings("rawtypes")
    void permissionDeniedSchedulesWatchRetry(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(true);

        Context.CancellableContext cancellableContext = Context.current().withCancellation();
        try {
            StreamObserver<?> streamObserver =
                    newStreamObserver(watchType, watcher, retryHandler, cancellableContext);
            streamObserver.onError(Status.PERMISSION_DENIED.asRuntimeException());

            verify(retryHandler).shouldRetry();
            verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            verify(watcher, never()).onError(any(Throwable.class));
        } finally {
            cancellableContext.close();
        }
    }

    @ParameterizedTest
    @MethodSource("nonRetryableStatusCases")
    @SuppressWarnings("rawtypes")
    void nonRetryableStatusStopsWatch(WatchType watchType, Status.Code statusCode) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);

        Context.CancellableContext cancellableContext = Context.current().withCancellation();
        try {
            StreamObserver<?> streamObserver =
                    newStreamObserver(watchType, watcher, retryHandler, cancellableContext);
            streamObserver.onError(Status.fromCode(statusCode).asRuntimeException());

            ArgumentCaptor<Throwable> errorCaptor = ArgumentCaptor.forClass(Throwable.class);
            verify(watcher).onError(errorCaptor.capture());
            assertInstanceOf(watchType.errorType, errorCaptor.getValue());
            verify(retryHandler, never()).shouldRetry();
            verify(retryHandler, never()).tryScheduleRetry(any(Runnable.class));
        } finally {
            cancellableContext.close();
        }
    }

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings("rawtypes")
    void cancelledByServerSchedulesWatchRetry(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(true);

        Context.CancellableContext cancellableContext = Context.current().withCancellation();
        try {
            StreamObserver<?> streamObserver =
                    newStreamObserver(watchType, watcher, retryHandler, cancellableContext);
            // what a client sees when the server resets the stream, e.g. RST_STREAM with CANCEL on shutdown
            streamObserver.onError(Status.CANCELLED.withDescription("RST_STREAM closed stream").asRuntimeException());

            verify(retryHandler).shouldRetry();
            verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            verify(watcher, never()).onError(any(Throwable.class));
        } finally {
            cancellableContext.close();
        }
    }

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings("rawtypes")
    void cancelledByClientStopsWatch(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);

        Context.CancellableContext cancellableContext = Context.current().withCancellation();
        StreamObserver<?> streamObserver =
                newStreamObserver(watchType, watcher, retryHandler, cancellableContext);
        cancellableContext.close();
        streamObserver.onError(Status.CANCELLED.asRuntimeException());

        ArgumentCaptor<Throwable> errorCaptor = ArgumentCaptor.forClass(Throwable.class);
        verify(watcher).onError(errorCaptor.capture());
        assertInstanceOf(watchType.errorType, errorCaptor.getValue());
        verify(retryHandler, never()).shouldRetry();
        verify(retryHandler, never()).tryScheduleRetry(any(Runnable.class));
    }

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings("rawtypes")
    void cancelledWithCauseStopsWatch(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(true);

        Context.CancellableContext cancellableContext = Context.current().withCancellation();
        try {
            StreamObserver<?> streamObserver =
                    newStreamObserver(watchType, watcher, retryHandler, cancellableContext);
            // what gRPC reports when the observer throws, for example from the watcher's onUpdate
            RuntimeException watcherError = new RuntimeException("watcher failed");
            streamObserver.onError(Status.CANCELLED.withCause(watcherError).asRuntimeException());

            ArgumentCaptor<Throwable> errorCaptor = ArgumentCaptor.forClass(Throwable.class);
            verify(watcher).onError(errorCaptor.capture());
            assertInstanceOf(watchType.errorType, errorCaptor.getValue());
            assertSame(watcherError, errorCaptor.getValue().getCause().getCause());
            verify(retryHandler, never()).shouldRetry();
            verify(retryHandler, never()).tryScheduleRetry(any(Runnable.class));
        } finally {
            cancellableContext.close();
        }
    }

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings("rawtypes")
    void exhaustedRetriesReportTypedError(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(false);
        Throwable retryError = Status.UNAVAILABLE.asRuntimeException();
        Logger logger = Logger.getLogger(StreamObservers.class.getName());
        List<LogRecord> records = new ArrayList<>();

        Context.CancellableContext cancellableContext = Context.current().withCancellation();
        try {
            StreamObserver<?> streamObserver =
                    newStreamObserver(watchType, watcher, retryHandler, cancellableContext);
            logger.setFilter(records::add);
            streamObserver.onError(retryError);

            assertWatcherError(watcher, watchType, retryError);
            assertLostThenEnded(watchType, retryError, records);
            verify(retryHandler).shouldRetry();
            verify(retryHandler, never()).tryScheduleRetry(any(Runnable.class));
        } finally {
            logger.setFilter(null);
            cancellableContext.close();
        }
    }

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings("rawtypes")
    void rejectedRetrySchedulingReportsTypedError(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(false);
        Throwable retryError = Status.UNAVAILABLE.asRuntimeException();
        Logger logger = Logger.getLogger(StreamObservers.class.getName());
        List<LogRecord> records = new ArrayList<>();

        Context.CancellableContext cancellableContext = Context.current().withCancellation();
        try {
            StreamObserver<?> streamObserver =
                    newStreamObserver(watchType, watcher, retryHandler, cancellableContext);
            logger.setFilter(records::add);
            streamObserver.onError(retryError);

            assertWatcherError(watcher, watchType, retryError);
            assertLostThenEnded(watchType, retryError, records);
            verify(retryHandler).shouldRetry();
            verify(retryHandler).tryScheduleRetry(any(Runnable.class));
        } finally {
            logger.setFilter(null);
            cancellableContext.close();
        }
    }

    @ParameterizedTest
    @EnumSource(WatchType.class)
    @SuppressWarnings("rawtypes")
    void completedStreamSchedulesWatchRetry(WatchType watchType) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(true);

        Context.CancellableContext cancellableContext = Context.current().withCancellation();
        try {
            StreamObserver<?> streamObserver =
                    newStreamObserver(watchType, watcher, retryHandler, cancellableContext);
            streamObserver.onCompleted();

            verify(retryHandler).shouldRetry();
            verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            verify(watcher, never()).onError(any(Throwable.class));
            assertFalse(cancellableContext.isCancelled());
        } finally {
            cancellableContext.close();
        }
    }

    @ParameterizedTest
    @MethodSource("retryFailureCases")
    @SuppressWarnings("rawtypes")
    void completedStreamReportsTypedErrorWhenRetryCannotContinue(WatchType watchType, boolean shouldRetry) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(shouldRetry);
        if (shouldRetry) {
            when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(false);
        }

        Context.CancellableContext cancellableContext = Context.current().withCancellation();
        try {
            StreamObserver<?> streamObserver =
                    newStreamObserver(watchType, watcher, retryHandler, cancellableContext);
            streamObserver.onCompleted();

            ArgumentCaptor<Throwable> errorCaptor = ArgumentCaptor.forClass(Throwable.class);
            verify(watcher).onError(errorCaptor.capture());
            assertInstanceOf(watchType.errorType, errorCaptor.getValue());
            assertInstanceOf(EOFException.class, errorCaptor.getValue().getCause());
        } finally {
            cancellableContext.close();
        }
    }

    @ParameterizedTest
    @MethodSource("throwingLoggingCases")
    void throwingLoggingDoesNotPreventRetryAfterAnError(WatchType watchType, ThrowingLogging.Kind loggingKind) {
        assertRetriedWithThrowingLogging(watchType, loggingKind,
                observer -> observer.onError(Status.UNAVAILABLE.asRuntimeException()));
    }

    @ParameterizedTest
    @MethodSource("throwingLoggingCases")
    void throwingLoggingDoesNotPreventRetryAfterCompletion(WatchType watchType, ThrowingLogging.Kind loggingKind) {
        assertRetriedWithThrowingLogging(watchType, loggingKind, StreamObserver::onCompleted);
    }

    @ParameterizedTest
    @MethodSource("throwingLoggingCases")
    @SuppressWarnings("rawtypes")
    void throwingLoggingDoesNotPreventTerminalError(WatchType watchType, ThrowingLogging.Kind loggingKind) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        Throwable terminalError = Status.INVALID_ARGUMENT.asRuntimeException();

        Context.CancellableContext context = Context.current().withCancellation();
        try (ThrowingLogging logging = new ThrowingLogging(loggingKind)) {
            newStreamObserver(watchType, watcher, retryHandler, context).onError(terminalError);

            logging.assertThrew();
            assertWatcherError(watcher, watchType, terminalError);
            verify(retryHandler, never()).tryScheduleRetry(any(Runnable.class));
        } finally {
            context.close();
        }
    }

    @SuppressWarnings("rawtypes")
    private void assertRetriedWithThrowingLogging(
            WatchType watchType, ThrowingLogging.Kind loggingKind, Consumer<StreamObserver<?>> endOfStream) {
        Watcher watcher = mock(Watcher.class);
        RetryHandler retryHandler = mock(RetryHandler.class);
        when(retryHandler.shouldRetry()).thenReturn(true);
        when(retryHandler.tryScheduleRetry(any(Runnable.class))).thenReturn(true);

        Context.CancellableContext context = Context.current().withCancellation();
        try (ThrowingLogging logging = new ThrowingLogging(loggingKind)) {
            endOfStream.accept(newStreamObserver(watchType, watcher, retryHandler, context));

            logging.assertThrew();
            verify(retryHandler).tryScheduleRetry(any(Runnable.class));
            verify(watcher, never()).onError(any(Throwable.class));
        } finally {
            context.close();
        }
    }

    private static Stream<Arguments> throwingLoggingCases() {
        return Stream.of(WatchType.values())
                .flatMap(watchType -> Stream.of(ThrowingLogging.Kind.values())
                        .map(loggingKind -> Arguments.of(watchType, loggingKind)));
    }

    private static Stream<Arguments> retryFailureCases() {
        return Stream.of(WatchType.values())
                .flatMap(watchType -> Stream.of(false, true)
                        .map(shouldRetry -> Arguments.of(watchType, shouldRetry)));
    }

    @SuppressWarnings("unchecked")
    private void deliverUpdate(WatchType watchType, StreamObserver<?> observer) {
        FakeWorkloadApi service = new FakeWorkloadApi();
        switch (watchType) {
            case X509_CONTEXT:
                service.fetchX509SVID(Workload.X509SVIDRequest.getDefaultInstance(),
                        FakeWorkloadApi.withoutCompletion((StreamObserver<Workload.X509SVIDResponse>) observer));
                break;
            case X509_BUNDLES:
                service.fetchX509Bundles(Workload.X509BundlesRequest.getDefaultInstance(),
                        FakeWorkloadApi.withoutCompletion((StreamObserver<Workload.X509BundlesResponse>) observer));
                break;
            case JWT_BUNDLES:
                service.fetchJWTBundles(Workload.JWTBundlesRequest.getDefaultInstance(),
                        FakeWorkloadApi.withoutCompletion((StreamObserver<Workload.JWTBundlesResponse>) observer));
                break;
            default:
                throw new IllegalArgumentException("Unsupported watch type: " + watchType);
        }
    }

    private static Stream<Arguments> nonRetryableStatusCases() {
        return Stream.of(WatchType.values())
                .flatMap(watchType -> Stream.of(
                                Status.Code.INVALID_ARGUMENT,
                                Status.Code.UNAUTHENTICATED,
                                Status.Code.UNIMPLEMENTED,
                                Status.Code.FAILED_PRECONDITION)
                        .map(statusCode -> Arguments.of(watchType, statusCode)));
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private StreamObserver<?> newStreamObserver(
            WatchType watchType,
            Watcher watcher,
            RetryHandler retryHandler,
            Context.CancellableContext cancellableContext) {
        switch (watchType) {
            case X509_CONTEXT:
                return StreamObservers.getX509ContextStreamObserver(
                        (Watcher<X509Context>) watcher,
                        retryHandler,
                        cancellableContext,
                        null);
            case X509_BUNDLES:
                return StreamObservers.getX509BundlesStreamObserver(
                        (Watcher<X509BundleSet>) watcher,
                        retryHandler,
                        cancellableContext,
                        null);
            case JWT_BUNDLES:
                return StreamObservers.getJwtBundleStreamObserver(
                        (Watcher<JwtBundleSet>) watcher,
                        retryHandler,
                        cancellableContext,
                        null);
            default:
                throw new IllegalArgumentException("Unsupported watch type: " + watchType);
        }
    }

    // The lines of a watch that ends although its error is retryable. The first line is logged before the retry is
    // scheduled, so it must not promise a reconnection.
    private static void assertLostThenEnded(WatchType watchType, Throwable cause, List<LogRecord> records) {
        assertEquals(Arrays.asList(
                "WARNING: " + watchType.logName + " stream lost. Repeated failures with the same cause are logged at FINE",
                "SEVERE: " + watchType.logName + " watch ended, no further updates will arrive"),
                records.stream().map(r -> r.getLevel() + ": " + r.getMessage()).collect(Collectors.toList()));
        records.forEach(record -> assertSame(cause, record.getThrown()));
    }

    @SuppressWarnings("rawtypes")
    private void assertWatcherError(Watcher watcher, WatchType watchType, Throwable cause) {
        ArgumentCaptor<Throwable> errorCaptor = ArgumentCaptor.forClass(Throwable.class);
        verify(watcher).onError(errorCaptor.capture());
        Throwable watcherError = errorCaptor.getValue();
        assertInstanceOf(watchType.errorType, watcherError);
        assertSame(cause, watcherError.getCause());
    }

    private enum WatchType {
        X509_CONTEXT("X.509 context", X509ContextException.class),
        X509_BUNDLES("X.509 bundles", X509BundleException.class),
        JWT_BUNDLES("JWT bundles", JwtBundleException.class);

        private final String logName;
        private final Class<? extends Throwable> errorType;

        WatchType(String logName, Class<? extends Throwable> errorType) {
            this.logName = logName;
            this.errorType = errorType;
        }
    }
}
