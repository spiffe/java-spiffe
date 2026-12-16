package io.spiffe.workloadapi;

import io.grpc.ManagedChannel;
import io.grpc.netty.NettyChannelBuilder;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.IoHandlerFactory;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.epoll.Epoll;
import io.netty.channel.epoll.EpollDomainSocketChannel;
import io.netty.channel.epoll.EpollIoHandler;
import io.netty.channel.epoll.EpollServerDomainSocketChannel;
import io.netty.channel.kqueue.KQueue;
import io.netty.channel.kqueue.KQueueDomainSocketChannel;
import io.netty.channel.kqueue.KQueueIoHandler;
import io.netty.channel.kqueue.KQueueServerDomainSocketChannel;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.channel.unix.DomainSocketAddress;
import io.netty.channel.unix.DomainSocketChannel;
import io.netty.channel.unix.ServerDomainSocketChannel;
import io.netty.util.concurrent.DefaultThreadFactory;
import io.netty.util.concurrent.EventExecutor;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Builds the client's channels the way the platform modules do, on event loops that a test can occupy.
 * <ul>
 * <li>{@code tcp:}: an event loop group the client doesn't shut down, like grpc-netty's shared default group. A test
 * can hold the channel's close hook.</li>
 * <li>{@code unix:}: a kqueue or epoll group per channel, on the client's executor, shut down when the client
 * closes the channel, as in {@code grpc-netty-macos} and {@code grpc-netty-linux}. One event loop instead of
 * the platform default.</li>
 * </ul>
 */
final class ClientTransport implements AutoCloseable {

    private final EventLoopGroup tcpGroup =
            new MultiThreadIoEventLoopGroup(1, new DefaultThreadFactory("test-client-tcp", true), NioIoHandler.newFactory());
    private final List<EventLoopGroup> unixGroups = new CopyOnWriteArrayList<>();
    private final List<ManagedChannel> channels = new CopyOnWriteArrayList<>();
    private volatile CountDownLatch[] closeHold;

    static boolean unixSupported() {
        return KQueue.isAvailable() || Epoll.isAvailable();
    }

    static IoHandlerFactory unixIoHandlerFactory() {
        return KQueue.isAvailable() ? KQueueIoHandler.newFactory() : EpollIoHandler.newFactory();
    }

    static Class<? extends ServerDomainSocketChannel> unixServerChannelType() {
        return KQueue.isAvailable() ? KQueueServerDomainSocketChannel.class : EpollServerDomainSocketChannel.class;
    }

    private static Class<? extends DomainSocketChannel> unixChannelType() {
        return KQueue.isAvailable() ? KQueueDomainSocketChannel.class : EpollDomainSocketChannel.class;
    }

    ManagedChannelWrapper newChannel(URI address, ExecutorService executorService) {
        ManagedChannelWrapper wrapper;
        if ("tcp".equals(address.getScheme())) {
            ManagedChannel channel = NettyChannelBuilder.forAddress(address.getHost(), address.getPort())
                    .eventLoopGroup(tcpGroup)
                    .channelType(NioSocketChannel.class)
                    .usePlaintext()
                    .build();
            wrapper = new ManagedChannelWrapper(channel, this::runCloseHook);
        } else {
            EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, executorService, unixIoHandlerFactory());
            unixGroups.add(group);
            ManagedChannel channel = NettyChannelBuilder.forAddress(new DomainSocketAddress(address.getPath()))
                    .eventLoopGroup(group)
                    .withOption(ChannelOption.SO_KEEPALIVE, null)
                    .channelType(unixChannelType())
                    .usePlaintext()
                    .build();
            wrapper = new ManagedChannelWrapper(channel, group::shutdownGracefully);
        }
        channels.add(wrapper.getChannel());
        return wrapper;
    }

    /**
     * Makes closing a {@code tcp:} channel wait for {@code release} before the channel is shut down, after counting
     * down {@code entered}.
     */
    void holdChannelClose(CountDownLatch entered, CountDownLatch release) {
        closeHold = new CountDownLatch[]{entered, release};
    }

    private void runCloseHook() {
        CountDownLatch[] hold = closeHold;
        if (hold != null) {
            hold[0].countDown();
            try {
                hold[1].await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    List<ManagedChannel> channels() {
        return channels;
    }

    ManagedChannel onlyChannel() {
        if (channels.size() != 1) {
            throw new AssertionError("expected one channel, got " + channels.size());
        }
        return channels.get(0);
    }

    /**
     * Occupies every client event loop for the given time, so that the work a close queues on them runs only
     * afterwards. Returns once all of them are occupied.
     */
    void blockEventLoops(Duration duration) throws InterruptedException {
        List<EventExecutor> loops = new ArrayList<>();
        tcpGroup.forEach(loops::add);
        for (EventLoopGroup group : unixGroups) {
            group.forEach(loops::add);
        }
        CountDownLatch blocked = new CountDownLatch(loops.size());
        for (EventExecutor loop : loops) {
            loop.execute(() -> {
                blocked.countDown();
                try {
                    Thread.sleep(duration.toMillis());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
        }
        if (!blocked.await(5, TimeUnit.SECONDS)) {
            throw new AssertionError("event loops not blocked");
        }
    }

    @Override
    public void close() {
        for (ManagedChannel channel : channels) {
            channel.shutdownNow();
        }
        tcpGroup.shutdownGracefully(0, 0, TimeUnit.SECONDS);
        for (EventLoopGroup group : unixGroups) {
            group.shutdownGracefully(0, 0, TimeUnit.SECONDS);
        }
    }
}
