package com.mcpwall.transport;

import com.mcpwall.protocol.Endpoint;
import com.mcpwall.protocol.RpcWire;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.group.ChannelGroup;
import io.netty.channel.group.DefaultChannelGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.DefaultHttpContent;
import io.netty.handler.codec.http.DefaultHttpResponse;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaderValues;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.HttpUtil;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.QueryStringDecoder;
import io.netty.handler.timeout.IdleState;
import io.netty.handler.timeout.IdleStateEvent;
import io.netty.handler.timeout.IdleStateHandler;
import io.netty.util.concurrent.GlobalEventExecutor;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

public final class NettyMcpGateway implements AutoCloseable {
    private static final int MAX_SESSIONS = 32;
    private static final int MAX_CONNECTIONS = 64;
    private static final int MAX_BUFFERED_FRAMES = 64;
    private static final byte[] EVENT_END = "\n\n".getBytes(StandardCharsets.US_ASCII);

    private final int requestedPort;
    private final Supplier<Endpoint> endpoints;
    private final NioEventLoopGroup io = new NioEventLoopGroup(2);
    private final ChannelGroup connections = new DefaultChannelGroup(GlobalEventExecutor.INSTANCE, true);
    private final ExecutorService coordinators = Executors.newVirtualThreadPerTaskExecutor();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final ConcurrentHashMap<String, Session> sessions = new ConcurrentHashMap<>();
    private final Semaphore connectionSlots = new Semaphore(MAX_CONNECTIONS);
    private final Semaphore sessionSlots = new Semaphore(MAX_SESSIONS);
    private final Semaphore frameSlots = new Semaphore(MAX_BUFFERED_FRAMES);
    private Channel server;

    public NettyMcpGateway(int port, Supplier<Endpoint> sessions) {
        requestedPort = port;
        endpoints = Objects.requireNonNull(sessions);
    }

    public void start() throws InterruptedException {
        server = new ServerBootstrap().group(io).channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel channel) {
                        connections.add(channel);
                        if (!connectionSlots.tryAcquire()) {
                            channel.close();
                            return;
                        }
                        channel.closeFuture().addListener(future -> connectionSlots.release());
                        channel.pipeline().addLast(new IdleStateHandler(30, 15, 0), new HttpServerCodec(),
                                new HttpObjectAggregator(RpcWire.MAX_FRAME_BYTES), new Requests());
                    }
                })
                .bind(new InetSocketAddress("127.0.0.1", requestedPort)).sync().channel();
    }

    public int port() {
        return ((InetSocketAddress) server.localAddress()).getPort();
    }

    public void awaitClose() throws InterruptedException {
        server.closeFuture().sync();
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            if (server != null) {
                server.close().awaitUninterruptibly();
            }
            sessions.values().forEach(Session::close);
            connections.close().awaitUninterruptibly();
            coordinators.shutdown();
            try {
                coordinators.awaitTermination(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            io.shutdownGracefully(0, 5, TimeUnit.SECONDS).awaitUninterruptibly();
        }
    }

    private final class Requests extends SimpleChannelInboundHandler<FullHttpRequest> {
        private Session streaming;

        @Override
        protected void channelRead0(ChannelHandlerContext context, FullHttpRequest request) {
            Channel channel = context.channel();
            if (streaming != null) {
                channel.close();
                return;
            }
            if (!request.decoderResult().isSuccess()) {
                respond(channel, HttpResponseStatus.BAD_REQUEST);
                return;
            }
            if (!validAuthority(channel, request)) {
                respond(channel, HttpResponseStatus.FORBIDDEN);
                return;
            }
            QueryStringDecoder uri = new QueryStringDecoder(request.uri());
            try {
                switch (uri.path()) {
                    case "/sse" -> openStream(channel, request);
                    case "/messages" -> acceptMessage(channel, request, uri);
                    default -> respond(channel, HttpResponseStatus.NOT_FOUND);
                }
            } catch (IllegalArgumentException e) {
                respond(channel, HttpResponseStatus.BAD_REQUEST);
            }
        }

        private void openStream(Channel channel, FullHttpRequest request) {
            if (!request.method().equals(HttpMethod.GET)) {
                respond(channel, HttpResponseStatus.METHOD_NOT_ALLOWED);
                return;
            }
            if (closed.get() || !sessionSlots.tryAcquire()) {
                respond(channel, HttpResponseStatus.SERVICE_UNAVAILABLE);
                return;
            }
            streaming = new Session(channel);
            sessions.put(streaming.id, streaming);
            streaming.start();
        }

        private void acceptMessage(Channel channel, FullHttpRequest request, QueryStringDecoder uri) {
            if (!request.method().equals(HttpMethod.POST)) {
                respond(channel, HttpResponseStatus.METHOD_NOT_ALLOWED);
                return;
            }
            List<String> ids = uri.parameters().getOrDefault("sessionId", List.of());
            Session destination = ids.size() == 1 ? sessions.get(ids.getFirst()) : null;
            if (destination == null) {
                respond(channel, HttpResponseStatus.NOT_FOUND);
                return;
            }
            String type = request.headers().get(HttpHeaderNames.CONTENT_TYPE, "");
            if (!type.split(";", 2)[0].strip().equalsIgnoreCase("application/json")) {
                respond(channel, HttpResponseStatus.UNSUPPORTED_MEDIA_TYPE);
                return;
            }
            byte[] frame = new byte[request.content().readableBytes()];
            request.content().getBytes(request.content().readerIndex(), frame);
            respond(channel, destination.offer(frame) ? HttpResponseStatus.ACCEPTED : HttpResponseStatus.TOO_MANY_REQUESTS);
        }

        @Override
        public void userEventTriggered(ChannelHandlerContext context, Object event) {
            if (event instanceof IdleStateEvent idle) {
                if ((streaming == null || !streaming.ready) && idle.state() == IdleState.READER_IDLE) {
                    context.close();
                } else if (streaming != null && streaming.ready && idle.state() == IdleState.WRITER_IDLE) {
                    if (context.channel().isWritable()) {
                        context.writeAndFlush(new DefaultHttpContent(
                                Unpooled.copiedBuffer(": keepalive\n\n", StandardCharsets.US_ASCII)))
                                .addListener(ChannelFutureListener.CLOSE_ON_FAILURE);
                    } else {
                        context.close();
                    }
                }
            } else {
                context.fireUserEventTriggered(event);
            }
        }

        @Override
        public void channelInactive(ChannelHandlerContext context) {
            if (streaming != null) {
                streaming.close();
            }
            context.fireChannelInactive();
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext context, Throwable cause) {
            context.close();
        }
    }

    private final class Session {
        private final String id = UUID.randomUUID().toString();
        private final Channel channel;
        private final ArrayBlockingQueue<byte[]> inbox = new ArrayBlockingQueue<>(TransportMessage.MAX_IN_FLIGHT);
        private final Semaphore calls = new Semaphore(TransportMessage.MAX_IN_FLIGHT);
        private Thread worker;
        private volatile boolean ready;
        private boolean stopped;

        private Session(Channel channel) {
            this.channel = channel;
        }

        private void start() {
            try {
                coordinators.execute(this::run);
            } catch (RejectedExecutionException e) {
                close();
                sessionSlots.release();
                respond(channel, HttpResponseStatus.SERVICE_UNAVAILABLE);
            }
        }

        private synchronized boolean offer(byte[] frame) {
            if (stopped || !ready || !frameSlots.tryAcquire()) {
                return false;
            }
            if (inbox.offer(frame)) {
                return true;
            }
            frameSlots.release();
            return false;
        }

        private void run() {
            synchronized (this) {
                if (stopped) {
                    sessionSlots.release();
                    return;
                }
                worker = Thread.currentThread();
            }
            try (Endpoint endpoint = Objects.requireNonNull(endpoints.get());
                 var executor = Executors.newVirtualThreadPerTaskExecutor()) {
                var response = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
                response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/event-stream; charset=utf-8");
                response.headers().set(HttpHeaderNames.CACHE_CONTROL, "no-store");
                HttpUtil.setTransferEncodingChunked(response, true);
                channel.write(response);
                ready = true;
                writeEvent(channel, "endpoint", ("/messages?sessionId=" + id).getBytes(StandardCharsets.US_ASCII));
                route(endpoint, executor);
            } catch (RuntimeException e) {
                if (ready) {
                    channel.close();
                } else {
                    respond(channel, HttpResponseStatus.SERVICE_UNAVAILABLE);
                }
            } finally {
                close();
                sessionSlots.release();
            }
        }

        private void route(Endpoint endpoint, ExecutorService executor) {
            try {
                while (channel.isActive()) {
                    byte[] frame = inbox.take();
                    boolean scheduled = false;
                    try {
                        TransportMessage message = TransportMessage.parse(frame);
                        if (message.isToolCall()) {
                            calls.acquire();
                            executor.execute(() -> {
                                try {
                                    dispatch(endpoint, message);
                                } finally {
                                    calls.release();
                                }
                            });
                        } else {
                            calls.acquire(TransportMessage.MAX_IN_FLIGHT);
                            calls.release(TransportMessage.MAX_IN_FLIGHT);
                            dispatch(endpoint, message);
                        }
                        scheduled = true;
                    } finally {
                        if (!scheduled) {
                            frameSlots.release();
                        }
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        private void dispatch(Endpoint endpoint, TransportMessage message) {
            boolean queued = false;
            try {
                byte[] response = message.dispatch(endpoint);
                if (response != null) {
                    channel.eventLoop().execute(() -> {
                        try {
                            if (channel.isActive() && channel.isWritable()) {
                                writeEvent(channel, "message", response);
                            } else {
                                channel.close();
                            }
                        } finally {
                            frameSlots.release();
                        }
                    });
                    queued = true;
                }
            } catch (IOException | RuntimeException e) {
                channel.close();
            } finally {
                if (!queued) {
                    frameSlots.release();
                }
            }
        }

        private synchronized void close() {
            if (!stopped) {
                stopped = true;
                sessions.remove(id, this);
                while (inbox.poll() != null) {
                    frameSlots.release();
                }
                if (worker != null && worker != Thread.currentThread()) {
                    worker.interrupt();
                }
            }
        }
    }

    private static boolean validAuthority(Channel channel, FullHttpRequest request) {
        int port = ((InetSocketAddress) channel.localAddress()).getPort();
        List<String> hosts = request.headers().getAll(HttpHeaderNames.HOST);
        if (hosts.size() != 1 || !loopbackAuthority(hosts.getFirst(), port)) {
            return false;
        }
        List<String> origins = request.headers().getAll(HttpHeaderNames.ORIGIN);
        return origins.isEmpty() || (origins.size() == 1 && origins.getFirst().startsWith("http://")
                && loopbackAuthority(origins.getFirst().substring("http://".length()), port));
    }

    private static boolean loopbackAuthority(String authority, int port) {
        return authority.equalsIgnoreCase("localhost:" + port) || authority.equals("127.0.0.1:" + port)
                || (port == 80 && (authority.equalsIgnoreCase("localhost") || authority.equals("127.0.0.1")));
    }

    private static void writeEvent(Channel channel, String event, byte[] payload) {
        byte[] prefix = ("event: " + event + "\ndata: ").getBytes(StandardCharsets.US_ASCII);
        channel.writeAndFlush(new DefaultHttpContent(Unpooled.wrappedBuffer(prefix, payload, EVENT_END)))
                .addListener(ChannelFutureListener.CLOSE_ON_FAILURE);
    }

    private static void respond(Channel channel, HttpResponseStatus status) {
        var response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, status);
        response.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);
        HttpUtil.setContentLength(response, 0);
        channel.writeAndFlush(response).addListener(ChannelFutureListener.CLOSE);
    }
}
