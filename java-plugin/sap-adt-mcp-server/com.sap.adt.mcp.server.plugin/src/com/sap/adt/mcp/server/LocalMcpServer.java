package com.sap.adt.mcp.server;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

/**
 * The local MCP endpoint on the JDK's {@code com.sun.net.httpserver}: {@code http://127.0.0.1:<port>/mcp}. This is the
 * only class that touches that package, and the bundle imports it optionally, so Relay mode keeps working on a JRE
 * without the module. Create it with {@link #create}, which callers must treat as possibly failing with a
 * {@link LinkageError} when the module is missing; {@link #start} reports the same condition as
 * {@link LocalEndpointException.Reason#NO_HTTP_SERVER}.
 *
 * <p>The server binds the loopback address only and never another port. The rules live in
 * {@link LocalMcpProtocol}. The JDK server cannot see a client that closes its connection while a handler runs, so
 * such a call runs to its end (or its deadline) and the reply is dropped without an error.</p>
 *
 * <p>Worker threads must never be held by a connection that does nothing. Three measures: the JDK server's drain of
 * unread request bodies on close is switched off ({@link #configureJdkServer}), a body that does not arrive within
 * {@link #READ_DEADLINE_MILLIS} is abandoned, and the number of {@code tools/call} requests that may wait for the SAP
 * slot is capped below the number of workers, so {@code ping}, {@code initialize}, {@code server/discover} and
 * {@code tools/list} always find a free worker. A request that finds the queue full gets 503 at once instead of
 * waiting for ever.</p>
 */
public final class LocalMcpServer implements LocalEndpoint {
    private static final int WORKER_THREADS = 8;
    private static final int QUEUE_SIZE = 64;
    /** At most this many calls run or wait for the SAP slot; more get "busy" at once. Fewer than the workers. */
    private static final int MAX_PENDING_CALLS = 4;
    /** Extra short-lived threads that answer 503 when the queue is full. */
    private static final int OVERFLOW_THREADS = 16;
    /** A request body that has not arrived after this long is abandoned (it is local traffic: this is generous). */
    static final long READ_DEADLINE_MILLIS = 3_000;
    /** Seconds the JDK server allows a request from its start to the end of its headers, queue time included. */
    private static final String MAX_REQUEST_SECONDS = "10";
    /** Set on a thread that runs an exchange the full queue turned away: the handler answers 503. */
    private static final ThreadLocal<Boolean> OVERLOADED = new ThreadLocal<>();

    private final int workerThreads;
    private final int queueSize;
    private final int maxPendingCalls;

    private final LocalEndpointConfig config;
    private final AtomicInteger boundPort = new AtomicInteger();
    private HttpServer server;
    private ThreadPoolExecutor workers;
    private LocalMcpProtocol protocol;

    private ScheduledThreadPoolExecutor timer;

    private LocalMcpServer(LocalEndpointConfig config, int workerThreads, int queueSize, int maxPendingCalls) {
        this.config = config;
        this.workerThreads = workerThreads;
        this.queueSize = queueSize;
        this.maxPendingCalls = maxPendingCalls;
    }

    /**
     * The JDK server reads these system properties once, when its first server is created, and they are JVM-wide:
     * an Eclipse that already started another {@code HttpServer} keeps its values, and a value that is already set
     * (by the user or by another bundle) is never overwritten. {@code drainAmount=0}: closing an exchange does not read
     * the rest of an unread request body, which would hold a worker for as long as a client keeps the body back.
     * {@code maxReqTime}: a request whose line and headers do not arrive in time is closed.
     */
    static void configureJdkServer() {
        setIfAbsent("sun.net.httpserver.drainAmount", "0");
        setIfAbsent("sun.net.httpserver.maxReqTime", MAX_REQUEST_SECONDS);
    }

    private static void setIfAbsent(String key, String value) {
        try {
            if (System.getProperty(key) == null) System.setProperty(key, value);
        } catch (SecurityException e) {
            // The JDK defaults then apply; the per-request body deadline still holds.
        }
    }

    /** @throws LinkageError if the runtime has no {@code jdk.httpserver} module */
    public static LocalEndpoint create(LocalEndpointConfig config) {
        return new LocalMcpServer(config, WORKER_THREADS, QUEUE_SIZE, MAX_PENDING_CALLS);
    }

    /** Tests: small limits make the overflow and busy paths reachable with a few connections. */
    static LocalEndpoint createSized(LocalEndpointConfig config, int workerThreads, int queueSize, int maxPendingCalls) {
        return new LocalMcpServer(config, workerThreads, queueSize, maxPendingCalls);
    }

    @Override
    public synchronized int start() throws LocalEndpointException {
        if (server != null) return boundPort.get();
        try {
            return bind();
        } catch (NoClassDefFoundError e) {
            throw new LocalEndpointException(LocalEndpointException.Reason.NO_HTTP_SERVER,
                    "Local mode needs a JRE with jdk.httpserver.");
        }
    }

    private int bind() throws LocalEndpointException {
        int requested = config.port();
        HttpServer created;
        configureJdkServer();
        try {
            created = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), requested), 16);
        } catch (BindException e) {
            throw new LocalEndpointException(LocalEndpointException.Reason.PORT_IN_USE,
                    "Port " + requested + " is already in use. Another Eclipse may be running the local endpoint; "
                            + "change the port in Preferences > MCP Relay.");
        } catch (IOException | RuntimeException e) {
            throw new LocalEndpointException(LocalEndpointException.Reason.OTHER,
                    "The local endpoint could not start on port " + requested + ".");
        }
        boundPort.set(created.getAddress().getPort());
        protocol = new LocalMcpProtocol(boundPort::get, config, maxPendingCalls);
        timer = new ScheduledThreadPoolExecutor(1, task -> {
            Thread thread = new Thread(task, "SAP ADT local MCP read deadline");
            thread.setDaemon(true);
            return thread;
        });
        timer.setRemoveOnCancelPolicy(true);
        workers = new ThreadPoolExecutor(workerThreads, workerThreads, 0, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(queueSize), task -> {
                    Thread thread = new Thread(task, "SAP ADT local MCP");
                    thread.setDaemon(true);
                    return thread;
                }, new ThreadPoolExecutor.AbortPolicy());
        created.setExecutor(new Overflow(workers));
        created.createContext("/", new Handler(protocol, timer));
        created.start();
        server = created;
        return boundPort.get();
    }

    @Override
    public synchronized void stop() {
        HttpServer stopping = server;
        server = null;
        boundPort.set(0);
        if (stopping != null) stopping.stop(0);
        if (workers != null) workers.shutdownNow();
        if (timer != null) timer.shutdownNow();
        if (protocol != null) protocol.close();
        workers = null;
        timer = null;
        protocol = null;
    }

    @Override
    public synchronized boolean running() {
        return server != null;
    }

    @Override
    public int port() {
        return boundPort.get();
    }

    /**
     * The executor of the JDK server. The JDK hands it an exchange it has already taken off its selector, so an
     * exchange that is dropped leaves its connection open and silent for ever. A full queue therefore never drops:
     * the exchange runs on a short-lived overflow thread, or on the dispatcher thread when those are busy too, with
     * {@link #OVERLOADED} set so the handler answers 503 without reading the body or running a tool.
     */
    private static final class Overflow implements Executor {
        private final ThreadPoolExecutor workers;
        private final ThreadPoolExecutor extra = new ThreadPoolExecutor(0, OVERFLOW_THREADS, 5, TimeUnit.SECONDS,
                new java.util.concurrent.SynchronousQueue<>(), task -> {
                    Thread thread = new Thread(task, "SAP ADT local MCP overflow");
                    thread.setDaemon(true);
                    return thread;
                }, new ThreadPoolExecutor.AbortPolicy());

        Overflow(ThreadPoolExecutor workers) {
            this.workers = workers;
        }

        @Override
        public void execute(Runnable exchange) {
            try {
                workers.execute(exchange);
                return;
            } catch (RejectedExecutionException e) {
                // Queue full, or the server is stopping.
            }
            Runnable turnedAway = () -> {
                OVERLOADED.set(Boolean.TRUE);
                try {
                    exchange.run();
                } finally {
                    OVERLOADED.remove();
                }
            };
            if (workers.isShutdown()) return;
            try {
                extra.execute(turnedAway);
            } catch (RejectedExecutionException e) {
                turnedAway.run();
            }
        }
    }

    /** Hands one exchange to the protocol and writes the reply. Nothing from the request is logged. */
    private static final class Handler implements HttpHandler {
        private final LocalMcpProtocol protocol;
        private final ScheduledThreadPoolExecutor timer;

        Handler(LocalMcpProtocol protocol, ScheduledThreadPoolExecutor timer) {
            this.protocol = protocol;
            this.timer = timer;
        }

        @Override
        public void handle(HttpExchange exchange) {
            try {
                LocalMcpProtocol.Reply reply;
                try {
                    if (Boolean.TRUE.equals(OVERLOADED.get())) {
                        reply = new LocalMcpProtocol.Reply(503, LocalMcpProtocol.errorBody(-32000,
                                "The local endpoint is overloaded. Try again in a moment."), Map.of("Retry-After", "1"));
                    } else {
                        reply = protocol.handle(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(),
                                headers(exchange), max -> readBounded(exchange.getRequestBody(), max));
                    }
                } catch (RuntimeException e) {
                    reply = LocalMcpProtocol.Reply.of(500,
                            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error.\"}}");
                }
                write(exchange, reply);
            } catch (IOException | RuntimeException e) {
                // The client went away or the reply could not be written: nothing to do, nothing to log.
            } finally {
                exchange.close();
            }
        }

        private static Map<String, List<String>> headers(HttpExchange exchange) {
            Map<String, List<String>> lower = new HashMap<>();
            for (Map.Entry<String, List<String>> entry : exchange.getRequestHeaders().entrySet()) {
                lower.computeIfAbsent(entry.getKey().toLowerCase(Locale.ROOT), key -> new ArrayList<>())
                        .addAll(entry.getValue());
            }
            return lower;
        }

        /**
         * Reads the body within {@link #READ_DEADLINE_MILLIS}. A body that stays away makes the deadline interrupt this
         * thread, which closes the connection (the JDK reads its sockets through an interruptible channel) and ends
         * the read with an {@link IOException}.
         */
        private byte[] readBounded(InputStream in, int max) throws IOException {
            Thread reader = Thread.currentThread();
            boolean[] finished = new boolean[1];
            ScheduledFuture<?> deadline;
            try {
                deadline = timer.schedule(() -> {
                    synchronized (finished) {
                        if (!finished[0]) reader.interrupt();
                    }
                }, READ_DEADLINE_MILLIS, TimeUnit.MILLISECONDS);
            } catch (RejectedExecutionException e) {
                throw new IOException("The endpoint is stopping.");
            }
            try {
                return read(in, max);
            } finally {
                synchronized (finished) {
                    finished[0] = true;
                    deadline.cancel(false);
                    Thread.interrupted();
                }
            }
        }

        /** Reads at most {@code max} bytes; null if there is more. */
        private static byte[] read(InputStream in, int max) throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[16 * 1024];
            int total = 0;
            int count;
            while ((count = in.read(buffer)) != -1) {
                total += count;
                if (total > max) return null;
                out.write(buffer, 0, count);
            }
            return out.toByteArray();
        }

        private static void write(HttpExchange exchange, LocalMcpProtocol.Reply reply) throws IOException {
            reply.headers().forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            if (reply.body() == null || "HEAD".equals(exchange.getRequestMethod())) {
                exchange.sendResponseHeaders(reply.status(), -1);
                return;
            }
            byte[] bytes = reply.body().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(reply.status(), bytes.length);
            exchange.getResponseBody().write(bytes);
        }
    }
}
