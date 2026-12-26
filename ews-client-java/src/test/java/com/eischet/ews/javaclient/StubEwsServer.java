package com.eischet.ews.javaclient;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Minimal scripted HTTP server for exercising the HTTP clients in tests, based on the
 * JDK built-in {@code com.sun.net.httpserver} (no extra test dependencies). Records
 * every request (method, path, headers, body) so tests can assert what the client sent.
 */
final class StubEwsServer implements AutoCloseable {

    /** A recorded request as seen by the stub server. */
    record RecordedRequest(String path, String method, com.sun.net.httpserver.Headers headers, byte[] body) {
        /** Returns the first value of the given request header, or null. */
        String header(final String name) {
            return headers.getFirst(name);
        }
    }

    /** Test-supplied response behavior; exchange is closed by the server afterwards. */
    interface Handler {
        void handle(HttpExchange exchange) throws IOException;
    }

    private final HttpServer server;
    private final List<RecordedRequest> requests = new CopyOnWriteArrayList<>();
    private volatile Handler handler;

    StubEwsServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            // read the body first so the connection can be reused afterwards
            final byte[] body = exchange.getRequestBody().readAllBytes();
            requests.add(new RecordedRequest(exchange.getRequestURI().getPath(),
                    exchange.getRequestMethod(), exchange.getRequestHeaders(), body));
            try {
                final Handler current = handler;
                if (current == null) {
                    respond(exchange, 500, "no handler".getBytes(StandardCharsets.UTF_8));
                } else {
                    current.handle(exchange);
                }
            } catch (final Exception e) {
                try {
                    respond(exchange, 500, ("stub handler failed: " + e).getBytes(StandardCharsets.UTF_8));
                } catch (final IOException ignored) {
                    // headers may already have been sent; nothing left to do
                }
            } finally {
                exchange.close();
            }
        });
        server.start();
    }

    static void respond(final HttpExchange exchange, final int status, final byte[] body) throws IOException {
        if (body.length > 0) {
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
        } else {
            exchange.sendResponseHeaders(status, -1);
        }
    }

    /** Base URL of the stub ("http://127.0.0.1:<port>"). */
    String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    /** Replaces the response behavior for all subsequent requests. */
    void setHandler(final Handler handler) {
        this.handler = handler;
    }

    List<RecordedRequest> requests() {
        return requests;
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
