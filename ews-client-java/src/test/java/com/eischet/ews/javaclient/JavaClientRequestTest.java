package com.eischet.ews.javaclient;

import com.eischet.ews.api.http.RequestFields;
import org.junit.Test;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * HTTP-layer integration tests for the JavaClient against a scripted JDK HttpServer stub
 * (no NTLM, no TLS): request/response plumbing, headers, cookies, and aborting.
 */
public class JavaClientRequestTest {

    private static RequestFields request(final JavaClient client, final String url) throws Exception {
        final RequestFields req = (RequestFields) client.createRequest();
        req.setUrl(URI.create(url).toURL());
        req.setTimeout(10_000);
        return req;
    }

    @Test
    public void executesPlainRequestAndFillsResponseFields() throws Exception {
        try (StubEwsServer server = new StubEwsServer()) {
            server.setHandler(exchange -> {
                exchange.getResponseHeaders().add("Content-Type", "text/xml; charset=utf-8");
                exchange.getResponseHeaders().add("X-Multi", "a");
                exchange.getResponseHeaders().add("X-Multi", "b");
                StubEwsServer.respond(exchange, 200, "<xml/>".getBytes(StandardCharsets.UTF_8));
            });

            final JavaClient client = JavaClient.builder().build(JavaClient.Tls.systemDefault());
            final RequestFields req = request(client, server.baseUrl() + "/ews/Exchange.asmx");
            req.setHeader("Content-Type", "text/xml");
            req.getOutputStream().write("<soap/>".getBytes(StandardCharsets.UTF_8));

            assertEquals(200, req.executeRequest());
            assertEquals("<xml/>",
                    new String(req.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
            assertEquals("text/xml; charset=utf-8", req.getResponseContentType());
            // getResponseText() must be an empty string, never null (HttpErrorException messages)
            assertEquals("", req.getResponseText());
            // case-insensitive single-header lookup against the actual response
            assertEquals("a, b", req.getResponseHeaderField("X-Multi"));
            assertEquals("a, b", req.getResponseHeaderField("x-multi"));
            assertEquals("a, b", req.getResponseHeaders().get("X-Multi"));
            req.close();
        }
    }

    @Test
    public void exposesErrorResponsesAndBodies() throws Exception {
        try (StubEwsServer server = new StubEwsServer()) {
            server.setHandler(exchange ->
                    StubEwsServer.respond(exchange, 500, "soap fault".getBytes(StandardCharsets.UTF_8)));

            final JavaClient client = JavaClient.builder().build(JavaClient.Tls.systemDefault());
            final RequestFields req = request(client, server.baseUrl() + "/ews");
            assertEquals(500, req.executeRequest());
            assertEquals(500, req.getResponseCode());
            assertEquals("", req.getResponseText());
            // the error body is readable via getErrorStream (the API layer parses SOAP faults from it)
            assertEquals("soap fault",
                    new String(req.getErrorStream().readAllBytes(), StandardCharsets.UTF_8));
            req.close();
        }
    }

    @Test
    public void sendsPreEmptiveBasicHeaderWithoutDomain() throws Exception {
        try (StubEwsServer server = new StubEwsServer()) {
            final AtomicReference<String> authorization = new AtomicReference<>();
            server.setHandler(exchange -> {
                authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
                StubEwsServer.respond(exchange, 200, new byte[0]);
            });

            final JavaClient client = JavaClient.builder().build(JavaClient.Tls.systemDefault());
            final RequestFields req = request(client, server.baseUrl() + "/ews");
            req.setCredentials(null, "juser", "secret");
            // mirror the service's preparation (the Basic header is applied there)
            req.setContentType("text/xml; charset=utf-8");
            req.setAccept("text/xml");
            req.setUserAgent("ews-java-api-tests");
            req.prepareConnection();
            assertEquals(200, req.executeRequest());
            req.close();

            // "juser:secret" in base64 - pre-emptive, no 401 round trip
            assertEquals("Basic anVzZXI6c2VjcmV0", authorization.get());
        }
    }

    @Test
    public void roundTripsCookiesViaCookieManager() throws Exception {
        try (StubEwsServer server = new StubEwsServer()) {
            final AtomicReference<String> cookieSeen = new AtomicReference<>();
            server.setHandler(exchange -> {
                final String cookie = exchange.getRequestHeaders().getFirst("Cookie");
                if (cookie == null) {
                    exchange.getResponseHeaders().add("Set-Cookie", "JSESSIONID=abc123; Path=/");
                    StubEwsServer.respond(exchange, 200, new byte[0]);
                } else {
                    cookieSeen.set(cookie);
                    StubEwsServer.respond(exchange, 200, new byte[0]);
                }
            });

            final JavaClient client = JavaClient.builder().allowCookies()
                    .build(JavaClient.Tls.systemDefault());
            final RequestFields first = request(client, server.baseUrl() + "/ews");
            assertEquals(200, first.executeRequest());
            first.close();
            final RequestFields second = request(client, server.baseUrl() + "/ews");
            assertEquals(200, second.executeRequest());
            second.close();

            assertNotNull("cookie from the first response must be sent on the second request",
                    cookieSeen.get());
            assertTrue(cookieSeen.get().contains("JSESSIONID=abc123"));
        }
    }

    @Test
    public void abortUnblocksAnInFlightRequest() throws Exception {
        try (StubEwsServer server = new StubEwsServer()) {
            final CountDownLatch entered = new CountDownLatch(1);
            final CountDownLatch release = new CountDownLatch(1);
            server.setHandler(exchange -> {
                entered.countDown();
                try {
                    release.await(30, TimeUnit.SECONDS);
                } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                StubEwsServer.respond(exchange, 200, new byte[0]);
            });

            final JavaClient client = JavaClient.builder().build(JavaClient.Tls.systemDefault());
            final RequestFields req = request(client, server.baseUrl() + "/ews");

            final ExecutorService executor = Executors.newSingleThreadExecutor();
            try {
                final Future<?> submitted = executor.submit(() -> {
                    try {
                        req.executeRequest();
                        return null;
                    } catch (final Exception e) {
                        throw new RuntimeException(e);
                    }
                });
                assertTrue("stub handler should be reached quickly", entered.await(10, TimeUnit.SECONDS));
                req.abort();
                try {
                    submitted.get(10, TimeUnit.SECONDS);
                    fail("executeRequest must fail after abort()");
                } catch (final Exception e) {
                    // the future wraps the IOException thrown by the aborted request
                    Throwable cause = e.getCause() != null ? e.getCause() : e;
                    while (cause.getCause() != null) {
                        cause = cause.getCause();
                    }
                    assertTrue("expected the abort IOException, got: " + cause,
                            String.valueOf(cause.getMessage()).contains("aborted"));
                }
            } finally {
                release.countDown();
                executor.shutdownNow();
            }
        }
    }

    @Test
    public void abortIsIdempotentAfterCompletion() throws Exception {
        try (StubEwsServer server = new StubEwsServer()) {
            server.setHandler(exchange ->
                    StubEwsServer.respond(exchange, 200, new byte[0]));
            final JavaClient client = JavaClient.builder().build(JavaClient.Tls.systemDefault());
            final RequestFields req = request(client, server.baseUrl() + "/ews");
            assertEquals(200, req.executeRequest());
            req.abort();
            req.abort();
            req.close();
            assertEquals("", req.getResponseText());
        }
    }
}
