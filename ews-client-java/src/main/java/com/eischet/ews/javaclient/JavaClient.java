/*
 * The MIT License
 * Copyright (c) 2022 Eischet Software e.K.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

package com.eischet.ews.javaclient;

import com.eischet.ews.api.core.exception.http.EWSHttpException;
import com.eischet.ews.api.http.ExchangeHttpClient;
import com.eischet.ews.api.http.RequestFields;

import java.io.*;
import java.net.*;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import jcifs.CIFSContext;
import jcifs.CIFSException;
import jcifs.config.PropertyConfiguration;
import jcifs.context.BaseContext;
import jcifs.smb.NtlmContext;
import jcifs.smb.NtlmPasswordAuthenticator;
import jcifs.smb.SmbException;

/**
 * Exchange Client using Java's built-in HTTP client.
 *
 * Supports Basic authentication and NTLM(v2) authentication (via the jcifs-ng engine).
 * Response bodies are streamed, not buffered: getInputStream() hands out the live
 * response stream, which also makes hanging/streaming requests (GetStreamingEvents)
 * work, provided abort() is used to disconnect them. Gzip/deflate responses are
 * decoded by the API layer wrapping this stream according to Content-Encoding.
 *
 * TODO: this class is not yet complete.
 */
public class JavaClient implements ExchangeHttpClient {

    private static final Logger log = Logger.getLogger(JavaClient.class.getCanonicalName());

    /**
     * Returns a builder whose {@code build(Tls)} <b>requires</b> an explicit TLS decision:
     * there is no way to construct a client without choosing one of the {@link Tls} options.
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * The mandatory TLS decision when building a {@link JavaClient} via {@link Builder#build(Tls)}.
     * Sealed on purpose: the set of possible decisions is closed and each one is explicit.
     */
    public sealed interface Tls {

        /** Strictly trust exactly the certificate(s) in the given PEM file (company CA or
         *  server certificate); strict chain + hostname validation against nothing else. */
        static Tls trustPemFile(final Path pemFile) {
            return new PemFile(pemFile);
        }

        /** Same as {@link #trustPemFile(Path)}, with the PEM contents given directly. */
        static Tls trustPem(final String pemContents) {
            return new Pem(pemContents);
        }

        /** Use the given, fully custom SSLContext. */
        static Tls sslContext(final SSLContext sslContext) {
            return new Context(sslContext);
        }

        /**
         * Trust everything, certificate and hostname verification disabled.
         * Development only.
         *
         * <p><b>Warning - JVM-wide side effect:</b> the JDK's {@code java.net.http}
         * client has no per-client hostname verifier, so disabling hostname verification
         * requires setting the system property
         * {@code jdk.internal.httpclient.disableHostnameVerification} - which is global
         * and affects <b>every</b> {@code HttpClient} in the process, including ones
         * created by other libraries. Never use this in production or in a process that
         * makes HTTPS calls to anything other than your development Exchange.
         * Prefer {@link #trustPemFile(Path)} / {@link #trustPem(String)} instead.
         */
        static Tls insecure() {
            return new Insecure();
        }

        /** Use the JVM default trust store (strict, standard validation). */
        static Tls systemDefault() {
            return new SystemDefault();
        }

        record PemFile(Path pemFile) implements Tls {
            public PemFile {
                java.util.Objects.requireNonNull(pemFile, "pemFile");
            }
        }

        record Pem(String pemContents) implements Tls {
            public Pem {
                java.util.Objects.requireNonNull(pemContents, "pemContents");
            }
        }

        record Context(SSLContext sslContext) implements Tls {
            public Context {
                java.util.Objects.requireNonNull(sslContext, "sslContext");
            }
        }

        record Insecure() implements Tls {}

        record SystemDefault() implements Tls {}
    }

    /**
     * Builder for {@link JavaClient}. The TLS decision is not part of the fluent chain but
     * a required argument of {@link #build(Tls)} - a client cannot be built without one.
     */
    public static final class Builder {

        private final JavaClient client = new JavaClient();

        private Builder() {
        }

        public Builder allowCookies() {
            client.allowCookies();
            return this;
        }

        public Builder debugLogging() {
            client.enableDebugLogging();
            return this;
        }

        public Builder proxy(final String proxyHost, final int proxyPort) {
            client.proxy(proxyHost, proxyPort);
            return this;
        }

        public Builder proxyCredentials(final String username, final String password) {
            client.proxyCredentials(username, password);
            return this;
        }

        public Builder connectionTimeout(final Duration connectionTimeout) {
            client.connectionTimeout(connectionTimeout);
            return this;
        }

        /**
         * Opts in to HTTP/2 for the shared clients - not recommended, see
         * {@link JavaClient#http2()} for the risks. Default stays HTTP/1.1.
         */
        public Builder http2() {
            client.http2();
            return this;
        }

        public Builder httpClient(final HttpClient httpClient) {
            client.httpClient(httpClient);
            return this;
        }

        /**
         * Configures the jcifs-ng engine (NTLM) with explicit properties instead of the
         * empty default (jcifs-ng defaults = NTLMv2). See
         * {@link JavaClient#cifsProperties(Properties)}.
         */
        public Builder cifsProperties(final Properties properties) {
            client.cifsProperties(properties);
            return this;
        }

        /**
         * Builds the client, applying the mandatory TLS decision. PEM-based decisions are
         * parsed right here, so an invalid PEM fails fast at build time, not on first use.
         */
        public JavaClient build(final Tls tls) {
            if (tls instanceof Tls.PemFile pemFile) {
                client.trustPemFile(pemFile.pemFile());
            } else if (tls instanceof Tls.Pem pem) {
                client.trustPem(pem.pemContents());
            } else if (tls instanceof Tls.Context context) {
                client.sslContext(context.sslContext());
            } else if (tls instanceof Tls.Insecure) {
                client.ignoreSecurityErrors();
            } else if (tls instanceof Tls.SystemDefault) {
                // nothing to configure - the JVM default trust store applies
            }
            return client;
        }
    }

    private boolean insecure;
    private boolean debugLogging;
    private String proxyHost;
    private int proxyPort = 8080;
    /** Optional credentials for an authenticating proxy (HTTP 407), see proxyCredentials. */
    private String proxyUsername;
    private String proxyPassword;

    /**
     * Optional RFC 6265 cookie handler, enabled via {@link #allowCookies()}. Shared by
     * the NTLM client and the per-request clients, so cookies survive across requests
     * (e.g. Exchange load-balancer affinity via X-BEResource). NTLM itself does not
     * need cookies: it is header- and connection-bound.
     */
    private volatile CookieHandler cookieHandler = null;

    /** Shared client with redirects disabled (NTLM path and plain path by default). */
    private volatile HttpClient clientNeverRedirects;

    /** Shared client with redirects enabled (plain path when allowAutoRedirect is set). */
    private volatile HttpClient clientAlwaysRedirects;

    /**
     * A single HttpClient instance, either injected via {@link #httpClient(HttpClient)} or
     * lazily built on first NTLM use. NTLM requires all three handshake legs to run on the
     * same (keep-alive) connection; reusing one client keeps the JDK's connection pool
     * handing back the same connection for the consecutive legs.
     */
    private volatile HttpClient sharedClient;

    /**
     * Explicit TLS configuration. When set, it is used for all HTTPS connections instead of
     * the JVM default trust store or the insecure (trust-everything) mode. Build it with
     * {@link #trustPemFile(Path)} / {@link #trustPem(String)} or pass your own.
     */
    private SSLContext sslContext;

    /**
     * HTTP version for the lazily built shared clients. Defaults to HTTP/1.1 on purpose
     * (see {@link #http2()} and DECISIONS.md D7): it is what the Exchange clients and the
     * Apache clients use, and it guarantees NTLM connection affinity.
     */
    private HttpClient.Version httpVersion = HttpClient.Version.HTTP_1_1;

    private Duration connectionTimeout = Duration.ofSeconds(30);

    /** jcifs-ng configuration context, created lazily. */
    private CIFSContext cifsContext;

    /**
     * Optional explicit jcifs-ng configuration (NTLM engine). When null (default), the
     * engine is configured with empty properties, i.e. the jcifs-ng defaults (NTLMv2).
     * Set via {@link #cifsProperties(Properties)} for legacy environments, e.g. old
     * domain controllers that no longer support NTLMv2.
     */
    private volatile Properties cifsProperties;

    /**
     * Shared daemon watchdog for the idle timeouts of response body streams (see
     * {@link IdleTimeoutInputStream}). One thread per JavaClient instance, created lazily.
     */
    private ScheduledExecutorService idleWatchdog;

    /**
     * Returns the shared idle-timeout watchdog, creating it on first use.
     */
    private ScheduledExecutorService getWatchdog() {
        synchronized (this) {
            if (idleWatchdog == null) {
                idleWatchdog = Executors.newSingleThreadScheduledExecutor(runnable -> {
                    final Thread thread = new Thread(runnable, "ews-java-idle-watchdog");
                    thread.setDaemon(true);
                    return thread;
                });
            }
            return idleWatchdog;
        }
    }

    /**
     * Injects a pre-built HttpClient (composition over inheritance). Useful for tests and for
     * custom TLS/proxy/executor setups. The injected client is used for the NTLM handshake legs
     * and for all subsequent plain requests.
     *
     * <p><b>The injected client wins for everything</b> - the JavaClient's own fluent settings
     * are <b>not</b> applied to it (an {@link HttpClient} is immutable after build):
     * {@code sslContext(...)}/{@code trustPem...}/{@code Tls} (TLS is now your responsibility),
     * {@code allowCookies()} (set a {@code cookieHandler(...)} yourself if needed),
     * {@code proxy(...)} and {@code connectionTimeout(...)}. The mandatory
     * {@code build(Tls)} argument is still required but becomes a no-op declaration.
     *
     * <p><b>NTLM requirement:</b> configure {@code followRedirects(Redirect.NEVER)} - a redirect
     * between NTLM handshake legs would break the authentication.
     */
    public JavaClient httpClient(final HttpClient httpClient) {
        this.sharedClient = httpClient;
        return this;
    }

    /**
     * Uses the given SSLContext for all HTTPS connections. The client then validates
     * server certificates strictly (chain and hostname) against the trust material of
     * this context - and nothing else. Note that java.net.http always performs strict
     * hostname verification; a context built from a PEM only needs to contain the trust
     * anchors (CA certificate or the server certificate itself for direct trust).
     */
    public JavaClient sslContext(final SSLContext sslContext) {
        this.sslContext = sslContext;
        return this;
    }

    /**
     * Trusts exactly the certificate(s) contained in the given PEM file (e.g. the company
     * CA certificate or the Exchange server certificate) and nothing else: certificates are
     * validated strictly against these anchors, including hostname verification. Replaces
     * the JVM default trust store.
     *
     * @throws IllegalArgumentException if the file cannot be read or contains no certificates
     */
    public JavaClient trustPemFile(final Path pemFile) {
        try (final InputStream in = Files.newInputStream(pemFile)) {
            this.sslContext = buildSslContextFromPem(in);
        } catch (final IOException | GeneralSecurityException e) {
            throw new IllegalArgumentException("cannot build an SSLContext from PEM file " + pemFile, e);
        }
        return this;
    }

    /**
     * Same as {@link #trustPemFile(Path)}, but takes the PEM contents directly (e.g. an
     * embedded company CA certificate).
     *
     * @throws IllegalArgumentException if the PEM contains no certificates
     */
    public JavaClient trustPem(final String pemContents) {
        try {
            this.sslContext = buildSslContextFromPem(
                    new ByteArrayInputStream(pemContents.getBytes(StandardCharsets.UTF_8)));
        } catch (final IOException | GeneralSecurityException e) {
            throw new IllegalArgumentException("cannot build an SSLContext from the given PEM", e);
        }
        return this;
    }

    /**
     * Builds an SSLContext whose only trust anchors are the certificates in the given PEM
     * stream (one or more "-----BEGIN CERTIFICATE-----" blocks). Validation then uses the
     * standard TrustManagerFactory, i.e. strict chain validation against exactly those
     * anchors - deliberately NOT the lenient single-certificate shortcut of
     * {@code EwsX509TrustManager} used by the Apache clients.
     */
    private static SSLContext buildSslContextFromPem(final InputStream pem)
            throws IOException, GeneralSecurityException {
        final CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        final KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);
        int index = 0;
        for (final Certificate certificate : certificateFactory.generateCertificates(pem)) {
            trustStore.setCertificateEntry("ews-pem-" + index, certificate);
            index++;
        }
        if (index == 0) {
            throw new IllegalArgumentException("the given PEM contains no certificates");
        }
        final TrustManagerFactory trustManagerFactory =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustStore);
        final SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trustManagerFactory.getTrustManagers(), new SecureRandom());
        return context;
    }

    public JavaClient connectionTimeout(final Duration connectionTimeout) {
        this.connectionTimeout = connectionTimeout;
        return this;
    }

    /**
     * Opts in to HTTP/2 for the shared clients. <b>Default is HTTP/1.1</b> (as used by the
     * Apache clients and by the EWS protocol as documented/tested by Microsoft).
     *
     * <p><b>Warning - why this is not the default:</b> HTTP/2 brings no measurable benefit
     * for EWS (serial SOAP request/response patterns; header compression is noise next to
     * the SOAP bodies), but carries real risks:
     * <ul>
     *   <li><b>NTLM connection affinity:</b> NTLM is connection-bound. Over HTTP/2 the JDK
     *       client multiplexes concurrent requests onto ONE connection - an unauthenticated
     *       stream can end up on the same connection that is mid-NTLM-handshake, and IIS
     *       may reject it. Over HTTP/1.1 this cannot happen: the connection doing the
     *       handshake cannot be shared.</li>
     *   <li><b>Streaming subscriptions (GetStreamingEvents):</b> a 30-minute chunked
     *       response over h2 shares the connection's flow-control windows with other
     *       streams - untested against Exchange/IIS.</li>
     *   <li><b>Untested wire protocol:</b> Microsoft's EWS support and this library's
     *       Apache clients are HTTP/1.1; diverging makes debugging results
     *       non-transferable.</li>
     * </ul>
     * A WARN message is logged when this is enabled.
     */
    public JavaClient http2() {
        httpVersion = HttpClient.Version.HTTP_2;
        log.warning("HTTP/2 enabled for this JavaClient: untested against EWS/Exchange and "
                + "risky for NTLM connection affinity under concurrent requests. "
                + "HTTP/1.1 is the default; see the http2() Javadoc.");
        return this;
    }

    /**
     * Returns a shared HttpClient for the given redirect mode, creating it on first use,
     * or the injected one (see {@link #httpClient(HttpClient)}) if present.
     *
     * <p>The cached clients differ only in {@code followRedirects} - the one per-request
     * setting that {@code java.net.http} only supports per-client and that must be
     * honoured ({@code allowAutoRedirect}). Everything else that used to differ per
     * request is gone on purpose: credentials are sent pre-emptively as a Basic header
     * (no client-level {@code Authenticator} needed) and NTLM runs its own handshake and
     * therefore always uses the redirects-disabled client - a redirect between NTLM
     * handshake legs would break the authentication. Sharing clients instead of building
     * one per request keeps the connection pool (and its TLS handshakes) reusable.
     */
    private HttpClient getSharedClient(final boolean allowRedirects) {
        final HttpClient injected = sharedClient;
        if (injected != null) {
            return injected;
        }
        final HttpClient cached = allowRedirects ? clientAlwaysRedirects : clientNeverRedirects;
        if (cached != null) {
            return cached;
        }
        synchronized (this) {
            HttpClient client = allowRedirects ? clientAlwaysRedirects : clientNeverRedirects;
            if (client == null) {
                final HttpClient.Builder builder = HttpClient.newBuilder()
                        .version(httpVersion)
                        .connectTimeout(connectionTimeout)
                        .followRedirects(allowRedirects
                                ? HttpClient.Redirect.ALWAYS : HttpClient.Redirect.NEVER);
                if (proxyHost != null && !proxyHost.isBlank()) {
                    builder.proxy(ProxySelector.of(new InetSocketAddress(proxyHost, proxyPort)));
                    if (proxyUsername != null) {
                        // Proxy authentication (HTTP 407, Basic/Digest). The JDK only invokes
                        // this Authenticator on an auth challenge; the scoping to PROXY-only
                        // happens inside getPasswordAuthentication() below.
                        builder.authenticator(new Authenticator() {
                            @Override
                            protected PasswordAuthentication getPasswordAuthentication() {
                                // SCOPE GUARD: answer ONLY proxy challenges (407). For
                                // origin-server challenges (401) we must return null:
                                // Exchange-side authentication is handled pre-emptively
                                // (Basic header) or by the NTLM handshake legs, and answering
                                // here would send the PROXY credentials to Exchange - the
                                // exact bug the old, unscoped Authenticator had.
                                if (getRequestorType() == RequestorType.PROXY) {
                                    return new PasswordAuthentication(proxyUsername,
                                            proxyPassword != null ? proxyPassword.toCharArray() : new char[0]);
                                }
                                return null;
                            }
                        });
                    }
                }
                applySslContext(builder);
                applyCookieHandler(builder);
                client = builder.build();
                if (allowRedirects) {
                    clientAlwaysRedirects = client;
                } else {
                    clientNeverRedirects = client;
                }
            }
            return client;
        }
    }

    /**
     * Attaches the shared {@link CookieHandler} (if enabled) to a {@link HttpClient} builder,
     * so all clients of this JavaClient share one cookie state.
     */
    private void applyCookieHandler(final HttpClient.Builder builder) {
        final CookieHandler handler = cookieHandler;
        if (handler != null) {
            builder.cookieHandler(handler);
        }
    }

    /**
     * Returns the jcifs-ng context, creating it on first use.
     */
    private CIFSContext getCifsContext() {
        CIFSContext result = cifsContext;
        if (result == null) {
            synchronized (this) {
                if (cifsContext == null) {
                    final Properties properties = cifsProperties;
                    try {
                        cifsContext = properties != null
                                ? new BaseContext(new PropertyConfiguration(properties))
                                : new BaseContext(new PropertyConfiguration(new Properties()));
                    } catch (final CIFSException e) {
                        throw new IllegalStateException("cannot initialize the jcifs-ng configuration", e);
                    }
                }
                result = cifsContext;
            }
        }
        return result;
    }

    /**
     * Configures the jcifs-ng engine (NTLM) with explicit properties, instead of the
     * empty default (jcifs-ng defaults = NTLMv2). Only needed in legacy environments,
     * e.g. domain controllers that no longer support NTLMv2 - see the jcifs-ng
     * documentation for the available keys. The properties are validated and copied
     * at set time (invalid values fail fast with {@link IllegalArgumentException});
     * the NTLM engine is rebuilt lazily, so this takes effect on the next request
     * (it must be called before the first authenticated request to be reliable).
     */
    public JavaClient cifsProperties(final Properties properties) {
        if (properties == null) {
            throw new IllegalArgumentException("cifs properties must not be null");
        }
        final Properties copy = new Properties();
        copy.putAll(properties);
        try {
            new PropertyConfiguration(copy); // fail fast on invalid values
        } catch (final CIFSException e) {
            throw new IllegalArgumentException("invalid jcifs-ng properties: " + e.getMessage(), e);
        }
        this.cifsProperties = copy;
        this.cifsContext = null; // force a lazy rebuild with the new configuration
        return this;
    }

    /**
     * Configures TLS on the builder in this order of precedence:
     * 1. an explicitly configured SSLContext (e.g. from a PEM) - strict validation
     *    against exactly its trust anchors;
     * 2. insecure mode (trust everything, JVM-wide hostname verification disabled) -
     *    for development only;
     * 3. nothing - the JVM default trust store applies.
     */
    private void applySslContext(final HttpClient.Builder builder) {
        if (sslContext != null) {
            if (insecure) {
                log.warning("sslContext is configured; ignoring ignoreSecurityErrors()");
            }
            builder.sslContext(sslContext);
        } else if (insecure) {
            try {
                // Deliberate, documented JVM-wide side effect (see Tls.insecure()): the JDK
                // java.net.http client has no per-client hostname verifier, so disabling it
                // can only be done via this global system property. It affects EVERY
                // HttpClient in this process, not just ours. Development only!
                // https://stackoverflow.com/questions/52988677/allow-insecure-https-connection-for-java-jdk-11-httpclient
                System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "true");
                builder.sslContext(BlindSSLSocketFactory.getSSLContext());
            } catch (final Exception e) {
                log.log(Level.SEVERE, "FAILED to create an 'insecure' HTTP client!", e);
            }
        }
    }

    /**
     * Enables cookie handling using a {@link CookieManager} attached to the
     * {@link HttpClient}s. This gives proper RFC 6265 behaviour (duplicate removal,
     * expiry, domain/path matching) instead of echoing every Set-Cookie header back
     * verbatim, which used to make the old cookie list grow without bound.
     */
    public JavaClient allowCookies() {
        cookieHandler = new CookieManager();
        return this;
    }

    /**
     * Enables insecure mode (trust everything, hostname verification disabled).
     * Development only - and see {@link Tls#insecure()} for the JVM-wide side effect:
     * the required system property is global and affects every HttpClient in the
     * process. Prefer a PEM trust anchor ({@link #trustPemFile(Path)}) instead.
     */
    public JavaClient ignoreSecurityErrors() {
        setInsecure(true);
        return this;
    }

    public JavaClient enableDebugLogging() {
        setDebugLogging(true);
        return this;
    }

    public JavaClient proxy(final String proxyHost, final int proxyPort) {
        setProxyHost(proxyHost);
        setProxyPort(proxyPort);
        return this;
    }

    /**
     * Credentials for an authenticating proxy (HTTP 407 "Proxy Authentication Required").
     * Supports the schemes the JDK handles transparently: Basic and Digest (NTLM proxies
     * are not supported by {@code java.net.http} at all).
     *
     * <p>The credentials are scoped strictly to the proxy: the internal {@link Authenticator}
     * only answers challenges where {@code getRequestorType() == RequestorType.PROXY}.
     * Origin-server authentication (401 against Exchange) is untouched - it runs via the
     * pre-emptive Basic header or the NTLM handshake legs, never via these credentials.
     * Must be called together with {@link #proxy(String, int)}.
     */
    public JavaClient proxyCredentials(final String username, final String password) {
        this.proxyUsername = username;
        this.proxyPassword = password;
        return this;
    }

    public String getProxyHost() {
        return proxyHost;
    }

    public void setProxyHost(final String proxyHost) {
        this.proxyHost = proxyHost;
    }

    public int getProxyPort() {
        return proxyPort;
    }

    public void setProxyPort(final int proxyPort) {
        this.proxyPort = proxyPort;
    }

    public boolean isDebugLogging() {
        return debugLogging;
    }

    public void setDebugLogging(final boolean debugLogging) {
        this.debugLogging = debugLogging;
    }

    public void setInsecure(final boolean insecure) {
        this.insecure = insecure;
    }

    @Override
    public Request createRequest() {
        return new JavaRequest();
    }

    @Override
    public Request createPoolingRequest() {
        // Pooling requests serve hanging/streaming subscriptions (GetStreamingEvents):
        // their single response may stay open for up to 30 minutes, so no request
        // timeout must be attached (see JavaRequest.pooling).
        final JavaRequest request = new JavaRequest();
        request.pooling = true;
        return request;
    }

    @Override
    public void close() throws IOException {
    }

    // NTLM is implemented with the jcifs-ng engine (jcifs.smb.NtlmContext); see
    // executeRequestWithNtlm(). Yes, NTLM is "broken by design", as they say, but it's our
    // reality, too ;-)

    /**
     * Wraps a response body stream with a per-read idle timeout - the JavaClient's
     * equivalent of Apache5's {@code responseTimeout} (socket {@code SO_TIMEOUT}), which
     * {@code java.net.http} cannot provide: there is no API to set a read timeout on the
     * sockets of the JDK client. Without this wrapper, a connection that dies silently
     * mid-transfer (NAT/firewall dropping state, lost network) blocks a {@code read()}
     * call forever.
     *
     * <p>Semantics mirror {@code SO_TIMEOUT}: the timeout applies to the silence between
     * two reads, not cumulatively - a stream delivering data can run indefinitely. The
     * watchdog polls at half the idle timeout, so a stall is detected after 1x to 1.5x
     * the configured time. When it fires, the underlying stream is closed, which also
     * unblocks a reader blocked in {@code read()} with an {@link IOException} (same
     * mechanism as {@link JavaRequest#abort()}).
     */
    private static final class IdleTimeoutInputStream extends FilterInputStream {

        private final long idleTimeoutNanos;
        private final long pollIntervalMillis;
        private volatile long lastReadNanos;
        private volatile ScheduledFuture<?> watchdogTask;
        private final AtomicBoolean closed = new AtomicBoolean();

        IdleTimeoutInputStream(final InputStream in, final long idleTimeoutMillis,
                               final ScheduledExecutorService watchdog) {
            super(in);
            this.idleTimeoutNanos = TimeUnit.MILLISECONDS.toNanos(idleTimeoutMillis);
            this.pollIntervalMillis = Math.max(1, idleTimeoutMillis / 2);
            this.lastReadNanos = System.nanoTime();
            this.watchdogTask = watchdog.scheduleWithFixedDelay(
                    this::checkIdle, pollIntervalMillis, pollIntervalMillis, TimeUnit.MILLISECONDS);
        }

        private void checkIdle() {
            if (!closed.get() && System.nanoTime() - lastReadNanos >= idleTimeoutNanos) {
                closed.set(true);
                cancelWatchdogTask();
                try {
                    in.close();
                } catch (final IOException e) {
                    // ignore: the stream is already broken or closed
                }
            }
        }

        private void cancelWatchdogTask() {
            final ScheduledFuture<?> task = watchdogTask;
            if (task != null) {
                task.cancel(false);
            }
        }

        /**
         * Marks "data was requested now", i.e. starts a fresh idle window for this read.
         * Deliberately BEFORE the read, matching {@code SO_TIMEOUT} semantics: a read that
         * blocks longer than the idle timeout is interrupted even if data would arrive late.
         */
        private void markRead() {
            lastReadNanos = System.nanoTime();
        }

        @Override
        public int read() throws IOException {
            markRead();
            return super.read();
        }

        @Override
        public int read(final byte[] b, final int off, final int len) throws IOException {
            markRead();
            return super.read(b, off, len);
        }

        @Override
        public void close() throws IOException {
            closed.set(true);
            cancelWatchdogTask();
            super.close();
        }
    }

    protected class JavaRequest extends RequestFields {

        private final ByteArrayOutputStream post = new ByteArrayOutputStream();
        /** The request body, materialized once: {@link ByteArrayOutputStream#toByteArray()}
         * clones the buffer, so it is cached here and reused across NTLM handshake legs
         * instead of copying the whole body per leg. */
        private byte[] requestBody;
        /** The live response; the body is streamed, never buffered (see getInputStream). */
        private HttpResponse<InputStream> response;
        /** The in-flight execution, used by abort() to tear down a running request. */
        private volatile CompletableFuture<HttpResponse<InputStream>> inFlight;
        /** Pooling requests (streaming subscriptions) get no request timeout. */
        private boolean pooling;
        /** Memoized idle-timeout wrapper around the response body (non-pooling only). */
        private InputStream bodyStream;
        private static final String authHeaderName = "Authorization";
        private String authHeaderContents = null;
        private String username;
        private String domain;
        private String password;

        /**
         * Error bodies are drained up to this limit on close() so the connection can
         * return to the client's pool (the JavaClient equivalent of Apache5's
         * {@code EntityUtils.consume}); larger or endless (streaming) bodies are closed
         * without draining - the connection is then discarded, which is what happens
         * today anyway, and abort() is the tool for streaming requests.
         */
        private static final int MAX_DRAIN_BYTES = 64 * 1024;

        @Override
        public void prepareConnection() {
            // Populate headers. (Copied from ApacheHttpClient::prepareConnection)

            setHeader("Content-type", getContentType());
            setHeader("User-Agent", getUserAgent());
            setHeader("Accept", getAccept());
            // these are not supported in the Java client and cannot be used like in the Apache client:
            // setHeader("Keep-Alive", "300");
            // setHeader("Connection", "Keep-Alive");
            // See https://stackoverflow.com/questions/53617574/how-to-keep-connection-alive-in-java-11-http-client for workarounds when needed


            if (isAcceptGzipEncoding()) {
                // TODO: this will need more work, according to https://stackoverflow.com/questions/53502626/does-java-http-client-handle-compression
                // I should maybe evaluate Methanol: https://mizosoft.github.io/methanol/enhanced_httpclient/

                setHeader("Accept-Encoding", "gzip,deflate");
            }

            // The Basic header is only sent when NTLM is not actually in effect:
            // NTLM uses its own handshake legs instead of a static header.
            if (authHeaderContents != null && !isNtlmActive()) {
                setHeader(authHeaderName, authHeaderContents);
            }

        }

        @Override
        public void setCredentials(final String domain, final String username, final String password) {
            this.username = username;
            this.domain = domain;
            this.password = password;
            // TODO: other modes of Authentication (cookies are handled via allowCookies).
            if (username == null || username.isEmpty()) {
                authHeaderContents = null;
            } else {
                authHeaderContents = "Basic " + Base64.getEncoder()
                        .encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8));
            }
        }


        /**
         * Closes the response body stream. For a fully read response this returns the
         * connection to the client's pool; for a streaming response it terminates it.
         * Closes the idle-timeout wrapper when one exists, cancelling its watchdog task.
         */
        @Override
        public void close() throws IOException {
            closeBody();
        }

        /**
         * Closes the response body (the idle-timeout wrapper if one was created, otherwise
         * the raw stream) and thereby the watchdog task. An unread body is first drained up
         * to {@link #MAX_DRAIN_BYTES} - like Apache5's {@code EntityUtils.consume()}: closing
         * an unread stream in {@code java.net.http} discards the underlying connection
         * instead of returning it to the pool, so every error response would cost a fresh
         * TCP + TLS handshake. Pooling requests are never drained (their bodies are endless).
         */
        private void closeBody() throws IOException {
            final InputStream stream = bodyStream;
            if (stream != null) {
                drainAndClose(stream);
                return;
            }
            final HttpResponse<InputStream> current = response;
            if (current != null) {
                drainAndClose(current.body());
            }
        }

        /**
         * Drains up to {@link #MAX_DRAIN_BYTES} bytes (or until EOF, whichever comes first)
         * and then closes the stream. A body already read to EOF by the caller hits EOF
         * immediately, so the drain is a no-op on the normal path. The cap keeps this safe
         * for bodies that never end: at most 64 KB are read before closing.
         */
        private void drainAndClose(final InputStream stream) throws IOException {
            try {
                if (pooling) {
                    return;
                }
                final byte[] buffer = new byte[8192];
                long drained = 0;
                while (drained < MAX_DRAIN_BYTES) {
                    final int read = stream.read(buffer, 0,
                            (int) Math.min(buffer.length, MAX_DRAIN_BYTES - drained));
                    if (read < 0) {
                        break;
                    }
                    drained += read;
                }
            } finally {
                stream.close();
            }
        }

        @Override
        public OutputStream getOutputStream() throws EWSHttpException {
            return post;
        }

        /**
         * Returns the request body as a byte array, materialized on first use.
         * ByteArrayOutputStream.toByteArray() clones the whole buffer; caching the
         * result avoids one full-body copy per NTLM handshake leg (the ews-api module
         * requires a ByteArrayOutputStream anyway, see ServiceRequestBase - true
         * request streaming is a separate, cross-module change).
         */
        private byte[] getRequestBody() {
            byte[] result = requestBody;
            if (result == null) {
                result = post.toByteArray();
                requestBody = result;
            }
            return result;
        }

        /**
         * NTLM is in effect when a domain was configured: NTLMv2 needs DOMAIN\user.
         * Without a domain, authentication falls back to Basic. This domain check is
         * currently the only NTLM on/off switch; an explicit switch, if ever needed,
         * belongs in the {@link Builder} (NTLM is a connection-level property, not a
         * per-request decision).
         */
        private boolean isNtlmActive() {
            return domain != null && !domain.isBlank()
                    && username != null && !username.isEmpty();
        }

        @Override
        public int executeRequest() throws IOException, EWSHttpException {
            if (debugLogging) {
                log.info("----- POSTing to " + getUrl() + " -----" + (isNtlmActive() ? " (NTLM)" : ""));
            }
            try {
                if (isNtlmActive()) {
                    return executeRequestWithNtlm();
                }
                // use the injected shared client if present, otherwise the shared client for
                // this request's redirect mode - shared, so connections get reused instead of
                // a new client (new connection pool, new TLS handshake) per request
                final HttpClient injected = sharedClient;
                return executeRequestOnce(
                        injected != null ? injected : getSharedClient(isAllowAutoRedirect()),
                        buildRequestBuilder(null));
            } catch (URISyntaxException e) {
                throw new EWSHttpException("invalid request URI: " + getUrl(), e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new EWSHttpException("interrupted during request", e);
            }
        }

        /**
         * Runs the request with NTLM (v2) authentication using the jcifs-ng engine.
         * The handshake has up to three legs, all of which must run on the same
         * (keep-alive) connection - hence the shared HttpClient:
         *
         * 1. plain request, expecting a 401 that advertises NTLM
         * 2. request with the Type 1 (negotiate) message, expecting a 401 with the Type 2 challenge
         * 3. request with the Type 3 (authenticate) message, expecting the real response
         */
        private int executeRequestWithNtlm() throws IOException, InterruptedException, EWSHttpException {
            final NtlmContext ntlmContext = new NtlmContext(
                    getCifsContext().withCredentials(new NtlmPasswordAuthenticator(domain, username, password)),
                    false);
            try {
                // Leg 1: unauthenticated request, expect 401 + NTLM advertisement
                int code = executeRequestOnce(getSharedClient(false), buildRequestBuilder(null));
                if (code != 401 || !serverOffersNtlm()) {
                    return code;
                }
                discardResponseBody();

                // Leg 2: Type 1 (negotiate) message
                final byte[] type1 = ntlmContext.initSecContext(new byte[0], 0, 0);
                code = executeRequestOnce(getSharedClient(false), buildRequestBuilder(encodeNtlmToken(type1)));
                if (code != 401) {
                    return code;
                }
                discardResponseBody();

                // Leg 3: answer the Type 2 (challenge) message with the Type 3 (authenticate) message
                final String type2Token = extractNtlmChallengeToken();
                if (type2Token == null) {
                    return code;
                }
                final byte[] type2 = Base64.getMimeDecoder().decode(type2Token);
                final byte[] type3 = ntlmContext.initSecContext(type2, 0, type2.length);
                return executeRequestOnce(getSharedClient(false), buildRequestBuilder(encodeNtlmToken(type3)));
            } catch (final SmbException e) {
                throw new EWSHttpException("NTLM authentication failed: " + e.getMessage(), e);
            }
        }

        private String encodeNtlmToken(final byte[] token) {
            return Base64.getEncoder().encodeToString(token);
        }

        /**
         * Discards the current response body by closing its stream. Required between NTLM
         * handshake legs: with a streaming body handler the connection only becomes reusable
         * once the previous body has been read or closed - otherwise the next leg would run
         * on a NEW connection and NTLM (connection-bound) would fail.
         */
        private void discardResponseBody() {
            final HttpResponse<InputStream> current = response;
            if (current != null) {
                try {
                    current.body().close();
                } catch (final IOException e) {
                    log.fine("closing the intermediate NTLM response body failed: " + e);
                }
            }
        }

        /**
         * Checks the WWW-Authenticate headers of the last response for an NTLM offer,
         * e.g. "Negotiate, NTLM" or "NTLM <base64 token>".
         */
        private boolean serverOffersNtlm() {
            for (final String value : response.headers().allValues("WWW-Authenticate")) {
                for (final String part : value.split(",")) {
                    final String scheme = part.trim();
                    if (scheme.equalsIgnoreCase("NTLM")
                            || (scheme.length() > 5 && scheme.regionMatches(true, 0, "NTLM ", 0, 5))) {
                        return true;
                    }
                }
            }
            return false;
        }

        /**
         * Extracts the base64 payload of an "NTLM <base64>" WWW-Authenticate header
         * (the Type 2 challenge message), or null if the response carries none.
         */
        private String extractNtlmChallengeToken() {
            for (final String value : response.headers().allValues("WWW-Authenticate")) {
                for (final String part : value.split(",")) {
                    final String scheme = part.trim();
                    if (scheme.length() > 5 && scheme.regionMatches(true, 0, "NTLM ", 0, 5)) {
                        return scheme.substring(5).trim();
                    }
                }
            }
            return null;
        }

        private HttpRequest.Builder buildRequestBuilder(final String ntlmToken) throws URISyntaxException {
            final HttpRequest.Builder builder = HttpRequest
                    .newBuilder(getUrl().toURI())
                    .POST(HttpRequest.BodyPublishers.ofByteArray(getRequestBody()));
            // Note on the request timeout: with a streaming body handler it only covers
            // the time until the response HEADERS arrive, not the (potentially endless)
            // body reading afterwards. Pooling/streaming requests get none at all.
            if (!pooling) {
                builder.timeout(Duration.ofMillis(getTimeout()));
            }
            for (Map.Entry<String, String> entry : getHttpHeaders().entrySet()) {
                String key = entry.getKey();
                String value = entry.getValue();
                if (value == null) {
                    // HttpRequest.Builder rejects null values with an NPE; unset request
                    // fields (e.g. a caller that never set a user agent) are skipped instead
                    continue;
                }
                if (debugLogging) {
                    log.info("HTTP header: " + key + ": " + value);
                }
                builder.header(key, value);
            }
            if (ntlmToken != null) {
                if (debugLogging) {
                    log.info("NTLM token (" + ntlmToken.length() + " chars)");
                }
                builder.header(authHeaderName, "NTLM " + ntlmToken);
            }
            // cookies are handled by the configured CookieHandler (see allowCookies),
            // not by manual headers - setting them here as well would send duplicates.
            return builder;
        }

        private int executeRequestOnce(final HttpClient client, final HttpRequest.Builder builder)
                throws IOException, InterruptedException, EWSHttpException {
            final HttpRequest request = builder.build();

            if (debugLogging) {
                log.info("POST BODY: " + post);
            }
            // sendAsync + ofInputStream: the future completes as soon as the response HEADERS
            // have arrived and the body is handed over as a live stream. This is what makes
            // hanging/streaming requests (GetStreamingEvents) work at all: a blocking send()
            // with a String body handler would never return, because the server keeps the
            // chunked response open for up to 30 minutes.
            inFlight = client.sendAsync(request, HttpResponse.BodyHandlers.ofInputStream());
            try {
                response = inFlight.get();
            } catch (final ExecutionException e) {
                // unwrap: callers expect the plain IOException (connect errors, timeouts, ...)
                final Throwable cause = e.getCause() != null ? e.getCause() : e;
                if (cause instanceof IOException) {
                    throw (IOException) cause;
                }
                throw new IOException(cause);
            } catch (final CancellationException e) {
                // abort() was called while we were still waiting for the headers
                throw new IOException("request aborted", e);
            }
            setResponseCode(response.statusCode());
            setResponseContentType(response.headers().firstValue("Content-Type").orElse(null));
            setContentEncoding(response.headers().firstValue("Content-Encoding").orElse(null));
            // java.net.http exposes no reason phrase, so getResponseText() stays an empty
            // string - like the Apache5 client's (usually absent) reason phrase. Setting
            // this explicitly avoids "(500)null" in HttpErrorException messages.
            setResponseText("");
            // a new response invalidates any idle-timeout wrapper of a previous one
            bodyStream = null;
            // Note: the response body is NOT buffered here any more. getInputStream() hands out
            // the live stream, and gzip/deflate responses are decoded by the API layer
            // (ServiceRequestBase) wrapping that stream according to Content-Encoding.
            // Set-Cookie processing happens in the CookieHandler (see allowCookies).
            if (debugLogging) {
                log.info("Response: " + response.statusCode() + " "
                        + response.headers().firstValue("Content-Type").orElse("") + " (streaming)");
            } else {
                log.fine("Response: " + response.statusCode());
            }
            return response.statusCode();
        }

        @Override
        public InputStream getInputStream() throws EWSHttpException, IOException {
            return getBodyStream();
        }

        @Override
        public InputStream getErrorStream() throws EWSHttpException {
            return getBodyStream();
        }

        /**
         * Returns the live, possibly still-open response body; gzip/deflate decoding is done
         * by the API layer based on the Content-Encoding header.
         *
         * <p>For non-pooling requests the stream is wrapped with an idle timeout (the
         * JavaClient's equivalent of Apache5's responseTimeout), because the request timeout
         * only covers the headers phase with a streaming body handler. Pooling/streaming
         * requests are NOT wrapped: their response may legitimately stay silent for long
         * stretches while waiting for events.
         */
        private InputStream getBodyStream() throws EWSHttpException {
            if (response == null) {
                throw new EWSHttpException("Connection not established");
            }
            final HttpResponse<InputStream> current = response;
            if (pooling) {
                return current.body();
            }
            InputStream stream = bodyStream;
            if (stream == null) {
                // idle timeout defaults to the per-request timeout, like Apache5's
                // responseTimeout reuses the request config's timeout value
                stream = bodyStream =
                        new IdleTimeoutInputStream(current.body(), getTimeout(), getWatchdog());
            }
            return stream;
        }

        /**
         * Reads a single response header from the actual HTTP response. This overrides the
         * RequestFields default, which wrongly returns REQUEST headers (it reads the
         * httpHeaders map) - without this override, Autodiscover's redirect handling
         * ("Location" header) and capability checks read the wrong message entirely.
         */
        @Override
        public String getResponseHeaderField(final String headerName) throws EWSHttpException {
            if (response == null) {
                throw new EWSHttpException("Connection not established");
            }
            // HttpHeaders lookups are case-insensitive, matching the Apache clients
            return response.headers().firstValue(headerName).orElse(null);
        }

        /**
         * Returns all response headers of the actual HTTP response (multiple values of the
         * same header joined with commas, like the Apache clients do).
         */
        @Override
        public Map<String, String> getResponseHeaders() throws EWSHttpException {
            if (response == null) {
                throw new EWSHttpException("Connection not established");
            }
            final Map<String, String> map = new HashMap<>();
            response.headers().map().forEach((name, values) -> map.put(name, String.join(", ", values)));
            return map;
        }

        /**
         * Aborts this request if its execution is still in flight, tearing down the underlying
         * connection instead of consuming the response body. Unlike {@link #close()}, this is
         * safe for hanging/streaming requests whose response never ends. Idempotent: a reader
         * thread blocked on the stream gets an IOException and disconnect handling is guarded
         * by the isConnected check in HangingServiceRequestBase.
         */
        @Override
        public void abort() throws IOException {
            final CompletableFuture<HttpResponse<InputStream>> future = inFlight;
            if (future != null && !future.isDone()) {
                // request still waiting for the response headers: cancel it
                future.cancel(true);
            }
            // headers already arrived: closing the body stream tears down the connection
            // and unblocks any reader thread with an IOException
            closeBody();
        }

    }

}
