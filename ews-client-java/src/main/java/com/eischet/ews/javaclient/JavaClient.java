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
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Map;
import java.util.Properties;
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
 * The response body is currently buffered as a String, and gzip encoding is not supported.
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

        /** Trust everything, hostname verification disabled. Development only. */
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

        public Builder connectionTimeout(final Duration connectionTimeout) {
            client.connectionTimeout(connectionTimeout);
            return this;
        }

        public Builder httpClient(final HttpClient httpClient) {
            client.httpClient(httpClient);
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

    /**
     * Optional RFC 6265 cookie handler, enabled via {@link #allowCookies()}. Shared by
     * the NTLM client and the per-request clients, so cookies survive across requests
     * (e.g. Exchange load-balancer affinity via X-BEResource). NTLM itself does not
     * need cookies: it is header- and connection-bound.
     */
    private volatile CookieHandler cookieHandler = null;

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

    private Duration connectionTimeout = Duration.ofSeconds(30);

    /** jcifs-ng configuration context, created lazily. */
    private CIFSContext cifsContext;

    /**
     * Injects a pre-built HttpClient (composition over inheritance). Useful for tests and for
     * custom TLS/proxy/executor setups. The injected client is used for the NTLM handshake legs
     * and for all subsequent plain requests; a redirect policy that does not follow redirects
     * is strongly recommended, since a redirect between NTLM legs breaks authentication.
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
     * Returns the shared HttpClient, using the injected one if present and otherwise
     * creating one on first use. Note that the lazily built client does not follow
     * redirects: a redirect between NTLM handshake legs would break the authentication.
     */
    private HttpClient getSharedClient() {
        final HttpClient injected = sharedClient;
        if (injected != null) {
            return injected;
        }
        synchronized (this) {
            if (sharedClient == null) {
                final HttpClient.Builder builder = HttpClient.newBuilder()
                        .connectTimeout(connectionTimeout)
                        .followRedirects(HttpClient.Redirect.NEVER);
                if (proxyHost != null && !proxyHost.isBlank()) {
                    builder.proxy(ProxySelector.of(new InetSocketAddress(proxyHost, proxyPort)));
                }
                applySslContext(builder);
                applyCookieHandler(builder);
                sharedClient = builder.build();
            }
            return sharedClient;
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
                    try {
                        cifsContext = new BaseContext(new PropertyConfiguration(new Properties()));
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
                // They'll eventually go around to fixing this in the JDK, I hope...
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
        return new JavaRequest();
    }

    @Override
    public void close() throws IOException {
    }

    // NTLM is implemented with the jcifs-ng engine (jcifs.smb.NtlmContext); see
    // executeRequestWithNtlm(). Yes, NTLM is "broken by design", as they say, but it's our
    // reality, too ;-)

    protected class JavaRequest extends RequestFields {

        private final ByteArrayOutputStream post = new ByteArrayOutputStream();
        private HttpResponse<String> response;
        private static final String authHeaderName = "Authorization";
        private String authHeaderContents = null;
        private String username;
        private String domain;
        private String password;

        private boolean useNtlm = true;

        public boolean isUseNtlm() {
            return useNtlm;
        }

        public void setUseNtlm(final boolean useNtlm) {
            this.useNtlm = useNtlm;
        }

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


        @Override
        public void close() throws IOException {
        }

        @Override
        public OutputStream getOutputStream() throws EWSHttpException {
            return post;
        }

        /**
         * NTLM is in effect when enabled and a domain was configured: NTLMv2 needs
         * DOMAIN\user. Without a domain, authentication falls back to Basic.
         */
        private boolean isNtlmActive() {
            return useNtlm && domain != null && !domain.isBlank()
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
                // use the injected shared client if present, otherwise build a per-request client
                final HttpClient injected = sharedClient;
                return executeRequestOnce(injected != null ? injected : buildClient(), buildRequestBuilder(null));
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
                int code = executeRequestOnce(getSharedClient(), buildRequestBuilder(null));
                if (code != 401 || !serverOffersNtlm()) {
                    return code;
                }

                // Leg 2: Type 1 (negotiate) message
                final byte[] type1 = ntlmContext.initSecContext(new byte[0], 0, 0);
                code = executeRequestOnce(getSharedClient(), buildRequestBuilder(encodeNtlmToken(type1)));
                if (code != 401) {
                    return code;
                }

                // Leg 3: answer the Type 2 (challenge) message with the Type 3 (authenticate) message
                final String type2Token = extractNtlmChallengeToken();
                if (type2Token == null) {
                    return code;
                }
                final byte[] type2 = Base64.getMimeDecoder().decode(type2Token);
                final byte[] type3 = ntlmContext.initSecContext(type2, 0, type2.length);
                return executeRequestOnce(getSharedClient(), buildRequestBuilder(encodeNtlmToken(type3)));
            } catch (final SmbException e) {
                throw new EWSHttpException("NTLM authentication failed: " + e.getMessage(), e);
            }
        }

        private String encodeNtlmToken(final byte[] token) {
            return Base64.getEncoder().encodeToString(token);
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
                    .timeout(Duration.ofMillis(getTimeout()))
                    .POST(HttpRequest.BodyPublishers.ofByteArray(post.toByteArray()));
            for (Map.Entry<String, String> entry : getHttpHeaders().entrySet()) {
                String key = entry.getKey();
                String value = entry.getValue();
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
            response = client.send(request, HttpResponse.BodyHandlers.ofString());
            setResponseCode(response.statusCode());
            setResponseContentType(response.headers().firstValue("Content-Type").orElse(null));
            setResponseText(response.body());
            setContentEncoding(response.headers().firstValue("Content-Encoding").orElse(null));
            // Set-Cookie processing happens in the CookieHandler (see allowCookies).
            if (debugLogging) {
                log.info("Response: " + response.statusCode() + " " + response.body());
            } else {
                log.fine("Response: " + response.statusCode());
            }
            return response.statusCode();
        }

        private HttpClient buildClient() {
            // Note: the NTLM path uses the shared client (see getSharedClient), because all
            // handshake legs must run on the same connection. This per-request client stays
            // for the plain/Basic path.
            final HttpClient.Builder builder = HttpClient.newBuilder();
            applySslContext(builder);
            applyCookieHandler(builder);
            return configure(builder).build();
        }


        @Override
        public InputStream getInputStream() throws EWSHttpException, IOException {
            return new ByteArrayInputStream(getResponseText().getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public InputStream getErrorStream() throws EWSHttpException {
            return new ByteArrayInputStream(getResponseText().getBytes(StandardCharsets.UTF_8));
        }

        private HttpClient.Builder configure(final HttpClient.Builder builder) {
            if (proxyHost != null && !proxyHost.isBlank()) {
                builder.proxy(ProxySelector.of(new InetSocketAddress(getProxyHost(), getProxyPort())));
            }


            builder.authenticator(new Authenticator() {
                @Override
                protected PasswordAuthentication getPasswordAuthentication() {
                    return new PasswordAuthentication(username, password.toCharArray());
                }
            });
            return builder
                    .followRedirects(isAllowAutoRedirect() ? HttpClient.Redirect.ALWAYS : HttpClient.Redirect.NEVER)
                    .connectTimeout(Duration.of(getTimeout(), ChronoUnit.MILLIS));
        }

    }

}
