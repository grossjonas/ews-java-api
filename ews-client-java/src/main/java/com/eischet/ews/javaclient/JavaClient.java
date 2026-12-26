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
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Level;
import java.util.logging.Logger;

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

    private boolean insecure;
    private boolean debugLogging;
    private String proxyHost;
    private int proxyPort = 8080;

    private CopyOnWriteArrayList<String> cookies = null;

    /**
     * A single HttpClient instance reused across requests. NTLM requires all three handshake
     * legs to run on the same (keep-alive) connection; reusing one client keeps the JDK's
     * connection pool handing back the same connection for the consecutive legs.
     */
    private volatile HttpClient sharedClient;

    private Duration connectionTimeout = Duration.ofSeconds(30);

    /** jcifs-ng configuration context, created lazily. */
    private CIFSContext cifsContext;

    public JavaClient connectionTimeout(final Duration connectionTimeout) {
        this.connectionTimeout = connectionTimeout;
        return this;
    }

    /**
     * Returns the shared HttpClient, creating it on first use. Note that redirects are
     * disabled: a redirect between NTLM handshake legs would break the authentication.
     */
    protected HttpClient getSharedClient() {
        HttpClient result = sharedClient;
        if (result == null) {
            synchronized (this) {
                result = sharedClient;
                if (result == null) {
                    final HttpClient.Builder builder = HttpClient.newBuilder()
                            .connectTimeout(connectionTimeout)
                            .followRedirects(HttpClient.Redirect.NEVER);
                    if (proxyHost != null && !proxyHost.isBlank()) {
                        builder.proxy(ProxySelector.of(new InetSocketAddress(proxyHost, proxyPort)));
                    }
                    if (insecure) {
                        try {
                            System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "true");
                            builder.sslContext(BlindSSLSocketFactory.getSSLContext());
                        } catch (final Exception e) {
                            log.log(Level.SEVERE, "FAILED to create an 'insecure' HTTP client!", e);
                        }
                    }
                    result = builder.build();
                    sharedClient = result;
                }
            }
        }
        return result;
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

    public JavaClient allowCookies() {
        cookies = new CopyOnWriteArrayList<>();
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
        /** The request body, materialized once: {@link ByteArrayOutputStream#toByteArray()}
         * clones the buffer, so it is cached here and reused across NTLM handshake legs
         * instead of copying the whole body per leg. */
        private byte[] requestBody;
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
            // TODO: other modes of Authentication, actually use Cookies, etc.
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
                return executeRequestOnce(buildClient(), buildRequestBuilder(null));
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
                    .POST(HttpRequest.BodyPublishers.ofByteArray(getRequestBody()));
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
            if (cookies != null) {
                for (final String cookie : cookies) {
                    if (debugLogging) {
                        log.info("Cookie: " + cookie);
                    }
                    builder.header("Cookie", cookie);
                }
            }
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
            if (cookies != null) {
                cookies.addAll(response.headers().allValues("Set-Cookie"));
            }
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
            try {
                if (insecure) {
                    // They'll eventually go around to fixing this in the JDK, I hope...
                    // https://stackoverflow.com/questions/52988677/allow-insecure-https-connection-for-java-jdk-11-httpclient
                    System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "true");
                    return configure(HttpClient.newBuilder().sslContext(BlindSSLSocketFactory.getSSLContext())).build();
                }
            } catch (Exception e) {
                log.log(Level.SEVERE, "FAILED to create an 'insecure' HTTP client!", e);
            }
            return configure(HttpClient.newBuilder()).build();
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
