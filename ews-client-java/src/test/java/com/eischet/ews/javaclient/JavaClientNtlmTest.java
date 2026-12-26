package com.eischet.ews.javaclient;

import com.eischet.ews.api.http.RequestFields;
import org.junit.Test;

import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Integration test for the NTLM(v2) handshake against a scripted JDK HttpServer stub.
 * The stub plays the server side of the three-leg handshake (401 advertise -> 401 with a
 * synthetic Type 2 challenge -> 200) and verifies the structure of the client's Type 1
 * and Type 3 messages. It does NOT validate the cryptographic response - the point is to
 * prove the client-side handshake flow, connection reuse across the legs, and that the
 * request body is sent on every leg.
 */
public class JavaClientNtlmTest {

    private static final byte[] NTLMSSP_SIGNATURE = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    private static final int NTLMSSP_TYPE1 = 1;
    private static final int NTLMSSP_TYPE2 = 2;
    private static final int NTLMSSP_TYPE3 = 3;

    // flag constants (MS-NLMP)
    private static final int NEGOTIATE_NTLM = 0x00000200;
    private static final int NEGOTIATE_NTLM2_KEY = 0x00080000;
    private static final int NEGOTIATE_TARGET_INFO = 0x00800000;

    /** Builds a minimal synthetic Type 2 (challenge) message. */
    private static byte[] ntlmType2(final byte[] challenge, final String target) {
        final byte[] targetBytes = target.getBytes(StandardCharsets.UTF_16LE);
        // one AV_PAIR (MsvAvNbDomainName, "CORP") plus the terminating zero pair
        final byte[] targetInfo = new byte[]{
                0x01, 0x00, 0x08, 0x00, 'C', 0, 'O', 0, 'R', 0, 'P', 0,
                0x00, 0x00, 0x00, 0x00};
        final int headerLength = 48; // signature + type + target name fields + flags + challenge + reserved + target info fields

        final ByteBuffer buffer = ByteBuffer
                .allocate(headerLength + targetBytes.length + targetInfo.length)
                .order(ByteOrder.LITTLE_ENDIAN);
        buffer.put(NTLMSSP_SIGNATURE);
        buffer.putInt(NTLMSSP_TYPE2);
        buffer.putShort((short) targetBytes.length);
        buffer.putShort((short) targetBytes.length);
        buffer.putInt(headerLength); // target name offset
        buffer.putInt(NEGOTIATE_NTLM | NEGOTIATE_NTLM2_KEY | NEGOTIATE_TARGET_INFO);
        buffer.put(challenge);
        buffer.put(new byte[8]); // reserved / context
        buffer.putShort((short) targetInfo.length);
        buffer.putShort((short) targetInfo.length);
        buffer.putInt(headerLength + targetBytes.length); // target info offset
        buffer.put(targetBytes);
        buffer.put(targetInfo);
        return buffer.array();
    }

    /** Returns the NTLMSSP message type of a decoded NTLM token, or -1. */
    private static int ntlmTokenType(final byte[] token) {
        if (token.length < 12 || !Arrays.equals(NTLMSSP_SIGNATURE,
                Arrays.copyOfRange(token, 0, 8))) {
            return -1;
        }
        return ByteBuffer.wrap(token).order(ByteOrder.LITTLE_ENDIAN).getInt(8);
    }

    @Test
    public void performsThreeLegNtlmHandshakeAndSendsBodyOnEveryLeg() throws Exception {
        try (StubEwsServer server = new StubEwsServer()) {
            final byte[] challenge = ntlmType2(new byte[]{1, 2, 3, 4, 5, 6, 7, 8}, "CORP");
            final byte[] requestBody = "<soap>body</soap>".getBytes(StandardCharsets.UTF_8);

            server.setHandler(exchange -> {
                final String auth = exchange.getRequestHeaders().getFirst("Authorization");
                if (auth == null) {
                    // Leg 1: advertise NTLM
                    exchange.getResponseHeaders().add("WWW-Authenticate", "NTLM");
                    StubEwsServer.respond(exchange, 401, new byte[0]);
                    return;
                }
                if (auth.startsWith("NTLM ")) {
                    final byte[] token = Base64.getMimeDecoder().decode(auth.substring(5));
                    final int type = ntlmTokenType(token);
                    if (type == NTLMSSP_TYPE1) {
                        // Leg 2: hand out the Type 2 challenge
                        exchange.getResponseHeaders().add("WWW-Authenticate",
                                "NTLM " + Base64.getEncoder().encodeToString(challenge));
                        StubEwsServer.respond(exchange, 401, new byte[0]);
                        return;
                    }
                    if (type == NTLMSSP_TYPE3) {
                        // Leg 3: accept
                        StubEwsServer.respond(exchange, 200, "<xml>ok</xml>".getBytes(StandardCharsets.UTF_8));
                        return;
                    }
                    StubEwsServer.respond(exchange, 400,
                            ("unexpected NTLM token type " + type).getBytes(StandardCharsets.UTF_8));
                    return;
                }
                StubEwsServer.respond(exchange, 401,
                        ("unexpected Authorization header: " + auth).getBytes(StandardCharsets.UTF_8));
            });

            final JavaClient client = JavaClient.builder().build(JavaClient.Tls.systemDefault());
            final RequestFields req = (RequestFields) client.createRequest();
            req.setUrl(URI.create(server.baseUrl() + "/ews/Exchange.asmx").toURL());
            req.setTimeout(30_000);
            req.setCredentials("CORP", "juser", "secret"); // non-empty domain activates NTLM
            req.getOutputStream().write(requestBody);

            assertEquals(200, req.executeRequest());
            assertEquals("<xml>ok</xml>",
                    new String(req.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
            req.close();

            assertEquals("the handshake must run exactly three legs", 3, server.requests().size());
            for (int i = 0; i < 3; i++) {
                final StubEwsServer.RecordedRequest leg = server.requests().get(i);
                assertArrayEquals("the request body must be sent on every leg", requestBody, leg.body());
                if (i > 0) {
                    final String authorization = leg.header("Authorization");
                    assertNotNull("legs 2 and 3 must carry an Authorization header", authorization);
                    final byte[] token = Base64.getMimeDecoder()
                            .decode(authorization.substring("NTLM ".length()));
                    assertEquals("leg " + (i + 1) + " token type", NTLMSSP_TYPE1 + i, ntlmTokenType(token));
                }
            }
        }
    }

    @Test
    public void fallsBackToBasicWhenTheServerDoesNotOfferNtlm() throws Exception {
        try (StubEwsServer server = new StubEwsServer()) {
            final AtomicReferenceForTest auth = new AtomicReferenceForTest();
            server.setHandler(exchange -> {
                auth.value = exchange.getRequestHeaders().getFirst("Authorization");
                StubEwsServer.respond(exchange, 200, new byte[0]);
            });

            final JavaClient client = JavaClient.builder().build(JavaClient.Tls.systemDefault());
            final RequestFields req = (RequestFields) client.createRequest();
            req.setUrl(URI.create(server.baseUrl() + "/ews").toURL());
            req.setTimeout(10_000);
            req.setCredentials(null, "juser", "secret"); // no domain -> Basic, no handshake
            assertEquals(200, req.executeRequest());
            req.close();

            assertEquals(1, server.requests().size());
            assertTrue("expected a single pre-emptive Basic request, got: " + auth.value,
                    String.valueOf(auth.value).startsWith("Basic "));
        }
    }

    /** Tiny holder so the handler lambda can capture without AtomicReference noise. */
    private static final class AtomicReferenceForTest {
        String value;
    }
}
