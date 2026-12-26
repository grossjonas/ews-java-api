# Design Decisions

Architecture decisions and deliberate omissions recorded for this fork.
Each decision documents its background so it does not have to be re-litigated later.

## D1: Cookie processing for 401 challenges is deliberately NOT ported to apache5

**Date:** 2026-12-08 · **Status:** accepted

### Decision

The class `CookieProcessingTargetAuthenticationStrategy` from `ews-client-apache4` is **deliberately not**
ported to `ews-client-apache5`. The commented-out code block including the TODO in
`ews-client-apache5/ApacheHttpClient.java` (`//TODO: seems to be missing .setTargetAuthenticationStrategy(...)`)
is **not an open work item** — it can be removed at leisure.

### Background

The strategy processes `Set-Cookie` headers that the server sends along with **401 authentication challenges**.
That violates the RFCs, but was required for Microsoft TMG/ISA load balancers, which send a 401 with a fresh
cookie after 5 minutes of inactivity (source: class comment in apache4: "often necessary to ensure good load
balancing behaviour (e.g., TMG server requires it …)").

### Rationale

1. TMG/ISA frontends for Exchange are practically extinct; modern setups (Exchange 2016+ directly or common
   load balancers) do not send cookies in 401 challenges.
2. The Apache 5 standard handles cookies regularly via the context's `CookieStore`; the special case only
   affects a legacy pattern.
3. Less special-case code = less maintenance, and the HC5 port stays closer to upstream.

### If the assumption changes

The symptom of missing cookie-on-401 handling would be **authentication loops despite correct credentials**
(401 → retry → 401 again, because the cookie set by the load balancer is not sent back). In that case, rebuild
the strategy as an HC5 `AuthenticationStrategy` and reverse this decision.

## D2: The new timeout model of Apache HttpClient 5 is adopted (no socketTimeout replacement)

**Date:** 2026-12-08 · **Status:** accepted

### Decision

HC4 set `connectTimeout` + `connectionRequestTimeout` + **`socketTimeout`** (maximum silence between two
bytes). HC5 replaces `socketTimeout` with **`responseTimeout`** — there is no byte-idle timeout anymore.
The apache5 port is left as is; the new model is not artificially rebuilt.

### Rationale

1. For EWS, the loss of the byte-idle timeout is arguably **beneficial**: streaming subscriptions
   (`HangingServiceRequestBase`) and long-lived hanging requests are no longer killed by an
   inactivity timeout.
2. For normal requests, `responseTimeout` covers the practically relevant waiting time.
3. Re-engineering the old model on top of HC5 would be special-case code without a recognizable benefit.

### To verify (small follow-up task)

The exact HC5 semantics of `responseTimeout` (only until response headers, or until the complete response
body?) should be verified during the Apache4→5 reconciliation against a real hanging request (streaming
subscription). If `responseTimeout` also affects the body stream, `createPoolingRequest()` would need an
explicit `Timeout.ZERO_MILLISECONDS` (infinite).

### If the assumption changes

Symptom: hanging subscription connections drop after ~X seconds of silence, or normal requests hang forever
when the peer stalls mid-transfer. In that case, set an appropriate timeout per request type (HC5 allows
finer-grained control than HC4).

## D3: close() in the apache5 client restores the missing releaseConnection via abort() + response.close()

**Date:** 2026-12-09 · **Status:** accepted

### Decision

`HttpClientWebRequest.close()` in `ews-client-apache5` now handles the "response present, but without an
entity" case like the apache4 client: an execution that may still be in flight is aborted via
`httpPost.abort()`, and an entity-less response is closed via `response.close()`, returning the connection
to the pool. The open author comment ("should this be response.close(); now?") is thereby answered:
`releaseConnection()` no longer exists in HC5; `abort()` + `response.close()` is the functional equivalent.

### Background

The main path (`response != null && entity != null` → `EntityUtils.consume(...)`) was already identical in
both modules. The gap was only in the fallback: HC4 called `httpPost.releaseConnection()`, HC5 did nothing.
When an in-flight execution is aborted (e.g. `execute()` throws mid-transfer), HC5 would otherwise only have
released the connection at the connection manager's TTL timeout.

### Out of scope of this decision

`HangingServiceRequestBase.disconnect()` (module `ews-api`) calls `response.close()` on a never-ending
streaming stream — `EntityUtils.consume()` on the main path can block forever there (in both modules).
That is a separate problem and needs its own solution (e.g. abort-based disconnecting instead of body
consumption).

## D4: Hanging requests are disconnected via abort(), not close()

**Date:** 2026-12-09 · **Status:** accepted

### Decision

`ExchangeHttpClient.Request` gains an `abort()` method (default: `UnsupportedOperationException`).
`HangingServiceRequestBase.disconnect()` (both overloads) calls `response.abort()` instead of
`response.close()`. The apache5 client implements `abort()` as `httpPost.abort()` + `response.close()`,
tearing down the connection instead of consuming the response body.

### Background

`close()` on a hanging/streaming request goes through the main path `EntityUtils.consume(...)`, which
reads the response body until end of stream. A hanging request never reaches end of stream — the server
holds the connection open — so `disconnect()` blocked forever. This is the flip side of D2: HC5 has no
byte-idle timeout anymore that could break such a block.

With `abort()`, the in-flight execution is cancelled and the connection is closed; the reader thread
blocked on the stream gets an `IOException` and ends up in the existing
`disconnect(HangingRequestDisconnectReason.Exception, ...)` handling, which is guarded by the
`isConnected` check. `abort()` must be idempotent.

### Scope notes

- Normal (finite) requests keep using `close()`; consuming the body there is correct and returns the
  connection to the pool.
- The java.net.http based prototype client (`ews-client-java`) uses synchronous `send()` and cannot
  cancel an in-flight request; it inherits the throwing default until it is refactored to `sendAsync`.
- Related verification task (see D2): run a real streaming subscription against Exchange, call
  `disconnect()` and confirm it returns immediately; while connected, check whether `responseTimeout`
  affects the subscription's body stream (if so, set `Timeout.ZERO_MILLISECONDS` for
  `createPoolingRequest()`).

## D5: NTLM in the java.net.http client is implemented with the jcifs-ng engine

**Date:** 2026-12-09 · **Status:** accepted (prototype)

### Decision

`ews-client-java` implements NTLM (v2) authentication using the jcifs-ng engine
(`eu.agno3.jcifs:jcifs-ng`, `jcifs.smb.NtlmContext`): `executeRequestWithNtlm()` runs the three
handshake legs (plain request → Type 1 negotiate → Type 3 authenticate) against the 401 challenges.
Credentials with a **non-empty domain** activate NTLM; without a domain, the client
falls back to Basic. This domain check is the only switch - the previously dead
`useNtlm` flag was removed.

### Background

`java.net.http.HttpClient` supports NTLM natively only on Windows and only with transparent
credentials of the logged-in user — explicit `DOMAIN\user` + password is impossible. The jcifs-ng
engine provides the Type 1/2/3 message handling; the glue code re-sends the request with the
`Authorization: NTLM <token>` header per leg.

### Caveats

1. **Connection affinity:** NTLM legs must run on the same keep-alive connection. The JDK client
   offers no explicit connection pinning; the implementation reuses a single shared
   `HttpClient` instance (per `JavaClient`), relying on the connection pool returning the same
   connection for the consecutive legs. Redirects are disabled for that client, since a redirect
   between legs would break authentication.
2. **Legacy protocol:** Microsoft is phasing NTLM out (deprecated in Apache HttpClient 5.3.1 as
   well). Treat this as legacy support; production clients should prefer `ews-client-apache5`.
3. **No automated tests yet:** neither HTTP client module ships integration tests; verification
   is manual (`mvn install` + live test against Exchange) until tests against a scripted HTTP
   server are added.
4. **Default engine configuration is fixed:** the engine runs on jcifs-ng defaults (empty
   properties = NTLMv2). Environments with legacy requirements (NTLMv1/LANMAN) must opt in via
   the explicit `cifsProperties(Properties)` setter; the engine is built lazily, so the
   properties must be set before the first authenticated request to be reliable.

### If the assumption changes

If jcifs-ng causes licensing or dependency issues, the NTLM engine could be replaced by a minimal
in-repo NTLMv2 message implementation, at the cost of significantly more code to maintain.

## D6: TLS in the java.net.http client is strict by configuration, not lenient by default

**Date:** 2026-12-09 · **Status:** accepted (prototype)

### Decision

`JavaClient` accepts an explicit `SSLContext` (`sslContext(...)`) and offers convenience methods
`trustPemFile(Path)` / `trustPem(String)` that build a context whose **only** trust anchors are the
certificates in the given PEM (company CA or the Exchange server certificate for direct trust).
Validation then runs through the standard `TrustManagerFactory` - strict chain validation plus the
JDK's always-on hostname verification. No lenient shortcuts are involved.

### Precedence

1. configured `SSLContext` (strict, only the given PEM's anchors) - a warning is logged if
   `ignoreSecurityErrors()` is also set, because the strict context then wins;
2. insecure mode (trust everything, JVM-wide hostname verification disabled) - development only;
3. no configuration - the JVM default trust store applies.

### Scope notes

- This deliberately does **not** use the lenient single-certificate shortcut of
  `EwsX509TrustManager` that the Apache clients inherit from upstream.
- The equivalent change for `ews-client-apache5` (replacing the default `NoopHostnameVerifier`
  and the single-certificate shortcut) is a separate, still open item.

### Insecure mode is a documented, JVM-global side effect (accepted)

The JDK `java.net.http` client has **no per-client hostname verifier**. Disabling hostname
verification therefore requires setting the system property
`jdk.internal.httpclient.disableHostnameVerification`, which the JDK reads globally: it affects
every `HttpClient` in the process, including those created by other libraries. Removing this hack
entirely is not possible without removing insecure mode itself, so we keep it and document it
(warning in the Javadoc of `Tls.insecure()` and `ignoreSecurityErrors()`). Consequences:

- insecure mode is for **development only**, never for production or any process that makes
  other HTTPS calls;
- the `Tls` decision API makes the safe alternatives first-class: `trustPemFile` / `trustPem`
  (company CA or direct server trust) cover the legitimate self-signed-certificate use cases
  with strict validation.

### Builder forces the decision

`JavaClient.builder().build(Tls)` takes the TLS decision as a **required** argument - there is no
no-arg `build()`. The decision set is a sealed interface (`JavaClient.Tls`): `trustPemFile`,
`trustPem`, `sslContext`, `insecure`, `systemDefault`. PEM-based decisions are parsed at build
time, so an invalid PEM fails fast instead of on first request. The pre-existing fluent setters
on `JavaClient` remain for compatibility; new code should go through the builder.

## D7: The JavaClient defaults to HTTP/1.1; HTTP/2 is an explicit opt-in with warnings

**Date:** 2026-12-09 · **Status:** accepted (prototype)

### Decision

The `JavaClient`'s shared clients are built with `version(HTTP_1_1)` by default. HTTP/2 is
available as an explicit opt-in (`http2()` on the fluent setter and on the builder), which
logs a WARN message and is documented with the risks below.

### Rationale

HTTP/2 offers no measurable benefit for EWS traffic (serial SOAP request/response patterns;
HPACK header compression is noise next to kilobyte-to-megabyte SOAP bodies), but carries
real risks:

- **NTLM connection affinity:** NTLM is connection-bound, and IIS associates the
  authentication state with the connection. Over HTTP/2 the JDK client multiplexes
  concurrent requests onto one connection, so an unauthenticated stream can land on the
  connection that is mid-NTLM-handshake and be rejected. Over HTTP/1.1 the connection
  doing the handshake cannot be shared, which is why the Apache clients (1.1-only) are
  safe by construction.
- **Streaming subscriptions:** a 30-minute chunked GetStreamingEvents response over h2
  shares the connection's flow-control windows with other streams - untested against
  Exchange/IIS.
- **Non-transferable debugging:** Microsoft's EWS support and this library's Apache
  clients are HTTP/1.1; a diverging wire protocol makes debugging results
  (Wireshark, IIS logs) incomparable.

### Scope

- The pin applies to the lazily built shared clients; an injected `HttpClient` keeps the
  version its creator chose.
- IIS 10+ technically negotiates h2 over ALPN, so without the pin a JDK client may
  silently use h2 against Exchange - the pin makes the wire behavior explicit and
  identical to the Apache clients.
