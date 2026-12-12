# api/ — the Express backend (port 4000)

**It serves TLS.** `https://localhost:4000` on the host launchers,
`https://api:4000` on the containerized bridge — `common/tls_listener.js`
decides it, `https: true` in `api/env/local.js` and `api/env/docker-tests.js`
turns it on, and `TLS_CERT_FILE`/`TLS_KEY_FILE` (which outrank the
configuration) name the pair. That pair is generated once per run, before
compose starts, by `common/common.sh`'s `generateStackTlsCertificate()`, and it
is **shared with the client** rather than one each: the mock STS PUSHES to this
service (RFC 8935 Shared Signals delivery, `POST /ssf/receiver/:id`), so its
container has to be handed the anchor in its environment, which is impossible
for a certificate a service generates at its own startup. `off` is still the
default in code, so a deployment behind a TLS-terminating proxy is not forced
to terminate it twice.

Three consequences reach the rest of this file. `req.protocol` is `https`, so
every URL this service derives from it — the SSF receiver's
`deliveryEndpoint` most visibly — follows without being told, exactly as the
mock STS's own `baseUrlOf()` does. The **SAML and WS-Federation landings**
(`/samlacs`, `/samlslo`, `/wsfed`) are https actions on forms served from an
https page, which is what Chrome's "Form is not secure" interstitial had been
refusing between the TLS mock and this plain-http service. And
**`sts_truststore.sh` now writes a BUNDLE** rather than pointing
`NODE_EXTRA_CA_CERTS` at one file — see its own header: this service makes
outbound calls to its own certificate (`POST /ssf/call` aimed at
`POST /ssf/receiver/:id` is the SSF workflow's ordinary shape), and without the
anchor those died at the handshake and were reported as a **502**, which by
this file's three-outcomes rule means the far end did not deliver.
`tests/api_ssf.js` is what caught that.


Scope: everything under `api/`. Cross-cutting matters — versioning, `CONFIG_FILE`, the key-material rules, how the suite is run — stay in the repo-root `CLAUDE.md`.

It proxies token endpoint calls server-side and provides a `/claimdescription` endpoint with cached IANA JWT claim metadata. It also speaks three protocols the browser cannot: it relays Kerberos to a KDC (`POST /krb5/*`), it IS the LDAP client (`POST /ldap/*`), and it makes every SPIFFE gRPC call (`POST /spiffe/call`). All three are raw TCP, so all three enforce the address policy themselves — see the sections below.

**AND SINCE 2026-08-31 IT DOES ONE THING THAT IS NOT A PROTOCOL A BROWSER CANNOT SPEAK.** `POST /ssf/receiver/:id` is an RFC 8935 **push endpoint hosted on a page's behalf**, and the reason is neither CORS nor a certificate: **a browser is not an HTTP server**, so it cannot be the far end of a push at all. That is a property of the specification rather than of this service, and no amount of proxying changes it. It is the only endpoint here that is unauthenticated AND accepts data, and `api/ssf_receiver.js` argues the five structural bounds that stand in for a gate.

## Outbound calls: the address policy and the seventeen settings

It fetches URLs its **caller** chooses (token, introspection, revocation, device-authorization and userinfo endpoints, the SAML ArtifactResolve back-channel, the WS-Trust STS, the generic proxy), so `api/ssrf_guard.js` refuses outbound calls to loopback and private networks — otherwise anyone who can reach the api can use it to probe `127.0.0.1`, the deployment's private neighbours, or `169.254.169.254` (cloud metadata, which hands out credentials). It is installed **once** on the shared axios instance in `server.js`, so every call site present and future is covered, and it works in two layers: a request interceptor for a readable error, plus the http/https **agents** — which is what catches **redirects** (axios follows them, so a public host answering `302 → http://127.0.0.1` walks past a URL-only check) and closes most of the DNS-rebinding window. The agent needs **two** hooks, not one: a custom DNS `lookup` for hosts given as names, and a wrapped `createConnection` for hosts given as literal addresses — Node never calls `lookup` for a literal, and a redirect `Location` usually is one. That gap was real and is what `tests/api_ssrf_guard.js` caught on its first run. Hostnames are judged by what they RESOLVE to, so `localtest.me` and `127.0.0.1.nip.io` are caught by the same rule, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) is reduced to its IPv4 form because that is the address the socket reaches.

Before any of that, **one layer the configuration cannot switch off: the scheme must be `http` or `https`.** It is not an address policy, so it does not belong behind the address policy's off switch — and it is needed because axios's Node adapter supports more than HTTP: `platform.protocols` is `['http','https','file','data']`. A caller-supplied `data:` URL was the sharper half of that — axios decodes it *itself* and hands the bytes straight back, so it never touches the network and no address rule can see it; measured before the fix, `/userinfo` with a `data:` URL returned **200 and the decoded bytes**. A `file:` URL passed axios's own supported-protocol check and then died inside Node's http transport, which — see the handler bug below — left the request **hanging indefinitely**, not even bounded by `callTimeout`. `assertProtocolAllowed()` refuses both in one interceptor installed unconditionally by `install()`, before the enabled test. Only two endpoints (`/samlmetadata`, `/wstrust`) ever checked a scheme themselves; they still do, and answer 400. A redirect to a non-http scheme is refused by follow-redirects rather than by this layer, which `tests/api_connect_timeout.js` asserts *because* it is someone else's guarantee.

Two settings, in every `api/env/*.js`: **`blockPrivateNetworkCalls`** (only an explicit `false` disables it, so a missing or misspelled key stays safe) and **`blockedAddressRanges`**, a list of **ranges** — CIDR blocks (`10.0.0.0/8`) or first-last pairs (`10.0.0.0-10.255.255.255`). A bare single address is refused with the reason logged, because a network policy written one host at a time nearly always means the block that host sits in. `local.js` and `docker-tests.js` set the flag **false** and must: on those stacks the identity provider (`localhost:8080` / `keycloak:8080`) and the mock STS *are* private addresses, so the guard would refuse every call the service exists to make. Deployed configurations leave it on.

**A third, `allowedAddressRanges`, inverts the policy and is set by exactly one configuration** — `env/embedded.js`, when the mock STS embeds this debugger and passes `DEBUGGER_ALLOWED_ADDRESS_RANGES` (see `embedded/CLAUDE.md`). A non-empty list REPLACES the block-list (whose first entry, loopback, is usually what an allow-list names), is on whatever `blockPrivateNetworkCalls` says, and refuses everything outside it through the same `enabled` / `blockedRangeFor()` pair the four raw-socket relays already ask, so none of them needed an edit. **An allow-list with no usable entry fails CLOSED**, the opposite of the block-list's empty case, because a typo must not open the relay. Absent or `[]`, nothing above changes. `tests/api_ssrf_guard.js`'s allow-list section holds all of it.

Two more settings in the same files bound how long those outbound calls may take, because **axios has no default timeout of its own**: a caller-named host that goes quiet would otherwise hold the Express request, its socket and the browser's spinner open until the OS gave up, which is minutes. **`callTimeout`** (default 10000) is the whole call, passed as axios's own `timeout`. **`connectionTimeout`** (default 5000) is the budget for reaching a *usable* connection — DNS, TCP connect, and on https the TLS handshake. Both are milliseconds, and a value that is not a positive number — including `0`, which axios reads as *no timeout*, the very thing these remove — is logged by name and replaced with the default.

The two are **additive, not one shadowing the other**, and that is the whole reason `connectionTimeout` is enforced by `api/connect_timeout.js` rather than by anything axios offers. Neither axios's `timeout` nor an `AbortSignal.timeout` can express it: both bound everything that follows, so a slow-but-alive identity provider dies exactly as readily as a dead address, and whichever setting was smaller became the only one that ever fired. A true connect timeout has to stop counting when the connection comes up, so it is armed in the only place that sees the socket being opened — the agent's `createConnection` — and disarmed on **`secureConnect` for TLS, `connect` for plain HTTP**; disarming on the wrong one leaves a handshake that stalls after the TCP connect unbounded. A reused keep-alive socket never goes through `createConnection` and so is never armed, which is correct: it is already connected.

That means the agents matter, and there is a trap in them. Setting `httpsAgent` on an individual axios call **replaces `axios.defaults.httpsAgent`**, hooks and all — so a bare `new https.Agent({rejectUnauthorized})` at a call site silently drops the SSRF guard's DNS `lookup` and `createConnection` wrappers, i.e. the layer that catches a redirect to a private literal address. Every call in `server.js` sets its own agent (each chooses its own `rejectUnauthorized`, since several endpoints deliberately allow a self-signed IdP certificate), so every one of them was in exactly that state. They now build agents through `outboundHttpAgent()` / `outboundHttpsAgent()`, which compose `guard.createAgent()` (the guard's own factory, one implementation shared with the defaults it installs) with the connect timeout. `httpAgent` is set alongside `httpsAgent` at every site, or a plain-`http` IdP — which is what the local and containerized stacks use — would have no connect timeout at all.

A third, **`maxContentLength`** (default `1048576`, one MiB, written as a plain decimal), bounds how *large* a response may be, because a deadline does not: a host that answers promptly and then streams for as long as it likes is entirely inside its timeout while the api buffers the whole body in memory to hand back to the browser. axios's own default is `-1`, unlimited, so without it the only ceiling is the heap. axios enforces it **incrementally**, destroying the response stream the moment the running total passes the cap, so an oversized body is abandoned mid-download rather than measured after the fact — and it needs no `Content-Length` to do it. Note `0` is not "no limit" here but the opposite: axios enforces any value above `-1`, so zero refuses every response that has a body, which is why the resolver insists on a positive number. It caps **responses** only; request bodies are axios's separate `maxBodyLength`, deliberately not set, since what this service sends is assembled from a request Express has already accepted and size-limited. Raise it to proxy an unusually large document through `/samlmetadata` — a federation metadata *aggregate* (eduGAIN, InCommon) is tens of megabytes, though a single IdP's descriptor is far below the default.

A fourth, **`maxRedirects`** (default `5`, against axios's own 21), bounds the redirect chain. A chain is unbounded work behind one caller-supplied URL — each hop is a fresh lookup and connection, and a loop spends the whole `callTimeout` achieving nothing — and a redirect is precisely how a *public* host sends this service somewhere private (`302 Location: http://127.0.0.1:8080/`). That hop is refused by the SSRF guard's agent layer, which reaches it because axios hands the agents to follow-redirects; `tests/api_connect_timeout.js` asserts that directly, since the URL pre-flight sees only the first URL and so cannot.

It is the one setting where **`0` is legal**: axios switches to the native transport and returns the 3xx unfollowed. It therefore cannot share the others' resolver — `resolvePositiveNumber()` rejects zero, because for a timeout or a size cap zero means *no limit* or *refuse everything*. `maxRedirects` uses `resolveNonNegativeInteger()` instead, and both refuse a value axios would misread: axios gates on `if (maxRedirects)`, so a non-numeric setting is falsy and silently leaves follow-redirects' 21 in force. Be aware that with `0` these endpoints report the upstream's status to the caller, so a redirected IdP surfaces as a bare `302` with no `Location` — fine for a deployment that expects no redirects, not a general hardening knob.

**A handler bug that made all of the above much less effective than it looks, now fixed.** `/token`, `/introspection` and `/userinfo` each answered only when the error carried a `response`: the `500` fallback sat *inside* `if (error.response)`, where it could never run. So every **network-level** failure — a timeout, a refused connection, the size cap, the redirect cap, a refused scheme — sent no reply at all and left the browser waiting forever. Those are precisely the failures the settings above produce, so adding limits without this made them hangs instead of errors. (`/claimdescription` had the same shape and was fixed when its `fetch` became an axios call.) Two of those handlers also had an outer `catch(e)` that logged an undefined `error`, raising a ReferenceError instead. When touching these handlers, the rule is: **the no-response branch must answer**, and it is the common branch, not the rare one.

All four go through one of those two resolvers, which is also what keeps the startup log honest about units (`milliseconds`, `bytes`, a count).

A sixth setting, **`keepAlive`** (a boolean, default **true**, and only an explicit `false` turns it off), pools outbound connections, so a session that calls the token endpoint then introspection then userinfo on one host stops paying for a TCP connection and a TLS handshake each time. It is **why the outbound agents are cached** (`agentFor()` + `outboundAgentCache`) rather than built per call, and the two changes are not separable: an agent owns its idle-socket pool, so a per-call keep-alive agent reuses nothing *and* parks that call's socket in a pool nobody will ever read — a leaked descriptor per outbound call, strictly worse than not pooling. `tests/api_connect_timeout.js` reproduces that leak on a throwaway agent, which is what documents the reasoning. Sharing is safe because everything on these agents is stateless policy; the only per-call choice is `rejectUnauthorized`, now normalised so that **only `false` or the string `"false"`** disables verification — which bounds the cache to three agents (no growth from a caller-supplied value) and means a missing or oddly-typed `sslValidate` in a request body can no longer quietly stop certificates being checked. The string matters: the pages post what a radio button holds, so "SSL Validate: No" arrives as `"false"`, and until #434 five handlers passed it to `outboundHttpsAgent()` raw, which verified anyway. Every handler now reads a request's `sslValidate` through `verifiesCertificates()` in `api/ssl_validate.js`, and `tests/api_connect_timeout.js` fails on one that does not. Two consequences of pooling: a reused socket never goes through `createConnection`, so it carries no connect timeout (correct — it is already connected, but it means `connectionTimeout` is not a per-request guarantee once pooling is on); and a reused socket goes back to the address that was already validated, so pooling narrows the DNS-rebinding window rather than widening it.

A fifth setting is not a limit but an identity: **`userAgent`**, default `Identity Protocol Debugger/{{VERSION}}`, sent as the `User-Agent` on all eleven calls (`withUserAgent()`, applied per call for the same reason the agents are — a per-call `headers` object replaces the defaults). Without it axios announces `axios/1.18.1`, which tells the operator of somebody else's identity provider nothing about who is calling, and this service turns up in other people's access logs by design. `{{VERSION}}` is the same placeholder the client's footer and error pages use, and it is replaced with the **build** version: `api/Dockerfile` now copies the repo-root `VERSION` and **the client's `version.js`** (one implementation of the M.N.P.B scheme for both services) and runs `--stamp .`, so the header names the build and does not change when a container restarts — `resolveAppVersion()` falls back to the client's copy and then to `api/package.json` so a bare checkout still starts. Both `BUILD_NUMBER` and `GIT_COMMIT` are now build args on the api service in all three compose files, as they already were on the client. A blank or non-string `userAgent` is refused with the default, because axios would otherwise send a `User-Agent:` with nothing after the colon — worse than what it replaced. Note that adding this made the api the **second** image that must `COPY VERSION`, and the existing warning applies unchanged: omit it and the version silently reads `0.0.x`, which `tests/api_connect_timeout.js` asserts against directly.

`tests/api_connect_timeout.js` covers this (node only, never skipped), and the case that earns its keep is the second one: a host that **connects and then says nothing** must still be waiting well past the connect budget, failing only at `callTimeout`. That assertion fails against an `AbortSignal` implementation and passes against this one. It also checks a stalled TLS handshake, that wrapping a guarded agent keeps the guard's refusal (and keeps it immediate), that an oversized response is refused while the same body is accepted with no cap set (the control that makes the first half mean something, given axios's unlimited default), and — by reading `server.js` — that every axios call site carries all four limits, the User-Agent, and no bare `https.Agent`, which is the only thing that would catch a *new* call site added without them.

## `sts_truststore.sh`: the image's entrypoint, and it is a truststore rather than a switch

The mock STS serves its **main port over TLS** in this project's test stacks
(`STS_HTTPS=true` on the `sts` service in
`docker-compose-run-tests.yml` and `keycloak-tests.yml`). That is not a
preference: the RFC 9700 pass is a **trust realm** on that one instance now
rather than a second container, a realm binds no socket of its own, and the pass
is only honest over https — requirement 8.1 is that every configured endpoint is
https and the client under test enforces it. `docs/v0.9.5/rfc9700.md` argues all of it.

This service reaches that port for SCIM, for the WS-Trust / SAML / OIDC proxying
the browser asks it to do, and for the Kerberos MS-KKDCP relay, and every one of
those goes through `outboundHttpsAgent()`, **which verifies**. The certificate
over there is **self-signed and regenerated on every start**, so nothing can hold
an anchor for it ahead of time — it cannot be committed, baked into this image,
or installed by whoever ran the launcher, because it does not exist until the
mock is up. Without one, those calls fail as `DEPTH_ZERO_SELF_SIGNED_CERT`: a
message that names a certificate and never names the mock.

So `api/sts_truststore.sh` is this image's `ENTRYPOINT`. When `STS_CERT_URL` is
set it fetches the PEM before the server starts and points
`NODE_EXTRA_CA_CERTS` at it; then it `exec "$@"`, so `CMD` is unchanged and so is
`docker-compose-coverage.yml`'s `command:` override that replaces it with c8.
**It is a no-op when `STS_CERT_URL` is unset**, which is what lets it be the
entrypoint rather than a command override in two compose files: a deployed api
has no mock STS, sets nothing, and starts exactly as it did.

Two things about it are decisions rather than details:

* **It ADDS an anchor; it does not turn verification off.**
  `NODE_TLS_REJECT_UNAUTHORIZED=0` would have been one line and would also have
  disarmed `api_ssrf_guard.js`, `api_tls_probe.js` and `url_safety_schemes.js` —
  three test files whose subject is a certificate being *refused*. A test that
  cannot fail is worse than a test that is missing.
* **A failed fetch is a WARNING, not a fatal.** This service has a great deal to
  do that has nothing to do with the mock, and a stack whose mock never came up
  should fail on the test that needed it, with that test's message, rather than
  on an api container that would not start. The warning line is what a reader
  greps for when a dozen STS-backed jobs report a certificate error at once.

The fetch itself is made without verification (`curl -k`) — the ordinary
bootstrap for a per-start certificate, and the same act as trusting the PEM that
endpoint hands back, done one step earlier.

## The HTTP trace on `POST /token` and `POST /tokenexchange`: what only this service can see

The OAuth2/OIDC workflow's token exchange pane has an **HTTP tab** showing the Token Request and its response as they actually went — method, URL, headers and body each way, and how long the far end took. On the browser-direct setting the page records that itself. On the **proxied** setting, which is that pane's default because a great many identity providers refuse a browser-origin Token Request outright, the request is made *here*, and the browser is not party to it: all it ever receives is the parsed token payload. So `POST /token` hands back what it saw, and it is the only thing that can.

It is **opt-in per call**: the request body carries `http_trace: true` and the response then carries an `http_exchange` member beside the token payload. Opt-in rather than always-on because the trace repeats the request verbatim, `Authorization` header and client secret included — a debugging artifact for the caller that asked for it, not something added to every answer this service gives. `convertToOAuth2Format()` builds the outbound form body from named parameters, so the flag reaches no identity provider.

Three things about it are deliberate, and each is the answer to a way it could have been written and been wrong:

- **The shape is `POST /krb5/spnego`'s** — `{request, response, timing}`, with `bodyTruncated`/`bodyLength` on the response — because that is the other endpoint here that hands an HTTP exchange back for display. Two shapes for one idea would mean two renderers in the client for no reason.
- **The response body is captured RAW**, by `captureRawBody()` standing in for axios's default `transformResponse` (it does the same JSON parse and keeps the text as well). By the time a handler sees `response.data` the bytes are gone, and re-serializing the parsed object gives a body the far end never sent: different whitespace, different key order, and no sign of a duplicated member. It is capped for DISPLAY at `TRACE_BODY_CHARS`, which is not `maxContentLength` — that one bounds the transfer, this one bounds what is put in front of a reader, exactly as `SPNEGO_BODY_CHARS` does.
- **`withHttpTrace()` attaches nothing it cannot attach cleanly.** A token endpoint's response is a JSON object in every case this service is built for and nothing obliges one to be — an error page is a string — so a payload that cannot carry a member is sent unchanged, and one that already HAS an `http_exchange` member keeps its own. The client falls back to what the browser itself saw and says so in the pane, which is also what happens against an api that predates this.

**All three branches of the handler produce one**, including the one where there was no response at all: a timeout, a refused connection, a blocked address. That branch is the common one (see the handler bug above), and its elapsed time is what tells a timeout apart from a connection refused.

`tests/token_http_exchange.js` covers it from the browser end, and mutation-testing it means switching `wantsTrace` off here: the test then fails at the pane's note, with **this service's own URL** in the message, which is exactly what the fallback looks like when the trace goes missing.

**`POST /tokenexchange` answers with one too, and it is the same five lines rather than a second implementation.** The Token Exchange (RFC 8693) pane grew an HTTP tab, and that pane's default is proxied for exactly the reason the one above it is, so the same problem had the same answer: `wantsTrace`, a per-call `received` sink through `captureRawBody()`, the `sentRequest` as it actually goes out, and `withHttpTrace()` on all three branches — the answer, the refusal, and the one where nothing came back. Two things are worth knowing before touching it. That handler builds its outbound form body from **named parameters** (`addParam()`), so `http_trace` reaches no authorization server, which is the same guarantee `convertToOAuth2Format()` gives the handler above and had to be checked separately because it is a different function. And a **refusal** is the branch that matters most here: an exchange is refused for what the SUBJECT token is, RFC 8693 section 2.2.2 puts the reason in the body, and before this that body reached the browser with no headers, no status line and no elapsed time around it.

## The Kerberos relay: a raw socket, and the two bounds that are new because of it

`POST /krb5/kdc` (`api/krb5_relay.js`, `api/krb5_frame.js`) carries a Kerberos v5 message to a KDC and brings the reply back. It exists because **Kerberos is not an HTTP protocol**: it speaks DER over TCP and UDP port 88, a browser cannot open a socket, and so the entire Kerberos workflow depends on this service for ~500 bytes of transport. Everything protocol-shaped happens in the browser (`common/krb5`, staged into the client bundle); this endpoint frames, guards, times and relays, and knows nothing about what it carries beyond the pre-flight described below. `GET /krb5/limits` publishes what it will and will not do, so the page can say so before a call fails rather than reporting its own limits as somebody else's fault.

**`api/ssrf_guard.js` does not cover it, and that is the whole reason this code exists.** The guard is installed on the shared **axios** instance — a request interceptor plus `lookup` and `createConnection` hooks on the outbound agents. A `net.connect(port, host)` walks past all of it: there is no axios in the path and no agent to hook. So this is a second enforcement of the same policy for a transport the guard has never seen, and it reuses the guard's **decision** (`blockedRangeFor`) rather than its own copy of the ranges — two implementations of an address policy is one implementation and one hole. `blockPrivateNetworkCalls` and `blockedAddressRanges` therefore govern both paths, with the same rule that only an explicit `false` disables the first, and the same consequence that `local.js` and `docker-tests.js` must keep it off because their KDC *is* a private address.

Two bounds are new, and neither was needed by the HTTP endpoints:

* **A seventh setting, `krb5AllowedPorts`** (default `[88, 464, 749]` — Kerberos, kpasswd, kadmin). This endpoint is a **broader primitive** than anything else here: it carries *caller-supplied bytes* to a *caller-supplied host and port*. An HTTP fetcher aimed at port 22 gets nothing useful; a byte relay aimed at port 22 is a port scanner whose payload the caller chooses. A malformed entry is dropped with its reason logged, and an allowlist that ends up empty refuses every call — the safe direction, but almost certainly a mistake, so it is logged as one. Note the coupling this creates: the mock KDC's `KRB5_KDC_PORT` exists because port 88 is privileged and a host run is not root, and changing it means adding that port here or the relay will refuse to reach it.
* **A message-shape pre-flight**, before any socket opens. The payload must be an AS-REQ, TGS-REQ or AP-REQ — checked by reading the outermost tag and confirming the declared length matches the bytes supplied. Without it this is a general-purpose tunnel; with it, it sends Kerberos to Kerberos ports. `api/krb5_frame.js` deliberately **does not use `common/krb5`**: that codec is 3,500 lines and is the right tool for decoding a message, and the wrong one for deciding whether to open a socket — a guard whose correctness depends on a large parser inherits every bug in it. It also puts the pre-flight FIRST, before the port check, so a caller sending the wrong bytes is told about the bytes; being told "port 22 is not allowed" first means changing the port and hitting the real problem second.

The four limits are the existing ones, reused, and the reasoning transfers unchanged. `connectionTimeout` and `callTimeout` are **additive**: a host that connects and then says nothing is alive and thinking — which is what a loaded domain controller looks like — so it gets the whole call budget, while a dead address fails at the connect budget. Expressing both with one timer makes whichever is smaller the only one that ever fires, and `tests/api_krb5_relay.js` asserts against exactly that. `maxContentLength` caps the reply, applied to what the far end **declared** rather than measured after the fact: a KDC can announce four gigabytes, and refusing before allocating is the difference between a refusal and an out-of-memory. The TCP length prefix is attacker-controlled in both directions — computed here on the way out, and refused on the way in if it sets the top bit that RFC 4120 reserves.

**A third deadline was missing, and the suite caught it as an intermittent: the NAME LOOKUP.** Both budgets above are armed inside `sendOverTcp`/`sendOverUdp`, so while a hostname is being resolved *nothing* is timing the call — `dns.lookup` was awaited with no bound at all, and a stub resolver waiting out its own retries against a forwarder that has gone quiet holds the promise open for as long as it likes. On 2026-08-17 that failed `tests/api_krb5_relay.js`'s "every path settles" case with the relay still resolving `no-such-host.invalid` five seconds in; on the real endpoint it is a browser waiting on an api that never replies, which is precisely the hang the paragraph below says cannot happen. The lookup now gets `connectionTimeout` of its own — resolving a name and reaching an address are two ways of not having arrived, and each gets the connect budget, so a call is bounded by `connectionTimeout` + `connectionTimeout` + `callTimeout` — and fails with **`EKRB5DNSTIMEOUT`** (a 502: it is a fact about this machine's resolver, not a caller mistake, and the message says so rather than letting it read as the KDC refusing). A late callback is dropped rather than raced, because `dns.lookup` is getaddrinfo in the libuv threadpool and cannot be cancelled. That also explains the one seam in this file: `createRelay()` takes an optional fourth argument `{ lookup }`, because `dns.lookup` ignores `dns.setServers` and a deadline cannot be tested against a resolver that works — the test injects one that never calls back, and asserts by *racing* rather than awaiting, so a relay without the deadline fails in three seconds instead of hanging the run. Nothing in `server.js` passes it.

**The no-response branch must answer, and here it is the COMMON branch.** The bug recorded above — three handlers whose `500` fallback sat inside `if (error.response)`, so every network-level failure sent no reply at all — would be far worse on this endpoint, because aiming it at a host that may not be there is the *point*. Every path in the relay resolves or rejects, `tests/api_krb5_relay.js` asserts that none of them hangs, and the handler distinguishes a refusal by policy (**400** — the caller asked for something this service will not do) from a network failure (**502** — the caller asked for something reasonable and the far end did not deliver). The page shows those differently: one is a mistake to correct, the other is a fact about the KDC.

One trap worth knowing, because it produced a misleading error: **node's base64 decoder is lenient.** `Buffer.from('!!!not base64!!!', 'base64')` does not throw — it skips the characters it does not recognise and returns whatever is left. So an unreadable `message` reached the Kerberos pre-flight and was refused as "not a Kerberos request", which is true and names the wrong mistake. The handler validates the alphabet first.

**MS-KKDCP is the third transport of `POST /krb5/kdc` (#671), and it is NOT a socket.** `transport: "kkdcp"` sends the request to `kdcProxyUrl` in a `KDC-PROXY-MESSAGE` (the TCP-framed message as `kerb-message [0]`, the body's `realm` as `target-domain [1]`), POSTed as `application/kerberos`, and reads the reply out of the same envelope. `api/krb5_kkdcp.js` holds the envelope, the pre-flight and the reply checks and **never touches the network**: the POST itself is `kkdcpPost()` in `server.js`, an ordinary call on the shared axios instance with the four limits, both agents and `withUserAgent()`, so the SSRF guard's interceptor and agent hooks apply unchanged and `tests/api_connect_timeout.js` reads it with every other call site. Decisions, each argued in the module's header: **host and port are not used** over MS-KKDCP — the target is the URL, and `host` stays required only because the model's refusals predate the transport (the page sends the proxy's host name when the KDC host field is empty); **the URL must be `https`** with no credentials (`EKRB5KKDCPURL`, a 400), because MS-KKDCP is defined over HTTPS and a plain-http proxy would carry pre-authentication data in the clear; **the realm is required** (`EKRB5NOREALM`, a 400), printable ASCII; **there is no port allowlist**, for the reason `POST /krb5/spnego` has none; and **the envelope codec is written by hand rather than taken from `common/krb5`**, for `krb5_frame.js`'s reason — a strict reader of three fields (no trailing bytes, no indefinite or non-minimal lengths, fields in order) is smaller than loading a large parser to judge bytes a far end chose. The reply then goes through the TCP checks (`readTcpFrame`: the reserved bit, an empty reply, the cap on the declared length) plus one TCP cannot have, bytes after the declared message (`EKRB5BADFRAME`). A status other than 200 is `EKRB5KKDCPSTATUS`, a body that is not the envelope `EKRB5KKDCPBADREPLY`, any other HTTP failure `EKRB5KKDCPHTTP` — all 502 — and axios's size cap becomes `EKRB5REPLYTOOBIG`. Nothing in the module is module-level mutable state, and `tests/api_krb5_kkdcp.js` holds the envelope to hand-worked bytes, runs an exchange against an in-process https proxy, the guard refusing loopback, the reply checks and twenty concurrent calls.

**`POST /krb5/service` is a second, broader endpoint, and it is OFF by default.** Presenting a ticket is the AP exchange, and it goes to a *service* rather than to a KDC — which breaks the port allowlist as a bounding mechanism, because a Kerberos service can be on any port at all (443 for HTTP, 1433 for SQL Server, 389 for LDAP). So the two endpoints have separate policies and separate pre-flights, and `/krb5/kdc` was tightened to AS-REQ and TGS-REQ only when this was added; an AP-REQ sent there is now refused with a message pointing at the right endpoint, because a caller told "that is not Kerberos" about a perfectly good AP-REQ will not believe it.

What bounds the service endpoint is therefore the **payload check**, and it is strict: a bare AP-REQ whose declared length accounts for every byte, or an InitialContextToken whose mechanism OID is Kerberos v5 *exactly*, whose token id is `01 00`, and whose inner AP-REQ is itself well formed and accounts for the remaining bytes. An HTTP request, a Redis command, a TLS ClientHello, `0x60` followed by arbitrary bytes, a token naming SPNEGO and a token wrapping an AP-REP all fail it. The **eighth setting, `krb5ServicePorts`**, is nonetheless empty by default so the endpoint refuses everything until an operator sets it — a capability this broad should be switched on deliberately rather than inherited. It accepts a list of ports or the string `"any"`, spelled as a word so that enabling it cannot be a plausible typo.

**`POST /krb5/spnego` is the third relay endpoint and the only one that is not a socket.** SPNEGO (RFC 4559) is Kerberos over HTTP, so this one performs one ordinary `GET` and reports **both sides of it verbatim** — the request line, every header sent, the status, and every header that came back. That last part is the whole reason it exists rather than the page fetching the resource itself: a cross-origin `fetch` can read a response header only if the server chose to expose it with `Access-Control-Expose-Headers`, and `WWW-Authenticate` is exactly the header the workflow is about; the browser also owns its own request headers, so a page cannot report what it sent.

What bounds it is narrower than the other two and needs no setting of its own. The method is `GET` and nothing else, and the **only** header a caller can influence is `Authorization`, whose value this service builds itself as `Negotiate <base64>` from a token whose alphabet it has validated (node's base64 decoder is lenient — see the trap above — so an unreadable token would otherwise reach the far end shorter and different, and be refused by somebody else's machine). A caller cannot inject a header, a method or a body. Everything else is the shared axios instance, so the SSRF guard, the four limits and the `User-Agent` apply unchanged and automatically; there is no `krb5SpnegoPorts` because there is nothing here that the existing HTTP endpoints do not already do. `GET /krb5/limits` publishes `spnegoEnabled` so the page can tell an older api from a broken one, and `spnegoBodyChars` — a **display** cap on the body, separate from `maxContentLength`, because what is being debugged is the handshake in the headers and the body is a page meant for a browser.

One thing it must not treat as a failure: **a 401 is the protocol.** The first request is supposed to be refused and the refusal carries the challenge, so `validateStatus` returns true for everything. A handler that threw on 4xx would make the normal case an error path. See `docs/v0.9.5/spnego.md`.

One thing the Kerberos service endpoint must not report as a failure: a service that **closes the connection without answering**. A client that did not request mutual authentication is not owed a reply, so the handler answers 200 with a null reply and a note saying that nothing has proved the service is who it claims to be — which is the fact that matters, and is not an error.

A note on how the layered pre-flight is tested, because it produced a false negative. The OID check, the token-id check and the inner-message check each catch most of what the others catch, so removing any one of them leaves a test that only asserts *that* a payload was refused entirely green. `tests/api_krb5_relay.js` therefore asserts **which** check fired for each hostile payload; without that, two of the four mutations against this pre-flight passed silently.

**If an api is ever deployed to the public internet, read this paragraph.** An endpoint that will send an AS-REQ to any KDC its caller names is, when hosted, a pre-authentication guessing relay running from somebody else's IP address. Today that is hypothetical — the static deployments have no api at all — and the mitigation is cheap: a per-source and per-target-realm rate limit, off where `blockPrivateNetworkCalls` is off and on wherever it is on. It is **not implemented yet**, and this is the note that says so rather than leaving it to be discovered.

## LDAP: a client rather than a relay, and the third enforcement of the address policy

The eight `POST /ldap/*` endpoints (`api/ldap_client.js`), and the same operations on a session (`/ldap/session*`, `api/ldap_sessions.js`), speak **LDAP v3** to a directory the caller names. They exist for the reason the Kerberos relay does — RFC 4511 is BER over a TCP socket, a browser cannot produce an `LDAPMessage`, and so the entire protocol has to live here — and `GET /ldap/limits` publishes what this service will and will not do, so the page can say so before a call fails.

**It is NOT a byte relay, and that difference is the whole security argument.** The caller sends an operation described in JSON — a DN, a filter, a list of changes — and this service encodes the bytes with `ldapjs`. A caller cannot choose what goes on the wire. That is a far narrower primitive than `POST /krb5/kdc`, which is why `ldapAllowedPorts` is a convenience here rather than the only thing standing between the endpoint and a port scanner.

The library is the **`api/node-ldapjs` submodule**, pinned by commit and used unmodified (`"ldapjs": "file:node-ldapjs"`). It has to sit INSIDE `api/` and not at the repository root: npm installs a `file:` dependency as a symlink and node resolves that package's own requires by walking up from where the REAL directory lives, so a copy one level up walks past `api/node_modules` entirely and fails with `Cannot find module 'abstract-logging'` from inside ldapjs. `api/.npmrc` carries `omit=dev` because npm installs a local-path dependency's devDependencies too, and ldapjs's are tap and eslint.

**`api/ssrf_guard.js` does not cover it, for exactly the reason it does not cover the Kerberos relay**: the guard is installed on the shared **axios** instance, and a `net.connect` has no axios in the path and no agent to hook. So this is a third enforcement of the same policy for a transport the guard has never seen, and it reuses the guard's **decision** (`blockedRangeFor`) rather than its own copy of the ranges — two implementations of an address policy is one implementation and one hole. Four things bound it: the scheme must be `ldap:` or `ldaps:` (checked before anything reaches the library, since a parser that defaults an unknown scheme has already made the decision); the shared address policy; resolve-then-connect-to-the-literal, with the ORIGINAL NAME still handed to TLS as `servername` for `ldaps:` — connecting to the literal without that would make certificate verification compare the certificate against an IP address and fail every time, a security hole created by a security control; and **`ldapAllowedPorts`**, a ninth setting defaulting to `[389, 636, 1389, 1636, 3268, 3269]` (the assigned ports, the Active Directory global catalogue, and the unprivileged pair a directory run outside a container lands on). `"any"` is accepted, spelled as a word so that widening it cannot be a plausible typo.

The four existing limits are reused unchanged, and **a tenth setting is new**: `connectionTimeout` bounds the name lookup and, separately, the connection — the same additive arrangement the Kerberos relay uses and for the same reason, since until a name is resolved neither of the other budgets has started; `callTimeout` bounds the operation once a connection is up, because a directory that has answered is alive and thinking and a large subtree search legitimately takes longer than a connect; and the result is capped by BOTH `maxContentLength` and **`ldapMaxEntries`** (default 1000). Both are needed and neither substitutes for the other: a million one-attribute entries fits inside a megabyte of values and is still a million objects to build, while a single entry carrying a `jpegPhoto` is one object and is still megabytes.

**THE THREE OUTCOMES, and collapsing them is the mistake these endpoints exist to avoid.** A refusal by this service (bad scheme, blocked address, port not allowed, a missing DN) is a **400**; a network failure is a **502**; and **an LDAP result code from the directory is a 200**, with `ok: false` and the code. `noSuchObject` on a DN that is not there, `invalidCredentials` on a bad bind, `entryAlreadyExists` on a duplicate — the operation completed and the answer was "no". Reporting those as failures would make a debugger unable to show the single most interesting thing a directory ever says. `tests/api_ldap.js` asserts the STATUS on every negative for that reason. Note `compare` in particular: it answers `compareTrue` (6) or `compareFalse` (5), **neither of which is success (0)**, which an implementation reusing a generic success path gets wrong.

Two refusals are published rather than left to be discovered: **a referral is recorded and NOT followed** — chasing one means opening a connection to a URL the *directory* chose, which is a server-side request forgery with a specification citation attached, the same reason WS-Federation's `wreqptr` is never dereferenced — and there is no StartTLS. The one SASL mechanism is EXTERNAL.

**SASL EXTERNAL and a client certificate (2026-12-10).** On `ldaps:` a connection may present a client certificate (PEM with its key, or PKCS#12) and trust a CA of the caller's own, which REPLACES the platform roots, as `POST /tls/connect` does. The material is checked with `tls.createSecureContext` before anything is dialled (400, `ELDAPTLSMATERIAL`), and it is never logged or echoed. ldapjs's client sends only the simple bind, so the SASL BindRequest is the fork's own `SaslBindRequest` with an encoder (`SaslBindOut`), sent through `client._send()` — one more message on the connection the guards opened, with the client's message ids and timeouts. **Not a byte relay, and the fork is not modified**; keep it that way. A client cannot tell whether its certificate was asked for, so it is reported as *configured*; and a TLS 1.3 server that refuses it does so after the handshake, which arrives as the connection closing before the bind is answered (`ELDAPCONNECTIONCLOSED`, 502).

**Sessions (`api/ldap_sessions.js`, `/ldap/session*`).** One LDAP connection held open across requests, because RFC 4511 puts the bind on the connection. It is the first per-caller SOCKET this api holds, so its bounds are argued at the top of that file and each is tested in `tests/api_ldap_session.js`: a 128-bit id and a 256-bit Bearer secret compared in constant time; one operation at a time (409); caps per caller address and overall, reserved before the connection opens (`ldapSessionMaxPerCaller`, `ldapSessionMax`); an idle timeout and a lifetime that close the socket (`ldapSessionIdleMs`, `ldapSessionLifetimeMs`); an operation abandoned at `callTimeout` + 5 s; a connection the directory drops reported once (410). Sessions are in process memory: an api restart ends them, and several replicas need the caller pinned. Every guard a one-shot call has applies, because a session is opened by the same `openConnection()`.

One implementation detail that is not optional: **the bind waits for the socket.** ldapjs's client is created not-yet-connected, and an operation issued before its `connect` event is refused with result code 80 and the message "connection unavailable" when `queueDisable` is set — which looks exactly like a directory answering `other`. The first working version of this file reported a healthy local server as a failed bind with a code that has nothing to do with credentials. `reconnect` is off for a related reason: a silent retry turns an intermittent failure into a report saying everything worked. See `docs/v0.9.5/ldap.md`.

## SCIM: an ordinary HTTP proxy, and the one workflow that does not need it

`POST /scim` (`api/scim_proxy.js`) performs one SCIM 2.0 request on the caller's
behalf. It is the shortest of the four capabilities in this file and the only one
whose page **works without it**: RFC 7644 is ordinary HTTPS with a JSON body, so
`client/public/scim.html` calls a SCIM server directly by default and is on the
static deployments. That is the opposite of LDAP and Kerberos, where the api
exists because a browser *cannot* speak the protocol.

So this endpoint is here for three things a browser cannot do, and the page names
which is which rather than presenting one as a fallback for the other:
essentially no real SCIM endpoint sends `Access-Control-Allow-Origin` (it is the
most dangerous URL an identity provider exposes); a staging server's certificate
is self-signed; and a browser withholds the headers it adds while CORS hides most
of those that come back, so only the api can report the whole exchange.

**THE THREE OUTCOMES ARE `POST /ldap/*`'s THREE, and the third is the point.** A
refusal by this service is a **400**; a network failure is a **502**; and **a SCIM
error from the far end is a 200**, with the status and its `scimType` inside it. A
409 `uniqueness` on a duplicate `userName`, a 404 on an id that names nothing, a
403 from an access control policy and the 501 on `/Me` are the server *answering*
— the most interesting thing a SCIM server ever says — and collapsing them into a
failure would make a provisioning debugger unable to show the errors it exists to
show. `tests/scim_protocol.js` asserts the transport status on every negative.

**The address policy is NOT re-implemented here, and adding a copy would be the
mistake.** This is an axios call like `/token` and `/wstrust`, so the guard
installed once on the shared instance already covers it — request interceptor,
DNS `lookup` hook, wrapped `createConnection`, redirects included. The two places
that *do* carry their own copy (`ldap_client.js`, `tls_probe.js`) are raw sockets
axios never sees. For the same reason there is **no `scimAllowedPorts`**: a port
allowlist for HTTP would have to carry 80, 443 and every alternate somebody runs a
service on, and one that has to be edited per deployment is one that gets set to
`"any"`.

**Headers are refused by SHAPE rather than by an allowlist**, which is the one
design decision worth arguing with before changing. A debugger has to be able to
send the header a server it has never met asks for — a vendor's `X-Tenant-Id`, an
`If-Match`, a `DPoP` proof — so the forwarded set is not enumerated. What is
refused is the set that changes the *shape* of the request: `Host` (which would
make this an open proxy), `Content-Length` and `Transfer-Encoding` (the smuggling
pair), the hop-by-hop headers of RFC 7230 section 6.1, and anything whose name is
not a token or whose value carries CR or LF. Five methods only, and **a body on a
GET or a DELETE is refused rather than dropped** — a proxy that silently discards
one makes the wrong method invisible.

**The twelfth setting is `scimMaxRequestBytes`** (default 1048576), and it is a
second cap beside `maxContentLength` rather than a copy of it: a BulkRequest
creating fifty users with every optional attribute is a large *request* and a
small *response*, so one number standing for both would either refuse that or
leave the response unbounded. It is not the far end's limit either — a SCIM server
publishes `bulk.maxPayloadSize` in its ServiceProviderConfig and it is usually
smaller.

**`api/scim_proxy.js` has no axios and no network in it.** It validates and
sanitises; `server.js` makes the call. That split is what lets
`tests/scim_engine.js` assert every refusal this endpoint can produce with no
server on the other end — so a rule that stopped being enforced fails a test
naming the rule rather than timing out against a host. `GET /scim/limits`
publishes the methods, the refused headers, the caps and the status rule, and is
also how the page discovers whether there is an api at all. See `docs/v0.9.5/scim.md`.

## OpenID4VP: the wallet's route to a Verifier that sends no CORS headers

`POST /oid4vp/call` (`api/oid4vp_proxy.js`) makes one OpenID4VP exchange on the
**wallet's** behalf. That means fetching the Request Object from `request_uri`
(a GET, or a POST carrying `wallet_metadata` and `wallet_nonce` under
`request_uri_method=post`), or posting the answer to `response_uri`
(`direct_post`, `direct_post.jwt`, and a SIOPv2 `post`). The VC Presentation
pages use it when step 0's "Reach the Verifier through the debugger's api" is
ticked, and from the browser otherwise. The option is enabled only where `GET
/oid4vp/limits` answers, so a static deployment never offers it.

It exists for one thing a browser cannot do: **use a Verifier that sends no CORS
headers.** Most send none, because a wallet is normally a native app and has no
CORS. Without this, a browser-based wallet can talk to such a Verifier only
through a reverse proxy put in front of it, which is what the test stack does
for walt.id and Polaris (`tests/cors-proxy/cors-proxy.js`, #431).

It is **the SSF proxy's shape, narrowed to what OpenID4VP sends**:

* **GET and POST only.** A Request Object is fetched and an answer is posted;
  nothing else crosses.
* **A string body**, because both OpenID4VP bodies are
  `application/x-www-form-urlencoded`. A POST defaults to that content type.
* **The reply comes back as TEXT**, because a Request Object is a compact JWS
  and not JSON.
* **Headers are refused by shape** with `ssf_proxy.js`'s own list and sanitiser,
  not a copy of either.
* **The seventeenth outbound setting is `oid4vpMaxRequestBytes`** (default
  262144), the cap on the forwarded body. It sits **beside** `callTimeout`,
  `connectionTimeout`, `maxContentLength` and `maxRedirects`, all of which the
  handler sets, and does not replace them.

**THE THREE OUTCOMES, with the spnego rule for a policy refusal.**

* **200:** whatever the Verifier answered, including its `400 invalid_request`
  naming a failed check, is a 200 here with that status inside. A Verifier's
  refusal is its answer, and the wallet's step 3 exists to show it.
* **400:** a refusal by this service, both the relay's own checks and the
  address policy (`EBLOCKEDADDRESS`, on the first URL or a redirect hop) or the
  scheme check (`EPROTOCOLNOTALLOWED`). That is the caller asking for something
  this service will not do, as `POST /krb5/spnego` reports it. (The SSF and
  SCIM handlers answer those 502, which is the older shape.) A name that does
  not resolve is `EBLOCKEDADDRESS` too: the guard refuses an address it cannot
  judge, and says so.
* **502:** anything else with no response: a refused connection, a timeout, a
  body past `maxContentLength`.

**The address policy is not re-implemented**: this is an axios call through the
shared instance, with `outboundHttpAgent()` / `outboundHttpsAgent()`, so the
guard covers it, redirects included.

**`tests/api_oid4vp_proxy.js` holds all of it, in node:**

* every refusal by name;
* the address policy, with the guard **enabled** as a deployed api runs it:
  loopback, a name resolving to loopback, IPv6 loopback, a private range and the
  metadata address are refused, as is a redirect hop to a loopback literal
  through the guarded agent;
* in a checkout, that the handler sets every outbound cap, uses both guarded
  agents, and maps the outcomes as above.

The suite's own api runs with the guard off (`env/docker-tests.js`), so a live
call to it would prove nothing about the refusal. That is why the policy is
asserted against an enabled guard. `tests/vc_presentation_polaris.js` carries a
real HAIP exchange through the endpoint end to end.

## Shared Signals: the SCIM proxy's shape, and one thing that is neither

`POST /ssf/call` (`api/ssf_proxy.js`) performs one Shared Signals request on the
caller's behalf, and it is `POST /scim`'s shape rather than the LDAP relay's:
SSF's management API, its status, subject, verification and poll endpoints are
all ordinary HTTPS with a JSON body, so `client/public/ssf.html` calls a
transmitter directly by default and is on the static deployments.

So it exists for the same three things a browser cannot do, and **the first
bites harder here than on the SCIM page**: a transmitter's stream management API
is a CONTROL PLANE — it decides who gets told that somebody's session was
revoked — and it sends no `Access-Control-Allow-Origin`. The other two are a
self-signed certificate and reporting the whole exchange.

**THE THREE OUTCOMES ARE THE SAME THREE, AND THE THIRD MATTERS MORE HERE THAN
ANYWHERE ELSE THIS PATTERN IS USED.** A refusal by this service is a **400**; a
network failure is a **502**; and an SSF error from the transmitter is a **200**
carrying that status and its RFC 8935 `{err, description}`. What an SSF refusal
SAYS is the reason: `invalid_audience` on a stream whose `aud` is wrong, a 403
naming the scope, a 400 naming the member of a subject identifier RFC 9493 does
not define. Every one of those is the transmitter explaining exactly what is
wrong, in a sentence, and an endpoint that reported them as failures would throw
away the most useful thing this workflow can show.

**A BODY ON A DELETE IS ALLOWED HERE AND REFUSED BY THE SCIM PROXY**, which is
the one place the two differ and it is the protocol rather than an
inconsistency: SSF's stream management API is ONE PATH with five methods, and a
DELETE names the stream it is deleting in a JSON body. Refusing it would make
the delete unreachable through this endpoint. A body on a GET is still refused
rather than dropped, for `scim_proxy.js`'s reason.

**The address policy is not re-implemented here**, for that file's reason: this
is an axios call, so the guard installed once on the shared instance already
covers it, redirects included. There is no `ssfAllowedPorts` either — SSF is
HTTP, and a port allowlist for HTTP has to carry 80, 443 and every alternate.

The setting is **`ssfMaxRequestBytes`** (default 262144), a second cap beside
`maxContentLength` rather than a copy of it: an Add Subject carrying an
`aliases` identifier with fifty members is a large REQUEST and an EMPTY
response, since SSF answers 204 with no body.

### The push receiver is the one thing here a browser genuinely cannot be

`POST /ssf/receiver` makes an inbox, `POST /ssf/receiver/:id` is the RFC 8935
endpoint a transmitter pushes to, `GET /ssf/receiver/:id/events` is how the page
collects, and `DELETE /ssf/receiver/:id` drops it. `api/ssf_receiver.js` holds
every decision; these handlers are wiring.

**IT IS UNAUTHENTICATED AND IT ACCEPTS DATA, WHICH IS THE MOST DANGEROUS SHAPE
ANYTHING IN THIS SERVICE HAS.** It has to be: what pushes to it is somebody
else's transmitter, and the only credential in that exchange is the
`authorization_header` the RECEIVER chose — which this service would have to be
told and which does not authenticate the transmitter to us anyway. So the bounds
are structural rather than a gate: an inbox exists only because somebody asked
and its id is sixteen random bytes; every inbox expires and is swept from every
entry point rather than on a timer; the counts are capped and the OLDEST event
goes when the ring fills; each event is size-capped; and `ssfReceiverEnabled`
turns the whole thing off, which is what the deployed configurations do.

**Nothing is executed, rendered or forwarded**, and no signature is checked: this
service holds no key of the transmitter's, and a receiver that refused what it
could not verify would be unable to show anybody WHY — which is the question the
workflow exists to answer. The page verifies.

### The hosted transmitter is the receiver's mirror image (#363)

A receiver that treats its partner as a full SSF 1.0 transmitter — iya-sts's
federation relationships do — discovers it, creates its stream there, and may
poll it. `api/ssf_transmitter.js` answers those requests for a page, and
`server.js` registers seventeen routes for it: four for the PAGE (create,
read, delete, deliver — authorized by an owner key returned once), the
section 7 discovery document and the JWKS (public), and the stream
management API, status, subjects, verification and RFC 8936 poll
(authorized by a receiver credential, RFC 6750). It holds the page's PUBLIC
key only and signs nothing: the page builds and signs every SET and hands it
to `POST /ssf/transmitter/:id/deliver`.

**It makes one outbound call, the RFC 8935 push** of a page-signed SET to the
endpoint the receiver gave, with the `authorization_header` the receiver gave.
That is `pushSet()` in `server.js`, an ordinary axios call with the shared
agents, `callTimeout`, `maxContentLength`, `maxRedirects` and the User-Agent,
so the address policy covers it like every other. The receiver's secret is
never handed back to anybody. Bounds and expiry mirror the inbox's, under
`ssfTransmitter*` in `api/env/*.js`; see `docs/v0.9.5/ssf.md`, *The other way round*.

**THE BODY PARSER IS PART OF THIS AND IS EASY TO MISS.** A Security Event Token
arrives as `application/secevent+jwt` (RFC 8417 section 2.3), which neither
`bodyParser.json()` nor `bodyParser.urlencoded()` touches — so without the text
parser `server.js` installs for that type, `req.body` is an empty object and
every push is reported as an empty body, a failure that reads as a transmitter
sending nothing. It also accepts `application/jwt`, and that is not a mistake:
that is what a transmitter which gets the media type wrong sends, and the
receiver REPORTS it rather than refusing, because a receiver dispatching on the
type drops such a token with no error anybody sees and it is a finding worth
surfacing. A parser that refused it would hide the finding behind an empty body.

`GET /ssf/limits` publishes all of it, and it is also how the page learns there
is an api at all. **It also says whether the ADDRESS layers of the SSRF guard
are actually in force** (`addressPolicyEnabled`, from
`blockPrivateNetworkCalls`), which is a different question from whether the
policy exists, and it is published because a caller cannot tell the two apart
from a call that went through. Every configuration under `api/env/` turns those
layers off — on a compose network the mock STS and the identity provider ARE
private addresses — so a test that read "the metadata address was not refused"
as a hole in the guard would be reading a deployment's own choice as a defect.
That is not hypothetical: `tests/api_ssf.js` asserted a refusal unconditionally
until 2026-09-01, passed on every developer machine because the address merely
failed to connect, and went red on a GitHub Actions runner where
`169.254.169.254` is Azure's instance metadata service and ANSWERS. The refusals
themselves belong to `tests/api_ssrf_guard.js`, which drives the guard module
directly and needs no network. The SCHEME check (`file:`, `data:`) is not
configurable and is on either way. `tests/api_ssf.js` drives the routes;
`tests/ssf_engine.js` drives both modules with no listener. See `docs/v0.9.5/ssf.md`.

## GNAP: the page signs, and this service forwards the signed request

`POST /gnap/call` (`api/gnap_proxy.js`) performs one GNAP request on the
caller's behalf. The page is a client instance. It builds the body and
the proof (`httpsig`, `jwsd` or `jws`) in the browser, and this endpoint
sends that URL, those headers and that body string. The private key
never arrives here. A signature covers the body, so re-encoding it
would make a valid proof fail at the authorization server.

**THE THREE OUTCOMES ARE THE SAME THREE.** A refusal by this service is
a **400**. A network failure is a **502**. A GNAP error from the
authorization server is a **200** carrying that status and the error
code, whether the error is a string or `{code, description}`. An
`invalid_client` on a key the server has not seen is the authorization
server answering, and it is the answer the page is here to show.

**The address policy is not re-implemented here.** This is an axios
call, so the guard installed once on the shared instance already covers
it, redirects included. There is no `gnapAllowedPorts`. The setting is
**`gnapMaxRequestBytes`** (default 262144), a cap on the request beside
`maxContentLength` on the response. `GET` and `OPTIONS` refuse a body.
The hop-by-hop headers are refused, including `Content-Length`, because
the length is a property of the body this service sends. `GET
/gnap/limits` publishes the methods, the refused headers and the caps,
and it is how the page learns there is an api at all. A static
deployment has no api. The page can then call the authorization server
from the browser, which works when that server allows the origin. See
`docs/v0.9.5/gnap.md`.

**mtls is the one GNAP proof this service MAKES rather than forwards**
(RFC 9635 section 7.3.2): the key is the TLS client certificate and a
browser cannot choose which certificate a fetch presents, so the page
sends `clientCertificatePem` and `clientKeyPem` with the request. The
proxy checks the pair before anything is sent (both or neither, https
only, PEM, at most 64 KiB each, the key is the certificate's) and
`gnapClientCertificateAgent()` in `server.js` builds an https agent
for that one call through `guard.createAgent()` and the connect
deadline, the same two layers `agentFor()` uses — so the address
policy, the call timeout, `maxContentLength` and `maxRedirects` are
unchanged. It is never cached and never kept alive (it holds the
caller's private key) and is destroyed when the call settles. Neither
PEM is logged. `tests/api_gnap.js` drives the route end to end.

## SPIFFE: gRPC, and the only endpoint here that dials a filesystem path

`POST /spiffe/call` (`api/spiffe_client.js`) carries **both** of SPIFFE's gRPC
surfaces — the Workload API's seven methods and the SPIRE Server API's
forty-two. `POST /spiffe/bundle` fetches a bundle endpoint (ordinary axios, so
the guard already covers it) and describes the document. `GET /spiffe/limits`
publishes what this service will and will not do, and the whole method
catalogue with it.

**A browser cannot produce gRPC at all**, which is a stronger statement than
the Kerberos and LDAP ones and is why this exists: gRPC is HTTP/2 with a
length-prefixed binary framing and its status in the TRAILERS, so `fetch` will
not open an HTTP/2 stream of its own, cannot send or read trailers, cannot see
a `grpc-status`, and cannot present the client certificate the SPIRE Server API
requires.

**ONE endpoint for forty-nine methods rather than forty-nine endpoints**, which
is the opposite of `POST /ldap/*`'s choice and is deliberate. There, eight
operations have eight different shapes and each route documents its own. Here
every method is `(service, method, request)` over one wire format and the
method list is DERIVED from the vendored protos, so a route per method would be
forty-nine places for that list to drift from the protos it mirrors.

**The protos are vendored VERBATIM into `api/protos/`** — the SPIFFE project's
`workloadapi.proto` and the `spire-api-sdk`'s, 21 files, byte-identical to the
mock STS's copies. The wire matching what a real client expects is the entire
reason `@grpc/grpc-js` is a dependency, so a local edit would give that up
silently. A missing proto throws at require time rather than degrading: a
client that starts and answers `Unimplemented` to everything is worse than one
that does not start. `tests/spiffe_engine.js` compares the two copies file by
file.

**This is the fourth enforcement of the address policy**, for the reason the
second and third exist: the guard is installed on the shared axios instance and
grpc-js opens its own socket. It reuses `blockedRangeFor` rather than a copy of
the ranges, and it resolves then dials the LITERAL — which here costs nothing,
unlike `ldaps:`, because **SPIFFE identifies the far end by its SPIFFE ID and
not by a hostname**, so there is no `servername` to preserve. The
`grpc.default_authority` is still set back to the name the caller gave, because
gRPC derives SNI from the target and RFC 6066 does not permit an IP address
there; that string decides nothing about who the far end is proved to be.

**THE THIRTEENTH SETTING IS `spiffeAllowedPorts`** (default `[8081, 8092,
8181]` — a real `spire-server`'s own default, and the two the mock STS moved its
surfaces to because 8081 is its HTTP port). `"any"` is accepted, spelled as a
word.

**THE FOURTEENTH IS `spiffeAllowedSocketPaths`, AND IT IS THE ONLY BOUND IN
THIS FILE ON A FILESYSTEM PATH.** `SPIFFE_ENDPOINT_SOCKET` means a `unix://`
path to `go-spiffe`, `spiffe-helper` and the SPIRE agent, so a client that
could not reach a Unix socket could not talk to what every real deployment
runs. That makes this the only endpoint here that opens a connection to a path
its CALLER chose, and the address policy cannot see it: there is no address to
judge. What it bounds is not exotic — an api reachable from anywhere, pointed
at a path on the machine it runs on, is a way to make that machine connect to
one of its own local services and report what came back. It is a PREFIX
allowlist defaulting to SPIRE's own two directories.

Two further checks come with it and neither is configurable, because each
otherwise costs a confusing failure. A path longer than **103 bytes** is
refused by name (`sun_path` is 108 on Linux and 104 on macOS, and past it the
operating system fails the connect with a message about the address being *in
use*, naming something that is not the problem). And a path that exists and is
**not a socket** is refused rather than dialled, because "connection refused"
on a regular file reads as a service that is down.

**THE FIFTEENTH AND SIXTEENTH BOUND STREAMS**, and the second of them is not a
copy of `callTimeout`. `spiffeMaxStreamMessages` (default 4) is how many
messages are read from one; `spiffeStreamTimeout` (default 45000) is how long
one is held. They are separate from `callTimeout` because the two bound
different questions: `callTimeout` asks how long a server may take to ANSWER,
and a stream is not an answer but a subscription a real client holds for the
life of its process — the interesting event on one is the SECOND message, which
on a Workload API is a ROTATION. The mock STS puts a floor of thirty seconds
under that re-send, so a stream bounded by the ten-second call budget could
never observe one however short the SVID lifetime were set: it would always
report a timeout after one message, which is indistinguishable from a server
that sent one and went quiet. Every answer says which cap stopped it —
`messages`, `timeout`, `size` or `end`.

**A BIDIRECTIONAL STREAM IS WRITTEN TO AND DELIBERATELY LEFT OPEN.** It looks
like a leak and is the only correct thing to do: `AttestAgent` may answer the
params with a CHALLENGE rather than an SVID, so a client that half-closes as
soon as it has written has told the server the conversation is over before
hearing whether it was. A server that ends its own side on seeing that `end`
does so while the reply is still being produced, and the write that follows
lands on a stream nobody is reading — the call completes with status **OK and
no messages**, which reads as a server that accepted an attestation and issued
nothing. `tests/spiffe_protocol.js` asserts a non-empty AttestAgent response
rather than asserting the status alone.

**SERVER VERIFICATION IS REPLACED RATHER THAN RELAXED, and this is the part to
read before changing anything here.** A SPIRE server's certificate carries no
DNS subjectAltName and no CN naming a host — its only subjectAltName is
`URI:spiffe://<trust domain>/spire/server` — so node's ordinary
`checkServerIdentity` CANNOT pass, and the failure it produces
(`ERR_TLS_CERT_ALTNAME_INVALID`) reads as a certificate problem rather than as a
check that was never applicable. The two obvious ways out are both worse:
turning `rejectUnauthorized` off discards the CHAIN check, which is the one that
matters, and `ssl_target_name_override` makes the hostname check pass by lying
about the hostname. So `checkServerIdentity` is replaced with a SPIFFE one in
three explicit modes (`spiffe-id`, `trust-domain`, `none`), and the chain is
verified in ALL of them including the last — that mode turns off the SPIFFE-ID
check and nothing else.

**THE THREE OUTCOMES ARE `POST /ldap/*`'s THREE, and the third matters more
here than anywhere else in this file.** A refusal by this service is a **400**;
a network failure is a **502**, and so is a server that answered and turned out
to be somebody else (flagged `identityMismatch`, because that is a different
fact from "nothing was there" and only one of them is about the network); and
**a gRPC status from the far end is a 200**, with `ok: false` and the code.
`PERMISSION_DENIED` on a method this caller's entity may not use,
`UNAUTHENTICATED` when it presented nothing, `UNIMPLEMENTED` with the reason a
server gives for declining, `INVALID_ARGUMENT` on a JWT-SVID request with no
audience — every one is SPIFFE ANSWERING. SPIRE goes to the trouble of
distinguishing "authenticate" from "you may not"; an api that reported both as
failures would throw that away. `tests/api_spiffe.js` asserts the transport
status on every negative for that reason.

**One trap the load options pay for and one they do not.** `bytes: String`
makes protobufjs hand every `bytes` field back as base64 and accept base64 on
the way in, so nothing here walks a message converting buffers — which is most
of why forty-nine methods share one code path. What it does NOT reach is
protobufjs's built-in well-known types: a `google.protobuf.Struct` decodes with
**camelCase** members in a family that is otherwise entirely snake_case, and a
wrapper (`StringValue` and friends) is a MESSAGE whose bare value serialises to
NOTHING with no throw and no warning — a `ListEntries` filter sent that way
returns every entry and looks like a filter that works until somebody counts.
Both are handled from typed-out tables (`WRAPPED_FIELDS`, `STRUCT_FIELDS`)
rather than by walking descriptors, because a descriptor's `typeName` is a
RELATIVE protobuf name and resolving one means implementing protobuf's own
name-resolution algorithm. `tests/spiffe_engine.js` reads every `.proto` and
fails if such a field is missing from either table. See `docs/v0.9.5/spiffe.md`.

## The TLS probe: a second raw socket, and the ninth setting

`POST /tls/connect` (`api/tls_probe.js`) opens a TLS — or **mutual** TLS —
connection to a caller-named host and reports both sides of the handshake. It
exists for the PKI page (`client/public/pki.html`, `docs/v0.9.5/pki.md`), and it exists
**because a browser cannot do this and is not close**:

* the **client certificate** is chosen by the browser's own UI from the browser's
  own store, so a page cannot present the certificate it issued thirty seconds
  ago, and cannot choose to present none;
* the **truststore** is the platform's, so "does this chain verify against THIS
  root and no other" — the entire question a private CA raises — is unaskable;
* the negotiated **version, cipher, ALPN protocol and the server's chain** are
  not exposed to script at all;
* and a failed handshake reaches script as a generic network error with the
  **alert discarded**, which is the one informative thing in it.

So the page has no in-browser option for this and never will; `tests/pki_page.js`
asserts the pane contains no radio button, so it cannot be "fixed" by mistake.

**`api/ssrf_guard.js` does not cover it, for the same reason it does not cover
the Kerberos relay**: the guard is installed on the shared axios instance, and
`tls.connect` is a raw socket with no axios in the path and no agent to hook. So
this is a third enforcement of the same policy, and it reuses the guard's
**decision** (`blockedRangeFor`) rather than its own copy of the ranges. A name
is judged by what it RESOLVES to; a literal is checked directly, because node
never calls a resolver for one.

**Two post-quantum knobs, and they are two because the question is two
questions.** `groups` (OpenSSL's supported-groups list, which node calls
`ecdhCurve`) decides the KEY EXCHANGE, and therefore whether a RECORDING of this
connection survives a quantum computer; `sigalgs` decides what the peer may
authenticate with, and therefore whether it can be IMPERSONATED by one. OpenSSL
3.5 — which is what node 24.22.1 is linked against — offers `X25519MLKEM768`
first and both ends usually take it with nobody asking, so naming it is how a
caller PROVES it rather than assuming it. Neither is checked against a list of
known names: OpenSSL's spelling changes between releases and a hard-coded
allowlist here would refuse a group the linked OpenSSL supports perfectly, so
what is enforced is the shape (colon-separated tokens of a conservative
alphabet, bounded length) and an unknown name fails at the handshake, where
OpenSSL says which one it did not know.

The report keeps the two apart under `postQuantum`, and reads each peer
certificate's signature OID out of the DER — node's own certificate object
carries neither the signature algorithm nor the key algorithm, and
`crypto.X509Certificate` supplies the second. **Node cannot name a hybrid
group**: `getEphemeralKeyInfo()` describes ECDH and DH and returns an empty
object for anything else, which under OpenSSL 3.5 means an ML-KEM hybrid *or* a
resumed session — both readings are reported rather than one being guessed.

**A ninth setting, `tlsAllowedPorts`.** This endpoint is broader than the
Kerberos relay in one specific way, and it is the way that matters: **there is
no payload shape to bound it with**. `/krb5/kdc` can insist the bytes are an
AS-REQ; a ClientHello sent to port 22 is a perfectly well-formed ClientHello, so
"it must look like the protocol" rules nothing out here and the port allowlist
does all of that work. The default is the ports TLS is commonly spoken on (443,
636, 989, 990, 993, 995, 1433, 4443, 5061, 5432, 5671, 6697, 8443, 8843, 9443,
10443, 8883); `"any"` is accepted and is spelled as a word so that enabling it
cannot be a plausible typo. `local.js` and `docker-tests.js` set it, and say why.

The three deadlines are the existing ones and the reasoning transfers unchanged,
**including the one the Kerberos relay learned from a flaky run**: the name
lookup gets `connectionTimeout` of its own, because until a name is an address
neither of the other budgets has started and an unbounded lookup is an unbounded
request. A call is bounded by `connectionTimeout` (resolve) + `connectionTimeout`
(connect) + `callTimeout` (handshake), and `tests/api_tls_probe.js` asserts that
a server which **connects and then says nothing** survives well past the connect
budget and fails only at the call budget — the assertion that fails against an
implementation expressing both with one timer. `maxContentLength` caps the
certificate chain that comes back.

**The handshake is always made with `rejectUnauthorized: false`, and the verdict
is reported rather than enforced.** That looks like the wrong default and is the
only useful one here: the question is what the server presents and whether it
verifies against the truststore the caller chose, and aborting on a verification
failure throws away the chain that would explain it. Node computes
`socket.authorized` and `socket.authorizationError` either way, so nothing is
lost by not aborting — the caller gets the certificate, the alert AND the
verdict, and the response says `authorized: false` in as many words. Note also
that supplying trust anchors does **not** quietly add the platform roots: a
chain that verifies for a reason the caller did not ask about is not an answer.

**A COMPLETED HANDSHAKE IS NOT AN ACCEPTED CLIENT CERTIFICATE, and this is the
sharpest thing in the file.** Under TLS 1.2 a server refuses a client
certificate during the handshake. Under TLS 1.3 the client sends its Certificate
and Finished LAST — the handshake is complete from its point of view the instant
it has written them — and the server's verdict arrives afterwards, either as a
post-handshake alert or as a bare **hang-up** (which is what node's own TLS
server does when `rejectUnauthorized` refuses one: the socket closes with no
alert at all). An implementation that resolves on `secureConnect` therefore
reports a happy mutual-authentication connection to a server that rejected the
certificate a millisecond later, and answers "client authentication not
required" for every TLS 1.3 server on earth. The socket is read for
`POST_HANDSHAKE_GRACE_MS` (750 ms) after the handshake; an alert, a close or the
server's first bytes all end the wait. `handshakeUsable()` is what every verdict
is computed from, and it is not `connected`.

**A client certificate is sent with its CHAIN, and the failure when it is not
looks like something else entirely.** A server verifying a client certificate
builds a path from what the client SENT to an anchor it holds, so a leaf issued
by an intermediate and presented alone is unverifiable to a server holding only
the root — and node's TLS server answers that by **resetting the connection with
no alert**, which reads as "the server refused my certificate" when what it
could not do was find the issuer. `connectOptions.cert` takes concatenated PEM;
the page sends the leaf and its intermediates (not the root, which a server that
does not already hold it will not trust because we sent it). Found by driving
the page end to end against a real server, and asserted from both sides in
`tests/api_tls_probe.js`.

Related, and the reason it went unnoticed for an afternoon: **`usable` is
computed here, once, and every caller reads it.** "Did this connection work" is
not `connected` — see the paragraph above — and a caller left to re-derive it
gets the TLS 1.3 case wrong, which is exactly what the page did.

**Whether a server REQUIRES a client certificate cannot be read off a node TLS
socket** — there is no event, no property, and the CertificateRequest is consumed
inside OpenSSL — so `mutualAuthProbe` measures it: one handshake with the
certificate, one without, reported side by side, with five verdicts (`required`,
`not-required`, `certificate-rejected`, `required-and-rejected`, `unknown`). The
fourth is the case an operator hits most and the one a single connection cannot
tell from the first.

**An optional `httpRequest: {path}` asks the far end what IT saw**, and it is
the only part of this endpoint that is not about the handshake. Everything above
is *this end's* account, and this end already knows what it sent; which chain the
server built, which anchor it verified against and whether it accepted the
certificate at all exist only over there — and under TLS 1.3 the client has not
been told by the time its handshake completes. So after the handshake one **GET**
is written on the **same socket** (a second connection is a different connection
and proves nothing about this one) and the response is reported verbatim as
`result.httpResponse`. What bounds it needs no setting of its own, for the reason
`POST /krb5/spnego` needs none: the method is GET, every header is built here,
and the path is the only thing a caller contributes — one carrying CR, LF or
whitespace is refused as `ETLSBADHTTPPATH` rather than escaped, because escaping
means deciding which of two things the caller meant. `Connection: close` makes
the end of the response an event rather than a guess; `maxContentLength` caps it;
`HTTP_RESPONSE_GRACE_MS` (2000 ms, restarted per chunk) bounds a server that
answers and then holds the socket open.

Two things in that reader are byte-level and both were found rather than
anticipated. **A chunked body is de-framed in BYTES** — node's own server answers
chunked whenever it does not know the length, so this is the common path, and a
decoder working on a JavaScript *string* walks off the end of a chunk at the
first multi-byte character, producing valid JSON followed by a fragment of
hexadecimal. And **a FIN with no bytes behind it is the hang-up**: `'end'` fires
before `'close'`, so recording the peer's close only in the `'close'` handler
leaves `usable` true for a server that answered nothing — exactly the TLS 1.3
rejection two paragraphs up. Both are asserted, and mutation-tested, in
`tests/api_tls_probe.js`.

`GET /tls/limits` publishes the ports, the budgets, the caps and the platform
root count — plus `httpRequestAvailable`, so a page can tell an older api from a
server that said nothing — so the page can say what this service will do before a
call fails rather than reporting its own limits as somebody else's fault. And **the
no-response branch must answer**, as everywhere else here: a refusal by policy is
a 400, a network failure is a 502, and a failed HANDSHAKE is neither — it
resolves with a report, because the alert is the answer. See `docs/v0.9.5/pki.md`.

## Smart cards: a reader on THIS machine, off by default

`POST /smartcard/transmit` and `GET /smartcard/readers`
(`api/smartcard_reader.js`) reach a card in a PC/SC reader on the machine
the api runs on. There is no address to police, so the address policy has
nothing to say, and the thing to guard is the CARD: any APDU the caller
sends reaches it, and a handful of wrong-PIN VERIFYs blocks a PIN while
PIV and OpenPGP both have reset and terminate commands. So the relay
answers 403 unless the env file sets **`smartcardReaderEnabled: true`**,
and all four `api/env/*.js` ship it `false`. A transmit is a sequence of
up to 16 APDUs on one connection (exclusive when there is more than one),
with GET RESPONSE and the 6Cxx retry; see `docs/v0.9.5/smartcard.md`.
`POST /otp/verify` (`api/otp_verify.js`) is an ordinary outbound call on
the shared agents, sent as the HTTP GET Validation Protocol 2.0 specifies.

## SAML signing: the same module the browser uses, staged in

`POST /samlsign` signs an AuthnRequest or a LogoutRequest for whichever binding
the caller asked for — the redirect binding's detached signature over the query
string, or the POST binding's enveloped XML-DSIG. Both are
**`common/xmldsig.js`** since 2026-08-24, staged into this directory by
`api/Dockerfile` exactly the way `common/data.js` is, and needing the two DOM
constructors that `@xmldom/xmldom` supplies (`server.js` sets them on `global`
once, near the signing code).

**It was the `xml-crypto` package, and dropping it removed this application's
THIRD implementation of XML Signature.** The browser had two of its own — the
shared module, and a full private copy of the canonicalizer inside
`client/src/saml_request.js` — so the same AuthnRequest could be signed by any
of three readings of Canonical XML depending on which button was pressed. A
canonicalizer is a reading of a specification, and the failure mode when two
readings disagree is an identity provider answering *invalid signature* and
nothing else. `xml-crypto` is gone from `api/package.json`; it stays in
`tests/package.json`, where being a **different** implementation is the whole
point of it.

Two things about the change are worth keeping:

* **The redirect binding now signs with the digest its own `SigAlg` names.** It
  was `crypto.createSign('RSA-SHA256')` regardless, so a request that declared
  `…#rsa-sha512` was signed with SHA-256 and said otherwise in the query string
  it sent. Nothing local catches that — the only symptom is at the identity
  provider. `tests/xmlsec_interop.js` now signs each of the four SigAlgs and
  has node's OpenSSL verify under the named digest AND refuse under a different
  one, so the assertion cannot go vacuous.
* **`signXmlEnveloped()` lost its `rootLocalName` argument** and gained the
  `sigAlg` the caller sent. The old one needed the root's name to build an
  XPath; `signEnveloped()` finds the root's `ID` attribute itself, and its
  defaults — the enveloped-signature + exclusive-C14N transform pair, X509Data
  KeyInfo, the `<Signature>` placed directly after `<Issuer>` — ARE the SAML
  profile, because that is what the function was written for.

A local run outside Docker needs `cp common/xmldsig.js api/xmldsig.js`, the
same as `api/data.js`; `clean-artifacts.sh` lists both.

## The artifact back-channel answers TWO protocol versions

`POST /samlartifactctx` stashes what will be needed to resolve an artifact later
— the resolution URL, the SP key pair, the signature algorithm and any
WS-Addressing headers — and hands back the `art:<id>` handle the browser carries
to the identity provider. Since 2026-08-25 it also takes `samlVersion`, and the
difference it selects is not cosmetic:

| | SAML 2.0 | SAML 1.1 |
|---|---|---|
| the endpoint is | an Artifact Resolution Service | a **SAML responder** (`saml-bindings-1.1` section 3.1) |
| the message is | `<samlp:ArtifactResolve>` | `<samlp:Request>` carrying `<AssertionArtifact>` |
| the id attribute is | `ID` | **`RequestID`** |
| `ds:Signature` goes | after `<Issuer>` | **first** — a 1.1 request has no `<Issuer>` at all, and its schema's sequence is `RespondWith*`, `ds:Signature?`, then the query |
| the answer wraps | an `<ArtifactResponse>` around the `<Response>` | the `<Response>` **itself**, built at resolution time so it can carry `InResponseTo` |
| the artifact is | 44 bytes, type `0x0004`, standing for a MESSAGE | 42 bytes, type `0x0001`, standing for an ASSERTION |

`buildArtifactResolveMessage()` is the fork and returns the reference URI with
the message, because `signEnveloped()` searches `ID`, `AssertionID` and `Id` and
finds none of them on a SAML 1.1 request — told nothing, a signer of that shape
INVENTS an id and points the reference at what it invented. It verifies, and it
is not the id a SAML 1.1 responder looks for.

Two further changes came with it, and both are improvements to the 2.0 path as
well:

* **`privateKeyPem` is no longer required.** Neither version requires this
  message be signed, and SAML 1.1 has no request document to sign in the first
  place. The refusal used to make "the service provider generated no key pair"
  fail HERE, in a call whose error text names `privateKeyPem` and nothing else,
  several steps before anything SAML-shaped happens. `resolveArtifact()` signs
  when there is a key and says out loud when there is not.
* **`handleSamlAcs()` reads `TARGET` as well as `RelayState`.** `RelayState` did
  not exist before SAML 2.0; the 1.1 browser profiles round-trip `TARGET`, and
  the binding's guarantee that it comes back byte for byte is the whole of what
  this endpoint needs from it. Reading only `RelayState` made every 1.1 artifact
  resolution fail with *no artifact context*, which reads as an expired stash
  rather than as a parameter this handler never looked at.

`extractResponseFromArtifactResponse()` now selects on either protocol
namespace. Note SAML 1.1's is `urn:oasis:names:tc:SAML:1.0:protocol` and that is
not a typo: the schemas were never renamed between 1.0 and 1.1 — the version
travels in `MajorVersion`/`MinorVersion` attributes instead.

See `docs/v0.9.5/saml11.md`.

## Dependency overrides

`api/package.json` carries one, the version-selective `brace-expansion` pair below. It carried two more until 2026-11-16, `validator` and `js-yaml`, both for `express-swagger-generator@1.1.17` — an unmaintained package the api used once, at startup, to build a Swagger 2.0 document out of the JSDoc in `server.js`. That package is gone: the api serves `common/model/openapi.json`, generated from `models/api/` (see "The API document" below), and its overrides went with it, along with 548 lines of lock.

Two traps when changing them. **npm will not re-resolve an override you edit**: `packages[""]` in this lock records no `overrides` key, so `npm install --package-lock-only` (even with `--force`) reports "up to date" and leaves the old version pinned. Delete the offending `node_modules/<pkg>` entry from `package-lock.json` and install again — npm then re-resolves that one package and honours the override, which is a three-line lock diff rather than a full regeneration. And **the override is version-selective on purpose**: `brace-expansion@1` / `brace-expansion@2` exist in two majors here, so a single unversioned entry makes npm prune one of them.

## The API document, and every route's validator

**What every route accepts and answers is written in `models/api/<family>.tsp`**, compiled into `common/model/openapi.json` by `models/tools/generate.mjs`, and committed. `api/model_validate.js` builds each operation's request validator from that file, and a route opts in by naming its operation:

```js
app.post('/ldap/bind', model.route('ldapBind'), function (req, res) { ... });
```

**A new route gets a model and a `model.route()` in the same commit**, and a recording in `tests/fixtures/api_model/` before its first hand-written check is deleted: `tests/api_model_wire.js` fails on an operation in the document that no fixture replays. `models/CLAUDE.md` has the rules and the five-step switch every family went through; the one to remember here is that **the schema refuses only what no handler could use** (a wrong JSON type, a missing required member) and never the content of a protocol message the api forwards, which is `@passthrough`. Every check about a value — the address policy, a port allow-list, a URL's scheme — stays in the code that makes it and is named in the model with `@checkedInCode`.

**The configuration is held to a model too.** `server.js` checks its `CONFIG_FILE` against `ApiConfig` (`models/config/api_config.tsp`) before anything reads it and refuses to start on a misspelt or mistyped key, naming it. A new setting is a property there first; the outbound-policy ones carry `@outboundPolicy`, and `tests/data_model.js` holds that list to the seventeen this file describes.

**`validateResponses`** (on in `env/docker-tests.js` only) checks every answer against its operation's documented response, logs a mismatch as `MODEL GAP`, and keeps the record at `GET /model/gaps`, which `tests/api_model_gaps.js` reads LAST in the suite. A non-JSON answer has its status checked. The answer itself is never changed.

**`GET /api-docs.json`** is the document, with this build's version and the server this api is reached at (embedded: `uiUrl` + `/api`). **`GET /api-docs`** is Swagger UI over it, which can try an operation, served with its assets from this api's own `node_modules` (`/api-docs/assets/`, static and outside the document) and never from a CDN; every path in it is relative, so it works embedded under `/api`. `swagger-ui-dist` depends on **`@scarf/scarf`, an install-time analytics hook**, which `scarfSettings.enabled: false` in `package.json` and `SCARF_ANALYTICS=false` in the Dockerfile both turn off; keep both. **`GET /api-docs/operations`** is the same document as a page with no script at all.

**A request body that is neither JSON nor a form** (a Security Event Token pushed to the SSF receiver as `application/secevent+jwt`) is validated against the string schema the document gives its media type.

