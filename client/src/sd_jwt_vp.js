// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: sd_jwt_vp.js
//
// ---------------------------------------------------------------------------
// State and mechanics shared by the SD-JWT VC PRESENTATION pages.
//
//   vc-presentation-0.html  choose how the presentation starts
//   vc-presentation-1.html  the Verifier's Authorization Request
//   vc-presentation-2.html  choose what to disclose, build and send it
//   vc-presentation-3.html  what the Verifier decided, and why
//
// The issuance workflow (vc-issuance-*.html) puts a credential in this
// browser's storage; this workflow is the other half — a Verifier asks for part
// of it, and the wallet presents exactly that part and no more.
//
// Two specifications meet here:
//
//   OID4VP 1.0  the protocol: an Authorization Request with response_type
//               vp_token, a DCQL query naming the claims wanted, a nonce, and a
//               response_mode saying how the answer travels back.
//   RFC 9901    the artifact: an SD-JWT+KB, which is the issuer-signed JWT, the
//               Disclosures the holder chose, and a Key Binding JWT signed by
//               the holder key the credential is bound to.
//
// The KB-JWT is what makes a presentation more than a copy of a credential: it
// is signed over THIS request's nonce, addressed to THIS verifier, and carries
// sd_hash — a digest of exactly the bytes being presented — so a presentation
// cannot be replayed, redirected, or edited after the holder signed it.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
// The log level comes from the same configuration the pages use. A consumer
// outside the browser bundles (a node-based test loading this module directly)
// may not have one, so fall back to info rather than failing to load.
var log = bunyan.createLogger({
  name: "sd_jwt_vp",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

var metadataClient = require("./metadata_client");
// Digests by crypto_provider.js (#463): pure JS, on every deployment.
var provider = require("./crypto_provider");
var jws = require("./jws");
var sdJwtVc = require("./sd_jwt_vc");
var vpProtocols = require("./vp_protocols");
var mdoc = require("./mdoc");
// The JWS a holder key signs with (#475): not always ES256 any more, since
// the holder key is whatever kind the issuer accepted.
var vcFormats = require("./vc_formats");
// W3C VC-JOSE-COSE presentations (#477).
var vcJoseCose = require("./vc_jose_cose");
var bytes = require("./crypto_bytes");
// JPT and SD-CWT presentations (#478).
var jwpLib = require("./jwp");
var sdCwt = require("./sd_cwt");
// AnonCreds presentations (#479).
var anoncredsWallet = require("./anoncreds_wallet");
// Predicate queries: Presentation Exchange (OpenID4VP drafts) and the
// debugger's DCQL predicate extension (#474).
var vpQuery = require("./vp_query");

var KEYS = {
  // Which way the presentation is being started (see USE_CASES).
  USE_CASE: "sdjwtvp_use_case",
  // The Authorization Request in hand: { params, source, receivedAt, signed,
  // signatureVerdict, requestObject }.
  REQUEST: "sdjwtvp_request",
  // Which Disclosures the holder chose, by their base64url value — not by
  // index, because an index means nothing if the credential in hand changes.
  SELECTED: "sdjwtvp_selected_disclosures",
  // The presentation that was built and sent: { presentation, kbJwt, sdHash,
  // sentAt, responseUri, vpToken, response }.
  PRESENTATION: "sdjwtvp_presentation",
  // What the Verifier answered: the HTTP answer to the response (a real
  // Verifier reports its decision to its operator, not to the wallet), plus
  // the wallet's own re-check.
  RESULT: "sdjwtvp_result",
  // Where this wallet looks for the Verifier's keys when a request is signed.
  // A pre-registered client's key is known out of band; for this workflow that
  // "out of band" is a configurable JWKS URL.
  VERIFIER_JWKS_URL: "sdjwtvp_verifier_jwks_url",
  // Where the verifier's own pages live. Set on step 0, which is also where
  // it is used: it builds the start links. Was read from a bare string literal
  // in vc_presentation_0.js with nothing ever writing it, so the wallet
  // fell through to guessing from the credential issuer.
  VERIFIER_BASE_URL: "sdjwtvp_verifier_base_url",
  // The Verifier's WEBSITE: the page where a person starts a verification,
  // which the three flows on step 0 link to. Any Verifier's, not only this
  // suite's; set on step 0.
  VERIFIER_SITE_URL: "sdjwtvp_verifier_site_url",
  // The protocol (OpenID4VP, HAIP, SIOPv2) and the trust anchor for x509
  // Client Identifiers. Named in vp_protocols.js, which owns them.
  PROTOCOL: vpProtocols.KEYS.PROTOCOL,
  X509_TRUST_ANCHOR: vpProtocols.KEYS.X509_TRUST_ANCHOR,
  SIOP_SUBJECT_SYNTAX: vpProtocols.KEYS.SUBJECT_SYNTAX,
  // Pairwise self-issued subjects: { client_id: private JWK }. KEY MATERIAL,
  // so it is kept only while SIOP_SAVE_PAIRWISE is not "0", and removed the
  // moment it is (the rule every key-pair pane in this tree follows).
  SIOP_PAIRWISE_KEYS: "sdjwtvp_siop_pairwise_keys",
  // "1" to reach the Verifier through the debugger's api (POST
  // /oid4vp/call) rather than straight from the browser, for a Verifier that
  // sends no CORS headers; and "0" to skip TLS certificate checks on that
  // route, as the OAuth pages offer for a self-signed test server.
  VIA_API: "sdjwtvp_via_api",
  API_SSL_VALIDATE: "sdjwtvp_api_ssl_validate",
  SIOP_SAVE_PAIRWISE: "sdjwtvp_siop_save_pairwise"
};

var STEP1_URL = "/vc-presentation-1.html";
var STEP2_URL = "/vc-presentation-2.html";
var STEP3_URL = "/vc-presentation-3.html";

// The Key Binding JWT's media type and the algorithm this wallet signs with.
// ES256 because that is what the holder key generated during issuance is
// (P-256), and what both issuers in this repository advertise.
var KB_TYP = "kb+jwt";
var KB_ALG = "ES256";

// ---------------------------------------------------------------------------
// How the presentation starts.
//
// OID4VP section 3 describes the same-device and cross-device flows, and
// section 5 the two ways the request itself can travel: by value in the query,
// or by reference at a request_uri where it can be SIGNED. They are not
// different protocols — what differs is how the wallet gets the request and how
// much it can prove about who sent it — so the choice is made once, here.
// ---------------------------------------------------------------------------
var USE_CASES = [
  {
    id: "same-device",
    spec: "Same device",
    label: "Request by value",
    title: "A link on the verifier's page opens your wallet",
    summary: "You are on the verifier's web page on this device. Following " +
        "its link hands your wallet the " +
             "whole Authorization Request in the query string.",
    detail: "The client_id uses the redirect_uri prefix, which means the " +
        "request cannot be signed — there is " +
            "no key the wallet could check it against. What binds the " +
                "request to the verifier is that the " +
            "presentation goes back to that same URL and nowhere else.",
    mechanics: "Request by value → wallet consent → vp_token POSTed to " +
        "response_uri (direct_post).",
    available: true
  },
  {
    id: "same-device-signed",
    spec: "Same device",
    label: "Signed request by reference",
    title: "The wallet fetches a signed request",
    summary: "The link carries only client_id and request_uri. Your wallet " +
        "fetches the Request Object from " +
             "there and checks its signature before showing you anything.",
    detail: "A pre-registered client with a known key, so the wallet can " +
        "verify that the request really came " +
            "from the verifier it claims to be, and that nobody altered the " +
                "claims being asked for on the way.",
    mechanics: "request_uri → signed Request Object (RFC 9101) → verify → " +
        "consent → direct_post.",
    available: true
  },
  {
    id: "cross-device",
    spec: "Cross device",
    label: "QR code",
    title: "Scan the verifier's QR code",
    summary: "The verifier shows the request as a QR code on its own screen. " +
        "Your wallet is on another " +
             "device, so nothing can be redirected — it reads the request " +
                 "from the code.",
    detail: "The presentation cannot come back through a redirect either, " +
        "which is exactly why " +
            "response_mode=direct_post exists: the wallet POSTs it straight " +
                "to the verifier.",
    mechanics: "QR code (openid4vp://) → wallet reads the request → " +
        "direct_post.",
    available: true
  }
];

var DEFAULT_USE_CASE = "same-device";

function useCases() {
  log.debug("Entering useCases().");
  log.debug("Leaving useCases().");
  return USE_CASES;
}

function useCaseById(id) {
  log.debug("Entering useCaseById().");
  for (var i = 0; i < USE_CASES.length; i++) {
    if (USE_CASES[i].id === id) {
      log.debug("Leaving useCaseById().");
      return USE_CASES[i];
    }
  }
  log.debug("Leaving useCaseById().");
  return null;
}

function currentUseCase() {
  log.debug("Entering currentUseCase().");
  log.debug("Leaving currentUseCase().");
  return useCaseById(sdJwtVc.get(KEYS.USE_CASE)) ||
                     useCaseById(DEFAULT_USE_CASE);
}

function setUseCase(id) {
  log.debug("Entering setUseCase().");
  var uc = useCaseById(id);
  if (!uc) {
    log.debug("Leaving setUseCase().");
    return null;
  }
  sdJwtVc.set(KEYS.USE_CASE, uc.id);
  if (typeof document !== "undefined" &&
      document.getElementById("vp_use_case_badge")) {
    renderUseCaseBadge();
  }
  log.debug("Leaving setUseCase().");
  return uc;
}

// ---------------------------------------------------------------------------
// The PROTOCOL the request is answered under (vp_protocols.js), orthogonal to
// the flow above except in one place: HAIP 1.0 has no request by value, so
// that flow is unavailable while HAIP is chosen.
// ---------------------------------------------------------------------------
function currentProtocol() {
  log.debug("Entering currentProtocol().");
  log.debug("Leaving currentProtocol().");
  return vpProtocols.protocolById(sdJwtVc.get(vpProtocols.KEYS.PROTOCOL)) ||
         vpProtocols.protocolById(vpProtocols.DEFAULT_PROTOCOL);
}

function setProtocol(id) {
  log.debug("Entering setProtocol(). id=" + id);
  var p = vpProtocols.protocolById(id);
  if (!p) {
    log.debug("Leaving setProtocol(). Unknown.");
    return null;
  }
  sdJwtVc.set(vpProtocols.KEYS.PROTOCOL, p.id);
  if (p.id === vpProtocols.PROTOCOL_HAIP &&
      !useCaseAllowed(currentUseCase(), p)) {
    sdJwtVc.set(KEYS.USE_CASE, "same-device-signed");
  }
  log.debug("Leaving setProtocol().");
  return p;
}

// Whether a flow can be used under a protocol, and if not why.
function useCaseAllowed(uc, protocol) {
  log.debug("Entering useCaseAllowed(). " + (uc && uc.id));
  var ok = !(protocol && protocol.id === vpProtocols.PROTOCOL_HAIP &&
             uc && uc.id === "same-device");
  log.debug("Leaving useCaseAllowed(). " + ok);
  return ok;
}

// The flow's mechanics as THIS presentation runs them. Each use case's text
// names direct_post, the mode it is described with, but the request in hand
// decides: a Verifier asking for direct_post.jwt (HAIP, iya-sts's sign-in)
// had step 3's banner say "→ direct_post" over an answer it had just sent
// encrypted. The mode is the one sent when there is an answer, else the
// request's, and the text is left alone when neither names one.
function mechanicsInHand(uc) {
  log.debug("Entering mechanicsInHand().");
  var text = String(uc.mechanics || "");
  var sent = sdJwtVc.getJson(KEYS.PRESENTATION) || {};
  var request = sdJwtVc.getJson(KEYS.REQUEST) || {};
  var mode = sent.responseMode ||
      ((request.params || {}).response_mode || "");
  if (mode && mode !== "direct_post" && /direct_post/.test(text)) {
    text = text.replace(/direct_post(?!\.jwt|\w)/g, mode);
  }
  log.debug("Leaving mechanicsInHand(). " + (mode || "(as described)"));
  return text;
}

// Which way this presentation is being made, in the step indicator every page
// includes.
function renderUseCaseBadge() {
  log.debug("Entering renderUseCaseBadge().");
  var host = typeof document === "undefined" ?
      null : document.getElementById("vp_steps");
  if (!host) {
    log.debug("Leaving renderUseCaseBadge().");
    return null;
  }
  var uc = currentUseCase();
  var protocol = currentProtocol();
  var existing = document.getElementById("vp_use_case_badge");
  if (existing) existing.parentNode.removeChild(existing);
  var badge = document.createElement("p");
  badge.id = "vp_use_case_badge";
  badge.className = "vc-use-case-badge";
  badge.innerHTML = 'Protocol: <strong>' +
                    metadataClient.escapeHtmlText(protocol.label) +
                    '</strong> &middot; Flow: <strong>' +
                    metadataClient.escapeHtmlText(uc.spec) + ' &middot; ' +
                    metadataClient.escapeHtmlText(uc.label) + '</strong> — ' +
                    metadataClient.escapeHtmlText(mechanicsInHand(uc)) +
                    ' <a href="/vc-presentation-0.html">change</a>';
  host.parentNode.insertBefore(badge, host.nextSibling);
  log.debug("Leaving renderUseCaseBadge().");
  return uc;
}

// ---------------------------------------------------------------------------
// REACHING THE VERIFIER. Every call the wallet makes to a Verifier — the
// Request Object (GET, or POST under request_uri_method=post), its JWKS, and
// every answer posted — goes through here, so the one choice between the two
// routes is made once:
//
//   * straight from the browser (the default, and the only route on a
//     deployment with no api), which needs the Verifier to send CORS headers;
//   * through the debugger's api (POST /oid4vp/call), which no browser policy
//     applies to, so any compliant Verifier can be used, CORS or not.
//
// Either way the answer comes back as { ok, status, text(), json() }, the
// Response methods the pages already use, so a caller cannot tell the routes
// apart and does not branch on them.
// ---------------------------------------------------------------------------
function apiBase() {
  log.debug("Entering apiBase().");
  var url = "";
  try {
    url = String(require(process.env.CONFIG_FILE).apiUrl || "");
  } catch (e) {
    url = "";
  }
  log.debug("Leaving apiBase(). " + url);
  return url.replace(/\/+$/, "");
}

function viaApi() {
  log.debug("Entering viaApi().");
  var on = sdJwtVc.get(KEYS.VIA_API) === "1" && !!apiBase() &&
    backendAvailable();
  log.debug("Leaving viaApi(). " + on);
  return on;
}

function verifierFetch(url, init) {
  log.debug("Entering verifierFetch(). " + url + (viaApi() ? " (api)" : ""));
  var options = init || {};
  if (!viaApi()) {
    log.debug("Leaving verifierFetch(). Direct.");
    return fetch(url, options);
  }
  var headers = {};
  Object.keys(options.headers || {}).forEach(function (k) {
    headers[k] = options.headers[k];
  });
  log.debug("Leaving verifierFetch(). Through the api.");
  return fetch(apiBase() + "/oid4vp/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      url: url,
      method: options.method || "GET",
      headers: headers,
      body: options.body || "",
      sslValidate: sdJwtVc.get(KEYS.API_SSL_VALIDATE) !== "0"
    })
  }).then(function (r) {
    return r.json().catch(function () {
      return { error: "the api answered HTTP " + r.status + " with no JSON" };
    }).then(function (answer) {
      if (!r.ok) {
        // 400: the api refused to send it; 502: the Verifier did not answer.
        // Neither is something the Verifier said, so it is thrown, the way a
        // direct fetch throws when nothing comes back.
        throw new Error("the debugger's api " + (r.status === 400 ?
          "refused the call: " : "could not reach the Verifier: ") +
          (answer.error || ("HTTP " + r.status)));
      }
      var text = String(answer.body || "");
      return {
        ok: !!answer.ok,
        status: answer.status,
        headers: answer.headers || {},
        viaApi: true,
        text: function () {
          return Promise.resolve(text);
        },
        json: function () {
          return Promise.resolve().then(function () {
            return JSON.parse(text);
          });
        }
      };
    });
  });
}

// Whether this deployment has an api that offers the route at all. A static
// build says it has none (backendAvailable: false), and is not asked: its
// apiUrl is the site itself, which answers /oid4vp/limits with a 404 that
// the browser logs as an error on every VC Presentation page.
function backendAvailable() {
  log.debug("Entering backendAvailable().");
  var available = true;
  try {
    available = require(process.env.CONFIG_FILE).backendAvailable !== false;
  } catch (e) {
    available = true;
  }
  log.debug("Leaving backendAvailable(). " + available);
  return available;
}

function apiRouteAvailable() {
  log.debug("Entering apiRouteAvailable().");
  if (!apiBase()) {
    log.debug("Leaving apiRouteAvailable(). No api configured.");
    return Promise.resolve(false);
  }
  if (!backendAvailable()) {
    log.debug("Leaving apiRouteAvailable(). A static build has no api.");
    return Promise.resolve(false);
  }
  log.debug("Leaving apiRouteAvailable().");
  return fetch(apiBase() + "/oid4vp/limits").then(function (r) {
    return r.ok;
  }).catch(function () {
    return false;
  });
}

// --- the request in hand ----------------------------------------------------
function storeRequest(record) {
  log.debug("Entering storeRequest().");
  sdJwtVc.setJson(KEYS.REQUEST, record);
  log.debug("Leaving storeRequest().");
}
function storedRequest() {
  log.debug("Entering storedRequest().");
  log.debug("Leaving storedRequest().");
  return sdJwtVc.getJson(KEYS.REQUEST);
}
function forgetRequest() {
  log.debug("Entering forgetRequest().");
  sdJwtVc.remove(KEYS.REQUEST);
  sdJwtVc.remove(KEYS.SELECTED);
  sdJwtVc.remove(KEYS.PRESENTATION);
  sdJwtVc.remove(KEYS.RESULT);
  log.debug("Leaving forgetRequest().");
}

// The Authorization Request parameters OID4VP defines, read out of a query
// string. Everything is a string on the wire; dcql_query and client_metadata
// are JSON-serialized objects (section 5.1), so they are parsed here.
var REQUEST_PARAMS = ["client_id", "response_type", "response_mode",
    "response_uri", "redirect_uri",
                      "nonce", "state", "dcql_query", "client_metadata",
                          "request_uri", "presentation_definition",
                      "request_uri_method", "request", "scope",
                          "transaction_data", "id_token_type"];

function parseRequestQuery(search) {
  log.debug("Entering parseRequestQuery().");
  var params = {};
  var query = String(search || "").replace(/^[?#]/, "");
  if (!query) {
    log.debug("Leaving parseRequestQuery(). Nothing to parse.");
    return params;
  }
  query.split("&").forEach(function (pair) {
    if (!pair) return;
    var eq = pair.indexOf("=");
    var name = decodeURIComponent(eq < 0 ? pair : pair.slice(0, eq));
    var value = eq < 0 ? "" : decodeURIComponent(pair.slice(eq +
        1).replace(/\+/g, " "));
    if (REQUEST_PARAMS.indexOf(name) === -1) return;
    params[name] = value;
  });
  log.debug("Leaving parseRequestQuery(). " + Object.keys(params).length +
            " known parameter(s).");
  return params;
}

// A request can also arrive as the openid4vp:// URI a QR code carries, or as a
// whole URL. Both end in a query string, which is the part that matters.
function parseRequestUri(text) {
  log.debug("Entering parseRequestUri().");
  var raw = String(text || "").trim();
  var q = raw.indexOf("?");
  var params = parseRequestQuery(q >= 0 ? raw.slice(q + 1) : raw);
  log.debug("Leaving parseRequestUri().");
  return params;
}

// The JSON-valued parameters, parsed. Kept separate from parseRequestQuery so a
// malformed one is reported rather than throwing while the request is read.
function requestObjectValue(params, name) {
  log.debug("Entering requestObjectValue().");
  var raw = params && params[name];
  if (!raw) {
    log.debug("Leaving requestObjectValue().");
    return null;
  }
  if (typeof raw === "object") {
    log.debug("Leaving requestObjectValue().");
    return raw;
  }
  try {
    log.debug("Leaving requestObjectValue().");
    return JSON.parse(raw);
  } catch (e) {
    log.error("the " + name + " parameter is not JSON: " + e.message);
    log.debug("Leaving requestObjectValue().");
    return null;
  }
  log.debug("Leaving requestObjectValue().");
}

// ---------------------------------------------------------------------------
// The DCQL query (OID4VP section 6).
//
// One entry per credential the verifier wants, each naming a format, the
// metadata it must match (for SD-JWT VC, the vct), and — the part that makes
// this a selective-disclosure request — the claim paths it is asking for.
// ---------------------------------------------------------------------------
function dcqlCredentialQueries(dcql) {
  log.debug("Entering dcqlCredentialQueries().");
  var list = (dcql && dcql.credentials) || [];
  log.debug("Leaving dcqlCredentialQueries().");
  return Object.prototype.toString.call(list) === "[object Array]" ? list : [];
}

// The claim paths one credential query asks for, as dotted strings — the shape
// the rest of the workflow compares against a Disclosure's claim name.
function dcqlClaimPaths(credentialQuery) {
  log.debug("Entering dcqlClaimPaths().");
  var claims = (credentialQuery && credentialQuery.claims) || [];
  var out = [];
  if (Object.prototype.toString.call(claims) === "[object Array]") {
    claims.forEach(function (claim) {
      var path = claim && claim.path;
      if (Object.prototype.toString.call(path) === "[object Array]") out.push(
          path.join("."));
      else if (path) out.push(String(path));
    });
  }
  log.debug("Leaving dcqlClaimPaths(). " + out.length + " path(s).");
  return out;
}

// The claim a DCQL path refers to, named the way the WALLET holds it.
//
// The same claim is addressed differently in the two formats, because the two
// keep their claims in different places: an SD-JWT VC at the top level of the
// payload (["given_name"]), a W3C VC under credentialSubject
// (["credentialSubject","given_name"]). The wallet's own claim map is flat in
// both cases, so a jwt_vc_json path has its container stripped before anything
// is compared against it.
//
// Skipping this does not fail loudly, which is why it is worth a function: the
// comparison simply never matches, and every requested claim is then reported
// as WITHHELD even though all of them were sent. That is a lie in the
// reassuring direction for the verifier and the alarming direction for the
// holder.
function claimNameForPath(path, format) {
  log.debug("Entering claimNameForPath().");
  var parts = String(path || "").split(".");
  // Both W3C formats keep their claims under credentialSubject. ldp_vc was
  // missing here, so step 1 reported every requested ldp_vc claim as "not in
  // the credential you hold" while the presentation itself was fine.
  if ((format === sdJwtVc.FORMAT_JWT_VC_JSON ||
       format === sdJwtVc.FORMAT_LDP_VC || sdJwtVc.isJoseCose(format)) &&
      parts.length > 1 &&
      parts[0] === "credentialSubject") {
    parts = parts.slice(1);
  }
  // An mdoc claim is [namespace, element], and the namespace has dots of
  // its own (org.iso.18013.5.1), so the dotted form cannot be split on its
  // first one: the element is the LAST segment. ISO/IEC 18013-5 element
  // identifiers are snake_case and carry no dot.
  if ((format === sdJwtVc.FORMAT_MSO_MDOC ||
       format === sdJwtVc.FORMAT_SD_CWT) && parts.length > 1) {
    parts = parts.slice(-1);
  }
  log.debug("Leaving claimNameForPath().");
  return parts.join(".");
}

// Every claim the whole query asks for, named as the wallet holds them.
function requestedClaims(dcql) {
  log.debug("Entering requestedClaims().");
  var out = [];
  dcqlCredentialQueries(dcql).forEach(function (q) {
    dcqlClaimPaths(q).forEach(function (p) {
      var name = claimNameForPath(p, q && q.format);
      if (out.indexOf(name) === -1) out.push(name);
    });
  });
  log.debug("Leaving requestedClaims().");
  return out;
}

function firstCredentialQueryId(dcql) {
  log.debug("Entering firstCredentialQueryId().");
  var queries = dcqlCredentialQueries(dcql);
  log.debug("Leaving firstCredentialQueryId().");
  return (queries[0] && queries[0].id) || "";
}

// The credential FORMAT this verifier asked for.
//
// It is not the same question as "what format is the credential in hand", and
// conflating the two is silently wrong in one direction: the wallet builds a
// presentation in whatever shape it happens to hold, the verifier parses it in
// whatever shape it asked for, and when they differ the refusal names the
// symptom rather than the cause — a dc+sd-jwt verifier splits an ldp_vc JSON
// object on "~", finds one part, and reports a malformed presentation.
//
// Empty when the query does not say. DCQL makes `format` required, but a wallet
// that treated "absent" as "whatever I hold" would be back to the same bug, so
// callers are left to decide rather than being handed a default here.
function firstCredentialQueryFormat(dcql) {
  log.debug("Entering firstCredentialQueryFormat().");
  var queries = dcqlCredentialQueries(dcql);
  log.debug("Leaving firstCredentialQueryFormat().");
  return (queries[0] && queries[0].format) || "";
}

// Whether the verifier insists on a Key Binding JWT. The default is true
// (section 6.1): a presentation without holder binding is the exception, and
// the wallet should not guess it is allowed.
function requiresKeyBinding(credentialQuery) {
  log.debug("Entering requiresKeyBinding().");
  if (!credentialQuery) {
    log.debug("Leaving requiresKeyBinding().");
    return true;
  }
  log.debug("Leaving requiresKeyBinding().");
  return credentialQuery.require_cryptographic_holder_binding !== false;
}

// ---------------------------------------------------------------------------
// The query, in either language (vp_query.js): DCQL, OpenID4VP 1.0's, with
// the debugger's predicate extension when a credential query marks it
// critical; or a DIF Presentation Exchange presentation_definition, which
// the OpenID4VP DRAFTS carried and 1.0 removed.
// ---------------------------------------------------------------------------
function requestQuery(request) {
  log.debug("Entering requestQuery().");
  var params = (request && request.params) || {};
  var dcql = (request && request.dcql) ||
    requestObjectValue(params, "dcql_query");
  var pd = (request && request.presentationDefinition) ||
    requestObjectValue(params, "presentation_definition");
  log.debug("Leaving requestQuery().");
  return vpQuery.normalise({ dcql_query: dcql || undefined,
                             presentation_definition: pd || undefined });
}

// A claim lookup over a parsed held credential, for vp_query.js planFor():
// the path walked through the payload and the claims, then — as the rest
// of this workflow names claims — by claimNameForPath() in the flat map.
function heldLookup(parsed) {
  log.debug("Entering heldLookup().");
  if (!parsed) {
    log.debug("Leaving heldLookup(). Nothing held.");
    return function () {
      return { found: false };
    };
  }
  if (parsed.format === sdJwtVc.FORMAT_ANONCREDS && parsed.anoncreds) {
    log.debug("Leaving heldLookup(). AnonCreds.");
    return anoncredsWallet.claimLookup(parsed.anoncreds);
  }
  var flat = parsed.claims || {};
  var view = Object.assign({}, parsed.payload || {}, flat);
  if (parsed.document) view = Object.assign({}, parsed.document, view);
  log.debug("Leaving heldLookup().");
  return function (path) {
    var segs = [].concat(path || []);
    var hits = vpQuery.selectAll(view, segs);
    if (hits.length) return { found: true, value: hits[0] };
    var name = claimNameForPath(segs.join("."), parsed.format);
    if (Object.prototype.hasOwnProperty.call(flat, name)) {
      return { found: true, value: flat[name] };
    }
    var last = vpQuery.attributeOf(segs);
    return Object.prototype.hasOwnProperty.call(flat, last) ?
      { found: true, value: flat[last] } : { found: false };
  };
}

// The workflow's claim name for a query path (DCQL, or the PE path that
// matched): claimNameForPath() of its string segments. An AnonCreds
// attribute is flat, so it is the last segment.
function claimNameOf(path, format) {
  log.debug("Entering claimNameOf().");
  var segs = (path || []).filter(function (x) {
    return typeof x === "string";
  });
  if (format === sdJwtVc.FORMAT_ANONCREDS) {
    log.debug("Leaving claimNameOf(). AnonCreds.");
    return segs[segs.length - 1] || "";
  }
  log.debug("Leaving claimNameOf().");
  return claimNameForPath(segs.join("."), format);
}

// The plan for the credential in hand against the request: { model, item,
// plan, blocking: [text] }. The wallet holds ONE credential, so it answers
// one query item: DCQL's first credential query (as everywhere in this
// workflow), or the first Input Descriptor the credential can answer.
// opts: { allowPreferredDisclosure }.
function planForRequest(request, parsed, opts) {
  log.debug("Entering planForRequest().");
  var model = requestQuery(request);
  if (!model.items.length) {
    log.debug("Leaving planForRequest(). No query.");
    return { model: model, item: null, plan: null,
             blocking: model.language ? model.errors.slice() : [] };
  }
  var held = { format: parsed ? parsed.format : "",
               lookup: heldLookup(parsed),
               w3c: !!(parsed && parsed.anoncreds && parsed.anoncreds.w3c),
               ids: parsed && parsed.anoncreds ? {
                 schema_id: parsed.anoncreds.schemaId,
                 cred_def_id: parsed.anoncreds.credDefId,
                 issuer_id: (parsed.anoncreds.credentialDefinition || {})
                   .issuerId } : null };
  var candidates = model.language === "dcql" ? [model.items[0]] :
    model.items;
  var plans = candidates.map(function (item) {
    return { item: item, plan: vpQuery.planFor(model, item, held, opts) };
  });
  var chosen = plans.filter(function (x) {
    return x.plan.ok;
  })[0] || plans[0];
  var plan = chosen.plan;
  var rows = (plan.claims && plan.claims.rows) || [];
  plan.disclose = plan.disclose.map(function (n) {
    var row = rows.filter(function (x) {
      return x.attribute === n && x.status === "available";
    })[0];
    return row && parsed ? claimNameOf(row.path, parsed.format) : n;
  });
  // What blocks: everything the plan refuses, except — for a plain DCQL
  // query, no values, no claim_sets and no predicates — a claim this
  // wallet's presence check cannot find, which stays the advisory it has
  // always been (the check is approximate for nested paths).
  var plain = model.language === "dcql" && !chosen.item.claimSets &&
    !chosen.item.predicates.length && !(chosen.item.extension &&
      (chosen.item.extension.refuse || chosen.item.extension.present)) &&
    !chosen.item.claims.some(function (c) {
      return c.values !== undefined;
    });
  var blocking = plain ? [] : plan.refusals.slice();
  log.debug("Leaving planForRequest(). " + blocking.length +
            " blocking.");
  return { model: model, item: chosen.item, plan: plan,
           blocking: blocking, plain: plain };
}

// The answer to a presentation_definition (OpenID4VP drafts): the vp_token
// is the presentation itself and a presentation_submission maps the Input
// Descriptor to it. An AnonCreds presentation in the W3C form is a
// Verifiable Presentation (di_vp) carrying a di_vc.
function peAnswer(model, item, built) {
  log.debug("Entering peAnswer().");
  var element = built.vpElement || built.presentation;
  var entry = { id: item.id, format: built.format, path: "$" };
  if (built.format === sdJwtVc.FORMAT_ANONCREDS) {
    element = JSON.parse(built.presentation);
    if (element && element.type && [].concat(element.type)
        .indexOf("VerifiablePresentation") !== -1) {
      entry.format = "di_vp";
      entry.path_nested = { id: item.id, format: "di_vc",
                            path: "$.verifiableCredential[0]" };
    }
  }
  log.debug("Leaving peAnswer().");
  return { vpToken: element, submission: vpQuery.buildSubmission(
    model.definition.id, [entry]) };
}

// ---------------------------------------------------------------------------
// Building the presentation.
// ---------------------------------------------------------------------------
// The bytes the KB-JWT is signed over: the issuer-signed JWT and the selected
// Disclosures, each followed by a tilde (RFC 9901 section 4.3.1). Note the
// trailing tilde — it is part of what is hashed.
function presentedPrefix(issuerJwt, selectedDisclosures) {
  log.debug("Entering presentedPrefix().");
  log.debug("Leaving presentedPrefix().");
  return [issuerJwt].concat(selectedDisclosures || []).join("~") + "~";
}

// sd_hash: the base64url of the digest of the US-ASCII of those bytes, using
// the same hash the Disclosures use (_sd_alg, default sha-256).
function sdHash(prefix, sdAlg) {
  log.debug("Entering sdHash(). alg=" + (sdAlg || "sha-256"));
  var alg = String(sdAlg || "sha-256").toLowerCase();
  var webcrypto = { "sha-256": "SHA-256", "sha-384": "SHA-384",
      "sha-512": "SHA-512" }[alg];
  if (!webcrypto) {
    log.debug("Leaving sdHash().");
    return Promise.reject(new Error('unsupported _sd_alg "' + sdAlg + '".'));
  }
  var bytes = new Uint8Array(prefix.length);
  for (var i = 0; i < prefix.length; i++) { bytes[i] =
       prefix.charCodeAt(i) & 0xff; }
  log.debug("Leaving sdHash().");
  return Promise.resolve(provider.digest(webcrypto, bytes))
    .then(function (buf) {
      return metadataClient.bytesToB64u(buf);
    });
}

// ---------------------------------------------------------------------------
// transaction_data (OpenID4VP 1.0 section 8.4; Appendix B.3.3.1 for
// SD-JWT VC). A Verifier may attach `transaction_data` — an array of
// base64url JSON objects, each { type, credential_ids, ... } — describing
// what the presentation authorizes. The wallet "MUST include a
// representation or reference to the data in the respective Credential
// presentation"; the SD-JWT VC profile is `transaction_data_hashes` in the
// KB-JWT, each the hash of the base64url STRING as received (NOT decoded
// first), by sha-256 unless the entry listed transaction_data_hashes_alg, in
// which case the KB-JWT names the one it used. This mirrors what
// vp_verifier.js checks on the answer.
// ---------------------------------------------------------------------------
// The digest this wallet computes for each Named Information registry name,
// keyed exactly as the Verifier's own TD_HASHES set.
var TD_HASH_NAMES = { "sha-256": "SHA-256", "sha-384": "SHA-384",
  "sha-512": "SHA-512", "sha3-256": "SHA3-256", "sha3-384": "SHA3-384",
  "sha3-512": "SHA3-512" };
// The wallet's preference when the Verifier offers a choice of algorithms.
var TD_ALG_PREFERENCE = ["sha-256", "sha-384", "sha-512", "sha3-256",
  "sha3-384", "sha3-512"];

function isArray(x) {
  return Object.prototype.toString.call(x) === "[object Array]";
}

// The request's transaction_data strings (base64url) that name `queryId`,
// each with its decoded object { type, credential_ids, ... }. An entry that
// names no queryId applies to every query (there is only one credential
// query in this wallet's requests), so a request with transaction_data and a
// query id of "" still binds.
function transactionDataFor(params, queryId) {
  log.debug("Entering transactionDataFor().");
  var raw = requestObjectValue(params, "transaction_data");
  var list = isArray(raw) ? raw : [];
  var out = [];
  list.forEach(function (str) {
    if (typeof str !== "string" || !str) {
      return;
    }
    var td = null;
    try {
      td = JSON.parse(bytes.b64uToStr(str));
    } catch (e) {
      td = null;
    }
    if (td && isArray(td.credential_ids) &&
        (!queryId || td.credential_ids.indexOf(queryId) !== -1)) {
      out.push({ str: str, td: td });
    }
  });
  log.debug("Leaving transactionDataFor(). " + out.length);
  return out;
}

// The hash algorithm the KB-JWT will name, and whether it must name one at
// all. Appendix B.3.3.1: an entry that listed transaction_data_hashes_alg
// forces the KB-JWT to name the one used and to use one of that entry's; an
// entry that listed none accepts sha-256 only — so if any entry lists none
// the choice is sha-256.
function chooseTransactionDataAlg(entries) {
  log.debug("Entering chooseTransactionDataAlg().");
  var anyWithout = false;
  var offered = [];
  entries.forEach(function (one) {
    var list = isArray(one.td.transaction_data_hashes_alg) ?
        one.td.transaction_data_hashes_alg : null;
    if (list) {
      offered.push(list);
    } else {
      anyWithout = true;
    }
  });
  var candidates = TD_ALG_PREFERENCE.filter(function (a) {
    if (anyWithout && a !== "sha-256") {
      return false;
    }
    return offered.every(function (list) {
      return list.indexOf(a) !== -1;
    });
  });
  var alg = candidates[0] || "sha-256";
  log.debug("Leaving chooseTransactionDataAlg(). " + alg);
  return { alg: alg, includeAlg: offered.length > 0 };
}

// The transaction_data_hashes for `queryId`, with the algorithm name the
// KB-JWT must carry (null when sha-256 is implied). Resolves to null when the
// request carries no transaction_data for this query, so the KB-JWT is left
// exactly as it was.
function transactionDataHashes(params, queryId) {
  log.debug("Entering transactionDataHashes().");
  var entries = transactionDataFor(params || {}, queryId);
  if (!entries.length) {
    log.debug("Leaving transactionDataHashes(). None.");
    return Promise.resolve(null);
  }
  var choice = chooseTransactionDataAlg(entries);
  var hashName = TD_HASH_NAMES[choice.alg];
  if (!hashName) {
    log.debug("Leaving transactionDataHashes(). Unsupported alg.");
    return Promise.reject(new Error("this wallet cannot compute the " +
      'transaction_data hash algorithm "' + choice.alg + '" the Verifier ' +
      "requires (section 8.4)."));
  }
  log.debug("Leaving transactionDataHashes().");
  return Promise.all(entries.map(function (one) {
    // The base64url STRING as received, US-ASCII — NOT the decoded object.
    var b = new Uint8Array(one.str.length);
    for (var i = 0; i < one.str.length; i++) {
      b[i] = one.str.charCodeAt(i) & 0xff;
    }
    return Promise.resolve(provider.digest(hashName, b))
      .then(function (buf) {
        return metadataClient.bytesToB64u(buf);
      });
  })).then(function (hashes) {
    log.debug("Leaving transactionDataHashes(). " + hashes.length);
    return { hashes: hashes, alg: choice.includeAlg ? choice.alg : null,
             entries: entries };
  });
}

// The Key Binding JWT (RFC 9901 section 4.3): typ kb+jwt, and a payload of
// exactly iat, aud, nonce and sd_hash. OID4VP fixes the first two of those: the
// nonce is the request's nonce, and the aud is the verifier's Client
// Identifier.
// The algorithm a holder private JWK signs with: the one it was made for
// when it names one, otherwise its curve's (vc_formats.jwsFor()); `accepted`
// is the Verifier's list when it gave one.
function holderJws(privateJwk, accepted) {
  log.debug("Entering holderJws().");
  var k = privateJwk || {};
  var offered = [].concat(accepted || []);
  if (!offered.length && k.alg) {
    offered = [k.alg];
  }
  var j = vcFormats.jwsFor(vcFormats.publicJwkOf(k), offered);
  log.debug("Leaving holderJws(). " + (j ? j.headerAlg : KB_ALG));
  return j || { algId: KB_ALG, headerAlg: KB_ALG };
}

function signKbJwt(opts) {
  log.debug("Entering signKbJwt(). aud=" + opts.aud);
  var alg = holderJws(opts.holderPrivateJwk, opts.acceptedAlgs);
  var header = { typ: KB_TYP, alg: alg.headerAlg };
  var payload = {
    iat: Math.floor(Date.now() / 1000),
    aud: opts.aud,
    nonce: opts.nonce,
    sd_hash: opts.sdHash
  };
  // transaction_data_hashes (section 8.4, Appendix B.3.3.1): the hashes of
  // the transaction_data strings this presentation authorizes, and the
  // algorithm name when the Verifier offered a choice. Both are extension
  // members of the KB-JWT, placed after sd_hash.
  if (isArray(opts.transactionDataHashes) &&
      opts.transactionDataHashes.length) {
    payload.transaction_data_hashes = opts.transactionDataHashes;
    if (opts.transactionDataHashesAlg) {
      payload.transaction_data_hashes_alg = opts.transactionDataHashesAlg;
    }
  }
  log.debug("Leaving signKbJwt().");
  // VERBATIM header: a Key Binding JWT's `typ` is `kb+jwt` and the SD-JWT VC
  // specification fixes the rest, so the bytes are not this module's to
  // rearrange. jws.js does the signing input and the signature, on its
  // default pure-JS backend (#463, step 2c), so a KB-JWT is made on every
  // deployment, plain HTTP included.
  return jws.signJwsAsync({
    algId: alg.algId,
    protectedHeader: header,
    payload: payload,
    privateKey: { jwk: opts.holderPrivateJwk }
  }).then(function (signed) {
    log.debug("Leaving signKbJwt().");
    return { jwt: signed.serialized, header: header, payload: payload };
  });
}

// The whole presentation: the prefix above with the KB-JWT appended.
function buildPresentation(opts) {
  log.debug("Entering buildPresentation(). " + (opts.selected || []).length +
            " Disclosure(s) selected.");
  var parsed = opts.parsed || sdJwtVc.parseSdJwt(opts.credential);
  var prefix = presentedPrefix(parsed.issuerJwt, opts.selected || []);
  log.debug("Leaving buildPresentation().");
  return sdHash(prefix, (parsed.payload || {})._sd_alg)
    .then(function (hash) {
      if (!opts.keyBinding) {
        // The verifier said a holder proof is not required, so the presentation
        // is the SD-JWT as it stands — including the trailing tilde that says
        // "no KB-JWT here".
        log.debug("Leaving buildPresentation(). No key binding required.");
        return { presentation: prefix, prefix: prefix, sdHash: hash, kb: null };
      }
      // transaction_data (section 8.4): when the request carries any for the
      // credential query being presented, the KB-JWT carries their hashes.
      return transactionDataHashes(opts.params, opts.credentialQueryId)
        .then(function (td) {
          return signKbJwt({
            holderPrivateJwk: opts.holderPrivateJwk,
            acceptedAlgs: opts.acceptedAlgs,
            aud: opts.aud,
            nonce: opts.nonce,
            sdHash: hash,
            transactionDataHashes: td ? td.hashes : null,
            transactionDataHashesAlg: td ? td.alg : null
          });
        }).then(function (kb) {
          log.debug("Leaving buildPresentation(). Signed a KB-JWT.");
          return { presentation: prefix + kb.jwt, prefix: prefix,
                   sdHash: hash, kb: kb };
        });
    });
}

// ---------------------------------------------------------------------------
// Presenting a jwt_vc_json credential.
//
// A W3C VC secured as a JWT cannot be presented the way an SD-JWT is. There are
// no Disclosures to select from and no sd_hash to compute — the credential goes
// whole or not at all. Holder binding is done by wrapping it in a Verifiable
// Presentation JWT signed by the key the credential is bound to, with the
// Verifier's nonce and Client Identifier as claims of that JWT rather than of a
// Key Binding JWT.
//
// So the KB-JWT's job is done here by the VP JWT itself: same questions (is
// this fresh, is it for us, is the presenter the holder), different artefact.
// ---------------------------------------------------------------------------
function signVpJwt(opts) {
  log.debug("Entering signVpJwt(). aud=" + opts.aud);
  var alg = holderJws(opts.holderPrivateJwk, opts.acceptedAlgs);
  var header = { typ: "JWT", alg: alg.headerAlg };
  var payload = {
    iss: opts.holderId || "urn:ietf:params:oauth:jwk-thumbprint:holder",
    aud: opts.aud,
    nonce: opts.nonce,
    iat: Math.floor(Date.now() / 1000),
    vp: {
      "@context": ["https://www.w3.org/2018/credentials/v1"],
      type: ["VerifiablePresentation"],
      verifiableCredential: [opts.credential]
    }
  };
  log.debug("Leaving signVpJwt().");
  // The pure-JS backend (jws.js's default, on crypto_provider.js): it works
  // on every deployment, plain HTTP included, where crypto.subtle does not
  // exist (#463, step 2c).
  return jws.signJwsAsync({
    algId: alg.algId,
    protectedHeader: header,
    payload: payload,
    privateKey: { jwk: opts.holderPrivateJwk }
  }).then(function (signed) {
    log.debug("Leaving signVpJwt().");
    return { jwt: signed.serialized, header: header, payload: payload };
  });
}

// Build whichever presentation the held credential's format calls for. The two
// return the same shape so the pages that display and submit it do not branch:
// `selected` and `sdHash` are simply absent for a VP JWT, because that format
// has nothing to select and nothing to commit to beyond its own signature.
// An mdoc presentation: a DeviceResponse disclosing the selected elements,
// device-signed over OpenID4VP's session transcript (mdoc.js). Its holder
// proof is that device signature, so the shape returned has no KB-JWT.
function buildMdocPresentation(opts) {
  log.debug("Entering buildMdocPresentation().");
  var parsed = opts.parsed && opts.parsed.mdoc ? opts.parsed.mdoc :
      mdoc.parseIssuerSigned(opts.credential);
  log.debug("Leaving buildMdocPresentation().");
  return mdoc.deviceResponse({
    parsed: parsed,
    selected: opts.selected || [],
    devicePrivateJwk: opts.holderPrivateJwk,
    clientId: opts.aud,
    nonce: opts.nonce,
    responseUri: opts.responseUri || "",
    encryptionJwk: opts.encryptionJwk || null
  }).then(function (r) {
    log.debug("Leaving buildMdocPresentation(). " + r.disclosed.length +
              " element(s).");
    return { presentation: r.deviceResponse, prefix: "", sdHash: "",
             kb: null, format: sdJwtVc.FORMAT_MSO_MDOC, mdoc: r };
  });
}

function buildPresentationFor(opts) {
  var format = sdJwtVc.credentialFormat(opts.credential);
  if (format === sdJwtVc.FORMAT_MSO_MDOC) {
    log.debug("Leaving buildPresentationFor(). mso_mdoc.");
    return buildMdocPresentation(opts);
  }
  // vc+jwt and vc+cose go whole, enveloped in a vp+jwt the holder signs
  // with the request's nonce and the Verifier's Client Identifier.
  if (format === sdJwtVc.FORMAT_VC_JWT || format === sdJwtVc.FORMAT_VC_COSE) {
    var alg = holderJws(opts.holderPrivateJwk, opts.acceptedAlgs);
    log.debug("Leaving buildPresentationFor(). " + format + ", enveloped.");
    try {
      var vp = vcJoseCose.presentEnveloped(opts.credential, {
        privateJwk: Object.assign({}, opts.holderPrivateJwk,
                                  { alg: alg.headerAlg }),
        did: opts.holderId || undefined,
        kid: opts.holderId ? opts.holderId + "#0" : undefined
      }, { nonce: opts.nonce, aud: opts.aud });
      return Promise.resolve({ presentation: vp.jwt, prefix: "", sdHash: "",
        kb: null, vp: { jwt: vp.jwt, header: null, payload: vp.claims },
        format: format });
    } catch (e) {
      return Promise.reject(e);
    }
  }
  if (format === sdJwtVc.FORMAT_JPT) {
    log.debug("Leaving buildPresentationFor(). jpt.");
    return presentJpt(opts);
  }
  if (format === sdJwtVc.FORMAT_SD_CWT) {
    log.debug("Leaving buildPresentationFor(). sd-cwt.");
    return presentSdCwt(opts);
  }
  if (format === sdJwtVc.FORMAT_ANONCREDS) {
    log.debug("Leaving buildPresentationFor(). anoncreds.");
    return presentAnoncreds(opts);
  }
  // A W3C vc+sd-jwt is an SD-JWT on the wire: selected Disclosures and a
  // Key Binding JWT, exactly as a dc+sd-jwt.
  if (format !== sdJwtVc.FORMAT_JWT_VC_JSON) {
    log.debug("Leaving buildPresentationFor().");
    return buildPresentation(opts);
  }
  log.debug("Entering buildPresentationFor(). jwt_vc_json — nothing " +
            "to select.");
  log.debug("Leaving buildPresentationFor().");
  return signVpJwt({
    credential: opts.credential,
    holderPrivateJwk: opts.holderPrivateJwk,
    holderId: opts.holderId,
    aud: opts.aud,
    nonce: opts.nonce
  }).then(function (vp) {
    return { presentation: vp.jwt, prefix: "", sdHash: "", kb: null, vp: vp,
             format: sdJwtVc.FORMAT_JWT_VC_JSON };
  });
}

// The issuer's key for a JWP or SD-CWT credential: its kid as a DID URL (or
// a URL), else its iss, through the resolver VC-JOSE-COSE uses.
function issuerKeyFor(kid, iss) {
  log.debug("Entering issuerKeyFor().");
  var vm = vcJoseCose.verificationMethodFor(kid, iss);
  if (!vm) {
    log.debug("Leaving issuerKeyFor(). Nothing to resolve.");
    return Promise.resolve(null);
  }
  log.debug("Leaving issuerKeyFor(). " + vm.slice(0, 60));
  return vcJoseCose.defaultResolveKey()(vm).catch(function (e) {
    log.debug("issuerKeyFor(): " + e.message);
    return null;
  });
}

// A JPT presented (draft-ietf-jose-json-proof-algorithms-15): the selected
// payload slots, a Presentation Header carrying the Verifier's Client
// Identifier as aud and the request's nonce, and the algorithm's proof —
// the holder's signature for SU and MAC, ProofGen for BBS (which needs the
// issuer's public key, resolved from the Issuer Header's kid).
function presentJpt(opts) {
  log.debug("Entering presentJpt().");
  var jwp = jwpLib.parse(opts.credential);
  var h = jwp.issuerHeader.value;
  var header = {};
  if (opts.aud !== undefined) header.aud = opts.aud;
  if (opts.nonce !== undefined) header.nonce = opts.nonce;
  var disclose = (opts.selected || []).map(Number);
  var keyed = h.alg === "BBS" ? issuerKeyFor(h.kid, h.iss) :
    Promise.resolve(null);
  log.debug("Leaving presentJpt().");
  return keyed.then(function (issuerKey) {
    if (h.alg === "BBS" && !issuerKey) {
      throw new Error("a BBS presentation needs the issuer's public key, " +
                      "and the Issuer Header's kid (" + h.kid + ") did not " +
                      "resolve to one.");
    }
    var presented = jwpLib.present(jwp, { disclose: disclose, header: header,
      holderKey: opts.holderPrivateJwk, issuerKey: issuerKey });
    return { presentation: presented, prefix: "", sdHash: "", kb: null,
             vp: null, format: sdJwtVc.FORMAT_JPT };
  });
}

// An SD-CWT presented (draft-ietf-spice-sd-cwt-09 section 8.1): a Key
// Binding Token by the cnf key, carrying the SD-CWT with only the chosen
// disclosures, aud the Verifier's Client Identifier, cnonce the request's
// nonce and iat now. Sent as base64url.
function presentSdCwt(opts) {
  log.debug("Entering presentSdCwt().");
  try {
    var kbt = sdCwt.present(opts.credential, {
      disclose: opts.selected || [], holderKey: opts.holderPrivateJwk,
      aud: opts.aud, cnonce: opts.nonce });
    log.debug("Leaving presentSdCwt().");
    return Promise.resolve({ presentation: bytes.bytesToB64u(kbt),
      prefix: "", sdHash: "", kb: null, vp: null,
      format: sdJwtVc.FORMAT_SD_CWT });
  } catch (e) {
    log.debug("Leaving presentSdCwt(). " + e.message);
    return Promise.reject(e);
  }
}

// An AnonCreds presentation (#479): the selected attributes revealed, under
// this debugger's mapping of the OpenID4VP request (anoncreds_wallet.js),
// with the link secret held as the holder key. Sent as the presentation's
// JSON text.
function presentAnoncreds(opts) {
  log.debug("Entering presentAnoncreds().");
  try {
    var made = anoncredsWallet.present(opts.credential, opts.selected || [],
                                       opts.holderPrivateJwk, opts.nonce,
                                       opts.predicates || []);
    log.debug("Leaving presentAnoncreds().");
    return Promise.resolve({ presentation: JSON.stringify(made.presentation),
      prefix: "", sdHash: "", kb: null, vp: null,
      anoncredsRequest: made.request, format: sdJwtVc.FORMAT_ANONCREDS });
  } catch (e) {
    log.debug("Leaving presentAnoncreds(). " + e.message);
    return Promise.reject(e);
  }
}

// The vp_token: a JSON object keyed by the DCQL credential query id, each value
// an array of presentations (OID4VP section 8.1).
function vpToken(credentialQueryId, presentation) {
  log.debug("Entering vpToken().");
  var token = {};
  token[credentialQueryId || "credential"] = [presentation];
  log.debug("Leaving vpToken().");
  return token;
}

// --- what was presented, read back off the wire -----------------------------
// The claim set a verifier ends up with, computed from the presentation itself
// rather than from what the wallet believes it sent.
function presentedClaims(presentation) {
  log.debug("Entering presentedClaims().");
  if (mdoc.looksLikeDeviceResponse(presentation)) {
    var read = mdoc.readDeviceResponse(presentation);
    log.debug("Leaving presentedClaims(). mso_mdoc.");
    return { parsed: read.parsed, claims: mdoc.claimsOf(read.parsed),
             mdoc: read };
  }
  // A VP JWT carries the credential inside its vp claim, so what reached the
  // Verifier is read from the EMBEDDED credential — reading the outer JWT would
  // report the presentation's own claims (nonce, aud) as if they were the
  // holder's.
  if (sdJwtVc.credentialFormat(presentation) === sdJwtVc.FORMAT_JWT_VC_JSON) {
    var outer = sdJwtVc.parseJwtVc(presentation);
    var embedded = [].concat(((outer.payload || {}).vp ||
        {}).verifiableCredential || [])[0] || "";
    var inner = sdJwtVc.parseCredential(embedded);
    log.debug("Leaving presentedClaims(). jwt_vc_json, " +
              Object.keys(inner.claims).length + " claim(s).");
    return { parsed: inner, claims: inner.claims, outer: outer };
  }
  // An AnonCreds presentation: the raw values it reveals.
  if (anoncredsWallet.looksLikePresentation(presentation)) {
    var ap = JSON.parse(presentation);
    var aclaims = anoncredsWallet.revealedClaims(ap, null);
    log.debug("Leaving presentedClaims(). anoncreds.");
    return { parsed: { format: sdJwtVc.FORMAT_ANONCREDS,
                       disclosures: Object.keys(aclaims) },
             claims: aclaims, anoncreds: ap };
  }
  // A presented JPT: the claims of the disclosed slots.
  if (jwpLib.looksLikeJwp(presentation)) {
    var jp = jwpLib.parse(presentation);
    var jclaims = {};
    try {
      jclaims = jwpLib.claimsOf(jp);
    } catch (e) {
      log.debug("presentedClaims(): " + e.message);
    }
    log.debug("Leaving presentedClaims(). jpt.");
    return { parsed: { format: sdJwtVc.FORMAT_JPT, jwp: jp,
                       disclosures: Object.keys(jclaims) },
             claims: jclaims, jpt: jp };
  }
  // A KBT around an SD-CWT: the claims its disclosures restore.
  if (String(presentation).indexOf(".") === -1 &&
      sdCwt.looksLikeSdCwt(presentation)) {
    var kv = sdCwt.verify(presentation, {});
    var plain = sdCwt.toPlainClaims(kv.claims || new Map());
    ["iss", "sub", "aud", "exp", "nbf", "iat", "cti", "cnf",
     "cnonce"].forEach(function (k) {
      delete plain[k];
    });
    log.debug("Leaving presentedClaims(). sd-cwt.");
    return { parsed: { format: sdJwtVc.FORMAT_SD_CWT,
                       disclosures: kv.disclosed || [] },
             claims: plain, sdCwt: kv };
  }
  // A vp+jwt enveloping a VC-JOSE-COSE credential: read the credential out
  // of the envelope, as the Verifier will.
  var vpInfo = vcJoseCose.detect(presentation);
  if (vpInfo && vpInfo.kind === "vp") {
    var vpParsed = vcJoseCose.parse(presentation);
    var env = [].concat((vpParsed.document || {}).verifiableCredential ||
                        [])[0];
    var innerSecured = vcJoseCose.unenvelope(env).secured;
    var innerParsed = sdJwtVc.parseCredential(innerSecured instanceof
      Uint8Array ? bytes.bytesToB64u(innerSecured) : innerSecured);
    log.debug("Leaving presentedClaims(). " + innerParsed.format +
              ", enveloped.");
    return { parsed: innerParsed, claims: innerParsed.claims,
             outer: vpParsed };
  }
  // A W3C vc+sd-jwt presentation reads with every Disclosure that went.
  if (sdJwtVc.credentialFormat(presentation) === sdJwtVc.FORMAT_VC_SD_JWT) {
    var w3c = sdJwtVc.parseCredential(presentation);
    log.debug("Leaving presentedClaims(). vc+sd-jwt.");
    return { parsed: w3c, claims: w3c.claims };
  }
  var parsed = sdJwtVc.parseSdJwt(presentation);
  var claims = sdJwtVc.disclosedClaims(parsed);
  delete claims.cnf;
  log.debug("Leaving presentedClaims(). " + Object.keys(claims).length +
            " claim(s).");
  return { parsed: parsed, claims: claims };
}

module.exports = {
  KEYS: KEYS,
  STEP1_URL: STEP1_URL,
  STEP2_URL: STEP2_URL,
  STEP3_URL: STEP3_URL,
  KB_TYP: KB_TYP,
  KB_ALG: KB_ALG,
  USE_CASES: USE_CASES,
  DEFAULT_USE_CASE: DEFAULT_USE_CASE,
  useCases: useCases,
  useCaseById: useCaseById,
  currentUseCase: currentUseCase,
  setUseCase: setUseCase,
  currentProtocol: currentProtocol,
  setProtocol: setProtocol,
  useCaseAllowed: useCaseAllowed,
  renderUseCaseBadge: renderUseCaseBadge,
  mechanicsInHand: mechanicsInHand,
  apiBase: apiBase,
  viaApi: viaApi,
  verifierFetch: verifierFetch,
  issuerKeyFor: issuerKeyFor,
  apiRouteAvailable: apiRouteAvailable,
  storeRequest: storeRequest,
  storedRequest: storedRequest,
  forgetRequest: forgetRequest,
  REQUEST_PARAMS: REQUEST_PARAMS,
  parseRequestQuery: parseRequestQuery,
  parseRequestUri: parseRequestUri,
  requestObjectValue: requestObjectValue,
  dcqlCredentialQueries: dcqlCredentialQueries,
  dcqlClaimPaths: dcqlClaimPaths,
  requestedClaims: requestedClaims,
  claimNameForPath: claimNameForPath,
  firstCredentialQueryId: firstCredentialQueryId,
  firstCredentialQueryFormat: firstCredentialQueryFormat,
  requiresKeyBinding: requiresKeyBinding,
  presentedPrefix: presentedPrefix,
  sdHash: sdHash,
  transactionDataFor: transactionDataFor,
  transactionDataHashes: transactionDataHashes,
  signKbJwt: signKbJwt,
  holderJws: holderJws,
  buildPresentation: buildPresentation,
  buildPresentationFor: buildPresentationFor,
  buildMdocPresentation: buildMdocPresentation,
  signVpJwt: signVpJwt,
  vpToken: vpToken,
  presentedClaims: presentedClaims,
  requestQuery: requestQuery,
  heldLookup: heldLookup,
  planForRequest: planForRequest,
  peAnswer: peAnswer
};
