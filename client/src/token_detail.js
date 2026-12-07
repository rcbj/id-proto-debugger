// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: token_detail.js
// Author: Robert C. Broeckelmann Jr.
// Date: 05/28/2020
// Notes:
//
// Node modules are needed to be able to read the JWT tokens.
//
var appconfig = require(process.env.CONFIG_FILE);
var bunyan = require("bunyan");
var $ = require("jquery");
// The JWS verification on this page used to be three functions here —
// verifyHMAC, verifyX509, verifyJWKS — and the SAME three, under the same
// names, in jwt_tools.js, whose copy carried a comment saying it "mirrors"
// this one. Both were RSA-only for the certificate and JWKS cases, so a
// token this application had just signed with ES256 could not be verified by
// either page. It is one module now, checked in node against OpenSSL and
// `jsonwebtoken` by tests/jws_engine.js.
var jwsLib = require("./jws");
// Digests by crypto_provider.js (#463): pure JS, on every deployment.
var provider = require("./crypto_provider");
var sha3 = require("@noble/hashes/sha3");
var jose = require("./jose_jwe");
var rfc9068 = require("./rfc9068");
// DOMParser is the browser-native global here (token_detail runs only in the
// browser). Do not bundle an xmldom implementation: besides being redundant,
// strict parsers throw on the non-XML body returned when /claimdescription is
// absent (e.g. the static site), which would break JWT payload rendering. The
// native parser is lenient and simply yields no <record> elements in that case.
var log = bunyan.createLogger({ name: 'token_detail',
                                level: appconfig.logLevel });
log.info("Log initialized. logLevel=" + log.level());
// `jsonwebtoken` used to be required here for the one call below. It reaches
// `elliptic` (jsonwebtoken -> jwa -> crypto, which browserify fills in with
// crypto-browserify -> browserify-sign/create-ecdh -> elliptic), and `elliptic`
// carries GHSA-848j-6mx2-7j84 with no patched version in existence. Decoding a
// JWT needs no cryptography at all, so decodeJWT() below does it directly and a
// permanently-vulnerable ECDSA implementation stops being shipped to the
// browser. Signature VERIFICATION on this page was already Web Crypto's job.
const vendorClaims = {
  'rfc_jose_header': require('./vendor_claims/rfc_jose_header.json'),
  'microsoft_entra': require('./vendor_claims/microsoft_entra.json')
};

claimDescriptionDictionary = {};
claimUrlDictionary = {};

// The two claim tables below are built by string concatenation and handed to
// .html(), so everything quoted into them is escaped here first. Three separate
// sources reach those cells and none of them is this page's own text: the claim
// NAMES and VALUES come out of a decoded JWT (an identity provider's document,
// arriving through localStorage from the token endpoint call), and the
// DESCRIPTIONS come from the /claimdescription document this page fetches at
// load. A claim value of "<img src=x onerror=…>" executed before this.
//
// Quotes are escaped as well as angle brackets because one of the call sites is
// an attribute value (the [ref] link's href), where &lt; alone would not close
// the hole. This is the same implementation as jwks.js's, kept local rather than
// shared for the reason recorded above the requires: this page deliberately
// pulls in as little as possible.
//
// Note what this is NOT: it is not a defence against a hostile URL scheme in
// that href — escaping makes the attribute well formed, it does not make
// "javascript:" safe. Those URLs come from the vendor_claims JSON in this
// repository, so the question does not arise today; it would if they ever
// started arriving over the network.
function escapeHtmlText(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getParameterByName(name, url)
{
  log.debug("Entering getParameterByName().");
  if (!url)
  {
    url = window.location.search;
  }
  var urlParams = new URLSearchParams(url);
  log.debug("Leaving getParameterByName().");
  return urlParams.get(name);
}

// Exactly three base64url segments, the third allowed to be empty (an unsecured
// JWT). This is `jws`'s own JWS_REGEX; keeping it identical keeps the set of
// strings that decode identical.
var JWS_REGEX = /^[a-zA-Z0-9\-_]+?\.[a-zA-Z0-9\-_]+?\.([a-zA-Z0-9\-_]+)?$/;

function b64uToUtf8(segment) {
  log.debug("Entering b64uToUtf8().");
  var b64 = segment.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4 !== 0) {
    b64 = b64 + "=";
  }
  var raw = atob(b64);
  try {
    // Percent-decoding rather than atob alone: a claim value may hold non-ASCII
    // (a name, an address), and atob yields bytes, not characters.
    log.debug("Leaving b64uToUtf8().");
    return decodeURIComponent(
      raw.split("").map(function (c) {
        return "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2);
      }).join("")
    );
  } catch (e) {
    // Not valid UTF-8. Buffer.from(...).toString('utf8') — what jsonwebtoken
    // used — substitutes replacement characters rather than failing, so show
    // the bytes instead of refusing to decode a token that is merely
    // mis-encoded.
    log.debug("Segment is not valid UTF-8; showing the raw bytes: " +
              e.message);
    log.debug("Leaving b64uToUtf8().");
    return raw;
  }
  log.debug("Leaving b64uToUtf8().");
}

// The contract callers depend on is jsonwebtoken's decode(token,
// {complete:true}): { header, payload, signature } back, or NULL — never a
// throw — when the string is not a JWT or its header is not JSON.
// validateClaims() below turns that null into its own error message, so
// returning null matters as much as the object. The payload is JSON.parse'd
// when it parses to an object and left as a string otherwise, which is what
// makes a non-JSON payload display rather than vanish.
function decodeJWT(jwt_) {
  log.debug("Entering decodeJWT().");
  if (typeof jwt_ !== "string" || !JWS_REGEX.test(jwt_)) {
    log.debug("Leaving decodeJWT() — not a JWS.");
    return null;
  }
  var segments = jwt_.split(".");
  var header;
  try {
    header = JSON.parse(b64uToUtf8(segments[0]));
  } catch (e) {
    // An unparseable header is not a JWT. jws.decode treats this the same way,
    // and the caller is written to expect null rather than an exception.
    log.debug("Leaving decodeJWT() — header is not JSON: " + e.message);
    return null;
  }
  if (header === null || typeof header !== "object") {
    log.debug("Leaving decodeJWT() — header is not an object.");
    return null;
  }
  var payload;
  try {
    payload = b64uToUtf8(segments[1]);
  } catch (e) {
    log.debug("Leaving decodeJWT() — payload is not decodable: " + e.message);
    return null;
  }
  try {
    var parsed = JSON.parse(payload);
    if (parsed !== null && typeof parsed === "object") {
      payload = parsed;
    }
  } catch (e) {
    // Deliberately ignored: a payload that is not JSON is legal in a JWS and is
    // shown as the string it is, exactly as jsonwebtoken did.
    log.debug("Payload is not JSON; keeping it as a string.");
  }
  log.debug("Leaving decodeJWT().");
  return { header: header, payload: payload, signature: segments[2] || "" };
}

function resolveTokenFromParams() {
  log.debug("Entering resolveTokenFromParams().");
  var type = getParameterByName('type');
  if (type === 'access') {
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('token_access_token');
  } else if (type === 'refresh') {
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('token_refresh_token');
  } else if (type === 'id') {
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('token_id_token');
  } else if (type === 'refresh_access') {
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('refresh_access_token');
  } else if (type === 'refresh_refresh') {
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('refresh_refresh_token');
  } else if (type === 'refresh_id') {
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('refresh_id_token');
  } else if (type === 'tokenexchange_access') {
    // The token a Token Exchange (RFC 8693) call issued. It arrives in
    // `access_token` whatever type it is — section 2.2.1 — so this is the
    // type to ask for even when `issued_token_type` named an ID token.
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('tokenexchange_access_token');
  } else if (type === 'gnap_access') {
    // The access token a GNAP grant issued (gnap.html's Inspect link). The
    // token is the AS's own format: a JWT decodes here, an opaque one is
    // shown as it is.
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('gnap_access_token');
  } else if (type === 'tokenexchange_refresh') {
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('tokenexchange_refresh_token');
  } else if (type === 'tokenexchange_id') {
    log.debug("Leaving resolveTokenFromParams().");
    return localStorage.getItem('tokenexchange_id_token');
  } else if (type === 'history_access' || type === 'history_refresh' ||
             type === 'history_id_token') {
    var generation = parseInt(getParameterByName('generation'), 10);
    var history = [];
    try {
      history = JSON.parse(localStorage.getItem('token_history') || '[]');
    } catch (e) {
      log.error('Failed to parse token_history: ' + e);
      log.debug("Leaving resolveTokenFromParams().");
      return null;
    }
    if (isNaN(generation) || generation < 0 || generation >= history.length) {
      log.error('Invalid generation index: ' + generation);
      log.debug("Leaving resolveTokenFromParams().");
      return null;
    }
    var entry = history[generation];
    if (type === 'history_access')    {
      log.debug("Leaving resolveTokenFromParams().");
      return entry.access_token || null;
    }
    if (type === 'history_refresh')   {
      log.debug("Leaving resolveTokenFromParams().");
      return entry.refresh_token || null;
    }
    if (type === 'history_id_token')  {
      log.debug("Leaving resolveTokenFromParams().");
      return entry.id_token || null;
    }
  } else {
    log.error('Unknown token type: ' + type);
    log.debug("Leaving resolveTokenFromParams().");
    return null;
  }
  log.debug("Leaving resolveTokenFromParams().");
}

var RFC9068_BOXES = [
  "rfc9068_select_on_access",
  "rfc9068_workflow",
  "rfc9068_verify",
  "rfc9068_decrypt",
  "rfc9068_authz_claims",
  "rfc9068_auth_context"
];

function persistRfc9068Box(id) {
  log.debug("Entering persistRfc9068Box().");
  try {
    localStorage.setItem(id, rfc9068Checked(id) ? "1" : "0");
  } catch (e) {
    log.debug("persistRfc9068Box: " + e.message);
  }
  log.debug("Leaving persistRfc9068Box().");
}

function bindRfc9068Boxes() {
  log.debug("Entering bindRfc9068Boxes().");
  var i;
  for (i = 0; i < RFC9068_BOXES.length; i++) {
    var el = document.getElementById(RFC9068_BOXES[i]);
    if (el) {
      el.addEventListener("change", function () {
        persistRfc9068Box(this.id);
      });
    }
  }
  log.debug("Leaving bindRfc9068Boxes().");
}

function rfc9068Checked(id) {
  log.debug("Entering rfc9068Checked().");
  var el = document.getElementById(id);
  var on = !!(el && el.checked);
  log.debug("Leaving rfc9068Checked().");
  return on;
}

function accessTokenType(type) {
  log.debug("Entering accessTokenType().");
  var access = type === "access" || type === "refresh_access" ||
      type === "history_access" || type === "tokenexchange_access";
  log.debug("Leaving accessTokenType().");
  return access;
}

function workflowExpectation() {
  log.debug("Entering workflowExpectation().");
  var issuer = localStorage.getItem("issuer") || "";
  var clientId = localStorage.getItem("client_id") || "";
  var resource = rfc9068.requestedResource(
      { sent: localStorage.getItem("yesResourceCheck") === "true",
        value: localStorage.getItem("resource") },
      { sent: localStorage.getItem("yesResourceCheckToken") === "true",
        value: localStorage.getItem("token_resource") });
  log.debug("Leaving workflowExpectation().");
  return {
    issuer: issuer.trim(),
    clientId: clientId.trim(),
    resource: resource
  };
}

function pushFindings(results, rows) {
  log.debug("Entering pushFindings().");
  var i;
  for (i = 0; i < rows.length; i++) {
    results.push(rfc9068.formatFinding(rows[i]));
  }
  log.debug("Leaving pushFindings().");
}

// The verification key, in the shape jws.js takes. HMAC on this page
// is UTF-8 text: a secret copied from an identity provider's
// configuration. The JWT Tools page reads the secret it generated as
// base64url, which is a different key for the same characters.
async function verificationKeyInput(type, key) {
  log.debug("Entering verificationKeyInput().");
  var keyInput;
  if (type === "hmac") {
    keyInput = { secret: key, encoding: "text" };
  } else if (type === "x509") {
    // A certificate, or a bare public key. jws.js reads the SPKI
    // out of a certificate; importKey('spki') cannot.
    keyInput = key;
  } else if (type === "jwks") {
    keyInput = { jwks: JSON.parse(key) };
  } else if (type === "jwks_url") {
    var response = await fetch(key);
    if (!response.ok) {
      log.debug("Leaving verificationKeyInput().");
      throw new Error("Failed to fetch JWKS.");
    }
    keyInput = { jwks: await response.json() };
  } else {
    log.debug("Leaving verificationKeyInput().");
    throw new Error("Unsupported verification method.");
  }
  log.debug("Leaving verificationKeyInput().");
  return keyInput;
}

async function verifyCompact(jwt_) {
  log.debug("Entering verifyCompact().");
  var type = document.getElementById("jwt_verification_type").value;
  var key = document.getElementById("jwt_verification_key").value;
  try {
    var keyInput = await verificationKeyInput(type, key);
    // No algId: this page reads a token somebody else issued and has
    // no algorithm selector, so the header's alg is the only thing
    // to go on.
    var result = await jwsLib.verifyJwsAsync({
      // jws.js's default pure-JS backend (#463, step 2c): every deployment.
      jws: jwt_, publicKey: keyInput
    });
    var first = result.signatures[0] || {};
    log.debug("Leaving verifyCompact().");
    return {
      valid: !!result.valid,
      reason: result.valid ? "" : (first.reason || "signature invalid")
    };
  } catch (err) {
    log.error("Error while verifying JWT: " + err.message);
    log.debug("Leaving verifyCompact().");
    return { valid: false, reason: err.message };
  }
}

function writeSignatureOutput(verdict) {
  log.debug("Entering writeSignatureOutput().");
  var output = "Signature Verified: " + verdict.valid +
      (verdict.valid || !verdict.reason ? "" : " — " + verdict.reason);
  document.getElementById("jwt_verification_output").value = output;
  log.debug("Leaving writeSignatureOutput().");
}

async function verifyJWT() {
  log.debug("Entering verifyJWT().");
  var verdict = await verifyCompact(resolveTokenFromParams());
  writeSignatureOutput(verdict);
  log.debug("Leaving verifyJWT().");
}

// Decrypt and signature are section 4 steps. Both stay off until the
// matching checkbox is on. A failed decrypt stops the claim checks:
// the outer JWE header is not the access token's claims. The SIGNATURE
// applies to every purpose since #619: it came in with the RFC 9068
// options and was gated with them, so Claims Validation of an ID Token
// could end "All checks passed" without its signature, which OpenID
// Connect Core 3.1.3.7 makes a client's first check. Decrypt stays the
// access token's.
async function prepareRfc9068Token(results, jwt_, purpose) {
  log.debug("Entering prepareRfc9068Token().");
  var apply = purpose === "oauth2_access_token";
  var token = jwt_;
  if (rfc9068Checked("rfc9068_decrypt")) {
    if (!apply) {
      results.push("SKIP  decrypt: Applies when JWT Purpose is " +
          "OAuth2 Access Token (RFC 9068).");
    } else if (rfc9068.segmentCount(token) === 5) {
      var keyEl = document.getElementById("rfc9068_decryption_key");
      var key = keyEl ? keyEl.value.trim() : "";
      if (!key) {
        results.push("FAIL  decrypt: No decryption private key.");
        log.debug("Leaving prepareRfc9068Token().");
        return { jwt: token, stop: true };
      }
      try {
        var opened = await jose.decryptCompact({ jwe: token, key: key });
        token = opened.plaintext;
        results.push("PASS  decrypt: Decrypted the access token. " +
            "The claims below are the inner JWT.");
      } catch (e) {
        results.push("FAIL  decrypt: " + e.message);
        log.debug("Leaving prepareRfc9068Token().");
        return { jwt: token, stop: true };
      }
    } else if (rfc9068.segmentCount(token) === 3) {
      results.push("SKIP  decrypt: The access token is a compact " +
          "JWS, so decryption does not apply.");
    } else {
      results.push("FAIL  decrypt: Expected a compact JWE (5 " +
          "segments) or a compact JWS (3 segments).");
      log.debug("Leaving prepareRfc9068Token().");
      return { jwt: token, stop: true };
    }
  }
  var verified = false;
  var cite = purpose === "oauth2_access_token" ? "RFC 9068 §4" :
      purpose === "oidc_id_token" ? "OpenID Connect Core §3.1.3.7" :
      "RFC 7519 §7.2";
  if (rfc9068Checked("rfc9068_verify")) {
    var verdict = await verifyCompact(token);
    writeSignatureOutput(verdict);
    verified = verdict.valid;
    if (verdict.valid) {
      results.push("PASS  signature: Verified (" + cite + ").");
    } else {
      results.push("FAIL  signature: " +
          (verdict.reason || "signature invalid") +
          " (" + cite + ").");
    }
  } else {
    results.push(rfc9068.formatFinding(
        rfc9068.signatureNotVerifiedFinding(purpose)));
  }
  log.debug("Leaving prepareRfc9068Token().");
  return { jwt: token, stop: false, verified: verified };
}

function reportRfc9068Options(results, payload, jwt_, purpose) {
  log.debug("Entering reportRfc9068Options().");
  var apply = purpose === "oauth2_access_token";
  var gated = "Applies when JWT Purpose is OAuth2 Access Token " +
      "(RFC 9068).";
  if (rfc9068Checked("rfc9068_workflow")) {
    if (!apply) {
      results.push("SKIP  workflow: " + gated);
    } else {
      pushFindings(results,
          rfc9068.checkWorkflow(payload, workflowExpectation()));
    }
  }
  if (rfc9068Checked("rfc9068_authz_claims")) {
    if (!apply) {
      results.push("SKIP  authorization claims: " + gated);
    } else {
      pushFindings(results, rfc9068.checkAuthorizationClaims(payload));
    }
  }
  if (rfc9068Checked("rfc9068_auth_context")) {
    if (!apply) {
      results.push("SKIP  authentication context: " + gated);
    } else {
      var original = localStorage.getItem("token_access_token");
      if (!original) {
        results.push("SKIP  authentication context: No original " +
            "access token is stored from the workflow.");
      } else if (original === jwt_) {
        results.push("SKIP  authentication context: This is the " +
            "original access token.");
      } else {
        var decoded = rfc9068.decodeCompact(original);
        if (!decoded) {
          results.push("SKIP  authentication context: The stored " +
              "access token is not a JWT.");
        } else {
          pushFindings(results,
              rfc9068.compareAuthenticationContext(payload,
                  decoded.payload));
        }
      }
    }
  }
  log.debug("Leaving reportRfc9068Options().");
}

// OpenID Connect Core 3.1.3.6: at_hash is the base64url of the left-most
// half of the hash of the access token's ASCII, with the hash of the ID
// Token's own `alg`. For RS*, ES* and PS* the algorithm names that hash.
// For the rest it names none, and this table is the convention of the
// issuer this page is most often pointed at (iya-sts, its #118): the hash
// of the same security level. EdDSA SHA-512, the hash Ed25519 is built on;
// ML-DSA-44/65/87 SHA-256/384/512 (NIST categories 2, 3 and 5);
// SLH-DSA-*-128s SHA-256; a composite its traditional component's hash,
// with Ed448's SHAKE256 at a 114-byte output. Until #619 every one of
// these was "unsupported algorithm", so an ID Token signed with ML-DSA
// failed Claims Validation whatever its at_hash held. `convention` is
// set where the specification names no hash, so the report can say so.
const AT_HASH_ALGS = {
  RS256: 'SHA-256', RS384: 'SHA-384', RS512: 'SHA-512',
  ES256: 'SHA-256', ES384: 'SHA-384', ES512: 'SHA-512',
  PS256: 'SHA-256', PS384: 'SHA-384', PS512: 'SHA-512'
};
const AT_HASH_CONVENTION = {
  'EdDSA': 'SHA-512',
  'ML-DSA-44': 'SHA-256', 'ML-DSA-65': 'SHA-384', 'ML-DSA-87': 'SHA-512',
  'SLH-DSA-SHA2-128s': 'SHA-256', 'SLH-DSA-SHAKE-128s': 'SHA-256',
  'ML-DSA-44-ES256': 'SHA-256', 'ML-DSA-65-ES256': 'SHA-256',
  'ML-DSA-87-ES384': 'SHA-384', 'ML-DSA-44-Ed25519': 'SHA-512',
  'ML-DSA-65-Ed25519': 'SHA-512', 'ML-DSA-87-Ed448': 'SHAKE256-114'
};

// The hash at_hash uses for `alg`, as { name, convention }, or null for an
// algorithm neither table knows (HS*, `none`).
function atHashFor(alg) {
  log.debug("Entering atHashFor(). alg=" + alg);
  if (Object.prototype.hasOwnProperty.call(AT_HASH_ALGS, alg)) {
    log.debug("Leaving atHashFor(). Named by the algorithm.");
    return { name: AT_HASH_ALGS[alg], convention: false };
  }
  if (Object.prototype.hasOwnProperty.call(AT_HASH_CONVENTION, alg)) {
    log.debug("Leaving atHashFor(). By convention.");
    return { name: AT_HASH_CONVENTION[alg], convention: true };
  }
  log.debug("Leaving atHashFor(). Unknown.");
  return null;
}

async function computeAtHash(value, alg) {
  log.debug("Entering computeAtHash().");
  const basis = atHashFor(alg);
  if (!basis) {
    log.debug("Leaving computeAtHash().");
    return null;
  }
  const encoder = new TextEncoder();
  // SHAKE256 is an XOF, and the provider's digest() takes no output
  // length; Ed448's construction asks for 114 bytes, as hpke.js does.
  const hashArray = basis.name === 'SHAKE256-114' ?
    sha3.shake256(encoder.encode(value), { dkLen: 114 }) :
    new Uint8Array(provider.digest(basis.name, encoder.encode(value)));
  const leftHalf = hashArray.slice(0, hashArray.length / 2);
  let binary = '';
  leftHalf.forEach(b => binary += String.fromCharCode(b));
  log.debug("Leaving computeAtHash().");
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

async function validateClaims() {
  log.debug("Entering validateClaims().");
  const results = [];
  const now = Math.floor(Date.now() / 1000);
  const clockSkew = parseInt(document.getElementById('jwt_clock_skew').value) ||
      0;
  const purpose = document.getElementById('jwt_purpose').value;
  const expectedIss = document.getElementById('jwt_expected_iss').value.trim();
  const expectedAud = document.getElementById('jwt_expected_aud').value.trim();
  const clientId = document.getElementById('jwt_claims_client_id').value.trim();
  const expectedScope =
      document.getElementById('jwt_expected_scope').value.trim();

  function pass(claim, msg) {
    log.debug("Entering pass().");
    results.push('PASS  ' + claim + ': ' + msg);
    log.debug("Leaving pass().");
  }
  function fail(claim, msg) {
    log.debug("Entering fail().");
    results.push('FAIL  ' + claim + ': ' + msg);
    log.debug("Leaving fail().");
  }
  function skip(claim, msg) {
    log.debug("Entering skip().");
    results.push('SKIP  ' + claim + ': ' + msg);
    log.debug("Leaving skip().");
  }

  var jwt_ = resolveTokenFromParams();
  if (!jwt_) {
    document.getElementById('jwt_claims_validation_output').value =
                            'Error: Unknown or missing token type.';
    log.debug("Leaving validateClaims().");
    return false;
  }

  var prepared = await prepareRfc9068Token(results, jwt_, purpose);
  jwt_ = prepared.jwt;
  if (prepared.stop) {
    document.getElementById('jwt_claims_validation_output').value =
        results.join("\n");
    log.debug("Leaving validateClaims().");
    return false;
  }

  var decoded;
  try {
    decoded = decodeJWT(jwt_);
    if (!decoded) throw new Error('Could not decode JWT.');
  } catch (e) {
    document.getElementById('jwt_claims_validation_output').value = 'Error: ' +
                            e.message;
    log.debug("Leaving validateClaims().");
    return false;
  }

  const header = decoded.header;
  const payload = decoded.payload;
  const isRequired = purpose !== 'generic';

  // ---- Header checks ----

  // alg — "none" is never acceptable for a signed token
  if (!header.alg) {
    fail('alg', 'Missing alg header claim');
  } else if (header.alg === 'none') {
    fail('alg', '"none" algorithm is not permitted');
  } else {
    pass('alg', header.alg);
  }

  // typ — RFC 9068 §4 accepts "at+jwt" or "application/at+jwt",
  // compared case-insensitively, so the example's "at+JWT" passes.
  if (purpose === 'oauth2_access_token') {
    var typRow = rfc9068.typFinding(header.typ);
    if (typRow.level === "pass") {
      pass(typRow.claim, typRow.message);
    } else {
      fail(typRow.claim, typRow.message);
    }
  } else if (header.typ !== undefined) {
    pass('typ', '"' + header.typ + '"');
  } else {
    skip('typ', 'Not present');
  }

  // ---- RFC 7519 registered claims ----

  // exp (RFC 7519 §4.1.4; required for OIDC and RFC 9068)
  if (!!payload.exp) {
    if (typeof payload.exp !== 'number' || !Number.isInteger(payload.exp)) {
      fail('exp', 'Must be an integer NumericDate (RFC 7519 §4.1.4)');
    } else if (now > payload.exp + clockSkew) {
      fail('exp', 'Token has expired (exp=' +
           new Date(payload.exp * 1000).toISOString() + ')');
    } else {
      const rem = payload.exp - now;
      const remStr = rem >= 60 ? Math.floor(rem / 60) + 'm ' + (rem % 60) +
          's remaining'
                                : rem + 's remaining';
      pass('exp', 'Not expired (' + new Date(payload.exp * 1000).toISOString() +
           ', ' + remStr + ')');
    }
  } else if (isRequired) {
    fail('exp', 'Missing required claim');
  } else {
    skip('exp', 'Not present');
  }

  // nbf (RFC 7519 §4.1.5 — optional, validate if present)
  if (!!payload.nbf) {
    if (typeof payload.nbf !== 'number' || !Number.isInteger(payload.nbf)) {
      fail('nbf', 'Must be an integer NumericDate (RFC 7519 §4.1.5)');
    } else if (now < payload.nbf - clockSkew) {
      fail('nbf', 'Token not yet valid (nbf=' +
           new Date(payload.nbf * 1000).toISOString() + ')');
    } else {
      pass('nbf', 'Valid (nbf=' + new Date(payload.nbf * 1000).toISOString() +
           ')');
    }
  } else {
    skip('nbf', 'Not present');
  }

  // iat (RFC 7519 §4.1.6; required for OIDC and RFC 9068)
  if (!!payload.iat) {
    if (typeof payload.iat !== 'number' || !Number.isInteger(payload.iat)) {
      fail('iat', 'Must be an integer NumericDate (RFC 7519 §4.1.6)');
    } else if (payload.iat > now + clockSkew) {
      fail('iat', 'Issued-at time is in the future (' +
           new Date(payload.iat * 1000).toISOString() + ')');
    } else {
      pass('iat', 'Current time is after iat (' +
           new Date(payload.iat * 1000).toISOString() + ')');
    }
  } else if (isRequired) {
    fail('iat', 'Missing required claim');
  } else {
    skip('iat', 'Not present');
  }

  // exp/iat consistency
  if (!!payload.exp && 
      !!payload.iat &&
      typeof payload.exp === 'number' && 
      typeof payload.iat === 'number') {
    if (payload.exp <= payload.iat) {
      fail('exp/iat', 'exp (' + payload.exp + ') must be after iat (' +
           payload.iat + ')');
    } else {
      pass('exp/iat', 'exp is after iat');
    }
  }

  // iss (RFC 7519 §4.1.1; required for OIDC and RFC 9068)
  if (!!payload.iss) {
    if (typeof payload.iss !== 'string') {
      fail('iss', 'Must be a StringOrURI (RFC 7519 §4.1.1)');
    } else if (purpose === 'oidc_id_token' && payload.iss.endsWith('#')) {
      fail('iss', 'Must not end with "#" (OIDC Core §2)');
    } else if (expectedIss && payload.iss !== expectedIss) {
      fail('iss', 'Mismatch (expected="' + expectedIss + '", got="' +
           payload.iss + '")');
    } else if (expectedIss) {
      pass('iss', '"' + payload.iss + '" (matches expected)');
    } else {
      // Present is not a pass: there was nothing to compare it with.
      results.push(rfc9068.formatFinding(
          rfc9068.notComparedFinding('iss', payload.iss, 'issuer')));
    }
  } else if (isRequired) {
    fail('iss', 'Missing required claim');
  } else if (expectedIss) {
    fail('iss', 'Expected issuer configured but claim is absent');
  } else {
    skip('iss', 'Not present');
  }

  // sub (RFC 7519 §4.1.2; required for OIDC and RFC 9068)
  if (!!payload.sub) {
    if (typeof payload.sub !== 'string') {
      fail('sub', 'Must be a StringOrURI (RFC 7519 §4.1.2)');
    } else if (purpose === 'oidc_id_token' && payload.sub.length > 255) {
      fail('sub',
           'Must not exceed 255 ASCII characters (OIDC Core §2), length=' +
           payload.sub.length);
    } else {
      pass('sub', '"' + payload.sub + '"');
    }
  } else if (isRequired) {
    fail('sub', 'Missing required claim');
  } else {
    skip('sub', 'Not present');
  }

  // aud (RFC 7519 §4.1.3; required for OIDC and RFC 9068)
  if (!!payload.aud) {
    const audArray = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (expectedAud && !audArray.includes(expectedAud)) {
      fail('aud', 'Expected "' + expectedAud + '" not found in ' +
           JSON.stringify(payload.aud));
    } else if (expectedAud) {
      pass('aud', '"' + expectedAud + '" found in ' +
           JSON.stringify(payload.aud));
    } else {
      results.push(rfc9068.formatFinding(
          rfc9068.notComparedFinding('aud', payload.aud, 'audience')));
    }
  } else if (isRequired) {
    fail('aud', 'Missing required claim');
  } else if (expectedAud) {
    fail('aud', 'Expected audience configured but claim is absent');
  } else {
    skip('aud', 'Not present');
  }

  // jti (RFC 7519 §4.1.7; required for RFC 9068)
  if (!!payload.jti) {
    pass('jti', '"' + payload.jti + '"');
  } else if (purpose === 'oauth2_access_token') {
    fail('jti', 'Missing required claim (RFC 9068 §2.2)');
  } else {
    skip('jti', 'Not present');
  }

  // ---- OIDC ID Token specific (OIDC Core 1.0 §3.1.3.7) ----
  if (purpose === 'oidc_id_token') {
    const audArray = !!payload.aud
      ? (Array.isArray(payload.aud) ? payload.aud : [payload.aud]) : [];

    // azp
    if (audArray.length > 1) {
      if (!payload.azp) {
        fail('azp', 'Required when aud has multiple values (OIDC Core §2)');
      } else if (clientId && payload.azp !== clientId) {
        fail('azp', 'Mismatch (expected="' + clientId + '", got="' +
             payload.azp + '")');
      } else {
        pass('azp', '"' + payload.azp + '"');
      }
    } else if (!!payload.azp) {
      if (clientId && payload.azp !== clientId) {
        fail('azp', 'Mismatch (expected="' + clientId + '", got="' +
             payload.azp + '")');
      } else {
        pass('azp', '"' + payload.azp + '"');
      }
    } else {
      skip('azp', 'Not present (only required when aud has multiple values)');
    }

    // nonce — presence required (OIDC Core §2)
    if (payload.nonce) {
      pass('nonce', 'Present');
    } else {
      fail('nonce', 'Missing — nonce is required in OIDC ID Tokens');
    }

    // auth_time
    if (!!payload.auth_time) {
      if (typeof payload.auth_time !== 'number' ||
          !Number.isInteger(payload.auth_time)) {
        fail('auth_time', 'Must be an integer NumericDate (OIDC Core §2)');
      } else if (payload.auth_time > now + clockSkew) {
        fail('auth_time', 'Authentication time is in the future (' +
             new Date(payload.auth_time * 1000).toISOString() + ')');
      } else {
        pass('auth_time', new Date(payload.auth_time * 1000).toISOString());
      }
    } else {
      skip('auth_time', 'Not present');
    }

    // acr
    if (!!payload.acr) {
      pass('acr', '"' + payload.acr + '"');
    } else {
      skip('acr', 'Not present');
    }

    // amr
    if (!!payload.amr) {
      pass('amr', JSON.stringify(payload.amr));
    } else {
      skip('amr', 'Not present');
    }

    // at_hash (OIDC Core §3.1.3.6)
    if (!!payload.at_hash) {
      const accessToken = localStorage.getItem('token_access_token');
      if (!!accessToken) {
        try {
          const computed = await computeAtHash(accessToken, header.alg);
          if (computed === null) {
            fail('at_hash', 'Cannot validate — unsupported algorithm "' +
                 header.alg + '"');
          } else if (computed !== payload.at_hash) {
            fail('at_hash',
                 'Hash mismatch — does not match stored access token');
          } else {
            const basis = atHashFor(header.alg);
            pass('at_hash', 'Verified against stored access token' +
                 (basis.convention ? ' (' + basis.name + ': ' +
                  header.alg + ' names no hash, so this is the issuer ' +
                  'convention of the same security level)' : ''));
          }
        } catch (e) {
          fail('at_hash', 'Validation error — ' + e.message);
        }
      } else {
        skip('at_hash',
             'Present but no access token available to verify against');
      }
    } else {
      skip('at_hash', 'Not present');
    }

    // c_hash — cannot validate without the authorization code
    if (!!payload.c_hash) {
      skip('c_hash',
          'Present — cannot validate (authorization code no longer available)');
    } else {
      skip('c_hash', 'Not present');
    }

    // s_hash (FAPI) — cannot validate without the state value
    if (!!payload.s_hash) {
      skip('s_hash',
           'Present — cannot validate (state value no longer available)');
    } else {
      skip('s_hash', 'Not present');
    }
  }

  // ---- OAuth2 Access Token specific (RFC 9068 §2.2) ----
  if (purpose === 'oauth2_access_token') {
    // client_id
    if (!!payload.client_id) {
      if (clientId && payload.client_id !== clientId) {
        fail('client_id', 'Mismatch (expected="' + clientId + '", got="' +
             payload.client_id + '")');
      } else {
        pass('client_id', '"' + payload.client_id + '"');
      }
    } else {
      fail('client_id', 'Missing required claim (RFC 9068 §2.2)');
    }

    // scope / authorization_details
    if (!!payload.scope) {
      if (expectedScope) {
        const tokenScopes = payload.scope.split(' ');
        const requiredScopes = expectedScope.split(' ').filter(s =>
            s.length > 0);
        const missing = requiredScopes.filter(s => !tokenScopes.includes(s));
        if (missing.length > 0) {
          fail('scope', 'Missing required scope(s): ' + missing.join(', ') +
               ' (present: "' + payload.scope + '")');
        } else {
          pass('scope', '"' + payload.scope +
               '" (all required scopes present)');
        }
      } else {
        pass('scope', '"' + payload.scope + '"');
      }
    } else if (payload.authorization_details !== undefined) {
      pass('authorization_details', 'Present (used in place of scope)');
      skip('scope', 'Not present — authorization_details present instead');
    } else if (expectedScope) {
      // Section 2.2.3 is a SHOULD: a token for a scoped request
      // carries scope. Neither claim is required by section 2.2.
      fail('scope', 'Missing — required scope(s) "' + expectedScope +
           '" cannot be found (RFC 9068 §2.2.3)');
    } else {
      skip('scope', 'Not present (SHOULD be present if a scope was ' +
           'requested — RFC 9068 §2.2.3)');
    }
  }

  reportRfc9068Options(results, payload, jwt_, purpose);

  // ---- Token age summary ----
  var ageLine = '';
  if (!!payload.iat && 
      typeof payload.iat === 'number') {
    const ageSeconds = now - payload.iat;
    const ageMins = Math.floor(ageSeconds / 60);
    const ageSecs = ageSeconds % 60;
    ageLine = 'Token age: ' + (ageMins > 0 ? ageMins + 'm ' + ageSecs +
        's' : ageSeconds + 's') +
              ' (iat=' + new Date(payload.iat * 1000).toISOString() + ')';
  }

  const failCount = results.filter(r => r.startsWith('FAIL')).length;
  var output = results.join('\n');
  if (ageLine) output += '\n\n' + ageLine;
  // A clean result names what it left out: the signature (RFC 9068 §4
  // for an access token, OpenID Connect Core 3.1.3.7 for an ID Token,
  // and every purpose since #619), and an iss or aud that was present
  // with nothing to compare it with. The workflow rows count as one.
  var notChecked = [];
  if (!prepared.verified) {
    notChecked.push('signature');
  }
  if (payload.iss !== undefined &&
      !rfc9068.compared(results, ['iss', 'iss/workflow'])) {
    notChecked.push('iss');
  }
  if (payload.aud !== undefined &&
      !rfc9068.compared(results, ['aud', 'aud/resource'])) {
    notChecked.push('aud');
  }
  output += '\n\n' + rfc9068.summaryLine(failCount, notChecked, purpose);
  document.getElementById('jwt_claims_validation_output').value = output;
  log.debug("Leaving validateClaims().");
  return false;
}

function writeValuesToLocalStorage() {
  log.debug("Entering writeValuesToLocalStorage().");
  try {
    const vtEl = document.getElementById('jwt_verification_type');
    const vkEl = document.getElementById('jwt_verification_key');
    if (vtEl) localStorage.setItem('jwt_verification_type', vtEl.value);
    // The key is not stored: for HMAC it is a shared secret, often the
    // client secret itself (CLAUDE.md, State persistence). Nothing read
    // the stored copy back; an older build's copy is removed here.
    if (vkEl) {
      localStorage.removeItem('jwt_verification_key');
    }
    localStorage.setItem('jwt_purpose',
                         document.getElementById('jwt_purpose').value);
    localStorage.setItem('jwt_expected_iss',
                         document.getElementById('jwt_expected_iss').value);
    localStorage.setItem('jwt_expected_aud',
                         document.getElementById('jwt_expected_aud').value);
    localStorage.setItem('jwt_claims_client_id',
                         document.getElementById('jwt_claims_client_id').value);
    localStorage.setItem('jwt_expected_scope',
                         document.getElementById('jwt_expected_scope').value);
    localStorage.setItem('jwt_clock_skew',
                         document.getElementById('jwt_clock_skew').value);
    var box;
    for (box = 0; box < RFC9068_BOXES.length; box++) {
      var id = RFC9068_BOXES[box];
      localStorage.setItem(id, rfc9068Checked(id) ? "1" : "0");
    }
  } catch(e) {
    log.error("Error in writeValuesToLocalStorage: " + e.message);
  }
  log.debug("Leaving writeValuesToLocalStorage().");
}

$(document).on("change", "#jwt_verification_type", function() {
  if (this.value == "jwks_url") {
    document.getElementById('jwt_verification_key').value =
                            localStorage.getItem("jwks_endpoint");
  }
});

// ---------------------------------------------------------------------------
// "Return to debugger" — point back at whichever page sent us here, named by a
// ?from= parameter (the same convention the tools pages use). Only known pages
// are honoured, so the parameter cannot become an open redirect.
//
// oauth2_oidc_2.html additionally wants redirectFromTokenDetail=true: it is
// what tells that page to re-render the token panes it had before the detour.
// ---------------------------------------------------------------------------
var RETURN_TARGETS = {
  'oauth2_oidc_1.html': '/oauth2_oidc_1.html',
  'oauth2_oidc_2.html': '/oauth2_oidc_2.html?redirectFromTokenDetail=true',
  'vc-issuance-1.html': '/vc-issuance-1.html',
  'vc-issuance-2.html': '/vc-issuance-2.html',
  'vc-issuance-3.html': '/vc-issuance-3.html',
  'vc-issuance-4.html': '/vc-issuance-4.html',
  'gnap.html': '/gnap.html'
};
var RETURN_LABELS = {
  'vc-issuance-1.html': 'Return to SD-JWT VC issuance (step 1)',
  'vc-issuance-2.html': 'Return to SD-JWT VC issuance (step 2)',
  'vc-issuance-3.html': 'Return to SD-JWT VC issuance (step 3)',
  'vc-issuance-4.html': 'Return to SD-JWT VC issuance (step 4)',
  'gnap.html': 'Return to GNAP'
};

function setReturnLinks() {
  log.debug("Entering setReturnLinks().");
  var from = getParameterByName('from');
  var target = RETURN_TARGETS[from];
  if (!target) {
    log.debug("Leaving setReturnLinks().");
    return;
  }                       // no (or unknown) origin: leave the default
  var label = RETURN_LABELS[from];
  var links = document.querySelectorAll('a.return_link');
  for (var i = 0; i < links.length; i++) {
    links[i].setAttribute('href', target);
    if (label) links[i].textContent = label;
  }
  log.debug('Return link points back at ' + target + '.');
  log.debug("Leaving setReturnLinks().");
}

window.onload = function() {
  log.debug("Entering onload().");
  log.debug("Entering onload function.");
  setReturnLinks();

  // Restore claims validation fields from localStorage
  const storedPurpose = localStorage.getItem('jwt_purpose');
  if (storedPurpose) document.getElementById('jwt_purpose').value =
      storedPurpose;
  const storedIss = localStorage.getItem('jwt_expected_iss') ||
      localStorage.getItem('issuer');
  if (storedIss) document.getElementById('jwt_expected_iss').value = storedIss;
  const storedAud = localStorage.getItem('jwt_expected_aud');
  if (storedAud) document.getElementById('jwt_expected_aud').value = storedAud;
  const storedClientId = localStorage.getItem('jwt_claims_client_id');
  if (storedClientId) document.getElementById('jwt_claims_client_id').value =
      storedClientId;
  else {
    const globalClientId = localStorage.getItem('client_id');
    if (globalClientId) document.getElementById('jwt_claims_client_id').value =
        globalClientId;
  }
  const storedScope = localStorage.getItem('jwt_expected_scope') ||
      localStorage.getItem('scope');
  if (storedScope) document.getElementById('jwt_expected_scope').value =
      storedScope;
  const storedSkew = localStorage.getItem('jwt_clock_skew');
  document.getElementById('jwt_clock_skew').value = (storedSkew !== null &&
                          storedSkew !== '') ? storedSkew : '30';
  var boxIndex;
  for (boxIndex = 0; boxIndex < RFC9068_BOXES.length; boxIndex++) {
    var boxId = RFC9068_BOXES[boxIndex];
    var boxEl = document.getElementById(boxId);
    if (boxEl) {
      boxEl.checked = localStorage.getItem(boxId) === "1";
    }
  }
  // Optional, and off until the checkbox is stored as on. Opening an
  // access token then selects the RFC 9068 purpose for this visit.
  if (rfc9068Checked("rfc9068_select_on_access") &&
      accessTokenType(getParameterByName("type"))) {
    document.getElementById("jwt_purpose").value =
        "oauth2_access_token";
  }
  bindRfc9068Boxes();

  var jwt = resolveTokenFromParams() || "";
  // Retrieve IANA JWT claim assignments
  fetch(appconfig.apiUrl + "/claimdescription")
  .then((response) => response.text())
  .then((body_text) => {
    log.debug(body_text);
    parser = new DOMParser();
    xmlDoc = parser.parseFromString(body_text, "application/xml");
    records = xmlDoc.getElementsByTagName("record");
    for (i = 0; i < records.length; i++)
    {
      claim = records[i].getElementsByTagName("value")[0].textContent;
      description =
          records[i].getElementsByTagName("description")[0].textContent;
      claimDescriptionDictionary[claim] = description;
    }
  }).then( () => {
    // Merge vendor claim descriptions for any claim not already covered by IANA
    Object.keys(vendorClaims).forEach(function(vendor) {
      var claims = vendorClaims[vendor];
      Object.keys(claims).forEach(function(claim) {
        if (claim.startsWith('_')) return; // skip metadata keys
        if (!claimDescriptionDictionary[claim]) {
          var entry = claims[claim];
          claimDescriptionDictionary[claim] = (typeof entry === 'object') ?
                                     entry.description : entry;
          if (typeof entry === 'object' && entry.url) {
            claimUrlDictionary[claim] = entry.url;
          }
        }
      });
    });
    buildClaimSourcesFootnote();
    Object.keys(claimDescriptionDictionary).forEach( (key) => {
      log.debug("Claims Description Map Entry: " + key + ":" +
                claimDescriptionDictionary[key]);
      log.debug('jwt: ' + jwt);
      const decodedJWT = decodeJWT(jwt);
      log.debug('decoded jwt: ' + JSON.stringify(decodedJWT));
      // Populate JSON tab.
      $('#jwt_header').val(JSON.stringify(decodedJWT.header, null, 2));
      $('#jwt_payload').val(JSON.stringify(decodedJWT.payload, null, 2));
      // Populate Key-Pair tab
      keyPairJWTHeader = '<table border="1">'
                       +   '<tr>'
                       +     '<td><b>Claim</b></td><td><b>Value</b></td><td ' +
                           'class="description-col"><b>Description</b> ' +
                           '<sup><a href="#claim-sources" title="View claim ' +
                           'description sources">†</a></sup></td>'
                       +   '</tr>'
      Object.keys(decodedJWT.header).forEach(key => {
        var desc = claimDescriptionDictionary[key];
        var descCell = '';
        if (desc) {
          var url = claimUrlDictionary[key];
          descCell = '<td class="description-col">' + escapeHtmlText(desc)
                   + (url ? ' <a href="' + escapeHtmlText(url) + '" target="_blank" rel="noopener noreferrer">[ref]</a>' : '')
                   + '</td>';
        }
        if ( typeof decodedJWT.header[key] === "object" )
        {
          keyPairJWTHeader += '<tr>'
                            + '<td>' + key + '</td>'
                            + '<td>' + escapeHtmlText(JSON.stringify(decodedJWT.header[key])) +
                                '</td>'
                            + descCell
                            + '</tr>';
        } else {
          keyPairJWTHeader += '<tr>'
                            + '<td>' + escapeHtmlText(key) + '</td>'
                            + '<td>' + escapeHtmlText(decodedJWT.header[key]) + '</td>'
                            + descCell
                            + '</tr>';
        }
      });
      keyPairJWTHeader += '</table>';
      $('#key_pair_jwt_header').html(keyPairJWTHeader);
      var TIMESTAMP_CLAIMS = ['iat', 'exp', 'nbf', 'auth_time', 'updated_at'];
      keyPairJWTPayload = '<table border="1">'
                       +   '<tr>'
                       +     '<td><b>Claim</b></td><td><b>Value</b></td><td ' +
                           'class="description-col"><b>Description</b> ' +
                           '<sup><a href="#claim-sources" title="View claim ' +
                           'description sources">†</a></sup></td>'
                       +   '</tr>'
      Object.keys(decodedJWT.payload).forEach(key => {
        var desc = claimDescriptionDictionary[key];
        var descCell = '';
        if (desc) {
          var url = claimUrlDictionary[key];
          descCell = '<td class="description-col">' + escapeHtmlText(desc)
                   + (url ? ' <a href="' + escapeHtmlText(url) + '" target="_blank" rel="noopener noreferrer">[ref]</a>' : '')
                   + '</td>';
        }
        var valueCell;
        if (typeof decodedJWT.payload[key] === "object") {
          valueCell = '<td>' + escapeHtmlText(JSON.stringify(decodedJWT.payload[key])) +
              '</td>';
        } else if (TIMESTAMP_CLAIMS.indexOf(key) !== -1 &&
                   typeof decodedJWT.payload[key] === 'number') {
          var humanDate =
              new Date(decodedJWT.payload[key] * 1000).toLocaleString(undefined,
              { timeZoneName: 'short' });
          valueCell = '<td><span class="ts-tooltip">' + escapeHtmlText(decodedJWT.payload[key])
                    + '<span class="ts-tooltip-text">' + escapeHtmlText(humanDate) + '</span>'
                    + '</span></td>';
        } else {
          valueCell = '<td>' + escapeHtmlText(decodedJWT.payload[key]) + '</td>';
        }
        keyPairJWTPayload += '<tr><td>' + escapeHtmlText(key) + '</td>' + valueCell + descCell +
            '</tr>';
      });
      keyPairJWTPayload += '</table>';
      $('#key_pair_jwt_payload').html(keyPairJWTPayload);
    });
  })
  .catch( (error) => {
    log.error("An error was encountered: " + error.stack);
  });
  log.debug("Leaving onload().");
}

function populateTable(evt, tabName) {
  log.debug("Entering populateTable().");
  var i, tabcontent, tablinks;
  tabcontent = document.getElementsByClassName("tabcontent");
  for (i = 0; i < tabcontent.length; i++) {
    tabcontent[i].style.display = "none";
  }
  tablinks = document.getElementsByClassName("tablinks");
  for (i = 0; i < tablinks.length; i++) {
    tablinks[i].className = tablinks[i].className.replace(" active", "");
  }
  document.getElementById(tabName).style.display = "block";
  evt.currentTarget.className += " active";
  log.debug("Leaving populateTable().");
}

function copyHtmlToClipboard(elementId) {
  log.debug("Entering copyHtmlToClipboard(), elementId=" + elementId);
  const el = document.getElementById(elementId);
  if (!el) {
    log.error("copyHtmlToClipboard: element not found: " + elementId);
    log.debug("Leaving copyHtmlToClipboard().");
    return false;
  }
  navigator.clipboard.writeText(el.innerHTML).catch(function(err) {
    log.error("copyHtmlToClipboard: failed to write to clipboard: " + err);
  });
  log.debug("Leaving copyHtmlToClipboard().");
  return false;
}

function buildClaimSourcesFootnote() {
  log.debug("Entering buildClaimSourcesFootnote().");
  var html = '<p><sup>†</sup> <strong>Claim descriptions were gathered from the following sources:</strong></p>';
  Object.keys(vendorClaims).forEach(function(vendor) {
    var data = vendorClaims[vendor];
    var vendorName = data['_vendor_name'] || vendor;
    var sources = data['_sources'];
    if (!sources || !sources.length) return;
    // These three come from the vendor_claims JSON in this repository rather
    // than from the network, so they are not the hole the claim tables were.
    // Escaped anyway: it is the same three-line pattern one function away, and
    // an escaped copy is the one that survives being copied.
    html += '<p><em>' + escapeHtmlText(vendorName) + ':</em></p><ul>';
    sources.forEach(function(source) {
      html += '<li><a href="' + escapeHtmlText(source.url) +
          '" target="_blank" rel="noopener noreferrer">' + source.name +
          '</a></li>';
    });
    html += '</ul>';
  });
  document.getElementById('claim-sources').innerHTML = html;
  log.debug("Leaving buildClaimSourcesFootnote().");
}

function copyToClipboard(elementId) {
  log.debug("Entering copyToClipboard(), elementId=" + elementId);
  const el = document.getElementById(elementId);
  if (!el) {
    log.error("copyToClipboard: element not found: " + elementId);
    log.debug("Leaving copyToClipboard().");
    return false;
  }
  var text = el.value;
  const toggleMap = { 'jwt_header': 'strip_newlines_header',
      'jwt_payload': 'strip_newlines_payload' };
  const toggleEl = document.getElementById(toggleMap[elementId]);
  if (toggleEl && toggleEl.checked) {
    text = text.replace(/[\r\n]/g, '');
  }
  navigator.clipboard.writeText(text).catch(function(err) {
    log.error("copyToClipboard: failed to write to clipboard: " + err);
  });
  log.debug("Leaving copyToClipboard().");
  return false;
}

function clickLink() {
  log.debug("Entering clickLink().");
  writeValuesToLocalStorage();
  log.debug("Leaving clickLink().");
  return true;
}

module.exports = {
 decodeJWT,
 verifyJWT,
 validateClaims,
 copyToClipboard,
 copyHtmlToClipboard,
 populateTable,
 clickLink
};
