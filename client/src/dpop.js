// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: dpop.js
//
// ---------------------------------------------------------------------------
// DPoP — OAuth 2.0 Demonstrating Proof of Possession, RFC 9449. The wallet's
// half, with no DOM in it.
//
// What DPoP is for, in one line: it stops a stolen access token being usable.
// A Bearer token (RFC 6750) is a password — whoever holds the bytes may spend
// them. A DPoP-bound token names a public key in its `cnf.jkt` confirmation
// claim, and every request presenting it must carry a fresh signature from the
// matching private key over THAT request's method and URI. Copying the token is
// then not enough; you would need the key too.
//
// Where it belongs in these workflows:
//
//   OID4VCI  the Token Endpoint (section 6) and every protected endpoint the
//            issuer publishes — Credential, Deferred Credential, Notification.
//            The specification names DPoP twice: the Nonce Endpoint MAY return
//            a `DPoP-Nonce` for use "when presenting an access token at the
//            Credential Endpoint", and its Security Considerations say the use
//            of DPoP is RECOMMENDED for sender-constrained access tokens,
//            because mTLS is impractical for a native-app wallet.
//
//   OID4VP   nowhere. Its own words: "the result of an OpenID4VP interaction is
//            one or more Verifiable Presentations ... instead of an Access
//            Token". There is no token in that exchange to sender-constrain,
//            and the presentation's own proof of possession is the Key Binding
//            JWT. The presentation pages say so rather than offering a switch
//            that would do nothing.
//
// DPoP is also indifferent to the credential format. It binds an OAuth access
// token, not a credential, so it applies unchanged to `dc+sd-jwt`,
// `jwt_vc_json` and `ldp_vc` — nothing here reads the format.
//
// Everything in this module returns values. The pages own their own wording.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
// The log level comes from the same configuration the pages use. A consumer
// outside the browser bundles (a node-based test loading this module directly)
// may not have one, so fall back to info rather than failing to load.
var log = bunyan.createLogger({
  name: "dpop",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

var metadataClient = require("./metadata_client");
// Digests, key generation and export by crypto_provider.js (#463): pure JS,
// on every deployment.
var provider = require("./crypto_provider");
var jws = require("./jws");
var bytes = require("./crypto_bytes");

// RFC 9449 section 4.2: the proof is explicitly typed, as RFC 8725 section 3.11
// recommends. A receiver that does not check `typ` will accept some other JWT
// the client signed with the same key as a DPoP proof, so this string is load
// bearing rather than decoration.
var PROOF_TYP = "dpop+jwt";

// The signature algorithms this wallet offers. RFC 9449 requires an asymmetric
// algorithm and forbids `none` and any MAC — a symmetric proof proves nothing,
// since the verifier would need the same secret and could mint proofs itself.
//
// ES256 first because it is what the OID4VCI credential proof already uses, so
// choosing Holder of Key (below) does not silently need a second algorithm.
//
// `importAs` and `sign` used to be here too — the Web Crypto parameters for
// turning a JWK into a key and signing with it. They are jws.js's now, along
// with the base64url, the signing input and the assembly, because the same
// two lines were also written out in vci_wallet.js and twice more in
// sd_jwt_vp.js: four copies of one mapping, and getting it wrong produces a
// Web Crypto DataError that names neither the algorithm nor the key. What is
// left here is what is genuinely this module's — how to GENERATE a key, and
// which JWK members a thumbprint is taken over (RFC 7638, where the member
// set and its order are part of the definition).
// ---------------------------------------------------------------------------
// THE ALGORITHMS COME FROM `jws.js` AND ARE NOT LISTED AGAIN HERE.
//
// This file used to carry a two-row table of its own — ES256 and RS256, with
// their Web Crypto generation parameters and the JWK members to keep — and it
// signed through `jws.js` even then. So the engine could already produce
// twenty-three asymmetric algorithms and this wallet offered two of them, for
// no reason anybody had chosen: the table was written when ES256 and RS256
// were all the issuers here advertised, and it never moved.
//
// RFC 9449 section 4.2 requires an ASYMMETRIC algorithm — never a MAC, whose
// key both ends would need, and never `none` — which is what this filter is.
// The mock STS's own dpop.js had exactly this defect and was fixed the same
// way on 2026-08-28: one table, in the crypto module, read by everything.
//
// EVERY CLASSICAL ALGORITHM THE ENGINE CAN DO IS OFFERED, whether or not
// the server accepts it: the page shows the server's own advertised list
// beside this choice (`vc_dpop_server_algs`), so picking something it will
// refuse is a thing a person can do ON PURPOSE and watch fail, which is what a
// debugger is for.
//
// THE POST-QUANTUM ONES WHOSE THUMBPRINT IS DEFINED, AND NO OTHERS.
//
// A DPoP key is bound to the token through `cnf.jkt`, the JWK Thumbprint.
// RFC 7638 defines the required members for `RSA`, `EC`, `OKP` and `oct`, and
// this file used to exclude every post-quantum algorithm on that ground: an
// ML-DSA key is `kty: "AKP"`, and with no registered member list there was no
// value to put in `cnf.jkt` and the proof would bind to nothing.
//
// RFC 9964 closed that gap. Its section 4 registers the AKP thumbprint members
// — `alg`, `kty`, `pub`, in that lexicographic order (THUMBPRINT_MEMBERS
// below) — so an ML-DSA DPoP key now has a name a server can compare, and
// iya-sts advertises ML-DSA-44/65/87 in `dpop_signing_alg_values_supported`
// and binds `cnf.jkt` with exactly that thumbprint.
//
// ONLY THE THREE ML-DSA PARAMETER SETS, because they are the only AKP `alg`
// values RFC 9964 registers. SLH-DSA, FN-DSA and the composites carry
// `kty: "AKP"` in this engine too, but their `alg` names are drafts: a
// thumbprint over an unregistered `alg` is a value two implementations can
// disagree about, and a binding nobody else can recompute is no binding. The
// Digital Signature and JWT Tools pages offer all of them, because there the
// signature is the whole artifact; here it is a binding.
var DPOP_PQ_ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

var ASYMMETRIC_ALGS = jws.algIds().filter(function (alg) {
  if (alg === "none" || alg.indexOf("HS") === 0) {
    return false;
  }
  return jws.algSpec(alg).family !== "pq" || DPOP_PQ_ALGS.indexOf(alg) >= 0;
});

var DEFAULT_ALG = "ES256";

// Callers that return a promise turn this into a REJECTION rather than letting
// it escape synchronously. A function whose contract is "returns a promise" but
// which sometimes throws before returning one cannot be handled with
// `.catch()`, so a misconfigured algorithm would take the page down instead of
// filling in a status line — which is exactly what tests/dpop.js caught on its
// first run.
function algOrThrow(alg) {
  log.debug("Entering algOrThrow().");
  var name = alg || DEFAULT_ALG;
  if (ASYMMETRIC_ALGS.indexOf(name) === -1) {
    throw new Error("DPoP: " + name +
                    " is not an algorithm this wallet can sign with. " +
                    "RFC 9449 requires an asymmetric JWS algorithm; this " +
                        "page offers " +
                    ASYMMETRIC_ALGS.join(", ") + ".");
  }
  log.debug("Leaving algOrThrow().");
  return name;
}

// ---------------------------------------------------------------------------
// The DPoP key pair.
//
// Only the public half ever leaves the browser, and it leaves in the clear: it
// travels in the `jwk` header of every proof, because the receiver has no other
// way to check the signature on a first request. That is not a weakness — the
// point is not to keep the key secret but to make the token useless without the
// PRIVATE half.
// ---------------------------------------------------------------------------
// The private half as a JWK, and a DPoP key has to become one: it is PERSISTED
// between page loads, so it must survive JSON.
//
// `jws.generateKey()` hands back what each algorithm's engine uses, and that is
// two different things — a **PEM string** for the RSA algorithms, which is what
// node-forge and Web Crypto both read, and **raw bytes** for the curve and
// post-quantum ones. `jws.privateJwk()` writes the second kind and refuses the
// first BY NAME ("No raw private JWK for alg=RS256"), which is correct of it:
// an RSA private key is eight big integers and there is nothing raw to encode.
//
// So the RSA case goes through Web Crypto, which does know how to write one.
// Returning the generated key unconverted is what broke tests/dpop_vectors.js
// with `importKey: 2nd argument can not be converted to a dictionary` — a
// message four frames from the cause and naming none of this.
function privateJwkOf(alg, pair) {
  log.debug("Entering privateJwkOf(). alg=" + alg);
  if (typeof pair.privateKey !== "string") {
    log.debug("Leaving privateJwkOf(). Raw key material.");
    return Promise.resolve(jws.privateJwk(alg, pair.privateKey,
                                          pair.publicKey));
  }
  // A PEM: crypto_provider.js reads it and writes the JWK (#463), so this
  // works on a plain-HTTP page as well.
  var jwk;
  try {
    jwk = provider.exportKey(provider.importKey(pair.privateKey), "jwk");
  } catch (e) {
    log.debug("Leaving privateJwkOf(). Unreadable PEM.");
    return Promise.reject(e);
  }
  log.debug("Leaving privateJwkOf(). Provider export.");
  return Promise.resolve(jwk);
}

function generateKeyPair(alg) {
  log.debug("Entering generateKeyPair(). alg=" + (alg || DEFAULT_ALG));
  var name = alg || DEFAULT_ALG;
  try {
    algOrThrow(name);
  } catch (e) {
    // Rejected rather than thrown, for the reason given at algOrThrow().
    log.debug("Leaving generateKeyPair(). Refused: " + e.message);
    return Promise.reject(e);
  }
  // Generated by the ENGINE, which knows how to make a key for every algorithm
  // it can sign with — including the ones Web Crypto cannot generate at all.
  // This used to call crypto.subtle.generateKey() with parameters from the
  // local table, which is why the local table existed and why it could only
  // ever hold what Web Crypto happened to support.
  log.debug("Leaving generateKeyPair().");
  return Promise.resolve(jws.generateKey(name))
    .then(function (pair) {
      // BOTH HALVES AS JWKs, and the private one matters more than it looks:
      // a DPoP key is PERSISTED between page loads, so it has to survive
      // JSON — `generateKey()` hands back whatever the algorithm's engine
      // uses (a CryptoKey for the Web Crypto ones, bytes for others) and
      // none of those serialize. Returning the raw key here broke
      // tests/dpop_vectors.js with `importKey: 2nd argument can not be
      // converted to a dictionary`, which names the symptom four frames from
      // the cause.
      return Promise.all([
        jws.publicJwk(name, pair.publicKey),
        privateJwkOf(name, pair)
      ]).then(function (jwks) {
        return { alg: name,
                 // No `kid`: a DPoP proof identifies its key BY VALUE in the
                 // header, and a name for it would be a member the receiver
                 // has no way to resolve.
                 publicJwk: jwks[0],
                 privateJwk: jwks[1] };
      });
    });
}


// A key pair read back from storage carries no algorithm of its own, so it is
// inferred from the key type. This is also the guard that stops an `oct` key
// being used: RFC 9449 forbids a MAC, and a symmetric key has no public half to
// put in the header at all.
function algOfJwk(jwk) {
  log.debug("Entering algOfJwk().");
  if (!jwk || typeof jwk !== "object") {
    log.debug("Leaving algOfJwk().");
    return "";
  }
  // The curve decides the algorithm, and each curve has exactly one: signing a
  // P-384 key with ES256 would hash with SHA-256 and produce a signature no
  // verifier accepts. This knew P-256 alone, so a stored P-384 or Ed25519 key
  // mapped to "" and the wallet reported it as a key it could not sign with —
  // which stopped being true when the engine started offering those curves.
  if (jwk.kty === "EC") {
    var byCurve = { "P-256": "ES256", "P-384": "ES384", "P-521": "ES512",
                    "secp256k1": "ES256K" };
    log.debug("Leaving algOfJwk(). EC " + jwk.crv + ".");
    return byCurve[jwk.crv] || "";
  }
  if (jwk.kty === "OKP") {
    // RFC 8037: one registered `alg` and the curve in the key, which is why
    // this returns the ENGINE's identifier — the caller signs with it, and
    // proof() turns it into the registered `EdDSA` for the header.
    var byOkp = { Ed25519: "EdDSA-Ed25519", Ed448: "EdDSA-Ed448" };
    log.debug("Leaving algOfJwk(). OKP " + jwk.crv + ".");
    return byOkp[jwk.crv] || "";
  }
  if (jwk.kty === "AKP") {
    // RFC 9964 makes `alg` a REQUIRED member of an AKP key, because `pub` and
    // `priv` are opaque bytes whose meaning only the algorithm gives — so the
    // key names its own algorithm and nothing has to be inferred. Only the
    // ones this wallet may bind are returned (DPOP_PQ_ALGS, above).
    log.debug("Leaving algOfJwk(). AKP " + jwk.alg + ".");
    return DPOP_PQ_ALGS.indexOf(jwk.alg) >= 0 ? jwk.alg : "";
  }
  if (jwk.kty === "RSA") {
    // RS256 rather than PS256 or a longer hash: an RSA JWK says nothing about
    // which of the six RSA algorithms made it, and RS256 is what this wallet
    // generates by default. A key that was made for another one carries its
    // own `alg`, which proof() reads first.
    log.debug("Leaving algOfJwk(). RSA.");
    return "RS256";
  }
  log.debug("Leaving algOfJwk().");
  return "";
}

// ---------------------------------------------------------------------------
// The JWK Thumbprint — RFC 7638, and the value that appears as `cnf.jkt` in a
// DPoP-bound access token (RFC 9449 section 6.1).
//
// Three things make this easy to get subtly wrong, and all three produce a
// thumbprint that looks perfectly well formed and matches nothing:
//
//   * only the REQUIRED members of the key type are included. `kid`, `alg`,
//     `use`, `key_ops` and `ext` are excluded — a key that gained a `kid` would
//     otherwise stop matching its own token.
//   * they are ordered LEXICOGRAPHICALLY by member name, which is not the order
//     Web Crypto exports them in.
//   * the JSON carries no whitespace at all.
//
// Checked against two published vectors: the EC key in RFC 9449's own worked
// example, whose thumbprint the same document prints as
// `0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I`, and the RSA key in RFC 7638
// section 3.1.
//
// `AKP` is RFC 9964 section 4's: `alg` is a required member there, unlike
// every other key type, because an ML-DSA-44 and an ML-DSA-65 `pub` are both
// just bytes and the thumbprint has to tell the two keys apart. iya-sts's
// `common/crypto.js` carries the same list, so the `cnf.jkt` it binds is the
// one this computes.
// ---------------------------------------------------------------------------
var THUMBPRINT_MEMBERS = {
  AKP: ["alg", "kty", "pub"],
  EC: ["crv", "kty", "x", "y"],
  RSA: ["e", "kty", "n"],
  OKP: ["crv", "kty", "x"],
  oct: ["k", "kty"]
};

function canonicalJwk(jwk) {
  log.debug("Entering canonicalJwk(). kty=" + (jwk && jwk.kty));
  if (!jwk || !jwk.kty) {
    throw new Error("a JWK Thumbprint needs a key with a kty.");
  }
  var members = THUMBPRINT_MEMBERS[jwk.kty];
  if (!members) {
    throw new Error("cannot compute a JWK Thumbprint for kty " + jwk.kty +
                    ": RFC 7638 and RFC 9964 define the required members per " +
                    "key type and this is not one of them.");
  }
  var missing = members.filter(function (m) {
    return jwk[m] === undefined || jwk[m] === null || jwk[m] === "";
  });
  if (missing.length) {
    throw new Error("this " + jwk.kty + " key is missing " +
                    missing.join(", ") +
                    ", which RFC 7638 requires in the thumbprint input.");
  }
  // Built member by member in the specification's order rather than by sorting
  // the key's own members, so a key carrying extras cannot change the result.
  var parts = members.map(function (m) {
    return JSON.stringify(m) + ":" + JSON.stringify(jwk[m]);
  });
  log.debug("Leaving canonicalJwk().");
  return "{" + parts.join(",") + "}";
}

function thumbprint(jwk) {
  log.debug("Entering thumbprint().");
  var canonical = canonicalJwk(jwk);
  log.debug("Leaving thumbprint().");
  return Promise.resolve(provider.digest("sha256",
      new TextEncoder().encode(canonical)))
    .then(function (digest) {
      log.debug("Leaving thumbprint().");
      return metadataClient.bytesToB64u(digest);
    });
}

// ---------------------------------------------------------------------------
// `htu` — RFC 9449 section 4.2: "the HTTP target URI ... without query and
// fragment parts".
//
// Section 4.3 also asks a receiver to apply RFC 3986 syntax-based and
// scheme-based normalization before comparing, so the sender does the same
// thing here and the two agree: a default port is dropped, the scheme and host
// are lowercased. Without that, `https://issuer.example:443/credential` and
// `https://issuer.example/credential` are the same endpoint and a byte
// comparison rejects the proof — a false negative that looks exactly like an
// attack.
// ---------------------------------------------------------------------------
function htuFor(url) {
  log.debug("Entering htuFor(). url=" + url);
  var parsed;
  try {
    parsed = new URL(String(url));
  } catch (e) {
    // Not something this wallet can normalize. Hand back what came in rather
    // than inventing a URL: the receiver's own comparison will refuse it, which
    // is a better failure than a proof that quietly claims the wrong endpoint.
    log.debug("Leaving htuFor(). Not a parseable URL; passing it through.");
    return String(url || "");
  }
  var scheme = parsed.protocol.toLowerCase();
  var host = parsed.hostname.toLowerCase();
  var port = parsed.port;
  if ((scheme === "https:" && port === "443") || (scheme === "http:" &&
      port === "80")) {
    port = "";
  }
  var htu = scheme + "//" + host + (port ? ":" + port : "") + parsed.pathname;
  log.debug("Leaving htuFor(). htu=" + htu);
  return htu;
}

// `ath` — RFC 9449 section 4.2: the base64url of the SHA-256 of the ASCII
// encoding of the access token's value. Sent whenever the proof accompanies an
// access token, and it is what stops a proof captured from one request being
// replayed alongside a DIFFERENT token.
function athFor(accessToken) {
  log.debug("Entering athFor().");
  // ASCII, as the specification says. An access token is a JWT here, so it is
  // already ASCII; encoding it as UTF-8 would agree for every legal token and
  // disagree silently for an illegal one.
  var bytes = new Uint8Array(String(accessToken).length);
  for (var i = 0; i < bytes.length; i++) {
    bytes[i] = String(accessToken).charCodeAt(i) & 0x7f;
  }
  log.debug("Leaving athFor().");
  return Promise.resolve(provider.digest("sha256", bytes))
    .then(function (digest) {
    log.debug("Leaving athFor().");
    return metadataClient.bytesToB64u(digest);
  });
}

// `jti` — RFC 9449 section 4.2 asks for at least 96 bits of pseudorandom data,
// so the receiver can detect a replayed proof. 128 bits here.
function newJti() {
  log.debug("Entering newJti().");
  var bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  log.debug("Leaving newJti().");
  return metadataClient.bytesToB64u(bytes);
}

// ---------------------------------------------------------------------------
// The proof itself.
//
// One per HTTP request, and never reusable: it names the method and the URI it
// was made for, so the proof that bought the access token at the token endpoint
// cannot be presented at the credential endpoint.
// ---------------------------------------------------------------------------
function proof(opts) {
  log.debug("Entering proof(). htm=" + opts.htm + ", htu=" + opts.htu +
            ", withToken=" + (opts.accessToken ? "yes" : "no") +
            ", withNonce=" + (opts.nonce ? "yes" : "no"));
  var key = opts.key || {};
  var alg = key.alg || algOfJwk(key.publicJwk) || DEFAULT_ALG;
  try {
    // The CHECK, not a lookup: RFC 9449 forbids `none` and every MAC — a
    // symmetric proof proves nothing, since the verifier would hold the same
    // secret and could mint proofs itself. jws.js will sign whatever JOSE
    // registers, so this refusal has to stay here, where the rule is.
    algOrThrow(alg);
  } catch (e) {
    log.debug("Leaving proof(). Refused: " + e.message);
    return Promise.reject(e);
  }
  // THE HEADER CARRIES THE REGISTERED `alg`, WHICH IS NOT ALWAYS THE ENGINE'S
  // NAME FOR IT. `jws.js` distinguishes the two Edwards curves internally as
  // `EdDSA-Ed25519` and `EdDSA-Ed448` because it has to choose a curve to sign
  // on — but RFC 8037 registers ONE algorithm value, `EdDSA`, and puts the
  // curve in the key's `crv` instead. A proof whose header said
  // `alg: "EdDSA-Ed25519"` would name an algorithm no registry has and no
  // server would accept, and `jws.js` refuses to sign it: "The supplied header
  // says alg=EdDSA-Ed25519 but EdDSA was selected."
  var header = { typ: PROOF_TYP, alg: jws.algSpec(alg).alg,
                 jwk: key.publicJwk };
  var payload = {
    jti: opts.jti || newJti(),
    htm: String(opts.htm || "POST").toUpperCase(),
    htu: htuFor(opts.htu),
    iat: Math.floor(Date.now() / 1000)
  };
  // A server-supplied nonce, when there is one. The server asks for it by
  // answering `use_dpop_nonce` with a `DPoP-Nonce` header, which is what makes
  // the proof's freshness the SERVER's judgement rather than a matter of
  // trusting the client's clock.
  if (opts.nonce) payload.nonce = opts.nonce;
  log.debug("Leaving proof().");
  return Promise.resolve(opts.accessToken ? athFor(opts.accessToken) : null)
    .then(function (ath) {
      if (ath) payload.ath = ath;
      // The header is handed over VERBATIM, member order included: a DPoP
      // proof is the base64url of these exact bytes, and RFC 9449 §4.2 fixes
      // what is in it, so nothing may re-order or add to it. jws.js does the
      // rest — the signing input, the Web Crypto parameters for this `alg`,
      // and the knowledge that an ECDSA signature comes back as the raw r||s
      // pair JWS already wants.
      return jws.signJwsAsync({
        algId: alg,
        protectedHeader: header,
        payload: payload,
        privateKey: { jwk: key.privateJwk },
        // THE PURE-JS BACKEND, for every alg (#463, step 2c). This chose
        // Web Crypto where crypto.subtle knew the alg, which made a DPoP
        // proof depend on a secure context; jws.js's default backend is
        // crypto_provider.js and works on every deployment.
        backend: "js"
      }).then(function (signed) {
        log.debug("Leaving proof().");
        return { proof: signed.serialized, header: header, payload: payload };
      });
    });
}

// RFC 9449 section 7.1: a DPoP-bound token is presented with the `DPoP`
// authentication scheme, NOT `Bearer`. Presenting it as a Bearer token is a
// protocol error even though the bytes are identical, and a resource server
// that accepts either has thrown away the binding.
function authorizationHeader(accessToken) {
  log.debug("Entering authorizationHeader().");
  log.debug("Leaving authorizationHeader().");
  return "DPoP " + accessToken;
}

// Did the server ask for a nonce? RFC 9449 sections 8 and 9: the authorization
// server answers 400 with `error: use_dpop_nonce`, a resource server answers
// 401 with the same error in `WWW-Authenticate`, and both supply the nonce in a
// `DPoP-Nonce` response header. Either way the client retries ONCE with it.
function nonceRequested(status, body, headers) {
  log.debug("Entering nonceRequested(). status=" + status);
  var wanted = false;
  if (body && body.error === "use_dpop_nonce") wanted = true;
  var authenticate = headers && (headers["www-authenticate"] ||
      headers["WWW-Authenticate"]);
  if (authenticate && /use_dpop_nonce/.test(String(authenticate))) wanted =
      true;
  var nonce = headers ? (headers["dpop-nonce"] || headers["DPoP-Nonce"] ||
      "") : "";
  log.debug("Leaving nonceRequested(). wanted=" + wanted + ", supplied=" +
            (nonce ? "yes" : "no"));
  return { wanted: wanted, nonce: String(nonce || "") };
}

// The `DPoP-Nonce` a fetch() Response carries, if any. Its own function because
// a Headers object is case-insensitive while a plain object is not, and both
// turn up here (the pages pass Headers, the tests pass objects).
function nonceFromResponse(response) {
  log.debug("Entering nonceFromResponse().");
  if (!response || !response.headers) {
    log.debug("Leaving nonceFromResponse().");
    return "";
  }
  if (typeof response.headers.get === "function") {
    log.debug("Leaving nonceFromResponse().");
    return response.headers.get("DPoP-Nonce") || "";
  }
  log.debug("Leaving nonceFromResponse().");
  return response.headers["dpop-nonce"] || response.headers["DPoP-Nonce"] || "";
}

module.exports = {
  PROOF_TYP: PROOF_TYP,
  ALGS: ASYMMETRIC_ALGS,
  PQ_ALGS: DPOP_PQ_ALGS,
  DEFAULT_ALG: DEFAULT_ALG,
  generateKeyPair: generateKeyPair,
  algOfJwk: algOfJwk,
  canonicalJwk: canonicalJwk,
  thumbprint: thumbprint,
  htuFor: htuFor,
  athFor: athFor,
  newJti: newJti,
  proof: proof,
  authorizationHeader: authorizationHeader,
  nonceRequested: nonceRequested,
  nonceFromResponse: nonceFromResponse
};
