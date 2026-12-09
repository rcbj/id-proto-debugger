// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: vc_wallet_pq.js
//
// ---------------------------------------------------------------------------
// The in-browser OpenID4VCI / OpenID4VP wallet with post-quantum algorithms
// at every phase, in node. holder_key_algs.js signs with an ML-DSA holder
// key; this file holds the rest of what the wallet had to grow for a
// credential issued and presented with RFC 9964's ML-DSA and the ML-KEM and
// HPKE Key Encryption JWE algorithms:
//
//   1. OID4VCI section 10, the REQUEST: which of the issuer's published
//      keys the wallet encrypts to (the first usable in the issuer's order,
//      or the one the person chose by alg), and that each JWE it makes —
//      RSA-OAEP-256, ECDH-ES, ML-KEM-768, HPKE-10-KE (X-Wing) — opens with
//      the issuer's private key, kid echoed and alg the key's own. An HPKE
//      INTEGRATED key (no `enc`) is skipped, as section 10 needs a JWE with
//      an `enc`.
//   2. Section 10, the RESPONSE: the alg the wallet makes its key for
//      (responseEncryptionAlgFor()), and that a response sealed to that key
//      by an issuer opens with the wallet's half, for every alg it offers;
//      a JWE whose alg is not the key's is refused.
//   3. Verifying an ML-DSA-65 issuer: metadata_client.verifyJwsWithJwks()
//      — behind signed_metadata, "Verify Again", DID Configuration linkage
//      and "Verify Issuer Key" — accepts an ML-DSA-65 JWT under its AKP key
//      and refuses it under the wrong one, as it does EdDSA and ES256K,
//      which it now reaches through jws.js too.
//   4. did:key and did:jwk for an ML-DSA key (the SIOPv2 subject and a DID
//      document's key), and the SIOPv2 ID Token signed with one under all
//      three subject syntaxes.
//   5. AKP in the comparisons the wallet's pages make: samePublicKey(),
//      publicHalfOf(), a DID document's publicPart().
//   6. Presentation step 3's banner names the response mode the request
//      used (direct_post.jwt), not the use case's direct_post.
//
// No browser and no services.
// ---------------------------------------------------------------------------

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const nodeCrypto = require("crypto");

var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "vc_wallet_pq",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

function repoRoot() {
  log.debug("Entering repoRoot().");
  var candidates = [path.resolve(__dirname, ".."),
                    path.resolve(__dirname, "..", "source-tree")];
  for (var i = 0; i < candidates.length; i++) {
    if (fs.existsSync(path.join(candidates[i], "client", "package.json"))) {
      log.debug("Leaving repoRoot(). " + candidates[i]);
      return candidates[i];
    }
  }
  log.debug("Leaving repoRoot(). None found.");
  return candidates[0];
}

const SRC = path.join(repoRoot(), "client", "src");
const paths = require("./module_paths.js");
function load(name) {
  log.debug("Entering load(). " + name);
  log.debug("Leaving load().");
  return paths.requireSharedModule([path.join(SRC, name)],
                                   "client/src/" + name);
}
const wallet = load("vci_wallet.js");
const joseJwe = load("jose_jwe.js");
const jws = load("jws.js");
const metadataClient = load("metadata_client.js");
const didLib = load("did.js");
const vpProtocols = load("vp_protocols.js");
const sdJwtVc = load("sd_jwt_vc.js");
const sdJwtVp = load("sd_jwt_vp.js");

const BODY = { credential_configuration_id: "IdentityCredential",
               proofs: { jwt: ["a.b.c"] } };

function headerOf(compact) {
  log.debug("Entering headerOf().");
  log.debug("Leaving headerOf().");
  return JSON.parse(Buffer.from(compact.split(".")[0], "base64url"));
}

// The issuer's side of section 10: a key of each kind, its private half
// kept to open what the wallet sends.
function issuerKeys() {
  log.debug("Entering issuerKeys().");
  var out = {};
  var rsa = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  var rsaPub = rsa.publicKey.export({ format: "jwk" });
  rsaPub.alg = "RSA-OAEP-256";
  out["RSA-OAEP-256"] = { pub: rsaPub, priv: rsa.privateKey };
  var ec = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  var ecPub = ec.publicKey.export({ format: "jwk" });
  ecPub.alg = "ECDH-ES";
  out["ECDH-ES"] = { pub: ecPub,
                     priv: ec.privateKey.export({ format: "jwk" }) };
  ["ML-KEM-768", "HPKE-10-KE", "HPKE-10"].forEach(function (alg) {
    var pair = joseJwe.generateKemKeyPair(alg);
    out[alg] = { pub: pair.publicJwk, priv: pair.privateJwk };
  });
  Object.keys(out).forEach(function (alg) {
    out[alg].pub.kid = "req-" + alg;
    out[alg].pub.use = "enc";
  });
  log.debug("Leaving issuerKeys().");
  return out;
}

// RSA-OAEP-256 the wallet writes by hand (as it always did), so the issuer
// side opens it with node; everything else through jose_jwe.js.
function openRequest(jwe, key, alg) {
  log.debug("Entering openRequest(). " + alg);
  if (alg !== "RSA-OAEP-256") {
    log.debug("Leaving openRequest(). By jose_jwe.js.");
    return joseJwe.decryptCompact({ jwe: jwe, key: key.priv })
      .then(function (opened) {
        return JSON.parse(Buffer.from(opened.plaintext).toString("utf8"));
      });
  }
  var p = jwe.split(".");
  var cek = nodeCrypto.privateDecrypt({ key: key.priv,
    padding: nodeCrypto.constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: "sha256" }, Buffer.from(p[1], "base64url"));
  var decipher = nodeCrypto.createDecipheriv("aes-" + cek.length * 8 + "-gcm",
    cek, Buffer.from(p[2], "base64url"));
  decipher.setAAD(Buffer.from(p[0], "ascii"));
  decipher.setAuthTag(Buffer.from(p[4], "base64url"));
  var text = Buffer.concat([decipher.update(Buffer.from(p[3], "base64url")),
                            decipher.final()]).toString("utf8");
  log.debug("Leaving openRequest(). By node.");
  return Promise.resolve(JSON.parse(text));
}

async function requestEncryption() {
  log.debug("Entering requestEncryption().");
  var keys = issuerKeys();
  // The issuer's order: integrated HPKE first (unusable), then RSA, X-Wing,
  // ML-KEM-768 and ECDH-ES.
  var order = ["HPKE-10", "RSA-OAEP-256", "HPKE-10-KE", "ML-KEM-768",
               "ECDH-ES"];
  var meta = { credential_request_encryption: {
    jwks: { keys: order.map(function (a) {
      return keys[a].pub;
    }) },
    enc_values_supported: ["A256GCM"], encryption_required: false } };

  var first = wallet.requestEncryptionOffer(meta, "");
  assert.ok(first.usable, "an offer with usable keys is usable");
  assert.strictEqual(first.alg, "RSA-OAEP-256",
    "no choice: the first usable key in the issuer's order");
  assert.ok(/first key the issuer lists/.test(first.reason),
    "and the note says why: " + first.reason);
  assert.deepStrictEqual(first.candidates.map(function (c) {
    return c.alg;
  }), ["RSA-OAEP-256", "HPKE-10-KE", "ML-KEM-768", "ECDH-ES"],
    "every usable key is a candidate, HPKE-10 (integrated) is not");
  assert.deepStrictEqual(first.candidates.filter(function (c) {
    return c.postQuantum;
  }).map(function (c) {
    return c.alg;
  }), ["HPKE-10-KE", "ML-KEM-768"], "the post-quantum ones are marked");

  for (const alg of ["RSA-OAEP-256", "ECDH-ES", "ML-KEM-768",
                     "HPKE-10-KE"]) {
    var offer = wallet.requestEncryptionOffer(meta, alg);
    assert.strictEqual(offer.alg, alg, alg + ": the chosen key's alg");
    assert.strictEqual(offer.kid, "req-" + alg, alg + ": its kid");
    assert.ok(/chosen on this page/.test(offer.reason),
      alg + ": the note says it was chosen: " + offer.reason);
    var jwe = await wallet.encryptRequestBody(BODY, offer);
    var h = headerOf(jwe);
    assert.strictEqual(h.alg, alg, alg + ": the JWE's alg is the key's");
    assert.strictEqual(h.kid, "req-" + alg, alg + ": the kid is echoed");
    assert.strictEqual(h.enc, "A256GCM", alg + ": the enc the issuer lists");
    if (alg === "ML-KEM-768" || alg === "HPKE-10-KE") {
      assert.ok(h.ek, alg + ": the header carries the KEM's ek");
    }
    assert.deepStrictEqual(await openRequest(jwe, keys[alg], alg), BODY,
      alg + ": the issuer opens the request with its private key");
    log.info("PASS request encryption to " + alg + ": " + offer.reason);
  }
  var missing = wallet.requestEncryptionOffer(meta, "ML-KEM-1024");
  assert.strictEqual(missing.alg, "RSA-OAEP-256",
    "a choice the issuer has no key for falls back to its first usable key");
  log.debug("Leaving requestEncryption().");
}

async function responseEncryption() {
  log.debug("Entering responseEncryption().");
  assert.ok(wallet.RESPONSE_ENC_ALGS.indexOf("ML-KEM-768") !== -1 &&
            wallet.RESPONSE_ENC_ALGS.indexOf("HPKE-10-KE") !== -1 &&
            wallet.RESPONSE_ENC_ALGS.indexOf("ECDH-ES") !== -1 &&
            wallet.RESPONSE_ENC_ALGS.indexOf("RSA-OAEP-256") !== -1,
            "the response menu offers RSA-OAEP-256, ECDH-ES, ML-KEM-768 and " +
            "HPKE-10-KE");
  assert.ok(wallet.RESPONSE_ENC_ALGS.indexOf("HPKE-10") === -1,
            "but no integrated HPKE alg, which has no enc");
  var listed = ["RSA-OAEP-256", "ECDH-ES", "ML-KEM-768", "HPKE-10-KE"];
  assert.strictEqual(wallet.responseEncryptionAlgFor(listed, "").alg,
                     "RSA-OAEP-256", "no choice: RSA-OAEP-256");
  assert.strictEqual(wallet.responseEncryptionAlgFor(["ML-KEM-768"], "").alg,
                     "ML-KEM-768", "no choice and no RSA: the issuer's list");
  var chosen = wallet.responseEncryptionAlgFor(listed, "HPKE-10-KE");
  assert.strictEqual(chosen.alg, "HPKE-10-KE", "the person's choice");
  assert.ok(chosen.advertised, "which the issuer advertises");
  assert.ok(wallet.isPostQuantumJweAlg("HPKE-10-KE") &&
            wallet.isPostQuantumJweAlg("ML-KEM-768") &&
            !wallet.isPostQuantumJweAlg("ECDH-ES") &&
            !wallet.isPostQuantumJweAlg("RSA-OAEP-256"),
            "post-quantum is ML-KEM and X-Wing, not ECDH-ES or RSA");

  var reply = { credentials: [{ credential: "eyJ.x.y" }],
                notification_id: "n-1" };
  for (const alg of ["RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW",
                     "ML-KEM-768", "ML-KEM-768+A192KW", "HPKE-10-KE",
                     "HPKE-0-KE"]) {
    var material = await wallet.generateResponseEncryptionKey("A256GCM", alg);
    assert.strictEqual(material.alg, alg, alg + ": the key is made for it");
    assert.ok(!material.publicJwk.d && !material.publicJwk.priv,
              alg + ": the jwk sent carries no private member");
    var sealed = await joseJwe.encryptCompact({ alg: alg, enc: "A256GCM",
      plaintext: JSON.stringify(reply), key: material.publicJwk });
    assert.deepStrictEqual(await wallet.decryptJweResponse(sealed.jwe,
                           material), reply,
      alg + ": the issuer's response opens with the wallet's key");
    log.info("PASS response encryption with " + alg + " (" +
             material.publicJwk.kty + " key).");
  }
  var rsa = await wallet.generateResponseEncryptionKey("A256GCM",
                                                       "RSA-OAEP-256");
  var kem = await wallet.generateResponseEncryptionKey("A256GCM",
                                                       "ML-KEM-768");
  var wrongAlg = await joseJwe.encryptCompact({ alg: "ML-KEM-768",
    enc: "A256GCM", plaintext: JSON.stringify(reply), key: kem.publicJwk });
  var refused = "";
  try {
    await wallet.decryptJweResponse(wrongAlg.jwe, rsa);
  } catch (e) {
    refused = e.message;
  }
  assert.ok(refused, "a response whose alg is not the key's is refused");
  log.debug("Leaving responseEncryption().");
}

function signedCompact(alg, privJwk, header, payload) {
  log.debug("Entering signedCompact(). " + alg);
  var spec = jws.algSpec(alg);
  var input = Buffer.from(JSON.stringify(header)).toString("base64url") +
      "." + Buffer.from(JSON.stringify(payload)).toString("base64url");
  var sig = jws.signOctets(spec, jws.jwkToKey(spec, privJwk, true),
                           new TextEncoder().encode(input));
  log.debug("Leaving signedCompact().");
  return input + "." + Buffer.from(sig).toString("base64url");
}

async function issuerSignatures() {
  log.debug("Entering issuerSignatures().");
  var decoy = jws.generateKey("ES256");
  var decoyJwk = jws.publicJwk("ES256", decoy.publicKey);
  decoyJwk.kid = "decoy";
  for (const alg of ["ML-DSA-65", "ML-DSA-44", "ML-DSA-87", "Ed25519",
                     "ES256K"]) {
    var k = jws.generateKey(alg);
    var pub = jws.publicJwk(alg, k.publicKey);
    var priv = jws.privateJwk(alg, k.privateKey, k.publicKey);
    pub.kid = "issuer-key";
    var token = signedCompact(alg, priv, { alg: jws.algSpec(alg).alg,
      kid: "issuer-key", typ: "dc+sd-jwt" }, { iss: "https://issuer.example",
      vct: "urn:example" });
    var v = await metadataClient.verifyJwsWithJwks(token,
      { keys: [decoyJwk, pub] }, "the credential");
    assert.ok(v.valid, alg + ": verifies under the issuer's key");
    assert.strictEqual(v.kid, "issuer-key", alg + ": and names it");
    var other = jws.generateKey(alg);
    var otherPub = jws.publicJwk(alg, other.publicKey);
    otherPub.kid = "issuer-key";
    var wrong = await metadataClient.verifyJwsWithJwks(token,
      { keys: [otherPub] }, "the credential");
    assert.ok(!wrong.valid, alg + ": not under another key");
    if (pub.kty === "AKP") {
      var swapped = Object.assign({}, pub, { alg: alg === "ML-DSA-65" ?
        "ML-DSA-44" : "ML-DSA-65" });
      var mislabelled = await metadataClient.verifyJwsWithJwks(token,
        { keys: [swapped] }, "the credential");
      assert.ok(!mislabelled.valid,
        alg + ": not under an AKP key labelled for another parameter set");
      // A DID document's key, as "Verify Issuer Key" reads it.
      var doc = didLib.publicPart(Object.assign({ d: "x", priv: "y" }, pub));
      assert.deepStrictEqual(doc, { kty: "AKP", alg: alg, pub: pub.pub },
        alg + ": a DID document's key keeps alg and pub, drops priv");
      var fromDoc = await metadataClient.verifyJwsWithJwks(token,
        { keys: [doc] }, "the credential");
      assert.ok(fromDoc.valid, alg + ": and verifies from the document");
    }
    log.info("PASS " + alg + " issuer signature verifies in " +
             "metadata_client, and not under another key.");
  }
  log.debug("Leaving issuerSignatures().");
}

async function didsAndSiop() {
  log.debug("Entering didsAndSiop().");
  for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]) {
    var key = await wallet.generateHolderKeyPair(alg);
    var didKey = didLib.jwkToDidKey(key.publicJwk);
    assert.ok(/^did:key:z/.test(didKey), alg + ": a did:key");
    assert.deepStrictEqual(didLib.didKeyToJwk(didKey),
      { kty: "AKP", alg: alg, pub: key.publicJwk.pub },
      alg + ": the did:key decodes to the same AKP key");
    var code = { "ML-DSA-44": 0x1210, "ML-DSA-65": 0x1211,
                 "ML-DSA-87": 0x1212 }[alg];
    var row = didLib.CODECS.filter(function (c) {
      return c.code === code;
    })[0];
    assert.ok(row && row.alg === alg, alg + ": multicodec 0x" +
              code.toString(16));
    for (const syntax of vpProtocols.SUBJECT_SYNTAXES) {
      var made = await vpProtocols.selfIssuedIdToken({ syntax: syntax,
        privateJwk: key.privateJwk, aud: "x509_hash:v", nonce: "n" });
      assert.strictEqual(made.header.alg, alg,
        alg + " " + syntax + ": the ID Token is signed " + alg);
      assert.strictEqual(made.payload.iss, made.payload.sub,
        alg + " " + syntax + ": iss is sub");
      var spec = jws.algSpec(alg);
      var p = made.jwt.split(".");
      assert.ok(jws.verifyOctets(spec, jws.jwkToKey(spec, key.publicJwk,
        false), Buffer.from(p[0] + "." + p[1]), Buffer.from(p[2],
        "base64url")), alg + " " + syntax + ": and verifies");
      if (made.payload.sub_jwk) {
        assert.deepStrictEqual(made.payload.sub_jwk, { kty: "AKP", alg: alg,
          pub: key.publicJwk.pub }, alg + ": sub_jwk is the AKP key");
      }
    }
    log.info("PASS " + alg + ": did:key round trip, and a SIOPv2 ID Token " +
             "under every subject syntax.");
  }
  log.debug("Leaving didsAndSiop().");
}

function comparisons() {
  log.debug("Entering comparisons().");
  var a = { kty: "AKP", alg: "ML-DSA-65", pub: "AAAA" };
  assert.ok(sdJwtVc.samePublicKey(a, { kty: "AKP", alg: "ML-DSA-65",
            pub: "AAAA" }), "the same AKP key is the same key");
  assert.ok(!sdJwtVc.samePublicKey(a, { kty: "AKP", alg: "ML-DSA-65",
            pub: "BBBB" }), "another pub is another key");
  assert.ok(!sdJwtVc.samePublicKey(a, { kty: "AKP", alg: "ML-DSA-44",
            pub: "AAAA" }), "another parameter set is another key");
  assert.deepStrictEqual(sdJwtVc.publicHalfOf({ kty: "AKP",
    alg: "ML-DSA-65", pub: "AAAA", priv: "secret" }), a,
    "the public half of a private AKP JWK");
  log.info("PASS AKP key comparisons.");
  log.debug("Leaving comparisons().");
}

// The wallet keeps the request and the answer in localStorage; node has
// none, so a Map stands in for the one check that reads them.
function memoryStorage() {
  log.debug("Entering memoryStorage().");
  var m = new Map();
  log.debug("Leaving memoryStorage().");
  return {
    getItem: function (k) {
      return m.has(k) ? m.get(k) : null;
    },
    setItem: function (k, v) {
      m.set(k, String(v));
    },
    removeItem: function (k) {
      m.delete(k);
    }
  };
}

function banner() {
  log.debug("Entering banner().");
  var hadWindow = typeof global.window !== "undefined";
  if (!hadWindow) {
    global.window = { localStorage: memoryStorage() };
  }
  var uc = sdJwtVp.useCases().filter(function (u) {
    return u.id === "same-device-signed";
  })[0];
  sdJwtVc.remove(sdJwtVp.KEYS.PRESENTATION);
  sdJwtVc.setJson(sdJwtVp.KEYS.REQUEST, { params: {
    response_mode: "direct_post.jwt" } });
  var text = sdJwtVp.mechanicsInHand(uc);
  assert.ok(/→ direct_post\.jwt\.$/.test(text),
    "the banner names direct_post.jwt: " + text);
  sdJwtVc.setJson(sdJwtVp.KEYS.REQUEST, { params: {
    response_mode: "direct_post" } });
  assert.strictEqual(sdJwtVp.mechanicsInHand(uc), uc.mechanics,
    "and is unchanged for direct_post");
  sdJwtVc.setJson(sdJwtVp.KEYS.PRESENTATION, { responseMode: "dc_api.jwt" });
  assert.ok(/dc_api\.jwt/.test(sdJwtVp.mechanicsInHand(uc)),
    "the mode an answer was SENT with wins");
  sdJwtVc.remove(sdJwtVp.KEYS.PRESENTATION);
  sdJwtVc.remove(sdJwtVp.KEYS.REQUEST);
  if (!hadWindow) {
    delete global.window;
  }
  log.info("PASS presentation step 3's banner names the request's mode.");
  log.debug("Leaving banner().");
}

async function main() {
  log.debug("Entering main().");
  await requestEncryption();
  await responseEncryption();
  await issuerSignatures();
  await didsAndSiop();
  comparisons();
  banner();
  log.info("vc_wallet_pq: all checks passed.");
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error("FAILED: " + (e && e.stack || e));
  process.exitCode = 1;
});
