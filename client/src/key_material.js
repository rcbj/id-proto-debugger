// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: key_material.js
//
// ---------------------------------------------------------------------------
// Key pairs, and the keystore formats a key pair can leave this browser in.
//
// Extracted from jwt_tools.js, which had all of it and was the only page that
// did: the algorithm table, generation, the PEM<->JWK conversion behind the
// per-pane format toggle, PBES2-encrypted PKCS#8, PKCS#12, and the PBES2 JWE
// that password-protects a JWK set. The PKI page needs every one of those for
// the same reasons — a CA's key is a key pair like any other, and the thing an
// operator does with an issued certificate is import it somewhere else, which
// means a keystore file.
//
// So this is the one implementation, and jwt_tools.js is now a caller of it
// rather than the place it lives. A second copy would not have stayed a copy:
// these encodings are read by OpenSSL, keytool and somebody else's TLS stack,
// and "close enough" is not a thing a wire format can be.
//
// TWO THINGS ARE DELIBERATELY NOT HERE.
//
//   * Certificates. Authoring an X.509 certificate is client/src/x509.js, which
//     requires this module and not the other way round — one direction, so
//     neither can pull the other into a bundle that wanted only keys.
//     buildPkcs12() therefore takes the certificates it is to wrap rather than
//     minting one, which is also what lets the PKI page put a real chain in a
//     .p12 where jwt_tools puts the self-signed cert it makes for the purpose.
//   * The DOM. Everything below works on strings and bytes, and exportKeyPair()
//     RETURNS the files rather than downloading them, so the whole export
//     matrix is checkable in node (tests/pki_key_formats.js does exactly that,
//     against OpenSSL). triggerDownload() is the one browser-only function
//     here, and it is what a page calls with what exportKeyPair() returned.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
// The byte/base64url/PEM helpers and the flexible key import. Shared rather
// than copied for the reason jose_jwe.js's own header gives.
var jose = require("./jose_jwe");
var pkijs = require("pkijs");
var pqx = require("./pqc_x509");
var pqc = require("./pqc");
var asn1js = require("asn1js");

// A node consumer (the tests load this module directly) may have no
// CONFIG_FILE, so fall back to info rather than failing to load.
var log = bunyan.createLogger({
  name: "key_material",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

// PKI.js is used here for ASN.1 STRUCTURE only (certificates, bags,
// attributes), never for cryptography, so it needs no engine and nothing
// here needs Web Crypto (#463). The keystore cryptography (PBES2, the
// PKCS#12 MAC) is below, on crypto_provider.js.

// Keys are generated, read and written by crypto_provider.js (#463): pure
// JS, so the key pane works on a plain-HTTP page. PKI.js above keeps its Web
// Crypto engine for the keystore formats (PKCS#12 and friends), which do
// their own cryptography through it.
var provider = require("./crypto_provider");

var derToPem = jose.derToPem;
var pemToDer = jose.pemToDer;
var bytesToB64u = jose.bytesToB64u;
var strToB64u = jose.strToB64u;
var concatBytes = jose.concatBytes;

// ---------------------------------------------------------------------------
// The key algorithms this project generates.
//
// Keyed by the id a page's dropdown carries. `kind` is the family every
// function below switches on, and it is the SAME vocabulary jwt_tools.js's
// certDescriptor() has always produced ('rsa' | 'ec' | 'okp' | 'hmac') — so a
// descriptor from either source is accepted anywhere here.
//
// Ed25519 is Web Crypto's only Edwards curve; Ed448 is defined by RFC 8032 and
// is not available in any browser, so it is absent rather than listed and
// broken. Nothing here generates X25519 or ECDH keys: a certificate's subject
// key has to be able to sign or to be signed for, and a key-agreement-only key
// is a different pane's problem (jose_jwe.js has it).
// ---------------------------------------------------------------------------
var KEY_ALGS = {
  'rsa-2048': { kind: 'rsa', bits: 2048, label: 'RSA 2048' },
  'rsa-3072': { kind: 'rsa', bits: 3072, label: 'RSA 3072' },
  'rsa-4096': { kind: 'rsa', bits: 4096, label: 'RSA 4096' },
  'ec-p256': { kind: 'ec', curve: 'P-256', label: 'ECDSA P-256' },
  'ec-p384': { kind: 'ec', curve: 'P-384', label: 'ECDSA P-384' },
  'ec-p521': { kind: 'ec', curve: 'P-521', label: 'ECDSA P-521' },
  'ed25519': { kind: 'okp', name: 'Ed25519', label: 'Ed25519 (EdDSA)' }
};

// The order the dropdowns show them in — an object's key order is not a
// contract, and two panes listing the same algorithms differently is the kind
// of difference that is only visible in a screenshot.
// ---------------------------------------------------------------------------
// The post-quantum entries, taken from pqc_x509.js's registry rather than
// written out again.
//
// THEY ARE GENERATED AND THE CLASSICAL ONES ABOVE ARE NOT, and that asymmetry
// is deliberate: the classical table is seven rows that have not changed in
// years and each carries a Web Crypto parameter set of its own, while this one
// is thirty-one rows whose only per-row facts — the OID, the sizes, the
// standard — already exist in ONE place, next to the encoder that has to agree
// with them. Writing them out here a second time would be transcribing an OID
// table by hand, which is precisely the error class this module's tests exist
// to catch.
//
// `kind: 'pqc'` is what every caller branches on. It means: Web Crypto has
// never heard of this key, `importPrivateKey()` cannot produce a CryptoKey for
// it, and whatever wants to sign with it goes through pqc_x509.js. The `pqc`
// member is the algorithm id in that registry.
//
// ML-KEM IS IN HERE AND CANNOT SIGN ANYTHING. It is a key-establishment
// algorithm, so it is a legitimate SUBJECT key — an encryption certificate is
// exactly a certificate over one — and it can never be an ISSUER key.
// x509.js's signatureAlgorithmsFor() returns an empty list for it, and the
// page says why rather than offering a menu that cannot work.
var POST_QUANTUM_KEY_ALG_ORDER = [];

(function addPostQuantumKeyAlgs() {
  ['ML-DSA', 'SLH-DSA', 'Composite ML-DSA', 'ML-KEM',
   'Composite ML-KEM'].forEach(function (fam) {
    pqx.algIds().forEach(function (id) {
      var entry = pqx.alg(id);
      if (entry.family !== fam) return;
      KEY_ALGS[id.toLowerCase()] = {
        kind: 'pqc',
        pqc: id,
        family: entry.family,
        use: entry.use,
        oid: entry.oid,
        label: pqx.labelFor(id)
      };
      POST_QUANTUM_KEY_ALG_ORDER.push(id.toLowerCase());
    });
  });
})();

var KEY_ALG_ORDER = ['rsa-2048', 'rsa-3072', 'rsa-4096', 'ec-p256', 'ec-p384',
                     'ec-p521', 'ed25519'].concat(POST_QUANTUM_KEY_ALG_ORDER);

function keyAlgIds() {
  log.debug("Entering keyAlgIds().");
  log.debug("Leaving keyAlgIds().");
  return KEY_ALG_ORDER.slice();
}

// The descriptor for a key algorithm id. Returns null for an unknown id rather
// than throwing, so a page can report "this build does not know that algorithm"
// against a stored object generated by a newer one.
function keyAlg(id) {
  log.debug("Entering keyAlg(). id=" + id);
  var found = KEY_ALGS[String(id || '').toLowerCase()] || null;
  log.debug("Leaving keyAlg().");
  return found ? Object.assign({ id: String(id).toLowerCase() }, found) : null;
}

// ---------------------------------------------------------------------------
// Describe how to import a private key for signing, from a JOSE `alg`.
//
// This is jwt_tools.js's certDescriptor(), moved here unchanged in behaviour:
// RSA keys (RS*/PS*/RSA-OAEP*) sign with RSASSA-PKCS1-v1_5/SHA-256, EC keys
// (ES*/ECDH-ES) with ECDSA over the curve's natural hash.
// ---------------------------------------------------------------------------
function certDescriptor(alg) {
  log.debug("Entering certDescriptor().");
  var ecCurve = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521' };
  var ecHash = { ES256: 'SHA-256', ES384: 'SHA-384', ES512: 'SHA-512' };
  if (alg[0] === 'H') {
    log.debug("Leaving certDescriptor().");
    return { kind: 'hmac' };
  }
  if (alg === 'EdDSA') {
    log.debug("Leaving certDescriptor().");
    return { kind: 'okp', name: 'Ed25519' };
  }
  if (alg.indexOf('ECDH-ES') === 0) {
    log.debug("Leaving certDescriptor().");
    return { kind: 'ec', curve: 'P-256', hash: 'SHA-256' };
  } // ECDH-ES[+A*KW]
  if (alg[0] === 'E') {
    log.debug("Leaving certDescriptor().");
    return { kind: 'ec', curve: ecCurve[alg], hash: ecHash[alg] };
  }         // ES256/384/512
  log.debug("Leaving certDescriptor().");
  return { kind: 'rsa', hash: 'SHA-256' }; // RS*/PS*/RSA-OAEP*
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------
// Generate a key pair and return it as PEM (PKCS#8 private, SPKI public),
// which is the form every other function here, and every field on every page,
// works in. `spec` is a KEY_ALGS id or a descriptor object.
//
// HMAC is not a key pair and is refused here rather than returned as one: a
// page that offers a symmetric secret (jwt_tools does) reads generateSecret()
// instead, so nothing downstream has to check whether `publicPem` is really a
// public key.
async function generateKeyPair(spec) {
  log.debug("Entering generateKeyPair().");
  var desc = typeof spec === 'string' ? keyAlg(spec) : spec;
  if (!desc) {
    log.debug("Leaving generateKeyPair(). Unknown algorithm.");
    throw new Error('Unknown key algorithm: ' + spec);
  }
  if (desc.kind === 'hmac') {
    log.debug("Leaving generateKeyPair(). HMAC has no key pair.");
    throw new Error('HMAC is symmetric — it has no key pair. Use ' +
                    'generateSecret().');
  }
  if (desc.kind === 'pqc') {
    // Web Crypto has no generateKey for any of these, so the pair comes from
    // pqc_x509.js and is written out in the SAME two PEM labels every other
    // algorithm here uses. That is the whole point of putting the encoders in
    // that module: a caller holding the result cannot tell which family it
    // came from until it tries to sign with it.
    var pqPair = await pqx.generateKeyPair(desc.pqc);
    log.debug("Leaving generateKeyPair(). Post-quantum.");
    return { privatePem: pqx.privatePem(desc.pqc, pqPair.priv),
             publicPem: pqx.publicPem(desc.pqc, pqPair.pub),
             alg: desc.id || desc.pqc.toLowerCase(), kind: 'pqc' };
  }
  var pair;
  if (desc.kind === 'rsa') {
    // Synchronous JavaScript, so give the page a turn to draw first.
    await new Promise(function (resolve) {
      setTimeout(resolve, 0);
    });
    pair = provider.generateKeyPair('rsa', { bits: desc.bits || 2048 });
  } else if (desc.kind === 'okp') {
    pair = provider.generateKeyPair(String(desc.name || 'Ed25519')
      .toLowerCase());
  } else {
    pair = provider.generateKeyPair({ 'P-256': 'ec-p256',
      'P-384': 'ec-p384', 'P-521': 'ec-p521',
      'secp256k1': 'ec-secp256k1' }[desc.curve || 'P-256']);
  }
  var privatePem = provider.exportKey(pair, 'pkcs8-pem');
  var publicPem = provider.exportKey(provider.publicKeyOf(pair), 'spki-pem');
  log.debug("Leaving generateKeyPair().");
  return { privatePem: privatePem, publicPem: publicPem,
           alg: desc.id || null, kind: desc.kind };
}

// A symmetric secret, base64url, for the one algorithm family that has no pair.
function generateSecret(bytes) {
  log.debug("Entering generateSecret().");
  var secret = new Uint8Array(bytes || 32);
  crypto.getRandomValues(secret);
  log.debug("Leaving generateSecret().");
  return bytesToB64u(secret);
}

// ---------------------------------------------------------------------------
// PEM <-> JWK conversion for the key fields (driven by a pane's format toggle).
//
// Conversion is key-material only, so any compatible import params work; RSA
// keys go through RSASSA-PKCS1-v1_5 and EC keys through ECDSA.
// ---------------------------------------------------------------------------
function isJwk(text) {
  log.debug("Entering isJwk().");
  log.debug("Leaving isJwk().");
  return (text || '').trim().charAt(0) === '{';
}

// Shared with jose_jwe.js rather than written twice: a JWK carrying `alg` or
// `use` is refused by Web Crypto's import when they disagree with the params.
var stripJwkForImport = jose.stripJwkForImport;

function convParams(desc) {
  log.debug("Entering convParams().");
  if (desc.kind === 'rsa') {
    log.debug("Leaving convParams().");
    return { name: 'RSASSA-PKCS1-v1_5', hash: desc.hash || 'SHA-256' };
  }
  if (desc.kind === 'okp') {
    log.debug("Leaving convParams().");
    return { name: desc.name || 'Ed25519' };
  }
  log.debug("Leaving convParams().");
  return { name: 'ECDSA', namedCurve: desc.curve || 'P-256' };
}

// ---------------------------------------------------------------------------
// A post-quantum key pair as JWK, and the one family that is refused.
//
// RFC 9964 gives these keys the "AKP" key type with exactly two parameters,
// `pub` and `priv`, and pqc.js already produces it — so these three functions
// are a conversion between the PEM this module deals in and the JWK that
// module deals in, and nothing more.
//
// THE COMPOSITE ALGORITHMS ARE REFUSED HERE ON PURPOSE. A composite key has
// two serializations that are the same length and different bytes: the one in
// this file, from the LAMPS draft, whose ECDSA half keeps its 0x04 point
// prefix and whose RSA half is a DER RSAPrivateKey, and the one in the JOSE
// composite draft, which drops the prefix and has no RSA at all. Exporting
// these bytes under a JOSE `alg` would produce a JWK that reads as valid
// everywhere and verifies nowhere. The Digital Signature page's composite pane
// is where a JOSE composite key comes from.
//
// A COMPOSITE ML-KEM KEY IS REFUSED FOR THE SAME REASON (rcbj/iya-sts#2696).
// Its bytes are draft-ietf-lamps-pq-composite-kem-24's, and its id is an
// X.509 name, not a JOSE "alg": an AKP JWK carrying it would name an
// algorithm no JOSE implementation registers, and the JOSE composite KEM
// draft this build speaks on the JWE page is a different construction.
function pqcAlgIdFromPem(pem, which) {
  log.debug("Entering pqcAlgIdFromPem(). which=" + which);
  var der = new Uint8Array(pemToDer(pem));
  var read = which === 'private' ? pqx.decodePkcs8(der) : pqx.decodeSpki(der);
  if (!read) {
    log.debug("Leaving pqcAlgIdFromPem(). Not post-quantum.");
    throw new Error('This PEM does not carry a post-quantum key of an ' +
                    'algorithm this build knows.');
  }
  if (read.entry.family === 'Composite ML-DSA') {
    log.debug("Leaving pqcAlgIdFromPem(). Composite refused.");
    throw new Error('A composite ML-DSA key has no JWK form here: the X.509 ' +
                    'serialization in this file and the JOSE one are ' +
                    'different bytes for the same key, and writing these ' +
                    'under a JOSE "alg" would produce a JWK that verifies ' +
                    'nowhere. Export it as PEM or DER, or use the Digital ' +
                    'Signature page for the JOSE composite.');
  }
  if (read.entry.family === 'Composite ML-KEM') {
    log.debug("Leaving pqcAlgIdFromPem(). Composite KEM refused.");
    throw new Error('A composite ML-KEM key has no JWK form here: its id ' +
                    'and its bytes are the LAMPS X.509 ones, which no JOSE ' +
                    '"alg" names, and the JOSE composite KEM is a different ' +
                    'construction. Export it as PEM or DER.');
  }
  log.debug("Leaving pqcAlgIdFromPem().");
  return read;
}

function pqcPublicJwk(pem, use) {
  log.debug("Entering pqcPublicJwk().");
  var read = pqcAlgIdFromPem(pem, 'public');
  var jwk = pqc.akpPublicJwk(read.alg, read.pub);
  if (use) jwk.use = use;
  log.debug("Leaving pqcPublicJwk().");
  return jwk;
}

function pqcPrivateJwk(pem, use) {
  log.debug("Entering pqcPrivateJwk().");
  var read = pqcAlgIdFromPem(pem, 'private');
  if (!read.priv) {
    log.debug("Leaving pqcPrivateJwk(). Expanded key only.");
    throw new Error('This private key was written in the expandedKey arm of ' +
                    'RFC 9881 section 6, which carries no seed — and an AKP ' +
                    '"priv" for ML-DSA IS the seed (RFC 9964 section 3.2). ' +
                    'There is nothing to convert: the derivation is one-way.');
  }
  var pub = pqx.publicFromPrivate(read.alg, read.priv);
  var jwk = pqc.akpPrivateJwk(read.alg, pub, read.priv);
  if (use) jwk.use = use;
  log.debug("Leaving pqcPrivateJwk().");
  return jwk;
}

function pqcPemFromJwk(jwk, which) {
  log.debug("Entering pqcPemFromJwk(). which=" + which);
  var read = pqc.akpImport(jwk);
  if (!pqx.alg(read.alg)) {
    log.debug("Leaving pqcPemFromJwk(). Unknown algorithm.");
    throw new Error('This build has no X.509 encoding for the AKP algorithm ' +
                    read.alg + '.');
  }
  if (which === 'private') {
    if (!read.priv) {
      log.debug("Leaving pqcPemFromJwk(). No private half.");
      throw new Error('This AKP JWK carries no "priv" parameter, so there ' +
                      'is no private key to write.');
    }
    log.debug("Leaving pqcPemFromJwk(). Private.");
    return pqx.privatePem(read.alg, read.priv);
  }
  log.debug("Leaving pqcPemFromJwk(). Public.");
  return pqx.publicPem(read.alg, read.pub);
}

async function privToJwk(pem, desc, jwtAlg, use) {
  log.debug("Entering privToJwk().");
  if (desc && desc.kind === 'pqc') {
    log.debug("Leaving privToJwk(). AKP.");
    return pqcPrivateJwk(pem, use);
  }
  var jwk = provider.exportKey(provider.importKey(String(pem)), 'jwk');
  if (jwtAlg) jwk.alg = jwtAlg;
  if (use) jwk.use = use;
  log.debug("Leaving privToJwk().");
  return jwk;
}

async function pubToJwk(pem, desc, jwtAlg, use) {
  log.debug("Entering pubToJwk().");
  if (desc && desc.kind === 'pqc') {
    log.debug("Leaving pubToJwk(). AKP.");
    return pqcPublicJwk(pem, use);
  }
  var jwk = provider.exportKey(provider.publicKeyOf(
    provider.importKey(String(pem))), 'jwk');
  if (jwtAlg) jwk.alg = jwtAlg;
  if (use) jwk.use = use;
  log.debug("Leaving pubToJwk().");
  return jwk;
}

async function privToPem(jwkText, desc) {
  log.debug("Entering privToPem().");
  var jwk = typeof jwkText === 'string' ? JSON.parse(jwkText) : jwkText;
  if (jwk && jwk.kty === 'AKP') {
    log.debug("Leaving privToPem(). AKP.");
    return pqcPemFromJwk(jwk, 'private');
  }
  log.debug("Leaving privToPem().");
  return provider.exportKey(provider.importKey(stripJwkForImport(jwk)),
                            'pkcs8-pem');
}

async function pubToPem(jwkText, desc) {
  log.debug("Entering pubToPem().");
  var jwk = typeof jwkText === 'string' ? JSON.parse(jwkText) : jwkText;
  if (jwk && jwk.kty === 'AKP') {
    log.debug("Leaving pubToPem(). AKP.");
    return pqcPemFromJwk(jwk, 'public');
  }
  log.debug("Leaving pubToPem().");
  return provider.exportKey(provider.publicKeyOf(
    provider.importKey(stripJwkForImport(jwk))), 'spki-pem');
}

// Both halves of a pair as JWKs, which is what a JWK-set export needs.
async function keysToJwk(privPem, pubPem, desc, jwtAlg, use) {
  log.debug("Entering keysToJwk().");
  var priv = await privToJwk(privPem, desc, jwtAlg, use);
  var pub = await pubToJwk(pubPem, desc, jwtAlg, use);
  log.debug("Leaving keysToJwk().");
  return { publicKey: pub, privateKey: priv };
}

// Normalize whatever a field holds (PEM or JWK text) to PEM.
async function asPrivatePem(text, desc) {
  log.debug("Entering asPrivatePem().");
  if (isJwk(text)) {
    log.debug("Leaving asPrivatePem(). Converted from JWK.");
    return privToPem(text, desc);
  }
  log.debug("Leaving asPrivatePem().");
  return String(text || '').trim() + '\n';
}

async function asPublicPem(text, desc) {
  log.debug("Entering asPublicPem().");
  if (isJwk(text)) {
    log.debug("Leaving asPublicPem(). Converted from JWK.");
    return pubToPem(text, desc);
  }
  log.debug("Leaving asPublicPem().");
  return String(text || '').trim() + '\n';
}

// ---------------------------------------------------------------------------
// Importing a key pair for certificate work.
//
// Separate from convParams() above because the hash matters here: the imported
// private key's algorithm is what pkijs writes into the certificate's
// signatureAlgorithm, so importing an RSA key as SHA-256 and then asking for a
// SHA-512 signature produces a certificate whose declared algorithm and actual
// signature disagree — which openssl reports as a bad signature and no browser
// error message ever names.
// ---------------------------------------------------------------------------
function signingParams(desc) {
  log.debug("Entering signingParams().");
  if (desc.kind === 'pqc') {
    // There is no Web Crypto parameter set to return, in any browser or in
    // node: crypto.subtle has never heard of ML-DSA, SLH-DSA or ML-KEM.
    // Throwing here rather than returning something plausible is deliberate —
    // a descriptor that Web Crypto rejects surfaces as "Unsupported key
    // algorithm" from importKey, three frames away from the decision that
    // caused it.
    log.debug("Leaving signingParams(). Post-quantum.");
    throw new Error('Web Crypto cannot import a ' + (desc.pqc || 'post-' +
        'quantum') + ' key: no browser implements one. Sign and verify ' +
        'through pqc_x509.js, which is what x509.js does.');
  }
  if (desc.kind === 'rsa') {
    log.debug("Leaving signingParams().");
    return { name: desc.pss ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5',
             hash: desc.hash || 'SHA-256' };
  }
  if (desc.kind === 'okp') {
    log.debug("Leaving signingParams().");
    return { name: desc.name || 'Ed25519' };
  }
  log.debug("Leaving signingParams().");
  return { name: 'ECDSA', namedCurve: desc.curve || 'P-256' };
}

// What algorithm family a PEM public key holds, read from the SPKI itself
// rather than from whatever the caller remembers. A stored key pair carries its
// algorithm id, but a PASTED one does not — and importing an EC key as RSA
// fails with "Unsupported key", which names neither key nor algorithm.
async function describePublicPem(pubPem) {
  log.debug("Entering describePublicPem().");
  // The post-quantum families first, and by OID rather than by trial: their
  // SPKI names the algorithm exactly, and every Web Crypto import below would
  // fail on one anyway — slowly, five times, with five messages naming the
  // wrong thing.
  var pqcRead = pqx.decodeSpki(new Uint8Array(pemToDer(pubPem)));
  if (pqcRead) {
    log.debug("Leaving describePublicPem(). kind=pqc alg=" + pqcRead.alg);
    return { kind: 'pqc', pqc: pqcRead.alg, id: pqcRead.alg.toLowerCase(),
             family: pqcRead.entry.family, use: pqcRead.entry.use,
             oid: pqcRead.entry.oid };
  }
  // Read by crypto_provider.js (#463), which knows the key type from the
  // SPKI's own algorithm OID rather than by trying imports.
  var key;
  try {
    key = provider.importKey(String(pubPem));
  } catch (e) {
    log.debug("describePublicPem(): unreadable: " + e.message);
    key = null;
  }
  if (key && key.type === 'rsa') {
    log.debug("Leaving describePublicPem(). kind=rsa");
    return { kind: 'rsa', hash: 'SHA-256', bits: key.bits };
  }
  if (key && key.type === 'ec' &&
      ['P-256', 'P-384', 'P-521'].indexOf(key.curve) !== -1) {
    log.debug("Leaving describePublicPem(). kind=ec");
    return { kind: 'ec', curve: key.curve };
  }
  if (key && key.type === 'okp' &&
      (key.curve === 'Ed25519' || key.curve === 'Ed448')) {
    log.debug("Leaving describePublicPem(). kind=okp");
    return { kind: 'okp', name: key.curve };
  }
  log.debug("Leaving describePublicPem(). Unrecognised.");
  return null;
}

// The same question asked of a PRIVATE key, which the classical families never
// needed: an RSA or EC PKCS#8 is identified by importing it, and the caller
// always knew which family it had. A post-quantum signer does not — the PKI
// page hands x509.js an issuer key out of storage, and which of the thirty-one
// algorithms it is decides both how to sign and what OID goes in the
// certificate. Returns null for anything that is not one of ours, so a caller
// can fall through to describePublicPem() on the matching public half.
function describePrivatePem(privPem) {
  log.debug("Entering describePrivatePem().");
  var read = null;
  try {
    read = pqx.decodePkcs8(new Uint8Array(pemToDer(privPem)));
  } catch (e) {
    log.debug("describePrivatePem(): not a post-quantum key: " + e.message);
    read = null;
  }
  if (!read) {
    log.debug("Leaving describePrivatePem(). Not post-quantum.");
    return null;
  }
  log.debug("Leaving describePrivatePem(). alg=" + read.alg);
  return { kind: 'pqc', pqc: read.alg, id: read.alg.toLowerCase(),
           family: read.entry.family, use: read.entry.use,
           oid: read.entry.oid, form: read.form };
}

// ---------------------------------------------------------------------------
// Keystore formats
// ---------------------------------------------------------------------------
var PKCS12_CERT_OID = '1.2.840.113549.1.12.10.1.3';
var PKCS12_KEY_OID = '1.2.840.113549.1.12.10.1.2';
var OID_LOCAL_KEY_ID = '1.2.840.113549.1.9.21';
var OID_FRIENDLY_NAME = '1.2.840.113549.1.9.20';

// PBES2 (RFC 8018 section 6.2) as OpenSSL 3 writes it by default: PBKDF2
// with HMAC-SHA-256, AES-256-CBC, a 16-byte salt and IV. 100000 iterations,
// as PKI.js was given before #463 moved this onto crypto_provider.js.
var PBES2_ITERATIONS = 100000;
var OID_PBES2 = '1.2.840.113549.1.5.13';
var OID_PBKDF2 = '1.2.840.113549.1.5.12';
var OID_HMAC_SHA256 = '1.2.840.113549.2.9';
var OID_AES256_CBC = '2.16.840.1.101.3.4.1.42';
var OID_SHA256 = '2.16.840.1.101.3.4.2.1';
var OID_DATA = '1.2.840.113549.1.7.1';

function oid(value) {
  log.debug("Entering oid(). " + value);
  log.debug("Leaving oid().");
  return new asn1js.ObjectIdentifier({ value: value });
}

function octets(bytes) {
  log.debug("Entering octets().");
  log.debug("Leaving octets().");
  return new asn1js.OctetString({ valueHex: Uint8Array.from(bytes).buffer });
}

function derOf(node) {
  log.debug("Entering derOf().");
  log.debug("Leaving derOf().");
  return new Uint8Array(node.toBER(false));
}

// An EncryptedPrivateKeyInfo (RFC 5208 section 6) under PBES2, as an asn1js
// node. `password` is a string, encoded as UTF-8 for PBKDF2 (RFC 8018 leaves
// the encoding to the application; OpenSSL and node use UTF-8).
function pbes2EncryptedPrivateKeyInfo(privDer, password) {
  log.debug("Entering pbes2EncryptedPrivateKeyInfo().");
  var salt = provider.randomBytes(16);
  var iv = provider.randomBytes(16);
  var key = provider.pbkdf2('sha256', new TextEncoder().encode(password),
                            salt, PBES2_ITERATIONS, 32);
  var encrypted = provider.aesCbcEncrypt(key, iv, privDer);
  var node = new asn1js.Sequence({ value: [
    new asn1js.Sequence({ value: [
      oid(OID_PBES2),
      new asn1js.Sequence({ value: [
        new asn1js.Sequence({ value: [
          oid(OID_PBKDF2),
          new asn1js.Sequence({ value: [
            octets(salt),
            new asn1js.Integer({ value: PBES2_ITERATIONS }),
            new asn1js.Sequence({ value: [oid(OID_HMAC_SHA256),
                                          new asn1js.Null()] })
          ] })
        ] }),
        new asn1js.Sequence({ value: [oid(OID_AES256_CBC), octets(iv)] })
      ] })
    ] }),
    octets(encrypted)
  ] });
  log.debug("Leaving pbes2EncryptedPrivateKeyInfo().");
  return node;
}

// Encrypt a PKCS#8 private key into an EncryptedPrivateKeyInfo (PBES2).
// Returns DER bytes. Pure JS since #463, so it works on a plain-HTTP page.
async function encryptedPkcs8Der(privDer, password) {
  log.debug("Entering encryptedPkcs8Der().");
  var der = derOf(pbes2EncryptedPrivateKeyInfo(privDer, password));
  log.debug("Leaving encryptedPkcs8Der().");
  return der;
}

// RFC 7292 Appendix B.2, the PKCS#12 key derivation, with SHA-256 (u = 32,
// v = 64). `id` 3 derives a MAC key. The password is a BMPString with its
// two-byte terminator, as B.1 requires.
function pkcs12Kdf(password, salt, iterations, id, length) {
  log.debug("Entering pkcs12Kdf(). id=" + id);
  var u = 32;
  var v = 64;
  var pw = new Uint8Array((password.length + 1) * 2);
  for (var c = 0; c < password.length; c++) {
    pw[2 * c] = password.charCodeAt(c) >> 8;
    pw[2 * c + 1] = password.charCodeAt(c) & 0xff;
  }
  function fill(src) {
    log.debug("Entering fill().");
    var out = new Uint8Array(src.length ? v * Math.ceil(src.length / v) : 0);
    for (var k = 0; k < out.length; k++) {
      out[k] = src[k % src.length];
    }
    log.debug("Leaving fill().");
    return out;
  }
  var D = new Uint8Array(v).fill(id);
  var S = fill(salt);
  var P = fill(pw);
  var I = new Uint8Array(S.length + P.length);
  I.set(S, 0);
  I.set(P, S.length);
  var out = new Uint8Array(length);
  for (var done = 0; done < length; done += u) {
    var A = provider.digest('sha256', concatBytes(D, I));
    for (var r = 1; r < iterations; r++) {
      A = provider.digest('sha256', A);
    }
    out.set(A.subarray(0, Math.min(u, length - done)), done);
    // Step 6C: each v-byte block of I becomes (I_j + B + 1) mod 2^(8v).
    var B = fill(A).subarray(0, v);
    for (var j = 0; j < I.length; j += v) {
      var carry = 1;
      for (var b = v - 1; b >= 0; b--) {
        var sum = I[j + b] + B[b] + carry;
        I[j + b] = sum & 0xff;
        carry = sum >> 8;
      }
    }
  }
  log.debug("Leaving pkcs12Kdf().");
  return out;
}

// A ContentInfo of type data (RFC 7292 section 4.1) carrying `der`.
function dataContentInfo(der) {
  log.debug("Entering dataContentInfo().");
  log.debug("Leaving dataContentInfo().");
  return new asn1js.Sequence({ value: [
    oid(OID_DATA),
    new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: 0 },
                             value: [octets(der)] })
  ] });
}

// A certificate, however the caller has it, as a pkijs.Certificate. Accepts a
// pkijs object, DER bytes, or PEM — which is what makes buildPkcs12() usable
// both by jwt_tools (which has just minted one) and by the PKI page (which has
// a chain in storage as PEM).
function asCertificate(cert) {
  log.debug("Entering asCertificate().");
  if (cert && typeof cert.toSchema === 'function') {
    log.debug("Leaving asCertificate(). Already a Certificate.");
    return cert;
  }
  if (typeof cert === 'string') {
    log.debug("Leaving asCertificate(). From PEM.");
    return pkijs.Certificate.fromBER(pemToDer(cert));
  }
  log.debug("Leaving asCertificate(). From DER.");
  return pkijs.Certificate.fromBER(cert);
}

// A PKCS#12 (.p12/.pfx) holding one private key and the certificates given —
// the leaf first, then as much of its chain as the caller wants to ship.
//
// `certs` is REQUIRED and is the whole reason this function is here rather than
// in jwt_tools.js: that page mints a self-signed certificate for the purpose,
// the PKI page has the real one, and a keystore built around the wrong
// certificate imports and then fails to authenticate anything.
async function buildPkcs12(options) {
  log.debug("Entering buildPkcs12().");
  var opts = options || {};
  var certs = (opts.certs || []).map(asCertificate);
  if (!certs.length) {
    log.debug("Leaving buildPkcs12(). No certificate.");
    throw new Error('PKCS#12 needs at least one certificate to wrap the ' +
                    'private key in.');
  }
  if (!opts.password) {
    log.debug("Leaving buildPkcs12(). No password.");
    throw new Error('PKCS#12 requires a password.');
  }
  var privDer = pemToDer(opts.privatePem);
  var keyId = provider.randomBytes(20);
  var friendly = opts.friendlyName || 'idptools';
  function attrs() {
    log.debug("Entering attrs().");
    log.debug("Leaving attrs().");
    return [
      new pkijs.Attribute({ type: OID_LOCAL_KEY_ID,
          values: [new asn1js.OctetString({ valueHex: keyId })] }),
      new pkijs.Attribute({ type: OID_FRIENDLY_NAME,
          values: [new asn1js.BmpString({ value: friendly })] })
    ];
  }
  var certBags = certs.map(function (cert, index) {
    // Only the leaf carries the localKeyId that pairs it with the private key;
    // a CA certificate in the same file that claims the same pairing makes
    // several tools pick the wrong one as the client certificate.
    return new pkijs.SafeBag({ bagId: PKCS12_CERT_OID,
        bagValue: new pkijs.CertBag({ parsedValue: cert }),
        bagAttributes: index === 0 ? attrs() : [] });
  });
  // The key bag's value is an EncryptedPrivateKeyInfo, built and encrypted
  // here (pure JS) and handed to PKI.js as structure only.
  var shrouded = new pkijs.PKCS8ShroudedKeyBag({ schema: asn1js.fromBER(
      derOf(pbes2EncryptedPrivateKeyInfo(privDer, opts.password)).buffer)
      .result });
  var keyBag = new pkijs.SafeBag({ bagId: PKCS12_KEY_OID,
      bagValue: shrouded, bagAttributes: attrs() });
  function safeContentsDer(bags) {
    log.debug("Entering safeContentsDer().");
    log.debug("Leaving safeContentsDer().");
    return derOf(new pkijs.SafeContents({ safeBags: bags }).toSchema());
  }
  // AuthenticatedSafe (RFC 7292 section 4.1): two unencrypted ContentInfos,
  // the certificates and the (already shrouded) key, as PKI.js wrote them.
  var authSafeDer = derOf(new asn1js.Sequence({ value: [
    dataContentInfo(safeContentsDer(certBags)),
    dataContentInfo(safeContentsDer([keyBag]))
  ] }));
  // Password integrity: HMAC-SHA-256 over the AuthenticatedSafe's octets,
  // keyed by the RFC 7292 Appendix B KDF (id 3), with a 16-byte salt.
  var macSalt = provider.randomBytes(16);
  var macKey = pkcs12Kdf(String(opts.password), macSalt, PBES2_ITERATIONS, 3,
                         32);
  var mac = provider.hmac('sha256', macKey, authSafeDer);
  var pfx = new asn1js.Sequence({ value: [
    new asn1js.Integer({ value: 3 }),
    dataContentInfo(authSafeDer),
    new asn1js.Sequence({ value: [
      new asn1js.Sequence({ value: [
        new asn1js.Sequence({ value: [oid(OID_SHA256), new asn1js.Null()] }),
        octets(mac)
      ] }),
      octets(macSalt),
      new asn1js.Integer({ value: PBES2_ITERATIONS })
    ] })
  ] });
  log.debug("Leaving buildPkcs12().");
  return derOf(pfx);
}

// Password-protecting a string as a compact PBES2 JWE (RFC 7518 section 4.8)
// is jose_jwe.js's, where the rest of JWE lives — this module had the only
// copy until the Encryption / Decryption page needed the same thing for its
// own key-pair panes. Re-exported below, so every existing caller of
// key_material.pbes2JweEncrypt() is unchanged.
var pbes2JweEncrypt = jose.pbes2JweEncrypt;

// The keystore formats every pane offers, in the order they are offered.
var KEYSTORE_FORMATS = ['pem', 'der', 'jwk', 'pkcs12'];

function keystoreFormats() {
  log.debug("Entering keystoreFormats().");
  log.debug("Leaving keystoreFormats().");
  return KEYSTORE_FORMATS.slice();
}

// ---------------------------------------------------------------------------
// The export matrix.
//
// RETURNS the files rather than downloading them — {name, data, mime} per file,
// plus a one-line status for the pane — so every format can be produced and
// then read back by OpenSSL in a node test. A page hands the result to
// downloadFiles().
//
// options:
//   format      'pem' | 'der' | 'jwk' | 'pkcs12'
//   privatePem  PKCS#8 PEM (or JWK text — converted)
//   publicPem   SPKI PEM (or JWK text — converted)
//   desc        the key descriptor (kind/curve/bits)
//   password    optional; REQUIRED for pkcs12, and encrypts the private half
//               of the other three
//   baseName    the file name stem
//   certs       PEM/DER certificates — required for pkcs12, and when present
//               with 'pem' the chain is appended to the file
//   alg / use   JOSE members stamped into the JWKs, when exporting jwk
// ---------------------------------------------------------------------------
async function exportKeyPair(options) {
  log.debug("Entering exportKeyPair(). format=" + (options || {}).format);
  var opts = options || {};
  var desc = opts.desc || { kind: 'rsa', hash: 'SHA-256' };
  var base = opts.baseName || 'key-pair';
  var format = opts.format || 'pem';
  if (KEYSTORE_FORMATS.indexOf(format) < 0) {
    log.debug("Leaving exportKeyPair(). Unknown format.");
    throw new Error('Unknown keystore format: ' + format);
  }
  if (desc.kind === 'hmac') {
    // A symmetric secret is not a pair, and only a JWK can carry it.
    if (format !== 'jwk') {
      log.debug("Leaving exportKeyPair(). HMAC is JWK-only.");
      throw new Error('HMAC is a symmetric secret — only JWK export ' +
                      'applies. Choose JWK.');
    }
    var secret = isJwk(opts.privatePem)
      ? (JSON.parse(opts.privatePem).k || '')
      : String(opts.privatePem || '').trim();
    if (!secret) {
      log.debug("Leaving exportKeyPair(). No secret.");
      throw new Error('No secret to export.');
    }
    var octText = JSON.stringify({ kty: 'oct', k: secret, alg: opts.alg,
                                  use: opts.use }, null, 2);
    if (opts.password) {
      log.debug("Leaving exportKeyPair(). Encrypted oct JWK.");
      return { files: [{ name: base + '.jwe',
                        data: await pbes2JweEncrypt(octText, opts.password),
                        mime: 'application/jose' }],
               status: 'Downloaded PBES2-encrypted HMAC secret (.jwe).' };
    }
    log.debug("Leaving exportKeyPair(). oct JWK.");
    return { files: [{ name: base + '.jwk.json', data: octText,
                      mime: 'application/jwk+json' }],
             status: 'Downloaded HMAC secret as JWK.' };
  }

  if (!String(opts.privatePem || '').trim() ||
      !String(opts.publicPem || '').trim()) {
    log.debug("Leaving exportKeyPair(). No key pair.");
    throw new Error('No key pair to export. Generate or paste one first.');
  }
  var privPem = await asPrivatePem(opts.privatePem, desc);
  var pubPem = await asPublicPem(opts.publicPem, desc);

  if (format === 'pkcs12') {
    // Ed25519 used to be refused here, and the refusal was misattributed:
    // PKCS#12 carries an Ed25519 key perfectly well (OpenSSL reads both bags —
    // tests/pki_key_formats.js checks exactly that). What failed was building
    // the self-signed CERTIFICATE the keystore has to wrap it in, because
    // pkijs cannot import an Ed25519 public key. client/src/x509.js does that
    // by hand now, so the format works and the refusal has gone.
    if (!opts.password) {
      log.debug("Leaving exportKeyPair(). PKCS#12 needs a password.");
      throw new Error('PKCS#12 requires a password. Enter one in the ' +
                      'password field.');
    }
    var p12 = await buildPkcs12({ privatePem: privPem, certs: opts.certs || [],
                                password: opts.password,
                                friendlyName: opts.friendlyName || base });
    log.debug("Leaving exportKeyPair(). PKCS#12.");
    return { files: [{ name: base + '.p12', data: p12,
                      mime: 'application/x-pkcs12' }],
             status: 'Downloaded password-protected PKCS#12 (.p12) with ' +
                 (opts.certs || []).length + ' certificate(s).' };
  }

  if (format === 'pem') {
    var privBlock;
    if (opts.password) {
      privBlock = derToPem(await encryptedPkcs8Der(pemToDer(privPem),
          opts.password), 'ENCRYPTED PRIVATE KEY');
    } else {
      privBlock = privPem.trim() + '\n';
    }
    var text = privBlock + '\n' + pubPem.trim() + '\n';
    (opts.certs || []).forEach(function (cert) {
      var isPem = typeof cert === 'string' &&
          cert.indexOf('-----BEGIN') >= 0;
      text += '\n' + (isPem ? cert.trim()
        : derToPem(cert, 'CERTIFICATE').trim()) + '\n';
    });
    log.debug("Leaving exportKeyPair(). PEM.");
    return { files: [{ name: base + '.pem', data: text,
                      mime: 'application/x-pem-file' }],
             status: opts.password
               ? 'Downloaded PEM (encrypted private key + public key).'
               : 'Downloaded PEM (private + public key).' };
  }

  if (format === 'der') {
    var privDer = opts.password
      ? await encryptedPkcs8Der(pemToDer(privPem), opts.password)
      : new Uint8Array(pemToDer(privPem));
    log.debug("Leaving exportKeyPair(). DER.");
    return { files: [
               { name: base + '-private.der', data: privDer,
                mime: 'application/pkcs8' },
               { name: base + '-public.der',
                data: new Uint8Array(pemToDer(pubPem)),
                mime: 'application/octet-stream' }
             ],
             status: opts.password
               ? 'Downloaded DER (encrypted private + public), two files.'
               : 'Downloaded DER (private + public), two files.' };
  }

  // jwk
  var pair = await keysToJwk(privPem, pubPem, desc, opts.alg, opts.use);
  var jwksText = JSON.stringify({ keys: [pair.publicKey, pair.privateKey] },
      null, 2);
  if (opts.password) {
    log.debug("Leaving exportKeyPair(). Encrypted JWK set.");
    return { files: [{ name: base + '.jwe',
                      data: await pbes2JweEncrypt(jwksText, opts.password),
                      mime: 'application/jose' }],
             status: 'Downloaded PBES2-encrypted JWK set (.jwe).' };
  }
  log.debug("Leaving exportKeyPair(). JWK set.");
  return { files: [{ name: base + '.jwk.json', data: jwksText,
                    mime: 'application/jwk+json' }],
           status: 'Downloaded JWK set (public + private).' };
}

// ---------------------------------------------------------------------------
// The browser half: hand a file to the user.
// ---------------------------------------------------------------------------
function triggerDownload(filename, data, mime) {
  log.debug("Entering triggerDownload().");
  var blob = new Blob([data], { type: mime || 'application/octet-stream' });
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  log.debug("Leaving triggerDownload().");
}

// Download everything exportKeyPair() produced, and return its status line.
function downloadFiles(result) {
  log.debug("Entering downloadFiles().");
  (result.files || []).forEach(function (file) {
    triggerDownload(file.name, file.data, file.mime);
  });
  log.debug("Leaving downloadFiles().");
  return result.status || '';
}

module.exports = {
  describePrivatePem: describePrivatePem,
  POST_QUANTUM_KEY_ALG_ORDER: POST_QUANTUM_KEY_ALG_ORDER,
  // algorithms
  KEY_ALGS: KEY_ALGS,
  keyAlgIds: keyAlgIds,
  keyAlg: keyAlg,
  certDescriptor: certDescriptor,
  signingParams: signingParams,
  convParams: convParams,
  // generation
  generateKeyPair: generateKeyPair,
  generateSecret: generateSecret,
  // formats
  isJwk: isJwk,
  stripJwkForImport: stripJwkForImport,
  privToJwk: privToJwk,
  pubToJwk: pubToJwk,
  privToPem: privToPem,
  pubToPem: pubToPem,
  keysToJwk: keysToJwk,
  asPrivatePem: asPrivatePem,
  asPublicPem: asPublicPem,
  describePublicPem: describePublicPem,
  // key import for certificate work
  asCertificate: asCertificate,
  // keystores
  KEYSTORE_FORMATS: KEYSTORE_FORMATS,
  keystoreFormats: keystoreFormats,
  encryptedPkcs8Der: encryptedPkcs8Der,
  buildPkcs12: buildPkcs12,
  pbes2JweEncrypt: pbes2JweEncrypt,
  exportKeyPair: exportKeyPair,
  // the browser half
  triggerDownload: triggerDownload,
  downloadFiles: downloadFiles
};
