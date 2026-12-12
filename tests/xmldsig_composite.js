// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

'use strict';
//
// File: xmldsig_composite.js
//
// ===========================================================================
// COMPOSITE ML-DSA SIGNATURES AND COMPOSITE ML-KEM ENCRYPTION IN XML, UNDER
// THE PROVISIONAL IDENTIFIERS OF rcbj/iya-sts#2696 (rcbj, 2026-12-12).
//
// Five algorithms, each held three ways:
//
//   * TO THE STANDARD'S OWN ANSWERS. RFC 10073's test vectors (a signature
//     over its message, its key in PKCS#8 and in a certificate) and
//     draft-ietf-lamps-pq-composite-kem-24's Appendix G (a ciphertext and the
//     shared secret it decapsulates to, the key in PKCS#8 and a certificate),
//     in tests/fixtures/composite_xml_vectors.json. These are the interop
//     vectors: no XML document under these URIs exists anywhere else, so the
//     cryptography is what can be held to somebody else's answer, and the
//     XML layer over it is the same engine the pure ML-DSA and ML-KEM URIs
//     run on (tests/xmldsig_pqc.js).
//   * AS A ROUND TRIP through the pages' own doors — pq_xml_keys.js's
//     signingOptions(), kemEncryptionOptions() and kemDecryptionOptions(),
//     wss_verify.js's signatureOptions() — so a key from a PEM file or a
//     certificate signs, verifies, encrypts and decrypts with no conversion.
//   * BY REFUSAL: a wrong key, a forged half, and a key of another
//     composite are each refused.
//
// And the registry: the five URIs are spelled in ONE constant
// (common/xmldsig.js's PROVISIONAL_XML_URIS), every entry built from it is
// marked provisional, every menu offering one says "provisional / draft",
// and no other source file spells one.
// ===========================================================================

const path = require("path");
const fs = require("fs");
const Module = require("module");
const crypto = require("crypto");
const bunyan = require("bunyan");
const { program } = require("commander");

program.option("--url <url>", "ignored; this test needs no server").parse();

const log = bunyan.createLogger({
  name: "xmldsig_composite",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).LOG_LEVEL || "info";
    } catch (e) {
      return "info";
    }
  })()
});
log.info("Log initialized. logLevel=" + log.level());

const xmldom = require("@xmldom/xmldom");
global.DOMParser = xmldom.DOMParser;
global.XMLSerializer = xmldom.XMLSerializer;
if (!global.window) {
  global.window = {};
}
if (!global.window.crypto) {
  global.window.crypto = crypto.webcrypto;
}

// client/src modules require "./xmldsig", which the bundles and the tests
// image stage beside them and a checkout keeps in common/ — the arrangement
// tests/wstrust_key_formats.js makes, for the same one file.
const COMMON_XMLDSIG = path.join(__dirname, "..", "common", "xmldsig.js");
const originalResolve = Module._resolveFilename;
Module._resolveFilename = function (request, parent) {
  try {
    return originalResolve.apply(this, arguments);
  } catch (e) {
    if (request === "./xmldsig" && parent && parent.filename &&
        /client[\\/]src[\\/]/.test(parent.filename)) {
      log.debug("Caught in _resolveFilename(): " + e.message +
                "; using common/xmldsig.js");
      return COMMON_XMLDSIG;
    }
    throw e;
  }
};

const { requireSharedModule } = require("./module_paths.js");
const xd = requireSharedModule([
  path.join(__dirname, "xmldsig.js"),
  COMMON_XMLDSIG
], "common/xmldsig.js");
const bridge = requireSharedModule([
  path.join(__dirname, "xmldsig_pqc_bridge.js"),
  path.join(__dirname, "..", "client", "src", "xmldsig_pqc.js")
], "client/src/xmldsig_pqc.js");
const pqKeys = requireSharedModule([
  path.join(__dirname, "pq_xml_keys.js"),
  path.join(__dirname, "..", "client", "src", "pq_xml_keys.js")
], "client/src/pq_xml_keys.js");
const pqx = requireSharedModule([
  path.join(__dirname, "pqc_x509.js"),
  path.join(__dirname, "..", "client", "src", "pqc_x509.js")
], "client/src/pqc_x509.js");
const wv = requireSharedModule([
  path.join(__dirname, "wss_verify.js"),
  path.join(__dirname, "..", "client", "src", "wss_verify.js")
], "client/src/wss_verify.js");
const x509 = requireSharedModule([
  path.join(__dirname, "x509.js"),
  path.join(__dirname, "..", "client", "src", "x509.js")
], "client/src/x509.js");
const keys = requireSharedModule([
  path.join(__dirname, "key_material.js"),
  path.join(__dirname, "..", "client", "src", "key_material.js")
], "client/src/key_material.js");
const wp = requireSharedModule([
  path.join(__dirname, "wstrust_protection.js"),
  path.join(__dirname, "..", "client", "src", "wstrust_protection.js")
], "client/src/wstrust_protection.js");

const VECTORS = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures",
    "composite_xml_vectors.json"), "utf8"));

let pass = 0;
let fail = 0;
function check(name, ok, detail) {
  if (ok) {
    pass++;
    log.info("  PASS  " + name + (detail ? "  -> " + detail : ""));
  } else {
    fail++;
    log.error("  FAIL  " + name + (detail ? "  -> " + detail : ""));
  }
  return !!ok;
}

function b64(text) {
  return new Uint8Array(Buffer.from(text, "base64"));
}

function same(a, b) {
  return Buffer.from(a).equals(Buffer.from(b));
}

function pem(label, base64) {
  return "-----BEGIN " + label + "-----\n" +
    base64.replace(/(.{64})/g, "$1\n").replace(/\n$/, "") +
    "\n-----END " + label + "-----\n";
}

// The five, written out here from rcbj's decision on #2696 and the two
// documents, NOT read from the module: agreeing with the registry then means
// agreeing with a second reading of the decision.
const NS = "http://www.w3.org/2026/08/xmldsig-more#";
const SIGS = [
  { key: "ML-DSA-65-ES384", uri: NS + "ml-dsa-65-es384",
    alg: "mldsa65-ecdsa-p384-sha512", tcId: "id-MLDSA65-ECDSA-P384-SHA512",
    pub: 1952 + 97 },
  { key: "ML-DSA-87-ES384", uri: NS + "ml-dsa-87-es384",
    alg: "mldsa87-ecdsa-p384-sha512", tcId: "id-MLDSA87-ECDSA-P384-SHA512",
    pub: 2592 + 97 }
];
const KEMS = [
  { key: "ML-KEM-768-X25519", uri: NS + "ml-kem-768-x25519",
    alg: "mlkem768-x25519-sha3-256", tcId: "id-MLKEM768-X25519-SHA3-256",
    oid: "1.3.6.1.5.5.7.6.58", pub: 1216, ct: 1120 },
  { key: "ML-KEM-768-P256", uri: NS + "ml-kem-768-p256",
    alg: "mlkem768-ecdh-p256-sha3-256", tcId: "id-MLKEM768-ECDH-P256-SHA3-256",
    oid: "1.3.6.1.5.5.7.6.59", pub: 1249, ct: 1153 },
  { key: "ML-KEM-1024-P384", uri: NS + "ml-kem-1024-p384",
    alg: "mlkem1024-ecdh-p384-sha3-256",
    tcId: "id-MLKEM1024-ECDH-P384-SHA3-256",
    oid: "1.3.6.1.5.5.7.6.63", pub: 1665, ct: 1665 }
];

const SAML = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:' +
  'assertion" ID="_c1" Version="2.0" IssueInstant="2026-12-12T00:00:00Z">' +
  '<saml:Issuer>https://sts.example.com/éü中</saml:Issuer>' +
  '<saml:Subject><saml:NameID>alice—smith</saml:NameID></saml:Subject>' +
  '</saml:Assertion>';
const GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm";

// ---------------------------------------------------------------------------
function theConstantIsTheOnlySpelling() {
  log.info("A. one constant, five URIs, every one marked provisional");
  const c = xd.PROVISIONAL_XML_URIS;
  check("common/xmldsig.js exports PROVISIONAL_XML_URIS, frozen",
        !!c && Object.isFrozen(c));
  check("it holds exactly the five #2696 names",
        Object.keys(c).length === 5, Object.keys(c).join(", "));
  SIGS.concat(KEMS).forEach(function (a) {
    check(a.key + ": " + a.uri, c[a.key] === a.uri, c[a.key]);
  });
  SIGS.forEach(function (a) {
    const spec = xd.SIG_METHODS[a.uri];
    if (!check(a.key + ": a SignatureMethod", !!spec)) {
      return;
    }
    check(a.key + ": names pqc_x509.js's " + a.alg, spec.alg === a.alg);
    check(a.key + ": family composite-mldsa, provisional, post-quantum",
          spec.family === "composite-mldsa" && spec.provisional === true &&
          spec.postQuantum === true && spec.draft === true);
    check(a.key + ": public key is ML-DSA's and a P-384 point",
          spec.pubBytes === a.pub, String(spec.pubBytes));
    check(a.key + ": no fixed signature length (the ECDSA half is DER)",
          spec.sigBytes === undefined && spec.sigBytesMax > 3000);
    check(a.key + ": the label says provisional / draft",
          /provisional \/ draft/.test(spec.label), spec.label);
  });
  KEMS.forEach(function (a) {
    const spec = xd.KEM_METHODS[a.uri];
    if (!check(a.key + ": a key-encapsulation method", !!spec)) {
      return;
    }
    check(a.key + ": names " + a.alg, spec.alg === a.alg);
    check(a.key + ": family composite-mlkem, provisional",
          spec.family === "composite-mlkem" && spec.provisional === true);
    check(a.key + ": the draft's public key and ciphertext sizes",
          spec.pubBytes === a.pub && spec.ctBytes === a.ct,
          spec.pubBytes + "/" + spec.ctBytes);
    check(a.key + ": the label says provisional / draft",
          /provisional \/ draft/.test(spec.label), spec.label);
  });
  // Every provisional entry is one of the five, so a sixth spelled
  // elsewhere cannot hide in the registry.
  const all = Object.keys(xd.SIG_METHODS).filter(function (u) {
    return xd.SIG_METHODS[u].provisional;
  }).concat(Object.keys(xd.KEM_METHODS).filter(function (u) {
    return xd.KEM_METHODS[u].provisional;
  }));
  const values = Object.keys(c).map(function (k) {
    return c[k];
  });
  check("every provisional registry entry is a value of the constant",
        all.length === 5 && all.every(function (u) {
          return values.indexOf(u) >= 0;
        }), all.length + " entries");
  // And no other source file spells one: the suffixes are written in the
  // constant and nowhere else in the code. A checkout only — the tests image
  // carries no client/src tree.
  const roots = [path.join(__dirname, "..", "client", "src"),
                 path.join(__dirname, "..", "common")];
  if (!fs.existsSync(roots[0])) {
    log.info("  (no checkout here; the source scan is skipped)");
    return;
  }
  const suffix = /ml-(?:dsa-(?:65|87)-es384|kem-(?:768-x25519|768-p256|1024-p384))/;
  const offenders = [];
  roots.forEach(function walk(dir) {
    fs.readdirSync(dir, { withFileTypes: true }).forEach(function (d) {
      const full = path.join(dir, d.name);
      if (d.isDirectory()) {
        if (d.name !== "node_modules") {
          walk(full);
        }
      } else if (/\.js$/.test(d.name) && suffix.test(
          fs.readFileSync(full, "utf8")) &&
          full !== COMMON_XMLDSIG) {
        offenders.push(path.relative(path.join(__dirname, ".."), full));
      }
    });
  });
  check("no other source file spells a provisional URI",
        offenders.length === 0, offenders.join(", "));
}

// ---------------------------------------------------------------------------
function theSignaturesMatchRfc10073() {
  log.info("B. RFC 10073's own vectors");
  const m = b64(VECTORS.signatures.m);
  SIGS.forEach(function (a) {
    const t = VECTORS.signatures.tests.filter(function (x) {
      return x.tcId === a.tcId;
    })[0];
    if (!check(a.key + ": the RFC has a vector", !!t)) {
      return;
    }
    check(a.key + ": the RFC's signature verifies",
          pqx.verifySync(a.alg, b64(t.s), m, b64(t.pk)) === true);
    const p8 = pqx.decodePkcs8(b64(t.sk_pkcs8));
    check(a.key + ": its PKCS#8 reads as " + a.alg + " and the raw key",
          p8 && p8.alg === a.alg && same(p8.priv, b64(t.sk)));
    check(a.key + ": the public key derived from its private key is the RFC's",
          same(pqx.publicFromPrivate(a.alg, b64(t.sk)), b64(t.pk)));
    const pub = pqKeys.readPublic(pem("CERTIFICATE", t.x5c),
        xd.SIG_METHODS[a.uri]);
    check(a.key + ": its certificate's key is the RFC's",
          same(pub.pub, b64(t.pk)));
    const mine = pqx.signSync(a.alg, m, b64(t.sk));
    check(a.key + ": a signature made here with its key verifies under it",
          pqx.verifySync(a.alg, mine, m, b64(t.pk)) === true);
    const tampered = new Uint8Array(b64(t.s));
    tampered[tampered.length - 5] ^= 0x01;
    check(a.key + ": a forged ECDSA half is refused, the ML-DSA half intact",
          pqx.verifySync(a.alg, tampered, m, b64(t.pk)) === false);
    const tampered2 = new Uint8Array(b64(t.s));
    tampered2[10] ^= 0x01;
    check(a.key + ": a forged ML-DSA half is refused, the ECDSA half intact",
          pqx.verifySync(a.alg, tampered2, m, b64(t.pk)) === false);
  });
}

// ---------------------------------------------------------------------------
async function compositeXmlSignaturesRoundTrip() {
  log.info("C. composite ML-DSA XML signatures, through the pages' doors");
  for (const a of SIGS) {
    const spec = xd.SIG_METHODS[a.uri];
    const g = await pqKeys.generateWithCertificate(spec, x509,
        "CN=" + a.alg + " XML signer", "digital-signature");
    check(a.key + ": a key and a self-signed certificate are made",
          /BEGIN PRIVATE KEY/.test(g.privatePem) &&
          /BEGIN CERTIFICATE/.test(g.certPem));
    // Enveloped, with the certificate in X509Data — what the SAML pages do.
    const opts = pqKeys.signingOptions(spec, g.privatePem, g.certPem,
                                       bridge.signerFor);
    const signed = xd.signEnveloped(SAML, Object.assign({ sigAlg: a.uri },
                                                        opts));
    check(a.key + ": the SignatureMethod is the provisional URI",
          signed.indexOf('Algorithm="' + a.uri + '"') > 0);
    check(a.key + ": the DigestMethod is SHA-512, RFC 10073's pre-hash",
          signed.indexOf("xmlenc#sha512") > 0);
    const sv = Buffer.from(signed.match(
        /<ds:SignatureValue>([^<]+)/)[1], "base64");
    check(a.key + ": the SignatureValue is ML-DSA's and a DER ECDSA value",
          sv.length > spec.pubBytes && sv.length <= spec.sigBytesMax &&
          sv[spec.sigBytesMax - 104] === 0x30,
          sv.length + " bytes");
    // Verified from the certificate the document carries (wss_verify's
    // signatureOptions(), which every verifying page uses).
    const v = xd.verifyXmlSignature(signed, wv.signatureOptions(signed));
    check(a.key + ": verifies against the certificate it carries",
          v.valid === true, JSON.stringify({ valid: v.valid,
              error: v.error, sig: v.signatureValid }));
    // And against a pasted certificate of another key: refused.
    const other = await pqKeys.generateWithCertificate(spec, x509,
        "CN=other", "digital-signature");
    const wrong = xd.verifyXmlSignature(signed,
        wv.signatureOptions(signed, other.certPem));
    check(a.key + ": refuses a certificate of another key", wrong.valid ===
          false && wrong.signatureValid === false);
    // A bare key in a DEREncodedKeyValue, as the hex fields write it.
    const hexOpts = pqKeys.signingOptions(spec,
        Buffer.from(g.priv).toString("hex"), Buffer.from(g.pub)
            .toString("hex"), bridge.signerFor);
    const bare = xd.signEnveloped(SAML, Object.assign({ sigAlg: a.uri },
                                                      hexOpts));
    check(a.key + ": a hex key signs with a DEREncodedKeyValue",
          /DEREncodedKeyValue/.test(bare));
    const vb = xd.verifyXmlSignature(bare,
        { verifier: bridge.verifierFor(g.pub) });
    check(a.key + ": which verifies against that key", vb.valid === true,
          vb.error);
    const vw = xd.verifyXmlSignature(bare, wv.signatureOptions(bare));
    check(a.key + ": and through wss_verify from the DEREncodedKeyValue",
          vw.valid === true, vw.error);
    const vo = xd.verifyXmlSignature(bare,
        { verifier: bridge.verifierFor(other.pub) });
    check(a.key + ": and is refused under another key", vo.valid === false);
    // A key of the OTHER composite under this method: refused by name.
    const otherAlg = SIGS.filter(function (s) {
      return s !== a;
    })[0];
    let mismatch = "";
    try {
      pqKeys.signingOptions(spec, (await keys.generateKeyPair(
          otherAlg.alg)).privatePem, "", bridge.signerFor);
    } catch (e) {
      mismatch = e.message;
    }
    check(a.key + ": a " + otherAlg.alg + " key is refused for this method",
          /Signature Algorithm/.test(mismatch), mismatch);
    // WS-Security, as the WS-Trust page signs a request.
    const WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-" +
      "wss-wssecurity-secext-1.0.xsd";
    const WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-" +
      "wss-wssecurity-utility-1.0.xsd";
    const soap = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-' +
      'envelope" xmlns:wsse="' + WSSE + '" xmlns:wsu="' + WSU + '">' +
      '<s:Header><wsse:Security><wsu:Timestamp wsu:Id="ts-1">' +
      '<wsu:Created>2026-12-12T00:00:00Z</wsu:Created>' +
      '<wsu:Expires>2026-12-12T00:05:00Z</wsu:Expires></wsu:Timestamp>' +
      '</wsse:Security></s:Header>' +
      '<s:Body wsu:Id="body-1">x</s:Body></s:Envelope>';
    let ws = "";
    try {
      ws = xd.signWsSecurity(soap, Object.assign({ sigAlg: a.uri,
          signTimestamp: true }, opts));
    } catch (e) {
      ws = "ERROR " + e.message;
    }
    check(a.key + ": signWsSecurity signs with it",
          ws.indexOf('Algorithm="' + a.uri + '"') > 0, ws.slice(0, 80));
    if (ws.indexOf("ERROR") !== 0) {
      // The certificate is a BinarySecurityToken beside the Signature, so
      // the page names the key; read it from the certificate here.
      const vws = xd.verifyXmlSignature(ws, { verifier: bridge.verifierFor(
          pqKeys.readPublic(g.certPem, spec).pub) });
      check(a.key + ": and the WS-Security signature verifies",
            vws.valid === true, vws.error);
    }
  }
  // The RFC's own key and certificate sign an XML document, and the RFC's
  // certificate verifies it: an outside party's key material, unconverted.
  for (const a of SIGS) {
    const t = VECTORS.signatures.tests.filter(function (x) {
      return x.tcId === a.tcId;
    })[0];
    const spec = xd.SIG_METHODS[a.uri];
    const opts = pqKeys.signingOptions(spec, pem("PRIVATE KEY", t.sk_pkcs8),
        pem("CERTIFICATE", t.x5c), bridge.signerFor);
    const signed = xd.signEnveloped(SAML, Object.assign({ sigAlg: a.uri },
                                                        opts));
    const v = xd.verifyXmlSignature(signed, wv.signatureOptions(signed));
    check(a.key + ": the RFC's PKCS#8 signs and its certificate verifies",
          v.valid === true, v.error);
  }
}

// ---------------------------------------------------------------------------
function theKemsMatchTheDraft() {
  log.info("D. draft-ietf-lamps-pq-composite-kem-24, Appendix G");
  KEMS.forEach(function (a) {
    const t = VECTORS.kems.tests.filter(function (x) {
      return x.tcId === a.tcId;
    })[0];
    if (!check(a.key + ": the draft has a vector", !!t)) {
      return;
    }
    check(a.key + ": pqc_x509.js has the draft's OID",
          pqx.alg(a.alg).oid === a.oid && pqx.alg(a.alg).use === "kem");
    check(a.key + ": the ciphertext decapsulates to the draft's secret",
          same(pqx.compositeKemDecapsulate(a.alg, b64(t.c), b64(t.dk)),
               b64(t.k)));
    check(a.key + ": its public key derives from its private key",
          same(pqx.publicFromPrivate(a.alg, b64(t.dk)), b64(t.ek)));
    const priv = pqKeys.readKemPrivate(pem("PRIVATE KEY", t.dk_pkcs8));
    check(a.key + ": its PKCS#8 reads as " + a.alg,
          !!priv && priv.alg === a.alg && same(priv.dk, b64(t.dk)));
    const rcpt = pqKeys.readKemRecipient(pem("CERTIFICATE", t.x5c));
    check(a.key + ": its certificate reads as the recipient key",
          !!rcpt && rcpt.alg === a.alg && same(rcpt.pub, b64(t.ek)));
    check(a.key + ": hex of the raw key reads too",
          pqKeys.readKemRecipient(Buffer.from(b64(t.ek)).toString("hex"))
              .alg === a.alg &&
          pqKeys.readKemPrivate(Buffer.from(b64(t.dk)).toString("hex"))
              .alg === a.alg);
    const enc = pqx.compositeKemEncapsulate(a.alg, b64(t.ek));
    check(a.key + ": an encapsulation to it is the draft's size and opens",
          enc.ciphertext.length === a.ct &&
          same(pqx.compositeKemDecapsulate(a.alg, enc.ciphertext, b64(t.dk)),
               enc.sharedSecret));
  });
}

// ---------------------------------------------------------------------------
async function compositeXmlEncryptionRoundTrips() {
  log.info("E. composite ML-KEM XML Encryption, through the pages' doors");
  for (const a of KEMS) {
    const t = VECTORS.kems.tests.filter(function (x) {
      return x.tcId === a.tcId;
    })[0];
    // To the draft's own certificate, from the draft's own private key.
    const enc = pqKeys.kemEncryptionOptions(pem("CERTIFICATE", t.x5c),
                                            bridge.kemFor);
    check(a.key + ": the recipient certificate chooses the provisional URI",
          !!enc && enc.keyAlg === a.uri, enc && enc.keyAlg);
    const doc = xd.encryptXml(SAML, Object.assign({ dataAlg: GCM }, enc));
    check(a.key + ": the EncryptedKey names it, with HKDF",
          doc.indexOf('Algorithm="' + a.uri + '"') > 0 &&
          doc.indexOf(xd.HKDF_URI) > 0);
    const ct = doc.match(
        /<xenc:EncryptedKey>[\s\S]*?<xenc:CipherValue>([^<]+)/)[1];
    check(a.key + ": the CipherValue is the composite ciphertext",
          Buffer.from(ct, "base64").length === a.ct);
    const dec = pqKeys.kemDecryptionOptions(pem("PRIVATE KEY", t.dk_pkcs8),
                                            bridge.kemFor);
    const back = xd.decryptXml(doc, dec);
    check(a.key + ": it decrypts with the draft's PKCS#8",
          back.indexOf("alice—smith") > 0);
    // A fresh key pair, PEM, as the PKI page makes one.
    const kp = await keys.generateKeyPair(a.alg);
    const other = await keys.generateKeyPair(a.alg);
    const doc2 = xd.encryptXml(SAML, Object.assign({ dataAlg: GCM },
        pqKeys.kemEncryptionOptions(kp.publicPem, bridge.kemFor)));
    check(a.key + ": a generated key round-trips", xd.decryptXml(doc2,
        pqKeys.kemDecryptionOptions(kp.privatePem, bridge.kemFor))
        .indexOf("alice") > 0);
    // The wrong key of the right type: implicit rejection, at the tag.
    let wrong = "";
    try {
      xd.decryptXml(doc2, pqKeys.kemDecryptionOptions(other.privatePem,
                                                      bridge.kemFor));
    } catch (e) {
      wrong = e.message;
    }
    check(a.key + ": the wrong decapsulation key is refused at the tag",
          /did not decrypt/.test(wrong), wrong.slice(0, 80));
  }
  // A key of another composite: the ciphertext length says so first.
  const x = await keys.generateKeyPair(KEMS[0].alg);
  const p = await keys.generateKeyPair(KEMS[1].alg);
  const doc = xd.encryptXml(SAML, Object.assign({ dataAlg: GCM },
      pqKeys.kemEncryptionOptions(x.publicPem, bridge.kemFor)));
  let cross = "";
  try {
    xd.decryptXml(doc, pqKeys.kemDecryptionOptions(p.privatePem,
                                                   bridge.kemFor));
  } catch (e) {
    cross = e.message;
  }
  check("a P-256 composite key does not open an X25519 composite document",
        cross.length > 0, cross.slice(0, 90));
  // And a plain ML-KEM key is still plain ML-KEM.
  const ml = await keys.generateKeyPair("ml-kem-768");
  const plain = pqKeys.kemEncryptionOptions(ml.publicPem, bridge.kemFor);
  check("an ML-KEM-768 recipient still chooses ml-kem-768",
        plain.keyAlg === NS + "ml-kem-768", plain.keyAlg);
}

// ---------------------------------------------------------------------------
async function thePkiPageIssuesTheKeys() {
  log.info("F. the PKI page makes both kinds of key and certificate");
  const caKey = await keys.generateKeyPair("ml-dsa-65");
  const ca = await x509.issueCertificate({
    profile: "root-ca", subject: "CN=Composite CA",
    subjectPublicKey: caKey.publicPem, signatureAlg: "ml-dsa-65",
    extensions: x509.defaultExtensions("root-ca", "ml-dsa-65"),
    issuerPrivateKey: caKey.privatePem
  });
  for (const a of KEMS) {
    check(a.key + ": key_material offers " + a.alg,
          !!keys.keyAlg(a.alg) && keys.keyAlg(a.alg).kind === "pqc");
    const k = await keys.generateKeyPair(a.alg);
    const cert = await x509.issueCertificate({
      profile: "key-encipherment", subject: "CN=" + a.alg,
      subjectPublicKey: k.publicPem, signatureAlg: "ml-dsa-65",
      extensions: x509.defaultExtensions("key-encipherment", a.alg),
      issuer: { certificatePem: ca.pem, privateKeyPem: caKey.privatePem,
                keyAlg: "ml-dsa-65" }
    });
    const d = await x509.describeCertificate(cert.pem);
    const ku = d.extensions.filter(function (e) {
      return e.name === "keyUsage";
    })[0];
    check(a.key + ": a key-encipherment certificate carries keyEncipherment " +
          "alone (draft section 6.2)",
          !!ku && JSON.stringify(ku.value) === '["keyEncipherment"]',
          JSON.stringify(ku && ku.value));
    check(a.key + ": the describer reports no findings",
          d.findings.length === 0, JSON.stringify(d.findings));
    check(a.key + ": it is the recipient the XML pages read",
          pqKeys.readKemRecipient(cert.pem).alg === a.alg);
    let selfSigned = "";
    try {
      await x509.selfSignedCertPem({ subject: "CN=x",
          publicPem: k.publicPem, privatePem: k.privatePem,
          signatureAlg: a.alg, profile: "key-encipherment" });
    } catch (e) {
      selfSigned = e.message;
    }
    check(a.key + ": and it cannot sign its own certificate",
          /key-encapsulation/i.test(selfSigned), selfSigned.slice(0, 70));
  }
  for (const a of SIGS) {
    check(a.key + ": key_material offers " + a.alg,
          !!keys.keyAlg(a.alg) && keys.keyAlg(a.alg).use === "sig");
  }
}

// ---------------------------------------------------------------------------
function theMenusSayProvisional() {
  log.info("G. every menu that offers one says provisional / draft");
  const doc = new xmldom.DOMParser().parseFromString(
      "<div><select id='s'><option value='a'>rsa</option></select>" +
      "<select id='k'><option value='any'>Any</option></select></div>",
      "text/html");
  const sel = doc.getElementsByTagName("select")[0];
  const kem = doc.getElementsByTagName("select")[1];
  bridge.appendSignatureOptions(sel, xd.SIG_METHODS, xd.PQ_SIG_URIS);
  bridge.appendKemOptions(kem, xd.KEM_METHODS, xd.KEM_URIS);
  [[sel, SIGS], [kem, KEMS]].forEach(function (pair) {
    const groups = pair[0].getElementsByTagName("optgroup");
    const last = groups[groups.length - 1];
    const label = last ? last.getAttribute("label") : "";
    check("the " + (pair[1] === SIGS ? "signature" : "key-encapsulation") +
          " menu puts the composites in a group labelled provisional / draft",
          /PROVISIONAL \/ draft/.test(label), label);
    const opts = last ? last.getElementsByTagName("option") : [];
    const values = [];
    for (let i = 0; i < opts.length; i++) {
      values.push(opts[i].getAttribute("value"));
      check("  " + opts[i].getAttribute("value") + ": its text says " +
            "provisional / draft", /provisional \/ draft/.test(
                opts[i].textContent), opts[i].textContent);
    }
    check("  and that group is exactly the composites",
          values.length === pair[1].length && pair[1].every(function (a) {
            return values.indexOf(a.uri) >= 0;
          }), values.join(", "));
  });
  check("the key-encapsulation menu is idempotent",
        bridge.appendKemOptions(kem, xd.KEM_METHODS, xd.KEM_URIS) === 0);
}

// ---------------------------------------------------------------------------
async function theWsTrustRecipientCheckReadsAKemKey() {
  log.info("H. the WS-Trust response page's expected recipient, for a KEM");
  const t = VECTORS.kems.tests[1];
  const certB64 = t.x5c;
  const enc = pqKeys.kemEncryptionOptions(pem("CERTIFICATE", certB64),
                                          bridge.kemFor);
  const body = xd.encryptXml("<x>1</x>", Object.assign({ dataAlg: GCM },
                                                         enc));
  const received = new xmldom.DOMParser().parseFromString(
      "<r>" + body + "</r>", "application/xml");
  const rows = wp.protectionReport({
    receivedDoc: received, outcome: "ok",
    expect: { encryptResponse: true, recipientCert: certB64,
              keyAlg: KEMS[1].uri }
  }, wv.thumbprintB64, wv.publicKeyB64);
  const to = rows.filter(function (r) {
    return /Encrypted to/.test(r.check);
  });
  check("the EncryptedKey's DEREncodedKeyValue is the expected certificate's " +
        "key", to.length === 1 && to[0].ok === true,
        JSON.stringify(to));
  const alg = rows.filter(function (r) {
    return /Key transport/.test(r.check);
  });
  check("and the expected key transport may name the provisional URI",
        alg.length === 1 && alg[0].ok === true, JSON.stringify(alg));
  const k2 = await keys.generateKeyPair(KEMS[1].alg);
  const other = await x509.selfSignedCertPem({ subject: "CN=o",
      publicPem: (await keys.generateKeyPair("ec-p256")).publicPem,
      privatePem: (await keys.generateKeyPair("ec-p256")).privatePem,
      desc: { kind: "ec", curve: "P-256", hash: "SHA-256" } })
      .catch(function (e) {
        log.debug("Caught in theWsTrustRecipientCheckReadsAKemKey(): " +
                  e.message);
        return "";
      });
  if (k2 && other) {
    const rows2 = wp.protectionReport({
      receivedDoc: received, outcome: "ok",
      expect: { encryptResponse: true,
                recipientCert: other.replace(/-----[^-]+-----|\s+/g, "") }
    }, wv.thumbprintB64, wv.publicKeyB64);
    const to2 = rows2.filter(function (r) {
      return /Encrypted to/.test(r.check);
    });
    check("another certificate is reported as another key",
          to2.length === 1 && to2[0].ok === false, JSON.stringify(to2));
  }
}

async function main() {
  log.info("Starting Test run. Composite ML-DSA and ML-KEM in XML under the " +
           "provisional identifiers of rcbj/iya-sts#2696.");
  theConstantIsTheOnlySpelling();
  theSignaturesMatchRfc10073();
  await compositeXmlSignaturesRoundTrip();
  theKemsMatchTheDraft();
  await compositeXmlEncryptionRoundTrips();
  await thePkiPageIssuesTheKeys();
  theMenusSayProvisional();
  await theWsTrustRecipientCheckReadsAKemKey();
  log.info("---------------------------------------------------------------");
  log.info(pass + " passed, " + fail + " failed.");
  process.exit(fail ? 1 : 0);
}

main().catch(function (e) {
  log.error("Caught in main(): " + (e && e.stack || e));
  process.exit(1);
});
