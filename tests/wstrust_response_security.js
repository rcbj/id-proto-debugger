// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: wstrust_response_security.js
//
// ---------------------------------------------------------------------------
// The WS-Trust response page's message-signature verification, its trust
// decision, and the key readers behind both WS-Trust pages (#639). Pure node:
// no browser, no IdP. The subjects are the modules the pages run —
// client/src/wss_verify.js and client/src/key_import.js, over
// common/xmldsig.js — so what passes here is what the page does.
//
//   A  key_import.readPrivateKey(): PKCS#8, PKCS#1, SEC1, encrypted PKCS#8
//      (PBES2), OpenSSL-encrypted PKCS#1, bare base64 DER, and the two
//      refusals (no password, a wrong one).
//   B  key_import.readPkcs12(): our own writer's PBES2 file, forge's legacy
//      3DES file, and a file whose key bag's ciphertext is a CONSTRUCTED BER
//      OCTET STRING — the shape iya-sts's message-signing PKCS#12 has, which
//      node-forge refuses — with its chain kept and a wrong password refused.
//   C  readCertificates(): PEM bundle, bare base64, DER bytes.
//   D  sign-then-encrypt: the signature fails over the message as received
//      and holds over the decrypted one; the token extracted from the
//      decrypted message is the assertion alone, and its own signature
//      verifies over the bytes it was serialized as.
//   E  encrypt-then-sign: holds as received.
//   F  an encrypted signature: absent as received, holds once decrypted.
//   G  tampered: a digest that does not match is reported per reference, in
//      both orders.
//   H  ds:X509Data KeyInfo, a ThumbprintSHA1 KeyIdentifier resolved from a
//      supplied certificate, and one that matches nothing.
//   I  ML-DSA-65: a post-quantum message signature with a DEREncodedKeyValue.
//   J  trust: the response's certificate ticked and not ticked; a CA chain
//      that holds; one whose issuer is not a CA; an unrelated CA; the
//      signer itself pinned.
//   K  the Timestamp: current, and expired.
//
// Fixtures are made at run time (node's own key generation and forge's
// certificate writer), so nothing secret is in the repository.
// ---------------------------------------------------------------------------

const path = require("path");
const crypto = require("crypto");
const Module = require("module");
const bunyan = require("bunyan");
const { program } = require("commander");

program.option("--url <url>", "ignored; this test needs no server").parse();

const log = bunyan.createLogger({
  name: "wstrust_response_security",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).LOG_LEVEL || "info";
    } catch (e) {
      return "info";
    }
  })()
});
log.info("Log initialized. logLevel=" + log.level());

// The browser globals the modules expect, as tests/xmlsec_interop.js
// supplies them.
const xmldom = require("@xmldom/xmldom");
global.DOMParser = xmldom.DOMParser;
global.XMLSerializer = xmldom.XMLSerializer;
if (!global.window) {
  global.window = {};
}
if (!global.window.crypto) {
  global.window.crypto = crypto.webcrypto;
}

// client/src/wss_verify.js requires "./xmldsig", which the browser build and
// this test image stage beside it and a checkout keeps in common/. A failed
// "./xmldsig" from client/src is sent there — the same arrangement
// common/crypto_resolve.js makes for common/crypto/, for one more file.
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
const ki = requireSharedModule([
  path.join(__dirname, "key_import.js"),
  path.join(__dirname, "..", "client", "src", "key_import.js")
], "client/src/key_import.js");
const wv = requireSharedModule([
  path.join(__dirname, "wss_verify.js"),
  path.join(__dirname, "..", "client", "src", "wss_verify.js")
], "client/src/wss_verify.js");
const km = requireSharedModule([
  path.join(__dirname, "key_material.js"),
  path.join(__dirname, "..", "client", "src", "key_material.js")
], "client/src/key_material.js");
const xdPqc = requireSharedModule([
  path.join(__dirname, "xmldsig_pqc_bridge.js"),
  path.join(__dirname, "..", "client", "src", "xmldsig_pqc.js")
], "client/src/xmldsig_pqc.js");
const pqc = requireSharedModule([
  path.join(__dirname, "pqc.js"),
  path.join(__dirname, "..", "common", "crypto", "pqc.js")
], "common/crypto/pqc.js");
const pqKeys = requireSharedModule([
  path.join(__dirname, "pq_xml_keys.js"),
  path.join(__dirname, "..", "client", "src", "pq_xml_keys.js")
], "client/src/pq_xml_keys.js");
const x509 = requireSharedModule([
  path.join(__dirname, "x509.js"),
  path.join(__dirname, "..", "client", "src", "x509.js")
], "client/src/x509.js");
const pqx = requireSharedModule([
  path.join(__dirname, "pqc_x509.js"),
  path.join(__dirname, "..", "client", "src", "pqc_x509.js")
], "client/src/pqc_x509.js");
const forge = xd.forge;
const asn1js = require("asn1js");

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
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

function rsaKeyPair() {
  log.debug("Entering rsaKeyPair().");
  const kp = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  log.debug("Leaving rsaKeyPair().");
  return kp;
}

// A certificate signed by `issuer` ({ cert, key } as forge objects), or
// self-signed. `ca` sets basicConstraints cA and keyCertSign.
function makeCert(cn, publicKey, issuer, opts) {
  log.debug("Entering makeCert(). " + cn);
  const o = opts || {};
  const forgePub = forge.pki.publicKeyFromPem(
      publicKey.export({ type: "spki", format: "pem" }));
  const cert = forge.pki.createCertificate();
  cert.publicKey = forgePub;
  cert.serialNumber = "0" + crypto.randomBytes(8).toString("hex");
  const now = Date.now();
  cert.validity.notBefore = new Date(o.notBefore || now - 3600 * 1000);
  cert.validity.notAfter = new Date(o.notAfter ||
                                    now + 30 * 24 * 3600 * 1000);
  const attrs = [{ name: "commonName", value: cn },
                 { name: "organizationName", value: "wst-test" }];
  cert.setSubject(attrs);
  cert.setIssuer(issuer ? issuer.cert.subject.attributes : attrs);
  cert.setExtensions([
    { name: "basicConstraints", cA: !!o.ca, critical: true },
    o.ca ? { name: "keyUsage", keyCertSign: true, cRLSign: true,
             critical: true }
         : { name: "keyUsage", digitalSignature: true,
             keyEncipherment: true, critical: true },
    { name: "subjectKeyIdentifier" }
  ]);
  const signerKey = issuer ? issuer.key : forge.pki.privateKeyFromPem(
      o.privateKey.export({ type: "pkcs8", format: "pem" }));
  cert.sign(signerKey, forge.md.sha256.create());
  log.debug("Leaving makeCert().");
  return { cert: cert, pem: forge.pki.certificateToPem(cert),
           key: forge.pki.privateKeyFromPem(o.privateKey
             ? o.privateKey.export({ type: "pkcs8", format: "pem" })
             : o.selfKeyPem) };
}

const WSU = "http://docs.oasis-open.org/wss/2004/01/" +
    "oasis-200401-wss-wssecurity-utility-1.0.xsd";
const WSSE = "http://docs.oasis-open.org/wss/2004/01/" +
    "oasis-200401-wss-wssecurity-secext-1.0.xsd";
const WST = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";
const SOAP = "http://www.w3.org/2003/05/soap-envelope";

// A signed SAML 2.0 assertion as the issued token.
function signedAssertion(keyPem, certPem) {
  log.debug("Entering signedAssertion().");
  const id = "_a" + crypto.randomBytes(8).toString("hex");
  const xml = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:' +
      'assertion" ID="' + id + '" Version="2.0" IssueInstant="' +
      new Date().toISOString() + '"><saml:Issuer>https://sts.example.com' +
      '</saml:Issuer><saml:Subject><saml:NameID>alice</saml:NameID>' +
      '</saml:Subject><saml:AttributeStatement><saml:Attribute ' +
      'Name="role"><saml:AttributeValue>reader</saml:AttributeValue>' +
      '</saml:Attribute></saml:AttributeStatement></saml:Assertion>';
  const signed = xd.signEnveloped(xml, { privateKeyPem: keyPem,
                                         certPem: certPem });
  log.debug("Leaving signedAssertion().");
  return signed;
}

// An RSTR response envelope with a Timestamp in its security header.
function envelope(assertionXml, created, expires) {
  log.debug("Entering envelope().");
  const c = created || new Date();
  const e = expires || new Date(c.getTime() + 5 * 60 * 1000);
  log.debug("Leaving envelope().");
  return '<soap:Envelope xmlns:soap="' + SOAP + '" xmlns:wsu="' + WSU +
      '"><soap:Header><wsse:Security xmlns:wsse="' + WSSE + '">' +
      '<wsu:Timestamp wsu:Id="ts-1"><wsu:Created>' + c.toISOString() +
      '</wsu:Created><wsu:Expires>' + e.toISOString() + '</wsu:Expires>' +
      '</wsu:Timestamp></wsse:Security></soap:Header>' +
      '<soap:Body wsu:Id="body-1">' +
      '<wst:RequestSecurityTokenResponseCollection ' +
      'xmlns:wst="' + WST + '"><wst:RequestSecurityTokenResponse>' +
      '<wst:RequestedSecurityToken>' + assertionXml +
      '</wst:RequestedSecurityToken></wst:RequestSecurityTokenResponse>' +
      '</wst:RequestSecurityTokenResponseCollection></soap:Body>' +
      '</soap:Envelope>';
}

function sign(xml, keyPem, certPem, extra) {
  log.debug("Entering sign().");
  log.debug("Leaving sign().");
  return xd.signWsSecurity(xml, Object.assign({
    privateKeyPem: keyPem, certPem: certPem, signTimestamp: true
  }, extra || {}));
}

function parse(xml) {
  log.debug("Entering parse().");
  log.debug("Leaving parse().");
  return new DOMParser().parseFromString(xml, "application/xml");
}

function serialize(node) {
  log.debug("Entering serialize().");
  log.debug("Leaving serialize().");
  return new XMLSerializer().serializeToString(node);
}

function firstLocal(root, name) {
  log.debug("Entering firstLocal().");
  log.debug("Leaving firstLocal().");
  return root.getElementsByTagNameNS("*", name)[0] || null;
}

// Replace the Body's child with an EncryptedData to `recipientCertPem`.
function encryptBody(xml, recipientCertPem) {
  log.debug("Entering encryptBody().");
  const doc = parse(xml);
  const body = firstLocal(doc, "Body");
  let child = body.firstChild;
  while (child && child.nodeType !== 1) {
    child = child.nextSibling;
  }
  const enc = xd.encryptXml(serialize(child), { certPem: recipientCertPem });
  body.replaceChild(doc.importNode(parse(enc).documentElement, true), child);
  log.debug("Leaving encryptBody().");
  return serialize(doc);
}

// Replace the security header's ds:Signature with an EncryptedData of it.
function encryptSignature(xml, recipientCertPem) {
  log.debug("Entering encryptSignature().");
  const doc = parse(xml);
  const sig = firstLocal(firstLocal(doc, "Security"), "Signature");
  const enc = xd.encryptXml(serialize(sig), { certPem: recipientCertPem });
  sig.parentNode.replaceChild(doc.importNode(parse(enc).documentElement,
                                             true), sig);
  log.debug("Leaving encryptSignature().");
  return serialize(doc);
}

// ---------------------------------------------------------------------------
// B's BER fixture: the PKCS#12 a Java keystore or BouncyCastle writes — the
// shrouded key bag's ciphertext as a constructed OCTET STRING of chunks —
// built by rewriting a DER file and recomputing its MAC.
// ---------------------------------------------------------------------------

function berChunked(bytes) {
  log.debug("Entering berChunked().");
  const parts = [];
  for (let i = 0; i < bytes.length; i += 64) {
    parts.push(new asn1js.OctetString({ valueHex: bytes.slice(i, i + 64) }));
  }
  log.debug("Leaving berChunked().");
  return new asn1js.OctetString({ isConstructed: true, value: parts });
}

function toBer(node) {
  log.debug("Entering toBer().");
  log.debug("Leaving toBer().");
  return new Uint8Array(node.toBER(false));
}

function octets(node) {
  log.debug("Entering octets().");
  log.debug("Leaving octets().");
  return new Uint8Array(node.valueBlock.valueHexView);
}

function reencodeWithConstructedKey(der, password) {
  log.debug("Entering reencodeWithConstructedKey().");
  const pfx = asn1js.fromBER(der.buffer.slice(der.byteOffset,
      der.byteOffset + der.byteLength)).result;
  const authSafeOctets = pfx.valueBlock.value[1].valueBlock.value[1]
    .valueBlock.value[0];
  const authSafe = asn1js.fromBER(octets(authSafeOctets).slice().buffer)
    .result;
  let rewrote = false;
  authSafe.valueBlock.value.forEach(function (info) {
    if (info.valueBlock.value[0].valueBlock.toString() !==
        "1.2.840.113549.1.7.1") {
      return;
    }
    const holder = info.valueBlock.value[1].valueBlock.value[0];
    const safe = asn1js.fromBER(octets(holder).slice().buffer).result;
    safe.valueBlock.value.forEach(function (bag) {
      if (bag.valueBlock.value[0].valueBlock.toString() !==
          "1.2.840.113549.1.12.10.1.2") {
        return;
      }
      const epki = bag.valueBlock.value[1].valueBlock.value[0];
      epki.valueBlock.value[1] = berChunked(octets(epki.valueBlock.value[1]));
      rewrote = true;
    });
    info.valueBlock.value[1].valueBlock.value[0] =
        new asn1js.OctetString({ valueHex: toBer(safe) });
  });
  const newAuthSafe = toBer(authSafe);
  pfx.valueBlock.value[1].valueBlock.value[1].valueBlock.value[0] =
      new asn1js.OctetString({ valueHex: newAuthSafe });
  const macData = pfx.valueBlock.value[2];
  const digestInfo = macData.valueBlock.value[0];
  const salt = octets(macData.valueBlock.value[1]);
  const iterations = macData.valueBlock.value[2].valueBlock.valueDec;
  const macKey = ki.pkcs12Kdf("sha256", password, salt, iterations, 3, 32);
  const mac = crypto.createHmac("sha256", Buffer.from(macKey))
    .update(Buffer.from(newAuthSafe)).digest();
  digestInfo.valueBlock.value[1] = new asn1js.OctetString({
    valueHex: new Uint8Array(mac) });
  log.debug("Leaving reencodeWithConstructedKey(). rewrote=" + rewrote);
  return { der: toBer(pfx), rewrote: rewrote };
}

// ---------------------------------------------------------------------------
// The checks
// ---------------------------------------------------------------------------

async function main() {
  log.debug("Entering main().");
  // --- A: private keys -------------------------------------------------------
  const rsa = rsaKeyPair();
  const pkcs8 = rsa.privateKey.export({ type: "pkcs8", format: "pem" });
  const pkcs1 = rsa.privateKey.export({ type: "pkcs1", format: "pem" });
  const enc8 = rsa.privateKey.export({ type: "pkcs8", format: "pem",
                                       cipher: "aes-256-cbc",
                                       passphrase: "pw" });
  const enc1 = rsa.privateKey.export({ type: "pkcs1", format: "pem",
                                       cipher: "aes-128-cbc",
                                       passphrase: "pw" });
  const der8 = rsa.privateKey.export({ type: "pkcs8", format: "der" })
    .toString("base64");
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const sec1 = ec.privateKey.export({ type: "sec1", format: "pem" });
  const ecEnc = ec.privateKey.export({ type: "pkcs8", format: "pem",
                                       cipher: "aes-256-cbc",
                                       passphrase: "pw" });
  const expectedSpki = rsa.publicKey.export({ type: "spki", format: "der" })
    .toString("hex");
  function samePublic(pem) {
    log.debug("Entering samePublic().");
    const k = crypto.createPrivateKey(pem);
    log.debug("Leaving samePublic().");
    return crypto.createPublicKey(k).export({ type: "spki", format: "der" })
      .toString("hex") === expectedSpki;
  }
  [["A1 PKCS#8", pkcs8, ""], ["A2 PKCS#1", pkcs1, ""],
   ["A3 encrypted PKCS#8 (PBES2)", enc8, "pw"],
   ["A4 OpenSSL-encrypted PKCS#1", enc1, "pw"],
   ["A5 bare base64 DER", der8, ""]].forEach(function (c) {
    try {
      const r = ki.readPrivateKey(c[1], c[2]);
      check(c[0] + " reads to the same RSA key",
            /BEGIN PRIVATE KEY/.test(r.pem) && samePublic(r.pem),
            r.description + ", " + r.source);
    } catch (e) {
      check(c[0], false, e.message);
    }
  });
  try {
    const r = ki.readPrivateKey(sec1, "");
    check("A6 SEC1 EC key", r.key.type === "ec" && r.key.curve === "P-256",
          r.description);
    const r2 = ki.readPrivateKey(ecEnc, "pw");
    check("A7 encrypted EC PKCS#8", r2.key.type === "ec", r2.description);
  } catch (e) {
    check("A6/A7 EC keys", false, e.message);
  }
  try {
    ki.readPrivateKey(enc8.replace("pw", "") + " ", "");
    check("A8 encrypted key without a password is a question", false,
          "no error");
  } catch (e) {
    check("A8 encrypted key without a password is a question",
          e.needsPassword === true, e.message);
  }
  try {
    ki.readPrivateKey(enc8, "wrong");
    check("A9 wrong password refused", false, "no error");
  } catch (e) {
    check("A9 wrong password refused", e.wrongPassword === true, e.message);
  }

  // --- certificates and a CA -------------------------------------------------
  const rootKp = rsaKeyPair();
  const root = makeCert("Test Root CA", rootKp.publicKey, null,
                        { ca: true, privateKey: rootKp.privateKey });
  const midKp = rsaKeyPair();
  const mid = makeCert("Test Issuing CA", midKp.publicKey, root,
                       { ca: true, privateKey: midKp.privateKey });
  const leaf = makeCert("STS signer", rsa.publicKey, mid,
                        { privateKey: rsa.privateKey });
  const notCaKp = rsaKeyPair();
  const notCa = makeCert("Not A CA", notCaKp.publicKey, root,
                         { ca: false, privateKey: notCaKp.privateKey });
  const leafUnderNotCa = makeCert("Signed by a leaf", rsa.publicKey, notCa,
                                  { privateKey: rsa.privateKey });
  const otherKp = rsaKeyPair();
  const otherRoot = makeCert("Unrelated Root", otherKp.publicKey, null,
                             { ca: true, privateKey: otherKp.privateKey });
  const recipient = rsaKeyPair();
  const recipientCert = makeCert("Requestor", recipient.publicKey, null,
                                 { privateKey: recipient.privateKey });
  const recipientKeyPem = recipient.privateKey.export({ type: "pkcs8",
                                                        format: "pem" });

  // --- B: PKCS#12 ------------------------------------------------------------
  try {
    const p12 = await km.buildPkcs12({ privatePem: pkcs8,
        certs: [leaf.pem, mid.pem, root.pem], password: "p12pw" });
    if (p12) {
      const bytes = p12 instanceof Uint8Array ? p12 : new Uint8Array(p12);
      const r = ki.readPkcs12(bytes, "p12pw");
      check("B1 PBES2 PKCS#12: key, leaf and chain", samePublic(r.privateKeyPem)
            && r.certPem.replace(/\s/g, "") === leaf.pem.replace(/\s/g, ""),
            r.description + ", chain " + r.chainPems.length);
      const ber = reencodeWithConstructedKey(bytes, "p12pw");
      const rb = ki.readPkcs12(ber.der, "p12pw");
      check("B2 a constructed BER OCTET STRING key bag reads",
            ber.rewrote && samePublic(rb.privateKeyPem), rb.description);
      let forgeRefused = false;
      try {
        forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(
            forge.util.binary.raw.encode(ber.der), false), "p12pw");
      } catch (e) {
        log.debug("Caught in main(): forge: " + e.message);
        forgeRefused = true;
      }
      log.info("  NOTE  node-forge on the BER file: " +
               (forgeRefused ? "refused (why this reader exists)" : "read"));
    } else {
      check("B1 key_material.buildPkcs12 exists", false, "not exported");
    }
  } catch (e) {
    check("B1/B2 PBES2 PKCS#12", false, e.stack);
  }
  try {
    const asn = forge.pkcs12.toPkcs12Asn1(
        forge.pki.privateKeyFromPem(pkcs8), [leaf.pem, mid.pem], "pw3",
        { algorithm: "3des", friendlyName: "legacy" });
    const legacy = forge.util.binary.raw.decode(forge.asn1.toDer(asn)
      .getBytes());
    const r = ki.readPkcs12(legacy, "pw3");
    check("B3 legacy 3DES PKCS#12 (forge's writer)",
          samePublic(r.privateKeyPem) && r.chainPems.length === 1 &&
          r.friendlyName === "legacy", r.description);
    try {
      ki.readPkcs12(legacy, "nope");
      check("B4 wrong PKCS#12 password refused", false, "no error");
    } catch (e) {
      check("B4 wrong PKCS#12 password refused", e.wrongPassword === true,
            e.message);
    }
  } catch (e) {
    check("B3 legacy PKCS#12", false, e.stack);
  }

  // --- C: certificates -------------------------------------------------------
  const bundle = mid.pem + "Bag Attributes: x\n" + root.pem;
  check("C1 PEM bundle, text between blocks ignored",
        ki.readCertificates(bundle).length === 2);
  const leafB64 = leaf.pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  check("C2 bare base64 DER", ki.readCertificates(leafB64).length === 1);
  check("C3 DER bytes", ki.readCertificates(
      new Uint8Array(Buffer.from(leafB64, "base64"))).length === 1);
  check("C4 not a certificate", ki.readCertificates("hello").length === 0);

  // --- D: sign-then-encrypt --------------------------------------------------
  const assertion = signedAssertion(pkcs8, leaf.pem);
  const plain = envelope(assertion);
  const signed = sign(plain, pkcs8, leaf.pem);
  const ste = encryptBody(signed, recipientCert.pem);
  const steOpened = wv.decryptMessage(ste, { privateKeyPem: recipientKeyPem });
  check("D1 the Body opened", steOpened.opened.length === 1 &&
        !steOpened.errors.length, JSON.stringify(steOpened.opened));
  const d = wv.verifyResponse(ste, steOpened.xml, {});
  check("D2 as received the Body digest fails", !d.received.valid &&
        d.received.references.some(function (r) {
          return !r.ok;
        }));
  check("D3 sign-then-encrypt holds over the decrypted message",
        d.order === "sign-then-encrypt" && d.chosen.valid &&
        d.chosen.bodySigned && d.chosen.timestampSigned, d.note);
  const decDoc = parse(steOpened.xml);
  const token = firstLocal(firstLocal(decDoc, "RequestedSecurityToken"),
                           "Assertion");
  const tokenXml = serialize(token);
  check("D4 the token is the assertion alone",
        /^<saml:Assertion/.test(tokenXml) &&
        !/RequestSecurityTokenResponse/.test(tokenXml));
  const tv = xd.verifyXmlSignature(tokenXml);
  check("D5 the assertion's own signature verifies after decryption",
        tv.valid === true, tv.error || "");

  // --- E: encrypt-then-sign --------------------------------------------------
  const ets = sign(encryptBody(plain, recipientCert.pem), pkcs8, leaf.pem);
  const e1 = wv.verifyResponse(ets, "", {});
  check("E1 encrypt-then-sign holds as received",
        e1.order === "encrypt-then-sign" && e1.chosen.valid, e1.note);
  const etsOpened = wv.decryptMessage(ets, { privateKeyPem: recipientKeyPem });
  const e2 = wv.verifyResponse(ets, etsOpened.xml, {});
  check("E2 ...and stays encrypt-then-sign after decryption",
        e2.order === "encrypt-then-sign", e2.note);

  // --- F: an encrypted signature ---------------------------------------------
  const encSig = encryptBody(encryptSignature(signed, recipientCert.pem),
                             recipientCert.pem);
  const f0 = wv.verifyMessageSignature(encSig, {});
  check("F1 an encrypted signature is named, not missed",
        !f0.present && f0.encrypted, f0.error);
  const fOpened = wv.decryptMessage(encSig,
                                    { privateKeyPem: recipientKeyPem });
  const f1 = wv.verifyResponse(encSig, fOpened.xml, {});
  check("F2 both EncryptedData opened (header and Body)",
        fOpened.opened.length === 2, JSON.stringify(fOpened.opened));
  check("F3 the decrypted signature verifies",
        f1.order === "sign-then-encrypt" && f1.chosen.valid, f1.note);

  // --- G: tampered -----------------------------------------------------------
  const tamperedPlain = signed.replace(">reader<", ">admin<");
  const g1Enc = encryptBody(tamperedPlain, recipientCert.pem);
  const g1Open = wv.decryptMessage(g1Enc, { privateKeyPem: recipientKeyPem });
  const g1 = wv.verifyResponse(g1Enc, g1Open.xml, {});
  const bodyRef = (g1.chosen.references || []).filter(function (r) {
    return r.uri === "#body-1";
  })[0];
  check("G1 a body altered after signing: Body digest INVALID, Timestamp " +
        "valid", !g1.chosen.valid && bodyRef && !bodyRef.ok &&
        g1.chosen.references.some(function (r) {
          return r.uri === "#ts-1" && r.ok;
        }), bodyRef && bodyRef.reason);
  const g2 = wv.verifyResponse(ets.replace(/(<xenc:CipherValue>)(.)/,
      function (m, a, ch) {
        return a + (ch === "A" ? "B" : "A");
      }), "", {});
  check("G2 encrypt-then-sign with altered ciphertext is INVALID",
        !g2.received.valid && g2.received.references.some(function (r) {
          return !r.ok;
        }));

  // --- H: other key references -----------------------------------------------
  const x509data = sign(plain, pkcs8, leaf.pem, { keyReference: "x509data" });
  const h1 = wv.verifyMessageSignature(x509data, {});
  check("H1 ds:X509Data KeyInfo", h1.valid &&
        h1.keyReference.kind === "X509Data");
  const thumb = wv.thumbprintB64(leafB64);
  const byThumb = x509data.replace(/<ds:KeyInfo>[\s\S]*?<\/ds:KeyInfo>/,
      '<ds:KeyInfo><wsse:SecurityTokenReference xmlns:wsse="' + WSSE +
      '"><wsse:KeyIdentifier ValueType="http://docs.oasis-open.org/wss/' +
      'oasis-wss-soap-message-security-1.1#ThumbprintSHA1">' + thumb +
      '</wsse:KeyIdentifier></wsse:SecurityTokenReference></ds:KeyInfo>');
  const h2 = wv.verifyMessageSignature(byThumb, { candidates: [leafB64] });
  check("H2 ThumbprintSHA1 resolved from a supplied certificate",
        h2.valid && h2.keyReference.kind === "KeyIdentifier");
  const h3 = wv.verifyMessageSignature(byThumb, {});
  check("H3 ThumbprintSHA1 matching nothing is said",
        !h3.valid && /matches no certificate/.test(h3.signatureError),
        h3.signatureError);

  // --- I: ML-DSA-65 ----------------------------------------------------------
  try {
    const pair = pqc.generateAkpKeyPair("ML-DSA-65");
    const priv = pair.priv;
    const pub = pair.pub;
    const pqUri = xd.XMLDSIG_MORE_2026 + "ml-dsa-65";
    const pqSigned = xd.signWsSecurity(plain, {
      sigAlg: pqUri, signTimestamp: true,
      signer: xdPqc.signerFor(priv, {}),
      keyInfoXml: xd.derEncodedKeyValueXml(pub)
    });
    const i1 = wv.verifyMessageSignature(pqSigned, {});
    check("I1 ML-DSA-65 message signature with a DEREncodedKeyValue",
          i1.valid && i1.keyReference.kind === "DEREncodedKeyValue",
          i1.signatureError || i1.error || "");
    const i2 = wv.verifyMessageSignature(
        pqSigned.replace(">reader<", ">admin<"), {});
    check("I2 ...tampered is INVALID", !i2.valid);
  } catch (e) {
    check("I1 ML-DSA-65", false, e.stack);
  }

  // --- J: trust --------------------------------------------------------------
  const signerB64 = d.chosen.signerCertB64;
  const j1 = await wv.evaluateTrust(signerB64, { mode: "response",
                                                 trustResponseCert: true });
  check("J1 the response's certificate, ticked: trusted by choice",
        j1.trusted && /EXPLICIT CHOICE/.test(j1.reason));
  const j2 = await wv.evaluateTrust(signerB64, { mode: "response" });
  check("J2 ...not ticked: valid but untrusted", !j2.trusted);
  const j3 = await wv.evaluateTrust(signerB64, { mode: "ca",
      caPems: ki.readCertificates(root.pem + mid.pem) });
  check("J3 a CA chain that holds", j3.trusted, j3.reason + " | " +
        j3.lines.join(" | "));
  const j4 = await wv.evaluateTrust(signerB64, { mode: "ca",
      caPems: [otherRoot.pem] });
  check("J4 an unrelated CA: untrusted", !j4.trusted, j4.reason);
  const badB64 = leafUnderNotCa.pem.replace(/-----[^-]+-----/g, "")
    .replace(/\s+/g, "");
  const j5 = await wv.evaluateTrust(badB64, { mode: "ca",
      caPems: [notCa.pem, root.pem] });
  check("J5 an issuer that is not a CA: untrusted, and said why",
        !j5.trusted && j5.lines.some(function (l) {
          return /NOT A CA/.test(l);
        }), j5.lines.join(" | "));
  const j6 = await wv.evaluateTrust(signerB64, { mode: "ca",
      caPems: [mid.pem] });
  check("J6 an intermediate alone is an anchor", j6.trusted, j6.reason);
  const j7 = await wv.evaluateTrust(signerB64, { mode: "ca",
      caPems: [leaf.pem] });
  check("J7 the signer itself pinned", j7.trusted && /itself/.test(j7.reason));
  const j8 = await wv.evaluateTrust(signerB64, { mode: "ca",
      caPems: [root.pem] });
  check("J8 a missing intermediate is named", !j8.trusted &&
        /Test Issuing CA/.test(j8.reason), j8.reason);

  // --- K: the Timestamp ------------------------------------------------------
  check("K1 a fresh Timestamp is current", d.chosen.timestamp &&
        d.chosen.timestamp.current === true, d.chosen.timestamp &&
        d.chosen.timestamp.reason);
  const old = sign(envelope(assertion, new Date(Date.now() - 3600 * 1000),
                            new Date(Date.now() - 3300 * 1000)),
                   pkcs8, leaf.pem);
  const k2 = wv.verifyMessageSignature(old, {});
  check("K2 an expired Timestamp: signature valid, Timestamp EXPIRED",
        k2.valid && k2.timestamp.current === false &&
        /EXPIRED/.test(k2.timestamp.reason), k2.timestamp.reason);

  // --- L: post-quantum keys WITH certificates, as iya-sts holds them ---------
  // RFC 9881 (ML-DSA) and RFC 9909 (SLH-DSA) certificates: what iya-sts puts
  // in an assertion's X509Data and registers as a service provider's signing
  // certificate. Signing with one puts it in the signature; verifying one
  // needs the verifier wss_verify.signatureOptions() builds from it.
  const pqAssertion = '<saml:Assertion ' +
      'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_pq1" ' +
      'Version="2.0" IssueInstant="2026-12-10T00:00:00Z">' +
      '<saml:Issuer>https://sts.example/</saml:Issuer>' +
      '<saml:Subject><saml:NameID>reader</saml:NameID></saml:Subject>' +
      '</saml:Assertion>';
  for (const alg of ["ML-DSA-65", "SLH-DSA-SHA2-128f"]) {
    try {
      const spec = xd.SIG_METHODS[xd.XMLDSIG_MORE_2026 + alg.toLowerCase()];
      const g = await pqKeys.generateWithCertificate(spec, x509,
                                                     "CN=pq " + alg);
      check("L1 " + alg + ": a PKCS#8 key and a certificate",
            /BEGIN PRIVATE KEY/.test(g.privatePem) &&
            /BEGIN CERTIFICATE/.test(g.certPem));
      const opts = pqKeys.signingOptions(spec, g.privatePem, g.certPem,
                                         xdPqc.signerFor);
      check("L2 " + alg + ": signs with the certificate",
            !!opts.certPem && !opts.keyInfoXml);
      const signed = xd.signEnveloped(pqAssertion, Object.assign({
        sigAlg: spec.uri || xd.XMLDSIG_MORE_2026 + alg.toLowerCase()
      }, opts));
      check("L3 " + alg + ": X509Data, no DEREncodedKeyValue",
            /X509Certificate/.test(signed) &&
            !/DEREncodedKeyValue/.test(signed));
      const bare = xd.verifyXmlSignature(signed);
      check("L4 " + alg + ": xmldsig.js alone cannot verify it", !bare.valid);
      const v = xd.verifyXmlSignature(signed, wv.signatureOptions(signed));
      check("L5 " + alg + ": VALID with signatureOptions()", v.valid,
            v.error || v.signatureError || "");
      const tampered = signed.replace(">reader<", ">admin<");
      const vt = xd.verifyXmlSignature(tampered,
                                       wv.signatureOptions(tampered));
      check("L6 " + alg + ": tampered is INVALID", !vt.valid);
      const other = await pqKeys.generateWithCertificate(spec, x509,
                                                         "CN=other");
      const vo = xd.verifyXmlSignature(signed,
          wv.signatureOptions(signed, other.certPem));
      check("L7 " + alg + ": another certificate does not verify it",
            !vo.valid);
      const vtr = xd.verifyXmlSignatureTrusted(signed,
          [other.certPem, g.certPem], function (pem) {
            return wv.signatureOptions(signed, pem || undefined);
          });
      check("L8 " + alg + ": the trusted list finds the right certificate",
            vtr.valid && vtr.trusted && vtr.trustedIndex === 1,
            vtr.error || "");
      let mismatch = "";
      try {
        pqKeys.signingMaterial(g.privatePem, other.certPem, spec);
      } catch (e) {
        mismatch = e.message;
      }
      check("L9 " + alg + ": a key and someone else's certificate refused",
            /not one/.test(mismatch), mismatch);
      const ws = xd.signWsSecurity(plain, Object.assign({
        sigAlg: xd.XMLDSIG_MORE_2026 + alg.toLowerCase(),
        signTimestamp: true
      }, opts));
      check("L10 " + alg + ": WS-Security carries a BinarySecurityToken",
            /BinarySecurityToken/.test(ws) &&
            !/DEREncodedKeyValue/.test(ws));
      const wsv = wv.verifyMessageSignature(ws, {});
      check("L11 " + alg + ": the message signature is VALID",
            wsv.valid && /BinarySecurityToken/.test(wsv.keyReference.detail +
            " " + wsv.keyReference.kind), (wsv.signatureError || "") + " " +
            JSON.stringify(wsv.keyReference));
    } catch (e) {
      check("L " + alg, false, e.stack);
    }
  }
  try {
    const spec65 = xd.SIG_METHODS[xd.XMLDSIG_MORE_2026 + "ml-dsa-65"];
    const pair = pqc.generateAkpKeyPair("ML-DSA-65");
    const hex = function (b) {
      return Buffer.from(b).toString("hex");
    };
    const hexOpts = pqKeys.signingOptions(spec65, hex(pair.priv),
                                          hex(pair.pub), xdPqc.signerFor);
    check("L12 the older hex pair still sends a DEREncodedKeyValue",
          !hexOpts.certPem && /DEREncodedKeyValue/.test(hexOpts.keyInfoXml));
    const hexSigned = xd.signEnveloped(pqAssertion, Object.assign({
      sigAlg: xd.XMLDSIG_MORE_2026 + "ml-dsa-65" }, hexOpts));
    const hv = xd.verifyXmlSignature(hexSigned,
                                     wv.signatureOptions(hexSigned));
    check("L13 ...and verifies through signatureOptions()", hv.valid,
          hv.error || hv.signatureError || "");
    let wrong = "";
    try {
      pqKeys.signingMaterial(hex(pair.priv), hex(pair.pub),
          xd.SIG_METHODS[xd.XMLDSIG_MORE_2026 + "ml-dsa-44"]);
    } catch (e) {
      wrong = e.message;
    }
    check("L14 a key for another parameter set is refused by name",
          /ML-DSA-44/.test(wrong) || /length|bytes/.test(wrong), wrong);
  } catch (e) {
    check("L12 hex", false, e.stack);
  }
  const rsaOpts = wv.signatureOptions(sign(plain, pkcs8, leaf.pem));
  check("L15 an RSA document needs no verifier", !rsaOpts.verifier);

  // --- M: ML-KEM XML Encryption, in iya-sts's wire form ----------------------
  // iya-sts (#2601, common/crypto.js encryptElement) writes, for an ML-KEM
  // recipient: EncryptedKey method 2026/08/xmldsig-more#ml-kem-768, HKDF
  // (2021/04/xmldsig-more#hkdf) with PRF HMAC-SHA-256, no salt, Info
  // "<kem uri>|<cipher uri>", KeyLength the cipher's key, the recipient as
  // ds:X509Data of its RFC 9935 certificate, content AES-256-GCM. M2 builds
  // exactly that by hand with node's crypto — an independent writer — and
  // the debugger's decryption must open it.
  try {
    const caPair = await pqx.generateKeyPair("ML-DSA-65");
    const caPriv = pqx.privatePem("ML-DSA-65", caPair.priv);
    const caCert = await x509.selfSignedCertPem({ subject: "CN=kem ca",
        publicPem: pqx.publicPem("ML-DSA-65", caPair.pub),
        privatePem: caPriv, signatureAlg: "ml-dsa-65",
        profile: "issuing-ca" });
    const kemPair = await pqx.generateKeyPair("ML-KEM-768");
    const kemCert = (await x509.issueCertificate({
      subject: "CN=ws-trust recipient",
      subjectPublicKey: pqx.publicPem("ML-KEM-768", kemPair.pub),
      issuer: { certificatePem: caCert, privateKeyPem: caPriv,
                keyAlg: "ml-dsa-65" },
      issuerPrivateKey: caPriv,
      signatureAlg: "ml-dsa-65",
      notBefore: new Date(Date.UTC(2020, 0, 1)),
      notAfter: new Date(Date.UTC(2035, 0, 1)),
      extensions: x509.defaultExtensions("key-encipherment")
    })).pem;
    const kemKeyPem = pqx.privatePem("ML-KEM-768", kemPair.priv);
    const rec = pqKeys.readKemRecipient(kemCert);
    check("M1 an RFC 9935 certificate is an ML-KEM-768 recipient",
          rec && rec.alg === "ML-KEM-768" && rec.pub.length === 1184);
    check("M1b an ML-DSA certificate is not one",
          pqKeys.readKemRecipient(caCert) === null);

    const KEM = xd.XMLDSIG_MORE_2026 + "ml-kem-768";
    const GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
    const enc = pqx.KEM_SIZES["ML-KEM-768"].prim.encapsulate(rec.pub);
    const cek = Buffer.from(crypto.hkdfSync("sha256",
        Buffer.from(enc.sharedSecret), Buffer.alloc(0),
        Buffer.from(KEM + "|" + GCM, "utf8"), 32));
    const iv = crypto.randomBytes(12);
    const gcm = crypto.createCipheriv("aes-256-gcm", cek, iv);
    const body = Buffer.concat([gcm.update(Buffer.from(pqAssertion, "utf8")),
                                gcm.final(), gcm.getAuthTag()]);
    const certB64 = kemCert.replace(/-----[^-]+-----|\s/g, "");
    const stsForm = '<xenc:EncryptedData ' +
      'xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" ' +
      'Type="http://www.w3.org/2001/04/xmlenc#Element">' +
      '<xenc:EncryptionMethod Algorithm="' + GCM + '"/>' +
      '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' +
      '<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="' + KEM + '">' +
      '<xenc11:KeyDerivationMethod ' +
      'xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" ' +
      'Algorithm="http://www.w3.org/2021/04/xmldsig-more#hkdf">' +
      '<dsig-more:HKDFParams ' +
      'xmlns:dsig-more="http://www.w3.org/2021/04/xmldsig-more#">' +
      '<dsig-more:PRF Algorithm="http://www.w3.org/2001/04/xmldsig-more#' +
      'hmac-sha256"/>' +
      '<dsig-more:Info>' + Buffer.from(KEM + "|" + GCM).toString("base64") +
      '</dsig-more:Info><dsig-more:KeyLength>32</dsig-more:KeyLength>' +
      '</dsig-more:HKDFParams></xenc11:KeyDerivationMethod>' +
      '</xenc:EncryptionMethod><ds:KeyInfo><ds:X509Data><ds:X509Certificate>' +
      certB64 + '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>' +
      '<xenc:CipherData><xenc:CipherValue>' +
      Buffer.from(enc.cipherText).toString("base64") +
      '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>' +
      '<xenc:CipherData><xenc:CipherValue>' +
      Buffer.concat([iv, body]).toString("base64") +
      '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>';
    const dec = pqKeys.kemDecryptionOptions(kemKeyPem, xdPqc.kemFor);
    check("M2a an ML-KEM PKCS#8 (seed) is a decryption key",
          dec && dec.alg === "ML-KEM-768" && dec.kemPrivateKey.length === 2400);
    let opened = "";
    try {
      opened = xd.decryptXml(stsForm, { kem: dec.kem,
                                        kemPrivateKey: dec.kemPrivateKey });
    } catch (e) {
      opened = "ERROR " + e.message;
    }
    check("M2 iya-sts's form, written independently, opens",
          /<saml:NameID>reader</.test(opened), opened.slice(0, 200));

    const encOpts = pqKeys.kemEncryptionOptions(kemCert, xdPqc.kemFor);
    const ours = xd.encryptXml(pqAssertion, {
      dataAlg: GCM, keyAlg: encOpts.keyAlg, kem: encOpts.kem,
      kemPublicKey: encOpts.kemPublicKey,
      type: "http://www.w3.org/2001/04/xmlenc#Element" });
    check("M3 the debugger encrypts with the same method, HKDF and Info",
          ours.indexOf('Algorithm="' + KEM + '"') > 0 &&
          ours.indexOf("2021/04/xmldsig-more#hkdf") > 0 &&
          ours.indexOf(Buffer.from(KEM + "|" + GCM).toString("base64")) > 0);
    const back = xd.decryptXml(ours, { kem: dec.kem,
                                       kemPrivateKey: dec.kemPrivateKey });
    check("M4 ...and round trips", /<saml:NameID>reader</.test(back));
    const other = await pqx.generateKeyPair("ML-KEM-768");
    const wrong = pqKeys.kemDecryptionOptions(
        pqx.privatePem("ML-KEM-768", other.priv), xdPqc.kemFor);
    let refused = "";
    try {
      xd.decryptXml(stsForm, { kem: wrong.kem,
                               kemPrivateKey: wrong.kemPrivateKey });
    } catch (e) {
      refused = e.message;
    }
    check("M5 the wrong ML-KEM key does not open it", refused !== "",
          refused);
    check("M6 an RSA key is not an ML-KEM key",
          pqKeys.kemDecryptionOptions(pkcs8, xdPqc.kemFor) === null);
  } catch (e) {
    check("M ML-KEM", false, e.stack);
  }

  // --- N: SHA-3 Reference digests (RFC 6931 2.1.5), which iya-sts writes --
  ["sha3-256", "sha3-384", "sha3-512"].forEach(function (h) {
    try {
      const uri = "http://www.w3.org/2007/05/xmldsig-more#" + h;
      const signed = xd.signEnveloped(pqAssertion, { privateKeyPem: pkcs8,
          certPem: makeCert("sha3 signer", rsa.publicKey, null,
                            { privateKey: rsa.privateKey }).pem,
          sigAlg: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
          digestUri: uri, refUri: "#_pq1" });
      check("N " + h + " is the Reference's DigestMethod",
            signed.indexOf('DigestMethod Algorithm="' + uri + '"') > 0);
      const v = xd.verifyXmlSignature(signed);
      check("N " + h + " verifies", v.valid === true, v.error || "");
      const tampered = signed.replace(">reader<", ">writer<");
      const t = xd.verifyXmlSignature(tampered);
      check("N " + h + " tampered is INVALID", t.valid === false);
    } catch (e) {
      check("N " + h, false, e.stack);
    }
  });

  log.info("wstrust_response_security: " + pass + " passed, " + fail +
           " failed");
  log.debug("Leaving main().");
  return fail;
}

main().then(function (failed) {
  process.exit(failed ? 1 : 0);
}, function (e) {
  log.error("wstrust_response_security: " + (e && e.stack || e));
  process.exit(1);
});
