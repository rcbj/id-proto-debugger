// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: xmlsec_interop.js
//
// XML Signature & XML Encryption interoperability test for the WS-Trust
// workflow's in-browser crypto (common/xmldsig.js). Unlike the other tests
// in this directory it drives NO browser — it exercises the frontend crypto
// module directly in Node and validates its output against independent,
// official libraries:
//   * xml-crypto      — verifies the WS-Security XML digital signature.
//   * xml-encryption  — decrypts the W3C XML-Encryption output and checks the
//                       plaintext round-trips.
// It also round-trips the reusable encrypt AND decrypt logic
// (encryptXml -> decryptXml) that the response pages use to decrypt an
// EncryptedAssertion / message-level EncryptedData, and covers the enveloped
// assertion signatures the SAML Assertion Tool page produces for all three SAML
// versions (each of which places the <ds:Signature> differently).
//
// This proves the exclusive-C14N + RSA-SHA* signing and the xmlenc data/key
// encryption produce standards-compliant output a third party accepts. It is
// wired into tests/run-report.js like any other job (run-report spawns it with
// a --url argument, which this script ignores).
//
// The module under test (common/xmldsig.js) uses the browser globals
// DOMParser/XMLSerializer, provided here by @xmldom/xmldom, and window.crypto,
// provided by Node's webcrypto.

const fs = require("fs");
const path = require("path");

const bunyan = require("bunyan");
// The level is read through a guard because this script is run BOTH ways: by
// run-report.js, which sets CONFIG_FILE, and directly from a checkout, where it
// is unset. A bare require(process.env.CONFIG_FILE) throws in the second case,
// and a test that cannot start is worse than one that logs at the default
// level.
const log = bunyan.createLogger({
  name: "xmlsec_interop",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).LOG_LEVEL || "info";
    } catch (e) {
      // No CONFIG_FILE, or it does not resolve from here. Falling back to info
      // loses only the configured verbosity.
      return "info";
    }
  })()
});
log.info("Log initialized. logLevel=" + log.level());

// Browser globals the module expects.
const xmldom = require("@xmldom/xmldom");
global.DOMParser = xmldom.DOMParser;
global.XMLSerializer = xmldom.XMLSerializer;
const { webcrypto } = require("crypto");
if (!global.window) global.window = {};
if (!global.window.crypto) global.window.crypto = webcrypto;

// Locate the frontend crypto module. In the tests container it is copied next
// to this script (tests/Dockerfile); from a repo checkout it lives in
// client/src. requireSharedModule also makes the tests' own dependencies
// resolvable for it — see module_paths.js.
const { requireSharedModule } = require("./module_paths.js");
const xd = requireSharedModule([
  path.join(__dirname, "xmldsig.js"),
  path.join(__dirname, "..", "common", "xmldsig.js"),
], "common/xmldsig.js");
// An RSA pair with a bare self-signed certificate, synchronously: what
// xmldsig.js's generateKeyPair() was before the debugger stopped
// minting certificates there (see tests/xml_test_keypair.js).
const xmlKeys = require("./xml_test_keypair");

const { SignedXml } = require("xml-crypto");
const xmlenc = require("xml-encryption");

let pass = 0, fail = 0;
function check(name, ok, detail) {
  log.debug("Entering check().");
  if (ok) { pass++; log.info("  PASS  " + name); }
  else { fail++; log.info("  FAIL  " + name + (detail ? "  -> " +
        detail : "")); }
  log.debug("Leaving check().");
}

// Namespaces / algorithm URIs.
const DSIG_NS = "http://www.w3.org/2000/09/xmldsig#";
const XENC = "http://www.w3.org/2001/04/xmlenc#";
const XENC11 = "http://www.w3.org/2009/xmlenc11#";
const SHA1 = DSIG_NS + "sha1";

// One signing key pair reused across the checks.
const kp = xmlKeys.generateKeyPair(2048, "xmlsec-interop-client");

// --- 1) WS-Security signature -> verified by xml-crypto ---------------------
function buildSoap() {
  log.debug("Entering buildSoap().");
  log.debug("Leaving buildSoap().");
  return '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"' +
    ' xmlns:wsa="http://www.w3.org/2005/08/addressing"' +
    ' xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">' +
    '<soap:Header>' +
    '<wsa:Action>http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue</wsa:Action>' +
    '<wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"' +
    ' xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">' +
    '<wsu:Timestamp wsu:Id="_timestamp"><wsu:Created>2026-01-01T00:00:00Z</wsu:Created><wsu:Expires>2026-01-01T00:05:00Z</wsu:Expires></wsu:Timestamp>' +
    '<wsse:UsernameToken wsu:Id="_ut"><wsse:Username>wstrust</wsse:Username>' +
    '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">wstrust</wsse:Password></wsse:UsernameToken>' +
    '</wsse:Security>' +
    '</soap:Header>' +
    '<soap:Body wsu:Id="_body">' +
    '<wst:RequestSecurityToken ' +
        'xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512"' +
    ' xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy" ' +
        'xmlns:wsa="http://www.w3.org/2005/08/addressing">' +
    '<wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>' +
    '<wst:TokenType>http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLV2.0</wst:TokenType>' +
    '<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>urn:rp</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>' +
    '</wst:RequestSecurityToken>' +
    '</soap:Body></soap:Envelope>';
}

function verifyWithXmlCrypto(signedXml, certPem, idAttributes) {
  log.debug("Entering verifyWithXmlCrypto().");
  const doc = new DOMParser().parseFromString(signedXml, "text/xml");
  const sigNodes = doc.getElementsByTagNameNS(DSIG_NS, "Signature");
  if (!sigNodes.length) {
    log.debug("Leaving verifyWithXmlCrypto().");
    return { ok: false, detail: "no <Signature> found" };
  }
  const sig = new SignedXml();
  sig.publicCert = certPem;
  // xml-crypto resolves Reference URIs through a fixed list of ID attribute
  // names; a caller can extend it (SAML 1.1 names its xs:ID "AssertionID").
  if (idAttributes) sig.idAttributes = sig.idAttributes.concat(idAttributes);
  sig.loadSignature(sigNodes[0]);
  let ok = false, detail = "";
  try {
    ok = sig.checkSignature(signedXml);
  } catch (e) {
    detail = e.message;
    ok = false;
  }
  if (!ok && !detail && sig.validationErrors) detail =
      JSON.stringify(sig.validationErrors);
  log.debug("Leaving verifyWithXmlCrypto().");
  return { ok, detail };
}

function signatureTests() {
  log.debug("Entering signatureTests().");
  log.info("== WS-Security signature (verified by xml-crypto) ==");
  // RSA-SHA384 is offered in the UI but omitted here: xml-crypto's default hash
  // registry has no SHA-384 digest, so it cannot verify that (correct,
  // standard) URI — an xml-crypto coverage gap, not an output defect.
  const algs = [
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
  ];
  for (const alg of algs) {
    const short = alg.split("#").pop();
    const signed = xd.signWsSecurity(buildSoap(), {
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem, sigAlg: alg,
          signTimestamp: true,
    });
    const r = verifyWithXmlCrypto(signed, kp.certPem);
    check("sign Body+Timestamp (" + short + ") verifies", r.ok, r.detail);

    // Negative control: tampering with the signed Body must fail verification.
    const tampered = signed.replace("urn:rp", "urn:rp-EVIL");
    const rt = verifyWithXmlCrypto(tampered, kp.certPem);
    check("tampered Body (" + short + ") is REJECTED", rt.ok === false,
          "unexpectedly verified");
  }
  // signHeaders: every header block but wsse:Security is a reference too,
  // by a wsu:Id given to it (an STS whose signing map names the Header).
  const withHeaders = xd.signWsSecurity(buildSoap(), {
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem,
    sigAlg: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        signTimestamp: true, signHeaders: true,
  });
  const actionId = /<wsa:Action[^>]*wsu:Id="([^"]+)"/.exec(withHeaders);
  check("signHeaders gives wsa:Action a wsu:Id", !!actionId,
        withHeaders.slice(0, 400));
  check("and SignedInfo references it",
        !!(actionId && withHeaders.indexOf('URI="#' + actionId[1] + '"') > 0),
        "no reference to the Action");
  check("but never the wsse:Security header itself",
        !/<wsse:Security[^>]*wsu:Id=/.test(withHeaders), "Security got an Id");
  const rh = verifyWithXmlCrypto(withHeaders, kp.certPem);
  check("sign Body+Timestamp+headers (rsa-sha256) verifies", rh.ok,
        rh.detail);
  const headerTampered = withHeaders.replace("RST/Issue", "RST/Cancel");
  const rht = verifyWithXmlCrypto(headerTampered, kp.certPem);
  check("tampered wsa:Action is REJECTED", rht.ok === false,
        "unexpectedly verified");

  // Body-only (no timestamp) also verifies.
  const bodyOnly = xd.signWsSecurity(buildSoap(), {
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem,
    sigAlg: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        signTimestamp: false,
  });
  const rb = verifyWithXmlCrypto(bodyOnly, kp.certPem);
  check("sign Body-only (rsa-sha256) verifies", rb.ok, rb.detail);

  // HOW THE CERTIFICATE IS NAMED. Since 2026-11-12 the default is the X.509
  // Token Profile 1.1 shape — a #X509v3 BinarySecurityToken in the Security
  // header and a KeyInfo SecurityTokenReference to it — because iya-sts
  // refuses the bare X509Data KeyInfo this used to send, and so do Apache CXF
  // and WCF. xml-crypto above is handed the certificate, so it cannot see
  // this; checked here on the text.
  const token = new RegExp('<wsse:BinarySecurityToken[^>]*wsu:Id="([^"]+)"' +
      '[^>]*ValueType="[^"]*#X509v3"').exec(bodyOnly);
  const reference = new RegExp('<wsse:SecurityTokenReference[^>]*>' +
      '<wsse:Reference URI="#([^"]+)"').exec(bodyOnly);
  check("the certificate travels as an X509v3 BinarySecurityToken",
        !!token, bodyOnly.slice(0, 300));
  check("KeyInfo references THAT token by its wsu:Id",
        !!(token && reference && token[1] === reference[1]),
        "token " + (token && token[1]) + ", reference " +
        (reference && reference[1]));
  check("and KeyInfo no longer carries the certificate inline",
        !/<ds:KeyInfo><ds:X509Data>/.test(bodyOnly), "X509Data still there");
  const legacy = xd.signWsSecurity(buildSoap(), {
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem,
    sigAlg: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    keyReference: "x509data"
  });
  var retiredBoth = false;
  try {
    xd.signWsSecurity(buildSoap(), {
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem,
      sigAlg: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
      keyReference: "both"
    });
  } catch (e) {
    log.debug("Caught in signatureTests(): " + ((e && e.message) || e));
    retiredBoth = /retired/.test(String(e && e.message));
  }
  check("keyReference: 'both' is retired", retiredBoth,
        "signWsSecurity accepted both");
  check("keyReference: 'x509data' still produces the inline shape",
        /<ds:KeyInfo><ds:X509Data>/.test(legacy) &&
        !/BinarySecurityToken/.test(legacy), legacy.slice(0, 300));
  log.debug("Leaving signatureTests().");
}

// --- 2) XML-Encryption -> decrypted by xml-encryption -----------------------
const PLAINTEXT = '<wst:RequestSecurityToken ' +
    'xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512">' +
  '<wst:RequestType>Issue</wst:RequestType><secret>hunter2 &amp; friends &lt;x&gt;</secret></wst:RequestSecurityToken>';

function decryptWithXmlEnc(encXml, privPem) {
  log.debug("Entering decryptWithXmlEnc().");
  log.debug("Leaving decryptWithXmlEnc().");
  return new Promise(function (resolve) {
    // disallowDecryptionWithInsecureAlgorithm:false lets the reference lib
    // decrypt the CBC/3DES combinations it would otherwise refuse on policy
    // grounds — we validate correctness of our output, not endorse the
    // algorithm.
    xmlenc.decrypt(encXml, { key: privPem,
                   disallowDecryptionWithInsecureAlgorithm: false },
                   function (err, res) {
      resolve({ err, res });
    });
  });
}

async function encryptionTests() {
  log.debug("Entering encryptionTests().");
  log.info("== XML-Encryption (decrypted by xml-encryption) ==");
  // GCM data-encryption is defined in xmlenc11; CBC/3DES in xmlenc 1.0. RSA key
  // transport uses RSA-OAEP-MGF1P (SHA-1) — the interoperable modern default.
  // (RSA-1_5 is intentionally not exercised here: Node/OpenSSL 3 no longer
  // permits RSA_PKCS1_PADDING private decryption, so the reference lib cannot
  // decrypt it; it remains a labeled legacy option in the UI.)
  const cases = [
    { name: "AES-256-GCM + RSA-OAEP-MGF1P", dataAlg: XENC11 + "aes256-gcm",
     keyAlg: XENC + "rsa-oaep-mgf1p" },
    { name: "AES-128-GCM + RSA-OAEP-MGF1P", dataAlg: XENC11 + "aes128-gcm",
     keyAlg: XENC + "rsa-oaep-mgf1p" },
    { name: "AES-256-CBC + RSA-OAEP-MGF1P", dataAlg: XENC + "aes256-cbc",
     keyAlg: XENC + "rsa-oaep-mgf1p" },
    { name: "AES-128-CBC + RSA-OAEP-MGF1P", dataAlg: XENC + "aes128-cbc",
     keyAlg: XENC + "rsa-oaep-mgf1p" },
    { name: "Triple-DES-CBC + RSA-OAEP-MGF1P", dataAlg: XENC + "tripledes-cbc",
     keyAlg: XENC + "rsa-oaep-mgf1p" },
  ];
  for (const c of cases) {
    let encXml;
    try {
      encXml = xd.encryptXml(PLAINTEXT, {
        certPem: kp.certPem, dataAlg: c.dataAlg, keyAlg: c.keyAlg,
        type: XENC + "Element", c14nMode: "none", digest: SHA1, mgf: XENC11 +
            "mgf1sha1",
      });
    } catch (e) {
      check(c.name + " (encrypt)", false, e.message);
      continue;
    }
    const { err, res } = await decryptWithXmlEnc(encXml, kp.privateKeyPem);
    if (err) { check(c.name, false, "decrypt error: " +
        err.message); continue; }
    check(c.name + " round-trips", res === PLAINTEXT, 'decrypted="' +
          String(res).slice(0, 80) + '"');
  }
  log.debug("Leaving encryptionTests().");
}

// --- 3) XML-Encryption round-trip: encryptXml -> decryptXml -----------------
// Exercises the reusable encrypt AND decrypt logic (common/xmldsig.js) that
// the response pages use to decrypt an EncryptedAssertion / message-level
// EncryptedData. Unlike section 2 this uses our own decryptor (node-forge), so
// it also covers RSA-1_5 (which Node/OpenSSL 3 refuses to privately decrypt)
// and the <saml:EncryptedAssertion> wrapper, plus a wrong-key negative control.
function decryptRoundTripTests() {
  log.debug("Entering decryptRoundTripTests().");
  log.info("== XML-Encryption round-trip (encryptXml -> decryptXml) ==");
  const other = xmlKeys.generateKeyPair(2048, "xmlsec-interop-other");
  const cases = [
    { name: "AES-256-GCM + RSA-OAEP (SHA-256/MGF1-SHA-256)", dataAlg: XENC11 +
     "aes256-gcm", keyAlg: XENC11 + "rsa-oaep", digest: XENC + "sha256",
     mgf: XENC11 + "mgf1sha256" },
    { name: "AES-128-GCM + RSA-OAEP-MGF1P (SHA-1)", dataAlg: XENC11 +
     "aes128-gcm", keyAlg: XENC + "rsa-oaep-mgf1p", digest: SHA1, mgf: XENC11 +
     "mgf1sha1" },
    { name: "AES-256-CBC + RSA-OAEP-MGF1P (SHA-1)", dataAlg: XENC +
     "aes256-cbc", keyAlg: XENC + "rsa-oaep-mgf1p", digest: SHA1, mgf: XENC11 +
     "mgf1sha1" },
    { name: "Triple-DES-CBC + RSA-1_5", dataAlg: XENC + "tripledes-cbc",
     keyAlg: XENC + "rsa-1_5", digest: SHA1, mgf: XENC11 + "mgf1sha1" },
  ];
  for (const c of cases) {
    let enc, dec;
    try {
      enc = xd.encryptXml(PLAINTEXT, {
        certPem: kp.certPem, dataAlg: c.dataAlg, keyAlg: c.keyAlg,
        type: XENC + "Element", c14nMode: "none", digest: c.digest, mgf: c.mgf,
      });
    } catch (e) {
      check(c.name + " (encrypt)", false, e.message);
      continue;
    }
    try {
      dec = xd.decryptXml(enc, { privateKeyPem: kp.privateKeyPem });
    } catch (e) {
      check(c.name, false, "decrypt error: " + e.message);
      continue;
    }
    check(c.name + " round-trips", dec === PLAINTEXT, 'decrypted="' +
          String(dec).slice(0, 80) + '"');
  }

  // <saml:EncryptedAssertion> wrapper (the shape SAML / WS-Trust responses
  // use).
  const encA = xd.encryptXml(PLAINTEXT, {
    certPem: kp.certPem, dataAlg: XENC11 + "aes256-gcm", keyAlg: XENC +
        "rsa-oaep-mgf1p",
    type: XENC + "Element", c14nMode: "none", digest: SHA1, mgf: XENC11 +
        "mgf1sha1",
  });
  const wrapped = '<saml:EncryptedAssertion ' +
      'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">' + encA +
      '</saml:EncryptedAssertion>';
  let decW;
  try {
    decW = xd.decryptXml(wrapped, { privateKeyPem: kp.privateKeyPem });
  } catch (e) {
    decW = "ERR:" + e.message;
  }
  check("EncryptedAssertion wrapper decrypts", decW === PLAINTEXT,
        String(decW).slice(0, 80));

  // Negative control: the wrong private key MUST fail to decrypt.
  let threw = false;
  try {
    xd.decryptXml(encA, { privateKeyPem: other.privateKeyPem });
  } catch (e) {
    threw = true;
  }
  check("negative control: wrong private key is REJECTED", threw,
        "decrypted with the wrong key");

  // WS-Security 1.1 section 9, the shape iya-sts writes on an encrypted
  // response: the EncryptedKey leaves the EncryptedData for wsse:Security,
  // with a ReferenceList, and KeyInfo becomes a SecurityTokenReference.
  let headerPlain = "";
  try {
    headerPlain = xd.decryptXml(securityHeaderKey(encA), {
      privateKeyPem: kp.privateKeyPem
    });
  } catch (e) {
    log.debug("Caught in decryptRoundTripTests(): " +
              ((e && e.message) || e));
    headerPlain = "ERR:" + e.message;
  }
  check("EncryptedKey in wsse:Security decrypts",
        headerPlain === PLAINTEXT, String(headerPlain).slice(0, 80));
  log.debug("Leaving decryptRoundTripTests().");
}

// Move enc's EncryptedKey into a SOAP security header and point the
// EncryptedData at it. enc is one EncryptedData element.
function securityHeaderKey(enc) {
  log.debug("Entering securityHeaderKey().");
  const WSSE = "http://docs.oasis-open.org/wss/2004/01/" +
      "oasis-200401-wss-wssecurity-secext-1.0.xsd";
  const SOAP = "http://schemas.xmlsoap.org/soap/envelope/";
  const doc = new DOMParser().parseFromString(enc, "application/xml");
  const data = doc.documentElement;
  data.setAttribute("Id", "iya-ed-1");
  const infos = data.getElementsByTagNameNS(DSIG_NS, "KeyInfo");
  const keyInfo = infos[0];
  const key = keyInfo.getElementsByTagNameNS(XENC, "EncryptedKey")[0];
  keyInfo.removeChild(key);
  key.setAttribute("Id", "iya-ek-1");
  const list = doc.createElementNS(XENC, "xenc:ReferenceList");
  const dataRef = doc.createElementNS(XENC, "xenc:DataReference");
  dataRef.setAttribute("URI", "#iya-ed-1");
  list.appendChild(dataRef);
  key.appendChild(list);
  while (keyInfo.firstChild) {
    keyInfo.removeChild(keyInfo.firstChild);
  }
  const str = doc.createElementNS(WSSE, "wsse:SecurityTokenReference");
  const points = doc.createElementNS(WSSE, "wsse:Reference");
  points.setAttribute("URI", "#iya-ek-1");
  str.appendChild(points);
  keyInfo.appendChild(str);
  const env = new DOMParser().parseFromString(
    '<soap:Envelope xmlns:soap="' + SOAP + '"><soap:Header>' +
    '<wsse:Security xmlns:wsse="' + WSSE + '"></wsse:Security>' +
    '</soap:Header><soap:Body></soap:Body></soap:Envelope>',
    "application/xml");
  const security = env.getElementsByTagNameNS(WSSE, "Security")[0];
  const body = env.getElementsByTagNameNS(SOAP, "Body")[0];
  security.appendChild(env.importNode(key, true));
  body.appendChild(env.importNode(data, true));
  log.debug("Leaving securityHeaderKey().");
  return new XMLSerializer().serializeToString(env);
}

// --- 4) Enveloped assertion signatures (SAML Assertion Tool) ----------------
// xd.signEnveloped() is the shared primitive behind saml_tools.html. The three
// SAML versions disagree about where the <ds:Signature> goes and what the
// Reference points at, so each variant is signed and then verified twice: by
// xml-crypto (independent) and by our own verifyXmlSignature (used by the
// page's "Validate a Signature" box). The assertions below mirror what the page
// emits, including xsi:type-ed attribute values — the classic exclusive-C14N
// trap, since the "xs" prefix is declared on the root but never visibly
// utilized.
const SAML2_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAML1_NS = "urn:oasis:names:tc:SAML:1.0:assertion";
const XS_NS = "http://www.w3.org/2001/XMLSchema";
const XSI_NS = "http://www.w3.org/2001/XMLSchema-instance";

function assertion20(id) {
  log.debug("Entering assertion20().");
  log.debug("Leaving assertion20().");
  return '<saml:Assertion xmlns:saml="' + SAML2_NS + '" xmlns:xs="' + XS_NS +
      '" xmlns:xsi="' + XSI_NS + '"' +
    ' ID="' + id + '" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">\n' +
    '  <saml:Issuer>http://localhost:3000</saml:Issuer>\n' +
    '  <saml:Subject>\n' +
    '    <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">testuser@example.com</saml:NameID>\n' +
    '    <saml:SubjectConfirmation ' +
        'Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">\n' +
    '      <saml:SubjectConfirmationData NotOnOrAfter="2026-01-01T00:05:00Z" ' +
        'Recipient="http://localhost:4000/samlacs"/>\n' +
    '    </saml:SubjectConfirmation>\n' +
    '  </saml:Subject>\n' +
    '  <saml:Conditions NotBefore="2025-12-31T23:59:00Z" ' +
        'NotOnOrAfter="2026-01-01T00:05:00Z">\n' +
    '    <saml:AudienceRestriction>\n' +
    '      <saml:Audience>http://localhost:3000/saml/sp</saml:Audience>\n' +
    '    </saml:AudienceRestriction>\n' +
    '  </saml:Conditions>\n' +
    '  <saml:AuthnStatement AuthnInstant="2026-01-01T00:00:00Z" ' +
        'SessionIndex="_sess1">\n' +
    '    <saml:AuthnContext>\n' +
    '      <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>\n' +
    '    </saml:AuthnContext>\n' +
    '  </saml:AuthnStatement>\n' +
    '  <saml:AttributeStatement>\n' +
    '    <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"' +
    ' NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri" ' +
        'FriendlyName="emailaddress">\n' +
    '      <saml:AttributeValue ' +
        'xsi:type="xs:string">testuser@example.com</saml:AttributeValue>\n' +
    '    </saml:Attribute>\n' +
    '  </saml:AttributeStatement>\n' +
    '</saml:Assertion>';
}

function assertion1x(id, minor) {
  log.debug("Entering assertion1x().");
  log.debug("Leaving assertion1x().");
  return '<saml:Assertion xmlns:saml="' + SAML1_NS + '" xmlns:xs="' + XS_NS +
      '" xmlns:xsi="' + XSI_NS + '"' +
    ' MajorVersion="1" MinorVersion="' + minor + '" AssertionID="' + id + '"' +
    ' Issuer="http://localhost:3000" IssueInstant="2026-01-01T00:00:00Z">\n' +
    '  <saml:Conditions NotBefore="2025-12-31T23:59:00Z" ' +
        'NotOnOrAfter="2026-01-01T00:05:00Z">\n' +
    '    <saml:AudienceRestrictionCondition>\n' +
    '      <saml:Audience>http://localhost:3000/saml/sp</saml:Audience>\n' +
    '    </saml:AudienceRestrictionCondition>\n' +
    '  </saml:Conditions>\n' +
    '  <saml:AuthenticationStatement ' +
        'AuthenticationMethod="urn:oasis:names:tc:SAML:1.0:am:password"' +
    ' AuthenticationInstant="2026-01-01T00:00:00Z">\n' +
    '    <saml:Subject>\n' +
    '      <saml:NameIdentifier Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">testuser@example.com</saml:NameIdentifier>\n' +
    '      <saml:SubjectConfirmation>\n' +
    '        <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer</saml:ConfirmationMethod>\n' +
    '      </saml:SubjectConfirmation>\n' +
    '    </saml:Subject>\n' +
    '  </saml:AuthenticationStatement>\n' +
    '  <saml:AttributeStatement>\n' +
    '    <saml:Subject>\n' +
    '      <saml:NameIdentifier Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">testuser@example.com</saml:NameIdentifier>\n' +
    '    </saml:Subject>\n' +
    '    <saml:Attribute AttributeName="emailaddress" ' +
        'AttributeNamespace="http://schemas.xmlsoap.org/claims/">\n' +
    '      <saml:AttributeValue ' +
        'xsi:type="xs:string">testuser@example.com</saml:AttributeValue>\n' +
    '    </saml:Attribute>\n' +
    '  </saml:AttributeStatement>\n' +
    '</saml:Assertion>';
}

// Direct-element children of the signed assertion, by local name — used to
// assert the <ds:Signature> landed where each version's schema requires.
function childElementNames(xml) {
  log.debug("Entering childElementNames().");
  const doc = new DOMParser().parseFromString(xml, "text/xml");
  const out = [];
  let c = doc.documentElement.firstChild;
  while (c) { if (c.nodeType === 1) out.push(c.localName); c = c.nextSibling; }
  log.debug("Leaving childElementNames().");
  return out;
}

function envelopedSignatureTests() {
  log.debug("Entering envelopedSignatureTests().");
  log.info("== Enveloped assertion signature (SAML Assertion Tool) ==");
  const id = "_a1b2c3d4e5f6";
  // SAML 1.1 references its assertion through AssertionID (an xs:ID as of 1.1),
  // which a generic verifier only resolves once told that attribute name.
  const cases = [
    { name: "SAML 2.0", xml: assertion20(id), refUri: "#" + id,
     placement: "after-issuer", lastChild: false },
    { name: "SAML 1.1", xml: assertion1x(id, "1"), refUri: "#" + id,
     placement: "last", lastChild: true, idAttrs: ["AssertionID"] },
    // SAML 1.0's AssertionID is not an xs:ID, so the whole-document reference
    // is the interoperable form.
    { name: "SAML 1.0", xml: assertion1x(id, "0"), refUri: "",
     placement: "last", lastChild: true },
  ];
  for (const c of cases) {
    let signed;
    try {
      signed = xd.signEnveloped(c.xml, {
        privateKeyPem: kp.privateKeyPem, certPem: kp.certPem,
        sigAlg: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        refUri: c.refUri, placement: c.placement,
      });
    } catch (e) {
      check(c.name + " (sign)", false, e.message);
      continue;
    }

    const r = verifyWithXmlCrypto(signed, kp.certPem, c.idAttrs);
    check(c.name + " assertion verifies (xml-crypto)", r.ok, r.detail);

    const own = xd.verifyXmlSignature(signed);
    check(c.name + " assertion verifies (verifyXmlSignature)", own.valid,
      own.error || JSON.stringify(own.references));

    const kids = childElementNames(signed);
    if (c.lastChild) {
      check(c.name + " Signature is the last child", kids[kids.length -
            1] === "Signature", kids.join(","));
    } else {
      check(c.name + " Signature directly follows Issuer",
        kids[0] === "Issuer" && kids[1] === "Signature", kids.join(","));
    }

    // Negative control: tampering with a signed attribute value must fail.
    const tampered = signed.replace("testuser@example.com",
        "attacker@example.com");
    const rt = verifyWithXmlCrypto(tampered, kp.certPem, c.idAttrs);
    check(c.name + " tampered assertion is REJECTED (xml-crypto)",
          rt.ok === false, "unexpectedly verified");
    const ot = xd.verifyXmlSignature(tampered);
    check(c.name + " tampered assertion is REJECTED (verifyXmlSignature)",
          ot.valid === false, "unexpectedly verified");
  }

  // Inclusive C14N is offered in the page's Canonicalization select.
  const inclusive = xd.signEnveloped(assertion20("_inclusive1"), {
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem,
    refUri: "#_inclusive1", placement: "after-issuer",
    c14nAlg: "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
  });
  const ri = verifyWithXmlCrypto(inclusive, kp.certPem);
  check("SAML 2.0 assertion with inclusive C14N verifies (xml-crypto)", ri.ok,
        ri.detail);

  // Sign-then-encrypt: the signed assertion survives an EncryptedAssertion
  // round-trip and still verifies afterwards.
  const signed20 = xd.signEnveloped(assertion20(id), {
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem, refUri: "#" + id,
        placement: "after-issuer",
  });
  const enc = xd.encryptXml(signed20, {
    certPem: kp.certPem, dataAlg: XENC11 + "aes256-gcm", keyAlg: XENC11 +
        "rsa-oaep",
    type: XENC + "Element", c14nMode: "none", digest: XENC + "sha256",
        mgf: XENC11 + "mgf1sha256",
  });
  const wrapped = '<saml:EncryptedAssertion xmlns:saml="' + SAML2_NS + '">' +
      enc + '</saml:EncryptedAssertion>';
  let dec;
  try {
    dec = xd.decryptXml(wrapped, { privateKeyPem: kp.privateKeyPem });
  } catch (e) {
    dec = "ERR:" + e.message;
  }
  check("sign-then-encrypt round-trips", dec === signed20, String(dec).slice(0,
        80));
  const rd = verifyWithXmlCrypto(String(dec), kp.certPem);
  check("decrypted assertion still verifies", rd.ok, rd.detail);
  log.debug("Leaving envelopedSignatureTests().");
}

// ===========================================================================
// THE GENERAL XML SIGNATURE ENGINE — the Digital Signature page's XML pane.
//
// Everything above this line exercises the two SHAPED signers (a WS-Security
// header, an enveloped SAML assertion), each of which fixes almost every
// choice XMLDSIG offers. The pane on the Digital Signature page leaves them
// open, so this section is about the choices themselves, and about the ones
// that produce a signature which is cryptographically perfect and verifies
// nowhere:
//
//   * A canonicalization that differs from the verifier's by ONE property —
//     comments. A document with a single comment in it is the only thing that
//     tells "#WithComments" from its twin, and every document without one
//     passes under either.
//   * A transform chain in the wrong order, or missing the enveloped-signature
//     transform, so the digest covers the DigestValue that is about to hold it.
//   * An ECDSA SignatureValue left in DER, where RFC 4051 wants R || S.
//   * A Reference that resolves to the wrong element, or to nothing.
//
// The ECDSA and HMAC signers here are built on NODE'S OWN CRYPTO — that is the
// point of xmldsig.js taking an injected signer rather than importing a curve
// library: the half of the engine the browser bundle drives with @noble is
// driven here by OpenSSL, so a byte disagreement between them is a failure
// rather than a shared opinion.
// ===========================================================================

const crypto = require("crypto");

const GENERAL_DOC = '<Order xmlns="urn:example:order" ' +
  'xmlns:meta="urn:example:meta" ID="order-1">' +
  '<!-- the comment that tells the two canonicalizations apart -->' +
  '<Item sku="A1" meta:origin="warehouse-3">Widget</Item>' +
  '<Total currency="USD">42.00</Total></Order>';

// R || S <-> DER, in the TEST rather than in the module — xmldsig.js must
// never produce DER, and having the conversion here is what lets OpenSSL sign
// something the engine then verifies.
function rsToDer(sig) {
  log.debug("Entering rsToDer().");
  const n = sig.length / 2;
  function trim(b) {
    log.debug("Entering trim().");
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    b = b.slice(i);
    if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
    log.debug("Leaving trim().");
    return b;
  }
  const r = trim(sig.slice(0, n)), s = trim(sig.slice(n));
  const body = Buffer.concat([Buffer.from([0x02, r.length]), r,
                              Buffer.from([0x02, s.length]), s]);
  const header = body.length < 128 ? Buffer.from([0x30, body.length])
    : Buffer.from([0x30, 0x81, body.length]);
  log.debug("Leaving rsToDer().");
  return Buffer.concat([header, body]);
}

function derToRs(der, n) {
  log.debug("Entering derToRs().");
  let i = 2;
  if (der[1] & 0x80) i += der[1] & 0x7f;
  function read() {
    log.debug("Entering read().");
    const len = der[i + 1];
    let b = der.slice(i + 2, i + 2 + len);
    i += 2 + len;
    while (b.length > n) b = b.slice(1);
    log.debug("Leaving read().");
    return Buffer.concat([Buffer.alloc(n - b.length), b]);
  }
  const r = read(), s = read();
  log.debug("Leaving derToRs().");
  return Buffer.concat([r, s]);
}

const EC_KEY = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const HMAC_SECRET = Buffer.from("a shared secret, which is not a signature");

function ecSigner(octets) {
  log.debug("Entering ecSigner().");
  const s = crypto.createSign("sha256");
  s.update(Buffer.from(octets, "binary"));
  log.debug("Leaving ecSigner().");
  return derToRs(s.sign(EC_KEY.privateKey), 32).toString("binary");
}

function ecVerifier(octets, signature) {
  log.debug("Entering ecVerifier().");
  const v = crypto.createVerify("sha256");
  v.update(Buffer.from(octets, "binary"));
  log.debug("Leaving ecVerifier().");
  return v.verify(EC_KEY.publicKey,
                  rsToDer(Buffer.from(signature, "binary")));
}

function hmacSigner(octets) {
  log.debug("Entering hmacSigner().");
  log.debug("Leaving hmacSigner().");
  return crypto.createHmac("sha256", HMAC_SECRET)
    .update(Buffer.from(octets, "binary")).digest("binary");
}

function hmacVerifier(octets, signature) {
  log.debug("Entering hmacVerifier().");
  const tag = crypto.createHmac("sha256", HMAC_SECRET)
    .update(Buffer.from(octets, "binary")).digest("binary");
  log.debug("Leaving hmacVerifier().");
  return tag === signature;
}

function generalSignatureTests() {
  log.debug("Entering generalSignatureTests().");
  log.info("== General XML Signature engine (Digital Signature page) ==");

  // --- Every RSA SignatureMethod, self-verified and (where xml-crypto can
  //     read it) verified by xml-crypto. Its algorithm table has no SHA-384
  //     digest and no RSASSA-PSS, which is a limit of that library and is why
  //     those two are checked against this engine only.
  Object.keys(xd.SIG_METHODS).forEach(function (alg) {
    const spec = xd.SIG_METHODS[alg];
    if (spec.family !== "rsa") return;
    const signed = xd.signXml(GENERAL_DOC, { mode: "enveloped", sigAlg: alg,
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
    check("enveloped " + spec.label + " verifies",
      xd.verifyXml(signed.xml, {}).valid);
    if (spec.pad !== "pss" && spec.hash !== "sha384") {
      const r = verifyWithXmlCrypto(signed.xml, kp.certPem);
      check("enveloped " + spec.label + " verified by xml-crypto", r.ok,
            r.detail);
    }
  });

  // --- All three signature types.
  ["enveloped", "enveloping", "detached"].forEach(function (mode) {
    const signed = xd.signXml(GENERAL_DOC, { mode: mode,
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
    const result = xd.verifyXml(signed.xml,
      { referencedXml: signed.referencedXml });
    check(mode + " signature verifies", result.valid, JSON.stringify(result));
    if (mode === "enveloping") {
      check("enveloping wraps the document in a ds:Object",
        /<ds:Object[ >]/.test(signed.xml) && signed.referenceUri.charAt(0) ===
        "#");
    }
    if (mode === "detached") {
      // This sample already carries ID="order-1", so nothing had to be added
      // and there is nothing to report — which is the case that would hide a
      // note fired on every document.
      check("detached signing of a document that HAS an ID says nothing",
        signed.notes.length === 0 &&
        signed.referenceUri === "#order-1",
        JSON.stringify(signed.notes) + " " + signed.referenceUri);
      check("detached signature refuses a modified referenced document",
        !xd.verifyXml(signed.xml, { referencedXml:
          signed.referencedXml.replace("Widget", "Gadget") }).valid);

      // Without one, the Reference has nothing to name — an empty URI in a
      // standalone <ds:Signature> means the signature document itself. So an
      // ID is added and the engine SAYS SO, because the document that
      // verifies is then the one it returned rather than the one it was
      // handed.
      const anonymous = xd.signXml('<Note>hello</Note>', { mode: "detached",
        privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
      check("detached signing of a document with NO ID adds one and reports it",
        anonymous.notes.length === 1 && /ID=/.test(anonymous.notes[0]) &&
        /ID="/.test(anonymous.referencedXml),
        JSON.stringify(anonymous.notes));
      check("the returned referenced document is the one that verifies",
        xd.verifyXml(anonymous.xml,
          { referencedXml: anonymous.referencedXml }).valid &&
        !xd.verifyXml(anonymous.xml,
          { referencedXml: '<Note>hello</Note>' }).valid);
    }
  });

  // --- Tampering.
  const enveloped = xd.signXml(GENERAL_DOC, { mode: "enveloped",
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  check("a modified element is refused",
    !xd.verifyXml(enveloped.xml.replace("Widget", "Gadget"), {}).valid);
  check("a modified ATTRIBUTE is refused",
    !xd.verifyXml(enveloped.xml.replace('sku="A1"', 'sku="A2"'), {}).valid);

  // --- The four canonicalization methods, and the one property that
  //     separates each pair. A document with no comment in it passes under
  //     either method, which is exactly why the sample carries one.
  const digests = {};
  Object.keys(xd.C14N_METHODS).forEach(function (c14n) {
    const signed = xd.signXml(GENERAL_DOC, { mode: "enveloped",
      c14nAlg: c14n,
      transforms: [{ algorithm: xd.TRANSFORM_ENVELOPED },
                   { algorithm: c14n }],
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
    check("c14n " + xd.C14N_METHODS[c14n].label + " verifies",
      xd.verifyXml(signed.xml, {}).valid);
    digests[c14n] = signed.digestValue;
  });
  // Those four signed a BARENAME reference (URI="#order-1"), and XMLDSIG
  // core 4.3.3.3 has that dereference REMOVE comments before any transform
  // runs — so "#WithComments" cannot bring them back and the digest is the
  // same either way (issue #304; merlin-xmldsig-twenty-three reference 12).
  check("a barename reference digests the same WithComments (exclusive)",
    digests[xd.C14N_EXCLUSIVE] === digests[xd.C14N_EXCLUSIVE_WC],
    digests[xd.C14N_EXCLUSIVE] + " vs " + digests[xd.C14N_EXCLUSIVE_WC]);
  check("a barename reference digests the same WithComments (inclusive)",
    digests[xd.C14N_INCLUSIVE] === digests[xd.C14N_INCLUSIVE_WC],
    digests[xd.C14N_INCLUSIVE] + " vs " + digests[xd.C14N_INCLUSIVE_WC]);
  // The XPointer form is how a signer asks for comments to be KEPT, and
  // there the pair really does differ.
  const xpDigests = {};
  Object.keys(xd.C14N_METHODS).forEach(function (c14n) {
    const signed = xd.signXml(GENERAL_DOC, { mode: "enveloped",
      c14nAlg: c14n, refUri: "#xpointer(id('order-1'))",
      transforms: [{ algorithm: xd.TRANSFORM_ENVELOPED },
                   { algorithm: c14n }],
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
    check("c14n " + xd.C14N_METHODS[c14n].label +
        " verifies over #xpointer(id())",
      xd.verifyXml(signed.xml, {}).valid);
    xpDigests[c14n] = signed.digestValue;
  });
  check("WithComments really changes an #xpointer digest (exclusive)",
    xpDigests[xd.C14N_EXCLUSIVE] !== xpDigests[xd.C14N_EXCLUSIVE_WC],
    xpDigests[xd.C14N_EXCLUSIVE] + " vs " + xpDigests[xd.C14N_EXCLUSIVE_WC]);
  check("WithComments really changes an #xpointer digest (inclusive)",
    xpDigests[xd.C14N_INCLUSIVE] !== xpDigests[xd.C14N_INCLUSIVE_WC],
    xpDigests[xd.C14N_INCLUSIVE] + " vs " + xpDigests[xd.C14N_INCLUSIVE_WC]);
  check("without comments, #xpointer(id()) digests as the barename does",
    xpDigests[xd.C14N_EXCLUSIVE] === digests[xd.C14N_EXCLUSIVE] &&
    xpDigests[xd.C14N_INCLUSIVE] === digests[xd.C14N_INCLUSIVE]);
  const noComment = GENERAL_DOC.replace(/<!--[\s\S]*?-->/, "");
  const withoutComment = xd.signXml(noComment, { mode: "enveloped",
    transforms: [{ algorithm: xd.TRANSFORM_ENVELOPED },
                 { algorithm: xd.C14N_EXCLUSIVE }],
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  check("omit-comments digests a commented document as an uncommented one",
    withoutComment.digestValue === digests[xd.C14N_EXCLUSIVE],
    withoutComment.digestValue + " vs " + digests[xd.C14N_EXCLUSIVE]);

  // --- Every DigestMethod.
  Object.keys(xd.DIGEST_METHODS).forEach(function (uri) {
    const signed = xd.signXml(GENERAL_DOC, { mode: "enveloped",
      digestUri: uri, privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
    check("DigestMethod " + xd.DIGEST_METHODS[uri].label + " verifies",
      xd.verifyXml(signed.xml, {}).valid);
  });

  // --- ECDSA and HMAC, through OpenSSL. The engine implements neither, on
  //     purpose; what is under test is the SignedInfo it hands over and the
  //     SignatureValue it writes back.
  const ecSigned = xd.signXml(GENERAL_DOC, { mode: "enveloped",
    sigAlg: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    keyInfo: "keyvalue",
    ecNamedCurve: "urn:oid:1.2.840.10045.3.1.7",
    ecPublicPoint: EC_KEY.publicKey.export({ format: "der", type: "spki" })
      .slice(-65),
    signer: ecSigner });
  check("ECDSA-SHA256 signed by OpenSSL verifies",
    xd.verifyXml(ecSigned.xml, { verifier: ecVerifier }).valid);
  check("the ECDSA SignatureValue is R || S, not DER",
    Buffer.from(ecSigned.signatureValue, "base64").length === 64,
    "length " + Buffer.from(ecSigned.signatureValue, "base64").length +
    " — RFC 4051 wants the 64-byte concatenation, and a DER SEQUENCE is the " +
    "usual reason this is wrong");
  check("a dsig11:ECKeyValue is what carries an EC public key",
    /dsig11:ECKeyValue/.test(ecSigned.xml) &&
    /urn:oid:1\.2\.840\.10045\.3\.1\.7/.test(ecSigned.xml));
  check("a modified ECDSA-signed document is refused",
    !xd.verifyXml(ecSigned.xml.replace("Widget", "Gadget"),
      { verifier: ecVerifier }).valid);

  const hmacSigned = xd.signXml(GENERAL_DOC, { mode: "enveloped",
    sigAlg: "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
    keyInfo: "keyname", keyName: "shared-key-1", signer: hmacSigner });
  check("HMAC-SHA256 computed by OpenSSL verifies",
    xd.verifyXml(hmacSigned.xml, { verifier: hmacVerifier }).valid);
  check("a KeyName is what a MAC key can be identified by",
    /<ds:KeyName>shared-key-1<\/ds:KeyName>/.test(hmacSigned.xml));

  // --- The enveloped verifier behind the SAML / WS-* response pages. It
  //     implements RSA only, and it used to check every other
  //     SignatureMethod as RSA-SHA256 and call the result "invalid". Now a
  //     method it cannot verify is reported as not verified (references
  //     still checked), and a caller's verifier is used when one is given.
  [["ECDSA-SHA256", ecSigned.xml, ecVerifier],
   ["HMAC-SHA256", hmacSigned.xml, hmacVerifier]].forEach(function (row) {
    const bare = xd.verifyXmlSignature(row[1]);
    check("verifyXmlSignature reports " + row[0] + " as not verified " +
      "rather than as a failed RSA check",
      bare.unsupported === true && bare.valid === false &&
      new RegExp(row[0]).test(bare.error || "") && bare.referencesValid,
      JSON.stringify({ error: bare.error, refs: bare.referencesValid }));
    const given = xd.verifyXmlSignature(row[1], { verifier: row[2] });
    check("verifyXmlSignature verifies " + row[0] + " with the caller's " +
      "verifier", given.valid && !given.unsupported, given.error || "");
    const tampered = xd.verifyXmlSignature(
      row[1].replace("Widget", "Gadget"), { verifier: row[2] });
    check("and refuses a modified " + row[0] + " document",
      !tampered.valid);
  });
  const misspelt = ecSigned.xml.replace(
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    "http://www.w3.org/2000/09/xmldsig#rsa-sha256");
  const unknown = xd.verifyXmlSignature(misspelt);
  check("an unknown SignatureMethod is reported as unknown, not checked " +
    "as RSA-SHA256", unknown.unsupported === true &&
    /is not one this module knows/.test(unknown.error || ""),
    unknown.error || "");

  // --- The refusals. Each of these is a chain that cannot mean anything, and
  //     each is named rather than producing a signature that verifies nowhere.
  let message = "";
  try {
    xd.signXml(GENERAL_DOC, { mode: "enveloped",
      transforms: [{ algorithm: xd.C14N_EXCLUSIVE },
                   { algorithm: xd.TRANSFORM_ENVELOPED }],
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  } catch (e) {
    message = e.message;
  }
  check("a transform after a canonicalization is refused by name",
    /already produced octets/.test(message), message);

  message = "";
  try {
    xd.signXml("<a><b></a>", { privateKeyPem: kp.privateKeyPem,
      certPem: kp.certPem });
  } catch (e) {
    message = e.message;
  }
  check("malformed XML is refused before anything is signed",
    /not well-formed/.test(message), message);

  message = "";
  try {
    xd.signXml(GENERAL_DOC, { mode: "enveloped", sigAlg: "urn:made:up",
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  } catch (e) {
    message = e.message;
  }
  check("an unknown SignatureMethod is refused rather than defaulted",
    /Unsupported SignatureMethod/.test(message), message);

  message = "";
  try {
    xd.signXml(GENERAL_DOC, { mode: "enveloped", digestUri: "urn:made:up",
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  } catch (e) {
    message = e.message;
  }
  check("an unknown DigestMethod is refused rather than defaulted",
    /Unsupported DigestMethod/.test(message), message);

  // An enveloped signature whose Reference does not remove itself can never
  // verify — the digest would cover a DigestValue that is still empty. The
  // engine adds the transform and says it did.
  const repaired = xd.signXml(GENERAL_DOC, { mode: "enveloped",
    transforms: [{ algorithm: xd.C14N_EXCLUSIVE }],
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  check("a missing enveloped-signature transform is added, and reported",
    repaired.notes.length === 1 &&
    /enveloped-signature/.test(repaired.notes[0]) &&
    xd.verifyXml(repaired.xml, {}).valid, JSON.stringify(repaired.notes));

  // --- The base64 transform digests the DECODED octets, which is the whole
  //     of what it is for.
  const payload = Buffer.from("hello world");
  const b64doc = '<Data ID="d1">' + payload.toString("base64") + '</Data>';
  const b64signed = xd.signXml(b64doc, { mode: "enveloping",
    transforms: [{ algorithm: xd.TRANSFORM_BASE64 }],
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  check("the base64 transform verifies",
    xd.verifyXml(b64signed.xml, {}).valid);
  check("the base64 transform digests the DECODED octets",
    b64signed.digestValue ===
    crypto.createHash("sha256").update(payload).digest("base64"),
    b64signed.digestValue);

  // --- KeyInfo. An RSAKeyValue is a public key with no identity attached,
  //     which is a poor thing to trust and a useful thing to read.
  const publicPem = require("node-forge").pki.publicKeyToPem(
    require("node-forge").pki.certificateFromPem(kp.certPem).publicKey);
  const kvSigned = xd.signXml(GENERAL_DOC, { mode: "enveloped",
    keyInfo: "keyvalue", privateKeyPem: kp.privateKeyPem,
    publicKeyPem: publicPem });
  check("an RSAKeyValue KeyInfo verifies with no certificate anywhere",
    xd.verifyXml(kvSigned.xml, {}).valid && !/X509Certificate/
      .test(kvSigned.xml));
  const noKeyInfo = xd.signXml(GENERAL_DOC, { mode: "enveloped",
    keyInfo: "none", privateKeyPem: kp.privateKeyPem });
  check("KeyInfo can be omitted, and the caller's key then verifies it",
    !/KeyInfo/.test(noKeyInfo.xml) &&
    xd.verifyXml(noKeyInfo.xml, { publicKeyPem: publicPem }).valid);

  // --- InclusiveNamespaces. The sample's meta: prefix is used only in an
  //     ATTRIBUTE NAME, so exclusive C14N renders it either way; what this
  //     asserts is that the PrefixList reaches the document and the signature
  //     still verifies with it in place.
  const prefixed = xd.signXml(GENERAL_DOC, { mode: "enveloped",
    c14nPrefixList: "meta #default",
    transforms: [{ algorithm: xd.TRANSFORM_ENVELOPED },
                 { algorithm: xd.C14N_EXCLUSIVE, prefixList: "meta" }],
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  check("an InclusiveNamespaces PrefixList is written into the signature",
    /PrefixList="meta #default"/.test(prefixed.xml) &&
    /PrefixList="meta"/.test(prefixed.xml));
  check("a signature carrying a PrefixList verifies",
    xd.verifyXml(prefixed.xml, {}).valid);

  // --- A Reference that names nothing is a failure with a reason, not a
  //     crash and not a quiet pass.
  const broken = enveloped.xml.replace(/URI="#[^"]*"/, 'URI="#nowhere"');
  const brokenResult = xd.verifyXml(broken, {});
  check("a Reference that resolves to nothing fails with a reason",
    !brokenResult.valid && /not found/.test(
      brokenResult.references[0].reason || ""),
    JSON.stringify(brokenResult.references));

  // --- The XPath transforms need the DOM's own engine, which @xmldom does
  //     not provide. That has to be a NAMED refusal rather than a bad
  //     signature: tests/digital_signature.js drives them in a browser, and
  //     this is what says why they are not driven here.
  message = "";
  try {
    xd.signXml(GENERAL_DOC, { mode: "enveloped",
      transforms: [{ algorithm: xd.TRANSFORM_XPATH, xpath: "true()" },
                   { algorithm: xd.C14N_EXCLUSIVE }],
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  } catch (e) {
    message = e.message;
  }
  check("the XPath transform names the engine it needs",
    /document\.evaluate/.test(message), message);
  log.debug("Leaving generalSignatureTests().");
}

// ===========================================================================
// WHAT THE API SIGNS.
//
// api/server.js's POST /samlsign used to reach for the `xml-crypto` package,
// which made three implementations of XML Signature in this application: that
// one, and two copies of a hand-written one in the browser. It now uses this
// module, so what the api produces and what the SSO page produces are the same
// bytes from the same code — and this section holds them to that.
//
// It also pins the defect the consolidation fixed. The redirect binding's
// signature was `crypto.createSign('RSA-SHA256')` whatever SigAlg the caller
// asked for, so a request declaring rsa-sha512 was signed with SHA-256 and
// said otherwise in its own query string. Nothing catches that locally: the
// only symptom is an identity provider answering "invalid signature".
// ===========================================================================
const AUTHN_REQUEST = '<samlp:AuthnRequest ' +
  'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' +
  'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' +
  'ID="_req-1" Version="2.0" IssueInstant="2026-08-24T00:00:00Z" ' +
  'Destination="https://idp.example.com/sso">' +
  '<saml:Issuer>https://sp.example.com</saml:Issuer>' +
  '<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:' +
  'persistent"/></samlp:AuthnRequest>';

const REDIRECT_SIG_ALGS = {
  "http://www.w3.org/2000/09/xmldsig#rsa-sha1": "RSA-SHA1",
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": "RSA-SHA256",
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": "RSA-SHA384",
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": "RSA-SHA512"
};

function apiSignatureTests() {
  log.debug("Entering apiSignatureTests().");
  log.info("== What api/server.js signs (POST /samlsign) ==");

  // The POST binding, exactly as the api now calls it: signEnveloped() with
  // the SAML defaults. xml-crypto has to accept it, because a real identity
  // provider's verifier is the same kind of thing.
  Object.keys(REDIRECT_SIG_ALGS).forEach(function (uri) {
    const label = REDIRECT_SIG_ALGS[uri];
    const signed = xd.signEnveloped(AUTHN_REQUEST, {
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem,
      sigAlg: uri, placement: "after-issuer", includeKeyInfo: true });
    check("AuthnRequest signed with " + label + " self-verifies",
      xd.verifyXmlSignature(signed, {}).valid);
    if (label !== "RSA-SHA384") {
      // xml-crypto's algorithm table has no SHA-384 DIGEST, which is a limit
      // of that library rather than of this one — the self-check above still
      // covers it.
      const r = verifyWithXmlCrypto(signed, kp.certPem);
      check("AuthnRequest signed with " + label + " verified by xml-crypto",
            r.ok, r.detail);
    }
    // The SAML schema requires the Signature to follow <Issuer>, and an
    // identity provider that validates the schema rejects it anywhere else.
    const names = childElementNames(signed);
    check(label + ": the Signature sits directly after <Issuer>",
      names[0] === "Issuer" && names[1] === "Signature",
      JSON.stringify(names));
  });

  // The REDIRECT binding. The signature is over the query string as sent, and
  // the digest must be the one SigAlg names — this is the check that would
  // have failed before the api stopped hard-coding SHA-256.
  Object.keys(REDIRECT_SIG_ALGS).forEach(function (uri) {
    const label = REDIRECT_SIG_ALGS[uri];
    const qs = "SAMLRequest=" + encodeURIComponent("deflated-bytes") +
      "&SigAlg=" + encodeURIComponent(uri);
    const signature = xd.signQueryString(qs, {
      privateKeyPem: kp.privateKeyPem, sigAlg: uri });
    // node's OpenSSL is the independent opinion here: it is told which digest
    // to use, so a signature made with any OTHER digest fails.
    const v = crypto.createVerify(label);
    v.update(qs);
    check("redirect binding: SigAlg=" + label + " is signed with " + label,
      v.verify(kp.certPem, Buffer.from(signature, "base64")),
      "the digest does not match the SigAlg the query string declares");
    // ...and the mutation check that makes the assertion above non-vacuous:
    // verifying the same bytes under a DIFFERENT digest must fail.
    const other = label === "RSA-SHA256" ? "RSA-SHA512" : "RSA-SHA256";
    const v2 = crypto.createVerify(other);
    v2.update(qs);
    check("redirect binding: SigAlg=" + label + " is NOT " + other,
      !v2.verify(kp.certPem, Buffer.from(signature, "base64")));
  });

  // KeyInfo is omitted when there is no certificate to put in it, rather than
  // emitting an empty X509Data — the api passes '' when the caller sent none.
  const noCert = xd.signEnveloped(AUTHN_REQUEST, {
    privateKeyPem: kp.privateKeyPem, certPem: "", includeKeyInfo: false,
    placement: "after-issuer" });
  check("no certificate means no KeyInfo, not an empty one",
    noCert.indexOf("KeyInfo") < 0 &&
    xd.verifyXmlSignature(noCert, { certPem: kp.certPem }).valid);
  log.debug("Leaving apiSignatureTests().");
}

// --- Issue #302: RSA is signed by node's OpenSSL, not forge's JavaScript ----
// Under node, xmldsig.js hands every RSA signature to crypto.sign(). PKCS#1
// v1.5 is deterministic, so the two backends must agree BYTE FOR BYTE on the
// same octets — which is what proves the switch changed nothing a verifier can
// see. PSS is randomized, so there the check is that each backend's
// signature verifies under the OTHER's reading of the parameters (MGF1 with
// the message hash, salt as long as the digest).
function rsaBackendTests() {
  log.debug("Entering rsaBackendTests().");
  log.info("== RSA signing backend (issue #302) ==");
  check("under node, RSA signatures come from node's crypto",
    xd.rsaSignBackend() === "node", xd.rsaSignBackend());
  const octets = xd.forge.util.encodeUtf8("<SignedInfo>é</SignedInfo>");
  ["sha1", "sha256", "sha384", "sha512"].forEach(function (hash) {
    const viaNode = xd.rsaSign(kp.privateKeyPem, hash, octets);
    const viaForge = xd.rsaSign(kp.privateKeyPem, hash, octets, "v1_5",
                                true);
    check("PKCS#1 v1.5 " + hash + ": node and forge agree byte for byte",
      viaNode === viaForge && viaNode.length === 256);
  });
  ["sha256", "sha384", "sha512"].forEach(function (hash) {
    const md = xd.forge.md[hash].create();
    const viaNode = xd.rsaSign(kp.privateKeyPem, hash, octets, "pss");
    const viaForge = xd.rsaSign(kp.privateKeyPem, hash, octets, "pss", true);
    md.update(octets);
    const forgePss = xd.forge.pss.create({ md: xd.forge.md[hash].create(),
      mgf: xd.forge.mgf.mgf1.create(xd.forge.md[hash].create()),
      saltLength: md.digestLength });
    const pub = xd.forge.pki.publicKeyFromPem(kp.publicKeyPem);
    let forgeReadsNode = false;
    try {
      forgeReadsNode = pub.verify(md.digest().getBytes(), viaNode, forgePss);
    } catch (e) {
      forgeReadsNode = false;
    }
    const nodeReadsForge = crypto.verify(hash,
      Buffer.from(octets, "binary"),
      { key: kp.publicKeyPem, padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: md.digestLength },
      Buffer.from(viaForge, "binary"));
    check("PSS " + hash + ": forge verifies node's signature",
      forgeReadsNode);
    check("PSS " + hash + ": node verifies forge's signature",
      nodeReadsForge);
  });
  // Every call site, end to end: the query-string signature is the one
  // deterministic output a caller sees directly.
  const query = "SAMLRequest=abc&RelayState=x&SigAlg=" +
    encodeURIComponent(xd.SIG_ALG_RSA_SHA256);
  check("signQueryString is byte-identical to forge's PKCS#1 v1.5",
    xd.signQueryString(query, { privateKeyPem: kp.privateKeyPem }) ===
    xd.forge.util.encode64(xd.rsaSign(kp.privateKeyPem, "sha256",
      query, "v1_5", true)));
  // The RSA-only signers write the SignatureMethod they were given, so they
  // must sign with it. A PSS URI used to fall to sigAlgSpec()'s SHA-256
  // default and come out PKCS#1 v1.5 under a PSS label; an ECDSA or HMAC URI
  // came out RSA-SHA256 under that label.
  ["sha256", "sha384", "sha512"].forEach(function (hash) {
    const uri = "http://www.w3.org/2007/05/xmldsig-more#" + hash +
      "-rsa-MGF1";
    const signed = xd.signEnveloped(assertion20("_pss_" + hash), {
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem, sigAlg: uri });
    const own = xd.verifyXmlSignature(signed);
    check("signEnveloped " + hash + "-rsa-MGF1 is PSS and verifies",
      own.valid && signed.indexOf('Algorithm="' + uri + '"') !== -1,
      own.error || "");
    const engine = xd.verifyXml(signed, { certPem: kp.certPem });
    check("and the general engine reads it as " + hash + "-rsa-MGF1 too",
      engine.valid, engine.error || "");
    const q = "SAMLRequest=abc&SigAlg=" + encodeURIComponent(uri);
    const qs = xd.signQueryString(q, { privateKeyPem: kp.privateKeyPem,
                                       sigAlg: uri });
    const qv = xd.verifyQueryString(q, { signature: qs, sigAlg: uri,
                                         certPem: kp.certPem });
    check("signQueryString " + hash + "-rsa-MGF1 is PSS and verifies",
      qv.valid, qv.error || "");
  });
  [["signEnveloped", function (uri) {
    return xd.signEnveloped(assertion20("_refused"), {
      privateKeyPem: kp.privateKeyPem, certPem: kp.certPem, sigAlg: uri });
  }], ["signQueryString", function (uri) {
    return xd.signQueryString("SAMLRequest=abc", {
      privateKeyPem: kp.privateKeyPem, sigAlg: uri });
  }]].forEach(function (row) {
    ["http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
     "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
     "http://www.w3.org/2000/09/xmldsig#rsa-sha256"].forEach(function (uri) {
      let refused = false;
      try {
        row[1](uri);
      } catch (e) {
        refused = /is not an RSA method/.test(e.message);
      }
      check(row[0] + " refuses " + uri.split("#")[1] + " rather than " +
        "signing RSA-SHA256 under it", refused);
    });
  });
  // The pair's certificate comes from tests/xml_test_keypair.js now (the
  // debugger mints none in xmldsig.js since 2026-12-11), so this no longer
  // crosses rsaSign(); it stays as the check that the fixture every case
  // above signs with is a certificate OpenSSL accepts as self-signed.
  const x509 = new crypto.X509Certificate(kp.certPem);
  check("the self-signed certificate verifies under node's OpenSSL",
    x509.verify(x509.publicKey));
  log.debug("Leaving rsaBackendTests().");
}

// --- Issue #304: three canonicalization defects the W3C cases found ---------
// Small inline reproductions of what merlin-c14n-three and
// merlin-xmldsig-twenty-three exercise. publishedMerlinTests() then
// holds the same three to the published documents in tests/w3c-merlin.
// Those files are the W3C interop corpus, pinned by sha256 below.
function canonicalizationDefectTests() {
  log.debug("Entering canonicalizationDefectTests().");
  log.info("== Canonicalization: xml:* inheritance, comments, #xpointer " +
      "(issue #304) ==");
  const text = function (octets) {
    return xd.forge.util.decodeUtf8(octets);
  };

  // 1. Inclusive C14N renders the xml:* attributes the apex inherits —
  //    nearest ancestor first, the apex's own winning — and exclusive does
  //    not (merlin-c14n-three, c14n-27.txt: <SignedInfo xml:lang="en-ie">).
  const nested = new DOMParser().parseFromString(
    '<root xml:lang="en-ie" xml:space="preserve" xml:base="http://a/">' +
    '<mid xml:lang="fr"><a:SignedInfo xmlns:a="urn:a" Id="s" ' +
    'xml:space="default"><x/></a:SignedInfo></mid></root>',
    "application/xml");
  const apex = nested.getElementsByTagNameNS("urn:a", "SignedInfo")[0];
  const incl = text(xd.canonicalizeBy(xd.C14N_INCLUSIVE, apex));
  check("inclusive C14N renders the inherited xml:* attributes on the apex",
    incl === '<a:SignedInfo xmlns:a="urn:a" Id="s" xml:base="http://a/" ' +
      'xml:lang="fr" xml:space="default"><x></x></a:SignedInfo>', incl);
  const excl = text(xd.canonicalizeBy(xd.C14N_EXCLUSIVE, apex));
  check("exclusive C14N does not inherit xml:* attributes",
    excl === '<a:SignedInfo xmlns:a="urn:a" Id="s" xml:space="default">' +
      '<x></x></a:SignedInfo>', excl);
  const whole = text(xd.canonicalizeBy(xd.C14N_INCLUSIVE,
    nested.documentElement));
  check("an element whose parent is in the node-set inherits nothing",
    whole.indexOf('<mid xml:lang="fr">') >= 0 &&
    whole.indexOf('<x>') >= 0, whole);
  // The signer canonicalizes its SignedInfo in place too, so a document
  // whose root carries xml:lang still signs and verifies inclusively.
  const langDoc = '<Doc xmlns="urn:d" xml:lang="en" ID="d1"><v>1</v></Doc>';
  const langSigned = xd.signXml(langDoc, { mode: "enveloped",
    c14nAlg: xd.C14N_INCLUSIVE, privateKeyPem: kp.privateKeyPem,
    certPem: kp.certPem });
  check("the engine's SignedInfo carries the inherited xml:lang",
    langSigned.signedInfo.indexOf('<ds:SignedInfo xmlns="urn:d" ' +
      'xmlns:ds="' + DSIG_NS + '" xml:lang="en">') === 0,
    langSigned.signedInfo.slice(0, 120));
  check("... and still verifies", xd.verifyXml(langSigned.xml, {}).valid);
  const legacy = xd.signEnveloped(langDoc, { c14nAlg: xd.C14N_INCLUSIVE,
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem, placement: "last" });
  check("signEnveloped's inclusive signature on it verifies both ways",
    xd.verifyXmlSignature(legacy, {}).valid &&
    xd.verifyXml(legacy, {}).valid);

  // 2 and 3. The four same-document Reference forms. Comments survive the
  //    dereference only for the XPointer forms, and #xpointer(/) and ""
  //    name the DOCUMENT NODE, with the PIs and comments outside the
  //    document element and C14N's line breaks around them.
  const outside = '<?keep this?><!-- before --><r ID="r1"><!--in-->t' +
    '</r><!-- after -->';
  const odoc = new DOMParser().parseFromString(outside, "application/xml");
  check("#xpointer(/) with comments is the document node, line breaks and all",
    text(xd.canonicalizeBy(xd.C14N_INCLUSIVE_WC, odoc)) ===
      '<?keep this?>\n<!-- before -->\n<r ID="r1"><!--in-->t</r>\n' +
      '<!-- after -->');
  check("the document node without comments keeps its processing instruction",
    text(xd.canonicalizeBy(xd.C14N_EXCLUSIVE, odoc)) ===
      '<?keep this?>\n<r ID="r1">t</r>');
  const forms = [
    ["", odoc, false],
    ["#r1", odoc.documentElement, false],
    ["#xpointer(/)", odoc, true],
    ["#xpointer(id('r1'))", odoc.documentElement, true],
    ['#xpointer(id("r1"))', odoc.documentElement, true]
  ];
  forms.forEach(function (f) {
    const d = xd.dereferenceSameDocument(f[0], odoc, odoc);
    check('URI="' + f[0] + '" dereferences to the ' +
        (f[1].nodeType === 9 ? "document node" : "element") +
        (f[2] ? ", keeping comments" : ", removing comments"),
      d && d.node === f[1] && d.keepComments === f[2]);
  });
  const barename = text(xd.transformOctets(odoc.documentElement,
    [{ algorithm: xd.C14N_INCLUSIVE_WC }],
    { doc: odoc, stripComments: true }).octets);
  check("#WithComments renders no comment the barename dereference removed",
    barename === '<r ID="r1">t</r>', barename);

  // Signer and verifier agree on all of it, and it is observable: a comment
  // outside the document element is signed under #xpointer(/) WithComments
  // and ignored under URI="", while a PI there is covered by both.
  const xpRoot = xd.signXml(outside, { mode: "enveloped",
    refUri: "#xpointer(/)", c14nAlg: xd.C14N_INCLUSIVE,
    transforms: [{ algorithm: xd.TRANSFORM_ENVELOPED },
                 { algorithm: xd.C14N_INCLUSIVE_WC }],
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  check("an #xpointer(/) WithComments signature verifies",
    xd.verifyXml(xpRoot.xml, {}).valid);
  check("... and a changed comment OUTSIDE the document element breaks it",
    !xd.verifyXml(xpRoot.xml.replace("after", "later"), {}).valid);
  const docRef = xd.signXml(outside, { mode: "enveloped", refUri: "",
    c14nAlg: xd.C14N_INCLUSIVE,
    transforms: [{ algorithm: xd.TRANSFORM_ENVELOPED },
                 { algorithm: xd.C14N_INCLUSIVE_WC }],
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  // signXml() prefers the root's ID; asking for "" means leaving refUri
  // unset on a root with no ID, so this uses one without.
  const noId = outside.replace(' ID="r1"', "");
  const docRef2 = xd.signXml(noId, { mode: "enveloped",
    c14nAlg: xd.C14N_INCLUSIVE,
    transforms: [{ algorithm: xd.TRANSFORM_ENVELOPED },
                 { algorithm: xd.C14N_INCLUSIVE_WC }],
    privateKeyPem: kp.privateKeyPem, certPem: kp.certPem });
  check('URI="" WithComments verifies',
    docRef2.referenceUri === "" && xd.verifyXml(docRef2.xml, {}).valid);
  check('... and survives a changed comment, which "" removes',
    xd.verifyXml(docRef2.xml.replace("after", "later"), {}).valid &&
    xd.verifyXml(docRef2.xml.replace("<!--in-->", "<!--x-->"), {}).valid);
  check('... but not a changed processing instruction outside the root',
    !xd.verifyXml(docRef2.xml.replace("keep this", "keep that"), {}).valid);
  const legacyDoc = xd.signEnveloped(noId, { privateKeyPem: kp.privateKeyPem,
    certPem: kp.certPem, placement: "last", refUri: "" });
  check('signEnveloped over URI="" covers the PI outside the root too',
    xd.verifyXmlSignature(legacyDoc, {}).valid &&
    xd.verifyXml(legacyDoc, {}).valid &&
    !xd.verifyXml(legacyDoc.replace("keep this", "keep that"), {}).valid);
  check("(the ID-bearing root signs #r1, not the document)",
    docRef.referenceUri === "#r1");
  log.debug("Leaving canonicalizationDefectTests().");
}

// The two Merlin documents and the canonical forms issue #304 names,
// pinned to the bytes fetched from lists.w3.org
// (01-merlin-c14n-three.tar.gz
// 6081bcd691295d5f6da0804c939013c6f45bb51146cba426f40a731259e5d24f,
// 01-merlin-xmldsig-twenty-three.tar.gz
// 781be470bb2d2b6805a2de4936443f815c4dd6fa5b1aa196d6f15c30f0b76081).
const MERLIN = path.join(__dirname, "w3c-merlin");
const MERLIN_SHA256 = {
  "merlin-c14n-three/c14n-27.txt":
    "f45df7432a4187e409988a39fbb28ddc6fae8ee09ade75c692c2cb37dd9f8873",
  "merlin-c14n-three/signature.xml":
    "9dc810709e07f57c71d50d092433b4b7e7cbe09b42205dd7dfa668a60fa4b7c8",
  "merlin-xmldsig-twenty-three/signature-c14n-12.txt":
    "8255987c1349cc8c24c21edf17c551847f832257df8820dd07097ed6d4f60f82",
  "merlin-xmldsig-twenty-three/signature-c14n-13.txt":
    "2ef492a891f630e7fa5cdfcc2f3d5fb6f13c196f6e4f602cb62937f4ad91f8ea",
  "merlin-xmldsig-twenty-three/signature-c14n-17.txt":
    "cf7eb241fcd33a91fe6b353f39bf5915734ba567bb911158adcbf3f39b451e01",
  "merlin-xmldsig-twenty-three/signature-c14n-2.txt":
    "3c293137f57eabb8611fa736b17e33937958e44b59778668971888262de7b321",
  "merlin-xmldsig-twenty-three/signature-c14n-5.txt":
    "7423237a1ed2f62039bde140b2f8e3996d3243415721990bb974a6c2fb34974e",
  "merlin-xmldsig-twenty-three/signature.xml":
    "d1a562ad63d3a651e97073fecb6de1bfe96d4272479781692e192316ed7623a8"
};

function pinnedMerlin(rel) {
  log.debug("Entering pinnedMerlin().");
  const bytes = fs.readFileSync(path.join(MERLIN, rel));
  const digest = crypto.createHash("sha256").update(bytes).digest("hex");
  log.debug("Leaving pinnedMerlin().");
  return { bytes: bytes, digest: digest, pinned: MERLIN_SHA256[rel] };
}

function directChild(node, name) {
  log.debug("Entering directChild().");
  let found = null;
  for (let c = node.firstChild; c; c = c.nextSibling) {
    if (c.nodeType === 1 && c.localName === name) {
      found = c;
      break;
    }
  }
  log.debug("Leaving directChild().");
  return found;
}

function referencesOf(si) {
  log.debug("Entering referencesOf().");
  const out = [];
  for (let c = si.firstChild; c; c = c.nextSibling) {
    if (c.nodeType === 1 && c.localName === "Reference") out.push(c);
  }
  log.debug("Leaving referencesOf().");
  return out;
}

function referenceTransforms(ref) {
  log.debug("Entering referenceTransforms().");
  const out = [];
  const box = directChild(ref, "Transforms");
  if (box) {
    for (let c = box.firstChild; c; c = c.nextSibling) {
      if (c.nodeType === 1 && c.localName === "Transform") {
        out.push({ algorithm: c.getAttribute("Algorithm") || "" });
      }
    }
  }
  log.debug("Leaving referenceTransforms().");
  return out;
}

function merlinSignature(rel) {
  log.debug("Entering merlinSignature().");
  const loaded = pinnedMerlin(rel);
  const doc = new DOMParser().parseFromString(
    loaded.bytes.toString("utf8"), "application/xml");
  const sig = doc.getElementsByTagNameNS(DSIG_NS, "Signature")[0];
  log.debug("Leaving merlinSignature().");
  return {
    doc: doc, sig: sig, si: directChild(sig, "SignedInfo")
  };
}

function referenceOctets(doc, sig, ref) {
  log.debug("Entering referenceOctets().");
  const uri = ref.getAttribute("URI") || "";
  const deref = xd.dereferenceSameDocument(uri, doc, doc);
  const out = xd.transformOctets(deref.node, referenceTransforms(ref), {
    doc: doc, sigNode: sig, stripComments: !deref.keepComments
  }).octets;
  log.debug("Leaving referenceOctets().");
  return out;
}

function sameOctets(octets, rel) {
  log.debug("Entering sameOctets().");
  const got = Buffer.from(octets, "binary");
  const want = fs.readFileSync(path.join(MERLIN, rel));
  const equal = got.equals(want);
  const detail = equal ? "" :
    ("got " + got.length + " octets, file has " + want.length);
  log.debug("Leaving sameOctets().");
  return { equal: equal, detail: detail };
}

function digestMatches(octets, ref) {
  log.debug("Entering digestMatches().");
  const declared = (directChild(ref, "DigestValue").textContent || "")
    .replace(/\s+/g, "");
  const got = crypto.createHash("sha1")
    .update(Buffer.from(octets, "binary")).digest("base64");
  log.debug("Leaving digestMatches().");
  return got === declared;
}

function publishedMerlinTests() {
  log.debug("Entering publishedMerlinTests().");
  log.info("== Published Merlin C14N cases (issue #304) ==");
  Object.keys(MERLIN_SHA256).forEach(function (rel) {
    const loaded = pinnedMerlin(rel);
    check(rel + " is the pinned file", loaded.digest === loaded.pinned,
      loaded.digest);
  });
  const c14n = merlinSignature("merlin-c14n-three/signature.xml");
  const cm = c14n.si.getElementsByTagNameNS(DSIG_NS,
    "CanonicalizationMethod")[0];
  const signedInfo = sameOctets(xd.canonicalizeBy(
    cm.getAttribute("Algorithm"), c14n.si),
    "merlin-c14n-three/c14n-27.txt");
  check("inclusive C14N of its SignedInfo is c14n-27.txt",
    signedInfo.equal, signedInfo.detail);

  const twenty = merlinSignature(
    "merlin-xmldsig-twenty-three/signature.xml");
  const refs = referencesOf(twenty.si);
  const cases = [
    [7, "signature-c14n-13.txt",
      "URI=\"\" without comments is signature-c14n-13"],
    [8, "signature-c14n-13.txt",
      "URI=\"\" WithComments still drops the comments"],
    [9, "signature-c14n-13.txt",
      "#xpointer(/) without comments is signature-c14n-13"],
    [10, "signature-c14n-12.txt",
      "#xpointer(/) WithComments is signature-c14n-12"],
    [11, "signature-c14n-2.txt",
      "URI=\"#object-3\" without comments is signature-c14n-2"],
    [12, "signature-c14n-2.txt",
      "URI=\"#object-3\" WithComments still drops the comments"],
    [13, "signature-c14n-2.txt",
      "#xpointer(id()) without comments is signature-c14n-2"],
    [14, "signature-c14n-5.txt",
      "#xpointer(id()) WithComments keeps the comments"]
  ];
  cases.forEach(function (row) {
    const octets = referenceOctets(twenty.doc, twenty.sig, refs[row[0]]);
    const compared = sameOctets(octets,
      "merlin-xmldsig-twenty-three/" + row[1]);
    const digested = digestMatches(octets, refs[row[0]]);
    check(row[2], compared.equal && digested,
      compared.equal ? (digested ? "" : "digest differs") :
        compared.detail);
  });
  const cm2 = twenty.si.getElementsByTagNameNS(DSIG_NS,
    "CanonicalizationMethod")[0];
  const twentyInfo = sameOctets(xd.canonicalizeBy(
    cm2.getAttribute("Algorithm"), twenty.si),
    "merlin-xmldsig-twenty-three/signature-c14n-17.txt");
  check("its SignedInfo is signature-c14n-17.txt",
    twentyInfo.equal, twentyInfo.detail);
  log.debug("Leaving publishedMerlinTests().");
}

// XML Encryption made by OTHER code and opened by xmldsig.js, and the
// reverse (#463 step 3b). Two cases the round trips above cannot show,
// because they need the far end to differ from this file:
//   * CBC padding as XML Encryption 1.1 section 5.2.1 defines it: arbitrary
//     octets, the last naming their count. Built by node's crypto with
//     RANDOM padding, which a PKCS#7 unpad refuses.
//   * xenc11 rsa-oaep with a DigestMethod (SHA-256) that is not its MGF
//     (MGF1-SHA-1), wrapped by node-forge directly; and xmldsig.js's own
//     wrap of that combination unwrapped by forge.
function independentlyMadeEncryption() {
  log.debug("Entering independentlyMadeEncryption().");
  log.info("== XML-Encryption against other implementations ==");
  const forge = xd.forge;
  const pub = forge.pki.certificateFromPem(kp.certPem).publicKey;
  const enc = function enc(dataAlg, keyAlg, inner, wrapped, cipherValue) {
    log.debug("Entering enc().");
    log.debug("Leaving enc().");
    return '<xenc:EncryptedData xmlns:xenc="' + XENC + '" Type="' + XENC +
      'Element"><xenc:EncryptionMethod Algorithm="' + dataAlg + '"/>' +
      '<ds:KeyInfo xmlns:ds="' + DSIG_NS + '"><xenc:EncryptedKey>' +
      '<xenc:EncryptionMethod Algorithm="' + keyAlg + '">' + inner +
      '</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>' +
      wrapped + '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>' +
      '</ds:KeyInfo><xenc:CipherData><xenc:CipherValue>' + cipherValue +
      '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>';
  };
  // 1. AES-256-CBC with random padding, the key by node's RSA-OAEP (SHA-1).
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(16);
  const pt = Buffer.from(PLAINTEXT, "utf8");
  const n = 16 - (pt.length % 16);
  const pad = Buffer.concat([crypto.randomBytes(n - 1), Buffer.from([n])]);
  const c = crypto.createCipheriv("aes-256-cbc", key, iv);
  c.setAutoPadding(false);
  const ct = Buffer.concat([c.update(Buffer.concat([pt, pad])), c.final()]);
  const wrappedByNode = crypto.publicEncrypt({ key: kp.certPem,
    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" },
    key);
  let out;
  try {
    out = xd.decryptXml(enc(XENC + "aes256-cbc", XENC + "rsa-oaep-mgf1p",
      '<ds:DigestMethod xmlns:ds="' + DSIG_NS + '" Algorithm="' + SHA1 +
      '"/>', wrappedByNode.toString("base64"),
      Buffer.concat([iv, ct]).toString("base64")),
      { privateKeyPem: kp.privateKeyPem });
  } catch (e) {
    out = "error: " + e.message;
  }
  check("AES-256-CBC with RANDOM padding (section 5.2.1), made by node, " +
        "decrypts", out === PLAINTEXT, String(out).slice(0, 120));
  // 2. rsa-oaep, SHA-256 digest with MGF1-SHA-1, wrapped by forge.
  const key2 = crypto.randomBytes(32);
  const iv2 = crypto.randomBytes(12);
  const g = crypto.createCipheriv("aes-256-gcm", key2, iv2);
  const ct2 = Buffer.concat([g.update(pt), g.final(), g.getAuthTag()]);
  const wrappedByForge = forge.util.encode64(pub.encrypt(
    forge.util.binary.raw.encode(key2), "RSA-OAEP",
    { md: forge.md.sha256.create(), mgf1: { md: forge.md.sha1.create() } }));
  const inner = '<ds:DigestMethod xmlns:ds="' + DSIG_NS + '" Algorithm="' +
    XENC + 'sha256"/><xenc11:MGF xmlns:xenc11="' + XENC11 +
    '" Algorithm="' + XENC11 + 'mgf1sha1"/>';
  try {
    out = xd.decryptXml(enc(XENC11 + "aes256-gcm", XENC11 + "rsa-oaep",
      inner, wrappedByForge, Buffer.concat([iv2, ct2]).toString("base64")),
      { privateKeyPem: kp.privateKeyPem });
  } catch (e) {
    out = "error: " + e.message;
  }
  check("rsa-oaep SHA-256 with MGF1-SHA-1, wrapped by forge, decrypts",
        out === PLAINTEXT, String(out).slice(0, 120));
  // 3. The reverse: xmldsig.js wraps that combination, forge unwraps.
  const mine = xd.encryptXml(PLAINTEXT, { certPem: kp.certPem,
    dataAlg: XENC11 + "aes256-gcm", keyAlg: XENC11 + "rsa-oaep",
    digest: XENC + "sha256", mgf: XENC11 + "mgf1sha1",
    type: XENC + "Element", c14nMode: "none" });
  const wrappedMine = /<xenc:EncryptedKey>[\s\S]*?<xenc:CipherValue>([^<]+)/
    .exec(mine)[1];
  let unwrapped = "";
  try {
    unwrapped = forge.pki.privateKeyFromPem(kp.privateKeyPem).decrypt(
      forge.util.decode64(wrappedMine), "RSA-OAEP",
      { md: forge.md.sha256.create(), mgf1: { md: forge.md.sha1.create() } });
  } catch (e) {
    unwrapped = "";
  }
  check("xmldsig.js's rsa-oaep SHA-256/MGF1-SHA-1 wrap is unwrapped by " +
        "forge", unwrapped.length === 32, "unwrapped " + unwrapped.length +
        " bytes");
  log.debug("Leaving independentlyMadeEncryption().");
}

async function main() {
  log.debug("Entering main().");
  try {
    signatureTests();
    await encryptionTests();
    decryptRoundTripTests();
    independentlyMadeEncryption();
    envelopedSignatureTests();
    generalSignatureTests();
    apiSignatureTests();
    rsaBackendTests();
    canonicalizationDefectTests();
    publishedMerlinTests();
  } catch (e) {
    log.error("Unexpected error: " + (e && e.stack ? e.stack : e));
    process.exit(1);
  }
  log.info("== SUMMARY: " + pass + " passed, " + fail + " failed ==");
  process.exit(fail ? 1 : 0);
  log.debug("Leaving main().");
}

main();
