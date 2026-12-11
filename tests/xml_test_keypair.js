// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// File: xml_test_keypair.js
//
// ---------------------------------------------------------------------------
// An RSA key pair and a bare self-signed certificate over it, SYNCHRONOUSLY,
// for the XML Signature tests that need a signer or a recipient of their own.
//
// This was common/xmldsig.js's `generateKeyPair(bits, cn)` until 2026-12-11.
// It left that module because the debugger no longer mints a certificate
// there: every page now asks client/src/x509.js's `selfSignedCertPem()` for
// one under the certificate profile for what its key is FOR, and a
// certificate-minting function nothing in the debugger calls is one that will
// be called again by the next page that wants a quick certificate. The tests
// keep the old shape — the same three PEMs, from the same node-forge calls,
// with no extensions — because what they test is a signature over XML and the
// key that made it, and several of them need the pair from synchronous code.
//
// It is a TEST FIXTURE, not a certificate anybody should copy: no KeyUsage,
// no basicConstraints, no key identifiers. For a certificate that is meant to
// look like one, use x509.selfSignedCertPem() with a profile.
// ---------------------------------------------------------------------------
var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "xml_test_keypair",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).LOG_LEVEL || "info";
    } catch (e) {
      return "info";
    }
  })()
});

var forge = require("node-forge");

function generateKeyPair(bits, cn) {
  log.debug("Entering generateKeyPair(). cn=" + cn);
  var kp = forge.pki.rsa.generateKeyPair({ bits: bits || 2048, e: 0x10001 });
  var cert = forge.pki.createCertificate();
  cert.publicKey = kp.publicKey;
  cert.serialNumber = "01";
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setFullYear(
    cert.validity.notBefore.getFullYear() + 5);
  var attrs = [{ name: "commonName", value: cn || "xml-test-key" }];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.sign(kp.privateKey, forge.md.sha256.create());
  log.debug("Leaving generateKeyPair().");
  return {
    privateKeyPem: forge.pki.privateKeyToPem(kp.privateKey).trim() + "\n",
    publicKeyPem: forge.pki.publicKeyToPem(kp.publicKey).trim() + "\n",
    certPem: forge.pki.certificateToPem(cert).trim() + "\n"
  };
}

module.exports = {
  generateKeyPair: generateKeyPair
};
