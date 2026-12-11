// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: wstrust_key_formats.js
//
// ---------------------------------------------------------------------------
// THE KEY AND CERTIFICATE FORMATS THE TWO WS-TRUST PAGES READ, BEYOND RSA.
// Pure node: no browser, no IdP. The subjects are the modules the pages run —
// client/src/key_import.js, client/src/pq_xml_keys.js,
// client/src/wss_verify.js, client/src/xmldsig_pqc.js and common/xmldsig.js —
// driven the way wstrust_tools.js and wstrust_response.js drive them.
//
//   A  EC keys (P-256, P-384, P-521) as SEC1 PEM and DER, PKCS#8, PKCS#8 DER,
//      encrypted PKCS#8 and PKCS#12 (AES and 3DES), written by OpenSSL; every
//      one signs a WS-Security request under ecdsa-sha256/384/512, and each
//      signature is r || s of the curve's size and VERIFIED BY xml-crypto with
//      node's own ECDSA (dsaEncoding ieee-p1363) — an independent reader of
//      the canonicalization, the digests and the signature encoding — and by
//      the response page's verifier. A tampered body fails both.
//   B  EdDSA: Ed25519 and Ed448 keys and certificates from OpenSSL, signing
//      under RFC 9231's eddsa-ed25519 / eddsa-ed448, verified the same two
//      ways; a key of the wrong kind for the method is refused by name.
//   C  ECDH-ES (XML Encryption 1.1): a response encrypted to an EC requester
//      certificate in iya-sts's own form, WRITTEN HERE BY HAND with node's
//      crypto, opens with the EC key read from a PKCS#12; what the debugger
//      encrypts to an EC certificate is opened by hand with node's crypto;
//      the direct-agreement form (no EncryptedKey) opens; the wrong EC key
//      does not.
//   D  ML-DSA-65 and SLH-DSA: the seed, both and expandedKey PKCS#8 forms,
//      PKCS#8 DER, encrypted PKCS#8 and PKCS#12, each signing a WS-Security
//      request that the response page's verifier accepts — and, where node's
//      OpenSSL is 3.5 (the tests image), that OpenSSL verifies. An expanded
//      key with somebody else's certificate is refused.
//   E  ML-KEM-768: seed, both and expandedKey PKCS#8, encrypted PKCS#8 and a
//      PKCS#12 holding an ML-KEM key and its RFC 9935 certificate, each opening
//      a message encrypted to that certificate.
//   F  the status lines: describePrivateKey() and describeCertificateKey()
//      name what was loaded.
//
// Fixtures are made at run time, in a temporary directory removed at the
// end, so nothing secret is in the repository. OpenSSL here is whatever is on
// the PATH (3.0 on a development host, newer in the image); it writes the
// classical files only, and the post-quantum ones come from this project's
// writers with node 24's OpenSSL 3.5 as the cross-check where it exists
// (tests/openssl35.js says why).
// ---------------------------------------------------------------------------

const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const Module = require("module");
const childProcess = require("child_process");
const bunyan = require("bunyan");
const { program } = require("commander");

program.option("--url <url>", "ignored; this test needs no server").parse();

const log = bunyan.createLogger({
  name: "wstrust_key_formats",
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

// client/src modules require "./xmldsig", which the bundles and the tests
// image stage beside them and a checkout keeps in common/ — the arrangement
// tests/wstrust_response_security.js makes, for the same one file.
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
const oracle = require("./openssl35.js");
const { SignedXml } = require("xml-crypto");
const forge = xd.forge;

let pass = 0;
let fail = 0;
let notes = 0;
function check(name, ok, detail) {
  if (ok) {
    pass++;
    log.info("  PASS  " + name + (detail ? "  -> " + detail : ""));
  } else {
    fail++;
    log.error("  FAIL  " + name + (detail ? "  -> " + detail : ""));
  }
}

function note(text) {
  notes++;
  log.info("  NOTE  " + text);
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

let scratch = null;
function tempDir() {
  log.debug("Entering tempDir().");
  if (!scratch) {
    scratch = fs.mkdtempSync(path.join(os.tmpdir(), "wst-key-formats-"));
  }
  log.debug("Leaving tempDir().");
  return scratch;
}

function file(name) {
  log.debug("Entering file(). " + name);
  log.debug("Leaving file().");
  return path.join(tempDir(), name);
}

let opensslWorks = null;
function haveOpenssl() {
  log.debug("Entering haveOpenssl().");
  if (opensslWorks === null) {
    try {
      childProcess.execFileSync("openssl", ["version"], { stdio: "pipe" });
      opensslWorks = true;
    } catch (e) {
      log.debug("Caught in haveOpenssl(): " + e.message);
      opensslWorks = false;
    }
  }
  log.debug("Leaving haveOpenssl(). " + opensslWorks);
  return opensslWorks;
}

function openssl(args) {
  log.debug("Entering openssl(). " + args.join(" "));
  const out = childProcess.execFileSync("openssl", args, { stdio: "pipe" });
  log.debug("Leaving openssl().");
  return out;
}

// A key, its self-signed certificate and every file form a person might
// hold them in, written by OpenSSL. `genArgs` are genpkey's algorithm
// arguments.
function opensslPair(name, genArgs, digest) {
  log.debug("Entering opensslPair(). " + name);
  const key = file(name + ".key");
  const cert = file(name + ".crt");
  openssl(["genpkey"].concat(genArgs).concat(["-out", key]));
  const req = ["req", "-x509", "-new", "-key", key, "-subj",
               "/CN=wst-" + name, "-days", "30", "-out", cert];
  if (digest) {
    req.push("-" + digest);
  }
  openssl(req);
  const forms = {
    pkcs8: fs.readFileSync(key, "utf8"),
    cert: fs.readFileSync(cert, "utf8"),
    certDer: openssl(["x509", "-in", cert, "-outform", "DER"]),
    pkcs8Der: openssl(["pkcs8", "-topk8", "-nocrypt", "-in", key,
                       "-outform", "DER"]),
    // What `openssl pkey -outform DER` writes: SEC1 for EC, the
    // traditional form rather than PKCS#8.
    tradDer: openssl(["pkey", "-in", key, "-outform", "DER"]),
    enc8: openssl(["pkcs8", "-topk8", "-in", key, "-v2", "aes-256-cbc",
                   "-passout", "pass:keypw"]).toString("utf8")
  };
  try {
    forms.sec1 = openssl(["ec", "-in", key]).toString("utf8");
  } catch (e) {
    log.debug("Caught in opensslPair(): not EC (" + e.message + ")");
    forms.sec1 = null;
  }
  const p12 = file(name + ".p12");
  openssl(["pkcs12", "-export", "-inkey", key, "-in", cert, "-name",
           "wst " + name, "-passout", "pass:p12pw", "-out", p12]);
  forms.p12 = fs.readFileSync(p12);
  const p12des = file(name + "-3des.p12");
  try {
    openssl(["pkcs12", "-export", "-inkey", key, "-in", cert,
             "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES",
             "-macalg", "sha1", "-passout", "pass:p12pw", "-out", p12des]);
    forms.p12des = fs.readFileSync(p12des);
  } catch (e) {
    log.debug("Caught in opensslPair(): no 3DES PKCS#12 (" + e.message + ")");
    forms.p12des = null;
  }
  log.debug("Leaving opensslPair().");
  return forms;
}

// The same, without an `openssl` binary: node writes the key forms and
// x509.js the certificate. Used only when the binary is missing, and said.
async function nodePair(name, type, options, sigAlg) {
  log.debug("Entering nodePair(). " + name);
  const kp = crypto.generateKeyPairSync(type, options || {});
  const pkcs8 = kp.privateKey.export({ type: "pkcs8", format: "pem" });
  const cert = await x509.selfSignedCertPem({ subject: "CN=wst-" + name,
      publicPem: kp.publicKey.export({ type: "spki", format: "pem" }),
      privatePem: pkcs8, signatureAlg: sigAlg,
      profile: "digital-signature" });
  const forms = {
    pkcs8: pkcs8, cert: cert,
    certDer: Buffer.from(cert.replace(/-----[^-]+-----|\s/g, ""), "base64"),
    pkcs8Der: kp.privateKey.export({ type: "pkcs8", format: "der" }),
    tradDer: type === "ec" ? kp.privateKey.export({ type: "sec1",
                                                    format: "der" }) : null,
    enc8: kp.privateKey.export({ type: "pkcs8", format: "pem",
                                 cipher: "aes-256-cbc",
                                 passphrase: "keypw" }),
    sec1: type === "ec" ? kp.privateKey.export({ type: "sec1",
                                                 format: "pem" }) : null,
    p12: Buffer.from(await km.buildPkcs12({ privatePem: pkcs8,
        certs: [cert], password: "p12pw" })),
    p12des: null
  };
  log.debug("Leaving nodePair().");
  return forms;
}

// ---------------------------------------------------------------------------
// The SOAP request and the independent verifier
// ---------------------------------------------------------------------------

const WSU = "http://docs.oasis-open.org/wss/2004/01/" +
    "oasis-200401-wss-wssecurity-utility-1.0.xsd";
const WSSE = "http://docs.oasis-open.org/wss/2004/01/" +
    "oasis-200401-wss-wssecurity-secext-1.0.xsd";
const WST = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";
const SOAP = "http://www.w3.org/2003/05/soap-envelope";
const DSIG_MORE = "http://www.w3.org/2001/04/xmldsig-more#";
const EDDSA_25519 = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
const EDDSA_448 = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448";

function soapRequest() {
  log.debug("Entering soapRequest().");
  const now = new Date();
  const later = new Date(now.getTime() + 5 * 60 * 1000);
  log.debug("Leaving soapRequest().");
  return '<soap:Envelope xmlns:soap="' + SOAP + '" xmlns:wsu="' + WSU +
      '"><soap:Header><wsse:Security xmlns:wsse="' + WSSE + '">' +
      '<wsu:Timestamp wsu:Id="ts-1"><wsu:Created>' + now.toISOString() +
      '</wsu:Created><wsu:Expires>' + later.toISOString() + '</wsu:Expires>' +
      '</wsu:Timestamp></wsse:Security></soap:Header>' +
      '<soap:Body wsu:Id="body-1"><wst:RequestSecurityToken xmlns:wst="' +
      WST + '"><wst:RequestType>' + WST + '/Issue</wst:RequestType>' +
      '</wst:RequestSecurityToken></soap:Body></soap:Envelope>';
}

function signRequest(keyOpts, sigAlg) {
  log.debug("Entering signRequest(). " + sigAlg);
  log.debug("Leaving signRequest().");
  return xd.signWsSecurity(soapRequest(), Object.assign({
    sigAlg: sigAlg, signTimestamp: true
  }, keyOpts));
}

// xml-crypto's algorithm classes for what its defaults lack: ECDSA (as
// XMLDSIG encodes it, r || s — node's dsaEncoding ieee-p1363), EdDSA, and
// the SHA-384 digest. The cryptography is node's OpenSSL; the
// canonicalization and the reference digests are xml-crypto's. Nothing of
// this project's is involved.
function ecdsaClass(uri, hash) {
  log.debug("Entering ecdsaClass(). " + uri);
  log.debug("Leaving ecdsaClass().");
  return function () {
    this.verifySignature = function (material, key, signatureValue) {
      return crypto.verify(hash, Buffer.from(material, "utf8"),
          { key: key, dsaEncoding: "ieee-p1363" },
          Buffer.from(signatureValue, "base64"));
    };
    this.getAlgorithmName = function () {
      return uri;
    };
  };
}

function eddsaClass(uri) {
  log.debug("Entering eddsaClass(). " + uri);
  log.debug("Leaving eddsaClass().");
  return function () {
    this.verifySignature = function (material, key, signatureValue) {
      return crypto.verify(null, Buffer.from(material, "utf8"), key,
          Buffer.from(signatureValue, "base64"));
    };
    this.getAlgorithmName = function () {
      return uri;
    };
  };
}

function Sha384() {
  log.debug("Entering Sha384().");
  this.getHash = function (xml) {
    return crypto.createHash("sha384").update(xml, "utf8").digest("base64");
  };
  this.getAlgorithmName = function () {
    return DSIG_MORE + "sha384";
  };
  log.debug("Leaving Sha384().");
}

function verifyWithXmlCrypto(signedXml, certPem) {
  log.debug("Entering verifyWithXmlCrypto().");
  const doc = new DOMParser().parseFromString(signedXml, "text/xml");
  const sigNode = doc.getElementsByTagNameNS(xd.DS_NS, "Signature")[0];
  if (!sigNode) {
    log.debug("Leaving verifyWithXmlCrypto(). No signature.");
    return { ok: false, detail: "no <Signature>" };
  }
  const sig = new SignedXml();
  sig.publicCert = certPem;
  sig.SignatureAlgorithms[DSIG_MORE + "ecdsa-sha256"] =
      ecdsaClass(DSIG_MORE + "ecdsa-sha256", "sha256");
  sig.SignatureAlgorithms[DSIG_MORE + "ecdsa-sha384"] =
      ecdsaClass(DSIG_MORE + "ecdsa-sha384", "sha384");
  sig.SignatureAlgorithms[DSIG_MORE + "ecdsa-sha512"] =
      ecdsaClass(DSIG_MORE + "ecdsa-sha512", "sha512");
  sig.SignatureAlgorithms[EDDSA_25519] = eddsaClass(EDDSA_25519);
  sig.SignatureAlgorithms[EDDSA_448] = eddsaClass(EDDSA_448);
  sig.HashAlgorithms[DSIG_MORE + "sha384"] = Sha384;
  sig.loadSignature(sigNode);
  let ok = false;
  let detail = "";
  try {
    ok = sig.checkSignature(signedXml);
  } catch (e) {
    log.debug("Caught in verifyWithXmlCrypto(): " + e.message);
    detail = e.message;
    ok = false;
  }
  log.debug("Leaving verifyWithXmlCrypto(). " + ok);
  return { ok: ok, detail: detail };
}

function signatureBytes(signedXml) {
  log.debug("Entering signatureBytes().");
  const m = /<ds:SignatureValue>([^<]+)<\/ds:SignatureValue>/
    .exec(signedXml);
  log.debug("Leaving signatureBytes().");
  return m ? Buffer.from(m[1], "base64") : Buffer.alloc(0);
}

function tamper(signedXml) {
  log.debug("Entering tamper().");
  log.debug("Leaving tamper().");
  return signedXml.replace("/Issue</wst:RequestType>",
                           "/Cancel</wst:RequestType>");
}

// The response page's verifier over a signed request — the same function
// that checks an STS's answer.
function pageVerifies(signedXml) {
  log.debug("Entering pageVerifies().");
  const r = wv.verifyMessageSignature(signedXml, {});
  log.debug("Leaving pageVerifies(). " + r.valid);
  return r;
}

// ---------------------------------------------------------------------------
// A: EC
// ---------------------------------------------------------------------------

const CURVES = [
  { name: "p256", curve: "P-256", openssl: "P-256", node: "prime256v1",
    size: 32, cert: "sha256-ecdsa", digest: "sha256" },
  { name: "p384", curve: "P-384", openssl: "P-384", node: "secp384r1",
    size: 48, cert: "sha384-ecdsa", digest: "sha384" },
  { name: "p521", curve: "P-521", openssl: "P-521", node: "secp521r1",
    size: 66, cert: "sha512-ecdsa", digest: "sha512" }
];

async function ecForms(c) {
  log.debug("Entering ecForms(). " + c.curve);
  let forms;
  if (haveOpenssl()) {
    forms = opensslPair("ec-" + c.name, ["-algorithm", "EC", "-pkeyopt",
        "ec_paramgen_curve:" + c.openssl], c.digest);
  } else {
    forms = await nodePair("ec-" + c.name, "ec",
                           { namedCurve: c.node }, c.cert);
  }
  log.debug("Leaving ecForms().");
  return forms;
}

async function sectionEc() {
  log.debug("Entering sectionEc().");
  log.info("== A: EC keys and certificates, ECDSA signing ==");
  if (!haveOpenssl()) {
    note("no openssl binary: the EC fixtures are node's and x509.js's");
  }
  const ecFixtures = {};
  for (const c of CURVES) {
    const f = await ecForms(c);
    ecFixtures[c.name] = f;
    const want = "EC " + c.curve;
    const reads = [
      ["PKCS#8 PEM", f.pkcs8, ""],
      ["SEC1 PEM", f.sec1, ""],
      ["PKCS#8 DER bytes", new Uint8Array(f.pkcs8Der), ""],
      ["PKCS#8 bare base64", f.pkcs8Der.toString("base64"), ""],
      ["SEC1 DER bytes", f.tradDer && new Uint8Array(f.tradDer), ""],
      ["SEC1 bare base64", f.tradDer && f.tradDer.toString("base64"), ""],
      ["encrypted PKCS#8", f.enc8, "keypw"]
    ];
    reads.forEach(function (r) {
      if (!r[1]) {
        return;
      }
      try {
        const read = ki.readPrivateKey(r[1], r[2]);
        check("A " + c.curve + " " + r[0] + " reads", read.description === want,
              read.description + ", " + read.source);
      } catch (e) {
        check("A " + c.curve + " " + r[0] + " reads", false, e.message);
      }
    });
    const certs = ki.readCertificates(new Uint8Array(f.certDer));
    check("A " + c.curve + " DER certificate reads", certs.length === 1 &&
          ki.describeCertificateKey(certs[0]) === want,
          ki.describeCertificateKey(certs[0]));
    [["AES PKCS#12", f.p12], ["3DES PKCS#12", f.p12des]].forEach(
        function (p) {
          if (!p[1]) {
            note(c.curve + " " + p[0] + " not written here");
            return;
          }
          try {
            const r = ki.readPkcs12(new Uint8Array(p[1]), "p12pw");
            check("A " + c.curve + " " + p[0] + ": key and certificate",
                  r.description === want && !!r.certPem &&
                  ki.certificateMatchesKey(r.certPem, r.key),
                  r.description + (r.friendlyName ? ' "' + r.friendlyName +
                                   '"' : ''));
          } catch (e) {
            check("A " + c.curve + " " + p[0], false, e.message);
          }
        });
    const read = ki.readPrivateKey(f.enc8, "keypw");
    for (const h of ["sha256", "sha384", "sha512"]) {
      const uri = DSIG_MORE + "ecdsa-" + h;
      let signed;
      try {
        signed = signRequest({ privateKeyPem: read.pem, certPem: f.cert },
                             uri);
      } catch (e) {
        check("A " + c.curve + " ecdsa-" + h + " signs", false, e.stack);
        continue;
      }
      const sig = signatureBytes(signed);
      check("A " + c.curve + " ecdsa-" + h + " is r || s, " +
            (2 * c.size) + " octets", sig.length === 2 * c.size,
            sig.length + " octets");
      const xc = verifyWithXmlCrypto(signed, f.cert);
      check("A " + c.curve + " ecdsa-" + h + " verified by xml-crypto " +
            "(node ECDSA)", xc.ok, xc.detail);
      const pv = pageVerifies(signed);
      check("A " + c.curve + " ecdsa-" + h + " verified by the response " +
            "page", pv.valid, pv.error || "");
      if (h === c.digest) {
        const bad = tamper(signed);
        check("A " + c.curve + " tampered: xml-crypto refuses",
              !verifyWithXmlCrypto(bad, f.cert).ok);
        check("A " + c.curve + " tampered: the response page refuses",
              !pageVerifies(bad).valid);
      }
    }
  }
  // The wrong kind of key for the method is named, not signed.
  try {
    signRequest({ privateKeyPem: ki.readPrivateKey(
        ecFixtures.p256.pkcs8).pem, certPem: ecFixtures.p256.cert },
        DSIG_MORE + "rsa-sha256");
    check("A an EC key under RSA-SHA256 is refused", false, "signed");
  } catch (e) {
    check("A an EC key under RSA-SHA256 is refused", /not RSA/.test(
        e.message), e.message);
  }
  log.debug("Leaving sectionEc().");
  return ecFixtures;
}

// ---------------------------------------------------------------------------
// B: EdDSA
// ---------------------------------------------------------------------------

async function sectionEdDsa() {
  log.debug("Entering sectionEdDsa().");
  log.info("== B: Ed25519 and Ed448 ==");
  const cases = [["Ed25519", EDDSA_25519, "ed25519"],
                 ["Ed448", EDDSA_448, "ed448"]];
  const keys = {};
  for (const c of cases) {
    let f;
    if (haveOpenssl()) {
      f = opensslPair(c[2], ["-algorithm", c[0]], null);
    } else if (c[0] === "Ed25519") {
      f = await nodePair(c[2], "ed25519", {}, "ed25519");
    } else {
      note("Ed448: no openssl binary and no Ed448 certificate writer here");
      continue;
    }
    keys[c[0]] = f;
    try {
      const r = ki.readPkcs12(new Uint8Array(f.p12), "p12pw");
      check("B " + c[0] + " PKCS#12 reads", r.description === c[0] &&
            !!r.certPem, r.description);
      const enc = ki.readPrivateKey(f.enc8, "keypw");
      const signed = signRequest({ privateKeyPem: enc.pem,
                                   certPem: r.certPem }, c[1]);
      const xc = verifyWithXmlCrypto(signed, f.cert);
      check("B " + c[0] + " verified by xml-crypto (node EdDSA)", xc.ok,
            xc.detail);
      const pv = pageVerifies(signed);
      check("B " + c[0] + " verified by the response page", pv.valid,
            pv.error || "");
      check("B " + c[0] + " tampered is refused",
            !verifyWithXmlCrypto(tamper(signed), f.cert).ok &&
            !pageVerifies(tamper(signed)).valid);
    } catch (e) {
      check("B " + c[0], false, e.stack);
    }
  }
  if (keys.Ed25519) {
    try {
      signRequest({ privateKeyPem: ki.readPrivateKey(keys.Ed25519.pkcs8).pem,
                    certPem: keys.Ed25519.cert }, EDDSA_448);
      check("B an Ed25519 key under eddsa-ed448 is refused", false,
            "signed");
    } catch (e) {
      check("B an Ed25519 key under eddsa-ed448 is refused",
            /Ed448/.test(e.message), e.message);
    }
  }
  log.debug("Leaving sectionEdDsa().");
}

// ---------------------------------------------------------------------------
// C: ECDH-ES
// ---------------------------------------------------------------------------

const XENC = "http://www.w3.org/2001/04/xmlenc#";
const XENC11 = "http://www.w3.org/2009/xmlenc11#";
const DS = "http://www.w3.org/2000/09/xmldsig#";
const OIDS = { "P-256": "urn:oid:1.2.840.10045.3.1.7",
               "P-384": "urn:oid:1.3.132.0.34",
               "P-521": "urn:oid:1.3.132.0.35" };

// Section 5.4.1's KDF, by hand: counter (32-bit big-endian, from 1) || Z ||
// OtherInfo, one digest per round.
function concatKdf(hash, z, length, otherInfo) {
  log.debug("Entering concatKdf().");
  const blocks = [];
  let have = 0;
  for (let i = 1; have < length; i++) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(i);
    const d = crypto.createHash(hash).update(Buffer.concat([counter, z,
        otherInfo])).digest();
    blocks.push(d);
    have += d.length;
  }
  log.debug("Leaving concatKdf().");
  return Buffer.concat(blocks).subarray(0, length);
}

// What iya-sts's encryptElement() writes for an EC recipient
// (common/crypto.js), written again here with node's crypto: an ephemeral
// pair, ECDH, ConcatKDF(SHA-256, AlgorithmID = the wrap URI), kw-aes256, and
// AES-256-GCM content. `direct` writes the other form iya-sts reads: the
// AgreementMethod straight under EncryptedData/KeyInfo, its agreed key the
// content key.
function iyaStsEcdhEs(plaintext, certPem, curve, direct) {
  log.debug("Entering iyaStsEcdhEs(). " + curve);
  const recipient = crypto.createPublicKey(certPem);
  const nodeCurve = { "P-256": "prime256v1", "P-384": "secp384r1",
                      "P-521": "secp521r1" }[curve];
  const eph = crypto.generateKeyPairSync("ec", { namedCurve: nodeCurve });
  const z = crypto.diffieHellman({ privateKey: eph.privateKey,
                                   publicKey: recipient });
  const wrapUri = XENC + "kw-aes256";
  const gcmUri = XENC11 + "aes256-gcm";
  const algId = Buffer.from(direct ? gcmUri : wrapUri, "utf8");
  const kek = concatKdf("sha256", z, 32, algId);
  const cek = direct ? kek : crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const gcm = crypto.createCipheriv("aes-256-gcm", cek, iv);
  const body = Buffer.concat([gcm.update(Buffer.from(plaintext, "utf8")),
                              gcm.final(), gcm.getAuthTag()]);
  const jwk = eph.publicKey.export({ format: "jwk" });
  const point = Buffer.concat([Buffer.from([4]),
      Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
  const certB64 = certPem.replace(/-----[^-]+-----|\s/g, "");
  const agreement = '<xenc:AgreementMethod Algorithm="' + XENC11 +
      'ECDH-ES"><xenc11:KeyDerivationMethod xmlns:xenc11="' + XENC11 +
      '" Algorithm="' + XENC11 + 'ConcatKDF"><xenc11:ConcatKDFParams ' +
      'AlgorithmID="00' + algId.toString("hex").toUpperCase() +
      '" PartyUInfo="00" PartyVInfo="00"><ds:DigestMethod Algorithm="' +
      XENC + 'sha256"/></xenc11:ConcatKDFParams>' +
      '</xenc11:KeyDerivationMethod><xenc:OriginatorKeyInfo><ds:KeyValue>' +
      '<dsig11:ECKeyValue xmlns:dsig11="http://www.w3.org/2009/xmldsig11#">' +
      '<dsig11:NamedCurve URI="' + OIDS[curve] + '"/><dsig11:PublicKey>' +
      point.toString("base64") + '</dsig11:PublicKey></dsig11:ECKeyValue>' +
      '</ds:KeyValue></xenc:OriginatorKeyInfo><xenc:RecipientKeyInfo>' +
      '<ds:X509Data><ds:X509Certificate>' + certB64 +
      '</ds:X509Certificate></ds:X509Data></xenc:RecipientKeyInfo>' +
      '</xenc:AgreementMethod>';
  let keyInfo;
  if (direct) {
    keyInfo = agreement;
  } else {
    const wrapper = crypto.createCipheriv("id-aes256-wrap", kek,
        Buffer.from("A6A6A6A6A6A6A6A6", "hex"));
    const wrapped = Buffer.concat([wrapper.update(cek), wrapper.final()]);
    keyInfo = '<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="' +
        wrapUri + '"/><ds:KeyInfo>' + agreement + '</ds:KeyInfo>' +
        '<xenc:CipherData><xenc:CipherValue>' + wrapped.toString("base64") +
        '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>';
  }
  log.debug("Leaving iyaStsEcdhEs().");
  return '<xenc:EncryptedData xmlns:xenc="' + XENC + '" Type="' + XENC +
      'Element"><xenc:EncryptionMethod Algorithm="' + gcmUri + '"/>' +
      '<ds:KeyInfo xmlns:ds="' + DS + '">' + keyInfo + '</ds:KeyInfo>' +
      '<xenc:CipherData><xenc:CipherValue>' +
      Buffer.concat([iv, body]).toString("base64") +
      '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>';
}

// Open what the debugger wrote to an EC certificate, by hand with node.
function openByHand(encXml, keyPem) {
  log.debug("Entering openByHand().");
  const doc = new DOMParser().parseFromString(encXml, "application/xml");
  const first = function (root, local) {
    return root.getElementsByTagNameNS("*", local)[0];
  };
  const ek = first(doc, "EncryptedKey");
  const wrapUri = first(ek, "EncryptionMethod").getAttribute("Algorithm");
  const params = first(ek, "ConcatKDFParams");
  const algId = Buffer.from(params.getAttribute("AlgorithmID"), "hex")
    .subarray(1);
  const point = Buffer.from(first(ek, "PublicKey").textContent, "base64");
  const curve = Object.keys(OIDS).filter(function (k) {
    return OIDS[k] === first(ek, "NamedCurve").getAttribute("URI");
  })[0];
  const size = { "P-256": 32, "P-384": 48, "P-521": 66 }[curve];
  const originator = crypto.createPublicKey({ format: "jwk", key: {
    kty: "EC", crv: curve,
    x: point.subarray(1, 1 + size).toString("base64url"),
    y: point.subarray(1 + size).toString("base64url") } });
  const z = crypto.diffieHellman({ privateKey: crypto.createPrivateKey(keyPem),
                                   publicKey: originator });
  const bytes = { "kw-aes128": 16, "kw-aes192": 24, "kw-aes256": 32 }[
      wrapUri.split("#")[1]];
  const kek = concatKdf("sha256", z, bytes, algId);
  const wrapped = Buffer.from(first(first(ek, "CipherData"),
                                    "CipherValue").textContent, "base64");
  const unwrapper = crypto.createDecipheriv("id-aes" + (bytes * 8) +
      "-wrap", kek, Buffer.from("A6A6A6A6A6A6A6A6", "hex"));
  const cek = Buffer.concat([unwrapper.update(wrapped), unwrapper.final()]);
  const cvs = doc.getElementsByTagNameNS("*", "CipherValue");
  const data = Buffer.from(cvs[cvs.length - 1].textContent, "base64");
  const gcm = crypto.createDecipheriv("aes-" + (cek.length * 8) + "-gcm",
      cek, data.subarray(0, 12));
  gcm.setAuthTag(data.subarray(data.length - 16));
  const plain = Buffer.concat([gcm.update(data.subarray(12,
      data.length - 16)), gcm.final()]).toString("utf8");
  log.debug("Leaving openByHand().");
  return plain;
}

function responseWithBody(encryptedXml) {
  log.debug("Entering responseWithBody().");
  log.debug("Leaving responseWithBody().");
  return '<soap:Envelope xmlns:soap="' + SOAP + '" xmlns:wsu="' + WSU +
      '"><soap:Header><wsse:Security xmlns:wsse="' + WSSE + '"/>' +
      '</soap:Header><soap:Body wsu:Id="body-1">' + encryptedXml +
      '</soap:Body></soap:Envelope>';
}

const RSTR = '<wst:RequestSecurityTokenResponseCollection xmlns:wst="' + WST +
    '"><wst:RequestSecurityTokenResponse><wst:RequestedSecurityToken>' +
    '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' +
    'ID="_ec1" Version="2.0" IssueInstant="2026-12-11T00:00:00Z">' +
    '<saml:Issuer>https://sts.example/</saml:Issuer><saml:Subject>' +
    '<saml:NameID>reader</saml:NameID></saml:Subject></saml:Assertion>' +
    '</wst:RequestedSecurityToken></wst:RequestSecurityTokenResponse>' +
    '</wst:RequestSecurityTokenResponseCollection>';

function sectionEcdhEs(ec) {
  log.debug("Entering sectionEcdhEs().");
  log.info("== C: ECDH-ES (XML Encryption 1.1) ==");
  for (const c of CURVES) {
    const f = ec[c.name];
    const p12 = ki.readPkcs12(new Uint8Array(f.p12), "p12pw");
    try {
      const response = responseWithBody(iyaStsEcdhEs(RSTR, f.cert, c.curve,
                                                     false));
      const opened = wv.decryptMessage(response,
                                       { privateKeyPem: p12.privateKeyPem });
      check("C " + c.curve + " iya-sts's ECDH-ES form, written by hand, " +
            "opens with the PKCS#12's key", opened.opened.length === 1 &&
            /<saml:NameID>reader</.test(opened.xml),
            opened.errors.join(" "));
    } catch (e) {
      check("C " + c.curve + " iya-sts's ECDH-ES form", false, e.stack);
    }
    try {
      const direct = iyaStsEcdhEs(RSTR, f.cert, c.curve, true);
      const back = xd.decryptXml(direct, { privateKeyPem: p12.privateKeyPem });
      check("C " + c.curve + " the direct-agreement form opens",
            /<saml:NameID>reader</.test(back));
    } catch (e) {
      check("C " + c.curve + " the direct-agreement form", false, e.stack);
    }
    try {
      const ours = xd.encryptXml(RSTR, { certPem: f.cert,
          dataAlg: XENC11 + "aes256-gcm", keyAlg: XENC11 + "rsa-oaep" });
      check("C " + c.curve + " the debugger agrees with ECDH-ES for an EC " +
            "certificate, whatever the transport menu says",
            ours.indexOf(XENC11 + "ECDH-ES") > 0 &&
            ours.indexOf(XENC + "kw-aes256") > 0 &&
            ours.indexOf("rsa-oaep") < 0);
      check("C " + c.curve + " ...and node opens it by hand",
            /<saml:NameID>reader</.test(openByHand(ours, f.pkcs8)));
      const back = xd.decryptXml(ours, { privateKeyPem: p12.privateKeyPem });
      check("C " + c.curve + " ...and so does the response page",
            /<saml:NameID>reader</.test(back));
    } catch (e) {
      check("C " + c.curve + " the debugger's ECDH-ES", false, e.stack);
    }
  }
  try {
    const toP256 = iyaStsEcdhEs(RSTR, ec.p256.cert, "P-256", false);
    const other = crypto.generateKeyPairSync("ec",
        { namedCurve: "prime256v1" }).privateKey
      .export({ type: "pkcs8", format: "pem" });
    let refused = "";
    try {
      xd.decryptXml(toP256, { privateKeyPem: other });
    } catch (e) {
      refused = e.message;
    }
    check("C the wrong P-256 key does not open it", refused !== "", refused);
    let curveRefused = "";
    try {
      xd.decryptXml(toP256, { privateKeyPem: ec.p384.pkcs8 });
    } catch (e) {
      curveRefused = e.message;
    }
    check("C a P-384 key is named as the wrong curve",
          /P-256/.test(curveRefused) && /P-384/.test(curveRefused),
          curveRefused);
  } catch (e) {
    check("C refusals", false, e.stack);
  }
  log.debug("Leaving sectionEcdhEs().");
}

// ---------------------------------------------------------------------------
// D: ML-DSA and SLH-DSA signing keys
// ---------------------------------------------------------------------------

// The canonical SignedInfo octets and the SignatureValue of a signed
// request, for the OpenSSL 3.5 cross-check.
function signedInfoAndValue(signedXml) {
  log.debug("Entering signedInfoAndValue().");
  const doc = new DOMParser().parseFromString(signedXml, "application/xml");
  const si = doc.getElementsByTagNameNS(xd.DS_NS, "SignedInfo")[0];
  log.debug("Leaving signedInfoAndValue().");
  return { octets: Buffer.from(xd.canonicalize(si), "utf8"),
           value: signatureBytes(signedXml) };
}

async function pqSigningCase(alg, forms) {
  log.debug("Entering pqSigningCase(). " + alg);
  const spec = xd.SIG_METHODS[xd.XMLDSIG_MORE_2026 + alg.toLowerCase()];
  const pair = await pqx.generateKeyPair(alg);
  const certPem = await x509.selfSignedCertPem({ subject: "CN=wst " + alg,
      publicPem: pqx.publicPem(alg, pair.pub),
      privatePem: pqx.privatePem(alg, pair.priv),
      signatureAlg: alg.toLowerCase(), profile: "digital-signature" });
  const texts = {};
  forms.forEach(function (form) {
    texts[form] = pqx.privatePem(alg, pair.priv,
                                 form === "raw" ? {} : { form: form });
  });
  for (const form of forms) {
    const pem = texts[form];
    const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64");
    const enc = cbytesPem(await km.encryptedPkcs8Der(new Uint8Array(der),
                                                     "keypw"),
                          "ENCRYPTED PRIVATE KEY");
    const p12 = ki.readPkcs12(new Uint8Array(await km.buildPkcs12({
      privatePem: pem, certs: [certPem], password: "p12pw",
      friendlyName: "wst " + alg })), "p12pw");
    check("D " + alg + " " + form + ": the PKCS#12 names it and keeps its " +
          "form", p12.description === alg && p12.privateKeyPem.replace(
          /\s/g, "") === pem.replace(/\s/g, "") && !!p12.certPem,
          p12.description);
    const inputs = [["PEM", pem, ""], ["bare base64 DER",
                    der.toString("base64"), ""],
                    ["encrypted PKCS#8", enc, "keypw"],
                    ["PKCS#12", p12.privateKeyPem, ""]];
    for (const input of inputs) {
      const label = "D " + alg + " " + form + " " + input[0];
      try {
        const opts = pqKeys.signingOptions(spec, input[1], p12.certPem,
            xdPqc.signerFor, null, input[2]);
        const signed = signRequest(opts, xd.XMLDSIG_MORE_2026 +
                                   alg.toLowerCase());
        const pv = pageVerifies(signed);
        check(label + " signs; the response page verifies", pv.valid &&
              signed.indexOf("BinarySecurityToken") > 0, pv.error || "");
        if (oracle.available() && input[0] === "PEM") {
          const parts = signedInfoAndValue(signed);
          check(label + ": node's OpenSSL 3.5 verifies the SignedInfo",
                oracle.verify(parts.octets,
                              oracle.publicKeyFromCertificate(certPem),
                              parts.value));
        }
      } catch (e) {
        check(label, false, e.stack);
      }
    }
    if (form === "expandedKey") {
      const otherPair = await pqx.generateKeyPair(alg);
      const otherCert = await x509.selfSignedCertPem({ subject: "CN=other",
          publicPem: pqx.publicPem(alg, otherPair.pub),
          privatePem: pqx.privatePem(alg, otherPair.priv),
          signatureAlg: alg.toLowerCase(), profile: "digital-signature" });
      try {
        pqKeys.signingOptions(spec, pem, otherCert, xdPqc.signerFor, null);
        check("D " + alg + " an expanded key with another's certificate " +
              "is refused", false, "accepted");
      } catch (e) {
        check("D " + alg + " an expanded key with another's certificate " +
              "is refused", /not one/.test(e.message), e.message);
      }
      try {
        pqKeys.signingOptions(spec, pem, "", xdPqc.signerFor, null);
        check("D " + alg + " an expanded key with no certificate is " +
              "refused", false, "accepted");
      } catch (e) {
        check("D " + alg + " an expanded key with no certificate is " +
              "refused", /certificate/.test(e.message), e.message);
      }
    }
  }
  try {
    pqKeys.signingOptions(spec, cbytesPem(await km.encryptedPkcs8Der(
        new Uint8Array(Buffer.from(texts[forms[0]].replace(
            /-----[^-]+-----|\s/g, ""), "base64")), "keypw"),
        "ENCRYPTED PRIVATE KEY"), certPem, xdPqc.signerFor, null, "");
    check("D " + alg + " an encrypted key with no password asks for one",
          false, "accepted");
  } catch (e) {
    check("D " + alg + " an encrypted key with no password asks for one",
          e.needsPassword === true, e.message);
  }
  log.debug("Leaving pqSigningCase().");
}

function cbytesPem(der, label) {
  log.debug("Entering cbytesPem(). " + label);
  const b64 = Buffer.from(der).toString("base64").replace(/(.{64})/g, "$1\n");
  log.debug("Leaving cbytesPem().");
  return "-----BEGIN " + label + "-----\n" + b64.trim() + "\n-----END " +
      label + "-----\n";
}

// A key OpenSSL 3.5 wrote (node's generator and exporter), read by the page.
async function opensslWrittenMlDsa() {
  log.debug("Entering opensslWrittenMlDsa().");
  if (!oracle.available()) {
    note("ML-DSA from another writer: " + oracle.unavailableReason());
    log.debug("Leaving opensslWrittenMlDsa(). No oracle.");
    return;
  }
  const kp = crypto.generateKeyPairSync("ml-dsa-65");
  const pem = kp.privateKey.export({ type: "pkcs8", format: "pem" });
  const spki = kp.publicKey.export({ type: "spki", format: "pem" });
  const certPem = await x509.selfSignedCertPem({ subject: "CN=openssl mldsa",
      publicPem: spki, privatePem: pem, signatureAlg: "ml-dsa-65",
      profile: "digital-signature" });
  const spec = xd.SIG_METHODS[xd.XMLDSIG_MORE_2026 + "ml-dsa-65"];
  try {
    const signed = signRequest(pqKeys.signingOptions(spec, pem, certPem,
        xdPqc.signerFor, null), xd.XMLDSIG_MORE_2026 + "ml-dsa-65");
    const parts = signedInfoAndValue(signed);
    check("D an ML-DSA-65 key OpenSSL 3.5 wrote signs, and OpenSSL " +
          "verifies it", oracle.verify(parts.octets, spki, parts.value));
  } catch (e) {
    check("D an ML-DSA-65 key OpenSSL 3.5 wrote", false, e.stack);
  }
  log.debug("Leaving opensslWrittenMlDsa().");
}

// ---------------------------------------------------------------------------
// E: ML-KEM decryption keys
// ---------------------------------------------------------------------------

async function sectionMlKem() {
  log.debug("Entering sectionMlKem().");
  log.info("== E: ML-KEM-768 decryption keys ==");
  const caPair = await pqx.generateKeyPair("ML-DSA-65");
  const caPriv = pqx.privatePem("ML-DSA-65", caPair.priv);
  const caCert = await x509.selfSignedCertPem({ subject: "CN=kem ca",
      publicPem: pqx.publicPem("ML-DSA-65", caPair.pub),
      privatePem: caPriv, signatureAlg: "ml-dsa-65",
      profile: "issuing-ca" });
  const kemPair = await pqx.generateKeyPair("ML-KEM-768");
  const kemCert = (await x509.issueCertificate({
    subject: "CN=ws-trust requester",
    subjectPublicKey: pqx.publicPem("ML-KEM-768", kemPair.pub),
    issuer: { certificatePem: caCert, privateKeyPem: caPriv,
              keyAlg: "ml-dsa-65" },
    issuerPrivateKey: caPriv,
    signatureAlg: "ml-dsa-65",
    notBefore: new Date(Date.UTC(2020, 0, 1)),
    notAfter: new Date(Date.UTC(2035, 0, 1)),
    extensions: x509.defaultExtensions("key-encipherment")
  })).pem;
  check("E the RFC 9935 certificate names its key",
        ki.describeCertificateKey(kemCert) === "ML-KEM-768",
        ki.describeCertificateKey(kemCert));
  const encOpts = pqKeys.kemEncryptionOptions(kemCert, xdPqc.kemFor);
  const sealed = responseWithBody(xd.encryptXml(RSTR, {
    dataAlg: XENC11 + "aes256-gcm", keyAlg: encOpts.keyAlg,
    kem: encOpts.kem, kemPublicKey: encOpts.kemPublicKey,
    type: XENC + "Element" }));
  for (const form of ["seed", "both", "expandedKey"]) {
    const pem = pqx.privatePem("ML-KEM-768", kemPair.priv, { form: form });
    const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64");
    const enc = cbytesPem(await km.encryptedPkcs8Der(new Uint8Array(der),
                                                     "keypw"),
                          "ENCRYPTED PRIVATE KEY");
    const p12 = ki.readPkcs12(new Uint8Array(await km.buildPkcs12({
      privatePem: pem, certs: [kemCert], password: "p12pw" })), "p12pw");
    check("E " + form + ": the PKCS#12 holds the ML-KEM-768 key and its " +
          "certificate", p12.description === "ML-KEM-768" &&
          !!p12.certPem, p12.description + ", " + p12.notes.join(" "));
    const inputs = [["PEM", pem, ""], ["bare base64 DER",
                    der.toString("base64"), ""],
                    ["encrypted PKCS#8", enc, "keypw"],
                    ["PKCS#12", p12.privateKeyPem, ""]];
    for (const input of inputs) {
      const label = "E ML-KEM-768 " + form + " " + input[0];
      try {
        const dec = pqKeys.kemDecryptionOptions(input[1], xdPqc.kemFor,
                                                input[2]);
        const opened = wv.decryptMessage(sealed, {
          kem: dec.kem, kemPrivateKey: dec.kemPrivateKey });
        check(label + " opens a message encrypted to the certificate",
              opened.opened.length === 1 &&
              /<saml:NameID>reader</.test(opened.xml),
              opened.errors.join(" "));
      } catch (e) {
        check(label, false, e.stack);
      }
    }
  }
  log.debug("Leaving sectionMlKem().");
}

// ---------------------------------------------------------------------------
// F: what the status lines say
// ---------------------------------------------------------------------------

async function sectionDescriptions(ec) {
  log.debug("Entering sectionDescriptions().");
  log.info("== F: the status lines ==");
  check("F an encrypted EC key without its password",
        /encrypted key/.test(ki.describePrivateKey(ec.p256.enc8, "")),
        ki.describePrivateKey(ec.p256.enc8, ""));
  check("F an encrypted EC key with it",
        ki.describePrivateKey(ec.p384.enc8, "keypw") ===
        "the EC P-384 key (encrypted PKCS#8)",
        ki.describePrivateKey(ec.p384.enc8, "keypw"));
  const pair = await pqx.generateKeyPair("ML-DSA-65");
  const expanded = pqx.privatePem("ML-DSA-65", pair.priv,
                                  { form: "expandedKey" });
  check("F an ML-DSA key without its seed is still named",
        ki.describePrivateKey(expanded, "") ===
        "the ML-DSA-65 key (PKCS#8)", ki.describePrivateKey(expanded, ""));
  check("F a seed ML-DSA key",
        /ML-DSA-65/.test(ki.describePrivateKey(
            pqx.privatePem("ML-DSA-65", pair.priv), "")),
        ki.describePrivateKey(pqx.privatePem("ML-DSA-65", pair.priv), ""));
  check("F an EC certificate's key",
        ki.describeCertificateKey(ec.p521.cert) === "EC P-521");
  log.debug("Leaving sectionDescriptions().");
}

async function main() {
  log.debug("Entering main().");
  let ec = null;
  try {
    ec = await sectionEc();
  } catch (e) {
    check("A EC", false, e.stack);
  }
  try {
    await sectionEdDsa();
  } catch (e) {
    check("B EdDSA", false, e.stack);
  }
  if (ec) {
    try {
      sectionEcdhEs(ec);
    } catch (e) {
      check("C ECDH-ES", false, e.stack);
    }
  }
  log.info("== D: ML-DSA and SLH-DSA signing keys ==");
  try {
    await pqSigningCase("ML-DSA-65", ["seed", "both", "expandedKey"]);
    await pqSigningCase("ML-DSA-44", ["seed"]);
    await pqSigningCase("SLH-DSA-SHA2-128s", ["raw"]);
    await opensslWrittenMlDsa();
  } catch (e) {
    check("D post-quantum signing", false, e.stack);
  }
  try {
    await sectionMlKem();
  } catch (e) {
    check("E ML-KEM", false, e.stack);
  }
  if (ec) {
    try {
      await sectionDescriptions(ec);
    } catch (e) {
      check("F descriptions", false, e.stack);
    }
  }
  if (scratch) {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
  log.info("wstrust_key_formats: " + pass + " passed, " + fail + " failed" +
           (notes ? ", " + notes + " note(s)" : ""));
  log.debug("Leaving main().");
  return fail;
}

main().then(function (failed) {
  process.exit(failed ? 1 : 0);
}, function (e) {
  log.error("wstrust_key_formats: " + (e && e.stack || e));
  process.exit(1);
});
