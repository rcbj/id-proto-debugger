// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// File: cert_viewer_fields.js
//
// ---------------------------------------------------------------------------
// THE CERTIFICATE VIEWER'S FIELDS, AND THE PROFILE EVERY MINTED CERTIFICATE
// CARRIES. Node only, no browser, never skipped.
//
// 1. x509.js's certificateFields() — what cert_viewer.js draws in its Fields
//    tab — read against certificates OPENSSL made, and checked field by field
//    against what node's X509Certificate and `openssl x509 -text` say about
//    the same bytes: version, serial, both signature AlgorithmIdentifiers,
//    DN attributes, the validity encodings (a 2050+ date must be a
//    GeneralizedTime), the key facts, every extension OID, the signature.
//    A viewer that agreed only with this codebase's own encoder would show
//    a self-consistent misreading of exactly the certificates somebody opens
//    it to look at: other people's.
// 2. cert_viewer.js's fieldsHtml() names every extension OID and escapes what
//    a certificate says, since a subject is attacker-chosen text.
// 3. Every certificate the debugger mints for a page carries the x509.js
//    profile for what the page uses the key for, read through the key's
//    family — and no file under client/src or common/ mints one any other way
//    (a node-forge createCertificate(), or a selfSignedCertPem() call with no
//    profile in it), which is how certificates with no extensions at all were
//    being handed to identity providers until 2026-12-11.
// ---------------------------------------------------------------------------

const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");
const nodeCrypto = require("crypto");
var appconfig = require(process.env.CONFIG_FILE);

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "cert_viewer_fields",
    level: appconfig.LOG_LEVEL || "info" });
log.info("Log initialized. logLevel=" + log.level());

const paths = require("./module_paths.js");
function clientModule(name) {
  log.debug("Entering clientModule(). name=" + name);
  const found = paths.requireSharedModule(
    [path.join(__dirname, "..", "client", "src", name),
     path.join(__dirname, name)],
    "client/src/" + name);
  log.debug("Leaving clientModule().");
  return found;
}

const keys = clientModule("key_material.js");
const x509 = clientModule("x509.js");
const certViewer = clientModule("cert_viewer.js");

const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "cert-viewer-"));

function openssl(args) {
  log.debug("Entering openssl(). " + args[0]);
  const out = execFileSync("openssl", args, { encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"] });
  log.debug("Leaving openssl().");
  return out;
}

// A certificate from `openssl req -x509` with the given key options and
// extra arguments, as PEM.
function opensslCert(name, keyArgs, extra) {
  log.debug("Entering opensslCert(). " + name);
  const keyFile = path.join(workDir, name + ".key");
  const certFile = path.join(workDir, name + ".pem");
  openssl(["req", "-x509", "-nodes", "-newkey"].concat(keyArgs)
    .concat(["-keyout", keyFile, "-out", certFile])
    .concat(extra));
  log.debug("Leaving opensslCert().");
  return fs.readFileSync(certFile, "utf8");
}

function opensslText(pem) {
  log.debug("Entering opensslText().");
  const file = path.join(workDir, "text.pem");
  fs.writeFileSync(file, pem);
  const out = openssl(["x509", "-in", file, "-noout", "-text"]);
  log.debug("Leaving opensslText().");
  return out;
}

function colonHexToPlain(text) {
  log.debug("Entering colonHexToPlain().");
  log.debug("Leaving colonHexToPlain().");
  return String(text || "").replace(/[^0-9a-fA-F]/g, "").toLowerCase();
}

// The extension OIDs in a certificate, from node's own parser of the DER:
// node exposes no extension list, so they are read out of the raw bytes
// with node-forge's ASN.1 reader, which is not the parser under test.
function extensionOidsOf(pem) {
  log.debug("Entering extensionOidsOf().");
  const forge = require("node-forge");
  const asn1 = forge.asn1;
  const der = new nodeCrypto.X509Certificate(pem).raw;
  const cert = asn1.fromDer(der.toString("binary"));
  const tbs = cert.value[0];
  const wrapped = tbs.value.filter(function (n) {
    return n.tagClass === asn1.Class.CONTEXT_SPECIFIC && n.type === 3;
  })[0];
  const out = wrapped ? wrapped.value[0].value.map(function (ext) {
    return asn1.derToOid(ext.value[0].value);
  }) : [];
  log.debug("Leaving extensionOidsOf(). " + out.length);
  return out;
}

const CASES = [
  { name: "rsa", keyArgs: ["rsa:3072"],
    extra: ["-subj", "/CN=rsa.example/O=Example Corp/C=US", "-days", "30",
            "-addext", "subjectAltName=DNS:rsa.example,IP:10.0.0.1",
            "-addext", "extendedKeyUsage=serverAuth,clientAuth",
            "-addext", "certificatePolicies=1.2.3.4"],
    key: { modulusBits: 3072, publicExponent: "65537" },
    sigParams: "NULL", spkiParams: "NULL" },
  { name: "ec-p384", keyArgs: ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"],
    extra: ["-subj", "/CN=ec.example", "-sha384", "-days", "30",
            "-addext", "keyUsage=critical,digitalSignature"],
    key: { namedCurve: "P-384 (secp384r1)", pointFormat: "uncompressed" },
    sigParams: "absent", spkiParams: /^OBJECT IDENTIFIER 1\.3\.132\.0\.34/ },
  { name: "ed25519", keyArgs: ["ed25519"],
    extra: ["-subj", "/CN=ed.example", "-days", "30"],
    key: {}, sigParams: "absent", spkiParams: "absent" },
  // Twenty-seven years: past 2049, so notAfter MUST be a GeneralizedTime
  // (RFC 5280 section 4.1.2.5) and the viewer must say so.
  { name: "long", keyArgs: ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
    extra: ["-subj", "/CN=long.example", "-days", "9900"],
    key: { namedCurve: "P-256 (prime256v1 / secp256r1)" },
    sigParams: "absent", notAfterEncoding: "GeneralizedTime" }
];

async function fieldsAgreeWithOpenSsl() {
  log.debug("Entering fieldsAgreeWithOpenSsl().");
  for (const c of CASES) {
    const pem = opensslCert(c.name, c.keyArgs, c.extra);
    const node = new nodeCrypto.X509Certificate(pem);
    const text = opensslText(pem);
    const f = await x509.certificateFields(pem);
    const where = c.name + ": ";

    assert.strictEqual(f.version.value, 3, where + "version");
    assert.ok(/Version: 3 \(0x2\)/.test(text), where + "openssl version");
    assert.strictEqual(f.version.encoded, "INTEGER 2", where + "encoding");
    assert.strictEqual(f.serialNumber.hex,
                       colonHexToPlain(node.serialNumber), where + "serial");
    assert.strictEqual(BigInt("0x" + f.serialNumber.hex).toString(),
                       f.serialNumber.decimal, where + "serial decimal");
    assert.strictEqual(f.serialNumber.octets,
                       Math.ceil(f.serialNumber.hex.length / 2),
                       where + "serial length");

    // Both AlgorithmIdentifiers, by OID, by the name OpenSSL prints, and with
    // parameters ABSENT or NULL exactly as RFC 5754 / RFC 8410 have them.
    const sigLine = (text.match(/Signature Algorithm: (\S+)/) || [])[1];
    assert.ok(sigLine, where + "openssl names a signature algorithm");
    assert.strictEqual(f.signature.oid, f.signatureAlgorithm.oid,
                       where + "inner = outer");
    assert.ok(f.signaturesAgree, where + "signaturesAgree");
    assert.strictEqual(f.signature.parameters, c.sigParams,
                       where + "signature parameters");
    assert.ok(f.signature.name.toLowerCase() === sigLine.toLowerCase() ||
              (sigLine === "ED25519" && f.signature.name === "Ed25519"),
              where + "signature name " + f.signature.name + " vs " +
              sigLine);
    if (c.spkiParams instanceof RegExp) {
      assert.ok(c.spkiParams.test(f.subjectPublicKeyInfo.algorithm
        .parameters), where + "SPKI parameters " +
        f.subjectPublicKeyInfo.algorithm.parameters);
    } else if (c.spkiParams) {
      assert.strictEqual(f.subjectPublicKeyInfo.algorithm.parameters,
                         c.spkiParams, where + "SPKI parameters");
    }

    // The names, attribute by attribute, against node's reading.
    const nodeSubject = node.subject.split("\n").map(function (line) {
      return line.trim();
    }).filter(Boolean);
    assert.deepStrictEqual(f.subject.attributes.map(function (a) {
      return a.short + "=" + a.value;
    }), nodeSubject, where + "subject attributes");
    assert.ok(f.subject.attributes.every(function (a) {
      return /^2\.5\.4\.\d+$/.test(a.oid) && a.type;
    }), where + "every attribute has its OID and string type");
    const country = f.subject.attributes.filter(function (a) {
      return a.short === "C";
    })[0];
    if (country) {
      assert.strictEqual(country.type, "PrintableString",
                         where + "a country is a PrintableString");
    }
    assert.ok(f.selfSigned, where + "self-signed");

    // Validity, to the second, and its encoding.
    assert.strictEqual(new Date(f.validity.notBefore.iso).getTime(),
                       new Date(node.validFrom).getTime(), where + "nbf");
    assert.strictEqual(new Date(f.validity.notAfter.iso).getTime(),
                       new Date(node.validTo).getTime(), where + "naf");
    assert.strictEqual(f.validity.notAfter.encoding,
                       c.notAfterEncoding || "UTCTime",
                       where + "notAfter encoding");

    // The key, against node's own parser of the SubjectPublicKeyInfo.
    const details = node.publicKey.asymmetricKeyDetails || {};
    Object.keys(c.key).forEach(function (k) {
      assert.strictEqual(f.subjectPublicKeyInfo.key[k], c.key[k],
                         where + "key " + k);
    });
    if (c.key.modulusBits) {
      assert.strictEqual(f.subjectPublicKeyInfo.key.modulusBits,
                         details.modulusLength, where + "node modulus");
    }
    const spkiDer = node.publicKey.export({ type: "spki", format: "der" });
    assert.ok(Buffer.from(spkiDer).toString("hex")
      .endsWith(f.subjectPublicKeyInfo.hex), where + "public key octets");
    assert.strictEqual(f.issuerUniqueID, null, where + "no issuer UID");
    assert.strictEqual(f.subjectUniqueID, null, where + "no subject UID");

    // Every extension, in order, by OID, with its raw value.
    assert.deepStrictEqual(f.extensions.map(function (e) {
      return e.oid;
    }), extensionOidsOf(pem), where + "extension OIDs");
    f.extensions.forEach(function (e) {
      assert.ok(e.derHex.length === e.octets * 2 && e.octets > 0,
                where + e.oid + " raw value");
    });

    // The signature and the fingerprint.
    assert.ok(f.signatureValue.octets > 0, where + "signature octets");
    assert.strictEqual(f.fingerprints.sha256.replace(/:/g, ""),
      colonHexToPlain(node.fingerprint256).toUpperCase(),
      where + "SHA-256 fingerprint");
    assert.deepStrictEqual(f.findings, [], where + "no findings");

    // And the HTML the Fields tab is: every extension OID in it.
    const html = certViewer.fieldsHtml(f);
    f.extensions.forEach(function (e) {
      assert.ok(html.indexOf(e.oid) >= 0, where + "html names " + e.oid);
    });
    log.info("OK " + c.name + ": " + f.extensions.length + " extension(s), " +
             f.subjectPublicKeyInfo.description);
  }
  log.debug("Leaving fieldsAgreeWithOpenSsl().");
}

// A subject is text the certificate's maker chose. It goes into the dialog as
// HTML, so it must arrive escaped.
async function fieldsHtmlEscapes() {
  log.debug("Entering fieldsHtmlEscapes().");
  const pair = await keys.generateKeyPair("ec-p256");
  const pem = await x509.selfSignedCertPem({
    subject: [{ name: "CN", value: "<img src=x onerror=alert(1)>" }],
    publicPem: pair.publicPem, privatePem: pair.privatePem,
    desc: keys.keyAlg("ec-p256"), profile: "digital-signature" });
  const html = certViewer.fieldsHtml(await x509.certificateFields(pem));
  assert.ok(html.indexOf("<img") < 0 && html.indexOf("&lt;img") >= 0,
            "the subject is escaped in the Fields tab");
  log.info("OK the Fields tab escapes what a certificate says.");
  log.debug("Leaving fieldsHtmlEscapes().");
}

// The profile each page's generated key is certified under, by what the key
// is FOR, and the KeyUsage that comes out once x509.js reads it through the
// key's family. Changing a page's profile should change this table.
const ROLES = [
  { role: "SAML SP / WS-Fed RP / WS-Trust requestor (signs AND decrypts)",
    profile: "sign-encrypt",
    expect: { "rsa-2048": ["digitalSignature", "keyEncipherment"],
              "ec-p256": ["digitalSignature", "keyAgreement"],
              "ed25519": ["digitalSignature"],
              "ml-dsa-44": ["digitalSignature"] } },
  { role: "a signing key (JWS, XML Signature, assertion issuer, Verifier)",
    profile: "digital-signature",
    expect: { "rsa-2048": ["digitalSignature", "nonRepudiation"],
              "ec-p256": ["digitalSignature", "nonRepudiation"],
              "ed25519": ["digitalSignature", "nonRepudiation"] } },
  { role: "an encryption key (JWE, Encryption page, assertion recipient)",
    profile: "key-encipherment",
    expect: { "rsa-2048": ["keyEncipherment", "dataEncipherment"],
              "ec-p256": ["keyAgreement"] } }
];

async function everyRoleGetsItsProfile() {
  log.debug("Entering everyRoleGetsItsProfile().");
  for (const r of ROLES) {
    for (const alg of Object.keys(r.expect)) {
      const pair = await keys.generateKeyPair(alg);
      const pem = await x509.selfSignedCertPem({
        subject: "CN=role", publicPem: pair.publicPem,
        privatePem: pair.privatePem, desc: keys.keyAlg(alg),
        profile: r.profile });
      const f = await x509.certificateFields(pem);
      const ku = f.extensions.filter(function (e) {
        return e.name === "keyUsage";
      })[0];
      const bc = f.extensions.filter(function (e) {
        return e.name === "basicConstraints";
      })[0];
      assert.deepStrictEqual(ku && ku.value, r.expect[alg],
        r.role + " with " + alg + ": KeyUsage");
      assert.ok(ku.critical, r.role + " with " + alg + ": critical KU");
      assert.ok(bc && bc.value.ca === false,
                r.role + " with " + alg + ": not a CA");
      assert.ok(!f.extensions.some(function (e) {
        return e.name === "extKeyUsage";
      }), r.role + " with " + alg + ": no EKU (none of these is TLS)");
      ["subjectKeyIdentifier", "authorityKeyIdentifier"].forEach(
        function (name) {
          assert.ok(f.extensions.some(function (e) {
            return e.name === name;
          }), r.role + " with " + alg + ": " + name);
        });
    }
    log.info("OK " + r.profile + ": " + r.role);
  }
  await assert.rejects(x509.selfSignedCertPem({ subject: "CN=x" }),
                       /needs a certificate profile/,
                       "selfSignedCertPem() refuses to guess a profile");
  log.debug("Leaving everyRoleGetsItsProfile().");
}

// No shipped code mints a certificate except through x509.js with a profile.
// Read as source: a call the pages make only in a browser is a call no node
// test reaches, which is how the forge certificates went unnoticed.
function jsFilesUnder(dir) {
  log.debug("Entering jsFilesUnder(). " + dir);
  const out = [];
  if (!fs.existsSync(dir)) {
    log.debug("Leaving jsFilesUnder(). Absent.");
    return out;
  }
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (entry) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory() && entry.name !== "node_modules" &&
        entry.name !== "env" && entry.name !== "model") {
      Array.prototype.push.apply(out, jsFilesUnder(full));
    } else if (entry.isFile() && /\.js$/.test(entry.name)) {
      out.push(full);
    }
  });
  log.debug("Leaving jsFilesUnder().");
  return out;
}

function noCertificateMintedWithoutAProfile() {
  log.debug("Entering noCertificateMintedWithoutAProfile().");
  const root = path.join(__dirname, "..");
  const files = jsFilesUnder(path.join(root, "client", "src"))
    .concat(jsFilesUnder(path.join(root, "common")));
  if (!files.length) {
    log.info("SKIP the source scan: client/src and common/ are not beside " +
             "this file (the tests image lays modules flat).");
    log.debug("Leaving noCertificateMintedWithoutAProfile(). No tree.");
    return;
  }
  const bad = [];
  files.forEach(function (file) {
    const text = fs.readFileSync(file, "utf8");
    const rel = path.relative(root, file);
    if (/forge\.pki\.createCertificate\s*\(/.test(text)) {
      bad.push(rel + ": a node-forge certificate");
    }
    const re = /selfSignedCertPem\(\s*\{/g;
    let m;
    while ((m = re.exec(text))) {
      // The object literal: to its matching brace.
      let depth = 0;
      let i = m.index + m[0].length - 1;
      for (; i < text.length; i++) {
        if (text[i] === "{") depth++;
        if (text[i] === "}" && --depth === 0) break;
      }
      if (!/\bprofile\s*:/.test(text.slice(m.index, i))) {
        const line = text.slice(0, m.index).split("\n").length;
        bad.push(rel + ":" + line + ": selfSignedCertPem() with no profile");
      }
    }
  });
  assert.deepStrictEqual(bad, [], "every certificate the debugger mints " +
      "names the x509.js profile for what its key is for");
  log.info("OK " + files.length + " source files: no certificate minted " +
           "without a profile.");
  log.debug("Leaving noCertificateMintedWithoutAProfile().");
}

async function main() {
  log.debug("Entering main().");
  try {
    await fieldsAgreeWithOpenSsl();
    await fieldsHtmlEscapes();
    await everyRoleGetsItsProfile();
    noCertificateMintedWithoutAProfile();
    log.info("Test completed successfully.");
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error("cert_viewer_fields FAILED: " + (e && e.stack || e));
  process.exitCode = 1;
});
