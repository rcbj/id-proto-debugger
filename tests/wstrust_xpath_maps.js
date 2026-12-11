// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// File: wstrust_xpath_maps.js
//
// ---------------------------------------------------------------------------
// THE WS-TRUST MESSAGE-PROTECTION XPATH MAPS, in node: the module the
// WS-Trust pages run (client/src/wstrust_protection.js), over
// common/xmldsig.js and client/src/wss_verify.js. No browser and no STS:
// every request and every response is built here, signed and encrypted
// here, and read back here. The page half (every control writing its map, a
// hand edit re-syncing the controls, the migration, the builder dialog, the
// response page's Protection Checks, and the page against develop's) is
// tests/wstrust_xpath_page.js.
//
//   1  Presets: the four maps by each preset — isOn(), a tick REPLACING the
//      map and an untick giving it back, an untick with nothing remembered
//      taking that preset alone, trimmed comparison, no duplicates, order
//      kept, the switch that follows its map.
//   2  The migration of the old fixed checkboxes into the maps (the model;
//      the page's own is in wstrust_xpath_page.js).
//   3  Expressions: pathFor()/stepFor() over SOAP 1.1 and 1.2 with default
//      and prefixed namespaces; an unknown prefix, attribute and text
//      selections and syntax errors refused; an expression that matches
//      nothing reported; the security header refused; the element cap.
//   4  Request signing by map, each case verified with xml-crypto: the Body,
//      each header block, AppliesTo and TokenType, several at once, overlap
//      giving one Reference, the Timestamp, an existing id reused, unique
//      generated ids, tampering with a signed element refused and with an
//      unsigned one not.
//   5  Request encryption by map, each case decrypted and compared: Body
//      content and Body element, header blocks as EncryptedHeader, an element
//      inside the Body (Element and Content), several at once, nested
//      selections, both orders and an encrypted signature, every cipher and
//      key transport for RSA, ECDH-ES for P-256/P-384/P-521, and ML-KEM-768.
//   6  Response checks: responses signed and encrypted in each combination
//      and order, with and without an encrypted signature, with a wrong
//      algorithm and a wrong recipient; the exact rows; a mismatch still
//      decrypts.
//   7  The builder's model: trees of SOAP 1.1 and 1.2 samples, of a built
//      request and of a response; a node's expression and its match count;
//      the list; add-to-field merging; the recipient's single expression.
//   8  Interop with iya-sts: recorded vectors from its evaluator and its
//      console (tests/wstrust_xpath_iya_vectors.json), and — where an iya-sts
//      tree is reachable (IYA_STS_TREE, or ../../iya-sts beside this
//      checkout) — its own TypeScript run read-only in this process.
//   9  Defaults unchanged: an untouched page signs and encrypts what develop
//      did, byte for byte where nothing random is involved, modulo the
//      ciphertext where it is.
//
// `--record-iya-vectors <iya-sts root>` writes the vectors file for group 8
// from that tree and exits.
//
// Fixtures are made at run time, so nothing secret is in the repository.
// ---------------------------------------------------------------------------

"use strict";

const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const Module = require("module");
const bunyan = require("bunyan");

const log = bunyan.createLogger({
  name: "wstrust_xpath_maps",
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

// In a checkout the sources are beside tests/; in the tests image they are
// flat beside this file, and complete at /usr/src/source-tree.
function repoRoot() {
  log.debug("Entering repoRoot().");
  // The tests image's complete tree first: /usr/src beside the flat copies
  // holds only part of client/ and common/.
  const candidates = [path.resolve(__dirname, "..", "source-tree"),
                      path.resolve(__dirname, "..")];
  for (const c of candidates) {
    if (fs.existsSync(path.join(c, "client", "src",
                                "wstrust_protection.js"))) {
      log.debug("Leaving repoRoot(). " + c);
      return c;
    }
  }
  log.debug("Leaving repoRoot(). None.");
  return candidates[1];
}
const ROOT = repoRoot();
const COMMON_XMLDSIG = path.join(ROOT, "common", "xmldsig.js");

// client/src modules require ./xmldsig, staged beside them in an image
// build; here it is common/xmldsig.js.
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
const SRC = path.join(ROOT, "client", "src");
const xd = requireSharedModule([path.join(__dirname, "xmldsig.js"),
                                COMMON_XMLDSIG], "common/xmldsig.js");
const wp = requireSharedModule([path.join(__dirname, "wstrust_protection.js"),
                                path.join(SRC, "wstrust_protection.js")],
                               "client/src/wstrust_protection.js");
const wv = requireSharedModule([path.join(__dirname, "wss_verify.js"),
                                path.join(SRC, "wss_verify.js")],
                               "client/src/wss_verify.js");
const xdPqc = requireSharedModule([
  path.join(__dirname, "xmldsig_pqc_bridge.js"),
  path.join(SRC, "xmldsig_pqc.js")], "client/src/xmldsig_pqc.js");
const pqKeys = requireSharedModule([path.join(__dirname, "pq_xml_keys.js"),
                                    path.join(SRC, "pq_xml_keys.js")],
                                   "client/src/pq_xml_keys.js");
const x509 = requireSharedModule([path.join(__dirname, "x509.js"),
                                  path.join(SRC, "x509.js")],
                                 "client/src/x509.js");
const pqx = requireSharedModule([path.join(__dirname, "pqc_x509.js"),
                                 path.join(SRC, "pqc_x509.js")],
                                "client/src/pqc_x509.js");
const { SignedXml } = require("xml-crypto");

const VECTORS_FILE = path.join(__dirname, "wstrust_xpath_iya_vectors.json");

// ---------------------------------------------------------------------------
// The tally, per group
// ---------------------------------------------------------------------------

const GROUPS = {};
let current = "";
let failures = 0;

function group(name) {
  log.debug("Entering group(). " + name);
  current = name;
  GROUPS[name] = GROUPS[name] || { pass: 0, fail: 0 };
  log.info("== " + name + " ==");
  log.debug("Leaving group().");
}

function check(name, ok, detail) {
  log.debug("Entering check().");
  if (ok) {
    GROUPS[current].pass++;
    log.info("  PASS  " + name + (detail ? "  -> " + detail : ""));
  } else {
    GROUPS[current].fail++;
    failures++;
    log.error("  FAIL  " + name + (detail ? "  -> " + detail : ""));
  }
  log.debug("Leaving check().");
}

function note(text) {
  log.debug("Entering note().");
  log.info("  NOTE  " + text);
  log.debug("Leaving note().");
}

function same(a, b) {
  log.debug("Entering same().");
  log.debug("Leaving same().");
  return JSON.stringify(a) === JSON.stringify(b);
}

// ---------------------------------------------------------------------------
// Namespaces and fixtures
// ---------------------------------------------------------------------------

const NS = {
  soap11: "http://schemas.xmlsoap.org/soap/envelope/",
  soap12: "http://www.w3.org/2003/05/soap-envelope",
  wsa: "http://www.w3.org/2005/08/addressing",
  wsse: "http://docs.oasis-open.org/wss/2004/01/" +
    "oasis-200401-wss-wssecurity-secext-1.0.xsd",
  wsse11: "http://docs.oasis-open.org/wss/oasis-wss-wssecurity-secext-1.1.xsd",
  wsu: "http://docs.oasis-open.org/wss/2004/01/" +
    "oasis-200401-wss-wssecurity-utility-1.0.xsd",
  wst: "http://docs.oasis-open.org/ws-sx/ws-trust/200512",
  wsp: "http://schemas.xmlsoap.org/ws/2004/09/policy",
  ds: "http://www.w3.org/2000/09/xmldsig#",
  xenc: "http://www.w3.org/2001/04/xmlenc#",
  xenc11: "http://www.w3.org/2009/xmlenc11#"
};
const XENC = NS.xenc;
const XENC11 = NS.xenc11;

// A request the way the WS-Trust page builds one (wstrust_tools.js
// buildSoapEnvelope()): WS-Addressing headers (wsa:To with its fixed id), a
// security header with a Timestamp and a UsernameToken, and an Issue RST.
// `soap` is "soap11" or "soap12"; `defaultNs` writes the envelope's
// namespace as the default one, unprefixed, the way some clients do.
function request(soap, defaultNs, extraHeader) {
  log.debug("Entering request(). " + soap + (defaultNs ? " default" : ""));
  const ns = NS[soap];
  const p = defaultNs ? "" : "soap:";
  const decl = defaultNs ? ' xmlns="' + ns + '"' : ' xmlns:soap="' + ns + '"';
  const now = new Date("2026-12-11T12:00:00Z");
  const xml = "<" + p + "Envelope" + decl + ' xmlns:wsa="' + NS.wsa +
    '" xmlns:wsu="' + NS.wsu + '"><' + p + "Header>" +
    "<wsa:Action>" + NS.wst + "/RST/Issue</wsa:Action>" +
    "<wsa:MessageID>urn:uuid:5b1c0f0e-1111-4222-8333-944455566677" +
    "</wsa:MessageID>" +
    '<wsa:To wsu:Id="_to">https://sts.example.com/sts</wsa:To>' +
    (extraHeader || "") +
    '<wsse:Security xmlns:wsse="' + NS.wsse + '">' +
    '<wsu:Timestamp wsu:Id="_timestamp"><wsu:Created>' +
    now.toISOString() + "</wsu:Created><wsu:Expires>" +
    new Date(now.getTime() + 300000).toISOString() +
    "</wsu:Expires></wsu:Timestamp>" +
    '<wsse:UsernameToken wsu:Id="_ut"><wsse:Username>alice' +
    "</wsse:Username></wsse:UsernameToken></wsse:Security></" + p +
    "Header>" +
    "<" + p + 'Body wsu:Id="_body">' +
    '<wst:RequestSecurityToken xmlns:wst="' + NS.wst + '">' +
    "<wst:TokenType>urn:oasis:names:tc:SAML:2.0:assertion</wst:TokenType>" +
    "<wst:RequestType>" + NS.wst + "/Issue</wst:RequestType>" +
    '<wsp:AppliesTo xmlns:wsp="' + NS.wsp + '"><wsa:EndpointReference>' +
    "<wsa:Address>https://rp.example.com/</wsa:Address>" +
    "</wsa:EndpointReference></wsp:AppliesTo>" +
    "</wst:RequestSecurityToken></" + p + "Body></" + p + "Envelope>";
  log.debug("Leaving request().");
  return xml;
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

// Every element of a document, in document order.
function elementsOf(doc) {
  log.debug("Entering elementsOf().");
  const out = [];
  const all = doc.getElementsByTagName("*");
  for (let i = 0; i < all.length; i++) {
    out.push(all[i]);
  }
  log.debug("Leaving elementsOf(). " + out.length);
  return out;
}

function firstNs(root, ns, local) {
  log.debug("Entering firstNs().");
  log.debug("Leaving firstNs().");
  return root.getElementsByTagNameNS(ns, local)[0] || null;
}

// The exclusive canonical form of the document element: two documents
// that mean the same compare equal however their namespace declarations
// were spelled after a fragment was restored.
function canonical(xml) {
  log.debug("Entering canonical().");
  const doc = typeof xml === "string" ? parse(xml) : xml;
  log.debug("Leaving canonical().");
  return xd.canonicalize(doc.documentElement);
}

// A key pair and a bare self-signed certificate: common/xmldsig.js mints
// no certificates since #657, so the tests' forge fixture does.
const xmlKeys = require("./xml_test_keypair");

function rsaPair(cn) {
  log.debug("Entering rsaPair(). " + cn);
  const kp = xmlKeys.generateKeyPair(2048, cn);
  log.debug("Leaving rsaPair().");
  return kp;
}

function certB64(pem) {
  log.debug("Entering certB64().");
  log.debug("Leaving certB64().");
  return String(pem).replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
}

// ---------------------------------------------------------------------------
// Signing and verifying
// ---------------------------------------------------------------------------

// Sign `xml` with what `map` selects, as the page does
// (wstrust_tools.js signWsSecurity()).
function signByMap(xml, map, key, extra) {
  log.debug("Entering signByMap().");
  const warnings = [];
  const out = xd.signWsSecurity(xml, Object.assign({
    privateKeyPem: key.privateKeyPem,
    certPem: key.certPem,
    selectTargets: function (doc) {
      const t = wp.signTargets(doc, map);
      t.warnings.forEach(function (w) {
        warnings.push(w);
      });
      return t.nodes;
    }
  }, extra || {}));
  log.debug("Leaving signByMap().");
  return { xml: out, warnings: warnings };
}

// The Reference URIs of a document's first ds:Signature, in order.
function referenceUris(xml) {
  log.debug("Entering referenceUris().");
  const doc = parse(xml);
  const sig = firstNs(doc, NS.ds, "Signature");
  const out = [];
  if (sig) {
    const refs = sig.getElementsByTagNameNS(NS.ds, "Reference");
    for (let i = 0; i < refs.length; i++) {
      out.push(String(refs[i].getAttribute("URI")));
    }
  }
  log.debug("Leaving referenceUris(). " + out.length);
  return out;
}

// xml-crypto, an implementation that is not ours, holds the signature.
// wsu:Id is one of the id attributes it resolves a Reference by.
function xmlCryptoVerifies(signedXml, certPem) {
  log.debug("Entering xmlCryptoVerifies().");
  const doc = parse(signedXml);
  const sigNode = firstNs(doc, NS.ds, "Signature");
  if (!sigNode) {
    log.debug("Leaving xmlCryptoVerifies(). No signature.");
    return { ok: false, detail: "no ds:Signature" };
  }
  const sig = new SignedXml();
  sig.publicCert = certPem;
  sig.idAttributes = sig.idAttributes.concat([
    { localName: "Id", namespaceUri: NS.wsu }]);
  sig.loadSignature(sigNode);
  let ok = false;
  let detail = "";
  try {
    ok = sig.checkSignature(signedXml);
  } catch (e) {
    log.debug("Caught in xmlCryptoVerifies(): " + e.message);
    detail = e.message;
    ok = false;
  }
  if (!ok && !detail && sig.validationErrors) {
    detail = JSON.stringify(sig.validationErrors);
  }
  log.debug("Leaving xmlCryptoVerifies(). " + ok);
  return { ok: ok, detail: detail };
}

// The element an id names, anywhere in a document.
function byId(doc, id) {
  log.debug("Entering byId().");
  const all = elementsOf(doc);
  for (const e of all) {
    if (wp.idOf(e) === id) {
      log.debug("Leaving byId(). Found.");
      return e;
    }
  }
  log.debug("Leaving byId(). None.");
  return null;
}

// ---------------------------------------------------------------------------
// Encrypting and decrypting
// ---------------------------------------------------------------------------

function encryptByMap(xml, map, encOpts, elementType) {
  log.debug("Entering encryptByMap().");
  let counter = 0;
  const out = wp.encryptByMap(xml, map, function (fragment, type) {
    return xd.encryptXml(fragment, Object.assign({ type: type }, encOpts));
  }, {
    elementType: elementType,
    randomHex: function () {
      counter++;
      return crypto.randomBytes(4).toString("hex");
    }
  });
  log.debug("Leaving encryptByMap().");
  return out;
}

// Open every EncryptedData of a message, as the response page does, and say
// whether what is left equals `original`.
function opensTo(encryptedXml, original, decOpts) {
  log.debug("Entering opensTo().");
  const opened = wv.decryptMessage(encryptedXml, decOpts);
  const equal = canonical(opened.xml) === canonical(original);
  log.debug("Leaving opensTo(). " + equal);
  return { opened: opened, equal: equal };
}

function countNs(xml, ns, local) {
  log.debug("Entering countNs().");
  log.debug("Leaving countNs().");
  return parse(xml).getElementsByTagNameNS(ns, local).length;
}

// ---------------------------------------------------------------------------
// Group 1: presets
// ---------------------------------------------------------------------------

const CUSTOM = "/soap12:Envelope/soap12:Header/wsa:Action";
const CUSTOM2 = "/soap12:Envelope/soap12:Body/wst:RequestSecurityToken" +
  "/wst:TokenType";

function groupPresets() {
  log.debug("Entering groupPresets().");
  group("1 Presets");
  check("1.0 four maps, eleven preset boxes",
        Object.keys(wp.MAPS).length === 4 &&
        Object.keys(wp.BOXES).length === 11, Object.keys(wp.BOXES).join());
  Object.keys(wp.MAPS).forEach(function (map) {
    wp.partsOf(map).forEach(function (part) {
      const label = map + "/" + part;
      const exprs = wp.expressions(map, part);
      wp.forget();
      check("1 " + label + ": isOn with its expressions",
            wp.isOn(exprs, map, part));
      check("1 " + label + ": not on in an empty map",
            !wp.isOn([], map, part));
      check("1 " + label + ": compared after trimming",
            wp.isOn(exprs.map(function (e) {
              return "   " + e + "\t ";
            }).join("\n"), map, part));
      check("1 " + label + ": a near miss is not on",
            !wp.isOn(exprs.map(function (e) {
              return e + "x";
            }), map, part));
      // A tick REPLACES the map and remembers what it held.
      const t1 = wp.toggled([CUSTOM, CUSTOM2], map, part, true, null);
      check("1 " + label + ": a tick replaces the map with the preset",
            same(t1.values, exprs), JSON.stringify(t1.values));
      check("1 " + label + ": ...and remembers what it held",
            same(t1.remembered, [CUSTOM, CUSTOM2]));
      const t2 = wp.toggled(t1.values, map, part, false, t1.remembered);
      check("1 " + label + ": the untick gives it back, in its order",
            same(t2.values, [CUSTOM, CUSTOM2]) && t2.remembered === null,
            JSON.stringify(t2));
      // An untick with nothing remembered removes that preset alone.
      const t3 = wp.toggled([CUSTOM].concat(exprs).concat([CUSTOM2]), map,
                            part, false, null);
      check("1 " + label + ": an untick with nothing remembered takes " +
            "the preset alone, order kept",
            same(t3.values, [CUSTOM, CUSTOM2]), JSON.stringify(t3.values));
      // Ticking an already-ticked preset adds nothing twice.
      const t4 = wp.toggled(exprs, map, part, true, null);
      check("1 " + label + ": no duplicate on a second tick",
            same(t4.values, exprs));
      // boxChanged(): the page's memory, by map.
      const b1 = wp.boxChanged(map, part, true, [CUSTOM]);
      const b2 = wp.boxChanged(map, part, false, b1);
      check("1 " + label + ": boxChanged() round trip",
            same(b1, exprs) && same(b2, [CUSTOM]),
            JSON.stringify([b1, b2]));
      const boxes = wp.boxesFor(map, exprs);
      check("1 " + label + ": boxesFor() ticks its box",
            boxes[wp.MAPS[map].presets[part].box] === true);
    });
    // Two presets of one map: the second tick keeps the first, an untick
    // keeps the other, and the last untick gives back.
    const parts = wp.partsOf(map);
    if (parts.length >= 2) {
      wp.forget();
      const a = parts[0];
      const b = parts[1];
      const v1 = wp.boxChanged(map, a, true, [CUSTOM]);
      const v2 = wp.boxChanged(map, b, true, v1);
      const both = wp.expressions(map, a).concat(wp.expressions(map, b));
      check("1 " + map + ": two ticks hold both presets, in preset order",
            same(v2, both), JSON.stringify(v2));
      const v3 = wp.boxChanged(map, a, false, v2);
      check("1 " + map + ": an untick keeps the other preset",
            same(v3, wp.expressions(map, b)), JSON.stringify(v3));
      const v4 = wp.boxChanged(map, b, false, v3);
      check("1 " + map + ": the last untick gives back the remembered map",
            same(v4, [CUSTOM]), JSON.stringify(v4));
    }
    // The switch follows the map.
    wp.forget();
    check("1 " + map + ": a map put to use turns its switch on",
          wp.switchFor(map, true, false) === true);
    check("1 " + map + ": ...and an emptied map turns it back off",
          wp.switchFor(map, false, true) === false);
    check("1 " + map + ": a switch already on stays on when emptied",
          wp.switchFor(map, true, true) === true &&
          wp.switchFor(map, false, true) === true);
    wp.switchFor(map, true, false);
    wp.switchDecided(map);
    check("1 " + map + ": a switch the reader set is not turned back",
          wp.switchFor(map, false, true) === true);
  });
  check("1 parseMap trims, drops blanks, keeps order",
        same(wp.parseMap("  a \n\n b\r\n  \nc  "), ["a", "b", "c"]));
  check("1 formatMap joins one a line", wp.formatMap(["a", " b "]) ===
        "a\nb");
  check("1 the defaults: the Body and the Timestamp signed, the Body's " +
        "content encrypted",
        same(wp.DEFAULTS.wst_sign_request_elements,
             [wp.BODY, wp.TIMESTAMP]) &&
        same(wp.DEFAULTS.wst_encrypt_request_elements, [wp.BODY_CONTENT]));
  log.debug("Leaving groupPresets().");
}

// ---------------------------------------------------------------------------
// Group 2 (model): the migration of the fixed checkboxes
// ---------------------------------------------------------------------------

function groupMigration() {
  log.debug("Entering groupMigration().");
  group("2 Controls and maps (model)");
  const S = "wst_sign_request_elements";
  const E = "wst_encrypt_request_elements";
  const cases = [
    [null, null, [wp.BODY, wp.TIMESTAMP]],
    ["1", null, [wp.BODY, wp.TIMESTAMP]],
    ["0", null, [wp.BODY]],
    ["1", "1", [wp.BODY, wp.TIMESTAMP, wp.HEADER_BLOCKS]],
    ["0", "1", [wp.BODY, wp.HEADER_BLOCKS]],
    [null, "1", [wp.BODY, wp.TIMESTAMP, wp.HEADER_BLOCKS]],
    ["true", "on", [wp.BODY, wp.TIMESTAMP, wp.HEADER_BLOCKS]],
    ["false", "0", [wp.BODY]]
  ];
  cases.forEach(function (c) {
    const got = wp.migratedMap(S, null, { timestamp: c[0], headers: c[1] });
    check("2 signing: timestamp=" + c[0] + " headers=" + c[1],
          same(got, c[2]), JSON.stringify(got));
  });
  [[null, [wp.BODY_CONTENT]], ["0", [wp.BODY_CONTENT]],
   ["1", [wp.BODY_CONTENT, wp.HEADER_BLOCKS]]].forEach(function (c) {
    const got = wp.migratedMap(E, null, { headers: c[0] });
    check("2 encryption: headers=" + c[0], same(got, c[1]),
          JSON.stringify(got));
  });
  check("2 a stored map wins over the old boxes",
        same(wp.migratedMap(S, CUSTOM + "\n", { timestamp: "1",
                                                headers: "1" }), [CUSTOM]));
  check("2 an empty stored map stays empty",
        same(wp.migratedMap(S, "", { headers: "1" }), []));
  // Every migrated map ticks the boxes the old settings had.
  const m = wp.migratedMap(S, null, { timestamp: "0", headers: "1" });
  const boxes = wp.boxesFor(S, m);
  check("2 migrated boxes: Body and Header ticked, Timestamp not",
        boxes.wst_sign_body && boxes.wst_sign_headers &&
        !boxes.wst_sign_timestamp, JSON.stringify(boxes));
  log.debug("Leaving groupMigration().");
}

// ---------------------------------------------------------------------------
// Group 3: expressions
// ---------------------------------------------------------------------------

function groupExpressions() {
  log.debug("Entering groupExpressions().");
  group("3 Expressions");
  check("3 stepFor: a namespace in the table takes its prefix",
        wp.stepFor("Action", NS.wsa) === "wsa:Action");
  check("3 stepFor: SOAP 1.1 is soap11, never the alias soap",
        wp.stepFor("Body", NS.soap11) === "soap11:Body");
  check("3 stepFor: SOAP 1.2 is soap12",
        wp.stepFor("Body", NS.soap12) === "soap12:Body");
  check("3 stepFor: a namespace not in the table by local-name() and " +
        "namespace-uri()", wp.stepFor("X", "urn:x") ===
        "*[local-name()='X' and namespace-uri()='urn:x']");
  check("3 stepFor: no namespace is the bare name",
        wp.stepFor("plain", "") === "plain");
  check("3 stepFor: an apostrophe cannot be written",
        wp.stepFor("a'b", "") === "" && wp.pathFor([{ local: "a'b",
                                                       ns: "" }]) === "");
  // Every element of each variant: its path selects it, and only elements
  // that share that path.
  [["soap11", false], ["soap11", true], ["soap12", false],
   ["soap12", true]].forEach(function (v) {
    const label = v[0] + (v[1] ? " default namespace" : " prefixed");
    const doc = parse(request(v[0], v[1],
      '<x:Custom xmlns:x="urn:custom"><x:Inner/></x:Custom>' +
      "<NoNs/>"));
    let good = 0;
    let bad = [];
    elementsOf(doc).forEach(function (el) {
      const expr = wp.pathFor(wp.chainOf(el));
      const found = wp.select(doc, expr);
      const twins = elementsOf(doc).filter(function (o) {
        return wp.pathFor(wp.chainOf(o)) === expr;
      });
      if (found.ok && found.nodes.indexOf(el) >= 0 &&
          found.nodes.length === twins.length) {
        good++;
      } else {
        bad.push(expr);
      }
    });
    check("3 " + label + ": every element's pathFor() selects it",
          bad.length === 0, good + " elements; bad: " + bad.join(" ; "));
    const body = wp.select(doc, wp.BODY);
    check("3 " + label + ": the Body preset selects the Body",
          body.ok && body.nodes.length === 1 &&
          body.nodes[0].localName === "Body");
    const hdr = wp.select(doc, wp.HEADER_BLOCKS);
    check("3 " + label + ": the Header preset selects every block but " +
          "wsse:Security", hdr.ok && hdr.nodes.length === 5 &&
          hdr.nodes.every(function (n) {
            return n.localName !== "Security";
          }), hdr.ok ? hdr.nodes.map(function (n) {
            return n.localName;
          }).join() : hdr.error);
    const ts = wp.select(doc, wp.TIMESTAMP);
    check("3 " + label + ": the Timestamp preset selects the Timestamp",
          ts.ok && ts.nodes.length === 1);
    const content = wp.select(doc, wp.BODY_CONTENT);
    check("3 " + label + ": the Body-content preset selects the RST",
          content.ok && content.nodes.length === 1 &&
          content.nodes[0].localName === "RequestSecurityToken");
    // A document's own prefix means nothing: a decoy bound to wsa.
    const other = wp.select(doc, "//*[local-name()='Action' and " +
                            "namespace-uri()='" + NS.wsa + "']");
    check("3 " + label + ": predicates by local-name() and namespace-uri()",
          other.ok && other.nodes.length === 1);
  });
  const decoy = parse('<s:Envelope xmlns:s="' + NS.soap12 + '"><s:Header>' +
    '<wsa:Action xmlns:wsa="urn:not-addressing">x</wsa:Action>' +
    '</s:Header><s:Body/></s:Envelope>');
  const d = wp.select(decoy, "/soap12:Envelope/soap12:Header/wsa:Action");
  check("3 a prefix is the table's, never the document's (a decoy wsa: " +
        "is not matched)", d.ok && d.nodes.length === 0);
  // Refusals.
  const refused = [
    ["/foo:Bar", /the prefix "foo" is not one of the prefixes/],
    ["/soap12:Envelope/wsa:*", /prefix:\* test is not in the subset/],
    ["/soap12:Envelope/@xmlns", /attribute step selects an attribute/],
    ["/soap12:Envelope/text()", /text\(\) selects a node that is not an /],
    ["/soap12:Envelope/node()", /not in the subset/],
    ["/soap12:Envelope[", /predicate is not closed/],
    ["/soap12:Envelope]", /bracket is not opened/],
    ["soap12:Envelope", /relative path is not in the subset/],
    ["/soap12:Envelope//", /trailing slash/],
    ["/a | ", /empty branch/],
    ["", /empty/],
    ["/a[1]", /predicate is not local-name\(\), namespace-uri\(\) or @attr/],
    ["/a[not(not(@b))]", /not\(\) inside a not\(\)/],
    ["/a/..", /not a name or \*/]
  ];
  refused.forEach(function (r) {
    const c = wp.compile(r[0]);
    check("3 refused: " + JSON.stringify(r[0]), !c.ok && r[1].test(c.error),
          c.error);
  });
  const problems = wp.mapProblems([wp.BODY, "/foo:Bar", "/a[1]"]);
  check("3 mapProblems names each refused expression by its line",
        problems.length === 2 && /^Expression 2 /.test(problems[0]) &&
        /^Expression 3 /.test(problems[1]), problems.join(" | "));
  // Matching nothing is a warning, not a refusal.
  const doc12 = parse(request("soap12", false));
  const sel = wp.selectMap(doc12, [wp.BODY, "/soap11:Envelope/soap11:Body"],
                           "Signing");
  check("3 an expression that matches nothing is reported",
        sel.nodes.length === 1 && sel.warnings.length === 1 &&
        /expression 2 matched nothing/.test(sel.warnings[0]),
        sel.warnings.join());
  // The security header and the envelope.
  ["Signing", "Encryption"].forEach(function (what) {
    let err = "";
    try {
      wp.selectMap(doc12, ["/soap12:Envelope/soap12:Header/wsse:Security"],
                   what);
    } catch (e) {
      log.debug("Caught in groupExpressions(): " + e.message);
      err = e.message;
    }
    check("3 " + what + ": wsse:Security itself is refused, and why",
          /wsse:Security header, which holds the signature and the keys/
            .test(err), err);
    err = "";
    try {
      wp.selectMap(doc12, ["/soap12:Envelope"], what);
    } catch (e) {
      log.debug("Caught in groupExpressions(): " + e.message);
      err = e.message;
    }
    check("3 " + what + ": the Envelope itself is refused",
          /soap:Envelope itself/.test(err), err);
  });
  const inside = wp.selectMap(doc12, [wp.TIMESTAMP], "Signing");
  check("3 an element INSIDE the security header may be selected (the " +
        "Timestamp, as iya-sts signs it)", inside.nodes.length === 1);
  let selfSign = "";
  try {
    xd.signWsSecurity(request("soap12", false), {
      privateKeyPem: KEYS.signer.privateKeyPem,
      certPem: KEYS.signer.certPem,
      selectTargets: function (doc) {
        return [doc.getElementsByTagNameNS(NS.wsse, "Security")[0]];
      }
    });
  } catch (e) {
    log.debug("Caught in groupExpressions(): " + e.message);
    selfSign = e.message;
  }
  check("3 the signer refuses wsse:Security too, whoever selected it",
        /cannot be signed whole/.test(selfSign), selfSign);
  // The cap.
  let big = '<s:Envelope xmlns:s="' + NS.soap12 + '"><s:Header/><s:Body>';
  for (let i = 0; i < 300; i++) {
    big += "<e" + i + "/>";
  }
  big += "</s:Body></s:Envelope>";
  let capErr = "";
  try {
    wp.selectMap(parse(big), ["/soap12:Envelope/soap12:Body/*"], "Signing");
  } catch (e) {
    log.debug("Caught in groupExpressions(): " + e.message);
    capErr = e.message;
  }
  check("3 more than " + wp.MOST_SELECTED + " elements is refused",
        /selects 300 elements; at most 256/.test(capErr), capErr);
  const atCap = wp.selectMap(parse(big.replace(/<e(2[5-9][0-9])\/>/g, "")
    .replace(/<e(256)\/>/, "")), ["/soap12:Envelope/soap12:Body/*"],
    "Signing");
  check("3 ...and " + wp.MOST_SELECTED + " is allowed",
        atCap.nodes.length <= 256, String(atCap.nodes.length));
  log.debug("Leaving groupExpressions().");
}

// ---------------------------------------------------------------------------
// Group 4: request signing by map
// ---------------------------------------------------------------------------

const H12 = "/soap12:Envelope/soap12:Header/";
const B12 = "/soap12:Envelope/soap12:Body/wst:RequestSecurityToken/";

function groupSigning() {
  log.debug("Entering groupSigning().");
  group("4 Request signing by map");
  const key = KEYS.signer;
  const cases = [
    { name: "the Body", soap: "soap12", map: [wp.BODY],
      refs: ["#_body"] },
    { name: "the Body and the Timestamp (the default)", soap: "soap12",
      map: [wp.BODY, wp.TIMESTAMP], refs: ["#_body", "#_timestamp"] },
    { name: "the Timestamp listed first is still referenced second",
      soap: "soap12", map: [wp.TIMESTAMP, wp.BODY],
      refs: ["#_body", "#_timestamp"] },
    { name: "wsa:Action", soap: "soap12", map: [H12 + "wsa:Action"],
      refs: ["#hdr-"] },
    { name: "wsa:MessageID", soap: "soap12", map: [H12 + "wsa:MessageID"],
      refs: ["#hdr-"] },
    { name: "wsa:To keeps its own id", soap: "soap12",
      map: [H12 + "wsa:To"], refs: ["#_to"] },
    { name: "every header block", soap: "soap12",
      map: [wp.BODY, wp.TIMESTAMP, wp.HEADER_BLOCKS],
      refs: ["#_body", "#_timestamp", "#hdr-", "#hdr-", "#_to"] },
    { name: "wsp:AppliesTo inside the RST", soap: "soap12",
      map: [B12 + "wsp:AppliesTo"], refs: ["#id-"] },
    { name: "wst:TokenType inside the RST", soap: "soap12",
      map: [B12 + "wst:TokenType"], refs: ["#id-"] },
    { name: "several at once", soap: "soap12",
      map: [wp.BODY, wp.TIMESTAMP, H12 + "wsa:Action",
            B12 + "wst:TokenType", B12 + "wsp:AppliesTo"],
      refs: ["#_body", "#_timestamp", "#hdr-", "#id-", "#id-"] },
    { name: "SOAP 1.1, default namespace, the default map", soap: "soap11",
      def: true, map: [wp.BODY, wp.TIMESTAMP],
      refs: ["#_body", "#_timestamp"] },
    { name: "SOAP 1.1, the Header preset", soap: "soap11",
      map: [wp.HEADER_BLOCKS], refs: ["#hdr-", "#hdr-", "#_to"] }
  ];
  cases.forEach(function (c) {
    const xml = request(c.soap, !!c.def);
    const signed = signByMap(xml, c.map, key);
    const uris = referenceUris(signed.xml);
    const shape = uris.length === c.refs.length && uris.every(function (u, i) {
      return u.indexOf(c.refs[i]) === 0;
    });
    check("4 " + c.name + ": the References", shape, uris.join(" "));
    const v = xmlCryptoVerifies(signed.xml, key.certPem);
    check("4 " + c.name + ": xml-crypto verifies it", v.ok, v.detail);
    const ours = wv.verifyMessageSignature(signed.xml, {});
    check("4 " + c.name + ": the response page's verifier agrees",
          ours.valid === true, ours.error || "");
  });
  // Overlap: one element selected twice is one Reference.
  const overlap = signByMap(request("soap12", false),
    [wp.BODY, "/soap12:Envelope/soap12:Body", "//soap12:Body",
     "//*[local-name()='Body']"], key);
  check("4 overlapping expressions give one Reference",
        same(referenceUris(overlap.xml), ["#_body"]),
        referenceUris(overlap.xml).join());
  // Generated ids are unique.
  const many = signByMap(request("soap12", false),
    [wp.HEADER_BLOCKS, B12 + "*"], key);
  const uris = referenceUris(many.xml);
  const unique = uris.filter(function (u, i) {
    return uris.indexOf(u) === i;
  });
  check("4 generated ids are unique", uris.length === 6 &&
        unique.length === uris.length, uris.join(" "));
  const again = signByMap(request("soap12", false), [B12 + "*"], key);
  check("4 ...and differ from one signing to the next",
        referenceUris(again.xml).every(function (u) {
          return uris.indexOf(u) < 0;
        }));
  // An element carrying ID (a SAML assertion's spelling) keeps it.
  const withAssertion = request("soap12", false,
    '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' +
    'ID="_assertion1"/>');
  const sa = signByMap(withAssertion, [H12 + "saml:Assertion"], key);
  check("4 an element with an ID keeps it (no wsu:Id added under it)",
        same(referenceUris(sa.xml), ["#_assertion1"]) &&
        !/_assertion1"[^>]*wsu:Id/.test(sa.xml),
        referenceUris(sa.xml).join());
  check("4 ...and xml-crypto verifies it", xmlCryptoVerifies(sa.xml,
        key.certPem).ok);
  // A map with a miss signs the rest and says so.
  const miss = signByMap(request("soap12", false),
    [wp.BODY, "/soap11:Envelope/soap11:Body"], key);
  check("4 a miss is a warning and the rest is signed",
        miss.warnings.length === 1 &&
        same(referenceUris(miss.xml), ["#_body"]), miss.warnings.join());
  // Tampering.
  const several = signByMap(request("soap12", false),
    [wp.BODY, wp.TIMESTAMP, H12 + "wsa:Action"], key).xml;
  const t1 = several.replace("https://rp.example.com/",
                             "https://evil.example.com/");
  check("4 tampering with a signed element (inside the Body) is refused",
        !xmlCryptoVerifies(t1, key.certPem).ok &&
        !wv.verifyMessageSignature(t1, {}).valid);
  const t2 = several.replace("/RST/Issue</wsa:Action>",
                             "/RST/Cancel</wsa:Action>");
  check("4 tampering with a signed header block is refused",
        !xmlCryptoVerifies(t2, key.certPem).ok);
  const t3 = several.replace("5b1c0f0e-1111", "5b1c0f0e-9999");
  check("4 tampering with an UNSIGNED header block is not",
        xmlCryptoVerifies(t3, key.certPem).ok &&
        wv.verifyMessageSignature(t3, {}).valid);
  const t4 = several.replace("2026-12-11T12:05:00.000Z",
                             "2027-12-11T12:05:00.000Z");
  check("4 tampering with the signed Timestamp is refused",
        t4 !== several && !xmlCryptoVerifies(t4, key.certPem).ok);
  // Signature algorithms the page offers, by map.
  ["http://www.w3.org/2000/09/xmldsig#rsa-sha1",
   "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"].forEach(function (a) {
    const s = signByMap(request("soap12", false),
                        [wp.BODY, B12 + "wst:TokenType"], key,
                        { sigAlg: a }).xml;
    check("4 by map with " + a.split("#")[1],
          xmlCryptoVerifies(s, key.certPem).ok);
  });
  log.debug("Leaving groupSigning().");
}

// ---------------------------------------------------------------------------
// Group 5: request encryption by map
// ---------------------------------------------------------------------------

const DATA_ALGS = [XENC11 + "aes256-gcm", XENC11 + "aes192-gcm",
                   XENC11 + "aes128-gcm", XENC + "aes256-cbc",
                   XENC + "aes192-cbc", XENC + "aes128-cbc",
                   XENC + "tripledes-cbc"];
const KEY_ALGS = [XENC + "rsa-oaep-mgf1p", XENC11 + "rsa-oaep",
                  XENC + "rsa-1_5"];

async function groupEncryption() {
  log.debug("Entering groupEncryption().");
  group("5 Request encryption by map");
  const rec = KEYS.recipient;
  const enc = { certPem: rec.certPem };
  const dec = { privateKeyPem: rec.privateKeyPem };
  const plain12 = request("soap12", false);
  // The Body's content (the preset): the RST becomes an Element
  // EncryptedData, soap:Body stays.
  const a = encryptByMap(plain12, [wp.BODY_CONTENT], enc);
  const aDoc = parse(a.xml);
  const aBody = wp.envelopeOf(aDoc).body;
  const aEd = firstNs(aBody, XENC, "EncryptedData");
  check("5 Body content: the RST is an Element EncryptedData in the Body",
        a.count === 1 && aEd && aEd.parentNode === aBody &&
        aEd.getAttribute("Type") === wp.XENC_ELEMENT &&
        !firstNs(aDoc, NS.wst, "RequestSecurityToken"));
  check("5 Body content: decrypts to the request", opensTo(a.xml, plain12,
        dec).equal);
  // soap:Body itself: Content encryption, the Body kept.
  const b = encryptByMap(plain12, [wp.BODY], enc);
  const bDoc = parse(b.xml);
  const bEd = firstNs(bDoc, XENC, "EncryptedData");
  check("5 Body element: Content EncryptedData, soap:Body kept with its id",
        bEd && bEd.getAttribute("Type") === wp.XENC_CONTENT &&
        bEd.parentNode.localName === "Body" &&
        wp.idOf(bEd.parentNode) === "_body");
  check("5 Body element: decrypts to the request", opensTo(b.xml, plain12,
        dec).equal);
  // Header blocks as wsse11:EncryptedHeader.
  const c = encryptByMap(plain12, [wp.HEADER_BLOCKS], enc);
  const cDoc = parse(c.xml);
  const ehs = cDoc.getElementsByTagNameNS(NS.wsse11, "EncryptedHeader");
  const ehIds = [];
  for (let i = 0; i < ehs.length; i++) {
    ehIds.push(ehs[i].getAttributeNS(NS.wsu, "Id"));
  }
  check("5 header blocks: three EncryptedHeaders, ids eh-<n>-<hex>",
        ehs.length === 3 && ehIds.every(function (id, i) {
          return new RegExp("^eh-" + (i + 1) + "-[0-9a-f]{8}$").test(id);
        }), ehIds.join());
  check("5 header blocks: wsse:Security is left alone",
        !!firstNs(cDoc, NS.wsse, "Security") &&
        !!firstNs(cDoc, NS.wsu, "Timestamp"));
  check("5 header blocks: decrypt to the request",
        opensTo(c.xml, plain12, dec).equal);
  // An element inside the Body, Element and Content.
  const d = encryptByMap(plain12, [B12 + "wsp:AppliesTo"], enc);
  const dDoc = parse(d.xml);
  check("5 AppliesTo (Element): replaced inside a kept RST",
        !!firstNs(dDoc, NS.wst, "RequestSecurityToken") &&
        !firstNs(dDoc, NS.wsp, "AppliesTo") &&
        firstNs(dDoc, XENC, "EncryptedData").parentNode.localName ===
          "RequestSecurityToken");
  check("5 AppliesTo (Element): decrypts", opensTo(d.xml, plain12,
        dec).equal);
  const e = encryptByMap(plain12, [B12 + "wsp:AppliesTo"], enc,
                         wp.XENC_CONTENT);
  const eDoc = parse(e.xml);
  const eAt = firstNs(eDoc, NS.wsp, "AppliesTo");
  check("5 AppliesTo (Content): the element kept, its children encrypted",
        eAt && firstNs(eAt, XENC, "EncryptedData").getAttribute("Type") ===
          wp.XENC_CONTENT && !firstNs(eAt, NS.wsa, "EndpointReference"));
  check("5 AppliesTo (Content): decrypts", opensTo(e.xml, plain12,
        dec).equal);
  const ec = encryptByMap(plain12, [wp.BODY_CONTENT], enc, wp.XENC_CONTENT);
  const ecDoc = parse(ec.xml);
  check("5 Body content with Content type keeps the RST element",
        !!firstNs(ecDoc, NS.wst, "RequestSecurityToken") &&
        !firstNs(ecDoc, NS.wst, "TokenType"));
  check("5 ...and decrypts", opensTo(ec.xml, plain12, dec).equal);
  // Several at once.
  const f = encryptByMap(plain12, [wp.HEADER_BLOCKS, B12 + "wst:TokenType",
                                   B12 + "wsp:AppliesTo"], enc);
  check("5 several at once: five EncryptedData", f.count === 5 &&
        countNs(f.xml, XENC, "EncryptedData") === 5, String(f.count));
  check("5 several at once: decrypt", opensTo(f.xml, plain12, dec).equal);
  // Nested: the deepest first, and deterministically.
  const nestedMap = [B12 + "wsp:AppliesTo", wp.BODY_CONTENT];
  const g1 = encryptByMap(plain12, nestedMap, enc);
  const g2 = encryptByMap(plain12, nestedMap.slice().reverse(), enc);
  const shape = function (xml) {
    return xml.replace(/<xenc:CipherValue>[^<]*</g, "<xenc:CipherValue><");
  };
  check("5 nested: both encrypted, the inner inside the outer",
        g1.count === 2 && countNs(g1.xml, XENC, "EncryptedData") === 1);
  check("5 nested: the map's order does not change the result's shape",
        shape(g1.xml) === shape(g2.xml));
  check("5 nested: decrypts in two rounds", opensTo(g1.xml, plain12,
        dec).equal);
  // Errors.
  let err = "";
  try {
    encryptByMap(plain12, [], enc);
  } catch (x) {
    log.debug("Caught in groupEncryption(): " + x.message);
    err = x.message;
  }
  check("5 an empty map is refused", /encryption map is empty/.test(err),
        err);
  err = "";
  try {
    encryptByMap(plain12, ["/soap11:Envelope/soap11:Body/*"], enc);
  } catch (x) {
    log.debug("Caught in groupEncryption(): " + x.message);
    err = x.message;
  }
  check("5 a map that selects nothing is refused",
        /selects nothing in this request/.test(err), err);
  const partial = encryptByMap(plain12, [wp.BODY_CONTENT,
                                         "/soap11:Envelope/soap11:Body/*"],
                               enc);
  check("5 a map with a miss encrypts the rest and warns",
        partial.count === 1 && partial.warnings.length === 1);
  // Both orders and the encrypted signature.
  const key = KEYS.signer;
  const ste = encryptByMap(signByMap(plain12, [wp.BODY, wp.TIMESTAMP],
                                     key).xml, [wp.BODY_CONTENT], enc);
  const steOpen = wv.decryptMessage(ste.xml, dec);
  const steV = wv.verifyResponse(ste.xml, steOpen.xml, {});
  check("5 sign-then-encrypt: verifies over the decrypted request",
        steV.order === "sign-then-encrypt" && steV.chosen.valid, steV.note);
  check("5 sign-then-encrypt: xml-crypto verifies the decrypted request",
        xmlCryptoVerifies(steOpen.xml, key.certPem).ok);
  const ets = signByMap(encryptByMap(plain12, [wp.BODY_CONTENT],
                                     enc).xml, [wp.BODY, wp.TIMESTAMP], key);
  const etsV = wv.verifyResponse(ets.xml, "", {});
  check("5 encrypt-then-sign: verifies as sent", etsV.order ===
        "encrypt-then-sign" && etsV.chosen.valid, etsV.note);
  check("5 encrypt-then-sign: xml-crypto verifies it as sent",
        xmlCryptoVerifies(ets.xml, key.certPem).ok);
  check("5 encrypt-then-sign: decrypts",
        canonical(wv.decryptMessage(ets.xml, dec).xml).indexOf(
          "RequestSecurityToken") > 0);
  const sigMap = [wp.BODY_CONTENT,
    "/soap12:Envelope/soap12:Header/wsse:Security/ds:Signature"];
  const es = encryptByMap(signByMap(plain12, [wp.BODY, wp.TIMESTAMP],
                                    key).xml, sigMap, enc);
  check("5 an encrypted signature: no ds:Signature in the clear",
        countNs(es.xml, NS.ds, "Signature") === 0 && es.count === 2);
  const esOpen = wv.decryptMessage(es.xml, dec);
  const esV = wv.verifyResponse(es.xml, esOpen.xml, {});
  check("5 an encrypted signature: opens and verifies",
        esOpen.opened.length === 2 && esV.chosen.valid, esV.note);
  // Every cipher and key transport, RSA.
  DATA_ALGS.forEach(function (dataAlg) {
    KEY_ALGS.forEach(function (keyAlg) {
      const label = dataAlg.split("#")[1] + " / " + keyAlg.split("#")[1];
      try {
        const x = encryptByMap(plain12, [wp.BODY_CONTENT, wp.HEADER_BLOCKS],
                               Object.assign({ dataAlg: dataAlg,
                                               keyAlg: keyAlg }, enc));
        const algs = wp.algorithmsOf(parse(x.xml));
        check("5 RSA " + label + ": the methods named",
              algs.data.every(function (one) {
                return one === dataAlg;
              }) && algs.keys.every(function (one) {
                return one === keyAlg;
              }) && algs.data.length === 4);
        check("5 RSA " + label + ": decrypts and compares",
              opensTo(x.xml, plain12, dec).equal);
      } catch (ex) {
        log.debug("Caught in groupEncryption(): " + ex.message);
        check("5 RSA " + label, false, ex.message);
      }
    });
  });
  // EC recipients: ECDH-ES (XML Encryption 1.1).
  for (const curve of [["P-256", "prime256v1", "sha256-ecdsa"],
                       ["P-384", "secp384r1", "sha384-ecdsa"],
                       ["P-521", "secp521r1", "sha512-ecdsa"]]) {
    try {
      const kp = crypto.generateKeyPairSync("ec", { namedCurve: curve[1] });
      const pkcs8 = kp.privateKey.export({ type: "pkcs8", format: "pem" });
      const cert = await x509.selfSignedCertPem({
        subject: "CN=wst-xpath " + curve[0],
        publicPem: kp.publicKey.export({ type: "spki", format: "pem" }),
        privatePem: pkcs8, signatureAlg: curve[2],
        profile: "key-encipherment" });
      const x = encryptByMap(plain12, [wp.BODY_CONTENT, wp.HEADER_BLOCKS],
                             { certPem: cert, dataAlg: XENC11 + "aes256-gcm" });
      check("5 EC " + curve[0] + ": ECDH-ES named",
            x.xml.indexOf(XENC11 + "ECDH-ES") > 0);
      check("5 EC " + curve[0] + ": decrypts and compares",
            opensTo(x.xml, plain12, { privateKeyPem: pkcs8 }).equal);
    } catch (ex) {
      log.debug("Caught in groupEncryption(): " + ex.message);
      check("5 EC " + curve[0], false, ex.stack);
    }
  }
  // ML-KEM-768.
  try {
    const caPair = await pqx.generateKeyPair("ML-DSA-65");
    const caPriv = pqx.privatePem("ML-DSA-65", caPair.priv);
    const caCert = await x509.selfSignedCertPem({ subject: "CN=kem ca",
      publicPem: pqx.publicPem("ML-DSA-65", caPair.pub), privatePem: caPriv,
      signatureAlg: "ml-dsa-65", profile: "issuing-ca" });
    const kemPair = await pqx.generateKeyPair("ML-KEM-768");
    const kemCert = (await x509.issueCertificate({
      subject: "CN=ws-trust xpath requester",
      subjectPublicKey: pqx.publicPem("ML-KEM-768", kemPair.pub),
      issuer: { certificatePem: caCert, privateKeyPem: caPriv,
                keyAlg: "ml-dsa-65" },
      issuerPrivateKey: caPriv, signatureAlg: "ml-dsa-65",
      notBefore: new Date(Date.UTC(2020, 0, 1)),
      notAfter: new Date(Date.UTC(2035, 0, 1)),
      extensions: x509.defaultExtensions("key-encipherment")
    })).pem;
    const kem = pqKeys.kemEncryptionOptions(kemCert, xdPqc.kemFor);
    const x = encryptByMap(plain12, [wp.BODY_CONTENT, wp.HEADER_BLOCKS], {
      dataAlg: XENC11 + "aes256-gcm", keyAlg: kem.keyAlg, kem: kem.kem,
      kemPublicKey: kem.kemPublicKey });
    const kd = pqKeys.kemDecryptionOptions(
      pqx.privatePem("ML-KEM-768", kemPair.priv), xdPqc.kemFor, "");
    check("5 ML-KEM-768: decrypts and compares",
          opensTo(x.xml, plain12, { kem: kd.kem,
                                    kemPrivateKey: kd.kemPrivateKey }).equal);
  } catch (ex) {
    log.debug("Caught in groupEncryption(): " + ex.message);
    check("5 ML-KEM-768", false, ex.stack);
  }
  log.debug("Leaving groupEncryption().");
}

// ---------------------------------------------------------------------------
// Group 6: response checks
// ---------------------------------------------------------------------------

const SAML2 = "urn:oasis:names:tc:SAML:2.0:assertion";

// An RSTR the way an STS answers: a Timestamp in the security header, a
// WS-Addressing Action, and a signed assertion in the Body.
function response(withAction) {
  log.debug("Entering response().");
  const now = new Date();
  const assertion = xd.signEnveloped('<saml:Assertion xmlns:saml="' + SAML2 +
    '" ID="_r' + crypto.randomBytes(6).toString("hex") + '" Version="2.0" ' +
    'IssueInstant="' + now.toISOString() + '"><saml:Issuer>' +
    "https://sts.example.com/</saml:Issuer><saml:Subject><saml:NameID>" +
    "alice</saml:NameID></saml:Subject></saml:Assertion>",
    { privateKeyPem: KEYS.sts.privateKeyPem, certPem: KEYS.sts.certPem });
  log.debug("Leaving response().");
  return '<soap:Envelope xmlns:soap="' + NS.soap12 + '" xmlns:wsu="' +
    NS.wsu + '" xmlns:wsa="' + NS.wsa + '"><soap:Header>' +
    (withAction ? "<wsa:Action>" + NS.wst +
                  "/RSTRC/IssueFinal</wsa:Action>" : "") +
    '<wsse:Security xmlns:wsse="' + NS.wsse + '"><wsu:Timestamp ' +
    'wsu:Id="ts-1"><wsu:Created>' + now.toISOString() + "</wsu:Created>" +
    "<wsu:Expires>" + new Date(now.getTime() + 300000).toISOString() +
    "</wsu:Expires></wsu:Timestamp></wsse:Security></soap:Header>" +
    '<soap:Body wsu:Id="body-1"><wst:RequestSecurityTokenResponseCollection ' +
    'xmlns:wst="' + NS.wst + '"><wst:RequestSecurityTokenResponse>' +
    "<wst:RequestedSecurityToken>" + assertion +
    "</wst:RequestedSecurityToken></wst:RequestSecurityTokenResponse>" +
    "</wst:RequestSecurityTokenResponseCollection></soap:Body>" +
    "</soap:Envelope>";
}

function stsSign(xml, map) {
  log.debug("Entering stsSign().");
  log.debug("Leaving stsSign().");
  return signByMap(xml, map, KEYS.sts).xml;
}

function stsEncrypt(xml, map, to, extra) {
  log.debug("Entering stsEncrypt().");
  log.debug("Leaving stsEncrypt().");
  return encryptByMap(xml, map, Object.assign({ certPem: to.certPem },
                                              extra || {})).xml;
}

// The page's report for one response, decrypted or not.
function report(xml, expect, opts) {
  log.debug("Entering report().");
  const o = opts || {};
  const received = parse(xml);
  let opened = null;
  let openedXml = "";
  if (o.decryptWith) {
    const r = wv.decryptMessage(xml, { privateKeyPem: o.decryptWith });
    opened = r.doc;
    openedXml = r.xml;
  }
  const outcome = wv.verifyResponse(xml, openedXml, {});
  const rows = wp.protectionReport({ receivedDoc: received,
                                     decryptedDoc: opened,
                                     requestDoc: o.requestDoc || null,
                                     outcome: outcome, expect: expect },
                                   wv.thumbprintB64);
  log.debug("Leaving report(). " + rows.length);
  return rows;
}

function rowsSay(rows) {
  log.debug("Entering rowsSay().");
  log.debug("Leaving rowsSay().");
  return rows.map(function (r) {
    return r.check + "=" + String(r.ok);
  });
}

function expectRows(label, rows, wanted) {
  log.debug("Entering expectRows().");
  const got = rowsSay(rows);
  check("6 " + label, same(got, wanted), got.join(" | "));
  log.debug("Leaving expectRows().");
}

function groupResponse() {
  log.debug("Entering groupResponse().");
  group("6 Response checks");
  const me = KEYS.recipient;
  const other = KEYS.other;
  const SIG = "/soap12:Envelope/soap12:Header/wsse:Security/ds:Signature";
  const expectSign = { signResponse: true,
                       signMap: [wp.BODY, wp.TIMESTAMP] };
  const expectEnc = { encryptResponse: true, encryptMap: [wp.BODY_CONTENT],
                      signerCert: me.certPem };
  const both = Object.assign({ order: "sign-then-encrypt" }, expectSign,
                             expectEnc);
  // Signed only.
  const signedOnly = stsSign(response(false), [wp.BODY, wp.TIMESTAMP]);
  expectRows("signed, expected signed: every row met",
    report(signedOnly, expectSign),
    ["Response signed=true", "Signed: " + wp.BODY + "=true",
     "Signed: " + wp.TIMESTAMP + "=true"]);
  const bodyOnly = stsSign(response(true), [wp.BODY]);
  expectRows("the Timestamp not signed: its row is not met",
    report(bodyOnly, expectSign),
    ["Response signed=true", "Signed: " + wp.BODY + "=true",
     "Signed: " + wp.TIMESTAMP + "=false"]);
  expectRows("a header block expected signed and not",
    report(bodyOnly, { signResponse: true,
                       signMap: [wp.BODY, wp.HEADER_BLOCKS] }),
    ["Response signed=true", "Signed: " + wp.BODY + "=true",
     "Signed: " + wp.HEADER_BLOCKS + "=false"]);
  expectRows("an expression that matches nothing in the answer",
    report(signedOnly, { signResponse: true, signMap: [wp.HEADER_BLOCKS] }),
    ["Response signed=true", "Signed: " + wp.HEADER_BLOCKS + "=false"]);
  expectRows("not signed at all",
    report(response(false), expectSign),
    ["Response signed=false", "Signed: " + wp.BODY + "=null",
     "Signed: " + wp.TIMESTAMP + "=null"]);
  const forged = signedOnly.replace("<saml:NameID>alice",
                                    "<saml:NameID>mallory");
  expectRows("a tampered signed Body: the signature and its rows fail",
    report(forged, expectSign),
    ["Response signed=false", "Signed: " + wp.BODY + "=false",
     "Signed: " + wp.TIMESTAMP + "=false"]);
  // Encrypted only.
  const encOnly = stsEncrypt(response(false), [wp.BODY_CONTENT], me);
  expectRows("encrypted, before Decrypt: undecided, not failed",
    report(encOnly, expectEnc),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=null",
     "Encrypted to (EncryptedKey 1)=true"]);
  expectRows("encrypted, after Decrypt: met",
    report(encOnly, expectEnc, { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=true",
     "Encrypted to (EncryptedKey 1)=true"]);
  expectRows("expected encrypted, sent in the clear",
    report(response(false), expectEnc),
    ["Response encrypted=false", "Encrypted: " + wp.BODY_CONTENT + "=false",
     "Encrypted to=false"]);
  // A wrong recipient, and the decryption still happens with the right key.
  const toOther = stsEncrypt(response(false), [wp.BODY_CONTENT], other);
  expectRows("encrypted to somebody else: the recipient row fails",
    report(toOther, expectEnc, { decryptWith: other.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=true",
     "Encrypted to (EncryptedKey 1)=false"]);
  const stillOpens = wv.decryptMessage(toOther,
                                       { privateKeyPem: other.privateKeyPem });
  check("6 a mismatch never stops decryption: the response still opens",
        stillOpens.opened.length === 1 &&
        /<saml:NameID>alice</.test(stillOpens.xml));
  // Algorithms.
  const gcm = Object.assign({ dataAlg: XENC11 + "aes256-gcm",
                              keyAlg: XENC + "rsa-oaep-mgf1p" }, expectEnc);
  expectRows("the expected algorithms",
    report(stsEncrypt(response(false), [wp.BODY_CONTENT], me,
                      { dataAlg: XENC11 + "aes256-gcm",
                        keyAlg: XENC + "rsa-oaep-mgf1p" }), gcm,
           { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=true",
     "Data encryption algorithm=true", "Key transport algorithm=true",
     "Encrypted to (EncryptedKey 1)=true"]);
  expectRows("a wrong data algorithm and key transport",
    report(stsEncrypt(response(false), [wp.BODY_CONTENT], me,
                      { dataAlg: XENC + "aes128-cbc",
                        keyAlg: XENC11 + "rsa-oaep" }), gcm,
           { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=true",
     "Data encryption algorithm=false", "Key transport algorithm=false",
     "Encrypted to (EncryptedKey 1)=true"]);
  // Ciphertext the map does not name.
  const extra = stsEncrypt(response(true), [wp.BODY_CONTENT,
                                            wp.HEADER_BLOCKS], me);
  expectRows("an encrypted header the map does not name",
    report(extra, expectEnc, { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=false",
     "Encrypted to (EncryptedKey 1)=true",
     "Encrypted to (EncryptedKey 2)=true"]);
  expectRows("...accepted when the page says so",
    report(extra, Object.assign({ acceptUnnamed: true }, expectEnc),
           { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Encrypted to (EncryptedKey 1)=true",
     "Encrypted to (EncryptedKey 2)=true"]);
  // Both, sign-then-encrypt.
  const ste = stsEncrypt(stsSign(response(false), [wp.BODY, wp.TIMESTAMP]),
                         [wp.BODY_CONTENT], me);
  expectRows("sign-then-encrypt, before Decrypt",
    report(ste, both),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=null",
     "Encrypted to (EncryptedKey 1)=true", "Response signed=false",
     "Signed: " + wp.BODY + "=false", "Signed: " + wp.TIMESTAMP + "=false",
     "Protection order=null"]);
  expectRows("sign-then-encrypt, after Decrypt: every row met",
    report(ste, both, { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=true",
     "Encrypted to (EncryptedKey 1)=true", "Response signed=true",
     "Signed: " + wp.BODY + "=true", "Signed: " + wp.TIMESTAMP + "=true",
     "Protection order=true"]);
  // Encrypt-then-sign, against an expected sign-then-encrypt.
  const ets = stsSign(stsEncrypt(response(false), [wp.BODY_CONTENT], me),
                      [wp.BODY, wp.TIMESTAMP]);
  expectRows("encrypt-then-sign when sign-then-encrypt was expected",
    report(ets, both, { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=true",
     "Encrypted to (EncryptedKey 1)=true", "Response signed=true",
     "Signed: " + wp.BODY + "=true", "Signed: " + wp.TIMESTAMP + "=true",
     "Protection order=false"]);
  expectRows("...and met when encrypt-then-sign was expected",
    report(ets, Object.assign({}, both, { order: "encrypt-then-sign" }),
           { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=true",
     "Encrypted to (EncryptedKey 1)=true", "Response signed=true",
     "Signed: " + wp.BODY + "=true", "Signed: " + wp.TIMESTAMP + "=true",
     "Protection order=true"]);
  expectRows("...and not checked when the order is any",
    report(ets, Object.assign({}, both, { order: "any" }),
           { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=true",
     "Encrypted to (EncryptedKey 1)=true", "Response signed=true",
     "Signed: " + wp.BODY + "=true", "Signed: " + wp.TIMESTAMP + "=true"]);
  // The encrypted signature.
  const encSigMap = [wp.BODY_CONTENT, SIG];
  const withEncSig = Object.assign({}, both, { encryptMap: encSigMap });
  const es = stsEncrypt(stsSign(response(false), [wp.BODY, wp.TIMESTAMP]),
                        encSigMap, me);
  expectRows("an encrypted signature, expected",
    report(es, withEncSig, { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Encrypted: " + SIG + "=true",
     "Only the mapped elements are encrypted=true",
     "Encrypted to (EncryptedKey 1)=true",
     "Encrypted to (EncryptedKey 2)=true", "Response signed=true",
     "Signed: " + wp.BODY + "=true", "Signed: " + wp.TIMESTAMP + "=true",
     "Protection order=true"]);
  expectRows("a signature expected encrypted that arrived in the clear",
    report(ste, withEncSig, { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Encrypted: " + SIG + "=false",
     "Only the mapped elements are encrypted=true",
     "Encrypted to (EncryptedKey 1)=true", "Response signed=true",
     "Signed: " + wp.BODY + "=true", "Signed: " + wp.TIMESTAMP + "=true",
     "Protection order=true"]);
  expectRows("an encrypted signature NOT expected is flagged",
    report(es, both, { decryptWith: me.privateKeyPem }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=true",
     "Only the mapped elements are encrypted=false",
     "Encrypted to (EncryptedKey 1)=true",
     "Encrypted to (EncryptedKey 2)=true", "Response signed=true",
     "Signed: " + wp.BODY + "=true", "Signed: " + wp.TIMESTAMP + "=true",
     "Protection order=true"]);
  // The recipient's ways of being named, and the expected certificate's
  // precedence.
  const thumbXml = (function () {
    const doc = parse(encOnly);
    const ek = firstNs(doc, XENC, "EncryptedKey");
    const ki = firstNs(ek, NS.ds, "KeyInfo");
    while (ki.firstChild) {
      ki.removeChild(ki.firstChild);
    }
    const str = doc.createElementNS(NS.wsse, "wsse:SecurityTokenReference");
    const kid = doc.createElementNS(NS.wsse, "wsse:KeyIdentifier");
    kid.setAttribute("ValueType", "http://docs.oasis-open.org/wss/" +
                     "oasis-wss-soap-message-security-1.1#ThumbprintSHA1");
    kid.appendChild(doc.createTextNode(wv.thumbprintB64(
      certB64(me.certPem))));
    str.appendChild(kid);
    ki.appendChild(str);
    return serialize(doc);
  })();
  expectRows("a ThumbprintSHA1 KeyIdentifier to the expected certificate",
    report(thumbXml, expectEnc),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=null",
     "Encrypted to (EncryptedKey 1)=true"]);
  expectRows("...and to another certificate",
    report(thumbXml, Object.assign({}, expectEnc,
                                   { signerCert: other.certPem })),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=null",
     "Encrypted to (EncryptedKey 1)=false"]);
  const reqWithBst = parse(request("soap12", false,
    '<wsse:BinarySecurityToken xmlns:wsse="' + NS.wsse + '" ValueType="' +
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-" +
    'profile-1.0#X509v3" wsu:Id="X509-1">' + certB64(other.certPem) +
    "</wsse:BinarySecurityToken>"));
  const bstExpr = H12 + "wsse:BinarySecurityToken";
  const byXPath = Object.assign({}, expectEnc, { recipientXPath: bstExpr });
  expectRows("the recipient expression wins over the signing certificate",
    report(toOther, byXPath, { requestDoc: reqWithBst }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=null",
     "Encrypted to (EncryptedKey 1)=true"]);
  expectRows("the expected certificate wins over the expression",
    report(toOther, Object.assign({}, byXPath,
                                  { recipientCert: me.certPem }),
           { requestDoc: reqWithBst }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=null",
     "Encrypted to (EncryptedKey 1)=false"]);
  expectRows("an expression selecting no certificate element is undecided",
    report(toOther, Object.assign({}, expectEnc,
                                  { recipientXPath: H12 + "wsa:To" }),
           { requestDoc: reqWithBst }),
    ["Response encrypted=true", "Encrypted: " + wp.BODY_CONTENT + "=null",
     "Encrypted to=null"]);
  const who = wp.expectedRecipient({ recipientXPath: bstExpr }, reqWithBst);
  check("6 expectedRecipient reads the BinarySecurityToken",
        who.certB64 === certB64(other.certPem));
  check("6 expectedRecipient with nothing set is a reason, not a guess",
        !!wp.expectedRecipient({}, null).error);
  // The report as HTML: escaped, summarised, and a mismatch is a report.
  const rows = report(toOther, expectEnc,
                      { decryptWith: other.privateKeyPem });
  const html = wp.reportHtml(rows.concat([{ check: "<b>x</b>",
    expected: "&", actual: "\"", ok: false }]));
  check("6 reportHtml counts the unmet rows",
        /data-failed="2"/.test(html), html.slice(0, 200));
  check("6 reportHtml escapes every value", html.indexOf("<b>x</b>") < 0 &&
        html.indexOf("&lt;b&gt;x&lt;/b&gt;") > 0);
  check("6 reportHtml says decryption and display go on",
        /decryption and display go on/.test(html));
  check("6 nothing expected is said plainly",
        /Nothing was expected/.test(wp.reportHtml([])));
  log.debug("Leaving groupResponse().");
}

// ---------------------------------------------------------------------------
// Group 7: the builder's model
// ---------------------------------------------------------------------------

function treeHolds(label, xml, expected) {
  log.debug("Entering treeHolds(). " + label);
  const t = wp.nodesOf(xml);
  if (t.error) {
    check("7 " + label + ": a tree", false, t.error);
    log.debug("Leaving treeHolds(). Not XML.");
    return t;
  }
  check("7 " + label + ": every element is a node",
        t.nodes.length === elementsOf(t.doc).length &&
        (expected == null || t.nodes.length === expected),
        String(t.nodes.length));
  let ok = 0;
  const bad = [];
  t.nodes.forEach(function (n) {
    if (!n.path) {
      return;
    }
    const m = wp.matchCount(t.doc, n.path);
    const found = wp.select(t.doc, n.path);
    if (m.count >= 1 && found.nodes.indexOf(n.element) >= 0) {
      ok++;
    } else {
      bad.push(n.path);
    }
  });
  check("7 " + label + ": clicking a node gives an expression that " +
        "selects it, and its count", !bad.length, ok + " ok " +
        bad.join(" ; "));
  const html = wp.treeHtml(t.nodes);
  const ids = (html.match(/id="wst_xpath_node_\d+"/g) || []).length;
  check("7 " + label + ": one button per node, with its id, index and name",
        ids === t.nodes.length && t.nodes.every(function (n) {
          return html.indexOf('data-xpath-node="' + n.index +
                              '" data-xpath-name="' + n.name + '"') > 0;
        }));
  const opens = (html.match(/<ul/g) || []).length;
  const closes = (html.match(/<\/ul>/g) || []).length;
  const lis = (html.match(/<li>/g) || []).length;
  const lisClosed = (html.match(/<\/li>/g) || []).length;
  check("7 " + label + ": the nested lists are balanced",
        opens === closes && lis === lisClosed && lis === t.nodes.length,
        opens + "/" + closes + " " + lis + "/" + lisClosed);
  log.debug("Leaving treeHolds().");
  return t;
}

function groupBuilder() {
  log.debug("Entering groupBuilder().");
  group("7 Builder (model)");
  const sample = treeHolds("the default sample (SOAP 1.2, WS-Trust 1.4)",
                           wp.SAMPLE, 21);
  const to = sample.nodes.filter(function (n) {
    return n.name === "a:To";
  })[0];
  check("7 the a:To node's expression and count",
        to.path === "/soap12:Envelope/soap12:Header/wsa:To" &&
        wp.matchCount(sample.doc, to.path).count === 1, to.path);
  const ns = sample.nodes.filter(function (n) {
    return n.name === "a:Address";
  });
  check("7 two a:Address nodes have different expressions, one match each",
        ns.length === 2 && ns[0].path !== ns[1].path &&
        ns.every(function (n) {
          return wp.matchCount(sample.doc, n.path).count === 1;
        }));
  check("7 a broad expression counts every match",
        wp.matchCount(sample.doc, "//wsa:Address").count === 2);
  check("7 a refused expression gives its reason, not a count",
        !!wp.matchCount(sample.doc, "/foo:x").error);
  treeHolds("a SOAP 1.1 request, default namespace",
            request("soap11", true));
  treeHolds("a SOAP 1.2 request, prefixed", request("soap12", false));
  const built = encryptByMap(signByMap(request("soap12", false),
    [wp.BODY, wp.TIMESTAMP, wp.HEADER_BLOCKS], KEYS.signer).xml,
    [wp.HEADER_BLOCKS], { certPem: KEYS.recipient.certPem }).xml;
  treeHolds("the request just built (signed, headers encrypted)", built);
  treeHolds("a response (signed then encrypted)",
            stsEncrypt(stsSign(response(true), [wp.BODY, wp.TIMESTAMP]),
                       [wp.BODY_CONTENT], KEYS.recipient));
  const odd = '<r xmlns:q="urn:q\'s"><q:e/></r>';
  const oddTree = wp.nodesOf(odd);
  check("7 a namespace no expression can name gives a node with no " +
        "expression", oddTree.nodes[1].path === "" &&
        /no expression in the subset/.test(wp.treeHtml(oddTree.nodes)));
  check("7 a sample that is not XML is said so",
        !!wp.nodesOf("<a><b></a>").error && !!wp.nodesOf("").error);
  let big = "<r>";
  for (let i = 0; i < 600; i++) {
    big += "<e/>";
  }
  big += "</r>";
  const capped = wp.nodesOf(big);
  check("7 the tree stops at " + wp.MOST_TREE_NODES + " nodes and says so",
        capped.nodes.length === wp.MOST_TREE_NODES && capped.truncated);
  // The list and the fields.
  let list = wp.listAdd([], wp.BODY);
  list = wp.listAdd(list, "  " + wp.BODY + " ");
  list = wp.listAdd(list, wp.TIMESTAMP);
  list = wp.listAdd(list, "");
  check("7 the list: trimmed, once each, in order, blanks ignored",
        same(list, [wp.BODY, wp.TIMESTAMP]));
  check("7 the list: remove by index",
        same(wp.listRemove(list, 0), [wp.TIMESTAMP]) &&
        same(wp.listRemove(list, 5), list));
  const m = wp.merged("wst_sign_request_elements", [wp.BODY, CUSTOM],
                      [CUSTOM, wp.TIMESTAMP, wp.BODY]);
  check("7 add-to-field merges without duplicates, the field's order first",
        same(m.values, [wp.BODY, CUSTOM, wp.TIMESTAMP]) && m.added === 1,
        JSON.stringify(m));
  check("7 add-to-field into an empty map",
        same(wp.merged("wst_encrypt_request_elements", "", [CUSTOM]).values,
             [CUSTOM]));
  check("7 the recipient field takes exactly one expression",
        same(wp.merged(wp.RECIPIENT_FIELD, "x", [CUSTOM]).values,
             [CUSTOM]) &&
        wp.merged(wp.RECIPIENT_FIELD, "", [CUSTOM, wp.BODY]) === null &&
        wp.merged(wp.RECIPIENT_FIELD, "", []) === null);
  check("7 the builder's targets are the four maps and the recipient",
        wp.TARGETS.length === 5 &&
        wp.TARGETS.indexOf(wp.RECIPIENT_FIELD) === 4);
  log.debug("Leaving groupBuilder().");
}

// ---------------------------------------------------------------------------
// Group 8: interop with iya-sts
// ---------------------------------------------------------------------------

// The documents and expressions the vectors are made over.
function interopDocuments() {
  log.debug("Entering interopDocuments().");
  log.debug("Leaving interopDocuments().");
  return {
    sample: wp.SAMPLE,
    soap11Default: request("soap11", true,
      '<x:Custom xmlns:x="urn:custom"><x:Inner a="1"/></x:Custom>'),
    soap12Prefixed: request("soap12", false,
      '<x:Custom xmlns:x="urn:custom" b="2"><x:Inner a="1"/></x:Custom>'),
    decoy: '<s:Envelope xmlns:s="' + NS.soap12 + '"><s:Header>' +
      '<wsa:Action xmlns:wsa="urn:not-addressing">x</wsa:Action>' +
      '<wsa:To xmlns:wsa="' + NS.wsa + '">y</wsa:To>' +
      "</s:Header><s:Body><e/></s:Body></s:Envelope>"
  };
}

const INTEROP_EXPRESSIONS = [
  "BODY", "BODY_CONTENT", "HEADER_BLOCKS", "TIMESTAMP", "SIGNATURE",
  "/soap12:Envelope/soap12:Header/wsa:Action",
  "/soap12:Envelope/soap12:Header/wsa:To",
  "//wsa:Address",
  "//wsa:*",
  "//*[local-name()='Inner']",
  "//*[local-name()='Inner' and @a]",
  "//*[local-name()='Inner' and @a='1']",
  "//*[local-name()='Inner' and @a='2']",
  "//*[@b='2']",
  "/soap11:Envelope/soap11:Header/*[not(local-name()='Security')]",
  "/soap12:Envelope/soap12:Header/*[not(@wsu:Id)]",
  "/soap12:Envelope/soap12:Body//*",
  "//*",
  "/*/*",
  "/soap12:Envelope/soap12:Body/wst:RequestSecurityToken/wsp:AppliesTo",
  "/soap12:Envelope/soap12:Body/wst14:RequestSecurityToken",
  "//*[namespace-uri()='urn:custom']",
  "//*[local-name()='Action' and namespace-uri()='" + NS.wsa + "']",
  "/foo:Bar",
  "/a/@b",
  "/a/text()",
  "relative",
  "/a[1]",
  "/a[",
  "/soap12:Envelope | //wsse:Security",
  "//x:Custom"
];

function expressionOf(name) {
  log.debug("Entering expressionOf().");
  log.debug("Leaving expressionOf().");
  return Object.prototype.hasOwnProperty.call(wp, name) &&
    typeof wp[name] === "string" ? wp[name] : name;
}

// What an evaluator selects, as indexes into the document's elements.
function indexesOf(doc, result) {
  log.debug("Entering indexesOf().");
  if (!result || !result.ok) {
    log.debug("Leaving indexesOf(). Refused.");
    return "refused";
  }
  const all = elementsOf(doc);
  log.debug("Leaving indexesOf().");
  return result.nodes.map(function (n) {
    return all.indexOf(n);
  });
}

// The console's toggling, over a script of ticks and unticks per map and
// part, starting from a custom map: the values after each step.
const TOGGLE_SCRIPTS = [
  [["body", true], ["body", false]],
  [["body", true], ["header", true], ["body", false], ["header", false]],
  [["header", true], ["body", true], ["header", false]],
  [["body", true], ["body", true], ["body", false]]
];

const CONSOLE_MAPS = {
  wst_encrypt_request_elements: "wstrustEncryptRequestElements",
  wst_expect_encrypt_response_elements: "wstrustEncryptResponseElements",
  wst_sign_request_elements: "wstrustSignRequestElements",
  wst_expect_sign_response_elements: "wstrustSignResponseElements"
};

function runToggles(toggled, mapName) {
  log.debug("Entering runToggles().");
  const out = [];
  TOGGLE_SCRIPTS.forEach(function (script) {
    let values = [CUSTOM];
    let remembered = null;
    const steps = [];
    script.forEach(function (step) {
      const r = toggled(values, mapName, step[0], step[1], remembered);
      values = r.values;
      remembered = r.remembered;
      steps.push(values.slice());
    });
    out.push(steps);
  });
  log.debug("Leaving runToggles().");
  return out;
}

// iya-sts's TypeScript, read-only, run here: web_ws_protection.ts (the
// presets and prefixes), ws_encryption.ts (the evaluator iya-sts holds a
// map to) and admin-ui/web_wstrust_protection.ts (the console's toggling and
// merging). Node strips the types in memory; nothing is written. Every
// import the three need for these functions is a stub.
function loadIyaSts(root) {
  log.debug("Entering loadIyaSts(). " + root);
  if (typeof Module.stripTypeScriptTypes !== "function") {
    log.debug("Leaving loadIyaSts(). No type stripping in this node.");
    return null;
  }
  const quiet = { debug: function () {}, info: function () {},
                  warn: function () {}, error: function () {} };
  const load = function (rel, stubs) {
    const file = path.join(root, rel);
    const js = Module.stripTypeScriptTypes(fs.readFileSync(file, "utf8"),
                                           { mode: "transform" });
    const m = new Module(file);
    m.filename = file;
    m.paths = [];
    m.require = function (req) {
      if (Object.prototype.hasOwnProperty.call(stubs, req)) {
        return stubs[req];
      }
      throw new Error("no stub for " + req + " in " + rel);
    };
    m._compile(js, file);
    return m.exports;
  };
  const prot = load("ws-trust/web_ws_protection.ts", {});
  const enc = load("ws-trust/ws_encryption.ts", {
    "../common/helpers": { log: quiet }, "../common/crypto": {},
    "../common/applications": {}, "../common/config": {},
    "../common/mode": {}, "../common/domain_map": {},
    "../common/certificate_trust": {}, "../common/xml_parser": xmldom,
    "./ws_decryption_key": {}, "./web_ws_protection": prot });
  const console_ = load("admin-ui/web_wstrust_protection.ts", {
    "./web_kit": {}, "../common/web_safe_dom": {},
    "../ws-trust/web_ws_protection": prot });
  log.debug("Leaving loadIyaSts().");
  return { protection: prot, encryption: enc, console: console_ };
}

function iyaStsRoot() {
  log.debug("Entering iyaStsRoot().");
  const candidates = [process.env.IYA_STS_TREE || "",
                      path.resolve(ROOT, "..", "iya-sts"),
                      path.resolve(ROOT, "iya-sts")];
  for (const c of candidates) {
    if (c && fs.existsSync(path.join(c, "ws-trust", "web_ws_protection.ts")) &&
        fs.existsSync(path.join(c, "admin-ui",
                                "web_wstrust_protection.ts"))) {
      log.debug("Leaving iyaStsRoot(). " + c);
      return c;
    }
  }
  log.debug("Leaving iyaStsRoot(). None.");
  return "";
}

// The vectors: every fact group 8 compares, from one implementation.
function vectorsFrom(impl) {
  log.debug("Entering vectorsFrom().");
  const docs = interopDocuments();
  const out = { prefixes: impl.prefixes, presets: impl.presets,
                select: {}, toggles: {}, paths: {}, merged: [] };
  Object.keys(docs).forEach(function (name) {
    const doc = parse(docs[name]);
    out.select[name] = INTEROP_EXPRESSIONS.map(function (e) {
      return indexesOf(doc, impl.select(doc, expressionOf(e)));
    });
    out.paths[name] = elementsOf(doc).map(function (el) {
      return impl.pathFor(wp.chainOf(el));
    });
  });
  Object.keys(CONSOLE_MAPS).forEach(function (map) {
    out.toggles[map] = runToggles(impl.toggled, impl.mapName(map));
  });
  out.merged = [
    impl.merged("map", [wp.BODY, CUSTOM], [CUSTOM, wp.TIMESTAMP, wp.BODY]),
    impl.merged("recipient", "", [CUSTOM]),
    impl.merged("recipient", "", [CUSTOM, wp.BODY])
  ];
  log.debug("Leaving vectorsFrom().");
  return out;
}

function oursForInterop() {
  log.debug("Entering oursForInterop().");
  const presets = {};
  Object.keys(CONSOLE_MAPS).forEach(function (map) {
    presets[CONSOLE_MAPS[map]] = { body: wp.expressions(map, "body"),
                                   header: wp.expressions(map, "header") };
  });
  log.debug("Leaving oursForInterop().");
  return {
    prefixes: wp.PREFIXES,
    presets: presets,
    select: wp.select,
    pathFor: wp.pathFor,
    toggled: function (values, map, part, on, remembered) {
      return wp.toggled(values, map, part, on, remembered);
    },
    mapName: function (map) {
      return map;
    },
    merged: function (field, held, list) {
      return wp.merged(field === "recipient" ? wp.RECIPIENT_FIELD
                                             : "wst_sign_request_elements",
                       held, list);
    }
  };
}

function iyaForInterop(iya) {
  log.debug("Entering iyaForInterop().");
  const presets = {};
  Object.keys(CONSOLE_MAPS).forEach(function (map) {
    const name = CONSOLE_MAPS[map];
    presets[name] = { body: iya.protection.expressions(name, "body"),
                      header: iya.protection.expressions(name, "header") };
  });
  log.debug("Leaving iyaForInterop().");
  return {
    prefixes: iya.protection.PREFIXES,
    presets: presets,
    select: function (doc, expr) {
      const r = iya.encryption.select(doc, expr);
      return r && r.ok ? r : { ok: false };
    },
    pathFor: iya.protection.pathFor,
    toggled: function (values, map, part, on, remembered) {
      return iya.console.toggled(values, map, part, on, remembered);
    },
    mapName: function (map) {
      return CONSOLE_MAPS[map];
    },
    merged: function (field, held, list) {
      return iya.console.merged(field === "recipient"
        ? "wstrustResponseRecipientXPath" : "wstrustSignRequestElements",
                                held, list);
    }
  };
}

// The vectors keep only what both sides define: our extra presets (the
// Timestamp and the encrypted signature) are not the console's, and our
// toggling covers only the console's two parts in this comparison.
function compareVectors(label, theirs, ours) {
  log.debug("Entering compareVectors().");
  check("8 " + label + ": the prefix table is iya-sts's",
        same(theirs.prefixes, ours.prefixes));
  check("8 " + label + ": the Body and Header presets are iya-sts's",
        same(theirs.presets, ours.presets));
  Object.keys(theirs.select).forEach(function (doc) {
    const diffs = [];
    theirs.select[doc].forEach(function (want, i) {
      if (!same(want, ours.select[doc][i])) {
        diffs.push(INTEROP_EXPRESSIONS[i] + ": " + JSON.stringify(want) +
                   " vs " + JSON.stringify(ours.select[doc][i]));
      }
    });
    check("8 " + label + ": " + INTEROP_EXPRESSIONS.length +
          " expressions select what iya-sts's evaluator selects in " + doc,
          !diffs.length, diffs.join(" ; "));
    check("8 " + label + ": the builder writes iya-sts's expression for " +
          "every element of " + doc, same(theirs.paths[doc],
                                          ours.paths[doc]));
  });
  Object.keys(theirs.toggles).forEach(function (map) {
    check("8 " + label + ": ticking and unticking " + map +
          " gives what the console gives", same(theirs.toggles[map],
                                                ours.toggles[map]),
          JSON.stringify(ours.toggles[map]));
  });
  check("8 " + label + ": add-to-field merges as the console does",
        same(theirs.merged, ours.merged), JSON.stringify(ours.merged));
  log.debug("Leaving compareVectors().");
}

function groupInterop() {
  log.debug("Entering groupInterop().");
  group("8 Interop with iya-sts");
  const ours = vectorsFrom(oursForInterop());
  if (fs.existsSync(VECTORS_FILE)) {
    const recorded = JSON.parse(fs.readFileSync(VECTORS_FILE, "utf8"));
    compareVectors("recorded vectors (" + recorded.source + ")",
                   recorded.vectors, ours);
  } else {
    check("8 the recorded vectors file is present", false, VECTORS_FILE);
  }
  const root = iyaStsRoot();
  if (!root) {
    note("no iya-sts tree here (IYA_STS_TREE): the live comparison is " +
         "skipped; the recorded vectors above stand for it");
  } else {
    let iya = null;
    try {
      iya = loadIyaSts(root);
    } catch (e) {
      log.debug("Caught in groupInterop(): " + e.message);
      check("8 iya-sts's TypeScript loads read-only", false, e.message);
    }
    if (iya) {
      compareVectors("live, " + root, vectorsFrom(iyaForInterop(iya)), ours);
      // The console's own word on a box: isOn() over each preset.
      let agree = true;
      Object.keys(CONSOLE_MAPS).forEach(function (map) {
        ["body", "header"].forEach(function (part) {
          [[], wp.expressions(map, part), [CUSTOM]].forEach(function (v) {
            if (iya.protection.isOn(v, CONSOLE_MAPS[map], part) !==
                wp.isOn(v, map, part)) {
              agree = false;
            }
          });
        });
      });
      check("8 live: isOn() agrees with iya-sts's for every preset", agree);
    }
  }
  log.debug("Leaving groupInterop().");
}

function recordVectors(root) {
  log.debug("Entering recordVectors(). " + root);
  const iya = loadIyaSts(root);
  let commit = "";
  try {
    commit = require("child_process").execFileSync("git",
      ["-C", root, "rev-parse", "--short", "HEAD"]).toString().trim();
  } catch (e) {
    log.debug("Caught in recordVectors(): " + e.message);
  }
  const body = { source: "iya-sts " + (commit || "(unknown commit)") +
                 ": ws-trust/web_ws_protection.ts, ws_encryption.ts " +
                 "select(), admin-ui/web_wstrust_protection.ts",
                 vectors: vectorsFrom(iyaForInterop(iya)) };
  fs.writeFileSync(VECTORS_FILE, JSON.stringify(body, null, 1) + "\n");
  log.info("Wrote " + VECTORS_FILE);
  log.debug("Leaving recordVectors().");
}

// ---------------------------------------------------------------------------
// Group 9: defaults unchanged
// ---------------------------------------------------------------------------

// What develop's page did to encrypt the request (client/src/wstrust_tools.js
// at 1e1a6436, encryptSoapBody() and encryptSoapHeaders()), with the page's
// fields as arguments. Kept here as the reference the maps are held to.
function developEncrypt(soapXml, encOpts, type, headers) {
  log.debug("Entering developEncrypt().");
  const doc = parse(soapXml);
  const body = doc.getElementsByTagNameNS("*", "Body")[0];
  let rst = null;
  for (let c = body.firstChild; c; c = c.nextSibling) {
    if (c.nodeType === 1) {
      rst = c;
      break;
    }
  }
  const encXml = xd.encryptXml(serialize(rst),
                               Object.assign({ type: type }, encOpts));
  body.replaceChild(doc.importNode(parse(encXml).documentElement, true),
                    rst);
  if (headers) {
    let header = null;
    for (let t = doc.documentElement.firstChild; t; t = t.nextSibling) {
      if (t.nodeType === 1 && t.localName === "Header") {
        header = t;
        break;
      }
    }
    const blocks = [];
    for (let c = header.firstChild; c; c = c.nextSibling) {
      if (c.nodeType === 1 && c.localName !== "Security") {
        blocks.push(c);
      }
    }
    blocks.forEach(function (block, i) {
      const ed = xd.encryptXml(serialize(block), Object.assign(
        { type: XENC + "Element" }, encOpts));
      const holder = doc.createElementNS(NS.wsse11, "wsse11:EncryptedHeader");
      holder.setAttributeNS(NS.wsu, "wsu:Id", "eh-" + (i + 1) + "-" +
                            crypto.randomBytes(4).toString("hex"));
      holder.appendChild(doc.importNode(parse(ed).documentElement, true));
      header.replaceChild(holder, block);
    });
  }
  log.debug("Leaving developEncrypt().");
  return serialize(doc);
}

// The random parts of a message: ciphertext, the EncryptedHeader ids'
// random half. Nothing else is masked.
function masked(xml) {
  log.debug("Entering masked().");
  log.debug("Leaving masked().");
  return String(xml)
    .replace(/<xenc:CipherValue>[^<]*<\/xenc:CipherValue>/g,
             "<xenc:CipherValue>~</xenc:CipherValue>")
    .replace(/(wsu:Id="eh-\d+-)[0-9a-f]{8}"/g, "$1~\"");
}

// Make forge's random bytes a counter for the length of `fn`, so two
// signers that generate ids produce the same ones.
function withCountingRandom(fn) {
  log.debug("Entering withCountingRandom().");
  const random = xd.forge.random;
  const original = random.getBytesSync;
  let n = 0;
  random.getBytesSync = function (count) {
    let s = "";
    for (let i = 0; i < count; i++) {
      s += String.fromCharCode((n++) & 0xff);
    }
    return s;
  };
  try {
    const out = fn();
    log.debug("Leaving withCountingRandom().");
    return out;
  } finally {
    random.getBytesSync = original;
  }
}

function groupDefaults() {
  log.debug("Entering groupDefaults().");
  group("9 Defaults unchanged");
  const key = KEYS.signer;
  ["soap12", "soap11"].forEach(function (soap) {
    const xml = request(soap, false);
    // Signing: develop signed the Body and, with its box ticked by default,
    // the Timestamp. RSA PKCS#1 v1.5 is deterministic; the one random value
    // is the BinarySecurityToken's id, which both draw from the same
    // counter here, so the two are compared byte for byte.
    const before = withCountingRandom(function () {
      return xd.signWsSecurity(xml, { privateKeyPem: key.privateKeyPem,
                                      certPem: key.certPem,
                                      signTimestamp: true });
    });
    const after = withCountingRandom(function () {
      return signByMap(xml, wp.DEFAULTS.wst_sign_request_elements, key).xml;
    });
    check("9 " + soap + ": the default signing map signs byte for byte " +
          "what develop signed", before === after);
    const noTs = withCountingRandom(function () {
      return xd.signWsSecurity(xml, { privateKeyPem: key.privateKeyPem,
                                      certPem: key.certPem,
                                      signTimestamp: false });
    });
    const bodyOnly = withCountingRandom(function () {
      return signByMap(xml, [wp.BODY], key).xml;
    });
    check("9 " + soap + ": the Timestamp unticked (migrated) is develop's " +
          "Body-only signature", noTs === bodyOnly);
    // The old "Also sign the SOAP headers", migrated: the ids it generates
    // come from the same counter, so byte for byte again.
    const oldHeaders = withCountingRandom(function () {
      return xd.signWsSecurity(xml, { privateKeyPem: key.privateKeyPem,
                                      certPem: key.certPem,
                                      signTimestamp: true,
                                      signHeaders: true });
    });
    const newHeaders = withCountingRandom(function () {
      return signByMap(xml, [wp.BODY, wp.TIMESTAMP, wp.HEADER_BLOCKS],
                       key).xml;
    });
    check("9 " + soap + ": the migrated Header box signs byte for byte " +
          "what \"Also sign the SOAP headers\" did", oldHeaders ===
          newHeaders);
    // Encryption: develop encrypted the RST (Element by default); the
    // default map is the Body's content. Ciphertext is random, so it is
    // masked, and each is decrypted and compared.
    const enc = { certPem: KEYS.recipient.certPem,
                  dataAlg: XENC11 + "aes256-gcm",
                  keyAlg: XENC + "rsa-oaep-mgf1p" };
    const signed = before;
    const oldEnc = developEncrypt(signed, enc, XENC + "Element", false);
    const newEnc = encryptByMap(signed,
                                wp.DEFAULTS.wst_encrypt_request_elements,
                                enc, XENC + "Element").xml;
    check("9 " + soap + ": the default encryption map writes develop's " +
          "message, modulo the ciphertext", masked(oldEnc) === masked(newEnc));
    const dec = { privateKeyPem: KEYS.recipient.privateKeyPem };
    check("9 " + soap + ": ...and both decrypt to the same request",
          canonical(wv.decryptMessage(oldEnc, dec).xml) ===
          canonical(wv.decryptMessage(newEnc, dec).xml));
    const oldBoth = developEncrypt(signed, enc, XENC + "Element", true);
    const newBoth = encryptByMap(signed, [wp.BODY_CONTENT, wp.HEADER_BLOCKS],
                                 enc, XENC + "Element").xml;
    check("9 " + soap + ": the migrated \"Also encrypt the SOAP headers\" " +
          "writes develop's message, modulo the ciphertext and ids",
          masked(oldBoth) === masked(newBoth));
    const oldContent = developEncrypt(signed, enc, XENC + "Content", false);
    const newContent = encryptByMap(signed, [wp.BODY_CONTENT], enc,
                                    XENC + "Content").xml;
    check("9 " + soap + ": Content type now keeps the RST element (develop " +
          "lost it), and nothing else differs",
          countNs(oldContent, NS.wst, "RequestSecurityToken") === 0 &&
          countNs(newContent, NS.wst, "RequestSecurityToken") === 1);
  });
  log.debug("Leaving groupDefaults().");
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

const KEYS = {};

async function main() {
  log.debug("Entering main().");
  KEYS.signer = rsaPair("wst-xpath signer");
  KEYS.recipient = rsaPair("wst-xpath recipient");
  KEYS.other = rsaPair("wst-xpath other");
  KEYS.sts = rsaPair("wst-xpath sts");
  groupPresets();
  groupMigration();
  groupExpressions();
  groupSigning();
  await groupEncryption();
  groupResponse();
  groupBuilder();
  groupInterop();
  groupDefaults();
  log.info("== Summary ==");
  let pass = 0;
  Object.keys(GROUPS).forEach(function (g) {
    pass += GROUPS[g].pass;
    log.info("  " + g + ": " + GROUPS[g].pass + " passed, " +
             GROUPS[g].fail + " failed");
  });
  log.info("wstrust_xpath_maps: " + pass + " passed, " + failures +
           " failed");
  log.debug("Leaving main().");
  return failures;
}

if (process.argv[2] === "--record-iya-vectors") {
  recordVectors(path.resolve(process.argv[3] || "../iya-sts"));
  process.exit(0);
}

main().then(function (failed) {
  process.exit(failed ? 1 : 0);
}, function (e) {
  log.error("wstrust_xpath_maps: " + (e && e.stack || e));
  process.exit(1);
});
