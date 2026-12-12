// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: wss_verify.js
//
// ---------------------------------------------------------------------------
// THE WS-SECURITY MESSAGE SIGNATURE ON A RESPONSE, and the trust in whoever
// made it (#639).
//
// The WS-Trust response page had one signature check: the issued assertion's
// enveloped signature. A response carries a SECOND one that means something
// else — the ds:Signature in the SOAP header's wsse:Security, over the
// Timestamp and the Body (and whatever else the STS chose), made with the
// STS's key at the moment it answered. The assertion's signature travels with
// the assertion and says who issued the token; the message's says that THIS
// answer, now, came from the STS and was not altered or replayed. This module
// reads and verifies that one, and decides whether its signer is trusted.
//
// THREE THINGS ABOUT IT ARE WORTH KNOWING BEFORE CHANGING IT.
//
//   * THE ORDER OF PROTECTION DECIDES WHAT IS VERIFIED. WS-SecurityPolicy's
//     default is sign-then-encrypt (iya-sts's too): the Body's digest is over
//     the PLAINTEXT Body, so the signature can only be checked after the Body
//     is decrypted and the plaintext put back where the EncryptedData stood.
//     Encrypt-then-sign digests the CIPHERTEXT, so it is checked on the
//     message as it arrived. decryptMessage() builds the first; the page
//     verifies both readings and reports the one that holds, as iya-sts's own
//     signedReading() does for a request. An ENCRYPTED SIGNATURE
//     (sp:EncryptSignature) is an EncryptedData in the header where the
//     ds:Signature was, so it exists only in the decrypted reading.
//   * THE SIGNATURE IS FOUND BY POSITION, not by name: the ds:Signature that is
//     a direct child of the Envelope's Header's wsse:Security. An issued
//     assertion's own signature is also a ds:Signature, and "the first one in
//     the document" is the header's only while nobody puts an assertion in a
//     header — which a request with a SAML credential does.
//   * THE KEY IS THE CERTIFICATE THE SecurityTokenReference NAMES, never
//     "any certificate in the message". A Reference to a BinarySecurityToken
//     by its wsu:Id, a KeyIdentifier (ThumbprintSHA1, X509SubjectKeyIdentifier
//     or a whole X509v3), an X509IssuerSerial, or a ds:X509Data certificate;
//     a KeyIdentifier is resolved among the message's tokens and the
//     certificates the person supplied as trust, nothing else.
//
// The cryptography is crypto_provider.js's through a verifier built from the
// certificate's SubjectPublicKeyInfo, so RSA, RSA-PSS, ECDSA, EdDSA and the
// draft ML-DSA / SLH-DSA SignatureMethods all verify here, which xmldsig.js's
// built-in RSA path would not.
//
// TRUST IS SEPARATE FROM VALIDITY, ALWAYS. A signature that verifies against
// the certificate the response carried about itself proves the message was
// not altered after it was signed and NOTHING about who signed it: a forger's
// own certificate verifies its own signature. So evaluateTrust() answers
// separately, in one of two ways the person chooses: "I trust this
// certificate" (an explicit choice, reported as such), or a path from the
// signer to a CA certificate they supplied (signatures, validity dates,
// basicConstraints cA and keyUsage keyCertSign on every issuer,
// digitalSignature or nonRepudiation on the signer).
//
// No DOM beyond DOMParser / XMLSerializer, so
// tests/wstrust_response_security.js drives every case in node under @xmldom.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
var xd = require("./xmldsig");
var provider = require("./crypto_provider");
var cbytes = require("./crypto_bytes");
var keyImport = require("./key_import");
var x509 = require("./x509");
// RFC 10073 composite ML-DSA keys, which crypto_provider.js does not read
// (its post-quantum table is the pure RFC 9881/9909/9935 OIDs): a document
// signed under one of rcbj/iya-sts#2696's provisional composite URIs is
// verified here against the key in its certificate or DEREncodedKeyValue.
var pqx = require("./pqc_x509");

// A node consumer (the tests load this module directly) may have no
// CONFIG_FILE, so fall back to info rather than failing to load.
var log = bunyan.createLogger({
  name: "wss_verify",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

var WSSE_NS = 'http://docs.oasis-open.org/wss/2004/01/' +
    'oasis-200401-wss-wssecurity-secext-1.0.xsd';
var WSU_NS = 'http://docs.oasis-open.org/wss/2004/01/' +
    'oasis-200401-wss-wssecurity-utility-1.0.xsd';
var X509V3 = 'http://docs.oasis-open.org/wss/2004/01/' +
    'oasis-200401-wss-x509-token-profile-1.0#X509v3';
var X509_SKI = 'http://docs.oasis-open.org/wss/2004/01/' +
    'oasis-200401-wss-x509-token-profile-1.0#X509SubjectKeyIdentifier';
var THUMBPRINT_SHA1 = 'http://docs.oasis-open.org/wss/' +
    'oasis-wss-soap-message-security-1.1#ThumbprintSHA1';
var X509_PKIPATH = 'http://docs.oasis-open.org/wss/2004/01/' +
    'oasis-200401-wss-x509-token-profile-1.0#X509PKIPathv1';

// A Timestamp is "current" within this much clock skew either side — WSS4J's
// default future tolerance, and what iya-sts allows a request.
var SKEW_SECONDS = 300;

// The most EncryptedData one message may have opened: iya-sts's own bound on
// a request, so a pathological answer cannot spin the page.
var MOST_DECRYPTIONS = 64;

// ---------------------------------------------------------------------------
// Finding things by position
// ---------------------------------------------------------------------------

function childrenByLocal(el, name) {
  log.debug("Entering childrenByLocal(). " + name);
  var out = [];
  var c = el ? el.firstChild : null;
  while (c) {
    if (c.nodeType === 1 && c.localName === name) {
      out.push(c);
    }
    c = c.nextSibling;
  }
  log.debug("Leaving childrenByLocal(). " + out.length);
  return out;
}

function firstChildByLocal(el, name) {
  log.debug("Entering firstChildByLocal(). " + name);
  log.debug("Leaving firstChildByLocal().");
  return childrenByLocal(el, name)[0] || null;
}

// The parts of the envelope WS-Security names: the Envelope's own Header and
// Body, and the Header's wsse:Security. Nested lookalikes do not count.
function envelopeParts(doc) {
  log.debug("Entering envelopeParts().");
  var env = doc && doc.documentElement;
  if (!env || env.localName !== 'Envelope') {
    log.debug("Leaving envelopeParts(). Not an envelope.");
    return { envelope: null, header: null, body: null, security: null };
  }
  var header = firstChildByLocal(env, 'Header');
  var body = firstChildByLocal(env, 'Body');
  var security = header ? firstChildByLocal(header, 'Security') : null;
  log.debug("Leaving envelopeParts().");
  return { envelope: env, header: header, body: body, security: security };
}

function idOf(el) {
  log.debug("Entering idOf().");
  var id = el.getAttributeNS(WSU_NS, 'Id') || el.getAttribute('wsu:Id') ||
      el.getAttribute('Id') || el.getAttribute('ID') || '';
  log.debug("Leaving idOf().");
  return id;
}

// Every element in the document carrying `id` in any of the id attributes a
// reference can name. More than one is a WRAPPING hazard, reported.
function elementsWithId(doc, id) {
  log.debug("Entering elementsWithId().");
  var out = [];
  var all = doc.getElementsByTagName('*');
  for (var i = 0; i < all.length; i++) {
    var e = all[i];
    for (var j = 0; j < e.attributes.length; j++) {
      var a = e.attributes[j];
      var ln = a.localName || a.name;
      if ((ln === 'Id' || ln === 'ID' || ln === 'id' ||
           ln === 'AssertionID') && a.value === id) {
        out.push(e);
        break;
      }
    }
  }
  log.debug("Leaving elementsWithId(). " + out.length);
  return out;
}

function parse(xml, what) {
  log.debug("Entering parse(). " + what);
  var doc = new DOMParser().parseFromString(String(xml || ''),
                                            'application/xml');
  if (!xml || doc.getElementsByTagName('parsererror').length ||
      !doc.documentElement) {
    log.debug("Leaving parse(). Malformed.");
    throw new Error(what + ' is not well-formed XML.');
  }
  log.debug("Leaving parse().");
  return doc;
}

// ---------------------------------------------------------------------------
// Decrypting a whole message, in place
// ---------------------------------------------------------------------------

// The namespace declarations in scope at `el`, nearest first winning, as an
// attribute string — so a decrypted fragment whose prefixes were declared on
// an ancestor (wst, soap) parses the way it was written.
function inScopeNamespaceAttrs(el) {
  log.debug("Entering inScopeNamespaceAttrs().");
  var seen = {};
  var out = '';
  for (var n = el; n && n.nodeType === 1; n = n.parentNode) {
    for (var i = 0; i < n.attributes.length; i++) {
      var a = n.attributes[i];
      var name = a.name;
      if ((name === 'xmlns' || name.indexOf('xmlns:') === 0) && !seen[name]) {
        seen[name] = true;
        out += ' ' + name + '="' + xd.xmlEscape(a.value) + '"';
      }
    }
  }
  log.debug("Leaving inScopeNamespaceAttrs().");
  return out;
}

// What decryptXml() is handed for one EncryptedData. An EncryptedAssertion
// that carries its own EncryptedKey is self-contained, and opening it from
// the whole message would pair it with the header's key instead (the "first
// EncryptedKey in the document" fallback); anything else needs the whole
// message, where WS-Security 1.1 section 9 keeps its key.
function decryptionSource(doc, ed) {
  log.debug("Entering decryptionSource().");
  var parent = ed.parentNode;
  if (parent && parent.localName === 'EncryptedAssertion' &&
      parent.getElementsByTagNameNS('*', 'EncryptedKey').length) {
    var shell = parent.cloneNode(true);
    var holder = parse('<x' + inScopeNamespaceAttrs(parent) + '/>',
                       'The EncryptedAssertion').documentElement;
    holder.appendChild(holder.ownerDocument.importNode(shell, true));
    log.debug("Leaving decryptionSource(). The EncryptedAssertion.");
    return new XMLSerializer().serializeToString(holder);
  }
  // The whole message, with THIS EncryptedData first: decryptXml() opens the
  // first one it meets, so every EncryptedData before it is set aside in the
  // copy (by Id where it has one, else by position).
  var copy = parse(new XMLSerializer().serializeToString(doc),
                   'The message');
  var all = copy.getElementsByTagNameNS('*', 'EncryptedData');
  var originals = doc.getElementsByTagNameNS('*', 'EncryptedData');
  var index = -1;
  for (var i = 0; i < originals.length; i++) {
    if (originals[i] === ed) {
      index = i;
      break;
    }
  }
  var drop = [];
  for (var j = 0; j < index && j < all.length; j++) {
    drop.push(all[j]);
  }
  drop.forEach(function (n) {
    n.parentNode.removeChild(n);
  });
  log.debug("Leaving decryptionSource(). The message, EncryptedData #" +
            index + ".");
  return new XMLSerializer().serializeToString(copy);
}

// Replace `target` (an EncryptedData, or the EncryptedHeader around one) with
// the plaintext it held: an element (Type Element) or content (Type Content),
// parsed in the namespaces in scope where it stood.
function substitute(doc, target, plaintext) {
  log.debug("Entering substitute().");
  var text = String(plaintext).replace(/^\s*<\?xml[^>]*\?>/, '');
  var wrapper = parse('<iya-plain' + inScopeNamespaceAttrs(target.parentNode) +
                      '>' + text + '</iya-plain>', 'The decrypted content')
      .documentElement;
  var parent = target.parentNode;
  var first = null;
  var nodes = [];
  for (var c = wrapper.firstChild; c; c = c.nextSibling) {
    nodes.push(c);
  }
  nodes.forEach(function (n) {
    var imported = doc.importNode(n, true);
    parent.insertBefore(imported, target);
    if (imported.nodeType === 1) {
      // Marked as restored from ciphertext, so the page's protection
      // checks (wstrust_protection.js wasRestored()) can tell an element
      // that arrived encrypted from one that arrived in the clear.
      imported._wstRestored = true;
      if (!first) {
        first = imported;
      }
    }
  });
  parent.removeChild(target);
  log.debug("Leaving substitute().");
  return first;
}

// Open every EncryptedData in a SOAP message and put each plaintext back where
// its ciphertext stood. `keyOpts` is decryptXml()'s ({ privateKeyPem } or a
// KEM's). Returns { xml, doc, opened: [{ where, id, type, element }],
// errors[] }; `doc` is the opened document with each restored element marked
// `_wstRestored`, and `xml` is the message with everything that opened replaced, and a failure is
// recorded and left encrypted rather than thrown, so a page can show what did
// open.
function decryptMessage(xml, keyOpts) {
  log.debug("Entering decryptMessage().");
  var doc = parse(xml, 'The response');
  var parts = envelopeParts(doc);
  var opened = [];
  var errors = [];
  var failed = [];
  for (var round = 0; round < MOST_DECRYPTIONS; round++) {
    var eds = doc.getElementsByTagNameNS('*', 'EncryptedData');
    var ed = null;
    for (var i = 0; i < eds.length; i++) {
      if (failed.indexOf(eds[i]) === -1) {
        ed = eds[i];
        break;
      }
    }
    if (!ed) {
      break;
    }
    var id = ed.getAttribute('Id') || idOf(ed);
    var type = ed.getAttribute('Type') || '';
    var where = (parts.header && isInside(ed, parts.header)) ? 'header'
      : (parts.body && isInside(ed, parts.body)) ? 'body' : 'message';
    var plaintext;
    try {
      plaintext = xd.decryptXml(decryptionSource(doc, ed), keyOpts || {});
    } catch (e) {
      log.debug("Caught in decryptMessage(): " + e.message);
      errors.push((id ? '#' + id : 'An EncryptedData') + ' (' + where +
                  '): ' + e.message);
      failed.push(ed);
      continue;
    }
    var target = (ed.parentNode && ed.parentNode.localName ===
                  'EncryptedHeader') ? ed.parentNode : ed;
    var element;
    try {
      element = substitute(doc, target, plaintext);
    } catch (e2) {
      log.debug("Caught in decryptMessage(): " + e2.message);
      errors.push((id ? '#' + id : 'An EncryptedData') + ': the plaintext ' +
                  'could not be put back: ' + e2.message);
      failed.push(ed);
      continue;
    }
    opened.push({ where: where, id: id,
                  type: /#Content$/.test(type) ? 'Content' : 'Element',
                  element: element ? element.localName : '' });
  }
  log.debug("Leaving decryptMessage(). opened=" + opened.length +
            " errors=" + errors.length);
  return { xml: new XMLSerializer().serializeToString(doc), doc: doc,
           opened: opened, errors: errors };
}

function isInside(node, ancestor) {
  log.debug("Entering isInside().");
  for (var n = node; n; n = n.parentNode) {
    if (n === ancestor) {
      log.debug("Leaving isInside(). Yes.");
      return true;
    }
  }
  log.debug("Leaving isInside(). No.");
  return false;
}

// ---------------------------------------------------------------------------
// The signer's certificate
// ---------------------------------------------------------------------------

function b64OfPem(pem) {
  log.debug("Entering b64OfPem().");
  log.debug("Leaving b64OfPem().");
  return cbytes.bytesToB64(cbytes.pemToDer(pem));
}

function thumbprintB64(certB64) {
  log.debug("Entering thumbprintB64().");
  var out = cbytes.bytesToB64(provider.digest('sha1',
                                              cbytes.b64ToBytes(certB64)));
  log.debug("Leaving thumbprintB64().");
  return out;
}

// The SHA-256 of a certificate, colon-separated upper-case hex — the
// fingerprint saml_cert.html shows, so the two can be compared by eye.
function certSha256(certB64) {
  log.debug("Entering certSha256().");
  var hex = cbytes.bytesToHex(provider.digest('sha256',
                                              cbytes.b64ToBytes(certB64)));
  log.debug("Leaving certSha256().");
  return hex.toUpperCase().match(/../g).join(':');
}

// A certificate's public key as a dsig11:DEREncodedKeyValue may carry it:
// { spki, raw } — the SubjectPublicKeyInfo DER (what XML Signature 1.1
// section 4.5.4 says the element holds) and the BIT STRING's own bytes (what
// common/xmldsig.js writes for an ML-KEM or composite ML-KEM recipient),
// each base64; null when the certificate cannot be read. The WS-Trust
// response page compares a KEM recipient with these.
function publicKeyB64(certB64) {
  log.debug("Entering publicKeyB64().");
  try {
    var spki = keyImport.spkiOfCertificate(cbytes.b64ToBytes(certB64));
    var asn1js = require("asn1js");
    var parsed = asn1js.fromBER(spki.buffer.slice(spki.byteOffset,
        spki.byteOffset + spki.byteLength));
    var bits = new Uint8Array(
        parsed.result.valueBlock.value[1].valueBlock.valueHexView);
    log.debug("Leaving publicKeyB64().");
    return { spki: cbytes.bytesToB64(spki), raw: cbytes.bytesToB64(bits) };
  } catch (e) {
    log.debug("Caught in publicKeyB64(): " + e.message);
    log.debug("Leaving publicKeyB64(). Unreadable.");
    return null;
  }
}

// The subjectKeyIdentifier extension's value, base64; '' when there is none.
function skiB64(certB64) {
  log.debug("Entering skiB64().");
  try {
    var pkijs = require("pkijs");
    var der = cbytes.b64ToBytes(certB64);
    var cert = pkijs.Certificate.fromBER(der);
    var ext = (cert.extensions || []).filter(function (e) {
      return e.extnID === '2.5.29.14';
    })[0];
    if (!ext) {
      log.debug("Leaving skiB64(). None.");
      return '';
    }
    var asn1js = require("asn1js");
    var inner = asn1js.fromBER(ext.extnValue.valueBlock.valueHexView).result;
    log.debug("Leaving skiB64().");
    return cbytes.bytesToB64(new Uint8Array(inner.valueBlock.valueHexView));
  } catch (e) {
    log.debug("Caught in skiB64(): " + e.message);
    log.debug("Leaving skiB64(). Unreadable.");
    return '';
  }
}

// { serial (decimal string), issuer (normalised) } of a certificate.
function issuerSerialOf(certB64) {
  log.debug("Entering issuerSerialOf().");
  try {
    var pkijs = require("pkijs");
    var cert = pkijs.Certificate.fromBER(cbytes.b64ToBytes(certB64));
    var hex = cbytes.bytesToHex(
        new Uint8Array(cert.serialNumber.valueBlock.valueHexView));
    log.debug("Leaving issuerSerialOf().");
    return { serial: BigInt('0x' + (hex || '0')).toString(10),
             issuer: normaliseDn(x509.dnToString(cert.issuer)) };
  } catch (e) {
    log.debug("Caught in issuerSerialOf(): " + e.message);
    log.debug("Leaving issuerSerialOf(). Unreadable.");
    return null;
  }
}

// A DN compared loosely: RDNs in any order, case and spaces ignored, so
// "CN=x, O=y" and "O=y,CN=x" are one name. A debugger reads names written by
// several toolkits; a strict comparison would report a mismatch nobody made.
function normaliseDn(dn) {
  log.debug("Entering normaliseDn().");
  var out = String(dn || '').split(/\s*,\s*/).map(function (rdn) {
    return rdn.replace(/\s+/g, '').toLowerCase()
      .replace(/^commonname=/, 'cn=').replace(/^organizationname=/, 'o=');
  }).filter(Boolean).sort().join(',');
  log.debug("Leaving normaliseDn().");
  return out;
}

// Which certificate the Signature's KeyInfo names. `candidates` is the
// certificates outside the message a KeyIdentifier may resolve to (bare
// base64). Returns { certB64, kind, detail, error }.
function resolveSigner(doc, sig, candidates) {
  log.debug("Entering resolveSigner().");
  var keyInfo = firstChildByLocal(sig, 'KeyInfo');
  if (!keyInfo) {
    log.debug("Leaving resolveSigner(). No KeyInfo.");
    return { error: 'The Signature has no KeyInfo, so nothing names its key.' };
  }
  var parts = envelopeParts(doc);
  var tokens = [];
  var bsts = parts.security
    ? childrenByLocal(parts.security, 'BinarySecurityToken') : [];
  bsts.forEach(function (b) {
    var vt = b.getAttribute('ValueType') || '';
    if (vt === X509V3 || /#X509v3$/.test(vt)) {
      tokens.push((b.textContent || '').replace(/\s+/g, ''));
    }
  });
  var pool = tokens.concat(candidates || []);
  var str = firstChildByLocal(keyInfo, 'SecurityTokenReference');
  if (str) {
    var ref = firstChildByLocal(str, 'Reference');
    if (ref) {
      var uri = ref.getAttribute('URI') || '';
      var id = uri.charAt(0) === '#' ? uri.substring(1) : '';
      var found = id ? elementsWithId(doc, id) : [];
      var bst = found.filter(function (e) {
        return e.localName === 'BinarySecurityToken';
      })[0];
      if (!bst) {
        log.debug("Leaving resolveSigner(). Reference resolves to nothing.");
        return { kind: 'Reference',
                 error: 'The SecurityTokenReference points at "' + uri +
                     '", and no BinarySecurityToken in the message has ' +
                     'that wsu:Id.' };
      }
      var vt2 = bst.getAttribute('ValueType') || '';
      var text = (bst.textContent || '').replace(/\s+/g, '');
      if (vt2 === X509_PKIPATH) {
        log.debug("Leaving resolveSigner(). PKIPath.");
        return { kind: 'Reference', detail: uri + ' (X509PKIPathv1)',
                 error: 'The token is an X509PKIPathv1, which this page ' +
                     'does not unpack; an #X509v3 token is read.' };
      }
      log.debug("Leaving resolveSigner(). BinarySecurityToken.");
      return { certB64: text, kind: 'BinarySecurityToken',
               detail: 'wsse:Reference ' + uri + ' to a BinarySecurityToken' +
                   (vt2 ? ' (' + vt2.split('#').pop() + ')' : '') };
    }
    var ki = firstChildByLocal(str, 'KeyIdentifier');
    if (ki) {
      var kvt = ki.getAttribute('ValueType') || '';
      var value = (ki.textContent || '').replace(/\s+/g, '');
      var match = null;
      var label;
      if (kvt === THUMBPRINT_SHA1 || /#ThumbprintSHA1$/.test(kvt)) {
        label = 'ThumbprintSHA1';
        match = pool.filter(function (c) {
          return thumbprintB64(c) === value;
        })[0];
      } else if (kvt === X509_SKI || /#X509SubjectKeyIdentifier$/.test(kvt)) {
        label = 'X509SubjectKeyIdentifier';
        match = pool.filter(function (c) {
          return skiB64(c) === value;
        })[0];
      } else if (kvt === X509V3 || /#X509v3$/.test(kvt)) {
        label = 'X509v3';
        match = value;
      } else {
        log.debug("Leaving resolveSigner(). Unknown KeyIdentifier.");
        return { kind: 'KeyIdentifier', error: 'The KeyIdentifier\'s ' +
                 'ValueType "' + kvt + '" is not one this page resolves.' };
      }
      if (!match) {
        log.debug("Leaving resolveSigner(). KeyIdentifier unmatched.");
        return { kind: 'KeyIdentifier', detail: label + ' ' + value,
                 error: 'The ' + label + ' KeyIdentifier matches no ' +
                     'certificate in the message or in the trust settings ' +
                     'below. Add the signer\'s certificate (or its CA ' +
                     'bundle) there.' };
      }
      log.debug("Leaving resolveSigner(). KeyIdentifier.");
      return { certB64: match, kind: 'KeyIdentifier',
               detail: label + ' ' + value };
    }
    var isEl = str.getElementsByTagNameNS('*', 'X509IssuerSerial')[0];
    if (isEl) {
      var name = (isEl.getElementsByTagNameNS('*', 'X509IssuerName')[0] ||
                  {}).textContent || '';
      var serial = ((isEl.getElementsByTagNameNS('*', 'X509SerialNumber')[0] ||
                     {}).textContent || '').trim();
      var want = normaliseDn(name);
      var hit = pool.filter(function (c) {
        var is = issuerSerialOf(c);
        return is && is.serial === serial && is.issuer === want;
      })[0];
      log.debug("Leaving resolveSigner(). X509IssuerSerial.");
      return hit ? { certB64: hit, kind: 'X509IssuerSerial',
                     detail: name + ' / ' + serial }
                 : { kind: 'X509IssuerSerial', detail: name + ' / ' + serial,
                     error: 'The X509IssuerSerial matches no certificate in ' +
                         'the message or in the trust settings below.' };
    }
  }
  var x509Data = keyInfo.getElementsByTagNameNS('*', 'X509Certificate')[0];
  if (x509Data) {
    log.debug("Leaving resolveSigner(). X509Data.");
    return { certB64: (x509Data.textContent || '').replace(/\s+/g, ''),
             kind: 'X509Data', detail: 'ds:X509Data/ds:X509Certificate' };
  }
  var dek = keyInfo.getElementsByTagNameNS('*', 'DEREncodedKeyValue')[0];
  if (dek) {
    log.debug("Leaving resolveSigner(). DEREncodedKeyValue.");
    return { spkiB64: (dek.textContent || '').replace(/\s+/g, ''),
             kind: 'DEREncodedKeyValue',
             detail: 'dsig11:DEREncodedKeyValue (a bare public key, no ' +
                 'certificate)' };
  }
  log.debug("Leaving resolveSigner(). Unrecognised KeyInfo.");
  return { error: 'The KeyInfo holds nothing this page resolves (a ' +
           'SecurityTokenReference, an X509Data or a DEREncodedKeyValue).' };
}

// The key a dsig11:DEREncodedKeyValue carries. XML Signature 1.1 section
// 4.5.4 makes it a SubjectPublicKeyInfo; a post-quantum signer that wrote
// the bare public key (this debugger's own WS-Trust page did, before #639)
// is read too when the SignatureMethod names a post-quantum algorithm and
// the length is that algorithm's, and the key reference says which it was.
function keyFromDerEncodedKeyValue(sig, signer) {
  log.debug("Entering keyFromDerEncodedKeyValue().");
  var der = cbytes.b64ToBytes(signer.spkiB64);
  try {
    var spki = importVerificationKey(der, 'spki-der');
    log.debug("Leaving keyFromDerEncodedKeyValue(). SPKI.");
    return spki;
  } catch (e) {
    log.debug("Caught in keyFromDerEncodedKeyValue(): " + e.message);
    var si = firstChildByLocal(sig, 'SignedInfo');
    var sm = si ? firstChildByLocal(si, 'SignatureMethod') : null;
    var spec = sm ? xd.SIG_METHODS[sm.getAttribute('Algorithm') || ''] : null;
    if (spec && spec.postQuantum && spec.pubBytes === der.length) {
      signer.detail = 'dsig11:DEREncodedKeyValue holding a bare ' + spec.alg +
          ' public key, not the SubjectPublicKeyInfo XML Signature 1.1 ' +
          'section 4.5.4 specifies';
      log.debug("Leaving keyFromDerEncodedKeyValue(). Raw " + spec.alg);
      if (spec.family === 'composite-mldsa') {
        return { type: 'composite', alg: spec.alg, pub: der };
      }
      return provider.importKey(der, { format: 'raw', type: spec.alg });
    }
    signer.error = 'The DEREncodedKeyValue could not be read: ' + e.message;
    log.debug("Leaving keyFromDerEncodedKeyValue(). Unreadable.");
    return null;
  }
}

// A composite ML-DSA key (RFC 10073) from a certificate's or a
// SubjectPublicKeyInfo's DER, as { type: 'composite', alg, pub }, or null
// when the key is anything else. Asked only after crypto_provider.js has
// refused the key, so no classical or pure post-quantum key reaches it.
function compositeKeyFrom(der, format) {
  log.debug("Entering compositeKeyFrom(). format=" + format);
  var decoded = null;
  try {
    var spki = format === 'certificate-der'
      ? keyImport.spkiOfCertificate(der) : der;
    decoded = spki ? pqx.decodeSpki(spki) : null;
  } catch (e) {
    log.debug("Caught in compositeKeyFrom(): " + e.message);
    decoded = null;
  }
  if (!decoded || decoded.entry.family !== 'Composite ML-DSA') {
    log.debug("Leaving compositeKeyFrom(). Not a composite.");
    return null;
  }
  log.debug("Leaving compositeKeyFrom(). " + decoded.alg);
  return { type: 'composite', alg: decoded.alg, pub: decoded.pub };
}

// crypto_provider.js's importKey(), with a composite ML-DSA key read when it
// refuses one. The provider's own error is what is thrown for anything else.
function importVerificationKey(der, format) {
  log.debug("Entering importVerificationKey(). format=" + format);
  try {
    var key = provider.importKey(der, { format: format });
    log.debug("Leaving importVerificationKey(). Provider.");
    return key;
  } catch (e) {
    log.debug("Caught in importVerificationKey(): " + e.message);
    var composite = compositeKeyFrom(der, format);
    if (composite) {
      log.debug("Leaving importVerificationKey(). Composite.");
      return composite;
    }
    log.debug("Leaving importVerificationKey(). Refused.");
    throw e;
  }
}

// A verifier for xmldsig.verifyXml() over a public key: every family
// crypto_provider.js knows, and an RFC 10073 composite. `octets` and
// `signature` are forge binary strings, that engine's currency.
function verifierFor(key) {
  log.debug("Entering verifierFor(). type=" + key.type);
  log.debug("Leaving verifierFor().");
  return function (octets, signature, spec) {
    var msg = cbytes.asBytes(bytesOfBinary(octets));
    var sig = cbytes.asBytes(bytesOfBinary(signature));
    var alg;
    var opts = {};
    if (key.type === 'composite' || spec.family === 'composite-mldsa') {
      // Both must be composite and the same one: a composite key under a
      // pure ML-DSA method, or the reverse, is refused by name rather than
      // handed to an engine that would read the wrong bytes.
      if (key.type !== 'composite' || spec.family !== 'composite-mldsa' ||
          String(key.alg).toLowerCase() !== String(spec.alg).toLowerCase()) {
        throw new Error('The SignatureMethod is ' + (spec.label || spec.alg) +
            ' and the key is ' + (key.type === 'composite' ? key.alg
              : keyImport.describeKey(key)) + '.');
      }
      return pqx.verifySync(spec.alg, sig, msg, key.pub);
    }
    if (spec.postQuantum) {
      alg = spec.alg;
    } else if (spec.family === 'rsa') {
      if (key.type !== 'rsa') {
        throw new Error('An RSA SignatureMethod, and the certificate\'s key ' +
                        'is ' + keyImport.describeKey(key) + '.');
      }
      alg = 'rsa-' + (spec.pad === 'pss' ? 'pss' : 'pkcs1') + '-' + spec.hash;
    } else if (spec.family === 'ecdsa') {
      if (key.type !== 'ec') {
        throw new Error('An ECDSA SignatureMethod, and the certificate\'s ' +
                        'key is ' + keyImport.describeKey(key) + '.');
      }
      var curve = String(key.curve).toLowerCase().replace('-', '');
      alg = curve === 'p256' ? 'ecdsa-p256-sha256'
        : curve === 'p384' ? 'ecdsa-p384-sha384'
        : curve === 'p521' ? 'ecdsa-p521-sha512' : 'ecdsa-secp256k1-sha256';
      opts.hash = spec.hash;
    } else if (spec.family === 'eddsa') {
      alg = key.curve === 'Ed448' ? 'ed448' : 'ed25519';
    } else {
      throw new Error((spec.label || spec.family) + ' is not verified with a ' +
                      'public key.');
    }
    return provider.verify(alg, key, msg, sig, opts);
  };
}

function bytesOfBinary(s) {
  log.debug("Entering bytesOfBinary().");
  var out = new Uint8Array(s.length);
  for (var i = 0; i < s.length; i++) {
    out[i] = s.charCodeAt(i) & 0xff;
  }
  log.debug("Leaving bytesOfBinary().");
  return out;
}

// ---------------------------------------------------------------------------
// Verifying the message signature
// ---------------------------------------------------------------------------

// What a reference's target IS, in words: "wsu:Timestamp in wsse:Security",
// "soap:Body", "wsse:BinarySecurityToken" — and a warning when the element it
// resolves to is not where WS-Security expects that element (wrapping).
function describeTarget(doc, uri, parts) {
  log.debug("Entering describeTarget().");
  var id = uri.charAt(0) === '#' ? uri.substring(1) : '';
  if (!id) {
    log.debug("Leaving describeTarget(). Not an id reference.");
    return { label: uri === '' ? 'the whole document' : uri, warnings: [] };
  }
  var found = elementsWithId(doc, id);
  var warnings = [];
  if (found.length > 1) {
    warnings.push(found.length + ' elements carry the id "' + id + '" — a ' +
                  'signature-wrapping hazard; a strict receiver refuses this.');
  }
  var el = found[0];
  if (!el) {
    log.debug("Leaving describeTarget(). Not found.");
    return { label: '(nothing has this id)', warnings: warnings };
  }
  var name = (el.prefix ? el.prefix + ':' : '') + el.localName;
  var where = '';
  if (el === parts.body) {
    where = 'the envelope\'s Body';
  } else if (el.localName === 'Body') {
    warnings.push('This Body is NOT the envelope\'s own Body — a ' +
                  'signature-wrapping hazard.');
  } else if (parts.security && el.parentNode === parts.security) {
    where = 'in wsse:Security';
  } else if (el.localName === 'Timestamp') {
    warnings.push('This Timestamp is not a child of the security header.');
  } else if (parts.header && el.parentNode === parts.header) {
    where = 'a header block';
  }
  log.debug("Leaving describeTarget(). " + name);
  return { label: name + (where ? ' (' + where + ')' : ''),
           element: el.localName, warnings: warnings };
}

// The security header's Timestamp, and whether it is current at `now`.
function readTimestamp(parts, now) {
  log.debug("Entering readTimestamp().");
  var ts = parts.security ? firstChildByLocal(parts.security, 'Timestamp')
    : null;
  if (!ts) {
    log.debug("Leaving readTimestamp(). None.");
    return null;
  }
  var created = ((firstChildByLocal(ts, 'Created') || {}).textContent ||
                 '').trim();
  var expires = ((firstChildByLocal(ts, 'Expires') || {}).textContent ||
                 '').trim();
  var t = (now || new Date()).getTime();
  var c = created ? Date.parse(created) : NaN;
  var e = expires ? Date.parse(expires) : NaN;
  var reason;
  var current;
  if (created && isNaN(c)) {
    current = false;
    reason = 'Created is not a date';
  } else if (!isNaN(c) && c - SKEW_SECONDS * 1000 > t) {
    current = false;
    reason = 'Created is in the future (beyond ' + SKEW_SECONDS +
        ' seconds of clock skew)';
  } else if (expires && isNaN(e)) {
    current = false;
    reason = 'Expires is not a date';
  } else if (!isNaN(e) && e <= t) {
    current = false;
    reason = 'EXPIRED ' + Math.round((t - e) / 1000) + ' seconds ago';
  } else {
    current = true;
    reason = expires ? 'current; expires in ' + Math.round((e - t) / 1000) +
        ' seconds' : 'current (no Expires)';
  }
  log.debug("Leaving readTimestamp(). current=" + current);
  return { id: idOf(ts), created: created, expires: expires,
           current: current, reason: reason };
}

// Verify the WS-Security message signature in `xml`, a whole SOAP envelope.
// opts: { candidates: [bare base64 certificates a KeyIdentifier may name],
//         now: Date }
// Returns {
//   present, encrypted (the header carries an EncryptedData and no clear
//   Signature), error, valid, signatureValid, signatureError,
//   references: [{ uri, target, ok, reason, digestMethod, warnings }],
//   signatureMethod, canonicalization, keyReference: { kind, detail },
//   signerCertB64, spkiB64, timestamp: readTimestamp()'s, timestampSigned,
//   bodySigned, warnings[] }
function verifyMessageSignature(xml, opts) {
  log.debug("Entering verifyMessageSignature().");
  var o = opts || {};
  var doc;
  try {
    doc = parse(xml, 'The response');
  } catch (e) {
    log.debug("Leaving verifyMessageSignature(). Malformed.");
    return { present: false, valid: false, error: e.message };
  }
  var parts = envelopeParts(doc);
  var out = { present: false, encrypted: false, valid: false, references: [],
              warnings: [], timestamp: readTimestamp(parts, o.now) };
  if (!parts.envelope) {
    out.error = 'This is not a SOAP envelope.';
    log.debug("Leaving verifyMessageSignature(). Not SOAP.");
    return out;
  }
  if (!parts.security) {
    out.error = 'The response has no wsse:Security header, so it carries no ' +
        'message signature.';
    log.debug("Leaving verifyMessageSignature(). No security header.");
    return out;
  }
  var sigs = childrenByLocal(parts.security, 'Signature');
  if (!sigs.length) {
    var encrypted = childrenByLocal(parts.security, 'EncryptedData').length ||
        childrenByLocal(parts.security, 'EncryptedHeader').length;
    out.encrypted = !!encrypted;
    out.error = encrypted
      ? 'The security header carries an EncryptedData where a signature ' +
        'would be — an ENCRYPTED SIGNATURE (sp:EncryptSignature). Decrypt ' +
        'the response first; the signature is verified in the decrypted ' +
        'message.'
      : 'The security header carries no ds:Signature: this response is not ' +
        'signed at the message level.';
    log.debug("Leaving verifyMessageSignature(). No clear signature.");
    return out;
  }
  out.present = true;
  if (sigs.length > 1) {
    out.warnings.push('The security header carries ' + sigs.length +
                      ' signatures; the first is verified.');
  }
  var sig = sigs[0];
  var signer = resolveSigner(doc, sig, o.candidates || []);
  var key = null;
  if (signer.certB64) {
    try {
      key = importVerificationKey(cbytes.b64ToBytes(signer.certB64),
                                  'certificate-der');
    } catch (e) {
      log.debug("Caught in verifyMessageSignature(): " + e.message);
      signer.error = 'The signer certificate could not be read: ' + e.message;
    }
  } else if (signer.spkiB64) {
    key = keyFromDerEncodedKeyValue(sig, signer);
  }
  out.keyReference = { kind: signer.kind || '', detail: signer.detail || '' };
  out.signerCertB64 = signer.certB64 || '';
  out.spkiB64 = signer.spkiB64 || '';
  var res = xd.verifyXml(new XMLSerializer().serializeToString(doc), {
    selectSignature: function (d) {
      var p = envelopeParts(d);
      return p.security ? firstChildByLocal(p.security, 'Signature') : null;
    },
    verifier: key ? verifierFor(key) : function () {
      throw new Error(signer.error || 'No key to verify with.');
    }
  });
  out.signatureMethod = res.signatureMethod || '';
  out.canonicalization = res.canonicalization || '';
  out.signatureValid = !!res.signatureValid;
  out.signatureError = res.signatureError || (key ? '' : signer.error) || '';
  if (res.error && !res.references) {
    out.error = res.error;
  }
  out.references = (res.references || []).map(function (r) {
    var t = describeTarget(doc, r.uri, parts);
    t.warnings.forEach(function (w) {
      out.warnings.push(w);
    });
    return { uri: r.uri, target: t.label, element: t.element || '',
             ok: !!r.ok, reason: r.reason || '',
             digestMethod: r.digestMethod || '' };
  });
  out.referencesValid = !!res.referencesValid;
  out.timestampSigned = out.timestamp ? out.references.some(function (r) {
    return r.ok && r.uri === '#' + out.timestamp.id;
  }) : false;
  out.bodySigned = out.references.some(function (r) {
    return r.ok && /envelope's Body/.test(r.target);
  });
  out.bodyReferenced = out.references.some(function (r) {
    return /envelope's Body/.test(r.target);
  });
  if (out.timestamp && !out.timestampSigned) {
    out.warnings.push('The Timestamp is not covered by a valid reference, ' +
                      'so it proves nothing about when this was signed.');
  }
  out.valid = out.signatureValid && out.referencesValid;
  log.debug("Leaving verifyMessageSignature(). valid=" + out.valid);
  return out;
}

// Both readings of a response, and which one holds. `decryptedXml` is
// decryptMessage()'s output, or '' when nothing was decrypted.
//
// Returns { received, decrypted, chosen, order, note }:
//   order 'unencrypted'       the response has no EncryptedData at all
//   order 'encrypt-then-sign' the signature holds over the ciphertext
//   order 'sign-then-encrypt' it holds only over the decrypted message
//   order ''                  neither reading holds (chosen is the more
//                             informative one)
function verifyResponse(receivedXml, decryptedXml, opts) {
  log.debug("Entering verifyResponse().");
  var received = verifyMessageSignature(receivedXml, opts);
  var hasCipher = /EncryptedData/.test(String(receivedXml || ''));
  var decrypted = decryptedXml ? verifyMessageSignature(decryptedXml, opts)
    : null;
  var out = { received: received, decrypted: decrypted, chosen: received,
              order: '', note: '' };
  if (received.valid) {
    out.order = hasCipher ? 'encrypt-then-sign' : 'unencrypted';
    out.note = hasCipher
      ? 'The signature holds over the message AS RECEIVED, ciphertext ' +
        'included: the response was encrypted and then signed.'
      : 'The response carries no encrypted content.';
  } else if (decrypted && decrypted.valid) {
    out.chosen = decrypted;
    out.order = 'sign-then-encrypt';
    out.note = received.encrypted
      ? 'The signature itself was encrypted (sp:EncryptSignature); it holds ' +
        'over the decrypted message: the response was signed and then ' +
        'encrypted.'
      : 'The signature holds over the DECRYPTED message — the plaintext put ' +
        'back where its EncryptedData stood: the response was signed and ' +
        'then encrypted.';
  } else if (decrypted && (decrypted.present || !received.present)) {
    out.chosen = decrypted;
    out.note = 'The signature holds over neither the message as received ' +
        'nor the decrypted message.';
  } else if (hasCipher && !decryptedXml) {
    out.note = received.encrypted ? received.error
      : 'The response carries encrypted content. If it was signed before it ' +
        'was encrypted (sign-then-encrypt, the WS-SecurityPolicy default), ' +
        'the Body digest is over the plaintext: Decrypt it below and the ' +
        'signature is checked again over the decrypted message.';
  }
  log.debug("Leaving verifyResponse(). order=" + out.order);
  return out;
}

// ---------------------------------------------------------------------------
// Trust in the signer
// ---------------------------------------------------------------------------

function pemOfB64(b64) {
  log.debug("Entering pemOfB64().");
  log.debug("Leaving pemOfB64().");
  return cbytes.derToPem(cbytes.b64ToBytes(b64), 'CERTIFICATE');
}

// subject / issuer / validity of a certificate, for the result table.
async function describeSigner(certB64, now) {
  log.debug("Entering describeSigner().");
  var d = await x509.describeCertificate(pemOfB64(certB64));
  var t = (now || new Date()).getTime();
  var nb = Date.parse(d.notBefore);
  var na = Date.parse(d.notAfter);
  log.debug("Leaving describeSigner().");
  return { subject: d.subject, issuer: d.issuer, notBefore: d.notBefore,
           notAfter: d.notAfter, publicKey: d.publicKey,
           current: nb <= t && t < na,
           validity: t < nb ? 'NOT YET VALID' : t >= na ? 'EXPIRED' : 'valid',
           sha256: d.fingerprints && d.fingerprints.sha256 };
}

function basicConstraintsOf(desc) {
  log.debug("Entering basicConstraintsOf().");
  var bc = (desc.extensions || []).filter(function (e) {
    return e.name === 'basicConstraints';
  })[0];
  log.debug("Leaving basicConstraintsOf().");
  return bc && bc.value ? bc.value : null;
}

// Whether the signer certificate is trusted, by one of two choices:
//   opts.mode 'response'  — trusted exactly when opts.trustResponseCert is
//                           true: an explicit choice, and said to be one;
//   opts.mode 'ca'        — a path from the signer to a certificate in
//                           opts.caPems (any of which is a trust anchor,
//                           RFC 5280 section 6.1.1(d)), every link checked.
// Returns { trusted, mode, reason, lines[] }.
async function evaluateTrust(certB64, opts) {
  log.debug("Entering evaluateTrust().");
  var o = opts || {};
  if (!certB64) {
    log.debug("Leaving evaluateTrust(). No certificate.");
    return { trusted: false, mode: o.mode, reason: 'the signature names no ' +
             'certificate, so there is nothing to trust', lines: [] };
  }
  if (o.mode !== 'ca') {
    log.debug("Leaving evaluateTrust(). The response's certificate.");
    return o.trustResponseCert
      ? { trusted: true, mode: 'response',
          reason: 'TRUSTED BY EXPLICIT CHOICE: "Trust this certificate" is ' +
              'ticked for the certificate the response carried. Nothing ' +
              'checked who issued it.', lines: [] }
      : { trusted: false, mode: 'response',
          reason: 'UNTRUSTED: the certificate came from the response itself, ' +
              'and a signature that verifies against a certificate the ' +
              'message supplied about itself proves integrity, not who ' +
              'signed it. Tick "Trust this certificate", or check it ' +
              'against a CA trust chain.', lines: [] };
  }
  var caPems = o.caPems || [];
  if (!caPems.length) {
    log.debug("Leaving evaluateTrust(). No CA certificates.");
    return { trusted: false, mode: 'ca', reason: 'UNTRUSTED: no CA ' +
             'certificate was supplied to check the signer against.',
             lines: [] };
  }
  var now = o.now || new Date();
  var signerPem = pemOfB64(certB64);
  var cas = [];
  for (var i = 0; i < caPems.length; i++) {
    try {
      var d = await x509.describeCertificate(caPems[i]);
      cas.push({ pem: caPems[i], desc: d, b64: b64OfPem(caPems[i]) });
    } catch (e) {
      log.debug("Caught in evaluateTrust(): " + e.message);
      log.debug("Leaving evaluateTrust(). An unreadable CA certificate.");
      return { trusted: false, mode: 'ca', reason: 'UNTRUSTED: CA ' +
               'certificate ' + (i + 1) + ' could not be read: ' + e.message,
               lines: [] };
    }
  }
  // The signer itself in the bundle: pinned, a trust anchor of its own.
  var pinned = cas.filter(function (c) {
    return c.b64 === certB64;
  })[0];
  var signerDesc = await x509.describeCertificate(signerPem);
  var lines = [];
  var t = now.getTime();
  function datesOk(desc) {
    log.debug("Entering datesOk().");
    var nb = Date.parse(desc.notBefore);
    var na = Date.parse(desc.notAfter);
    log.debug("Leaving datesOk().");
    return t < nb ? 'NOT YET VALID' : t >= na ? 'EXPIRED' : '';
  }
  if (pinned) {
    var pinProblem = datesOk(signerDesc);
    lines.push('[signer] ' + signerDesc.subject + ' — is itself in the CA ' +
               'bundle, so it is a trust anchor' +
               (pinProblem ? ': ' + pinProblem : ''));
    log.debug("Leaving evaluateTrust(). Pinned.");
    return { trusted: !pinProblem, mode: 'ca', lines: lines,
             reason: pinProblem ? 'UNTRUSTED: the signer certificate is in ' +
                 'the bundle but is ' + pinProblem
               : 'TRUSTED: the signer certificate itself is in the CA ' +
                 'bundle.' };
  }
  // Walk up by NAME, as jwt_tools.js's buildTrustPath() does, so a bundle in
  // any order validates and a missing link is named.
  var path = [{ pem: signerPem, desc: signerDesc }];
  var used = {};
  var wanted = signerDesc.issuer;
  var anchored = false;
  while (path.length < 10) {
    var next = -1;
    for (var j = 0; j < cas.length; j++) {
      if (!used[j] && cas[j].desc.subject === wanted) {
        next = j;
        break;
      }
    }
    if (next === -1) {
      break;
    }
    used[next] = true;
    path.push(cas[next]);
    anchored = true;
    if (cas[next].desc.selfSigned) {
      break;
    }
    wanted = cas[next].desc.issuer;
  }
  if (!anchored) {
    log.debug("Leaving evaluateTrust(). Nothing chained.");
    return { trusted: false, mode: 'ca', lines: lines,
             reason: 'UNTRUSTED: no certificate in the CA bundle is the ' +
                 'signer\'s issuer, "' + signerDesc.issuer + '".' };
  }
  var links = await x509.verifyChain(path.map(function (p) {
    return p.pem;
  }));
  var trusted = true;
  for (var k = 0; k < path.length; k++) {
    var link = links[k];
    var desc = path[k].desc;
    var problems = [];
    var last = k === path.length - 1;
    // The last certificate of the path is an anchor the person supplied: its
    // own signature (checked against itself when self-signed, or against an
    // issuer not in the bundle) is not what trust rests on, RFC 5280 6.1.
    if (!last) {
      if (!link.namesMatch) {
        problems.push('issuer name does not match');
      }
      if (!link.signatureValid) {
        problems.push(link.error ? 'signature not checked: ' + link.error
                                 : 'SIGNATURE INVALID');
      }
    }
    var dates = datesOk(desc);
    if (dates) {
      problems.push(dates);
    }
    if (k === 0) {
      if (!x509.keyUsagePermits(link.keyUsage, 'digitalSignature') &&
          !x509.keyUsagePermits(link.keyUsage, 'nonRepudiation')) {
        problems.push('KEY USAGE FORBIDS SIGNING (no digitalSignature)');
      }
    } else {
      var bc = basicConstraintsOf(desc);
      if (!bc || !bc.ca) {
        problems.push('NOT A CA: basicConstraints cA is ' +
                      (bc ? 'false' : 'absent'));
      }
      if (!x509.keyUsagePermits(link.keyUsage, 'keyCertSign')) {
        problems.push('KEY USAGE FORBIDS ISSUING (no keyCertSign)');
      }
      if (bc && bc.pathLen !== null && bc.pathLen !== undefined &&
          k - 1 > bc.pathLen) {
        problems.push('PATH LENGTH ' + (k - 1) + ' exceeds its pathLen ' +
                      bc.pathLen);
      }
    }
    if (problems.length) {
      trusted = false;
    }
    lines.push((k === 0 ? '[signer] ' : last ? '[anchor] ' : '') +
               desc.subject + ' — issued by ' + desc.issuer + ': ' +
               (problems.length ? problems.join('; ') : 'ok'));
  }
  var unused = cas.length - Object.keys(used).length;
  if (unused) {
    lines.push('(' + unused + ' certificate(s) in the bundle were not part ' +
               'of this path.)');
  }
  log.debug("Leaving evaluateTrust(). trusted=" + trusted);
  return { trusted: trusted, mode: 'ca', lines: lines,
           reason: trusted
             ? 'TRUSTED: the signer chains to "' +
               path[path.length - 1].desc.subject + '" in the CA bundle, ' +
               'every link checked.'
             : 'UNTRUSTED: a link in the path to the CA bundle did not check ' +
               'out (see below).' };
}

// ---------------------------------------------------------------------------
// THE OPTIONS FOR xmldsig.verifyXmlSignature() ON ANY SIGNED DOCUMENT — an
// assertion, a SAML Response or AuthnRequest — whatever the key's family.
// xmldsig.js does the RSA arithmetic itself with forge and needs nothing; for
// an ML-DSA, SLH-DSA, ECDSA or EdDSA signature it needs `verifier`, and until
// the PQC half of #639 the pages built one only from a DEREncodedKeyValue,
// so an assertion iya-sts signs with ML-DSA — its certificate in
// ds:X509Data, RFC 9881 — could not be checked at all. The key is
// `certPem` when the caller supplies a certificate (a pasted one, a trusted
// one), else the first ds:Signature's own X509Certificate, else its
// DEREncodedKeyValue: the same signature verifyXmlSignature() checks.
// ---------------------------------------------------------------------------
function signatureOptions(xml, certPem) {
  log.debug("Entering signatureOptions().");
  var base = certPem ? { certPem: certPem } : {};
  var doc;
  try {
    doc = new DOMParser().parseFromString(String(xml || ''),
                                          'application/xml');
  } catch (e) {
    log.debug("Caught in signatureOptions(): " + e.message);
    log.debug("Leaving signatureOptions(). Unparsed.");
    return base;
  }
  var sig = doc && doc.getElementsByTagNameNS
    ? doc.getElementsByTagNameNS('*', 'Signature')[0] : null;
  var si = sig ? firstChildByLocal(sig, 'SignedInfo') : null;
  var sm = si ? firstChildByLocal(si, 'SignatureMethod') : null;
  var spec = sm ? xd.SIG_METHODS[sm.getAttribute('Algorithm') || ''] : null;
  if (!spec || (!spec.postQuantum && spec.family === 'rsa') ||
      spec.family === 'hmac' || spec.family === 'hsslms') {
    log.debug("Leaving signatureOptions(). xmldsig.js's own path.");
    return base;
  }
  var key = null;
  var problem = '';
  var certB64 = '';
  if (certPem) {
    certB64 = String(certPem).replace(/-----[^-]+-----/g, '')
      .replace(/\s+/g, '');
  } else {
    var x = sig.getElementsByTagNameNS('*', 'X509Certificate')[0];
    certB64 = x ? String(x.textContent || '').replace(/\s+/g, '') : '';
  }
  if (certB64) {
    try {
      key = importVerificationKey(cbytes.b64ToBytes(certB64),
                                  'certificate-der');
    } catch (e) {
      log.debug("Caught in signatureOptions(): " + e.message);
      problem = 'The signing certificate could not be read: ' + e.message;
    }
  } else {
    var dek = sig.getElementsByTagNameNS('*', 'DEREncodedKeyValue')[0];
    if (dek) {
      var signer = { spkiB64: String(dek.textContent || '')
        .replace(/\s+/g, '') };
      key = keyFromDerEncodedKeyValue(sig, signer);
      problem = key ? '' : signer.error;
    }
  }
  if (!key) {
    log.debug("Leaving signatureOptions(). No key.");
    return problem ? Object.assign(base, { verifier: function () {
      throw new Error(problem);
    } }) : base;
  }
  log.debug("Leaving signatureOptions(). " + (spec.alg || spec.family) +
            " with a " + key.type + " key.");
  return Object.assign(base, { verifier: verifierFor(key) });
}

module.exports = {
  SKEW_SECONDS: SKEW_SECONDS,
  envelopeParts: envelopeParts,
  decryptMessage: decryptMessage,
  verifyMessageSignature: verifyMessageSignature,
  verifyResponse: verifyResponse,
  resolveSigner: resolveSigner,
  verifierFor: verifierFor,
  signatureOptions: signatureOptions,
  describeSigner: describeSigner,
  evaluateTrust: evaluateTrust,
  thumbprintB64: thumbprintB64,
  publicKeyB64: publicKeyB64,
  certSha256: certSha256
};
