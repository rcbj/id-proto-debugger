// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: pq_xml_keys.js
//
// ---------------------------------------------------------------------------
// A POST-QUANTUM XML SIGNING KEY, AS IYA-STS HOLDS ONE (#639, the PQC half).
//
// The SAML and WS-Trust pages signed ML-DSA and SLH-DSA with a bare key in
// hex and put the public half in a dsig11:DEREncodedKeyValue, on the stated
// ground that "the draft defines no X.509 profile for one". That stopped
// being true: RFC 9881 (ML-DSA) and RFC 9909 (SLH-DSA) are the X.509 profiles,
// and iya-sts signs SAML assertions with an ML-DSA or SLH-DSA key whose
// CERTIFICATE is in the KeyInfo, registers a service provider's ML-DSA
// signing certificate, and resolves a WS-Security signer through a
// BinarySecurityToken. A raw key in DEREncodedKeyValue is none of those.
//
// So this module reads the key and the certificate the way the classical
// path does (key_import.js): a PKCS#8 PEM or bare base64 DER (the seed arm
// for ML-DSA, RFC 9881 section 6; the raw key for SLH-DSA), or the hex this
// page always wrote; and a certificate, a SubjectPublicKeyInfo PEM, or hex.
// With a certificate the signature carries it; with hex it carries the
// DEREncodedKeyValue as before, so nothing that worked stops working.
//
// HSS/LMS is not here: it has no X.509 key the pages could use and stays hex.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
var pqx = require("./pqc_x509");
var keyImport = require("./key_import");
var sha3 = require("@noble/hashes/sha3");
var cbytes = require("./crypto_bytes");
var xd = require("./xmldsig");

// A node consumer (the tests load this module directly) may have no
// CONFIG_FILE, so fall back to info rather than failing to load.
var log = bunyan.createLogger({
  name: "pq_xml_keys",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

function isHex(text) {
  log.debug("Entering isHex().");
  var t = String(text || '').replace(/\s+/g, '');
  log.debug("Leaving isHex().");
  return t.length > 0 && t.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(t);
}

function hexBytes(text) {
  log.debug("Entering hexBytes().");
  var t = String(text || '').replace(/\s+/g, '');
  var out = new Uint8Array(t.length / 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = parseInt(t.substr(i * 2, 2), 16);
  }
  log.debug("Leaving hexBytes(). " + out.length + " bytes.");
  return out;
}

// The DER of the first PEM block with one of `labels`, or of bare base64.
function derOf(text, labels) {
  log.debug("Entering derOf().");
  var blocks = keyImport.pemBlocks(text).filter(function (b) {
    return labels.indexOf(b.label) >= 0;
  });
  var b64 = blocks.length
    ? blocks[0].pem.replace(/-----[^-]+-----/g, '')
    : String(text || '');
  b64 = b64.replace(/\s+/g, '');
  if (!b64 || !/^[A-Za-z0-9+/]+=*$/.test(b64)) {
    log.debug("Leaving derOf(). Not base64.");
    return null;
  }
  log.debug("Leaving derOf().");
  return cbytes.b64ToBytes(b64);
}

function sameAlg(a, b) {
  log.debug("Entering sameAlg().");
  log.debug("Leaving sameAlg().");
  return String(a || '').toLowerCase() === String(b || '').toLowerCase();
}

// The unencrypted PKCS#8 DER in a key field — a PRIVATE KEY PEM, an
// ENCRYPTED PRIVATE KEY PEM opened with `password` (PBES2, or the PKCS#12
// schemes), or bare base64 of either — or null when there is none.
function pkcs8Of(text, password) {
  log.debug("Entering pkcs8Of().");
  var found = keyImport.privateKeyDer(text, password);
  log.debug("Leaving pkcs8Of(). " + (found ? found.source : 'none'));
  return found ? found.der : null;
}

// The private key for `spec` (an xmldsig SIG_METHODS entry): the bytes the
// signer takes (the 32-octet seed for ML-DSA, or its expanded secret key when
// the PKCS#8 carried no seed; the raw key for SLH-DSA) and how it was
// written. An encrypted PKCS#8 is opened with `password`. Throws a sentence
// a page can show.
function readPrivate(text, spec, password) {
  log.debug("Entering readPrivate(). alg=" + spec.alg);
  var t = String(text || '').trim();
  if (!t) {
    log.debug("Leaving readPrivate(). Empty.");
    throw new Error('There is no ' + spec.label + ' private key.');
  }
  if (isHex(t) && keyImport.pemBlocks(t).length === 0) {
    log.debug("Leaving readPrivate(). Hex.");
    return { priv: hexBytes(t), form: 'hex' };
  }
  var der = pkcs8Of(t, password);
  var decoded = null;
  try {
    decoded = der ? pqx.decodePkcs8(der) : null;
  } catch (e) {
    log.debug("Caught in readPrivate(): " + e.message);
    throw new Error('The private key is not a readable ' + spec.label +
        ' PKCS#8: ' + e.message);
  }
  if (!decoded) {
    log.debug("Leaving readPrivate(). Not a post-quantum PKCS#8.");
    throw new Error('The private key is neither hex nor a post-quantum ' +
        'PKCS#8; the ' + spec.label + ' signature method needs one of those.');
  }
  if (!sameAlg(decoded.alg, spec.alg)) {
    log.debug("Leaving readPrivate(). Another algorithm.");
    throw new Error('The private key is ' + decoded.alg + ' and the ' +
        'Signature Algorithm is ' + spec.alg + '.');
  }
  if (!decoded.priv) {
    // RFC 9881 section 6's expandedKey arm: no seed to re-derive from, and
    // FIPS 204's sk is what the primitive signs with anyway (pqc.js's
    // signWithPriv() takes it by its length).
    log.debug("Leaving readPrivate(). Expanded key only.");
    return { priv: decoded.expanded, form: 'pkcs8', expanded: true };
  }
  log.debug("Leaving readPrivate(). PKCS#8 " + decoded.form + ".");
  return { priv: decoded.priv, form: 'pkcs8' };
}

// The public half from the certificate field: a certificate (its first, a
// chain after it is kept and not sent), a SubjectPublicKeyInfo PEM, or hex.
function readPublic(text, spec) {
  log.debug("Entering readPublic(). alg=" + spec.alg);
  var t = String(text || '').trim();
  if (!t) {
    log.debug("Leaving readPublic(). Empty.");
    return { pub: null, certPem: '' };
  }
  if (isHex(t) && keyImport.pemBlocks(t).length === 0) {
    log.debug("Leaving readPublic(). Hex.");
    return { pub: hexBytes(t), certPem: '' };
  }
  var spkiDer = null;
  var certPem = '';
  if (keyImport.pemBlocks(t).some(function (b) {
    return b.label === 'PUBLIC KEY';
  })) {
    spkiDer = derOf(t, ['PUBLIC KEY']);
  } else {
    var certs = keyImport.readCertificates(t);
    if (!certs.length) {
      log.debug("Leaving readPublic(). Nothing readable.");
      throw new Error('The certificate field holds neither a certificate, ' +
          'a public key PEM, nor hex.');
    }
    certPem = certs[0];
    spkiDer = keyImport.spkiOfCertificate(derOf(certPem, ['CERTIFICATE']));
  }
  var decoded = spkiDer ? pqx.decodeSpki(spkiDer) : null;
  if (!decoded) {
    log.debug("Leaving readPublic(). Not post-quantum.");
    throw new Error('The ' + (certPem ? 'certificate\'s key' : 'public key') +
        ' is not a post-quantum key; the ' + spec.label + ' signature ' +
        'method needs a ' + spec.alg + ' one.');
  }
  if (!sameAlg(decoded.alg, spec.alg)) {
    log.debug("Leaving readPublic(). Another algorithm.");
    throw new Error('The ' + (certPem ? 'certificate\'s key' : 'public key') +
        ' is ' + decoded.alg + ' and the Signature Algorithm is ' + spec.alg +
        '.');
  }
  log.debug("Leaving readPublic().");
  return { pub: decoded.pub, certPem: certPem };
}

function equalBytes(a, b) {
  log.debug("Entering equalBytes().");
  if (!a || !b || a.length !== b.length) {
    log.debug("Leaving equalBytes(). Lengths.");
    return false;
  }
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  log.debug("Leaving equalBytes().");
  return diff === 0;
}

// Everything a signer needs for `spec`: `priv` (signer bytes), `pub`, and
// either `certPem` (the signature references the certificate) or
// `keyInfoXml`-ready `pub` (a DEREncodedKeyValue, the older shape). The key
// and the certificate are checked to be one pair, because a signature whose
// KeyInfo names somebody else's key verifies for nobody and says nothing.
function signingMaterial(keyText, pubText, spec, password) {
  log.debug("Entering signingMaterial(). alg=" + spec.alg);
  var key = readPrivate(keyText, spec, password);
  var pub = readPublic(pubText, spec);
  var derived = null;
  if (key.expanded) {
    // FIPS 204's public key is not recoverable from sk without the matrix
    // arithmetic, but sk carries tr = SHAKE256(pk, 64 octets) at bytes
    // 64..127 (rho || K || tr || ...), which says whether a certificate's
    // key is this one's exactly.
    if (!pub.pub) {
      log.debug("Leaving signingMaterial(). Expanded key, no public key.");
      throw new Error('This ' + spec.alg + ' private key carries only the ' +
          'expanded key (no seed), from which the public key cannot be ' +
          'derived: give its certificate too.');
    }
    var tr = sha3.shake256(pub.pub, { dkLen: 64 });
    if (!equalBytes(tr, key.priv.subarray(64, 128))) {
      log.debug("Leaving signingMaterial(). Expanded key, not one pair.");
      throw new Error('The private key and the ' +
          (pub.certPem ? 'certificate' : 'public key') + ' are not one ' +
          spec.alg + ' key pair.');
    }
    log.debug("Leaving signingMaterial(). Expanded key.");
    return { priv: key.priv, pub: pub.pub, certPem: pub.certPem,
             keyForm: key.form };
  }
  try {
    derived = pqx.publicFromPrivate(spec.alg, key.priv);
  } catch (e) {
    log.debug("Caught in signingMaterial(): " + e.message);
    derived = null;
  }
  if (!pub.pub) {
    if (!derived) {
      log.debug("Leaving signingMaterial(). No public key.");
      throw new Error('There is no ' + spec.label + ' public key or ' +
          'certificate.');
    }
    pub.pub = derived;
  } else if (derived && !equalBytes(derived, pub.pub)) {
    log.debug("Leaving signingMaterial(). Not one pair.");
    throw new Error('The private key and the ' +
        (pub.certPem ? 'certificate' : 'public key') + ' are not one ' +
        spec.alg + ' key pair.');
  }
  log.debug("Leaving signingMaterial(). certificate=" + !!pub.certPem);
  return { priv: key.priv, pub: pub.pub, certPem: pub.certPem,
           keyForm: key.form };
}

// A new key pair for `spec` as PEM, with a self-signed certificate — the form
// an STS can register (iya-sts's samlSigningCertificate takes an ML-DSA or
// SLH-DSA certificate). `x509` is client/src/x509.js, handed in so the pages
// that already load it pay nothing and this module stays small.
//
// `profile` is the x509.js certificate profile for what the PAGE uses the key
// for, which is the caller's to say: a SAML SP, a WS-Federation RP and a
// WS-Trust requestor hold one pair that signs AND is encrypted to
// ('sign-encrypt'), an assertion issuer only signs ('digital-signature').
// The key's family then trims it — an ML-DSA or SLH-DSA key can carry no
// keyEncipherment, so on these keys both come out as signing usages — which
// is exactly what the PKI page does with the same profile.
async function generateWithCertificate(spec, x509, subject, profile) {
  log.debug("Entering generateWithCertificate(). alg=" + spec.alg);
  var pair = await pqx.generateKeyPair(spec.alg);
  var privatePem = pqx.privatePem(spec.alg, pair.priv);
  var certPem = await x509.selfSignedCertPem({
    subject: subject || 'CN=' + spec.alg + ' XML signing key',
    publicPem: pqx.publicPem(spec.alg, pair.pub),
    privatePem: privatePem,
    signatureAlg: String(spec.alg).toLowerCase(),
    profile: profile || 'digital-signature'
  });
  log.debug("Leaving generateWithCertificate().");
  return { privatePem: privatePem, certPem: certPem, priv: pair.priv,
           pub: pair.pub };
}

// The xmldsig.js signing options for a post-quantum `spec`, from the two
// fields a page holds the key pair in. With a certificate the signature
// references it (`certPem`: X509Data in an enveloped signature, a
// BinarySecurityToken in WS-Security); with hex, or a bare public key, it
// carries a DEREncodedKeyValue as these pages always did. HSS/LMS is hex
// only, and `onKeyAdvanced(nextBytes)` writes its spent key back.
//
// `signerFor` is xmldsig_pqc.js's, handed in rather than required: the tests
// image lays modules flat and its xmldsig_pqc.js is a TEST of that name
// (tests/Dockerfile says why), so a require here would load the test.
function signingOptions(spec, keyText, pubText, signerFor, onKeyAdvanced,
                        password) {
  log.debug("Entering signingOptions(). alg=" + spec.alg);
  if (spec.family === 'hsslms') {
    log.debug("Leaving signingOptions(). HSS/LMS, hex.");
    return {
      signer: signerFor(hexBytes(keyText), {
        onKeyAdvanced: function (next) {
          log.debug("Entering onKeyAdvanced().");
          if (typeof onKeyAdvanced === 'function') {
            onKeyAdvanced(next);
          }
          log.debug("Leaving onKeyAdvanced().");
        }
      }),
      keyInfoXml: xd.derEncodedKeyValueXml(hexBytes(pubText))
    };
  }
  var m = signingMaterial(keyText, pubText, spec, password);
  var signer = signerFor(m.priv, {});
  if (m.certPem) {
    log.debug("Leaving signingOptions(). With the certificate.");
    return { signer: signer, certPem: m.certPem };
  }
  log.debug("Leaving signingOptions(). DEREncodedKeyValue.");
  return { signer: signer, keyInfoXml: xd.derEncodedKeyValueXml(m.pub) };
}

// ---------------------------------------------------------------------------
// ML-KEM FOR XML ENCRYPTION (RFC 9935 keys), in iya-sts's wire form, which is
// xmldsig.js's: the EncryptedKey's method is
// http://www.w3.org/2026/08/xmldsig-more#ml-kem-512 / -768 / -1024, the
// content key is HKDF (http://www.w3.org/2021/04/xmldsig-more#hkdf, PRF
// HMAC-SHA-256, no salt, Info "<kem uri>|<cipher uri>", KeyLength the
// cipher's key) of the shared secret, and the content cipher AES-256-GCM.
// iya-sts encrypts a WS-Trust response to the application's
// wstrustEncryptionCertificate — an ML-DSA requester's own certificate signs
// and cannot be encrypted to — and decrypts a request encrypted to its
// application's ML-KEM decryption key, so the pages need the two halves:
// encrypt to an ML-KEM certificate, decrypt with an ML-KEM private key.
//
// `kemFor` is xmldsig_pqc.js's, handed in for signingOptions()'s reason.
// ---------------------------------------------------------------------------
//
// COMPOSITE ML-KEM (draft-ietf-lamps-pq-composite-kem-24, rcbj/iya-sts#2696)
// goes the same way under its provisional URIs (common/xmldsig.js's
// PROVISIONAL_XML_URIS): the key is pqc_x509.js's raw serialization — the
// 64-octet ML-KEM seed and the traditional key — and the method is the one
// whose registry entry names that key's algorithm. Its hex forms are the raw
// serializations too, whose lengths collide with no ML-KEM length.
var KEM_DK_BYTES = { 1632: 'ML-KEM-512', 2400: 'ML-KEM-768',
                     3168: 'ML-KEM-1024',
                     96: 'mlkem768-x25519-sha3-256',
                     115: 'mlkem768-ecdh-p256-sha3-256',
                     128: 'mlkem1024-ecdh-p384-sha3-256' };
var KEM_EK_BYTES = { 800: 'ML-KEM-512', 1184: 'ML-KEM-768',
                     1568: 'ML-KEM-1024',
                     1216: 'mlkem768-x25519-sha3-256',
                     1249: 'mlkem768-ecdh-p256-sha3-256',
                     1665: 'mlkem1024-ecdh-p384-sha3-256' };

function isKemFamily(family) {
  log.debug("Entering isKemFamily(). " + family);
  log.debug("Leaving isKemFamily().");
  return family === 'ML-KEM' || family === 'Composite ML-KEM';
}

function kemUri(alg) {
  log.debug("Entering kemUri(). alg=" + alg);
  var uris = Object.keys(xd.KEM_METHODS);
  for (var i = 0; i < uris.length; i++) {
    var spec = xd.KEM_METHODS[uris[i]];
    if (spec.family === 'composite-mlkem' && sameAlg(spec.alg, alg)) {
      log.debug("Leaving kemUri(). Composite, provisional.");
      return uris[i];
    }
  }
  log.debug("Leaving kemUri().");
  return xd.XMLDSIG_MORE_2026 + String(alg).toLowerCase();
}

// The decapsulation key (FIPS 203's expanded dk, what the primitive takes)
// and its parameter set, from a PKCS#8 (seed, expandedKey or both arm; an
// encrypted one opened with `password`) or hex of the expanded key; null
// when the text is not an ML-KEM key at all.
function readKemPrivate(text, password) {
  log.debug("Entering readKemPrivate().");
  var t = String(text || '').trim();
  if (!t) {
    log.debug("Leaving readKemPrivate(). Empty.");
    return null;
  }
  if (isHex(t) && keyImport.pemBlocks(t).length === 0) {
    var raw = hexBytes(t);
    var byLength = KEM_DK_BYTES[raw.length];
    log.debug("Leaving readKemPrivate(). Hex, " + (byLength || 'not ML-KEM'));
    return byLength ? { alg: byLength, dk: raw } : null;
  }
  var der = null;
  try {
    der = pkcs8Of(t, password);
  } catch (e) {
    // An encrypted key with no password, or the wrong one, is not an
    // ML-KEM key this function can say anything about: the caller's
    // classical reader asks for the password in its own words.
    log.debug("Caught in readKemPrivate(): " + e.message);
    der = null;
  }
  var decoded = null;
  try {
    decoded = der ? pqx.decodePkcs8(der) : null;
  } catch (e) {
    log.debug("Caught in readKemPrivate(): " + e.message);
    decoded = null;
  }
  if (!decoded || !isKemFamily(decoded.entry.family)) {
    log.debug("Leaving readKemPrivate(). Not an ML-KEM PKCS#8.");
    return null;
  }
  if (decoded.entry.family === 'Composite ML-KEM') {
    // The raw composite serialization is what the composite KEM takes; the
    // seed is expanded inside it, as the draft's KeyGen does.
    log.debug("Leaving readKemPrivate(). " + decoded.alg + ", composite.");
    return { alg: decoded.alg, dk: cbytes.asBytes(decoded.priv) };
  }
  var dk = decoded.expanded ||
    pqx.KEM_SIZES[decoded.alg].prim.keygen(decoded.priv).secretKey;
  log.debug("Leaving readKemPrivate(). " + decoded.alg + ", " +
            decoded.form + ".");
  return { alg: decoded.alg, dk: cbytes.asBytes(dk) };
}

// The encapsulation key and its parameter set from a certificate, a
// SubjectPublicKeyInfo PEM, or hex; null when it is not an ML-KEM key.
function readKemRecipient(text) {
  log.debug("Entering readKemRecipient().");
  var t = String(text || '').trim();
  if (!t) {
    log.debug("Leaving readKemRecipient(). Empty.");
    return null;
  }
  if (isHex(t) && keyImport.pemBlocks(t).length === 0) {
    var raw = hexBytes(t);
    var byLength = KEM_EK_BYTES[raw.length];
    log.debug("Leaving readKemRecipient(). Hex.");
    return byLength ? { alg: byLength, pub: raw } : null;
  }
  var spkiDer = null;
  try {
    if (keyImport.pemBlocks(t).some(function (b) {
      return b.label === 'PUBLIC KEY';
    })) {
      spkiDer = derOf(t, ['PUBLIC KEY']);
    } else {
      var certs = keyImport.readCertificates(t);
      spkiDer = certs.length
        ? keyImport.spkiOfCertificate(derOf(certs[0], ['CERTIFICATE']))
        : null;
    }
  } catch (e) {
    log.debug("Caught in readKemRecipient(): " + e.message);
    spkiDer = null;
  }
  var decoded = spkiDer ? pqx.decodeSpki(spkiDer) : null;
  if (!decoded || !isKemFamily(decoded.entry.family)) {
    log.debug("Leaving readKemRecipient(). Not ML-KEM.");
    return null;
  }
  log.debug("Leaving readKemRecipient(). " + decoded.alg + ".");
  return { alg: decoded.alg, pub: decoded.pub };
}

// xmldsig.encryptXml() options for an ML-KEM recipient, or null for any
// other: the method follows the recipient's key, as iya-sts chooses it.
function kemEncryptionOptions(certText, kemFor) {
  log.debug("Entering kemEncryptionOptions().");
  var r = readKemRecipient(certText);
  if (!r) {
    log.debug("Leaving kemEncryptionOptions(). Not ML-KEM.");
    return null;
  }
  var uri = kemUri(r.alg);
  log.debug("Leaving kemEncryptionOptions(). " + r.alg + ".");
  return { keyAlg: uri, kem: kemFor(xd.KEM_METHODS[uri]),
           kemPublicKey: r.pub, alg: r.alg };
}

// xmldsig.decryptXml() options for an ML-KEM private key, or null for any
// other key.
function kemDecryptionOptions(keyText, kemFor, password) {
  log.debug("Entering kemDecryptionOptions().");
  var k = readKemPrivate(keyText, password);
  if (!k) {
    log.debug("Leaving kemDecryptionOptions(). Not ML-KEM.");
    return null;
  }
  log.debug("Leaving kemDecryptionOptions(). " + k.alg + ".");
  return { kem: kemFor(xd.KEM_METHODS[kemUri(k.alg)]), kemPrivateKey: k.dk,
           alg: k.alg };
}

module.exports = {
  readKemPrivate: readKemPrivate,
  readKemRecipient: readKemRecipient,
  kemEncryptionOptions: kemEncryptionOptions,
  kemDecryptionOptions: kemDecryptionOptions,
  signingOptions: signingOptions,
  isHex: isHex,
  hexBytes: hexBytes,
  readPrivate: readPrivate,
  readPublic: readPublic,
  signingMaterial: signingMaterial,
  generateWithCertificate: generateWithCertificate
};
