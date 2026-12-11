// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: key_import.js
//
// ---------------------------------------------------------------------------
// READING a private key or a certificate the way a person actually has one
// (#639): a PKCS#8 PEM, a PKCS#1 "RSA PRIVATE KEY", a SEC1 "EC PRIVATE KEY",
// an encrypted PKCS#8 or an OpenSSL-encrypted PKCS#1 with its password, bare
// base64 DER, a PEM bundle, a DER file — and a PKCS#12 (.p12/.pfx) with its
// password, holding the key, its certificate and the chain above it.
//
// key_material.js WRITES the keystore formats; this module reads them, and it
// is a module of its own so the WS-Trust and SAML bundles can take it without
// key_material.js's generation tables and its pqc_x509 dependency.
//
// EVERYTHING HERE WORKS ON STRINGS AND BYTES, NEVER ON THE NETWORK OR THE DOM.
// A file a page reads with FileReader is handed in as bytes and nothing leaves
// the browser. That is also what lets tests/wstrust_key_import.js drive every
// format in node against files OpenSSL wrote.
//
// THE PKCS#12 READER IS OURS, NOT NODE-FORGE'S, and the reason is a real file:
// iya-sts issues its message-signing PKCS#12 with the key bag's encrypted
// content as a CONSTRUCTED OCTET STRING (BER, chunked — what Java's keystore
// writer and BouncyCastle produce too), and forge's reader refuses that with
// "ASN.1 object is not a supported EncryptedPrivateKeyInfo". asn1js reads BER
// as it is, and the cryptography is crypto_provider.js's (PBKDF2, AES-CBC,
// HMAC, digests), pure JS, so it works on a plain-HTTP page like the rest of
// #463. The legacy RFC 7292 Appendix C ciphers (3DES and RC2 under the
// PKCS#12 KDF, what OpenSSL 1.x wrote by default) are forge's block ciphers,
// which is the one thing forge is still used for here.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
var forge = require("node-forge");
var asn1js = require("asn1js");
var provider = require("./crypto_provider");
var cbytes = require("./crypto_bytes");

// A node consumer (the tests load this module directly) may have no
// CONFIG_FILE, so fall back to info rather than failing to load.
var log = bunyan.createLogger({
  name: "key_import",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

var OID_DATA = '1.2.840.113549.1.7.1';
var OID_ENCRYPTED_DATA = '1.2.840.113549.1.7.6';
var OID_KEY_BAG = '1.2.840.113549.1.12.10.1.1';
var OID_SHROUDED_KEY_BAG = '1.2.840.113549.1.12.10.1.2';
var OID_CERT_BAG = '1.2.840.113549.1.12.10.1.3';
var OID_X509_CERT = '1.2.840.113549.1.9.22.1';
var OID_LOCAL_KEY_ID = '1.2.840.113549.1.9.21';
var OID_FRIENDLY_NAME = '1.2.840.113549.1.9.20';
var OID_PBES2 = '1.2.840.113549.1.5.13';
var OID_PBKDF2 = '1.2.840.113549.1.5.12';

// PBKDF2's PRF (RFC 8018 appendix B.1). hmacWithSHA1 is the default when the
// parameters name none.
var PRF_HASH = {
  '1.2.840.113549.2.7': 'sha1',
  '1.2.840.113549.2.8': 'sha224',
  '1.2.840.113549.2.9': 'sha256',
  '1.2.840.113549.2.10': 'sha384',
  '1.2.840.113549.2.11': 'sha512'
};

// The MAC's digest (RFC 7292 section 4, a DigestInfo's AlgorithmIdentifier).
var DIGEST_OID = {
  '1.3.14.3.2.26': 'sha1',
  '2.16.840.1.101.3.4.2.4': 'sha224',
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512'
};

// PBES2's encryption schemes: AES-CBC at three sizes, and 3DES-CBC, which
// some older writers put under PBES2 too.
var PBES2_CIPHER = {
  '2.16.840.1.101.3.4.1.2': { family: 'aes', keyBytes: 16 },
  '2.16.840.1.101.3.4.1.22': { family: 'aes', keyBytes: 24 },
  '2.16.840.1.101.3.4.1.42': { family: 'aes', keyBytes: 32 },
  '1.2.840.113549.3.7': { family: '3des', keyBytes: 24 }
};

// RFC 7292 appendix C: the password-based schemes PKCS#12 defines itself,
// keyed and IV'd by its own KDF over SHA-1.
var PKCS12_PBE = {
  '1.2.840.113549.1.12.1.3': { cipher: '3des', keyBytes: 24, ivBytes: 8,
                               label: 'pbeWithSHAAnd3-KeyTripleDES-CBC' },
  '1.2.840.113549.1.12.1.4': { cipher: '3des', keyBytes: 16, ivBytes: 8,
                               label: 'pbeWithSHAAnd2-KeyTripleDES-CBC' },
  '1.2.840.113549.1.12.1.5': { cipher: 'rc2', keyBytes: 16, ivBytes: 8,
                               label: 'pbeWithSHAAnd128BitRC2-CBC' },
  '1.2.840.113549.1.12.1.6': { cipher: 'rc2', keyBytes: 5, ivBytes: 8,
                               label: 'pbeWithSHAAnd40BitRC2-CBC' }
};

// The PKCS#12 KDF's (u, v) per digest: output and block size, in bytes.
var KDF_SIZES = {
  sha1: { u: 20, v: 64 }, sha224: { u: 28, v: 64 }, sha256: { u: 32, v: 64 },
  sha384: { u: 48, v: 128 }, sha512: { u: 64, v: 128 }
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function utf8(text) {
  log.debug("Entering utf8().");
  log.debug("Leaving utf8().");
  return new TextEncoder().encode(String(text == null ? '' : text));
}

// An Error a page can tell apart: a key that is encrypted and was handed no
// password is a question to ask the person, not a failure to show them.
function needsPassword(what) {
  log.debug("Entering needsPassword().");
  var e = new Error(what + ' is encrypted: give its password.');
  e.needsPassword = true;
  log.debug("Leaving needsPassword().");
  return e;
}

function bytesFromBinaryString(s) {
  log.debug("Entering bytesFromBinaryString().");
  var out = new Uint8Array(s.length);
  for (var i = 0; i < s.length; i++) {
    out[i] = s.charCodeAt(i) & 0xff;
  }
  log.debug("Leaving bytesFromBinaryString().");
  return out;
}

function binaryStringFromBytes(b) {
  log.debug("Entering binaryStringFromBytes().");
  var out = '';
  for (var i = 0; i < b.length; i++) {
    out += String.fromCharCode(b[i]);
  }
  log.debug("Leaving binaryStringFromBytes().");
  return out;
}

// Every PEM block in a text, with its label. Text between blocks (the
// `openssl x509 -text` output most CA downloads carry, "Bag Attributes"
// lines from `openssl pkcs12 -nodes`) is skipped rather than refused.
function pemBlocks(text) {
  log.debug("Entering pemBlocks().");
  var re = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----/g;
  var out = [];
  var m;
  while ((m = re.exec(String(text || ''))) !== null) {
    out.push({ label: m[1], pem: m[0] });
  }
  log.debug("Leaving pemBlocks(). " + out.length + " block(s).");
  return out;
}

// Bare base64 (whitespace allowed) as bytes, or null when the text is not
// base64 at all.
function base64Bytes(text) {
  log.debug("Entering base64Bytes().");
  var clean = String(text || '').replace(/\s+/g, '');
  if (!clean || clean.length % 4 === 1 || !/^[A-Za-z0-9+/]+=*$/.test(clean)) {
    log.debug("Leaving base64Bytes(). Not base64.");
    return null;
  }
  try {
    var out = cbytes.b64ToBytes(clean);
    log.debug("Leaving base64Bytes(). " + out.length + " bytes.");
    return out;
  } catch (e) {
    log.debug("Leaving base64Bytes(). Did not decode: " + e.message);
    return null;
  }
}

// What a FileReader produced, or a string, as bytes. An ArrayBuffer and a
// Uint8Array are bytes already; a string is TEXT (a PEM file) unless it is
// nothing but base64.
function asBytes(input) {
  log.debug("Entering asBytes().");
  if (input instanceof Uint8Array) {
    log.debug("Leaving asBytes(). Uint8Array.");
    return input;
  }
  if (input instanceof ArrayBuffer) {
    log.debug("Leaving asBytes(). ArrayBuffer.");
    return new Uint8Array(input);
  }
  log.debug("Leaving asBytes(). Text.");
  return null;
}

// A file's bytes as text when they ARE text (a PEM file), else null — so a
// file input can take a .pem, a .crt that is PEM, and a .cer that is DER.
function textOfBytes(b) {
  log.debug("Entering textOfBytes().");
  var head = binaryStringFromBytes(b.subarray(0, Math.min(b.length, 4096)));
  if (/-----BEGIN /.test(head) || /^[\sA-Za-z0-9+/=]+$/.test(head)) {
    log.debug("Leaving textOfBytes(). Text.");
    return new TextDecoder().decode(b);
  }
  log.debug("Leaving textOfBytes(). Binary.");
  return null;
}

// The octets of an OCTET STRING whether it arrived primitive (DER) or
// constructed (BER chunks) — the difference forge could not read.
function octetsOf(node) {
  log.debug("Entering octetsOf().");
  var vb = node.valueBlock;
  if (vb.isConstructed || (vb.value && vb.value.length &&
      !vb.valueHexView.length)) {
    var parts = vb.value.map(octetsOf);
    log.debug("Leaving octetsOf(). Constructed, " + parts.length +
              " part(s).");
    return cbytes.concatBytes.apply(null, parts);
  }
  log.debug("Leaving octetsOf(). Primitive.");
  return new Uint8Array(vb.valueHexView);
}

function oidOf(node) {
  log.debug("Entering oidOf().");
  log.debug("Leaving oidOf().");
  return node.valueBlock.toString();
}

function intOf(node) {
  log.debug("Entering intOf().");
  log.debug("Leaving intOf().");
  return node.valueBlock.valueDec;
}

function parseBer(bytes, what) {
  log.debug("Entering parseBer(). " + what);
  var buf = bytes.buffer.slice(bytes.byteOffset,
                               bytes.byteOffset + bytes.byteLength);
  var parsed = asn1js.fromBER(buf);
  if (parsed.offset === -1) {
    log.debug("Leaving parseBer(). Not ASN.1.");
    throw new Error(what + ' is not ASN.1 (' + parsed.result.error + ').');
  }
  log.debug("Leaving parseBer().");
  return parsed.result;
}

// The [0] EXPLICIT / IMPLICIT content of a context-tagged node: its first
// child when constructed, or the node itself read as an OCTET STRING when
// the tag replaced the OCTET STRING's (encryptedContent [0] IMPLICIT).
function taggedOctets(node) {
  log.debug("Entering taggedOctets().");
  var vb = node.valueBlock;
  if (vb.value && vb.value.length && vb.value[0].idBlock &&
      vb.value[0].idBlock.tagClass === 1 &&
      vb.value[0].idBlock.tagNumber === 4) {
    log.debug("Leaving taggedOctets(). Explicit.");
    return octetsOf(vb.value[0]);
  }
  log.debug("Leaving taggedOctets(). Implicit.");
  return octetsOf(node);
}

// ---------------------------------------------------------------------------
// Password-based decryption: PBES2 (RFC 8018) and the PKCS#12 appendix C
// schemes.
// ---------------------------------------------------------------------------

// RFC 7292 appendix B.2, for any digest in KDF_SIZES. `id` 1 derives a key,
// 2 an IV, 3 a MAC key. The password is a BMPString with its two-byte
// terminator, as B.1 requires.
function pkcs12Kdf(hash, password, salt, iterations, id, length) {
  log.debug("Entering pkcs12Kdf(). hash=" + hash + " id=" + id);
  var sz = KDF_SIZES[hash];
  if (!sz) {
    log.debug("Leaving pkcs12Kdf(). Unknown digest.");
    throw new Error('PKCS#12 key derivation with ' + hash + ' is not ' +
                    'supported here.');
  }
  var u = sz.u;
  var v = sz.v;
  var pwText = String(password == null ? '' : password);
  var pw = new Uint8Array((pwText.length + 1) * 2);
  for (var c = 0; c < pwText.length; c++) {
    pw[2 * c] = pwText.charCodeAt(c) >> 8;
    pw[2 * c + 1] = pwText.charCodeAt(c) & 0xff;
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
    var A = provider.digest(hash, cbytes.concatBytes(D, I));
    for (var r = 1; r < iterations; r++) {
      A = provider.digest(hash, A);
    }
    out.set(A.subarray(0, Math.min(u, length - done)), done);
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

// 3DES-CBC or RC2-CBC with PKCS#7 padding, through forge. Returns null when
// the padding does not check out, which with a password-derived key is what
// a wrong password looks like.
function forgeCbcDecrypt(cipher, key, iv, data) {
  log.debug("Entering forgeCbcDecrypt(). " + cipher);
  var d;
  if (cipher === 'rc2') {
    d = forge.rc2.createDecryptionCipher(
        forge.util.createBuffer(binaryStringFromBytes(key)), key.length * 8);
    d.start(forge.util.createBuffer(binaryStringFromBytes(iv)));
  } else {
    var k = key.length === 16
      ? cbytes.concatBytes(key, key.subarray(0, 8)) : key;
    d = forge.cipher.createDecipher('3DES-CBC',
        forge.util.createBuffer(binaryStringFromBytes(k)));
    d.start({ iv: forge.util.createBuffer(binaryStringFromBytes(iv)) });
  }
  d.update(forge.util.createBuffer(binaryStringFromBytes(data)));
  var ok = d.finish();
  log.debug("Leaving forgeCbcDecrypt(). ok=" + ok);
  return ok ? bytesFromBinaryString(d.output.getBytes()) : null;
}

// Decrypt `data` under the AlgorithmIdentifier `algNode` (an asn1js
// SEQUENCE) with `password`. `what` names the thing for the error.
function pbeDecrypt(algNode, data, password, what) {
  log.debug("Entering pbeDecrypt(). " + what);
  var alg = oidOf(algNode.valueBlock.value[0]);
  var params = algNode.valueBlock.value[1];
  var plain = null;
  if (alg === OID_PBES2) {
    var kdf = params.valueBlock.value[0];
    var scheme = params.valueBlock.value[1];
    if (oidOf(kdf.valueBlock.value[0]) !== OID_PBKDF2) {
      log.debug("Leaving pbeDecrypt(). Not PBKDF2.");
      throw new Error(what + ' uses a PBES2 key derivation other than ' +
          'PBKDF2 (' + oidOf(kdf.valueBlock.value[0]) + '), which is not ' +
          'read here.');
    }
    var kp = kdf.valueBlock.value[1].valueBlock.value;
    var salt = octetsOf(kp[0]);
    var iterations = intOf(kp[1]);
    var prf = 'sha1';
    for (var i = 2; i < kp.length; i++) {
      if (kp[i].valueBlock && kp[i].valueBlock.value &&
          kp[i].valueBlock.value.length && kp[i].idBlock.tagNumber === 16) {
        prf = PRF_HASH[oidOf(kp[i].valueBlock.value[0])] || '';
      }
    }
    if (!prf) {
      log.debug("Leaving pbeDecrypt(). Unknown PRF.");
      throw new Error(what + ' names a PBKDF2 PRF this page does not know.');
    }
    var cipherOid = oidOf(scheme.valueBlock.value[0]);
    var cipher = PBES2_CIPHER[cipherOid];
    if (!cipher) {
      log.debug("Leaving pbeDecrypt(). Unknown cipher.");
      throw new Error(what + ' is encrypted with ' + cipherOid + ', which ' +
          'is not read here (AES-CBC and 3DES-CBC are).');
    }
    var iv = octetsOf(scheme.valueBlock.value[1]);
    var key = provider.pbkdf2(prf, utf8(password), salt, iterations,
                              cipher.keyBytes);
    if (cipher.family === 'aes') {
      try {
        plain = provider.aesCbcDecrypt(key, iv, data);
      } catch (e) {
        log.debug("Caught in pbeDecrypt(): " + e.message);
        plain = null;
      }
    } else {
      plain = forgeCbcDecrypt('3des', key, iv, data);
    }
  } else if (PKCS12_PBE[alg]) {
    var spec = PKCS12_PBE[alg];
    var pp = params.valueBlock.value;
    var s = octetsOf(pp[0]);
    var it = intOf(pp[1]);
    var k12 = pkcs12Kdf('sha1', password, s, it, 1, spec.keyBytes);
    var iv12 = pkcs12Kdf('sha1', password, s, it, 2, spec.ivBytes);
    plain = forgeCbcDecrypt(spec.cipher, k12, iv12, data);
  } else {
    log.debug("Leaving pbeDecrypt(). Unknown scheme.");
    throw new Error(what + ' is protected with ' + alg + ', which is not ' +
        'read here (PBES2 and the PKCS#12 3DES/RC2 schemes are).');
  }
  if (!plain || !plain.length) {
    log.debug("Leaving pbeDecrypt(). Did not decrypt.");
    var wrong = new Error(what + ' did not decrypt: the password is wrong.');
    wrong.wrongPassword = true;
    throw wrong;
  }
  log.debug("Leaving pbeDecrypt().");
  return plain;
}

// An EncryptedPrivateKeyInfo's DER, opened to a PrivateKeyInfo's DER.
function decryptPkcs8(der, password, what) {
  log.debug("Entering decryptPkcs8().");
  var node = parseBer(der, what);
  var plain = pbeDecrypt(node.valueBlock.value[0],
                         octetsOf(node.valueBlock.value[1]), password, what);
  log.debug("Leaving decryptPkcs8().");
  return plain;
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

// A one-line description of an imported key: "RSA 3072", "EC P-256",
// "Ed25519", "ML-DSA-65".
function describeKey(key) {
  log.debug("Entering describeKey().");
  var text;
  if (!key) {
    text = '';
  } else if (key.type === 'rsa') {
    text = 'RSA ' + key.bits;
  } else if (key.type === 'ec') {
    text = 'EC ' + key.curve;
  } else if (key.type === 'okp') {
    text = key.curve;
  } else {
    text = key.alg || key.type;
  }
  log.debug("Leaving describeKey(). " + text);
  return text;
}

// The last result of readPrivateKey(), so a page that rebuilds its request on
// every keystroke does not run 600,000 PBKDF2 rounds each time. Keyed by the
// exact input and password: a different paste or password is a new read.
// One slot per page load, and a page load is one tab — nothing is shared.
var lastRead = { text: null, password: null, result: null };

// A private key in any of the forms above, as { pem (unencrypted PKCS#8),
// key (crypto_provider's), description, source }. `password` is used only
// when the key is encrypted. Throws with `needsPassword` set when it is
// encrypted and no password was given.
function readPrivateKey(input, password) {
  log.debug("Entering readPrivateKey().");
  var raw = asBytes(input);
  var text = raw ? textOfBytes(raw) : String(input == null ? '' : input);
  if (text !== null && lastRead.text === text &&
      lastRead.password === (password || '')) {
    log.debug("Leaving readPrivateKey(). Cached.");
    return lastRead.result;
  }
  var result = readPrivateKeyUncached(raw, text, password);
  if (text !== null) {
    lastRead = { text: text, password: password || '', result: result };
  }
  log.debug("Leaving readPrivateKey(). " + result.description);
  return result;
}

function fromPkcs8Der(der, source) {
  log.debug("Entering fromPkcs8Der().");
  var key = provider.importKey(der, { format: 'pkcs8-der' });
  log.debug("Leaving fromPkcs8Der().");
  return { key: key, pem: provider.exportKey(key, 'pkcs8-pem'),
           description: describeKey(key), source: source };
}

function readPrivateKeyUncached(raw, text, password) {
  log.debug("Entering readPrivateKeyUncached().");
  var key;
  if (text === null) {
    // A binary file: PKCS#8 DER, else an EncryptedPrivateKeyInfo.
    try {
      log.debug("Leaving readPrivateKeyUncached(). DER PKCS#8.");
      return fromPkcs8Der(raw, 'PKCS#8 (DER)');
    } catch (e) {
      log.debug("Caught in readPrivateKeyUncached(): " + e.message);
    }
    // `openssl genpkey -outform DER` and `openssl pkey -outform DER` write
    // the TRADITIONAL form, not PKCS#8: SEC1 for an EC key, PKCS#1 for RSA.
    // Neither is an EncryptedPrivateKeyInfo, so it is tried before the
    // password is asked for.
    if (!looksLikeEncryptedPkcs8(raw)) {
      var traditional = [['EC PRIVATE KEY', 'SEC1 (DER)'],
                         ['RSA PRIVATE KEY', 'PKCS#1 (DER)']];
      for (var t = 0; t < traditional.length; t++) {
        try {
          key = provider.importKey(cbytes.derToPem(raw, traditional[t][0]));
          log.debug("Leaving readPrivateKeyUncached(). " + traditional[t][1]);
          return { key: key, pem: provider.exportKey(key, 'pkcs8-pem'),
                   description: describeKey(key),
                   source: traditional[t][1] };
        } catch (e) {
          log.debug("Caught in readPrivateKeyUncached(): not " +
                    traditional[t][1] + ": " + e.message);
        }
      }
    }
    if (!password) {
      log.debug("Leaving readPrivateKeyUncached(). DER, needs password.");
      throw needsPassword('This key file');
    }
    log.debug("Leaving readPrivateKeyUncached(). Encrypted DER.");
    return fromPkcs8Der(decryptPkcs8(raw, password, 'The key file'),
                        'encrypted PKCS#8 (DER)');
  }
  var blocks = pemBlocks(text).filter(function (b) {
    return /PRIVATE KEY$/.test(b.label);
  });
  if (!blocks.length) {
    var der = base64Bytes(text);
    if (!der) {
      log.debug("Leaving readPrivateKeyUncached(). Nothing.");
      throw new Error(String(text).trim()
        ? 'No private key here: expected a PEM block (PRIVATE KEY, RSA ' +
          'PRIVATE KEY, EC PRIVATE KEY or ENCRYPTED PRIVATE KEY), bare ' +
          'base64 DER, or a PKCS#12 file through Import PKCS#12.'
        : 'No private key given.');
    }
    log.debug("Leaving readPrivateKeyUncached(). Bare base64.");
    return readPrivateKeyUncached(der, null, password);
  }
  var block = blocks[0];
  if (block.label === 'ENCRYPTED PRIVATE KEY') {
    if (!password) {
      log.debug("Leaving readPrivateKeyUncached(). Needs password.");
      throw needsPassword('This PKCS#8 key');
    }
    log.debug("Leaving readPrivateKeyUncached(). Encrypted PKCS#8.");
    return fromPkcs8Der(decryptPkcs8(cbytes.pemToDer(block.pem), password,
                                     'The PKCS#8 key'),
                        'encrypted PKCS#8');
  }
  if (/Proc-Type:\s*4,ENCRYPTED/.test(block.pem)) {
    // OpenSSL's "traditional" encryption (RFC 1421 headers, EVP_BytesToKey).
    // forge reads it for RSA; an encrypted SEC1 EC key is refused by name.
    if (!password) {
      log.debug("Leaving readPrivateKeyUncached(). Legacy, needs password.");
      throw needsPassword('This ' + block.label);
    }
    if (block.label !== 'RSA PRIVATE KEY') {
      log.debug("Leaving readPrivateKeyUncached(). Legacy non-RSA.");
      throw new Error('An OpenSSL-encrypted ' + block.label + ' is not read ' +
          'here. Convert it: openssl pkcs8 -topk8 -in key.pem -out key8.pem');
    }
    var fk = forge.pki.decryptRsaPrivateKey(block.pem, password);
    if (!fk) {
      log.debug("Leaving readPrivateKeyUncached(). Legacy wrong password.");
      var wrong = new Error('The RSA PRIVATE KEY did not decrypt: the ' +
                            'password is wrong.');
      wrong.wrongPassword = true;
      throw wrong;
    }
    key = provider.importKey(forge.pki.privateKeyToPem(fk));
    log.debug("Leaving readPrivateKeyUncached(). Legacy PKCS#1.");
    return { key: key, pem: provider.exportKey(key, 'pkcs8-pem'),
             description: describeKey(key),
             source: 'encrypted PKCS#1 (OpenSSL traditional)' };
  }
  key = provider.importKey(block.pem);
  var source = block.label === 'RSA PRIVATE KEY' ? 'PKCS#1'
    : block.label === 'EC PRIVATE KEY' ? 'SEC1' : 'PKCS#8';
  log.debug("Leaving readPrivateKeyUncached(). " + source);
  return { key: key, pem: provider.exportKey(key, 'pkcs8-pem'),
           description: describeKey(key), source: source };
}

// The UNENCRYPTED PKCS#8 DER of a private key, without importing it: a
// PRIVATE KEY or ENCRYPTED PRIVATE KEY PEM, bare base64 of either, or a DER
// file's bytes. Returns { der, source }, or null when the input holds no
// PKCS#8 at all (a PKCS#1 or SEC1 key, hex, nothing). Throws with
// `needsPassword` or `wrongPassword` as readPrivateKey() does.
//
// It exists for the post-quantum keys (pq_xml_keys.js), whose PKCS#8 carries
// a CHOICE of forms — RFC 9881 / RFC 9935's seed, expandedKey or both — that
// a round trip through crypto_provider.js would collapse or refuse (it reads
// an ML-DSA key without its seed as no key at all). Decrypting is the same
// PBES2 / PKCS#12 code as every other key here; only the import is skipped.
function privateKeyDer(input, password) {
  log.debug("Entering privateKeyDer().");
  var raw = asBytes(input);
  var text = raw ? textOfBytes(raw) : String(input == null ? '' : input);
  var der = null;
  var encrypted = false;
  if (text === null) {
    der = raw;
    encrypted = !looksLikePkcs8(der);
  } else {
    var blocks = pemBlocks(text).filter(function (b) {
      return b.label === 'PRIVATE KEY' || b.label === 'ENCRYPTED PRIVATE KEY';
    });
    if (blocks.length) {
      der = cbytes.pemToDer(blocks[0].pem);
      encrypted = blocks[0].label === 'ENCRYPTED PRIVATE KEY';
    } else if (!pemBlocks(text).length) {
      der = base64Bytes(text);
      encrypted = !!der && !looksLikePkcs8(der);
    }
  }
  if (!der) {
    log.debug("Leaving privateKeyDer(). No PKCS#8.");
    return null;
  }
  if (!encrypted) {
    log.debug("Leaving privateKeyDer(). PKCS#8.");
    return { der: der, source: text === null ? 'PKCS#8 (DER)' : 'PKCS#8' };
  }
  if (!looksLikeEncryptedPkcs8(der)) {
    log.debug("Leaving privateKeyDer(). Neither form.");
    return null;
  }
  if (!password) {
    log.debug("Leaving privateKeyDer(). Needs password.");
    throw needsPassword('This PKCS#8 key');
  }
  var plain = decryptPkcs8(der, password, 'The PKCS#8 key');
  log.debug("Leaving privateKeyDer(). Encrypted PKCS#8.");
  return { der: plain, source: 'encrypted PKCS#8' };
}

// A PrivateKeyInfo / OneAsymmetricKey: SEQUENCE { INTEGER version,
// AlgorithmIdentifier, OCTET STRING, ... }.
function looksLikePkcs8(der) {
  log.debug("Entering looksLikePkcs8().");
  try {
    var v = parseBer(der, 'The key').valueBlock.value;
    var yes = !!v && v.length >= 3 && v[0].idBlock.tagNumber === 2 &&
        v[1].idBlock.tagNumber === 16 && v[2].idBlock.tagNumber === 4;
    log.debug("Leaving looksLikePkcs8(). " + yes);
    return yes;
  } catch (e) {
    log.debug("Caught in looksLikePkcs8(): " + e.message);
    log.debug("Leaving looksLikePkcs8(). Not ASN.1.");
    return false;
  }
}

// An EncryptedPrivateKeyInfo: SEQUENCE { AlgorithmIdentifier, OCTET STRING }.
function looksLikeEncryptedPkcs8(der) {
  log.debug("Entering looksLikeEncryptedPkcs8().");
  try {
    var v = parseBer(der, 'The key').valueBlock.value;
    var yes = !!v && v.length === 2 && v[0].idBlock.tagNumber === 16 &&
        v[1].idBlock.tagNumber === 4;
    log.debug("Leaving looksLikeEncryptedPkcs8(). " + yes);
    return yes;
  } catch (e) {
    log.debug("Caught in looksLikeEncryptedPkcs8(): " + e.message);
    log.debug("Leaving looksLikeEncryptedPkcs8(). Not ASN.1.");
    return false;
  }
}

// The algorithm OID of a PKCS#8's AlgorithmIdentifier, or '' — so a key no
// reader here imports can still be named.
function pkcs8AlgorithmOid(der) {
  log.debug("Entering pkcs8AlgorithmOid().");
  try {
    var v = parseBer(der, 'The key').valueBlock.value;
    var oid = oidOf(v[1].valueBlock.value[0]);
    log.debug("Leaving pkcs8AlgorithmOid(). " + oid);
    return oid;
  } catch (e) {
    log.debug("Caught in pkcs8AlgorithmOid(): " + e.message);
    log.debug("Leaving pkcs8AlgorithmOid(). Unreadable.");
    return '';
  }
}

// What a key field or key file holds, in words a status line can carry:
// "the RSA 2048 key (PKCS#1)", "the ML-DSA-65 key (encrypted PKCS#8)",
// "an encrypted key (give its Key Password)". Never throws: a key that does
// not read is described as such, and the page's signer says why later.
function describePrivateKey(input, password) {
  log.debug("Entering describePrivateKey().");
  var text;
  try {
    var read = readPrivateKey(input, password);
    text = 'the ' + read.description + ' key (' + read.source + ')';
  } catch (e) {
    log.debug("Caught in describePrivateKey(): " + e.message);
    if (e.needsPassword) {
      text = 'an encrypted key (give its Key Password)';
    } else {
      // A post-quantum PKCS#8 the provider does not import (an ML-DSA key
      // without its seed) is still named by its algorithm.
      var found = null;
      try {
        found = privateKeyDer(input, password);
      } catch (inner) {
        log.debug("Caught in describePrivateKey(): " + inner.message);
        found = null;
      }
      var name = found ? PQ_KEY_OIDS[pkcs8AlgorithmOid(found.der)] : null;
      text = name ? 'the ' + name + ' key (' + found.source + ')'
                  : 'a key this page does not read (' + e.message + ')';
    }
  }
  log.debug("Leaving describePrivateKey(). " + text);
  return text;
}

// The key a certificate carries, as describeKey() words it ("EC P-384",
// "ML-KEM-768"), or '' when it does not read.
function describeCertificateKey(certPem) {
  log.debug("Entering describeCertificateKey().");
  var text = '';
  try {
    text = describeKey(provider.importKey(String(certPem)));
  } catch (e) {
    log.debug("Caught in describeCertificateKey(): " + e.message);
    text = '';
  }
  log.debug("Leaving describeCertificateKey(). " + text);
  return text;
}

// Whether a text holds an ENCRYPTED private key — so a page can show its
// password field only when it would be read.
function isEncryptedKeyText(text) {
  log.debug("Entering isEncryptedKeyText().");
  var t = String(text || '');
  var yes = /-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(t) ||
      /Proc-Type:\s*4,ENCRYPTED/.test(t);
  log.debug("Leaving isEncryptedKeyText(). " + yes);
  return yes;
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

// Whether DER bytes are an X.509 Certificate (a SEQUENCE of three whose first
// is a SEQUENCE — TBSCertificate) rather than any other DER.
function looksLikeCertificate(der) {
  log.debug("Entering looksLikeCertificate().");
  try {
    var node = parseBer(der, 'The certificate');
    var v = node.valueBlock.value;
    var yes = v && v.length === 3 && v[0].idBlock.tagNumber === 16;
    log.debug("Leaving looksLikeCertificate(). " + yes);
    return !!yes;
  } catch (e) {
    log.debug("Caught in looksLikeCertificate(): " + e.message);
    log.debug("Leaving looksLikeCertificate(). Not ASN.1.");
    return false;
  }
}

// Every certificate in a PEM bundle, a bare base64 DER certificate, or a DER
// file's bytes — as PEM strings, in the order given. Anything else in the
// text is ignored, so `openssl x509 -text` output and "Bag Attributes" lines
// do not get in the way.
function readCertificates(input) {
  log.debug("Entering readCertificates().");
  var raw = asBytes(input);
  var text = raw ? textOfBytes(raw) : String(input == null ? '' : input);
  if (text === null) {
    if (!looksLikeCertificate(raw)) {
      log.debug("Leaving readCertificates(). Binary, not a certificate.");
      throw new Error('This file is not a DER certificate.');
    }
    log.debug("Leaving readCertificates(). One DER file.");
    return [cbytes.derToPem(raw, 'CERTIFICATE')];
  }
  var pems = pemBlocks(text).filter(function (b) {
    return b.label === 'CERTIFICATE' || b.label === 'X509 CERTIFICATE' ||
        b.label === 'TRUSTED CERTIFICATE';
  }).map(function (b) {
    return cbytes.derToPem(cbytes.pemToDer(b.pem), 'CERTIFICATE');
  });
  if (pems.length) {
    log.debug("Leaving readCertificates(). " + pems.length + " PEM.");
    return pems;
  }
  var der = base64Bytes(text);
  if (der && looksLikeCertificate(der)) {
    log.debug("Leaving readCertificates(). Bare base64 DER.");
    return [cbytes.derToPem(der, 'CERTIFICATE')];
  }
  log.debug("Leaving readCertificates(). None.");
  return [];
}

// The SubjectPublicKeyInfo DER of a certificate, by walking TBSCertificate:
// [0] version is optional, so its position is counted rather than assumed.
function spkiOfCertificate(der) {
  log.debug("Entering spkiOfCertificate().");
  var tbs = parseBer(der, 'The certificate').valueBlock.value[0];
  var parts = tbs.valueBlock.value;
  var i = (parts[0].idBlock.tagClass === 3) ? 1 : 0;
  // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
  var spki = parts[i + 5];
  log.debug("Leaving spkiOfCertificate().");
  return new Uint8Array(spki.toBER(false));
}

// Whether a certificate carries the public half of `key`.
function certificateMatchesKey(certPem, key) {
  log.debug("Entering certificateMatchesKey().");
  try {
    var mine = provider.exportKey(provider.publicKeyOf(key), 'spki-der');
    var theirs = spkiOfCertificate(cbytes.pemToDer(certPem));
    var same = cbytes.bytesEqual(new Uint8Array(mine), theirs);
    log.debug("Leaving certificateMatchesKey(). " + same);
    return same;
  } catch (e) {
    log.debug("Caught in certificateMatchesKey(): " + e.message);
    log.debug("Leaving certificateMatchesKey(). Unreadable.");
    return false;
  }
}

// ---------------------------------------------------------------------------
// PKCS#12
// ---------------------------------------------------------------------------

function bagAttributes(bag) {
  log.debug("Entering bagAttributes().");
  var out = { localKeyId: null, friendlyName: '' };
  var set = bag.valueBlock.value[2];
  if (!set) {
    log.debug("Leaving bagAttributes(). None.");
    return out;
  }
  set.valueBlock.value.forEach(function (attr) {
    var type = oidOf(attr.valueBlock.value[0]);
    var values = attr.valueBlock.value[1].valueBlock.value;
    if (!values.length) {
      return;
    }
    if (type === OID_LOCAL_KEY_ID) {
      out.localKeyId = cbytes.bytesToHex(octetsOf(values[0]));
    } else if (type === OID_FRIENDLY_NAME) {
      out.friendlyName = values[0].valueBlock.value || '';
    }
  });
  log.debug("Leaving bagAttributes().");
  return out;
}

// The MAC over the AuthenticatedSafe (RFC 7292 section 5.1). A wrong
// password fails HERE, before anything is decrypted, which is the clearest
// place to say so.
function checkMac(macData, authSafe, password) {
  log.debug("Entering checkMac().");
  var digestInfo = macData.valueBlock.value[0];
  var hashOid = oidOf(digestInfo.valueBlock.value[0].valueBlock.value[0]);
  var hash = DIGEST_OID[hashOid];
  if (!hash) {
    log.debug("Leaving checkMac(). Unknown digest.");
    throw new Error('The PKCS#12 integrity MAC uses ' + hashOid + ', which ' +
                    'is not read here.');
  }
  var mac = octetsOf(digestInfo.valueBlock.value[1]);
  var salt = octetsOf(macData.valueBlock.value[1]);
  var iterations = macData.valueBlock.value[2]
    ? intOf(macData.valueBlock.value[2]) : 1;
  var key = pkcs12Kdf(hash, password, salt, iterations, 3,
                      KDF_SIZES[hash].u);
  var computed = provider.hmac(hash, key, authSafe);
  var ok = cbytes.bytesEqual(new Uint8Array(computed), mac);
  log.debug("Leaving checkMac(). ok=" + ok);
  return { ok: ok, hash: hash, iterations: iterations };
}

// The post-quantum key OIDs (RFC 9881, RFC 9909, RFC 9935), by name, so a
// key that is kept rather than imported can still be named on the page.
var PQ_KEY_OIDS = {
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
  '2.16.840.1.101.3.4.4.1': 'ML-KEM-512',
  '2.16.840.1.101.3.4.4.2': 'ML-KEM-768',
  '2.16.840.1.101.3.4.4.3': 'ML-KEM-1024'
};

// The key a PKCS#12 key bag holds. A classical key is imported and written
// back as PKCS#8, as before. A POST-QUANTUM ONE IS KEPT AS THE FILE HAD IT:
// its PKCS#8 is a CHOICE of seed, expandedKey or both (RFC 9881 section 6,
// RFC 9935), and re-exporting it would choose for the person — or, for an
// ML-DSA key without its seed, fail, because the provider reads that as no
// key at all. pq_xml_keys.js reads every arm.
function pkcs12Key(der) {
  log.debug("Entering pkcs12Key().");
  var oid = pkcs8AlgorithmOid(der);
  var read = null;
  try {
    read = fromPkcs8Der(der, 'PKCS#12');
  } catch (e) {
    log.debug("Caught in pkcs12Key(): " + e.message);
    if (!PQ_KEY_OIDS[oid]) {
      log.debug("Leaving pkcs12Key(). Unreadable.");
      throw e;
    }
    read = { key: null, description: PQ_KEY_OIDS[oid], source: 'PKCS#12' };
  }
  if (read.key === null || read.key.type === 'akp' ||
      read.key.type === 'kem') {
    read.pem = cbytes.derToPem(der, 'PRIVATE KEY');
  }
  log.debug("Leaving pkcs12Key(). " + read.description);
  return read;
}

// Read a PKCS#12 file. Returns { privateKeyPem, key, description, certPem,
// chainPems, friendlyName, mac, notes[] } — the certificate is the one that
// carries the key's public half (the localKeyId pairing is believed only
// when it agrees), and the chain is every other certificate in the file,
// unordered as the file had them.
function readPkcs12(input, password) {
  log.debug("Entering readPkcs12().");
  var der = asBytes(input) || base64Bytes(input);
  if (!der) {
    log.debug("Leaving readPkcs12(). No bytes.");
    throw new Error('Choose a .p12 / .pfx file.');
  }
  var pfx = parseBer(der, 'This file');
  var top = pfx.valueBlock.value;
  if (!top || top.length < 2 || intOf(top[0]) !== 3) {
    log.debug("Leaving readPkcs12(). Not a PFX.");
    throw new Error('This file is not a PKCS#12 (.p12 / .pfx) keystore.');
  }
  var authSafeInfo = top[1];
  if (oidOf(authSafeInfo.valueBlock.value[0]) !== OID_DATA) {
    log.debug("Leaving readPkcs12(). Public-key integrity.");
    throw new Error('This PKCS#12 uses public-key integrity mode, which is ' +
                    'not read here; only password integrity is.');
  }
  var authSafe = taggedOctets(authSafeInfo.valueBlock.value[1]);
  var notes = [];
  var mac = null;
  if (top[2]) {
    mac = checkMac(top[2], authSafe, password || '');
    if (!mac.ok) {
      log.debug("Leaving readPkcs12(). MAC mismatch.");
      var wrong = new Error('The PKCS#12 password is wrong (its integrity ' +
                            'MAC does not check out).');
      wrong.wrongPassword = true;
      throw wrong;
    }
  } else {
    notes.push('The file has no integrity MAC.');
  }
  var keys = [];
  var certs = [];
  var infos = parseBer(authSafe, 'The AuthenticatedSafe').valueBlock.value;
  infos.forEach(function (info) {
    var type = oidOf(info.valueBlock.value[0]);
    var contents;
    if (type === OID_DATA) {
      contents = taggedOctets(info.valueBlock.value[1]);
    } else if (type === OID_ENCRYPTED_DATA) {
      var ed = info.valueBlock.value[1].valueBlock.value[0];
      var eci = ed.valueBlock.value[1];
      contents = pbeDecrypt(eci.valueBlock.value[1],
                            taggedOctets(eci.valueBlock.value[2]),
                            password || '', 'The certificates in the file');
    } else {
      notes.push('A ' + type + ' section was skipped.');
      return;
    }
    var bags = parseBer(contents, 'A SafeContents').valueBlock.value;
    bags.forEach(function (bag) {
      var bagId = oidOf(bag.valueBlock.value[0]);
      var value = bag.valueBlock.value[1].valueBlock.value[0];
      var attrs = bagAttributes(bag);
      if (bagId === OID_SHROUDED_KEY_BAG) {
        keys.push({ der: decryptPkcs8(new Uint8Array(value.toBER(false)),
                                      password || '', 'The private key'),
                    attrs: attrs });
      } else if (bagId === OID_KEY_BAG) {
        keys.push({ der: new Uint8Array(value.toBER(false)), attrs: attrs });
      } else if (bagId === OID_CERT_BAG) {
        if (oidOf(value.valueBlock.value[0]) !== OID_X509_CERT) {
          notes.push('A non-X.509 certificate bag was skipped.');
          return;
        }
        var certDer = taggedOctets(value.valueBlock.value[1]);
        certs.push({ pem: cbytes.derToPem(certDer, 'CERTIFICATE'),
                     attrs: attrs });
      } else {
        notes.push('A bag of type ' + bagId + ' was skipped.');
      }
    });
  });
  if (!keys.length) {
    log.debug("Leaving readPkcs12(). No key.");
    throw new Error('This PKCS#12 holds no private key (' + certs.length +
                    ' certificate(s) only).');
  }
  if (keys.length > 1) {
    notes.push('The file holds ' + keys.length + ' private keys; the first ' +
               'was taken.');
  }
  var read = pkcs12Key(keys[0].der);
  var leafIndex = -1;
  var i;
  for (i = 0; read.key && i < certs.length; i++) {
    if (certificateMatchesKey(certs[i].pem, read.key)) {
      leafIndex = i;
      break;
    }
  }
  if (!read.key) {
    // A key the provider does not import (an ML-DSA key without its seed):
    // the bags' localKeyId pairs it with its certificate, which is what the
    // attribute is for. pq_xml_keys.js checks the pair before it signs.
    for (i = 0; i < certs.length; i++) {
      if (keys[0].attrs.localKeyId &&
          certs[i].attrs.localKeyId === keys[0].attrs.localKeyId) {
        leafIndex = i;
        break;
      }
    }
    if (leafIndex === -1 && certs.length === 1) {
      leafIndex = 0;
    }
  }
  if (leafIndex === -1 && certs.length) {
    notes.push('No certificate in the file carries this key\'s public half.');
  }
  var chain = certs.filter(function (c, idx) {
    return idx !== leafIndex;
  }).map(function (c) {
    return c.pem;
  });
  log.debug("Leaving readPkcs12(). " + certs.length + " certificate(s).");
  return { privateKeyPem: read.pem, key: read.key,
           description: read.description,
           certPem: leafIndex >= 0 ? certs[leafIndex].pem : '',
           chainPems: chain,
           friendlyName: keys[0].attrs.friendlyName ||
               (leafIndex >= 0 ? certs[leafIndex].attrs.friendlyName : ''),
           mac: mac, notes: notes };
}

module.exports = {
  readPrivateKey: readPrivateKey,
  privateKeyDer: privateKeyDer,
  pkcs8AlgorithmOid: pkcs8AlgorithmOid,
  isEncryptedKeyText: isEncryptedKeyText,
  readCertificates: readCertificates,
  readPkcs12: readPkcs12,
  certificateMatchesKey: certificateMatchesKey,
  spkiOfCertificate: spkiOfCertificate,
  describeKey: describeKey,
  describePrivateKey: describePrivateKey,
  describeCertificateKey: describeCertificateKey,
  pemBlocks: pemBlocks,
  pkcs12Kdf: pkcs12Kdf
};
