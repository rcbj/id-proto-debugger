// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: krb5_fast.js
//
// ---------------------------------------------------------------------------
// FAST (RFC 6113), OTP pre-authentication (RFC 6560) and authentication
// indicators (RFC 7751, RFC 8129) — the CLIENT half, for the AS exchange page.
//
// Why a page needs it: a KDC in a mode that refuses a password alone to anyone
// holding a second factor (iya-sts in product mode answers KDC_ERR_POLICY,
// after the password verified) gives such a person a ticket only when the
// second factor travels in the AS exchange. RFC 6560 carries an authenticator
// code there, and it may only travel inside a FAST tunnel. So this file is
// three things:
//
//  * **The armor** (RFC 6113 section 5.4.1.1): an AP-REQ presenting a TGT the
//    client HOST got with its own keytab (`kinit -k`), its Authenticator
//    carrying a fresh SUBKEY, and the armor key
//      KRB-FX-CF2(subkey, armor ticket's session key,
//                 "subkeyarmor", "ticketarmor")
//    — which takes the subkey's enctype, so the subkey is made of the session
//    key's enctype (product iya-sts refuses an armor of an enctype it does not
//    use).
//  * **The armored request and its reply** (sections 5.4.2 to 5.4.4): the real
//    padata and a copy of the body in a KrbFastReq encrypted under the armor
//    key at key usage 51, a req-checksum over the OUTER KDC-REQ-BODY at usage
//    50, and a reply whose padata — and whose every error — comes back inside
//    a KrbFastResponse at usage 52. A ticket comes with a KrbFastFinished,
//    whose checksum over the ticket (usage 53) the client MUST verify, and a
//    strengthen-key: the reply is sealed under
//      KRB-FX-CF2(strengthen-key, reply key, "strengthenkey", "replykey").
//  * **OTP** (RFC 6560): the KDC's PA-OTP-CHALLENGE (four-pass), and the
//    client's PA-OTP-REQUEST with the code, the PIN and an encData holding
//    the challenge's nonce under the armor key at usage 45. The reply key of
//    an OTP exchange is the ARMOR key itself (section 3.6), strengthened.
//
// **RFC 6560's ASN.1 module is IMPLICIT TAGS and RFC 6113's is EXPLICIT**, so
// the OTP structures are the one place in Kerberos where `[0] OCTET STRING`
// is `80 len bytes` rather than `a0 len 04 len bytes`. A reader and a writer
// that both got this wrong agree with each other perfectly; tests/
// krb5_fast_otp.js asserts the bytes by hand and decodes them with iya-sts's
// own codec, which MIT's kinit holds to the RFC.
//
// **The keys never leave this module's callers.** Nothing here stores a key,
// a code or a PIN: the AS page keeps the armor keytab and the armor TGT in
// page memory, and the PIN (the password, on iya-sts) is encrypted into the
// KrbFastReq and goes nowhere else.
//
// Every function here is async where the crypto is, like krb5_crypto.js.
// ---------------------------------------------------------------------------

var prim = require("./krb5_primitives.js");
var asn1 = require("./krb5_asn1.js");
var msgs = require("./krb5_messages.js");
var kcrypto = require("./krb5_crypto.js");
var bunyan = require("bunyan");
// Why CONFIG_FILE gave no log level, kept until the logger below exists to
// report it (#322).
var logLevelProblem = null;
var log = bunyan.createLogger({
  name: "krb5_fast",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      // No CONFIG_FILE resolvable here — a node caller rather than a bundle.
      // The logger does not exist yet, so the error is kept for it.
      logLevelProblem = e;
      return "info";
    }
  })()
});
if (logLevelProblem) {
  log.debug("No log level from CONFIG_FILE, using info: " +
      ((logLevelProblem && logLevelProblem.message) || logLevelProblem));
}

var toBytes = prim.toBytes;
// FAST's, OTP's and AD-CAMMAC's numbers, over the shared tables rather than
// in them: tests/krb5_codec_sync.js holds krb5_crypto.js's KEY_USAGE and
// krb5_messages.js's PA_TYPE equal to iya-sts's copy of the codec, whose FAST
// lives in a module of its own just as this one does.
var KEY_USAGE = Object.freeze(Object.assign({}, kcrypto.KEY_USAGE, {
  PA_OTP_REQUEST: 45,                // PA-OTP-REQUEST encData, the armor key
  FAST_REQ_CHKSUM: 50,               // KrbFastArmoredReq req-checksum
  FAST_ENC: 51,                      // KrbFastArmoredReq enc-fast-req
  FAST_REP: 52,                      // KrbFastArmoredRep enc-fast-rep
  FAST_FINISHED: 53,                 // KrbFastFinished ticket-checksum
  ENC_CHALLENGE_CLIENT: 54,          // PA-ENCRYPTED-CHALLENGE, client's
  ENC_CHALLENGE_KDC: 55,             // PA-ENCRYPTED-CHALLENGE, the KDC's
  CAMMAC: 64                         // AD-CAMMAC verifier MACs (RFC 7751)
}));
var PA_TYPE = Object.freeze(Object.assign({}, msgs.PA_TYPE, {
  AUTHENTICATION_SET: 134,           // RFC 6113
  AUTH_SET_SELECTED: 135,
  OTP_CHALLENGE: 141,                // RFC 6560
  OTP_REQUEST: 142,
  OTP_PIN_CHANGE: 144,
  REQ_ENC_PA_REP: 149                // RFC 6806 section 11
}));
var USAGE = KEY_USAGE;
var PA = PA_TYPE;

// RFC 6113 section 5.4.1: the one armor type defined.
var ARMOR_AP_REQUEST = 1;

// FastOptions (RFC 6113 section 5.4.2). Bits 0 to 15 are CRITICAL: a KDC that
// does not implement one MUST refuse the request.
var FAST_OPTION = {
  RESERVED: 0,
  HIDE_CLIENT_NAMES: 1,
  KDC_FOLLOW_REFERRALS: 16
};

// OTPFlags (RFC 6560 section 4.1), numbered from the most significant bit as
// every KerberosFlags value is.
var OTP_FLAG = {
  RESERVED: 0,
  NEXT_OTP: 1,
  COMBINE: 2,
  COLLECT_PIN: 3,
  DO_NOT_COLLECT_PIN: 4,
  MUST_ENCRYPT_NONCE: 5,
  SEPARATE_PIN_REQUIRED: 6,
  CHECK_DIGIT: 7
};

var OTP_FLAG_NAMES = {
  0: "reserved",
  1: "nextOTP",
  2: "combine",
  3: "collect-pin",
  4: "do-not-collect-pin",
  5: "must-encrypt-nonce",
  6: "separate-pin-required",
  7: "check-digit"
};

var OTP_FORMAT_NAMES = {
  0: "decimal",
  1: "hexadecimal",
  2: "alphanumeric",
  3: "binary",
  4: "base64"
};

var FAST_OPTION_NAMES = {
  0: "reserved",
  1: "hide-client-names",
  16: "kdc-follow-referrals"
};

// The AD types an OTP-backed ticket carries (RFC 7751, RFC 8129).
var AD = {
  IF_RELEVANT: 1,
  CAMMAC: 96,
  AUTHENTICATION_INDICATOR: 97
};

function flagNames(bits, table) {
  log.debug("Entering flagNames().");
  log.debug("Leaving flagNames().");
  return (bits || []).map(function (b) {
    return table[b] || ("bit " + b);
  });
}

function find(list, type) {
  log.debug("Entering find(). " + type);
  var found = (list || []).filter(function (pa) {
    return pa.type === type;
  })[0] || null;
  log.debug("Leaving find().");
  return found;
}

function encPadataList(list) {
  log.debug("Entering encPadataList().");
  log.debug("Leaving encPadataList().");
  return asn1.encSequenceOf((list || []).map(msgs.encPaData));
}

function readPadataList(t) {
  log.debug("Entering readPadataList().");
  log.debug("Leaving readPadataList().");
  return asn1.decSequenceOf(t).map(msgs.readPaData);
}

// An EXPLICIT `[n]` wrapping one element (a CHOICE alternative): the element.
function explicit(bytes, n, what) {
  log.debug("Entering explicit(). " + what);
  var t = asn1.readTlv(toBytes(bytes), 0);
  if (t.tag !== asn1.contextTag(n)) {
    log.debug("Leaving explicit(). Wrong tag.");
    throw new Error("krb5-fast: " + what + " is not the [" + n + "] " +
        "alternative (tag 0x" + t.tag.toString(16) + ")");
  }
  var inner = asn1.readChildren(t.value);
  if (inner.length !== 1) {
    log.debug("Leaving explicit(). Not one element.");
    throw new Error("krb5-fast: " + what + " wraps " + inner.length +
        " elements, expected 1");
  }
  log.debug("Leaving explicit().");
  return inner[0];
}

function required(f, n, what) {
  log.debug("Entering required(). " + what + " [" + n + "]");
  if (!f[n]) {
    log.debug("Leaving required(). Missing.");
    throw new Error("krb5-fast: " + what + " has no field [" + n + "]");
  }
  log.debug("Leaving required().");
  return f[n];
}

// ---------------------------------------------------------------------------
// RFC 6113, EXPLICIT tags.
//
//   KrbFastArmor ::= SEQUENCE { armor-type [0] Int32,
//                               armor-value [1] OCTET STRING }
//   PA-FX-FAST-REQUEST ::= CHOICE { armored-data [0] KrbFastArmoredReq }
//   KrbFastArmoredReq ::= SEQUENCE { armor [0] KrbFastArmor OPTIONAL,
//                                    req-checksum [1] Checksum,
//                                    enc-fast-req [2] EncryptedData }
//   KrbFastReq ::= SEQUENCE { fast-options [0] FastOptions,
//                             padata [1] SEQUENCE OF PA-DATA,
//                             req-body [2] KDC-REQ-BODY }
//   PA-FX-FAST-REPLY ::= CHOICE { armored-data [0] KrbFastArmoredRep }
//   KrbFastArmoredRep ::= SEQUENCE { enc-fast-rep [0] EncryptedData }
//   KrbFastResponse ::= SEQUENCE { padata [0] SEQUENCE OF PA-DATA,
//                                  strengthen-key [1] EncryptionKey OPTIONAL,
//                                  finished [2] KrbFastFinished OPTIONAL,
//                                  nonce [3] UInt32 }
//   KrbFastFinished ::= SEQUENCE { timestamp [0] KerberosTime,
//                                  usec [1] Microseconds, crealm [2] Realm,
//                                  cname [3] PrincipalName,
//                                  ticket-checksum [4] Checksum }
// ---------------------------------------------------------------------------
function encArmor(armor) {
  log.debug("Entering encArmor().");
  log.debug("Leaving encArmor().");
  return asn1.encTaggedSequence([
    { tag: 0, value: asn1.encInteger(armor.type) },
    { tag: 1, value: asn1.encOctetString(armor.value) }
  ]);
}

function readArmor(t) {
  log.debug("Entering readArmor().");
  var f = asn1.readTaggedSequence(t.value);
  log.debug("Leaving readArmor().");
  return {
    type: asn1.decInteger(required(f, 0, "KrbFastArmor")),
    value: asn1.decOctetString(required(f, 1, "KrbFastArmor"))
  };
}

function encFastRequest(req) {
  log.debug("Entering encFastRequest().");
  log.debug("Leaving encFastRequest().");
  return asn1.encContext(0, asn1.encTaggedSequence([
    { tag: 0, value: req.armor ? encArmor(req.armor) : null },
    { tag: 1, value: msgs.encChecksum(req.reqChecksum) },
    { tag: 2, value: msgs.encEncryptedData(req.encFastReq) }
  ]));
}

function readFastRequest(bytes) {
  log.debug("Entering readFastRequest().");
  var seq = explicit(bytes, 0, "PA-FX-FAST-REQUEST");
  var f = asn1.readTaggedSequence(seq.value);
  log.debug("Leaving readFastRequest().");
  return {
    armor: f[0] ? readArmor(f[0]) : null,
    reqChecksum: msgs.readChecksum(required(f, 1, "KrbFastArmoredReq")),
    encFastReq: msgs.readEncryptedData(required(f, 2, "KrbFastArmoredReq"))
  };
}

// `reqBody` is either the KDC-REQ-BODY's DER (`{ raw }`) or a structure for
// encKdcReqBody(). The raw form is what a client uses: the inner body must be
// the outer one, byte for byte, and the req-checksum covers those bytes.
function encFastReq(req) {
  log.debug("Entering encFastReq().");
  log.debug("Leaving encFastReq().");
  return asn1.encTaggedSequence([
    { tag: 0, value: asn1.encFlags(req.fastOptions || []) },
    { tag: 1, value: encPadataList(req.padata || []) },
    {
      tag: 2,
      value: req.reqBody.raw ? toBytes(req.reqBody.raw) :
          msgs.encKdcReqBody(req.reqBody)
    }
  ]);
}

function readFastReq(bytes) {
  log.debug("Entering readFastReq().");
  var t = asn1.readTlv(toBytes(bytes), 0);
  var f = asn1.readTaggedSequence(t.value);
  log.debug("Leaving readFastReq().");
  return {
    fastOptions: asn1.bitsFromFlags(asn1.decFlags(required(f, 0,
        "KrbFastReq"))),
    padata: readPadataList(required(f, 1, "KrbFastReq")),
    reqBody: msgs.readKdcReqBody(required(f, 2, "KrbFastReq"))
  };
}

function encFastReply(encFastRep) {
  log.debug("Entering encFastReply().");
  log.debug("Leaving encFastReply().");
  return asn1.encContext(0, asn1.encTaggedSequence([
    { tag: 0, value: msgs.encEncryptedData(encFastRep) }
  ]));
}

function readFastReply(bytes) {
  log.debug("Entering readFastReply().");
  var seq = explicit(bytes, 0, "PA-FX-FAST-REPLY");
  var f = asn1.readTaggedSequence(seq.value);
  log.debug("Leaving readFastReply().");
  return msgs.readEncryptedData(required(f, 0, "KrbFastArmoredRep"));
}

function encFastFinished(fin) {
  log.debug("Entering encFastFinished().");
  log.debug("Leaving encFastFinished().");
  return asn1.encTaggedSequence([
    { tag: 0, value: asn1.encKerberosTime(fin.timestamp) },
    { tag: 1, value: asn1.encInteger(fin.usec || 0) },
    { tag: 2, value: asn1.encGeneralString(fin.crealm) },
    { tag: 3, value: msgs.encPrincipalName(fin.cname) },
    { tag: 4, value: msgs.encChecksum(fin.ticketChecksum) }
  ]);
}

function readFastFinished(t) {
  log.debug("Entering readFastFinished().");
  var f = asn1.readTaggedSequence(t.value);
  log.debug("Leaving readFastFinished().");
  return {
    timestamp: asn1.decKerberosTime(required(f, 0, "KrbFastFinished")),
    usec: asn1.decInteger(required(f, 1, "KrbFastFinished")),
    crealm: asn1.decGeneralString(required(f, 2, "KrbFastFinished")),
    cname: msgs.readPrincipalName(required(f, 3, "KrbFastFinished")),
    ticketChecksum: msgs.readChecksum(required(f, 4, "KrbFastFinished"))
  };
}

function encFastResponse(rep) {
  log.debug("Entering encFastResponse().");
  log.debug("Leaving encFastResponse().");
  return asn1.encTaggedSequence([
    { tag: 0, value: encPadataList(rep.padata || []) },
    {
      tag: 1,
      value: rep.strengthenKey ? msgs.encEncryptionKey(rep.strengthenKey) :
          null
    },
    { tag: 2, value: rep.finished ? encFastFinished(rep.finished) : null },
    { tag: 3, value: asn1.encInteger(rep.nonce) }
  ]);
}

function readFastResponse(bytes) {
  log.debug("Entering readFastResponse().");
  var t = asn1.readTlv(toBytes(bytes), 0);
  var f = asn1.readTaggedSequence(t.value);
  log.debug("Leaving readFastResponse().");
  return {
    padata: readPadataList(required(f, 0, "KrbFastResponse")),
    strengthenKey: f[1] ? msgs.readEncryptionKey(f[1]) : null,
    finished: f[2] ? readFastFinished(f[2]) : null,
    nonce: asn1.decInteger(required(f, 3, "KrbFastResponse"))
  };
}

// ---------------------------------------------------------------------------
// RFC 6560, IMPLICIT tags (its Appendix A says `DEFINITIONS IMPLICIT TAGS`).
// A context tag REPLACES the universal tag: the constructed bit is kept, the
// length is unchanged. implicit() retags an encoded TLV; asUniversal() reads
// one back as the type it replaced.
//
//   PA-OTP-CHALLENGE ::= SEQUENCE { nonce [0] OCTET STRING,
//     otp-service [1] UTF8String OPTIONAL,
//     otp-tokenInfo [2] SEQUENCE (SIZE(1..MAX)) OF OTP-TOKENINFO,
//     salt [3] KerberosString OPTIONAL, s2kparams [4] OCTET STRING OPTIONAL }
//   OTP-TOKENINFO ::= SEQUENCE { flags [0] OTPFlags,
//     otp-vendor [1] UTF8String OPTIONAL, otp-challenge [2] OCTET STRING
//     OPTIONAL, otp-length [3] Int32 OPTIONAL, otp-format [4] OTPFormat
//     OPTIONAL, otp-tokenID [5] OCTET STRING OPTIONAL, otp-algID [6] AnyURI
//     OPTIONAL, supportedHashAlg [7] ..., iterationCount [8] Int32 OPTIONAL }
//   PA-OTP-REQUEST ::= SEQUENCE { flags [0] OTPFlags,
//     nonce [1] OCTET STRING OPTIONAL, encData [2] EncryptedData,
//     hashAlg [3] ..., iterationCount [4] Int32 OPTIONAL,
//     otp-value [5] OCTET STRING OPTIONAL, otp-pin [6] UTF8String OPTIONAL,
//     otp-challenge [7] ..., otp-time [8] KerberosTime OPTIONAL,
//     otp-counter [9] ..., otp-format [10] ..., otp-tokenID [11] ...,
//     otp-algID [12] ..., otp-vendor [13] UTF8String OPTIONAL }
//   PA-OTP-ENC-REQUEST ::= SEQUENCE { nonce [0] OCTET STRING }
// ---------------------------------------------------------------------------
var UTF8_STRING = 0x0c;

function encUtf8(text) {
  log.debug("Entering encUtf8().");
  log.debug("Leaving encUtf8().");
  return asn1.tlv(UTF8_STRING, prim.utf8(text));
}

function utf8Of(bytes) {
  log.debug("Entering utf8Of().");
  var text;
  try {
    text = new TextDecoder("utf-8").decode(toBytes(bytes));
  } catch (e) {
    log.debug("Caught in utf8Of(): " + ((e && e.message) || e));
    text = asn1.decLatin1(toBytes(bytes));
  }
  log.debug("Leaving utf8Of().");
  return text;
}

function implicit(n, encoded) {
  log.debug("Entering implicit(). [" + n + "]");
  if (!encoded) {
    log.debug("Leaving implicit(). Absent.");
    return null;
  }
  var out = new Uint8Array(toBytes(encoded));
  out[0] = (out[0] & 0x20) ? (0xa0 | n) : (0x80 | n);
  log.debug("Leaving implicit().");
  return out;
}

function asUniversal(t, tag) {
  log.debug("Entering asUniversal().");
  var raw = new Uint8Array(t.raw);
  raw[0] = tag;
  log.debug("Leaving asUniversal().");
  return asn1.readTlv(raw, 0);
}

// The fields of an IMPLICITLY tagged SEQUENCE, by context tag number, each the
// field's own TLV (not unwrapped: there is nothing to unwrap).
function implicitFields(t, what) {
  log.debug("Entering implicitFields(). " + what);
  if (!t || t.tag !== asn1.TAG.SEQUENCE) {
    log.debug("Leaving implicitFields(). Not a SEQUENCE.");
    throw new Error("krb5-fast: " + what + " is not a SEQUENCE");
  }
  var map = {};
  asn1.readChildren(t.value).forEach(function (child) {
    if ((child.tag & 0xc0) !== 0x80) {
      throw new Error("krb5-fast: " + what + " has a field that is not " +
          "context-tagged (0x" + child.tag.toString(16) + ")");
    }
    map[child.tag & 0x1f] = child;
  });
  log.debug("Leaving implicitFields().");
  return map;
}

function present(list) {
  log.debug("Entering present().");
  log.debug("Leaving present().");
  return list.filter(function (x) {
    return x !== null && x !== undefined;
  });
}

function encTokenInfo(ti) {
  log.debug("Entering encTokenInfo().");
  log.debug("Leaving encTokenInfo().");
  return asn1.encSequence(present([
    implicit(0, asn1.encFlags(ti.flags || [])),
    ti.vendor ? implicit(1, encUtf8(ti.vendor)) : null,
    ti.challenge ? implicit(2, asn1.encOctetString(ti.challenge)) : null,
    (ti.length === undefined || ti.length === null) ? null :
        implicit(3, asn1.encInteger(ti.length)),
    (ti.format === undefined || ti.format === null) ? null :
        implicit(4, asn1.encInteger(ti.format)),
    ti.tokenId ? implicit(5, asn1.encOctetString(ti.tokenId)) : null,
    ti.algId ? implicit(6, encUtf8(ti.algId)) : null
  ]));
}

function readTokenInfo(t) {
  log.debug("Entering readTokenInfo().");
  var f = implicitFields(t, "OTP-TOKENINFO");
  var flags = asUniversal(required(f, 0, "OTP-TOKENINFO"),
      asn1.TAG.BIT_STRING);
  log.debug("Leaving readTokenInfo().");
  return {
    flags: asn1.bitsFromFlags(asn1.decFlags(flags)),
    vendor: f[1] ? utf8Of(f[1].value) : null,
    challenge: f[2] ? f[2].value : null,
    length: f[3] ? asn1.decInteger(asUniversal(f[3], asn1.TAG.INTEGER)) :
        null,
    format: f[4] ? asn1.decInteger(asUniversal(f[4], asn1.TAG.INTEGER)) :
        null,
    tokenId: f[5] ? f[5].value : null,
    algId: f[6] ? utf8Of(f[6].value) : null,
    hashing: !!(f[7] || f[8])
  };
}

function encOtpChallenge(chl) {
  log.debug("Entering encOtpChallenge().");
  log.debug("Leaving encOtpChallenge().");
  return asn1.encSequence(present([
    implicit(0, asn1.encOctetString(chl.nonce)),
    chl.service ? implicit(1, encUtf8(chl.service)) : null,
    implicit(2, asn1.encSequenceOf((chl.tokenInfo || []).map(encTokenInfo))),
    chl.salt ? implicit(3, asn1.encGeneralString(chl.salt)) : null,
    chl.s2kparams ? implicit(4, asn1.encOctetString(chl.s2kparams)) : null
  ]));
}

function readOtpChallenge(bytes) {
  log.debug("Entering readOtpChallenge().");
  var f = implicitFields(asn1.readTlv(toBytes(bytes), 0), "PA-OTP-CHALLENGE");
  var nonce = required(f, 0, "PA-OTP-CHALLENGE");
  var tokens = required(f, 2, "PA-OTP-CHALLENGE");
  log.debug("Leaving readOtpChallenge().");
  return {
    nonce: nonce.value,
    service: f[1] ? utf8Of(f[1].value) : null,
    tokenInfo: asn1.readChildren(tokens.value).map(readTokenInfo),
    salt: f[3] ? asn1.decLatin1(f[3].value) : null,
    s2kparams: f[4] ? f[4].value : null
  };
}

function encOtpRequest(req) {
  log.debug("Entering encOtpRequest().");
  log.debug("Leaving encOtpRequest().");
  return asn1.encSequence(present([
    implicit(0, asn1.encFlags(req.flags || [])),
    req.nonce ? implicit(1, asn1.encOctetString(req.nonce)) : null,
    implicit(2, msgs.encEncryptedData(req.encData)),
    (req.value === undefined || req.value === null) ? null :
        implicit(5, asn1.encOctetString(prim.utf8(String(req.value)))),
    (req.pin === undefined || req.pin === null) ? null :
        implicit(6, encUtf8(req.pin)),
    req.time ? implicit(8, asn1.encKerberosTime(req.time)) : null,
    req.vendor ? implicit(13, encUtf8(req.vendor)) : null
  ]));
}

function readOtpRequest(bytes) {
  log.debug("Entering readOtpRequest().");
  var f = implicitFields(asn1.readTlv(toBytes(bytes), 0), "PA-OTP-REQUEST");
  var flags = asUniversal(required(f, 0, "PA-OTP-REQUEST"),
      asn1.TAG.BIT_STRING);
  var encData = asUniversal(required(f, 2, "PA-OTP-REQUEST"),
      asn1.TAG.SEQUENCE);
  log.debug("Leaving readOtpRequest().");
  return {
    flags: asn1.bitsFromFlags(asn1.decFlags(flags)),
    nonce: f[1] ? f[1].value : null,
    encData: msgs.readEncryptedData(encData),
    hashing: !!f[3],
    iterationCount: f[4] ? asn1.decInteger(asUniversal(f[4],
        asn1.TAG.INTEGER)) : null,
    value: f[5] ? asn1.decLatin1(f[5].value) : null,
    pin: f[6] ? utf8Of(f[6].value) : null,
    time: f[8] ? asn1.decKerberosTime(asUniversal(f[8],
        asn1.TAG.GENERALIZED_TIME)) : null,
    vendor: f[13] ? utf8Of(f[13].value) : null
  };
}

function encOtpEncRequest(nonce) {
  log.debug("Entering encOtpEncRequest().");
  log.debug("Leaving encOtpEncRequest().");
  return asn1.encSequence([implicit(0, asn1.encOctetString(nonce))]);
}

// What a PA-OTP-REQUEST's encData opened to: a PA-OTP-ENC-REQUEST (four-pass,
// `{ nonce }`) or a PA-ENC-TS-ENC (two-pass, `{ timestamp }`) — told apart by
// field [0]'s tag: RFC 6560's implicit `80` against RFC 4120's explicit `a0`.
function readOtpEncData(bytes) {
  log.debug("Entering readOtpEncData().");
  var t = asn1.readTlv(toBytes(bytes), 0);
  var first = asn1.readChildren(t.value)[0];
  if (first && first.tag === asn1.contextTag(0)) {
    log.debug("Leaving readOtpEncData(). A timestamp.");
    return { timestamp: msgs.readPaEncTsEnc(bytes).patimestamp };
  }
  if (!first || first.tag !== 0x80) {
    log.debug("Leaving readOtpEncData(). Neither.");
    throw new Error("krb5-fast: the encData is neither a PA-OTP-ENC-REQUEST " +
        "nor a PA-ENC-TS-ENC");
  }
  log.debug("Leaving readOtpEncData(). A nonce.");
  return { nonce: first.value };
}

// ---------------------------------------------------------------------------
// RFC 7751 and RFC 8129, EXPLICIT tags.
//
//   AD-CAMMAC ::= SEQUENCE { elements [0] AuthorizationData,
//     kdc-verifier [1] Verifier-MAC OPTIONAL,
//     svc-verifier [2] Verifier-MAC OPTIONAL, other-verifiers [3] ... }
//   Verifier-MAC ::= SEQUENCE { identifier [0] PrincipalName OPTIONAL,
//     kvno [1] UInt32 OPTIONAL, enctype [2] Int32 OPTIONAL,
//     mac [3] Checksum }
//   AD-AUTHENTICATION-INDICATOR ::= SEQUENCE OF UTF8String
//
// Every verifier's MAC covers the DER of `elements` as it stands, so those
// bytes are kept (`elementsBytes`).
// ---------------------------------------------------------------------------
function encVerifierMac(v) {
  log.debug("Entering encVerifierMac().");
  log.debug("Leaving encVerifierMac().");
  return asn1.encTaggedSequence([
    { tag: 0, value: v.identifier ? msgs.encPrincipalName(v.identifier) :
        null },
    {
      tag: 1,
      value: (v.kvno === undefined || v.kvno === null) ? null :
          asn1.encInteger(v.kvno)
    },
    {
      tag: 2,
      value: (v.enctype === undefined || v.enctype === null) ? null :
          asn1.encInteger(v.enctype)
    },
    { tag: 3, value: msgs.encChecksum(v.mac) }
  ]);
}

function readVerifierMac(t) {
  log.debug("Entering readVerifierMac().");
  var f = asn1.readTaggedSequence(t.value);
  log.debug("Leaving readVerifierMac().");
  return {
    identifier: f[0] ? msgs.readPrincipalName(f[0]) : null,
    kvno: f[1] ? asn1.decInteger(f[1]) : null,
    enctype: f[2] ? asn1.decInteger(f[2]) : null,
    mac: msgs.readChecksum(required(f, 3, "Verifier-MAC"))
  };
}

function encCammac(c) {
  log.debug("Entering encCammac().");
  log.debug("Leaving encCammac().");
  return asn1.encTaggedSequence([
    { tag: 0, value: c.elementsBytes },
    { tag: 1, value: c.kdcVerifier ? encVerifierMac(c.kdcVerifier) : null },
    { tag: 2, value: c.svcVerifier ? encVerifierMac(c.svcVerifier) : null }
  ]);
}

function readCammac(bytes) {
  log.debug("Entering readCammac().");
  var t = asn1.readTlv(toBytes(bytes), 0);
  var f = asn1.readTaggedSequence(t.value);
  var elements = required(f, 0, "AD-CAMMAC");
  log.debug("Leaving readCammac().");
  return {
    elementsBytes: elements.raw,
    elements: msgs.readAuthorizationData(elements),
    kdcVerifier: f[1] ? readVerifierMac(f[1]) : null,
    svcVerifier: f[2] ? readVerifierMac(f[2]) : null
  };
}

function encIndicators(list) {
  log.debug("Entering encIndicators().");
  log.debug("Leaving encIndicators().");
  return asn1.encSequenceOf((list || []).map(encUtf8));
}

function readIndicators(bytes) {
  log.debug("Entering readIndicators().");
  var t = asn1.readTlv(toBytes(bytes), 0);
  log.debug("Leaving readIndicators().");
  return asn1.decSequenceOf(t).map(function (s) {
    if (s.tag !== UTF8_STRING) {
      throw new Error("krb5-fast: an authentication indicator is not a " +
          "UTF8String (tag 0x" + s.tag.toString(16) + ")");
    }
    return utf8Of(s.value);
  });
}

// Every AD-CAMMAC in a ticket's authorization-data, however it is nested in
// AD-IF-RELEVANT (RFC 7751 section 5 asks for exactly that, so a service that
// knows neither ignores it), each with the indicators inside it. A bounded
// walk over foreign bytes, like krb5_pac.js's findPacs().
function findCammacs(authorizationData) {
  log.debug("Entering findCammacs().");
  var found = [];
  var seen = 0;
  function walk(entries, path, depth) {
    log.debug("Entering walk().");
    if (!entries || depth > 4) {
      log.debug("Leaving walk().");
      return;
    }
    entries.forEach(function (ad) {
      if (++seen > 64) {
        return;
      }
      var here = path.concat([ad.type]);
      if (ad.type === AD.CAMMAC) {
        try {
          var cammac = readCammac(ad.data);
          var indicators = [];
          cammac.elements.forEach(function (el) {
            if (el.type === AD.AUTHENTICATION_INDICATOR) {
              indicators = indicators.concat(readIndicators(el.data));
            }
          });
          found.push({ path: here, cammac: cammac, indicators: indicators });
        } catch (e) {
          log.debug("Caught in walk(): " + ((e && e.message) || e));
          found.push({ path: here, error: e.message, indicators: [] });
        }
        return;
      }
      if (ad.type === AD.IF_RELEVANT) {
        try {
          walk(msgs.readAuthorizationData(asn1.readTlv(toBytes(ad.data), 0)),
              here, depth + 1);
        } catch (e) {
          log.debug("Caught in walk(): " + ((e && e.message) || e));
        }
      }
    });
    log.debug("Leaving walk().");
  }
  walk(authorizationData, [], 0);
  log.debug("Leaving findCammacs(). " + found.length);
  return found;
}

// ---------------------------------------------------------------------------
// THE CLIENT.
// ---------------------------------------------------------------------------

// The armor: an AP-REQ presenting `tgt` (readKeytabAsRep()'s shape — ticket,
// sessionKey, etype, client, realm) with a fresh subkey, and the armor key.
// No checksum in the Authenticator: RFC 6113 asks for none, and the armor is
// bound to the request by the req-checksum instead.
async function buildArmor(options) {
  log.debug("Entering buildArmor().");
  var opts = options || {};
  var tgt = opts.tgt;
  if (!tgt || !tgt.ticket || !tgt.sessionKey) {
    log.debug("Leaving buildArmor(). No TGT.");
    throw new Error("krb5-fast: the armor needs a TGT and its session key " +
        "(kinit -k with a host or service keytab)");
  }
  var profile = kcrypto.etypeById(tgt.etype);
  var requested = opts.now || new Date();
  var ctime = new Date(Math.floor(requested.getTime() / 1000) * 1000);
  var cusec = (requested.getMilliseconds() * 1000) % 1000000;
  var subkey = opts.subkey || {
    etype: tgt.etype,
    key: kcrypto.randomBytes(profile.keyBytes)
  };
  var authenticator = msgs.encAuthenticator({
    crealm: tgt.realm,
    cname: tgt.client,
    cusec: cusec,
    ctime: ctime,
    subkey: subkey
  });
  var apReq = msgs.encApReq({
    apOptions: [],
    ticket: tgt.ticket,
    authenticator: {
      etype: tgt.etype,
      // Key usage 11, under the armor TGT's session key.
      cipher: await profile.encrypt(tgt.sessionKey, USAGE.AP_REQ_AUTH,
          authenticator)
    }
  });
  var armorKey = await kcrypto.krbFxCf2(subkey,
      { etype: tgt.etype, key: tgt.sessionKey }, "subkeyarmor",
      "ticketarmor");
  log.debug("Leaving buildArmor(). " + kcrypto.etypeName(armorKey.etype));
  return {
    apReq: apReq,
    subkey: subkey,
    armorKey: armorKey,
    sessionKey: { etype: tgt.etype, key: tgt.sessionKey },
    ctime: ctime,
    cusec: cusec
  };
}

// An armored AS-REQ. `reqBody` is a KDC-REQ-BODY structure (encKdcReqBody()'s
// input); `padata` is the REAL padata, which travels only inside; `armor` is
// buildArmor()'s answer. The outer request carries PA-FX-FAST alone and the
// same body: RFC 6113 lets a client put anything there, and the KDC uses the
// inner one, but MIT and iya-sts both expect the two to agree.
async function buildArmoredAsReq(options) {
  log.debug("Entering buildArmoredAsReq().");
  var opts = options || {};
  var armor = opts.armor;
  if (!armor || !armor.armorKey) {
    log.debug("Leaving buildArmoredAsReq(). No armor.");
    throw new Error("krb5-fast: an armored request needs buildArmor() first");
  }
  var profile = kcrypto.etypeById(armor.armorKey.etype);
  var raw = msgs.encKdcReqBody(opts.reqBody);
  var fastReq = encFastReq({
    fastOptions: opts.fastOptions || [],
    padata: opts.padata || [],
    reqBody: { raw: raw }
  });
  var checksum = await profile.checksum(armor.armorKey.key,
      USAGE.FAST_REQ_CHKSUM, raw);
  var pa = encFastRequest({
    armor: { type: ARMOR_AP_REQUEST, value: armor.apReq },
    reqChecksum: { type: profile.checksumType, checksum: checksum },
    encFastReq: {
      etype: armor.armorKey.etype,
      cipher: await profile.encrypt(armor.armorKey.key, USAGE.FAST_ENC,
          fastReq)
    }
  });
  var request = msgs.encKdcReq({
    msgType: msgs.MSG_TYPE.AS_REQ,
    padata: [{ type: PA.FX_FAST, value: pa }].concat(opts.outerPadata || []),
    reqBody: { raw: raw }
  });
  log.debug("Leaving buildArmoredAsReq(). bytes=" + request.length);
  return {
    request: request,
    fastReq: fastReq,
    reqBodyRaw: raw,
    nonce: opts.reqBody.nonce
  };
}

// Open the KrbFastResponse inside a PA-FX-FAST, under the armor key at usage
// 52. Answers null when there is no PA-FX-FAST to open.
async function openFastResponse(padata, armorKey) {
  log.debug("Entering openFastResponse().");
  var fx = find(padata, PA.FX_FAST);
  if (!fx || !toBytes(fx.value).length) {
    log.debug("Leaving openFastResponse(). No PA-FX-FAST.");
    return null;
  }
  var sealed = readFastReply(fx.value);
  var plain = await kcrypto.etypeById(sealed.etype).decrypt(armorKey.key,
      USAGE.FAST_REP, sealed.cipher);
  log.debug("Leaving openFastResponse().");
  return readFastResponse(plain);
}

// The KDC's answer to an armored AS-REQ, opened.
//
//   { kind: "KRB-ERROR", armored: true, outer, error (the PA-FX-ERROR),
//     response, padata (the methods), nonceOk }
//   { kind: "KRB-ERROR", armored: false, outer, error } — the armor itself was
//     refused, so there was no key to seal the error under
//   { kind: "AS-REP", rep, response, finishedOk, nonceOk }
//
// RFC 6113 section 5.4.3: the client MUST check the KrbFastFinished's
// ticket-checksum and use ITS cname and crealm. finishedOk is that check; a
// caller that stores a ticket without it has done FAST without its point.
async function openArmoredReply(replyBytes, armorKey, nonce) {
  log.debug("Entering openArmoredReply().");
  var response = msgs.readKdcResponse(replyBytes);
  if (response.kind === "KRB-ERROR") {
    var outer = response.error;
    var opened = await openFastResponse(outer.eDataPaData, armorKey);
    if (!opened) {
      log.debug("Leaving openArmoredReply(). An unarmored error.");
      return { kind: "KRB-ERROR", armored: false, outer: outer, error: outer };
    }
    var fxError = find(opened.padata, PA.FX_ERROR);
    var inner = fxError ? msgs.readKrbError(fxError.value) : outer;
    log.debug("Leaving openArmoredReply(). An armored " +
        inner.error.name + ".");
    return {
      kind: "KRB-ERROR",
      armored: true,
      outer: outer,
      error: inner,
      response: opened,
      padata: opened.padata.filter(function (pa) {
        return pa.type !== PA.FX_ERROR;
      }),
      nonceOk: nonce === undefined || opened.nonce === nonce
    };
  }
  if (response.kind !== "AS-REP") {
    log.debug("Leaving openArmoredReply(). " + response.kind);
    throw new Error("krb5-fast: expected an AS-REP or a KRB-ERROR, the KDC " +
        "answered " + response.kind);
  }
  var rep = response.rep;
  var fast = await openFastResponse(rep.padata, armorKey);
  var finishedOk = false;
  if (fast && fast.finished) {
    var profile = kcrypto.etypeById(armorKey.etype);
    finishedOk = fast.finished.ticketChecksum.type === profile.checksumType &&
        await profile.verifyChecksum(armorKey.key, USAGE.FAST_FINISHED,
            msgs.encTicket(rep.ticket), fast.finished.ticketChecksum.checksum);
  }
  log.debug("Leaving openArmoredReply(). AS-REP, finished " + finishedOk);
  return {
    kind: "AS-REP",
    rep: rep,
    response: fast,
    finishedOk: finishedOk,
    nonceOk: !!fast && (nonce === undefined || fast.nonce === nonce)
  };
}

// The key an armored AS-REP's enc-part is sealed under: the reply key,
// strengthened when the KDC sent a strengthen-key (iya-sts always does).
async function strengthenedReplyKey(replyKey, response) {
  log.debug("Entering strengthenedReplyKey().");
  if (!response || !response.strengthenKey) {
    log.debug("Leaving strengthenedReplyKey(). Not strengthened.");
    return replyKey;
  }
  var key = await kcrypto.krbFxCf2({
    etype: response.strengthenKey.etype,
    key: response.strengthenKey.key
  }, replyKey, "strengthenkey", "replykey");
  log.debug("Leaving strengthenedReplyKey().");
  return key;
}

// A PA-OTP-REQUEST answering `challenge` (readOtpChallenge()'s answer): the
// code as otp-value, the PIN as otp-pin, and the challenge's nonce in a
// PA-OTP-ENC-REQUEST under the armor key at usage 45 — which is what binds
// the code to THIS armored exchange (RFC 6560 section 3.4). No hashing, no
// otp-time: the KDC that offered the challenge asked for neither.
async function buildOtpRequest(options) {
  log.debug("Entering buildOtpRequest().");
  var opts = options || {};
  if (!opts.armorKey) {
    log.debug("Leaving buildOtpRequest(). No armor key.");
    throw new Error("krb5-fast: a PA-OTP-REQUEST is sealed under the armor " +
        "key, and there is none");
  }
  if (!opts.challenge || !opts.challenge.nonce) {
    log.debug("Leaving buildOtpRequest(). No challenge.");
    throw new Error("krb5-fast: a four-pass PA-OTP-REQUEST answers a " +
        "PA-OTP-CHALLENGE, and there is none");
  }
  var profile = kcrypto.etypeById(opts.armorKey.etype);
  var encData = {
    etype: opts.armorKey.etype,
    cipher: await profile.encrypt(opts.armorKey.key, USAGE.PA_OTP_REQUEST,
        encOtpEncRequest(opts.challenge.nonce))
  };
  var value = encOtpRequest({
    flags: opts.flags || [],
    encData: encData,
    value: opts.code,
    pin: (opts.pin === undefined || opts.pin === "") ? null : opts.pin
  });
  log.debug("Leaving buildOtpRequest().");
  return { type: PA.OTP_REQUEST, value: value };
}

// One armored AS exchange: build, send through `send(bytes) -> reply bytes`,
// open. The caller chooses the padata — none to ask what the KDC offers, a
// PA-OTP-REQUEST and the cookie to answer it.
async function armoredAsExchange(options) {
  log.debug("Entering armoredAsExchange().");
  var opts = options || {};
  if (typeof opts.send !== "function") {
    log.debug("Leaving armoredAsExchange(). No transport.");
    throw new Error("krb5-fast: armoredAsExchange needs a send(bytes) " +
        "transport");
  }
  var built = await buildArmoredAsReq(opts);
  var reply = await opts.send(built.request);
  var opened = await openArmoredReply(reply, opts.armor.armorKey,
      built.nonce);
  log.debug("Leaving armoredAsExchange(). " + opened.kind);
  return { request: built.request, reply: reply, opened: opened,
    nonce: built.nonce };
}

// What an armored refusal offers the client to try next: the OTP challenge,
// the cookie to echo, the salts, and whether an encrypted challenge is on
// offer. All of it came out of the KrbFastResponse.
function offersOf(opened) {
  log.debug("Entering offersOf().");
  var padata = (opened && opened.padata) || [];
  var challengePa = find(padata, PA.OTP_CHALLENGE);
  var info2 = find(padata, msgs.PA_TYPE.ETYPE_INFO2);
  log.debug("Leaving offersOf().");
  return {
    challenge: challengePa ? readOtpChallenge(challengePa.value) : null,
    cookie: find(padata, PA.FX_COOKIE),
    etypeInfo: info2 ? msgs.readEtypeInfo2(info2.value) : [],
    encryptedChallenge: !!find(padata, PA.ENCRYPTED_CHALLENGE)
  };
}

// An armored AS-REP's enc-part, opened, with every check RFC 6113 asks of a
// client: the KrbFastFinished's ticket checksum, the KrbFastResponse's nonce,
// and the enc-part's nonce. `replyKey` is the key the pre-authentication
// method made the reply key — the ARMOR key for OTP (RFC 6560 section 3.6),
// the long-term key for an encrypted timestamp — and the strengthen-key is
// applied here. Throws on any failed check, naming it: a client that stores
// a ticket from an armored reply that fails one has done FAST without its
// point.
async function openArmoredAsRep(opened, replyKey, nonce) {
  log.debug("Entering openArmoredAsRep().");
  if (!opened || opened.kind !== "AS-REP") {
    log.debug("Leaving openArmoredAsRep(). Not an AS-REP.");
    throw new Error("krb5-fast: there is no AS-REP to open");
  }
  if (!opened.response) {
    log.debug("Leaving openArmoredAsRep(). Unarmored.");
    throw new Error("krb5-fast: the AS-REP carries no PA-FX-FAST, so the " +
        "KDC did not answer inside the armor");
  }
  if (!opened.finishedOk) {
    log.debug("Leaving openArmoredAsRep(). Finished.");
    throw new Error("krb5-fast: the KrbFastFinished ticket-checksum does " +
        "not verify under the armor key at key usage 53");
  }
  if (!opened.nonceOk) {
    log.debug("Leaving openArmoredAsRep(). FAST nonce.");
    throw new Error("krb5-fast: the KrbFastResponse nonce is not the " +
        "request's");
  }
  var key = await strengthenedReplyKey(replyKey, opened.response);
  var profile = kcrypto.etypeById(opened.rep.encPart.etype);
  if (key.etype !== opened.rep.encPart.etype) {
    log.debug("Leaving openArmoredAsRep(). Etype.");
    throw new Error("krb5-fast: the reply is sealed under " +
        kcrypto.etypeName(opened.rep.encPart.etype) + " and the reply key " +
        "is " + kcrypto.etypeName(key.etype));
  }
  var part = msgs.readEncKdcRepPart(await profile.decrypt(key.key,
      USAGE.AS_REP_ENCPART, opened.rep.encPart.cipher));
  if (nonce !== undefined && part.nonce !== nonce) {
    log.debug("Leaving openArmoredAsRep(). Nonce.");
    throw new Error("krb5-fast: the enc-part nonce " + part.nonce +
        " is not the request's " + nonce);
  }
  log.debug("Leaving openArmoredAsRep().");
  return { replyKey: key, part: part };
}

module.exports = {
  KEY_USAGE: KEY_USAGE,
  PA_TYPE: PA_TYPE,
  ARMOR_AP_REQUEST: ARMOR_AP_REQUEST,
  FAST_OPTION: FAST_OPTION,
  FAST_OPTION_NAMES: FAST_OPTION_NAMES,
  OTP_FLAG: OTP_FLAG,
  OTP_FLAG_NAMES: OTP_FLAG_NAMES,
  OTP_FORMAT_NAMES: OTP_FORMAT_NAMES,
  AD: AD,
  flagNames: flagNames,
  find: find,
  // RFC 6113
  encArmor: encArmor,
  readArmor: readArmor,
  encFastRequest: encFastRequest,
  readFastRequest: readFastRequest,
  encFastReq: encFastReq,
  readFastReq: readFastReq,
  encFastReply: encFastReply,
  readFastReply: readFastReply,
  encFastResponse: encFastResponse,
  readFastResponse: readFastResponse,
  encFastFinished: encFastFinished,
  readFastFinished: readFastFinished,
  // RFC 6560
  encOtpChallenge: encOtpChallenge,
  readOtpChallenge: readOtpChallenge,
  encTokenInfo: encTokenInfo,
  readTokenInfo: readTokenInfo,
  encOtpRequest: encOtpRequest,
  readOtpRequest: readOtpRequest,
  encOtpEncRequest: encOtpEncRequest,
  readOtpEncData: readOtpEncData,
  // RFC 7751, RFC 8129
  encVerifierMac: encVerifierMac,
  readVerifierMac: readVerifierMac,
  encCammac: encCammac,
  readCammac: readCammac,
  encIndicators: encIndicators,
  readIndicators: readIndicators,
  findCammacs: findCammacs,
  // the client
  buildArmor: buildArmor,
  buildArmoredAsReq: buildArmoredAsReq,
  openFastResponse: openFastResponse,
  openArmoredReply: openArmoredReply,
  strengthenedReplyKey: strengthenedReplyKey,
  buildOtpRequest: buildOtpRequest,
  armoredAsExchange: armoredAsExchange,
  offersOf: offersOf,
  openArmoredAsRep: openArmoredAsRep
};
