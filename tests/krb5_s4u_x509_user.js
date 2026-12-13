// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// File: krb5_s4u_x509_user.js
//
// ---------------------------------------------------------------------------
// PA-S4U-X509-USER ([MS-SFU] 2.2.2) on the delegation page's S4U2Self, with
// no browser.
//
// WHY IT EXISTS. PA-FOR-USER's checksum is HMAC-MD5 whatever the key
// ([MS-SFU] 2.2.1), and a product-mode iya-sts refuses it: "KDC_ERR_POLICY
// (12) — S4U2Self is checksummed with HMAC-MD5, which this realm does not use
// unless crypto.allowLegacyHashes is on." PA-S4U-X509-USER names the same
// user under the key's OWN checksum, at key usage 26 over the DER of the
// S4UUserID, and binds it to the request with the body's nonce. A KDC that
// receives both uses it and ignores PA-FOR-USER ([MS-SFU] 3.2.5.1.2), which
// is what iya-sts's resolveS4u() does.
//
//  A. MIT krb5's own encoders and checksum, as the independent party: the
//     S4UUserID and PA-S4U-X509-USER DER from libkrb5 1.19.2's
//     encode_krb5_s4u_userid() and encode_krb5_pa_s4u_x509_user(), and the
//     checksums from krb5_c_make_checksum(), for etypes 17, 18, 19, 20 and 23
//     at key usages 26 and 27 — called through ctypes with the fixed keys
//     below. This file reproduces every byte.
//  B. buildS4u2SelfReq() with each `nameWith`: which padata goes out, the
//     nonce in the S4UUserID equal to the body's and below 2^31, and the
//     checksum under the TGT's session key.
//  C. The describer: `s4u-x509-user` and `s4u-x509-user-reply` sections with
//     stable fields, the checksum verified (and NOT verified under another
//     key, which is a finding), the nonce compared with the body's; and
//     checkS4uX509UserReply() on a good, a tampered and an absent answer.
//  D. iya-sts's own codec (kerberos/krb5_delegation.js) reads what this
//     builds and verifies its checksum, and answers with a reply this side
//     verifies at key usage 27.
//  E. S4U2Self against iya-sts's KDC in process. As it ships to the tests
//     (development mode) all three choices are answered; with its
//     allowsLegacyHashes() returning false, as in product mode, PA-FOR-USER
//     alone is refused KDC_ERR_POLICY and PA-S4U-X509-USER — alone or beside
//     PA-FOR-USER — still gets the ticket, and the reply's PA-S4U-X509-USER
//     verifies.
//
// Mutation-tested: the request's key usage 26 changed to 17 (A3 red), the
// options field written when empty (A1 red), the nonce given its top bit
// (B3 red), the reply's usage fixed at 26 (C6 red), PA-FOR-USER kept for
// "x509" (B2 red).
// ---------------------------------------------------------------------------
const assert = require("assert");
const path = require("path");
const { Command, Option } = require("commander");
const paths = require("./module_paths.js");
var appconfig = require(process.env.CONFIG_FILE);
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "krb5_s4u_x509_user",
    level: appconfig.LOG_LEVEL || "info" });
log.info("Log initialized. logLevel=" + log.level());
function shared(name) {
  return paths.requireSharedModule(
    [__dirname + "/../common/krb5/" + name, __dirname + "/" + name], name);
}
function apiModule(name) {
  return paths.requireSharedModule(
    [path.join(__dirname, "..", "api", name), path.join(__dirname, name)],
    name);
}
var prim = shared("krb5_primitives.js");
var msgs = shared("krb5_messages.js");
var kcrypto = shared("krb5_crypto.js");
var describe = shared("krb5_describe.js");
var client = shared("krb5_client.js");

const REALM = "EXAMPLE.COM";
const hex = (b) => prim.toHex(b);
const bytes = (h) => prim.fromHex(h);

function allSections(doc) {
  log.debug("Entering allSections().");
  const out = [];
  (function walk(sections) {
    (sections || []).forEach(function (s) {
      out.push(s);
      walk(s.sections);
    });
  })(doc.sections);
  log.debug("Leaving allSections().");
  return out;
}

function section(doc, hook) {
  log.debug("Entering section(). " + hook);
  const found = allSections(doc).filter(function (s) {
    return s.hook === hook;
  })[0] || null;
  log.debug("Leaving section().");
  return found;
}

function field(sec, name) {
  log.debug("Entering field(). " + name);
  const found = (sec.rows || []).filter(function (r) {
    return r.field === name;
  })[0] || null;
  log.debug("Leaving field().");
  return found;
}

// ---------------------------------------------------------------------------
// A. MIT krb5 1.19.2's bytes.
// ---------------------------------------------------------------------------
// The keys MIT was handed: bytes 0x00.. for 17 and 18, 0x40.. for 19, 0x60..
// for 20 and 0x10.. for 23, each as long as the etype's key.
const MIT_KEYS = {
  17: "000102030405060708090a0b0c0d0e0f",
  18: "000102030405060708090a0b0c0d0e0f" +
      "101112131415161718191a1b1c1d1e1f",
  19: "404142434445464748494a4b4c4d4e4f",
  20: "606162636465666768696a6b6c6d6e6f" +
      "707172737475767778797a7b7c7d7e7f",
  23: "101112131415161718191a1b1c1d1e1f"
};
// S4UUserID { nonce 0x12345678, cname bob (NT-PRINCIPAL), crealm
// EXAMPLE.COM }, without and with options = use-reply-key-usage (0x20000000).
// MIT OMITS the options field when no option is set.
const MIT_USER_ID = {
  0: "3029a006020412345678a110300ea003020101a10730051b03626f62a20d1b0b4558414d504c452e434f4d",
  1: "3032a006020412345678a110300ea003020101a10730051b03626f62a20d1b0b4558414d504c452e434f4da40703050020000000"
};
// [etype, key usage, options set?, checksum]
const MIT_CHECKSUMS = [
  [17, 26, 1, "52a628cd9960121da130ed50"],
  [17, 27, 1, "fefcdf4a2e5b1f29c519f809"],
  [17, 26, 0, "2ee339d5b7fb82f430ef0598"],
  [18, 26, 1, "9dcb08e079184a109ab2f49f"],
  [18, 27, 1, "4693c7458db5eae69ec6e24e"],
  [18, 26, 0, "33c5ee667f197da94160c040"],
  [19, 26, 1, "20d6f69a31b1da99bdaaf9292b622389"],
  [19, 27, 1, "ffa31372ab38a514ad522f95aa4852bf"],
  [19, 26, 0, "c4e2c6a27599f494aca06b83f02150cd"],
  [20, 26, 1, "8250d682cc9415adeecf1c82301c8f6e27b6aaa8f222bf31"],
  [20, 27, 1, "d06cfa594e3f5cd0dfe3510e3d437dfac0c4bc8b1111121c"],
  [20, 26, 0, "3055d2a2df562232f47f7a7f9c18e8224040c039dee4a8ee"],
  [23, 26, 1, "8110de74de998c010914599a73ff790d"],
  [23, 27, 1, "0e0cd283345ab44b8394b28b651e5927"],
  [23, 26, 0, "112af04ae7f0bb657b7479ff23b66cae"]
];
// Two whole PA-S4U-X509-USERs: a positive checksum type (15) and the
// negative one (-138), whose INTEGER encoding is the part worth seeing.
const MIT_PA = {
  17: "304fa0343032a006020412345678a110300ea003020101a10730051b03626f62a20d1b0b4558414d504c452e434f4da40703050020000000a1173015a00302010fa10e040c52a628cd9960121da130ed50",
  23: "3054a0343032a006020412345678a110300ea003020101a10730051b03626f62a20d1b0b4558414d504c452e434f4da40703050020000000a11c301aa0040202ff76a11204108110de74de998c010914599a73ff790d"
};

async function theBytesAreMitKrb5s() {
  log.debug("Entering theBytesAreMitKrb5s().");
  [0, 1].forEach(function (withOptions) {
    const ours = msgs.encS4uUserId({
      nonce: 0x12345678,
      cname: { type: msgs.NAME_TYPE.PRINCIPAL, name: ["bob"] },
      crealm: REALM,
      options: withOptions ? [msgs.S4U_OPTION.USE_REPLY_KEY_USAGE] : []
    });
    assert.strictEqual(hex(ours), MIT_USER_ID[withOptions],
      "A1: the S4UUserID differs from MIT krb5's (options " + withOptions +
      ")");
  });
  for (const v of MIT_CHECKSUMS) {
    const key = { etype: v[0], key: bytes(MIT_KEYS[v[0]]) };
    const got = await client.s4uX509UserChecksum(key, v[1],
        bytes(MIT_USER_ID[v[2]]));
    assert.strictEqual(hex(got.checksum), v[3],
      "A2: etype " + v[0] + " usage " + v[1] + " options " + v[2] +
      ": not MIT krb5's checksum");
  }
  for (const etype of [17, 23]) {
    const built = await client.buildS4uX509User({
      key: { etype: etype, key: bytes(MIT_KEYS[etype]) },
      nonce: 0x12345678,
      user: { type: msgs.NAME_TYPE.PRINCIPAL, name: ["bob"] },
      userRealm: REALM,
      options: [msgs.S4U_OPTION.USE_REPLY_KEY_USAGE]
    });
    assert.strictEqual(hex(built.value), MIT_PA[etype],
      "A3: the PA-S4U-X509-USER for etype " + etype + " differs from MIT's");
    const read = msgs.readPaS4uX509User(bytes(MIT_PA[etype]));
    assert.strictEqual(read.nonce, 0x12345678, "A4: nonce");
    assert.deepStrictEqual(read.cname.name, ["bob"], "A4: cname");
    assert.strictEqual(read.crealm, REALM, "A4: crealm");
    assert.deepStrictEqual(read.options, [2], "A4: options");
    assert.strictEqual(read.cksum.type, etype === 23 ? -138 : 15,
        "A4: checksum type");
    assert.strictEqual(hex(read.userIdRaw), MIT_USER_ID[1],
      "A4: userIdRaw is the S4UUserID as it arrived");
  }
  log.info("A: the S4UUserID, the checksums (17, 18, 19, 20, 23 at 26 and " +
      "27) and the padata are MIT krb5's, byte for byte");
  log.debug("Leaving theBytesAreMitKrb5s().");
}

// ---------------------------------------------------------------------------
// B. What buildS4u2SelfReq() sends for each choice.
// ---------------------------------------------------------------------------
function fakeTgt() {
  log.debug("Entering fakeTgt().");
  log.debug("Leaving fakeTgt().");
  return {
    // Any Ticket will do: nothing here is sent.
    ticket: msgs.readTicket(msgs.encTicket({
      realm: REALM,
      sname: { type: msgs.NAME_TYPE.SRV_INST, name: ["krbtgt", REALM] },
      encPart: { etype: 18, kvno: 1, cipher: kcrypto.randomBytes(64) }
    })),
    sessionKey: kcrypto.randomBytes(32),
    etype: 18,
    client: { type: msgs.NAME_TYPE.SRV_INST,
      name: ["HTTP", "apigw1.example.com"] },
    realm: REALM
  };
}

async function eachChoiceSendsWhatItSays(tgt) {
  log.debug("Entering eachChoiceSendsWhatItSays().");
  const user = { type: msgs.NAME_TYPE.PRINCIPAL, name: ["bob"] };
  const types = function (built) {
    return msgs.readKdcReq(built.request).padata.map(function (p) {
      return p.type;
    });
  };
  const legacy = await client.buildS4u2SelfReq({ tgt: tgt, user: user });
  assert.deepStrictEqual(types(legacy), [msgs.PA_TYPE.TGS_REQ,
      msgs.PA_TYPE.FOR_USER],
    "B1: with no choice the request is what it always was: PA-FOR-USER");
  assert.strictEqual(legacy.s4uX509, null, "B1: nothing X509 to check");

  const x509 = await client.buildS4u2SelfReq({ tgt: tgt, user: user,
    nameWith: "x509" });
  assert.deepStrictEqual(types(x509), [msgs.PA_TYPE.TGS_REQ,
      msgs.PA_TYPE.S4U_X509_USER],
    "B2: \"x509\" sends PA-S4U-X509-USER and NOT PA-FOR-USER");
  const req = msgs.readKdcReq(x509.request);
  const pa = msgs.readPaS4uX509User(req.padata[1].value);
  assert.strictEqual(pa.nonce, req.reqBody.nonce,
    "B3: the S4UUserID's nonce is the body's — a KDC refuses any other");
  assert.ok(pa.nonce >= 0 && pa.nonce < 0x80000000,
    "B3: and below 2^31, which MIT encodes as a signed 32-bit integer");
  assert.strictEqual(x509.nonce, req.reqBody.nonce, "B3: and returned");
  assert.deepStrictEqual(pa.options, [msgs.S4U_OPTION.USE_REPLY_KEY_USAGE],
      "B4: use-reply-key-usage is asked for");
  assert.strictEqual(pa.cksum.type, 16,
    "B5: an AES256 session key gives hmac-sha1-96-aes256 (16), not " +
    "HMAC-MD5");
  assert.ok(await kcrypto.etypeById(18).verifyChecksum(tgt.sessionKey, 26,
      pa.userIdRaw, pa.cksum.checksum),
    "B5: under the TGT's session key at key usage 26");
  assert.strictEqual(hex(x509.s4uX509.userIdRaw), hex(pa.userIdRaw),
      "B6: what was sent is handed back for the reply check");

  const both = await client.buildS4u2SelfReq({ tgt: tgt, user: user,
    nameWith: "both" });
  assert.deepStrictEqual(types(both), [msgs.PA_TYPE.TGS_REQ,
      msgs.PA_TYPE.FOR_USER, msgs.PA_TYPE.S4U_X509_USER],
    "B7: \"both\" sends both");
  await assert.rejects(client.buildS4u2SelfReq({ tgt: tgt, user: user,
    nameWith: "x500" }), /names its user with one of/,
    "B8: an unknown choice is refused by name");
  log.info("B: for-user, x509 and both each send what they say; the nonce " +
      "and the key are the ones the KDC checks");
  log.debug("Leaving eachChoiceSendsWhatItSays().");
  return { both: both };
}

// ---------------------------------------------------------------------------
// C. The describer, and the reply check.
// ---------------------------------------------------------------------------
// A TGS-REP carrying a PA-S4U-X509-USER, as a KDC answers one. Its enc-part
// is not meant to open; only the padata is under test.
function replyWith(padata) {
  log.debug("Entering replyWith().");
  const ticket = msgs.readTicket(msgs.encTicket({
    realm: REALM,
    sname: { type: msgs.NAME_TYPE.SRV_INST,
      name: ["HTTP", "apigw1.example.com"] },
    encPart: { etype: 18, kvno: 1, cipher: kcrypto.randomBytes(64) }
  }));
  log.debug("Leaving replyWith().");
  return msgs.encKdcRep({
    msgType: msgs.MSG_TYPE.TGS_REP,
    padata: padata,
    crealm: REALM,
    cname: { type: msgs.NAME_TYPE.PRINCIPAL, name: ["bob"] },
    ticket: ticket,
    encPart: { etype: 18, cipher: kcrypto.randomBytes(80) }
  });
}

async function answerFor(sent, key, usage, tamper) {
  log.debug("Entering answerFor().");
  const userIdRaw = tamper ? msgs.encS4uUserId({ nonce: 1,
    cname: { type: msgs.NAME_TYPE.PRINCIPAL, name: ["mallory"] },
    crealm: REALM }) : sent.userIdRaw;
  const cksum = await client.s4uX509UserChecksum(key, usage, userIdRaw);
  log.debug("Leaving answerFor().");
  return { type: msgs.PA_TYPE.S4U_X509_USER,
    value: msgs.encPaS4uX509User({ userIdRaw: userIdRaw, cksum: cksum }) };
}

async function theDescriberShowsBothDirections(tgt, built) {
  log.debug("Entering theDescriberShowsBothDirections().");
  const keys = [{ etype: tgt.etype, key: tgt.sessionKey,
    label: "the TGT's session key" }];
  const doc = await describe.describe(built.request, { keys: keys });
  const fu = section(doc, "pa-for-user");
  assert.ok(fu && field(fu, "for-user-name") &&
      field(fu, "for-user-checksum"), "C1: PA-FOR-USER has its hooks");
  const x = section(doc, "s4u-x509-user");
  assert.ok(x, "C2: a PA-S4U-X509-USER section, data-section " +
      "s4u-x509-user");
  ["x509-user-nonce", "x509-user-cname", "x509-user-crealm",
    "x509-user-certificate", "x509-user-options", "x509-user-checksum",
    "x509-user-checksum-ok", "x509-user-nonce-ok"].forEach(function (name) {
    assert.ok(field(x, name), "C2: field " + name);
  });
  assert.strictEqual(field(x, "x509-user-checksum-ok").value, "yes",
      "C3: verified under the TGT's session key");
  assert.strictEqual(field(x, "x509-user-nonce-ok").value, "yes",
      "C3: the nonce is the body's");
  assert.ok(/bob/.test(field(x, "x509-user-cname").value), "C3: cname");
  assert.ok(/use-reply-key-usage/.test(field(x, "x509-user-options").value),
      "C3: the option by name");

  const wrong = await describe.describe(built.request, { keys: [{ etype: 18,
    key: kcrypto.randomBytes(32), label: "another key" }] });
  assert.strictEqual(field(section(wrong, "s4u-x509-user"),
      "x509-user-checksum-ok").value, "NO",
    "C4: under another key it does NOT verify");
  assert.ok((wrong.problems || []).some(function (p) {
    return /PA-S4U-X509-USER checksum does not verify/.test(p);
  }), "C4: and that is a finding: " + JSON.stringify(wrong.problems));

  const key = { etype: tgt.etype, key: tgt.sessionKey };
  const good = replyWith([await answerFor(built.s4uX509, key, 27, false)]);
  const repDoc = await describe.describe(good, { keys: keys });
  const r = section(repDoc, "s4u-x509-user-reply");
  assert.ok(r, "C5: the reply's section, data-section s4u-x509-user-reply");
  assert.strictEqual(field(r, "x509-user-checksum-ok").value, "yes",
      "C5: verified at key usage 27");
  assert.ok(/27/.test(field(r, "x509-user-checksum-ok").note),
      "C5: and says which usage");
  const replyPadata = msgs.readKdcResponse(good).rep.padata;
  const ok = await client.checkS4uX509UserReply({ sent: built.s4uX509,
    key: key, padata: replyPadata });
  assert.ok(ok.present && ok.ok && ok.usage === 27,
      "C6: the reply check passes: " + JSON.stringify(ok));

  const at26 = await client.checkS4uX509UserReply({ sent: built.s4uX509,
    key: key, padata: msgs.readKdcResponse(replyWith([await answerFor(
        built.s4uX509, key, 26, false)])).rep.padata });
  assert.ok(at26.present && !at26.checksumOk,
    "C7: with use-reply-key-usage asked for, a reply at 26 is refused");
  const tampered = await client.checkS4uX509UserReply({ sent: built.s4uX509,
    key: key, padata: msgs.readKdcResponse(replyWith([await answerFor(
        built.s4uX509, key, 27, true)])).rep.padata });
  assert.ok(tampered.present && !tampered.sameUserId && !tampered.ok,
      "C8: a different S4UUserID is refused");
  const absent = await client.checkS4uX509UserReply({ sent: built.s4uX509,
    key: key, padata: [] });
  assert.ok(!absent.present, "C9: no padata is reported as absent");
  log.info("C: the describer draws both directions with stable fields and " +
      "verifies them; the reply check refuses 26, a swap and nothing");
  log.debug("Leaving theDescriberShowsBothDirections().");
}

// ---------------------------------------------------------------------------
// D. iya-sts's codec, in both directions.
// ---------------------------------------------------------------------------
async function iyaStsAgrees(tgt, built) {
  log.debug("Entering iyaStsAgrees().");
  const modPath = paths.mockStsModule("krb5_delegation.js", function (m) {
    log.warn(m);
  });
  assert.ok(modPath, "D: could not find iya-sts's " +
    "kerberos/krb5_delegation.js in " + paths.iyaStsRoot());
  const mod = require(modPath);
  const sts = mod.Krb5Delegation || mod;
  const pa = msgs.readKdcReq(built.request).padata.filter(function (p) {
    return p.type === msgs.PA_TYPE.S4U_X509_USER;
  })[0];
  const theirs = sts.readS4uX509User(pa.value);
  assert.deepStrictEqual(theirs.cname.name, ["bob"], "D1: cname");
  assert.strictEqual(theirs.nonce, built.nonce, "D1: nonce");
  const key = { etype: tgt.etype, key: tgt.sessionKey };
  assert.strictEqual(await sts.verifyS4uX509User(theirs, key), true,
    "D2: iya-sts verifies this checksum under the TGT's session key");
  const reply = await sts.replyS4uX509User(theirs, key);
  const check = await client.checkS4uX509UserReply({ sent: built.s4uX509,
    key: key, padata: [reply] });
  assert.ok(check.ok && check.usage === 27,
      "D3: iya-sts's answer verifies here at 27: " + JSON.stringify(check));
  log.info("D: iya-sts's codec reads and verifies this padata, and this " +
      "side verifies its answer");
  log.debug("Leaving iyaStsAgrees().");
}

// ---------------------------------------------------------------------------
// E. Against iya-sts's KDC, in development and in product terms.
// ---------------------------------------------------------------------------
let kdcListeners = null;
let relay = null;

async function startKdc() {
  log.debug("Entering startKdc().");
  const kdcPath = paths.mockStsModule("krb5_kdc.js", function (m) {
    log.warn(m);
  });
  assert.ok(kdcPath, "E: could not find iya-sts's kerberos/krb5_kdc.js in " +
    paths.iyaStsRoot());
  // The application registry and the directory first, as
  // tests/krb5_delegation_interop.js does: the delegation policy reads the
  // impersonated person's roles from the directory.
  const root = paths.iyaStsRoot();
  require(path.join(root, "common", "app"));
  require(path.join(root, "ldap", "ldap_server"));
  const kdcModule = require(kdcPath);
  kdcListeners = kdcModule.listen(0);
  await kdcListeners.whenReady;
  const quiet = { debug: function () {}, info: function () {},
    warn: function () {}, error: function () {} };
  const relayMod = apiModule("krb5_relay.js");
  const ssrfGuard = apiModule("ssrf_guard.js");
  const cfg = {
    // The in-process KDC listens on loopback, which the address policy
    // rightly refuses in production; this relay talks to nothing else.
    blockPrivateNetworkCalls: false,
    krb5AllowedPorts: [88, kdcListeners.port],
    connectionTimeout: 5000,
    callTimeout: 20000,
    maxContentLength: 256 * 1024
  };
  relay = relayMod.createRelay(cfg, ssrfGuard.createGuard(cfg, quiet), quiet);
  log.info("iya-sts's KDC is on " + kdcListeners.port);
  log.debug("Leaving startKdc().");
  return root;
}

async function send(message) {
  log.debug("Entering send().");
  const result = await relay.send({ host: "127.0.0.1",
    port: kdcListeners.port, transport: "tcp", message: Buffer.from(message) });
  log.debug("Leaving send().");
  return new Uint8Array(result.reply);
}

async function serviceTgt(principal, password) {
  log.debug("Entering serviceTgt(). " + principal);
  const reply = msgs.readKdcResponse(await send(msgs.encKdcReq({
    msgType: msgs.MSG_TYPE.AS_REQ, padata: [],
    reqBody: { kdcOptions: [],
      cname: { type: msgs.NAME_TYPE.SRV_INST, name: principal.split("/") },
      realm: REALM,
      sname: { type: msgs.NAME_TYPE.SRV_INST, name: ["krbtgt", REALM] },
      till: new Date(Date.now() + 3600000), nonce: 42, etypes: [18, 17] }
  })));
  assert.strictEqual(reply.kind, "KRB-ERROR", "E: expected PREAUTH_REQUIRED");
  const info = msgs.readEtypeInfo2(reply.error.eDataPaData.filter(
      function (p) {
        return p.type === msgs.PA_TYPE.ETYPE_INFO2;
      })[0].value)[0];
  const key = await kcrypto.etypeById(info.etype).stringToKey(password,
    prim.utf8(info.salt || ""), info.s2kparams);
  const kinit = await client.keytabAsExchange({ send: send,
    principal: principal, realm: REALM,
    keys: [{ etype: info.etype, key: key, kvno: 1, label: principal }] });
  assert.ok(kinit.tgt && kinit.tgt.ok, "E: no TGT for " + principal + ": " +
      kinit.error);
  log.debug("Leaving serviceTgt().");
  return kinit.tgt;
}

async function selfWith(tgt, nameWith) {
  log.debug("Entering selfWith(). " + nameWith);
  const built = await client.buildS4u2SelfReq({
    tgt: tgt,
    user: { type: msgs.NAME_TYPE.PRINCIPAL, name: ["alice"] },
    sname: { type: msgs.NAME_TYPE.SRV_INST, name: tgt.client.name },
    nameWith: nameWith
  });
  const reply = await send(built.request);
  const read = await client.readTgsRep({ tgt: tgt, reply: reply,
    nonce: built.nonce, requestedSname: built.sname });
  let check = null;
  if (read.ok && built.s4uX509) {
    check = await client.checkS4uX509UserReply({ sent: built.s4uX509,
      key: { etype: tgt.etype, key: tgt.sessionKey }, padata: read.padata });
  }
  log.debug("Leaving selfWith().");
  return { read: read, check: check };
}

async function againstIyaStsKdc() {
  log.debug("Entering againstIyaStsKdc().");
  const root = await startKdc();
  const tgt = await serviceTgt("HTTP/frontend.example.com",
    "frontend-service-password");
  for (const choice of ["for-user", "x509", "both"]) {
    const got = await selfWith(tgt, choice);
    assert.ok(got.read.ok, "E1: development mode answers \"" + choice +
      "\": " + (got.read.error ? got.read.error.error.name + " " +
      got.read.error.eText : ""));
    assert.deepStrictEqual(got.read.client.name, ["alice"],
      "E1: a ticket naming alice");
    if (choice !== "for-user") {
      assert.ok(got.check && got.check.ok && got.check.usage === 27,
        "E2: the KDC answered PA-S4U-X509-USER and it verifies at 27: " +
        JSON.stringify(got.check));
    }
  }

  // Product terms. iya-sts's KDC asks mode.allowsLegacyHashes() before it
  // checks PA-FOR-USER's HMAC-MD5; product mode answers false unless
  // crypto.allowLegacyHashes is on. Replaced on the module object the KDC
  // holds, and put back however this ends.
  const mode = require(path.join(root, "common", "mode"));
  const original = mode.allowsLegacyHashes;
  mode.allowsLegacyHashes = function () {
    return false;
  };
  try {
    const legacy = await selfWith(tgt, "for-user");
    assert.ok(!legacy.read.ok && legacy.read.error.errorCode === 12,
      "E3: in product terms PA-FOR-USER alone is KDC_ERR_POLICY: " +
      JSON.stringify(legacy.read.error ? legacy.read.error.eText : "issued"));
    assert.ok(/HMAC-MD5/.test(legacy.read.error.eText || ""),
        "E3: naming HMAC-MD5");
    for (const choice of ["x509", "both"]) {
      const got = await selfWith(tgt, choice);
      assert.ok(got.read.ok, "E4: in product terms \"" + choice + "\" is " +
        "answered: " + (got.read.error ? got.read.error.error.name + " " +
        got.read.error.eText : ""));
      assert.ok(got.check && got.check.ok,
          "E4: and its reply verifies: " + JSON.stringify(got.check));
    }
  } finally {
    mode.allowsLegacyHashes = original;
  }
  log.info("E: iya-sts's KDC answers PA-S4U-X509-USER in either mode, and " +
      "refuses PA-FOR-USER alone where HMAC-MD5 is not used");
  log.debug("Leaving againstIyaStsKdc().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Starting Test run. Verifying PA-S4U-X509-USER on S4U2Self.");
  await theBytesAreMitKrb5s();
  const tgt = fakeTgt();
  const out = await eachChoiceSendsWhatItSays(tgt);
  await theDescriberShowsBothDirections(tgt, out.both);
  await iyaStsAgrees(tgt, out.both);
  try {
    await againstIyaStsKdc();
  } finally {
    if (kdcListeners) {
      try {
        kdcListeners.tcp.close();
        kdcListeners.udp.close();
      } catch (e) {
        // Closed already, on a failure's way out; nothing is left to free.
        log.debug("Caught in test(): " + ((e && e.message) || e));
      }
    }
  }
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("krb5_s4u_x509_user")
  .description("Verify PA-S4U-X509-USER on S4U2Self: MIT's bytes, the " +
      "page's three choices, the describer, iya-sts's codec and KDC.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
      "needs no browser)"))
  .parse(process.argv);

// iya-sts's modules, loaded in process, keep timers of their own; this job
// is over when its assertions are.
test().then(function () {
  process.exit(0);
}, function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
