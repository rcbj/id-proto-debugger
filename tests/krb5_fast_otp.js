// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: krb5_fast_otp.js
//
// ---------------------------------------------------------------------------
// FAST armor (RFC 6113), OTP pre-authentication (RFC 6560) and authentication
// indicators (RFC 7751, RFC 8129) — common/krb5/krb5_fast.js, the PRF and
// KRB-FX-CF2 it rests on in common/krb5/krb5_crypto.js, and what the
// describer shows of them.
//
// Named for what it checks, not krb5_fast.js: tests/Dockerfile copies tests
// and modules FLAT into one directory, so a test of the module's own name
// would overwrite it (docs/v0.9.6/test-suite-map.md).
//
// FOUR KINDS OF EVIDENCE, because a client and a codec written from one
// reading of an RFC agree with each other perfectly:
//
//  1. PRF and KRB-FX-CF2 against MIT krb5's own published vectors (t_prf.c,
//     t_cf2.in/t_cf2.expected) for etypes 17, 18, 19, 20 and 23. Every FAST
//     key — the armor key, the strengthened reply key — is a CF2, and a CF2
//     that is wrong in one byte makes every armored request "integrity
//     failed" with no further clue.
//  2. The IMPLICIT tags of RFC 6560, asserted as bytes written out by hand.
//     RFC 6560's module is IMPLICIT TAGS and the rest of Kerberos is
//     EXPLICIT; the commonest mistake is to wrap `a0 len 04 len` where `80
//     len` belongs, and a reader making the same mistake reads it back fine.
//  3. A cross-check against iya-sts's own codec (kerberos/krb5_fast_codec.js,
//     out of its release image's tree): encoded here and decoded there, and
//     the reverse. iya-sts's codec is the one MIT's kinit talks to.
//  4. A whole armored AS exchange against iya-sts's KDC, in process, on an
//     ephemeral port: the armor from a service's keytab key (`kinit -k`), the
//     armored PREAUTH_REQUIRED with its cookie, an armored encrypted
//     timestamp answered by a strengthened, KrbFastFinished-checked AS-REP,
//     and a PA-OTP-REQUEST the KDC decodes and opens under the armor key. A
//     development-mode KDC holds no TOTP secret for anyone, so the last step
//     stops at the KDC's own refusal of an unknown challenge — the code
//     itself is proved end to end against a product instance in a browser,
//     which is where docs/v0.9.6/kerberos.md's click sequence comes from.
//
// Node only, never skipped.
// ---------------------------------------------------------------------------
const assert = require("assert");
const path = require("path");
const { Command, Option } = require("commander");
const paths = require("./module_paths.js");
var appconfig = require(process.env.CONFIG_FILE);

var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "krb5_fast_otp",
  level: appconfig.LOG_LEVEL || "info"
});
log.info("Log initialized. logLevel=" + log.level());

function shared(name) {
  return paths.requireSharedModule(
    [__dirname + "/../common/krb5/" + name, __dirname + "/" + name], name);
}
const prim = shared("krb5_primitives.js");
const asn1 = shared("krb5_asn1.js");
const msgs = shared("krb5_messages.js");
const kcrypto = shared("krb5_crypto.js");
const kfast = shared("krb5_fast.js");
const describer = shared("krb5_describe.js");
const client = shared("krb5_client.js");

function apiModule(name) {
  return paths.requireSharedModule(
    [path.join(__dirname, "..", "api", name), path.join(__dirname, name)],
    name);
}

const hex = function (b) {
  return prim.toHex(b);
};
const unhex = function (s) {
  return prim.fromHex(s);
};

// ---------------------------------------------------------------------------
// The describer's output, by hook.
// ---------------------------------------------------------------------------
function findSection(doc, hook) {
  log.debug("Entering findSection(). " + hook);
  var found = null;
  function walk(sections) {
    (sections || []).forEach(function (s) {
      if (found) {
        return;
      }
      if (s.hook === hook) {
        found = s;
        return;
      }
      walk(s.sections);
    });
  }
  walk(doc.sections);
  log.debug("Leaving findSection().");
  return found;
}

function field(section, name) {
  log.debug("Entering field(). " + name);
  var r = (section.rows || []).filter(function (row) {
    return row.field === name;
  })[0];
  log.debug("Leaving field().");
  return r ? r.value : undefined;
}

// ---------------------------------------------------------------------------
// 1. PRF and KRB-FX-CF2 against MIT's vectors.
// ---------------------------------------------------------------------------
async function prfAndCf2MatchMit() {
  log.debug("Entering prfAndCf2MatchMit().");
  // MIT krb5 src/lib/crypto/crypto_tests/t_prf.c: etype, key, input, output.
  const prfVectors = [
    [17, "ae272e7cdec86ac5138cdb196d8e297d", "0161",
      "77b39a37a868920f2a51f9dd150c5717"],
    [17, "67ab1cfef35e4c27ffdeac60385a3e9c", "0162",
      "e06c0dd31ff02091994f2ef5178bfe3d"],
    [18, "c01f157211f7b77eaaf457c3e156690127ee127d810ba6392e97baa243eb0616",
      "0161", "b2628c788e2e9c4a9bb4644678c29f2f"],
    [18, "9d520d2d980aa7cb6b693682b62da258b333867951642ce647ae62b1e5e0b5e9",
      "0262", "0d674dd0f9a6806525a4d92e828bd15a"],
    // RFC 8009 has no PRF vector of its own; these are t_prf.c's for the
    // aes-sha2 enctypes, input "test".
    [19, "3705d96080c17728a0e800eab6e0d23c", hex(prim.utf8("test")),
      "9d188616f63852fe86915bb840b4a886ff3e6bb0f819b49b893393d393854295"],
    [20, "6d404d37faf79f9df0d33568d320669800eb4836472ea8a026d16b7182460c52",
      hex(prim.utf8("test")),
      "9801f69a368c2bf675e59521e177d9a07f67efe1cfde8d3c8d6f6a0256e3b17d" +
      "b3c1b62ad1b8553360d17367eb1514d2"]
  ];
  for (const v of prfVectors) {
    const out = await kcrypto.prf(v[0], unhex(v[1]), unhex(v[2]));
    assert.strictEqual(hex(out), v[3], "PRF for etype " + v[0] + " over " +
      v[2] + " does not match MIT's t_prf vector");
  }
  log.info("PRF matches MIT's vectors for etypes 17, 18, 19, 20");

  // MIT t_cf2.in / t_cf2.expected: key1 = string-to-key("key1", salt
  // "key1"), key2 the same with "key2", peppers "a" and "b".
  const cf2Vectors = {
    17: "97df97e4b798b29eb31ed7280287a92a",
    18: "4d6ca4e629785c1f01baf55e2e548566b9617ae3a96868c337cb93b5e72b1c7b",
    19: "edd02a39d2dbde31611c16e610be062c",
    20: "67f6ea530aea85a37dcbb23349ea52dcc61ca8493ff557252327fd8304341584",
    23: "24d7f6b6bae4e5c00d2082c5ebab3672"
  };
  for (const etype of Object.keys(cf2Vectors).map(Number)) {
    const profile = kcrypto.etypeById(etype);
    const k1 = await profile.stringToKey("key1", prim.utf8("key1"), null);
    const k2 = await profile.stringToKey("key2", prim.utf8("key2"), null);
    const out = await kcrypto.krbFxCf2({ etype: etype, key: k1 },
        { etype: etype, key: k2 }, "a", "b");
    assert.strictEqual(out.etype, etype, "CF2 takes the first key's etype");
    assert.strictEqual(hex(out.key), cf2Vectors[etype], "KRB-FX-CF2 for " +
      "etype " + etype + " does not match MIT's t_cf2 vector");
  }
  // PRF+ is PRF over a one-octet counter and the input, concatenated: its
  // first block is PRF(0x01 | input) exactly.
  const key17 = unhex("ae272e7cdec86ac5138cdb196d8e297d");
  const plus = await kcrypto.prfPlus(17, key17, prim.utf8("a"), 20);
  const first = await kcrypto.prf(17, key17, unhex("0161"));
  assert.strictEqual(hex(plus).slice(0, 32), hex(first),
    "PRF+ must begin with PRF(0x01 || input)");
  assert.strictEqual(plus.length, 20, "PRF+ must truncate to the length asked");
  log.info("KRB-FX-CF2 matches MIT's vectors for etypes 17, 18, 19, 20, 23");
  log.debug("Leaving prfAndCf2MatchMit().");
}

// ---------------------------------------------------------------------------
// 2. RFC 6560's IMPLICIT tags, as bytes.
// ---------------------------------------------------------------------------
function otpTagsAreImplicit() {
  log.debug("Entering otpTagsAreImplicit().");
  // PA-OTP-ENC-REQUEST { nonce [0] OCTET STRING } with nonce 01 02 03.
  assert.strictEqual(hex(kfast.encOtpEncRequest(unhex("010203"))),
    "3005800301" + "0203", "PA-OTP-ENC-REQUEST's nonce is [0] IMPLICIT: 80, " +
    "not a0 04");

  // PA-OTP-REQUEST: flags [0] (a BIT STRING, implicit, so 80 05 00 + four
  // octets), encData [2] (an EncryptedData SEQUENCE, implicit and
  // constructed, so a2), otp-value [5] "123456", otp-pin [6] "pw".
  const encData = { etype: 18, cipher: unhex("aabb") };
  const req = kfast.encOtpRequest({ flags: [], encData: encData,
    value: "123456", pin: "pw" });
  const encDataDer = msgs.encEncryptedData(encData);
  const expected = "80050000000000" +
    "a2" + hex(encDataDer).slice(2) +
    "8506313233343536" +
    "86027077";
  assert.strictEqual(hex(req), "30" + hex(asn1.encodeLength(expected.length /
    2)) + expected, "PA-OTP-REQUEST is not the IMPLICIT encoding RFC 6560's " +
    "module defines");
  const back = kfast.readOtpRequest(req);
  assert.strictEqual(back.value, "123456");
  assert.strictEqual(back.pin, "pw");
  assert.strictEqual(back.encData.etype, 18);
  assert.strictEqual(hex(back.encData.cipher), "aabb");

  // PA-OTP-CHALLENGE: nonce [0], otp-tokenInfo [2] with one OTP-TOKENINFO
  // { flags [0] collect-pin (bit 3) and separate-pin-required (bit 6),
  //   otp-length [3] 6, otp-format [4] 0 }.
  const chl = kfast.encOtpChallenge({
    nonce: unhex("0102"),
    tokenInfo: [{ flags: [3, 6], length: 6, format: 0 }]
  });
  // 30 15                     PA-OTP-CHALLENGE
  //   80 02 0102              nonce [0]
  //   a2 0f                   otp-tokenInfo [2], a SEQUENCE OF, constructed
  //     30 0d                 OTP-TOKENINFO
  //       80 05 00 12000000   flags [0]: bits 3 and 6 are 0x12 in octet 0
  //       83 01 06            otp-length [3]
  //       84 01 00            otp-format [4], decimal
  assert.strictEqual(hex(chl), "3015" + "80020102" + "a20f" + "300d" +
    "80050012000000" + "830106" + "840100", "PA-OTP-CHALLENGE is not the " +
    "IMPLICIT encoding RFC 6560's module defines");
  const read = kfast.readOtpChallenge(chl);
  assert.deepStrictEqual(read.tokenInfo[0].flags, [3, 6]);
  assert.strictEqual(read.tokenInfo[0].length, 6);
  assert.strictEqual(read.tokenInfo[0].format, 0);
  log.info("RFC 6560's structures are IMPLICITLY tagged, byte for byte");
  log.debug("Leaving otpTagsAreImplicit().");
}

// ---------------------------------------------------------------------------
// 3. Against iya-sts's codec, in both directions.
// ---------------------------------------------------------------------------
function iyaStsCodec() {
  log.debug("Entering iyaStsCodec().");
  const codecPath = paths.mockStsModule("krb5_fast_codec.js", function (m) {
    log.warn(m);
  });
  assert.ok(codecPath, "could not find iya-sts's kerberos/krb5_fast_codec.js " +
    "in its tree at " + paths.iyaStsRoot() + ". That release has moved or " +
    "dropped it.");
  const mod = require(codecPath);
  log.debug("Leaving iyaStsCodec().");
  return mod.Krb5FastCodec || mod;
}

async function agreesWithIyaStsCodec(codec) {
  log.debug("Entering agreesWithIyaStsCodec().");
  const encData = { etype: 20, cipher: kcrypto.randomBytes(40) };

  // OTP request: here -> there, there -> here.
  const ours = kfast.encOtpRequest({ flags: [], encData: encData,
    value: "654321", pin: "correct horse" });
  const theirsRead = codec.readOtpRequest(ours);
  assert.strictEqual(theirsRead.value, "654321");
  assert.strictEqual(theirsRead.pin, "correct horse");
  assert.strictEqual(theirsRead.hashing, false);
  assert.strictEqual(theirsRead.encData.etype, 20);
  const theirs = codec.encOtpRequest({ flags: [], encData: encData,
    value: "654321", pin: "correct horse" });
  assert.strictEqual(hex(theirs), hex(ours), "the PA-OTP-REQUEST this page " +
    "builds differs from the one iya-sts's codec builds");

  // OTP challenge, as iya-sts's KDC offers it.
  const nonce = kcrypto.randomBytes(16);
  const offered = codec.encOtpChallenge({ nonce: nonce,
    service: "iya-sts", tokenInfo: [{ flags: [3, 6], length: 6, format: 0,
      vendor: "iya-sts", algId: "urn:ietf:params:xml:ns:keyprov:pskc:totp" }]
  });
  const chl = kfast.readOtpChallenge(offered);
  assert.strictEqual(hex(chl.nonce), hex(nonce));
  assert.strictEqual(chl.service, "iya-sts");
  assert.deepStrictEqual(chl.tokenInfo[0].flags, [3, 6]);
  assert.strictEqual(chl.tokenInfo[0].algId,
    "urn:ietf:params:xml:ns:keyprov:pskc:totp");
  assert.strictEqual(hex(kfast.encOtpChallenge({ nonce: nonce,
    service: "iya-sts", tokenInfo: [{ flags: [3, 6], length: 6, format: 0,
      vendor: "iya-sts", algId: "urn:ietf:params:xml:ns:keyprov:pskc:totp" }]
  })), hex(offered), "PA-OTP-CHALLENGE encodes differently here");

  // The encData's plaintext.
  assert.strictEqual(hex(codec.readOtpEncData(kfast.encOtpEncRequest(nonce))
    .nonce), hex(nonce));

  // The RFC 6113 envelopes.
  const armor = { type: 1, value: kcrypto.randomBytes(30) };
  const reqChecksum = { type: 20, checksum: kcrypto.randomBytes(24) };
  const fr = kfast.encFastRequest({ armor: armor, reqChecksum: reqChecksum,
    encFastReq: encData });
  const frThere = codec.readFastRequest(fr);
  assert.strictEqual(frThere.armor.type, 1);
  assert.strictEqual(hex(frThere.reqChecksum.checksum),
    hex(reqChecksum.checksum));
  const body = {
    kdcOptions: [1], cname: { type: 1, name: ["bob"] }, realm: "EXAMPLE.COM",
    sname: { type: 2, name: ["krbtgt", "EXAMPLE.COM"] },
    till: new Date("2037-01-01T00:00:00Z"), nonce: 12345, etypes: [20, 19]
  };
  const inner = kfast.encFastReq({ fastOptions: [],
    padata: [{ type: msgs.PA_TYPE.OTP_REQUEST, value: ours }],
    reqBody: body });
  const innerThere = codec.readFastReq(inner);
  assert.strictEqual(innerThere.reqBody.realm, "EXAMPLE.COM");
  assert.strictEqual(innerThere.padata[0].type, msgs.PA_TYPE.OTP_REQUEST);

  const finished = { timestamp: new Date("2026-12-12T10:00:00Z"), usec: 5,
    crealm: "EXAMPLE.COM", cname: { type: 1, name: ["bob"] },
    ticketChecksum: reqChecksum };
  const responseThere = codec.encFastResponse({
    padata: [{ type: msgs.PA_TYPE.OTP_CHALLENGE, value: offered }],
    strengthenKey: { etype: 20, key: kcrypto.randomBytes(32) },
    finished: finished, nonce: 777 });
  const response = kfast.readFastResponse(responseThere);
  assert.strictEqual(response.nonce, 777);
  assert.strictEqual(response.strengthenKey.etype, 20);
  assert.strictEqual(response.finished.crealm, "EXAMPLE.COM");
  assert.strictEqual(response.padata[0].type, msgs.PA_TYPE.OTP_CHALLENGE);
  assert.strictEqual(hex(kfast.encFastResponse(response)), hex(responseThere),
    "a KrbFastResponse re-encodes differently here");
  assert.strictEqual(hex(codec.readFastReply(kfast.encFastReply(encData))
    .cipher), hex(encData.cipher));

  // AD-CAMMAC and the indicators, as iya-sts seals them into a ticket.
  const elements = msgs.encAuthorizationData([{ type: 97,
    data: codec.encIndicators(["otp"]) }]);
  const cammac = codec.encCammac({ elementsBytes: elements,
    svcVerifier: { enctype: 20, mac: reqChecksum } });
  const found = kfast.findCammacs([{ type: 1,
    data: msgs.encAuthorizationData([{ type: 96, data: cammac }]) }]);
  assert.strictEqual(found.length, 1, "the AD-CAMMAC inside AD-IF-RELEVANT " +
    "was not found");
  assert.deepStrictEqual(found[0].indicators, ["otp"]);
  assert.deepStrictEqual(codec.readIndicators(kfast.encIndicators(["otp"])),
    ["otp"]);
  log.info("every FAST and OTP structure agrees with iya-sts's codec, both " +
    "ways");
  log.debug("Leaving agreesWithIyaStsCodec().");
}

// The describer, over structures iya-sts's codec built: the OTP challenge
// opens, the PIN never appears, the indicator is named.
async function describerShowsOtpAndHidesThePin(codec) {
  log.debug("Entering describerShowsOtpAndHidesThePin().");
  const armorKey = { etype: 20, key: kcrypto.randomBytes(32),
    label: "the FAST armor key" };
  const profile = kcrypto.etypeById(20);
  const nonce = kcrypto.randomBytes(16);
  const response = codec.encFastResponse({
    padata: [
      { type: msgs.PA_TYPE.FX_ERROR, value: msgs.encKrbError({
        errorCode: 25, stime: new Date(), susec: 0, realm: "EXAMPLE.COM",
        sname: { type: 2, name: ["krbtgt", "EXAMPLE.COM"] } }) },
      { type: msgs.PA_TYPE.OTP_CHALLENGE, value: codec.encOtpChallenge({
        nonce: nonce, service: "iya-sts",
        tokenInfo: [{ flags: [3, 6], length: 6, format: 0 }] }) },
      { type: msgs.PA_TYPE.FX_COOKIE, value: kcrypto.randomBytes(48) }
    ],
    nonce: 99 });
  const eData = asn1.encSequenceOf([msgs.encPaData({
    type: msgs.PA_TYPE.FX_FAST,
    value: kfast.encFastReply({ etype: 20, cipher: await profile.encrypt(
      armorKey.key, kcrypto.KEY_USAGE.FAST_REP, response) })
  })]);
  const err = msgs.encKrbError({ errorCode: 25, stime: new Date(), susec: 0,
    realm: "EXAMPLE.COM", sname: { type: 2, name: ["krbtgt", "EXAMPLE.COM"] },
    eData: eData });
  const doc = await describer.describe(err, { keys: [armorKey] });
  const fx = findSection(doc, "fast-response");
  assert.ok(fx, "no fast-response section in the armored error");
  assert.strictEqual(field(fx, "fast-nonce"), "99");
  const fxErr = findSection(doc, "fx-error");
  assert.ok(fxErr && /KDC_ERR_PREAUTH_REQUIRED/.test(field(fxErr,
    "fx-error-code")), "the PA-FX-ERROR was not shown");
  const chl = findSection(doc, "otp-challenge");
  assert.ok(chl, "no otp-challenge section");
  assert.strictEqual(field(chl, "otp-nonce"), hex(nonce));
  assert.ok(/separate-pin-required/.test(field(chl, "otp-flags")));
  assert.ok(findSection(doc, "fx-cookie"), "no fx-cookie section");

  // The OTP request: the code shown, the PIN not.
  const pin = "Sekrit-Pin-" + hex(kcrypto.randomBytes(4));
  const otpReq = await kfast.buildOtpRequest({ armorKey: armorKey,
    challenge: { nonce: nonce }, code: "246810", pin: pin });
  const inner = kfast.encFastReq({ fastOptions: [], padata: [otpReq],
    reqBody: { kdcOptions: [], cname: { type: 1, name: ["bob"] },
      realm: "EXAMPLE.COM", sname: { type: 2, name: ["krbtgt",
        "EXAMPLE.COM"] }, till: new Date(Date.now() + 3600000), nonce: 5,
      etypes: [20] } });
  const fr = kfast.encFastRequest({ reqChecksum: { type: 20,
    checksum: new Uint8Array(24) }, encFastReq: { etype: 20,
    cipher: await profile.encrypt(armorKey.key, kcrypto.KEY_USAGE.FAST_ENC,
      inner) } });
  const asReq = msgs.encKdcReq({ msgType: msgs.MSG_TYPE.AS_REQ,
    padata: [{ type: msgs.PA_TYPE.FX_FAST, value: fr }],
    reqBody: { kdcOptions: [], cname: { type: 1, name: ["bob"] },
      realm: "EXAMPLE.COM", sname: { type: 2, name: ["krbtgt",
        "EXAMPLE.COM"] }, till: new Date(Date.now() + 3600000), nonce: 5,
      etypes: [20] } });
  const reqDoc = await describer.describe(asReq, { keys: [armorKey] });
  const otp = findSection(reqDoc, "otp-request");
  assert.ok(otp, "no otp-request section");
  assert.strictEqual(field(otp, "otp-value"), "246810");
  assert.strictEqual(field(otp, "otp-nonce"), hex(nonce),
    "the encData did not open under the armor key at usage 45");
  assert.ok(JSON.stringify(reqDoc).indexOf(pin) === -1, "THE PIN IS SHOWN " +
    "in the request pane. On iya-sts it is the account's password.");
  assert.ok(/not shown/.test(field(otp, "otp-pin")));
  const fastReq = findSection(reqDoc, "fast-req");
  assert.strictEqual(field(fastReq, "fast-realm"), "EXAMPLE.COM");
  log.info("the describer opens the armored error and request, and never " +
    "shows the PIN");
  log.debug("Leaving describerShowsOtpAndHidesThePin().");
}

// ---------------------------------------------------------------------------
// 4. A whole armored exchange against iya-sts's KDC.
// ---------------------------------------------------------------------------
let kdcListeners = null;
let relay = null;

async function startKdc() {
  log.debug("Entering startKdc().");
  const kdcPath = paths.mockStsModule("krb5_kdc.js", function (m) {
    log.warn(m);
  });
  assert.ok(kdcPath, "could not find iya-sts's kerberos/krb5_kdc.js in " +
    paths.iyaStsRoot());
  // The application registry and the directory first, exactly as
  // tests/krb5_delegation_interop.js does: the directory is what attaches the
  // KDC's FAST provider and its principals.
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
}

async function send(message) {
  log.debug("Entering send().");
  const result = await relay.send({ host: "127.0.0.1",
    port: kdcListeners.port, transport: "tcp", message: Buffer.from(message) });
  log.debug("Leaving send().");
  return new Uint8Array(result.reply);
}

function nameOf(text) {
  log.debug("Entering nameOf().");
  log.debug("Leaving nameOf().");
  return text.indexOf("/") >= 0
    ? { type: msgs.NAME_TYPE.SRV_INST, name: text.split("/") }
    : { type: msgs.NAME_TYPE.PRINCIPAL, name: [text] };
}

// The salt for `principal`, from the KDC's own PREAUTH_REQUIRED, and the key
// a keytab would hold for it.
async function keytabKeyFor(principal, password, realm) {
  log.debug("Entering keytabKeyFor(). " + principal);
  const reply = msgs.readKdcResponse(await send(msgs.encKdcReq({
    msgType: msgs.MSG_TYPE.AS_REQ, padata: [],
    reqBody: { kdcOptions: [], cname: nameOf(principal), realm: realm,
    sname: { type: msgs.NAME_TYPE.SRV_INST, name: ["krbtgt", realm] },
    till: new Date(Date.now() + 3600000), nonce: 42, etypes: [18, 17] }
  })));
  assert.strictEqual(reply.kind, "KRB-ERROR");
  const info = msgs.readEtypeInfo2(kfast.find(reply.error.eDataPaData,
    msgs.PA_TYPE.ETYPE_INFO2).value)[0];
  const key = await kcrypto.etypeById(info.etype).stringToKey(password,
    prim.utf8(info.salt || ""), info.s2kparams);
  log.debug("Leaving keytabKeyFor().");
  return { etype: info.etype, key: key, kvno: 1,
    label: "the keytab key for " + principal, salt: info.salt };
}

function asBody(principal, realm, nonce) {
  log.debug("Entering asBody().");
  log.debug("Leaving asBody().");
  return {
    kdcOptions: [msgs.KDC_OPTION.FORWARDABLE],
    cname: nameOf(principal),
    realm: realm,
    sname: { type: msgs.NAME_TYPE.SRV_INST, name: ["krbtgt", realm] },
    till: new Date(Date.now() + 8 * 3600 * 1000),
    nonce: nonce,
    etypes: [18, 17]
  };
}

async function armoredExchangeWithIyaSts() {
  log.debug("Entering armoredExchangeWithIyaSts().");
  const realm = "EXAMPLE.COM";
  await startKdc();

  // The armor: `kinit -k` for one service, its TGT kept in memory.
  const armorKey = await keytabKeyFor("HTTP/backend.example.com",
    "backend-service-password", realm);
  const kinit = await client.keytabAsExchange({ send: send,
    principal: "HTTP/backend.example.com", realm: realm, keys: [armorKey] });
  assert.ok(kinit.tgt && kinit.tgt.ok, "no armor TGT: " + kinit.error);
  const armor = await kfast.buildArmor({ tgt: kinit.tgt });
  assert.strictEqual(armor.armorKey.etype, kinit.tgt.etype,
    "the armor key takes the armor TGT's session key etype");
  const keys = [
    { etype: armor.armorKey.etype, key: armor.armorKey.key,
      label: "the FAST armor key" },
    { etype: kinit.tgt.etype, key: kinit.tgt.sessionKey,
      label: "the armor TGT's session key" }
  ];

  // The client: another service, its password-derived key.
  const who = "HTTP/frontend.example.com";
  const clientKey = await keytabKeyFor(who, "frontend-service-password",
    realm);

  // a. Armored, no padata: the KDC's methods come back inside the armor.
  const probe = await kfast.armoredAsExchange({ send: send, armor: armor,
    reqBody: asBody(who, realm, 1001) });
  assert.strictEqual(probe.opened.kind, "KRB-ERROR");
  assert.ok(probe.opened.armored, "the refusal of an armored request was " +
    "not armored: " + probe.opened.error.error.name + " " +
    (probe.opened.error.eText || ""));
  assert.strictEqual(probe.opened.error.errorCode, 25,
    "expected PREAUTH_REQUIRED inside the armor, got " +
    probe.opened.error.error.name + " " + (probe.opened.error.eText || ""));
  assert.ok(probe.opened.nonceOk, "the KrbFastResponse nonce is not ours");
  const offers = kfast.offersOf(probe.opened);
  assert.ok(offers.cookie, "no PA-FX-COOKIE in the armored refusal");
  assert.ok(offers.etypeInfo.length, "no ETYPE-INFO2 in the armored refusal");
  log.info("armored PREAUTH_REQUIRED: cookie " +
    prim.toBytes(offers.cookie.value).length + " bytes, encrypted challenge " +
    (offers.encryptedChallenge ? "offered" : "not offered"));

  const reqDoc = await describer.describe(probe.request, { keys: keys });
  const armoredReq = findSection(reqDoc, "fast-armored-request");
  assert.ok(armoredReq, "no fast-armored-request section");
  assert.strictEqual(field(armoredReq, "fast-req-checksum-ok"), "yes",
    "the describer could not verify the req-checksum it should");
  assert.ok(findSection(reqDoc, "fast-armor"), "no fast-armor section");
  assert.ok(findSection(reqDoc, "fast-req"), "no fast-req section");
  const errDoc = await describer.describe(probe.reply, { keys: keys });
  assert.ok(findSection(errDoc, "fx-error"), "no fx-error section");
  assert.ok(findSection(errDoc, "fx-cookie"), "no fx-cookie section");

  // b. An encrypted timestamp inside the armor, the cookie echoed: a
  //    strengthened reply, checked.
  const profile = kcrypto.etypeById(clientKey.etype);
  const stamp = { type: msgs.PA_TYPE.ENC_TIMESTAMP,
    value: msgs.encEncryptedData({ etype: clientKey.etype,
      cipher: await profile.encrypt(clientKey.key,
        kcrypto.KEY_USAGE.AS_REQ_PA_ENC_TIMESTAMP,
        msgs.encPaEncTsEnc(new Date(), 0)) }) };
  const issued = await kfast.armoredAsExchange({ send: send, armor: armor,
    reqBody: asBody(who, realm, 1002), padata: [stamp, offers.cookie] });
  assert.strictEqual(issued.opened.kind, "AS-REP", "no ticket for an " +
    "armored encrypted timestamp: " + (issued.opened.error ?
      issued.opened.error.error.name + " " + (issued.opened.error.eText ||
        "") : ""));
  assert.ok(issued.opened.finishedOk, "KrbFastFinished does not verify");
  assert.ok(issued.opened.response.strengthenKey, "iya-sts sends a " +
    "strengthen-key");
  const opened = await kfast.openArmoredAsRep(issued.opened,
    { etype: clientKey.etype, key: clientKey.key }, 1002);
  assert.strictEqual(opened.part.nonce, 1002);
  await assert.rejects(profile.decrypt(clientKey.key,
    kcrypto.KEY_USAGE.AS_REP_ENCPART, issued.opened.rep.encPart.cipher),
    "the enc-part opened under the UNSTRENGTHENED key");
  const repDoc = await describer.describe(issued.reply, { keys: keys.concat([
    { etype: opened.replyKey.etype, key: opened.replyKey.key,
      label: "the strengthened reply key" }]) });
  const fin = findSection(repDoc, "fast-finished");
  assert.ok(fin, "no fast-finished section");
  assert.strictEqual(field(fin, "fast-finished-ok"), "yes");
  assert.ok(findSection(repDoc, "enc-kdc-rep-part"), "the describer did not " +
    "open the enc-part with the strengthened key");
  log.info("an armored encrypted timestamp got a strengthened AS-REP whose " +
    "KrbFastFinished verifies");

  // c. A PA-OTP-REQUEST for a principal with no OTP token, answering a
  //    challenge the KDC never issued. The KDC must DECODE it and OPEN its
  //    encData under the armor key to reach the refusal it gives — any
  //    earlier refusal names the step that failed.
  const otp = await kfast.buildOtpRequest({ armorKey: armor.armorKey,
    challenge: { nonce: kcrypto.randomBytes(16) }, code: "123456",
    pin: "frontend-service-password" });
  const refused = await kfast.armoredAsExchange({ send: send, armor: armor,
    reqBody: asBody(who, realm, 1003), padata: [otp, offers.cookie] });
  assert.strictEqual(refused.opened.kind, "KRB-ERROR");
  assert.ok(refused.opened.armored, "the OTP refusal was not armored");
  const eText = refused.opened.error.eText || "";
  log.info("the KDC refused the unsolicited OTP answer with " +
    refused.opened.error.error.name + ": " + eText);
  assert.ok(!/does not decode|does not open|must be under the armor key/
    .test(eText), "iya-sts could not read this PA-OTP-REQUEST: " + eText);
  log.debug("Leaving armoredExchangeWithIyaSts().");
}

// An authentication indicator in a ticket: AD-IF-RELEVANT holding AD-CAMMAC,
// as iya-sts's indicatorAuthData() writes it, inside an EncTicketPart the
// describer opens with the service key.
async function ticketShowsTheIndicator(codec) {
  log.debug("Entering ticketShowsTheIndicator().");
  const serviceKey = { etype: 18, key: kcrypto.randomBytes(32),
    label: "the service key" };
  const elements = msgs.encAuthorizationData([{ type: 97,
    data: codec.encIndicators(["otp"]) }]);
  const svc = kcrypto.etypeById(18);
  const cammac = codec.encCammac({ elementsBytes: elements,
    svcVerifier: { enctype: 18, mac: { type: svc.checksumType,
      checksum: await svc.checksum(serviceKey.key, kcrypto.KEY_USAGE.CAMMAC,
        elements) } } });
  const part = msgs.encEncTicketPart({
    flags: [1], key: { etype: 18, key: kcrypto.randomBytes(32) },
    crealm: "EXAMPLE.COM", cname: { type: 1, name: ["bob"] },
    transited: { type: 1, contents: new Uint8Array(0) },
    authtime: new Date(), endtime: new Date(Date.now() + 3600000),
    authorizationData: [{ type: 1, data: msgs.encAuthorizationData([
      { type: 96, data: cammac }]) }]
  });
  const ticket = msgs.encTicket({ realm: "EXAMPLE.COM",
    sname: { type: 2, name: ["HTTP", "webapp1.example.com"] },
    encPart: { etype: 18, kvno: 1, cipher: await svc.encrypt(serviceKey.key,
      kcrypto.KEY_USAGE.KDC_REP_TICKET, part) } });
  const doc = await describer.describe(ticket, { keys: [serviceKey] });
  const ind = findSection(doc, "authentication-indicators");
  assert.ok(ind, "no authentication-indicators section in the ticket");
  assert.strictEqual(field(ind, "authentication-indicator-0"), "otp");
  log.info("a ticket's otp indicator is shown under " +
    "data-section=authentication-indicators");
  // The delegation page's evidence and trail panes open a ticket through
  // describeDelegatedTicket(); the indicator is a section under its summary.
  const summary = await describer.describeDelegatedTicket(ticket,
      [serviceKey]);
  assert.ok(summary.opened, "describeDelegatedTicket did not open it");
  const nested = findSection({ sections: [summary.section] },
      "authentication-indicators");
  assert.ok(nested, "no indicators under the delegated-ticket summary");
  assert.strictEqual(field(nested, "authentication-indicator-0"), "otp");
  log.info("the delegation page's ticket summary shows the otp indicator");
  log.debug("Leaving ticketShowsTheIndicator().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Starting Test run. FAST, OTP and authentication indicators.");
  try {
    await prfAndCf2MatchMit();
    otpTagsAreImplicit();
    const codec = iyaStsCodec();
    await agreesWithIyaStsCodec(codec);
    await describerShowsOtpAndHidesThePin(codec);
    await ticketShowsTheIndicator(codec);
    await armoredExchangeWithIyaSts();
    log.info("Test completed successfully.");
  } catch (error) {
    log.error(error && error.stack ? error.stack : String(error));
    process.exitCode = 1;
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
  log.debug("Leaving test().");
  // iya-sts's modules, loaded in process, keep timers of their own; this job
  // is over when its assertions are.
  process.exit(process.exitCode || 0);
}

const program = new Command();
program
  .name("krb5_fast_otp")
  .description("FAST armor, OTP pre-authentication and authentication " +
      "indicators: vectors, codec cross-check, an exchange with iya-sts.")
  // Accepted and ignored: run-report.js passes --url to every job.
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
      "needs no browser)"))
  .parse(process.argv);

test();
