// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: krb5_delegation_chain.js
//
// ---------------------------------------------------------------------------
// The protocol half of the delegation page's multi-hop chain (#670), with no
// browser and no KDC.
//
// The chain the page drives is bob -> HTTP/webapp1 -> HTTP/apigw1 ->
// HTTP/esb1 -> HTTP/sp1, every hop an S4U2Proxy made by the service the
// previous ticket was FOR, with that ticket as its evidence. Three things make
// that possible and each is checked here where nothing but node is needed:
//
//  * **A service's own TGT from its keytab** (`kinit -k`): keytabKeysFor()
//    picks the keys of one principal, the newest kvno of each etype and the
//    strongest first; keytabAsExchange() makes the two AS round trips against
//    a KDC written in this file — which checks the PA-ENC-TIMESTAMP at key
//    usage 1 under the keytab key, exactly as a real one does — and hands back
//    a TGT in readTgsRep()'s shape. A KDC that holds only another etype, a
//    stale key and a nonce that does not match are each reported.
//  * **Any ticket as evidence**: an S4U2Proxy request built with a DELEGATED
//    ticket (the previous hop's result) carries that ticket's bytes unchanged
//    as additional-tickets[0], with cname-in-addl-tkt set.
//  * **The trail rendered**: S4U_DELEGATION_INFO in a PAC is a section of the
//    describer's document with stable fields — `s4u-target`,
//    `s4u-transited-0` oldest first, `pac-user`, `pac-requestor-sid` — both
//    in describe() and in describeDelegatedTicket(), the page's summary; and
//    without the target's key the summary says whose keytab opens it.
//
// Mutation-tested: the DELEGATION_INFO section removed from describePac (C1,
// C2 red), the transited list reversed (C1, C3 red), keytabKeysFor() keeping
// the oldest kvno (A2 red), the key usage of the timestamp changed (B1 red),
// the nonce check removed (B4 red).
// ---------------------------------------------------------------------------
const assert = require("assert");
const { Command, Option } = require("commander");
const paths = require("./module_paths.js");
var appconfig = require(process.env.CONFIG_FILE);

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "krb5_delegation_chain",
    level: appconfig.LOG_LEVEL || "info" });
log.info("Log initialized. logLevel=" + log.level());

function shared(name) {
  return paths.requireSharedModule(
    [__dirname + "/../common/krb5/" + name, __dirname + "/" + name], name);
}
var prim = shared("krb5_primitives.js");
var msgs = shared("krb5_messages.js");
var kcrypto = shared("krb5_crypto.js");
var describe = shared("krb5_describe.js");
var kpac = shared("krb5_pac.js");
var client = shared("krb5_client.js");

const REALM = "EXAMPLE.COM";
const DOMAIN = "S-1-5-21-1004336348-1177238915-682003330";
const b64 = (b) => Buffer.from(prim.toBytes(b)).toString("base64");

function allRows(doc) {
  log.debug("Entering allRows().");
  const out = [];
  (function walk(sections) {
    (sections || []).forEach(function (s) {
      (s.rows || []).forEach(function (r) {
        out.push(r);
      });
      walk(s.sections);
    });
  })(doc.sections);
  log.debug("Leaving allRows().");
  return out;
}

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

function field(rows, name) {
  log.debug("Entering field(). " + name);
  const found = rows.filter(function (r) {
    return r.field === name;
  });
  log.debug("Leaving field(). " + found.length);
  return found[0] || null;
}

// A keytab entry as krb5_keytab.js's parseKeytab() hands one back.
function entry(principal, realm, kvno, etype, key) {
  log.debug("Entering entry().");
  log.debug("Leaving entry().");
  return {
    realm: realm,
    components: principal.split("/"),
    principal: principal + "@" + realm,
    kvno: kvno,
    etype: etype,
    etypeName: kcrypto.etypeName(etype),
    supported: true,
    key: key
  };
}

// ---------------------------------------------------------------------------
// A ticket for HTTP/sp1 that came out of three S4U2Proxy hops.
// ---------------------------------------------------------------------------
async function delegatedTicket(serviceKey, withDelegation) {
  log.debug("Entering delegatedTicket().");
  const e = kcrypto.etypeById(18);
  const now = new Date(Date.UTC(2026, 11, 12, 12, 0, 0));
  const spec = {
    serverKey: { etype: 18, key: serviceKey },
    kdcKey: { etype: 18, key: kcrypto.randomBytes(32) },
    logonInfo: {
      logonTime: now,
      effectiveName: "bob",
      fullName: "Bob Example",
      logonServer: "DC01",
      logonDomainName: "EXAMPLE",
      logonDomainId: DOMAIN,
      userId: 1105,
      primaryGroupId: 513,
      groups: [{ relativeId: 513 }],
      userAccountControl: 0x00000010
    },
    clientInfo: { name: "bob", clientId: now },
    upnDns: { upn: "bob@example.com", dnsDomainName: REALM },
    requestorSid: DOMAIN + "-1105"
  };
  if (withDelegation) {
    spec.delegationInfo = {
      s4u2proxyTarget: "HTTP/sp1.example.com",
      transitedServices: [
        "HTTP/webapp1.example.com@" + REALM,
        "HTTP/apigw1.example.com@" + REALM,
        "HTTP/esb1.example.com@" + REALM
      ]
    };
  }
  const pacBytes = await kpac.buildPac(spec);
  const ticket = msgs.encTicket({
    realm: REALM,
    sname: { type: 2, name: ["HTTP", "sp1.example.com"] },
    encPart: {
      etype: 18,
      cipher: await e.encrypt(serviceKey, kcrypto.KEY_USAGE.KDC_REP_TICKET,
        msgs.encEncTicketPart({
          flags: [msgs.TICKET_FLAG.FORWARDABLE,
            msgs.TICKET_FLAG.OK_AS_DELEGATE],
          key: { etype: 18, key: kcrypto.randomBytes(32) },
          crealm: REALM,
          cname: { type: 1, name: ["bob"] },
          authtime: now,
          endtime: new Date(now.getTime() + 10 * 3600 * 1000),
          authorizationData: kpac.wrapPacAsAuthorizationData(pacBytes)
        }))
    }
  });
  log.debug("Leaving delegatedTicket().");
  return ticket;
}

// A: which keys of a keytab are this principal's, and in what order.
function keytabKeysArePickedPerPrincipal() {
  log.debug("Entering keytabKeysArePickedPerPrincipal().");
  const k = function (n) {
    return new Uint8Array(32).fill(n);
  };
  const entries = [
    entry("HTTP/apigw1.example.com", REALM, 2, 17, new Uint8Array(16)
      .fill(1)),
    entry("HTTP/apigw1.example.com", REALM, 2, 18, k(2)),
    entry("HTTP/apigw1.example.com", REALM, 3, 18, k(3)),
    entry("HTTP/webapp1.example.com", REALM, 4, 18, k(4)),
    entry("HTTP/apigw1.example.com", "OTHER.COM", 9, 18, k(9))
  ];
  entries.push(Object.assign(entry("HTTP/apigw1.example.com", REALM, 5, 99,
      k(5)), { supported: false }));
  const keys = client.keytabKeysFor(entries, "HTTP/apigw1.example.com",
      "example.com");
  // A1: the realm matched in either case, another principal's and another
  // realm's keys and an unsupported etype left out.
  assert.deepStrictEqual(keys.map(function (x) {
    return x.etype;
  }), [18, 17], "A1: AES-256 before AES-128, one key per etype, nothing " +
      "of another principal or realm: " + JSON.stringify(keys));
  // A2: the newest kvno of an etype wins — the KDC holds only the new key.
  assert.strictEqual(keys[0].kvno, 3, "A2: the kvno 3 key, not kvno 2");
  assert.strictEqual(keys[0].key[0], 3, "A2: and its bytes");
  assert.ok(/HTTP\/apigw1\.example\.com@EXAMPLE\.COM/.test(keys[0].label),
      "A3: labelled with its principal: " + keys[0].label);
  assert.strictEqual(client.keytabKeysFor(entries, "HTTP/nobody", REALM)
    .length, 0, "A4: nothing for a principal the keytab does not hold");
  log.info("A: keytabKeysFor() picks one principal's newest keys, " +
      "strongest first.");
  log.debug("Leaving keytabKeysArePickedPerPrincipal().");
}

// A KDC in miniature: PREAUTH_REQUIRED naming the etypes it holds, then a
// TGT under the client's key once the timestamp opens at usage 1 — the check
// a real KDC makes, so a timestamp at the wrong usage is refused here too.
function kdcWithKey(clientKeys, options) {
  log.debug("Entering kdcWithKey().");
  const opts = options || {};
  const asn1 = shared("krb5_asn1.js");
  const seen = [];
  const krbtgtKey = kcrypto.randomBytes(32);
  const offered = opts.offered || Object.keys(clientKeys).map(Number);
  async function send(bytes) {
    log.debug("Entering send().");
    const req = msgs.readKdcReq(bytes);
    seen.push(req);
    const now = new Date();
    const err = function (code, eData) {
      log.debug("Entering err().");
      log.debug("Leaving err().");
      return msgs.encKrbError({
        stime: now,
        errorCode: code,
        realm: REALM,
        sname: { type: 2, name: ["krbtgt", REALM] },
        eData: eData || null
      });
    };
    const ts = req.padata.filter(function (pa) {
      return pa.type === msgs.PA_TYPE.ENC_TIMESTAMP;
    })[0];
    if (!ts) {
      const info = msgs.encEtypeInfo2(offered.map(function (et) {
        return { etype: et, salt: REALM + "HTTPapigw1.example.com" };
      }));
      log.debug("Leaving send(). PREAUTH_REQUIRED.");
      return err(25, asn1.encSequenceOf([msgs.encPaData({
        type: msgs.PA_TYPE.ETYPE_INFO2, value: info })]));
    }
    const enc = msgs.readEncryptedData(asn1.readTlv(ts.value, 0));
    const key = clientKeys[enc.etype];
    try {
      const plain = await kcrypto.etypeById(enc.etype).decrypt(key,
          kcrypto.KEY_USAGE.AS_REQ_PA_ENC_TIMESTAMP, enc.cipher);
      msgs.readPaEncTsEnc(plain);
    } catch (e) {
      log.debug("Caught in send(): " + ((e && e.message) || e));
      log.debug("Leaving send(). PREAUTH_FAILED.");
      return err(24);
    }
    const sessionKey = kcrypto.randomBytes(32);
    const flags = [msgs.TICKET_FLAG.FORWARDABLE, msgs.TICKET_FLAG.RENEWABLE,
      msgs.TICKET_FLAG.INITIAL, msgs.TICKET_FLAG.PRE_AUTHENT];
    const endtime = new Date(now.getTime() + 10 * 3600 * 1000);
    const ticket = {
      realm: REALM,
      sname: { type: 2, name: ["krbtgt", REALM] },
      encPart: {
        etype: 18,
        cipher: await kcrypto.etypeById(18).encrypt(krbtgtKey,
          kcrypto.KEY_USAGE.KDC_REP_TICKET, msgs.encEncTicketPart({
            flags: flags,
            key: { etype: 18, key: sessionKey },
            crealm: REALM,
            cname: req.reqBody.cname,
            authtime: now,
            endtime: endtime
          }))
      }
    };
    const part = msgs.encEncKdcRepPart({
      key: { etype: 18, key: sessionKey },
      lastReq: [],
      nonce: opts.wrongNonce ? req.reqBody.nonce + 1 : req.reqBody.nonce,
      flags: flags,
      authtime: now,
      endtime: endtime,
      srealm: REALM,
      sname: { type: 2, name: ["krbtgt", REALM] }
    });
    log.debug("Leaving send(). AS-REP.");
    return msgs.encKdcRep({
      msgType: msgs.MSG_TYPE.AS_REP,
      crealm: REALM,
      cname: req.reqBody.cname,
      ticket: ticket,
      encPart: {
        etype: enc.etype,
        cipher: await kcrypto.etypeById(enc.etype).encrypt(key,
          kcrypto.KEY_USAGE.AS_REP_ENCPART, part)
      }
    });
  }
  log.debug("Leaving kdcWithKey().");
  return { send: send, seen: seen };
}

// B: kinit -k against that KDC.
async function aServiceGetsItsTgtFromItsKeytab() {
  log.debug("Entering aServiceGetsItsTgtFromItsKeytab().");
  const key18 = kcrypto.randomBytes(32);
  const keys = [{ etype: 18, key: key18, kvno: 3, label: "apigw1 aes256" }];

  const kdc = kdcWithKey({ 18: key18 });
  const out = await client.keytabAsExchange({
    send: kdc.send,
    principal: "HTTP/apigw1.example.com",
    realm: REALM,
    keys: keys
  });
  assert.ok(out.tgt && out.tgt.ok, "B1: a TGT: " + out.error);
  assert.strictEqual(kdc.seen.length, 2, "B1: two round trips");
  assert.strictEqual(kdc.seen[0].padata.filter(function (pa) {
    return pa.type === msgs.PA_TYPE.ENC_TIMESTAMP;
  }).length, 0, "B1: the first carries no timestamp");
  assert.deepStrictEqual(kdc.seen[1].reqBody.cname.name,
      ["HTTP", "apigw1.example.com"], "B2: the service's two components");
  assert.strictEqual(kdc.seen[1].reqBody.cname.type,
      msgs.NAME_TYPE.SRV_HST, "B2: named as a service host");
  assert.ok(kdc.seen[1].reqBody.kdcOptions.indexOf(
      msgs.KDC_OPTION.FORWARDABLE) !== -1, "B2: FORWARDABLE asked for, " +
      "which every hop of classic delegation needs");
  assert.strictEqual(msgs.principalToString(out.tgt.service,
      out.tgt.serviceRealm), "krbtgt/" + REALM + "@" + REALM,
      "B3: a ticket-granting ticket");
  assert.ok(out.tgt.flagNames.indexOf("forwardable") !== -1,
      "B3: with its flags as names");
  assert.strictEqual(out.chosen.kvno, 3, "B3: the key used is reported");

  // B4: a reply whose nonce is not the request's is refused.
  const replay = kdcWithKey({ 18: key18 }, { wrongNonce: true });
  await assert.rejects(client.keytabAsExchange({
    send: replay.send,
    principal: "HTTP/apigw1.example.com",
    realm: REALM,
    keys: keys
  }), /nonce/, "B4: a nonce mismatch is refused");

  // B5: a stale keytab — the KDC's key is another — is the KDC's refusal.
  const stale = kdcWithKey({ 18: kcrypto.randomBytes(32) });
  const refused = await client.keytabAsExchange({
    send: stale.send,
    principal: "HTTP/apigw1.example.com",
    realm: REALM,
    keys: keys
  });
  assert.ok(!refused.tgt, "B5: no TGT on a stale key");
  assert.strictEqual(refused.krbError.errorCode, 24,
      "B5: KDC_ERR_PREAUTH_FAILED reported");

  // B6: no etype in common is said, and nothing is sent a second time.
  const other = kdcWithKey({ 17: new Uint8Array(16) }, { offered: [17] });
  const none = await client.keytabAsExchange({
    send: other.send,
    principal: "HTTP/apigw1.example.com",
    realm: REALM,
    keys: keys
  });
  assert.ok(!none.tgt && /none in common/.test(none.error),
      "B6: no etype in common: " + none.error);
  assert.strictEqual(other.seen.length, 1, "B6: one round trip only");

  await assert.rejects(client.keytabAsExchange({
    send: kdc.send,
    principal: "HTTP/apigw1.example.com",
    realm: REALM,
    keys: []
  }), /no key/, "B7: an empty key list is refused before anything is sent");
  log.info("B: keytabAsExchange() is kinit -k: two round trips, the " +
      "TGT, and each refusal named.");
  log.debug("Leaving aServiceGetsItsTgtFromItsKeytab().");
}

// The next hop presents the ticket it received.
async function aDelegatedTicketIsTheNextHopsEvidence() {
  log.debug("Entering aDelegatedTicketIsTheNextHopsEvidence().");
  const received = await delegatedTicket(kcrypto.randomBytes(32), true);
  const tgt = {
    ticket: msgs.readTicket(msgs.encTicket({
      realm: REALM,
      sname: { type: 2, name: ["krbtgt", REALM] },
      encPart: { etype: 18, cipher: kcrypto.randomBytes(80) }
    })),
    sessionKey: kcrypto.randomBytes(32),
    etype: 18,
    client: { type: 1, name: ["HTTP", "esb1.example.com"] },
    realm: REALM
  };
  const built = await client.buildS4u2ProxyReq({
    tgt: tgt,
    evidenceTicket: msgs.readTicket(received),
    sname: { type: 2, name: ["HTTP", "sp1.example.com"] },
    realm: REALM
  });
  const req = msgs.readKdcReq(built.request);
  assert.ok(req.reqBody.additionalTickets &&
      req.reqBody.additionalTickets.length === 1,
      "D1: one additional ticket");
  assert.strictEqual(prim.toHex(msgs.encTicket(
      req.reqBody.additionalTickets[0])), prim.toHex(received),
      "D1: the received ticket's bytes, unchanged — the KDC checks its " +
      "checksum over exactly these");
  assert.ok(req.reqBody.kdcOptions.indexOf(
      msgs.KDC_OPTION.CNAME_IN_ADDL_TKT) !== -1, "D2: cname-in-addl-tkt");
  log.info("D: an S4U2Proxy result is presented as the next hop's " +
      "evidence, byte for byte.");
  log.debug("Leaving aDelegatedTicketIsTheNextHopsEvidence().");
}

// C: S4U_DELEGATION_INFO on screen, with its stable fields.
async function theDelegationTrailIsRendered() {
  log.debug("Entering theDelegationTrailIsRendered().");
  const spKey = kcrypto.randomBytes(32);
  const ticket = await delegatedTicket(spKey, true);
  const keys = [{ etype: 18, key: spKey, label: "HTTP/sp1's keytab key" }];

  const doc = await describe.describe(b64(ticket), { keys: keys });
  const section = allSections(doc).filter(function (s) {
    return s.hook === "s4u-delegation-info";
  })[0];
  assert.ok(section, "C1: an S4U_DELEGATION_INFO section. Sections: " +
      allSections(doc).map(function (s) {
        return s.title;
      }).join(" | "));
  assert.strictEqual(field(section.rows, "s4u-target").value,
      "HTTP/sp1.example.com", "C1: the bare target");
  ["HTTP/webapp1.example.com@", "HTTP/apigw1.example.com@",
    "HTTP/esb1.example.com@"].forEach(function (name, i) {
    assert.strictEqual(field(section.rows, "s4u-transited-" + i).value,
        name + REALM, "C1: transited " + i + " oldest first");
  });
  assert.strictEqual(field(section.rows, "s4u-transited-count").value, "3",
      "C1: the count");
  const rows = allRows(doc);
  assert.strictEqual(field(rows, "pac-user").value, "bob", "C2: pac-user");
  assert.strictEqual(field(rows, "pac-requestor-sid").value, DOMAIN +
      "-1105", "C2: pac-requestor-sid");
  assert.ok(/^bob@EXAMPLE\.COM\b/.test(field(rows, "cname").value),
      "C2: cname: " + field(rows, "cname").value);
  const flags = field(rows, "flags");
  assert.ok(flags.flagList.indexOf("forwardable") !== -1 &&
      flags.flagList.indexOf("ok-as-delegate") !== -1,
      "C2: the flags as a list, for the page's chips: " + flags.flagList);
  assert.ok(allSections(doc).some(function (s) {
    return s.hook === "pac";
  }), "C2: the PAC section is hooked");

  // C3: the page's summary of the same ticket.
  const summary = await describe.describeDelegatedTicket(ticket, keys);
  assert.ok(summary.opened, "C3: opened");
  assert.strictEqual(summary.section.hook, "delegation-summary",
      "C3: its hook");
  assert.deepStrictEqual(summary.delegation, {
    s4u2proxyTarget: "HTTP/sp1.example.com",
    transitedServices: ["HTTP/webapp1.example.com@" + REALM,
      "HTTP/apigw1.example.com@" + REALM, "HTTP/esb1.example.com@" + REALM]
  }, "C3: the trail as data");
  ["ticket-sname", "cname", "flags", "pac-user", "pac-user-sid",
    "pac-requestor-sid", "s4u-target", "s4u-transited-0",
    "s4u-transited-2"].forEach(function (name) {
    assert.ok(field(summary.section.rows, name), "C3: field " + name);
  });

  // C4: without the target's key, it says whose keytab opens it.
  const closed = await describe.describeDelegatedTicket(ticket,
      [{ etype: 18, key: kcrypto.randomBytes(32), label: "another key" }]);
  assert.ok(!closed.opened, "C4: not opened");
  assert.ok(/HTTP\/sp1\.example\.com@EXAMPLE\.COM's keytab/.test(
      field(closed.section.rows, "ticket-opened").note),
      "C4: names the keytab: " + field(closed.section.rows,
          "ticket-opened").note);

  // C5: a ticket with no S4U2Proxy behind it says so.
  const plain = await describe.describeDelegatedTicket(
      await delegatedTicket(spKey, false), keys);
  assert.ok(plain.opened && plain.delegation === null &&
      field(plain.section.rows, "s4u-absent"), "C5: no trail, said");
  log.info("C: S4U_DELEGATION_INFO is rendered with stable fields, oldest " +
      "hop first.");
  log.debug("Leaving theDelegationTrailIsRendered().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Starting Test run. Verifying the delegation chain's protocol " +
      "half (#670).");
  keytabKeysArePickedPerPrincipal();
  await aServiceGetsItsTgtFromItsKeytab();
  await aDelegatedTicketIsTheNextHopsEvidence();
  await theDelegationTrailIsRendered();
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("krb5_delegation_chain")
  .description("Verify the delegation page's multi-hop chain: kinit -k, " +
      "any ticket as evidence, and S4U_DELEGATION_INFO rendered.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
      "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
