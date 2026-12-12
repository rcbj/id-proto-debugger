// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: api_krb5_kkdcp.js
//
// api/krb5_kkdcp.js — the MS-KKDCP transport of POST /krb5/kdc (#671).
//
// ---------------------------------------------------------------------------
// What this holds, and why each part is here.
//
//   1. THE ENVELOPE, against bytes worked out by hand from MS-KKDCP 2.2.2 and
//      X.690 rather than against the module's own decoder: an encoder and a
//      decoder written together agree with each other whether or not either
//      is right. Short and long DER lengths both, and every refusal of the
//      strict reader by NAME.
//   2. AN EXCHANGE with an in-process https KDC proxy on loopback, under a
//      certificate from a throwaway root: the request it receives is parsed
//      by a reader written in THIS file, carries the TCP-framed message and
//      the realm, arrives as application/kerberos, and the canned KRB-ERROR
//      it answers comes back as the reply. A proxy whose certificate the
//      caller does not trust is refused unless sslValidate is off.
//   3. THE OUTBOUND POLICY: the same address guard every api fetch uses
//      refuses the proxy on loopback when the policy is on; an http:// URL is
//      refused before anything is sent; a reply over the size cap is refused.
//   4. THE REPLY CHECKS TCP RUNS, on what a proxy hands back: a status that is
//      not 200, a body that is not the envelope, a reserved prefix bit, a
//      declared length over the cap, too few and too many bytes.
//   5. CONCURRENCY: twenty calls at once, each with its own realm and its own
//      message, each getting back the reply the proxy built from ITS request.
//
// The `post` these tests hand the module is built from the api's own guard
// (api/ssrf_guard.js) and connect timeout (api/connect_timeout.js) over
// node's https, because the tests image has no axios. Where the api's axios
// IS installed (a checkout with api/node_modules), section 6 repeats the
// exchange and the size cap through axios with exactly the options
// api/server.js's kkdcpPost() passes. tests/api_connect_timeout.js reads that
// call site for the limits, and the api model fixture (krb5.json) replays the
// handler's refusals against the running api.
//
// No browser and no services: node only.
// ---------------------------------------------------------------------------
const assert = require("assert");
const https = require("https");
const path = require("path");
const { Command, Option } = require("commander");
var appconfig = require(process.env.CONFIG_FILE);

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "api_krb5_kkdcp",
    level: appconfig.LOG_LEVEL || "info" });
log.info("Log initialized. logLevel=" + log.level());

const paths = require("./module_paths.js");
function sharedModule(dir, name) {
  log.debug("Entering sharedModule(). name=" + name);
  const found = paths.requireSharedModule(
    [path.join(__dirname, "..", dir, name), path.join(__dirname, name)],
    dir + "/" + name);
  log.debug("Leaving sharedModule().");
  return found;
}
const kkdcpMod = sharedModule("api", "krb5_kkdcp.js");
const ssrfGuard = sharedModule("api", "ssrf_guard.js");
const connectTimeout = sharedModule("api", "connect_timeout.js");
const keys = sharedModule(path.join("client", "src"), "key_material.js");
const x509 = sharedModule(path.join("client", "src"), "x509.js");

const quiet = { debug() {}, info() {}, warn() {}, error() {} };
const CAP = 4096;

// The smallest messages the pre-flight accepts with a body: an AS-REQ, and a
// KRB-ERROR for the proxy to answer with.
function asReq(tail) {
  log.debug("Entering asReq().");
  const c = Buffer.concat([Buffer.from([0x30, 0x03, 0x02, 0x01, 0x05]),
    tail || Buffer.alloc(0)]);
  log.debug("Leaving asReq().");
  return Buffer.concat([Buffer.from([0x6a, c.length]), c]);
}
function krbError(marker) {
  log.debug("Entering krbError().");
  const c = Buffer.from([0x30, 0x03, 0x02, 0x01, marker & 0x7f]);
  log.debug("Leaving krbError().");
  return Buffer.concat([Buffer.from([0x7e, c.length]), c]);
}
function framed(message) {
  log.debug("Entering framed().");
  const out = Buffer.alloc(4 + message.length);
  out.writeUInt32BE(message.length, 0);
  message.copy(out, 4);
  log.debug("Leaving framed().");
  return out;
}

// An INDEPENDENT reader of the envelope, for the proxy: definite lengths,
// short or long, and nothing else. Deliberately not the module's.
function independentRead(buf) {
  log.debug("Entering independentRead().");
  function tlvAt(off) {
    let len = buf[off + 1];
    let start = off + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let i = 0; i < n; i++) {
        len = len * 256 + buf[start + i];
      }
      start += n;
    }
    return { tag: buf[off], start: start, end: start + len };
  }
  const seq = tlvAt(0);
  assert.strictEqual(seq.tag, 0x30, "the envelope is a SEQUENCE");
  const out = {};
  let off = seq.start;
  while (off < seq.end) {
    const field = tlvAt(off);
    const inner = tlvAt(field.start);
    const value = buf.subarray(inner.start, inner.end);
    if (field.tag === 0xa0) {
      assert.strictEqual(inner.tag, 0x04, "kerb-message is an OCTET STRING");
      out.kerbMessage = Buffer.from(value);
    } else if (field.tag === 0xa1) {
      assert.strictEqual(inner.tag, 0x1b, "target-domain is a GeneralString");
      out.targetDomain = value.toString("latin1");
    }
    off = field.end;
  }
  log.debug("Leaving independentRead().");
  return out;
}

function envelopeAround(kerbMessage) {
  log.debug("Entering envelopeAround().");
  // Hand-built for short lengths only, which is all a canned reply needs.
  assert.ok(kerbMessage.length < 0x7c, "a canned reply stays short");
  const octet = Buffer.concat([Buffer.from([0x04, kerbMessage.length]),
    kerbMessage]);
  const field = Buffer.concat([Buffer.from([0xa0, octet.length]), octet]);
  log.debug("Leaving envelopeAround().");
  return Buffer.concat([Buffer.from([0x30, field.length]), field]);
}

// ---------------------------------------------------------------------------
// A throwaway PKI and proxy.
// ---------------------------------------------------------------------------
async function buildPki() {
  log.debug("Entering buildPki().");
  const rootKey = await keys.generateKeyPair("ec-p256");
  const rootCert = await x509.issueCertificate({
    profile: "root-ca", subject: "CN=KKDCP Test Root,O=idptools",
    subjectPublicKey: rootKey.publicPem, issuerPrivateKey: rootKey.privatePem,
    signatureAlg: "sha256-ecdsa",
    extensions: x509.defaultExtensions("root-ca")
  });
  const leafKey = await keys.generateKeyPair("ec-p256");
  const ext = x509.defaultExtensions("tls-server");
  ext.subjectAltName = { present: true, critical: false,
    names: [{ kind: "dns", value: "localhost" },
            { kind: "ip", value: "127.0.0.1" }] };
  const leafCert = await x509.issueCertificate({
    profile: "tls-server", subject: "CN=localhost,O=idptools",
    subjectPublicKey: leafKey.publicPem,
    issuer: { certificatePem: rootCert.pem, privateKeyPem: rootKey.privatePem,
             keyAlg: "ec-p256" },
    signatureAlg: "sha256-ecdsa", extensions: ext
  });
  log.debug("Leaving buildPki().");
  return { root: rootCert.pem, key: leafKey.privatePem, cert: leafCert.pem };
}

// The proxy. `answer(req, body)` returns { status, type, body }; the default
// is a well-formed reply whose KRB-ERROR carries the request's own last
// content byte, so a caller can tell its reply from another call's.
function startProxy(pki, answer) {
  log.debug("Entering startProxy().");
  const seen = [];
  log.debug("Leaving startProxy().");
  return new Promise(function (resolve) {
    const server = https.createServer({ key: pki.key, cert: pki.cert },
      function (req, res) {
        const chunks = [];
        req.on("data", function (c) {
          chunks.push(c);
        });
        req.on("end", function () {
          const body = Buffer.concat(chunks);
          seen.push({ method: req.method, url: req.url,
            headers: req.headers, body: body });
          let out;
          if (answer) {
            out = answer(req, body);
          } else {
            const parsed = independentRead(body);
            const msg = parsed.kerbMessage.subarray(4);
            const reply = krbError(msg[msg.length - 1]);
            out = { status: 200, type: "application/kerberos",
              body: envelopeAround(framed(reply)) };
          }
          res.writeHead(out.status, { "Content-Type": out.type });
          res.end(out.body);
        });
      });
    server.listen(0, "127.0.0.1", function () {
      resolve({ server: server, port: server.address().port, seen: seen,
        url: "https://localhost:" + server.address().port + "/KdcProxy",
        close: function () {
          server.close();
        } });
    });
  });
}

// The post the module is handed: the api's guard agent and connect timeout
// over node's https, the response capped the way axios caps it (and failing
// with axios's message, which the module translates).
function nodePost(guardConfig, ca) {
  log.debug("Entering nodePost().");
  const guard = ssrfGuard.createGuard(guardConfig, quiet);
  function agentFor(sslValidate) {
    return connectTimeout.withConnectTimeout(guard.createAgent("https",
      { rejectUnauthorized: sslValidate, ca: ca }), 2000, quiet);
  }
  log.debug("Leaving nodePost().");
  return function (url, body, sslValidate) {
    return new Promise(function (resolve, reject) {
      const req = https.request(url, {
        method: "POST", agent: agentFor(sslValidate),
        headers: { "Content-Type": kkdcpMod.MEDIA_TYPE,
          "Content-Length": body.length }
      }, function (res) {
        // Read now: a socket forgets its peer once it is destroyed.
        const remoteAddress = res.socket.remoteAddress;
        const chunks = [];
        let total = 0;
        res.on("data", function (c) {
          total += c.length;
          if (total > CAP) {
            const e = new Error("maxContentLength size of " + CAP +
              " exceeded");
            e.code = "ERR_BAD_RESPONSE";
            res.destroy();
            reject(e);
            return;
          }
          chunks.push(c);
        });
        res.on("end", function () {
          resolve({ status: res.statusCode, statusText: res.statusMessage,
            headers: res.headers, data: Buffer.concat(chunks),
            request: { socket: { remoteAddress: remoteAddress } } });
        });
      });
      req.on("error", reject);
      req.end(body);
    });
  };
}

function kkdcpWith(post) {
  log.debug("Entering kkdcpWith().");
  log.debug("Leaving kkdcpWith().");
  return kkdcpMod.createKkdcp({ maxContentLength: CAP }, quiet,
    { post: post });
}

async function expectCode(promise, code, what) {
  log.debug("Entering expectCode().");
  let error = null;
  try {
    await promise;
  } catch (e) {
    error = e;
  }
  assert.ok(error, what + ": expected " + code + ", and it succeeded");
  assert.strictEqual(error.code, code, what + ": expected " + code +
    ", got " + error.code + " (" + error.message + ")");
  log.debug("Leaving expectCode().");
  return error;
}

// ---------------------------------------------------------------------------
// 1. The envelope.
// ---------------------------------------------------------------------------
function theEnvelopeIsExact() {
  log.debug("Entering theEnvelopeIsExact().");
  // AS-REQ 6a 00 with realm EXAMPLE.COM, worked by hand:
  //   kerb-message  04 06 | 00 00 00 02 6a 00            (8 bytes)
  //   [0]           a0 08 | ...                          (10)
  //   target-domain 1b 0b | "EXAMPLE.COM"                (13)
  //   [1]           a1 0d | ...                          (15)
  //   SEQUENCE      30 19 | 25 bytes
  const expected = Buffer.from("3019a00804060000000" + "26a00a10d1b0b" +
    Buffer.from("EXAMPLE.COM").toString("hex"), "hex");
  const built = kkdcpMod.encodeProxyMessage(Buffer.from([0x6a, 0x00]),
    "EXAMPLE.COM");
  assert.strictEqual(built.toString("hex"), expected.toString("hex"),
    "the envelope for a two-byte AS-REQ in EXAMPLE.COM");
  const back = kkdcpMod.decodeProxyMessage(expected);
  assert.strictEqual(back.kerbMessage.toString("hex"), "000000026a00",
    "kerb-message keeps its length prefix");
  assert.strictEqual(back.targetDomain, "EXAMPLE.COM", "target-domain");
  assert.strictEqual(back.dclocatorHint, null, "no hint");

  // Without a realm, and with a hint of 0x80 (which needs a leading zero).
  assert.strictEqual(kkdcpMod.encodeProxyMessage(Buffer.from([0x6a, 0x00]),
    null, 0x80).toString("hex"), "3010a00804060000000" + "26a00a20402020080",
    "an envelope with dclocator-hint 128 and no realm");

  // A message of 300 bytes: lengths in the long form, 82 01 30 for the
  // message and 82 01 34 for the octet string.
  const big = Buffer.concat([Buffer.from([0x6a, 0x82, 0x01, 0x2c]),
    Buffer.alloc(300, 0x41)]);
  const longEnv = kkdcpMod.encodeProxyMessage(big, "R");
  assert.strictEqual(longEnv.subarray(0, 10).toString("hex"),
    "30820141a0820138" + "0482", "long-form lengths are the shortest form");
  assert.strictEqual(longEnv.subarray(10, 12).toString("hex"), "0134",
    "the octet string holds 4 + 304 bytes");
  const read = independentRead(longEnv);
  assert.strictEqual(read.kerbMessage.subarray(4).toString("hex"),
    big.toString("hex"), "an independent reader finds the message");
  assert.strictEqual(read.targetDomain, "R", "and the realm");
  assert.ok(kkdcpMod.decodeProxyMessage(longEnv).kerbMessage
    .equals(read.kerbMessage), "and so does the module's");

  // The strict reader's refusals, each by what it says.
  const refusals = [
    ["a trailing byte", Buffer.concat([expected, Buffer.from([0])]),
      /follow the KDC-PROXY-MESSAGE/],
    ["not a SEQUENCE", Buffer.from("3100", "hex"),
      /does not start with a SEQ/],
    ["truncated", expected.subarray(0, 10), /declares|truncated/],
    ["an indefinite length", Buffer.from("3080a0020400", "hex"),
      /indefinite/],
    ["a non-minimal length", Buffer.from("308106a00404020000", "hex"),
      /shortest form/],
    ["fields out of order", Buffer.from("300aa1031b0152a00304010a", "hex"),
      /out of order/],
    ["an unknown field", Buffer.from("3004a3020400", "hex"),
      /does not define/],
    ["no kerb-message", Buffer.from("3005a1031b0152", "hex"),
      /kerb-message \[0\] is missing/],
    ["kerb-message not an OCTET STRING", Buffer.from("3004a0020c00", "hex"),
      /not an OCTET STRING/],
    ["bytes after a field's value", Buffer.from("3006a00404000400", "hex"),
      /after its value/]
  ];
  refusals.forEach(function (row) {
    assert.throws(function () {
      kkdcpMod.decodeProxyMessage(row[1]);
    }, row[2], "refused: " + row[0]);
  });
  assert.throws(function () {
    kkdcpMod.encodeProxyMessage(Buffer.from([0x6a, 0x00]), "BADé");
  }, function (e) {
    return e.code === "EKRB5NOREALM";
  }, "a realm that is not printable ASCII is refused");
  log.info("[envelope] OK — hand-worked bytes, long-form lengths, and " +
    refusals.length + " refusals by name.");
  log.debug("Leaving theEnvelopeIsExact().");
}

// ---------------------------------------------------------------------------
// 2. An exchange.
// ---------------------------------------------------------------------------
async function anExchangeOverHttps(pki) {
  log.debug("Entering anExchangeOverHttps().");
  const proxy = await startProxy(pki);
  try {
    const open = { blockPrivateNetworkCalls: false };
    const kkdcp = kkdcpWith(nodePost(open, [pki.root]));
    const message = asReq(Buffer.from([0x33]));
    const result = await kkdcp.send({ url: proxy.url, realm: " ACME.TEST ",
      message: message, sslValidate: true });
    assert.strictEqual(proxy.seen.length, 1, "the proxy was asked once");
    const got = proxy.seen[0];
    assert.strictEqual(got.method, "POST", "a POST");
    assert.strictEqual(got.url, "/KdcProxy", "to the URL's path");
    assert.strictEqual(got.headers["content-type"], "application/kerberos",
      "as application/kerberos");
    const parsed = independentRead(got.body);
    assert.strictEqual(parsed.kerbMessage.toString("hex"),
      framed(message).toString("hex"),
      "kerb-message is the four-byte length and the request");
    assert.strictEqual(parsed.targetDomain, "ACME.TEST",
      "target-domain is the realm, trimmed");
    assert.strictEqual(result.replyMessage, "KRB-ERROR", "the reply named");
    assert.strictEqual(result.reply.toString("hex"),
      krbError(0x33).toString("hex"), "the reply without its prefix");
    assert.strictEqual(result.request.message, "AS-REQ", "the request named");
    assert.strictEqual(result.target.transport, "kkdcp", "transport");
    assert.strictEqual(result.target.host, "localhost", "host from the URL");
    assert.strictEqual(result.target.port, proxy.port, "port from the URL");
    assert.strictEqual(result.target.url, proxy.url, "the URL itself");
    assert.ok(/127\.0\.0\.1/.test(result.target.address),
      "the address actually reached: " + result.target.address);
    assert.strictEqual(result.target.resolved, true, "a name was resolved");
    assert.strictEqual(result.timing.connectMs, null, "no connect timing");

    // A proxy under a root the caller does not hold: refused while the
    // certificate is checked, answered when sslValidate is off.
    const stranger = kkdcpWith(nodePost(open, undefined));
    const e = await expectCode(stranger.send({ url: proxy.url, realm: "R",
      message: message, sslValidate: true }), "EKRB5KKDCPHTTP",
      "an untrusted proxy certificate");
    assert.ok(/certificate|issuer/i.test(e.message), "and says why: " +
      e.message);
    const loose = await stranger.send({ url: proxy.url, realm: "R",
      message: message, sslValidate: false });
    assert.strictEqual(loose.replyMessage, "KRB-ERROR",
      "with sslValidate off the same proxy answers");
  } finally {
    proxy.close();
  }
  log.info("[exchange] OK — envelope, realm, media type and reply over " +
    "https, and the proxy's certificate checked.");
  log.debug("Leaving anExchangeOverHttps().");
}

// ---------------------------------------------------------------------------
// 3. The outbound policy, and what is refused before anything is sent.
// ---------------------------------------------------------------------------
async function theOutboundPolicyApplies(pki) {
  log.debug("Entering theOutboundPolicyApplies().");
  const proxy = await startProxy(pki);
  try {
    const message = asReq();
    const guarded = kkdcpWith(nodePost({}, [pki.root]));
    await expectCode(guarded.send({ url: proxy.url, realm: "R",
      message: message }), "EBLOCKEDADDRESS",
      "a name resolving to loopback, policy on");
    await expectCode(guarded.send({ url: "https://127.0.0.1:" + proxy.port +
      "/KdcProxy", realm: "R", message: message }), "EBLOCKEDADDRESS",
      "a loopback literal, policy on");
    assert.strictEqual(proxy.seen.length, 0, "the proxy was never reached");

    const open = kkdcpWith(nodePost({ blockPrivateNetworkCalls: false },
      [pki.root]));
    await expectCode(open.send({ url: "http://localhost:" + proxy.port +
      "/KdcProxy", realm: "R", message: message }), "EKRB5KKDCPURL",
      "an http URL");
    await expectCode(open.send({ url: "file:///etc/passwd", realm: "R",
      message: message }), "EKRB5KKDCPURL", "a file URL");
    await expectCode(open.send({ url: "", realm: "R", message: message }),
      "EKRB5KKDCPURL", "no URL");
    await expectCode(open.send({ url: "https://u:p@localhost/KdcProxy",
      realm: "R", message: message }), "EKRB5KKDCPURL", "credentials in it");
    await expectCode(open.send({ url: proxy.url, realm: "", message: message }),
      "EKRB5NOREALM", "no realm");
    await expectCode(open.send({ url: proxy.url, realm: "R",
      message: Buffer.from("GET / HTTP/1.1\r\n\r\n") }), "EKRB5NOTKERBEROS",
      "bytes that are not a KDC request");
    await expectCode(open.send({ url: proxy.url, realm: "R",
      message: Buffer.from([0x6e, 0x00]) }), "EKRB5NOTKERBEROS",
      "an AP-REQ, which goes to a service");
    assert.strictEqual(proxy.seen.length, 0,
      "and none of those reached the proxy");
  } finally {
    proxy.close();
  }

  // The size cap, on a proxy that streams more than the cap.
  const flood = await startProxy(pki, function () {
    return { status: 200, type: "application/kerberos",
      body: Buffer.alloc(CAP * 4, 0x30) };
  });
  try {
    const open = kkdcpWith(nodePost({ blockPrivateNetworkCalls: false },
      [pki.root]));
    await expectCode(open.send({ url: flood.url, realm: "R",
      message: asReq() }), "EKRB5REPLYTOOBIG", "a reply over the size cap");
  } finally {
    flood.close();
  }
  log.info("[policy] OK — loopback refused by the shared guard, http and " +
    "other schemes refused, nothing sent for a refusal, and the size cap.");
  log.debug("Leaving theOutboundPolicyApplies().");
}

// ---------------------------------------------------------------------------
// 4. The reply checks.
// ---------------------------------------------------------------------------
async function theReplyIsChecked(pki) {
  log.debug("Entering theReplyIsChecked().");
  const reply = krbError(5);
  const cases = [
    ["a 400 with a text body", { status: 400, type: "text/plain",
      body: Buffer.from("the KDC-PROXY-MESSAGE does not decode") },
      "EKRB5KKDCPSTATUS", /HTTP 400.*does not decode/],
    ["a body that is not the envelope", { status: 200,
      type: "application/kerberos", body: Buffer.from("<html>") },
      "EKRB5KKDCPBADREPLY", /not a KDC-PROXY-MESSAGE/],
    ["the reserved prefix bit", { status: 200, type: "application/kerberos",
      body: envelopeAround(Buffer.concat([Buffer.from([0x80, 0, 0, 7]),
        reply])) }, "EKRB5BADFRAME", /top bit/],
    ["a declared length over the cap", { status: 200,
      type: "application/kerberos", body: envelopeAround(Buffer.concat([
        Buffer.from([0, 0, 0x20, 0]), reply])) }, "EKRB5BADFRAME",
      /over the 4096-byte limit/],
    ["fewer bytes than declared", { status: 200,
      type: "application/kerberos", body: envelopeAround(Buffer.concat([
        Buffer.from([0, 0, 0, 20]), reply])) }, "EKRB5SHORTREPLY",
      /fewer than/],
    ["more bytes than declared", { status: 200,
      type: "application/kerberos", body: envelopeAround(Buffer.concat([
        framed(reply), Buffer.from([0, 0])])) }, "EKRB5BADFRAME",
      /after the message/],
    ["an empty reply", { status: 200, type: "application/kerberos",
      body: envelopeAround(Buffer.from([0, 0, 0, 0])) }, "EKRB5BADFRAME",
      /EMPTY reply/]
  ];
  for (const row of cases) {
    const proxy = await startProxy(pki, function () {
      return row[1];
    });
    try {
      const open = kkdcpWith(nodePost({ blockPrivateNetworkCalls: false },
        [pki.root]));
      const e = await expectCode(open.send({ url: proxy.url, realm: "R",
        message: asReq() }), row[2], row[0]);
      assert.ok(row[3].test(e.message), row[0] + ": " + e.message);
    } finally {
      proxy.close();
    }
  }
  log.info("[reply] OK — " + cases.length + " malformed answers each " +
    "refused by its own check.");
  log.debug("Leaving theReplyIsChecked().");
}

// ---------------------------------------------------------------------------
// 5. Concurrency.
// ---------------------------------------------------------------------------
async function concurrentCallsStayApart(pki) {
  log.debug("Entering concurrentCallsStayApart().");
  // The proxy answers late and out of order, so every call is in flight with
  // the others when its reply comes back.
  const delayed = await new Promise(function (resolve) {
    const server = https.createServer({ key: pki.key, cert: pki.cert },
      function (req, res) {
        const chunks = [];
        req.on("data", function (c) {
          chunks.push(c);
        });
        req.on("end", function () {
          const parsed = independentRead(Buffer.concat(chunks));
          const msg = parsed.kerbMessage.subarray(4);
          const marker = msg[msg.length - 1];
          assert.strictEqual(parsed.targetDomain, "REALM" + marker + ".TEST",
            "each request carries its own realm");
          setTimeout(function () {
            res.writeHead(200, { "Content-Type": "application/kerberos" });
            res.end(envelopeAround(framed(krbError(marker))));
          }, 20 + ((marker * 37) % 60));
        });
      });
    server.listen(0, "127.0.0.1", function () {
      resolve(server);
    });
  });
  try {
    const url = "https://localhost:" + delayed.address().port + "/KdcProxy";
    const open = kkdcpWith(nodePost({ blockPrivateNetworkCalls: false },
      [pki.root]));
    const calls = [];
    for (let i = 1; i <= 20; i++) {
      calls.push(open.send({ url: url, realm: "REALM" + i + ".TEST",
        message: asReq(Buffer.from([i])) }));
    }
    const results = await Promise.all(calls);
    results.forEach(function (r, idx) {
      assert.strictEqual(r.reply.toString("hex"),
        krbError(idx + 1).toString("hex"),
        "call " + (idx + 1) + " got its own reply");
    });
  } finally {
    delayed.close();
  }
  log.info("[concurrency] OK — twenty calls at once, each with its own " +
    "realm and its own reply.");
  log.debug("Leaving concurrentCallsStayApart().");
}

// ---------------------------------------------------------------------------
// 6. Through axios, as api/server.js calls it, where axios is installed.
// ---------------------------------------------------------------------------
async function throughAxiosWhereInstalled(pki) {
  log.debug("Entering throughAxiosWhereInstalled().");
  let axiosLib = null;
  try {
    axiosLib = require(path.join(__dirname, "..", "api", "node_modules",
      "axios"));
  } catch (e) {
    log.info("[axios] the api's axios is not installed here; skipping this " +
      "section. (" + e.code + ")");
    log.debug("Leaving throughAxiosWhereInstalled().");
    return;
  }
  const axios = axiosLib.create();
  const guard = ssrfGuard.createGuard({ blockPrivateNetworkCalls: false },
    quiet);
  guard.install(axios);
  const agent = connectTimeout.withConnectTimeout(guard.createAgent("https",
    { rejectUnauthorized: true, ca: [pki.root] }), 2000, quiet);
  function post(url, envelope) {
    return axios.post(url, envelope, {
      responseType: "arraybuffer", timeout: 5000, maxContentLength: CAP,
      maxRedirects: 5, validateStatus: function () {
        return true;
      },
      httpsAgent: agent,
      headers: { "Content-Type": kkdcpMod.MEDIA_TYPE,
        "Accept": kkdcpMod.MEDIA_TYPE }
    });
  }
  const proxy = await startProxy(pki);
  const flood = await startProxy(pki, function () {
    return { status: 200, type: "application/kerberos",
      body: Buffer.alloc(CAP * 4, 0x30) };
  });
  try {
    const kkdcp = kkdcpWith(post);
    const result = await kkdcp.send({ url: proxy.url, realm: "AX.TEST",
      message: asReq(Buffer.from([0x21])) });
    assert.strictEqual(result.reply.toString("hex"),
      krbError(0x21).toString("hex"), "the reply through axios");
    assert.strictEqual(independentRead(proxy.seen[0].body).targetDomain,
      "AX.TEST", "the realm through axios");
    assert.strictEqual(proxy.seen[0].headers["content-type"],
      "application/kerberos", "the media type through axios");
    await expectCode(kkdcp.send({ url: flood.url, realm: "R",
      message: asReq() }), "EKRB5REPLYTOOBIG",
      "axios's own size cap, translated");
  } finally {
    proxy.close();
    flood.close();
  }
  log.info("[axios] OK — the exchange and the size cap through axios.");
  log.debug("Leaving throughAxiosWhereInstalled().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Starting Test run. Verifying api/krb5_kkdcp.js (MS-KKDCP).");
  theEnvelopeIsExact();
  const pki = await buildPki();
  await anExchangeOverHttps(pki);
  await theOutboundPolicyApplies(pki);
  await theReplyIsChecked(pki);
  await concurrentCallsStayApart(pki);
  await throughAxiosWhereInstalled(pki);
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("api_krb5_kkdcp")
  .description("Verify the Kerberos relay's MS-KKDCP transport: the " +
      "envelope, the outbound policy, the reply checks and concurrency.")
  // Accepted and ignored: run-report.js passes --url to every job.
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
      "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
