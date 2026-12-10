// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: api_ldap_session.js
//
// api/ldap_sessions.js and the half of api/ldap_client.js it stands on: an
// LDAP connection held open across requests, a client certificate in the
// TLS handshake, and the SASL EXTERNAL bind (RFC 4513 section 5.2.1.2).
//
// ---------------------------------------------------------------------------
// WHY THIS TEST EXISTS
//
// A session is the first piece of state this api keeps for a caller that is
// a SOCKET rather than a row, in a service many browsers share at once. So
// most of what is asserted here is not LDAP at all but the bounds
// api/ldap_sessions.js argues at its top, each driven against the real
// thing rather than a stub:
//
//   * the bind belongs to the CONNECTION (RFC 4511 section 4.2): two
//     operations on one session run as whoever the one bind made it, which
//     the directory below reports back in every entry it returns;
//   * two sessions opened and driven in parallel never see each other's
//     identity;
//   * a second operation on a busy session is REFUSED (409), never
//     interleaved, and an unbind during one is refused the same way;
//   * a session is driven only with its own secret (401 otherwise), and an
//     id alone is worth nothing;
//   * the caps hold under a burst of opens in one tick, and a refused open
//     gives its place back;
//   * the idle timeout and the lifetime CLOSE THE SOCKET — the directory
//     below counts its connections, so a session merely forgotten with its
//     descriptor open fails here;
//   * a connection the directory drops is reported as the server closing it,
//     whether it was idle or mid-operation;
//   * every guard a one-shot call has still applies (scheme, port allowlist,
//     address policy, verification on by default, the TLS material checks,
//     the entry cap), because the session opens through the same code.
//
// And the SASL EXTERNAL bind, which ldapjs's client cannot send: it is
// encoded by api/ldap_client.js's SaslBindOut and sent through the client's
// own `_send`. The directory here is the fork's own SERVER, created with
// `saslMechanisms` (the option iya-sts's directory uses), so the bytes are
// decoded by the same code iya-sts decodes them with.
//
// No browser and no services: node only, every listener a throwaway on
// 127.0.0.1. ldapjs is the api's own (api/node_modules) in a checkout and
// iya-sts's copy of the same fork in the tests image (./sts/node_modules),
// which is the library that image already carries; there the two api modules
// are in ./ldap_api/ (tests/Dockerfile says why).
// ---------------------------------------------------------------------------
const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const childProcess = require("child_process");
const { Command, Option } = require("commander");
var appconfig = require(process.env.CONFIG_FILE);

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "api_ldap_session",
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

// Make `ldapjs` resolvable from wherever api/ldap_client.js was found. In a
// checkout it is beside it (api/node_modules); in the tests image the module
// is copied flat and the library is iya-sts's (./sts/node_modules).
function ldapjsReachable() {
  log.debug("Entering ldapjsReachable().");
  const candidates = [
    path.join(__dirname, "..", "api", "node_modules"),
    path.join(__dirname, "sts", "node_modules")
  ];
  for (const dir of candidates) {
    if (!fs.existsSync(path.join(dir, "ldapjs", "package.json"))) {
      continue;
    }
    const existing = process.env.NODE_PATH ?
        process.env.NODE_PATH.split(path.delimiter) : [];
    if (existing.indexOf(dir) < 0) {
      process.env.NODE_PATH = existing.concat([dir]).join(path.delimiter);
      require("module").Module._initPaths();
    }
    log.debug("Leaving ldapjsReachable(). " + dir);
    return dir;
  }
  log.debug("Leaving ldapjsReachable(). Not found.");
  throw new Error("ldapjs is not installed where this test looks (" +
    candidates.join(", ") + "). In a checkout: `git submodule update " +
    "--init` and `cd api && npm ci`.");
}

const LDAPJS_DIR = ldapjsReachable();
const ldapjs = require(path.join(LDAPJS_DIR, "ldapjs"));
// In a checkout, api/; in the tests image, ./ldap_api/ beside this file.
function apiModule(name) {
  log.debug("Entering apiModule(). name=" + name);
  const found = paths.requireSharedModule(
    [path.join(__dirname, "..", "api", name),
     path.join(__dirname, "ldap_api", name)], "api/" + name);
  log.debug("Leaving apiModule().");
  return found;
}

const ldapClientModule = apiModule("ldap_client.js");
const ldapSessionsModule = apiModule("ldap_sessions.js");
const keys = sharedModule(path.join("client", "src"), "key_material.js");
const x509 = sharedModule(path.join("client", "src"), "x509.js");

const OPEN_GUARD = { enabled: false, blockedRangeFor: function () {
  return null;
} };
const BASE = "dc=test";
const ALICE = "cn=alice,ou=people," + BASE;
const ADMIN = "cn=admin," + BASE;

function sleep(ms) {
  log.debug("Entering sleep(). ms=" + ms);
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// ---------------------------------------------------------------------------
// The PKI: one root, a server certificate for 127.0.0.1 and localhost, a
// client certificate for alice, and one from a root nobody trusts.
// ---------------------------------------------------------------------------
var pki = null;

async function buildPki() {
  log.debug("Entering buildPki().");
  if (pki) {
    log.debug("Leaving buildPki(). Cached.");
    return pki;
  }
  async function root(name) {
    log.debug("Entering root(). name=" + name);
    const key = await keys.generateKeyPair("ec-p256");
    const cert = await x509.issueCertificate({
      profile: "root-ca", subject: "CN=" + name + ",O=idptools",
      subjectPublicKey: key.publicPem, issuerPrivateKey: key.privatePem,
      signatureAlg: "sha256-ecdsa",
      extensions: x509.defaultExtensions("root-ca")
    });
    log.debug("Leaving root().");
    return { key: key, cert: cert };
  }
  async function leaf(ca, profile, cn, sanNames) {
    log.debug("Entering leaf(). cn=" + cn);
    const key = await keys.generateKeyPair("ec-p256");
    const ext = x509.defaultExtensions(profile);
    if (sanNames) {
      ext.subjectAltName = { present: true, critical: false,
                            names: sanNames };
    }
    const cert = await x509.issueCertificate({
      profile: profile, subject: "CN=" + cn + ",O=idptools",
      subjectPublicKey: key.publicPem,
      issuer: { certificatePem: ca.cert.pem, privateKeyPem: ca.key.privatePem,
               keyAlg: "ec-p256" },
      signatureAlg: "sha256-ecdsa", extensions: ext
    });
    log.debug("Leaving leaf().");
    return { key: key, cert: cert };
  }
  const ourRoot = await root("LDAP Session Test Root CA");
  const otherRoot = await root("Somebody Else's Root CA");
  pki = {
    root: ourRoot,
    server: await leaf(ourRoot, "tls-server", "localhost",
      [{ kind: "dns", value: "localhost" },
       { kind: "ip", value: "127.0.0.1" }]),
    alice: await leaf(ourRoot, "tls-client", "alice"),
    stranger: await leaf(otherRoot, "tls-client", "stranger")
  };
  log.debug("Leaving buildPki().");
  return pki;
}

// ---------------------------------------------------------------------------
// The directory: the fork's own server over TLS, asking for a client
// certificate, accepting SASL EXTERNAL, and saying in every entry it
// returns who the connection asking is bound as.
// ---------------------------------------------------------------------------
var directory = null;

async function startDirectory() {
  log.debug("Entering startDirectory().");
  const p = await buildPki();
  const quiet = { trace() {}, debug() {}, info() {}, warn() {}, error() {},
                  fatal() {}, child() {
                    return this;
                  } };
  const state = { opened: 0, closed: 0, sockets: new Set(),
                  slowMs: 400, entries: 5 };
  const server = ldapjs.createServer({
    log: quiet,
    certificate: p.server.cert.pem,
    key: p.server.key.privatePem,
    // Asked for, verified by node against our root, and judged in the bind
    // handler — the arrangement a directory has when a certificate is one
    // way in among several.
    requestCert: true,
    rejectUnauthorized: false,
    ca: [p.root.cert.pem],
    saslMechanisms: ["EXTERNAL"],
    bindDnFromHandler: true,
    encodeErrorMessage: true
  });
  server.on("connection", function () {
    log.debug("The directory accepted a connection.");
  });
  server.server.on("secureConnection", function (socket) {
    state.opened++;
    state.sockets.add(socket);
    socket.on("close", function () {
      state.closed++;
      state.sockets.delete(socket);
    });
  });

  server.bind("", function (req, res, next) {
    if (req.authentication === "sasl") {
      const socket = req.connection;
      const cert = socket.getPeerCertificate ? socket.getPeerCertificate()
                                             : null;
      if (!cert || !cert.subject) {
        res.errorMessage = "no client certificate was presented";
        return next(new ldapjs.InappropriateAuthenticationError(
          "no client certificate was presented"));
      }
      if (!socket.authorized) {
        return next(new ldapjs.InvalidCredentialsError(
          "the client certificate does not verify: " +
          socket.authorizationError));
      }
      const dn = "cn=" + cert.subject.CN + ",ou=people," + BASE;
      const authzId = req.saslCredentials
        ? req.saslCredentials.toString("utf8") : null;
      if (authzId !== null && authzId !== "dn:" + dn &&
          authzId !== "u:" + cert.subject.CN) {
        return next(new ldapjs.InsufficientAccessRightsError(
          "authzId " + authzId + " names somebody else"));
      }
      res.bindDN = dn;
      res.end();
      return next();
    }
    if (String(req.credentials) === "invalid") {
      return next(new ldapjs.InvalidCredentialsError("invalid"));
    }
    res.end();
    return next();
  });

  function boundAs(req) {
    log.debug("Entering boundAs().");
    const dn = req.connection && req.connection.ldap &&
      req.connection.ldap.bindDN;
    log.debug("Leaving boundAs().");
    return dn ? dn.toString() : "";
  }

  server.search(BASE, function (req, res, next) {
    const base = req.dn.toString();
    if (base === "ou=hangup," + BASE) {
      req.connection.destroy();
      return;
    }
    const send = function () {
      log.debug("Entering send(). " + base);
      for (let i = 0; i < state.entries; i++) {
        res.send({ dn: "cn=e" + i + "," + BASE,
                   attributes: { cn: ["e" + i],
                                 boundAs: [boundAs(req) || "anonymous"] } });
      }
      res.end();
      next();
      log.debug("Leaving send().");
    };
    if (base === "ou=slow," + BASE) {
      setTimeout(send, state.slowMs);
      return;
    }
    send();
  });
  server.add(BASE, function (req, res, next) {
    res.end();
    return next();
  });
  server.del(BASE, function (req, res, next) {
    res.end();
    return next();
  });
  server.modify(BASE, function (req, res, next) {
    res.end();
    return next();
  });
  server.modifyDN(BASE, function (req, res, next) {
    res.end();
    return next();
  });
  server.compare(BASE, function (req, res, next) {
    res.end(req.value === "e0");
    return next();
  });

  // Listen where "localhost" resolves FIRST, because that is the address the
  // client dials (it connects to the first answer it checked). In the tests
  // container that is ::1; listening on 127.0.0.1 there failed CI run
  // 48584073233 once the api stopped dialling "[::1]" as a name.
  const first = await new Promise(function (resolve, reject) {
    require("dns").lookup("localhost", function (err, address) {
      if (err) {
        log.debug("Caught in startDirectory(): " + err.message);
        return reject(err);
      }
      return resolve(address);
    });
  });
  await new Promise(function (resolve) {
    server.listen(0, first, resolve);
  });
  directory = { server: server, state: state, port: server.port,
                url: "ldaps://localhost:" + server.port };
  log.info("The test directory listens on " + directory.url + ".");
  log.debug("Leaving startDirectory().");
  return directory;
}

function makeSessions(settings, guard) {
  log.debug("Entering makeSessions().");
  const config = Object.assign({ ldapAllowedPorts: "any",
    connectionTimeout: 3000, callTimeout: 3000 }, settings || {});
  const client = ldapClientModule.createLdapClient(config,
    guard || OPEN_GUARD, log);
  const sessions = ldapSessionsModule.createLdapSessions(config, client, log);
  log.debug("Leaving makeSessions().");
  return { client: client, sessions: sessions };
}

function aliceExternal(extra) {
  log.debug("Entering aliceExternal().");
  const out = Object.assign({
    url: directory.url,
    mechanism: "EXTERNAL",
    caPem: pki.root.cert.pem,
    clientCertificatePem: pki.alice.cert.pem,
    clientKeyPem: pki.alice.key.privatePem
  }, extra || {});
  log.debug("Leaving aliceExternal().");
  return out;
}

function bearer(opened) {
  log.debug("Entering bearer().");
  log.debug("Leaving bearer().");
  return "Bearer " + opened.body.session.secret;
}

function boundAsOfSearch(answer) {
  log.debug("Entering boundAsOfSearch().");
  const entries = (answer.body && answer.body.entries) || [];
  const values = entries.map(function (e) {
    return (e.attributes.boundAs || e.attributes.boundas || [""])[0];
  });
  log.debug("Leaving boundAsOfSearch().");
  return values;
}

// ---------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------

function limitsArePublished() {
  log.debug("Entering limitsArePublished().");
  const made = makeSessions({ ldapSessionMax: 7, ldapSessionMaxPerCaller: 3,
    ldapSessionIdleMs: 1234, ldapSessionLifetimeMs: 5678 });
  assert.deepStrictEqual(made.client.bindMechanisms, ["simple", "EXTERNAL"]);
  assert.strictEqual(made.sessions.limits.maxSessions, 7);
  assert.strictEqual(made.sessions.limits.maxPerCaller, 3);
  assert.strictEqual(made.sessions.limits.idleMs, 1234);
  assert.strictEqual(made.sessions.limits.lifetimeMs, 5678);
  assert.ok(ldapClientModule.REFUSED_BY_POLICY.indexOf("ELDAPTLSMATERIAL") >=
            0, "a TLS material refusal is a 400");
  log.info("[limits] the session bounds and the mechanisms are published.");
  log.debug("Leaving limitsArePublished().");
}

async function externalBindHoldsForTheConnection() {
  log.debug("Entering externalBindHoldsForTheConnection().");
  const made = makeSessions();
  const before = directory.state.opened;
  const opened = await made.sessions.open(aliceExternal(), "caller-a");
  assert.strictEqual(opened.status, 200, JSON.stringify(opened.body));
  assert.strictEqual(opened.body.ok, true);
  assert.strictEqual(opened.body.bind.mechanism, "EXTERNAL");
  assert.strictEqual(opened.body.bind.authzId, null);
  assert.strictEqual(opened.body.bind.passwordChars, 0);
  assert.ok(/^[0-9a-f]{32}$/.test(opened.body.session.id));
  assert.ok(opened.body.session.secret.length >= 40,
            "the secret is 32 random bytes");
  const t = opened.body.tls;
  assert.ok(t, "an ldaps connection reports its handshake");
  assert.strictEqual(t.authorized, true);
  assert.strictEqual(t.customCa, true);
  assert.strictEqual(t.verifyServer, true);
  assert.ok(/CN=localhost/.test(t.serverCertificate.subject));
  assert.ok(/CN=alice/.test(t.clientCertificate.subject));
  assert.strictEqual(t.clientCertificate.source, "pem");
  assert.ok(/alice/.test(opened.body.session.boundAs));
  const text = JSON.stringify(opened.body);
  assert.ok(text.indexOf("PRIVATE KEY") < 0, "the key is never echoed");

  const first = await made.sessions.run(opened.body.session.id,
    bearer(opened), "search", { baseDn: BASE, scope: "sub" });
  assert.strictEqual(first.status, 200, JSON.stringify(first.body));
  assert.ok(boundAsOfSearch(first).every(function (v) {
    return v === ALICE;
  }), "the directory saw the EXTERNAL identity: " + boundAsOfSearch(first));
  assert.strictEqual(first.body.session.operations, 1);
  assert.strictEqual(first.body.timing.connectMs, null,
                     "an operation on a session connects nothing");
  const second = await made.sessions.run(opened.body.session.id,
    bearer(opened), "compare", { dn: "cn=e0," + BASE, attribute: "cn",
                                 value: "e0" });
  assert.strictEqual(second.status, 200);
  assert.strictEqual(second.body.matched, true);
  assert.strictEqual(directory.state.opened - before, 1,
                     "two operations, ONE connection");

  const status = made.sessions.status(opened.body.session.id,
                                      bearer(opened));
  assert.strictEqual(status.status, 200);
  assert.strictEqual(status.body.session.operations, 2);
  assert.strictEqual(status.body.session.secret, undefined,
                     "the secret is handed back once, at open");

  const closedBefore = directory.state.closed;
  const closed = await made.sessions.close(opened.body.session.id,
                                           bearer(opened));
  assert.strictEqual(closed.status, 200, JSON.stringify(closed.body));
  assert.strictEqual(closed.body.unbind.unbindSent, true);
  assert.strictEqual(closed.body.unbind.socketClosed, true);
  assert.strictEqual(closed.body.session.state, "closed");
  await sleep(100);
  assert.strictEqual(directory.state.closed - closedBefore, 1,
                     "the directory saw the connection close");
  const after = made.sessions.status(opened.body.session.id, bearer(opened));
  assert.strictEqual(after.status, 404, "an unbound session is gone");
  log.info("[EXTERNAL] one bind, two operations as alice on one " +
           "connection, then an unbind that closed it.");
  log.debug("Leaving externalBindHoldsForTheConnection().");
}

async function externalBindRefusals() {
  log.debug("Entering externalBindRefusals().");
  const made = makeSessions();
  const asBob = await made.sessions.open(aliceExternal({
    authzId: "dn:cn=bob,ou=people," + BASE }), "caller-a");
  assert.strictEqual(asBob.status, 200);
  assert.strictEqual(asBob.body.ok, false);
  assert.strictEqual(asBob.body.result.code, 50, JSON.stringify(asBob.body));
  assert.strictEqual(asBob.body.session, null,
                     "a refused bind keeps no session");
  const asAlice = await made.sessions.open(aliceExternal({
    authzId: "dn:" + ALICE }), "caller-a");
  assert.strictEqual(asAlice.body.ok, true);
  assert.strictEqual(asAlice.body.bind.authzId, "dn:" + ALICE);
  await made.sessions.close(asAlice.body.session.id, bearer(asAlice));
  const noCert = await made.sessions.open({ url: directory.url,
    mechanism: "external", caPem: pki.root.cert.pem }, "caller-a");
  assert.strictEqual(noCert.status, 200);
  assert.strictEqual(noCert.body.result.code, 48,
                     "no certificate: inappropriateAuthentication");
  const stranger = await made.sessions.open(aliceExternal({
    clientCertificatePem: pki.stranger.cert.pem,
    clientKeyPem: pki.stranger.key.privatePem }), "caller-a");
  assert.strictEqual(stranger.body.result.code, 49);
  assert.ok(/CN=stranger/.test(stranger.body.tls.clientCertificate.subject));
  assert.strictEqual(made.sessions.counts().open, 0);
  assert.strictEqual(made.sessions.counts().opening, 0,
                     "every refused open gave its place back");
  log.info("[EXTERNAL] an authzId for somebody else, no certificate and an " +
           "untrusted certificate are the directory's refusals, and none " +
           "keeps a session.");
  log.debug("Leaving externalBindRefusals().");
}

async function oneShotSpeaksExternalToo() {
  log.debug("Entering oneShotSpeaksExternalToo().");
  const made = makeSessions();
  const bind = await made.client.bind(aliceExternal());
  assert.strictEqual(bind.ok, true, JSON.stringify(bind));
  assert.strictEqual(bind.bind.mechanism, "EXTERNAL");
  const search = await made.client.search(aliceExternal({ baseDn: BASE }));
  assert.strictEqual(search.ok, true, JSON.stringify(search));
  assert.strictEqual(search.entries[0].attributes.boundAs[0], ALICE);
  const simple = await made.client.search({ url: directory.url,
    caPem: pki.root.cert.pem, bindDn: ADMIN, password: "x", baseDn: BASE });
  assert.strictEqual(simple.bind.mechanism, "simple");
  assert.strictEqual(simple.entries[0].attributes.boundAs[0], ADMIN);
  log.info("[one-shot] POST /ldap/bind and /ldap/search bind with EXTERNAL " +
           "and a client certificate as well; simple is unchanged.");
  log.debug("Leaving oneShotSpeaksExternalToo().");
}

async function pkcs12IsAccepted() {
  log.debug("Entering pkcs12IsAccepted().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ldap-p12-"));
  let p12;
  try {
    fs.writeFileSync(path.join(dir, "c.pem"), pki.alice.cert.pem);
    fs.writeFileSync(path.join(dir, "k.pem"), pki.alice.key.privatePem,
                     { mode: 0o600 });
    childProcess.execFileSync("openssl", ["pkcs12", "-export",
      "-in", path.join(dir, "c.pem"), "-inkey", path.join(dir, "k.pem"),
      "-out", path.join(dir, "a.p12"), "-passout", "pass:s3cret"],
      { stdio: "pipe" });
    p12 = fs.readFileSync(path.join(dir, "a.p12")).toString("base64");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const made = makeSessions();
  const wrong = await made.sessions.open({ url: directory.url,
    mechanism: "EXTERNAL", caPem: pki.root.cert.pem, clientPkcs12: p12,
    clientPkcs12Passphrase: "wrong" }, "caller-a");
  assert.strictEqual(wrong.status, 400);
  assert.strictEqual(wrong.body.code, "ELDAPTLSMATERIAL");
  assert.ok(wrong.body.error.indexOf("wrong") < 0,
            "the passphrase is not echoed");
  const opened = await made.sessions.open({ url: directory.url,
    mechanism: "EXTERNAL", caPem: pki.root.cert.pem, clientPkcs12: p12,
    clientPkcs12Passphrase: "s3cret" }, "caller-a");
  assert.strictEqual(opened.body.ok, true, JSON.stringify(opened.body));
  assert.strictEqual(opened.body.tls.clientCertificate.source, "pkcs12");
  await made.sessions.close(opened.body.session.id, bearer(opened));
  log.info("[PKCS#12] a PKCS#12 client credential binds; a wrong " +
           "passphrase is a 400 that does not repeat it.");
  log.debug("Leaving pkcs12IsAccepted().");
}

async function onlyTheSecretDrivesASession() {
  log.debug("Entering onlyTheSecretDrivesASession().");
  const made = makeSessions();
  const mine = await made.sessions.open(aliceExternal(), "caller-a");
  const theirs = await made.sessions.open({ url: directory.url,
    caPem: pki.root.cert.pem, bindDn: ADMIN, password: "x" }, "caller-b");
  const id = mine.body.session.id;
  const none = await made.sessions.run(id, undefined, "search",
                                       { baseDn: BASE });
  assert.strictEqual(none.status, 401);
  assert.strictEqual(none.body.code, "ELDAPSESSIONSECRET");
  const other = await made.sessions.run(id, bearer(theirs), "search",
                                        { baseDn: BASE });
  assert.strictEqual(other.status, 401,
                     "another session's secret does not open this one");
  const status = made.sessions.status(id, "Bearer not-the-secret");
  assert.strictEqual(status.status, 401);
  const closeIt = await made.sessions.close(id, bearer(theirs));
  assert.strictEqual(closeIt.status, 401);
  const unknown = await made.sessions.run("0".repeat(32), bearer(mine),
                                          "search", { baseDn: BASE });
  assert.strictEqual(unknown.status, 404);
  assert.strictEqual(made.sessions.counts().open, 2,
                     "nothing was closed by a refused caller");
  await made.sessions.shutdown();
  log.info("[secret] no secret, another session's, or a wrong one is 401; " +
           "an unknown id is 404.");
  log.debug("Leaving onlyTheSecretDrivesASession().");
}

async function twoSessionsInParallel() {
  log.debug("Entering twoSessionsInParallel().");
  const made = makeSessions();
  const both = await Promise.all([
    made.sessions.open(aliceExternal(), "caller-a"),
    made.sessions.open({ url: directory.url, caPem: pki.root.cert.pem,
      bindDn: ADMIN, password: "x" }, "caller-b")
  ]);
  assert.ok(both[0].body.ok && both[1].body.ok);
  const runs = [];
  for (let i = 0; i < 3; i++) {
    runs.push(made.sessions.run(both[0].body.session.id, bearer(both[0]),
                                "search", { baseDn: BASE }));
    runs.push(made.sessions.run(both[1].body.session.id, bearer(both[1]),
                                "search", { baseDn: BASE }));
  }
  const answers = await Promise.all(runs);
  // Within one session the three searches race each other, so some are
  // refused as busy; across the two, every one that ran saw only its own
  // session's identity.
  let ran = 0;
  answers.forEach(function (answer, i) {
    if (answer.status === 409) {
      return;
    }
    assert.strictEqual(answer.status, 200, JSON.stringify(answer.body));
    ran++;
    const expected = i % 2 === 0 ? ALICE : ADMIN;
    assert.ok(boundAsOfSearch(answer).every(function (v) {
      return v === expected;
    }), "session " + (i % 2) + " saw " + boundAsOfSearch(answer));
  });
  assert.ok(ran >= 2, "at least one search ran on each session");
  await made.sessions.shutdown();
  log.info("[parallel] two sessions opened and searched at once each saw " +
           "only its own bind (" + ran + " of 6 ran; the rest were busy).");
  log.debug("Leaving twoSessionsInParallel().");
}

async function oneOperationAtATime() {
  log.debug("Entering oneOperationAtATime().");
  const made = makeSessions();
  const opened = await made.sessions.open(aliceExternal(), "caller-a");
  const id = opened.body.session.id;
  const slow = made.sessions.run(id, bearer(opened), "search",
                                 { baseDn: "ou=slow," + BASE });
  // The same tick: the busy flag is taken before anything is awaited.
  const racing = await made.sessions.run(id, bearer(opened), "compare",
    { dn: "cn=e0," + BASE, attribute: "cn", value: "e0" });
  assert.strictEqual(racing.status, 409);
  assert.strictEqual(racing.body.code, "ELDAPSESSIONBUSY");
  assert.strictEqual(racing.body.session.state, "busy");
  const unbindDuring = await made.sessions.close(id, bearer(opened));
  assert.strictEqual(unbindDuring.status, 409,
                     "an unbind does not race a running operation");
  const status = made.sessions.status(id, bearer(opened));
  assert.strictEqual(status.body.session.state, "busy");
  const done = await slow;
  assert.strictEqual(done.status, 200);
  assert.strictEqual(done.body.entryCount, directory.state.entries);
  const after = await made.sessions.run(id, bearer(opened), "compare",
    { dn: "cn=e0," + BASE, attribute: "cn", value: "e0" });
  assert.strictEqual(after.status, 200, "free again once it answered");
  await made.sessions.close(id, bearer(opened));
  log.info("[serialised] a second operation and an unbind during a slow " +
           "search are 409; the search completes whole.");
  log.debug("Leaving oneOperationAtATime().");
}

async function theCapsHoldUnderABurst() {
  log.debug("Entering theCapsHoldUnderABurst().");
  const made = makeSessions({ ldapSessionMax: 3,
                              ldapSessionMaxPerCaller: 2 });
  const burst = await Promise.all([0, 1, 2, 3].map(function () {
    return made.sessions.open(aliceExternal(), "caller-a");
  }));
  const okCount = burst.filter(function (a) {
    return a.status === 200 && a.body.ok;
  }).length;
  const refused = burst.filter(function (a) {
    return a.status === 400 && a.body.code === "ELDAPSESSIONLIMIT";
  }).length;
  assert.strictEqual(okCount, 2, "per caller: " + JSON.stringify(
    burst.map(function (a) {
      return a.status;
    })));
  assert.strictEqual(refused, 2);
  const otherCaller = await Promise.all([
    made.sessions.open(aliceExternal(), "caller-b"),
    made.sessions.open(aliceExternal(), "caller-c")
  ]);
  const statuses = otherCaller.map(function (a) {
    return a.status + ":" + (a.body.code || "ok");
  }).sort();
  assert.deepStrictEqual(statuses, ["200:ok", "400:ELDAPSESSIONLIMIT"],
                         "in all: " + statuses);
  // A refusal by policy before the connection gives its place back.
  await made.sessions.shutdown();
  const badPort = await makeSessions({ ldapAllowedPorts: [389],
    ldapSessionMaxPerCaller: 1 }).sessions.open(aliceExternal(), "caller-a");
  assert.strictEqual(badPort.status, 400);
  log.info("[caps] four opens in one tick from one caller: two held, two " +
           "refused; the total cap refused the next caller's second.");
  log.debug("Leaving theCapsHoldUnderABurst().");
}

async function idleAndLifetimeCloseTheSocket() {
  log.debug("Entering idleAndLifetimeCloseTheSocket().");
  const idle = makeSessions({ ldapSessionIdleMs: 300 });
  const closedBefore = directory.state.closed;
  const opened = await idle.sessions.open(aliceExternal(), "caller-a");
  await sleep(700);
  assert.strictEqual(directory.state.closed - closedBefore, 1,
                     "the idle timer closed the socket, not just the record");
  const late = await idle.sessions.run(opened.body.session.id,
    bearer(opened), "search", { baseDn: BASE });
  assert.strictEqual(late.status, 410, JSON.stringify(late.body));
  assert.strictEqual(late.body.session.closedBy, "idle-timeout");
  const again = idle.sessions.status(opened.body.session.id, bearer(opened));
  assert.strictEqual(again.status, 404, "the closure is reported once");

  const life = makeSessions({ ldapSessionLifetimeMs: 600,
                              ldapSessionIdleMs: 10000 });
  const kept = await life.sessions.open(aliceExternal(), "caller-a");
  for (let i = 0; i < 3; i++) {
    const ok = await life.sessions.run(kept.body.session.id, bearer(kept),
      "compare", { dn: "cn=e0," + BASE, attribute: "cn", value: "e0" });
    assert.strictEqual(ok.status, 200, "in use at " + (i * 150) + " ms");
    await sleep(150);
  }
  await sleep(400);
  const expired = life.sessions.status(kept.body.session.id, bearer(kept));
  assert.strictEqual(expired.status, 410);
  assert.strictEqual(expired.body.session.closedBy, "lifetime",
                     "being used does not extend the lifetime");
  log.info("[expiry] an idle session and an old one were unbound and " +
           "their sockets closed; each is reported once as 410.");
  log.debug("Leaving idleAndLifetimeCloseTheSocket().");
}

async function aDroppedConnectionIsReported() {
  log.debug("Entering aDroppedConnectionIsReported().");
  const made = makeSessions();
  const opened = await made.sessions.open(aliceExternal(), "caller-a");
  directory.state.sockets.forEach(function (socket) {
    socket.destroy();
  });
  await sleep(150);
  const status = made.sessions.status(opened.body.session.id,
                                      bearer(opened));
  assert.strictEqual(status.status, 410, JSON.stringify(status.body));
  assert.strictEqual(status.body.session.closedBy, "server");
  assert.ok(/server closed the connection/.test(status.body.error));

  const second = await made.sessions.open(aliceExternal(), "caller-a");
  const hung = await made.sessions.run(second.body.session.id,
    bearer(second), "search", { baseDn: "ou=hangup," + BASE });
  assert.strictEqual(hung.status, 502, JSON.stringify(hung.body));
  assert.strictEqual(hung.body.code, "ELDAPCONNECTIONCLOSED");
  assert.strictEqual(made.sessions.counts().open, 0);
  log.info("[dropped] the directory closing an idle connection, and one " +
           "mid-search, are both reported as the server closing it.");
  log.debug("Leaving aDroppedConnectionIsReported().");
}

async function everyGuardStillApplies() {
  log.debug("Entering everyGuardStillApplies().");
  const made = makeSessions();
  async function refused(options, code, what) {
    log.debug("Entering refused(). " + what);
    const out = await made.sessions.open(options, "caller-a");
    assert.strictEqual(out.status, 400, what + ": " + JSON.stringify(out.body));
    assert.strictEqual(out.body.code, code, what);
    log.debug("Leaving refused().");
    return out;
  }
  await refused(aliceExternal({ url: "http://localhost:" + directory.port }),
                "ELDAPBADURL", "a scheme that is not LDAP");
  await refused(aliceExternal({ mechanism: "DIGEST-MD5" }),
                "ELDAPBADMECHANISM", "a mechanism nobody offered");
  await refused(aliceExternal({ url: "ldap://localhost:" + directory.port }),
                "ELDAPTLSMATERIAL", "a client certificate on ldap://");
  await refused(aliceExternal({ clientKeyPem: "" }),
                "ELDAPTLSMATERIAL", "a certificate without its key");
  await refused(aliceExternal({ clientKeyPem: pki.stranger.key.privatePem }),
                "ELDAPTLSMATERIAL", "a key that is not the certificate's");
  await refused(aliceExternal({ caPem: "x".repeat(70000) }),
                "ELDAPTLSMATERIAL", "a CA field past the cap");
  const ports = makeSessions({ ldapAllowedPorts: [636] });
  const port = await ports.sessions.open(aliceExternal(), "caller-a");
  assert.strictEqual(port.body.code, "ELDAPPORTNOTALLOWED");
  const policy = makeSessions({}, { enabled: true,
    blockedRangeFor: function () {
      return "127.0.0.0/8";
    } });
  const blocked = await policy.sessions.open(aliceExternal({
    url: "ldaps://127.0.0.1:" + directory.port }), "caller-a");
  assert.strictEqual(blocked.status, 400);
  assert.strictEqual(blocked.body.code, "EBLOCKEDADDRESS");
  const unverified = await made.sessions.open(aliceExternal({ caPem: "" }),
                                              "caller-a");
  assert.strictEqual(unverified.status, 502,
    "verification is on by default: " + JSON.stringify(unverified.body));
  assert.strictEqual(unverified.body.code, "ELDAPCONNECT");
  const optedOut = await made.sessions.open(aliceExternal({ caPem: "",
    rejectUnauthorized: false }), "caller-a");
  assert.strictEqual(optedOut.body.ok, true);
  assert.strictEqual(optedOut.body.tls.authorized, false);
  assert.strictEqual(optedOut.body.tls.verifyServer, false);
  await made.sessions.close(optedOut.body.session.id, bearer(optedOut));

  const capped = makeSessions({ ldapMaxEntries: 2 });
  const opened = await capped.sessions.open(aliceExternal(), "caller-a");
  const search = await capped.sessions.run(opened.body.session.id,
    bearer(opened), "search", { baseDn: BASE });
  assert.ok(search.body.entryCount <= 2, "ldapMaxEntries holds on a session");
  const noDn = await capped.sessions.run(opened.body.session.id,
    bearer(opened), "delete", {});
  assert.strictEqual(noDn.status, 400);
  assert.strictEqual(noDn.body.code, "ELDAPNODN");
  assert.strictEqual(capped.sessions.status(opened.body.session.id,
    bearer(opened)).body.session.state, "open",
    "a refused operation leaves the session usable");
  await capped.sessions.shutdown();
  assert.strictEqual(made.sessions.counts().opening, 0);
  log.info("[guards] scheme, mechanism, TLS material, port, address " +
           "policy, verification by default and the entry cap all hold " +
           "for a session.");
  log.debug("Leaving everyGuardStillApplies().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Starting Test run. Verifying api/ldap_sessions.js.");
  await startDirectory();
  try {
    limitsArePublished();
    await externalBindHoldsForTheConnection();
    await externalBindRefusals();
    await oneShotSpeaksExternalToo();
    await pkcs12IsAccepted();
    await onlyTheSecretDrivesASession();
    await twoSessionsInParallel();
    await oneOperationAtATime();
    await theCapsHoldUnderABurst();
    await idleAndLifetimeCloseTheSocket();
    await aDroppedConnectionIsReported();
    await everyGuardStillApplies();
  } finally {
    directory.state.sockets.forEach(function (socket) {
      socket.destroy();
    });
    directory.server.close();
  }
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("api_ldap_session")
  .description("Verify LDAP sessions, client certificates and the SASL " +
      "EXTERNAL bind in api/ldap_client.js and api/ldap_sessions.js.")
  // Accepted and ignored: run-report.js passes --url to every job.
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
      "needs no browser)"))
  .parse(process.argv);

test().then(function () {
  // The sessions' timers are unref()'d and every socket is closed; exit
  // explicitly all the same, so a handle a future change leaks cannot hold
  // the job open until the runner's watchdog.
  process.exit(0);
}).catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
