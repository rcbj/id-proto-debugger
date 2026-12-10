// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: ldap_sessions.js
//
// ---------------------------------------------------------------------------
// LDAP SESSIONS: ONE CONNECTION, HELD OPEN ACROSS REQUESTS, AND DRIVEN BY
// THE PAGE THAT OPENED IT.
//
// Every POST /ldap/<operation> opens a connection, binds, runs one
// operation and unbinds (api/ldap_client.js, withConnection()). That is the
// right default and it stays the default. What it cannot show is the thing
// RFC 4511 section 4.2 is actually about: **a bind sets the authorization
// state OF THE CONNECTION**, and every later operation on that connection
// runs as whoever the bind made it. A session is that connection, kept:
//
//   POST   /ldap/session              connect + bind, on its own
//   POST   /ldap/session/:id/<op>     search, add, delete, modify, modifydn,
//                                    compare — ON that connection
//   GET    /ldap/session/:id          what the connection is now
//   DELETE /ldap/session/:id          unbind (RFC 4511 section 4.3) and close
//
// It is also what makes a SASL EXTERNAL bind (RFC 4513 section 5.2.1.2)
// worth watching: the identity is the TLS client certificate's, the bind
// answers success with no DN in it, and only the operations that follow on
// the same connection say who the directory thinks it is talking to.
//
// ---------------------------------------------------------------------------
// THIS IS CROSS-REQUEST STATE IN A SERVICE MANY BROWSERS SHARE, SO EACH
// BOUND BELOW IS A REQUIREMENT AND NOT A NICETY.
//
// 1. **AN UNGUESSABLE HANDLE, AND A SECRET ONLY THE OPENER HOLDS.** The id
//    is 16 bytes of crypto.randomBytes and names the session in the path;
//    the secret is 32 more, handed back ONCE by open() and required as
//    `Authorization: Bearer <secret>` on every later call, compared in
//    constant time (api/oid4vp_verifier.js's arrangement). This api has no
//    notion of a user or a browser — it is unauthenticated, and its
//    callers are pages — so "the caller who created it" is whoever holds
//    the secret, and the page holds it in memory only: never in
//    localStorage, never in the Operations History (client/src/ldap.js).
//    Another browser that learns an id from a log still cannot drive it.
// 2. **ONE OPERATION AT A TIME PER CONNECTION.** A second call that arrives
//    while one is running is REFUSED (409, ELDAPSESSIONBUSY) rather than
//    queued or interleaved. LDAP itself allows several outstanding messages
//    on one connection; a debugger that let two browser tabs race on one
//    bound connection would show each of them an answer whose order and
//    authorization nobody chose. The flag is taken synchronously, before
//    anything is awaited, so two calls in the same tick cannot both pass.
//    An unbind while an operation runs is refused the same way.
// 3. **CAPS, COUNTED BEFORE THE SOCKET EXISTS.** `ldapSessionMax` in all and
//    `ldapSessionMaxPerCaller` per caller ADDRESS (req.ip — the same
//    accounting the Verifier sessions use). A session being opened holds
//    its place while its connect and bind are in flight, so ten opens in
//    one tick cannot all find the count below the cap.
// 4. **IDLE TIMEOUT AND ABSOLUTE LIFETIME, AND BOTH CLOSE THE SOCKET.**
//    `ldapSessionIdleMs` with nothing run on it and `ldapSessionLifetimeMs`
//    whatever happens. Each is a timer that UNBINDS and closes; a session
//    is never merely forgotten with its descriptor still open. The timers
//    are unref()'d, so they keep no process alive.
// 5. **A CONNECTION THE DIRECTORY DROPS IS NOTICED, AND SAID SO.** The
//    client's `close` marks the session closed by the server the moment it
//    happens, and the next call on it — an operation, a status, an unbind
//    — answers 410 with `closedBy: "server"` and what was known, once, and
//    the record is then gone. The same 410 reports an idle or a lifetime
//    expiry. A closed record is kept at most `ldapSessionIdleMs` for that
//    one report, and at most `ldapSessionMax` of them.
// 6. **EVERY GUARD A ONE-SHOT CALL HAS, BECAUSE IT IS THE SAME CODE.** The
//    connection is opened by ldap_client.js's openConnection() — scheme,
//    port allowlist, address policy, resolve-then-dial-the-literal,
//    servername, connect and call timeouts, TLS material checks — and each
//    operation is ldap_client.js's prepare()d body, so the entry and byte
//    caps, the closed scope list and the refused referrals hold unchanged.
//    An operation is additionally bounded by `callTimeout` plus a grace on
//    THIS side: ldapjs's own timer stops at a search's first entry, and a
//    session whose operation never finishes would be busy for ever.
//
// THE THREE OUTCOMES are POST /ldap/*'s: a refusal by this service is 400
// (and 401, 404, 409, 410 for the session's own refusals), a network
// failure is 502, and an LDAP result code is a 200 with `ok: false`.
//
// IT IS IN MEMORY AND DIES WITH THE PROCESS. What it holds is a live socket,
// which cannot be anything else.
//
// THIS FILE HAS NO EXPRESS. server.js registers the routes and calls in;
// every function here answers `{ status, body }`, which is what lets
// tests/api_ldap_session.js drive every bound with no listener.
// ---------------------------------------------------------------------------

const crypto = require('crypto');

const DEFAULTS = {
  maxSessions: 50,
  maxPerCaller: 5,
  idleMs: 5 * 60 * 1000,
  lifetimeMs: 30 * 60 * 1000
};

// How long past `callTimeout` this side waits for an operation before it
// gives up on the connection. ldapjs's own timer covers a directory that
// never answers at all; this covers one that starts a search's answer and
// never finishes it.
const OPERATION_GRACE_MS = 5000;

// How long the one report of a closed session is kept, at the least.
const CLOSED_REPORT_MIN_MS = 10 * 60 * 1000;

function createLdapSessions(appconfig, ldapClient, log, deps) {
  log.debug("Entering createLdapSessions().");
  appconfig = appconfig || {};
  const timers = (deps && deps.timers) ||
    { set: setTimeout, clear: clearTimeout };
  const now = (deps && deps.now) || Date.now;

  function setting(name, fallback) {
    log.debug("Entering setting(). " + name);
    const value = appconfig[name];
    if (typeof value !== 'number' || !isFinite(value) || value <= 0) {
      if (value !== undefined && value !== null) {
        log.warn('ldap_sessions: ignoring ' + name + '=' +
                 JSON.stringify(value) + ' — it must be a positive number. ' +
                 'Using ' + fallback + '.');
      }
      log.debug("Leaving setting(). Default " + fallback + ".");
      return fallback;
    }
    log.debug("Leaving setting(). " + value);
    return value;
  }

  const maxSessions = setting('ldapSessionMax', DEFAULTS.maxSessions);
  const maxPerCaller = setting('ldapSessionMaxPerCaller',
                               DEFAULTS.maxPerCaller);
  const idleMs = setting('ldapSessionIdleMs', DEFAULTS.idleMs);
  const lifetimeMs = setting('ldapSessionLifetimeMs', DEFAULTS.lifetimeMs);
  const operationLimitMs = ldapClient.limits.callTimeout + OPERATION_GRACE_MS;
  const policyRefusals = (deps && deps.policyRefusals) ||
    require('./ldap_client.js').REFUSED_BY_POLICY;

  // id -> the open session (see open()).
  const sessions = new Map();
  // id -> what a closed session leaves for its one report (see bound 5).
  const closed = new Map();
  // Opens whose connect and bind are still in flight, counted against the
  // caps (bound 3). caller -> count.
  const opening = new Map();
  let openingTotal = 0;

  log.info('ldap_sessions: at most ' + maxSessions + ' open, ' +
           maxPerCaller + ' per caller; idle ' + idleMs + ' ms, lifetime ' +
           lifetimeMs + ' ms; an operation is abandoned after ' +
           operationLimitMs + ' ms.');

  function failure(status, error, code, extra) {
    log.debug("Entering failure(). status=" + status + " code=" + code);
    const body = Object.assign({ error: error, code: code }, extra || {});
    log.debug("Leaving failure().");
    return { status: status, body: body };
  }

  // Two secrets compared in constant time. Each is hashed first, so the
  // comparison does not even say how long the expected one is.
  function sameSecret(presented, expected) {
    log.debug("Entering sameSecret().");
    const a = crypto.createHash('sha256').update(String(presented), 'utf8')
      .digest();
    const b = crypto.createHash('sha256').update(String(expected), 'utf8')
      .digest();
    const same = crypto.timingSafeEqual(a, b) && expected !== '';
    log.debug("Leaving sameSecret(). " + same);
    return same;
  }

  function callerCount(caller) {
    log.debug("Entering callerCount().");
    let count = opening.get(caller) || 0;
    sessions.forEach(function (one) {
      if (one.caller === caller) {
        count++;
      }
    });
    log.debug("Leaving callerCount(). " + count);
    return count;
  }

  function release(caller) {
    log.debug("Entering release().");
    const left = (opening.get(caller) || 1) - 1;
    if (left > 0) {
      opening.set(caller, left);
    } else {
      opening.delete(caller);
    }
    openingTotal = Math.max(0, openingTotal - 1);
    log.debug("Leaving release().");
  }

  // What a page is told about a session it holds. Never the secret.
  function view(one) {
    log.debug("Entering view(). " + one.id);
    const out = {
      id: one.id,
      state: one.busy ? 'busy' : 'open',
      openedAt: new Date(one.openedAt).toISOString(),
      lastUsedAt: new Date(one.lastUsedAt).toISOString(),
      idleExpiresAt: new Date(one.lastUsedAt + idleMs).toISOString(),
      expiresAt: new Date(one.openedAt + lifetimeMs).toISOString(),
      operations: one.operations,
      boundAs: one.boundAs
    };
    log.debug("Leaving view().");
    return out;
  }

  // Who the connection is bound as, in one line, for the page's status. For
  // EXTERNAL the bind response carries no DN, so the line says what was
  // PRESENTED; which entry the directory mapped it to is its own business,
  // and an operation on the connection is how to ask.
  function boundAsOf(described) {
    log.debug("Entering boundAsOf().");
    const bind = described.bind;
    let text;
    if (bind.mechanism === 'simple') {
      text = bind.dn === '' ? 'anonymous (simple bind, no DN)'
                            : bind.dn + ' (simple bind)';
    } else {
      const cert = described.tls && described.tls.clientCertificate;
      text = 'the identity the directory derived from ' +
        (cert ? 'the client certificate ' + cert.subject
              : 'the connection (no client certificate was configured)') +
        ' (SASL ' + bind.mechanism + (bind.authzId !== null
          ? ', authzId ' + bind.authzId : ', no authzId') + ')';
    }
    log.debug("Leaving boundAsOf().");
    return text;
  }

  // Forget a session and keep its one report. Clears both timers.
  function retire(one, closedBy, why) {
    log.debug("Entering retire(). " + one.id + " closedBy=" + closedBy);
    if (!sessions.has(one.id)) {
      log.debug("Leaving retire(). Already retired.");
      return;
    }
    sessions.delete(one.id);
    timers.clear(one.idleTimer);
    timers.clear(one.lifetimeTimer);
    one.idleTimer = null;
    one.lifetimeTimer = null;
    one.state = 'closed';
    // At most maxSessions reports are kept; the oldest goes first.
    while (closed.size >= maxSessions) {
      const oldest = closed.keys().next().value;
      const record = closed.get(oldest);
      timers.clear(record.timer);
      closed.delete(oldest);
    }
    const record = {
      id: one.id,
      secret: one.secret,
      closedBy: closedBy,
      reason: why,
      closedAt: new Date(now()).toISOString(),
      openedAt: new Date(one.openedAt).toISOString(),
      operations: one.operations,
      boundAs: one.boundAs,
      timer: null
    };
    // Kept long enough for somebody who stepped away from the page to be
    // told on return, which is at least the idle timeout and never less
    // than ten minutes however short that is set; the count cap above
    // bounds the memory either way.
    record.timer = timers.set(function () {
      closed.delete(record.id);
    }, Math.max(idleMs, CLOSED_REPORT_MIN_MS));
    if (record.timer && typeof record.timer.unref === 'function') {
      record.timer.unref();
    }
    closed.set(one.id, record);
    log.info('ldap_sessions: ' + one.id.slice(0, 8) + '… closed by ' +
             closedBy + ': ' + why);
    log.debug("Leaving retire().");
  }

  // Close a session's socket from THIS side (an expiry) and retire it.
  function expire(one, closedBy, why) {
    log.debug("Entering expire(). " + one.id + " " + closedBy);
    retire(one, closedBy, why);
    ldapClient.closeConnection(one.conn.client).then(function () {
      log.debug("ldap_sessions: the expired connection is closed.");
    }, function (e) {
      log.debug("Caught in expire(): " + ((e && e.message) || e));
    });
    log.debug("Leaving expire().");
  }

  function armIdle(one) {
    log.debug("Entering armIdle(). " + one.id);
    timers.clear(one.idleTimer);
    one.idleTimer = timers.set(function () {
      if (one.busy) {
        // An operation is running; the busy bound (operationLimitMs) ends
        // it, and armIdle() runs again when it does.
        return;
      }
      expire(one, 'idle-timeout', 'nothing was run on it for ' + idleMs +
             ' ms (ldapSessionIdleMs), so this service unbound and closed ' +
             'the connection');
    }, idleMs);
    if (one.idleTimer && typeof one.idleTimer.unref === 'function') {
      one.idleTimer.unref();
    }
    log.debug("Leaving armIdle().");
  }

  // The session a call names, held to its secret. A closed one answers its
  // report ONCE (410) and is then forgotten.
  function authorize(id, authorization) {
    log.debug("Entering authorize().");
    const key = String(id || '');
    const match = /^\s*Bearer\s+(\S+)\s*$/i.exec(String(authorization || ''));
    const one = sessions.get(key) || null;
    const gone = one ? null : (closed.get(key) || null);
    const expected = one ? one.secret : (gone ? gone.secret : null);
    if (expected === null) {
      log.debug("Leaving authorize(). No such session.");
      return { refusal: failure(404, 'There is no LDAP session with that ' +
        'id here. Either it was never opened, it was closed and that has ' +
        'already been reported, or this api has restarted since.',
        'ELDAPNOSESSION') };
    }
    if (!match || !sameSecret(match[1], expected)) {
      log.debug("Leaving authorize(). Refused.");
      return { refusal: failure(401, 'This call needs the session\'s secret ' +
        'as `Authorization: Bearer <secret>` — the secret POST /ldap/session ' +
        'answered to the page that opened it — and this request ' +
        (match ? 'carried a different one.' : 'carried none.'),
        'ELDAPSESSIONSECRET') };
    }
    if (gone) {
      closed.delete(key);
      timers.clear(gone.timer);
      log.debug("Leaving authorize(). It was closed.");
      return { refusal: failure(410, gone.closedBy === 'server'
        ? 'The directory closed the connection (' + gone.reason + '). ' +
          'Nothing more can run on it; Connect + Bind again for a new one.'
        : 'This session was closed by this service: ' + gone.reason + '.',
        'ELDAPSESSIONCLOSED', { session: {
          id: gone.id, state: 'closed', closedBy: gone.closedBy,
          reason: gone.reason, openedAt: gone.openedAt,
          closedAt: gone.closedAt, operations: gone.operations,
          boundAs: gone.boundAs } }) };
    }
    log.debug("Leaving authorize().");
    return { session: one };
  }

  // --- open: connect + bind ----------------------------------------------
  async function open(options, caller) {
    log.debug("Entering open().");
    const who = String(caller || '');
    if (sessions.size + openingTotal >= maxSessions) {
      log.debug("Leaving open(). At the session limit.");
      return failure(400, 'This service is holding ' +
        (sessions.size + openingTotal) + ' LDAP session(s) and ' +
        'ldapSessionMax is ' + maxSessions + '. Unbind one, or let one go ' +
        'idle (ldapSessionIdleMs).', 'ELDAPSESSIONLIMIT');
    }
    if (callerCount(who) >= maxPerCaller) {
      log.debug("Leaving open(). At the per-caller limit.");
      return failure(400, 'This caller already holds ' + callerCount(who) +
        ' LDAP session(s) and ldapSessionMaxPerCaller is ' + maxPerCaller +
        '. Unbind one, or let one go idle (ldapSessionIdleMs).',
        'ELDAPSESSIONLIMIT');
    }
    // Bound 3: the place is taken NOW, before anything is awaited.
    opening.set(who, (opening.get(who) || 0) + 1);
    openingTotal++;
    let conn;
    try {
      conn = await ldapClient.openConnection(options || {});
    } catch (error) {
      release(who);
      log.debug("Leaving open(). The connection was not made.");
      return failure(error && error.refused ? refusedStatus(error) : 502,
        (error && error.message) ? error.message : String(error),
        (error && error.code) || null);
    }
    const described = ldapClient.describeConnection(conn, now());
    if (!conn.bound) {
      // The directory refused the bind. No session: a connection whose bind
      // failed is anonymous (RFC 4511 section 4.2.1), and keeping it would
      // put a status line saying "connected" above operations that run as
      // nobody. The answer is the refusal, as POST /ldap/bind gives it.
      release(who);
      await ldapClient.closeConnection(conn.client);
      log.debug("Leaving open(). The bind was refused.");
      return { status: 200, body: Object.assign({ operation: 'bind',
        ok: false, result: conn.report.bindResult,
        diagnosticMessage: conn.report.bindMessage, stoppedAt: 'bind',
        session: null }, described) };
    }
    release(who);
    const at = now();
    const one = {
      id: crypto.randomBytes(16).toString('hex'),
      secret: crypto.randomBytes(32).toString('base64url'),
      caller: who,
      conn: conn,
      described: described,
      boundAs: boundAsOf(described),
      openedAt: at,
      lastUsedAt: at,
      operations: 0,
      busy: false,
      pendingExpiry: null,
      state: 'open',
      idleTimer: null,
      lifetimeTimer: null
    };
    sessions.set(one.id, one);
    // Bound 5: the directory dropping the connection is noticed when it
    // happens, not when somebody next tries to use it.
    conn.client.on('close', function () {
      if (sessions.get(one.id) === one) {
        retire(one, 'server', 'the server closed the connection');
      }
    });
    armIdle(one);
    one.lifetimeTimer = timers.set(function () {
      if (sessions.get(one.id) !== one) {
        return;
      }
      const why = 'it reached its lifetime of ' + lifetimeMs +
        ' ms (ldapSessionLifetimeMs), so this service unbound and closed ' +
        'the connection';
      if (one.busy) {
        // Closing under a running operation would hand it a
        // ConnectionError that reads as the DIRECTORY hanging up. It is
        // closed the moment the operation answers instead (run()).
        one.pendingExpiry = why;
        return;
      }
      expire(one, 'lifetime', why);
    }, lifetimeMs);
    if (one.lifetimeTimer && typeof one.lifetimeTimer.unref === 'function') {
      one.lifetimeTimer.unref();
    }
    log.info('ldap_sessions: opened ' + one.id.slice(0, 8) + '… to ' +
             described.target.url + ' as ' + one.boundAs);
    log.debug("Leaving open(). " + one.id);
    return { status: 200, body: Object.assign({ operation: 'bind', ok: true,
      result: conn.report.bindResult, diagnosticMessage: '',
      session: Object.assign(view(one), { secret: one.secret }) },
      described) };
  }

  function refusedStatus(error) {
    log.debug("Entering refusedStatus(). " + (error && error.code));
    // ldap_client.js marks every error it makes `refused`, the network
    // failures included; which of the two a code is was decided once, in
    // its REFUSED_BY_POLICY, which server.js's one-shot routes read too.
    const status = policyRefusals.indexOf(error && error.code) !== -1
      ? 400 : 502;
    log.debug("Leaving refusedStatus(). " + status);
    return status;
  }

  // --- run one operation on the session's connection ----------------------
  async function run(id, authorization, name, options) {
    log.debug("Entering run(). name=" + name);
    const found = authorize(id, authorization);
    if (found.refusal) {
      log.debug("Leaving run(). Refused.");
      return found.refusal;
    }
    const one = found.session;
    if (one.busy) {
      log.debug("Leaving run(). Busy.");
      return failure(409, 'An operation is already running on this ' +
        'connection. One operation at a time: wait for its answer and send ' +
        'this again.', 'ELDAPSESSIONBUSY', { session: view(one) });
    }
    let prepared;
    try {
      prepared = ldapClient.prepare(name, options || {});
    } catch (error) {
      log.debug("Leaving run(). The operation was refused.");
      return failure(refusedStatus(error), error.message, error.code || null);
    }
    // Bound 2: taken before the first await.
    one.busy = true;
    timers.clear(one.idleTimer);
    const startedAt = now();
    let limitTimer = null;
    const limit = new Promise(function (resolve) {
      limitTimer = timers.set(function () {
        resolve({ timedOut: true });
      }, operationLimitMs);
    });
    let outcome;
    try {
      outcome = await Promise.race([prepared.body(one.conn.client), limit]);
    } finally {
      timers.clear(limitTimer);
      one.busy = false;
    }
    one.operations++;
    if (outcome && outcome.timedOut) {
      expire(one, 'operation-timeout', 'an operation ran for longer than ' +
             operationLimitMs + ' ms, so this service abandoned the ' +
             'connection rather than leave it busy');
      log.debug("Leaving run(). The operation timed out.");
      return failure(502, 'The ' + prepared.operation + ' did not finish ' +
        'within ' + operationLimitMs + ' ms, so this service closed the ' +
        'connection. Connect + Bind again for a new one.',
        'ELDAPSESSIONTIMEOUT');
    }
    if (!sessions.has(one.id)) {
      // The directory closed the connection while the operation was out —
      // ldapjs answers the pending message with a ConnectionError, which it
      // dresses as result 80. Said as what it was, and reported once.
      const gone = closed.get(one.id);
      if (gone) {
        closed.delete(one.id);
        timers.clear(gone.timer);
      }
      log.debug("Leaving run(). The connection closed during it.");
      return failure(502, 'The server closed the connection while the ' +
        prepared.operation + ' was waiting for its answer.',
        'ELDAPCONNECTIONCLOSED', { session: { id: one.id, state: 'closed',
          closedBy: 'server', reason: 'the server closed the connection',
          openedAt: new Date(one.openedAt).toISOString(),
          closedAt: gone ? gone.closedAt : new Date(now()).toISOString(),
          operations: one.operations, boundAs: one.boundAs } });
    }
    one.lastUsedAt = now();
    const finishedAt = now();
    let sessionView = view(one);
    if (one.pendingExpiry) {
      expire(one, 'lifetime', one.pendingExpiry);
      sessionView = Object.assign(sessionView, { state: 'closed',
        closedBy: 'lifetime', reason: one.pendingExpiry });
    } else {
      armIdle(one);
    }
    const body = Object.assign({ operation: prepared.operation,
                                 request: prepared.request },
      {
        target: one.described.target,
        bind: one.described.bind,
        // An operation on a session spends nothing connecting or binding:
        // that happened once, at open, and its numbers are on that answer.
        timing: { totalMs: finishedAt - startedAt, connectMs: null,
                  bindMs: null }
      },
      one.described.tls ? { tls: one.described.tls } : {},
      outcome,
      { session: sessionView });
    log.debug("Leaving run(). ok=" + outcome.ok);
    return { status: 200, body: body };
  }

  // --- status --------------------------------------------------------------
  function status(id, authorization) {
    log.debug("Entering status().");
    const found = authorize(id, authorization);
    if (found.refusal) {
      log.debug("Leaving status(). Refused.");
      return found.refusal;
    }
    const one = found.session;
    log.debug("Leaving status().");
    return { status: 200, body: Object.assign({ ok: true,
      session: view(one) }, {
        target: one.described.target,
        bind: one.described.bind
      }, one.described.tls ? { tls: one.described.tls } : {}) };
  }

  // --- unbind / disconnect -------------------------------------------------
  async function close(id, authorization) {
    log.debug("Entering close().");
    const found = authorize(id, authorization);
    if (found.refusal) {
      log.debug("Leaving close(). Refused.");
      return found.refusal;
    }
    const one = found.session;
    if (one.busy) {
      log.debug("Leaving close(). Busy.");
      return failure(409, 'An operation is running on this connection. An ' +
        'unbind now would race it; wait for its answer first.',
        'ELDAPSESSIONBUSY', { session: view(one) });
    }
    const summary = view(one);
    // Retired first, so the close event the unbind causes is not read as
    // the directory dropping the connection.
    sessions.delete(one.id);
    timers.clear(one.idleTimer);
    timers.clear(one.lifetimeTimer);
    const outcome = await ldapClient.closeConnection(one.conn.client);
    const closedAt = now();
    log.info('ldap_sessions: ' + one.id.slice(0, 8) + '… unbound after ' +
             one.operations + ' operation(s).');
    log.debug("Leaving close().");
    return { status: 200, body: {
      operation: 'unbind',
      ok: true,
      unbind: outcome,
      session: Object.assign(summary, { state: 'closed', closedBy: 'client',
        closedAt: new Date(closedAt).toISOString(),
        lifetimeMs: closedAt - one.openedAt }),
      target: one.described.target,
      timing: { totalMs: outcome.ms }
    } };
  }

  // Close everything — for a test, or a process going down.
  async function shutdown() {
    log.debug("Entering shutdown().");
    const all = Array.from(sessions.values());
    all.forEach(function (one) {
      sessions.delete(one.id);
      timers.clear(one.idleTimer);
      timers.clear(one.lifetimeTimer);
    });
    closed.forEach(function (record) {
      timers.clear(record.timer);
    });
    closed.clear();
    await Promise.all(all.map(function (one) {
      return ldapClient.closeConnection(one.conn.client);
    }));
    log.debug("Leaving shutdown(). " + all.length + " closed.");
  }

  function counts() {
    log.debug("Entering counts().");
    const out = { open: sessions.size, opening: openingTotal,
                  closedReports: closed.size };
    log.debug("Leaving counts().");
    return out;
  }

  log.debug("Leaving createLdapSessions().");
  return {
    open: open,
    run: run,
    status: status,
    close: close,
    shutdown: shutdown,
    counts: counts,
    limits: {
      available: true,
      maxSessions: maxSessions,
      maxPerCaller: maxPerCaller,
      idleMs: idleMs,
      lifetimeMs: lifetimeMs,
      operationLimitMs: operationLimitMs
    }
  };
}

module.exports = {
  createLdapSessions: createLdapSessions,
  DEFAULTS: Object.assign({}, DEFAULTS)
};
