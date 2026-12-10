// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: ldap_client.js
//
// ---------------------------------------------------------------------------
// The guarded LDAP client behind the eight POST /ldap/* endpoints.
//
// LDAP is not an HTTP protocol. It is BER over a TCP socket (RFC 4511), so a
// browser cannot speak it at all — no `fetch`, no XHR, no WebSocket will
// produce an LDAPMessage — and the whole workflow therefore needs this service
// the way the Kerberos workflow needs `krb5_relay.js`. The page builds the
// operation, this file performs it and reports both halves.
//
// It is NOT a byte relay, and that is the difference from the Kerberos one. The
// caller sends an operation described in JSON (a DN, a filter, a list of
// changes) and this file encodes it with `ldapjs`, so the bytes on the wire are
// this service's and never the caller's. That is a much narrower primitive than
// `POST /krb5/kdc`, and it is what lets the port allowlist below be a
// convenience rather than the only thing standing between this endpoint and a
// port scanner.
//
// The library is the `node-ldapjs` SUBMODULE at the repository root, pinned by
// commit and used UNMODIFIED — `"ldapjs": "file:../node-ldapjs"` in
// api/package.json. The mock STS's embedded directory is built on the same
// submodule, which is deliberate and has one consequence worth stating: an
// interoperability bug that both sides share would be invisible to the test
// suite. `tests/api_ldap.js` is written against RFC 4511's own vocabulary
// (result codes, scopes, change operations) rather than against whatever this
// pair happens to agree on, for that reason.
//
// ---------------------------------------------------------------------------
// WHY api/ssrf_guard.js DOES NOT COVER THIS, AND WHAT IS DONE INSTEAD.
//
// Exactly the reason krb5_relay.js gives: the guard is installed on the shared
// **axios** instance — a request interceptor plus `lookup` and `createConnection`
// hooks on the outbound agents — and `net.connect(port, host)` walks past all of
// it. There is no axios in this path and no agent to hook.
//
// So this is a third enforcement of the same policy for a transport the guard
// has never seen, and like the second one it reuses the guard's DECISION
// (`blockedRangeFor`) rather than its own copy of the ranges. Two
// implementations of an address policy is one implementation and one hole.
//
// Four things bound this client:
//
//  1. **The scheme must be `ldap:` or `ldaps:`.** Not an address policy, so it
//     is not behind the address policy's off switch. `ldapjs` parses the URL
//     itself and would otherwise treat an unknown scheme as a default port.
//  2. **The address policy**, shared with the HTTP and Kerberos sides.
//  3. **Resolve, then connect to the LITERAL** that was checked. A name
//     re-resolved by the OS between the check and the connect is the
//     DNS-rebinding window. For `ldaps:` the ORIGINAL NAME is still handed to
//     TLS as `servername`, or connecting to the literal would break certificate
//     verification — which would be a security hole created by a security
//     control.
//  4. **A port allowlist**, `ldapAllowedPorts`, defaulting to the four assigned
//     ones: 389 (LDAP), 636 (LDAPS), 3268 and 3269 (the Active Directory global
//     catalogue, plain and over TLS).
//
// And the limits, which are the existing settings reused with the reasoning
// unchanged: `connectionTimeout` bounds the name lookup and, separately, the
// connection; `callTimeout` bounds the operation once a connection is up,
// because a directory that has answered is alive and thinking and a large
// subtree search legitimately takes longer than a connect; `maxContentLength`
// caps how much of a search result is accumulated in memory, because a search
// with no filter against a real directory is megabytes and a deadline does not
// bound a size.
//
// ---------------------------------------------------------------------------
// EVERY PATH ANSWERS, AND HERE THE FAILURE PATH IS THE COMMON ONE.
//
// The same rule the Kerberos relay states, for the same reason: pointing this
// at a host that may not be there, or at a DN that may not exist, is the POINT.
// A `NoSuchObject` is not an error in this endpoint's own terms — it is the
// answer, and the caller wants the result code. So the handlers in server.js
// distinguish three things that a naive implementation collapses into one 500:
//
//   * a refusal by THIS service (bad scheme, blocked address, port not allowed)
//     — 400, the caller asked for something this service will not do;
//   * a network failure (no route, refused, timed out) — 502, the caller asked
//     for something reasonable and the far end did not deliver;
//   * an LDAP RESULT CODE from the directory — **200**, with `ok: false` and the
//     code. The operation completed; the answer was "no". Reporting that as a
//     500 would make a debugger unable to show the single most interesting
//     thing about a directory.
// ---------------------------------------------------------------------------

const dns = require('dns');
const net = require('net');
const tls = require('tls');
const ldap = require('ldapjs');
// The fork's SASL bind request (#1047 in iya-sts, where the SERVER half was
// written). It is the fork's own file, loaded through the package's path and
// not copied: see saslBind() below for the one thing this file adds to it.
const saslBindMessages = require('ldapjs/lib/messages/sasl_bind.js');
const ldapErrors = require('ldapjs/lib/errors');

// ---------------------------------------------------------------------------
// SASL EXTERNAL (RFC 4513 section 5.2.1.2, RFC 4422 appendix A), WITHOUT
// CHANGING THE LIBRARY.
//
// ldapjs's `Client.bind()` sends the SIMPLE choice and nothing else, and
// `@ldapjs/messages`' BindRequest has a `TODO add support for SASL` where its
// encoder would write anything else. The fork already carries the other half:
// `lib/messages/sasl_bind.js`, a BindRequest subclass whose mechanism and
// credentials its SERVER decodes. What that class does not do is ENCODE —
// it inherits BindRequest's `_toBer()`, which writes `[0] simple`.
//
// So this file subclasses it once more and gives it the encoder RFC 4511
// section 4.2 describes:
//
//   BindRequest ::= [APPLICATION 0] SEQUENCE {
//        version   INTEGER (1 .. 127),
//        name      LDAPDN,
//        authentication  CHOICE { ..., sasl [3] SaslCredentials } }
//   SaslCredentials ::= SEQUENCE {
//        mechanism    LDAPString,
//        credentials  OCTET STRING OPTIONAL }
//
// and hands the message to the client's own send path (`_send`, the method
// `Client.bind()` itself ends in). That is the point of doing it this way
// rather than writing bytes to a socket: the message goes out on the SAME
// connection, through the same message tracker, with the same per-request
// timeout and the same response parser as every other operation here, on a
// socket that was opened through every guard this file applies. It is not a
// relay, and nothing about it is the caller's bytes — the mechanism is one of
// a closed list and the credentials are the authzId as text.
//
// `_send` is underscore-private in ldapjs. It is also the only door: the
// library has no public way to send a message it did not build. The
// alternative was to change the fork, which the header of this file rules
// out, and the cost is a dependency on a method whose signature has not
// changed since ldapjs 1.x. tests/api_ldap_session.js binds through it
// against the fork's own server, so a pin that changes it fails there.
// ---------------------------------------------------------------------------

// [APPLICATION 0], constructed: the BindRequest's own tag.
const LDAP_REQ_BIND = 0x60;
// OCTET STRING, the universal tag both LDAPString and OCTET STRING use.
const BER_OCTET_STRING = 0x04;

class SaslBindOut extends saslBindMessages.SaslBindRequest {
  _toBer(ber) {
    ber.startSequence(LDAP_REQ_BIND);
    ber.writeInt(this.version);
    ber.writeString(String(this.name || ''));
    ber.startSequence(saslBindMessages.SASL_CHOICE);
    ber.writeString(this.mechanism, BER_OCTET_STRING);
    // OPTIONAL, and absent is not the same as empty: RFC 4422 appendix A
    // reads an EXTERNAL message with no credentials as "authorize as the
    // identity the external channel authenticated", while an empty one is
    // an authorization identity of zero length.
    if (this.saslCredentials) {
      ber.writeBuffer(this.saslCredentials, BER_OCTET_STRING);
    }
    ber.endSequence();
    ber.endSequence();
    return ber;
  }
}

// The bind mechanisms this client will send. A CLOSED list: an unknown name
// is refused rather than sent, for the same reason SCOPES is closed.
// "simple" is RFC 4511 section 4.2's own choice; EXTERNAL is the one SASL
// mechanism whose credentials are not a secret this service would have to
// carry (RFC 4513 section 5.2.1.2: the identity is the TLS client
// certificate's).
const BIND_MECHANISMS = ['simple', 'EXTERNAL'];

// The most a PEM or a base64 PKCS#12 field may hold. A certificate chain of a
// handful of certificates is a few kilobytes; this is generous and still
// keeps a caller from parking megabytes in a TLS context.
const MAX_TLS_MATERIAL_CHARS = 65536;

// A certificate summary for the report: what a reader checks, and nothing
// a reader cannot. `subject` and `issuer` are node's objects flattened into
// the "CN=..., O=..." order node gives them in.
//
// These two, like parseLdapUrl() and resultOf() below, are module-level
// formatting helpers with no logger in scope — the logger is the one
// createLdapClient() is handed — and so carry no Entering/Leaving pair. Their
// callers log.
function nameOf(value) {
  if (!value || typeof value !== 'object') {
    return '';
  }
  return Object.keys(value).map(function (key) {
    return key + '=' + [].concat(value[key]).join('+');
  }).join(', ');
}

function certificateSummary(cert) {
  if (!cert || typeof cert !== 'object' || !Object.keys(cert).length) {
    return null;
  }
  return {
    subject: nameOf(cert.subject),
    issuer: nameOf(cert.issuer),
    serialNumber: String(cert.serialNumber || ''),
    validFrom: String(cert.valid_from || ''),
    validTo: String(cert.valid_to || ''),
    fingerprint256: String(cert.fingerprint256 || ''),
    subjectAltName: String(cert.subjectaltname || '')
  };
}

// The assigned ports. 389 and 636 are LDAP and LDAPS; 3268 and 3269 are the
// Active Directory global catalogue, which is where a real debugging session
// spends much of its time because it is the only place a forest-wide search
// works.
const DEFAULT_ALLOWED_PORTS = [389, 636, 3268, 3269];

const DEFAULT_CONNECT_TIMEOUT_MS = 5000;
const DEFAULT_CALL_TIMEOUT_MS = 10000;
const DEFAULT_MAX_RESULT_BYTES = 1048576;

// A ceiling on the number of entries this service will accumulate from one
// search, independent of the byte cap. Both are needed: a million one-attribute
// entries is well inside a megabyte of values and is still a million objects to
// build, and a single entry carrying a large `jpegPhoto` is one object and is
// still megabytes. The caller may ask for fewer with the protocol's own
// `sizeLimit`; it may not ask for more.
const DEFAULT_MAX_ENTRIES = 1000;

// The scopes, by their RFC 4511 section 4.5.1.2 names. Spelled out here rather
// than passed through, because ldapjs accepts several aliases for each and a
// debugger that silently reinterpreted `one` as `sub` would report a result set
// that is a SUPERSET of what was asked for — which every assertion about the
// contents still passes, so the mistake is invisible in the one direction that
// makes it hardest to find. It has already happened once, on the mock's side.
const SCOPES = { base: 'base', one: 'one', sub: 'sub' };

// The three modify operations of RFC 4511 section 4.6. Same reasoning: an
// unrecognised operation must be a refusal and never a default.
const MODIFY_OPERATIONS = ['add', 'delete', 'replace'];

function resolvePositiveNumber(value, fallback, name, log) {
  log.debug("Entering resolvePositiveNumber().");
  if (typeof value === 'number' && isFinite(value) && value > 0) {
    log.debug("Leaving resolvePositiveNumber().");
    return value;
  }
  if (value !== undefined && value !== null) {
    log.error('ldap_client: ' + name + ' is not a positive number (' +
              JSON.stringify(value) + '); using ' + fallback + '.');
  }
  log.debug("Leaving resolvePositiveNumber().");
  return fallback;
}

// The port allowlist. A malformed entry is dropped with its reason logged, and
// an allowlist that ends up empty refuses every call — the safe direction, but
// almost certainly a mistake, so it is logged as one.
function resolveAllowedPorts(value, log) {
  log.debug("Entering resolveAllowedPorts().");
  if (value === undefined || value === null) {
    log.debug("Leaving resolveAllowedPorts().");
    return DEFAULT_ALLOWED_PORTS.slice();
  }
  if (value === 'any') {
    // Spelled as a word, like krb5ServicePorts's own "any", so that widening
    // this cannot be a plausible typo. It is far less dangerous here than there
    // — this client sends LDAP it encoded itself, not caller-supplied bytes —
    // but a deployment that wants it should still have said so.
    log.debug("Leaving resolveAllowedPorts(). Any port is allowed.");
    return 'any';
  }
  if (!Array.isArray(value)) {
    log.error('ldap_client: ldapAllowedPorts must be an array of port ' +
              'numbers, or the string "any"; using the default ' +
              DEFAULT_ALLOWED_PORTS.join(', ') + '.');
    log.debug("Leaving resolveAllowedPorts().");
    return DEFAULT_ALLOWED_PORTS.slice();
  }
  const ports = [];
  for (const entry of value) {
    const port = typeof entry === 'number' ? entry : parseInt(entry, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      log.error('ldap_client: ignoring ldapAllowedPorts entry ' +
                JSON.stringify(entry) +
                ' — a port must be an integer from 1 to 65535.');
      continue;
    }
    if (ports.indexOf(port) === -1) ports.push(port);
  }
  if (!ports.length) {
    log.error('ldap_client: ldapAllowedPorts contained no usable ports, so ' +
              'every LDAP call will be refused. That is the safe direction, ' +
              'but it is almost certainly a configuration mistake.');
  }
  log.debug("Leaving resolveAllowedPorts().");
  return ports;
}

// The URL, split into the parts this file needs, with the scheme checked.
//
// Written out rather than taken from `ldap.parseURL`, because the check has to
// happen BEFORE anything is handed to the library: an unknown scheme is
// something this service refuses, and a parser that helpfully defaults one is a
// parser that has already made the decision.
function parseLdapUrl(value) {
  const text = String(value == null ? '' : value).trim();
  const match = /^(ldaps?):\/\/([^/?#]+)(\/.*)?$/i.exec(text);
  if (!match) {
    return { ok: false,
             reason: 'not an LDAP URL. It must begin ldap:// or ldaps://' };
  }
  const scheme = match[1].toLowerCase();
  let authority = match[2];
  // An IPv6 literal is written in brackets, and the colon inside it is not the
  // port separator. Getting this wrong turns ldaps://[::1]:636 into a host of
  // "[" and a port of nothing, which then fails as a DNS error naming a
  // bracket.
  let host;
  let port;
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(authority);
  if (v6) {
    host = v6[1];
    port = v6[2] ? parseInt(v6[2], 10) : null;
  } else {
    const parts = authority.split(':');
    host = parts[0];
    port = parts.length > 1 ? parseInt(parts[1], 10) : null;
  }
  if (!host) {
    return { ok: false, reason: 'the URL names no host' };
  }
  if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) {
    return { ok: false, reason: 'the port is not a number from 1 to 65535' };
  }
  if (port === null) port = (scheme === 'ldaps') ? 636 : 389;
  return { ok: true, scheme: scheme, host: host, port: port,
           secure: scheme === 'ldaps' };
}

// An LDAP result code with its RFC 4511 appendix A name, from whatever ldapjs
// threw. Both halves matter to a debugger: the number is what an operator's
// runbook is written against, the name is what makes the number readable.
function resultOf(err) {
  if (!err) return { code: 0, name: 'success' };
  const code = (typeof err.code === 'number') ? err.code : null;
  // ldapjs names its error classes after the result code — InvalidCredentials-
  // Error, NoSuchObjectError — so the name is derived from the class rather
  // than from a second table that could disagree with the library's own.
  const name = String(err.name || '')
    .replace(/Error$/, '')
    .replace(/^([A-Z])/, function (c) { return c.toLowerCase(); });
  return { code: code, name: name || 'unknown' };
}

function createLdapClient(appconfig, guard, log, deps) {
  log.debug("Entering createLdapClient().");
  appconfig = appconfig || {};
  const logger = log || { debug() {}, info() {}, warn() {}, error() {} };

  // Injectable for the same reason krb5_relay.js's is: a deadline cannot be
  // tested against a resolver that works, and `dns.lookup` is getaddrinfo, so
  // it ignores `dns.setServers` and cannot be pointed at a black hole from
  // inside the process. `tests/api_ldap.js` passes one that never calls back.
  // Nothing in server.js supplies this.
  const lookup = (deps && deps.lookup) || dns.lookup;
  // Injectable for a different reason: so a test can assert what this file
  // asked the library for without a directory on the other end.
  const createClient = (deps && deps.createClient) || ldap.createClient;

  const allowedPorts = resolveAllowedPorts(appconfig.ldapAllowedPorts, logger);
  const anyPort = allowedPorts === 'any';
  const connectTimeout = resolvePositiveNumber(appconfig.connectionTimeout,
    DEFAULT_CONNECT_TIMEOUT_MS, 'connectionTimeout', logger);
  const callTimeout = resolvePositiveNumber(appconfig.callTimeout,
    DEFAULT_CALL_TIMEOUT_MS, 'callTimeout', logger);
  const maxResultBytes = resolvePositiveNumber(appconfig.maxContentLength,
    DEFAULT_MAX_RESULT_BYTES, 'maxContentLength', logger);
  const maxEntries = resolvePositiveNumber(appconfig.ldapMaxEntries,
    DEFAULT_MAX_ENTRIES, 'ldapMaxEntries', logger);
  // The address policy is the guard's, not a second copy of it.
  const addressPolicyEnabled = !!(guard && guard.enabled);

  logger.info('ldap_client: ports ' +
    (anyPort ? 'ANY (ldapAllowedPorts is "any")'
             : (allowedPorts.join(', ') || '(none — every call is refused)')) +
    '; connect timeout ' + connectTimeout + ' milliseconds; call timeout ' +
    callTimeout + ' milliseconds; result cap ' + maxResultBytes + ' bytes and ' +
    maxEntries + ' entries; address policy ' +
    (addressPolicyEnabled ? 'ENABLED (shared with ssrf_guard)' : 'disabled'));

  function refuse(message, code) {
    const error = new Error(message);
    error.code = code || 'ELDAPREFUSED';
    error.refused = true;
    return error;
  }

  function assertPortAllowed(port) {
    log.debug("Entering assertPortAllowed().");
    if (anyPort) {
      log.debug("Leaving assertPortAllowed(). Any port is allowed.");
      return;
    }
    if (allowedPorts.indexOf(port) === -1) {
      log.debug("Leaving assertPortAllowed(). The port is not allowed.");
      throw refuse('Refusing to connect to port ' + port + '. This service ' +
        'speaks LDAP to LDAP ports only (' +
        (allowedPorts.join(', ') || 'none configured') + '). Add the port to ' +
        'ldapAllowedPorts if this deployment needs it, or set that setting to ' +
        'the string "any".', 'ELDAPPORTNOTALLOWED');
    }
    log.debug("Leaving assertPortAllowed().");
  }

  // Resolve the host and return an address that has passed the policy. A
  // literal is checked directly — node never calls a resolver for one, which is
  // the gap that made the HTTP guard need two hooks rather than one.
  //
  // The lookup is on its own deadline, and it has to be: the connect budget is
  // armed by ldapjs once a socket exists, so until this settles NOTHING is
  // timing the call. That is the same hang `krb5_relay.js` records having hit
  // on a stub resolver waiting out its retries, and the symptom on this
  // endpoint would be identical — a browser waiting on an api that never
  // replies.
  //
  // A late callback is dropped rather than raced: `dns.lookup` runs in the
  // libuv threadpool and cannot be cancelled.
  function resolveAllowedAddress(host) {
    log.debug("Entering resolveAllowedAddress(). host=" + host);
    log.debug("Leaving resolveAllowedAddress(). The promise is pending.");
    return new Promise(function (resolve, reject) {
      const literalFamily = net.isIP(host);
      if (literalFamily) {
        const range = addressPolicyEnabled && guard.blockedRangeFor(host);
        if (range) {
          return reject(refuse('Refusing to open a connection to ' + host +
            ': it is in the blocked range ' + range + '. This service does ' +
            'not connect to loopback or private network addresses. Set ' +
            'blockPrivateNetworkCalls to false in the api configuration if ' +
            'this deployment is meant to — the local and containerized ' +
            'stacks do, because their directory IS a private address.',
            'EBLOCKEDADDRESS'));
        }
        return resolve({ address: host, family: literalFamily,
                         wasLiteral: true });
      }
      let settled = false;
      const deadline = setTimeout(function () {
        if (settled) {
          return;
        }
        settled = true;
        logger.warn('ldap_client: gave up resolving ' + host + ' after ' +
                    connectTimeout + ' milliseconds');
        reject(refuse('Timed out after ' + connectTimeout + ' milliseconds ' +
          'resolving ' + host + '. The name was never turned into an address, ' +
          'so no connection was attempted — this is a DNS problem on the ' +
          'machine running this service rather than anything about the ' +
          'directory. Check the resolver, or give the server by address.',
          'ELDAPDNSTIMEOUT'));
      }, connectTimeout);
      lookup(host, { all: true }, function (err, addresses) {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(deadline);
        if (err) {
          return reject(refuse('Could not resolve ' + host + ': ' +
            err.message + ' (' + err.code + ').', 'ELDAPDNS'));
        }
        const list = Array.isArray(addresses) ? addresses : [addresses];
        for (const entry of list) {
          const range = addressPolicyEnabled &&
            guard.blockedRangeFor(entry.address);
          if (range) {
            logger.warn('ldap_client: refused ' + host + ' -> ' +
                        entry.address + ' (' + range + ')');
            return reject(refuse('Refusing to connect to ' + host +
              ': it resolves to ' + entry.address + ', which is in the ' +
              'blocked range ' + range + '. Note that a name is judged by ' +
              'what it RESOLVES to, so localtest.me and 127.0.0.1.nip.io are ' +
              'caught by the same rule.', 'EBLOCKEDADDRESS'));
          }
        }
        // Connect to the literal that was checked, not to the name.
        // Re-resolving at connect time is the DNS-rebinding window.
        resolve({ address: list[0].address, family: list[0].family,
                  wasLiteral: false });
      });
    });
  }

  // --- what the caller asked the connection to present ------------------
  //
  // The bind mechanism, checked against a closed list before anything is
  // connected. `authzId` is EXTERNAL's credentials (RFC 4513 section
  // 5.2.1.8): sent as written when given, ABSENT when not — see SaslBindOut.
  function bindSpecOf(options) {
    log.debug("Entering bindSpecOf().");
    const asked = options.mechanism == null || options.mechanism === ''
      ? 'simple' : String(options.mechanism);
    let mechanism = null;
    BIND_MECHANISMS.forEach(function (one) {
      if (one.toLowerCase() === asked.toLowerCase()) {
        mechanism = one;
      }
    });
    if (!mechanism) {
      log.debug("Leaving bindSpecOf(). Unknown mechanism.");
      throw refuse('Unknown bind mechanism ' + JSON.stringify(asked) +
        '. This service sends ' + BIND_MECHANISMS.join(' or ') + ': the ' +
        'simple bind of RFC 4511 section 4.2, or SASL EXTERNAL (RFC 4513 ' +
        'section 5.2.1.2), whose identity is the TLS client certificate.',
        'ELDAPBADMECHANISM');
    }
    const spec = {
      mechanism: mechanism,
      bindDn: String(options.bindDn == null ? '' : options.bindDn),
      password: mechanism === 'simple'
        ? String(options.password == null ? '' : options.password) : '',
      authzId: (mechanism === 'EXTERNAL' && options.authzId != null &&
                options.authzId !== '')
        ? String(options.authzId) : null
    };
    log.debug("Leaving bindSpecOf(). mechanism=" + mechanism);
    return spec;
  }

  // The trust anchors and the client certificate for an ldaps: connection,
  // checked BEFORE any socket is opened. tls.createSecureContext() is the
  // same parser tls.connect() would run, so a key that does not match its
  // certificate, a wrong passphrase or a PEM that is not one is a 400 naming
  // the field here rather than an `error` event from inside ldapjs that reads
  // like the directory refusing the connection. Neither the key nor the
  // passphrase is ever put in a message, a log line or an answer.
  function tlsMaterialOf(options, url) {
    log.debug("Entering tlsMaterialOf().");
    const text = function (name) {
      log.debug("Entering text(). name=" + name);
      const value = options[name];
      log.debug("Leaving text().");
      return (value == null || value === '') ? '' : String(value);
    };
    const ca = text('caPem');
    const cert = text('clientCertificatePem');
    const key = text('clientKeyPem');
    const keyPassphrase = text('clientKeyPassphrase');
    const pkcs12 = text('clientPkcs12').replace(/\s+/g, '');
    const pkcs12Passphrase = text('clientPkcs12Passphrase');
    const fields = { caPem: ca, clientCertificatePem: cert,
                     clientKeyPem: key, clientPkcs12: pkcs12 };
    Object.keys(fields).forEach(function (name) {
      if (fields[name].length > MAX_TLS_MATERIAL_CHARS) {
        log.debug("Leaving tlsMaterialOf(). " + name + " is too long.");
        throw refuse(name + ' is ' + fields[name].length + ' characters; ' +
          'this service accepts at most ' + MAX_TLS_MATERIAL_CHARS + '.',
          'ELDAPTLSMATERIAL');
      }
    });
    const material = {
      verifyServer: options.rejectUnauthorized !== false,
      customCa: !!ca,
      clientCertificateSource: pkcs12 ? 'pkcs12' : (cert ? 'pem' : null),
      // The options handed to tls.connect(); never echoed.
      options: {}
    };
    if (!ca && !cert && !key && !pkcs12) {
      log.debug("Leaving tlsMaterialOf(). Nothing to present.");
      return material;
    }
    if (!url.secure) {
      log.debug("Leaving tlsMaterialOf(). Not a TLS connection.");
      throw refuse('A CA certificate and a client certificate apply to an ' +
        'ldaps:// connection only — this service offers no StartTLS, so an ' +
        'ldap:// URL never reaches a TLS handshake that could use them.',
        'ELDAPTLSMATERIAL');
    }
    if (pkcs12 && (cert || key)) {
      log.debug("Leaving tlsMaterialOf(). Both forms of a client credential.");
      throw refuse('Give the client certificate either as PEM (certificate ' +
        'and key) or as PKCS#12, not both: which one would be presented is ' +
        'a decision this service will not make for the caller.',
        'ELDAPTLSMATERIAL');
    }
    if ((cert && !key) || (key && !cert)) {
      log.debug("Leaving tlsMaterialOf(). Half a client credential.");
      throw refuse('A client certificate needs its private key, and a key ' +
        'its certificate: clientCertificatePem and clientKeyPem go ' +
        'together.', 'ELDAPTLSMATERIAL');
    }
    if (ca && ca.indexOf('-----BEGIN CERTIFICATE-----') < 0) {
      // node SKIPS what in `ca` is not a PEM certificate, without a word, so
      // a pasted DER or a stray file would leave an EMPTY trust store and
      // every handshake would then fail for a reason that names nothing.
      log.debug("Leaving tlsMaterialOf(). The CA is not PEM.");
      throw refuse('caPem holds no PEM certificate (a -----BEGIN ' +
        'CERTIFICATE----- block). Give the CA certificate, or its chain, ' +
        'as PEM.', 'ELDAPTLSMATERIAL');
    }
    if (ca) {
      // Supplied anchors REPLACE the platform roots rather than adding to
      // them — the same choice POST /tls/connect makes, for its reason: a
      // chain that verified for a reason the caller did not ask about is
      // not an answer to "does it verify against THIS root".
      material.options.ca = ca;
    }
    if (cert) {
      // The certificate field may carry the chain after the leaf, and should
      // when an intermediate issued it: a server builds its path from what
      // the client SENT (see api/CLAUDE.md, The TLS probe).
      material.options.cert = cert;
      material.options.key = key;
      if (keyPassphrase) {
        material.options.passphrase = keyPassphrase;
      }
    }
    if (pkcs12) {
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(pkcs12)) {
        log.debug("Leaving tlsMaterialOf(). PKCS#12 is not base64.");
        throw refuse('clientPkcs12 must be the PKCS#12 file in base64.',
                     'ELDAPTLSMATERIAL');
      }
      material.options.pfx = Buffer.from(pkcs12, 'base64');
      if (pkcs12Passphrase) {
        material.options.passphrase = pkcs12Passphrase;
      }
    }
    try {
      tls.createSecureContext(material.options);
    } catch (e) {
      // node's message names the OpenSSL routine and reason ("bad decrypt",
      // "key values mismatch", "no start line"), never the material.
      log.debug("Leaving tlsMaterialOf(). The material did not load.");
      throw refuse('The TLS material could not be loaded: ' + e.message +
        '. Check that the certificate and the key are PEM, that the key is ' +
        'the certificate\'s, and the passphrase.', 'ELDAPTLSMATERIAL');
    }
    log.debug("Leaving tlsMaterialOf(). customCa=" + material.customCa +
              " client=" + material.clientCertificateSource);
    return material;
  }

  // What the TLS handshake produced, read off the socket ldapjs hands its
  // `connect` listeners. A client certificate is reported as CONFIGURED: a
  // TLS client sends one only when the server's CertificateRequest asks for
  // it, and neither node nor OpenSSL tells the client whether it did (the
  // measurement POST /tls/connect makes with two handshakes is not one a
  // bind can make). Under TLS 1.3 a server that refuses the certificate
  // does so AFTER this point — see onBindResult().
  function tlsReportOf(socket, material) {
    log.debug("Entering tlsReportOf().");
    if (!socket || typeof socket.getPeerCertificate !== 'function') {
      log.debug("Leaving tlsReportOf(). Not a TLS socket.");
      return null;
    }
    let cipher = null;
    try {
      const c = socket.getCipher();
      cipher = c ? String(c.name || '') : null;
    } catch (e) {
      log.debug("Caught in tlsReportOf(): " + e.message);
      cipher = null;
    }
    const client = certificateSummary(socket.getCertificate());
    const report = {
      protocol: socket.getProtocol ? socket.getProtocol() : null,
      cipher: cipher,
      verifyServer: material.verifyServer,
      customCa: material.customCa,
      authorized: !!socket.authorized,
      authorizationError: socket.authorizationError
        ? String(socket.authorizationError) : null,
      serverCertificate: certificateSummary(socket.getPeerCertificate()),
      clientCertificate: client
        ? Object.assign({ source: material.clientCertificateSource,
                          note: 'Configured, and sent only if the server ' +
                            'asked for one in its CertificateRequest; a ' +
                            'TLS client is not told whether it did.' },
                        client)
        : null
    };
    log.debug("Leaving tlsReportOf(). protocol=" + report.protocol);
    return report;
  }

  // Send a SASL bind on a connected client and call back with the error
  // ldapjs would give a simple bind (an LDAPError named after the result
  // code), or null on success. See SaslBindOut at the top of this file.
  function saslBind(client, spec, callback) {
    log.debug("Entering saslBind(). mechanism=" + spec.mechanism +
              " authzId=" + (spec.authzId === null ? 'absent' : 'present'));
    const request = new SaslBindOut({
      name: spec.bindDn,
      mechanism: spec.mechanism,
      saslCredentials: spec.authzId === null
        ? null : Buffer.from(spec.authzId, 'utf8')
    });
    log.debug("Leaving saslBind(). The bind was issued.");
    return client._send(request, [ldapErrors.LDAP_SUCCESS], null, callback);
  }

  // Open a connection and bind it. Resolves with the bound client; the caller
  // is responsible for unbinding it, which `withConnection` below does in a
  // `finally` so that no path can leak a socket.
  function connectAndBind(target, url, spec, material, report) {
    log.debug("Entering connectAndBind().");
    log.debug("Leaving connectAndBind(). The promise is pending.");
    return new Promise(function (resolve, reject) {
      let settled = false;
      // The URL given to the library names the ADDRESS that was checked, not
      // the host that was asked for. For ldaps: the original name still has to
      // reach TLS or certificate verification would compare the certificate
      // against an IP address and fail every time — a security control
      // producing a security hole. `servername` is what carries it.
      const dialled = url.scheme + '://' +
        (net.isIPv6(target.address) ? '[' + target.address + ']'
                                    : target.address) +
        ':' + url.port;
      const tlsOptions = url.secure
        ? Object.assign({ servername: url.host,
            // The same choice every other endpoint here offers, for the same
            // reason: a test directory's certificate is self-signed, and
            // refusing it would make the workflow untestable. Only an explicit
            // false disables verification, so a missing or oddly-typed field in
            // a request body cannot quietly stop certificates being checked.
            rejectUnauthorized: report.rejectUnauthorized },
            material.options)
        : undefined;
      let client;
      try {
        client = createClient({
          url: dialled,
          log: logger,
          tlsOptions: tlsOptions,
          connectTimeout: connectTimeout,
          timeout: callTimeout,
          // NO RECONNECTION. ldapjs will otherwise retry a dropped connection
          // behind the caller's back, which is right for a long-lived
          // application client and wrong for a debugger: the whole value here
          // is showing exactly what happened once, and a silent retry turns an
          // intermittent failure into a report that says everything worked.
          // It matters twice over for a session (api/ldap_sessions.js): a
          // reconnected socket is a NEW connection with no bind on it, so
          // every operation after it would run anonymously under a status
          // line that still said who it was bound as.
          reconnect: false,
          // Nothing may sit in a queue either. A queued operation is one whose
          // timing this file did not measure and whose failure it cannot
          // attribute.
          queueDisable: true
        });
        // ldapjs takes the host off WHATWG URL's `hostname`, which keeps an
        // IPv6 literal's brackets, and dials "[::1]" as a NAME: getaddrinfo
        // ENOTFOUND (CI run 48584073233, where localhost resolved to ::1
        // first). The fork is not patched from here; the parsed URL is
        // corrected before its first connect attempt, which ldapjs makes
        // from a backoff timer and never in the constructor.
        (client.urls || []).forEach(function (u) {
          if (u && /^\[.*\]$/.test(u.hostname)) {
            u.hostname = u.hostname.slice(1, -1);
          }
        });
      } catch (e) {
        return reject(refuse('Could not create an LDAP client for ' + dialled +
          ': ' + e.message, 'ELDAPCLIENT'));
      }

      function finish(err, value) {
        log.debug("Entering finish().");
        if (settled) {
          log.debug("Leaving finish(). It had already settled.");
          return;
        }
        settled = true;
        if (err) {
          try {
            client.destroy();
          } catch (e) {
            // Already gone. Nothing to do, and nothing worth reporting: the
            // failure the caller is about to be told about is the real one.
            log.debug("Caught in finish(): " + e.message);
          }
          log.debug("Leaving finish(). Rejecting.");
          return reject(err);
        }
        log.debug("Leaving finish(). Resolving.");
        resolve(value);
      }

      // A connection-level failure arrives here rather than on the bind
      // callback, and it is the common one when a host is not listening.
      client.on('error', function (err) {
        finish(refuse('Could not reach the directory at ' + url.host + ':' +
          url.port + (target.wasLiteral ? '' : ' [' + target.address + ']') +
          ': ' + err.message + (err.code ? ' (' + err.code + ')' : '') + '.',
          'ELDAPCONNECT'));
      });
      client.on('connectTimeout', function () {
        finish(refuse('Timed out after ' + connectTimeout + ' milliseconds ' +
          'connecting to ' + target.address + ':' + url.port + '. Nothing ' +
          'accepted a connection — either no directory is listening there, ' +
          'or a firewall is dropping the packets silently.',
          'ELDAPCONNECTTIMEOUT'));
      });

      // THE BIND WAITS FOR THE SOCKET, and this is not optional given
      // `queueDisable` above. ldapjs's client is created in a not-yet-connected
      // state and an operation issued before the `connect` event is either
      // QUEUED or, with the queue off, refused immediately with result code 80
      // and the message "connection unavailable". That refusal looks exactly
      // like a directory answering `other`, so the first working version of
      // this file reported a healthy local server as a failed bind with a code
      // that has nothing to do with credentials. Binding from inside the
      // `connect` handler is what makes queueDisable safe rather than wrong:
      // nothing is ever issued early, so nothing ever needs a queue.
      client.on('connect', function (socket) {
        report.connectedAt = Date.now();
        if (url.secure) {
          report.tls = tlsReportOf(socket, material);
        }
        doBindNow();
      });

      function doBindNow() {
        log.debug("Entering doBindNow(). mechanism=" + spec.mechanism);
        if (spec.mechanism === 'simple') {
          log.debug("Leaving doBindNow(). A simple bind was issued.");
          client.bind(spec.bindDn, spec.password, onBindResult);
          return;
        }
        log.debug("Leaving doBindNow(). A SASL bind was issued.");
        saslBind(client, spec, onBindResult);
      }

      function onBindResult(err) {
        log.debug("Entering onBindResult().");
        report.boundAt = Date.now();
        if (err && err.name === 'ConnectionError') {
          // The socket closed before the directory answered. Not a result
          // code — ldapjs dresses it as 80 — and the commonest cause on an
          // ldaps: connection is a refused client certificate: under TLS 1.3
          // the client's handshake is complete before the server has judged
          // the certificate, and node's own TLS server answers a refusal by
          // hanging up (api/CLAUDE.md, The TLS probe).
          log.debug("Leaving onBindResult(). The connection closed.");
          return finish(refuse('The directory closed the connection before ' +
            'it answered the bind' + (url.secure
              ? '. Over ldaps:// that is how a server refuses a client ' +
                'certificate (or requires one that was not sent) under TLS ' +
                '1.3, where the client has finished its handshake before ' +
                'the server judges the certificate'
              : '') + '.', 'ELDAPCONNECTIONCLOSED'));
        }
        if (err) {
          // A bind that is REFUSED is not a failure of this endpoint: it is the
          // answer, and it is the single most interesting thing a directory
          // says. It is carried out as a value rather than thrown, so the
          // handler can report result code 49 with a 200.
          const result = resultOf(err);
          report.bindResult = result;
          report.bindMessage = err.message;
          log.debug("Leaving onBindResult(). The directory refused it: " +
                    result.name + ' (' + result.code + ').');
          return finish(null, { client: client, bound: false });
        }
        report.bindResult = { code: 0, name: 'success' };
        log.debug("Leaving onBindResult(). The bind succeeded.");
        finish(null, { client: client, bound: true });
      }
    });
  }

  // Everything about the connection that is checked before a socket is
  // opened, then the socket and the bind. Resolves with an OPEN connection
  // record whether or not the bind succeeded (`bound` says); the caller
  // closes it with closeConnection(). One-shot calls do that in
  // withConnection() below; api/ldap_sessions.js keeps it open.
  async function openConnection(options) {
    log.debug("Entering openConnection().");
    const url = parseLdapUrl(options.url);
    if (!url.ok) {
      log.debug("Leaving openConnection(). The URL was refused.");
      throw refuse('Refusing to use ' + JSON.stringify(options.url) + ': ' +
        url.reason + '. This endpoint speaks LDAP, so the scheme is the one ' +
        'thing about the URL it cannot be flexible about.', 'ELDAPBADURL');
    }
    assertPortAllowed(url.port);
    const spec = bindSpecOf(options);
    const material = tlsMaterialOf(options, url);
    const target = await resolveAllowedAddress(url.host);

    const report = {
      startedAt: Date.now(),
      connectedAt: null,
      boundAt: null,
      bindResult: null,
      bindMessage: '',
      tls: null,
      // Only an explicit false disables certificate verification.
      rejectUnauthorized: options.rejectUnauthorized !== false
    };
    const connection = await connectAndBind(target, url, spec, material,
                                            report);
    log.debug("Leaving openConnection(). bound=" + connection.bound);
    return { client: connection.client, bound: connection.bound, url: url,
             target: target, spec: spec, report: report };
  }

  // Unbind and close. The `destroy` after the unbind is not redundant:
  // `unbind` is itself an LDAP operation and can hang against a server that
  // has stopped answering, in which case the socket is still open and the
  // process still has a descriptor. Resolves with what happened, for the
  // session's Unbind / Disconnect report; never rejects.
  async function closeConnection(client) {
    log.debug("Entering closeConnection().");
    const startedAt = Date.now();
    const outcome = { unbindSent: false, closedAfterUnbind: false,
                      socketClosed: false, closedBy: null, ms: 0 };
    const alreadyGone = !client.connected || !client._socket;
    if (!alreadyGone) {
      await new Promise(function (resolve) {
        // A server that never closes its end is not waited on for longer
        // than this; destroy() below closes ours either way.
        const done = setTimeout(resolve, 1000);
        try {
          client.unbind(function () {
            // ldapjs calls back once the socket has CLOSED: the UnbindRequest
            // has no response (RFC 4511 section 4.3), so the library ends its
            // side and reports the close as the unbind's completion.
            outcome.closedAfterUnbind = true;
            clearTimeout(done);
            resolve();
          });
          outcome.unbindSent = true;
        } catch (e) {
          logger.warn('ldap_client: the unbind did not complete: ' +
                      e.message);
          clearTimeout(done);
          resolve();
        }
      });
    }
    try {
      client.destroy();
    } catch (e) {
      // Already closed by the unbind. Expected, and not worth a line.
      log.debug("Caught in closeConnection(): " + e.message);
    }
    outcome.socketClosed = true;
    outcome.closedBy = alreadyGone ? 'server' : 'client';
    outcome.ms = Date.now() - startedAt;
    log.debug("Leaving closeConnection(). unbindSent=" + outcome.unbindSent);
    return outcome;
  }

  // The members every answer carries about the connection: where it went,
  // how it was bound, how long each part took, and the TLS handshake.
  function describeConnection(conn, finishedAt) {
    log.debug("Entering describeConnection().");
    const report = conn.report;
    const spec = conn.spec;
    const bind = {
      mechanism: spec.mechanism,
      dn: spec.bindDn,
      anonymous: spec.mechanism === 'simple' && spec.bindDn === '',
      // The password is never echoed. Its LENGTH is, because "did the field
      // reach the server at all" is a real question when a bind fails and a
      // debugger that answers it with silence sends people hunting.
      passwordChars: spec.password.length,
      result: report.bindResult
    };
    if (spec.mechanism !== 'simple') {
      bind.authzId = spec.authzId;
    }
    const described = {
      target: {
        // An IPv6 literal goes back in its brackets, or the URL reported
        // (ldaps://::1:636) is not one a client could be given back.
        url: conn.url.scheme + '://' +
             (net.isIPv6(conn.url.host) ? '[' + conn.url.host + ']'
                                        : conn.url.host) +
             ':' + conn.url.port,
        host: conn.url.host,
        address: conn.target.address,
        port: conn.url.port,
        secure: conn.url.secure,
        resolved: !conn.target.wasLiteral
      },
      bind: bind,
      timing: {
        totalMs: finishedAt - report.startedAt,
        // Split rather than summed, because the two answer different questions
        // and a single number hides which one went wrong: a slow CONNECT is the
        // network, a slow BIND is the directory deciding.
        connectMs: report.connectedAt
          ? report.connectedAt - report.startedAt : null,
        bindMs: (report.boundAt && report.connectedAt)
          ? report.boundAt - report.connectedAt : null
      }
    };
    if (report.tls) {
      described.tls = report.tls;
    }
    log.debug("Leaving describeConnection().");
    return described;
  }

  // Open, bind, run `body`, unbind — the one-shot shape every POST /ldap/*
  // operation has always had.
  async function withConnection(options, body) {
    log.debug("Entering withConnection().");
    const connection = await openConnection(options);
    let outcome;
    try {
      if (!connection.bound) {
        // The bind was refused, so no operation follows it. This is not an
        // error path: the caller asked for an operation, the directory said who
        // it would not let do it, and that answer is the result.
        outcome = { ok: false, result: connection.report.bindResult,
                    diagnosticMessage: connection.report.bindMessage,
                    stoppedAt: 'bind' };
      } else {
        outcome = await body(connection.client);
      }
    } finally {
      await closeConnection(connection.client);
    }
    const described = describeConnection(connection, Date.now());
    log.debug("Leaving withConnection(). ok=" + outcome.ok);
    return Object.assign(described, outcome);
  }

  // --- the operations ------------------------------------------------------
  //
  // Each is the same shape: check the caller's fields and describe what will
  // be sent (so the page can show the request even when the operation fails),
  // and hand back a `body` that performs it on a connected, bound client and
  // turns whatever came back into a result code. None of them throws on an
  // LDAP result — see the note at the top of this file.
  //
  // They are PREPARED rather than performed because two callers run them: a
  // one-shot POST /ldap/<op> opens a connection around the body
  // (withConnection), and a session (api/ldap_sessions.js) runs it on the
  // connection it holds. The checks, the request description and the result
  // handling are therefore one copy for both — a session cannot quietly skip
  // a cap a one-shot call obeys.

  function operationPromise(label, fn) {
    log.debug("Entering operationPromise(). label=" + label);
    log.debug("Leaving operationPromise(). The promise is pending.");
    return new Promise(function (resolve) {
      const startedAt = Date.now();
      fn(function (err) {
        const result = resultOf(err);
        resolve({
          ok: !err,
          result: result,
          diagnosticMessage: err ? String(err.message || '') : '',
          operationMs: Date.now() - startedAt
        });
      });
    });
  }

  function prepareSearch(options) {
    log.debug("Entering prepareSearch().");
    const scope = SCOPES[String(options.scope || 'sub').toLowerCase()];
    if (!scope) {
      log.debug("Leaving prepareSearch(). The scope was refused.");
      throw refuse('Unknown search scope ' + JSON.stringify(options.scope) +
        '. RFC 4511 section 4.5.1.2 has three: base, one and sub.',
        'ELDAPBADSCOPE');
    }
    const filter = String(options.filter || '(objectClass=*)');
    const attributes = Array.isArray(options.attributes)
      ? options.attributes.map(function (a) { return String(a); })
        .filter(function (a) { return a !== ''; })
      : [];
    const clientSizeLimit = parseInt(options.sizeLimit, 10);
    const sizeLimit = Number.isInteger(clientSizeLimit) && clientSizeLimit > 0
      ? Math.min(clientSizeLimit, maxEntries)
      : maxEntries;
    const request = {
      baseDn: String(options.baseDn || ''),
      scope: scope,
      filter: filter,
      attributes: attributes,
      sizeLimit: sizeLimit,
      derefAliases: 0
    };
    const body = function (client) {
      log.debug("Entering body(). search " + request.baseDn);
      log.debug("Leaving body(). The search is in flight.");
      return new Promise(function (resolve) {
        const startedAt = Date.now();
        const entries = [];
        let bytes = 0;
        let truncated = null;
        let settled = false;
        function done(payload) {
          if (settled) return;
          settled = true;
          resolve(Object.assign({
            entries: entries,
            entryCount: entries.length,
            truncated: truncated,
            operationMs: Date.now() - startedAt
          }, payload));
        }
        client.search(request.baseDn, {
          scope: scope,
          filter: filter,
          attributes: attributes,
          sizeLimit: sizeLimit
        }, function (err, res) {
          if (err) {
            return done({ ok: false, result: resultOf(err),
                          diagnosticMessage: String(err.message || '') });
          }
          res.on('searchEntry', function (entry) {
            // Two caps, and both are needed — see DEFAULT_MAX_ENTRIES.
            if (entries.length >= maxEntries) {
              truncated = 'this service stopped at ' + maxEntries +
                ' entries (ldapMaxEntries). The directory may have had more.';
              return;
            }
            const flat = { dn: '', attributes: {} };
            const pojo = entry.pojo || {};
            flat.dn = String(pojo.objectName || '');
            (pojo.attributes || []).forEach(function (attr) {
              flat.attributes[attr.type] = (attr.values || [])
                .map(function (v) { return String(v); });
            });
            bytes += JSON.stringify(flat).length;
            if (bytes > maxResultBytes) {
              truncated = 'this service stopped at ' + maxResultBytes +
                ' bytes of results (maxContentLength). The directory may ' +
                'have had more.';
              return;
            }
            entries.push(flat);
          });
          res.on('searchReference', function (referral) {
            // Recorded rather than followed. Chasing a referral means opening a
            // connection to a URL the DIRECTORY chose, which is a
            // server-side request forgery with a specification citation
            // attached — the same reason WS-Federation's `wreqptr` is never
            // dereferenced. The reader is told it happened and where to.
            const uris = (referral.uris || referral.pojo &&
                          referral.pojo.uri || []);
            truncated = 'the directory returned a referral to ' +
              [].concat(uris).join(', ') + ', which this service does NOT ' +
              'follow: it would mean connecting to a URL the directory chose.';
          });
          res.on('error', function (e) {
            // A size-limit result arrives here, and it is an ANSWER rather than
            // a failure: the entries already delivered are real. So the
            // partial result set is kept and the code is reported beside it.
            done({ ok: false, result: resultOf(e),
                   diagnosticMessage: String(e.message || '') });
          });
          res.on('end', function (result) {
            const code = result && typeof result.status === 'number'
              ? result.status : 0;
            done({ ok: code === 0,
                   result: { code: code,
                             name: code === 0 ? 'success' : 'see the code' },
                   diagnosticMessage: '' });
          });
        });
      });
    };
    log.debug("Leaving prepareSearch().");
    return { operation: 'search', request: request, body: body };
  }

  function prepareAdd(options) {
    log.debug("Entering prepareAdd().");
    const dn = String(options.dn || '');
    if (!dn) {
      log.debug("Leaving prepareAdd(). No DN.");
      throw refuse('An add needs the DN of the entry to create.',
                   'ELDAPNODN');
    }
    const attributes = {};
    Object.keys(options.attributes || {}).forEach(function (name) {
      const value = options.attributes[name];
      attributes[String(name)] = Array.isArray(value)
        ? value.map(function (v) { return String(v); })
        : [String(value)];
    });
    if (!Object.keys(attributes).length) {
      log.debug("Leaving prepareAdd(). No attributes.");
      throw refuse('An add needs at least one attribute. An entry with no ' +
        'attributes has no objectClass, and every directory refuses that — ' +
        'refusing here names the mistake instead of relaying it.',
        'ELDAPNOATTRIBUTES');
    }
    log.debug("Leaving prepareAdd().");
    return {
      operation: 'add',
      request: { dn: dn, attributes: attributes },
      body: function (client) {
        log.debug("Entering body(). add");
        log.debug("Leaving body(). The add is in flight.");
        return operationPromise('add', function (cb) {
          client.add(dn, attributes, cb);
        });
      }
    };
  }

  function prepareDelete(options) {
    log.debug("Entering prepareDelete().");
    const dn = String(options.dn || '');
    if (!dn) {
      log.debug("Leaving prepareDelete(). No DN.");
      throw refuse('A delete needs the DN of the entry to remove.',
                   'ELDAPNODN');
    }
    log.debug("Leaving prepareDelete().");
    return {
      operation: 'delete',
      request: { dn: dn },
      body: function (client) {
        log.debug("Entering body(). delete");
        log.debug("Leaving body(). The delete is in flight.");
        return operationPromise('delete', function (cb) {
          client.del(dn, cb);
        });
      }
    };
  }

  function prepareModify(options) {
    log.debug("Entering prepareModify().");
    const dn = String(options.dn || '');
    if (!dn) {
      log.debug("Leaving prepareModify(). No DN.");
      throw refuse('A modify needs the DN of the entry to change.',
                   'ELDAPNODN');
    }
    const requested = Array.isArray(options.changes) ? options.changes : [];
    if (!requested.length) {
      log.debug("Leaving prepareModify(). No changes.");
      throw refuse('A modify needs at least one change (RFC 4511 section ' +
        '4.6).', 'ELDAPNOCHANGES');
    }
    const described = [];
    const changes = [];
    for (const entry of requested) {
      const operation = String((entry && entry.operation) || '').toLowerCase();
      if (MODIFY_OPERATIONS.indexOf(operation) === -1) {
        log.debug("Leaving prepareModify(). Unknown change operation.");
        throw refuse('Unknown modify operation ' +
          JSON.stringify(entry && entry.operation) + '. RFC 4511 section 4.6 ' +
          'has three: add, delete and replace.', 'ELDAPBADCHANGE');
      }
      const type = String((entry && entry.type) || '');
      if (!type) {
        log.debug("Leaving prepareModify(). A change names no attribute.");
        throw refuse('Every change has to name an attribute.',
                     'ELDAPBADCHANGE');
      }
      const raw = (entry && entry.values !== undefined) ? entry.values : [];
      const values = (Array.isArray(raw) ? raw : [raw])
        .map(function (v) { return String(v); })
        .filter(function (v) { return v !== ''; });
      described.push({ operation: operation, type: type, values: values });
      changes.push(new ldap.Change({
        operation: operation,
        modification: new ldap.Attribute({ type: type, values: values })
      }));
    }
    log.debug("Leaving prepareModify().");
    return {
      operation: 'modify',
      request: { dn: dn, changes: described },
      body: function (client) {
        log.debug("Entering body(). modify");
        log.debug("Leaving body(). The modify is in flight.");
        return operationPromise('modify', function (cb) {
          client.modify(dn, changes, cb);
        });
      }
    };
  }

  function prepareModifyDn(options) {
    log.debug("Entering prepareModifyDn().");
    const dn = String(options.dn || '');
    const newRdn = String(options.newRdn || '');
    if (!dn || !newRdn) {
      log.debug("Leaving prepareModifyDn(). Missing dn or newRdn.");
      throw refuse('A modifyDN needs the entry\'s DN and its new RDN.',
                   'ELDAPNODN');
    }
    const newSuperior = options.newSuperior
      ? String(options.newSuperior) : null;
    const target = newRdn + (newSuperior ? ',' + newSuperior : '');
    log.debug("Leaving prepareModifyDn().");
    return {
      operation: 'modifyDN',
      request: { dn: dn, newRdn: newRdn, newSuperior: newSuperior,
                 newDn: target },
      body: function (client) {
        log.debug("Entering body(). modifyDN");
        log.debug("Leaving body(). The modifyDN is in flight.");
        return operationPromise('modifyDN', function (cb) {
          client.modifyDN(dn, target, cb);
        });
      }
    };
  }

  function prepareCompare(options) {
    log.debug("Entering prepareCompare().");
    const dn = String(options.dn || '');
    const attribute = String(options.attribute || '');
    if (!dn || !attribute) {
      log.debug("Leaving prepareCompare(). Missing dn or attribute.");
      throw refuse('A compare needs a DN and the attribute to compare.',
                   'ELDAPNODN');
    }
    const value = String(options.value == null ? '' : options.value);
    log.debug("Leaving prepareCompare().");
    return {
      operation: 'compare',
      request: { dn: dn, attribute: attribute, value: value },
      body: function (client) {
        log.debug("Entering body(). compare");
        log.debug("Leaving body(). The compare is in flight.");
        return new Promise(function (resolve) {
          const startedAt = Date.now();
          client.compare(dn, attribute, value, function (err, matched) {
            // A compare answers compareTrue (6) or compareFalse (5), NEITHER
            // of which is success (0). ldapjs turns that into a boolean and a
            // null error, so `matched` false is an answer and not a failure —
            // a handler that treated it as one would report every
            // non-matching value as a broken directory.
            resolve({
              ok: !err,
              matched: err ? null : !!matched,
              result: err ? resultOf(err)
                          : { code: matched ? 6 : 5,
                              name: matched ? 'compareTrue' : 'compareFalse' },
              diagnosticMessage: err ? String(err.message || '') : '',
              operationMs: Date.now() - startedAt
            });
          });
        });
      }
    };
  }

  // The operations by the name an answer carries in `operation`.
  const PREPARE = {
    search: prepareSearch,
    add: prepareAdd,
    delete: prepareDelete,
    modify: prepareModify,
    modifyDN: prepareModifyDn,
    compare: prepareCompare
  };

  function prepare(name, options) {
    log.debug("Entering prepare(). name=" + name);
    const fn = PREPARE[name];
    if (!fn) {
      log.debug("Leaving prepare(). Unknown operation.");
      throw refuse('Unknown LDAP operation ' + JSON.stringify(name) + '.',
                   'ELDAPREFUSED');
    }
    const prepared = fn(options || {});
    log.debug("Leaving prepare().");
    return prepared;
  }

  // A one-shot operation: checked first (so a missing DN is refused before
  // any socket exists, as it always was), then performed on a connection of
  // its own.
  async function oneShot(name, options) {
    log.debug("Entering oneShot(). name=" + name);
    const prepared = prepare(name, options);
    const out = await withConnection(options, prepared.body);
    log.debug("Leaving oneShot().");
    return Object.assign({ operation: prepared.operation,
                           request: prepared.request }, out);
  }

  async function doBind(options) {
    log.debug("Entering doBind().");
    const out = await withConnection(options, function () {
      // The bind IS the operation here, and withConnection has already done it.
      // There is deliberately nothing else: a "test this credential" call that
      // also searched would report a failure that belonged to the search.
      return Promise.resolve({ ok: true, result: { code: 0, name: 'success' },
                               diagnosticMessage: '' });
    });
    log.debug("Leaving doBind().");
    return Object.assign({ operation: 'bind' }, out);
  }

  log.debug("Leaving createLdapClient().");
  return {
    bind: doBind,
    search: function doSearch(options) {
      log.debug("Entering doSearch().");
      log.debug("Leaving doSearch().");
      return oneShot('search', options);
    },
    add: function doAdd(options) {
      log.debug("Entering doAdd().");
      log.debug("Leaving doAdd().");
      return oneShot('add', options);
    },
    del: function doDelete(options) {
      log.debug("Entering doDelete().");
      log.debug("Leaving doDelete().");
      return oneShot('delete', options);
    },
    modify: function doModify(options) {
      log.debug("Entering doModify().");
      log.debug("Leaving doModify().");
      return oneShot('modify', options);
    },
    modifyDn: function doModifyDn(options) {
      log.debug("Entering doModifyDn().");
      log.debug("Leaving doModifyDn().");
      return oneShot('modifyDN', options);
    },
    compare: function doCompare(options) {
      log.debug("Entering doCompare().");
      log.debug("Leaving doCompare().");
      return oneShot('compare', options);
    },
    // The halves api/ldap_sessions.js holds a connection open with. Not
    // routes: server.js reaches them only through that module.
    openConnection: openConnection,
    closeConnection: closeConnection,
    describeConnection: describeConnection,
    prepare: prepare,
    allowedPorts: anyPort ? 'any' : allowedPorts.slice(),
    addressPolicyEnabled: addressPolicyEnabled,
    limits: {
      connectTimeout: connectTimeout,
      callTimeout: callTimeout,
      maxResultBytes: maxResultBytes,
      maxEntries: maxEntries
    },
    scopes: Object.keys(SCOPES),
    modifyOperations: MODIFY_OPERATIONS.slice(),
    bindMechanisms: BIND_MECHANISMS.slice()
  };
}

// Refusals this service made itself; everything else that rejects is a
// network failure. Listed rather than pattern-matched on the prefix, so that
// adding a code forces a decision about which of the two it is. server.js's
// one-shot routes and api/ldap_sessions.js both read this one list.
const REFUSED_BY_POLICY = [
  'ELDAPBADURL', 'ELDAPPORTNOTALLOWED', 'EBLOCKEDADDRESS', 'ELDAPNODN',
  'ELDAPNOATTRIBUTES', 'ELDAPNOCHANGES', 'ELDAPBADCHANGE', 'ELDAPBADSCOPE',
  'ELDAPREFUSED', 'ELDAPBADMECHANISM', 'ELDAPTLSMATERIAL'
];

module.exports = {
  REFUSED_BY_POLICY: REFUSED_BY_POLICY.slice(),
  createLdapClient: createLdapClient,
  parseLdapUrl: parseLdapUrl,
  resolveAllowedPorts: resolveAllowedPorts,
  DEFAULT_ALLOWED_PORTS: DEFAULT_ALLOWED_PORTS.slice(),
  SCOPES: SCOPES,
  MODIFY_OPERATIONS: MODIFY_OPERATIONS.slice(),
  BIND_MECHANISMS: BIND_MECHANISMS.slice(),
  SaslBindOut: SaslBindOut
};
