// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: krb5_kkdcp.js
//
// ---------------------------------------------------------------------------
// MS-KKDCP, the Kerberos KDC Proxy Protocol: the third transport of
// POST /krb5/kdc (#671), beside TCP and UDP.
//
// A KDC proxy carries the SAME bytes a client would send over TCP port 88 —
// the four-byte big-endian length prefix and the message — inside a small DER
// envelope, in the body of an HTTPS POST:
//
//   KDC-PROXY-MESSAGE ::= SEQUENCE {
//     kerb-message    [0] OCTET STRING,          -- the TCP-framed message
//     target-domain   [1] KERB-REALM OPTIONAL,   -- GeneralString
//     dclocator-hint  [2] INTEGER OPTIONAL
//   }
//
// sent as `Content-Type: application/kerberos`, and answered the same way. It
// is how a domain controller behind a firewall is reached in practice (Windows
// RD Gateway and DirectAccess publish one at /KdcProxy), and the mock STS
// serves one too, at /KdcProxy on its main port.
//
// WHY IT IS AN HTTP CALL AND NOT A SOCKET. The other two transports are raw
// sockets, which is why api/krb5_relay.js enforces the address policy itself
// and holds the port to krb5AllowedPorts. This one is an ordinary HTTPS POST,
// so it goes through the SHARED axios instance like every other caller-named
// URL here: the SSRF guard's interceptor and agent hooks, the connect and call
// timeouts, the size and redirect caps and the User-Agent all apply unchanged
// and automatically, and the call itself is written in api/server.js, where
// tests/api_connect_timeout.js reads every axios call site and fails on one
// that is missing a limit. This module never touches the network: it is
// handed a `post` function by its caller and does the envelope, the
// pre-flight and the reply checks. There is no port allowlist for it, for the
// reason POST /krb5/spnego has none — a KDC proxy is on 443, or on whatever
// port its web server listens on, and the policy that bounds an HTTP fetch is
// already in force.
//
// WHAT STILL BOUNDS IT, beyond that: the payload must be an AS-REQ or a
// TGS-REQ (api/krb5_frame.js's pre-flight, the same one TCP and UDP run), and
// the URL must be https. MS-KKDCP is defined over HTTPS only (section 2.1),
// and a plain-http proxy would carry a pre-authentication blob in the clear,
// so an http:// URL is refused here rather than delegated to a scheme check
// that would let it through.
//
// THE CODEC IS WRITTEN HERE, BY HAND, AND DOES NOT USE common/krb5. The
// argument is krb5_frame.js's: that codec is thousands of lines and the right
// tool for decoding a Kerberos message, and the wrong one for a decoder that
// runs on bytes a far end chose before anything else looks at them. The
// envelope is three fields; a strict reader for exactly those three, refusing
// trailing bytes, indefinite and non-minimal lengths and fields out of order,
// is smaller than the code it would take to load the other one in all three
// layouts this file is loaded in.
//
// CONCURRENCY. Nothing here is module-level mutable state: every call builds
// its own envelope, its own buffers and its own result, and the only shared
// things are the caller's agents, which are stateless policy (api/CLAUDE.md,
// keepAlive). Two calls at once cannot see each other's bytes.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "krb5_kkdcp",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel ||
        require(process.env.CONFIG_FILE).LOG_LEVEL || "info";
    } catch (e) {
      // No CONFIG_FILE resolvable here — a node caller rather than a service.
      return "info";
    }
  })()
});

const net = require('net');
const frame = require('./krb5_frame.js');

const DEFAULT_MAX_REPLY_BYTES = 1048576;

// The media type MS-KKDCP section 2.2.1 names for both directions.
const MEDIA_TYPE = 'application/kerberos';

// A realm longer than this is not a realm anybody has; it is somebody seeing
// what an encoder does with a long string. RFC 4120 sets no maximum, DNS-style
// realms are bounded by DNS's 255.
const MAX_REALM_CHARS = 255;

const TAG_SEQUENCE = 0x30;
const TAG_OCTET_STRING = 0x04;
const TAG_INTEGER = 0x02;
const TAG_GENERAL_STRING = 0x1b;

function refuse(message, code) {
  log.debug("Entering refuse().");
  const error = new Error(message);
  error.code = code;
  log.debug("Leaving refuse().");
  return error;
}

// A DER length, in the shortest form (X.690 10.1).
function encodeLength(n) {
  log.debug("Entering encodeLength().");
  if (n < 0x80) {
    log.debug("Leaving encodeLength().");
    return Buffer.from([n]);
  }
  const bytes = [];
  let rest = n;
  while (rest > 0) {
    bytes.unshift(rest & 0xff);
    rest = Math.floor(rest / 256);
  }
  log.debug("Leaving encodeLength().");
  return Buffer.from([0x80 | bytes.length].concat(bytes));
}

function tlv(tag, content) {
  log.debug("Entering tlv().");
  log.debug("Leaving tlv().");
  return Buffer.concat([Buffer.from([tag]), encodeLength(content.length),
    content]);
}

// A non-negative INTEGER, in its minimal two's-complement form.
function encodeInteger(value) {
  log.debug("Entering encodeInteger().");
  const bytes = [];
  let rest = value;
  do {
    bytes.unshift(rest & 0xff);
    rest = Math.floor(rest / 256);
  } while (rest > 0);
  if (bytes[0] & 0x80) {
    bytes.unshift(0);
  }
  log.debug("Leaving encodeInteger().");
  return tlv(TAG_INTEGER, Buffer.from(bytes));
}

// A realm the envelope can carry: printable ASCII, which is what a
// GeneralString realm is in every deployment there is (RFC 4120 5.2.1 asks
// for it to be IA5 in practice), and short enough to be a realm.
function assertRealm(realm) {
  log.debug("Entering assertRealm().");
  if (typeof realm !== 'string' || !realm.length) {
    log.debug("Leaving assertRealm().");
    throw refuse('MS-KKDCP needs the realm: the KDC proxy uses the ' +
      'target-domain field to find a KDC to send the request to. Fill in ' +
      'the Realm field.', 'EKRB5NOREALM');
  }
  if (realm.length > MAX_REALM_CHARS || !/^[\x20-\x7e]+$/.test(realm)) {
    log.debug("Leaving assertRealm().");
    throw refuse('The realm must be printable ASCII of at most ' +
      MAX_REALM_CHARS + ' characters to be carried as a KERB-REALM.',
      'EKRB5NOREALM');
  }
  log.debug("Leaving assertRealm().");
}

/**
 * Build a KDC-PROXY-MESSAGE.
 *
 * @param {Buffer} message - the bare Kerberos message; the four-byte length
 *   prefix is computed here (api/krb5_frame.js's frameForTcp), never taken
 *   from the caller.
 * @param {string} [realm] - target-domain; omitted when absent.
 * @param {number} [dclocatorHint] - dclocator-hint; omitted when absent.
 * @returns {Buffer} the DER envelope.
 */
function encodeProxyMessage(message, realm, dclocatorHint) {
  log.debug("Entering encodeProxyMessage().");
  const fields = [
    tlv(0xa0, tlv(TAG_OCTET_STRING, frame.frameForTcp(message)))
  ];
  if (realm !== undefined && realm !== null) {
    assertRealm(realm);
    fields.push(tlv(0xa1, tlv(TAG_GENERAL_STRING,
      Buffer.from(realm, 'latin1'))));
  }
  if (dclocatorHint !== undefined && dclocatorHint !== null) {
    if (!Number.isInteger(dclocatorHint) || dclocatorHint < 0 ||
        dclocatorHint > 0xffffffff) {
      log.debug("Leaving encodeProxyMessage().");
      throw refuse('dclocator-hint must be a non-negative 32-bit integer.',
        'EKRB5KKDCPENCODE');
    }
    fields.push(tlv(0xa2, encodeInteger(dclocatorHint)));
  }
  log.debug("Leaving encodeProxyMessage().");
  return tlv(TAG_SEQUENCE, Buffer.concat(fields));
}

// Read one TLV at `offset` inside `bytes[0..end)`, strictly: a single-byte
// tag, a definite length in its shortest form, and content that fits.
function readTlv(bytes, offset, end) {
  log.debug("Entering readTlv().");
  if (offset + 2 > end) {
    log.debug("Leaving readTlv().");
    throw new Error('truncated at offset ' + offset + '.');
  }
  const tag = bytes[offset];
  let length = bytes[offset + 1];
  let cursor = offset + 2;
  if (length === 0x80) {
    log.debug("Leaving readTlv().");
    throw new Error('an indefinite length at offset ' + offset + ', which ' +
      'DER does not allow.');
  }
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count > 4 || cursor + count > end) {
      log.debug("Leaving readTlv().");
      throw new Error('a length of ' + count + ' bytes at offset ' + offset +
        ' that this envelope cannot have.');
    }
    length = 0;
    for (let i = 0; i < count; i++) {
      length = length * 256 + bytes[cursor + i];
    }
    if (length < 0x80 || bytes[cursor] === 0) {
      log.debug("Leaving readTlv().");
      throw new Error('a length at offset ' + offset + ' that is not in ' +
        'its shortest form.');
    }
    cursor += count;
  }
  if (cursor + length > end) {
    log.debug("Leaving readTlv().");
    throw new Error('a field at offset ' + offset + ' declares ' + length +
      ' bytes and only ' + (end - cursor) + ' follow.');
  }
  log.debug("Leaving readTlv().");
  return { tag: tag, start: cursor, end: cursor + length };
}

/**
 * Read a KDC-PROXY-MESSAGE. Throws, naming the fault, on anything that is
 * not exactly that structure: a trailing byte, a field out of order, a
 * field this version does not define, a non-DER length.
 *
 * @param {Buffer} bytes
 * @returns {{ kerbMessage: Buffer, targetDomain: (string|null),
 *   dclocatorHint: (number|null) }}
 */
function decodeProxyMessage(bytes) {
  log.debug("Entering decodeProxyMessage().");
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes || []);
  const outer = readTlv(buf, 0, buf.length);
  if (outer.tag !== TAG_SEQUENCE) {
    log.debug("Leaving decodeProxyMessage().");
    throw new Error('the body does not start with a SEQUENCE (first byte 0x' +
      buf[0].toString(16).padStart(2, '0') + ').');
  }
  if (outer.end !== buf.length) {
    log.debug("Leaving decodeProxyMessage().");
    throw new Error((buf.length - outer.end) + ' byte(s) follow the ' +
      'KDC-PROXY-MESSAGE.');
  }
  const result = { kerbMessage: null, targetDomain: null,
    dclocatorHint: null };
  let cursor = outer.start;
  let lastTag = -1;
  while (cursor < outer.end) {
    const field = readTlv(buf, cursor, outer.end);
    if (field.tag < 0xa0 || field.tag > 0xa2) {
      log.debug("Leaving decodeProxyMessage().");
      throw new Error('a field tagged 0x' + field.tag.toString(16) +
        ', which KDC-PROXY-MESSAGE does not define.');
    }
    if (field.tag <= lastTag) {
      log.debug("Leaving decodeProxyMessage().");
      throw new Error('field [' + (field.tag - 0xa0) + '] is out of order ' +
        'or repeated.');
    }
    lastTag = field.tag;
    const inner = readTlv(buf, field.start, field.end);
    if (inner.end !== field.end) {
      log.debug("Leaving decodeProxyMessage().");
      throw new Error('field [' + (field.tag - 0xa0) + '] carries bytes ' +
        'after its value.');
    }
    const value = buf.subarray(inner.start, inner.end);
    if (field.tag === 0xa0) {
      if (inner.tag !== TAG_OCTET_STRING) {
        log.debug("Leaving decodeProxyMessage().");
        throw new Error('kerb-message is not an OCTET STRING.');
      }
      result.kerbMessage = Buffer.from(value);
    } else if (field.tag === 0xa1) {
      if (inner.tag !== TAG_GENERAL_STRING) {
        log.debug("Leaving decodeProxyMessage().");
        throw new Error('target-domain is not a GeneralString.');
      }
      result.targetDomain = value.toString('latin1');
    } else {
      if (inner.tag !== TAG_INTEGER || !value.length || value.length > 5) {
        log.debug("Leaving decodeProxyMessage().");
        throw new Error('dclocator-hint is not a small INTEGER.');
      }
      let n = 0;
      for (let i = 0; i < value.length; i++) {
        n = n * 256 + value[i];
      }
      result.dclocatorHint = n;
    }
    cursor = field.end;
  }
  if (!result.kerbMessage) {
    log.debug("Leaving decodeProxyMessage().");
    throw new Error('the required kerb-message [0] is missing.');
  }
  log.debug("Leaving decodeProxyMessage().");
  return result;
}

// The proxy URL, or a refusal naming what is wrong with it.
function parseProxyUrl(value) {
  log.debug("Entering parseProxyUrl().");
  const text = typeof value === 'string' ? value.trim() : '';
  if (!text) {
    log.debug("Leaving parseProxyUrl().");
    throw refuse('The MS-KKDCP transport needs kdcProxyUrl, the KDC ' +
      'proxy\'s https URL (for example https://kdc.example.com/KdcProxy).',
      'EKRB5KKDCPURL');
  }
  let url;
  try {
    url = new URL(text);
  } catch (e) {
    log.debug("Caught in parseProxyUrl(): " + ((e && e.message) || e));
    log.debug("Leaving parseProxyUrl().");
    throw refuse('kdcProxyUrl is not a URL: ' + JSON.stringify(text) + '.',
      'EKRB5KKDCPURL');
  }
  if (url.protocol !== 'https:') {
    log.debug("Leaving parseProxyUrl().");
    throw refuse('kdcProxyUrl must be an https URL: MS-KKDCP is defined ' +
      'over HTTPS only, and a plain-http proxy would carry the ' +
      'pre-authentication data in the clear.', 'EKRB5KKDCPURL');
  }
  if (url.username || url.password) {
    log.debug("Leaving parseProxyUrl().");
    throw refuse('kdcProxyUrl must not carry a user name or password.',
      'EKRB5KKDCPURL');
  }
  url.hash = '';
  log.debug("Leaving parseProxyUrl().");
  return url;
}

// An axios failure, as one of the relay's own codes. A refusal by the
// address policy or the scheme check keeps its own code (a 400 at the
// handler); everything else is the far end not delivering (a 502).
function translateFailure(error, url) {
  log.debug("Entering translateFailure().");
  const code = error && error.code;
  const where = url.origin;
  if (code === 'EBLOCKEDADDRESS' || code === 'EPROTOCOLNOTALLOWED') {
    log.debug("Leaving translateFailure().");
    return error;
  }
  const message = (error && error.message) || String(error);
  let translated;
  if (code === 'ECONNECTTIMEOUT') {
    translated = refuse('Timed out trying to reach the KDC proxy at ' +
      where + ': ' + message, 'EKRB5CONNECTTIMEOUT');
  } else if (code === 'ECONNABORTED' || code === 'ETIMEDOUT') {
    translated = refuse('Timed out waiting for the KDC proxy at ' + where +
      ' to answer: ' + message, 'EKRB5CALLTIMEOUT');
  } else if (/maxContentLength/.test(message)) {
    translated = refuse('The KDC proxy at ' + where + ' answered with more ' +
      'than this relay will read (maxContentLength). Abandoned.',
      'EKRB5REPLYTOOBIG');
  } else if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    translated = refuse('Could not resolve the KDC proxy\'s host ' +
      url.hostname + ' (' + code + ').', 'EKRB5DNS');
  } else {
    translated = refuse('Could not talk to the KDC proxy at ' + where + ': ' +
      message + (code ? ' (' + code + ').' : '.'), 'EKRB5KKDCPHTTP');
  }
  log.debug("Leaving translateFailure().");
  return translated;
}

// A short, printable account of a refusal's body, for a proxy that answers
// an error page in text.
function describeBody(response) {
  log.debug("Entering describeBody().");
  const type = String((response.headers &&
    (response.headers['content-type'] || response.headers['Content-Type'])) ||
    '');
  if (!/^text\//i.test(type) || !response.data || !response.data.length) {
    log.debug("Leaving describeBody().");
    return '';
  }
  const text = Buffer.from(response.data).toString('utf8', 0, 300)
    .replace(/[^\x20-\x7e]+/g, ' ').trim();
  log.debug("Leaving describeBody().");
  return text ? ' It said: "' + text + '".' : '';
}

/**
 * The MS-KKDCP transport.
 *
 * @param {object} appconfig - the api configuration; maxContentLength caps the
 *   Kerberos reply's declared length as it caps the TCP transport's.
 * @param {object} logger - bunyan-shaped.
 * @param {{ post: function(string, Buffer, boolean): Promise<object> }} deps
 *   `post(url, body, sslValidate)` performs the HTTPS POST and resolves with
 *   axios's response (`status`, `statusText`, `headers`, `data` as bytes,
 *   `request`), whatever the status. It is api/server.js's, so the outbound
 *   settings are applied where every other call site applies them.
 */
function createKkdcp(appconfig, logger, deps) {
  log.debug("Entering createKkdcp().");
  const config = appconfig || {};
  const out = logger || { debug() {}, info() {}, warn() {}, error() {} };
  const post = deps && deps.post;
  if (typeof post !== 'function') {
    log.debug("Leaving createKkdcp().");
    throw new Error('createKkdcp() needs a post(url, body, sslValidate) ' +
      'function.');
  }
  const configured = config.maxContentLength;
  const maxReplyBytes = (typeof configured === 'number' &&
    isFinite(configured) && configured > 0) ? configured :
    DEFAULT_MAX_REPLY_BYTES;

  // One call. Everything it touches is local to it.
  async function send(options) {
    log.debug("Entering send().");
    const opts = options || {};
    const payload = Buffer.isBuffer(opts.message) ? opts.message :
      Buffer.from(opts.message || []);

    // The pre-flight first, as on the other two transports: a caller sending
    // the wrong bytes is told about the bytes.
    let messageName;
    try {
      messageName = frame.assertKerberosRequest(payload);
    } catch (e) {
      log.debug("Caught in send(): " + ((e && e.message) || e));
      log.debug("Leaving send().");
      throw refuse('Refusing to relay this payload: ' + e.message +
        ' This endpoint carries Kerberos KDC requests, not arbitrary bytes ' +
        '— see api/krb5_frame.js for why that restriction exists.',
        'EKRB5NOTKERBEROS');
    }
    const url = parseProxyUrl(opts.url);
    const realm = typeof opts.realm === 'string' ? opts.realm.trim() :
      opts.realm;
    assertRealm(realm);
    const envelope = encodeProxyMessage(payload, realm);

    const startedAt = Date.now();
    let response;
    try {
      response = await post(url.href, envelope, opts.sslValidate !== false);
    } catch (e) {
      log.debug("Caught in send(): " + ((e && e.message) || e));
      const failure = translateFailure(e, url);
      log.debug("Leaving send().");
      throw failure;
    }
    const finishedAt = Date.now();

    if (response.status !== 200) {
      log.debug("Leaving send().");
      throw refuse('The KDC proxy at ' + url.origin + ' answered HTTP ' +
        response.status + (response.statusText ? ' ' + response.statusText :
          '') + ' rather than a KDC-PROXY-MESSAGE.' + describeBody(response),
      'EKRB5KKDCPSTATUS');
    }
    const body = Buffer.from(response.data || []);
    let decoded;
    try {
      decoded = decodeProxyMessage(body);
    } catch (e) {
      log.debug("Caught in send(): " + ((e && e.message) || e));
      log.debug("Leaving send().");
      throw refuse('The KDC proxy at ' + url.origin + ' answered ' +
        body.length + ' byte(s) that are not a KDC-PROXY-MESSAGE: ' +
        e.message, 'EKRB5KKDCPBADREPLY');
    }
    // The same reply checks as TCP: the prefix's reserved bit, a reply too
    // short to be a message, the declared length against the cap — and here
    // also bytes left over, which a stream could still be delivering and an
    // OCTET STRING cannot.
    let read;
    try {
      read = frame.readTcpFrame(decoded.kerbMessage, maxReplyBytes);
    } catch (e) {
      log.debug("Caught in send(): " + ((e && e.message) || e));
      log.debug("Leaving send().");
      throw refuse(e.message, 'EKRB5BADFRAME');
    }
    if (!read.complete) {
      log.debug("Leaving send().");
      throw refuse('The KDC proxy\'s kerb-message holds ' +
        decoded.kerbMessage.length + ' byte(s), fewer than its length ' +
        'prefix declares.', 'EKRB5SHORTREPLY');
    }
    if (read.consumed !== decoded.kerbMessage.length) {
      log.debug("Leaving send().");
      throw refuse('The KDC proxy\'s kerb-message carries ' +
        (decoded.kerbMessage.length - read.consumed) + ' byte(s) after the ' +
        'message its length prefix declares.', 'EKRB5BADFRAME');
    }
    const reply = Buffer.from(read.message);
    const replyName = frame.describeReply(reply);
    const socket = response.request && response.request.socket;
    const address = (socket && socket.remoteAddress) || url.hostname;
    const port = url.port ? parseInt(url.port, 10) : 443;
    out.info('krb5_kkdcp: ' + messageName + ' (' + payload.length +
      ' bytes) to ' + url.href + ' -> ' + replyName + ' (' + reply.length +
      ' bytes) in ' + (finishedAt - startedAt) + 'ms');
    log.debug("Leaving send().");
    return {
      request: { message: messageName, bytes: payload.length },
      reply: reply,
      replyMessage: replyName,
      target: {
        host: url.hostname,
        address: address,
        port: port,
        transport: 'kkdcp',
        resolved: !net.isIP(url.hostname.replace(/^\[|\]$/g, '')),
        url: url.href
      },
      timing: {
        totalMs: finishedAt - startedAt,
        connectMs: null
      }
    };
  }

  log.debug("Leaving createKkdcp().");
  return {
    send: send,
    mediaType: MEDIA_TYPE,
    limits: { maxReplyBytes: maxReplyBytes }
  };
}

module.exports = {
  createKkdcp: createKkdcp,
  encodeProxyMessage: encodeProxyMessage,
  decodeProxyMessage: decodeProxyMessage,
  parseProxyUrl: parseProxyUrl,
  MEDIA_TYPE: MEDIA_TYPE
};
