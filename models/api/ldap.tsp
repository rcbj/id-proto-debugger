// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// File: models/api/ldap.tsp
//
// LDAP (RFC 4511): seven operations and a limits document, and the same six
// non-bind operations on a SESSION — one connection held open across
// requests (api/ldap_sessions.js). The protocol is BER over a TCP socket, so
// the whole of it lives in api/ldap_client.js and the page never touches a
// socket. See docs/v0.9.6/ldap.md.
//
// THE THREE OUTCOMES, which every answer below keeps apart:
//
// * 400 — this service refused: a scheme that is not ldap(s), a port that is
//   not allowed, a blocked address, an operation missing its DN.
// * 502 — the directory could not be reached: nothing listening, a name that
//   does not resolve, a timeout.
// * 200 — the directory ANSWERED, and `ok: false` with a result code is an
//   answer, not a failure: `noSuchObject`, `invalidCredentials`,
//   `entryAlreadyExists` are the most useful things a directory says.
//
// WHERE THE CHECKS ARE. The schema holds the JSON shape and `url`'s
// presence, which the route itself used to check. Everything about a
// value — an empty DN, the URL's scheme and port, the scope's spelling,
// the address — is api/ldap_client.js's, which is also a library other code
// calls, and each such member says so with @checkedInCode.

import "@typespec/http";
import "@typespec/openapi";
import "../lib/debugger_lib.tsp";
import "./common.tsp";

using Http;
using OpenAPI;
using IdProtoDebugger.Lib;

namespace IdProtoDebugger.Api.Ldap;

// ---------------------------------------------------------------------------
// Requests.
// ---------------------------------------------------------------------------

/** The connection and the simple bind every operation starts with. */
model Connection {
  /** ldap:// or ldaps:// URL of the directory server. */
  @refusal(#{
    message: "url is required, and must be an ldap:// or ldaps:// URL naming the directory server."
  })
  @checkedInCode("api/ldap_client.js: the scheme is ldap or ldaps (ELDAPBADURL), the port is in ldapAllowedPorts (ELDAPPORTNOTALLOWED), the address passes the address policy (EBLOCKEDADDRESS)")
  @minLength(1)
  url: string;

  /** The bind DN. Absent, null or empty is an anonymous bind. */
  @passthrough
  bindDn?: string | null;

  /** The simple-bind password. Never echoed; its length is. */
  @passthrough
  password?: string | null;

  /** Only an explicit false turns off certificate verification on ldaps. */
  rejectUnauthorized?: boolean | null;

  /** simple (absent) or EXTERNAL (RFC 4513 section 5.2.1.2), any case. */
  @checkedInCode("api/ldap_client.js: simple or EXTERNAL, compared case-insensitively (ELDAPBADMECHANISM)")
  mechanism?: string | null;

  /** EXTERNAL's credentials: an authorization identity (dn:..., u:...),
   *  sent as written. Absent is no credentials at all. Ignored by simple. */
  @passthrough
  authzId?: string | null;

  /** Trust anchors, PEM, for ldaps. Given, they REPLACE the platform's. */
  @checkedInCode("api/ldap_client.js: ldaps only, at most 65536 characters, loads as a CA (ELDAPTLSMATERIAL)")
  caPem?: string | null;

  /** The client certificate, PEM, its chain after it. Needs clientKeyPem. */
  @checkedInCode("api/ldap_client.js: ldaps only, with clientKeyPem and not with clientPkcs12, at most 65536 characters, loads with its key (ELDAPTLSMATERIAL)")
  clientCertificatePem?: string | null;

  /** The client certificate's private key, PEM. Never echoed or logged. */
  @checkedInCode("api/ldap_client.js: with clientCertificatePem (ELDAPTLSMATERIAL)")
  clientKeyPem?: string | null;

  /** The private key's passphrase, if it is encrypted. Never echoed. */
  clientKeyPassphrase?: string | null;

  /** The client certificate and key as one PKCS#12 file, in base64. */
  @checkedInCode("api/ldap_client.js: ldaps only, base64, not with the PEM pair, loads with its passphrase (ELDAPTLSMATERIAL)")
  clientPkcs12?: string | null;

  /** The PKCS#12 file's passphrase. Never echoed. */
  clientPkcs12Passphrase?: string | null;
}

/** A search (RFC 4511 section 4.5). */
model SearchFields {

  /** The search base. Empty is the root DSE. */
  @passthrough
  baseDn?: string | null;

  /** base, one or sub, any case. Absent is sub. */
  @checkedInCode("api/ldap_client.js: base, one or sub, compared case-insensitively (ELDAPBADSCOPE)")
  scope?: string | null;

  /** An RFC 4515 filter, sent as written. Absent is (objectClass=*). */
  @passthrough
  filter?: string | null;

  /** The attributes to return. Empty is all user attributes. */
  @passthrough
  attributes?: unknown[] | null;

  /** The client's own cap on entries, below ldapMaxEntries. */
  @checkedInCode("api/ldap_client.js: parsed as an integer; anything not a positive integer means ldapMaxEntries")
  sizeLimit?: int64 | string | null;
}

/** An add (RFC 4511 section 4.7). */
model AddFields {

  /** The DN of the entry to create. */
  @checkedInCode("api/ldap_client.js: an empty DN is refused (ELDAPNODN)")
  @passthrough
  dn?: string | null;

  /** Attribute name to a value or an array of values, each sent as text. */
  @checkedInCode("api/ldap_client.js: at least one attribute (ELDAPNOATTRIBUTES)")
  @passthrough
  attributes?: Record<unknown> | null;
}

/** A delete (RFC 4511 section 4.8). */
model DeleteFields {

  /** The DN of the entry to remove. */
  @checkedInCode("api/ldap_client.js: an empty DN is refused (ELDAPNODN)")
  @passthrough
  dn?: string | null;
}

/** One change of a modify. */
model Change {
  /** add, delete or replace, any case. */
  @checkedInCode("api/ldap_client.js: add, delete or replace (ELDAPBADCHANGE)")
  operation?: string | null;

  /** The attribute changed. */
  @checkedInCode("api/ldap_client.js: required (ELDAPBADCHANGE)")
  @passthrough
  type?: string | null;

  /** A value or an array of values, each sent as text. */
  @passthrough
  values?: unknown;
}

/** A modify (RFC 4511 section 4.6), which is also how membership changes. */
model ModifyFields {

  /** The DN of the entry to change. */
  @checkedInCode("api/ldap_client.js: an empty DN is refused (ELDAPNODN)")
  @passthrough
  dn?: string | null;

  /** The changes, applied in order. */
  @checkedInCode("api/ldap_client.js: at least one (ELDAPNOCHANGES); each is checked as Change says")
  @passthrough
  changes?: unknown;
}

/** A modifyDN (RFC 4511 section 4.9): a rename, or a move as well. */
model ModifyDnFields {

  /** The DN of the entry to rename. */
  @checkedInCode("api/ldap_client.js: dn and newRdn are both required (ELDAPNODN)")
  @passthrough
  dn?: string | null;

  /** Its new relative DN. */
  @checkedInCode("api/ldap_client.js: dn and newRdn are both required (ELDAPNODN)")
  @passthrough
  newRdn?: string | null;

  /** A new parent DN, to move the entry as well. */
  @passthrough
  newSuperior?: string | null;
}

/** A compare (RFC 4511 section 4.10). */
model CompareFields {

  /** The DN of the entry. */
  @checkedInCode("api/ldap_client.js: dn and attribute are both required (ELDAPNODN)")
  @passthrough
  dn?: string | null;

  /** The attribute compared. */
  @checkedInCode("api/ldap_client.js: dn and attribute are both required (ELDAPNODN)")
  @passthrough
  attribute?: string | null;

  /** The value it is compared against. */
  @passthrough
  value?: unknown;
}

// The one-shot requests: the connection, then the operation's own members,
// in the order the handler checks them. A session's operation takes the
// operation's members alone — its connection is the session's.

/** A one-shot search. */
model SearchRequest {
  ...Connection;
  ...SearchFields;
}

/** A one-shot add. */
model AddRequest {
  ...Connection;
  ...AddFields;
}

/** A one-shot delete. */
model DeleteRequest {
  ...Connection;
  ...DeleteFields;
}

/** A one-shot modify. */
model ModifyRequest {
  ...Connection;
  ...ModifyFields;
}

/** A one-shot modifyDN. */
model ModifyDnRequest {
  ...Connection;
  ...ModifyDnFields;
}

/** A one-shot compare. */
model CompareRequest {
  ...Connection;
  ...CompareFields;
}

// ---------------------------------------------------------------------------
// Answers.
// ---------------------------------------------------------------------------

/** An LDAP result code, with ldapjs's name for it. */
model ResultCode {
  code: int32 | null;
  name: string;
}

/** Where the connection went. */
model Target {
  url: string;
  host: string;
  address: string;
  port: int32;
  secure: boolean;
  resolved: boolean;
}

/** The bind that preceded the operation. The password is never echoed. */
model BindReport {
  /** simple or EXTERNAL. An api from before sessions omits it. */
  mechanism?: "simple" | "EXTERNAL";

  dn: string;
  anonymous: boolean;
  passwordChars: int32;
  result: ResultCode | null;

  /** EXTERNAL only: the authzId sent, or null when none was. */
  authzId?: string | null;
}

/** A certificate, as a reader checks one. */
model CertificateSummary {
  subject: string;
  issuer: string;
  serialNumber: string;
  validFrom: string;
  validTo: string;
  fingerprint256: string;
  subjectAltName: string;
}

/** The client certificate this end was configured to present. */
model ClientCertificate {
  ...CertificateSummary;

  /** pem or pkcs12. */
  source: "pem" | "pkcs12" | null;

  /** That a TLS client sends one only when asked, and is not told. */
  note: string;
}

/** What the TLS handshake of an ldaps connection produced. */
model TlsReport {
  protocol: string | null;
  cipher: string | null;
  verifyServer: boolean;
  customCa: boolean;
  authorized: boolean;
  authorizationError: string | null;
  serverCertificate: CertificateSummary | null;
  clientCertificate: ClientCertificate | null;
}

/** Split rather than summed: a slow connect is the network, a slow bind is
 *  the directory deciding. */
model Timing {
  totalMs: int64;
  connectMs: int64 | null;
  bindMs: int64 | null;
}

/** One entry of a search, flattened: each attribute's values as text. */
model Entry {
  dn: string;
  attributes: Record<string[]>;
}

/**
 * What the directory said. `ok` is false for every result code but success
 * (and, for a compare, compareTrue and compareFalse, which are both answers);
 * `stoppedAt: "bind"` says the bind was refused and nothing followed it.
 */
model Answer {
  operation: "bind" | "search" | "add" | "delete" | "modify" | "modifyDN" |
    "compare";
  ok: boolean;
  result: ResultCode | null;
  diagnosticMessage: string;
  target: Target;
  bind: BindReport;
  timing: Timing;

  /** ldaps only. */
  tls?: TlsReport;

  /** On a session's operation: the session, as it is after it. */
  session?: SessionView;

  /** What was sent, as this service understood it. */
  request?: Record<unknown>;

  stoppedAt?: "bind";
  operationMs?: int64;

  // Search only.
  entries?: Entry[];
  entryCount?: int32;
  truncated?: string | null;

  // Compare only.
  matched?: boolean | null;
}

/** A refusal or a network failure. `code` names which (ELDAP...). */
model Failure {
  error: string;
  code?: string | null;
}

/** What the LDAP client will and will not do. */
model Limits {
  /** The ports a URL may name, or "any". */
  allowedPorts: int32[] | "any";

  addressPolicyEnabled: boolean;
  schemes: string[];
  scopes: string[];
  modifyOperations: string[];

  /** A referral is recorded, never followed. */
  followsReferrals: false;

  startTls: false;

  /** ["EXTERNAL"]; [] from an api before sessions. */
  saslMechanisms: string[];

  bindMechanisms?: string[];
  clientCertificates?: boolean;
  customCa?: boolean;
  sessions?: SessionLimits;
  limits: {
    connectTimeout: int64;
    callTimeout: int64;
    maxResultBytes: int64;
    maxEntries: int64;
  };
}

/** What the sessions will hold. */
model SessionLimits {
  available: boolean;
  maxSessions: int32;
  maxPerCaller: int32;
  idleMs: int64;
  lifetimeMs: int64;
  operationLimitMs: int64;
}

/** A session as its page sees it. Never the secret, except on open. */
model SessionView {
  id: string;

  /** open, busy (an operation is running), or closed. */
  state: "open" | "busy" | "closed";

  openedAt: string;
  lastUsedAt?: string;
  idleExpiresAt?: string;
  expiresAt?: string;
  operations: int32;

  /** Who the connection is bound as, in one line. */
  boundAs: string;

  /** When closed: client, server, idle-timeout, lifetime or
   *  operation-timeout. */
  closedBy?: string;

  reason?: string;
  closedAt?: string;
  lifetimeMs?: int64;
}

/** A session just opened: its view, and the secret every later call on it
 *  presents as `Authorization: Bearer`. Handed back once. */
model SessionOpenedView {
  ...SessionView;
  secret: string;
}

/**
 * Connect + Bind. `session` is null when the directory refused the bind:
 * a refused bind leaves the connection anonymous, so none is kept.
 */
model SessionOpened {
  operation: "bind";
  ok: boolean;
  result: ResultCode | null;
  diagnosticMessage: string;
  stoppedAt?: "bind";
  session: SessionOpenedView | null;
  target: Target;
  bind: BindReport;
  timing: Timing;
  tls?: TlsReport;
}

/** What a session's connection is now. */
model SessionStatus {
  ok: true;
  session: SessionView;
  target: Target;
  bind: BindReport;
  tls?: TlsReport;
}

/** What the unbind did. */
model UnbindReport {
  /** The UnbindRequest was written (RFC 4511 section 4.3). */
  unbindSent: boolean;

  /** The directory closed its end in answer, within a second. */
  closedAfterUnbind: boolean;

  socketClosed: boolean;
  closedBy: "client" | "server" | null;
  ms: int64;
}

/** Unbind / Disconnect. */
model SessionClosed {
  operation: "unbind";
  ok: true;
  unbind: UnbindReport;
  session: SessionView;
  target: Target;
  timing: {
    totalMs: int64;
  };
}

/** A session refusal: no such session (404), not its secret (401), an
 *  operation already running (409), or closed — by the directory, an idle
 *  or lifetime expiry — which is said once (410). */
model SessionFailure {
  error: string;
  code: string | null;
  session?: SessionView;
}

alias SessionRefusals = {
  @statusCode statusCode: 401;
  @body body: SessionFailure;
} | {
  @statusCode statusCode: 404;
  @body body: SessionFailure;
} | {
  @statusCode statusCode: 409;
  @body body: SessionFailure;
} | {
  @statusCode statusCode: 410;
  @body body: SessionFailure;
};

alias SessionAnswers = Ok<Answer> |
  BadRequest<Failure | IdProtoDebugger.Api.ModelRefusal> |
  BadGateway<SessionFailure> | SessionRefusals;

alias Answers = Ok<Answer> |
  BadRequest<Failure | IdProtoDebugger.Api.ModelRefusal> |
  BadGateway<Failure>;

// ---------------------------------------------------------------------------
// Operations.
// ---------------------------------------------------------------------------

/** Bind to a directory: the authentication exchange, on its own. */
@tag("LDAP")
@route("/ldap/bind")
@post
@operationId("ldapBind")
op bind(@body body: Connection): Answers;

/** Search a directory. */
@tag("LDAP")
@route("/ldap/search")
@post
@operationId("ldapSearch")
op search(@body body: SearchRequest): Answers;

/** Add an entry: a user, a group, a container. */
@tag("LDAP")
@route("/ldap/add")
@post
@operationId("ldapAdd")
op add(@body body: AddRequest): Answers;

/** Delete an entry. */
@tag("LDAP")
@route("/ldap/delete")
@post
@operationId("ldapDelete")
op delete(@body body: DeleteRequest): Answers;

/** Modify an entry's attributes. */
@tag("LDAP")
@route("/ldap/modify")
@post
@operationId("ldapModify")
op modify(@body body: ModifyRequest): Answers;

/** Rename or move an entry. */
@tag("LDAP")
@route("/ldap/modifydn")
@post
@operationId("ldapModifyDn")
op modifyDn(@body body: ModifyDnRequest): Answers;

/** Compare an attribute value without reading the entry. compareTrue (6)
 *  and compareFalse (5) are both answers. */
@tag("LDAP")
@route("/ldap/compare")
@post
@operationId("ldapCompare")
op compare(@body body: CompareRequest): Answers;

/**
 * What the LDAP client will and will not do, so the page can say so before
 * a call fails. A build without LDAP answers 404 here.
 */
@tag("LDAP")
@route("/ldap/limits")
@get
@operationId("ldapLimits")
op limits(): Ok<Limits>;

/**
 * Connect + Bind and KEEP the connection: an LDAP session. The answer
 * carries the session's id and its secret; every later call on it presents
 * the secret as `Authorization: Bearer <secret>`.
 */
@tag("LDAP")
@route("/ldap/session")
@post
@operationId("ldapSessionOpen")
@checkedInCode("api/ldap_sessions.js: ldapSessionMax and ldapSessionMaxPerCaller, counted by the caller's address before the connection is opened (400, ELDAPSESSIONLIMIT); then every check POST /ldap/bind makes")
op sessionOpen(@body body: Connection): Ok<SessionOpened> |
  BadRequest<Failure | IdProtoDebugger.Api.ModelRefusal> |
  BadGateway<Failure>;

/** What a session's connection is now. */
@tag("LDAP")
@route("/ldap/session/{id}")
@get
@operationId("ldapSessionStatus")
@checkedInCode("api/ldap_sessions.js: the session exists (404), the Bearer secret is its own (401), a closed one is reported once (410)")
op sessionStatus(
  @path id: string,
  @header("Authorization") authorization?: string,
): Ok<SessionStatus> | SessionRefusals;

/** Unbind (RFC 4511 section 4.3) and close a session's connection. */
@tag("LDAP")
@route("/ldap/session/{id}")
@delete
@operationId("ldapSessionClose")
@checkedInCode("api/ldap_sessions.js: the session exists (404), the Bearer secret is its own (401), no operation is running (409), a closed one is reported once (410)")
op sessionClose(
  @path id: string,
  @header("Authorization") authorization?: string,
): Ok<SessionClosed> | SessionRefusals;

/** Search on a session's connection. */
@tag("LDAP")
@route("/ldap/session/{id}/search")
@post
@operationId("ldapSessionSearch")
@checkedInCode("api/ldap_sessions.js: the session exists (404), the Bearer secret is its own (401), one operation at a time (409), a closed one is reported once (410)")
op sessionSearch(
  @path id: string,
  @header("Authorization") authorization?: string,
  @body body: SearchFields,
): SessionAnswers;

/** Add an entry on a session's connection. */
@tag("LDAP")
@route("/ldap/session/{id}/add")
@post
@operationId("ldapSessionAdd")
@checkedInCode("api/ldap_sessions.js: the session exists (404), the Bearer secret is its own (401), one operation at a time (409), a closed one is reported once (410)")
op sessionAdd(
  @path id: string,
  @header("Authorization") authorization?: string,
  @body body: AddFields,
): SessionAnswers;

/** Delete an entry on a session's connection. */
@tag("LDAP")
@route("/ldap/session/{id}/delete")
@post
@operationId("ldapSessionDelete")
@checkedInCode("api/ldap_sessions.js: the session exists (404), the Bearer secret is its own (401), one operation at a time (409), a closed one is reported once (410)")
op sessionDelete(
  @path id: string,
  @header("Authorization") authorization?: string,
  @body body: DeleteFields,
): SessionAnswers;

/** Modify an entry on a session's connection. */
@tag("LDAP")
@route("/ldap/session/{id}/modify")
@post
@operationId("ldapSessionModify")
@checkedInCode("api/ldap_sessions.js: the session exists (404), the Bearer secret is its own (401), one operation at a time (409), a closed one is reported once (410)")
op sessionModify(
  @path id: string,
  @header("Authorization") authorization?: string,
  @body body: ModifyFields,
): SessionAnswers;

/** Rename or move an entry on a session's connection. */
@tag("LDAP")
@route("/ldap/session/{id}/modifydn")
@post
@operationId("ldapSessionModifyDn")
@checkedInCode("api/ldap_sessions.js: the session exists (404), the Bearer secret is its own (401), one operation at a time (409), a closed one is reported once (410)")
op sessionModifyDn(
  @path id: string,
  @header("Authorization") authorization?: string,
  @body body: ModifyDnFields,
): SessionAnswers;

/** Compare on a session's connection. */
@tag("LDAP")
@route("/ldap/session/{id}/compare")
@post
@operationId("ldapSessionCompare")
@checkedInCode("api/ldap_sessions.js: the session exists (404), the Bearer secret is its own (401), one operation at a time (409), a closed one is reported once (410)")
op sessionCompare(
  @path id: string,
  @header("Authorization") authorization?: string,
  @body body: CompareFields,
): SessionAnswers;
