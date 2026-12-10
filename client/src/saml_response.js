// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: saml_response.js
// Author: Robert C. Broeckelmann Jr.
//
// SAML Response debugger page. It shows the full IdP response, the extracted
// assertion, and the assertion attributes (incl. NameID) in a table.
//
// Four ways the response reaches this page, all handled below:
//
//   ?id=<stash>       the API ACS (/samlacs) captured the IdP's POST server-side
//                     and stashed the XML; fetched here with GET
//                     /samlresponse?id=.
//   ?posted=1         the STATIC deployments' Lambda@Edge ACS
//                     (infra/edge/saml_landing.js) captured the POST at the
//                     edge and, having nowhere to stash it, handed it to the
//                     browser in sessionStorage under the edge_landing.js SAML
//                     keys. Read ONCE and deleted — a response left behind
//                     would make the next visit render a stale login as though
//                     it had just happened. The value arrives still
//                     base64-encoded, exactly as the IdP sent it, and goes
//                     through the same decodeSamlParam() as the query-string
//                     form.
//   ?SAMLResponse=    the HTTP-Redirect binding delivering straight to this page,
//                     which is what a deployment with no ACS landing asks the
//                     IdP for (responseProtocolBinding() in saml_request.js).
//                     Also useful for pasting a response in by hand.
//   none              nothing arrived; the last rendered response is restored
//                     from localStorage, or paste one in.
//
// ---------------------------------------------------------------------------
// IT READS BOTH PROTOCOL VERSIONS, AND SAML 1.1 IS NOT SAML 2.0 WITH OLDER
// NAMES. Every field this page shows is spelled differently there, and each of
// the differences below produced a blank cell rather than an error when this
// file knew only 2.0:
//
//   the message id        ResponseID, not ID
//   the version           MajorVersion="1" MinorVersion="1", not Version="2.0"
//   the issuer            an ATTRIBUTE on the message and on the assertion,
//                         not a <saml:Issuer> child element
//   where it was sent     Recipient, not Destination
//   the status code       a **QName** (`samlp:Success`), resolved against the
//                         document's namespace declarations — NOT a URI. This
//                         is the one that matters most: `Value` ends in
//                         ":status:Success" in 2.0 and in ":Success" in 1.1,
//                         so a check written for one reads the other as a
//                         failure and the Operations History row goes red on a
//                         sign-in that worked.
//   the assertion id      AssertionID, not ID
//   the subject           <saml:NameIdentifier>, not <saml:NameID>
//   the audience          <saml:AudienceRestrictionCondition>, not
//                         <saml:AudienceRestriction>
//   an attribute's name   AttributeName + AttributeNamespace, two halves of
//                         what 2.0 spells as one Name
//   how it was confirmed  <saml:ConfirmationMethod> — and in the browser
//                         profiles it IS the profile: cm:artifact for
//                         Browser/Artifact, cm:bearer for Browser/POST
//
// There is no Single Logout in SAML 1.1, so a 1.1 message is always a login
// Response and nothing here saves a subject for a logout that cannot happen.
//
// EVERY ONE OF THOSE DIFFERENCES IS NOW READ IN ONE PLACE, and it is not this
// file. `saml_message.js`'s assertionSummary() / statusOf() / attributesOf()
// hold the list above; this file renders what they return, and so does the
// SAML Response Decoder (`saml_response_decoder.js`), which shows the same
// values in a different table on a page that has no workflow around it. They
// were this file's own reading until 2026-08-28, and moving it was not tidying
// up: a second reader written for the decoder would have been a second chance
// to know only SAML 2.0, and the way that shows is a BLANK CELL rather than an
// error — which is how every entry in the list above was found in the first
// place, one at a time, each on a sign-in that worked.

var appconfig = require(process.env.CONFIG_FILE);
var history = require("./saml_history");
var bunyan = require("bunyan");
var xd = require("./xmldsig");
var sm = require("./saml_message"); // the wire-format reader, shared
var wv = require("./wss_verify"); // a verifier for any key family (#639)
var pqKeys = require("./pq_xml_keys");
var xdPqc = require("./xmldsig_pqc");
var edge = require("./edge_landing"); // the static landings' hand-off contract
// The SESSION hand-off to the Shared Signals workflow. It is not the same
// thing as `edge` above, which is how a POST reaches a static site; this is
// how the session a sign-in produced reaches a page that needs to know what
// one IS. See `session_handoff.js`.
var sessionHandoff = require("./session_handoff");
var log = bunyan.createLogger({ name: 'saml_response',
    level: appconfig.logLevel });
log.info("Log initialized. logLevel=" + log.level());

// Signer certificate extracted from the response-level <Signature>; handed to
// the certificate-details page via localStorage when "View" is clicked.
var responseSignerCertPem = '';

// The last successfully-rendered SAMLResponse/LogoutResponse XML, cached in
// localStorage so returning to this page (e.g. from the certificate-details
// page, which drops the ?id= query param) can repopulate the fields.
var SAML_RESP_KEY = 'saml_last_response';

// The extracted <Assertion> as originally serialized (NOT the pretty-printed
// textarea value, whose added whitespace would break canonicalization) — used
// by the signature-validation option.
var lastAssertionXml = '';

// The whole protocol message as it arrived, for the same reason: the
// Response-level signature is verified against these bytes.
var lastResponseXml = '';

// The first <xenc:EncryptedData> in the response (an EncryptedAssertion, or a
// message/wrapper-level EncryptedData), serialized — used by the decrypt
// option.
var lastEncryptedXml = '';

// The version of a SAML protocol message or assertion, as "2.0" or "1.1"
// ("1.0" for a MinorVersion of 0). Read off the element rather than guessed
// from the namespace, because MajorVersion/MinorVersion is where SAML 1.x puts
// it and a 1.0 document and a 1.1 one share every namespace they have.
var samlVersionOf = sm.samlVersionOf;

function isSaml1(version) {
  log.debug("Entering isSaml1().");
  log.debug("Leaving isSaml1().");
  return String(version || '').charAt(0) === '1';
}

// WHETHER A STATUS SAYS SUCCESS, in either version's spelling — and this is the
// single most consequential difference between them on this page.
//
// SAML 2.0's StatusCode/@Value is a URI ending
// `:status:Success`. SAML 1.1's is a **QName**: `samlp:Success`, resolved
// against the namespace declarations in scope, so what a strict reader sees is
// `{urn:oasis:names:tc:SAML:1.0:protocol}Success`. The old check was
// `indexOf(':status:Success') >= 0`, which is false for every SAML 1.1
// success — so a sign-in that worked rendered a red status and closed its
// Operations History row as a FAILURE, which is the worst possible way to be
// wrong about a working flow.
//
// Matching the LOCAL PART after the last colon covers both and refuses a
// lookalike: `Success` as the whole value, `samlp:Success` as a QName, and
// `urn:…:status:Success` as a URI all pass, while `RequesterSuccess` or a
// status message containing the word does not.
// It is saml_message.js's, not this file's, and it moved there on 2026-08-28
// with the rest of the response reader: the SAML Response Decoder has to make
// the identical judgement about the identical value, and a second copy of THIS
// rule in particular would be the one to drift — it is four lines and it is
// the difference between a working SAML 1.1 sign-in rendering green and
// rendering red.
var isSuccessStatus = sm.isSuccessStatus;

function el(id) {
  log.debug("Entering el().");
  log.debug("Leaving el().");
  return document.getElementById(id);
}
function setVal(id, v) {
  log.debug("Entering setVal().");
  var e = el(id);
  if (e) e.value = (v == null ? '' : v);
  log.debug("Leaving setVal().");
}
function setStatus(msg) {
  log.debug("Entering setStatus().");
  setVal('saml_resp_status', msg);
  log.debug("Leaving setStatus().");
}
function esc(s) {
  log.debug("Entering esc().");
  log.debug("Leaving esc().");
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
function qp(name) {
  log.debug("Entering qp().");
  log.debug("Leaving qp().");
  return new URLSearchParams(window.location.search).get(name);
}
var tags = sm.tags;

// The pretty-printer, the base64/UTF-8 helpers, the RAW DEFLATE inflate and
// decodeSamlParam() all moved into saml_message.js on 2026-08-27, unchanged.
// They were this file's own until the SAML Request Decoder needed the same
// five: formatXml() alone existed FOUR times in client/src, and a fifth copy
// for a page whose whole job is decoding would have been the one that drifted.
// decodeSamlParam() there returns { xml, deflated } rather than a bare string,
// because the decoder page has to SAY which binding the bytes came from; this
// page only ever wanted the XML.
var formatXml = sm.formatXml;
var serialize = sm.serialize;
function decodeSamlParam(b64) {
  log.debug("Entering decodeSamlParam().");
  log.debug("Leaving decodeSamlParam().");
  return sm.decodeSamlParam(b64).then(function (res) { return res.xml; });
}

// ---------------------------------------------------------------------------
// Operations History (shared with saml_request.html): the request page can only
// record that a call was dispatched — the IdP's verdict arrives here. Close out
// the pending entry with the top-level <samlp:StatusCode>.
// ---------------------------------------------------------------------------
function renderOperationHistory() {
  log.debug("Entering renderOperationHistory().");
  history.render(el('saml_operation_history'));
  log.debug("Leaving renderOperationHistory().");
}

function clearOperationHistory() {
  log.debug("Entering clearOperationHistory().");
  history.clear();
  renderOperationHistory();
  log.debug("Leaving clearOperationHistory().");
  return false;
}

function resolveHistoryFromStatus(doc, msgType) {
  log.debug("Entering resolveHistoryFromStatus().");
  // A LogoutResponse answers the Single Logout; anything else answers the
  // AuthnRequest.
  var operation = (msgType === 'LogoutResponse') ?
      'Single Logout' : 'Send AuthnRequest';
  var statusEl = tags(doc, 'Status')[0];
  var codes = statusEl ? tags(statusEl, 'StatusCode') : [];
  var top = codes.length ? (codes[0].getAttribute('Value') || '') : '';
  var sub = codes.length > 1 ? (codes[1].getAttribute('Value') || '') : '';
  var smEl = statusEl ? tags(statusEl, 'StatusMessage')[0] : null;
  var message = smEl ? (smEl.textContent || '').trim() : '';

  if (!top) {
    history.resolvePending(history.FAILURE,
                           'the response carries no <samlp:Status>.',
                           operation);
    renderOperationHistory();
    log.debug("Leaving resolveHistoryFromStatus().");
    return;
  }
  if (isSuccessStatus(top)) {
    history.resolvePending(history.SUCCESS, 'IdP returned Success', operation);
    renderOperationHistory();
    log.debug("Leaving resolveHistoryFromStatus().");
    return;
  }
  var detail = 'IdP returned ' + shortStatus(top);
  if (sub) detail += ' / ' + shortStatus(sub);
  if (message) detail += ' — ' + message;
  history.resolvePending(history.FAILURE, detail, operation);
  renderOperationHistory();
  log.debug("Leaving resolveHistoryFromStatus().");
}

// The answer never arrived (or could not be read) — the call still failed.
function resolveHistoryUnreadable(reason) {
  log.debug("Entering resolveHistoryUnreadable().");
  history.resolvePending(history.FAILURE, reason);
  renderOperationHistory();
  log.debug("Leaving resolveHistoryUnreadable().");
}

function render(responseXml, isFresh) {
  log.debug("Entering render().");
  setVal('saml_resp_xml', formatXml(responseXml));

  var doc = new DOMParser().parseFromString(responseXml, 'application/xml');
  if (doc.getElementsByTagName('parsererror').length) {
    setStatus('Response received, but XML is malformed.');
    if (isFresh) resolveHistoryUnreadable('the IdP response was ' +
        'malformed XML.');
    log.debug("Leaving render().");
    return;
  }

  // Cache so a return trip to this page (which may lack the ?id=) repopulates.
  try {
    if (window.localStorage) localStorage.setItem(SAML_RESP_KEY, responseXml);
  } catch (e) {
    // No storage available in this context.
  }

  // The root element is the protocol message: <Response> (login) or
  // <LogoutResponse> (SLO) — both carry Version/IssueInstant/InResponseTo/ID/
  // Issuer/Signature/Status; only a login Response carries an <Assertion>.
  var msgType = doc.documentElement ? doc.documentElement.localName : '';
  var isLogout = msgType === 'LogoutResponse';
  var version = samlVersionOf(doc.documentElement);
  lastResponseXml = responseXml;

  buildResponseDetailsTable(doc);

  var assertion = tags(doc, 'Assertion')[0];
  var assertionXml = assertion ? serialize(assertion) : '';
  lastAssertionXml = assertionXml;

  // Detect an encrypted assertion / message-level EncryptedData for the decrypt
  // option (the response may carry <saml:EncryptedAssertion> instead of a
  // plaintext <Assertion>). Prefer the <saml:EncryptedAssertion> wrapper (it
  // also contains any sibling <xenc:EncryptedKey> referenced by
  // RetrievalMethod), else the bare EncryptedData.
  var encEl = tags(doc, 'EncryptedAssertion')[0] || tags(doc,
      'EncryptedData')[0];
  lastEncryptedXml = encEl ? serialize(encEl) : '';
  if (encEl && !assertion) {
    setVal('saml_dec_status', 'Response contains encrypted content — ' +
           'paste/confirm the recipient key and click Decrypt.');
  }
  var noAssertionNote = isLogout
    ? '(LogoutResponse carries no assertion — see the Details tab for the logout status.)'
    : (isSaml1(version)
       ? '(no <saml:Assertion> — the Response carries a status and nothing ' +
         'else. SAML 1.1 has no encrypted assertion in the browser profiles, ' +
         'so this is not something to decrypt; see the Details tab. If the ' +
         'status is Success and the Response came from resolving an ' +
         'artifact, it is the answer sstc-saml-bindings-1.1 section 4.1.1.6 ' +
         'requires for a requester the identity provider could not ' +
         'authenticate as the artifact\'s destination site: load the SP key ' +
         'pair on the request page so the API signs its <samlp:Request>.)'
       : '(no <Assertion> — the response may be an error or encrypted)');
  setVal('saml_assertion_xml', assertionXml ?
         formatXml(assertionXml) : noAssertionNote);

  buildAttributesTable(assertion);
  saveSubjectForLogout(assertion);
  handSessionToSharedSignals(assertion);
  if (isSaml1(version)) {
    // Not a warning and not an omission: SAML 1.1 has no Single Logout, so
    // there is nothing on the request page for a saved subject to drive. Said
    // here so the absence of the usual "logout is ready" state is explained on
    // the page rather than discovered on the other one.
    log.info('A SAML ' + version + ' Response was rendered. No subject was ' +
             'saved for Single Logout: SAML 1.1 has no logout message and no ' +
             'endpoint for one.');
  }
  // Only a response that just arrived closes out a pending Operations History
  // entry; a cached one redisplayed on a later visit says nothing about it.
  if (isFresh) resolveHistoryFromStatus(doc, msgType);
  setStatus((msgType || 'Response') + ' loaded.');
  log.debug("Leaving render().");
}

// Persist the NameID + SessionIndex so the config page's Single Logout can
// build a LogoutRequest for this session.
function saveSubjectForLogout(assertion) {
  log.debug("Entering saveSubjectForLogout().");
  if (!assertion || !window.localStorage) {
    log.debug("Leaving saveSubjectForLogout().");
    return;
  }
  // ONLY SAML 2.0 WRITES HERE. A SAML 1.1 assertion has a subject and a session
  // of a sort, and there is no LogoutRequest in that protocol to spend them on
  // — writing them would leave the request page's Logout button looking armed
  // on a version where it is disabled, and would overwrite a genuine 2.0
  // session's NameID with one that cannot log anything out.
  if (isSaml1(samlVersionOf(assertion))) {
    log.debug("Leaving saveSubjectForLogout(). SAML 1.x has no Single Logout.");
    return;
  }
  var subj = tags(assertion, 'Subject')[0];
  var nameId = subj ? tags(subj, 'NameID')[0] : null;
  if (nameId) {
    localStorage.setItem('saml_last_nameid', (nameId.textContent || '').trim());
    localStorage.setItem('saml_last_nameid_format',
                         nameId.getAttribute('Format') || '');
  }
  var authn = tags(assertion, 'AuthnStatement')[0];
  if (authn) localStorage.setItem('saml_last_session_index',
      authn.getAttribute('SessionIndex') || '');
  log.debug("Leaving saveSubjectForLogout().");
}

// ---------------------------------------------------------------------------
// HAND THE SESSION TO THE SHARED SIGNALS WORKFLOW, IF IT ASKED FOR ONE.
//
// **CAEP is a vocabulary about SESSIONS and not about OAuth**, so a SAML
// sign-in produces one exactly as an OIDC sign-in does — and the mock proves
// it from the other end, emitting `session-established` for this sign-in
// through the same funnel it uses for a token flow.
//
// **THE SESSION INDEX IS THE WHOLE POINT, AND ONLY SAML 2.0 HAS ONE.** A
// `<saml:AuthnStatement SessionIndex="…">` is this protocol's exact analogue
// of an ID Token's `sid`: the identifier the identity provider will recognise
// when somebody says "revoke that session". SAML 1.1 has none — not an
// omission here, the protocol has no session index at all — so this reports
// `sidFromTheWire: false` and the far page marks the identifier as invented
// rather than printing it as though a receiver could match it.
//
// It delivers only when a handoff is ACTIVE, which is `deliver()`'s own rule
// and the reason an ordinary sign-in here writes nothing anywhere.
// ---------------------------------------------------------------------------
function handSessionToSharedSignals(assertion) {
  log.debug("Entering handSessionToSharedSignals().");
  if (!assertion || !sessionHandoff.isActive()) {
    log.debug("Leaving handSessionToSharedSignals(). Nobody is waiting.");
    return false;
  }
  var isOne = isSaml1(samlVersionOf(assertion));
  var subj = tags(assertion, 'Subject')[0];
  // SAML 1.1 spells it <saml:NameIdentifier> and 2.0 <saml:NameID>. Reading
  // only one of them would hand over a session with no subject on whichever
  // version this reader was not written for — see `docs/v0.9.5/saml11.md`.
  var nameId = subj
    ? (tags(subj, 'NameID')[0] || tags(subj, 'NameIdentifier')[0])
    : null;
  var issuer = tags(assertion, 'Issuer')[0];
  var authn = tags(assertion, 'AuthnStatement')[0] ||
      tags(assertion, 'AuthenticationStatement')[0];
  var sessionIndex = authn ? (authn.getAttribute('SessionIndex') || '') : '';
  // The authentication context, in each version's own spelling: 2.0 puts a
  // <saml:AuthnContextClassRef> inside the statement, 1.1 an
  // AuthenticationMethod ATTRIBUTE on it.
  var accr = tags(assertion, 'AuthnContextClassRef')[0];
  var method = authn ? (authn.getAttribute('AuthenticationMethod') || '') : '';
  var acr = accr ? (accr.textContent || '').trim() : method;
  var delivered = sessionHandoff.deliver({
    protocol: isOne ? 'saml11' : 'saml2',
    iss: issuer ? (issuer.textContent || '').trim() : '',
    sub: nameId ? (nameId.textContent || '').trim() : '',
    sid: sessionIndex,
    // Believed only when this reader actually found one. An empty
    // SessionIndex attribute and a protocol that has none are the same
    // absence to a receiver, and neither is a session it can match.
    sidFromTheWire: !isOne && sessionIndex !== '',
    acr: acr,
    amr: acr ? [acr] : [],
    name: nameId ? (nameId.textContent || '').trim() : ''
  }, isOne ? 'the SAML 1.1 workflow' : 'the SAML 2.0 workflow');
  log.debug("Leaving handSessionToSharedSignals(). " + delivered);
  return delivered;
}

function row(cells) {
  log.debug("Entering row().");
  log.debug("Leaving row().");
  return '<tr>' + cells.map(function (c) { return '<td>' + c +
      '</td>'; }).join('') + '</tr>';
}

function buildAttributesTable(assertion) {
  log.debug("Entering buildAttributesTable().");
  var container = el('saml_attrs_table');
  if (!assertion) {
    container.innerHTML = '<em>No assertion available.</em>';
    log.debug("Leaving buildAttributesTable(). No assertion.");
    return;
  }

  // EVERYTHING THIS TABLE SHOWS IS READ BY saml_message.js, and none of it is
  // read here. That module knows both versions' spelling of every field below
  // — AssertionID against ID, an Issuer ATTRIBUTE against an Issuer element,
  // <saml:NameIdentifier> against <saml:NameID>, AudienceRestrictionCondition
  // against AudienceRestriction, AttributeName + AttributeNamespace against
  // one Name URI, and the SAML 1.1 <saml:ConfirmationMethod> child against the
  // SAML 2.0 Method attribute — and the SAML Response Decoder renders the same
  // structure into a different table. Two readers would disagree about SAML
  // 1.1 within a month, and the way that shows is a blank cell rather than an
  // error: it is exactly how every one of the differences in this file's
  // header was found in the first place.
  var summary = sm.assertionSummary(assertion);
  if (!summary) {
    container.innerHTML = '<em>No assertion available.</em>';
    log.debug("Leaving buildAttributesTable(). Unreadable.");
    return;
  }

  var html = '<table class="saml-table"><tr><th>Name</th><th>Value(s)</th>' +
      '<th>Format</th><th>FriendlyName</th></tr>';
  function meta(name, value) {
    log.debug("Entering meta().");
    html += row(['<span class="saml-key">' + esc(name) + '</span>',
                esc(value == null ? '' : value), '', '']);
    log.debug("Leaving meta().");
  }

  meta('Assertion ID', summary.id);
  if (summary.version) meta('Assertion Version', summary.version);
  // In SAML 1.1 the issuer is an attribute ON the assertion; in 2.0 it is a
  // child element of the response and is shown in the Details tab instead.
  if (summary.saml1 && summary.issuer) meta('Assertion Issuer', summary.issuer);
  meta('IssueInstant', summary.issueInstant);

  // Conditions: the validity window plus EVERY condition, by its own element
  // name. An unrecognised condition is one a relying party MUST reject
  // (saml-core-2.0-os section 2.5.1), so dropping one silently is the single
  // thing this table must not do.
  if (summary.conditions) {
    if (summary.conditions.notBefore) {
      meta('Conditions NotBefore', summary.conditions.notBefore);
    }
    if (summary.conditions.notOnOrAfter) {
      meta('Conditions NotOnOrAfter', summary.conditions.notOnOrAfter);
    }
    summary.conditions.entries.forEach(function (entry) {
      html += row(['<span class="saml-key">Condition: ' +
                  esc(entry.localName) + '</span>',
                  entry.values.length
                    ? entry.values.map(function (v) { return esc(v); })
                        .join('<br>')
                    : (esc(entry.text) || '(present)'), '', '']);
    });
  }

  // The subject, shown with its format and qualifier in the columns those
  // belong in — which is why this one is not a meta() row.
  if (summary.subject) {
    html += row(['<span class="saml-key">NameID</span>',
                esc(summary.subject.value),
                esc(summary.subject.format),
                esc(summary.subject.nameQualifier)]);
  } else if (summary.encryptedSubject) {
    meta('NameID', 'an <saml:EncryptedID> — decrypt it below to read it.');
  }

  // HOW THE ASSERTION CLAIMS TO HAVE ARRIVED, which in the SAML 1.1 browser
  // profiles IS the profile: sstc-saml-bindings-1.1 section 4.1.1.6 requires
  // cm:artifact for Browser/Artifact and 4.1.2.5 requires cm:bearer for
  // Browser/POST. A relying party that does not check works perfectly with
  // either, which is exactly why it is worth showing. The three
  // SubjectConfirmationData values below it are SAML 2.0's bearer check
  // (saml-profiles-2.0-os section 4.1.4.3), which many service providers also
  // do not perform.
  summary.confirmations.forEach(function (c) {
    if (c.method) meta('ConfirmationMethod', c.method);
    if (c.recipient) meta('Confirmation Recipient', c.recipient);
    if (c.notOnOrAfter) meta('Confirmation NotOnOrAfter', c.notOnOrAfter);
    if (c.inResponseTo) meta('Confirmation InResponseTo', c.inResponseTo);
  });

  // The authentication statement. SAML 1.1 puts the method and the instant on
  // <saml:AuthenticationStatement>; SAML 2.0 spells the instant as an
  // AuthnInstant attribute and the method as a child
  // <saml:AuthnContextClassRef>, and adds the SessionIndex that Single Logout
  // is built on — all three of which used to be missing from this table
  // entirely on a 2.0 assertion.
  if (summary.authn) {
    if (summary.authn.method) {
      meta('AuthenticationMethod', summary.authn.method);
    }
    if (summary.authn.instant) {
      meta('AuthenticationInstant', summary.authn.instant);
    }
    if (summary.authn.contextRefs.length) {
      html += row(['<span class="saml-key">AuthnContext Class/Decl Refs' +
                  '</span>',
                  summary.authn.contextRefs.map(function (r) {
                    return esc(r);
                  }).join('<br>'), '', '']);
    }
    if (summary.authn.sessionIndex) {
      meta('SessionIndex', summary.authn.sessionIndex);
    }
    if (summary.authn.locality) meta('SubjectLocality', summary.authn.locality);
  }

  // The attributes themselves. The name column carries the claim URI as it was
  // written — for SAML 1.1 that is AttributeNamespace and AttributeName joined
  // back together, since 2.0 spells the same thing as one Name.
  summary.attributes.forEach(function (a) {
    html += row([
      esc(a.name),
      a.values.map(function (v) { return esc(v); }).join('<br>'),
      esc(a.format),
      esc(a.friendlyName)
    ]);
  });
  html += '</table>';
  container.innerHTML = html;
  log.debug("Leaving buildAttributesTable(). " + summary.attributes.length +
            " attributes.");
}

// Two-column key/value row (value may already contain HTML).
function kv(k, v) {
  log.debug("Entering kv().");
  log.debug("Leaving kv().");
  return '<tr><td class="saml-key">' + esc(k) + '</td><td>' + v + '</td></tr>';
}

// Text of a direct-child element by local name (avoids grabbing a nested
// element of the same name, e.g. the assertion's Issuer vs the response's).
var directChildText = sm.directChildText;

// The X509Certificate from the response-level <Signature> (a direct child of
// <Response>), not the assertion's signature.
function responseSignerCert(responseEl) {
  log.debug("Entering responseSignerCert().");
  var kids = responseEl.childNodes;
  for (var i = 0; i < kids.length; i++) {
    if (kids[i].nodeType === 1 && kids[i].localName === 'Signature') {
      var c = tags(kids[i], 'X509Certificate')[0];
      log.debug("Leaving responseSignerCert().");
      return c ? (c.textContent || '').replace(/\s+/g, '') : '';
    }
  }
  log.debug("Leaving responseSignerCert().");
  return '';
}

function buildResponseDetailsTable(doc) {
  log.debug("Entering buildResponseDetailsTable().");
  var container = el('saml_resp_details');
  // The document root is the protocol message (Response / LogoutResponse / …).
  var msg = doc.documentElement;
  if (!msg) {
    container.innerHTML = '<em>No SAML message element found.</em>';
    log.debug("Leaving buildResponseDetailsTable().");
    return;
  }

  var certB64 = responseSignerCert(msg);
  responseSignerCertPem = certB64; // saml_cert.js accepts bare base64 DER

  var certCell;
  if (certB64) {
    certCell = '<a href="/saml_cert.html?from=saml_response.html" ' +
        'onclick="return saml_response.viewSignerCert();">View certificate ' +
        'details &rarr;</a>' +
      '<div style="word-break:break-all; font-size:0.85em; margin-top:4px;">' +
      esc(certB64.substring(0, 96)) + (certB64.length > 96 ? '…' : '') +
          '</div>';
  } else {
    certCell = '<em>(not signed / no certificate)</em>';
  }

  // EVERY ROW BELOW IS SPELLED DIFFERENTLY IN THE TWO VERSIONS, so each reads
  // both. What SAML 1.1 does NOT have is worth as much as what it has: no
  // Destination (it has Recipient, which names where the response was sent),
  // and no <saml:Issuer> element — the issuer is an attribute, and on a
  // Browser/POST Response there is often none at all, because the assertion
  // inside carries it.
  var version = samlVersionOf(msg);
  var html = '<table class="saml-table">';
  html += kv('Message Type', esc(msg.localName || ''));
  html += kv('SAML Version', esc(version));
  html += kv('Issue Date (IssueInstant)',
             esc(msg.getAttribute('IssueInstant') || ''));
  html += kv('In Response To', esc(msg.getAttribute('InResponseTo') || ''));
  html += kv('ID', esc(msg.getAttribute('ID') ||
                       msg.getAttribute('ResponseID') || ''));
  var dest = msg.getAttribute('Destination') || '';
  if (dest) html += kv('Destination', esc(dest));
  var recipient = msg.getAttribute('Recipient') || '';
  if (recipient) html += kv('Recipient', esc(recipient));
  // The assertion's issuer stands in when the message has none, which is the
  // ordinary case on a SAML 1.1 Browser/POST Response — an empty Issuer row
  // over a signed assertion reads as an unidentified identity provider.
  var issuer = directChildText(msg, 'Issuer') ||
      msg.getAttribute('Issuer') || '';
  if (!issuer) {
    var firstAssertion = tags(msg, 'Assertion')[0];
    if (firstAssertion) {
      issuer = firstAssertion.getAttribute('Issuer') ||
          directChildText(firstAssertion, 'Issuer') || '';
    }
  }
  html += kv('Issuer', esc(issuer));
  html += kv('Signer Certificate', certCell);
  html += kv('SAML Status', statusHtml(msg));
  html += '</table>';
  container.innerHTML = html;
  log.debug("Leaving buildResponseDetailsTable().");
}

// Render <samlp:Status>: a colored friendly label for the top-level StatusCode,
// the full code URI, an optional nested (second-level) StatusCode, and any
// StatusMessage — this is the key result for a LogoutResponse and error
// responses.
function statusHtml(msg) {
  log.debug("Entering statusHtml().");
  var statusEl = tags(msg, 'Status')[0];
  if (!statusEl) {
    log.debug("Leaving statusHtml().");
    return '<em>(no Status)</em>';
  }
  var codes = tags(statusEl, 'StatusCode');
  var top = codes[0] ? (codes[0].getAttribute('Value') || '') : '';
  var sub = codes[1] ? (codes[1].getAttribute('Value') || '') : '';
  var smEl = tags(statusEl, 'StatusMessage')[0];
  var sm = smEl ? (smEl.textContent || '').trim() : '';

  var isSuccess = isSuccessStatus(top);
  var out = '<strong style="color:' + (isSuccess ? '#2e7d32' : '#b00') + ';">' +
      esc(shortStatus(top)) + '</strong>';
  if (top) out += ' <span style="color:#888; word-break:break-all;">' +
      esc(top) + '</span>';
  if (sub) out += '<br>Sub-status: ' + esc(sub);
  if (sm) out += '<br>Message: ' + esc(sm);
  log.debug("Leaving statusHtml().");
  return out;
}

// The readable part of a status code, in either version's spelling: the last
// segment of a SAML 2.0 URI (…:status:Success -> "Success") and the local part
// of a SAML 1.1 QName (samlp:Success -> "Success"). One rule covers both,
// because a colon is the separator in each — which is also why the full value
// is printed beside it: `Requester` means different things in the two and the
// short form alone does not say which was read.
// Also saml_message.js's now. The one difference is the empty case: this page
// prints '(none)' in a table cell where the decoder wants an empty string it
// can decide about, so the label stays here and the rule does not.
function shortStatus(uri) {
  log.debug("Entering shortStatus().");
  var short = sm.shortStatus(uri);
  log.debug("Leaving shortStatus().");
  return short || '(none)';
}

function viewSignerCert() {
  log.debug("Entering viewSignerCert().");
  if (!responseSignerCertPem) {
    log.debug("Leaving viewSignerCert().");
    return false;
  }
  try {
    if (window.localStorage) localStorage.setItem('saml_cert_view',
        responseSignerCertPem);
  } catch (e) {
    // No storage available in this context.
  }
  window.open('/saml_cert.html?from=saml_response.html', '_blank');
  log.debug("Leaving viewSignerCert().");
  return false;
}

// Tab switching scoped to the pane containing the clicked tab, so the two tab
// groups (SAMLResponse pane, Assertion pane) toggle independently.
function showTab(evt, tabId) {
  log.debug("Entering showTab().");
  var target = el(tabId);
  var scope = (target && target.closest && target.closest('.saml-pane')) ||
      document;
  var contents = scope.getElementsByClassName('saml-tabcontent');
  for (var i = 0; i < contents.length; i++) { contents[i].style.display =
       'none'; }
  var links = scope.getElementsByClassName('tablinks');
  for (var k = 0; k < links.length; k++) { links[k].className =
       links[k].className.replace(' active', ''); }
  if (target) target.style.display = 'block';
  if (evt && evt.currentTarget) evt.currentTarget.className += ' active';
  log.debug("Leaving showTab().");
  return false;
}

function copyField(id) {
  log.debug("Entering copyField().");
  var e = el(id);
  if (!e) {
    log.debug("Leaving copyField().");
    return false;
  }
  var text = e.value || '';
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).catch(function (err) { log.error(
                                  'copyField: ' + err); });
  } else {
    try {
      e.focus();
      e.select();
      document.execCommand('copy');
    } catch (err) {
      log.error('copyField fallback: ' + err.message);
    }
  }
  log.debug("Leaving copyField().");
  return false;
}

// Repopulate from the last response saved in localStorage. Returns true if a
// cached response was found and rendered.
function renderFromStorage(msgIfMissing) {
  log.debug("Entering renderFromStorage().");
  var saved = null;
  try {
    saved = window.localStorage && localStorage.getItem(SAML_RESP_KEY);
  } catch (e) {
    saved = null;
  }
  if (saved) {
    render(saved);
    log.debug("Leaving renderFromStorage().");
    return true;
  }
  if (msgIfMissing) setStatus(msgIfMissing);
  log.debug("Leaving renderFromStorage().");
  return false;
}

// Render a signature-verification result (from xd.verifyXmlSignature) as a
// table.
function formatSigResult(res) {
  log.debug("Entering formatSigResult().");
  if (res.untrustedSigner) {
    log.debug("Leaving formatSigResult(). Untrusted signer.");
    return '<span style="color:#b00;"><strong>INVALID</strong>: ' +
        esc(res.error) + '</span>';
  }
  if (res.error) {
    log.debug("Leaving formatSigResult().");
    return '<span style="color:#b00;">Cannot validate: ' + esc(res.error) +
        '</span>';
  }
  var color = res.valid ? '#2e7d32' : '#b00';
  var refs = (res.references || []).length;
  var html = '<table class="saml-table">';
  html += '<tr><td class="saml-key">Signature</td><td><strong style="color:' +
      color + ';">' + (res.valid ? 'VALID' : 'INVALID') + '</strong></td></tr>';
  html += '<tr><td class="saml-key">SignatureValue</td><td>' +
      (res.signatureValid ? 'verified' : 'FAILED') + '</td></tr>';
  html += '<tr><td class="saml-key">Reference digests</td><td>' +
      (res.referencesValid ? 'match' : 'MISMATCH') + ' (' + refs +
      ')</td></tr>';
  html += '<tr><td class="saml-key">Signature Method</td><td>' +
      esc(res.signatureMethod || '') + '</td></tr>';
  html += '<tr><td class="saml-key">Canonicalization</td><td>' +
      esc(res.canonicalization || '') + '</td></tr>';
  html += '<tr><td class="saml-key">Signer (cert CN)</td><td>' +
      esc(res.signerSubject || '(from KeyInfo)') + '</td></tr>';
  html += '<tr><td class="saml-key">Verified with</td><td>' +
      (res.trusted ? 'trusted certificate ' + (res.trustedIndex + 1) +
       ' (SHA-256 ' + esc(res.trustedFingerprint || '') + ')' +
       (res.keyInfoValid ? '' : '. The certificate in KeyInfo does not ' +
        'verify it, or there is none') :
       'the certificate in its own KeyInfo. That proves the document was ' +
       'not altered after signing, and nothing about who signed it.') +
      '</td></tr>';
  html += '</table>';
  log.debug("Leaving formatSigResult().");
  return html;
}

// What the reader asked to verify against: the IdP's published signing
// certificates (the default whenever there are any), or each signature's own
// KeyInfo certificate.
function trustSettings() {
  log.debug("Entering trustSettings().");
  var modeEl = el('saml_sig_trust');
  var certsEl = el('saml_trusted_certs');
  var mode = (modeEl && modeEl.value) || 'trusted';
  var certs = sm.splitCertificates(certsEl ? certsEl.value : '');
  log.debug("Leaving trustSettings(). mode=" + mode + ", " + certs.length +
            " trusted.");
  return { mode: mode, certs: certs };
}

// The trusted certificates the SAML request page left behind: every signing
// certificate in the IdP metadata it last loaded (samltools_saml_signer_certs,
// #425) and its Signer Certificate field, without duplicates. Read on load; a
// reader's edits to the field are used and never written back.
function prefillTrustedCerts() {
  log.debug("Entering prefillTrustedCerts().");
  var field = el('saml_trusted_certs');
  var trust = el('saml_sig_trust');
  if (!field || field.value) {
    log.debug("Leaving prefillTrustedCerts(). Nothing to fill.");
    return;
  }
  var certs = [];
  try {
    var listed = JSON.parse(localStorage.getItem(
        'samltools_saml_signer_certs') || '[]');
    if (Array.isArray(listed)) certs = certs.concat(listed);
    var one = localStorage.getItem('samltools_saml_signer_cert');
    if (one) certs.push(one);
  } catch (e) {
    log.debug("No stored signer certificates: " + e.message);
  }
  var unique = sm.splitCertificates(certs.join('\n\n'));
  field.value = unique.join('\n\n');
  if (trust && !unique.length) trust.value = 'keyinfo';
  log.debug("Leaving prefillTrustedCerts(). " + unique.length + " certs.");
}

// Verify one enveloped signature as trustSettings() says, never throwing: an
// exception becomes a result with an `error`, which formatSigResult() already
// renders.
function verifyEnveloped(xml) {
  log.debug("Entering verifyEnveloped().");
  try {
    var how = trustSettings();
    var res;
    if (how.mode === 'keyinfo') {
      res = xd.verifyXmlSignature(xml, wv.signatureOptions(xml));
    } else if (!how.certs.length) {
      res = { valid: false,
              error: 'no trusted certificate: load the IdP metadata on the ' +
                     'SAML request page, paste the IdP signing ' +
                     'certificate above, or choose KeyInfo.' };
    } else {
      res = xd.verifyXmlSignatureTrusted(xml, how.certs, function (pem) {
        return wv.signatureOptions(xml, pem || undefined);
      });
    }
    log.debug("Leaving verifyEnveloped().");
    return res;
  } catch (e) {
    log.debug("Leaving verifyEnveloped(). " + e.message);
    return { valid: false, error: e.message };
  }
}

// The message's own signature. verifyXmlSignature() checks the FIRST
// <ds:Signature> in document order. On a well-formed Response that is the
// message's (SAML 1.1 puts it first, SAML 2.0 right after <saml:Issuer>), but
// a document where an assertion's comes first would have the assertion's
// signature reported as the message's. So the reference it checked must be
// the one the message's own signature names, and that reference must name
// the message.
function verifyMessageSignature(msg, msgSig) {
  log.debug("Entering verifyMessageSignature().");
  var rootId = msg.getAttribute('ID') || msg.getAttribute('ResponseID') || '';
  var ref = msgSig.reference || '';
  if (ref !== '' && ref !== '#' + rootId) {
    log.debug("Leaving verifyMessageSignature(). Foreign reference.");
    return { valid: false,
             error: 'its Reference names ' + ref + ', not this ' +
                    msg.localName + '\'s own id (#' + rootId + '), so it ' +
                    'does not sign the message.' };
  }
  var res = verifyEnveloped(lastResponseXml);
  var checked = (res.references && res.references[0]) ?
      res.references[0].uri : ref;
  if (!res.error && checked !== ref) {
    log.debug("Leaving verifyMessageSignature(). Checked another signature.");
    return { valid: false,
             error: 'the first <ds:Signature> in the document is not the ' +
                    'message\'s own, so the message signature could not be ' +
                    'checked on its own.' };
  }
  log.debug("Leaving verifyMessageSignature().");
  return res;
}

function sigSection(title, covers, res) {
  log.debug("Entering sigSection().");
  log.debug("Leaving sigSection().");
  return '<h4 style="margin:8px 0 2px;">' + esc(title) + '</h4>' +
      '<div class="saml-note">' + esc(covers) + '</div>' +
      formatSigResult(res);
}

function verdictWord(res) {
  log.debug("Entering verdictWord().");
  if (res.untrustedSigner) {
    log.debug("Leaving verdictWord(). Untrusted signer.");
    return 'INVALID (signed by an untrusted key)';
  }
  if (res.error) {
    log.debug("Leaving verdictWord(). Cannot validate.");
    return 'cannot be validated';
  }
  log.debug("Leaving verdictWord().");
  return res.valid ? 'VALID' : 'INVALID';
}

// Validate EVERY enveloped signature the response carries, each on its own:
// the one on the <samlp:Response> and the one on the assertion. They protect
// different things. The message signature covers the Status, Recipient /
// Destination and InResponseTo, and is lost once the assertion is lifted out;
// the assertion signature travels with the assertion and says nothing about
// the Status. SAML 1.1 Browser/POST requires the first (#425), which is what
// Shibboleth sends, and checking only the second verified nothing there.
// Verifies against the trusted IdP certificates or each signature's KeyInfo,
// as trustSettings() says.
function validateSignatures() {
  log.debug("Entering validateSignatures().");
  var details = el('saml_sig_details');
  if (details) details.innerHTML = '';
  if (!lastResponseXml || lastResponseXml.indexOf('<') < 0) {
    setVal('saml_sig_status', 'No response available to validate.');
    log.debug("Leaving validateSignatures(). Nothing rendered.");
    return false;
  }
  var doc = new DOMParser().parseFromString(lastResponseXml,
      'application/xml');
  var msg = doc.documentElement;
  if (!msg || doc.getElementsByTagName('parsererror').length) {
    setVal('saml_sig_status', 'Cannot validate: the response is not ' +
           'well-formed XML.');
    log.debug("Leaving validateSignatures(). Malformed.");
    return false;
  }
  var html = '';
  var parts = [];
  var checked = 0;

  var msgSig = sm.messageSignature(msg);
  var msgName = msg.localName || 'message';
  if (msgSig) {
    var mres = verifyMessageSignature(msg, msgSig);
    checked++;
    parts.push(msgName + ' signature ' + verdictWord(mres));
    html += sigSection('<' + msgName + '> signature',
        'Covers the whole message, Status, Recipient / Destination and ' +
        'InResponseTo included. It is lost once the assertion is taken out ' +
        'of the message.', mres);
  } else {
    parts.push(msgName + ' not signed');
    html += '<h4 style="margin:8px 0 2px;">&lt;' + esc(msgName) +
        '&gt; signature</h4><div class="saml-note">The message carries no ' +
        '&lt;ds:Signature&gt; of its own.</div>';
  }

  var assertionEl = lastAssertionXml && lastAssertionXml.indexOf('<') >= 0 ?
      new DOMParser().parseFromString(lastAssertionXml, 'application/xml')
        .documentElement : null;
  if (assertionEl && sm.messageSignature(assertionEl)) {
    var ares = verifyEnveloped(lastAssertionXml);
    checked++;
    parts.push('assertion signature ' + verdictWord(ares));
    html += sigSection('Assertion signature',
        'Covers this assertion only. It travels with the assertion and ' +
        'says nothing about the message\'s Status.', ares);
  } else if (assertionEl) {
    parts.push('assertion not signed');
    html += '<h4 style="margin:8px 0 2px;">Assertion signature</h4>' +
        '<div class="saml-note">The assertion carries no ' +
        '&lt;ds:Signature&gt; of its own.' + (msgSig ? ' The message ' +
        'signature above covers it while it stays inside this message.' :
        '') + '</div>';
  }

  // What the profile requires, said as a finding rather than an error: an
  // unsigned Browser/POST Response is exactly what this page exists to show.
  var need = sm.requiredResponseSignature(lastResponseXml);
  var finding = '';
  if (need.rule === 'response' && !msgSig) {
    finding = ' NOT COMPLIANT: ' + need.profile + ' requires a signed ' +
        '<samlp:Response>.';
  }
  if (need.why) {
    html += '<p class="saml-note"><strong>Profile:</strong> ' +
        esc(need.why) + (finding ? ' <strong style="color:#b00;">This ' +
        'Response is not signed.</strong>' : '') + '</p>';
  }

  var how = trustSettings();
  var against = how.mode === 'keyinfo' ?
      ' Checked against KeyInfo: integrity only, the signer is not ' +
      'authenticated.' :
      ' Checked against ' + how.certs.length + ' trusted certificate(s).';
  if (!checked) {
    setVal('saml_sig_status', 'No signature was found on this response or ' +
           'its assertion.' + finding);
  } else {
    var line = parts.join('; ');
    setVal('saml_sig_status', line.charAt(0).toUpperCase() + line.slice(1) +
           '.' + finding + against);
  }
  if (details) details.innerHTML = html;
  log.debug("Leaving validateSignatures(). " + checked + " checked.");
  return false;
}

// Decrypt an <xenc:EncryptedData> / <saml:EncryptedAssertion> in the response
// with the recipient (SP) private key, then show + re-render the plaintext
// assertion. Reuses xmldsig.js decryptXml.
function decryptAssertion() {
  log.debug("Entering decryptAssertion().");
  if (!lastEncryptedXml) {
    setVal('saml_dec_status', 'No <xenc:EncryptedData> / ' +
           '<saml:EncryptedAssertion> found in this response.');
    log.debug("Leaving decryptAssertion().");
    return false;
  }
  var keyEl = el('saml_dec_key');
  var key = keyEl ? keyEl.value : '';
  if (!key.trim()) {
    setVal('saml_dec_status',
           'Paste the recipient (SP) private key to decrypt.');
    log.debug("Leaving decryptAssertion().");
    return false;
  }
  var plaintext;
  try {
    // An ML-KEM private key (RFC 9935, PKCS#8 or hex) decapsulates, in
    // iya-sts's wire form, when the SP's metadata named an ML-KEM
    // encryption certificate; any other key unwraps as before.
    var kemKey = pqKeys.kemDecryptionOptions(key, xdPqc.kemFor);
    plaintext = xd.decryptXml(lastEncryptedXml, kemKey
      ? { kem: kemKey.kem, kemPrivateKey: kemKey.kemPrivateKey }
      : { privateKeyPem: key });
  } catch (e) {
    setVal('saml_dec_status', 'Decryption failed: ' + e.message);
    log.debug("Leaving decryptAssertion().");
    return false;
  }
  lastAssertionXml = plaintext;
  setVal('saml_assertion_xml', formatXml(plaintext));
  try {
    var adoc = new DOMParser().parseFromString(plaintext, 'application/xml');
    var a = tags(adoc, 'Assertion')[0] || null;
    buildAttributesTable(a);
    saveSubjectForLogout(a);
    handSessionToSharedSignals(a);
  } catch (e) {
    log.error('decrypt render: ' + e.message);
  }
  setVal('saml_dec_status', 'Decrypted. The assertion is shown in the XML ' +
         'tab; use Validate Signature to verify it.');
  log.debug("Leaving decryptAssertion().");
  return false;
}

// ---------------------------------------------------------------------------
// The edge ACS's hand-off (static deployments — infra/edge/saml_landing.js).
//
// The value handed over is the SAMLResponse exactly as the IdP sent it: base64,
// and DEFLATE-compressed if it came over the Redirect binding.
// decodeSamlParam() already distinguishes the two — it is the decoder the
// ?SAMLResponse= path has always used — so nothing is decoded at the edge and
// there is one decoder here.
// ---------------------------------------------------------------------------
function handleEdgeHandoff(posted) {
  log.debug('Entering handleEdgeHandoff(). posted=' + posted);
  if (posted === 'blocked') {
    setStatus('The IdP\'s POST was captured at the edge, but this browser ' +
              'would not let that page store ' +
              'the response (sessionStorage is blocked), so it could not be ' +
                  'handed over. Capture the POST ' +
              'with the developer tools and paste the SAMLResponse below.');
    resolveHistoryUnreadable('the browser blocked the edge landing\'s ' +
                             'hand-off (sessionStorage).');
    log.debug("Leaving handleEdgeHandoff().");
    return;
  }
  var handoff = edge.takeHandoff({
    response: edge.SAML.responseKey,
    relayState: edge.SAML.relayStateKey
  });
  if (!handoff.ok) { log.error('handleEdgeHandoff: sessionStorage could ' +
      'not be read.'); }
  if (!handoff.response) {
    // Most often a reload: the response is deliberately read once and removed,
    // so say that rather than showing an empty page. Fall back to the cached
    // last response if there is one, exactly as the ?id= path does.
    if (!renderFromStorage()) {
      setStatus('The edge landing redirected here but no SAMLResponse was ' +
                'waiting in sessionStorage. ' +
                'A reload will do this — it is read once and removed. Sign ' +
                    'in again, or paste a ' +
                'response below.');
      resolveHistoryUnreadable('no SAMLResponse was waiting from the ' +
                               'edge landing.');
    }
    log.debug("Leaving handleEdgeHandoff().");
    return;
  }
  setStatus('Decoding SAMLResponse…');
  decodeSamlParam(handoff.response)
    .then(function (xml) { render(xml, true); })
    .catch(function (e) {
      log.error('decode edge SAMLResponse: ' + e.message);
      setStatus('Could not decode the SAMLResponse handed over by the edge ' +
                'landing: ' + e.message);
      resolveHistoryUnreadable('could not decode the IdP response: ' +
                               e.message);
    });
  log.debug('Leaving handleEdgeHandoff().');
}

window.onload = function () {
  log.debug("Entering onload().");
  renderOperationHistory();
  prefillTrustedCerts();
  // Prefill the decryption key from the SP private key stored by the SAML Test
  // Tools page (the IdP encrypts to the SP's certificate).
  try {
    var dk = el('saml_dec_key');
    var sk = window.localStorage &&
        localStorage.getItem('samltools_saml_sp_private_key');
    if (dk && !dk.value && sk) dk.value = sk;
    // The Test Tools page can be told not to keep the key pair in localStorage,
    // in which case there is nothing to prefill from and the standing
    // "Prefilled from…" wording would be a promise this page did not keep. Say
    // what is actually true, so an empty field reads as expected rather than
    // broken. This page never WRITES the key: whatever is pasted here stays in
    // the field.
    var note = el('saml_dec_key_note');
    if (note && dk && !dk.value) {
      note.textContent =
          'If the response carries an EncryptedAssertion (or a message-level ' +
        'EncryptedData), decrypt it in the browser with the recipient (SP) ' +
            'private key. Nothing was ' +
        'prefilled — either no key pair has been generated yet, or "Save ' +
            'this key pair in browser ' +
        'localStorage" is turned off on the SAML Test Tools page. Paste the private key below.';
    }
  } catch (e) {
    // No storage, or nothing stashed by the SAML Test Tools page: the field is
    // simply left for the user to paste into.
  }

  // The static deployments' edge ACS hands the response over in sessionStorage
  // rather than by id — it has no server-side stash to put it in.
  var posted = qp(edge.SAML.handoffParam);
  if (posted) {
    handleEdgeHandoff(posted);
    log.debug("Leaving onload().");
    return;
  }

  var id = qp('id');
  var direct = qp('SAMLResponse');
  if (id) {
    setStatus('Loading response…');
    fetch(appconfig.apiUrl + '/samlresponse?id=' + encodeURIComponent(id))
      .then(function (r) { if (!r.ok) { throw new Error('HTTP ' +
          r.status); } return r.json(); })
      .then(function (j) {
        // Stash expired/unknown — fall back to the last response we cached.
        if (!j || !j.responseXml) {
          if (!renderFromStorage()) {
            setStatus('No response found for that id (it may have expired).');
            resolveHistoryUnreadable('no response was captured for that id.');
          }
          return;
        }
        render(j.responseXml, true);
      })
      .catch(function (e) {
        log.error('fetch response: ' + e.message);
        if (!renderFromStorage()) {
          setStatus('Failed to load response: ' + e.message);
          resolveHistoryUnreadable('could not load the IdP response: ' +
                                   e.message);
        }
      });
  } else if (direct) {
    setStatus('Decoding SAMLResponse…');
    decodeSamlParam(direct)
      .then(function (xml) { render(xml, true); })
      .catch(function (e) {
        log.error('decode SAMLResponse: ' + e.message);
        setStatus('Could not decode SAMLResponse parameter: ' + e.message);
        resolveHistoryUnreadable('could not decode the SAMLResponse: ' +
                                 e.message);
      });
  } else {
    // No id/param (e.g. returned from the certificate-details page, which drops
    // the ?id=) — repopulate the fields from the last cached response.
    renderFromStorage('No response id in the URL. Start from the SAML Test ' +
                      'Tools page and click "Call IdP".');
  }
  log.debug("Leaving onload().");
};

module.exports = {
  showTab,
  viewSignerCert,
  copyField,
  validateSignatures,
  decryptAssertion,
  clearOperationHistory
};
