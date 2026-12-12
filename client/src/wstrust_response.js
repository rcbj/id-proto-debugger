// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: wstrust_response.js
//
// WS-Trust response debugger. The config page (wstrust_tools.js) sends the SOAP
// RequestSecurityToken to the STS, stashes the request + the STS reply (RSTR)
// in localStorage under 'wstrust_last_exchange', and navigates here. This page
// renders:
//   * Request (RST)  — the SOAP request that was sent, pretty-printed.
//   * Response (RSTR) — the full SOAP reply, pretty-printed.
//   * Fields          — the important WS-Trust fields (operation, RSTR action,
//                       token type, lifetime, key type, AppliesTo, and — for
//                       Validate/Cancel — the status / cancelled marker).
//   * Token           — the security token extracted from
//                       <wst:RequestedSecurityToken>, as XML and (for SAML/JWT)
//                       decoded details.

var appconfig = require(process.env.CONFIG_FILE);
var history = require("./wstrust_history");
var bunyan = require("bunyan");
var xd = require("./xmldsig");
var wv = require("./wss_verify");
var keyImport = require("./key_import");
var pqKeys = require("./pq_xml_keys");
var xdPqc = require("./xmldsig_pqc");
// The expected message protection, checked (wstrust_protection.js).
var wp = require("./wstrust_protection");
var log = bunyan.createLogger({ name: 'wstrust_response',
    level: appconfig.logLevel });
log.info("Log initialized. logLevel=" + log.level());

var EXCHANGE_KEY = "wstrust_last_exchange";

// Signer certificate (bare base64 DER) extracted from the issued token's
// <ds:Signature>; handed to the certificate-details page via localStorage when
// "View certificate details" is clicked.
var tokenSignerCertB64 = '';

// The issued token as originally serialized (NOT the pretty-printed textarea
// value) — used by the signature-validation option.
var lastTokenXml = '';

// The first <xenc:EncryptedData> in the response (an encrypted token /
// EncryptedAssertion, or a message/wrapper-level EncryptedData), serialized —
// used by the decrypt option.
var lastEncryptedXml = '';

// The response as it arrived and, after Decrypt, the same response with every
// EncryptedData that opened replaced by its plaintext (#639). The message
// signature is verified over both; which one holds is the protection order.
// Per page load, so two tabs never share them.
var lastResponseXml = '';
var lastDecryptedXml = '';
// The opened document Decrypt made, each restored element marked, and the
// request and expectations of this exchange: the Protection checks' input.
var lastDecryptedDoc = null;
var lastRequestXml = '';
var lastMeta = {};

// The browser storage keys the message-signature trust settings are kept
// under (#639). The trusted certificate is kept as its SHA-256 fingerprint,
// never as "trust whatever the response carries": ticking the box trusts
// THAT certificate, and a response signed by another is untrusted again.
var TRUST_MODE_KEY = 'wstrust_resp_trust_mode';
var TRUSTED_CERT_KEY = 'wstrust_resp_trusted_cert_sha256';
var CA_BUNDLE_KEY = 'wstrust_resp_ca_bundle';

// The signer certificate of the last message-signature reading, bare base64,
// and its SHA-256 — what "Trust this certificate" refers to.
var msgSignerB64 = '';
var msgSignerSha256 = '';

// A counter so an older asynchronous verification that finishes after a
// newer one cannot overwrite its result.
var verifyGeneration = 0;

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
  setVal('wst_resp_status', msg);
  log.debug("Leaving setStatus().");
}
function esc(s) {
  log.debug("Entering esc().");
  log.debug("Leaving esc().");
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g,
                '&lt;').replace(/>/g, '&gt;');
}
function tags(root, localName) {
  log.debug("Entering tags().");
  log.debug("Leaving tags().");
  return root.getElementsByTagNameNS('*', localName);
}

function formatXml(xml) {
  log.debug("Entering formatXml().");
  if (!xml) {
    log.debug("Leaving formatXml().");
    return '';
  }
  xml = xml.replace(/(>)(<)(\/*)/g, '$1\n$2$3');
  var pad = 0, out = '';
  xml.split('\n').forEach(function (node) {
    var indent = 0;
    if (/^<\/\w/.test(node)) { pad = Math.max(pad - 1, 0); }
    else if (/^<\w[^>]*[^\/]>.*$/.test(node) && !/<\/\w/.test(node)) { indent =
             1; }
    out += new Array(pad + 1).join('  ') + node + '\n';
    pad += indent;
  });
  log.debug("Leaving formatXml().");
  return out.trim();
}
function serialize(node) {
log.debug("Entering serialize().");
try {
  log.debug("Leaving serialize().");
  return new XMLSerializer().serializeToString(node);
} catch (e) {
  log.debug("Leaving serialize().");
  return '';
} }
function row(k, v) {
  log.debug("Entering row().");
  log.debug("Leaving row().");
  return '<tr><td class="saml-key">' + esc(k) + '</td><td>' + v + '</td></tr>';
}
function firstText(root, localName) {
  log.debug("Entering firstText().");
  var e = tags(root, localName)[0];
  log.debug("Leaving firstText().");
  return e ? (e.textContent || '').trim() : '';
}

// The security token carried in the response: the first element child of
// <wst:RequestedSecurityToken> (a SAML Assertion, a wsse:BinarySecurityToken,
// an EncryptedAssertion, etc.).
function extractToken(doc) {
  log.debug("Entering extractToken().");
  var holder = tags(doc, 'RequestedSecurityToken')[0];
  if (!holder) {
    log.debug("Leaving extractToken().");
    return null;
  }
  var c = holder.firstChild;
  while (c) { if (c.nodeType === 1) {
    log.debug("Leaving extractToken().");
    return c;
  } c = c.nextSibling; }
  log.debug("Leaving extractToken().");
  return null;
}

// base64url / base64 JWT segment decode.
function b64urlDecode(s) {
  log.debug("Entering b64urlDecode().");
  s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  try {
    log.debug("Leaving b64urlDecode().");
    return decodeURIComponent(escape(atob(s)));
  } catch (e) {
    try {
      log.debug("Leaving b64urlDecode().");
      return atob(s);
    } catch (e2) {
      // Not base64 either: there is nothing to show.
      log.debug("Leaving b64urlDecode().");
      return '';
    }
  }
  log.debug("Leaving b64urlDecode().");
}
function looksLikeJwt(s) {
  log.debug("Entering looksLikeJwt().");
  log.debug("Leaving looksLikeJwt().");
  return /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(String(s ||
      '').trim());
}

function buildFieldsTable(doc, meta) {
  log.debug("Entering buildFieldsTable().");
  var container = el('wst_fields_table');
  var root = doc.documentElement;
  if (!root) {
    container.innerHTML = '<em>No SOAP response to parse.</em>';
    log.debug("Leaving buildFieldsTable().");
    return;
  }

  var html = '<table class="saml-table">';
  html += row('Operation', esc(meta.operation || ''));
  html += row('SOAP Version', esc(meta.soapVersion || ''));
  html += row('HTTP Status', esc(String(meta.httpStatus == null ?
              '' : meta.httpStatus)));
  html += row('STS URL', esc(meta.stsUrl || ''));
  html += row('Sent At', esc(meta.sentAt || ''));

  var action = firstText(root, 'Action');
  if (action) html += row('Response wsa:Action', esc(action));

  // SOAP Fault?
  var fault = tags(root, 'Fault')[0];
  if (fault) {
    var reason = firstText(fault, 'Reason') || firstText(fault,
        'faultstring') || firstText(fault, 'Text');
    var code = firstText(fault, 'Value') || firstText(fault, 'faultcode');
    html += row('SOAP Fault', '<strong style="color:#b00;">' + esc(code ||
                'Fault') + '</strong>' + (reason ? '<br>' + esc(reason) : ''));
  }

  var tokenType = firstText(root, 'TokenType');
  if (tokenType) html += row('TokenType', esc(tokenType));

  var keyType = firstText(root, 'KeyType');
  if (keyType) html += row('KeyType', esc(keyType));

  var applies = tags(root, 'AppliesTo')[0];
  if (applies) html += row('AppliesTo', esc((firstText(applies, 'Address') ||
      (applies.textContent || '')).trim()));

  var lifetime = tags(root, 'Lifetime')[0];
  if (lifetime) {
    html += row('Lifetime Created', esc(firstText(lifetime, 'Created')));
    html += row('Lifetime Expires', esc(firstText(lifetime, 'Expires')));
  }

  // Validate → <wst:Status><wst:Code>.
  var statusEl = tags(root, 'Status')[0];
  if (statusEl) {
    var codeUri = firstText(statusEl, 'Code');
    var reasonTxt = firstText(statusEl, 'Reason');
    var valid = /\/status\/valid$/.test(codeUri);
    html += row('Validation Status',
      '<strong style="color:' + (valid ? '#2e7d32' : '#b00') + ';">' +
          esc(valid ? 'valid' : 'invalid') + '</strong>' +
      (codeUri ? ' <span style="color:#888;word-break:break-all;">' +
       esc(codeUri) + '</span>' : '') +
      (reasonTxt ? '<br>' + esc(reasonTxt) : ''));
  }

  // Cancel → <wst:RequestedTokenCancelled/>.
  if (tags(root, 'RequestedTokenCancelled')[0]) {
    html += row('Cancel Result',
        '<strong style="color:#2e7d32;">RequestedTokenCancelled</strong>');
  }

  html += '</table>';
  container.innerHTML = html;
  log.debug("Leaving buildFieldsTable().");
}

function buildTokenDetails(tokenEl) {
  log.debug("Entering buildTokenDetails().");
  var container = el('wst_token_details');
  if (!tokenEl) {
    container.innerHTML = '<em>No token in the response.</em>';
    log.debug("Leaving buildTokenDetails().");
    return;
  }

  var local = tokenEl.localName || '';

  // SAML assertion → subject / conditions / attributes.
  if (local === 'Assertion') {
    var html =
        '<table class="saml-table"><tr><th>Field</th><th>Value</th></tr>';
    html += row('Assertion ID', esc(tokenEl.getAttribute('ID') ||
                tokenEl.getAttribute('AssertionID') || ''));
    html += row('IssueInstant', esc(tokenEl.getAttribute('IssueInstant') ||
                ''));
    html += row('Issuer', esc(firstText(tokenEl, 'Issuer')));

    // Signer certificate from the assertion's <ds:Signature>
    // (KeyInfo/X509Data).
    tokenSignerCertB64 = '';
    var tokenSig = tags(tokenEl, 'Signature')[0];
    if (tokenSig) {
      var x509 = tags(tokenSig, 'X509Certificate')[0];
      if (x509) tokenSignerCertB64 = (x509.textContent || '').replace(/\s+/g,
          '');
    }
    var certCell;
    if (tokenSignerCertB64) {
      certCell = '<a href="/saml_cert.html?from=wstrust_response.html" ' +
          'onclick="return wstrust_response.viewSignerCert();">View ' +
          'certificate details &rarr;</a>' +
        '<div style="word-break:break-all; font-size:0.85em; ' +
            'margin-top:4px;">' +
        esc(tokenSignerCertB64.substring(0, 96)) +
            (tokenSignerCertB64.length > 96 ? '…' : '') + '</div>';
    } else {
      certCell = '<em>(not signed / no certificate)</em>';
    }
    html += row('Signer Certificate', certCell);

    var subj = tags(tokenEl, 'Subject')[0];
    if (subj) {
      var nameId = tags(subj, 'NameID')[0] || tags(subj, 'NameIdentifier')[0];
      if (nameId) html += row('Subject NameID', esc((nameId.textContent ||
          '').trim()));
      // SubjectConfirmation (Method + any SubjectConfirmationData attributes).
      var sc = tags(subj, 'SubjectConfirmation')[0];
      if (sc) {
        html += row('SubjectConfirmation Method',
                    esc(sc.getAttribute('Method') || ''));
        var scd = tags(sc, 'SubjectConfirmationData')[0];
        if (scd) {
          if (scd.getAttribute('Recipient')) html += row(
              'SubjectConfirmation Recipient', esc(scd.getAttribute(
              'Recipient')));
          if (scd.getAttribute('NotOnOrAfter')) html += row(
              'SubjectConfirmation NotOnOrAfter', esc(scd.getAttribute(
              'NotOnOrAfter')));
          if (scd.getAttribute('InResponseTo')) html += row(
              'SubjectConfirmation InResponseTo', esc(scd.getAttribute(
              'InResponseTo')));
        }
      }
    }
    var cond = tags(tokenEl, 'Conditions')[0];
    if (cond) {
      if (cond.getAttribute('NotBefore')) html += row('Conditions NotBefore',
          esc(cond.getAttribute('NotBefore')));
      if (cond.getAttribute('NotOnOrAfter')) html += row(
          'Conditions NotOnOrAfter', esc(cond.getAttribute('NotOnOrAfter')));
      // AudienceRestriction → one row per Audience.
      var auds = tags(cond, 'Audience');
      for (var ai =
          0; ai < auds.length; ai++) html += row('AudienceRestriction Audience',
          esc((auds[ai].textContent || '').trim()));
    }
    // AuthnStatement → AuthnContextClassRef (how the subject authenticated).
    var accr = tags(tokenEl, 'AuthnContextClassRef')[0];
    if (accr) html += row('AuthnContextClassRef', esc((accr.textContent ||
        '').trim()));

    var attrs = tags(tokenEl, 'Attribute');
    for (var i = 0; i < attrs.length; i++) {
      var a = attrs[i];
      var vals = tags(a, 'AttributeValue'), vs = [];
      for (var j = 0; j < vals.length; j++) vs.push(esc((vals[j].textContent ||
           '').trim()));
      html += row('Attribute: ' + esc(a.getAttribute('Name') ||
                  a.getAttribute('AttributeName') || ''), vs.join('<br>'));
    }
    html += '</table>';
    container.innerHTML = html;
    log.debug("Leaving buildTokenDetails().");
    return;
  }

  // JWT (often carried in a wsse:BinarySecurityToken text node, or a raw
  // string).
  var raw = (tokenEl.textContent || '').trim();
  if (looksLikeJwt(raw)) {
    var parts = raw.split('.');
    var hdr = b64urlDecode(parts[0]);
    var pl = b64urlDecode(parts[1]);
    var html2 =
        '<table class="saml-table"><tr><th>Segment</th><th>Decoded</th></tr>';
    html2 += row('Header', '<pre style="white-space:pre-wrap;margin:0;">' +
                 esc(prettyJson(hdr)) + '</pre>');
    html2 += row('Payload', '<pre style="white-space:pre-wrap;margin:0;">' +
                 esc(prettyJson(pl)) + '</pre>');
    html2 += '</table>';
    container.innerHTML = html2;
    log.debug("Leaving buildTokenDetails().");
    return;
  }

  container.innerHTML = '<em>Token type &lt;' + esc(local || '?') +
      '&gt; — see the Token XML tab.</em>';
  log.debug("Leaving buildTokenDetails().");
}

function prettyJson(s) {
  log.debug("Entering prettyJson().");
  try {
    log.debug("Leaving prettyJson().");
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch (e) {
    log.debug("Leaving prettyJson().");
    return s;
  }
}

// The document Decrypt is given. An element that still carries its
// EncryptedKey is enough. WS-Security 1.1 section 9 moves that key to
// wsse:Security and leaves a SecurityTokenReference on the EncryptedData,
// so the key is only in the whole response.
function decryptionInput(encEl, responseXml) {
  log.debug("Entering decryptionInput().");
  if (!encEl) {
    log.debug("Leaving decryptionInput(). None.");
    return '';
  }
  if (tags(encEl, 'EncryptedKey').length) {
    log.debug("Leaving decryptionInput(). The element carries its key.");
    return serialize(encEl);
  }
  log.debug("Leaving decryptionInput(). The key is in the message.");
  return responseXml || '';
}

function render(requestXml, responseXml, meta) {
  log.debug("Entering render().");
  meta = meta || {};
  lastResponseXml = responseXml || '';
  lastDecryptedXml = '';
  lastDecryptedDoc = null;
  lastRequestXml = requestXml || '';
  lastMeta = meta;
  setVal('wst_request_xml', formatXml(requestXml));
  setVal('wst_response_xml', formatXml(responseXml));

  var doc = new DOMParser().parseFromString(responseXml || '',
      'application/xml');
  if (!responseXml || doc.getElementsByTagName('parsererror').length) {
    el('wst_fields_table').innerHTML = '<em>Response is empty or not well-formed XML — see the Response tab.</em>';
    el('wst_token_details').innerHTML = '<em>No token.</em>';
    setVal('wst_token_xml', responseXml ?
           '(response is not well-formed XML)' : '(no response)');
    setStatus('Response received (' + (meta.httpStatus == null ?
              '?' : meta.httpStatus) + ') — could not parse as XML.');
    log.debug("Leaving render().");
    return;
  }

  buildFieldsTable(doc, meta);

  // Detect an encrypted token for the decrypt option. Prefer the
  // <saml:EncryptedAssertion> wrapper (it also carries any sibling
  // EncryptedKey), else the bare EncryptedData. A key that lives in the
  // security header is only in the whole response.
  var encEl = tags(doc, 'EncryptedAssertion')[0] || tags(doc,
      'EncryptedData')[0];
  lastEncryptedXml = decryptionInput(encEl, responseXml);
  if (encEl) setVal('wst_dec_status', 'Response contains encrypted content — ' +
      'paste/confirm the requestor key and click Decrypt.');

  var tokenEl = extractToken(doc);
  if (tokenEl) {
    // Keep the ORIGINAL serialized token (not the pretty-printed textarea
    // value, whose added whitespace would break canonicalization) for signature
    // checks.
    lastTokenXml = serialize(tokenEl);
    setVal('wst_token_xml', formatXml(lastTokenXml));
    buildTokenDetails(tokenEl);
  } else {
    lastTokenXml = '';
    // Validate/Cancel responses carry no token — say so plainly.
    var op = meta.operation || '';
    var note = (op === 'validate' || op === 'cancel')
      ? '(' + op + ' responses carry no security token — see the Fields tab for the result.)'
      : '(no <wst:RequestedSecurityToken> in the response — see the Response tab.)';
    setVal('wst_token_xml', note);
    el('wst_token_details').innerHTML = '<em>' + esc(note) + '</em>';
  }

  setStatus((meta.operation || 'WS-Trust') + ' response loaded (HTTP ' +
            (meta.httpStatus == null ? '?' : meta.httpStatus) + ').');
  verifyMessage();
  log.debug("Leaving render().");
}

function copyField(id) {
  log.debug("Entering copyField().");
  var e = el(id);
  if (!e) {
    log.debug("Leaving copyField().");
    return false;
  }
  // The token box is indented for reading. That indent is not what was
  // signed. Copy the assertion as the service issued it.
  var text = (id === 'wst_token_xml' && lastTokenXml &&
      lastTokenXml.indexOf('<') >= 0) ? lastTokenXml : (e.value || '');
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

// Open the certificate-details page for the issued token's signer certificate.
// The cert (bare base64 DER) is handed over via localStorage ('saml_cert_view')
// and shown in a new tab — same mechanism the SAML pages use.
function viewSignerCert() {
  log.debug("Entering viewSignerCert().");
  if (!tokenSignerCertB64) {
    log.debug("Leaving viewSignerCert().");
    return false;
  }
  try {
    if (window.localStorage) localStorage.setItem('saml_cert_view',
        tokenSignerCertB64);
  } catch (e) {
    // No storage available in this context.
  }
  window.open('/saml_cert.html?from=wstrust_response.html', '_blank');
  log.debug("Leaving viewSignerCert().");
  return false;
}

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

// Render a signature-verification result (from xd.verifyXmlSignature) as a
// table.
function formatSigResult(res) {
  log.debug("Entering formatSigResult().");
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
  html += '</table>';
  log.debug("Leaving formatSigResult().");
  return html;
}

// Validate the enveloped XML digital signature on the issued token (a SAML
// assertion), using the certificate embedded in the signature's KeyInfo.
function validateTokenSignature() {
  log.debug("Entering validateTokenSignature().");
  var details = el('wst_sig_details');
  if (!lastTokenXml || lastTokenXml.indexOf('<') < 0) {
    setVal('wst_sig_status', 'No XML token available to validate.');
    if (details) details.innerHTML = '';
    log.debug("Leaving validateTokenSignature().");
    return false;
  }
  var res;
  try {
    res = xd.verifyXmlSignature(lastTokenXml,
                                wv.signatureOptions(lastTokenXml));
  } catch (e) {
    setVal('wst_sig_status', 'Validation error: ' + e.message);
    log.debug("Leaving validateTokenSignature().");
    return false;
  }
  setVal('wst_sig_status', res.error ? ('Cannot validate: ' +
         res.error) : (res.valid ?
         'Token signature VALID.' : 'Token signature INVALID.'));
  if (details) details.innerHTML = formatSigResult(res);
  log.debug("Leaving validateTokenSignature().");
  return false;
}

// The private key in the Decryption Key field, in whatever form it was
// pasted (PKCS#8, PKCS#1, SEC1, encrypted with the password field, bare
// base64 DER), as an unencrypted PKCS#8 PEM for xmldsig.js (#639).
function decryptionKeyPem() {
  log.debug("Entering decryptionKeyPem().");
  var keyEl = el('wst_dec_key');
  var pwEl = el('wst_dec_key_password');
  var text = keyEl ? keyEl.value : '';
  if (!text.trim()) {
    log.debug("Leaving decryptionKeyPem(). Empty.");
    throw new Error('Paste the requestor private key (or import a PKCS#12) ' +
                    'to decrypt.');
  }
  // AN ML-KEM KEY (RFC 9935; PKCS#8, or hex of the expanded key): iya-sts
  // encrypts to the application's wstrustEncryptionCertificate, which may
  // hold one, and an ML-KEM EncryptedKey is decapsulated, not unwrapped.
  var password = pwEl ? pwEl.value : '';
  var kem = pqKeys.kemDecryptionOptions(text, xdPqc.kemFor, password);
  if (kem) {
    log.debug("Leaving decryptionKeyPem(). " + kem.alg);
    return { options: { kem: kem.kem, kemPrivateKey: kem.kemPrivateKey },
             description: kem.alg };
  }
  var read = keyImport.readPrivateKey(text, password);
  // An RSA key unwraps (key transport) and an EC key agrees (ECDH-ES, what
  // iya-sts encrypts to an EC requester certificate with); a signature-only
  // key opens nothing, and saying so beats a failure inside the unwrap.
  if (read.key.type !== 'rsa' && read.key.type !== 'ec') {
    log.debug("Leaving decryptionKeyPem(). Not a decryption key.");
    throw new Error('The ' + read.description + ' key cannot decrypt: a ' +
        'response is opened with an RSA key (key transport), an EC key ' +
        '(ECDH-ES) or an ML-KEM key. An application\'s ' +
        'wstrustEncryptionCertificate names the key it was encrypted to.');
  }
  log.debug("Leaving decryptionKeyPem(). " + read.description);
  read.options = { privateKeyPem: read.pem };
  return read;
}

// Read a private key file (PEM or DER: PKCS#8, encrypted PKCS#8, PKCS#1,
// SEC1, an ML-KEM PKCS#8 in any of its forms) into the Decryption Key field,
// in the browser. A PKCS#12 goes through Import PKCS#12.
function loadDecryptionKeyFile(input) {
  log.debug("Entering loadDecryptionKeyFile().");
  var file = input && input.files && input.files[0];
  if (!file) {
    log.debug("Leaving loadDecryptionKeyFile(). No file.");
    return false;
  }
  var reader = new FileReader();
  reader.onload = function () {
    var bytes = new Uint8Array(reader.result);
    var text = new TextDecoder().decode(bytes);
    if (/-----BEGIN /.test(text)) {
      setVal('wst_dec_key', text.trim());
    } else {
      // A DER key: kept as bare base64, which every reader here accepts.
      setVal('wst_dec_key', xd.forge.util.encode64(
          xd.forge.util.binary.raw.encode(bytes)));
    }
    var pwEl = el('wst_dec_key_password');
    setVal('wst_dec_status', 'Loaded ' +
           keyImport.describePrivateKey(el('wst_dec_key').value,
                                        pwEl ? pwEl.value : '') +
           ' from ' + file.name + '.');
  };
  reader.readAsArrayBuffer(file);
  log.debug("Leaving loadDecryptionKeyFile().");
  return false;
}

// The token after decryption: what <wst:RequestedSecurityToken> holds in the
// decrypted message. An EncryptedAssertion that opened holds its Assertion,
// and the Assertion is the token.
function tokenOf(doc) {
  log.debug("Entering tokenOf().");
  var token = extractToken(doc);
  if (token && token.localName === 'EncryptedAssertion') {
    var inner = tags(token, 'Assertion')[0];
    if (inner) {
      token = inner;
    }
  }
  log.debug("Leaving tokenOf().");
  return token;
}

// Decrypt every EncryptedData in the response with the requestor private
// key (#639): the Body's, an encrypted header's (an encrypted signature
// included), an EncryptedAssertion's. The decrypted message is shown on the
// Exchange pane's Decrypted Response tab; Token XML and Token Details show
// the ISSUED TOKEN only, as serialized in the decrypted message, so Validate
// Signature checks the assertion's own signature over its original bytes;
// and the message signature is verified again over the decrypted message.
function decryptToken() {
  log.debug("Entering decryptToken().");
  if (!lastResponseXml || lastResponseXml.indexOf('EncryptedData') < 0) {
    setVal('wst_dec_status', 'No <xenc:EncryptedData> found in this response.');
    log.debug("Leaving decryptToken(). Nothing encrypted.");
    return false;
  }
  var key;
  try {
    key = decryptionKeyPem();
  } catch (e) {
    log.debug("Caught in decryptToken(): " + e.message);
    setVal('wst_dec_status', e.message);
    log.debug("Leaving decryptToken(). No key.");
    return false;
  }
  var result;
  try {
    result = wv.decryptMessage(lastResponseXml, key.options);
  } catch (e) {
    log.debug("Caught in decryptToken(): " + e.message);
    setVal('wst_dec_status', 'Decryption failed: ' + e.message);
    log.debug("Leaving decryptToken(). Failed.");
    return false;
  }
  if (!result.opened.length) {
    setVal('wst_dec_status', 'Decryption failed: ' +
           (result.errors.join(' ') || 'nothing opened.'));
    log.debug("Leaving decryptToken(). Nothing opened.");
    return false;
  }
  lastDecryptedXml = result.xml;
  lastDecryptedDoc = result.doc || null;
  setVal('wst_response_dec_xml', formatXml(lastDecryptedXml));
  var decTab = el('tab_resp_dec_btn');
  if (decTab) {
    decTab.style.display = '';
  }
  var doc = new DOMParser().parseFromString(lastDecryptedXml,
                                            'application/xml');
  var token = tokenOf(doc);
  if (token) {
    lastTokenXml = serialize(token);
    setVal('wst_token_xml', formatXml(lastTokenXml));
    buildTokenDetails(token);
  } else {
    lastTokenXml = '';
    setVal('wst_token_xml', '(the decrypted response has no ' +
           '<wst:RequestedSecurityToken> — see the Decrypted Response tab.)');
    el('wst_token_details').innerHTML = '<em>No token.</em>';
  }
  var where = result.opened.map(function (o) {
    return (o.id ? '#' + o.id : 'EncryptedData') + ' (' + o.where + ', ' +
        (o.element || o.type) + ')';
  }).join(', ');
  setVal('wst_dec_status', 'Decrypted ' + result.opened.length + ': ' +
         where + ' with the ' + key.description + ' key.' +
         (result.errors.length ? ' Not opened: ' + result.errors.join(' ')
                               : '') +
         (token ? ' Token XML now shows the issued token only.' : ''));
  verifyMessage();
  log.debug("Leaving decryptToken().");
  return false;
}

// Import a PKCS#12 into the Decryption Key field, in the browser.
function importDecryptionP12() {
  log.debug("Entering importDecryptionP12().");
  var input = el('wst_dec_p12');
  var file = input && input.files && input.files[0];
  if (!file) {
    setVal('wst_dec_status', 'Choose a .p12 / .pfx file first.');
    log.debug("Leaving importDecryptionP12(). No file.");
    return false;
  }
  var reader = new FileReader();
  reader.onload = function () {
    try {
      var p12 = keyImport.readPkcs12(new Uint8Array(reader.result),
                                     (el('wst_dec_p12_password') || {}).value);
      setVal('wst_dec_key', p12.privateKeyPem);
      setVal('wst_dec_key_password', '');
      setVal('wst_dec_status', 'Imported the ' + p12.description + ' key' +
             (p12.friendlyName ? ' "' + p12.friendlyName + '"' : '') +
             (p12.certPem ? ' and its certificate' : '') +
             ' from ' + file.name + '.' +
             (p12.notes.length ? ' ' + p12.notes.join(' ') : ''));
    } catch (e) {
      log.debug("Caught in importDecryptionP12(): " + e.message);
      setVal('wst_dec_status', 'PKCS#12 import failed: ' + e.message);
    }
  };
  reader.readAsArrayBuffer(file);
  log.debug("Leaving importDecryptionP12().");
  return false;
}

// ---------------------------------------------------------------------------
// The WS-Security message signature, and trust in its signer (#639)
// ---------------------------------------------------------------------------

function storageGet(key) {
  log.debug("Entering storageGet(). " + key);
  try {
    var v = window.localStorage ? localStorage.getItem(key) : null;
    log.debug("Leaving storageGet().");
    return v;
  } catch (e) {
    log.debug("Caught in storageGet(): " + e.message);
    return null;
  }
}

function storageSet(key, value) {
  log.debug("Entering storageSet(). " + key);
  try {
    if (window.localStorage) {
      if (value === null || value === '') {
        localStorage.removeItem(key);
      } else {
        localStorage.setItem(key, value);
      }
    }
  } catch (e) {
    log.debug("Caught in storageSet(): " + e.message);
  }
  log.debug("Leaving storageSet().");
}

function caPemsFromField() {
  log.debug("Entering caPemsFromField().");
  var text = (el('wst_ca_bundle') || {}).value || '';
  var pems = text.trim() ? keyImport.readCertificates(text) : [];
  log.debug("Leaving caPemsFromField(). " + pems.length);
  return pems;
}

// Show the controls of the chosen trust mode, and keep the settings.
function showTrustMode() {
  log.debug("Entering showTrustMode().");
  var mode = (el('wst_trust_mode') || {}).value || 'response';
  var r = el('wst_trust_response_row');
  var c = el('wst_trust_ca_row');
  if (r) {
    r.style.display = mode === 'ca' ? 'none' : '';
  }
  if (c) {
    c.style.display = mode === 'ca' ? '' : 'none';
  }
  log.debug("Leaving showTrustMode().");
}

// A trust control changed: keep it, and verify again.
function trustSettingsChanged() {
  log.debug("Entering trustSettingsChanged().");
  showTrustMode();
  storageSet(TRUST_MODE_KEY, (el('wst_trust_mode') || {}).value || '');
  storageSet(CA_BUNDLE_KEY, (el('wst_ca_bundle') || {}).value || '');
  var box = el('wst_trust_response_cert');
  if (box && msgSignerSha256) {
    if (box.checked) {
      storageSet(TRUSTED_CERT_KEY, msgSignerSha256);
    } else if (storageGet(TRUSTED_CERT_KEY) === msgSignerSha256) {
      storageSet(TRUSTED_CERT_KEY, '');
    }
  }
  verifyMessage();
  log.debug("Leaving trustSettingsChanged().");
  return true;
}

// Read CA certificate files (PEM, PEM bundle or DER) into the bundle field,
// appended to what is there.
function loadCaFiles(input) {
  log.debug("Entering loadCaFiles().");
  var files = input && input.files ? Array.prototype.slice.call(input.files)
    : [];
  var area = el('wst_ca_bundle');
  files.forEach(function (file) {
    var reader = new FileReader();
    reader.onload = function () {
      try {
        var pems = keyImport.readCertificates(new Uint8Array(reader.result));
        if (!pems.length) {
          setVal('wst_msg_sig_status', file.name + ' holds no certificate.');
          return;
        }
        area.value = (area.value.trim() ? area.value.trim() + '\n' : '') +
            pems.join('');
        trustSettingsChanged();
      } catch (e) {
        log.debug("Caught in loadCaFiles(): " + e.message);
        setVal('wst_msg_sig_status', file.name + ': ' + e.message);
      }
    };
    reader.readAsArrayBuffer(file);
  });
  log.debug("Leaving loadCaFiles().");
  return false;
}

function verdictSpan(ok, yes, no) {
  log.debug("Entering verdictSpan().");
  log.debug("Leaving verdictSpan().");
  return '<strong style="color:' + (ok ? '#2e7d32' : '#b00') + ';">' +
      esc(ok ? yes : no) + '</strong>';
}

// The result table: the verdict, each reference, the algorithms, the signer
// certificate, the Timestamp and the trust verdict.
function formatMessageResult(outcome, signer, trust) {
  log.debug("Entering formatMessageResult().");
  var r = outcome.chosen;
  var html = '<table class="saml-table">';
  if (!r.present) {
    html += row('Message signature', '<strong style="color:#b00;">' +
                'NOT VERIFIED</strong>');
    html += row('Why', esc(outcome.note || r.error || ''));
    if (r.timestamp) {
      html += row('Timestamp', esc(r.timestamp.created + ' → ' +
                  r.timestamp.expires + ' (' + r.timestamp.reason + ')'));
    }
    html += '</table>';
    log.debug("Leaving formatMessageResult(). Not present.");
    return html;
  }
  html += row('Signature', verdictSpan(r.valid, 'VALID', 'INVALID'));
  html += row('Trust', verdictSpan(trust && trust.trusted,
              'TRUSTED', 'UNTRUSTED') + ' — ' + esc(trust
                ? trust.reason.replace(/^(UN)?TRUSTED[A-Z ]*:\s*/, '')
                : ''));
  if (outcome.order) {
    html += row('Protection order', esc(outcome.order) + ' — ' +
                esc(outcome.note));
  } else if (outcome.note) {
    html += row('Note', esc(outcome.note));
  }
  html += row('SignatureValue', r.signatureValid ? 'verified'
    : 'FAILED' + (r.signatureError ? ': ' + esc(r.signatureError) : ''));
  (r.references || []).forEach(function (ref) {
    html += row('Reference ' + ref.uri, verdictSpan(ref.ok,
                'digest valid', 'DIGEST INVALID') + ' — ' + esc(ref.target) +
                (ref.reason && !ref.ok ? ' (' + esc(ref.reason) + ')' : '') +
                '<br><small>' + esc(ref.digestMethod) + '</small>');
  });
  html += row('Signature Method', esc(r.signatureMethod || ''));
  html += row('Canonicalization', esc(r.canonicalization || ''));
  html += row('Key reference', esc((r.keyReference || {}).detail ||
              (r.keyReference || {}).kind || ''));
  if (signer) {
    html += row('Signer subject', esc(signer.subject) +
                ' <a href="#" onclick="return wstrust_response.' +
                'viewMessageSignerCert();">View certificate</a>');
    html += row('Signer issuer', esc(signer.issuer));
    html += row('Signer validity', esc(signer.notBefore + ' → ' +
                signer.notAfter) + ' — ' + verdictSpan(signer.current,
                signer.validity, signer.validity));
    html += row('Signer key', esc(signer.publicKey || ''));
    html += row('Signer SHA-256', '<small>' + esc(signer.sha256 || '') +
                '</small>');
  }
  if (r.timestamp) {
    html += row('Timestamp', esc('Created ' + r.timestamp.created +
                ', Expires ' + r.timestamp.expires) + ' — ' +
                verdictSpan(r.timestamp.current, r.timestamp.reason,
                            r.timestamp.reason) +
                (r.timestampSigned ? ' (signed)' : ' (NOT signed)'));
  } else {
    html += row('Timestamp', 'none in the security header');
  }
  if (!r.bodyReferenced) {
    html += row('Body', '<strong style="color:#b00;">NOT SIGNED</strong> — ' +
                'no reference names the envelope\'s Body.');
  }
  (r.warnings || []).forEach(function (w) {
    html += row('Warning', esc(w));
  });
  (trust && trust.lines || []).forEach(function (line, i) {
    html += row(i ? '' : 'Trust path', esc(line));
  });
  html += '</table>';
  log.debug("Leaving formatMessageResult().");
  return html;
}

// THE PROTECTION CHECKS: what the WS-Trust Test Tools page said the answer
// should carry (its Response Protection settings, snapshotted with the
// exchange), held to the answer — per expression signed and encrypted, the
// order, the algorithms, the recipient. Every row is a report: nothing here
// stops decryption or display.
function renderProtectionChecks(outcome) {
  log.debug("Entering renderProtectionChecks().");
  var holder = el('wst_protection_checks');
  if (!holder) {
    log.debug("Leaving renderProtectionChecks(). No section.");
    return;
  }
  var parse = function (xml) {
    if (!xml) {
      return null;
    }
    var d = new DOMParser().parseFromString(xml, 'application/xml');
    return d.getElementsByTagName('parsererror').length ? null : d;
  };
  try {
    var rows = wp.protectionReport({
      receivedDoc: parse(lastResponseXml),
      decryptedDoc: lastDecryptedDoc,
      requestDoc: parse(lastRequestXml),
      outcome: outcome,
      expect: lastMeta.protection || {}
    }, wv.thumbprintB64);
    // reportHtml() escapes every value it draws.
    holder.innerHTML = wp.reportHtml(rows);
  } catch (e) {
    log.debug("Caught in renderProtectionChecks(): " + e.message);
    holder.textContent = 'The protection checks could not be made: ' +
      e.message;
  }
  log.debug("Leaving renderProtectionChecks().");
}

// Verify the message signature over the response as it arrived and, after
// Decrypt, over the decrypted response; then decide trust in the signer.
function verifyMessage() {
  log.debug("Entering verifyMessage().");
  var generation = ++verifyGeneration;
  var details = el('wst_msg_sig_details');
  if (!lastResponseXml) {
    setVal('wst_msg_sig_status', 'No response to verify.');
    log.debug("Leaving verifyMessage(). No response.");
    return false;
  }
  var caPems = [];
  var mode = (el('wst_trust_mode') || {}).value || 'response';
  try {
    caPems = caPemsFromField();
  } catch (e) {
    log.debug("Caught in verifyMessage(): " + e.message);
    setVal('wst_msg_sig_status', 'The CA trust chain could not be read: ' +
           e.message);
  }
  var candidates = caPems.map(function (pem) {
    return pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  });
  var outcome;
  try {
    outcome = wv.verifyResponse(lastResponseXml, lastDecryptedXml,
                                { candidates: candidates });
  } catch (e) {
    log.debug("Caught in verifyMessage(): " + e.message);
    setVal('wst_msg_sig_status', 'Verification error: ' + e.message);
    log.debug("Leaving verifyMessage(). Error.");
    return false;
  }
  renderProtectionChecks(outcome);
  var r = outcome.chosen;
  msgSignerB64 = r.signerCertB64 || '';
  msgSignerSha256 = msgSignerB64 ? wv.certSha256(msgSignerB64) : '';
  var box = el('wst_trust_response_cert');
  var pinned = storageGet(TRUSTED_CERT_KEY) || '';
  if (box) {
    box.checked = !!msgSignerSha256 && pinned === msgSignerSha256;
    box.disabled = !msgSignerSha256;
  }
  var fp = el('wst_trust_response_fp');
  if (fp) {
    fp.textContent = msgSignerSha256
      ? '(SHA-256 ' + msgSignerSha256.substring(0, 23) + '…)' : '';
  }
  var signerP = msgSignerB64 ? wv.describeSigner(msgSignerB64)
    : Promise.resolve(null);
  var trustP = wv.evaluateTrust(msgSignerB64, {
    mode: mode, trustResponseCert: !!(box && box.checked), caPems: caPems
  });
  Promise.all([signerP, trustP]).then(function (both) {
    if (generation !== verifyGeneration) {
      return;
    }
    var trust = both[1];
    if (details) {
      details.innerHTML = formatMessageResult(outcome, both[0], trust);
    }
    // An encrypted response not yet decrypted is not a failure yet: a
    // sign-then-encrypt signature cannot hold until the plaintext is back.
    var pending = !r.valid && !lastDecryptedXml &&
        lastResponseXml.indexOf('EncryptedData') >= 0;
    setVal('wst_msg_sig_status', !r.present
      ? 'Message signature not verified: ' + (outcome.note || r.error)
      : pending
        ? 'Message signature does not hold over the message as received; ' +
          'the response is encrypted — Decrypt below to verify it over the ' +
          'decrypted message (sign-then-encrypt).'
        : 'Message signature ' + (r.valid ? 'VALID' : 'INVALID') +
          (outcome.order ? ' (' + outcome.order + ')' : '') + ', signer ' +
          (trust.trusted ? 'TRUSTED' : 'UNTRUSTED') + '.');
  }, function (err) {
    log.debug("Caught in verifyMessage(): " + ((err && err.message) || err));
    if (generation === verifyGeneration) {
      setVal('wst_msg_sig_status', 'Could not read the signer certificate: ' +
             ((err && err.message) || err));
    }
  });
  log.debug("Leaving verifyMessage().");
  return false;
}

// Open the certificate-details page for the message signer's certificate.
function viewMessageSignerCert() {
  log.debug("Entering viewMessageSignerCert().");
  if (!msgSignerB64) {
    log.debug("Leaving viewMessageSignerCert(). None.");
    return false;
  }
  storageSet('saml_cert_view', msgSignerB64);
  window.open('/saml_cert.html?from=wstrust_response.html', '_blank');
  log.debug("Leaving viewMessageSignerCert().");
  return false;
}

// The trust settings as they were left.
function restoreTrustSettings() {
  log.debug("Entering restoreTrustSettings().");
  var mode = storageGet(TRUST_MODE_KEY);
  if (mode && el('wst_trust_mode')) {
    el('wst_trust_mode').value = mode === 'ca' ? 'ca' : 'response';
  }
  var bundle = storageGet(CA_BUNDLE_KEY);
  if (bundle && el('wst_ca_bundle')) {
    el('wst_ca_bundle').value = bundle;
  }
  showTrustMode();
  log.debug("Leaving restoreTrustSettings().");
}


// ---------------------------------------------------------------------------
// Operations History (shared with wstrust_tools.html): the tools page can only
// record that a request was dispatched — whether the STS issued a token or
// refused is known here. Close out the pending entry from the response.
//
// meta.historyId names the exact entry this exchange answers; it is cleared
// from the stored exchange once resolved, so redisplaying this page later
// cannot pin an old answer on a newer pending call.
// ---------------------------------------------------------------------------
function resolveHistory(doc, meta, parseError) {
  log.debug("Entering resolveHistory().");
  if (!meta || !meta.historyId) {
    log.debug("Leaving resolveHistory().");
    return;
  }
  var result = history.SUCCESS;
  var detail = '';
  var status = (meta.httpStatus == null) ? '?' : meta.httpStatus;

  if (parseError || !doc) {
    result = history.FAILURE;
    detail = 'HTTP ' + status + ' — the response could not be parsed as XML';
  } else {
    var fault = tags(doc, 'Fault')[0];
    if (fault) {
      var code = firstText(fault, 'Value') || firstText(fault, 'faultcode');
      var reason = firstText(fault, 'Reason') || firstText(fault,
          'faultstring') || firstText(fault, 'Text');
      result = history.FAILURE;
      detail = 'SOAP Fault' + (code ? ' ' + code : '') + (reason ? ' — ' +
          reason : '');
    } else if (typeof status === 'number' && status >= 400) {
      result = history.FAILURE;
      detail = 'HTTP ' + status;
    } else {
      // Issue/Renew must carry a token; Validate/Cancel answer with a status.
      var token = tags(doc, 'RequestedSecurityToken')[0];
      var statusEl = tags(doc, 'Status')[0];
      // A body encrypted at the message level (WS-SecurityPolicy, the
      // STS encrypting its response to the requestor) hides the RSTR,
      // and so its token or status, until Decrypt opens it. That is an
      // answer, not a failure: it was logged "no RequestedSecurityToken
      // and no Status" for a response that decrypted to a token.
      var body = tags(doc, 'Body')[0];
      var encryptedBody = !token && !statusEl && body &&
          tags(body, 'EncryptedData').length > 0;
      if (token) detail = 'HTTP ' + status + ' — token issued';
      else if (encryptedBody) detail = 'HTTP ' + status +
               ' — encrypted response (Decrypt shows the token or status)';
      else if (statusEl) detail = 'HTTP ' + status + ' — ' +
               (firstText(statusEl, 'Code') ||
               'status returned').split('/').pop();
      else {
        result = history.FAILURE;
        detail = 'HTTP ' + status +
            ' — no RequestedSecurityToken and no Status in the RSTR';
      }
    }
  }
  history.update(meta.historyId, result, detail);
  renderOperationHistory();

  // One answer resolves one call: forget the id so a later visit to this page
  // (which redisplays the same stored exchange) cannot resolve anything else.
  try {
    if (window.localStorage) {
      var raw = localStorage.getItem(EXCHANGE_KEY);
      if (raw) {
        var ex = JSON.parse(raw);
        if (ex && ex.meta) { ex.meta.historyId =
            null; localStorage.setItem(EXCHANGE_KEY, JSON.stringify(ex)); }
      }
    }
  } catch (e) {
    // leave it; update() is idempotent for an already-resolved id
  }
  log.debug("Leaving resolveHistory().");
}

function renderOperationHistory() {
  log.debug("Entering renderOperationHistory().");
  history.render(el('wst_operation_history'));
  log.debug("Leaving renderOperationHistory().");
}

function clearOperationHistory() {
  log.debug("Entering clearOperationHistory().");
  history.clear();
  renderOperationHistory();
  log.debug("Leaving clearOperationHistory().");
  return false;
}

window.onload = function () {
  log.debug("Entering onload().");
  renderOperationHistory();
  restoreTrustSettings();
  // Prefill the decryption key from the requestor private key stored by the
  // WS-Trust Test Tools page (the STS encrypts to the requestor's certificate).
  try {
    var dk = el('wst_dec_key');
    var sk = window.localStorage &&
        localStorage.getItem('wstrust_wst_sp_private_key');
    if (dk && !dk.value && sk) dk.value = sk;
    // The Test Tools page can be told not to keep the key pair in localStorage,
    // in which case there is nothing to prefill from and the standing
    // "Prefilled from…" wording would be a promise this page did not keep. Say
    // what is actually true, so an empty field reads as expected rather than
    // broken. This page never WRITES the key: whatever is pasted here stays in
    // the field.
    var note = el('wst_dec_key_note');
    if (note && dk && !dk.value) {
      note.textContent = 'If the STS returns an encrypted token, decrypt it ' +
          'in the browser with the ' +
        'requestor private key. Nothing was prefilled — either no key pair ' +
            'has been generated yet, ' +
        'or "Save this key pair in browser localStorage" is turned off on ' +
            'the WS-Trust Test Tools ' +
        'page. Paste the private key below.';
    }
  } catch (e) {
    // No storage, or nothing stashed by the WS-Trust Test Tools page: the field
    // is simply left for the user to paste into.
  }

  var saved = null;
  try {
    saved = window.localStorage && localStorage.getItem(EXCHANGE_KEY);
  } catch (e) {
    saved = null;
  }
  if (!saved) {
    setStatus('No WS-Trust exchange found. Start from the WS-Trust Test ' +
              'Tools page and click "Send Request".');
    log.debug("Leaving onload().");
    return;
  }
  try {
    var ex = JSON.parse(saved);
    var meta = ex.meta || {};
    render(ex.requestXml || '', ex.responseXml || '', meta);
    // Close out the Operations History entry for this exchange.
    var doc = null, parseError = false;
    try {
      doc = new DOMParser().parseFromString(ex.responseXml || '',
          'application/xml');
      if (!ex.responseXml ||
          doc.getElementsByTagName('parsererror').length) { doc =
          null; parseError = true; }
    } catch (pe) {
      parseError = true;
    }
    resolveHistory(doc, meta, parseError);
  } catch (e) {
    log.error('parse exchange: ' + e.message);
    setStatus('Could not read the stored exchange: ' + e.message);
  }
  log.debug("Leaving onload().");
};

module.exports = {
  showTab,
  copyField,
  clearOperationHistory,
  viewSignerCert,
  validateTokenSignature,
  decryptToken,
  importDecryptionP12,
  loadDecryptionKeyFile,
  verifyMessage,
  trustSettingsChanged,
  loadCaFiles,
  viewMessageSignerCert
};
