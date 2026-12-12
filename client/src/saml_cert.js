// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: saml_cert.js
// Author: Robert C. Broeckelmann Jr.
//
// Certificate details page: any PEM/base64 pasted into the box, or the SAML
// signer certificate (samltools_saml_signer_cert, a bare base64 DER string
// out of an IdP's metadata), rendered field by field.
//
// IT PARSES WITH x509.js, NOT node-forge, and that is the whole of the
// 2026-08-18 change to this file. node-forge's certificateFromPem() reads the
// SubjectPublicKeyInfo eagerly and supports exactly one algorithm in it, so
// every EC and every Ed25519 certificate died here on
//
//     Parse error: Cannot read public key. OID is not RSA.
//
// — a message about a public key, from a page that had not got as far as
// showing the subject. That was every certificate the PKI page issues except
// the RSA ones, and its own "View certificate details" button lands here.
//
// x509.js is the module that page issues with, so this is now one description
// of a certificate rather than two: every extension it can build it can also
// read back, and describeCertificate() names the key algorithm from the
// SubjectPublicKeyInfo whether or not this browser can import the key.
//
// SINCE 2026-12-11 IT IS TWO TABS, AND IT IS NO LONGER WHERE "VIEW
// CERTIFICATE" GOES. The fields are cert_viewer.js's — every field of RFC 5280
// section 4.1, from x509.js's certificateFields() — and the same module draws
// them in a dialog over whichever page has a "View certificate" link, so
// nothing hands a certificate to this page through localStorage any more
// (the `saml_cert_view` key is gone). What is left here is the page for a
// certificate you PASTE, reached from the Tools panes. The PEM tab is the
// editable box with its Parse button, which is the one copy of the
// certificate on the page: the read-only PEM that used to follow the table
// repeated the box above it.

var appconfig = require(process.env.CONFIG_FILE);
var bunyan = require("bunyan");
var certViewer = require("./cert_viewer");
var log = bunyan.createLogger({ name: 'saml_cert', level: appconfig.logLevel });
log.info("Log initialized. logLevel=" + log.level());

function el(id) {
  log.debug("Entering el().");
  log.debug("Leaving el().");
  return document.getElementById(id);
}
function val(id) {
  log.debug("Entering val().");
  var e = el(id);
  log.debug("Leaving val().");
  return e ? e.value : '';
}
function setVal(id, v) {
  log.debug("Entering setVal().");
  var e = el(id);
  if (e) e.value = (v == null ? '' : v);
  log.debug("Leaving setVal().");
}

// The button's handler. describeCertificate() is async — it imports the public
// key and digests the DER — so the work is done by renderCert() and this
// returns false straight away, which is what an onclick has to give back.
function parseCert() {
  log.debug("Entering parseCert().");
  renderCert().catch(function (e) {
    log.error('parseCert: ' + (e && e.message));
    fail('Parse error: ' + (e && e.message ? e.message : e));
  });
  log.debug("Leaving parseCert().");
  return false;
}

function fail(message) {
  log.debug("Entering fail().");
  setVal('saml_cert_status', message);
  log.debug("Leaving fail().");
}

// The PEM editor, which lives in the PEM tab. Kept as one element for the
// page's life and moved into each new rendering of the tabs, so what is typed
// in it survives a Parse.
var PEM_EDITOR = null;

function pemEditor() {
  log.debug("Entering pemEditor().");
  if (!PEM_EDITOR) PEM_EDITOR = el('saml_cert_pem_editor');
  log.debug("Leaving pemEditor().");
  return PEM_EDITOR;
}

// Draw the two tabs. With a certificate in the box the Fields tab opens;
// without one, the PEM tab, because that is where the box is.
async function renderCert() {
  log.debug("Entering renderCert().");
  var text = val('saml_cert_input');
  var container = el('saml_cert_tabs');
  if (!text.trim()) {
    await certViewer.renderTabs(container, '', { pemPanel: pemEditor(),
                                                  tab: 'pem' });
    fail('Paste a certificate first.');
    log.debug("Leaving renderCert(). Nothing to parse.");
    return;
  }
  var fields;
  try {
    fields = await certViewer.renderTabs(container, text,
        { pemPanel: pemEditor(), tab: 'fields' });
  } catch (e) {
    log.error('renderCert: ' + e.message);
    fail('Parse error: ' + e.message);
    log.debug("Leaving renderCert(). Not a certificate.");
    return;
  }
  setVal('saml_cert_status', 'Parsed. ' +
      fields.subjectPublicKeyInfo.description + ', signed with ' +
      (fields.signatureAlgorithm.name || fields.signatureAlgorithm.oid) +
      '; ' + fields.extensions.length + ' extension(s).');
  log.debug("Leaving renderCert(). " + fields.extensions.length +
      " extension(s).");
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

function setReturnLink() {
  log.debug("Entering setReturnLink().");
  var from = new URLSearchParams(window.location.search).get('from');
  // Map each caller to its href AND a human label — the return link must read
  // "← Return to SAML Test Tools", not the raw "...to saml_request.html".
  var allowed = {
    'saml_request.html':      { href: '/saml_request.html',
                               label: 'SAML Test Tools' },
    'saml_tools.html':        { href: '/saml_tools.html',
                               label: 'SAML Assertion Tool' },
    'saml_response.html':     { href: '/saml_response.html',
                               label: 'SAML Response' },
    'saml_authnrequest.html': { href: '/saml_authnrequest.html',
                               label: 'SAML Request Decoder' },
    'saml_response_decoder.html': { href: '/saml_response_decoder.html',
                               label: 'SAML Response Decoder' },
    'wstrust_tools.html':     { href: '/wstrust_tools.html',
                               label: 'WS-Trust Test Tools' },
    'wstrust_response.html':  { href: '/wstrust_response.html',
                               label: 'WS-Trust Response' },
    'wsfed_request.html':       { href: '/wsfed_request.html',
                                 label: 'WS-Federation Test Tools' },
    'wsfed_response.html':    { href: '/wsfed_response.html',
                               label: 'WS-Federation Response' },
    'digital_signature.html': { href: '/digital_signature.html',
                               label: 'Digital Signature (SLH-DSA)' },
    'jwt_tools.html':         { href: '/jwt_tools.html',
                               label: 'JWT Tools' },
    'pki.html':               { href: '/pki.html',
                               label: 'Certificate Authority & X.509 Tools' }
  };
  var link = el('return_link');
  if (link && allowed[from]) {
    link.setAttribute('href', allowed[from].href);
    link.textContent = '← Return to ' + allowed[from].label;
  }
  log.debug("Leaving setReturnLink().");
}

window.onload = function () {
  log.debug("Entering onload().");
  setReturnLink();
  // Pre-fill the SAML signer certificate the SAML Test Tools page last read
  // from an IdP's metadata, if there is one, then draw the tabs either way.
  if (window.localStorage) {
    var saved = localStorage.getItem('samltools_saml_signer_cert');
    if (saved && !val('saml_cert_input')) setVal('saml_cert_input', saved);
  }
  parseCert();
  log.debug("Leaving onload().");
};

module.exports = {
  parseCert,
  copyField
};
