// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: cert_viewer.js
//
// THE CERTIFICATE VIEWER: every field of an X.509 certificate, in two tabs —
// Fields and PEM — drawn either as a DIALOG over the page that asked for it
// or, on saml_cert.html, into the page itself.
//
// Until 2026-12-11 every "View certificate" link in this tree (fourteen pages:
// the SAML, WS-Trust and WS-Federation tools and decoders, JWT Tools, the
// Digital Signature page, the PKI page) put the certificate in localStorage
// under `saml_cert_view` and opened saml_cert.html in a NEW TAB, which showed
// a summary table and then the same certificate a second time as PEM. Three
// things were wrong with that and this module is the answer to all three:
//
//  * A new tab is a context switch for a glance. The iya-sts admin console
//    shows a certificate in a dialog over the page the link is on, closed
//    with Esc, the X or the Close button, and the page under it is exactly
//    where it was. So does this.
//  * The certificate went through localStorage to get from one tab to the
//    other — a public document, but still a write to persistent storage for
//    the length of a click, and the reason the viewer could only ever show
//    the LAST certificate anybody asked for.
//  * The table was a summary. x509.js's certificateFields() is every field of
//    RFC 5280 section 4.1 in its order: DN attributes by OID and string type,
//    UTCTime versus GeneralizedTime, AlgorithmIdentifier parameters (ABSENT
//    and NULL are different encodings and one of them is a refusal
//    somewhere), the unique identifiers, each extension's raw extnValue, and
//    the signature octets.
//
// The DIALOG is `show(certText, options)`; the TABS alone are
// `renderTabs(container, certText, options)`, which saml_cert.html uses with
// its own editable PEM box in the PEM tab, so the certificate appears there
// once rather than twice. The styles are injected by this module, once per
// page, so no opener has to link a stylesheet: it requires this file and
// calls show().

var appconfig = require(process.env.CONFIG_FILE);
var bunyan = require("bunyan");
var x509 = require("./x509");
var log = bunyan.createLogger({ name: 'cert_viewer',
                                level: appconfig.logLevel });

var STYLE_ID = 'certview_style';
var STYLE =
  'body.certview-open{overflow:hidden}' +
  '.certview-backdrop{position:fixed;top:0;right:0;bottom:0;left:0;' +
  'background:rgba(20,20,30,.55);z-index:2000;display:flex;' +
  'align-items:flex-start;justify-content:center;padding:4vh 1rem;' +
  'overflow:auto}' +
  '.certview{background:#fff;color:#222;border-radius:10px;' +
  'box-shadow:0 18px 60px rgba(0,0,0,.35);width:100%;max-width:68rem;' +
  'display:flex;flex-direction:column;max-height:92vh;text-align:left}' +
  '.certview-head{display:flex;align-items:flex-start;gap:1rem;' +
  'padding:1rem 1.25rem .75rem;border-bottom:1px solid #e3e3ea}' +
  '.certview-head h2{margin:0;font-size:1.25rem;line-height:1.3;' +
  'flex:1 1 auto;word-break:break-word}' +
  '.certview-head .certview-sub{display:block;font-size:.85rem;' +
  'font-weight:normal;color:#555;margin-top:.2rem}' +
  '.certview-x{flex:0 0 auto;font-size:1.6rem;line-height:1;border:0;' +
  'background:none;color:#444;padding:.1rem .45rem;border-radius:6px;' +
  'cursor:pointer}' +
  '.certview-x:hover,.certview-x:focus{background:#eee;color:#000}' +
  '.certview-body{padding:.75rem 1.25rem;overflow:auto}' +
  '.certview-foot{padding:.75rem 1.25rem;border-top:1px solid #e3e3ea;' +
  'display:flex;justify-content:flex-end}' +
  '.certview-foot button{font-size:.95rem;padding:.45rem 1.2rem}' +
  '.certview-tabs{display:flex;gap:.25rem;border-bottom:1px solid #ccd;' +
  'margin:0 0 .6rem}' +
  '.certview-tab{border:1px solid transparent;border-bottom:0;' +
  'background:none;padding:.4rem 1rem;font-size:.92rem;cursor:pointer;' +
  'border-radius:6px 6px 0 0;color:#335;margin-bottom:-1px}' +
  '.certview-tab[aria-selected="true"]{background:#fff;border-color:#ccd;' +
  'border-bottom:1px solid #fff;font-weight:600;color:#111}' +
  '.certview-panel[hidden]{display:none}' +
  '.certview-panel h3{margin:1rem 0 .35rem;font-size:1rem}' +
  '.certview-panel table{border-collapse:collapse;width:100%;' +
  'margin:.25rem 0}' +
  '.certview-panel th,.certview-panel td{text-align:left;' +
  'vertical-align:top;padding:.3rem .5rem;border-bottom:1px solid #eee;' +
  'font-size:.85rem}' +
  '.certview-panel th{width:15rem;color:#444;font-weight:600}' +
  '.certview-panel thead th{width:auto;background:#f4f4f8}' +
  '.certview-panel code,.certview-hex{word-break:break-all}' +
  '.certview-hex{font-family:ui-monospace,Menlo,Consolas,monospace;' +
  'font-size:.78rem}' +
  '.certview-na{color:#666}' +
  '.certview-bad{color:#a4161a;font-weight:600}' +
  '.certview-crit{display:inline-block;font-size:.72rem;padding:0 .35rem;' +
  'border-radius:4px;background:#fde8e8;color:#a4161a;margin-left:.3rem}' +
  '.certview-pem{width:100%;box-sizing:border-box;' +
  'font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.8rem}' +
  '.certview-actions{display:flex;gap:.5rem;align-items:center;' +
  'margin:.4rem 0}' +
  '.certview-status{font-size:.85rem;color:#555}';

// The dialog that is open, so a second show() replaces it rather than
// stacking two, and Esc knows what to close.
var OPEN = null;

function esc(s) {
  log.debug("Entering esc().");
  log.debug("Leaving esc().");
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function injectStyle() {
  log.debug("Entering injectStyle().");
  if (document.getElementById(STYLE_ID)) {
    log.debug("Leaving injectStyle(). Already there.");
    return;
  }
  var style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = STYLE;
  document.head.appendChild(style);
  log.debug("Leaving injectStyle().");
}

// Accept PEM or bare base64 DER; return one normalized PEM certificate.
//
// A pasted bundle is normal — an IdP's metadata carries a chain, and so does
// half of what anybody has in a file — so the FIRST certificate is taken
// rather than the concatenation of all of them. x509.js's pemToDer() strips
// every armour line before it decodes, which turns two certificates into one
// unparseable blob and an error about ASN.1 rather than about a chain.
function toPem(input) {
  log.debug("Entering toPem().");
  var s = String(input || '').trim();
  if (!s) {
    log.debug("Leaving toPem(). Empty.");
    return '';
  }
  if (s.indexOf('-----BEGIN') >= 0) {
    var first = s.match(
        /-----BEGIN [^-]*-----[\s\S]*?-----END [^-]*-----/);
    log.debug("Leaving toPem(). PEM.");
    return first ? first[0] + '\n' : s;
  }
  var b64 = s.replace(/\s+/g, '');
  var lines = b64.match(/.{1,64}/g) || [b64];
  log.debug("Leaving toPem(). Base64 DER.");
  return '-----BEGIN CERTIFICATE-----\n' + lines.join('\n') +
      '\n-----END CERTIFICATE-----\n';
}

function row(label, html) {
  log.debug("Entering row().");
  log.debug("Leaving row().");
  return '<tr><th scope="row">' + esc(label) + '</th><td>' + html +
      '</td></tr>';
}

function code(text) {
  log.debug("Entering code().");
  log.debug("Leaving code().");
  return '<code>' + esc(text) + '</code>';
}

function na(text) {
  log.debug("Entering na().");
  log.debug("Leaving na().");
  return '<span class="certview-na">' + esc(text) + '</span>';
}

// Octets as a count, with the hex folded away: an ML-DSA key is 1,312 octets
// and a signature 2,420, and a table that printed them inline would be a page
// of hex with the rest of the certificate somewhere below it.
function hexHtml(label, hex, octets) {
  log.debug("Entering hexHtml().");
  log.debug("Leaving hexHtml().");
  return esc(octets) + ' octets <details><summary>' + esc(label) +
      '</summary><div class="certview-hex">' + esc(hex) +
      '</div></details>';
}

function algorithmHtml(alg) {
  log.debug("Entering algorithmHtml().");
  log.debug("Leaving algorithmHtml().");
  return (alg.name ? esc(alg.name) + ' ' : '') + code(alg.oid) +
      '<br>' + na('parameters: ' + alg.parameters);
}

function nameHtml(name) {
  log.debug("Entering nameHtml().");
  var rows = name.attributes.map(function (a) {
    return '<tr><td>' + esc(a.label) +
        (a.short ? ' (' + code(a.short) + ')' : '') + '</td><td>' +
        code(a.oid) + '</td><td>' + esc(a.type) + '</td><td>' +
        code(a.value) + '</td></tr>';
  }).join('');
  log.debug("Leaving nameHtml().");
  return code(name.text || '(empty)') + (rows
    ? '<table><thead><tr><th>Attribute</th><th>OID</th><th>Type</th>' +
      '<th>Value</th></tr></thead><tbody>' + rows + '</tbody></table>'
    : '');
}

// An extension's decoded value: a list as a list, an object as its members,
// anything else as text.
function extensionValueHtml(ext) {
  log.debug("Entering extensionValueHtml().");
  var v = ext.value;
  var html;
  if (Array.isArray(v)) {
    html = v.length ? '<ul>' + v.map(function (one) {
      return '<li>' + code(typeof one === 'object'
        ? JSON.stringify(one) : String(one)) + '</li>';
    }).join('') + '</ul>' : na('(empty)');
  } else if (v && typeof v === 'object') {
    html = '<ul>' + Object.keys(v).map(function (key) {
      var member = v[key];
      return '<li>' + esc(key) + ': ' + code(member === null ? '(absent)'
        : (typeof member === 'object' ? JSON.stringify(member)
          : String(member))) + '</li>';
    }).join('') + '</ul>';
  } else {
    html = code(ext.text);
  }
  log.debug("Leaving extensionValueHtml().");
  return html;
}

// Every field, in RFC 5280 section 4.1's order, then what is computed FROM
// the certificate (fingerprints, findings) under a heading of its own so the
// two are never confused.
function fieldsHtml(f) {
  log.debug("Entering fieldsHtml().");
  var spki = f.subjectPublicKeyInfo;
  var facts = [];
  if (spki.key.modulusBits) {
    facts.push('modulus ' + spki.key.modulusBits + ' bits');
  }
  if (spki.key.publicExponent) {
    facts.push('exponent ' + spki.key.publicExponent);
  }
  if (spki.key.namedCurve) facts.push('curve ' + spki.key.namedCurve);
  if (spki.key.pointFormat) facts.push(spki.key.pointFormat + ' point');
  var exts = f.extensions.length
    ? '<table><thead><tr><th>Extension</th><th>OID</th><th>Value</th>' +
      '</tr></thead><tbody>' + f.extensions.map(function (ext) {
        return '<tr><td>' + esc(ext.name) +
          (ext.critical ? '<span class="certview-crit">critical</span>'
                        : '') +
          '</td><td>' + code(ext.oid) + '</td><td>' +
          extensionValueHtml(ext) + hexHtml('extnValue (DER)', ext.derHex,
                                            ext.octets) +
          '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="certview-na">No extensions (a v1 or v2 certificate, or a ' +
      'v3 one with none).</p>';
  var html =
    '<h3>TBSCertificate</h3><table><tbody>' +
    row('Version', 'v' + esc(f.version.value) + ' ' +
        na('(' + f.version.encoded + ')')) +
    row('Serial Number', code(f.serialNumber.hex) + '<br>' +
        na('decimal ' + f.serialNumber.decimal + ', ' +
           f.serialNumber.octets + ' octets')) +
    row('Signature (inside TBS)', algorithmHtml(f.signature)) +
    row('Issuer', nameHtml(f.issuer)) +
    row('Not Before', code(f.validity.notBefore.iso) + ' ' +
        na(f.validity.notBefore.encoding)) +
    row('Not After', code(f.validity.notAfter.iso) + ' ' +
        na(f.validity.notAfter.encoding)) +
    row('Subject', nameHtml(f.subject)) +
    row('Subject Public Key Algorithm', algorithmHtml(spki.algorithm)) +
    row('Subject Public Key', '<span class="certview-keydesc">' +
        esc(spki.description) + '</span>' +
        (facts.length ? '<br>' + na(facts.join(', ')) : '') + '<br>' +
        hexHtml('subjectPublicKey', spki.hex, spki.octets)) +
    row('Issuer Unique ID', f.issuerUniqueID ? code(f.issuerUniqueID)
                                             : na('absent')) +
    row('Subject Unique ID', f.subjectUniqueID ? code(f.subjectUniqueID)
                                               : na('absent')) +
    '</tbody></table>' +
    '<h3>Extensions (' + f.extensions.length + ')</h3>' + exts +
    '<h3>Signature</h3><table><tbody>' +
    row('Signature Algorithm', algorithmHtml(f.signatureAlgorithm) +
        (f.signaturesAgree ? ''
          : '<br><span class="certview-bad">Differs from the signature ' +
            'field inside the TBSCertificate.</span>')) +
    row('Signature Value', hexHtml('signatureValue', f.signatureValue.hex,
                                   f.signatureValue.octets) +
        (f.signatureValue.unusedBits
          ? ' ' + na(f.signatureValue.unusedBits + ' unused bits') : '')) +
    '</tbody></table>' +
    '<h3>Computed from the certificate</h3><table><tbody>' +
    row('Self-signed', f.selfSigned ? 'yes (subject = issuer)' : 'no') +
    row('SHA-1 Fingerprint', f.fingerprints.sha1
      ? code(f.fingerprints.sha1) : na('(unavailable here)')) +
    row('SHA-256 Fingerprint', f.fingerprints.sha256
      ? code(f.fingerprints.sha256) : na('(unavailable here)')) +
    row('DER Length', esc(f.derOctets) + ' octets') +
    row('Findings', f.findings.length
      ? '<ul>' + f.findings.map(function (one) {
          return '<li class="certview-bad">' + esc(one) + '</li>';
        }).join('') + '</ul>'
      : na('none')) +
    '</tbody></table>';
  log.debug("Leaving fieldsHtml().");
  return html;
}

function selectTab(root, which) {
  log.debug("Entering selectTab(). " + which);
  Array.prototype.forEach.call(root.querySelectorAll('.certview-tab'),
    function (tab) {
      var on = tab.getAttribute('data-tab') === which;
      tab.setAttribute('aria-selected', on ? 'true' : 'false');
      tab.tabIndex = on ? 0 : -1;
    });
  Array.prototype.forEach.call(root.querySelectorAll('.certview-panel'),
    function (panel) {
      panel.hidden = panel.getAttribute('data-tab') !== which;
    });
  log.debug("Leaving selectTab().");
}

function copyText(text, statusEl) {
  log.debug("Entering copyText().");
  var done = function (ok) {
    log.debug("Entering done().");
    if (statusEl) statusEl.textContent = ok ? 'Copied.' : 'Copy failed.';
    log.debug("Leaving done().");
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () {
      done(true);
    }, function (err) {
      log.error('copyText: ' + err);
      done(false);
    });
  } else {
    done(false);
  }
  log.debug("Leaving copyText().");
}

function download(name, text) {
  log.debug("Entering download().");
  var blob = new Blob([text], { type: 'application/x-pem-file' });
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(function () {
    URL.revokeObjectURL(url);
  }, 1000);
  log.debug("Leaving download().");
}

// The two tabs, into `container`. `options.pemPanel`, when given, is an
// element to use AS the PEM tab's content (saml_cert.html's editable box and
// Parse button); otherwise the tab is a read-only PEM with Copy and Download.
// Resolves with the certificateFields() result, or rejects with the parse
// error after drawing it in the Fields tab.
async function renderTabs(container, certText, options) {
  log.debug("Entering renderTabs().");
  injectStyle();
  var opts = options || {};
  var pem = toPem(certText);
  var id = 'certview' + Math.random().toString(36).slice(2, 8);
  container.innerHTML =
    '<div class="certview-tabs" role="tablist">' +
    '<button type="button" class="certview-tab" role="tab" ' +
    'data-tab="fields" id="' + id + '_tf" aria-controls="' + id +
    '_pf">Fields</button>' +
    '<button type="button" class="certview-tab" role="tab" ' +
    'data-tab="pem" id="' + id + '_tp" aria-controls="' + id +
    '_pp">PEM</button></div>' +
    '<div class="certview-panel" role="tabpanel" data-tab="fields" id="' +
    id + '_pf" aria-labelledby="' + id + '_tf"></div>' +
    '<div class="certview-panel" role="tabpanel" data-tab="pem" id="' +
    id + '_pp" aria-labelledby="' + id + '_tp"></div>';
  var fieldsPanel = container.querySelector('[data-tab="fields"]' +
                                            '.certview-panel');
  var pemPanel = container.querySelector('[data-tab="pem"].certview-panel');
  if (opts.pemPanel) {
    pemPanel.appendChild(opts.pemPanel);
  } else {
    pemPanel.innerHTML =
      '<textarea class="certview-pem" rows="14" readonly ' +
      'aria-label="Certificate (PEM)">' + esc(pem.trim()) + '</textarea>' +
      '<div class="certview-actions"><button type="button" ' +
      'class="certview-copy">Copy</button><button type="button" ' +
      'class="certview-download">Download .pem</button>' +
      '<span class="certview-status" aria-live="polite"></span></div>';
    var status = pemPanel.querySelector('.certview-status');
    pemPanel.querySelector('.certview-copy').addEventListener('click',
      function () {
        copyText(pem, status);
      });
    pemPanel.querySelector('.certview-download').addEventListener('click',
      function () {
        download(opts.fileName || 'certificate.pem', pem);
      });
  }
  Array.prototype.forEach.call(container.querySelectorAll('.certview-tab'),
    function (tab) {
      tab.addEventListener('click', function () {
        selectTab(container, tab.getAttribute('data-tab'));
      });
      tab.addEventListener('keydown', function (ev) {
        if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight') return;
        var next = tab.getAttribute('data-tab') === 'fields' ? 'pem'
                                                             : 'fields';
        selectTab(container, next);
        container.querySelector('.certview-tab[data-tab="' + next + '"]')
          .focus();
      });
    });
  selectTab(container, opts.tab || 'fields');
  if (!pem) {
    fieldsPanel.innerHTML = na('No certificate to show.');
    log.debug("Leaving renderTabs(). Empty.");
    return null;
  }
  var fields;
  try {
    fields = await x509.certificateFields(pem);
  } catch (e) {
    log.error('renderTabs: ' + e.message);
    fieldsPanel.innerHTML = '<p class="certview-bad">This is not a ' +
        'certificate this viewer can read: ' + esc(e.message) + '</p>';
    log.debug("Leaving renderTabs(). Parse error.");
    throw e;
  }
  fieldsPanel.innerHTML = fieldsHtml(fields);
  log.debug("Leaving renderTabs().");
  return fields;
}

function close() {
  log.debug("Entering close().");
  if (!OPEN) {
    log.debug("Leaving close(). Nothing open.");
    return false;
  }
  var was = OPEN;
  OPEN = null;
  document.removeEventListener('keydown', was.onKey, true);
  if (was.backdrop.parentNode) {
    was.backdrop.parentNode.removeChild(was.backdrop);
  }
  document.body.classList.remove('certview-open');
  if (was.returnFocus && was.returnFocus.focus) was.returnFocus.focus();
  log.debug("Leaving close().");
  return false;
}

// The subject's CN, or the whole subject, for the dialog's heading.
function headingFor(fields) {
  log.debug("Entering headingFor().");
  var cn = fields.subject.attributes.filter(function (a) {
    return a.short === 'CN';
  })[0];
  log.debug("Leaving headingFor().");
  return cn ? cn.value : (fields.subject.text || 'Certificate');
}

// Open the dialog over the current page. `certText` is PEM or bare base64
// DER; `options.title` overrides the heading, `options.fileName` names the
// PEM download. Returns false, so an onclick handler can return it.
function show(certText, options) {
  log.debug("Entering show().");
  injectStyle();
  close();
  var opts = options || {};
  var backdrop = document.createElement('div');
  backdrop.className = 'certview-backdrop';
  var headingId = 'certview_heading';
  backdrop.innerHTML =
    '<div class="certview" role="dialog" aria-modal="true" ' +
    'aria-labelledby="' + headingId + '">' +
    '<div class="certview-head"><h2 id="' + headingId + '">' +
    esc(opts.title || 'Certificate') +
    '<span class="certview-sub"></span></h2>' +
    '<button type="button" class="certview-x" aria-label="Close" ' +
    'title="Close (Esc)">&times;</button></div>' +
    '<div class="certview-body"></div>' +
    '<div class="certview-foot"><button type="button" ' +
    'class="certview-close">Close</button></div></div>';
  var onKey = function onKey(ev) {
    log.debug("Entering onKey(). " + ev.key);
    if (ev.key === 'Escape') {
      ev.stopPropagation();
      close();
    }
    log.debug("Leaving onKey().");
  };
  OPEN = { backdrop: backdrop, onKey: onKey,
           returnFocus: document.activeElement };
  backdrop.addEventListener('mousedown', function (ev) {
    if (ev.target === backdrop) close();
  });
  backdrop.querySelector('.certview-x').addEventListener('click', close);
  backdrop.querySelector('.certview-close').addEventListener('click', close);
  document.addEventListener('keydown', onKey, true);
  document.body.appendChild(backdrop);
  document.body.classList.add('certview-open');
  backdrop.querySelector('.certview-x').focus();
  var heading = backdrop.querySelector('h2');
  var sub = backdrop.querySelector('.certview-sub');
  renderTabs(backdrop.querySelector('.certview-body'), certText, opts)
    .then(function (fields) {
      if (!fields) return;
      if (!opts.title) {
        heading.firstChild.nodeValue = headingFor(fields);
      }
      sub.textContent = 'Issued by ' + (fields.issuer.text || '(empty)') +
          ' — ' + fields.subjectPublicKeyInfo.description + ', ' +
          'signed with ' + (fields.signatureAlgorithm.name ||
                            fields.signatureAlgorithm.oid);
    }, function (err) {
      sub.textContent = 'Could not be read: ' + (err && err.message);
    });
  log.debug("Leaving show().");
  return false;
}

module.exports = {
  show: show,
  close: close,
  renderTabs: renderTabs,
  toPem: toPem,
  fieldsHtml: fieldsHtml
};
