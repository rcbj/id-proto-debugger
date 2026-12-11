// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: wstrust_tools.js
//
// WS-Trust Test Tools — configuration page. Builds a SOAP
// RequestSecurityToken (RST) for the four WS-Trust operations (Issue, Renew,
// Validate, Cancel), optionally signs it (WS-Security XML-DSIG) and/or encrypts
// its body (XML-Encryption), adds WS-Addressing headers, and sends it to a
// Security Token Service (STS). The RST/RSTR round-trip is synchronous: the STS
// reply is stashed in localStorage and the browser navigates to
// wstrust_response.html to render it.
//
// Modeled on the SAML Test Tools workflow (saml_request.js): the same pane /
// tab / .stored-localStorage conventions, and the shared in-browser XML
// security primitives in ./xmldsig.js. The STS call can be made either directly
// from the browser (frontend) or through the API proxy (backend, POST /wstrust)
// to dodge CORS — a radio, exactly like the OAuth2 token call. On the static
// (backend-less) build the backend option is disabled.

var appconfig = require(process.env.CONFIG_FILE);
var bunyan = require("bunyan");
var xd = require("./xmldsig");
// The post-quantum SignatureMethods and the bridge to their engines.
// See docs/v0.9.6/xmldsig-pqc.md.
var xdPqc = require("./xmldsig_pqc");
var pqKeys = require("./pq_xml_keys");
var x509 = require("./x509");
var hbs = require("./hbs");
var wm = require("./wstrust_msg");
var keyImport = require("./key_import");
// EC and Ed25519 key generation for the Generate Keys button (#639's key
// formats). Staged flat beside this module in the bundle, as key_import.js
// takes it.
var provider = require("./crypto_provider");
var history = require("./wstrust_history");
// The certificate dialog every "View certificate" link here opens.
var certViewer = require("./cert_viewer");
var log = bunyan.createLogger({ name: 'wstrust_tools',
    level: appconfig.logLevel });
log.info("Log initialized. logLevel=" + log.level());

var forge = xd.forge;
var STORE_PREFIX = "wstrust_";

// WS-Trust 1.3/1.4 (the 200512 namespace is shared; 1.4 adds ActAs in a 200802
// namespace and wraps Issue/Renew responses in an RSTR Collection).
var WST_NS = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";
var WST14_NS = "http://docs.oasis-open.org/ws-sx/ws-trust/200802"; // ActAs
var WSP_NS = "http://schemas.xmlsoap.org/ws/2004/09/policy";
var WSA_NS = "http://www.w3.org/2005/08/addressing";
var WSSE_NS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
var WSU_NS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
var SOAP12_NS = "http://www.w3.org/2003/05/soap-envelope";
var SOAP11_NS = "http://schemas.xmlsoap.org/soap/envelope/";
var CLAIMS_DIALECT =
    "http://docs.oasis-open.org/wsfed/authorization/200706/authclaims";
var WSA_ANON = "http://www.w3.org/2005/08/addressing/anonymous";
var PW_TEXT = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText";
var PW_DIGEST = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest";

// WS-Trust protocol version model + RST construction live in the shared,
// DOM-free ./wstrust_msg module (so they can be schema-validated in Node).
// These thin wrappers read the selected version from the form and delegate,
// keeping every call site below unchanged.
function trustVersion() {
  log.debug("Entering trustVersion().");
  log.debug("Leaving trustVersion().");
  return wm.versionCfg(val("wst_trust_version"));
}
function trustNs() {
  log.debug("Entering trustNs().");
  log.debug("Leaving trustNs().");
  return wm.versionNs(val("wst_trust_version"));
}
function requestTypeUri(op) {
  log.debug("Entering requestTypeUri().");
  log.debug("Leaving requestTypeUri().");
  return wm.requestTypeUri(val("wst_trust_version"), op);
}
function wsaActionUri(op) {
  log.debug("Entering wsaActionUri().");
  log.debug("Leaving wsaActionUri().");
  return wm.wsaActionUri(val("wst_trust_version"), op);
}
function keyTypeUri(kt) {
  log.debug("Entering keyTypeUri().");
  log.debug("Leaving keyTypeUri().");
  return wm.keyTypeUri(val("wst_trust_version"), kt);
}
function statusTokenTypeUri() {
  log.debug("Entering statusTokenTypeUri().");
  log.debug("Leaving statusTokenTypeUri().");
  return wm.statusTokenTypeUri(val("wst_trust_version"));
}

var EXCHANGE_KEY = "wstrust_last_exchange";

// ---------------------------------------------------------------------------
// Small DOM helpers (mirror saml_request.js).
// ---------------------------------------------------------------------------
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
function setStatus(id, msg) {
  log.debug("Entering setStatus().");
  setVal(id, msg);
  log.debug("Leaving setStatus().");
}
function show(id, on) {
  log.debug("Entering show().");
  var e = el(id);
  if (e) { if (on) e.classList.remove('saml-hidden'); else e.classList.add(
      'saml-hidden'); }
  log.debug("Leaving show().");
}
function checked(id) {
  log.debug("Entering checked().");
  var e = el(id);
  log.debug("Leaving checked().");
  return !!(e && e.checked);
}
function xmlEscape(s) {
  log.debug("Entering xmlEscape().");
  log.debug("Leaving xmlEscape().");
  return xd.xmlEscape(s);
}

// ---------------------------------------------------------------------------
// localStorage persistence — every .stored element is saved by its id.
// ---------------------------------------------------------------------------
function persistedEls() {
  log.debug("Entering persistedEls().");
  log.debug("Leaving persistedEls().");
  return document.querySelectorAll('.stored');
}

// The requestor signing key pair, and whether it may be written to
// localStorage.
//
// The same exception, and the same opt-out, as the SP key pair on
// saml_request.html — see the note there. Everything else this page persists is
// configuration; this is key material, and the debugger's standing rule is that
// credentials stay out of localStorage. It is kept anyway by default because
// the workflow spans screens: wstrust_response.html needs this private key to
// decrypt an encrypted token, and re-pasting a PEM at every hop is the sort of
// friction people work around by keeping the key somewhere worse.
//
// Clearing the box stops the two fields being written AND removes what was
// written before — an opt-out that leaves yesterday's private key in storage is
// not an opt-out. wst_enc_cert is deliberately NOT in this list: it is the
// STS's certificate, someone else's public credential, not part of this key
// pair.
// The model's (models/storage/, class `keypair`), not a list typed here:
// the fields this page's save checkbox gates, as field ids.
var KEYPAIR_FIELDS = require("./secret_storage")
  .keyPairKeys(STORE_PREFIX + 'wst_save_keypair', STORE_PREFIX);

function keyPairMayBeStored() {
  log.debug("Entering keyPairMayBeStored().");
  var e = el('wst_save_keypair');
  // Absent checkbox (an older cached copy of the page) keeps the previous
  // behaviour rather than silently dropping a key pair the user expects to
  // still be there after a reload.
  log.debug("Leaving keyPairMayBeStored().");
  return !e || e.checked;
}

function forgetStoredKeyPair() {
  log.debug("Entering forgetStoredKeyPair().");
  if (!window.localStorage) {
    log.debug("Leaving forgetStoredKeyPair().");
    return;
  }
  for (var i = 0; i < KEYPAIR_FIELDS.length; i++) {
    localStorage.removeItem(STORE_PREFIX + KEYPAIR_FIELDS[i]);
  }
  log.debug("Leaving forgetStoredKeyPair().");
}

// Say what clearing the box costs, at the moment it is cleared: the consequence
// lands on a different page and after a reload, so it is not something to leave
// the user to discover.
function renderKeyPairStorageNote() {
  log.debug("Entering renderKeyPairStorageNote().");
  var note = el('wst_keypair_storage_note');
  if (!note) {
    log.debug("Leaving renderKeyPairStorageNote().");
    return;
  }
  if (keyPairMayBeStored()) {
    note.textContent = '';
    log.debug("Leaving renderKeyPairStorageNote().");
    return;
  }
  // textContent, not innerHTML: this is a message, not markup.
  note.textContent = 'Not saved. Use Download to keep this key pair. After a ' +
      'reload you will need ' +
    'to paste it back into these two fields, and paste the private key into ' +
        'the Decryption Key ' +
    'field on the WS-Trust Response page before an encrypted token can be decrypted.';
  log.debug("Leaving renderKeyPairStorageNote().");
}

function onSaveKeyPairChange() {
  log.debug("Entering onSaveKeyPairChange(). save=" + keyPairMayBeStored());
  // saveState() records the preference itself and, when the box is now clear,
  // removes the key pair it had previously written.
  saveState();
  renderKeyPairStorageNote();
  log.debug("Leaving onSaveKeyPairChange().");
  return false;
}

function saveState() {
  log.debug("Entering saveState().");
  if (!window.localStorage) {
    log.debug("Leaving saveState().");
    return;
  }
  var storeKeyPair = keyPairMayBeStored();
  var els = persistedEls();
  for (var i = 0; i < els.length; i++) {
    if (!els[i].id) continue;
    if (!storeKeyPair && KEYPAIR_FIELDS.indexOf(els[i].id) >= 0) continue;
    var v = els[i].type === 'checkbox' ? (els[i].checked ?
        '1' : '0') : els[i].value;
    localStorage.setItem(STORE_PREFIX + els[i].id, v);
  }
  // Not merely "skip writing": remove what an earlier save (or an earlier
  // session, before the box was cleared) already put there. saveState() runs on
  // most interactions, so no code path can leave the key pair behind.
  if (!storeKeyPair) forgetStoredKeyPair();
  log.debug("Leaving saveState().");
}
function restoreState() {
  log.debug("Entering restoreState().");
  if (!window.localStorage) {
    log.debug("Leaving restoreState().");
    return;
  }
  var els = persistedEls();
  for (var i = 0; i < els.length; i++) {
    if (!els[i].id) continue;
    var v = localStorage.getItem(STORE_PREFIX + els[i].id);
    if (v === null) continue;
    if (els[i].type === 'checkbox') els[i].checked = (v === '1' ||
        v === 'true' || v === 'on');
    else els[i].value = v;
  }
  log.debug("Leaving restoreState().");
}

// ---------------------------------------------------------------------------
// Section-visibility toggles.
// ---------------------------------------------------------------------------
function onCredModeChange() {
  log.debug("Entering onCredModeChange().");
  var mode = val('wst_cred_mode');
  show('wst_ut_section', mode === 'usernametoken');
  show('wst_samltoken_section', mode === 'saml');
  saveState();
  autoBuildRequest();
  log.debug("Leaving onCredModeChange().");
  return false;
}
function onSignChange() {
  log.debug("Entering onSignChange().");
  show('wst_signing_section', checked('wst_sign_request'));
  saveState();
  autoBuildRequest();
  log.debug("Leaving onSignChange().");
  return false;
}
function onEncryptChange() {
  log.debug("Entering onEncryptChange().");
  show('wst_encryption_section', checked('wst_encrypt_request'));
  saveState();
  autoBuildRequest();
  log.debug("Leaving onEncryptChange().");
  return false;
}
function onWsaChange() {
  log.debug("Entering onWsaChange().");
  show('wst_wsa_section', checked('wst_wsa_support'));
  saveState();
  autoBuildRequest();
  log.debug("Leaving onWsaChange().");
  return false;
}
function onOnBehalfOfChange() {
  log.debug("Entering onOnBehalfOfChange().");
  show('wst_onbehalfof_row', checked('wst_use_onbehalfof'));
  saveState();
  autoBuildRequest();
  log.debug("Leaving onOnBehalfOfChange().");
  return false;
}
function onActAsChange() {
  log.debug("Entering onActAsChange().");
  show('wst_actas_row', checked('wst_use_actas'));
  saveState();
  autoBuildRequest();
  log.debug("Leaving onActAsChange().");
  return false;
}

// Apply the selected WS-Trust version: gate the version-specific options
// (Bearer key type is 1.3+, ActAs is 1.4) and refresh the namespace-derived
// wsa:Action. Hidden options are also reset so they aren't sent.
function onVersionChange() {
  log.debug("Entering onVersionChange().");
  var v = trustVersion();
  var kt = el('wst_key_type');
  if (kt) {
    var bearerOpt = kt.querySelector('option[value="bearer"]');
    if (bearerOpt) { bearerOpt.hidden = !v.bearer; bearerOpt.disabled =
        !v.bearer; }
    if (!v.bearer && kt.value === 'bearer') kt.value = 'symmetric';
  }
  show('wst_actas_check_row', v.actas);
  if (!v.actas) { var a = el('wst_use_actas'); if (a) a.checked = false; }
  onActAsChange(
      );      // adjust the ActAs textarea row to the (possibly reset) checkbox
  onOperationChange();  // refresh wsa:Action for the new namespace + rebuild
  saveState();
  log.debug("Leaving onVersionChange().");
  return false;
}

// Show the Target Token field only for the operations that need one
// (Renew/Validate/Cancel act on an existing token; Issue mints a new one).
function onOperationChange() {
  log.debug("Entering onOperationChange().");
  var op = val('wst_operation');
  show('wst_target_section', op !== 'issue');
  // Auto-fill wsa:Action to match the operation + version, unless the user has
  // customized it (any /RST/<Op> value, in any trust namespace, is
  // auto-managed).
  var wsaAction = el('wst_wsa_action');
  if (wsaAction && (!wsaAction.value ||
      /\/RST\/(Issue|Renew|Validate|Cancel)$/.test(wsaAction.value))) {
    wsaAction.value = wsaActionUri(op);
  }
  saveState();
  autoBuildRequest();
  log.debug("Leaving onOperationChange().");
  return false;
}

// ---------------------------------------------------------------------------
// Signing key-pair generation (RSA via node-forge) + self-signed certificate.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE POST-QUANTUM HALF. The key pair lives in `wst_sp_private_key` /
// `wst_sp_cert`: a PKCS#8 PEM and its RFC 9881 (ML-DSA) or RFC 9909
// (SLH-DSA) certificate, or the older HEX pair (pq_xml_keys.js, #639).
//
// **WITH A CERTIFICATE THE SIGNER IS A BinarySecurityToken**, referenced by
// a SecurityTokenReference exactly as an RSA signer is — the X.509 Token
// Profile shape iya-sts and Apache CXF resolve. With hex the Signature
// carries an ordinary XMLDSIG KeyInfo holding a dsig11:DEREncodedKeyValue:
// valid XML Signature, and not a WS-Security token reference, which a strict
// STS refuses. Being able to send that and see what happens stays possible.
// ---------------------------------------------------------------------------
function pqMethod() {
  log.debug("Entering pqMethod().");
  var spec = xd.SIG_METHODS[val('wst_sig_alg') || xd.SIG_ALG_RSA_SHA256];
  log.debug("Leaving pqMethod().");
  return (spec && spec.postQuantum) ? spec : null;
}

// The ECDSA or EdDSA SignatureMethod selected, or null for RSA and the
// post-quantum ones.
function curveMethod() {
  log.debug("Entering curveMethod().");
  var spec = xd.SIG_METHODS[val('wst_sig_alg') || xd.SIG_ALG_RSA_SHA256];
  log.debug("Leaving curveMethod().");
  return (spec && (spec.family === 'ecdsa' || spec.family === 'eddsa'))
    ? spec : null;
}

// The key a Generate Keys press makes for an ECDSA or EdDSA method, and the
// certificate's signature algorithm: the curve that pairs with the method's
// hash (P-256 with SHA-256, P-384 with SHA-384, P-521 with SHA-512), as
// RFC 5480 and every TLS profile pair them; any curve signs under any of the
// three, and a loaded key keeps its own.
var CURVE_FOR_METHOD = {
  sha256: { spec: 'ec-p256', cert: 'sha256-ecdsa', label: 'EC P-256' },
  sha384: { spec: 'ec-p384', cert: 'sha384-ecdsa', label: 'EC P-384' },
  sha512: { spec: 'ec-p521', cert: 'sha512-ecdsa', label: 'EC P-521' },
  sha1: { spec: 'ec-p256', cert: 'sha256-ecdsa', label: 'EC P-256' },
  Ed25519: { spec: 'ed25519', cert: 'ed25519', label: 'Ed25519' }
};

// THE REQUESTOR'S KEY SIGNS AND IS ENCRYPTED TO. It signs the RST's
// WS-Security header, and wstrust_response.js decrypts the token an STS
// encrypted back to this certificate with it — an RSA key by key transport,
// an EC key by ECDH-ES. So its certificate is x509.js's 'sign-encrypt'
// profile, which that module reads through the key's family: an RSA key
// asserts digitalSignature and keyEncipherment, an EC key digitalSignature
// and keyAgreement (RFC 5480), an Ed25519, ML-DSA or SLH-DSA key
// digitalSignature alone, because that is all those keys can do.
var REQUESTOR_CERT_PROFILE = 'sign-encrypt';

// Generate an EC or Ed25519 key pair and a self-signed certificate over it
// (x509.js, the same writer the post-quantum pairs use). Ed448 has no
// certificate writer here, so it is refused by name rather than made
// without one.
function generateCurveKeys(spec) {
  log.debug("Entering generateCurveKeys(). " + spec.label);
  var pick = spec.family === 'eddsa' ? CURVE_FOR_METHOD[spec.curve]
                                     : CURVE_FOR_METHOD[spec.hash];
  if (!pick) {
    setStatus('wst_call_status', spec.label + ': no key pair is generated ' +
              'here (there is no ' + spec.curve + ' certificate writer). ' +
              'Load an ' + spec.curve + ' key and its certificate instead.');
    log.debug("Leaving generateCurveKeys(). Not generated here.");
    return;
  }
  setStatus('wst_call_status', 'Generating an ' + pick.label + ' key pair…');
  var key = provider.generateKeyPair(pick.spec);
  var privatePem = provider.exportKey(key, 'pkcs8-pem');
  x509.selfSignedCertPem({
    subject: 'CN=ws-trust-debugger-client (' + pick.label + ')',
    publicPem: provider.exportKey(provider.publicKeyOf(key), 'spki-pem'),
    privatePem: privatePem,
    signatureAlg: pick.cert,
    profile: REQUESTOR_CERT_PROFILE
  }).then(function (certPem) {
    setVal('wst_sp_private_key', privatePem);
    setVal('wst_sp_key_password', '');
    setVal('wst_sp_cert', certPem);
    setStatus('wst_call_status', 'Generated an ' + pick.label + ' key pair ' +
              'and a self-signed certificate, for ' + spec.label + '.');
    saveState();
    autoBuildRequest();
  }, function (err) {
    log.error('generateCurveKeys: ' + err.message);
    setStatus('wst_call_status', 'Key generation error: ' + err.message);
  });
  log.debug("Leaving generateCurveKeys().");
}

function pqBytesToHex(bytes) {
  log.debug("Entering pqBytesToHex().");
  var view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  var out = '';
  for (var i = 0; i < view.length; i++) {
    out += (view[i] < 16 ? '0' : '') + view[i].toString(16);
  }
  log.debug("Leaving pqBytesToHex().");
  return out;
}

function generateKeys() {
  log.debug("Entering generateKeys().");
  var curveSpec = curveMethod();
  if (curveSpec) {
    setTimeout(function () {
      try {
        generateCurveKeys(curveSpec);
      } catch (e) {
        log.error('generateKeys: ' + e.message);
        setStatus('wst_call_status', 'Key generation error: ' + e.message);
      }
    }, 20);
    log.debug("Leaving generateKeys(). ECDSA / EdDSA.");
    return false;
  }
  var pqSpec = pqMethod();
  if (pqSpec) {
    setStatus('wst_call_status', 'Generating a ' + pqSpec.label + ' key ' +
              'pair…');
    setTimeout(function () {
      try {
        if (pqSpec.family !== 'hsslms') {
          pqKeys.generateWithCertificate(pqSpec, x509,
              'CN=ws-trust-debugger-client (' + pqSpec.alg + ')',
              REQUESTOR_CERT_PROFILE)
            .then(function (g) {
              setVal('wst_sp_private_key', g.privatePem);
              setVal('wst_sp_cert', g.certPem);
              setStatus('wst_call_status', 'Generated a ' + pqSpec.label +
                        ' key pair and a self-signed certificate (RFC 9881 ' +
                        '/ RFC 9909). The Security header carries it as a ' +
                        'BinarySecurityToken. In product mode an STS ' +
                        'accepts only a certificate it registered or ' +
                        'issued.');
              saveState();
              autoBuildRequest();
            }, function (err) {
              log.error('generateKeys: ' + err.message);
              setStatus('wst_call_status', 'Key generation error: ' +
                        err.message);
            });
          return;
        }
        var pair = hbs.hssKeygen({ levels: [{
          lms: 'LMS_SHA256_M32_H5', lmots: 'LMOTS_SHA256_N32_W8' }] });
        setVal('wst_sp_private_key',
               pqBytesToHex(pair.priv || pair.privateKey));
        setVal('wst_sp_cert', pqBytesToHex(pair.pub || pair.publicKey));
        setStatus('wst_call_status', 'Generated an HSS/LMS key pair (hex, ' +
                  'not PEM). The Security header will carry a ' +
                  'dsig11:DEREncodedKeyValue rather than a ' +
                  'BinarySecurityToken, so a strict STS may refuse it.');
        saveState();
        autoBuildRequest();
      } catch (e) {
        log.error('generateKeys: ' + e.message);
        setStatus('wst_call_status', 'Key generation error: ' + e.message);
      }
    }, 20);
    log.debug("Leaving generateKeys(). Post-quantum.");
    return false;
  }
  var bits = parseInt(val('wst_key_bits'), 10) || 2048;
  setStatus('wst_call_status', 'Generating ' + bits + '-bit RSA key pair…');
  setTimeout(async function () {
    try {
      var kp = xd.generateRsaKeyPair(bits);
      var certPem = await x509.selfSignedCertPem({
        subject: 'CN=ws-trust-debugger-client',
        publicPem: kp.publicKeyPem,
        privatePem: kp.privateKeyPem,
        desc: { kind: 'rsa', hash: 'SHA-256' },
        profile: REQUESTOR_CERT_PROFILE
      });
      setVal('wst_sp_private_key', kp.privateKeyPem);
      setVal('wst_sp_cert', certPem);
      setStatus('wst_call_status', 'Key pair generated.');
      saveState();
      autoBuildRequest();
    } catch (e) {
      log.error('generateKeys: ' + e.message);
      setStatus('wst_call_status', 'Key generation error: ' + e.message);
    }
  }, 20);
  log.debug("Leaving generateKeys().");
  return false;
}

function triggerDownload(filename, data, mime) {
  log.debug("Entering triggerDownload().");
  var blob = new Blob([data], { type: mime || 'application/octet-stream' });
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
  setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  log.debug("Leaving triggerDownload().");
}
function downloadKeys() {
  log.debug("Entering downloadKeys().");
  var priv = val('wst_sp_private_key');
  if (!priv) {
    setStatus('wst_call_status', 'Generate a key pair first.');
    log.debug("Leaving downloadKeys().");
    return false;
  }
  triggerDownload('wstrust-client-key.pem', priv, 'application/x-pem-file');
  triggerDownload('wstrust-client-cert.pem', val('wst_sp_cert'),
                  'application/x-pem-file');
  log.debug("Leaving downloadKeys().");
  return false;
}

// Import a SAML assertion from the SAML workflow's last response (saved by
// saml_response.js under 'saml_last_response'); extract the <Assertion>.
function importSamlAssertion() {
  log.debug("Entering importSamlAssertion().");
  var saved = '';
  try {
    saved = (window.localStorage &&
        localStorage.getItem('saml_last_response')) || '';
  } catch (e) {
    saved = '';
  }
  if (!saved) {
    setStatus('wst_config_status', 'No SAML response found — run a SAML SSO ' +
              'first (SAML Debugger), or paste an assertion manually.');
    log.debug("Leaving importSamlAssertion().");
    return false;
  }
  try {
    var doc = new DOMParser().parseFromString(saved, 'application/xml');
    var assertion = doc.getElementsByTagNameNS('*', 'Assertion')[0];
    if (!assertion) {
      setStatus('wst_config_status',
                'No <Assertion> in the last SAML response.');
      log.debug("Leaving importSamlAssertion().");
      return false;
    }
    setVal('wst_saml_token', new XMLSerializer().serializeToString(assertion));
    el('wst_cred_mode').value = 'saml';
    onCredModeChange();
    setStatus('wst_config_status',
              'Imported SAML assertion from the SAML workflow.');
  } catch (e) {
    log.error('importSamlAssertion: ' + e.message);
    setStatus('wst_config_status', 'Import failed: ' + e.message);
  }
  log.debug("Leaving importSamlAssertion().");
  return false;
}

// ---------------------------------------------------------------------------
// SOAP RequestSecurityToken construction.
// ---------------------------------------------------------------------------
function nowPlusMinutes(mins) {
  log.debug("Entering nowPlusMinutes().");
  var d = new Date(Date.now() + (mins || 0) * 60000);
  log.debug("Leaving nowPlusMinutes().");
  return d.toISOString();
}

function tokenTypeUri() {
  log.debug("Entering tokenTypeUri().");
  log.debug("Leaving tokenTypeUri().");
  return wm.tokenTypeUri(val('wst_token_type'), val('wst_trust_version'));
}

// The credential element that goes inside <wsse:Security> (UsernameToken, an
// embedded SAML assertion, or nothing).
function buildSecurityCredential() {
  log.debug("Entering buildSecurityCredential().");
  var mode = val('wst_cred_mode');
  if (mode === 'usernametoken') {
    var user = val('wst_username');
    var pass = val('wst_password');
    var pwType = val('wst_password_type') || PW_TEXT;
    if (pwType === PW_DIGEST) {
      var nonce = forge.random.getBytesSync(16);
      var created = new Date().toISOString();
      var md = forge.md.sha1.create();
      md.update(nonce + created + forge.util.encodeUtf8(pass));
      var digest = forge.util.encode64(md.digest().getBytes());
      log.debug("Leaving buildSecurityCredential().");
      return '<wsse:UsernameToken wsu:Id="_ut">' +
        '<wsse:Username>' + xmlEscape(user) + '</wsse:Username>' +
        '<wsse:Password Type="' + PW_DIGEST + '">' + digest +
            '</wsse:Password>' +
        '<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">' + forge.util.encode64(nonce) + '</wsse:Nonce>' +
        '<wsu:Created>' + created + '</wsu:Created>' +
        '</wsse:UsernameToken>';
    }
    log.debug("Leaving buildSecurityCredential().");
    return '<wsse:UsernameToken wsu:Id="_ut">' +
      '<wsse:Username>' + xmlEscape(user) + '</wsse:Username>' +
      '<wsse:Password Type="' + PW_TEXT + '">' + xmlEscape(pass) +
          '</wsse:Password>' +
      '</wsse:UsernameToken>';
  }
  if (mode === 'saml') {
    // Embed the assertion XML as-is (already an element).
    log.debug("Leaving buildSecurityCredential().");
    return val('wst_saml_token').trim();
  }
  log.debug("Leaving buildSecurityCredential().");
  return '';
}

function buildRstBody() {
  log.debug("Entering buildRstBody().");
  log.debug("Leaving buildRstBody().");
  return wm.buildRst({
    version: val('wst_trust_version'),
    operation: val('wst_operation'),
    tokenType: val('wst_token_type'),
    keyType: val('wst_key_type'),
    keySize: val('wst_key_size'),
    appliesTo: val('wst_applies_to'),
    lifetimeMinutes: val('wst_lifetime_minutes'),
    claims: val('wst_claims'),
    useOnBehalfOf: checked('wst_use_onbehalfof'),
    onBehalfOf: val('wst_onbehalfof'),
    useActAs: checked('wst_use_actas'),
    actAs: val('wst_actas'),
    targetToken: val('wst_target_token')
  });
}

function soapEnvelopeNs() {
  log.debug("Entering soapEnvelopeNs().");
  log.debug("Leaving soapEnvelopeNs().");
  return val('wst_soap_version') === '1.1' ? SOAP11_NS : SOAP12_NS;
}

// Build the full SOAP envelope (unsigned/unencrypted). Body and Timestamp carry
// wsu:Id attributes so signing can reference them without mutating the tree.
function buildSoapEnvelope() {
  log.debug("Entering buildSoapEnvelope().");
  var soapNs = soapEnvelopeNs();
  var op = val('wst_operation');
  var headerParts = [];

  if (checked('wst_wsa_support')) {
    var action = val('wst_wsa_action') || wsaActionUri(op);
    var to = val('wst_wsa_to') || val('wst_sts_url');
    var msgId = val('wst_wsa_messageid') || ('urn:uuid:' + xd.genId().slice(1));
    var replyTo = val('wst_wsa_replyto') || WSA_ANON;
    headerParts.push('<wsa:Action>' + xmlEscape(action) + '</wsa:Action>');
    headerParts.push('<wsa:MessageID>' + xmlEscape(msgId) + '</wsa:MessageID>');
    if (to) headerParts.push('<wsa:To wsu:Id="_to">' + xmlEscape(to) +
        '</wsa:To>');
    headerParts.push('<wsa:ReplyTo><wsa:Address>' + xmlEscape(replyTo) +
                     '</wsa:Address></wsa:ReplyTo>');
    var from = val('wst_wsa_from').trim();
    if (from) headerParts.push('<wsa:From><wsa:Address>' + xmlEscape(from) +
        '</wsa:Address></wsa:From>');
  }

  var secParts = [];
  if (checked('wst_add_timestamp')) {
    secParts.push('<wsu:Timestamp wsu:Id="_timestamp"><wsu:Created>' +
                  nowPlusMinutes(0) + '</wsu:Created><wsu:Expires>' +
                  nowPlusMinutes(5) + '</wsu:Expires></wsu:Timestamp>');
  }
  var cred = buildSecurityCredential();
  if (cred) secParts.push(cred);
  var securityHeader = secParts.length
    ? '<wsse:Security xmlns:wsse="' + WSSE_NS + '" xmlns:wsu="' + WSU_NS +
        '" soap:mustUnderstand="' + (soapNs === SOAP11_NS ? '1' : 'true') +
        '">' + secParts.join('') + '</wsse:Security>'
    : '';

  var header = (headerParts.length || securityHeader)
    ? '<soap:Header>' + headerParts.join('') + securityHeader + '</soap:Header>'
    : '';

  log.debug("Leaving buildSoapEnvelope().");
  return '<soap:Envelope xmlns:soap="' + soapNs + '" xmlns:wsa="' + WSA_NS +
      '" xmlns:wsu="' + WSU_NS + '">' +
    header +
    '<soap:Body wsu:Id="_body">' + buildRstBody() + '</soap:Body>' +
    '</soap:Envelope>';
}

// ---------------------------------------------------------------------------
// WS-Security message signing (XML-DSIG, detached signature in the Security
// header referencing the Body and — optionally — the Timestamp by wsu:Id).
// Uses the shared exclusive-C14N + RSA-SHA* primitives in xmldsig.js.
// ---------------------------------------------------------------------------
function firstByLocal(root, name) {
  log.debug("Entering firstByLocal().");
  var els = root.getElementsByTagNameNS('*', name);
  log.debug("Leaving firstByLocal().");
  return els.length ? els[0] : null;
}

function signWsSecurity(soapXml) {
  log.debug("Entering signWsSecurity().");
  var priv = val('wst_sp_private_key');
  if (!priv) throw new Error('Signing is enabled but there is no client ' +
      'private key — generate a key pair.');
  var pqSpec = pqMethod();
  var keyOpts = pqSpec
    ? pqKeys.signingOptions(pqSpec, priv, val('wst_sp_cert'),
        xdPqc.signerFor, function (next) {
          setVal('wst_sp_private_key', pqBytesToHex(next));
        }, val('wst_sp_key_password'))
    : classicalSigningKey(priv);
  log.debug("Leaving signWsSecurity().");
  return xd.signWsSecurity(soapXml, Object.assign({
    sigAlg: val('wst_sig_alg') || xd.SIG_ALG_RSA_SHA256,
    signTimestamp: checked('wst_sign_timestamp'),
    signHeaders: checked('wst_sign_headers')
  }, keyOpts));
}

// The classical signing key and certificate, read in whatever form they were
// pasted or imported (#639): the key as PKCS#8, PKCS#1, SEC1, an encrypted
// PKCS#8 or OpenSSL-encrypted key with the Key Password field, or bare
// base64 DER; the certificate as PEM (a chain after it is kept and ignored
// here) or bare base64 DER. The key has to be the Signature Algorithm's kind
// — RSA, EC for ECDSA, Ed25519 / Ed448 for EdDSA — and a mismatch is named
// here rather than failing deep inside the signer.
function classicalSigningKey(text) {
  log.debug("Entering classicalSigningKey().");
  var read = keyImport.readPrivateKey(text, val('wst_sp_key_password'));
  var spec = xd.SIG_METHODS[val('wst_sig_alg') || xd.SIG_ALG_RSA_SHA256] ||
      { family: 'rsa', label: 'RSA' };
  var want = { rsa: 'rsa', ecdsa: 'ec', eddsa: 'okp' }[spec.family];
  if (read.key.type !== want ||
      (spec.family === 'eddsa' && read.key.curve !== spec.curve)) {
    log.debug("Leaving classicalSigningKey(). Not the method's key type.");
    var hint = read.key.type === 'rsa' ? 'an RSA method'
      : read.key.type === 'ec' ? 'an ECDSA method'
      : read.key.type === 'okp' ? 'the EdDSA ' + read.key.curve + ' method'
      : 'a post-quantum method';
    throw new Error('The private key is ' + read.description + ' and the ' +
        'Signature Algorithm is ' + spec.label + '. Choose ' + hint +
        ' for this key, or load a key of the method\'s kind.');
  }
  var certs = keyImport.readCertificates(val('wst_sp_cert'));
  if (!certs.length) {
    log.debug("Leaving classicalSigningKey(). No certificate.");
    throw new Error('No signing certificate: paste one (PEM or base64 DER), ' +
                    'load a certificate file, or import a PKCS#12.');
  }
  log.debug("Leaving classicalSigningKey(). " + read.description);
  return { privateKeyPem: read.pem, certPem: certs[0] };
}

// The recipient certificate, PEM or bare base64 DER, as one PEM.
function encryptionCertificatePem() {
  log.debug("Entering encryptionCertificatePem().");
  var certs = keyImport.readCertificates(val('wst_enc_cert'));
  if (!certs.length) {
    log.debug("Leaving encryptionCertificatePem(). None.");
    throw new Error('No encryption certificate: paste the recipient\'s ' +
                    'certificate (PEM or base64 DER) or load its file.');
  }
  log.debug("Leaving encryptionCertificatePem().");
  return certs[0];
}

// Read a certificate file (.pem, .crt, .cer — PEM or DER, a bundle kept
// whole) into a field, in the browser.
function loadCertificateFile(input, fieldId) {
  log.debug("Entering loadCertificateFile(). " + fieldId);
  var file = input && input.files && input.files[0];
  if (!file) {
    log.debug("Leaving loadCertificateFile(). No file.");
    return false;
  }
  var reader = new FileReader();
  reader.onload = function () {
    try {
      var pems = keyImport.readCertificates(new Uint8Array(reader.result));
      if (!pems.length) {
        setStatus('wst_call_status', file.name + ' holds no certificate.');
        return;
      }
      setVal(fieldId, pems.join(''));
      saveState();
      autoBuildRequest();
      var leafKey = keyImport.describeCertificateKey(pems[0]);
      setStatus('wst_call_status', 'Loaded ' + pems.length +
                ' certificate(s) from ' + file.name +
                (leafKey ? ' (the first carries an ' + leafKey + ' key)'
                         : '') + '.');
    } catch (e) {
      log.debug("Caught in loadCertificateFile(): " + e.message);
      setStatus('wst_call_status', file.name + ': ' + e.message);
    }
  };
  reader.readAsArrayBuffer(file);
  log.debug("Leaving loadCertificateFile().");
  return false;
}

// Read a private key file (PEM or DER) into the Private Key field.
function loadKeyFile(input) {
  log.debug("Entering loadKeyFile().");
  var file = input && input.files && input.files[0];
  if (!file) {
    log.debug("Leaving loadKeyFile(). No file.");
    return false;
  }
  var reader = new FileReader();
  reader.onload = function () {
    var bytes = new Uint8Array(reader.result);
    var text = new TextDecoder().decode(bytes);
    if (/-----BEGIN /.test(text)) {
      setVal('wst_sp_private_key', text.trim());
    } else {
      // A DER key: kept as bare base64, which the reader accepts.
      setVal('wst_sp_private_key', forge.util.encode64(
          forge.util.binary.raw.encode(bytes)));
    }
    saveState();
    autoBuildRequest();
    setStatus('wst_call_status', 'Loaded ' +
              keyImport.describePrivateKey(val('wst_sp_private_key'),
                                           val('wst_sp_key_password')) +
              ' from ' + file.name + '.');
  };
  reader.readAsArrayBuffer(file);
  log.debug("Leaving loadKeyFile().");
  return false;
}

// Import a PKCS#12 (.p12 / .pfx) into the signing key pair, in the browser:
// the private key as PKCS#8, the certificate that carries its public half
// first in the Certificate field, and the rest of the file's chain after it.
function importSigningP12() {
  log.debug("Entering importSigningP12().");
  var input = el('wst_sp_p12');
  var file = input && input.files && input.files[0];
  if (!file) {
    setStatus('wst_call_status', 'Choose a .p12 / .pfx file first.');
    log.debug("Leaving importSigningP12(). No file.");
    return false;
  }
  var reader = new FileReader();
  reader.onload = function () {
    try {
      var p12 = keyImport.readPkcs12(new Uint8Array(reader.result),
                                     val('wst_sp_p12_password'));
      setVal('wst_sp_private_key', p12.privateKeyPem);
      setVal('wst_sp_key_password', '');
      setVal('wst_sp_cert', [p12.certPem].concat(p12.chainPems)
        .filter(Boolean).join(''));
      setVal('wst_sp_p12_password', '');
      saveState();
      autoBuildRequest();
      setStatus('wst_call_status', 'Imported the ' + p12.description +
                ' key' + (p12.friendlyName ? ' "' + p12.friendlyName + '"'
                                           : '') +
                ' and ' + (p12.certPem ? 1 + p12.chainPems.length : 0) +
                ' certificate(s) from ' + file.name + '.' +
                (p12.notes.length ? ' ' + p12.notes.join(' ') : ''));
    } catch (e) {
      log.debug("Caught in importSigningP12(): " + e.message);
      setStatus('wst_call_status', 'PKCS#12 import failed: ' + e.message);
    }
  };
  reader.readAsArrayBuffer(file);
  log.debug("Leaving importSigningP12().");
  return false;
}

// Encrypt the SOAP Body content with XML Encryption, after any signature.
// Replaces the RST inside <soap:Body> with an <xenc:EncryptedData>; iya-sts
// opens it for an application that accepts encrypted elements
// (wstrustAcceptEncryptedElements, or a request map naming the Body).
function encryptSoapBody(soapXml) {
  log.debug("Entering encryptSoapBody().");
  var doc = new DOMParser().parseFromString(soapXml, 'application/xml');
  var body = firstByLocal(doc, 'Body');
  if (!body) throw new Error('No <soap:Body> to encrypt.');
  var rst = null, c = body.firstChild;
  while (c) { if (c.nodeType === 1) { rst = c; break; } c = c.nextSibling; }
  if (!rst) throw new Error('No RST element in the body to encrypt.');
  var rstXml = new XMLSerializer().serializeToString(rst);
  // AN ML-KEM RECIPIENT (RFC 9935 certificate, SPKI or hex) is
  // encapsulated to whatever the Key Transport menu says — RSA transport
  // cannot reach it — in iya-sts's wire form (pq_xml_keys.js); any other
  // recipient takes the menu's method, as before.
  var encXml = xd.encryptXml(rstXml, encryptionOptions(val('wst_enc_type')));
  var encNode = doc.importNode(new DOMParser().parseFromString(encXml,
      'application/xml').documentElement, true);
  body.replaceChild(encNode, rst);
  log.debug("Leaving encryptSoapBody().");
  return new XMLSerializer().serializeToString(doc);
}

// The XML Encryption options the menus name, for an EncryptedData of `type`
// (the menu's for the Body; always Element for a header block).
function encryptionOptions(type) {
  log.debug("Entering encryptionOptions().");
  var kem = pqKeys.kemEncryptionOptions(val('wst_enc_cert'), xdPqc.kemFor);
  log.debug("Leaving encryptionOptions().");
  return kem ? {
    dataAlg: val('wst_enc_data_alg'),
    keyAlg: kem.keyAlg,
    kem: kem.kem,
    kemPublicKey: kem.kemPublicKey,
    type: type,
    c14nMode: val('wst_enc_c14n')
  } : {
    certPem: encryptionCertificatePem(),
    dataAlg: val('wst_enc_data_alg'),
    keyAlg: val('wst_enc_key_alg'),
    type: type,
    c14nMode: val('wst_enc_c14n'),
    digest: val('wst_enc_digest'),
    mgf: val('wst_enc_mgf')
  };
}

// Encrypt every SOAP header block but the wsse:Security header, after any
// signature: each becomes a WS-Security 1.1 <wsse11:EncryptedHeader> holding
// an Element <xenc:EncryptedData> with its own EncryptedKey, the shape
// iya-sts opens (ws_encryption.ts) and writes in its own answers. A signed
// block's wsu:Id is inside the ciphertext; the receiver decrypts the
// EncryptedHeader back into that block before it checks the signature.
var WSSE11_NS = 'http://docs.oasis-open.org/wss/oasis-wss-wssecurity-' +
    'secext-1.1.xsd';
var WSU_NS = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-' +
    'wssecurity-utility-1.0.xsd';
function encryptSoapHeaders(soapXml) {
  log.debug("Entering encryptSoapHeaders().");
  var doc = new DOMParser().parseFromString(soapXml, 'application/xml');
  var header = null, top = doc.documentElement.firstChild;
  while (top) {
    if (top.nodeType === 1 && top.localName === 'Header') {
      header = top;
      break;
    }
    top = top.nextSibling;
  }
  if (!header) {
    log.debug("Leaving encryptSoapHeaders(). No header.");
    throw new Error('No <soap:Header> to encrypt — add WS-Addressing ' +
        'headers.');
  }
  var blocks = [], c = header.firstChild;
  while (c) {
    if (c.nodeType === 1 && c.localName !== 'Security') blocks.push(c);
    c = c.nextSibling;
  }
  if (!blocks.length) {
    log.debug("Leaving encryptSoapHeaders(). Nothing but Security.");
    throw new Error('No header block but wsse:Security to encrypt — add ' +
        'WS-Addressing headers.');
  }
  var options = encryptionOptions('http://www.w3.org/2001/04/xmlenc#Element');
  blocks.forEach(function (block, i) {
    var encXml = xd.encryptXml(new XMLSerializer().serializeToString(block),
        options);
    var encNode = doc.importNode(new DOMParser().parseFromString(encXml,
        'application/xml').documentElement, true);
    var holder = doc.createElementNS(WSSE11_NS, 'wsse11:EncryptedHeader');
    var r = new Uint8Array(4);
    window.crypto.getRandomValues(r);
    holder.setAttributeNS(WSU_NS, 'wsu:Id', 'eh-' + (i + 1) + '-' +
        Array.prototype.map.call(r, function (x) {
          return ('0' + x.toString(16)).slice(-2);
        }).join(''));
    holder.appendChild(encNode);
    header.replaceChild(holder, block);
  });
  log.debug("Leaving encryptSoapHeaders().");
  return new XMLSerializer().serializeToString(doc);
}

// Apply the selected signing/encryption to a freshly-built envelope.
function buildFinalRequest() {
  log.debug("Entering buildFinalRequest().");
  var xml = buildSoapEnvelope();
  if (checked('wst_sign_request')) xml = signWsSecurity(xml);
  if (checked('wst_encrypt_request')) {
    xml = encryptSoapBody(xml);
    if (checked('wst_encrypt_headers')) xml = encryptSoapHeaders(xml);
  }
  log.debug("Leaving buildFinalRequest().");
  return xml;
}

// ---------------------------------------------------------------------------
// Auto-rebuild the Generated Request field on any change.
// ---------------------------------------------------------------------------
function autoBuildRequest() {
  log.debug("Entering autoBuildRequest().");
  try {
    buildRequestUi();
  } catch (e) {
    log.error('autoBuildRequest: ' + e.message);
  }
  log.debug("Leaving autoBuildRequest().");
  return false;
}
function buildRequestUi() {
  log.debug("Entering buildRequestUi().");
  try {
    var xml = buildFinalRequest();
    setVal('wst_generated_request', formatXml(xml));
    var op = val('wst_operation');
    var signing = checked('wst_sign_request');
    var encrypting = checked('wst_encrypt_request');
    var bits = (signing ? 'signed' +
        (checked('wst_sign_headers') ? ' with headers' : '') : 'unsigned') +
        (encrypting ? ' + encrypted body' +
        (checked('wst_encrypt_headers') ? ' and headers' : '') : '');
    var msg = 'Built ' + op + ' RequestSecurityToken (' + bits + ').';
    setStatus('wst_call_status', msg);
  } catch (e) {
    log.error('buildRequestUi: ' + e.message);
    setStatus('wst_call_status', 'Build failed: ' + e.message);
  }
  log.debug("Leaving buildRequestUi().");
  return false;
}

// Minimal, dependency-free XML pretty-printer (shared shape with
// saml_response.js).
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

// ---------------------------------------------------------------------------
// Send the request to the STS (frontend fetch or backend proxy), stash the
// exchange, and navigate to the response page.
// ---------------------------------------------------------------------------
function useBackend() {
  log.debug("Entering useBackend().");
  log.debug("Leaving useBackend().");
  return appconfig.backendAvailable !== false &&
      checked('wst_initiateFromBackEnd');
}

function contentTypeFor(soapVersion, action) {
  log.debug("Entering contentTypeFor().");
  if (soapVersion === '1.1') {
    log.debug("Leaving contentTypeFor().");
    return 'text/xml; charset=utf-8';
  }
  log.debug("Leaving contentTypeFor().");
  return 'application/soap+xml; charset=utf-8' + (action ? ('; action="' +
      action + '"') : '');
}

function stashAndGo(requestXml, responseXml, httpStatus, historyId) {
  log.debug("Entering stashAndGo().");
  var meta = {
    operation: val('wst_operation'),
    trustVersion: val('wst_trust_version'),
    trustNs: trustNs(),
    tokenType: tokenTypeUri(),
    keyType: keyTypeUri(val('wst_key_type')),
    appliesTo: val('wst_applies_to'),
    soapVersion: val('wst_soap_version'),
    stsUrl: val('wst_sts_url'),
    httpStatus: httpStatus,
    // The pending Operations History entry this exchange answers, so the
    // response page resolves exactly the right row.
    historyId: historyId || null,
    sentAt: new Date().toISOString()
  };
  try {
    if (window.localStorage) {
      localStorage.setItem(EXCHANGE_KEY,
                           JSON.stringify({ requestXml: requestXml,
                           responseXml: responseXml, meta: meta }));
    }
  } catch (e) {
    log.error('stash: ' + e.message);
  }
  window.location.assign('/wstrust_response.html');
  log.debug("Leaving stashAndGo().");
}


// ---------------------------------------------------------------------------
// Operations History — every attempted call to the STS, in the shared log that
// wstrust_response.html resolves. A dispatched request is recorded as "Sent",
// not as a success: whether the STS issued a token or returned a SOAP Fault is
// only known once the response is rendered. Anything that fails before the
// request leaves the browser is a Failure here, with its reason.
// ---------------------------------------------------------------------------
var OPERATION_LABEL = { issue: 'Issue', renew: 'Renew', validate: 'Validate',
    cancel: 'Cancel' };

// Who the request is made as: the UsernameToken user, or the credential kind
// when there is no username to show.
function currentUser() {
  log.debug("Entering currentUser().");
  var mode = val('wst_cred_mode');
  if (mode === 'usernametoken') {
    log.debug("Leaving currentUser().");
    return val('wst_username') || '(no username)';
  }
  if (mode === 'saml') {
    log.debug("Leaving currentUser().");
    return '(SAML token)';
  }
  // No credential but a signed request: the signer certificate's subject IS
  // who the request is made as (an STS that authenticates the requestor by
  // the message signature, iya-sts's Credential None), and it is known
  // before the call, so the log names it rather than "(anonymous)".
  if (checked('wst_sign_request')) {
    var signer = signerSubject(val('wst_sp_cert'));
    if (signer) {
      log.debug("Leaving currentUser(). The signer.");
      return signer;
    }
  }
  log.debug("Leaving currentUser().");
  return '(anonymous)';
}

// The subject of the signing certificate (PEM or bare base64 DER), as
// "CN=alice", or the whole DN when it has no CN; '' when there is none.
// Read from the ASN.1 rather than forge.pki.certificateFromPem(), which
// refuses a certificate whose key is not RSA — an ML-DSA, SLH-DSA or EC
// signer's subject is read the same way.
function signerSubject(certText) {
  log.debug("Entering signerSubject().");
  if (!certText || !String(certText).trim()) {
    log.debug("Leaving signerSubject(). No certificate.");
    return '';
  }
  try {
    // The first certificate only: a chain pasted after it is not the signer.
    var first = String(certText).match(
        /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
    var b64 = xd.certPemToB64(first ? first[0] : String(certText));
    var cert = forge.asn1.fromDer(forge.util.decode64(b64));
    var tbs = cert.value[0].value;
    // tbsCertificate: [0] version (explicit, optional), serial, signature,
    // issuer, validity, subject, ...
    var at = (tbs[0].tagClass === forge.asn1.Class.CONTEXT_SPECIFIC) ? 1 : 0;
    var rdns = forge.pki.RDNAttributesAsArray(tbs[at + 4]);
    var cn = rdns.filter(function (a) {
      return a.shortName === 'CN';
    })[0];
    var out = cn ? 'CN=' + cn.value : rdns.map(function (a) {
      return (a.shortName || a.type) + '=' + a.value;
    }).join(', ');
    log.debug("Leaving signerSubject().");
    return out;
  } catch (e) {
    log.debug("Caught in signerSubject(): " + ((e && e.message) || e));
    log.debug("Leaving signerSubject(). Unreadable.");
    return '';
  }
}

function historyEntry(result, detail) {
  log.debug("Entering historyEntry().");
  var op = val('wst_operation');
  log.debug("Leaving historyEntry().");
  return {
    operation: OPERATION_LABEL[op] || op,
    version: val('wst_trust_version'),
    user: currentUser(),
    endpoint: val('wst_sts_url'),
    result: result,
    detail: detail || ''
  };
}

function opFailure(reason) {
  log.debug("Entering opFailure().");
  history.record(historyEntry(history.FAILURE, reason));
  renderOperationHistory();
  log.debug("Leaving opFailure().");
  return false;
}
function opSent(detail) {
  log.debug("Entering opSent().");
  var id = history.record(historyEntry(history.SENT, detail));
  renderOperationHistory();
  log.debug("Leaving opSent().");
  return id;
}
function opFailed(id, reason) {
  log.debug("Entering opFailed().");
  if (id) history.update(id, history.FAILURE, reason);
  renderOperationHistory();
  log.debug("Leaving opFailed().");
  return false;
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

function callSts() {
  log.debug("Entering callSts().");
  var url = val('wst_sts_url').trim();
  if (!url) {
    setStatus('wst_call_status', 'Enter the STS endpoint URL first.');
    log.debug("Leaving callSts().");
    return opFailure('no STS endpoint URL.');
  }
  var op = val('wst_operation');
  if (op !== 'issue' && !val('wst_target_token').trim()) {
    setStatus('wst_call_status', 'The ' + op + ' operation needs a Target ' +
              'Token — paste the token from a prior Issue.');
    log.debug("Leaving callSts().");
    return opFailure('the ' + op + ' operation needs a Target Token.');
  }
  var soapVersion = val('wst_soap_version') || '1.2';
  var action = val('wst_wsa_action') || wsaActionUri(op);

  var soap;
  try {
    soap = buildFinalRequest();
  } catch (e) {
    setStatus('wst_call_status', 'Build failed: ' + e.message);
    log.debug("Leaving callSts().");
    return opFailure('build failed: ' + e.message);
  }

  setStatus('wst_call_status', 'Sending ' + op + ' request to the STS…');

  if (useBackend()) {
    fetch(appconfig.apiUrl + '/wstrust', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: url, soap: soap, soapVersion: soapVersion, action: action,
        sslValidate: checked('wst_ssl_validate')
      })
    })
      .then(function (r) { return r.json()
          .then(function (j) { if (!r.ok) { throw new Error(j && j.error ?
          j.error : ('HTTP ' + r.status)); } return j; }); })
      .then(function (j) { stashAndGo(soap, j.body || '', j.status,
          opSent('sent to ' + url + ' (backend)')); })
      .catch(function (e) {
        log.error('callSts backend: ' + e.message);
        setStatus('wst_call_status', 'STS call failed: ' + e.message);
        opFailure(e.message);
      });
    log.debug("Leaving callSts().");
    return false;
  }

  // Frontend (direct browser) — subject to the STS's CORS policy.
  var headers = { 'Content-Type': contentTypeFor(soapVersion, action) };
  if (soapVersion === '1.1') headers['SOAPAction'] = '"' + action + '"';
  fetch(url, { method: 'POST', headers: headers, body: soap })
    .then(function (r) { return r.text()
        .then(function (t) { return { status: r.status, body: t }; }); })
    .then(function (res) { stashAndGo(soap, res.body || '', res.status,
        opSent('sent to ' + url + ' (frontend)')); })
    .catch(function (e) {
      log.error('callSts frontend: ' + e.message);
      setStatus('wst_call_status', 'STS call failed: ' + e.message +
                ' — a cross-origin SOAP endpoint often blocks direct browser ' +
                'calls (CORS); switch to backend routing.');
      opFailure(e.message + ' (CORS, if routed through the browser)');
    });
  log.debug("Leaving callSts().");
  return false;
}

// ---------------------------------------------------------------------------
// Misc UI (shared shapes with saml_request.js).
// ---------------------------------------------------------------------------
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
function togglePane(bodyId) {
  log.debug("Entering togglePane().");
  var b = el(bodyId);
  if (b) b.style.display = (b.style.display === 'none') ? 'block' : 'none';
  log.debug("Leaving togglePane().");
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
function viewCertificate(fieldId) {
  log.debug("Entering viewCertificate().");
  var pem = val(fieldId);
  if (!pem) {
    setStatus('wst_call_status', 'No certificate to view yet.');
    log.debug("Leaving viewCertificate().");
    return false;
  }
  certViewer.show(pem);
  log.debug("Leaving viewCertificate().");
  return false;
}

// Static (backend-less) build: no API proxy, so the STS call must be made from
// the browser. Force the Front radio on and disable the Back radio, mirroring
// the OAuth2 debugger's enforceBackendAvailability().
function enforceBackendAvailability() {
  log.debug("Entering enforceBackendAvailability().");
  if (appconfig.backendAvailable === false) {
    var front = el('wst_initiateFromFrontEnd');
    var back = el('wst_initiateFromBackEnd');
    if (front) front.checked = true;
    if (back) { back.checked = false; back.disabled = true; }
  }
  log.debug("Leaving enforceBackendAvailability().");
}

function setReturnLink() {
  log.debug("Entering setReturnLink().");
  var link = el('return_link');
  if (link) link.setAttribute('href', '/index.html');
  log.debug("Leaving setReturnLink().");
}

window.onload = function () {
  // The sixteen post-quantum SignatureMethods, from the registry. See
  // client/src/xmldsig_pqc.js and docs/v0.9.6/xmldsig-pqc.md.
  xdPqc.appendSignatureOptions(document.getElementById('wst_sig_alg'),
      xd.SIG_METHODS, xd.PQ_SIG_URIS);
  log.debug('Entering onload().');
  restoreState();
  setReturnLink();
  renderOperationHistory();
  // Reflect the restored preference: if saving was turned off in an earlier
  // session, the note belongs back on the page, and a key pair written before
  // that has to go.
  if (!keyPairMayBeStored()) forgetStoredKeyPair();
  renderKeyPairStorageNote();

  // Seed the STS URL default if nothing stored yet.
  if (!val('wst_sts_url') &&
      appconfig.wstrustStsUrlDefault) setVal('wst_sts_url',
      appconfig.wstrustStsUrlDefault);
  // Fall back to HTML defaults for blank fields (fresh page).
  ['wst_applies_to', 'wst_username', 'wst_password'].forEach(function (id) {
    var e = el(id);
    if (e && !e.value && e.defaultValue) e.value = e.defaultValue;
  });

  show('wst_backend_notice', appconfig.backendAvailable === false);
  enforceBackendAvailability();
  onCredModeChange();
  onSignChange();
  onEncryptChange();
  onWsaChange();
  onOnBehalfOfChange();
  onActAsChange();
  // onVersionChange() gates the version-specific options and calls
  // onOperationChange() (which refreshes wsa:Action and rebuilds the request).
  onVersionChange();

  var els = persistedEls();
  for (var i = 0; i < els.length; i++) {
    els[i].addEventListener('change', saveState);
    els[i].addEventListener('input', saveState);
    els[i].addEventListener('change', autoBuildRequest);
  }

  autoBuildRequest();
  log.debug("Leaving onload().");
};

module.exports = {
  onVersionChange,
  onOperationChange,
  onCredModeChange,
  onSignChange,
  onSaveKeyPairChange,
  onEncryptChange,
  onWsaChange,
  onOnBehalfOfChange,
  onActAsChange,
  generateKeys,
  downloadKeys,
  importSamlAssertion,
  buildRequestUi,
  callSts,
  viewCertificate,
  loadCertificateFile,
  loadKeyFile,
  importSigningP12,
  copyField,
  showTab,
  togglePane,
  clearOperationHistory
};
