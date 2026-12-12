// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: gnap.js
//
// The GNAP page. The proofs and the request builder live in
// gnap_client.js and have no DOM. This file is the only one that
// touches the page. A private key stays in this browser. The API
// relay receives a request that is already signed.

'use strict';

var bunyan = require("bunyan");
var engine = require("./gnap_client");
// The collapsible panes and the collapse / expand all switch. Every pane
// starts expanded on this page.
var panes = require("./panes");
// The HTTP tab of each pane that makes a call (OAuth2's drawing).
var httpView = require("./http_view");
// The named keys are stored through the secret-storage engine (#672): the
// storage model declares them a session key, so sessionSet() keeps them for
// this tab only and never in localStorage.
var secretStorage = require("./secret_storage");
// The access token's claims, one hook per claim (#672). claim_view.js escapes
// every value; DOMPurify is the second line before the markup is inserted.
var claimView = require("./claim_view");
var DOMPurify = require("dompurify");

var appconfig = {};
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  appconfig = {};
}

var log = bunyan.createLogger({
  name: "gnap",
  level: appconfig.logLevel || "info"
});
log.info("Log initialized. logLevel=" + log.level());

var API_URL = appconfig.apiUrl || "";
var KEY_STORAGE = "gnap_private_jwk";
// The mtls client certificate's private key. It follows the same
// save box as the JWK: cleared, it is removed at once and on load.
var MTLS_KEY_STORAGE = "gnap_mtls_key";
var STATE_STORAGE = "gnap_state";
// The named keys (#672): one private JWK per tier of a chain, so the page
// can sign hop by hop as each tier. Several private keys (a symmetric HS256
// one among them) in one place, so they are not kept like gnap_private_jwk:
// they go through secret_storage.js into sessionStorage, last as long as the
// tab, and only while the save box is ticked. Cleared, they are removed at
// once and on load, and the names then last only as long as the page.
var NAMED_KEYS_STORAGE = "gnap_named_keys";

var privateJwk = null;
// name -> private JWK, and the name of the key in use ("" for a key that
// was generated or pasted and not named).
var namedKeys = {};
var currentKeyName = "";

function status(text, warn) {
  log.debug("Entering status().");
  var node = document.getElementById("gnap_status");
  node.textContent = text || "";
  node.className = warn ? "gnap-warn" : "gnap-note";
  log.debug("Leaving status().");
}

function val(id) {
  log.debug("Entering val(). id=" + id);
  var node = document.getElementById(id);
  log.debug("Leaving val().");
  return node ? String(node.value || "") : "";
}

function setVal(id, text) {
  log.debug("Entering setVal(). id=" + id);
  var node = document.getElementById(id);
  if (node) {
    node.value = text === undefined || text === null ? "" : String(text);
  }
  log.debug("Leaving setVal().");
}

function checked(id) {
  log.debug("Entering checked(). id=" + id);
  var node = document.getElementById(id);
  log.debug("Leaving checked().");
  return !!(node && node.checked);
}

function record() {
  log.debug("Entering record().");
  if (val("gnap_proof") === "mtls") {
    log.debug("Leaving record(). Certificate.");
    return engine.recordFromCertificate(val("gnap_mtls_cert"),
      val("gnap_mtls_key"));
  }
  if (!privateJwk) {
    log.debug("Leaving record(). No key.");
    return null;
  }
  log.debug("Leaving record().");
  return engine.recordFromPrivateJwk(privateJwk, "");
}

function showKey(one, name) {
  log.debug("Entering showKey().");
  privateJwk = one.privateJwk;
  setVal("gnap_public", JSON.stringify(one.publicJwk, null, 2));
  setVal("gnap_private", JSON.stringify(one.privateJwk, null, 2));
  currentKeyName = name || "";
  var label = document.getElementById("gnap_key_current");
  if (label) {
    label.textContent = currentKeyName ? currentKeyName : "an unnamed key";
  }
  log.debug("Leaving showKey(). name=" + currentKeyName);
}

function persist() {
  log.debug("Entering persist().");
  var save = checked("gnap_save_keypair");
  if (save && privateJwk) {
    localStorage.setItem(KEY_STORAGE, JSON.stringify(privateJwk));
  } else {
    localStorage.removeItem(KEY_STORAGE);
  }
  secretStorage.sessionSet(window.sessionStorage, NAMED_KEYS_STORAGE,
    save && Object.keys(namedKeys).length ? JSON.stringify(namedKeys) : "");
  if (save && val("gnap_mtls_key").trim()) {
    localStorage.setItem(MTLS_KEY_STORAGE, val("gnap_mtls_key"));
  } else {
    localStorage.removeItem(MTLS_KEY_STORAGE);
  }
  var state = {
    saveKey: save,
    alg: val("gnap_alg"),
    grant: val("gnap_grant"),
    proof: val("gnap_proof"),
    via: val("gnap_via"),
    insecure: checked("gnap_insecure"),
    api: val("gnap_api"),
    request: val("gnap_request"),
    mtlsCertificate: val("gnap_mtls_cert"),
    display: val("gnap_display"),
    classId: val("gnap_class"),
    clientNonce: val("gnap_client_nonce"),
    asNonce: val("gnap_as_nonce"),
    continueUri: val("gnap_continue_uri"),
    continueToken: val("gnap_continue_token"),
    manageUri: val("gnap_manage_uri"),
    manageToken: val("gnap_manage_token"),
    accessToken: val("gnap_token"),
    existingToken: val("gnap_existing_token"),
    keyName: currentKeyName
  };
  localStorage.setItem(STATE_STORAGE, JSON.stringify(state));
  log.debug("Leaving persist().");
}

function loadState() {
  log.debug("Entering loadState().");
  var raw = localStorage.getItem(STATE_STORAGE);
  var state = {};
  if (raw) {
    try {
      state = JSON.parse(raw) || {};
    } catch (e) {
      log.debug("Caught in loadState(): " + e.message);
      state = {};
    }
  }
  if (state.alg) {
    setVal("gnap_alg", state.alg);
  }
  if (state.grant) {
    setVal("gnap_grant", state.grant);
  }
  if (state.proof) {
    setVal("gnap_proof", state.proof);
  }
  if (state.via) {
    setVal("gnap_via", state.via);
  }
  if (state.api) {
    setVal("gnap_api", state.api);
  }
  if (state.request) {
    setVal("gnap_request", state.request);
  }
  if (state.mtlsCertificate) {
    setVal("gnap_mtls_cert", state.mtlsCertificate);
  }
  if (state.display) {
    setVal("gnap_display", state.display);
  }
  if (state.classId) {
    setVal("gnap_class", state.classId);
  }
  setVal("gnap_client_nonce", state.clientNonce || "");
  setVal("gnap_as_nonce", state.asNonce || "");
  setVal("gnap_continue_uri", state.continueUri || "");
  setVal("gnap_continue_token", state.continueToken || "");
  setVal("gnap_manage_uri", state.manageUri || "");
  setVal("gnap_manage_token", state.manageToken || "");
  setVal("gnap_token", state.accessToken || "");
  setVal("gnap_existing_token", state.existingToken || "");
  var box = document.getElementById("gnap_save_keypair");
  box.checked = state.saveKey !== false;
  var insecure = document.getElementById("gnap_insecure");
  insecure.checked = state.insecure === true;
  if (box.checked) {
    var storedNames = secretStorage.sessionGet(window.sessionStorage,
      NAMED_KEYS_STORAGE);
    if (storedNames) {
      try {
        namedKeys = JSON.parse(storedNames) || {};
      } catch (e) {
        log.debug("Caught in loadState() named keys: " + e.message);
        namedKeys = {};
      }
    }
    var stored = localStorage.getItem(KEY_STORAGE);
    if (stored) {
      try {
        showKey(engine.recordFromPrivateJwk(JSON.parse(stored), ""),
          namedKeys[state.keyName] ? state.keyName : "");
      } catch (e) {
        log.debug("Caught in loadState() key: " + e.message);
      }
    }
    setVal("gnap_mtls_key", localStorage.getItem(MTLS_KEY_STORAGE) || "");
  } else {
    localStorage.removeItem(KEY_STORAGE);
    localStorage.removeItem(MTLS_KEY_STORAGE);
    secretStorage.sessionSet(window.sessionStorage, NAMED_KEYS_STORAGE, "");
  }
  renderNamedKeys();
  log.debug("Leaving loadState().");
}

function apiBase() {
  log.debug("Entering apiBase().");
  var typed = val("gnap_api").trim() || API_URL;
  log.debug("Leaving apiBase().");
  return String(typed).replace(/\/+$/, "");
}

async function generate() {
  log.debug("Entering generate().");
  try {
    showKey(await engine.generateKey(val("gnap_alg") || "ES256"));
    persist();
    status("Generated a " + val("gnap_alg") + " key. Register the " +
      "public key with the authorization server, or rely on a " +
      "development-mode server that accepts a new key.");
  } catch (e) {
    log.debug("Caught in generate(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving generate().");
  return false;
}

function usePasted() {
  log.debug("Entering usePasted().");
  try {
    var parsed = JSON.parse(val("gnap_private"));
    if (!parsed || !parsed.d && !parsed.k) {
      status("Paste a private JWK. It needs d, or k for a symmetric key.",
        true);
      log.debug("Leaving usePasted(). Not a private key.");
      return false;
    }
    showKey(engine.recordFromPrivateJwk(parsed, ""));
    if (parsed.alg) {
      setVal("gnap_alg", parsed.alg);
    }
    persist();
    status("Using the pasted key.");
  } catch (e) {
    log.debug("Caught in usePasted(): " + e.message);
    status("That private key is not JSON. " + e.message, true);
  }
  log.debug("Leaving usePasted().");
  return false;
}

function onSaveChange() {
  log.debug("Entering onSaveChange().");
  persist();
  status(checked("gnap_save_keypair")
    ? "The private key is stored in this browser."
    : "The private key was removed from this browser's storage.");
  log.debug("Leaving onSaveChange().");
  return false;
}

function newNonce() {
  log.debug("Entering newNonce().");
  var nonce = "n-" + Array.prototype.map.call(
    crypto.getRandomValues(new Uint8Array(8)), function (b) {
      var hex = b.toString(16);
      return hex.length === 1 ? "0" + hex : hex;
    }).join("");
  log.debug("Leaving newNonce().");
  return nonce;
}

function writeSample(build) {
  log.debug("Entering writeSample().");
  var nonce = newNonce();
  var finish = window.location.origin + "/gnap.html";
  setVal("gnap_request", JSON.stringify(build(finish, nonce), null, 2));
  setVal("gnap_client_nonce", nonce);
  persist();
  log.debug("Leaving writeSample().");
}

function fillSample() {
  log.debug("Entering fillSample().");
  writeSample(engine.sampleRequest);
  status("Sample request for subject information, which iya-sts " +
    "grants with no administrator involved. The finish URI is this " +
    "page, so an approval returns here with the interaction hash.");
  log.debug("Leaving fillSample().");
  return false;
}

function fillSsfSample() {
  log.debug("Entering fillSsfSample().");
  writeSample(engine.ssfSampleRequest);
  status("Sample request for an access token to iya-sts's Shared " +
    "Signals transmitter (ssf.read). iya-sts refuses it with " +
    "request_denied until an administrator declares ssf.read in the " +
    "application's oauthAllowedScope.");
  log.debug("Leaving fillSsfSample().");
  return false;
}

function requestBody() {
  log.debug("Entering requestBody().");
  var text = val("gnap_request").trim();
  if (!text) {
    log.debug("Leaving requestBody(). Empty.");
    throw new Error("The grant request is empty.");
  }
  var parsed;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    log.debug("Leaving requestBody(). Not JSON.");
    throw new Error("The grant request is not JSON. " + e.message);
  }
  var one = record();
  if (!one) {
    log.debug("Leaving requestBody(). No key.");
    throw new Error("Generate or paste a client key first.");
  }
  var displayName = val("gnap_display").trim();
  var display = displayName ? {
    name: displayName,
    uri: window.location.origin + "/gnap.html"
  } : null;
  log.debug("Leaving requestBody().");
  return engine.withClient(parsed, one, val("gnap_proof"), display,
    val("gnap_class").trim());
}

// THE HTTP TAB. Four panes make calls, and each shows its own last
// exchange: server (Discover), grant (Send grant request), continuation
// (Continue, Revoke grant, Rotate the client key) and call (Send).
var HTTP_CHANNELS = ["server", "grant", "continuation", "call"];

function showHttp(channel, view) {
  log.debug("Entering showHttp(). " + channel);
  httpView.drawHttpExchange(document.getElementById("gnap_http_" + channel),
      view, "Nothing has been sent from this pane yet.");
  var tab = document.getElementById("gnap_tab_http_" + channel);
  if (tab) {
    tab.textContent = "HTTP" + (view && view.response ?
        " (" + view.response.status + ")" :
        (view && view.failure ? " (no response)" : ""));
  }
  log.debug("Leaving showHttp().");
}

// One pane's Form / HTTP tabs.
function selectTab(channel, which) {
  log.debug("Entering selectTab(). " + channel + " " + which);
  ["form", "http"].forEach(function (one) {
    var on = one === which;
    var panel = document.getElementById("gnap_tabpanel_" + one + "_" +
        channel);
    var tab = document.getElementById("gnap_tab_" + one + "_" + channel);
    if (panel) {
      panel.className = "dbg-tabpanel" + (on ? "" : " dbg-tabpanel-off");
    }
    if (tab) {
      tab.className = "dbg-tab" + (on ? " dbg-tab-on" : "");
      tab.setAttribute("aria-selected", on ? "true" : "false");
    }
  });
  log.debug("Leaving selectTab().");
  return false;
}

async function deliver(prepared, channel) {
  log.debug("Entering deliver(). " + (channel || ""));
  var started = Date.now();
  if (prepared.mtls && val("gnap_via") === "browser") {
    log.debug("Leaving deliver(). mtls needs the API.");
    throw new Error("The mtls proof is the TLS client certificate, and " +
      "a browser cannot choose which one a request presents. Send it " +
      "through the API.");
  }
  if (val("gnap_via") === "browser") {
    var direct = null;
    try {
      direct = await fetch(prepared.url, {
        method: prepared.method,
        headers: prepared.headers,
        body: prepared.body ? prepared.body : undefined
      });
    } catch (e) {
      showHttp(channel, httpView.viewFromBrowser(prepared, null, e.message,
          Date.now() - started));
      log.debug("Leaving deliver(). Browser call failed.");
      throw e;
    }
    var directText = await direct.text();
    showHttp(channel, httpView.viewFromBrowser(prepared, {
      status: direct.status, statusText: direct.statusText,
      headers: httpView.fetchHeaders(direct), body: directText
    }, null, Date.now() - started));
    log.debug("Leaving deliver(). Browser " + direct.status);
    return {
      status: direct.status,
      rawBody: directText,
      body: parseJson(directText),
      error: engine.errorOf(parseJson(directText))
    };
  }
  var relayed = {
    url: prepared.url,
    method: prepared.method,
    headers: prepared.headers,
    body: prepared.body,
    sslValidate: !checked("gnap_insecure"),
    http_trace: true,
    clientCertificatePem: prepared.mtls
      ? prepared.mtls.certificatePem : undefined,
    clientKeyPem: prepared.mtls ? prepared.mtls.privateKeyPem : undefined
  };
  // What the HTTP tab may show of the call to the API. The mtls private key
  // travels to the api in this body, and a tab that drew it would put the
  // key on the screen and in a screenshot, so the shown copy names it only.
  var shownToApi = function () {
    log.debug("Entering shownToApi().");
    var shown = Object.assign({}, relayed);
    if (shown.clientKeyPem) {
      shown.clientKeyPem = "[the mtls private key, not shown]";
    }
    log.debug("Leaving shownToApi().");
    return { method: toApi.method, url: toApi.url, headers: toApi.headers,
      body: JSON.stringify(shown) };
  };
  var toApi = { method: "POST", url: apiBase() + "/gnap/call",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(relayed) };
  var response = null;
  try {
    response = await fetch(toApi.url, { method: "POST",
      headers: toApi.headers, body: toApi.body });
  } catch (e) {
    showHttp(channel, httpView.viewFromBrowser(shownToApi(), null,
        e.message, Date.now() - started));
    log.debug("Leaving deliver(). The API did not answer.");
    throw e;
  }
  var payload = await response.json();
  var trace = payload && payload.http_exchange;
  if (trace) {
    delete payload.http_exchange;
    showHttp(channel, httpView.viewFromApiTrace(trace,
        "Call to the authorization server", Date.now() - started));
  } else {
    showHttp(channel, httpView.viewFromBrowser(shownToApi(), {
      status: response.status, statusText: response.statusText,
      headers: httpView.fetchHeaders(response),
      body: JSON.stringify(payload, null, 2)
    }, null, Date.now() - started));
  }
  if (!response.ok) {
    log.debug("Leaving deliver(). API refused.");
    throw new Error(payload.error || ("The API returned " +
      response.status));
  }
  log.debug("Leaving deliver(). API " + payload.status);
  return payload;
}

// The access token, handed to the token detail page the OAuth2 workflow
// uses (token_detail.html?type=gnap_access), which reads it from storage.
function inspectToken() {
  log.debug("Entering inspectToken().");
  var token = val("gnap_token").trim();
  if (!token) {
    status("There is no access token to inspect yet.", true);
    log.debug("Leaving inspectToken(). No token.");
    return false;
  }
  try {
    localStorage.setItem("gnap_access_token", token);
  } catch (e) {
    status("This browser would not store the token for the detail page.",
        true);
    log.debug("Leaving inspectToken(). Storage refused.");
    return false;
  }
  window.location.assign("/token_detail.html?type=gnap_access&from=" +
      "gnap.html");
  log.debug("Leaving inspectToken().");
  return false;
}

function parseJson(text) {
  log.debug("Entering parseJson().");
  if (!text) {
    log.debug("Leaving parseJson(). Empty.");
    return null;
  }
  try {
    var parsed = JSON.parse(text);
    log.debug("Leaving parseJson().");
    return parsed;
  } catch (e) {
    log.debug("Leaving parseJson(). Not JSON.");
    return null;
  }
}

function showExchange(prepared, answer) {
  log.debug("Entering showExchange().");
  var signed = prepared.method + " " + prepared.url + "\n";
  Object.keys(prepared.headers).forEach(function (name) {
    signed += name + ": " + prepared.headers[name] + "\n";
  });
  signed += "\n" + (prepared.body || "");
  if (prepared.signatures && prepared.signatures.length) {
    signed += "\n\n--- signature base ---\n";
    prepared.signatures.forEach(function (one) {
      signed += one.label + "\n" + one.base + "\n";
    });
  }
  setVal("gnap_signed", signed);
  var body = answer.body || parseJson(answer.rawBody);
  setVal("gnap_response", "HTTP " + (answer.status || "") + "\n" +
    (answer.rawBody || JSON.stringify(body, null, 2) || ""));
  applyResponse(body || {});
  log.debug("Leaving showExchange().");
}

function setLink(id, url) {
  log.debug("Entering setLink(). id=" + id);
  var node = document.getElementById(id);
  if (!url || !/^https?:\/\//i.test(String(url))) {
    node.removeAttribute("href");
    node.textContent = url ? String(url) : "";
    log.debug("Leaving setLink(). No http URL.");
    return;
  }
  node.href = url;
  node.textContent = url;
  log.debug("Leaving setLink().");
}

function applyResponse(body) {
  log.debug("Entering applyResponse().");
  var cont = body.continue || {};
  if (cont.uri) {
    setVal("gnap_continue_uri", cont.uri);
  }
  if (cont.access_token && cont.access_token.value) {
    setVal("gnap_continue_token", cont.access_token.value);
  }
  var interact = body.interact || {};
  setLink("gnap_redirect", interact.redirect || "");
  var code = document.getElementById("gnap_user_code");
  code.textContent = interact.user_code || "";
  setLink("gnap_user_code_uri", interact.user_code_uri ||
    interact.url || "");
  if (typeof interact.finish === "string") {
    setVal("gnap_as_nonce", interact.finish);
  }
  var token = Array.isArray(body.access_token) ?
      (body.access_token[0] || {}) : (body.access_token || {});
  var issued = engine.issuedTokenValue(body);
  if (issued) {
    setVal("gnap_token", issued);
  }
  var summary = engine.responseSummary(body);
  if (summary.access_token || summary.subject || summary.instance_id) {
    setVal("gnap_token_object", JSON.stringify(summary, null, 2));
  }
  renderTokenClaims();
  var manage = token.manage || {};
  if (manage.uri) {
    setVal("gnap_manage_uri", manage.uri);
  }
  if (manage.access_token && manage.access_token.value) {
    setVal("gnap_manage_token", manage.access_token.value);
  }
  persist();
  log.debug("Leaving applyResponse().");
}

async function discover() {
  log.debug("Entering discover().");
  try {
    // Discovery is unsigned, so it needs no key, whichever proof is
    // selected.
    var prepared = await engine.prepare(null, "OPTIONS",
      val("gnap_grant").trim(), { sign: false });
    var answer = await deliver(prepared, "server");
    showExchange(prepared, answer);
    status("Discovery answered HTTP " + answer.status + ".");
  } catch (e) {
    log.debug("Caught in discover(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving discover().");
  return false;
}

async function sendGrant() {
  log.debug("Entering sendGrant().");
  try {
    var prepared = await engine.prepare(record(), "POST",
      val("gnap_grant").trim(), {
        json: requestBody(),
        proof: val("gnap_proof")
      });
    var answer = await deliver(prepared, "grant");
    showExchange(prepared, answer);
    var code = answer.error || engine.errorOf(answer.body);
    status(code
      ? ("The authorization server refused the grant: " + code +
        (answer.description ? ". " + answer.description : ""))
      : ("Grant response HTTP " + answer.status + "."), !!code);
  } catch (e) {
    log.debug("Caught in sendGrant(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving sendGrant().");
  return false;
}

async function continueGrant() {
  log.debug("Entering continueGrant().");
  try {
    var uri = val("gnap_continue_uri").trim();
    if (!uri) {
      status("There is no continuation URI yet.", true);
      log.debug("Leaving continueGrant(). No URI.");
      return false;
    }
    var ref = val("gnap_interact_ref").trim();
    var options = {
      token: val("gnap_continue_token").trim(),
      proof: val("gnap_proof")
    };
    if (ref) {
      options.json = { interact_ref: ref };
    }
    var prepared = await engine.prepare(record(), "POST", uri, options);
    var answer = await deliver(prepared, "continuation");
    showExchange(prepared, answer);
    var code = answer.error || engine.errorOf(answer.body);
    if (code === "too_fast") {
      var wait = ((answer.body || {}).continue || {}).wait;
      status("The authorization server said too_fast. Wait " +
        (wait || "the number it gave") + " seconds and continue again.",
        true);
    } else {
      status(code ? ("Continuation refused: " + code) :
        ("Continuation HTTP " + answer.status + "."), !!code);
    }
  } catch (e) {
    log.debug("Caught in continueGrant(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving continueGrant().");
  return false;
}

async function revokeGrant() {
  log.debug("Entering revokeGrant().");
  try {
    var uri = val("gnap_continue_uri").trim();
    if (!uri) {
      status("There is no continuation URI to revoke.", true);
      log.debug("Leaving revokeGrant(). No URI.");
      return false;
    }
    var prepared = await engine.prepare(record(), "DELETE", uri, {
      token: val("gnap_continue_token").trim(),
      proof: val("gnap_proof")
    });
    var answer = await deliver(prepared, "continuation");
    showExchange(prepared, answer);
    status("Revocation answered HTTP " + answer.status + ".");
  } catch (e) {
    log.debug("Caught in revokeGrant(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving revokeGrant().");
  return false;
}

async function rotateKey() {
  log.debug("Entering rotateKey().");
  try {
    var uri = val("gnap_manage_uri").trim();
    if (!uri) {
      status("The token response has no management URI yet.", true);
      log.debug("Leaving rotateKey(). No URI.");
      return false;
    }
    var next = await engine.generateKey(val("gnap_alg") || "ES256");
    var prepared = await engine.prepare(record(), "POST", uri, {
      token: val("gnap_manage_token").trim(),
      proof: val("gnap_proof"),
      json: { key: engine.keyObject(next, val("gnap_proof")) },
      rotateTo: next
    });
    var answer = await deliver(prepared, "continuation");
    showExchange(prepared, answer);
    var code = answer.error || engine.errorOf(answer.body);
    if (!code && answer.status >= 200 && answer.status < 300) {
      // A named key that is rotated keeps its name, with the new key under
      // it: the name is the tier, and the tier now signs with this one.
      var rotatedName = currentKeyName;
      if (rotatedName && namedKeys[rotatedName]) {
        namedKeys[rotatedName] = JSON.parse(JSON.stringify(next.privateJwk));
      }
      showKey(next, rotatedName && namedKeys[rotatedName] ? rotatedName : "");
      persist();
      status("Rotated the client key. This page now signs with the " +
        "new one.");
    } else {
      status(code ? ("Rotation refused: " + code) :
        ("Rotation answered HTTP " + answer.status + "."), true);
    }
  } catch (e) {
    log.debug("Caught in rotateKey(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving rotateKey().");
  return false;
}

// RFC 9635 section 6.1: a POST to the management URI with the
// management token rotates the access token's value.
async function rotateToken() {
  log.debug("Entering rotateToken().");
  try {
    var uri = val("gnap_manage_uri").trim();
    if (!uri) {
      status("The token response has no management URI yet.", true);
      log.debug("Leaving rotateToken(). No URI.");
      return false;
    }
    var before = val("gnap_token").trim();
    var prepared = await engine.prepare(record(), "POST", uri, {
      token: val("gnap_manage_token").trim(),
      proof: val("gnap_proof")
    });
    var answer = await deliver(prepared);
    showExchange(prepared, answer);
    var code = answer.error || engine.errorOf(answer.body);
    var after = val("gnap_token").trim();
    if (!code && answer.status >= 200 && answer.status < 300 &&
        after && after !== before) {
      status("Rotated the access token. The old value is no longer " +
        "valid.");
    } else {
      status(code ? ("Token rotation refused: " + code) :
        ("Token rotation answered HTTP " + answer.status + "."), true);
    }
  } catch (e) {
    log.debug("Caught in rotateToken(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving rotateToken().");
  return false;
}

// RFC 9635 section 6.2: a DELETE of the management URI revokes the
// access token.
async function revokeToken() {
  log.debug("Entering revokeToken().");
  try {
    var uri = val("gnap_manage_uri").trim();
    if (!uri) {
      status("The token response has no management URI to revoke.",
        true);
      log.debug("Leaving revokeToken(). No URI.");
      return false;
    }
    var prepared = await engine.prepare(record(), "DELETE", uri, {
      token: val("gnap_manage_token").trim(),
      proof: val("gnap_proof")
    });
    var answer = await deliver(prepared);
    showExchange(prepared, answer);
    if (answer.status >= 200 && answer.status < 300) {
      setVal("gnap_token", "");
      setVal("gnap_manage_uri", "");
      setVal("gnap_manage_token", "");
      setVal("gnap_token_object", "");
      renderTokenClaims();
      persist();
      status("Revoked the access token. HTTP " + answer.status + ".");
    } else {
      status("Token revocation answered HTTP " + answer.status + ".",
        true);
    }
  } catch (e) {
    log.debug("Caught in revokeToken(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving revokeToken().");
  return false;
}

// Present the access token at a resource server. iya-sts's Shared
// Signals transmitter is one: GET /ssf/stream with the GNAP scheme
// and this key's proof.
function fillResourceCall() {
  log.debug("Entering fillResourceCall().");
  var origin = "";
  try {
    origin = new URL(val("gnap_grant").trim()).origin;
  } catch (e) {
    log.debug("Caught in fillResourceCall(): " + e.message);
    status("The grant URL is not a URL.", true);
    log.debug("Leaving fillResourceCall(). Bad URL.");
    return false;
  }
  setVal("gnap_call_method", "GET");
  setVal("gnap_call_url", origin + "/ssf/stream");
  setVal("gnap_call_body", "");
  setVal("gnap_call_token", val("gnap_token").trim());
  status("A GET of the Shared Signals transmitter's streams, with the " +
    "access token and this key's proof.");
  log.debug("Leaving fillResourceCall().");
  return false;
}

async function sendCall() {
  log.debug("Entering sendCall().");
  try {
    var options = {
      proof: val("gnap_proof"),
      token: val("gnap_call_token").trim()
    };
    var text = val("gnap_call_body").trim();
    if (text) {
      options.body = text;
    }
    if (!options.token) {
      delete options.token;
    }
    var prepared = await engine.prepare(record(),
      val("gnap_call_method") || "POST",
      val("gnap_call_url").trim(), options);
    var answer = await deliver(prepared, "call");
    showExchange(prepared, answer);
    status("Call answered HTTP " + answer.status + ".");
  } catch (e) {
    log.debug("Caught in sendCall(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving sendCall().");
  return false;
}

function fillIntrospect() {
  log.debug("Entering fillIntrospect().");
  var grant = val("gnap_grant").trim();
  var origin = "";
  try {
    origin = new URL(grant).origin;
  } catch (e) {
    log.debug("Caught in fillIntrospect(): " + e.message);
    status("The grant URL is not a URL.", true);
    log.debug("Leaving fillIntrospect(). Bad URL.");
    return false;
  }
  setVal("gnap_call_method", "POST");
  setVal("gnap_call_url", origin + "/gnap/introspect");
  // RFC 9767 section 3.1: the resource server names its own key, and the
  // call is signed with it. That is the key in use NOW, so switch to the
  // resource server's key before pressing this (#672).
  var one = null;
  try {
    one = record();
  } catch (e) {
    log.debug("Caught in fillIntrospect() key: " + e.message);
    one = null;
  }
  setVal("gnap_call_body", JSON.stringify(engine.introspectionRequest(
    val("gnap_token").trim(), one, val("gnap_proof"))));
  setVal("gnap_call_token", "");
  status("Introspection is signed by the resource server, with its own " +
    "key named as resource_server.key. " + (currentKeyName ?
      "It names " + currentKeyName + "'s key, the one in use." :
      "Switch to the resource server's key first, and fill again."));
  log.debug("Leaving fillIntrospect().");
  return false;
}

// RFC 9635 section 4.2.3: the hash uses the request's
// interact.finish.hash_method, and sha-256 when it names none.
function finishHashMethod() {
  log.debug("Entering finishHashMethod().");
  var parsed = parseJson(val("gnap_request").trim());
  var finish = parsed && parsed.interact && parsed.interact.finish;
  if (finish && typeof finish.hash_method === "string" &&
      finish.hash_method) {
    log.debug("Leaving finishHashMethod(). " + finish.hash_method);
    return finish.hash_method;
  }
  log.debug("Leaving finishHashMethod(). Default.");
  return "sha-256";
}

async function checkFinish() {
  log.debug("Entering checkFinish().");
  try {
    var pasted = val("gnap_finish_url").trim();
    if (pasted) {
      var found = engine.finishFromUrl(pasted);
      if (found.hash) {
        setVal("gnap_hash", found.hash);
      }
      if (found.ref) {
        setVal("gnap_interact_ref", found.ref);
      }
    }
    var expected = await engine.interactionHash(
      val("gnap_client_nonce").trim(),
      val("gnap_as_nonce").trim(),
      val("gnap_interact_ref").trim(),
      val("gnap_grant").trim(),
      finishHashMethod());
    var got = val("gnap_hash").trim();
    setVal("gnap_hash_expected", expected);
    status(got === expected
      ? "The interaction hash matches."
      : "The interaction hash does not match.", got !== expected);
    persist();
  } catch (e) {
    log.debug("Caught in checkFinish(): " + e.message);
    status(e.message, true);
  }
  log.debug("Leaving checkFinish().");
  return false;
}

function readFinishQuery() {
  log.debug("Entering readFinishQuery().");
  var found = engine.finishFromUrl(window.location.href);
  if (found.hash) {
    setVal("gnap_hash", found.hash);
  }
  if (found.ref) {
    setVal("gnap_interact_ref", found.ref);
  }
  log.debug("Leaving readFinishQuery().");
}

// ---------------------------------------------------------------------------
// NAMED KEYS (#672). A chain is several client instances, each with its own
// key; the page signs as one at a time.
// ---------------------------------------------------------------------------
function renderNamedKeys() {
  log.debug("Entering renderNamedKeys().");
  var select = document.getElementById("gnap_key_select");
  if (!select) {
    log.debug("Leaving renderNamedKeys(). No menu.");
    return;
  }
  while (select.firstChild) {
    select.removeChild(select.firstChild);
  }
  var names = Object.keys(namedKeys).sort();
  if (!names.length) {
    var none = document.createElement("option");
    none.value = "";
    none.textContent = "(no named keys)";
    select.appendChild(none);
  }
  names.forEach(function (name) {
    var option = document.createElement("option");
    option.value = name;
    option.textContent = name;
    select.appendChild(option);
  });
  if (currentKeyName && namedKeys[currentKeyName]) {
    select.value = currentKeyName;
  }
  log.debug("Leaving renderNamedKeys(). " + names.length);
}

function saveNamedKey() {
  log.debug("Entering saveNamedKey().");
  var name = val("gnap_key_name").trim();
  if (!name) {
    status("Type a name for the key first, such as the tier it belongs " +
      "to.", true);
    log.debug("Leaving saveNamedKey(). No name.");
    return false;
  }
  if (!privateJwk) {
    status("Generate or paste a key first, then name it.", true);
    log.debug("Leaving saveNamedKey(). No key.");
    return false;
  }
  namedKeys[name] = JSON.parse(JSON.stringify(privateJwk));
  currentKeyName = name;
  showKey(engine.recordFromPrivateJwk(privateJwk, ""), name);
  renderNamedKeys();
  persist();
  status("The key in use is saved as " + name + "." +
    (checked("gnap_save_keypair") ? "" : " Saving is off, so the name " +
     "lasts only while this page is open."));
  log.debug("Leaving saveNamedKey().");
  return false;
}

function useNamedKey() {
  log.debug("Entering useNamedKey().");
  var name = val("gnap_key_select");
  if (!name || !namedKeys[name]) {
    status("Choose a named key first.", true);
    log.debug("Leaving useNamedKey(). None chosen.");
    return false;
  }
  try {
    showKey(engine.recordFromPrivateJwk(namedKeys[name], ""), name);
  } catch (e) {
    log.debug("Caught in useNamedKey(): " + e.message);
    status("The key " + name + " could not be read: " + e.message, true);
    log.debug("Leaving useNamedKey(). Unreadable.");
    return false;
  }
  if (namedKeys[name].alg) {
    setVal("gnap_alg", namedKeys[name].alg);
  }
  setVal("gnap_key_name", name);
  persist();
  status("Signing as " + name + " from now on.");
  log.debug("Leaving useNamedKey(). " + name);
  return false;
}

function deleteNamedKey() {
  log.debug("Entering deleteNamedKey().");
  var name = val("gnap_key_select");
  if (!name || !namedKeys[name]) {
    status("Choose a named key to delete.", true);
    log.debug("Leaving deleteNamedKey(). None chosen.");
    return false;
  }
  delete namedKeys[name];
  if (currentKeyName === name) {
    currentKeyName = "";
    showKey(engine.recordFromPrivateJwk(privateJwk, ""), "");
  }
  renderNamedKeys();
  persist();
  status("Forgot the named key " + name + ". The key in use is unchanged.");
  log.debug("Leaving deleteNamedKey().");
  return false;
}

// ---------------------------------------------------------------------------
// DELEGATION TEMPLATES (#672). The request bodies are gnap_client.js's.
// ---------------------------------------------------------------------------

// The access array the request box already holds, if it parses.
function currentAccess() {
  log.debug("Entering currentAccess().");
  var parsed = parseJson(val("gnap_request").trim());
  log.debug("Leaving currentAccess().");
  return engine.accessOf(parsed);
}

// The ID Token the OAuth2 / OIDC workflow obtained last: the refresh call's
// when one was made after the sign-in, the token endpoint's otherwise.
function latestIdToken() {
  log.debug("Entering latestIdToken().");
  var refreshed = localStorage.getItem("refresh_token_used") === "true" ?
      localStorage.getItem("refresh_id_token") : null;
  log.debug("Leaving latestIdToken().");
  return refreshed || localStorage.getItem("token_id_token") || "";
}

function writeTemplate(body, clientNonce) {
  log.debug("Entering writeTemplate().");
  setVal("gnap_request", JSON.stringify(body, null, 2));
  setVal("gnap_client_nonce", clientNonce || "");
  persist();
  log.debug("Leaving writeTemplate().");
}

function fillAccessGrant() {
  log.debug("Entering fillAccessGrant().");
  var nonce = newNonce();
  writeTemplate(engine.accessGrantRequest(window.location.origin +
    "/gnap.html", nonce, currentAccess()), nonce);
  status("The first hop: access rights for the next tier, approved by " +
    "the person through the interaction. Edit access to name the next " +
    "tier's rights, then send it signed with the first tier's key.");
  log.debug("Leaving fillAccessGrant().");
  return false;
}

function fillAssertion() {
  log.debug("Entering fillAssertion().");
  var pasted = val("gnap_id_token").trim();
  var idToken = pasted || latestIdToken();
  try {
    writeTemplate(engine.assertionRequest(idToken, currentAccess()), "");
  } catch (e) {
    log.debug("Caught in fillAssertion(): " + e.message);
    status(e.message, true);
    log.debug("Leaving fillAssertion(). No ID Token.");
    return false;
  }
  status("Impersonation: the person's ID Token " + (pasted ?
    "(pasted)" : "(the latest the OAuth2 / OIDC workflow holds)") +
    " as user.assertions, and no interaction. The server must let this " +
    "client skip interaction, and the ID Token's aud must name it.");
  log.debug("Leaving fillAssertion().");
  return false;
}

function fillDerivation() {
  log.debug("Entering fillDerivation().");
  var handed = val("gnap_existing_token").trim() || val("gnap_token").trim();
  try {
    writeTemplate(engine.derivationRequest(handed, currentAccess()), "");
  } catch (e) {
    log.debug("Caught in fillDerivation(): " + e.message);
    status(e.message, true);
    log.debug("Leaving fillDerivation(). No token.");
    return false;
  }
  status("RFC 9767 derivation: the token handed to this tier as " +
    "existing_access_token, no interaction. Edit access to the next " +
    "tier's rights (a subset of the original's), and send it signed " +
    "with THIS tier's key" + (currentKeyName ? " (" + currentKeyName +
    ")." : "."));
  log.debug("Leaving fillDerivation().");
  return false;
}

// "Use issued token": the token the last grant issued is handed to the next
// tier — the derivation template's existing_access_token and the signed
// call's token.
function useIssuedToken() {
  log.debug("Entering useIssuedToken().");
  var token = val("gnap_token").trim();
  if (!token) {
    status("No access token has been issued yet.", true);
    log.debug("Leaving useIssuedToken(). None.");
    return false;
  }
  setVal("gnap_existing_token", token);
  setVal("gnap_call_token", token);
  persist();
  status("The issued token is handed to the next tier. Switch to that " +
    "tier's key and press Delegation: derive a downstream token.");
  log.debug("Leaving useIssuedToken().");
  return false;
}

// The access token's claims, through claim_view.js: one row per claim with
// `#gnap_token_claims [data-claim="..."]` on each.
function renderTokenClaims() {
  log.debug("Entering renderTokenClaims().");
  var host = document.getElementById("gnap_token_claims");
  if (!host) {
    log.debug("Leaving renderTokenClaims(). No host.");
    return;
  }
  var token = val("gnap_token").trim();
  if (!token) {
    host.textContent = "";
    log.debug("Leaving renderTokenClaims(). No token.");
    return;
  }
  host.innerHTML = DOMPurify.sanitize(claimView.renderClaimsTable(
    claimView.decodePayload(token), {
      id: "gnap_token_claims_table",
      empty: "This access token is not a JWT (an opaque, macaroon, " +
        "biscuit or encrypted token), so it has no claims to show here. " +
        "Introspect it to read what it stands for." }));
  log.debug("Leaving renderTokenClaims().");
}

async function init() {
  log.debug("Entering init().");
  if (!val("gnap_api")) {
    setVal("gnap_api", API_URL);
  }
  loadState();
  if (!val("gnap_api")) {
    setVal("gnap_api", API_URL);
  }
  readFinishQuery();
  renderTokenClaims();
  var tokenBox = document.getElementById("gnap_token");
  if (tokenBox) {
    tokenBox.addEventListener("input", renderTokenClaims);
  }
  var returned = val("gnap_hash") && val("gnap_client_nonce") &&
    val("gnap_as_nonce");
  if (returned) {
    await checkFinish();
  }
  var base = apiBase();
  if (base && !returned) {
    try {
      var limits = await fetch(base + "/gnap/limits");
      if (limits.ok) {
        status("The API relay is available. A grant request is signed " +
          "here and forwarded with the body that was signed.");
      }
    } catch (e) {
      log.debug("Caught in init(): " + e.message);
      status("The API relay did not answer. A browser call needs the " +
        "authorization server to allow this origin.");
    }
  }
  log.debug("Leaving init().");
}

window.onload = function () {
  init();
};

module.exports = {
  togglePane: panes.togglePane,
  setAllPanes: panes.setAllPanes,
  selectTab: selectTab,
  inspectToken: inspectToken,
  generate: generate,
  usePasted: usePasted,
  onSaveChange: onSaveChange,
  fillSample: fillSample,
  fillSsfSample: fillSsfSample,
  rotateToken: rotateToken,
  revokeToken: revokeToken,
  fillResourceCall: fillResourceCall,
  discover: discover,
  sendGrant: sendGrant,
  continueGrant: continueGrant,
  revokeGrant: revokeGrant,
  rotateKey: rotateKey,
  sendCall: sendCall,
  fillIntrospect: fillIntrospect,
  checkFinish: checkFinish,
  saveNamedKey: saveNamedKey,
  useNamedKey: useNamedKey,
  deleteNamedKey: deleteNamedKey,
  fillAccessGrant: fillAccessGrant,
  fillAssertion: fillAssertion,
  fillDerivation: fillDerivation,
  useIssuedToken: useIssuedToken,
  renderTokenClaims: renderTokenClaims
};
