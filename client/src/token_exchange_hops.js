// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

'use strict';
//
// File: token_exchange_hops.js
//
// ---------------------------------------------------------------------------
// THE TOKEN EXCHANGE PANE'S CHAIN CONTROLS (#672), with no DOM: what the
// next hop's subject token is, and the client_credentials request a middle
// tier makes for its own actor token. oauth2_oidc_2.js is the page half.
//
// A chain of RFC 8693 exchanges is one exchange done again by the next tier:
// the token hop N was issued is the subject_token hop N+1 presents, typed by
// the issued_token_type hop N was told (section 2.2.1 puts every issued token
// in `access_token`, whatever it is). In a DELEGATION chain each tier also
// presents a token of its OWN as the actor_token, and the plain way for a
// confidential client to have one is the client_credentials grant with its
// own credentials. Both used to be done here by copy and paste, which is
// where a hop ends up presenting the previous tier's actor token.
//
// `exchange_semantics` is iya-sts's extension parameter, not RFC 8693's:
// `delegation` or `impersonation`, at most once. Another server will most
// likely ignore it, and the pane labels it as an extension.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "token_exchange_hops",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

var ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

// The token types the pane's Subject Token Type and Actor Token Type menus
// offer (RFC 8693 section 3).
var TOKEN_TYPES = [
  ACCESS_TOKEN_TYPE,
  "urn:ietf:params:oauth:token-type:refresh_token",
  "urn:ietf:params:oauth:token-type:id_token",
  "urn:ietf:params:oauth:token-type:jwt",
  "urn:ietf:params:oauth:token-type:saml1",
  "urn:ietf:params:oauth:token-type:saml2"
];

// The values of iya-sts's exchange_semantics extension. Blank sends nothing.
var EXCHANGE_SEMANTICS = ["", "delegation", "impersonation"];

// The subject of the next hop, from the response the last exchange got.
//
// Answers { subject_token, subject_token_type, note } or { error }. A type
// the menu does not offer is reported in `note` and the token is still used
// as an access token, which is what nearly every issued token is.
function nextHopSubject(issued) {
  log.debug("Entering nextHopSubject().");
  if (!issued || typeof issued !== "object" || !issued.access_token) {
    log.debug("Leaving nextHopSubject(). Nothing issued.");
    return { error: "No exchange has issued a token yet. Make an exchange " +
             "first; its issued token becomes the next hop's subject token." };
  }
  var type = issued.issued_token_type ? String(issued.issued_token_type) :
      ACCESS_TOKEN_TYPE;
  var note = "";
  if (TOKEN_TYPES.indexOf(type) === -1) {
    note = "The issued_token_type " + type + " is not one this pane " +
        "offers, so the subject token type is access_token.";
    type = ACCESS_TOKEN_TYPE;
  }
  log.debug("Leaving nextHopSubject(). type=" + type);
  return { subject_token: String(issued.access_token),
           subject_token_type: type, note: note };
}

// What a value of the exchange_semantics menu sends: the value, or null for
// blank. Anything else is refused here rather than sent, because the menu
// cannot produce it.
function exchangeSemantics(value) {
  log.debug("Entering exchangeSemantics().");
  var text = value === undefined || value === null ? "" : String(value);
  if (EXCHANGE_SEMANTICS.indexOf(text) === -1) {
    log.debug("Leaving exchangeSemantics(). Not a menu value.");
    throw new Error("exchange_semantics is delegation, impersonation or " +
                    "blank, not " + text + ".");
  }
  log.debug("Leaving exchangeSemantics().");
  return text || null;
}

function appendParam(body, key, value) {
  log.debug("Entering appendParam(). key=" + key);
  if (!value) {
    log.debug("Leaving appendParam(). Empty.");
    return body;
  }
  log.debug("Leaving appendParam().");
  return (body ? body + "&" : "") + key + "=" + encodeURIComponent(value);
}

// The client_credentials request a tier makes for its own actor token, in the
// two shapes the pane sends: `browser` is the form body and headers for a
// call made from this page, and `api` is the JSON the api's POST
// /tokenexchange takes (it forwards grant_type as typed, so one api route
// serves both grants and the client authentication is the same code).
//
// fields: { token_endpoint, client_id, client_secret, auth_style (true =
// credentials in the body), scope, sslValidate }.
function actorTokenRequest(fields) {
  log.debug("Entering actorTokenRequest().");
  var f = fields || {};
  if (!f.token_endpoint) {
    log.debug("Leaving actorTokenRequest(). No endpoint.");
    throw new Error("No token endpoint configured.");
  }
  if (!f.client_id) {
    log.debug("Leaving actorTokenRequest(). No client.");
    throw new Error("The actor token is the tier's own token, so the " +
                    "pane's Client ID and Client Secret are the tier's. " +
                    "Fill in the Client ID first.");
  }
  var headers = { "Content-Type": "application/x-www-form-urlencoded" };
  var body = "grant_type=client_credentials";
  body = appendParam(body, "scope", f.scope);
  if (f.auth_style) {
    body = appendParam(body, "client_id", f.client_id);
    body = appendParam(body, "client_secret", f.client_secret);
  } else if (f.client_secret) {
    // The same header the pane's own exchange sends from the browser.
    headers.Authorization = "Basic " + btoa(f.client_id + ":" +
                                            f.client_secret);
  } else {
    body = appendParam(body, "client_id", f.client_id);
  }
  var api = {
    token_endpoint: f.token_endpoint,
    grant_type: "client_credentials",
    scope: f.scope || "",
    client_id: f.client_id,
    client_secret: f.client_secret || "",
    auth_style: !!f.auth_style,
    sslValidate: f.sslValidate === undefined ? "true" :
        String(f.sslValidate),
    http_trace: true
  };
  log.debug("Leaving actorTokenRequest().");
  return { browser: { url: f.token_endpoint, headers: headers, body: body },
           api: api };
}

// The actor token out of a client_credentials response: { actor_token,
// actor_token_type } or { error }.
function actorTokenFrom(response) {
  log.debug("Entering actorTokenFrom().");
  if (!response || typeof response !== "object" || !response.access_token) {
    var why = response && response.error ? String(response.error) +
        (response.error_description ? ": " +
         String(response.error_description) : "") :
        "the response carried no access_token";
    log.debug("Leaving actorTokenFrom(). No token.");
    return { error: "No actor token: " + why + "." };
  }
  log.debug("Leaving actorTokenFrom().");
  return { actor_token: String(response.access_token),
           actor_token_type: ACCESS_TOKEN_TYPE };
}

module.exports = {
  ACCESS_TOKEN_TYPE: ACCESS_TOKEN_TYPE,
  TOKEN_TYPES: TOKEN_TYPES,
  EXCHANGE_SEMANTICS: EXCHANGE_SEMANTICS,
  nextHopSubject: nextHopSubject,
  exchangeSemantics: exchangeSemantics,
  actorTokenRequest: actorTokenRequest,
  actorTokenFrom: actorTokenFrom
};
