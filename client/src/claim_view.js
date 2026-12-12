// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

'use strict';
//
// File: claim_view.js
//
// ---------------------------------------------------------------------------
// THE DECODED VIEW OF A TOKEN'S CLAIMS, as markup with a stable hook on
// every claim (#672). token_detail.js draws its payload table with it, the
// Token Exchange pane on oauth2_oidc_2.html draws the token an exchange
// issued with it, and gnap.html draws the GNAP access token with it.
//
// THE HOOKS ARE THE CONTRACT. Every claim the view draws carries
// `data-claim="<path>"`, the dotted path of the claim in the payload:
//
//   aud             the row of the top-level claim `aud`
//   cnf.jkt         the member `jkt` of the object claim `cnf`
//   access.0.type   the member `type` of the first element of `access`
//   act             the row of the top-level `act` (the current actor)
//   act.sub         the current actor's `sub`
//   act.act         the actor before it, and act.act.sub its `sub`
//
// The element carrying the hook is the whole row or item, and the value
// inside it carries `data-claim-value="<path>"`. A path is unique inside one
// view, so `#<container> [data-claim="aud"]` names one element. A recorder
// that highlights claims depends on these strings, and docs/v0.9.6 lists
// them; renaming one breaks a recording, not a test.
//
// THE ACTOR CHAIN (RFC 8693 section 4.1) nests the most recent actor
// OUTERMOST: `act` is who is acting now, `act.act` who acted before it, and
// so on down to the first. A flattened JSON string hides that order, which is
// the whole content of a delegation, so the view draws it as a tree with each
// level labelled.
//
// No DOM. Everything returned is a string, and every value from the token is
// escaped before it is put in one, because a claim name or value is another
// party's text. That is what lets tests/oauth2_delegation_view_engine.js
// drive the whole of it in node.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "claim_view",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

// RFC 7519 NumericDate claims, and two OIDC ones, shown with a readable date
// beside the number.
var TIMESTAMP_CLAIMS = ["iat", "exp", "nbf", "auth_time", "updated_at"];

// How deep the view follows nested objects. A token's own nesting is a few
// levels; this only stops a hostile one from recursing without end.
var MAX_DEPTH = 32;

// The claims a delegation walk-through points at. A row for one of them gets
// the class `claim-key` as well, and that is all: the view draws every claim
// the token has, in the token's own order, whether or not it is listed here.
var KEY_CLAIMS = ["iss", "sub", "aud", "client_id", "scope", "act", "may_act",
                  "grant_id", "cnf", "access"];

function escapeHtml(value) {
  log.debug("Entering escapeHtml().");
  log.debug("Leaving escapeHtml().");
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isObject(value) {
  log.debug("Entering isObject().");
  log.debug("Leaving isObject().");
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// The dotted path of `key` under `parent`.
function claimPath(parent, key) {
  log.debug("Entering claimPath().");
  log.debug("Leaving claimPath().");
  return parent ? parent + "." + key : String(key);
}

// base64url to a UTF-8 string, with no Buffer (which browserify would bundle)
// and no DOM: atob and TextDecoder are both globals in node and a browser.
function b64uDecode(segment) {
  log.debug("Entering b64uDecode().");
  var text = String(segment).replace(/-/g, "+").replace(/_/g, "/");
  while (text.length % 4) {
    text += "=";
  }
  var binary = atob(text);
  var bytes = new Uint8Array(binary.length);
  var i;
  for (i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  log.debug("Leaving b64uDecode().");
  return new TextDecoder().decode(bytes);
}

// The payload of a compact JWS, or null for anything else: an opaque token,
// a JWE (five parts, encrypted, nothing to show), or a payload that is not a
// JSON object.
function decodePayload(token) {
  log.debug("Entering decodePayload().");
  var parts = String(token || "").trim().split(".");
  if (parts.length !== 3) {
    log.debug("Leaving decodePayload(). Not a compact JWS.");
    return null;
  }
  try {
    var parsed = JSON.parse(b64uDecode(parts[1]));
    if (!isObject(parsed)) {
      log.debug("Leaving decodePayload(). Not an object.");
      return null;
    }
    log.debug("Leaving decodePayload().");
    return parsed;
  } catch (e) {
    log.debug("Caught in decodePayload(): " + ((e && e.message) || e));
    log.debug("Leaving decodePayload(). Not decodable.");
    return null;
  }
}

// The actor chain, outermost (the current actor) first. Each entry is
// { depth, path, sub, iss, claims } where claims is the entry without its
// nested act. Empty when the token has no `act`.
function actChain(payload) {
  log.debug("Entering actChain().");
  var chain = [];
  var node = isObject(payload) ? payload.act : null;
  var path = "act";
  while (isObject(node) && chain.length < MAX_DEPTH) {
    var claims = {};
    Object.keys(node).forEach(function (key) {
      if (key !== "act") {
        claims[key] = node[key];
      }
    });
    chain.push({ depth: chain.length + 1, path: path,
                 sub: node.sub === undefined ? null : node.sub,
                 iss: node.iss === undefined ? null : node.iss,
                 claims: claims });
    node = node.act;
    path = path + ".act";
  }
  log.debug("Leaving actChain(). length=" + chain.length);
  return chain;
}

// What a level of the chain is called on the page.
function actorRole(depth, total) {
  log.debug("Entering actorRole(). depth=" + depth);
  if (depth === 1) {
    log.debug("Leaving actorRole().");
    return "Current actor";
  }
  if (depth === total) {
    log.debug("Leaving actorRole().");
    return "First actor (earliest in the chain)";
  }
  log.debug("Leaving actorRole().");
  return "Earlier actor " + depth;
}

// One sentence that reads the chain in the order it happened: the person,
// then each actor from the first to the current one.
function actSummary(payload) {
  log.debug("Entering actSummary().");
  var chain = actChain(payload);
  if (!chain.length) {
    log.debug("Leaving actSummary(). No act.");
    return "";
  }
  var names = chain.map(function (entry) {
    return entry.sub === null ? "(no sub)" : String(entry.sub);
  }).reverse();
  var subject = isObject(payload) && payload.sub !== undefined ?
      String(payload.sub) : "(no sub)";
  log.debug("Leaving actSummary().");
  return "Subject: " + subject + ". Actors, from the first to the " +
      "current one: " + names.join(", then ") + ".";
}

function timestampHtml(value) {
  log.debug("Entering timestampHtml().");
  var human = new Date(value * 1000).toLocaleString(undefined,
      { timeZoneName: "short" });
  log.debug("Leaving timestampHtml().");
  return '<span class="ts-tooltip">' + escapeHtml(value) +
      '<span class="ts-tooltip-text">' + escapeHtml(human) + '</span></span>';
}

function scalarHtml(value, path, key) {
  log.debug("Entering scalarHtml(). path=" + path);
  var inner;
  if (TIMESTAMP_CLAIMS.indexOf(key) !== -1 && typeof value === "number") {
    inner = timestampHtml(value);
  } else if (typeof value === "string") {
    inner = escapeHtml(value);
  } else {
    inner = escapeHtml(JSON.stringify(value));
  }
  log.debug("Leaving scalarHtml().");
  return '<span class="claim-scalar" data-claim-value="' + escapeHtml(path) +
      '">' + inner + '</span>';
}

// A member of an object or an element of an array: an item carrying the hook,
// its name, and its value.
function memberHtml(name, value, path, depth) {
  log.debug("Entering memberHtml(). path=" + path);
  var html = '<li class="claim-member" data-claim="' + escapeHtml(path) +
      '"><span class="claim-member-name">' + escapeHtml(name) +
      '</span>: ' + valueHtml(value, path, name, depth + 1) + '</li>';
  log.debug("Leaving memberHtml().");
  return html;
}

// One level of the actor chain and every level under it. The outermost
// level's hook is on whatever holds it (the `act` row, or the item of an
// object member named act), so only the nested levels carry their own.
function actorHtml(node, path, level, total, depth) {
  log.debug("Entering actorHtml(). path=" + path + " level=" + level);
  var html = '<div class="claim-actor" data-act-depth="' + level + '"' +
      (level > 1 ? ' data-claim="' + escapeHtml(path) + '"' : '') + '>' +
      '<span class="claim-actor-role">' +
      escapeHtml(actorRole(level, total)) + '</span>' +
      '<ul class="claim-members"' + (level > 1 ? ' data-claim-value="' +
      escapeHtml(path) + '"' : '') + '>';
  Object.keys(node).forEach(function (key) {
    if (key !== "act") {
      html += memberHtml(key, node[key], claimPath(path, key), depth);
    }
  });
  html += '</ul>';
  if (isObject(node.act) && depth < MAX_DEPTH) {
    html += actorHtml(node.act, claimPath(path, "act"), level + 1, total,
                      depth + 1);
  }
  html += '</div>';
  log.debug("Leaving actorHtml().");
  return html;
}

// How many levels an actor object has, itself included.
function actorDepth(node) {
  log.debug("Entering actorDepth().");
  var count = 0;
  while (isObject(node) && count < MAX_DEPTH) {
    count += 1;
    node = node.act;
  }
  log.debug("Leaving actorDepth(). " + count);
  return count;
}

function valueHtml(value, path, key, depth) {
  log.debug("Entering valueHtml(). path=" + path);
  if (depth > MAX_DEPTH) {
    log.debug("Leaving valueHtml(). Too deep.");
    return scalarHtml(value, path, key);
  }
  if (key === "act" && isObject(value)) {
    log.debug("Leaving valueHtml(). Actor chain.");
    return '<div class="claim-act-chain" data-claim-value="' +
        escapeHtml(path) + '">' +
        actorHtml(value, path, 1, actorDepth(value), depth) + '</div>';
  }
  if (isObject(value)) {
    var members = '<ul class="claim-members" data-claim-value="' +
        escapeHtml(path) + '">';
    Object.keys(value).forEach(function (name) {
      members += memberHtml(name, value[name], claimPath(path, name), depth);
    });
    members += '</ul>';
    log.debug("Leaving valueHtml(). Object.");
    return members;
  }
  if (Array.isArray(value)) {
    var allScalar = value.every(function (item) {
      return item === null || typeof item !== "object";
    });
    var items = '<ul class="claim-members claim-array" ' +
        'data-claim-value="' + escapeHtml(path) + '">';
    value.forEach(function (item, index) {
      var itemPath = claimPath(path, String(index));
      if (allScalar) {
        items += '<li class="claim-member" data-claim="' +
            escapeHtml(itemPath) + '">' +
            scalarHtml(item, itemPath, key) + '</li>';
      } else {
        items += memberHtml("[" + index + "]", item, itemPath, depth);
      }
    });
    items += '</ul>';
    log.debug("Leaving valueHtml(). Array.");
    return items;
  }
  log.debug("Leaving valueHtml(). Scalar.");
  return scalarHtml(value, path, key);
}

// The whole payload as a table, one row per top-level claim.
//
// opts.describe(name) answers { text, url } or null: the description column
// token_detail.html draws. Without it there is no third column. opts.id is
// put on the table. opts.caption is a line above it.
function renderClaimsTable(payload, opts) {
  log.debug("Entering renderClaimsTable().");
  var options = opts || {};
  var describe = typeof options.describe === "function" ?
      options.describe : null;
  if (!isObject(payload)) {
    log.debug("Leaving renderClaimsTable(). Nothing to draw.");
    return '<p class="claim-view-empty">' +
        escapeHtml(options.empty || "The token is not a JWT, so there are " +
                   "no claims to show.") + '</p>';
  }
  var html = '';
  var summary = actSummary(payload);
  if (summary) {
    html += '<p class="claim-act-summary" data-claim-summary="act">' +
        escapeHtml(summary) + '</p>';
  }
  html += '<table border="1" class="claim-view"' +
      (options.id ? ' id="' + escapeHtml(options.id) + '"' : '') + '>' +
      '<tr><td><b>Claim</b></td><td><b>Value</b></td>' +
      (describe ? '<td class="description-col"><b>Description</b> ' +
       '<sup><a href="#claim-sources" title="View claim description ' +
       'sources">†</a></sup></td>' : '') + '</tr>';
  Object.keys(payload).forEach(function (name) {
    var key = KEY_CLAIMS.indexOf(name) !== -1 ? " claim-key" : "";
    html += '<tr class="claim-row' + key + '" data-claim="' +
        escapeHtml(name) + '"><td class="claim-name">' + escapeHtml(name) +
        '</td><td class="claim-value">' +
        valueHtml(payload[name], name, name, 1) + '</td>';
    if (describe) {
      var found = describe(name);
      html += '<td class="description-col">';
      if (found && found.text) {
        html += escapeHtml(found.text);
        if (found.url) {
          html += ' <a href="' + escapeHtml(found.url) + '" ' +
              'target="_blank" rel="noopener noreferrer">[ref]</a>';
        }
      }
      html += '</td>';
    }
    html += '</tr>';
  });
  html += '</table>';
  log.debug("Leaving renderClaimsTable().");
  return html;
}

// Every hook a payload produces, in document order. What the tests check
// against the markup, and what docs/v0.9.6 lists.
function claimPaths(payload) {
  log.debug("Entering claimPaths().");
  var out = [];
  var walk = function (value, path, depth) {
    log.debug("Entering walk(). path=" + path);
    if (depth > MAX_DEPTH) {
      log.debug("Leaving walk(). Too deep.");
      return;
    }
    if (isObject(value)) {
      Object.keys(value).forEach(function (name) {
        var next = claimPath(path, name);
        out.push(next);
        walk(value[name], next, depth + 1);
      });
    } else if (Array.isArray(value)) {
      value.forEach(function (item, index) {
        var next = claimPath(path, String(index));
        out.push(next);
        walk(item, next, depth + 1);
      });
    }
    log.debug("Leaving walk().");
  };
  walk(payload, "", 0);
  log.debug("Leaving claimPaths(). " + out.length);
  return out;
}

module.exports = {
  TIMESTAMP_CLAIMS: TIMESTAMP_CLAIMS,
  KEY_CLAIMS: KEY_CLAIMS,
  escapeHtml: escapeHtml,
  decodePayload: decodePayload,
  actChain: actChain,
  actSummary: actSummary,
  claimPaths: claimPaths,
  renderClaimsTable: renderClaimsTable
};
