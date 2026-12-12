// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: op_history.js
//
// The Operations History store, shared by the protocol workflows. Each workflow
// gets its own instance — its own localStorage key and its own columns — so the
// SAML and WS-Trust logs stay separate while the behaviour stays identical:
//
//   * a cumulative, newest-first log that survives the navigations a protocol
//     round-trip is made of, kept in localStorage and capped;
//   * three results, because the page that MAKES a call is usually not the page
//     that learns how it went:
//
//       Failure  the call never left the browser, or the peer refused it;
//       Sent     dispatched, no answer yet. NOT a success — an entry that stays
//                "Sent" means nothing ever came back to this debugger;
//       Success  the peer answered, and the answer says the call worked.
//
//     The requesting page records Failure or Sent; the response page resolves
//     the pending entry to Success or Failure.
//
// Rendering takes the container element, so no DOM ids are baked in.
//
//   createHistory({ storeKey, columns })
//     storeKey   localStorage key holding the log
//     columns    [{ key, label, className }] — the columns between "#"/"Time"
//                and "Result"; `key` names the field on a recorded entry.
//     emptyText  shown when nothing has been recorded yet.
//     classPrefix   the prefix on the classes render() emits, default 'saml'.
//                   The three SAML-family workflows share one stylesheet and so
//                   share the default; the Kerberos pages do not link it, and
//                   `saml-*` classes on a page that never loads
//                   css/saml_common.css are exactly what
//                   checkStylesheetsLoaded() in tests/navigation.js fails on.
//     resultClasses { ok, bad, pending } — the classes on the Result cell.
//                   Separate from classPrefix because a workflow usually
//                   already has colours for these three states (the Kerberos
//                   pages have had krb-ok / krb-bad / krb-pending since their
//                   status lines were written) and a second set that meant the
//                   same thing would be one more place for them to disagree.


var bunyan = require("bunyan");
// The log level comes from the same configuration the pages use. A consumer
// outside the browser bundles (the node-based tests load this module directly)
// may not have one, so fall back to info rather than failing to load.
var log = bunyan.createLogger({
  name: "op_history",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

var RESULT_SENT = 'Sent';
var RESULT_SUCCESS = 'Success';
var RESULT_FAILURE = 'Failure';
var LIMIT = 1000;

function hasStorage() {
  log.debug("Entering hasStorage().");
  try {
    log.debug("Leaving hasStorage().");
    return !!window.localStorage;
  } catch (e) {
    log.debug("Leaving hasStorage().");
    return false;
  }
}

function escapeHtml(s) {
  log.debug("Entering escapeHtml().");
  log.debug("Leaving escapeHtml().");
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function newEntryId() {
  log.debug("Entering newEntryId().");
  log.debug("Leaving newEntryId().");
  // The suffix is from the platform's CSPRNG: an entry id is no secret,
  // but it is carried with the request into localStorage and the response
  // page, and CodeQL (js/insecure-randomness) follows it from there into
  // the certificate checks; Math.random() is not used here for that reason.
  var bytes = new Uint32Array(1);
  globalThis.crypto.getRandomValues(bytes);
  return 'op' + Date.now().toString(36) +
      (bytes[0] % 1e6).toString(36);
}

// `classes` is the caller's { ok, bad, pending }; the defaults are the SAML
// family's, which three of the four workflows use.
function resultClass(result, classes) {
  log.debug("Entering resultClass().");
  var map = classes || {};
  if (result === RESULT_SUCCESS) {
    log.debug("Leaving resultClass().");
    return map.ok || 'saml-ok';
  }
  if (result === RESULT_FAILURE) {
    log.debug("Leaving resultClass().");
    return map.bad || 'saml-bad';
  }
  log.debug("Leaving resultClass().");
  return map.pending || 'saml-pending';
}

function createHistory(config) {
  log.debug("Entering createHistory().");
  var STORE_KEY = config.storeKey;
  var COLUMNS = config.columns || [];
  var EMPTY_TEXT = config.emptyText || 'No calls recorded yet.';
  var PREFIX = config.classPrefix || 'saml';
  var RESULT_CLASSES = config.resultClasses || null;

  function read() {
    log.debug("Entering read().");
    if (!hasStorage()) {
      log.debug("Leaving read().");
      return [];
    }
    try {
      var h = JSON.parse(localStorage.getItem(STORE_KEY) || '[]');
      log.debug("Leaving read().");
      return Object.prototype.toString.call(h) === '[object Array]' ? h : [];
    } catch (e) {
      log.debug("Leaving read().");
      return [];
    }
  }

  function write(history) {
    log.debug("Entering write().");
    if (!hasStorage()) {
      log.debug("Leaving write().");
      return;
    }
    // Keep the most recent entries once the cap is reached.
    if (history.length > LIMIT) history = history.slice(history.length - LIMIT);
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify(history));
    } catch (e) {
      // No storage available in this context.
    }
    log.debug("Leaving write().");
  }

  // Append an entry. Its recognized fields are the configured columns plus
  // result/detail. Returns the id, so a caller can resolve it later.
  function record(entry) {
    log.debug("Entering record().");
    entry = entry || {};
    var saved = {
      id: newEntryId(),
      timestamp: new Date().toISOString(),
      result: entry.result || RESULT_SENT,
      detail: entry.detail || ''
    };
    COLUMNS.forEach(function (c) { saved[c.key] = entry[c.key] == null ?
                    '' : entry[c.key]; });
    var history = read();
    history.push(saved);
    write(history);
    log.debug("Leaving record().");
    return saved.id;
  }

  function update(id, result, detail) {
    log.debug("Entering update().");
    if (!id) {
      log.debug("Leaving update().");
      return false;
    }
    var history = read();
    for (var i = history.length - 1; i >= 0; i--) {
      if (history[i].id !== id) continue;
      history[i].result = result;
      if (detail) history[i].detail = detail;
      history[i].resolvedAt = new Date().toISOString();
      write(history);
      log.debug("Leaving update().");
      return true;
    }
    log.debug("Leaving update().");
    return false;
  }

  // Resolve the newest still-"Sent" entry — the call this answer belongs to.
  // `match` narrows it: a string is matched against the first configured
  // column (the operation), an object against each of its fields.
  function resolvePending(result, detail, match) {
    log.debug("Entering resolvePending().");
    var want = null;
    if (typeof match === 'string' && COLUMNS.length) {
      want = {}; want[COLUMNS[0].key] = match;
    } else if (match && typeof match === 'object') {
      want = match;
    }
    var history = read();
    for (var i = history.length - 1; i >= 0; i--) {
      if (history[i].result !== RESULT_SENT) continue;
      if (want) {
        var mismatch = false;
        for (var k in want) { if (want.hasOwnProperty(k) &&
             history[i][k] !== want[k]) mismatch = true; }
        if (mismatch) continue;
      }
      history[i].result = result;
      history[i].detail = detail || history[i].detail;
      history[i].resolvedAt = new Date().toISOString();
      write(history);
      log.debug("Leaving resolvePending().");
      return history[i];
    }
    log.debug("Leaving resolvePending().");
    return null;
  }

  function clear() {
    log.debug("Entering clear().");
    if (hasStorage()) localStorage.removeItem(STORE_KEY);
    log.debug("Leaving clear().");
  }

  // Render the log newest-first into `box` (a DOM element).
  function render(box) {
    log.debug("Entering render().");
    if (!box) {
      log.debug("Leaving render().");
      return;
    }
    var history = read();
    if (!history.length) {
      box.innerHTML = '<p class="' + PREFIX + '-history-empty">' +
          escapeHtml(EMPTY_TEXT) + '</p>';
      log.debug("Leaving render().");
      return;
    }
    var html = '<div class="' + PREFIX + '-history-scroll"><table class="' +
        PREFIX + '-table ' + PREFIX + '-history">' +
      '<thead><tr><th>#</th><th>Time (UTC)</th>';
    COLUMNS.forEach(function (c) { html += '<th>' + escapeHtml(c.label) +
                    '</th>'; });
    html += '<th>Result</th></tr></thead><tbody>';
    for (var i = history.length - 1; i >= 0; i--) {
      var item = history[i] || {};
      var ts = String(item.timestamp || '');
      html += '<tr>' +
        '<td>' + (i + 1) + '</td>' +
        '<td class="' + PREFIX + '-history-time">' +
            escapeHtml(ts.substring(0, 10)) + '<br>' +
          escapeHtml(ts.substring(11, 19)) + 'Z</td>';
      COLUMNS.forEach(function (c) {
        html += '<td' + (c.className ? ' class="' + c.className + '"' : '') +
            '>' +
          escapeHtml(item[c.key]) + '</td>';
      });
      html += '<td class="' + resultClass(item.result, RESULT_CLASSES) + '">' +
          escapeHtml(item.result) +
        (item.detail ? ' — ' + escapeHtml(item.detail) : '') + '</td>' +
        '</tr>';
    }
    box.innerHTML = html + '</tbody></table></div>';
    log.debug("Leaving render().");
  }

  log.debug("Leaving createHistory().");
  return {
    SENT: RESULT_SENT,
    SUCCESS: RESULT_SUCCESS,
    FAILURE: RESULT_FAILURE,
    STORE_KEY: STORE_KEY,
    LIMIT: LIMIT,
    read: read,
    record: record,
    update: update,
    resolvePending: resolvePending,
    clear: clear,
    render: render
  };
}

module.exports = { createHistory: createHistory, SENT: RESULT_SENT,
    SUCCESS: RESULT_SUCCESS, FAILURE: RESULT_FAILURE };
