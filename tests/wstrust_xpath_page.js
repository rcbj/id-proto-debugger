// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// File: wstrust_xpath_page.js
//
// ---------------------------------------------------------------------------
// THE WS-TRUST PAGES' MESSAGE-PROTECTION CONTROLS, driven as a person drives
// them: the real client/public/wstrust_tools.html and wstrust_response.html
// in jsdom, with the real client/src/wstrust_tools.js, wstrust_response.js,
// wstrust_xpath_builder.js and wstrust_protection.js behind them. Each page
// load is a fresh document; a reload carries localStorage across, as a
// browser does. The module half is tests/wstrust_xpath_maps.js.
//
//   2  Controls and maps: every preset box ticked and unticked, its map and
//      its switch following; a hand edit re-syncing the boxes and the
//      switch; a refused expression shown beside its map; the old fixed
//      checkboxes migrated out of localStorage; a save and reload of every
//      new setting; the request built from the maps.
//   7  The builder dialog: its ids, an opener per target field, the default
//      sample, the request just built, the last response, a node clicked
//      giving its expression and count, the list, add-to-field merging, the
//      recipient field's single expression, Escape, and the stylesheet that
//      keeps it inside a 1280x800 window.
//   6  The response page's Protection Checks: drawn on load from the
//      expectations snapshotted with the exchange, redrawn after Decrypt; a
//      mismatch reported, and the response still decrypted and shown.
//   9  Defaults unchanged, at page level: develop's page and this one, both
//      untouched and both with signing and encryption on, build the same
//      request modulo time, random ids, digests and ciphertext. Develop's
//      page is read from git (the parent of the commit that added
//      client/src/wstrust_protection.js, or WSTRUST_DEVELOP_REF); where there is no git, the group says so and
//      wstrust_xpath_maps.js's group 9 stands for it.
// ---------------------------------------------------------------------------

"use strict";

const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const Module = require("module");
const childProcess = require("child_process");
const bunyan = require("bunyan");

const log = bunyan.createLogger({
  name: "wstrust_xpath_page",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).LOG_LEVEL || "info";
    } catch (e) {
      return "info";
    }
  })()
});
log.info("Log initialized. logLevel=" + log.level());

const { JSDOM } = require("jsdom");

function repoRoot() {
  log.debug("Entering repoRoot().");
  // The tests image's complete tree first: /usr/src beside the flat copies
  // holds only part of client/ and common/.
  const candidates = [path.resolve(__dirname, "..", "source-tree"),
                      path.resolve(__dirname, "..")];
  for (const c of candidates) {
    if (fs.existsSync(path.join(c, "client", "public",
                                "wstrust_tools.html")) &&
        fs.existsSync(path.join(c, "client", "src",
                                "wstrust_protection.js"))) {
      log.debug("Leaving repoRoot(). " + c);
      return c;
    }
  }
  log.debug("Leaving repoRoot(). None.");
  return candidates[1];
}
const ROOT = repoRoot();

// common/xmldsig.js requires bunyan and its crypto modules; in the tests
// image common/ under source-tree has no node_modules beside it, so the
// flat copy beside this test (tests/Dockerfile) is tried first, as
// wstrust_xpath_maps.js and xmlsec_interop.js do (module_paths.js).
const { requireSharedModule } = require("./module_paths.js");

function xmldsig() {
  log.debug("Entering xmldsig().");
  const xd = requireSharedModule([path.join(__dirname, "xmldsig.js"),
                                  path.join(ROOT, "common", "xmldsig.js")],
                                 "common/xmldsig.js");
  log.debug("Leaving xmldsig().");
  return xd;
}
const SRC = path.join(ROOT, "client", "src");
const PUBLIC = path.join(ROOT, "client", "public");
const COMMON_DIRS = ["", "crypto", "krb5", "spiffe"];

// A page module requires its neighbours as `./x`; in an image build they
// are copied beside it from client/src and common/. A module read from
// elsewhere (develop's page, below) resolves the same way.
const originalResolve = Module._resolveFilename;
Module._resolveFilename = function (request, parent) {
  try {
    return originalResolve.apply(this, arguments);
  } catch (e) {
    if (request.indexOf("./") === 0) {
      const base = request.slice(2).replace(/\.js$/, "") + ".js";
      const dirs = [SRC].concat(COMMON_DIRS.map(function (d) {
        return path.join(ROOT, "common", d);
      }));
      for (const d of dirs) {
        const f = path.join(d, base);
        if (fs.existsSync(f)) {
          log.debug("Caught in _resolveFilename(): " + e.message +
                    "; using " + f);
          return f;
        }
      }
    }
    // A package (bunyan, node-forge, xml-crypto) required by a module read
    // from /usr/src/source-tree, which has no node_modules beside it in the
    // tests image: resolved from this test's own directory, whose
    // node_modules holds the same packages.
    if (request.charAt(0) !== "." && !path.isAbsolute(request)) {
      try {
        const f = require.resolve(request, { paths: [__dirname] });
        log.debug("Caught in _resolveFilename(): " + e.message +
                  "; using " + f);
        return f;
      } catch (e2) {
        log.debug("Caught in _resolveFilename(): " + e2.message);
      }
    }
    throw e;
  }
};

// ---------------------------------------------------------------------------
// The tally, per group
// ---------------------------------------------------------------------------

const GROUPS = {};
let current = "";
let failures = 0;

function group(name) {
  log.debug("Entering group(). " + name);
  current = name;
  GROUPS[name] = GROUPS[name] || { pass: 0, fail: 0, notes: 0 };
  log.info("== " + name + " ==");
  log.debug("Leaving group().");
}

function check(name, ok, detail) {
  log.debug("Entering check().");
  if (ok) {
    GROUPS[current].pass++;
    log.info("  PASS  " + name + (detail ? "  -> " + detail : ""));
  } else {
    GROUPS[current].fail++;
    failures++;
    log.error("  FAIL  " + name + (detail ? "  -> " + detail : ""));
  }
  log.debug("Leaving check().");
}

function note(text) {
  log.debug("Entering note().");
  GROUPS[current].notes++;
  log.info("  NOTE  " + text);
  log.debug("Leaving note().");
}

function same(a, b) {
  log.debug("Entering same().");
  log.debug("Leaving same().");
  return JSON.stringify(a) === JSON.stringify(b);
}

// ---------------------------------------------------------------------------
// Loading a page
// ---------------------------------------------------------------------------

// The modules whose state is the page's own: dropped from the cache before
// every load, so each load is a fresh page. The libraries below them hold
// no page state and stay cached.
const PAGE_MODULES = ["wstrust_tools.js", "wstrust_response.js",
                      "wstrust_xpath_builder.js", "wstrust_protection.js"];

function forgetPageModules(extra) {
  log.debug("Entering forgetPageModules().");
  Object.keys(require.cache).forEach(function (file) {
    if (PAGE_MODULES.indexOf(path.basename(file)) >= 0 ||
        (extra && file === extra)) {
      delete require.cache[file];
    }
  });
  log.debug("Leaving forgetPageModules().");
}

// Load a page: its markup with the scripts taken out, the globals a page
// module reads, localStorage seeded from `storage`, then the module and its
// onload. `opts.html` and `opts.script` load another copy (develop's).
function loadPage(name, storage, opts) {
  log.debug("Entering loadPage(). " + name);
  const o = opts || {};
  const htmlFile = o.html || path.join(PUBLIC, name + ".html");
  const html = fs.readFileSync(htmlFile, "utf8");
  // jsdom runs no script and fetches no resource unless asked, so the
  // page's own <script> elements are inert; they are removed from the
  // parsed tree (not by a regex over the markup) so that only the module
  // this test requires below drives the page.
  const dom = new JSDOM(html, { url: "https://localhost:3000/" + name +
                                     ".html" });
  const w = dom.window;
  Array.prototype.slice.call(w.document.querySelectorAll("script"))
    .forEach(function (s) {
      s.remove();
    });
  Object.defineProperty(w, "crypto", { value: crypto.webcrypto });
  // Node's own `navigator` is a getter, so each global is defined rather
  // than assigned.
  ["document", "localStorage", "navigator", "DOMParser", "XMLSerializer",
   "Node", "HTMLElement", "Event", "KeyboardEvent"].forEach(function (k) {
    Object.defineProperty(global, k, { value: w[k], writable: true,
                                       configurable: true });
  });
  Object.defineProperty(global, "window", { value: w, writable: true,
                                            configurable: true });
  Object.keys(storage || {}).forEach(function (k) {
    w.localStorage.setItem(k, storage[k]);
  });
  const script = o.script || path.join(SRC, name + ".js");
  forgetPageModules(script);
  const mod = require(script);
  w.onload();
  log.debug("Leaving loadPage().");
  return { window: w, document: w.document, mod: mod };
}

function storageOf(page) {
  log.debug("Entering storageOf().");
  const out = {};
  const s = page.window.localStorage;
  for (let i = 0; i < s.length; i++) {
    out[s.key(i)] = s.getItem(s.key(i));
  }
  log.debug("Leaving storageOf().");
  return out;
}

function byId(page, id) {
  log.debug("Entering byId().");
  log.debug("Leaving byId().");
  return page.document.getElementById(id);
}

// Tick or untick a box as a click would, firing its onchange.
function setBox(page, id, on) {
  log.debug("Entering setBox(). " + id + " " + on);
  const box = byId(page, id);
  box.checked = !!on;
  const tools = page.mod;
  const name = box.getAttribute("onchange") || "";
  const preset = /onPresetChange\('([^']+)'\)/.exec(name);
  if (preset) {
    tools.onPresetChange(preset[1]);
  } else if (/onSignChange/.test(name)) {
    tools.onSignChange();
  } else if (/onEncryptChange/.test(name)) {
    tools.onEncryptChange();
  } else if (/onExpectSignChange/.test(name)) {
    tools.onExpectSignChange();
  } else if (/onExpectEncryptChange/.test(name)) {
    tools.onExpectEncryptChange();
  }
  box.dispatchEvent(new page.window.Event("change"));
  log.debug("Leaving setBox().");
}

// Type into a map, firing its oninput.
// The expressions a map's rows show, as drawn.
function mapRows(page, map) {
  log.debug("Entering mapRows(). " + map);
  const boxes = byId(page, map + "_list")
    .querySelectorAll("input.wst-map-expr");
  log.debug("Leaving mapRows().");
  return Array.prototype.map.call(boxes, function (b) {
    return b.value;
  });
}

function typeRow(page, box, text) {
  log.debug("Entering typeRow().");
  box.value = text;
  box.dispatchEvent(new page.window.Event("input", { bubbles: true }));
  log.debug("Leaving typeRow().");
}

// Type a map as a person does in the console's shape: one expression a
// row, each row edited in place, a + for each further row, and the bin for
// each row too many (from the end). `text` is one expression a line.
function typeMap(page, map, text) {
  log.debug("Entering typeMap(). " + map);
  const want = text === "" ? [] : String(text).split("\n");
  const rowsOf = function () {
    return byId(page, map + "_list").querySelectorAll("input.wst-map-expr");
  };
  for (let i = 0; i < want.length; i++) {
    if (i >= rowsOf().length) {
      click(page, map + "_add");
    }
    typeRow(page, rowsOf()[i], want[i]);
  }
  while (rowsOf().length > want.length) {
    const rows = rowsOf();
    click(page, rows[rows.length - 1].parentNode
      .querySelector("button.wst-map-drop"));
  }
  log.debug("Leaving typeMap().");
}

function click(page, id) {
  log.debug("Entering click(). " + id);
  const e = typeof id === "string" ? byId(page, id) : id;
  e.dispatchEvent(new page.window.MouseEvent("click", { bubbles: true,
                                                        cancelable: true }));
  log.debug("Leaving click().");
}

function hidden(page, id) {
  log.debug("Entering hidden().");
  log.debug("Leaving hidden().");
  return byId(page, id).classList.contains("saml-hidden");
}

// The module the page loaded, for its constants.
function wpOf() {
  log.debug("Entering wpOf().");
  log.debug("Leaving wpOf().");
  return require(path.join(SRC, "wstrust_protection.js"));
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const KEYS = {};

function makeKeys() {
  log.debug("Entering makeKeys().");
  // common/xmldsig.js mints no certificates since #657; the tests' forge
  // fixture does.
  const xmlKeys = require("./xml_test_keypair");
  KEYS.signer = xmlKeys.generateKeyPair(2048, "page signer");
  KEYS.recipient = xmlKeys.generateKeyPair(2048, "page recipient");
  KEYS.other = xmlKeys.generateKeyPair(2048, "page other");
  KEYS.sts = xmlKeys.generateKeyPair(2048, "page sts");
  log.debug("Leaving makeKeys().");
}

function withKeys(extra) {
  log.debug("Entering withKeys().");
  log.debug("Leaving withKeys().");
  return Object.assign({
    wstrust_wst_sp_private_key: KEYS.signer.privateKeyPem,
    wstrust_wst_sp_cert: KEYS.signer.certPem,
    wstrust_wst_enc_cert: KEYS.recipient.certPem
  }, extra || {});
}

function referenceUris(xml) {
  log.debug("Entering referenceUris().");
  const out = [];
  const re = /<ds:Reference URI="([^"]*)"/g;
  let m;
  while ((m = re.exec(xml))) {
    out.push(m[1]);
  }
  log.debug("Leaving referenceUris(). " + out.length);
  return out;
}

// The request the page built, as one line (the page pretty-prints it).
function built(page) {
  log.debug("Entering built().");
  log.debug("Leaving built().");
  return byId(page, "wst_generated_request").value.replace(/\n\s*/g, "");
}

// ---------------------------------------------------------------------------
// Group 2: controls and maps
// ---------------------------------------------------------------------------

const INVENTORY = [
  ["wst_sign_body", "wst_sign_request_elements", "BODY"],
  ["wst_sign_timestamp", "wst_sign_request_elements", "TIMESTAMP"],
  ["wst_sign_headers", "wst_sign_request_elements", "HEADER_BLOCKS"],
  ["wst_encrypt_body", "wst_encrypt_request_elements", "BODY_CONTENT"],
  ["wst_encrypt_headers", "wst_encrypt_request_elements", "HEADER_BLOCKS"],
  ["wst_expect_sign_body", "wst_expect_sign_response_elements", "BODY"],
  ["wst_expect_sign_timestamp", "wst_expect_sign_response_elements",
   "TIMESTAMP"],
  ["wst_expect_sign_headers", "wst_expect_sign_response_elements",
   "HEADER_BLOCKS"],
  ["wst_expect_encrypt_body", "wst_expect_encrypt_response_elements",
   "BODY_CONTENT"],
  ["wst_expect_encrypt_headers", "wst_expect_encrypt_response_elements",
   "HEADER_BLOCKS"],
  ["wst_expect_encrypt_signature", "wst_expect_encrypt_response_elements",
   "SIGNATURE"]
];

const SWITCH_OF = {
  wst_sign_request_elements: "wst_sign_request",
  wst_encrypt_request_elements: "wst_encrypt_request",
  wst_expect_sign_response_elements: "wst_expect_sign_response",
  wst_expect_encrypt_response_elements: "wst_expect_encrypt_response"
};

const SECTION_OF = {
  wst_sign_request: "wst_signing_section",
  wst_encrypt_request: "wst_encryption_section",
  wst_expect_sign_response: "wst_expect_sign_section",
  wst_expect_encrypt_response: "wst_expect_encrypt_section"
};

// What a box's preset is in the page's map, by the inventory's name.
function presetText(wp, name) {
  log.debug("Entering presetText().");
  log.debug("Leaving presetText().");
  return wp[name];
}

function boxesOfMap(page, map) {
  log.debug("Entering boxesOfMap().");
  const out = {};
  INVENTORY.forEach(function (row) {
    if (row[1] === map) {
      out[row[0]] = byId(page, row[0]).checked;
    }
  });
  log.debug("Leaving boxesOfMap().");
  return out;
}

function groupControls() {
  log.debug("Entering groupControls().");
  group("2 Controls and maps (page)");
  let page = loadPage("wstrust_tools", {});
  const wp = wpOf();
  // The inventory is every preset box the module knows, and each is on the
  // page with its onchange.
  check("2 the inventory is the module's eleven boxes",
        same(INVENTORY.map(function (r) {
          return r[0];
        }).sort(), Object.keys(wp.BOXES).sort()));
  INVENTORY.forEach(function (row) {
    const box = byId(page, row[0]);
    check("2 " + row[0] + " is on the page and names its preset",
          !!box && wp.BOXES[row[0]].map === row[1] &&
          same(wp.expressions(row[1], wp.BOXES[row[0]].part),
               wp.parseMap(presetText(wp, row[2]))) &&
          new RegExp("onPresetChange\\('" + row[0] + "'\\)")
            .test(box.getAttribute("onchange")));
    check("2 " + row[0] + " is not itself stored (its map is)",
          !box.classList.contains("stored"));
  });
  // The untouched page.
  const defaults = {
    wst_sign_request_elements: [wp.BODY, wp.TIMESTAMP],
    wst_encrypt_request_elements: [wp.BODY_CONTENT],
    wst_expect_sign_response_elements: [wp.BODY, wp.TIMESTAMP],
    wst_expect_encrypt_response_elements: [wp.BODY_CONTENT]
  };
  check("2 the page's defaults are the module's (wp.DEFAULTS)",
        same(Object.keys(defaults).sort(), Object.keys(wp.DEFAULTS).sort()) &&
        Object.keys(defaults).every(function (map) {
          return same(defaults[map], wp.DEFAULTS[map]);
        }));
  Object.keys(defaults).forEach(function (map) {
    check("2 untouched: " + map + " holds its default",
          same(wp.parseMap(byId(page, map).value), defaults[map]));
    check("2 untouched: " + SWITCH_OF[map] + " is off and its section " +
          "hidden", !byId(page, SWITCH_OF[map]).checked &&
          hidden(page, SECTION_OF[SWITCH_OF[map]]));
  });
  check("2 untouched: the boxes say what the maps hold",
        same(INVENTORY.map(function (r) {
          return byId(page, r[0]).checked;
        }), [true, true, false, true, false, true, true, false, true, false,
             false]));
  // Every box: tick and untick from the untouched page, and from an empty
  // map. A box ticked puts its map to use and turns the switch on; the
  // switch goes back only when no box of the map is left ticked (iya-sts's
  // rule: "a box still ticked is the map in use").
  INVENTORY.forEach(function (row) {
    page = loadPage("wstrust_tools", {});
    const id = row[0];
    const map = row[1];
    const before = byId(page, map).value;
    const wasOn = byId(page, id).checked;
    const preset = wp.parseMap(presetText(wp, row[2]));
    const sw = SWITCH_OF[map];
    const anyTicked = function () {
      const b = boxesOfMap(page, map);
      return Object.keys(b).some(function (k) {
        return b[k];
      });
    };
    if (!wasOn) {
      setBox(page, id, true);
      const after = wp.parseMap(byId(page, map).value);
      check("2 " + id + " ticked: its preset is in " + map,
            preset.every(function (e) {
              return after.indexOf(e) >= 0;
            }), JSON.stringify(after));
      check("2 " + id + " ticked: the boxes follow the map",
            same(boxesOfMap(page, map), wp.boxesFor(map, after)));
      check("2 " + id + " ticked: " + sw + " turned on, its section shown",
            byId(page, sw).checked && !hidden(page, SECTION_OF[sw]));
      check("2 " + id + " ticked: the map is stored",
            page.window.localStorage.getItem("wstrust_" + map) ===
            byId(page, map).value);
      setBox(page, id, false);
      check("2 " + id + " unticked: the map is given back exactly",
            byId(page, map).value === before, byId(page, map).value);
      check("2 " + id + " unticked: " + sw + " on while a box of the map " +
            "is ticked", byId(page, sw).checked === anyTicked());
    } else {
      setBox(page, id, false);
      const after = wp.parseMap(byId(page, map).value);
      check("2 " + id + " unticked: its preset left " + map,
            preset.every(function (e) {
              return after.indexOf(e) < 0;
            }), JSON.stringify(after));
      check("2 " + id + " unticked: the boxes follow the map",
            same(boxesOfMap(page, map), wp.boxesFor(map, after)));
      setBox(page, id, true);
      check("2 " + id + " ticked again: the map is whole again",
            same(wp.parseMap(byId(page, map).value).slice().sort(),
                 wp.parseMap(before).slice().sort()),
            byId(page, map).value);
    }
    // From an empty map: the preset alone, the switch on, then all back.
    page = loadPage("wstrust_tools", {});
    typeMap(page, map, "");
    check("2 " + id + ": a map emptied by hand leaves its switch off",
          !byId(page, sw).checked);
    setBox(page, id, true);
    check("2 " + id + " ticked on an empty map: the map is its preset",
          same(wp.parseMap(byId(page, map).value), preset),
          byId(page, map).value);
    check("2 " + id + " ticked on an empty map: " + sw + " on",
          byId(page, sw).checked && !hidden(page, SECTION_OF[sw]));
    setBox(page, id, false);
    check("2 " + id + " unticked: the map empty again, " + sw +
          " back off, its section hidden",
          byId(page, map).value === "" && !byId(page, sw).checked &&
          hidden(page, SECTION_OF[sw]));
  });
  // EACH MAP IS ROWS, one expression to a row with a bin, and a +, as the
  // iya-sts console draws a list-valued field; the textarea that holds the
  // value is hidden.
  page = loadPage("wstrust_tools", {});
  Object.keys(SWITCH_OF).forEach(function (m) {
    const area = byId(page, m);
    check("2 " + m + ": its textarea is hidden, a list of rows drawn",
          area.hidden && !!byId(page, m + "_list") &&
          !!byId(page, m + "_add"));
    check("2 " + m + ": one row per expression, each with a bin",
          same(mapRows(page, m), wp.parseMap(area.value)) &&
          byId(page, m + "_list").querySelectorAll("button.wst-map-drop")
            .length === mapRows(page, m).length,
          JSON.stringify(mapRows(page, m)));
  });
  check("2 the default signing map is two rows: Body, then Timestamp",
        same(mapRows(page, "wst_sign_request_elements"),
             [wp.BODY, wp.TIMESTAMP]));
  click(page, "wst_sign_request_elements_add");
  check("2 + adds an empty row, not stored until typed into",
        same(mapRows(page, "wst_sign_request_elements"),
             [wp.BODY, wp.TIMESTAMP, ""]) &&
        same(wp.parseMap(byId(page, "wst_sign_request_elements").value),
             [wp.BODY, wp.TIMESTAMP]) &&
        page.window.document.activeElement ===
          byId(page, "wst_sign_request_elements_row_2"));
  typeRow(page, byId(page, "wst_sign_request_elements_row_2"),
          "/soap12:Envelope/soap12:Header/wsa:To");
  check("2 a row typed into is in the map, and the request signs it",
        same(wp.parseMap(byId(page, "wst_sign_request_elements").value),
             [wp.BODY, wp.TIMESTAMP,
              "/soap12:Envelope/soap12:Header/wsa:To"]) &&
        page.window.document.activeElement ===
          byId(page, "wst_sign_request_elements_row_2"));
  click(page, byId(page, "wst_sign_request_elements_row_1").parentNode
    .querySelector("button.wst-map-drop"));
  check("2 the bin deletes its row: the Timestamp is out of the map and " +
        "its box unticked",
        same(mapRows(page, "wst_sign_request_elements"),
             [wp.BODY, "/soap12:Envelope/soap12:Header/wsa:To"]) &&
        !byId(page, "wst_sign_timestamp").checked &&
        byId(page, "wst_sign_body").checked);
  setBox(page, "wst_sign_timestamp", true);
  check("2 a preset box ticked draws its row",
        mapRows(page, "wst_sign_request_elements").indexOf(wp.TIMESTAMP) >=
          0, JSON.stringify(mapRows(page, "wst_sign_request_elements")));
  typeMap(page, "wst_sign_request_elements", "");
  check("2 every row deleted: 'No expressions.' and a +",
        mapRows(page, "wst_sign_request_elements").length === 0 &&
        /No expressions/.test(byId(page, "wst_sign_request_elements_list")
          .textContent) && !!byId(page, "wst_sign_request_elements_add"));

  // A tick over a custom map replaces it and the untick gives it back, as
  // the console does.
  page = loadPage("wstrust_tools", {});
  const custom = "/soap12:Envelope/soap12:Header/wsa:Action";
  typeMap(page, "wst_sign_request_elements", custom);
  setBox(page, "wst_sign_headers", true);
  check("2 a tick over a custom map replaces it with the preset",
        same(wp.parseMap(byId(page, "wst_sign_request_elements").value),
             [wp.HEADER_BLOCKS]));
  setBox(page, "wst_sign_headers", false);
  check("2 ...and the untick gives the custom map back",
        byId(page, "wst_sign_request_elements").value === custom);
  // A hand edit re-syncs the boxes and the switch.
  page = loadPage("wstrust_tools", {});
  typeMap(page, "wst_sign_request_elements", wp.BODY + "\n" +
          wp.HEADER_BLOCKS);
  check("2 hand edit: Body and Header boxes ticked, Timestamp not",
        same(boxesOfMap(page, "wst_sign_request_elements"),
             { wst_sign_body: true, wst_sign_timestamp: false,
               wst_sign_headers: true }));
  check("2 hand edit: a full map edited leaves the switch alone",
        !byId(page, "wst_sign_request").checked);
  typeMap(page, "wst_sign_request_elements", "   " + wp.TIMESTAMP + "  ");
  check("2 hand edit: compared after trimming",
        same(boxesOfMap(page, "wst_sign_request_elements"),
             { wst_sign_body: false, wst_sign_timestamp: true,
               wst_sign_headers: false }));
  typeMap(page, "wst_sign_request_elements", "");
  check("2 hand edit: emptied, no box ticked",
        !byId(page, "wst_sign_request").checked &&
        same(boxesOfMap(page, "wst_sign_request_elements"),
             { wst_sign_body: false, wst_sign_timestamp: false,
               wst_sign_headers: false }));
  typeMap(page, "wst_sign_request_elements", wp.BODY);
  check("2 hand edit: typed into an empty map turns signing on",
        byId(page, "wst_sign_request").checked &&
        !hidden(page, "wst_signing_section"));
  typeMap(page, "wst_sign_request_elements", wp.BODY + "\n" + wp.TIMESTAMP);
  check("2 hand edit: ...and more typed leaves it on",
        byId(page, "wst_sign_request").checked);
  typeMap(page, "wst_sign_request_elements", " ");
  check("2 hand edit: typed empty turns it back off",
        !byId(page, "wst_sign_request").checked &&
        hidden(page, "wst_signing_section"));
  typeMap(page, "wst_encrypt_request_elements", wp.BODY_CONTENT +
          "\n/foo:Bar");
  const problems = byId(page, "wst_encrypt_request_elements_problems");
  check("2 a refused expression is said beside its map",
        !problems.classList.contains("saml-hidden") &&
        /Expression 2 .*foo/.test(problems.textContent),
        problems.textContent);
  typeMap(page, "wst_encrypt_request_elements", wp.BODY_CONTENT);
  check("2 ...and the note goes when it is fixed",
        problems.classList.contains("saml-hidden"));
  // A switch set by hand is the reader's: a map put to use and taken back
  // leaves it on.
  page = loadPage("wstrust_tools", {});
  setBox(page, "wst_expect_sign_response", true);
  setBox(page, "wst_expect_sign_headers", true);
  setBox(page, "wst_expect_sign_headers", false);
  check("2 a switch the reader turned on stays on",
        byId(page, "wst_expect_sign_response").checked);
  // Migration of the fixed checkboxes.
  page = loadPage("wstrust_tools", {
    wstrust_wst_sign_timestamp: "0",
    wstrust_wst_sign_headers: "1",
    wstrust_wst_encrypt_headers: "1"
  });
  check("2 migration: the old boxes became the signing map",
        same(wp.parseMap(byId(page, "wst_sign_request_elements").value),
             [wp.BODY, wp.HEADER_BLOCKS]));
  check("2 migration: ...and the encryption map",
        same(wp.parseMap(byId(page, "wst_encrypt_request_elements").value),
             [wp.BODY_CONTENT, wp.HEADER_BLOCKS]));
  check("2 migration: the boxes say so",
        same(boxesOfMap(page, "wst_sign_request_elements"),
             { wst_sign_body: true, wst_sign_timestamp: false,
               wst_sign_headers: true }) &&
        byId(page, "wst_encrypt_headers").checked);
  const left = storageOf(page);
  check("2 migration: the old keys are removed",
        !("wstrust_wst_sign_timestamp" in left) &&
        !("wstrust_wst_sign_headers" in left) &&
        !("wstrust_wst_encrypt_headers" in left));
  page = loadPage("wstrust_tools", {
    wstrust_wst_sign_timestamp: "1",
    wstrust_wst_sign_request_elements: custom
  });
  check("2 migration: a map already stored wins over the old boxes",
        byId(page, "wst_sign_request_elements").value === custom);
  page = loadPage("wstrust_tools", { wstrust_wst_sign_timestamp: "1" });
  check("2 migration: the default old state is the default map",
        same(wp.parseMap(byId(page, "wst_sign_request_elements").value),
             [wp.BODY, wp.TIMESTAMP]));
  // Save and reload: every new setting.
  page = loadPage("wstrust_tools", {});
  const set = {
    wst_sign_request_elements: wp.BODY + "\n" + custom,
    wst_encrypt_request_elements: wp.HEADER_BLOCKS,
    wst_expect_sign_response_elements: wp.TIMESTAMP,
    wst_expect_encrypt_response_elements: wp.BODY_CONTENT + "\n" +
      wp.SIGNATURE,
    wst_expect_protection_order: "encrypt-then-sign",
    wst_expect_enc_data_alg: byId(page, "wst_expect_enc_data_alg")
      .options[2].value,
    wst_expect_enc_key_alg: byId(page, "wst_expect_enc_key_alg")
      .options[1].value,
    // A textarea's value has LF line ends (forge writes CRLF).
    wst_expect_enc_cert: KEYS.recipient.certPem.replace(/\r\n/g, "\n"),
    wst_expect_recipient_xpath: "/soap12:Envelope/soap12:Header/" +
      "wsse:Security/wsse:BinarySecurityToken"
  };
  Object.keys(set).forEach(function (id) {
    if (/_elements$/.test(id)) {
      typeMap(page, id, set[id]);
    } else {
      byId(page, id).value = set[id];
      byId(page, id).dispatchEvent(new page.window.Event("change"));
    }
  });
  setBox(page, "wst_expect_accept_unnamed_encrypted", true);
  setBox(page, "wst_expect_sign_response", true);
  setBox(page, "wst_expect_encrypt_response", true);
  const saved = storageOf(page);
  const reloaded = loadPage("wstrust_tools", saved);
  Object.keys(set).forEach(function (id) {
    check("2 save and reload: " + id, byId(reloaded, id).value === set[id],
          JSON.stringify([byId(reloaded, id).value.length,
                          set[id].length, saved["wstrust_" + id] &&
                          saved["wstrust_" + id].length]));
  });
  ["wst_expect_accept_unnamed_encrypted", "wst_expect_sign_response",
   "wst_expect_encrypt_response", "wst_sign_request",
   "wst_encrypt_request"].forEach(function (id) {
    check("2 save and reload: " + id + " " + byId(page, id).checked,
          byId(reloaded, id).checked === byId(page, id).checked);
  });
  check("2 save and reload: the boxes are drawn from the stored maps",
        same(INVENTORY.map(function (r) {
          return byId(reloaded, r[0]).checked;
        }), INVENTORY.map(function (r) {
          return byId(page, r[0]).checked;
        })));
  check("2 save and reload: the expected sections shown",
        !hidden(reloaded, "wst_expect_sign_section") &&
        !hidden(reloaded, "wst_expect_encrypt_section"));
  // Every stored key the page writes is declared in the storage model.
  const model = JSON.parse(fs.readFileSync(path.join(ROOT, "common",
    "model", "storage.json"), "utf8"));
  const declared = JSON.stringify(model);
  const undeclared = Object.keys(saved).filter(function (k) {
    return /^wstrust_wst_(sign|encrypt|expect)/.test(k) &&
      declared.indexOf('"' + k + '"') < 0;
  });
  check("2 every stored map and expectation is in the storage model",
        !undeclared.length, undeclared.join());
  // The request follows the maps.
  page = loadPage("wstrust_tools", withKeys({
    wstrust_wst_sign_request: "1" }));
  check("2 request: signing on, the default map: Body and Timestamp",
        same(referenceUris(built(page)), ["#_body", "#_timestamp"]),
        referenceUris(built(page)).join());
  setBox(page, "wst_sign_headers", true);
  const refs = referenceUris(built(page));
  check("2 request: the Header box signs every header block too",
        refs.length === 5 && refs[0] === "#_body" &&
        refs[1] === "#_timestamp", refs.join());
  setBox(page, "wst_sign_timestamp", false);
  check("2 request: the Timestamp unticked leaves its Reference out",
        referenceUris(built(page)).indexOf("#_timestamp") < 0);
  typeMap(page, "wst_sign_request_elements",
          "/soap12:Envelope/soap12:Body/wst:RequestSecurityToken/" +
          "wst:RequestType");
  const one = referenceUris(built(page));
  check("2 request: a hand-written expression is the one Reference",
        one.length === 1 && /^#id-/.test(one[0]), one.join());
  typeMap(page, "wst_sign_request_elements",
          "/soap11:Envelope/soap11:Body");
  check("2 request: a map matching nothing is said on the status line",
        /matched nothing/.test(byId(page, "wst_call_status").value),
        byId(page, "wst_call_status").value);
  page = loadPage("wstrust_tools", withKeys({
    wstrust_wst_encrypt_request: "1" }));
  check("2 request: encryption on, the default map: the RST encrypted",
        /<xenc:EncryptedData/.test(built(page)) &&
        !/RequestSecurityToken/.test(built(page)) &&
        !/EncryptedHeader/.test(built(page)));
  setBox(page, "wst_encrypt_headers", true);
  check("2 request: the Header box adds EncryptedHeaders",
        (built(page).match(/<wsse11:EncryptedHeader/g) || []).length === 3);
  log.debug("Leaving groupControls().");
}

// ---------------------------------------------------------------------------
// Group 7: the builder dialog
// ---------------------------------------------------------------------------

const DIALOG_IDS = ["wst_xpath_dialog", "wst_xpath_title", "wst_xpath_target",
  "wst_xpath_close", "wst_xpath_sample", "wst_xpath_use_sample",
  "wst_xpath_use_request", "wst_xpath_use_response", "wst_xpath_parse",
  "wst_xpath_tree", "wst_xpath_expression", "wst_xpath_matches",
  "wst_xpath_collect", "wst_xpath_list", "wst_xpath_add",
  "wst_xpath_status"];

function groupBuilder() {
  log.debug("Entering groupBuilder().");
  group("7 Builder dialog (page)");
  let page = loadPage("wstrust_tools", withKeys({
    wstrust_wst_sign_request: "1",
    wstrust_wst_sts_url: "https://sts.example.com/sts" }));
  const wp = wpOf();
  DIALOG_IDS.forEach(function (id) {
    check("7 #" + id + " is on the page", !!byId(page, id));
  });
  const dialog = byId(page, "wst_xpath_dialog");
  check("7 the dialog starts closed", dialog.getAttribute("aria-hidden") ===
        "true" && !dialog.classList.contains("wst-xpath-open"));
  const openers = page.document.querySelectorAll("[data-xpath-target]");
  const targets = Array.prototype.map.call(openers, function (b) {
    return b.getAttribute("data-xpath-target");
  });
  check("7 one opener per target field", same(targets.slice().sort(),
        wp.TARGETS.slice().sort()), targets.join());
  Array.prototype.forEach.call(openers, function (b) {
    check("7 opener #" + b.id + " is named for its field",
          b.id === "wst_xpath_open_" + b.getAttribute("data-xpath-target") &&
          b.getAttribute("type") === "button");
  });
  // Open for the signing map: the default sample and its tree.
  click(page, "wst_xpath_open_wst_sign_request_elements");
  check("7 opened for the signing map",
        dialog.classList.contains("wst-xpath-open") &&
        dialog.getAttribute("aria-hidden") === "false" &&
        dialog.getAttribute("data-field") === "wst_sign_request_elements" &&
        byId(page, "wst_xpath_target").getAttribute("data-field") ===
          "wst_sign_request_elements");
  check("7 the sample defaults to the SOAP 1.2 WS-Trust Issue request",
        byId(page, "wst_xpath_sample").value === wp.SAMPLE &&
        /soap-envelope/.test(wp.SAMPLE) && /RST\/Issue/.test(wp.SAMPLE));
  const tree = byId(page, "wst_xpath_tree");
  const nodes = tree.querySelectorAll("[data-xpath-node]");
  check("7 the tree draws every element as a node", nodes.length === 21 &&
        tree.getAttribute("data-count") === "21", String(nodes.length));
  check("7 every node has its id, index and name",
        Array.prototype.every.call(nodes, function (n, i) {
          return n.id === "wst_xpath_node_" + i &&
            n.getAttribute("data-xpath-node") === String(i) &&
            n.getAttribute("data-xpath-name") === n.textContent;
        }));
  // Click a:To by name.
  click(page, tree.querySelector('[data-xpath-name="a:To"]'));
  check("7 clicking a:To writes its expression",
        byId(page, "wst_xpath_expression").value ===
        "/soap12:Envelope/soap12:Header/wsa:To");
  check("7 ...with one match", byId(page, "wst_xpath_matches")
        .getAttribute("data-count") === "1");
  check("7 ...and the node is marked picked",
        tree.querySelector('[data-xpath-name="a:To"]').classList
          .contains("wst-xpath-picked"));
  // A typed expression counts as it is typed.
  const expr = byId(page, "wst_xpath_expression");
  expr.value = "//wsa:Address";
  expr.dispatchEvent(new page.window.Event("input"));
  check("7 a typed expression counts its matches",
        byId(page, "wst_xpath_matches").getAttribute("data-count") === "2");
  expr.value = "/foo:Bar";
  expr.dispatchEvent(new page.window.Event("input"));
  check("7 a refused expression says why, not a count",
        byId(page, "wst_xpath_matches").getAttribute("data-count") ===
        "error" && /not one of the prefixes/.test(
          byId(page, "wst_xpath_matches").textContent));
  click(page, "wst_xpath_collect");
  check("7 a refused expression is not added to the list",
        byId(page, "wst_xpath_list").getAttribute("data-count") === "0" &&
        /Not added/.test(byId(page, "wst_xpath_status").textContent));
  check("7 Add to field is disabled while the list is empty",
        byId(page, "wst_xpath_add").disabled === true);
  // Build a list.
  click(page, tree.querySelector('[data-xpath-name="a:To"]'));
  click(page, "wst_xpath_collect");
  click(page, "wst_xpath_collect");
  check("7 an expression is listed once",
        byId(page, "wst_xpath_list").getAttribute("data-count") === "1" &&
        /Already in the list/.test(byId(page, "wst_xpath_status")
          .textContent));
  click(page, tree.querySelector('[data-xpath-name="trust:TokenType"]'));
  click(page, "wst_xpath_collect");
  expr.value = wp.BODY;
  click(page, "wst_xpath_collect");
  const list = byId(page, "wst_xpath_list");
  check("7 three listed, in order, each with its ids",
        list.getAttribute("data-count") === "3" &&
        byId(page, "wst_xpath_list_item_2").getAttribute("data-xpath-item") ===
          "2" && !!byId(page, "wst_xpath_list_remove_1") &&
        list.querySelectorAll("code")[1].textContent ===
          "/soap12:Envelope/soap12:Body/wst:RequestSecurityToken/" +
          "wst:TokenType");
  click(page, "wst_xpath_list_remove_1");
  check("7 Remove takes that row", list.getAttribute("data-count") === "2" &&
        list.querySelectorAll("code")[1].textContent === wp.BODY);
  // Add to field: merged, no duplicate, the boxes and the request follow.
  click(page, "wst_xpath_add");
  const map = wp.parseMap(byId(page, "wst_sign_request_elements").value);
  check("7 add to field merges without duplicates, the field's order first",
        same(map, [wp.BODY, wp.TIMESTAMP,
                   "/soap12:Envelope/soap12:Header/wsa:To"]),
        JSON.stringify(map));
  check("7 ...and the map's rows show it, one expression a row",
        same(mapRows(page, "wst_sign_request_elements"), map),
        JSON.stringify(mapRows(page, "wst_sign_request_elements")));
  check("7 ...says what it added", /1 expression\(s\) added \(1 already/
        .test(byId(page, "wst_xpath_status").textContent),
        byId(page, "wst_xpath_status").textContent);
  check("7 ...and the request now signs wsa:To too",
        same(referenceUris(built(page)), ["#_body", "#_timestamp", "#_to"]),
        referenceUris(built(page)).join());
  // As the iya-sts console's builder does, Add to field closes the dialog
  // and the field's own status line says what was added.
  const addedNote = byId(page, "wst_xpath_added_wst_sign_request_elements");
  check("7 add to field closes the dialog",
        !dialog.classList.contains("wst-xpath-open") &&
        dialog.getAttribute("aria-hidden") === "true");
  check("7 ...and the field says what was added",
        !addedNote.classList.contains("saml-hidden") &&
        /XPath builder: 1 expression\(s\) added/.test(addedNote.textContent),
        addedNote.textContent);
  check("7 every target field has its status line",
        ["wst_sign_request_elements", "wst_encrypt_request_elements",
         "wst_expect_sign_response_elements",
         "wst_expect_encrypt_response_elements",
         "wst_expect_recipient_xpath"].every(function (f) {
          return !!byId(page, "wst_xpath_added_" + f);
        }));
  // The request just built, and the last response: the dialog reopened.
  click(page, "wst_xpath_open_wst_sign_request_elements");
  check("7 it opens again", dialog.classList.contains("wst-xpath-open"));
  click(page, "wst_xpath_use_request");
  check("7 \"use the request just built\" puts it in the sample and " +
        "draws it", byId(page, "wst_xpath_sample").value ===
        byId(page, "wst_generated_request").value &&
        /ds:Signature/.test(byId(page, "wst_xpath_sample").value) &&
        Number(tree.getAttribute("data-count")) > 21);
  click(page, "wst_xpath_use_response");
  check("7 \"use the last response\" with none says so",
        /no last response/.test(byId(page, "wst_xpath_status").textContent));
  // Escape closes.
  page.document.dispatchEvent(new page.window.KeyboardEvent("keydown",
                                                            { key: "Escape" }));
  check("7 Escape closes the dialog",
        !dialog.classList.contains("wst-xpath-open") &&
        dialog.getAttribute("aria-hidden") === "true");
  // The recipient field: exactly one expression.
  click(page, "wst_xpath_open_wst_expect_recipient_xpath");
  check("7 opened for the recipient, the list starts empty, and says it " +
        "takes one", list.getAttribute("data-count") === "0" &&
        /takes ONE expression/.test(byId(page, "wst_xpath_status")
          .textContent));
  check("7 the sample is kept between openings",
        byId(page, "wst_xpath_sample").value ===
        byId(page, "wst_generated_request").value);
  expr.value = wp.BODY;
  click(page, "wst_xpath_collect");
  expr.value = wp.TIMESTAMP;
  click(page, "wst_xpath_collect");
  click(page, "wst_xpath_add");
  check("7 two expressions are refused for the recipient",
        byId(page, "wst_expect_recipient_xpath").value === "" &&
        /exactly one/.test(byId(page, "wst_xpath_status").textContent));
  check("7 a refused add leaves the dialog open",
        dialog.classList.contains("wst-xpath-open"));
  click(page, "wst_xpath_list_remove_1");
  click(page, "wst_xpath_add");
  check("7 one expression is the recipient",
        byId(page, "wst_expect_recipient_xpath").value === wp.BODY &&
        page.window.localStorage.getItem(
          "wstrust_wst_expect_recipient_xpath") === wp.BODY);
  check("7 ...and the dialog closed on it",
        !dialog.classList.contains("wst-xpath-open"));
  click(page, "wst_xpath_open_wst_expect_recipient_xpath");
  click(page, "wst_xpath_close");
  check("7 Close closes it", !dialog.classList.contains("wst-xpath-open"));
  // Each map's opener fills that map and moves its switch.
  page = loadPage("wstrust_tools", {});
  click(page, "wst_xpath_open_wst_expect_encrypt_response_elements");
  click(page, byId(page, "wst_xpath_tree").querySelector(
    '[data-xpath-name="a:Action"]'));
  click(page, "wst_xpath_collect");
  click(page, "wst_xpath_add");
  check("7 add to the expected-encryption map: added, switch on",
        wp.parseMap(byId(page, "wst_expect_encrypt_response_elements")
          .value).indexOf("/soap12:Envelope/soap12:Header/wsa:Action") >= 0 &&
        byId(page, "wst_expect_encrypt_response").checked);
  // The last response, from the exchange the response page reads.
  page = loadPage("wstrust_tools", { wstrust_last_exchange: JSON.stringify({
    requestXml: "<a/>", responseXml: "<r xmlns='urn:r'><x/><y/></r>",
    meta: {} }) });
  click(page, "wst_xpath_open_wst_sign_request_elements");
  click(page, "wst_xpath_use_response");
  check("7 \"use the last response\" draws the stored response",
        byId(page, "wst_xpath_tree").getAttribute("data-count") === "3" &&
        /<y\/>/.test(byId(page, "wst_xpath_sample").value));
  // A sample that is not XML.
  byId(page, "wst_xpath_sample").value = "<a><b></a>";
  click(page, "wst_xpath_parse");
  check("7 a sample that is not XML is said, and the tree emptied",
        byId(page, "wst_xpath_tree").getAttribute("data-count") === "0" &&
        /not/.test(byId(page, "wst_xpath_status").textContent));
  // Readable at 1280x800: the dialog fits the window and the tree scrolls
  // inside it. jsdom lays nothing out, so the stylesheet is read.
  const css = fs.readFileSync(path.join(PUBLIC, "css",
                                        "wstrust_tools.css"), "utf8");
  const rule = function (selector) {
    const at = css.indexOf(selector + " {");
    return at < 0 ? "" : css.slice(at, css.indexOf("}", at));
  };
  check("7 the dialog is bounded by the window (1280x800 fits)",
        /width:\s*min\(\d+px,\s*9\dvw\)/.test(rule(".wst-xpath-panel")) &&
        /height:\s*min\(\d+px,\s*9\dvh\)/.test(rule(".wst-xpath-panel")),
        rule(".wst-xpath-panel").replace(/\s+/g, " "));
  check("7 the tree scrolls inside the dialog",
        /overflow:\s*auto/.test(rule(".wst-xpath-tree")),
        rule(".wst-xpath-tree").replace(/\s+/g, " "));
  check("7 the stylesheet holds the dialog's rules once",
        (css.match(/\.wst-xpath-dialog \{/g) || []).length === 1);
  log.debug("Leaving groupBuilder().");
}

// ---------------------------------------------------------------------------
// Group 6: the response page's Protection Checks
// ---------------------------------------------------------------------------

function stsResponse(encryptTo) {
  log.debug("Entering stsResponse().");
  const xd = xmldsig();
  const wp = wpOf();
  const now = new Date();
  const assertion = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:' +
    '2.0:assertion" ID="_p1" Version="2.0" IssueInstant="' +
    now.toISOString() + '"><saml:Issuer>https://sts.example.com/' +
    "</saml:Issuer></saml:Assertion>";
  let xml = '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-' +
    'envelope" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-' +
    '200401-wss-wssecurity-utility-1.0.xsd"><soap:Header><wsse:Security ' +
    'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-' +
    'wssecurity-secext-1.0.xsd"><wsu:Timestamp wsu:Id="ts"><wsu:Created>' +
    now.toISOString() + "</wsu:Created><wsu:Expires>" +
    new Date(now.getTime() + 300000).toISOString() + "</wsu:Expires>" +
    "</wsu:Timestamp></wsse:Security></soap:Header><soap:Body " +
    'wsu:Id="b"><wst:RequestSecurityTokenResponseCollection xmlns:wst="' +
    'http://docs.oasis-open.org/ws-sx/ws-trust/200512"><wst:Request' +
    "SecurityTokenResponse><wst:RequestedSecurityToken>" + assertion +
    "</wst:RequestedSecurityToken></wst:RequestSecurityTokenResponse>" +
    "</wst:RequestSecurityTokenResponseCollection></soap:Body>" +
    "</soap:Envelope>";
  xml = xd.signWsSecurity(xml, {
    privateKeyPem: KEYS.sts.privateKeyPem, certPem: KEYS.sts.certPem,
    selectTargets: function (doc) {
      return wp.signTargets(doc, [wp.BODY, wp.TIMESTAMP]).nodes;
    } });
  const out = wp.encryptByMap(xml, [wp.BODY_CONTENT], function (f, type) {
    return xd.encryptXml(f, { certPem: encryptTo.certPem, type: type });
  }, { randomHex: function () {
    return crypto.randomBytes(4).toString("hex");
  } }).xml;
  log.debug("Leaving stsResponse().");
  return out;
}

function tableRows(page) {
  log.debug("Entering tableRows().");
  const rows = page.document.querySelectorAll(
    "#wst_protection_table [data-check-row]");
  log.debug("Leaving tableRows().");
  return Array.prototype.map.call(rows, function (r) {
    return r.querySelector("td code").textContent + "=" +
      r.getAttribute("data-ok");
  });
}

function responsePage(responseXml, protection, decKey) {
  log.debug("Entering responsePage().");
  const page = loadPage("wstrust_response", {
    wstrust_last_exchange: JSON.stringify({
      requestXml: "", responseXml: responseXml,
      meta: { protection: protection } }),
    wstrust_wst_sp_private_key: decKey
  });
  log.debug("Leaving responsePage().");
  return page;
}

function groupResponsePage() {
  log.debug("Entering groupResponsePage().");
  group("6 Protection Checks (response page)");
  const wp = wpOf();
  const expect = { signResponse: true, signMap: [wp.BODY, wp.TIMESTAMP],
                   order: "sign-then-encrypt", encryptResponse: true,
                   encryptMap: [wp.BODY_CONTENT],
                   signerCert: KEYS.signer.certPem,
                   recipientCert: KEYS.recipient.certPem };
  // Encrypted to the expected recipient.
  let page = responsePage(stsResponse(KEYS.recipient), expect,
                          KEYS.recipient.privateKeyPem);
  check("6 the pane is on the page",
        !!byId(page, "pane_protection_checks") &&
        !!byId(page, "wst_protection_checks"));
  const before = tableRows(page);
  check("6 drawn on load, before Decrypt: the body undecided, not failed",
        before.indexOf("Encrypted: " + wp.BODY_CONTENT + "=null") >= 0 &&
        before.indexOf("Encrypted to (EncryptedKey 1)=true") >= 0,
        before.join(" | "));
  page.mod.decryptToken();
  const after = tableRows(page);
  check("6 after Decrypt every expectation is met",
        after.length >= 7 && after.every(function (r) {
          return /=true$/.test(r);
        }) && byId(page, "wst_protection_summary")
          .getAttribute("data-failed") === "0", after.join(" | "));
  // Encrypted to somebody else, and decrypted with their key: reported,
  // and the response is still decrypted and shown.
  page = responsePage(stsResponse(KEYS.other), expect,
                      KEYS.other.privateKeyPem);
  page.mod.decryptToken();
  const wrong = tableRows(page);
  check("6 encrypted to another certificate: the recipient row fails",
        wrong.indexOf("Encrypted to (EncryptedKey 1)=false") >= 0,
        wrong.join(" | "));
  check("6 ...the summary counts it",
        byId(page, "wst_protection_summary").getAttribute("data-failed") ===
        "1");
  check("6 ...and the response was still decrypted and shown",
        /Decrypted 1/.test(byId(page, "wst_dec_status").value) &&
        /saml:Assertion/.test(byId(page, "wst_response_dec_xml").value));
  // Nothing expected.
  page = responsePage(stsResponse(KEYS.recipient), {},
                      KEYS.recipient.privateKeyPem);
  check("6 nothing expected: said, no table",
        !!byId(page, "wst_protection_none") && !tableRows(page).length);
  log.debug("Leaving groupResponsePage().");
}

// ---------------------------------------------------------------------------
// Group 9: develop's page against this one
// ---------------------------------------------------------------------------

function developFiles() {
  log.debug("Entering developFiles().");
  let ref = process.env.WSTRUST_DEVELOP_REF || "";
  const git = function (args) {
    return childProcess.execFileSync("git", ["-C", ROOT].concat(args),
      { stdio: ["ignore", "pipe", "ignore"] }).toString();
  };
  try {
    if (!ref) {
      // The page as it was before the XPath maps: the parent of the commit
      // that added client/src/wstrust_protection.js. A merge base is wrong
      // once the maps are on develop or master, where it is the page
      // itself (and its legacy keys are gone).
      const added = git(["log", "--diff-filter=A", "--format=%H", "--",
                         "client/src/wstrust_protection.js"]).trim()
        .split("\n").filter(Boolean).pop();
      if (!added) {
        throw new Error("no commit adds client/src/wstrust_protection.js");
      }
      ref = git(["rev-parse", added + "^"]).trim();
    }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wst-develop-"));
    const html = path.join(dir, "wstrust_tools.html");
    const script = path.join(dir, "wstrust_tools.js");
    fs.writeFileSync(html, git(["show", ref +
                                ":client/public/wstrust_tools.html"]));
    fs.writeFileSync(script, git(["show", ref +
                                  ":client/src/wstrust_tools.js"]));
    log.debug("Leaving developFiles(). " + ref);
    return { ref: ref, dir: dir, html: html, script: script };
  } catch (e) {
    log.debug("Caught in developFiles(): " + e.message);
    log.debug("Leaving developFiles(). No git.");
    return null;
  }
}

// What changes from one build to the next whatever the page: time, random
// ids, digests over them, signatures and ciphertext.
function masked(xml) {
  log.debug("Entering masked().");
  log.debug("Leaving masked().");
  return String(xml)
    .replace(/urn:uuid:[0-9a-f-]+/g, "urn:uuid:~")
    .replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z/g, "~time~")
    .replace(/<ds:DigestValue>[^<]*</g, "<ds:DigestValue>~<")
    .replace(/<ds:SignatureValue>[^<]*</g, "<ds:SignatureValue>~<")
    .replace(/<xenc:CipherValue>[^<]*</g, "<xenc:CipherValue>~<")
    .replace(/"(X509|eh-\d+|hdr|id)-[0-9a-f]+"/g, '"$1-~"')
    .replace(/"#(X509|hdr|id)-[0-9a-f]+"/g, '"#$1-~"');
}

function groupDevelop() {
  log.debug("Entering groupDevelop().");
  group("9 Defaults unchanged (page)");
  const dev = developFiles();
  if (!dev) {
    note("no git here: develop's page cannot be read; " +
         "wstrust_xpath_maps.js group 9 holds the defaults at module level");
    log.debug("Leaving groupDevelop(). Skipped.");
    return;
  }
  note("develop's page is " + dev.ref);
  const cases = [
    ["untouched", {}],
    ["signing on", withKeys({ wstrust_wst_sign_request: "1" })],
    ["signing on, the Timestamp unticked",
     withKeys({ wstrust_wst_sign_request: "1",
                wstrust_wst_sign_timestamp: "0" })],
    ["encryption on", withKeys({ wstrust_wst_encrypt_request: "1" })],
    ["both on, headers encrypted",
     withKeys({ wstrust_wst_sign_request: "1",
                wstrust_wst_encrypt_request: "1",
                wstrust_wst_encrypt_headers: "1" })],
    ["both on, headers signed",
     withKeys({ wstrust_wst_sign_request: "1",
                wstrust_wst_encrypt_request: "1",
                wstrust_wst_sign_headers: "1" })]
  ];
  try {
    cases.forEach(function (c) {
      const old = loadPage("wstrust_tools", c[1], { html: dev.html,
                                                    script: dev.script });
      const oldXml = built(old);
      const oldStatus = byId(old, "wst_call_status").value;
      const now = loadPage("wstrust_tools", c[1]);
      const nowXml = built(now);
      check("9 " + c[0] + ": the request is develop's",
            oldXml.length > 0 && masked(oldXml) === masked(nowXml),
            masked(oldXml) === masked(nowXml) ? "" :
              "develop: " + masked(oldXml).slice(0, 300) + " ... now: " +
              masked(nowXml).slice(0, 300));
      check("9 " + c[0] + ": neither build failed",
            !/failed/i.test(oldStatus) &&
            !/failed/i.test(byId(now, "wst_call_status").value),
            byId(now, "wst_call_status").value);
    });
    // Every field develop stored is still read, except the three boxes the
    // maps replaced (migrated, above).
    const old = loadPage("wstrust_tools", {}, { html: dev.html,
                                               script: dev.script });
    const now = loadPage("wstrust_tools", {});
    const oldKeys = Object.keys(storageOf(old));
    const nowKeys = Object.keys(storageOf(now));
    const lost = oldKeys.filter(function (k) {
      return nowKeys.indexOf(k) < 0;
    });
    check("9 every key develop's page stored is still stored, but the " +
          "three migrated boxes", same(lost.sort(),
          ["wstrust_wst_encrypt_headers", "wstrust_wst_sign_headers",
           "wstrust_wst_sign_timestamp"]), lost.join());
  } finally {
    fs.rmSync(dev.dir, { recursive: true, force: true });
  }
  log.debug("Leaving groupDevelop().");
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

function main() {
  log.debug("Entering main().");
  makeKeys();
  groupControls();
  groupBuilder();
  groupResponsePage();
  groupDevelop();
  log.info("== Summary ==");
  let pass = 0;
  Object.keys(GROUPS).forEach(function (g) {
    pass += GROUPS[g].pass;
    log.info("  " + g + ": " + GROUPS[g].pass + " passed, " +
             GROUPS[g].fail + " failed" +
             (GROUPS[g].notes ? ", " + GROUPS[g].notes + " note(s)" : ""));
  });
  log.info("wstrust_xpath_page: " + pass + " passed, " + failures +
           " failed");
  log.debug("Leaving main().");
  return failures;
}

let failed = 1;
try {
  failed = main();
} catch (e) {
  log.debug("Caught in top level: " + e.message);
  log.error("wstrust_xpath_page: " + (e && e.stack || e));
}
process.exit(failed ? 1 : 0);
