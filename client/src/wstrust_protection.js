// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: wstrust_protection.js
//
// ---------------------------------------------------------------------------
// THE WS-TRUST MESSAGE-PROTECTION XPATH MAPS, ported from the iya-sts admin
// console's WS-Trust tab (ws-trust/web_ws_protection.ts, ws_encryption.ts's
// evaluator, ws_integrity.ts and admin-ui/web_wstrust_protection.ts there).
// DOM-free apart from DOMParser / XMLSerializer, so tests/wstrust_xpath_maps.js
// drives every case in node under @xmldom.
//
// FOUR MAPS, AS ON THE CONSOLE. Each is a list of XPath expressions, one per
// line:
//
//   wst_sign_request_elements            what the debugger SIGNS in its
//                                        request (iya-sts:
//                                        wstrustSignRequestElements)
//   wst_encrypt_request_elements         what the debugger ENCRYPTS in its
//                                        request (iya-sts:
//                                        wstrustEncryptRequestElements)
//   wst_expect_sign_response_elements    what the STS's response is EXPECTED
//                                        to have signed (…SignResponse…)
//   wst_expect_encrypt_response_elements what it is EXPECTED to have
//                                        encrypted (…EncryptResponse…)
//
// The request maps are what this client DOES; the response maps are what it
// CHECKS of the answer (wstrust_response.js reports per expression, and a
// mismatch never stops decryption or display).
//
// A PRESET BOX STORES NOTHING (rcbj on iya-sts #1917: "everything comes down
// to the XPath maps"). A Body or Header box is ticked exactly when every
// expression of its preset is in the map, so a map typed by hand ticks the
// box too. A box REPLACES its map, and unticking the last one GIVES IT BACK
// (`toggled()`); a map put to use turns its switch on (`switchFor()`). The
// remembered values are the page's, for as long as it is open.
//
// THE EXPRESSIONS ARE THE SERVICE'S SUBSET, WITH THE SERVICE'S PREFIXES. `/`,
// `//`, `*`, a name, `prefix:local`, `|`, and predicates `local-name()`,
// `namespace-uri()` and `@attr` joined by `and`, any of them inside one
// `not(…)`. A prefix is resolved from PREFIXES and never from the document —
// iya-sts's rule, because a message that bound `wst:` to a namespace of its
// own could offer a decoy the map matched. An expression naming a prefix that
// is not in PREFIXES is REFUSED, before any document is read (`compile()`).
//
// WHY THE PRESETS ARE THESE (iya-sts's argument, unchanged):
//   * ENCRYPTING THE BODY means its CONTENT (`soap:Body/*`), as
//     WS-SecurityPolicy's sp:EncryptedParts/sp:Body does: an EncryptedData in
//     place of soap:Body is no SOAP message at all.
//   * SIGNING THE BODY means the element itself (`soap:Body`), as
//     sp:SignedParts/sp:Body does.
//   * THE HEADER is every header block BUT wsse:Security, which holds the
//     signature and the keys and can be neither signed nor encrypted whole.
// Each expression is written for SOAP 1.1 and SOAP 1.2, joined by `|`.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");

// A node consumer (the tests load this module directly) may have no
// CONFIG_FILE, so fall back to info rather than failing to load.
var log = bunyan.createLogger({
  name: "wstrust_protection",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

// THE ONLY PREFIXES AN EXPRESSION MAY USE — iya-sts's table, byte for byte
// (ws-trust/web_ws_protection.ts), so a map copied from the console means
// the same thing here.
var PREFIXES = {
  soap: 'http://schemas.xmlsoap.org/soap/envelope/',
  soap11: 'http://schemas.xmlsoap.org/soap/envelope/',
  soap12: 'http://www.w3.org/2003/05/soap-envelope',
  wsse: 'http://docs.oasis-open.org/wss/2004/01/' +
    'oasis-200401-wss-wssecurity-secext-1.0.xsd',
  wsse11: 'http://docs.oasis-open.org/wss/' +
    'oasis-wss-wssecurity-secext-1.1.xsd',
  wsu: 'http://docs.oasis-open.org/wss/2004/01/' +
    'oasis-200401-wss-wssecurity-utility-1.0.xsd',
  wst: 'http://docs.oasis-open.org/ws-sx/ws-trust/200512',
  wst14: 'http://docs.oasis-open.org/ws-sx/ws-trust/200802',
  wst2005: 'http://schemas.xmlsoap.org/ws/2005/02/trust',
  wst2004: 'http://schemas.xmlsoap.org/ws/2004/04/trust',
  wsa: 'http://www.w3.org/2005/08/addressing',
  wsa2004: 'http://schemas.xmlsoap.org/ws/2004/08/addressing',
  saml: 'urn:oasis:names:tc:SAML:2.0:assertion',
  saml11: 'urn:oasis:names:tc:SAML:1.0:assertion',
  ds: 'http://www.w3.org/2000/09/xmldsig#',
  xenc: 'http://www.w3.org/2001/04/xmlenc#',
  wsp: 'http://schemas.xmlsoap.org/ws/2004/09/policy'
};

var XENC_ELEMENT = 'http://www.w3.org/2001/04/xmlenc#Element';
var XENC_CONTENT = 'http://www.w3.org/2001/04/xmlenc#Content';

// Every header block but the security header, under one SOAP prefix.
var NOT_SECURITY = "[not(local-name()='Security' and namespace-uri()='" +
  PREFIXES.wsse + "')]";

var BODY_CONTENT = '/soap11:Envelope/soap11:Body/* | ' +
  '/soap12:Envelope/soap12:Body/*';
var BODY = '/soap11:Envelope/soap11:Body | /soap12:Envelope/soap12:Body';
var HEADER_BLOCKS = '/soap11:Envelope/soap11:Header/*' + NOT_SECURITY +
  ' | /soap12:Envelope/soap12:Header/*' + NOT_SECURITY;
// The security header's Timestamp, which this page's "Timestamp" boxes sign
// (and which iya-sts always signs in a signed answer).
var TIMESTAMP = '/soap11:Envelope/soap11:Header/wsse:Security/wsu:Timestamp' +
  ' | /soap12:Envelope/soap12:Header/wsse:Security/wsu:Timestamp';
// The message signature, iya-sts's SIGNATURE_PATH: what its
// wstrustEncryptSignature adds to the response map (sp:EncryptSignature).
var SIGNATURE = '/soap11:Envelope/soap11:Header/wsse:Security/ds:Signature' +
  ' | /soap12:Envelope/soap12:Header/wsse:Security/ds:Signature';

// THE FOUR MAPS, by the field that holds each, with its presets, its switch
// (the checkbox it is read under) and the iya-sts attribute it mirrors. Each
// preset is one checkbox on the page (`box`): the console's Body and Header,
// and the two this page had as fixed checkboxes before the maps — the
// Timestamp a signature covers, and (iya-sts's wstrustEncryptSignature) the
// encrypted signature. Every one of them is READ FROM and WRITTEN TO the
// map, so the map is the one record of what is signed and encrypted.
var MAPS = {
  wst_encrypt_request_elements: {
    presets: {
      body: { exprs: [BODY_CONTENT], box: 'wst_encrypt_body' },
      header: { exprs: [HEADER_BLOCKS], box: 'wst_encrypt_headers' } },
    switchId: 'wst_encrypt_request',
    console: 'wstrustEncryptRequestElements' },
  wst_expect_encrypt_response_elements: {
    presets: {
      body: { exprs: [BODY_CONTENT], box: 'wst_expect_encrypt_body' },
      header: { exprs: [HEADER_BLOCKS], box: 'wst_expect_encrypt_headers' },
      signature: { exprs: [SIGNATURE],
                   box: 'wst_expect_encrypt_signature' } },
    switchId: 'wst_expect_encrypt_response',
    console: 'wstrustEncryptResponseElements' },
  wst_sign_request_elements: {
    presets: {
      body: { exprs: [BODY], box: 'wst_sign_body' },
      timestamp: { exprs: [TIMESTAMP], box: 'wst_sign_timestamp' },
      header: { exprs: [HEADER_BLOCKS], box: 'wst_sign_headers' } },
    switchId: 'wst_sign_request',
    console: 'wstrustSignRequestElements' },
  wst_expect_sign_response_elements: {
    presets: {
      body: { exprs: [BODY], box: 'wst_expect_sign_body' },
      timestamp: { exprs: [TIMESTAMP], box: 'wst_expect_sign_timestamp' },
      header: { exprs: [HEADER_BLOCKS], box: 'wst_expect_sign_headers' } },
    switchId: 'wst_expect_sign_response',
    console: 'wstrustSignResponseElements' }
};

// Every preset box on the page, by id: { map, part }.
var BOXES = {};
Object.keys(MAPS).forEach(function (map) {
  Object.keys(MAPS[map].presets).forEach(function (part) {
    BOXES[MAPS[map].presets[part].box] = { map: map, part: part };
  });
});

// What each map holds for a reader who never touched it: what the fixed
// checkboxes signed and encrypted by default (the Body, and the Timestamp
// for a signature), so an untouched page builds the request it always did.
var DEFAULTS = {
  wst_encrypt_request_elements: [BODY_CONTENT],
  wst_expect_encrypt_response_elements: [BODY_CONTENT],
  wst_sign_request_elements: [BODY, TIMESTAMP],
  wst_expect_sign_response_elements: [BODY, TIMESTAMP]
};

// The single-expression field the builder may also fill: the request element
// whose certificate the response is expected to be encrypted to (iya-sts:
// wstrustResponseRecipientXPath).
var RECIPIENT_FIELD = 'wst_expect_recipient_xpath';

// The fields the XPath builder may add an expression to.
var TARGETS = Object.keys(MAPS).concat([RECIPIENT_FIELD]);

// The most elements one map may select in one message (iya-sts's bound,
// #2007's review): a broad `//*` on a large message is a walk per node.
var MOST_SELECTED = 256;

// WHAT EACH MAP HELD BEFORE A BOX FIRST REPLACED IT, and what each switch
// was before a map turned it on — the page's memory, gone with a reload.
var REMEMBERED = {};
var SWITCH_REMEMBERED = {};

// ---------------------------------------------------------------------------
// The presets
// ---------------------------------------------------------------------------

// The values of a map as a list: one expression a line, trimmed, the empty
// ones left out. Accepts a list as well.
function parseMap(text) {
  log.debug("Entering parseMap().");
  var list = Array.isArray(text) ? text : String(text == null ? '' : text)
    .split(/\r?\n/);
  var out = list.map(function (one) {
    return String(one == null ? '' : one).trim();
  }).filter(function (one) {
    return !!one;
  });
  log.debug("Leaving parseMap(). " + out.length);
  return out;
}

// The text a map's textarea holds for `values`.
function formatMap(values) {
  log.debug("Entering formatMap().");
  log.debug("Leaving formatMap().");
  return parseMap(values).join('\n');
}

// The expressions one preset writes into one map, or none.
function expressions(map, part) {
  log.debug("Entering expressions().");
  var row = Object.prototype.hasOwnProperty.call(MAPS, map) ? MAPS[map]
    : null;
  if (!row || !Object.prototype.hasOwnProperty.call(row.presets, part)) {
    log.debug("Leaving expressions(). No preset.");
    return [];
  }
  log.debug("Leaving expressions().");
  return row.presets[part].exprs.slice();
}

// The preset parts a map has.
function partsOf(map) {
  log.debug("Entering partsOf().");
  log.debug("Leaving partsOf().");
  return Object.prototype.hasOwnProperty.call(MAPS, map)
    ? Object.keys(MAPS[map].presets) : [];
}

// Every box of a map, ticked or not, as the map says: { boxId: boolean }.
function boxesFor(map, values) {
  log.debug("Entering boxesFor().");
  var out = {};
  partsOf(map).forEach(function (part) {
    out[MAPS[map].presets[part].box] = isOn(values, map, part);
  });
  log.debug("Leaving boxesFor().");
  return out;
}

// Whether a preset box is ticked: every one of its expressions is in the map.
function isOn(values, map, part) {
  log.debug("Entering isOn().");
  var held = parseMap(values);
  var wanted = expressions(map, part);
  var on = wanted.length > 0 && wanted.every(function (one) {
    return held.indexOf(one) >= 0;
  });
  log.debug("Leaving isOn(). " + on);
  return on;
}

// What a map holds after one of its boxes is ticked or unticked (iya-sts's
// `toggled()`). A tick REPLACES the map with the presets of the boxes then
// ticked, remembering what else it held; an untick leaves the presets of
// the boxes still ticked, and when none is, the map gets back what it held
// before a box first replaced it. An untick with nothing remembered removes
// that preset alone. Returns { values, remembered } — remembered is null
// once given back.
function toggled(values, map, part, on, remembered) {
  log.debug("Entering toggled().");
  var parts = partsOf(map);
  var held = parseMap(values);
  var before = parts.filter(function (one) {
    return isOn(held, map, one);
  });
  var kept = remembered ? remembered.slice() : null;
  if (!kept) {
    var presets = [];
    before.forEach(function (one) {
      expressions(map, one).forEach(function (expr) {
        presets.push(expr);
      });
    });
    kept = held.filter(function (one) {
      return presets.indexOf(one) < 0;
    });
  }
  var ticked = parts.filter(function (one) {
    return one === part ? !!on : before.indexOf(one) >= 0;
  });
  if (!on && !remembered) {
    // NOTHING REMEMBERED: the map was never replaced by a box on this page
    // (it was loaded, typed or migrated), so unticking takes away exactly
    // that preset's expressions — those no box still ticked also writes —
    // and keeps everything else, in its order.
    var still = [];
    ticked.forEach(function (one) {
      still = still.concat(expressions(map, one));
    });
    var gone = expressions(map, part).filter(function (expr) {
      return still.indexOf(expr) < 0;
    });
    log.debug("Leaving toggled(). Preset removed.");
    return { values: held.filter(function (one) {
      return gone.indexOf(one) < 0;
    }), remembered: null };
  }
  if (!ticked.length) {
    log.debug("Leaving toggled(). Given back.");
    return { values: kept, remembered: null };
  }
  var next = [];
  ticked.forEach(function (one) {
    expressions(map, one).forEach(function (expr) {
      if (next.indexOf(expr) < 0) {
        next.push(expr);
      }
    });
  });
  log.debug("Leaving toggled(). Replaced.");
  return { values: next, remembered: kept };
}

// One box changed on the page: the map's new values, with what it held
// before remembered by map, and forgotten once given back.
function boxChanged(map, part, on, values) {
  log.debug("Entering boxChanged().");
  var done = toggled(values, map, part, on,
    Object.prototype.hasOwnProperty.call(REMEMBERED, map) ? REMEMBERED[map]
                                                           : null);
  if (done.remembered) {
    REMEMBERED[map] = done.remembered;
  } else {
    delete REMEMBERED[map];
  }
  log.debug("Leaving boxChanged().");
  return done.values;
}

// THE MAP'S SWITCH FOLLOWS THE MAP (rcbj on iya-sts, 2026-11-23). A map put
// to use — a box ticked, the builder's list added, a value typed into an
// empty map — turns its switch on, remembering what it was; the map given
// back or emptied turns it back. `current` and the answer are booleans.
function switchFor(map, inUse, current) {
  log.debug("Entering switchFor().");
  var held = Object.prototype.hasOwnProperty.call(SWITCH_REMEMBERED, map);
  if (inUse) {
    if (!current && !held) {
      SWITCH_REMEMBERED[map] = !!current;
    }
    log.debug("Leaving switchFor(). On.");
    return true;
  }
  if (!held) {
    log.debug("Leaving switchFor(). Unchanged.");
    return !!current;
  }
  var back = SWITCH_REMEMBERED[map];
  delete SWITCH_REMEMBERED[map];
  log.debug("Leaving switchFor(). Back to " + back + ".");
  return back;
}

// The reader set a switch by hand: forget what it was before.
function switchDecided(map) {
  log.debug("Entering switchDecided().");
  delete SWITCH_REMEMBERED[map];
  log.debug("Leaving switchDecided().");
}

// Forget everything the boxes and switches remembered, as a reload does.
function forget() {
  log.debug("Entering forget().");
  Object.keys(REMEMBERED).forEach(function (key) {
    delete REMEMBERED[key];
  });
  Object.keys(SWITCH_REMEMBERED).forEach(function (key) {
    delete SWITCH_REMEMBERED[key];
  });
  log.debug("Leaving forget().");
}

// What adding the builder's list to a field leaves in it: the field's values
// with each expression not already there appended, or, for the recipient's
// single expression, the list's one expression (null when it has more or
// fewer than one).
function merged(field, held, list) {
  log.debug("Entering merged().");
  var exprs = parseMap(list);
  if (field === RECIPIENT_FIELD) {
    log.debug("Leaving merged(). The recipient.");
    return exprs.length === 1 ? { values: exprs, added: 1 } : null;
  }
  var values = parseMap(held);
  var added = 0;
  exprs.forEach(function (expr) {
    if (values.indexOf(expr) < 0) {
      values.push(expr);
      added++;
    }
  });
  log.debug("Leaving merged(). " + added);
  return { values: values, added: added };
}

// THE MIGRATION OF THE FIXED CHECKBOXES THIS PAGE HAD UNTIL THE MAPS
// ARRIVED. "Digitally sign the request" signed the Body (and the Timestamp,
// which keeps its own box), "Also sign the SOAP headers" every header block
// but wsse:Security; "Encrypt the request body" encrypted the Body's content
// and "Also encrypt the SOAP headers" every header block. So a stored map
// that is absent is the Body preset, plus the Header preset where the old box
// was ticked. `stored` is the map's stored text or null; `legacyHeaders` the
// old box's stored value or null.
function migratedMap(map, stored, legacy) {
  log.debug("Entering migratedMap().");
  if (stored !== null && stored !== undefined) {
    log.debug("Leaving migratedMap(). Already a map.");
    return parseMap(stored);
  }
  var old = legacy || {};
  var ticked = function (value, byDefault) {
    if (value === null || value === undefined) {
      return byDefault;
    }
    return value === '1' || value === 'true' || value === 'on';
  };
  var out = expressions(map, 'body');
  // The Timestamp box was ticked by default, so a reader who never stored
  // it signed the Timestamp.
  if (partsOf(map).indexOf('timestamp') >= 0 &&
      ticked(old.timestamp, true)) {
    out = out.concat(expressions(map, 'timestamp'));
  }
  if (ticked(old.headers, false)) {
    out = out.concat(expressions(map, 'header'));
  }
  log.debug("Leaving migratedMap(). " + out.length + " expression(s).");
  return out;
}

// ---------------------------------------------------------------------------
// Writing an expression from an element (the builder)
// ---------------------------------------------------------------------------

// An element's name as a step: `prefix:local` with this service's prefix
// for its namespace, else `*[local-name()='…' and namespace-uri()='…']`,
// else the bare name for no namespace. '' for a name or namespace holding an
// apostrophe: the subset's literals are single-quoted and XPath 1.0 has no
// escape, so no expression in it can name one.
function stepFor(local, ns) {
  log.debug("Entering stepFor().");
  if (String(local).indexOf("'") >= 0 || String(ns).indexOf("'") >= 0) {
    log.debug("Leaving stepFor(). An apostrophe.");
    return '';
  }
  if (!ns) {
    log.debug("Leaving stepFor(). No namespace.");
    return local;
  }
  var prefix = Object.keys(PREFIXES).filter(function (one) {
    // soap is soap11's alias: the builder writes the explicit one.
    return one !== 'soap' && PREFIXES[one] === ns;
  })[0];
  if (prefix) {
    log.debug("Leaving stepFor(). " + prefix + ".");
    return prefix + ':' + local;
  }
  log.debug("Leaving stepFor(). By local-name() and namespace-uri().");
  return "*[local-name()='" + local + "' and namespace-uri()='" + ns + "']";
}

// An absolute expression for one element, from the document element down.
// `chain` is [{ local, ns }], outermost first; '' where a step cannot be
// written.
function pathFor(chain) {
  log.debug("Entering pathFor().");
  var steps = (chain || []).map(function (one) {
    return stepFor(one.local, one.ns);
  });
  if (!steps.length || steps.some(function (one) {
    return !one;
  })) {
    log.debug("Leaving pathFor(). Not writable.");
    return '';
  }
  log.debug("Leaving pathFor().");
  return steps.map(function (one) {
    return '/' + one;
  }).join('');
}

// The chain pathFor() takes for one element of a parsed document.
function chainOf(element) {
  log.debug("Entering chainOf().");
  var chain = [];
  var at = element;
  while (at && at.nodeType === 1) {
    chain.unshift({ local: String(at.localName || at.nodeName),
                    ns: String(at.namespaceURI || '') });
    at = at.parentNode;
  }
  log.debug("Leaving chainOf(). " + chain.length);
  return chain;
}

// A prefix resolved the way the evaluator does: from PREFIXES only.
function resolve(prefix) {
  log.debug("Entering resolve().");
  log.debug("Leaving resolve().");
  return Object.prototype.hasOwnProperty.call(PREFIXES, String(prefix))
    ? PREFIXES[String(prefix)] : null;
}

// ---------------------------------------------------------------------------
// The evaluator — iya-sts's subset (ws_encryption.ts select()), compiled
// first so that an expression is refused (syntax, or a prefix not in
// PREFIXES) whatever the document holds.
//
// HOT PATH: the step and predicate matchers below run once per node of the
// document an expression walks, and the splitters once per character, so
// they carry no Entering/Leaving pair — a debug line each would drown the
// log. compile() and select() are the entry points and log.
// ---------------------------------------------------------------------------

function splitOutside(text, sep) {
  var parts = [];
  var start = 0;
  var depth = 0;
  var parens = 0;
  var quote = false;
  for (var i = 0; i < text.length; i++) {
    var ch = text.charAt(i);
    if (ch === "'") {
      quote = !quote;
    } else if (!quote && ch === '[') {
      depth += 1;
    } else if (!quote && ch === ']') {
      depth -= 1;
      if (depth < 0) {
        throw new Error('a bracket is not opened');
      }
    } else if (!quote && ch === '(') {
      parens += 1;
    } else if (!quote && ch === ')') {
      parens -= 1;
      if (parens < 0) {
        throw new Error('a parenthesis is not opened');
      }
    } else if (!quote && depth === 0 && parens === 0 &&
               text.substr(i, sep.length) === sep) {
      parts.push(text.slice(start, i));
      i += sep.length - 1;
      start = i + 1;
    }
  }
  if (quote) {
    throw new Error('a quoted literal is not closed');
  }
  parts.push(text.slice(start));
  return parts;
}

function bracket(text, open) {
  var depth = 0;
  var quote = false;
  for (var i = open; i < text.length; i++) {
    var ch = text.charAt(i);
    if (ch === "'") {
      quote = !quote;
    } else if (!quote && ch === '[') {
      depth += 1;
    } else if (!quote && ch === ']') {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  throw new Error('a predicate is not closed');
}

function checkedPrefix(prefix) {
  if (!Object.prototype.hasOwnProperty.call(PREFIXES, prefix)) {
    throw new Error('the prefix "' + prefix + '" is not one of the ' +
                    'prefixes an expression may use (' +
                    Object.keys(PREFIXES).join(', ') + ')');
  }
  return PREFIXES[prefix];
}

function onePredicate(term) {
  var negated = /^not\(([\s\S]*)\)$/.exec(term);
  if (negated) {
    var inner = predicatesOf(negated[1].trim());
    if (inner.some(function (one) {
      return one.kind === 'not';
    })) {
      throw new Error('a not() inside a not() is not in the subset');
    }
    return { kind: 'not', terms: inner };
  }
  var matched = /^local-name\(\)\s*=\s*'([^']*)'$/.exec(term);
  if (matched) {
    return { kind: 'local-name', value: matched[1] };
  }
  matched = /^namespace-uri\(\)\s*=\s*'([^']*)'$/.exec(term);
  if (matched) {
    return { kind: 'namespace-uri', value: matched[1] };
  }
  matched = /^@([A-Za-z_][\w.-]*)(?::([A-Za-z_][\w.-]*))?/.exec(term);
  var rest = matched
    ? /^(?:\s*=\s*'([^']*)')?$/.exec(term.slice(matched[0].length)) : null;
  if (matched && rest) {
    return { kind: 'attr',
             ns: matched[2] ? checkedPrefix(matched[1]) : null,
             local: matched[2] || matched[1],
             value: rest[1], exists: rest[1] === undefined };
  }
  throw new Error('a predicate is not local-name(), namespace-uri() or ' +
                  '@attr: ' + term);
}

function predicatesOf(body) {
  return splitOutside(body, ' and ').map(function (part) {
    return onePredicate(part.trim());
  });
}

function parseStep(text, start) {
  var i = start;
  var kind = 'name';
  var ns = null;
  var local = '';
  if (text.charAt(i) === '@') {
    throw new Error('an attribute step selects an attribute, and only ' +
                    'elements can be signed or encrypted');
  }
  if (text.charAt(i) === '*') {
    kind = 'star';
    i += 1;
  } else {
    var matched = /^([A-Za-z_][\w.-]*)(?::([A-Za-z_][\w.-]*|\*))?/
      .exec(text.slice(i));
    if (!matched) {
      throw new Error('a step is not a name or *');
    }
    if (matched[2] === '*') {
      throw new Error('a prefix:* test is not in the subset');
    }
    i += matched[0].length;
    if (text.charAt(i) === '(') {
      throw new Error(matched[0] + '() selects ' +
                      (/^(text|comment|processing-instruction)$/
                        .test(matched[0]) ? 'a node that is not an element'
                                          : 'with a function') +
                      ', which is not in the subset: only elements can be ' +
                      'signed or encrypted');
    }
    if (matched[2]) {
      ns = checkedPrefix(matched[1]);
      local = matched[2];
    } else {
      local = matched[1];
    }
  }
  var predicates = [];
  if (text.charAt(i) === '[') {
    var closed = bracket(text, i);
    predicates = predicatesOf(text.slice(i + 1, closed));
    i = closed + 1;
  }
  return { kind: kind, ns: ns, local: local, predicates: predicates,
           next: i };
}

function compilePath(text) {
  if (text.charAt(0) !== '/') {
    throw new Error('a relative path is not in the subset');
  }
  var steps = [];
  var i = 0;
  while (i < text.length) {
    var deep = text.substr(i, 2) === '//';
    i += deep ? 2 : 1;
    if (i >= text.length) {
      throw new Error('a trailing slash is not in the subset');
    }
    var step = parseStep(text, i);
    step.deep = deep;
    i = step.next;
    if (i < text.length && text.charAt(i) !== '/') {
      throw new Error('unexpected "' + text.charAt(i) + '" after a step');
    }
    steps.push(step);
  }
  return steps;
}

// An expression compiled: { ok, branches } or { ok: false, error }.
function compile(expr) {
  log.debug("Entering compile().");
  var text = String(expr == null ? '' : expr).trim();
  if (!text) {
    log.debug("Leaving compile(). Empty.");
    return { ok: false, error: 'the expression is empty' };
  }
  try {
    var branches = splitOutside(text, '|').map(function (one) {
      var branch = one.trim();
      if (!branch) {
        throw new Error('the expression has an empty branch');
      }
      return compilePath(branch);
    });
    log.debug("Leaving compile(). " + branches.length + " branch(es).");
    return { ok: true, branches: branches };
  } catch (e) {
    log.debug("Caught in compile(): " + e.message);
    log.debug("Leaving compile(). Refused.");
    return { ok: false, error: e.message };
  }
}

// Every expression of a map compiled; the refusals, one line each.
function mapProblems(values) {
  log.debug("Entering mapProblems().");
  var out = [];
  parseMap(values).forEach(function (expr, n) {
    var c = compile(expr);
    if (!c.ok) {
      out.push('Expression ' + (n + 1) + ' (' + expr + '): ' + c.error);
    }
  });
  log.debug("Leaving mapProblems(). " + out.length);
  return out;
}

function predicateMatches(node, pred) {
  if (pred.kind === 'not') {
    return !pred.terms.every(function (one) {
      return predicateMatches(node, one);
    });
  }
  if (pred.kind === 'local-name') {
    return node.localName === pred.value;
  }
  if (pred.kind === 'namespace-uri') {
    return String(node.namespaceURI || '') === pred.value;
  }
  var attrs = node.attributes || [];
  for (var i = 0; i < attrs.length; i++) {
    var attr = attrs[i];
    var local = attr.localName || attr.name;
    if (pred.ns) {
      if ((attr.namespaceURI || null) !== pred.ns || local !== pred.local) {
        continue;
      }
    } else if (local !== pred.local && attr.name !== pred.local) {
      continue;
    }
    return pred.exists || String(attr.value) === pred.value;
  }
  return false;
}

function stepMatches(node, step) {
  if (step.kind === 'name') {
    var ns = node.namespaceURI || null;
    if (node.localName !== step.local || ns !== step.ns) {
      return false;
    }
  }
  for (var i = 0; i < step.predicates.length; i++) {
    if (!predicateMatches(node, step.predicates[i])) {
      return false;
    }
  }
  return true;
}

function descendantsOrSelf(nodes) {
  var out = [];
  var walk = function (node) {
    if (out.indexOf(node) >= 0) {
      return;
    }
    out.push(node);
    var kids = node.childNodes || [];
    for (var i = 0; i < kids.length; i++) {
      walk(kids[i]);
    }
  };
  nodes.forEach(walk);
  return out;
}

function childAxis(nodes, step) {
  var out = [];
  nodes.forEach(function (node) {
    var kids = node.childNodes || [];
    for (var k = 0; k < kids.length; k++) {
      if (kids[k].nodeType === 1 && stepMatches(kids[k], step) &&
          out.indexOf(kids[k]) < 0) {
        out.push(kids[k]);
      }
    }
  });
  return out;
}

// Document order, each node once.
function inOrder(nodes) {
  var unique = [];
  nodes.forEach(function (one) {
    if (unique.indexOf(one) < 0) {
      unique.push(one);
    }
  });
  unique.sort(function (a, b) {
    if (a === b) {
      return 0;
    }
    var pos = a.compareDocumentPosition(b);
    if (pos & 4) {
      return -1;
    }
    if (pos & 2) {
      return 1;
    }
    return 0;
  });
  return unique;
}

// The elements an expression selects in `doc`: { ok, nodes } or
// { ok: false, error } for an expression outside the subset.
function select(doc, expr) {
  log.debug("Entering select().");
  var compiled = compile(expr);
  if (!compiled.ok) {
    log.debug("Leaving select(). Not compiled.");
    return compiled;
  }
  var nodes = [];
  compiled.branches.forEach(function (steps) {
    var at = [doc];
    steps.forEach(function (step) {
      at = childAxis(step.deep ? descendantsOrSelf(at) : at, step);
    });
    nodes = nodes.concat(at);
  });
  var out = inOrder(nodes);
  log.debug("Leaving select(). " + out.length + " node(s).");
  return { ok: true, nodes: out };
}

// The id an element already carries, in the spellings a signature's
// Reference resolves: wsu:Id first, then ID, AssertionID and Id.
function idOf(node) {
  log.debug("Entering idOf().");
  var out = String((node.getAttributeNS &&
                    node.getAttributeNS(PREFIXES.wsu, 'Id')) ||
                   node.getAttribute('ID') ||
                   node.getAttribute('AssertionID') ||
                   node.getAttribute('Id') || '');
  log.debug("Leaving idOf().");
  return out;
}

// The envelope's own Header, Body and the Header's wsse:Security.
function envelopeOf(doc) {
  log.debug("Entering envelopeOf().");
  var env = doc && doc.documentElement;
  var out = { envelope: null, header: null, body: null, security: null };
  if (!env || env.localName !== 'Envelope') {
    log.debug("Leaving envelopeOf(). Not an envelope.");
    return out;
  }
  out.envelope = env;
  for (var c = env.firstChild; c; c = c.nextSibling) {
    if (c.nodeType === 1 && c.localName === 'Header' && !out.header) {
      out.header = c;
    } else if (c.nodeType === 1 && c.localName === 'Body' && !out.body) {
      out.body = c;
    }
  }
  for (var h = out.header ? out.header.firstChild : null; h;
       h = h.nextSibling) {
    if (h.nodeType === 1 && h.localName === 'Security' &&
        h.namespaceURI === PREFIXES.wsse) {
      out.security = h;
      break;
    }
  }
  log.debug("Leaving envelopeOf().");
  return out;
}

// What a map selects in `doc`, held to the rules every map shares here:
// every expression must compile, none may select the envelope or the
// security header (it holds the signature and the keys), and the total is
// bounded. An expression that selects nothing is a WARNING, not a refusal:
// a debugger may send what a strict STS refuses. Returns
// { nodes (document order), warnings[], perExpression: [{ expr, count }] }
// or throws with the reason.
function selectMap(doc, values, what) {
  log.debug("Entering selectMap().");
  var parts = envelopeOf(doc);
  var nodes = [];
  var warnings = [];
  var perExpression = [];
  parseMap(values).forEach(function (expr, n) {
    var found = select(doc, expr);
    if (!found.ok) {
      log.debug("Leaving selectMap(). An expression is refused.");
      throw new Error(what + ' map, expression ' + (n + 1) + ': ' +
                      found.error);
    }
    found.nodes.forEach(function (node) {
      if (node === parts.envelope || node === parts.security) {
        log.debug("Leaving selectMap(). The envelope or the security " +
                  "header.");
        throw new Error(what + ' map, expression ' + (n + 1) + ' selects ' +
                        'the ' + (node === parts.security
                          ? 'wsse:Security header, which holds the ' +
                            'signature and the keys'
                          : 'soap:Envelope itself') +
                        ' and cannot be ' + (what === 'Signing' ? 'signed'
                          : 'encrypted') + ' whole.');
      }
      nodes.push(node);
    });
    perExpression.push({ expr: expr, count: found.nodes.length });
    if (!found.nodes.length) {
      warnings.push(what + ' map, expression ' + (n + 1) +
                    ' matched nothing in this message.');
    }
  });
  var out = inOrder(nodes);
  if (out.length > MOST_SELECTED) {
    log.debug("Leaving selectMap(). Too many.");
    throw new Error(what + ' map selects ' + out.length + ' elements; at ' +
                    'most ' + MOST_SELECTED + ' are allowed.');
  }
  log.debug("Leaving selectMap(). " + out.length + " element(s).");
  return { nodes: out, warnings: warnings, perExpression: perExpression };
}

// ---------------------------------------------------------------------------
// The request: what to sign, and the encryption
// ---------------------------------------------------------------------------

// THE ELEMENTS THE SIGNATURE REFERENCES, in the order the fixed checkboxes
// produced them, so a map that is just the presets signs exactly what the
// page signed before the maps: the Body first (where the map selects it),
// then the security header's Timestamp (where it does), then every other
// selected element in document order. The caller is common/xmldsig.js's
// signWsSecurity(), through its `selectTargets` option.
function signTargets(doc, values) {
  log.debug("Entering signTargets().");
  var parts = envelopeOf(doc);
  var picked = selectMap(doc, values, 'Signing');
  var out = [];
  if (parts.body && picked.nodes.indexOf(parts.body) >= 0) {
    out.push(parts.body);
  }
  var timestamp = null;
  for (var c = parts.security ? parts.security.firstChild : null; c;
       c = c.nextSibling) {
    if (c.nodeType === 1 && c.localName === 'Timestamp' &&
        c.namespaceURI === PREFIXES.wsu) {
      timestamp = c;
      break;
    }
  }
  if (timestamp && picked.nodes.indexOf(timestamp) >= 0) {
    out.push(timestamp);
  }
  picked.nodes.forEach(function (node) {
    if (out.indexOf(node) < 0) {
      out.push(node);
    }
  });
  log.debug("Leaving signTargets(). " + out.length + " reference(s).");
  return { nodes: out, warnings: picked.warnings };
}

// How deep an element is: the deepest is encrypted first, as iya-sts seals.
function depth(node) {
  log.debug("Entering depth().");
  var n = 0;
  for (var at = node; at && at.parentNode; at = at.parentNode) {
    n++;
  }
  log.debug("Leaving depth(). " + n);
  return n;
}

// THE ENCRYPTION THE MAP NAMES, after any signature. Each selected element
// is replaced the way iya-sts opens it (ws_encryption.ts openRequest()):
//
//   * the soap:Body ITSELF is CONTENT encryption: its children become one
//     EncryptedData of Type Content, the Body element stays (an
//     EncryptedData in place of soap:Body would be no SOAP message);
//   * a HEADER BLOCK (a child of soap:Header) becomes a WS-Security 1.1
//     wsse11:EncryptedHeader holding an Element EncryptedData, with a wsu:Id
//     of its own;
//   * any other element is encrypted as the Encrypted Type menu says:
//     Element (the element replaced by the EncryptedData) or Content (the
//     element kept, its children replaced).
//
// The deepest is encrypted first; an element inside one already encrypted
// is encrypted again with it. `encrypt(xmlString, type)` returns the
// EncryptedData's text (xmldsig.js's encryptXml() with the page's options);
// `randomHex()` makes the EncryptedHeader ids. Returns { xml, warnings,
// count } or throws: a map that selects nothing at all is refused, because
// "encrypt the request" with nothing encrypted is the one result nobody
// asked for.
function encryptByMap(xml, values, encrypt, opts) {
  log.debug("Entering encryptByMap().");
  var o = opts || {};
  var doc = new DOMParser().parseFromString(String(xml), 'application/xml');
  var parts = envelopeOf(doc);
  if (!parts.envelope) {
    log.debug("Leaving encryptByMap(). Not an envelope.");
    throw new Error('Not a SOAP envelope: nothing to encrypt.');
  }
  if (!parseMap(values).length) {
    log.debug("Leaving encryptByMap(). Empty map.");
    throw new Error('Request encryption is on and the encryption map is ' +
                    'empty — tick Body or Header, or add an expression.');
  }
  var picked = selectMap(doc, values, 'Encryption');
  if (!picked.nodes.length) {
    log.debug("Leaving encryptByMap(). Nothing selected.");
    throw new Error('The encryption map selects nothing in this request' +
                    (parts.header ? '' : ' (it has no SOAP header — add ' +
                     'WS-Addressing headers for the Header preset)') + '.');
  }
  var elementType = o.elementType || XENC_ELEMENT;
  var headerIndex = {};
  var headerCount = 0;
  for (var h = parts.header ? parts.header.firstChild : null; h;
       h = h.nextSibling) {
    if (h.nodeType === 1 && h !== parts.security) {
      headerCount++;
      headerIndex[headerCount] = h;
    }
  }
  var ordered = picked.nodes.slice().sort(function (a, b) {
    return depth(b) - depth(a);
  });
  var serializer = new XMLSerializer();
  var parser = new DOMParser();
  var imported = function (text) {
    return doc.importNode(parser.parseFromString(text, 'application/xml')
      .documentElement, true);
  };
  var done = 0;
  ordered.forEach(function (node) {
    if (!node.parentNode || !doc.documentElement.contains ||
        !isAttached(doc, node)) {
      return;
    }
    if (node === parts.body) {
      var content = encrypt(serializer.serializeToString(node), XENC_CONTENT);
      while (node.firstChild) {
        node.removeChild(node.firstChild);
      }
      node.appendChild(imported(content));
    } else if (node.parentNode === parts.header) {
      var n = 0;
      Object.keys(headerIndex).forEach(function (k) {
        if (headerIndex[k] === node) {
          n = Number(k);
        }
      });
      var encXml = encrypt(serializer.serializeToString(node), XENC_ELEMENT);
      var holder = doc.createElementNS(PREFIXES.wsse11,
                                       'wsse11:EncryptedHeader');
      holder.setAttributeNS(PREFIXES.wsu, 'wsu:Id', 'eh-' + n + '-' +
          (o.randomHex ? o.randomHex() : String(n)));
      holder.appendChild(imported(encXml));
      node.parentNode.replaceChild(holder, node);
    } else if (elementType === XENC_CONTENT) {
      var inner = encrypt(serializer.serializeToString(node), XENC_CONTENT);
      while (node.firstChild) {
        node.removeChild(node.firstChild);
      }
      node.appendChild(imported(inner));
    } else {
      var whole = encrypt(serializer.serializeToString(node), XENC_ELEMENT);
      node.parentNode.replaceChild(imported(whole), node);
    }
    done++;
  });
  log.debug("Leaving encryptByMap(). " + done + " encrypted.");
  return { xml: serializer.serializeToString(doc), warnings: picked.warnings,
           count: done };
}

// Whether `node` is still in `doc` (an ancestor encrypted first would have
// taken it out). Walks up; once per selected element.
function isAttached(doc, node) {
  log.debug("Entering isAttached().");
  for (var at = node; at; at = at.parentNode) {
    if (at === doc) {
      log.debug("Leaving isAttached(). Yes.");
      return true;
    }
  }
  log.debug("Leaving isAttached(). No.");
  return false;
}

// ---------------------------------------------------------------------------
// The response: what the debugger EXPECTED, checked
// ---------------------------------------------------------------------------

// Whether `node` or an ancestor was restored from ciphertext
// (wss_verify.js's decryptMessage() marks each restored element).
function wasRestored(node) {
  log.debug("Entering wasRestored().");
  for (var at = node; at && at.nodeType === 1; at = at.parentNode) {
    if (at._wstRestored) {
      log.debug("Leaving wasRestored(). Yes.");
      return true;
    }
  }
  log.debug("Leaving wasRestored(). No.");
  return false;
}

// Whether `node` is covered by a verified reference: it or an ancestor
// carries an id a reference with a valid digest names.
function coveredBy(node, okIds) {
  log.debug("Entering coveredBy().");
  for (var at = node; at && at.nodeType === 1; at = at.parentNode) {
    var id = idOf(at);
    if (id && okIds.indexOf(id) >= 0) {
      log.debug("Leaving coveredBy(). By #" + id + ".");
      return id;
    }
  }
  log.debug("Leaving coveredBy(). Not covered.");
  return '';
}

// A short name for an element in a report row.
function nameOf(node) {
  log.debug("Entering nameOf().");
  log.debug("Leaving nameOf().");
  return node ? String(node.nodeName || node.localName || '') : '';
}

// The algorithms the response's ciphertext names: each EncryptedData's
// EncryptionMethod and each EncryptedKey's.
function algorithmsOf(doc) {
  log.debug("Entering algorithmsOf().");
  var data = [];
  var keys = [];
  var eds = doc.getElementsByTagNameNS(PREFIXES.xenc, 'EncryptedData');
  for (var i = 0; i < eds.length; i++) {
    var m = firstChild(eds[i], 'EncryptionMethod');
    data.push(m ? String(m.getAttribute('Algorithm') || '') : '');
  }
  var eks = doc.getElementsByTagNameNS(PREFIXES.xenc, 'EncryptedKey');
  for (var k = 0; k < eks.length; k++) {
    var km = firstChild(eks[k], 'EncryptionMethod');
    keys.push(km ? String(km.getAttribute('Algorithm') || '') : '');
  }
  log.debug("Leaving algorithmsOf().");
  return { data: data, keys: keys };
}

function firstChild(node, local) {
  log.debug("Entering firstChild().");
  for (var c = node ? node.firstChild : null; c; c = c.nextSibling) {
    if (c.nodeType === 1 && c.localName === local) {
      log.debug("Leaving firstChild(). Found.");
      return c;
    }
  }
  log.debug("Leaving firstChild(). None.");
  return null;
}

// THE CHECKS. `input`:
//   receivedDoc   the response as it arrived (parsed)
//   decryptedDoc  decryptMessage()'s document (restored elements marked),
//                 or null before Decrypt
//   outcome       wss_verify.verifyResponse()'s answer
//   expect        { signResponse, signMap, encryptResponse, encryptMap,
//                   acceptUnnamed, dataAlg, keyAlg, order } — '' or 'any'
//                   for "not checked". The Timestamp and the encrypted
//                   signature are expressions in the maps (their boxes
//                   write them), so each is a per-expression row.
//   recipient     recipientRows()'s rows, or none
// Returns rows [{ check, expected, actual, ok (true/false/null for "not
// decided yet") }]. Nothing here stops the page: a row is a report.
function checkResponse(input) {
  log.debug("Entering checkResponse().");
  var i = input || {};
  var e = i.expect || {};
  var rows = [];
  var outcome = i.outcome || { chosen: {} };
  var chosen = outcome.chosen || {};
  var hasCipher = !!(i.receivedDoc && i.receivedDoc.getElementsByTagNameNS(
    PREFIXES.xenc, 'EncryptedData').length);
  var opened = i.decryptedDoc || null;
  var add = function (check, expected, actual, ok) {
    rows.push({ check: check, expected: expected, actual: actual, ok: ok });
  };

  if (e.encryptResponse) {
    add('Response encrypted', 'yes', hasCipher ? 'yes' : 'no', hasCipher);
    var encMap = parseMap(e.encryptMap);
    if (!encMap.length) {
      add('Encryption map', 'at least one expression', 'empty', false);
    }
    encMap.forEach(function (expr) {
      var label = 'Encrypted: ' + expr;
      if (!opened) {
        add(label, 'each selected element arrived encrypted',
            hasCipher ? 'not decided — Decrypt the response first'
                      : 'the response carries no ciphertext',
            hasCipher ? null : false);
        return;
      }
      var found = select(opened, expr);
      if (!found.ok) {
        add(label, 'an expression in the subset', found.error, false);
        return;
      }
      if (!found.nodes.length) {
        add(label, 'at least one element', 'matched nothing', false);
        return;
      }
      var clear = found.nodes.filter(function (node) {
        return !wasRestored(node);
      });
      add(label, 'each selected element arrived encrypted',
          clear.length ? clear.length + ' of ' + found.nodes.length +
            ' arrived in the clear (' + clear.map(nameOf).join(', ') + ')'
            : found.nodes.length + ' of ' + found.nodes.length +
              ' encrypted (' + found.nodes.map(nameOf).join(', ') + ')',
          !clear.length);
    });
    if (opened && !e.acceptUnnamed) {
      var named = [];
      encMap.forEach(function (expr) {
        var f = select(opened, expr);
        if (f.ok) {
          named = named.concat(f.nodes);
        }
      });
      var stray = [];
      var all = opened.getElementsByTagName('*');
      for (var a = 0; a < all.length; a++) {
        if (all[a]._wstRestored && !named.some(function (n) {
          return n === all[a] || isAncestor(n, all[a]);
        })) {
          stray.push(all[a]);
        }
      }
      add('Only the mapped elements are encrypted',
          'nothing encrypted that the map does not name',
          stray.length ? 'also encrypted: ' + stray.map(nameOf).join(', ')
                       : 'none beyond the map',
          !stray.length);
    }
    if (e.dataAlg && e.dataAlg !== 'any' && i.receivedDoc) {
      var algs = algorithmsOf(i.receivedDoc);
      var bad = algs.data.filter(function (one) {
        return one !== e.dataAlg;
      });
      add('Data encryption algorithm', e.dataAlg,
          algs.data.length ? unique(algs.data).join(', ') : 'none',
          algs.data.length > 0 && !bad.length);
    }
    if (e.keyAlg && e.keyAlg !== 'any' && i.receivedDoc) {
      var kalgs = algorithmsOf(i.receivedDoc);
      var kbad = kalgs.keys.filter(function (one) {
        return one !== e.keyAlg;
      });
      add('Key transport algorithm', e.keyAlg,
          kalgs.keys.length ? unique(kalgs.keys).join(', ') : 'none',
          kalgs.keys.length > 0 && !kbad.length);
    }
    (i.recipient || []).forEach(function (r) {
      add(r.check || 'Encrypted to', r.expected, r.actual, r.ok);
    });
  }

  if (e.signResponse) {
    var present = !!chosen.present;
    add('Response signed', 'a verified message signature',
        !present ? 'none' + (outcome.received && outcome.received.encrypted
                               ? ' readable yet (the signature is ' +
                                 'encrypted — Decrypt first)' : '')
                 : (chosen.valid ? 'valid' : 'INVALID'),
        present ? !!chosen.valid
                : (outcome.received && outcome.received.encrypted && !opened
                   ? null : false));
    var okIds = (chosen.references || []).filter(function (r) {
      return r.ok && String(r.uri || '').charAt(0) === '#';
    }).map(function (r) {
      return String(r.uri).substring(1);
    });
    var signDoc = outcome.order === 'sign-then-encrypt' ? opened
      : i.receivedDoc;
    var signMap = parseMap(e.signMap);
    if (!signMap.length) {
      add('Signing map', 'at least one expression', 'empty', false);
    }
    signMap.forEach(function (expr) {
      var label = 'Signed: ' + expr;
      if (!chosen.valid || !signDoc) {
        add(label, 'each selected element covered by a verified Reference',
            'no verified signature to hold it to', present ? false : null);
        return;
      }
      var found = select(signDoc, expr);
      if (!found.ok) {
        add(label, 'an expression in the subset', found.error, false);
        return;
      }
      if (!found.nodes.length) {
        add(label, 'at least one element', 'matched nothing', false);
        return;
      }
      var loose = found.nodes.filter(function (node) {
        return !coveredBy(node, okIds);
      });
      add(label, 'each selected element covered by a verified Reference',
          loose.length ? loose.length + ' of ' + found.nodes.length +
            ' NOT covered (' + loose.map(nameOf).join(', ') + ')'
            : found.nodes.length + ' of ' + found.nodes.length + ' covered (' +
              found.nodes.map(function (node) {
                return nameOf(node) + ' by #' + coveredBy(node, okIds);
              }).join(', ') + ')',
          !loose.length);
    });
  }

  if (e.signResponse && e.encryptResponse) {
    if (e.order && e.order !== 'any') {
      add('Protection order', e.order,
          outcome.order || (hasCipher && !opened
            ? 'not decided — Decrypt the response first' : 'neither reading ' +
              'verified'),
          outcome.order ? outcome.order === e.order
            : (hasCipher && !opened ? null : false));
    }
  }
  log.debug("Leaving checkResponse(). " + rows.length + " row(s).");
  return rows;
}

function isAncestor(maybe, node) {
  log.debug("Entering isAncestor().");
  for (var at = node ? node.parentNode : null; at; at = at.parentNode) {
    if (at === maybe) {
      log.debug("Leaving isAncestor(). Yes.");
      return true;
    }
  }
  log.debug("Leaving isAncestor(). No.");
  return false;
}

function unique(list) {
  log.debug("Entering unique().");
  var out = [];
  list.forEach(function (one) {
    if (out.indexOf(one) < 0) {
      out.push(one);
    }
  });
  log.debug("Leaving unique().");
  return out;
}

// The certificate element an expression selects in a request (iya-sts's
// recipient rule): the first ds:X509Certificate or #X509v3
// BinarySecurityToken it selects, as bare base64. { ok, certB64 } or
// { ok: false, error }.
function recipientCertificate(doc, expr) {
  log.debug("Entering recipientCertificate().");
  var found = select(doc, expr);
  if (!found.ok) {
    log.debug("Leaving recipientCertificate(). Refused.");
    return { ok: false, error: found.error };
  }
  var node = found.nodes[0];
  if (!node) {
    log.debug("Leaving recipientCertificate(). Nothing.");
    return { ok: false, error: 'the recipient expression selects nothing ' +
             'in the request' };
  }
  var isCert = (node.localName === 'X509Certificate' &&
                (!node.namespaceURI || node.namespaceURI === PREFIXES.ds)) ||
    (node.localName === 'BinarySecurityToken' &&
     /#X509v3$/.test(String(node.getAttribute('ValueType') || '')));
  if (!isCert) {
    log.debug("Leaving recipientCertificate(). Not a certificate element.");
    return { ok: false, error: 'the recipient expression selects ' +
             nameOf(node) + ', not a ds:X509Certificate or an #X509v3 ' +
             'BinarySecurityToken' };
  }
  log.debug("Leaving recipientCertificate().");
  return { ok: true,
           certB64: String(node.textContent || '').replace(/\s+/g, '') };
}

// WHO THE RESPONSE WAS ENCRYPTED TO, against the certificate the page
// expected (bare base64). Each EncryptedKey's KeyInfo is read the ways a
// WS-Security answer names its recipient: an inline ds:X509Certificate, a
// #ThumbprintSHA1 KeyIdentifier (iya-sts's announce(), BSP R5426), or a
// Reference to a BinarySecurityToken — and, for a KEM (ML-KEM, or a
// composite ML-KEM under rcbj/iya-sts#2696's provisional URIs), the
// dsig11:DEREncodedKeyValue common/xmldsig.js writes, compared with the
// expected certificate's key when `publicKeyOf` is given. Anything else
// (issuer and serial, a key agreement) is reported as not decidable here
// rather than guessed. `thumbprint(certB64)` is wss_verify.thumbprintB64 and
// `publicKeyOf(certB64)` wss_verify.publicKeyB64.
function recipientRows(doc, certB64, thumbprint, label, publicKeyOf) {
  log.debug("Entering recipientRows().");
  var rows = [];
  if (!doc || !certB64) {
    log.debug("Leaving recipientRows(). Nothing to compare.");
    return rows;
  }
  var want = String(certB64).replace(/\s+/g, '');
  var print = '';
  try {
    print = thumbprint ? thumbprint(want) : '';
  } catch (e) {
    log.debug("Caught in recipientRows(): " + e.message);
    print = '';
  }
  var eks = doc.getElementsByTagNameNS(PREFIXES.xenc, 'EncryptedKey');
  for (var i = 0; i < eks.length; i++) {
    var ki = firstChild(eks[i], 'KeyInfo');
    var name = 'EncryptedKey ' + (i + 1) +
      (eks[i].getAttribute('Id') ? ' (#' + eks[i].getAttribute('Id') + ')'
                                  : '');
    var cert = ki ? ki.getElementsByTagNameNS(PREFIXES.ds,
                                              'X509Certificate')[0] : null;
    var kid = ki ? ki.getElementsByTagNameNS(PREFIXES.wsse,
                                             'KeyIdentifier')[0] : null;
    var ref = ki ? ki.getElementsByTagNameNS(PREFIXES.wsse, 'Reference')[0]
      : null;
    var dek = ki ? ki.getElementsByTagNameNS('*', 'DEREncodedKeyValue')[0]
      : null;
    var expectedKey = null;
    if (dek && typeof publicKeyOf === 'function') {
      try {
        expectedKey = publicKeyOf(want);
      } catch (e) {
        log.debug("Caught in recipientRows(): " + e.message);
        expectedKey = null;
      }
    }
    if (dek && expectedKey) {
      var held = String(dek.textContent || '').replace(/\s+/g, '');
      var same = held === expectedKey.raw || held === expectedKey.spki;
      rows.push({ check: 'Encrypted to (' + name + ')', actual: same
        ? 'the expected certificate\'s key (DEREncodedKeyValue)'
        : 'another key (DEREncodedKeyValue)', ok: same });
    } else if (cert) {
      var got = String(cert.textContent || '').replace(/\s+/g, '');
      rows.push({ check: 'Encrypted to (' + name + ')', actual: got === want
        ? 'the expected certificate (inline X509Certificate)'
        : 'a different certificate (inline X509Certificate)',
        ok: got === want });
    } else if (kid && /ThumbprintSHA1$/.test(String(
      kid.getAttribute('ValueType') || ''))) {
      var value = String(kid.textContent || '').replace(/\s+/g, '');
      rows.push({ check: 'Encrypted to (' + name + ')', actual: value ===
        print ? 'the expected certificate (ThumbprintSHA1 ' + value + ')'
        : 'another certificate (ThumbprintSHA1 ' + value + ')',
        ok: value === print });
    } else if (ref) {
      var uri = String(ref.getAttribute('URI') || '');
      var target = null;
      var all = doc.getElementsByTagNameNS(PREFIXES.wsse,
                                           'BinarySecurityToken');
      for (var b = 0; b < all.length; b++) {
        if ('#' + idOf(all[b]) === uri) {
          target = all[b];
        }
      }
      var text = target ? String(target.textContent || '')
        .replace(/\s+/g, '') : '';
      rows.push({ check: 'Encrypted to (' + name + ')', actual: target
        ? (text === want ? 'the expected certificate (token ' + uri + ')'
                         : 'a different certificate (token ' + uri + ')')
        : 'a Reference to ' + uri + ', which resolves to no token',
        ok: !!target && text === want });
    } else {
      rows.push({ check: 'Encrypted to (' + name + ')',
                  actual: 'named in a way this page does not compare (' +
                    (ki ? 'issuer and serial, a key agreement, or a KEM ' +
                          'key with no certificate to compare it with'
                        : 'no KeyInfo') + ')', ok: null });
    }
  }
  if (!eks.length) {
    rows.push({ check: 'Encrypted to', actual: 'no EncryptedKey in the ' +
                'response', ok: doc.getElementsByTagNameNS(PREFIXES.xenc,
                  'EncryptedData').length ? null : false });
  }
  rows.forEach(function (r) {
    r.expected = label || 'the expected certificate';
  });
  log.debug("Leaving recipientRows(). " + rows.length);
  return rows;
}

// ---------------------------------------------------------------------------
// The XPath builder's model (the dialog is wstrust_xpath_builder.js)
// ---------------------------------------------------------------------------

// THE BUILDER'S DEFAULT SAMPLE: a SOAP 1.2 WS-Trust 1.4 Issue request with
// WS-Addressing headers and a security header, so every preset and every
// common target has something to match.
var SAMPLE = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"' +
  ' xmlns:a="http://www.w3.org/2005/08/addressing"' +
  ' xmlns:u="http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-wssecurity-utility-1.0.xsd">' +
  '<s:Header>' +
  '<a:Action s:mustUnderstand="1">http://docs.oasis-open.org/ws-sx/' +
  'ws-trust/200512/RST/Issue</a:Action>' +
  '<a:MessageID>urn:uuid:7c1d2a52-6b5e-4a43-9f7e-0f5f0d1e2a11</a:MessageID>' +
  '<a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous' +
  '</a:Address></a:ReplyTo>' +
  '<a:To s:mustUnderstand="1">https://sts.example.com/sts</a:To>' +
  '<o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/' +
  'wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">' +
  '<u:Timestamp u:Id="_0"><u:Created>2026-12-11T12:00:00Z</u:Created>' +
  '<u:Expires>2026-12-11T12:05:00Z</u:Expires></u:Timestamp>' +
  '<o:UsernameToken u:Id="uuid-1"><o:Username>alice</o:Username>' +
  '</o:UsernameToken></o:Security>' +
  '</s:Header>' +
  '<s:Body>' +
  '<trust:RequestSecurityToken xmlns:trust="http://docs.oasis-open.org/' +
  'ws-sx/ws-trust/200512">' +
  '<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/' +
  'policy"><a:EndpointReference><a:Address>https://rp.example.com/' +
  '</a:Address></a:EndpointReference></wsp:AppliesTo>' +
  '<trust:KeyType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/' +
  'Bearer</trust:KeyType>' +
  '<trust:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/' +
  'Issue</trust:RequestType>' +
  '<trust:TokenType>urn:oasis:names:tc:SAML:2.0:assertion</trust:TokenType>' +
  '</trust:RequestSecurityToken>' +
  '</s:Body></s:Envelope>';

// The most elements the builder's tree draws; a larger message is cut off
// with a note, so a pasted megabyte cannot hang the page.
var MOST_TREE_NODES = 500;

// Every element of a sample, depth first, numbered: { index, depth, name,
// local, ns, element, path }. `path` is pathFor() of its chain ('' where a
// step cannot be written). { nodes, truncated } or { error }.
function nodesOf(xml, max) {
  log.debug("Entering nodesOf().");
  var limit = max || MOST_TREE_NODES;
  var doc;
  try {
    doc = new DOMParser().parseFromString(String(xml || ''),
                                          'application/xml');
  } catch (e) {
    log.debug("Caught in nodesOf(): " + e.message);
    log.debug("Leaving nodesOf(). Not XML.");
    return { error: 'The sample is not XML: ' + e.message };
  }
  var root = doc && doc.documentElement;
  if (!root || root.localName === 'parsererror' ||
      doc.getElementsByTagName('parsererror').length) {
    log.debug("Leaving nodesOf(). Not XML.");
    return { error: 'The sample is not well-formed XML.' };
  }
  var nodes = [];
  var truncated = false;
  var walk = function (element, depth) {
    if (nodes.length >= limit) {
      truncated = true;
      return;
    }
    nodes.push({ index: nodes.length, depth: depth,
                 name: String(element.nodeName),
                 local: String(element.localName || element.nodeName),
                 ns: String(element.namespaceURI || ''), element: element,
                 path: pathFor(chainOf(element)) });
    for (var c = element.firstChild; c; c = c.nextSibling) {
      if (c.nodeType === 1) {
        walk(c, depth + 1);
      }
    }
  };
  walk(root, 0);
  log.debug("Leaving nodesOf(). " + nodes.length + " element(s).");
  return { doc: doc, nodes: nodes, truncated: truncated };
}

function escapeHtml(text) {
  log.debug("Entering escapeHtml().");
  log.debug("Leaving escapeHtml().");
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// The tree as nested lists of buttons. Each button carries a stable id
// (`wst_xpath_node_<n>`), `data-xpath-node` (its index) and
// `data-xpath-name` (the element's name as written), so a script can click
// "the a:To node" by selector.
function treeHtml(nodes) {
  log.debug("Entering treeHtml().");
  var out = '';
  var depth = -1;
  (nodes || []).forEach(function (node) {
    if (node.depth > depth) {
      out += '<ul class="wst-xpath-tree-list">';
    } else {
      out += '</li>';
      for (var d = depth; d > node.depth; d--) {
        out += '</ul></li>';
      }
    }
    depth = node.depth;
    out += '<li><button type="button" class="wst-xpath-node" id=' +
      '"wst_xpath_node_' + node.index + '" data-xpath-node="' + node.index +
      '" data-xpath-name="' + escapeHtml(node.name) + '" title="' +
      escapeHtml(node.path || '(no expression in the subset names this ' +
                 'element)') + '">' + escapeHtml(node.name) + '</button>';
  });
  if (depth >= 0) {
    out += '</li>';
    for (var d2 = depth; d2 > 0; d2--) {
      out += '</ul></li>';
    }
    out += '</ul>';
  }
  log.debug("Leaving treeHtml().");
  return out;
}

// How many elements an expression selects in a sample: { count } or
// { error }. The same evaluator the page signs and encrypts with, so the
// count is what the map will select.
function matchCount(doc, expr) {
  log.debug("Entering matchCount().");
  var found = select(doc, expr);
  log.debug("Leaving matchCount().");
  return found.ok ? { count: found.nodes.length } : { error: found.error };
}

// The builder's list: an expression added once, in the order added.
function listAdd(list, expr) {
  log.debug("Entering listAdd().");
  var text = String(expr == null ? '' : expr).trim();
  var out = (list || []).slice();
  if (text && out.indexOf(text) < 0) {
    out.push(text);
  }
  log.debug("Leaving listAdd(). " + out.length);
  return out;
}

function listRemove(list, index) {
  log.debug("Entering listRemove().");
  var out = (list || []).slice();
  if (index >= 0 && index < out.length) {
    out.splice(index, 1);
  }
  log.debug("Leaving listRemove(). " + out.length);
  return out;
}

// The bare base64 of a certificate given as PEM or as base64 ('' if none).
function certB64Of(text) {
  log.debug("Entering certB64Of().");
  var t = String(text || '');
  var m = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/
    .exec(t);
  log.debug("Leaving certB64Of().");
  return (m ? m[1] : t).replace(/\s+/g, '');
}

// WHICH CERTIFICATE THE ANSWER SHOULD BE ENCRYPTED TO, in iya-sts's order
// (ws_encryption.ts recipientOf()): the expected certificate when set, else
// the certificate the recipient expression selects in the REQUEST, else the
// signing certificate. { certB64, label } or { error, label }.
function expectedRecipient(expect, requestDoc) {
  log.debug("Entering expectedRecipient().");
  var e = expect || {};
  if (String(e.recipientCert || '').trim()) {
    log.debug("Leaving expectedRecipient(). The expected certificate.");
    return { certB64: certB64Of(e.recipientCert),
             label: 'the expected recipient certificate' };
  }
  if (String(e.recipientXPath || '').trim()) {
    if (!requestDoc) {
      log.debug("Leaving expectedRecipient(). No request.");
      return { error: 'there is no request to read the recipient ' +
               'expression in', label: 'the recipient expression' };
    }
    var r = recipientCertificate(requestDoc, e.recipientXPath);
    log.debug("Leaving expectedRecipient(). The recipient expression.");
    return r.ok ? { certB64: r.certB64, label: 'the certificate ' +
                    e.recipientXPath + ' selects in the request' }
                : { error: r.error, label: 'the recipient expression' };
  }
  if (String(e.signerCert || '').trim()) {
    log.debug("Leaving expectedRecipient(). The signer.");
    return { certB64: certB64Of(e.signerCert),
             label: 'the request\'s signing certificate' };
  }
  log.debug("Leaving expectedRecipient(). Nothing.");
  return { error: 'no expected certificate, recipient expression or ' +
           'signing certificate', label: 'the recipient' };
}

// The whole report the response page draws: the checks, with the
// recipient's rows. `thumbprint` is wss_verify.thumbprintB64 and
// `publicKeyOf` wss_verify.publicKeyB64 (optional: without it a KEM
// recipient is reported as not compared).
function protectionReport(input, thumbprint, publicKeyOf) {
  log.debug("Entering protectionReport().");
  var i = input || {};
  var e = i.expect || {};
  var recipient = [];
  if (e.encryptResponse) {
    var who = expectedRecipient(e, i.requestDoc);
    recipient = who.error
      ? [{ check: 'Encrypted to', expected: who.label,
           actual: 'not checked: ' + who.error, ok: null }]
      : recipientRows(i.receivedDoc, who.certB64, thumbprint, who.label,
                      publicKeyOf);
  }
  var rows = checkResponse({ receivedDoc: i.receivedDoc,
                             decryptedDoc: i.decryptedDoc,
                             outcome: i.outcome, expect: e,
                             recipient: recipient });
  log.debug("Leaving protectionReport(). " + rows.length);
  return rows;
}

// The report as a table. A row is a report, never a stop.
function reportHtml(rows) {
  log.debug("Entering reportHtml().");
  if (!rows || !rows.length) {
    log.debug("Leaving reportHtml(). Nothing expected.");
    return '<p class="saml-note" id="wst_protection_none">Nothing was ' +
      'expected of this response\'s protection (Response Protection on the ' +
      'WS-Trust Test Tools page).</p>';
  }
  var failed = rows.filter(function (r) {
    return r.ok === false;
  }).length;
  var pending = rows.filter(function (r) {
    return r.ok === null;
  }).length;
  var out = '<p class="' + (failed ? 'saml-bad' : 'saml-ok') +
    '" id="wst_protection_summary" data-failed="' + failed + '">' +
    (failed ? failed + ' of ' + rows.length + ' expectation(s) NOT met.'
            : 'Every decided expectation is met.') +
    (pending ? ' ' + pending + ' not decided yet.' : '') +
    ' A mismatch is reported only: decryption and display go on.</p>' +
    '<table class="saml-table wst-protection-table" id="wst_protection_' +
    'table"><thead><tr><th>Check</th><th>Expected</th><th>Found</th>' +
    '<th>Result</th></tr></thead><tbody>';
  rows.forEach(function (r, n) {
    var verdict = r.ok === true ? '<span class="saml-ok">met</span>'
      : r.ok === false ? '<span class="saml-bad">NOT met</span>'
        : '<span class="saml-pending">not decided</span>';
    out += '<tr data-check-row="' + n + '" data-ok="' + String(r.ok) +
      '"><td><code>' + escapeHtml(r.check) + '</code></td><td>' +
      escapeHtml(r.expected || '') + '</td><td>' +
      escapeHtml(r.actual || '') + '</td><td>' + verdict + '</td></tr>';
  });
  out += '</tbody></table>';
  log.debug("Leaving reportHtml().");
  return out;
}

module.exports = {
  PREFIXES: PREFIXES,
  MAPS: MAPS,
  BOXES: BOXES,
  DEFAULTS: DEFAULTS,
  TIMESTAMP: TIMESTAMP,
  SIGNATURE: SIGNATURE,
  TARGETS: TARGETS,
  RECIPIENT_FIELD: RECIPIENT_FIELD,
  MOST_SELECTED: MOST_SELECTED,
  XENC_ELEMENT: XENC_ELEMENT,
  XENC_CONTENT: XENC_CONTENT,
  BODY: BODY,
  BODY_CONTENT: BODY_CONTENT,
  HEADER_BLOCKS: HEADER_BLOCKS,
  parseMap: parseMap,
  formatMap: formatMap,
  expressions: expressions,
  partsOf: partsOf,
  boxesFor: boxesFor,
  recipientRows: recipientRows,
  certB64Of: certB64Of,
  expectedRecipient: expectedRecipient,
  protectionReport: protectionReport,
  reportHtml: reportHtml,
  SAMPLE: SAMPLE,
  MOST_TREE_NODES: MOST_TREE_NODES,
  nodesOf: nodesOf,
  treeHtml: treeHtml,
  matchCount: matchCount,
  listAdd: listAdd,
  listRemove: listRemove,
  isOn: isOn,
  toggled: toggled,
  boxChanged: boxChanged,
  switchFor: switchFor,
  switchDecided: switchDecided,
  forget: forget,
  merged: merged,
  migratedMap: migratedMap,
  stepFor: stepFor,
  pathFor: pathFor,
  chainOf: chainOf,
  resolve: resolve,
  compile: compile,
  mapProblems: mapProblems,
  select: select,
  selectMap: selectMap,
  envelopeOf: envelopeOf,
  idOf: idOf,
  signTargets: signTargets,
  encryptByMap: encryptByMap,
  wasRestored: wasRestored,
  coveredBy: coveredBy,
  algorithmsOf: algorithmsOf,
  checkResponse: checkResponse,
  recipientCertificate: recipientCertificate
};
