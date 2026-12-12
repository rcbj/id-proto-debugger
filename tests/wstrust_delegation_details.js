// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// File: wstrust_delegation_details.js
//
// ---------------------------------------------------------------------------
// THE WS-TRUST RESPONSE PAGE'S TOKEN DETAILS, AND CHAINING A TOKEN INTO THE
// NEXT HOP (#669). Node only: client/src/wstrust_token_details.js against
// tokens shaped as iya-sts issues them, then the real pages in jsdom.
//
//   1  The SAML 2.0 model: issuer, subject, audience, the Condition for
//      Delegation Restriction's delegates oldest first with their Format
//      and DelegationInstant, ProxyRestriction and OneTimeUse, attributes;
//      and an assertion with no restriction saying it names nobody.
//   2  SAML 1.1: the Issuer ATTRIBUTE, AuthenticationMethod, and the
//      `delegates` attribute in urn:iya:sts:delegation read as the chain.
//   3  JWT: every claim a data-claim row, the nested act read outermost
//      first with act / act.act / act.act.act hooks.
//   4  The drawn HTML: every hook unique, every value escaped.
//   5  The next hop's token: the exact bytes inside RequestedSecurityToken
//      (any prefix), iya-sts's BinarySecurityToken passed as sent, a bare
//      JWT wrapped, a token relying on an outer namespace re-serialized,
//      after Decrypt the decrypted token; the stored fields for each
//      element.
//   6  The pages: wstrust_response.html draws the hooks, "Use as next
//      ActAs" / "Use as next OnBehalfOf" store the token, and
//      wstrust_tools.html then opens with that box ticked, the other
//      cleared, and the request carrying the token byte for byte.
//
// The browser half of the WS-Trust workflow against a live STS is
// tests/wstrust.js's; this file needs no STS and no browser.
// ---------------------------------------------------------------------------

"use strict";

const path = require("path");
const fs = require("fs");
const Module = require("module");
const bunyan = require("bunyan");

const log = bunyan.createLogger({
  name: "wstrust_delegation_details",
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
  // The tests image's complete tree first (tests/Dockerfile stages
  // client/src, common/ and the pages there).
  const candidates = [path.resolve(__dirname, "..", "source-tree"),
                      path.resolve(__dirname, "..")];
  for (const c of candidates) {
    if (fs.existsSync(path.join(c, "client", "src",
                                "wstrust_token_details.js"))) {
      log.debug("Leaving repoRoot(). " + c);
      return c;
    }
  }
  log.debug("Leaving repoRoot(). None.");
  return candidates[1];
}
const ROOT = repoRoot();
const SRC = path.join(ROOT, "client", "src");
const PUBLIC = path.join(ROOT, "client", "public");
const COMMON_DIRS = ["", "crypto", "krb5", "spiffe"];

// A page module requires its neighbours as `./x`; in an image build they
// are copied beside it from client/src and common/ (wstrust_xpath_page.js
// resolves them the same way).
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

const td = require(path.join(SRC, "wstrust_token_details.js"));
const PARSER_WINDOW = new JSDOM("").window;

// ---------------------------------------------------------------------------
// The tally
// ---------------------------------------------------------------------------

const GROUPS = {};
let current = "";
let failures = 0;

function group(name) {
  log.debug("Entering group(). " + name);
  current = name;
  GROUPS[name] = GROUPS[name] || { pass: 0, fail: 0 };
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

function same(a, b) {
  log.debug("Entering same().");
  log.debug("Leaving same().");
  return JSON.stringify(a) === JSON.stringify(b);
}

function parse(xml) {
  log.debug("Entering parse().");
  log.debug("Leaving parse().");
  return new PARSER_WINDOW.DOMParser().parseFromString(xml,
      "application/xml");
}

// The first element child of RequestedSecurityToken, as the page finds it.
function tokenOf(responseXml) {
  log.debug("Entering tokenOf().");
  const doc = parse(responseXml);
  const holder = doc.getElementsByTagNameNS("*",
      "RequestedSecurityToken")[0];
  let c = holder ? holder.firstChild : null;
  while (c && c.nodeType !== 1) {
    c = c.nextSibling;
  }
  log.debug("Leaving tokenOf().");
  return c;
}

// A fragment of drawn HTML as a document, to query by hook.
function drawn(html) {
  log.debug("Entering drawn().");
  log.debug("Leaving drawn().");
  return new JSDOM("<body>" + html + "</body>").window.document;
}

function hookText(doc, sel) {
  log.debug("Entering hookText(). " + sel);
  const e = doc.querySelector(sel);
  log.debug("Leaving hookText().");
  return e ? e.textContent.trim() : null;
}

// ---------------------------------------------------------------------------
// Fixtures, shaped as iya-sts issues them (saml/saml2.ts, saml/saml11.ts,
// ws-trust/wstrust.ts): the chain bob -> webapp1 -> apigw1 -> esb1 -> sp1,
// the realm's OAuth issuer as every Issuer.
// ---------------------------------------------------------------------------

const ISSUER = "https://sts.example.com/realm/demo";
const SAML2_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
const ENTITY = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
const WSSE_NS = "http://docs.oasis-open.org/wss/2004/01/" +
    "oasis-200401-wss-wssecurity-secext-1.0.xsd";

function delegate(name, instant) {
  log.debug("Entering delegate().");
  log.debug("Leaving delegate().");
  return '<del:Delegate DelegationInstant="' + instant + '">' +
      '<saml:NameID Format="' + ENTITY + '">' + name + "</saml:NameID>" +
      "</del:Delegate>";
}

function saml2(opts) {
  log.debug("Entering saml2().");
  const o = opts || {};
  let conditions = '<saml:Conditions NotBefore="2026-12-12T10:00:00.000Z" ' +
      'NotOnOrAfter="2026-12-12T11:00:00.000Z"><saml:AudienceRestriction>' +
      "<saml:Audience>" + (o.audience || "https://sp1.example.com") +
      "</saml:Audience></saml:AudienceRestriction>";
  if (o.delegates) {
    conditions += '<saml:Condition xmlns:xsi="http://www.w3.org/2001/' +
        'XMLSchema-instance" xmlns:del="urn:oasis:names:tc:SAML:2.0:' +
        'conditions:delegation" xsi:type="del:DelegationRestrictionType">' +
        o.delegates.map(function (d, i) {
          return delegate(d, "2026-12-12T10:0" + i + ":00.000Z");
        }).join("") + "</saml:Condition>";
  }
  if (o.proxy) {
    conditions += '<saml:ProxyRestriction Count="1"><saml:Audience>' +
        "https://esb1.example.com</saml:Audience></saml:ProxyRestriction>";
  }
  if (o.oneTimeUse) {
    conditions += "<saml:OneTimeUse/>";
  }
  conditions += "</saml:Conditions>";
  const xml = '<saml:Assertion xmlns:saml="' + SAML2_NS + '" ID="' +
      (o.id || "_a7c1") + '" IssueInstant="2026-12-12T10:00:00.000Z" ' +
      'Version="2.0"><saml:Issuer>' + ISSUER + "</saml:Issuer>" +
      '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' +
      "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIBfake" +
      "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>" +
      '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:' +
      'nameid-format:unspecified">bob</saml:NameID><saml:SubjectConfirmation' +
      ' Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/></saml:Subject>' +
      conditions +
      '<saml:AuthnStatement AuthnInstant="2026-12-12T09:59:00.000Z">' +
      "<saml:AuthnContext><saml:AuthnContextClassRef>" +
      (o.acr || "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified") +
      "</saml:AuthnContextClassRef></saml:AuthnContext>" +
      "</saml:AuthnStatement><saml:AttributeStatement>" +
      '<saml:Attribute Name="roles"><saml:AttributeValue>reader' +
      "</saml:AttributeValue><saml:AttributeValue>writer" +
      "</saml:AttributeValue></saml:Attribute>" +
      '<saml:Attribute Name="teams"><saml:AttributeValue>payments' +
      "</saml:AttributeValue></saml:Attribute>" +
      '<saml:Attribute Name="tier" NameFormat="urn:oasis:names:tc:SAML:2.0:' +
      'attrname-format:basic"><saml:AttributeValue>gold-bob' +
      "</saml:AttributeValue></saml:Attribute>" +
      (o.extraAttribute || "") +
      "</saml:AttributeStatement></saml:Assertion>";
  log.debug("Leaving saml2().");
  return xml;
}

function saml11(delegates) {
  log.debug("Entering saml11().");
  const subject = '<saml:Subject><saml:NameIdentifier Format="urn:oasis:' +
      'names:tc:SAML:1.1:nameid-format:unspecified">bob' +
      "</saml:NameIdentifier><saml:SubjectConfirmation>" +
      "<saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer" +
      "</saml:ConfirmationMethod></saml:SubjectConfirmation></saml:Subject>";
  const xml = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:' +
      'assertion" MajorVersion="1" MinorVersion="1" AssertionID="_b2d4" ' +
      'Issuer="' + ISSUER + '" IssueInstant="2026-12-12T10:00:00.000Z">' +
      '<saml:Conditions NotBefore="2026-12-12T10:00:00.000Z" ' +
      'NotOnOrAfter="2026-12-12T11:00:00.000Z">' +
      "<saml:AudienceRestrictionCondition><saml:Audience>" +
      "https://sp1.example.com</saml:Audience>" +
      "</saml:AudienceRestrictionCondition></saml:Conditions>" +
      '<saml:AuthenticationStatement AuthenticationMethod="urn:oasis:' +
      'names:tc:SAML:1.0:am:unspecified" AuthenticationInstant="2026-12-' +
      '12T09:59:00.000Z">' + subject + "</saml:AuthenticationStatement>" +
      "<saml:AttributeStatement>" + subject +
      '<saml:Attribute AttributeName="roles" AttributeNamespace="' +
      'http://schemas.xmlsoap.org/claims"><saml:AttributeValue>reader' +
      "</saml:AttributeValue></saml:Attribute>" +
      (delegates ? '<saml:Attribute AttributeName="delegates" ' +
       'AttributeNamespace="urn:iya:sts:delegation">' +
       delegates.map(function (d) {
         return "<saml:AttributeValue>" + d + "</saml:AttributeValue>";
       }).join("") + "</saml:Attribute>" : "") +
      "</saml:AttributeStatement></saml:Assertion>";
  log.debug("Leaving saml11().");
  return xml;
}

function b64url(obj) {
  log.debug("Entering b64url().");
  log.debug("Leaving b64url().");
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

const JWT_CLAIMS = {
  iss: ISSUER,
  sub: "urn:uuid:5f0c2d8e-0c1a-4f6a-9d0e-6b1f2a3c4d5e",
  name: "Bob",
  aud: "https://sp1.example.com",
  client_id: "esb1",
  scope: "orders.read",
  roles: ["reader", "writer"],
  tier: "gold-bob",
  act: { sub: "urn:sts:client:esb1", iss: ISSUER,
         act: { sub: "urn:sts:client:apigw1", iss: ISSUER,
                act: { sub: "urn:sts:client:webapp1", iss: ISSUER } } }
};

const JWT = b64url({ alg: "RS256", typ: "at+jwt", kid: "k1" }) + "." +
    b64url(JWT_CLAIMS) + ".c2lnbmF0dXJl";

// iya-sts's RSTR for a JWT: the BinarySecurityToken declares its own wsse
// namespace.
function bst(jwt) {
  log.debug("Entering bst().");
  log.debug("Leaving bst().");
  return '<wsse:BinarySecurityToken xmlns:wsse="' + WSSE_NS +
      '" ValueType="urn:ietf:params:oauth:token-type:jwt">' + jwt +
      "</wsse:BinarySecurityToken>";
}

// An RSTR around a token, the inner text spaced as a server might space it.
function rstr(inner, prefix) {
  log.debug("Entering rstr().");
  const p = prefix === undefined ? "wst:" : prefix;
  const ns = p ? 'xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/' +
      '200512"' : 'xmlns="http://docs.oasis-open.org/ws-sx/ws-trust/200512"';
  log.debug("Leaving rstr().");
  return '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">' +
      "<s:Body><" + p + "RequestSecurityTokenResponseCollection " + ns +
      "><" + p + "RequestSecurityTokenResponse><" + p + "TokenType>" +
      "http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#" +
      "SAMLV2.0</" + p + "TokenType><" + p + "RequestedSecurityToken>\n  " +
      inner + "\n</" + p + "RequestedSecurityToken></" + p +
      "RequestSecurityTokenResponse></" + p +
      "RequestSecurityTokenResponseCollection></s:Body></s:Envelope>";
}

// ---------------------------------------------------------------------------
// Groups 1-4: the model and the HTML
// ---------------------------------------------------------------------------

function groupSaml2() {
  log.debug("Entering groupSaml2().");
  group("1. SAML 2.0");
  const xml = saml2({ delegates: ["webapp1", "apigw1", "esb1"],
                      proxy: true, oneTimeUse: true });
  const m = td.model(tokenOf(rstr(xml)));
  check("kind", m.kind === "saml2", m.kind);
  check("issuer", m.issuer === ISSUER, m.issuer);
  check("subject NameID", m.subject.nameId === "bob");
  check("audience", same(m.audiences, ["https://sp1.example.com"]),
        JSON.stringify(m.audiences));
  check("the restriction is read", m.delegation.present === true);
  check("delegates oldest first",
        same(m.delegation.delegates.map(function (d) {
          return d.nameId;
        }), ["webapp1", "apigw1", "esb1"]));
  check("each delegate's Format is entity",
        m.delegation.delegates.every(function (d) {
          return d.format === ENTITY;
        }));
  check("DelegationInstant read",
        m.delegation.delegates[2].instant === "2026-12-12T10:02:00.000Z");
  check("ProxyRestriction read", m.proxyRestriction &&
        m.proxyRestriction.count === "1" &&
        same(m.proxyRestriction.audiences, ["https://esb1.example.com"]));
  check("ProxyRestriction's Audience is not an AudienceRestriction one",
        m.audiences.length === 1);
  check("OneTimeUse read", m.oneTimeUse === true);
  check("attributes", same(m.attributes.map(function (a) {
    return a.hook;
  }), ["attribute-roles", "attribute-teams", "attribute-tier"]));

  const doc = drawn(td.html(m, { signerCell: "<em>cert</em>" }));
  check("data-field=issuer", hookText(doc, '[data-field="issuer"] td+td') ===
        ISSUER);
  check("data-field=subject-nameid",
        hookText(doc, '[data-field="subject-nameid"] td+td') === "bob");
  check("data-field=audience-0",
        hookText(doc, '[data-field="audience-0"]') ===
        "https://sp1.example.com");
  check("data-field=delegate-0 .. delegate-2",
        hookText(doc, '[data-field="delegate-0-nameid"]') === "webapp1" &&
        hookText(doc, '[data-field="delegate-1-nameid"]') === "apigw1" &&
        hookText(doc, '[data-field="delegate-2-nameid"]') === "esb1");
  check("delegate-0 is labelled the oldest",
        /oldest/.test(hookText(doc, '[data-field="delegate-0"] td')));
  check("delegate-2 is labelled the most recent",
        /most recent/.test(hookText(doc, '[data-field="delegate-2"] td')));
  check("delegate-1's instant",
        hookText(doc, '[data-field="delegate-1-instant"]') ===
        "2026-12-12T10:01:00.000Z");
  check("the note says oldest first",
        /oldest first/.test(hookText(doc, '[data-field="delegation-note"]')));
  check("data-field=authn-context", /classes:unspecified$/.test(
      hookText(doc, '[data-field="authn-context"] td+td')));
  check("data-field=attribute-roles, a span per value",
        hookText(doc, '[data-field="attribute-roles-0"]') === "reader" &&
        hookText(doc, '[data-field="attribute-roles-1"]') === "writer");
  check("data-field=proxy-restriction and one-time-use",
        !!doc.querySelector('[data-field="proxy-restriction"]') &&
        !!doc.querySelector('[data-field="one-time-use"]'));
  check("the signer cell drawn as given",
        hookText(doc, '[data-field="signer-certificate"] td+td') === "cert");

  const plain = td.model(tokenOf(rstr(saml2({}))));
  check("no restriction: present is false", plain.delegation.present ===
        false && plain.delegation.delegates.length === 0);
  const pdoc = drawn(td.html(plain));
  check("no restriction: the note says it names nobody",
        /names no party/.test(hookText(pdoc,
            '[data-field="delegation-note"]')));
  check("no restriction: no delegate rows",
        !pdoc.querySelector('[data-field="delegate-0"]'));
  check("no ProxyRestriction or OneTimeUse rows when absent",
        !pdoc.querySelector('[data-field="proxy-restriction"]') &&
        !pdoc.querySelector('[data-field="one-time-use"]'));
  log.debug("Leaving groupSaml2().");
}

function groupSaml11() {
  log.debug("Entering groupSaml11().");
  group("2. SAML 1.1");
  const m = td.model(tokenOf(rstr(saml11(["webapp1", "apigw1"]))));
  check("kind", m.kind === "saml11", m.kind);
  check("the Issuer attribute", m.issuer === ISSUER, m.issuer);
  check("assertion id", m.id === "_b2d4");
  check("NameIdentifier", m.subject.nameId === "bob");
  check("ConfirmationMethod", /cm:bearer$/.test(
      m.subject.confirmationMethod));
  check("AudienceRestrictionCondition", same(m.audiences,
        ["https://sp1.example.com"]));
  check("AuthenticationMethod", /am:unspecified$/.test(
      m.authn.contextClassRef));
  check("delegates attribute read as the chain",
        m.delegation.source === "saml11-attribute" &&
        same(m.delegation.delegates.map(function (d) {
          return d.nameId;
        }), ["webapp1", "apigw1"]));
  const doc = drawn(td.html(m));
  check("data-field=issuer", hookText(doc, '[data-field="issuer"] td+td') ===
        ISSUER);
  check("data-field=delegate-1-nameid",
        hookText(doc, '[data-field="delegate-1-nameid"]') === "apigw1");
  check("the attribute keeps its own row",
        hookText(doc, '[data-field="attribute-delegates-0"]') === "webapp1");
  const none = td.model(tokenOf(rstr(saml11(null))));
  check("no attribute: names nobody", none.delegation.present === false);
  check("a delegates attribute in another namespace is not the chain",
        td.model(tokenOf(rstr(saml11(["x"]).replace(
            "urn:iya:sts:delegation", "urn:other")))).delegation.present ===
        false);
  log.debug("Leaving groupSaml11().");
}

function groupJwt() {
  log.debug("Entering groupJwt().");
  group("3. JWT");
  const m = td.model(tokenOf(rstr(bst(JWT))));
  check("kind", m.kind === "jwt");
  check("act chain outermost first", same(m.actChain.map(function (a) {
    return a.sub;
  }), ["urn:sts:client:esb1", "urn:sts:client:apigw1",
       "urn:sts:client:webapp1"]));
  check("act paths", same(m.actChain.map(function (a) {
    return a.path;
  }), ["act", "act.act", "act.act.act"]));
  const doc = drawn(td.html(m));
  ["iss", "sub", "aud", "client_id", "scope", "roles", "tier"].forEach(
      function (c) {
        check("data-claim=" + c, !!doc.querySelector(
            'tr[data-claim="' + c + '"]'));
      });
  check("aud's value", hookText(doc, '[data-claim="aud"] td+td') ===
        "https://sp1.example.com");
  check("data-claim=act.sub is the current actor",
        hookText(doc, '[data-claim="act.sub"]') === "urn:sts:client:esb1");
  check("data-claim=act.act.sub",
        hookText(doc, '[data-claim="act.act.sub"]') ===
        "urn:sts:client:apigw1");
  check("data-claim=act.act.act.sub is the first actor",
        hookText(doc, '[data-claim="act.act.act.sub"]') ===
        "urn:sts:client:webapp1");
  check("the act row is labelled the current actor",
        /current actor/.test(hookText(doc, 'tr[data-claim="act"] td')));
  check("no act claim row besides the chain",
        doc.querySelectorAll('tr[data-claim="act"]').length === 1);
  const noAct = Object.assign({}, JWT_CLAIMS);
  delete noAct.act;
  const plain = td.model(tokenOf(rstr(bst(b64url({ alg: "RS256" }) + "." +
      b64url(noAct) + ".c2ln"))));
  check("no act: names nobody", plain.delegation.present === false &&
        /names no party/.test(hookText(drawn(td.html(plain)),
            '[data-field="delegation-note"]')));
  log.debug("Leaving groupJwt().");
}

function hooksOf(doc) {
  log.debug("Entering hooksOf().");
  const out = [];
  doc.querySelectorAll("[data-field],[data-claim]").forEach(function (e) {
    out.push((e.hasAttribute("data-field") ? "f:" + e.getAttribute(
        "data-field") : "c:" + e.getAttribute("data-claim")));
  });
  log.debug("Leaving hooksOf().");
  return out;
}

function groupHtml() {
  log.debug("Entering groupHtml().");
  group("4. Hooks unique, values escaped");
  [["SAML 2.0", saml2({ delegates: ["webapp1", "apigw1"], proxy: true,
                        oneTimeUse: true })],
   ["SAML 1.1", saml11(["webapp1"])],
   ["JWT", bst(JWT)]].forEach(function (c) {
    const hooks = hooksOf(drawn(td.html(td.model(tokenOf(rstr(c[1]))),
        { signerCell: "x" })));
    const dupes = hooks.filter(function (h, i) {
      return hooks.indexOf(h) !== i;
    });
    check(c[0] + ": " + hooks.length + " hooks, none twice",
          dupes.length === 0, dupes.join(", "));
  });
  const twice = saml2({ extraAttribute: '<saml:Attribute Name="Roles">' +
      "<saml:AttributeValue>x</saml:AttributeValue></saml:Attribute>" });
  const m = td.model(tokenOf(rstr(twice)));
  check("two names with one slug get two hooks",
        same(m.attributes.map(function (a) {
          return a.hook;
        }), ["attribute-roles", "attribute-teams", "attribute-tier",
             "attribute-roles-2"]));
  const hostile = saml2({ extraAttribute:
      '<saml:Attribute Name="x&quot; onclick=&quot;y">' +
      "<saml:AttributeValue>&lt;img src=x onerror=alert(1)&gt;" +
      "</saml:AttributeValue></saml:Attribute>" });
  const out = td.html(td.model(tokenOf(rstr(hostile))));
  check("a value is escaped", out.indexOf("<img") < 0 &&
        out.indexOf("&lt;img") >= 0);
  check("a name is escaped in the label", out.indexOf('" onclick') < 0);
  check("nothing to read", td.html(null) ===
        "<em>No token in the response.</em>");
  log.debug("Leaving groupHtml().");
}

// ---------------------------------------------------------------------------
// Group 5: the next hop's token and fields
// ---------------------------------------------------------------------------

function groupNextHop() {
  log.debug("Entering groupNextHop().");
  group("5. The next hop's token");
  const assertion = saml2({ delegates: ["webapp1"] });
  const r = td.nextHopToken({ responseXml: rstr(assertion), parse: parse });
  check("a SAML assertion is carried byte for byte",
        r.how === "exact" && r.token === assertion);
  const unprefixed = td.nextHopToken({ responseXml: rstr(assertion, ""),
                                       parse: parse });
  check("a RequestedSecurityToken in the default namespace",
        unprefixed.token === assertion);
  const s11 = saml11(["webapp1"]);
  check("SAML 1.1 byte for byte", td.nextHopToken({
    responseXml: rstr(s11), parse: parse }).token === s11);
  const j = td.nextHopToken({ responseXml: rstr(bst(JWT)), parse: parse });
  check("iya-sts's BinarySecurityToken carried as sent",
        j.how === "exact" && j.token === bst(JWT));
  const bare = td.nextHopToken({ responseXml: rstr(JWT), parse: parse });
  check("a bare JWT is wrapped", bare.how === "wrapped" &&
        bare.token === bst(JWT));
  check("the wrapping parses on its own and keeps the ValueType",
        parse(bare.token).documentElement.getAttribute("ValueType") ===
        "urn:ietf:params:oauth:token-type:jwt" &&
        parse(bare.token).documentElement.namespaceURI === WSSE_NS);
  // A token that relies on a prefix the envelope declared.
  const outer = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-' +
      'envelope" xmlns:saml="' + SAML2_NS + '"><s:Body>' +
      '<wst:RequestSecurityTokenResponse xmlns:wst="http://docs.oasis-open' +
      '.org/ws-sx/ws-trust/200512"><wst:RequestedSecurityToken>' +
      '<saml:Assertion ID="_z"><saml:Issuer>i</saml:Issuer></saml:Assertion>' +
      "</wst:RequestedSecurityToken></wst:RequestSecurityTokenResponse>" +
      "</s:Body></s:Envelope>";
  const tokenEl = tokenOf(outer);
  const ser = new PARSER_WINDOW.XMLSerializer().serializeToString(tokenEl);
  const o = td.nextHopToken({ responseXml: outer, tokenXml: ser,
                              parse: parse });
  check("a token relying on an outer namespace is re-serialized",
        o.how === "serialized" && /xmlns:saml=/.test(o.token));
  const dec = td.nextHopToken({ responseXml: rstr("<xenc:EncryptedData " +
      'xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>'),
      tokenXml: assertion, decrypted: true, parse: parse });
  check("after Decrypt the decrypted token", dec.token === assertion &&
        dec.how === "serialized");
  const enc = td.nextHopToken({ responseXml: rstr("<xenc:EncryptedData " +
      'xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>'), tokenXml: "",
      parse: parse });
  check("ciphertext never carried as the token", enc.token === "");
  check("nothing to carry", td.nextHopToken({ responseXml: "<x/>" })
    .token === "");

  const a = td.nextHopStorage("actas", "T", "1.3");
  check("ActAs: its box ticked and field set, the other's cleared",
        a.wstrust_wst_use_actas === "1" && a.wstrust_wst_actas === "T" &&
        a.wstrust_wst_use_onbehalfof === "0" &&
        a.wstrust_wst_onbehalfof === "");
  check("ActAs: Issue, and WS-Trust 1.4", a.wstrust_wst_operation ===
        "issue" && a.wstrust_wst_trust_version === "1.4");
  check("ActAs on 1.4 leaves the version", !("wstrust_wst_trust_version" in
        td.nextHopStorage("actas", "T", "1.4")));
  const b = td.nextHopStorage("onbehalfof", "T", "1.3");
  check("OnBehalfOf: its box ticked and field set, the other's cleared",
        b.wstrust_wst_use_onbehalfof === "1" &&
        b.wstrust_wst_onbehalfof === "T" && b.wstrust_wst_use_actas === "0" &&
        b.wstrust_wst_actas === "");
  check("OnBehalfOf leaves the version", !("wstrust_wst_trust_version" in b));
  log.debug("Leaving groupNextHop().");
}

// ---------------------------------------------------------------------------
// Group 6: the pages
// ---------------------------------------------------------------------------

const PAGE_MODULES = ["wstrust_tools.js", "wstrust_response.js",
                      "wstrust_xpath_builder.js", "wstrust_protection.js",
                      "wstrust_token_details.js"];

function forgetPageModules() {
  log.debug("Entering forgetPageModules().");
  Object.keys(require.cache).forEach(function (file) {
    if (PAGE_MODULES.indexOf(path.basename(file)) >= 0) {
      delete require.cache[file];
    }
  });
  log.debug("Leaving forgetPageModules().");
}

// A page: its markup with its scripts taken out, the globals a page module
// reads, localStorage seeded, then the module and its onload (the shape
// wstrust_xpath_page.js loads pages in).
function loadPage(name, storage) {
  log.debug("Entering loadPage(). " + name);
  const html = fs.readFileSync(path.join(PUBLIC, name + ".html"), "utf8");
  // jsdom implements no navigation, and its Location cannot be patched: a
  // page's assign() is reported on the virtual console as "Not
  // implemented: navigation", which is recorded here.
  const went = [];
  const { VirtualConsole } = require("jsdom");
  const vc = new VirtualConsole();
  vc.on("jsdomError", function (e) {
    if (/navigation/i.test(String((e && e.message) || e))) {
      went.push("navigation");
    } else {
      log.warn("jsdom: " + ((e && e.message) || e));
    }
  });
  const dom = new JSDOM(html, { url: "https://localhost:3000/" + name +
                                     ".html", virtualConsole: vc });
  const w = dom.window;
  Array.prototype.slice.call(w.document.querySelectorAll("script"))
    .forEach(function (s) {
      s.remove();
    });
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
  forgetPageModules();
  const mod = require(path.join(SRC, name + ".js"));
  w.onload();
  log.debug("Leaving loadPage().");
  return { window: w, document: w.document, mod: mod, went: went };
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

function responsePage(responseXml, extra) {
  log.debug("Entering responsePage().");
  const page = loadPage("wstrust_response", Object.assign({
    wstrust_last_exchange: JSON.stringify({
      requestXml: "", responseXml: responseXml,
      meta: { operation: "issue" } })
  }, extra || {}));
  log.debug("Leaving responsePage().");
  return page;
}

function groupPages() {
  log.debug("Entering groupPages().");
  group("6. The pages");
  const assertion = saml2({ delegates: ["webapp1", "apigw1"] });
  const resp = responsePage(rstr(assertion), {
    wstrust_wst_trust_version: "1.3",
    wstrust_wst_onbehalfof: "an old token",
    wstrust_wst_use_onbehalfof: "1",
    wstrust_wst_applies_to: "https://esb1.example.com"
  });
  const details = resp.document.getElementById("wst_token_details");
  check("Token Details carries the hooks",
        !!details.querySelector('[data-field="issuer"]') &&
        !!details.querySelector('[data-field="delegate-1"]'));
  check("the signer cell opens the page's dialog",
        /viewSignerCert/.test(details.querySelector(
            '[data-field="signer-certificate"]').innerHTML));
  check("both buttons are on the page",
        !!resp.document.getElementById("wst_use_next_onbehalfof") &&
        !!resp.document.getElementById("wst_use_next_actas"));
  resp.mod.useAsNextActAs();
  const st = storageOf(resp);
  check("ActAs stored byte for byte", st.wstrust_wst_actas === assertion);
  check("ActAs ticked, OnBehalfOf cleared", st.wstrust_wst_use_actas ===
        "1" && st.wstrust_wst_use_onbehalfof === "0" &&
        st.wstrust_wst_onbehalfof === "");
  check("version moved to 1.4 for ActAs",
        st.wstrust_wst_trust_version === "1.4");
  check("AppliesTo left for the user", st.wstrust_wst_applies_to ===
        "https://esb1.example.com");
  check("the page leaves for the request page",
        same(resp.went, ["navigation"]));

  const tools = loadPage("wstrust_tools", st);
  const doc = tools.document;
  check("request page: ActAs ticked", doc.getElementById("wst_use_actas")
    .checked === true);
  check("request page: OnBehalfOf unticked", doc.getElementById(
      "wst_use_onbehalfof").checked === false);
  check("request page: the ActAs field holds the token",
        doc.getElementById("wst_actas").value === assertion);
  // The page pretty-prints the request; joined back into one line it holds
  // the assertion's bytes (the fixture has no whitespace between elements).
  const built = doc.getElementById("wst_generated_request").value
    .replace(/\n\s*/g, "");
  check("the built request carries the assertion inside wst14:ActAs",
        built.indexOf(assertion) > 0 && /<wst14:ActAs[\s>]/.test(built) &&
        built.indexOf("<wst:OnBehalfOf>") < 0, built.slice(0, 300));

  // The JWT chain, OnBehalfOf.
  const jresp = responsePage(rstr(bst(JWT)));
  check("JWT details carry data-claim hooks",
        !!jresp.document.querySelector('#wst_token_details ' +
            '[data-claim="act.act.sub"]'));
  jresp.mod.useAsNextOnBehalfOf();
  const jst = storageOf(jresp);
  check("OnBehalfOf stored as iya-sts's BinarySecurityToken",
        jst.wstrust_wst_onbehalfof === bst(JWT) &&
        jst.wstrust_wst_use_onbehalfof === "1" &&
        jst.wstrust_wst_use_actas === "0" && jst.wstrust_wst_actas === "");
  const jtools = loadPage("wstrust_tools", jst);
  const jbuilt = jtools.document.getElementById("wst_generated_request")
    .value;
  check("the built request carries the token inside wst:OnBehalfOf",
        jbuilt.indexOf("<wst:OnBehalfOf>") >= 0 &&
        jbuilt.indexOf(bst(JWT)) > 0 && jbuilt.indexOf("ActAs") < 0);

  // A response with no token.
  const noToken = /<wst:RequestedSecurityToken>[\s\S]*<\/wst:RequestedSecurityToken>/;
  const none = responsePage(rstr("").replace(noToken, ""));
  none.mod.useAsNextActAs();
  check("no token: nothing stored, the page stays, and says so",
        storageOf(none).wstrust_wst_actas === undefined &&
        none.went.length === 0 &&
        /No issued token/.test(none.document.getElementById(
            "wst_next_hop_status").value));
  log.debug("Leaving groupPages().");
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

function main() {
  log.debug("Entering main().");
  groupSaml2();
  groupSaml11();
  groupJwt();
  groupHtml();
  groupNextHop();
  groupPages();
  log.info("== Summary ==");
  let pass = 0;
  Object.keys(GROUPS).forEach(function (g) {
    pass += GROUPS[g].pass;
    log.info("  " + g + ": " + GROUPS[g].pass + " passed, " +
             GROUPS[g].fail + " failed");
  });
  log.info("wstrust_delegation_details: " + pass + " passed, " + failures +
           " failed");
  log.debug("Leaving main().");
  return failures;
}

let failed = 1;
try {
  failed = main();
} catch (e) {
  log.debug("Caught in top level: " + e.message);
  log.error("wstrust_delegation_details: " + (e && e.stack || e));
}
process.exit(failed ? 1 : 0);
