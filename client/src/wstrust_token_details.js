// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: wstrust_token_details.js
//
// ---------------------------------------------------------------------------
// THE ISSUED TOKEN'S DETAILS, READ ONCE AND DRAWN WITH A HOOK ON EVERY FIELD
// (#669).
//
// The WS-Trust response page's Token Details tab used to build its table inline
// in wstrust_response.js. It is read here instead, into a plain model, because
// the delegation fields need to be tested without a page and because every
// field drawn needs a STABLE hook a reader (a person, a screen recording, a
// test) can find it by:
//
//   data-field="..."   on the row of an assertion field (and of the JWT's
//                      header, payload and delegation section), and on a
//                      <span> per value where a field has several
//   data-claim="..."   on the row of each JWT claim, and "act", "act.act", ...
//                      on each level of a nested RFC 8693 actor claim
//
// docs/v0.9.6/wstrust/reference.md lists every hook. A hook is never renamed:
// a recording script that names one breaks silently when it is.
//
// THE DELEGATION FIELDS, AS iya-sts WRITES THEM (and as any STS may):
//
//   SAML 2.0   the SAML V2.0 Condition for Delegation Restriction:
//              <saml:Condition xsi:type="del:DelegationRestrictionType">
//              with one <del:Delegate> per party that ACTED, least to most
//              recent (urn:oasis:names:tc:SAML:2.0:conditions:delegation).
//              Each holds a NameID (or BaseID / EncryptedID), and may carry
//              DelegationInstant and ConfirmationMethod.
//   SAML 1.1   SAML 1.1 has no Delegation Restriction (the condition derives
//              from SAML 2.0's ConditionAbstractType), so iya-sts names the
//              parties in an attribute: AttributeName="delegates",
//              AttributeNamespace="urn:iya:sts:delegation", one
//              AttributeValue each, in the same order.
//   JWT        RFC 8693 section 4.1's nested `act` claim: the CURRENT actor
//              outermost, each earlier actor one level further in.
//
// So "oldest first" is the order of the two SAML forms and the REVERSE of the
// JWT's, and the page says which it is beside each.
//
// No DOM is touched here except the element handed in, which may be a
// browser's or @xmldom's: the node test reads iya-sts-shaped fixtures with
// either.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "wstrust_token_details",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

var DELEGATION_NS = "urn:oasis:names:tc:SAML:2.0:conditions:delegation";
var IYA_DELEGATION_NS = "urn:iya:sts:delegation";
var XSI_NS = "http://www.w3.org/2001/XMLSchema-instance";
var WSSE_NS = "http://docs.oasis-open.org/wss/2004/01/" +
    "oasis-200401-wss-wssecurity-secext-1.0.xsd";
var JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt";

// ---------------------------------------------------------------------------
// Small readers. The namespace is ignored where the local name says enough,
// as the rest of the WS-Trust pages read a response.
// ---------------------------------------------------------------------------

function esc(s) {
  log.debug("Entering esc().");
  log.debug("Leaving esc().");
  return String(s == null ? "" : s).replace(/&/g, "&amp;")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function tags(node, local) {
  log.debug("Entering tags().");
  if (!node || !node.getElementsByTagNameNS) {
    log.debug("Leaving tags(). No node.");
    return [];
  }
  var found = node.getElementsByTagNameNS("*", local);
  var out = [];
  for (var i = 0; i < found.length; i++) {
    out.push(found[i]);
  }
  log.debug("Leaving tags().");
  return out;
}

// The element children of a node with this local name, not descendants.
function kids(node, local) {
  log.debug("Entering kids().");
  var out = [];
  var c = node ? node.firstChild : null;
  while (c) {
    if (c.nodeType === 1 && (!local || c.localName === local)) {
      out.push(c);
    }
    c = c.nextSibling;
  }
  log.debug("Leaving kids().");
  return out;
}

function text(node) {
  log.debug("Entering text().");
  log.debug("Leaving text().");
  return node ? String(node.textContent || "").trim() : "";
}

function attr(node, name) {
  log.debug("Entering attr().");
  if (!node || !node.getAttribute) {
    log.debug("Leaving attr(). No node.");
    return "";
  }
  var v = node.getAttribute(name);
  log.debug("Leaving attr().");
  return v == null ? "" : String(v);
}

// xsi:type, by namespace or by its usual prefix.
function xsiType(node) {
  log.debug("Entering xsiType().");
  var v = "";
  if (node && node.getAttributeNS) {
    v = node.getAttributeNS(XSI_NS, "type") || "";
  }
  if (!v) {
    v = attr(node, "xsi:type");
  }
  log.debug("Leaving xsiType().");
  return v;
}

// A hook out of a name: lower case, anything else a hyphen. "roles" stays
// "roles"; "urn:oid:2.5.4.42" becomes "urn-oid-2-5-4-42".
function slug(name) {
  log.debug("Entering slug().");
  var s = String(name || "").toLowerCase().replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  log.debug("Leaving slug().");
  return s || "unnamed";
}

function b64urlDecode(s) {
  log.debug("Entering b64urlDecode().");
  var b = String(s).replace(/-/g, "+").replace(/_/g, "/");
  while (b.length % 4) {
    b += "=";
  }
  var out;
  if (typeof Buffer !== "undefined") {
    out = Buffer.from(b, "base64").toString("utf8");
  } else {
    var bin = atob(b);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    out = new TextDecoder().decode(bytes);
  }
  log.debug("Leaving b64urlDecode().");
  return out;
}

function looksLikeJwt(s) {
  log.debug("Entering looksLikeJwt().");
  log.debug("Leaving looksLikeJwt().");
  return /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/
    .test(String(s || "").trim());
}

function parseJson(s) {
  log.debug("Entering parseJson().");
  try {
    var v = JSON.parse(s);
    log.debug("Leaving parseJson().");
    return v;
  } catch (e) {
    log.debug("Caught in parseJson(): " + ((e && e.message) || e));
    log.debug("Leaving parseJson(). Not JSON.");
    return null;
  }
}

// ---------------------------------------------------------------------------
// The SAML model
// ---------------------------------------------------------------------------

// A Delegate's identifier: NameID, BaseID or EncryptedID (the condition's
// schema allows all three).
function delegateFrom(d) {
  log.debug("Entering delegateFrom().");
  var nameId = kids(d, "NameID")[0];
  var baseId = kids(d, "BaseID")[0];
  var encId = kids(d, "EncryptedID")[0];
  var out = {
    nameId: nameId ? text(nameId) : "",
    format: nameId ? attr(nameId, "Format") : "",
    idKind: nameId ? "NameID" : (baseId ? "BaseID" :
        (encId ? "EncryptedID" : "")),
    instant: attr(d, "DelegationInstant"),
    confirmationMethod: attr(d, "ConfirmationMethod")
  };
  if (baseId) {
    out.nameId = text(baseId) || xsiType(baseId);
  }
  if (encId) {
    out.nameId = "(encrypted)";
  }
  log.debug("Leaving delegateFrom().");
  return out;
}

// The Delegation Restriction conditions of a SAML 2.0 Conditions element:
// by xsi:type naming DelegationRestrictionType, or by holding Delegate
// elements in the delegation namespace (a type prefix nobody declared).
function delegationRestrictions(cond) {
  log.debug("Entering delegationRestrictions().");
  var out = [];
  kids(cond, "Condition").forEach(function (c) {
    var t = xsiType(c);
    var delegates = kids(c, "Delegate").filter(function (d) {
      return !d.namespaceURI || d.namespaceURI === DELEGATION_NS;
    });
    if (/(^|:)DelegationRestrictionType$/.test(t) || delegates.length) {
      out.push({ type: t, delegates: delegates.map(delegateFrom) });
    }
  });
  log.debug("Leaving delegationRestrictions().");
  return out;
}

function attributesOf(tokenEl, isSaml11) {
  log.debug("Entering attributesOf().");
  var out = [];
  var seen = {};
  tags(tokenEl, "Attribute").forEach(function (a) {
    var name = attr(a, "Name") || attr(a, "AttributeName");
    var base = "attribute-" + slug(name);
    var hook = base;
    var n = 2;
    while (seen[hook]) {
      hook = base + "-" + n;
      n++;
    }
    seen[hook] = true;
    out.push({
      name: name,
      friendlyName: attr(a, "FriendlyName"),
      nameFormat: attr(a, "NameFormat"),
      namespace: isSaml11 ? attr(a, "AttributeNamespace") : "",
      values: tags(a, "AttributeValue").map(text),
      hook: hook
    });
  });
  log.debug("Leaving attributesOf().");
  return out;
}

function samlModel(tokenEl) {
  log.debug("Entering samlModel().");
  // SAML 1.1 names its assertion id AssertionID and its Issuer an
  // ATTRIBUTE; SAML 2.0 has ID and an Issuer element.
  var isSaml11 = tokenEl.hasAttribute("AssertionID") ||
      (!tokenEl.hasAttribute("ID") && tokenEl.hasAttribute("MajorVersion"));
  var m = {
    kind: isSaml11 ? "saml11" : "saml2",
    id: attr(tokenEl, isSaml11 ? "AssertionID" : "ID"),
    issueInstant: attr(tokenEl, "IssueInstant"),
    issuer: isSaml11 ? attr(tokenEl, "Issuer") :
        text(kids(tokenEl, "Issuer")[0]),
    subject: null,
    conditions: null,
    audiences: [],
    delegation: null,
    proxyRestriction: null,
    oneTimeUse: false,
    authn: null,
    attributes: attributesOf(tokenEl, isSaml11)
  };
  if (isSaml11 && !m.issuer) {
    m.issuer = text(kids(tokenEl, "Issuer")[0]);
  }

  var subj = tags(tokenEl, "Subject")[0];
  if (subj) {
    var nid = tags(subj, "NameID")[0] || tags(subj, "NameIdentifier")[0];
    var sc = tags(subj, "SubjectConfirmation")[0];
    var scd = sc ? tags(sc, "SubjectConfirmationData")[0] : null;
    m.subject = {
      nameId: text(nid),
      format: attr(nid, "Format"),
      confirmationMethod: sc ? (attr(sc, "Method") ||
          text(tags(sc, "ConfirmationMethod")[0])) : "",
      recipient: attr(scd, "Recipient"),
      notOnOrAfter: attr(scd, "NotOnOrAfter"),
      inResponseTo: attr(scd, "InResponseTo")
    };
  }

  var cond = kids(tokenEl, "Conditions")[0];
  if (cond) {
    m.conditions = {
      notBefore: attr(cond, "NotBefore"),
      notOnOrAfter: attr(cond, "NotOnOrAfter")
    };
    // SAML 2.0's AudienceRestriction, SAML 1.1's
    // AudienceRestrictionCondition. A ProxyRestriction's Audience elements
    // are its own and are read with it, below.
    kids(cond).forEach(function (c) {
      if (c.localName === "AudienceRestriction" ||
          c.localName === "AudienceRestrictionCondition") {
        kids(c, "Audience").forEach(function (a) {
          m.audiences.push(text(a));
        });
      }
    });
    var restrictions = m.kind === "saml2" ? delegationRestrictions(cond) : [];
    var delegates = [];
    restrictions.forEach(function (r) {
      delegates = delegates.concat(r.delegates);
    });
    m.delegation = {
      source: "saml2-condition",
      present: restrictions.length > 0,
      delegates: delegates
    };
    var proxy = kids(cond, "ProxyRestriction")[0];
    if (proxy) {
      m.proxyRestriction = {
        count: attr(proxy, "Count"),
        audiences: kids(proxy, "Audience").map(text)
      };
    }
    m.oneTimeUse = kids(cond, "OneTimeUse").length > 0;
  }

  if (m.kind === "saml11") {
    // The parties that acted, in iya-sts's attribute (#522).
    var deleg = null;
    m.attributes.forEach(function (a) {
      if (a.name === "delegates" && a.namespace === IYA_DELEGATION_NS) {
        deleg = a;
      }
    });
    m.delegation = {
      source: "saml11-attribute",
      present: !!deleg,
      delegates: deleg ? deleg.values.map(function (v) {
        return { nameId: v, format: "", idKind: "", instant: "",
                 confirmationMethod: "" };
      }) : []
    };
  }

  var authnStmt = tags(tokenEl, "AuthnStatement")[0];
  var authn11 = tags(tokenEl, "AuthenticationStatement")[0];
  if (authnStmt) {
    m.authn = {
      contextClassRef: text(tags(authnStmt, "AuthnContextClassRef")[0]),
      instant: attr(authnStmt, "AuthnInstant"),
      sessionIndex: attr(authnStmt, "SessionIndex")
    };
  } else if (authn11) {
    m.authn = {
      contextClassRef: attr(authn11, "AuthenticationMethod"),
      instant: attr(authn11, "AuthenticationInstant"),
      sessionIndex: ""
    };
  }
  log.debug("Leaving samlModel().");
  return m;
}

// ---------------------------------------------------------------------------
// The JWT model
// ---------------------------------------------------------------------------

// The nested act claim, outermost (the current actor) first.
function actChain(claims) {
  log.debug("Entering actChain().");
  var out = [];
  var a = claims ? claims.act : null;
  var path = "act";
  while (a && typeof a === "object" && out.length < 64) {
    var rest = {};
    Object.keys(a).forEach(function (k) {
      if (k !== "act") {
        rest[k] = a[k];
      }
    });
    out.push({ path: path, sub: a.sub == null ? "" : String(a.sub),
               iss: a.iss == null ? "" : String(a.iss), claims: rest });
    a = a.act;
    path += ".act";
  }
  log.debug("Leaving actChain().");
  return out;
}

function jwtModel(raw) {
  log.debug("Entering jwtModel().");
  var parts = raw.split(".");
  var headerText = b64urlDecode(parts[0]);
  var payloadText = b64urlDecode(parts[1]);
  var claims = parseJson(payloadText);
  var m = {
    kind: "jwt",
    raw: raw,
    headerText: headerText,
    payloadText: payloadText,
    header: parseJson(headerText),
    claims: claims && typeof claims === "object" ? claims : null,
    actChain: []
  };
  m.actChain = actChain(m.claims);
  m.delegation = { source: "jwt-act", present: m.actChain.length > 0 };
  log.debug("Leaving jwtModel().");
  return m;
}

// The token element (the first element child of RequestedSecurityToken) as
// a model, or null for nothing to read.
function model(tokenEl) {
  log.debug("Entering model().");
  if (!tokenEl) {
    log.debug("Leaving model(). No token.");
    return null;
  }
  if (tokenEl.localName === "Assertion") {
    log.debug("Leaving model(). SAML.");
    return samlModel(tokenEl);
  }
  var raw = text(tokenEl);
  if (looksLikeJwt(raw)) {
    log.debug("Leaving model(). JWT.");
    return jwtModel(raw);
  }
  log.debug("Leaving model(). Another kind.");
  return { kind: "other", localName: tokenEl.localName || "" };
}

// ---------------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------------

function row(hook, label, valueHtml, kind) {
  log.debug("Entering row().");
  var a = (kind || "data-field") + '="' + esc(hook) + '"';
  log.debug("Leaving row().");
  return "<tr " + a + '><td class="saml-key">' + label + "</td><td>" +
      valueHtml + "</td></tr>";
}

function span(hook, valueHtml, kind) {
  log.debug("Entering span().");
  log.debug("Leaving span().");
  return "<span " + (kind || "data-field") + '="' + esc(hook) + '">' +
      valueHtml + "</span>";
}

function heading(hook, label) {
  log.debug("Entering heading().");
  log.debug("Leaving heading().");
  return '<tr class="wst-deleg-head" data-field="' + esc(hook) +
      '"><th colspan="2">' + label + "</th></tr>";
}

function delegateRows(delegates) {
  log.debug("Entering delegateRows().");
  var html = "";
  delegates.forEach(function (d, i) {
    var h = "delegate-" + i;
    var parts = [span(h + "-nameid", "<strong>" + esc(d.nameId) +
        "</strong>")];
    if (d.format) {
      parts.push("Format: " + span(h + "-format", esc(d.format)));
    }
    if (d.instant) {
      parts.push("DelegationInstant: " + span(h + "-instant",
          esc(d.instant)));
    }
    if (d.confirmationMethod) {
      parts.push("ConfirmationMethod: " + span(h + "-confirmation-method",
          esc(d.confirmationMethod)));
    }
    var label = "Delegate " + (i + 1) + (i === 0 ? " (oldest)" : "") +
        (i === delegates.length - 1 ? " (most recent)" : "");
    html += row(h, label, parts.join("<br>"));
  });
  log.debug("Leaving delegateRows().");
  return html;
}

function samlDelegationHtml(m) {
  log.debug("Entering samlDelegationHtml().");
  var d = m.delegation || { present: false, delegates: [] };
  var html = heading("delegation", "Delegation");
  if (m.kind === "saml2") {
    if (!d.present) {
      html += row("delegation-note", "Delegation Restriction",
          "<em>None. The assertion carries no SAML V2.0 Condition for " +
          "Delegation Restriction, so it names no party that acted for the " +
          "subject (an OnBehalfOf token, or no delegation at all).</em>");
    } else {
      html += row("delegation-note", "Delegation Restriction",
          "<code>" + esc(DELEGATION_NS) + "</code><br>" +
          d.delegates.length + " delegate(s), <strong>oldest first</strong>: " +
          "the first acted first, the last requested this token.");
    }
  } else {
    if (!d.present) {
      html += row("delegation-note", "delegates attribute",
          "<em>None. No <code>delegates</code> attribute in <code>" +
          esc(IYA_DELEGATION_NS) + "</code>, so the assertion names no " +
          "party that acted for the subject.</em>");
    } else {
      html += row("delegation-note", "delegates attribute",
          "SAML 1.1 has no Delegation Restriction; the parties are the " +
          "<code>delegates</code> attribute (<code>" +
          esc(IYA_DELEGATION_NS) + "</code>). " + d.delegates.length +
          " delegate(s), <strong>oldest first</strong>.");
    }
  }
  html += delegateRows(d.delegates || []);
  if (m.proxyRestriction) {
    var pr = m.proxyRestriction;
    var v = "Count: " + span("proxy-restriction-count",
        esc(pr.count || "(unlimited)"));
    pr.audiences.forEach(function (a, i) {
      v += "<br>Audience: " + span("proxy-restriction-audience-" + i,
          esc(a));
    });
    html += row("proxy-restriction", "ProxyRestriction", v);
  }
  if (m.oneTimeUse) {
    html += row("one-time-use", "OneTimeUse", "present");
  }
  log.debug("Leaving samlDelegationHtml().");
  return html;
}

// The SAML table. `signerCell` is the page's own cell for the signer
// certificate (a link into its dialog), drawn as given.
function samlHtml(m, signerCell) {
  log.debug("Entering samlHtml().");
  var html = '<table class="saml-table" data-token-kind="' + m.kind +
      '"><tr><th>Field</th><th>Value</th></tr>';
  html += row("token-kind", "Token",
      m.kind === "saml11" ? "SAML 1.1 assertion" : "SAML 2.0 assertion");
  html += row("assertion-id", "Assertion ID", esc(m.id));
  html += row("issue-instant", "IssueInstant", esc(m.issueInstant));
  html += row("issuer", "Issuer", esc(m.issuer));
  if (signerCell != null) {
    html += row("signer-certificate", "Signer Certificate", signerCell);
  }
  if (m.subject) {
    html += row("subject-nameid", "Subject NameID", esc(m.subject.nameId));
    if (m.subject.format) {
      html += row("subject-nameid-format", "NameID Format",
          esc(m.subject.format));
    }
    if (m.subject.confirmationMethod) {
      html += row("subject-confirmation-method", "SubjectConfirmation Method",
          esc(m.subject.confirmationMethod));
    }
    if (m.subject.recipient) {
      html += row("subject-confirmation-recipient",
          "SubjectConfirmation Recipient", esc(m.subject.recipient));
    }
    if (m.subject.notOnOrAfter) {
      html += row("subject-confirmation-not-on-or-after",
          "SubjectConfirmation NotOnOrAfter", esc(m.subject.notOnOrAfter));
    }
    if (m.subject.inResponseTo) {
      html += row("subject-confirmation-in-response-to",
          "SubjectConfirmation InResponseTo", esc(m.subject.inResponseTo));
    }
  }
  if (m.conditions) {
    if (m.conditions.notBefore) {
      html += row("conditions-not-before", "Conditions NotBefore",
          esc(m.conditions.notBefore));
    }
    if (m.conditions.notOnOrAfter) {
      html += row("conditions-not-on-or-after", "Conditions NotOnOrAfter",
          esc(m.conditions.notOnOrAfter));
    }
  }
  if (m.audiences.length) {
    html += row("audience", m.kind === "saml11" ?
        "AudienceRestrictionCondition Audience" :
        "AudienceRestriction Audience",
        m.audiences.map(function (a, i) {
          return span("audience-" + i, esc(a));
        }).join("<br>"));
  }
  if (m.authn) {
    if (m.authn.contextClassRef) {
      html += row("authn-context", m.kind === "saml11" ?
          "AuthenticationMethod" : "AuthnContextClassRef",
          esc(m.authn.contextClassRef));
    }
    if (m.authn.instant) {
      html += row("authn-instant", m.kind === "saml11" ?
          "AuthenticationInstant" : "AuthnInstant", esc(m.authn.instant));
    }
    if (m.authn.sessionIndex) {
      html += row("session-index", "SessionIndex",
          esc(m.authn.sessionIndex));
    }
  }
  m.attributes.forEach(function (a) {
    var label = "Attribute: " + esc(a.name) +
        (a.friendlyName ? " (" + esc(a.friendlyName) + ")" : "");
    html += row(a.hook, label, a.values.map(function (v, i) {
      return span(a.hook + "-" + i, esc(v));
    }).join("<br>"));
  });
  html += samlDelegationHtml(m);
  html += "</table>";
  log.debug("Leaving samlHtml().");
  return html;
}

function claimValueHtml(v) {
  log.debug("Entering claimValueHtml().");
  var out;
  if (v == null) {
    out = "";
  } else if (Array.isArray(v) && v.every(function (x) {
    return typeof x !== "object" || x === null;
  })) {
    out = v.map(function (x) {
      return esc(x);
    }).join("<br>");
  } else if (typeof v === "object") {
    out = '<pre style="white-space:pre-wrap;margin:0;">' +
        esc(JSON.stringify(v, null, 2)) + "</pre>";
  } else {
    out = esc(v);
  }
  log.debug("Leaving claimValueHtml().");
  return out;
}

function jwtHtml(m) {
  log.debug("Entering jwtHtml().");
  var html = '<table class="saml-table" data-token-kind="jwt">' +
      "<tr><th>Field</th><th>Value</th></tr>";
  html += row("token-kind", "Token", "JWT");
  html += row("jwt-header", "Header",
      '<pre style="white-space:pre-wrap;margin:0;">' +
      esc(m.header ? JSON.stringify(m.header, null, 2) : m.headerText) +
      "</pre>");
  if (m.claims) {
    Object.keys(m.claims).forEach(function (k) {
      if (k === "act") {
        return;
      }
      html += row(k, esc(k), claimValueHtml(m.claims[k]), "data-claim");
    });
  } else {
    html += row("jwt-payload", "Payload",
        '<pre style="white-space:pre-wrap;margin:0;">' + esc(m.payloadText) +
        "</pre>");
  }
  html += heading("delegation", "Delegation (act)");
  if (!m.actChain.length) {
    html += row("delegation-note", "act",
        "<em>None. The token carries no RFC 8693 <code>act</code> claim, " +
        "so it names no party that acted for the subject.</em>");
  } else {
    html += row("delegation-note", "act",
        "RFC 8693 section 4.1: the <strong>outermost act is the current " +
        "actor</strong> (who requested this token); each nested act acted " +
        "before it. " + m.actChain.length + " actor(s), most recent first.");
    m.actChain.forEach(function (a, i) {
      var v = "sub: " + span(a.path + ".sub", "<strong>" + esc(a.sub) +
          "</strong>", "data-claim");
      if (a.iss) {
        v += "<br>iss: " + span(a.path + ".iss", esc(a.iss), "data-claim");
      }
      Object.keys(a.claims).forEach(function (k) {
        if (k !== "sub" && k !== "iss") {
          v += "<br>" + esc(k) + ": " + span(a.path + "." + k,
              claimValueHtml(a.claims[k]), "data-claim");
        }
      });
      var label = esc(a.path) + (i === 0 ? " (current actor)" : "") +
          (i === m.actChain.length - 1 && i > 0 ? " (first actor)" : "");
      html += row(a.path, label, v, "data-claim");
    });
  }
  html += row("jwt-payload", "Payload (raw)",
      '<pre style="white-space:pre-wrap;margin:0;">' +
      esc(m.claims ? JSON.stringify(m.claims, null, 2) : m.payloadText) +
      "</pre>");
  html += "</table>";
  log.debug("Leaving jwtHtml().");
  return html;
}

// The Token Details HTML for a model. `opts.signerCell` is the SAML signer
// certificate cell, drawn as given (the page's link into its dialog).
function html(m, opts) {
  log.debug("Entering html().");
  var o = opts || {};
  if (!m) {
    log.debug("Leaving html(). No token.");
    return "<em>No token in the response.</em>";
  }
  if (m.kind === "saml2" || m.kind === "saml11") {
    log.debug("Leaving html(). SAML.");
    return samlHtml(m, o.signerCell);
  }
  if (m.kind === "jwt") {
    log.debug("Leaving html(). JWT.");
    return jwtHtml(m);
  }
  log.debug("Leaving html(). Another kind.");
  return "<em>Token type &lt;" + esc(m.localName || "?") +
      "&gt; — see the Token XML tab.</em>";
}

// ---------------------------------------------------------------------------
// The token to carry into the next hop's OnBehalfOf or ActAs
// ---------------------------------------------------------------------------

// The text inside <wst:RequestedSecurityToken>, exactly as the STS sent it
// (any prefix), trimmed. '' when there is none. Read off the TEXT and not a
// DOM, because a serializer may reorder or re-declare namespaces, and a
// signed assertion must reach the next STS byte for byte.
function requestedTokenText(responseXml) {
  log.debug("Entering requestedTokenText().");
  var re = new RegExp("<(?:[A-Za-z_][\\w.-]*:)?RequestedSecurityToken" +
      "(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[A-Za-z_][\\w.-]*:)?" +
      "RequestedSecurityToken\\s*>");
  var m = re.exec(String(responseXml || ""));
  log.debug("Leaving requestedTokenText().");
  return m ? m[1].trim() : "";
}

// A JWT in the wsse:BinarySecurityToken iya-sts's own RSTR carries one in,
// and which it reads inside OnBehalfOf and ActAs (by ValueType, any
// namespace). The namespace is declared on the element itself, so the
// token stands alone inside the next request.
function wrapJwt(jwt) {
  log.debug("Entering wrapJwt().");
  log.debug("Leaving wrapJwt().");
  return '<wsse:BinarySecurityToken xmlns:wsse="' + WSSE_NS +
      '" ValueType="' + JWT_TOKEN_TYPE + '">' + String(jwt).trim() +
      "</wsse:BinarySecurityToken>";
}

// Whether a fragment parses on its own, every prefix bound. `parse` is a
// function (xml) -> Document, the page's DOMParser or @xmldom's.
function standsAlone(fragment, parse) {
  log.debug("Entering standsAlone().");
  if (!parse) {
    log.debug("Leaving standsAlone(). No parser; assumed.");
    return true;
  }
  try {
    var doc = parse("<x>" + fragment + "</x>");
    var bad = !doc || !doc.documentElement ||
        doc.getElementsByTagName("parsererror").length > 0;
    log.debug("Leaving standsAlone().");
    return !bad;
  } catch (e) {
    log.debug("Caught in standsAlone(): " + ((e && e.message) || e));
    log.debug("Leaving standsAlone(). Refused.");
    return false;
  }
}

// What goes into the next hop's OnBehalfOf or ActAs:
//   { token, how }  how is "exact" (the bytes as sent), "wrapped" (a bare
//                   JWT put in a BinarySecurityToken), "serialized" (the
//                   element re-serialized because it relied on a namespace
//                   declared outside it, or after Decrypt), or "" when there
//                   is nothing to carry.
// `opts.responseXml` is the response as it arrived; `opts.tokenXml` the
// token element serialized (after Decrypt, the decrypted one);
// `opts.decrypted` true when the token came out of Decrypt; `opts.parse` a
// parser for the stand-alone check.
function nextHopToken(opts) {
  log.debug("Entering nextHopToken().");
  var o = opts || {};
  var inner = o.decrypted ? "" : requestedTokenText(o.responseXml);
  var out;
  if (inner && looksLikeJwt(inner)) {
    out = { token: wrapJwt(inner), how: "wrapped" };
  } else if (inner && !/EncryptedData|EncryptedAssertion/.test(inner) &&
      standsAlone(inner, o.parse)) {
    out = { token: inner, how: "exact" };
  } else if (o.tokenXml && looksLikeJwt(o.tokenXml)) {
    out = { token: wrapJwt(o.tokenXml), how: "wrapped" };
  } else if (o.tokenXml) {
    out = { token: String(o.tokenXml).trim(), how: "serialized" };
  } else {
    out = { token: "", how: "" };
  }
  log.debug("Leaving nextHopToken(). " + out.how);
  return out;
}

// The request page's stored fields (wstrust_tools.js keeps every .stored
// field under "wstrust_" + its id) for the next hop: the chosen element's
// box ticked and its token set, the other's box and token cleared, the
// operation Issue, and WS-Trust 1.4 for ActAs, which no earlier version has.
// `current` is the stored version, or ''.
// The request page's keys this writes. Named here, as values of an object
// whose name ends in KEYS, so tests/storage_inventory.js reads them; every
// one is declared in models/storage/wstrust_tools.tsp.
var NEXT_HOP_KEYS = {
  useOnBehalfOf: "wstrust_wst_use_onbehalfof",
  onBehalfOf: "wstrust_wst_onbehalfof",
  useActAs: "wstrust_wst_use_actas",
  actAs: "wstrust_wst_actas",
  operation: "wstrust_wst_operation",
  version: "wstrust_wst_trust_version"
};

function nextHopStorage(element, token, current) {
  log.debug("Entering nextHopStorage().");
  var actAs = element === "actas";
  var out = {};
  out[NEXT_HOP_KEYS.useOnBehalfOf] = actAs ? "0" : "1";
  out[NEXT_HOP_KEYS.onBehalfOf] = actAs ? "" : token;
  out[NEXT_HOP_KEYS.useActAs] = actAs ? "1" : "0";
  out[NEXT_HOP_KEYS.actAs] = actAs ? token : "";
  out[NEXT_HOP_KEYS.operation] = "issue";
  if (actAs && current !== "1.4") {
    out[NEXT_HOP_KEYS.version] = "1.4";
  }
  log.debug("Leaving nextHopStorage().");
  return out;
}

module.exports = {
  DELEGATION_NS: DELEGATION_NS,
  IYA_DELEGATION_NS: IYA_DELEGATION_NS,
  JWT_TOKEN_TYPE: JWT_TOKEN_TYPE,
  model: model,
  html: html,
  slug: slug,
  looksLikeJwt: looksLikeJwt,
  requestedTokenText: requestedTokenText,
  wrapJwt: wrapJwt,
  NEXT_HOP_KEYS: NEXT_HOP_KEYS,
  nextHopToken: nextHopToken,
  nextHopStorage: nextHopStorage
};
