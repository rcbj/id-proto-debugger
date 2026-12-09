// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: vc_issuance_3.js
//
// ---------------------------------------------------------------------------
// SD-JWT VC issuance, step 3: the credential the issuer returned.
//
// Everything here is done the way a verifier would do it, in the browser:
//
//   * split the Combined Serialization on ~ (RFC 9901 section 4);
//   * verify the issuer-signed JWT against the issuer's published keys, found
//     the SD-JWT VC way — /.well-known/jwt-vc-issuer under the issuer, whose
//     document names a jwks_uri;
//   * recompute each Disclosure's digest and look it up in _sd, which is what
//     proves the disclosed claim really was in the signed credential;
//   * show the claim set that results from presenting every Disclosure.
// ---------------------------------------------------------------------------

var appconfig = require(process.env.CONFIG_FILE);
var bunyan = require("bunyan");
var metadataClient = require("./metadata_client");
var sdJwtVc = require("./sd_jwt_vc");
var vciWallet = require("./vci_wallet");
var didLib = require("./did");
// An ldp_vc's issuer proof, in any suite this debugger verifies (#475).
var dataIntegrity = require("./data_integrity_rdfc");
// A VC-JOSE-COSE credential's issuer signature (#477).
var vcJoseCose = require("./vc_jose_cose");
// JPT and SD-CWT, both drafts (#478).
var jwpLib = require("./jwp");
var sdCwt = require("./sd_cwt");
var sdJwtVp = require("./sd_jwt_vp");
// AnonCreds (#479).
var anoncreds = require("./anoncreds");
var anoncredsWallet = require("./anoncreds_wallet");

var log = bunyan.createLogger({ name: 'vc_issuance_3',
                                level: appconfig.LOG_LEVEL || 'info' });

// The SD-JWT VC media types: the current one and the one earlier drafts used.
var SD_JWT_VC_TYPES = ["dc+sd-jwt", "vc+sd-jwt", "application/dc+sd-jwt",
    "application/vc+sd-jwt"];
var JWT_VC_ISSUER_WELL_KNOWN = "/.well-known/jwt-vc-issuer";

var parsed = null;
var meta = null;

function el(id) {
  log.debug("Entering el().");
  log.debug("Leaving el().");
  return document.getElementById(id);
}
function setText(id, text) {
  log.debug("Entering setText().");
  var e = el(id);
  if (e) e.textContent = (text == null ? "" : String(text));
  log.debug("Leaving setText().");
}
function val(id) {
  log.debug("Entering val().");
  var e = el(id);
  log.debug("Leaving val().");
  return e ? e.value : "";
}
function setValue(id, v) {
  log.debug("Entering setValue().");
  var e = el(id);
  if (e) e.value = (v == null ? "" : v);
  log.debug("Leaving setValue().");
}
function setJson(id, value) {
  log.debug("Entering setJson().");
  var e = el(id);
  if (e) e.textContent = (value === undefined || value === null) ?
      "—" : JSON.stringify(value, null, 2);
  log.debug("Leaving setJson().");
}
function status(id, text, cls) {
  log.debug("Entering status().");
  var e = el(id);
  if (!e) {
    log.debug("Leaving status().");
    return;
  }
  e.textContent = text;
  e.className = "vc-status" + (cls ? " " + cls : "");
  log.debug("Leaving status().");
}
function esc(v) {
  log.debug("Entering esc().");
  log.debug("Leaving esc().");
  return metadataClient.escapeHtmlText(v);
}

// --- the serialization, with its parts called out ---------------------------
function renderSerialized(raw) {
  log.debug("Entering renderSerialized().");
  var parts = String(raw).split("~");
  var html = parts.map(function (part, i) {
    if (part === "") return "";
    var cls = (i === 0) ? "vc-part-jwt" : "vc-part-disclosure";
    return '<span class="' + cls + '">' + esc(part) + "</span>";
  }).join('<span class="vc-tilde">~</span>');
  el("vc_serialized").innerHTML = html;
  el("vc_credential_raw").value = raw;
  log.debug("Leaving renderSerialized().");
}

// --- the checks table -------------------------------------------------------
function renderChecks(checks) {
  log.debug("Entering renderChecks().");
  var rows = checks.map(function (c) {
    return "<tr>" +
      "<td>" + esc(c.name) + "</td>" +
      '<td class="' + (c.ok ? "vc-ok" : (c.warn ? "" : "vc-bad")) + '">' +
        esc(c.ok ? "OK" : (c.warn ? "NOTE" : "FAILED")) + "</td>" +
      "<td>" + esc(c.detail) + "</td>" +
      "</tr>";
  }).join("");
  el("vc_checks").innerHTML =
    "<thead><tr><th style='width:22%'>Check</th><th " +
        "style='width:10%'>Result</th><th>Detail</th></tr></thead>" +
    "<tbody>" + rows + "</tbody>";
  log.debug("Leaving renderChecks().");
}

// --- disclosures ------------------------------------------------------------
function renderDisclosures(rows, sdDigests) {
  // ldp_vc selects over CANONICAL STATEMENTS, not Disclosures, so this table
  // has no rows to show. Rendering an empty Disclosure table would read as
  // "this credential reveals nothing", which is the opposite of the truth: the
  // holder can withhold almost anything here, and unlinkably — just not by
  // carrying Disclosures. The statements themselves are only known after
  // canonicalization, which happens in the presentation workflow where the
  // choice is actually made.
  if (parsed && parsed.format === sdJwtVc.FORMAT_LDP_VC) {
    var claims = parsed.claims || {};
    el("vc_disclosures").innerHTML =
      "<thead><tr><th " +
          "style='width:22%'>Claim</th><th>Value</th></tr></thead><tbody>" +
      Object.keys(claims).map(function (k) {
        var v = claims[k];
        return "<tr><td>" + esc(k) + "</td><td>" +
          esc(typeof v === "object" ? JSON.stringify(v) : String(v)) +
              "</td></tr>";
      }).join("") + "</tbody>";
    if (!parsed.ldpSelective) {
      el("vc_disclosure_summary").innerHTML =
        '<span class="vc-status vc-pending">This credential is ' +
        '<code>ldp_vc</code> with a <code>' + esc(parsed.ldpSuite) +
        '</code> proof, which has no selective disclosure: the proof covers ' +
        'every statement, so it is presented whole, inside a Verifiable ' +
        'Presentation its holder signs.</span>';
      log.debug("Leaving renderDisclosures(). ldp_vc, whole.");
      return;
    }
    el("vc_disclosure_summary").innerHTML =
      '<span class="vc-status vc-pending">This credential is ' +
          '<code>ldp_vc</code> with a ' +
      '<code>' + esc(parsed.ldpSuite) + '</code> proof. It carries no ' +
      'Disclosures: selective disclosure here is by JSON pointer into the ' +
          "credential, chosen when it is presented (the issuer's mandatory " +
          "pointers always go), and each presentation is a " +
      'fresh proof that cannot be linked to the previous one.</span>';
    log.debug("Leaving renderDisclosures().");
    return;
  }

  log.debug("Entering renderDisclosures().");
  var body = rows.map(function (r, i) {
    var valueText = (r.value === undefined) ? "" :
      (typeof r.value === "object" ? JSON.stringify(r.value) : String(r.value));
    return "<tr>" +
      "<td>" + (i + 1) + "</td>" +
      "<td>" + esc(r.error ? "(unreadable)" : (r.arrayElement ?
          "(array element)" : r.name)) + "</td>" +
      "<td>" + esc(r.error ? r.error : valueText) + "</td>" +
      '<td class="vc-mono">' + esc(r.salt) + "</td>" +
      '<td class="vc-mono">' + esc(r.digest || "") + "</td>" +
      '<td class="' + (r.inSd ? "vc-ok" : "vc-bad") + '">' + (r.inSd ?
          "yes" : "no") + "</td>" +
      '<td class="vc-mono">' + esc(r.encoded) + "</td>" +
      "</tr>";
  }).join("");
  el("vc_disclosures").innerHTML =
    "<thead><tr><th style='width:3%'>#</th><th " +
        "style='width:12%'>Claim</th><th style='width:22%'>Value</th>" +
    "<th style='width:14%'>Salt</th><th style='width:16%'>Digest</th><th " +
        "style='width:6%'>In _sd</th>" +
    "<th>Disclosure (base64url)</th></tr></thead><tbody>" + body + "</tbody>";

  var matched = rows.filter(function (r) { return r.inSd; }).length;
  var undisclosed = sdDigests.length - matched;
  el("vc_disclosure_summary").innerHTML =
    esc(rows.length + " Disclosure(s); " + matched +
        " matched a digest in _sd. " +
        "_sd carries " + sdDigests.length + " digest(s), so " + undisclosed +
        " digest(s) have no Disclosure here — undisclosed claims, decoys, " +
            "or both. " +
        "A verifier cannot tell which, which is the point.");
  log.debug("Leaving renderDisclosures().");
}

// --- issuer key resolution --------------------------------------------------
// Every DID method this debugger resolves, read the same way: resolve the
// identifier to its DID Document, take the keys the document says may ASSERT,
// and hand them to the same JWKS verification the well-known path feeds.
//
// Going through did.js rather than decoding a did:jwk in place is the point of
// this function. It replaces a call to sd_jwt_vc.js's jwkFromDid(), which
// handles did:jwk ONLY — the part after that prefix IS the base64url key — so a
// did:web or did:key issuer used to fall straight past it into the
// /.well-known/jwt-vc-issuer chain, a URL that cannot be built from a DID, and
// then verified off the last-resort fallback by luck, or not at all. (That
// function stays where it is: step 4 resolves a HOLDER key the same way, an
// ldp_vc having no cnf claim to name one in.)
//
// did:jwk and did:key resolve with NO network call, which is why walt.id's
// credentials verify with nothing fetched. did:web is a real retrieval, allowed
// over plain http because neither this stack nor the containerized one has TLS.
//
// What this is, for dc+sd-jwt: an EXTENSION. draft-ietf-oauth-sd-jwt-vc defines
// no DID-based issuer signature mechanism — "A DID-based mechanism is not
// explicitly provided herein but still possible via profile/extension" — so the
// spec route is the well-known below and this is beside it. ldp_vc is the
// opposite: VC Data Model 2.0 and Data Integrity are DID-native.
function resolveIssuerDid(iss) {
  log.debug("Entering resolveIssuerDid(). iss=" + String(iss).slice(0, 60));
  log.debug("Leaving resolveIssuerDid().");
  // allowHttp PERMITS plain http; it does not choose it. resolve() tries the
  // https URL did:web mandates first and falls back only if that fails, which is
  // what keeps this working against an issuer on either scheme — this project's
  // own mock moved from one to the other on 2026-08-25. See did.js.
  return didLib.resolve(iss, { allowHttp: true }).then(function (res) {
    // The conversion lives in did.js because the domain linkage check needs the
    // same one: both are asking whether a key this DID authorises to ASSERT
    // signed some bytes, and they must not disagree about which keys those are.
    var converted = didLib.assertionJwks(res.document);
    if (!converted.jwks.keys.length) {
      throw new Error("the DID document for " + iss +
                      " publishes no assertion key that can verify a JWS" +
                      (converted.unusable.length ? " — it names " +
                       converted.unusable.join(", ") : "") +
                      ".");
    }
    log.debug("Leaving resolveIssuerDid(). " + converted.jwks.keys.length +
              " assertion key(s), " +
              converted.unusable.length + " unusable.");
    // The caller renders this after "against the keys at", where the well-known
    // path puts a URL. Saying which document it was matters more here than
    // matching that shape: for did:jwk and did:key there is no URL to name, and
    // reporting a locally-decoded key as though it had been fetched would be
    // the one misleading thing this pane could say.
    return { jwks: converted.jwks,
             from: res.url ? "the DID document " + res.url : res.from };
  });
}

// SD-JWT VC: the issuer publishes its keys at /.well-known/jwt-vc-issuer under
// the iss value. The credential issuer metadata retrieved in step 1 is used as
// a fallback when it carries a jwks_uri of its own.
function resolveIssuerJwks(iss) {
  log.debug("Entering resolveIssuerJwks().");
  var doc = sdJwtVc.getJson("vci_info") || {};
  var direct = doc.jwks_uri;

  // The well-known segment goes in front of an issuer identifier's path, not
  // after it; both forms are tried. See metadata_client.wellKnownCandidates().
  //
  // A DID is not a URL and has nothing well-known under it, so it takes the DID
  // branch entirely — but it keeps the fallbacks below, because an issuer whose
  // DID will not resolve here may still publish the very same keys under its
  // Credential Issuer Identifier, which is where walt.id's live.
  var chain = didLib.isDid(iss)
    ? resolveIssuerDid(iss)
    : iss
    ? metadataClient.fetchWellKnown(iss,
        JWT_VC_ISSUER_WELL_KNOWN).then(function (found) {
        var m = found.doc;
        if (m && m.jwks) return { jwks: m.jwks, from: found.url };
        if (m && m.jwks_uri) {
          return metadataClient.fetchJson(m.jwks_uri).then(function (j) {
            return { jwks: j, from: m.jwks_uri };
          });
        }
        throw new Error("the JWT VC issuer metadata names no keys.");
      })
    : Promise.reject(new Error("the credential has no iss to resolve " +
                     "keys from."));
  log.debug("Leaving resolveIssuerJwks().");
  return chain.catch(function (e) {
    if (direct) {
      return metadataClient.fetchJson(direct)
                                      .then(function (j) { return { jwks: j,
                                      from: direct }; });
    }
    // Last resort: the keys of the Credential Issuer this credential was asked
    // for in step 1. An issuer whose iss is not a resolvable URL (a DID method
    // this page cannot resolve, say) still publishes them under its own
    // identifier — that is where walt.id's live.
    var issuerId = doc.credential_issuer;
    if (!issuerId) throw e;
    return metadataClient.fetchWellKnown(issuerId, JWT_VC_ISSUER_WELL_KNOWN)
      .then(function (found) {
        if (found.doc && found.doc.jwks) return { jwks: found.doc.jwks,
            from: found.url };
        if (found.doc && found.doc.jwks_uri) {
          return metadataClient.fetchJson(found.doc.jwks_uri)
                                          .then(function (j) {
            return { jwks: j, from: found.doc.jwks_uri };
          });
        }
        throw e;
      });
  });
}

// --- verification -----------------------------------------------------------
function verify() {
  log.debug("Entering verify().");
  if (!parsed) {
    log.debug("Leaving verify().");
    return false;
  }
  if (parsed.format === sdJwtVc.FORMAT_LDP_VC) {
    log.debug("Leaving verify(). ldp_vc.");
    return verifyLdp();
  }
  if (sdJwtVc.isJoseCose(parsed.format)) {
    log.debug("Leaving verify(). " + parsed.format);
    return verifyJoseCose();
  }
  if (parsed.format === sdJwtVc.FORMAT_ANONCREDS) {
    log.debug("Leaving verify(). anoncreds.");
    return verifyAnoncreds();
  }
  if (parsed.format === sdJwtVc.FORMAT_JPT ||
      parsed.format === sdJwtVc.FORMAT_SD_CWT) {
    log.debug("Leaving verify(). " + parsed.format);
    return verifyJptSdCwt();
  }
  var checks = [];
  var payload = parsed.payload || {};
  var header = parsed.header || {};

  checks.push({
    name: "Media type (typ)",
    ok: SD_JWT_VC_TYPES.indexOf(String(header.typ)) >= 0,
    warn: false,
    detail: 'typ is "' + header.typ +
        '"; SD-JWT VC expects dc+sd-jwt (vc+sd-jwt in earlier drafts).'
  });
  checks.push({
    name: "Signing algorithm",
    ok: !!header.alg && header.alg !== "none",
    detail: "alg is " + header.alg + (header.kid ? " (kid " + header.kid +
        ")" : "") + "."
  });
  checks.push({
    name: "Credential type (vct)",
    ok: !!payload.vct,
    detail: payload.vct ?
        String(payload.vct) : "the credential carries no vct claim."
  });
  checks.push({
    name: "Key binding (cnf)",
    ok: !!(payload.cnf && payload.cnf.jwk),
    detail: (payload.cnf && payload.cnf.jwk)
      ? "cnf.jwk holds a " + payload.cnf.jwk.kty + " key" +
        (holderKeyMatches(payload.cnf.jwk) ?
         " — the holder key generated in step 2." :
         " that is NOT the holder key generated in step 2.")
      : "no cnf claim: this credential is not bound to a holder key."
  });
  checks.push({
    name: "Hash algorithm (_sd_alg)",
    ok: !payload._sd_alg || String(payload._sd_alg).toLowerCase() === "sha-256",
    warn: !!payload._sd_alg &&
        String(payload._sd_alg).toLowerCase() !== "sha-256",
    detail: payload._sd_alg ?
        String(payload._sd_alg) : "absent, so the default sha-256 applies."
  });
  var now = Math.floor(Date.now() / 1000);
  checks.push({
    name: "Validity window",
    ok: (!payload.exp || payload.exp > now) && (!payload.nbf ||
         payload.nbf <= now),
    detail: "iat " + isoOf(payload.iat) + ", nbf " + isoOf(payload.nbf) +
        ", exp " + isoOf(payload.exp) + "."
  });
  checks.push({
    name: "Key Binding JWT",
    ok: true,
    warn: !parsed.kbJwt,
    detail: parsed.kbJwt
      ? "present — the holder proved possession of the cnf key to a verifier."
      : "absent, which is correct for a credential as issued: a KB-JWT is " +
          "added when the holder PRESENTS it."
  });
  renderChecks(checks);

  // The digests, then the signature (both asynchronous).
  var sdDigests = sdJwtVc.collectSdDigests(payload);
  Promise.all((parsed.disclosures || []).map(function (d) {
    if (d.error) return Promise.resolve(Object.assign({}, d, { digest: "",
        inSd: false }));
    return sdJwtVc.digestForDisclosure(d.encoded, payload._sd_alg)
      .then(function (digest) {
        return Object.assign({}, d, { digest: digest,
                             inSd: sdDigests.indexOf(digest) >= 0 });
      })
      .catch(function (e) {
        return Object.assign({}, d, { digest: "", inSd: false,
                             error: e.message });
      });
  })).then(function (rows) {
    renderDisclosures(rows, sdDigests);
    var bad = rows.filter(function (r) { return !r.inSd; }).length;
    checks.push({
      name: "Disclosure digests",
      ok: bad === 0,
      detail: bad === 0
        ? "every Disclosure's digest appears in _sd, so each disclosed claim really is part of the signed credential."
        : bad + " Disclosure(s) hash to a digest that is not in _sd."
    });
    renderChecks(checks);
  });

  status("vc_credential_status", "Verifying the issuer's signature …",
         "vc-pending");
  resolveIssuerJwks(payload.iss)
    .then(function (res) {
      return metadataClient.verifyJwsWithJwks(parsed.issuerJwt, res.jwks,
          "the issuer-signed JWT")
        .then(function (v) { return { v: v, from: res.from }; });
    })
    .then(function (r) {
      checks.push({
        name: "Issuer signature",
        ok: r.v.valid,
        detail: (r.v.valid ? "verified" : "DOES NOT verify") +
                 " against the keys at " + r.from +
                " (alg " + r.v.header.alg + ", kid " + r.v.kid + ")."
      });
      renderChecks(checks);
      status("vc_credential_status",
        r.v.valid ? "The credential's issuer signature is valid." : "The credential's issuer signature is INVALID.",
        r.v.valid ? "vc-ok" : "vc-bad");
    })
    .catch(function (e) {
      checks.push({ name: "Issuer signature", ok: false,
                    detail: "could not be checked: " + e.message });
      renderChecks(checks);
      status("vc_credential_status", "Could not verify the issuer signature: " +
             e.message, "vc-bad");
    });
  log.debug("Leaving verify().");
  return false;
}

// An ldp_vc as issued (#475): what secures it, who it is bound to, when it
// is valid, and the issuer's proof verified by data_integrity.js against the
// key its verificationMethod names. A selective suite's base proof (bbs-2023)
// is reported rather than verified here: it is checked where the holder
// derives from it, on the presentation pages.
function verifyLdp() {
  log.debug("Entering verifyLdp().");
  var checks = [];
  var doc = parsed.document || {};
  var proof = [].concat(doc.proof || [])[0] || {};
  checks.push({
    name: "Proof",
    ok: !!parsed.ldpSuite,
    detail: parsed.ldpSuite + (proof.type === "DataIntegrityProof" ?
        " (a DataIntegrityProof cryptosuite)" : " (a Linked Data proof " +
        "type that predates Data Integrity)") + ", proofPurpose " +
        proof.proofPurpose + ", by " + proof.verificationMethod + "."
  });
  var bound = sdJwtVc.boundHolderJwk(parsed);
  checks.push({
    name: "Holder binding (credentialSubject.id)",
    ok: !!bound,
    detail: bound ? "the subject is a DID naming a " + bound.kty + " key" +
        (holderKeyMatches(bound) ? " — the holder key generated in step 2." :
         " that is NOT the holder key generated in step 2.") :
        "the subject is not a did:jwk or did:key, so no holder key can be " +
        "read from it."
  });
  var w = sdJwtVc.validityWindowOf(parsed);
  var now = Math.floor(Date.now() / 1000);
  checks.push({
    name: "Validity window",
    ok: (!w.expires || w.expires > now) && (!w.notBefore ||
        w.notBefore <= now),
    detail: w.notBeforeMember + " " + isoOf(w.notBefore) + ", " +
        w.expiresMember + " " + isoOf(w.expires) + "."
  });
  renderChecks(checks);
  status("vc_credential_status", "Verifying the issuer's proof …",
         "vc-pending");
  var resolveKey = dataIntegrity.defaultResolveKey(undefined,
                                                   { allowHttp: true });
  dataIntegrity.verifyProof(doc, { resolveKey: resolveKey })
    .then(function (r) {
      var p = r.proofs[0] || {};
      if (p.unsupported) {
        checks.push({ name: "Issuer proof", ok: false, warn: true,
                      detail: p.reason });
        renderChecks(checks);
        status("vc_credential_status", p.reason, "vc-pending");
        return;
      }
      checks.push({
        name: "Issuer proof",
        ok: r.valid,
        detail: r.valid ? p.suite + " by " + p.verificationMethod +
            " verifies." : "DOES NOT verify: " + (p.reason || r.reason) + "."
      });
      renderChecks(checks);
      status("vc_credential_status", r.valid ?
        "The credential's issuer proof is valid." :
        "The credential's issuer proof is INVALID.",
        r.valid ? "vc-ok" : "vc-bad");
    })
    .catch(function (e) {
      checks.push({ name: "Issuer proof", ok: false,
                    detail: "could not be checked: " + e.message });
      renderChecks(checks);
      status("vc_credential_status", "Could not verify the issuer proof: " +
             e.message, "vc-bad");
    });
  log.debug("Leaving verifyLdp().");
  return false;
}

// A W3C VC-JOSE-COSE credential as issued (#477): its media type, the
// issuer's signature found by kid or iss (section 4), the Disclosures of a
// vc+sd-jwt, who it is bound to, and when it is valid.
function verifyJoseCose() {
  log.debug("Entering verifyJoseCose().");
  var checks = [];
  var bound = sdJwtVc.boundHolderJwk(parsed);
  checks.push({
    name: "Format", ok: true,
    detail: parsed.format + " (W3C VC-JOSE-COSE): the credential is the " +
      (parsed.form === "cose" ? "COSE_Sign1" : "JWS") + " payload itself, " +
      "with no vc claim." + (parsed.form === "sdjwt" ? " " +
      parsed.disclosures.length + " Disclosure(s); @context, type and " +
      "issuer are never selectively disclosable." : "")
  });
  checks.push({
    name: "Holder binding", ok: !!bound,
    detail: bound ? "bound to a " + bound.kty + " key" +
      (holderKeyMatches(bound) ? " — the holder key generated in step 2." :
       " that is NOT the holder key generated in step 2.") :
      "neither cnf.jwk nor a did:jwk / did:key credentialSubject.id names " +
      "a holder key."
  });
  renderChecks(checks);
  status("vc_credential_status", "Verifying the issuer's signature …",
         "vc-pending");
  vcJoseCose.verify(parsed.serialized).then(function (r) {
    checks.push({ name: "Issuer signature", ok: r.valid,
      detail: r.valid ? (r.header || {}).alg + " by " +
        r.verificationMethod + " verifies." + (r.warnings.length ? " " +
        r.warnings.join(" ") : "") : r.errors.join(" ") });
    renderChecks(checks);
    status("vc_credential_status", r.valid ?
      "The credential's issuer signature is valid." :
      "The credential's issuer signature is INVALID.",
      r.valid ? "vc-ok" : "vc-bad");
  }).catch(function (e) {
    checks.push({ name: "Issuer signature", ok: false,
                  detail: "could not be checked: " + e.message });
    renderChecks(checks);
    status("vc_credential_status", "Could not verify the issuer " +
           "signature: " + e.message, "vc-bad");
  });
  log.debug("Leaving verifyJoseCose().");
  return false;
}

// An AnonCreds credential as held (#479): its CL signature, A^e = Q, under
// the holder's link secret (held as the holder key).
function verifyAnoncreds() {
  log.debug("Entering verifyAnoncreds().");
  var b = parsed.anoncreds;
  var key = sdJwtVc.getJson(sdJwtVc.KEYS.HOLDER_PRIVATE_JWK);
  var checks = [{ name: "Format", ok: true, detail: "AnonCreds, CL " +
    "signatures: " + parsed.disclosures.length + " attribute(s) under " +
    "schema " + b.schemaId + " and credential definition " + b.credDefId +
    ". Neither OpenID4VCI nor OpenID4VP defines AnonCreds." }];
  if (!anoncredsWallet.isLinkSecretJwk(key)) {
    checks.push({ name: "Issuer signature", ok: false, detail: "the link " +
      "secret is not held here, so the CL signature (which covers it) " +
      "cannot be checked." });
  } else {
    var bad = anoncreds.verifyCredentialSignature(b.credential,
      b.credentialDefinition, anoncredsWallet.linkSecretOf(key));
    checks.push({ name: "Issuer signature", ok: !bad, detail: bad ||
      "the CL signature verifies under the credential definition's key " +
      "and this holder's link secret." });
  }
  renderChecks(checks);
  var ok = checks.every(function (c) {
    return c.ok;
  });
  status("vc_credential_status", ok ? "The credential's CL signature is " +
         "valid." : "The credential's CL signature was not verified.",
         ok ? "vc-ok" : "vc-bad");
  log.debug("Leaving verifyAnoncreds().");
  return false;
}

// A JPT or an SD-CWT as issued (#478): the holder's confirm interaction,
// with the issuer key resolved from the kid (a DID URL) or iss.
function verifyJptSdCwt() {
  log.debug("Entering verifyJptSdCwt().");
  var isJpt = parsed.format === sdJwtVc.FORMAT_JPT;
  var bound = sdJwtVc.boundHolderJwk(parsed);
  var checks = [{
    name: "Format", ok: true,
    detail: isJpt ? "JSON Proof Token, " + parsed.header.alg + " (" +
      jwpLib.DRAFT + ", a DRAFT): " + parsed.disclosures.length +
      " payload slot(s), each one claim." :
      "SD-CWT (" + sdCwt.DRAFT + ", a DRAFT): " +
      parsed.disclosures.length + " redacted claim(s) the holder may " +
      "disclose, signed " + parsed.header.alg + "."
  }, {
    name: "Holder binding",
    ok: !!bound || (isJpt && parsed.header.alg === "BBS"),
    detail: bound ? "bound to a " + bound.kty + " " + (bound.crv || "") +
      " key" + (holderKeyMatches(bound) ? " — the holder key generated " +
      "in step 2." : " that is NOT the holder key generated in step 2.") :
      isJpt && parsed.header.alg === "BBS" ? "BBS needs no holder key: " +
      "the presentation proof itself is the binding." :
      "no holder key is named."
  }];
  renderChecks(checks);
  var kid;
  var iss;
  if (isJpt) {
    kid = parsed.header.kid;
    iss = parsed.header.iss;
  } else {
    var prot = parsed.sdCwt.parsed.sdCwt.protected;
    var k = prot.get(sdCwt.HEADER.kid);
    kid = k instanceof Uint8Array ? new TextDecoder().decode(k) : k;
    iss = parsed.payload.iss;
  }
  status("vc_credential_status", "Resolving the issuer's key …",
         "vc-pending");
  sdJwtVp.issuerKeyFor(kid, iss).then(function (key) {
    if (!key) {
      checks.push({ name: "Issuer signature", ok: false, detail: "the " +
        "issuer's key (" + (kid || iss || "none named") + ") could not be " +
        "resolved, so the signature was not checked." });
      renderChecks(checks);
      status("vc_credential_status", "The issuer's key could not be " +
             "resolved.", "vc-bad");
      return;
    }
    var r = isJpt ? jwpLib.confirm(parsed.serialized, { issuerKey: key }) :
      sdCwt.confirm(parsed.serialized, { issuerKey: key });
    checks.push({ name: "Issuer proof", ok: r.valid, detail: r.valid ?
      "the issuer's proof over every " + (isJpt ? "payload" :
      "claim and disclosure") + " verifies." : r.errors.join(" ") });
    renderChecks(checks);
    status("vc_credential_status", r.valid ?
           "The credential's issuer proof is valid." :
           "The credential's issuer proof is INVALID.",
           r.valid ? "vc-ok" : "vc-bad");
  });
  log.debug("Leaving verifyJptSdCwt().");
  return false;
}

function holderKeyMatches(jwk) {
  log.debug("Entering holderKeyMatches().");
  var holder = sdJwtVc.getJson(sdJwtVc.KEYS.HOLDER_JWK);
  if (!holder || !jwk) {
    log.debug("Leaving holderKeyMatches().");
    return false;
  }
  // sd_jwt_vc's comparison knows every key type, an ML-DSA (AKP) key's
  // alg and pub included; comparing crv, x and y alone called any two AKP
  // keys — and any two RSA keys — the same key.
  log.debug("Leaving holderKeyMatches().");
  return sdJwtVc.samePublicKey(holder, jwk);
}

function isoOf(seconds) {
  log.debug("Entering isoOf().");
  if (!seconds) {
    log.debug("Leaving isoOf().");
    return "—";
  }
  try {
    log.debug("Leaving isoOf().");
    return new Date(seconds * 1000).toISOString();
  } catch (e) {
    log.debug("Leaving isoOf().");
    return String(seconds);
  }
}

// --- page actions -----------------------------------------------------------
function copyCredential() {
  log.debug("Entering copyCredential().");
  var area = el("vc_credential_raw");
  area.select();
  try {
    document.execCommand("copy");
    status("vc_copy_status", "Copied.", "vc-ok");
  } catch (e) {
    status("vc_copy_status", "Could not copy: " + e.message, "vc-bad");
  }
  log.debug("Leaving copyCredential().");
  return false;
}

function startOver() {
  log.debug("Entering startOver().");
  window.location.href = "/vc-issuance-1.html";
  log.debug("Leaving startOver().");
  return false;
}

// Step 4: refresh this credential (OID4VCI section 14.5). A separate page
// because it is a separate pair of calls, made later — often much later, when
// the validity window is running out.
function gotoRefresh() {
  log.debug("Entering gotoRefresh().");
  window.location.href = sdJwtVc.STEP4_URL;
  log.debug("Leaving gotoRefresh().");
  return false;
}

function togglePane(id) {
  log.debug("Entering togglePane().");
  var fs = el(id);
  if (fs) fs.style.display = (fs.style.display === "none") ? "block" : "none";
  log.debug("Leaving togglePane().");
  return false;
}

// ---------------------------------------------------------------------------
// A batch request returns one credential per proof (OID4VCI section 8.3). They
// are all here; showing only the first would hide the very thing a batch
// request was made to demonstrate.
// ---------------------------------------------------------------------------
var credentials = [];
var showing = 0;

function renderCredentialPicker() {
  log.debug("Entering renderCredentialPicker().");
  var row = el("vc_batch_row");
  var select = el("vc_credential_select");
  if (!row || !select) {
    log.debug("Leaving renderCredentialPicker().");
    return;
  }
  if (credentials.length <= 1) {
    row.style.display = "none";
    log.debug("Leaving renderCredentialPicker(). Only one credential.");
    return;
  }
  var keys = meta.holderJwks || [];
  select.innerHTML = credentials.map(function (c, i) {
    var key = keys[i];
    return '<option value="' + i + '"' + (i === showing ?
        ' selected="selected"' : '') + '>' +
           "credential " + (i + 1) + " of " + credentials.length +
           (key && (key.x || key.pub) ? " — bound to key " +
            String(key.x || key.pub).slice(0, 12) + "…" : "") +
           "</option>";
  }).join("");
  row.style.display = "";
  setText("vc_batch_summary", "All " + credentials.length +
          " were issued from one Credential Request.");
  log.debug("Leaving renderCredentialPicker().");
}

function showCredential(index) {
  log.debug("Entering showCredential(). index=" + index);
  var raw = credentials[index] || "";
  if (!raw) {
    log.debug("Leaving showCredential(). Nothing at that index.");
    return false;
  }
  showing = index;
  try {
    parsed = sdJwtVc.parseCredential(raw);
  } catch (e) {
    status("vc_credential_status", "That credential could not be parsed: " +
           e.message, "vc-bad");
    el("vc_credential_raw").value = raw;
    log.debug("Leaving showCredential().");
    return false;
  }
  renderSerialized(raw);
  el("vc_credential_raw").value = raw;
  setJson("vc_jwt_header", parsed.header);
  setJson("vc_jwt_payload", parsed.payload);
  setJson("vc_claims", sdJwtVc.disclosedClaims(parsed));
  status("vc_credential_status",
    "Credential parsed: " + parsed.disclosures.length + " Disclosure(s)" +
    (parsed.kbJwt ? " and a Key Binding JWT" : "") +
    (credentials.length > 1 ? " (credential " + (showing + 1) + " of " +
     credentials.length + ")" : "") +
    (meta.encrypted ? ", from an encrypted Credential Response" : "") + ".",
     "vc-ok");
  verify();
  log.debug("Leaving showCredential().");
  return true;
}

function onCredentialChange() {
  log.debug("Entering onCredentialChange().");
  var select = el("vc_credential_select");
  if (select) showCredential(parseInt(select.value, 10) || 0);
  log.debug("Leaving onCredentialChange().");
  return true;
}

// ---------------------------------------------------------------------------
// The Notification Endpoint (OID4VCI section 11): what the wallet did with the
// credential. Optional for the wallet, which is why this is a button and not
// something that happens on load — an issuer cannot assume it will be told.
// ---------------------------------------------------------------------------
function notificationBody() {
  log.debug("Entering notificationBody().");
  var body = { notification_id: meta.notificationId || "",
      event: val("vc_notification_event") || "credential_accepted" };
  var description = (val("vc_notification_description") || "").trim();
  if (description) body.event_description = description;
  log.debug("Leaving notificationBody().");
  return body;
}

function renderNotification() {
  log.debug("Entering renderNotification().");
  var pane = el("pane_notification");
  if (!pane) {
    log.debug("Leaving renderNotification().");
    return false;
  }
  var endpoint = meta.notificationEndpoint || "";
  var id = meta.notificationId || "";
  setText("vc_notification_id", id || "— none returned —");
  setText("vc_notification_endpoint", endpoint ||
          "— this issuer publishes none —");
  if (!id || !endpoint) {
    // Nothing to send, and saying why is more useful than a dead button.
    setValue("vc_notification_request", "");
    if (el("vc_notification_button")) el("vc_notification_button").disabled =
        true;
    status("vc_notification_status", !endpoint
      ? "This issuer publishes no notification_endpoint, so there is nowhere to report to."
      : "The Credential Response carried no notification_id, so the issuer " +
          "is not asking to be told.",
      "vc-pending");
    log.debug("Leaving renderNotification(). Nothing to send.");
    return false;
  }
  var body = JSON.stringify(notificationBody(), null, 2);
  setValue("vc_notification_request", [
    "POST " + endpoint,
    "Content-Type: application/json",
    // The scheme the request below will actually be sent with: a DPoP-bound
    // token is presented as DPoP, with a proof (RFC 9449 section 7.1).
    "Authorization: " + (notificationDpopContext() ? "DPoP " : "Bearer ") +
        (sdJwtVc.get("token_access_token") || "(no access token)"),
    "Content-Length: " + body.length,
    "",
    body
  ].join("\n"));
  log.debug("Leaving renderNotification().");
  return true;
}

// The DPoP context step 2 stored, when DPoP is on; null otherwise, which makes
// fetchProtected() a Bearer call. Step 3 is a page of its own, so it has only
// the stored key, never step 2's page-local fallback.
function notificationDpopContext() {
  log.debug("Entering notificationDpopContext().");
  if (!sdJwtVc.dpopEnabled()) {
    log.debug("Leaving notificationDpopContext().");
    return null;
  }
  log.debug("Leaving notificationDpopContext().");
  return sdJwtVc.dpopContext() || null;
}

function sendNotification() {
  log.debug("Entering sendNotification().");
  var endpoint = meta.notificationEndpoint || "";
  var body = notificationBody();
  if (!endpoint || !body.notification_id) {
    status("vc_notification_status",
           "There is nothing to notify: no endpoint or no notification_id.",
           "vc-bad");
    log.debug("Leaving sendNotification().");
    return false;
  }
  el("vc_notification_button").disabled = true;
  status("vc_notification_status", "Sending the notification …", "vc-pending");
  // Through fetchProtected(), like the Credential and Deferred Credential
  // Requests in step 2: the Notification Endpoint is a protected endpoint
  // (OpenID4VCI section 11), so a DPoP-bound access token goes with the DPoP
  // scheme and a fresh proof, and a use_dpop_nonce challenge is retried. It
  // was sent as Bearer here, which a correct issuer refuses for a bound token.
  vciWallet.fetchProtected({
    url: endpoint,
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    accessToken: sdJwtVc.get("token_access_token") || "",
    context: notificationDpopContext()
  })
    .then(function (result) {
      var r = result.response;
      var text = result.text;
      // 204 with no body is success (section 11.2); anything else should say
      // why.
      if (r.status === 204) {
        status("vc_notification_status",
          "The issuer accepted the notification: " + body.event +
              " (204, no body).", "vc-ok");
        return;
      }
      var parsed = null;
      try {
        parsed = JSON.parse(text);
      } catch (e) {
        // Not JSON: the raw text is what gets shown.
      }
      var why = (parsed && (parsed.error_description || parsed.error)) ||
          text || ("HTTP " + r.status);
      status("vc_notification_status",
             "The issuer refused the notification: " + why, "vc-bad");
      el("vc_notification_button").disabled = false;
    })
    .catch(function (e) {
      log.error("the notification failed: " + e.message);
      status("vc_notification_status", "The notification failed: " + e.message,
             "vc-bad");
      el("vc_notification_button").disabled = false;
    });
  log.debug("Leaving sendNotification().");
  return false;
}

// Step 4 refreshes whatever the wallet is holding, so it has nothing to work
// with if nothing is held. A button rather than a redirect, matching step 4's
// own "Verify in step 3": the page does not move the browser out from under
// someone still reading the credential above.
function refreshInStepFour() {
  log.debug("Entering refreshInStepFour().");
  if (!(sdJwtVc.get(sdJwtVc.KEYS.CREDENTIAL) || "").trim()) {
    // Say so here rather than sending them to a page that can only report the
    // same emptiness one navigation later.
    status("vc_next_status",
           "There is no credential in this wallet to refresh yet.", "vc-bad");
    log.debug("Leaving refreshInStepFour(). Nothing held.");
    return false;
  }
  window.location.href = sdJwtVc.STEP4_URL;
  log.debug("Leaving refreshInStepFour().");
  return false;
}

// The other thing to do with a verified credential: show it to a Verifier. This
// copies nothing — the presentation workflow reads the same storage keys this
// page does — so it is a navigation, and the only question worth answering
// before navigating is whether that workflow could get anywhere.
function presentIt() {
  log.debug("Entering presentIt().");
  var readiness = sdJwtVc.presentationReadiness();
  if (!readiness.ready) {
    status("vc_present_status", readiness.message, readiness.level);
    log.debug("Leaving presentIt(). Not ready.");
    return false;
  }
  window.location.href = sdJwtVc.PRESENTATION_URL;
  log.debug("Leaving presentIt().");
  return false;
}

// Reflect on load whether either next step has anything to act on, so both
// offers are honest before they are clicked rather than after.
function renderNextStep() {
  log.debug("Entering renderNextStep().");
  var held = (sdJwtVc.get(sdJwtVc.KEYS.CREDENTIAL) || "").trim();
  var button = document.getElementById("vc_goto_step4_button");
  if (button) button.disabled = !held;
  if (!held) {
    status("vc_next_status", "Nothing is held yet — step 4 refreshes a " +
           "credential this wallet already has.", "");
  } else {
    status("vc_next_status", "", "");
  }

  var readiness = sdJwtVc.presentationReadiness();
  var present = document.getElementById("vc_present_button");
  if (present) present.disabled = !readiness.ready;
  status("vc_present_status", readiness.message, readiness.level);
  log.debug("Leaving renderNextStep().");
}

function onload() {
  log.debug("Entering onload().");
  sdJwtVc.renderUseCaseBadge();
  var step = document.getElementById("vc_step_3");
  if (step) step.className = "vc-step-current";
  ["vc_step_0", "vc_step_1", "vc_step_2"].forEach(function (id) {
    var e = document.getElementById(id);
    if (e) e.className = "vc-step-done";
  });

  // Before the early return below: when nothing is held onload stops there, and
  // that is precisely the case this offer has to describe.
  renderNextStep();

  var raw = sdJwtVc.get(sdJwtVc.KEYS.CREDENTIAL) || "";
  meta = sdJwtVc.getJson(sdJwtVc.KEYS.CREDENTIAL_META) || {};
  setText("vc_meta_issuer", meta.issuer ? meta.issuer + "  (" +
          (meta.endpoint || "") + ")" : "—");
  // How this credential was obtained, in one line: what was asked for, when,
  // and the things about the exchange that are not visible in the credential
  // itself.
  var provenance = meta.configurationId
    ? meta.configurationId + " / " + (meta.format || "?") + " / vct " +
        (meta.vct || "?") +
      " — requested " + (meta.requestedAt || "?")
    : "—";
  if (meta.configurationId) {
    if (meta.credentialCount > 1) provenance += " — " + meta.credentialCount +
        " credentials in one response";
    if (meta.encrypted) provenance += " — the Credential Response was encrypted";
    if (meta.deferred) {
      provenance += " — deferred, collected after " + (meta.deferredAttempts ||
          "?") + " attempt(s)";
    }
    // A refreshed credential is not the one step 2 obtained, and step 3 should
    // not read as though it were (OID4VCI section 14.5).
    if (meta.refreshGeneration) {
      provenance += " — refreshed " + meta.refreshGeneration +
                    (meta.refreshGeneration === 1 ? " time" : " times") +
                    (meta.keyMode === "reuse" ?
                     ", still bound to the original holder key"
                                              : ", bound to a new holder key");
    }
  }
  setText("vc_meta_request", provenance);

  if (!raw) {
    status("vc_credential_status",
      "No credential yet. Run step 1 (discovery), authenticate, then approve " +
          "issuance in step 2.", "vc-bad");
    log.debug("Leaving onload().");
    return;
  }
  credentials = sdJwtVc.getJson(sdJwtVc.KEYS.CREDENTIALS) || [raw];
  if (!credentials.length) credentials = [raw];
  renderCredentialPicker();
  showCredential(0);
  renderNotification();
  log.debug("SD-JWT VC issuance step 3 ready.");
  log.debug("Leaving onload().");
}

if (typeof window !== "undefined") {
  window.addEventListener("load", onload);
}

module.exports = {
  verify: verify,
  onCredentialChange: onCredentialChange,
  renderNotification: renderNotification,
  sendNotification: sendNotification,
  copyCredential: copyCredential,
  startOver: startOver,
  gotoRefresh: gotoRefresh,
  togglePane: togglePane,
  refreshInStepFour: refreshInStepFour,
  presentIt: presentIt,
  onload: onload
};
