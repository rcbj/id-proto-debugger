// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: vc_formats.js
//
// ---------------------------------------------------------------------------
// What each credential format ALLOWS: which signature algorithms (or Data
// Integrity cryptosuites, or COSE algorithms) may secure it, how a credential
// in it is bound to its holder, how the holder proves possession when asking
// for one, and how the holder proves possession when presenting one (#474).
//
// It exists so that nobody has to work out a valid combination by hand. Every
// page that offers a choice reads its menu and its default from here:
// issuance step 1's placeholder metadata, the holder proof a presentation is
// signed with, and the Verifier's vp_formats_supported. A combination this
// table does not list is one the format's specification does not define, and
// a page that offers it is offering something no conformant peer will accept.
//
// The identifiers are each format's OWN, because OpenID4VCI 1.0 Appendix A
// and OpenID4VP 1.0 Appendix B say so: JOSE `alg` names for the JWT formats,
// cryptosuite and proof type names for ldp_vc, and COSE algorithm NUMBERS for
// mso_mdoc.
//
// NO DOM and no cryptography: a table and the functions that read it, small
// enough for every bundle to include.
// ---------------------------------------------------------------------------

// The log level comes from the same configuration everything else here
// reads. A caller without one still has to be able to load this module,
// so an unresolvable CONFIG_FILE falls back to info rather than throwing.
var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "vc_formats",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

// JOSE signature algorithms a JWT-secured credential may name (RFC 7518,
// RFC 8037, RFC 8812, the fully-specified Ed25519 of RFC 9864, and ML-DSA
// from draft-ietf-cose-dilithium as JOSE carries it). Best default first.
var JOSE_ALGS = ["ES256", "ES384", "ES512", "EdDSA", "Ed25519", "ES256K",
                 "PS256", "PS384", "PS512", "RS256", "RS384", "RS512",
                 "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

// COSE algorithm identifiers an mdoc's issuerAuth may carry (ISO/IEC
// 18013-5 section 9.1.3.6, and OpenID4VCI 1.0 Appendix A.2.2, which names
// them by number): ES256, ES384, ES512, EdDSA, and the fully-specified
// ESP256/ESP384/Ed25519 of RFC 9864.
var COSE_ALGS = [-7, -35, -36, -8, -9, -51, -19];
var COSE_ALG_NAMES = { "-7": "ES256", "-35": "ES384", "-36": "ES512",
  "-8": "EdDSA", "-9": "ESP256", "-51": "ESP384", "-19": "Ed25519" };

// The proofs an ldp_vc may arrive with. `kind` is "di" for a
// DataIntegrityProof cryptosuite and "ld" for a legacy Linked Data proof
// type; `selective` marks the suites a holder DERIVES a presentation from
// rather than presenting whole; `curves` are the key curves (JWK crv, or
// "RSA", or "BLS12-381") each signs with.
var LDP_SUITES = {
  "eddsa-rdfc-2022": { kind: "di", curves: ["Ed25519"] },
  "eddsa-jcs-2022": { kind: "di", curves: ["Ed25519"] },
  "ecdsa-rdfc-2019": { kind: "di", curves: ["P-256", "P-384"] },
  "ecdsa-jcs-2019": { kind: "di", curves: ["P-256", "P-384"] },
  // P-256 only: its base signature is 64 bytes (section 3.5.8).
  "ecdsa-sd-2023": { kind: "di", curves: ["P-256"], selective: true },
  "bbs-2023": { kind: "di", curves: ["BLS12-381"], selective: true },
  "Ed25519Signature2020": { kind: "ld", curves: ["Ed25519"] },
  "Ed25519Signature2018": { kind: "ld", curves: ["Ed25519"] },
  "JsonWebSignature2020": { kind: "ld", curves: ["Ed25519", "secp256k1",
    "P-256", "P-384", "P-521", "RSA"] },
  "EcdsaSecp256k1Signature2019": { kind: "ld", curves: ["secp256k1"] },
  "BbsBlsSignature2020": { kind: "ld", curves: ["BLS12-381"],
                           selective: true },
  // What a holder derives from a BbsBlsSignature2020 credential: the proof
  // a PRESENTED one carries.
  "BbsBlsSignatureProof2020": { kind: "ld", curves: ["BLS12-381"],
                                selective: true, derived: true }
};

// The proof a HOLDER signs a Verifiable Presentation with, for each key
// curve, best first. The JCS suites lead because they need no JSON-LD
// context to be fetched or shipped at either end; the legacy types come
// last, for the Verifiers that accept nothing newer.
var LDP_HOLDER_SUITES = {
  "Ed25519": ["eddsa-jcs-2022", "eddsa-rdfc-2022", "Ed25519Signature2020",
              "JsonWebSignature2020", "Ed25519Signature2018"],
  "P-256": ["ecdsa-jcs-2019", "ecdsa-rdfc-2019", "JsonWebSignature2020"],
  "P-384": ["ecdsa-jcs-2019", "ecdsa-rdfc-2019", "JsonWebSignature2020"],
  "P-521": ["JsonWebSignature2020"],
  "secp256k1": ["EcdsaSecp256k1Signature2019", "JsonWebSignature2020"],
  "RSA": ["JsonWebSignature2020"]
};

// One row per format identifier.
//   signingAlgs    what credential_signing_alg_values_supported may hold
//   defaultSigningAlgs   what step 1 shows before an issuer says otherwise
//   bindingMethods / defaultBinding   cryptographic_binding_methods_supported
//   proofTypes     the key proof types a Credential Request may carry
//   holderBinding  how a presentation proves possession
//   selective      whether the holder chooses what to disclose
var FORMATS = {
  "dc+sd-jwt": {
    name: "SD-JWT VC", spec: "draft-ietf-oauth-sd-jwt-vc; OpenID4VCI 1.0 " +
      "Appendix A.3",
    signingAlgs: JOSE_ALGS, defaultSigningAlgs: ["ES256"],
    bindingMethods: ["jwk"], defaultBinding: "jwk",
    proofTypes: ["jwt", "attestation"], holderBinding: "Key Binding JWT",
    selective: true, typeMember: "vct"
  },
  "jwt_vc_json": {
    name: "W3C VC secured as a JWT (no JSON-LD)",
    spec: "OpenID4VCI 1.0 Appendix A.1.1",
    signingAlgs: JOSE_ALGS, defaultSigningAlgs: ["ES256"],
    bindingMethods: ["jwk", "did:jwk", "did:key"], defaultBinding: "jwk",
    proofTypes: ["jwt", "attestation"],
    holderBinding: "a Verifiable Presentation JWT", selective: false,
    typeMember: "credential_definition.type"
  },
  "jwt_vc_json-ld": {
    name: "W3C VC secured as a JWT (JSON-LD)",
    spec: "OpenID4VCI 1.0 Appendix A.1.2",
    signingAlgs: JOSE_ALGS, defaultSigningAlgs: ["ES256"],
    bindingMethods: ["jwk", "did:jwk", "did:key"], defaultBinding: "jwk",
    proofTypes: ["jwt", "attestation"],
    holderBinding: "a Verifiable Presentation JWT", selective: false,
    typeMember: "credential_definition.type"
  },
  "ldp_vc": {
    name: "W3C VC secured with a Data Integrity proof",
    spec: "OpenID4VCI 1.0 Appendix A.1.3",
    signingAlgs: Object.keys(LDP_SUITES),
    defaultSigningAlgs: ["eddsa-rdfc-2022", "ecdsa-rdfc-2019"],
    bindingMethods: ["did:jwk", "did:key"], defaultBinding: "did:jwk",
    proofTypes: ["jwt", "di_vp", "attestation"],
    holderBinding: "a Verifiable Presentation with the holder's Data " +
      "Integrity proof", selective: "by cryptosuite",
    typeMember: "credential_definition.type"
  },
  // W3C VC-JOSE-COSE (#477). OpenID4VCI 1.0 and OpenID4VP 1.0 define no
  // format identifier for these; the media types' own names are used.
  "vc+jwt": {
    name: "W3C VC 2.0 secured as a JWS (VC-JOSE-COSE)",
    spec: "W3C VC-JOSE-COSE section 3.1",
    signingAlgs: JOSE_ALGS, defaultSigningAlgs: ["ES256"],
    bindingMethods: ["jwk", "did:jwk", "did:key"], defaultBinding: "jwk",
    proofTypes: ["jwt"],
    holderBinding: "an EnvelopedVerifiableCredential inside a vp+jwt the " +
      "holder signs", selective: false, typeMember: "type"
  },
  "vc+sd-jwt": {
    name: "W3C VC 2.0 secured as an SD-JWT (VC-JOSE-COSE)",
    spec: "W3C VC-JOSE-COSE section 3.2",
    signingAlgs: JOSE_ALGS, defaultSigningAlgs: ["ES256"],
    bindingMethods: ["jwk"], defaultBinding: "jwk", proofTypes: ["jwt"],
    holderBinding: "Key Binding JWT", selective: true, typeMember: "type"
  },
  "vc+cose": {
    name: "W3C VC 2.0 secured as a COSE_Sign1 (VC-JOSE-COSE)",
    spec: "W3C VC-JOSE-COSE section 3.3",
    signingAlgs: COSE_ALGS, defaultSigningAlgs: [-7],
    bindingMethods: ["jwk", "did:jwk", "did:key"], defaultBinding: "jwk",
    proofTypes: ["jwt"],
    holderBinding: "an EnvelopedVerifiableCredential inside a vp+jwt the " +
      "holder signs", selective: false, typeMember: "type"
  },
  // JSON Proof Token and SD-CWT (#478), both DRAFTS. Neither OpenID4VCI 1.0
  // nor OpenID4VP 1.0 names a format identifier for them; the media types'
  // names are used.
  "jpt": {
    name: "JSON Proof Token (draft-ietf-jose-json-proof-token-15, DRAFT)",
    spec: "draft-ietf-jose-json-web-proof-15, -json-proof-algorithms-15",
    signingAlgs: ["SU-ES256", "SU-ES384", "SU-ES512", "MAC-H256",
                  "MAC-H384", "MAC-H512", "MAC-H256K", "BBS"],
    defaultSigningAlgs: ["SU-ES256"],
    bindingMethods: ["jwk"], defaultBinding: "jwk", proofTypes: ["jwt"],
    holderBinding: "the holder's signature by the Issuer Header's hpk " +
      "(SU, MAC), or the BBS presentation proof itself",
    selective: true, typeMember: null
  },
  "sd-cwt": {
    name: "SD-CWT (draft-ietf-spice-sd-cwt-09, DRAFT)",
    spec: "draft-ietf-spice-sd-cwt-09",
    // Section 6.1: a fully-specified algorithm (RFC 9864).
    signingAlgs: [-9, -51, -52, -19, -53, -47], defaultSigningAlgs: [-9],
    bindingMethods: ["cose_key"], defaultBinding: "cose_key",
    proofTypes: ["cwt"],
    holderBinding: "a Key Binding Token by the cnf key", selective: true,
    typeMember: null
  },
  // AnonCreds 1.0 (#479): CL signatures. Neither OpenID4VCI 1.0 nor
  // OpenID4VP 1.0 defines it; the wallet holds it as a bundle with its
  // schema and credential definition (anoncreds_wallet.js).
  "anoncreds": {
    name: "AnonCreds 1.0 (CL signatures)",
    spec: "AnonCreds Specification v1.0 (Hyperledger)",
    signingAlgs: ["CL"], defaultSigningAlgs: ["CL"],
    bindingMethods: ["link_secret"], defaultBinding: "link_secret",
    proofTypes: [],
    holderBinding: "a zero-knowledge proof under the holder's link secret",
    selective: true, typeMember: null
  },
  "mso_mdoc": {
    name: "ISO/IEC 18013-5 mdoc", spec: "OpenID4VCI 1.0 Appendix A.2",
    signingAlgs: COSE_ALGS, defaultSigningAlgs: [-7],
    bindingMethods: ["cose_key"], defaultBinding: "cose_key",
    proofTypes: ["jwt", "attestation"],
    holderBinding: "the mdoc's DeviceAuth signature", selective: true,
    typeMember: "doctype"
  }
};

// The key proof a wallet signs a Credential Request with: the JOSE algs it
// can generate a holder key for, best first. "EdDSA" (RFC 8037) and the
// fully-specified "Ed25519" (RFC 9864) are the same key and the same
// signature bytes under two names; which one a key signs as is whichever the
// other side accepts (jwsFor()).
//
// THE ML-DSA THREE COME LAST, and that order is the whole of the default:
// holderKeyAlgFor() takes the first of these the issuer lists, so an issuer
// that offers ES256 beside ML-DSA-65 still gets a P-256 key unless the person
// CHOOSES the post-quantum one on issuance step 2 (vc_holder_key_alg). A
// classical default keeps every existing issuer, verifier and test working as
// it did; the choice is there for the person who wants the credential bound
// to an ML-DSA key from the key proof through the Key Binding JWT. They are
// RFC 9964's AKP keys, the only post-quantum `alg` values JOSE registers —
// the same three dpop.js may bind, for the same reason.
var HOLDER_KEY_ALGS = ["ES256", "EdDSA", "Ed25519", "ES384", "ES256K",
                       "ES512", "PS256", "RS256",
                       "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

// The crypto_provider key spec behind each of them. crypto_keys.js takes a
// pqc.js name as a spec, so the ML-DSA ones are their own names.
var HOLDER_KEY_SPECS = {
  "ES256": "ec-p256", "ES384": "ec-p384", "ES512": "ec-p521",
  "ES256K": "ec-secp256k1", "EdDSA": "ed25519", "Ed25519": "ed25519",
  "PS256": "rsa-2048", "RS256": "rsa-2048",
  "ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65",
  "ML-DSA-87": "ML-DSA-87"
};

// The AKP `alg` values a holder key may carry (RFC 9964 section 3). An AKP
// key names its own algorithm — `pub` is opaque bytes, so it has to — which
// is why jwsFor() reads `alg` off the key rather than off a curve.
var HOLDER_AKP_ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

// The holder keys each format can USE once issued. An mdoc's holder key is
// its MSO device key, and this wallet's DeviceAuth signature (mdoc.js) is
// ES256 only, so an mdoc gets a P-256 key whatever the issuer would accept.
//
// An ldp_vc's holder proves possession with a Data Integrity or Linked Data
// proof on the presentation (LDP_HOLDER_SUITES), and this wallet implements
// no ML-DSA cryptosuite, so an ML-DSA holder key is not made for one: the
// credential would be issued and could never be presented.
var FORMAT_HOLDER_ALGS = {
  "mso_mdoc": ["ES256"],
  "ldp_vc": HOLDER_KEY_ALGS.filter(function (alg) {
    return HOLDER_AKP_ALGS.indexOf(alg) === -1;
  })
};

// The JWS a holder JWK signs with: jws.js's algorithm id and the `alg` the
// header names. The curve decides, except that an Ed25519 key is named
// "EdDSA" or "Ed25519" by whichever the other side accepts, and an RSA key
// signs the first RS/PS algorithm it accepts. `accepted` is that side's list,
// or nothing for no constraint.
function jwsFor(jwk, accepted) {
  log.debug("Entering jwsFor().");
  var k = jwk || {};
  var ok = [].concat(accepted || []).map(String);
  var takes = function (alg) {
    log.debug("Entering takes(). " + alg);
    log.debug("Leaving takes().");
    return !ok.length || ok.indexOf(alg) !== -1;
  };
  var out;
  if (k.kty === "EC") {
    var ec = { "P-256": "ES256", "P-384": "ES384", "P-521": "ES512",
               "secp256k1": "ES256K" }[k.crv];
    out = ec ? { algId: ec, headerAlg: ec } : null;
  } else if (k.kty === "OKP" && k.crv === "Ed25519") {
    // RFC 8037's "EdDSA" unless the other side takes only RFC 9864's
    // fully-specified "Ed25519" (jws.js signs both, since M7 of #468).
    out = !takes("EdDSA") && takes("Ed25519") ?
      { algId: "Ed25519", headerAlg: "Ed25519" } :
      { algId: "EdDSA-Ed25519", headerAlg: "EdDSA" };
  } else if (k.kty === "RSA") {
    var rsa = ["PS256", "RS256", "PS384", "RS384", "PS512", "RS512"]
      .filter(takes)[0] || "RS256";
    out = { algId: rsa, headerAlg: rsa };
  } else if (k.kty === "AKP" && HOLDER_AKP_ALGS.indexOf(k.alg) !== -1) {
    // One key, one algorithm: an ML-DSA-65 key signs ML-DSA-65 and nothing
    // else, so there is nothing to choose and `accepted` only decides
    // whether the other side will take it.
    out = { algId: k.alg, headerAlg: k.alg };
  } else {
    out = null;
  }
  if (out) {
    out.accepted = takes(out.headerAlg);
  }
  log.debug("Leaving jwsFor(). " + (out ? out.headerAlg : "none"));
  return out;
}

function format(id) {
  log.debug("Entering format(). " + id);
  var row = FORMATS[id] || null;
  log.debug("Leaving format().");
  return row;
}

function formatIds() {
  log.debug("Entering formatIds().");
  log.debug("Leaving formatIds().");
  return Object.keys(FORMATS);
}

// Whether `value` is a credential signing algorithm the format defines.
function isSigningAlgFor(formatId, value) {
  log.debug("Entering isSigningAlgFor(). " + formatId);
  var row = FORMATS[formatId];
  var ok = !!row && row.signingAlgs.some(function (a) {
    return String(a) === String(value);
  });
  log.debug("Leaving isSigningAlgFor(). " + ok);
  return ok;
}

// The placeholder values issuance step 1 shows for a format before an
// issuer's metadata has been read, as field strings.
function metadataDefaults(formatId) {
  log.debug("Entering metadataDefaults(). " + formatId);
  var row = FORMATS[formatId];
  if (!row) {
    log.debug("Leaving metadataDefaults(). Unknown format.");
    return null;
  }
  log.debug("Leaving metadataDefaults().");
  return {
    credential_signing_alg_values_supported:
      row.defaultSigningAlgs.join(", "),
    cryptographic_binding_methods_supported: row.defaultBinding,
    proof_signing_alg_values_supported: "ES256",
    proof_types_supported: row.proofTypes.join(", ")
  };
}

// The ldp_vc proof type or cryptosuite a proof object is: its cryptosuite
// when it is a DataIntegrityProof, its type otherwise.
function ldpSuiteOf(proof) {
  log.debug("Entering ldpSuiteOf().");
  var p = proof || {};
  var id = p.type === "DataIntegrityProof" ? String(p.cryptosuite || "") :
      String(p.type || "");
  log.debug("Leaving ldpSuiteOf(). " + id);
  return id;
}

// Whether a JSON object carries a proof this table recognises: what makes
// it an ldp_vc rather than any JSON at all.
function isLdpSecured(doc) {
  log.debug("Entering isLdpSecured().");
  var proofs = [].concat((doc && doc.proof) || []);
  var ok = proofs.some(function (p) {
    return !!LDP_SUITES[ldpSuiteOf(p)];
  });
  log.debug("Leaving isLdpSecured(). " + ok);
  return ok;
}

function isSelectiveLdpSuite(id) {
  log.debug("Entering isSelectiveLdpSuite(). " + id);
  var row = LDP_SUITES[id];
  log.debug("Leaving isSelectiveLdpSuite().");
  return !!(row && row.selective);
}

function curveOf(jwk) {
  log.debug("Entering curveOf().");
  var k = jwk || {};
  log.debug("Leaving curveOf().");
  // An AKP key has no curve; its `alg` is what names the kind of key, and
  // the message holderSuiteFor() builds from this says "a ML-DSA-65 holder
  // key" rather than an empty name.
  return k.kty === "RSA" ? "RSA" : k.kty === "AKP" ? String(k.alg || "AKP") :
      String(k.crv || "");
}

// The suite a holder signs a VP with, given its key and what the Verifier
// said it accepts — the ldp_vc entry of vp_formats_supported, or a DCQL
// credential query's meta, either of which may carry `cryptosuite_values`
// and `proof_type_values`. With no constraint, the key's best suite.
// Answers { suite, candidates, reason } with suite "" when none fits.
function holderSuiteFor(jwk, accepts) {
  log.debug("Entering holderSuiteFor().");
  var curve = curveOf(jwk);
  var candidates = LDP_HOLDER_SUITES[curve] || [];
  var a = accepts || {};
  var suites = a.cryptosuite_values ? [].concat(a.cryptosuite_values) : null;
  var types = a.proof_type_values ? [].concat(a.proof_type_values) : null;
  var allowed = candidates.filter(function (id) {
    var row = LDP_SUITES[id];
    var proofType = row.kind === "di" ? "DataIntegrityProof" : id;
    if (types && types.indexOf(proofType) === -1) return false;
    if (row.kind === "di" && suites && suites.indexOf(id) === -1) {
      return false;
    }
    return true;
  });
  var out = { suite: allowed[0] || "", candidates: allowed };
  if (!out.suite) {
    out.reason = candidates.length ?
      "the Verifier accepts " + JSON.stringify({ cryptosuite_values: suites,
        proof_type_values: types }) + " and a " + curve + " holder key " +
      "signs only " + candidates.join(", ") + "." :
      "no Data Integrity or Linked Data proof signs with a " +
      (curve || "key of this type") + ".";
  }
  log.debug("Leaving holderSuiteFor(). " + (out.suite || "none"));
  return out;
}

// The holder key algorithm a wallet should generate for an issuer that
// accepts `issuerAlgs` on its key proof (proof_signing_alg_values_supported).
// With no list, ES256, which every issuer here and most in the wild accept.
// `issuerAlgs` may be an array or the comma-separated text of step 1's
// field; `formatId` narrows it to what the format can use afterwards.
//
// `preferred` is the person's own choice from issuance step 2's menu, and it
// wins whenever the FORMAT can use it — even over an issuer that did not list
// it, because picking something the issuer will refuse and watching it refuse
// is a thing a debugger has to allow (the page says the issuer did not list
// it, beside the choice). What it cannot override is the format: an mdoc's
// device key is ES256 here whatever is asked for, since nothing else could
// sign its DeviceAuth afterwards.
function holderKeyAlgFor(issuerAlgs, formatId, preferred) {
  log.debug("Entering holderKeyAlgFor(). " + (formatId || "") +
            (preferred ? ", preferred " + preferred : ""));
  var offered = (typeof issuerAlgs === "string" ?
      issuerAlgs.split(",") : [].concat(issuerAlgs || []))
    .map(function (a) {
      return String(a).trim();
    }).filter(Boolean);
  var usable = FORMAT_HOLDER_ALGS[formatId] || HOLDER_KEY_ALGS;
  if (preferred && usable.indexOf(preferred) !== -1) {
    log.debug("Leaving holderKeyAlgFor(). The person's choice.");
    return preferred;
  }
  if (!offered.length) {
    log.debug("Leaving holderKeyAlgFor(). Default.");
    return usable[0];
  }
  var alg = usable.filter(function (x) {
    return offered.indexOf(x) !== -1;
  })[0] || "";
  log.debug("Leaving holderKeyAlgFor(). " + (alg || "none"));
  return alg;
}

// The public half of a private JWK: its identifying members only, which is
// what a cnf claim or a proof header carries.
function publicJwkOf(jwk) {
  log.debug("Entering publicJwkOf().");
  var k = jwk || {};
  // AKP's `alg` is a member of the KEY, not metadata about it (RFC 9964
  // section 3 makes it REQUIRED, and section 4 puts it in the thumbprint), so
  // dropping it as the other key types' `alg` is dropped would leave a cnf
  // nobody could verify with.
  var members = { EC: ["kty", "crv", "x", "y"], OKP: ["kty", "crv", "x"],
                  RSA: ["kty", "n", "e"], AKP: ["kty", "alg", "pub"] }[k.kty];
  if (!members) {
    log.debug("Leaving publicJwkOf(). Unknown kty.");
    return null;
  }
  var out = {};
  members.forEach(function (m) {
    if (k[m] !== undefined) out[m] = k[m];
  });
  log.debug("Leaving publicJwkOf().");
  return out;
}

// Whether a holder key already held can prove possession to an issuer that
// accepts `issuerAlgs`, for a credential in `formatId`.
function holderKeyFits(jwk, issuerAlgs, formatId) {
  log.debug("Entering holderKeyFits().");
  var offered = (typeof issuerAlgs === "string" ?
      issuerAlgs.split(",") : [].concat(issuerAlgs || []))
    .map(function (a) {
      return String(a).trim();
    }).filter(Boolean);
  var usable = FORMAT_HOLDER_ALGS[formatId] || HOLDER_KEY_ALGS;
  var j = jwsFor(jwk, offered);
  var fits = !!j && j.accepted && usable.indexOf(j.headerAlg) !== -1;
  log.debug("Leaving holderKeyFits(). " + fits);
  return fits;
}

// vp_formats_supported, as a Verifier states it (OpenID4VP 1.0 section
// 11.1 and Appendix B): everything this debugger can verify, per format.
// The built-in credential configurations issuance step 1 offers beside the
// issuer's own (the "Credential to request" chooser). One per format an
// OpenID4VCI Credential Request can name, each a VALID combination: the
// type member that format's profile requires, a binding method, signing
// algorithms and key proof types the row above defines. OpenID4VCI 1.0
// section 8.2 says a request names one of the issuer's advertised
// configurations, so a built-in one is an EXAMPLE to edit, not something an
// issuer is expected to accept under this id.
//
// AnonCreds is the one format left out: a CL credential is issued against a
// blinded link secret, which an OpenID4VCI Credential Request has no member
// for, so no valid configuration of it exists (docs/v0.9.5/anoncreds.md).
var BUILT_IN_PREFIX = "builtin:";
var W3C_V1_CONTEXT = "https://www.w3.org/2018/credentials/v1";
var W3C_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2";
var BUILT_IN_EXTRAS = {
  "dc+sd-jwt": { vct: "urn:idptools:sd-jwt-vc:identity" },
  // OpenID4VCI 1.0 Appendix A.1.1: type is REQUIRED, @context is not used.
  "jwt_vc_json": { credential_definition: {
    type: ["VerifiableCredential", "IdentityCredential"] } },
  // Appendices A.1.2 and A.1.3: @context and type are both REQUIRED.
  "jwt_vc_json-ld": { credential_definition: {
    "@context": [W3C_V1_CONTEXT],
    type: ["VerifiableCredential", "IdentityCredential"] } },
  "ldp_vc": { credential_definition: {
    "@context": [W3C_V2_CONTEXT],
    type: ["VerifiableCredential", "IdentityCredential"] } },
  // VC-JOSE-COSE, JPT and SD-CWT have no OpenID4VCI format profile, so no
  // configuration member identifies the credential type: none is invented.
  "vc+jwt": {},
  "vc+sd-jwt": {},
  "vc+cose": {},
  "jpt": {},
  "sd-cwt": {},
  // Appendix A.2: doctype is REQUIRED. ISO/IEC 18013-5's mobile driving
  // licence.
  "mso_mdoc": { doctype: "org.iso.18013.5.1.mDL" }
};

// The format ids that have a built-in configuration, in table order.
function builtInFormatIds() {
  log.debug("Entering builtInFormatIds().");
  log.debug("Leaving builtInFormatIds().");
  return Object.keys(FORMATS).filter(function (id) {
    return Object.prototype.hasOwnProperty.call(BUILT_IN_EXTRAS, id);
  });
}

// The built-in credential configuration for a format, as the members of a
// credential_configurations_supported entry (arrays, not field strings), or
// null for a format with none.
function builtInConfiguration(formatId) {
  log.debug("Entering builtInConfiguration(). " + formatId);
  var row = FORMATS[formatId];
  var extras = BUILT_IN_EXTRAS[formatId];
  if (!row || !extras) {
    log.debug("Leaving builtInConfiguration(). None.");
    return null;
  }
  var cfg = {
    id: BUILT_IN_PREFIX + formatId,
    format: formatId,
    scope: "",
    cryptographic_binding_methods_supported: [row.defaultBinding],
    credential_signing_alg_values_supported: row.defaultSigningAlgs.slice(),
    proof_types_supported: row.proofTypes.slice(),
    proof_signing_alg_values_supported: ["ES256"]
  };
  Object.keys(extras).forEach(function (k) {
    cfg[k] = JSON.parse(JSON.stringify(extras[k]));
  });
  log.debug("Leaving builtInConfiguration().");
  return cfg;
}

// The format a built-in configuration id names, or "" for any other id.
function builtInFormatOf(configId) {
  log.debug("Entering builtInFormatOf().");
  var id = String(configId || "");
  var f = id.indexOf(BUILT_IN_PREFIX) === 0 ?
      id.slice(BUILT_IN_PREFIX.length) : "";
  log.debug("Leaving builtInFormatOf().");
  return builtInConfiguration(f) ? f : "";
}

function vpFormatsSupported() {
  log.debug("Entering vpFormatsSupported().");
  var ldpDi = Object.keys(LDP_SUITES).filter(function (id) {
    return LDP_SUITES[id].kind === "di";
  });
  var ldpTypes = ["DataIntegrityProof"].concat(Object.keys(LDP_SUITES)
    .filter(function (id) {
      return LDP_SUITES[id].kind === "ld";
    }));
  var jose = JOSE_ALGS.slice();
  log.debug("Leaving vpFormatsSupported().");
  return {
    "dc+sd-jwt": { "sd-jwt_alg_values": jose, "kb-jwt_alg_values": jose },
    "jwt_vc_json": { alg_values: jose },
    "vc+jwt": { alg_values: jose },
    "vc+sd-jwt": { "sd-jwt_alg_values": jose, "kb-jwt_alg_values": jose },
    "vc+cose": { alg_values: COSE_ALGS.slice() },
    "jpt": { alg_values: ["SU-ES256", "SU-ES384", "SU-ES512", "MAC-H256",
                          "MAC-H384", "MAC-H512", "MAC-H256K", "BBS"] },
    "sd-cwt": { alg_values: [-9, -51, -52, -19, -53, -47] },
    "ldp_vc": { proof_type_values: ldpTypes, cryptosuite_values: ldpDi },
    "mso_mdoc": { issuerauth_alg_values: COSE_ALGS.slice(),
                  deviceauth_alg_values: COSE_ALGS.slice() }
  };
}

module.exports = {
  FORMATS: FORMATS,
  JOSE_ALGS: JOSE_ALGS,
  COSE_ALGS: COSE_ALGS,
  COSE_ALG_NAMES: COSE_ALG_NAMES,
  LDP_SUITES: LDP_SUITES,
  LDP_HOLDER_SUITES: LDP_HOLDER_SUITES,
  HOLDER_KEY_ALGS: HOLDER_KEY_ALGS,
  HOLDER_KEY_SPECS: HOLDER_KEY_SPECS,
  HOLDER_AKP_ALGS: HOLDER_AKP_ALGS,
  FORMAT_HOLDER_ALGS: FORMAT_HOLDER_ALGS,
  jwsFor: jwsFor,
  publicJwkOf: publicJwkOf,
  holderKeyFits: holderKeyFits,
  format: format,
  formatIds: formatIds,
  isSigningAlgFor: isSigningAlgFor,
  metadataDefaults: metadataDefaults,
  BUILT_IN_PREFIX: BUILT_IN_PREFIX,
  builtInFormatIds: builtInFormatIds,
  builtInConfiguration: builtInConfiguration,
  builtInFormatOf: builtInFormatOf,
  ldpSuiteOf: ldpSuiteOf,
  isLdpSecured: isLdpSecured,
  isSelectiveLdpSuite: isSelectiveLdpSuite,
  holderSuiteFor: holderSuiteFor,
  holderKeyAlgFor: holderKeyAlgFor,
  vpFormatsSupported: vpFormatsSupported
};
