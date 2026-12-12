// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: oauth2_delegation_view_engine.js
//
// ---------------------------------------------------------------------------
// THE DELEGATION WALK-THROUGH'S PURE HALF (#672), in node with no browser and
// no network:
//
//   * client/src/claim_view.js: a JWT's payload decoded, the actor chain read
//     outermost first, and the table every decoded view draws, with ONE
//     data-claim hook per claim path (the recorder's selectors), every value
//     escaped
//   * client/src/token_exchange_hops.js: the next hop's subject token, the
//     exchange_semantics menu, and the client_credentials request a tier
//     makes for its own actor token, in both the browser and the api shape
//   * client/src/gnap_client.js's delegation templates, in the shapes iya-sts
//     reads: user.assertions (impersonation), existing_access_token (RFC 9767
//     section 4 derivation), and introspection naming resource_server.key
//   * the source: the api forwards exchange_semantics, the model declares it,
//     and the two pages carry the controls the walk-through names
//
// The pages themselves are tests/oauth2_delegation_pages.js.
//
// NOTE ON OPTIONS: run-report.js spawns every job as
// `node <script>.js --url <BASE_URL>`. This job parses no arguments, so node
// ignores that pair. Do not add commander here without declaring `--url`.
// ---------------------------------------------------------------------------
const assert = require("assert");
const fs = require("fs");
const path = require("path");

var bunyan = require("bunyan");
var log = bunyan.createLogger({
  name: "oauth2_delegation_view_engine",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).LOG_LEVEL || "info";
    } catch (e) {
      return "info";
    }
  })()
});
log.info("Log initialized. logLevel=" + log.level());

// In a checkout the sources are beside tests/. In the tests image they are
// the complete copy tests/Dockerfile stages at /usr/src/source-tree. The
// first candidate holding client/package.json wins.
function repoRoot() {
  log.debug("Entering repoRoot().");
  var candidates = [path.resolve(__dirname, ".."),
                    path.resolve(__dirname, "..", "source-tree")];
  var i;
  for (i = 0; i < candidates.length; i++) {
    if (fs.existsSync(path.join(candidates[i], "client", "package.json"))) {
      log.debug("Leaving repoRoot(). " + candidates[i]);
      return candidates[i];
    }
  }
  log.debug("Leaving repoRoot(). None found.");
  return candidates[0];
}

const REPO = repoRoot();
const SRC = path.join(REPO, "client", "src");
const PUBLIC = path.join(REPO, "client", "public");
const paths = require("./module_paths.js");

function load(name) {
  log.debug("Entering load(). " + name);
  var loaded = paths.requireSharedModule([path.join(SRC, name)],
    "client/src/" + name);
  log.debug("Leaving load().");
  return loaded;
}

const claimView = load("claim_view.js");
const hops = load("token_exchange_hops.js");
const gnap = load("gnap_client.js");

const ISS = "https://sts.example.com";

function b64u(text) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(text, "utf8").toString("base64url");
}

function jwt(payload) {
  log.debug("Entering jwt().");
  log.debug("Leaving jwt().");
  return b64u(JSON.stringify({ alg: "ES256", typ: "at+jwt" })) + "." +
    b64u(JSON.stringify(payload)) + ".c2ln";
}

// The token esb1 holds after the delegation chain: the most recent actor
// outermost, as iya-sts nests it.
function chainPayload() {
  log.debug("Entering chainPayload().");
  log.debug("Leaving chainPayload().");
  return {
    iss: ISS, sub: "bob", aud: "https://sp1.example.com",
    client_id: "esb1", scope: "app1-scope", exp: 1800000000,
    grant_id: "g-1",
    act: { sub: "urn:sts:client:esb1", iss: ISS,
           act: { sub: "urn:sts:client:apigw1", iss: ISS,
                  act: { sub: "urn:sts:client:webapp1", iss: ISS } } },
    may_act: { sub: "urn:sts:client:esb1" },
    cnf: { jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" },
    access: [{ type: "sp1-api", actions: ["read"] },
             { type: "app1-scope", actions: ["read"],
               locations: ["https://sp1.example.com"] }]
  };
}

// Every data-claim attribute value in the markup, in order.
function hooksIn(html) {
  log.debug("Entering hooksIn().");
  var out = [];
  var re = /\sdata-claim="([^"]*)"/g;
  var m;
  while ((m = re.exec(html)) !== null) {
    out.push(m[1]);
  }
  log.debug("Leaving hooksIn(). " + out.length);
  return out;
}

function claimViewDecodes() {
  log.debug("Entering claimViewDecodes().");
  var payload = chainPayload();
  assert.deepStrictEqual(claimView.decodePayload(jwt(payload)), payload,
    "decodePayload() does not give back the payload it was handed.");
  var accented = { sub: "Zoë Ñúñez" };
  assert.deepStrictEqual(claimView.decodePayload(jwt(accented)), accented,
    "a non-ASCII claim value must decode as UTF-8, not as bytes.");
  assert.strictEqual(claimView.decodePayload("opaque-token"), null,
    "an opaque token has no claims.");
  assert.strictEqual(claimView.decodePayload("a.b.c.d.e"), null,
    "a JWE is not readable here and must not be guessed at.");
  assert.strictEqual(claimView.decodePayload("e30." + b64u("[1]") + ".x"),
    null, "a payload that is not an object has no claim rows.");
  log.info("[claim_view] decodes a JWT's payload and refuses the rest.");
  log.debug("Leaving claimViewDecodes().");
}

function actChainReadsOutermostFirst() {
  log.debug("Entering actChainReadsOutermostFirst().");
  var chain = claimView.actChain(chainPayload());
  assert.deepStrictEqual(chain.map(function (e) {
    return [e.depth, e.path, e.sub];
  }), [[1, "act", "urn:sts:client:esb1"],
       [2, "act.act", "urn:sts:client:apigw1"],
       [3, "act.act.act", "urn:sts:client:webapp1"]],
    "RFC 8693 section 4.1 nests the most recent actor outermost: act is " +
    "who acts now, act.act who acted before it.");
  assert.deepStrictEqual(claimView.actChain({ sub: "bob" }), [],
    "a token with no act has no chain.");
  var summary = claimView.actSummary(chainPayload());
  assert.ok(summary.indexOf("bob") !== -1 &&
    summary.indexOf("urn:sts:client:webapp1, then urn:sts:client:apigw1, " +
                    "then urn:sts:client:esb1") !== -1,
    "the summary reads the chain in the order it happened: " + summary);
  log.info("[claim_view] the actor chain reads outermost first.");
  log.debug("Leaving actChainReadsOutermostFirst().");
}

function everyClaimHasOneHook() {
  log.debug("Entering everyClaimHasOneHook().");
  var payload = chainPayload();
  var html = claimView.renderClaimsTable(payload, { id: "t" });
  var hooks = hooksIn(html);
  assert.deepStrictEqual(hooks, claimView.claimPaths(payload),
    "the markup's data-claim hooks are not the payload's claim paths.");
  var seen = {};
  hooks.forEach(function (hook) {
    assert.ok(!seen[hook], "data-claim=\"" + hook + "\" appears twice, so " +
      "a selector for it names two elements.");
    seen[hook] = true;
  });
  // The hooks the delegation walk-through points at.
  ["iss", "sub", "aud", "client_id", "scope", "grant_id", "act", "act.sub",
   "act.iss", "act.act", "act.act.sub", "act.act.act", "act.act.act.sub",
   "may_act", "may_act.sub", "cnf", "cnf.jkt", "access", "access.0",
   "access.0.type", "access.1.locations.0"].forEach(function (hook) {
    assert.ok(seen[hook], "no element carries data-claim=\"" + hook +
      "\", which the recorder highlights.");
    assert.ok(html.indexOf('data-claim-value="' + hook + '"') !== -1,
      "the value of " + hook + " carries no data-claim-value hook.");
  });
  assert.ok(html.indexOf('data-act-depth="3"') !== -1,
    "the third actor is not drawn as a level of the tree.");
  assert.ok(html.indexOf("Current actor") !== -1 &&
    html.indexOf("First actor") !== -1,
    "the tree's levels are not labelled.");
  assert.ok(html.indexOf('id="t"') !== -1, "opts.id is not on the table.");
  assert.ok(html.indexOf("description-col") === -1,
    "without describe() there is no description column.");
  var described = claimView.renderClaimsTable({ sub: "x" }, {
    describe: function (name) {
      return name === "sub" ? { text: "Subject", url: "https://x/" } : null;
    } });
  assert.ok(described.indexOf(">Subject <a href=\"https://x/\"") !== -1,
    "describe() is not drawn in the description column.");
  log.info("[claim_view] " + hooks.length + " claims, one hook each.");
  log.debug("Leaving everyClaimHasOneHook().");
}

function claimViewEscapes() {
  log.debug("Entering claimViewEscapes().");
  var hostile = {};
  hostile["<img src=x onerror=alert(1)>"] = "\"><script>alert(2)</script>";
  hostile.act = { sub: "<b>x</b>" };
  var html = claimView.renderClaimsTable(hostile, {});
  assert.ok(html.indexOf("<img") === -1 && html.indexOf("<script") === -1 &&
    html.indexOf("<b>x") === -1,
    "a claim name or value reached the markup unescaped: " + html);
  assert.ok(claimView.renderClaimsTable(null, {})
    .indexOf("claim-view-empty") !== -1,
    "a token with no claims says so.");
  log.info("[claim_view] every name and value is escaped.");
  log.debug("Leaving claimViewEscapes().");
}

function nextHopUsesTheIssuedToken() {
  log.debug("Entering nextHopUsesTheIssuedToken().");
  var next = hops.nextHopSubject({ access_token: "AT2",
    issued_token_type: "urn:ietf:params:oauth:token-type:jwt" });
  assert.deepStrictEqual([next.subject_token, next.subject_token_type,
                          next.note],
    ["AT2", "urn:ietf:params:oauth:token-type:jwt", ""],
    "the issued token and its issued_token_type are the next subject.");
  next = hops.nextHopSubject({ access_token: "AT2" });
  assert.strictEqual(next.subject_token_type, hops.ACCESS_TOKEN_TYPE,
    "no issued_token_type reads as an access token.");
  next = hops.nextHopSubject({ access_token: "AT2",
    issued_token_type: "urn:example:other" });
  assert.ok(next.note && next.subject_token_type === hops.ACCESS_TOKEN_TYPE,
    "a type the menu does not offer is reported, not dropped silently.");
  assert.ok(hops.nextHopSubject(null).error,
    "with nothing issued there is no next hop.");
  assert.strictEqual(hops.exchangeSemantics(""), null);
  assert.strictEqual(hops.exchangeSemantics("delegation"), "delegation");
  assert.strictEqual(hops.exchangeSemantics("impersonation"),
    "impersonation");
  assert.throws(function () {
    hops.exchangeSemantics("both");
  }, /delegation, impersonation or blank/);
  log.info("[token_exchange_hops] the next hop's subject and the " +
           "exchange_semantics menu.");
  log.debug("Leaving nextHopUsesTheIssuedToken().");
}

function actorTokenRequestShapes() {
  log.debug("Entering actorTokenRequestShapes().");
  var base = { token_endpoint: "https://sts/oauth2/token",
               client_id: "apigw1", client_secret: "s3cret",
               scope: "app1-scope", sslValidate: "true" };
  var basic = hops.actorTokenRequest(Object.assign({}, base,
    { auth_style: false }));
  assert.strictEqual(basic.browser.body,
    "grant_type=client_credentials&scope=app1-scope",
    "client_secret_basic puts nothing about the client in the body.");
  assert.strictEqual(basic.browser.headers.Authorization,
    "Basic " + Buffer.from("apigw1:s3cret").toString("base64"));
  assert.deepStrictEqual(basic.api, {
    token_endpoint: "https://sts/oauth2/token",
    grant_type: "client_credentials", scope: "app1-scope",
    client_id: "apigw1", client_secret: "s3cret", auth_style: false,
    sslValidate: "true", http_trace: true },
    "the api shape is what POST /tokenexchange forwards.");
  var post = hops.actorTokenRequest(Object.assign({}, base,
    { auth_style: true }));
  assert.strictEqual(post.browser.body, "grant_type=client_credentials&" +
    "scope=app1-scope&client_id=apigw1&client_secret=s3cret");
  assert.strictEqual(post.browser.headers.Authorization, undefined);
  var pub = hops.actorTokenRequest({ token_endpoint: "https://sts/t",
    client_id: "webapp1" });
  assert.strictEqual(pub.browser.body,
    "grant_type=client_credentials&client_id=webapp1");
  assert.throws(function () {
    hops.actorTokenRequest({ client_id: "x" });
  }, /token endpoint/);
  assert.throws(function () {
    hops.actorTokenRequest({ token_endpoint: "https://sts/t" });
  }, /Client ID/);
  assert.deepStrictEqual(hops.actorTokenFrom({ access_token: "A" }),
    { actor_token: "A", actor_token_type: hops.ACCESS_TOKEN_TYPE });
  assert.ok(/invalid_client: bad/.test(hops.actorTokenFrom({
    error: "invalid_client", error_description: "bad" }).error));
  log.info("[token_exchange_hops] the actor token's client_credentials " +
           "request, three ways to authenticate.");
  log.debug("Leaving actorTokenRequestShapes().");
}

async function gnapTemplates() {
  log.debug("Entering gnapTemplates().");
  var access = [{ type: "apigw1-api", actions: ["read"] }];
  var assertion = gnap.assertionRequest("  eyJ.id.token ", access);
  assert.deepStrictEqual(assertion, {
    access_token: { access: access },
    user: { assertions: [{ format: "id_token", value: "eyJ.id.token" }] } },
    "impersonation presents the ID Token as user.assertions, format " +
    "id_token, with no interaction.");
  assert.ok(!assertion.interact, "impersonation skips interaction.");
  assert.throws(function () {
    gnap.assertionRequest("", access);
  }, /no ID Token/);
  var derived = gnap.derivationRequest("T1", null);
  assert.deepStrictEqual(derived, {
    existing_access_token: "T1",
    access_token: { access: gnap.ACCESS_PLACEHOLDER } },
    "RFC 9767 section 4: existing_access_token as a string, access to " +
    "edit, and no interaction.");
  assert.throws(function () {
    gnap.derivationRequest(" ", access);
  }, /no token to derive from/);
  var first = gnap.accessGrantRequest("https://client/gnap.html", "n-1",
                                      access);
  assert.deepStrictEqual(first.interact, { start: ["redirect"],
    finish: { method: "redirect", uri: "https://client/gnap.html",
              nonce: "n-1" } });
  assert.deepStrictEqual(gnap.accessOf(first), access,
    "a template reuses the access the request box already holds.");
  assert.deepStrictEqual(gnap.accessOf({ access_token: [{ access: access }]
  }), access, "the first of several access token requests.");
  assert.strictEqual(gnap.accessOf({}), null);

  var record = await gnap.generateKey("ES256");
  var signed = gnap.withClient(derived, record, "httpsig", null, "");
  assert.deepStrictEqual(signed.client.key,
    { proof: "httpsig", jwk: record.publicJwk },
    "the template names no key; the one it is signed with is added.");
  var introspect = gnap.introspectionRequest(" T2 ", record, "httpsig");
  assert.deepStrictEqual(introspect, { access_token: "T2",
    resource_server: { key: { proof: "httpsig", jwk: record.publicJwk } } },
    "introspection names the resource server's own key, as iya-sts " +
    "reads it.");
  assert.deepStrictEqual(gnap.introspectionRequest("T2", null, "httpsig"),
    { access_token: "T2" });

  var response = { access_token: [{ value: "V1", access: access }],
                   instance_id: "i-1", continue: { uri: "x" } };
  assert.strictEqual(gnap.issuedTokenValue(response), "V1");
  assert.strictEqual(gnap.issuedTokenValue({ access_token: { value: "V2" }
  }), "V2");
  assert.strictEqual(gnap.issuedTokenValue({}), "");
  assert.deepStrictEqual(gnap.responseSummary(response), {
    access_token: response.access_token, instance_id: "i-1" },
    "the summary carries the token object and the instance, nothing else.");
  log.info("[gnap_client] impersonation, derivation, the first hop and " +
           "introspection, in iya-sts's shapes.");
  log.debug("Leaving gnapTemplates().");
}

function sourceCarriesIt() {
  log.debug("Entering sourceCarriesIt().");
  // api/server.js is in a checkout, not in the tests image's source tree
  // (tests/Dockerfile copies the client, the models and api/env only); the
  // model below is checked in both.
  var serverFile = path.join(REPO, "api", "server.js");
  if (fs.existsSync(serverFile)) {
    var server = fs.readFileSync(serverFile, "utf8");
    assert.ok(/addParam\('exchange_semantics',\s*body\.exchange_semantics\)/
      .test(server), "POST /tokenexchange does not forward " +
      "exchange_semantics.");
  } else {
    log.info("[source] api/server.js is not in this tree; the model is.");
  }
  var tsp = fs.readFileSync(path.join(REPO, "models", "api", "oauth.tsp"),
    "utf8");
  assert.ok(/exchange_semantics\?:/.test(tsp),
    "models/api/oauth.tsp does not declare exchange_semantics.");
  var openapi = JSON.parse(fs.readFileSync(path.join(REPO, "common", "model",
    "openapi.json"), "utf8"));
  var schema = openapi.components.schemas["OAuth.TokenExchangeRequest"];
  assert.ok(schema && schema.properties.exchange_semantics,
    "the model does not declare exchange_semantics.");
  var te = fs.readFileSync(path.join(PUBLIC, "oauth2_oidc_2.html"), "utf8");
  ["tokenexchange_exchange_semantics", "tokenexchange_get_actor_token",
   "tokenexchange_actor_scope", "tokenexchange_actor_status",
   "tokenexchange_use_as_subject", "tokenexchange_hop",
   "tokenexchange_hop_note"].forEach(function (id) {
    assert.ok(te.indexOf('id="' + id + '"') !== -1,
      "oauth2_oidc_2.html has no #" + id + ".");
  });
  var page = fs.readFileSync(path.join(PUBLIC, "gnap.html"), "utf8");
  ["gnap_key_name", "gnap_key_save", "gnap_key_select", "gnap_key_use",
   "gnap_key_delete", "gnap_key_current", "gnap_fill_access_grant",
   "gnap_fill_assertion", "gnap_fill_derivation", "gnap_id_token",
   "gnap_existing_token", "gnap_use_issued_token", "gnap_token_object",
   "gnap_token_claims"].forEach(function (id) {
    assert.ok(page.indexOf('id="' + id + '"') !== -1,
      "gnap.html has no #" + id + ".");
  });
  ["token_detail.html", "oauth2_oidc_2.html", "gnap.html"].forEach(
    function (name) {
      var text = fs.readFileSync(path.join(PUBLIC, name), "utf8");
      assert.ok(text.indexOf("/css/claim_view.css") !== -1,
        name + " does not load css/claim_view.css.");
    });
  log.info("[source] the api, the model and both pages carry it.");
  log.debug("Leaving sourceCarriesIt().");
}

async function main() {
  log.debug("Entering main().");
  claimViewDecodes();
  actChainReadsOutermostFirst();
  everyClaimHasOneHook();
  claimViewEscapes();
  nextHopUsesTheIssuedToken();
  actorTokenRequestShapes();
  await gnapTemplates();
  sourceCarriesIt();
  log.info("All delegation view checks passed.");
  log.debug("Leaving main().");
}

main().then(function () {
  process.exitCode = 0;
}, function (e) {
  log.error("FAILED: " + ((e && e.stack) || e));
  process.exitCode = 1;
});
