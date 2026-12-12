// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: oauth2_delegation_pages.js
//
// ---------------------------------------------------------------------------
// THE DELEGATION WALK-THROUGH'S PAGES (#672), with no authorization server:
// what a recording of a delegation chain clicks and highlights, on the three
// pages that carry it.
//
//   1. token_detail.html: a token exchange result with a three-deep act chain
//      is drawn one row per claim, each row carrying data-claim="NAME", and
//      the chain as a tree whose levels carry data-claim="act", "act.act",
//      "act.act.act" with the current actor outermost.
//   2. oauth2_oidc_2.html, the Token Exchange pane: the exchange_semantics
//      menu reaches the request preview; "Use as next subject token" moves
//      the issued token into the subject and clears what belonged to the
//      hop just made; "Get actor token" refuses, on the page and with no
//      request, when the pane has no token endpoint.
//   3. gnap.html: two named keys, switched between; the three delegation
//      templates (first hop, impersonation by user assertion, RFC 9767
//      derivation) in the shapes iya-sts reads, keeping the access rights
//      already typed; "Use issued token"; the access token's claims drawn
//      with the same hooks; introspection naming the key in use.
//
// The pure half (the shapes themselves, escaping, hook uniqueness) is
// tests/oauth2_delegation_view_engine.js. A real chain against iya-sts is
// tests/oauth2_delegation_chain.js (token exchange) and gnap_protocol.js.
// Needs the client alone, so it is never skipped.
// ---------------------------------------------------------------------------
"use strict";

const assert = require("assert");
const { Builder, By, until } = require("selenium-webdriver");
const chrome = require("selenium-webdriver/chrome");
const { Command, Option } = require("commander");
const browserFlags = require("./browser_flags.js");
const { loadUrl } = require("./page_load.js");
var appconfig = require(process.env.CONFIG_FILE);

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "oauth2_delegation_pages",
  level: appconfig.LOG_LEVEL || "info" });
log.info("Log initialized. logLevel=" + log.level());

var baseUrl = "https://localhost:3000";

const WAIT = 20000;
const ISS = "https://sts.example.com";
const ACCESS_TYPE = "urn:ietf:params:oauth:token-type:access_token";

function b64u(text) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(text, "utf8").toString("base64url");
}

function jwt(payload) {
  log.debug("Entering jwt().");
  log.debug("Leaving jwt().");
  return b64u(JSON.stringify({ alg: "ES256", typ: "at+jwt",
                               kid: "k1" })) + "." +
    b64u(JSON.stringify(payload)) + "." + b64u("not-a-signature");
}

// What sp1 receives at the end of bob -> webapp1 -> apigw1 -> esb1: the most
// recent actor outermost.
const CHAIN = {
  iss: ISS, sub: "bob", aud: "sp1", client_id: "esb1",
  scope: "app1-scope", iat: 1765500000, exp: 1765503600,
  act: { sub: "esb1", iss: ISS,
         act: { sub: "apigw1", iss: ISS,
                act: { sub: "webapp1", iss: ISS } } },
  may_act: { sub: "sp1" }
};

const GNAP_TOKEN = {
  iss: ISS + "/gnap", sub: "bob", grant_id: "grant-42",
  cnf: { jkt: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" },
  access: [{ type: "esb1-api", actions: ["read"] }],
  act: { sub: "urn:sts:client:apigw1", iss: ISS + "/gnap",
         act: { sub: "urn:sts:client:webapp1", iss: ISS + "/gnap" } }
};

async function waitForGlobal(driver, name) {
  log.debug("Entering waitForGlobal(). " + name);
  await driver.wait(async function () {
    return await driver.executeScript("return typeof window[arguments[0]] " +
      "=== 'object' && window[arguments[0]] !== null;", name);
  }, WAIT, "the " + name + " bundle never defined its global");
  log.debug("Leaving waitForGlobal().");
}

// The text of `#container [data-claim="hook"]`, or null when there is none.
async function hookText(driver, container, hook) {
  log.debug("Entering hookText(). " + container + " " + hook);
  const text = await driver.executeScript(
    "var host = document.querySelector(arguments[0]);" +
    "if (!host) { return null; }" +
    "var all = host.querySelectorAll('[data-claim=\"' + arguments[1] + " +
    "'\"]');" +
    "if (all.length !== 1) { return 'COUNT ' + all.length; }" +
    "return all[0].textContent.replace(/\\s+/g, ' ').trim();",
    container, hook);
  log.debug("Leaving hookText().");
  return text;
}

async function tokenDetailDrawsTheChain(driver) {
  log.debug("Entering tokenDetailDrawsTheChain().");
  await loadUrl(driver, baseUrl + "/token_detail.html");
  await driver.executeScript("localStorage.setItem(" +
    "'tokenexchange_access_token', arguments[0]);", jwt(CHAIN));
  await loadUrl(driver, baseUrl +
    "/token_detail.html?type=tokenexchange_access");
  await waitForGlobal(driver, "token_detail");
  await driver.wait(until.elementLocated(
    By.css("#key_pair_jwt_payload table.claim-view")), WAIT,
    "the token's payload was not drawn as a claim table");
  const C = "#key_pair_jwt_payload";
  for (const hook of ["iss", "sub", "aud", "client_id", "scope", "exp",
                      "act", "act.sub", "act.act", "act.act.sub",
                      "act.act.act", "act.act.act.sub", "may_act",
                      "may_act.sub"]) {
    const text = await hookText(driver, C, hook);
    assert.ok(text && text.indexOf("COUNT") !== 0,
      "token_detail.html: " + C + " [data-claim=\"" + hook + "\"] should " +
      "name exactly one element; got " + text);
  }
  assert.ok((await hookText(driver, C, "sub")).indexOf("bob") !== -1);
  const outer = await hookText(driver, C, "act.sub");
  const inner = await hookText(driver, C, "act.act.act.sub");
  assert.ok(outer.indexOf("esb1") !== -1 && inner.indexOf("webapp1") !== -1,
    "the current actor (esb1) is outermost and the first (webapp1) " +
    "innermost: act.sub=" + outer + ", act.act.act.sub=" + inner);
  const roles = await driver.executeScript(
    "return [].map.call(document.querySelectorAll(" +
    "'#key_pair_jwt_payload .claim-actor-role'), function (e) {" +
    "  return e.textContent; });");
  assert.strictEqual(roles.length, 3, "three levels of actor are drawn");
  assert.ok(/Current actor/.test(roles[0]) && /First actor/.test(roles[2]),
    "the levels are labelled outermost first: " + JSON.stringify(roles));
  const summary = await driver.executeScript("var e = document." +
    "querySelector('#key_pair_jwt_payload [data-claim-summary=\"act\"]');" +
    "return e ? e.textContent : null;");
  assert.ok(summary && /webapp1, then apigw1, then esb1/.test(summary),
    "the chain is summarised in the order it happened: " + summary);
  log.info("[token_detail] the act chain is a tree, one hook per claim.");
  log.debug("Leaving tokenDetailDrawsTheChain().");
}

async function tokenExchangePane(driver) {
  log.debug("Entering tokenExchangePane().");
  await loadUrl(driver, baseUrl + "/oauth2_oidc_2.html");
  await driver.executeScript(
    "localStorage.setItem('tokenexchange_access_token', arguments[0]);",
    jwt(CHAIN));
  await driver.navigate().refresh();
  await waitForGlobal(driver, "oauth2_oidc_2");
  await driver.wait(until.elementLocated(
    By.id("tokenexchange_use_as_subject")), WAIT,
    "the Token Exchange pane has no Use as next subject token button");
  await driver.executeScript("dbgSetAllPanes(true);");

  // The page's jQuery is the bundle's own, not a global: every control is
  // set through the DOM and told with the event its listener waits for.
  const setField = function (id, value, eventName) {
    return driver.executeScript(
      "var e = document.getElementById(arguments[0]);" +
      "e.value = arguments[1];" +
      "if (arguments[2]) {" +
      "  e.dispatchEvent(new Event(arguments[2], { bubbles: true }));" +
      "}", id, value, eventName || "");
  };
  const fieldOf = function (id) {
    return driver.executeScript(
      "return document.getElementById(arguments[0]).value;", id);
  };
  const textOf = function (id) {
    return driver.executeScript(
      "return document.getElementById(arguments[0]).textContent;", id);
  };
  const PREVIEW = "display_tokenexchange_request_form_textarea1";

  // exchange_semantics reaches the preview.
  await setField("tokenexchange_token_endpoint",
    "https://sts.example.com/oauth2/token", "input");
  await setField("tokenexchange_exchange_semantics", "impersonation",
    "change");
  let preview = await fieldOf(PREVIEW);
  assert.ok(/exchange_semantics=impersonation/.test(preview),
    "the request preview does not carry exchange_semantics: " + preview);
  await setField("tokenexchange_exchange_semantics", "", "change");
  preview = await fieldOf(PREVIEW);
  assert.ok(!/exchange_semantics/.test(preview),
    "a blank exchange_semantics is still in the preview: " + preview);

  // Use as next subject token.
  const enabled = await driver.executeScript("return !document." +
    "getElementById('tokenexchange_use_as_subject').disabled;");
  assert.ok(enabled, "with a stored issued token the button is enabled.");
  await setField("tokenexchange_audience", "apigw1", "");
  await setField("tokenexchange_actor_token", "old-actor", "");
  await setField("tokenexchange_subject_token", "old-subject", "");
  await driver.executeScript("oauth2_oidc_2.useIssuedTokenAsSubject();");
  assert.strictEqual(await fieldOf("tokenexchange_subject_token"),
    jwt(CHAIN), "the issued token is the next subject token.");
  assert.strictEqual(await fieldOf("tokenexchange_subject_token_type"),
    ACCESS_TYPE);
  assert.strictEqual(await fieldOf("tokenexchange_audience"), "",
    "the audience is cleared.");
  assert.strictEqual(await fieldOf("tokenexchange_actor_token"), "",
    "the actor token is cleared.");
  assert.strictEqual(await textOf("tokenexchange_hop"), "Hop 2");
  const note = await textOf("tokenexchange_hop_note");
  assert.ok(/Hop 2/.test(note), "the hop note: " + note);

  // Get actor token refuses with no endpoint, on the page.
  await driver.executeScript(
    "document.getElementById('tokenexchange_delegation').checked = true;" +
    "oauth2_oidc_2.setTokenExchangeType();");
  await setField("tokenexchange_token_endpoint", "", "input");
  await driver.executeScript("oauth2_oidc_2.getActorTokenButtonClick();");
  const status = await textOf("tokenexchange_actor_status");
  assert.ok(/token endpoint/i.test(status),
    "with no token endpoint the actor token button says so: " + status);
  const visible = await driver.findElement(
    By.id("tokenexchange_get_actor_token")).isDisplayed();
  assert.ok(visible, "the actor token button shows for delegation.");
  log.info("[token exchange] exchange_semantics, the next hop and the " +
           "actor token refusal.");
  log.debug("Leaving tokenExchangePane().");
}

async function gnapPage(driver) {
  log.debug("Entering gnapPage().");
  await loadUrl(driver, baseUrl + "/gnap.html");
  await driver.executeScript("localStorage.removeItem('gnap_state');" +
    "sessionStorage.removeItem('gnap_named_keys');" +
    "localStorage.setItem('token_id_token', 'eyJ.latest.idtoken');" +
    "localStorage.removeItem('refresh_token_used');");
  await driver.navigate().refresh();
  await waitForGlobal(driver, "gnap");
  const val = function (id) {
    return driver.executeScript(
      "return document.getElementById(arguments[0]).value;", id);
  };
  const set = function (id, value) {
    return driver.executeScript(
      "document.getElementById(arguments[0]).value = arguments[1];",
      id, value);
  };

  // Two named keys, then switch back to the first.
  await driver.executeScript("return gnap.generate();");
  await driver.wait(async function () {
    return (await val("gnap_public")).indexOf("\"kty\"") !== -1;
  }, WAIT, "no key was generated");
  const firstPublic = await val("gnap_public");
  await set("gnap_key_name", "webapp1");
  await driver.executeScript("return gnap.saveNamedKey();");
  await driver.executeScript("return gnap.generate();");
  await driver.wait(async function () {
    return (await val("gnap_public")) !== firstPublic;
  }, WAIT, "no second key was generated");
  await set("gnap_key_name", "apigw1");
  await driver.executeScript("return gnap.saveNamedKey();");
  const names = await driver.executeScript("return [].map.call(" +
    "document.getElementById('gnap_key_select').options," +
    "function (o) { return o.value; });");
  assert.deepStrictEqual(names, ["apigw1", "webapp1"]);
  await set("gnap_key_select", "webapp1");
  await driver.executeScript("return gnap.useNamedKey();");
  assert.strictEqual(await val("gnap_public"), firstPublic,
    "switching to webapp1 signs with webapp1's key again.");
  const current = await driver.executeScript("return document." +
    "getElementById('gnap_key_current').textContent;");
  assert.strictEqual(current, "webapp1");
  const stored = await driver.executeScript(
    "return [JSON.parse(sessionStorage.getItem('gnap_named_keys') || " +
    "'{}'), localStorage.getItem('gnap_named_keys')];");
  assert.deepStrictEqual(Object.keys(stored[0]).sort(),
    ["apigw1", "webapp1"], "with the save box ticked the named keys are " +
    "kept for the tab.");
  assert.strictEqual(stored[1], null,
    "named keys are private keys and never go to localStorage.");

  // First hop, with the access rights typed once.
  await driver.executeScript("return gnap.fillAccessGrant();");
  let body = JSON.parse(await val("gnap_request"));
  assert.ok(body.interact && body.access_token.access.length,
    "the first hop asks for rights with an interaction.");
  body.access_token.access = [{ type: "apigw1-api", actions: ["read"] }];
  await set("gnap_request", JSON.stringify(body));

  // Impersonation: the latest ID Token, then a pasted one.
  await driver.executeScript("return gnap.fillAssertion();");
  body = JSON.parse(await val("gnap_request"));
  assert.deepStrictEqual(body, {
    access_token: { access: [{ type: "apigw1-api", actions: ["read"] }] },
    user: { assertions: [{ format: "id_token",
                           value: "eyJ.latest.idtoken" }] } },
    "impersonation presents the latest ID Token and keeps the rights.");
  await set("gnap_id_token", "eyJ.pasted.idtoken");
  await driver.executeScript("return gnap.fillAssertion();");
  body = JSON.parse(await val("gnap_request"));
  assert.strictEqual(body.user.assertions[0].value, "eyJ.pasted.idtoken");

  // The token issued, used, and derived from.
  await set("gnap_token", jwt(GNAP_TOKEN));
  await driver.executeScript("gnap.renderTokenClaims();" +
    "return gnap.useIssuedToken();");
  assert.strictEqual(await val("gnap_existing_token"), jwt(GNAP_TOKEN));
  assert.strictEqual(await val("gnap_call_token"), jwt(GNAP_TOKEN));
  await driver.executeScript("return gnap.fillDerivation();");
  body = JSON.parse(await val("gnap_request"));
  assert.deepStrictEqual(body, { existing_access_token: jwt(GNAP_TOKEN),
    access_token: { access: [{ type: "apigw1-api", actions: ["read"] }] } },
    "RFC 9767 derivation: the handed token and the rights, no interaction.");
  assert.ok(!body.client, "the template names no key; sending adds it.");

  const C = "#gnap_token_claims";
  for (const hook of ["grant_id", "cnf", "cnf.jkt", "access",
                      "access.0.type", "act", "act.sub", "act.act",
                      "act.act.sub"]) {
    const text = await hookText(driver, C, hook);
    assert.ok(text && text.indexOf("COUNT") !== 0,
      "gnap.html: " + C + " [data-claim=\"" + hook + "\"] should name " +
      "exactly one element; got " + text);
  }
  assert.ok((await hookText(driver, C, "act.sub"))
    .indexOf("urn:sts:client:apigw1") !== -1);

  // Introspection names the key in use as the resource server's.
  await driver.executeScript("return gnap.fillIntrospect();");
  const introspect = JSON.parse(await val("gnap_call_body"));
  assert.strictEqual(introspect.access_token, jwt(GNAP_TOKEN));
  assert.deepStrictEqual(introspect.resource_server.key.jwk,
    JSON.parse(firstPublic), "introspection names the key in use.");

  await set("gnap_key_select", "apigw1");
  await driver.executeScript("return gnap.deleteNamedKey();");
  const left = await driver.executeScript("return [].map.call(" +
    "document.getElementById('gnap_key_select').options," +
    "function (o) { return o.value; });");
  assert.deepStrictEqual(left, ["webapp1"]);
  await driver.executeScript(
    "sessionStorage.removeItem('gnap_named_keys');" +
    "localStorage.removeItem('gnap_state');");
  log.info("[gnap] named keys, the three templates, Use issued token, the " +
           "claims view and introspection.");
  log.debug("Leaving gnapPage().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Starting Test run. The delegation walk-through's controls on " +
      baseUrl + ".");
  const options = new chrome.Options();
  // --headless=new, never bare --headless: see tests/CLAUDE.md.
  options.addArguments("--headless=new", "--no-sandbox",
      "--disable-dev-shm-usage", "--window-size=1600,2400");
  browserFlags.addBrowserAccessFlags(options, baseUrl);
  const driver = await new Builder().forBrowser("chrome")
      .setChromeOptions(options).build();
  try {
    await tokenDetailDrawsTheChain(driver);
    await tokenExchangePane(driver);
    await gnapPage(driver);
    log.info("Test completed successfully.");
  } finally {
    // driver.quit() in a FINALLY and never after a process.exit(): see
    // tests/CLAUDE.md.
    await driver.quit();
  }
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("oauth2_delegation_pages")
  .description("The delegation walk-through's controls (#672): the act " +
      "chain on token_detail.html, the Token Exchange pane's next hop and " +
      "actor token, and gnap.html's named keys and delegation templates.")
  .addOption(new Option("-u, --url <url>",
      "base url of the site under test").default(baseUrl))
  .parse(process.argv);
baseUrl = program.opts().url || baseUrl;

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
