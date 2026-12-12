---
title: "Token detail, introspection, UserInfo, and JWKS"
---

# Token detail, introspection, UserInfo, and JWKS

Step 2 of the [OAuth2 / OIDC workflow](index.md) links to four small pages.
Each one also stands on its own. **Logout** is a fifth page, and it only
confirms that the browser came back.

Front or back, on the pages that offer it, is the same choice as
[Front end or back end](index.md#front-end-or-back-end). **Front** is the
browser. **Back** is the API. A deployed static site has no API, so **Back**
fails there.

These pages have no screenshots. The pictures in the
[workflow guide](index.md) come from the Selenium jobs, and those jobs were
not re-run for this pass.

* TOC
{:toc}

## Token detail

`/token_detail.html` opens when you click a token's name on step 2. The
page decodes a JWT. An opaque token stays empty, and the page says so. Two
tabs, **JSON** and **Key Pairs**, show the same header and payload: raw
JSON, or one row per member. The table view adds the IANA claim
description where the registry has one.

**Strip newlines from clipboard value** sits beside each **Copy** button
and defaults to off.

Both tabs have the same verification block.

| Field or button | Default | What it does |
|---|---|---|
| **Verification Type** | HMAC Secret | Also X.509 Certificate (PEM), JWKS (JSON), and JWKS (URL). The choice is stored. |
| **JWT Verification Key/URL** | empty, not stored | Secret, PEM (a certificate or a bare public key), JWKS JSON, or a URL. JWKS selection is by `kid`, for every algorithm the verifier supports, not only RSA. |
| **Verify Signature** | | Writes **Verification Output**. |

### Claims validation

| Field | Default | What it does |
|---|---|---|
| **JWT Purpose** | Generic JWT (RFC 7519) | Also **OIDC ID Token** and **OAuth2 Access Token (RFC 9068)**. The purpose picks which claim rules run. |
| **Expected Issuer (iss)** | empty | Blank skips the issuer check. |
| **Expected Audience (aud)** | empty | Blank skips the audience check. One value, which must appear in `aud`. |
| **Client ID** | empty | Checked as `azp` for an ID token and as `client_id` for an RFC 9068 access token. |
| **Required Scope(s)** | empty | Space-separated. Every one must be in `scope`. Blank skips the check. |
| **Clock Skew Tolerance (seconds)** | 30 | Applied to `exp`, `nbf`, and `iat`. |
| **RFC 9068 on open** | unchecked | When this page opens an access token, JWT Purpose becomes OAuth2 Access Token (RFC 9068). The choice is stored. Opening the page leaves the stored purpose as it was. |
| **Workflow comparison** | unchecked | Compares `iss` with the discovered issuer, `aud` with the resource parameter that was sent, and `client_id` with the workflow's client id. A blank value is a skip. The token request's resource is used when that request sent one. |
| **Signature** | unchecked | Verifies with the key above and includes the result in this report. The verification output is updated as well. Unchecked, an access token's report carries `SKIP  signature`. The same goes for `iss` and `aud` when there is nothing to compare them with (no **Expected Issuer** / **Expected Audience**, and no workflow comparison that ran): each is `SKIP … not compared: no expected issuer` (or audience) rather than a PASS. A clean run that left any of the three out ends "No check failed, but these were not checked: …" instead of "All checks passed.", because RFC 9068 section 4 accepts no token until all three are checked. |
| **Decrypt first** | unchecked | Opens a five-segment JWE with the private key below, then checks the inner JWT. A three-segment token is a skip. |
| **Decryption key** | empty | PEM or JWK. Kept for this visit only. |
| **Authorization claims** | unchecked | `groups`, `roles`, and `entitlements`. Absent is a skip. Present must be an array of strings, or of objects with a string `value`. |
| **Authentication context** | unchecked | `auth_time`, `acr`, and `amr` must match the workflow's original access token. The original token itself is a skip. |
| **Validate Claims** | | Writes the claim-check output under the button. |

### The claims table, and selectors for each claim

The **Key Pairs** tab draws the payload with the same table the Token
Exchange results' **Claims** tab and the GNAP page's **Access token
claims** use. Every top-level claim is a row, and an object or array is
drawn as a list of its members, so `cnf.jkt` and `access[0].type` are rows
of their own. **`act` is drawn as a tree**, outermost first: the current
actor, then each earlier one nested inside, labelled *Current actor*,
*Earlier actor N* and *First actor (earliest in the chain)*. Above the table
a sentence reads the chain in the order it happened: "Subject: bob. Actors,
from the first to the current one: webapp1, then apigw1, then esb1."

Each element carries a stable attribute, so a recording or a script can
point at one claim:

| Attribute | On | Example |
|---|---|---|
| `data-claim="NAME"` | the row (or list item) of a claim, by its dotted path | `aud`, `cnf.jkt`, `may_act.sub` |
| `data-claim="aud.0"` | an array's members, by index | `access.0.type`, `access.0.actions.0` |
| `data-claim="act"`, `"act.act"`, `"act.act.act"` | each level of the actor chain; `act` is the current actor | `act.sub`, `act.act.sub` |
| `data-claim-value="PATH"` | the value cell of that claim | `data-claim-value="scope"` |
| `data-act-depth="N"` | each actor in the tree, 1 the current one | |
| `data-claim-summary="act"` | the sentence above the table | |

A path is unique within its container, so a selector is the container and
the hook:

| Page | Container |
|---|---|
| Token detail, **Key Pairs** tab | `#key_pair_jwt_payload` (table `#key_pair_jwt_payload_table`) |
| Step 2, Token Exchange results, **Claims** tab | `#tokenexchange_claims` (table `#tokenexchange_claims_table`, tab `#tokenexchange_result_tab_claims`) |
| GNAP, **Access token claims** | `#gnap_token_claims` (table `#gnap_token_claims_table`) |

For example `#key_pair_jwt_payload [data-claim="act.act"]` is the actor
before the current one. A claim name containing a dot is drawn under its
own name and its path is ambiguous; no registered claim has one.

**Return to debugger** goes back to step 2.

## Introspection

`/introspection.html` is RFC 7662. Step 2's **Introspect Token** link opens
it with the token filled in.

| Field or button | Default | What it does |
|---|---|---|
| **Hide** / **Show** | the pane is open | `Hide` collapses Configuration Parameters. |
| **OIDC Introspection Endpoint** | empty, stored | From discovery when you came from the workflow. |
| **Initiate the call** | Front | The **Front** radio is first and checked. **Back** is the API. |
| **OIDC Introspection Token** | the token you clicked, stored | Any token. |
| **Token Type Hint** | empty | Also `access_token` and `refresh_token`. |
| **OAuth2 Authentication Type** | Basic Auth | Or Bearer Token. |
| **OAuth2 Client ID** | empty, stored | With **Client Secret**, for Basic Auth. |
| **OAuth2 Client Secret** | empty | Not stored. It is a password, so it is gone when the page reloads, and any copy left in local storage is removed on load. |
| **OAuth2 Bearer Token** | empty, kept for this tab | Used when the authentication type is Bearer Token. It is held in `sessionStorage`, so it survives a reload in the same tab and is gone when the tab closes. An older copy in `localStorage` is removed on load. |
| **Introspect Token** | | The response is **Introspection Endpoint Results**. |

## UserInfo

`/userinfo.html`. Step 2's **Get UserInfo Data** opens it with the access
token filled in.

| Field or button | Default | Stored | What it does |
|---|---|---|---|
| **OIDC UserInfo Endpoint** | empty | yes | From discovery when you came from the workflow. |
| **OIDC UserInfo Method** | GET | yes | Or POST. |
| **Initiate the call** | Front | | **Back** is the API. |
| **OIDC UserInfo Scope** | empty | yes | |
| **OIDC UserInfo Claims** | empty | no | A claims request, when the provider wants one. |
| **OAuth2 Access Token** | the workflow's token | yes | |
| **OP Signing Keys** | JWKS URL (fetched) | yes | Or **JWK Set (pasted below)**. The URL box is prefilled from the workflow's JWKS endpoint. An `HS*` response ignores this and uses the client secret. |
| **Client Secret (HS* only)** | empty | no | The label says it is not saved. |
| **Decryption Key** | empty | no | Private JWK or PKCS#8 PEM, for an encrypted UserInfo response. Not saved. |
| **Expected Issuer** | the workflow's issuer | yes | Blank reports `iss` and does not check it. |
| **Expected Audience** | the workflow's client id | yes | Blank reports `aud` and does not check it. |
| **Retrieve UserInfo** | | | |

Results:

| Field | What it shows |
|---|---|
| **Userinfo Output** | The claims, after a signature check and after decryption. |
| **Response Protection** | Content type, JWE and JWS headers, whether the signature verified, and the `iss`, `aud`, and `sub` checks. Decryption and verification are reported as separate steps. |
| **Raw Response** | The bytes as they arrived. Copy from here when you need the octets a signature covers. |

## JWKS

`/jwks.html`.

| Field or button | What it does |
|---|---|
| **JWKS Endpoint URL** | Stored. From the workflow when you followed a link. |
| **Retrieve** | Fetches the set and draws one row per key, so you can see a rollover. |
| **Clear** | Empties the form and the table. |

## Logout

`/logout.html` is the page the browser returns to after RP-initiated
logout. It shows **Logout successful** and **Return to debugger**. There is
no form. The logout request itself is the **RP-initiated Logout** pane on
step 2 of the workflow. If discovery published an end-session endpoint, that
pane is filled from it. Otherwise paste the URL.
