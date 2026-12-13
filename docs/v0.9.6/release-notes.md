---
title: Release notes
---

# Release notes

What changed in each release, and what to do about it. The GitHub
release lists every pull request and every commit made without one; this
page describes the changes a user or an operator will notice. How a
release is numbered, built and published is
[Releases, versions and images](releases.md).

## 0.9.6

In development. Changes are described here as they land.

### Composite ML-DSA and ML-KEM in XML, under provisional identifiers

The SAML 2.0, SAML 1.1, WS-Federation, WS-Trust and XML Signature pages
sign and verify with ML-DSA-65 + ECDSA P-384 and ML-DSA-87 + ECDSA P-384
(RFC 10073), and encrypt and decrypt with ML-KEM-768 + X25519,
ML-KEM-768 + P-256 and ML-KEM-1024 + P-384
(draft-ietf-lamps-pq-composite-kem-24). The PKI page issues composite
ML-KEM key-encipherment certificates beside the composite ML-DSA ones.
**The XML identifiers are provisional**, shared with iya-sts
(rcbj/iya-sts#2696) until a standard names them, and every menu says so.
[Post-quantum XML](xmldsig-pqc.md#composite-signatures-and-composite-kems-provisional-identifiers).

### Delegation chains, hop by hop: Token Exchange and GNAP

For walking a request through several tiers. The Token Exchange pane on
step 2 has **Use as next subject token** (the issued token becomes the next
hop's subject), **Get actor token (client credentials)** (the tier's own
token as the actor token, through the pane's own Front/Back route), and an
**Exchange Semantics** menu that sends iya-sts's `exchange_semantics`
extension; the api's `POST /tokenexchange` forwards it. The GNAP page keeps
**named keys**, one per tier, and has templates for impersonation by a user
assertion (an ID Token) and for an RFC 9767 derived token, a **Use issued
token** action, and introspection that names the resource server's key.
Token detail, the Token Exchange results' new **Claims** tab and the GNAP
page draw a token one row per claim, with a nested `act` as a tree, and
every claim carries a `data-claim` attribute a script or a recording can
select. [Token Exchange](oauth2-oidc/oauth2-grants.md#a-chain-of-exchanges-hop-by-hop),
[Token detail](oauth2-oidc/related-tools.md#token-detail),
[GNAP](gnap-guide.md#named-keys-one-per-tier).

### WS-Trust: chaining OnBehalfOf and ActAs, and the delegation in Token Details

The WS-Trust response page has **Use as next OnBehalfOf** and **Use as
next ActAs**: the issued token goes, byte for byte, into the next
request's element, that box ticked and the other cleared (a bare JWT in
iya-sts's `wsse:BinarySecurityToken`; ActAs sets WS-Trust 1.4), and the
next AppliesTo and credential are left to set. **Token Details** gains a
**Delegation** section — SAML 2.0's Condition for Delegation Restriction
oldest first, the SAML 1.1 `delegates` attribute iya-sts writes, and a
JWT's nested `act` — with `ProxyRestriction` and `OneTimeUse`, and every
field carries a `data-field` or `data-claim` hook. No new stored key.
[WS-Trust reference](wstrust/reference.md#token-details-and-its-hooks).

### Kerberos: S4U2Self names the user with PA-S4U-X509-USER

S4U2Self on the delegation page now names the user with **PA-S4U-X509-USER**
([MS-SFU] 2.2.2) by default. Its checksum is the session key's own (at key
usage 26), and it carries the request's nonce. PA-FOR-USER's checksum is
HMAC-MD5 whatever the key, and a product-mode iya-sts refuses it with
`KDC_ERR_POLICY`. A new choice, **Name the user with**, also offers both
padata (as Windows and MIT clients send them) or PA-FOR-USER alone. The
request and reply panes decode PA-S4U-X509-USER, with the KDC's answer
checked at key usage 27, under `data-section` and `data-field` hooks.
[Kerberos](kerberos.md#how-s4u2self-names-the-user-pa-s4u-x509-user-or-pa-for-user-690).

### Kerberos: FAST armor and an authenticator code in the AS exchange

The Kerberos AS page has a **step 3**, for a KDC that refuses a password
alone to anyone holding a second factor (iya-sts in product mode answers
`KDC_ERR_POLICY`). It armors the AS exchange with RFC 6113 FAST — the armor
TGT comes from a host or service keytab loaded on the page and kept in its
memory only — receives the KDC's RFC 6560 OTP challenge, and answers it with
the authenticator code (step 2's new **Authenticator code** field) and the
password as the PIN. The TGT lands in the same ticket cache the TGS and
delegation pages use, once its `KrbFastFinished` verifies. The request and
reply panes open the armored request, the challenge, the `KrbFastResponse`
and the strengthened reply, with `data-section` and `data-field` hooks; the
PIN is never drawn. A service ticket the TGT buys shows iya-sts's `otp`
authentication indicator (RFC 8129) when opened with that service's key.
[Kerberos](kerberos.md#fast-armor-and-a-second-factor-step-3-of-the-as-page).

### Kerberos: MS-KKDCP, the KDC proxy, as a transport

The AS, TGS and delegation pages offer a third **Transport**,
**MS-KKDCP (HTTPS)**: the request goes to a **KDC proxy URL** (shown when
that transport is chosen) in a `KDC-PROXY-MESSAGE`, with the Realm as its
target domain, and the reply comes back the same way — how a domain
controller behind a firewall is reached in practice. `POST /krb5/kdc`
takes `transport: "kkdcp"` with `kdcProxyUrl` and `realm`; the URL must be
https, and the call obeys the same address policy, timeouts and size cap
as every other URL the api fetches. [Kerberos](kerberos.md).

### LDAP: sessions, client certificates and SASL EXTERNAL

The LDAP page has a **session mode**: *Connect + Bind* opens one connection
and binds it, every operation then runs on that connection as whoever the
bind made it, and *Unbind / Disconnect* sends the UnbindRequest and closes
the socket — each step with its own result. One-shot mode is unchanged and
still the default. On `ldaps:` a connection can present a **client
certificate** (PEM or PKCS#12) and trust a **CA of your own**, and the bind
can be **SASL EXTERNAL** with an optional authzId. The api gains
`POST /ldap/session`, `GET` and `DELETE /ldap/session/{id}`, and the six
operations under `/ldap/session/{id}/`; four new api settings bound the
sessions (`ldapSessionMax`, `ldapSessionMaxPerCaller`, `ldapSessionIdleMs`,
`ldapSessionLifetimeMs`). [LDAP](ldap.md).

### The test stacks run iya-sts 1.1.0

The compose files, the image mirror and iya-sts's companion name the
1.1.0 release, which replaces 0.9.5's `1.1.0-candidate` pin. Links to
iya-sts's documentation name its `v1.1.0` pages.

### Post-quantum WS-Trust and SAML, in iya-sts's forms

The WS-Trust and SAML pages sign with ML-DSA and SLH-DSA keys in PKCS#8,
with a certificate that **Generate Keys** now makes, and verify a
post-quantum signature whose key is in `ds:X509Data`, a
`BinarySecurityToken` or a `DEREncodedKeyValue`. A response or assertion
encrypted to an ML-KEM certificate decrypts with its private key, and an
ML-KEM recipient certificate is encapsulated to. SHA3-256, SHA3-384 and
SHA3-512 reference digests verify. The identifiers and the key
derivation are iya-sts's; see [WS-Trust](wstrust/protocol.md).
Hex keys still work.

### Post-quantum algorithms in the VC wallet

The in-browser OpenID4VCI and OpenID4VP wallet can now run every phase
with post-quantum algorithms:

* **The DPoP key** can be ML-DSA-44, ML-DSA-65 or ML-DSA-87 (RFC 9964). Its
  `cnf.jkt` thumbprint is computed over `alg`, `kty` and `pub`.
  [DPoP](dpop.md).
* **The holder key** can be chosen on issuance step 2, ML-DSA included, and
  the choice is remembered. It signs the key proof, the Key Binding JWT,
  the VP JWT and the SIOPv2 ID Token.
  [SD-JWT VC issuance](sd-jwt-vc-issuance.md).
* **Credential Request encryption** can use an issuer's ML-KEM or HPKE-KE
  (X-Wing) key. You choose which key, and the page says which key it used
  and why. **Credential Response encryption** can use RSA-OAEP-256,
  ECDH-ES, ML-KEM or HPKE-KE.
* **An ML-DSA-65 issuer's signatures now verify**: on signed metadata, DID
  Configuration linkage, *Verify Issuer Key*, *Verify Again* and status
  lists. Until now these checks only handled RSA and NIST-curve EC keys.

Presentation step 3's banner now names the response mode the request
actually used, for example `direct_post.jwt`.

## 0.9.5

0.9.5 replaces 0.9.4 with nothing to migrate. The debugger keeps its
state in the browser, and nothing it stored under 0.9.4 is read
differently, with one exception: a `bbs-2023` credential or presentation
in the old format no longer verifies
([`bbs-2023` is the W3C cryptosuite](#bbs-2023-is-the-w3c-cryptosuite)).
Pull the 0.9.5 images, or rebuild, and reload the pages.

**The test stacks need iya-sts 1.1.0.** The WS-Trust encryption jobs,
the `ldp_vc` bbs-2023 jobs, the did:web issuer job and the HAIP mdoc
cases use settings and modules 1.0.0 does not have. Until the release,
point `IYA_STS_IMAGE` and `IYA_STS_COMPANION_IMAGE` at the
`1.1.0-candidate` images ([Testing against the deployed
sites](live-site-testing.md)).

### A configuration file with an unknown key stops the service

The api's and the client's configuration files are held to a schema
generated from `models/` ([The abstract data model](data-model.md)). A key
the schema does not name stops the api at startup, and the client's build,
with a message naming the key. 0.9.4 ignored a misspelt key and ran with
the default, so a setting could be off with nothing to say so.

* **Before upgrading**, check each client configuration file you maintain
  (`cd client && CONFIG_FILE=./env/<file>.js node check_config.js`), and
  start the api once against its own and read its first error.
* A key that names a real setting under an older name has to be renamed.
  The schema lists every setting, with its type and default.

### The api checks each request's shape

Every api route validates its request against the model before the
handler runs. The check refuses only a wrong JSON type or a missing
required member, with a 400 that names the member. A forwarded protocol
message is never constrained, so a malformed token request still reaches
the token endpoint, as it should for a debugger.

* `GET /api-docs.json` serves the OpenAPI 3.1 document the model
  generates, and `GET /api-docs` its index. The `express-swagger-generator`
  page is gone.
* 68 answers changed on purpose. Each is recorded in
  `tests/fixtures/api_model/` with the answer 0.9.4 gave and the reason.

### "SSL Validate: No" turns certificate verification off

On the OAuth 2.0 / OIDC pages, choosing not to validate SSL sent the
string `"false"`, and five api routes (`/token`, `/revoke`,
`/tokenexchange`, `/deviceauthorization`, `/register`) still verified the
certificate. In 0.9.5 `false` and `"false"` both turn verification off on
every route that takes the setting, and anything else, absent included,
leaves it on. A token endpoint with a self-signed certificate that failed
under 0.9.4 with this option chosen now answers.

### The SAML response page verifies the Response signature too

**Validate Signature** is now **Validate Signatures**. It checks the
`<samlp:Response>` signature as well as the assertion's and reports each
on its own line. 0.9.4 checked only the assertion's, so a SAML 1.1
Browser/POST response from Shibboleth, which signs only the Response,
was verified by nothing. SAML 1.1 Browser/POST requires a signed
Response, and the page now says so when one is missing. The signature is
checked against the identity provider's published keys.

### WS-Trust signs with a BinarySecurityToken, and encryption follows the STS

* **Signing.** The WS-Trust page's default key reference is a
  `wsse:BinarySecurityToken` again, and `KeyInfo` carries only the
  `SecurityTokenReference` to it. The `both` key-reference option is
  retired.
* **Encryption.** An encrypted issued token comes back as
  `xenc:EncryptedData`, with its content key in the `EncryptedKey` in
  `wsse:Security`, and the response page decrypts it there. An encrypted
  request is encrypted to the relying party's WS-Trust decryption
  certificate, or to the realm's `KeyDescriptor use="encryption"`. The
  STS's `GET /sts/cert` is its signing certificate and is not used for
  encryption.
* iya-sts's `?encrypt=1` test switch is gone; what is encrypted is set on
  the relying party in iya-sts 1.1.0.

### `bbs-2023` is the W3C cryptosuite

An `ldp_vc` signed with `bbs-2023` follows *W3C Data Integrity BBS
Cryptosuites v1.0* in the wallet and in the Verifier: the base proof, the
derived proof and its selective disclosure, both CBOR forms and Multikey
keys. There is no legacy path. A credential or presentation in the
envelope 0.9.4 and iya-sts 1.0.0 used fails as a "pre-W3C non-standard
bbs-2023 envelope". Issue the credential again from iya-sts 1.1.0.

### The cryptography is pure JavaScript, and works on plain HTTP

Every cryptographic operation the pages perform now goes through one
module, `common/crypto/crypto_provider.js`, written in JavaScript. JOSE,
XML Signature and Encryption, COSE, the PKI page, Kerberos, GNAP, DPoP,
SD-JWT and the key formats all call it. Web Crypto exists only in a
secure context, so under 0.9.4 parts of several pages did nothing on a
page served over plain HTTP. In 0.9.5 they all work there, PKCS#12 and
password-protected PKCS#8 included.

* Web Crypto is an **opt-in** backend (`common/crypto/crypto_webcrypto.js`).
  It is off by default, and where it cannot do an algorithm (secp256k1,
  Ed448, post-quantum, SHA-3) the operation falls back to JavaScript and
  says which engine ran.
* `tests/no_direct_webcrypto_engine.js` fails on any browser module that
  calls Web Crypto outside that backend.

### New: the debugger as the OpenID4VP Verifier

The VC Presentation workflow plays either end. A role selector on
`vc-presentation-0.html` chooses the Wallet, as before, or the Verifier,
`vc-verifier.html`, which asks a wallet for claims and checks the answer,
one row per check ([The Verifier](vc-verifier.md)).

* The request is a DCQL query, delivered by reference or value, with every
  Client Identifier prefix except `openid_federation`, `direct_post` or
  `direct_post.jwt`, the HAIP 1.0 profile, `transaction_data`, and the
  Digital Credentials API (`dc_api`, `dc_api.jwt`, multi-signed requests).
* It checks the IETF Token Status List and the W3C Bitstring Status List,
  and signs a `wallet_nonce` live while the wallet waits.
* The page makes its certificate per run. The api only stores and serves
  the `request_uri`, the `response_uri` and the root certificate.

### New: the wallet speaks HAIP 1.0 and SIOPv2, and needs no CORS

* **Protocols.** HAIP 1.0 (with its refusals of by-value requests, other
  Client Identifier prefixes and plaintext answers) and SIOPv2
  self-issued ID Tokens, beside OpenID4VP 1.0.
* **A Verifier that sends no CORS headers.** With **Reach the Verifier
  through the debugger's api** ticked, `POST /oid4vp/call` makes the
  exchange on the wallet's behalf. The option appears only where an api
  answers; a static site never offers it.
* **OpenID4VP 1.0 details.** `transaction_data_hashes` in the KB-JWT, and
  `dc_api` / `dc_api.jwt` answers.
* **Independent peers.** The suite presents to the Polaris verifier (an
  OpenID-certified HAIP verifier, 1.2.0) and to rcbj/oid4vc-wallet.

### New: every credential format

The VC workflows issue, hold, present and verify:

* **ISO mdoc** (`mso_mdoc`);
* **Data Integrity** proofs on an `ldp_vc`: `eddsa-rdfc-2022`,
  `eddsa-jcs-2022`, `ecdsa-rdfc-2019`, `ecdsa-jcs-2019`, `ecdsa-sd-2023`
  (selective disclosure), `bbs-2023`, and the legacy
  `Ed25519Signature2018/2020`, `JsonWebSignature2020`,
  `EcdsaSecp256k1Signature2019` and `BbsBlsSignature2020`;
* **W3C VC-JOSE-COSE**: `vc+jwt`, the W3C `vc+sd-jwt` and `vc+cose`;
* **JSON Web Proofs** (JPT) and **SD-CWT**, both drafts;
* **AnonCreds**, a CL holder and verifier with revocation, in its own form
  and the W3C form, held to anoncreds-rs.

Step 1's **Credential to request** lists every format, the issuer's own
configurations first and the built-in ones after, and choosing one fills
the format-dependent fields with values that format accepts.

### New: VC tools pages

* **VC Barcodes** (`vc-barcodes.html`): a credential in a QR code or a
  PDF417 symbol, signed with `ecdsa-xi-2023`, with CBOR-LD 1.0.
* **Gordian Envelope** (`gordian-envelope.html`): dCBOR, the digest tree,
  elision, encryption, compression, SSKR and multi-part URs.
* **ACDC** (`acdc.html`): CESR 1 and 2, KELs, registries and IPEX grants.
* **Predicate queries** (`vc-predicates.html`): DIF Presentation Exchange
  predicates, and range proofs through AnonCreds.

### New in the issuance workflow

* **Client authentication at the token endpoint**: `client_secret_basic`,
  `_post` and `_jwt`, `private_key_jwt`, and the draft Client Attestation,
  on every token call, the code exchange included. No secret is stored.
* **Credential offers** read from a QR code image, and deferred issuance.
* The **attestation** key-proof type beside `jwt` (OpenID4VCI 1.0 §8.2.1).

### New: post-quantum and HPKE JWE

`jose_jwe.js` encrypts and decrypts with ML-KEM-512/768/1024 (with and
without key wrap) and HPKE-0 through HPKE-16, X-Wing included. ECDH-ES
now honours `apu` and `apv` in its key derivation; 0.9.4 ignored them,
so a JWE using either did not decrypt elsewhere.

### New: the api hosts an SSF transmitter

A receiver that expects a full SSF 1.0 transmitter can discover one at
`/.well-known/ssf-configuration/ssf/transmitter/<id>`, create its stream,
and poll it. The SSF page still signs every Security Event Token. The
hand-off scope on the SSF page is editable, and an `invalid_scope` answer
is explained.

### Changed on the pages

* **Landing page.** New cards for **Digital signatures & Hashing** and
  **Encryption tools**. A tool page's return link goes to Home.
* **OAuth 2.0 / OIDC step 2.** The Logout pane stays collapsed until a
  token set and a session exist, and is not opened for Client Credentials.
* **Digital Signature and Encryption pages.** The long introductions fold
  away, closed by default, under a one-line summary.
* **VC Tools pane** is collapsed by default.
* **PKI.** A profile's `keyUsage` defaults follow the key algorithm.
* **XACML.** A disabled policy takes part in no decision, and a legacy
  combining algorithm is kept on update.
* **User guides** for the SAML, WS-Trust, GNAP, XACML and VC workflows,
  with screenshots the test suite takes.

### For developers

* **`local-run-tests.sh` is removed**, with `local-tests.yml` and
  `local-tests-external-sts.yml`. `./docker-run-tests.sh` has every option
  it had.
* `./docker-run-tests.sh --select=<selectors> --repeat=<N>` runs named jobs
  against the full stack, N times.
* The api and embedded images no longer carry the test suites or
  repository files.
* Docker Image CI has a release-candidate mode
  (`gh workflow run dockerimage.yml --ref develop -f candidate=true`):
  images tagged `M.N.P-candidate`, no `latest`, no GitHub release.
* A manual run of either live-site suite may name the iya-sts images
  (`iya_sts_image`, `iya_sts_companion_image`).

## 0.9.4 and earlier

See the [GitHub releases](https://github.com/rcbj/id-proto-debugger/releases).
