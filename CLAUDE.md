# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

It deliberately holds only what is **cross-cutting**: the overview, the component map, how to run and configure things, versioning, and the rules that apply wherever you are working. Everything specific to one part of the tree lives in that part of the tree and is loaded when you open it.

| Working on | Read |
|---|---|
| the Express backend, its outbound calls, the SSRF guard, the timeouts and size/redirect caps | `api/CLAUDE.md` |
| any page, bundle, layout or in-browser protocol implementation | `client/CLAUDE.md`, which indexes ten topic docs under `docs/` |
| the Selenium suite, the launchers, the per-test map, the environment hazards | `tests/CLAUDE.md` |
| the deployed static sites, Terraform, the Lambda@Edge landings | `infra/CLAUDE.md` |
| the walt.id issuer/verifier containers and their configuration | `waltid/CLAUDE.md` |
| the WS-Federation Keycloak 8.0.1 side-car | `keycloak-wsfed/CLAUDE.md` |
| the **Shibboleth IdP 4.3.3** side-car — the SAML 1.1 peer `tests/saml11_peers.js` signs in to on the containerized stack, its image, its configuration overlay and the SP metadata baked into it | `shibboleth-idp/CLAUDE.md` |
| **SAML 1.1** — the second protocol version the SAML workflow speaks, which is a different protocol rather than an older spelling: no request message, no Single Logout, a QName status code, and five settings switched off | `docs/v0.9.6/saml11.md` |
| **HAIP 1.0 and SIOPv2 in the VC Presentation workflow**: the protocol chooser on `vc-presentation-0.html` and `client/src/vp_protocols.js`. HAIP is a profile, not a protocol: it REFUSES a request by value, a non-`x509_hash` Client Identifier and a plaintext answer. SIOPv2 is a self-issued ID Token, signed by the credential's own holder key when a presentation goes with it. HAIP profiles only SD-JWT VC and mdoc, so `jwt_vc_json` and `ldp_vc` under HAIP are reported as a departure. **ISO mdoc** (`client/src/mdoc.js`) is the fourth format; iya-sts 1.1.0 issues an mdoc of its own type but no ISO mDL, so its tests use `tests/mdoc_test_issuer.js`. **Polaris** (#423), an independent HAIP verifier, runs in the containerized stack behind a TLS CORS proxy | `docs/v0.9.6/sd-jwt-vc-presentation.md` |
| **RFC 9700** — the OAuth 2.0 Security BCP compliance checkbox on the OAuth2/OIDC workflow, what it enforces, and why it is off by default | `docs/v0.9.6/rfc9700.md` |
| the WebAuthn workflow, its decoder, or the read-only browser extension | `docs/v0.9.6/webauthn.md` |
| **smart cards** — ISO 7816 APDUs and BER-TLV (`client/src/iso7816.js`), then Yubico OTP, OATH, PIV, the OpenPGP card and YubiHSM Auth (`client/src/yubico_otp.js`, `oath.js`, `piv.js`, `openpgp_card.js`, `yubihsm_auth.js`) on `smartcard.html`. FIDO2 and FIDO U2F stay in the WebAuthn workflow. OTP verification and the reader go through the api; the page still decodes without either | `docs/v0.9.6/smartcard.md` |
| the Kerberos workflow, its six pages, `common/krb5/`, the PAC, delegation, or the mock KDC | `docs/v0.9.6/kerberos.md` |
| **SPNEGO** — Kerberos over HTTP: `spnego.html`, `krb5_spnego.js`, `POST /krb5/spnego`, the mock's protected page | `docs/v0.9.6/spnego.md` |
| **LDAP** — `ldap.html`, `api/ldap_client.js`, the eight `POST /ldap/*` endpoints, the mock's embedded directory, the `api/node-ldapjs` submodule | `docs/v0.9.6/ldap.md` |
| **SCIM** — the SCIM 2.0 provisioning page, its scenario harness, `client/src/scim*.js`, `api/scim_proxy.js` and `POST /scim` | `docs/v0.9.6/scim.md` |
| **SSF** — the Shared Signals page, `client/src/ssf*.js`, `api/ssf_proxy.js`, the api's push receiver, and the mock's transmitter. **Part one of three**: SSF is the PIPE and CAEP and RISC are the vocabularies over it | `docs/v0.9.6/ssf.md` |
| **CAEP** — the session vocabulary over that pipe: the Profile selector and the CAEP Session pane on `ssf.html`, `client/src/caep_session.js`, the eight event types in `ssf_events.js`, and the mock's `/admin/caep` and `/admin/caep-sessions`. **Part two of three**, and the one place in this tree where the far end SENDS SOMETHING NOBODY ASKED FOR — a compliant transmitter may send any of the eight when it observes the act, on every stream that agreed to be told. A type this catalogue does not name is printed as JSON and is not added to it | `docs/v0.9.6/caep.md` |
| **RISC** — the account vocabulary over that pipe: the Profile selector's third option and the RISC Account pane on `ssf.html`, `client/src/risc_account.js`, the fourteen event types in `ssf_events.js`, and the mock's `/admin/risc` and `/admin/risc-accounts`. **Part three of three, and the last.** CAEP says *this session is no longer trustworthy* and RISC says *this account is no longer trustworthy* — a revoked session is one sign-in at one relying party, and a purged account is every session that person has anywhere, for ever. **Eleven of the fourteen carry no payload members at all**, so the SUBJECT is the entire message, which is the exact inversion of CAEP; and a compliant transmitter may send them when it observes the account act. This debugger accepts all fourteen | `docs/v0.9.6/risc.md` |
| **SPIFFE** — the SPIFFE / SPIRE page, `api/spiffe_client.js`, the vendored `api/protos/`, `common/spiffe/`, and all forty-nine methods | `docs/v0.9.6/spiffe.md` |
| **PKI** — the certificate authority page, `x509.js`, `key_material.js`, `pqc_x509.js`, the keystore formats, the **three ways a certificate here carries post-quantum cryptography** (pure, composite, hybrid) and the api's TLS / mutual-TLS test | `docs/v0.9.6/pki.md` |
| **encryption** — the Encryption / Decryption page, its nine panes, and the DOM-free engines behind them (`symmetric_crypto.js`, `pk_encryption.js`, `crypto_bytes.js`) | `docs/v0.9.6/encryption.md` |
| **hashing** — the Hashing / Encoding Tools page's three hash panes and the DOM-free engine behind them (`hash_tools.js`): FIPS 180-4, **FIPS 202** (SHA-3 and the SHAKEs) and **SP 800-185** (cSHAKE, KMAC, TupleHash, ParallelHash) — the functions ML-KEM, ML-DSA and SLH-DSA are built from | `docs/v0.9.6/hashing.md` |
| **post-quantum XML Signature** — the sixteen ML-DSA / SLH-DSA / HSS-LMS `SignatureMethod` identifiers `common/xmldsig.js` took from `draft-eastlake-rfc9231bis-xmlsec-uris-09`, why every label says *draft*, why the cryptography is injected rather than bundled, and why the ENCRYPTION half (ML-KEM, FrodoKEM) is a separate piece of work | `docs/v0.9.6/xmldsig-pqc.md` |
| **post-quantum and HPKE JWE** — `ML-KEM-*` (draft-ietf-jose-pqc-kem-**05**, the last revision with JOSE text) and `HPKE-0` … `HPKE-16` (jose-hpke-encrypt-22 and reddy-pqc-hybrid-hpke-11; **HPKE-10/11 are X-Wing**) in `jose_jwe.js`, over `client/src/jwe_kem.js` and the HPKE engine `client/src/hpke.js`. A bare `HPKE-n` has **no `enc`**. Keys are JWK only, and an ML-KEM `priv` is the 64-byte seed, not -05's 32. The wallet encrypts `direct_post.jwt` to the Verifier's first usable key by its `alg` | `docs/v0.9.6/jwe-pq-kem.md` |
| **Data Integrity and Linked Data proofs on an `ldp_vc`** (#475): `client/src/data_integrity.js` signs and verifies `eddsa-rdfc-2022`, `eddsa-jcs-2022`, `ecdsa-rdfc-2019`, `ecdsa-jcs-2019`, `Ed25519Signature2018/2020`, `JsonWebSignature2020` and `EcdsaSecp256k1Signature2019`. RDFC is REGISTERED by `data_integrity_rdfc.js` so light bundles carry no `jsonld`. `client/src/vc_formats.js` is what each credential format allows, and every default is read from it. A JCS proof carries its `@context`; a proof valid only under a non-spec reading is invalid, with a `diagnosis` | `docs/v0.9.6/data-integrity.md` |
| **W3C VC-JOSE-COSE** (#477): `vc+jwt`, the W3C `vc+sd-jwt` and `vc+cose`, in `client/src/vc_jose_cose.js`. The credential IS the payload, with no `vc` claim. A W3C `vc+sd-jwt` is told from a `dc+sd-jwt` by its v2 `@context` and the absence of `vct`, so `credentialFormat()` checks for it first. `vc+jwt` and `vc+cose` are presented whole, enveloped in the holder's `vp+jwt`. OpenID4VCI/VP name no format identifier for these | `docs/v0.9.6/vc-jose-cose.md` |
| **client authentication at the token endpoint** in the VC issuance workflow: `client/src/client_auth.js` (`none`, `client_secret_basic`/`_post`/`_jwt`, `private_key_jwt` per RFC 7523bis, and the DRAFT Client Attestation `attest_jwt_client_auth`) and the step 1 pane `vc_client_auth_pane.js`. It covers all three token calls, the code exchange on `oauth2_oidc_2.html` included. The secret is never stored; client keys are key material behind `sdjwtvc_save_client_key` | `docs/v0.9.6/vc-client-auth.md` |
| **AnonCreds** (#479): `client/src/anoncreds.js`, a pure-JS CL holder and verifier, and `anoncreds_wallet.js`. **The W3C form** (`anoncreds_w3c.js`, `anoncreds-2023` Data Integrity proofs) is a re-encoding of the same objects: values in `credentialSubject`, the rest MessagePack in the `proofValue` (`msgpack.js`), big numbers as bytes. **Revocation** (`anoncreds_revocation.js`) runs over `amcl_bn254.js`: Milagro's BN254 is Nogami's curve, NOT alt_bn128, and its pairing is bit-identical to amcl's because pairing values are hashed into the challenge. It is held to **anoncreds-rs**, which is native and built into the image mirror as `anoncreds-witness` (`tests/anoncreds-witness/`), because the spec has no vectors. The OpenID4VP mapping is this debugger's: the link secret is an `oct` JWK in the holder key slot, the credential is held as a bundle with its schema and credential definition, and a non-digit nonce is hashed to 80 bits | `docs/v0.9.6/anoncreds.md` |
| **VC Barcodes** (#480, W3C Working Draft): `vc-barcodes.html`, `client/src/vc_barcodes.js` and **CBOR-LD 1.0** in `client/src/cborld.js`. A credential printed on an ID card (a QR code beside the MRZ), inside a driver's licence PDF417, or (Appendix B, informative) in an ISO licence's DG11, signed with `ecdsa-xi-2023` (a row in `data_integrity.js` taking `extraInformation`) over the credential AND the optical data the document prints. **The published barcodes win over the draft's prose**: base45 is RFC 9285, the tag is 51997, P-384 hashes with SHA-256. CBOR-LD numbers terms as contexts load, so a different copy of a context renumbers everything after it: the three contexts are shipped. The ISO type is in no published context, so it rides in a one-term inline one. A terse status is checked with `vp_verifier.js`'s `checkBitstringStatus()`, fetched from the browser or pasted. PDF417 symbols are drawn (bwip-js) and read from pictures (@zxing/library) by `client/src/pdf417.js`. Nothing on the page is stored, the issuer key included | `docs/v0.9.6/vc-barcodes.md` |
| **Gordian Envelope** (#480, IETF DRAFTS: draft-mcnally-envelope-12 over dCBOR draft-18): `gordian-envelope.html` and `client/src/gordian_envelope.js` — a strict dCBOR codec, the digest tree, `ur:envelope`, Schnorr (BIP-340) / ECDSA / Ed25519 / ML-DSA / SSH (Ed25519, ECDSA P-256/P-384) signatures, and presentation by ELISION, which leaves the root digest and so the issuer's signature unchanged. The other obscuring cases keep the digest too: ENCRYPTED (ChaCha20-Poly1305, AAD the digest; to a content key, to X25519 or ML-KEM recipients, or under a password) and COMPRESSED (raw DEFLATE via fflate) in `gordian_envelope_crypto.js`, SSKR shares in `sskr.js`, and multi-part fountain-coded URs in `bc_ur.js`. A leaf hashes WITHOUT tag 201; a known value is a bare uint hashed as 40000(n); ECDSA signs SHA-256(SHA-256(digest)); dcbor 0.25.2 writes 65-bit negatives the draft forbids and this reads them. Held to the Rust crates' own test vectors, signatures included (their RNG and HKDF are reproduced; the sskr and ur crates' shares and parts too), and both ways to Blockchain Commons' bc-envelope-cli 0.35.0 (multi-part URs excepted: the CLI has none) (`tests/gordian_witness.js`, the mirror's `gordian-witness` image). Nothing on the page is stored, keys and passwords included | `docs/v0.9.6/gordian-envelope.md` |
| **ACDC** (#480, ToIP KERI Suite specifications): `acdc.html` and `client/src/acdc.js` (with `acdc_threshold.js` and `acdc_schema.js`) — CESR **versions 1 and 2** (v2 version strings, the quadlet-counted counter table, Number ordinals), SAIDs, KELs (icp/rot/ixn/dip/drt; numeric and WEIGHTED thresholds; next-key digests; witness receipts against bt — an event short of them is refused; delegation approved by the delegator's seal), registries (v1 `vcp`/`iss`/`rev`, backer `bis`/`brv`, v2 `rip`/`upd`/`bup` and blinded states), each anchored by a seal (v1: EXACTLY ONE, as keri-ts requires), the ACDC (v1, or v2 `acm`/`act`/`acg` whose SAID is over the **most compact form**), JSON Schema validation (`@cfworker/json-schema`, as keri-ts), aggregates and selective disclosure, edges (I2I/NI2I/DI2I/NOT, AND/OR/NAND/NOR; a revoked far node is invalid), IPEX grants. **An ACDC carries no signature**: its SAID is sealed by the registry, which the signed KEL anchors. SAIDs are checked over the bytes received, never a re-serialization — even the v2 compact form is spliced from them (Python's `4.0` is JS's `4`). Held both ways to signify-ts 0.4.1 and to keri-ts 2.2.9 / cesr-ts 2.2.1, and to the specs' vectors and keys. Nothing on the page is stored | `docs/v0.9.6/acdc.md` |
| **JSON Web Proofs and SD-CWT** (#478, both DRAFTS): `client/src/jwp.js` (JWP/JPA/JPT -15: SU, MAC and BBS, compact and CBOR) and `client/src/sd_cwt.js` (SD-CWT -09 and its Key Binding Token), wallet formats `jpt` and `sd-cwt`. Where the drafts' prose contradicts their own examples, the bytes win, and the note lists each case. `MAC-K25519`/`MAC-K448` are refused by name. An SD-CWT's Redacted Claim Hash covers the whole byte string, head included | `docs/v0.9.6/jwp-sd-cwt.md` |
| **stateful hash-based signatures** — the LMS/HSS and XMSS/XMSS^MT pane on the Digital Signature page, `hbs.js`, and the state that makes them different from every other signature here | `docs/v0.9.6/hbs.md` |
| iya-sts (the mock STS) — **run from its release image**, `ghcr.io/rcbj/iya-sts:<version>`, pulled as the image mirror's private copy, with no checkout here; `IYA_STS_IMAGE`, the companion, and how the tests load its code | `docs/v0.9.6/mock-sts.md` |
| **the debugger EMBEDDED in the mock STS** — `embedded/build.sh` and `embedded/Dockerfile`, which build the tree that service serves and forks; `DEPLOYMENT=embedded` in `client/build.js`; the two `env/embedded.js` files; the api's unix-socket listener in `common/tls_listener.js`; and `allowedAddressRanges`, the SSRF guard's allow-list mode. **The mock STS is the consumer and the file is the contract** — a renamed variable or path there breaks the other repository | `embedded/CLAUDE.md` |
| **the documentation site and its versions** — `docs/` is published by GitHub Pages from the repository root and kept PER RELEASE: the pages being written are in `docs/v0.9.6/`, and `docs/v0.9.4/` … `docs/v0.8.0/` are frozen snapshots of each release. Every link and test names the latest folder only; the old `/docs/<page>.html` addresses are committed redirects | `docs/CLAUDE.md` |
| **the user guide to the OAuth2 / OIDC workflow** — one page per family (`oauth2-grants.md`, `oidc-flows.md`) under an overview, written for somebody USING the debugger rather than changing it, with screenshots taken by the Selenium jobs themselves through `tests/doc_screenshots.js` (inert unless `DOC_SCREENSHOT_DIR` is set). An image there is named after the job's `snap()` call, so renaming a step breaks a picture | `docs/v0.9.6/oauth2-oidc/index.md` |
| **dynamic client registration and the token pages** — the collapsed registration pane on `oauth2_oidc_1.html`, plus token detail, introspection, UserInfo, JWKS, and the logout status page. The Device Authorization Endpoint row stays hidden until discovery advertises it | `docs/v0.9.6/oauth2-oidc/dynamic-client-registration.md`, `docs/v0.9.6/oauth2-oidc/related-tools.md` |
| **the user guide to the SAML workflow** — `docs/v0.9.6/saml/` (protocol, every field, tutorials with screenshots from `tests/saml_wstrust_user_guide.js`, which is not in the ordinary suite). `saml_request.html` and `saml_response.html`. Placeholders are Keycloak-shaped; iya-sts metadata is a different URL. SAML 1.1 stays in its own note. `docs/v0.9.6/saml.md` points here | `docs/v0.9.6/saml/index.md` |
| **the SAML Assertion Tool** — `saml_tools.html`. Private keys on this page are persisted, and there is no save-keypair checkbox | `docs/v0.9.6/saml-assertion.md` |
| **the SAML decoders and the certificate page** — `saml_authnrequest.html`, `saml_response_decoder.html`, `saml_cert.html`. Nothing pasted into them is stored. Every *View certificate* link opens `client/src/cert_viewer.js`'s DIALOG over its own page (Fields and PEM tabs); `saml_cert.html` is the same two tabs for a pasted certificate | `docs/v0.9.6/saml-decoders.md` |
| **the user guide to WS-Trust** — `docs/v0.9.6/wstrust/` (protocol, every field, tutorials). `wstrust_tools.html` and `wstrust_response.html`. An empty STS URL is filled with `https://localhost:8081/sts`. The pictures are taken by the same job as the SAML guide. `docs/v0.9.6/wstrust.md` points here | `docs/v0.9.6/wstrust/index.md` |
| **the user guide to GNAP** — `gnap.html`, for somebody using the debugger as a GNAP (RFC 9635) client instance. iya-sts answers GNAP at `https://localhost:8081/gnap`, which is the page's default; **Send** stays **through the API** until the user changes it, including on the static sites, where there is no api | `docs/v0.9.6/gnap-guide.md` |
| **the user guide to the XACML editor** — `xacml.html`. Every decision is made in the page's own JavaScript: no api, no PDP, no PEP container is involved, and the page ships to the static sites. A disabled policy takes part in no decision: **Try a decision** refuses it by name, and no reference finds it (#442) | `docs/v0.9.6/xacml-guide.md` |
| **the debugger as the OpenID4VP Verifier** (#364) — `vc-verifier.html`, `client/src/vc_verifier.js` and the DOM-free engine `client/src/vp_verifier.js`, reached from the role selector on `vc-presentation-0.html`. The page signs the Request Object with a certificate it makes per run; **the api only stores and serves** the `request_uri`, the `response_uri` and the root certificate the leaf's AIA names (`api/oid4vp_verifier.js`). Every check on an answer is its own row. It covers the DC API (`dc_api`, `dc_api.jwt`), the IETF Token Status List and the W3C Bitstring Status List, every Client Identifier prefix but `openid_federation` (refused by name), and a `wallet_nonce` signed live while the api holds the wallet's POST open (a wallet whose nonce is not signed in time is answered 503, never the object signed in advance) | `docs/v0.9.6/vc-verifier.md`, `docs/v0.9.6/vc-verifier-api.md` |
| **the user guide to the Verifiable Credential workflows** — issuance (`vc-issuance-{0..4}.html`), presentation as a wallet (`vc-presentation-{0..3}.html`), the debugger as the Verifier (`vc-verifier.html`) and the four VC Tools pages, for somebody USING them: a configuration reference per page group (every field, its spec, its default and where it is stored), one guide per protocol (OpenID4VCI 1.0, OpenID4VP 1.0, HAIP 1.0, SIOPv2) and per credential format and status mechanism, and tutorials whose screenshots the Selenium jobs take through `tests/doc_screenshots.js` — `tests/vc_user_guide.js` walks them against any OpenID4VCI issuer (`OID4VCI_ISSUER_URL`) and registers nothing there with `VC_GUIDE_NO_PROVISION=1`. An image is named after its `snap()` call, so renaming a step breaks a picture. `docs/v0.9.6/vc-presentation-guide.md` is now a pointer into it. The developer notes stay `docs/v0.9.6/sd-jwt-vc-issuance.md` and `docs/v0.9.6/sd-jwt-vc-presentation.md` | `docs/v0.9.6/vc/index.md` |
| **predicate queries** (#474) — `client/src/vp_query.js` (no DOM), `vc-predicates.html` (`vc_predicates_page.js`, global `vcpredicatespage`), and what the wallet and the Verifier do with them. **DIF Presentation Exchange 2.1.1's Predicate Feature is the standard part**, carried as `presentation_definition` the way the **OpenID4VP drafts** did, which 1.0 REMOVED, and every label says so. **The DCQL form is this debugger's extension**: `x_debugger_predicates`, never in `claims`, honoured only when `x_debugger_crit` lists it, so a 1.0 wallet that ignores it discloses nothing. AnonCreds proves a range in zero knowledge, an mdoc answers an age bound with `age_over_NN`, and every other format REFUSES a required predicate rather than disclose the value. The wallet's DCQL `values` matching is OpenID4VP 1.0 section 6.4.1, exactly | `docs/v0.9.6/predicates.md` |
| **JWT Tools** — `jwt_tools.html`. Signing is Web Crypto. JWKS verification covers every algorithm the page can sign. Content encryption is six `enc` values, not three | `docs/v0.9.6/jwt-tools.md` |
| **Digital Signature** — the twelve panes of `digital_signature.html` in the order the page shows them. On load the XML SignatureMethod menu gains the draft post-quantum group, and the introduction lists the same twelve panes | `docs/v0.9.6/digital-signature.md` |
| **what to implement next in OAuth 2.0 / OpenID Connect** — the ecosystem's sixty-five specifications crossed against this tree, and the argued order for the thirty-seven that are missing. **A proposal and not a record**: every "should" in it is unbuilt, and a landed item's paragraph moves into that workflow's own notes and is deleted from there, because a roadmap still listing finished work is worse than none. Two things in it are worth knowing before planning anything: coverage is graded **at each end separately**, and the cheapest work in the list is the handful of documents where the mock already implements the server half and the debugger implements nothing — `private_key_jwt`, RFC 8705 and Front-Channel Logout are all that shape. And **OpenID Federation 1.0 is not what `--federation-only` and the mock's `federation/` do** — those are pairwise relationships configured by hand; that is entity statements, trust chains and trust marks, and nothing here parses one | `docs/v0.9.6/spec-roadmap.md` |
| **the abstract data model** — `models/`, the TypeSpec source of the api's HTTP surface (all 67 operations: every route's request validator is built from it, and `GET /api-docs.json` serves it), of both services' configuration files (a misspelt key stops the api at startup and the client's build), of every browser storage key with its class (a secret, a bearer token, key material behind a checkbox), and of the embedded deployment's contract. It compiles into `common/model/`, which is **committed** and checked by `tests/data_model.js`. **A new api route gets a model, a `model.route('<operationId>')` and a recording in `tests/fixtures/api_model/` in the same commit, and a new storage key gets a declaration**, or the suite fails naming it. The schema refuses only a wrong JSON type or a missing required member; it never constrains a forwarded protocol message, which is `@passthrough` | `models/CLAUDE.md`, `docs/v0.9.6/data-model.md` |

## Overview

**The project was renamed on 2026-08-28.** It was `oauth2-oidc-debugger`,
and it is `id-proto-debugger` now — the old name described the first two of
the fifteen-odd protocols below, and stopped being accurate a long way back.
The rename reached the git remote
(`git@github.com:rcbj/id-proto-debugger.git`), this file, `README.md` and the
three `package.json`/`package-lock.json` name pairs, which are now
`id-proto-debugger-api`, `-client` and `-tests` (they were `idptools-api`,
`docker_web_server` and `idptools-tests`; nothing reads those names, and
`client/version.js` only ever touches the version field). It has NOT reached
everything else, and there a stale `oauth2-oidc-debugger` is expected rather
than a bug: the deployed sites, which keep their own names (idptools.com and
test.idptools.com), the logo file under `docs/images/` (its filename
still spells the old name), the one Medium article URL in `README.md`
— an external link, so changing it would break it — and every mention
inside iya-sts, which is somebody else's repository. The working copy
itself is still nested under a directory of the old name. Nothing about
the code, the layout or the commands changed with the name.

id-proto-debugger — a two-service web application for testing and debugging OAuth2, OIDC, SAML, WS-Trust, WS-Federation, SD-JWT VC (issuance and presentation), WebAuthn and **Kerberos v5** flows against real identity providers, issuers, verifiers, key distribution centers and security keys. It **provisions** the identities those protocols then authenticate, over **SCIM 2.0** — one endpoint at a time, or as scenario batches that create, modify and deprovision populations of users and groups and check every step against what the plan said would happen. It hands those workloads the identities they authenticate WITH, over **SPIFFE** — an X509-SVID or a JWT-SVID from a Workload API that authenticates nobody, then all forty-two SPIRE Server API methods as whoever that credential makes you. **And since 2026-08-31 it is the far end of the one protocol here that runs the other way round.** Every other family in this tree asks a question about somebody who is already there; the **Shared Signals Framework** (OpenID SSF 1.0, final September 2025) has the identity provider TELL a relying party when something changed — because SAML and OpenID Connect authenticate at one instant and the session that follows stays good for hours whatever happens next. The workflow agrees a stream, names who it is about in any of RFC 9493's eight subject identifier formats, and sends or receives RFC 8417 Security Event Tokens by RFC 8935 push or RFC 8936 poll. **SSF is the PIPE and not the vocabulary**: it defines two events of its own, both about the pipe, and CAEP (what happened to a session) and RISC (what happened to an account) are the two vocabularies spoken over it. **CAEP arrived on 2026-09-03 and RISC on 2026-09-04, so the family is complete** — eight session event types and fourteen account ones, a Profile selector that reconfigures the workflow around the chosen vocabulary, and a simulated session and a simulated account to drive them from. **The design held twice, and the second time is the one that proves it**: CAEP cost four value types in the catalogue's `checkMember()`; RISC cost NONE. Adding either was rows in `client/src/ssf_events.js`'s table, plus one model of what those rows are ABOUT — `caep_session.js` and `risc_account.js`, which are siblings rather than one generalized thing, because a session begins, is used and ends and one person has many, while an account IS the person and outlives every session on it. **A transmitter may send a Security Event Token with nobody having asked**, for a session act or an account act it observed, on a stream that agreed to be told. This debugger accepts that token from any compliant transmitter. A type this catalogue does not name is printed as the JSON that arrived. Those deliveries are the only places in this tree where an endpoint is not what starts the work. See `docs/v0.9.6/ssf.md`, `docs/v0.9.6/caep.md` and `docs/v0.9.6/risc.md`.

It also builds the **X.509** certificate authorities those protocols run on — a Root, an Intermediate and an Issuing CA, with full X.509v3 extension control — and makes real **TLS and mutual-TLS** connections with what it issues. Supports Authorization Code, Implicit, Client Credentials, Resource Owner Password, and Refresh grants, plus all three OIDC authentication flows (Authorization Code, Implicit, Hybrid).

**Kerberos is the exception to "two-service web application", and to almost everything else here.** It is not an HTTP protocol: it speaks DER over TCP and UDP port 88, so a browser cannot reach a KDC and the api acts as a guarded byte relay rather than a proxy of anything HTTP-shaped. That makes it the one workflow absent from the deployed static sites — **all six of its pages**, the decoder included: it needs no network, but it has no landing card of its own and the only route to it is a link on `kerberos.html`, which is not there either. **SPNEGO goes with them and looks like it should not**: its own exchange is ordinary HTTP, but the ticket it carries comes from a KDC on port 88 and the two pages that obtain one are not deployed, so it would be a page whose only button says "no service ticket held" for ever. `client/static_site.js` holds the list, `client/build.js` acts on it, and the landing page's two cards for this workflow — Kerberos and SPNEGO — are greyed out and unclickable on those sites. See `docs/v0.9.6/kerberos.md` and `docs/v0.9.6/spnego.md`.

**LDAP is the second exception, and it is the cleaner one.** RFC 4511 is BER over a TCP socket on port 389, so a browser cannot speak it either — and unlike Kerberos, where the protocol runs in the browser and the api merely carries the bytes, here the whole protocol lives in the **api**: `api/ldap_client.js` encodes and performs the operation and `client/src/ldap.js` never touches a socket. So `ldap.html` has no offline half at all — not even a decoder — and it is the **third page** `client/static_site.js` drops and the **third landing card** greyed out on the deployed sites. One consequence catches everybody once: the URL in its connection pane is resolved by the API, not by the browser, so `localhost` there means the machine the api runs on. See `docs/v0.9.6/ldap.md`.

**SPIFFE is the third exception, and the one that gives up the most to be
one.** Its server side is three surfaces and only the bundle endpoint is
ordinary HTTPS; the other two are **gRPC**, which is HTTP/2 with a binary
framing and its status in the trailers — `fetch` will not open an HTTP/2 stream
of its own, cannot send or read trailers, cannot see a `grpc-status`, and
cannot present the client certificate the SPIRE Server API requires. So both
live in `api/spiffe_client.js`, which vendors the SPIFFE project's and the
`spire-api-sdk`'s own protos **verbatim** into `api/protos/` because the whole
point of the dependency is that the wire matches what a real client expects.
What SPIFFE gives up that Kerberos and LDAP do not: three of its readers —
the trust bundle one (a group in the settings pane since 2026-08-26), the SVID
inspector and the SPIFFE ID checker — need **no
network at all**, and they go with the page anyway, because a page whose two
biggest panes are permanently dead is worse than a card that says why. It is
the **fourth page** `client/static_site.js` drops and the **fourth landing
card** greyed on the deployed sites. Two things about it surprise everybody
once, and both are the specifications rather than this code: the Workload API
**must not** authenticate anybody (a workload has no root of trust until that
call gives it one) while the SPIRE Server API's TCP port is mutual TLS; and a
SPIRE server's certificate carries **no DNS name**, so hostname verification
cannot apply and is REPLACED by a check on the SPIFFE ID in its URI
subjectAltName. See `docs/v0.9.6/spiffe.md`.

## Architecture

The project is split into two independent Node.js services:

- **`/api/`** — Express backend (port 4000, **https**). Proxies token endpoint calls server-side and provides a `/claimdescription` endpoint with cached IANA JWT claim metadata. It fetches URLs its **caller** chooses, so its outbound calls are governed by an address policy and **seventeen** settings in `api/env/*.js` — none of which may be dropped from a new call site. Four of its capabilities are worth knowing before adding a rule for a fifth. `POST /scim` is an ordinary fetch and needs none of its own — the SCIM page calls a SCIM server straight from the browser and works with no api at all, which is what separates it from LDAP and Kerberos. **`POST /ssf/call` is the same shape and the api's SSF RECEIVER and hosted TRANSMITTER are not**: `api/ssf_receiver.js` hosts an RFC 8935 push endpoint on the page's behalf, and it is there for the one thing in this tree a browser genuinely cannot do — not CORS and not a certificate, but the fact that **a page is not an HTTP server**, so it cannot be the far end of a push. Poll delivery has the receiver come to the transmitter and needs none of it, which is why the SSF page still ships to the static sites with the push half unavailable and says so. `api/ssf_transmitter.js` is its mirror image (#363): an SSF transmitter a receiver can DISCOVER, create its stream at and poll — iya-sts's federation relationships need one — answered for a page that still signs every SET. The other three are not HTTP fetches and reuse that policy's *decision* over a raw socket: the Kerberos relay; `POST /tls/connect`, which opens a TLS or mutual-TLS connection for the PKI page because a browser cannot choose a client certificate, cannot be given a truststore, and cannot read the handshake it made; and `POST /spiffe/call`, which carries BOTH of SPIFFE's gRPC surfaces and is the only endpoint here that connects to a **filesystem path its caller chose** — an address policy cannot judge one, so `spiffeAllowedSocketPaths` stands in its place. See `api/CLAUDE.md` before touching `api/server.js`.
- **`/api/node-ldapjs/`** — a fork of [`ldapjs`](https://github.com/ldapjs/node-ldapjs), linked here as a **submodule** on branch `master` ([`rcbj/node-ldapjs`](https://github.com/rcbj/node-ldapjs)), for the LDAP support of issue #257. It is a submodule rather than a line in `api/package.json` because **upstream is decommissioned** — its maintainer stopped the project on 2024-05-14 and said so in its README — so the fork is pinned at that final commit and there is nobody upstream to publish a fix to npm. **Nothing in this tree requires it yet**: no `require`, no `COPY`, no compose service, so an uninitialised checkout currently breaks nothing beyond what `requireApiLdapjsCheckout()` in `common/common.sh` initialises for the launchers. Treat an edit under `api/node-ldapjs/` as an edit to somebody else's checkout: `git status` reports it as a modified submodule rather than as a modified file. **It is the only submodule here** since the `sts/` one was removed on 2026-11-13, so `git submodule update --init` (no `--recursive` needed) is the whole of it.
- **`/client/`** — Express frontend (port 3000, **https**). Serves static HTML/JS pages and handles the OAuth2 redirect callback at `/callback`, forwarding query params to `oauth2_oidc_2.html`. Every protocol implementation that runs in the browser is here; see `client/CLAUDE.md`.
- **`/common/data.js`** — Shared `convertToOAuth2Format()` function used by both services to normalize grant parameters (including PKCE and custom params).
- **`/api/node-ldapjs/`** — [`rcbj/node-ldapjs`](https://github.com/rcbj/node-ldapjs) (ldapjs 3.0.7), pinned as a submodule and used **UNMODIFIED** for the api's LDAP client. iya-sts uses the same library for its embedded directory, as a submodule of ITS own repository — which reaches this tree only inside iya-sts's release image, already built. It is in `api/` rather than at the root because of npm: npm installs a `file:` dependency as a symlink and node resolves that package's own requires by walking up from where the REAL directory lives, so a copy outside the package root never reaches the `node_modules` the install just wrote (`Cannot find module 'abstract-logging'`, from inside ldapjs). And `npm install` on a `file:` dependency installs that package's devDependencies too — ldapjs's are tap and eslint, about 200 packages and a dozen advisories — which is why `api/` carries an `.npmrc` with `omit=dev` and its Dockerfile passes `--omit=dev` as well. An uninitialised submodule is an EMPTY DIRECTORY, so the build succeeds and the service dies at startup with `Cannot find module 'ldapjs'`. See `docs/v0.9.6/ldap.md`.
- **`/common/tls_listener.js` and `/common/generate_tls_cert.js`** — **the
  TLS listener both services bind with, and the one thing that makes their
  certificate.** They are in `common/` for the reason `xmldsig.js` is: both
  services listen, the decision is the same one twice, and two copies of it are
  two chances for the api and the client to end up on different schemes — which
  is not cosmetic, because an https page whose form posts to an http action is
  a form Chrome **does not submit at all**, behind a "Form is not secure"
  interstitial. `tls_listener.js` does **no cryptography**: it reads a key and
  a certificate file, or binds plain HTTP when `https` is off (the default in
  code; the stack configurations turn it on). `generate_tls_cert.js` is the ONE
  generator, and it is a **caller of `client/src/x509.js`'s `tls-server`
  profile** rather than a second certificate encoder — that module is the one
  whose output ~240 certificates in `tests/pki_x509.js` hand to OpenSSL, so it
  is the only encoder here shown to agree with somebody else's parser, and a
  dozen lines of forge boilerplate would have had none of that behind it.
  **One pair for both services**, because the mock STS pushes to the api (RFC
  8935) and therefore has to be handed the anchor in its environment before
  anything starts. `common/common.sh`'s `generateStackTlsCertificate()` runs it
  for the launchers; `./generate-tls-cert.sh` is the same thing for a bare
  `docker-compose up`.
- **`/common/xmldsig.js`** — **the** XML Signature and XML Encryption
  implementation, in `common/` because both services sign with it: ten
  browser bundles require it (staged into `client/src/` at build time the way
  `common/data.js` is) and `api/server.js` signs the SAML redirect and POST
  bindings with it. It was `client/src/xmldsig.js` until 2026-08-24, when the
  other two implementations were deleted — a private copy of the canonicalizer
  inside `saml_request.js`, and the `xml-crypto` package in the api. A
  canonicalizer is a READING of a specification, and three readings is three
  chances to disagree with the verifier at the far end, which for SAML is an
  identity provider that says only *invalid signature*. Both of the deleted
  copies had in fact already drifted: `saml_request.js`'s dropped processing
  instructions (C14N 1.0 retains them in both variants), and the api's redirect
  binding signed with SHA-256 whatever `SigAlg` it advertised. See
  `docs/v0.9.6/wsfed.md` and `tests/xmlsec_interop.js`.
- **`/models/` and `/common/model/`** — **the abstract data model**, and the
  one place the SHAPES this tree exchanges are written down: the api's HTTP
  surface (OpenAPI 3.1), both services' configuration files (JSON Schema),
  every browser storage key with its class, and the embedded contract with
  iya-sts. TypeSpec under `models/`, compiled by `models/tools/generate.mjs`
  into `common/model/`, which is committed because `api/native.js`,
  `client/build.js` and `embedded/build.sh` run where no compiler is
  installed. `api/model_validate.js` builds every route's validator from
  `openapi.json`; `common/model_config.js` holds an env file to its schema
  for both services; `client/src/secret_storage.js` takes its secret, bearer
  and key-pair lists from `storage_classes.json`. The approach is iya-sts
  v1.0.0's; none of its models or code are used. See `models/CLAUDE.md` and
  `docs/v0.9.6/data-model.md`.
- **`/client/src/jws.js`** — **the** JWS implementation (RFC 7515/7518/7797/
  8037/8812), for the same reason and with the same history: six call sites had
  their own before 2026-08-24, two of them defining the same four verification
  functions under the same four names. It is not in `common/` because no
  service outside the browser signs a JWS. It has **two crypto backends** — the
  pure-JS one, which is what lets the Digital Signature page work over plain
  HTTP and offer secp256k1 and Ed448, and a Web Crypto one that exists so the
  four workflows it absorbed emit exactly the bytes they emitted before.
  `tests/jws_engine.js` holds the two backends to producing identical output.
- **`/common/krb5/`** — the **Kerberos v5** codec and crypto, shared by the browser bundles, the api's frame checks and the test suite, because one wire codec must not exist twice. It is the only protocol implementation here that is not under `client/src/`, and eight of its modules have a counterpart in iya-sts's `kerberos/`. **They were vendored copies until 2026-11-12 and are not any more**: iya-sts #1280 made them that service's own (BUSL-1.1), the two evolve independently, the script that used to copy them across was deleted on 2026-11-13, and nothing here copies files into iya-sts. Both repositories keep the files as they are. `tests/krb5_codec_sync.js` still round-trips messages between the two and fails when they stop agreeing **on the wire**; it no longer compares their text. `krb5_spnego.js` (RFC 4178) is the one with most to lose from that disagreement — the browser encodes what iya-sts decodes and iya-sts encodes what the browser decodes, so every field crosses between the two implementations in both directions. See `docs/v0.9.6/kerberos.md` and `docs/v0.9.6/spnego.md`.
- **`/common/crypto/`** — **the central crypto module of issue #463**, and the one place the pure-JS cryptography lives: `crypto_bytes.js`, `hash_tools.js`, `symmetric_crypto.js`, `pk_encryption.js`, `pqc.js` and `hbs.js`, moved here out of `client/src` with their history (plus the facade #463 adds beside them: `crypto_provider.js` and `crypto_keys.js`, the ONE API every format layer is to call — one key representation with JWK, SPKI/PKCS#8 DER and PEM, raw and COSE_Key encodings; digests, MACs and KDFs; classical, post-quantum and hash-based signatures; ECDH/X25519/X448; AES and RSA encryption — all on the pure-JS backend, with Web Crypto an optional backend that does not exist yet; `tests/crypto_provider_engine.js` holds it to node's own crypto. Nothing calls it yet: JOSE moves onto it in step 2, XML in step 3, COSE in step 4). They are in `common/` for the reason `xmldsig.js` is — the browser bundles, the api and `tests/` all need ONE copy — and they are **staged flat into `client/src`** the way `common/krb5/` is, because the bundles still `require("./pqc")` and friends: `client/build.js` copies every `.js` file in the directory **unconditionally** (nearly every bundle reaches it through `jws.js`, `jose_jwe.js` or `key_material.js`) and removes the copies in its `finally`, `client/Dockerfile` does `COPY common/crypto/ /usr/src/app/src/`, `client/.gitignore` names each staged file (`tests/jwk_pem_encoding.js` fails on a module without its line), and `tests/Dockerfile` copies the directory both flat and to `/usr/src/common/crypto`. **In node nothing is staged**, so a checkout loading `client/src/jws.js` would die on `./pqc`: `common/crypto_resolve.js` wraps node's resolver to send such a FAILED sibling request to `common/crypto/`, and the engines' own package requires to the client's or the tests' `node_modules` (common/ has none). `tests/module_paths.js` installs it at load (`requireCryptoModule()`), as do `common/generate_tls_cert.js` and `api/otp_hid.js`. **None of the six has a DOM**, which is the whole point of each:
  - `crypto_bytes.js` is the bytes/base64/base64url/hex/PEM set that `jose_jwe.js`, `digital_signature.js` and `key_material.js` each had a copy of; `symmetric_crypto.js` is the block and stream ciphers plus the MAC constructions the Digital Signature page's three MAC panes were built on — Poly1305 forced that move, because ChaCha20-Poly1305 needs the same RFC 8439 section 2.5 implementation and two readings of it can agree with each other and be wrong together; `pk_encryption.js` is RSA, ECIES, ML-KEM and the finite-field family. `tests/crypto_engines.js` drives all three in node against the RFCs' own vectors and against OpenSSL — the only kind of check that catches an AEAD tag which is self-consistent and interoperates with nothing. The DOM half is `client/src/tool_panes.js`. See `docs/v0.9.6/encryption.md`.
  - `hash_tools.js` is **the** hash registry, and it exists because of what a browser CANNOT do: `crypto.subtle` has no SHA-3 in any browser — not one of FIPS 202's six functions, and none of SP 800-185's four. It holds FIPS 180-4, FIPS 202, SP 800-185 and the pre-FIPS Keccak padding that is not SHA-3 and is constantly mistaken for it, together with the security and post-quantum ROLE of each: SHA3-256 is ML-KEM's H, SHAKE256 is the whole of SLH-DSA-SHAKE, and only one of those two names appears in FIPS 203. Moving off Web Crypto also ended a silent defect — `crypto.subtle` does not exist outside a secure context, so on the containerized test origin that pane had no cryptography at all. `tests/hash_engine.js` drives every function against OpenSSL, `openssl mac`'s KMAC and SP 800-185's own sample values. See `docs/v0.9.6/hashing.md`.
  - `pqc.js` is ML-DSA, SLH-DSA, the composites and X-Wing for JOSE (`tests/pqc_engines.js`); its PKIX binding is `client/src/pqc_x509.js`, below.
  - `hbs.js` is **LMS/HSS (RFC 8554, RFC 9858) and XMSS/XMSS^MT (RFC 8391, SP 800-208)**, the two STATEFUL hash-based signature schemes NIST approves, and the only signature implementation in this tree written FROM THE SPECIFICATIONS — there is no LMS or XMSS in `@noble`, in Web Crypto or in node. A hash-based signature is simple to implement and unforgiving to get wrong: a dropped domain separator, a chain address written into the word the LEAF index lives in (which happened here, and only the reference vectors caught it), or SP 800-208's four-byte padding for the 192-bit parameter sets each produce a scheme that verifies against ITSELF perfectly and interoperates with nothing. So `tests/hbs_signatures.js` asserts against RFC 8554's and RFC 9858's own test cases, one vector for each of the 21 XMSS parameter sets, the XMSS reference implementation's key generation vectors and eight signatures that must not verify. **The private key changes every time it is used**: spending one one-time key twice hands an attacker the material to forge a third message, so the pane keeps the index in the private key box, rewrites it on every Sign, and has a button that does the forbidden thing on purpose. See `docs/v0.9.6/hbs.md`.
- **`/client/src/ssf_client.js`, `/client/src/ssf_events.js` and `/client/src/ssf_history.js`** — the **Shared Signals** engines, and the fourth place in this tree where the interesting half of a workflow was kept out of the page on purpose. `ssf_client.js` is the PIPE: RFC 9493's eight subject identifier formats with their CLOSED member sets, SSF's complex subject, the RFC 8417 SET envelope, stream configurations, and both deliveries. `ssf_events.js` is the VOCABULARY and is **the one file CAEP and RISC changed** — twenty-two rows later, `ssf_client.js` still names no event type anywhere, and if a function in it ever grows a branch naming one that separation has gone wrong. `ssf_history.js` is the two histories. Beside them, `caep_session.js` and `risc_account.js` are what the two vocabularies' rows are ABOUT — a session and an account — which is not vocabulary and cannot be derived from a catalogue. **None has a DOM**, which is what lets `tests/ssf_engine.js` drive the whole of it in node — and the defects that matter in this protocol are never crashes: a subject identifier with an extra member (which every conforming receiver MUST reject and which looks perfectly fine in a log), an `exp` on a SET (RFC 8417 section 4.1.4 forbids one), `events_requested` read back as `events_delivered` so a receiver waits for types nothing will send, a delivery method spelt `push` rather than `urn:ietf:rfc:8935`. **The subject grammar is deliberately NOT shared with the mock**, which has its own: a grammar is a READING, and if both ends read one implementation a misunderstanding they share is one neither can see. Every signature goes through `jws.js`, so the post-quantum algorithms are there for nothing — and a SET is the document in this application most worth signing that way, because it records that something HAPPENED and is read long after it was written. See `docs/v0.9.6/ssf.md`.
- **`/client/src/scim_client.js` and `/client/src/scim_scenarios.js`** — the **SCIM 2.0** engines, and the third place in this tree where the interesting half of a workflow was kept OUT of the page on purpose. `scim_client.js` composes every request RFC 7644 defines, applies the seven authentication schemes, and generates a User carrying every optional attribute RFC 7643 section 4.1 has; `scim_scenarios.js` turns "create ten users, put them in a group, change five and delete the lot" into a list of steps each carrying its own EXPECTATION, which is what makes a 409 on a duplicate `userName` a **pass**. **Neither has a DOM**, which is what lets `tests/scim_engine.js` drive the whole of it in node against the RFCs' own text — the only kind of check that catches a double-encoded id (a 404 that reads exactly like a deleted user) or a wrong Digest hash (a 401 that reads exactly like a wrong password). Digest is implemented here for all three registered algorithms and NONE of them is Web Crypto, which has neither MD5 nor SHA-512/256. See `docs/v0.9.6/scim.md`.
- **`/common/spiffe/` and `/api/protos/`** — the **SPIFFE** halves that are not
  a page. `spiffe_id.js` is the ID grammar and `spiffe_bundle.js` reads a trust
  bundle document; both are DOM-free and both live in `common/` because the
  api, the browser bundle and `tests/` all need them, and a grammar implemented
  three times is a grammar that disagrees with itself. The grammar is
  **stricter than a URL parser** in four ways that each produce an identifier
  looking perfectly fine in a log — a trust domain is lower-case and
  `new URL()` lower-cases a host for you, hiding it — and the bundle reader's
  one consequential rule is that a JWK with no `use` is one a consumer MUST
  IGNORE, so a bundle of them **verifies nothing** and reports no error
  anywhere. `api/protos/` is 21 `.proto` files vendored VERBATIM, byte-identical
  to iya-sts's copies (read out of its release image's tree), which
  `tests/spiffe_engine.js` compares file by file: an edit to one would make
  this debugger agree with that mock and interoperate with nothing. See `docs/v0.9.6/spiffe.md`.
- **`/client/src/x509.js` and `/client/src/key_material.js`** — the **X.509 / PKI** pair, and the one place in the tree where a client module was extracted *out* of a page rather than written for one. `key_material.js` is the bottom third of `jwt_tools.js` — key pairs, PEM↔JWK, and the PEM/DER/JWK/PKCS#12 export matrix — moved so that the PKI page has the same pane rather than a second implementation of it; `jwt_tools.js` is now a caller and is 340 lines shorter. `x509.js` is certificate authoring: the profiles, every X.509v3 extension, issuing, describing and chain checks. Neither has a DOM, which is what lets `tests/pki_x509.js` drive ~240 certificates through the real encoder in node and hand every one of them to **OpenSSL** — the only kind of check that catches an encoding that is wrong and self-consistent, of which `docs/v0.9.6/pki.md` records five that were real. See `docs/v0.9.6/pki.md`.

- **`/client/src/pqc_x509.js`** — the **PKIX binding of the post-quantum algorithms**, and it is a third module rather than more rows in `pqc.js` because the same algorithm is a different set of BYTES in the two worlds: a JOSE ML-DSA key is an AKP JWK whose `pub` is base64url, and an X.509 one is a `SubjectPublicKeyInfo` whose BIT STRING is the same octets with no wrapping at all. It carries the OIDs and encodings of **RFC 9881** (ML-DSA), **RFC 9909** (SLH-DSA) and **RFC 9935** (ML-KEM, which signs nothing and is therefore a SUBJECT key only), and **Composite ML-DSA** from draft-ietf-lamps-pq-composite-sigs-19 — sixteen of its eighteen algorithms, the two brainpool ones being absent because the curves are in no library here and inventing one is not on. Two things surprise everybody once and both are the specifications: the private key is an ASN.1 **CHOICE** whose three arms (`seed`, `expandedKey`, `both`) are all legal, the RFC recommends the first and OpenSSL 3.5 writes the third — so this writes `seed` and reads all three; and the composite's ECDSA half keeps its `0x04` point prefix and uses a DER signature here while JOSE does neither, which is three one-line differences that each produce a signature nothing else verifies. **No DOM**, so `tests/pki_pqc_x509.js` drives every path in node and hands the result to **OpenSSL 3.5 through node's own crypto** rather than to the `openssl` BINARY, whose version nothing here pins — an Ubuntu 22.04 host has 3.0, which has no post-quantum algorithms at all and refuses an ML-DSA certificate with a message about OpenSSL rather than about the certificate. See `docs/v0.9.6/pki.md`.
- **iya-sts** (the mock STS, compose service `sts`) — the Security Token Service the test suite runs against (OAuth2 AS, OIDC OP, WS-Trust, **WS-Federation IdP**, OID4VCI issuer, OID4VP verifier, DID publisher, Kerberos KDC, LDAP directory, SPIFFE, and a **TLS / mutual-TLS** sign-in on its main port). **Its code is not in this repository, and since 2026-11-13 neither is a checkout of it**: [`rcbj/iya-sts`](https://github.com/rcbj/iya-sts) was the `sts/` submodule until then, and every compose file now runs its published release image, `ghcr.io/rcbj/iya-sts:<version>` — a public package, which the stacks pull as the PRIVATE copy in this repository's image mirror, `ghcr.io/rcbj/id-proto-debugger/mirror/iya-sts:<version>`, refreshed from that release by the Mirror Images workflow. **`IYA_STS_IMAGE` is the knob, and its default in `docker-compose-run-tests.yml` is the one place the release is named**; the other compose files repeat it (compose has no include for a default) and `tests/image_mirror_coverage.js` fails when one disagrees. iya-sts's **companion** (its click-through demos) has no image of its own, so it is built from that repository's matching tag INTO the private mirror (`.github/image-mirror-builds.txt`, `.github/scripts/mirror-builds.sh`) and pulled as `iya-sts-companion:v<version>` (`IYA_STS_COMPANION_IMAGE`), held to the same release by the same test. **Jobs that load iya-sts's modules in process** (the Kerberos codec cross-check, the mock-KDC jobs, the bbs-2023, WebAuthn and SPIFFE-proto comparisons) load them from that image's compiled tree: the tests image copies `/usr/src/sts` in (`COPY --from=iyasts`), and a host run copies it once into a cache keyed by the image (`iyaStsTree()` in `tests/module_paths.js`, `tests/tools/iya-sts-tree.js`, `warmIyaStsTree()` in `common/common.sh`); `MOCK_STS_DIR` points them at a working copy instead, with a warning. When the tree cannot be had those jobs FAIL naming the image rather than skip. A change to iya-sts is made in iya-sts and reaches here as a new release and a bumped default. Since 2026-08-19 its **`/admin` console has a management API beside it at `/admin-api`** — the same pages and the same forms over JSON, with a generated OpenAPI 3.1 document at `/admin-api/openapi.json` and an explorer that calls it at `/admin-api/docs` — which is how a test pins what that service issues without driving a form. **It was unprotected like everything else there until the 2026-09-09 bump and is not any more**: every call into it presents an OAuth 2.0 access token audienced to that API, carrying `admin:read` to read and `admin:write` to write, minted by the seeded `sts-api-client` client — whose secret this repository's launchers pin per run (`ADMIN_API_CLIENT_SECRET`, generated in `common/common.sh`) because it is otherwise readable only THROUGH the API it unlocks. `tests/tools/admin-api-token.js` mints one and `tests/tools/attach-admin-token.js` puts it on the fifteen jobs that drive that API; `adminApi.authRequired=false` restores the open API exactly. **The tests that drove the `/admin` console left this repository's suite on 2026-08-28** — they assert things about iya-sts rather than about this debugger, so they are iya-sts's now. See `docs/v0.9.6/mock-sts.md`.
- **`/waltid/`** — walt.id's own `issuer-api2` and `verifier-api2` containers, behind CORS proxies, for interoperability testing. See `waltid/CLAUDE.md`.
- **`/keycloak-wsfed/`** — A dedicated Keycloak 8.0.1 side-car carrying the cloudtrust `keycloak-wsfed` extension, because the main stack's Keycloak 26.x has no WS-Federation support at all. Since 2026-08 the mock STS answers that profile too and **every WS-Federation case runs against both**; they are complementary, not redundant — the side-car is somebody else's implementation, and the mock is the one that reads what the debugger sends. See `keycloak-wsfed/CLAUDE.md` and `docs/v0.9.6/wsfed.md`.
- **`/extension/`** — a **read-only** browser extension that observes `navigator.credentials` on one origin you arm it for and hands the artifacts to the WebAuthn pages. It never alters a ceremony and never starts one, and it will not name an RP ID it does not own — an extension that could would be a working defeat of WebAuthn's phishing resistance. The builds are generated (`extension/build.js`, called by the launchers), not committed. See `docs/v0.9.6/webauthn.md`.
- **`/infra/`** — Terraform and the Lambda@Edge handlers for the static deployments, which is how two protocols get an IdP's **POST** back to a site with no backend. See `infra/CLAUDE.md`.
## Running the App

```bash
# Once per checkout. ONE submodule: api/node-ldapjs, the LDAP library the api's
# client uses. An uninitialised submodule is an EMPTY DIRECTORY, so the api
# image builds and the container dies at startup with `Cannot find module
# 'ldapjs'`. The test launchers do this themselves; a bare docker-compose build
# does not. iya-sts is NOT a submodule (since 2026-11-13): every compose file
# runs the image mirror's private copy of its release image,
# ghcr.io/rcbj/id-proto-debugger/mirror/iya-sts:<version> (IYA_STS_IMAGE).
git submodule update --init

# A checkout from before 2026-11-13 still has an sts/ directory (and
# .git/modules/sts) after it pulls this: git removes a gitlink, not the
# working tree a submodule left. Nothing here reads it; delete it when
# convenient (`git submodule deinit -f sts` first, if it is initialised).

# Once per checkout: the TLS pair the api and the client serve. Both refuse to
# bind without one. See the note below the block.
./generate-tls-cert.sh

# Start all services (api + client + sts)
CONFIG_FILE=./env/local.js docker-compose up

# Rebuild images first
CONFIG_FILE=./env/local.js docker-compose build
```

**Generate the TLS certificate first**, once per checkout — the api and the
client both serve **https** and refuse to bind without one:

```bash
./generate-tls-cert.sh
```

It writes `./generated-tls`, which the compose files mount and `.gitignore`
covers. The four test launchers do this themselves
(`generateStackTlsCertificate()` in `common/common.sh`); only the bare
`docker-compose up` above needs the script. Skip it and both services exit at
startup naming the file they could not read — deliberately, because a service
that invented a key pair of its own would be up and serving something nothing
else in the stack trusts.

**It is a THREE-CERTIFICATE HIERARCHY, and which file you trust is the point.**
A Root CA, an Issuing CA beneath it, and the leaf the two services present —
from `client/src/x509.js`'s own `root-ca`, `issuing-ca` and `tls-server`
profiles, which are three of the fifteen the PKI page offers, used unwrapped.
It was one self-signed leaf until 2026-09-01.

| File | What it is |
|---|---|
| `./generated-tls-ca/stack-tls-root.pem` | the Root CA. **Trust this one.** |
| `./generated-tls-ca/stack-tls-issuing.pem` | the Issuing CA under it |
| `./generated-tls/stack-tls-cert.pem` | leaf + issuing + root, as served |

**The CA is REUSED between runs and the leaf is not, which is the whole
reason it exists.** A trust decision names a KEY — an accepted interstitial, an
imported anchor, a pinned SPKI — so while the only key was the leaf, every one
of them was void the next time the script ran. Re-running now issues a fresh
leaf from the same root, so a root already in your browser or OS store keeps
working and there is nothing to accept again. `./generate-tls-cert.sh
--rotate-ca` throws the CA away and starts over, invalidating that trust on
purpose.

The CA lives OUTSIDE `./generated-tls` because compose bind-mounts that
directory into the api and the client, and the root's private key — the one a
developer has told a browser to trust, which can mint a certificate for any
name at all — has no business in a container that never signs anything. It is
`0600`, host-only, and `.gitignore` covers `generated-tls-ca/` as well.

**The mock STS serves that same leaf, which is what makes it ONE warning rather
than two.** It issued its own self-signed certificate at every start and
published it from `GET /tls/server-certificate` for a caller to fetch and trust
— which works, and costs a second anchor on a third origin, replaced on every
restart. The leaf's subjectAltNames now carry that service's own
`tls.hostnames` defaults (`sts`, `sts-mock`, `sts.example.com`) beside
`localhost`, `client` and `api`, and the three compose files mount the pair and
set `STS_TLS_CERT_FILE` / `STS_TLS_KEY_FILE`. One supplied pair reaches EVERY
one of that process's TLS sockets, because they share one: 8081 under
`global.https`, the directory's LDAPS listener on 636, and the embedded
debugger's listener. **It was four until 2026-09-16**, the other two being that
service's own TLS/mutual-TLS listeners on 8443 and 9443, which it deleted: the
main port already asked every connection for a client certificate and required
none (RFC 8705 needs one asked for at the token endpoint), and refusing at the
handshake the way 9443 did is a property of a SOCKET that cannot be had on a
port every other protocol answers on. What a client certificate is worth is
decided where it is USED now, and `GET /tls/sign-in` is what turns a verified
one into a session. `docs/v0.9.6/pki.md` records what that cost
`tests/pki_mutual_tls.js`. The iya-sts half is `tls.certificateFile`
/ `tls.keyFile` in its `tls/tls_server.js`, which falls back to the self-signed
certificate when they are unset — so a bare `docker run` of that image is
unchanged. `api/sts_truststore.sh`'s `STS_CERT_URL` fetch is now redundant on
this stack (the api verifies the mock from the shared root alone, which was
checked) and is left in place, because it is still the right bootstrap for a
mock that generates its own.

**Nothing downstream had to change**, because `stack-tls-cert.pem` is a
*bundle*: a server sends it as the chain, and a truststore consumer finds the
root inside it. So `STACK_TLS_CA_FILE` is still that same file,
`NODE_EXTRA_CA_CERTS` still names it in both compose files, and the SPKI pin is
still the leaf's — everything that reads a certificate out of that file takes
the first one.

Access the app at `https://localhost:3000`. Until the root is trusted a browser
shows an interstitial; `./generate-tls-cert.sh` prints both fingerprints, the
root's first.

**Or accept it on BOTH ports, and the second one is the trap.** Trusting the
root once is the way out of this paragraph; what follows is what happens when
you have not. The api is a different ORIGIN, and a certificate exception is per
scheme, host AND port — so clicking through the interstitial on
`https://localhost:3000` does nothing for `https://localhost:4000`, which you
are never shown an interstitial for because no tab ever navigates there. Every
call the page makes to the api then dies in the TLS handshake, and a preflight
that got no response is reported by the browser as **a CORS error**: "Response
to preflight request doesn't pass access control check", or a bare
`TypeError: Failed to fetch`. The api's CORS is not
involved and is very likely correct — `resolveAllowedOrigins()` in
`api/server.js` builds the allow-list from `uiUrl`, and `curl -k -X OPTIONS`
against the endpoint with an `Origin:` header will show the right
`Access-Control-Allow-Origin` while the browser still refuses. Visit
`https://localhost:4000/claimdescription` once and accept it there too; it
answers 200, so a clean load is the confirmation. **Regenerating the pair voids
both exceptions**, and the UI's is re-granted the moment you load the page while
the api's is not — which is why this arrives as a CORS failure that started on
its own, naming a header nobody changed. Since the leaf is issued from a root
that outlives it, trusting that root ends this failure mode rather than
postponing it, and it is the only route that works for **Firefox**, which
carries its own NSS store on every platform and has no equivalent of Chrome's
`--ignore-certificate-errors-spki-list`.

**One pair for both services, and the reason is the mock STS.** It PUSHES to
the api — RFC 8935 Shared Signals delivery — so that container is handed the
api's anchor in its environment, which is impossible for a certificate a
service generates at its own startup. `common/generate_tls_cert.js` makes it,
and it is a caller of this project's own `client/src/x509.js` (`tls-server`
profile) rather than another certificate encoder: that module is the one whose
output ~240 certificates in `tests/pki_x509.js` hand to OpenSSL, so it is the
only encoder here shown to agree with somebody else's parser.
`common/tls_listener.js` is what both services bind with, and it does no
cryptography at all — it reads the file.

## Containers run as non-root

**Every image this repository builds runs as an unprivileged user**, and each
Dockerfile ends with the block that makes it one: `api`, `client`, `deploy`,
`infra`, `tests` and `shibboleth-idp` as `appuser`, `keycloak-wsfed` as
`jboss`, all at **uid/gid 10001**. Root is used for the BUILD — packages, `/usr/local`, nvm — and dropped
before the `ENTRYPOINT`/`CMD`. `HOME` is set explicitly beside each `USER`,
because Docker does not derive one from it and npm, the AWS CLI and Chrome all
write there.

**10001 rather than the conventional 1000, deliberately**: `ubuntu:latest`
already ships an `ubuntu` account AT 1000, so taking that number would mean
deleting or renaming a stock account in five images.

**iya-sts is the exception in one direction only.** Its image is iya-sts's
release, not this repository's, and it already runs as **uid 10001**; it binds
88 (TCP and UDP), 389 and 636 — all privileged. The two bridged stacks
(`docker-compose.yml`, `docker-compose-run-tests.yml`) keep that uid and set
`sysctls: net.ipv4.ip_unprivileged_port_start: 0`, which is per network
namespace and so lowers the bar inside that container alone. The
host-network stack (`keycloak-tests.yml`) cannot set a
per-namespace sysctl from a container, so there it runs as `user: "0:0"`. The
reason is the SPIRE Server API's Unix socket, which the tests container dials
and which reads as a protocol failure when it goes wrong: since iya-sts
27b81c5 (2026-09-12) the mock chmods that socket **0600** once bound, because
it is the trusted `local` entity, and `connect(2)` needs WRITE — so a root
mock refused the tests container with an EACCES that `spiffe_protocol.js`
reports inside a gRPC error. Until the 2026-09-15 bump the fix was `umask
0000` through an `entrypoint:` wrapper; a chmod ignores the umask, so the
same uid on both sides is the arrangement now, and the socket's volume is a
tmpfs owned by 10001 (Docker makes a plain named volume root:root, where a
uid-10001 mock cannot bind).

**Two host directories are bind mounts the containers WRITE**, and the
launchers now create them mode 0777 before compose is called:
`./tests/report` (`docker-run-tests.sh`) and `./coverage` plus
`./tests/report` (`run-coverage.sh`). Matching the UID instead was not
available — a developer here is 1000 and a GitHub Actions runner is 1001, and
one image cannot be right for both — and Docker creates a MISSING bind-mount
source itself, as root, which is how this worked while the containers were
root. Both directories are gitignored build output, rewritten every run. The
`sudo chown` steps in `.github/workflows/tests.yml` still run and are simply no
longer load-bearing.

Third-party images: `quay.io/keycloak/keycloak` already declares `USER 1000`;
`postgres` **must not** be given a `user:` (its entrypoint is root only long
enough to create and chown PGDATA on a fresh volume, then drops to `postgres`
with gosu — pin a user and `initdb` fails on a directory it cannot write); the
two walt.id images and the two `node:24.22.1-alpine` CORS proxies get a `user:` in
the compose files, since Jib and the node image both default to root.

## Running Tests

Tests use Selenium WebDriver with Chrome. A Keycloak test IdP is spun up automatically.

```bash
# Full battery of tests entirely in containers
./docker-run-tests.sh

# The jobs run in a POOL — TEST_CONCURRENCY at a time, defaulting to one less
# than the machine's cores and held between 2 and 4. It reaches every launcher,
# the two CONTAINERIZED ones included, and there it crosses TWO boundaries:
# docker-compose-run-tests.yml substitutes it into the tests service, and
# common/common.sh forwards it past `sudo`, which empties the environment and
# passes only what COMPOSE_FORWARDED_VARS names. Both halves are needed — until
# 2026-08-27 only the first existed, so this line reached compose as EMPTY and
# the pool sized itself from the container's cores with no warning anywhere.
# tests/compose_env_forwarding.js now fails when a variable a compose file
# reads is not forwarded. TEST_CONCURRENCY=1 restores the old one-at-a-time run
# with live streamed output, which is the first thing to try when a job fails
# in the pool and passes on its own. What must not overlap is declared in
# JOB_LOCKS at the top of tests/run-report.js — read tests/CLAUDE.md before
# adding a test that configures a shared service.
TEST_CONCURRENCY=6 ./docker-run-tests.sh
TEST_CONCURRENCY=6 ./run-coverage.sh

# Each job is spawned in a PROCESS GROUP of its own and the whole group is
# killed when the job ends — passing or failing. A browser job is node ->
# chromedriver -> chrome and one headless Chrome is ~15 OS processes, of which
# only the first is the runner's child; before 2026-08-26 a test that died
# without reaching driver.quit() left the whole browser resident, and a run of
# this suite left 559 Chrome processes behind and cost a reboot. A watchdog
# (TEST_JOB_TIMEOUT_MS, default 900000 — 15 minutes; 0 disables) additionally
# kills a job's tree if it never exits. See tests/CLAUDE.md — and note that
# `process.exit()` in a catch SKIPS the finally that quits the driver, which
# is the bug that made the backstop necessary.
# It is forwarded to the containerized launchers the same way TEST_CONCURRENCY
# is, so it works on all of them.
TEST_JOB_TIMEOUT_MS=300000 ./docker-run-tests.sh

# HOW LONG A BROWSER WAIT MAY TAKE. `waitTime` in tests/env/*.js is the
# timeout every driver.wait() in the suite is given and it is 2000ms, which
# is right for these bundles and not for the Istanbul-INSTRUMENTED ones
# ./run-coverage.sh serves to a pool of jobs on a four-core runner — on
# 2026-09-01 that took one job of 289 red on a two-second wait for a field
# after a redirect, i.e. it reported the page's LOAD TIME as an assertion
# about the page. That launcher therefore exports 10000 of its own; this is
# how any run overrides it. A wait is a TIMEOUT and not a sleep, so raising
# it costs a passing run nothing and only lets a broken job take longer to
# fail. Forwarded past sudo and into compose exactly as the two above are.
TEST_WAIT_TIME_MS=10000 ./docker-run-tests.sh

# The focused modes of ./docker-run-tests.sh (below) do not re-implement the
# jobs — each names a subset of the jobs
# tests/run-report.js already builds (TEST_SELECT, `selectJobs()` there), starts
# only the services that subset needs (`--wait`ed, `--no-deps`), runs the
# tests container with `compose run`, and LEAVES THE STACK UP. Also there:
# --keep-stack (the full suite, left up), --saml-dev and --sts-url=<base>
# (docker-compose-run-tests-external-sts.yml). A browser on the HOST reaches
# iya-sts at https://localhost:8081, but the debugger's pages are built for
# the compose names and need `127.0.0.1 client api sts keycloak` in /etc/hosts.
./docker-run-tests.sh --keep-stack

# ONE JOB, OR A FEW, against the whole stack, and as often as it takes to
# catch a flake. --select takes run-report.js's TEST_SELECT selectors (a bare
# --select reads TEST_SELECT from the environment); --repeat=<N> runs them N
# times against the same stack, every run even after a failure, and says how
# many failed. Both tear the stack down at the end (a stack left up collides
# with the next run's fixed container names) unless --keep-stack is given as
# well; the last line printed says which happened.
./docker-run-tests.sh --select=caep_page.js --repeat=10

# Against a site that is ALREADY DEPLOYED, with everything on the other side
# of each protocol started locally
./remote-run-tests.sh [base-url]

# Just the FEDERATED sign-ins. `=single` is ONE hop — an OIDC application in
# the trust realm `federation-realm-1`, authenticated over SAML 2.0 in
# `federation-realm-2`. `=chain` is TWO hops and THREE protocols: an
# application in `federation-realm-3`, SAML 2.0 on to `federation-realm-4`,
# which has no password box of its own and federates AGAIN over
# WS-Federation to `federation-realm-5`, where the only password field in
# the chain is drawn. That makes realm 4 a pure IDENTITY BRIDGE, and the
# attribute that makes it one — `fedAuthnMechanism` on its
# identity-provider-side relationship — is what that case exercises.
# `=both` is the default; the realms are disjoint so either runs alone.
# `=matrix` is the GRID: every combination of the two protocol layers and of
# how the far realm authenticates — five application protocols (oidc, oauth2,
# saml2, saml11, wsfed) by five federation protocols (the same five) by two
# mechanisms (password, webauthn), less the one `=single` already drives, so
# FORTY-NINE points. It has its own pair of realms (federation-matrix-1 and
# -2) and shares nothing with the two above. `=matrix:<app>/<fed>/<mech>` runs
# ONE point, which is how a failing combination is reproduced (the browser
# is headless in the tests container; to WATCH one, run
# tests/federation_matrix_sso.js -b by hand against the kept stack). The
# ordinary suite runs those forty-nine as pooled jobs; this mode runs them in
# order (TEST_CONCURRENCY=1), for a live stack to look at afterwards.
# SPNEGO is deliberately not a third mechanism yet, and since the 2026-08-27
# sts/ bump the reason has NARROWED to one: the acceptor IS wired to a
# session now (/authn/spnego calls startSession(), and a relationship can
# carry fedAuthnMechanism: spnego), so what is left is where a HEADLESS
# browser gets a ticket and an allow-listed host to send it to. Twenty-five
# further points are deferred rather than faked. See tests/CLAUDE.md.
# Every realm is a logical copy of the ONE mock STS told apart by a path
# prefix, so this is client + api + the mock and nothing else. It leaves the
# realms configured on a running stack, which is where the sign-ins it just
# performed are visible: /admin on any of them. The single-hop case replaced
# the mock's own three-container `federation-e2e/` on 2026-08-26 — trust
# realms made the extra containers unnecessary.
./docker-run-tests.sh --federation-only[=single|chain|choice|both|matrix]
./docker-run-tests.sh --federation-only=matrix:wsfed/oauth2/webauthn

# The containerized stack again, under Istanbul/c8 instrumentation
./run-coverage.sh

# Just the WS-Federation test, against BOTH its identity providers, with only
# api + client + the mock STS + the Keycloak side-car. `=sts` or `=keycloak`
# narrows it to one; `=sts` skips the twenty-second WildFly boot entirely.
./docker-run-tests.sh --wsfed-only[=keycloak|sts|both]

# The SAML 2.0 SSO and Single Logout jobs against Keycloak, iya-sts or both;
# the sts half adds the four SAML 1.1 jobs.
./docker-run-tests.sh --saml-only[=keycloak|sts|both]

# The three-tier delegation chains — a sign-in, then two hops through a middle
# tier — with only api + client + the mock STS. THE SAME SCENARIO IN TWO
# PROTOCOL FAMILIES, because the delegation register and the map drawn from it
# are ONE model for both. `=oauth` is an OIDC sign-in as webapp1 then two RFC
# 8693 exchanges as apigw1 and esb1, where the audience travels in an `aud`
# claim. `=wstrust` is a SAML 2.0 HTTP-POST sign-in as portal1, then two
# WS-Trust hops to https://esb.example.com and https://soap1.example.com, where
# the audience travels in the assertion's <saml:AudienceRestriction> — which
# says exactly what `aud` says — and it runs TWICE, once carrying
# <wst:OnBehalfOf> (impersonation) and once <wst14:ActAs> (composite
# delegation). `=both` is the default; the two use different people and
# different applications, so the pictures stay separate. It all LEAVES THE
# DELEGATION MAPS BEHIND as SVG under tests/report/<run>/delegation/, which is the
# only way to see those pictures at all: the mock's delegation register is in
# memory and dies with the container.
./docker-run-tests.sh --delegation-only[=oauth|wstrust|both]

# Kerberos against a REAL Windows Server 2025 domain controller, spun up on AWS
# and destroyed afterwards. Needs AWS credentials and node — no docker,
# no local stack, because the test loads the api's relay modules in-process and
# opens the socket itself. `=capture` refreshes the recorded exchange that
# tests/krb5_windows_vectors.js asserts offline on every ordinary run; `=both`
# does the test then the capture. THIS IS THE ONE COMMAND HERE THAT COSTS
# MONEY — it is not free tier, because a forest promotion needs more than the
# 1 GiB a t3.micro has. Teardown is on an EXIT trap and runs even when the test
# fails. See infra/terraform-krb5/README.md.
./docker-run-tests.sh --krb5-real-dc[=test|capture|both]
```

`tests/CLAUDE.md` describes what each test file covers, what gates or skips it, and the environment hazards every browser test has to handle — Web Crypto's secure-context requirement, `--headless=new`, waiting on content rather than elements, and the rest. **Read it before writing or changing a test**; each of those hazards has already cost a run, and each fails in a way that names something other than itself.

**Every launcher pulls everything from ghcr.io, and it is PRIVATE — run
`docker login ghcr.io` once.** Since 2026-09-27
`docker-compose-run-tests.yml` takes every third-party image (Postgres,
Keycloak, walt.id, node) AND every base image the six Dockerfiles it builds
name in a `FROM` from private copies under
`ghcr.io/rcbj/id-proto-debugger/mirror/`, because a reset connection to
auth.docker.io took a scheduled run down three seconds in. The `FROM`s are
redirected by each build's `additional_contexts` (BuildKit resolves a named
context before any registry). Images with no upstream are BUILT into the
mirror rather than copied — the Shibboleth side-car's two pinned archives and
iya-sts's companion, from that repository's tag — by
`.github/scripts/mirror-builds.sh` from `.github/image-mirror-builds.txt`, so
a run downloads no archive and fetches no source; `infra`, `deploy` and
`embedded` take ubuntu from the mirror with `--build-context` wherever they
are built, and `tests/image_mirror_coverage.js` fails on a remote build
context and on any build-time download that is not in its shrinking
`KNOWN_FETCHES` list (apt-get and npm are not counted). The list is `.github/image-mirror.txt`, filled by the
**Mirror Images** workflow (weekly refresh, and a `missing`-only pass at the
start of every `tests.yml` run), and `tests/image_mirror_coverage.js` fails when
a `FROM` or an `image:` is not covered, and when the compose files name
different iya-sts releases. **Since 2026-11-13 the same holds for every stack
and for iya-sts's own image**: `docker-compose.yml` and
`keycloak-tests.yml` carry the same `x-mirror-contexts` block and mirror
`image:` paths, iya-sts's release is pulled as the mirror's copy
(`iya-sts:<version>` in the list), and `tests/image_mirror_coverage.js` holds
all three files to it. The remote launcher checks the login with
`requireGhcrMirror()` too. What the stack builds is named
`${IMAGE_REGISTRY}/<name>:${IMAGE_TAG}` (default
`ghcr.io/rcbj/id-proto-debugger/…:latest`) and `tests.yml` pushes it, under the
commit and the branch. `requireGhcrMirror()` in `common/common.sh` checks the
login first and prints the two commands; under `sudo` it is ROOT's login that
counts. `IMAGE_MIRROR`, `IMAGE_REGISTRY` and `IMAGE_TAG` are forwarded past
sudo like the rest.

There is no linting toolchain configured in this project.

## Configuration

Environment-specific config files live at:
- `/api/env/{local.js,test.js,docker-tests.js}`
- `/client/src/env/{local.js,test.js,docker-tests.js}`

The active config is selected via the `CONFIG_FILE` environment variable. For local development, this is `./env/local.js`.

## Versioning

The app version is **M.N.P.B**: `M.N.P` is the release, from the repo-root `VERSION` file (currently `0.9.0`), and `B` is a per-build number generated by `client/version.js` (the UTC build instant, `YYYYMMDDHHMMSS`, or `BUILD_NUMBER` if set). **It was M.N.B until 2026-11-13**, with a two-part `VERSION`, so older tags read `0.9.20261113235457`; those stay where they are. It is stamped at build time — `client/Dockerfile` runs `node version.js --stamp public`, and `client/build.js` writes `dist/version.json` — then substituted into the `{{VERSION}}` / `{{BUILD_INFO}}` placeholders in the footer partial and the error pages (by `build.js` at build time, by `server.js` at request time). `version.json` carries `release` (M.N.P) and `patch` beside the old fields. The four `package.json` files (`api`, `client`, `models`, `tests`) carry the release exactly — a valid semver, which M.N.P.B is not. The build workflows tag each build `M.N.P.B` once and force-move a floating `M.N.P` tag to it (the floating tag was `M.N` before the change, and `0.9` no longer moves). The browser extension's manifest `version` can hold only four integers under 65536, so it is `M.N.P` plus the build's day counted from 2020-01-01, and the full string is its `version_name`. `sts/package.json` is NOT one of the manifests since the submodule was pinned to iya-sts's `v1.0.0` tag on 2026-11-12: that repository versions its own releases, so its manifest says which IYA STS release is pinned, and `--sync-manifests` must not rewrite it. Bump a release by editing `VERSION`, then `node client/version.js --sync-manifests`; `--check-manifests` reports drift and `build.js` warns about it.

## Style Notes

There is no linter here (see *Running Tests*), so nothing enforces any of the
following. That is exactly why it is written down: these three rules have had to
be re-applied across the tree more than once, and each pass is only necessary
because a new call site did not follow them in the first place. Apply them to
code you write **as you write it**, not as a later sweep.

- **Every function is entered and left out loud.** A function begins with
  `log.debug("Entering NAME().")` and ends with `log.debug("Leaving NAME().")`,
  where `NAME` is the function's own name — so a grep for `Leaving foo()` finds
  the one function it names. A function with early returns logs `Leaving` before
  **each** of them, not only at the bottom; a `Leaving` that a `return` can jump
  over is worse than none, because the absence in a log then reads as a hang.
  `log` is the module's own `bunyan` logger, created at the top of the file with
  the level read from `CONFIG_FILE` inside a `try`/`catch` that falls back to
  `"info"` — every module already has one; copy the block from a neighbour.
  **Five places cannot reach bunyan** and carry a console-backed `log` of the
  same shape instead, each saying why in a comment above it: `extension/src/*`
  (loaded raw by the browser, no module system), `infra/edge/*` (Lambda@Edge
  bundles a handler with no dependencies), `common/sp_keypair.js` and
  `common/model_config.js` (`common/` is outside the reach of
  `tests/node_modules` — see the note in `common/tests.js`),
  the build scripts `client/version.js`, `client/build.js`,
  `client/static_site.js`, `extension/build.js`, `api/native.js` (which
  starts the api from a checkout before anything is known to be
  installed), `client/check_config.js`, `models/lib/*.mjs` and
  `models/tools/*.mjs` (loaded by the TypeSpec compiler, or run before any
  install that has bunyan) plus `tests/cors-proxy/cors-proxy.js`,
  which run before or outside an install (`static_site.js` is additionally read
  by `tests/static_site_exclusions.js`, which must not need
  `client/node_modules` either), and **`client/src/coverage_beacon.js`**, which looks like an
  ordinary client module and is not one: `client/Dockerfile`'s coverage step
  *appends* it to each finished bundle (`cat src/coverage_beacon.js >>
  public/js/${src_name}.js`), so browserify and envify never see it and neither
  `require` nor `process` exists where it runs. Its shim is the only one written
  **inside** the file's IIFE rather than at the top, because appending it puts
  anything at top level into the *page's* global scope. Those shims' own
  `debug`/`info`/`warn`/`error` are the one place the convention *cannot* apply:
  a log line inside `log.debug()` is infinite recursion.
  This covers **declared functions and named function values** (`function foo()`,
  `var foo = function () {…}`, `const foo = () => {…}`, object and class
  methods). It does not extend to anonymous inline callbacks — a `.map(x => …)`,
  an `addEventListener` handler, a config IIFE — which have no name to log and
  are left alone.

  **Four places a log line is not a log line but a crash, and all four cost a
  run on 2026-08-14 (26 of 127 tests on the plain suite, from a baseline of 127
  green, and 12 more plus an empty coverage report on `./run-coverage.sh`).**
  Check each before adding one:

  * **`log` must actually be in scope.** `tests/edge_landing_contract.js` keeps
    its module logger as `fallbackLog` and takes the caller's as the *parameter*
    `assertEdgeLandingContract(log)`, so at module scope there is no `log` at
    all: a line added to its `locate()` helper was a `ReferenceError`, and it
    took out every WS-Federation case and the SAML EncryptedAssertion one —
    `log is not defined`, before the browser had been pointed at a page. Read
    the top of the file, not the file next to it.
  * **Never inside code that runs in the BROWSER.** Selenium serialises the
    function given to `driver.executeScript` / `executeAsyncScript` (and
    anything `.toString()`d into a script) and evaluates it in the page, where
    there is no bunyan. A log line there is `javascript error: log is not
    defined` from executeScript, which reads as a page fault. Log what the
    function *returns*, out in node. Those functions and everything they declare
    are exempt from this rule, and say so in a comment.
  * **The name `log` may already be taken — check before adding a shim.**
    `tests/cors-proxy/cors-proxy.js`, `client/build.js` and
    `extension/src/background.js` each already had a `function log(message)`
    of their own writing one line per request/step, and each was given a
    console-backed `var log = {…}` above it.
    A function declaration and a `var` of the same name are **one binding**, so
    the object assignment wins and every existing call becomes `log is not a
    function` — in the proxy, thrown from `server.listen()`'s callback, so it
    died before it listened and the only symptom was a connection refused on
    7005/7003 that failed all four walt.id interoperability tests naming
    walt.id. (`const`/`let` instead of `var` would at least be a `SyntaxError`
    at load; `var` defers it to the first call, which is why two of the three
    were invisible to the suite.) Fold the old function into the shim
    (`log.info(...)`, as `build.js` and `background.js` now do) or rename it
    (`logLine()`, as the proxy does) — never leave two.
  * **A file under `client/src` is not necessarily browserified.**
    `client/src/coverage_beacon.js` sits beside sixty modules that all take
    `require("bunyan")`, and it is the one that cannot: the coverage build
    **appends** it to already-built bundles, so it reaches the browser as raw
    script with no `require` and no `process`. The `require("bunyan")` this sweep
    gave it threw at top level, before `setInterval()` — so `./run-coverage.sh`
    shipped **no frontend coverage at all** (an empty
    `coverage/frontend/.nyc_output`, a 0-byte `lcov.info`) *and* failed the 12
    tests that assert the browser console is clean. None of the 12 named the
    beacon, coverage, or a require; each named a page and a line deep inside a
    bundle. The plain launchers never append the file, so **nothing but
    `./run-coverage.sh` can see this** — which is why
    `appendedBeaconNeedsNoModuleSystem()` in `tests/jwk_pem_encoding.js` now
    reads that file for `require`/`process`/`module.exports` on every ordinary
    run. Before adding a logger to a file here, check how it gets into a bundle,
    not just where it lives.

  The standing exception is a **hot path**, and it must say so: `cbor.js` runs
  its item decoder hundreds of times for a single credential, so it logs at the
  entry points and carries a comment explaining the omission below them. An
  exception without that comment is indistinguishable from an oversight and will
  be "fixed" by the next sweep.

  **A hot path is not only a loop inside one function — a whole rebuild path
  counts, and that is how this rule cost a CI run on 2026-08-14.** The second
  standing exception is the one-line helpers in `client/src/saml_tools.js`
  (`el`/`val`/`setVal`/`isOn`/`show`/`esc`/`version`/`isV2`, the attribute and
  compliance helpers, and `checkCompliance`'s own `pass`/`fail`/`warn`): every
  edit to any field on that page rebuilds the assertion and re-runs the
  compliance check, and one rebuild passes through those accessors on the order
  of a thousand times. At `logLevel: "debug"` — which `client/src/env/local.js`
  sets, and which `client/src/env/docker-tests.js` set as well until
  2026-09-01, so the containerized stacks emitted every line too — a record is
  a JSON serialization plus a console write, ~15µs measured in headless
  Chrome 121. **The containerized stacks are at `info` now** (issue #269's
  client half; the api's `env/docker-tests.js` went the same way on
  2026-08-31), which shortens no argument below: `env/local.js` is still
  `debug` on purpose, that is the stack a person watches, and a getter logged
  at that level is still the entire log. Adding the pairs took
  `tests/saml_tools.js`'s in-page power-set sweep (2^10 rebuilds per version,
  one `executeScript` call) from 1.9s to 34s locally and past the WebDriver
  **script timeout** on a GitHub Actions runner, where the whole test died
  with `script timeout (Session info: chrome=121.0.6167.85)` — a message that
  names no page, no function and no log line, three steps after the last thing
  it printed. So before logging a getter, ask what calls it and how often: a
  pair of log lines in a one-line accessor is not a trace, it is the entire
  log. The functions that *call* those helpers keep their logging, which is
  where a trace of the rebuild actually lives.

- **No single-line `try`/`catch`.** There is a newline after every `try {` and
  after every `} catch (e) {` (and after `} finally {`), so the first statement
  of a block never shares a line with the brace that opens it:

  ```js
  try {
    return JSON.parse(text);
  } catch (e) {
    log.debug("Leaving parse(). Not JSON.");
    return null;
  }
  ```

  not `try { return JSON.parse(text); } catch (e) { return null; }`. The point is
  the diff and the breakpoint: a one-line block gives a stack frame and a change
  nowhere to land, and the `catch` is precisely where you go when something has
  already gone wrong.

  The same goes for any block a log line has to go into: an `if (x) { f();
  return; }` or a `case X: return y;` written on one line leaves the `Leaving`
  above wedged between two statements, so those open out too. What is left on one
  line, deliberately, is **JavaScript inside a string** — the probes the Selenium
  tests hand to `driver.executeScript(...)`, and the page template in
  `infra/edge/edge_common.js`. That is data this file happens to contain, not
  this file's control flow, and a grep for `try {` will find about fifteen of
  them.

- **80 columns.** No line exceeds 80 characters — code, comments, or string
  literals. Break at the boundaries the language already gives you, keeping the
  operator on the **first** line as the rest of the tree does — after a comma,
  after a `+` in a concatenation, after an `&&`/`||`, after an `=` — with one
  exception: a long chain breaks **before** each `.method()`, one per line. A
  long string becomes a concatenation across lines rather than a line that
  scrolls. Prose comments reflow like prose. The reason is review: these
  files are read side by side in diffs and in a terminal, and a wrapped line is
  where a stray argument or a swapped operand becomes visible.

  Three things must not be broken to reach it, and a line built out of them stays
  long: a `require("./x")` string (browserify resolves those by static analysis,
  and a concatenation makes the module invisible to it), an object key or `case`
  label (`"a" + "b":` is a syntax error), and a template literal. Neither is a
  base64 test vector, a JWK member or a URL worth mangling — about 430 lines in
  the tree are over the limit for one of those reasons, none by more than a
  little. Comments holding a table, an aligned two-column layout or a rule are
  left alone as well: reflowing those destroys the alignment that carries their
  meaning.

  **A source-inspection test is where this rule bites back.** Several tests
  assert a property by regex over `client/src` or `api/server.js` — the literal
  XML MIME type in `tests/xml_parse_inert.js`, the cached outbound agent in
  `tests/api_connect_timeout.js` — and a regex written against one line stops
  seeing a call the moment it wraps. Both of those broke on this sweep and both
  now read a *statement* rather than a line. Write them that way from the start:
  a check that a reformat can silence is a check that will be silenced, and it
  fails by naming the property rather than the formatting.

## Key Implementation Notes

- **State persistence**: All user configuration (endpoints, client IDs, scopes, etc.) is stored in browser `localStorage`, with two rules that have no exceptions on the OAuth 2.0 / OIDC pages. **Client secrets and passwords are never stored, in any storage** — not `localStorage`, not `sessionStorage`, not a stored copy of a document that contains one (`token_client_secret`, `refresh_client_secret`, `revocation_client_secret`, `tokenexchange_client_secret`, the resource-owner password, `introspection_client_secret`, `userinfo_client_secret`, token detail's HMAC key, and a DCR-issued `client_secret`, which is shown once with a Copy button and never carried to step 2). A secret typed on a page is used in memory for that page load; one needed on step 2 after the redirect is typed again there. **Bearer tokens that are inputs** (`registration_access_token`, `dcr_initial_access_token`, `introspection_bearer_token`) **live in `sessionStorage` only**. `client/src/secret_storage.js` holds both lists and `purgeOnLoad()`, which every page with such a field calls so an older build's copy does not survive; `tests/secret_storage_engine.js` fails on any `setItem` of a secret key, or of a bearer key into `localStorage`, anywhere under `client/src`. What step 1 may store is the boolean `client_has_secret`, which is what its RFC 9700 public-client check reads. The access, refresh and ID tokens the workflow obtains are its output, and are outside these two rules.

  **Key material is the exception to that rule, and on every protocol that generates a key pair it is now an opt-out.** The multi-screen workflows do persist key pairs, because they have to: the SAML Response page needs the SP private key to decrypt an `EncryptedAssertion`, and re-pasting a PEM at every hop is the kind of friction that gets worked around by keeping the key somewhere worse. Each key-pair pane therefore carries a checkbox — **`saml_save_keypair`** (SP signing pair), **`wst_save_keypair`** (`wst_sp_private_key`/`wst_sp_cert`), **`wsfed_save_keypair`** (`wsfed_rp_private_key`/`wsfed_rp_cert`) — checked by default (so nothing about the existing flow changes), and clearing it means `saml_sp_private_key` / `saml_sp_public_key` are never written — *and* whatever was written before is **removed on the spot**, because an opt-out that leaves yesterday's private key in storage is not an opt-out. That purge lives in `saveState()` rather than only in the change handler, so no code path can leave the pair behind; it also runs on load, so upgrading to this build with the box already cleared cleans up. With saving off the user carries the pair themselves (the **Download** button beside the fields) and pastes it back here and into the response page's **Decryption Key** field — `saml_response.js` already prefills that field only opportunistically and is written to cope with an empty one. A missing checkbox (an older cached page) keeps saving, rather than silently dropping a key pair the user expects to still be there. Each list covers only *this* side's pair: `wst_enc_cert` (the STS's certificate) and `wsfed_signer_cert` (the IdP's) are somebody else's public credentials and are deliberately left alone. The WS-Federation page **does** have a signing toggle as of 2026-08-09 (`wsfed_sign_request`, **on by default**), but its key-pair pane is still always visible and does not depend on it — the pair is needed to decrypt an encrypted token on the response page whether or not the request is signed, which is why `keypair_storage_optout.js` treats the opener as optional. Note what the signature does and does not cover: the Passive Requestor Profile does not require a signed sign-in request at all, so this is a debugging affordance rather than a protocol obligation — see `docs/v0.9.6/wsfed.md`.

  **The SAML Assertion Tool is outside that list.** `saml_tools.html`
  persists `sa_private_key`, `sa_public_key`, and `sa_enc_private_key`
  with the other `.stored` fields, and it has no save-keypair checkbox.
  See `docs/v0.9.6/saml-assertion.md`.

  **The SD-JWT VC holder key pair works the same way but costs more, so read this before changing it.** The checkbox is on issuance step 2 (`vc_save_holder_key`) and the enforcement is central — `sd_jwt_vc.js`'s `set()` refuses the three `*_HOLDER_PRIVATE_JWK` keys when the preference is `"0"` — because writers live in three bundles and a guard per call site is a guard somebody forgets. Clearing it also strips `holderPrivateJwk` from **every Credential History row**, which is the deliberate part: the Credential History notes in `docs/v0.9.6/sd-jwt-vc-issuance.md` warn that a generation without its key cannot be presented, and here that is the point rather than a bug. Only an explicit `"0"` disables it, so an unreadable preference fails toward the workflow. Because the key cannot then cross a page load, **paste-in fields exist on step 4 and presentation step 2** (`vc_holder_private_jwk` / `vp_holder_private_jwk`, fed by `readHolderPrivateJwk()`, which accepts either the *Download Key Pair* file or a bare private JWK and never stores what it reads), and step 4's *Reuse the bound key* option is re-enabled when a pasted key's own `x`/`y` match the credential's `cnf.jwk` — it compares against the pasted key rather than the stored public half, because with saving off step 2 regenerates a pair on every visit and that stored half goes stale.

  **The PRESENTATION workflow owns no key pair of its own** — worth knowing before looking for a checkbox there. Its six storage keys (`sdjwtvp_use_case`, `_request`, `_selected_disclosures`, `_presentation`, `_result`, `_verifier_jwks_url`) hold no key material, it never *writes* a holder key, and it has no raw `localStorage` access at all, so `sd_jwt_vc.js`'s gate already covers it. What it does need is to tell **absent-by-choice from absent-and-lost**: step 1 disables *Continue* for every entry in its `problems` list, so treating "no key in storage" as a problem strands the user one page before `vp_holder_private_jwk`, the only field that can supply it. With saving off it is an advisory and Continue stays enabled; with saving **on** and the key still missing it was never generated here, there is nothing to paste, and it blocks as before. Step 0's held-credential line makes the same distinction.
- **Token endpoint calls**: Can be made from the browser (client-side) or proxied through the API service (server-side). The UI lets users choose.
- **XSS prevention**: DOMPurify is used on the client when rendering token/claim data to the DOM.
- **SSL**: Server-side SSL certificate validation can be disabled for testing against self-signed certs.
