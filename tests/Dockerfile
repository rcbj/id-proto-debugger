# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

#FROM node:lts
#
# THIS IMAGE IS BUILT IN FOUR STAGES, AND THE SPLIT IS A HARD LIMIT RATHER
# THAN A PREFERENCE. Docker's layer store refuses a chain deeper than 125
# layers — `maxDepth` in moby's layer package — and every RUN, COPY and ADD
# adds one. This file is almost entirely COPY: one line per test script, per
# borrowed module and per vendored directory, each with the comment saying why
# it is there, and the count grows with every protocol this suite learns. On
# 2026-08-25 it reached 126 and the build died at `RUN ls` with
#
#   Step 132/136 : RUN ls
#   ...
#   max depth exceeded
#
# — a message that names no instruction, no file and no limit, printed AFTER
# the step's own output had scrolled past, so it reads as the `ls` failing.
#
# The fix keeps every COPY and every comment exactly where it was and moves
# them into staging stages that are never shipped — two on that day, three
# since the 2026-09-15 bump took `files2` past the budget below. Each stage
# starts its own chain from the base image, so each has the full 125 to
# itself, and the final image takes them in with one `COPY --from` line
# apiece. Adding a COPY costs a layer in ONE staging stage now, not in the
# image.
#
# THREE RULES FOR ANYTHING ADDED BELOW:
#
#  * A new COPY goes in `files1`, `files2` or `files3` — never in the final
#    stage, which must stay at its dozen-odd layers. Put it where its
#    neighbours are; the split points are arbitrary (between the client-side
#    Kerberos files and the iya-sts block, and before the RFC 9700
#    scripts) and carry no meaning.
#  * ORDER STILL DECIDES COLLISIONS. This directory is flat, several COPYs
#    deliberately land on paths an earlier one wrote, and the LAST one wins —
#    which is why the comments throughout warn about a module and a test
#    sharing a basename. That is preserved because the stages are copied into
#    the image in order — `files1`, then `files2`, then `files3` — so a later
#    line still wins. A COPY moved BACKWARDS across a stage boundary silently
#    reverses that.
#  * Everything lands under /usr/src — /usr/src/app (the WORKDIR),
#    /usr/src/client and /usr/src/common. The `COPY --from` lines carry
#    that one directory. A COPY writing outside it would be staged and never
#    reach the image, with no error anywhere.
#
# Nothing about adding one more COPY looks different from the last hundred, so
# the headroom is CHECKED rather than remembered:
# everyDockerfileStaysUnderTheLayerLimit() in tests/jwk_pem_encoding.js counts
# every stage of every Dockerfile in the tree and fails at a budget of 100,
# naming the file and the stage. When it does, add a `files4` beside these
# rather than merging COPY lines together: the comments here are attached to
# the lines they explain.

# ---------------------------------------------------------------------------
# Staging stage 1 of 3. Not shipped: the final stage copies /usr/src out of it.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# THE NATIVE OID4VC WALLET (#364): rcbj/oid4vc-wallet, a Linux wallet whose
# command line (`accept`, `present --approve|--refuse`, `credential`) redeems
# an offer and answers an OpenID4VP request with no window, no session bus and
# no desktop key ring. tests/vc_verifier_oid4vc_wallet.js runs it as a child
# against the Verifier page. Built the way iya-sts's own tests image builds
# it (its #694): the source archive at a pinned commit of `main`, checked by
# sha256, so a bump is the commit and the archive's sha256 and nothing else.
#   * libudev-dev and libpcsclite-dev are for the security-key code, linked
#     whether or not a key is ever used; the final stage needs only libudev1
#     and libpcsclite1.
#   * rust-toolchain.toml says `stable`, which rustup would download over the
#     1.97 this image carries, so it is removed before the build.
#   * GIT_COMMIT and BUILD_NUMBER are what build.rs stamps into `--version`
#     (an archive has no .git to read them from).
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# THE ANONCREDS WITNESS (#479): anoncreds-rs v0.2.3 and its node binding,
# built into the private mirror (tests/anoncreds-witness/Dockerfile,
# .github/image-mirror-builds.txt) so this build downloads nothing. The
# AnonCreds jobs require @hyperledger/anoncreds-nodejs from
# /usr/src/anoncreds-witness (tests/anoncreds_witness.js).
# ---------------------------------------------------------------------------
FROM anoncreds-witness:0.5.0-0.2.3 AS anoncreds-witness
# THE GORDIAN ENVELOPE WITNESS (#480): Blockchain Commons' bc-envelope-cli
# 0.35.0, built into the private mirror (tests/gordian-witness/Dockerfile).
# tests/gordian_witness.js finds it at /usr/local/bin/bc-envelope.
FROM gordian-witness:0.35.0 AS gordian-witness

FROM rust:1.97-bookworm AS oid4vc-wallet
ENV OID4VC_WALLET_COMMIT=7cf061a63e2c1f9814b404b0415e65765f1b979a
ENV OID4VC_WALLET_SHA256=377c1c266d65492f084d04e37e98181c6840a6ca95d0ac971225ead9756b2c57
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get -y install --no-install-recommends \
      libudev-dev libpcsclite-dev pkg-config \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL --retry 5 --retry-all-errors -o /tmp/oid4vc-wallet.tgz \
        https://github.com/rcbj/oid4vc-wallet/archive/${OID4VC_WALLET_COMMIT}.tar.gz \
 && echo "${OID4VC_WALLET_SHA256}  /tmp/oid4vc-wallet.tgz" | sha256sum -c - \
 && mkdir -p /usr/src && tar xzf /tmp/oid4vc-wallet.tgz -C /usr/src \
 && cd /usr/src/oid4vc-wallet-${OID4VC_WALLET_COMMIT} \
 && rm -f rust-toolchain.toml \
 && GIT_COMMIT=${OID4VC_WALLET_COMMIT} BUILD_NUMBER=${OID4VC_WALLET_COMMIT} \
      cargo build --release --locked --bin oid4vc-wallet \
 && mkdir -p /out/licenses \
 && cp target/release/oid4vc-wallet /out/ \
 && cp LICENSE /out/licenses/oid4vc-wallet.LICENSE \
 && echo "${OID4VC_WALLET_COMMIT}" > /out/COMMIT \
 && /out/oid4vc-wallet --version

FROM ubuntu:latest AS files1
# Create app directory
WORKDIR /usr/src/app

# Install app dependencies
# A wildcard is used to ensure both package.json AND package-lock.json are copied
# where available (npm@5+)
COPY tests/package*.json ./
COPY tests/run-tests-in-container.sh .
COPY common/common.sh .

# Bundle app source
COPY tests/oauth2_* tests/oidc_* tests/token_introspection.js tests/jwt_tools.js tests/encoding_tools.js tests/digital_signature.js tests/encryption_tools.js tests/crypto_engines.js tests/saml_sso.js tests/saml_logout.js tests/saml11_sso.js tests/saml11_options.js tests/saml_encrypted_sso.js tests/saml_tools.js tests/saml_operation_history.js tests/wstrust_operation_history.js tests/wsfed_sso.js tests/federation_sso.js tests/federation_chain_sso.js tests/wstrust.js tests/wstrust_delegation_chain.js tests/xmlsec_interop.js tests/wstrust_schema_validate.js tests/navigation.js tests/sd_jwt_vc_issuance.js tests/sd_jwt_vc_waltid.js tests/sd_jwt_vc_presentation.js tests/sd_jwt_vc_presentation_waltid.js tests/jose_jwe_encryption.js tests/module_paths.js tests/browser_flags.js tests/api_ssrf_guard.js tests/api_connect_timeout.js tests/edge_landing_contract.js tests/jwk_pem_encoding.js tests/url_safety_schemes.js tests/xml_parse_inert.js tests/keypair_storage_optout.js tests/wait_for.js tests/page_load.js tests/page_load_retry.js tests/jwt_vc_json_common.js tests/jwt_vc_json_issuance.js tests/jwt_vc_json_presentation.js tests/jwt_vc_json_issuance_waltid.js tests/jwt_vc_json_presentation_waltid.js tests/metadata_schema_validation.js tests/bbs_crypto.js tests/bbs2023_cryptosuite.js tests/ldp_vc_issuance.js tests/ldp_vc_refresh.js tests/ldp_vc_presentation.js tests/oid4vci_request_encryption.js tests/did_document.js tests/vc_did.js tests/did_tools.js tests/dpop_vectors.js tests/dpop_workflow.js tests/jws_engine.js tests/pqc_engines.js tests/xwing_vectors.json tests/saml_authnrequest_page.js tests/saml_response_decoder_page.js tests/sts_userinfo_protected.js tests/algorithm_menus.js tests/oidc_userinfo_protected_page.js tests/algorithm_panes.js ./
# Node-only engine tests that read client/src from /usr/src/source-tree. The
# _engine suffix keeps them from colliding with client/src/rfc9068.js and
# client/src/rp_metadata_choices.js in this flat directory.
COPY tests/rfc9068_engine.js tests/rp_metadata_choices_engine.js \
     tests/oauth_scope_engine.js tests/secret_storage_engine.js \
     tests/no_direct_webcrypto_engine.js ./
# The SAML 1.1 peers job: the page's Shibboleth AuthnRequest profile request
# against iya-sts, and a Shibboleth IdP when SHIBBOLETH_IDP_URL names one.
# Beside it, xml_test_keypair.js: the RSA pair and bare self-signed
# certificate the XML Signature tests sign with (saml_message_engine,
# xmlsec_interop, saml11_peers and the two SAML decoder pages). It was
# common/xmldsig.js's generateKeyPair() until the debugger stopped minting
# certificates there. On this line rather than its own because this stage is
# at the layer budget jwk_pem_encoding.js holds it to.
COPY tests/saml11_peers.js tests/xml_test_keypair.js ./
# Checks the scripts `run-report.js --check-scripts` cannot see: every
# script literal, including jobs only scheduled under a non-default env.
COPY tests/job_scripts_in_image.js ./
# Merlin's published canonical forms, read by xmlsec_interop.js for
# issue #304. The two signature documents and the expected octets.
# Public W3C interop output. iya-sts keeps its own harness.
COPY tests/w3c-merlin ./w3c-merlin
# The per-run username minter, required by tests across four protocols (OAuth2,
# RFC 9700, Kerberos, LDAP) and by both mock-KDC page jobs. A SHARED MODULE
# rather than a test, so nothing schedules it and the run-report cross-check in
# jwk_pem_encoding.js cannot notice it missing — a job that requires it and does
# not find it dies with MODULE_NOT_FOUND in a tenth of a second, naming this
# file rather than a build. Its name does not collide with anything under
# client/src or sts/, which is the other thing this directory being flat
# demands.
COPY tests/random_username.js ./

# THE SKIP / FAILURE RULE, required by every job that has a gate in front of it
# — the four federation ones, both LDAP, both SCIM, the five Kerberos page
# jobs, SPIFFE, SSF, DPoP, PKI mutual TLS and the two source sweeps. A SHARED
# MODULE rather than a test, exactly like random_username.js above, and with
# the same failure mode when this line is missing: a job that requires it dies
# with MODULE_NOT_FOUND in a tenth of a second, naming this file rather than a
# build, and nothing schedules it so the run-report cross-check in
# jwk_pem_encoding.js cannot notice. Worse than the usual case, because the
# jobs that require it are precisely the ones whose whole purpose here is not
# to fail quietly.
COPY tests/expectation.js ./

# THE ONE CHROME FAULT THE RUNNER RECOVERS FROM, required by run-report.js
# itself and by the check in jwk_pem_encoding.js. A SHARED MODULE, like the two
# above, with the same failure mode when this line is missing — except that the
# module missing here takes the WHOLE RUN rather than one job: run-report.js
# requires it at load, so the tests container would exit with MODULE_NOT_FOUND
# before a single test was spawned. See tests/renderer_wedge.js.
COPY tests/renderer_wedge.js ./

# THE DEADLINE ON EVERY WEBDRIVER COMMAND, required by browser_flags.js — so
# by every browser test here. A missing line fails every one of them at load
# with MODULE_NOT_FOUND naming browser_flags.js. See tests/webdriver_deadline.js.
COPY tests/webdriver_deadline.js ./

# THE APPLICATIONS REGISTRY CLIENT, required by every job that presents an
# identifier to the mock STS — which since 2026-08-27 is most of them: the OAuth
# and OIDC jobs, the OID4VC family, WS-Trust, WS-Federation, both SAML profiles,
# SCIM, SPIFFE, LDAP and the two Kerberos page jobs. A SHARED MODULE rather than
# a test, exactly like random_username.js above, and with the same failure mode
# when this line is missing: a job that requires it dies with MODULE_NOT_FOUND
# in a tenth of a second, naming this file rather than a build, and nothing
# schedules it so no cross-check notices it gone. Its name collides with nothing
# under client/src or sts/, which is what this flat directory demands.
COPY tests/sts_applications.js ./

# THE CONSENT SCREEN CLIENT, required by every job that signs a person in to the
# mock STS and then expects an authorization response — which since 2026-09-01
# is every OAuth 2.0 and OpenID Connect job here, the OID4VC family and the
# federation grid. That service asks before it issues the first time a given
# username, client_id and scope meet (oauth2.consentRequired, on by default), so
# the flow has one more hop in it than it had the day before. A SHARED MODULE
# rather than a test, exactly like sts_applications.js above, and with the same
# failure mode when this line is missing: a job that requires it dies with
# MODULE_NOT_FOUND in a tenth of a second, naming this file rather than a build,
# and nothing schedules it so no cross-check notices it gone.
# authn_signin.js is how a job with no browser signs somebody in since the
# mock's sign-in screen became a static surface over /authn-api (iya-sts
# #571): consent_screen.js, console_signin.js and sts_applications.js all
# require it. A shared module, with the same MODULE_NOT_FOUND failure as the
# rest when this line is missing.
COPY tests/authn_signin.js ./
# desktop_user_agent.js is the User-Agent browser_flags.js gives Chrome and
# sts_applications.js's authorizationCode() sends (#356). A shared module:
# the same MODULE_NOT_FOUND failure as the rest when this line is missing.
COPY tests/desktop_user_agent.js ./
# kerberos_principals.js rebuilds what the Kerberos jobs read off iya-sts's
# deleted /krb5/principals, from /admin-api (#595). A shared module: the
# same MODULE_NOT_FOUND failure as the rest when this line is missing.
COPY tests/kerberos_principals.js ./
COPY tests/consent_screen.js ./

# THE SIGN-OUT CONFIRMATION CLIENT, required by webauthn_oidc_mfa.js and
# webauthn_extension.js, which need the next authorization request to meet a
# login form rather than a live session. Since iya-sts #124 the mock asks
# "Sign out?" on a GET /oauth2/logout with no id_token_hint and ends nothing
# until the form is posted, so a bare navigation there no longer signs anybody
# out. consent_screen.js's sibling, for the other screen the mock draws, and
# with the same failure mode when this line is missing: MODULE_NOT_FOUND in a
# tenth of a second, naming this file rather than a build.
COPY tests/sts_sign_out.js ./

# THE /admin CONSOLE SIGN-IN WALK, required by both delegation-chain jobs —
# which read the delegation MAPS off that console, the only place those
# pictures exist, because the mock's register is in memory and dies with the
# container. A SHARED MODULE rather than a test, exactly like consent_screen.js
# above, and with the same failure mode when this line is missing: a job that
# requires it dies with MODULE_NOT_FOUND in a tenth of a second, naming this
# file rather than a build, and nothing schedules it so the run-report
# cross-check in jwk_pem_encoding.js cannot notice. **THAT IS NOT A
# HYPOTHETICAL HERE** — the module landed on 2026-09-10 without this line and
# took all three delegation jobs red in 0.2s each while every host run stayed
# green. The closure walk in jwk_pem_encoding.js
# (testsImageCopiesTheRequireClosure) was written for that run and now covers
# every module a scheduled script requires, this one included.
COPY tests/console_signin.js ./

# THE DOCUMENTATION SCREENSHOT HELPER, required by the OAuth2 / OIDC jobs that
# photograph the screens docs/v0.9.6/oauth2-oidc/ walks through (oauth2_*.js,
# oidc_flows.js, oauth2_auth_style.js). It does nothing unless
# DOC_SCREENSHOT_DIR is set, and nothing here sets it — but the require runs
# on every job, so without this line all of them die with MODULE_NOT_FOUND in
# a tenth of a second while every host run stays green.
COPY tests/doc_screenshots.js ./

# THE FEDERATION GRID — one parameterised script that run-report schedules
# forty-nine times, once per combination of application protocol, federation
# protocol and authentication mechanism — and the management-API client it and
# the two federation jobs above share. `federation_admin.js` is REQUIRED by
# federation_matrix_sso.js, so without this line that job fails in the image
# with MODULE_NOT_FOUND in 0.0s while passing on every host run, forty-nine
# times over. tests/jwk_pem_encoding.js asserts the script itself reaches the
# image; the module beside it is caught by the closure walk over this suite's
# own requires (testsImageCopiesTheRequireClosure), which was written on
# 2026-09-10 — so until then this sentence described a check that did not
# exist.
COPY tests/federation_matrix_sso.js tests/federation_admin.js ./

# ONE APPLICATION, TWO FEDERATION PARTNERS, AND THE PERSON PICKS. The job that
# drives the mock's `/authn/select-idp` chooser: an application naming a SAML
# 2.0 relationship AND an OpenID Connect one, both to the same partner realm.
# It requires `federation_admin.js` above, so it is copied here beside the
# other job that does.
COPY tests/federation_choice_sso.js ./

# CLEARING A SESSION THAT IS NOT ON THE PAGE'S ORIGIN, required by all four
# federation jobs above. It exists because THIS stack is the one where the
# distinction is real: WebDriver's Delete All Cookies acts on the active
# document's origin, and here the client and the mock STS are two different
# HOSTS (`client` and `sts`) rather than two ports on `localhost`. Missing from
# the image, each of those jobs dies with MODULE_NOT_FOUND in a tenth of a
# second while passing on every host run.
COPY tests/session_reset.js ./

# What the static deployments leave out. The test reads the list itself
# (client/static_site.js), the landing page it greys a card on, the stylesheet
# that greys it, and client/Dockerfile — which must still build the excluded
# pages, because the exclusion is static-only and the container is where the
# Kerberos workflow runs. The Dockerfile comes in RENAMED: this directory is
# flat and already has one of its own.
#
# client/public itself is not copied, so the two directory-wide checks (that
# every excluded file exists, and that no surviving page links to a dropped
# one) say in the log that they skipped. client/build.js runs both over dist/
# on every deploy, and a checkout run does them here.
COPY tests/static_site_exclusions.js ./
COPY client/static_site.js ./
COPY client/public/index.html ./
COPY client/public/css/landing.css ./
COPY client/Dockerfile ./client_Dockerfile

# What survives `sudo` on the way to compose. docker_compose() in common.sh
# (copied above) runs compose under sudo, which empties the environment, so a
# variable a compose file reads reaches compose only if COMPOSE_FORWARDED_VARS
# names it — and every failure of that is silent, which is why the check exists
# at all. It needs the compose files themselves, and it needs them by name
# rather than by glob: this directory is flat and a glob here would find
# whatever else ends in .yml. The two the launchers actually use come first;
# the remaining three are checked too, since the same rule governs them and a
# `${NAME}` added to any of them has the same silent failure.
#
# A missing file does NOT make the test skip — it fails, because a check that
# compares nothing is the exact shape of bug it is here to catch.
COPY tests/compose_env_forwarding.js ./
COPY docker-compose-run-tests.yml ./
COPY docker-compose-run-tests-external-sts.yml ./
COPY docker-compose-run-tests-no-host-ports.yml ./
COPY docker-compose-coverage.yml ./
COPY docker-compose.yml ./
COPY keycloak-tests.yml ./

COPY tests/Dockerfile ./tests_Dockerfile

# Where a downloaded file lands. Several pages here have a Download button, and
# the browser's default directory on a host run is the developer's ~/Downloads
# — which no assertion anywhere can see, since the status line those tests read
# says "Downloaded ..." whatever directory it went to. The rule lives in
# browser_flags.js section (6); this reads every test script beside it (they
# are all in this flat directory already, so it needs no COPY of its own
# beyond this line) and fails when one builds a Chrome driver without going
# through it.
COPY tests/download_dir_pinned.js ./

# The certificate the api, the client and the mock STS all bind on crosses ONE
# channel — three `KEY=value` lines from common/generate_tls_cert.js into
# common/common.sh's generateStackTlsCertificate() — and that channel is also
# where every bunyan logger under client/src writes, since the generator
# requires x509.js and key_material.js and CONFIG_FILE says debug. It cost
# fourteen `name:pqc: command not found` lines out of a shell function that
# had not changed, on a run that then carried on and passed. Both halves of
# the file are read as SOURCE here (common.sh arrives with the COPY at the top
# of this stage), so this runs in the image; the two sections that RUN the
# generator need client/node_modules and say so when it is absent.
COPY tests/tls_cert_stdout_contract.js ./
COPY common/generate_tls_cert.js ./

# The XML Signature/Encryption interop test drives the frontend crypto module
# directly (no browser); copy it next to the test so it can require('./xmldsig.js')
# and resolve its deps (node-forge, etc.) from this image's node_modules. The
# WS-Trust schema test likewise builds messages with the real generator
# (wstrust_msg.js) and validates them against the derived XSD in ./schemas.
COPY common/xmldsig.js ./
COPY client/src/wstrust_msg.js client/src/jose_jwe.js client/src/edge_landing.js ./
# jose_jwe.js requires ./jwe_kem and ./hpke (#312), so a flat jose_jwe.js
# needs them flat beside it.
COPY client/src/jwe_kem.js client/src/hpke.js ./
# The SAML wire-format reader, loaded directly by
# tests/saml_authnrequest_page.js and tests/saml_response_decoder_page.js to
# BUILD the fixtures they then paste into the page — a real deflated, signed
# redirect URL and a real signed, encrypted response rather than recorded
# strings that rot. Those tests are called *_page.js and not
# saml_message.js for the reason two paragraphs below give: this COPY lands the
# module FLAT beside the test scripts, so a test of that name would silently
# replace it. The module keeps its own name because saml_response.js and
# saml_authnrequest.js both require ./saml_message.
COPY client/src/saml_message.js ./
# The node-only test of that module. It is called saml_message_engine.js and
# NOT saml_message.js for the reason the paragraph above gives — this directory
# is flat and the last COPY wins, so a test of that name would replace the
# module it drives, silently.
COPY tests/saml_message_engine.js ./
# The JWK -> SPKI PEM encoder, tested the same way (tests/jwk_pem_encoding.js
# requires it directly). Note that in this image there is no client/src tree, so
# that test's scan for requires which would pull `elliptic` back into a bundle
# reports itself skipped — the scan runs in a checkout, where the sources are present.
#
# The TEST is called jwk_pem_encoding.js precisely because of this COPY. It used
# to be tests/jwk_pem.js, which lands flat at the same path this line writes —
# and this line runs second, so the module silently REPLACED the test. `node
# jwk_pem.js` then loaded a module, printed nothing and exited 0, and run-report
# recorded the job as passed. The elliptic scan had not run in a containerized
# build since. Same trap as metadata_schema.js, same remedy: give the test a name
# no module will land on. cose.js requires ./jwk_pem, so the MODULE keeps its name.
COPY client/src/jwk_pem.js ./
# The JWS engine, loaded directly by tests/jws_engine.js and checked there
# against node's own OpenSSL (in both directions, for every asymmetric
# algorithm) and against `jsonwebtoken`. The TEST is called jws_engine.js and
# not jws.js for the reason the paragraph above gives: this COPY lands the
# module FLAT beside the test scripts, so a test of that name would silently
# replace it — or be replaced by it — depending on which COPY ran last. The
# module keeps its own name because digital_signature.js requires ./jws.
#
# It requires ./crypto_bytes and ./pk_encryption, both of which are copied
# further down for tests/crypto_engines.js; this test fails at load if either
# COPY is removed.
COPY client/src/jws.js ./
# The scheme allowlist, tested directly by tests/url_safety_schemes.js.
COPY client/src/url_safety.js ./
# The metadata schema checker, loaded directly by
# tests/metadata_schema_validation.js. That test is named _validation for a
# reason: this COPY lands the module FLAT beside the test scripts, so a test
# named metadata_schema.js would be overwritten by it (or overwrite it) depending
# on which COPY ran last, and the failure would be silent.
COPY client/src/metadata_schema.js ./
# The BBS implementation, loaded directly by tests/bbs_crypto.js and checked
# there against @digitalbazaar/bbs-signatures — and, for the SHAKE-256
# ciphersuite, against the draft's own published test vectors, which are
# vendored as tests/bbs_vectors.json because a test must not need the network
# to know what the right answer is. tests/digital_signature.js drives the same
# vectors through the page, so BOTH tests fail at load without this file.
COPY client/src/bbs.js ./
COPY tests/bbs_vectors.json ./
# The wallet's bbs-2023 cryptosuite, flat, for the browser jobs that load it
# for its JSON-LD contexts (ldp_vc_presentation.js and
# vc_presentation_protocols.js). It requires cbor, crypto_bytes, did and mdoc,
# all flat beside it. tests/bbs2023_cryptosuite.js reads it from
# /usr/src/source-tree instead, and its vectors — the W3C vc-di-bbs
# specification's own — are the fixture below.
# client/src/bbs2023.js does require("./contexts/..."), so the vendored JSON-LD
# contexts come too: canonicalization must never depend on fetching one.
# bbs2023.js takes its contexts and offline loader from jsonld_contexts.js
# (#475) and the VC Data Integrity selective-disclosure functions from
# di_selective.js (#476), both shared with the other cryptosuites; without
# them beside the flat copy, bbs2023.js is a MODULE_NOT_FOUND at require.
COPY client/src/bbs2023.js client/src/jsonld_contexts.js client/src/di_selective.js ./
# (iya-sts's copy is NOT flattened here any more. It was, as ./sts_bbs2023.js,
# on the grounds that it had no relative requires; since iya-sts v1.0.0 it
# reads its JSON-LD contexts from ./contexts beside itself, which a flat copy
# cannot have. It is loaded from the iya-sts tree copied into ./sts in stage
# 2, where its contexts and its own node_modules are where it expects them.)
COPY client/src/contexts ./contexts
# The wallet's side of OID4VCI, loaded directly by tests/ldp_vc_issuance.js so
# that it covers what the PAGE does with a Credential Response and not only what
# the issuer sends. Those two are not the same check, and the gap between them
# is where ldp_vc broke: an issuer verified correct by this very test, and a
# step 2 that reported "the response carries no credential".
# metadata_client.js, vci_metadata.js and op_metadata.js are not used by the test
# directly — they are what these two require at load time, and a missing one is
# a MODULE_NOT_FOUND at require, i.e. a hard failure rather than a silent skip.
COPY client/src/vci_wallet.js client/src/sd_jwt_vc.js ./
# sd_jwt_vc.js reads the fourth format, ISO mdoc, through mdoc.js, which
# requires vp_protocols.js for the certificate's key. Both go beside it: a
# module this flat directory lacks is a MODULE_NOT_FOUND at require, and it
# took sd_jwt_vc_engine.js, ldp_vc_issuance.js and ldp_vc_refresh.js down in
# 0.1s on the first containerized run (2026-11-17). Everything else either
# requires (cbor, cose, crypto_bytes, dpop, jws, jose_jwe, did,
# metadata_client) is already copied flat elsewhere in this file.
COPY client/src/mdoc.js client/src/vp_protocols.js ./
# What those now require (#475): sd_jwt_vc.js, vci_metadata.js and
# vp_protocols.js read the format table, and vp_protocols.js signs the
# holder's VP through data_integrity.js; data_integrity_rdfc.js is what
# registers RDFC-1.0 with it, and requires bbs_bls_2020.js (which needs
# bbs_plus_2020.js) so the BbsBlsSignature2020 suites register too.
COPY client/src/vc_formats.js client/src/data_integrity.js client/src/data_integrity_rdfc.js client/src/bbs_bls_2020.js client/src/bbs_plus_2020.js client/src/ecdsa_sd_2023.js client/src/vc_jose_cose.js client/src/jwp.js client/src/sd_cwt.js client/src/anoncreds.js client/src/anoncreds_wallet.js client/src/anoncreds_revocation.js client/src/anoncreds_w3c.js client/src/msgpack.js client/src/amcl_bn254.js client/src/client_auth.js client/src/vc_client_auth_pane.js client/src/cborld.js client/src/vc_barcodes.js client/src/pdf417.js client/src/gordian_envelope.js client/src/acdc.js client/src/gordian_envelope_crypto.js client/src/sskr.js client/src/bc_ur.js client/src/acdc_threshold.js client/src/acdc_schema.js client/src/vp_query.js ./
# The node-only test of that wallet module. It is called sd_jwt_vc_engine.js
# and NOT sd_jwt_vc.js for the reason the neighbouring COPY comments give: this
# directory is flat and the last COPY wins, so a test of that name would
# silently replace the module it drives. It needs its own line because the
# `tests/sd_jwt_vc_*` files above are named individually rather than globbed.
COPY tests/sd_jwt_vc_engine.js ./
# The presentation PROTOCOLS: HAIP 1.0 and SIOPv2 through the pages against
# iya-sts, and their engine (client/src/vp_protocols.js, read from
# /usr/src/source-tree) in node.
COPY tests/vc_presentation_protocols.js tests/vp_protocols_engine.js ./
# The debugger as an OpenID4VP Verifier (client/src/vp_verifier.js, read
# from /usr/src/source-tree); it also requires mdoc_test_issuer.js, copied
# below.
COPY tests/vp_verifier_engine.js ./
# The Data Integrity and Linked Data proof engine (client/src/
# data_integrity.js, read from /usr/src/source-tree), held to Digital
# Bazaar's and Blockcerts' released implementations and to jose (#475).
# And tests/client_module_bindings.js: every name the browser bundles use is
# bound (client/src and the staged common/ modules, read from
# /usr/src/source-tree).
COPY tests/data_integrity_engine.js tests/data_integrity_iyasts.js tests/client_module_bindings.js tests/bbs_bls_2020_engine.js tests/holder_key_algs.js tests/vc_wallet_pq.js tests/ldp_vc_whole_presentation.js tests/ecdsa_sd_2023_engine.js tests/vc_jose_cose_engine.js tests/vc_jose_cose_presentation.js tests/jwp_engine.js tests/sd_cwt_engine.js tests/jwp_sd_cwt_presentation.js tests/anoncreds_engine.js tests/anoncreds_witness.js tests/anoncreds_presentation.js tests/client_auth_engine.js tests/vc_issuance_client_auth.js tests/vc_barcodes_engine.js tests/vc_barcodes_browser.js tests/gordian_envelope_engine.js tests/gordian_witness.js tests/gordian_envelope_browser.js tests/acdc_engine.js tests/acdc_browser.js tests/acdc_keri_ts.js tests/acdc_keri_ts_lib.mjs tests/vp_query_engine.js tests/vc_predicates_browser.js ./
# The Verifier page (#364): the debugger as the OpenID4VP Verifier, in a
# browser, with node playing the wallet.
COPY tests/vc_verifier_page.js ./
# And the same Verifier page against rcbj/oid4vc-wallet, whose binary is
# copied in at the end of this file.
COPY tests/vc_verifier_oid4vc_wallet.js ./
COPY tests/vc_presentation_polaris.js ./
# ISO mdoc: the engine test and the test issuer it and
# vc_presentation_protocols.js require (a shared module, scheduled by nothing).
COPY tests/mdoc_engine.js tests/mdoc_test_issuer.js ./
# A credential collected through the wallet's own issuance pages from an
# offer made on iya-sts's portal: shared by vc_presentation_protocols.js and
# vc_presentation_polaris.js, and scheduled by nothing.
COPY tests/wallet_issuance.js ./
# The test-stack CORS proxy and its node job (#431). The proxy lands FLAT as
# cors-proxy.js (hyphen) beside cors_proxy_engine.js (underscore), so the two
# never collide; the job finds it here or in tests/cors-proxy/ on a host run.
COPY tests/cors_proxy_engine.js tests/cors-proxy/cors-proxy.js ./
# The deferred and QR-image pre-authorized offers through the wallet pages
# (#365); it collects with wallet_issuance.js above.
COPY tests/vci_offer_modes.js tests/vci_configuration_chooser.js ./
# common/crypto/ — the central crypto module of #463: crypto_bytes,
# hash_tools, symmetric_crypto, pk_encryption, pqc, hbs and the facade beside
# them. The WHOLE directory, twice, and both copies are load-bearing:
#
#  * FLAT, beside the test scripts, because the flat client modules copied
#    elsewhere in this file (jws.js, jose_jwe.js, key_material.js, dpop.js,
#    mdoc.js, ...) require('./pqc') and friends, and so do the engines
#    themselves (pk_encryption.js requires ./crypto_bytes, ./pqc and
#    ./symmetric_crypto). This is the image's equivalent of the staging
#    client/build.js and client/Dockerfile do.
#  * At /usr/src/common/crypto, where ../common/crypto from /usr/src/app
#    points, exactly as in a checkout. tests/hash_engine.js and
#    tests/hbs_signatures.js load their subject from there by path, and
#    common/crypto_resolve.js (installed by tests/module_paths.js) sends a
#    failed `./pqc` from the /usr/src/client/src tree there too.
#
# Note the NAMES. tests/crypto_engines.js, pqc_engines.js, hash_engine.js and
# hbs_signatures.js are called that, rather than crypto_bytes.js, pqc.js,
# hash_tools.js or hbs.js, precisely because the modules land FLAT beside the
# test scripts: a test sharing a name with a module here means whichever COPY
# ran last wins, silently. Same trap as jwk_pem.js above.
COPY common/crypto/ ./
COPY common/crypto/ /usr/src/common/crypto/
COPY common/crypto_resolve.js /usr/src/common/crypto_resolve.js
# The facade, common/crypto/crypto_provider.js, against node's own crypto.
COPY tests/crypto_provider_engine.js ./
# DPoP (RFC 9449), loaded directly by tests/dpop_vectors.js so the thumbprint, htu, ath and
# proof can be checked against the RFCs' own published vectors without a browser.
# Omit this COPY and that test vanishes from the image rather than failing, which is
# the silent outcome this file's other comments warn about.
COPY client/src/dpop.js ./
# The wallet's DID module, loaded directly by tests/did_document.js (which is
# named that way ON PURPOSE: this COPY lands the module flat as did.js, so a test
# called did.js would silently overwrite it or be overwritten by it, depending on
# which COPY ran last) and by tests/vc_did.js, which resolves the issuer's DID
# with the same code the pages use.
COPY client/src/did.js ./
COPY client/src/metadata_client.js client/src/vci_metadata.js client/src/op_metadata.js ./
# The protocol catalogues those modules (and ssf_events.js, scim_client.js)
# require as "./catalog/<name>.json" — generated from models/catalog/, and a
# sibling path precisely so that a flat copy like these can resolve it.
COPY client/src/catalog ./catalog
# The Kerberos v5 codec, loaded directly by tests/krb5_crypto_vectors.js so the
# RFC 3961/3962/8009 vectors can be checked with no browser and no KDC.
#
# These modules are named krb5_* in common/krb5/ rather than crypto.js /
# primitives.js BECAUSE of this flat copy — a crypto.js landing beside the test
# scripts is the kind of shadowing that fails somewhere else entirely. For the
# same reason the TEST is krb5_crypto_vectors.js and not krb5_crypto.js: two
# files of one name copied here means whichever COPY ran last wins, and the test
# would end up loading itself.
COPY common/krb5/krb5_primitives.js common/krb5/krb5_crypto.js ./
COPY common/krb5/krb5_asn1.js common/krb5/krb5_messages.js ./
COPY common/krb5/krb5_describe.js common/krb5/krb5_keytab.js ./
COPY common/krb5/krb5_gss.js common/krb5/krb5_client.js ./
COPY common/krb5/krb5_ndr.js common/krb5/krb5_pac.js ./
# krb5_ranges.js joined the set when the AS exchange page grew its hex tab: it
# maps each byte to the ASN.1 element that owns it. Required by
# tests/krb5_ranges_offsets.js AND by client/src/kerberos_hex.js, so it is
# bundle source as well as test input.
# The SPNEGO codec, loaded flat beside the tests by krb5_spnego_codec.js and
# krb5_spnego_http.js — and, crucially, by krb5_codec_sync.js, which compares
# this copy on the wire against iya-sts's own under ./sts. Miss it here and
# that test fails to find the canonical copy, which reads as a broken codec
# rather than a missing COPY.
COPY common/krb5/krb5_spnego.js ./
COPY common/krb5/krb5_ranges.js ./
# The field-name table krb5_ranges.js requires. Same two readers: the test
# below and the browser bundle. Without this COPY the ranges module fails to
# load in the image while working perfectly on a host run, which is the trap
# jwk_pem_encoding.js checks for.
# krb5_fast.js beside it: FAST armor and OTP (the AS page's step 3), required
# by krb5_describe.js as well as by tests/krb5_fast_otp.js, so without it the
# describer itself fails to load here. One line for both, because this stage
# is at the layer budget jwk_pem_encoding.js holds it to.
COPY common/krb5/krb5_field_names.js common/krb5/krb5_fast.js ./
COPY tests/krb5_crypto_vectors.js tests/krb5_codec.js tests/krb5_describe_output.js tests/kerberos_decoder_page.js tests/krb5_codec_sync.js tests/kerberos_as_page.js ./
COPY tests/kerberos_tgs_ap_page.js ./
COPY tests/krb5_pac_layout.js ./
COPY tests/kerberos_delegation_page.js ./
# The two Windows-interop jobs. krb5_windows_vectors.js needs its CAPTURE as
# well as its script — it asserts a recorded exchange from a real Windows KDC
# and has nothing to do without it — and krb5_real_dc.js is scheduled by
# run-report.js even though it skips unless KRB5_DC_HOST names a live domain
# controller. A scheduled script that is not in the image fails with
# MODULE_NOT_FOUND in 0.0s while passing on every host run, which is the trap
# jwk_pem_encoding.js checks for; it caught exactly this pair.
COPY tests/krb5_windows_vectors.js tests/krb5_real_dc.js ./
# The dual-target delegation test. Its mock half runs in the image, so it is
# not optional here; the Windows half skips without a domain controller.
# krb5_fast_otp.js on the same line: FAST and OTP's vectors, iya-sts's codec,
# and an armored exchange with its KDC in process — the same tree the
# delegation job loads, and the same layer, for the budget's sake.
# krb5_s4u_x509_user.js too (#690): MIT's S4U bytes, iya-sts's codec and KDC.
COPY tests/krb5_delegation_interop.js tests/krb5_fast_otp.js \
     tests/krb5_s4u_x509_user.js ./
# The hex view's range arithmetic. Its module is copied by the krb5 block
# above; this is the test that checks the offsets are absolute.
COPY tests/krb5_ranges_offsets.js ./
# The six pages' layout: does each one put the control it exists for on the
# first screen? It needs the site and nothing else — no KDC, no api — which is
# the point of it being its own job rather than an assertion inside the page
# tests that skip without a KDC.
COPY tests/kerberos_page_density.js ./
# SPNEGO: the codec's own byte-level test, the HTTP handshake end to end, and
# the page. The first two are node-only and never skip; the third needs the
# stack. jwk_pem_encoding.js fails the build's own sanity check when a script
# run-report.js schedules is not copied here — which is how this line got
# written, rather than by remembering.
COPY tests/krb5_spnego_codec.js ./
COPY tests/kerberos_spnego_page.js ./
# And the SIGN-IN, which is a different door from the protected page the job
# above drives: `/authn/spnego` turns a ticket into a SESSION, and this job then
# completes an OIDC Authorization Code flow on it. It requires
# tests/sts_applications.js — staged further up — because it registers its
# application with `appAuthnMechanism: spnego` before the flow starts.
COPY tests/kerberos_spnego_signin.js ./
# And the same two doors driven by MIT KERBEROS ITSELF — kinit, klist, kvno,
# kdestroy and curl --negotiate — which is the only job here that exercises the
# mock KDC with a client nobody in this project wrote. `krb5-user` in the apt
# list above is what makes it run rather than skip. It needs no browser and no
# api.
COPY tests/krb5_mit_client.js ./
# The field names on those ranges. It also reads the PAGES and their bundles as
# text, which arrive through the client/public and client/src COPY lines.
COPY tests/krb5_field_naming.js ./
# The ticket history store. It loads client/src/kerberos_panes.js, which the
# krb5 block above already copies flat beside the codec it requires.
COPY tests/krb5_ticket_history.js ./
COPY tests/krb5_delegation_chain.js ./
COPY client/src/kerberos_panes.js ./
# kerberos_panes.js requires ./kerberos_hex inside a function, so a flat copy
# that reached that path without it would fail when called (#429).
COPY client/src/kerberos_hex.js ./

# ---------------------------------------------------------------------------
# Staging stage 1b. Split off the end of stage 1 on 2026-11-16, when the
# merges of that day took stage 1 to 101 layer instructions against the
# budget of 100 (everyDockerfileStaysUnderTheLayerLimit() in
# tests/jwk_pem_encoding.js). Same rules as stage 1. The final image copies it
# immediately after stage 1, so every line below lands in the order it always
# did and a basename collision still resolves the same way.
# ---------------------------------------------------------------------------
FROM ubuntu:latest AS files1b
WORKDIR /usr/src/app
# Moved here from the end of stage 1 on 2026-12-12, when the Kerberos
# delegation merges took stage 1 back to 101 layers.
#
# The Operations History pane. It loads client/src/kerberos_history.js, which
# requires client/src/op_history.js — the store the SAML, WS-Trust and
# WS-Federation logs share — so both come in flat.
COPY tests/krb5_operation_history.js ./
COPY client/src/kerberos_history.js client/src/op_history.js ./
#
# THE WIRING HALF OF BOTH PANE TESTS reads the five pages, their bundles and the
# two partials as TEXT — a page that includes a pane and never mount()s it
# renders an empty div, which no browser test can tell apart from a workflow
# that has done nothing, and no runtime check can see at all. Those tests
# resolve those files as ../client/src and ../client/public relative to
# themselves, so the copies below land in that repository-shaped layout rather
# than flat: WORKDIR is /usr/src/app, so ../client is /usr/src/client. Without
# them both tests fail in the image with "missing from client/src" while
# passing on every host run — the same shape as the krb5_as_exchange.js
# omission the collision check in tests/jwk_pem_encoding.js was written for.
#
# Nothing here is REQUIREd except kerberos_history.js (loadHistory() prefers
# this copy over the flat one), which is why op_history.js and
# kerberos_panes.js are beside it: a relative require resolves against the file,
# not against the test.
COPY client/src/kerberos.js client/src/kerberos_tgs.js client/src/kerberos_ap.js /usr/src/client/src/
COPY client/src/kerberos_delegation.js client/src/kerberos_decoder.js client/src/kerberos_tickets.js /usr/src/client/src/
COPY client/src/kerberos_history.js client/src/kerberos_panes.js client/src/op_history.js /usr/src/client/src/
# kerberos_hex.js is read as TEXT by tests/krb5_field_names.js, which checks the
# two things about the renderer no browser test can see: that the readable
# gutter is per-byte cells carrying a range (so hovering a byte lights its
# character), and that the strip leads with the RFC's field name.
COPY client/src/kerberos_hex.js /usr/src/client/src/
COPY client/public/kerberos.html client/public/kerberos_tgs.html client/public/kerberos_ap.html /usr/src/client/public/
COPY client/public/kerberos_delegation.html client/public/kerberos_decoder.html /usr/src/client/public/
COPY client/public/partials/krb_history.html client/public/partials/krb_tickets.html /usr/src/client/public/partials/
COPY client/public/css/kerberos.css /usr/src/client/public/css/
# The SIXTH page of the workflow, and the one nothing above names, because it is
# the one whose file name does not begin with `kerberos`. Both pane tests list
# spnego.js/spnego.html among the pages they read as TEXT, so without these two
# lines they fail in the image with "spnego.js is missing from client/src" —
# and krb5_field_naming.js, which discovers the pages by the stylesheet they
# load rather than by a list, does not fail at all: it finds five instead of six
# and every assertion below simply has one less page to make.
COPY client/src/spnego.js /usr/src/client/src/
COPY client/public/spnego.html /usr/src/client/public/
COPY tests/captures ./captures
# The W3C vc-di-bbs test vectors tests/bbs2023_cryptosuite.js asserts
# against (#470, B1), and the vc-di-ecdsa ecdsa-sd-2023 ones
# tests/ecdsa_sd_2023_engine.js does (#476). Here rather than beside bbs2023.js in files1, which is
# at this suite's layer budget.
COPY tests/fixtures/vc_di_bbs_vectors.json tests/fixtures/vc_di_ecdsa_sd_vectors.json tests/fixtures/jwp_jpa15_vectors.json tests/fixtures/sd_cwt_09_vectors.json tests/fixtures/acdc_vectors.json ./fixtures/
# The walk through docs/v0.9.6/vc/'s tutorials. Here rather than beside
# vci_offer_modes.js in files1, which is at this suite's layer budget.
COPY tests/vc_user_guide.js tests/saml_wstrust_user_guide.js ./

# ---------------------------------------------------------------------------
# Staging stage 2 of 3. Same rules as stage 1; see the header. It starts a
# fresh layer chain, which is the whole point — but note that it therefore
# knows nothing of what stage 1 copied, and must not: nothing here reads a
# file, every line is a COPY from the build context.
# ---------------------------------------------------------------------------
FROM ubuntu:latest AS files2
WORKDIR /usr/src/app

# ---------------------------------------------------------------------------
# IYA STS ITSELF, AS ITS RELEASE IMAGE SHIPS IT (2026-11-12).
#
# Several jobs load iya-sts's own modules in process: the Kerberos codec
# cross-check (krb5_codec_sync.js), the bbs-2023 cryptosuite comparisons
# (bbs2023_cryptosuite, vc_did, ldp_vc_issuance, ldp_vc_refresh), and the
# WebAuthn cross-implementation check. This used to copy each module they need
# out of the sts/ submodule file by file, and every gitlink bump moved that set:
# at v1.0.0 webauthn.js started loading common/helpers — most of the service —
# and bbs2023.js started reading its contexts from beside itself, so the
# hand-kept list could no longer be kept by hand.
#
# So the whole runnable tree comes from the image the stack RUNS
# (docker-compose-run-tests.yml names it as the `iyasts` build context, from
# the same IYA_STS_IMAGE), compiled, with its own node_modules. A module
# loaded out of ./sts resolves its requires against ./sts/node_modules and
# finds its siblings where it expects them, so there is no closure to
# maintain. This repository has no iya-sts checkout (the sts/ submodule was
# removed on 2026-11-13), so this is the only way iya-sts's code reaches the
# image, and testsImageTakesIyaStsWhole() in tests/jwk_pem_encoding.js fails
# if a `COPY sts/...` line comes back.
#
# iya-sts's own Express (4) comes with it, in ./sts/node_modules, which node
# reaches walking up from sts/common/app.js before it reaches this package's
# Express 5 — the arrangement an `npm install --prefix sts express` in the
# final stage used to make by hand.
# ---------------------------------------------------------------------------
COPY --from=iyasts /usr/src/sts ./sts
# The Kerberos relay's modules, loaded directly by tests/api_krb5_relay.js: it
# drives them rather than going over HTTP, so every refusal can be checked with no
# running service. Copied FLAT, like api/ssrf_guard.js below, and the test resolves
# either layout through module_paths.js — the same arrangement every other borrowed
# module here uses. (api/ssrf_guard.js is not repeated: it is already copied
# further down, and copying it twice is how the two lines drift apart.)
COPY api/krb5_relay.js api/krb5_frame.js api/krb5_kkdcp.js ./
COPY tests/api_krb5_relay.js tests/api_krb5_kkdcp.js ./
# The two LDAP tests. Unlike the Kerberos relay above, NOTHING out of api/ or
# sts/ is copied for them: both drive the running services over HTTP — the api's
# POST /ldap/* endpoints and the mock's GET /ldap views — rather than loading a
# module in-process. That is deliberate, and it is what keeps the LDAP jobs out
# of the class of failure the note above records: a test that loads a module out
# of iya-sts's tree acquires that tree's own CONFIG_FILE resolution and
# its dependency closure, both of which have broken this image before.
#
# These two lines are not optional and their absence is silent on every host
# run: run-report.js schedules both scripts, and without the COPY each fails in
# the image with MODULE_NOT_FOUND in a tenth of a second while passing
# everywhere else. testsImageHasNoCollidingFilenames() in
# tests/jwk_pem_encoding.js is what catches that, and it caught exactly this
# when the two tests were first written.
COPY tests/api_ldap.js tests/ldap_page.js ./
# LDAP sessions, client certificates and SASL EXTERNAL: tests/api_ldap_session.js
# drives api/ldap_client.js and api/ldap_sessions.js directly against an
# in-process directory. They go in a directory of their OWN rather than flat,
# because both require `ldapjs`, which is not a dependency of this package and
# cannot be (it is the rcbj/node-ldapjs fork, a submodule of api/): the test
# puts iya-sts's copy of the same fork, ./sts/node_modules (the COPY
# --from=iyasts above), on NODE_PATH before it loads them. Its certificates
# come from x509.js and key_material.js, copied flat below for the PKI jobs.
COPY api/ldap_client.js api/ldap_sessions.js ./ldap_api/
COPY tests/api_ldap_session.js ./
# The PKI workflow's four jobs, and everything they load.
#
# The three node-only ones drive the modules directly — the certificate
# authoring (client/src/x509.js), the key material and keystore formats
# (client/src/key_material.js) and the TLS probe (api/tls_probe.js) — so those
# modules are copied FLAT beside the tests, like every other borrowed module
# here, and the tests resolve either layout through module_paths.js.
#
# x509.js requires ./key_material, which requires ./jose_jwe (copied further
# up), so the closure is those three plus what jose_jwe already needed. Both
# need `pkijs` and `asn1js`, which is why tests/package.json declares them: a
# borrowed module's own requires resolve from where the module LIVES, and in
# this image that is beside the tests.
#
# openssl is already installed at the top of this file for the WS-Trust schema
# work; pki_x509.js and pki_key_formats.js assert by asking it what it reads,
# and say so rather than skipping if it is absent.
# cert_viewer.js is the certificate dialog's module; cert_viewer_fields.js
# reads its Fields tab and x509.js's certificateFields() against OpenSSL.
COPY client/src/x509.js client/src/key_material.js client/src/pki_store.js \
     client/src/cert_viewer.js ./
# The post-quantum X.509 layer, which key_material.js and x509.js both require
# now. `common/crypto/pqc.js` is ALREADY copied further up, flat as `pqc.js`,
# and this module requires `./pqc`, so it resolves —
# and this file adds nothing but the PKIX binding of it. The name trap called
# out around pqc.js applies here too: the TEST is pki_pqc_x509.js and the MODULE
# is pqc_x509.js, deliberately different, because both land flat in this
# directory and a collision would silently make one of them the other.
COPY client/src/pqc_x509.js ./
COPY api/tls_probe.js ./
COPY tests/pki_x509.js tests/pki_key_formats.js tests/api_tls_probe.js \
     tests/cert_viewer_fields.js ./
# tests/openssl35.js is the post-quantum ORACLE, and it is a module rather than
# a copy inside each test because two of them need it: the `openssl` binary in
# this image is 3.0 and has no ML-DSA, SLH-DSA or ML-KEM, while node 24.22.1's
# own OpenSSL is 3.5.9 and has all three. Its header explains the split.
COPY tests/pki_pqc_x509.js tests/openssl35.js ./
COPY tests/pki_page.js tests/pki_mutual_tls.js ./
# The WebAuthn decoder, loaded directly by tests/webauthn_decode.js: the CBOR
# reader, the COSE_Key decoder (which requires ./jwk_pem, copied above) and the
# artifact parser/verifier. The vectors beside them are real ceremonies produced
# by this image's own Chrome 121 via the WebDriver virtual authenticator, kept as
# data so the test needs no browser and cannot flake.
COPY client/src/cbor.js client/src/cose.js client/src/webauthn.js ./
# The STS's WebAuthn verifier, for tests/webauthn_cross_impl.js, is not
# copied here: it comes with iya-sts's whole tree in stage 2, at
# ./sts/authn/webauthn.js, where its relative requires (common/helpers and
# most of the service since v1.0.0) resolve.
COPY tests/webauthn_decode.js tests/webauthn_vectors.json tests/webauthn_analyzer_page.js tests/webauthn_lab_page.js tests/webauthn_cross_impl.js tests/webauthn_oidc_mfa.js tests/webauthn_extension.js ./
# The browser extension's CI build, side-loaded by tests/webauthn_extension.js.
# It is GENERATED, not committed: build.js stamps the version in and bakes the
# origin the browser will see the mock STS on, which differs between the
# containerized stack and a host run. The launchers call buildBrowserExtension()
# (common/common.sh) before compose builds, exactly as they render the walt.id
# configuration — and for the same reason. If this COPY fails with "not found",
# that call did not happen.
COPY extension/dist/ci ./extension-ci
# The shipped build too, and only so that tests/webauthn_extension.js can prove
# the CI build differs from it in exactly one file. Without it that section
# cannot run at all, which would leave the one assertion that stops a test-only
# bypass creeping into the arm path checking nothing.
COPY extension/dist/chrome ./extension-chrome
# The two halves of the edge landings' hand-off contract, which
# tests/edge_landing_contract.js compares: the module deployed to Lambda@Edge by
# Terraform and the client module browserified into the page (copied just above).
# They cannot import each other, so a rename on one side alone is invisible until
# a deployed sign-in reports that nothing arrived — this is where it gets caught,
# before the deploy.
COPY infra/edge/edge_common.js ./
# The api modules tests/api_ssrf_guard.js and tests/api_connect_timeout.js
# exercise. Copied flat, like the client modules above; the tests look for them in
# both layouts. Note that api_connect_timeout.js also reads api/env/*.js and
# api/server.js when they are present, and skips that half of itself when they are
# not — so it is useful here without the whole api tree being staged.
COPY api/ssrf_guard.js ./
COPY api/connect_timeout.js ./
# #434: the one reading of a request's sslValidate, unit-tested by the same
# job.
COPY api/ssl_validate.js ./
# The debugger embedded in the mock STS (embedded/CLAUDE.md). The test reads
# the socket listener and the two embedded configurations; the two env files
# arrive RENAMED, because this directory is flat and both are `embedded.js`.
# client/build.js is not copied, so its DEPLOYMENT check says it skipped.
COPY tests/embedded_deployment.js ./
COPY common/tls_listener.js ./
COPY client/src/env/embedded.js ./embedded_client_env.js
COPY api/env/embedded.js ./embedded_api_env.js
COPY tests/schemas ./schemas
# The suite's own headless-by-default check. It starts no browser: it READS this
# directory, so it needs nothing here except to BE here — and every test script
# copied above has landed flat beside it. Without this COPY the job run-report
# schedules for it fails in the image with MODULE_NOT_FOUND in 0.0s while
# passing on every host run, which is the failure jwk_pem_encoding.js watches
# for and is how it was caught.
# NOTE, for whoever adds the next test that drives the mock over HTTP: the
# sts/ files above land in ./sts/<dir>/ rather than flat precisely so that a
# test and a mock MODULE of the same basename cannot overwrite each other.
# tests/admin_api.js used to sit here on a line of its own for exactly that
# reason — its basename is also sts/mgmt-api/admin_api.js — and adding such a
# file to the flat list without noticing is the collision
# testsImageHasNoCollidingFilenames() exists to catch.

# (Moved here from files1 on 2026-11-13, when that stage reached 105 layer
# instructions against the budget of 100.)
# Where the stacks' images come from: tests/image_mirror_coverage.js checks
# that every image the three stack compose files (docker-compose-run-tests.yml,
# docker-compose.yml, keycloak-tests.yml, all copied above)
# pull, and every FROM in the six Dockerfiles they build, is covered by the
# ghcr.io mirror — iya-sts's release image included. It needs the list and
# those Dockerfiles, renamed flat because this directory is flat.
# client/Dockerfile is already here as client_Dockerfile.
COPY tests/image_mirror_coverage.js ./
COPY .github/image-mirror.txt ./
COPY api/Dockerfile ./api_Dockerfile
COPY keycloak-wsfed/Dockerfile ./keycloak-wsfed_Dockerfile
COPY shibboleth-idp/Dockerfile ./shibboleth-idp_Dockerfile
# It also reads the images built INTO the mirror (and the Dockerfile of the
# one built from this checkout), the three Dockerfiles built outside the
# compose files, and the six places that build those — in one COPY where the
# flat names are their own.
COPY .github/image-mirror-builds.txt .github/workflows/terraform.yml \
     .github/workflows/website-deploy-test.yml \
     .github/workflows/website-deploy.yml .github/workflows/dockerimage.yml \
     deploy/deploy-local.sh infra/terraform-local.sh ./
COPY shibboleth-idp/dist/Dockerfile ./shibboleth-idp-dist_Dockerfile
COPY tests/anoncreds-witness/Dockerfile ./tests-anoncreds-witness_Dockerfile
COPY tests/gordian-witness/Dockerfile ./tests-gordian-witness_Dockerfile
COPY infra/Dockerfile ./infra_Dockerfile
COPY deploy/Dockerfile ./deploy_Dockerfile
COPY embedded/Dockerfile ./embedded_Dockerfile

# ---------------------------------------------------------------------------
# Staging stage 3 of 3, split off `files2` on the 2026-09-15 bump, when that
# stage reached 105 layer instructions against the budget of 100. Same rules
# as the other two; the boundary moved nothing but a FROM and a WORKDIR, so
# every line below is still copied into the image after every line above.
# ---------------------------------------------------------------------------
FROM ubuntu:latest AS files3
WORKDIR /usr/src/app

# RFC 9700 (OAuth 2.0 Security BCP). Two scripts, and they need each other's
# company here for opposite reasons. rfc9700_flows.js is Selenium and is gated
# on RFC9700_STS_URL, so it does nothing without the second, compliant STS
# instance; rfc9700_client.js needs no browser and no service at all and runs
# on every job list, which is exactly why its absence from this image would
# have shown up as MODULE_NOT_FOUND in 0.0s rather than as a skip.
COPY tests/rfc9700_flows.js tests/rfc9700_client.js ./
# ...AND THE CLIENT SOURCE TREE, because rfc9700_client.js is the one test here
# whose subject IS that tree. Two thirds of its checks are lexical — no iframe
# anywhere under client/src or client/public, no postMessage with a '*' target
# origin, no token in a query string, /callback building its Location from
# configuration alone — so a file copied flat beside the test cannot answer any
# of them. It walks directories, and the directories have to be here.
#
# /usr/src/client, because the script computes them as ../client/{src,public}
# from /usr/src/app; the kerberos COPYs further up already land in that
# directory for the same reason. The FLAT copies above are unaffected and stay
# — other tests require those modules by their own name.
#
# What is deliberately NOT copied is client/public/js: those are the browserify
# bundles, they are gitignored, they are 90 MB, and a fresh checkout (CI) does
# not have them either — so leaving them out is what makes this image see the
# same tree a clone sees. The partials are copied because the walk recurses and
# they are markup this application wrote.
#
# Without this the job failed in 0.0s with
#   Error: Cannot find module '/usr/src/client/src/rfc9700.js'
# on a run where every host run had been green: the script was in the image and
# its subject was not.
COPY client/src /usr/src/client/src
COPY client/public/*.html /usr/src/client/public/
COPY client/public/partials /usr/src/client/public/partials
COPY client/server.js /usr/src/client/server.js
# The Hashing / Encoding Tools page's hashing, in node against OpenSSL, NIST's
# own sample values and `openssl mac`'s KMAC. It needs NO flat copy of its
# subject and that is why it sits here rather than in the list of client
# modules above: it loads /usr/src/common/crypto/hash_tools.js and reads
# client/public/encoding_tools.html out of the TREES staged above, exactly as
# rfc9700_client.js does. There IS a flat hash_tools.js too (the whole of
# common/crypto/ is copied flat, for the modules that require it as a
# sibling), which is why the test names the tree copy by its full path
# rather than leaving the choice to the resolution order.
COPY tests/hash_engine.js ./
# The XACML editor and decision test, in node. Same shape as the
# hashing job above: the subject is the client source tree this image
# has just staged, and a flat copy would make the workbench exist
# twice. The stylesheet is not in that HTML copy, so it is named.
COPY tests/xacml_engine.js tests/xacml_page.js tests/xacml_combiners.js \
    tests/xacml_pdp_paths.js tests/xacml_formats.js ./
COPY tests/xacml_function_cases.js tests/xacml_functions_engine.js \
     tests/xacml_functions_page.js ./
# The api's OTP validation relay and reader relay, over HTTP. It builds its
# verifier's certificate with client/src/x509.js from the tree staged above.
COPY tests/api_otp_smartcard.js ./
COPY client/public/css/xacml.css /usr/src/client/public/css/xacml.css
# The GNAP client instance, in node, and one signed grant against
# iya-sts. The stylesheet is not in the HTML copy above. The proxy
# decides and has no axios, so it is copied flat beside the test:
# this image has no api tree. Do not also flat-copy gnap_client.js.
# The job loads that module from the client/src tree staged above.
COPY tests/gnap_engine.js ./
COPY client/public/css/gnap.css /usr/src/client/public/css/gnap.css
COPY api/gnap_proxy.js ./
# The GNAP jobs that drive iya-sts: the whole grant lifecycle with a
# browser approving the interaction, POST /gnap/call end to end, and
# the page. gnap_live.js is their shared helper (application names,
# /admin-api, a client certificate from the openssl above, approval in
# a browser). They load gnap_client.js from the staged client/src too.
COPY tests/gnap_live.js tests/gnap_protocol.js tests/api_gnap.js \
     tests/gnap_page.js ./
# ISO 7816 command and response APDUs, and BER-TLV, in node. Like
# hash_engine.js it loads client/src/iso7816.js out of the tree the
# COPY client/src line above staged, so this script must not also get
# a flat copy of that module. A second copy would make the job load
# whichever file resolution order found.
COPY tests/smartcard_engine.js tests/smartcard_page.js \
     tests/smartcard_recorded.json tests/smartcard_card_vectors.json ./
# The three api modules the engine job loads. They decide and do not
# pull axios. Flat, beside the test, because this image has no api
# tree. Do not also flat-copy the client codecs: the job reads those
# from the client/src tree staged above.
COPY api/otp_verify.js api/smartcard_reader.js api/otp_hid.js ./
# The stateful hash-based signature job and its vendored vectors. Like
# hash_engine.js it loads its subject by full path —
# /usr/src/common/crypto/hbs.js, copied with the rest of common/crypto/ —
# but the
# VECTORS are data beside the test and have to be here, and their absence
# would not fail the build: the job would fail at load with ENOENT naming a
# JSON file, in a tenth of a second, on every containerized run while passing
# on every host one.
COPY tests/hbs_signatures.js tests/hbs_vectors.json ./
# Post-quantum and HPKE JWE (#312). Like the job above it loads its
# subjects (hpke.js, jwe_kem.js, jose_jwe.js) from the client tree
# `COPY client/src` stages and pqc.js from common/crypto/; the three vector
# files are data beside the test.
COPY tests/hpke_jwe_engine.js tests/hpke_pq_vectors.json \
     tests/hybrid_kem_vectors.json tests/jose_hpke_vectors.json ./
# POST-QUANTUM XML SIGNATURE. Like the two above it needs no flat copy of its
# subjects: `common/xmldsig.js` is already flat as `xmldsig.js`,
# `common/crypto/pqc.js` and `common/crypto/hbs.js` are already flat as
# `pqc.js` and `hbs.js`, and `client/src/xmldsig_pqc.js` is in the tree
# `COPY client/src` stages.
#
# THE TEST AND THE BRIDGE SHARE A BASENAME AND THAT IS HANDLED RATHER THAN
# RISKED. This directory is flat and the last COPY wins, so a flat copy of
# `client/src/xmldsig_pqc.js` would land on this test and the job would run the
# module instead — silently, since a module with no main block exits 0. The
# test therefore looks for the bridge under a DIFFERENT flat name
# (`xmldsig_pqc_bridge.js`, which nothing writes) before falling back to
# ../client/src, so the mirror is the only copy and there is nothing to
# collide with.
COPY tests/xmldsig_pqc.js ./
# COMPOSITE ML-DSA AND ML-KEM IN XML under the provisional identifiers of
# rcbj/iya-sts#2696. The same subjects as the job above and the WS-Trust
# key jobs below (wss_verify.js, pq_xml_keys.js and key_import.js flat;
# xmldsig_pqc.js and wstrust_protection.js from the staged client/src),
# and the published vectors (RFC 10073, draft-ietf-lamps-pq-composite-kem-24
# Appendix G) as data beside it.
COPY tests/xmldsig_composite.js ./
COPY tests/fixtures/composite_xml_vectors.json ./fixtures/
# The WS-Trust response's message signature and the key readers (#639). Its
# subjects are copied flat beside it, where their `require("./xmldsig")`
# finds common/xmldsig.js's flat copy above, and x509.js, key_material.js and
# pqc_x509.js are already flat for the PKI jobs. pq_xml_keys.js (the
# post-quantum XML key readers: ML-DSA and SLH-DSA signing material, ML-KEM
# recipients and decryption keys) takes xmldsig_pqc.js's signerFor and kemFor
# as arguments rather than requiring them, because a flat
# `require("./xmldsig_pqc")` would find the TEST of that name. None of the
# three names is a test's.
COPY client/src/wss_verify.js client/src/key_import.js \
     client/src/pq_xml_keys.js ./
COPY tests/wstrust_response_security.js ./
# The EC, EdDSA and post-quantum key formats both WS-Trust pages read. Its
# subjects are the same flat copies as the job above's; tests/openssl35.js is
# flat for the PKI jobs, and the `openssl` binary above writes the classical
# fixtures.
COPY tests/wstrust_key_formats.js ./
# The WS-Trust message-protection XPath maps: the module half (signing,
# encryption, response checks, the builder's model, iya-sts interop) and the
# page half (the real pages in jsdom). Both read client/src, common/ and the
# pages from /usr/src/source-tree, so wstrust_protection.js needs no flat
# copy; the iya-sts vectors are data beside the test, recorded from iya-sts's
# own TypeScript because that tree is not in this image.
COPY tests/wstrust_xpath_maps.js tests/wstrust_xpath_iya_vectors.json \
     tests/wstrust_xpath_page.js ./
# The response page's Token Details and the next hop's token (#669): the
# module and both pages from /usr/src/source-tree, as the job above.
COPY tests/wstrust_delegation_details.js ./
# FrodoKEM against the reference implementation's own Known Answer Tests. The
# SUBJECT needs no flat copy — client/src/frodokem.js is in the tree `COPY
# client/src` stages — but the VECTORS are data beside the test and their
# absence would not fail the build: the job would die at load with ENOENT
# naming a JSON file, in a tenth of a second, on every containerized run while
# passing on every host one. Same trap hbs_vectors.json carries.
COPY tests/frodokem_vectors.js tests/frodokem_vectors.json ./
# The HTTP tab on the OAuth2/OIDC token exchange and Token Endpoint Results
# panes. It is NOT covered by the `tests/oauth2_*` glob above — the name starts
# with the thing being shown rather than with the workflow showing it — and a
# script run-report.js schedules but this image never copies fails here with
# MODULE_NOT_FOUND in 0.0s while passing on every host run. That is what
# testsImageHasNoCollidingFilenames() in jwk_pem_encoding.js caught, and this
# line is the fix it asked for.
COPY tests/token_http_exchange.js ./
COPY tests/browser_tests_headless.js ./
COPY tests/driver_quit_reachable.js ./
# The authored-markup check. It READS client/public, which this image does not
# carry, so in here it skips by name and does its work on a host run and in CI —
# the same arrangement as xml_parse_inert.js. It is copied anyway, and must be:
# run-report.js schedules it, and a scheduled script that never reaches the
# image dies with MODULE_NOT_FOUND in 0.0s, which reads as a broken test rather
# than as a missing line here.
COPY tests/page_markup_well_formed.js ./
COPY tests/run-report.js ./
# Shared test helpers (populateMetadata, ...). The test scripts require it as
# ../common/tests.js; WORKDIR is /usr/src/app, so it must land in /usr/src/common.
# ---------------------------------------------------------------------------
# SCIM 2.0.
#
# Three test scripts and the three modules they load directly. The modules land
# FLAT beside the test scripts, which is why each of the three tests is named
# scim_<something> and none of them is called scim_client.js or
# scim_proxy.js — two files of one name copied here means whichever COPY ran
# last wins, silently, and the test would end up loading itself. Same trap
# jwk_pem.js and metadata_schema.js above record.
#
# `api/scim_proxy.js` is the first module this image takes from api/ rather
# than from client/src or common/, and it can be taken because it has no axios
# and no network in it — it only DECIDES. That is what lets scim_engine.js
# assert every refusal the backend call path can produce with no api running.
#
# Omit any of these three COPYs and the test does not fail: module_paths.js
# looks for the checkout path first and finds nothing in the image, so the
# whole file throws at load with "could not locate" — which names the module
# rather than this line. Both scim_client.js and scim_scenarios.js are ALSO
# browser bundle source, so a rename on either side has to be made here too.
COPY client/src/scim_client.js client/src/scim_scenarios.js ./
# scim_client.js requires ./rfc6750 (Copy Token's credentials), and a flat
# copy resolves that beside itself. Found by flatCopiedModulesCarryTheirRequires()
# in jwk_pem_encoding.js (#429).
COPY client/src/rfc6750.js ./
COPY api/scim_proxy.js ./
COPY tests/scim_engine.js tests/scim_protocol.js tests/scim_page.js ./
# ---------------------------------------------------------------------------
# SHARED SIGNALS (SSF 1.0), CAEP 1.0 AND RISC 1.0.
#
# Eight test scripts and the seven modules they load directly, FLAT beside the
# tests — which is why every one of these scripts is named `ssf_<something>`,
# `caep_<something>`, `risc_<something>` or `api_ssf.js` and none of them is
# called `ssf_client.js`, `ssf_events.js`, `ssf_history.js`,
# `caep_session.js`, `risc_account.js`, `ssf_proxy.js` or
# `ssf_receiver.js`. Two files of one name
# copied here means whichever COPY ran last wins, silently, and the test would
# end up loading itself. Same trap the SCIM block above records.
#
# Note there is no `common/` entry: unlike Kerberos and SPIFFE this workflow
# stages nothing out of common/ — its whole protocol lives in client/src, and
# `jws.js` (already copied for the JOSE tests) is where every signature goes.
#
# `api/ssf_proxy.js` and `api/ssf_receiver.js` are taken for `scim_proxy.js`'s
# reason: neither has axios and neither has express, so both only DECIDE. That
# is what lets `ssf_engine.js` assert every refusal the backend call path can
# produce, and every bound on the push inbox, with no api running at all.
#
# All three of the client modules are ALSO browser bundle source, so a rename
# on either side has to be made here too.
COPY client/src/ssf_client.js client/src/ssf_events.js ./
COPY client/src/ssf_history.js client/src/caep_session.js ./
COPY client/src/risc_account.js ./
# Both caep_session.js and risc_account.js require ./session_handoff, which
# a flat copy resolves beside itself (#429).
COPY client/src/session_handoff.js ./
COPY api/ssf_proxy.js api/ssf_receiver.js ./
# The OpenID4VP relay (POST /oid4vp/call) and its engine test. The module
# requires ssf_proxy.js, copied flat on the line above.
COPY api/oid4vp_proxy.js tests/api_oid4vp_proxy.js ./
# The Verifier role's sessions (#364): the module, decision-only like the
# two above, and its test, which drives it flat and the routes over HTTP.
COPY api/oid4vp_verifier.js tests/api_oid4vp_verifier.js ./
# api/server.js, as TEXT for api_oid4vp_proxy.js's route checks (that the
# handler sets every outbound cap and uses both guarded agents), so they run
# in the image and in CI and not only in a checkout. Renamed off .js so
# nothing loads it and jwk_pem_encoding.js's in-image require check does
# not try to resolve the api's own modules beside it.
COPY api/server.js ./api_server.js.txt
COPY tests/ssf_engine.js tests/ssf_protocol.js ./
COPY tests/api_ssf.js tests/ssf_page.js ./
# CAEP is a VOCABULARY over SSF rather than a family of its own, so it adds one
# module — `caep_session.js`, which is what the eight event types are ABOUT —
# and three scripts, and reuses everything above.
COPY tests/caep_engine.js tests/caep_protocol.js tests/caep_page.js ./
# The event-type x sign-in-protocol matrix, scheduled five times with
# CAEP_SIGNIN_PROTOCOL naming the sign-in. Its own COPY line rather
# than a continuation of the one above: testsImageHasNoCollidingFilenames()
# in jwk_pem_encoding.js reads this file A LINE AT A TIME, so a backslash
# continuation makes every script on the joined line invisible to it --
# which is how adding this file first reported all FOUR CAEP jobs as
# uncopied.
COPY tests/caep_session_protocols.js ./
# RISC is the SECOND vocabulary over SSF and adds exactly what CAEP added: one
# module — `risc_account.js`, which is what the fourteen event types are ABOUT
# — and its own scripts, reusing everything above. Its own COPY line for the
# reason the line above has one.
COPY tests/risc_engine.js ./
# ---------------------------------------------------------------------------
# SPIFFE.
#
# Four test scripts and the four modules they load directly, FLAT beside the
# tests — which is why every one of these scripts is named `spiffe_<something>`
# or `api_spiffe.js` and none of them is called `spiffe_id.js`,
# `spiffe_bundle.js` or `spiffe_client.js`. Two files of one name copied here
# means whichever COPY ran last wins, silently, and the test would end up
# loading itself. Same trap the SCIM block above records.
#
# `api/spiffe_client.js` is the second module this image takes from `api/`, and
# it is taken for the opposite reason `scim_proxy.js` is: that one has no
# network in it, and this one is ALL network — but its address rules, its
# catalogue and its conversions are pure, and `spiffe_protocol.js` needs the
# whole thing anyway to call forty-nine methods with no api running.
#
# **`api/protos/` HAS TO COME WITH IT, AND IT IS A DIRECTORY.** That module
# reads the `.proto` files at REQUIRE TIME through
# `path.join(__dirname, 'protos')`, so without this line every SPIFFE test
# throws at load with a message about a service missing from the vendored
# protos — which names the protos and not this COPY. `__dirname` here is
# /usr/src/app, so the directory lands beside the flattened module and the
# join resolves exactly as it does in a checkout.
#
# `common/spiffe/` goes to /usr/src/common/spiffe as well as flat, because
# `api/spiffe_client.js` requires it as `../common/spiffe/spiffe_id.js` while
# the tests find it flat through module_paths.js. Both spellings have to
# resolve or one of the two callers fails at load.
COPY common/spiffe/spiffe_id.js common/spiffe/spiffe_bundle.js ./
COPY common/spiffe/ /usr/src/common/spiffe/
COPY api/spiffe_client.js ./
COPY api/protos/ ./protos/
COPY tests/spiffe_engine.js tests/spiffe_protocol.js ./
COPY tests/api_spiffe.js tests/spiffe_page.js ./
# And the listener check the three networked ones gate on. Nothing schedules
# it, so no cross-check notices it missing: without this line those three die
# with MODULE_NOT_FOUND in a tenth of a second here while passing on every
# host run — the trap `tests/random_username.js` and `tests/sts_applications.js`
# each record above.
COPY tests/spiffe_listeners.js ./
# ---------------------------------------------------------------------------
# The JWKS page. Named jwks_PAGE.js for the same reason as the three above:
# client/src/jwks.js is bundle source and could one day be copied here, and two
# files of one name means whichever COPY ran last wins.
#
# The page had no test at all until 2026-08-23. It was found by the coverage
# report rather than by a failure — the bundle is built and is in the
# Dockerfile's COVERAGE list, so every check that guards the BUILD passed; the
# file was simply absent from the report, because Istanbul reports on files
# that were loaded and nothing had ever loaded this one.
# ---------------------------------------------------------------------------
COPY tests/jwks_page.js ./
COPY common/tests.js /usr/src/common/tests.js
# The SAML SP key pair reader. The pair itself is generated per run inside the
# container (common.sh generateSpKeyPair) and passed through the environment —
# nothing is baked into the image.
COPY common/sp_keypair.js /usr/src/common/sp_keypair.js
# Centralized test config (waitTime, etc.); selected via CONFIG_FILE.
COPY tests/env ./env
# THE ABSTRACT DATA MODEL (models/CLAUDE.md). data_model.js holds
# common/model/ to models/ (`generate.mjs --check`, plus a mutation of a copy),
# every api and client env file to its schema, and the validator's
# strictness; api_model_wire.js replays every recorded api answer against the
# running api and holds each to the API document. Both load
# api/model_validate.js, copied flat like ssf_proxy.js, which reads the
# generated files from ../common/model — /usr/src/common/model here. The
# model's sources, with api/env, go into /usr/src/source-tree (below), and
# models/'s own TypeSpec install is made there in the final stage.
COPY tests/data_model.js tests/api_model_wire.js tests/api_model_gaps.js \
     tests/storage_keys_recorded.js \
     tests/storage_inventory.js ./
COPY api/model_validate.js ./
COPY tests/fixtures/api_model ./fixtures/api_model
COPY common/model/ /usr/src/common/model/
COPY common/model_config.js /usr/src/common/model_config.js
# ---------------------------------------------------------------------------
# tests/tools — NOT test scripts, and a DIRECTORY rather than a flat copy.
#
# run-report.js requires tools/admin-api-token.js to mint the mock STS's
# management API token before the pool starts, and preloads
# tools/attach-admin-token.js into every job it spawns. Both are addressed as
# `tools/<name>` from run-report.js, so they have to keep that directory here;
# and `tools/` is what keeps them out of the reach of the three jobs that read
# every `.js` BESIDE them (browser_tests_headless.js, driver_quit_reachable.js,
# download_dir_pinned.js) and hold it to rules written for a Selenium test.
#
# Omit this and nothing fails at build time: the run dies at the first job that
# configures the mock, with a 401 that names a credential rather than a COPY.
# ---------------------------------------------------------------------------
COPY tests/tools ./tools

# ---------------------------------------------------------------------------
# A COMPLETE copy of client/src and common/, for the source sweeps.
#
# xml_parse_inert.js reads EVERY module under client/src and common/ (every
# DOMParser call asks for application/xml; the shared XML engine writes no
# markup; nothing adopts a parsed node into the live page). The partial mirror
# at /usr/src/client/src cannot serve it — that holds the Kerberos bundles the
# two pane tests need and nothing else — so the job used to skip itself here
# and ran only on a host. It is now the one thing the containerized suite
# could not check, which is backwards for a job that needs no service at all.
#
# A directory of its OWN, /usr/src/source-tree, rather than completing the
# mirror: several tests decide "is this a checkout?" by client/package.json
# beside ../client/src (jwk_pem_encoding.js, static_site_exclusions.js), and
# putting one there would flip them into sweeps that also want client/public
# and client/node_modules. Here the manifest marks THIS tree as complete, and
# only a test that asks for /usr/src/source-tree by name ever reads it.
# ---------------------------------------------------------------------------
COPY client/package.json /usr/src/source-tree/client/package.json
COPY client/src /usr/src/source-tree/client/src
COPY common /usr/src/source-tree/common
# rfc9068_engine.js and rp_metadata_choices_engine.js also read the pages
# their modules are wired into, so the HTML is staged beside client/src.
COPY client/public/*.html /usr/src/source-tree/client/public/
# wstrust_xpath_page.js reads the builder dialog's rules (it must fit a
# 1280x800 window, and jsdom lays nothing out).
COPY client/public/css/wstrust_tools.css \
     /usr/src/source-tree/client/public/css/wstrust_tools.css
# The abstract data model's sources and the api's configurations, for
# data_model.js: it compiles models/ (its node_modules are installed in the
# final stage, beside the test modules) and holds api/env/*.js to ApiConfig.
COPY models /usr/src/source-tree/models
COPY api/env /usr/src/source-tree/api/env
# The documents the generator writes a region of (models/tools/generate.mjs,
# REGIONS), so `--check` can compare them.
COPY embedded/CLAUDE.md /usr/src/source-tree/embedded/CLAUDE.md
# embedded_deployment.js holds the embedded tree's staging of the central
# crypto module (#463) to what xmldsig.js requires, in both places that
# stage the api: the embedded build and the api image.
COPY embedded/build.sh /usr/src/source-tree/embedded/build.sh
COPY api/Dockerfile /usr/src/source-tree/api/Dockerfile

# ---------------------------------------------------------------------------
# The image itself. Keep this stage SHORT — it is the only one whose layers
# count against the 125 the header describes.
# ---------------------------------------------------------------------------
FROM ubuntu:latest

# replace shell with bash so we can source files
RUN rm /bin/sh && ln -s /bin/bash /bin/sh

# apt-get update and apt-get install are ONE RUN on purpose, and splitting
# them back apart breaks this build on a schedule nothing in this repository
# controls. A `RUN apt-get update` of its own is a LAYER, and Docker reuses it
# for as long as every instruction above it is unchanged — so the package
# index baked into that layer goes on naming the versions that were current
# the day it was built, while archive.ubuntu.com and security.ubuntu.com drop
# each .deb from the pool the moment a newer one supersedes it. The install
# then asks for versions that no longer exist and every -updates/-security
# package in the list 404s at once:
#
#   E: Failed to fetch .../libssl3t64_3.5.5-1ubuntu3.3_amd64.deb
#      404  Not Found [IP: 91.189.92.22 80]
#
# repeated twenty times, ending in `Unable to fetch some archives, maybe run
# apt update`, and the failing step named in the build log is the INSTALL. It
# reads as a broken mirror, a DNS problem or a VPN, and is none of those: the
# 404s are all for -updates/-security versions and none for a package that
# never moved, which is the signature. Joined into one RUN the two cannot
# disagree — either the layer is cached and neither runs, or both run and the
# index is exactly as fresh as the pool it will fetch from.
#
# libxml2-utils supplies xmllint, the XSD validator the WS-Trust schema test
# falls back to when the optional native libxmljs2 binding is unusable (no
# prebuilt binary for this ABI, or one built against a different Node version).
#
# fonts-liberation is here for the LAYOUT tests, and is the one thing in this list
# that is about rendering rather than about a tool. This image installed no
# fonts-* package at all, so the app's font stacks — bootstrap's
# `"Helvetica Neue", Helvetica, Arial, sans-serif` and common.css's
# `arial, sans-serif` — had no Arial-metric font to land on and fell through to
# whatever fontconfig happened to pull in transitively, which is wider. A host run
# resolves Arial to Liberation Sans and lays the pages out several pixels
# narrower, so the two environments disagree about geometry and only the
# containerized one trips panesContainTheirContent()'s no-horizontal-scroll
# assertion. Liberation is the metric-compatible substitute for Arial, which is
# what Chrome's own .deb depends on for the same reason.
#
# krb5-user supplies kinit, klist, kvno and kdestroy, which
# tests/krb5_mit_client.js drives against the mock KDC. It is the only thing in
# this suite that exercises that KDC with a client NOBODY HERE WROTE, and that
# is the whole point of it: the debugger's client and every other Kerberos test
# send PA-ENC-TIMESTAMP whether the KDC offered it or not, so when the mock
# stopped offering it nothing noticed for as long as the feature had existed —
# and no browser could have signed in with Kerberos at all. Without this
# package that job SKIPS with a reason rather than failing, which is right on a
# developer's machine and would be a silent hole here.
#
# curl above is the GSSAPI HTTP client for the SPNEGO half of the same file.
# Ubuntu's is built with GSS-API and SPNEGO; the test reads `curl -V` for both
# and skips naming them rather than reporting a refusal for a ticket that was
# never offered.
#
# DEBIAN_FRONTEND=noninteractive is here FOR krb5-user. That package configures
# itself through debconf and ASKS for a default realm; without this the build
# either stops on a prompt nobody can answer or hangs until the daemon gives
# up. It is set on the RUN rather than as an ENV so it does not follow the
# image into a running container, where a later interactive apt-get would
# silently take defaults. The realm it picks does not matter: that test writes
# its own krb5.conf and points KRB5_CONFIG at it.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y install curl \
        jq \
        openssl \
        fonts-liberation \
        libxml2-utils \
        libatomic1 \
        libasound2t64 \
        libatk-bridge2.0-0 \
        libgtk-4-1 \
        libnss3 \
        xdg-utils \
        wget \
        unzip \
        util-linux \
        bsdextrautils \
        krb5-user \
        libudev1 \
        libpcsclite1

# rcbj/oid4vc-wallet's command line (#364), built in the oid4vc-wallet stage
# above. libudev1 and libpcsclite1 are the two libraries it needs at run
# time; the window's X11 and GL are opened only by `--ui`, which no job
# passes.
COPY --from=oid4vc-wallet /out/ /opt/oid4vc-wallet/
COPY --from=anoncreds-witness /anoncreds/ /usr/src/anoncreds-witness/
COPY --from=gordian-witness /envelope/envelope /usr/local/bin/bc-envelope
ENV OID4VC_WALLET_BIN=/opt/oid4vc-wallet/oid4vc-wallet
 
# Create app directory
WORKDIR /usr/src/app

# Install NVM
ENV NVM_DIR /usr/local/nvm
ENV NODE_VERSION=24.22.1
RUN mkdir -p ${NVM_DIR}
RUN set -o pipefail && curl -fsSL --retry 5 --retry-all-errors --retry-delay 10 https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.5/install.sh | bash

# Load NVM and install Node.js
RUN . $NVM_DIR/nvm.sh && nvm version && echo -e ". $NVM_DIR/nvm.sh\nexport PATH=\$NVM_DIR/versions/node/\$(nvm version)/bin:\$PATH" >> ~/.bashrc
RUN cat ~/.bashrc

RUN source $NVM_DIR/nvm.sh \
    && nvm install $NODE_VERSION \
    && nvm alias default $NODE_VERSION \
    && nvm use default

# add node and npm to path so the commands are available
ENV NODE_PATH $NVM_DIR/v$NODE_VERSION/lib/node_modules
ENV PATH $NVM_DIR/versions/node/v$NODE_VERSION/bin:$PATH

# confirm installation
RUN node -v
RUN npm -v

# Chrome and chromedriver, pinned TOGETHER at one version and installed BEFORE
# the staged files rather than after them. Nothing in this step reads anything
# copied out of the staging stages, and putting it above them is what keeps
# ~200 MB of download out of every rebuild: a layer's cache key includes its
# parent, so while this sat below the COPYs, editing one test script
# re-downloaded the browser.
#
# ONE ARG FOR BOTH DOWNLOADS, and that is the load-bearing part. A Chrome for
# Testing driven by a chromedriver from another release fails at session
# creation on a version check, which reads as a broken image rather than as two
# halves of different releases — the same trap run-report.js's browser probe
# documents when it passes CHROMEDRIVER_BIN beside CHROME_BIN. Two literals
# here is one edit away from that; one variable cannot drift.
#
# 152.0.7977.75 SINCE 2026-09-03, and the move was a REPAIR rather than
# housekeeping. It was 121.0.6167.85 (January 2024), and under a pool of four
# browser jobs that pair — Chrome 121 and `--headless=new` — wedged a renderer
# in about a third of the sessions: the tab stopped answering for good while
# the browser and the server stayed demonstrably healthy, and the run reported
# a five-minute page-load timeout against whatever page the job happened to be
# navigating to. tests/renderer_wedge.js carries the whole diagnosis and the
# retry that still stands behind this as a guard.
#
# TWO WORKAROUNDS IN THIS SUITE BECAME NO-OPS with this move and are kept
# anyway, both documented where they live: `--headless=new` (bare `--headless`
# selected the OLD headless implementation up to Chrome 131, and that mode
# ignored --unsafely-treat-insecure-origin-as-secure) and
# addWebCryptoEd25519Flags() (Web Crypto Ed25519 was gated until Chrome 137).
# Neither costs anything on a browser that no longer needs it, and both are
# what a future pin BACKWARDS would need again.
ARG CHROME_VERSION=152.0.7977.75
RUN CFT=https://edgedl.me.gvt1.com/edgedl/chrome/chrome-for-testing && \
    wget -q -O chrome-linux64.zip \
        "${CFT}/${CHROME_VERSION}/linux64/chrome-linux64.zip" && \
    unzip chrome-linux64.zip && \
    rm chrome-linux64.zip && \
    mv chrome-linux64 /opt/chrome/ && \
    ln -s /opt/chrome/chrome /usr/local/bin/ && \
    wget -q -O chromedriver-linux64.zip \
        "${CFT}/${CHROME_VERSION}/linux64/chromedriver-linux64.zip" && \
    unzip -j chromedriver-linux64.zip chromedriver-linux64/chromedriver && \
    rm chromedriver-linux64.zip && \
    mv chromedriver /usr/local/bin/ && \
    /usr/local/bin/chrome --version && \
    /usr/local/bin/chromedriver --version

# Everything the three staging stages assembled, in their original order so that
# a later COPY still overwrites an earlier one (see the header). /usr/src is
# the whole of it: /usr/src/app is the WORKDIR the tests run in,
# /usr/src/client and /usr/src/common are the repository-shaped layout several
# tests resolve as ../client and ../common.
COPY --from=files1 /usr/src /usr/src
COPY --from=files1b /usr/src /usr/src
COPY --from=files2 /usr/src /usr/src
COPY --from=files3 /usr/src /usr/src

# Fixed SP signing key/cert for the SAML signature-validation test + provisioning.
RUN ls
RUN . $NVM_DIR/nvm.sh && npm install chromedriver

# Install modules needed for the test scripts, and the abstract data model's
# TypeSpec compiler, which data_model.js runs from /usr/src/source-tree/models.
# One RUN for both: this stage's layers count against the 125 the header
# describes.
RUN . $NVM_DIR/nvm.sh && npm install \
    && cd /usr/src/source-tree/models && npm ci --no-audit --no-fund

# EVERY SCHEDULED SCRIPT IS IN THE IMAGE, or the build stops here naming the
# ones that are not. A job added to run-report.js without a COPY above used to
# build fine and then fail one job with MODULE_NOT_FOUND in 0.0s, deep in a
# forty-minute run; #405, #406 and #415 each merged that. See
# checkJobScripts() in run-report.js.
RUN . $NVM_DIR/nvm.sh && node run-report.js --check-scripts

# ---------------------------------------------------------------------------
# NON-ROOT FROM HERE ON. See the same block in api/Dockerfile for why the UID
# is 10001 rather than 1000 (ubuntu:latest already has an account at 1000).
#
# THIS IS THE IMAGE THAT HAD THE MOST TO LOSE BY BEING ROOT and the most to
# check before it stopped being: it runs a browser over content the suite
# fetches from four other services, and it is the only one here that reaches
# BOTH a host bind mount and a socket another container made. Three things had
# to be true, and each of them is arranged somewhere else:
#
#   * `report/` is ./tests/report from the host, and run-report.js writes the
#     whole run into it. A host directory carries the host's ownership, so
#     docker-run-tests.sh and run-coverage.sh now CREATE it mode 0777 before
#     compose is called — which is what makes this work on a developer's
#     machine (uid 1000) and on a GitHub runner (1001) alike, without this
#     image having to guess either number. The two `sudo chown` steps in
#     .github/workflows/tests.yml still run and are simply no longer load-
#     bearing.
#
#   * `/spire-sock/server.sock` is the mock STS's SPIRE Server API socket,
#     and since iya-sts 27b81c5 (2026-09-12) the mock chmods it 0600 once
#     bound: it is the trusted `local` entity, reachable by that process's
#     uid and nobody else. connect(2) needs WRITE, so this container reaches
#     it only by BEING that uid — docker-compose-run-tests.yml runs the mock
#     as 10001 too (with `net.ipv4.ip_unprivileged_port_start: 0` so it can
#     still bind 88, 389 and 636) and mounts the socket's directory as a
#     tmpfs owned by 10001, and says why there. Until the 2026-09-15 bump the
#     mock was root under `umask 0000` instead, which the chmod ended.
#
#   * Chrome is already launched `--no-sandbox` by every job here (the setuid
#     sandbox is not installed in this image and never was), so the browser
#     needs nothing from uid 0. It DOES need a writable HOME for its user data
#     directory and its crash dumps — without one it fails at startup with a
#     message about the user data directory and no mention of permissions.
#
# Everything the suite writes besides those is a mktemp -d under /tmp
# (generateSpKeyPair, trustStsCertificate), which is world-writable.
# ---------------------------------------------------------------------------
RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --create-home \
        --shell /bin/bash appuser \
    && chown -R appuser:appuser /usr/src

ENV HOME=/home/appuser
USER appuser

CMD [ "./run-tests-in-container.sh"]
