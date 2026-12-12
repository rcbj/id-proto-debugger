---
title: "WS-Trust workflow — configuration reference"
---

# WS-Trust workflow — configuration reference

Every pane, field and button on `wstrust_tools.html` and
`wstrust_response.html`. For each control: the element id, what it
does, which specification defines it, its default, and whether it is
stored.

The order to use them in is the [tutorials](tutorials.md).

Unless a row says otherwise, **Stored** means `localStorage` under
`wstrust_` plus the element id.

* TOC
{:toc}

## Endpoint

| Field | id | What it is | Default | Stored |
|---|---|---|---|---|
| STS URL | `wst_sts_url` | The security token service. An empty field is filled from the client config. | `https://localhost:8081/sts` (`wstrustStsUrlDefault`). The tooltip example is `http://`. | Yes |
| SOAP Version | `wst_soap_version` | SOAP 1.2 sends `application/soap+xml` with the action in the content type. SOAP 1.1 sends `text/xml` and `SOAPAction`. | SOAP 1.2 | Yes |
| Endpoint status | `wst_sts_status` | | | Not stored |

## Request

| Field | id | What it is | Default | Stored |
|---|---|---|---|---|
| WS-Trust Version | `wst_trust_version` | 1.0 uses `.../ws/2004/04/trust`. 1.1 and 1.2 use `.../ws/2005/02/trust`. 1.3 and 1.4 use `.../ws-sx/ws-trust/200512`. Bearer is offered from 1.3. ActAs is offered on 1.4. | 1.4 | Yes |
| Operation | `wst_operation` | `RequestType`: Issue, Renew, Validate, Cancel. | Issue | Yes |
| Token Type | `wst_token_type` | `wst:TokenType`. SAML 2.0, SAML 1.1, JWT, UsernameToken, or Status. | SAML 2.0 | Yes |
| Key Type | `wst_key_type` | `wst:KeyType`. Bearer, SymmetricKey, or PublicKey. | Bearer | Yes |
| Key Size (symmetric) | `wst_key_size` | Bits. Sent only for SymmetricKey. | 256 | Yes |
| AppliesTo | `wst_applies_to` | `wsp:AppliesTo` / `EndpointReference` / `Address`. | `urn:wstrust:test:rp` | Yes |
| Lifetime (minutes) | `wst_lifetime_minutes` | `wst:Lifetime`. `0` omits it. | 60 | Yes |
| Requested Claims | `wst_claims` | `wst:Claims`. One claim-type URI per line, or comma-separated. | name, emailaddress, givenname, surname, under `.../ws/2005/05/identity/claims/` | Yes |
| OnBehalfOf | `wst_use_onbehalfof` | Include `wst:OnBehalfOf`. | Off | Yes |
| OnBehalfOf token | `wst_onbehalfof` | The token or `SecurityTokenReference` placed inside it. | Empty | Yes |
| ActAs | `wst_use_actas` | Include `wst14:ActAs`. Hidden below version 1.4. | Off | Yes |
| ActAs token | `wst_actas` | The token placed inside it. | Empty | Yes |
| Target Token | `wst_target_token` | Required for Renew, Validate, and Cancel. Becomes `RenewTarget`, `ValidateTarget`, or `CancelTarget`. | Empty | Yes |
| Request status | `wst_config_status` | | | Not stored |

## Credentials / WS-Security

| Field | id | What it is | Default | Stored |
|---|---|---|---|---|
| Add wsu:Timestamp | `wst_add_timestamp` | A timestamp in the security header (WS-Security, section 10). | On | Yes |
| Credential | `wst_cred_mode` | UsernameToken, SAML token, or None. | UsernameToken | Yes |
| Username | `wst_username` | UsernameToken `Username`. | `wstrust` | Yes |
| Password | `wst_password` | Shown in the field. The note under it says it is not persisted. | `wstrust` | Never stored |
| Password Type | `wst_password_type` | PasswordText, or PasswordDigest (`Base64(SHA-1(nonce + created + password))`, UsernameToken Profile). | PasswordText | Yes |
| Import from SAML workflow | | Copies the assertion from the last SAML response into **SAML assertion**. Shown when the credential is a SAML token. | | |
| SAML assertion | `wst_saml_token` | The assertion presented as the WS-Security credential. | Empty | Yes |

On iya-sts in product mode the password in that UsernameToken is an
application password scoped to the WS-Trust door. The account password
is refused there, because the door cannot ask for the second factor
the realm requires. See [setup-iya-sts.md](setup-iya-sts.md).

## Message protection

| Field | id | What it is | Default | Stored |
|---|---|---|---|---|
| Digitally sign the request | `wst_sign_request` | A WS-Security signature over what the **signing map** selects. Putting the map to use (a box ticked, the builder's list added, a value typed into an empty map) turns it on; see [The message-protection maps](#the-message-protection-maps). | Off | Yes |
| Body, Timestamp, Header | `wst_sign_body`, `wst_sign_timestamp`, `wst_sign_headers` | Preset boxes over the signing map: `soap:Body`, the security header's `wsu:Timestamp`, and every header block but `wsse:Security`. Each is ticked when its expressions are all in the map. Replaced the old **Also sign the Timestamp** and **Also sign the SOAP headers** boxes, whose stored values are migrated into the map. | Body and Timestamp | The boxes are not stored; the map is |
| Signing map | `wst_sign_request_elements` | One XPath expression a row: each row is a box with a bin that deletes it, and **+** adds a row, as the iya-sts console draws the setting (iya-sts: `wstrustSignRequestElements`). Every element selected is a `ds:Reference`, by its `wsu:Id` (or `ID`/`Id`), given one where it has none. The Body is referenced first and the Timestamp second, as before; an element selected twice is one Reference. **XPath builder** opens the builder for this map. | `soap:Body` and the Timestamp, for SOAP 1.1 and 1.2 | Yes |
| Signature Algorithm | `wst_sig_alg` | RSA-SHA256, RSA-SHA1, RSA-SHA384, RSA-SHA512, ECDSA-SHA256, ECDSA-SHA384, ECDSA-SHA512 (RFC 4051; the signature is r and s, each the curve's size), and EdDSA Ed25519 and Ed448 (RFC 9231). On load, the same draft post-quantum group as the SAML page is appended. | RSA-SHA256 | Yes |
| Key Size | `wst_key_bits` | RSA modulus for **Generate Keys**. | 2048. Also 3072 and 4096. | Yes |
| Generate Keys | | RSA pair and a self-signed certificate. With an ECDSA method, a P-256, P-384 or P-521 pair (the hash's size); with EdDSA Ed25519, an Ed25519 pair. Ed448 is not generated, because the certificate writer has no Ed448; load one instead. With a post-quantum **Signature Algorithm**, a PKCS#8 key and a self-signed ML-DSA or SLH-DSA certificate (RFC 9881, RFC 9909); HSS/LMS stays hex. | | |
| Download | | The pair as PEM. | | |
| Private Key | `wst_sp_private_key` | PKCS#8, PKCS#1 (`RSA PRIVATE KEY`), SEC1 (`EC PRIVATE KEY`), an encrypted PKCS#8 or OpenSSL-encrypted key, or bare base64 DER. A SEC1 or PKCS#1 key may also be DER, as `openssl pkey -outform DER` writes it. The key must suit the **Signature Algorithm**: RSA, an EC key on any of the three curves, or an Ed25519 or Ed448 key; another kind is named and refused. A post-quantum key is PKCS#8 in any of its forms (seed, expanded key, or both, RFC 9881 and RFC 9935), plain or encrypted, or hex of the ML-DSA seed or the SLH-DSA key; with no **Certificate** its public key is sent as a `DEREncodedKeyValue`. An ML-DSA key with only the expanded key needs its **Certificate**, which is checked to be its own. | Empty | Key material, behind `wst_save_keypair` (`wstrust_wst_save_keypair`). Clearing the box removes it. |
| Load key file | `wst_sp_key_file` | Reads a PEM or DER key file into **Private Key**, in the browser. The status names the key: kind, curve or parameter set. | | Not stored |
| Key Password | `wst_sp_key_password` | Only for an encrypted key. | Empty | Never stored |
| Certificate | `wst_sp_cert` | PEM or bare base64 DER. The first certificate is the `BinarySecurityToken` in the security header, which `KeyInfo` references; a chain after it is kept and not sent. | Empty | Same checkbox |
| Load certificate file | `wst_sp_cert_file` | A `.pem`, `.crt` or `.cer` file, PEM or DER: RSA, EC, EdDSA, ML-DSA or SLH-DSA. The status names the first certificate's key. | | Not stored |
| Import PKCS#12 | `wst_sp_p12`, `wst_sp_p12_password` | A `.p12` or `.pfx` read in the browser: PBES2 (AES) and the legacy 3DES and RC2 schemes, BER or DER, holding an RSA, EC, EdDSA, ML-DSA, SLH-DSA or ML-KEM key. A post-quantum key is kept in its own PKCS#8 form. Fills **Private Key** with the key and **Certificate** with the certificate that carries its public half, then the rest of the file's chain. | | The password is never stored |
| Save this key pair in browser localStorage | `wst_save_keypair` | The response page uses the private key to decrypt an encrypted token. The STS certificate in **Encryption Certificate** is left in storage either way. | On | The preference itself is stored |
| Encrypt the request | `wst_encrypt_request` | XML Encryption of what the **encryption map** selects, in the browser, after the signature, to **Encryption Certificate**. On iya-sts that is the application's WS-Trust decryption certificate, or the realm's `KeyDescriptor use="encryption"` when the application has none. `GET /sts/cert` is the signing certificate. Requiring the elements is the application's `wstrustEncryptRequestElements` map. `wstrustAcceptEncryptedElements` stays false unless ciphertext the map does not name must also be opened. Putting the map to use turns this on. | Off | Yes |
| Encryption Certificate | `wst_enc_cert` | Certificate the session key is wrapped to, PEM or bare base64 DER. An EC certificate (P-256, P-384, P-521) is agreed with by ECDH-ES (XML Encryption 1.1): an ephemeral key, ConcatKDF with SHA-256, and AES-256 key wrap, whatever **Key Transport Algorithm** says. An ML-KEM key (RFC 9935 certificate, `PUBLIC KEY` PEM, or hex) is encapsulated to with HKDF instead, whatever **Key Transport Algorithm** says. On iya-sts, the application's WS-Trust decryption certificate, or the realm `KeyDescriptor use="encryption"` when the application has none. | Empty | Yes. Not covered by the save-keypair checkbox. |
| Load certificate file | `wst_enc_cert_file` | A `.pem`, `.crt` or `.cer` file, PEM or DER, into **Encryption Certificate**. | | Not stored |
| Encrypted Type | `wst_enc_type` | For an element the map selects inside the Body (other than the Body itself): Element (the whole element) or Content (its children, the element kept). The Body preset selects the RST, so Element encrypts the whole RST, as before. `soap:Body` itself is always encrypted as its content, and a header block is always a `wsse11:EncryptedHeader` holding an Element `EncryptedData`. | Element | Yes |
| Body, Header | `wst_encrypt_body`, `wst_encrypt_headers` | Preset boxes over the encryption map: the Body's content (`soap:Body/*`) and every header block but `wsse:Security`. Header replaced the old **Also encrypt the SOAP headers** box, whose stored value is migrated into the map. | Body | The boxes are not stored; the map is |
| Encryption map | `wst_encrypt_request_elements` | One XPath expression a row, with a bin per row and **+** to add one (iya-sts: `wstrustEncryptRequestElements`). Each element selected is encrypted, deepest first, each with its own `EncryptedKey` to **Encryption Certificate**: `soap:Body` as its content, a header block as a `wsse11:EncryptedHeader` with a `wsu:Id` of `eh-<n>-<hex>`, any other element as **Encrypted Type** says. The security header's `ds:Signature` may be selected (an encrypted signature). A map that selects nothing refuses the build. | The Body's content, for SOAP 1.1 and 1.2 | Yes |
| Canonicalization | `wst_enc_c14n` | | None (serialize as-is). Also exclusive and inclusive C14N 1.0. | Yes |
| Data Encryption Algorithm | `wst_enc_data_alg` | AES-GCM and AES-CBC at 256, 192 and 128, and Triple DES CBC. | AES-256-GCM | Yes |
| Key Transport Algorithm | `wst_enc_key_alg` | RSA-OAEP (XML Encryption 1.1), RSA-OAEP-MGF1P, RSA-1_5. | RSA-OAEP (xmlenc11) | Yes |
| Key Transport Digest | `wst_enc_digest` | | SHA-256 | Yes |
| MGF | `wst_enc_mgf` | | MGF1 with SHA-256 | Yes |

## The message-protection maps

The request maps (what this page signs and encrypts) and the expected
response maps (what the response page checks) are the ones the iya-sts
console has under **Protocols → WS-Trust** for an application, with
the same presets, the same expression subset and the same box
behaviour, so a map copied from the console means the same here.

**The expression subset.** An absolute location path (`/` or `//`
steps) of names, `*`, and predicates on `local-name()`,
`namespace-uri()` and `@attr` / `@attr='v'`, joined by `and`, with one
level of `not(…)`; several paths joined by `|`. A prefix is one of the
fixed table below and never the document's own, so a message that
binds `wst:` to another namespace cannot offer a decoy. An unknown
prefix, an attribute or `text()` step, a relative path, a numeric
predicate and an unclosed bracket are refused, and the reason is shown
under the map. An expression that matches nothing is reported on the
status line and the rest of the map still applies. The security header
itself, and the Envelope, are refused: `wsse:Security` holds the
signature and the keys and is never signed or encrypted whole (the
`wsu:Timestamp` and `ds:Signature` inside it may be selected). At most
256 elements may be selected.

| Prefix | Namespace |
|---|---|
| `soap`, `soap11` | `http://schemas.xmlsoap.org/soap/envelope/` |
| `soap12` | `http://www.w3.org/2003/05/soap-envelope` |
| `wsse` | `http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd` |
| `wsse11` | `http://docs.oasis-open.org/wss/oasis-wss-wssecurity-secext-1.1.xsd` |
| `wsu` | `http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd` |
| `wst`, `wst14`, `wst2005`, `wst2004` | WS-Trust 1.3, 1.4, February 2005 and 2004 |
| `wsa`, `wsa2004` | WS-Addressing 1.0 and the August 2004 submission |
| `saml`, `saml11` | SAML 2.0 and 1.1 assertions |
| `ds`, `xenc`, `wsp` | XML Signature, XML Encryption, WS-Policy |

**The presets.** Each box is a set of expressions, for SOAP 1.1 and
SOAP 1.2 joined by `|`:

| Preset | Expression (SOAP 1.2 half) |
|---|---|
| Body (signing) | `/soap12:Envelope/soap12:Body` |
| Body (encryption) | `/soap12:Envelope/soap12:Body/*` |
| Header | `/soap12:Envelope/soap12:Header/*[not(local-name()='Security' and namespace-uri()='<wsse>')]` |
| Timestamp | `/soap12:Envelope/soap12:Header/wsse:Security/wsu:Timestamp` |
| Signature (expected encryption only) | `/soap12:Envelope/soap12:Header/wsse:Security/ds:Signature` |

**Ticking and unticking.** A tick sets the map to the presets ticked
and remembers what it held; unticking the last box of the map gives
those expressions back. With nothing remembered, unticking takes out
only that preset's expressions. Typing in the map ticks and unticks
the boxes to match (compared after trimming). A map put to use turns
its switch on, and the map given back or emptied turns it back to
what it was; a switch set by hand is left as it is. The memory lasts
while the page is open, as on the console.

| Control | Map | Expressions |
|---|---|---|
| `wst_sign_body` | `wst_sign_request_elements` | Body (signing) |
| `wst_sign_timestamp` | `wst_sign_request_elements` | Timestamp |
| `wst_sign_headers` | `wst_sign_request_elements` | Header |
| `wst_encrypt_body` | `wst_encrypt_request_elements` | Body (encryption) |
| `wst_encrypt_headers` | `wst_encrypt_request_elements` | Header |
| `wst_expect_sign_body` | `wst_expect_sign_response_elements` | Body (signing) |
| `wst_expect_sign_timestamp` | `wst_expect_sign_response_elements` | Timestamp |
| `wst_expect_sign_headers` | `wst_expect_sign_response_elements` | Header |
| `wst_expect_encrypt_body` | `wst_expect_encrypt_response_elements` | Body (encryption) |
| `wst_expect_encrypt_headers` | `wst_expect_encrypt_response_elements` | Header |
| `wst_expect_encrypt_signature` | `wst_expect_encrypt_response_elements` | Signature |

**Settings stored before the maps** (`wstrust_wst_sign_timestamp`,
`wstrust_wst_sign_headers`, `wstrust_wst_encrypt_headers`) are read
once, into maps that sign and encrypt what those boxes did, and
removed. A page nobody has changed builds the same request as before.

## Response Protection (expected)

What the response is expected to carry, checked on the response page
in **Protection Checks**. A mismatch is reported and never stops
**Decrypt** or anything shown. The settings are snapshotted with each
exchange.

| Field | id | What it is (iya-sts) | Default | Stored |
|---|---|---|---|---|
| Expect the response signed | `wst_expect_sign_response` | `wstrustSignResponse`. | Off | Yes |
| Expected signing map | `wst_expect_sign_response_elements` | `wstrustSignResponseElements`. Each element selected in the response (after **Decrypt**, in the decrypted response) must be covered by a Reference of the verified message signature. Boxes `wst_expect_sign_body`, `wst_expect_sign_timestamp`, `wst_expect_sign_headers`. | Body and Timestamp | Yes |
| Protection order | `wst_expect_protection_order` | `wstrustResponseProtectionOrder`: Any, sign-then-encrypt or encrypt-then-sign. Checked only when both are expected. | Any | Yes |
| Expect the response encrypted | `wst_expect_encrypt_response` | `wstrustEncryptResponse`. | Off | Yes |
| Expected encryption map | `wst_expect_encrypt_response_elements` | `wstrustEncryptResponseElements`. Each element selected in the decrypted response must have arrived encrypted. Boxes `wst_expect_encrypt_body`, `wst_expect_encrypt_headers`, `wst_expect_encrypt_signature` (the message signature encrypted). | The Body's content | Yes |
| Accept encrypted elements the map does not name | `wst_expect_accept_unnamed_encrypted` | The client's reading of `wstrustAcceptEncryptedElements`: unticked, ciphertext the map does not name is flagged. | Off | Yes |
| Expected data encryption algorithm | `wst_expect_enc_data_alg` | `wstrustEncryptionAlgorithm`, or Any. | Any | Yes |
| Expected key transport algorithm | `wst_expect_enc_key_alg` | `wstrustKeyTransportAlgorithm`, or Any. | Any | Yes |
| Expected recipient certificate | `wst_expect_enc_cert` | `wstrustEncryptionCertificate`: every `EncryptedKey` must name it (an inline certificate, a ThumbprintSHA1, or issuer and serial). | Empty | Yes |
| Recipient expression | `wst_expect_recipient_xpath` | `wstrustResponseRecipientXPath`: ONE expression selecting, in the request sent, the `ds:X509Certificate` or `#X509v3` `BinarySecurityToken` the response should be encrypted to. Used when **Expected recipient certificate** is empty; with neither, the signing certificate (`wst_sp_cert`). | Empty | Yes |

## The XPath builder

Each map, and the recipient expression, has an **XPath builder**
button (`wst_xpath_open_<field>`) that opens one dialog for that
field. The sample defaults to a SOAP 1.2 WS-Trust 1.4 Issue request;
**Use the request just built** and **Use the last response** load
those instead. **Show tree** draws the sample's elements; clicking one
writes its expression in the subset and shows how many elements it
matches in the sample. **Add to list** collects expressions (each once,
refused ones not added) and **Add to field** adds the list to the
field, skipping any already there, or, for the recipient expression,
sets it when the list holds exactly one. Once the list is in the
field the dialog closes, as the iya-sts console's does, and a line under
the field says what was added; a refused list leaves it open with the
reason. Nothing in the dialog is sent anywhere. Escape or **Close**
closes it. It fits a 1280x800 window,
and the tree scrolls inside it.

| Element | id |
|---|---|
| Dialog (`data-field` names the field) | `wst_xpath_dialog` |
| Title, target field | `wst_xpath_title`, `wst_xpath_target` |
| Close | `wst_xpath_close` |
| Sample | `wst_xpath_sample` |
| Sample request, the request just built, the last response, Show tree | `wst_xpath_use_sample`, `wst_xpath_use_request`, `wst_xpath_use_response`, `wst_xpath_parse` |
| Tree; each node | `wst_xpath_tree`; `wst_xpath_node_<n>` with `data-xpath-node="<n>"` and `data-xpath-name="<prefix:name>"` |
| Expression, match count (`data-count`) | `wst_xpath_expression`, `wst_xpath_matches` |
| Add to list, the list (`data-count`), each row and its Remove | `wst_xpath_collect`, `wst_xpath_list`, `wst_xpath_list_item_<i>`, `wst_xpath_list_remove_<i>` |
| Add to field, status | `wst_xpath_add`, `wst_xpath_status` |
| What was added, under each field | `wst_xpath_added_<field>` |

## WS-Addressing

**Add WS-Addressing headers** (`wst_wsa_support`) is on.

| Field | id | When it is blank | Stored |
|---|---|---|---|
| wsa:Action | `wst_wsa_action` | Derived from the operation (Issue, Renew, Validate, Cancel). Edit it to override. | Yes |
| wsa:To | `wst_wsa_to` | The STS URL. | Yes |
| wsa:MessageID | `wst_wsa_messageid` | A `urn:uuid:` value. | Yes |
| wsa:ReplyTo | `wst_wsa_replyto` | The anonymous URI `http://www.w3.org/2005/08/addressing/anonymous`. | Yes |
| wsa:From | `wst_wsa_from` | Omitted. | Yes |

## Send

| Field | id | What it is | Default | Stored |
|---|---|---|---|---|
| Frontend (browser) | `wst_initiateFromFrontEnd` | `fetch` from the page. Needs CORS. | Off | Not stored |
| Backend (proxy) | `wst_initiateFromBackEnd` | `POST /wstrust` on the api. Disabled on a static site, and the frontend radio is forced on. | On | Not stored |
| Validate STS TLS certificate | `wst_ssl_validate` | Checked only for the backend proxy. Clear it for a certificate this api does not trust. | On | Yes |
| Generated Request | `wst_generated_request` | The SOAP document, rebuilt as you edit. **Rebuild** forces that. | | Not stored |
| Send Request | | Posts it and opens `wstrust_response.html`. | | |
| Call status | `wst_call_status` | | | Not stored |

## The response page (`wstrust_response.html`)

| Field | id | What it is | Stored |
|---|---|---|---|
| Status | `wst_resp_status` | `response loaded`, a fault, or a parse error. | Not stored |
| SOAP request | `wst_request_xml` | The request that was sent. | The hand-off is `wstrust_last_exchange` |
| SOAP response | `wst_response_xml` | The full response, including a fault. | Same hand-off |
| Decrypted Response | `wst_response_dec_xml` | After **Decrypt**: the response with every `EncryptedData` that opened replaced by its plaintext. | Not stored |
| Fields | `wst_fields_table` | Operation, action, token type, key type, lifetime, AppliesTo, and the Validate or Cancel status. | Not stored |
| Trust the signer by | `wst_trust_mode` | **The certificate in the response** or **A CA trust chain I supply**. | `wstrust_resp_trust_mode` |
| Trust this certificate | `wst_trust_response_cert` | Trusts the message signer's certificate, by its SHA-256 fingerprint. | `wstrust_resp_trusted_cert_sha256` |
| CA Trust Chain | `wst_ca_bundle`, `wst_ca_file` | CA certificates, PEM or DER, pasted or loaded. Every one is a trust anchor; the path from the signer is checked link by link. | `wstrust_resp_ca_bundle` |
| Verify Message Signature | | The `ds:Signature` in the response's `wsse:Security` header, over the message as received and after **Decrypt** over the decrypted message. Runs on load, after **Decrypt**, and when a trust setting changes. | |
| Message signature status | `wst_msg_sig_status` | Valid or invalid, the protection order that held, and trusted or untrusted. | Not stored |
| Message signature details | `wst_msg_sig_details` | Each reference with its digest result, the algorithms, the key reference, the signer certificate, the Timestamp, and the trust path. | Not stored |
| Issued token | `wst_token_xml` | Contents of `RequestedSecurityToken`. After **Decrypt**, the issued token alone, as serialized in the decrypted message. | Not stored |
| Token details | `wst_token_details` | One table of the issued token's fields, each row carrying a `data-field` (or, for a JWT, `data-claim`) hook, and a **Delegation** section. See [Token details and its hooks](#token-details-and-its-hooks). | Not stored |
| Validate Signature | | An enveloped signature, with the certificate in `KeyInfo`. | |
| Signature status | `wst_sig_status` | | Not stored |
| Signature details | `wst_sig_details` | | Not stored |
| Decryption Key | `wst_dec_key` | Requestor private key, in any form **Private Key** accepts, or an ML-KEM private key (PKCS#8 in any of its forms, plain or encrypted, or hex of the expanded key) for a response encrypted to an ML-KEM certificate. Prefilled from the signing key when that key was saved. | Not stored |
| Load key file | `wst_dec_key_file` | Reads a PEM or DER key file into **Decryption Key**, in the browser: RSA, EC (for a response encrypted by ECDH-ES, iya-sts's form for an EC requester certificate) or ML-KEM. The status names the key. | Not stored |
| Key Password | `wst_dec_key_password` | Only for an encrypted key. | Never stored |
| Import PKCS#12 | `wst_dec_p12`, `wst_dec_p12_password` | Puts a PKCS#12's private key in **Decryption Key**, in the browser: RSA, EC or ML-KEM. | The password is never stored |
| Decrypt | | Opens every `xenc:EncryptedData` in the response (the Body, an encrypted header or signature, an `EncryptedAssertion`), each key found in the element or the response `wsse:Security` header, and puts each plaintext back where it stood. Then shows the decrypted response, the issued token alone, and verifies the message signature again. | |
| Decrypt status | `wst_dec_status` | | Not stored |
| Use as next OnBehalfOf | `wst_use_next_onbehalfof` | Carries the issued token into the next request's `<wst:OnBehalfOf>` and opens the request page. See [Chaining to the next hop](#chaining-to-the-next-hop). | Writes the request page's keys |
| Use as next ActAs | `wst_use_next_actas` | The same, into `<wst14:ActAs>`. | Writes the request page's keys |
| Next hop status | `wst_next_hop_status` | Which element was set and how the token was carried, or why nothing was. | Not stored |
| Protection Checks | `wst_protection_checks` | Each expectation of [Response Protection (expected)](#response-protection-expected) against the response: signed, each expected signed element covered, encrypted, each expected encrypted element arrived encrypted, nothing else encrypted, the algorithms, the recipient of each `EncryptedKey`, and the protection order. A row that cannot be decided before **Decrypt** says so. Redrawn after **Decrypt** and with each verification. A mismatch is shown and never blocks decryption or display. | Not stored |

### Token details and its hooks

**Token Details** reads the issued token (after **Decrypt**, the
decrypted one) as one table, `table.saml-table` with `data-token-kind`
`saml2`, `saml11`, `jwt` or `other`. Every row and every value inside a
row carries a hook that does not change between releases, so a script,
a Selenium test or a recording can point at a field by name rather than
by position.

| Hook | What it marks |
|---|---|
| `[data-field="token-kind"]` | The kind of token. |
| `[data-field="assertion-id"]`, `[data-field="issue-instant"]` | SAML 2.0 `ID` or SAML 1.1 `AssertionID`, and `IssueInstant`. |
| `[data-field="issuer"]` | `saml:Issuer`, or SAML 1.1's `Issuer` attribute. |
| `[data-field="signer-certificate"]` | The certificate in the assertion's signature, with **View certificate details**. |
| `[data-field="subject-nameid"]`, `[data-field="subject-nameid-format"]` | `NameID` (SAML 1.1 `NameIdentifier`) and its `Format`. |
| `[data-field="subject-confirmation-method"]`, `-recipient`, `-not-on-or-after`, `-in-response-to` | The `SubjectConfirmation` and its data. |
| `[data-field="conditions-not-before"]`, `[data-field="conditions-not-on-or-after"]` | The `Conditions` window. |
| `[data-field="audience"]`; `[data-field="audience-0"]`, `audience-1`, … | The audience row; one span per `Audience`, in document order. |
| `[data-field="authn-context"]`, `[data-field="authn-instant"]`, `[data-field="session-index"]` | `AuthnContextClassRef` (SAML 1.1 `AuthenticationMethod`), the authentication instant, `SessionIndex`. |
| `[data-field="attribute-<name>"]`; `attribute-<name>-0`, … | One row per attribute, the name lower-cased with anything but letters, digits and `-` as `-` (`roles`, `teams`, `tier`); a span per value. A second attribute with the same hook gets `-2`. |
| `tr.wst-deleg-head[data-field="delegation"]` | The **Delegation** heading. |
| `[data-field="delegation-note"]` | Where the chain was read from and in which order, or that the token names no party but its subject. |
| `[data-field="delegate-0"]`, `delegate-1`, … | One row per party that acted, **oldest first**: `delegate-0` is the first party to act, the last is the one that asked for this token. |
| `[data-field="delegate-N-nameid"]`, `-format`, `-instant`, `-confirmation-method` | A delegate's `NameID`, its `Format`, `DelegationInstant` and `ConfirmationMethod`. |
| `[data-field="proxy-restriction"]`; `proxy-restriction-count`, `proxy-restriction-audience-N` | `ProxyRestriction`, only when the token has one. |
| `[data-field="one-time-use"]` | `OneTimeUse`, only when the token has it. |
| `[data-field="jwt-header"]`, `[data-field="jwt-payload"]` | A JWT's decoded header and its whole payload. |
| `[data-claim="<claim>"]` | One row per top-level JWT claim (`iss`, `sub`, `aud`, `client_id`, `scope`, `roles`, …), `act` excepted. |
| `tr[data-claim="act"]`, `tr[data-claim="act.act"]`, … | RFC 8693's nested `act`: the outermost is the **current actor**, each level in one is the actor before. |
| `[data-claim="act.sub"]`, `[data-claim="act.act.sub"]`, `[data-claim="act.iss"]`, … | Each actor's `sub`, `iss` and any other member. |

**Where the delegation is read from.** A SAML 2.0 assertion's
[Condition for Delegation Restriction](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-delegation-cs-01.html)
(`del:DelegationRestrictionType`, one `del:Delegate` per party, oldest
first). A SAML 1.1 assertion has no such condition, so iya-sts names the
parties in an attribute, `delegates` in namespace
`urn:iya:sts:delegation`, one value each in the same order; the page
reads that attribute as the chain and still lists it as an attribute. A
JWT names them in RFC 8693's nested `act`, the most recent outermost —
the reverse of the SAML order, which is why the two are drawn with
different labels.

### Chaining to the next hop

**Use as next OnBehalfOf** and **Use as next ActAs** carry the issued
token into the next request, for a chain such as person → web
application → API gateway → ESB → service, one hop per page round trip:

* The token is the text inside `<wst:RequestedSecurityToken>` exactly as
  the STS sent it, so a signed assertion reaches the next STS byte for
  byte. A JWT in iya-sts's `wsse:BinarySecurityToken` (ValueType
  `urn:ietf:params:oauth:token-type:jwt`) goes as sent; a bare JWT is put
  in one. After **Decrypt**, the decrypted token is carried.
* The request page opens with the token in that element's field and its
  box ticked; the other element's box is cleared and its field emptied.
  The operation is set to Issue; **ActAs** also sets the WS-Trust version
  to 1.4.
* **AppliesTo and the requester's credential are left as they are**: they
  belong to the next hop, and are set there before **Send Request**.

The buttons write the request page's own stored fields
(`wstrust_wst_onbehalfof`, `wstrust_wst_use_onbehalfof`,
`wstrust_wst_actas`, `wstrust_wst_use_actas`, `wstrust_wst_operation`,
`wstrust_wst_trust_version`); nothing else is stored.

## Operations history

Every call is listed, newest first: time, version, operation, user,
and a result of Failure, Sent, or Success. A response whose SOAP body
the STS encrypted is a Success: the token or status is inside the
encryption, and **Decrypt** shows it. **Clear History** drops the
log. The user is the UsernameToken's username, or, with Credential None
and a signed request, the signing certificate's subject (`CN=alice`, or
the whole DN when it has no CN), which is who the STS takes the request
to be from. The log is `wstrust_operation_history` in `localStorage`. It holds
no password and no private key.
