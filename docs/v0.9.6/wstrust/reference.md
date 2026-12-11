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
| Digitally sign the request | `wst_sign_request` | A WS-Security signature over the SOAP body. | Off | Yes |
| Also sign the Timestamp | `wst_sign_timestamp` | Adds the timestamp to the signed references. | On, once signing is open | Yes |
| Also sign the SOAP headers (WS-Addressing) | `wst_sign_headers` | Adds every SOAP header block but `wsse:Security` to the signed references, each by a `wsu:Id` given to it. On iya-sts, what an application whose `wstrustSignRequest` map names the Header requires. | Off | Yes |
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
| Encrypt the request body | `wst_encrypt_request` | XML Encryption of the RST, in the browser, after the signature, to **Encryption Certificate**. On iya-sts that is the application's WS-Trust decryption certificate, or the realm's `KeyDescriptor use="encryption"` when the application has none. `GET /sts/cert` is the signing certificate. Requiring the element is the application's `wstrustEncryptRequest` map. `wstrustAcceptEncryptedElements` stays false unless ciphertext the map does not name must also be opened. | Off | Yes |
| Encryption Certificate | `wst_enc_cert` | Certificate the session key is wrapped to, PEM or bare base64 DER. An EC certificate (P-256, P-384, P-521) is agreed with by ECDH-ES (XML Encryption 1.1): an ephemeral key, ConcatKDF with SHA-256, and AES-256 key wrap, whatever **Key Transport Algorithm** says. An ML-KEM key (RFC 9935 certificate, `PUBLIC KEY` PEM, or hex) is encapsulated to with HKDF instead, whatever **Key Transport Algorithm** says. On iya-sts, the application's WS-Trust decryption certificate, or the realm `KeyDescriptor use="encryption"` when the application has none. | Empty | Yes. Not covered by the save-keypair checkbox. |
| Load certificate file | `wst_enc_cert_file` | A `.pem`, `.crt` or `.cer` file, PEM or DER, into **Encryption Certificate**. | | Not stored |
| Encrypted Type | `wst_enc_type` | Element (the whole RST) or Content. | Element | Yes |
| Also encrypt the SOAP headers (WS-Addressing) | `wst_encrypt_headers` | Every SOAP header block but `wsse:Security`, after the signature, each as a WS-Security 1.1 `wsse11:EncryptedHeader` holding an Element `EncryptedData` with its own `EncryptedKey`, to **Encryption Certificate**. On iya-sts, what an application whose `wstrustEncryptRequest` map names the Header requires. | Off | Yes |
| Canonicalization | `wst_enc_c14n` | | None (serialize as-is). Also exclusive and inclusive C14N 1.0. | Yes |
| Data Encryption Algorithm | `wst_enc_data_alg` | AES-GCM and AES-CBC at 256, 192 and 128, and Triple DES CBC. | AES-256-GCM | Yes |
| Key Transport Algorithm | `wst_enc_key_alg` | RSA-OAEP (XML Encryption 1.1), RSA-OAEP-MGF1P, RSA-1_5. | RSA-OAEP (xmlenc11) | Yes |
| Key Transport Digest | `wst_enc_digest` | | SHA-256 | Yes |
| MGF | `wst_enc_mgf` | | MGF1 with SHA-256 | Yes |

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
| Token details | `wst_token_details` | | Not stored |
| Validate Signature | | An enveloped signature, with the certificate in `KeyInfo`. | |
| Signature status | `wst_sig_status` | | Not stored |
| Signature details | `wst_sig_details` | | Not stored |
| Decryption Key | `wst_dec_key` | Requestor private key, in any form **Private Key** accepts, or an ML-KEM private key (PKCS#8 in any of its forms, plain or encrypted, or hex of the expanded key) for a response encrypted to an ML-KEM certificate. Prefilled from the signing key when that key was saved. | Not stored |
| Load key file | `wst_dec_key_file` | Reads a PEM or DER key file into **Decryption Key**, in the browser: RSA, EC (for a response encrypted by ECDH-ES, iya-sts's form for an EC requester certificate) or ML-KEM. The status names the key. | Not stored |
| Key Password | `wst_dec_key_password` | Only for an encrypted key. | Never stored |
| Import PKCS#12 | `wst_dec_p12`, `wst_dec_p12_password` | Puts a PKCS#12's private key in **Decryption Key**, in the browser: RSA, EC or ML-KEM. | The password is never stored |
| Decrypt | | Opens every `xenc:EncryptedData` in the response (the Body, an encrypted header or signature, an `EncryptedAssertion`), each key found in the element or the response `wsse:Security` header, and puts each plaintext back where it stood. Then shows the decrypted response, the issued token alone, and verifies the message signature again. | |
| Decrypt status | `wst_dec_status` | | Not stored |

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
