---
title: "WS-Trust tutorials"
---

# WS-Trust tutorials

Each tutorial is one way the WS-Trust workflow is used. Start from
`wstrust_tools.html` (the **WS-Trust Protocol** card). The fields are
in [reference.md](reference.md). What the messages are is in
[protocol.md](protocol.md).

The pictures were taken against iya-sts at
`https://localhost:8081/sts`, as the account `guide-wstrust`. In
product mode the **Password** field is an application password scoped
to WS-Trust, not the account password. It is typed into the field and
is not stored. The pictures show that field masked. Another security
token service has its own accounts and its own rule for `AppliesTo`.
What iya-sts requires in product mode is in
[setup-iya-sts.md](setup-iya-sts.md).

**Initiate STS Call From** stays on **Backend (proxy)** in every walk
below. The STS URL then has to be reachable from the api.

* TOC
{:toc}

## Issue a bearer token

WS-Trust 1.4 Issue. The token is a SAML 2.0 bearer assertion for
`urn:wstrust:test:rp`. The caller is a UsernameToken.

1. Set **STS URL** to the service. An empty field is filled with
   `https://localhost:8081/sts` on this deployment. **Load** reads
   what the service publishes about itself, when it publishes anything.

   ![The STS URL](images/wst-issue-01-endpoint.png)

2. Leave **WS-Trust Version** on **1.4**, **Operation** on **Issue**,
   **Token Type** on **SAML 2.0**, and **Key Type** on **Bearer**.
   **AppliesTo** is the relying party the token is for. **Lifetime
   (minutes)** is 60 unless you change it. On iya-sts in product mode
   that audience has to be registered before Issue or Renew will
   answer.

   ![Issue request fields](images/wst-issue-02-request.png)

3. Under **Credentials / WS-Security**, leave **Credential** on
   **UsernameToken**. Type the account. On iya-sts in product mode,
   type an application password scoped to WS-Trust, not the account
   password. **Password Type** stays **PasswordText**. The password is
   not written to storage.

   ![UsernameToken, password masked](images/wst-issue-03-credentials.png)

4. Leave **Initiate STS Call From** on **Backend (proxy)**. **Validate
   STS TLS certificate (backend)** stays on when the api trusts the
   service. **Generated Request** is the SOAP that will be sent.
   Press **Send Request**.

   ![Backend send and the request](images/wst-issue-04-send.png)

   If the status line says the certificate was refused, the api does
   not trust that service's certificate. Clear **Validate STS TLS
   certificate (backend)** and press **Send Request** again. A stack
   that issued the api and the service from one root does not need
   this. The picture is that refusal on a service whose certificate
   is not the debugger's.

   ![The certificate refusal](images/wst-issue-04b-tls.png)

5. `wstrust_response.html` opens on the answer. **Response (RSTR)** is
   the `RequestSecurityTokenResponse`.

   ![The Issue response](images/wst-issue-05-response.png)

6. **Issued Token**, on **Token XML**, is the SAML assertion inside
   `RequestedSecurityToken`. The box indents that assertion so it can
   be read. The indent is not part of what the service signed. **Copy**
   copies the assertion as it was issued, which is what OnBehalfOf and
   ActAs have to present when the service checks the signature.

   ![The issued assertion](images/wst-issue-06-token.png)

7. **Fields** is the same answer in rows: the operation, the SOAP and
   HTTP status, the token type, the key type, AppliesTo, and the
   lifetime.

   ![The response fields](images/wst-issue-07-fields.png)

Copy the assertion from **Token XML**. Renew, Validate, Cancel, and
the delegation walks paste it back.

## Renew, validate, and cancel

The three operations that act on a token you already hold. Paste the
assertion from the [issue walk](#issue-a-bearer-token) into **Target
Token**. Authenticate again with the same UsernameToken. The audience
stays the one the token was issued for.

1. Set **Operation** to **Renew** and paste the assertion into
   **Target Token**. It is sent as `RenewTarget`.

   ![Renew and the target token](images/wst-renew-01-target.png)

2. Press **Send Request**. The response carries a new lifetime. **Fields**
   shows it beside the status.

   ![The Renew response](images/wst-renew-02-response.png)

3. Set **Operation** to **Validate**, paste the token you want checked
   (the renewed one, if Renew replaced it), and send. **Fields** shows
   the status code. A token the service still accepts is valid.

   ![Validate status](images/wst-validate-01-status.png)

4. Set **Operation** to **Cancel**, paste that token, and send.
   **Fields** shows the cancel status. A later Validate of the same
   token is the service's decision. This service reports it cancelled.

   ![Cancel status](images/wst-cancel-01-status.png)

Renew in product mode needs the same registered `AppliesTo` as Issue.
Validate and Cancel are not asked for one.

## Sign the request

**Digitally sign the request** with **Credential** set to **None**.
The signature is the authentication. The **Timestamp** box of the
signing map stays ticked. The certificate is in `KeyInfo`.

On iya-sts in product mode that certificate has to be one the service
already holds for this account, or a leaf its message-signing CA
issued. **Generate Keys** produces a key the service has never seen,
and the call is refused. Issue a message-signing certificate for the
account and put its private key and certificate into the signing
fields: paste them, load the files with **Load key file** and **Load
certificate file**, or choose the PKCS#12 file the service gave you
under **Import PKCS#12**, type its password, and press **Import**. The
private key may be PKCS#8, PKCS#1 (`RSA PRIVATE KEY`), an encrypted
PKCS#8 or OpenSSL-encrypted key (type its password in **Key
Password**), or bare base64 DER. A PKCS#12 fills **Private Key** with
the key and **Certificate** with its certificate followed by the chain
in the file. Nothing leaves the browser, and neither password is
stored. The steps are in
[setup-iya-sts.md](setup-iya-sts.md#a-signed-request). Do not send a
UsernameToken beside the signature unless it names that same account.

1. Tick **Digitally sign the request**. Leave the **Body** and
   **Timestamp** boxes ticked and **Signature Algorithm** on RSA-SHA256. The
   picture is those controls. The private key is on the page below
   them and is not in the picture.

   ![Signing switched on](images/wst-signed-01-signing.png)

2. **AppliesTo** stays `urn:wstrust:test:rp`. Press **Send Request**.
   The response is an Issue of a bearer assertion, and the caller was
   the signature rather than a password.

   ![Response to a signed Issue](images/wst-signed-02-response.png)

Leave **Save this key pair** on if the next walk should decrypt with
this key. The private key is stored only while that box is checked.

## An encrypted issued token

Some services encrypt an element of the token they issue. On iya-sts
that is the relying party's response map, not a query on the STS URL
and not `wst:EncryptWith`. For `urn:wstrust:test:rp`, set
`wstrustEncryptResponse` to `true` and add this as one value of
`wstrustEncryptResponseElements`:

```
//*[local-name()='Assertion' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:assertion']
```

The request has to be signed, with the key from the
[signed walk](#sign-the-request). **Credential** stays **None**.
**STS URL** stays `https://localhost:8081/sts`. iya-sts encrypts the
SAML 2.0 assertion to the `BinarySecurityToken` on that signature, and
the token comes back as `xenc:EncryptedData`. In product mode a
missing certificate, or a certificate whose `keyUsage` is only
`digitalSignature`, is a SOAP fault, and the assertion is not sent in
the clear. **Generate Keys** writes no `keyUsage`, so that certificate
may be the recipient.

1. Press **Send Request**. **Issued Token** is an `EncryptedData`, not
   an assertion.

   ![The encrypted token](images/wst-encrypted-01-token.png)

2. Press **Decrypt**. The decryption key is the private key that signed
   the request, when that key was saved and it is the recipient. The
   content key is in the response security header, and **Decrypt**
   reads it from the response. **Token XML** becomes the assertion.

   ![The assertion after Decrypt](images/wst-encrypted-02-decrypted.png)

3. The status line says the decrypt succeeded.

   ![Decrypt succeeded](images/wst-encrypted-02b-status.png)

Set `wstrustEncryptResponse` back to `false` before the next call.
The STS URL does not change. The field is stored, and the next Issue
to this AppliesTo stays encrypted until the switch is off.

## Verify the response's message signature

iya-sts signs a response when the relying party sets
`wstrustSignResponse` to `true`. With `wstrustEncryptResponse` on as
well, the default order is sign, then encrypt: the response carries a
Timestamp, the signing certificate as a `BinarySecurityToken`, and a
`ds:Signature` over the Timestamp and the Body, and the Body is
encrypted after it was signed. Send a signed Issue as in the
[encrypted walk](#an-encrypted-issued-token).

1. On the response page, **Message Signature (WS-Security)** has
   already tried the message as received. The status says the
   signature does not hold yet, because the Body digest is over the
   plaintext.
2. Press **Decrypt**. The **Decrypted Response** tab appears on the
   Exchange pane, **Token XML** becomes the assertion alone, and the
   message signature is verified again. The status reads
   `Message signature VALID (sign-then-encrypt), signer UNTRUSTED.`
   The table lists each reference (`#iya-ts`, the Timestamp, and the
   Body's id) with its digest, the algorithms, the signer certificate,
   and the Timestamp.
3. Decide how the signer is trusted. Either tick **Trust this
   certificate**, which trusts this certificate by its fingerprint, or
   choose **A CA trust chain I supply** and paste the CA certificates
   that issued it. For iya-sts that is the realm's XML Signing CA, its
   Intermediate CA and the Root CA, each served at
   `/pki/ca/<scope>/<ca>.cer` (see
   [setup-iya-sts.md](setup-iya-sts.md#the-ca-chain-of-the-response-signer)).
   The status becomes `signer TRUSTED`, and the table shows each link
   of the path.
4. **Validate Signature** under **Issued Token** checks the
   assertion's own signature, which is a separate signature by the
   same STS.

With `wstrustResponseProtectionOrder` set to `encrypt-then-sign`, the
signature holds over the response as received, before **Decrypt**, and
the result says `encrypt-then-sign`. With `wstrustEncryptSignature` on,
the signature itself is encrypted; the page says so until you press
**Decrypt**.

## OnBehalfOf and ActAs

Two Issue calls. Each presents a token the service already issued, and
asks for a new one for a different audience. **OnBehalfOf** is
impersonation: the new token is about the subject of the token you
present. **ActAs** is composite delegation: the new token says both
who asked and who they acted as. ActAs is a WS-Trust 1.4 control.

The pictures use a bearer assertion just issued for
`urn:wstrust:test:rp`, then ask for `https://esb.example.com` and
`https://soap1.example.com`. On iya-sts those audiences are registered
applications. The caller authenticates again as `guide-wstrust`, the
same account the first token is about. What product mode requires of
that caller, and of the two audiences, is in
[setup-iya-sts.md](setup-iya-sts.md#delegation). None of it is a
control on this page.

1. Issue a fresh bearer token, as in the
   [first walk](#issue-a-bearer-token).
2. On the response page press **Use as next OnBehalfOf**. The request
   page opens with **OnBehalfOf (delegation)** ticked and the assertion,
   exactly as the STS sent it, in **OnBehalfOf token** (copying it by
   hand from **Issued Token** does the same). Set **AppliesTo** to the
   next audience. **Credential** is **UsernameToken** for the same
   account. Signing stays off.

   ![OnBehalfOf request](images/wst-onbehalfof-01-request.png)

3. Press **Send Request**. **Issued Token** is a new assertion for
   that audience.

   ![Token from OnBehalfOf](images/wst-onbehalfof-02-token.png)

4. Press **Use as next ActAs**. The request page opens with
   **OnBehalfOf** cleared, **ActAs (WS-Trust 1.4)** ticked, the version
   set to 1.4 and the assertion in **ActAs token**. Set **AppliesTo** to
   a third audience. Authenticate as the same account.

   ![ActAs request](images/wst-actas-01-request.png)

5. Press **Send Request**. **Issued Token** is a new assertion for
   that audience. The picture is the start of it. Further down, an
   ActAs assertion names the subject and each party that acted, in a
   SAML 2.0 Delegation Restriction. OnBehalfOf does not add the caller
   there, so the relying party sees the subject.

   ![Token from ActAs](images/wst-actas-02-token.png)

6. Open **Token Details**. Under **Delegation** each party that acted is
   a row, **oldest first** (`delegate-0` is the first to act), with its
   `NameID`, `Format` and `DelegationInstant`. A SAML 1.1 token shows the
   same chain read from iya-sts's `delegates` attribute, and a JWT shows
   RFC 8693's nested `act`, the current actor outermost. Every field has
   a stable hook (`data-field="issuer"`, `data-field="delegate-0"`,
   `data-claim="act.act"`, …), listed in
   [Token details and its hooks](reference.md#token-details-and-its-hooks).

Repeat step 4 for each further hop: each press carries the newest token
on, and each ActAs adds the asking party to the end of the chain.
