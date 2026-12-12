---
title: "WS-Trust in the debugger"
---

# WS-Trust in the debugger

The page builds one `RequestSecurityToken` and shows the
`RequestSecurityTokenResponse` the service returns. The fields are in
[reference.md](reference.md). A click-by-click walk is in
[tutorials.md](tutorials.md).

* TOC
{:toc}

## The request

**WS-Trust Version** selects the namespace. 1.0 uses
`.../ws/2004/04/trust`. 1.1 and 1.2 use `.../ws/2005/02/trust`. 1.3 and
1.4 use `.../ws-sx/ws-trust/200512`. **Bearer** is offered from 1.3.
**ActAs** is offered on 1.4. Other versions hide those controls.

**Operation** is the `RequestType`: Issue, Renew, Validate, or Cancel.
Renew, Validate, and Cancel need the token they act on in **Target
Token**. It is sent as `RenewTarget`, `ValidateTarget`, or
`CancelTarget`.

**Token Type** asks for a SAML 2.0 assertion, a SAML 1.1 assertion, a
JWT, a UsernameToken, or a status. **Key Type** is Bearer,
SymmetricKey, or PublicKey. The key size is sent only for a symmetric
key. **AppliesTo** is `wsp:AppliesTo`, the address the token is for.
**Lifetime** is minutes. Zero omits `wst:Lifetime`.

**Requested Claims** is one claim-type URI per line. The default four
are name, emailaddress, givenname, and surname, under
`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/`.

SOAP 1.2 sends `application/soap+xml` with the action in the content
type. SOAP 1.1 sends `text/xml` and a `SOAPAction` header.

## Who is asking

**UsernameToken** is the default credential. **PasswordText** sends the
password. **PasswordDigest** sends `Base64(SHA-1(nonce + created +
password))`. The password is not stored. On iya-sts in product mode
that value is an application password scoped to WS-Trust. The account
password is refused, because that door cannot ask for a second factor.
See [setup-iya-sts.md](setup-iya-sts.md).

**SAML token** presents an assertion as the WS-Security credential.
**Import from SAML workflow** fills it from the last SAML response.

**None** sends no username and no assertion. A signed request can
still name the caller by the signing certificate. An unsigned request
with no credential is anonymous, and a service is free to refuse it.

## Signing and encryption

**Digitally sign the request** is off by default. When it is on, the
page signs what the signing map selects with a WS-Security signature:
by default the SOAP body and the Timestamp, the **Body** and
**Timestamp** boxes. Any element of the request can be added, by
expression or with the XPath builder ([reference.md](reference.md#the-message-protection-maps)). The
certificate is a `BinarySecurityToken` in the security header, and
`KeyInfo` holds a `SecurityTokenReference` to it.

On iya-sts in product mode that signature is the authentication, and
the certificate has to be one the service knows. A key the page
generates and has never shown the service is refused. See
[setup-iya-sts.md](setup-iya-sts.md).

**Encrypt the request** is off. Encryption runs in the browser,
after the signature, and encrypts what the encryption map selects: by
default the Body's content, which replaces the RST with
`xenc:EncryptedData`.
The recipient is **Encryption Certificate**. On iya-sts that is the
application's own WS-Trust decryption certificate when the application
has one, and otherwise the first `KeyDescriptor use="encryption"` in
`GET /saml2/metadata`. `GET /sts/cert` is the signing certificate.
The `EncryptedKey` carries the recipient certificate in its `KeyInfo`.
The page does not send `wst:EncryptWith` or `wst:EncryptionAlgorithm`.
Those elements name the cipher and the key transport only when
response encryption is already on and the name matches the
application's algorithm.

Requiring a named element of the request to arrive encrypted is the
application's request map, `wstrustEncryptRequest` set to `true` and
one value of `wstrustEncryptRequestElements`. The expression for the
RST, which matches SOAP 1.1 and SOAP 1.2, is:

```
//*[local-name()='RequestSecurityToken']
```

That map is what admits the ciphertext. `wstrust.acceptEncryptedElements`
is off unless an application sets `wstrustAcceptEncryptedElements` to
`true`. Off, ciphertext is opened only where the request map names the
restored element, or names an element it sits inside. Ciphertext the
map does not name is `STS-WSTRUST-0080`. On, a request may carry XML
Encryption anywhere and no map has to name it.

A request encrypted to another application's decryption key is
`STS-WSTRUST-0082`. A request for an application that has its own key,
encrypted to the realm's key instead, is `STS-WSTRUST-0083`. Both are
`wsse:FailedCheck` on the wire. The WSDL does not carry either
certificate unless `wstrust.advertiseEndpointIdentity` is on, and then
it carries only the realm certificate. Leave that setting off. Paste
the certificate, or take it from the application or the metadata.

A service can encrypt an element of the token it issues. That choice
is the same kind of map on the response. iya-sts encrypts the issued
SAML 2.0 assertion when `wstrustEncryptResponse` is `true` and
`wstrustEncryptResponseElements` contains:

```
//*[local-name()='Assertion' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:assertion']
```

The token is `xenc:EncryptedData`, not `saml:EncryptedAssertion`. A
query on the STS URL does not turn this on. The recipient is the
`BinarySecurityToken` the signature names, unless the application sets
`wstrustEncryptionCertificate` or `wstrustResponseRecipientXPath`. The
content key is an `xenc:EncryptedKey` in the response `wsse:Security`
header, and the `EncryptedData` names it with a
`SecurityTokenReference`. **Decrypt** reads that key from the whole
response. The private key is **Decryption Key**, prefilled from the
signing key when that key was saved and it is the recipient.

A certificate whose `keyUsage` is only `digitalSignature` is refused
as a recipient in product mode. **Generate Keys** writes no
`keyUsage`, so that certificate may encrypt. A message-signing
certificate iya-sts issues permits `digitalSignature` only. For that
certificate, set `wstrustEncryptionCertificate` to one that permits
`keyEncipherment` or `keyAgreement`, and decrypt with that private key.

### Post-quantum signatures and encryption

The pages speak iya-sts's post-quantum XML forms, with the identifiers
of the draft XML Signature and Encryption algorithms:

| What | Identifiers |
|---|---|
| Signature | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `#ml-dsa-65`, `#ml-dsa-87`, and the `#slh-dsa-*` set. ML-DSA-44, 65 and 87 pair with SHA-256, SHA-384 and SHA-512 references. |
| Reference digest | SHA-256, SHA-384 and SHA-512, and SHA3-256, SHA3-384 and SHA3-512 (`http://www.w3.org/2007/05/xmldsig-more#sha3-*`). |
| Key encapsulation | `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` |
| Key derivation | `xenc11:KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf`: PRF HMAC-SHA-256 (SHA-384 and SHA-512 are read too), no salt, `Info` the KEM identifier, `|`, and the content cipher's identifier, `KeyLength` the cipher's key in octets |
| Content cipher | AES-256-GCM (`http://www.w3.org/2009/xmlenc11#aes256-gcm`) |

**Signing.** With an ML-DSA or SLH-DSA **Signature Algorithm**,
**Generate Keys** makes a PKCS#8 key and a self-signed certificate
(RFC 9881, RFC 9909). The signature then references the certificate as
a `BinarySecurityToken`, as an RSA signature does. A private key may
also be hex of the seed; without a certificate the public key is sent
as a `dsig11:DEREncodedKeyValue`. A key and certificate that are not
one pair are refused before anything is signed.

**Verifying.** A post-quantum signature verifies with the certificate
in `ds:X509Data`, a `BinarySecurityToken`, or a `DEREncodedKeyValue`,
on this page, the SAML pages and the assertion signature check.

**Encrypting to an ML-KEM recipient.** When **Encryption Certificate**
holds an ML-KEM key (an RFC 9935 certificate, a `PUBLIC KEY` PEM, or
hex), the content key is encapsulated to it and derived with HKDF,
whatever **Key Transport Algorithm** says. RSA key transport cannot
reach that key.

**Decrypting with an ML-KEM key.** iya-sts cannot encrypt a response to
an ML-DSA requester's own certificate, because that key only signs. Set
the application's `wstrustEncryptionCertificate` to an ML-KEM
certificate, and paste its private key (PKCS#8, or hex of the expanded
key) in **Decryption Key**. **Decrypt** decapsulates with it.

## Delegation

**OnBehalfOf** puts a token in `wst:OnBehalfOf`. That is impersonation:
the caller asks for a token about the subject of the token they
present. **ActAs** puts a token in `wst14:ActAs`. That is composite
delegation: the new token says both who asked and who they acted as.

Both are off until you tick them. ActAs is hidden below WS-Trust 1.4.

What the service allows is its policy. On iya-sts a person who acts
for somebody else needs the delegation actor role. A caller who
presents a token about themselves, and authenticates as that same
person, is not acting for anyone else.

To walk a chain, **Use as next OnBehalfOf** and **Use as next ActAs** on
the response page put the issued token in the next request's element as
the STS sent it, and **Token Details** draws who acted: SAML 2.0's
Delegation Restriction (`del:Delegate`, oldest first), SAML 1.1's
`delegates` attribute (namespace `urn:iya:sts:delegation`, iya-sts's
form, since SAML 1.1 has no such condition) or a JWT's nested `act`
(current actor outermost). See
[Chaining to the next hop](reference.md#chaining-to-the-next-hop).

## What the response page shows

The SOAP request, the full response, and a **Fields** tab: operation,
action, token type, key type, lifetime, AppliesTo, and the Validate or
Cancel status. **Issued Token** is the contents of
`RequestedSecurityToken`. **Validate Signature** checks the issued
assertion's own enveloped signature with the certificate in its
`KeyInfo`.

**Decrypt** opens every `xenc:EncryptedData` in the response: the
Body, an encrypted header, an encrypted signature, an
`EncryptedAssertion`. Each plaintext goes back where its ciphertext
stood. The **Decrypted Response** tab shows that message. **Token XML**
and **Token Details** then show the issued token alone, serialized as
it stands in the decrypted message, so **Validate Signature** checks the
assertion over its own bytes.

## The response's message signature

A response can carry two signatures. The assertion's says who issued
the token. The `ds:Signature` in the response's `wsse:Security` header
says this answer came from the STS and was not changed. It covers the
`wsu:Timestamp`, the `soap:Body`, and whatever else the STS referenced.
iya-sts writes it when `wstrustSignResponse` is on.

**Message Signature (WS-Security)** verifies that header signature. It
checks the digest of every reference, the `SignatureValue`, and the
Timestamp. It names the element each reference resolves to, and warns
when an id is repeated or a Body is not the envelope's own. The key is
the certificate the `SecurityTokenReference` names: a
`BinarySecurityToken` by its `wsu:Id`, a `ThumbprintSHA1` or
`X509SubjectKeyIdentifier` key identifier, an `X509IssuerSerial`, or a
`ds:X509Data` certificate. A key identifier is matched against the
certificates in the response and in the CA trust chain you supply.
RSA, RSA-PSS, ECDSA, EdDSA, ML-DSA and SLH-DSA signatures verify.

The order of protection decides what is verified:

| Order | What the page does |
|---|---|
| Sign, then encrypt (iya-sts's default, and WS-SecurityPolicy's) | The Body digest is over the plaintext. The signature fails over the message as received, and holds after **Decrypt**, over the decrypted message. |
| Encrypt, then sign | The Body digest is over the ciphertext. The signature holds over the message as received. |
| Encrypted signature (`wstrustEncryptSignature`) | The header carries an `EncryptedData` where the signature was. The page says so, and verifies it after **Decrypt**. |

Both readings are tried, and the result names the order that held.

### Trusting the signer

A signature that verifies against the certificate the response carried
proves the message was not changed. It does not prove who signed it.
The page keeps the two apart, and **Trust the signer by** decides the
second:

* **The certificate in the response.** The signer is trusted only
  when you tick **Trust this certificate**. The page remembers that
  certificate by its SHA-256 fingerprint. A response signed with a
  different certificate is untrusted until you tick again.
* **A CA trust chain I supply.** Paste PEM certificates, or load
  `.pem`, `.crt` or `.cer` files (PEM or DER). Every certificate in the
  chain is a trust anchor. The page builds the path from the signer to
  one of them by issuer name. It checks each signature, each validity
  period, `basicConstraints` cA and `keyCertSign` on every issuer, and
  `digitalSignature` on the signer. The result lists each link, and
  names the one that failed. The signer's own certificate in the chain
  is trusted as itself.

The trust setting and the chain stay in this browser's localStorage.

## WS-Addressing

**Add WS-Addressing headers** is on. `wsa:Action` is derived from the
operation until you edit it. `wsa:To` defaults to the STS URL.
`wsa:MessageID` is a `urn:uuid:` value when blank. `wsa:ReplyTo`
defaults to the anonymous URI. `wsa:From` is omitted when blank.
