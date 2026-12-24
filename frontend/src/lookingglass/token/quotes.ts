/**
 * The specification text the inspector's findings rest on. Every text is the
 * published wording, character for character, with [...] for an elision:
 * scripts/verify-token-inspector.mjs --quotes checks each against the
 * published document.
 */

export interface SpecificationSource {
  title: string
  /** The page a reader is sent to; {section} is the section number. */
  url: string
  /** The document the quotes are checked against. */
  document: string
}

const rfc = (number: number): SpecificationSource => ({
  title: `RFC ${number}`,
  url: `https://www.rfc-editor.org/rfc/rfc${number}.html#section-{section}`,
  document: `https://www.rfc-editor.org/rfc/rfc${number}.txt`,
})

export const SPECIFICATIONS = {
  rfc6749: rfc(6749),
  rfc7515: rfc(7515),
  rfc7516: rfc(7516),
  rfc7518: rfc(7518),
  rfc7519: rfc(7519),
  rfc7523: rfc(7523),
  rfc7797: rfc(7797),
  rfc7800: rfc(7800),
  rfc8414: rfc(8414),
  rfc8417: rfc(8417),
  rfc8725: rfc(8725),
  rfc9068: rfc(9068),
  rfc9101: rfc(9101),
  rfc9207: rfc(9207),
  rfc9449: rfc(9449),
  rfc9901: rfc(9901),
  oidcCore: {
    title: 'OIDC Core 1.0',
    url: 'https://openid.net/specs/openid-connect-core-1_0.html#rfc.section.{section}',
    document: 'https://openid.net/specs/openid-connect-core-1_0.html',
  },
  backchannel: {
    title: 'OIDC Back-Channel Logout 1.0',
    url: 'https://openid.net/specs/openid-connect-backchannel-1_0.html#rfc.section.{section}',
    document: 'https://openid.net/specs/openid-connect-backchannel-1_0.html',
  },
  ssf: {
    title: 'SSF 1.0',
    url: 'https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html#section-{section}',
    document: 'https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html',
  },
  oid4vci: {
    title: 'OID4VCI 1.0',
    url: 'https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html#appendix-{section}',
    document: 'https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html',
  },
  jwtSvid: {
    title: 'JWT-SVID',
    url: 'https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md',
    document: 'https://raw.githubusercontent.com/spiffe/spiffe/main/standards/JWT-SVID.md',
  },
} satisfies Record<string, SpecificationSource>

export type SpecificationId = keyof typeof SPECIFICATIONS

export interface Quote {
  spec: SpecificationId
  section: string
  text: string
  /**
   * The row of ProtocolSoup's requirement registry for this statement. Its
   * page shows how the sandbox itself is tested against it.
   */
  requirement?: { spec: string; id: string }
}

const atjwt = (section: string, id: string, text: string): Quote =>
  ({ spec: 'rfc9068', section, text, requirement: { spec: 'rfc9068', id } })
const oidc = (section: string, id: string, text: string): Quote =>
  ({ spec: 'oidcCore', section, text, requirement: { spec: 'oidc-core', id } })
const dpop = (section: string, id: string, text: string): Quote =>
  ({ spec: 'rfc9449', section, text, requirement: { spec: 'rfc9449', id } })
const sdjwt = (section: string, id: string, text: string): Quote =>
  ({ spec: 'rfc9901', section, text, requirement: { spec: 'rfc9901', id } })

export const QUOTES = {
  // Getting a token
  metadataIssuer: {
    spec: 'rfc8414', section: '3.3',
    text: 'If these values are not identical, the data contained in the response MUST NOT be used.',
  },
  authorizationEndpointTls: {
    spec: 'rfc6749', section: '3.1',
    text: 'the authorization server MUST require the use of TLS as described in Section 1.6 when sending requests to the authorization endpoint.',
  },
  tokenEndpointTls: {
    spec: 'rfc6749', section: '3.2',
    text: 'the authorization server MUST require the use of TLS as described in Section 1.6 when sending requests to the token endpoint.',
  },
  parameterOnce: {
    spec: 'rfc6749', section: '3.1',
    text: 'Request and response parameters MUST NOT be included more than once.',
  },
  stateReturned: {
    spec: 'rfc6749', section: '4.1.2',
    text: 'REQUIRED if the "state" parameter was present in the client authorization request. The exact value received from the client.',
  },
  codeOnce: {
    spec: 'rfc6749', section: '4.1.2',
    text: 'The client MUST NOT use the authorization code more than once.',
  },
  issMismatch: {
    spec: 'rfc9207', section: '2.4',
    text: 'If the value does not match the expected issuer identifier, clients MUST reject the authorization response and MUST NOT proceed with the authorization grant.',
  },
  issMissing: {
    spec: 'rfc9207', section: '2.4',
    text: "Clients MUST reject authorization responses without the iss parameter from authorization servers that do support the parameter according to the client's configuration.",
  },
  issUnannounced: {
    spec: 'rfc9207', section: '2.4',
    text: 'Clients SHOULD discard authorization responses with the iss parameter from authorization servers that do not indicate their support for the parameter.',
  },

  // JOSE
  base64url: {
    spec: 'rfc7515', section: '2',
    text: "Base64 encoding using the URL- and filename-safe character set defined in Section 5 of RFC 4648 [RFC4648], with all trailing '=' characters omitted (as permitted by Section 3.2) and without the inclusion of any line breaks, whitespace, or other additional characters.",
  },
  headerJson: {
    spec: 'rfc7519', section: '7.2',
    text: 'Verify that the resulting octet sequence is a UTF-8-encoded representation of a completely valid JSON object conforming to RFC 7159 [RFC7159]; let the JOSE Header be this JSON object.',
  },
  claimsJson: {
    spec: 'rfc7519', section: '7.2',
    text: 'Verify that the resulting octet sequence is a UTF-8-encoded representation of a completely valid JSON object conforming to RFC 7159 [RFC7159]; let the JWT Claims Set be this JSON object.',
  },
  uniqueHeader: {
    spec: 'rfc7515', section: '4',
    text: 'The Header Parameter names within the JOSE Header MUST be unique; JWS parsers MUST either reject JWSs with duplicate Header Parameter names or use a JSON parser that returns only the lexically last duplicate member name',
  },
  uniqueClaims: {
    spec: 'rfc7519', section: '4',
    text: 'The Claim Names within a JWT Claims Set MUST be unique; JWT parsers MUST either reject JWTs with duplicate Claim Names or use a JSON parser that returns only the lexically last duplicate member name',
  },
  algPresent: {
    spec: 'rfc7515', section: '4.1.1',
    text: 'This Header Parameter MUST be present and MUST be understood and processed by implementations.',
  },
  critUnderstood: {
    spec: 'rfc7515', section: '4.1.11',
    text: 'If any of the listed extension Header Parameters are not understood and supported by the recipient, then the JWS is invalid.',
  },
  critNames: {
    spec: 'rfc7515', section: '4.1.11',
    text: 'Producers MUST NOT include Header Parameter names defined by this specification or [JWA] for use with JWS, duplicate names, or names that do not occur as Header Parameter names within the JOSE Header in the "crit" list.',
  },
  critEncrypted: {
    spec: 'rfc7516', section: '4.1.13',
    text: 'This parameter has the same meaning, syntax, and processing rules as the "crit" Header Parameter defined in Section 4.1.11 of [JWS], except that Header Parameters for a JWE are being referred to, rather than Header Parameters for a JWS.',
  },
  unencodedPayload: {
    spec: 'rfc7797', section: '7',
    text: 'For interoperability reasons, JSON Web Tokens [JWT] MUST NOT use "b64" with a "false" value.',
  },
  noneSignature: {
    spec: 'rfc7518', section: '3.6',
    text: 'Recipients MUST verify that the JWS Signature value is the empty octet sequence.',
  },
  noneConsumed: {
    spec: 'rfc8725', section: '3.2',
    text: 'JWT libraries SHOULD NOT consume JWTs using "none" unless explicitly requested by the caller.',
  },
  algMatchesOperation: {
    spec: 'rfc8725', section: '3.1',
    text: 'The library MUST ensure that the "alg" or "enc" header specifies the same algorithm that is used for the cryptographic operation.',
  },
  keyOneAlgorithm: {
    spec: 'rfc8725', section: '3.1',
    text: 'each key MUST be used with exactly one algorithm, and this MUST be checked when the cryptographic operation is performed.',
  },
  hmacKeySize: {
    spec: 'rfc7518', section: '3.2',
    text: 'A key of the same size as the hash output (for instance, 256 bits for "HS256") or larger MUST be used with this algorithm.',
  },
  hmacPassword: {
    spec: 'rfc8725', section: '3.5',
    text: 'human-memorizable passwords MUST NOT be directly used as the key to a keyed-MAC algorithm such as "HS256".',
  },
  rsaKeySize: {
    spec: 'rfc7518', section: '3.3',
    text: 'A key of size 2048 bits or larger MUST be used with these algorithms.',
  },
  issuerKeys: {
    spec: 'rfc8725', section: '3.8',
    text: 'When a JWT contains an "iss" (issuer) claim, the application MUST validate that the cryptographic keys used for the cryptographic operations in the JWT belong to the issuer.',
  },
  keyUrl: {
    spec: 'rfc8725', section: '3.10',
    text: 'blindly following a "jku" (JWK set URL) or "x5u" (X.509 URL) header, which may contain an arbitrary URL, could result in server-side request forgery (SSRF) attacks.',
  },
  explicitTyping: {
    spec: 'rfc8725', section: '3.11',
    text: 'Explicit JWT typing is accomplished by using the "typ" Header Parameter.',
  },
  audienceChecked: {
    spec: 'rfc7519', section: '4.1.3',
    text: 'If the principal processing the claim does not identify itself with a value in the "aud" claim when this claim is present, then the JWT MUST be rejected.',
  },
  exp: {
    spec: 'rfc7519', section: '4.1.4',
    text: 'The "exp" (expiration time) claim identifies the expiration time on or after which the JWT MUST NOT be accepted for processing.',
  },
  nbf: {
    spec: 'rfc7519', section: '4.1.5',
    text: 'The "nbf" (not before) claim identifies the time before which the JWT MUST NOT be accepted for processing.',
  },
  rsa15: {
    spec: 'rfc8725', section: '3.2',
    text: 'Avoid all RSA-PKCS1 v1.5 encryption algorithms ([RFC8017], Section 7.2), preferring RSAES-OAEP',
  },
  zip: {
    spec: 'rfc8725', section: '3.6',
    text: 'Compression of data SHOULD NOT be done before encryption, because such compressed data often reveals information about the plaintext.',
  },
  replicated: {
    spec: 'rfc7519', section: '5.3',
    text: 'In some applications using encrypted JWTs, it is useful to have an unencrypted representation of some claims.',
  },
  numericDate: {
    spec: 'rfc7519', section: '4.1.4',
    text: 'Its value MUST be a number containing a NumericDate value.',
  },
  numericDateUnit: {
    spec: 'rfc7519', section: '2',
    text: 'A JSON numeric value representing the number of seconds from 1970-01-01T00:00:00Z UTC until the specified UTC date/time, ignoring leap seconds.',
  },
  privacy: {
    spec: 'rfc7519', section: '12',
    text: 'A JWT may contain privacy-sensitive information. When this is the case, measures MUST be taken to prevent disclosure of this information to unintended parties.',
  },
  confirmation: {
    spec: 'rfc7800', section: '3',
    text: 'By including a "cnf" (confirmation) claim in a JWT, the issuer of the JWT declares that the presenter possesses a particular key and that the recipient can cryptographically confirm that the presenter has possession of that key.',
  },

  // OAuth 2.0 access token
  atTyp: atjwt('2.1', 'ATJWT-005', 'JWT access tokens MUST include this media type in the "typ" header parameter to explicitly declare that the JWT represents an access token complying with this profile.'),
  atTypRejected: atjwt('4', 'ATJWT-026', 'The resource server MUST verify that the "typ" header value is "at+jwt" or "application/at+jwt" and reject tokens carrying any other value.'),
  atNone: atjwt('2.1', 'ATJWT-003', 'JWT access tokens MUST NOT use "none" as the signing algorithm.'),
  atAsymmetric: atjwt('2.1', 'ATJWT-002', 'use of asymmetric cryptography is RECOMMENDED as it simplifies the process of acquiring validation information for resource servers'),
  atIss: atjwt('2.2', 'ATJWT-007', 'iss REQUIRED - as defined in Section 4.1.1 of [RFC7519].'),
  atExp: atjwt('2.2', 'ATJWT-008', 'exp REQUIRED - as defined in Section 4.1.4 of [RFC7519].'),
  atAud: atjwt('2.2', 'ATJWT-009', 'aud REQUIRED - as defined in Section 4.1.3 of [RFC7519].'),
  atSub: atjwt('2.2', 'ATJWT-010', 'sub REQUIRED - as defined in Section 4.1.2 of [RFC7519].'),
  atClientId: atjwt('2.2', 'ATJWT-011', 'client_id REQUIRED - as defined in Section 4.3 of [RFC8693].'),
  atIat: atjwt('2.2', 'ATJWT-012', 'iat REQUIRED - as defined in Section 4.1.6 of [RFC7519].'),
  atJti: atjwt('2.2', 'ATJWT-013', 'jti REQUIRED - as defined in Section 4.1.7 of [RFC7519].'),

  // ID Token
  idIss: oidc('2', 'OIDC-001', 'iss REQUIRED. Issuer Identifier for the Issuer of the response.'),
  idSub: oidc('2', 'OIDC-002', 'sub REQUIRED. Subject Identifier.'),
  idSubLength: oidc('2', 'OIDC-002', 'It MUST NOT exceed 255 ASCII [RFC20]'),
  idAud: oidc('2', 'OIDC-003', 'aud REQUIRED. Audience(s) that this ID Token is intended for. It MUST contain the OAuth 2.0 client_id of the Relying Party as an audience value.'),
  idExp: oidc('2', 'OIDC-004', 'exp REQUIRED. Expiration time on or after which the ID Token MUST NOT be accepted by the RP when performing authentication with the OP.'),
  idIat: oidc('2', 'OIDC-005', 'iat REQUIRED. Time at which the JWT was issued.'),
  idNone: oidc('2', 'OIDC-009', 'ID Tokens MUST NOT use none as the alg value unless the Response Type used returns no ID Token from the Authorization Endpoint'),
  idSymmetric: {
    spec: 'oidcCore', section: '10.1',
    text: 'Symmetric signatures MUST NOT be used by public (non-confidential) Clients because of their inability to keep secrets.',
  },
  idKeyHeaders: oidc('2', 'OIDC-010', 'ID Tokens SHOULD NOT use the JWS or JWE x5u, x5c, jku, or jwk Header Parameter fields.'),
  idAtHash: {
    spec: 'oidcCore', section: '3.1.3.6',
    text: "Its value is the base64url encoding of the left-most half of the hash of the octets of the ASCII representation of the access_token value, where the hash algorithm used is the hash algorithm used in the alg Header Parameter of the ID Token's JOSE Header.",
  },
  idNonce: {
    spec: 'oidcCore', section: '3.1.3.7',
    text: 'If a nonce value was sent in the Authentication Request, a nonce Claim MUST be present and its value checked to verify that it is the same value as the one that was sent in the Authentication Request.',
  },
  idIssMatches: {
    spec: 'oidcCore', section: '3.1.3.7',
    text: 'The Issuer Identifier for the OpenID Provider (which is typically obtained during Discovery) MUST exactly match the value of the iss (issuer) Claim.',
  },
  idRefreshIss: oidc('12.2', 'OIDC-083', 'its iss Claim Value MUST be the same as in the ID Token issued when the original authentication occurred,'),
  idRefreshSub: oidc('12.2', 'OIDC-084', 'its sub Claim Value MUST be the same as in the ID Token issued when the original authentication occurred,'),

  // DPoP proof
  dpopTyp: dpop('4.3', 'DP-003', 'The typ JOSE Header Parameter has the value dpop+jwt.'),
  dpopAlg: dpop('4.3', 'DP-004', 'The alg JOSE Header Parameter indicates a registered asymmetric digital signature algorithm [IANA.JOSE.ALGS], is not none, is supported by the application, and is acceptable per local policy.'),
  dpopSignature: dpop('4.3', 'DP-005', 'The JWT signature verifies with the public key contained in the jwk JOSE Header Parameter.'),
  dpopPrivate: dpop('4.3', 'DP-006', 'The jwk JOSE Header Parameter does not contain a private key.'),
  dpopClaims: dpop('4.3', 'DP-002', 'All required claims per Section 4.2 are contained in the JWT.'),
  dpopHtm: dpop('4.3', 'DP-007', 'The htm claim matches the HTTP method of the current request.'),
  dpopHtu: dpop('4.3', 'DP-008', 'The htu claim matches the HTTP URI value for the HTTP request in which the JWT was received, ignoring any query and fragment parts.'),
  dpopHtuParts: {
    spec: 'rfc9449', section: '4.2',
    text: 'The HTTP target URI (Section 7.1 of [RFC9110]) of the request to which the JWT is attached, without query and fragment parts.',
  },
  dpopWindow: dpop('4.3', 'DP-010', 'The creation time of the JWT, as determined by either the iat claim or a server managed timestamp via the nonce claim, is within an acceptable window'),
  dpopAth: {
    spec: 'rfc9449', section: '4.2',
    text: "The value MUST be the result of a base64url encoding (as defined in Section 2 of [RFC7515]) the SHA-256 [SHS] hash of the ASCII encoding of the associated access token's value.",
  },
  dpopBinding: dpop('4.3', 'DP-013', 'confirm that the public key to which the access token is bound matches the public key from the DPoP proof.'),
  dpopJkt: {
    spec: 'rfc9449', section: '6.1',
    text: 'The value of the jkt member MUST be the base64url encoding (as defined in [RFC7515]) of the JWK SHA-256 Thumbprint (according to [RFC7638]) of the DPoP public key (in JWK format) to which the access token is bound.',
  },

  // JWT client assertion and authorization grant
  assertionIss: { spec: 'rfc7523', section: '3', text: 'The JWT MUST contain an "iss" (issuer) claim that contains a unique identifier for the entity that issued the JWT.' },
  assertionSub: { spec: 'rfc7523', section: '3', text: 'For client authentication, the subject MUST be the "client_id" of the OAuth client.' },
  assertionAud: { spec: 'rfc7523', section: '3', text: 'The JWT MUST contain an "aud" (audience) claim containing a value that identifies the authorization server as an intended audience.' },
  assertionExp: { spec: 'rfc7523', section: '3', text: 'The JWT MUST contain an "exp" (expiration time) claim that limits the time window during which the JWT can be used.' },
  assertionSigned: { spec: 'rfc7523', section: '3', text: 'The JWT MUST be digitally signed or have a Message Authentication Code (MAC) applied by the issuer.' },

  // Request Object
  requestNoNesting: { spec: 'rfc9101', section: '4', text: '"request" and "request_uri" parameters MUST NOT be included in Request Objects.' },

  // Security Event Token
  setRequired: { spec: 'rfc8417', section: '2.2', text: 'This claim is REQUIRED.' },
  setEvents: { spec: 'rfc8417', section: '2', text: 'The "events" claim value MUST be a JSON object that contains at least one member.' },
  setEventUri: { spec: 'rfc8417', section: '1.2', text: 'This member name MUST be a URI.' },
  setNoExp: { spec: 'ssf', section: '4.1.7', text: 'The "exp" claim MUST NOT be used in SETs.' },
  setSubId: { spec: 'ssf', section: '3.1', text: 'A top-level claim named sub_id MUST be used to describe the primary subject of the event.' },

  // Logout Token
  logoutIss: { spec: 'backchannel', section: '2.4', text: 'iss REQUIRED.' },
  logoutAud: { spec: 'backchannel', section: '2.4', text: 'aud REQUIRED.' },
  logoutIat: { spec: 'backchannel', section: '2.4', text: 'iat REQUIRED.' },
  logoutExp: { spec: 'backchannel', section: '2.4', text: 'exp REQUIRED.' },
  logoutJti: { spec: 'backchannel', section: '2.4', text: 'jti REQUIRED.' },
  logoutSubject: { spec: 'backchannel', section: '2.4', text: 'A Logout Token MUST contain either a sub or a sid Claim, and MAY contain both.' },
  logoutNonce: { spec: 'backchannel', section: '2.4', text: 'A nonce Claim MUST NOT be present.' },
  logoutEvents: { spec: 'backchannel', section: '2.4', text: 'Claim whose value is a JSON object containing the member name http://schemas.openid.net/event/backchannel-logout.' },
  logoutNone: { spec: 'backchannel', section: '2.6', text: 'an alg with the value none MUST NOT be used for Logout Tokens.' },

  // SD-JWT
  sdNone: { spec: 'rfc9901', section: '4.1', text: 'It MUST NOT use the none algorithm.' },
  sdTerminated: sdjwt('4', 'SDJWT-000', 'In the case that there is no Key Binding JWT, the last element MUST be an empty string and the last separating tilde character MUST NOT be omitted.'),
  sdUnique: sdjwt('4.1', 'SDJWT-001', 'The same digest value MUST NOT appear more than once in the SD-JWT.'),
  sdReserved: sdjwt('7.1', 'SDJWT-003', 'If the claim name is _sd or ..., the SD-JWT MUST be rejected.'),
  sdReferenced: sdjwt('7.1', 'SDJWT-004', 'If any Disclosure was not referenced by digest value in the Issuer-signed JWT (directly or recursively via other Disclosures), the SD-JWT MUST be rejected.'),
  sdExists: sdjwt('7.1', 'SDJWT-005', 'If the claim name already exists at the level of the _sd key, the SD-JWT MUST be rejected.'),
  sdShape: { spec: 'rfc9901', section: '7.1', text: 'If the contents of the respective Disclosure is not a JSON array of three elements (salt, claim name, claim value), the SD-JWT MUST be rejected.' },
  kbTyp: { spec: 'rfc9901', section: '4.3', text: 'MUST be kb+jwt, which explicitly types the Key Binding JWT as recommended in Section 3.11 of [RFC8725].' },
  kbNone: { spec: 'rfc9901', section: '4.3', text: 'It MUST NOT be "none".' },
  kbIat: { spec: 'rfc9901', section: '4.3', text: 'The value of this claim MUST be the time at which the Key Binding JWT was issued using the syntax defined in [RFC7519].' },
  kbAud: { spec: 'rfc9901', section: '4.3', text: 'The value MUST be a single string that identifies the intended receiver of the Key Binding JWT.' },
  kbNonce: { spec: 'rfc9901', section: '4.3', text: 'The value type of this claim MUST be a string.' },
  kbHash: { spec: 'rfc9901', section: '4.3.1', text: 'The sd_hash value MUST be computed over the US-ASCII bytes of the encoded SD-JWT' },
  kbKey: { spec: 'rfc9901', section: '4.3.2', text: "If the Verifier requires Key Binding, the Verifier MUST ensure that the key with which it validates the signature on the Key Binding JWT is the key specified in the SD-JWT as the Holder's public key." },

  // OID4VCI key proof
  proofTyp: { spec: 'oid4vci', section: 'F.1', text: 'MUST be openid4vci-proof+jwt, which explicitly types the key proof JWT as recommended in Section 3.11 of [RFC8725].' },
  proofAlg: { spec: 'oid4vci', section: 'F.1', text: 'It MUST NOT be none or an identifier for a symmetric algorithm (MAC).' },

  // JWT-SVID
  svidHeaders: { spec: 'jwtSvid', section: '2', text: 'Any header not described here, registered or private, MUST NOT be included in the JWT-SVID JOSE Header.' },
  svidAlg: { spec: 'jwtSvid', section: '2.1', text: 'Validators receiving a token with the alg parameter set to a different value MUST reject the token.' },
  svidTyp: { spec: 'jwtSvid', section: '2.3', text: 'If set, its value MUST be either JWT or JOSE.' },
  svidSub: { spec: 'jwtSvid', section: '3.1', text: 'The sub claim MUST be set to the SPIFFE ID of the workload to which it is issued.' },
  svidAud: { spec: 'jwtSvid', section: '3.2', text: 'The aud claim MUST be present, containing one or more values.' },
  svidExp: { spec: 'jwtSvid', section: '3.3', text: 'The exp claim MUST be set, and validators MUST reject tokens without this claim.' },
} satisfies Record<string, Quote>

export type QuoteId = keyof typeof QUOTES

export function quoteReference(id: QuoteId): { quote: Quote; label: string; url: string } {
  const quote: Quote = QUOTES[id]
  const source: SpecificationSource = SPECIFICATIONS[quote.spec]
  const place = /^[A-Z]/.test(quote.section) ? 'Appendix' : 'Section'
  return {
    quote,
    label: `${source.title} ${place} ${quote.section}`,
    url: source.url.replace('{section}', quote.section),
  }
}
