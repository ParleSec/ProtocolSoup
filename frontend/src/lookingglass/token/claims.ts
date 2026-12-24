/** What each registered Header Parameter and Claim means, and where it is defined. */

export interface NameDefinition {
  label: string
  meaning: string
  reference: string
  url: string
  /** The value is a NumericDate: seconds since 1970-01-01T00:00:00Z. */
  time?: boolean
}

type Source = (section: string) => { reference: string; url: string }

const rfc = (number: number): Source => (section) => ({
  reference: `RFC ${number} Section ${section}`,
  url: `https://www.rfc-editor.org/rfc/rfc${number}.html#section-${section}`,
})
const oidc: Source = (section) => ({
  reference: `OIDC Core 1.0 Section ${section}`,
  url: `https://openid.net/specs/openid-connect-core-1_0.html#rfc.section.${section}`,
})
const vendor = (reference: string, url: string) => ({ reference, url })

const define = (label: string, meaning: string, source: { reference: string; url: string }): NameDefinition =>
  ({ label, meaning, ...source })
const time = (label: string, meaning: string, source: { reference: string; url: string }): NameDefinition =>
  ({ label, meaning, ...source, time: true })

const jws = rfc(7515)
const jwt = rfc(7519)
const jwa = rfc(7518)
const exchange = rfc(8693)
const dpop = rfc(9449)
const set = rfc(8417)
const sdJwt = rfc(9901)
const entra = vendor(
  'Microsoft Entra access token claims reference',
  'https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference',
)
const profileClaim = (label: string, meaning: string): NameDefinition => define(label, meaning, oidc('5.1'))

const HEADERS: Record<string, NameDefinition> = {
  alg: define('Algorithm', 'Signing or key management algorithm', jws('4.1.1')),
  typ: define('Type', 'Type of token', jws('4.1.9')),
  cty: define('Content Type', 'Type of the payload', jws('4.1.10')),
  kid: define('Key ID', 'ID of the signing key', jws('4.1.4')),
  jwk: define('JSON Web Key', 'Public key for the signature', jws('4.1.3')),
  jku: define('JWK Set URL', 'URL of the JWKS. Set by whoever made the token', jws('4.1.2')),
  x5u: define('X.509 URL', 'URL of the certificate chain. Set by whoever made the token', jws('4.1.5')),
  x5c: define('X.509 Certificate Chain', 'Certificate chain, signing certificate first', jws('4.1.6')),
  x5t: define('X.509 SHA-1 Thumbprint', 'SHA-1 thumbprint of the signing certificate', jws('4.1.7')),
  'x5t#S256': define('X.509 SHA-256 Thumbprint', 'SHA-256 thumbprint of the signing certificate', jws('4.1.8')),
  crit: define('Critical', 'Headers the receiver must support', jws('4.1.11')),
  b64: define('Base64url-Encode Payload', 'Whether the payload is base64url encoded', rfc(7797)('3')),
  enc: define('Encryption Algorithm', 'Content encryption algorithm', rfc(7516)('4.1.2')),
  zip: define('Compression Algorithm', 'Compression used before encryption', rfc(7516)('4.1.3')),
  epk: define('Ephemeral Public Key', 'Ephemeral public key for key agreement', jwa('4.6.1.1')),
  apu: define('Agreement PartyUInfo', 'Producer info for key derivation', jwa('4.6.1.2')),
  apv: define('Agreement PartyVInfo', 'Recipient info for key derivation', jwa('4.6.1.3')),
  p2s: define('PBES2 Salt Input', 'Salt for password-based encryption', jwa('4.8.1.1')),
  p2c: define('PBES2 Count', 'Iterations for password-based encryption', jwa('4.8.1.2')),
}

const JWE_HEADERS: Record<string, NameDefinition> = {
  iv: define('Initialization Vector', 'IV used to wrap the content key', jwa('4.7.1.1')),
  tag: define('Authentication Tag', 'Tag from wrapping the content key', jwa('4.7.1.2')),
}

const CLAIMS: Record<string, NameDefinition> = {
  iss: define('Issuer', 'Entity that issued the token', jwt('4.1.1')),
  sub: define('Subject', 'The user or client the token is about', jwt('4.1.2')),
  aud: define('Audience', 'Intended recipient', jwt('4.1.3')),
  exp: time('Expiration Time', 'When the token expires', jwt('4.1.4')),
  nbf: time('Not Before', 'Token not valid before this time', jwt('4.1.5')),
  iat: time('Issued At', 'When the token was created', jwt('4.1.6')),
  jti: define('JWT ID', 'Unique identifier for this token', jwt('4.1.7')),

  scope: define('Scope', 'Permissions granted to this token', exchange('4.2')),
  client_id: define('Client Identifier', 'Client that requested the token', exchange('4.3')),
  act: define('Actor', 'Who is acting for the subject', exchange('4.1')),
  may_act: define('Authorized Actor', 'Who is allowed to act for the subject', exchange('4.4')),
  authorization_details: define('Authorization Details', 'Fine-grained permissions', rfc(9396)('9.1')),
  roles: define('Roles', 'Roles assigned to the subject', rfc(9068)('2.2.3.1')),
  groups: define('Groups', 'Groups the subject is in', rfc(9068)('2.2.3.1')),
  entitlements: define('Entitlements', 'Resources the subject can access', rfc(9068)('2.2.3.1')),
  cnf: define('Confirmation', 'Proof-of-possession key binding', rfc(7800)('3.1')),

  nonce: define('Nonce', 'Ties the token to the request, prevents replay', oidc('2')),
  auth_time: time('Authentication Time', 'When the user last authenticated', oidc('2')),
  acr: define('Authentication Context Class', 'Authentication assurance level', oidc('2')),
  amr: define('Authentication Methods', 'How the user authenticated, e.g. pwd or mfa', oidc('2')),
  azp: define('Authorized Party', 'Client ID the token was issued to', oidc('2')),
  at_hash: define('Access Token Hash', 'Hash of the access token', oidc('3.1.3.6')),
  c_hash: define('Code Hash', 'Hash of the authorization code', oidc('3.3.2.11')),
  sid: define('Session ID', 'User session at the issuer', vendor(
    'OIDC Back-Channel Logout 1.0 Section 2.4', 'https://openid.net/specs/openid-connect-backchannel-1_0.html#rfc.section.2.4')),

  name: profileClaim('Full Name', 'User\'s full name'),
  given_name: profileClaim('Given Name', 'User\'s given name'),
  family_name: profileClaim('Family Name', 'User\'s surname'),
  middle_name: profileClaim('Middle Name', 'User\'s middle name'),
  nickname: profileClaim('Nickname', 'User\'s nickname'),
  preferred_username: profileClaim('Preferred Username', 'User\'s preferred username. Not unique, can change'),
  profile: profileClaim('Profile Page', 'URL of the user\'s profile page'),
  picture: profileClaim('Picture', 'URL of the user\'s picture'),
  website: profileClaim('Website', 'User\'s website'),
  email: profileClaim('Email', 'User\'s email address. Not always unique'),
  email_verified: profileClaim('Email Verified', 'Whether the email has been verified'),
  gender: profileClaim('Gender', 'User\'s gender'),
  birthdate: profileClaim('Birth Date', 'User\'s date of birth'),
  zoneinfo: profileClaim('Time Zone', 'User\'s time zone'),
  locale: profileClaim('Locale', 'User\'s locale'),
  phone_number: profileClaim('Phone Number', 'User\'s phone number'),
  phone_number_verified: profileClaim('Phone Number Verified', 'Whether the phone number has been verified'),
  address: profileClaim('Address', 'User\'s postal address'),
  updated_at: { ...profileClaim('Updated At', 'When the user\'s info last changed'), time: true },

  htm: define('HTTP Method', 'HTTP method of the request', dpop('4.2')),
  htu: define('HTTP Target URI', 'URL of the request, without query and fragment', dpop('4.2')),
  ath: define('Access Token Hash', 'Hash of the access token', dpop('4.2')),

  events: define('Events', 'Security events and their details', set('2.2')),
  txn: define('Transaction Identifier', 'Transaction ID for related events', set('2.2')),
  toe: time('Time of Event', 'When the event happened', set('2.2')),
  sub_id: define('Subject Identifier', 'Subject as a structured identifier', rfc(9493)('4.1')),

  _sd: define('Selective Disclosure Digests', 'Digests of selectively disclosable claims, may include decoys', sdJwt('4.2.4.1')),
  _sd_alg: define('Disclosure Hash Algorithm', 'Hash algorithm for the digests', sdJwt('4.1.1')),
  sd_hash: define('SD-JWT Hash', 'Hash of the SD-JWT and its Disclosures', sdJwt('4.3')),
  vct: define('Verifiable Credential Type', 'Credential type', vendor(
    'SD-JWT VC (draft-ietf-oauth-sd-jwt-vc)', 'https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/')),
  vc: define('Verifiable Credential', 'W3C credential data', vendor(
    'W3C Verifiable Credentials Data Model 1.1 Section 6.3.1', 'https://www.w3.org/TR/vc-data-model/#json-web-token')),

  tid: define('Tenant ID', 'Entra tenant ID', entra),
  oid: define('Object ID', 'User or service principal ID in Entra', entra),
  scp: define('Delegated Scopes', 'Delegated permissions granted in Entra', entra),
  appid: define('Application ID', 'Client application ID in Entra v1.0 tokens', entra),
  hd: define('Hosted Domain', 'User\'s Google Workspace domain', vendor(
    'Google OpenID Connect reference', 'https://developers.google.com/identity/openid-connect/openid-connect')),
}

export function defineName(part: 'header' | 'payload', name: string, encrypted = false): NameDefinition | undefined {
  const table = part === 'payload' ? CLAIMS : HEADERS
  if (Object.hasOwn(table, name)) return table[name]
  return part === 'header' && encrypted && Object.hasOwn(JWE_HEADERS, name) ? JWE_HEADERS[name] : undefined
}

/** Claims that say something about a person. */
export const PERSONAL_CLAIMS = [
  'name', 'given_name', 'family_name', 'middle_name', 'nickname', 'preferred_username', 'email', 'phone_number',
  'address', 'birthdate', 'gender', 'picture',
]

const UNITS: Array<[string, number]> = [['year', 31_536_000], ['day', 86_400], ['hour', 3_600], ['minute', 60], ['second', 1]]

/** A length of time in its two largest units, such as "3 days 4 hours". */
export function formatDuration(seconds: number): string {
  let rest = Math.abs(Math.round(seconds))
  if (rest === 0) return '0 seconds'
  const parts: string[] = []
  for (const [unit, size] of UNITS) {
    const count = Math.floor(rest / size)
    rest -= count * size
    if (count > 0) parts.push(`${count} ${unit}${count === 1 ? '' : 's'}`)
    else if (parts.length > 0) break
    if (parts.length === 2) break
  }
  return parts.join(' ')
}

export function formatRelative(time: number, now: number): string {
  const difference = Math.round(time - now)
  if (difference === 0) return 'now'
  return difference > 0 ? `in ${formatDuration(difference)}` : `${formatDuration(difference)} ago`
}

/** A NumericDate in UTC, or null when it is outside what a date can hold. */
export function formatInstant(seconds: number): string | null {
  const date = new Date(seconds * 1000)
  return Number.isNaN(date.getTime()) ? null : date.toISOString().replace(/\.000Z$/, 'Z')
}
