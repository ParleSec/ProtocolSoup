/**
 * ID Token validation by the Looking Glass client, which is the Relying Party
 * in the OpenID Connect flows it runs.
 *
 * OpenID Connect Core 1.0 Section 3.1.3.7 lists the steps for an ID Token from
 * the Token Endpoint. Sections 3.2.2.11 and 3.3.2.12 apply the same steps to an
 * ID Token from the Authorization Endpoint, where the signature check is never
 * optional. Sections 3.2.2.9 and 3.3.2.10 bind the Access Token and the
 * Authorization Code to the ID Token through at_hash and c_hash.
 *
 * This file imports nothing, so the same code runs wherever Web Crypto does.
 */

export type IDTokenFlow = 'authorization_code' | 'implicit' | 'hybrid'
export type IDTokenSource = 'authorization_endpoint' | 'token_endpoint'

/** A key from the provider's JWK Set (RFC 7517 Section 4). */
export interface ProviderKey {
  kty?: string
  use?: string
  kid?: string
  alg?: string
  n?: string
  e?: string
}

export interface IDTokenContext {
  flow: IDTokenFlow
  /** The endpoint that returned the ID Token. */
  from: IDTokenSource
  /** The issuer in the provider's metadata. */
  issuer: string
  /** This client's client_id at that issuer. */
  clientId: string
  /** The nonce sent in the Authentication Request, when one was sent. */
  nonce?: string
  /** The Access Token the same endpoint returned with the ID Token. */
  accessToken?: string
  /** The code the Authorization Endpoint returned with the ID Token. */
  code?: string
  /** The current time, in seconds since the epoch. */
  now: number
}

export interface IDTokenCheck {
  /** What was checked: a JOSE Header Parameter, a Claim, or the signature. */
  subject: string
  passed: boolean
  detail: string
  reference: string
}

export interface DecodedIDToken {
  header: Record<string, unknown>
  payload: Record<string, unknown>
  signature: string
}

export interface ValidatedIDToken extends DecodedIDToken {
  checks: IDTokenCheck[]
}

/** Thrown when any validation step fails. checks holds every step's result. */
export class IDTokenRejected extends Error {
  readonly reference: string
  readonly checks: IDTokenCheck[]
  readonly decoded?: DecodedIDToken

  constructor(message: string, reference: string, checks: IDTokenCheck[], decoded?: DecodedIDToken) {
    super(message)
    this.name = 'IDTokenRejected'
    this.reference = reference
    this.checks = checks
    this.decoded = decoded
  }
}

/**
 * Section 3.1.3.7, step 7: "The alg value SHOULD be the default of RS256 or
 * the algorithm sent by the Client in the id_token_signed_response_alg
 * parameter during Registration." The Looking Glass clients register no
 * id_token_signed_response_alg, so the default is the only alg accepted.
 */
const SIGNING_ALG = 'RS256'

export function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'))
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index++) {
    bytes[index] = binary.charCodeAt(index)
  }
  return bytes
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) {
    binary += String.fromCharCode(byte)
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function parseJsonObject(segment: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(base64UrlToBytes(segment)))
    return typeof value === 'object' && value !== null && !Array.isArray(value)
      ? value as Record<string, unknown>
      : undefined
  } catch {
    return undefined
  }
}

/** How a value from the token reads in a check's detail. */
function show(value: unknown): string {
  return value === undefined ? '(absent)' : JSON.stringify(value)
}

/** The sections that govern an ID Token, by flow and by the endpoint it came from. */
export function idTokenReferences(context: Pick<IDTokenContext, 'flow' | 'from'>): {
  idToken: string
  atHash: string
} {
  const core = 'OIDC Core 1.0 Section'
  if (context.from === 'token_endpoint') {
    return context.flow === 'hybrid'
      ? { idToken: `${core} 3.3.3.7`, atHash: `${core} 3.3.3.9` }
      : { idToken: `${core} 3.1.3.7`, atHash: `${core} 3.1.3.8` }
  }
  return context.flow === 'hybrid'
    ? { idToken: `${core} 3.3.2.12`, atHash: `${core} 3.3.2.9` }
    : { idToken: `${core} 3.2.2.11`, atHash: `${core} 3.2.2.9` }
}

export function decodeIDToken(idToken: string, reference: string): DecodedIDToken {
  const parts = idToken.split('.')
  const header = parts.length === 3 ? parseJsonObject(parts[0]) : undefined
  const payload = parts.length === 3 ? parseJsonObject(parts[1]) : undefined
  if (!header || !payload) {
    throw new IDTokenRejected(
      'ID Token rejected: it is not a JWS in the Compact Serialization with a JSON header and a JSON Claims Set',
      reference,
      []
    )
  }
  return { header, payload, signature: parts[2] }
}

/**
 * The provider key that an ID Token with this JOSE Header is validated with.
 * Section 10.1: "If there are multiple keys in the referenced JWK Set
 * document, a kid value MUST be provided in the JOSE Header." Without a kid, a
 * key is chosen only when the JWK Set holds exactly one.
 */
export function signingKeyFor(header: Record<string, unknown>, keys: ProviderKey[]): ProviderKey | undefined {
  const signingKeys = keys.filter(key => key.kty === 'RSA' && (key.use === undefined || key.use === 'sig'))
  if (typeof header.kid === 'string') {
    return signingKeys.find(key => key.kid === header.kid)
  }
  return keys.length === 1 ? signingKeys[0] : undefined
}

async function verifySignature(idToken: string, key: ProviderKey): Promise<boolean> {
  const [header, payload, signature] = idToken.split('.')
  if (typeof key.n !== 'string' || typeof key.e !== 'string') {
    return false
  }
  try {
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      { kty: 'RSA', n: key.n, e: key.e },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    )
    return await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      publicKey,
      base64UrlToBytes(signature),
      new TextEncoder().encode(`${header}.${payload}`)
    )
  } catch {
    return false
  }
}

/**
 * Sections 3.2.2.9 and 3.3.2.10: hash the ASCII octets of the value "with the
 * hash algorithm specified in JWA [JWA] for the alg Header Parameter of the ID
 * Token's JOSE Header", then "Take the left-most half of the hash and
 * base64url-encode it." For RS256 that algorithm is SHA-256.
 */
async function leftHalfHash(value: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))
  return bytesToBase64Url(digest.slice(0, digest.length / 2))
}

/**
 * Validates an ID Token against the provider's keys and what the client
 * expects. Every step runs, so a rejected token reports each step that
 * failed. Throws IDTokenRejected unless all of them pass.
 */
export async function validateIDToken(
  idToken: string,
  keys: ProviderKey[],
  context: IDTokenContext
): Promise<ValidatedIDToken> {
  const references = idTokenReferences(context)
  const decoded = decodeIDToken(idToken, references.idToken)
  const { header, payload } = decoded
  const checks: IDTokenCheck[] = []
  const check = (subject: string, passed: boolean, detail: string, reference = references.idToken): void => {
    checks.push({ subject, passed, detail, reference })
  }

  const algAccepted = header.alg === SIGNING_ALG
  check(
    'alg',
    algAccepted,
    algAccepted
      ? `alg is ${SIGNING_ALG}, the default, which this client is registered for`
      : `alg is ${show(header.alg)}, not ${SIGNING_ALG}, the default, which this client is registered for`
  )

  // Section 3.1.3.7, step 6, lets a client rely on TLS server validation for
  // an ID Token that came straight from the Token Endpoint. This client
  // checks the signature of every ID Token. For one from the Authorization
  // Endpoint, Section 3.2.2.11: "The Client MUST validate the signature of
  // the ID Token according to JWS [JWS] using the algorithm specified in the
  // alg Header Parameter of the JOSE Header."
  const key = algAccepted ? signingKeyFor(header, keys) : undefined
  if (!algAccepted) {
    check('signature', false, `The signature was not checked, because alg ${show(header.alg)} is not accepted`)
  } else if (!key) {
    if (typeof header.kid === 'string') {
      check('signature', false, `No signing key in the provider's JWK Set has the kid ${show(header.kid)}`)
    } else {
      check(
        'signature',
        false,
        `The JOSE Header has no kid and the provider's JWK Set holds ${keys.length} keys, so no key is identified`,
        'OIDC Core 1.0 Section 10.1'
      )
    }
  } else {
    const verified = await verifySignature(idToken, key)
    const keyName = key.kid === undefined ? "the provider's only key" : `the provider's key ${show(key.kid)}`
    check(
      'signature',
      verified,
      verified ? `The signature verifies with ${keyName}` : `The signature does not verify with ${keyName}`
    )
  }

  // Step 2: "The Issuer Identifier for the OpenID Provider (which is
  // typically obtained during Discovery) MUST exactly match the value of the
  // iss (issuer) Claim."
  const issMatches = payload.iss === context.issuer
  check(
    'iss',
    issMatches,
    issMatches
      ? `iss is the provider's Issuer Identifier, ${show(context.issuer)}`
      : `iss is ${show(payload.iss)}, not the provider's Issuer Identifier, ${show(context.issuer)}`
  )

  // Step 3: "The ID Token MUST be rejected if the ID Token does not list the
  // Client as a valid audience, or if it contains additional audiences not
  // trusted by the Client." This client trusts no audience but itself.
  const audiences: unknown[] = typeof payload.aud === 'string'
    ? [payload.aud]
    : Array.isArray(payload.aud) ? payload.aud : []
  const listsClient = audiences.includes(context.clientId)
  const otherAudiences = audiences.filter(audience => audience !== context.clientId)
  check(
    'aud',
    listsClient && otherAudiences.length === 0,
    !listsClient
      ? `aud is ${show(payload.aud)}, which does not list this client, ${show(context.clientId)}`
      : otherAudiences.length > 0
        ? `aud lists audiences this client does not trust: ${show(otherAudiences)}`
        : `aud lists this client, ${show(context.clientId)}, and no other audience`
  )

  // Step 5: "when an azp (authorized party) Claim is present, the Client
  // SHOULD verify that its client_id is the Claim Value."
  if (payload.azp !== undefined) {
    const azpMatches = payload.azp === context.clientId
    check(
      'azp',
      azpMatches,
      azpMatches
        ? `azp is this client, ${show(context.clientId)}`
        : `azp is ${show(payload.azp)}, not this client, ${show(context.clientId)}`
    )
  }

  // Step 9: "The current time MUST be before the time represented by the exp
  // Claim."
  if (typeof payload.exp !== 'number') {
    check('exp', false, `exp is ${show(payload.exp)}, which is not a time`)
  } else {
    const beforeExpiry = context.now < payload.exp
    check(
      'exp',
      beforeExpiry,
      beforeExpiry
        ? `The current time, ${context.now}, is before exp, ${payload.exp}`
        : `The current time, ${context.now}, is not before exp, ${payload.exp}`
    )
  }

  // Step 11: "If a nonce value was sent in the Authentication Request, a
  // nonce Claim MUST be present and its value checked to verify that it is
  // the same value as the one that was sent in the Authentication Request."
  if (context.nonce !== undefined) {
    const nonceMatches = payload.nonce === context.nonce
    check(
      'nonce',
      nonceMatches,
      nonceMatches
        ? 'nonce is the value sent in the Authentication Request'
        : `nonce is ${show(payload.nonce)}, not the value sent in the Authentication Request, ${show(context.nonce)}`
    )
  }

  // Section 3.2.2.9: "The value of at_hash in the ID Token MUST match the
  // value produced in the previous step." An ID Token that the Authorization
  // Endpoint returns with an Access Token has to carry at_hash (Sections
  // 3.2.2.10 and 3.3.2.11); one from the Token Endpoint may leave it out
  // (Section 3.1.3.8).
  if (context.accessToken !== undefined) {
    if (payload.at_hash !== undefined) {
      const expected = await leftHalfHash(context.accessToken)
      const atHashMatches = payload.at_hash === expected
      check(
        'at_hash',
        atHashMatches,
        atHashMatches
          ? 'at_hash is the left half of the SHA-256 hash of the Access Token'
          : `at_hash is ${show(payload.at_hash)}, but the Access Token hashes to ${show(expected)}`,
        references.atHash
      )
    } else if (context.from === 'authorization_endpoint') {
      check(
        'at_hash',
        false,
        'at_hash is absent, though the Authorization Endpoint returned an Access Token with the ID Token',
        references.atHash
      )
    }
  }

  // Section 3.3.2.10: "The value of c_hash in the ID Token MUST match the
  // value produced in the previous step if c_hash is present in the ID
  // Token." Section 3.3.2.11 makes c_hash REQUIRED in an ID Token that the
  // Authorization Endpoint returns with a code.
  if (context.code !== undefined) {
    if (payload.c_hash !== undefined) {
      const expected = await leftHalfHash(context.code)
      const cHashMatches = payload.c_hash === expected
      check(
        'c_hash',
        cHashMatches,
        cHashMatches
          ? 'c_hash is the left half of the SHA-256 hash of the code'
          : `c_hash is ${show(payload.c_hash)}, but the code hashes to ${show(expected)}`,
        'OIDC Core 1.0 Section 3.3.2.10'
      )
    } else {
      check(
        'c_hash',
        false,
        'c_hash is absent, though the Authorization Endpoint returned a code with the ID Token',
        'OIDC Core 1.0 Section 3.3.2.11'
      )
    }
  }

  const failed = checks.filter(result => !result.passed)
  if (failed.length > 0) {
    throw new IDTokenRejected(
      `ID Token rejected: ${failed.map(result => result.detail).join('; ')}`,
      failed[0].reference,
      checks,
      decoded
    )
  }
  return { ...decoded, checks }
}
