/**
 * What the Looking Glass stream lab does as an SSF Receiver: it retrieves and
 * validates the Transmitter Configuration Metadata (OpenID SSF 1.0 Section
 * 7.2), and it validates each SET it is given as a SET Recipient (RFC 8935
 * Section 2).
 *
 * The lab is configured with the Issuer of its Transmitter. It retrieves the
 * metadata from that Issuer, uses nothing from metadata that names another
 * issuer, and uses and acknowledges no SET that fails validation.
 *
 * This file imports nothing, so the same code runs under plain Node:
 * npm run verify-ssf-receiver.
 */

/** Thrown when the Receiver has no usable Issuer, or the metadata fails validation. */
export class TransmitterConfigurationRejected extends Error {
  readonly reference: string

  constructor(message: string, reference: string) {
    super(message)
    this.name = 'TransmitterConfigurationRejected'
    this.reference = reference
  }
}

/** An error code from the Security Event Token Error Codes registry (RFC 8935 Section 2.4). */
export type SETErrorCode = 'invalid_request' | 'invalid_key' | 'invalid_issuer' | 'invalid_audience'

/** Thrown when a SET fails validation. err is the code the failure is reported with. */
export class SETRejected extends Error {
  readonly err: SETErrorCode
  readonly reference: string

  constructor(message: string, err: SETErrorCode, reference: string) {
    super(message)
    this.name = 'SETRejected'
    this.err = err
    this.reference = reference
  }
}

/** Transmitter Configuration Metadata that passed validateTransmitterConfiguration. */
export type TransmitterConfiguration = Record<string, unknown> & { issuer: string }

/** The endpoints of OpenID SSF 1.0 Section 7.1 that the lab sends requests to. */
export type TransmitterEndpoint = 'configuration_endpoint' | 'jwks_uri' | 'verification_endpoint'

/** A key from the Transmitter's JWK Set (RFC 7517 Section 4). */
export interface TransmitterKey {
  kty?: string
  use?: string
  kid?: string
  alg?: string
  n?: string
  e?: string
}

/** What a SET is validated against. */
export interface SETContext {
  /** The validated metadata of the Transmitter the SET is expected from. */
  configuration: TransmitterConfiguration
  /** The keys of the JWK Set at the metadata's jwks_uri. */
  keys: TransmitterKey[]
  /** The aud of the stream the SET arrived on, which identifies its Receiver (OpenID SSF 1.0 Section 8.1.1). */
  audience: string[]
}

/** The JWS algorithm the Transmitter signs SETs with, and the one this Receiver verifies. */
const SIGNING_ALG = 'RS256'

/**
 * The URL a Transmitter publishes its Configuration Metadata at, formed from
 * the Issuer the Receiver is configured with. OpenID SSF 1.0 Section 7.2 has
 * the document "at the path formed by inserting the string
 * "/.well-known/ssf-configuration" into the Issuer between the host component
 * and the path component, if any", and Section 7.2.1: "If the Issuer value
 * contains a path component, any terminating "/" MUST be removed before
 * inserting "/.well-known/ssf-configuration" between the host component and
 * the path component."
 *
 * The Issuer is taken as it is written, so the string compared with the
 * metadata's issuer is the one the URL was formed from. A value with no scheme
 * or host, or with a query or fragment component, is not an Issuer (Section
 * 7.1: "URL using the https scheme with no query or fragment component"), and
 * no URL is formed from it. A Transmitter run without TLS on a development
 * host identifies itself with an http URL, so the scheme is left to the
 * Transmitter.
 */
export function transmitterConfigurationUrl(issuer: string | undefined): string {
  const value = issuer ?? ''
  const parts = /^(https?:\/\/[^/?#]+)(\/[^?#]*)?$/i.exec(value)
  if (!parts) {
    throw new TransmitterConfigurationRejected(
      `This Receiver has no usable Issuer for its Transmitter: it was configured with ${JSON.stringify(value)}. ` +
      'Set SHOWCASE_BASE_URL on the frontend to the Transmitter\'s Issuer, a URL with a scheme and a host and no query or fragment component',
      'OpenID SSF 1.0 Section 7.1'
    )
  }
  const path = parts[2] ?? ''
  return `${parts[1]}/.well-known/ssf-configuration${path.endsWith('/') ? path.slice(0, -1) : path}`
}

/**
 * Validates metadata retrieved from issuer and returns it. OpenID SSF 1.0
 * Section 7.2.4: "The "issuer" value returned MUST be identical to the Issuer
 * URL that was directly used to retrieve the configuration information." The
 * comparison is of the two strings, with no normalization. Metadata that fails
 * is not returned: "the information that failed to validate MUST NOT be used."
 */
export function validateTransmitterConfiguration(issuer: string, configuration: unknown): TransmitterConfiguration {
  if (typeof configuration !== 'object' || configuration === null || Array.isArray(configuration)) {
    throw new TransmitterConfigurationRejected(
      'Transmitter Configuration Metadata rejected: the response is not a JSON object',
      'OpenID SSF 1.0 Section 7.2.3'
    )
  }
  const returned = (configuration as Record<string, unknown>).issuer
  if (returned !== issuer) {
    throw new TransmitterConfigurationRejected(
      `Transmitter Configuration Metadata rejected: it names the issuer ${JSON.stringify(returned)}, ` +
      `which is not the Issuer ${JSON.stringify(issuer)} it was retrieved from`,
      'OpenID SSF 1.0 Section 7.2.4'
    )
  }
  return { ...(configuration as Record<string, unknown>), issuer }
}

/**
 * The URL validated metadata gives for an endpoint. Every endpoint in OpenID
 * SSF 1.0 Section 7.1 is OPTIONAL, so a Transmitter may name none, and the
 * Receiver then has no URL to send the request to.
 */
export function transmitterEndpoint(configuration: TransmitterConfiguration, member: TransmitterEndpoint): string {
  const value = configuration[member]
  if (typeof value !== 'string' || value === '') {
    throw new TransmitterConfigurationRejected(
      `The Transmitter Configuration Metadata gives no ${member}, so this Receiver has no URL for the request`,
      'OpenID SSF 1.0 Section 7.1'
    )
  }
  return value
}

function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'))
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index++) {
    bytes[index] = binary.charCodeAt(index)
  }
  return bytes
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

/**
 * The JOSE Header and the claims of a SET, or a rejection when it does not
 * parse. RFC 8935 Section 2: "The SET Recipient can parse the SET."
 */
export function parseSET(set: string): { header: Record<string, unknown>; claims: Record<string, unknown> } {
  const segments = typeof set === 'string' ? set.split('.') : []
  const header = segments.length === 3 ? parseJsonObject(segments[0]) : undefined
  const claims = segments.length === 3 ? parseJsonObject(segments[1]) : undefined
  if (!header || !claims) {
    throw new SETRejected(
      'SET rejected: it is not a JWS in compact form whose header and payload are JSON objects',
      'invalid_request',
      'RFC 8935 Section 2'
    )
  }
  return { header, claims }
}

async function signatureVerifies(set: string, key: TransmitterKey): Promise<boolean> {
  if (!globalThis.crypto?.subtle) {
    // Not a fault of the SET, so not a rejection that is reported to the Transmitter.
    throw new Error(
      'This Receiver cannot verify the signature of a SET here: the Web Crypto API is available only in a secure context (https, or localhost)'
    )
  }
  const [header, payload, signature] = set.split('.')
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
 * Validates a SET the lab is given and returns its claims. RFC 8935 Section
 * 2: "Upon receipt of a SET, the SET Recipient SHALL validate that all of the
 * following are true", and RFC 8936 Section 2 has a polled SET validated "in
 * the manner described in Section 2 of [RFC8935]". The checks, in order:
 *
 * - "The SET Recipient can parse the SET."
 * - The issuer is the Transmitter's. OpenID SSF 1.0 Section 7.2.4, of the
 *   issuer value the metadata returns: "This MUST also be identical to the
 *   "iss" Claim value in Security Event Tokens issued from this Transmitter."
 *   The comparison is of the two strings, with no normalization.
 * - "The SET is authentic (i.e., it was issued by the issuer specified within
 *   the SET, and if signed, was signed by a key belonging to the issuer)." The
 *   signature is verified with the key of the Transmitter's JWK Set that the
 *   kid of the SET names. An unsigned SET is not accepted.
 * - "The SET Recipient is identified as an intended audience of the SET." The
 *   aud of the SET holds a value of the aud of the stream it arrived on.
 *
 * A SET that fails is not returned, and the rejection carries the registered
 * error code the failure is reported with (RFC 8935 Section 2.4).
 */
export async function validateSET(set: string, context: SETContext): Promise<Record<string, unknown>> {
  const { header, claims } = parseSET(set)

  if (claims.iss !== context.configuration.issuer) {
    throw new SETRejected(
      `SET rejected: its iss is ${JSON.stringify(claims.iss)}, ` +
      `which is not the issuer ${JSON.stringify(context.configuration.issuer)} of the Transmitter Configuration Metadata`,
      'invalid_issuer',
      'OpenID SSF 1.0 Section 7.2.4'
    )
  }

  if (header.alg !== SIGNING_ALG) {
    throw new SETRejected(
      `SET rejected: its alg is ${JSON.stringify(header.alg)}, and this Receiver verifies ${SIGNING_ALG} signatures`,
      'invalid_key',
      'RFC 8935 Section 2'
    )
  }
  const key = typeof header.kid === 'string'
    ? context.keys.find(candidate => candidate.kty === 'RSA' && candidate.kid === header.kid && (candidate.use === undefined || candidate.use === 'sig'))
    : undefined
  if (!key) {
    throw new SETRejected(
      `SET rejected: the Transmitter's JWK Set holds no RSA signing key with the kid ${JSON.stringify(header.kid)}`,
      'invalid_key',
      'RFC 8935 Section 2'
    )
  }
  if (!await signatureVerifies(set, key)) {
    throw new SETRejected(
      `SET rejected: its signature does not verify with the Transmitter's key ${JSON.stringify(key.kid)}`,
      'invalid_key',
      'RFC 8935 Section 2'
    )
  }

  const audience = typeof claims.aud === 'string' ? [claims.aud] : Array.isArray(claims.aud) ? claims.aud : []
  if (!audience.some(value => typeof value === 'string' && context.audience.includes(value))) {
    throw new SETRejected(
      `SET rejected: its aud is ${JSON.stringify(claims.aud)}, ` +
      `which holds no value of the stream's aud ${JSON.stringify(context.audience)}`,
      'invalid_audience',
      'RFC 8935 Section 2'
    )
  }

  return claims
}
