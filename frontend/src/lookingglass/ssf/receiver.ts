/**
 * What the Looking Glass stream lab does as an SSF Receiver: it retrieves and
 * validates the Transmitter Configuration Metadata (OpenID SSF 1.0 Section
 * 7.2), it checks that the stream it is given is its own (Section 8.1.1), and
 * it validates each SET it is given as a SET Recipient (RFC 8935 Section 2,
 * OpenID SSF 1.0 Section 4.1), and it builds the poll requests it sends for a
 * stream (RFC 8936 Section 2.2).
 *
 * The lab is configured with the Issuer of its Transmitter, and its own
 * identifier follows from that Issuer. It retrieves the metadata from the
 * Issuer, uses nothing from metadata that names another issuer, uses no stream
 * whose iss is not that Issuer or whose aud does not hold its identifier, and
 * uses and acknowledges no SET that fails validation.
 *
 * This file imports nothing, so the same code runs under plain Node:
 * npm run verify-ssf-receiver.
 */

/** Something this Receiver refused to use. reference is the section the failed check comes from. */
export class ReceiverRejection extends Error {
  readonly reference: string

  constructor(message: string, reference: string) {
    super(message)
    this.reference = reference
  }
}

/** Thrown when the Receiver has no usable Issuer, or the metadata fails validation. */
export class TransmitterConfigurationRejected extends ReceiverRejection {}

/** Thrown when a stream's configuration is not that of a stream of this Receiver. */
export class StreamConfigurationRejected extends ReceiverRejection {}

/** An error code from the Security Event Token Error Codes registry (RFC 8935 Section 2.4). */
export type SETErrorCode = 'invalid_request' | 'invalid_key' | 'invalid_issuer' | 'invalid_audience'

/** Thrown when a SET fails validation. err is the code the failure is reported with. */
export class SETRejected extends ReceiverRejection {
  readonly err: SETErrorCode

  constructor(message: string, err: SETErrorCode, reference: string) {
    super(message, reference)
    this.err = err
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

/** What the lab uses from a stream's configuration that passed validateStreamConfiguration (OpenID SSF 1.0 Section 8.1.1). */
export interface StreamConfiguration {
  /** iss, the Issuer the Transmitter asserts in the stream's configuration. */
  iss: string
  /** aud, which holds this Receiver's identifier. */
  aud: string[]
  /** delivery.endpoint_url, the URL to poll when the stream uses poll delivery (Section 6.1.2). */
  deliveryEndpoint: string
}

/** What a SET is validated against. */
export interface SETContext {
  /** The validated metadata of the Transmitter the SET is expected from. */
  configuration: TransmitterConfiguration
  /** The keys of the JWK Set at the metadata's jwks_uri. */
  keys: TransmitterKey[]
  /** The validated configuration of the stream the SET arrived on. */
  stream: StreamConfiguration
  /** This Receiver's identifier, from receiverIdentifier. */
  receiver: string
}

/** The JWS algorithm the Transmitter signs SETs with, and the one this Receiver verifies. */
const SIGNING_ALG = 'RS256'

/**
 * The identifier of the lab as a Receiver of the Transmitter whose Issuer is
 * issuer. The lab is the browser side of the Receiver that runs beside that
 * Transmitter, and the two have agreed that it is identified by the Issuer
 * followed by "/receiver" (OpenID SSF 1.0 Section 4.1.8: "Values that uniquely
 * identify the Receiver to the Transmitter MAY be used, if the two parties
 * have agreement on the format."). The lab holds this value itself. It does
 * not take its identifier from a response of the Transmitter.
 */
export function receiverIdentifier(issuer: string): string {
  return `${issuer}/receiver`
}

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
  // Every "/" the path ends in is removed, so a path that ends in two keeps none.
  let end = path.length
  while (end > 0 && path[end - 1] === '/') {
    end -= 1
  }
  return `${parts[1]}/.well-known/ssf-configuration${path.slice(0, end)}`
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

/**
 * Validates the configuration of a stream the Transmitter gave this Receiver,
 * and returns what the lab uses from it. issuer is the Issuer the Transmitter
 * Configuration Metadata was retrieved from.
 *
 * OpenID SSF 1.0 Section 8.1.1.2: "The Receiver MUST check the response and
 * confirm that the iss value matches the Issuer from which it received the
 * Transmitter Configuration data." The comparison is of the two strings, with
 * no normalization. Section 8.1.1 defines the stream's aud as "an audience
 * claim as defined in JSON Web Token (JWT)[RFC7519] that identifies the Event
 * Receiver(s) for the Event Stream." A stream whose aud does not hold receiver
 * is another Receiver's. The lab uses neither.
 */
export function validateStreamConfiguration(issuer: string, receiver: string, stream: unknown): StreamConfiguration {
  if (typeof stream !== 'object' || stream === null || Array.isArray(stream)) {
    throw new StreamConfigurationRejected(
      'Stream configuration rejected: the response is not a JSON object',
      'OpenID SSF 1.0 Section 8.1.1'
    )
  }
  const { iss, aud, delivery } = stream as { iss?: unknown; aud?: unknown; delivery?: { endpoint_url?: unknown } | null }
  if (iss !== issuer) {
    throw new StreamConfigurationRejected(
      `Stream configuration rejected: its iss is ${JSON.stringify(iss)}, ` +
      `which is not the Issuer ${JSON.stringify(issuer)} the Transmitter Configuration Metadata was retrieved from`,
      'OpenID SSF 1.0 Section 8.1.1.2'
    )
  }
  const audience = (typeof aud === 'string' ? [aud] : Array.isArray(aud) ? aud : [])
    .filter((value): value is string => typeof value === 'string')
  if (!audience.includes(receiver)) {
    throw new StreamConfigurationRejected(
      `Stream configuration rejected: its aud is ${JSON.stringify(aud)}, ` +
      `which does not hold this Receiver's identifier ${JSON.stringify(receiver)}`,
      'OpenID SSF 1.0 Section 8.1.1'
    )
  }
  return {
    iss: issuer,
    aud: audience,
    deliveryEndpoint: typeof delivery?.endpoint_url === 'string' ? delivery.endpoint_url : '',
  }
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

/**
 * Whether a typ header parameter value names the application/secevent+jwt
 * media type. RFC 7515 Section 4.1.9: "A recipient using the media type value
 * MUST treat it as if "application/" were prepended to any "typ" value not
 * containing a '/'." The same section has media type values compared without
 * regard to case.
 */
function isSETType(typ: unknown): boolean {
  if (typeof typ !== 'string') {
    return false
  }
  return (typ.includes('/') ? typ : `application/${typ}`).toLowerCase() === 'application/secevent+jwt'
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

/** A string that begins with a URI scheme (RFC 3986 Section 3.1), which a relative reference does not. */
const EVENT_IDENTIFIER = /^[A-Za-z][A-Za-z0-9+.-]*:/

/**
 * Says which claim RFC 8417 has in every SET is missing from these claims or
 * is not what the RFC has it be, or null when none is.
 *
 * jti. RFC 8417 Section 2.2: "As defined by Section 4.1.7 of [RFC7519], this
 * claim contains a unique identifier for the SET." and "This claim is
 * REQUIRED." RFC 7519 Section 4.1.7: "The "jti" value is a case-sensitive
 * string." An empty string identifies nothing.
 *
 * events. RFC 8417 Section 2: "The "events" claim value MUST be a JSON object
 * that contains at least one member." Section 1.2 defines the Event
 * Identifier, "This member name MUST be a URI.", and Section 2.2 has "For each
 * name present, the corresponding value MUST be a JSON object."
 *
 * iat. RFC 8417 Section 2.2: "As defined by Section 4.1.6 of [RFC7519], this
 * claim contains a value representing when the SET was issued. This claim is
 * REQUIRED." RFC 7519 Section 4.1.6: "Its value MUST be a number containing a
 * NumericDate value." How long ago that was is not examined: no specification
 * gives a SET a time after which it is not accepted.
 */
function requiredClaimViolation(claims: Record<string, unknown>): { violation: string; reference: string } | null {
  const isObject = (value: unknown): value is Record<string, unknown> =>
    typeof value === 'object' && value !== null && !Array.isArray(value)

  if (!('jti' in claims)) {
    return { violation: 'it has no jti claim, which is REQUIRED in a SET', reference: 'RFC 8417 Section 2.2' }
  }
  if (typeof claims.jti !== 'string' || claims.jti === '') {
    return { violation: `its jti is ${JSON.stringify(claims.jti)}, which is not a string that identifies the SET`, reference: 'RFC 7519 Section 4.1.7' }
  }

  if (!('events' in claims)) {
    return { violation: 'it has no events claim, so it is not a SET', reference: 'RFC 8417 Section 2' }
  }
  const events = claims.events
  if (!isObject(events) || Object.keys(events).length === 0) {
    return { violation: 'its events claim is not a JSON object that contains at least one member', reference: 'RFC 8417 Section 2' }
  }
  for (const [identifier, payload] of Object.entries(events)) {
    if (!EVENT_IDENTIFIER.test(identifier)) {
      return { violation: `its events claim has the member name ${JSON.stringify(identifier)}, which is not a URI`, reference: 'RFC 8417 Section 1.2' }
    }
    if (!isObject(payload)) {
      return { violation: `the value of ${JSON.stringify(identifier)} in its events claim is not a JSON object`, reference: 'RFC 8417 Section 2.2' }
    }
  }

  if (!('iat' in claims)) {
    return { violation: 'it has no iat claim, which is REQUIRED in a SET', reference: 'RFC 8417 Section 2.2' }
  }
  if (typeof claims.iat !== 'number' || !Number.isFinite(claims.iat)) {
    return { violation: `its iat is ${JSON.stringify(claims.iat)}, which is not a number`, reference: 'RFC 7519 Section 4.1.6' }
  }
  return null
}

/**
 * Validates a SET the lab is given and returns its claims. RFC 8935 Section
 * 2: "Upon receipt of a SET, the SET Recipient SHALL validate that all of the
 * following are true", and RFC 8936 Section 2 has a polled SET validated "in
 * the manner described in Section 2 of [RFC8935]". The checks, in order:
 *
 * - "The SET Recipient can parse the SET." It parses as a SET of the Security
 *   Event Token Profile. OpenID SSF 1.0 Section 4.1.3 lists what keeps a SET
 *   from being taken for another kind of JWT: "The "sub" claim MUST NOT be
 *   present, as described in Section 4.1.2.", "SSF SETs MUST use explicit
 *   typing, as described in Section 4.1.1." and "The "exp" claim MUST NOT be
 *   present, as described in Section 4.1.7." A JWT that breaks one of them is
 *   not a SET of the profile. Nor is one without the claims RFC 8417 has in
 *   every SET: jti, events and iat (requiredClaimViolation).
 * - The issuer is the Transmitter's. OpenID SSF 1.0 Section 4.1.6: "Receivers
 *   MUST validate that this claim matches the "iss" in the Stream
 *   Configuration data, as well as the Issuer from which the Receiver
 *   requested the Transmitter Configuration data." Each comparison is of the
 *   two strings, with no normalization.
 * - "The SET is authentic (i.e., it was issued by the issuer specified within
 *   the SET, and if signed, was signed by a key belonging to the issuer)." The
 *   signature is verified with the key of the Transmitter's JWK Set that the
 *   kid of the SET names. An unsigned SET is not accepted.
 * - "The SET Recipient is identified as an intended audience of the SET." The
 *   aud of the SET holds this Receiver's identifier.
 * - The time allows it. A SET is a JWT, and RFC 7519 Section 4.1.5 has, of a
 *   JWT that carries nbf: "The processing of the "nbf" claim requires that the
 *   current date/time MUST be after or equal to the not-before date/time
 *   listed in the "nbf" claim."
 *
 * A SET that fails is not returned, and the rejection carries the registered
 * error code the failure is reported with (RFC 8935 Section 2.4).
 */
export async function validateSET(set: string, context: SETContext): Promise<Record<string, unknown>> {
  const { header, claims } = parseSET(set)

  if (!isSETType(header.typ)) {
    throw new SETRejected(
      `SET rejected: its typ is ${JSON.stringify(header.typ)}, and a SET is explicitly typed secevent+jwt`,
      'invalid_request',
      'OpenID SSF 1.0 Section 4.1.1'
    )
  }
  if ('sub' in claims) {
    throw new SETRejected('SET rejected: it holds a sub claim, which a SET MUST NOT hold', 'invalid_request', 'OpenID SSF 1.0 Section 4.1.2')
  }
  if ('exp' in claims) {
    throw new SETRejected('SET rejected: it holds an exp claim, which a SET MUST NOT hold', 'invalid_request', 'OpenID SSF 1.0 Section 4.1.7')
  }
  const missing = requiredClaimViolation(claims)
  if (missing) {
    throw new SETRejected(`SET rejected: ${missing.violation}`, 'invalid_request', missing.reference)
  }

  if (claims.iss !== context.configuration.issuer) {
    throw new SETRejected(
      `SET rejected: its iss is ${JSON.stringify(claims.iss)}, ` +
      `which is not the issuer ${JSON.stringify(context.configuration.issuer)} of the Transmitter Configuration Metadata`,
      'invalid_issuer',
      'OpenID SSF 1.0 Section 7.2.4'
    )
  }
  if (claims.iss !== context.stream.iss) {
    throw new SETRejected(
      `SET rejected: its iss is ${JSON.stringify(claims.iss)}, ` +
      `which is not the iss ${JSON.stringify(context.stream.iss)} of the configuration of the stream it arrived on`,
      'invalid_issuer',
      'OpenID SSF 1.0 Section 4.1.6'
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

  const audience: unknown[] = typeof claims.aud === 'string' ? [claims.aud] : Array.isArray(claims.aud) ? claims.aud : []
  if (!audience.includes(context.receiver)) {
    throw new SETRejected(
      `SET rejected: its aud is ${JSON.stringify(claims.aud)}, ` +
      `which does not hold this Receiver's identifier ${JSON.stringify(context.receiver)}`,
      'invalid_audience',
      'RFC 8935 Section 2'
    )
  }

  if ('nbf' in claims && !(typeof claims.nbf === 'number' && Number.isFinite(claims.nbf) && Date.now() / 1000 >= claims.nbf)) {
    throw new SETRejected(
      `SET rejected: its nbf is ${JSON.stringify(claims.nbf)}, and the time now is not at or after it`,
      'invalid_request',
      'RFC 7519 Section 4.1.5'
    )
  }

  return claims
}

/** What a SET Recipient reports in setErrs for a SET that failed validation (RFC 8936 Section 2.2). */
export interface SETErrorReport {
  err: SETErrorCode
  description: string
}

/** The JSON object of a poll request the lab sends (RFC 8936 Section 2.2). */
export interface PollRequest {
  ack?: string[]
  setErrs?: Record<string, SETErrorReport>
  maxEvents: number
  returnImmediately: true
}

/**
 * The request that asks for the SETs the Transmitter holds for the stream.
 * The lab polls when its user runs the step and shows the answer then, so it
 * asks for short polling. RFC 8936 Section 2.2, returnImmediately: "An
 * OPTIONAL JSON boolean value that indicates the SET Transmitter SHOULD return
 * an immediate response even if no results are available (short polling)."
 */
export function pollRequest(): PollRequest {
  return { maxEvents: 10, returnImmediately: true }
}

/**
 * The acknowledge-only request for the SETs of a poll response: ack names
 * those that passed validation, setErrs those that failed. The lab reads no
 * SET from the answer and goes on once it has it. RFC 8936 Section 2.4.2: "If
 * the poll needs to return immediately, then "returnImmediately" MUST also be
 * present with the value "true"."
 */
export function acknowledgementRequest(ack: string[], setErrs: Record<string, SETErrorReport> = {}): PollRequest {
  return {
    ...(ack.length > 0 ? { ack } : {}),
    ...(Object.keys(setErrs).length > 0 ? { setErrs } : {}),
    maxEvents: 0,
    returnImmediately: true,
  }
}
