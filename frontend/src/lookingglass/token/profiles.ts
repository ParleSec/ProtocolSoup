/**
 * Works out what kind of token a JWS is, and checks it against the rules of
 * that kind. A finding states what this token has or lacks; the specification
 * text behind it is quoted from quotes.ts.
 */

import { PERSONAL_CLAIMS, formatDuration, formatInstant, formatRelative } from './claims'
import { isJsonObject, type JsonObject, type JsonSegment, type JweToken, type JwsToken, type SdJwtToken } from './decode'
import { findDuplicateNames, findInexactNumbers } from './json'
import { privateMembers, readCertificateChain } from './keys'
import type { QuoteId } from './quotes'
import { hashAscii, type ProcessedSdJwt } from './sd-jwt'
import { SIGNATURE_ALGORITHMS, isSymmetric, keyMismatch, signatureLengthProblem, type Verification } from './verify'

export type FindingStatus = 'fail' | 'warning' | 'info' | 'pass'

export interface FindingTarget {
  part: 'header' | 'payload'
  name: string
}

export interface Finding {
  status: FindingStatus
  title: string
  detail?: string
  quote?: QuoteId
  /** The Header Parameter or Claim the finding is about. */
  target?: FindingTarget
}

export type ProfileId =
  | 'access-token' | 'untyped-access-token' | 'id-token' | 'dpop-proof' | 'client-assertion' | 'request-object'
  | 'security-event' | 'logout-token' | 'sd-jwt' | 'sd-jwt-vc' | 'jwt-vc' | 'key-binding' | 'key-proof' | 'jwt-svid'
  | 'refresh-token' | 'jwt'

export interface Profile {
  id: ProfileId
  name: string
  /** What the identification rests on. */
  basis: string
}

/** What the receiver of the token would compare it with. An empty value is not checked. */
export interface Expectations {
  issuer?: string
  audience?: string
  nonce?: string
  htm?: string
  htu?: string
}

/** A signature check, and whether its key is known to be the issuer's. */
type CheckedSignature = Verification & { source?: { origin: string; ofIssuer?: boolean } }

export interface CheckContext {
  now: number
  expectations: Expectations
  verification?: CheckedSignature
}

const PROFILE_NAMES: Record<ProfileId, string> = {
  'access-token': 'OAuth 2.0 access token',
  'untyped-access-token': 'JWT access token',
  'id-token': 'OpenID Connect ID Token',
  'dpop-proof': 'DPoP proof',
  'client-assertion': 'JWT client assertion',
  'refresh-token': 'Refresh token',
  'request-object': 'Request Object',
  'security-event': 'Security Event Token',
  'logout-token': 'OpenID Connect Logout Token',
  'sd-jwt': 'SD-JWT',
  'sd-jwt-vc': 'SD-JWT VC',
  'jwt-vc': 'JWT verifiable credential',
  'key-binding': 'Key Binding JWT',
  'key-proof': 'OID4VCI key proof',
  'jwt-svid': 'SPIFFE JWT-SVID',
  jwt: 'JSON Web Token',
}

const PROFILE_BY_TYP: Record<string, ProfileId> = {
  'at+jwt': 'access-token',
  'dpop+jwt': 'dpop-proof',
  'secevent+jwt': 'security-event',
  'logout+jwt': 'logout-token',
  'dc+sd-jwt': 'sd-jwt-vc',
  'vc+sd-jwt': 'sd-jwt-vc',
  'vc+jwt': 'jwt-vc',
  'kb+jwt': 'key-binding',
  'openid4vci-proof+jwt': 'key-proof',
  'oauth-authz-req+jwt': 'request-object',
}

/** Names a token has in a protocol message, and what the message makes it. */
const PROFILE_BY_NAME: Record<string, ProfileId> = {
  id_token: 'id-token',
  id_token_hint: 'id-token',
  access_token: 'untyped-access-token',
  refresh_token: 'refresh-token',
  client_assertion: 'client-assertion',
  logout_token: 'logout-token',
  request: 'request-object',
}

const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'

/** A media type in typ, compared as RFC 7515 Section 4.1.9 says: without regard to case, with application/ implied. */
export function normalizeTyp(typ: unknown): string | undefined {
  return typeof typ === 'string' ? typ.toLowerCase().replace(/^application\//, '') : undefined
}

export function identifyProfile(token: JwsToken | SdJwtToken, name?: string): Profile {
  const jws = token.format === 'sd-jwt' ? token.jwt : token
  const header = jws.header.value ?? {}
  const claims = jws.payload.value ?? {}
  const profile = (id: ProfileId, basis: string): Profile => ({ id, name: PROFILE_NAMES[id], basis })
  const has = (...names: string[]): string[] => names.filter((claim) => claims[claim] !== undefined)

  const typ = normalizeTyp(header.typ)
  if (typ && Object.hasOwn(PROFILE_BY_TYP, typ)) return profile(PROFILE_BY_TYP[typ], `typ is ${JSON.stringify(header.typ)}`)
  if (name && Object.hasOwn(PROFILE_BY_NAME, name)) return profile(PROFILE_BY_NAME[name], `Received as ${name}`)
  if (typeof claims.sub === 'string' && claims.sub.startsWith('spiffe://')) return profile('jwt-svid', 'sub is a SPIFFE ID')
  if (isJsonObject(claims.events)) {
    return LOGOUT_EVENT in claims.events
      ? profile('logout-token', 'Has the back-channel logout event')
      : profile('security-event', 'Has an events claim')
  }
  if (isJsonObject(claims.vc)) return profile('jwt-vc', 'Has a vc claim')
  if (claims.vct !== undefined) return profile('sd-jwt-vc', 'Has a vct claim')
  if (token.format === 'sd-jwt') return profile('sd-jwt', 'No vct claim')
  if (claims.htm !== undefined && claims.htu !== undefined) return profile('dpop-proof', 'Has htm and htu claims')
  if (claims.response_type !== undefined && claims.client_id !== undefined) {
    return profile('request-object', 'Has authorization request parameters')
  }
  if (typeof claims.iss === 'string' && claims.iss === claims.sub && claims.aud !== undefined && claims.scope === undefined) {
    return profile('client-assertion', 'iss and sub are the same')
  }
  const accessSigns = has('scope', 'scp', 'client_id')
  if (accessSigns.length > 0) return profile('untyped-access-token', `Has ${accessSigns.join(', ')}`)
  const idSigns = has('nonce', 'at_hash', 'c_hash', 'auth_time', 'acr', 'amr', 'azp')
  if (idSigns.length > 0 && claims.iss !== undefined && claims.aud !== undefined) {
    return profile('id-token', `Has ${idSigns.join(', ')}`)
  }
  return profile('jwt', 'No specific type found')
}

const show = (value: unknown): string => (value === undefined ? 'missing' : JSON.stringify(value))

function audiences(aud: unknown): unknown[] {
  return Array.isArray(aud) ? aud : aud === undefined ? [] : [aud]
}

function required(part: 'header' | 'payload', values: JsonObject, name: string, quote: QuoteId): Finding {
  const present = values[name] !== undefined && values[name] !== null
  return {
    status: present ? 'pass' : 'fail',
    title: present ? `${name} is present` : `${name} is missing`,
    quote,
    target: { part, name },
  }
}

// ---------------------------------------------------------------------------
// Rules for every JWT
// ---------------------------------------------------------------------------

const TIME_CLAIMS = ['exp', 'nbf', 'iat', 'auth_time', 'toe', 'updated_at']
/** 5138 in seconds, 1973 in milliseconds. */
const MILLISECONDS_FROM = 100_000_000_000

function checkSegments(parts: Array<{ name: string; segment: { problems: JsonSegment['problems'] }; quote: QuoteId }>): Finding[] {
  return parts.flatMap(({ name, segment, quote }) =>
    segment.problems.map((problem): Finding => ({
      status: 'fail',
      title: `Malformed ${name}`,
      detail: `${problem.message}${problem.offset === undefined ? '' : ` (character ${problem.offset + 1})`}`,
      quote: /JSON|UTF-8/.test(problem.message) ? quote : 'base64url',
    })))
}

function checkDuplicates(segment: JsonSegment, part: 'header' | 'payload'): Finding[] {
  if (!segment.node) return []
  return findDuplicateNames(segment.node).map(({ path, name, values }) => ({
    status: 'fail',
    title: `${path ? `${path}.${name}` : name} appears ${values.length} times`,
    detail: `Values: ${values.map(show).join(' and ')}. Parsers disagree on which one wins.`,
    // RFC 7515 and RFC 7519 speak of the top-level names.
    quote: path ? undefined : part === 'header' ? 'uniqueHeader' : 'uniqueClaims',
    target: { part, name: path ? path.split(/[.[]/)[0] : name },
  }))
}

function checkNumbers({ node, text }: JsonSegment): Finding[] {
  if (!node || text === null) return []
  return findInexactNumbers(node, text).map(({ path, written, read }) => ({
    status: 'warning',
    title: `${path} loses precision in some parsers`,
    detail: `${written} is read as ${read} in JavaScript. Use a string instead.`,
    target: { part: 'payload', name: path.split(/[.[]/)[0] },
  }))
}

/** The extensions that crit requires a recipient to support. */
function checkCritical(header: JsonObject, quotes: { names: QuoteId; understood: QuoteId }): Finding[] {
  if (header.crit === undefined) return []
  const target: FindingTarget = { part: 'header', name: 'crit' }
  const names = Array.isArray(header.crit) ? header.crit.map(String) : []
  const absent = names.filter((name) => header[name] === undefined)
  if (names.length === 0 || absent.length > 0) {
    return [{
      status: 'fail',
      title: 'Invalid crit',
      detail: names.length === 0 ? `Value: ${show(header.crit)}` : `${absent.join(', ')} missing from the header`,
      quote: quotes.names,
      target,
    }]
  }
  return [{ status: 'warning', title: `crit requires support for ${names.join(', ')}`, quote: quotes.understood, target }]
}

function checkHeader(token: JwsToken, profile: ProfileId): Finding[] {
  const header = token.header.value
  if (!header) return []
  const findings: Finding[] = []
  const target = (name: string): FindingTarget => ({ part: 'header', name })

  if (typeof header.alg !== 'string') {
    findings.push({ status: 'fail', title: 'alg is missing', quote: 'algPresent', target: target('alg') })
  } else if (header.alg === 'none') {
    findings.push({
      status: 'fail',
      title: 'Not signed',
      detail: 'alg is "none", anyone can forge it',
      quote: 'noneConsumed',
      target: target('alg'),
    })
    if (token.signature.encoded !== '') {
      findings.push({ status: 'fail', title: 'Has a signature but alg is "none"', quote: 'noneSignature', target: target('alg') })
    }
  } else if (token.signature.encoded === '') {
    findings.push({
      status: 'fail',
      title: 'Signature is empty',
      detail: `alg is ${show(header.alg)}`,
      target: target('alg'),
    })
  } else {
    const problem = signatureLengthProblem(token)
    if (problem) findings.push({ status: 'fail', title: `Signature wasn't made with ${header.alg}`, detail: problem, quote: 'algMatchesOperation', target: target('alg') })
  }

  findings.push(...checkCritical(header, { names: 'critNames', understood: 'critUnderstood' }))
  if (header.b64 === false) {
    findings.push({ status: 'fail', title: 'b64 is false', detail: 'Payload is signed without base64url encoding', quote: 'unencodedPayload', target: target('b64') })
  }
  for (const name of ['jku', 'x5u']) {
    if (header[name] !== undefined) {
      findings.push({
        status: 'warning',
        title: `${name} sets the key URL`,
        detail: `${show(header[name])}. Only accept URLs already trusted for this issuer.`,
        quote: 'keyUrl',
        target: target(name),
      })
    }
  }
  if (header.x5c !== undefined) {
    try {
      readCertificateChain(header.x5c)
    } catch (error) {
      findings.push({
        status: 'fail',
        title: 'Invalid x5c',
        detail: error instanceof Error ? error.message : String(error),
        target: target('x5c'),
      })
    }
  }
  if (isJsonObject(header.jwk)) {
    const leaked = privateMembers(header.jwk)
    if (leaked.length > 0) {
      findings.push({
        status: 'fail',
        title: 'Private key exposed in the header',
        detail: `jwk has ${leaked.join(', ')}. Replace this key.`,
        quote: profile === 'dpop-proof' ? 'dpopPrivate' : undefined,
        target: target('jwk'),
      })
    }
  }
  return findings
}

function checkTimes(claims: JsonObject, now: number): Finding[] {
  const findings: Finding[] = []
  const times: Record<string, number> = {}
  for (const name of TIME_CLAIMS) {
    const value = claims[name]
    if (value === undefined) continue
    const target: FindingTarget = { part: 'payload', name }
    if (typeof value !== 'number') {
      findings.push({ status: 'fail', title: `${name} is not a number`, detail: `Value: ${show(value)}`, quote: ['exp', 'nbf', 'iat'].includes(name) ? 'numericDate' : undefined, target })
    } else if (value >= MILLISECONDS_FROM) {
      findings.push({
        status: 'fail',
        title: `${name} is in milliseconds`,
        detail: `Must be seconds. Likely meant ${formatInstant(Math.floor(value / 1000)) ?? 'another value'}`,
        quote: 'numericDateUnit',
        target,
      })
    } else {
      times[name] = value
    }
  }

  const { exp, nbf, iat } = times
  if (exp !== undefined) {
    const expired = now >= exp
    findings.push({
      status: expired ? 'fail' : 'pass',
      title: expired ? `Expired ${formatRelative(exp, now)}` : `Expires ${formatRelative(exp, now)}`,
      detail: expired ? 'Request a new token, or allow a few minutes of clock skew at most' : undefined,
      quote: 'exp',
      target: { part: 'payload', name: 'exp' },
    })
  }
  if (nbf !== undefined) {
    const early = now < nbf
    findings.push({
      status: early ? 'fail' : 'pass',
      title: early ? `Not valid until ${formatInstant(nbf)}, ${formatRelative(nbf, now)}` : 'nbf has passed',
      quote: 'nbf',
      target: { part: 'payload', name: 'nbf' },
    })
  }
  // Clocks a minute apart are ordinary.
  if (iat !== undefined && iat > now + 60) {
    findings.push({
      status: 'warning',
      title: `Issued ${formatRelative(iat, now)}`,
      detail: 'Check for clock skew, iat is in the future',
      target: { part: 'payload', name: 'iat' },
    })
  }
  if (exp !== undefined && iat !== undefined && exp <= iat) {
    findings.push({
      status: 'fail',
      title: 'Expires before it\'s issued',
      detail: `exp is ${formatDuration(iat - exp)} before iat`,
      target: { part: 'payload', name: 'exp' },
    })
  }
  return findings
}

function checkVerification(token: JwsToken, claims: JsonObject, verification: CheckedSignature | undefined): Finding[] {
  if (!verification) return []
  const alg = token.header.value?.alg
  const findings: Finding[] = []
  if (verification.keyBits !== undefined && verification.key?.kind !== 'secret' && verification.keyBits < 2048) {
    findings.push({ status: 'fail', title: `RSA key is only ${verification.keyBits} bits`, quote: 'rsaKeySize', target: { part: 'header', name: 'alg' } })
  }
  if (verification.key?.kind === 'secret' && typeof alg === 'string' && verification.keyBits !== undefined) {
    const needed = Number(alg.slice(2))
    if (verification.keyBits < needed) {
      findings.push({
        status: 'fail',
        title: `Secret is ${verification.keyBits} bits, ${alg} needs ${needed}`,
        detail: 'Use a longer secret. Short ones can be brute forced offline.',
        quote: 'hmacKeySize',
        target: { part: 'header', name: 'alg' },
      })
    }
  }
  if (verification.status === 'verified' && claims.iss !== undefined) {
    const { source } = verification
    findings.push({
      status: source?.ofIssuer ? 'pass' : 'info',
      title: source?.ofIssuer ? 'Key belongs to the issuer' : 'Check the key belongs to the issuer',
      detail: source?.ofIssuer ? `Fetched from ${source.origin}` : `iss is ${show(claims.iss)}`,
      quote: 'issuerKeys',
      target: { part: 'payload', name: 'iss' },
    })
  }
  return findings
}

export function checkExpectations(claims: JsonObject, expected: Expectations, profile: ProfileId): Finding[] {
  const findings: Finding[] = []
  const compare = (name: string, matches: boolean, wanted: string, quote?: QuoteId): void => {
    findings.push({
      status: matches ? 'pass' : 'fail',
      title: matches ? `${name} matches` : `${name} doesn't match`,
      detail: matches ? undefined : `Got ${claims[name] === undefined ? 'nothing' : show(claims[name])}, expected ${show(wanted)}`,
      quote,
      target: { part: 'payload', name },
    })
  }
  if (expected.issuer) {
    compare('iss', claims.iss === expected.issuer, expected.issuer, profile === 'id-token' ? 'idIssMatches' : undefined)
  }
  if (expected.audience) compare('aud', audiences(claims.aud).includes(expected.audience), expected.audience, 'audienceChecked')
  if (expected.nonce) compare('nonce', claims.nonce === expected.nonce, expected.nonce, profile === 'id-token' ? 'idNonce' : undefined)
  if (expected.htm) compare('htm', claims.htm === expected.htm, expected.htm, 'dpopHtm')
  if (expected.htu) compare('htu', sameTarget(claims.htu, expected.htu), expected.htu, 'dpopHtu')
  return findings
}

/** RFC 9449 Section 4.3: htu is compared without query and fragment, after normalization. */
function sameTarget(htu: unknown, expected: string): boolean {
  const normalize = (value: string): string => {
    const url = new URL(value)
    url.search = ''
    url.hash = ''
    return url.toString()
  }
  try {
    return typeof htu === 'string' && normalize(htu) === normalize(expected)
  } catch {
    return false
  }
}

// ---------------------------------------------------------------------------
// Rules for each kind
// ---------------------------------------------------------------------------

/** How long after iat a one-time proof is still credible to an ordinary server. */
const PROOF_WINDOW_SECONDS = 300

function checkFreshness(claims: JsonObject, now: number, kind: string, quote: QuoteId): Finding[] {
  if (typeof claims.iat !== 'number' || claims.iat >= MILLISECONDS_FROM) return []
  const old = now - claims.iat > PROOF_WINDOW_SECONDS
  return [{
    status: old ? 'warning' : 'pass',
    title: `Created ${formatRelative(claims.iat, now)}`,
    detail: old ? `A ${kind} is only accepted for a short time` : undefined,
    quote,
    target: { part: 'payload', name: 'iat' },
  }]
}

function checkAlgorithm(header: JsonObject, quote: QuoteId, allowed: (alg: string) => boolean): Finding[] {
  if (typeof header.alg !== 'string') return []
  const good = allowed(header.alg)
  return [{
    status: good ? 'pass' : 'fail',
    title: good ? `alg ${header.alg} is allowed` : `alg ${show(header.alg)} is not allowed`,
    quote,
    target: { part: 'header', name: 'alg' },
  }]
}

const signed = (alg: string): boolean => alg !== 'none'
const asymmetric = (alg: string): boolean => alg !== 'none' && !isSymmetric(alg)

function typIs(header: JsonObject, expected: string, quote: QuoteId): Finding {
  const good = normalizeTyp(header.typ) === expected
  return {
    status: good ? 'pass' : 'fail',
    title: good ? `typ is ${expected}` : `typ is ${show(header.typ)}, expected ${expected}`,
    quote,
    target: { part: 'header', name: 'typ' },
  }
}

type Rules = (header: JsonObject, claims: JsonObject, now: number) => Finding[]

const RULES: Partial<Record<ProfileId, Rules>> = {
  'access-token': (header, claims) => [
    typIs(header, 'at+jwt', 'atTyp'),
    ...checkAlgorithm(header, 'atNone', signed),
    ...(isSymmetric(header.alg)
      ? [{
          status: 'warning',
          title: `${String(header.alg)} lets resource servers issue tokens too`,
          detail: 'The same secret signs and verifies',
          quote: 'atAsymmetric',
          target: { part: 'header', name: 'alg' },
        } satisfies Finding]
      : []),
    required('payload', claims, 'iss', 'atIss'),
    required('payload', claims, 'exp', 'atExp'),
    required('payload', claims, 'aud', 'atAud'),
    required('payload', claims, 'sub', 'atSub'),
    required('payload', claims, 'client_id', 'atClientId'),
    required('payload', claims, 'iat', 'atIat'),
    required('payload', claims, 'jti', 'atJti'),
  ],

  'untyped-access-token': (header) => [{
    status: 'warning',
    title: 'typ isn\'t at+jwt',
    detail: `typ is ${show(header.typ)}. Resource servers following RFC 9068 will reject it.`,
    quote: 'atTypRejected',
    target: { part: 'header', name: 'typ' },
  }],

  'id-token': (header, claims) => {
    const keyHeaders = ['x5u', 'x5c', 'jku', 'jwk'].filter((name) => header[name] !== undefined)
    const findings: Finding[] = [
      required('payload', claims, 'iss', 'idIss'),
      required('payload', claims, 'sub', 'idSub'),
      required('payload', claims, 'aud', 'idAud'),
      required('payload', claims, 'exp', 'idExp'),
      required('payload', claims, 'iat', 'idIat'),
      ...checkAlgorithm(header, 'idNone', signed),
      ...(isSymmetric(header.alg)
        ? [{
            status: 'warning',
            title: `${String(header.alg)} signs with the client secret`,
            detail: 'Only accept it from a confidential client. Public clients must reject it.',
            quote: 'idSymmetric',
            target: { part: 'header', name: 'alg' },
          } satisfies Finding]
        : []),
    ]
    if (keyHeaders.length > 0) {
      findings.push({ status: 'warning', title: `Header has ${keyHeaders.join(', ')}`, quote: 'idKeyHeaders', target: { part: 'header', name: keyHeaders[0] } })
    }
    if (typeof claims.sub === 'string' && claims.sub.length > 255) {
      findings.push({ status: 'fail', title: `sub is ${claims.sub.length} characters, max is 255`, quote: 'idSubLength', target: { part: 'payload', name: 'sub' } })
    }
    return findings
  },

  'dpop-proof': (header, claims, now) => {
    const findings: Finding[] = [
      typIs(header, 'dpop+jwt', 'dpopTyp'),
      ...checkAlgorithm(header, 'dpopAlg', asymmetric),
      required('header', header, 'jwk', 'dpopSignature'),
      ...['jti', 'htm', 'htu', 'iat'].map((name) => required('payload', claims, name, 'dpopClaims')),
    ]
    if (typeof claims.htu === 'string' && /[?#]/.test(claims.htu)) {
      findings.push({ status: 'fail', title: 'htu has a query or fragment', quote: 'dpopHtuParts', target: { part: 'payload', name: 'htu' } })
    }
    return [...findings, ...checkFreshness(claims, now, 'DPoP proof', 'dpopWindow')]
  },

  'client-assertion': (header, claims) => [
    ...checkAlgorithm(header, 'assertionSigned', signed),
    required('payload', claims, 'iss', 'assertionIss'),
    required('payload', claims, 'sub', 'assertionSub'),
    required('payload', claims, 'aud', 'assertionAud'),
    required('payload', claims, 'exp', 'assertionExp'),
  ],

  'request-object': (_, claims) => ['request', 'request_uri']
    .filter((name) => claims[name] !== undefined)
    .map((name) => ({ status: 'fail', title: `Contains ${name}`, quote: 'requestNoNesting', target: { part: 'payload', name } })),

  'security-event': (_, claims) => {
    const events = isJsonObject(claims.events) ? Object.keys(claims.events) : []
    const notUris = events.filter((name) => !/^[a-z][a-z0-9+.-]*:/i.test(name))
    const target: FindingTarget = { part: 'payload', name: 'events' }
    return [
      ...['iss', 'iat', 'jti'].map((name) => required('payload', claims, name, 'setRequired')),
      { status: events.length > 0 ? 'pass' : 'fail', title: events.length > 0 ? `${events.length} event${events.length === 1 ? '' : 's'}` : 'events is empty or missing', quote: 'setEvents', target },
      ...notUris.map((name): Finding => ({ status: 'fail', title: `Event ${show(name)} is not a URI`, quote: 'setEventUri', target })),
      ...(claims.exp !== undefined
        ? [{ status: 'warning', title: 'Has an exp claim', detail: 'Not allowed in SSF, not recommended in RFC 8417', quote: 'setNoExp', target: { part: 'payload', name: 'exp' } } satisfies Finding]
        : []),
      ...(claims.sub_id === undefined
        ? [{ status: 'info', title: 'No sub_id claim', detail: 'Required in SSF, not in RFC 8417', quote: 'setSubId' } satisfies Finding]
        : []),
    ]
  },

  'logout-token': (header, claims) => {
    const subject = claims.sub !== undefined || claims.sid !== undefined
    const event = isJsonObject(claims.events) && LOGOUT_EVENT in claims.events
    return [
      ...checkAlgorithm(header, 'logoutNone', signed),
      required('payload', claims, 'iss', 'logoutIss'),
      required('payload', claims, 'aud', 'logoutAud'),
      required('payload', claims, 'iat', 'logoutIat'),
      required('payload', claims, 'exp', 'logoutExp'),
      required('payload', claims, 'jti', 'logoutJti'),
      { status: subject ? 'pass' : 'fail', title: subject ? 'sub or sid is present' : 'sub and sid are missing', quote: 'logoutSubject' },
      { status: event ? 'pass' : 'fail', title: event ? 'Logout event is present' : 'Logout event is missing', quote: 'logoutEvents', target: { part: 'payload', name: 'events' } },
      { status: claims.nonce === undefined ? 'pass' : 'fail', title: claims.nonce === undefined ? 'No nonce' : 'nonce is not allowed', quote: 'logoutNonce' },
    ]
  },

  'sd-jwt': (header) => checkAlgorithm(header, 'sdNone', signed),
  'sd-jwt-vc': (header) => checkAlgorithm(header, 'sdNone', signed),

  'key-binding': (header, claims, now) => [
    typIs(header, 'kb+jwt', 'kbTyp'),
    ...checkAlgorithm(header, 'kbNone', signed),
    required('payload', claims, 'iat', 'kbIat'),
    { status: typeof claims.aud === 'string' ? 'pass' : 'fail', title: typeof claims.aud === 'string' ? 'aud is a single string' : `aud is ${show(claims.aud)}, expected a single string`, quote: 'kbAud', target: { part: 'payload', name: 'aud' } },
    { status: typeof claims.nonce === 'string' ? 'pass' : 'fail', title: typeof claims.nonce === 'string' ? 'nonce is a string' : `nonce is ${show(claims.nonce)}, expected a string`, quote: 'kbNonce', target: { part: 'payload', name: 'nonce' } },
    ...checkFreshness(claims, now, 'Key Binding JWT', 'kbIat'),
  ],

  'key-proof': (header) => [
    typIs(header, 'openid4vci-proof+jwt', 'proofTyp'),
    ...checkAlgorithm(header, 'proofAlg', asymmetric),
  ],

  'jwt-svid': (header, claims) => {
    const extra = Object.keys(header).filter((name) => !['alg', 'kid', 'typ'].includes(name))
    const isSpiffeId = typeof claims.sub === 'string' && /^spiffe:\/\/[a-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(claims.sub)
    const findings: Finding[] = [
      ...checkAlgorithm(header, 'svidAlg', (alg) => /^(?:RS|ES|PS)(?:256|384|512)$|^ML-DSA-(?:44|65|87)$/.test(alg)),
      { status: isSpiffeId ? 'pass' : 'fail', title: isSpiffeId ? 'sub is a SPIFFE ID' : `sub is ${show(claims.sub)}, not a SPIFFE ID`, quote: 'svidSub', target: { part: 'payload', name: 'sub' } },
      required('payload', claims, 'aud', 'svidAud'),
      required('payload', claims, 'exp', 'svidExp'),
    ]
    if (header.typ !== undefined && header.typ !== 'JWT' && header.typ !== 'JOSE') {
      findings.push({ status: 'fail', title: `typ is ${show(header.typ)}`, quote: 'svidTyp', target: { part: 'header', name: 'typ' } })
    }
    if (extra.length > 0) {
      findings.push({ status: 'fail', title: `Header has ${extra.join(', ')}`, quote: 'svidHeaders', target: { part: 'header', name: extra[0] } })
    }
    return findings
  },
}

/** What the rules of a kind say about signing it with this alg, when they object. */
export function checkAlgorithmForProfile(alg: unknown, profile: ProfileId): Finding[] {
  if (alg === undefined) return []
  return (RULES[profile]?.({ alg } as JsonObject, {}, 0) ?? [])
    .filter(({ status, target }) => status !== 'pass' && target?.part === 'header' && target.name === 'alg')
}

/** Compares alg with the keys the issuer publishes: a token none of them can verify was not signed by the issuer. */
export function checkAlgorithmForIssuer(alg: unknown, issuerKeys: JsonObject[]): Finding[] {
  const algorithm = typeof alg === 'string' ? SIGNATURE_ALGORITHMS.get(alg) : undefined
  const signing = issuerKeys.filter(({ use }) => use !== 'enc')
  if (typeof alg !== 'string' || !algorithm || signing.length === 0) return []
  if (signing.some((jwk) => keyMismatch(alg, algorithm, { kind: 'jwk', jwk }) === null)) return []
  const published = [...new Set(signing.map((jwk) => String(jwk.alg ?? jwk.crv ?? jwk.kty)))].join(', ')
  return [{
    status: isSymmetric(alg) ? 'warning' : 'fail',
    title: `${alg} doesn't fit the issuer's keys`,
    detail: isSymmetric(alg)
      ? `Issuer publishes ${published}. Reject this token unless your app shares a secret with the issuer.`
      : `Issuer publishes ${published}. Your app should reject this token.`,
    quote: 'keyOneAlgorithm',
    target: { part: 'header', name: 'alg' },
  }]
}

/** Kinds whose specification has no exp claim, or forbids it. */
const WITHOUT_EXP: ProfileId[] = ['dpop-proof', 'key-binding', 'key-proof', 'security-event', 'request-object']
/** Kinds in which jwk is where the specification puts the key. */
export const KEY_IN_HEADER: ProfileId[] = ['dpop-proof', 'key-proof']

/** Every finding about one JWS. The order is by severity, then as the rules are written. */
export function checkJws(token: JwsToken, profile: Profile, context: CheckContext): Finding[] {
  const header = token.header.value ?? {}
  const claims = token.payload.value ?? {}
  const findings = [
    ...checkSegments([
      { name: 'header', segment: token.header, quote: 'headerJson' },
      { name: 'payload', segment: token.payload, quote: 'claimsJson' },
      { name: 'signature', segment: token.signature, quote: 'base64url' },
    ]),
    ...checkDuplicates(token.header, 'header'),
    ...checkDuplicates(token.payload, 'payload'),
    ...checkNumbers(token.payload),
    ...checkHeader(token, profile.id),
    ...checkTimes(claims, context.now),
    ...checkVerification(token, claims, context.verification),
    ...checkExpectations(claims, context.expectations, profile.id),
    ...(token.header.value && token.payload.value ? RULES[profile.id]?.(header, claims, context.now) ?? [] : []),
  ]

  if (token.payload.value) {
    if (claims.exp === undefined && !WITHOUT_EXP.includes(profile.id) && !findings.some(({ target }) => target?.name === 'exp')) {
      findings.push({ status: 'warning', title: 'Never expires', detail: 'Add an exp claim', target: { part: 'payload', name: 'exp' } })
    }
    const personal = PERSONAL_CLAIMS.filter((name) => claims[name] !== undefined)
    if (personal.length > 0) {
      findings.push({
        status: 'info',
        title: 'Contains personal data',
        detail: `${personal.join(', ')}. Signed, not encrypted.`,
        quote: 'privacy',
        target: { part: 'payload', name: personal[0] },
      })
    }
    if (profile.id === 'jwt' && header.typ === undefined) {
      findings.push({ status: 'info', title: 'No typ header', detail: 'Set typ so it can\'t be confused with other JWTs', quote: 'explicitTyping', target: { part: 'header', name: 'typ' } })
    }
  }
  if (header.jwk !== undefined && !KEY_IN_HEADER.includes(profile.id)) {
    findings.push({
      status: 'warning',
      title: 'Key is in the token',
      detail: 'Verify with a key from the issuer. Anyone can add a jwk.',
      quote: 'issuerKeys',
      target: { part: 'header', name: 'jwk' },
    })
  }
  return sortFindings(findings)
}

const SEVERITY: Record<FindingStatus, number> = { fail: 0, warning: 1, info: 2, pass: 3 }

export function sortFindings(findings: Finding[]): Finding[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => SEVERITY[a.finding.status] - SEVERITY[b.finding.status] || a.index - b.index)
    .map(({ finding }) => finding)
}

/** Findings about a JWE from what can be seen without its key. */
export function checkJwe(token: JweToken): Finding[] {
  const header = token.header.value
  const findings = [
    ...checkSegments([
      { name: 'header', segment: token.header, quote: 'headerJson' },
      { name: 'encrypted key', segment: token.encryptedKey, quote: 'base64url' },
      { name: 'initialization vector', segment: token.iv, quote: 'base64url' },
      { name: 'ciphertext', segment: token.ciphertext, quote: 'base64url' },
      { name: 'authentication tag', segment: token.tag, quote: 'base64url' },
    ]),
    ...checkDuplicates(token.header, 'header'),
  ]
  if (!header) return sortFindings(findings)
  for (const name of ['alg', 'enc']) {
    if (typeof header[name] !== 'string') findings.push({ status: 'fail', title: `${name} is missing`, target: { part: 'header', name } })
  }
  if (header.alg === 'RSA1_5') {
    findings.push({
      status: 'warning',
      title: 'RSA1_5 is open to padding oracle attacks',
      detail: 'Not supported by browsers, so it can\'t be decrypted here',
      quote: 'rsa15',
      target: { part: 'header', name: 'alg' },
    })
  }
  findings.push(...checkCritical(header, { names: 'critEncrypted', understood: 'critEncrypted' }))
  if (header.zip !== undefined) {
    findings.push({ status: 'warning', title: 'Compressed before encryption', quote: 'zip', target: { part: 'header', name: 'zip' } })
  }
  const readable = ['iss', 'sub', 'aud'].filter((name) => header[name] !== undefined)
  if (readable.length > 0) {
    findings.push({
      status: 'info',
      title: `${readable.join(', ')} in the header`,
      detail: 'JWE headers aren\'t encrypted',
      quote: 'replicated',
      target: { part: 'header', name: readable[0] },
    })
  }
  return sortFindings(findings)
}

/** Findings about an SD-JWT as a whole: its Disclosures, and its Key Binding JWT. */
export async function checkSdJwt(token: SdJwtToken, processed: ProcessedSdJwt, keyBinding?: Verification): Promise<Finding[]> {
  const findings: Finding[] = processed.problems.map(({ message, quote }) => ({ status: 'fail', title: message, quote }))
  token.disclosures.forEach((disclosure, index) => {
    for (const problem of disclosure.problems) {
      findings.push({ status: 'fail', title: `Malformed Disclosure ${index + 1}`, detail: problem.message, quote: 'base64url' })
    }
  })
  if (token.disclosures.length > 0 && token.jwt.payload.value && !processed.payload) {
    findings.push({
      status: 'warning',
      title: `Disclosures not checked, ${show(processed.hashAlgorithm)} isn't supported`,
      target: { part: 'payload', name: '_sd_alg' },
    })
  }
  if (!token.terminated) {
    findings.push({ status: 'fail', title: 'Missing final ~', quote: 'sdTerminated' })
  }
  if (processed.payload && processed.problems.length === 0 && token.disclosures.length > 0) {
    findings.push({
      status: 'pass',
      title: `All ${token.disclosures.length} Disclosures match a signed digest`,
      quote: 'sdReferenced',
    })
  }
  if (processed.undisclosed > 0) {
    findings.push({
      status: 'info',
      title: `${processed.undisclosed} undisclosed ${processed.undisclosed === 1 ? 'digest' : 'digests'}`,
      detail: 'Hidden claims or decoys',
    })
  }
  const cnf = token.jwt.payload.value?.cnf
  if (token.keyBinding) {
    const expected = await hashAscii(processed.hashAlgorithm, token.boundText)
    const actual = token.keyBinding.payload.value?.sd_hash
    if (expected !== null) {
      findings.push({
        status: actual === expected ? 'pass' : 'fail',
        title: actual === expected ? 'sd_hash matches' : 'sd_hash doesn\'t match',
        detail: actual === expected ? undefined : `Got ${actual === undefined ? 'nothing' : show(actual)}, expected ${show(expected)}`,
        quote: 'kbHash',
      })
    }
    if (keyBinding) {
      const verified = keyBinding.status === 'verified'
      findings.push({
        status: verified ? 'pass' : keyBinding.status === 'failed' ? 'fail' : 'warning',
        title: verified ? 'Key Binding JWT verified with cnf' : 'Key Binding JWT not verified with cnf',
        detail: verified ? undefined : keyBinding.detail,
        quote: 'kbKey',
      })
    }
  } else if (isJsonObject(cnf)) {
    findings.push({
      status: 'info',
      title: 'No Key Binding JWT',
      detail: 'Fine at issuance, not enough for a presentation',
      quote: 'confirmation',
      target: { part: 'payload', name: 'cnf' },
    })
  }
  return sortFindings(findings)
}
