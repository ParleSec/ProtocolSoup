/** Puts one token's verification together: which keys to try, and what they show. */

import { isJsonObject, type InspectedToken, type JsonObject, type JwsToken } from './decode'
import { issuerUrl, type IssuerKeys } from './issuer-keys'
import { publicJwk, readCertificateChain, readSecret, type VerificationKey } from './keys'
import { KEY_IN_HEADER, checkAlgorithmForIssuer, checkSdJwt, identifyProfile, type Finding, type Profile } from './profiles'
import { checkConfirmation, innerJws, relateToken, type RelatedToken, type Relation } from './relations'
import { processSdJwt, type ProcessedSdJwt } from './sd-jwt'
import { findPublishedSecret, verifyToken, type Verification } from './verify'

/** Keys that came from one place. */
export interface KeySource {
  /** Completes "with a key from ...". */
  origin: string
  keys: VerificationKey[]
  /** What a signature that verifies with these keys does not show. */
  caveat?: string
  /** Whoever made the token could have chosen this key, so a good signature says nothing about who that was. */
  forgeable?: boolean
  /** The keys were read from the metadata of the issuer the token names. */
  ofIssuer?: boolean
  /** The keys may belong to something else, so only a signature that verifies counts. */
  tentative?: boolean
}

export interface SignatureResult extends Verification {
  source?: KeySource
}

export interface Analysis {
  signature?: SignatureResult
  sdJwt?: ProcessedSdJwt
  /** Findings that do not change as time passes. */
  findings: Finding[]
  relations: Relation[]
}

export interface AvailableKeys {
  /** A key the person gave for this token. Nothing else is tried when there is one. */
  supplied?: KeySource
  issuer?: IssuerKeys
  /** Public keys that appeared in the messages of the current run. */
  run?: JsonObject[]
}

const asKeys = (jwks: JsonObject[]): VerificationKey[] => jwks.map((jwk) => ({ kind: 'jwk', jwk: publicJwk(jwk) }))

/** The places to look for the key, the most trustworthy first. */
function keySources(token: JwsToken, profile: Profile, available: AvailableKeys): KeySource[] {
  if (available.supplied) return [available.supplied]
  const header = token.header.value ?? {}
  const sources: KeySource[] = []
  if (isJsonObject(header.jwk) && KEY_IN_HEADER.includes(profile.id)) {
    sources.push({
      origin: 'jwk header',
      keys: asKeys([header.jwk]),
      caveat: 'Proves possession only. Check against the bound token.',
    })
  }
  if (available.issuer?.source) sources.push({ origin: available.issuer.source, keys: asKeys(available.issuer.keys), ofIssuer: true })
  if (available.run && available.run.length > 0) sources.push({ origin: 'this flow', keys: asKeys(available.run), tentative: true })
  if (header.x5c !== undefined) {
    try {
      const [leaf] = readCertificateChain(header.x5c)
      sources.push({
        origin: 'x5c header',
        keys: [{ kind: 'spki', publicKey: leaf.publicKey, certificate: leaf }],
        caveat: 'Certificate chain and revocation not checked',
        forgeable: true,
      })
    } catch {
      // An unreadable x5c gives no key.
    }
  }
  if (isJsonObject(header.jwk) && !KEY_IN_HEADER.includes(profile.id)) {
    sources.push({
      origin: 'jwk header',
      keys: asKeys([header.jwk]),
      caveat: 'Key comes from the token itself',
      forgeable: true,
    })
  }
  return sources
}

async function verifyWithSources(token: JwsToken, sources: KeySource[]): Promise<SignatureResult> {
  let best: SignatureResult | undefined
  for (const source of sources) {
    const result = { ...await verifyToken(token, source.keys), source }
    if (result.status === 'verified') return result
    if (source.tentative) continue
    if (!best || (result.status === 'failed' && best.status !== 'failed')) best = result
  }
  return best ?? verifyToken(token, [])
}

export function profileOf(token: InspectedToken, name?: string): Profile | undefined {
  return token.format === 'jws' || token.format === 'sd-jwt' ? identifyProfile(token, name) : undefined
}

export async function analyzeToken(subject: RelatedToken, all: RelatedToken[], available: AvailableKeys): Promise<Analysis> {
  const { token, profile } = subject
  const jws = innerJws(token)
  if (!jws || !profile) return { findings: [], relations: [] }

  if (!globalThis.crypto?.subtle) {
    return { signature: await verifyToken(jws, []), findings: [], relations: [] }
  }
  const [checked, publishedSecret, confirmation, relations] = await Promise.all([
    verifyWithSources(jws, keySources(jws, profile, available)),
    findPublishedSecret(jws),
    checkConfirmation(jws),
    relateToken(subject, all),
  ])
  const findings: Finding[] = [...confirmation, ...checkAlgorithmForIssuer(jws.header.value?.alg, available.issuer?.keys ?? [])]
  let signature = checked
  if (publishedSecret !== null) {
    if (checked.status === 'no-key') {
      const source: KeySource = {
        origin: 'known example secret',
        keys: [readSecret(publishedSecret, 'text')],
        caveat: 'Anyone can sign with it',
        forgeable: true,
      }
      signature = { ...await verifyToken(jws, source.keys), source }
    }
    findings.push({
      status: 'fail',
      title: `Signed with a known example secret: ${JSON.stringify(publishedSecret)}`,
      detail: 'Replace the secret. Anyone can forge tokens with it.',
      quote: 'hmacPassword',
      target: { part: 'header', name: 'alg' },
    })
  }
  if (token.format !== 'sd-jwt') return { signature, findings, relations }

  const sdJwt = await processSdJwt(token)
  const cnf = jws.payload.value?.cnf
  const holder = token.keyBinding && isJsonObject(cnf) && isJsonObject(cnf.jwk)
    ? await verifyToken(token.keyBinding, asKeys([cnf.jwk]))
    : undefined
  return { signature, sdJwt, findings: [...findings, ...await checkSdJwt(token, sdJwt, holder)], relations }
}

/**
 * True when the issuer is this deployment, whose published keys the inspector
 * reads without asking. A request to anyone else's issuer waits for a click.
 */
export function isOwnIssuer(iss: unknown, ownOrigins: string[]): boolean {
  const url = issuerUrl(iss)
  return url !== null && ownOrigins.includes(url.origin)
}
