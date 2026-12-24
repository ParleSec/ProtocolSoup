/** Checks between tokens that belong together, and what changed from one to another. */

import { jwkThumbprint } from '../../utils/crypto'
import { isJsonObject, type InspectedToken, type JwsToken } from './decode'
import { encodeBytes, utf8 } from './encoding'
import type { Finding, Profile } from './profiles'

export interface RelatedToken {
  id: string
  label: string
  token: InspectedToken
  profile?: Profile
}

export interface Relation extends Finding {
  /** The other tokens the finding is about. */
  others: string[]
}

export function innerJws(token: InspectedToken): JwsToken | undefined {
  if (token.format === 'jws') return token
  return token.format === 'sd-jwt' ? token.jwt : undefined
}

async function sha(bits: number, text: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest(`SHA-${bits}`, utf8(text)))
}

/** The hash an ID Token's alg implies for at_hash, or null when alg does not name one. */
function hashBitsOf(alg: unknown): number | null {
  const bits = typeof alg === 'string' ? /^(?:RS|PS|ES|HS)(256|384|512)$/.exec(alg)?.[1] : undefined
  if (bits) return Number(bits)
  // Ed25519 hashes with SHA-512 (RFC 8032 Section 5.1).
  return alg === 'EdDSA' || alg === 'Ed25519' ? 512 : null
}

const isAccessToken = ({ profile, label }: RelatedToken): boolean =>
  profile?.id === 'access-token' || profile?.id === 'untyped-access-token' || /access/i.test(label)

/** Compares one token with the others on hand. Only a pair that says it belongs together is compared. */
export async function relateToken(subject: RelatedToken, all: RelatedToken[]): Promise<Relation[]> {
  const jws = innerJws(subject.token)
  const header = jws?.header.value
  const claims = jws?.payload.value
  const others = all.filter(({ id }) => id !== subject.id)
  const relations: Relation[] = []
  const accessTokens = others.filter(isAccessToken)

  /** One finding for a hash that should be that of one of the access tokens here. */
  const matchHash = async (name: 'at_hash' | 'ath', hash: (raw: string) => Promise<string>): Promise<void> => {
    const value = claims?.[name]
    if (typeof value !== 'string' || accessTokens.length === 0) return
    const hashes = await Promise.all(accessTokens.map(({ token }) => hash(token.raw)))
    const match = accessTokens[hashes.indexOf(value)]
    relations.push({
      status: match ? 'pass' : 'warning',
      title: match ? `${name} matches the ${match.label}` : `${name} doesn't match any access token here`,
      detail: match ? undefined : `Got ${JSON.stringify(value)}, expected ${hashes.map((entry) => JSON.stringify(entry)).join(' or ')}`,
      quote: name === 'ath' ? 'dpopAth' : 'idAtHash',
      target: { part: 'payload', name },
      others: match ? [match.id] : accessTokens.map(({ id }) => id),
    })
  }

  const bits = hashBitsOf(header?.alg)
  if (bits) await matchHash('at_hash', async (raw) => encodeBytes((await sha(bits, raw)).slice(0, bits / 16)))
  await matchHash('ath', async (raw) => encodeBytes(await sha(256, raw)))

  // A key this token is bound to, or proves possession of, and the tokens
  // here that carry the other half.
  const boundTo = isJsonObject(claims?.cnf)
    ? typeof claims.cnf.jkt === 'string' ? claims.cnf.jkt : isJsonObject(claims.cnf.jwk) ? await jwkThumbprint(claims.cnf.jwk) : null
    : null
  const provides = subject.profile?.id === 'dpop-proof' || subject.profile?.id === 'key-proof'
  const proves = provides && isJsonObject(header?.jwk) ? await jwkThumbprint(header.jwk) : null

  if (boundTo || proves) {
    for (const other of others) {
      const otherJws = innerJws(other.token)
      const otherHeader = otherJws?.header.value
      const otherCnf = otherJws?.payload.value?.cnf
      const kind = subject.profile?.id
      if (boundTo && isJsonObject(otherHeader?.jwk)) {
        // A DPoP proof goes with an access token, and a key proof with a credential.
        const pairs = isAccessToken(subject) ? 'dpop-proof' : 'key-proof'
        if (other.profile?.id !== pairs) continue
        const matches = (await jwkThumbprint(otherHeader.jwk)) === boundTo
        relations.push({
          status: matches ? 'pass' : 'warning',
          title: matches ? `Bound to the key that signed the ${other.label}` : `The ${other.label} is signed with another key`,
          detail: `cnf thumbprint: ${boundTo}`,
          quote: pairs === 'dpop-proof' ? 'dpopBinding' : 'confirmation',
          target: { part: 'payload', name: 'cnf' },
          others: [other.id],
        })
      } else if (proves && isJsonObject(otherCnf)) {
        if (kind === 'dpop-proof' && !isAccessToken(other)) continue
        if (kind === 'key-proof' && isAccessToken(other)) continue
        const bound = typeof otherCnf.jkt === 'string' ? otherCnf.jkt : isJsonObject(otherCnf.jwk) ? await jwkThumbprint(otherCnf.jwk) : null
        if (bound === null) continue
        relations.push({
          status: bound === proves ? 'pass' : 'warning',
          title: bound === proves ? `The ${other.label} is bound to this key` : `The ${other.label} is bound to another key`,
          detail: bound === proves ? `Thumbprint: ${proves}` : `Key thumbprint is ${proves}, cnf has ${bound}`,
          quote: kind === 'dpop-proof' ? 'dpopJkt' : 'confirmation',
          target: { part: 'header', name: 'jwk' },
          others: [other.id],
        })
      }
    }
  }

  // OpenID Connect Core 1.0 Section 12.2: an ID Token from a refresh.
  if (subject.profile?.id === 'id-token') {
    for (const other of others.filter(({ profile }) => profile?.id === 'id-token')) {
      const otherClaims = innerJws(other.token)?.payload.value
      for (const [name, quote] of [['iss', 'idRefreshIss'], ['sub', 'idRefreshSub']] as const) {
        const same = claims?.[name] === otherClaims?.[name]
        relations.push({
          status: same ? 'pass' : 'warning',
          title: same ? `Same ${name} as the ${other.label}` : `Different ${name} to the ${other.label}`,
          detail: same ? undefined : 'Must be the same after a refresh',
          quote,
          target: { part: 'payload', name },
          others: [other.id],
        })
      }
    }
  }
  return relations
}

/** Whether a cnf claim's jkt is the thumbprint of the jwk beside it (RFC 7638). */
export async function checkConfirmation(token: JwsToken): Promise<Finding[]> {
  const cnf = token.payload.value?.cnf
  if (!isJsonObject(cnf) || !isJsonObject(cnf.jwk) || typeof cnf.jkt !== 'string') return []
  const target = { part: 'payload', name: 'cnf' } as const
  const computed = await jwkThumbprint(cnf.jwk)
  if (computed === null) {
    return [{ status: 'warning', title: 'Can\'t compute the cnf.jwk thumbprint', detail: `kty ${JSON.stringify(cnf.jwk.kty)} isn't supported`, target }]
  }
  const matches = computed === cnf.jkt
  return [{
    status: matches ? 'pass' : 'fail',
    title: matches ? 'cnf.jkt matches cnf.jwk' : 'cnf.jkt doesn\'t match cnf.jwk',
    detail: matches ? undefined : `Got ${JSON.stringify(cnf.jkt)}, expected ${JSON.stringify(computed)}`,
    quote: 'dpopJkt',
    target,
  }]
}

export interface Difference {
  part: 'header' | 'payload'
  name: string
  change: 'added' | 'removed' | 'changed' | 'same'
  before?: unknown
  after?: unknown
}

/** Every top-level member of two tokens, and whether it differs. */
export function compareTokens(before: JwsToken, after: JwsToken): Difference[] {
  return (['header', 'payload'] as const).flatMap((part) => {
    const first = before[part].value ?? {}
    const second = after[part].value ?? {}
    return [...new Set([...Object.keys(first), ...Object.keys(second)])].map((name): Difference => ({
      part,
      name,
      before: first[name],
      after: second[name],
      change: !Object.hasOwn(first, name) ? 'added'
        : !Object.hasOwn(second, name) ? 'removed'
          : JSON.stringify(first[name]) === JSON.stringify(second[name]) ? 'same' : 'changed',
    }))
  })
}
