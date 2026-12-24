/** Selective disclosure processing (RFC 9901 Section 7.1). */

import { isJsonObject, type JsonObject, type SdJwtToken } from './decode'
import { encodeBytes, utf8 } from './encoding'
import type { QuoteId } from './quotes'

/** "Hash Name String" values that Web Crypto computes. */
const HASHES: Record<string, string> = { 'sha-256': 'SHA-256', 'sha-384': 'SHA-384', 'sha-512': 'SHA-512' }

export interface ProcessedDisclosure {
  digest: string
  /** Where the disclosed value belongs, or null when no digest refers to it. */
  path: string | null
}

export interface ProcessedSdJwt {
  /** The payload with every Disclosure in place, or null when it could not be processed. */
  payload: JsonObject | null
  hashAlgorithm: string
  /** In the order of the token's Disclosures. */
  disclosures: ProcessedDisclosure[]
  /** Digests that no Disclosure here matches: withheld claims, or decoys. */
  undisclosed: number
  problems: Array<{ message: string; quote: QuoteId }>
}

export async function hashAscii(hashName: string, text: string): Promise<string | null> {
  const algorithm = HASHES[hashName]
  if (!algorithm) return null
  return encodeBytes(new Uint8Array(await crypto.subtle.digest(algorithm, utf8(text))))
}

export async function processSdJwt(token: SdJwtToken): Promise<ProcessedSdJwt> {
  const payload = token.jwt.payload.value
  const hashAlgorithm = typeof payload?._sd_alg === 'string' ? payload._sd_alg : 'sha-256'
  const digests = await Promise.all(token.disclosures.map(({ encoded }) => hashAscii(hashAlgorithm, encoded)))
  const result: ProcessedSdJwt = {
    payload: null,
    hashAlgorithm,
    disclosures: digests.map((digest) => ({ digest: digest ?? '', path: null })),
    undisclosed: 0,
    problems: [],
  }
  if (!payload || digests.includes(null)) return result

  const seen = new Set<string>()
  const disclose = (digest: unknown, path: (index: number) => string): number | null => {
    if (typeof digest !== 'string') return null
    if (seen.has(digest)) result.problems.push({ message: `Duplicate digest: ${digest}`, quote: 'sdUnique' })
    seen.add(digest)
    const index = digests.indexOf(digest)
    if (index < 0) {
      result.undisclosed++
      return null
    }
    result.disclosures[index].path = path(index)
    return index
  }

  const visit = (value: unknown, path: string): unknown => {
    if (Array.isArray(value)) {
      return value.flatMap((item: unknown, position) => {
        const isDigest = isJsonObject(item) && Object.keys(item).length === 1 && '...' in item
        if (!isDigest) return [visit(item, `${path}[${position}]`)]
        const index = disclose(item['...'], () => `${path}[${position}]`)
        if (index === null) return []
        const disclosure = token.disclosures[index]
        if (disclosure.error || disclosure.name !== undefined) {
          result.problems.push({ message: `${path}[${position}] needs an array element Disclosure`, quote: 'sdShape' })
          return []
        }
        return [visit(disclosure.value, `${path}[${position}]`)]
      })
    }
    if (!isJsonObject(value)) return value

    const at = (name: string): string => (path ? `${path}.${name}` : name)
    const entries = new Map(Object.entries(value).filter(([name]) => name !== '_sd' && !(path === '' && name === '_sd_alg')))
    const processed = new Map([...entries].map(([name, item]) => [name, visit(item, at(name))]))
    for (const digest of Array.isArray(value._sd) ? value._sd : []) {
      const index = disclose(digest, (found) => at(token.disclosures[found].name ?? '?'))
      if (index === null) continue
      const { name, value: disclosed, error } = token.disclosures[index]
      if (error || name === undefined) {
        result.problems.push({ message: `Disclosure ${index + 1}: ${error ?? 'claim name is missing'}`, quote: 'sdShape' })
      } else if (name === '_sd' || name === '...') {
        result.problems.push({ message: `Disclosure ${index + 1}: ${JSON.stringify(name)} is a reserved claim name`, quote: 'sdReserved' })
      } else if (processed.has(name)) {
        result.problems.push({ message: `Disclosure ${index + 1}: ${at(name)} already exists`, quote: 'sdExists' })
      } else {
        processed.set(name, visit(disclosed, at(name)))
      }
    }
    return Object.fromEntries(processed)
  }

  result.payload = visit(payload, '') as JsonObject
  result.disclosures.forEach((disclosure, index) => {
    if (disclosure.path === null) {
      result.problems.push({ message: `Disclosure ${index + 1}${token.disclosures[index].name ? ` (${token.disclosures[index].name})` : ''} has no matching digest`, quote: 'sdReferenced' })
    }
  })
  return result
}
