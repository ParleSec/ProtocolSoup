/**
 * Finds the keys an issuer publishes, from the metadata documents that say
 * where they are. The browser makes each request itself, so nothing about the
 * token reaches ProtocolSoup, and the issuer learns only that its public
 * metadata was read.
 */

import { isJsonObject, type JsonObject } from './decode'
import type { ProfileId } from './profiles'

export interface MetadataLocation {
  url: string
  document: string
}

export interface KeyRequest {
  url: string
  /** What came back, or why nothing did. */
  outcome: string
  /** The issuer the document names, when it is not the one asked for. */
  otherIssuer?: string
}

export interface IssuerKeys {
  keys: JsonObject[]
  /** The URL the keys came from. */
  source?: string
  requests: KeyRequest[]
}

const FETCH_TIMEOUT_MS = 10_000

/** Whether a URL is https, or http on this computer. */
export function isSecure({ protocol, hostname }: URL): boolean {
  return protocol === 'https:' || (protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(hostname))
}

/** A URL that is safe to open or send to, or null. A javascript: or data: URL is not. */
export function secureUrl(text: string): URL | null {
  if (!URL.canParse(text)) return null
  const url = new URL(text)
  return isSecure(url) && !url.username && !url.password ? url : null
}

/** The issuer as a URL whose metadata can be fetched, or null when iss is something else. */
export function issuerUrl(iss: unknown): URL | null {
  const url = typeof iss === 'string' ? secureUrl(iss) : null
  return url && !url.search && !url.hash ? url : null
}

/** Where metadata that names the issuer's keys can be, the likeliest for the token first. */
export function metadataLocations(iss: string, profile?: ProfileId): MetadataLocation[] {
  const issuer = issuerUrl(iss)
  if (!issuer) return []
  const path = issuer.pathname.replace(/\/+$/, '')
  const inserted = (suffix: string): string => `${issuer.origin}/.well-known/${suffix}${path}`
  const openid = { url: `${iss.replace(/\/$/, '')}/.well-known/openid-configuration`, document: 'OpenID Provider configuration' }
  const oauth = { url: inserted('oauth-authorization-server'), document: 'OAuth 2.0 authorization server metadata' }
  const ssf = { url: inserted('ssf-configuration'), document: 'SSF Transmitter configuration' }
  const vc = { url: inserted('jwt-vc-issuer'), document: 'JWT VC issuer metadata' }
  switch (profile) {
    case 'security-event':
      return [ssf, openid]
    case 'sd-jwt-vc':
    case 'jwt-vc':
      return [vc, openid]
    case 'access-token':
    case 'untyped-access-token':
      return [oauth, openid]
    default:
      return [openid, oauth]
  }
}

export async function fetchJson(url: string): Promise<{ value?: JsonObject; outcome: string }> {
  try {
    const response = await fetch(url, {
      headers: { Accept: 'application/json' },
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    })
    if (!response.ok) return { outcome: `HTTP ${response.status}` }
    const value: unknown = await response.json()
    return isJsonObject(value) ? { value, outcome: `HTTP ${response.status}` } : { outcome: 'not a JSON object' }
  } catch (error) {
    if (error instanceof DOMException && error.name === 'TimeoutError') return { outcome: `timed out after ${FETCH_TIMEOUT_MS / 1000} seconds` }
    if (error instanceof SyntaxError) return { outcome: 'not JSON' }
    return { outcome: 'blocked by CORS or CSP, or unreachable' }
  }
}

const jwksIn = (document: JsonObject): JsonObject[] | null =>
  Array.isArray(document.keys) ? document.keys.filter(isJsonObject) : null

/** Reads one metadata document of an issuer, and adds what came back to the requests. */
async function readMetadata(url: string, iss: string, requests: KeyRequest[]): Promise<JsonObject | undefined> {
  const { value, outcome } = await fetchJson(url)
  // OpenID Connect Discovery 1.0 Section 4.3 and RFC 8414 Section 3.3:
  // metadata that names another issuer is not used.
  const foreign = value !== undefined && value.issuer !== iss
  requests.push({
    url,
    outcome: foreign ? `not used, issuer is ${JSON.stringify(value.issuer)}` : outcome,
    otherIssuer: foreign && typeof value.issuer === 'string' ? value.issuer : undefined,
  })
  return foreign ? undefined : value
}

/** The metadata that says where the issuer's authorization and token endpoints are. */
export async function fetchServerMetadata(iss: string): Promise<{ metadata?: JsonObject; requests: KeyRequest[] }> {
  const requests: KeyRequest[] = []
  for (const { url } of metadataLocations(iss)) {
    const metadata = await readMetadata(url, iss, requests)
    if (typeof metadata?.authorization_endpoint === 'string' && typeof metadata.token_endpoint === 'string') return { metadata, requests }
  }
  return { requests }
}

/**
 * Fetches the issuer's keys. One origin can publish several documents that
 * name different key sets, so the search goes on until a set has the kid the
 * token names, and otherwise returns the last set it found.
 */
export async function fetchIssuerKeys(iss: string, kid: unknown, profile?: ProfileId): Promise<IssuerKeys> {
  const requests: KeyRequest[] = []
  let found: { keys: JsonObject[]; source: string } | undefined
  const holdsKey = (keys: JsonObject[]): boolean => typeof kid !== 'string' || keys.some((key) => key.kid === kid)

  for (const { url } of metadataLocations(iss, profile)) {
    const metadata = await readMetadata(url, iss, requests)
    if (!metadata) continue

    let keys = isJsonObject(metadata.jwks) ? jwksIn(metadata.jwks) : null
    let source = url
    const { jwks_uri: jwksUri } = metadata
    if (!keys && typeof jwksUri === 'string' && issuerUrl(jwksUri.replace(/[?#].*$/, ''))) {
      const jwks = await fetchJson(jwksUri)
      keys = jwks.value ? jwksIn(jwks.value) : null
      source = jwksUri
      requests.push({ url: jwksUri, outcome: keys ? `${jwks.outcome}, ${keys.length} keys` : jwks.outcome })
    }
    if (!keys) continue
    found = { keys, source }
    if (holdsKey(keys)) break
  }
  return { keys: found?.keys ?? [], source: found?.source, requests }
}
