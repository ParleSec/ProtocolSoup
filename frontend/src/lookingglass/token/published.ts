/**
 * What an authorization server publishes about itself and the protected
 * resources it issues access tokens for. A value that is not published stays
 * unknown.
 */

import type { JsonObject } from './decode'
import { fetchJson, issuerUrl } from './issuer-keys'

export interface PublishedServer {
  /** RFC 8414 Section 2 "issuer". */
  issuer: string
  /** RFC 8414 Section 2 "token_endpoint". */
  tokenEndpoint: string
  /** The listed resources whose own metadata names this server. */
  resources: Array<{ identifier: string; scopes: string[] }>
}

const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []

/** The path of a URL, or of a path on this page's origin. */
export function pathOf(url: string): string | undefined {
  try {
    return new URL(url, 'http://localhost').pathname
  } catch {
    return undefined
  }
}

/**
 * Reads the metadata of a protected resource that an authorization server
 * lists. RFC 9728 Section 3.3: "The resource value returned MUST be identical
 * to the protected resource's resource identifier value into which the
 * well-known URI path suffix was inserted to create the URL used to retrieve
 * the metadata."
 */
async function readResource(identifier: string, issuer: string): Promise<PublishedServer['resources']> {
  const url = issuerUrl(identifier)
  if (!url) return []
  const { value } = await fetchJson(`${url.origin}/.well-known/oauth-protected-resource${url.pathname === '/' ? '' : url.pathname}`)
  if (value?.resource !== identifier || !strings(value.authorization_servers).includes(issuer)) return []
  return [{ identifier, scopes: strings(value.scopes_supported) }]
}

/**
 * The authorization server at a base URL that a run sent requests to: the
 * OpenID Provider the page is configured with, or the server whose RFC 8414
 * metadata is under that base. Its published token endpoint says which.
 */
export async function readPublishedServer(base: string, openIDProviderIssuer: string): Promise<PublishedServer | undefined> {
  const tokenPath = pathOf(`${base}/token`)
  const describes = (metadata: JsonObject | undefined): metadata is JsonObject & { issuer: string; token_endpoint: string } =>
    typeof metadata?.issuer === 'string' && typeof metadata.token_endpoint === 'string' && pathOf(metadata.token_endpoint) === tokenPath

  let { value: metadata } = await fetchJson(`${openIDProviderIssuer.replace(/\/$/, '')}/.well-known/openid-configuration`)
  // OpenID Connect Discovery 1.0 Section 4.3: metadata that names another issuer is not used.
  if (metadata?.issuer !== openIDProviderIssuer || !describes(metadata)) {
    ({ value: metadata } = await fetchJson(`${base}/.well-known/oauth-authorization-server`))
  }
  if (!describes(metadata)) return undefined
  const { issuer, token_endpoint: tokenEndpoint } = metadata
  const resources = await Promise.all(strings(metadata.protected_resources).map((identifier) => readResource(identifier, issuer)))
  return { issuer, tokenEndpoint, resources: resources.flat() }
}

/** The one published resource that every granted scope value gives access to, or undefined when that is not one. */
export function resourceOfScope(server: PublishedServer, scope: string): string | undefined {
  const granted = scope.split(' ').filter(Boolean)
  if (granted.length === 0) return undefined
  const matching = server.resources.filter(({ scopes }) => granted.every((value) => scopes.includes(value)))
  return matching.length === 1 ? matching[0].identifier : undefined
}
