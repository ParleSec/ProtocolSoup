/** The tokens and keys that one run of a flow left behind. */

import type { DecodedToken, FlowExecutorState } from '../flows/base'
import { isJsonObject, isNestedToken, type JsonObject } from './decode'
import type { Expectations } from './profiles'
import { pathOf, readPublishedServer, resourceOfScope, type PublishedServer } from './published'

export interface CapturedToken {
  raw: string
  label: string
  /** The parameter the token arrived in, which says what it is when the token does not. */
  name?: string
  /** token_type from the token response (RFC 6749 Section 5.1), for an access token. */
  tokenType?: string
  /** What the run itself would compare the token with. */
  expectations?: Expectations
}

const LABELS: Record<DecodedToken['type'], { label: string; name?: string }> = {
  access_token: { label: 'access token', name: 'access_token' },
  id_token: { label: 'ID Token', name: 'id_token' },
  refresh_token: { label: 'refresh token', name: 'refresh_token' },
  client_assertion: { label: 'client assertion', name: 'client_assertion' },
  dpop_proof: { label: 'DPoP proof' },
  set: { label: 'SET' },
}

function parseBody(body: unknown): unknown {
  if (typeof body !== 'string') return body
  try {
    return JSON.parse(body)
  } catch {
    return undefined
  }
}

const bodyField = (body: unknown, name: string): unknown => {
  if (typeof body === 'string' && !body.trimStart().startsWith('{')) return new URLSearchParams(body).get(name) ?? undefined
  const parsed = parseBody(body)
  return isJsonObject(parsed) ? parsed[name] : undefined
}

const TOKEN_PATH = /\/token$/

/** The base URLs of the authorization servers that a run got its tokens from. */
export function authorizationServersOf(state: FlowExecutorState | null): string[] {
  if (!state) return []
  const { client, exchanges, tokens } = state
  const bases = exchanges.map(({ request }) => request.url.split('?')[0]).filter((url) => TOKEN_PATH.test(url)).map((url) => url.replace(TOKEN_PATH, ''))
  // A token from the authorization endpoint arrives in the redirect, so it has no exchange.
  if (bases.length === 0 && tokens.accessToken) bases.push(client.baseUrl)
  return bases.filter((base, index) => bases.indexOf(base) === index)
}

/** What each authorization server of a run publishes, by its base URL. */
export async function readPublishedServers(bases: string[], openIDProviderIssuer: string): Promise<Record<string, PublishedServer>> {
  const read = await Promise.all(bases.map(async (base) => [base, await readPublishedServer(base, openIDProviderIssuer)] as const))
  return Object.fromEntries(read.filter((entry): entry is [string, PublishedServer] => entry[1] !== undefined))
}

/** The published identifier of the endpoint a request was sent to. */
function publishedUrl(url: string, servers: Record<string, PublishedServer>): string | undefined {
  const path = pathOf(url)
  return Object.values(servers)
    .flatMap(({ tokenEndpoint, resources }) => [tokenEndpoint, ...resources.map(({ identifier }) => identifier)])
    .find((published) => pathOf(published) === path)
}

/**
 * The issuer and audience of an access token, from the metadata of the server
 * that the run got it from and the scope it was granted. Neither is read from
 * the token, because a value from the token always matches the token.
 */
function accessTokenExpectations({ client, exchanges, tokens }: FlowExecutorState, raw: string, servers: Record<string, PublishedServer>): Expectations | undefined {
  const issued = exchanges.find(({ response }) => bodyField(response?.body, 'access_token') === raw)
  const server = servers[issued ? issued.request.url.split('?')[0].replace(TOKEN_PATH, '') : client.baseUrl]
  if (!server) return undefined
  const scope = [bodyField(issued?.response?.body, 'scope'), bodyField(issued?.request.body, 'scope'), tokens.scope]
    .find((value): value is string => typeof value === 'string') ?? client.scopes.join(' ')
  return { issuer: server.issuer, audience: resourceOfScope(server, scope) }
}

/** What the receiver of a token of the run holds it to. */
function expectationsOf(
  state: FlowExecutorState,
  { raw, name, label }: CapturedToken,
  openIDProviderIssuer: string,
  servers: Record<string, PublishedServer>,
): Expectations | undefined {
  const { client, exchanges, securityParams } = state
  if (name === 'id_token') return { issuer: openIDProviderIssuer, audience: client.clientId, nonce: securityParams.nonce }
  if (name === 'client_assertion') {
    const sent = exchanges.find(({ request }) => bodyField(request.body, 'client_assertion') === raw)
    const clientId = bodyField(sent?.request.body, 'client_id')
    return { issuer: typeof clientId === 'string' ? clientId : client.clientId, audience: sent && publishedUrl(sent.request.url, servers) }
  }
  if (label === LABELS.dpop_proof.label) {
    const sent = exchanges.find(({ request }) =>
      Object.entries(request.headers).some(([header, value]) => header.toLowerCase() === 'dpop' && value === raw))
    return sent && { htm: sent.request.method, htu: publishedUrl(sent.request.url, servers) }
  }
  if (name !== 'access_token') return undefined
  // The Workload API issues a JWT-SVID for the audience that the workload asks for.
  const svid = exchanges.find(({ response }) => bodyField(response?.body, 'token') === raw)
  const audience = svid && new URL(svid.request.url, openIDProviderIssuer).searchParams.get('audience')
  return audience ? { audience } : accessTokenExpectations(state, raw, servers)
}

/**
 * Every token of the run, in the order it appeared, with a number where a kind
 * repeats. What the servers publish fills in the expected values.
 */
export function capturedTokens(
  state: FlowExecutorState | null,
  openIDProviderIssuer: string,
  servers: Record<string, PublishedServer> = {},
): CapturedToken[] {
  if (!state) return []
  const { tokens, decodedTokens } = state
  const found: CapturedToken[] = decodedTokens.map(({ raw, type }) => ({ raw, ...LABELS[type] }))
  const add = (raw: string | undefined, type: DecodedToken['type']): void => {
    if (raw) found.push({ raw, ...LABELS[type] })
  }
  add(tokens.clientAssertion, 'client_assertion')
  add(tokens.dpopProof, 'dpop_proof')
  add(tokens.accessToken, 'access_token')
  add(tokens.idToken, 'id_token')
  add(tokens.refreshToken, 'refresh_token')
  for (const { raw, title } of state.vcArtifacts) {
    if (isNestedToken(raw)) found.push({ raw, label: title })
  }

  const counts = new Map<string, number>()
  return found
    .filter(({ raw }, index) => raw !== '' && found.findIndex((other) => other.raw === raw) === index)
    .map((token) => {
      const count = (counts.get(token.label) ?? 0) + 1
      counts.set(token.label, count)
      return {
        ...token,
        label: count === 1 ? token.label : `${token.label} ${count}`,
        tokenType: token.raw === tokens.accessToken ? tokens.tokenType : undefined,
        expectations: expectationsOf(state, token, openIDProviderIssuer, servers),
      }
    })
}

/** Every JWK in a message body, however deep: a JWK Set, a registration, or a request's jwk. */
function jwksIn(value: unknown): JsonObject[] {
  if (Array.isArray(value)) return value.flatMap(jwksIn)
  if (!isJsonObject(value)) return []
  return typeof value.kty === 'string' ? [value] : Object.values(value).flatMap(jwksIn)
}

/** The keys that the messages of the run carried. */
export function capturedKeys(state: FlowExecutorState | null): JsonObject[] {
  const keys = (state?.exchanges ?? []).flatMap(({ request, response }) => [...jwksIn(parseBody(request.body)), ...jwksIn(response?.body)])
  const texts = keys.map((key) => JSON.stringify(key))
  return keys.filter((_, index) => texts.indexOf(texts[index]) === index)
}
