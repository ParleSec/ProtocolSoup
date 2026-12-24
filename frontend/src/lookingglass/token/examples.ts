/**
 * Example tokens, issued by this deployment when one is asked for. Each is
 * obtained by running the same flow that Looking Glass runs, as one of the
 * demo clients, so it is current and its issuer's keys verify it.
 */

import { AuthorizationCodeExecutor } from '../flows/authorization-code'
import type { FlowExecutorBase } from '../flows/base'
import { ClientCredentialsExecutor, type ClientCredentialsAccessTokenMode } from '../flows/client-credentials'
import { authorizationServersOf, capturedTokens, readPublishedServers, type CapturedToken } from './captured'
import { isJsonObject } from './decode'

export type ExampleId = 'user-access-token' | 'client-access-token' | 'id-token' | 'dpop'

export const EXAMPLES: Array<{ id: ExampleId; label: string; hint: string }> = [
  { id: 'user-access-token', label: 'Access token', hint: 'auth code + PKCE' },
  { id: 'client-access-token', label: 'Access token', hint: 'client credentials' },
  { id: 'id-token', label: 'ID Token', hint: 'auth code + PKCE' },
  { id: 'dpop', label: 'DPoP-bound token', hint: 'token + proof' },
]

export interface IssuedExample {
  /** Every token of the run, not only the one that was asked for. */
  tokens: CapturedToken[]
  /** The token the example is about. */
  selected: string
  clientId: string
}

async function machineClient(issuer: string, accessTokenMode: ClientCredentialsAccessTokenMode): Promise<FlowExecutorBase> {
  const response = await fetch('/oauth2/demo/clients')
  if (!response.ok) throw new Error(`GET /oauth2/demo/clients returned HTTP ${response.status}`)
  const body: unknown = await response.json()
  const clients: unknown[] = isJsonObject(body) && Array.isArray(body.clients) ? body.clients : []
  const client = clients.filter(isJsonObject).find(({ id }) => id === 'machine-client')
  if (!isJsonObject(body) || typeof client?.secret !== 'string') throw new Error('machine-client not found in /oauth2/demo/clients')
  return new ClientCredentialsExecutor({
    baseUrl: '/oauth2',
    openIDProviderIssuer: issuer,
    clientId: 'machine-client',
    clientSecret: client.secret,
    scopes: ['api:read'],
    accessTokenMode,
    tokenEndpoint: typeof body.token_endpoint === 'string' ? body.token_endpoint : undefined,
  })
}

/** Auth code + PKCE, with the OAuth 2.0 server for an access token or the OpenID Provider for an ID Token. */
function signIn(issuer: string, server: 'oauth2' | 'oidc'): FlowExecutorBase {
  return new AuthorizationCodeExecutor({
    baseUrl: `/${server}`,
    openIDProviderIssuer: issuer,
    clientId: 'public-app',
    redirectUri: `${window.location.origin}/callback`,
    scopes: server === 'oidc' ? ['openid', 'profile', 'email'] : ['profile', 'email'],
    usePkce: true,
    includeNonce: server === 'oidc',
  })
}

export async function requestExample(id: ExampleId, issuer: string): Promise<IssuedExample> {
  const asUser = id === 'user-access-token' || id === 'id-token'
  const executor = asUser
    ? signIn(issuer, id === 'id-token' ? 'oidc' : 'oauth2')
    : await machineClient(issuer, id === 'dpop' ? 'dpop' : 'bearer')
  await executor.execute()
  const state = executor.getState()
  const { accessToken, idToken, dpopProof } = state.tokens
  const selected = { 'user-access-token': accessToken, 'client-access-token': accessToken, 'id-token': idToken, dpop: dpopProof }[id]
  if (state.status !== 'completed' || !selected) throw new Error(state.error?.description ?? 'No token issued')
  const servers = await readPublishedServers(authorizationServersOf(state), issuer)
  const tokens = capturedTokens(state, issuer, servers)
    .map((token) => (id === 'dpop' && token.name === 'access_token' ? { ...token, label: 'DPoP-bound token' } : token))
  return { tokens, selected, clientId: asUser ? 'public-app' : 'machine-client' }
}
