/**
 * Gets a token from an application's own authorization server, with the
 * authorization code grant and PKCE. The account and the client are the
 * person's. The redirect URI does not have to answer: the authorization
 * response is in the address the browser ends up at, and is pasted from there.
 *
 * Nothing goes through ProtocolSoup. The token request is made by this browser
 * or by a command the person runs.
 */

import { generateNonce, generatePKCE, generateState } from '../../utils/crypto'
import type { CapturedToken } from './captured'
import { decodeToken, isJsonObject, type JsonObject } from './decode'
import { isSecure, type KeyRequest } from './issuer-keys'
import { identifyProfile, type Finding } from './profiles'
import type { QuoteId } from './quotes'

/** How the client authenticates at the token endpoint. A request uses one method only (RFC 6749 Section 2.3). */
export type ClientAuthentication = 'none' | 'client_secret_basic' | 'client_secret_post'

export interface ClientDetails {
  issuer: string
  authorizationEndpoint: string
  tokenEndpoint: string
  clientId: string
  redirectUri: string
  scope: string
  authentication: ClientAuthentication
  /** Further authorization request parameters, one name=value per line. */
  extra: string
}

/** Whether the server puts iss in its responses. Undefined when no metadata was read. */
export type IssParameterSupport = boolean | undefined

export interface AuthorizationRequest {
  /** The authorization endpoint with the request's parameters, where the reader signs in. */
  signInUrl: string
  tokenEndpoint: string
  issuer: string
  issParameterSupported: IssParameterSupport
  clientId: string
  redirectUri: string
  authentication: ClientAuthentication
  state: string
  nonce?: string
  codeVerifier: string
}

/** Why a step stops, with the rule it stops for. */
export class AcquireError extends Error {
  readonly quote?: QuoteId

  constructor(message: string, quote?: QuoteId) {
    super(message)
    this.name = 'AcquireError'
    this.quote = quote
  }
}

/** The issuer in what a person enters, which is often the URL of its metadata. */
export function issuerFrom(text: string): string {
  const entered = text.trim()
  const at = entered.indexOf('/.well-known/')
  if (at < 0) return entered
  const [, path = ''] = /^\/\.well-known\/[^/?#]+([^?#]*)/.exec(entered.slice(at)) ?? []
  return entered.slice(0, at) + path
}

/** What to do when no metadata of the issuer could be used. */
export function metadataProblem(requests: KeyRequest[]): Finding {
  if (requests.length === 0) return { status: 'warning', title: 'Enter an https issuer URL' }
  const other = requests.find(({ otherIssuer }) => otherIssuer !== undefined)?.otherIssuer
  if (other === undefined) return { status: 'warning', title: 'No metadata found. Enter the endpoints manually.' }
  // A server for many tenants names its issuer with a placeholder, as in https://login.example/{tenant}/v2.0.
  const placeholder = /\{[^{}]+\}/.exec(other)?.[0]
  return {
    status: 'warning',
    title: `Metadata is for another issuer: ${other}`,
    detail: `${placeholder ? `Enter that issuer with your own ${placeholder}` : 'Enter that issuer'}, or enter the endpoints manually.`,
    quote: 'metadataIssuer',
  }
}

/** Scopes OpenID Connect Core 1.0 defines. None of them asks for access to an API of the client's own. */
const OPENID_SCOPES = ['openid', 'profile', 'email', 'address', 'phone', 'offline_access']

/** Whether the request names an API, by a scope of its own or by a parameter. */
export function namesApi({ scope, extra }: ClientDetails): boolean {
  return scope.split(/\s+/).some((value) => value !== '' && !OPENID_SCOPES.includes(value)) || /^\s*(?:audience|resource)\s*=\s*\S/m.test(extra)
}

/** Whether the redirect goes to an app instead of a page, so the browser shows no address for it. */
export function redirectsToApp(redirectUri: string): boolean {
  return URL.canParse(redirectUri) && !/^https?:$/.test(new URL(redirectUri).protocol)
}

/** Parameters this page sets itself. Another value for one would break the check of the response. */
const RESERVED = ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'code_challenge', 'code_challenge_method']

/** An endpoint that a code or a secret can be sent to: https, or http on this computer. */
function endpoint(text: string, name: string): URL {
  let url: URL
  try {
    url = new URL(text.trim())
  } catch {
    throw new AcquireError(`Invalid ${name}`)
  }
  if (!isSecure(url)) {
    throw new AcquireError(`The ${name} must use https`, name === 'token endpoint' ? 'tokenEndpointTls' : 'authorizationEndpointTls')
  }
  if (url.username || url.password) throw new AcquireError(`The ${name} can't contain a username or password`)
  if (url.hash) throw new AcquireError(`The ${name} can't have a fragment`)
  return url
}

function readExtra(text: string): Array<[string, string]> {
  return text.split('\n').map((line) => line.trim()).filter((line) => line !== '').map((line) => {
    const at = line.indexOf('=')
    if (at < 1) throw new AcquireError(`Enter extra parameters as name=value: ${line}`)
    const [name, value] = [line.slice(0, at).trim(), line.slice(at + 1).trim()]
    if (RESERVED.includes(name)) throw new AcquireError(`${name} is set automatically`)
    if (name === 'response_mode' && !['query', 'fragment'].includes(value)) {
      throw new AcquireError(`Set response_mode to query or fragment. ${value} doesn't return the code in the URL.`)
    }
    return [name, value]
  })
}

export async function prepareRequest(details: ClientDetails, issParameterSupported: IssParameterSupport): Promise<AuthorizationRequest> {
  const url = endpoint(details.authorizationEndpoint, 'authorization endpoint')
  const tokenEndpoint = endpoint(details.tokenEndpoint, 'token endpoint').href
  const [clientId, redirectUri, scope] = [details.clientId, details.redirectUri, details.scope].map((value) => value.trim())
  if (clientId === '') throw new AcquireError('Enter the client ID')
  if (!URL.canParse(redirectUri)) throw new AcquireError('Enter the full redirect URI, exactly as registered')
  if (redirectUri.includes('#')) throw new AcquireError('Redirect URI can\'t have a fragment')

  const { codeVerifier, codeChallenge, codeChallengeMethod } = await generatePKCE()
  const state = generateState()
  const nonce = scope.split(/\s+/).includes('openid') ? generateNonce() : undefined
  const parameters: Array<[string, string]> = [
    ['response_type', 'code'],
    ['client_id', clientId],
    ['redirect_uri', redirectUri],
    ...(scope ? [['scope', scope] as [string, string]] : []),
    ['state', state],
    ...(nonce ? [['nonce', nonce] as [string, string]] : []),
    ['code_challenge', codeChallenge],
    ['code_challenge_method', codeChallengeMethod],
    ...readExtra(details.extra),
  ]
  for (const [name, value] of parameters) {
    // The endpoint's own query is kept, and no parameter is sent twice.
    if (url.searchParams.has(name)) throw new AcquireError(`Duplicate parameter: ${name}`, 'parameterOnce')
    url.searchParams.append(name, value)
  }
  return {
    signInUrl: url.href, tokenEndpoint, issuer: details.issuer.trim(), issParameterSupported,
    clientId, redirectUri, authentication: details.authentication, state, nonce, codeVerifier,
  }
}

/** The response parameters in an address, from its query and its fragment. */
function responseParameters(address: string): URLSearchParams {
  const text = address.trim()
  const [beforeFragment, ...fragment] = text.split('#')
  const at = beforeFragment.indexOf('?')
  const query = at >= 0 ? beforeFragment.slice(at + 1) : /^(?:code|error|state|iss)=/.test(beforeFragment) ? beforeFragment : ''
  return new URLSearchParams([query, fragment.join('#')].filter((part) => part !== '').join('&'))
}

/** Checks the authorization response against the request, and returns its code. */
export function readAuthorizationResponse(address: string, request: AuthorizationRequest): string {
  const parameters = responseParameters(address)
  for (const name of ['code', 'state', 'iss', 'error']) {
    if (parameters.getAll(name).length > 1) throw new AcquireError(`Duplicate parameter: ${name}`, 'parameterOnce')
  }

  // First whose response it is, before anything in it is used.
  const iss = parameters.get('iss')
  if (iss === null) {
    if (request.issParameterSupported) {
      throw new AcquireError('iss is missing, the server metadata says it\'s sent', 'issMissing')
    }
  } else if (request.issuer === '') {
    throw new AcquireError(`Response has iss ${JSON.stringify(iss)}. Enter the issuer in step 1 and sign in again.`, 'issMismatch')
  } else if (iss !== request.issuer) {
    throw new AcquireError(`iss is ${JSON.stringify(iss)}, expected ${JSON.stringify(request.issuer)}`, 'issMismatch')
  } else if (request.issParameterSupported === false) {
    throw new AcquireError('iss was sent, but the server metadata doesn\'t support it', 'issUnannounced')
  }

  const error = parameters.get('error')
  if (error !== null) {
    const description = parameters.get('error_description')
    throw new AcquireError(`${error}${description === null ? '' : `: ${description}`}`)
  }
  const code = parameters.get('code')
  if (!code) throw new AcquireError('No code found. Paste the full callback URL.')
  if (parameters.get('state') !== request.state) {
    throw new AcquireError('state doesn\'t match. Sign in again using the URL above.', 'stateReturned')
  }
  return code
}

function tokenParameters(request: AuthorizationRequest, code: string): URLSearchParams {
  const body = new URLSearchParams({
    grant_type: 'authorization_code', code, redirect_uri: request.redirectUri, code_verifier: request.codeVerifier,
  })
  if (request.authentication !== 'client_secret_basic') body.set('client_id', request.clientId)
  return body
}

/** RFC 6749 Section 2.3.1: the client identifier and the password are form-encoded before HTTP Basic joins them. */
const formEncode = (value: string): string => new URLSearchParams([['', value]]).toString().slice(1)

export type Shell = 'powershell' | 'bash'

/**
 * The token request as one command line. A secret is asked for when it runs,
 * so it is not in the command or the shell's history, and does not stay in a
 * variable of the shell. Every value is percent-encoded, a quotation mark
 * included, before it goes in quotes.
 */
export function tokenCommand(request: AuthorizationRequest, code: string, shell: Shell): string {
  const url = endpoint(request.tokenEndpoint, 'token endpoint').href.replaceAll("'", '%27')
  const body = tokenParameters(request, code).toString()
  const clientId = formEncode(request.clientId)
  if (shell === 'bash') {
    const curl = `curl -sS '${url}' -H 'Accept: application/json' --data '${body}'`
    if (request.authentication === 'client_secret_basic') return `${curl} --user '${clientId}'`
    return request.authentication === 'client_secret_post'
      ? `(printf 'Client secret: ' >&2; read -rs secret; echo >&2; printf %s "$secret" | ${curl} --data-urlencode client_secret@-)`
      : curl
  }
  const ask = "$secret = [uri]::EscapeDataString([Net.NetworkCredential]::new('', (Read-Host 'Client secret' -AsSecureString)).Password); "
  const send = `Invoke-RestMethod -Method Post -Uri '${url}' -ContentType 'application/x-www-form-urlencoded'`
  switch (request.authentication) {
    case 'none':
      return `${send} -Body '${body}' | ConvertTo-Json`
    case 'client_secret_post':
      return `& { ${ask}${send} -Body ('${body}&client_secret=' + $secret) | ConvertTo-Json }`
    case 'client_secret_basic':
      return `& { ${ask}${send} -Body '${body}' -Headers @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('${clientId}:' + $secret)) } | ConvertTo-Json }`
  }
}

function post(tokenEndpoint: URL, body: URLSearchParams, headers: Record<string, string> = {}): Promise<Response> {
  return fetch(tokenEndpoint, {
    method: 'POST',
    headers: { Accept: 'application/json', ...headers },
    body,
    credentials: 'omit',
    referrerPolicy: 'no-referrer',
    // A redirect would carry the code, and perhaps a secret, somewhere else.
    redirect: 'error',
    signal: AbortSignal.timeout(20_000),
  })
}

/**
 * Makes the token request from this page and returns the response body. A
 * browser sends a form to another site even where it may not read the answer,
 * which would spend the code. So a request without the code goes first, and
 * the code is only sent to a server whose answer could be read.
 */
export async function exchangeInBrowser(request: AuthorizationRequest, code: string, secret: string): Promise<string> {
  if (request.authentication !== 'none' && secret === '') throw new AcquireError('Enter the client secret')
  // Checked again here, where the code and the secret are sent.
  const tokenEndpoint = endpoint(request.tokenEndpoint, 'token endpoint')
  try {
    await post(tokenEndpoint, new URLSearchParams({ grant_type: 'authorization_code', client_id: request.clientId }))
  } catch {
    throw new AcquireError('Blocked by CORS or unreachable. The code wasn\'t sent. Use the terminal instead.')
  }
  const body = tokenParameters(request, code)
  if (request.authentication === 'client_secret_post') body.set('client_secret', secret)
  const headers: Record<string, string> = request.authentication === 'client_secret_basic'
    ? { Authorization: `Basic ${btoa(`${formEncode(request.clientId)}:${formEncode(secret)}`)}` }
    : {}
  let response: Response
  try {
    response = await post(tokenEndpoint, body, headers)
  } catch {
    throw new AcquireError('No readable response. Sign in again and use the terminal, the code may be used.', 'codeOnce')
  }
  return response.text()
}

const TOKENS = [['access_token', 'access token'], ['id_token', 'ID Token'], ['refresh_token', 'refresh token']] as const

export interface TokenResponse {
  tokens: CapturedToken[]
  /** Where the response came from, what it says besides the tokens, and what the reader has to fill in. */
  notes: string[]
}

/** The end of the JSON object that starts at a position, or -1 when it isn't closed. */
function objectEnd(text: string, start: number): number {
  let depth = 0
  let quoted = false
  for (let at = start; at < text.length; at += 1) {
    const character = text[at]
    if (quoted) {
      if (character === '\\') at += 1
      else if (character === '"') quoted = false
    } else if (character === '"') quoted = true
    else if (character === '{') depth += 1
    else if (character === '}' && (depth -= 1) === 0) return at + 1
  }
  return -1
}

/**
 * The token endpoint's JSON object in what was pasted, and its text. A terminal
 * prints it between other lines: PowerShell reports an error response as an
 * exception, with colour codes and the command around it.
 */
function findResponse(text: string): { response: JsonObject; text: string } | undefined {
  // A terminal can also break a long token over lines. JSON has no line break
  // inside a string, so none of them is part of a value.
  // eslint-disable-next-line no-control-regex
  const line = text.replace(/\u001b\[[\d;]*m/g, '').replace(/[\r\n]+/g, '')
  for (let start = line.indexOf('{'); start >= 0; start = line.indexOf('{', start + 1)) {
    const end = objectEnd(line, start)
    if (end < 0) continue
    const found = line.slice(start, end)
    try {
      const response: unknown = JSON.parse(found)
      if (isJsonObject(response)) return { response, text: found }
    } catch {
      // A brace of the command, not of the response.
    }
  }
  return undefined
}

/** The issuer an access token names, when it is a JWT that isn't bound to RFC 9068. */
function untypedIssuer(raw: string): string | undefined {
  const token = decodeToken(raw)
  if (token.format !== 'jws' || identifyProfile(token, 'access_token').id !== 'untyped-access-token') return undefined
  const iss = token.payload.value?.iss
  return typeof iss === 'string' ? iss : undefined
}

/** The tokens of a token response, with what this client expects of them. */
export function readTokenResponse(text: string, request: AuthorizationRequest): TokenResponse {
  const found = findResponse(text)
  if (!found) throw new AcquireError(`Token response isn't a JSON object: ${text.trim() || '(empty)'}`)
  const { response } = found
  if (typeof response.error === 'string') throw new AcquireError(`Token endpoint error: ${found.text}`)
  const { token_type: tokenType } = response
  const resource = new URL(request.signInUrl).searchParams.get('resource') ?? undefined
  const accessToken = response.access_token
  // Only RFC 9068 Section 4 makes iss the issuer from discovery. A server can
  // name another one in its other access tokens, so that is left to the reader.
  const named = typeof accessToken === 'string' ? untypedIssuer(accessToken) : undefined
  const differs = request.issuer !== '' && named !== undefined && named !== request.issuer
  const tokens = TOKENS.flatMap(([name, label]): CapturedToken[] => {
    const raw = response[name]
    if (typeof raw !== 'string' || raw === '') return []
    return [{
      raw, name, label: `${label} for ${request.clientId}`,
      tokenType: name === 'access_token' && typeof tokenType === 'string' ? tokenType : undefined,
      expectations: name === 'id_token'
        ? { issuer: request.issuer || undefined, audience: request.clientId, nonce: request.nonce }
        : name === 'access_token'
          // RFC 9068 Section 3 makes aud the resource that was asked for.
          ? { issuer: differs ? undefined : request.issuer || undefined, audience: resource }
          : undefined,
    }]
  })
  if (tokens.length === 0) throw new AcquireError(`No token in the response: ${found.text}`)
  const rest = Object.fromEntries(Object.entries(response).filter(([name]) => !TOKENS.some(([token]) => token === name)))
  return {
    tokens,
    notes: [
      `Token response from ${request.tokenEndpoint}: ${JSON.stringify(rest)}`,
      ...(differs ? [`Access token issuer is ${named}, server issuer is ${request.issuer}. Enter the issuer your API expects in Expected values.`] : []),
    ],
  }
}
