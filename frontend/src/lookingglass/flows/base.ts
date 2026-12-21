/**
 * Flow Executor Base
 * 
 * Base interface and utilities for all flow executors.
 * Each executor implements a specific OAuth 2.0 or OIDC flow per RFC.
 */

import type { DecodeCredentialAssurance, DecodeCredentialEvidence } from '../../utils/api'

// ============================================================================
// Types
// ============================================================================

export interface FlowExecutorConfig {
  /** Base URL for protocol endpoints (e.g., /oauth2 or /oidc) */
  baseUrl: string
  /** Client identifier */
  clientId: string
  /** Client secret (for confidential clients) */
  clientSecret?: string
  /** Redirect URI for authorization flows */
  redirectUri?: string
  /** Requested scopes */
  scopes: string[]
  /** Additional parameters specific to the flow */
  extraParams?: Record<string, string>
  /** Looking Glass session ID for wire capture */
  captureSessionId?: string
  /** Owner capability for owner-only Looking Glass actions */
  captureSessionToken?: string
}

export interface FlowExecutorState {
  /** Unique execution ID */
  executionId: string
  /** Flow type being executed */
  flowType: string
  /** Current status */
  status: 'idle' | 'executing' | 'awaiting_user' | 'completed' | 'error'
  /** Current step in the flow */
  currentStep: string
  /** All captured HTTP exchanges */
  exchanges: CapturedExchange[]
  /** Timeline of events */
  events: FlowEvent[]
  /** Tokens received */
  tokens: {
    accessToken?: string
    idToken?: string
    refreshToken?: string
    clientAssertion?: string
    /** DPoP proof JWT (RFC 9449 Section 4.2) sent alongside the token request. */
    dpopProof?: string
    tokenType?: string
    expiresIn?: number
    scope?: string
  }
  /** Decoded token payloads */
  decodedTokens: DecodedToken[]
  /** VC-specific artifacts captured during execution */
  vcArtifacts: VCArtifact[]
  /** Security parameters used */
  securityParams: {
    state?: string
    nonce?: string
    requestId?: string
    codeVerifier?: string
    codeChallenge?: string
    deviceCode?: string
    userCode?: string
    verificationUri?: string
    verificationUriComplete?: string
    transactionId?: string
    deferredAccessToken?: string
    /** Opaque poll target for issuer-observed async lifecycles (e.g. OID4VCI issuer-initiated status_uri). */
    statusUri?: string
    /** Epoch milliseconds after which the status_uri context is considered expired, as a string. */
    statusDeadline?: string
    /** Wallet-reported issuer authorization URL when authorization_required is returned. */
    authorizationUrl?: string
    /** Credential issuer identifier from wallet import / offer review. */
    credentialIssuer?: string
  }
  /** Error details if any */
  error?: {
    code: string
    description: string
    uri?: string
  }
}

export interface CapturedExchange {
  id: string
  timestamp: Date
  /** RFC section reference */
  rfcReference?: string
  /** Step description */
  step: string
  request: {
    method: string
    url: string
    headers: Record<string, string>
    body?: Record<string, string> | string
  }
  response?: {
    status: number
    statusText: string
    headers: Record<string, string>
    body: unknown
    duration: number
  }
}

export interface FlowEvent {
  id: string
  timestamp: Date
  type: 'info' | 'request' | 'response' | 'token' | 'crypto' | 'security' | 'user_action' | 'error' | 'rfc'
  title: string
  description: string
  /** RFC section this event relates to */
  rfcReference?: string
  data?: Record<string, unknown>
  /** Flow phase this event belongs to (auto-set from currentStep) */
  phase?: string
}

export interface DecodedToken {
  type: 'access_token' | 'id_token' | 'refresh_token' | 'client_assertion' | 'dpop_proof' | 'set'
  raw: string
  header?: Record<string, unknown>
  payload?: Record<string, unknown>
  signature?: string
  isValid?: boolean
  validationErrors?: string[]
}

export type VCArtifactType =
  | 'credential_offer'
  | 'credential_offer_reference'
  | 'proof_jwt'
  | 'credential'
  | 'request_object'
  | 'authorization_request'
  | 'wallet_handoff'
  | 'wallet_lifecycle'
  | 'vp_token'
  | 'verification_result'
  | 'deferred_status'

export interface VCArtifact {
  id: string
  type: VCArtifactType
  title: string
  format?: string
  rfcReference?: string
  raw?: string
  json?: Record<string, unknown> | unknown[]
  metadata?: Record<string, unknown>
  timestamp: Date
}

/**
 * Result of decoding a just-issued credential through
 * POST /lookingglass/decode/credential, stored under
 * VCArtifact.metadata.credentialInspection. Shared between the flow that
 * produces it (oid4vci-pre-authorized's captureCredential) and the
 * inspector that consumes it (VCInspector), so the two cannot drift apart
 * on the shape of "decoded" vs "the call itself failed" -- a decode
 * failure (network error, non-2xx, timeout, or malformed body) must render
 * as an explicit failure state, never a silent fallback to the pre-decode
 * raw-blob-only view.
 */
export type CredentialInspectionMetadata =
  | {
      status: 'decoded'
      evidence: DecodeCredentialEvidence
      assurance: DecodeCredentialAssurance
    }
  | {
      status: 'decode_failed'
      reason: string
    }

/**
 * An authorization response as the redirection endpoint received it: the
 * query and fragment components of the redirect, before any decoding.
 */
export interface AuthorizationResponse {
  query: string
  fragment: string
}

export type FlowStateListener = (state: FlowExecutorState) => void

/**
 * Where the OpenID Provider publishes its configuration. OpenID Connect
 * Discovery 1.0 Section 4 forms the path by appending
 * /.well-known/openid-configuration to the Issuer. This OP's Issuer is the
 * origin, not the /oidc prefix its endpoints sit under.
 */
export const PROVIDER_CONFIGURATION_URL = '/.well-known/openid-configuration'

// ============================================================================
// Base Executor Class
// ============================================================================

export abstract class FlowExecutorBase {
  protected config: FlowExecutorConfig
  protected state: FlowExecutorState
  protected listeners: Set<FlowStateListener> = new Set()
  protected abortController: AbortController | null = null
  /**
   * What the client keeps about the authorization server it sends the
   * authorization request to, read from that server's metadata. RFC 9207
   * Section 2.4: "clients MUST retain state about whether each authorization
   * server supports the iss parameter."
   */
  protected authorizationServer: { issuer: string; issParameterSupported: boolean } | null = null

  /** Flow type identifier (e.g., 'authorization_code', 'client_credentials') */
  abstract readonly flowType: string
  /** Human readable name */
  abstract readonly flowName: string
  /** RFC reference */
  abstract readonly rfcReference: string

  constructor(config: FlowExecutorConfig) {
    this.config = config
    this.state = this.createInitialState()
  }

  protected createInitialState(): FlowExecutorState {
    return {
      executionId: crypto.randomUUID(),
      flowType: this.flowType,
      status: 'idle',
      currentStep: 'Initialized',
      exchanges: [],
      events: [],
      tokens: {},
      decodedTokens: [],
      vcArtifacts: [],
      securityParams: {},
    }
  }

  /** Subscribe to state changes */
  subscribe(listener: FlowStateListener): () => void {
    this.listeners.add(listener)
    listener(this.state)
    return () => this.listeners.delete(listener)
  }

  /** Update state and notify listeners */
  protected updateState(updates: Partial<FlowExecutorState>): void {
    this.state = { ...this.state, ...updates }
    this.listeners.forEach(listener => listener(this.state))
  }

  /** Add an event to the timeline */
  protected addEvent(event: Omit<FlowEvent, 'id' | 'timestamp' | 'phase'>): void {
    const fullEvent: FlowEvent = {
      ...event,
      id: crypto.randomUUID(),
      timestamp: new Date(),
      phase: this.state.currentStep,
    }
    this.updateState({
      events: [...this.state.events, fullEvent],
    })
  }

  /** Add a captured HTTP exchange */
  protected addExchange(exchange: Omit<CapturedExchange, 'id' | 'timestamp'>): CapturedExchange {
    const fullExchange: CapturedExchange = {
      ...exchange,
      id: crypto.randomUUID(),
      timestamp: new Date(),
    }
    this.updateState({
      exchanges: [...this.state.exchanges, fullExchange],
    })
    return fullExchange
  }

  /** Inject a VC artifact from outside the executor (e.g. wallet lifecycle events). */
  public injectVCArtifact(artifact: Omit<VCArtifact, 'id' | 'timestamp'>): VCArtifact {
    return this.addVCArtifact(artifact)
  }

  /** Add a VC artifact (request objects, credentials, handoff payloads, policy evidence). */
  protected addVCArtifact(artifact: Omit<VCArtifact, 'id' | 'timestamp'>): VCArtifact {
    const fullArtifact: VCArtifact = {
      ...artifact,
      id: crypto.randomUUID(),
      timestamp: new Date(),
    }
    this.updateState({
      vcArtifacts: [...this.state.vcArtifacts, fullArtifact],
    })
    return fullArtifact
  }

  protected withCaptureHeaders(headers?: Record<string, string>): Record<string, string> {
    const merged: Record<string, string> = {
      ...(headers || {}),
    }
    if (this.config.captureSessionId) {
      merged['X-Looking-Glass-Session'] = this.config.captureSessionId
    }
    return merged
  }

  protected withCaptureQuery(url: string): string {
    if (!this.config.captureSessionId) {
      return url
    }
    const [base, hash] = url.split('#')
    const parsed = new URL(base, window.location.origin)
    parsed.searchParams.set('lg_session', this.config.captureSessionId)
    return hash ? `${parsed.toString()}#${hash}` : parsed.toString()
  }

  /** Make an HTTP request and capture it */
  protected async makeRequest(
    method: string,
    url: string,
    options: {
      headers?: Record<string, string>
      body?: Record<string, string> | string
      step: string
      rfcReference?: string
    }
  ): Promise<{ response: Response; data: unknown; exchange: CapturedExchange }> {
    const headers = this.withCaptureHeaders(options.headers)

    let bodyStr: string | undefined
    if (options.body) {
      if (typeof options.body === 'object') {
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
        bodyStr = new URLSearchParams(options.body).toString()
      } else {
        bodyStr = options.body
      }
    }

    // Create exchange record
    const exchange = this.addExchange({
      step: options.step,
      rfcReference: options.rfcReference,
      request: {
        method,
        url,
        headers,
        body: options.body,
      },
    })

    this.addEvent({
      type: 'request',
      title: `${method} ${new URL(url, window.location.origin).pathname}`,
      description: options.step,
      rfcReference: options.rfcReference,
      data: {
        method,
        url,
        hasBody: !!options.body,
        exchangeId: exchange.id,
      },
    })

    const startTime = Date.now()

    const response = await fetch(url, {
      method,
      headers,
      body: bodyStr,
      signal: this.abortController?.signal,
    })

    const duration = Date.now() - startTime
    let data: unknown

    const contentType = response.headers.get('content-type')
    if (contentType?.includes('application/json')) {
      data = await response.json()
    } else {
      data = await response.text()
    }

    // Update exchange with response
    exchange.response = {
      status: response.status,
      statusText: response.statusText,
      headers: Object.fromEntries(response.headers.entries()),
      body: data,
      duration,
    }

    // Update the exchange in state
    this.updateState({
      exchanges: this.state.exchanges.map(e => 
        e.id === exchange.id ? exchange : e
      ),
    })

    this.addEvent({
      type: 'response',
      title: `${response.status} ${response.statusText}`,
      description: `Response received in ${duration}ms`,
      data: {
        status: response.status,
        duration,
        hasBody: !!data,
        exchangeId: exchange.id,
      },
    })

    return { response, data, exchange }
  }

  /**
   * Reads the metadata of the authorization server at config.baseUrl before
   * the authorization request is sent, and keeps its issuer and
   * authorization_response_iss_parameter_supported for
   * validateAuthorizationResponseIssuer. The OpenID Provider publishes OpenID
   * Provider Metadata; the OAuth 2.0 authorization server publishes RFC 8414
   * metadata.
   */
  protected async loadAuthorizationServerMetadata(): Promise<Record<string, unknown>> {
    this.authorizationServer = null
    const openIDProvider = this.config.baseUrl.endsWith('/oidc')
    const url = openIDProvider
      ? PROVIDER_CONFIGURATION_URL
      : `${this.config.baseUrl}/.well-known/oauth-authorization-server`
    const { response, data } = await this.makeRequest('GET', url, {
      step: 'Authorization Server Metadata Request',
      rfcReference: openIDProvider ? 'OIDC Discovery 1.0 Section 4' : 'RFC 8414 Section 3',
    })

    const metadata = response.ok && typeof data === 'object' && data !== null
      ? data as Record<string, unknown>
      : null
    if (!metadata || typeof metadata.issuer !== 'string' || metadata.issuer === '') {
      // RFC 9207 Section 2.4: "clients that interact with authorization
      // servers supporting OAuth metadata [RFC8414] MUST compare the iss
      // parameter value to the issuer value in the server's metadata
      // document." Without that document there is no value to compare with.
      throw new Error(
        `Authorization server metadata unavailable: GET ${url} answered ${response.status} without an issuer, ` +
        'so there is no issuer identifier to compare the iss parameter of the authorization response with (RFC 9207 Section 2.4)'
      )
    }

    // RFC 9207 Section 3: "If omitted, the default value is false."
    const issParameterSupported = metadata.authorization_response_iss_parameter_supported === true
    this.authorizationServer = { issuer: metadata.issuer, issParameterSupported }

    this.addEvent({
      type: 'security',
      title: 'Authorization Server Issuer Recorded',
      description: issParameterSupported
        ? 'The metadata announces the iss parameter: the authorization response must carry iss, equal to this issuer'
        : 'The metadata does not announce the iss parameter: an authorization response that carries iss is discarded',
      rfcReference: 'RFC 9207 Section 3',
      data: {
        issuer: metadata.issuer,
        authorization_response_iss_parameter_supported: metadata.authorization_response_iss_parameter_supported,
      },
    })

    return metadata
  }

  /**
   * Applies RFC 9207 Section 2.4 to an authorization response, success or
   * error. Call it before code, tokens, state or error are read: "For error
   * responses, clients MUST NOT assume that the error originates from the
   * intended authorization server." Throws when the response is rejected.
   *
   * idToken is the ID Token the authorization endpoint returned, when the
   * response type returns one.
   */
  protected validateAuthorizationResponseIssuer(received: AuthorizationResponse, idToken?: string): void {
    const server = this.authorizationServer
    if (!server) {
      throw new Error('Authorization server metadata was not read before the authorization response arrived (RFC 9207 Section 2.4)')
    }

    // "Clients MUST then decode the value from its
    // "application/x-www-form-urlencoded" form according to Appendix B of
    // [RFC6749]". URLSearchParams applies that decoding. Every iss the
    // response carries is read, from whichever component carried it.
    const fragment = received.fragment.startsWith('#') ? received.fragment.slice(1) : received.fragment
    const issValues = [
      ...new URLSearchParams(received.query).getAll('iss'),
      ...new URLSearchParams(fragment).getAll('iss'),
    ]
    const idTokenIss = idToken === undefined ? undefined : this.decodeJwt(idToken, 'id_token').payload?.iss

    const evidence: Record<string, unknown> = {
      received: issValues.length === 1 ? issValues[0] : issValues,
      expected: server.issuer,
      authorization_response_iss_parameter_supported: server.issParameterSupported,
      ...(idToken === undefined ? {} : { id_token_iss: idTokenIss }),
      response: received,
    }
    const reject = (description: string, rfcReference = 'RFC 9207 Section 2.4'): never => {
      this.addEvent({
        type: 'error',
        title: 'Authorization Response Rejected',
        description,
        rfcReference,
        data: evidence,
      })
      throw new Error(description)
    }

    if (issValues.length === 0) {
      // "Clients MUST reject authorization responses without the iss
      // parameter from authorization servers that do support the parameter
      // according to the client's configuration."
      if (server.issParameterSupported) {
        reject(
          'Authorization response rejected: it carries no iss parameter, and the authorization server metadata ' +
          'sets authorization_response_iss_parameter_supported to true (RFC 9207 Section 2.4)'
        )
      }
      this.addEvent({
        type: 'security',
        title: 'iss Parameter Not Announced',
        description: 'The authorization server metadata does not announce iss and the response carries none, so there is no issuer identifier to compare',
        rfcReference: 'RFC 9207 Section 2.4',
        data: evidence,
      })
      return
    }

    // "Clients SHOULD discard authorization responses with the iss parameter
    // from authorization servers that do not indicate their support for the
    // parameter."
    if (!server.issParameterSupported) {
      reject(
        `Authorization response discarded: it carries iss "${issValues[0]}", and the authorization server metadata ` +
        'does not set authorization_response_iss_parameter_supported to true (RFC 9207 Section 2.4)'
      )
    }

    // "This comparison MUST use simple string comparison as defined in
    // Section 6.2.1 of [RFC3986]." Nothing is trimmed, lowercased or
    // normalised on either side.
    const mismatched = issValues.find(value => value !== server.issuer)
    if (mismatched !== undefined) {
      reject(
        `Authorization response rejected: iss "${mismatched}" is not the issuer "${server.issuer}" ` +
        'of the authorization server the request was sent to (RFC 9207 Section 2.4)'
      )
    }

    // RFC 9207 Section 2.4: "the value in the iss parameter MUST always be
    // identical to the iss claim in the ID Token." Section 4: "if a client
    // receives an authorization response that contains multiple issuer
    // identifiers, the client MUST reject the response if these issuer
    // identifiers do not match."
    if (idToken !== undefined && idTokenIss !== server.issuer) {
      reject(
        `Authorization response rejected: the iss parameter "${server.issuer}" and the ID Token iss claim ` +
        `${typeof idTokenIss === 'string' ? `"${idTokenIss}"` : '(absent)'} are not identical (RFC 9207 Section 2.4 and Section 4)`,
        'RFC 9207 Section 4'
      )
    }

    this.addEvent({
      type: 'security',
      title: 'iss Parameter Validated',
      description: idToken === undefined
        ? 'iss equals the issuer in the authorization server metadata, by simple string comparison'
        : 'iss equals the issuer in the authorization server metadata and the iss claim of the ID Token, by simple string comparison',
      rfcReference: 'RFC 9207 Section 2.4',
      data: evidence,
    })
  }

  /** Decode a JWT token */
  protected decodeJwt(token: string, type: DecodedToken['type']): DecodedToken {
    const decoded: DecodedToken = {
      type,
      raw: token,
    }

    try {
      const parts = token.split('.')
      if (parts.length === 3) {
        decoded.header = JSON.parse(atob(parts[0].replace(/-/g, '+').replace(/_/g, '/')))
        decoded.payload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')))
        decoded.signature = parts[2]

        const validationErrors: string[] = []
        const payload = decoded.payload as Record<string, unknown>

        // Check expiration
        if (payload.exp && typeof payload.exp === 'number') {
          if (payload.exp * 1000 < Date.now()) {
            validationErrors.push('Token is expired')
          }
        }

        // Check nonce for ID tokens
        if (type === 'id_token' && this.state.securityParams.nonce) {
          if (payload.nonce !== this.state.securityParams.nonce) {
            validationErrors.push(`Nonce mismatch`)
          }
        }

        decoded.isValid = validationErrors.length === 0
        decoded.validationErrors = validationErrors
      } else {
        // Might be an opaque token
        decoded.isValid = true
      }
    } catch {
      decoded.isValid = false
      decoded.validationErrors = ['Failed to decode token']
    }

    return decoded
  }

  /** Process token response from token endpoint */
  protected processTokenResponse(data: Record<string, unknown>): void {
    const tokens: FlowExecutorState['tokens'] = { ...this.state.tokens }
    const decodedTokens: DecodedToken[] = [...this.state.decodedTokens]

    if (typeof data.access_token === 'string') {
      tokens.accessToken = data.access_token
      const decoded = this.decodeJwt(data.access_token, 'access_token')
      decodedTokens.push(decoded)

      this.addEvent({
        type: 'token',
        title: 'Access Token Received',
        description: decoded.payload ? 'JWT access token decoded' : 'Opaque access token received',
        data: decoded.payload ? { claims: Object.keys(decoded.payload) } : undefined,
      })
    }

    if (typeof data.id_token === 'string') {
      tokens.idToken = data.id_token
      const decoded = this.decodeJwt(data.id_token, 'id_token')
      decodedTokens.push(decoded)

      this.addEvent({
        type: 'token',
        title: 'ID Token Received (OIDC)',
        description: decoded.isValid ? 'ID token validated' : 'ID token has validation errors',
        rfcReference: 'OIDC Core 1.0 Section 2',
        data: {
          claims: decoded.payload ? Object.keys(decoded.payload) : [],
          isValid: decoded.isValid,
        },
      })
    }

    if (typeof data.refresh_token === 'string') {
      tokens.refreshToken = data.refresh_token
      const decoded = this.decodeJwt(data.refresh_token, 'refresh_token')
      decodedTokens.push(decoded)

      this.addEvent({
        type: 'token',
        title: 'Refresh Token Received',
        description: 'Can be used to obtain new access tokens',
        rfcReference: 'RFC 6749 Section 1.5',
      })
    }

    if (typeof data.token_type === 'string') {
      tokens.tokenType = data.token_type
    }
    if (typeof data.expires_in === 'number') {
      tokens.expiresIn = data.expires_in
    }
    if (typeof data.scope === 'string') {
      tokens.scope = data.scope
    }

    this.updateState({ tokens, decodedTokens })
  }

  /** Abstract method - each flow implements its own execution */
  abstract execute(): Promise<void>

  /** Abort the current execution */
  abort(): void {
    this.abortController?.abort()
    this.updateState({ status: 'idle' })
  }

  /** Reset to initial state */
  reset(): void {
    this.abort()
    this.state = this.createInitialState()
    this.listeners.forEach(listener => listener(this.state))
  }

  /** Get current state */
  getState(): FlowExecutorState {
    return this.state
  }
}

// ============================================================================
// Utility Functions
// ============================================================================

/** Generate cryptographically secure random string */
export function generateSecureRandom(length: number): string {
  const array = new Uint8Array(length)
  crypto.getRandomValues(array)
  return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('')
}

/** Generate PKCE code verifier (RFC 7636) */
export function generateCodeVerifier(): string {
  const array = new Uint8Array(32)
  crypto.getRandomValues(array)
  return base64UrlEncode(array)
}

/** Generate PKCE code challenge from verifier (RFC 7636) */
export async function generateCodeChallenge(verifier: string): Promise<string> {
  const encoder = new TextEncoder()
  const data = encoder.encode(verifier)
  const hash = await crypto.subtle.digest('SHA-256', data)
  return base64UrlEncode(new Uint8Array(hash))
}

/**
 * The Authorization header value for HTTP Basic client authentication. RFC
 * 6749 Section 2.3.1: "The client identifier is encoded using the
 * "application/x-www-form-urlencoded" encoding algorithm per Appendix B, and
 * the encoded value is used as the username; the client password is encoded
 * using the same algorithm and used as the password." URLSearchParams
 * serializes with that algorithm, UTF-8 first, so a colon, "+" or "%" in
 * either value survives the trip.
 */
export function basicClientAuthorization(clientId: string, clientSecret: string): string {
  const formEncode = (value: string) => new URLSearchParams({ value }).toString().slice('value='.length)
  return `Basic ${btoa(`${formEncode(clientId)}:${formEncode(clientSecret)}`)}`
}

/** Base64 URL encode */
function base64UrlEncode(buffer: Uint8Array): string {
  let binary = ''
  for (const byte of buffer) {
    binary += String.fromCharCode(byte)
  }
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
}


