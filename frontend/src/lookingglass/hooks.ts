/**
 * Looking Glass React Hooks
 * 
 * Provides React hooks for integrating with the Looking Glass engine.
 */

import { useState, useEffect, useCallback, useMemo, useRef } from 'react'
import { useWebSocket } from '../hooks/useWebSocket'
import { flowRegistry, getActorsForFlow } from './registry'
import {
  DEFAULT_CONFIG,
  type LookingGlassProtocol,
  type LookingGlassFlow,
  type LookingGlassSession,
  type LookingGlassEvent,
  type LookingGlassEventType,
  type LookingGlassConfig,
  type LookingGlassActor,
  type WireCapturedExchange,
} from './types'
import { normalizeWireExchange } from './wire'

/**
 * Hook to load all available protocols
 */
export function useProtocols() {
  const [protocols, setProtocols] = useState<LookingGlassProtocol[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<Error | null>(null)

  useEffect(() => {
    setLoading(true)
    flowRegistry.loadAllProtocols()
      .then(setProtocols)
      .catch(setError)
      .finally(() => setLoading(false))
  }, [])

  return { protocols, loading, error }
}

/**
 * Hook to load a specific protocol
 */
export function useProtocol(protocolId: string | null) {
  const [protocol, setProtocol] = useState<LookingGlassProtocol | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<Error | null>(null)

  useEffect(() => {
    if (!protocolId) {
      setProtocol(null)
      return
    }

    setLoading(true)
    flowRegistry.loadProtocol(protocolId)
      .then(setProtocol)
      .catch(setError)
      .finally(() => setLoading(false))
  }, [protocolId])

  return { protocol, loading, error }
}

/**
 * Hook to load flows for a protocol
 */
export function useFlows(protocolId: string | null) {
  const [flows, setFlows] = useState<LookingGlassFlow[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<Error | null>(null)

  useEffect(() => {
    if (!protocolId) {
      setFlows([])
      return
    }

    setLoading(true)
    flowRegistry.getFlows(protocolId)
      .then(setFlows)
      .catch(setError)
      .finally(() => setLoading(false))
  }, [protocolId])

  return { flows, loading, error }
}

/**
 * Hook to load a specific flow
 */
export function useFlow(protocolId: string | null, flowId: string | null) {
  const [flow, setFlow] = useState<LookingGlassFlow | null>(null)
  const [actors, setActors] = useState<LookingGlassActor[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<Error | null>(null)

  useEffect(() => {
    if (!protocolId || !flowId) {
      setFlow(null)
      setActors([])
      return
    }

    setLoading(true)
    flowRegistry.getFlow(protocolId, flowId)
      .then(f => {
        setFlow(f)
        if (f) {
          setActors(getActorsForFlow(f))
        }
      })
      .catch(setError)
      .finally(() => setLoading(false))
  }, [protocolId, flowId])

  return { flow, actors, loading, error }
}

/**
 * Hook for managing a Looking Glass session
 */
export function useLookingGlassSession(
  sessionId: string | null,
  ownerToken: string | null,
  config: Partial<LookingGlassConfig> = {}
) {
  const mergedConfig = useMemo(() => ({ ...DEFAULT_CONFIG, ...config }), [config])
  
  const [session, setSession] = useState<LookingGlassSession | null>(null)
  const [events, setEvents] = useState<LookingGlassEvent[]>([])
  const [wireExchanges, setWireExchanges] = useState<WireCapturedExchange[]>([])
  const [currentStepIndex, setCurrentStepIndex] = useState(0)
  const eventsRef = useRef<LookingGlassEvent[]>([])
  const eventIdsRef = useRef<Set<string>>(new Set())
  const wireExchangeIdsRef = useRef<Set<string>>(new Set())

  // WebSocket URL for the session
  const wsUrl = sessionId ? `/ws/lookingglass/${sessionId}` : null
  const wsProtocols = useMemo(
    () => ownerToken
      ? ['protocolsoup-lookingglass-v1', `protocolsoup-lookingglass-owner.${ownerToken}`]
      : undefined,
    [ownerToken],
  )

  useEffect(() => {
    setEvents([])
    setWireExchanges([])
    setCurrentStepIndex(0)
    eventsRef.current = []
    eventIdsRef.current = new Set()
    wireExchangeIdsRef.current = new Set()
  }, [sessionId])

  // Handle incoming WebSocket messages
  const handleMessage = useCallback((message: string) => {
    const chunks = message.split('\n').filter(Boolean)
    for (const chunk of chunks) {
      try {
        const parsed = JSON.parse(chunk) as {
          type?: string
          payload?: Record<string, unknown>
        }
        const messageType = parsed.type || ''
        const payload = (parsed.payload || parsed) as Record<string, unknown>

        if (messageType === 'session.info') {
          const sessionInfo = payload as Record<string, unknown>
          setSession({
            id: String(sessionInfo.id || sessionId || ''),
            protocolId: String(sessionInfo.protocol_id || ''),
            flowId: String(sessionInfo.flow_id || ''),
            state: (sessionInfo.state as LookingGlassSession['state']) || 'active',
            events: [],
            currentStep: 0,
            metadata: {},
            createdAt: sessionInfo.created_at ? new Date(String(sessionInfo.created_at)) : new Date(),
            updatedAt: sessionInfo.created_at ? new Date(String(sessionInfo.created_at)) : new Date(),
          })
          continue
        }

        const eventType = (payload.type || messageType) as LookingGlassEventType || 'flow.step'
        const eventId = String(payload.id || crypto.randomUUID())
        if (eventIdsRef.current.has(eventId)) {
          continue
        }
        eventIdsRef.current.add(eventId)

        const event: LookingGlassEvent = {
          id: eventId,
          sessionId: sessionId || '',
          timestamp: payload.timestamp ? new Date(String(payload.timestamp)) : new Date(),
          type: eventType,
          title: String(payload.title || 'Event'),
          description: payload.description ? String(payload.description) : undefined,
          stepId: payload.step_id ? String(payload.step_id) : undefined,
          status: inferEventStatus(eventType),
          data: payload.data as Record<string, unknown> | undefined,
          annotations: payload.annotations as LookingGlassEvent['annotations'],
          duration: typeof payload.duration === 'number' ? payload.duration : undefined,
        }

        setEvents(prev => {
          const updated = [event, ...prev].slice(0, mergedConfig.maxEvents)
          eventsRef.current = updated
          return updated
        })

        if (event.type === 'flow.step' && event.data?.step !== undefined) {
          setCurrentStepIndex(Number(event.data.step))
        }

        if (event.type === 'http.exchange' && event.data?.exchange) {
          const exchange = normalizeWireExchange(event.data.exchange)
          if (exchange && !wireExchangeIdsRef.current.has(exchange.id)) {
            wireExchangeIdsRef.current.add(exchange.id)
            setWireExchanges(prev => [exchange, ...prev].slice(0, mergedConfig.maxEvents))
          }
        }
      } catch {
        // Ignore malformed message chunks
      }
    }
  }, [sessionId, mergedConfig.maxEvents])

  const { connected, send } = useWebSocket(wsUrl, {
    onMessage: handleMessage,
    reconnect: true,
    reconnectInterval: 3000,
    maxReconnectAttempts: 10,
    protocols: wsProtocols,
  })

  // Clear events
  const clearEvents = useCallback(() => {
    setEvents([])
    setWireExchanges([])
    eventsRef.current = []
    eventIdsRef.current = new Set()
    wireExchangeIdsRef.current = new Set()
    setCurrentStepIndex(0)
  }, [])

  // Send a command to the session
  const sendCommand = useCallback((command: string, data?: Record<string, unknown>) => {
    send(JSON.stringify({ command, ...data }))
  }, [send])

  return {
    session,
    events,
    wireExchanges,
    currentStepIndex,
    connected,
    clearEvents,
    sendCommand,
    config: mergedConfig,
  }
}

/**
 * Infer event status from parsed data
 */
function inferEventStatus(eventType: string): LookingGlassEvent['status'] {
  if (eventType.includes('error')) return 'error'
  if (eventType.includes('warning')) return 'warning'
  if (eventType.includes('pending')) return 'pending'
  return 'success'
}

/**
 * Hook for Looking Glass configuration
 */
export function useLookingGlassConfig(initialConfig: Partial<LookingGlassConfig> = {}) {
  const [config, setConfig] = useState<LookingGlassConfig>({
    ...DEFAULT_CONFIG,
    ...initialConfig,
  })

  const updateConfig = useCallback((updates: Partial<LookingGlassConfig>) => {
    setConfig(prev => ({ ...prev, ...updates }))
  }, [])

  return { config, updateConfig }
}

// ============================================================================
// Real Flow Executor Hook
// ============================================================================

import {
  createFlowExecutor,
  getFlowInfo,
  getFlowRequirements,
  type FlowExecutorBase,
  type FlowExecutorState,
  type ExecutorFactoryConfig,
  type ClientCredentialsAccessTokenMode,
  type ClientCredentialsAuthMethod,
  type VCArtifact,
} from './flows'

export interface UseRealFlowExecutorOptions {
  /** Protocol ID (oauth2, oidc) */
  protocolId: string | null
  /** Flow ID from the backend */
  flowId: string | null
  /** Issuer Identifier of the OpenID Provider the client is configured with */
  openIDProviderIssuer: string
  /** Issuer of the SSF Transmitter the stream lab is configured with */
  ssfTransmitterIssuer: string
  /** Client ID */
  clientId: string
  /** Client secret (for confidential client flows) */
  clientSecret?: string
  /** Authentication method for the client_credentials flow */
  clientCredentialsAuthMethod?: ClientCredentialsAuthMethod
  /** Bearer or DPoP access-token protection for the client_credentials flow */
  clientCredentialsAccessTokenMode?: ClientCredentialsAccessTokenMode
  /** Canonical absolute AS token endpoint for DPoP htu binding */
  clientCredentialsTokenEndpoint?: string
  /** Redirect URI */
  redirectUri: string
  /** Scopes */
  scopes: string[]
  /** Refresh token (for refresh-token flow) */
  refreshToken?: string
  /** Token to introspect or revoke */
  token?: string
  /** Access token (for UserInfo endpoint) */
  accessToken?: string
  /** ID Token issued with that access token (for UserInfo endpoint) */
  idToken?: string
  /** OID4VCI credential configuration override */
  oid4vciCredentialConfigurationID?: string
  /** OID4VCI credential format override */
  oid4vciCredentialFormat?: string
  /** OID4VCI issuer-initiated: external wallet credential_offer_endpoint to deliver the offer to */
  oid4vciWalletOfferEndpoint?: string
  /** OID4VP dcql_query JSON override (advanced editor) */
  oid4vpDCQLQueryJSON?: string
  /** OID4VP scope alias override (mutually exclusive with dcql_query) */
  oid4vpScopeAlias?: string
  /** OID4VP verifier client_id override */
  oid4vpClientID?: string
  /** Client Identifier Prefix the OID4VP verifier is asked to use */
  oid4vpClientIDPrefix?: string
  /** Create the OID4VP request under the HAIP profile */
  oid4vpHaip?: boolean
  /** OID4VP request_uri_method override ('get' or 'post') */
  oid4vpRequestURIMethod?: string
  /** Looking Glass link that selects the OID4VP flow and its options again */
  oid4vpReturnPath?: string
  /** Looking Glass session ID for wire capture */
  lookingGlassSessionId?: string
  /** Owner capability for owner-only Looking Glass actions */
  lookingGlassSessionToken?: string
}

export interface RealFlowExecutorResult {
  /** Current execution state */
  state: FlowExecutorState | null
  /** Execute the flow */
  execute: () => Promise<void>
  /** Abort execution */
  abort: () => void
  /** Reset to initial state */
  reset: () => void
  /** Inject a VC artifact from outside the executor (e.g. wallet lifecycle events). */
  injectVCArtifact: (artifact: Omit<VCArtifact, 'id' | 'timestamp'>) => void
  /** Whether currently executing */
  isExecuting: boolean
  /** Flow info */
  flowInfo: {
    supported: boolean
    description: string
    rfcReference: string
    requiresUserInteraction: boolean
  } | null
  /** What this flow requires */
  requirements: {
    requiresClientSecret: boolean
    requiresRefreshToken: boolean
  }
  /** Error message if flow not supported */
  error: string | null
}

/**
 * Map backend flow IDs to executor flow IDs
 */
function mapFlowId(protocolId: string | null, backendFlowId: string | null): string | null {
  if (!backendFlowId) return null

  // Normalize the flow ID (replace underscores with hyphens, lowercase)
  const normalizedId = backendFlowId.toLowerCase().replace(/_/g, '-')

  console.log('[FlowMapping] Protocol:', protocolId, 'Flow:', backendFlowId, '→ Normalized:', normalizedId)

  // Handle OIDC-prefixed flow IDs from backend (e.g., oidc_authorization_code → oidc-authorization-code)
  if (normalizedId.startsWith('oidc-')) {
    const oidcFlow = normalizedId.replace('oidc-', '')
    switch (oidcFlow) {
      case 'authorization-code':
        return 'oidc-authorization-code'
      case 'implicit':
        return 'oidc-implicit'
      case 'hybrid':
        return 'oidc-hybrid'
    }
  }

  // Protocol-specific mappings for OIDC protocol
  if (protocolId === 'oidc') {
    switch (normalizedId) {
      case 'interaction-code':
        // Interaction code flow - comprehensive OIDC flow with discovery, PKCE, nonce
        return 'interaction-code'
      case 'authorization-code':
      case 'authorization-code-pkce':
        return 'oidc-authorization-code'
      case 'implicit':
        return 'oidc-implicit'
      case 'hybrid':
      case 'code-id-token':
      case 'code-token':
        return 'oidc-hybrid'
      // Don't break - allow fallthrough for flows like client-credentials that work in OIDC too
    }
  }

  // SAML 2.0 mappings
  if (protocolId === 'saml') {
    switch (normalizedId) {
      case 'sp-initiated-sso':
      case 'sp-sso':
        return 'saml-sp-sso'
      case 'sp-initiated-sso-redirect':
        return 'saml-sp-sso-redirect'
      case 'idp-initiated-sso':
      case 'idp-sso':
        return 'saml-idp-sso'
      case 'single-logout':
      case 'slo':
      case 'logout':
        return 'saml-logout'
      case 'single-logout-redirect':
        return 'saml-logout-redirect'
      case 'idp-initiated-logout':
      case 'idp-logout':
        return 'saml-idp-logout'
      default:
        // Fall through to default handling
    }
  }

  // SPIFFE/SPIRE mappings
  if (protocolId === 'spiffe') {
    switch (normalizedId) {
      case 'x509-svid-issuance':
      case 'x509-svid':
      case 'x509':
        return 'x509-svid-issuance'
      case 'jwt-svid-issuance':
      case 'jwt-svid':
      case 'jwt':
        return 'jwt-svid-issuance'
      case 'mtls-service-call':
      case 'mtls':
      case 'mtls-call':
      case 'mtls-handshake':
        return 'mtls-service-call'
      case 'certificate-rotation':
      case 'cert-rotation':
      case 'rotation':
        return 'certificate-rotation'
      case 'jwt-api-auth':
      case 'jwt-auth':
        return 'jwt-api-auth'
      case 'workload-attestation':
      case 'attestation':
        return 'workload-attestation'
      case 'trust-bundle':
      case 'bundle':
      case 'trust-bundle-federation':
        return 'trust-bundle'
      case 'workload-registration':
      case 'registration':
        return 'workload-registration'
      case 'node-attestation':
        return 'node-attestation'
      default:
        // Return as-is for SPIFFE
        return normalizedId
    }
  }

  // Shared Signals — every catalog preset uses the same durable lab executor
  if (protocolId === 'ssf') {
    return 'ssf-lab'
  }

  // SCIM 2.0 mappings
  if (protocolId === 'scim') {
    switch (normalizedId) {
      case 'user-lifecycle':
      case 'user-provisioning':
        return 'user-lifecycle'
      case 'group-membership':
      case 'group-management':
        return 'group-membership'
      case 'user-discovery':
      case 'filter-query':
      case 'filter-queries':
        return 'user-discovery'
      case 'bulk-operations':
      case 'bulk':
        return 'bulk-operations'
      case 'schema-discovery':
      case 'discovery':
        return 'schema-discovery'
      default:
        // Return as-is for SCIM
        return normalizedId
    }
  }

  // OAuth 2.0 mappings (also work for OIDC)
  switch (normalizedId) {
    case 'authorization-code':
      return 'authorization-code'
    case 'authorization-code-pkce':
    case 'pkce':
      return 'authorization-code-pkce'
    case 'client-credentials':
      return 'client-credentials'
    case 'implicit':
      return 'implicit'
    case 'refresh-token':
    case 'refresh':
      return 'refresh-token'
    case 'device-code':
    case 'device_code':
    case 'device':
    case 'device-authorization':
      return 'device-code'
    default:
      console.log('[FlowMapping] No mapping found for:', normalizedId)
      return normalizedId
  }
}

/**
 * Hook for creating and managing RFC-compliant flow executors
 */
export function useRealFlowExecutor(options: UseRealFlowExecutorOptions): RealFlowExecutorResult {
  const executorRef = useRef<FlowExecutorBase | null>(null)
  const [state, setState] = useState<FlowExecutorState | null>(null)
  const [error, setError] = useState<string | null>(null)

  // Map the flow ID
  const executorFlowId = useMemo(() => 
    mapFlowId(options.protocolId, options.flowId),
    [options.protocolId, options.flowId]
  )

  // Get flow info and requirements
  const flowInfo = useMemo(() => {
    if (!executorFlowId) {
      return null
    }
    const info = getFlowInfo(executorFlowId)
    if (
      info &&
      executorFlowId === 'client-credentials' &&
      options.clientCredentialsAccessTokenMode === 'dpop'
    ) {
      return {
        ...info,
        description: 'Machine-to-machine authentication with a DPoP sender-constrained access token',
        rfcReference: 'RFC 6749 Section 4.4 + RFC 9449',
      }
    }
    return info
  }, [executorFlowId, options.clientCredentialsAccessTokenMode])

  const requirements = useMemo(() => 
    executorFlowId ? getFlowRequirements(executorFlowId) : {
      requiresClientSecret: false,
      requiresRefreshToken: false,
    },
    [executorFlowId]
  )

  // Create executor when flow changes
  useEffect(() => {
    console.log('[useRealFlowExecutor] Effect triggered:', {
      executorFlowId,
      protocolId: options.protocolId,
      flowId: options.flowId,
    })

    // Clean up previous executor
    if (executorRef.current) {
      executorRef.current.abort()
      executorRef.current = null
    }
    setState(null)
    setError(null)

    if (!executorFlowId || !options.protocolId) {
      console.log('[useRealFlowExecutor] Missing executorFlowId or protocolId, skipping')
      return
    }

    // Build config - all protocols are mounted at /{protocol-id}
    const protocolBaseUrl = `/${options.protocolId}`

    const config: ExecutorFactoryConfig = {
      protocolBaseUrl,
      openIDProviderIssuer: options.openIDProviderIssuer,
      ssfTransmitterIssuer: options.ssfTransmitterIssuer,
      clientId: options.clientId,
      clientSecret: options.clientSecret,
      clientCredentialsAuthMethod: options.clientCredentialsAuthMethod,
      clientCredentialsAccessTokenMode: options.clientCredentialsAccessTokenMode,
      clientCredentialsTokenEndpoint: options.clientCredentialsTokenEndpoint,
      redirectUri: options.redirectUri,
      scopes: options.scopes,
      refreshToken: options.refreshToken,
      token: options.token,
      accessToken: options.accessToken,
      idToken: options.idToken,
      oid4vciCredentialConfigurationID: options.oid4vciCredentialConfigurationID,
      oid4vciCredentialFormat: options.oid4vciCredentialFormat,
      oid4vciWalletOfferEndpoint: options.oid4vciWalletOfferEndpoint,
      oid4vpDCQLQueryJSON: options.oid4vpDCQLQueryJSON,
      oid4vpScopeAlias: options.oid4vpScopeAlias,
      oid4vpClientID: options.oid4vpClientID,
      oid4vpClientIDPrefix: options.oid4vpClientIDPrefix,
      oid4vpHaip: options.oid4vpHaip,
      oid4vpRequestURIMethod: options.oid4vpRequestURIMethod,
      oid4vpReturnPath: options.oid4vpReturnPath,
      lookingGlassSessionId: options.lookingGlassSessionId,
      lookingGlassSessionToken: options.lookingGlassSessionToken,
    }

    console.log('[useRealFlowExecutor] Creating executor for:', executorFlowId)

    // Create the executor
    const executor = createFlowExecutor(executorFlowId, config)

    if (!executor) {
      console.log('[useRealFlowExecutor] Failed to create executor for:', executorFlowId)
      setError(`Flow "${options.flowId}" is not supported for live execution yet`)
      return
    }

    console.log('[useRealFlowExecutor] Executor created successfully:', executor.flowName)
    executorRef.current = executor

    // Subscribe to state changes
    const unsubscribe = executor.subscribe((newState) => {
      console.log('[useRealFlowExecutor] State update:', newState.status, newState.events.length, 'events')
      setState(newState)
    })

    return () => {
      unsubscribe()
      executor.abort()
    }
  // Use JSON stringify for array comparison to avoid unnecessary re-runs
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    executorFlowId,
    options.protocolId,
    options.openIDProviderIssuer,
    options.ssfTransmitterIssuer,
    options.clientId,
    options.clientSecret,
    options.clientCredentialsAuthMethod,
    options.clientCredentialsAccessTokenMode,
    options.clientCredentialsTokenEndpoint,
    options.redirectUri,
    // eslint-disable-next-line react-hooks/exhaustive-deps
    JSON.stringify(options.scopes),
    options.refreshToken,
    options.flowId,
    options.token,
    options.accessToken,
    options.idToken,
    options.oid4vciCredentialConfigurationID,
    options.oid4vciCredentialFormat,
    options.oid4vciWalletOfferEndpoint,
    options.oid4vpDCQLQueryJSON,
    options.oid4vpScopeAlias,
    options.oid4vpClientID,
    options.oid4vpClientIDPrefix,
    options.oid4vpHaip,
    options.oid4vpRequestURIMethod,
    options.oid4vpReturnPath,
    options.lookingGlassSessionId,
    options.lookingGlassSessionToken,
  ])

  const execute = useCallback(async () => {
    console.log('[useRealFlowExecutor] Execute called, executor:', executorRef.current?.flowName)
    if (!executorRef.current) {
      console.error('[useRealFlowExecutor] No executor available!')
      setError('No executor available')
      return
    }

    try {
      console.log('[useRealFlowExecutor] Starting execution...')
      await executorRef.current.execute()
      console.log('[useRealFlowExecutor] Execution completed')
    } catch (err) {
      console.error('[useRealFlowExecutor] Flow execution error:', err)
    }
  }, [])

  const abort = useCallback(() => {
    executorRef.current?.abort()
  }, [])

  const reset = useCallback(() => {
    executorRef.current?.reset()
  }, [])

  const injectVCArtifact = useCallback((artifact: Omit<VCArtifact, 'id' | 'timestamp'>) => {
    executorRef.current?.injectVCArtifact(artifact)
  }, [])

  const isExecuting = state?.status === 'executing' || state?.status === 'awaiting_user'

  return {
    state,
    execute,
    abort,
    reset,
    injectVCArtifact,
    isExecuting,
    flowInfo,
    requirements,
    error,
  }
}
