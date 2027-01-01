/**
 * Flow Executor Factory
 * 
 * Creates the appropriate executor for each flow type.
 * Maps flow IDs from the backend to RFC-compliant executors.
 */

import type { FlowExecutorBase, FlowExecutorConfig } from './base'
import { AuthorizationCodeExecutor } from './authorization-code'
import {
  ClientCredentialsExecutor,
  type ClientCredentialsAccessTokenMode,
  type ClientCredentialsAuthMethod,
  type ClientCredentialsConfig,
} from './client-credentials'
import { ImplicitExecutor } from './implicit'
import { RefreshTokenExecutor, type RefreshTokenConfig } from './refresh-token'
import { DeviceCodeExecutor } from './device-code'
import { OIDCHybridExecutor, type HybridResponseType } from './oidc-hybrid'
import { InteractiveCodeExecutor, type InteractiveCodeConfig } from './interactive-code'
import { TokenIntrospectionExecutor, type TokenIntrospectionConfig } from './token-introspection'
import { TokenRevocationExecutor, type TokenRevocationConfig } from './token-revocation'
import { OIDCUserInfoExecutor, type OIDCUserInfoConfig } from './oidc-userinfo'
import { OIDCDiscoveryExecutor } from './oidc-discovery'
import { OID4VCIPreAuthorizedExecutor, type OID4VCIPreAuthorizedConfig } from './oid4vci-pre-authorized'
import { OID4VCIIssuerInitiatedExecutor, type OID4VCIIssuerInitiatedConfig } from './oid4vci-issuer-initiated'
import { OID4VPDirectPostExecutor } from './oid4vp-direct-post'
import { SPInitiatedSSOExecutor, IdPInitiatedSSOExecutor, type SAMLSSOConfig } from './saml-sso'
import { SAMLLogoutExecutor, type SAMLLogoutConfig } from './saml-logout'
import { X509SVIDExecutor, JWTSVIDExecutor, MTLSExecutor, CertRotationExecutor, type SPIFFESVIDConfig } from './spiffe-svid'
import { 
  UserLifecycleExecutor, 
  GroupManagementExecutor, 
  FilterQueryExecutor, 
  SchemaDiscoveryExecutor, 
  type SCIMProvisioningConfig 
} from './scim-provisioning'
import { SSFLabExecutor } from './ssf-lab'

// ============================================================================
// Flow ID Mapping
// ============================================================================

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type ExecutorClass = new (config: any) => FlowExecutorBase

/**
 * Maps flow IDs from the backend to executor types
 */
export const FLOW_EXECUTOR_MAP: Record<string, {
  executorClass: ExecutorClass
  description: string
  rfcReference: string
  requiresUserInteraction: boolean
  additionalConfig?: Record<string, unknown>
}> = {
  // OAuth 2.0 Flows
  'authorization-code': {
    executorClass: AuthorizationCodeExecutor,
    description: 'Standard authorization code flow for server-side applications',
    rfcReference: 'RFC 6749 Section 4.1',
    requiresUserInteraction: true,
    additionalConfig: { usePkce: false },
  },
  'authorization-code-pkce': {
    executorClass: AuthorizationCodeExecutor,
    description: 'Authorization code with PKCE for public clients (SPAs, mobile)',
    rfcReference: 'RFC 6749 Section 4.1 + RFC 7636',
    requiresUserInteraction: true,
    additionalConfig: { usePkce: true },
  },
  'interaction-code': {
    executorClass: InteractiveCodeExecutor,
    description: 'Comprehensive interactive flow with discovery, PKCE, nonce, and UserInfo',
    rfcReference: 'RFC 6749, RFC 7636, OIDC Core 1.0',
    requiresUserInteraction: true,
    additionalConfig: { 
      usePkce: true, 
      includeNonce: true, 
      fetchUserInfo: true,
    },
  },
  'client-credentials': {
    executorClass: ClientCredentialsExecutor,
    description: 'Machine-to-machine authentication with independently selectable client authentication and Bearer or DPoP access-token protection',
    rfcReference: 'RFC 6749 Section 4.4',
    requiresUserInteraction: false,
  },
  'implicit': {
    executorClass: ImplicitExecutor,
    description: 'Legacy flow - tokens returned directly (NOT recommended)',
    rfcReference: 'RFC 6749 Section 4.2',
    requiresUserInteraction: true,
    additionalConfig: { responseType: 'token' },
  },
  'refresh-token': {
    executorClass: RefreshTokenExecutor,
    description: 'Obtain new access token using refresh token',
    rfcReference: 'RFC 6749 Section 6',
    requiresUserInteraction: false,
  },
  'refresh_token': {
    executorClass: RefreshTokenExecutor,
    description: 'Obtain new access token using refresh token',
    rfcReference: 'RFC 6749 Section 6',
    requiresUserInteraction: false,
  },
  'token_refresh': {
    executorClass: RefreshTokenExecutor,
    description: 'Obtain new access token using refresh token',
    rfcReference: 'RFC 6749 Section 6',
    requiresUserInteraction: false,
  },
  'device-code': {
    executorClass: DeviceCodeExecutor,
    description: 'For devices with limited input capabilities',
    rfcReference: 'RFC 8628',
    requiresUserInteraction: true, // User interaction on separate device
  },
  'device_code': {
    executorClass: DeviceCodeExecutor,
    description: 'For devices with limited input capabilities',
    rfcReference: 'RFC 8628',
    requiresUserInteraction: true,
  },
  'token-introspection': {
    executorClass: TokenIntrospectionExecutor,
    description: 'Query Authorization Server about token state (RFC 7662)',
    rfcReference: 'RFC 7662',
    requiresUserInteraction: false,
  },
  'token_introspection': {
    executorClass: TokenIntrospectionExecutor,
    description: 'Query Authorization Server about token state (RFC 7662)',
    rfcReference: 'RFC 7662',
    requiresUserInteraction: false,
  },
  'token-revocation': {
    executorClass: TokenRevocationExecutor,
    description: 'Invalidate access or refresh tokens (RFC 7009)',
    rfcReference: 'RFC 7009',
    requiresUserInteraction: false,
  },
  'token_revocation': {
    executorClass: TokenRevocationExecutor,
    description: 'Invalidate access or refresh tokens (RFC 7009)',
    rfcReference: 'RFC 7009',
    requiresUserInteraction: false,
  },
  
  // OIDC Flows
  'oidc-authorization-code': {
    executorClass: AuthorizationCodeExecutor,
    description: 'OIDC authorization code flow with ID token',
    rfcReference: 'OIDC Core 1.0 Section 3.1',
    requiresUserInteraction: true,
    additionalConfig: { usePkce: true, includeNonce: true },
  },
  'oidc-implicit': {
    executorClass: ImplicitExecutor,
    description: 'OIDC implicit flow with id_token',
    rfcReference: 'OIDC Core 1.0 Section 3.2',
    requiresUserInteraction: true,
    additionalConfig: { responseType: 'id_token token', includeNonce: true },
  },
  'oidc-hybrid': {
    executorClass: OIDCHybridExecutor,
    description: 'OIDC hybrid flow - some tokens from authz, some from token endpoint',
    rfcReference: 'OIDC Core 1.0 Section 3.3',
    requiresUserInteraction: true,
    additionalConfig: { responseType: 'code id_token' as HybridResponseType },
  },
  'oidc-userinfo': {
    executorClass: OIDCUserInfoExecutor,
    description: 'Fetch user claims from UserInfo endpoint',
    rfcReference: 'OIDC Core 1.0 Section 5.3',
    requiresUserInteraction: false,
  },
  'oidc_userinfo': {
    executorClass: OIDCUserInfoExecutor,
    description: 'Fetch user claims from UserInfo endpoint',
    rfcReference: 'OIDC Core 1.0 Section 5.3',
    requiresUserInteraction: false,
  },
  'oidc-discovery': {
    executorClass: OIDCDiscoveryExecutor,
    description: 'Discover OpenID Provider configuration and keys',
    rfcReference: 'OIDC Discovery 1.0',
    requiresUserInteraction: false,
  },
  'oidc_discovery': {
    executorClass: OIDCDiscoveryExecutor,
    description: 'Discover OpenID Provider configuration and keys',
    rfcReference: 'OIDC Discovery 1.0',
    requiresUserInteraction: false,
  },

  // OID4VCI flows
  'oid4vci-pre-authorized': {
    executorClass: OID4VCIPreAuthorizedExecutor,
    description: 'Create offer, then wallet harness redeems it (token, proof, credential)',
    rfcReference: 'OpenID4VCI 1.0',
    requiresUserInteraction: false,
    additionalConfig: { txCodeRequired: false, deferred: false },
  },
  'oid4vci-pre-authorized-tx-code': {
    executorClass: OID4VCIPreAuthorizedExecutor,
    description: 'Pre-authorized offer with tx_code; wallet harness performs token exchange',
    rfcReference: 'OpenID4VCI 1.0 Section 6.1',
    requiresUserInteraction: true,
    additionalConfig: { txCodeRequired: true, deferred: false },
  },
  'oid4vci-deferred-issuance': {
    executorClass: OID4VCIPreAuthorizedExecutor,
    description: 'Deferred offer; wallet harness polls deferred_credential until ready',
    rfcReference: 'OpenID4VCI 1.0 Deferred Credential Endpoint',
    requiresUserInteraction: false,
    additionalConfig: { txCodeRequired: false, deferred: true },
  },
  'oid4vci-issuer-initiated': {
    executorClass: OID4VCIIssuerInitiatedExecutor,
    description: 'Issuer-initiated authorization_code offer for a real wallet (PAR/auth outside Looking Glass)',
    rfcReference: 'OpenID4VCI 1.0 Section 4.1',
    requiresUserInteraction: true,
    additionalConfig: {},
  },

  // OID4VP flows
  'oid4vp-direct-post': {
    executorClass: OID4VPDirectPostExecutor,
    description: 'Verifier request + wallet direct_post response',
    rfcReference: 'OpenID4VP 1.0 Section 8.2',
    requiresUserInteraction: true,
    additionalConfig: { responseMode: 'direct_post' as const },
  },
  'oid4vp-direct-post-jwt': {
    executorClass: OID4VPDirectPostExecutor,
    description: 'Verifier request + encrypted direct_post.jwt response',
    rfcReference: 'OpenID4VP 1.0 Section 8.2',
    requiresUserInteraction: true,
    additionalConfig: { responseMode: 'direct_post.jwt' as const },
  },

  // SAML 2.0 Flows
  'saml-sp-sso': {
    executorClass: SPInitiatedSSOExecutor,
    description: 'SP-initiated SAML Single Sign-On',
    rfcReference: 'SAML 2.0 Profiles Section 4.1.3',
    requiresUserInteraction: true,
    additionalConfig: { binding: 'post' as const },
  },
  'saml-sp-sso-redirect': {
    executorClass: SPInitiatedSSOExecutor,
    description: 'SP-initiated SAML SSO with HTTP-Redirect binding',
    rfcReference: 'SAML 2.0 Bindings Section 3.4',
    requiresUserInteraction: true,
    additionalConfig: { binding: 'redirect' as const },
  },
  'saml-idp-sso': {
    executorClass: IdPInitiatedSSOExecutor,
    description: 'IdP-initiated SAML SSO (unsolicited response)',
    rfcReference: 'SAML 2.0 Profiles Section 4.1.5',
    requiresUserInteraction: true,
    additionalConfig: { binding: 'post' as const },
  },
  'saml-logout': {
    executorClass: SAMLLogoutExecutor,
    description: 'SP-initiated SAML Single Logout',
    rfcReference: 'SAML 2.0 Profiles Section 4.4.3.1',
    requiresUserInteraction: true,
    additionalConfig: { spInitiated: true, binding: 'post' as const },
  },
  'saml-logout-redirect': {
    executorClass: SAMLLogoutExecutor,
    description: 'SP-initiated SAML Single Logout with HTTP-Redirect binding',
    rfcReference: 'SAML 2.0 Bindings Section 3.4',
    requiresUserInteraction: true,
    additionalConfig: { spInitiated: true, binding: 'redirect' as const },
  },
  'saml-idp-logout': {
    executorClass: SAMLLogoutExecutor,
    description: 'IdP-initiated SAML Single Logout',
    rfcReference: 'SAML 2.0 Profiles Section 4.4.3.3',
    requiresUserInteraction: true,
    additionalConfig: { spInitiated: false, binding: 'redirect' as const },
  },

  // SPIFFE/SPIRE Flows
  'x509-svid-issuance': {
    executorClass: X509SVIDExecutor,
    description: 'X.509-SVID certificate acquisition from SPIRE Workload API',
    rfcReference: 'SPIFFE X.509-SVID Specification',
    requiresUserInteraction: false,
    additionalConfig: { trustDomain: 'protocolsoup.com' },
  },
  'jwt-svid-issuance': {
    executorClass: JWTSVIDExecutor,
    description: 'JWT-SVID token acquisition from SPIRE Workload API',
    rfcReference: 'SPIFFE JWT-SVID Specification',
    requiresUserInteraction: false,
    additionalConfig: { trustDomain: 'protocolsoup.com', audience: 'protocolsoup' },
  },
  'mtls-service-call': {
    executorClass: MTLSExecutor,
    description: 'Mutual TLS service-to-service call using X.509-SVIDs',
    rfcReference: 'SPIFFE mTLS + RFC 8446',
    requiresUserInteraction: false,
    additionalConfig: { trustDomain: 'protocolsoup.com' },
  },
  'mtls-handshake': {
    executorClass: MTLSExecutor,
    description: 'mTLS handshake with X.509-SVIDs',
    rfcReference: 'SPIFFE mTLS + RFC 8446',
    requiresUserInteraction: false,
    additionalConfig: { trustDomain: 'protocolsoup.com' },
  },
  'certificate-rotation': {
    executorClass: CertRotationExecutor,
    description: 'Analyze automatic X.509-SVID certificate rotation mechanism',
    rfcReference: 'SPIFFE Workload API',
    requiresUserInteraction: false,
    additionalConfig: { trustDomain: 'protocolsoup.com' },
  },
  'jwt-api-auth': {
    executorClass: JWTSVIDExecutor,
    description: 'Acquire JWT-SVID for API authentication',
    rfcReference: 'SPIFFE JWT-SVID Specification',
    requiresUserInteraction: false,
    additionalConfig: { trustDomain: 'protocolsoup.com', audience: 'api' },
  },
  // Note: The following flows are educational/conceptual and describe SPIRE infrastructure
  // processes that cannot be demonstrated via the Workload API:
  // - workload-registration: Admin process via SPIRE Server API
  // - node-attestation: Agent bootstrap process
  // - trust-bundle-federation: Admin configuration between trust domains
  // 
  // These flow definitions exist in the backend for documentation purposes,
  // but are not executable from the Looking Glass because they require
  // administrative access to SPIRE Server, not Workload API access.

  // SCIM 2.0 Flows
  'user-lifecycle': {
    executorClass: UserLifecycleExecutor,
    description: 'Complete user provisioning lifecycle: Create → Update → Deactivate → Delete',
    rfcReference: 'RFC 7644',
    requiresUserInteraction: false,
    additionalConfig: { scimBaseUrl: '/scim/v2' },
  },
  'group-membership': {
    executorClass: GroupManagementExecutor,
    description: 'Create groups and manage user membership',
    rfcReference: 'RFC 7644',
    requiresUserInteraction: false,
    additionalConfig: { scimBaseUrl: '/scim/v2' },
  },
  'user-discovery': {
    executorClass: FilterQueryExecutor,
    description: 'Query users using SCIM filter expressions',
    rfcReference: 'RFC 7644 Section 3.4.2.2',
    requiresUserInteraction: false,
    additionalConfig: { scimBaseUrl: '/scim/v2' },
  },
  // bulk-operations: Disabled - creates multiple users without cleanup
  // Use the Protocol Reference page for documentation of bulk operations
  'schema-discovery': {
    executorClass: SchemaDiscoveryExecutor,
    description: 'Discover SCIM server capabilities and schema definitions',
    rfcReference: 'RFC 7643, RFC 7644',
    requiresUserInteraction: false,
    additionalConfig: { scimBaseUrl: '/scim/v2' },
  },

  'ssf-lab': {
    executorClass: SSFLabExecutor,
    description: 'Durable SSF Looking Glass session: fire CAEP/RISC events and inspect Transmitter/Receiver SET delivery',
    rfcReference: 'RFC 8417, RFC 8935, RFC 8936, OpenID SSF 1.0',
    requiresUserInteraction: false,
  },
}

// ============================================================================
// Factory Functions
// ============================================================================

export interface ExecutorFactoryConfig {
  /** Protocol base URL (e.g., /oauth2, /oidc) */
  protocolBaseUrl: string
  /** Issuer Identifier of the OpenID Provider the client is configured with */
  openIDProviderIssuer?: string
  /** Issuer of the SSF Transmitter the stream lab is configured with */
  ssfTransmitterIssuer?: string
  /** Client ID */
  clientId: string
  /** Client secret (for confidential clients) */
  clientSecret?: string
  /** Client authentication method for the client_credentials flow */
  clientCredentialsAuthMethod?: ClientCredentialsAuthMethod
  /** Access-token protection selected for the client_credentials flow */
  clientCredentialsAccessTokenMode?: ClientCredentialsAccessTokenMode
  /** Canonical absolute AS token endpoint used for DPoP htu binding */
  clientCredentialsTokenEndpoint?: string
  /** Redirect URI */
  redirectUri?: string
  /** Scopes to request */
  scopes: string[]
  /** Refresh token (for refresh-token flow) */
  refreshToken?: string
  /** Access token (for introspection, revocation, userinfo) */
  accessToken?: string
  /** ID Token issued with that access token (for userinfo) */
  idToken?: string
  /** Token to introspect or revoke */
  token?: string
  /** Token type hint (access_token or refresh_token) */
  tokenTypeHint?: 'access_token' | 'refresh_token'
  /** Looking Glass session ID for wire capture */
  lookingGlassSessionId?: string
  /** Owner capability for owner-only Looking Glass actions */
  lookingGlassSessionToken?: string
  /** OID4VCI credential configuration override */
  oid4vciCredentialConfigurationID?: string
  /** OID4VCI credential format override */
  oid4vciCredentialFormat?: string
  /** OID4VCI issuer-initiated: external wallet credential_offer_endpoint to deliver the offer to */
  oid4vciWalletOfferEndpoint?: string
  /** OID4VP dcql_query JSON override */
  oid4vpDCQLQueryJSON?: string
  /** OID4VP scope alias override */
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
}

/**
 * Create an executor for the specified flow
 */
export function createFlowExecutor(
  flowId: string,
  config: ExecutorFactoryConfig
): FlowExecutorBase | null {
  console.log('[ExecutorFactory] Creating executor for flowId:', flowId)
  console.log('[ExecutorFactory] Available flows:', Object.keys(FLOW_EXECUTOR_MAP))
  
  const flowConfig = FLOW_EXECUTOR_MAP[flowId]
  
  if (!flowConfig) {
    console.warn(`[ExecutorFactory] No executor found for flow: ${flowId}`)
    return null
  }
  
  console.log('[ExecutorFactory] Found config:', flowConfig.description)

  const baseConfig: FlowExecutorConfig = {
    baseUrl: config.protocolBaseUrl,
    openIDProviderIssuer: config.openIDProviderIssuer,
    ssfTransmitterIssuer: config.ssfTransmitterIssuer,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    redirectUri: config.redirectUri,
    scopes: config.scopes,
    captureSessionId: config.lookingGlassSessionId,
    captureSessionToken: config.lookingGlassSessionToken,
  }
  const extraParams: Record<string, string> = {}
  if (typeof config.oid4vpDCQLQueryJSON === 'string' && config.oid4vpDCQLQueryJSON.trim().length > 0) {
    extraParams.oid4vp_dcql_query = config.oid4vpDCQLQueryJSON.trim()
  }
  if (typeof config.oid4vpScopeAlias === 'string' && config.oid4vpScopeAlias.trim().length > 0) {
    extraParams.oid4vp_scope_alias = config.oid4vpScopeAlias.trim()
  }
  if (typeof config.oid4vpClientID === 'string' && config.oid4vpClientID.trim().length > 0) {
    extraParams.oid4vp_client_id = config.oid4vpClientID.trim()
  }
  if (typeof config.oid4vpClientIDPrefix === 'string' && config.oid4vpClientIDPrefix.trim().length > 0) {
    extraParams.oid4vp_client_id_prefix = config.oid4vpClientIDPrefix.trim()
  }
  if (typeof config.oid4vpRequestURIMethod === 'string' && config.oid4vpRequestURIMethod.trim().length > 0) {
    extraParams.oid4vp_request_uri_method = config.oid4vpRequestURIMethod.trim()
  }
  if (Object.keys(extraParams).length > 0) {
    baseConfig.extraParams = extraParams
  }

  // Merge additional config for the flow
  const fullConfig = {
    ...baseConfig,
    ...flowConfig.additionalConfig,
  }

  // Add flow-specific config
  if ((flowId === 'refresh-token' || flowId === 'refresh_token' || flowId === 'token_refresh') && config.refreshToken) {
    (fullConfig as RefreshTokenConfig).refreshToken = config.refreshToken
  }

  if (flowId === 'client-credentials') {
    (fullConfig as ClientCredentialsConfig).clientSecret = config.clientSecret
    ;(fullConfig as ClientCredentialsConfig).clientAuthMethod =
      config.clientCredentialsAuthMethod || 'client_secret_basic'
    ;(fullConfig as ClientCredentialsConfig).accessTokenMode =
      config.clientCredentialsAccessTokenMode || 'bearer'
    ;(fullConfig as ClientCredentialsConfig).tokenEndpoint =
      config.clientCredentialsTokenEndpoint
  }

  // Handle Interaction Code flow
  if (flowId === 'interaction-code') {
    (fullConfig as InteractiveCodeConfig).usePkce = true;
    (fullConfig as InteractiveCodeConfig).includeNonce = true;
    (fullConfig as InteractiveCodeConfig).fetchUserInfo = true
  }

  // Handle SAML flows
  if (flowId.startsWith('saml-')) {
    // SAML flows don't use OAuth scopes
    (fullConfig as SAMLSSOConfig | SAMLLogoutConfig).scopes = []
  }

  // Handle SPIFFE flows
  if (flowId.includes('svid') || flowId.includes('mtls') || flowId.includes('rotation') || flowId.includes('attestation') || flowId.includes('bundle')) {
    // SPIFFE flows need trustDomain
    (fullConfig as SPIFFESVIDConfig).trustDomain = (flowConfig.additionalConfig?.trustDomain as string) || 'protocolsoup.com'
    if (flowConfig.additionalConfig?.audience) {
      (fullConfig as SPIFFESVIDConfig).audience = flowConfig.additionalConfig.audience as string
    }
  }

  // SCIM flows request their own access token at the token endpoint
  if (flowId === 'user-lifecycle' || flowId === 'group-membership' || flowId === 'user-discovery' || 
      flowId === 'schema-discovery') {
    (fullConfig as SCIMProvisioningConfig).scimBaseUrl = (flowConfig.additionalConfig?.scimBaseUrl as string) || '/scim/v2'
    ;(fullConfig as SCIMProvisioningConfig).tokenEndpoint = config.clientCredentialsTokenEndpoint
  }

  // Handle OID4VCI credential configuration overrides
  if (flowId.startsWith('oid4vci-')) {
    if (config.oid4vciCredentialConfigurationID) {
      (fullConfig as OID4VCIPreAuthorizedConfig).credentialConfigurationID = config.oid4vciCredentialConfigurationID
    }
    if (config.oid4vciCredentialFormat) {
      (fullConfig as OID4VCIPreAuthorizedConfig).credentialFormat = config.oid4vciCredentialFormat
    }
  }

  if (flowId === 'oid4vci-issuer-initiated' && config.oid4vciWalletOfferEndpoint) {
    (fullConfig as OID4VCIIssuerInitiatedConfig).walletOfferEndpoint = config.oid4vciWalletOfferEndpoint
  }

  // Handle OID4VP dcql_query/scope alias overrides
  if (flowId.startsWith('oid4vp-')) {
    const dcqlQueryJSON = baseConfig.extraParams?.oid4vp_dcql_query
    const scopeAlias = baseConfig.extraParams?.oid4vp_scope_alias
    const clientID = baseConfig.extraParams?.oid4vp_client_id
    const clientIDPrefix = baseConfig.extraParams?.oid4vp_client_id_prefix
    const requestURIMethod = baseConfig.extraParams?.oid4vp_request_uri_method
    ;(fullConfig as {
      dcqlQueryJSON?: string
      scopeAlias?: string
      clientID?: string
      clientIDPrefix?: string
      requestURIMethod?: string
    }).dcqlQueryJSON = dcqlQueryJSON
    ;(fullConfig as {
      dcqlQueryJSON?: string
      scopeAlias?: string
      clientID?: string
      clientIDPrefix?: string
      requestURIMethod?: string
    }).scopeAlias = scopeAlias
    ;(fullConfig as {
      dcqlQueryJSON?: string
      scopeAlias?: string
      clientID?: string
      clientIDPrefix?: string
      requestURIMethod?: string
    }).clientID = clientID
    ;(fullConfig as {
      dcqlQueryJSON?: string
      scopeAlias?: string
      clientID?: string
      clientIDPrefix?: string
      requestURIMethod?: string
    }).clientIDPrefix = clientIDPrefix
    ;(fullConfig as {
      dcqlQueryJSON?: string
      scopeAlias?: string
      clientID?: string
      clientIDPrefix?: string
      requestURIMethod?: string
    }).requestURIMethod = requestURIMethod
    ;(fullConfig as { haip?: boolean }).haip = config.oid4vpHaip
    ;(fullConfig as { returnPath?: string }).returnPath = config.oid4vpReturnPath
  }

  // Handle Token Introspection flow
  if ((flowId === 'token-introspection' || flowId === 'token_introspection') && config.token) {
    (fullConfig as TokenIntrospectionConfig).token = config.token
    if (config.tokenTypeHint) {
      (fullConfig as TokenIntrospectionConfig).tokenTypeHint = config.tokenTypeHint
    }
    if (config.clientSecret) {
      (fullConfig as TokenIntrospectionConfig).clientSecret = config.clientSecret
    }
  }

  // Handle Token Revocation flow
  if ((flowId === 'token-revocation' || flowId === 'token_revocation') && config.token) {
    (fullConfig as TokenRevocationConfig).token = config.token
    if (config.tokenTypeHint) {
      (fullConfig as TokenRevocationConfig).tokenTypeHint = config.tokenTypeHint
    }
    if (config.clientSecret) {
      (fullConfig as TokenRevocationConfig).clientSecret = config.clientSecret
    }
  }

  // Handle OIDC UserInfo flow
  if ((flowId === 'oidc-userinfo' || flowId === 'oidc_userinfo') && config.accessToken) {
    (fullConfig as OIDCUserInfoConfig).accessToken = config.accessToken
    ;(fullConfig as OIDCUserInfoConfig).idToken = config.idToken
  }

  try {
    return new flowConfig.executorClass(fullConfig)
  } catch (error) {
    console.error(`Failed to create executor for ${flowId}:`, error)
    return null
  }
}

/**
 * Get information about a flow
 */
export function getFlowInfo(flowId: string): {
  supported: boolean
  description: string
  rfcReference: string
  requiresUserInteraction: boolean
} | null {
  console.log('[getFlowInfo] Looking up:', flowId, 'Available:', Object.keys(FLOW_EXECUTOR_MAP))
  const flowConfig = FLOW_EXECUTOR_MAP[flowId]
  
  if (!flowConfig) {
    console.log('[getFlowInfo] Not found:', flowId)
    return null
  }

  console.log('[getFlowInfo] Found:', flowConfig.description)
  return {
    supported: true,
    description: flowConfig.description,
    rfcReference: flowConfig.rfcReference,
    requiresUserInteraction: flowConfig.requiresUserInteraction,
  }
}

/**
 * List all supported flows
 */
export function listSupportedFlows(): string[] {
  return Object.keys(FLOW_EXECUTOR_MAP)
}

/**
 * Check if a flow requires additional config
 */
export function getFlowRequirements(flowId: string): {
  requiresClientSecret: boolean
  requiresRefreshToken: boolean
  requiresSessionInfo?: boolean
  requiresToken?: boolean
  requiresAccessToken?: boolean
} {
  switch (flowId) {
    case 'client-credentials':
      return { requiresClientSecret: false, requiresRefreshToken: false }
    case 'refresh-token':
    case 'refresh_token':
    case 'token_refresh':
      return { requiresClientSecret: false, requiresRefreshToken: true }
    case 'saml-logout':
    case 'saml-logout-redirect':
    case 'saml-idp-logout':
      return { requiresClientSecret: false, requiresRefreshToken: false, requiresSessionInfo: true }
    case 'token-introspection':
    case 'token_introspection':
    case 'token-revocation':
    case 'token_revocation':
      return { requiresClientSecret: false, requiresRefreshToken: false, requiresToken: true }
    case 'oidc-userinfo':
    case 'oidc_userinfo':
      return { requiresClientSecret: false, requiresRefreshToken: false, requiresAccessToken: true }
    default:
      return { requiresClientSecret: false, requiresRefreshToken: false }
  }
}
