/**
 * OID4VP Direct Post Flow Executor
 *
 * Executes verifier-side OID4VP flow:
 * - Create the Authorization Request: a signed Request Object, or unsigned
 *   Authorization Request parameters under the redirect_uri Client
 *   Identifier Prefix (OpenID4VP 1.0 Section 5.9.3)
 * - Hand off request to an external wallet
 * - Fetch verifier result and policy decision
 */

import { FlowExecutorBase, type FlowExecutorConfig } from './base'
import { decodeJWTWithoutValidation } from '../../utils/crypto'

export interface OID4VPDirectPostConfig extends FlowExecutorConfig {
  responseMode?: 'direct_post' | 'direct_post.jwt'
  dcqlQueryJSON?: string
  scopeAlias?: string
  clientID?: string
  clientIDPrefix?: string
  requestURIMethod?: string
  /** Create the request under the HAIP profile */
  haip?: boolean
}

export class OID4VPDirectPostExecutor extends FlowExecutorBase {
  readonly flowType = 'oid4vp_direct_post'
  readonly flowName = 'OID4VP Direct Post'
  readonly rfcReference = 'OpenID4VP 1.0'

  private flowConfig: OID4VPDirectPostConfig

  constructor(config: OID4VPDirectPostConfig) {
    super(config)
    this.flowConfig = config
  }

  async execute(): Promise<void> {
    if (this.state.status === 'executing') {
      return
    }

    if (this.state.status === 'awaiting_user') {
      const requestID = String(this.state.securityParams.requestId || '').trim()
      if (!requestID) {
        this.updateState({
          status: 'error',
          currentStep: 'OID4VP flow failed',
          error: {
            code: 'oid4vp_flow_failed',
            description: 'Missing request_id for result lookup',
          },
        })
        return
      }

      this.abortController?.abort()
      this.abortController = new AbortController()
      this.updateState({
        status: 'executing',
        currentStep: 'Checking verifier result',
      })

      try {
        const resultData = await this.fetchVerificationResult(requestID)
        if (!resultData) {
          this.updateState({
            status: 'awaiting_user',
            currentStep: 'Waiting for wallet response callback',
          })
          this.addEvent({
            type: 'info',
            title: 'Still Waiting for Wallet Callback',
            description: `No completed verifier result for request_id=${requestID} yet. Complete wallet handoff, then check again.`,
          })
          return
        }

        this.applyVerificationResult(requestID, resultData)
        this.updateState({
          status: 'completed',
          currentStep: 'OID4VP flow completed',
        })
      } catch (error) {
        const description = error instanceof Error ? error.message : 'Unknown OID4VP flow error'
        this.updateState({
          status: 'error',
          currentStep: 'OID4VP flow failed',
          error: {
            code: 'oid4vp_flow_failed',
            description,
          },
        })
        this.addEvent({
          type: 'error',
          title: 'OID4VP Result Check Failed',
          description,
        })
      }
      return
    }

    this.abortController?.abort()
    this.abortController = new AbortController()
    this.updateState({
      ...this.createInitialState(),
      status: 'executing',
      currentStep: 'Starting OID4VP verifier flow',
    })

    try {
      const request = await this.createAuthorizationRequest()
      const requestID = String(request.request_id || '')
      if (!requestID) {
        throw new Error('OID4VP request response missing request_id')
      }
      this.updateState({
        status: 'awaiting_user',
        currentStep: 'Waiting for wallet response callback',
      })
    } catch (error) {
      const description = error instanceof Error ? error.message : 'Unknown OID4VP flow error'
      this.updateState({
        status: 'error',
        currentStep: 'OID4VP flow failed',
        error: {
          code: 'oid4vp_flow_failed',
          description,
        },
      })
      this.addEvent({
        type: 'error',
        title: 'OID4VP Execution Failed',
        description,
      })
    }
  }

  private async createAuthorizationRequest(): Promise<Record<string, unknown>> {
    this.updateState({ currentStep: 'Creating verifier authorization request' })

    let responseMode: 'direct_post' | 'direct_post.jwt' = this.flowConfig.responseMode || 'direct_post'
    const extraParams = this.flowConfig.extraParams || {}
    const configuredClientID = String(
      this.flowConfig.clientID || extraParams.oid4vp_client_id || '',
    ).trim()
    const configuredClientIDPrefix = String(
      this.flowConfig.clientIDPrefix || extraParams.oid4vp_client_id_prefix || '',
    ).trim()
    // Default: the canonical presentation request targets the ISO/IEC
    // 18013-5 mobile driving licence (mso_mdoc), matching the verifier's default
    // DCQL. SD-JWT VC and the W3C formats remain selectable by supplying an
    // explicit dcqlQueryJSON (or scopeAlias).
    const defaultDCQLQuery = {
      credentials: [
        {
          id: 'mdl',
          format: 'mso_mdoc',
          meta: {
            // OID4VP 1.0 Final Appendix B.2.2: singular string doctype_value.
            doctype_value: 'org.iso.18013.5.1.mDL',
          },
          claims: [
            { path: ['org.iso.18013.5.1', 'family_name'] },
            { path: ['org.iso.18013.5.1', 'document_number'] },
          ],
        },
      ],
    }
    let configuredScopeAlias = String(
      this.flowConfig.scopeAlias || extraParams.oid4vp_scope_alias || '',
    ).trim()
    const configuredRequestURIMethod = String(
      this.flowConfig.requestURIMethod || extraParams.oid4vp_request_uri_method || '',
    ).trim().toLowerCase()
    const configuredDCQLRaw = String(
      this.flowConfig.dcqlQueryJSON || extraParams.oid4vp_dcql_query || '',
    ).trim()
    let dcqlQuery: Record<string, unknown> | null = null
    if (configuredDCQLRaw) {
      try {
        dcqlQuery = JSON.parse(configuredDCQLRaw) as Record<string, unknown>
      } catch {
        throw new Error('Configured dcql_query is not valid JSON')
      }
    }
    const haip = Boolean(this.flowConfig.haip)
    if (haip) {
      // HAIP 1.0 Section 5: signed requests use x509_hash, an encrypted
      // response, and DCQL. Coerce even if the operator started the
      // unencrypted oid4vp-direct-post flow or selected a scope alias.
      configuredScopeAlias = ''
      if (!dcqlQuery) {
        dcqlQuery = defaultDCQLQuery
      }
    } else if (!dcqlQuery && !configuredScopeAlias) {
      dcqlQuery = defaultDCQLQuery
    }

    const requestPayload: Record<string, unknown> = {
      response_mode: responseMode,
      response_uri: `${window.location.origin}${this.config.baseUrl}/response`,
    }
    if (configuredClientID) {
      requestPayload.client_id = configuredClientID
    }
    if (configuredClientIDPrefix) {
      requestPayload.client_id_prefix = configuredClientIDPrefix
    }
    if (haip) {
      requestPayload.profile = 'haip'
      requestPayload.response_mode = 'direct_post.jwt'
      responseMode = 'direct_post.jwt'
    }
    if (configuredScopeAlias) {
      requestPayload.scope = configuredScopeAlias
    }
    if (dcqlQuery) {
      requestPayload.dcql_query = dcqlQuery
    }
    if (configuredRequestURIMethod === 'post' && configuredClientIDPrefix !== 'redirect_uri') {
      // OID4VP 1.0 Section 5.10: the Wallet fetches the Request Object with
      // an HTTP POST instead of GET, binding a wallet_nonce it supplies. A
      // redirect_uri request is not signed and has no request_uri, so it has
      // no request_uri_method either (Section 5.1).
      requestPayload.request_uri_method = 'post'
    }

    const { response, data } = await this.makeRequest('POST', `${this.config.baseUrl}/request/create`, {
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(requestPayload),
      step: 'Create OID4VP authorization request',
      rfcReference: 'OpenID4VP 1.0 Section 5',
    })

    if (!response.ok) {
      const errorData = data as Record<string, unknown>
      const wireError = [errorData.error, errorData.error_description]
        .map((part) => String(part || '').trim())
        .filter(Boolean)
        .join(': ')
      throw new Error(wireError || `Request creation failed (${response.status})`)
    }

    const requestData = data as Record<string, unknown>
    const requestID = String(requestData.request_id || '')
    if (!requestID) {
      throw new Error('OID4VP request response missing request_id')
    }
    const requestURI = String(requestData.request_uri || '')
    const requestJWT = String(requestData.request || '')
    const decodedRequestJWT = requestJWT ? decodeJWTWithoutValidation(requestJWT) : null
    const requestClientID = String(requestData.client_id || configuredClientID || '')
    const requestURIMethod = String(requestData.request_uri_method || '').trim().toLowerCase()
    // OpenID4VP 1.0 Section 5.9.3: a request under the redirect_uri Client
    // Identifier Prefix is not signed. The verifier returns its Authorization
    // Request parameters and they are the request the wallet is handed.
    const unsignedParameters = authorizationRequestParameters(requestData.authorization_request_parameters)
    let deepLink = ''
    if (unsignedParameters) {
      deepLink = authorizationRequestURI(unsignedParameters)
    } else if (requestURI && requestClientID) {
      const referenced: Record<string, string> = { client_id: requestClientID, request_uri: requestURI }
      if (requestURIMethod === 'post') {
        referenced.request_uri_method = 'post'
      }
      deepLink = authorizationRequestURI(referenced)
    }
    if (!unsignedParameters && !requestJWT) {
      throw new Error('OID4VP request response carries neither a request object nor authorization request parameters')
    }

    if (unsignedParameters) {
      this.addVCArtifact({
        type: 'authorization_request',
        title: 'OID4VP Authorization Request (unsigned)',
        format: 'application/x-www-form-urlencoded',
        rfcReference: 'OpenID4VP 1.0 Section 5.9.3',
        raw: deepLink,
        json: { authorization_request_parameters: unsignedParameters },
        metadata: {
          authorizationRequestURI: deepLink,
          clientID: requestClientID,
          clientIDPrefix: configuredClientIDPrefix,
          responseMode,
          scopeAlias: configuredScopeAlias || undefined,
          dcqlQueryConfigured: Boolean(dcqlQuery),
        },
      })
    }
    if (requestJWT) {
      this.addVCArtifact({
        type: 'request_object',
        title: 'OID4VP Request Object',
        format: 'oauth-authz-req+jwt',
        rfcReference: 'OpenID4VP 1.0 Section 5',
        raw: requestJWT,
        json: decodedRequestJWT
          ? { header: decodedRequestJWT.header, payload: decodedRequestJWT.payload }
          : {},
        metadata: {
          clientID: requestClientID,
          clientIDPrefix: configuredClientIDPrefix,
          responseMode,
          requestURI,
          requestURIMethod: requestURIMethod || 'get',
          scopeAlias: configuredScopeAlias || undefined,
          dcqlQueryConfigured: Boolean(dcqlQuery),
        },
      })
    }
    if (deepLink || requestURI) {
      this.addVCArtifact({
        type: 'wallet_handoff',
        title: 'Wallet Handoff Payload',
        format: 'openid4vp-deeplink',
        rfcReference: 'OpenID4VP 1.0 Section 5',
        raw: deepLink || requestURI,
        metadata: {
          deepLink,
          // OpenID4VP 1.0 Section 5.7 recommends request_uri for a request
          // passed across devices, because the request might not fit in a QR
          // code. An unsigned request has no request_uri, so it gets no QR
          // payload and is handed to a wallet on this device.
          qrPayload: unsignedParameters ? '' : deepLink || requestURI,
          sameDeviceOnly: Boolean(unsignedParameters),
          requestURI,
          clientID: requestClientID,
          clientIDPrefix: configuredClientIDPrefix,
          responseMode,
        },
      })
    }
    this.addEvent({
      type: 'user_action',
      title: 'Wallet Handoff Ready',
      description: unsignedParameters
        ? 'Hand the deep link to a wallet on this device and wait for the direct_post callback. The request is unsigned and has no request_uri, so it is not offered as a QR code (OpenID4VP 1.0 Section 5.7)'
        : 'Share the deep link or QR payload with a wallet and wait for the direct_post callback',
      rfcReference: unsignedParameters ? 'OpenID4VP 1.0 Section 5.9.3' : 'OpenID4VP 1.0 Section 5',
      data: unsignedParameters
        ? {
            request_id: requestID,
            deep_link: deepLink,
          }
        : {
            request_id: requestID,
            request_uri: requestURI,
            deep_link: deepLink,
            qr_payload: deepLink || requestURI,
          },
    })
    this.updateState({
      status: 'awaiting_user',
      currentStep: unsignedParameters
        ? 'Wallet handoff prepared (deep link)'
        : 'Wallet handoff prepared (deep-link/QR)',
      securityParams: {
        ...this.state.securityParams,
        requestId: requestID,
        state: String(requestData.state || ''),
        nonce: String(requestData.nonce || ''),
      },
    })

    this.addEvent({
      type: 'info',
      title: unsignedParameters ? 'Unsigned Authorization Request Created' : 'Request Object Created',
      description: `request_id=${requestID} mode=${responseMode}`,
      data: unsignedParameters
        ? {
            responseMode,
            state: requestData.state,
            nonce: requestData.nonce,
          }
        : {
            requestUri: requestURI,
            responseMode,
            state: requestData.state,
            nonce: requestData.nonce,
          },
    })

    return requestData
  }

  private async fetchVerificationResult(requestID: string): Promise<Record<string, unknown> | null> {
    const { response, data } = await this.makeRequest('GET', `${this.config.baseUrl}/result/${requestID}`, {
      headers: { Accept: 'application/json' },
      step: 'Fetch verifier result',
      rfcReference: 'OpenID4VP 1.0',
    })
    if (!response.ok) {
      throw new Error(`Result lookup failed (${response.status})`)
    }

    const payload = data as Record<string, unknown>
    const status = String(payload.status || '')
    if (status !== 'completed') {
      return null
    }
    return payload
  }

  private applyVerificationResult(requestID: string, resultData: Record<string, unknown>): void {
    const result = (resultData.result || {}) as Record<string, unknown>
    const policy = (result.policy || {}) as Record<string, unknown>
    const allowed = Boolean(policy.allowed)
    const reasons = Array.isArray(policy.reasons) ? policy.reasons : []
    const reasonCodes = Array.isArray(policy.reason_codes) ? policy.reason_codes : []
    const credentialEvidence = (result.credential_evidence || {}) as Record<string, unknown>
    const checks = {
      nonceValidated: Boolean(result.nonce_validated),
      audienceValidated: Boolean(result.audience_validated),
      expiryValidated: Boolean(result.expiry_validated),
      holderBindingVerified: Boolean(result.holder_binding_verified),
    }

    this.addVCArtifact({
      type: 'verification_result',
      title: 'Verifier Policy Decision',
      format: 'oid4vp-policy',
      rfcReference: 'OpenID4VP 1.0 Section 8.2',
      json: {
        request_id: requestID,
        result,
      },
      metadata: {
        allowed,
        policyCode: String(policy.code || ''),
        reasons,
        reasonCodes,
        checks,
        credentialEvidence,
      },
    })

    this.addEvent({
      type: allowed ? 'security' : 'error',
      title: allowed ? 'Verifier Policy: Allowed' : 'Verifier Policy: Denied',
      description: String(policy.message || (allowed ? 'Presentation accepted' : 'Presentation denied')),
      data: {
        requestId: requestID,
        policyCode: policy.code,
        reasons,
        reasonCodes,
        nonceValidated: checks.nonceValidated,
        audienceValidated: checks.audienceValidated,
        expiryValidated: checks.expiryValidated,
        holderBindingVerified: checks.holderBindingVerified,
      },
    })

    if (!allowed) {
      throw new Error(`Verifier policy denied request ${requestID}`)
    }
  }

}

/**
 * Reads the authorization_request_parameters member of the verifier's create
 * response: the parameters of an unsigned request, each a string, with object
 * parameters JSON-serialized (OpenID4VP 1.0 Section 5.1). Returns null when
 * the verifier answered with a signed Request Object instead.
 */
function authorizationRequestParameters(value: unknown): Record<string, string> | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return null
  }
  const parameters: Record<string, string> = {}
  for (const [name, parameter] of Object.entries(value as Record<string, unknown>)) {
    if (typeof parameter !== 'string') {
      throw new Error(`OID4VP authorization request parameter ${name} is not a string`)
    }
    parameters[name] = parameter
  }
  return Object.keys(parameters).length > 0 ? parameters : null
}

/** Builds the openid4vp: URI that hands an Authorization Request to a wallet. */
function authorizationRequestURI(parameters: Record<string, string>): string {
  const uri = new URL('openid4vp://authorize')
  uri.search = new URLSearchParams(parameters).toString()
  return uri.toString()
}
