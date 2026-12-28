import { FlowExecutorBase, type FlowEvent, type FlowExecutorConfig } from './base'
import { getSSFLab, SSF_DELIVERY_POLL, SSF_DELIVERY_PUSH, updateSSFLab } from '../ssf/lab-store'
import type { SecurityState } from '../ssf/types'
import {
  ReceiverRejection,
  SETRejected,
  StreamConfigurationRejected,
  TransmitterConfigurationRejected,
  acknowledgementRequest,
  parseSET,
  pollRequest,
  receiverIdentifier,
  transmitterConfigurationUrl,
  transmitterEndpoint,
  validateSET,
  validateStreamConfiguration,
  validateTransmitterConfiguration,
  type SETErrorReport,
  type StreamConfiguration,
  type TransmitterConfiguration,
  type TransmitterKey,
} from '../ssf/receiver'

/** The Flow card the lab's own checks of the Transmitter Configuration Metadata go under. */
const CONFIGURATION_PHASE = 'Transmitter Configuration Metadata'

/** The Flow card the lab's own checks of its stream's configuration go under. */
const STREAM_PHASE = 'Stream Configuration'

/**
 * The URL a GET for one stream's configuration is sent to: the Configuration
 * Endpoint with the stream_id query parameter (OpenID SSF 1.0 Section
 * 8.1.1.2). A PATCH names its stream in the body (Section 8.1.1.3) and is sent
 * to the Configuration Endpoint itself.
 */
function streamUrl(configurationEndpoint: string, streamId: string): string {
  const url = new URL(configurationEndpoint)
  url.searchParams.set('stream_id', streamId)
  return url.toString()
}

export class SSFLabExecutor extends FlowExecutorBase {
  readonly flowType = 'ssf-lab'
  readonly flowName = 'SSF in Looking Glass'
  readonly rfcReference = 'RFC 8417, RFC 8935, RFC 8936, OpenID SSF 1.0'

  /**
   * The metadata this Receiver last retrieved and validated. Fire event
   * retrieves it when there is none; Verify stream retrieves it again.
   */
  private transmitterConfiguration: TransmitterConfiguration | null = null

  /** The keys of the Transmitter's JWK Set, as last retrieved from the metadata's jwks_uri. */
  private transmitterKeys: TransmitterKey[] | null = null

  constructor(config: FlowExecutorConfig) {
    super(config)
  }

  /** The Issuer of the Transmitter this Receiver is configured with. */
  private get issuer(): string {
    return this.config.ssfTransmitterIssuer ?? ''
  }

  /** What this Receiver is identified by to its Transmitter. */
  private get receiver(): string {
    return receiverIdentifier(this.issuer)
  }

  async execute(): Promise<void> {
    this.abortController = new AbortController()
    this.updateState({ status: 'executing', currentStep: 'Firing security event' })

    try {
      const lab = getSSFLab()
      const intent = lab.intent
      updateSSFLab({ intent: 'fire' })

      if (intent === 'verify') {
        await this.runStreamConfiguration()
        this.updateState({
          status: 'idle',
          currentStep: 'Stream inspected — RP account state is unchanged',
        })
        return
      }

      if (!this.transmitterConfiguration) {
        this.transmitterConfiguration = await this.retrieveTransmitterConfiguration()
      }
      const configuration = this.transmitterConfiguration
      const configurationEndpoint = transmitterEndpoint(configuration, 'configuration_endpoint')
      const streamId = await this.resolveStreamID(configurationEndpoint)

      if (lab.deliveryMethod) {
        await this.patchDelivery(configurationEndpoint, streamId, lab.deliveryMethod)
      }

      if (!lab.subjectIdentifier || !lab.eventId) {
        throw new Error('Select a subject and event before firing')
      }
      const stream = await this.readStream(configurationEndpoint, streamId)
      await this.fireEvent(configuration, stream, lab.eventId, lab.subjectIdentifier)
      if (lab.deliveryMethod === SSF_DELIVERY_POLL) {
        await this.pollAndAck(configuration, stream)
      }
      await this.refreshSecurityState(lab.subjectIdentifier)

      this.updateState({
        status: 'idle',
        currentStep: 'Ready to fire another event',
      })
    } catch (error) {
      let description = error instanceof Error ? error.message : 'SSF lab execution failed'
      if (error instanceof ReceiverRejection) {
        description = `${error.message} (${error.reference})`
      }
      this.updateState({
        status: 'idle',
        currentStep: description,
        error: { code: 'ssf_lab_error', description },
      })
    }
  }

  private async jsonRequest(method: string, url: string, options: {
    body?: unknown
    headers?: Record<string, string>
    step: string
    rfcReference?: string
  }): Promise<{ response: Response; data: unknown }> {
    const headers: Record<string, string> = { Accept: 'application/json', ...options.headers }
    let body: string | undefined
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json'
      body = JSON.stringify(options.body)
    }
    return this.makeRequest(method, url, {
      headers,
      body,
      step: options.step,
      rfcReference: options.rfcReference,
    })
  }

  /**
   * Adds an event for a check the lab makes itself, under the Flow card named
   * phase. The SSF Flow tab is otherwise the Looking Glass bus, where these
   * checks do not appear.
   */
  private addReceiverEvent(phase: string, event: Omit<FlowEvent, 'id' | 'timestamp' | 'phase'>): void {
    const step = this.state.currentStep
    this.updateState({ currentStep: phase })
    this.addEvent(event)
    this.updateState({ currentStep: step })
  }

  private async resolveStreamID(configurationEndpoint: string): Promise<string> {
    const { data } = await this.jsonRequest('GET', configurationEndpoint, {
      step: 'List stream configuration',
      rfcReference: 'OpenID SSF 1.0 Section 8.1.1.2',
    })
    if (Array.isArray(data) && data.length > 0) {
      const id = (data[0] as { stream_id?: string }).stream_id
      if (id) return id
    }
    if (data && typeof data === 'object' && 'stream_id' in data) {
      const id = (data as { stream_id?: string }).stream_id
      if (id) return id
    }
    const created = await this.jsonRequest('POST', configurationEndpoint, {
      body: {
        delivery: { method: SSF_DELIVERY_PUSH },
      },
      step: 'Create Event Stream',
      rfcReference: 'OpenID SSF 1.0 Section 8.1.1.1',
    })
    const streamId = (created.data as { stream_id?: string })?.stream_id
    if (!streamId) {
      throw new Error(`stream_id missing from POST ${configurationEndpoint}`)
    }
    return streamId
  }

  private async patchDelivery(configurationEndpoint: string, streamId: string, method: string): Promise<void> {
    await this.jsonRequest('PATCH', configurationEndpoint, {
      body: {
        stream_id: streamId,
        delivery: { method },
      },
      step: 'Update stream delivery method',
      rfcReference: 'OpenID SSF 1.0 Section 8.1.1.3',
    })
  }

  /**
   * Reads the stream's configuration from the Configuration Endpoint and
   * checks that the stream is this Receiver's: its aud holds the identifier
   * this Receiver has for itself (OpenID SSF 1.0 Section 8.1.1). The outcome
   * is recorded under the stream's Flow card.
   */
  private async readStream(configurationEndpoint: string, streamId: string): Promise<StreamConfiguration> {
    const url = streamUrl(configurationEndpoint, streamId)
    const { response, data } = await this.jsonRequest('GET', url, {
      step: 'Read stream configuration',
      rfcReference: 'OpenID SSF 1.0 Section 8.1.1.2',
    })
    if (response.status !== 200) {
      throw new Error(`Stream configuration unavailable: GET ${url} answered ${response.status}`)
    }
    const read = typeof data === 'object' && data !== null ? data as Record<string, unknown> : {}
    const evidence = {
      stream_id: streamId,
      issuer: this.issuer,
      stream_iss: read.iss,
      receiver: this.receiver,
      stream_aud: read.aud,
    }
    let stream: StreamConfiguration
    try {
      stream = validateStreamConfiguration(this.issuer, this.receiver, data)
    } catch (error) {
      if (error instanceof StreamConfigurationRejected) {
        this.addReceiverEvent(STREAM_PHASE, {
          type: 'error',
          title: 'Stream Configuration Rejected',
          description: `${error.message}. The stream is not used`,
          rfcReference: error.reference,
          data: evidence,
        })
      }
      throw error
    }
    this.addReceiverEvent(STREAM_PHASE, {
      type: 'security',
      title: 'Stream Configuration Validated',
      description: 'The iss of the stream is the Issuer the Transmitter Configuration Metadata was retrieved from, ' +
        'and its aud holds the identifier this Receiver has for itself',
      rfcReference: 'OpenID SSF 1.0 Section 8.1.1.2',
      data: evidence,
    })
    return stream
  }

  /**
   * Retrieves the Transmitter's JWK Set from the jwks_uri of the validated
   * metadata (OpenID SSF 1.0 Section 7.1) and keeps its keys.
   */
  private async retrieveTransmitterKeys(configuration: TransmitterConfiguration): Promise<TransmitterKey[]> {
    const jwksUri = transmitterEndpoint(configuration, 'jwks_uri')
    const { response, data } = await this.jsonRequest('GET', jwksUri, {
      step: 'Fetch Transmitter JWKS',
      rfcReference: 'RFC 7517',
    })
    let jwkSet: unknown = data
    if (typeof data === 'string') {
      // A JWK Set served as application/jwk-set+json reaches here as text.
      try {
        jwkSet = JSON.parse(data)
      } catch {
        jwkSet = undefined
      }
    }
    const keys = typeof jwkSet === 'object' && jwkSet !== null ? (jwkSet as { keys?: unknown }).keys : undefined
    if (response.status !== 200 || !Array.isArray(keys)) {
      throw new Error(`Transmitter JWK Set unavailable: GET ${jwksUri} answered ${response.status} and gave no keys array`)
    }
    this.transmitterKeys = keys.filter((key): key is TransmitterKey => typeof key === 'object' && key !== null)
    return this.transmitterKeys
  }

  /**
   * The Transmitter's keys to validate a SET with. The JWK Set is retrieved
   * when none is held, and again when the one held has no key with the kid of
   * the SET, since the Transmitter may have changed its signing key since.
   */
  private async transmitterKeysFor(configuration: TransmitterConfiguration, kid: unknown): Promise<TransmitterKey[]> {
    if (this.transmitterKeys && (typeof kid !== 'string' || this.transmitterKeys.some(key => key.kid === kid))) {
      return this.transmitterKeys
    }
    return this.retrieveTransmitterKeys(configuration)
  }

  /**
   * Retrieves the Transmitter Configuration Metadata from the Issuer this
   * Receiver is configured with, and validates it. OpenID SSF 1.0 Section
   * 7.2.1: "A Transmitter Configuration Document MUST be queried using an HTTP
   * "GET" request at the previously specified path." Section 7.2.4: "If any of
   * the validation procedures defined in this specification fail, any
   * operations requiring the information that failed to correctly validate
   * MUST be aborted and the information that failed to validate MUST NOT be
   * used." Metadata that names another issuer is rejected here, before any
   * endpoint in it is read.
   */
  private async retrieveTransmitterConfiguration(): Promise<TransmitterConfiguration> {
    const issuer = this.issuer
    let url = ''
    let returned: unknown
    try {
      url = transmitterConfigurationUrl(issuer)
      let retrieved: { response: Response; data: unknown } | null = null
      let failure = ''
      try {
        retrieved = await this.jsonRequest('GET', url, {
          step: 'Transmitter Configuration Request',
          rfcReference: 'OpenID SSF 1.0 Section 7.2.1',
        })
      } catch (error) {
        failure = error instanceof Error ? error.message : String(error)
      }
      if (!retrieved) {
        throw new Error(
          `Transmitter Configuration Metadata unavailable: GET ${url} did not complete (${failure}). ` +
          'The URL is formed from the Issuer this Receiver is configured with, SHOWCASE_BASE_URL on the frontend'
        )
      }
      if (retrieved.response.status !== 200) {
        throw new Error(
          `Transmitter Configuration Metadata unavailable: GET ${url} answered ${retrieved.response.status} ` +
          '(OpenID SSF 1.0 Section 7.2.3: a successful response uses 200 OK)'
        )
      }
      if (typeof retrieved.data === 'object' && retrieved.data !== null) {
        returned = (retrieved.data as Record<string, unknown>).issuer
      }
      const configuration = validateTransmitterConfiguration(issuer, retrieved.data)
      this.addReceiverEvent(CONFIGURATION_PHASE, {
        type: 'security',
        title: 'Transmitter Configuration Validated',
        description: 'The issuer in the metadata is identical to the Issuer the metadata was retrieved from',
        rfcReference: 'OpenID SSF 1.0 Section 7.2.4',
        data: {
          issuer_used_for_retrieval: issuer,
          issuer_returned: configuration.issuer,
          configuration_url: url,
        },
      })
      return configuration
    } catch (error) {
      if (error instanceof TransmitterConfigurationRejected) {
        this.addReceiverEvent(CONFIGURATION_PHASE, {
          type: 'error',
          title: url ? 'Transmitter Configuration Rejected' : 'Transmitter Issuer Not Usable',
          description: url ? `${error.message}. Nothing in the metadata is used` : error.message,
          rfcReference: error.reference,
          data: {
            issuer_used_for_retrieval: issuer,
            issuer_returned: returned,
            configuration_url: url,
          },
        })
      }
      throw error
    }
  }

  /**
   * Validates a SET this Receiver was given, as RFC 8935 Section 2 has a SET
   * Recipient do: it parses as a SET of the profile of OpenID SSF 1.0 Section
   * 4.1, its iss is the issuer of the validated metadata and the iss of the
   * stream's configuration (Section 4.1.6), its signature verifies with the
   * Transmitter's key, its aud holds this Receiver's identifier, and an nbf it
   * carries has passed. The outcome is recorded under the SET's Flow card, and
   * the rejection is returned when the SET fails.
   */
  private async checkSET(
    configuration: TransmitterConfiguration,
    stream: StreamConfiguration,
    set: string,
    receivedBy: string
  ): Promise<SETRejected | null> {
    let header: Record<string, unknown> = {}
    let claims: Record<string, unknown> = {}
    try {
      ({ header, claims } = parseSET(set))
    } catch (error) {
      if (!(error instanceof SETRejected)) {
        throw error
      }
      // validateSET reports a SET that does not parse.
    }
    const jti = typeof claims.jti === 'string' ? claims.jti : ''
    const phase = jti ? `SET ${jti.slice(0, 8)}` : 'SET'
    const data = {
      jti,
      typ: header.typ,
      alg: header.alg,
      kid: header.kid,
      iss: claims.iss,
      aud: claims.aud,
      issuer: configuration.issuer,
      jwks_uri: configuration.jwks_uri,
      stream_iss: stream.iss,
      receiver: this.receiver,
      received_by: receivedBy,
    }
    try {
      const keys = await this.transmitterKeysFor(configuration, header.kid)
      await validateSET(set, { configuration, keys, stream, receiver: this.receiver })
    } catch (error) {
      if (!(error instanceof SETRejected)) {
        throw error
      }
      this.addReceiverEvent(phase, {
        type: 'error',
        title: 'Stream lab: SET rejected',
        description: `${error.message} (${error.err}). The SET is not used`,
        rfcReference: error.reference,
        data: { ...data, err: error.err },
      })
      return error
    }
    this.addReceiverEvent(phase, {
      type: 'security',
      title: 'Stream lab: SET validated',
      description:
        `The SET ${receivedBy} is typed ${JSON.stringify(header.typ)} and holds no sub or exp, ` +
        'its iss is identical to the issuer in the Transmitter Configuration Metadata and to the iss of the stream\'s configuration, ' +
        `its signature verifies with the key ${JSON.stringify(header.kid)} of the Transmitter's JWK Set, ` +
        'and its aud holds this Receiver\'s identifier',
      rfcReference: 'RFC 8935 Section 2',
      data,
    })
    return null
  }

  /**
   * Verify stream. The metadata is retrieved again, and every request after
   * that goes to an endpoint the validated metadata gives (OpenID SSF 1.0
   * Section 7.1), not to a path this Receiver assumes.
   */
  private async runStreamConfiguration(): Promise<void> {
    this.transmitterConfiguration = null
    this.transmitterKeys = null
    const configuration = await this.retrieveTransmitterConfiguration()
    this.transmitterConfiguration = configuration
    const configurationEndpoint = transmitterEndpoint(configuration, 'configuration_endpoint')
    const verificationEndpoint = transmitterEndpoint(configuration, 'verification_endpoint')

    const streamId = await this.resolveStreamID(configurationEndpoint)
    await this.readStream(configurationEndpoint, streamId)
    await this.retrieveTransmitterKeys(configuration)
    const { response } = await this.jsonRequest('POST', verificationEndpoint, {
      body: { stream_id: streamId, state: crypto.randomUUID() },
      step: 'Trigger stream verification',
      rfcReference: 'OpenID SSF 1.0 Section 8.1.4.2',
    })
    if (response.status !== 204) {
      throw new Error(`verification expected 204, got ${response.status}`)
    }
  }

  /**
   * Asks the lab's event trigger to have the Transmitter issue a SET. The
   * trigger is the lab's own control, not an endpoint of the specification, so
   * it is not in the metadata. The SET it returns is used only when it passes
   * the validation of a SET this Receiver receives on the stream.
   */
  private async fireEvent(
    configuration: TransmitterConfiguration,
    stream: StreamConfiguration,
    eventId: string,
    subjectIdentifier: string
  ): Promise<void> {
    const { response, data } = await this.jsonRequest('POST', `${this.config.baseUrl}/actions/${eventId}`, {
      body: { subject_identifier: subjectIdentifier },
      step: `Fire ${eventId}`,
      rfcReference: 'RFC 8417 Section 2',
    })
    if (!response.ok) {
      const err = (data as { error?: string })?.error || `HTTP ${response.status}`
      throw new Error(err)
    }
    // The Transmitter keeps a SET only until its delivery is settled, so the
    // SET comes from the response that made it.
    const token = (data as { set_token?: string })?.set_token
    if (token) {
      const rejection = await this.checkSET(configuration, stream, token, 'returned by the event trigger')
      if (rejection) {
        throw rejection
      }
      const decoded = this.decodeJwt(token, 'set')
      this.updateState({
        decodedTokens: [...this.state.decodedTokens, decoded],
        tokens: { ...this.state.tokens, idToken: token },
      })
    }
  }

  /**
   * Polls the stream and acknowledges the SETs that pass validation: RFC 8936
   * Section 2.1 has the SET Recipient acknowledge "after validating previously
   * received SETs". A SET that fails is not acknowledged: it is reported in
   * setErrs with the registered error code of the failure (RFC 8936 Section
   * 2.4.4, RFC 8935 Section 2.4). RFC 8936 Section 2.6 has a request that
   * carries error responses also carry a Content-Language header field.
   */
  private async pollAndAck(configuration: TransmitterConfiguration, stream: StreamConfiguration): Promise<void> {
    const pollURL = stream.deliveryEndpoint
    if (!pollURL) {
      throw new Error('poll delivery.endpoint_url missing from stream configuration')
    }
    const { data: pollData } = await this.jsonRequest('POST', pollURL, {
      body: pollRequest(),
      step: 'Poll Transmitter for SETs',
      rfcReference: 'RFC 8936 Section 2',
    })
    const sets = (pollData as { sets?: Record<string, string> })?.sets || {}
    const ack: string[] = []
    const setErrs: Record<string, SETErrorReport> = {}
    let rejected: SETRejected | null = null
    for (const [jti, set] of Object.entries(sets)) {
      const rejection = await this.checkSET(configuration, stream, set, 'received by poll')
      if (rejection) {
        setErrs[jti] = { err: rejection.err, description: rejection.message }
        rejected = rejected ?? rejection
      } else {
        ack.push(jti)
      }
    }
    if (rejected) {
      await this.jsonRequest('POST', pollURL, {
        body: acknowledgementRequest(ack, setErrs),
        headers: { 'Content-Language': 'en' },
        step: 'Acknowledge polled SETs and report SET errors',
        rfcReference: 'RFC 8936 Section 2.4.4',
      })
      throw rejected
    }
    if (ack.length > 0) {
      await this.jsonRequest('POST', pollURL, {
        body: acknowledgementRequest(ack),
        step: 'Acknowledge polled SETs',
        rfcReference: 'RFC 8936 Section 2.4',
      })
    }
  }

  private async refreshSecurityState(email: string): Promise<void> {
    const { response, data } = await this.jsonRequest('GET', `${this.config.baseUrl}/security-state/${encodeURIComponent(email)}`, {
      step: 'Read RP security state',
    })
    if (!response.ok) return
    updateSSFLab({ securityState: data as SecurityState })
  }
}

export { SSF_DELIVERY_POLL, SSF_DELIVERY_PUSH }
