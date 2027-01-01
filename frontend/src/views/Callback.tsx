/**
 * Callback Page
 * 
 * Handles OAuth 2.0 / OIDC callbacks from the authorization server.
 * Supports multiple callback types:
 * - Authorization Code: code in query string
 * - Implicit: tokens in URL fragment
 * - Hybrid: code and/or tokens in fragment
 *
 * It is also the redirect_uri the OpenID4VP verifier's Response Endpoint
 * returns (OpenID4VP 1.0 Section 8.2): a Wallet redirects the user agent
 * here with a Response Code in the fragment.
 */

'use client'

import { useEffect, useRef, useState } from 'react'
import Link from 'next/link'
import { CheckCircle, CheckCircle2, XCircle, Loader2, ArrowLeft, AlertTriangle } from 'lucide-react'
import { buildLookingGlassPath } from '@/components/palette/runDispatch'
import {
  OID4VP_RESULT_PATH,
  openOID4VPRedirectChannel,
  readOID4VPRedirectMessage,
  takeOID4VPSessionOfThisTab,
  type OID4VPReplacedSession,
} from '@/lookingglass/oid4vp-redirect'

type CallbackType = 'authorization_code' | 'implicit' | 'hybrid' | 'oid4vp_response_code' | 'error' | 'unknown'

interface CallbackData {
  type: CallbackType
  // Authorization code flow
  code?: string
  /** OpenID4VP Response Code from the fragment of the verifier's redirect_uri */
  response_code?: string
  // Common
  state?: string
  /** RFC 9207 issuer identifier of the authorization server that created the response */
  iss?: string
  // Implicit/Hybrid tokens
  access_token?: string
  id_token?: string
  token_type?: string
  expires_in?: number
  // Error
  error?: string
  error_description?: string
}

export function Callback() {
  const [status, setStatus] = useState<'processing' | 'success' | 'error'>('processing')
  const [callbackData, setCallbackData] = useState<CallbackData | null>(null)
  const [responseCodeAccepted, setResponseCodeAccepted] = useState(false)
  // The Response Code read from the fragment, kept here because the fragment
  // is removed from the address once it has been read.
  const receivedResponseCode = useRef('')
  // The Looking Glass session this page replaced in its tab, read once.
  const replacedSession = useRef<OID4VPReplacedSession | null | undefined>(undefined)
  const resultRequested = useRef(false)
  const [ownSession, setOwnSession] = useState<OID4VPReplacedSession | null>(null)
  const [ownResult, setOwnResult] = useState<OID4VPResultAnswer | null>(null)

  useEffect(() => {
    // Parse both query string and fragment
    const queryParams = Object.fromEntries(new URLSearchParams(window.location.search).entries())
    const fragmentParams = parseFragment(window.location.hash)
    if (receivedResponseCode.current && !fragmentParams.response_code) {
      fragmentParams.response_code = receivedResponseCode.current
    }
    
    // Determine callback type and extract data
    const data: CallbackData = {
      ...extractCallbackData(queryParams, fragmentParams),
      iss: queryParams.iss ?? fragmentParams.iss,
    }
    setCallbackData(data)

    if (data.type === 'oid4vp_response_code' && data.response_code) {
      setStatus('success')
      // The Response Code is a secret of this redirect: take it out of the
      // address bar and the session history.
      receivedResponseCode.current = data.response_code
      window.history.replaceState(null, '', window.location.pathname)
      // OpenID4VP 1.0 Section 14.2: the frontend passes the Response Code
      // when it fetches the Authorization Response. The session that created
      // the request is a Looking Glass page in this browser, and only it
      // holds the transaction_id the verifier finds the result by.
      if (replacedSession.current === undefined) {
        replacedSession.current = takeOID4VPSessionOfThisTab()
      }
      if (replacedSession.current) {
        setOwnSession(replacedSession.current)
        // The browser loaded the redirect in the Looking Glass tab, so this
        // page is what is left of that session and reads the result itself.
        // The verifier releases a result once, so it is asked once.
        if (!resultRequested.current) {
          resultRequested.current = true
          void readOID4VPResult(replacedSession.current.transactionID, data.response_code).then(setOwnResult)
        }
        return
      }
      const channel = openOID4VPRedirectChannel()
      if (!channel) {
        return
      }
      channel.onmessage = (event: MessageEvent) => {
        if (readOID4VPRedirectMessage(event.data)?.type === 'response_code_accepted') {
          setResponseCodeAccepted(true)
        }
      }
      channel.postMessage({ type: 'response_code', responseCode: data.response_code })
      return () => channel.close()
    }

    // Send to parent window if this is a popup
    if (window.opener) {
      sendToParent(data, { fragmentError: Boolean(fragmentParams.error) && !queryParams.error })
      
      if (data.error) {
        setStatus('error')
      } else if (data.code || data.access_token || data.id_token) {
        setStatus('success')
        // Auto-close after brief delay
        setTimeout(() => window.close(), 1500)
      }
    } else {
      // Standalone page
      if (data.error) {
        setStatus('error')
      } else if (data.code || data.access_token || data.id_token) {
        setStatus('success')
      } else {
        setStatus('error')
      }
    }
  }, [])

  useEffect(() => {
    // A tab Looking Glass opened for the redirect closes once its Response
    // Code has released the result, as the OAuth popups do.
    if (!responseCodeAccepted || !window.opener) {
      return
    }
    const timer = setTimeout(() => window.close(), 1500)
    return () => clearTimeout(timer)
  }, [responseCodeAccepted])

  const lookingGlassReturnPath = callbackData
    ? lookingGlassPathForCallback(callbackData)
    : buildLookingGlassPath({ protocolId: 'oauth2', flowId: 'authorization_code_pkce' })

  if (callbackData?.type === 'oid4vp_response_code' && callbackData.response_code) {
    return (
      <OID4VPRedirect
        responseCode={callbackData.response_code}
        accepted={responseCodeAccepted}
        replacedSession={ownSession}
        result={ownResult}
      />
    )
  }

  return (
    <div className="min-h-[80vh] flex items-center justify-center">
        <div className="glass rounded-xl p-8 max-w-lg w-full">
          {status === 'processing' && (
            <div className="text-center">
              <Loader2 className="w-16 h-16 mx-auto text-accent-cyan animate-spin mb-4" />
              <h1 className="text-xl font-bold text-white mb-2">Processing...</h1>
              <p className="text-surface-400">Handling authorization callback</p>
            </div>
          )}

          {status === 'success' && callbackData && (
            <div className="text-center">
              <div className="w-16 h-16 mx-auto rounded-full bg-green-500/10 flex items-center justify-center mb-4">
                <CheckCircle className="w-10 h-10 text-green-400" />
              </div>
              <h1 className="text-xl font-bold text-white mb-2">Authorization Successful!</h1>
              <p className="text-surface-400 mb-4">
                {window.opener 
                  ? 'This window will close automatically.' 
                  : 'Authorization complete.'}
              </p>

              {/* Callback Details */}
              <CallbackDetails data={callbackData} />

              {!window.opener && (
                <Link
                  href={lookingGlassReturnPath}
                  className="inline-flex items-center gap-2 mt-6 px-4 py-2 rounded-lg bg-accent-cyan/10 border border-accent-cyan/20 text-accent-cyan hover:bg-accent-cyan/20 transition-colors"
                >
                  <ArrowLeft className="w-4 h-4" />
                  Back to Looking Glass
                </Link>
              )}
            </div>
          )}

          {status === 'error' && callbackData && (
            <div className="text-center">
              <div className="w-16 h-16 mx-auto rounded-full bg-red-500/10 flex items-center justify-center mb-4">
                <XCircle className="w-10 h-10 text-red-400" />
              </div>
              <h1 className="text-xl font-bold text-white mb-2">Authorization Failed</h1>
              <p className="text-red-400 mb-4">
                {callbackData.error_description || callbackData.error || 'Unknown error'}
              </p>

              {callbackData.error && (
                <div className="text-left mt-6 p-4 rounded-lg bg-red-500/5 border border-red-500/20">
                  <h3 className="text-sm font-medium text-red-300 mb-2">Error Details:</h3>
                  <div className="space-y-1 text-xs font-mono text-red-400">
                    <div>
                      <span className="text-red-300">error:</span> {callbackData.error}
                    </div>
                    {callbackData.error_description && (
                      <div>
                        <span className="text-red-300">description:</span>{' '}
                        {callbackData.error_description}
                      </div>
                    )}
                  </div>
                </div>
              )}

              <Link
                href={lookingGlassReturnPath}
                className="inline-flex items-center gap-2 mt-6 px-4 py-2 rounded-lg bg-surface-800 border border-white/10 text-surface-300 hover:text-white hover:bg-surface-700 transition-colors"
              >
                <ArrowLeft className="w-4 h-4" />
                Back to Looking Glass
              </Link>
            </div>
          )}
        </div>
      </div>
  )
}

export default Callback

/** The verifier's answer to this page's own read of the result. */
interface OID4VPResultAnswer {
  /** HTTP status, or 0 when no response arrived. */
  status: number
  /** The response body as received, or the transport error. */
  body: string
}

/**
 * Reads the result as the frontend of the session that created the request:
 * its transaction_id and the Response Code of the redirect, in the body of a
 * POST (OpenID4VP 1.0 Section 13.3, step 8).
 */
async function readOID4VPResult(transactionID: string, responseCode: string): Promise<OID4VPResultAnswer> {
  try {
    const response = await fetch(OID4VP_RESULT_PATH, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ transaction_id: transactionID, response_code: responseCode }),
    })
    return { status: response.status, body: await response.text() }
  } catch (error) {
    return { status: 0, body: error instanceof Error ? error.message : 'The request failed' }
  }
}

function formatResultBody(body: string): string {
  try {
    return JSON.stringify(JSON.parse(body), null, 2)
  } catch {
    return body
  }
}

/**
 * What the user agent shows after a Wallet redirects it to the verifier's
 * redirect_uri: the Response Code it carried, and whether the Looking Glass
 * session that created the request has read its result with it. When this
 * page replaced that session in its tab, it shows the result it read.
 */
function OID4VPRedirect({ responseCode, accepted, replacedSession, result }: {
  responseCode: string
  accepted: boolean
  replacedSession: OID4VPReplacedSession | null
  result: OID4VPResultAnswer | null
}) {
  if (replacedSession) {
    return (
      <div className="min-h-[80vh] flex items-center justify-center">
        <div className="glass rounded-xl p-8 max-w-2xl w-full">
          <h1 className="text-xl font-bold text-white mb-2">Wallet redirect received</h1>
          <p className="text-surface-400 mb-4 text-sm">
            redirect_uri loaded in the Looking Glass tab. This page read the result (OpenID4VP 1.0 Section 14.2).
          </p>
          <div className="text-left">
            <h2 className="text-xs text-surface-400 mb-1">response_code</h2>
            <pre className="p-3 rounded-lg bg-surface-950 border border-white/10 text-xs text-surface-200 overflow-x-auto">{responseCode}</pre>
          </div>
          {result ? (
            <div className="mt-4 text-left">
              <p className={`flex items-center gap-2 text-sm ${result.status === 200 ? 'text-emerald-400' : 'text-red-400'}`} role="status">
                {result.status === 200
                  ? <CheckCircle2 className="w-4 h-4 flex-shrink-0" aria-hidden />
                  : <XCircle className="w-4 h-4 flex-shrink-0" aria-hidden />}
                <span>POST {OID4VP_RESULT_PATH} {result.status > 0 ? result.status : 'no response'}</span>
              </p>
              <pre className="mt-2 p-3 rounded-lg bg-surface-950 border border-white/10 text-xs text-surface-200 overflow-x-auto whitespace-pre-wrap break-words">{formatResultBody(result.body)}</pre>
            </div>
          ) : (
            <p className="mt-4 flex items-center gap-2 text-sm text-cyan-400" role="status">
              <Loader2 className="w-4 h-4 flex-shrink-0 animate-spin" aria-hidden />
              <span>Reading the result.</span>
            </p>
          )}
          <Link
            href={replacedSession.returnPath}
            className="inline-flex items-center gap-2 mt-6 px-4 py-2 rounded-lg bg-accent-cyan/10 border border-accent-cyan/20 text-accent-cyan hover:bg-accent-cyan/20 transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
            Back to Looking Glass
          </Link>
        </div>
      </div>
    )
  }
  return (
    <div className="min-h-[80vh] flex items-center justify-center">
      <div className="glass rounded-xl p-8 max-w-lg w-full">
        <h1 className="text-xl font-bold text-white mb-2">Wallet redirect received</h1>
        <p className="text-surface-400 mb-4 text-sm">
          redirect_uri from the verifier&apos;s Response Endpoint (OpenID4VP 1.0 Section 8.2).
        </p>
        <div className="text-left">
          <h2 className="text-xs text-surface-400 mb-1">response_code</h2>
          <pre className="p-3 rounded-lg bg-surface-950 border border-white/10 text-xs text-surface-200 overflow-x-auto">{responseCode}</pre>
        </div>
        {accepted ? (
          <p className="mt-4 flex items-center gap-2 text-sm text-emerald-400" role="status">
            <CheckCircle2 className="w-4 h-4 flex-shrink-0" aria-hidden />
            <span>Result released. Return to the Looking Glass tab.</span>
          </p>
        ) : (
          <p className="mt-4 flex items-center gap-2 text-sm text-cyan-400" role="status">
            <Loader2 className="w-4 h-4 flex-shrink-0 animate-spin" aria-hidden />
            <span>Waiting for the Looking Glass tab that created the request in this browser.</span>
          </p>
        )}
      </div>
    </div>
  )
}

/**
 * Parse URL fragment into key-value pairs
 */
function parseFragment(hash: string): Record<string, string> {
  if (!hash || hash === '#') return {}
  
  const fragment = hash.startsWith('#') ? hash.slice(1) : hash
  const params = new URLSearchParams(fragment)
  return Object.fromEntries(params.entries())
}

/**
 * Extract callback data from query and fragment params
 */
function extractCallbackData(
  query: Record<string, string>,
  fragment: Record<string, string>
): CallbackData {
  // OpenID4VP 1.0 Section 8.2: the verifier's redirect_uri carries a Response
  // Code in the fragment. No OAuth or OpenID Connect response has the member.
  if (fragment.response_code) {
    return {
      type: 'oid4vp_response_code',
      response_code: fragment.response_code,
    }
  }

  // Check for errors first (can be in query or fragment)
  const error = query.error || fragment.error
  if (error) {
    return {
      type: 'error',
      error,
      error_description: query.error_description || fragment.error_description,
      state: query.state || fragment.state,
    }
  }

  // Hybrid Flow detection — MUST come before pure authorization_code check.
  // Per OIDC Core 1.0 Section 3.3.2.5, all hybrid response params go in the fragment
  // (code + tokens together). Check for code + tokens in fragment first.
  if (fragment.code && (fragment.access_token || fragment.id_token)) {
    return {
      type: 'hybrid',
      code: fragment.code,
      access_token: fragment.access_token,
      id_token: fragment.id_token,
      token_type: fragment.token_type,
      expires_in: fragment.expires_in ? parseInt(fragment.expires_in, 10) : undefined,
      state: fragment.state,
    }
  }

  // Hybrid: code in query + tokens in fragment (non-spec-compliant servers)
  if (query.code && (fragment.access_token || fragment.id_token)) {
    return {
      type: 'hybrid',
      code: query.code,
      access_token: fragment.access_token,
      id_token: fragment.id_token,
      token_type: fragment.token_type,
      expires_in: fragment.expires_in ? parseInt(fragment.expires_in, 10) : undefined,
      state: query.state || fragment.state,
    }
  }

  // Pure Authorization Code Flow — code in query string, no fragment tokens
  if (query.code) {
    return {
      type: 'authorization_code',
      code: query.code,
      state: query.state,
    }
  }

  // Implicit Flow: tokens in fragment without code
  if (fragment.access_token || fragment.id_token) {
    return {
      type: 'implicit',
      access_token: fragment.access_token,
      id_token: fragment.id_token,
      token_type: fragment.token_type,
      expires_in: fragment.expires_in ? parseInt(fragment.expires_in, 10) : undefined,
      state: fragment.state,
    }
  }

  // Hybrid with just code in fragment (e.g. response_type="code" with response_mode="fragment")
  if (fragment.code) {
    return {
      type: 'hybrid',
      code: fragment.code,
      state: fragment.state,
    }
  }

  return { type: 'unknown' }
}

function lookingGlassPathForCallback(data: CallbackData): string {
  switch (data.type) {
    case 'implicit':
      if (data.id_token) {
        return buildLookingGlassPath({ protocolId: 'oidc', flowId: 'oidc_implicit' })
      }
      return buildLookingGlassPath({ protocolId: 'oauth2', flowId: 'implicit' })
    case 'hybrid':
      return buildLookingGlassPath({ protocolId: 'oidc', flowId: 'oidc_hybrid' })
    case 'authorization_code':
      return buildLookingGlassPath({ protocolId: 'oauth2', flowId: 'authorization_code_pkce' })
    default:
      return buildLookingGlassPath({ protocolId: 'oauth2', flowId: 'authorization_code_pkce' })
  }
}

/**
 * Send callback data to parent window
 */
function sendToParent(data: CallbackData, options?: { fragmentError?: boolean }): void {
  if (!window.opener) return

  // Determine message type based on callback type
  let messageType = 'oauth_callback'
  
  if (data.type === 'implicit' || (data.type === 'error' && options?.fragmentError)) {
    messageType = 'oauth_implicit_callback'
  } else if (data.type === 'hybrid') {
    messageType = 'oidc_hybrid_callback'
  }

  // Exclude the 'type' field from data since we're setting our own message type
  const { type: _callbackType, ...callbackData } = data
  
  // The executor validates iss (RFC 9207 Section 2.4) against the response as
  // this page received it, so both components go along undecoded.
  window.opener.postMessage({
    type: messageType,
    ...callbackData,
    response: { query: window.location.search, fragment: window.location.hash },
  }, window.location.origin)
}

/**
 * Display callback details
 */
function CallbackDetails({ data }: { data: CallbackData }) {
  return (
    <div className="text-left mt-6 p-4 rounded-lg bg-surface-900/50 border border-white/10">
      <h3 className="text-sm font-medium text-surface-300 mb-3 flex items-center gap-2">
        <span className={`px-2 py-0.5 rounded text-xs ${
          data.type === 'authorization_code' ? 'bg-blue-500/10 text-blue-400' :
          data.type === 'implicit' ? 'bg-orange-500/10 text-orange-400' :
          data.type === 'hybrid' ? 'bg-purple-500/10 text-purple-400' :
          'bg-surface-700 text-surface-400'
        }`}>
          {data.type.replace('_', ' ').toUpperCase()}
        </span>
        Callback Parameters
      </h3>

      <div className="space-y-2 text-xs font-mono">
        {data.code && (
          <div className="flex items-start gap-2">
            <span className="text-green-400 shrink-0">code:</span>
            <span className="text-surface-300 break-all">
              {data.code.substring(0, 40)}...
            </span>
          </div>
        )}

        {data.access_token && (
          <div className="flex items-start gap-2">
            <span className="text-cyan-400 shrink-0">access_token:</span>
            <span className="text-surface-300 break-all">
              {data.access_token.substring(0, 40)}...
            </span>
          </div>
        )}

        {data.id_token && (
          <div className="flex items-start gap-2">
            <span className="text-orange-400 shrink-0">id_token:</span>
            <span className="text-surface-300 break-all">
              {data.id_token.substring(0, 40)}...
            </span>
          </div>
        )}

        {data.state && (
          <div className="flex items-start gap-2">
            <span className="text-blue-400 shrink-0">state:</span>
            <span className="text-surface-300">{data.state}</span>
          </div>
        )}

        {data.iss && (
          <div className="flex items-start gap-2">
            <span className="text-blue-400 shrink-0">iss:</span>
            <span className="text-surface-300 break-all">{data.iss}</span>
          </div>
        )}

        {data.token_type && (
          <div className="flex items-start gap-2">
            <span className="text-purple-400 shrink-0">token_type:</span>
            <span className="text-surface-300">{data.token_type}</span>
          </div>
        )}

        {data.expires_in && (
          <div className="flex items-start gap-2">
            <span className="text-yellow-400 shrink-0">expires_in:</span>
            <span className="text-surface-300">{data.expires_in}s</span>
          </div>
        )}
      </div>

      {data.type === 'implicit' && (
        <div className="mt-3 p-2 rounded bg-orange-500/5 border border-orange-500/20">
          <div className="flex items-center gap-2 text-xs text-orange-400">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>Implicit flow - tokens returned in URL fragment</span>
          </div>
        </div>
      )}
    </div>
  )
}
