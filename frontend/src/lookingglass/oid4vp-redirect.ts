/**
 * The Verifier frontend's side of the redirect_uri a Response Endpoint
 * returns (OpenID4VP 1.0 Section 8.2).
 *
 * The Wallet redirects the user agent to /callback with a Response Code in
 * the fragment: its redirect route answers 303 See Other with the redirect_uri
 * in Location. That page hands the code to the Looking Glass session in the
 * same browser, which holds the transaction_id of the request it created and
 * needs both to read the result (Section 14.2). A BroadcastChannel reaches
 * only pages of this origin in this browser, so a redirect that arrives in
 * another browser delivers the code to no session.
 */

import { walletAPIURL } from './wallet-client'

/** Path of the redirect_uri the verifier returns. */
export const OID4VP_REDIRECT_PATH = '/callback'

/** The wallet's redirect route, as it returns it in wallet_redirect_path. */
const WALLET_REDIRECT_PATH = /^\/api\/redirect\/[A-Za-z0-9_-]+$/

const OID4VP_REDIRECT_CHANNEL = 'protocolsoup.oid4vp.redirect'

export type OID4VPRedirectMessage =
  /** The page the Wallet redirected to, with the Response Code it received. */
  | { type: 'response_code'; responseCode: string }
  /** A session whose result that Response Code released. */
  | { type: 'response_code_accepted' }

export function openOID4VPRedirectChannel(): BroadcastChannel | null {
  return typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel(OID4VP_REDIRECT_CHANNEL)
}

export function readOID4VPRedirectMessage(data: unknown): OID4VPRedirectMessage | null {
  if (!data || typeof data !== 'object') {
    return null
  }
  const message = data as Record<string, unknown>
  if (message.type === 'response_code' && typeof message.responseCode === 'string' && message.responseCode) {
    return { type: 'response_code', responseCode: message.responseCode }
  }
  if (message.type === 'response_code_accepted') {
    return { type: 'response_code_accepted' }
  }
  return null
}

/**
 * Returns the address of the wallet's redirect route for a presentation, for
 * this browser to open as the wallet's user agent. The wallet answers it once
 * with 303 See Other and the redirect_uri in Location.
 *
 * The route is returned only when the redirect_uri the wallet reports is this
 * verifier's own: /callback at this origin, with a response_code in the
 * fragment. Any other value returns null and nothing is opened.
 */
export function walletRedirectURL(redirectURI: string, walletRedirectPath: string): string | null {
  if (!WALLET_REDIRECT_PATH.test(walletRedirectPath)) {
    return null
  }
  let parsed: URL
  try {
    parsed = new URL(redirectURI)
  } catch {
    return null
  }
  if (parsed.origin !== window.location.origin || parsed.pathname !== OID4VP_REDIRECT_PATH) {
    return null
  }
  if (!new URLSearchParams(parsed.hash.slice(1)).get('response_code')) {
    return null
  }
  return walletAPIURL(walletRedirectPath)
}
