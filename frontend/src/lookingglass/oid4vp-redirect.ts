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
 *
 * A browser that loads the redirect in the tab Looking Glass was in leaves
 * /callback as the only page of that session. Looking Glass hands it the
 * transaction_id as its page is unloaded, and /callback reads the result.
 */

import { walletAPIURL } from './wallet-client'

/** Path of the redirect_uri the verifier returns. */
export const OID4VP_REDIRECT_PATH = '/callback'

/** The wallet's redirect route, as it returns it in wallet_redirect_path. */
const WALLET_REDIRECT_PATH = /^\/api\/redirect\/[A-Za-z0-9_-]+$/

/** The verifier's result interface (OpenID4VP 1.0 Section 13.3, step 8). */
export const OID4VP_RESULT_PATH = '/oid4vp/result'

const OID4VP_REDIRECT_CHANNEL = 'protocolsoup.oid4vp.redirect'

const OID4VP_REPLACED_SESSION_KEY = 'protocolsoup.oid4vp.replaced_session'

/** Where Looking Glass lives; the only place a replaced session returns to. */
const LOOKING_GLASS_PATH = /^\/looking-glass(\?[^#]*)?$/

/** A Looking Glass session whose page was replaced in its own tab. */
export interface OID4VPReplacedSession {
  /** transaction_id of the request the session created. */
  transactionID: string
  /** The Looking Glass address the session was at. */
  returnPath: string
}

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

function tabStorage(): Storage | null {
  try {
    return typeof window === 'undefined' ? null : window.sessionStorage
  } catch {
    return null
  }
}

/**
 * Keeps the transaction_id of a Looking Glass session for the page that
 * replaces it in this tab. Called as the Looking Glass page is unloaded.
 * sessionStorage belongs to the tab: a tab opened for the redirect holds a
 * copy made when it was opened, before this is written.
 */
export function keepOID4VPSessionForThisTab(transactionID: string): void {
  const session: OID4VPReplacedSession = {
    transactionID,
    returnPath: window.location.pathname + window.location.search,
  }
  try {
    tabStorage()?.setItem(OID4VP_REPLACED_SESSION_KEY, JSON.stringify(session))
  } catch {
    // Storage is unavailable: the result stays unread, as it was.
  }
}

/** Forgets a kept session: its Looking Glass page is running in this tab. */
export function clearOID4VPSessionOfThisTab(): void {
  try {
    tabStorage()?.removeItem(OID4VP_REPLACED_SESSION_KEY)
  } catch {
    // Nothing was kept.
  }
}

/**
 * Takes the session Looking Glass kept for this tab, once. Returns null when
 * the Looking Glass page was not replaced by this one.
 */
export function takeOID4VPSessionOfThisTab(): OID4VPReplacedSession | null {
  let raw: string | null
  try {
    raw = tabStorage()?.getItem(OID4VP_REPLACED_SESSION_KEY) ?? null
  } catch {
    return null
  }
  if (!raw) {
    return null
  }
  clearOID4VPSessionOfThisTab()
  try {
    const kept = JSON.parse(raw) as Record<string, unknown>
    const transactionID = typeof kept.transactionID === 'string' ? kept.transactionID : ''
    const returnPath = typeof kept.returnPath === 'string' && LOOKING_GLASS_PATH.test(kept.returnPath)
      ? kept.returnPath
      : '/looking-glass'
    return transactionID ? { transactionID, returnPath } : null
  } catch {
    return null
  }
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
