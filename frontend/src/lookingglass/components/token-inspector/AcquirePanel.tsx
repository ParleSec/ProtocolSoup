import { useId, useMemo, useState } from 'react'
import { ArrowUpRight, Download, Link2, Loader2, Send } from 'lucide-react'
import {
  AcquireError, exchangeInBrowser, issuerFrom, metadataProblem, namesApi, prepareRequest, readAuthorizationResponse, readTokenResponse,
  redirectsToApp, tokenCommand,
  type AuthorizationRequest, type ClientAuthentication, type ClientDetails, type IssParameterSupport, type Shell, type TokenResponse,
} from '../../token/acquire'
import { fetchServerMetadata, secureUrl, type KeyRequest } from '../../token/issuer-keys'
import type { Finding } from '../../token/profiles'
import { CopyButton, SegmentedChoice } from '../shared'
import { TextField } from './ExpectationsForm'
import { FindingList } from './FindingList'
import { BUTTON, FIELD, FIELD_LABEL, PRIMARY_BUTTON } from './status'

const EMPTY: ClientDetails = {
  issuer: '', authorizationEndpoint: '', tokenEndpoint: '', clientId: '', redirectUri: '', scope: 'openid', authentication: 'none', extra: '',
}

const AUTHENTICATION: Array<{ id: ClientAuthentication; label: string }> = [
  { id: 'none', label: 'Public' },
  { id: 'client_secret_basic', label: 'Secret (Basic)' },
  { id: 'client_secret_post', label: 'Secret (POST)' },
]

const SHELLS: Array<{ id: Shell; label: string }> = [
  { id: 'powershell', label: 'PowerShell' },
  { id: 'bash', label: 'Bash' },
]

const LINK_BUTTON = 'inline-flex min-h-11 items-center text-cyan-400 hover:text-cyan-300 disabled:cursor-not-allowed disabled:opacity-40 sm:min-h-0'

function toFinding(problem: unknown): Finding {
  return {
    status: 'fail',
    title: problem instanceof Error ? problem.message : String(problem),
    quote: problem instanceof AcquireError ? problem.quote : undefined,
  }
}

function CopyableText({ text, title }: { text: string; title: string }) {
  return (
    <div className="relative">
      <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-white/5 bg-surface-950 p-3 pr-10 text-surface-200">{text}</pre>
      <div className="absolute right-2 top-2"><CopyButton text={text} title={title} /></div>
    </div>
  )
}

interface PasteFieldProps {
  label: string
  value: string
  rows: number
  placeholder?: string
  onChange: (value: string) => void
}

function PasteField({ label, value, rows, placeholder, onChange }: PasteFieldProps) {
  const id = useId()
  return (
    <div>
      <label htmlFor={id} className={FIELD_LABEL}>{label}</label>
      <textarea id={id} rows={rows} value={value} placeholder={placeholder} spellCheck={false} autoComplete="off" onChange={(event) => onChange(event.target.value)} className={FIELD} />
    </div>
  )
}

/** Runs the authorization code grant with PKCE for a client of the reader's own. */
export function AcquirePanel({ onTokens }: { onTokens: (response: TokenResponse) => void }) {
  const [details, setDetails] = useState(EMPTY)
  const [metadataRequests, setMetadataRequests] = useState<KeyRequest[]>([])
  const [issSupport, setIssSupport] = useState<IssParameterSupport>(undefined)
  const [request, setRequest] = useState<AuthorizationRequest>()
  const [address, setAddress] = useState('')
  const [secret, setSecret] = useState('')
  /** Set when the reader chose how to exchange the code. */
  const [method, setMethod] = useState<'page' | 'terminal'>()
  const [shell, setShell] = useState<Shell>('powershell')
  const [response, setResponse] = useState('')
  const [busy, setBusy] = useState<'metadata' | 'exchange'>()
  const [problem, setProblem] = useState<{ at: 'details' | 'page' | 'terminal'; finding: Finding }>()

  const forgetRequest = (): void => {
    setRequest(undefined)
    setMethod(undefined)
    setAddress('')
    setResponse('')
    setProblem(undefined)
  }
  // A link already made would not match the changed details.
  const change = (changed: Partial<ClientDetails>): void => {
    setDetails((previous) => ({ ...previous, ...changed }))
    forgetRequest()
  }

  const readMetadata = async (): Promise<void> => {
    const issuer = issuerFrom(details.issuer)
    setBusy('metadata')
    const { metadata, requests } = await fetchServerMetadata(issuer)
    setBusy(undefined)
    setMetadataRequests(requests)
    if (!metadata) {
      change({ issuer })
      setIssSupport(undefined)
      setProblem({ at: 'details', finding: metadataProblem(requests) })
      return
    }
    change({ issuer, authorizationEndpoint: String(metadata.authorization_endpoint), tokenEndpoint: String(metadata.token_endpoint) })
    setIssSupport(metadata.authorization_response_iss_parameter_supported === true)
    // RFC 9126 Section 5: the server takes authorization requests through PAR only.
    if (metadata.require_pushed_authorization_requests === true) {
      setProblem({ at: 'details', finding: { status: 'warning', title: 'This server requires PAR, which Get token doesn\'t support.' } })
    }
  }

  const prepare = async (): Promise<void> => {
    forgetRequest()
    try {
      setRequest(await prepareRequest(details, issSupport))
    } catch (error) {
      setProblem({ at: 'details', finding: toFinding(error) })
    }
  }

  const received = useMemo((): { code?: string; finding?: Finding } => {
    if (!request || address.trim() === '') return {}
    try {
      return { code: readAuthorizationResponse(address, request) }
    } catch (error) {
      return { finding: toFinding(error) }
    }
  }, [address, request])

  const finish = (text: string, at: 'page' | 'terminal'): void => {
    if (!request) return
    try {
      const tokens = readTokenResponse(text, request)
      forgetRequest()
      setSecret('')
      onTokens(tokens)
    } catch (error) {
      setProblem({ at, finding: toFinding(error) })
    }
  }

  const exchange = async (): Promise<void> => {
    if (!request || !received.code) return
    setBusy('exchange')
    setProblem(undefined)
    try {
      finish(await exchangeInBrowser(request, received.code, secret), 'page')
    } catch (error) {
      setProblem({ at: 'page', finding: toFinding(error) })
    } finally {
      setBusy(undefined)
    }
  }

  const problemAt = (at: 'details' | 'page' | 'terminal') =>
    problem?.at === at && <div role="alert"><FindingList findings={[problem.finding]} /></div>
  // Checked again here, where it becomes a link.
  const signIn = request && secureUrl(request.signInUrl)
  const spinner = <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
  const hasSecret = request !== undefined && request.authentication !== 'none'
  // A client with a secret is not a single-page app, and its secret is better kept out of a page.
  const inTerminal = (method ?? (hasSecret ? 'terminal' : 'page')) === 'terminal'
  const sends = hasSecret ? 'Sends the code and client secret' : 'Sends the code'
  return (
    <div className="space-y-5 text-xs text-surface-300">
      <p>Auth Code + PKCE. Provide the URIs and client details and a token can be generated using a valid account.</p>
      <p className="text-surface-400">Not supported: private_key_jwt, mTLS, PAR and DPoP.</p>

      <fieldset disabled={busy !== undefined} className="space-y-3">
        <legend className="mb-2 text-surface-100">1. Client details</legend>
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-0 flex-1 basis-64">
            <TextField
              label="Issuer"
              value={details.issuer}
              placeholder="https://login.example.com"
              onChange={(issuer) => {
                change({ issuer })
                setIssSupport(undefined)
                setMetadataRequests([])
              }}
            />
          </div>
          <button type="button" className={BUTTON} disabled={details.issuer.trim() === ''} onClick={() => void readMetadata()}>
            {busy === 'metadata' ? spinner : <Download className="h-4 w-4" aria-hidden="true" />} Get endpoints
          </button>
        </div>
        {metadataRequests.length > 0 && (
          <ul className="space-y-1.5 rounded-lg border border-white/5 bg-surface-950 p-3">
            {metadataRequests.map(({ url, outcome }) => (
              <li key={url}><span className="break-all text-surface-200">GET {url}</span><span className="block break-words text-surface-400">{outcome}</span></li>
            ))}
          </ul>
        )}
        <div className="grid gap-3 sm:grid-cols-2">
          <TextField label="Authorization endpoint" value={details.authorizationEndpoint} placeholder="https://login.example.com/authorize" onChange={(authorizationEndpoint) => change({ authorizationEndpoint })} />
          <TextField label="Token endpoint" value={details.tokenEndpoint} placeholder="https://login.example.com/token" onChange={(tokenEndpoint) => change({ tokenEndpoint })} />
          <TextField label="Client ID" value={details.clientId} onChange={(clientId) => change({ clientId })} />
          <TextField label="Redirect URI" value={details.redirectUri} placeholder="https://app.example.com/callback" onChange={(redirectUri) => change({ redirectUri })} />
        </div>
        <TextField
          label="Scope"
          value={details.scope}
          placeholder="openid api://example/read"
          onChange={(scope) => change({ scope })}
          note={!namesApi(details) && <p className="mt-1.5 text-surface-400">Add your API&apos;s scope. Without it, the access token may be for another API.</p>}
        />
        <div>
          <span className={FIELD_LABEL}>Client authentication</span>
          <SegmentedChoice aria-label="Client authentication" columns={3} value={details.authentication} options={AUTHENTICATION} onChange={(authentication) => change({ authentication })} />
        </div>
        <PasteField label="Extra parameters (optional, one per line)" rows={2} value={details.extra} placeholder="audience=https://api.example.com" onChange={(extra) => change({ extra })} />
        <button type="button" className={PRIMARY_BUTTON} onClick={() => void prepare()}>
          <Link2 className="h-4 w-4" aria-hidden="true" /> Generate sign-in URL
        </button>
        {problemAt('details')}
      </fieldset>

      {request && (
        <section className="space-y-3">
          <h4 className="text-surface-100">2. Sign in</h4>
          <CopyableText text={request.signInUrl} title="Copy sign-in URL" />
          {signIn && (
            <a href={signIn.href} target="_blank" rel="noopener noreferrer" className={PRIMARY_BUTTON}>
              Open sign-in <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
            </a>
          )}
          <p>Sign in, then paste the full URL from the address bar below, even if the page fails to load. Keep this page open.</p>
          {redirectsToApp(request.redirectUri)
            ? <p>The address bar won&apos;t show {new URL(request.redirectUri).protocol} redirects. Copy the Location header from the Network tab in the browser&apos;s dev tools.</p>
            : <p>If the app at the redirect URI is live, it may use the code first.</p>}
          <PasteField label="Callback URL" rows={3} value={address} placeholder={`${request.redirectUri}?code=...&state=...`} onChange={setAddress} />
          {received.finding && <div role="alert"><FindingList findings={[received.finding]} /></div>}
        </section>
      )}

      {request && received.code && (
        <section className="space-y-3">
          <h4 className="text-surface-100">3. Exchange code</h4>
          {inTerminal ? (
            <>
              <p>{sends} to your token endpoint, as your app would.{hasSecret && ' The secret isn\'t sent to ProtocolSoup.'}</p>
              <p>Run the command{hasSecret && ', enter the client secret when prompted'}, then paste the response.</p>
              <div className="sm:max-w-xs"><SegmentedChoice aria-label="Shell" value={shell} options={SHELLS} onChange={setShell} /></div>
              <CopyableText text={tokenCommand(request, received.code, shell)} title="Copy command" />
              {request.authentication === 'client_secret_basic' && shell === 'bash' && (
                <p>Enter %25 for % and %2B for + in the secret.</p>
              )}
              <PasteField label="Token response" rows={4} value={response} placeholder={'{ "access_token": "..." }'} onChange={setResponse} />
              <button type="button" className={PRIMARY_BUTTON} disabled={response.trim() === ''} onClick={() => finish(response, 'terminal')}>Inspect</button>
              {problemAt('terminal')}
            </>
          ) : (
            <>
              <p className="break-words">{sends} from this browser to {request.tokenEndpoint}. Requires CORS, checked before the code is sent. Some servers only accept this from single-page apps.</p>
              {hasSecret && <TextField label="Client secret" type="password" value={secret} onChange={setSecret} />}
              <button type="button" className={PRIMARY_BUTTON} disabled={busy !== undefined} onClick={() => void exchange()}>
                {busy === 'exchange' ? spinner : <Send className="h-4 w-4" aria-hidden="true" />} Get token
              </button>
              {problemAt('page')}
            </>
          )}
          <div>
            <button type="button" className={LINK_BUTTON} disabled={busy !== undefined} onClick={() => setMethod(inTerminal ? 'page' : 'terminal')}>
              {inTerminal ? 'Use browser instead' : 'Use terminal instead'}
            </button>
          </div>
        </section>
      )}
    </div>
  )
}
