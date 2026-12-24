import { useId, useState } from 'react'
import { Download, KeyRound, Loader2 } from 'lucide-react'
import type { KeySource, SignatureResult } from '../../token/analyze'
import type { JwsToken } from '../../token/decode'
import { issuerUrl, metadataLocations, type IssuerKeys } from '../../token/issuer-keys'
import { readPublicKeys, readSecret, type SecretEncoding, type VerificationKey } from '../../token/keys'
import type { ProfileId } from '../../token/profiles'
import { isSymmetric } from '../../token/verify'
import { CopyButton, SegmentedChoice } from '../shared'
import { TextField } from './ExpectationsForm'
import { BUTTON, FIELD, FIELD_LABEL, PRIMARY_BUTTON, STATUS_STYLES } from './status'

export type IssuerKeyState = IssuerKeys | 'loading' | undefined

const SECRET_ENCODINGS: Array<{ id: SecretEncoding; label: string }> = [
  { id: 'text', label: 'Text' },
  { id: 'base64url', label: 'base64url' },
]

function UsedKey({ used }: { used: VerificationKey }) {
  if (used.kind === 'secret') return null
  if (used.kind === 'spki') {
    if (!used.certificate) return null
    const { subject, issuer, notBefore, notAfter } = used.certificate
    return (
      <dl className="grid gap-x-3 gap-y-1 rounded-lg border border-white/5 bg-surface-950 p-3 sm:grid-cols-[auto_1fr]">
        <dt className="text-surface-400">Subject</dt><dd className="break-words text-surface-200">{subject}</dd>
        <dt className="text-surface-400">Issuer</dt><dd className="break-words text-surface-200">{issuer}</dd>
        <dt className="text-surface-400">Valid</dt><dd className="text-surface-200">{notBefore.toISOString()} to {notAfter.toISOString()}</dd>
      </dl>
    )
  }
  const text = JSON.stringify(used.jwk, null, 2)
  return (
    <div className="relative">
      <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-white/5 bg-surface-950 p-3 pr-10 text-surface-200">{text}</pre>
      <div className="absolute right-2 top-2"><CopyButton text={text} title="Copy JWK" /></div>
    </div>
  )
}

interface KeyPanelProps {
  token: JwsToken
  profile: ProfileId
  signature?: SignatureResult
  supplied?: KeySource
  onSupply: (source: KeySource | undefined) => void
  issuerKeys: IssuerKeyState
  onFetchIssuerKeys: () => void
}

export function KeyPanel({ token, profile, signature, supplied, onSupply, issuerKeys, onFetchIssuerKeys }: KeyPanelProps) {
  const symmetric = isSymmetric(token.header.value?.alg)
  const [text, setText] = useState('')
  const [encoding, setEncoding] = useState<SecretEncoding>('text')
  const [error, setError] = useState<string | null>(null)
  const pasteId = useId()

  const supply = (value: string, nextEncoding = encoding): void => {
    setText(value)
    setError(null)
    if (value.trim() === '') {
      onSupply(undefined)
      return
    }
    try {
      onSupply(symmetric
        ? { origin: 'entered secret', keys: [readSecret(value, nextEncoding)] }
        : { origin: 'pasted key', keys: readPublicKeys(value) })
    } catch (problem) {
      onSupply(undefined)
      setError(problem instanceof Error ? problem.message : String(problem))
    }
  }

  const iss = token.payload.value?.iss
  const locations = !symmetric && typeof iss === 'string' && issuerUrl(iss) ? metadataLocations(iss, profile) : []
  const tone = signature?.status === 'verified' ? STATUS_STYLES.pass : signature?.status === 'failed' ? STATUS_STYLES.fail : STATUS_STYLES.warning

  return (
    <div className="space-y-4 text-xs text-surface-300">
      {signature && (
        <div className={`flex items-start gap-2 rounded-lg border p-2.5 ${tone.box}`}>
          <tone.icon className={`mt-px h-4 w-4 flex-shrink-0 ${tone.text}`} aria-hidden="true" />
          <div className="min-w-0 space-y-1">
            <p className="break-words text-surface-100">{signature.detail}</p>
            {signature.source && signature.status !== 'no-key' && <p className="break-all">Key: {signature.source.origin}</p>}
            {signature.status === 'verified' && signature.source?.caveat && <p className="text-amber-300">{signature.source.caveat}</p>}
          </div>
        </div>
      )}
      {signature?.key && <UsedKey used={signature.key} />}

      {locations.length > 0 && (
        <section className="space-y-2">
          <h4 className="text-surface-100">Issuer keys</h4>
          {issuerKeys === undefined && (
            <>
              <pre className="whitespace-pre-wrap break-all rounded-lg border border-white/5 bg-surface-950 p-3 text-surface-200">GET {locations[0].url}</pre>
              <button type="button" className={PRIMARY_BUTTON} onClick={onFetchIssuerKeys}>
                <Download className="h-4 w-4" aria-hidden="true" /> Fetch keys
              </button>
            </>
          )}
          {issuerKeys === 'loading' && (
            <p className="flex items-center gap-2 text-cyan-300"><Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> Fetching...</p>
          )}
          {typeof issuerKeys === 'object' && (
            <>
              <ul className="space-y-1.5 rounded-lg border border-white/5 bg-surface-950 p-3">
                {issuerKeys.requests.map(({ url, outcome }) => (
                  <li key={url}><span className="break-all text-surface-200">GET {url}</span><span className="block break-words text-surface-400">{outcome}</span></li>
                ))}
              </ul>
              {!issuerKeys.source && <p>No keys found. Paste the JWKS below.</p>}
              <button type="button" className={BUTTON} onClick={onFetchIssuerKeys}>Fetch again</button>
            </>
          )}
        </section>
      )}

      <section className="space-y-2">
        <h4 className="text-surface-100">{symmetric ? 'Shared secret' : 'Your own key'}</h4>
        {symmetric ? (
          <>
            <TextField label="Secret" value={text} onChange={(value) => supply(value)} />
            <div className="sm:max-w-xs">
              <SegmentedChoice
                aria-label="Secret encoding"
                value={encoding}
                options={SECRET_ENCODINGS}
                onChange={(next) => { setEncoding(next); supply(text, next) }}
              />
            </div>
          </>
        ) : (
          <div>
            <label htmlFor={pasteId} className={FIELD_LABEL}>JWK, JWKS, PEM public key or certificate</label>
            <textarea id={pasteId} rows={4} value={text} spellCheck={false} onChange={(event) => supply(event.target.value)} className={FIELD} />
          </div>
        )}
        {error && <p role="alert" className="text-red-300">{error}</p>}
        {supplied && (
          <button type="button" className={BUTTON} onClick={() => supply('')}>
            <KeyRound className="h-4 w-4" aria-hidden="true" /> Remove key
          </button>
        )}
      </section>
    </div>
  )
}
