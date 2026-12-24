import { useId, useMemo, useState } from 'react'
import { PenLine, Timer } from 'lucide-react'
import type { KeySource } from '../../token/analyze'
import { isJsonObject, type JsonObject, type JsonSegment, type JwsToken } from '../../token/decode'
import { indentJson, setMembers } from '../../token/json'
import {
  GENERATED_ALGORITHMS, checkSigning, generateKey, keepSignature, signWithGenerated, signWithPrivateKey, signWithSecret,
  type GeneratedAlgorithm, type Signer,
} from '../../token/sign'
import { readSecret } from '../../token/keys'
import type { ProfileId } from '../../token/profiles'
import { SegmentedChoice } from '../shared'
import { TextField } from './ExpectationsForm'
import { FindingList } from './FindingList'
import { BUTTON, FIELD, FIELD_LABEL, PRIMARY_BUTTON } from './status'

const SIGNERS: Array<{ id: Signer; label: string }> = [
  { id: 'generated', label: 'New key' },
  { id: 'secret', label: 'Shared secret' },
  { id: 'private', label: 'Private key' },
  { id: 'keep', label: 'Keep signature' },
]

const HINTS: Partial<Record<Signer, string>> = {
  generated: 'Sign with a new key pair. Copy the public key from the Key tab.',
  keep: 'Keep the original signature to test your app rejects the token.',
}

function parseObject(text: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(text)
    return isJsonObject(value) ? value : null
  } catch {
    return null
  }
}

const draftOf = ({ node, text }: JsonSegment): string => (node && text !== null ? indentJson(node, text) : text ?? '')

interface EditPanelProps {
  token: JwsToken
  profile: ProfileId
  /** Keys the token's issuer publishes, when they have been fetched. */
  issuerKeys: JsonObject[]
  onCreate: (raw: string, source?: KeySource) => void
}

/** Changes a token's header and claims, and signs what is there exactly as it is written. */
export function EditPanel({ token, profile, issuerKeys, onCreate }: EditPanelProps) {
  const [header, setHeader] = useState(() => draftOf(token.header))
  const [payload, setPayload] = useState(() => draftOf(token.payload))
  const [signer, setSigner] = useState<Signer>('generated')
  const [algorithm, setAlgorithm] = useState<GeneratedAlgorithm>(
    () => GENERATED_ALGORITHMS.find((name) => name === token.header.value?.alg) ?? 'ES256',
  )
  const [secret, setSecret] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [error, setError] = useState<string | null>(null)
  const ids = { header: useId(), payload: useId(), algorithm: useId(), privateKey: useId() }

  const alg = parseObject(header)?.alg
  const originalAlg = token.header.value?.alg
  const problems = useMemo(
    () => checkSigning({ signer, alg: signer === 'generated' ? algorithm : alg, originalAlg, secret, privateKey, profile, issuerKeys }),
    [signer, algorithm, alg, originalAlg, secret, privateKey, profile, issuerKeys],
  )
  const suggestedAlg = problems.find((problem) => problem.suggestedAlg !== undefined)?.suggestedAlg
  const invalid = [parseObject(header) ? null : 'header', parseObject(payload) ? null : 'payload'].filter((name) => name !== null)

  const renewTimes = (): void => {
    const claims = parseObject(payload)
    if (!claims) return
    const now = Math.floor(Date.now() / 1000)
    const lifetime = typeof claims.exp === 'number' && typeof claims.iat === 'number' && claims.exp > claims.iat ? claims.exp - claims.iat : 3600
    setPayload(setMembers(payload, {
      iat: now,
      ...(claims.nbf === undefined ? {} : { nbf: now }),
      ...(claims.exp === undefined ? {} : { exp: now + lifetime }),
    }))
  }

  const create = async (): Promise<void> => {
    setError(null)
    try {
      if (signer === 'keep') {
        onCreate(keepSignature(header, payload, token.signature.encoded))
      } else if (signer === 'generated') {
        const key = await generateKey(algorithm)
        // The header has to name the algorithm of the key, and nobody else's key.
        const { kid: _kid, jwk, jku: _jku, x5c: _x5c, x5u: _x5u, x5t: _x5t, 'x5t#S256': _x5tS256, ...rest } = parseObject(header) ?? {}
        const { use: _use, alg: _alg, ...publicMembers } = key.jwk
        const signedHeader = JSON.stringify({ ...rest, alg: algorithm, ...(jwk === undefined ? {} : { jwk: publicMembers }) })
        const signed = await signWithGenerated(signedHeader, payload, key)
        onCreate(signed.raw, { origin: 'generated key', keys: [signed.key] })
      } else {
        const signed = signer === 'secret'
          ? await signWithSecret(header, payload, alg, readSecret(secret, 'text'))
          : await signWithPrivateKey(header, payload, alg, privateKey)
        onCreate(signed.raw, { origin: signer === 'secret' ? 'signing secret' : 'signing key', keys: [signed.key] })
      }
    } catch (problem) {
      setError(problem instanceof DOMException
        ? `Invalid key${problem.message ? `: ${problem.message}` : ''}`
        : problem instanceof Error ? problem.message : String(problem))
    }
  }

  return (
    <div className="space-y-4 text-xs text-surface-300">
      <div className="grid gap-3 lg:grid-cols-2">
        <div className="min-w-0">
          <label htmlFor={ids.header} className={FIELD_LABEL}>Header</label>
          <textarea id={ids.header} rows={12} spellCheck={false} value={header} onChange={(event) => setHeader(event.target.value)} className={FIELD} />
        </div>
        <div className="min-w-0">
          <label htmlFor={ids.payload} className={FIELD_LABEL}>Payload</label>
          <textarea id={ids.payload} rows={12} spellCheck={false} value={payload} onChange={(event) => setPayload(event.target.value)} className={FIELD} />
        </div>
      </div>
      <button type="button" className={BUTTON} disabled={!parseObject(payload)} onClick={renewTimes}>
        <Timer className="h-4 w-4" aria-hidden="true" /> Refresh times
      </button>

      <SegmentedChoice aria-label="Signing key" columns={4} value={signer} options={SIGNERS} onChange={(next) => { setSigner(next); setError(null) }} />
      {HINTS[signer] && <p>{HINTS[signer]}</p>}
      {signer === 'generated' && (
        <div className="sm:max-w-xs">
          <label htmlFor={ids.algorithm} className={FIELD_LABEL}>Algorithm</label>
          <select id={ids.algorithm} value={algorithm} onChange={(event) => setAlgorithm(event.target.value as GeneratedAlgorithm)} className={FIELD}>
            {GENERATED_ALGORITHMS.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
          <p className="mt-1.5 text-surface-400">Sets alg and removes kid</p>
        </div>
      )}
      {signer === 'secret' && (
        <TextField label="Secret" value={secret} onChange={setSecret} />
      )}
      {signer === 'private' && (
        <div>
          <label htmlFor={ids.privateKey} className={FIELD_LABEL}>Private key (JWK or PKCS#8 PEM)</label>
          <textarea id={ids.privateKey} rows={5} spellCheck={false} autoComplete="off" value={privateKey} onChange={(event) => setPrivateKey(event.target.value)} className={FIELD} />
        </div>
      )}
      {problems.length > 0 && parseObject(header) && (
        <div className="space-y-2">
          <FindingList findings={problems} />
          {suggestedAlg && (
            <button type="button" className={BUTTON} onClick={() => setHeader(setMembers(header, { alg: suggestedAlg }))}>Set alg to {suggestedAlg}</button>
          )}
        </div>
      )}
      {invalid.length > 0 && <p className="text-amber-300">Invalid JSON in {invalid.join(' and ')}, signed as is</p>}
      {error && <p role="alert" className="text-red-300">{error}</p>}
      <button type="button" className={PRIMARY_BUTTON} disabled={suggestedAlg !== undefined || (signer === 'generated' && !parseObject(header))} onClick={() => void create()}>
        <PenLine className="h-4 w-4" aria-hidden="true" /> Sign token
      </button>
    </div>
  )
}
