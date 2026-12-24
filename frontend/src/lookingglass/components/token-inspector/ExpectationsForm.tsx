import { useId, type ReactNode } from 'react'
import { Clock } from 'lucide-react'
import type { JsonObject } from '../../token/decode'
import { checkExpectations, type Expectations, type ProfileId } from '../../token/profiles'
import { BUTTON, FIELD, FIELD_LABEL, STATUS_STYLES } from './status'

interface FieldProps {
  label: string
  value: string
  placeholder?: string
  type?: string
  /** Shown under the field. */
  note?: ReactNode
  onChange: (value: string) => void
}

export function TextField({ label, value, placeholder, type = 'text', note, onChange }: FieldProps) {
  const id = useId()
  return (
    <div className="min-w-0">
      <label htmlFor={id} className={FIELD_LABEL}>{label}</label>
      <input
        id={id}
        type={type}
        step={type === 'datetime-local' ? 1 : undefined}
        value={value}
        placeholder={placeholder}
        autoComplete="off"
        spellCheck={false}
        onChange={(event) => onChange(event.target.value)}
        className={FIELD}
      />
      {note}
    </div>
  )
}

/** A time as datetime-local writes it, in the reader's time zone. */
function toLocalInput(seconds: number): string {
  const date = new Date(seconds * 1000)
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 19)
}

/** Kinds that return a nonce the receiver chose. */
const NONCE_PROFILES: ProfileId[] = ['id-token', 'sd-jwt', 'sd-jwt-vc', 'key-binding', 'key-proof', 'jwt']

interface ExpectationsFormProps {
  profile: ProfileId
  claims: JsonObject
  expectations: Expectations
  /** The values came from the request the token belongs to and the metadata of its server. */
  prefilled: boolean
  onChange: (expectations: Expectations) => void
  /** Set when the token is checked as of another time than now. */
  at: number | null
  onAtChange: (at: number | null) => void
}

/** What the token says, next to what the receiver expects it to say. */
export function ExpectationsForm({ profile, claims, expectations, prefilled, onChange, at, onAtChange }: ExpectationsFormProps) {
  const compared = checkExpectations(claims, expectations, profile)
  const field = (name: keyof Expectations, claim: string, label: string, placeholder: string) => {
    const status = compared.find(({ target }) => target?.name === claim)?.status
    const { icon: Icon, text } = STATUS_STYLES[status ?? 'pass']
    const value = claims[claim]
    return (
      <TextField
        label={label}
        value={expectations[name] ?? ''}
        placeholder={placeholder}
        onChange={(next) => onChange({ ...expectations, [name]: next })}
        note={(
          <div className="mt-1.5 space-y-0.5 text-xs">
            <p className="break-all text-surface-400">Token has {value === undefined ? `no ${claim}` : <span className="text-surface-200">{typeof value === 'string' ? value : JSON.stringify(value)}</span>}</p>
            {status
              ? <p className={`flex items-center gap-1 ${text}`}><Icon className="h-3.5 w-3.5" aria-hidden="true" /> {status === 'pass' ? 'Matches' : 'Doesn\'t match'}</p>
              : <p className="text-surface-400">Not checked</p>}
          </div>
        )}
      />
    )
  }
  return (
    <section aria-label="Expected values" className="space-y-3 rounded-lg border border-white/10 p-3 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="text-surface-100">Expected values</h4>
          <p className="mt-0.5 text-surface-400">
            {prefilled ? 'Filled in from the flow and the server\'s metadata. Change them to test other values.' : 'Enter what your app expects to check it against the token.'}
          </p>
        </div>
        {at === null && (
          <button type="button" className={BUTTON} onClick={() => onAtChange(Math.floor(Date.now() / 1000))}>
            <Clock className="h-3.5 w-3.5" aria-hidden="true" /> Check at another time
          </button>
        )}
      </div>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {profile === 'dpop-proof' ? (
          <>
            {field('htm', 'htm', 'Method', 'POST')}
            {field('htu', 'htu', 'URL', 'https://server.example/token')}
            {field('nonce', 'nonce', 'Nonce', 'DPoP-Nonce value')}
          </>
        ) : (
          <>
            {field('issuer', 'iss', 'Issuer', 'https://issuer.example')}
            {field('audience', 'aud', 'Audience', 'client ID or API')}
            {NONCE_PROFILES.includes(profile) && field('nonce', 'nonce', 'Nonce', 'nonce from the request')}
          </>
        )}
      </div>
      {at !== null && (
        <div className="flex items-end gap-2 sm:max-w-sm">
          <div className="min-w-0 flex-1">
            <TextField
              label="Check at"
              type="datetime-local"
              value={toLocalInput(at)}
              onChange={(value) => {
                const time = new Date(value).getTime()
                onAtChange(value === '' || Number.isNaN(time) ? null : Math.floor(time / 1000))
              }}
            />
          </div>
          <button type="button" className={BUTTON} onClick={() => onAtChange(null)}>Now</button>
        </div>
      )}
    </section>
  )
}
