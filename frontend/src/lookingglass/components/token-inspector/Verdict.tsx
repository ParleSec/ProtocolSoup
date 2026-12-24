import type { ElementType, ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Circle, Clock, Info, KeyRound, Loader2, Tag, XCircle } from 'lucide-react'
import type { SignatureResult } from '../../token/analyze'
import { formatDuration, formatInstant, formatRelative } from '../../token/claims'
import type { InspectedToken, JsonObject } from '../../token/decode'
import type { Finding, Profile } from '../../token/profiles'

interface CellProps {
  title: string
  icon: ElementType
  tone: string
  value: string
  spinning?: boolean
  children?: ReactNode
}

function Cell({ title, icon: Icon, tone, value, spinning, children }: CellProps) {
  return (
    <div className="min-w-0 bg-surface-900 p-3">
      <dt className="text-xs text-surface-400">{title}</dt>
      <dd className="mt-1">
        <span className={`flex items-start gap-1.5 text-sm ${tone}`}>
          <Icon className={`mt-0.5 h-4 w-4 flex-shrink-0 ${spinning ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span className="min-w-0 break-words">{value}</span>
        </span>
        {children && <div className="mt-1 break-words text-xs text-surface-400">{children}</div>}
      </dd>
    </div>
  )
}

const GOOD = 'text-emerald-400'
const BAD = 'text-red-400'
const CAUTION = 'text-amber-400'
const NEUTRAL = 'text-surface-300'

function SignatureCell({ signature, unsecured }: { signature?: SignatureResult; unsecured: boolean }) {
  if (unsecured) return <Cell title="Signature" icon={XCircle} tone={BAD} value="Not signed">Anyone can forge it</Cell>
  if (!signature) return <Cell title="Signature" icon={Loader2} tone="text-cyan-400" value="Checking..." spinning />
  const from = signature.source && `Key: ${signature.source.origin}`
  switch (signature.status) {
    case 'verified':
      return signature.source?.forgeable
        ? <Cell title="Signature" icon={AlertTriangle} tone={CAUTION} value="Verified, untrusted key">{from}. {signature.source.caveat}</Cell>
        : <Cell title="Signature" icon={CheckCircle2} tone={GOOD} value="Verified">{from}</Cell>
    case 'failed':
      return <Cell title="Signature" icon={XCircle} tone={BAD} value="Invalid">{from}</Cell>
    case 'no-key':
      return <Cell title="Signature" icon={KeyRound} tone={CAUTION} value="Not verified">Provide a key in the Key tab</Cell>
    case 'unsupported':
      return <Cell title="Signature" icon={AlertTriangle} tone={CAUTION} value="Can't verify">{signature.detail}</Cell>
  }
}

/** Seconds below which a number is a plausible NumericDate, as the checks assume. */
const asTime = (value: unknown): number | undefined =>
  typeof value === 'number' && value < 100_000_000_000 ? value : undefined

function TimeCell({ claims, now }: { claims: JsonObject; now: number }) {
  const [exp, nbf, iat] = [asTime(claims.exp), asTime(claims.nbf), asTime(claims.iat)]
  if (exp === undefined) {
    return iat === undefined
      ? <Cell title="Time" icon={Circle} tone={NEUTRAL} value="No time claims" />
      : <Cell title="Time" icon={Clock} tone={NEUTRAL} value={`Issued ${formatRelative(iat, now)}`}>{claims.exp === undefined ? 'No exp claim' : 'Invalid exp'}</Cell>
  }
  const start = nbf ?? iat
  const lifetime = start !== undefined && exp > start ? exp - start : undefined
  const used = lifetime && start !== undefined ? Math.min(100, Math.max(0, ((now - start) / lifetime) * 100)) : undefined
  const expired = now >= exp
  const early = nbf !== undefined && now < nbf
  return (
    <Cell
      title="Time"
      icon={expired ? XCircle : early ? AlertTriangle : Clock}
      tone={expired ? BAD : early ? CAUTION : GOOD}
      value={expired ? `Expired ${formatRelative(exp, now)}` : early ? `Not valid yet, starts ${formatRelative(nbf, now)}` : `Expires ${formatRelative(exp, now)}`}
    >
      {formatInstant(exp)}
      {lifetime !== undefined && `, lifetime ${formatDuration(lifetime)}`}
      {used !== undefined && (
        <span className="mt-1.5 block h-1 overflow-hidden rounded-full bg-surface-700" aria-hidden="true">
          <span className={`block h-full ${expired ? 'bg-red-400' : 'bg-emerald-400'}`} style={{ width: `${used}%` }} />
        </span>
      )}
    </Cell>
  )
}

const plural = (count: number, word: string): string => `${count} ${word}${count === 1 ? '' : 's'}`

interface VerdictProps {
  token: InspectedToken
  profile?: Profile
  claims?: JsonObject
  signature?: SignatureResult
  unsecured: boolean
  findings: Finding[]
  now: number
}

/**
 * What is known about the token, one question at a time. There is no single
 * "valid": a signature can verify on a token that no receiver should accept.
 */
export function Verdict({ token, profile, claims, signature, unsecured, findings, now }: VerdictProps) {
  const problems = findings.filter(({ status }) => status === 'fail').length
  const warnings = findings.filter(({ status }) => status === 'warning').length
  const kind = token.format === 'jwe' ? 'Encrypted token (JWE)' : profile?.name ?? 'Opaque token'
  const basis = token.format === 'jwe' ? 'Provide a key to decrypt'
    : token.format === 'opaque' ? token.reason : profile?.basis
  const signed = token.format === 'jws' || token.format === 'sd-jwt'
  return (
    <dl className={`grid gap-px overflow-hidden rounded-lg border border-white/10 bg-white/10 ${signed ? 'sm:grid-cols-2 lg:grid-cols-4' : token.format === 'jwe' ? 'sm:grid-cols-2' : ''}`}>
      <Cell title="Kind" icon={Tag} tone="text-white" value={kind}>{basis}</Cell>
      {signed && <SignatureCell signature={signature} unsecured={unsecured} />}
      {signed && <TimeCell claims={claims ?? {}} now={now} />}
      {token.format !== 'opaque' && (
        <Cell
          title="Checks"
          icon={problems > 0 ? XCircle : warnings > 0 ? AlertTriangle : findings.length > 0 ? CheckCircle2 : Info}
          tone={problems > 0 ? BAD : warnings > 0 ? CAUTION : findings.length > 0 ? GOOD : NEUTRAL}
          value={problems > 0 ? plural(problems, 'problem') : warnings > 0 ? plural(warnings, 'warning') : findings.length > 0 ? 'No problems found' : 'Not checked'}
        >
          {problems > 0 && warnings > 0 ? `and ${plural(warnings, 'warning')}` : undefined}
        </Cell>
      )}
    </dl>
  )
}
