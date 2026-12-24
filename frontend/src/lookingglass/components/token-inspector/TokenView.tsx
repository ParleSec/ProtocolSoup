import { useEffect, useMemo, useState, type KeyboardEvent } from 'react'
import { analyzeToken, type Analysis, type KeySource } from '../../token/analyze'
import type { JsonObject, JsonSegment } from '../../token/decode'
import { checkJwe, checkJws, sortFindings, type Expectations, type FindingTarget } from '../../token/profiles'
import { innerJws, type RelatedToken } from '../../token/relations'
import { writeReport } from '../../token/report'
import { CopyButton, ProtocolNotice } from '../shared'
import { ComparePanel } from './ComparePanel'
import { DecryptPanel } from './DecryptPanel'
import { DisclosurePanel } from './DisclosurePanel'
import { EditPanel } from './EditPanel'
import { EncodedToken, sameTarget } from './EncodedToken'
import { ExpectationsForm } from './ExpectationsForm'
import { FindingList } from './FindingList'
import { JsonView } from './JsonView'
import { KeyPanel, type IssuerKeyState } from './KeyPanel'
import { BUTTON } from './status'
import { Verdict } from './Verdict'

type TabId = 'checks' | 'key' | 'decrypt' | 'disclosures' | 'related' | 'edit' | 'compare'

function useNow(): number {
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000))
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000)
    return () => window.clearInterval(timer)
  }, [])
  return now
}

const NO_KEYS: JsonObject[] = []
const COPY_BUTTON = { className: BUTTON, iconClassName: 'h-3.5 w-3.5', showLabel: true }

interface TokenViewProps {
  subject: RelatedToken
  all: RelatedToken[]
  tokenType?: string
  expectations: Expectations
  onExpectationsChange: (expectations: Expectations) => void
  supplied?: KeySource
  onSupply: (source: KeySource | undefined) => void
  runKeys?: JsonObject[]
  issuerKeys: IssuerKeyState
  onFetchIssuerKeys: () => void
  onOpen: (raw: string, label: string, source?: KeySource) => void
  /** Adds a changed copy of this token. */
  onEdit: (raw: string, source?: KeySource) => void
  /** The id of the token this one was edited from. */
  original?: string
  /** The expectations came with the token, and nobody has changed them. */
  prefilled: boolean
}

export function TokenView({
  subject, all, tokenType, expectations, onExpectationsChange, supplied, onSupply, runKeys, issuerKeys, onFetchIssuerKeys, onOpen,
  onEdit, original, prefilled,
}: TokenViewProps) {
  const { token, profile } = subject
  const [analysis, setAnalysis] = useState<Analysis>()
  const [hovered, setHovered] = useState<FindingTarget | null>(null)
  const [selected, setSelected] = useState<FindingTarget | null>(null)
  const [tab, setTab] = useState<TabId>(token.format === 'jwe' ? 'decrypt' : 'checks')
  const [at, setAt] = useState<number | null>(null)
  const clock = useNow()
  const now = at ?? clock

  const issuer = typeof issuerKeys === 'object' ? issuerKeys : undefined
  useEffect(() => {
    let current = true
    void analyzeToken(subject, all, { supplied, issuer, run: runKeys }).then((result) => {
      if (current) setAnalysis(result)
    })
    return () => { current = false }
  }, [subject, all, supplied, issuer, runKeys])

  const jws = innerJws(token)
  const signature = analysis?.signature
  const findings = useMemo(() => {
    if (token.format === 'jwe') return checkJwe(token)
    if (!jws || !profile) return []
    return sortFindings([
      ...checkJws(jws, profile, { now, expectations, verification: signature }),
      ...(signature?.status === 'failed'
        ? [{ status: 'fail' as const, title: 'Invalid signature', detail: signature.detail, target: { part: 'header' as const, name: 'alg' } }]
        : []),
      ...(analysis?.findings ?? []),
    ])
  }, [token, jws, profile, now, expectations, signature, analysis])

  const active = hovered ?? selected
  const select = (target: FindingTarget): void => setSelected((previous) => (sameTarget(previous, target) ? null : target))
  const others = all.filter(({ id, token: other }) => id !== subject.id && innerJws(other))
  const relations = analysis?.relations ?? []

  const tabs: Array<{ id: TabId; label: string; count?: number }> = []
  if (token.format === 'jwe') tabs.push({ id: 'decrypt', label: 'Decrypt' })
  if (token.format !== 'opaque') tabs.push({ id: 'checks', label: 'Checks', count: findings.filter(({ status }) => status !== 'pass').length })
  if (jws) tabs.push({ id: 'key', label: 'Key' })
  if (token.format === 'sd-jwt') tabs.push({ id: 'disclosures', label: 'Disclosures', count: token.disclosures.length })
  if (relations.length > 0) tabs.push({ id: 'related', label: 'Related', count: relations.length })
  if (jws && token.format === 'jws') tabs.push({ id: 'edit', label: 'Edit & sign' })
  if (jws && others.length > 0) tabs.push({ id: 'compare', label: 'Compare' })
  const shownTab = tabs.some(({ id }) => id === tab) ? tab : tabs[0]?.id

  const moveTab = (event: KeyboardEvent<HTMLDivElement>): void => {
    const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0
    if (step === 0) return
    event.preventDefault()
    const index = tabs.findIndex(({ id }) => id === shownTab)
    const next = tabs[(index + step + tabs.length) % tabs.length]
    setTab(next.id)
    event.currentTarget.querySelector<HTMLButtonElement>(`[data-tab="${next.id}"]`)?.focus()
  }

  const jsonView = (title: string, segment: JsonSegment, part: FindingTarget['part'], linked = true) => (
    <section className="min-w-0 space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <h4 className="text-xs text-surface-400">{title}</h4>
        {segment.text !== null && <CopyButton text={segment.text} title={`Copy ${title.toLowerCase()}`} />}
      </div>
      <JsonView
        segment={segment}
        part={part}
        encrypted={token.format === 'jwe'}
        now={now}
        findings={linked ? findings : []}
        active={linked ? active : null}
        selected={linked ? selected : null}
        onHover={linked ? setHovered : () => undefined}
        onSelect={linked ? select : () => undefined}
        onOpen={(raw) => onOpen(raw, `from ${subject.label}`)}
      />
    </section>
  )

  return (
    <div className="space-y-4">
      <Verdict
        token={token}
        profile={profile}
        claims={jws?.payload.value}
        signature={signature}
        unsecured={jws?.header.value?.alg === 'none'}
        findings={findings}
        now={now}
      />
      {at !== null && (
        <ProtocolNotice tone="info" title={`Checked at ${new Date(at * 1000).toISOString()}`} />
      )}
      {tokenType && (
        <p className="text-xs text-surface-400">
          token_type: <span className="text-surface-200">{tokenType}</span>
        </p>
      )}

      <div className="grid items-start gap-4 lg:grid-cols-2">
        <section className="min-w-0 space-y-1.5 lg:sticky lg:top-20">
          <div className="flex items-center justify-between gap-2">
            <h4 className="text-xs text-surface-400">Encoded ({token.raw.length} characters)</h4>
            <CopyButton text={token.raw} title="Copy token" />
          </div>
          <EncodedToken token={token} active={active} onHover={setHovered} onSelect={select} />
          {jws && (
            <div className="flex flex-wrap gap-2 pt-2">
              <CopyButton {...COPY_BUTTON} text={`${jws.signingInput}.`} title="Header and payload only" copyLabel="Copy without signature" />
              <CopyButton {...COPY_BUTTON} text={writeReport(profile, signature, findings, now)} title="Checks as Markdown, token not included" copyLabel="Copy report" />
            </div>
          )}
        </section>
        {token.format !== 'opaque' && (
          <div className="min-w-0 space-y-4">
            {jsonView('Header', jws?.header ?? (token as { header: JsonSegment }).header, 'header')}
            {jws && jsonView(token.format === 'sd-jwt' ? 'Signed payload' : 'Payload', jws.payload, 'payload')}
            {token.format === 'sd-jwt' && token.keyBinding && jsonView('Key Binding payload', token.keyBinding.payload, 'payload', false)}
          </div>
        )}
      </div>

      {shownTab && (
        <div>
          <div role="tablist" aria-label="Inspection" onKeyDown={moveTab} className="flex gap-1 overflow-x-auto rounded-lg bg-surface-900 p-1 scrollbar-hide">
            {tabs.map(({ id, label, count }) => (
              <button
                key={id}
                type="button"
                role="tab"
                data-tab={id}
                aria-selected={id === shownTab}
                tabIndex={id === shownTab ? 0 : -1}
                onClick={() => setTab(id)}
                className={`flex min-h-11 flex-shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-3 py-2 text-xs transition-colors sm:min-h-0 ${id === shownTab ? 'bg-surface-800 text-white' : 'text-surface-400 hover:text-white'}`}
              >
                {label}
                {count !== undefined && count > 0 && <span className="rounded bg-surface-700 px-1.5 text-surface-200">{count}</span>}
              </button>
            ))}
          </div>
          <div role="tabpanel" aria-label={tabs.find(({ id }) => id === shownTab)?.label} className="space-y-4 pt-4">
            {shownTab === 'checks' && (
              <>
                {/* A refresh token goes back to its issuer. The app that holds it has nothing to check. */}
                {jws && profile && profile.id !== 'refresh-token' && (
                  <ExpectationsForm profile={profile.id} claims={jws.payload.value ?? {}} expectations={expectations} prefilled={prefilled} onChange={onExpectationsChange} at={at} onAtChange={setAt} />
                )}
                <FindingList findings={findings} />
              </>
            )}
            {/* Panels with a draft in them stay mounted, so that a look at another tab does not discard it. */}
            {jws && profile && (
              <div hidden={shownTab !== 'key'}>
                <KeyPanel
                  token={jws}
                  profile={profile.id}
                  signature={signature}
                  supplied={supplied}
                  onSupply={onSupply}
                  issuerKeys={issuerKeys}
                  onFetchIssuerKeys={onFetchIssuerKeys}
                />
              </div>
            )}
            {shownTab === 'disclosures' && token.format === 'sd-jwt' && analysis?.sdJwt && (
              <DisclosurePanel token={token} processed={analysis.sdJwt} onOpen={(raw) => onEdit(raw, supplied)} />
            )}
            {shownTab === 'related' && <FindingList findings={relations} showPassed />}
            {token.format === 'jws' && profile && (
              <div hidden={shownTab !== 'edit'}>
                <EditPanel token={token} profile={profile.id} issuerKeys={issuer?.keys ?? NO_KEYS} onCreate={onEdit} />
              </div>
            )}
            {shownTab === 'compare' && jws && <ComparePanel token={jws} label={subject.label} others={others} original={original} />}
            {token.format === 'jwe' && (
              <div hidden={shownTab !== 'decrypt'}>
                <DecryptPanel token={token} onOpen={(raw) => onOpen(raw, `inside ${subject.label}`)} />
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
