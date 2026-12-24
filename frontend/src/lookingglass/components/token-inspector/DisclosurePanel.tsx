import { useState } from 'react'
import type { SdJwtToken } from '../../token/decode'
import type { ProcessedSdJwt } from '../../token/sd-jwt'
import { CopyButton } from '../shared'
import { PRIMARY_BUTTON } from './status'

interface DisclosurePanelProps {
  token: SdJwtToken
  processed: ProcessedSdJwt
  onOpen: (raw: string) => void
}

/** Each Disclosure, where it belongs, and a way to present fewer of them. */
export function DisclosurePanel({ token, processed, onOpen }: DisclosurePanelProps) {
  const [withheld, setWithheld] = useState<ReadonlySet<number>>(new Set())
  const toggle = (index: number): void => setWithheld((previous) => {
    const next = new Set(previous)
    if (!next.delete(index)) next.add(index)
    return next
  })
  const kept = token.disclosures.filter((_, index) => !withheld.has(index))
  const text = processed.payload ? JSON.stringify(processed.payload, null, 2) : null

  return (
    <div className="grid gap-4 text-xs text-surface-300 lg:grid-cols-2">
      <section className="min-w-0 space-y-2">
        <h4 className="text-surface-100">Disclosures</h4>
        {token.disclosures.length === 0 && <p>No claims disclosed</p>}
        <ul className="space-y-2">
          {token.disclosures.map((disclosure, index) => (
            <li key={disclosure.start} className="rounded-lg border border-white/10 bg-surface-900/50 p-2.5">
              <label className="flex cursor-pointer items-start gap-2">
                <input type="checkbox" checked={!withheld.has(index)} onChange={() => toggle(index)} className="mt-0.5 h-4 w-4 flex-shrink-0 accent-cyan-500" />
                <span className="min-w-0 break-all">
                  <span className="text-surface-100">{processed.disclosures[index]?.path ?? disclosure.name ?? '(array element)'}</span>
                  <span className="block text-green-300">{disclosure.error ? `Invalid: ${disclosure.error}` : JSON.stringify(disclosure.value)}</span>
                </span>
              </label>
              <dl className="mt-1.5 space-y-0.5 break-all pl-6 text-surface-400">
                {disclosure.salt !== undefined && <div><dt className="inline">salt </dt><dd className="inline">{disclosure.salt}</dd></div>}
                {processed.disclosures[index]?.digest && <div><dt className="inline">{processed.hashAlgorithm} digest </dt><dd className="inline">{processed.disclosures[index].digest}</dd></div>}
              </dl>
            </li>
          ))}
        </ul>
        {withheld.size > 0 && (
          <div className="space-y-2">
            {token.keyBinding && <p>Key Binding JWT removed. The Holder must sign a new one.</p>}
            <button type="button" className={PRIMARY_BUTTON} onClick={() => onOpen(`${[token.jwt.raw, ...kept.map(({ encoded }) => encoded)].join('~')}~`)}>
              Inspect with {kept.length} of {token.disclosures.length}
            </button>
          </div>
        )}
      </section>
      {text && (
        <section className="min-w-0 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h4 className="text-surface-100">Disclosed claims</h4>
            <CopyButton text={text} title="Copy claims" />
          </div>
          <pre className="whitespace-pre-wrap break-all rounded-lg border border-white/5 bg-surface-950 p-3 text-surface-200">{text}</pre>
        </section>
      )}
    </div>
  )
}
