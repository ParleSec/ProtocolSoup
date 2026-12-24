import { useId, useState } from 'react'
import type { JwsToken } from '../../token/decode'
import { compareTokens, innerJws, type RelatedToken } from '../../token/relations'
import { FIELD } from './status'

const show = (value: unknown): string => JSON.stringify(value, null, 2)

/** Claims that differ between any two tokens, so they come after the ones that say more. */
const PER_TOKEN = ['iat', 'nbf', 'exp', 'auth_time', 'jti', 'nonce', 'at_hash', 'c_hash', 'ath']

interface ComparePanelProps {
  token: JwsToken
  label: string
  others: RelatedToken[]
  /** The token this one was edited from, which is what an edit is compared with first. */
  original?: string
}

export function ComparePanel({ token, label, others, original }: ComparePanelProps) {
  const [otherId, setOtherId] = useState(original ?? others[0]?.id)
  const selectId = useId()
  const other = others.find(({ id }) => id === otherId) ?? others[0]
  const otherJws = other && innerJws(other.token)
  if (!otherJws) return null
  const differences = compareTokens(otherJws, token)
  const changed = differences.filter(({ change }) => change !== 'same')
  const same = differences.filter(({ change }) => change === 'same')
  const sameSignature = otherJws.signature.encoded === token.signature.encoded
  const rows = (part: 'header' | 'payload') => changed
    .filter((difference) => difference.part === part)
    .sort((a, b) => Number(PER_TOKEN.includes(a.name)) - Number(PER_TOKEN.includes(b.name)))
  const cell = (value: unknown, missing: boolean) => (
    <td className="break-all px-2 py-2 align-top sm:px-3">
      {missing ? <span className="text-surface-400">Not in this token</span> : <pre className="whitespace-pre-wrap break-all text-surface-100">{show(value)}</pre>}
    </td>
  )

  return (
    <div className="space-y-3 text-xs text-surface-300">
      <div className="overflow-hidden rounded-lg border border-white/10">
        <table className="w-full table-fixed text-left">
          <thead className="bg-surface-900">
            <tr className="align-bottom">
              <th scope="col" className="w-1/4 px-2 py-2 font-normal text-surface-400 sm:w-1/5 sm:px-3">
                {changed.length === 0 ? 'Same claims' : `${changed.length} ${changed.length === 1 ? 'difference' : 'differences'}`}
              </th>
              <th scope="col" className="px-2 py-2 font-normal sm:px-3">
                <span className="mb-1 block text-surface-400">This token</span>
                <span className="block break-words py-2.5 text-cyan-300">{label}</span>
              </th>
              <th scope="col" className="px-2 py-2 font-normal sm:px-3">
                <label htmlFor={selectId} className="mb-1 block text-surface-400">Compare with</label>
                <select id={selectId} value={other.id} onChange={(event) => setOtherId(event.target.value)} className={FIELD}>
                  {others.map((entry) => <option key={entry.id} value={entry.id}>{entry.label}{entry.id === original ? ' (original)' : ''}</option>)}
                </select>
              </th>
            </tr>
          </thead>
          {(['header', 'payload'] as const).filter((part) => rows(part).length > 0).map((part) => (
            <tbody key={part}>
              <tr className="border-t border-white/10 bg-surface-900/50">
                <th scope="rowgroup" colSpan={3} className="px-2 py-1.5 font-normal text-surface-400 sm:px-3">{part === 'header' ? 'Header' : 'Payload'}</th>
              </tr>
              {rows(part).map(({ name, change, before, after }) => (
                <tr key={name} className="border-t border-white/10">
                  <th scope="row" className="break-all px-2 py-2 align-top font-normal text-orange-400 sm:px-3">{name}</th>
                  {cell(after, change === 'removed')}
                  {cell(before, change === 'added')}
                </tr>
              ))}
            </tbody>
          ))}
        </table>
      </div>
      <p>{sameSignature ? 'Same signature' : `Different signature: ${token.signature.bytes.length} bytes, compared with ${otherJws.signature.bytes.length}`}</p>
      {same.length > 0 && <p className="break-words text-surface-400">Same in both: {same.map(({ name }) => name).join(', ')}</p>}
    </div>
  )
}
