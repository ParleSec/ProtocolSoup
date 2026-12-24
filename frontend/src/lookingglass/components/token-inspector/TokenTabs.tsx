import { Plus, X } from 'lucide-react'
import type { CapturedToken } from '../../token/captured'
import { BUTTON } from './status'

/** A token on hand. An edited one belongs to the token it was made from. */
export interface HeldToken extends CapturedToken {
  /** The raw original, for an edited copy. */
  editOf?: string
  edit?: number
}

interface TokenTabsProps {
  tokens: HeldToken[]
  current: HeldToken
  isRemovable: (raw: string) => boolean
  onSelect: (raw: string) => void
  onRemove: (raw: string) => void
  onClear: () => void
  adding: boolean
  onToggleAdd: () => void
}

/** One tab for each token. The edits of the chosen token are in a second row, and not tabs of their own. */
export function TokenTabs({ tokens, current, isRemovable, onSelect, onRemove, onClear, adding, onToggleAdd }: TokenTabsProps) {
  const originals = tokens.filter(({ editOf }) => editOf === undefined)
  const original = originals.find(({ raw }) => raw === (current.editOf ?? current.raw)) ?? current
  const edits = tokens.filter(({ editOf }) => editOf === original.raw)

  const tab = (token: HeldToken, label: string, isCurrent: boolean, closable = isCurrent && isRemovable(token.raw)) => (
    <span key={token.raw} className={`inline-flex min-h-11 items-stretch rounded-lg border text-xs sm:min-h-0 ${isCurrent ? 'border-cyan-500/50 bg-cyan-500/10 text-cyan-300' : 'border-transparent text-surface-400'}`}>
      <button type="button" aria-pressed={isCurrent} onClick={() => onSelect(token.raw)} className="px-3 py-2 text-left hover:text-white">{label}</button>
      {closable && (
        <button type="button" aria-label={`Remove ${label}`} onClick={() => onRemove(token.raw)} className="min-w-11 pr-2 hover:text-white sm:min-w-0">
          <X className="mx-auto h-3.5 w-3.5" aria-hidden="true" />
        </button>
      )}
    </span>
  )

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-start gap-2 sm:flex-nowrap">
        <div role="group" aria-label="Tokens" className="flex w-full min-w-0 flex-wrap gap-1 sm:w-auto sm:flex-1">
          {originals.map((token) => tab(token, token.label, token.raw === original.raw))}
        </div>
        {tokens.filter(({ raw }) => isRemovable(raw)).length > 1 && (
          <button type="button" onClick={onClear} className="min-h-11 flex-shrink-0 px-2 py-2 text-xs text-surface-400 hover:text-white sm:min-h-0">Clear all</button>
        )}
        <button type="button" className={`${BUTTON} flex-shrink-0`} aria-expanded={adding} onClick={onToggleAdd}>
          <Plus className="h-3.5 w-3.5" aria-hidden="true" /> Add
        </button>
      </div>
      {edits.length > 0 && (
        <div role="group" aria-label={`Versions of ${original.label}`} className="flex flex-wrap items-center gap-1 border-l-2 border-white/10 pl-3">
          {tab(original, 'Original', current.raw === original.raw, false)}
          {edits.map((token) => tab(token, `Edit ${token.edit}`, token.raw === current.raw))}
        </div>
      )}
    </div>
  )
}
