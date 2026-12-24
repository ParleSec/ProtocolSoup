import type { ElementType } from 'react'
import { AlertTriangle, CheckCircle2, Info, XCircle } from 'lucide-react'
import type { FindingStatus } from '../../token/profiles'

export interface StatusStyle {
  icon: ElementType
  label: string
  text: string
  box: string
}

export const STATUS_STYLES: Record<FindingStatus, StatusStyle> = {
  fail: { icon: XCircle, label: 'Problem', text: 'text-red-400', box: 'border-red-500/30 bg-red-500/5' },
  warning: { icon: AlertTriangle, label: 'Warning', text: 'text-amber-400', box: 'border-amber-500/30 bg-amber-500/5' },
  info: { icon: Info, label: 'Note', text: 'text-cyan-400', box: 'border-cyan-500/20 bg-cyan-500/5' },
  pass: { icon: CheckCircle2, label: 'Pass', text: 'text-emerald-400', box: 'border-white/10 bg-surface-900/50' },
}

/** Form controls and buttons, the same in every panel. */
export const FIELD =
  'w-full min-w-0 rounded-lg border border-white/10 bg-surface-950 px-3 py-2.5 text-xs text-surface-200 placeholder-surface-500 transition-colors focus:border-cyan-500/50 focus:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500/50'
export const PRIMARY_BUTTON =
  'inline-flex min-h-11 items-center justify-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-300 transition-colors hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-40 sm:min-h-0'
export const BUTTON =
  'inline-flex min-h-11 items-center justify-center gap-2 rounded-lg border border-white/10 bg-surface-900 px-3 py-2 text-xs text-surface-300 transition-colors hover:border-white/20 hover:text-white disabled:cursor-not-allowed disabled:opacity-40 sm:min-h-0'
export const FIELD_LABEL = 'mb-1 block text-xs text-surface-400'
