import type { ReactNode } from 'react'
import { Eye } from 'lucide-react'

export const LOOKING_GLASS_SUBTITLE = 'Execute protocol flows and inspect the traffic'

/**
 * The Looking Glass page header. The instrument itself renders in the
 * browser only, so the page shell renders this header on the server: the
 * served HTML then carries the page's one <h1> before the instrument loads.
 */
export function LookingGlassHeader({
  subtitle = LOOKING_GLASS_SUBTITLE,
  children,
}: {
  subtitle?: string
  /** Shown beside the title, such as the flow's status. */
  children?: ReactNode
}) {
  return (
    <header className="py-2">
      <div className="flex flex-col gap-3">
        <div className="flex items-start justify-between gap-2">
          <h1 className="text-lg sm:text-2xl font-semibold text-white flex items-center gap-2 sm:gap-3 min-w-0">
            <span className="w-8 h-8 sm:w-10 sm:h-10 rounded-xl bg-gradient-to-br from-cyan-500/20 to-purple-500/20 flex items-center justify-center flex-shrink-0">
              <Eye className="w-4 h-4 sm:w-5 sm:h-5 text-cyan-400" aria-hidden="true" />
            </span>
            <span className="truncate">Looking Glass</span>
          </h1>
          {children}
        </div>
        <p className="text-surface-400 text-xs sm:text-base ml-10 sm:ml-[52px] leading-relaxed">{subtitle}</p>
      </div>
    </header>
  )
}
