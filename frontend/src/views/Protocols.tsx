/**
 * Protocols Index Page
 * Lists all available protocols with links to their detail pages
 */

import Link from 'next/link'
import { 
  Braces, ChevronRight, ClipboardCheck, ExternalLink, BookOpen, type LucideIcon
} from 'lucide-react'
import {
  COMING_SOON_PROTOCOLS,
  PROTOCOL_ACCENT_CLASSES,
  PROTOCOL_CATALOG,
  type ProtocolCatalogItem,
} from '../protocols/presentation/protocol-catalog'

export function Protocols() {
  return (
    <div className="max-w-4xl mx-auto space-y-6 sm:space-y-8">
      {/* Header */}
      <header className="py-2">
        <div className="flex items-center gap-3 mb-3">
          <div className="w-9 h-9 sm:w-10 sm:h-10 rounded-xl bg-purple-500/20 flex items-center justify-center flex-shrink-0">
            <BookOpen className="w-4 h-4 sm:w-5 sm:h-5 text-purple-400" />
          </div>
          <h1 className="text-xl sm:text-2xl font-semibold text-white">Protocol Reference</h1>
        </div>
        <p className="text-surface-400 ml-12 sm:ml-[52px] text-sm sm:text-base">
          Documentation, flow diagrams, and security considerations for each protocol family.
        </p>
      </header>

      {/* The reference's two directories: requirement pages and example pages */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 sm:gap-4">
        <DirectoryLink
          href="/spec"
          icon={ClipboardCheck}
          title="Normative requirements"
          description="Every MUST, SHOULD and MAY in the ProtocolSoup registry, by specification, with the self-test verdict for this build."
        />
        <DirectoryLink
          href="/example"
          icon={Braces}
          title="Examples"
          description="One message per protocol message type, as the deployed sandbox sent or issued it, decoded field by field."
        />
      </div>

      {/* Protocol List */}
      <section className="space-y-4">
        {PROTOCOL_CATALOG.map((protocol) => (
          <ProtocolCard key={protocol.id} protocol={protocol} />
        ))}
      </section>

      <section>
        <h2 className="text-sm font-medium text-surface-400 uppercase tracking-wider mb-3">
          Coming Soon
        </h2>
        <div className="grid grid-cols-2 sm:grid-cols-2 md:grid-cols-4 gap-2 sm:gap-3">
          {COMING_SOON_PROTOCOLS.map((item) => (
            <div
              key={item.name}
              className="p-3 sm:p-4 rounded-xl border border-dashed border-white/10 text-center"
            >
              <div className="font-medium text-surface-400 text-sm sm:text-base">{item.name}</div>
              <div className="text-xs text-surface-600 mt-1">{item.description}</div>
            </div>
          ))}
        </div>
      </section>
    </div>
  )
}

export default Protocols

function DirectoryLink({
  href,
  icon: Icon,
  title,
  description,
}: {
  href: string
  icon: LucideIcon
  title: string
  description: string
}) {
  return (
    <Link
      href={href}
      className="group flex items-start gap-3 rounded-xl border border-white/10 bg-surface-900/40 px-4 py-3 sm:py-4 hover:border-white/20 hover:bg-white/[0.03] transition-colors"
    >
      <span className="w-9 h-9 rounded-lg bg-white/5 flex items-center justify-center flex-shrink-0">
        <Icon className="w-4 h-4 text-surface-300" aria-hidden="true" />
      </span>
      <span className="flex-1 min-w-0">
        <span className="block text-sm sm:text-base font-medium text-white">{title}</span>
        <span className="block text-xs sm:text-sm text-surface-400 mt-0.5">{description}</span>
      </span>
      <ChevronRight className="w-4 h-4 mt-1 text-surface-400 group-hover:text-white transition-colors flex-shrink-0" aria-hidden="true" />
    </Link>
  )
}

function ProtocolCard({ protocol }: { protocol: ProtocolCatalogItem }) {
  const c = PROTOCOL_ACCENT_CLASSES[protocol.color]

  return (
    <div className={`rounded-xl border ${c.border} bg-surface-900/30 overflow-hidden`}>
      {/* Header */}
      <div className="p-4 sm:p-5 border-b border-white/5">
        <div className="flex items-start gap-3 sm:gap-4">
          <div className={`w-10 h-10 sm:w-12 sm:h-12 rounded-xl ${c.bg} flex items-center justify-center flex-shrink-0`}>
            <protocol.icon className={`w-5 h-5 sm:w-6 sm:h-6 ${c.text}`} />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 sm:gap-3 mb-1">
              <h2 className="text-lg sm:text-xl font-semibold text-white">{protocol.name}</h2>
              <a
                href={protocol.specUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1 text-xs text-surface-400 hover:text-surface-300 active:text-surface-200 transition-colors"
              >
                <span className="hidden sm:inline">{protocol.spec}</span>
                <span className="sm:hidden">Spec</span>
                <ExternalLink className="w-3 h-3" />
              </a>
            </div>
            <p className="text-surface-400 text-sm sm:text-base">{protocol.description}</p>
          </div>
        </div>
      </div>

      {/* Flows */}
      <div className="p-4 sm:p-5">
        <h3 className="text-sm font-medium text-surface-400 mb-3">Available Flows</h3>
        <div className="grid grid-cols-1 gap-2">
          {protocol.flows.map((flow) => (
            <Link
              key={flow.id}
              href={`/protocol/${protocol.id}/flow/${flow.id}`}
              className="flex items-center justify-between p-2.5 sm:p-3 rounded-lg border border-white/5 hover:border-white/10 hover:bg-white/[0.02] active:bg-white/[0.04] transition-all group"
            >
              <div className="flex flex-wrap items-center gap-2 sm:gap-3 min-w-0">
                <span className="text-white group-hover:text-white/90 text-sm sm:text-base">{flow.name}</span>
                <span className={`px-1.5 py-0.5 rounded text-[10px] sm:text-xs font-mono border flex-shrink-0 ${c.tag}`}>
                  {flow.rfc}
                </span>
              </div>
              <ChevronRight className="w-4 h-4 text-surface-600 group-hover:text-surface-400 transition-colors flex-shrink-0 ml-2" />
            </Link>
          ))}
        </div>
      </div>

      {/* Footer */}
      <div className="px-4 sm:px-5 py-3 border-t border-white/5 bg-surface-900/50">
        <Link
          href={`/protocol/${protocol.id}`}
          className={`inline-flex items-center gap-1.5 text-sm ${c.text} hover:underline active:opacity-80`}
        >
          View {protocol.name} overview
          <ChevronRight className="w-4 h-4" />
        </Link>
      </div>
    </div>
  )
}

