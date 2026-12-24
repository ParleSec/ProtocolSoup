import Link from 'next/link'
import { TokenInspector } from '../lookingglass/components/token-inspector/TokenInspector'

/** /looking-glass/token-inspector: the inspector without a flow around it. */
export function TokenInspectorPage({ ownIssuer }: { ownIssuer: string }) {
  return (
    <div className="mx-auto max-w-6xl space-y-4 sm:space-y-6">
      <nav aria-label="Breadcrumb" className="flex flex-wrap items-center gap-x-2 text-xs text-surface-400 sm:text-sm">
        <Link href="/looking-glass" className="transition-colors hover:text-white">Looking Glass</Link>
        <span aria-hidden="true">/</span>
        <span className="text-surface-300">Token Inspector</span>
      </nav>
      <header className="space-y-2">
        <h1 className="text-2xl font-bold text-white sm:text-3xl">Token Inspector</h1>
        <p className="max-w-3xl text-sm text-surface-400 sm:text-base">
          Decode, verify and edit JWTs, JWEs and SD-JWTs, or get a test token from your own app.
        </p>
      </header>
      <section aria-label="Token Inspector" className="rounded-xl border border-white/10 bg-surface-900/30 p-3 sm:p-5">
        <TokenInspector ownIssuer={ownIssuer} />
      </section>
    </div>
  )
}
