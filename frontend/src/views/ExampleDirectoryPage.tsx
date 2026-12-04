import Link from 'next/link'
import type { ConformanceExamplesResponse } from '@/lib/conformance.server'
import { EXAMPLE_DIRECTORY_TITLE, examplePath } from '@/lib/conformance.server'

/** /example: every protocol message type in the registry, each linking to its example page. */
export function ExampleDirectoryPage({ examples }: { examples: ConformanceExamplesResponse }) {
  return (
    <article className="space-y-6 sm:space-y-8 px-1 sm:px-0">
      <nav aria-label="Breadcrumb" className="flex flex-wrap items-center gap-x-2 text-xs sm:text-sm text-surface-400">
        <Link href="/protocols" className="inline-flex items-center hover:text-white transition-colors">Protocols</Link>
        <span aria-hidden="true">/</span>
        <span className="text-surface-300">{EXAMPLE_DIRECTORY_TITLE}</span>
      </nav>

      <header className="space-y-2">
        <h1 className="text-2xl sm:text-3xl font-bold text-white">{EXAMPLE_DIRECTORY_TITLE} by message type</h1>
        <p className="text-sm sm:text-base text-surface-400">
          One page per protocol message type: a message the deployed sandbox sent or issued, decoded field by
          field against the specification that defines it. {examples.examples.length} message types.
        </p>
      </header>

      <section>
        <h2 className="text-sm uppercase tracking-wider text-surface-400 mb-2">Message types</h2>
        <ul className="divide-y divide-white/5 rounded-xl border border-white/10 bg-surface-900/40 overflow-hidden">
          {examples.examples.map((example) => (
            <li key={example.id}>
              <Link
                href={examplePath(example.id)}
                className="flex flex-col sm:flex-row sm:items-center gap-2 sm:gap-4 px-4 py-3 hover:bg-white/[0.03] transition-colors"
              >
                <span className="flex-1 min-w-0">
                  <span className="block text-sm text-surface-100">{example.question}</span>{' '}
                  <span className="block text-xs text-surface-400 mt-0.5">{example.title}</span>
                </span>{' '}
                <span className="self-start sm:self-auto font-mono text-[11px] px-1.5 py-0.5 rounded bg-white/5 border border-white/10 text-surface-300 flex-shrink-0">
                  {example.format.toUpperCase()}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </section>
    </article>
  )
}

export default ExampleDirectoryPage
