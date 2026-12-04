import Link from 'next/link'
import type { ConformanceSpecSummary, ConformanceSpecsResponse, ConformanceVerdict } from '@/lib/conformance.server'
import { SPEC_DIRECTORY_TITLE, specPath } from '@/lib/conformance.server'
import { VerdictBadge } from './RequirementPage'
import { SelfTestVerdicts } from './SpecIndexPage'

/** Tallies read left to right from the outcome a reader hopes for to the one that needs attention. */
const VERDICT_ORDER: ConformanceVerdict[] = ['PASS', 'DEVIATION', 'N/A', 'CHECK', 'MISSING_TEST', 'FAIL']

function VerdictTally({ spec }: { spec: ConformanceSpecSummary }) {
  if (!spec.verdicts) {
    return <VerdictBadge size="sm" />
  }
  return (
    <>
      {VERDICT_ORDER.flatMap((verdict) => {
        const count = spec.verdicts?.[verdict]
        // The space keeps tallies apart in the markdown rendering.
        return count ? [<VerdictBadge key={verdict} verdict={verdict} count={count} size="sm" />, ' '] : []
      })}
    </>
  )
}

/** /spec: every specification in the conformance registry, each linking to its requirements. */
export function SpecDirectoryPage({ specs }: { specs: ConformanceSpecsResponse }) {
  const requirementCount = specs.specs.reduce((total, spec) => total + spec.requirement_count, 0)

  return (
    <article className="space-y-6 sm:space-y-8 px-1 sm:px-0">
      <nav aria-label="Breadcrumb" className="flex flex-wrap items-center gap-x-2 text-xs sm:text-sm text-surface-400">
        <Link href="/protocols" className="inline-flex items-center hover:text-white transition-colors">Protocols</Link>
        <span aria-hidden="true">/</span>
        <span className="text-surface-300">{SPEC_DIRECTORY_TITLE}</span>
      </nav>

      <header className="space-y-2">
        <h1 className="text-2xl sm:text-3xl font-bold text-white">{SPEC_DIRECTORY_TITLE} by specification</h1>
        <p className="text-sm sm:text-base text-surface-400">
          {requirementCount} normative requirements from {specs.specs.length} specifications, as recorded in the
          ProtocolSoup registry. Each requirement has its own page with the statement, the section it comes from, and
          ProtocolSoup&apos;s self-test verdict for the build serving this page.
        </p>
      </header>

      <SelfTestVerdicts commit={specs.report_valid ? specs.commit : undefined} generatedAt={specs.generated_at} />

      <section>
        <h2 className="text-sm uppercase tracking-wider text-surface-400 mb-2">Specifications</h2>
        <ul className="divide-y divide-white/5 rounded-xl border border-white/10 bg-surface-900/40 overflow-hidden">
          {specs.specs.map((spec) => (
            <li key={spec.id}>
              <Link
                href={specPath(spec.id)}
                className="flex flex-col sm:flex-row sm:items-center gap-2 sm:gap-4 px-4 py-3 hover:bg-white/[0.03] transition-colors"
              >
                <span className="flex-1 min-w-0">
                  <span className="block text-sm text-surface-100">{spec.short_title}</span>{' '}
                  <span className="block text-xs text-surface-400 mt-0.5">
                    {spec.title}
                    {' · '}
                    {spec.version}
                  </span>
                </span>{' '}
                <span className="text-xs text-surface-400 sm:w-32 flex-shrink-0">
                  {spec.requirement_count} requirement{spec.requirement_count === 1 ? '' : 's'}
                </span>{' '}
                <span className="flex flex-wrap gap-1.5 sm:justify-end sm:w-48 flex-shrink-0">
                  <VerdictTally spec={spec} />
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </section>
    </article>
  )
}

export default SpecDirectoryPage
