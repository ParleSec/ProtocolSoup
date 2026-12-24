import { ArrowUpRight, ChevronRight } from 'lucide-react'
import type { Finding } from '../../token/profiles'
import { quoteReference, type QuoteId } from '../../token/quotes'
import { STATUS_STYLES } from './status'

const LINK = 'inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300'

function SpecificationText({ id }: { id: QuoteId }) {
  const { quote, label, url } = quoteReference(id)
  return (
    <div className="space-y-2">
      <blockquote className="border-l-2 border-white/20 pl-3 text-surface-300">{quote.text}</blockquote>
      <div className="flex flex-wrap gap-x-4 gap-y-1">
        <a href={url} target="_blank" rel="noopener noreferrer" className={LINK}>
          {label} <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
        </a>
        {quote.requirement && (
          <a href={`/spec/${quote.requirement.spec}/${quote.requirement.id.toLowerCase()}`} target="_blank" rel="noopener noreferrer" className={LINK}>
            ProtocolSoup test <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
          </a>
        )}
      </div>
    </div>
  )
}

function FindingRow({ finding }: { finding: Finding }) {
  const { icon: Icon, label, text, box } = STATUS_STYLES[finding.status]
  const summary = (
    <>
      <Icon className={`mt-px h-4 w-4 flex-shrink-0 ${text}`} aria-hidden="true" />
      <span className="min-w-0 flex-1">
        <span className="sr-only">{label}: </span>
        <span className="break-words text-surface-100">{finding.title}</span>
        {finding.detail && <span className="mt-0.5 block break-words text-surface-400">{finding.detail}</span>}
      </span>
    </>
  )
  if (!finding.quote) return <li className={`flex items-start gap-2 rounded-lg border p-2.5 ${box}`}>{summary}</li>
  return (
    <li className={`rounded-lg border ${box}`}>
      <details className="group">
        <summary className="flex min-h-11 cursor-pointer list-none items-start gap-2 rounded-lg p-2.5 sm:min-h-0 [&::-webkit-details-marker]:hidden">
          {summary}
          <span className="hidden flex-shrink-0 text-surface-400 sm:inline">{quoteReference(finding.quote).label}</span>
          <ChevronRight className="mt-px h-4 w-4 flex-shrink-0 text-surface-500 transition-transform group-open:rotate-90" aria-hidden="true" />
        </summary>
        <div className="px-2.5 pb-2.5 sm:pl-8"><SpecificationText id={finding.quote} /></div>
      </details>
    </li>
  )
}

/** Findings by severity. Those that passed are counted, and open on request, unless `showPassed` lists them all. */
export function FindingList({ findings, showPassed = false }: { findings: Finding[]; showPassed?: boolean }) {
  const open = findings.filter(({ status }) => showPassed || status !== 'pass')
  const passed = findings.filter(({ status }) => !showPassed && status === 'pass')
  const { icon: PassIcon, text } = STATUS_STYLES.pass
  return (
    <div className="space-y-2 text-xs">
      {open.length > 0 && (
        <ul className="space-y-2">{open.map((finding) => <FindingRow key={`${finding.title}${finding.detail ?? ''}`} finding={finding} />)}</ul>
      )}
      {passed.length > 0 && (
        <details className="group/passed">
          <summary className="flex min-h-11 cursor-pointer list-none items-center gap-2 rounded-lg px-2.5 text-surface-300 hover:text-white sm:min-h-0 sm:py-1.5 [&::-webkit-details-marker]:hidden">
            <PassIcon className={`h-4 w-4 flex-shrink-0 ${text}`} aria-hidden="true" />
            {passed.length} {passed.length === 1 ? 'check' : 'checks'} passed
            <ChevronRight className="h-4 w-4 text-surface-500 transition-transform group-open/passed:rotate-90" aria-hidden="true" />
          </summary>
          <ul className="mt-2 space-y-2">{passed.map((finding) => <FindingRow key={`${finding.title}${finding.detail ?? ''}`} finding={finding} />)}</ul>
        </details>
      )}
      {findings.length === 0 && <p className="text-surface-400">No findings</p>}
    </div>
  )
}
