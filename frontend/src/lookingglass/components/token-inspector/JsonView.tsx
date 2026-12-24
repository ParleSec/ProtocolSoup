import type { ReactNode } from 'react'
import { ArrowUpRight } from 'lucide-react'
import { defineName, formatInstant, formatRelative } from '../../token/claims'
import { isNestedToken, type JsonSegment } from '../../token/decode'
import type { JsonNode } from '../../token/json'
import type { Finding, FindingTarget } from '../../token/profiles'
import { sameTarget } from './EncodedToken'
import { STATUS_STYLES } from './status'

const LITERAL = { string: 'text-[var(--ps-syntax-string)]', number: 'text-[var(--ps-syntax-number)]' } as const

interface ValueProps {
  node: JsonNode
  text: string
  depth: number
  onOpen?: (raw: string) => void
}

/** A value laid out over lines. Strings and numbers are the token's own characters. */
function JsonValue({ node, text, depth, onOpen }: ValueProps): ReactNode {
  const written = text.slice(node.start, node.end)
  switch (node.kind) {
    case 'string':
      return (
        <>
          <span className={LITERAL.string}>{written}</span>
          {onOpen && isNestedToken(node.value) && (
            <button
              type="button"
              onClick={() => onOpen(node.value)}
              className="ml-2 inline-flex select-none items-center gap-1 rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 text-xs text-cyan-300 hover:bg-cyan-500/20"
            >
              Inspect this token <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
            </button>
          )}
        </>
      )
    case 'number':
      return <span className={LITERAL.number}>{written}</span>
    case 'literal':
      return <span className={node.value === null ? 'text-[var(--ps-syntax-null)]' : 'text-[var(--ps-syntax-literal)]'}>{written}</span>
    case 'array':
    case 'object': {
      const [open, close] = node.kind === 'array' ? ['[', ']'] : ['{', '}']
      const children = node.kind === 'array'
        ? node.items.map((child) => ({ name: undefined, child }))
        : node.members.map((member) => ({ name: JSON.stringify(member.name), child: member.node }))
      if (children.length === 0) return `${open}${close}`
      const indent = '  '.repeat(depth + 1)
      return (
        <>
          {`${open}\n`}
          {children.map(({ name, child }, index) => (
            <span key={child.start}>
              {indent}
              {name !== undefined && <><span className="text-[var(--ps-syntax-key)]">{name}</span>: </>}
              <JsonValue node={child} text={text} depth={depth + 1} onOpen={onOpen} />
              {index < children.length - 1 ? ',\n' : '\n'}
            </span>
          ))}
          {`${'  '.repeat(depth)}${close}`}
        </>
      )
    }
  }
}

interface JsonViewProps {
  segment: Pick<JsonSegment, 'node' | 'text'>
  part: FindingTarget['part']
  encrypted?: boolean
  now: number
  findings: Finding[]
  active: FindingTarget | null
  selected: FindingTarget | null
  onHover: (target: FindingTarget | null) => void
  onSelect: (target: FindingTarget) => void
  onOpen: (raw: string) => void
}

/**
 * A JOSE Header or Claims Set as it was signed: its own order, its duplicate
 * names, and its numbers digit for digit. Each name opens what it means.
 */
export function JsonView({ segment, part, encrypted, now, findings, active, selected, onHover, onSelect, onOpen }: JsonViewProps) {
  const { node, text } = segment
  if (!node || text === null || node.kind !== 'object') {
    return (
      <pre className="whitespace-pre-wrap break-all rounded-lg border border-white/5 bg-surface-950 p-3 text-xs text-surface-200">
        {text ?? 'Not UTF-8 text'}
      </pre>
    )
  }

  return (
    <div className="overflow-hidden rounded-lg border border-white/5 bg-surface-950 py-2 text-xs leading-relaxed text-surface-300">
      <div className="px-3">{'{'}</div>
      {node.members.map((member, index) => {
        const target: FindingTarget = { part, name: member.name }
        const definition = defineName(part, member.name, encrypted)
        const isTime = definition?.time && member.node.kind === 'number'
        const instant = isTime && member.node.kind === 'number' ? formatInstant(member.node.value) : null
        const isSelected = sameTarget(selected, target)
        const worst = findings.find((finding) => sameTarget(finding.target, target) && (finding.status === 'fail' || finding.status === 'warning'))
        const Icon = worst ? STATUS_STYLES[worst.status].icon : null
        return (
          <div
            key={member.start}
            onMouseEnter={() => onHover(target)}
            onMouseLeave={() => onHover(null)}
            className={`border-l-2 px-3 transition-colors ${sameTarget(active, target) ? 'border-cyan-400 bg-white/5' : 'border-transparent'}`}
          >
            <div className="whitespace-pre-wrap break-all py-3 pl-4 sm:py-0">
              <button
                type="button"
                aria-expanded={isSelected}
                onClick={() => onSelect(target)}
                onFocus={() => onHover(target)}
                onBlur={() => onHover(null)}
                className="-my-3 rounded text-left text-[var(--ps-syntax-key)] sm:my-0 underline decoration-white/20 decoration-dotted underline-offset-4 hover:decoration-current"
              >
                {JSON.stringify(member.name)}
              </button>
              {': '}
              <JsonValue node={member.node} text={text} depth={0} onOpen={onOpen} />
              {index < node.members.length - 1 && ','}
              {instant && member.node.kind === 'number' && (
                <span className="ml-2 select-none text-surface-400">{instant}, {formatRelative(member.node.value, now)}</span>
              )}
              {Icon && worst && (
                <span className={`ml-2 inline-flex select-none items-center gap-1 align-middle ${STATUS_STYLES[worst.status].text}`}>
                  <Icon className="h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" />
                  <span className={instant ? 'sr-only' : undefined}>{worst.title}</span>
                </span>
              )}
            </div>
            {isSelected && (
              <div className="my-1.5 ml-4 rounded-lg border border-white/10 bg-surface-900 p-2.5 text-surface-300">
                {definition ? (
                  <>
                    <p><span className="text-white">{definition.label}:</span> {definition.meaning}</p>
                    <a href={definition.url} target="_blank" rel="noopener noreferrer" className="mt-1 inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300">
                      {definition.reference} <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
                    </a>
                  </>
                ) : (
                  <p>Custom claim, defined by the issuer</p>
                )}
              </div>
            )}
          </div>
        )
      })}
      <div className="px-3">{'}'}</div>
    </div>
  )
}
