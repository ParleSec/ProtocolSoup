import { useMemo } from 'react'
import type { InspectedToken, JsonSegment, JwsToken, Segment } from '../../token/decode'
import { encodedRange } from '../../token/encoding'
import type { FindingTarget } from '../../token/profiles'

interface Part {
  name: string
  className: string
  swatch: string
  start: number
  end: number
  /** Set for the parts whose members the decoded view shows. */
  json?: { part: FindingTarget['part']; segment: JsonSegment }
  problems: Segment['problems']
}

const HEADER = { className: 'text-orange-300', swatch: 'bg-orange-400' }
const PAYLOAD = { className: 'text-purple-300', swatch: 'bg-purple-400' }
const SIGNATURE = { className: 'text-cyan-300', swatch: 'bg-cyan-400' }
const DISCLOSURE = [
  { className: 'text-green-300', swatch: 'bg-green-400' },
  { className: 'text-green-400', swatch: 'bg-green-400' },
]
const KEY_BINDING = { className: 'text-pink-300', swatch: 'bg-pink-400' }

const plain = (name: string, style: { className: string; swatch: string }, { start, end, problems }: Segment): Part =>
  ({ name, ...style, start, end, problems })

function jwsParts(token: JwsToken): Part[] {
  return [
    { ...plain('Header', HEADER, token.header), json: { part: 'header', segment: token.header } },
    { ...plain('Payload', PAYLOAD, token.payload), json: { part: 'payload', segment: token.payload } },
    plain('Signature', SIGNATURE, token.signature),
  ]
}

function partsOf(token: InspectedToken): Part[] {
  switch (token.format) {
    case 'jws':
      return jwsParts(token)
    case 'jwe':
      return [
        { ...plain('Header', HEADER, token.header), json: { part: 'header', segment: token.header } },
        plain('Encrypted key', DISCLOSURE[0], token.encryptedKey),
        plain('Initialization vector', KEY_BINDING, token.iv),
        plain('Ciphertext', PAYLOAD, token.ciphertext),
        plain('Authentication tag', SIGNATURE, token.tag),
      ]
    case 'sd-jwt':
      return [
        ...jwsParts(token.jwt),
        ...token.disclosures.map((disclosure, index) => plain('Disclosures', DISCLOSURE[index % 2], disclosure)),
        ...(token.keyBinding
          ? [token.keyBinding.header, token.keyBinding.payload, token.keyBinding.signature].map((segment) => plain('Key Binding JWT', KEY_BINDING, segment))
          : []),
      ]
    case 'opaque':
      return []
  }
}

interface Slice {
  start: number
  end: number
  part?: Part
  targets: FindingTarget[]
  problem?: string
}

/** Cuts the token wherever a part, a claim or a problem begins or ends. */
function sliceToken(raw: string, parts: Part[]): Slice[] {
  const claims = parts.flatMap(({ json, start }) => {
    const { node, text } = json?.segment ?? {}
    if (!json || node?.kind !== 'object' || typeof text !== 'string') return []
    return node.members.map((member) => {
      const range = encodedRange(text, member.start, member.end)
      return { target: { part: json.part, name: member.name }, start: start + range.start, end: start + range.end }
    })
  })
  const problems = parts.flatMap((part) => part.problems.flatMap(({ offset, message }) =>
    offset === undefined ? [] : [{ start: Math.min(offset, part.end - 1), end: Math.min(offset, part.end - 1) + 1, message }]))
  const cuts = [...new Set([0, raw.length, ...[...parts, ...claims, ...problems].flatMap(({ start, end }) => [start, end])])]
    .filter((cut) => cut >= 0 && cut <= raw.length)
    .sort((a, b) => a - b)
  return cuts.slice(0, -1).map((start, index) => {
    const covers = (range: { start: number; end: number }): boolean => range.start <= start && start < range.end
    return {
      start,
      end: cuts[index + 1],
      part: parts.find(covers),
      targets: claims.filter(covers).map(({ target }) => target),
      problem: problems.find(covers)?.message,
    }
  })
}

export const sameTarget = (a: FindingTarget | null | undefined, b: FindingTarget | null | undefined): boolean =>
  Boolean(a && b && a.part === b.part && a.name === b.name)

interface EncodedTokenProps {
  token: InspectedToken
  active: FindingTarget | null
  onHover: (target: FindingTarget | null) => void
  onSelect: (target: FindingTarget) => void
}

/** The whole token as it is sent, with the characters of the active claim marked. */
export function EncodedToken({ token, active, onHover, onSelect }: EncodedTokenProps) {
  const parts = useMemo(() => partsOf(token), [token])
  const slices = useMemo(() => sliceToken(token.raw, parts), [token, parts])
  const legend = parts.filter(({ name }, index) => parts.findIndex((other) => other.name === name) === index)

  return (
    <div>
      {/* The pointer handlers repeat what the claim buttons beside this text do. */}
      <pre className="max-h-96 overflow-y-auto whitespace-pre-wrap break-all rounded-lg border border-white/5 bg-surface-950 p-3 text-xs leading-relaxed text-surface-200">
        {slices.map(({ start, end, part, targets, problem }) => {
          const marked = targets.some((target) => sameTarget(target, active))
          return (
            <span
              key={start}
              title={problem}
              onMouseEnter={targets.length > 0 ? () => onHover(targets[0]) : undefined}
              onMouseLeave={targets.length > 0 ? () => onHover(null) : undefined}
              onClick={targets.length > 0 ? () => onSelect(targets[0]) : undefined}
              className={`${part?.className ?? 'text-surface-400'} ${targets.length > 0 ? 'cursor-pointer' : ''} ${marked ? 'bg-white/20 text-white' : ''} ${problem ? 'bg-red-500/30 text-red-200 underline decoration-red-400 decoration-wavy' : ''}`}
            >
              {token.raw.slice(start, end)}
            </span>
          )
        })}
      </pre>
      {legend.length > 0 && (
        <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-surface-400">
          {legend.map(({ name, swatch }) => (
            <li key={name} className="flex items-center gap-1.5">
              <span className={`h-2 w-2 rounded-sm ${swatch}`} aria-hidden="true" />
              {name}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
