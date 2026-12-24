/**
 * A JSON reader that keeps what JSON.parse discards: where each member sits in
 * the text, every duplicate member name, and the exact text of each number.
 *
 * A JOSE Header or a JWT Claims Set is read with it so the inspector can show
 * the document as it was signed, and can point from a claim to the characters
 * of the encoded token that carry it.
 */

export interface JsonMember {
  name: string
  /** Offset of the member's opening quotation mark. */
  start: number
  /** Offset just past the member's value. */
  end: number
  node: JsonNode
}

export type JsonNode =
  | { kind: 'object'; start: number; end: number; members: JsonMember[] }
  | { kind: 'array'; start: number; end: number; items: JsonNode[] }
  | { kind: 'string'; start: number; end: number; value: string }
  | { kind: 'number'; start: number; end: number; value: number }
  | { kind: 'literal'; start: number; end: number; value: boolean | null }

/** A name that occurs more than once in one object, with each value it carries. */
export interface DuplicateName {
  path: string
  name: string
  values: unknown[]
}

export class JsonSyntaxError extends Error {
  readonly offset: number

  constructor(message: string, offset: number) {
    super(message)
    this.name = 'JsonSyntaxError'
    this.offset = offset
  }
}

/** Nesting past this is refused, so a hostile document cannot exhaust the stack. */
const MAX_DEPTH = 200

const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y
const LITERALS: Array<[string, boolean | null]> = [['true', true], ['false', false], ['null', null]]

export function parseJson(text: string): JsonNode {
  let position = 0

  const describe = (offset: number): string =>
    offset >= text.length ? 'the end of the text' : JSON.stringify(text[offset])
  const fail = (expected: string): never => {
    throw new JsonSyntaxError(`expected ${expected}, found ${describe(position)}`, position)
  }
  const skipWhitespace = (): void => {
    while (position < text.length && ' \t\n\r'.includes(text[position])) position++
  }

  const readString = (): { value: string; start: number; end: number } => {
    const start = position
    if (text[position] !== '"') fail('a string')
    position++
    while (position < text.length && text[position] !== '"') {
      if (text.charCodeAt(position) < 0x20) fail('an escaped control character')
      position += text[position] === '\\' ? 2 : 1
    }
    if (position >= text.length) {
      position = text.length
      fail('a closing quotation mark')
    }
    position++
    try {
      return { value: JSON.parse(text.slice(start, position)) as string, start, end: position }
    } catch {
      throw new JsonSyntaxError('the string has an invalid escape sequence', start)
    }
  }

  const readValue = (depth: number): JsonNode => {
    if (depth > MAX_DEPTH) throw new JsonSyntaxError(`nested more than ${MAX_DEPTH} levels deep`, position)
    skipWhitespace()
    const start = position
    const character = text[position]

    if (character === '{') {
      const members: JsonMember[] = []
      position++
      skipWhitespace()
      if (text[position] === '}') {
        position++
        return { kind: 'object', start, end: position, members }
      }
      for (;;) {
        skipWhitespace()
        const name = readString()
        skipWhitespace()
        if (text[position] !== ':') fail('":" after the member name')
        position++
        const node = readValue(depth + 1)
        members.push({ name: name.value, start: name.start, end: node.end, node })
        skipWhitespace()
        if (text[position] === ',') {
          position++
          continue
        }
        if (text[position] !== '}') fail('"," or "}"')
        position++
        return { kind: 'object', start, end: position, members }
      }
    }

    if (character === '[') {
      const items: JsonNode[] = []
      position++
      skipWhitespace()
      if (text[position] === ']') {
        position++
        return { kind: 'array', start, end: position, items }
      }
      for (;;) {
        items.push(readValue(depth + 1))
        skipWhitespace()
        if (text[position] === ',') {
          position++
          continue
        }
        if (text[position] !== ']') fail('"," or "]"')
        position++
        return { kind: 'array', start, end: position, items }
      }
    }

    if (character === '"') {
      return { kind: 'string', ...readString() }
    }

    for (const [word, value] of LITERALS) {
      if (text.startsWith(word, position)) {
        position += word.length
        return { kind: 'literal', start, end: position, value }
      }
    }

    NUMBER.lastIndex = position
    const number = NUMBER.exec(text)
    if (number) {
      position += number[0].length
      return { kind: 'number', start, end: position, value: Number(number[0]) }
    }
    return fail('a JSON value')
  }

  const root = readValue(0)
  skipWhitespace()
  if (position < text.length) fail('the end of the document')
  return root
}

/**
 * The value a parser that keeps the lexically last duplicate would return.
 * Members are defined, not assigned, so a member named __proto__ is data.
 */
export function toValue(node: JsonNode): unknown {
  switch (node.kind) {
    case 'object': {
      const value: Record<string, unknown> = {}
      for (const member of node.members) {
        Object.defineProperty(value, member.name, {
          value: toValue(member.node),
          enumerable: true,
          configurable: true,
          writable: true,
        })
      }
      return value
    }
    case 'array':
      return node.items.map(toValue)
    default:
      return node.value
  }
}

export function findDuplicateNames(node: JsonNode, path = ''): DuplicateName[] {
  if (node.kind === 'array') {
    return node.items.flatMap((item, index) => findDuplicateNames(item, `${path}[${index}]`))
  }
  if (node.kind !== 'object') return []

  const byName = new Map<string, JsonMember[]>()
  for (const member of node.members) {
    byName.set(member.name, [...(byName.get(member.name) ?? []), member])
  }
  const here = [...byName]
    .filter(([, members]) => members.length > 1)
    .map(([name, members]) => ({ path, name, values: members.map((member) => toValue(member.node)) }))
  const below = node.members.flatMap((member) =>
    findDuplicateNames(member.node, path ? `${path}.${member.name}` : member.name))
  return [...here, ...below]
}

/**
 * The document on indented lines, with every member, number and string exactly
 * as written. JSON.stringify would drop duplicate members and round numbers.
 */
export function indentJson(node: JsonNode, text: string, indent = ''): string {
  const inner = `${indent}  `
  if (node.kind === 'object' && node.members.length > 0) {
    const lines = node.members.map(({ start, node: value }) => {
      const name = text.slice(start, value.start).replace(/\s*:\s*$/, '')
      return `${inner}${name}: ${indentJson(value, text, inner)}`
    })
    return `{\n${lines.join(',\n')}\n${indent}}`
  }
  if (node.kind === 'array' && node.items.length > 0) {
    return `[\n${node.items.map((item) => `${inner}${indentJson(item, text, inner)}`).join(',\n')}\n${indent}]`
  }
  if (node.kind === 'object') return '{}'
  return node.kind === 'array' ? '[]' : text.slice(node.start, node.end)
}

/** Sets top-level members and leaves the rest of the text as it is. A missing member goes last. */
export function setMembers(text: string, values: Record<string, number | string>): string {
  const root = parseJson(text)
  if (root.kind !== 'object') return text
  let result = text
  const missing = Object.keys(values).filter((name) => !root.members.some((member) => member.name === name))
  if (missing.length > 0) {
    const last = root.members.at(-1)
    const added = missing.map((name) => `\n  ${JSON.stringify(name)}: ${JSON.stringify(values[name])}`).join(',')
    result = last ? `${text.slice(0, last.end)},${added}${text.slice(last.end)}` : `{${added}\n}`
  }
  for (const { name, node } of [...root.members].reverse()) {
    if (Object.hasOwn(values, name)) result = `${result.slice(0, node.start)}${JSON.stringify(values[name])}${result.slice(node.end)}`
  }
  return result
}

/** A number whose written digits a JavaScript number cannot hold. */
export interface InexactNumber {
  path: string
  written: string
  read: string
}

export function findInexactNumbers(node: JsonNode, text: string, path = ''): InexactNumber[] {
  switch (node.kind) {
    case 'object':
      return node.members.flatMap(({ name, node: child }) => findInexactNumbers(child, text, path ? `${path}.${name}` : name))
    case 'array':
      return node.items.flatMap((child, index) => findInexactNumbers(child, text, `${path}[${index}]`))
    case 'number': {
      const written = text.slice(node.start, node.end)
      // Only integers: a decimal fraction is an approximation for everyone.
      return /^-?\d+$/.test(written) && !Number.isSafeInteger(node.value) && BigInt(written) !== BigInt(node.value)
        ? [{ path, written, read: BigInt(node.value).toString() }]
        : []
    }
    default:
      return []
  }
}
