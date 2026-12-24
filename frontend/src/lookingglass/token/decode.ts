/**
 * Turns pasted or captured text into tokens, and each token into its parts.
 * Nothing here judges a token: a part that does not decode carries the reason
 * and the offset, and the parts that do decode are kept.
 */

import { decodeSegment, readUtf8 } from './encoding'
import { JsonSyntaxError, parseJson, toValue, type JsonNode } from './json'

export type JsonObject = Record<string, unknown>

export interface PartProblem {
  message: string
  /** Offset in the whole token, when the problem has a place in it. */
  offset?: number
}

/** A base64url segment, at its place in the whole token. */
export interface Segment {
  encoded: string
  start: number
  end: number
  bytes: Uint8Array<ArrayBuffer>
  problems: PartProblem[]
}

/** A segment that should decode to a JSON object. */
export interface JsonSegment extends Segment {
  /** The decoded text, or null when the bytes are not UTF-8. */
  text: string | null
  node?: JsonNode
  value?: JsonObject
}

export interface JwsToken {
  format: 'jws'
  raw: string
  header: JsonSegment
  payload: JsonSegment
  signature: Segment
  signingInput: string
}

export interface JweToken {
  format: 'jwe'
  raw: string
  header: JsonSegment
  encryptedKey: Segment
  iv: Segment
  ciphertext: Segment
  tag: Segment
}

export interface Disclosure extends Segment {
  salt?: string
  /** Absent for a Disclosure of an array element. */
  name?: string
  value?: unknown
  error?: string
}

export interface SdJwtToken {
  format: 'sd-jwt'
  raw: string
  jwt: JwsToken
  disclosures: Disclosure[]
  keyBinding?: JwsToken
  /** The text sd_hash is computed over: everything up to the last tilde. */
  boundText: string
  /** True when the final tilde, required without a Key Binding JWT, is there. */
  terminated: boolean
}

export interface OpaqueToken {
  format: 'opaque'
  raw: string
  reason: string
}

export type InspectedToken = JwsToken | JweToken | SdJwtToken | OpaqueToken

export function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** Text that could be a compact JWS or JWE, or an SD-JWT with or without a Key Binding JWT. */
const COMPACT = /[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*){2,4}(?:~[A-Za-z0-9_-]*)*(?:\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*)?/g

function readSegment(encoded: string, start: number): Segment {
  const { bytes, problems } = decodeSegment(encoded)
  return {
    encoded,
    start,
    end: start + encoded.length,
    bytes,
    problems: problems.map(({ offset, message }) => ({ message, offset: start + offset })),
  }
}

function readJsonSegment(encoded: string, start: number): JsonSegment {
  const segment = readSegment(encoded, start)
  const text = readUtf8(segment.bytes)
  if (text === null) {
    return { ...segment, text, problems: [...segment.problems, { message: 'not UTF-8 text' }] }
  }
  try {
    const node = parseJson(text)
    const value = toValue(node)
    if (!isJsonObject(value)) {
      return { ...segment, text, node, problems: [...segment.problems, { message: 'JSON is not an object' }] }
    }
    return { ...segment, text, node, value }
  } catch (error) {
    if (!(error instanceof JsonSyntaxError)) throw error
    return {
      ...segment,
      text,
      problems: [...segment.problems, {
        message: `not valid JSON: ${error.message}, at character ${error.offset + 1} of ${text.length} decoded`,
        offset: start + Math.min(encoded.length, Math.floor((new TextEncoder().encode(text.slice(0, error.offset)).length * 4) / 3)),
      }],
    }
  }
}

function readJws(raw: string, parts: string[], start = 0): JwsToken {
  const [header, payload, signature] = parts
  return {
    format: 'jws',
    raw,
    header: readJsonSegment(header, start),
    payload: readJsonSegment(payload, start + header.length + 1),
    signature: readSegment(signature, start + header.length + payload.length + 2),
    signingInput: `${header}.${payload}`,
  }
}

function readJwe(raw: string, parts: string[]): JweToken {
  const starts = parts.map((_, index) => parts.slice(0, index).reduce((total, part) => total + part.length + 1, 0))
  return {
    format: 'jwe',
    raw,
    header: readJsonSegment(parts[0], starts[0]),
    encryptedKey: readSegment(parts[1], starts[1]),
    iv: readSegment(parts[2], starts[2]),
    ciphertext: readSegment(parts[3], starts[3]),
    tag: readSegment(parts[4], starts[4]),
  }
}

/** RFC 9901 Section 4.2: [salt, name, value], or [salt, value] for an array element. */
function readDisclosure(encoded: string, start: number): Disclosure {
  const segment = readSegment(encoded, start)
  const text = readUtf8(segment.bytes)
  let decoded: unknown
  try {
    decoded = text === null ? undefined : toValue(parseJson(text))
  } catch {
    decoded = undefined
  }
  if (!Array.isArray(decoded)) return { ...segment, error: 'not a JSON array' }
  if (decoded.length !== 2 && decoded.length !== 3) {
    return { ...segment, error: `is an array of ${decoded.length} elements, not 2 or 3` }
  }
  const [salt, second, third] = decoded as unknown[]
  if (typeof salt !== 'string') return { ...segment, error: 'salt is not a string' }
  if (decoded.length === 2) return { ...segment, salt, value: second }
  if (typeof second !== 'string') return { ...segment, error: 'claim name is not a string' }
  return { ...segment, salt, name: second, value: third }
}

function readSdJwt(raw: string): SdJwtToken | OpaqueToken {
  const pieces = raw.split('~')
  const jwtParts = pieces[0].split('.')
  if (jwtParts.length !== 3) {
    return { format: 'opaque', raw, reason: 'Has a "~" like an SD-JWT, but no JWT before it' }
  }
  const last = pieces[pieces.length - 1]
  const lastIsJwt = last.split('.').length === 3
  // With neither an empty element nor a JWT at the end, the last element is
  // read as a Disclosure and the missing tilde is reported.
  const terminated = last === '' || lastIsJwt
  const middle = terminated ? pieces.slice(1, -1) : pieces.slice(1)

  let position = pieces[0].length + 1
  const disclosures = middle.map((piece) => {
    const disclosure = readDisclosure(piece, position)
    position += piece.length + 1
    return disclosure
  })
  return {
    format: 'sd-jwt',
    raw,
    jwt: readJws(pieces[0], jwtParts),
    disclosures,
    keyBinding: lastIsJwt ? readJws(last, last.split('.'), position) : undefined,
    boundText: raw.slice(0, raw.lastIndexOf('~') + 1),
    terminated,
  }
}

export function decodeToken(raw: string): InspectedToken {
  if (raw.includes('~')) return readSdJwt(raw)
  const parts = raw.split('.')
  if (parts.length === 3) return readJws(raw, parts)
  if (parts.length === 5) return readJwe(raw, parts)
  return {
    format: 'opaque',
    raw,
    reason: parts.length === 1
      ? 'Not a JWT. Use token introspection (RFC 7662) to inspect it.'
      : `${parts.length} parts. A JWS has 3, a JWE has 5.`,
  }
}

/** True when a claim's value looks like a token that can be opened on its own. */
export function isNestedToken(value: unknown): value is string {
  if (typeof value !== 'string' || value.length < 20) return false
  const token = decodeToken(value)
  if (token.format === 'opaque') return false
  const header = token.format === 'sd-jwt' ? token.jwt.header : token.header
  return typeof header.value?.alg === 'string'
}

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

export interface FoundToken {
  raw: string
  /** The name the token had in the pasted text, such as id_token. */
  name?: string
}

export interface ReadInput {
  tokens: FoundToken[]
  /** What was done to the text to get the tokens out of it. */
  notes: string[]
}

/** Response and request parameters whose value is a token, opaque or not. */
const TOKEN_PARAMETERS = new Set([
  'access_token', 'refresh_token', 'id_token', 'token', 'client_assertion', 'assertion', 'subject_token',
  'actor_token', 'request', 'response', 'logout_token', 'id_token_hint', 'device_secret', 'credential',
])

function percentDecode(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

/** RFC 7515 Section 7.2: each signature of a JWS in the JSON Serialization, as a compact JWS. */
function fromJwsJson(document: JsonObject): FoundToken[] {
  if (typeof document.payload !== 'string') return []
  const signatures = Array.isArray(document.signatures) ? document.signatures : [document]
  return signatures.flatMap((entry) =>
    isJsonObject(entry) && typeof entry.protected === 'string' && typeof entry.signature === 'string'
      ? [{ raw: `${entry.protected}.${document.payload as string}.${entry.signature}` }]
      : [])
}

/** Every token in a JSON document, by the name of the member that holds it. */
function fromJson(value: unknown, name?: string): FoundToken[] {
  if (typeof value === 'string') {
    return isNestedToken(value) || (name !== undefined && TOKEN_PARAMETERS.has(name) && value !== '')
      ? [{ raw: value, name }]
      : []
  }
  if (Array.isArray(value)) return value.flatMap((item) => fromJson(item, name))
  if (!isJsonObject(value)) return []
  const signed = fromJwsJson(value)
  if (signed.length > 0) return signed.map((token) => ({ ...token, name }))
  return Object.entries(value).flatMap(([member, item]) => fromJson(item, member))
}

function unique(tokens: FoundToken[]): FoundToken[] {
  return tokens.filter((token, index) => tokens.findIndex((other) => other.raw === token.raw) === index)
}

/**
 * Finds the tokens in pasted text: a token by itself, wrapped over several
 * lines, in an HTTP header, a cURL command or a redirect URL, in a token
 * response, or in the JWS JSON Serialization.
 */
export function readInput(text: string): ReadInput {
  const trimmed = text.trim()
  if (trimmed === '') return { tokens: [], notes: [] }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const document: unknown = JSON.parse(trimmed)
      const tokens = unique(fromJson(document))
      if (tokens.length > 0) {
        const isJwsJson = isJsonObject(document) && fromJwsJson(document).length > 0
        return {
          tokens,
          notes: [isJwsJson
            ? 'Converted from JWS JSON Serialization (RFC 7515 Section 7.2). Unprotected headers not shown.'
            : `${tokens.length} token${tokens.length === 1 ? '' : 's'} found`],
        }
      }
    } catch {
      // Not JSON after all: read as text below.
    }
  }

  const bare = trimmed.replace(/^["'`]+|["'`,;]+$/g, '')
  if (!/\s/.test(bare) && !/[=&?#:]/.test(bare.replace(/=+(?=\.|~|$)/g, ''))) {
    return { tokens: [{ raw: bare }], notes: [] }
  }

  const joined = bare.replace(/\s+/g, '')
  const lines = bare.split(/\s+/)
  const oneWrappedToken =
    /^[A-Za-z0-9_\-.~]+$/.test(joined) &&
    lines.length > 1 &&
    !lines.some((line) => decodeToken(line).format !== 'opaque' && isNestedToken(line)) &&
    isNestedToken(joined)
  if (oneWrappedToken) {
    return {
      tokens: [{ raw: joined }],
      notes: ['Line breaks removed'],
    }
  }

  const readable = /%[0-9A-Fa-f]{2}/.test(bare) ? percentDecode(bare) : bare
  const tokens: FoundToken[] = []
  // An access token in an Authorization header can be opaque, so the header is
  // what identifies it.
  for (const [, raw] of readable.matchAll(/(?:\bauthorization:\s*|^)(?:Bearer|DPoP)\s+([A-Za-z0-9\-._~+/]+=*)/gi)) {
    tokens.push({ raw, name: 'access_token' })
  }
  for (const match of readable.matchAll(COMPACT)) {
    if (!isNestedToken(match[0])) continue
    const before = readable.slice(0, match.index)
    const name = /([A-Za-z_][\w-]*)["']?\s*[=:]\s*["']?(?:(?:Bearer|DPoP)\s+)?$/i.exec(before)?.[1]
    tokens.push({ raw: match[0], name: name?.toLowerCase() })
  }
  if (tokens.length > 0) {
    const found = unique(tokens)
    return { tokens: found, notes: [`${found.length} token${found.length === 1 ? '' : 's'} found`] }
  }

  return { tokens: [{ raw: bare }], notes: [] }
}
