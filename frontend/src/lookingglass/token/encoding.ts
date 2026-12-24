/** Base64url handling that reports what is wrong with an encoding, and where. */

export interface EncodingProblem {
  /** Offset in the segment of the first character the problem concerns. */
  offset: number
  message: string
}

export interface DecodedSegment {
  bytes: Uint8Array<ArrayBuffer>
  problems: EncodingProblem[]
}

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const VALUES = new Map([...ALPHABET].map((character, index) => [character, index]))

/**
 * Decodes base64url text. RFC 7515 Section 2 allows no padding, whitespace or
 * other characters. A segment that breaks that is still decoded as far as it
 * can be, so its content can be read beside the problem.
 */
export function decodeSegment(segment: string): DecodedSegment {
  const problems: EncodingProblem[] = []
  const report = (offset: number, message: string): void => {
    if (problems.length < 3) problems.push({ offset, message })
  }

  const sextets: number[] = []
  let sawPadding = false
  let sawStandard = false
  for (let index = 0; index < segment.length; index++) {
    const character = segment[index]
    const value = VALUES.get(character)
    if (value !== undefined) {
      sextets.push(value)
    } else if (character === '+' || character === '/') {
      sextets.push(character === '+' ? 62 : 63)
      if (!sawStandard) {
        report(index, `"${character}" is base64, base64url uses "${character === '+' ? '-' : '_'}"`)
        sawStandard = true
      }
    } else if (character === '=') {
      if (!sawPadding) report(index, 'padded with "="')
      sawPadding = true
    } else {
      report(index, `${JSON.stringify(character)} is not a base64url character`)
    }
  }

  if (sextets.length % 4 === 1) {
    report(segment.length, `invalid length (${sextets.length} characters), likely cut short`)
  }

  const bytes = new Uint8Array(Math.floor((sextets.length * 6) / 8))
  let buffer = 0
  let bits = 0
  let length = 0
  for (const sextet of sextets) {
    buffer = ((buffer << 6) | sextet) & 0xffff
    bits += 6
    if (bits >= 8) {
      bits -= 8
      bytes[length++] = (buffer >> bits) & 0xff
    }
  }
  if (bits > 0 && bits < 6 && (buffer & ((1 << bits) - 1)) !== 0) {
    report(segment.length - 1, 'last character has unused bits set')
  }
  return { bytes, problems }
}

export function encodeBytes(bytes: Uint8Array): string {
  let encoded = ''
  for (let index = 0; index < bytes.length; index += 3) {
    const remaining = bytes.length - index
    const group = (bytes[index] << 16) | ((bytes[index + 1] ?? 0) << 8) | (bytes[index + 2] ?? 0)
    encoded += ALPHABET[(group >> 18) & 63] + ALPHABET[(group >> 12) & 63]
    if (remaining > 1) encoded += ALPHABET[(group >> 6) & 63]
    if (remaining > 2) encoded += ALPHABET[group & 63]
  }
  return encoded
}

export function utf8(text: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(text) as Uint8Array<ArrayBuffer>
}

/** Decodes UTF-8, or returns null when the bytes are not UTF-8. */
export function readUtf8(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
  } catch {
    return null
  }
}

/**
 * The characters of a base64url segment that carry a range of the decoded
 * text. Four characters carry three bytes, so the range is widened to whole
 * characters at both ends.
 */
export function encodedRange(text: string, start: number, end: number): { start: number; end: number } {
  const startByte = utf8(text.slice(0, start)).length
  const endByte = startByte + utf8(text.slice(start, end)).length
  return { start: Math.floor((startByte * 4) / 3), end: Math.ceil((endByte * 4) / 3) }
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

/** Compares two values without stopping at the first difference, so the time taken doesn't show where they differ. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let difference = 0
  for (let index = 0; index < a.length; index++) difference |= a[index] ^ b[index]
  return difference === 0
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const joined = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  for (const part of parts) {
    joined.set(part, offset)
    offset += part.length
  }
  return joined
}
