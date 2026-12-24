/**
 * The few fields of an X.509 certificate the inspector needs: the public key,
 * who it names, and how long it is good for. No chain is validated here.
 */

import { concatBytes } from './encoding'

export interface Certificate {
  /** SubjectPublicKeyInfo, DER. */
  publicKey: Uint8Array<ArrayBuffer>
  subject: string
  issuer: string
  notBefore: Date
  notAfter: Date
}

interface Element {
  tag: number
  /** The whole element, header included. */
  all: Uint8Array<ArrayBuffer>
  content: Uint8Array<ArrayBuffer>
}

const SEQUENCE = 0x30
const UTC_TIME = 0x17
const NAME_ATTRIBUTES: Record<string, string> = { '550403': 'CN', '55040a': 'O', '550406': 'C', '55040b': 'OU' }

function readElement(bytes: Uint8Array<ArrayBuffer>, offset: number): { element: Element; next: number } {
  const tag = bytes[offset]
  let length = bytes[offset + 1]
  let start = offset + 2
  if (tag === undefined || length === undefined) throw new Error('the DER ends early')
  if (length & 0x80) {
    const count = length & 0x7f
    if (count === 0 || count > 4) throw new Error('the DER has an unusable length')
    length = 0
    for (let index = 0; index < count; index++) length = length * 256 + (bytes[start + index] ?? 0)
    start += count
  }
  const next = start + length
  if (next > bytes.length) throw new Error('the DER ends early')
  return { element: { tag, all: bytes.slice(offset, next), content: bytes.slice(start, next) }, next }
}

function readChildren(content: Uint8Array<ArrayBuffer>): Element[] {
  const children: Element[] = []
  let offset = 0
  while (offset < content.length) {
    const { element, next } = readElement(content, offset)
    children.push(element)
    offset = next
  }
  return children
}

function readName(name: Element): string {
  return readChildren(name.content)
    .flatMap((set) => readChildren(set.content))
    .flatMap((attribute) => {
      const [oid, value] = readChildren(attribute.content)
      const key = Array.from(oid.content, (byte) => byte.toString(16).padStart(2, '0')).join('')
      return key in NAME_ATTRIBUTES ? [`${NAME_ATTRIBUTES[key]}=${new TextDecoder().decode(value.content)}`] : []
    })
    .join(', ') || '(no common name)'
}

/** UTCTime is YYMMDDHHMMSSZ, with 50 to 99 in the 1900s (RFC 5280 Section 4.1.2.5.1). */
function readTime(time: Element): Date {
  let text = new TextDecoder().decode(time.content)
  if (time.tag === UTC_TIME) text = (Number(text.slice(0, 2)) >= 50 ? '19' : '20') + text
  const parts = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/.exec(text)
  if (!parts) throw new Error('the certificate has an unreadable time')
  const [year, month, day, hour, minute, second] = parts.slice(1).map(Number)
  return new Date(Date.UTC(year, month - 1, day, hour, minute, second))
}

export function readCertificate(der: Uint8Array<ArrayBuffer>): Certificate {
  const certificate = readElement(der, 0).element
  if (certificate.tag !== SEQUENCE) throw new Error('not a DER certificate')
  const [tbs] = readChildren(certificate.content)
  const fields = readChildren(tbs.content)
  // version is [0] EXPLICIT and optional.
  const [, , issuer, validity, subject, publicKey] = fields[0].tag === 0xa0 ? fields.slice(1) : fields
  if (!publicKey || publicKey.tag !== SEQUENCE) throw new Error('the certificate has no public key')
  const [notBefore, notAfter] = readChildren(validity.content)
  return {
    publicKey: publicKey.all,
    subject: readName(subject),
    issuer: readName(issuer),
    notBefore: readTime(notBefore),
    notAfter: readTime(notAfter),
  }
}

export function derLength(length: number): Uint8Array {
  if (length < 0x80) return Uint8Array.of(length)
  const bytes: number[] = []
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256)
  return Uint8Array.of(0x80 | bytes.length, ...bytes)
}

const RSA_ENCRYPTION = Uint8Array.of(0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00)

/** Wraps a PKCS#1 RSAPublicKey ("BEGIN RSA PUBLIC KEY") as SubjectPublicKeyInfo. */
export function wrapRsaPublicKey(pkcs1: Uint8Array): Uint8Array<ArrayBuffer> {
  const bitString = concatBytes(Uint8Array.of(0x03), derLength(pkcs1.length + 1), Uint8Array.of(0), pkcs1)
  const body = concatBytes(RSA_ENCRYPTION, bitString)
  return concatBytes(Uint8Array.of(SEQUENCE), derLength(body.length), body)
}

/** The two integers of an ASN.1 ECDSA signature as the fixed-length R || S that JOSE uses. */
export function ecdsaFromDer(signature: Uint8Array<ArrayBuffer>, size: number): Uint8Array<ArrayBuffer> | null {
  try {
    const { element, next } = readElement(signature, 0)
    const integers = readChildren(element.content)
    if (element.tag !== SEQUENCE || next !== signature.length || integers.length !== 2) return null
    const fixed = integers.map(({ content }) => {
      const digits = content.slice(content.findIndex((byte) => byte !== 0))
      if (digits.length > size) throw new Error('integer too long')
      return concatBytes(new Uint8Array(size - digits.length), digits)
    })
    return concatBytes(...fixed)
  } catch {
    return null
  }
}
