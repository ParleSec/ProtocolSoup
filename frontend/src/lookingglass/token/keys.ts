/** Verification keys: reading them from what a person pastes, and describing them. */

import { readCertificate, wrapRsaPublicKey, type Certificate } from './certificate'
import { isJsonObject, type JsonObject } from './decode'
import { decodeSegment, utf8 } from './encoding'

export type VerificationKey =
  | { kind: 'jwk'; jwk: JsonObject }
  | { kind: 'spki'; publicKey: Uint8Array<ArrayBuffer>; certificate?: Certificate }
  | { kind: 'secret'; secret: Uint8Array<ArrayBuffer>; text?: string }

/** Members of a JWK that hold private or shared key material (RFC 7518 Section 6). */
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv']

export function privateMembers(jwk: JsonObject): string[] {
  return PRIVATE_MEMBERS.filter((member) => member in jwk)
}

/** The JWK without private members, for showing and for verifying. */
export function publicJwk(jwk: JsonObject): JsonObject {
  return Object.fromEntries(Object.entries(jwk).filter(([member]) => !PRIVATE_MEMBERS.includes(member)))
}

export function readBase64(text: string): Uint8Array<ArrayBuffer> {
  return decodeSegment(text.replace(/\s+|=+$/g, '').replace(/\+/g, '-').replace(/\//g, '_')).bytes
}

/** The certificates of an x5c Header Parameter, leaf first (RFC 7515 Section 4.1.6). */
export function readCertificateChain(x5c: unknown): Certificate[] {
  if (!Array.isArray(x5c) || x5c.length === 0) throw new Error('not an array of certificates')
  return x5c.map((entry) => {
    if (typeof entry !== 'string') throw new Error('entry is not a string')
    return readCertificate(readBase64(entry))
  })
}

export interface PemBlock {
  label: string
  der: Uint8Array<ArrayBuffer>
}

export function readPem(text: string): PemBlock[] {
  return [...text.matchAll(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g)]
    .map(([, label, body]) => ({ label, der: readBase64(body) }))
}

/**
 * Reads a pasted public key: a JWK, a JWK Set, an SPKI or PKCS#1 public key in
 * PEM, or a certificate in PEM. Throws with what is wrong.
 */
export function readPublicKeys(text: string): VerificationKey[] {
  const trimmed = text.trim()
  const pem = readPem(trimmed)
  if (pem.length > 0) {
    return pem.map(({ label, der }): VerificationKey => {
      if (label === 'PUBLIC KEY') return { kind: 'spki', publicKey: der }
      if (label === 'RSA PUBLIC KEY') return { kind: 'spki', publicKey: wrapRsaPublicKey(der) }
      if (label === 'CERTIFICATE') {
        const certificate = readCertificate(der)
        return { kind: 'spki', publicKey: certificate.publicKey, certificate }
      }
      throw new Error(label.includes('PRIVATE')
        ? 'Private key detected. Provide the public key.'
        : `"${label}" isn't a public key or certificate`)
    })
  }
  let document: unknown
  try {
    document = JSON.parse(trimmed)
  } catch {
    throw new Error('Provide a JWK, JWKS or PEM')
  }
  const jwks = isJsonObject(document) && Array.isArray(document.keys) ? document.keys : [document]
  const keys = jwks.filter((jwk): jwk is JsonObject => isJsonObject(jwk) && typeof jwk.kty === 'string')
  if (keys.length === 0) throw new Error('No key found. Provide a JWK with kty or a JWKS with keys.')
  return keys.map((jwk): VerificationKey => ({ kind: 'jwk', jwk: publicJwk(jwk) }))
}

export type SecretEncoding = 'text' | 'base64url'

export function readSecret(text: string, encoding: SecretEncoding): VerificationKey {
  if (encoding === 'text') return { kind: 'secret', secret: utf8(text), text }
  const { bytes, problems } = decodeSegment(text.replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'))
  if (problems.length > 0) throw new Error(`Secret isn't base64url: ${problems[0].message}`)
  return { kind: 'secret', secret: bytes, text }
}

export function describeKey(key: VerificationKey): string {
  switch (key.kind) {
    case 'secret':
      return `the shared secret (${key.secret.length * 8} bits)`
    case 'spki':
      return key.certificate ? `the certificate for ${key.certificate.subject}` : 'the public key'
    case 'jwk': {
      const type = [key.jwk.kty, key.jwk.crv].filter((part) => typeof part === 'string').join(' ')
      return typeof key.jwk.kid === 'string' ? `the ${type} key ${JSON.stringify(key.jwk.kid)}` : `the ${type} key`
    }
  }
}
