/** JWS signature verification with Web Crypto, and an explanation when it fails. */

import { ecdsaFromDer } from './certificate'
import type { JsonObject, JwsToken } from './decode'
import { utf8 } from './encoding'
import { describeKey, readBase64, type VerificationKey } from './keys'

export type VerificationStatus = 'verified' | 'failed' | 'no-key' | 'unsupported'

export interface Verification {
  status: VerificationStatus
  detail: string
  key?: VerificationKey
  /** Length of the RSA modulus or of the shared secret. */
  keyBits?: number
}

interface SignatureAlgorithm {
  kty: 'RSA' | 'EC' | 'OKP' | 'AKP' | 'oct'
  curve?: string
  importParameters: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams | HmacImportParams
  verifyParameters: AlgorithmIdentifier | RsaPssParams | EcdsaParams
  /** Length of one ECDSA integer, or of the whole signature for the others. */
  size?: number
}

const ed25519: SignatureAlgorithm = {
  kty: 'OKP', curve: 'Ed25519', importParameters: { name: 'Ed25519' }, verifyParameters: { name: 'Ed25519' }, size: 64,
}
const rsa = (name: string, bits: number): SignatureAlgorithm => ({
  kty: 'RSA',
  importParameters: { name, hash: `SHA-${bits}` },
  verifyParameters: name === 'RSA-PSS' ? { name, saltLength: bits / 8 } : { name },
})
const ecdsa = (curve: string, bits: number, size: number): SignatureAlgorithm => ({
  kty: 'EC', curve, importParameters: { name: 'ECDSA', namedCurve: curve }, verifyParameters: { name: 'ECDSA', hash: `SHA-${bits}` }, size,
})
const hmac = (bits: number): SignatureAlgorithm => ({
  kty: 'oct', importParameters: { name: 'HMAC', hash: `SHA-${bits}` }, verifyParameters: { name: 'HMAC' }, size: bits / 8,
})
const mldsa = (name: string): SignatureAlgorithm => ({ kty: 'AKP', importParameters: { name }, verifyParameters: { name } })

/** RFC 7518 Section 3.1, RFC 8037, RFC 9864 and RFC 9964. */
export const SIGNATURE_ALGORITHMS: ReadonlyMap<string, SignatureAlgorithm> = new Map([
  ['RS256', rsa('RSASSA-PKCS1-v1_5', 256)], ['RS384', rsa('RSASSA-PKCS1-v1_5', 384)], ['RS512', rsa('RSASSA-PKCS1-v1_5', 512)],
  ['PS256', rsa('RSA-PSS', 256)], ['PS384', rsa('RSA-PSS', 384)], ['PS512', rsa('RSA-PSS', 512)],
  ['ES256', ecdsa('P-256', 256, 32)], ['ES384', ecdsa('P-384', 384, 48)], ['ES512', ecdsa('P-521', 512, 66)],
  ['EdDSA', ed25519], ['Ed25519', ed25519],
  ['ML-DSA-44', mldsa('ML-DSA-44')], ['ML-DSA-65', mldsa('ML-DSA-65')], ['ML-DSA-87', mldsa('ML-DSA-87')],
  ['HS256', hmac(256)], ['HS384', hmac(384)], ['HS512', hmac(512)],
])

export function isSymmetric(alg: unknown): boolean {
  return typeof alg === 'string' && /^HS\d+$/.test(alg)
}

/** Algorithms by the length of the signature they make. RSA signatures are as long as the key. */
const MADE_BY_LENGTH: Record<number, string> = { 32: 'HS256', 48: 'HS384', 64: 'HS512, ES256 or Ed25519', 96: 'ES384', 132: 'ES512' }
/** 1024 bits, the shortest RSA key still seen. */
const MIN_RSA_BYTES = 128

/** Why the signature cannot have been made with the alg in the header, or null when its length allows it. */
export function signatureLengthProblem(token: JwsToken): string | null {
  const alg = token.header.value?.alg
  const algorithm = typeof alg === 'string' ? SIGNATURE_ALGORITHMS.get(alg) : undefined
  const { bytes } = token.signature
  if (!algorithm || bytes.length === 0) return null
  const made = MADE_BY_LENGTH[bytes.length] ?? (bytes.length >= MIN_RSA_BYTES && bytes.length % 64 === 0 ? 'an RSA key' : undefined)
  const problem = (needed: string): string => `Got ${bytes.length} bytes${made ? `, the length ${made} makes` : ''}. ${String(alg)} needs ${needed}.`
  if (algorithm.kty === 'RSA') return bytes.length < MIN_RSA_BYTES ? problem('256 or more') : null
  if (algorithm.size === undefined) return null
  const needed = algorithm.kty === 'EC' ? algorithm.size * 2 : algorithm.size
  if (bytes.length === needed || (algorithm.kty === 'EC' && ecdsaFromDer(bytes, algorithm.size))) return null
  return problem(String(needed))
}

/** The members of a JWK that make the public key, so use and key_ops cannot stop an import. */
function importableJwk(jwk: JsonObject): JsonWebKey {
  const members: Record<string, string[]> = { RSA: ['n', 'e'], EC: ['crv', 'x', 'y'], OKP: ['crv', 'x'], AKP: ['alg', 'pub'] }
  const kty = String(jwk.kty)
  return Object.fromEntries(['kty', ...(members[kty] ?? [])].map((member) => [member, jwk[member]])) as JsonWebKey
}

const sameAlgorithm = (a: unknown, b: unknown): boolean =>
  a === b || (['EdDSA', 'Ed25519'].includes(String(a)) && ['EdDSA', 'Ed25519'].includes(String(b)))

/** Why this key cannot be the one that made the signature, or null when it could be. */
export function keyMismatch(alg: string, algorithm: SignatureAlgorithm, key: VerificationKey): string | null {
  if (key.kind === 'secret') {
    return algorithm.kty === 'oct' ? null : `${alg} needs a public key, not a secret`
  }
  if (algorithm.kty === 'oct') {
    return `${alg} needs the shared secret, not a public key`
  }
  if (key.kind === 'spki') return null
  const { jwk } = key
  if (jwk.kty !== algorithm.kty) return `${alg} needs a key with kty ${algorithm.kty}, not ${String(jwk.kty)}`
  if (algorithm.curve && jwk.crv !== algorithm.curve) return `${alg} needs a key on ${algorithm.curve}, not ${String(jwk.crv)}`
  if (jwk.use === 'enc') return 'key is for encryption (use: enc)'
  if (jwk.alg !== undefined && !sameAlgorithm(jwk.alg, alg)) return `key is for ${String(jwk.alg)}, not ${alg}`
  return null
}

async function importKey(algorithm: SignatureAlgorithm, key: VerificationKey): Promise<CryptoKey> {
  switch (key.kind) {
    case 'secret':
      return crypto.subtle.importKey('raw', key.secret, algorithm.importParameters, false, ['verify'])
    case 'spki':
      return crypto.subtle.importKey('spki', key.publicKey, algorithm.importParameters, true, ['verify'])
    case 'jwk':
      return crypto.subtle.importKey('jwk', importableJwk(key.jwk), algorithm.importParameters, true, ['verify'])
  }
}

function keySize(algorithm: SignatureAlgorithm, key: VerificationKey, imported: CryptoKey): number | undefined {
  if (key.kind === 'secret') return key.secret.length * 8
  return algorithm.kty === 'RSA' ? (imported.algorithm as RsaHashedKeyAlgorithm).modulusLength : undefined
}

async function check(token: JwsToken, algorithm: SignatureAlgorithm, key: CryptoKey, signature = token.signature.bytes): Promise<boolean> {
  return crypto.subtle.verify(algorithm.verifyParameters, key, signature, utf8(token.signingInput))
}

/** The mistakes that most often make a good signature fail, each tried rather than guessed. */
async function explainFailure(token: JwsToken, alg: string, algorithm: SignatureAlgorithm, key: VerificationKey, imported: CryptoKey): Promise<string> {
  const base = `Signature doesn't match ${describeKey(key)}.`
  const { bytes } = token.signature

  if (algorithm.kty === 'EC' && algorithm.size && bytes.length !== algorithm.size * 2) {
    const converted = ecdsaFromDer(bytes, algorithm.size)
    if (converted) {
      const works = await check(token, algorithm, imported, converted)
      return `${base} Signature is ASN.1 DER, ${alg} needs ${algorithm.size * 2}-byte R || S (RFC 7518 Section 3.4).${works ? ' Verifies once converted to R || S.' : ''}`
    }
  }
  if (signatureLengthProblem(token)) return `${base} It wasn't made with ${alg}.`
  if (key.kind === 'secret' && key.text !== undefined) {
    const variants: Array<[string, Uint8Array<ArrayBuffer>]> = [
      ['used as text, without decoding it', utf8(key.text)],
      ['base64-decoded first', readBase64(key.text)],
      ['trimmed', utf8(key.text.trim())],
      ['given a trailing newline', utf8(`${key.text}\n`)],
    ]
    for (const [description, secret] of variants) {
      if (secret.length === 0) continue
      const candidate = await importKey(algorithm, { kind: 'secret', secret })
      if (await check(token, algorithm, candidate)) return `${base} Verifies when the secret is ${description}.`
    }
  }
  return `${base} Token was changed or signed with another key.`
}

/**
 * Verifies a JWS with the first of the keys that can apply. With a kid in the
 * header, a JWK that has another kid is not tried.
 */
export async function verifyToken(token: JwsToken, keys: VerificationKey[]): Promise<Verification> {
  const alg = token.header.value?.alg
  if (typeof alg !== 'string') return { status: 'unsupported', detail: 'No alg in the header' }
  if (alg === 'none') return { status: 'unsupported', detail: 'alg is "none", nothing to verify' }
  const algorithm = SIGNATURE_ALGORITHMS.get(alg)
  if (!algorithm) return { status: 'unsupported', detail: `${JSON.stringify(alg)} isn't supported` }
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    return { status: 'unsupported', detail: 'Open this page on https or localhost to verify' }
  }

  const { kid } = token.header.value ?? {}
  const named = keys.filter((key) => key.kind !== 'jwk' || typeof kid !== 'string' || key.jwk.kid === undefined || key.jwk.kid === kid)
  if (keys.length > 0 && named.length === 0) {
    const kids = keys.flatMap((key) => (key.kind === 'jwk' ? [JSON.stringify(key.jwk.kid)] : []))
    return { status: 'no-key', detail: `No key with kid ${JSON.stringify(kid)}. Found ${kids.join(', ')}` }
  }

  const reasons = named.map((key) => keyMismatch(alg, algorithm, key))
  const usable = named.filter((_, index) => reasons[index] === null)
  if (usable.length === 0) {
    const reason = reasons.find((entry) => entry !== null)
    return { status: 'no-key', detail: reason ? `Wrong key: ${reason}` : 'Provide a key to verify' }
  }

  let failure: Verification | undefined
  for (const key of usable) {
    let imported: CryptoKey
    try {
      imported = await importKey(algorithm, key)
    } catch (error) {
      const unsupported = error instanceof DOMException && error.name === 'NotSupportedError'
      failure ??= unsupported
        ? { status: 'unsupported', detail: `${alg} isn't supported by this browser` }
        : { status: 'no-key', detail: `Can't read ${describeKey(key)} as an ${alg} key` }
      continue
    }
    const keyBits = keySize(algorithm, key, imported)
    if (await check(token, algorithm, imported)) {
      return { status: 'verified', detail: `Verified with ${describeKey(key)}`, key, keyBits }
    }
    if (failure?.status !== 'failed') {
      failure = { status: 'failed', detail: await explainFailure(token, alg, algorithm, key, imported), key, keyBits }
    }
  }
  return failure as Verification
}

/**
 * Secrets that tutorials, libraries and jwt.io's own examples print. A token
 * that verifies with one of these can be forged by anyone.
 */
const PUBLISHED_SECRETS = [
  'secret', 'your-256-bit-secret', 'your-384-bit-secret', 'your-512-bit-secret',
  'a-string-secret-at-least-256-bits-long', 'a-valid-string-secret-that-is-at-least-512-bits-long-which-is-very-long',
  'your_jwt_secret', 'your-secret-key', 'your_secret_key', 'secretkey', 'secret_key', 'secret-key', 'mysecret', 'my-secret',
  'mysecretkey', 'supersecret', 'super-secret', 'supersecretkey', 'jwtsecret', 'jwt_secret', 'jwt-secret', 'JWT_SECRET',
  'shhhhh', 'changeme', 'password', 'key', 'test', 'admin', '123456', 'keyboard cat',
]

export async function findPublishedSecret(token: JwsToken): Promise<string | null> {
  const alg = token.header.value?.alg
  const algorithm = typeof alg === 'string' && isSymmetric(alg) ? SIGNATURE_ALGORITHMS.get(alg) : undefined
  if (!algorithm || !crypto.subtle) return null
  for (const secret of PUBLISHED_SECRETS) {
    if (await check(token, algorithm, await importKey(algorithm, { kind: 'secret', secret: utf8(secret) }))) return secret
  }
  return null
}
