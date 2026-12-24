/** JWE decryption with Web Crypto (RFC 7516, RFC 7518 Sections 4 and 5). */

import { isJsonObject, type JsonObject, type JweToken } from './decode'
import { concatBytes, decodeSegment, equalBytes, readUtf8, utf8 } from './encoding'
import { readPem } from './keys'

export type DecryptionKey =
  | { kind: 'jwk'; jwk: JsonObject }
  | { kind: 'pkcs8'; der: Uint8Array<ArrayBuffer> }
  | { kind: 'secret'; secret: Uint8Array<ArrayBuffer> }

type Bytes = Uint8Array<ArrayBuffer>

/** Decompressed plaintext past this is refused, so a small token cannot expand without limit. */
const MAX_INFLATED = 1_000_000

export function readDecryptionKey(text: string): DecryptionKey {
  const trimmed = text.trim()
  const [pem] = readPem(trimmed)
  if (pem) {
    if (pem.label === 'PRIVATE KEY') return { kind: 'pkcs8', der: pem.der }
    throw new Error(`Provide a JWK or PKCS#8 PEM, not "${pem.label}"`)
  }
  if (trimmed.startsWith('{')) {
    const jwk: unknown = JSON.parse(trimmed)
    if (!isJsonObject(jwk) || typeof jwk.kty !== 'string') throw new Error('Not a JWK, kty is missing')
    if (jwk.kty === 'oct') {
      if (typeof jwk.k !== 'string') throw new Error('k is missing from the JWK')
      return { kind: 'secret', secret: decodeSegment(jwk.k).bytes }
    }
    if (typeof jwk.d !== 'string') throw new Error('Public key detected. Provide the private key.')
    return { kind: 'jwk', jwk }
  }
  const { bytes, problems } = decodeSegment(trimmed)
  if (trimmed === '' || problems.length > 0) throw new Error('Provide a JWK, PKCS#8 PEM or base64url secret')
  return { kind: 'secret', secret: bytes }
}

const CONTENT_KEY_BITS: Record<string, number> = {
  A128GCM: 128, A192GCM: 192, A256GCM: 256, 'A128CBC-HS256': 256, 'A192CBC-HS384': 384, 'A256CBC-HS512': 512,
}

function uint32(value: number): Bytes {
  const bytes = new Uint8Array(4)
  new DataView(bytes.buffer).setUint32(0, value)
  return bytes
}

/** Lengths of the keys that the alg and enc values here use. */
const DERIVED_KEY_BITS = [128, 192, 256, 384, 512]

/** RFC 7518 Section 4.6.2: the Concat KDF with SHA-256. */
export async function concatKdf(secret: Bytes, algorithm: string, bits: number, apu: Bytes, apv: Bytes): Promise<Bytes> {
  // Without this, a missing length would return an empty key.
  if (!DERIVED_KEY_BITS.includes(bits)) throw new Error(`Can't derive a ${bits}-bit key`)
  const withLength = (bytes: Uint8Array): Bytes => concatBytes(uint32(bytes.length), bytes)
  const otherInfo = concatBytes(withLength(utf8(algorithm)), withLength(apu), withLength(apv), uint32(bits))
  const rounds = Array.from({ length: Math.ceil(bits / 256) }, (_, index) =>
    crypto.subtle.digest('SHA-256', concatBytes(uint32(index + 1), secret, otherInfo)))
  const digests = await Promise.all(rounds)
  return concatBytes(...digests.map((digest) => new Uint8Array(digest))).slice(0, bits / 8)
}

async function unwrapAesKw(wrappingKey: Bytes, wrapped: Bytes): Promise<Bytes> {
  const key = await crypto.subtle.importKey('raw', wrappingKey, 'AES-KW', false, ['unwrapKey'])
  const cek = await crypto.subtle.unwrapKey('raw', wrapped, key, 'AES-KW', { name: 'HMAC', hash: 'SHA-256' }, true, ['sign'])
  return new Uint8Array(await crypto.subtle.exportKey('raw', cek))
}

async function agree(header: JsonObject, key: DecryptionKey): Promise<Bytes> {
  const { epk } = header
  if (!isJsonObject(epk) || typeof epk.crv !== 'string') throw new Error('Missing or invalid epk')
  if (key.kind === 'secret') throw new Error('ECDH-ES needs a private key, not a secret')
  if (key.kind === 'jwk' && key.jwk.crv !== epk.crv) {
    throw new Error(`Curve mismatch: key is ${String(key.jwk.crv)}, epk is ${epk.crv}`)
  }
  const algorithm = epk.crv === 'X25519' ? { name: 'X25519' } : { name: 'ECDH', namedCurve: epk.crv }
  const pick = (jwk: JsonObject, members: string[]): JsonWebKey =>
    Object.fromEntries(members.filter((member) => member in jwk).map((member) => [member, jwk[member]])) as JsonWebKey
  const publicKey = await crypto.subtle.importKey('jwk', pick(epk, ['kty', 'crv', 'x', 'y']), algorithm, false, [])
  const privateKey = key.kind === 'jwk'
    ? await crypto.subtle.importKey('jwk', pick(key.jwk, ['kty', 'crv', 'x', 'y', 'd']), algorithm, false, ['deriveBits'])
    : await crypto.subtle.importKey('pkcs8', key.der, algorithm, false, ['deriveBits'])
  const bits = { 'P-256': 256, 'P-384': 384, 'P-521': 528, X25519: 256 }[epk.crv]
  if (!bits) throw new Error(`${epk.crv} isn't supported`)
  return new Uint8Array(await crypto.subtle.deriveBits({ name: algorithm.name, public: publicKey }, privateKey, bits))
}

async function contentKey(token: JweToken, header: JsonObject, alg: string, enc: string, key: DecryptionKey): Promise<Bytes> {
  const wrapped = token.encryptedKey.bytes
  const symmetric = (): Bytes => {
    if (key.kind !== 'secret') throw new Error(`${alg} needs the shared secret`)
    return key.secret
  }
  if (alg === 'dir') return symmetric()

  const aesKw = /^A(128|192|256)KW$/.exec(alg)
  if (aesKw) return unwrapAesKw(symmetric(), wrapped)

  if (/^A(128|192|256)GCMKW$/.test(alg)) {
    if (typeof header.iv !== 'string' || typeof header.tag !== 'string') throw new Error(`${alg} needs iv and tag in the header`)
    const wrappingKey = await crypto.subtle.importKey('raw', symmetric(), 'AES-GCM', false, ['decrypt'])
    const parameters = { name: 'AES-GCM', iv: decodeSegment(header.iv).bytes }
    return new Uint8Array(await crypto.subtle.decrypt(parameters, wrappingKey, concatBytes(wrapped, decodeSegment(header.tag).bytes)))
  }

  const oaep = /^RSA-OAEP(?:-(256|384|512))?$/.exec(alg)
  if (oaep) {
    if (key.kind === 'secret') throw new Error(`${alg} needs an RSA private key`)
    const parameters = { name: 'RSA-OAEP', hash: oaep[1] ? `SHA-${oaep[1]}` : 'SHA-1' }
    const rsaMembers = ['kty', 'n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi']
    const privateKey = key.kind === 'jwk'
      ? await crypto.subtle.importKey(
          'jwk',
          Object.fromEntries(Object.entries(key.jwk).filter(([member]) => rsaMembers.includes(member))) as JsonWebKey,
          parameters, false, ['decrypt'])
      : await crypto.subtle.importKey('pkcs8', key.der, parameters, false, ['decrypt'])
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, wrapped))
  }

  const ecdh = /^ECDH-ES(?:\+A(128|192|256)KW)?$/.exec(alg)
  if (ecdh) {
    const party = (name: 'apu' | 'apv'): Bytes => decodeSegment(typeof header[name] === 'string' ? header[name] : '').bytes
    const shared = await agree(header, key)
    const derived = await concatKdf(shared, ecdh[1] ? alg : enc, ecdh[1] ? Number(ecdh[1]) : CONTENT_KEY_BITS[enc], party('apu'), party('apv'))
    return ecdh[1] ? unwrapAesKw(derived, wrapped) : derived
  }
  throw new Error(`${JSON.stringify(alg)} isn't supported`)
}

/** RFC 7518 Section 5.2: AES-CBC with an HMAC over the header, IV, ciphertext and header length. */
async function decryptCbcHmac(token: JweToken, cek: Bytes, additionalData: Bytes): Promise<Bytes> {
  const half = cek.length / 2
  const macKey = await crypto.subtle.importKey('raw', cek.slice(0, half), { name: 'HMAC', hash: `SHA-${half * 16}` }, false, ['sign'])
  const headerBits = concatBytes(uint32(0), uint32(additionalData.length * 8))
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', macKey, concatBytes(additionalData, token.iv.bytes, token.ciphertext.bytes, headerBits)))
  if (!equalBytes(token.tag.bytes, mac.slice(0, half))) throw new Error('Authentication tag doesn\'t match')
  const key = await crypto.subtle.importKey('raw', cek.slice(half), 'AES-CBC', false, ['decrypt'])
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: token.iv.bytes }, key, token.ciphertext.bytes))
}

async function inflate(compressed: Bytes): Promise<Bytes> {
  const reader = new Blob([compressed]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) return concatBytes(...chunks)
    total += value.length
    if (total > MAX_INFLATED) {
      await reader.cancel()
      throw new Error(`Plaintext is over ${MAX_INFLATED} bytes`)
    }
    chunks.push(value)
  }
}

/** Decrypts a JWE and returns its plaintext. Throws with the step that failed. */
export async function decryptToken(token: JweToken, key: DecryptionKey): Promise<{ text: string | null; bytes: Bytes }> {
  const header = token.header.value
  if (!header || typeof header.alg !== 'string' || typeof header.enc !== 'string') {
    throw new Error('alg or enc is missing')
  }
  // RFC 7516 Section 4.1.13: a JWE is invalid when crit lists an extension the
  // recipient doesn't support, and none are supported here.
  if (header.crit !== undefined) {
    const { crit } = header
    throw new Error(Array.isArray(crit) && crit.length > 0 ? `Can't decrypt, crit requires support for ${crit.map(String).join(', ')}` : 'Can\'t decrypt, invalid crit')
  }
  const { alg, enc } = header
  const bits = CONTENT_KEY_BITS[enc]
  if (!bits) throw new Error(`${JSON.stringify(enc)} isn't supported`)

  let cek: Bytes
  try {
    cek = await contentKey(token, header, alg, enc, key)
  } catch (error) {
    // Web Crypto reports every failed decryption with an empty OperationError.
    if (error instanceof DOMException) throw new Error(`Wrong key for ${alg}`, { cause: error })
    throw error
  }
  if (cek.length * 8 !== bits) throw new Error(`${enc} needs a ${bits}-bit key, got ${cek.length * 8}`)

  const additionalData = utf8(token.header.encoded)
  let plaintext: Bytes
  try {
    if (enc.endsWith('GCM')) {
      const contentKeyHandle = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['decrypt'])
      const parameters = { name: 'AES-GCM', iv: token.iv.bytes, additionalData, tagLength: 128 }
      plaintext = new Uint8Array(await crypto.subtle.decrypt(parameters, contentKeyHandle, concatBytes(token.ciphertext.bytes, token.tag.bytes)))
    } else {
      plaintext = await decryptCbcHmac(token, cek, additionalData)
    }
  } catch (error) {
    throw new Error(`Decryption failed: ${error instanceof Error && !(error instanceof DOMException) ? error.message : 'wrong key or changed content'}`, { cause: error })
  }
  const bytes = header.zip === 'DEF' ? await inflate(plaintext) : plaintext
  return { text: readUtf8(bytes), bytes }
}
