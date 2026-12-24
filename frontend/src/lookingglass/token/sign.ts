/** Signing an edited token with a key the browser makes, a secret, or a pasted private key. */

import type { JsonObject } from './decode'
import { encodeBytes, utf8 } from './encoding'
import { publicJwk, readPem, readSecret, type VerificationKey } from './keys'
import { checkAlgorithmForIssuer, checkAlgorithmForProfile, sortFindings, type Finding, type ProfileId } from './profiles'
import { SIGNATURE_ALGORITHMS, isSymmetric } from './verify'

export interface SignedToken {
  raw: string
  /** The key that verifies it. */
  key: VerificationKey
}

/** Algorithms a new key can be made for here. */
export const GENERATED_ALGORITHMS = ['ES256', 'ES384', 'ES512', 'RS256', 'PS256', 'Ed25519'] as const
export type GeneratedAlgorithm = (typeof GENERATED_ALGORITHMS)[number]

export interface GeneratedKey {
  alg: GeneratedAlgorithm
  privateKey: CryptoKey
  jwk: JsonObject
}

export async function generateKey(alg: GeneratedAlgorithm): Promise<GeneratedKey> {
  const { kty, importParameters } = algorithmFor(alg)
  const parameters = kty === 'RSA'
    ? { ...(importParameters as RsaHashedImportParams), modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }
    : importParameters
  // The private key is not extractable: it signs in this page and goes nowhere else.
  const pair = await crypto.subtle.generateKey(parameters, false, ['sign', 'verify']) as CryptoKeyPair
  const { key_ops: _keyOps, ext: _ext, ...exported } = await crypto.subtle.exportKey('jwk', pair.publicKey)
  return { alg, privateKey: pair.privateKey, jwk: { ...exported, alg, use: 'sig' } }
}

function algorithmFor(alg: unknown) {
  const algorithm = typeof alg === 'string' ? SIGNATURE_ALGORITHMS.get(alg) : undefined
  if (!algorithm) throw new Error(`Can't sign with ${JSON.stringify(alg)}`)
  return algorithm
}

function signingInput(header: string, payload: string): string {
  return `${encodeBytes(utf8(header))}.${encodeBytes(utf8(payload))}`
}

/** The edited header and payload with a signature that was made for something else. */
export function keepSignature(header: string, payload: string, signature: string): string {
  return `${signingInput(header, payload)}.${signature}`
}

async function sign(header: string, payload: string, alg: unknown, key: CryptoKey): Promise<string> {
  const input = signingInput(header, payload)
  const signature = await crypto.subtle.sign(algorithmFor(alg).verifyParameters, key, utf8(input))
  return `${input}.${encodeBytes(new Uint8Array(signature))}`
}

export async function signWithGenerated(header: string, payload: string, key: GeneratedKey): Promise<SignedToken> {
  return { raw: await sign(header, payload, key.alg, key.privateKey), key: { kind: 'jwk', jwk: key.jwk } }
}

export async function signWithSecret(header: string, payload: string, alg: unknown, secret: VerificationKey): Promise<SignedToken> {
  if (secret.kind !== 'secret' || secret.secret.length === 0) throw new Error('Enter the secret')
  if (!isSymmetric(alg)) throw new Error(`Set alg to HS256, HS384 or HS512 to sign with a secret, not ${JSON.stringify(alg)}`)
  const key = await crypto.subtle.importKey('raw', secret.secret, algorithmFor(alg).importParameters, false, ['sign'])
  return { raw: await sign(header, payload, alg, key), key: secret }
}

/** Signs with a pasted private key, as a JWK or as PKCS#8 PEM. */
export async function signWithPrivateKey(header: string, payload: string, alg: unknown, text: string): Promise<SignedToken> {
  if (isSymmetric(alg)) throw new Error(`${String(alg)} needs a shared secret, not a private key`)
  const { importParameters, kty } = algorithmFor(alg)
  const [pem] = readPem(text)
  if (pem) {
    if (pem.label !== 'PRIVATE KEY') throw new Error(`Provide a PKCS#8 key ("BEGIN PRIVATE KEY"), not "${pem.label}"`)
    const key = await crypto.subtle.importKey('pkcs8', pem.der, importParameters, true, ['sign'])
    return { raw: await sign(header, payload, alg, key), key: { kind: 'jwk', jwk: publicJwk({ ...await crypto.subtle.exportKey('jwk', key) }) } }
  }
  let jwk: JsonObject
  try {
    jwk = JSON.parse(text) as JsonObject
  } catch {
    throw new Error('Provide a JWK or PKCS#8 PEM')
  }
  if (jwk.kty !== kty) throw new Error(`${String(alg)} needs kty ${kty}, not ${JSON.stringify(jwk.kty)}`)
  if (typeof jwk.d !== 'string' && typeof jwk.priv !== 'string') throw new Error('Public key detected. Provide the private key.')
  const { key_ops: _keyOps, use: _use, ext: _ext, alg: _alg, ...members } = jwk
  const key = await crypto.subtle.importKey('jwk', (kty === 'AKP' ? { ...members, alg } : members) as JsonWebKey, importParameters, false, ['sign'])
  return { raw: await sign(header, payload, alg, key), key: { kind: 'jwk', jwk: publicJwk(members) } }
}

export type Signer = 'generated' | 'secret' | 'private' | 'keep'

export interface SigningPlan {
  signer: Signer
  /** The alg the signed token will name. */
  alg: unknown
  /** The alg of the token before it was edited. */
  originalAlg: unknown
  secret: string
  privateKey: string
  profile: ProfileId
  issuerKeys: JsonObject[]
}

export interface SigningProblem extends Finding {
  /** An alg that fits the key. */
  suggestedAlg?: string
}

/** The alg that a pasted private JWK signs with, as far as its members say. */
function algorithmOfKey(text: string): { alg?: string; kty?: string } {
  let jwk: Partial<JsonObject>
  try {
    jwk = JSON.parse(text) as JsonObject
  } catch {
    return {}
  }
  if (typeof jwk?.kty !== 'string') return {}
  if (typeof jwk.alg === 'string') return { alg: jwk.alg, kty: jwk.kty }
  const match = [...SIGNATURE_ALGORITHMS].find(([, { kty, curve }]) => kty === jwk.kty && (curve === undefined || curve === jwk.crv))
  return { alg: match?.[0], kty: jwk.kty }
}

/** Whether alg suits the key, the kind of token and its issuer, before anything is signed. */
export function checkSigning({ signer, alg, originalAlg, secret, privateKey, profile, issuerKeys }: SigningPlan): SigningProblem[] {
  const target = { part: 'header', name: 'alg' } as const
  const name = typeof alg === 'string' ? alg : 'alg'
  const problems: SigningProblem[] = []
  if (typeof alg !== 'string') {
    problems.push({ status: 'fail', title: 'alg is missing', target, suggestedAlg: typeof originalAlg === 'string' ? originalAlg : undefined })
  } else if (signer === 'keep') {
    if (alg !== originalAlg) {
      problems.push({ status: 'warning', title: `Signature was made with ${String(originalAlg)}, header says ${alg}`, detail: 'Your app should reject this token', quote: 'algMatchesOperation', target })
    }
  } else if (alg !== 'none' && !SIGNATURE_ALGORITHMS.has(alg)) {
    problems.push({ status: 'fail', title: `Can't sign with ${alg}`, target })
  } else if (signer === 'secret') {
    if (!isSymmetric(alg)) {
      problems.push({ status: 'fail', title: `${name} can't sign with a shared secret`, detail: 'Set alg to HS256, HS384 or HS512, or sign with a private key', quote: 'algMatchesOperation', target, suggestedAlg: 'HS256' })
    } else if (secret !== '') {
      const key = readSecret(secret, 'text')
      const bits = key.kind === 'secret' ? key.secret.length * 8 : 0
      const needed = Number(alg.slice(2))
      if (bits < needed) {
        problems.push({ status: 'warning', title: `Secret is ${bits} bits, ${alg} needs ${needed}`, detail: 'Use a longer secret', quote: 'hmacKeySize', target })
      }
    }
  } else if (signer === 'private') {
    const key = algorithmOfKey(privateKey)
    const algorithm = SIGNATURE_ALGORITHMS.get(alg)
    const wrongKey = key.kty !== undefined && (key.kty !== algorithm?.kty || (algorithm.curve !== undefined && SIGNATURE_ALGORITHMS.get(key.alg ?? '')?.curve !== algorithm.curve))
    if (isSymmetric(alg) || alg === 'none' || wrongKey) {
      problems.push({
        status: 'fail',
        title: wrongKey && key.alg ? `${name} can't sign with this ${key.alg} key` : `${name} can't sign with a private key`,
        detail: 'Set alg to match the key',
        quote: 'algMatchesOperation',
        target,
        suggestedAlg: key.alg ?? (typeof originalAlg === 'string' && !isSymmetric(originalAlg) && originalAlg !== 'none' ? originalAlg : 'RS256'),
      })
    }
  }
  return sortFindings([...problems, ...checkAlgorithmForProfile(alg, profile), ...checkAlgorithmForIssuer(alg, issuerKeys)])
}
