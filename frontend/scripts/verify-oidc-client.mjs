#!/usr/bin/env node
// Verifies what the Looking Glass client validates as an OpenID Connect
// Relying Party.
//
// Provider configuration (src/lookingglass/flows/provider-configuration.ts),
// against OpenID Connect Discovery 1.0 Sections 4.1 and 4.3: the URL the
// configuration is retrieved from, and that a configuration naming any other
// issuer is rejected.
//
// ID Tokens (src/lookingglass/flows/id-token.ts), against OpenID Connect Core
// 1.0 Sections 3.1.3.7, 3.2.2.11, 3.3.2.12 and 3.3.3.7: which ID Tokens it
// accepts, which it rejects, and which check each rejection fails.
//
// Like verify-dpop.mjs, this imports the shipped module through Node's native
// TypeScript type-stripping. The provider's keys are generated here, and the
// tokens are signed with node:crypto, not with the Web Crypto call the module
// verifies with, so the two sides of each signature are independent.
//
// Usage: npm run verify-oidc-client

import { createHash, createHmac, createSign, generateKeyPairSync, randomBytes } from 'node:crypto'
import {
  IDTokenRejected,
  decodeIDToken,
  idTokenReferences,
  signingKeyFor,
  validateIDToken,
} from '../src/lookingglass/flows/id-token.ts'
import {
  ProviderConfigurationRejected,
  configuredIssuer,
  providerConfigurationUrl,
  validateProviderConfiguration,
} from '../src/lookingglass/flows/provider-configuration.ts'

const failures = []
let checksRun = 0

function check(name, condition, detail) {
  checksRun += 1
  if (condition) {
    console.log(`[PASS] ${name}`)
  } else {
    failures.push(name)
    console.log(`[FAIL] ${name}`)
    if (detail !== undefined) {
      console.log(`       ${detail}`)
    }
  }
}

const b64u = (input) => Buffer.from(input).toString('base64url')

function keyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  return { privateKey, jwk: publicKey.export({ format: 'jwk' }) }
}

const provider = keyPair()
const stranger = keyPair()
const keys = [
  { ...provider.jwk, kid: 'k1', use: 'sig', alg: 'RS256' },
  { ...keyPair().jwk, kid: 'k0', use: 'sig', alg: 'RS256' },
]

function sign(header, payload, privateKey = provider.privateKey) {
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`
  const signature = createSign('RSA-SHA256').update(input).sign(privateKey).toString('base64url')
  return `${input}.${signature}`
}

// The at_hash and c_hash value: the left-most half of the SHA-256 hash of the
// ASCII token or code, base64url encoded (Sections 3.1.3.6 and 3.3.2.11).
const leftHalf = (value) => createHash('sha256').update(value).digest().subarray(0, 16).toString('base64url')

// An Access Token or Authorization Code value for one run. Like the provider's
// keys, these are generated here and no credential is written in this file.
const opaqueValue = () => randomBytes(24).toString('base64url')

const now = 1_800_000_000
const accessToken = opaqueValue()
const code = opaqueValue()
const header = { alg: 'RS256', typ: 'JWT', kid: 'k1' }
const claims = {
  iss: 'https://op.example',
  sub: 'alice-ünïcode',
  aud: 'client-1',
  exp: now + 300,
  iat: now,
  nonce: 'n-1',
}
const tokenEndpoint = {
  flow: 'authorization_code',
  from: 'token_endpoint',
  issuer: 'https://op.example',
  clientId: 'client-1',
  nonce: 'n-1',
  now,
}
const implicit = { ...tokenEndpoint, flow: 'implicit', from: 'authorization_endpoint' }
const hybrid = { ...tokenEndpoint, flow: 'hybrid', from: 'authorization_endpoint' }

async function accepts(name, idToken, context, withKeys = keys) {
  try {
    const result = await validateIDToken(idToken, withKeys, context)
    check(`accepts: ${name}`, result.checks.every((item) => item.passed), JSON.stringify(result.checks))
    return result
  } catch (error) {
    check(`accepts: ${name}`, false, String(error))
    return null
  }
}

// expected lists the subjects of the checks that fail, in the order the module
// reports them. An ID Token that cannot be decoded fails before any check.
async function rejects(name, idToken, context, expected, withKeys = keys) {
  try {
    await validateIDToken(idToken, withKeys, context)
    check(`rejects: ${name}`, false, 'the ID Token was accepted')
  } catch (error) {
    const failed = error instanceof IDTokenRejected
      ? error.checks.filter((item) => !item.passed).map((item) => item.subject).join(',')
      : null
    check(`rejects: ${name}`, failed === expected.join(','), `failed checks: ${failed === null ? error : `[${failed}]`}`)
  }
}

async function verifyAcceptedTokens() {
  const good = sign(header, claims)
  const result = await accepts('from the Token Endpoint, Authorization Code Flow', good, tokenEndpoint)
  check('Claims are decoded as UTF-8', result?.payload.sub === 'alice-ünïcode', String(result?.payload.sub))
  check('the signing key is chosen by kid', signingKeyFor(decodeIDToken(good, 'OIDC Core 1.0 Section 3.1.3.7').header, keys)?.kid === 'k1')

  await accepts('aud as an array naming only the client', sign(header, { ...claims, aud: ['client-1'] }), tokenEndpoint)
  await accepts('azp naming the client', sign(header, { ...claims, azp: 'client-1' }), tokenEndpoint)
  await accepts('no nonce when none was sent', sign(header, { ...claims, nonce: undefined }), { ...tokenEndpoint, nonce: undefined })
  await accepts('from the Token Endpoint with a matching at_hash', sign(header, { ...claims, at_hash: leftHalf(accessToken) }), { ...tokenEndpoint, accessToken })
  await accepts('from the Token Endpoint without at_hash', good, { ...tokenEndpoint, accessToken })
  await accepts('Implicit Flow, id_token token', sign(header, { ...claims, at_hash: leftHalf(accessToken) }), { ...implicit, accessToken })
  await accepts('Implicit Flow, id_token', good, implicit)
  await accepts('Hybrid Flow, code id_token token', sign(header, { ...claims, at_hash: leftHalf(accessToken), c_hash: leftHalf(code) }), { ...hybrid, accessToken, code })
  await accepts('no kid when the JWK Set holds one key', sign({ alg: 'RS256' }, claims), tokenEndpoint, [keys[0]])
}

async function verifyRejectedTokens() {
  const good = sign(header, claims)
  const [encodedHeader, encodedPayload, signature] = good.split('.')

  await rejects('signed by a key the provider did not publish', sign(header, claims, stranger.privateKey), tokenEndpoint, ['signature'])
  await rejects('Claims altered after signing', `${encodedHeader}.${b64u(JSON.stringify({ ...claims, sub: 'mallory' }))}.${signature}`, tokenEndpoint, ['signature'])
  await rejects('kid names no published key', sign({ ...header, kid: 'k9' }, claims), tokenEndpoint, ['signature'])
  await rejects('no kid when the JWK Set holds two keys', sign({ alg: 'RS256' }, claims), tokenEndpoint, ['signature'])
  await rejects('alg none', `${b64u(JSON.stringify({ alg: 'none' }))}.${encodedPayload}.`, tokenEndpoint, ['alg', 'signature'])
  const macInput = `${b64u(JSON.stringify({ alg: 'HS256', kid: 'k1' }))}.${encodedPayload}`
  const mac = createHmac('sha256', provider.jwk.n).update(macInput).digest('base64url')
  await rejects('HS256 keyed with the published modulus', `${macInput}.${mac}`, tokenEndpoint, ['alg', 'signature'])

  await rejects('iss is not the Issuer', sign(header, { ...claims, iss: 'https://op.example/' }), tokenEndpoint, ['iss'])
  await rejects('aud names another client', sign(header, { ...claims, aud: 'client-2' }), tokenEndpoint, ['aud'])
  await rejects('aud lists an audience the client does not trust', sign(header, { ...claims, aud: ['client-1', 'client-2'] }), tokenEndpoint, ['aud'])
  await rejects('aud absent', sign(header, { ...claims, aud: undefined }), tokenEndpoint, ['aud'])
  await rejects('azp names another client', sign(header, { ...claims, azp: 'client-2' }), tokenEndpoint, ['azp'])
  await rejects('exp is the current time', sign(header, { ...claims, exp: now }), tokenEndpoint, ['exp'])
  await rejects('exp absent', sign(header, { ...claims, exp: undefined }), tokenEndpoint, ['exp'])
  await rejects('nonce differs from the one sent', sign(header, { ...claims, nonce: 'n-2' }), tokenEndpoint, ['nonce'])
  await rejects('nonce absent when one was sent', sign(header, { ...claims, nonce: undefined }), tokenEndpoint, ['nonce'])

  await rejects('at_hash does not match the Access Token', sign(header, { ...claims, at_hash: leftHalf(opaqueValue()) }), { ...tokenEndpoint, accessToken }, ['at_hash'])
  await rejects('Implicit Flow: no at_hash beside an Access Token', good, { ...implicit, accessToken }, ['at_hash'])
  await rejects('Hybrid Flow: no c_hash beside a code', good, { ...hybrid, code }, ['c_hash'])
  await rejects('Hybrid Flow: c_hash does not match the code', sign(header, { ...claims, c_hash: leftHalf(opaqueValue()) }), { ...hybrid, code }, ['c_hash'])

  await rejects('not a JWS', 'not-a-token', tokenEndpoint, [])
  await rejects('five parts (a JWE)', 'a.b.c.d.e', tokenEndpoint, [])
}

function verifySectionReferences() {
  const sections = (context) => {
    const references = idTokenReferences(context)
    return `${references.idToken} | ${references.atHash}`
  }
  check('Token Endpoint, Authorization Code Flow cites Sections 3.1.3.7 and 3.1.3.8', /3\.1\.3\.7 \|.*3\.1\.3\.8/.test(sections(tokenEndpoint)), sections(tokenEndpoint))
  check('Implicit Flow cites Sections 3.2.2.11 and 3.2.2.9', /3\.2\.2\.11 \|.*3\.2\.2\.9/.test(sections(implicit)), sections(implicit))
  check('Hybrid Flow, Authorization Endpoint cites Sections 3.3.2.12 and 3.3.2.9', /3\.3\.2\.12 \|.*3\.3\.2\.9/.test(sections(hybrid)), sections(hybrid))
  const hybridToken = { ...tokenEndpoint, flow: 'hybrid' }
  check('Hybrid Flow, Token Endpoint cites Sections 3.3.3.7 and 3.3.3.9', /3\.3\.3\.7 \|.*3\.3\.3\.9/.test(sections(hybridToken)), sections(hybridToken))
}

// reference is the section the rejection cites, or null when fn must not throw.
function rejectedWith(fn) {
  try {
    fn()
    return null
  } catch (error) {
    return error instanceof ProviderConfigurationRejected ? error.reference : String(error)
  }
}

function verifyProviderConfiguration() {
  const wellKnown = '/.well-known/openid-configuration'
  check('configuration URL: Issuer with no path component', providerConfigurationUrl('https://op.example') === `https://op.example${wellKnown}`)
  check('configuration URL: Issuer with a path component', providerConfigurationUrl('https://op.example/issuer1') === `https://op.example/issuer1${wellKnown}`)
  check('configuration URL: a terminating / is removed', providerConfigurationUrl('https://op.example/issuer1/') === `https://op.example/issuer1${wellKnown}`)
  check('configuration URL: a port is kept', providerConfigurationUrl('http://localhost:8080') === `http://localhost:8080${wellKnown}`)

  for (const issuer of ['https://op.example', 'https://op.example/issuer1', 'http://localhost:8080']) {
    check(`Issuer accepted: ${issuer}`, rejectedWith(() => configuredIssuer(issuer)) === null && configuredIssuer(issuer) === issuer)
  }
  for (const [name, issuer] of [
    ['undefined', undefined],
    ['an empty string', ''],
    ['a path with no scheme or host', '/oidc'],
    ['a query component', 'https://op.example?tenant=1'],
    ['a fragment component', 'https://op.example#fragment'],
    ['a scheme that is not http or https', 'ftp://op.example'],
  ]) {
    const reference = rejectedWith(() => configuredIssuer(issuer))
    check(`Issuer refused: ${name}`, reference === 'OIDC Core 1.0 Section 1.2', `rejectedWith: ${reference}`)
  }

  const issuer = 'https://op.example'
  const configuration = { issuer, jwks_uri: 'https://op.example/jwks', token_endpoint: 'https://op.example/token' }
  const validated = validateProviderConfiguration(issuer, configuration)
  check('configuration accepted: issuer identical to the Issuer used for retrieval', validated.issuer === issuer && validated.jwks_uri === configuration.jwks_uri)

  for (const [name, returned] of [
    ['another host', 'https://attacker.example'],
    ['a terminating / the Issuer does not have', 'https://op.example/'],
    ['a different case', 'https://OP.example'],
    ['the default port written out', 'https://op.example:443'],
    ['a path the Issuer does not have', 'https://op.example/oidc'],
    ['http where the Issuer is https', 'http://op.example'],
    ['absent', undefined],
    ['not a string', ['https://op.example']],
  ]) {
    const reference = rejectedWith(() => validateProviderConfiguration(issuer, { ...configuration, issuer: returned }))
    check(`configuration rejected: issuer is ${name}`, reference === 'OIDC Discovery 1.0 Section 4.3', `rejectedWith: ${reference}`)
  }
  for (const [name, response] of [['a JSON array', [configuration]], ['a string', 'not-json'], ['null', null]]) {
    const reference = rejectedWith(() => validateProviderConfiguration(issuer, response))
    check(`configuration rejected: the response is ${name}`, reference === 'OIDC Discovery 1.0 Section 4.2', `rejectedWith: ${reference}`)
  }
}

async function main() {
  verifyProviderConfiguration()
  await verifyAcceptedTokens()
  await verifyRejectedTokens()
  verifySectionReferences()

  console.log(`\n${checksRun} checks run, ${failures.length} failure(s).`)
  if (failures.length > 0) {
    console.log(`Failed: ${failures.join(', ')}`)
    process.exit(1)
  }
}

main().catch((err) => {
  console.error(err)
  process.exit(2)
})
