#!/usr/bin/env node
// Verifies the Token Inspector's engine (src/lookingglass/token/), which
// renders verdicts about signatures, claims and disclosures that a reader acts
// on. It imports the shipped implementation, and checks it against tokens that
// node:crypto signs and encrypts here with keys made for the run, and against
// the tokens printed in the specifications.
//
// Usage: npm run verify-token-inspector
//        npm run verify-token-inspector -- --quotes   also fetch each cited
//            specification, and check that every quoted sentence is published
//            there, in the section it is cited from

import assert from 'node:assert/strict'
import * as nodeCrypto from 'node:crypto'
import { createServer } from 'node:http'
import { registerHooks } from 'node:module'
import { rootCertificates } from 'node:tls'
import { deflateRawSync } from 'node:zlib'

// The sources import each other without a file extension, as the bundler allows.
registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context)
    } catch (error) {
      if (!specifier.startsWith('.')) throw error
      return nextResolve(`${specifier}.ts`, context)
    }
  },
})

const source = (name) => import(`../src/lookingglass/token/${name}.ts`)
const {
  exchangeInBrowser, issuerFrom, metadataProblem, namesApi, prepareRequest, readAuthorizationResponse, readTokenResponse, redirectsToApp, tokenCommand,
} = await source('acquire')
const { analyzeToken } = await source('analyze')
const { authorizationServersOf, capturedKeys, capturedTokens, readPublishedServers } = await source('captured')
const { decodeToken, readInput } = await source('decode')
const { concatKdf, decryptToken, readDecryptionKey } = await source('decrypt')
const { encodeBytes, encodedRange } = await source('encoding')
const { findInexactNumbers, indentJson, parseJson, setMembers } = await source('json')
const { fetchServerMetadata, metadataLocations, issuerUrl, secureUrl } = await source('issuer-keys')
const { readCertificate } = await source('certificate')
const { readPublicKeys, readSecret } = await source('keys')
const { checkJwe, checkJws, checkSdJwt, identifyProfile } = await source('profiles')
const { QUOTES, SPECIFICATIONS } = await source('quotes')
const { checkConfirmation, compareTokens, relateToken } = await source('relations')
const { processSdJwt } = await source('sd-jwt')
const { GENERATED_ALGORITHMS, checkSigning, generateKey, keepSignature, signWithGenerated, signWithPrivateKey, signWithSecret } = await source('sign')
const { findPublishedSecret, verifyToken } = await source('verify')

/** Tokens printed in the specifications, copied with their line breaks removed, and the public key published for each. */
const PUBLISHED_TOKENS = [
  {
    source: 'RFC 9449 Figure 13',
    text:
      'GET /protectedresource HTTP/1.1\n'
      + 'Host: resource.example.org\n'
      + 'Authorization: DPoP Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU\n'
      + 'DPoP: '
      + 'eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZ'
      + 'OXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIs'
      + 'ImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJ'
      + 'jZS5leGFtcGxlLm9yZy9wcm90ZWN0ZWRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNFc05'
      + 'yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1plemAgR6pxHF8y6-yqyVnmc'
      + 'w6Fy1dqd-jfxSYoMxhAJpLjA',
  },
  {
    source: 'RFC 9901 Section 5.2',
    text:
      'eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.eyJfc2QiOiBbIkNyUWU3UzVrcUJBSHQtbk1ZWGdjNmJk'
      + 'dDJTSDVhVFkxc1VfTS1QZ2tqUEkiLCAiSnpZakg0c3ZsaUgwUjNQeUVNZmVadTZKdDY5dTVxZWhabzdGN0VQWWxTRSIsICJQb3JG'
      + 'YnBLdVZ1Nnh5bUphZ3ZrRnNGWEFiUm9jMkpHbEFVQTJCQTRvN2NJIiwgIlRHZjRvTGJnd2Q1SlFhSHlLVlFaVTlVZEdFMHc1cnRE'
      + 'c3JaemZVYW9tTG8iLCAiWFFfM2tQS3QxWHlYN0tBTmtxVlI2eVoyVmE1TnJQSXZQWWJ5TXZSS0JNTSIsICJYekZyendzY002R242'
      + 'Q0pEYzZ2Vks4QmtNbmZHOHZPU0tmcFBJWmRBZmRFIiwgImdiT3NJNEVkcTJ4Mkt3LXc1d1BFemFrb2I5aFYxY1JEMEFUTjNvUUw5'
      + 'Sk0iLCAianN1OXlWdWx3UVFsaEZsTV8zSmx6TWFTRnpnbGhRRzBEcGZheVF3TFVLNCJdLCAiaXNzIjogImh0dHBzOi8vaXNzdWVy'
      + 'LmV4YW1wbGUuY29tIiwgImlhdCI6IDE2ODMwMDAwMDAsICJleHAiOiAxODgzMDAwMDAwLCAic3ViIjogInVzZXJfNDIiLCAibmF0'
      + 'aW9uYWxpdGllcyI6IFt7Ii4uLiI6ICJwRm5kamtaX1ZDem15VGE2VWpsWm8zZGgta284YUlLUWM5RGxHemhhVllvIn0sIHsiLi4u'
      + 'IjogIjdDZjZKa1B1ZHJ5M2xjYndIZ2VaOGtoQXYxVTFPU2xlclAwVmtCSnJXWjAifV0sICJfc2RfYWxnIjogInNoYS0yNTYiLCAi'
      + 'Y25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJjcnYiOiAiUC0yNTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9I'
      + 'SVAxSUxpbERsczd2Q2VHZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVjQ0U2dDRqVDlGMkhaUSJ9fX0.'
      + 'MczwjBFGtzf-6WMT-hIvYbkb11NrV1WMO-jTijpMPNbswNzZ87wY2uHz-CXo6R04b7jYrpj9mNRAvVssXou1iw~WyJlbHVWNU9nM'
      + '2dTTklJOEVZbnN4QV9BIiwgImZhbWlseV9uYW1lIiwgIkRvZSJd~WyJBSngtMDk1VlBycFR0TjRRTU9xUk9BIiwgImFkZHJlc3Mi'
      + 'LCB7InN0cmVldF9hZGRyZXNzIjogIjEyMyBNYWluIFN0IiwgImxvY2FsaXR5IjogIkFueXRvd24iLCAicmVnaW9uIjogIkFueXN0'
      + 'YXRlIiwgImNvdW50cnkiOiAiVVMifV0~WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgImdpdmVuX25hbWUiLCAiSm9obiJd~WyJ'
      + 'sa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIlVTIl0~eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6IC'
      + 'IxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF'
      + '9oYXNoIjogIjBfQWYtMkItRWhMV1g1eWRoX3cyeHp3bU82aU02NkJfMlFDRWFuSTRmVVkifQ.T3SIus2OidNl41nmVkTZVCKKhOA'
      + 'X97aOldMyHFiYjHm261eLiJ1YiuONFiMN8QlCmYzDlBLAdPvrXh52KaLgUQ',
    // RFC 9901 Appendix A.5
    keys: '{"kty":"EC","crv":"P-256","x":"b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ","y":"Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"}',
  },
  {
    source: 'RFC 7515 Appendix A.2',
    text:
      'eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19'
      + 'yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt'
      + '_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb'
      + '1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI'
      + '8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw',
    keys:
      '{"kty":"RSA","e":"AQAB","n":"'
      + 'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yR'
      + 'T-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXB'
      + 'dQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9ia'
      + 'GNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ'
      + '"}',
  },
]

const NOW = 1_800_000_000
const b64u = (value) => Buffer.from(value).toString('base64url')
const json = (value) => b64u(JSON.stringify(value))
const input = (header, payload) => `${json(header)}.${json(payload)}`
const unsigned = (header, payload) => `${input(header, payload)}.AAAA`
const sha256 = (text) => nodeCrypto.createHash('sha256').update(text).digest('base64url')
const jwkKey = (key) => ({ kind: 'jwk', jwk: key.export({ format: 'jwk' }) })

/** Signs with node:crypto, so the implementation is not checked against itself. */
function sign(header, payload, key) {
  const text = Buffer.from(input(header, payload))
  const digest = `sha${header.alg.slice(2)}`
  const kind = header.alg.slice(0, 2)
  let signature
  if (kind === 'HS') signature = nodeCrypto.createHmac(digest, key).update(text).digest()
  else if (kind === 'RS') signature = nodeCrypto.sign(digest, text, key)
  else if (kind === 'PS') signature = nodeCrypto.sign(digest, text, { key, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: nodeCrypto.constants.RSA_PSS_SALTLEN_DIGEST })
  else if (kind === 'ES') signature = nodeCrypto.sign(digest, text, { key, dsaEncoding: 'ieee-p1363' })
  else signature = nodeCrypto.sign(null, text, key)
  return `${text}.${b64u(signature)}`
}

const rsa = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
const weakRsa = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 1024 })
const ec = Object.fromEntries(['P-256', 'P-384', 'P-521'].map((namedCurve) => [namedCurve, nodeCrypto.generateKeyPairSync('ec', { namedCurve })]))
const ed = nodeCrypto.generateKeyPairSync('ed25519')
const secret = nodeCrypto.randomBytes(64)
const claims = { iss: 'https://issuer.example', sub: 'alice', aud: 'client', exp: NOW + 600, iat: NOW }

const check = (raw, { name, verification, expectations = {} } = {}) => {
  const token = decodeToken(raw)
  return checkJws(token, identifyProfile(token, name), { now: NOW, expectations, verification })
}
const titles = (findings, status) => findings.filter((finding) => finding.status === status).map(({ title }) => title)
const has = (findings, status, pattern) => assert.ok(
  titles(findings, status).some((title) => pattern.test(title)),
  `expected a ${status} matching ${pattern}, got ${JSON.stringify(findings.map(({ status: s, title }) => `${s}: ${title}`), null, 1)}`,
)
const lacks = (findings, status, pattern) => assert.ok(!titles(findings, status).some((title) => pattern.test(title)), `unexpected ${status} matching ${pattern}`)

const tests = {
  async 'reads a run of a flow, and says where each key came from'() {
    const at = sign({ alg: 'ES256', typ: 'at+jwt' }, claims, ec['P-256'].privateKey)
    const idToken = sign({ alg: 'HS256' }, { ...claims, nonce: 'n' }, 'secret')
    const refresh = sign({ alg: 'RS256' }, { ...claims, scope: 'openid', client_id: 'client' }, rsa.privateKey)
    const proof = sign({ alg: 'ES256', typ: 'dpop+jwt', jwk: jwkKey(ec['P-256'].publicKey).jwk }, { htm: 'POST' }, ec['P-256'].privateKey)
    const state = {
      client: { baseUrl: '/oidc', clientId: 'client', scopes: ['openid'] },
      tokens: { accessToken: at, idToken, refreshToken: refresh, tokenType: 'DPoP' },
      decodedTokens: [{ raw: proof, type: 'dpop_proof' }, { raw: at, type: 'access_token' }],
      securityParams: { nonce: 'n' },
      vcArtifacts: [],
      exchanges: [{
        request: { method: 'POST', url: '/oauth2/token', headers: { DPoP: proof }, body: 'grant_type=authorization_code&client_id=client' },
        response: { body: { keys: [jwkKey(ec['P-256'].publicKey).jwk] } },
      }],
    }
    const base = 'https://server.example'
    const servers = {
      '/oauth2': {
        issuer: `${base}/oauth2`,
        tokenEndpoint: `${base}/oauth2/token`,
        resources: [{ identifier: `${base}/api`, scopes: ['profile', 'email'] }, { identifier: 'https://scim.example/v2', scopes: ['scim.read'] }],
      },
      '/oidc': { issuer: base, tokenEndpoint: `${base}/oidc/token`, resources: [{ identifier: `${base}/oidc/userinfo`, scopes: ['openid'] }] },
    }
    const captured = capturedTokens(state, base, servers)
    assert.deepEqual(captured.map(({ label }) => label), ['DPoP proof', 'access token', 'ID Token', 'refresh token'])
    assert.deepEqual(captured[0].expectations, { htm: 'POST', htu: 'https://server.example/oauth2/token' })
    assert.deepEqual(captured[2].expectations, { issuer: 'https://server.example', audience: 'client', nonce: 'n' })
    assert.equal(captured[1].tokenType, 'DPoP')
    assert.equal(captured[3].expectations, undefined)

    // Never from the token: at names another issuer and audience than these.
    const expected = (client, exchange, published = servers) => capturedTokens({
      ...state, client: { clientId: 'client', scopes: [], ...client }, tokens: { accessToken: at },
      decodedTokens: [], exchanges: exchange ? [exchange] : [],
    }, base, published)[0].expectations
    const answered = (url, scope, body = {}) => ({ request: { method: 'POST', url, headers: {}, body }, response: { body: { access_token: at, scope } } })
    const api = { issuer: `${base}/oauth2`, audience: `${base}/api` }
    assert.deepEqual(expected({ baseUrl: '/oauth2' }, answered('/oauth2/token', 'profile email')), api)
    assert.deepEqual(expected({ baseUrl: '/oidc' }, answered('/oidc/token', 'openid')), { issuer: base, audience: `${base}/oidc/userinfo` })
    assert.deepEqual(expected({ baseUrl: '/scim' }, answered('/oauth2/token', undefined, { scope: 'scim.read' })), { ...api, audience: 'https://scim.example/v2' })
    assert.deepEqual(expected({ baseUrl: '/oauth2', scopes: ['profile'] }), api)
    // No one published resource covers the scope, or no metadata: not filled in.
    for (const scope of ['ssf.read', 'profile scim.read', '']) {
      assert.deepEqual(expected({ baseUrl: '/oauth2' }, answered('/oauth2/token', scope)), { ...api, audience: undefined }, scope)
    }
    assert.equal(expected({ baseUrl: '/oauth2' }, answered('/oauth2/token', 'profile'), {}), undefined)
    assert.deepEqual(expected({ baseUrl: '/spiffe' }, {
      request: { method: 'GET', url: '/spiffe/svid/jwt?audience=https%3A%2F%2Fapi.example', headers: {} }, response: { body: { token: at } },
    }), { audience: 'https://api.example' })
    const asserted = {
      ...state, tokens: { clientAssertion: proof }, decodedTokens: [],
      exchanges: [{ request: { method: 'POST', url: '/oauth2/token', headers: {}, body: { client_id: 'registered', client_assertion: proof } } }],
    }
    assert.deepEqual(capturedTokens(asserted, base, servers)[0].expectations, { issuer: 'registered', audience: `${base}/oauth2/token` })
    assert.equal(capturedTokens(asserted, base)[0].expectations.audience, undefined)

    const run = capturedKeys(state)
    const all = captured.map(({ raw, label, name }) => ({ id: raw, label, token: decodeToken(raw), profile: identifyProfile(decodeToken(raw), name) }))
    const [ofProof, ofAccess, ofId, ofRefresh] = await Promise.all(all.map((subject) => analyzeToken(subject, all, { run })))
    assert.equal(ofProof.signature.status, 'verified')
    assert.equal(ofProof.signature.source.forgeable, undefined)
    assert.equal(ofAccess.signature.source.origin, 'this flow')
    assert.equal(ofId.signature.status, 'verified')
    assert.equal(ofId.signature.source.forgeable, true)
    // The run's keys do not include the one that signed this, which is not the same as a bad signature.
    assert.equal(ofRefresh.signature.status, 'no-key')
    assert.equal(all[3].profile.id, 'refresh-token')

    const embedded = sign({ alg: 'ES256', jwk: jwkKey(ec['P-256'].publicKey).jwk }, claims, ec['P-256'].privateKey)
    const subject = { id: embedded, label: 'x', token: decodeToken(embedded), profile: identifyProfile(decodeToken(embedded)) }
    assert.equal((await analyzeToken(subject, [subject], {})).signature.source.forgeable, true)
  },

  async 'takes the issuer and audience only from metadata the servers publish'() {
    const base = 'https://server.example'
    const resource = 'https://scim.example/tenant/scim/v2'
    const metadataOf = `https://scim.example/.well-known/oauth-protected-resource/tenant/scim/v2`
    const published = {
      [`${base}/.well-known/openid-configuration`]: { issuer: base, token_endpoint: `${base}/oidc/token` },
      '/oauth2/.well-known/oauth-authorization-server': { issuer: `${base}/oauth2`, token_endpoint: `${base}/oauth2/token`, protected_resources: [resource] },
      [metadataOf]: { resource, authorization_servers: [`${base}/oauth2`], scopes_supported: ['scim.read'] },
    }
    const read = async (documents) => {
      const { fetch: original } = globalThis
      globalThis.fetch = async (url) => (documents[url] ? Response.json(documents[url]) : new Response('', { status: 404 }))
      try {
        return (await readPublishedServers(['/oauth2'], base))['/oauth2']
      } finally {
        globalThis.fetch = original
      }
    }
    const server = { issuer: `${base}/oauth2`, tokenEndpoint: `${base}/oauth2/token` }
    assert.deepEqual(await read(published), { ...server, resources: [{ identifier: resource, scopes: ['scim.read'] }] })
    const without = async (change) => assert.deepEqual(await read({ ...published, [metadataOf]: change }), { ...server, resources: [] })
    await without(undefined)
    await without({ ...published[metadataOf], resource: `${resource}/` })
    await without({ ...published[metadataOf], authorization_servers: ['https://other.example'] })
    // Metadata for another token endpoint describes another server.
    assert.equal(await read({ [`${base}/.well-known/openid-configuration`]: published[`${base}/.well-known/openid-configuration`] }), undefined)

    const run = (exchanges, tokens = {}) => authorizationServersOf({ client: { baseUrl: '/oauth2' }, exchanges: exchanges.map((url) => ({ request: { url } })), tokens })
    assert.deepEqual(run(['/oauth2/token', '/scim/v2/Users', '/oauth2/token']), ['/oauth2'])
    assert.deepEqual(run([], { accessToken: 'a' }), ['/oauth2'])
    assert.deepEqual(run(['/oauth2/demo/clients']), [])
  },

  'keeps every member and number in an edited token'() {
    const text = '{"a" : 1,"a":{"b:":[1, {} ,[]]},"id":12345678901234567890,"s":"\\u0041: ","exp":5}'
    const indented = indentJson(parseJson(text), text)
    assert.equal(indented, '{\n  "a": 1,\n  "a": {\n    "b:": [\n      1,\n      {},\n      []\n    ]\n  },\n  "id": 12345678901234567890,\n  "s": "\\u0041: ",\n  "exp": 5\n}')
    assert.equal(indentJson(parseJson(indented), indented), indented)
    assert.equal(findInexactNumbers(parseJson(indented), indented)[0].written, '12345678901234567890')
    assert.equal(setMembers('{"exp":5,"id":12345678901234567890,"exp":6}', { exp: 70, iat: 60 }), '{"exp":70,"id":12345678901234567890,"exp":70,\n  "iat": 60}')
    assert.equal(setMembers('{}', { iat: 60 }), '{\n  "iat": 60\n}')
  },

  async 'verifies every signature algorithm, and rejects a changed payload'() {
    const pairs = [
      ...['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'].map((alg) => [alg, rsa]),
      ['ES256', ec['P-256']], ['ES384', ec['P-384']], ['ES512', ec['P-521']], ['EdDSA', ed], ['Ed25519', ed],
    ].map(([alg, pair]) => [alg, pair.privateKey, jwkKey(pair.publicKey)])
    for (const alg of ['HS256', 'HS384', 'HS512']) pairs.push([alg, secret, { kind: 'secret', secret: new Uint8Array(secret) }])
    for (const [alg, privateKey, key] of pairs) {
      const raw = sign({ alg }, claims, privateKey)
      assert.equal((await verifyToken(decodeToken(raw), [key])).status, 'verified', alg)
      const [header, , signature] = raw.split('.')
      const changed = `${header}.${json({ ...claims, sub: 'mallory' })}.${signature}`
      assert.equal((await verifyToken(decodeToken(changed), [key])).status, 'failed', alg)
    }
  },

  async 'verifies ML-DSA where the runtime has it'() {
    for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
      let pair
      try {
        pair = nodeCrypto.generateKeyPairSync(alg.toLowerCase())
      } catch {
        return `skipped: this Node.js has no ${alg}`
      }
      const raw = sign({ alg }, claims, pair.privateKey)
      assert.equal((await verifyToken(decodeToken(raw), [jwkKey(pair.publicKey)])).status, 'verified', alg)
    }
  },

  async 'chooses keys by kid and type, and never uses a public key as a secret'() {
    const raw = sign({ alg: 'ES256', kid: 'b' }, claims, ec['P-256'].privateKey)
    const right = { kind: 'jwk', jwk: { ...jwkKey(ec['P-256'].publicKey).jwk, kid: 'b' } }
    const wrong = { kind: 'jwk', jwk: { ...jwkKey(rsa.publicKey).jwk, kid: 'a' } }
    assert.equal((await verifyToken(decodeToken(raw), [wrong, right])).key, right)
    const missing = await verifyToken(decodeToken(raw), [wrong])
    assert.equal(missing.status, 'no-key')
    assert.match(missing.detail, /"b".*"a"/)

    const pem = rsa.publicKey.export({ format: 'pem', type: 'spki' })
    const confused = sign({ alg: 'HS256' }, claims, pem)
    assert.equal((await verifyToken(decodeToken(confused), readPublicKeys(pem))).status, 'no-key')
    assert.equal((await verifyToken(decodeToken(confused), [jwkKey(rsa.publicKey)])).status, 'no-key')
    assert.equal((await verifyToken(decodeToken(unsigned({ alg: 'none' }, claims)), [right])).status, 'unsupported')
  },

  async 'explains the signature mistakes it can prove'() {
    const text = input({ alg: 'ES256' }, claims)
    const der = `${text}.${b64u(nodeCrypto.sign('sha256', Buffer.from(text), ec['P-256'].privateKey))}`
    const derResult = await verifyToken(decodeToken(der), [jwkKey(ec['P-256'].publicKey)])
    assert.equal(derResult.status, 'failed')
    assert.match(derResult.detail, /DER.*Verifies once converted to R \|\| S/)

    const encoded = secret.toString('base64')
    const decodedFirst = sign({ alg: 'HS256' }, claims, secret)
    assert.match((await verifyToken(decodeToken(decodedFirst), [readSecret(encoded, 'text')])).detail, /base64-decoded first/)
    const asText = sign({ alg: 'HS256' }, claims, encoded)
    assert.match((await verifyToken(decodeToken(asText), [readSecret(encoded, 'base64url')])).detail, /used as text/)
    assert.equal(await findPublishedSecret(decodeToken(sign({ alg: 'HS256' }, claims, 'secret'))), 'secret')
    assert.equal(await findPublishedSecret(decodeToken(asText)), null)
  },

  async 'reads public keys in each form, and refuses private ones'() {
    const raw = decodeToken(sign({ alg: 'RS256' }, claims, rsa.privateKey))
    const jwk = rsa.publicKey.export({ format: 'jwk' })
    for (const text of [
      rsa.publicKey.export({ format: 'pem', type: 'spki' }),
      rsa.publicKey.export({ format: 'pem', type: 'pkcs1' }),
      JSON.stringify(jwk),
      JSON.stringify({ keys: [jwk] }),
    ]) assert.equal((await verifyToken(raw, readPublicKeys(text))).status, 'verified')
    assert.throws(() => readPublicKeys(rsa.privateKey.export({ format: 'pem', type: 'pkcs8' })), /Private key detected/)
    assert.throws(() => readPublicKeys('hello'), /Provide a JWK/)
    const [fromPrivate] = readPublicKeys(JSON.stringify(rsa.privateKey.export({ format: 'jwk' })))
    assert.deepEqual(fromPrivate.jwk, jwk, 'private members are dropped')
  },

  'reads the same certificate fields as node:crypto'() {
    assert.ok(rootCertificates.length > 50)
    for (const pem of rootCertificates) {
      const expected = new nodeCrypto.X509Certificate(pem)
      const actual = readCertificate(new Uint8Array(expected.raw))
      assert.deepEqual(Buffer.from(actual.publicKey), expected.publicKey.export({ format: 'der', type: 'spki' }))
      assert.equal(actual.notBefore.getTime(), new Date(expected.validFrom).getTime())
      assert.equal(actual.notAfter.getTime(), new Date(expected.validTo).getTime())
    }
  },

  async 'decrypts what node:crypto encrypts'() {
    const nested = sign({ alg: 'ES256' }, claims, ec['P-256'].privateKey)
    const encrypt = (header, cek, encryptedKey, content = Buffer.from(nested)) => {
      const protectedHeader = json(header)
      if (header.enc === 'A256GCM') {
        const iv = nodeCrypto.randomBytes(12)
        const cipher = nodeCrypto.createCipheriv('aes-256-gcm', cek, iv).setAAD(Buffer.from(protectedHeader))
        const ciphertext = Buffer.concat([cipher.update(content), cipher.final()])
        return [protectedHeader, b64u(encryptedKey), b64u(iv), b64u(ciphertext), b64u(cipher.getAuthTag())].join('.')
      }
      const iv = nodeCrypto.randomBytes(16)
      const cipher = nodeCrypto.createCipheriv('aes-128-cbc', cek.subarray(16), iv)
      const ciphertext = Buffer.concat([cipher.update(content), cipher.final()])
      const length = Buffer.alloc(8)
      length.writeUInt32BE(protectedHeader.length * 8, 4)
      const tag = nodeCrypto.createHmac('sha256', cek.subarray(0, 16)).update(protectedHeader).update(iv).update(ciphertext).update(length).digest().subarray(0, 16)
      return [protectedHeader, b64u(encryptedKey), b64u(iv), b64u(ciphertext), b64u(tag)].join('.')
    }
    const wrap = (key, cek) => {
      const cipher = nodeCrypto.createCipheriv(`id-aes${key.length * 8}-wrap`, key, Buffer.alloc(8, 0xa6))
      return Buffer.concat([cipher.update(cek), cipher.final()])
    }
    const opens = async (raw, key, label) => assert.equal((await decryptToken(decodeToken(raw), readDecryptionKey(key))).text, nested, label)
    const cek = nodeCrypto.randomBytes(32)

    for (const enc of ['A256GCM', 'A128CBC-HS256']) {
      await opens(encrypt({ alg: 'dir', enc }, cek, ''), b64u(cek), `dir ${enc}`)
      const kek = nodeCrypto.randomBytes(16)
      await opens(encrypt({ alg: 'A128KW', enc }, cek, wrap(kek, cek)), JSON.stringify({ kty: 'oct', k: b64u(kek) }), `A128KW ${enc}`)
      const wrapped = nodeCrypto.publicEncrypt({ key: rsa.publicKey, oaepHash: 'sha256' }, cek)
      await opens(encrypt({ alg: 'RSA-OAEP-256', enc }, cek, wrapped), rsa.privateKey.export({ format: 'pem', type: 'pkcs8' }), `RSA-OAEP-256 ${enc}`)

      for (const curve of ['prime256v1', 'x25519']) {
        const generate = () => (curve === 'x25519' ? nodeCrypto.generateKeyPairSync('x25519') : nodeCrypto.generateKeyPairSync('ec', { namedCurve: curve }))
        const [recipient, ephemeral] = [generate(), generate()]
        const shared = nodeCrypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient.publicKey })
        const u32 = (value) => { const bytes = Buffer.alloc(4); bytes.writeUInt32BE(value); return bytes }
        const field = (value) => Buffer.concat([u32(value.length), Buffer.from(value)])
        const derive = (algorithm, bits) => nodeCrypto.createHash('sha256')
          .update(Buffer.concat([u32(1), shared, field(algorithm), field('sender'), field('recipient'), u32(bits)])).digest().subarray(0, bits / 8)
        const header = { enc, epk: ephemeral.publicKey.export({ format: 'jwk' }), apu: b64u('sender'), apv: b64u('recipient') }
        const key = JSON.stringify(recipient.privateKey.export({ format: 'jwk' }))
        await opens(encrypt({ alg: 'ECDH-ES', ...header }, derive(enc, 256), ''), key, `ECDH-ES ${curve} ${enc}`)
        await opens(encrypt({ alg: 'ECDH-ES+A256KW', ...header }, cek, wrap(derive('ECDH-ES+A256KW', 256), cek)), key, `ECDH-ES+A256KW ${curve} ${enc}`)
      }
      await opens(encrypt({ alg: 'dir', enc, zip: 'DEF' }, cek, '', deflateRawSync(Buffer.from(nested))), b64u(cek), `zip ${enc}`)
      await assert.rejects(opens(encrypt({ alg: 'dir', enc }, cek, ''), b64u(nodeCrypto.randomBytes(32))), /Decryption failed/)
      const encrypted = encrypt({ alg: 'dir', enc }, cek, '')
      const untagged = encrypted.replace(/[^.]+$/, '')
      await assert.rejects(opens(untagged, b64u(cek)), /Decryption failed/)

      // A tag that differs in its first or its last byte only.
      const [rest, tag] = [encrypted.slice(0, encrypted.lastIndexOf('.')), Buffer.from(encrypted.split('.')[4], 'base64url')]
      for (const at of [0, tag.length - 1]) {
        const changed = Buffer.from(tag)
        changed[at] ^= 1
        await assert.rejects(opens(`${rest}.${b64u(changed)}`, b64u(cek)), /Decryption failed/, `tag byte ${at} ${enc}`)
      }

      // RFC 7516 Section 4.1.13: an extension that isn't supported makes the JWE invalid, even with the right key.
      const critical = encrypt({ alg: 'dir', enc, crit: ['policy'], policy: 'x' }, cek, '')
      await assert.rejects(opens(critical, b64u(cek)), /crit requires support for policy/)
      has(checkJwe(decodeToken(critical)), 'warning', /^crit requires support for policy$/)
      for (const crit of [[], 'policy', ['policy']]) {
        const invalid = encrypt({ alg: 'dir', enc, crit }, cek, '')
        await assert.rejects(opens(invalid, b64u(cek)), /Can't decrypt/)
        has(checkJwe(decodeToken(invalid)), 'fail', /^Invalid crit$/)
      }
    }
    // A key of another length is refused, not returned empty or short.
    const none = new Uint8Array(0)
    for (const bits of [undefined, NaN, 0, -8, 12, 1024]) {
      await assert.rejects(concatKdf(new Uint8Array(32), 'A256GCM', bits, none, none), /Can't derive/, String(bits))
    }
    for (const bits of [128, 192, 256, 384, 512]) {
      assert.equal((await concatKdf(new Uint8Array(32), 'A256GCM', bits, none, none)).length, bits / 8)
    }
    const bomb = encrypt({ alg: 'dir', enc: 'A256GCM', zip: 'DEF' }, cek, '', deflateRawSync(Buffer.alloc(5_000_000)))
    await assert.rejects(decryptToken(decodeToken(bomb), readDecryptionKey(b64u(cek))), /Plaintext is over/)
    has(checkJwe(decodeToken(bomb)), 'warning', /Compressed/)
  },

  async 'reads the tokens printed in the specifications'() {
    const [dpop, sdJwt, rs256] = PUBLISHED_TOKENS
    const { tokens } = readInput(dpop.text)
    assert.deepEqual(tokens.map(({ name }) => name), ['access_token', 'dpop'])
    const related = tokens.map(({ raw, name }, index) => {
      const token = decodeToken(raw)
      return { id: String(index), label: name === 'dpop' ? 'DPoP proof' : 'access token', token, profile: token.format === 'jws' ? identifyProfile(token, name) : undefined }
    })
    assert.equal(related[1].profile.id, 'dpop-proof')
    has(await relateToken(related[1], related), 'pass', /^ath matches the access token/)
    const proof = related[1].token
    assert.equal((await verifyToken(proof, [{ kind: 'jwk', jwk: proof.header.value.jwk }])).status, 'verified')
    has(check(tokens[1].raw), 'warning', /^Created .* ago/)

    const presentation = decodeToken(sdJwt.text)
    assert.equal(presentation.format, 'sd-jwt')
    const verification = await verifyToken(presentation.jwt, readPublicKeys(sdJwt.keys))
    assert.equal(verification.status, 'verified')
    const processed = await processSdJwt(presentation)
    assert.deepEqual(processed.problems, [])
    assert.equal(processed.payload.family_name, 'Doe')
    assert.deepEqual(processed.payload.nationalities, ['US'])
    assert.ok(!('_sd' in processed.payload))
    const holder = await verifyToken(presentation.keyBinding, [{ kind: 'jwk', jwk: presentation.jwt.payload.value.cnf.jwk }])
    const findings = await checkSdJwt(presentation, processed, holder)
    has(findings, 'pass', /sd_hash matches/)
    has(findings, 'pass', /verified with cnf/)

    assert.equal((await verifyToken(decodeToken(rs256.text), readPublicKeys(rs256.keys))).status, 'verified')
  },

  async 'finds what is wrong with an SD-JWT'() {
    const [jwt, first, second, third, fourth, keyBinding] = PUBLISHED_TOKENS[1].text.split('~')
    const examine = async (raw) => {
      const token = decodeToken(raw)
      return checkSdJwt(token, await processSdJwt(token))
    }
    has(await examine([jwt, first, second, keyBinding].join('~')), 'fail', /sd_hash doesn't match/)
    has(await examine([jwt, first].join('~')), 'fail', /Missing final ~/)
    has(await examine([jwt, b64u('["salt","role","admin"]'), ''].join('~')), 'fail', /Disclosure 1 \(role\) has no matching digest/)
    has(await examine([jwt, b64u('{"a":1}'), ''].join('~')), 'fail', /Disclosure 1 has no matching digest/)
    has(await examine([jwt, first, second, third, fourth, ''].join('~')), 'info', /No Key Binding JWT/)

    const disclosure = b64u('["salt","sub","admin"]')
    const reserved = b64u('["salt","_sd","x"]')
    const build = (payload, ...disclosures) => `${unsigned({ alg: 'ES256' }, payload)}~${disclosures.join('~')}~`
    has(await examine(build({ sub: 'alice', _sd: [sha256(disclosure)] }, disclosure)), 'fail', /already exists/)
    has(await examine(build({ _sd: [sha256(reserved)] }, reserved)), 'fail', /reserved claim name/)
    has(await examine(build({ _sd: [sha256(disclosure), sha256(disclosure)] }, disclosure)), 'fail', /Duplicate digest/)
    has(await examine(build({ _sd_alg: 'md5', _sd: ['x'] }, disclosure)), 'warning', /"md5" isn't supported/)
  },

  'keeps duplicate names, number text and the place of each problem'() {
    const raw = `${json({ alg: 'ES256' })}.${b64u('{"sub":"alice","sub":"admin","id":12345678901234567890,"n":{"a":1,"a":2}}')}.AAAA`
    const findings = check(raw)
    has(findings, 'fail', /^sub appears 2 times/)
    has(findings, 'fail', /^n\.a appears 2 times/)
    has(findings, 'warning', /^id loses precision/)
    assert.match(findings.find(({ title }) => title.startsWith('sub appears')).detail, /"alice" and "admin"/)

    has(check(`${json({ alg: 'ES256' })}.${b64u('{"sub":}')}.AAAA`), 'fail', /Malformed payload/)
    const padded = check(`${json({ alg: 'ES256' })}=.${json({})}.AAAA`)
    assert.match(padded.find(({ title }) => title === 'Malformed header').detail, /padded/)

    const text = '{"né":"é€😀","sub":"alice"}'
    const start = text.indexOf('"sub"')
    const range = encodedRange(text, start, text.length - 1)
    assert.ok(Buffer.from(b64u(text).slice(Math.floor(range.start / 4) * 4), 'base64url').toString('latin1').includes('"sub":"alice"'))
    assert.equal(encodeBytes(Buffer.from(text)), b64u(text))
  },

  'identifies each kind of token'() {
    const kinds = [
      ['access-token', { typ: 'at+jwt' }, {}], ['access-token', { typ: 'application/AT+JWT' }, {}],
      ['dpop-proof', { typ: 'dpop+jwt' }, {}], ['security-event', { typ: 'secevent+jwt' }, {}],
      ['logout-token', {}, { events: { 'http://schemas.openid.net/event/backchannel-logout': {} } }],
      ['security-event', {}, { events: { 'https://schemas.openid.net/secevent/caep/event-type/session-revoked': {} } }],
      ['jwt-svid', {}, { sub: 'spiffe://example.org/web' }], ['sd-jwt-vc', { typ: 'dc+sd-jwt' }, {}],
      ['id-token', {}, { iss: 'https://issuer.example', aud: 'c', nonce: 'n' }],
      ['client-assertion', {}, { iss: 'c', sub: 'c', aud: 'https://issuer.example' }],
      ['untyped-access-token', { typ: 'JWT' }, { scope: 'read' }],
      ['request-object', {}, { client_id: 'c', response_type: 'code' }], ['jwt', { typ: 'constructor' }, { sub: 'x' }],
    ]
    for (const [id, header, payload] of kinds) {
      assert.equal(identifyProfile(decodeToken(unsigned({ alg: 'ES256', ...header }, payload))).id, id, `${JSON.stringify(header)} ${JSON.stringify(payload)}`)
    }
    assert.equal(identifyProfile(decodeToken(unsigned({ alg: 'ES256' }, { sub: 'x' })), 'id_token').id, 'id-token')
  },

  async 'applies the rules of the kind it identified'() {
    const at = { alg: 'ES256', typ: 'at+jwt' }
    const complete = { ...claims, client_id: 'c', jti: '1' }
    assert.deepEqual(titles(check(sign(at, complete, ec['P-256'].privateKey)), 'fail'), [])
    for (const name of ['iss', 'exp', 'aud', 'sub', 'client_id', 'iat', 'jti']) {
      has(check(unsigned(at, { ...complete, [name]: undefined })), 'fail', new RegExp(`^${name} is missing`))
    }
    has(check(unsigned({ ...at, alg: 'HS256' }, complete)), 'warning', /lets resource servers issue/)
    has(check(sign({ alg: 'HS256' }, claims, secret), { name: 'id_token' }), 'warning', /signs with the client secret/)
    has(check(unsigned({ alg: 'none' }, claims)), 'fail', /Not signed/)
    has(check(unsigned(at, { ...complete, exp: NOW - 86_400 })), 'fail', /^Expired 1 day ago/)
    has(check(unsigned(at, { ...complete, exp: NOW })), 'fail', /^Expired now/)
    has(check(unsigned(at, { ...complete, exp: (NOW + 600) * 1000 })), 'fail', /exp is in milliseconds/)
    has(check(unsigned(at, { ...complete, exp: '1800000600' })), 'fail', /exp is not a number/)
    has(check(unsigned(at, { ...complete, nbf: NOW + 60 })), 'fail', /^Not valid until/)
    has(check(unsigned({ alg: 'ES256' }, { sub: 'x' })), 'warning', /Never expires/)
    has(check(unsigned({ alg: 'ES256', crit: ['exp'] }, claims)), 'fail', /Invalid crit/)
    has(check(unsigned({ alg: 'ES256', b64: false, crit: ['b64'] }, claims)), 'fail', /b64 is false/)
    has(check(unsigned({ alg: 'ES256', jku: 'https://attacker.example/jwks' }, claims)), 'warning', /jku sets the key URL/)

    const privateJwk = ec['P-256'].privateKey.export({ format: 'jwk' })
    has(check(unsigned({ typ: 'dpop+jwt', alg: 'ES256', jwk: privateJwk }, {})), 'fail', /Private key exposed/)
    const proof = { typ: 'dpop+jwt', alg: 'ES256', jwk: ec['P-256'].publicKey.export({ format: 'jwk' }) }
    const proofClaims = { jti: '1', htm: 'POST', htu: 'https://server.example/token', iat: NOW }
    assert.deepEqual(titles(check(sign(proof, proofClaims, ec['P-256'].privateKey)), 'fail'), [])
    has(check(unsigned(proof, { ...proofClaims, htu: 'https://server.example/token?a=1' })), 'fail', /query or fragment/)
    has(check(unsigned({ ...proof, alg: 'HS256' }, proofClaims)), 'fail', /not allowed/)
    const target = (htu) => check(unsigned(proof, proofClaims), { expectations: { htu, htm: 'POST' } })
    has(target('https://SERVER.example:443/token?x=1'), 'pass', /htu matches/)
    has(target('https://server.example/other'), 'fail', /htu doesn't match/)

    const expectations = { issuer: 'https://issuer.example', audience: 'client', nonce: 'n' }
    has(check(unsigned({ alg: 'ES256' }, { ...claims, nonce: 'n' }), { expectations }), 'pass', /aud matches/)
    has(check(unsigned({ alg: 'ES256' }, { ...claims, nonce: 'm', aud: ['other'] }), { expectations }), 'fail', /aud doesn't match/)
    has(check(unsigned({ alg: 'ES256' }, { ...claims, sub: 'spiffe://example.org/web', aud: undefined })), 'fail', /aud is missing/)
    has(check(unsigned({ alg: 'ES256', typ: 'secevent+jwt' }, { ...claims, jti: '1', events: { 'urn:x': {} } })), 'warning', /Has an exp claim/)
    has(check(unsigned({ alg: 'ES256', typ: 'logout+jwt' }, { ...claims, jti: '1', nonce: 'n', events: {} })), 'fail', /nonce is not allowed/)

    const weak = decodeToken(sign({ alg: 'RS256' }, claims, weakRsa.privateKey))
    has(check(weak.raw, { verification: await verifyToken(weak, [jwkKey(weakRsa.publicKey)]) }), 'fail', /RSA key is only 1024 bits/)
    const short = decodeToken(sign({ alg: 'HS256' }, claims, 'secret'))
    has(check(short.raw, { verification: await verifyToken(short, [readSecret('secret', 'text')]) }), 'fail', /Secret is 48 bits/)
  },

  async 'relates tokens that belong together'() {
    const holder = ec['P-256'].publicKey.export({ format: 'jwk' })
    const other = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' })
    const thumbprint = ({ crv, kty, x, y }) => sha256(JSON.stringify({ crv, kty, x, y }))
    const access = unsigned({ alg: 'ES256', typ: 'at+jwt' }, { cnf: { jkt: thumbprint(holder) } })
    const half = nodeCrypto.createHash('sha256').update(access).digest().subarray(0, 16).toString('base64url')
    const entry = (label, raw, name) => ({ id: label, label, token: decodeToken(raw), profile: identifyProfile(decodeToken(raw), name) })
    const tokens = [
      entry('access token', access),
      entry('ID Token', unsigned({ alg: 'ES256' }, { iss: 'i', sub: 's', at_hash: half }), 'id_token'),
      entry('DPoP proof', unsigned({ alg: 'ES256', typ: 'dpop+jwt', jwk: holder }, { ath: sha256(access) })),
      entry('other proof', unsigned({ alg: 'ES256', typ: 'dpop+jwt', jwk: other }, {})),
    ]
    const accessRelations = await relateToken(tokens[0], tokens)
    has(accessRelations, 'pass', /Bound to the key that signed the DPoP proof/)
    has(accessRelations, 'warning', /other proof is signed with another key/)
    has(await relateToken(tokens[1], tokens), 'pass', /at_hash matches/)
    has(await relateToken(tokens[2], tokens), 'pass', /ath matches/)
    has(await relateToken(tokens[3], tokens), 'warning', /bound to another key/)

    const confirm = (jkt) => checkConfirmation(decodeToken(unsigned({ alg: 'ES256' }, { cnf: { jwk: holder, jkt } })))
    has(await confirm(thumbprint(holder)), 'pass', /cnf\.jkt matches/)
    has(await confirm('x'), 'fail', /cnf\.jkt doesn't match/)

    const changes = compareTokens(decodeToken(unsigned({ alg: 'ES256' }, { a: 1, b: 2 })), decodeToken(unsigned({ alg: 'ES256' }, { b: 3, c: 4 })))
    assert.deepEqual(changes.map(({ name, change }) => `${name} ${change}`), ['alg same', 'a removed', 'b changed', 'c added'])
  },

  'finds tokens in what people paste'() {
    const token = unsigned({ alg: 'ES256' }, claims)
    const found = (text) => readInput(text).tokens
    const names = (text) => found(text).map(({ raw, name }) => { assert.ok(raw.length > 0); return name })
    for (const text of [token, ` ${token}\n`, `"${token}"`, `${token.slice(0, 40)}\n${token.slice(40)}`]) assert.deepEqual(found(text).map(({ raw }) => raw), [token])
    assert.deepEqual(names(`Bearer ${token}`), ['access_token'])
    assert.deepEqual(names('Authorization: Bearer opaque-token'), ['access_token'])
    assert.deepEqual(names(`curl -H 'Authorization: Bearer ${token}' https://api.example/`), ['access_token'])
    assert.deepEqual(names(`https://client.example/cb#id_token=${token}&state=x`), ['id_token'])
    assert.deepEqual(names(JSON.stringify({ access_token: 'opaque', id_token: token, expires_in: 60 })), ['access_token', 'id_token'])
    const [header, payload, signature] = token.split('.')
    assert.deepEqual(found(JSON.stringify({ payload, signatures: [{ protected: header, signature }] })).map(({ raw }) => raw), [token])
    assert.equal(decodeToken('opaque').format, 'opaque')
    assert.deepEqual(found(''), [])
  },

  async 'signs an edited token that node:crypto verifies'() {
    const payload = JSON.stringify({ sub: 'alice' }, null, 2)
    for (const alg of GENERATED_ALGORITHMS) {
      const { raw, key } = await signWithGenerated(JSON.stringify({ alg }), payload, await generateKey(alg))
      assert.equal(decodeToken(raw).payload.text, payload, 'the text is signed as it was written')
      assert.equal((await verifyToken(decodeToken(raw), [key])).status, 'verified', alg)
      if (alg !== 'ES256') continue
      const [header, body, signature] = raw.split('.')
      const publicKey = nodeCrypto.createPublicKey({ key: key.jwk, format: 'jwk' })
      assert.ok(nodeCrypto.verify('sha256', Buffer.from(`${header}.${body}`), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')))
      assert.equal((await verifyToken(decodeToken(keepSignature('{"alg":"ES256"}', '{}', signature)), [key])).status, 'failed')
    }
    const hmac = await signWithSecret('{"alg":"HS256"}', payload, 'HS256', readSecret('a shared secret', 'text'))
    const expected = nodeCrypto.createHmac('sha256', 'a shared secret').update(hmac.raw.split('.').slice(0, 2).join('.')).digest('base64url')
    assert.equal(hmac.raw.split('.')[2], expected)
    for (const text of [rsa.privateKey.export({ format: 'pem', type: 'pkcs8' }), JSON.stringify(rsa.privateKey.export({ format: 'jwk' }))]) {
      const signed = await signWithPrivateKey('{"alg":"PS256"}', payload, 'PS256', text)
      assert.ok(!('d' in signed.key.jwk), 'the verification key has no private member')
      assert.equal((await verifyToken(decodeToken(signed.raw), [jwkKey(rsa.publicKey)])).status, 'verified')
    }
    await assert.rejects(signWithPrivateKey('{}', payload, 'RS256', JSON.stringify(rsa.publicKey.export({ format: 'jwk' }))), /Public key detected/)
  },

  async 'checks alg against the signature, the key and the issuer'() {
    const [, , hmacSignature] = sign({ alg: 'HS256' }, claims, secret).split('.')
    const relabelled = `${input({ alg: 'RS256' }, claims)}.${hmacSignature}`
    const finding = check(relabelled).find(({ title }) => title === "Signature wasn't made with RS256")
    assert.equal(finding.detail, 'Got 32 bytes, the length HS256 makes. RS256 needs 256 or more.')
    const pairs = [
      ...['RS256', 'PS512'].map((alg) => [alg, rsa.privateKey]), ['ES256', ec['P-256'].privateKey], ['HS256', secret], ['HS512', secret],
    ]
    for (const [alg, key] of pairs) assert.deepEqual(titles(check(sign({ alg }, claims, key)), 'fail').filter((title) => /wasn't made/.test(title)), [], alg)

    const published = [{ ...rsa.publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig' }]
    const plan = { signer: 'secret', alg: 'RS256', originalAlg: 'RS256', secret: 'x'.repeat(32), privateKey: '', profile: 'jwt', issuerKeys: published }
    const asked = (changes) => checkSigning({ ...plan, ...changes })
    has(asked({}), 'fail', /RS256 can't sign with a shared secret/)
    assert.equal(asked({}).find(({ suggestedAlg }) => suggestedAlg).suggestedAlg, 'HS256')
    has(asked({ alg: 'HS256' }), 'warning', /HS256 doesn't fit the issuer's keys/)
    has(asked({ alg: 'HS256', secret: 'short' }), 'warning', /Secret is 40 bits, HS256 needs 256/)
    has(asked({ alg: 'HS256', profile: 'dpop-proof' }), 'fail', /"HS256" is not allowed/)
    has(asked({ signer: 'generated', alg: 'ES256' }), 'fail', /ES256 doesn't fit the issuer's keys/)
    assert.deepEqual(asked({ signer: 'generated', alg: 'RS256' }), [])
    has(asked({ signer: 'keep', alg: 'RS256', originalAlg: 'HS256' }), 'warning', /made with HS256, header says RS256/)
    const p384 = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey.export({ format: 'jwk' })
    const wrongCurve = asked({ signer: 'private', alg: 'ES256', privateKey: JSON.stringify(p384) })
    has(wrongCurve, 'fail', /ES256 can't sign with this ES384 key/)
    assert.equal(wrongCurve.find(({ suggestedAlg }) => suggestedAlg).suggestedAlg, 'ES384')
    has(asked({ signer: 'private', alg: 'HS256' }), 'fail', /HS256 can't sign with a private key/)
    assert.equal(setMembers('{"alg":"RS256","kid":"a"}', { alg: 'HS256' }), '{"alg":"HS256","kid":"a"}')
  },

  'fetches metadata only from https issuers and localhost'() {
    for (const iss of ['http://issuer.example', 'javascript:alert(1)', 'https://u:p@issuer.example', 'https://issuer.example?x=1', 'alice', 7]) assert.equal(issuerUrl(iss), null, String(iss))
    assert.ok(issuerUrl('http://localhost:8080/oidc'))
    assert.deepEqual(metadataLocations('https://issuer.example/tenant', 'untyped-access-token').map(({ url }) => url), [
      'https://issuer.example/.well-known/oauth-authorization-server/tenant',
      'https://issuer.example/tenant/.well-known/openid-configuration',
    ])
  },
}

// ---------------------------------------------------------------------------
// Quotes
// ---------------------------------------------------------------------------

const ENTITIES = { quot: '"', lt: '<', gt: '>', nbsp: ' ', '#39': "'", apos: "'", '#8203': '', zwnj: '', amp: '&' }
const unescape = (text) => text.replace(/&(quot|lt|gt|nbsp|#39|apos|#8203|zwnj|amp);/g, (_, name) => ENTITIES[name]).replaceAll('¶', '')

/** The document as one line of text, with a mark where each numbered section begins. */
function flatten(document, url) {
  const mark = (section) => ` \u0001${section}\u0002 `
  let text = document
  if (url.endsWith('.html')) {
    text = text
      .replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/g, '')
      .replace(/<h[1-6][^>]*>([\s\S]*?)<\/h[1-6]>/g, (_, heading) => {
        const section = /^(?:Appendix )?([A-Z0-9]+(?:\.\d+)*)\.?\s/.exec(unescape(heading.replace(/<[^>]+>/g, '')).trim())
        return section ? mark(section[1]) : ' '
      })
    text = unescape(text.replace(/<[^>]+>/g, ''))
  } else if (url.endsWith('.md')) {
    text = text.replace(/^#+ (\d+(?:\.\d+)*)\.? .*$/gm, (_, section) => mark(section)).replaceAll('`', '').replace(/\]\([^)]*\)/g, ']')
  } else {
    text = text
      .replaceAll('\f', '')
      .replace(/^.*\[Page \d+\]\s*$/gm, '')
      .replace(/^RFC \d+ .*\d{4}\s*$/gm, '')
      .replace(/^(\d+(?:\.\d+)*)\. {2}\S.*$/gm, (_, section) => mark(section))
  }
  return text.replace(/\s+/g, ' ').replace(/ (?=[.,)])/g, ' ')
}

const CLIENT = {
  issuer: 'https://as.example', authorizationEndpoint: 'https://as.example/authorize?tenant=a', tokenEndpoint: 'https://as.example/token',
  clientId: "it's:1", redirectUri: 'https://dead.example/cb?x=1', scope: 'openid api', authentication: 'none', extra: 'audience=https://api.example/?a=b',
}

tests['builds an authorization request with PKCE'] = async () => {
  const request = await prepareRequest(CLIENT, true)
  const sent = Object.fromEntries(new URL(request.signInUrl).searchParams)
  assert.deepEqual(sent, {
    tenant: 'a', response_type: 'code', client_id: CLIENT.clientId, redirect_uri: CLIENT.redirectUri, scope: CLIENT.scope,
    state: request.state, nonce: request.nonce, code_challenge: sha256(request.codeVerifier), code_challenge_method: 'S256',
    audience: 'https://api.example/?a=b',
  })
  assert.match(request.codeVerifier, /^[A-Za-z0-9\-._~]{43,128}$/)
  const next = await prepareRequest({ ...CLIENT, scope: 'api' }, true)
  assert.notEqual(next.codeVerifier, request.codeVerifier)
  assert.notEqual(next.state, request.state)
  assert.equal(next.nonce, undefined)
  for (const wrong of [
    { tokenEndpoint: 'http://as.example/token' }, { authorizationEndpoint: 'javascript:alert(1)' }, { tokenEndpoint: 'https://u:p@as.example/token' },
    { clientId: ' ' }, { redirectUri: '/cb' }, { redirectUri: 'https://dead.example/#a' },
    { extra: 'state=mine' }, { extra: 'tenant=b' }, { extra: 'response_mode=form_post' }, { extra: 'novalue' },
  ]) await assert.rejects(prepareRequest({ ...CLIENT, ...wrong }, true), { name: 'AcquireError' }, JSON.stringify(wrong))
  assert.equal(issuerFrom(' https://as.example/t/.well-known/openid-configuration '), 'https://as.example/t')
  assert.equal(issuerFrom('https://as.example/.well-known/oauth-authorization-server/t'), 'https://as.example/t')
  assert.equal(issuerFrom('https://as.example/'), 'https://as.example/')
}

tests['takes a code only from the response to its own request'] = async () => {
  const request = await prepareRequest(CLIENT, true)
  const { state } = request
  const iss = encodeURIComponent(CLIENT.issuer)
  const good = `https://dead.example/cb?x=1&code=c%2F1&state=${state}&iss=${iss}`
  assert.equal(readAuthorizationResponse(good, request), 'c/1')
  assert.equal(readAuthorizationResponse(`https://dead.example/cb?x=1#code=c&state=${state}&iss=${iss}`, request), 'c')
  assert.equal(readAuthorizationResponse(`code=c&state=${state}&iss=${iss}`, request), 'c')
  const refused = (address, quote, from = request) =>
    assert.throws(() => readAuthorizationResponse(address, from), (error) => error.name === 'AcquireError' && error.quote === quote, address)
  refused(good.replace(state, 'other'), 'stateReturned')
  refused(good.replace(`&state=${state}`, ''), 'stateReturned')
  refused(`${good}&code=d`, 'parameterOnce')
  refused(good.replace(iss, encodeURIComponent('https://as.example/')), 'issMismatch')
  refused(good.replace(`&iss=${iss}`, ''), 'issMissing')
  refused(good, 'issUnannounced', { ...request, issParameterSupported: false })
  refused(good, 'issMismatch', { ...request, issuer: '', issParameterSupported: undefined })
  refused(`https://dead.example/cb?error=access_denied&error_description=no&state=${state}&iss=${iss}`, undefined)
  refused('https://dead.example/cb', 'issMissing')
  assert.equal(readAuthorizationResponse(good.replace(`&iss=${iss}`, ''), { ...request, issParameterSupported: undefined }), 'c/1')
}

tests['exchanges the code, and never puts a secret in the command'] = async () => {
  const seen = []
  let readable = true
  const server = createServer(async (incoming, outgoing) => {
    let body = ''
    for await (const chunk of incoming) body += chunk
    seen.push({ authorization: incoming.headers.authorization, body: Object.fromEntries(new URLSearchParams(body)) })
    if (!readable) return outgoing.destroy()
    outgoing.end(JSON.stringify({ access_token: 'opaque', token_type: 'Bearer', expires_in: 60 }))
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  try {
    const details = { ...CLIENT, tokenEndpoint: `http://127.0.0.1:${server.address().port}/token` }
    const secret = 'p+%:ß'
    for (const authentication of ['none', 'client_secret_basic', 'client_secret_post']) {
      seen.length = 0
      const request = await prepareRequest({ ...details, authentication }, true)
      const { tokens } = readTokenResponse(await exchangeInBrowser(request, "c'1", secret), request)
      assert.equal(tokens[0].raw, 'opaque')
      assert.equal(seen.length, 2)
      assert.equal(seen[0].body.code, undefined)
      const basic = authentication === 'client_secret_basic'
      assert.deepEqual(seen[1].body, {
        grant_type: 'authorization_code', code: "c'1", redirect_uri: CLIENT.redirectUri, code_verifier: request.codeVerifier,
        ...(basic ? {} : { client_id: CLIENT.clientId }), ...(authentication === 'client_secret_post' ? { client_secret: secret } : {}),
      })
      const decoded = basic ? Buffer.from(seen[1].authorization.slice(6), 'base64').toString().split(':').map((part) => new URLSearchParams(`v=${part}`).get('v')) : undefined
      assert.deepEqual(decoded, basic ? [CLIENT.clientId, secret] : undefined)
      for (const shell of ['powershell', 'bash']) assert.ok(tokenCommand(request, "c'1", shell).includes('code=c%271'), shell)
    }
    // A server whose answer cannot be read is never sent the code.
    readable = false
    seen.length = 0
    const request = await prepareRequest(details, true)
    await assert.rejects(exchangeInBrowser(request, 'c', ''), { name: 'AcquireError' })
    assert.ok(seen.length > 0 && seen.every(({ body }) => body.code === undefined))
  } finally {
    server.closeAllConnections()
    await new Promise((resolve) => server.close(resolve))
  }
}

tests['opens and sends to https or this computer only'] = async () => {
  const unsafe = [
    'javascript:alert(1)', 'JaVaScRiPt:alert(1)', ' \u0001javascript:alert(1)', 'java\nscript:alert(1)', 'data:text/html,x', 'blob:https://as.example/x',
    'file:///c:/x', 'http://as.example/x', 'http://localhost.evil.example/', 'http://localhost@evil.example/', 'https://user:pw@as.example/x', '//as.example/x', '',
  ]
  const request = await prepareRequest(CLIENT, true)
  const { fetch: original } = globalThis
  let sent = 0
  globalThis.fetch = async () => { sent += 1; return new Response('{}') }
  try {
    for (const url of unsafe) {
      assert.equal(secureUrl(url), null, url)
      await assert.rejects(prepareRequest({ ...CLIENT, authorizationEndpoint: url }, true), { name: 'AcquireError' }, url)
      // The request itself is checked too, not only what it was made from.
      const changed = { ...request, tokenEndpoint: url }
      await assert.rejects(exchangeInBrowser(changed, 'c', ''), { name: 'AcquireError' }, url)
      for (const shell of ['powershell', 'bash']) assert.throws(() => tokenCommand(changed, 'c', shell), { name: 'AcquireError' }, url)
    }
  } finally {
    globalThis.fetch = original
  }
  assert.equal(sent, 0)
  for (const url of ['https://as.example/x?y=1', 'http://localhost:8080/x', 'http://127.0.0.1/', 'http://[::1]:3000/']) assert.equal(secureUrl(url)?.href, url)
}

tests['reads a token response with what the client expects of it'] = async () => {
  const request = await prepareRequest(CLIENT, true)
  const text = '{"access_token":"ab\r\ncd","id_token":"x.y.z","token_type":"DPoP","expires_in":60}'
  const { tokens, notes } = readTokenResponse(text, request)
  assert.deepEqual(tokens.map(({ name, raw }) => [name, raw]), [['access_token', 'abcd'], ['id_token', 'x.y.z']])
  assert.equal(tokens[0].tokenType, 'DPoP')
  assert.deepEqual(tokens[0].expectations, { issuer: CLIENT.issuer, audience: undefined })
  assert.deepEqual(tokens[1].expectations, { issuer: CLIENT.issuer, audience: CLIENT.clientId, nonce: request.nonce })
  const forApi = await prepareRequest({ ...CLIENT, extra: 'resource=https://api.example' }, true)
  assert.equal(readTokenResponse(text, forApi).tokens[0].expectations.audience, 'https://api.example')
  assert.equal(notes.length, 1)
  assert.ok(notes[0].endsWith('{"token_type":"DPoP","expires_in":60}'))
  assert.throws(() => readTokenResponse('{"error":"invalid_grant","error_uri":"u"}', request), /"error_uri":"u"/)
  assert.throws(() => readTokenResponse('<html>', request), { name: 'AcquireError' })
  assert.throws(() => readTokenResponse('{}', request), { name: 'AcquireError' })
}

tests['reads a token response out of what a terminal prints'] = async () => {
  const request = await prepareRequest(CLIENT, true)
  const error = '{"error":"invalid_grant","error_description":"a } and a \\" in it"}'
  for (const printed of [
    `Invoke-RestMethod : ${error}\r\nAt line:1 char:1\r\n+ & { $secret = [uri]::EscapeDataString(...`,
    `PS C:\\> & { $secret = 'x' }\r\n${error}\r\nPS C:\\>`,
    `\u001b[31;1mInvoke-RestMethod: \u001b[0m\r\n\u001b[31;1m${error}\u001b[0m\r\n`,
  ]) assert.throws(() => readTokenResponse(printed, request), { name: 'AcquireError', message: `Token endpoint error: ${error}` }, printed)
  assert.equal(readTokenResponse('$ curl ...\n{"access_token":"ab\ncd"}\n$', request).tokens[0].raw, 'abcd')
  assert.throws(() => readTokenResponse('{"access_token":"ab', request), /isn't a JSON object/)
}

tests['holds only an RFC 9068 access token to the issuer from discovery'] = async () => {
  const request = await prepareRequest(CLIENT, true)
  const read = (typ, iss) => {
    const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url')
    return readTokenResponse(JSON.stringify({ access_token: `${encode({ alg: 'RS256', typ })}.${encode({ iss })}.AA` }), request)
  }
  const other = 'https://sts.example/t/'
  assert.equal(read('JWT', CLIENT.issuer).tokens[0].expectations.issuer, CLIENT.issuer)
  assert.equal(read('at+jwt', other).tokens[0].expectations.issuer, CLIENT.issuer)
  assert.equal(read('at+jwt', other).notes.length, 1)
  const { tokens, notes } = read('JWT', other)
  assert.equal(tokens[0].expectations.issuer, undefined)
  assert.ok(notes[1].includes(other) && notes[1].includes(CLIENT.issuer))
}

tests['says what to do when metadata is for another issuer, and what a request leaves out'] = async () => {
  let named
  const server = createServer((_, outgoing) => outgoing.end(JSON.stringify({
    issuer: named, authorization_endpoint: 'https://as.example/authorize', token_endpoint: 'https://as.example/token',
  })))
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  try {
    const asked = `http://127.0.0.1:${server.address().port}/organizations`
    named = asked
    assert.equal((await fetchServerMetadata(asked)).metadata?.issuer, asked)
    named = 'https://as.example/{tenantid}/v2.0'
    const { metadata, requests } = await fetchServerMetadata(asked)
    assert.equal(metadata, undefined)
    const problem = metadataProblem(requests)
    assert.ok(problem.title.includes(named))
    assert.match(problem.detail, /your own \{tenantid\}/)
    named = 'https://as.example/1/v2.0'
    assert.doesNotMatch(metadataProblem((await fetchServerMetadata(asked)).requests).detail, /your own/)
  } finally {
    server.closeAllConnections()
    await new Promise((resolve) => server.close(resolve))
  }
  assert.match(metadataProblem([{ url: 'https://as.example', outcome: 'HTTP 404' }]).title, /^No metadata found/)
  assert.match(metadataProblem([]).title, /https issuer/)

  const plain = { ...CLIENT, scope: 'openid  profile offline_access', extra: 'prompt=login' }
  assert.equal(namesApi(plain), false)
  assert.equal(namesApi({ ...plain, scope: 'openid api://a/read' }), true)
  assert.equal(namesApi({ ...plain, extra: 'prompt=login\nresource=https://api.example' }), true)
  assert.equal(redirectsToApp('myapp://callback'), true)
  assert.equal(redirectsToApp('https://dead.example/cb'), false)
  assert.equal(redirectsToApp('http://localhost:1/cb'), false)
}

tests['knows a key from the metadata of the issuer belongs to it'] = async () => {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const signed = `${encode({ alg: 'RS256' })}.${encode({ iss: CLIENT.issuer })}`
  const token = decodeToken(`${signed}.${nodeCrypto.sign('sha256', Buffer.from(signed), privateKey).toString('base64url')}`)
  const profile = identifyProfile(token, 'access_token')
  const jwk = publicKey.export({ format: 'jwk' })
  const read = async (available) => {
    const { signature } = await analyzeToken({ id: 'a', label: 'a', token, profile }, [], available)
    assert.equal(signature.status, 'verified')
    return checkJws(token, profile, { now: 0, expectations: {}, verification: signature }).filter(({ quote }) => quote === 'issuerKeys').map(({ status, title }) => [status, title])
  }
  const issuer = { keys: [jwk], source: `${CLIENT.issuer}/keys`, requests: [] }
  const supplied = { origin: 'the key you gave', keys: [{ kind: 'jwk', jwk }] }
  assert.deepEqual(await read({ issuer }), [['pass', 'Key belongs to the issuer']])
  const unknown = [['info', 'Check the key belongs to the issuer']]
  assert.deepEqual(await read({ supplied }), unknown)
  assert.deepEqual(await read({ supplied, issuer }), unknown)
  assert.deepEqual(await read({ run: [jwk] }), unknown)
}

async function checkQuotes() {
  const documents = new Map()
  await Promise.all(Object.entries(SPECIFICATIONS).map(async ([id, { document }]) => {
    const response = await fetch(document, { signal: AbortSignal.timeout(30_000) })
    if (!response.ok) throw new Error(`${document}: HTTP ${response.status}`)
    documents.set(id, flatten(await response.text(), document))
  }))
  const problems = []
  for (const [id, { spec, section, text }] of Object.entries(QUOTES)) {
    const document = documents.get(spec)
    const sections = []
    for (let at = document.indexOf(text); at >= 0; at = document.indexOf(text, at + 1)) {
      const start = document.lastIndexOf('\u0001', at)
      sections.push(start < 0 ? '?' : document.slice(start + 1, document.indexOf('\u0002', start)))
    }
    if (sections.length === 0) problems.push(`${id}: not in ${spec}: ${text}`)
    else if (!sections.includes(section)) problems.push(`${id}: cited from ${spec} ${section}, found in ${sections.join(', ')}`)
  }
  assert.deepEqual(problems, [])
  return `${Object.keys(QUOTES).length} quotes in ${documents.size} documents`
}

if (process.argv.includes('--quotes')) tests['quotes the published specifications'] = checkQuotes

let failures = 0
for (const [name, run] of Object.entries(tests)) {
  try {
    const note = await run()
    console.log(`  ok    ${name}${note ? ` (${note})` : ''}`)
  } catch (error) {
    failures++
    console.error(`  FAIL  ${name}\n${error instanceof Error ? error.stack : error}`)
  }
}
console.log(failures === 0 ? `\nAll ${Object.keys(tests).length} checks passed.` : `\n${failures} of ${Object.keys(tests).length} checks failed.`)
process.exitCode = failures === 0 ? 0 : 1
