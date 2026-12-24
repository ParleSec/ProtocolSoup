#!/usr/bin/env node
// Verifies what the Looking Glass stream lab does as an SSF Receiver
// (src/lookingglass/ssf/receiver.ts). Against OpenID SSF 1.0 Sections 7.1,
// 7.2, 7.2.1, 7.2.3 and 7.2.4: the URL the metadata is retrieved from, that
// metadata naming any other issuer is rejected, and that an endpoint the
// metadata does not give is not invented. Against RFC 8935 Section 2 and
// OpenID SSF 1.0 Section 7.2.4: that a SET is accepted only when it parses,
// its iss is the Transmitter's issuer, its signature verifies with the
// Transmitter's key, and its aud holds the stream's aud. The SETs are signed
// here with keys generated for the run.
//
// Like verify-oidc-client.mjs, this imports the shipped module through Node's
// native TypeScript type-stripping.
//
// Usage: npm run verify-ssf-receiver

import { generateKeyPairSync, sign } from 'node:crypto'

import {
  SETRejected,
  TransmitterConfigurationRejected,
  transmitterConfigurationUrl,
  transmitterEndpoint,
  validateSET,
  validateTransmitterConfiguration,
} from '../src/lookingglass/ssf/receiver.ts'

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

// The section a call is rejected under, or a description of what it did instead.
function rejectedWith(call) {
  try {
    return `returned ${JSON.stringify(call())}`
  } catch (err) {
    return err instanceof TransmitterConfigurationRejected ? err.reference : `threw ${err}`
  }
}

function verifyConfigurationUrl() {
  // The first two are the requests of Section 7.2.1, Figures 16 and 17.
  for (const [issuer, url] of [
    ['https://tr.example.com', 'https://tr.example.com/.well-known/ssf-configuration'],
    ['https://tr.example.com/issuer1', 'https://tr.example.com/.well-known/ssf-configuration/issuer1'],
    ['https://tr.example.com/issuer1/', 'https://tr.example.com/.well-known/ssf-configuration/issuer1'],
    ['https://tr.example.com/', 'https://tr.example.com/.well-known/ssf-configuration'],
    ['https://tr.example.com/tenant/issuer1', 'https://tr.example.com/.well-known/ssf-configuration/tenant/issuer1'],
    ['https://tr.example.com:8443/issuer1', 'https://tr.example.com:8443/.well-known/ssf-configuration/issuer1'],
    ['https://TR.example.com', 'https://TR.example.com/.well-known/ssf-configuration'],
    ['http://localhost:8080', 'http://localhost:8080/.well-known/ssf-configuration'],
  ]) {
    let formed
    try {
      formed = transmitterConfigurationUrl(issuer)
    } catch (err) {
      formed = `threw ${err}`
    }
    check(`metadata URL for the Issuer ${issuer}`, formed === url, `formed: ${formed}`)
  }

  for (const [name, issuer] of [
    ['undefined', undefined],
    ['empty', ''],
    ['a host with no scheme', 'tr.example.com'],
    ['a path with no host', '/ssf'],
    ['a scheme with no host', 'https://'],
    ['another scheme', 'ftp://tr.example.com'],
    ['a URL with a query component', 'https://tr.example.com?tenant=1'],
    ['a URL with a query component after a path', 'https://tr.example.com/issuer1?tenant=1'],
    ['a URL with a fragment component', 'https://tr.example.com#tr'],
  ]) {
    const reference = rejectedWith(() => transmitterConfigurationUrl(issuer))
    check(`no metadata URL is formed: the Issuer is ${name}`, reference === 'OpenID SSF 1.0 Section 7.1', `rejectedWith: ${reference}`)
  }
}

function verifyValidation() {
  const issuer = 'https://tr.example.com'
  const metadata = {
    spec_version: '1_0',
    issuer,
    jwks_uri: `${issuer}/jwks.json`,
    configuration_endpoint: `${issuer}/ssf/mgmt/stream`,
    verification_endpoint: `${issuer}/ssf/mgmt/verification`,
  }

  let validated
  try {
    validated = validateTransmitterConfiguration(issuer, metadata)
  } catch (err) {
    validated = `threw ${err}`
  }
  check(
    'metadata accepted: its issuer is identical to the Issuer it was retrieved from',
    JSON.stringify(validated) === JSON.stringify(metadata),
    `validated: ${JSON.stringify(validated)}`
  )

  const withPath = 'https://tr.example.com/issuer1'
  check(
    'metadata accepted: an Issuer with a path, compared as written',
    rejectedWith(() => validateTransmitterConfiguration(withPath, { issuer: withPath })) === `returned ${JSON.stringify({ issuer: withPath })}`
  )

  for (const [name, returned] of [
    ['another host', 'https://other.example.com'],
    ['the Issuer with a terminating slash', `${issuer}/`],
    ['the Issuer in another case', 'https://TR.example.com'],
    ['the Issuer with its default port', 'https://tr.example.com:443'],
    ['the Issuer with a path', `${issuer}/issuer1`],
    ['the Issuer with the http scheme', 'http://tr.example.com'],
    ['absent', undefined],
    ['null', null],
    ['an array holding the Issuer', [issuer]],
    ['a number', 1],
  ]) {
    const response = returned === undefined ? { spec_version: '1_0' } : { ...metadata, issuer: returned }
    const reference = rejectedWith(() => validateTransmitterConfiguration(issuer, response))
    check(`metadata rejected: issuer is ${name}`, reference === 'OpenID SSF 1.0 Section 7.2.4', `rejectedWith: ${reference}`)
  }
  for (const [name, response] of [['a JSON array', [metadata]], ['a string', 'not-json'], ['null', null]]) {
    const reference = rejectedWith(() => validateTransmitterConfiguration(issuer, response))
    check(`metadata rejected: the response is ${name}`, reference === 'OpenID SSF 1.0 Section 7.2.3', `rejectedWith: ${reference}`)
  }

  for (const member of ['configuration_endpoint', 'jwks_uri', 'verification_endpoint']) {
    const reference = rejectedWith(() => transmitterEndpoint(validated, member))
    check(`${member} is the URL the metadata gives`, reference === `returned ${JSON.stringify(metadata[member])}`, reference)
  }
  for (const [name, value] of [['absent', undefined], ['empty', ''], ['not a string', 1]]) {
    const reference = rejectedWith(() => transmitterEndpoint({ issuer, verification_endpoint: value }, 'verification_endpoint'))
    check(`no URL is used for an endpoint that is ${name} in the metadata`, reference === 'OpenID SSF 1.0 Section 7.1', `rejectedWith: ${reference}`)
  }
}

// A SET in JWS compact form, signed with privateKey unless a signature is given.
function signedSET(privateKey, header, claims, signature) {
  const encode = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url')
  const signingInput = `${encode(header)}.${encode(claims)}`
  return `${signingInput}.${signature ?? sign('RSA-SHA256', Buffer.from(signingInput), privateKey).toString('base64url')}`
}

// The error code and section a SET is rejected with, or a description of what happened instead.
async function setRejectedWith(set, context) {
  try {
    return `accepted ${JSON.stringify(await validateSET(set, context))}`
  } catch (err) {
    return err instanceof SETRejected ? `${err.err}, ${err.reference}` : `threw ${err}`
  }
}

async function verifySET() {
  const issuer = 'https://tr.example.com'
  const receiver = 'https://receiver.example.com/web'
  const configuration = validateTransmitterConfiguration(issuer, { issuer })
  const transmitter = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const another = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const jwk = keyPair => ({ ...keyPair.publicKey.export({ format: 'jwk' }), use: 'sig', alg: 'RS256' })
  const keys = [{ ...jwk(another), kid: 'retired' }, { ...jwk(transmitter), kid: 'current' }]
  const context = { configuration, keys, audience: [receiver] }
  const header = { typ: 'secevent+jwt', alg: 'RS256', kid: 'current' }
  const claims = { iss: issuer, jti: '756E69717565206964656E746966696572', iat: 1520364019, aud: receiver }

  const accepted = await setRejectedWith(signedSET(transmitter.privateKey, header, claims), context)
  check('SET accepted: it parses, its iss is the issuer, its signature verifies and its aud is the stream\'s', accepted === `accepted ${JSON.stringify(claims)}`, accepted)
  for (const [name, aud, audience] of [
    ['an array holding the stream\'s aud among others', ['https://other.example.com', receiver], [receiver]],
    ['one of several values of the stream\'s aud', receiver, ['https://other.example.com', receiver]],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, header, { ...claims, aud }), { ...context, audience })
    check(`SET accepted: aud is ${name}`, result.startsWith('accepted '), result)
  }

  for (const [name, set] of [
    ['not a string', undefined],
    ['empty', ''],
    ['two segments', signedSET(transmitter.privateKey, header, claims).split('.').slice(0, 2).join('.')],
    ['four segments', `${signedSET(transmitter.privateKey, header, claims)}.x`],
    ['a header that is not JSON', signedSET(transmitter.privateKey, 'not json', claims)],
    ['a payload that is not JSON', signedSET(transmitter.privateKey, header, 'not json')],
    ['a payload that is a JSON array', signedSET(transmitter.privateKey, header, [issuer])],
  ]) {
    const result = await setRejectedWith(set, context)
    check(`SET rejected: it is ${name}`, result === 'invalid_request, RFC 8935 Section 2', result)
  }

  for (const [name, iss] of [
    ['another host', 'https://other.example.com'],
    ['the issuer with a terminating slash', `${issuer}/`],
    ['the issuer in another case', 'https://TR.example.com'],
    ['the issuer with a path', `${issuer}/ssf`],
    ['the issuer with the http scheme', 'http://tr.example.com'],
    ['absent', undefined],
    ['null', null],
    ['an array holding the issuer', [issuer]],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, header, { ...claims, iss }), context)
    check(`SET rejected: iss is ${name}`, result === 'invalid_issuer, OpenID SSF 1.0 Section 7.2.4', result)
  }

  const tampered = signedSET(transmitter.privateKey, header, claims).split('.')
  tampered[1] = Buffer.from(JSON.stringify({ ...claims, sub_id: { format: 'email', email: 'mallory@example.com' } })).toString('base64url')
  for (const [name, set, withKeys] of [
    ['it is signed by a key that is not the Transmitter\'s', signedSET(another.privateKey, header, claims), keys],
    ['its payload was changed after signing', tampered.join('.'), keys],
    ['its signature is empty', signedSET(transmitter.privateKey, header, claims, ''), keys],
    ['it is unsecured (alg none)', signedSET(transmitter.privateKey, { ...header, alg: 'none' }, claims, ''), keys],
    ['its alg is HS256', signedSET(transmitter.privateKey, { ...header, alg: 'HS256' }, claims), keys],
    ['its header has no alg', signedSET(transmitter.privateKey, { kid: 'current' }, claims), keys],
    ['its header has no kid', signedSET(transmitter.privateKey, { alg: 'RS256' }, claims), keys],
    ['its kid names no key of the JWK Set', signedSET(transmitter.privateKey, { ...header, kid: 'unknown' }, claims), keys],
    ['its kid names another key of the JWK Set', signedSET(transmitter.privateKey, { ...header, kid: 'retired' }, claims), keys],
    ['the JWK Set is empty', signedSET(transmitter.privateKey, header, claims), []],
    ['its kid names an encryption key', signedSET(transmitter.privateKey, header, claims), [{ ...jwk(transmitter), kid: 'current', use: 'enc' }]],
    ['its kid names a key that is not RSA', signedSET(transmitter.privateKey, header, claims), [{ kty: 'EC', kid: 'current' }]],
    ['its kid names a key with no modulus', signedSET(transmitter.privateKey, header, claims), [{ kty: 'RSA', kid: 'current', e: 'AQAB' }]],
  ]) {
    const result = await setRejectedWith(set, { ...context, keys: withKeys })
    check(`SET rejected: ${name}`, result === 'invalid_key, RFC 8935 Section 2', result)
  }

  for (const [name, aud, audience] of [
    ['another Receiver', 'https://other.example.com/web', [receiver]],
    ['the stream\'s aud with a terminating slash', `${receiver}/`, [receiver]],
    ['the stream\'s aud in another case', receiver.toUpperCase(), [receiver]],
    ['an array that does not hold the stream\'s aud', ['https://one.example.com', 'https://two.example.com'], [receiver]],
    ['an empty array', [], [receiver]],
    ['absent', undefined, [receiver]],
    ['a number', 1, [receiver]],
    ['present, and the stream has no aud', receiver, []],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, header, { ...claims, aud }), { ...context, audience })
    check(`SET rejected: aud is ${name}`, result === 'invalid_audience, RFC 8935 Section 2', result)
  }

  // A SET that fails more than one check is reported with the first that fails.
  const first = await setRejectedWith(signedSET(another.privateKey, header, { ...claims, iss: 'https://other.example.com', aud: 'https://other.example.com/web' }), context)
  check('SET naming another issuer is rejected for its iss before its signature is verified', first === 'invalid_issuer, OpenID SSF 1.0 Section 7.2.4', first)
}

verifyConfigurationUrl()
verifyValidation()
await verifySET()

console.log(`\n${checksRun} checks run, ${failures.length} failure(s).`)
if (failures.length > 0) {
  console.log(`Failed: ${failures.join(', ')}`)
  process.exit(1)
}
