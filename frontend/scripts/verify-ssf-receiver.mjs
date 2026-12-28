#!/usr/bin/env node
// Verifies what the Looking Glass stream lab does as an SSF Receiver
// (src/lookingglass/ssf/receiver.ts). Against OpenID SSF 1.0 Sections 7.1,
// 7.2, 7.2.1, 7.2.3 and 7.2.4: the URL the metadata is retrieved from, that
// metadata naming any other issuer is rejected, and that an endpoint the
// metadata does not give is not invented. Against Sections 4.1.8 and 8.1.1:
// the identifier the lab has for itself, and that a stream whose aud does not
// hold it is rejected. Against RFC 8935 Section 2, OpenID SSF 1.0 Sections
// 4.1.1, 4.1.2, 4.1.6, 4.1.7 and 7.2.4 and RFC 7519 Section 4.1.5: that a SET
// is accepted only when it parses as a SET of the profile, its iss is the
// Transmitter's issuer and the iss of the stream's configuration, its
// signature verifies with the Transmitter's key, its aud holds the lab's
// identifier, and an nbf it carries has passed. The SETs are signed here with
// keys generated for the run. Against RFC 8936 Sections 2.2 and 2.4.2: that
// every poll request the lab builds asks for an immediate response.
//
// Like verify-oidc-client.mjs, this imports the shipped module through Node's
// native TypeScript type-stripping.
//
// Usage: npm run verify-ssf-receiver

import { generateKeyPairSync, sign } from 'node:crypto'

import {
  ReceiverRejection,
  SETRejected,
  acknowledgementRequest,
  pollRequest,
  receiverIdentifier,
  transmitterConfigurationUrl,
  transmitterEndpoint,
  validateSET,
  validateStreamConfiguration,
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
    return err instanceof ReceiverRejection ? err.reference : `threw ${err}`
  }
}

function verifyConfigurationUrl() {
  // The first two are the requests of Section 7.2.1, Figures 16 and 17.
  for (const [issuer, url] of [
    ['https://tr.example.com', 'https://tr.example.com/.well-known/ssf-configuration'],
    ['https://tr.example.com/issuer1', 'https://tr.example.com/.well-known/ssf-configuration/issuer1'],
    ['https://tr.example.com/issuer1/', 'https://tr.example.com/.well-known/ssf-configuration/issuer1'],
    ['https://tr.example.com/issuer1//', 'https://tr.example.com/.well-known/ssf-configuration/issuer1'],
    ['https://tr.example.com//', 'https://tr.example.com/.well-known/ssf-configuration'],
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

function verifyStream() {
  for (const [issuer, identifier] of [
    ['https://tr.example.com', 'https://tr.example.com/receiver'],
    ['https://tr.example.com/issuer1', 'https://tr.example.com/issuer1/receiver'],
    ['http://localhost:8080', 'http://localhost:8080/receiver'],
  ]) {
    check(`the lab's identifier for the Issuer ${issuer}`, receiverIdentifier(issuer) === identifier, receiverIdentifier(issuer))
  }

  const issuer = 'https://tr.example.com'
  const receiver = receiverIdentifier(issuer)
  const stream = {
    stream_id: 'f67e39a0a4d34d56b3aa1bc4cff0069f',
    iss: issuer,
    aud: receiver,
    delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${issuer}/events` },
  }
  const used = { iss: issuer, aud: [receiver], deliveryEndpoint: `${issuer}/events` }

  for (const [name, aud] of [
    ['the lab\'s identifier', receiver],
    ['an array holding the lab\'s identifier', [receiver]],
    ['an array holding the lab\'s identifier among others', ['https://other.example.com/web', receiver]],
  ]) {
    const result = rejectedWith(() => validateStreamConfiguration(issuer, receiver, { ...stream, aud }))
    const expected = { ...used, aud: Array.isArray(aud) ? aud : [aud] }
    check(`stream accepted: its aud is ${name}`, result === `returned ${JSON.stringify(expected)}`, result)
  }
  const pushed = rejectedWith(() => validateStreamConfiguration(issuer, receiver, { ...stream, delivery: { method: 'urn:ietf:rfc:8935' } }))
  check('stream accepted: a stream with no delivery.endpoint_url gives no URL to poll', pushed === `returned ${JSON.stringify({ ...used, deliveryEndpoint: '' })}`, pushed)

  // OpenID SSF 1.0 Section 8.1.1.2: the stream's iss is the Issuer the
  // metadata was retrieved from, compared as a string.
  for (const [name, iss] of [
    ['another issuer', 'https://other.example.com'],
    ['the Issuer with a terminating slash', `${issuer}/`],
    ['the Issuer in another case', issuer.toUpperCase()],
    ['the Issuer followed by a path', `${issuer}/ssf`],
    ['an array holding the Issuer', [issuer]],
    ['absent', undefined],
    ['null', null],
  ]) {
    const reference = rejectedWith(() => validateStreamConfiguration(issuer, receiver, { ...stream, iss }))
    check(`stream rejected: its iss is ${name}`, reference === 'OpenID SSF 1.0 Section 8.1.1.2', `rejectedWith: ${reference}`)
  }
  const both = rejectedWith(() => validateStreamConfiguration(issuer, receiver, { ...stream, iss: 'https://other.example.com', aud: 'https://other.example.com/receiver' }))
  check('stream rejected for its iss before its aud', both === 'OpenID SSF 1.0 Section 8.1.1.2', `rejectedWith: ${both}`)

  for (const [name, aud] of [
    ['another Receiver', 'https://other.example.com/receiver'],
    ['the Issuer', issuer],
    ['the lab\'s identifier with a terminating slash', `${receiver}/`],
    ['the lab\'s identifier in another case', receiver.toUpperCase()],
    ['an array that does not hold the lab\'s identifier', ['https://one.example.com', 'https://two.example.com']],
    ['an empty array', []],
    ['absent', undefined],
    ['a number', 1],
  ]) {
    const reference = rejectedWith(() => validateStreamConfiguration(issuer, receiver, { ...stream, aud }))
    check(`stream rejected: its aud is ${name}`, reference === 'OpenID SSF 1.0 Section 8.1.1', `rejectedWith: ${reference}`)
  }
  for (const [name, response] of [['a JSON array', [stream]], ['a string', 'not-json'], ['null', null]]) {
    const reference = rejectedWith(() => validateStreamConfiguration(issuer, receiver, response))
    check(`stream rejected: the response is ${name}`, reference === 'OpenID SSF 1.0 Section 8.1.1', `rejectedWith: ${reference}`)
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
  const context = { configuration, keys, stream: { iss: issuer, aud: [receiver], deliveryEndpoint: '' }, receiver }
  const header = { typ: 'secevent+jwt', alg: 'RS256', kid: 'current' }
  const eventType = 'https://schemas.openid.net/secevent/caep/event-type/session-revoked'
  const claims = { iss: issuer, jti: '756E69717565206964656E746966696572', iat: 1520364019, aud: receiver, events: { [eventType]: { event_timestamp: 1520364019 } } }
  const ahead = Math.floor(Date.now() / 1000) + 3600
  const behind = Math.floor(Date.now() / 1000) - 3600

  const accepted = await setRejectedWith(signedSET(transmitter.privateKey, header, claims), context)
  check('SET accepted: it parses as a SET, its iss is the issuer, its signature verifies and its aud holds the lab\'s identifier', accepted === `accepted ${JSON.stringify(claims)}`, accepted)
  for (const [name, aud] of [
    ['an array holding the lab\'s identifier', [receiver]],
    ['an array holding the lab\'s identifier among others', ['https://other.example.com', receiver]],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, header, { ...claims, aud }), context)
    check(`SET accepted: aud is ${name}`, result.startsWith('accepted '), result)
  }
  for (const typ of ['application/secevent+jwt', 'SECEVENT+JWT', 'Application/SecEvent+JWT']) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, { ...header, typ }, claims), context)
    check(`SET accepted: typ is ${typ}`, result.startsWith('accepted '), result)
  }
  const past = await setRejectedWith(signedSET(transmitter.privateKey, header, { ...claims, nbf: behind }), context)
  check('SET accepted: its nbf has passed', past.startsWith('accepted '), past)

  for (const [name, typ] of [
    ['absent', undefined],
    ['JWT', 'JWT'],
    ['secevent', 'secevent'],
    ['of another media type tree', 'text/secevent+jwt'],
    ['secevent+jwt with a parameter', 'secevent+jwt;v=1'],
    ['empty', ''],
    ['not a string', 7],
    ['an array holding secevent+jwt', ['secevent+jwt']],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, { ...header, typ }, claims), context)
    check(`SET rejected: typ is ${name}`, result === 'invalid_request, OpenID SSF 1.0 Section 4.1.1', result)
  }
  for (const [name, extra, reference] of [
    ['a sub claim', { sub: 'alice@example.com' }, 'OpenID SSF 1.0 Section 4.1.2'],
    ['a sub claim that is null', { sub: null }, 'OpenID SSF 1.0 Section 4.1.2'],
    ['an exp claim that is ahead', { exp: ahead }, 'OpenID SSF 1.0 Section 4.1.7'],
    ['an exp claim that has passed', { exp: behind }, 'OpenID SSF 1.0 Section 4.1.7'],
    ['an exp claim that is null', { exp: null }, 'OpenID SSF 1.0 Section 4.1.7'],
    ['an nbf that is ahead', { nbf: ahead }, 'RFC 7519 Section 4.1.5'],
    ['an nbf that is not a number', { nbf: String(behind) }, 'RFC 7519 Section 4.1.5'],
    ['an nbf that is null', { nbf: null }, 'RFC 7519 Section 4.1.5'],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, header, { ...claims, ...extra }), context)
    check(`SET rejected: it holds ${name}`, result === `invalid_request, ${reference}`, result)
  }

  // RFC 8417 has jti, events and iat in every SET. A claim given as undefined
  // is left out of the SET.
  const payload = { event_timestamp: 1520364019 }
  for (const [name, extra, reference] of [
    ['no jti', { jti: undefined }, 'RFC 8417 Section 2.2'],
    ['an empty jti', { jti: '' }, 'RFC 7519 Section 4.1.7'],
    ['a jti that is a number', { jti: 7 }, 'RFC 7519 Section 4.1.7'],
    ['a jti that is null', { jti: null }, 'RFC 7519 Section 4.1.7'],
    ['no events', { events: undefined }, 'RFC 8417 Section 2'],
    ['events with no member', { events: {} }, 'RFC 8417 Section 2'],
    ['events that is an array', { events: [payload] }, 'RFC 8417 Section 2'],
    ['events that is a string', { events: eventType }, 'RFC 8417 Section 2'],
    ['events that is null', { events: null }, 'RFC 8417 Section 2'],
    ['an event identifier that is no URI', { events: { 'session-revoked': payload } }, 'RFC 8417 Section 1.2'],
    ['an event payload that is a string', { events: { [eventType]: 'revoked' } }, 'RFC 8417 Section 2.2'],
    ['an event payload that is an array', { events: { [eventType]: [] } }, 'RFC 8417 Section 2.2'],
    ['an event payload that is null', { events: { [eventType]: null } }, 'RFC 8417 Section 2.2'],
    ['no iat', { iat: undefined }, 'RFC 8417 Section 2.2'],
    ['an iat that is a string', { iat: '1520364019' }, 'RFC 7519 Section 4.1.6'],
    ['an iat that is null', { iat: null }, 'RFC 7519 Section 4.1.6'],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, header, { ...claims, ...extra }), context)
    check(`SET rejected: it has ${name}`, result === `invalid_request, ${reference}`, result)
  }
  for (const [name, extra] of [
    ['an empty event payload', { events: { [eventType]: {} } }],
    ['a URN as the event identifier', { events: { 'urn:example:event:unknown': {} } }],
    ['an iat of long ago', { iat: 1 }],
    ['an iat a second ago', { iat: Math.floor(Date.now() / 1000) - 1 }],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, header, { ...claims, ...extra }), context)
    check(`SET accepted: it has ${name}`, result.startsWith('accepted '), result)
  }
  const unsignedFirst = await setRejectedWith(signedSET(another.privateKey, header, { ...claims, jti: undefined, iss: 'https://other.example.com' }), context)
  check('JWT with no jti is rejected for that before its iss is compared', unsignedFirst === 'invalid_request, RFC 8417 Section 2.2', unsignedFirst)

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
  for (const [name, iss] of [
    ['another host', 'https://other.example.com'],
    ['the issuer with a terminating slash', `${issuer}/`],
    ['absent', ''],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, header, claims), { ...context, stream: { ...context.stream, iss } })
    check(`SET rejected: the iss of the stream's configuration is ${name}`, result === 'invalid_issuer, OpenID SSF 1.0 Section 4.1.6', result)
  }

  const tampered = signedSET(transmitter.privateKey, header, claims).split('.')
  tampered[1] = Buffer.from(JSON.stringify({ ...claims, sub_id: { format: 'email', email: 'mallory@example.com' } })).toString('base64url')
  for (const [name, set, withKeys] of [
    ['it is signed by a key that is not the Transmitter\'s', signedSET(another.privateKey, header, claims), keys],
    ['its payload was changed after signing', tampered.join('.'), keys],
    ['its signature is empty', signedSET(transmitter.privateKey, header, claims, ''), keys],
    ['it is unsecured (alg none)', signedSET(transmitter.privateKey, { ...header, alg: 'none' }, claims, ''), keys],
    ['its alg is HS256', signedSET(transmitter.privateKey, { ...header, alg: 'HS256' }, claims), keys],
    ['its header has no alg', signedSET(transmitter.privateKey, { typ: 'secevent+jwt', kid: 'current' }, claims), keys],
    ['its header has no kid', signedSET(transmitter.privateKey, { typ: 'secevent+jwt', alg: 'RS256' }, claims), keys],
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

  for (const [name, aud] of [
    ['another Receiver', 'https://other.example.com/web'],
    ['the lab\'s identifier with a terminating slash', `${receiver}/`],
    ['the lab\'s identifier in another case', receiver.toUpperCase()],
    ['an array that does not hold the lab\'s identifier', ['https://one.example.com', 'https://two.example.com']],
    ['an empty array', []],
    ['absent', undefined],
    ['a number', 1],
  ]) {
    const result = await setRejectedWith(signedSET(transmitter.privateKey, header, { ...claims, aud }), context)
    check(`SET rejected: aud is ${name}`, result === 'invalid_audience, RFC 8935 Section 2', result)
  }
  // The stream's aud is not what a SET is compared with: a stream that names
  // another Receiver as well does not make that Receiver's SETs the lab's.
  const others = await setRejectedWith(
    signedSET(transmitter.privateKey, header, { ...claims, aud: 'https://other.example.com/web' }),
    { ...context, stream: { ...context.stream, aud: ['https://other.example.com/web', receiver] } }
  )
  check('SET rejected: aud is another value of the stream\'s aud', others === 'invalid_audience, RFC 8935 Section 2', others)

  // A SET that fails more than one check is reported with the first that fails.
  const first = await setRejectedWith(signedSET(another.privateKey, header, { ...claims, iss: 'https://other.example.com', aud: 'https://other.example.com/web' }), context)
  check('SET naming another issuer is rejected for its iss before its signature is verified', first === 'invalid_issuer, OpenID SSF 1.0 Section 7.2.4', first)
  const untyped = await setRejectedWith(signedSET(another.privateKey, { ...header, typ: 'JWT' }, { ...claims, iss: 'https://other.example.com' }), context)
  check('JWT that is not typed as a SET is rejected for its typ before its iss is compared', untyped === 'invalid_request, OpenID SSF 1.0 Section 4.1.1', untyped)
  const early = await setRejectedWith(signedSET(another.privateKey, header, { ...claims, nbf: ahead }), context)
  check('SET with an nbf ahead that the Transmitter did not sign is rejected for its signature', early === 'invalid_key, RFC 8935 Section 2', early)
}

// RFC 8936 Section 2.2: "The default value is "false", which indicates the
// request is to be treated as an HTTP long poll, per Section 2 of [RFC6202]."
// Section 2.4.2: "If the poll needs to return immediately, then
// "returnImmediately" MUST also be present with the value "true"." The lab
// waits for no SET in any request, so each carries the member.
function verifyPollRequests() {
  const poll = JSON.stringify(pollRequest())
  check('poll request asks for an immediate response', poll === '{"maxEvents":10,"returnImmediately":true}', poll)

  const acknowledged = JSON.stringify(acknowledgementRequest(['jti-1', 'jti-2']))
  check(
    'acknowledge-only request carries returnImmediately true with maxEvents 0',
    acknowledged === '{"ack":["jti-1","jti-2"],"maxEvents":0,"returnImmediately":true}',
    acknowledged
  )

  const report = { err: 'invalid_key', description: 'SET rejected: its signature does not verify' }
  const reported = JSON.stringify(acknowledgementRequest(['jti-1'], { 'jti-2': report }))
  check(
    'request that reports a SET error carries returnImmediately true with maxEvents 0',
    reported === `{"ack":["jti-1"],"setErrs":{"jti-2":${JSON.stringify(report)}},"maxEvents":0,"returnImmediately":true}`,
    reported
  )

  const refused = JSON.stringify(acknowledgementRequest([], { 'jti-2': report }))
  check(
    'request that acknowledges no SET carries no ack member',
    refused === `{"setErrs":{"jti-2":${JSON.stringify(report)}},"maxEvents":0,"returnImmediately":true}`,
    refused
  )
}

verifyConfigurationUrl()
verifyValidation()
verifyStream()
await verifySET()
verifyPollRequests()

console.log(`\n${checksRun} checks run, ${failures.length} failure(s).`)
if (failures.length > 0) {
  console.log(`Failed: ${failures.join(', ')}`)
  process.exit(1)
}
