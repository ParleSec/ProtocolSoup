import type { CodeExample } from './index'

export const OID4VP_EXAMPLES: Record<string, CodeExample> = {
  'oid4vp-direct-post': {
    language: 'javascript',
    label: 'JavaScript (Verifier + Wallet Callback)',
    code: `// OID4VP DCQL + direct_post (OpenID4VP 1.0)
// 1) Verifier creates authorization request with a DCQL query.
//    The default/canonical request targets the ISO/IEC 18013-5 mDL (mso_mdoc);
//    omitting dcql_query (and scope) selects it. SD-JWT VC and the W3C formats
//    remain selectable by naming them in an explicit dcql_query.
const createRequest = await fetch('/oid4vp/request/create', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    response_mode: 'direct_post',
    response_uri: window.location.origin + '/oid4vp/response',
    dcql_query: {
      credentials: [
        {
          id: 'mdl',
          format: 'mso_mdoc',
          meta: { doctype_value: 'org.iso.18013.5.1.mDL' },
          claims: [
            { path: ['org.iso.18013.5.1', 'family_name'] },
            { path: ['org.iso.18013.5.1', 'document_number'] },
          ],
        },
      ],
    },
  }),
}).then(r => r.json());

// With no client_id_prefix the verifier uses the x509_hash Client Identifier
// Prefix: client_id is "x509_hash:" followed by the hash of the certificate
// that signs the request (OpenID4VP 1.0 Section 5.9.3). createRequest includes
// request_id, state, nonce, client_id, request (the signed Request Object) and
// request_uri, where the wallet fetches it. It also includes transaction_id,
// which is in nothing the wallet is sent: keep it in the session that created
// the request (OpenID4VP 1.0 Section 14.3.3).

// 2) Hand the request to the wallet by reference (RFC 9101 Section 5.2). The
//    URI is short enough for a QR code (OpenID4VP 1.0 Section 5.7).
const authorizationRequest = new URL('openid4vp://authorize');
authorizationRequest.search = new URLSearchParams({
  client_id: createRequest.client_id,
  request_uri: createRequest.request_uri,
}).toString();

// 3) Wallet submits vp_token + state to response_uri
await fetch(createRequest.response_uri, {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({
    state: createRequest.state,
    vp_token: walletGeneratedVPToken,
  }),
});

// 4) Verifier frontend reads the policy decision with its transaction_id
const result = await fetch('/oid4vp/result', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ transaction_id: createRequest.transaction_id }),
}).then(r => r.json());

// result.status: "pending" | "completed"
// result.result.policy: { allowed, code, message, reasons, reason_codes }`,
  },

  'oid4vp-direct-post-jwt': {
    language: 'typescript',
    label: 'TypeScript (direct_post.jwt)',
    code: `// OID4VP direct_post.jwt (OpenID4VP 1.0 §8.3, §8.3.1)
// Wallet sends "response": an unsigned, encrypted JWT whose payload is the
// Authorization Response parameters (vp_token and state).
import * as jose from 'jose';

const createRequest = await fetch('/oid4vp/request/create', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    response_mode: 'direct_post.jwt',
    response_uri: window.location.origin + '/oid4vp/response',
    dcql_query: {
      credentials: [
        {
          id: 'university_degree',
          format: 'dc+sd-jwt',
          meta: { vct_values: ['https://protocolsoup.com/credentials/university_degree'] },
          claims: [{ path: ['degree'] }],
        },
      ],
    },
  }),
}).then(r => r.json());

// The request object's client_metadata carries the Verifier's ephemeral
// ECDH-ES key in jwks and the content encryption algorithms it accepts in
// encrypted_response_enc_values_supported.
const requestObject = jose.decodeJwt(createRequest.request);
const verifierKey = requestObject.client_metadata.jwks.keys[0];
const enc = requestObject.client_metadata.encrypted_response_enc_values_supported[0];

// §8.3: the JWE alg equals the alg of the chosen key, and its kid is copied
// into the JWE header. The payload is a JSON object, not a signed JWT.
const encryptedResponse = await new jose.CompactEncrypt(
  new TextEncoder().encode(JSON.stringify({
    vp_token: { university_degree: [sdJwtWithKeyBinding] },
    state: createRequest.state,
  })),
)
  .setProtectedHeader({ alg: verifierKey.alg, enc, kid: verifierKey.kid, typ: 'JWT' })
  .encrypt(await jose.importJWK(verifierKey, verifierKey.alg));

// §8.3.1: the form carries only "response".
await fetch(createRequest.response_uri, {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ response: encryptedResponse }),
});

// Verifier decrypts with the key of this request, checks state, then verifies
// each Presentation in vp_token.

// Under the HAIP profile ("profile": "haip" at creation) the Response Endpoint
// answers with { redirect_uri } and the wallet redirects the user agent there
// (OpenID4VP 1.0 Section 8.2, HAIP 1.0 Section 5.1). Its fragment carries a
// response_code. The result is released to the transaction_id together with
// that Response Code (OpenID4VP 1.0 Section 14.2); without it the status is
// "awaiting_redirect". The verifier releases a result once, then invalidates
// the transaction_id (Section 13.3, step 10).
const responseCode = new URLSearchParams(window.location.hash.slice(1)).get('response_code');
const result = await fetch('/oid4vp/result', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    transaction_id: createRequest.transaction_id,
    response_code: responseCode,
  }),
}).then(r => r.json());

// A wallet can answer with an Authorization Error Response instead: error,
// error_description and state in place of vp_token (OpenID4VP 1.0 Section
// 8.5). The Response Endpoint answers it the same way, result.status is
// "authorization_error", and result.authorization_error holds the wallet's
// parameters.`,
  },
}
