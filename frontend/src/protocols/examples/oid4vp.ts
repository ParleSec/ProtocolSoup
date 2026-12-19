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

// With no client_id_prefix the verifier uses the redirect_uri Client
// Identifier Prefix: client_id is "redirect_uri:" followed by response_uri.
// Such a request is not signed (OpenID4VP 1.0 Section 5.9.3), so there is
// no Request Object and no request_uri. createRequest includes request_id,
// state, nonce, client_id and authorization_request_parameters.

// 2) Hand the request to the wallet: its parameters go in the query of the
//    wallet's Authorization Endpoint URI. dcql_query and client_metadata are
//    already JSON-serialized strings (Section 5.1).
const authorizationRequest = new URL('openid4vp://authorize');
authorizationRequest.search = new URLSearchParams(
  createRequest.authorization_request_parameters,
).toString();

// 3) Wallet submits vp_token + state to response_uri
await fetch(createRequest.response_uri, {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({
    state: createRequest.state,
    vp_token: walletGeneratedVPToken,
  }),
});

// 4) Verifier checks policy decision
const result = await fetch('/oid4vp/result/' + createRequest.request_id)
  .then(r => r.json());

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
    // A signed request: the Request Object is returned in "request" and
    // served at request_uri.
    client_id_prefix: 'x509_san_dns',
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
// each Presentation in vp_token.`,
  },
}
