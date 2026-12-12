import type { CodeExample } from './index'

export const OID4VCI_EXAMPLES: Record<string, CodeExample> = {
  'oid4vci-pre-authorized': {
    language: 'javascript',
    label: 'JavaScript (Wallet Flow)',
    code: `// OID4VCI Pre-Authorized Code Flow (OpenID4VCI 1.0)
// 1) Create a credential offer (issuer-side helper endpoint).
//    Omitting credential_configuration_ids selects the default and lead
//    configuration: the ISO/IEC 18013-5 mobile driving licence (mso_mdoc).
//    To request SD-JWT VC instead, pass ['UniversityDegreeCredential'].
const offerResponse = await fetch('/oid4vci/offers/pre-authorized', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    credential_configuration_ids: ['MobileDrivingLicenceMsoMdoc'],
    tx_code_required: false,
  }),
}).then(r => r.json());

// offerResponse includes:
// - credential_offer_uri
// - pre_authorized_code
// - offer_id
// - wallet_user_id (the Mock IdP user id the credential is issued about)

// 2) Resolve credential offer by reference
const credentialOffer = await fetch(offerResponse.credential_offer_uri)
  .then(r => r.json());

// 3) Exchange pre-authorized code for an access token
const tokenResponse = await fetch('/oid4vci/token', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
    'pre-authorized_code': offerResponse.pre_authorized_code,
  }),
}).then(r => r.json());

const nonceResponse = await fetch('/oid4vci/nonce', {
  method: 'POST',
  headers: { 'Authorization': 'Bearer ' + tokenResponse.access_token },
}).then(r => r.json());

// 4) Build proof JWT bound to c_nonce and issuer audience.
//    mso_mdoc binds an EC P-256 device key via an ES256 proof; the issuer
//    copies cnf.jwk into the MSO deviceKeyInfo.deviceKey. (SD-JWT VC and the
//    JOSE formats accept any wallet-supported algorithm, e.g. RS256.)
//    The token request above sent no client_id, so the proof carries no iss:
//    OID4VCI 1.0 Appendix F.1, "This claim MUST be omitted if the access token
//    authorizing the issuance call was obtained from a Pre-Authorized Code Flow
//    through anonymous access to the token endpoint."
const proofJWT = await createOID4VCIProofJWT({
  audience: window.location.origin + '/oid4vci',
  nonce: nonceResponse.c_nonce,
  typ: 'openid4vci-proof+jwt',
  alg: 'ES256',
});

// 5) Request credential
const credentialResponse = await fetch('/oid4vci/credential', {
  method: 'POST',
  headers: {
    'Authorization': 'Bearer ' + tokenResponse.access_token,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({
    credential_configuration_id: 'MobileDrivingLicenceMsoMdoc',
    proofs: { jwt: [proofJWT] },
  }),
}).then(r => r.json());

// Immediate issuance response (mso_mdoc is base64url-encoded CBOR IssuerSigned):
// {
//   "credentials": [{ "credential": "<base64url-CBOR-IssuerSigned>" }],
//   "notification_id": "..."
// }`,
  },

  'oid4vci-pre-authorized-tx-code': {
    language: 'javascript',
    label: 'JavaScript (tx_code Variant)',
    code: `// OID4VCI Pre-Authorized + tx_code (OpenID4VCI 1.0 §6.1)
// When credential offer grant includes tx_code object, token request MUST include tx_code.

const offer = await fetch('/oid4vci/offers/pre-authorized', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    tx_code_required: true,
    credential_configuration_ids: ['UniversityDegreeCredential'],
  }),
}).then(r => r.json());

// In this implementation, tx_code is delivered OOB for demo use.
const outOfBandTxCode = offer.tx_code_oob_value; // e.g. "123456"

const token = await fetch('/oid4vci/token', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
    'pre-authorized_code': offer.pre_authorized_code,
    tx_code: outOfBandTxCode,
  }),
}).then(r => r.json());

if (token.error) {
  // invalid_request if tx_code is missing, invalid_grant if it is wrong
  // (OID4VCI 1.0 Section 6.3)
  throw new Error(token.error_description || token.error);
}`,
  },

  'oid4vci-deferred-issuance': {
    language: 'javascript',
    label: 'JavaScript (Deferred Issuance)',
    code: `// OID4VCI Deferred Issuance
// Credential endpoint returns transaction_id first, then wallet polls deferred endpoint.

const offer = await fetch('/oid4vci/offers/pre-authorized/deferred', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    credential_configuration_ids: ['UniversityDegreeCredential'],
  }),
}).then(r => r.json());

const token = await fetch('/oid4vci/token', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
    'pre-authorized_code': offer.pre_authorized_code,
  }),
}).then(r => r.json());

const nonce = await fetch('/oid4vci/nonce', {
  method: 'POST',
  headers: { 'Authorization': 'Bearer ' + token.access_token },
}).then(r => r.json());

// No iss: the access token came from anonymous access to the token endpoint
// (OID4VCI 1.0 Appendix F.1).
const proofJWT = await createOID4VCIProofJWT({
  audience: window.location.origin + '/oid4vci',
  nonce: nonce.c_nonce,
  typ: 'openid4vci-proof+jwt',
  alg: 'RS256',
});

const initial = await fetch('/oid4vci/credential', {
  method: 'POST',
  headers: {
    'Authorization': 'Bearer ' + token.access_token,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({
    credential_configuration_id: 'UniversityDegreeCredential',
    proofs: { jwt: [proofJWT] },
  }),
}).then(r => r.json());

// Deferred Credential Response from the Credential Endpoint (HTTP 202):
// { "transaction_id": "...", "interval": 3 }
const transactionID = initial.transaction_id;
if (!transactionID) throw new Error('Expected transaction_id for deferred flow');
let interval = initial.interval;

while (true) {
  // OID4VCI 1.0 Section 8.3: wait at least interval seconds before each request.
  await new Promise(resolve => setTimeout(resolve, interval * 1000));

  const poll = await fetch('/oid4vci/deferred_credential', {
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + token.access_token,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ transaction_id: transactionID }),
  });
  const body = await poll.json();

  if (poll.status === 200) {
    // Issued: { "credentials": [{ "credential": "..." }], "notification_id": "..." }
    break;
  }
  if (poll.status !== 202) {
    // For example invalid_transaction_id (OID4VCI 1.0 Section 9.3).
    throw new Error(body.error_description || body.error);
  }
  // Still pending (HTTP 202): the same transaction_id and a new interval.
  interval = body.interval;
}`,
  },
}
