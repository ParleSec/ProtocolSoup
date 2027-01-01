# Use the ProtocolSoup Wallet Harness

This origin ({{ORIGIN}}) is an OID4VCI issuer client and OID4VP holder. It is not Looking Glass and not an MCP server. MCP is {{SITE}}/mcp and is read-only catalog/decode; it does not drive this wallet.

Human UI: {{ORIGIN}}/
Machine recipes: {{ORIGIN}}/llms-full.txt (this file)
Runtime contract: {{DOCS}}
Reviewed template: https://github.com/ParleSec/ProtocolSoup/blob/master/backend/cmd/walletharness/agent-skills/use-wallet-harness.md

The skills index at {{ORIGIN}}/.well-known/agent-skills/index.json publishes a `sha256` digest of the exact bytes served for this artifact (after origin substitution). Pin the git SHA of the template, or verify the served digest, before ingesting it.

## Capabilities

- Issue `mso_mdoc` and SD-JWT VC credentials from a live issuer.
- Present stored credentials to a live verifier (`direct_post` / `direct_post.jwt`, including HAIP).
- Isolate demo runs with `X-Wallet-Session` on API calls. The browser UI uses an HttpOnly cookie instead. Looking Glass runs also accept `looking_glass_session_id` in the JSON body.
- Return the current store as JSON from `GET {{ORIGIN}}/api/session`.

QR scanning and `openid4vp://` / `openid-credential-offer://` deeplinks are human handoffs. Agents use the HTTP surface below.

`GET {{ORIGIN}}/authorize` is an OID4VP protocol hop for a live Authorization Request: a `client_id` with a `request_uri`, or the parameters of an unsigned `redirect_uri` request. It is not a documentation page.

## Protocol artifacts

This file is first-party. It does not contain live offers, request objects, or credentials. Those are returned by the JSON APIs below as the wallet received and stored them.

## Health

    GET {{ORIGIN}}/health

JSON `{"status":"ok"}`. Optional `commit` is the deployed source SHA.

## Issue a credential (OID4VCI)

Bootstrap against the configured ProtocolSoup issuer:

    POST {{ORIGIN}}/api/issue
    Content-Type: application/json
    X-Wallet-Session: {opaque-id}

    {
      "credential_format": "mso_mdoc",
      "credential_configuration_id": "MobileDrivingLicenceMsoMdoc"
    }

Omitted `credential_format` uses the wallet default (`mso_mdoc`). A named `credential_configuration_id` is requested as named; with only a format, the wallet picks a configuration of that format from the issuer's metadata. `force_issue: true` mints a new credential when the session already has one.

Redeem an offer (Looking Glass pre-authorized path):

    POST {{ORIGIN}}/api/import
    Content-Type: application/json
    X-Wallet-Session: {opaque-id}

    {
      "offer": "openid-credential-offer://?credential_offer=...",
      "tx_code": "optional",
      "looking_glass_session_id": "optional-lg-session"
    }

Exactly one of `offer`, `credential`, `credential_issuer`, or `discovery_url`+`resource_endpoint`+`scope`.

A successful import returns the stored credential plus `_protocol_exchanges` (wallet-to-issuer HTTP hops) and `_looking_glass_events`. An `authorization_code` grant includes `authorization_url`; after the End-User authorizes, the authorization server redirects to `GET {{ORIGIN}}/api/oid4vci/callback`. Deliver that redirect yourself with `Accept: application/json` to receive the stored credential and the `_protocol_exchanges` of the Token and Credential Requests instead of the browser redirect.

Refresh a held Credential with the Refresh Token its issuance returned (OpenID4VCI 1.0 Section 14.5):

    POST {{ORIGIN}}/api/refresh
    {"credential_id": "optional; defaults to the active credential"}

Without a Refresh Token for that Credential the wallet answers 400; reissue it with `/api/import` instead.

HAIP configurations require attester JWKs on this process. Without them import returns HTTP 400 with `error` `invalid_request` explaining that the configuration requires HAIP attestation material.

## Present a credential (OID4VP)

One-click submit (Looking Glass / automation):

    POST {{ORIGIN}}/submit
    Content-Type: application/json

    {
      "request_id": "{verifier-request-id}",
      "request": "{signed-request-jwt-or-omit-if-request_uri-already-resolved}",
      "mode": "one_click",
      "looking_glass_session_id": "optional-lg-session"
    }

`mode=one_click` bootstraps a matching credential if the store has no DCQL match, builds the presentation, and POSTs to the verifier `response_uri`. For `direct_post.jwt` the wallet encrypts the Authorization Response.

A request under the `redirect_uri` Client Identifier Prefix is not signed (OpenID4VP 1.0 Section 5.9.3) and has no request object. Send it as `"openid4vp_uri": "openid4vp://authorize?..."` in place of `request`, with the Authorization Request parameters in the query.

Stepwise alternative: `mode=stepwise` with `step` of `bootstrap`, `issue_credential`, `build_presentation`, or `submit_response`.

Resolve then present (wallet UI path):

    POST {{ORIGIN}}/api/resolve
    {"request_uri": "https://verifier.example/request/...", "request_uri_method": "post"}

    POST {{ORIGIN}}/api/present
    {"request_id": "...", "approve_external_trust": false}

Decline in place of presenting:

    POST {{ORIGIN}}/api/decline
    {"request_uri": "https://verifier.example/request/..."}

`/api/decline` is the only route that returns an error to the verifier (OpenID4VP 1.0 Sections 8.5 and 15.1). It posts `error=access_denied` and `state` to `response_uri`, or the request's own error (`invalid_request`, `invalid_scope`, `invalid_transaction_data`, `unsupported_response_type`) when the wallet refused the request. `authorization_error_response` reports what was sent and the verifier's answer. A 400 from `/api/resolve`, `/api/preview`, `/api/present` or `/submit` that carries `authorization_error_response` with `"awaiting_end_user": true` names the error the wallet holds: nothing has been sent, and `/api/decline` sends it.

`/api/resolve`, `/api/preview`, `/api/present`, `/api/decline`, and `/submit` return `_protocol_exchanges`: the wallet's own record of each HTTP hop it made for the call, such as the request object retrieval and the Authorization Response POST to `response_uri`. Error responses carry them too, so a refusal includes the exchange that caused it.

When the verifier's Response Endpoint returns a `redirect_uri` (OpenID4VP 1.0 Section 8.2), `/api/present`, `/api/decline` and `/submit` return it as `redirect_uri`, as received, with `wallet_redirect_path`. `GET {{ORIGIN}}<wallet_redirect_path>` answers once with `303 See Other` and the URI in `Location`; send the user agent there, or open `redirect_uri` in the user agent that started the request. A value that is not an absolute URI has no redirect, and `redirect_uri_not_followed` gives the reason. The verifier's reply is in `upstream_body` as it was received.

## Errors

API errors are JSON objects with a stable `error` token and a prose `error_description`. They are not RFC 9457 Problem Details. Common tokens: `invalid_request`, `invalid_request_object` (a request object the wallet cannot verify, RFC 9101 Section 6.2), `method_not_allowed`, `server_error`, `wallet_submission_failed`. This origin does not currently send `Retry-After` or advertise a published rate-limit.

## Related hosts

- Looking Glass: {{SITE}}/looking-glass
- Protocol catalog: {{SITE}}/api/protocols
- Site llms.txt: {{SITE}}/llms.txt
- Docs llms.txt: https://docs.protocolsoup.com/llms.txt
- Agent skills on the main site: {{SITE}}/.well-known/agent-skills/index.json
- This host does not serve `/mcp`.
