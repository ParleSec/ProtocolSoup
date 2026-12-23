---
id: oidc-097
name: Sign-in pages guard against request forgery and clickjacking
protocols:
  - oidc
use_cases:
  - user-login-via-own-idp
  - single-sign-on
actors:
  - identity-provider
  - relying-party
  - user-agent
patterns:
  - front-channel-redirect
problem_domains:
  - authentication
  - session-management
related_concepts:
  - id-token
normative_level: MUST
normative_anchors:
  - rfc: OIDC Core 1.0
    sections: ["3.1.2.3"]
assertion_text: >-
  When interacting with the End-User, the Authorization Server MUST employ
  appropriate measures against Cross-Site Request Forgery and Clickjacking
  as, described in Sections 10.12 and 10.13 of OAuth 2.0 [RFC6749].
summary: The pages an OpenID Provider shows the End-User cannot be framed, and their form is accepted only from the page itself.
aliases:
  - CSRF
  - Cross-Site Request Forgery
  - clickjacking
  - X-Frame-Options
  - frame-ancestors
  - Sec-Fetch-Site
---
## What this requires

Section 3.1.2.3: "When interacting with the End-User, the Authorization Server MUST employ appropriate measures against Cross-Site Request Forgery and Clickjacking as, described in Sections 10.12 and 10.13 of OAuth 2.0 [RFC6749]."

RFC 6749 Section 10.12 states the aim: "The authorization server MUST implement CSRF protection for its authorization endpoint and ensure that a malicious client cannot obtain authorization without the awareness and explicit consent of the resource owner." Section 10.13 names the usual measure against framing: "For most newer browsers, avoidance of iframes can be enforced by the authorization server using the (non-standard) "x-frame-options" header."

The requirement covers every page the OpenID Provider shows while it authenticates the End-User or asks for a decision, and the form those pages post back.

## Why it exists

The sign-in page is where the End-User's decision is taken. Another site can try to take that decision for them in two ways. It can post the page's form itself, from a hidden form on its own page, and let the browser attach the End-User's session cookie. Or it can load the page in an invisible frame over its own buttons, so that a click meant for the other site lands on Continue. Either way a Client ends up with tokens the End-User never knowingly approved.

## What non-compliance looks like

A sign-in page that renders inside any frame. A form handler that accepts a submission from any origin, so a page on another site can complete or cancel a login request the End-User never saw.

## How ProtocolSoup tests it

The sign-in and Continue pages are written in `userinfo.go` with the header fields `enduser_pages.go` sets: `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`, with `Cache-Control: no-store`. The form posts to the page's own origin. A submission the browser marks as coming from anywhere else, by `Sec-Fetch-Site` or, where a browser sends none, by an `Origin` that is not the OpenID Provider's, is answered `403` before anything in it is read. An Authentication Request posted to the same endpoint from a Client's site is not a form submission and is unaffected. `TestSignInPageIsNotFramedAndItsFormRefusesCrossSiteSubmission` reads the two header fields from the sign-in page, then posts the sign-in and the Cancel form three ways a browser would mark a forged one: from another site, from another origin of the same site, and with a foreign `Origin` and no `Sec-Fetch-Site`. Each is answered `403` with no redirect and no cookie. The page's own submission of the same login request is then answered with a code, and an Authentication Request posted from another site still gets the sign-in page. `TestEndUserPageGuardAcceptsItsOwnOriginBehindAProxy` covers a deployment behind a reverse proxy, where the `Host` header is the upstream's: the origin the pages are served from is accepted, another origin is refused.

The captured passing exchange is `sign-in-page-forbids-framing`: the conformance client sends public-app's Authentication Request as the End-User's user agent and the sign-in page comes back with both header fields. The failing one, `sign-in-form-posted-from-another-site`, posts the page's Cancel form, which carries no credentials, with `Sec-Fetch-Site: cross-site` and an `Origin` that is not the OpenID Provider's, and is answered `403` with no redirect.
