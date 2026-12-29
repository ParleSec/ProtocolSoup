---
id: scims-050
name: ServiceProviderConfig says whether a password can be changed
protocols:
  - scim
use_cases:
  - user-provisioning
  - discovery
actors:
  - scim-service-provider
patterns:
  - back-channel
  - metadata-discovery
problem_domains:
  - provisioning
  - discovery
normative_level: REQUIRED
normative_anchors:
  - rfc: RFC 7643
    sections: ["5"]
assertion_text: >-
  changePassword A complex type that specifies configuration options related
  to changing a password. REQUIRED. supported A Boolean value specifying
  whether or not the operation is supported. REQUIRED.
summary: ServiceProviderConfig has a changePassword attribute whose Boolean supported tells a client whether it can change a password through SCIM.
aliases:
  - changePassword.supported
  - password change over SCIM
  - SCIM password sync
  - ServiceProviderConfig changePassword
---
## What this requires

RFC 7643 Section 5 defines the attribute and its one sub-attribute: "changePassword A complex type that specifies configuration options related to changing a password. REQUIRED. supported A Boolean value specifying whether or not the operation is supported. REQUIRED."

Every service provider returns `changePassword`, whether or not it lets a client change a password. The Boolean is a statement about behaviour. The User schema has a `password` attribute in either case, and Section 4.1.1 says of it: "This attribute is intended to be used as a means to set, replace, or compare (i.e., filter for equality) a password." A client therefore cannot conclude from the schema that a password it sends will take effect. It has to read this value.

## Why it exists

A client cannot read a password back to check it. The value is never returned, so a client that writes one and retrieves the User sees nothing either way. If the service provider discards the value, the response looks the same as if it had been stored. The declaration in the configuration is the only place where the client can learn the difference, and it can do so before it sends a secret to a party that has no use for it.

## What non-compliance looks like

A service provider copies its configuration from the example in the RFC, where `changePassword` is `true`, and has no code that changes a password. A client that synchronizes passwords sends one for each User, gets 200 every time and reports success. The Users then cannot sign in, or an old password that was meant to be replaced still works. Nothing in the client's log explains it. When the attribute is missing altogether, each client decides for itself what that means.

## How ProtocolSoup tests it

`GetServiceProviderConfig` in `discovery.go` sets `changePassword.supported` to `false`. ProtocolSoup drops the `password` attribute on input and never stores it, so a client cannot change a password here, and the configuration says so.

`TestServiceProviderConfigAttributes` sends a GET to `/scim/v2/ServiceProviderConfig`, asserts 200, and asserts that `changePassword.supported` is a JSON Boolean, as it does for the five other options. `TestServiceProviderConfigDoesNotClaimPasswordChange` checks the value. It calls `GetServiceProviderConfig` and fails if `changePassword.supported` is `true`. `TestServiceProviderConfigNamesWhatIsSupported` checks it in the response to a GET, where `changePassword.supported` is `false` and the five other options are `true`.

The captured passing exchange is `change-password-option`. The conformance client sends a GET to `/ServiceProviderConfig`, and the response has a `changePassword` attribute with a Boolean `supported`. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
