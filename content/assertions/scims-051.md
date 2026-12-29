---
id: scims-051
name: ServiceProviderConfig says whether sorting is supported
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
  sort A complex type that specifies Sort configuration options. REQUIRED.
  supported A Boolean value specifying whether or not sorting is supported.
  REQUIRED.
summary: ServiceProviderConfig has a sort attribute whose Boolean supported tells a client whether sortBy and sortOrder order the results.
aliases:
  - sort.supported
  - sortBy
  - sortOrder
  - ServiceProviderConfig sort
---
## What this requires

RFC 7643 Section 5 defines the attribute and its one sub-attribute: "sort A complex type that specifies Sort configuration options. REQUIRED. supported A Boolean value specifying whether or not sorting is supported. REQUIRED."

Sorting itself is a choice, and RFC 7644 Section 3.4.2.3 says so and points back to this attribute: "Sort is OPTIONAL. Clients MAY discover sort capability by looking at the "sort" attribute of the service provider configuration (see Section 4)." The attribute is not a choice. A service provider that does not sort returns `sort` with `supported` set to `false`. One that returns `true` honours the `sortBy` and `sortOrder` parameters of a query.

## Why it exists

A client cannot tell from a response whether it was sorted. RFC 7644 Section 3.4.2 says a service provider SHOULD ignore query parameters it does not recognize, so one that knows nothing of `sortBy` answers 200 with the resources in whatever order it holds them. For a short list the order may even look right by accident. The declaration lets the client decide in advance: rely on the order, or retrieve the resources and sort them itself.

## What non-compliance looks like

A service provider leaves `sort` out of its configuration and ignores `sortBy`. A client asks for the Users by `meta.lastModified` in descending order and reads only the first page, expecting the latest changes there. It gets the oldest Users, processes them again and misses the changes. A service provider that returns `true` but sorts only within a page misleads the client in the same way, because each page looks sorted and the list as a whole is not.

## How ProtocolSoup tests it

`GetServiceProviderConfig` in `discovery.go` sets `sort.supported` to `true`. The sorting is done by the `sort` method in `query.go`, which orders all matching resources before the page is cut from them.

`TestServiceProviderConfigAttributes` sends a GET to `/scim/v2/ServiceProviderConfig`, asserts 200, and asserts that `sort.supported` is a JSON Boolean. `TestServiceProviderConfigNamesWhatIsSupported` retrieves the same document and asserts that the value is `true`. `TestSorting` shows that the declaration holds. It queries three Users in eight ways and asserts the order each time: ascending when no `sortOrder` is given, descending, by a case-insensitive `displayName`, by `name.givenName` with the User who has none last when ascending and first when descending, by the multi-valued `emails`, by `meta.created`, and by `nickName`, which none of them has. A `sortOrder` of `sideways` is answered 400.

The captured passing exchange is `sort-option`. The conformance client sends a GET to `/ServiceProviderConfig`, and the response has a `sort` attribute with a Boolean `supported`. The token request is not recorded, and the access token is revoked afterwards. There is no captured failing exchange: the requirement says what the service provider returns, so no request a client sends is refused under it.
