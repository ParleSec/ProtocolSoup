---
id: scimp-021
name: An attribute a resource type lacks has no value in a filter
protocols:
  - scim
use_cases:
  - user-provisioning
actors:
  - scim-service-provider
patterns:
  - back-channel
problem_domains:
  - provisioning
normative_level: SHALL
normative_anchors:
  - rfc: RFC 7644
    sections: ["3.4.2.1"]
assertion_text: >-
  For filtered attributes that are not part of a particular resource type, the
  service provider SHALL treat the attribute as if there is no attribute
  value.
summary: In a query over several resource types, a filter treats an attribute that a resource's type does not define as having no value.
aliases:
  - undefined attribute in a filter
  - userName pr on a Group
  - filter across resource types
  - attribute not in the schema
---
## What this requires

RFC 7644 Section 3.4.2.1: "For filtered attributes that are not part of a particular resource type, the service provider SHALL treat the attribute as if there is no attribute value."

The paragraph is about endpoints that cover more than one resource type, such as the server root, and it gives the consequence: "For example, a presence or equality filter for an undefined attribute evaluates to false." So `userName pr` is false for a Group, and `userName eq "bjensen"` is false for a Group. The filter is still valid and is still applied to every resource. The Group is not an error, and it is not skipped before the rest of the expression has been evaluated.

## Why it exists

A query to the root applies one filter to resources that do not share a schema. Almost any useful filter names an attribute that one of the types lacks. If a missing attribute made the filter invalid, a root query could use only common attributes such as `id` and `meta`. If it made the resource drop out, `userName eq "bjensen" or displayName eq "Tour Guides"` would lose the Group, although its second half is true for it. Treating the attribute as empty gives each operator a defined result, and `and`, `or` and `not` then work as they do elsewhere.

## What non-compliance looks like

A client sends to the Base URI a filter for the User `bjensen` or the Group `Tour Guides`. The service provider checks the filter against the Group schema, finds no `userName` there, and answers 400 `invalidFilter`, so the client gets neither resource. Another service provider skips every resource that lacks an attribute in the filter. A query for `not (userName pr)`, meant to find everything that is not a User, comes back empty with 200, and the client believes there are no Groups.

## How ProtocolSoup tests it

`matchResource` in `filter.go` evaluates the filter against each resource with the schema of that resource's own type. When a path names an attribute the type does not define, the lookup returns no definition and no values. `evalFilter` then takes `pr` as false and a comparison with a value as false, except `ne`, which is true because there is no equal value.

`TestQueryEndpoints` sends to `/scim/v2/.search` a filter that joins a `displayName` condition and a `userName` condition with `or`, and gets a Group and a User. The Group has no `userName` and matches on the other half. The same filter sent to `/Groups/.search` returns the Group and is not refused. `TestFilterOperators` covers an attribute that no type defines. On `/Users`, `shoeSize eq "9"` and `shoeSize pr` are each answered 200 with no matches.

The captured passing exchange is `attribute-of-another-resource-type`. The conformance client acts as a provisioning client with an access token for the seeded SCIM client. It created a Group. It sends two queries to the Base URI for the Group's `displayName`: one adds `and not (userName pr)` and returns the Group, the other adds `and userName pr` and returns nothing. `userName` is no attribute of a Group, so it has no value there. The token request, the set-up and the clean-up are not recorded. There is no captured failing exchange: the requirement says what the service provider accepts or does, and no request a client sends is refused under it.
