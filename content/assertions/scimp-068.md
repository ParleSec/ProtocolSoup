---
id: scimp-068
name: A replace with no path gives the attributes to replace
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
    sections: ["3.5.2.3"]
assertion_text: >-
  If the "path" parameter is omitted, the target is assumed to be the resource
  itself. In this case, the "value" attribute SHALL contain a list of one or
  more attributes that are to be replaced.
summary: A PATCH replace with no path targets the resource itself, and its value lists the attributes to replace.
aliases:
  - PATCH without a path
  - replace with no path
  - invalidValue
  - PATCH value object
---
## What this requires

RFC 7644 Section 3.5.2.3: "If the "path" parameter is omitted, the target is assumed to be the resource itself. In this case, the "value" attribute SHALL contain a list of one or more attributes that are to be replaced."

The list is a JSON object whose members are attribute names and their new values, as in the RFC's example with `emails` and a nickname. Section 3.5.2 allows the short form: "The "path" attribute is OPTIONAL for "add" and "replace" and is REQUIRED for "remove" operations." Only the attributes named are replaced. The introduction to that example says "Note that other attributes are unaffected." A `value` that names no attributes, such as a string, gives the service provider nothing to act on. Table 9 has `invalidValue` for a value that "was not compatible with the operation or attribute type".

## Why it exists

With no path, the names of the target attributes have to come from somewhere, and `value` is the only member left. The rule puts them there. It also separates this operation from PUT: the target is the resource, but the resource is not swapped for the value. A client can change several attributes in one operation and leave the rest alone.

## What non-compliance looks like

A client sends a `replace` with no path and a value of `{"displayName":"Alpha Two"}`. A service provider that reads the target literally stores the value as the whole User, and the emails and name are lost. One that insists on a path answers 400 `noTarget`, and the client has to split the change into one operation per attribute. In the other direction, a client sends a bare string with no path, and a service provider that answers 200 without changing anything hides the client's fault.

## How ProtocolSoup tests it

`applyPatchOperation` in `patch.go` handles an operation with no path. It requires `value` to be a JSON object, answers anything else with 400 `invalidValue`, and passes each member to `setAttribute` as if it had been named by a path. The attributes of a schema extension may come as one object under the extension's URI. A `replace` whose value is an empty object names no attribute, and is refused with 400 `invalidValue` too.

`TestPatchOperations` sends a `replace` with no path whose value has `displayName` and `nickName`, and asserts 200 and a User with both new values. `TestPatchRequestMustBeWellFormed` sends eighteen malformed PATCH requests. Two are a `replace` with no path, one with the string `Principal` as its value and one with an empty object, and the test asserts 400 `invalidValue` for both.

The captured passing exchange is `replace-without-a-path`. The conformance client sends a PATCH to a User it created with a `replace` operation that has no path. Its value is a JSON object that lists `displayName` and `nickName`, and the User the service provider returns has both. The captured failing exchange is `replace-without-a-path-or-attributes`. The client sends a `replace` operation that has no path and a string as its value, and the service provider answers 400 with the `scimType` `invalidValue`. In both, the token request and the requests that create and delete the User are not recorded.
