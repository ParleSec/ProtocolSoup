/**
 * Retrieval and validation of OpenID Provider configuration by the Looking
 * Glass client, which is the Relying Party in the OpenID Connect flows it
 * runs (OpenID Connect Discovery 1.0 Section 4).
 *
 * The client is configured with the Issuer of its provider. It retrieves the
 * configuration from that Issuer, and uses nothing from a configuration that
 * names another issuer.
 *
 * This file imports nothing, so the same code runs under plain Node:
 * npm run verify-oidc-client.
 */

/** Thrown when the client has no usable Issuer, or the configuration fails validation. */
export class ProviderConfigurationRejected extends Error {
  readonly reference: string

  constructor(message: string, reference: string) {
    super(message)
    this.name = 'ProviderConfigurationRejected'
    this.reference = reference
  }
}

/**
 * Returns the Issuer the client is configured with, or throws when the value
 * cannot be one. OpenID Connect Core 1.0 Section 1.2: "An Issuer Identifier is
 * a case-sensitive URL using the https scheme that contains scheme, host, and
 * optionally, port number and path components and no query or fragment
 * components." A provider run without TLS on a development host identifies
 * itself with an http URL, so the scheme is left to the provider.
 */
export function configuredIssuer(issuer: string | undefined): string {
  const value = issuer ?? ''
  let parsed: URL | null
  try {
    parsed = new URL(value)
  } catch {
    parsed = null
  }
  const usable =
    parsed !== null &&
    (parsed.protocol === 'https:' || parsed.protocol === 'http:') &&
    parsed.host !== '' &&
    !value.includes('?') &&
    !value.includes('#')
  if (!usable) {
    throw new ProviderConfigurationRejected(
      `This client has no usable Issuer for its OpenID Provider: it was configured with ${JSON.stringify(value)}. ` +
      'Set SHOWCASE_BASE_URL on the frontend to the provider\'s Issuer Identifier, a URL with a scheme and a host and no query or fragment component',
      'OIDC Core 1.0 Section 1.2'
    )
  }
  return value
}

/**
 * The URL an OpenID Provider publishes its configuration at. OpenID Connect
 * Discovery 1.0 Section 4 has the document "at the path formed by
 * concatenating the string /.well-known/openid-configuration to the Issuer",
 * and Section 4.1: "If the Issuer value contains a path component, any
 * terminating / MUST be removed before appending
 * /.well-known/openid-configuration."
 */
export function providerConfigurationUrl(issuer: string): string {
  return `${issuer.endsWith('/') ? issuer.slice(0, -1) : issuer}/.well-known/openid-configuration`
}

/**
 * Validates a configuration retrieved from issuer and returns it. OpenID
 * Connect Discovery 1.0 Section 4.3: "The issuer value returned MUST be
 * identical to the Issuer URL that was used as the prefix to
 * /.well-known/openid-configuration to retrieve the configuration
 * information." The comparison is of the two strings, with no normalization.
 * A configuration that fails is not returned: "the information that failed to
 * validate MUST NOT be used."
 */
export function validateProviderConfiguration(
  issuer: string,
  configuration: unknown
): Record<string, unknown> & { issuer: string } {
  if (typeof configuration !== 'object' || configuration === null || Array.isArray(configuration)) {
    throw new ProviderConfigurationRejected(
      'OpenID Provider configuration rejected: the response is not a JSON object',
      'OIDC Discovery 1.0 Section 4.2'
    )
  }
  const returned = (configuration as Record<string, unknown>).issuer
  if (returned !== issuer) {
    throw new ProviderConfigurationRejected(
      `OpenID Provider configuration rejected: it names the issuer ${JSON.stringify(returned)}, ` +
      `which is not the Issuer ${JSON.stringify(issuer)} it was retrieved from`,
      'OIDC Discovery 1.0 Section 4.3'
    )
  }
  return { ...(configuration as Record<string, unknown>), issuer }
}
