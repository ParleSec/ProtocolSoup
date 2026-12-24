import { SITE_ORIGIN, WALLET_ORIGIN } from '@/lib/seo'

/**
 * robots.txt is generated here rather than through Next's metadata route so it
 * can carry Content-Signal directives (https://contentsignals.org/,
 * draft-romm-aipref-contentsignals). Next's MetadataRoute.Robots type has no
 * field for them.
 */

interface RobotsGroup {
  userAgents: string[]
  contentSignal: string
  allow: string[]
  disallow?: string[]
}

/**
 * Every use is granted: search indexing, grounding an answer at inference
 * time, and training or fine-tuning a model. A signal only applies to the
 * group it appears in, so every group repeats it.
 */
const CONTENT_SIGNAL = 'search=yes, ai-input=yes, ai-train=yes'

/** Protocol runtimes and per-session Looking Glass state are not crawlable. */
const DISALLOWED_PATHS = [
  '/api/',
  '/ws/',
  '/oauth2/',
  '/oidc/',
  '/oid4vci/',
  '/oid4vp/',
  '/saml/',
  '/spiffe/',
  '/scim/',
  '/ssf/',
  '/callback',
  '/looking-glass/*',
]

const GROUPS: RobotsGroup[] = [
  {
    userAgents: ['*'],
    contentSignal: CONTENT_SIGNAL,
    // The longer path wins over /looking-glass/* (RFC 9309 Section 2.2.2).
    allow: ['/', '/looking-glass/token-inspector'],
    disallow: DISALLOWED_PATHS,
  },
  // The crawlers and fetchers of the assistants llms.txt addresses. No crawler
  // is refused: one that is not named here falls under the group above.
  {
    userAgents: [
      'GPTBot',
      'OAI-SearchBot',
      'ChatGPT-User',
      'ClaudeBot',
      'Claude-SearchBot',
      'Claude-User',
      'anthropic-ai',
      'Google-Extended',
      'PerplexityBot',
      'Perplexity-User',
    ],
    contentSignal: CONTENT_SIGNAL,
    allow: ['/'],
  },
]

const PREAMBLE = [
  '# Content Signals — https://contentsignals.org/',
  '#',
  '# The Content-Signal directives below express how the operator of this site',
  '# permits its content to be used once it has been accessed. A signal set to',
  '# "yes" grants permission for that use; "no" withholds it. A use with no',
  '# signal is neither granted nor withheld here.',
  '#',
  '#   search   — building a search index and returning links and short excerpts.',
  '#   ai-input — supplying content to an AI model at inference time, such as',
  '#              retrieval-augmented generation or grounding a generated answer.',
  '#   ai-train — training or fine-tuning an AI model.',
  '#',
  '# These directives express the operator\'s preferences. They do not replace',
  '# the terms of the repository licence or any applicable law.',
]

function renderGroup(group: RobotsGroup): string[] {
  const lines = group.userAgents.map((userAgent) => `User-agent: ${userAgent}`)

  lines.push(`Content-Signal: ${group.contentSignal}`)
  for (const path of group.allow) {
    lines.push(`Allow: ${path}`)
  }
  for (const path of group.disallow ?? []) {
    lines.push(`Disallow: ${path}`)
  }

  return lines
}

export async function GET() {
  const body = [
    ...PREAMBLE,
    '',
    ...GROUPS.flatMap((group) => [...renderGroup(group), '']),
    `Host: ${SITE_ORIGIN}`,
    `Sitemap: ${SITE_ORIGIN}/sitemap-index.xml`,
    `Sitemap: ${SITE_ORIGIN}/sitemap.xml`,
    `Sitemap: ${WALLET_ORIGIN}/sitemap.xml`,
    '',
  ].join('\n')

  return new Response(body, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'public, max-age=3600, s-maxage=3600',
    },
  })
}
