import { sortedProtocolCatalogData } from '@/protocols/presentation/protocol-catalog-data'
import { PAGE_SEO } from '@/config/seo'
import { SITE_ORIGIN, SITEMAP_LASTMOD, absoluteUrl } from '@/lib/seo'
import {
  EXAMPLE_DIRECTORY_PATH,
  SPEC_DIRECTORY_PATH,
  getConformanceSitemap,
  type ConformanceSitemapEntry,
} from '@/lib/conformance.server'

// Rendered on request. The image is built with no backend to ask, so a copy
// prerendered there lists no /spec or /example page, and would be served
// after every deploy until its first regeneration. The backend read itself is
// cached for five minutes.
export const dynamic = 'force-dynamic'

/**
 * Indexable /spec and /example pages come from the backend, which derives
 * indexability from the conformance report, explainer corpus and captures. A
 * backend failure must not take the static sitemap down with it: null means
 * the backend could not be read.
 */
async function conformanceEntries(): Promise<ConformanceSitemapEntry[] | null> {
  try {
    return await getConformanceSitemap()
  } catch {
    return null
  }
}

/**
 * The /spec and /example directories are each listed once the backend lists a
 * page under them, with the latest lastmod among those pages. The backend
 * writes every lastmod as a UTC W3C Datetime, so the strings sort by time.
 */
function directoryEntries(pages: ConformanceSitemapEntry[]): ConformanceSitemapEntry[] {
  return [SPEC_DIRECTORY_PATH, EXAMPLE_DIRECTORY_PATH].flatMap((path) => {
    const lastmods = pages
      .filter((entry) => entry.path.startsWith(`${path}/`))
      .map((entry) => entry.lastmod)
      .sort()
    return lastmods.length > 0 ? [{ path, lastmod: lastmods[lastmods.length - 1] }] : []
  })
}

/** Requirement paths have three segments (/spec/{spec}/{id}); spec indexes have two. */
function isRequirementPath(path: string): boolean {
  return path.split('/').filter(Boolean).length === 3
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

function createUrlEntry({
  loc,
  title,
  changefreq,
  priority,
  image,
  lastmod,
}: {
  loc: string
  title: string
  changefreq: 'weekly' | 'monthly'
  priority: number
  image: string
  lastmod: string
}): string {
  return [
    '<url>',
    `  <loc>${escapeXml(loc)}</loc>`,
    `  <xhtml:link rel="alternate" hreflang="x-default" href="${escapeXml(loc)}" />`,
    `  <lastmod>${lastmod}</lastmod>`,
    `  <changefreq>${changefreq}</changefreq>`,
    `  <priority>${priority.toFixed(1)}</priority>`,
    '  <image:image>',
    `    <image:loc>${escapeXml(image)}</image:loc>`,
    `    <image:title>${escapeXml(title)}</image:title>`,
    '  </image:image>',
    '</url>',
  ].join('\n')
}

export async function GET() {
  const siteUrl = SITE_ORIGIN
  const image = absoluteUrl('/opengraph-image')
  const lastmod = SITEMAP_LASTMOD

  const entries: string[] = []
  const staticRoutes: Array<{ path: string; changefreq: 'weekly' | 'monthly'; priority: number; title: string }> = [
    { path: '', changefreq: 'weekly', priority: 1.0, title: PAGE_SEO['/'].title },
    { path: '/looking-glass', changefreq: 'weekly', priority: 0.9, title: PAGE_SEO['/looking-glass'].title },
    { path: '/looking-glass/token-inspector', changefreq: 'monthly', priority: 0.8, title: PAGE_SEO['/looking-glass/token-inspector'].title },
    { path: '/trust', changefreq: 'monthly', priority: 0.7, title: PAGE_SEO['/trust'].title },
    { path: '/protocols', changefreq: 'weekly', priority: 0.8, title: PAGE_SEO['/protocols'].title },
  ]

  for (const route of staticRoutes) {
    entries.push(
      createUrlEntry({
        loc: `${siteUrl}${route.path}`,
        title: route.title,
        changefreq: route.changefreq,
        priority: route.priority,
        image,
        lastmod,
      }),
    )
  }

  for (const protocol of sortedProtocolCatalogData()) {
    entries.push(
      createUrlEntry({
        loc: `${siteUrl}/protocol/${protocol.id}`,
        title: PAGE_SEO[`/protocol/${protocol.id}`]?.title || `${protocol.name} Reference`,
        changefreq: 'monthly',
        priority: 0.8,
        image,
        lastmod,
      }),
    )
    for (const flow of protocol.flows) {
      entries.push(
        createUrlEntry({
          loc: `${siteUrl}/protocol/${protocol.id}/flow/${flow.id}`,
          title: `${flow.name} - ${protocol.name} Flow Guide`,
          changefreq: 'monthly',
          priority: 0.7,
          image,
          lastmod,
        }),
      )
    }
  }

  const conformance = await conformanceEntries()
  for (const entry of [...directoryEntries(conformance ?? []), ...(conformance ?? [])]) {
    entries.push(
      [
        '<url>',
        `  <loc>${escapeXml(`${siteUrl}${entry.path}`)}</loc>`,
        `  <lastmod>${escapeXml(entry.lastmod)}</lastmod>`,
        '  <changefreq>weekly</changefreq>',
        `  <priority>${(isRequirementPath(entry.path) ? 0.5 : 0.6).toFixed(1)}</priority>`,
        '</url>',
      ].join('\n'),
    )
  }

  const agentDocuments = [
    { path: '/llms.txt', priority: 0.6 },
    { path: '/llms-full.txt', priority: 0.5 },
    { path: '/.well-known/api-catalog', priority: 0.5 },
    { path: '/.well-known/agent-skills/index.json', priority: 0.5 },
    { path: '/.well-known/agent-skills/use-wallet-harness/SKILL.md', priority: 0.5 },
    { path: '/auth.md', priority: 0.4 },
  ]
  for (const doc of agentDocuments) {
    entries.push(
      [
        '<url>',
        `  <loc>${escapeXml(`${siteUrl}${doc.path}`)}</loc>`,
        `  <lastmod>${lastmod}</lastmod>`,
        '  <changefreq>weekly</changefreq>',
        `  <priority>${doc.priority.toFixed(1)}</priority>`,
        '</url>',
      ].join('\n'),
    )
  }

  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"',
    '        xmlns:image="http://www.google.com/schemas/sitemap-image/1.1"',
    '        xmlns:xhtml="http://www.w3.org/1999/xhtml"',
    '        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
    '        xsi:schemaLocation="http://www.sitemaps.org/schemas/sitemap/0.9',
    '        http://www.sitemaps.org/schemas/sitemap/0.9/sitemap.xsd',
    '        http://www.google.com/schemas/sitemap-image/1.1',
    '        http://www.google.com/schemas/sitemap-image/1.1/sitemap-image.xsd">',
    ...entries,
    '</urlset>',
  ].join('\n')

  return new Response(xml, {
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
      // A sitemap written without the backend's pages is not one to keep.
      'Cache-Control': conformance
        ? 'public, max-age=86400, s-maxage=86400, stale-while-revalidate=86400'
        : 'no-store',
    },
  })
}

