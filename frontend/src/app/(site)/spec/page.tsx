import type { Metadata } from 'next'
import { SpecDirectoryPage } from '@/views/SpecDirectoryPage'
import { createPageMetadata, absoluteUrl } from '@/lib/seo'
import { generateBreadcrumbSchema, generateTechArticleSchema } from '@/utils/schema'
import {
  SPEC_DIRECTORY_PATH,
  SPEC_DIRECTORY_TITLE,
  getConformanceSpecs,
  truncateDescription,
  type ConformanceSpecsResponse,
} from '@/lib/conformance.server'

export const dynamic = 'force-dynamic'

const TITLE = `${SPEC_DIRECTORY_TITLE} by specification`

function directoryDescription(specs: ConformanceSpecsResponse): string {
  const requirementCount = specs.specs.reduce((total, spec) => total + spec.requirement_count, 0)
  return truncateDescription(
    `${requirementCount} normative requirements from ${specs.specs.length} specifications as recorded in the ProtocolSoup registry, each with its section and ProtocolSoup's self-test verdict.`,
  )
}

export async function generateMetadata(): Promise<Metadata> {
  const specs = await getConformanceSpecs()
  return createPageMetadata({
    title: TITLE,
    description: directoryDescription(specs),
    path: SPEC_DIRECTORY_PATH,
    type: 'article',
    // The directory is indexable once one of the specification indexes it lists is.
    noIndex: !specs.specs.some((spec) => spec.indexable),
    keywords: [...specs.specs.map((spec) => spec.short_title), 'normative requirements', 'conformance'],
  })
}

export default async function SpecDirectory() {
  const specs = await getConformanceSpecs()
  const url = absoluteUrl(SPEC_DIRECTORY_PATH)
  const schema = [
    generateTechArticleSchema({
      title: TITLE,
      description: directoryDescription(specs),
      url,
      dateModified: specs.generated_at?.slice(0, 10),
      keywords: ['normative requirements', 'conformance'],
    }),
    generateBreadcrumbSchema([
      { name: 'Protocols', url: absoluteUrl('/protocols') },
      { name: SPEC_DIRECTORY_TITLE, url },
    ]),
  ]

  return (
    <>
      {schema.map((entry, index) => (
        <script
          key={`spec-directory-schema-${index}`}
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(entry) }}
        />
      ))}
      <SpecDirectoryPage specs={specs} />
    </>
  )
}
