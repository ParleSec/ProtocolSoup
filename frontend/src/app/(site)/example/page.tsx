import type { Metadata } from 'next'
import { ExampleDirectoryPage } from '@/views/ExampleDirectoryPage'
import { createPageMetadata, absoluteUrl } from '@/lib/seo'
import { generateBreadcrumbSchema, generateTechArticleSchema } from '@/utils/schema'
import {
  EXAMPLE_DIRECTORY_PATH,
  EXAMPLE_DIRECTORY_TITLE,
  getConformanceExamples,
  truncateDescription,
  type ConformanceExamplesResponse,
} from '@/lib/conformance.server'

export const dynamic = 'force-dynamic'

const TITLE = `${EXAMPLE_DIRECTORY_TITLE} by message type`

function directoryDescription(examples: ConformanceExamplesResponse): string {
  return truncateDescription(
    `Protocol messages the deployed ProtocolSoup sandbox sent or issued, decoded field by field against the specification: ${examples.examples.map((example) => example.title).join(', ')}.`,
  )
}

export async function generateMetadata(): Promise<Metadata> {
  const examples = await getConformanceExamples()
  return createPageMetadata({
    title: TITLE,
    description: directoryDescription(examples),
    path: EXAMPLE_DIRECTORY_PATH,
    type: 'article',
    // The directory is indexable once one of the example pages it lists is.
    noIndex: !examples.examples.some((example) => example.indexable),
    keywords: [...examples.examples.map((example) => `${example.title} example`), 'decoded'],
  })
}

export default async function ExampleDirectory() {
  const examples = await getConformanceExamples()
  const url = absoluteUrl(EXAMPLE_DIRECTORY_PATH)
  const schema = [
    generateTechArticleSchema({
      title: TITLE,
      description: directoryDescription(examples),
      url,
      keywords: ['protocol message examples', 'decoded'],
    }),
    generateBreadcrumbSchema([
      { name: 'Protocols', url: absoluteUrl('/protocols') },
      { name: EXAMPLE_DIRECTORY_TITLE, url },
    ]),
  ]

  return (
    <>
      {schema.map((entry, index) => (
        <script
          key={`example-directory-schema-${index}`}
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(entry) }}
        />
      ))}
      <ExampleDirectoryPage examples={examples} />
    </>
  )
}
