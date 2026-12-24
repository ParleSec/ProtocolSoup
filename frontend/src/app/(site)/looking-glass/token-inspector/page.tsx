import { connection } from 'next/server'
import { JsonLd } from '@/components/common/JsonLd'
import { PAGE_SEO } from '@/config/seo'
import { absoluteUrl, createPageMetadata } from '@/lib/seo'
import { openIDProviderIssuer } from '@/lib/upstream-proxy'
import { generateBreadcrumbSchema } from '@/utils/schema'
import { TokenInspectorPage } from '@/views/TokenInspectorPage'

const PATH = '/looking-glass/token-inspector'
const seo = PAGE_SEO[PATH]

export const metadata = createPageMetadata({
  title: seo.title,
  description: seo.description,
  keywords: seo.keywords,
  path: PATH,
  type: 'website',
})

export default async function TokenInspectorRoute() {
  // The Issuer is read when the page is requested, not when it is built.
  await connection()
  return (
    <>
      <JsonLd
        schemas={[generateBreadcrumbSchema([
          { name: 'Looking Glass', url: absoluteUrl('/looking-glass') },
          { name: seo.title, url: absoluteUrl(PATH) },
        ])]}
      />
      <TokenInspectorPage ownIssuer={openIDProviderIssuer()} />
    </>
  )
}
