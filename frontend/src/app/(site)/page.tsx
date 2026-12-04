import { Dashboard } from '@/views/Dashboard'
import { PAGE_SEO } from '@/config/seo'
import { createPageMetadata } from '@/lib/seo'
import { generateHomepageSchema } from '@/utils/schema'
import { JsonLd } from '@/components/common/JsonLd'

const seo = PAGE_SEO['/']

export const revalidate = 3600

export const metadata = createPageMetadata({
  title: seo.title,
  description: seo.description,
  keywords: seo.keywords,
  path: '/',
  type: 'website',
  absoluteTitle: seo.absoluteTitle,
})

export default function HomePage() {
  const schemas = generateHomepageSchema()
  return (
    <>
      <JsonLd schemas={schemas} />
      <Dashboard />
    </>
  )
}

