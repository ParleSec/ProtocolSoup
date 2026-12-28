import { connection } from 'next/server'
import { LookingGlassClient } from '@/views/client/LookingGlassClient'
import { openIDProviderIssuer, ssfTransmitterIssuer } from '@/lib/upstream-proxy'
import { PAGE_SEO } from '@/config/seo'
import { createPageMetadata } from '@/lib/seo'

const seo = PAGE_SEO['/looking-glass']

export const metadata = createPageMetadata({
  title: seo.title,
  description: seo.description,
  keywords: seo.keywords,
  path: '/looking-glass',
  type: 'website',
})

export default async function LookingGlassPage() {
  // The Issuer is read when the page is requested, not when it is built.
  await connection()
  return <LookingGlassClient openIDProviderIssuer={openIDProviderIssuer()} ssfTransmitterIssuer={ssfTransmitterIssuer()} />
}

