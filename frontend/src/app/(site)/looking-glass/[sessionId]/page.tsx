import { connection } from 'next/server'
import { LookingGlassClient } from '@/views/client/LookingGlassClient'
import { openIDProviderIssuer, ssfTransmitterIssuer } from '@/lib/upstream-proxy'
import { createPageMetadata } from '@/lib/seo'

export const metadata = createPageMetadata({
  title: 'Looking Glass Session',
  description: 'Live Looking Glass protocol session view.',
  path: '/looking-glass',
  type: 'website',
  noIndex: true,
})

export default async function LookingGlassSessionPage() {
  // The Issuer is read when the page is requested, not when it is built.
  await connection()
  return <LookingGlassClient openIDProviderIssuer={openIDProviderIssuer()} ssfTransmitterIssuer={ssfTransmitterIssuer()} />
}

