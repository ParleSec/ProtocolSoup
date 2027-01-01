import { CallbackClient } from '@/views/client/CallbackClient'
import { createPageMetadata } from '@/lib/seo'

export const metadata = createPageMetadata({
  title: 'Callback',
  description: 'OAuth 2.0, OpenID Connect and OpenID4VP redirect handler.',
  path: '/callback',
  type: 'website',
  noIndex: true,
})

export default function CallbackPage() {
  return <CallbackClient />
}

