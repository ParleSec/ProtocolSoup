'use client'

import dynamic from 'next/dynamic'
import { LookingGlassHeader } from '@/lookingglass/components/shared/LookingGlassHeader'

// The header is the page shell: it is in the served HTML, and the instrument
// replaces it with its own copy once it loads.
const LookingGlass = dynamic(
  () => import('@/views/LookingGlass').then((module) => module.LookingGlass),
  {
    ssr: false,
    loading: () => (
      <div className="max-w-5xl mx-auto space-y-4 sm:space-y-6">
        <LookingGlassHeader />
      </div>
    ),
  },
)

export function LookingGlassClient({ openIDProviderIssuer }: { openIDProviderIssuer: string }) {
  return <LookingGlass openIDProviderIssuer={openIDProviderIssuer} />
}
