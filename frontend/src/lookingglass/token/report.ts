/** A written account of an inspection, for a ticket or a review. It holds no token. */

import type { SignatureResult } from './analyze'
import type { Finding, Profile } from './profiles'
import { quoteReference } from './quotes'

const MARKS: Record<Finding['status'], string> = { fail: 'Problem', warning: 'Warning', info: 'Note', pass: 'Pass' }

export function writeReport(profile: Profile | undefined, signature: SignatureResult | undefined, findings: Finding[], now: number): string {
  const lines = [
    `# ${profile?.name ?? 'Token'}`,
    '',
    `Checked at ${new Date(now * 1000).toISOString()}`,
  ]
  if (profile) lines.push(`Identified by: ${profile.basis}`)
  if (signature) {
    lines.push(`Signature: ${signature.detail}`)
    if (signature.status === 'verified' && signature.source) lines.push(`Key: ${signature.source.origin}`)
  }
  lines.push('')
  for (const { status, title, detail, quote } of findings) {
    lines.push(`- **${MARKS[status]}:** ${title}${detail ? `. ${detail}` : ''}`)
    if (quote) {
      const reference = quoteReference(quote)
      lines.push(`  ${reference.label}: "${reference.quote.text}" (${reference.url})`)
    }
  }
  return `${lines.join('\n')}\n`
}
