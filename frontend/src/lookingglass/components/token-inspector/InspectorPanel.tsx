import { useEffect, useId, useMemo, useState } from 'react'
import Link from 'next/link'
import { ChevronRight } from 'lucide-react'
import type { FlowExecutorState } from '../../flows/base'
import { authorizationServersOf, capturedKeys, capturedTokens, readPublishedServers } from '../../token/captured'
import type { PublishedServer } from '../../token/published'
import { TokenInspector } from './TokenInspector'

interface InspectorPanelProps {
  /** The run on the page, and the OpenID Provider it is configured with. */
  run?: { state: FlowExecutorState | null; ownIssuer: string }
}

/** The Token Inspector beside a flow: closed until it is asked for, so that the flow stays the subject of the page. */
export function InspectorPanel({ run }: InspectorPanelProps) {
  const [open, setOpen] = useState(false)
  // Mounted at the first opening and kept, so that closing the panel does not discard what was added.
  const [opened, setOpened] = useState(false)
  const contentId = useId()
  const state = run?.state ?? null
  const ownIssuer = run?.ownIssuer

  const [servers, setServers] = useState<Record<string, PublishedServer>>({})
  // One string, so that the metadata is read again only when the servers of the run change.
  const bases = authorizationServersOf(state).join(' ')
  useEffect(() => {
    if (!opened || !ownIssuer || bases === '') return
    let current = true
    void readPublishedServers(bases.split(' '), ownIssuer).then((read) => {
      if (current) setServers(read)
    })
    return () => {
      current = false
    }
  }, [opened, ownIssuer, bases])

  const captured = useMemo(() => capturedTokens(state, ownIssuer ?? '', servers), [state, ownIssuer, servers])
  const runKeys = useMemo(() => capturedKeys(state), [state])
  const count = captured.length

  return (
    <section className="border-t border-white/10">
      <div className="flex items-center justify-between gap-3 text-xs text-surface-400">
        <h2 className="min-w-0">
          <button
            type="button"
            aria-expanded={open}
            aria-controls={contentId}
            onClick={() => {
              setOpen((previous) => !previous)
              setOpened(true)
            }}
            className="flex min-h-11 items-center gap-2 text-left transition-colors hover:text-white"
          >
            <ChevronRight className={`h-3.5 w-3.5 flex-shrink-0 transition-transform ${open ? 'rotate-90' : ''}`} aria-hidden="true" />
            {count > 0 ? `Inspect ${count} ${count === 1 ? 'token' : 'tokens'} from this flow` : 'Inspect a token'}
          </button>
        </h2>
        <Link href="/looking-glass/token-inspector" className="flex min-h-11 flex-shrink-0 items-center transition-colors hover:text-white">
          Open Token Inspector
        </Link>
      </div>
      <div id={contentId} hidden={!open} className="pb-3 pt-1">
        {opened && <TokenInspector captured={captured} runKeys={runKeys} ownIssuer={ownIssuer} besideFlow />}
      </div>
    </section>
  )
}
