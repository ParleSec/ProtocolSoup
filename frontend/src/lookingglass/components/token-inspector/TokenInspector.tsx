'use client'

import { useCallback, useEffect, useMemo, useState } from 'react'
import { Loader2, Lock, Search } from 'lucide-react'
import { isOwnIssuer, profileOf, type KeySource } from '../../token/analyze'
import type { CapturedToken } from '../../token/captured'
import { decodeToken, readInput, type JsonObject } from '../../token/decode'
import { EXAMPLES, requestExample, type ExampleId } from '../../token/examples'
import { fetchIssuerKeys, type IssuerKeys } from '../../token/issuer-keys'
import type { Expectations } from '../../token/profiles'
import { innerJws, type RelatedToken } from '../../token/relations'
import { SegmentedChoice } from '../shared'
import { AcquirePanel } from './AcquirePanel'
import { TokenTabs, type HeldToken } from './TokenTabs'
import { TokenView } from './TokenView'
import { BUTTON, FIELD, PRIMARY_BUTTON } from './status'

const NONE: CapturedToken[] = []

const WAYS_IN: Array<{ id: 'paste' | 'acquire'; label: string }> = [
  { id: 'paste', label: 'Paste token' },
  { id: 'acquire', label: 'Get token' },
]

interface TokenInspectorProps {
  /** Tokens of the run on the page. */
  captured?: CapturedToken[]
  /** Public keys that the messages of that run carried. */
  runKeys?: JsonObject[]
  /** The Issuer Identifier of this deployment, whose keys are read without asking. */
  ownIssuer?: string
  /** Beside a flow, the inspector only takes the run's tokens and pasted ones. */
  besideFlow?: boolean
}

/** A label for a token that came without one: its kind, or the name it was pasted under. */
function describe(raw: string, name?: string): string {
  const token = decodeToken(raw)
  if (token.format === 'jwe') return 'encrypted token'
  return profileOf(token, name)?.name ?? name?.replaceAll('_', ' ') ?? 'opaque token'
}

/** What tells two tokens of the same kind apart: the client they were issued to, or else their subject. */
function holderOf(raw: string): string | undefined {
  const claims = innerJws(decodeToken(raw))?.payload.value
  return [claims?.client_id, claims?.azp, claims?.aud, claims?.sub].find((value): value is string => typeof value === 'string')
}

/** Labels that are told apart, with each edit named after its original. */
function labelled(tokens: HeldToken[]): HeldToken[] {
  const originals = new Map<string, string>()
  const taken = new Map<string, number>()
  for (const { raw, label, editOf } of tokens) {
    if (editOf !== undefined) continue
    const repeated = tokens.filter((token) => token.editOf === undefined && token.label === label).length > 1
    const holder = repeated ? holderOf(raw) : undefined
    const name = holder ? `${label}, ${holder}` : label
    const count = (taken.get(name) ?? 0) + 1
    taken.set(name, count)
    originals.set(raw, count === 1 ? name : `${name} (${count})`)
  }
  return tokens.map((token) => ({
    ...token,
    label: token.editOf === undefined
      ? originals.get(token.raw) ?? token.label
      : `${originals.get(token.editOf) ?? token.label}, edit ${token.edit}`,
  }))
}

function originOf(url: string | undefined): string[] {
  try {
    return url ? [new URL(url).origin] : []
  } catch {
    return []
  }
}

/**
 * Inspects the tokens of a run, and any that are pasted in, side by side.
 * Every step runs in the browser: a token is not sent anywhere, stored, or
 * put in the page's URL. A token can also be got from an application's own
 * authorization server, which the browser or the reader then asks directly.
 */
export function TokenInspector({ captured = NONE, runKeys, ownIssuer, besideFlow = false }: TokenInspectorProps) {
  const [added, setAdded] = useState<HeldToken[]>([])
  const [selectedRaw, setSelectedRaw] = useState<string>()
  const [input, setInput] = useState('')
  const [adding, setAdding] = useState(false)
  const [wayIn, setWayIn] = useState<'paste' | 'acquire'>('paste')
  const [notes, setNotes] = useState<string[]>([])
  const [requesting, setRequesting] = useState<ExampleId>()
  const [exampleError, setExampleError] = useState<string>()
  const [supplied, setSupplied] = useState<Record<string, KeySource | undefined>>({})
  const [expected, setExpected] = useState<Record<string, Expectations>>({})
  const [issuerKeys, setIssuerKeys] = useState<Record<string, IssuerKeys | 'loading'>>({})

  const tokens = useMemo(() => {
    const held: HeldToken[] = [...captured, ...added.filter(({ raw }) => !captured.some((token) => token.raw === raw))]
    // A new run replaces its tokens. An edit whose original went with them stands on its own.
    return labelled(held.map((token) => (held.some(({ raw }) => raw === token.editOf) ? token : { ...token, editOf: undefined })))
  }, [captured, added])
  const related = useMemo(() => tokens.map(({ raw, label, name }): RelatedToken => {
    const token = decodeToken(raw)
    return { id: raw, label, token, profile: profileOf(token, name) }
  }), [tokens])

  const chosen = tokens.findIndex(({ raw }) => raw === selectedRaw)
  // Until one is chosen, the access token is what a run is about.
  const index = Math.max(0, chosen >= 0 ? chosen : tokens.findIndex(({ name }) => name === 'access_token'))
  const current = tokens[index]
  const subject = related[index]

  const add = useCallback((found: HeldToken[]): void => {
    if (found.length === 0) return
    setAdded((previous) => [...previous, ...found.filter(({ raw }) => !previous.some((token) => token.raw === raw))])
    setSelectedRaw(found[0].raw)
    setInput('')
    setAdding(false)
  }, [])

  const inspect = (text: string): void => {
    const result = readInput(text)
    setNotes(result.notes)
    add(result.tokens.map(({ raw, name }) => ({ raw, name, label: describe(raw, name) })))
  }

  const openExample = async (id: ExampleId, issuer: string): Promise<void> => {
    setRequesting(id)
    setExampleError(undefined)
    try {
      const { tokens: issued, selected, clientId } = await requestExample(id, issuer)
      setNotes([`Issued to ${clientId} by ${issuer}`])
      add(issued)
      setSelectedRaw(selected)
    } catch (error) {
      setExampleError(error instanceof Error ? error.message : String(error))
    } finally {
      setRequesting(undefined)
    }
  }

  const open = (raw: string, label: string, source?: KeySource): void => {
    if (source) setSupplied((previous) => ({ ...previous, [raw]: source }))
    setNotes([])
    add([{ raw, label }])
  }

  /** Keeps what the original was received as and compared with, which an edit does not change. */
  const addEdit = (raw: string, source?: KeySource): void => {
    if (!current) return
    const editOf = current.editOf ?? current.raw
    if (source) setSupplied((previous) => ({ ...previous, [raw]: source }))
    setNotes([])
    add([{
      raw,
      name: current.name,
      label: describe(raw, current.name),
      expectations: expected[current.raw] ?? current.expectations,
      editOf,
      edit: Math.max(0, ...added.filter((token) => token.editOf === editOf).map(({ edit }) => edit ?? 0)) + 1,
    }])
  }

  const remove = (raw: string): void => {
    setAdded((previous) => previous.filter((token) => token.raw !== raw && token.editOf !== raw))
    setSelectedRaw(tokens.find((token) => token.raw === raw)?.editOf)
  }

  const clear = (): void => {
    setAdded([])
    setSelectedRaw(undefined)
    setNotes([])
  }

  const jws = subject && innerJws(subject.token)
  const iss = jws?.payload.value?.iss
  const kid = jws?.header.value?.kid
  const profileId = subject?.profile?.id
  const issuerSlot = typeof iss === 'string' ? JSON.stringify([iss, kid, profileId]) : undefined
  const requestIssuerKeys = useCallback(async (): Promise<void> => {
    if (typeof iss !== 'string' || !issuerSlot) return
    setIssuerKeys((previous) => ({ ...previous, [issuerSlot]: 'loading' }))
    const result = await fetchIssuerKeys(iss, kid, profileId)
    setIssuerKeys((previous) => ({ ...previous, [issuerSlot]: result }))
  }, [iss, kid, profileId, issuerSlot])

  const known = issuerSlot ? issuerKeys[issuerSlot] : undefined
  const automatic = known === undefined && typeof iss === 'string' && isOwnIssuer(iss, [...originOf(ownIssuer), window.location.origin])
  useEffect(() => {
    if (!automatic) return
    // Deferred, so that the request starts after this render and not during it.
    const timer = window.setTimeout(() => void requestIssuerKeys(), 0)
    return () => window.clearTimeout(timer)
  }, [automatic, requestIssuerKeys])

  const showInput = adding || tokens.length === 0

  return (
    <div className="space-y-4">
      {current && (
        <TokenTabs
          tokens={tokens}
          current={current}
          isRemovable={(raw) => !captured.some((token) => token.raw === raw)}
          onSelect={setSelectedRaw}
          onRemove={remove}
          onClear={clear}
          adding={adding}
          onToggleAdd={() => setAdding((previous) => !previous)}
        />
      )}

      {showInput && !besideFlow && (
        <div className="sm:max-w-md">
          <SegmentedChoice aria-label="Token source" value={wayIn} options={WAYS_IN} onChange={setWayIn} />
        </div>
      )}
      {/* Kept while hidden: it holds the code verifier of a sign-in under way. */}
      {!besideFlow && (
        <div hidden={!showInput || wayIn !== 'acquire'}>
          <AcquirePanel
            onTokens={({ tokens: issued, notes: received }) => {
              setNotes(received)
              add(issued)
            }}
          />
        </div>
      )}
      {showInput && wayIn === 'paste' && (
        <div className="space-y-3">
          <textarea
            aria-label="Token"
            rows={besideFlow ? 2 : 4}
            value={input}
            spellCheck={false}
            autoComplete="off"
            placeholder="Paste a token, token response, HTTP request, cURL or redirect URL..."
            onChange={(event) => setInput(event.target.value)}
            onPaste={(event) => {
              const text = event.clipboardData.getData('text')
              if (input !== '' || text.trim() === '') return
              event.preventDefault()
              inspect(text)
            }}
            className={FIELD}
          />
          <div className="flex flex-wrap items-center gap-2 text-xs text-surface-400">
            <button type="button" className={PRIMARY_BUTTON} disabled={input.trim() === ''} onClick={() => inspect(input)}>
              <Search className="h-4 w-4" aria-hidden="true" /> Inspect
            </button>
            {!besideFlow && ownIssuer && (
              <>
                <span className="sm:ml-2">Examples:</span>
                {EXAMPLES.map(({ id, label, hint }) => (
                  <button key={id} type="button" className={BUTTON} disabled={requesting !== undefined} onClick={() => void openExample(id, ownIssuer)}>
                    {requesting === id && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                    {label} <span className="text-surface-400">{hint}</span>
                  </button>
                ))}
              </>
            )}
          </div>
          {exampleError && <p role="alert" className="break-words text-xs text-red-300">{exampleError}</p>}
        </div>
      )}
      {notes.map((note) => <p key={note} role="status" className="break-words text-xs text-surface-300">{note}</p>)}

      {current && subject && (
        <TokenView
          key={current.raw}
          subject={subject}
          all={related}
          tokenType={current.tokenType}
          expectations={expected[current.raw] ?? current.expectations ?? {}}
          onExpectationsChange={(next) => setExpected((previous) => ({ ...previous, [current.raw]: next }))}
          supplied={supplied[current.raw]}
          onSupply={(source) => setSupplied((previous) => ({ ...previous, [current.raw]: source }))}
          runKeys={runKeys}
          issuerKeys={known}
          onFetchIssuerKeys={() => void requestIssuerKeys()}
          onOpen={open}
          onEdit={addEdit}
          original={current.editOf}
          prefilled={expected[current.raw] === undefined && current.expectations !== undefined}
        />
      )}

      <p className="flex items-start gap-1.5 text-xs text-surface-400">
        <Lock className="mt-px h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" />
        Runs in your browser. Tokens, keys and secrets are never sent to ProtocolSoup or stored.
      </p>
    </div>
  )
}
