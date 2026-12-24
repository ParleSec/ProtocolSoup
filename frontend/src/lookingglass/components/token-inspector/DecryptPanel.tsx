import { useId, useState } from 'react'
import { LockOpen } from 'lucide-react'
import { isNestedToken, type JweToken } from '../../token/decode'
import { decryptToken, readDecryptionKey } from '../../token/decrypt'
import { toHex } from '../../token/encoding'
import { CopyButton } from '../shared'
import { FIELD, FIELD_LABEL, PRIMARY_BUTTON } from './status'

export function DecryptPanel({ token, onOpen }: { token: JweToken; onOpen: (raw: string) => void }) {
  const [keyText, setKeyText] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [plaintext, setPlaintext] = useState<string | null>(null)
  const keyId = useId()

  const decrypt = async (): Promise<void> => {
    setError(null)
    setPlaintext(null)
    try {
      const { text, bytes } = await decryptToken(token, readDecryptionKey(keyText))
      if (text !== null && isNestedToken(text)) onOpen(text)
      setPlaintext(text ?? toHex(bytes))
    } catch (problem) {
      setError(problem instanceof Error && problem.message ? problem.message : 'Invalid key')
    }
  }

  return (
    <div className="space-y-3 text-xs text-surface-300">
      <div>
        <label htmlFor={keyId} className={FIELD_LABEL}>
          Decryption key (private JWK, PKCS#8 PEM or base64url secret)
        </label>
        <textarea id={keyId} rows={4} spellCheck={false} autoComplete="off" value={keyText} onChange={(event) => setKeyText(event.target.value)} className={FIELD} />
      </div>
      <button type="button" className={PRIMARY_BUTTON} disabled={keyText.trim() === ''} onClick={() => void decrypt()}>
        <LockOpen className="h-4 w-4" aria-hidden="true" /> Decrypt
      </button>
      {error && <p role="alert" className="text-red-300">{error}</p>}
      {plaintext !== null && (
        <section className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h4 className="text-surface-100">Plaintext</h4>
            <CopyButton text={plaintext} title="Copy plaintext" />
          </div>
          <pre className="whitespace-pre-wrap break-all rounded-lg border border-white/5 bg-surface-950 p-3 text-surface-200">{plaintext}</pre>
        </section>
      )}
    </div>
  )
}
