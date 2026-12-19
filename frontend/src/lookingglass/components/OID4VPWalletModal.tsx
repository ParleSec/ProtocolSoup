import { motion } from 'framer-motion'
import { Loader2, X } from 'lucide-react'
import { LOOKING_GLASS_X509_TRUST_GUIDANCE, OID4VP_REQUEST_SIGNER_CA_PATH } from '../wallet-client'
import { ProtocolNotice } from './shared'

export type OID4VPWalletMode = 'one_click' | 'stepwise'
export type OID4VPWalletStep = 'bootstrap' | 'issue_credential' | 'build_presentation' | 'submit_response'

interface OID4VPWalletModalProps {
  onClose: () => void
  submitPending: boolean
  requestID: string
  responseMode: string
  clientIDPrefix?: string
  requestURI: string
  walletHandoffPayload: string
  walletHandoffCarriesWholeRequest: boolean
  walletHandoffQRCodeDataURL: string
  walletHandoffQRCodeError: string | null
  credentialProfileLabel: string
  walletCompatibilityError: string | null
  disclosureOptions: string[]
  selectedDisclosureClaims: string[]
  onToggleDisclosureClaim: (claimName: string) => void
  walletMode: OID4VPWalletMode
  onWalletModeChange: (mode: OID4VPWalletMode) => void
  onExecuteWalletStep: (step: OID4VPWalletStep) => void
  canSubmitWalletInteraction: boolean
  stepwiseLastStep: string
  stepwiseVPToken: string
  submitError: string | null
  submitMessage: string | null
  onSubmitWalletResponse: () => void
}

export function OID4VPWalletModal({
  onClose,
  submitPending,
  requestID,
  responseMode,
  clientIDPrefix,
  requestURI,
  walletHandoffPayload,
  walletHandoffCarriesWholeRequest,
  walletHandoffQRCodeDataURL,
  walletHandoffQRCodeError,
  credentialProfileLabel,
  walletCompatibilityError,
  disclosureOptions,
  selectedDisclosureClaims,
  onToggleDisclosureClaim,
  walletMode,
  onWalletModeChange,
  onExecuteWalletStep,
  canSubmitWalletInteraction,
  stepwiseLastStep,
  stepwiseVPToken,
  submitError,
  submitMessage,
  onSubmitWalletResponse,
}: OID4VPWalletModalProps) {
  const hasWalletGateError = Boolean(walletCompatibilityError)

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm p-3 sm:p-6 flex items-center justify-center"
      onClick={onClose}
    >
      <motion.div
        initial={{ opacity: 0, y: 12, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        exit={{ opacity: 0, y: 8, scale: 0.98 }}
        transition={{ duration: 0.16 }}
        className="w-full max-w-2xl rounded-xl border border-white/10 bg-surface-900 shadow-2xl overflow-hidden"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="px-4 sm:px-5 py-3 sm:py-4 border-b border-white/10 flex items-center justify-between gap-3">
          <div>
            <h3 className="text-white text-sm sm:text-base font-medium">OID4VP Wallet Interaction</h3>
            <p className="text-[11px] sm:text-xs text-surface-400 mt-0.5">
              Fulfill the wallet step and submit a real presentation callback.
            </p>
          </div>
          <button
            onClick={onClose}
            disabled={submitPending}
            className="p-1.5 rounded-lg text-surface-400 hover:text-white hover:bg-white/5 disabled:opacity-50 transition-colors"
            title="Close"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 sm:p-5 space-y-4 max-h-[75vh] overflow-y-auto">
          <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/5 p-3 space-y-2">
            <div className="text-xs text-cyan-300 font-medium">Request Context</div>
            <div className="grid gap-1 text-[11px] sm:text-xs font-mono text-surface-300">
              <div><span className="text-surface-400">request_id:</span> <code>{requestID || 'missing'}</code></div>
              <div><span className="text-surface-400">response_mode:</span> <code>{responseMode || 'direct_post'}</code></div>
              {clientIDPrefix && (
                <div>
                  <span className="text-surface-400">Client Identifier Prefix:</span> <code>{clientIDPrefix}</code>
                </div>
              )}
              {requestURI && (
                <div className="break-all">
                  <span className="text-surface-400">request_uri:</span> <code>{requestURI}</code>
                </div>
              )}
              {credentialProfileLabel && (
                <div>
                  <span className="text-surface-400">auto-issue profile:</span> <code>{credentialProfileLabel}</code>
                </div>
              )}
            </div>
          </div>

          {!!walletHandoffPayload && (
            <div className="space-y-1">
              <div className="text-[11px] sm:text-xs text-surface-400">Wallet handoff payload</div>
              <pre className="p-2 rounded bg-surface-950 text-[11px] text-surface-300 overflow-x-auto">
                {walletHandoffPayload}
              </pre>
              {walletHandoffCarriesWholeRequest && (
                <p className="pt-1 text-[11px] sm:text-xs text-surface-400">
                  Unsigned request: there is no request_uri, so the deep link and the QR code carry the Authorization Request parameters themselves (OpenID4VP 1.0 Section 5.9.3).
                </p>
              )}
              {walletHandoffQRCodeDataURL && (
                <div className="pt-2 flex flex-col items-center gap-2">
                  <img
                    src={walletHandoffQRCodeDataURL}
                    alt="OID4VP wallet handoff QR"
                    className={walletHandoffCarriesWholeRequest
                      ? 'w-full max-w-lg h-auto rounded-lg border border-white/10 bg-white p-2'
                      : 'w-48 h-48 rounded-lg border border-white/10 bg-white p-2'}
                  />
                  <p className="text-[11px] sm:text-xs text-surface-400 text-center max-w-[280px]">
                    Open wallet.protocolsoup.com on your wallet device and scan to complete the presentation
                  </p>
                </div>
              )}
              {!walletHandoffQRCodeDataURL && walletHandoffQRCodeError && (
                <p className="pt-1 text-[11px] sm:text-xs text-amber-300">
                  QR generation failed: {walletHandoffQRCodeError}
                  {walletHandoffCarriesWholeRequest && ' An unsigned request puts every parameter in the code. Hand the deep link to a wallet on this device, or choose a signed Client Identifier Prefix (OpenID4VP 1.0 Section 5.7).'}
                </p>
              )}
            </div>
          )}

          {walletCompatibilityError && (
            <ProtocolNotice tone="error" title="Wallet credential gate failed">
              {walletCompatibilityError}
            </ProtocolNotice>
          )}
          {(clientIDPrefix === 'x509_hash' || clientIDPrefix === 'x509_san_dns') && (
            <ProtocolNotice
              tone="info"
              title="Verifier certificate trust"
              specReference="OpenID4VP 1.0 Section 5.9.3; RFC 5280"
            >
              {LOOKING_GLASS_X509_TRUST_GUIDANCE}
              {' '}
              <a href={OID4VP_REQUEST_SIGNER_CA_PATH} download className="text-cyan-300 underline underline-offset-2 hover:text-cyan-200">
                Download request-signer-ca.cer
              </a>
              {' '}(DER).
            </ProtocolNotice>
          )}

          <div className="space-y-1.5">
            <div className="text-xs sm:text-sm font-medium text-surface-300">Selective disclosure claims</div>
            <p className="text-[11px] sm:text-xs text-surface-400">
              Choose which SD-JWT disclosures to include in the VP response.
            </p>
            <div className="flex flex-wrap gap-2">
              {disclosureOptions.map((claimName) => {
                const selected = selectedDisclosureClaims.includes(claimName)
                return (
                  <button
                    key={claimName}
                    type="button"
                    onClick={() => onToggleDisclosureClaim(claimName)}
                    className={`px-2 py-1 rounded border text-[11px] sm:text-xs transition-colors ${
                      selected
                        ? 'border-violet-500/40 bg-violet-500/20 text-violet-200'
                        : 'border-white/10 bg-surface-900 text-surface-300 hover:text-white'
                    }`}
                  >
                    {claimName}
                  </button>
                )
              })}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-xs sm:text-sm font-medium text-surface-300">Wallet execution mode</div>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => onWalletModeChange('one_click')}
                className={`px-2.5 py-2 rounded-lg border text-xs transition-colors ${
                  walletMode === 'one_click'
                    ? 'border-violet-500/40 bg-violet-500/15 text-violet-200'
                    : 'border-white/10 bg-surface-900 text-surface-300 hover:text-white'
                }`}
              >
                One-click mode
              </button>
              <button
                type="button"
                onClick={() => onWalletModeChange('stepwise')}
                className={`px-2.5 py-2 rounded-lg border text-xs transition-colors ${
                  walletMode === 'stepwise'
                    ? 'border-violet-500/40 bg-violet-500/15 text-violet-200'
                    : 'border-white/10 bg-surface-900 text-surface-300 hover:text-white'
                }`}
              >
                Stepwise mode
              </button>
            </div>
          </div>

          {walletMode === 'stepwise' && (
            <div className="rounded-lg border border-violet-500/20 bg-violet-500/5 p-3 space-y-2">
              <div className="text-[11px] sm:text-xs text-violet-200 font-medium">Expert stepwise ceremony</div>
              <div className="grid grid-cols-2 gap-2">
                <button type="button" onClick={() => onExecuteWalletStep('bootstrap')} disabled={submitPending} className="px-2 py-1.5 rounded border border-white/10 bg-surface-900 text-[11px] sm:text-xs text-surface-200 hover:text-white disabled:opacity-50">1) Bootstrap wallet</button>
                <button type="button" onClick={() => onExecuteWalletStep('issue_credential')} disabled={hasWalletGateError || submitPending} className="px-2 py-1.5 rounded border border-white/10 bg-surface-900 text-[11px] sm:text-xs text-surface-200 hover:text-white disabled:opacity-50">2) Issue credential</button>
                <button type="button" onClick={() => onExecuteWalletStep('build_presentation')} disabled={!canSubmitWalletInteraction || hasWalletGateError || submitPending} className="px-2 py-1.5 rounded border border-white/10 bg-surface-900 text-[11px] sm:text-xs text-surface-200 hover:text-white disabled:opacity-50">3) Build vp_token</button>
                <button type="button" onClick={() => onExecuteWalletStep('submit_response')} disabled={!canSubmitWalletInteraction || hasWalletGateError || submitPending} className="px-2 py-1.5 rounded border border-white/10 bg-surface-900 text-[11px] sm:text-xs text-surface-200 hover:text-white disabled:opacity-50">4) Submit response</button>
              </div>
              <div className="text-[11px] sm:text-xs text-surface-300">
                Last step: <code>{stepwiseLastStep || 'none'}</code>
                {stepwiseVPToken && ' • vp_token cached'}
              </div>
            </div>
          )}

          {walletMode === 'one_click' && !canSubmitWalletInteraction && !walletCompatibilityError && (
            <p className="text-[11px] sm:text-xs text-amber-400">
              Missing request context. Re-run OID4VP request creation.
            </p>
          )}
          {walletMode === 'one_click' && canSubmitWalletInteraction && (
            <p className="text-[11px] sm:text-xs text-cyan-300">
              This modal can complete OID4VP-only runs end to end. When the wallet session holds no Credential that satisfies the request, the wallet obtains one from the issuer over OID4VCI before it submits.
            </p>
          )}
          {walletMode === 'stepwise' && (
            <p className="text-[11px] sm:text-xs text-cyan-300">
              Stepwise mode exposes wallet key/bootstrap, credential issuance, presentation build, and verifier callback as separate actions.
            </p>
          )}
          {!!submitMessage && (
            <p className="text-[11px] sm:text-xs text-cyan-200">{submitMessage}</p>
          )}
          {!!submitError && (
            <ProtocolNotice tone="error" protocolError={submitError} />
          )}
        </div>

        <div className="px-4 sm:px-5 py-3 border-t border-white/10 flex items-center justify-end gap-2">
          <button
            onClick={onClose}
            disabled={submitPending}
            className="px-3 py-2 rounded-lg bg-surface-800 border border-white/10 text-surface-300 text-xs sm:text-sm hover:text-white disabled:opacity-50 transition-colors"
          >
            Cancel
          </button>
          {walletMode === 'one_click' && (
            <button
              onClick={onSubmitWalletResponse}
              disabled={!canSubmitWalletInteraction || hasWalletGateError || submitPending}
              className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-violet-500/20 border border-violet-500/30 text-violet-200 text-xs sm:text-sm font-medium hover:bg-violet-500/30 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              {submitPending && <Loader2 className="w-4 h-4 animate-spin" />}
              <span>{submitPending ? 'Submitting...' : 'Submit Wallet Response'}</span>
            </button>
          )}
        </div>
      </motion.div>
    </motion.div>
  )
}
