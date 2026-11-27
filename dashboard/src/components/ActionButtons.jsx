import { useState } from 'react'
import { api } from '../api'

/** Approve / reject buttons for an action awaiting human approval. */
export default function ActionButtons({ action, analyst, onDone }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const decide = async (approve) => {
    setBusy(true)
    setError('')
    try {
      await api.decide(action.id, approve, analyst || 'analyst', '')
      onDone?.()
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex items-center gap-2">
      <button
        disabled={busy}
        onClick={() => decide(true)}
        className="rounded-md bg-ok/15 text-ok border border-ok/40 px-3 py-1 text-xs font-semibold hover:bg-ok/25 disabled:opacity-50"
      >
        Approve
      </button>
      <button
        disabled={busy}
        onClick={() => decide(false)}
        className="rounded-md bg-sev-critical/10 text-sev-critical border border-sev-critical/40 px-3 py-1 text-xs font-semibold hover:bg-sev-critical/20 disabled:opacity-50"
      >
        Reject
      </button>
      {error && <span className="text-xs text-sev-critical">{error}</span>}
    </div>
  )
}
