// The human-in-the-loop step. Used in ApprovalQueue and in IncidentDetail.
// Sends the decision to POST /api/actions/{id}/decision.
import { Check, X } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { api } from '../api'

/** Approve / reject buttons for an action awaiting human approval. */
export default function ActionButtons({ action, analyst, onDone }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  // `busy` stops a double click from sending two decisions.
  const decide = async (approve) => {
    setBusy(true)
    setError('')
    try {
      await api.decide(action.id, approve, analyst || 'analyst', '')
      // Ask the parent to reload, so a decided action is no longer shown as waiting.
      onDone?.()
    } catch (e) {
      // For example 409: the action was already decided somewhere else.
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button size="sm" disabled={busy} onClick={() => decide(true)}><Check /> Approve</Button>
      <Button size="sm" variant="outline" disabled={busy} onClick={() => decide(false)}><X /> Reject</Button>
      {error && <span className="text-xs text-sev-critical">{error}</span>}
    </div>
  )
}
