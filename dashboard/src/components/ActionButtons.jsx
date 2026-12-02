import { Check, X } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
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
    <div className="flex flex-wrap items-center gap-2">
      <Button size="sm" disabled={busy} onClick={() => decide(true)}><Check /> Approve</Button>
      <Button size="sm" variant="outline" disabled={busy} onClick={() => decide(false)}><X /> Reject</Button>
      {error && <span className="text-xs text-sev-critical">{error}</span>}
    </div>
  )
}
