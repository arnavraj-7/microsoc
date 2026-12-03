// Two parts of the incident panel (IncidentDetail): the agents' conversation and the analyst's verdict.
// The notes come from the incident's audit trail (the `timeline` prop, GET /api/incidents/{id}).
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { api, time } from '../api'

/** Name and colour per agent. Keys are actor names in the audit trail. Also colours the incident timeline. */
export const AGENT_STYLE = {
  investigator: { label: 'Investigator', color: 'var(--sev-low)' },
  risk_assessor: { label: 'Risk assessor', color: 'var(--sev-medium)' },
  planner: { label: 'Planner', color: 'var(--planner)' },
  responder: { label: 'Responder', color: 'var(--sev-high)' },
  verifier: { label: 'Verifier', color: 'var(--ok)' },
  reporter: { label: 'Reporter', color: 'var(--muted-foreground)' },
  correlator: { label: 'Correlator', color: 'var(--campaign)' },
}

/** The agent team's conversation for one incident, taken from the audit trail. */
export function AgentNotes({ timeline }) {
  // Only entries written by an agent that carry a plain-English note.
  const notes = timeline.filter((t) => t.details?.note && AGENT_STYLE[t.actor])
  if (!notes.length) return <p className="text-xs text-dim">Agents are working…</p>
  return (
    <ol className="space-y-3">
      {notes.map((t) => {
        const s = AGENT_STYLE[t.actor]
        return (
          <li key={t.id} className="border-l-2 pl-3" style={{ borderColor: s.color }}>
            <div className="flex justify-between gap-3 text-xs">
              <b style={{ color: s.color }}>{s.label}</b>
              <span className="text-dim tabular-nums">{time(t.ts)}</span>
            </div>
            <p className="mt-0.5 text-sm leading-relaxed">{t.details.note}</p>
          </li>
        )
      })}
    </ol>
  )
}

/** True / false positive buttons: feed adaptive learning, roll back false positives. */
export function FeedbackButtons({ incident, analyst, onDone }) {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  // Already judged and rolled back: no buttons.
  if (incident.status === 'false_positive') {
    return <p className="text-xs text-dim">Marked as a false positive. Containment rolled back.</p>
  }
  // POST /api/incidents/{id}/feedback. The answer lists the new rule weights and what was undone.
  const send = async (verdict) => {
    const note = verdict === 'false_positive' ? window.prompt('Why is this a false positive? (optional)') ?? '' : ''
    setBusy(true)
    try {
      setResult(await api.feedback(incident.id, verdict, analyst, note))
      onDone?.()
    } catch (e) {
      setResult({ error: e.message })
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" disabled={busy} onClick={() => send('true_positive')}>Confirm threat</Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => send('false_positive')}>False positive (roll back)</Button>
      </div>
      {result && !result.error && (
        <p className="text-xs text-dim">
          Learned: {Object.entries(result.rules).map(([r, w]) => `${r} now ${Math.round(w * 100)}%`).join(', ') || 'no rules'}.
          {result.training_samples_added > 0 && ` ${result.training_samples_added} payload(s) queued for retraining.`}
          {result.rolled_back?.length > 0 && ` Rolled back ${result.rolled_back.map((r) => r.tool).join(', ')}.`}
        </p>
      )}
      {result?.error && <p className="text-xs text-sev-critical">{result.error}</p>}
    </div>
  )
}
