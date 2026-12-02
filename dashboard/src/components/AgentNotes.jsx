import { useState } from 'react'
import { api, time } from '../api'

export const AGENT_STYLE = {
  investigator: { label: 'Investigator', color: 'bg-sev-low' },
  risk_assessor: { label: 'Risk Assessor', color: 'bg-sev-medium' },
  planner: { label: 'Planner', color: 'bg-violet-400' },
  responder: { label: 'Responder', color: 'bg-sev-high' },
  verifier: { label: 'Verifier', color: 'bg-ok' },
  reporter: { label: 'Reporter', color: 'bg-ink/60' },
  correlator: { label: 'Correlator', color: 'bg-pink-400' },
}

/** The agent team's conversation for one incident, taken from the audit trail. */
export function AgentNotes({ timeline }) {
  const notes = timeline.filter((t) => t.details?.note && AGENT_STYLE[t.actor])
  if (!notes.length) return <p className="text-dim text-xs">Agents are working…</p>
  return (
    <ol className="space-y-2">
      {notes.map((t) => {
        const s = AGENT_STYLE[t.actor]
        return (
          <li key={t.id} className="flex gap-2.5">
            <span className={`mt-0.5 shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold text-black/80 ${s.color}`}>
              {s.label}
            </span>
            <p className="text-xs leading-relaxed">
              {t.details.note} <span className="text-dim tabular-nums">· {time(t.ts)}</span>
            </p>
          </li>
        )
      })}
    </ol>
  )
}

/** Itemised risk score written by the Risk Assessor. */
export function RiskBreakdown({ timeline }) {
  const entry = [...timeline].reverse().find((t) => t.actor === 'risk_assessor' && t.details?.breakdown)
  if (!entry) return null
  return (
    <table className="w-full text-xs">
      <tbody>
        {entry.details.breakdown.map((p, i) => (
          <tr key={i} className="border-b border-edge/40">
            <td className="py-1 pr-2 text-dim">{p.factor}</td>
            <td className="py-1 text-right tabular-nums font-semibold">{p.points > 0 ? `+${p.points}` : p.points}</td>
          </tr>
        ))}
        <tr>
          <td className="py-1 pr-2 font-semibold">Total</td>
          <td className="py-1 text-right tabular-nums font-bold">{entry.details.risk_score}</td>
        </tr>
      </tbody>
    </table>
  )
}

/** True / false positive buttons: feed adaptive learning, roll back false positives. */
export function FeedbackButtons({ incident, analyst, onDone }) {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  if (incident.status === 'false_positive') {
    return <p className="text-xs text-dim">Marked as a false positive. Containment rolled back.</p>
  }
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
      <div className="flex gap-2">
        <button disabled={busy} onClick={() => send('true_positive')}
          className="text-xs rounded-md border border-ok/50 text-ok px-2.5 py-1 hover:bg-ok/10 disabled:opacity-50">
          Confirm threat
        </button>
        <button disabled={busy} onClick={() => send('false_positive')}
          className="text-xs rounded-md border border-edge text-dim px-2.5 py-1 hover:bg-panel-2 disabled:opacity-50">
          False positive (roll back)
        </button>
      </div>
      {result && !result.error && (
        <p className="text-[11px] text-dim">
          Learned: {Object.entries(result.rules).map(([r, w]) => `${r} → ${Math.round(w * 100)}%`).join(', ') || 'no rules'}
          {result.training_samples_added > 0 && ` · ${result.training_samples_added} payload(s) queued for retraining`}
          {result.rolled_back?.length > 0 && ` · rolled back ${result.rolled_back.map((r) => r.tool).join(', ')}`}
        </p>
      )}
      {result?.error && <p className="text-[11px] text-sev-critical">{result.error}</p>}
    </div>
  )
}
