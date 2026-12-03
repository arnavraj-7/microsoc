// Threat intel page: attack graph, campaigns, and what the detectors learned from analysts.
// Data: GET /api/correlation (microsoc/correlation.py) and GET /api/adaptive (microsoc/adaptive.py).
import { lazy, Suspense, useEffect, useState } from 'react'
import { api, ATTACK_LABEL } from '../api'
import { TYPE_COLOR } from './attackColors'
import { Empty, Panel } from './ui'

// Loaded on demand, because the graph library is big.
const AttackGraph = lazy(() => import('./AttackGraph'))
// Campaign kinds of the correlator and the names shown to people.
const KIND_LABEL = { distributed: 'Distributed attack', multi_vector: 'Multi-vector attacker', subnet: 'Same-subnet attackers' }

/** Rule weights from analyst verdicts. TP / FP = confirmed / wrong incidents the rule fired in. */
function AdaptivePanel({ data }) {
  if (!data) return <Empty>Loading…</Empty>
  return (
    <div className="space-y-4 text-xs">
      <p className="text-dim">
        Analyst verdicts tune the detectors: each rule's weight is (TP + 4) / (TP + FP + 4) and scales its confidence.
        {' '}<b className="text-ink">{data.retraining_samples}</b> labelled payload(s) are queued for the next model retrain
        (<code className="font-mono">train --feedback</code>).
      </p>
      {data.rules.length === 0 ? <p className="text-dim">No feedback yet. Mark incidents as true or false positives.</p> : (
        <table className="w-full">
          <thead className="text-dim text-left"><tr><th className="py-1">Rule</th><th>TP</th><th>FP</th><th>Weight</th></tr></thead>
          <tbody>
            {/* Below 75% the bar turns orange. The risk assessor uses the same limit for unreliable rules. */}
            {data.rules.map((r) => (
              <tr key={r.rule_id} className="border-t border-edge/40">
                <td className="py-1 font-mono">{r.rule_id}</td><td>{r.tp}</td><td>{r.fp}</td>
                <td>
                  <span className="inline-block h-1.5 rounded-full align-middle mr-2"
                    style={{ width: `${r.weight * 60}px`, background: r.weight < 0.75 ? 'var(--sev-high)' : 'var(--ok)' }} />
                  {Math.round(r.weight * 100)}%
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {data.ips_under_review.length > 0 && (
        <p className="text-dim">
          Routed to human review (repeated false positives):{' '}
          {data.ips_under_review.map((r) => <span key={r.src_ip} className="font-mono text-ink mr-2">{r.src_ip}</span>)}
        </p>
      )}
    </div>
  )
}

/** The page. App passes `refreshKey` and `openIncident`. */
export default function ThreatIntel({ refreshKey, openIncident }) {
  const [graph, setGraph] = useState(null)
  const [adaptive, setAdaptive] = useState(null)
  // Campaign under the mouse. Its IPs are highlighted in the graph.
  const [focus, setFocus] = useState(null)

  useEffect(() => {
    api.correlation().then(setGraph).catch(() => {})
    api.adaptive().then(setAdaptive).catch(() => {})
  }, [refreshKey])

  const campaigns = graph?.campaigns || []
  return (
    <div className="grid gap-4 xl:grid-cols-[1.5fr_1fr]">
      <Panel title={`Attack graph, last ${graph?.window_minutes ?? 30} minutes`}
        right={<span className="text-xs text-dim">Circles are attacker IPs, squares are targeted pages</span>}>
        {graph ? (
          <Suspense fallback={<Empty>Loading…</Empty>}><AttackGraph graph={graph} highlight={focus?.ips} /></Suspense>
        ) : <Empty>Loading…</Empty>}
        <div className="flex flex-wrap gap-3 mt-2 text-xs text-dim">
          {/* Legend: line colour per attack type. */}
          {Object.entries(TYPE_COLOR).map(([k, c]) => (
            <span key={k} className="flex items-center gap-1"><span className="size-2 rounded-full" style={{ background: c }} />{ATTACK_LABEL[k]}</span>
          ))}
        </div>
      </Panel>
      <div className="space-y-4 min-w-0">
        <Panel title={`Campaigns (${campaigns.length})`}>
          {campaigns.length === 0 ? <Empty>No coordinated activity detected.</Empty> : (
            <ul className="space-y-2">
              {campaigns.map((c) => (
                <li key={c.id} onMouseEnter={() => setFocus(c)} onMouseLeave={() => setFocus(null)}
                  className="rounded-lg border border-edge p-2.5 hover:border-campaign/60">
                  <div className="text-xs font-semibold text-campaign">{KIND_LABEL[c.kind] || c.kind}</div>
                  <div className="text-sm">{c.description}</div>
                  <div className="text-xs text-dim mt-1">
                    {c.attack_types.map((t) => ATTACK_LABEL[t] || t).join(', ')}, incidents{' '}
                    {/* Jump to an incident of this campaign on the overview. */}
                    {c.incident_ids.map((id) => (
                      <button key={id} onClick={() => openIncident(id)} className="underline hover:text-ink mr-1">#{id}</button>
                    ))}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Adaptive learning">
          <AdaptivePanel data={adaptive} />
        </Panel>
      </div>
    </div>
  )
}
