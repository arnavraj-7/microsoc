import { useEffect, useState } from 'react'
import { api, ATTACK_LABEL } from '../api'
import { Empty, Panel } from './ui'

const TYPE_COLOR = { sqli: '#ff4d5e', xss: '#ff8a3d', brute_force: '#f5c542', abnormal: '#4cc3ff' }
const KIND_LABEL = { distributed: 'Distributed attack', multi_vector: 'Multi-vector attacker', subnet: 'Same-subnet attackers' }

/** Attacker IPs (left) → targeted endpoints (right), edges coloured by attack type. */
function AttackGraph({ graph, highlight }) {
  const ips = graph.nodes.filter((n) => n.kind === 'ip').sort((a, b) => b.degree - a.degree).slice(0, 40)
  const eps = graph.nodes.filter((n) => n.kind === 'endpoint').sort((a, b) => b.degree - a.degree).slice(0, 40)
  if (!ips.length) return <Empty>No attacks in the last {graph.window_minutes} minutes.</Empty>
  const rowH = 22
  const height = Math.max(ips.length, eps.length) * rowH + 20
  const y = (list, id) => {
    const i = list.findIndex((n) => n.id === id)
    const offset = ((Math.max(ips.length, eps.length) - list.length) * rowH) / 2
    return i < 0 ? null : 20 + offset + i * rowH
  }
  const lit = new Set(highlight || [])
  return (
    <svg viewBox={`0 0 640 ${height}`} className="w-full" style={{ maxHeight: 560 }}>
      {graph.edges.map((e, i) => {
        const [ip, ep] = e.source.startsWith('ip:') ? [e.source, e.target] : [e.target, e.source]
        const y1 = y(ips, ip)
        const y2 = y(eps, ep)
        if (y1 == null || y2 == null) return null
        const dim = lit.size && !lit.has(ip.slice(3))
        return (
          <path key={i} d={`M 170 ${y1} C 320 ${y1}, 320 ${y2}, 470 ${y2}`} fill="none"
            stroke={TYPE_COLOR[e.attack_types[0]] || '#7f8ea8'} strokeOpacity={dim ? 0.12 : 0.75}
            strokeWidth={Math.min(1 + Math.log2(e.count + 1), 5)}>
            <title>{`${ip.slice(3)} → ${ep.slice(3)}: ${e.count} × ${e.attack_types.map((t) => ATTACK_LABEL[t] || t).join(', ')}`}</title>
          </path>
        )
      })}
      {ips.map((n) => (
        <g key={n.id} transform={`translate(165, ${y(ips, n.id)})`}>
          <circle r="5" fill={lit.has(n.label) ? '#f472b6' : '#dbe4f3'} />
          <text x="-10" dy="4" textAnchor="end" className="fill-ink font-mono" fontSize="11">{n.label}</text>
        </g>
      ))}
      {eps.map((n) => (
        <g key={n.id} transform={`translate(475, ${y(eps, n.id)})`}>
          <rect x="-5" y="-5" width="10" height="10" rx="2" fill="#7f8ea8" />
          <text x="10" dy="4" className="fill-ink font-mono" fontSize="11">{n.label.length > 22 ? n.label.slice(0, 21) + '…' : n.label}</text>
        </g>
      ))}
    </svg>
  )
}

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
            {data.rules.map((r) => (
              <tr key={r.rule_id} className="border-t border-edge/40">
                <td className="py-1 font-mono">{r.rule_id}</td><td>{r.tp}</td><td>{r.fp}</td>
                <td>
                  <span className="inline-block h-1.5 rounded-full align-middle mr-2"
                    style={{ width: `${r.weight * 60}px`, background: r.weight < 0.75 ? '#ff8a3d' : '#3ddc97' }} />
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

export default function ThreatIntel({ refreshKey, openIncident }) {
  const [graph, setGraph] = useState(null)
  const [adaptive, setAdaptive] = useState(null)
  const [focus, setFocus] = useState(null)

  useEffect(() => {
    api.correlation().then(setGraph).catch(() => {})
    api.adaptive().then(setAdaptive).catch(() => {})
  }, [refreshKey])

  const campaigns = graph?.campaigns || []
  return (
    <div className="grid gap-4 xl:grid-cols-[1.5fr_1fr]">
      <Panel title={`Attack graph · last ${graph?.window_minutes ?? 30} min`}
        right={<span className="text-[11px] text-dim">attacker IP → targeted endpoint</span>}>
        {graph ? <AttackGraph graph={graph} highlight={focus?.ips} /> : <Empty>Loading…</Empty>}
        <div className="flex flex-wrap gap-3 mt-2 text-[11px] text-dim">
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
                  className="rounded-lg border border-edge p-2.5 hover:border-pink-400/60">
                  <div className="text-xs font-semibold text-pink-300">{KIND_LABEL[c.kind] || c.kind}</div>
                  <div className="text-sm">{c.description}</div>
                  <div className="text-[11px] text-dim mt-1">
                    {c.attack_types.map((t) => ATTACK_LABEL[t] || t).join(', ')} · incidents{' '}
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
