import { useEffect, useState } from 'react'
import { api, ATTACK_LABEL, time } from '../api'
import { Slot } from '../features/registry'
import ActionButtons from './ActionButtons'
import { AGENT_STYLE, AgentNotes, FeedbackButtons, RiskBreakdown } from './AgentNotes'
import Explanation from './Explanation'
import { Empty, Panel, SeverityBadge, Status } from './ui'

const ACTOR_COLOR = {
  detector: 'bg-sev-medium',
  agent: 'bg-sev-low',
  analyst: 'bg-sev-high',
  ...Object.fromEntries(Object.entries(AGENT_STYLE).map(([k, v]) => [k, v.color])),
}

function Section({ title, children }) {
  return (
    <div>
      <h3 className="text-[11px] uppercase tracking-widest text-dim mb-2">{title}</h3>
      {children}
    </div>
  )
}

export default function IncidentDetail({ incidentId, refreshKey, analyst, onChanged }) {
  const [data, setData] = useState(null)
  const [report, setReport] = useState('')

  useEffect(() => {
    if (!incidentId) return
    let alive = true
    api.incident(incidentId).then((d) => alive && setData(d)).catch(() => {})
    return () => { alive = false }
  }, [incidentId, refreshKey])

  if (!incidentId) return <Panel title="Incident detail"><Empty>Select an incident to investigate.</Empty></Panel>
  if (!data) return <Panel title="Incident detail"><Empty>Loading…</Empty></Panel>

  const { incident: inc, detections, actions, timeline, campaigns = [] } = data
  return (
    <Panel
      title={`Incident #${inc.id}`}
      right={
        <button onClick={() => (inc.report ? setReport(inc.report) : api.report(inc.id).then((r) => setReport(r.report)))}
          className="text-xs rounded-md border border-edge px-2.5 py-1 hover:bg-panel-2">
          {report ? 'Report below' : 'Show report'}
        </button>
      }
    >
      <div className="space-y-5 text-sm">
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-lg font-semibold">{ATTACK_LABEL[inc.attack_type] || inc.attack_type}</span>
          <span className="font-mono text-dim">from {inc.src_ip}</span>
          <SeverityBadge severity={inc.severity} />
          <span className="text-dim">risk <b className="text-ink">{inc.risk_score}</b>/100</span>
          <Status value={inc.status} />
        </div>

        {campaigns.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {campaigns.map((c) => (
              <span key={c.id} className="rounded-full border border-pink-400/50 bg-pink-400/10 px-2 py-0.5 text-[11px] text-pink-300">
                campaign · {c.description}
              </span>
            ))}
          </div>
        )}

        {inc.summary && (
          <div className="rounded-lg bg-panel-2 p-3 space-y-1.5">
            <p>{inc.summary}</p>
            <p className="text-xs text-dim"><b className="text-ink/80">Reasoning:</b> {inc.reasoning}</p>
          </div>
        )}

        <Slot name="incident" incident={inc} detections={detections} actions={actions} />

        <Section title="Agent team">
          <AgentNotes timeline={timeline} />
        </Section>

        <Section title="Risk breakdown">
          <RiskBreakdown timeline={timeline} />
        </Section>

        <Section title="Response actions">
          {actions.length === 0 ? <p className="text-dim text-xs">Agents are analysing…</p> : (
            <ul className="space-y-2">
              {[...actions].reverse().map((a) => (
                <li key={a.id} className="rounded-lg border border-edge p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs">{a.tool}({Object.entries(a.args).map(([k, v]) => `${k}=${v}`).join(', ')})</span>
                    {a.status === 'awaiting_approval'
                      ? <ActionButtons action={a} analyst={analyst} onDone={onChanged} />
                      : <Status value={a.status} />}
                  </div>
                  <p className="text-xs text-dim mt-1">{a.reasoning}{a.decided_by && ` · decided by ${a.decided_by}`}</p>
                  {a.verification && (
                    <p className={`text-xs mt-1 ${a.verification.verified ? 'text-ok' : 'text-sev-critical'}`}>
                      {a.verification.verified ? '✓ verified' : '✗ not verified'}: {a.verification.check || a.verification.reason}
                      {a.verification.probe === 'sent' && ` (probe → HTTP ${a.verification.status_code})`}
                      {a.verification.probe === 'skipped' && ' (live probe skipped)'}
                      {a.verification.retried && ' · after retry'}
                    </p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Section>

        <Section title="Analyst verdict">
          <FeedbackButtons incident={inc} analyst={analyst} onDone={onChanged} />
        </Section>

        <Section title={`Evidence (${detections.length})`}>
          <ul className="space-y-1.5 max-h-96 overflow-auto">
            {detections.slice(-10).reverse().map((d) => (
              <li key={d.id} className="rounded bg-panel-2 px-2.5 py-1.5 space-y-1">
                <Explanation detection={d} />
                <div className="text-[11px] text-dim">
                  {d.source} · conf {d.confidence.toFixed(2)} · {(d.rule_ids || []).join(', ')}
                </div>
              </li>
            ))}
          </ul>
        </Section>

        <Section title="Timeline (audit trail)">
          <ol className="relative border-l border-edge ml-1.5 space-y-2">
            {timeline.map((t) => (
              <li key={t.id} className="ml-4">
                <span className={`absolute -left-[5px] mt-1.5 size-2.5 rounded-full ${ACTOR_COLOR[t.actor] || 'bg-dim'}`} />
                <div className="text-xs">
                  <span className="text-dim tabular-nums">{time(t.ts)}</span>{' '}
                  <span className="font-semibold">{t.actor.replaceAll('_', ' ')}</span>{' '}
                  <span>{t.event.replaceAll('_', ' ')}</span>
                </div>
              </li>
            ))}
          </ol>
        </Section>

        {report && (
          <pre className="whitespace-pre-wrap rounded-lg bg-black/40 p-3 text-xs font-mono max-h-80 overflow-auto">{report}</pre>
        )}
      </div>
    </Panel>
  )
}
