// Overview panel with everything about the selected incident, in four views:
// Response (risk, actions, verdict), Agents (their notes), Evidence (detections), Timeline (audit trail).
// Loads GET /api/incidents/{id}. App passes the id, the analyst name and `refreshKey`.
import { CircleCheck, CircleX, FileText } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { api, ATTACK_LABEL, time } from '../api'
import { Slot } from '../features/registry'
import ActionButtons from './ActionButtons'
import { AGENT_STYLE, AgentNotes, FeedbackButtons } from './AgentNotes'
import Explanation from './Explanation'
import RiskGauge from './RiskGauge'
import { Empty, Panel, SectionTitle, SeverityBadge, Status } from './ui'

// Dot colour in the timeline, per audit-trail actor. Agents reuse their AgentNotes colour, others are grey.
const ACTOR_COLOR = {
  detector: 'var(--sev-medium)',
  agent: 'var(--sev-low)',
  analyst: 'var(--sev-high)',
  ...Object.fromEntries(Object.entries(AGENT_STYLE).map(([k, v]) => [k, v.color])),
}

/** Heading with content below it. */
function Section({ title, children }) {
  return (
    <div>
      <SectionTitle>{title}</SectionTitle>
      {children}
    </div>
  )
}

/** Result of the verifier agent: the state check, and for a blocked IP the HTTP answer of the live probe. */
function Verification({ check }) {
  const Icon = check.verified ? CircleCheck : CircleX
  return (
    <p className={`mt-1.5 flex items-start gap-1.5 text-xs ${check.verified ? 'text-ok' : 'text-sev-critical'}`}>
      <Icon className="mt-px size-3.5 shrink-0" />
      <span>
        {check.verified ? 'Verified' : 'Not verified'}: {check.check || check.reason}
        {check.probe === 'sent' && ` (probe answered HTTP ${check.status_code})`}
        {check.probe === 'skipped' && ' (live probe skipped)'}
        {check.retried && ', after a retry'}
      </span>
    </p>
  )
}

/** The planned actions, each with its arguments, reasoning, status and verification. */
function Actions({ actions, analyst, onChanged }) {
  if (actions.length === 0) return <p className="text-xs text-dim">Agents are analysing…</p>
  return (
    <ul className="space-y-2">
      {/* The API sends newest first. Show them in the order they were planned. */}
      {[...actions].reverse().map((a) => (
        <li key={a.id} className="rounded-lg border border-edge p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="min-w-0 font-mono text-xs break-words">
              {/* The 'reason' argument is left out, because the reasoning is shown below. */}
              <b>{a.tool}</b> {Object.entries(a.args).filter(([k]) => k !== 'reason').map(([k, v]) => `${k}=${v}`).join(', ')}
            </span>
            {a.status === 'awaiting_approval'
              ? <ActionButtons action={a} analyst={analyst} onDone={onChanged} />
              : <Status value={a.status} />}
          </div>
          <p className="mt-1.5 text-xs text-dim">{a.reasoning}{a.decided_by && ` Decided by ${a.decided_by}.`}</p>
          {a.verification && <Verification check={a.verification} />}
        </li>
      ))}
    </ul>
  )
}

/** The panel itself. */
export default function IncidentDetail({ incidentId, refreshKey, analyst, onChanged }) {
  const [data, setData] = useState(null)
  // Report text while it is open, empty string while it is closed.
  const [report, setReport] = useState('')

  useEffect(() => {
    if (!incidentId) return
    // Load again when App refreshed. `alive` ignores an answer that arrives after this panel moved on.
    let alive = true
    api.incident(incidentId).then((d) => alive && setData(d)).catch(() => {})
    return () => { alive = false }
  }, [incidentId, refreshKey])

  if (!incidentId) return <Panel title="Incident detail"><Empty>Select an incident to investigate.</Empty></Panel>
  if (!data) return <Panel title="Incident detail"><Empty>Loading…</Empty></Panel>

  const { incident: inc, detections, actions, timeline, campaigns = [] } = data
  // Use the report the reporter agent stored. If there is none yet, ask the backend to write one.
  const showReport = () => (inc.report ? setReport(inc.report) : api.report(inc.id).then((r) => setReport(r.report)))
  return (
    <Panel title={`Incident #${inc.id}`}
      right={<Button size="sm" variant="outline" onClick={() => (report ? setReport('') : showReport())}><FileText /> {report ? 'Hide report' : 'Show report'}</Button>}>
      <div className="space-y-4 text-sm">
        <div>
          <div className="text-xl font-semibold tracking-tight">{ATTACK_LABEL[inc.attack_type] || inc.attack_type}</div>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="font-mono text-xs text-dim">{inc.src_ip}</span>
            <SeverityBadge severity={inc.severity} />
            <Status value={inc.status} />
          </div>
        </div>

        {/* Larger attack patterns this incident belongs to, found by the correlator. */}
        {campaigns.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {campaigns.map((c) => (
              <Badge key={c.id} variant="outline" className="border-campaign/40 bg-campaign/10 whitespace-normal text-campaign">
                Campaign: {c.description}
              </Badge>
            ))}
          </div>
        )}

        {report && (
          <pre className="max-h-80 overflow-auto rounded-lg bg-panel-2 p-3 font-mono text-xs whitespace-pre-wrap">{report}</pre>
        )}

        <Tabs defaultValue="response">
          <TabsList className="w-full">
            <TabsTrigger value="response">Response</TabsTrigger>
            <TabsTrigger value="agents">Agents</TabsTrigger>
            <TabsTrigger value="evidence">Evidence ({detections.length})</TabsTrigger>
            <TabsTrigger value="timeline">Timeline</TabsTrigger>
          </TabsList>

          <TabsContent value="response" className="space-y-5 pt-3">
            {inc.summary && (
              <div className="space-y-1.5 rounded-lg bg-panel-2 p-3">
                <p>{inc.summary}</p>
                <p className="text-xs text-dim">{inc.reasoning}</p>
              </div>
            )}
            <Section title="Risk score"><RiskGauge incident={inc} timeline={timeline} /></Section>
            <Section title="Response actions"><Actions actions={actions} analyst={analyst} onChanged={onChanged} /></Section>
            {/* Plugin features add their own parts here: ATT&CK badges and the replay. */}
            <Slot name="incident" incident={inc} detections={detections} actions={actions} />
            <Section title="Your verdict"><FeedbackButtons incident={inc} analyst={analyst} onDone={onChanged} /></Section>
          </TabsContent>

          <TabsContent value="agents" className="pt-3"><AgentNotes timeline={timeline} /></TabsContent>

          <TabsContent value="evidence" className="pt-3">
            <ul className="max-h-[640px] space-y-2 overflow-auto">
              {/* The last 10 of the loaded detections, newest first. */}
              {detections.slice(-10).reverse().map((d) => (
                <li key={d.id} className="space-y-1.5 rounded-lg border border-edge p-3">
                  <Explanation detection={d} />
                  <div className="text-xs text-dim">
                    Found by {d.source}, confidence {d.confidence.toFixed(2)}, {(d.rule_ids || []).join(', ')}
                  </div>
                </li>
              ))}
            </ul>
          </TabsContent>

          <TabsContent value="timeline" className="pt-3">
            <ol className="relative ml-1.5 space-y-2 border-l border-edge">
              {timeline.map((t) => (
                <li key={t.id} className="ml-4 text-xs">
                  <span className="absolute -left-[5px] mt-1 size-2.5 rounded-full" style={{ background: ACTOR_COLOR[t.actor] || 'var(--muted-foreground)' }} />
                  <span className="text-dim tabular-nums">{time(t.ts)}</span>{' '}
                  <b>{t.actor.replaceAll('_', ' ')}</b> {t.event.replaceAll('_', ' ')}
                </li>
              ))}
            </ol>
          </TabsContent>
        </Tabs>
      </div>
    </Panel>
  )
}
