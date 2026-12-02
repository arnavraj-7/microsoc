import '@xyflow/react/dist/base.css'
import { Handle, Position, ReactFlow } from '@xyflow/react'
import { ClipboardList, FileText, Gauge, Radar, ScanSearch, ShieldCheck, UserCheck, Zap } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useTheme } from '@/lib/theme'
import { api, time } from '../api'
import { Empty } from './ui'

const STAGES = [
  { id: 'detector', label: 'Detect', icon: Radar },
  { id: 'investigator', label: 'Investigate', icon: ScanSearch },
  { id: 'risk_assessor', label: 'Score risk', icon: Gauge },
  { id: 'planner', label: 'Plan', icon: ClipboardList },
  { id: 'approval', label: 'Human approval', icon: UserCheck },
  { id: 'responder', label: 'Act', icon: Zap },
  { id: 'verifier', label: 'Verify', icon: ShieldCheck },
  { id: 'reporter', label: 'Report', icon: FileText },
]
const COLOR = {
  done: 'var(--ok)', active: 'var(--primary)', waiting: 'var(--sev-high)', failed: 'var(--sev-critical)',
  skipped: 'var(--muted-foreground)', idle: 'var(--muted-foreground)',
}
const TEXT = { active: 'Working', waiting: 'Waiting for you', failed: 'Failed', skipped: 'Not needed', idle: 'Next' }

/** Work out where each stage stands from the audit trail of the latest agent run. */
function stageStates(incident, timeline) {
  const start = timeline.findLastIndex((t) => t.event === 'run_started')
  const run = timeline.slice(Math.max(start, 0))
  const last = (fn) => run.findLast(fn)
  const finished = last((t) => t.event === 'run_finished')
  const plan = last((t) => t.event === 'plan_ready')
  const asked = last((t) => t.event === 'approval_requested')
  const waiting = asked && incident.status === 'awaiting_approval'
  const unless = (stop, event) => (stop ? null : event)

  const found = {
    detector: timeline.find((t) => t.actor === 'detector') || timeline[0],
    investigator: last((t) => t.event === 'investigation_done'),
    risk_assessor: last((t) => t.event === 'risk_assessed'),
    planner: plan,
    approval: unless(waiting, last((t) => t.actor === 'analyst' && /^action_(approved|rejected)$/.test(t.event))),
    responder: unless(waiting, last((t) => t.actor === 'responder' && t.event.startsWith('action_'))),
    verifier: unless(waiting, last((t) => t.actor === 'verifier' && /^(action_verified|verification_failed)$/.test(t.event))),
    reporter: finished,
  }
  let reached = false // becomes true at the first stage that has not happened yet
  return STAGES.map((s) => {
    const event = found[s.id]
    if (event) {
      const bad = event.event === 'action_failed' || event.event === 'verification_failed'
      return { ...s, state: bad ? 'failed' : 'done', at: event.ts }
    }
    if (s.id === 'approval' && plan && !asked) return { ...s, state: 'skipped' }
    if (finished) return { ...s, state: 'skipped' }
    if (reached) return { ...s, state: 'idle' }
    reached = true
    return { ...s, state: s.id === 'approval' ? 'waiting' : 'active' }
  })
}

function StageNode({ data }) {
  const { icon: Icon, label, state, at, vertical } = data
  const live = state === 'active' || state === 'waiting'
  const quiet = state === 'idle' || state === 'skipped'
  return (
    <div className={`flex items-center ${vertical ? 'w-56 gap-3' : 'w-36 flex-col gap-2 text-center'}`} style={{ '--stage': COLOR[state] }}>
      <Handle type="target" position={vertical ? Position.Top : Position.Left} className="invisible"
        style={vertical ? { left: 24 } : { top: 24, left: 48 }} />
      <div className={`grid size-12 shrink-0 place-items-center rounded-full border-2 ${quiet ? 'border-dashed' : ''} ${live ? 'stage-pulse' : ''}`}
        style={{
          borderColor: 'var(--stage)', color: 'var(--stage)',
          background: `color-mix(in srgb, var(--stage) ${live || state === 'failed' ? 18 : 8}%, var(--card))`,
        }}>
        <Icon className="size-5" />
      </div>
      <div className={quiet ? 'text-dim' : 'text-ink'}>
        <div className="text-sm font-semibold">{label}</div>
        <div className="text-xs text-dim tabular-nums">{state === 'done' ? time(at) : TEXT[state]}</div>
      </div>
      <Handle type="source" position={vertical ? Position.Bottom : Position.Right} className="invisible"
        style={vertical ? { left: 24 } : { top: 24, right: 48 }} />
    </div>
  )
}

const nodeTypes = { stage: StageNode }
const fit = { padding: 0.04, maxZoom: 1 }

/** The response pipeline of one incident as a live flow diagram. */
export default function ResponseFlow({ incidentId, refreshKey }) {
  const theme = useTheme()
  const box = useRef(null)
  const flow = useRef(null)
  const [width, setWidth] = useState(0)
  const [data, setData] = useState(null)

  useEffect(() => {
    const ro = new ResizeObserver(([e]) => setWidth(Math.floor(e.contentRect.width)))
    ro.observe(box.current)
    return () => ro.disconnect()
  }, [])

  useEffect(() => {
    if (!incidentId) return undefined
    let alive = true
    api.incident(incidentId).then((d) => alive && setData(d)).catch(() => {})
    return () => { alive = false }
  }, [incidentId, refreshKey])

  const vertical = width > 0 && width < 720
  const { nodes, edges } = useMemo(() => {
    const stages = data ? stageStates(data.incident, data.timeline) : STAGES.map((s) => ({ ...s, state: 'idle' }))
    return {
      nodes: stages.map((s, i) => ({
        id: s.id, type: 'stage', position: vertical ? { x: 0, y: i * 72 } : { x: i * 156, y: 0 }, data: { ...s, vertical },
      })),
      edges: stages.slice(1).map((s, i) => {
        const live = s.state === 'active' || s.state === 'waiting'
        const past = s.state === 'done' || s.state === 'failed'
        return {
          id: `${stages[i].id}-${s.id}`, source: stages[i].id, target: s.id, type: 'straight', animated: live,
          style: { stroke: past || live ? COLOR[s.state] : 'var(--border)', strokeWidth: 2 },
        }
      }),
    }
  }, [data, vertical])

  useEffect(() => {
    const id = setTimeout(() => flow.current?.fitView(fit), 60)
    return () => clearTimeout(id)
  }, [width, vertical])

  return (
    <div ref={box} className="w-full" style={{ height: incidentId && vertical ? 590 : 120 }}>
      {!incidentId ? <Empty>No incidents yet. Launch an attack from the Simulator to watch the response here.</Empty> : width > 0 && (
        <ReactFlow key={vertical ? 'v' : 'h'} nodes={nodes} edges={edges} nodeTypes={nodeTypes} colorMode={theme}
          attributionPosition="top-right" onInit={(f) => { flow.current = f }} fitView fitViewOptions={fit} minZoom={0.3} style={{ background: 'transparent' }}
          nodesDraggable={false} nodesConnectable={false} nodesFocusable={false} edgesFocusable={false} elementsSelectable={false}
          panOnDrag={false} zoomOnScroll={false} zoomOnPinch={false} zoomOnDoubleClick={false} preventScrolling={false} />
      )}
    </div>
  )
}
