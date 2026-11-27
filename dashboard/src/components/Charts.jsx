import { useMemo } from 'react'
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
import { ATTACK_LABEL } from '../api'
import { Panel } from './ui'

const BUCKET_MS = 10_000
const WINDOW_MS = 5 * 60_000
const tooltipStyle = { background: '#0f1623', border: '1px solid #22304a', borderRadius: 8, fontSize: 12 }
const TYPE_COLOR = { sqli: '#ff4d5e', xss: '#ff8a3d', brute_force: '#f5c542', abnormal: '#4cc3ff' }

export function TrafficChart({ events }) {
  const data = useMemo(() => {
    const now = Date.now()
    const start = Math.floor((now - WINDOW_MS) / BUCKET_MS) * BUCKET_MS
    const buckets = new Map()
    for (let t = start; t <= now; t += BUCKET_MS) buckets.set(t, { t, clean: 0, threat: 0, blocked: 0 })
    for (const e of events) {
      const t = Math.floor(new Date(e.timestamp).getTime() / BUCKET_MS) * BUCKET_MS
      const b = buckets.get(t)
      if (b) b[e.verdict] = (b[e.verdict] || 0) + 1
    }
    return [...buckets.values()].map((b) => ({ ...b, label: new Date(b.t).toLocaleTimeString([], { minute: '2-digit', second: '2-digit' }) }))
  }, [events])

  return (
    <Panel title="Traffic · last 5 min" className="h-full">
      <ResponsiveContainer width="100%" height={190}>
        <AreaChart data={data} margin={{ left: -20, right: 4, top: 4 }}>
          <CartesianGrid stroke="#1b2740" vertical={false} />
          <XAxis dataKey="label" tick={{ fill: '#7f8ea8', fontSize: 10 }} interval={5} />
          <YAxis allowDecimals={false} tick={{ fill: '#7f8ea8', fontSize: 10 }} />
          <Tooltip contentStyle={tooltipStyle} />
          <Area type="monotone" dataKey="clean" stackId="1" stroke="#4cc3ff" fill="#4cc3ff" fillOpacity={0.15} isAnimationActive={false} />
          <Area type="monotone" dataKey="threat" stackId="1" stroke="#ff4d5e" fill="#ff4d5e" fillOpacity={0.35} isAnimationActive={false} />
          <Area type="monotone" dataKey="blocked" stackId="1" stroke="#3ddc97" fill="#3ddc97" fillOpacity={0.25} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </Panel>
  )
}

export function AttackTypeChart({ stats }) {
  const byType = stats?.by_attack_type || {}
  const bySource = stats?.by_source || {}
  const data = Object.keys(ATTACK_LABEL).map((k) => ({ key: k, name: ATTACK_LABEL[k], value: byType[k] || 0 }))
  return (
    <Panel title="Detections by type" className="h-full"
      right={<span className="text-[11px] text-dim">rule {bySource.rule || 0} · hybrid {bySource.hybrid || 0} · lstm-only {bySource.lstm || 0}</span>}>
      <ResponsiveContainer width="100%" height={190}>
        <BarChart data={data} layout="vertical" margin={{ left: 10, right: 16 }}>
          <XAxis type="number" allowDecimals={false} tick={{ fill: '#7f8ea8', fontSize: 10 }} />
          <YAxis type="category" dataKey="name" width={90} tick={{ fill: '#dbe4f3', fontSize: 12 }} />
          <Tooltip contentStyle={tooltipStyle} cursor={{ fill: '#ffffff08' }} />
          <Bar dataKey="value" radius={[0, 4, 4, 0]} isAnimationActive={false}>
            {data.map((d) => <Cell key={d.key} fill={TYPE_COLOR[d.key]} />)}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </Panel>
  )
}
