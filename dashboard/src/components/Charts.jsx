/* Two charts on the overview (Recharts): traffic over time and detections by attack type. */
import { useMemo } from 'react'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, LabelList, XAxis, YAxis } from 'recharts'
import { ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent } from '@/components/ui/chart'
import { ATTACK_LABEL } from '../api'
import { TYPE_COLOR } from './attackColors'
import { Panel } from './ui'

// Traffic chart: one point per 10 s, over the last 5 minutes.
const BUCKET_MS = 10_000
const WINDOW_MS = 5 * 60_000
// The three verdicts of an event. ChartContainer turns each colour into a --color-KEY variable.
const TRAFFIC = {
  clean: { label: 'Clean', color: 'var(--sev-low)' },
  threat: { label: 'Threat', color: 'var(--sev-critical)' },
  blocked: { label: 'Blocked', color: 'var(--ok)' },
}

/** Requests per 10 s by verdict. `events` is the live list held by App. */
export function TrafficChart({ events }) {
  const data = useMemo(() => {
    const now = Date.now()
    // Round down to a whole bucket, so start lines up with the buckets of the events below.
    const start = Math.floor((now - WINDOW_MS) / BUCKET_MS) * BUCKET_MS
    const buckets = new Map()
    // Create all buckets first: a quiet period must show as zero, not as a gap.
    for (let t = start; t <= now; t += BUCKET_MS) buckets.set(t, { t, clean: 0, threat: 0, blocked: 0 })
    for (const e of events) {
      const t = Math.floor(new Date(e.timestamp).getTime() / BUCKET_MS) * BUCKET_MS
      // Events older than 5 minutes have no bucket and are left out.
      const b = buckets.get(t)
      if (b) b[e.verdict] = (b[e.verdict] || 0) + 1
    }
    return [...buckets.values()].map((b) => ({ ...b, label: new Date(b.t).toLocaleTimeString([], { minute: '2-digit', second: '2-digit' }) }))
  }, [events])

  return (
    <Panel title="Traffic in the last 5 minutes" className="h-full">
      <ChartContainer config={TRAFFIC} className="aspect-auto h-56 w-full">
        <AreaChart data={data} margin={{ left: -24, right: 20, top: 8 }}>
          {/* Colour fade under each line. */}
          <defs>
            {Object.keys(TRAFFIC).map((k) => (
              <linearGradient key={k} id={`fill-${k}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={`var(--color-${k})`} stopOpacity={0.5} />
                <stop offset="100%" stopColor={`var(--color-${k})`} stopOpacity={0.04} />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid vertical={false} strokeDasharray="3 5" />
          {/* interval 5 = a label on every sixth point, so once a minute. */}
          <XAxis dataKey="label" tick={{ fill: 'var(--muted-foreground)' }} tickLine={false} axisLine={false} tickMargin={8} interval={5} />
          <YAxis allowDecimals={false} tick={{ fill: 'var(--muted-foreground)' }} tickLine={false} axisLine={false} />
          <ChartTooltip content={<ChartTooltipContent />} />
          <ChartLegend content={<ChartLegendContent />} />
          {Object.keys(TRAFFIC).map((k) => (
            <Area key={k} type="monotone" dataKey={k} stroke={`var(--color-${k})`} strokeWidth={2}
              fill={`url(#fill-${k})`} isAnimationActive={false} />
          ))}
        </AreaChart>
      </ChartContainer>
    </Panel>
  )
}

// Text for the tooltip.
const DETECTIONS = { value: { label: 'Detections' } }

/** Detections per attack type, and how many came from rules, the model or both (GET /api/stats). */
export function AttackTypeChart({ stats }) {
  const byType = stats?.by_attack_type || {}
  const bySource = stats?.by_source || {}
  const data = Object.keys(ATTACK_LABEL).map((k) => ({ key: k, name: ATTACK_LABEL[k], value: byType[k] || 0 }))
  const empty = data.every((d) => d.value === 0)
  return (
    <Panel title="Detections by type" className="h-full">
      <ChartContainer config={DETECTIONS} className="aspect-auto h-48 w-full">
        <BarChart data={data} layout="vertical" margin={{ left: 4, right: 28 }} barCategoryGap={10}>
          {/* With no data yet, use 0 to 1 so the axis still has a valid range. */}
          <XAxis type="number" hide domain={[0, empty ? 1 : 'dataMax']} />
          <YAxis type="category" dataKey="name" width={96} tick={{ fill: 'var(--muted-foreground)' }} tickLine={false} axisLine={false} />
          <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel />} />
          <Bar dataKey="value" radius={6} background={{ fill: 'var(--muted)', radius: 6 }} isAnimationActive={false}>
            {data.map((d) => <Cell key={d.key} fill={TYPE_COLOR[d.key]} />)}
            <LabelList dataKey="value" position="right" fill="var(--foreground)" fontWeight={600} />
          </Bar>
        </BarChart>
      </ChartContainer>
      <p className="mt-2 text-xs text-dim">
        Found by rules {bySource.rule || 0}, rules and model {bySource.hybrid || 0}, model only {bySource.lstm || 0}
      </p>
    </Panel>
  )
}
