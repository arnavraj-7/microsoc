import { Label, PolarAngleAxis, PolarRadiusAxis, RadialBar, RadialBarChart } from 'recharts'
import { ChartContainer } from '@/components/ui/chart'
import { SEVERITY_COLOR } from '../api'

/** Risk score dial plus every point that went into it, as written by the risk assessor. */
export default function RiskGauge({ incident, timeline }) {
  const entry = timeline.findLast((t) => t.actor === 'risk_assessor' && t.details?.breakdown)
  const color = SEVERITY_COLOR[incident.severity] || 'var(--color-dim)'
  const parts = entry?.details.breakdown || []
  const max = Math.max(1, ...parts.map((p) => Math.abs(p.points)))
  return (
    <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
      <ChartContainer config={{ risk: { label: 'Risk', color } }} className="mx-auto aspect-square h-36 shrink-0">
        <RadialBarChart data={[{ risk: incident.risk_score }]} startAngle={225} endAngle={-45} innerRadius={52} outerRadius={70}>
          <PolarAngleAxis type="number" domain={[0, 100]} tick={false} axisLine={false} />
          <RadialBar dataKey="risk" background cornerRadius={8} fill="var(--color-risk)" isAnimationActive={false} />
          <PolarRadiusAxis tick={false} tickLine={false} axisLine={false}>
            <Label content={({ viewBox }) => (
              <text x={viewBox.cx} y={viewBox.cy} textAnchor="middle" dominantBaseline="middle">
                <tspan x={viewBox.cx} className="fill-foreground text-3xl font-semibold">{incident.risk_score}</tspan>
                <tspan x={viewBox.cx} dy="1.8em" className="fill-muted-foreground text-xs">of 100</tspan>
              </text>
            )} />
          </PolarRadiusAxis>
        </RadialBarChart>
      </ChartContainer>
      <ul className="min-w-0 flex-1 space-y-1.5 text-xs">
        {parts.map((p, i) => (
          <li key={i}>
            <div className="flex justify-between gap-3">
              <span className="text-dim">{p.factor}</span>
              <b className="tabular-nums">{p.points > 0 ? `+${p.points}` : p.points}</b>
            </div>
            <div className="mt-1 h-1 rounded-full bg-panel-2">
              <div className="h-full rounded-full" style={{ width: `${(Math.abs(p.points) / max) * 100}%`, background: color }} />
            </div>
          </li>
        ))}
      </ul>
    </div>
  )
}
