// Overview chart. The counts are stats.by_severity from GET /api/stats (loaded by App).
import { Cell, Label, Pie, PieChart } from 'recharts'
import { ChartContainer, ChartTooltip, ChartTooltipContent } from '@/components/ui/chart'
import { SEVERITY_COLOR } from '../api'
import { Empty, Panel } from './ui'

// Always this order, most serious first.
const LEVELS = ['critical', 'high', 'medium', 'low']
const CONFIG = Object.fromEntries(LEVELS.map((k) => [k, { label: k[0].toUpperCase() + k.slice(1), color: SEVERITY_COLOR[k] }]))

/** Donut of incidents by severity, with the total in the middle. */
export default function SeverityChart({ stats }) {
  const counts = stats?.by_severity || {}
  const data = LEVELS.map((k) => ({ key: k, name: CONFIG[k].label, value: counts[k] || 0 }))
  // Draw only levels that occur. The legend on the right still lists all four.
  const shown = data.filter((d) => d.value > 0)
  const total = data.reduce((sum, d) => sum + d.value, 0)
  return (
    <Panel title="Incidents by severity" className="h-full">
      {total === 0 ? <Empty>No incidents yet.</Empty> : (
        <div className="flex items-center gap-4">
          <ChartContainer config={CONFIG} className="aspect-square h-44 shrink-0">
            <PieChart>
              <ChartTooltip content={<ChartTooltipContent hideLabel nameKey="key" />} />
              <Pie data={shown} dataKey="value" nameKey="key" innerRadius="66%" outerRadius="96%"
                paddingAngle={shown.length > 1 ? 3 : 0} cornerRadius={5} strokeWidth={0} isAnimationActive={false}>
                {shown.map((d) => <Cell key={d.key} fill={SEVERITY_COLOR[d.key]} />)}
                <Label content={({ viewBox }) => (
                  <text x={viewBox.cx} y={viewBox.cy} textAnchor="middle" dominantBaseline="middle">
                    <tspan x={viewBox.cx} dy="-0.2em" className="fill-foreground text-3xl font-semibold">{total}</tspan>
                    <tspan x={viewBox.cx} dy="1.7em" className="fill-muted-foreground text-xs">incidents</tspan>
                  </text>
                )} />
              </Pie>
            </PieChart>
          </ChartContainer>
          <ul className="flex-1 space-y-2 text-sm">
            {data.map((d) => (
              <li key={d.key} className="flex items-center gap-2">
                <span className="size-2.5 rounded-full" style={{ background: SEVERITY_COLOR[d.key] }} />
                <span className="text-dim">{d.name}</span>
                <b className="ml-auto tabular-nums">{d.value}</b>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Panel>
  )
}
