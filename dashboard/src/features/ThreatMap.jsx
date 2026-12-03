// Threat map page (plugin): where attacks come from.
// Data: GET /api/geo (plugins/geoip.py), one entry per attacking IP with place, incident count and attack types.
import { lazy, Suspense, useEffect, useState } from 'react'
import { Bar, BarChart, LabelList, XAxis, YAxis } from 'recharts'
import { ChartContainer } from '@/components/ui/chart'
import { ATTACK_LABEL } from '../api'
import { Empty, Panel } from '../components/ui'

// Loaded on demand, because the map library is big.
const LeafletMap = lazy(() => import('../components/LeafletMap'))
// Label and colour of the country chart.
const CONFIG = { incidents: { label: 'Incidents', color: 'var(--sev-critical)' } }

/** Map on one side, countries and IPs on the other. Reloads when App refreshes. */
function ThreatMap({ refreshKey }) {
  const [points, setPoints] = useState(null)

  useEffect(() => {
    fetch('/api/geo').then((r) => r.json()).then(setPoints).catch(() => setPoints([]))
  }, [refreshKey])

  if (!points) return <Panel title="Threat map"><Empty>Loading…</Empty></Panel>
  // Add up incidents per country and keep the top 8.
  const counts = {}
  for (const p of points) counts[p.country] = (counts[p.country] || 0) + p.incidents
  const byCountry = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([country, incidents]) => ({ country, incidents }))

  return (
    <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
      <Panel title="Threat map" right={<span className="text-xs text-dim">Private and test IPs are placed at demo locations</span>}>
        <Suspense fallback={<Empty>Loading…</Empty>}><LeafletMap points={points} /></Suspense>
      </Panel>
      <div className="min-w-0 space-y-4">
        <Panel title="Top source countries">
          {/* The chart gets 34 px per country, so bars keep their thickness however many there are. */}
          {byCountry.length === 0 ? <Empty>No attacks yet.</Empty> : (
            <ChartContainer config={CONFIG} className="aspect-auto w-full" style={{ height: byCountry.length * 34 + 8 }}>
              <BarChart data={byCountry} layout="vertical" margin={{ left: 4, right: 24 }} barCategoryGap={8}>
                <XAxis type="number" hide />
                <YAxis type="category" dataKey="country" width={100} tick={{ fill: 'var(--muted-foreground)' }} tickLine={false} axisLine={false} />
                <Bar dataKey="incidents" fill="var(--color-incidents)" radius={6} isAnimationActive={false}>
                  <LabelList dataKey="incidents" position="right" fill="var(--foreground)" fontWeight={600} />
                </Bar>
              </BarChart>
            </ChartContainer>
          )}
        </Panel>
        <Panel title="Attacking IPs">
          <ul className="space-y-1.5 text-xs">
            {points.map((p) => (
              <li key={p.ip} className="flex justify-between gap-2">
                <span className="font-mono">{p.ip}</span>
                <span className="truncate text-dim">{p.attack_types.map((t) => ATTACK_LABEL[t] || t).join(', ')}</span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </div>
  )
}

export const feature = { id: 'map', tab: 'Threat map', order: 20, Component: ThreatMap }
