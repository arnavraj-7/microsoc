import { lazy, Suspense, useEffect, useState } from 'react'
import { ATTACK_LABEL } from '../api'
import { Empty, Panel } from '../components/ui'

const LeafletMap = lazy(() => import('../components/LeafletMap'))

function ThreatMap({ refreshKey }) {
  const [points, setPoints] = useState(null)

  useEffect(() => {
    fetch('/api/geo').then((r) => r.json()).then(setPoints).catch(() => setPoints([]))
  }, [refreshKey])

  if (!points) return <Panel title="Threat map"><Empty>Loading…</Empty></Panel>
  const counts = {}
  for (const p of points) counts[p.country] = (counts[p.country] || 0) + p.incidents
  const byCountry = Object.entries(counts).sort((a, b) => b[1] - a[1])

  return (
    <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
      <Panel title="Threat map" right={<span className="text-[11px] text-dim">private / test IPs are placed at demo locations</span>}>
        <Suspense fallback={<Empty>Loading…</Empty>}><LeafletMap points={points} /></Suspense>
      </Panel>
      <Panel title="Top source countries">
        {byCountry.length === 0 ? <Empty>No attacks yet.</Empty> : (
          <ul className="space-y-1.5 text-sm">
            {byCountry.map(([country, n]) => (
              <li key={country} className="flex justify-between"><span>{country}</span><b className="tabular-nums">{n}</b></li>
            ))}
          </ul>
        )}
        <h3 className="text-[11px] uppercase tracking-widest text-dim mt-4 mb-2">Attacking IPs</h3>
        <ul className="space-y-1 text-xs">
          {points.map((p) => (
            <li key={p.ip} className="flex justify-between gap-2">
              <span className="font-mono">{p.ip}</span>
              <span className="text-dim truncate">{p.attack_types.map((t) => ATTACK_LABEL[t] || t).join(', ')}</span>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  )
}

export const feature = { id: 'map', tab: 'Threat map', order: 20, Component: ThreatMap }
