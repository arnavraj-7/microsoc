import { useEffect, useState } from 'react'
import { ATTACK_LABEL } from '../api'
import { Empty, Panel } from '../components/ui'

const W = 720
const H = 360
// Equirectangular projection: longitude -> x, latitude -> y.
const project = (lat, lon) => [((lon + 180) / 360) * W, ((90 - lat) / 180) * H]

function Tooltip({ point }) {
  const [x, y] = project(point.lat, point.lon)
  return (
    <text x={Math.min(x + 10, W - 260)} y={Math.max(y - 10, 14)} fill="#dbe4f3" fontSize="12">
      {point.ip} · {point.city}, {point.country} · {point.incidents} incident(s)
    </text>
  )
}

function ThreatMap({ refreshKey }) {
  const [points, setPoints] = useState(null)
  const [hover, setHover] = useState(null)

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
        <svg viewBox={`0 0 ${W} ${H}`} className="w-full rounded-lg bg-black/30">
          {[-60, -30, 0, 30, 60].map((lat) => {
            const y = project(lat, 0)[1]
            return <line key={lat} x1={0} x2={W} y1={y} y2={y} stroke="#22304a" />
          })}
          {[-120, -60, 0, 60, 120].map((lon) => {
            const x = project(0, lon)[0]
            return <line key={lon} y1={0} y2={H} x1={x} x2={x} stroke="#22304a" />
          })}
          {points.map((p) => {
            const [x, y] = project(p.lat, p.lon)
            const r = 4 + Math.min(p.incidents, 10) * 1.5
            return (
              <g key={p.ip} onMouseEnter={() => setHover(p)} onMouseLeave={() => setHover(null)}>
                <circle cx={x} cy={y} r={r} fill="#ff4d5e" fillOpacity={0.25 + p.max_risk / 200} stroke="#ff4d5e" />
                <circle cx={x} cy={y} r={2} fill="#fff" />
              </g>
            )
          })}
          {hover && <Tooltip point={hover} />}
        </svg>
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
