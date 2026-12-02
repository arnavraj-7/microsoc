import { useEffect, useState } from 'react'
import { Empty, Panel, SectionTitle } from '../components/ui'

// Inside an incident: the ATT&CK techniques it maps to.
function MitreBadges({ incident }) {
  const [techs, setTechs] = useState([])
  useEffect(() => {
    fetch(`/api/mitre/incident/${incident.id}`).then((r) => r.json()).then(setTechs).catch(() => {})
  }, [incident.id, incident.detection_count])
  if (!techs.length) return null
  return (
    <div>
      <SectionTitle>MITRE ATT&amp;CK</SectionTitle>
      <div className="flex flex-wrap gap-1.5">
        {techs.map((t) => (
          <a key={t.id} href={t.url} target="_blank" rel="noreferrer" title={`${t.tactic}: ${t.name}`}
            className="rounded border border-edge bg-panel-2 px-2 py-0.5 text-xs hover:border-sev-low">
            <b className="font-mono">{t.id}</b> <span className="text-dim">{t.name}</span>
          </a>
        ))}
      </div>
    </div>
  )
}

// Own tab: tactics as columns, techniques coloured by how often they were seen.
function MitreMatrix({ refreshKey }) {
  const [data, setData] = useState(null)
  useEffect(() => {
    fetch('/api/mitre/matrix').then((r) => r.json()).then(setData).catch(() => {})
  }, [refreshKey])
  if (!data) return <Panel title="MITRE ATT&CK"><Empty>Loading…</Empty></Panel>
  const max = Math.max(1, ...data.columns.flatMap((c) => c.techniques.map((t) => t.count)))
  return (
    <Panel title="MITRE ATT&CK coverage" right={<span className="text-xs text-dim">{data.total_incidents} incidents mapped</span>}>
      <div className="grid gap-3 md:grid-cols-4 xl:grid-cols-7">
        {data.columns.map((col) => (
          <div key={col.tactic} className="space-y-2">
            <SectionTitle>{col.tactic}</SectionTitle>
            {col.techniques.map((t) => (
              <a key={t.id} href={t.url} target="_blank" rel="noreferrer"
                className="block rounded-md border border-edge p-2 text-xs hover:border-sev-low"
                style={{ background: t.count ? `color-mix(in srgb, var(--sev-critical) ${Math.round(10 + 30 * (t.count / max))}%, var(--card))` : undefined }}>
                <div className="font-mono font-semibold">{t.id}</div>
                <div>{t.name}</div>
                <div className="mt-1">{t.count} incident(s)</div>
              </a>
            ))}
          </div>
        ))}
      </div>
    </Panel>
  )
}

export const features = [
  { id: 'mitre-badges', slot: 'incident', Component: MitreBadges },
  { id: 'mitre', tab: 'ATT&CK', order: 30, Component: MitreMatrix },
]
