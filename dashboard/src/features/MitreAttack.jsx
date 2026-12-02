import { useEffect, useState } from 'react'

// Inside an incident: the ATT&CK techniques it maps to.
function MitreBadges({ incident }) {
  const [techs, setTechs] = useState([])
  useEffect(() => {
    fetch(`/api/mitre/incident/${incident.id}`).then((r) => r.json()).then(setTechs).catch(() => {})
  }, [incident.id, incident.detection_count])
  if (!techs.length) return null
  return (
    <div>
      <h3 className="text-[11px] uppercase tracking-widest text-dim mb-2">MITRE ATT&amp;CK</h3>
      <div className="flex flex-wrap gap-1.5">
        {techs.map((t) => (
          <a key={t.id} href={t.url} target="_blank" rel="noreferrer" title={`${t.tactic}: ${t.name}`}
            className="rounded border border-edge bg-panel-2 px-2 py-0.5 text-[11px] hover:border-sev-low">
            <b className="font-mono">{t.id}</b> <span className="text-dim">{t.name}</span>
          </a>
        ))}
      </div>
    </div>
  )
}

export const features = [
  { id: 'mitre-badges', slot: 'incident', Component: MitreBadges },
]
