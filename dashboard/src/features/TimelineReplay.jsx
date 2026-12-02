import { useEffect, useState } from 'react'
import { time } from '../api'

// Inside an incident: replay its audit trail step by step, like a recording of the response.
function TimelineReplay({ incident }) {
  const [steps, setSteps] = useState([])
  const [pos, setPos] = useState(-1)

  useEffect(() => {
    fetch(`/api/incidents/${incident.id}`).then((r) => r.json()).then((d) => setSteps(d.timeline || [])).catch(() => {})
  }, [incident.id, incident.status])

  if (steps.length < 2) return null
  const start = new Date(steps[0].ts).getTime()
  const current = steps[pos]
  return (
    <div>
      <h3 className="text-[11px] uppercase tracking-widest text-dim mb-2">Replay</h3>
      <div className="flex items-center gap-2">
        <input type="range" min={-1} max={steps.length - 1} value={pos}
          onChange={(e) => setPos(Number(e.target.value))} className="flex-1" />
        <span className="text-[11px] text-dim tabular-nums w-14 text-right">{pos + 1}/{steps.length}</span>
      </div>
      <div className="mt-2 rounded-lg bg-panel-2 p-2.5 text-xs min-h-12">
        {current ? (
          <>
            <span className="text-dim tabular-nums">
              +{((new Date(current.ts).getTime() - start) / 1000).toFixed(1)}s · {time(current.ts)}
            </span>{' '}
            <b>{current.actor.replaceAll('_', ' ')}</b> {current.event.replaceAll('_', ' ')}
            {current.details?.note && <p className="text-dim mt-1">{current.details.note}</p>}
          </>
        ) : <span className="text-dim">Drag the slider to see how this incident was handled.</span>}
      </div>
    </div>
  )
}

export const feature = { id: 'replay', slot: 'incident', order: 60, Component: TimelineReplay }
