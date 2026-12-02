import { useEffect, useRef, useState } from 'react'
import { time } from '../api'

// Inside an incident: replay its audit trail step by step, like a recording of the response.
function TimelineReplay({ incident }) {
  const [steps, setSteps] = useState([])
  const [pos, setPos] = useState(-1)
  const [playing, setPlaying] = useState(false)
  const timer = useRef(null)

  useEffect(() => {
    fetch(`/api/incidents/${incident.id}`).then((r) => r.json()).then((d) => setSteps(d.timeline || [])).catch(() => {})
  }, [incident.id, incident.status])

  useEffect(() => {
    if (!playing) return
    timer.current = setInterval(() => {
      setPos((p) => {
        if (p + 1 >= steps.length) {
          setPlaying(false)
          return p
        }
        return p + 1
      })
    }, 900)
    return () => clearInterval(timer.current)
  }, [playing, steps.length])

  if (steps.length < 2) return null
  const start = new Date(steps[0].ts).getTime()
  const current = steps[pos]
  const toggle = () => {
    if (pos >= steps.length - 1) setPos(-1)
    setPlaying(!playing)
  }
  return (
    <div>
      <h3 className="text-[11px] uppercase tracking-widest text-dim mb-2">Replay</h3>
      <div className="flex items-center gap-2">
        <button onClick={toggle} className="text-xs rounded-md border border-edge px-2.5 py-1 hover:bg-panel-2 w-16">
          {playing ? 'Pause' : 'Play'}
        </button>
        <input type="range" min={-1} max={steps.length - 1} value={pos}
          onChange={(e) => { setPlaying(false); setPos(Number(e.target.value)) }} className="flex-1" />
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
        ) : <span className="text-dim">Press play to watch how this incident was handled.</span>}
      </div>
    </div>
  )
}

export const feature = { id: 'replay', slot: 'incident', order: 60, Component: TimelineReplay }
