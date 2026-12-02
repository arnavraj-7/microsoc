import { Pause, Play } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Slider } from '@/components/ui/slider'
import { time } from '../api'
import { SectionTitle } from '../components/ui'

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
      <SectionTitle>Replay</SectionTitle>
      <div className="flex items-center gap-3">
        <Button size="sm" variant="outline" onClick={toggle} className="w-20">
          {playing ? <><Pause /> Pause</> : <><Play /> Play</>}
        </Button>
        <Slider aria-label="Replay position" min={-1} max={steps.length - 1} value={[pos]}
          onValueChange={([v]) => { setPlaying(false); setPos(v) }} className="flex-1" />
        <span className="w-12 text-right text-xs text-dim tabular-nums">{pos + 1}/{steps.length}</span>
      </div>
      <div className="mt-2 min-h-12 rounded-lg bg-panel-2 p-3 text-xs">
        {current ? (
          <>
            <span className="text-dim tabular-nums">
              +{((new Date(current.ts).getTime() - start) / 1000).toFixed(1)}s, {time(current.ts)}
            </span>{' '}
            <b>{current.actor.replaceAll('_', ' ')}</b> {current.event.replaceAll('_', ' ')}
            {current.details?.note && <p className="mt-1 text-dim">{current.details.note}</p>}
          </>
        ) : <span className="text-dim">Press play to watch how this incident was handled.</span>}
      </div>
    </div>
  )
}

export const feature = { id: 'replay', slot: 'incident', order: 60, Component: TimelineReplay }
