import { useEffect, useState } from 'react'
import { Panel } from '../components/ui'

function AttackSimulator() {
  const [scenarios, setScenarios] = useState([])
  const [log, setLog] = useState([])

  const load = () => fetch('/api/simulate').then((r) => r.json()).then(setScenarios).catch(() => {})
  useEffect(() => {
    load()
    const t = setInterval(load, 2000)
    return () => clearInterval(t)
  }, [])

  const launch = async (name) => {
    const r = await fetch(`/api/simulate/${name}`, { method: 'POST' })
    const body = await r.json()
    setLog((l) => [`${new Date().toLocaleTimeString()} ${r.ok ? 'started' : 'failed'}: ${name}${r.ok ? '' : ` (${body.detail})`}`, ...l].slice(0, 20))
    load()
  }

  return (
    <Panel title="Attack simulator" right={<span className="text-[11px] text-dim">sends real requests to the demo app</span>}>
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {scenarios.map((s) => (
          <div key={s.name} className="rounded-lg border border-edge p-3 flex flex-col gap-2">
            <div className="font-semibold capitalize">{s.name.replaceAll('_', ' ')}</div>
            <p className="text-xs text-dim flex-1">{s.description}</p>
            <button disabled={s.running} onClick={() => launch(s.name)}
              className="self-start text-xs rounded-md border border-sev-critical/50 text-sev-critical px-3 py-1 hover:bg-sev-critical/10 disabled:opacity-50">
              {s.running ? 'Running…' : 'Launch'}
            </button>
          </div>
        ))}
      </div>
      {log.length > 0 && (
        <ul className="mt-4 text-xs font-mono text-dim space-y-0.5">{log.map((l, i) => <li key={i}>{l}</li>)}</ul>
      )}
    </Panel>
  )
}

export const feature = { id: 'simulator', tab: 'Simulator', order: 10, Component: AttackSimulator }
