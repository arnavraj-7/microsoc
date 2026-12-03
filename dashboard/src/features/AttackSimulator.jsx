// Simulator page (plugin): start ready-made attacks against the demo shop with one click.
// Backend: GET /api/simulate lists scenarios, POST /api/simulate/{name} starts one (plugins/simulator.py).
import { Bug, Code, Database, KeyRound, Network, ScanLine, ShoppingBag, Timer } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Panel } from '../components/ui'

// Icon per scenario name. A scenario that is not listed gets the bug icon.
const ICON = {
  normal: ShoppingBag, sqli: Database, xss: Code, brute_force: KeyRound, low_and_slow: Timer, scan: ScanLine, distributed: Network,
}

/** One card per scenario, and a short log of what was started. */
function AttackSimulator() {
  const [scenarios, setScenarios] = useState([])
  const [log, setLog] = useState([])

  // Reload every 2 s, so a button becomes active again when its scenario ends.
  const load = () => fetch('/api/simulate').then((r) => r.json()).then(setScenarios).catch(() => {})
  useEffect(() => {
    load()
    const t = setInterval(load, 2000)
    return () => clearInterval(t)
  }, [])

  // Start a scenario. The backend answers 409 if it is already running. Keep the last 20 log lines.
  const launch = async (name) => {
    const r = await fetch(`/api/simulate/${name}`, { method: 'POST' })
    const body = await r.json()
    setLog((l) => [`${new Date().toLocaleTimeString()} ${r.ok ? 'started' : 'failed'}: ${name}${r.ok ? '' : ` (${body.detail})`}`, ...l].slice(0, 20))
    load()
  }

  return (
    <Panel title="Attack simulator" right={<span className="text-xs text-dim">Sends real requests to the demo app</span>}>
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {scenarios.map((s) => {
          const Icon = ICON[s.name] || Bug
          return (
            <div key={s.name} className="flex flex-col gap-2 rounded-lg border border-edge p-4">
              <div className="flex items-center gap-2 font-semibold capitalize">
                <Icon className={`size-4 ${s.name === 'normal' ? 'text-ok' : 'text-sev-critical'}`} /> {s.name.replaceAll('_', ' ')}
              </div>
              <p className="flex-1 text-sm text-dim">{s.description}</p>
              <Button size="sm" variant="outline" disabled={s.running} onClick={() => launch(s.name)} className="self-start">
                {s.running ? 'Running…' : 'Launch'}
              </Button>
            </div>
          )
        })}
      </div>
      {log.length > 0 && (
        <ul className="mt-4 space-y-0.5 font-mono text-xs text-dim">{log.map((l, i) => <li key={i}>{l}</li>)}</ul>
      )}
    </Panel>
  )
}

export const feature = { id: 'simulator', tab: 'Simulator', order: 10, Component: AttackSimulator }
