import { useCallback, useEffect, useRef, useState } from 'react'
import { api, useLive } from './api'
import ApprovalQueue from './components/ApprovalQueue'
import { AttackTypeChart, TrafficChart } from './components/Charts'
import EventFeed from './components/EventFeed'
import FirewallPanel from './components/FirewallPanel'
import IncidentDetail from './components/IncidentDetail'
import Incidents from './components/Incidents'
import Copilot from './components/Copilot'
import StatTiles from './components/StatTiles'
import ThreatIntel from './components/ThreatIntel'
import { tabFeatures } from './features/registry'

export default function App() {
  const [stats, setStats] = useState(null)
  const [events, setEvents] = useState([])
  const [incidents, setIncidents] = useState([])
  const [pending, setPending] = useState([])
  const [firewall, setFirewall] = useState(null)
  const [alerts, setAlerts] = useState([])
  const [selected, setSelected] = useState(null)
  const [refreshKey, setRefreshKey] = useState(0)
  const [tab, setTab] = useState('overview')
  const [health, setHealth] = useState(null)
  const [analyst, setAnalyst] = useState(() => localStorage.getItem('analyst') || 'analyst')
  const timer = useRef(null)

  const refresh = useCallback(async () => {
    try {
      const [s, i, p, f, a] = await Promise.all([api.stats(), api.incidents(), api.pending(), api.firewall(), api.alerts()])
      setStats(s); setIncidents(i); setPending(p); setFirewall(f); setAlerts(a)
      setRefreshKey((k) => k + 1)
    } catch { /* backend not up yet */ }
  }, [])

  // Coalesce bursts of live messages into one refresh.
  const scheduleRefresh = useCallback(() => {
    clearTimeout(timer.current)
    timer.current = setTimeout(refresh, 400)
  }, [refresh])

  const connected = useLive((msg) => {
    if (msg.type === 'event') setEvents((prev) => [msg.data, ...prev].slice(0, 500))
    scheduleRefresh()
  })

  useEffect(() => {
    refresh()
    api.events().then(setEvents).catch(() => {})
    api.health().then(setHealth).catch(() => {})
    const poll = setInterval(refresh, 5000)
    return () => clearInterval(poll)
  }, [refresh])

  useEffect(() => { localStorage.setItem('analyst', analyst) }, [analyst])

  const openIncident = useCallback((id) => { setSelected(id); setTab('overview') }, [])
  const shared = { stats, events, incidents, analyst, refreshKey, refresh, openIncident }

  const tabs = [
    { id: 'overview', label: 'Overview' },
    { id: 'intel', label: 'Threat intel', Component: ThreatIntel },
    { id: 'copilot', label: 'Copilot', Component: Copilot },
    ...tabFeatures.map((f) => ({ id: f.id, label: f.tab, Component: f.Component })),
  ]
  const active = tabs.find((t) => t.id === tab) || tabs[0]

  return (
    <div className="mx-auto max-w-[1600px] p-4 md:p-6 space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            Micro<span className="text-sev-critical">SOC</span>
          </h1>
          <p className="text-xs text-dim">Agentic AI-powered security operations center</p>
        </div>
        {health && (
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-dim">
            <span>detector <b className="text-ink">{health.detector}</b></span>
            <span>planner <b className="text-ink">{health.llm}</b></span>
            <span>demo app <b className={health.demo_app === 'up' ? 'text-ok' : 'text-sev-high'}>{health.demo_app.split(' ')[0]}</b></span>
          </div>
        )}
        <label className="flex items-center gap-2 text-xs text-dim">
          Analyst
          <input value={analyst} onChange={(e) => setAnalyst(e.target.value)}
            className="rounded-md border border-edge bg-panel px-2 py-1 text-ink w-36 outline-none focus:border-sev-low" />
        </label>
      </header>

      {tabs.length > 1 && (
        <nav className="flex flex-wrap gap-1 border-b border-edge">
          {tabs.map((t) => (
            <button key={t.id} onClick={() => setTab(t.id)}
              className={`px-3 py-2 text-sm -mb-px border-b-2 ${t.id === active.id
                ? 'border-sev-low text-ink' : 'border-transparent text-dim hover:text-ink'}`}>
              {t.label}
            </button>
          ))}
        </nav>
      )}

      {active.id === 'overview' ? (
        <>
          <StatTiles stats={stats} />

          <div className="grid gap-4 lg:grid-cols-2">
            <TrafficChart events={events} />
            <AttackTypeChart stats={stats} />
          </div>

          <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
            <div className="space-y-4 min-w-0">
              <ApprovalQueue pending={pending} analyst={analyst} onDone={refresh} onSelect={setSelected} />
              <Incidents incidents={incidents} selected={selected} onSelect={setSelected} />
              <EventFeed events={events} connected={connected} />
            </div>
            <div className="space-y-4 min-w-0">
              <IncidentDetail key={selected} incidentId={selected} refreshKey={refreshKey} analyst={analyst} onChanged={refresh} />
              <FirewallPanel firewall={firewall} alerts={alerts} />
            </div>
          </div>
        </>
      ) : (
        <active.Component {...shared} />
      )}
    </div>
  )
}
