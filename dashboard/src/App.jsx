import { Bug, FileText, FlaskConical, Globe, Grid3x3, LayoutDashboard, MessageSquareText, Network, Puzzle, ShieldHalf } from 'lucide-react'
import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react'
import { Input } from '@/components/ui/input'
import { api, ATTACK_LABEL, useLive } from './api'
import ApprovalQueue from './components/ApprovalQueue'
import { AttackTypeChart, TrafficChart } from './components/Charts'
import Copilot from './components/Copilot'
import EventFeed from './components/EventFeed'
import FirewallPanel from './components/FirewallPanel'
import IncidentDetail from './components/IncidentDetail'
import Incidents from './components/Incidents'
import SeverityChart from './components/SeverityChart'
import StatTiles from './components/StatTiles'
import ThemeToggle from './components/ThemeToggle'
import ThreatIntel from './components/ThreatIntel'
import { Empty, Panel } from './components/ui'
import { tabFeatures } from './features/registry'

const ResponseFlow = lazy(() => import('./components/ResponseFlow'))
const ICON = {
  overview: LayoutDashboard, intel: Network, copilot: MessageSquareText, simulator: FlaskConical, map: Globe,
  mitre: Grid3x3, honeypot: Bug, reports: FileText,
}

function Health({ health }) {
  if (!health) return null
  const up = health.demo_app === 'up'
  return (
    <dl className="flex flex-wrap gap-x-5 gap-y-1 text-xs lg:flex-col lg:gap-3">
      <div><dt className="text-dim">Detector</dt><dd className="font-medium">{health.detector}</dd></div>
      <div className="max-w-full min-w-0"><dt className="text-dim">Planner</dt><dd className="truncate font-medium" title={health.llm}>{health.llm.split(' ')[0]}</dd></div>
      <div><dt className="text-dim">Demo app</dt><dd className={`font-medium ${up ? 'text-ok' : 'text-sev-high'}`}>{up ? 'Running' : 'Down'}</dd></div>
    </dl>
  )
}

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
  const shown = incidents.find((i) => i.id === selected) || incidents[0]

  return (
    <div className="min-h-full lg:grid lg:grid-cols-[220px_minmax(0,1fr)]">
      <aside className="border-b border-edge bg-panel px-4 py-3 lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col lg:gap-5 lg:border-r lg:border-b-0 lg:py-5">
        <div className="flex items-center gap-2.5">
          <span className="grid size-9 place-items-center rounded-lg bg-primary text-primary-foreground"><ShieldHalf className="size-5" /></span>
          <h1 className="text-xl font-semibold tracking-tight">MicroSOC</h1>
          <div className="ml-auto lg:hidden"><ThemeToggle /></div>
        </div>
        <nav aria-label="Sections" className="-mx-1 mt-3 flex gap-1 overflow-x-auto [scrollbar-width:none] lg:mx-0 lg:mt-0 lg:flex-col">
          {tabs.map((t) => {
            const Icon = ICON[t.id] || Puzzle
            const on = t.id === active.id
            return (
              <button key={t.id} onClick={() => setTab(t.id)} aria-current={on ? 'page' : undefined}
                className={`flex shrink-0 items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium ${on
                  ? 'bg-primary/10 text-primary' : 'text-dim hover:bg-panel-2 hover:text-ink'}`}>
                <Icon className="size-4" /> {t.label}
              </button>
            )
          })}
        </nav>
        <div className="mt-auto hidden space-y-4 lg:block">
          <Health health={health} />
          <label className="block space-y-1 text-xs text-dim">
            <span>Analyst name</span>
            <Input value={analyst} onChange={(e) => setAnalyst(e.target.value)} className="h-8 text-ink" />
          </label>
        </div>
      </aside>

      <main className="min-w-0 space-y-4 p-4 md:p-6">
        <header className="flex items-center justify-between gap-3">
          <h2 className="text-2xl font-semibold tracking-tight">{active.label}</h2>
          <div className="hidden lg:block"><ThemeToggle /></div>
        </header>

        {active.id === 'overview' ? (
          <>
            <Panel title={shown ? `Response to incident #${shown.id}: ${ATTACK_LABEL[shown.attack_type] || shown.attack_type} from ${shown.src_ip}` : 'Response pipeline'}>
              <Suspense fallback={<Empty>Loading…</Empty>}><ResponseFlow incidentId={shown?.id} refreshKey={refreshKey} /></Suspense>
            </Panel>

            <StatTiles stats={stats} />

            <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-[1.6fr_1fr_1fr]">
              <div className="min-w-0 lg:col-span-2 2xl:col-span-1"><TrafficChart events={events} /></div>
              <AttackTypeChart stats={stats} />
              <SeverityChart stats={stats} />
            </div>

            <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
              <div className="min-w-0 space-y-4">
                <ApprovalQueue pending={pending} analyst={analyst} onDone={refresh} onSelect={setSelected} />
                <Incidents incidents={incidents} selected={selected} onSelect={setSelected} />
                <EventFeed events={events} connected={connected} />
              </div>
              <div className="min-w-0 space-y-4">
                <IncidentDetail key={selected} incidentId={selected} refreshKey={refreshKey} analyst={analyst} onChanged={refresh} />
                <FirewallPanel firewall={firewall} alerts={alerts} />
              </div>
            </div>
          </>
        ) : (
          <active.Component {...shared} />
        )}

        <div className="space-y-3 lg:hidden">
          <Health health={health} />
          <label className="block max-w-xs space-y-1 text-xs text-dim">
            <span>Analyst name</span>
            <Input value={analyst} onChange={(e) => setAnalyst(e.target.value)} className="h-8 text-ink" />
          </label>
        </div>
      </main>
    </div>
  )
}
