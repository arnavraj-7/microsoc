// Root component: sidebar with the sections, and the page of the selected section.
//
// Data flow of the whole dashboard:
//   1. On load, App fetches the REST routes in api.js (stats, incidents, pending actions, firewall, alerts).
//   2. The backend pushes messages over the WebSocket /ws. Each one triggers a refetch, so the screen stays live.
//   3. Components get the result as props. After every refetch `refreshKey` goes up by one, which tells
//      components that load their own data (incident detail, map, reports and others) to load it again.
//
// Overview, Threat intel and Copilot are built in. The other sections come from features/registry.jsx.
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
import { useCopilotChats } from './lib/useCopilotChats'

// Loaded on demand as its own file, because the diagram library is big.
const ResponseFlow = lazy(() => import('./components/ResponseFlow'))
// Sidebar icon per section id. A section that is not listed gets the puzzle icon.
const ICON = {
  overview: LayoutDashboard, intel: Network, copilot: MessageSquareText, simulator: FlaskConical, map: Globe,
  mitre: Grid3x3, honeypot: Bug, reports: FileText,
}

/** Status from GET /api/health: detector mode, LLM used for planning, demo shop reachable or not. */
function Health({ health }) {
  if (!health) return null
  const up = health.demo_app === 'up'
  return (
    <dl className="flex flex-wrap gap-x-5 gap-y-1 text-xs lg:flex-col lg:gap-3">
      <div><dt className="text-dim">Detector</dt><dd className="font-medium">{health.detector}</dd></div>
      {/* health.llm looks like 'gemini:model (fallback ...)'. Show the first word, all of it on hover. */}
      <div className="max-w-full min-w-0"><dt className="text-dim">Planner</dt><dd className="truncate font-medium" title={health.llm}>{health.llm.split(' ')[0]}</dd></div>
      <div><dt className="text-dim">Demo app</dt><dd className={`font-medium ${up ? 'text-ok' : 'text-sev-high'}`}>{up ? 'Running' : 'Down'}</dd></div>
    </dl>
  )
}

/** The whole page. Holds the shared data and passes it down as props. */
export default function App() {
  const [stats, setStats] = useState(null)
  // Latest requests, newest first. Filled by /api/events, then by live 'event' messages.
  const [events, setEvents] = useState([])
  const [incidents, setIncidents] = useState([])
  // Actions waiting for a human decision.
  const [pending, setPending] = useState([])
  const [firewall, setFirewall] = useState(null)
  const [alerts, setAlerts] = useState([])
  // Id of the incident the user clicked, or null.
  const [selected, setSelected] = useState(null)
  const [refreshKey, setRefreshKey] = useState(0)
  const [tab, setTab] = useState('overview')
  const [health, setHealth] = useState(null)
  // Name written into the audit trail with each decision. Remembered in this browser.
  const [analyst, setAnalyst] = useState(() => localStorage.getItem('analyst') || 'analyst')
  // Copilot chats live here, not in the Copilot page, so they survive switching pages
  // (and an answer that arrives while another page is open is not lost). Saved in this browser.
  const copilot = useCopilotChats()
  // Pending timeout of scheduleRefresh. A ref, because changing it must not redraw the page.
  const timer = useRef(null)

  // Load the shared data, all requests at once. If one fails, keep what is on the screen.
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

  // Live messages. An 'event' is one request and goes straight into the feed (max 500 kept).
  // Every type (event, detection, incident, approval_requested, action, campaign) also causes a refetch.
  const connected = useLive((msg) => {
    if (msg.type === 'event') setEvents((prev) => [msg.data, ...prev].slice(0, 500))
    scheduleRefresh()
  })

  useEffect(() => {
    // First load, plus a poll every 5 s as a safety net in case a live message was missed.
    refresh()
    api.events().then(setEvents).catch(() => {})
    api.health().then(setHealth).catch(() => {})
    const poll = setInterval(refresh, 5000)
    return () => clearInterval(poll)
  }, [refresh])

  useEffect(() => { localStorage.setItem('analyst', analyst) }, [analyst])

  // Lets other sections (campaigns, honeypot) jump to an incident on the overview.
  const openIncident = useCallback((id) => { setSelected(id); setTab('overview') }, [])
  // Props that every section component receives. Each one takes what it needs.
  const shared = { stats, events, incidents, analyst, refreshKey, refresh, openIncident, copilot }

  const tabs = [
    { id: 'overview', label: 'Overview' },
    { id: 'intel', label: 'Threat intel', Component: ThreatIntel },
    { id: 'copilot', label: 'Copilot', Component: Copilot },
    ...tabFeatures.map((f) => ({ id: f.id, label: f.tab, Component: f.Component })),
  ]
  const active = tabs.find((t) => t.id === tab) || tabs[0]
  // The response pipeline shows the clicked incident, or the newest one (the API returns newest first).
  const shown = incidents.find((i) => i.id === selected) || incidents[0]

  return (
    <div className="min-h-full lg:grid lg:grid-cols-[220px_minmax(0,1fr)]">
      <aside className="border-b border-edge bg-panel px-4 py-3 lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col lg:gap-5 lg:border-r lg:border-b-0 lg:py-5">
        <div className="flex items-center gap-2.5">
          <span className="grid size-9 place-items-center rounded-lg bg-primary text-primary-foreground"><ShieldHalf className="size-5" /></span>
          <h1 className="text-xl font-semibold tracking-tight">MicroSOC</h1>
          <div className="ml-auto lg:hidden"><ThemeToggle /></div>
        </div>
        {/* Section buttons: a column on wide screens, a row that scrolls sideways on phones. */}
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
        {/* Health and analyst name on wide screens. Narrow screens get the same at the page end. */}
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

        {/* The overview is laid out here. Any other section draws its own component. */}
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
                {/* key: start fresh for each incident, so no data or open report of the last one is left. */}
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
