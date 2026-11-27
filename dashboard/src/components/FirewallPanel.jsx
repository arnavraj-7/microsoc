import { time } from '../api'
import { Empty, Panel, SeverityBadge } from './ui'

export default function FirewallPanel({ firewall, alerts }) {
  const blocked = firewall?.blocked || []
  const limits = firewall?.rate_limits || []
  return (
    <div className="grid gap-3">
      <Panel title="Simulated firewall">
        {blocked.length + limits.length === 0 ? <Empty>No active rules.</Empty> : (
          <ul className="space-y-1.5 text-xs">
            {blocked.map((b) => (
              <li key={`b-${b.ip}`} className="flex justify-between gap-2">
                <span className="font-mono"><span className="text-sev-critical font-semibold">BLOCK</span> {b.ip}</span>
                <span className="text-dim truncate">{b.reason}{b.expires_at && ` · until ${time(b.expires_at)}`}</span>
              </li>
            ))}
            {limits.map((r) => (
              <li key={`r-${r.ip}`} className="flex justify-between gap-2">
                <span className="font-mono"><span className="text-sev-medium font-semibold">LIMIT</span> {r.ip}</span>
                <span className="text-dim">{r.requests_per_minute} req/min</span>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      <Panel title="Alerts">
        {alerts.length === 0 ? <Empty>No alerts.</Empty> : (
          <ul className="space-y-2 max-h-56 overflow-auto">
            {alerts.map((a) => (
              <li key={a.id} className="text-xs">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={a.severity} />
                  <span className="font-medium truncate">{a.title}</span>
                </div>
                <div className="text-dim mt-0.5">{time(a.ts)} · {a.message}</div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  )
}
