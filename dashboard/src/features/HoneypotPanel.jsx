import { useEffect, useState } from 'react'
import { time } from '../api'
import { Empty, Panel } from '../components/ui'

function HoneypotPanel({ refreshKey, openIncident }) {
  const [profiles, setProfiles] = useState(null)
  useEffect(() => {
    fetch('/api/honeypot').then((r) => r.json()).then(setProfiles).catch(() => setProfiles([]))
  }, [refreshKey])

  return (
    <Panel title="Honeypot" right={<span className="text-[11px] text-dim">trap pages: /admin, /wp-login.php, /phpmyadmin, /.env, /backup.zip</span>}>
      {!profiles ? <Empty>Loading…</Empty> : profiles.length === 0 ? (
        <Empty>Nobody has touched a trap yet. Try opening http://127.0.0.1:5000/admin.</Empty>
      ) : (
        <table className="w-full text-sm">
          <thead className="text-dim text-xs text-left">
            <tr><th className="py-1.5">Attacker</th><th>Hits</th><th>Traps touched</th><th>Usernames tried</th><th>Last seen</th><th /></tr>
          </thead>
          <tbody>
            {profiles.map((p) => (
              <tr key={p.ip} className="border-t border-edge/50">
                <td className="py-1.5 font-mono">{p.ip}</td>
                <td className="tabular-nums">{p.hits}</td>
                <td className="font-mono text-xs">{p.paths.join(', ')}</td>
                <td className="font-mono text-xs">{p.usernames.join(', ') || '-'}</td>
                <td className="text-dim tabular-nums">{time(p.last_seen)}</td>
                <td>
                  {p.incident_id && (
                    <button onClick={() => openIncident(p.incident_id)} className="text-xs underline text-dim hover:text-ink">
                      incident #{p.incident_id}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  )
}

export const feature = { id: 'honeypot', tab: 'Honeypot', order: 40, Component: HoneypotPanel }
