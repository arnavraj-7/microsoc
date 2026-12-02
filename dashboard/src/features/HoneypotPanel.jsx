import { useEffect, useState } from 'react'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { time } from '../api'
import { Empty, Panel } from '../components/ui'

function HoneypotPanel({ refreshKey, openIncident }) {
  const [profiles, setProfiles] = useState(null)
  useEffect(() => {
    fetch('/api/honeypot').then((r) => r.json()).then(setProfiles).catch(() => setProfiles([]))
  }, [refreshKey])

  return (
    <Panel title="Honeypot" right={<span className="text-xs text-dim">Trap pages: /admin, /wp-login.php, /phpmyadmin, /.env, /backup.zip</span>}>
      {!profiles ? <Empty>Loading…</Empty> : profiles.length === 0 ? (
        <Empty>Nobody has touched a trap yet. Try opening http://127.0.0.1:5000/admin.</Empty>
      ) : (
        <Table>
          <TableHeader>
            <TableRow><TableHead>Attacker</TableHead><TableHead>Hits</TableHead><TableHead>Traps touched</TableHead><TableHead>Usernames tried</TableHead><TableHead>Last seen</TableHead><TableHead /></TableRow>
          </TableHeader>
          <TableBody>
            {profiles.map((p) => (
              <TableRow key={p.ip}>
                <TableCell className="font-mono">{p.ip}</TableCell>
                <TableCell className="tabular-nums">{p.hits}</TableCell>
                <TableCell className="font-mono text-xs">{p.paths.join(', ')}</TableCell>
                <TableCell className="font-mono text-xs">{p.usernames.join(', ') || '-'}</TableCell>
                <TableCell className="text-dim tabular-nums">{time(p.last_seen)}</TableCell>
                <TableCell>
                  {p.incident_id && (
                    <button onClick={() => openIncident(p.incident_id)} className="text-xs underline text-dim hover:text-ink">
                      incident #{p.incident_id}
                    </button>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Panel>
  )
}

export const feature = { id: 'honeypot', tab: 'Honeypot', order: 40, Component: HoneypotPanel }
