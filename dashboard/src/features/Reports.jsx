import { useEffect, useState } from 'react'
import { api, ATTACK_LABEL, time } from '../api'
import { Empty, Panel, SeverityBadge, Status } from '../components/ui'

function Reports({ refreshKey }) {
  const [incidents, setIncidents] = useState(null)
  useEffect(() => {
    api.incidents().then(setIncidents).catch(() => setIncidents([]))
  }, [refreshKey])

  return (
    <Panel title="Incident reports" right={<span className="text-[11px] text-dim">PDF, NIST SP 800-61 structure</span>}>
      {!incidents ? <Empty>Loading…</Empty> : incidents.length === 0 ? <Empty>No incidents yet.</Empty> : (
        <table className="w-full text-sm">
          <thead className="text-dim text-xs text-left">
            <tr><th className="py-1.5">#</th><th>Attack</th><th>Source</th><th>Severity</th><th>Status</th><th>Updated</th><th /></tr>
          </thead>
          <tbody>
            {incidents.map((inc) => (
              <tr key={inc.id} className="border-t border-edge/50">
                <td className="py-1.5 tabular-nums">{inc.id}</td>
                <td>{ATTACK_LABEL[inc.attack_type] || inc.attack_type}</td>
                <td className="font-mono">{inc.src_ip}</td>
                <td><SeverityBadge severity={inc.severity} /></td>
                <td><Status value={inc.status} /></td>
                <td className="text-dim tabular-nums">{time(inc.updated_at)}</td>
                <td className="text-right">
                  <a href={`/api/reports/${inc.id}.pdf`} target="_blank" rel="noreferrer"
                    className="text-xs rounded-md border border-edge px-2.5 py-1 hover:bg-panel-2">PDF</a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  )
}

export const feature = { id: 'reports', tab: 'Reports', order: 50, Component: Reports }
