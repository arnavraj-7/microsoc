// Reports page (plugin): one PDF per incident, following the NIST SP 800-61 structure.
// The rows come from GET /api/incidents. The PDF link is GET /api/reports/{id}.pdf (plugins/report_pdf.py).
import { useEffect, useState } from 'react'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, ATTACK_LABEL, time } from '../api'
import { Empty, Panel, SeverityBadge, Status } from '../components/ui'

/** One row per incident with a PDF link. Reloads when App refreshes. */
function Reports({ refreshKey }) {
  const [incidents, setIncidents] = useState(null)
  useEffect(() => {
    api.incidents().then(setIncidents).catch(() => setIncidents([]))
  }, [refreshKey])

  return (
    <Panel title="Incident reports" right={<span className="text-xs text-dim">PDF, NIST SP 800-61 structure</span>}>
      {!incidents ? <Empty>Loading…</Empty> : incidents.length === 0 ? <Empty>No incidents yet.</Empty> : (
        <Table>
          <TableHeader>
            <TableRow><TableHead>#</TableHead><TableHead>Attack</TableHead><TableHead>Source</TableHead><TableHead>Severity</TableHead><TableHead>Status</TableHead><TableHead>Updated</TableHead><TableHead /></TableRow>
          </TableHeader>
          <TableBody>
            {incidents.map((inc) => (
              <TableRow key={inc.id}>
                <TableCell className="tabular-nums">{inc.id}</TableCell>
                <TableCell>{ATTACK_LABEL[inc.attack_type] || inc.attack_type}</TableCell>
                <TableCell className="font-mono">{inc.src_ip}</TableCell>
                <TableCell><SeverityBadge severity={inc.severity} /></TableCell>
                <TableCell><Status value={inc.status} /></TableCell>
                <TableCell className="text-dim tabular-nums">{time(inc.updated_at)}</TableCell>
                <TableCell className="text-right">
                  <a href={`/api/reports/${inc.id}.pdf`} target="_blank" rel="noreferrer"
                    className="text-xs rounded-md border border-edge px-2.5 py-1 hover:bg-panel-2">PDF</a>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Panel>
  )
}

export const feature = { id: 'reports', tab: 'Reports', order: 50, Component: Reports }
