/* Overview panel: the latest 100 incidents, newest first (GET /api/incidents, loaded by App).
   One incident groups detections of one IP and one attack type (see record_detection in microsoc/store.py). */
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ATTACK_LABEL, time } from '../api'
import { Empty, Panel, SeverityBadge, Status } from './ui'

/** Click a row to open it in IncidentDetail. `selected` marks the open one. */
export default function Incidents({ incidents, selected, onSelect }) {
  return (
    <Panel title="Incidents">
      {incidents.length === 0 ? <Empty>No incidents yet.</Empty> : (
        <div className="-mx-3 max-h-[420px] overflow-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>#</TableHead>
                <TableHead>Attack</TableHead>
                <TableHead>Source</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>Risk</TableHead>
                <TableHead className="text-right">Hits</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Updated</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {incidents.map((inc) => (
                <TableRow key={inc.id} onClick={() => onSelect(inc.id)} data-state={selected === inc.id ? 'selected' : undefined}
                  className="cursor-pointer">
                  <TableCell>
                    {/* A real button as well, so the incident can be opened with the keyboard. */}
                    <button onClick={() => onSelect(inc.id)} aria-label={`Open incident ${inc.id}`} className="text-dim tabular-nums underline-offset-2 hover:underline">
                      {inc.id}
                    </button>
                  </TableCell>
                  <TableCell className="font-medium">{ATTACK_LABEL[inc.attack_type] || inc.attack_type}</TableCell>
                  <TableCell className="font-mono text-xs">{inc.src_ip}</TableCell>
                  <TableCell><SeverityBadge severity={inc.severity} /></TableCell>
                  <TableCell className="font-semibold tabular-nums">{inc.risk_score}</TableCell>
                  <TableCell className="text-right tabular-nums">{inc.detection_count}</TableCell>
                  <TableCell><Status value={inc.status} /></TableCell>
                  <TableCell className="text-right text-xs text-dim tabular-nums">{time(inc.updated_at)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </Panel>
  )
}
