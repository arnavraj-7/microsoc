import { ATTACK_LABEL, time } from '../api'
import { Empty, Panel, SeverityBadge, Status } from './ui'

export default function Incidents({ incidents, selected, onSelect }) {
  return (
    <Panel title="Incidents">
      {incidents.length === 0 ? (
        <Empty>No incidents yet.</Empty>
      ) : (
        <div className="overflow-auto max-h-[420px] -mx-4 -my-2">
          <table className="w-full text-sm">
            <thead className="text-[11px] uppercase tracking-wider text-dim sticky top-0 bg-panel">
              <tr>
                <th className="pl-4 py-2 text-left font-medium">#</th>
                <th className="text-left font-medium">Attack</th>
                <th className="text-left font-medium">Source</th>
                <th className="text-left font-medium">Severity</th>
                <th className="text-right font-medium">Risk</th>
                <th className="text-right font-medium">Hits</th>
                <th className="text-left font-medium pl-3">Status</th>
                <th className="pr-4 text-right font-medium">Updated</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((inc) => (
                <tr
                  key={inc.id}
                  onClick={() => onSelect(inc.id)}
                  className={`cursor-pointer border-b border-edge/50 hover:bg-panel-2 ${selected === inc.id ? 'bg-panel-2' : ''}`}
                >
                  <td className="pl-4 py-2 text-dim tabular-nums">{inc.id}</td>
                  <td>{ATTACK_LABEL[inc.attack_type] || inc.attack_type}</td>
                  <td className="font-mono text-xs">{inc.src_ip}</td>
                  <td><SeverityBadge severity={inc.severity} /></td>
                  <td className="text-right tabular-nums">{inc.risk_score}</td>
                  <td className="text-right tabular-nums">{inc.detection_count}</td>
                  <td className="pl-3"><Status value={inc.status} /></td>
                  <td className="pr-4 text-right text-xs text-dim tabular-nums">{time(inc.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  )
}
