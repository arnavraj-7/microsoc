import ActionButtons from './ActionButtons'
import { Empty, Panel } from './ui'

export default function ApprovalQueue({ pending, analyst, onDone, onSelect }) {
  return (
    <Panel
      title="Human approval queue"
      right={pending.length > 0 && <span className="text-xs font-semibold text-sev-critical">{pending.length} pending</span>}
    >
      {pending.length === 0 ? (
        <Empty>No actions waiting for approval.</Empty>
      ) : (
        <ul className="space-y-3">
          {pending.map((a) => (
            <li key={a.id} className="rounded-lg border border-sev-high/40 bg-sev-high/5 p-3">
              <div className="flex items-center justify-between gap-3">
                <button onClick={() => onSelect(a.incident_id)} className="text-left">
                  <div className="font-mono text-sm">
                    {a.tool}({Object.entries(a.args).map(([k, v]) => `${k}=${v}`).join(', ')})
                  </div>
                  <div className="text-xs text-dim">incident #{a.incident_id}</div>
                </button>
                <ActionButtons action={a} analyst={analyst} onDone={onDone} />
              </div>
              <p className="mt-2 text-xs text-ink/80"><span className="text-dim">Agent reasoning:</span> {a.reasoning}</p>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}
