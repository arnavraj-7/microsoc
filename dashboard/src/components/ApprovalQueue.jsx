// Overview panel: actions the agents may not run without a human. That is every IP block,
// and for uncertain incidents also rate limits.
// `pending` comes from App (GET /api/actions?status=awaiting_approval).
import { Badge } from '@/components/ui/badge'
import ActionButtons from './ActionButtons'
import { Empty, Panel } from './ui'

// MCP tool names and how they are shown. Other tools show their own name.
const TOOL_LABEL = { block_ip: 'Block IP', rate_limit: 'Rate limit' }

/** Pending actions with the agent's reasoning. Clicking one opens its incident. */
export default function ApprovalQueue({ pending, analyst, onDone, onSelect }) {
  return (
    <Panel
      title="Waiting for your approval"
      right={pending.length > 0 && <Badge variant="destructive">{pending.length}</Badge>}
    >
      {pending.length === 0 ? (
        <Empty>No actions waiting for approval.</Empty>
      ) : (
        <ul className="space-y-3">
          {pending.map((a) => (
            <li key={a.id} className="rounded-lg border border-sev-high/40 bg-sev-high/5 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <button onClick={() => onSelect(a.incident_id)} className="min-w-0 text-left">
                  <div className="font-semibold">{TOOL_LABEL[a.tool] || a.tool} <span className="font-mono text-sm font-normal">{a.args.ip}</span></div>
                  <div className="text-xs text-dim underline underline-offset-2">Incident #{a.incident_id}</div>
                </button>
                <ActionButtons action={a} analyst={analyst} onDone={onDone} />
              </div>
              <p className="mt-2 text-sm">{a.reasoning}</p>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}
