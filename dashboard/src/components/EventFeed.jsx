/* Overview panel: the requests the backend saw, newest first, each with its verdict.
   `events` is App's list (GET /api/events, then live 'event' messages). `connected` is the WebSocket state. */
import { Table, TableBody, TableCell, TableRow } from '@/components/ui/table'
import { ATTACK_LABEL, time } from '../api'
import { Empty, Panel } from './ui'

// clean = nothing found, threat = detected, blocked = stopped by the simulated firewall.
const VERDICT = {
  clean: 'text-dim',
  threat: 'text-sev-critical',
  blocked: 'text-ok',
}

/** The live list, with a Live / Reconnecting indicator. */
export default function EventFeed({ events, connected }) {
  return (
    <Panel
      title="Live security events"
      right={
        <span className={`flex items-center gap-1.5 text-xs ${connected ? 'text-ok' : 'text-sev-critical'}`}>
          <span className={`size-2 rounded-full ${connected ? 'animate-pulse bg-ok' : 'bg-sev-critical'}`} />
          {connected ? 'Live' : 'Reconnecting'}
        </span>
      }
    >
      {events.length === 0 ? (
        <Empty>Waiting for traffic. Start the demo app and send some requests.</Empty>
      ) : (
        <div className="-mx-3 max-h-[420px] overflow-auto">
          <Table className="text-xs">
            <TableBody>
              {/* Draw 120 rows at most, to stay fast. Only a threat in the top three rows lights up. */}
              {events.slice(0, 120).map((e, i) => (
                <TableRow key={`${e.timestamp}-${i}`} className={e.verdict === 'threat' && i < 3 ? 'flash' : ''}>
                  <TableCell className="text-dim tabular-nums">{time(e.timestamp)}</TableCell>
                  <TableCell className="font-mono">{e.src_ip}</TableCell>
                  <TableCell className="font-mono text-dim">{e.method}</TableCell>
                  <TableCell className="max-w-[280px] truncate font-mono" title={`${e.path}${e.query ? '?' + e.query : ''} ${e.body || ''}`}>
                    {e.path}{e.query ? `?${decodeSafe(e.query)}` : ''}{e.body ? ` ${decodeSafe(e.body)}` : ''}
                  </TableCell>
                  <TableCell className="text-dim tabular-nums">{e.status}</TableCell>
                  <TableCell className={`text-right font-semibold ${VERDICT[e.verdict]}`}>
                    {e.verdict === 'threat' ? (e.attack_types || []).map((t) => ATTACK_LABEL[t] || t).join(', ') : e.verdict}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </Panel>
  )
}

/** Make a URL-encoded payload readable. Attack strings can be malformed: then show them as they are. */
function decodeSafe(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '))
  } catch {
    return s
  }
}
