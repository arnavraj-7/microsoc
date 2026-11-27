import { ATTACK_LABEL, time } from '../api'
import { Empty, Panel } from './ui'

const VERDICT = {
  clean: 'text-dim',
  threat: 'text-sev-critical',
  blocked: 'text-ok',
}

export default function EventFeed({ events, connected }) {
  return (
    <Panel
      title="Live security events"
      right={
        <span className={`flex items-center gap-1.5 text-[11px] ${connected ? 'text-ok' : 'text-sev-critical'}`}>
          <span className={`size-2 rounded-full ${connected ? 'bg-ok animate-pulse' : 'bg-sev-critical'}`} />
          {connected ? 'live' : 'reconnecting'}
        </span>
      }
    >
      {events.length === 0 ? (
        <Empty>Waiting for traffic. Start the demo app and send some requests.</Empty>
      ) : (
        <div className="overflow-auto max-h-[420px] -mx-4 -my-2">
          <table className="w-full text-xs">
            <tbody>
              {events.slice(0, 120).map((e, i) => (
                <tr key={`${e.timestamp}-${i}`} className={`border-b border-edge/50 ${e.verdict === 'threat' && i < 3 ? 'flash' : ''}`}>
                  <td className="pl-4 py-1.5 text-dim tabular-nums whitespace-nowrap">{time(e.timestamp)}</td>
                  <td className="px-2 font-mono whitespace-nowrap">{e.src_ip}</td>
                  <td className="px-2 font-mono text-dim">{e.method}</td>
                  <td className="px-2 font-mono max-w-[320px] truncate" title={`${e.path}${e.query ? '?' + e.query : ''} ${e.body || ''}`}>
                    {e.path}{e.query ? `?${decodeSafe(e.query)}` : ''}{e.body ? ` ${decodeSafe(e.body)}` : ''}
                  </td>
                  <td className="px-2 tabular-nums text-dim">{e.status}</td>
                  <td className={`pr-4 text-right font-semibold whitespace-nowrap ${VERDICT[e.verdict]}`}>
                    {e.verdict === 'threat' ? (e.attack_types || []).map((t) => ATTACK_LABEL[t] || t).join(', ') : e.verdict}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  )
}

function decodeSafe(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '))
  } catch {
    return s
  }
}
