function Tile({ label, value, accent, sub }) {
  return (
    <div className="rounded-xl border border-edge bg-panel/90 px-4 py-3">
      <div className="text-[11px] uppercase tracking-widest text-dim">{label}</div>
      <div className="mt-1 text-3xl font-semibold tabular-nums" style={{ color: accent }}>
        {value ?? '-'}
      </div>
      {sub && <div className="text-xs text-dim mt-0.5">{sub}</div>}
    </div>
  )
}

export default function StatTiles({ stats }) {
  const s = stats || {}
  return (
    <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
      <Tile label="Events processed" value={s.events_total} sub={`detector: ${s.detector_mode || '-'}`} />
      <Tile label="Detections" value={s.detections} accent="var(--color-sev-medium)" />
      <Tile label="Open incidents" value={s.open_incidents} accent="var(--color-sev-high)" sub={`${s.incidents ?? 0} total`} />
      <Tile label="Awaiting approval" value={s.pending_approvals} accent="var(--color-sev-critical)" />
      <Tile label="Blocked IPs" value={s.blocked_ips} accent="var(--color-ok)" />
      <Tile label="Requests stopped" value={s.blocked_requests} accent="var(--color-ok)" sub="by firewall" />
    </div>
  )
}
