// Row of number tiles on the overview. All values come from GET /api/stats (loaded by App).
import { Activity, Ban, Hourglass, Radar, ShieldCheck, Siren } from 'lucide-react'
import { Card } from '@/components/ui/card'

/** One tile: icon, label, big number, and an optional line below. */
function Tile({ icon: Icon, label, value, accent = 'var(--color-primary)', sub }) {
  return (
    <Card className="gap-1 px-4 py-4 shadow-xs">
      <div className="flex items-center gap-2 text-xs text-dim">
        <Icon className="size-4 shrink-0" style={{ color: accent }} /> {label}
      </div>
      <div className="text-3xl font-semibold tracking-tight tabular-nums">{value ?? '-'}</div>
      <div className="min-h-4 text-xs text-dim">{sub}</div>
    </Card>
  )
}

/** The six tiles. Numbers show '-' until the first load finishes. */
export default function StatTiles({ stats }) {
  const s = stats || {}
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-6">
      <Tile icon={Activity} label="Events processed" value={s.events_total} sub={`Detector: ${s.detector_mode || '-'}`} />
      <Tile icon={Radar} label="Detections" value={s.detections} accent="var(--color-sev-medium)" />
      <Tile icon={Siren} label="Open incidents" value={s.open_incidents} accent="var(--color-sev-high)" sub={`${s.incidents ?? 0} in total`} />
      <Tile icon={Hourglass} label="Awaiting approval" value={s.pending_approvals} accent="var(--color-sev-critical)" />
      <Tile icon={Ban} label="Blocked IPs" value={s.blocked_ips} accent="var(--color-ok)" />
      <Tile icon={ShieldCheck} label="Requests stopped" value={s.blocked_requests} accent="var(--color-ok)" sub="By the firewall" />
    </div>
  )
}
