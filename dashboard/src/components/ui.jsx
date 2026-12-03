// Small building blocks used all over the dashboard, on top of the generated shadcn parts in components/ui.
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardTitle } from '@/components/ui/card'
import { cn } from '@/lib/utils'
import { SEVERITY_COLOR } from '../api'

/** A card with a title row. `right` is shown at the end of that row. */
export function Panel({ title, right, children, className = '' }) {
  return (
    <Card className={cn('min-h-0 min-w-0 gap-0 py-0 shadow-xs', className)}>
      {title && (
        <div className="flex flex-wrap items-center justify-between gap-2 px-5 pt-4">
          <CardTitle className="text-sm">{title}</CardTitle>
          {right}
        </div>
      )}
      <CardContent className="min-h-0 flex-1 px-5 py-4">{children}</CardContent>
    </Card>
  )
}

/** Small heading inside a panel. */
export function SectionTitle({ children }) {
  return <h3 className="mb-2 text-xs font-semibold text-dim">{children}</h3>
}

/** Coloured severity label. The background is a 13% tint of the same colour. */
export function SeverityBadge({ severity }) {
  const color = SEVERITY_COLOR[severity] || 'var(--color-dim)'
  return (
    <Badge variant="outline" className="border-transparent font-semibold capitalize"
      style={{ color, background: `color-mix(in srgb, ${color} 13%, transparent)` }}>
      <span className="size-1.5 rounded-full" style={{ background: color }} />
      {severity}
    </Badge>
  )
}

// Text colour per status. Covers the statuses of incidents and of actions.
const STATUS_STYLE = {
  open: 'text-sev-medium',
  awaiting_approval: 'text-sev-high',
  mitigated: 'text-ok',
  action_failed: 'text-sev-critical',
  verified: 'text-ok',
  executed: 'text-sev-low',
  approved: 'text-sev-low',
  rejected: 'text-dim',
  failed: 'text-sev-critical',
  contained: 'text-ok',
  false_positive: 'text-dim',
  rolled_back: 'text-dim',
}

/** A status such as awaiting_approval, shown as readable text. */
export function Status({ value }) {
  return (
    <span className={cn('text-xs font-medium whitespace-nowrap', STATUS_STYLE[value] || 'text-dim')}>
      {String(value).replaceAll('_', ' ')}
    </span>
  )
}

/** Message for a panel that has no data or is still loading. */
export function Empty({ children }) {
  return <p className="py-8 text-center text-sm text-dim">{children}</p>
}
