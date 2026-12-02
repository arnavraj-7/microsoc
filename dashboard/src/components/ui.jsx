import { SEVERITY_COLOR } from '../api'

export function Panel({ title, right, children, className = '' }) {
  return (
    <section className={`rounded-xl border border-edge bg-panel/90 backdrop-blur flex flex-col min-h-0 ${className}`}>
      {title && (
        <header className="flex items-center justify-between px-4 py-2.5 border-b border-edge">
          <h2 className="text-xs font-semibold uppercase tracking-widest text-dim">{title}</h2>
          {right}
        </header>
      )}
      <div className="p-4 min-h-0 flex-1">{children}</div>
    </section>
  )
}

export function SeverityBadge({ severity }) {
  const color = SEVERITY_COLOR[severity] || 'var(--color-dim)'
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide"
      style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}
    >
      <span className="size-1.5 rounded-full" style={{ background: color }} />
      {severity}
    </span>
  )
}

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

export function Status({ value }) {
  return (
    <span className={`text-xs font-medium ${STATUS_STYLE[value] || 'text-dim'}`}>
      {String(value).replaceAll('_', ' ')}
    </span>
  )
}

export function Empty({ children }) {
  return <p className="text-sm text-dim py-6 text-center">{children}</p>
}
