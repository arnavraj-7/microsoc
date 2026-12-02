// Renders a detection's explanation: the payload with the characters that drove the
// decision highlighted (red = signature match, amber = model attention), the factors
// with their weights, and the one-line summary.

function segments(text, highlights) {
  // Split text into runs, each tagged with the strongest highlight covering it.
  const marks = new Array(text.length).fill(null)
  for (const h of highlights) {
    for (let i = h.start; i < Math.min(h.end, text.length); i++) {
      if (!marks[i] || (marks[i].source === 'model' && h.source === 'rule')) marks[i] = h
    }
  }
  const out = []
  for (let i = 0; i < text.length; i++) {
    const last = out[out.length - 1]
    if (last && last.mark === marks[i]) last.text += text[i]
    else out.push({ text: text[i], mark: marks[i] })
  }
  return out
}

export function HighlightedPayload({ explanation, method }) {
  const { payload, highlights = [] } = explanation
  return (
    <div className="font-mono text-xs break-all leading-relaxed">
      {method && <span className="text-dim">{method} </span>}
      {segments(payload, highlights).map((s, i) =>
        s.mark ? (
          <mark key={i} title={s.mark.label}
            className={s.mark.source === 'rule'
              ? 'bg-sev-critical/25 text-ink rounded-sm underline decoration-sev-critical decoration-2'
              : 'bg-sev-medium/25 text-ink rounded-sm'}>
            {s.text}
          </mark>
        ) : <span key={i}>{s.text}</span>,
      )}
    </div>
  )
}

export default function Explanation({ detection }) {
  const ex = detection.explanation
  if (!ex) {
    return <div className="font-mono text-xs break-all">{detection.method} {detection.payload}</div>
  }
  return (
    <div className="space-y-1.5">
      <HighlightedPayload explanation={ex} method={detection.method} />
      <p className="text-[11px] text-ink/80">{ex.summary}</p>
      {ex.factors?.length > 0 && (
        <ul className="space-y-0.5">
          {ex.factors.map((f, i) => (
            <li key={i} className="flex items-center gap-2 text-[11px] text-dim">
              <span className="h-1.5 rounded-full bg-sev-low/70 shrink-0" style={{ width: `${Math.max(4, f.weight * 60)}px` }} />
              <span className="tabular-nums w-8 shrink-0">{Math.round(f.weight * 100)}%</span>
              <span className="truncate" title={f.factor}>{f.factor}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
