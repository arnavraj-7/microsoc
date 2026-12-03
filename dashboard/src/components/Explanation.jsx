// Renders a detection's explanation: the payload with the characters that drove the
// decision highlighted (red = signature match, amber = model attention), the factors
// with their weights, and the one-line summary.
//
// Used in the Evidence section of IncidentDetail. The data is the `explanation` field of a detection,
// built by microsoc/detection/explain.py. It arrives with GET /api/incidents/{id}.

/** Cut the payload into pieces, so each highlighted piece can be drawn as one element. */
function segments(text, highlights) {
  // Split text into runs, each tagged with the strongest highlight covering it.
  const marks = new Array(text.length).fill(null)
  for (const h of highlights) {
    for (let i = h.start; i < Math.min(h.end, text.length); i++) {
      // A signature match is stronger evidence than model attention, so it wins where both overlap.
      if (!marks[i] || (marks[i].source === 'model' && h.source === 'rule')) marks[i] = h
    }
  }
  const out = []
  for (let i = 0; i < text.length; i++) {
    const last = out[out.length - 1]
    // Same highlight as the previous character: extend that piece. Otherwise start a new one.
    if (last && last.mark === marks[i]) last.text += text[i]
    else out.push({ text: text[i], mark: marks[i] })
  }
  return out
}

/** The request text with its highlights. Hover one to see the rule or the attention value. */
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

/** Payload, summary and weighted factors of one detection. */
export default function Explanation({ detection }) {
  const ex = detection.explanation
  // No explanation stored with this detection: show the plain request.
  if (!ex) {
    return <div className="font-mono text-xs break-all">{detection.method} {detection.payload}</div>
  }
  return (
    <div className="space-y-1.5">
      <HighlightedPayload explanation={ex} method={detection.method} />
      <p className="text-xs">{ex.summary}</p>
      {ex.factors?.length > 0 && (
        <ul className="space-y-0.5">
          {/* Weights are 0 to 1. The bar is up to 60 px long, and at least 4 px so it can be seen. */}
          {ex.factors.map((f, i) => (
            <li key={i} className="flex items-center gap-2 text-xs text-dim">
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
