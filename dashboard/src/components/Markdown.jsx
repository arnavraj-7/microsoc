// Small markdown renderer for Copilot answers. LLMs answer in markdown (**bold**, ### headings, lists).
// Covers only what they use: headings, bullet and numbered lists, bold, italics, `code`, paragraphs.
// Builds React elements, never raw HTML, so an answer cannot inject markup into the page.

/** Inline formatting: **bold**, *italic*, `code`. */
function inline(text, keyBase) {
  const out = []
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*)/g
  let last = 0
  let m
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index))
    const t = m[0]
    const key = `${keyBase}-${m.index}`
    // Bold text can hold `code` itself, so its inside is formatted too.
    if (t.startsWith('**')) out.push(<strong key={key} className="font-semibold">{inline(t.slice(2, -2), key)}</strong>)
    else if (t.startsWith('`')) out.push(<code key={key} className="rounded bg-panel px-1 py-0.5 font-mono text-[0.85em]">{t.slice(1, -1)}</code>)
    else out.push(<em key={key}>{t.slice(1, -1)}</em>)
    last = m.index + t.length
  }
  if (last < text.length) out.push(text.slice(last))
  return out
}

/** One list, numbered or bulleted, with any sub-lists under its items. */
function List({ list, k }) {
  const Tag = list.ordered ? 'ol' : 'ul'
  return (
    <Tag start={list.ordered ? list.start : undefined} className={`space-y-1 pl-5 ${list.ordered ? 'list-decimal' : 'list-disc'}`}>
      {list.items.map((it, j) => (
        <li key={j}>
          {inline(it.text, `${k}-${j}`)}
          {it.sub && <div className="mt-1"><List list={it.sub} k={`${k}-${j}`} /></div>}
        </li>
      ))}
    </Tag>
  )
}

/** Whole answer: groups lines into headings, lists and paragraphs. */
export default function Markdown({ text }) {
  const blocks = []
  let list = null // { ordered, start, items } while inside a list; an item may hold a nested list
  let para = []

  const flushPara = () => {
    if (para.length) blocks.push({ kind: 'p', text: para.join(' ') })
    para = []
  }
  const flushList = () => {
    if (list) blocks.push({ kind: 'list', ...list })
    list = null
  }

  for (const raw of (text || '').split('\n')) {
    const line = raw.trimEnd()
    const heading = line.match(/^\s*#{1,6}\s+(.*)$/)
    const bullet = line.match(/^(\s*)[*-]\s+(.*)$/)
    const numbered = line.match(/^(\s*)\d+[.)]\s+(.*)$/)
    if (!line.trim()) { flushPara(); flushList(); continue }
    if (heading) { flushPara(); flushList(); blocks.push({ kind: 'h', text: heading[1] }); continue }
    if (bullet || numbered) {
      flushPara()
      const ordered = Boolean(numbered)
      const [, indent, body] = bullet || numbered
      const last = list?.items.at(-1)
      // Indented under an item: a sub-list of that item (models put details under each numbered entry).
      if (indent.length >= 2 && last) {
        last.sub = last.sub || { ordered, start: 1, items: [] }
        last.sub.items.push({ text: body })
        continue
      }
      if (!list || list.ordered !== ordered) {
        flushList()
        list = { ordered, start: ordered ? Number(line.match(/\d+/)[0]) : 1, items: [] }
      }
      list.items.push({ text: body })
      continue
    }
    flushList()
    para.push(line.trim())
  }
  flushPara(); flushList()

  return (
    <div className="space-y-2">
      {blocks.map((b, i) => {
        if (b.kind === 'h') return <p key={i} className="font-semibold">{inline(b.text, i)}</p>
        if (b.kind === 'p') return <p key={i}>{inline(b.text, i)}</p>
        return <List key={i} list={b} k={i} />
      })}
    </div>
  )
}
