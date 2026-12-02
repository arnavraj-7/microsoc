import { useRef, useState } from 'react'
import { api } from '../api'
import { Panel } from './ui'

const EXAMPLES = [
  'Show brute-force attempts in the last hour',
  'Which IPs attacked us the most today?',
  'Is anything waiting for my approval?',
  'Any coordinated campaigns?',
  'Which rules have false positives?',
]

export default function Copilot() {
  const [messages, setMessages] = useState([])
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const end = useRef(null)

  const ask = async (question) => {
    if (!question.trim() || busy) return
    setMessages((m) => [...m, { role: 'you', text: question }])
    setText('')
    setBusy(true)
    try {
      const r = await api.ask(question)
      setMessages((m) => [...m, { role: 'copilot', text: r.answer, mode: r.mode, tools: r.tools_used }])
    } catch (e) {
      setMessages((m) => [...m, { role: 'copilot', text: `Error: ${e.message}` }])
    } finally {
      setBusy(false)
      setTimeout(() => end.current?.scrollIntoView({ behavior: 'smooth' }), 50)
    }
  }

  return (
    <Panel title="SOC Copilot" right={<span className="text-[11px] text-dim">read-only · answers from MicroSOC data</span>}>
      <div className="space-y-4">
        <div className="space-y-3 max-h-[60vh] overflow-auto pr-1">
          {messages.length === 0 && (
            <div className="text-sm text-dim space-y-2">
              <p>Ask about incidents, attackers, approvals, campaigns or what the detectors learned.</p>
              <div className="flex flex-wrap gap-2">
                {EXAMPLES.map((q) => (
                  <button key={q} onClick={() => ask(q)} className="rounded-full border border-edge px-3 py-1 text-xs hover:bg-panel-2">{q}</button>
                ))}
              </div>
            </div>
          )}
          {messages.map((m, i) => (
            <div key={i} className={m.role === 'you' ? 'text-right' : ''}>
              <div className={`inline-block max-w-[85%] rounded-xl px-3 py-2 text-sm whitespace-pre-wrap text-left ${m.role === 'you'
                ? 'bg-sev-low/15 border border-sev-low/30' : 'bg-panel-2 border border-edge'}`}>
                {m.text}
              </div>
              {m.mode && (
                <div className="text-[10px] text-dim mt-0.5">
                  {m.mode}{m.tools?.length ? ` · ${m.tools.map((t) => t.tool).join(', ')}` : ''}
                </div>
              )}
            </div>
          ))}
          {busy && <p className="text-xs text-dim">Thinking…</p>}
          <div ref={end} />
        </div>
        <form onSubmit={(e) => { e.preventDefault(); ask(text) }} className="flex gap-2">
          <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Ask the copilot…"
            className="flex-1 rounded-md border border-edge bg-panel px-3 py-2 text-sm outline-none focus:border-sev-low" />
          <button disabled={busy} className="rounded-md bg-sev-low/20 border border-sev-low/40 px-4 text-sm hover:bg-sev-low/30 disabled:opacity-50">
            Ask
          </button>
        </form>
      </div>
    </Panel>
  )
}
