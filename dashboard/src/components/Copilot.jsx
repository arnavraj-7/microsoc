// SOC Copilot page: a chat that answers questions about MicroSOC's own data.
// Each question goes to POST /api/copilot (microsoc/copilot.py), which only has read-only tools.
import { useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from '../api'
import { Panel } from './ui'

// Shown as buttons while the chat is empty.
const EXAMPLES = [
  'Show brute-force attempts in the last hour',
  'Which IPs attacked us the most today?',
  'Is anything waiting for my approval?',
  'Any coordinated campaigns?',
  'Which rules have false positives?',
]

/** Chat window. The messages are kept by App (chat, setChat), so they stay when you switch pages. */
export default function Copilot({ chat, setChat }) {
  const { messages, busy } = chat
  const setMessages = (f) => setChat((c) => ({ ...c, messages: f(c.messages) }))
  const setBusy = (busy) => setChat((c) => ({ ...c, busy }))
  const [text, setText] = useState('')
  // Empty element after the last message, used to scroll down.
  const end = useRef(null)

  // Add the question, wait for the answer, then add the answer (or the error).
  const ask = async (question) => {
    if (!question.trim() || busy) return
    setMessages((m) => [...m, { role: 'you', text: question }])
    setText('')
    setBusy(true)
    try {
      // r.mode says who answered (an LLM, or the offline parser). r.tools_used lists the lookups it made.
      const r = await api.ask(question)
      setMessages((m) => [...m, { role: 'copilot', text: r.answer, mode: r.mode, tools: r.tools_used }])
    } catch (e) {
      setMessages((m) => [...m, { role: 'copilot', text: `Error: ${e.message}` }])
    } finally {
      setBusy(false)
      // Wait until the new message is drawn, then scroll to it.
      setTimeout(() => end.current?.scrollIntoView({ behavior: 'smooth' }), 50)
    }
  }

  return (
    <Panel title="SOC Copilot" right={<span className="text-xs text-dim">Read-only, answers from MicroSOC data</span>}>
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
                ? 'bg-primary text-primary-foreground' : 'bg-panel-2 border border-edge'}`}>
                {m.text}
              </div>
              {m.mode && (
                <div className="text-xs text-dim mt-0.5">
                  {m.mode}{m.tools?.length ? `, used ${m.tools.map((t) => t.tool).join(', ')}` : ''}
                </div>
              )}
            </div>
          ))}
          {busy && <p className="text-xs text-dim">Thinking…</p>}
          <div ref={end} />
        </div>
        <form onSubmit={(e) => { e.preventDefault(); ask(text) }} className="flex gap-2">
          <Input value={text} onChange={(e) => setText(e.target.value)} placeholder="Ask the copilot…" aria-label="Question" />
          <Button disabled={busy}>Ask</Button>
        </form>
      </div>
    </Panel>
  )
}
