// SOC Copilot page: chats that answer questions about MicroSOC's own data.
// Each question goes to POST /api/copilot (microsoc/copilot.py), which only has read-only tools.
// The chats themselves are kept by lib/useCopilotChats.js (saved in this browser).
import { MessageSquareText, Plus, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import Markdown from './Markdown'
import { Panel } from './ui'

// Shown as buttons while a chat is empty.
const EXAMPLES = [
  'Show brute-force attempts in the last hour',
  'Which IPs attacked us the most today?',
  'Is anything waiting for my approval?',
  'Any coordinated campaigns?',
  'Which rules have false positives?',
]

/** "14:05" for today, "3 Dec" for older chats. */
function when(ts) {
  const d = new Date(ts)
  return d.toDateString() === new Date().toDateString()
    ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString([], { day: 'numeric', month: 'short' })
}

/** "1 question", "3 questions". */
function questions(chat) {
  const n = chat.messages.filter((m) => m.role === 'you').length
  return `${n} question${n === 1 ? '' : 's'}`
}

/** Chat list on the left, the open chat on the right. `copilot` comes from useCopilotChats (via App). */
export default function Copilot({ copilot }) {
  const { chats, active, busyId, ask, newChat, select, remove } = copilot
  const [text, setText] = useState('')
  const busyHere = busyId === active.id
  // Empty element after the last message, used to scroll down.
  const end = useRef(null)

  // Scroll to the newest message when one arrives or another chat is opened.
  useEffect(() => {
    end.current?.scrollIntoView({ block: 'nearest' })
  }, [active.id, active.messages.length, busyHere])

  const send = (question) => {
    if (!question.trim() || busyId) return
    setText('')
    ask(question)
  }

  return (
    <Panel title="SOC Copilot" right={<span className="text-xs text-dim">Read-only, answers from MicroSOC data</span>}>
      <div className="grid gap-4 lg:grid-cols-[230px_minmax(0,1fr)]">
        <nav aria-label="Chats" className="space-y-2 lg:border-r lg:border-edge lg:pr-4">
          <Button variant="outline" size="sm" className="w-full justify-start" onClick={newChat}>
            <Plus /> New chat
          </Button>
          <ul className="flex gap-1 overflow-x-auto lg:max-h-[60vh] lg:flex-col lg:overflow-y-auto lg:overflow-x-visible">
            {chats.map((c) => {
              const on = c.id === active.id
              return (
                <li key={c.id} className="group relative shrink-0 lg:shrink">
                  <button onClick={() => select(c.id)} aria-current={on ? 'true' : undefined}
                    className={`flex w-full items-start gap-2 rounded-lg py-2 pl-2.5 pr-8 text-left text-sm ${on
                      ? 'bg-primary/10 text-primary' : 'text-dim hover:bg-panel-2 hover:text-ink'}`}>
                    <MessageSquareText className="mt-0.5 size-4 shrink-0" />
                    <span className="min-w-0">
                      <span className="block max-w-48 truncate">{c.title}</span>
                      <span className="block text-xs opacity-70">
                        {busyId === c.id ? 'Answering…' : `${questions(c)}, ${when(c.created)}`}
                      </span>
                    </span>
                  </button>
                  <button onClick={() => remove(c.id)} aria-label={`Delete chat ${c.title}`} title="Delete chat"
                    disabled={busyId === c.id}
                    className="absolute right-1.5 top-2 rounded p-1 text-dim opacity-0 hover:bg-panel-2 hover:text-ink focus-visible:opacity-100 group-hover:opacity-100 disabled:hidden">
                    <Trash2 className="size-3.5" />
                  </button>
                </li>
              )
            })}
          </ul>
        </nav>

        <div className="min-w-0 space-y-4">
          <div className="max-h-[60vh] space-y-3 overflow-auto pr-1">
            {active.messages.length === 0 && (
              <div className="space-y-2 text-sm text-dim">
                <p>Ask about incidents, attackers, approvals, campaigns or what the detectors learned. Follow-up questions use the earlier messages of this chat.</p>
                <div className="flex flex-wrap gap-2">
                  {EXAMPLES.map((q) => (
                    <button key={q} onClick={() => send(q)} disabled={Boolean(busyId)}
                      className="rounded-full border border-edge px-3 py-1 text-xs hover:bg-panel-2 disabled:opacity-50">{q}</button>
                  ))}
                </div>
              </div>
            )}
            {active.messages.map((m, i) => (
              <div key={i} className={m.role === 'you' ? 'text-right' : ''}>
                <div className={`inline-block max-w-[85%] rounded-xl px-3 py-2 text-left text-sm ${m.role === 'you'
                  ? 'bg-primary text-primary-foreground' : 'border border-edge bg-panel-2'}`}>
                  {/* Questions are shown as typed; answers are markdown. */}
                  {m.role === 'you' ? m.text : <Markdown text={m.text} />}
                </div>
                {m.mode && (
                  <div className="mt-0.5 text-xs text-dim">
                    {m.mode}{m.tools?.length ? `, used ${m.tools.map((t) => t.tool).join(', ')}` : ''}
                  </div>
                )}
              </div>
            ))}
            {busyHere && <p className="text-xs text-dim">Thinking…</p>}
            <div ref={end} />
          </div>
          <form onSubmit={(e) => { e.preventDefault(); send(text) }} className="flex gap-2">
            <Input value={text} onChange={(e) => setText(e.target.value)} aria-label="Question"
              placeholder={busyId && !busyHere ? 'Wait for the answer in the other chat…' : 'Ask the copilot…'} />
            <Button disabled={Boolean(busyId)}>Ask</Button>
          </form>
        </div>
      </div>
    </Panel>
  )
}
