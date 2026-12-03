// Copilot chats: several conversations, saved in this browser (localStorage) so they survive a refresh.
// App calls this hook once and passes the result to the Copilot page, so a pending answer is not lost
// when you switch pages. Each question is sent with the last messages of its own chat, so the model
// can follow up; another chat's messages are never sent.
import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'

const KEY = 'copilot-chats'
const MAX_CHATS = 30 // oldest chats are dropped beyond this
const HISTORY = 10 // earlier messages sent with each question

const makeChat = () => ({
  id: globalThis.crypto?.randomUUID?.() ?? String(Date.now() + Math.random()),
  title: 'New chat',
  created: Date.now(),
  messages: [],
})

/** Saved chats, or one empty chat on the first visit (or if the saved data is broken). */
function load() {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY))
    if (saved?.chats?.length) return saved
  } catch { /* broken data: start fresh */ }
  const chat = makeChat()
  return { chats: [chat], activeId: chat.id }
}

export function useCopilotChats() {
  const [state, setState] = useState(load)
  // Id of the chat waiting for an answer, or null. One question at a time.
  const [busyId, setBusyId] = useState(null)

  useEffect(() => { localStorage.setItem(KEY, JSON.stringify(state)) }, [state])

  const active = state.chats.find((c) => c.id === state.activeId) || state.chats[0]

  // Add a message to one chat. The first question becomes the chat's title.
  const addMessage = useCallback((id, msg) => setState((s) => ({
    ...s,
    chats: s.chats.map((c) => c.id !== id ? c : {
      ...c,
      title: c.messages.length === 0 && msg.role === 'you' ? msg.text.slice(0, 60) : c.title,
      messages: [...c.messages, msg],
    }),
  })), [])

  const ask = useCallback(async (question) => {
    if (!question.trim() || busyId) return
    const id = active.id
    // Earlier messages of this chat, without failed answers, in the shape the API expects.
    const history = active.messages.filter((m) => !m.error).slice(-HISTORY)
      .map((m) => ({ role: m.role === 'you' ? 'user' : 'assistant', text: m.text.slice(0, 4000) }))
    addMessage(id, { role: 'you', text: question })
    setBusyId(id)
    try {
      // r.mode says who answered (an LLM, or the offline parser). r.tools_used lists the lookups it made.
      const r = await api.ask(question, history)
      addMessage(id, { role: 'copilot', text: r.answer, mode: r.mode, tools: r.tools_used })
    } catch (e) {
      addMessage(id, { role: 'copilot', text: `Error: ${e.message}`, error: true })
    } finally {
      setBusyId(null)
    }
  }, [active, busyId, addMessage])

  // Start a new chat. If the open chat is still empty, keep using it instead of making another.
  const newChat = useCallback(() => setState((s) => {
    const open = s.chats.find((c) => c.id === s.activeId)
    if (open && open.messages.length === 0) return s
    const chat = makeChat()
    return { chats: [chat, ...s.chats].slice(0, MAX_CHATS), activeId: chat.id }
  }), [])

  const select = useCallback((id) => setState((s) => ({ ...s, activeId: id })), [])

  // Delete a chat. Deleting the last one leaves a fresh empty chat.
  const remove = useCallback((id) => setState((s) => {
    const chats = s.chats.filter((c) => c.id !== id)
    if (chats.length === 0) {
      const chat = makeChat()
      return { chats: [chat], activeId: chat.id }
    }
    return { chats, activeId: s.activeId === id ? chats[0].id : s.activeId }
  }), [])

  return { chats: state.chats, active, busyId, ask, newChat, select, remove }
}
