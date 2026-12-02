import { useEffect, useRef, useState } from 'react'

async function request(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  })
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    throw new Error(body.detail || `${res.status} ${res.statusText}`)
  }
  return res.json()
}

export const api = {
  stats: () => request('/api/stats'),
  events: () => request('/api/events?limit=200'),
  incidents: () => request('/api/incidents?limit=100'),
  incident: (id) => request(`/api/incidents/${id}`),
  pending: () => request('/api/actions?status=awaiting_approval'),
  alerts: () => request('/api/alerts?limit=20'),
  firewall: () => request('/api/firewall'),
  decide: (actionId, approve, analyst, note) =>
    request(`/api/actions/${actionId}/decision`, {
      method: 'POST',
      body: JSON.stringify({ approve, analyst, note }),
    }),
  report: (id) => request(`/api/incidents/${id}/report`, { method: 'POST' }),
  feedback: (id, verdict, analyst, note = '') =>
    request(`/api/incidents/${id}/feedback`, { method: 'POST', body: JSON.stringify({ verdict, analyst, note }) }),
  correlation: () => request('/api/correlation'),
  adaptive: () => request('/api/adaptive'),
  health: () => request('/api/health'),
  ask: (question) => request('/api/copilot', { method: 'POST', body: JSON.stringify({ question }) }),
}

/** Subscribe to the backend WebSocket; reconnects automatically. */
export function useLive(onMessage) {
  const [connected, setConnected] = useState(false)
  const handler = useRef(onMessage)
  useEffect(() => {
    handler.current = onMessage
  })

  useEffect(() => {
    let ws
    let retry
    let closed = false
    const connect = () => {
      const proto = location.protocol === 'https:' ? 'wss' : 'ws'
      ws = new WebSocket(`${proto}://${location.host}/ws`)
      ws.onopen = () => setConnected(true)
      ws.onmessage = (e) => handler.current(JSON.parse(e.data))
      ws.onclose = () => {
        setConnected(false)
        if (!closed) retry = setTimeout(connect, 2000)
      }
    }
    connect()
    return () => {
      closed = true
      clearTimeout(retry)
      ws?.close()
    }
  }, [])

  return connected
}

export const SEVERITY_COLOR = {
  critical: 'var(--color-sev-critical)',
  high: 'var(--color-sev-high)',
  medium: 'var(--color-sev-medium)',
  low: 'var(--color-sev-low)',
}

export const ATTACK_LABEL = {
  sqli: 'SQL Injection',
  xss: 'XSS',
  brute_force: 'Brute Force',
  abnormal: 'Abnormal',
}

export const time = (iso) => (iso ? new Date(iso).toLocaleTimeString() : '-')
