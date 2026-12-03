// Everything the dashboard needs to talk to the backend (microsoc/api/app.py):
// REST calls (`api`), the live WebSocket (`useLive`), and a few shared labels and colours.
// Most files in src/features call the route of their own plugin with fetch instead.
import { useEffect, useRef, useState } from 'react'

/** fetch + JSON. A failed call throws an Error with the backend's `detail` text, so the UI can show it. */
async function request(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  })
  if (!res.ok) {
    // The error body may not be JSON. Then the HTTP status is used as the message.
    const body = await res.json().catch(() => ({}))
    throw new Error(body.detail || `${res.status} ${res.statusText}`)
  }
  return res.json()
}

/** One function per backend route. */
export const api = {
  // Counters for the tiles and charts.
  stats: () => request('/api/stats'),
  // Latest requests with their verdict (clean, threat or blocked).
  events: () => request('/api/events?limit=200'),
  incidents: () => request('/api/incidents?limit=100'),
  // One incident with its detections, actions, audit trail (timeline) and campaigns.
  incident: (id) => request(`/api/incidents/${id}`),
  // Actions the agents stopped at, waiting for the analyst.
  pending: () => request('/api/actions?status=awaiting_approval'),
  alerts: () => request('/api/alerts?limit=20'),
  // Simulated firewall: blocked IPs and rate limits.
  firewall: () => request('/api/firewall'),
  // Approve or reject an action. The agents continue once every pending action of the incident is decided.
  decide: (actionId, approve, analyst, note) =>
    request(`/api/actions/${actionId}/decision`, {
      method: 'POST',
      body: JSON.stringify({ approve, analyst, note }),
    }),
  // Text report of an incident, written by the create_incident_report MCP tool.
  report: (id) => request(`/api/incidents/${id}/report`, { method: 'POST' }),
  // Analyst verdict: true_positive or false_positive. A false positive is also rolled back.
  feedback: (id, verdict, analyst, note = '') =>
    request(`/api/incidents/${id}/feedback`, { method: 'POST', body: JSON.stringify({ verdict, analyst, note }) }),
  // Graph of attacker IPs and endpoints, and the campaigns found in it.
  correlation: () => request('/api/correlation'),
  // What the detectors learned from analyst verdicts.
  adaptive: () => request('/api/adaptive'),
  // Detector mode, LLM in use, demo shop status.
  health: () => request('/api/health'),
  // SOC copilot. `history`: earlier messages of the same chat, [{role: 'user'|'assistant', text}], oldest first.
  ask: (question, history = []) => request('/api/copilot', { method: 'POST', body: JSON.stringify({ question, history }) }),
}

/** Subscribe to the backend WebSocket; reconnects automatically. */
export function useLive(onMessage) {
  const [connected, setConnected] = useState(false)
  // Keep the newest callback in a ref: the socket below opens once, but always calls the current one.
  const handler = useRef(onMessage)
  useEffect(() => {
    handler.current = onMessage
  })

  useEffect(() => {
    let ws
    let retry
    // True after unmount, so closing the socket ourselves does not start a reconnect.
    let closed = false
    const connect = () => {
      // A page served over https may only open a secure socket.
      const proto = location.protocol === 'https:' ? 'wss' : 'ws'
      ws = new WebSocket(`${proto}://${location.host}/ws`)
      ws.onopen = () => setConnected(true)
      // Messages look like { type, data }. Sent by the Broadcaster in microsoc/api/pipeline.py.
      ws.onmessage = (e) => handler.current(JSON.parse(e.data))
      ws.onclose = () => {
        setConnected(false)
        // Backend restarted or network lost: try again in 2 s.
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

/** Severity colours. The values for both themes are in index.css. */
export const SEVERITY_COLOR = {
  critical: 'var(--color-sev-critical)',
  high: 'var(--color-sev-high)',
  medium: 'var(--color-sev-medium)',
  low: 'var(--color-sev-low)',
}

/** Attack types of the backend (AttackType in detection/types.py) and the names shown to people. */
export const ATTACK_LABEL = {
  sqli: 'SQL Injection',
  xss: 'XSS',
  brute_force: 'Brute Force',
  abnormal: 'Abnormal',
}

/** ISO timestamp to local clock time. */
export const time = (iso) => (iso ? new Date(iso).toLocaleTimeString() : '-')
