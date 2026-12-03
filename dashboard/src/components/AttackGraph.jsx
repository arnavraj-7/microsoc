// Drawing of the attack graph on the Threat intel page (ThreatIntel.jsx).
// `graph` is the answer of GET /api/correlation: nodes (IPs, endpoints), edges (attacks) and campaigns.
// `highlight` is the list of IPs of the campaign under the mouse.
import { useEffect, useMemo, useRef, useState } from 'react'
import ForceGraph2D from 'react-force-graph-2d'
import { cssVar, useTheme } from '@/lib/theme'
import { ATTACK_LABEL } from '../api'
import { TYPE_TOKEN } from './attackColors'
import { Empty } from './ui'

// Canvas height in pixels.
const HEIGHT = 460
// Show at most 40 IPs and 40 endpoints, so a big attack stays readable.
const MAX_PER_KIND = 40

/** Force-directed graph of attacker IPs (circles) and targeted endpoints (squares). */
export default function AttackGraph({ graph, highlight }) {
  const theme = useTheme()
  const box = useRef(null)
  // Handle to the graph library, for its physics and zoom.
  const fg = useRef(null)
  const [width, setWidth] = useState(640)
  const empty = graph.nodes.length === 0

  useEffect(() => {
    // The canvas needs its width in pixels, so follow the width of its box.
    if (!box.current) return undefined
    const ro = new ResizeObserver(([e]) => setWidth(Math.floor(e.contentRect.width)))
    ro.observe(box.current)
    return () => ro.disconnect()
  }, [empty])

  // A canvas cannot use CSS variables, so read the theme's colours as hex values.
  const color = useMemo(() => ({
    theme, ink: cssVar('--foreground'), dim: cssVar('--muted-foreground'), campaign: cssVar('--campaign'),
    type: Object.fromEntries(Object.entries(TYPE_TOKEN).map(([k, v]) => [k, cssVar(v)])),
  }), [theme])

  // The dashboard refetches every few seconds. Only restart the layout when the graph changed.
  const signature = JSON.stringify([graph.nodes, graph.edges])
  const data = useMemo(() => {
    // Parsing gives a fresh copy. The library writes positions into it, the props stay clean.
    const [allNodes, allEdges] = JSON.parse(signature)
    // Keep the nodes with the most links, then drop edges that lost an end.
    const top = (kind) => allNodes.filter((n) => n.kind === kind).sort((a, b) => b.degree - a.degree).slice(0, MAX_PER_KIND)
    const nodes = [...top('ip'), ...top('endpoint')]
    const ids = new Set(nodes.map((n) => n.id))
    return { nodes, links: allEdges.filter((e) => ids.has(e.source) && ids.has(e.target)) }
  }, [signature])

  useEffect(() => {
    // Physics: nodes push each other away (-160), links aim for a length of 90. Leaves room for the labels.
    fg.current?.d3Force('charge')?.strength(-160)
    fg.current?.d3Force('link')?.distance(90)
  }, [data])

  if (empty) return <Empty>No attacks in the last {graph.window_minutes} minutes.</Empty>

  // IPs of the highlighted campaign. While there are any, all other IPs and their lines are drawn faint.
  const lit = new Set(highlight || [])
  // The library swaps the ids in a link for node objects, so accept both. slice(3) cuts the 'ip:' prefix.
  const ipOf = (l) => [l.source, l.target].map((n) => n.id ?? n).find((id) => id.startsWith('ip:'))?.slice(3)
  // Colour of the first attack type, plus two hex digits of opacity: 22 is faint, cc is strong.
  const linkColor = (l) => (color.type[l.attack_types[0]] || color.dim) + (lit.size && !lit.has(ipOf(l)) ? '22' : 'cc')

  // Draw one node: circle = attacker IP, square = endpoint, with the name below.
  const drawNode = (n, ctx, scale) => {
    ctx.globalAlpha = lit.size && n.kind === 'ip' && !lit.has(n.label) ? 0.3 : 1
    ctx.fillStyle = n.kind === 'endpoint' ? color.dim : lit.has(n.label) ? color.campaign : color.ink
    if (n.kind === 'ip') {
      ctx.beginPath()
      ctx.arc(n.x, n.y, 5, 0, 2 * Math.PI)
      ctx.fill()
    } else {
      ctx.fillRect(n.x - 5, n.y - 5, 10, 10)
    }
    // Divide by the zoom, so the text keeps the same size on the screen.
    ctx.font = `${11 / scale}px "JetBrains Mono Variable", Consolas, monospace`
    ctx.textAlign = 'center'
    ctx.textBaseline = 'top'
    ctx.fillStyle = color.ink
    ctx.fillText(n.label.length > 24 ? `${n.label.slice(0, 23)}…` : n.label, n.x, n.y + 8)
    ctx.globalAlpha = 1
  }

  return (
    <div ref={box} className="w-full overflow-hidden rounded-lg bg-background">
      {/* Line width grows with the log of the hit count. After 4 s the layout stops and the view zooms to fit. */}
      <ForceGraph2D
        ref={fg} graphData={data} width={width} height={HEIGHT} backgroundColor="rgba(0,0,0,0)"
        nodeCanvasObject={drawNode} nodeLabel={(n) => `${n.kind === 'ip' ? 'Attacker' : 'Endpoint'} with ${n.degree} link(s)`}
        linkColor={linkColor} linkWidth={(l) => Math.min(1 + Math.log2(l.count + 1), 5)}
        linkLabel={(l) => `${l.count} x ${l.attack_types.map((t) => ATTACK_LABEL[t] || t).join(', ')}`}
        cooldownTime={4000} onEngineStop={() => fg.current?.zoomToFit(300, 50)}
      />
    </div>
  )
}
