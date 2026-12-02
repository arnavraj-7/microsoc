import { useEffect, useMemo, useRef, useState } from 'react'
import ForceGraph2D from 'react-force-graph-2d'
import { ATTACK_LABEL } from '../api'
import { TYPE_COLOR } from './attackColors'
import { Empty } from './ui'

const HEIGHT = 460
const MAX_PER_KIND = 40

/** Force-directed graph of attacker IPs (circles) and targeted endpoints (squares). */
export default function AttackGraph({ graph, highlight }) {
  const box = useRef(null)
  const fg = useRef(null)
  const [width, setWidth] = useState(640)
  const empty = graph.nodes.length === 0

  useEffect(() => {
    if (!box.current) return undefined
    const ro = new ResizeObserver(([e]) => setWidth(Math.floor(e.contentRect.width)))
    ro.observe(box.current)
    return () => ro.disconnect()
  }, [empty])

  // The dashboard refetches every few seconds. Only restart the layout when the graph changed.
  const signature = JSON.stringify([graph.nodes, graph.edges])
  const data = useMemo(() => {
    const [allNodes, allEdges] = JSON.parse(signature)
    const top = (kind) => allNodes.filter((n) => n.kind === kind).sort((a, b) => b.degree - a.degree).slice(0, MAX_PER_KIND)
    const nodes = [...top('ip'), ...top('endpoint')]
    const ids = new Set(nodes.map((n) => n.id))
    return { nodes, links: allEdges.filter((e) => ids.has(e.source) && ids.has(e.target)) }
  }, [signature])

  useEffect(() => {
    fg.current?.d3Force('charge')?.strength(-160)
    fg.current?.d3Force('link')?.distance(90)
  }, [data])

  if (empty) return <Empty>No attacks in the last {graph.window_minutes} minutes.</Empty>

  const lit = new Set(highlight || [])
  const ipOf = (l) => [l.source, l.target].map((n) => n.id ?? n).find((id) => id.startsWith('ip:'))?.slice(3)
  const linkColor = (l) => (TYPE_COLOR[l.attack_types[0]] || '#7f8ea8') + (lit.size && !lit.has(ipOf(l)) ? '22' : 'cc')

  const drawNode = (n, ctx, scale) => {
    ctx.globalAlpha = lit.size && n.kind === 'ip' && !lit.has(n.label) ? 0.3 : 1
    ctx.fillStyle = n.kind === 'endpoint' ? '#7f8ea8' : lit.has(n.label) ? '#f472b6' : '#dbe4f3'
    if (n.kind === 'ip') {
      ctx.beginPath()
      ctx.arc(n.x, n.y, 5, 0, 2 * Math.PI)
      ctx.fill()
    } else {
      ctx.fillRect(n.x - 5, n.y - 5, 10, 10)
    }
    ctx.font = `${11 / scale}px "JetBrains Mono", Consolas, monospace`
    ctx.textAlign = 'center'
    ctx.textBaseline = 'top'
    ctx.fillStyle = '#dbe4f3'
    ctx.fillText(n.label.length > 24 ? `${n.label.slice(0, 23)}…` : n.label, n.x, n.y + 8)
    ctx.globalAlpha = 1
  }

  return (
    <div ref={box} className="w-full overflow-hidden rounded-lg bg-black/30">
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
