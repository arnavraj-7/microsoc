// The map itself, loaded on demand by features/ThreatMap.jsx because Leaflet is big.
// `points` is the answer of GET /api/geo: one entry per attacking IP.
import 'leaflet/dist/leaflet.css'
import { CircleMarker, MapContainer, TileLayer, Tooltip } from 'react-leaflet'
import { cssVar, useTheme } from '@/lib/theme'
import { ATTACK_LABEL } from '../api'

/** World map of attacker locations. Tiles come from OpenStreetMap (needs internet; markers show without it). */
export default function LeafletMap({ points }) {
  useTheme() // redraw the markers when the theme changes
  // The circles get the actual colour value of the current theme.
  const red = cssVar('--sev-critical')
  return (
    <MapContainer center={[25, 20]} zoom={2} minZoom={1} scrollWheelZoom={false} worldCopyJump
      className="dark-map isolate w-full rounded-lg" style={{ height: 460, background: 'var(--background)' }}>
      <TileLayer url="https://tile.openstreetmap.org/{z}/{x}/{y}.png"
        attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors' />
      {/* More incidents = bigger circle (stops at 10). Higher risk = more solid: opacity 0.25 to 0.75. */}
      {points.map((p) => (
        <CircleMarker key={p.ip} center={[p.lat, p.lon]} radius={6 + Math.min(p.incidents, 10) * 1.5}
          pathOptions={{ color: red, weight: 1.5, fillColor: red, fillOpacity: 0.25 + p.max_risk / 200 }}>
          <Tooltip>
            <b>{p.ip}</b><br />
            {p.city}, {p.country}{p.demo ? ' (demo location)' : ''}<br />
            {p.incidents} incident(s): {p.attack_types.map((t) => ATTACK_LABEL[t] || t).join(', ')}
          </Tooltip>
        </CircleMarker>
      ))}
    </MapContainer>
  )
}
