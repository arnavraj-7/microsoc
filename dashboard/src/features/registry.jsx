// Optional dashboard features. Every file in this folder that exports `feature`
// (or an array `features`) is picked up automatically:
//
//   export const feature = { id: 'map', tab: 'Threat map', order: 20, Component: ThreatMap }
//   export const feature = { id: 'mitre', slot: 'incident', Component: MitreBadges }
//
// `tab` features get their own tab; `slot` features render inside a core panel
// (slot "incident" receives { incident, detections, actions }).
//
// Used by App (pages) and IncidentDetail (slot). Vite resolves the glob at build time.
const modules = import.meta.glob('./*.jsx', { eager: true })

// All features of all files, lowest `order` first (50 if not given).
export const features = Object.entries(modules)
  .filter(([path]) => !path.endsWith('/registry.jsx'))
  .flatMap(([, m]) => m.features || (m.feature ? [m.feature] : []))
  .sort((a, b) => (a.order ?? 50) - (b.order ?? 50))

// The ones that become a section in the sidebar.
export const tabFeatures = features.filter((f) => f.tab)

// Draws every feature registered for this slot and passes the props on to it.
export function Slot({ name, ...props }) {
  return features
    .filter((f) => f.slot === name)
    .map((f) => <f.Component key={f.id} {...props} />)
}
