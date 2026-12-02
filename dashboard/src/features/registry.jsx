// Optional dashboard features. Every file in this folder that exports `feature`
// (or an array `features`) is picked up automatically:
//
//   export const feature = { id: 'map', tab: 'Threat map', order: 20, Component: ThreatMap }
//   export const feature = { id: 'mitre', slot: 'incident', Component: MitreBadges }
//
// `tab` features get their own tab; `slot` features render inside a core panel
// (slot "incident" receives { incident, detections, actions }).
const modules = import.meta.glob('./*.jsx', { eager: true })

export const features = Object.entries(modules)
  .filter(([path]) => !path.endsWith('/registry.jsx'))
  .flatMap(([, m]) => m.features || (m.feature ? [m.feature] : []))
  .sort((a, b) => (a.order ?? 50) - (b.order ?? 50))

export const tabFeatures = features.filter((f) => f.tab)

export function Slot({ name, ...props }) {
  return features
    .filter((f) => f.slot === name)
    .map((f) => <f.Component key={f.id} {...props} />)
}
