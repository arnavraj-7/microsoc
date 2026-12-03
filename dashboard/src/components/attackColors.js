// One colour per attack type. TYPE_TOKEN is the CSS variable name, TYPE_COLOR is ready to use in styles.
// Used by Charts, AttackGraph and ThreatIntel. The canvas in AttackGraph needs the name to look the value up.
export const TYPE_TOKEN = { sqli: '--sev-critical', xss: '--sev-high', brute_force: '--sev-medium', abnormal: '--sev-low' }
export const TYPE_COLOR = Object.fromEntries(Object.entries(TYPE_TOKEN).map(([k, v]) => [k, `var(${v})`]))
