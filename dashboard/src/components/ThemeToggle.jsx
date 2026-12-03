// Button used by App (sidebar on phones, page header on wide screens). The logic is in lib/theme.js.
import { Moon, Sun } from 'lucide-react'
import { setTheme, useTheme } from '@/lib/theme'

/** Switch between light and dark. The choice is remembered in this browser. */
export default function ThemeToggle() {
  const theme = useTheme()
  const next = theme === 'dark' ? 'light' : 'dark'
  // Show the icon of the mode you would switch to.
  const Icon = theme === 'dark' ? Sun : Moon
  return (
    <button onClick={() => setTheme(next)} aria-label={`Switch to ${next} mode`} title={`Switch to ${next} mode`}
      className="grid size-9 shrink-0 place-items-center rounded-lg border border-edge bg-panel hover:bg-panel-2">
      <Icon className="size-4" />
    </button>
  )
}
