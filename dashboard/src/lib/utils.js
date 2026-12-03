// Helper for the generated components in components/ui and for components/ui.jsx.
import { clsx } from 'clsx'
import { twMerge } from 'tailwind-merge'

/** Join class names; later Tailwind classes win over earlier ones. */
export function cn(...inputs) {
  return twMerge(clsx(inputs))
}
