import { useSyncExternalStore } from 'react'

// Light or dark is a class on <html>. index.html sets it before the first paint.
const listeners = new Set()

const getTheme = () => (document.documentElement.classList.contains('dark') ? 'dark' : 'light')

export function setTheme(theme) {
  document.documentElement.classList.toggle('dark', theme === 'dark')
  localStorage.setItem('theme', theme)
  listeners.forEach((fn) => fn())
}

const subscribe = (fn) => {
  listeners.add(fn)
  return () => listeners.delete(fn)
}

/** Current theme, 'light' or 'dark'. The component redraws when it changes. */
export const useTheme = () => useSyncExternalStore(subscribe, getTheme)

/** Read a colour such as '--sev-critical' as a hex value, for canvas drawing. */
export const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim()
