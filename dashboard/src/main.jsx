// Entry point, loaded by index.html: puts <App /> on the page.
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
// Both fonts are part of the build, so the page needs no font server.
import '@fontsource-variable/instrument-sans/index.css'
import '@fontsource-variable/jetbrains-mono/index.css'
import './index.css'
import App from './App.jsx'

// StrictMode adds extra checks in development only (for example it runs effects twice to find missing cleanups).
createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
