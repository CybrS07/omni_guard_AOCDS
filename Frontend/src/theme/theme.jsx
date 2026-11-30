import { MantineProvider } from '@mantine/core'
import { Notifications } from '@mantine/notifications'
import '@mantine/core/styles.css'
import '@mantine/notifications/styles.css'
import { createContext, useContext, useEffect, useMemo, useState } from 'react'
import Icon from '../components/Icon.jsx'

/**
 * The whole theme in this one file: the colours (dark and light), the Mantine overrides, the dark / light switch and its button.
 * Dark  = Midnight Violet + Brick Ember + White.   Light = Coral Glow + Imperial Blue + Wine Plum.
 * Pages use var(--accent), var(--panel) ... and never raw colours.
 */
const CSS = `
:root {
  --midnight: #1c0221;
  --brick: #b80c09;
  --white: #ffffff;
  --coral: #ff7f51;
  --imperial: #01295f;
  --plum: #702632;
  color-scheme: dark;
  --bg: var(--midnight);
  --panel: color-mix(in srgb, var(--midnight) 90%, var(--white));
  --sidebar-bg: var(--midnight);
  --pop-bg: color-mix(in srgb, var(--midnight) 86%, var(--white));
  --input-bg: color-mix(in srgb, var(--midnight) 84%, #000000);
  --inset: color-mix(in srgb, #000000 32%, var(--midnight));
  --line: color-mix(in srgb, var(--white) 16%, var(--midnight));
  --line-strong: color-mix(in srgb, var(--brick) 75%, var(--white) 10%);
  --accent: var(--brick);
  --accent-2: color-mix(in srgb, var(--brick) 55%, var(--white));
  --chart-1: color-mix(in srgb, var(--brick) 58%, var(--white));
  --series-2: color-mix(in srgb, var(--white) 82%, var(--midnight));
  --tint: color-mix(in srgb, var(--brick) 40%, var(--midnight));
  --text: var(--white);
  --muted: color-mix(in srgb, var(--white) 62%, var(--midnight));
  --idle: color-mix(in srgb, var(--white) 50%, var(--midnight));
  --ok: #4fd1a1;
  --warn: #f2b84b;
  --danger: #ff6b66;
  --knob: color-mix(in srgb, var(--white) 70%, var(--midnight));
  --knob-on: #ffffff;
  --danger-soft: #ffb3b0;
  --on-accent: var(--white);
  --scrim: rgba(14, 1, 17, .6);
  --shadow: none;
  --shadow-sm: none;
}
:root[data-theme='light'] {
  color-scheme: light;
  --bg: color-mix(in srgb, var(--coral) 16%, var(--white));
  --panel: color-mix(in srgb, var(--coral) 5%, var(--white));
  --sidebar-bg: var(--coral);
  --pop-bg: color-mix(in srgb, var(--coral) 5%, var(--white));
  --input-bg: color-mix(in srgb, var(--coral) 4%, var(--white));
  --inset: color-mix(in srgb, var(--coral) 12%, var(--white));
  --line: color-mix(in srgb, var(--imperial) 20%, var(--white));
  --line-strong: color-mix(in srgb, var(--imperial) 60%, var(--white));
  --accent: var(--imperial);
  --accent-2: color-mix(in srgb, var(--imperial) 60%, var(--coral));
  --chart-1: var(--imperial);
  --series-2: var(--plum);
  --tint: color-mix(in srgb, var(--coral) 45%, var(--white));
  --text: var(--imperial);
  --muted: color-mix(in srgb, var(--imperial) 72%, var(--white));
  --idle: color-mix(in srgb, var(--imperial) 45%, var(--white));
  --ok: #0b6e4d;
  --warn: #8a4f00;
  --danger: var(--plum);
  --knob: #ffffff;
  --knob-on: #ffffff;
  --danger-soft: color-mix(in srgb, var(--plum) 35%, var(--white));
  --on-accent: var(--white);
  --scrim: rgba(1, 41, 95, .45);
  --shadow: none;
  --shadow-sm: none;
}

:root {
  --mantine-font-family: inherit;
  --mantine-color-body: transparent;
  --mantine-color-text: var(--text);
  --mantine-radius-default: 11px;
}
.mantine-Button-root[data-variant='filled'] {
  --button-bg: var(--accent) !important;
  --button-hover: color-mix(in srgb, var(--accent) 80%, var(--white)) !important;
  --button-color: var(--on-accent) !important;
}
.mantine-Button-root[data-variant='outline'] {
  --button-color: var(--text) !important;
  --button-bd: 1px solid var(--accent) !important;
  --button-hover: color-mix(in srgb, var(--accent) 24%, transparent) !important;
}
.mantine-Button-root[data-tone='danger'][data-variant='filled'] {
  --button-bg: var(--danger) !important;
  --button-hover: var(--danger-soft) !important;
}
.mantine-Button-root[data-tone='danger'][data-variant='outline'] {
  --button-bd: 1px solid var(--danger) !important;
}
.mantine-Input-input,
.mantine-TagsInput-input,
.mantine-NumberInput-input {
  background: var(--input-bg);
  color: var(--text);
  border-color: var(--line);
}
.mantine-Modal-content,
.mantine-Modal-header {
  background: var(--pop-bg);
  color: var(--text);
}
.mantine-Tabs-tab {
  color: var(--muted);
}
.mantine-Tabs-tab[data-active] {
  color: var(--text);
  border-color: var(--accent);
}
.mantine-Tabs-list::before {
  border-color: var(--line);
}
.mantine-Notification-root {
  background: var(--pop-bg);
  color: var(--text);
}
`

document.head.append(Object.assign(document.createElement('style'), { textContent: CSS }))

const KEY = 'soc-theme'
const Ctx = createContext({ theme: 'dark', toggle: () => {} })
export const useTheme = () => useContext(Ctx)

const first = () => {
  try { const s = localStorage.getItem(KEY); if (s === 'light' || s === 'dark') return s } catch { /* storage blocked */ }
  return matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
}

/** Wrap the app: sets the mode, remembers it and gives Mantine the same mode and our notification position. */
export function Theme({ children }) {
  const [theme, setTheme] = useState(first)
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try { localStorage.setItem(KEY, theme) } catch { /* ignore */ }
  }, [theme])
  const value = useMemo(() => ({ theme, toggle: () => setTheme((t) => (t === 'dark' ? 'light' : 'dark')) }), [theme])
  return (
    <Ctx.Provider value={value}>
      <MantineProvider forceColorScheme={theme} defaultColorScheme="dark">
        <Notifications position="bottom-right" />
        {children}
      </MantineProvider>
    </Ctx.Provider>
  )
}

/** Light / dark switch (sidebar footer). */
export function ThemeToggle() {
  const { theme, toggle } = useTheme()
  const dark = theme === 'dark'
  return (
    <button className="theme-toggle" onClick={toggle} aria-label={`Switch to ${dark ? 'light' : 'dark'} mode`}>
      <Icon name={dark ? 'sun' : 'moon'} size={22} />
      {dark ? 'Light mode' : 'Dark mode'}
    </button>
  )
}
