import { useEffect, useRef, useState } from 'react'

export class ApiError extends Error {
  constructor(message, status) {
    super(message)
    this.status = status
  }
}

/** Name of the person signed in (set by the sign-in screen). It is sent with every call, so the agent can write WHO did it. */
function signedInUser() {
  try {
    return JSON.parse(sessionStorage.getItem('soc-scan-session') || 'null')?.user || ''
  } catch {
    return ''
  }
}

export async function api(path, { method = 'GET', body } = {}) {
  let res
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), 'X-Omni-User': signedInUser() },
      body: body ? JSON.stringify(body) : undefined,
    })
  } catch {
    throw new ApiError('Cannot reach the agent. Is it running?', 0)
  }
  let data = null
  try {
    data = await res.json()
  } catch {
    /* non-JSON body (e.g. proxy error page) */
  }
  if (!res.ok) {
    const msg =
      res.status === 502 || res.status === 504
        ? 'The agent is not responding yet. Start it with "npm run dev".'
        : data?.error || `Request failed (${res.status}) at /api${path.split('?')[0]}`
    throw new ApiError(msg, res.status)
  }
  return data
}

/** Poll an endpoint. ms = 0 means "once". Changing `path` restarts the loop. */
export function usePoll(path, ms, enabled = true) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [tick, setTick] = useState(0)
  const last = useRef('')  // the previous answer as text: an identical answer must not re-render the page

  useEffect(() => {
    if (!enabled || !path) return undefined
    let alive = true
    let timer
    const run = async () => {
      try {
        const d = await api(path)
        if (alive) {
          const text = JSON.stringify(d)
          if (text !== last.current) {  // only a real change touches the screen
            last.current = text
            setData(d)
          }
          setError((old) => (old === null ? old : null))
        }
      } catch (e) {
        if (alive) setError(e)
      }
      if (alive && ms) timer = setTimeout(run, ms)
    }
    run()
    return () => {
      alive = false
      clearTimeout(timer)
    }
  }, [path, ms, enabled, tick])

  return { data, error, reload: () => setTick((t) => t + 1) }
}

/**
 * Keeps the page where the person scrolled it. Live data (graphs, ports, lists) re-renders every second or two; if anything
 * makes the browser throw the page back to the top while the person is reading lower down, put it back.
 * A new page (route change) starts at the top as usual.
 */
export function useKeepScroll(routeKey) {
  useEffect(() => {
    let wanted = 0  // where the person last left the page
    let lastInput = 0  // when they last touched the scroll (wheel, keys, touch, scrollbar)
    const touch = () => { lastInput = Date.now() }
    const onScroll = () => {
      if (Date.now() - lastInput < 800) wanted = window.scrollY  // the person scrolled: remember it
    }
    const fix = () => {
      if (wanted > 0 && window.scrollY < wanted - 40 && Date.now() - lastInput > 800) {
        const max = document.documentElement.scrollHeight - window.innerHeight
        if (max >= wanted - 40) window.scrollTo({ top: wanted, behavior: 'instant' })  // the page is still tall enough: it was thrown up, not shortened
      }
    }
    const obs = new MutationObserver(() => requestAnimationFrame(fix))
    obs.observe(document.body, { childList: true, subtree: true })
    window.addEventListener('wheel', touch, { passive: true })
    window.addEventListener('touchstart', touch, { passive: true })
    window.addEventListener('keydown', touch)
    window.addEventListener('pointerdown', touch)
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => {
      obs.disconnect()
      window.removeEventListener('wheel', touch)
      window.removeEventListener('touchstart', touch)
      window.removeEventListener('keydown', touch)
      window.removeEventListener('pointerdown', touch)
      window.removeEventListener('scroll', onScroll)
    }
  }, [routeKey])
}
