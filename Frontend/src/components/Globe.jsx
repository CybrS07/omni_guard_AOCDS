import { useEffect, useRef } from 'react'
import { geoGraticule10, geoInterpolate, geoOrthographic, geoPath } from 'd3-geo'
import { feature } from 'topojson-client'
import land from 'world-atlas/land-110m.json'

const LAND = feature(land, land.objects.land)
const GRID = geoGraticule10()

/**
 * A small offline globe (a 2D canvas, no 3D engine, nothing downloaded): it spins, turns to the given longitude / latitude
 * and puts a pulsing pin there. Colours come from the theme variables.
 */
export default function Globe({ lat, lon, size = 240, label }) {
  const ref = useRef(null)

  useEffect(() => {
    const cv = ref.current
    const ctx = cv.getContext('2d')
    const dpr = window.devicePixelRatio || 1
    cv.width = size * dpr; cv.height = size * dpr
    ctx.scale(dpr, dpr)
    const css = getComputedStyle(document.documentElement)
    const c = (n, d) => css.getPropertyValue(n).trim() || d
    const col = { sea: c('--panel', '#222'), land: c('--muted', '#888'), grid: c('--line', '#444'), pin: c('--accent', '#f33') }
    const proj = geoOrthographic().scale(size / 2 - 6).translate([size / 2, size / 2]).clipAngle(90)
    const path = geoPath(proj, ctx)
    const target = [-lon, -lat]
    let rot = [target[0] - 140, -10], t0 = performance.now(), raf
    const to = geoInterpolate([rot[0], rot[1]], [target[0], target[1]])

    const draw = (now) => {
      const k = Math.min(1, (now - t0) / 2600), e = 1 - Math.pow(1 - k, 3) // ease out: it spins in and settles on the pin
      const r = to(e)
      proj.rotate([r[0], r[1]])
      ctx.clearRect(0, 0, size, size)
      ctx.beginPath(); path({ type: 'Sphere' }); ctx.fillStyle = col.sea; ctx.fill()
      ctx.beginPath(); path(GRID); ctx.strokeStyle = col.grid; ctx.lineWidth = 0.4; ctx.stroke()
      ctx.beginPath(); path(LAND); ctx.fillStyle = col.land; ctx.globalAlpha = 0.55; ctx.fill(); ctx.globalAlpha = 1
      ctx.beginPath(); path({ type: 'Sphere' }); ctx.strokeStyle = col.grid; ctx.lineWidth = 1; ctx.stroke()
      const p = proj([lon, lat])
      if (p) {
        const pulse = (now / 700) % 1
        ctx.beginPath(); ctx.arc(p[0], p[1], 4 + pulse * 14, 0, 7); ctx.strokeStyle = col.pin; ctx.globalAlpha = 1 - pulse; ctx.lineWidth = 2; ctx.stroke(); ctx.globalAlpha = 1
        ctx.beginPath(); ctx.arc(p[0], p[1], 4, 0, 7); ctx.fillStyle = col.pin; ctx.fill()
      }
      raf = requestAnimationFrame(draw)
    }
    raf = requestAnimationFrame(draw)
    return () => cancelAnimationFrame(raf)
  }, [lat, lon, size])

  return <canvas ref={ref} style={{ width: size, height: size }} role="img" aria-label={label || `Globe showing longitude ${lon}, latitude ${lat}`} />
}
