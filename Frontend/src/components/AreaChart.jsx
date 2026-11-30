import { useEffect, useLayoutEffect, useRef, useState } from 'react'

const W = 640
const H = 170
const PAD = { l: 44, r: 8, t: 8, b: 18 }

/**
 * series: [{ key, label, color, data: number[] }]  (all the same length, oldest first)
 * fmt: value -> string      max: fixed y max (e.g. 100); otherwise auto
 */
export default function AreaChart({ series, fmt = (v) => v.toFixed(0), max, stepSecs = 1 }) {
  const ref = useRef(null)
  const slide = useRef(null) // the group that slides one step left whenever a new sample arrives
  const seen = useRef({ sig: '', at: 0, len: 0 })
  const [hover, setHover] = useState(null)
  const n = Math.max(2, ...series.map((s) => s.data.length))
  const peak = Math.max(1e-9, ...series.flatMap((s) => s.data.filter((v) => v != null)))
  const want = max ?? niceCeil(peak)
  const top = useEased(want) // the y axis glides to a new maximum instead of jumping
  const x = (i, len) => PAD.l + ((i + (n - len)) / (n - 1)) * (W - PAD.l - PAD.r)
  const y = (v) => PAD.t + (1 - Math.min(v, top) / top) * (H - PAD.t - PAD.b)

  const paths = series.map((s) => {
    const pts = s.data.map((v, i) => [x(i, s.data.length), y(v ?? 0)])
    if (!pts.length) return { line: '', area: '' }
    const line = smooth(pts)
    const area = `${line} L${pts[pts.length - 1][0].toFixed(1)} ${H - PAD.b} L${pts[0][0].toFixed(1)} ${H - PAD.b} Z`
    return { line, area }
  })

  // New sample -> the whole line glides left by one step over the time since the last sample (no jump).
  const sig = series.map((s) => s.data.slice(-3).join(',')).join('|')
  useLayoutEffect(() => {
    const old = seen.current, now = performance.now()
    if (sig !== old.sig && old.len === n && slide.current?.animate && old.at) {
      const dx = (W - PAD.l - PAD.r) / (n - 1)
      const ms = Math.max(250, Math.min(1500, now - old.at))
      slide.current.animate([{ transform: `translateX(${dx}px)` }, { transform: 'translateX(0)' }], { duration: ms, easing: 'linear' })
    }
    if (sig !== old.sig) seen.current = { sig, at: now, len: n }
  }, [sig, n])

  const onMove = (e) => {
    const box = ref.current.getBoundingClientRect()
    const px = ((e.clientX - box.left) / box.width) * W
    const i = Math.round(((px - PAD.l) / (W - PAD.l - PAD.r)) * (n - 1))
    setHover(Math.max(0, Math.min(n - 1, i)))
  }

  const hi = hover
  return (
    <div className="chart" ref={ref} onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img">
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line x1={PAD.l} x2={W - PAD.r} y1={y(top * f)} y2={y(top * f)} stroke="var(--line)" strokeDasharray="3 5" />
            <text x={PAD.l - 6} y={y(top * f) + 3} textAnchor="end">{fmt(top * f)}</text>
          </g>
        ))}
        <text x={PAD.l} y={H - 3}>-{Math.round((n - 1) * stepSecs)}s</text>
        <text x={W - PAD.r} y={H - 3} textAnchor="end">now</text>
        <g ref={slide}>
        {series.map((s, k) => (
          <g key={s.key}>
            <path d={paths[k].area} fill={s.color} fillOpacity=".12" />
            <path d={paths[k].line} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" />
          </g>
        ))}
        </g>
        {hi != null && (
          <line x1={PAD.l + (hi / (n - 1)) * (W - PAD.l - PAD.r)} x2={PAD.l + (hi / (n - 1)) * (W - PAD.l - PAD.r)} y1={PAD.t} y2={H - PAD.b} stroke="var(--muted)" strokeOpacity=".6" />
        )}
      </svg>
      {hi != null && (
        <div className="tip" style={{ left: `${((PAD.l + (hi / (n - 1)) * (W - PAD.l - PAD.r)) / W) * 100}%` }}>
          {series.map((s) => {
            const v = s.data[hi - (n - s.data.length)]
            return v == null ? null : (
              <div key={s.key} style={{ color: s.color }}>{s.label}: {fmt(v)}</div>
            )
          })}
        </div>
      )}
    </div>
  )
}

/** Smooth line through the points (monotone cubic: never overshoots above or below the data). */
function smooth(p) {
  const n = p.length
  if (n < 3) return p.map((q, i) => `${i ? 'L' : 'M'}${q[0].toFixed(1)} ${q[1].toFixed(1)}`).join(' ')
  const d = [], m = new Array(n)
  for (let i = 0; i < n - 1; i++) d[i] = (p[i + 1][1] - p[i][1]) / (p[i + 1][0] - p[i][0])
  m[0] = d[0]; m[n - 1] = d[n - 2]
  for (let i = 1; i < n - 1; i++) m[i] = d[i - 1] * d[i] <= 0 ? 0 : (d[i - 1] + d[i]) / 2
  let out = `M${p[0][0].toFixed(1)} ${p[0][1].toFixed(1)}`
  for (let i = 0; i < n - 1; i++) {
    const h = (p[i + 1][0] - p[i][0]) / 3
    out += ` C${(p[i][0] + h).toFixed(1)} ${(p[i][1] + m[i] * h).toFixed(1)} ${(p[i + 1][0] - h).toFixed(1)} ${(p[i + 1][1] - m[i + 1] * h).toFixed(1)} ${p[i + 1][0].toFixed(1)} ${p[i + 1][1].toFixed(1)}`
  }
  return out
}

/** A number that moves toward `target` a little every frame. */
function useEased(target) {
  const [v, setV] = useState(target)
  useEffect(() => {
    let raf
    const step = () => {
      setV((cur) => {
        const next = cur + (target - cur) * 0.2
        if (Math.abs(target - next) < Math.abs(target) * 0.002) return target
        raf = requestAnimationFrame(step)
        return next
      })
    }
    if (v !== target) raf = requestAnimationFrame(step)
    return () => cancelAnimationFrame(raf)
  }, [target])
  return v
}

function niceCeil(v) {
  const p = 10 ** Math.floor(Math.log10(v))
  const m = v / p
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p
}
