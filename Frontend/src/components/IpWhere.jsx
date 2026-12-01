import { useEffect, useState } from 'react'
import { scanApi } from '../scan/scanApi.js'
import Button from './Button.jsx'
import Globe from './Globe.jsx'

/**
 * "Where is this address?": owner (organisation / ISP), country, city and open ports, from Shodan (key in Settings) or the free lookups.
 * Runs when pressed (or at once with `auto`). Only the address is sent. The globe is drawn on this PC, nothing is loaded for it.
 */
export default function IpWhere({ ip, auto = false }) {
  const [d, setD] = useState(null)
  const [busy, setBusy] = useState(false)
  const [map, setMap] = useState(false)
  const [err, setErr] = useState('')

  const go = async () => {
    setBusy(true); setErr('')
    try { setD(await scanApi('/intel/ip', { method: 'POST', body: { ip } })); if (auto) setMap(true) } catch (e) { setErr(e.message) }
    setBusy(false)
  }

  useEffect(() => { if (auto) go() }, [ip]) // eslint-disable-line react-hooks/exhaustive-deps

  if (!d) return <><Button size="sm" busy={busy} onClick={go}>Where is it?</Button>{err && <div className="hint">{err}</div>}</>
  if (d.error) return <div className="hint">{d.error}</div>
  const has = typeof d.lat === 'number' && typeof d.lon === 'number'
  return (
    <div style={{ display: 'grid', gap: 4, minWidth: 220 }}>
      <b>{d.org || d.isp || 'Owner unknown'}</b>
      {d.isp && d.isp !== d.org && <span className="hint">ISP: {d.isp}</span>}
      <span>{[d.city, d.country].filter(Boolean).join(', ') || 'Location unknown'}{has ? <span className="hint mono"> ({d.lat.toFixed(2)}, {d.lon.toFixed(2)})</span> : null}</span>
      {d.hostnames.length > 0 && <span className="hint">{d.hostnames.join(', ')}</span>}
      {d.ports.length > 0 && <span className="hint">Open to the internet: {d.ports.join(', ')}</span>}
      {d.vulns.length > 0 && <span className="hint">Known weaknesses: {d.vulns.join(', ')}</span>}
      <span className="hint">Source: {d.source}{d.cached ? ' (saved)' : ''}. {d.note}</span>
      {has && !map && <Button size="sm" onClick={() => setMap(true)}>Show globe</Button>}
      {has && map && <Globe lat={d.lat} lon={d.lon} size={220} label={`Globe: ${d.city || ''} ${d.country || ''}`} />}
    </div>
  )
}
