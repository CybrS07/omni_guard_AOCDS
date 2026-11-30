import { useState } from 'react'
import { api, usePoll } from '../api.js'
import Button from '../components/Button.jsx'
import { useToast } from '../components/Feedback.jsx'
import { Bars } from '../components/Loader.jsx'
import { clock } from '../format.js'
import TrafficWatch from '../components/TrafficWatch.jsx'

function FlowTable({ rows, warning, onAck, busy }) {
  if (!rows.length) return <div className="hint">{warning ? 'Nothing is under Warning.' : 'No program is sending data to the internet in a suspicious way.'}</div>
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Program</th><th>Remote address</th><th>Open</th><th>Why</th><th>{warning ? 'Marked OK by' : ''}</th><th /></tr></thead>
        <tbody>
          {rows.map((f) => (
            <tr key={f.key}>
              <td>{f.process} <span className="muted mono">pid {f.pid}</span></td>
              <td className="mono">{f.remote}</td>
              <td className="nw">{f.minutes} min<div className="hint">since {clock(f.since)}</div></td>
              <td>
                {f.reasons.map((r) => <div key={r}>{r}</div>)}
                {f.beacon && <div className="hint">{f.beacon.connections} reconnects · every ~{f.beacon.interval_s}s</div>}
              </td>
              <td className="muted">{warning ? `${f.acked_by || 'user'} · ${clock(f.acked_at)}` : ''}</td>
              <td className="nw">
                {warning
                  ? <Button size="sm" busy={busy === f.key} onClick={() => onAck(f, false)}>Back to alert</Button>
                  : <Button size="sm" variant="primary" busy={busy === f.key} onClick={() => onAck(f, true)}>Mark OK</Button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** Programs that keep sending data to the internet. "Mark OK" leaves the program running and keeps it under Warning. */
export default function PortWatch() {
  const toast = useToast()
  const { data, error, reload } = usePoll('/portwatch', 2000)
  const [busy, setBusy] = useState('')

  const onAck = async (f, ok) => {
    setBusy(f.key)
    try {
      await api('/portwatch/ack', { method: 'POST', body: { key: f.key, ok } })
      toast(ok ? `${f.process} marked OK. It stays under Warning.` : `${f.process} is back under Alert.`)
      reload()
    } catch (e) { toast(e.message, 'err') } finally { setBusy('') }
  }

  const surge = async (p, action) => {
    setBusy(`p${p.port}`)
    try {
      await api('/portwatch/surge', { method: 'POST', body: { port: p.port, action } })
      toast(action === 'allow' ? `Port ${p.port} allowed for this surge.` : `Blocking the sources hitting port ${p.port}.`)
      reload()
    } catch (e) { toast(e.message, 'err') } finally { setBusy('') }
  }

  if (error && !data) return <div className="empty">{error.message}</div>
  if (!data) return <div className="empty"><Bars /></div>
  const byAge = (a, b) => (a.since - b.since) || String(a.key).localeCompare(String(b.key))  // fixed order: rows never swap places between updates
  const alerts = data.flows.filter((f) => f.state === 'alert').sort(byAge)
  const warnings = data.flows.filter((f) => f.state === 'warning').sort(byAge)
  return (
    <>
      <div className="page-head">
        <div><h1>Port watch</h1><p>Programs that keep sending data to the internet or reconnect like a heartbeat. Everything is logged (Logs → Recent apps).</p></div>
      </div>

      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-head"><h2>Ports on this PC <span className="pill flat critical">{(data.ports || []).filter((p) => p.state === 'surge' || p.state === 'blocked').length}</span></h2></div>
        {(data.ports || []).length === 0 ? <div className="hint">Learning each port's usual traffic. A surge shows up here.</div> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Port</th><th>Program</th><th>State</th><th>New connections / 10 s</th><th>Usual</th><th>Sources</th><th /></tr></thead>
            <tbody>{data.ports.map((p) => (
              <tr key={p.port}>
                <td className="mono">{p.port}</td>
                <td>{p.process}</td>
                <td>
                  <span className={`pill flat ${p.state === 'blocked' ? 'critical' : p.state === 'surge' ? 'warn' : ''}`}>
                    {p.state === 'blocked' ? `${p.level.toUpperCase()}: ${p.blocked} blocked` : p.state === 'surge' ? 'SURGE' : p.state === 'allowed' ? 'allowed' : 'normal'}
                  </span>
                </td>
                <td className="num">{p.now_10s}{p.peak > p.now_10s ? <span className="hint"> (peak {p.peak})</span> : null}</td>
                <td className="num">{p.usual_10s}</td>
                <td className="num">{p.sources}</td>
                <td className="nw">
                  {p.state === 'surge' && (
                    <>
                      <Button size="sm" disabled={busy === `p${p.port}`} onClick={() => surge(p, 'allow')}>Allow</Button>{' '}
                      <Button size="sm" variant="danger" disabled={busy === `p${p.port}`} onClick={() => surge(p, 'block')}>Block sources</Button>
                    </>
                  )}
                </td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
        <div className="hint" style={{ marginTop: 10 }}>
          A port is in SURGE when it gets 25+ new connections in 10 seconds and 5x its own usual rate: you choose Allow or Block. At 100+ (8x usual) it is treated as a DoS, or a DDoS from 10+ addresses,
          and every public source is blocked in the firewall at once (up to 150 addresses; remove a rule on the Firewall page).
        </div>
      </div>

      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-head"><h2>Alert <span className="pill flat critical">{alerts.length}</span></h2></div>
        <FlowTable rows={alerts} onAck={onAck} busy={busy} />
        <div className="hint" style={{ marginTop: 10 }}>
          Raised when a connection to the internet stays open {data.limits.persist_minutes}+ min while this PC uploads more than {data.limits.upload_kb_s} KB/s for {data.limits.upload_share_pct}% of that time, or reconnects {data.limits.beacon_connections}+ times at a steady interval.
          {' '}Currently watching {data.watching} internet connections.
        </div>
      </div>

      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-head"><h2>Warning (marked OK) <span className="pill flat warn">{warnings.length}</span></h2></div>
        <FlowTable rows={warnings} warning onAck={onAck} busy={busy} />
        <div className="hint" style={{ marginTop: 10 }}>These were left running on purpose. They keep being tracked and logged, but no longer raise an alert.</div>
      </div>

      {data.closed.length > 0 && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-head"><h2>Recently closed</h2></div>
          <div className="table-wrap" style={{ maxHeight: 260 }}><table>
            <thead><tr><th>Program</th><th>Remote</th><th>Since</th><th>Minutes</th><th>Why</th></tr></thead>
            <tbody>{data.closed.map((c, i) => (
              <tr key={i}><td>{c.process}</td><td className="mono">{c.remote}</td><td className="mono muted">{clock(c.since)}</td><td>{c.minutes}</td><td>{(c.reasons || []).join('; ')}{c.acked ? ' (was marked OK)' : ''}</td></tr>))}</tbody>
          </table></div>
        </div>
      )}
      <TrafficWatch onBlocked={reload} />

      <div className="hint">{data.note}</div>
    </>
  )
}
