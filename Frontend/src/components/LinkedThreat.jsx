import { useEffect, useState } from 'react'
import { api } from '../api.js'
import Button from './Button.jsx'
import { Confirm, useToast } from './Feedback.jsx'

/**
 * Everything on this PC that starts one risky file: startup entries, Windows services, scheduled tasks and running programs.
 * Nothing is removed until the person ticks items and presses the button; the registry change gets a restore point first.
 */
export default function LinkedThreat({ path }) {
  const toast = useToast()
  const [d, setD] = useState(null)
  const [pick, setPick] = useState({})
  const [ask, setAsk] = useState(false)
  const [busy, setBusy] = useState(false)
  const [out, setOut] = useState(null)

  const load = async () => {
    try {
      const r = await api('/threat/links', { method: 'POST', body: { path } })
      setD(r)
      const all = {}
      r.entries.forEach((e) => { all[`e:${e.id}`] = true })
      r.tasks.forEach((t) => { all[`t:${t.path}${t.name}`] = true })
      r.processes.forEach((p) => { all[`p:${p.pid}`] = true })
      setPick(all)
    } catch (e) { setD({ error: e.message }) }
  }
  useEffect(() => { if (path) load() }, [path])

  if (!d) return <div className="hint">Looking for startup entries, services and tasks linked to this file…</div>
  if (d.error) return <div className="hint">Linked items could not be read: {d.error}</div>
  if (d.protected) return <div className="hint">This file is part of Windows, so nothing is linked or removed automatically.</div>

  const rows = [
    ...d.entries.map((e) => ({ k: `e:${e.id}`, type: e.kind === 'service' ? 'Windows service' : e.kind === 'autorun' ? 'Startup entry' : 'Registry entry', name: e.name, where: e.key })),
    ...d.tasks.map((t) => ({ k: `t:${t.path}${t.name}`, type: 'Scheduled task', name: t.name, where: t.path })),
    ...d.processes.map((p) => ({ k: `p:${p.pid}`, type: 'Running program', name: `${p.name} (PID ${p.pid})`, where: p.path })),
  ]
  if (!rows.length) return <div className="hint">No startup entry, service, scheduled task or running program starts this file.</div>
  const chosen = rows.filter((r) => pick[r.k])

  const run = async () => {
    setBusy(true)
    try {
      const r = await api('/threat/remove', {
        method: 'POST',
        body: {
          path,
          entries: chosen.filter((x) => x.k.startsWith('e:')).map((x) => x.k.slice(2)),
          tasks: chosen.filter((x) => x.k.startsWith('t:')).map((x) => x.k.slice(2)),
          pids: chosen.filter((x) => x.k.startsWith('p:')).map((x) => Number(x.k.slice(2))),
        },
      })
      setOut(r)
      toast(r.ok ? `Removed ${r.done.length} linked item(s)` : `${r.failed.length} item(s) could not be removed`, r.ok ? 'ok' : 'err')
      load()
    } catch (e) { toast(e.message, 'err') }
    setBusy(false); setAsk(false)
  }

  return (
    <div style={{ display: 'grid', gap: 8 }}>
      <b>Linked to this file ({rows.length})</b>
      <table>
        <thead><tr><th /><th>Type</th><th>Name</th><th>Where</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.k}>
              <td><input type="checkbox" checked={!!pick[r.k]} onChange={(e) => setPick({ ...pick, [r.k]: e.target.checked })} /></td>
              <td className="nw">{r.type}</td>
              <td>{r.name}</td>
              <td className="muted mono" style={{ wordBreak: 'break-all' }}>{r.where}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="toolbar">
        <Button size="sm" icon="shield" variant="danger" disabled={!chosen.length} onClick={() => setAsk(true)}>Remove all linked ({chosen.length})</Button>
        <span className="hint">Programs are stopped, services and tasks removed, registry entries deleted after a restore point.</span>
      </div>
      {out && (
        <div className="hint">
          {out.done.map((m) => <div key={m}>✓ {m}</div>)}
          {out.failed.map((m) => <div key={m}>✗ {m}</div>)}
        </div>
      )}
      {ask && (
        <Confirm title="Remove everything linked to this file?" danger busy={busy} confirmLabel="Remove all"
          body={`${chosen.length} item(s) will be stopped or removed at once. The registry part can be undone from the Registry page (restore points).`}
          onConfirm={run} onCancel={() => setAsk(false)} />
      )}
    </div>
  )
}
