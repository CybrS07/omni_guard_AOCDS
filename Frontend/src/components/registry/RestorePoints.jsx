import { Badge } from '@mantine/core'
import { useState } from 'react'
import { api } from '../../api.js'
import Button from '../Button.jsx'
import { Confirm, useToast } from '../Feedback.jsx'
import { clock } from '../../format.js'

// Why a point was taken.
const REASONS = {
  auto: 'Automatic',
  manual: 'You asked',
  initial: 'First start',
  'before-delete': 'Before a delete',
  'before-restore': 'Before a restore',
}

/** List of registry restore points, with a "Restore" button for each. */
export default function RestorePoints({ points, onChanged }) {
  const toast = useToast()
  const [ask, setAsk] = useState(null) // the point we are about to restore
  const [del, setDel] = useState(null) // a point id, or 'old' (all but the newest 3)
  const [busy, setBusy] = useState(false)

  const restore = async () => {
    setBusy(true)
    try {
      const answer = await api('/registry/restore', { method: 'POST', body: { id: ask.id } })
      toast(`Restored ${answer.keys_restored} registry keys`)
      onChanged()
    } catch (e) {
      toast(e.message, 'err')
    } finally {
      setBusy(false)
      setAsk(null)
    }
  }

  const remove = async () => {
    setBusy(true)
    try {
      const body = del === 'old' ? { keep: 3 } : { ids: [del] }
      const r = await api('/registry/points/delete', { method: 'POST', body })
      toast(`Deleted ${r.deleted} restore point(s)`)
      onChanged()
    } catch (e) {
      toast(e.message, 'err')
    } finally {
      setBusy(false)
      setDel(null)
    }
  }

  if (points.length === 0) {
    return <div className="empty">No restore points yet. The first one is taken automatically.</div>
  }

  return (
    <>
      <div className="toolbar" style={{ marginBottom: 8 }}>
        <Button size="sm" variant="danger" disabled={points.length <= 3} onClick={() => setDel('old')}>Delete all but the newest 3</Button>
        <span className="hint">{points.length} point(s), about {(points.reduce((a, p) => a + p.bytes, 0) / 1048576).toFixed(1)} MB on disk.</span>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>Why</th>
              <th>Keys saved</th>
              <th>Size</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {points.map((p) => (
              <tr key={p.id}>
                <td className="mono nw">{clock(p.at)}</td>
                <td>
                  <Badge variant="light">{REASONS[p.reason] || p.reason}</Badge>
                  {p.note && <span className="hint"> {p.note}</span>}
                </td>
                <td>{p.keys.length}</td>
                <td>{(p.bytes / 1024).toFixed(0)} KB</td>
                <td>
                  <Button size="sm" onClick={() => setAsk(p)}>Restore</Button>{' '}
                  <Button size="sm" variant="danger" onClick={() => setDel(p.id)}>Delete</Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {del && (
        <Confirm busy={busy} danger title={del === 'old' ? 'Delete the older restore points?' : 'Delete this restore point?'}
          body={del === 'old' ? 'Every restore point except the newest 3 is deleted from the disk. This cannot be undone.' : 'This restore point is deleted from the disk and can no longer be restored.'}
          confirmLabel="Delete" onConfirm={remove} onCancel={() => setDel(null)} />
      )}

      {ask && (
        <Confirm
          busy={busy}
          title="Restore this point?"
          body="The saved keys are written back into the registry. Entries added after this point are not removed. A new restore point is taken first."
          confirmLabel="Restore"
          onConfirm={restore}
          onCancel={() => setAsk(null)}
        />
      )}
    </>
  )
}
