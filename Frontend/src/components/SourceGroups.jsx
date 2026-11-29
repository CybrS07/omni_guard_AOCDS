import { Fragment, useState } from 'react'
import { api } from '../api.js'
import Button from './Button.jsx'
import { useToast } from './Feedback.jsx'
import Icon from './Icon.jsx'

const TONE = { clean: 'ok', suspicious: 'high', malicious: 'critical' }
const bytes = (n) => (n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`)

/**
 * Scan results grouped by SOURCE (the app or folder a file belongs to): one row per source, "N malicious, M suspicious",
 * with one Allow / Remove for the whole source. Open a source to see its files.
 */
export default function SourceGroups({ items, renderDetail, onChanged }) {
  const toast = useToast()
  const [openSrc, setOpenSrc] = useState(null)
  const [openFile, setOpenFile] = useState(null)
  const [armed, setArmed] = useState(null) // source waiting for the second click on Remove
  const [busy, setBusy] = useState(null)

  const groups = new Map()
  for (const r of items) {
    const key = r.source || '(unknown)'
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(r)
  }

  const decide = async (source, allow) => {
    if (!allow && armed !== source) {
      setArmed(source)
      return
    }
    setArmed(null)
    setBusy(source)
    try {
      const a = await api('/filescan/source', { method: 'POST', body: { source, allow } })
      toast(allow ? `${source} allowed: ${a.resolved} isolated file(s) put back and the source is trusted.` : `${source}: ${a.resolved + a.removed} file(s) removed.`)
      onChanged?.()
    } catch (e) {
      toast(e.message, 'err')
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>App / folder</th><th>Malicious</th><th>Suspicious</th><th>Isolated</th><th>Your decision</th></tr></thead>
        <tbody>
          {[...groups.entries()].map(([src, files]) => {
            const mal = files.filter((f) => f.verdict === 'malicious').length
            const iso = files.filter((f) => f.isolated).length
            return (
              <Fragment key={src}>
                <tr style={{ cursor: 'pointer' }} onClick={() => setOpenSrc(openSrc === src ? null : src)}>
                  <td><b>{src}</b><div className="hint">{files.length} file{files.length === 1 ? '' : 's'} flagged</div></td>
                  <td><span className={`pill flat ${mal ? 'critical' : 'info'}`}>{mal}</span></td>
                  <td><span className={`pill flat ${files.length - mal ? 'high' : 'info'}`}>{files.length - mal}</span></td>
                  <td>{iso ? `${iso} (96%+ sure)` : '-'}</td>
                  <td className="nw" onClick={(e) => e.stopPropagation()}>
                    <Button size="sm" icon="check" busy={busy === src} onClick={() => decide(src, true)}>Allow</Button>{' '}
                    <Button size="sm" icon="trash" busy={busy === src} onClick={() => decide(src, false)}>{armed === src ? 'Click again to delete' : 'Remove files'}</Button>
                  </td>
                </tr>
                {openSrc === src && (
                  <tr><td colSpan="5" style={{ background: 'var(--inset)' }}>
                    <table>
                      <tbody>
                        {files.map((r) => (
                          <Fragment key={r.path}>
                            <tr onClick={() => setOpenFile(openFile === r.path ? null : r.path)} style={{ cursor: 'pointer' }}>
                              <td><b>{r.name}</b>{r.isolated && <span className="pill flat info" style={{ marginLeft: 6 }}><Icon name="lock" size={12} /> isolated {Math.round(r.confidence * 100)}%</span>}
                                <div className="hint mono" style={{ wordBreak: 'break-all' }}>{r.path}</div></td>
                              <td className="mono">{r.kind}</td>
                              <td className="nw">{bytes(r.size)}</td>
                              <td><span className={`pill flat ${TONE[r.verdict] || 'info'}`}>{r.verdict}</span></td>
                            </tr>
                            {openFile === r.path && <tr><td colSpan="4">{renderDetail(r)}</td></tr>}
                          </Fragment>
                        ))}
                      </tbody>
                    </table>
                  </td></tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
