import { useEffect, useState } from 'react'
import { scanApi } from '../scan/scanApi.js'

const DOES = [
  ['Worms and scanners', 'Net-Shield (graph network) reads your connection table every 10 s in Realtime, or once when you press Scan now.'],
  ['Terminal commands', 'Every new shell or system-tool command is judged (script model + readable rules); a bad one proposes "kill process".'],
  ['Traffic surge, scans, silent upload', 'Traffic watch compares incoming/outgoing traffic with this PC\'s own baseline and gives advice. The trained traffic network (flow_net) adds a second opinion once you train it.'],
  ['Response', 'Off / Suggest. It never acts on its own: the fitting action (kill a process, block an address) is listed under "Waiting for you" and runs only when you press Run now. Windows core programs, this app and your allow-list are never proposed.'],
  ['Everything stays local', 'No cloud, no upload of your data. Findings and actions go to the local database and the action log.'],
]
const DOES_NOT = [
  ['No memory scanning', 'Fileless-malware and worm-in-RAM analysis is planned for FYP 2. Nothing here reads the memory of other programs.'],
  ['No packet capture', 'It sees connections and interface counters, not packet contents or encrypted data. It cannot name the program behind an upload unless it stayed connected the whole time (Port watch).'],
  ['Cannot stop a big DoS by itself', 'Blocking helps against a few sources. A flood from many addresses has to be filtered by your router or provider; the page tells you so.'],
  ['Does not scan files or the Registry here', 'Files are checked on the Downloads and Scan pages (YARA, content checks, header network); Registry changes on the Registry page (Sentinel + reg_net).'],
  ['No isolate-network or block-port action yet', 'You can Stop a port on the Firewall page by hand; the AI Shield does not do it for you.'],
  ['Partly generated training data', 'The registry, header and traffic networks and Sentinel were trained on public CSV datasets; Net-Shield and the script model still use generated examples. Honest scores are in the model card.'],
  ['Not an antivirus replacement', 'No kernel driver, no boot protection, no protection from malware that already has administrator rights.'],
]

function Deep({ d }) {
  if (!d) return <div className="hint">The scan service is not answering yet.</div>
  return (
    <div className="table-wrap"><table>
      <thead><tr><th>Agent (.h5)</th><th>Judges</th><th>Parameters</th><th>State</th><th>Test accuracy</th><th>Feedback</th></tr></thead>
      <tbody>{Object.entries(d).map(([k, v]) => (
        <tr key={k}>
          <td><b>{k}</b><div className="hint">{v.title}</div></td>
          <td className="hint">{v.classes.join(' / ')}<br />needs: {v.needs}</td>
          <td className="mono">{v.params.toLocaleString()}</td>
          <td><span className={`pill ${v.trained ? 'ok' : 'warn'}`}>{v.trained ? 'active' : 'idle: untrained'}</span><div className="hint">{v.source}</div></td>
          <td className="mono">{v.report?.test?.accuracy != null ? `${Math.round(v.report.test.accuracy * 1000) / 10} %` : '-'}{v.report?.device?.name ? <div className="hint">trained on {v.report.device.name}</div> : null}</td>
          <td className="mono">{v.feedback_samples} saved</td>
        </tr>))}</tbody>
    </table></div>
  )
}

/** What the AI Shield does and does not do, plus the state of the three trainable .h5 agents. */
export default function AIShieldCoverage() {
  const [deep, setDeep] = useState(null)
  useEffect(() => {
    let live = true
    const load = () => scanApi('/ai/deep/status').then((d) => live && setDeep(d)).catch(() => live && setDeep(null))
    load()
    const t = setInterval(load, 15000)
    return () => { live = false; clearInterval(t) }
  }, [])
  return (
    <>
      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-head"><h2>Trainable agents (HDF5 weights)</h2></div>
        <Deep d={deep} />
        <div className="hint" style={{ marginTop: 8 }}>
          An untrained agent decides nothing. Train on your PC with <span className="mono">python train_deep.py reg|header|flow</span> (uses a dedicated GPU, else the integrated GPU, else the CPU), then adjust it later with <span className="mono">--finetune</span>. See TRAINING_DATA.md.
        </div>
      </div>
      <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', marginBottom: 16 }}>
        <div className="panel">
          <div className="panel-head"><h2>What AI Shield does</h2></div>
          <ul style={{ margin: 0, paddingLeft: 18, display: 'grid', gap: 8 }}>{DOES.map(([t, x]) => <li key={t}><b>{t}.</b> {x}</li>)}</ul>
        </div>
        <div className="panel">
          <div className="panel-head"><h2>What it does not do</h2></div>
          <ul style={{ margin: 0, paddingLeft: 18, display: 'grid', gap: 8 }}>{DOES_NOT.map(([t, x]) => <li key={t}><b>{t}.</b> {x}</li>)}</ul>
        </div>
      </div>
    </>
  )
}
