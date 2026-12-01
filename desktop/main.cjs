// Omni Guard AOCDS desktop shell (Electron).
//   packaged:  starts soc-agent.exe + soc-scan.exe, serves the dashboard, opens one window.
//   --dev:     only opens a window on the Vite dev server (which starts the agent + scan itself).
const { app, BrowserWindow, Menu, Notification, Tray, dialog, nativeImage, session, shell } = require('electron')
const { spawn, spawnSync } = require('node:child_process')
const crypto = require('node:crypto')
const fs = require('node:fs')
const net = require('node:net')
const path = require('node:path')
const { createServer } = require('./server.cjs')

const DEV = process.argv.includes('--dev')
const DEV_URL = 'http://127.0.0.1:5173'
const kids = []
const BACKGROUND = process.argv.includes('--background') // started at sign-in: stay in the tray, no window
let tray = null
let mainWin = null
let openMain = () => {} // creates the dashboard window when it is closed, or brings it to the front (set in boot)

/** True when this program has administrator rights (Windows: fltmc only works elevated). */
const isAdmin = () => process.platform !== 'win32' || spawnSync('fltmc', [], { windowsHide: true }).status === 0

/** One short Windows notification. */
const notify = (title, body) => { try { if (Notification.isSupported()) new Notification({ title, body, icon: path.join(__dirname, 'build', 'icon.png') }).show() } catch { /* no desktop: ignore */ } }

/** Start at every sign-in WITH administrator rights and without a UAC question: a scheduled task that runs at the highest level. */
function ensureAutostart() {
  if (process.platform !== 'win32' || DEV) return
  const r = spawnSync('schtasks', ['/Create', '/TN', 'OmniGuardAOCDS', '/TR', `"${process.execPath}" --background`, '/SC', 'ONLOGON', '/RL', 'HIGHEST', '/F'], { windowsHide: true })
  if (r.status !== 0) notify('Omni Guard AOCDS', 'Could not set up start at sign-in. Run the app once as administrator.')
}

/** Windows pop-up for every new medium/high alert (firewall, downloads, port watch...), even when the window is closed. */
function startAlertNotifier(port, tokenFile) {
  let last = null
  const poll = () => {
    let token = ''
    try { token = fs.readFileSync(tokenFile, 'utf8').trim() } catch { /* agent not ready */ }
    const req = require('node:http').get({ host: '127.0.0.1', port, path: '/api/alerts', headers: { 'x-soc-token': token }, timeout: 4000 }, (r) => {
      let b = ''
      r.on('data', (c) => (b += c))
      r.on('end', () => {
        try {
          const list = JSON.parse(b).alerts || []
          const top = list.reduce((m, a) => Math.max(m, a.id), 0)
          if (last !== null) for (const a of list.filter((x) => x.id > last && x.severity !== 'low').reverse().slice(0, 3)) notify(`Omni Guard: ${a.severity} alert`, `${a.title}${a.detail ? ' - ' + String(a.detail).slice(0, 120) : ''}`)
          last = Math.max(last ?? 0, top)
        } catch { /* not ready yet */ }
      })
    })
    req.on('error', () => {})
    req.on('timeout', () => req.destroy())
  }
  setInterval(poll, 5000)
}

/** Tray icon: the app keeps protecting after the window is closed. */
function makeTray() {
  tray = new Tray(nativeImage.createFromPath(path.join(__dirname, 'build', 'icon.png')).resize({ width: 16, height: 16 }))
  tray.setToolTip('Omni Guard AOCDS - protection is running')
  const open = () => openMain()
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Open dashboard', click: open },
    { label: 'Stop protection and quit', click: () => { app.isQuitting = true; app.quit() } },
  ]))
  tray.on('click', open)
}

const portBusy = (port) =>
  new Promise((resolve) => {
    const s = net.connect({ port, host: '127.0.0.1' })
    s.once('connect', () => (s.destroy(), resolve(true)))
    s.once('error', () => resolve(false))
  })

// ---------------------------------------------------------------- fixed ports
// Two fixed ports (48731 agent, 48732 scan) kept in ports.json next to api-token.txt. If another program already uses one,
// the next free port is taken and saved, so the agent, the scan service and this window always agree.

const DEFAULT_PORTS = { agent: 48731, scan: 48732 } // fixed, rarely used numbers; moved only when another program already uses them
/** Is OUR service already answering on this port? (/api/health -> {"ok":true}) */
const isOurs = (port) => new Promise((resolve) => {
  const req = require('node:http').get({ host: '127.0.0.1', port, path: '/api/health', timeout: 1500 }, (r) => {
    let b = ''; r.on('data', (d) => { b += d }); r.on('end', () => resolve(r.statusCode === 200 && b.includes('"ok"')))
  })
  req.on('error', () => resolve(false)); req.on('timeout', () => { req.destroy(); resolve(false) })
})
const isFree = (port) => new Promise((resolve) => {
  const s = net.createServer(); s.once('error', () => resolve(false)); s.listen(port, '127.0.0.1', () => s.close(() => resolve(true)))
})
/** Keep the wanted port if it is free or already ours, otherwise the next free one after the default (then a random one). */
async function pickPort(want, avoid = []) {
  const usable = async (p) => !avoid.includes(p) && ((await isFree(p)) || (await isOurs(p)))
  if (await usable(want)) return want
  for (let p = DEFAULT_PORTS.agent; p < DEFAULT_PORTS.agent + 100; p++) if (await usable(p)) return p
  for (;;) { const p = 20000 + Math.floor(Math.random() * 40000); if (!avoid.includes(p) && await isFree(p)) return p }
}

/** Read ports.json from the data folder, check both ports, save the result. */
async function loadPorts(dataDir) {
  const file = path.join(dataDir, 'ports.json')
  let saved = {}
  try { saved = JSON.parse(fs.readFileSync(file, 'utf8')) } catch { /* first start */ }
  const agent = await pickPort(saved.agent || DEFAULT_PORTS.agent)
  const scan = await pickPort(saved.scan || DEFAULT_PORTS.scan, [agent])
  fs.mkdirSync(dataDir, { recursive: true })
  fs.writeFileSync(file, JSON.stringify({ agent, scan }))
  return { agent, scan }
}

// What each background program is doing; the window asks for it (/__services) to show WHY something is not answering.
const report = { agent: { state: 'starting', lines: [] }, scan: { state: 'starting', lines: [] } }

/** Last lines of a log file. */
function tail(file, n = 15) {
  try {
    return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).slice(-n)
  } catch {
    return []
  }
}

/**
 * Start one background program (the agent or the scan service).
 * Everything it prints goes into <data folder>\logs\<name>-service.log. If it stops within a minute of starting,
 * the last lines of that log are shown in a message box, so a failed start always explains itself.
 */
async function run(name, port, exe, args, opts, logDir, tries = 0) {
  if (await portBusy(port)) {
    report[name].state = 'running' // e.g. the Windows service is already running
    return
  }
  fs.mkdirSync(logDir, { recursive: true })
  const logPath = path.join(logDir, `${name}-service.log`)
  try { if (fs.statSync(logPath).size > 2 * 1024 * 1024) fs.unlinkSync(logPath) } catch { /* no log yet */ }
  const log = fs.openSync(logPath, 'a') // append: the lines before a crash stay in the log
  const startedAt = Date.now()
  const p = spawn(exe, args, { windowsHide: true, stdio: ['ignore', log, log], ...opts })
  report[name].state = 'running'
  p.on('error', (e) => {
    report[name] = { state: 'failed', lines: [`could not start: ${e.message}`, exe] }
    dialog.showErrorBox(`Omni Guard: ${name} could not start`, `${e.message}\n\n${exe}`)
  })
  // Whatever the reason, a stopped background program is started again: after 5 s, then 10, 20 ... 60 s while it keeps failing.
  // A program that ran for more than a minute starts the count again.
  p.on('exit', (code) => {
    if (app.isQuitting) return
    const n = Date.now() - startedAt > 60 * 1000 ? 0 : tries + 1
    report[name] = { state: 'restarting', lines: tail(logPath, 25) }
    if (n === 0 || n === 3) notify('Omni Guard AOCDS', `${name} stopped (code ${code}) and is being restarted. Log: ${logPath}`)
    setTimeout(() => run(name, port, exe, args, opts, logDir, n), Math.min(5000 * 2 ** n, 60 * 1000))
  })
  kids.push(p)
}

function stopAll() {
  for (const k of kids.splice(0)) {
    if (!k.pid) continue
    if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(k.pid), '/T', '/F'], { windowsHide: true })
    else k.kill('SIGTERM')
  }
}

// Self-update of the app itself. The release workflow (.github/workflows/release.yml) publishes every build to GitHub Releases.
// Rules: the app checks by itself on the schedule picked in Settings > Updates (50 min, 5 h, 12 h, 2 days, weekly or never;
// the choice is read from the scan service's sync.json, and the time of the last check is remembered across restarts),
// a "Check for updates now" button lives in the Help menu, and nothing is installed until you say so.
// No Git address or token is ever asked from the user.
const FREQUENCY_MINUTES = { '50m': 50, '5h': 300, '12h': 720, '2d': 2880, weekly: 10080, never: 0 }

/** Minutes between automatic checks, from the Settings choice (default 2 days). 0 = never. */
function checkEveryMinutes(dataDir) {
  try {
    const every = JSON.parse(fs.readFileSync(path.join(dataDir, 'scan', 'sync.json'), 'utf8')).every
    if (every in FREQUENCY_MINUTES) return FREQUENCY_MINUTES[every]
  } catch { /* no choice saved yet */ }
  return FREQUENCY_MINUTES['2d']
}

function setupUpdates(getWin, dataDir) {
  if (DEV || !app.isPackaged) return
  let autoUpdater
  try {
    ;({ autoUpdater } = require('electron-updater'))
  } catch (e) {
    console.error('[update] electron-updater missing:', e.message)
    return
  }
  autoUpdater.autoDownload = false          // ask first
  autoUpdater.autoInstallOnAppQuit = false
  let manual = false                         // true while the user pressed the button (so we also tell them "up to date")
  const stampFile = path.join(app.getPath('userData'), 'last-update-check.txt')

  const box = (o) => { const w = getWin(); return w ? dialog.showMessageBox(w, o) : dialog.showMessageBox(o) } // the window may be closed (it is closed to save memory)
  const say = (message, detail = '') => box({ type: 'info', title: 'Updates', message, detail })
  autoUpdater.on('error', (e) => {
    console.error('[update]', e?.message || e)
    if (manual) say('Could not check for updates', String(e?.message || e).slice(0, 300))
    manual = false
  })
  autoUpdater.on('update-not-available', () => {
    if (manual) say('You are up to date')
    manual = false
  })
  autoUpdater.on('update-available', async (info) => {
    manual = false
    const r = await box({
      type: 'info', buttons: ['Update now', 'Later'], defaultId: 0, cancelId: 1,
      title: 'Update available', message: `Omni Guard AOCDS ${info.version} is available`,
      detail: 'The update downloads in the background, then the app restarts to install it.',
    })
    if (r.response === 0) autoUpdater.downloadUpdate().catch((e) => console.error('[update]', e?.message || e))
  })
  autoUpdater.on('update-downloaded', () => autoUpdater.quitAndInstall())

  const check = (byUser) => {
    manual = !!byUser
    try { fs.writeFileSync(stampFile, String(Date.now())) } catch { /* not important */ }
    autoUpdater.checkForUpdates().catch((e) => console.error('[update]', e?.message || e))
  }

  // Help -> "Check for updates now"
  const { Menu } = require('electron')
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: 'File', submenu: [{ role: 'quit' }] },
    { label: 'View', submenu: [{ role: 'reload' }, { role: 'togglefullscreen' }] },
    { label: 'Help', submenu: [{ label: 'Check for updates now', click: () => check(true) }] },
  ]))

  // Automatic check: when 48 hours have passed since the last one (looked at every hour).
  const due = () => {
    let last = 0
    try { last = Number(fs.readFileSync(stampFile, 'utf8')) || 0 } catch { /* first run */ }
    const minutes = checkEveryMinutes(dataDir)
    return minutes > 0 && Date.now() - last >= minutes * 60 * 1000
  }
  if (due()) check(false)
  setInterval(() => due() && check(false), 60 * 1000)   // look once a minute; the real time between checks is the Settings choice
}

async function boot() {
  let origin = DEV_URL
  let key = null
  if (!DEV) {
    const res = process.resourcesPath
    const programData = process.env.ProgramData || 'C:\\ProgramData'
    const agentDir = path.join(res, 'agent')
    const dataDir = path.join(programData, 'SocMonitor')
    const ports = await loadPorts(dataDir)
    const logDir = path.join(dataDir, 'logs')
    await run('agent', ports.agent, path.join(agentDir, 'soc-agent.exe'), [], {
      cwd: agentDir,
      env: { ...process.env, SOC_PORT: String(ports.agent), SOC_SCAN_PORT: String(ports.scan) },
    }, logDir)
    await run('scan', ports.scan, path.join(res, 'scan', 'soc-scan', 'soc-scan.exe'), [], {
      cwd: path.join(res, 'scan', 'soc-scan'),
      env: {
        ...process.env,
        // Only the scan folder and Windows on PATH: another program's copy of an OpenSSL / runtime DLL must not be loaded instead of ours.
        PATH: [path.join(res, 'scan', 'soc-scan'), path.join(res, 'scan', 'soc-scan', '_internal'), path.join(process.env.SystemRoot || 'C:\\Windows', 'System32'), process.env.SystemRoot || 'C:\\Windows'].join(path.delimiter),
        SOC_SCAN_PORT: String(ports.scan),
        SOC_SCAN_DATA: path.join(dataDir, 'scan'),
        SOC_TOKEN_FILE: path.join(dataDir, 'api-token.txt'),
      },
    }, logDir)
    key = crypto.randomBytes(24).toString('hex')
    const { port } = await createServer({
      uiDir: path.join(res, 'ui'),
      key,
      agentPort: ports.agent,
      scanPort: ports.scan,
      // live: the state we know plus the newest log lines of each program
      getReport: () => ({
        agent: { ...report.agent, lines: tail(path.join(logDir, 'agent-service.log'), 25) },
        scan: { ...report.scan, lines: tail(path.join(logDir, 'scan-service.log'), 25) },
      }),
      tokenFiles: [path.join(programData, 'SocMonitor', 'api-token.txt')],
    })
    startAlertNotifier(ports.agent, path.join(programData, 'SocMonitor', 'api-token.txt'))
    origin = `http://127.0.0.1:${port}`
    // the window (and nothing else) gets the key
    session.defaultSession.webRequest.onBeforeSendHeaders({ urls: [`${origin}/*`] }, (d, cb) => {
      d.requestHeaders['X-App-Key'] = key
      cb({ requestHeaders: d.requestHeaders })
    })
  }

  // the app needs no special browser permission (no camera, no microphone, no location): refuse every request
  session.defaultSession.setPermissionRequestHandler((wc, perm, cb) => cb(false))

  // The dashboard window exists only while it is open: closing it frees its memory (about 150 MB) and the agent keeps protecting from the tray.
  const createWindow = () => {
    const win = new BrowserWindow({
      show: true,
      width: 1360, height: 860, minWidth: 980, minHeight: 640, title: 'Omni Guard AOCDS', icon: path.join(__dirname, 'build', 'icon.png'), backgroundColor: '#001242', autoHideMenuBar: true,
      webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true, spellcheck: false, backgroundThrottling: true },
    })
    mainWin = win
    win.on('closed', () => {
      mainWin = null
      if (!app.isQuitting) notify('Omni Guard AOCDS', 'Still protecting in the background. Use the tray icon to open or stop it.')
    })
    win.webContents.setWindowOpenHandler(({ url }) => (/^https:/.test(url) && shell.openExternal(url), { action: 'deny' }))
    win.webContents.on('will-navigate', (e, url) => { if (!url.startsWith(origin)) e.preventDefault() })
    // in dev the Vite server may still be starting (cargo/uv take a while the first time)
    const load = async () => {
      try { await win.loadURL(origin) } catch { if (!win.isDestroyed()) setTimeout(load, 1500) }
    }
    load()
  }
  openMain = () => { if (mainWin && !mainWin.isDestroyed()) { mainWin.show(); mainWin.focus() } else createWindow() }
  if (!BACKGROUND) createWindow() // started at sign-in (--background): no window at all, only the tray icon
  makeTray()
  ensureAutostart()
  if (isAdmin()) notify('Omni Guard AOCDS', 'Protection is running with administrator rights: firewall, downloads and port watch are active.')
  else notify('Omni Guard AOCDS', 'Not running as administrator: firewall changes and security logs are limited. Restart the app and accept the Windows prompt.')
  setupUpdates(() => (mainWin && !mainWin.isDestroyed() ? mainWin : null), path.join(process.env.ProgramData || 'C:\\ProgramData', 'SocMonitor'))
}

// small memory footprint: a capped JavaScript heap, one renderer, no spell checker, no background networking
app.commandLine.appendSwitch('js-flags', '--max-old-space-size=160')
app.commandLine.appendSwitch('renderer-process-limit', '1')
app.commandLine.appendSwitch('disable-features', 'SpellCheck,TranslateUI,MediaRouter,OptimizationHints')

if (!app.requestSingleInstanceLock()) app.quit()
else {
  app.whenReady().then(boot)
  app.on('window-all-closed', () => { /* stay alive in the tray; quit only from the tray menu */ })
  app.on('second-instance', () => openMain())
  app.on('before-quit', () => {
    app.isQuitting = true
    stopAll()
  })
  process.on('exit', stopAll)
}
