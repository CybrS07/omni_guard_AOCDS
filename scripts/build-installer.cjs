// `npm run build:exe` (same as `npm run build:installer`): builds the whole app into ONE Windows installer:
//     dist-desktop/Omni Guard AOCDS Setup <version>.exe
// Run the installer on any 64-bit Windows 10 / 11 PC (administrator prompt once). It installs to Program Files, adds a Start-menu
// entry and an uninstaller, and the app then starts at every sign-in and keeps running in the background.
// Build on Windows with Node 22, Rust, uv and an internet connection (the first build downloads packages and MinGit).
const { spawnSync } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')

const root = path.resolve(__dirname, '..')
const say = (t) => console.log(`\n[build] ${t}`)

function step(title, cmd, args, cwd = root) {
  say(title)
  const r = spawnSync(cmd, args, { cwd, stdio: 'inherit', shell: true })
  if (r.status !== 0) {
    console.error(`\n[build] FAILED at: ${title}\nRead the message above this line, fix it and run "npm run build:exe" again.`)
    process.exit(1)
  }
}

if (process.platform !== 'win32') {
  console.error('[build] The installer must be built on Windows (the agent and scan service are Windows programs).')
  process.exit(1)
}

step('1/5 installing packages', 'npm', ['run', 'desktop:setup'])
step('2/5 building the dashboard', 'npm', ['--prefix', 'frontend', 'install'])
step('2/5 building the dashboard', 'npm', ['run', 'build:ui'])
step('3/5 building the Rust agent (release)', 'cargo', ['build', '--release'], path.join(root, 'backend'))
step('4/5 building the scan service (trains the script model, checks YARA rules, bundles git)', 'npm', ['run', 'build:scan'])
if (!fs.existsSync(path.join(root, 'backend', 'scan', 'dist', 'soc-scan'))) {
  console.error('\n[build] FAILED at: 4/5: the scan service was not built (backend/scan/dist/soc-scan is missing). Read the lines above step 4.')
  process.exit(1)
}
step('5/5 making the installer', 'npm', ['--prefix', 'desktop', 'run', 'dist'])

const out = path.join(root, 'dist-desktop')
const exe = fs.existsSync(out) ? fs.readdirSync(out).find((f) => /Setup.*\.exe$/.test(f)) : null
console.log(exe ? `\nYour installer: ${path.join(out, exe)}` : `\nBuild finished, look in ${out}`)
