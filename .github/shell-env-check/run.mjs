#!/usr/bin/env node
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import {
  appendFileSync,
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync
} from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { attachMainLogpoints } from './logpoints.mjs'

function argOf(flag, fallback) {
  const i = process.argv.indexOf(flag)
  return i !== -1 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback
}

const TAG = argOf('--tag', 'head')
const PLATFORM = argOf('--platform', process.platform === 'darwin' ? 'mac' : process.platform === 'win32' ? 'windows' : 'linux')
const OUT_DIR = resolve(argOf('--out-dir', join(process.cwd(), 'shell-check-results')))
const CASES_LIST = argOf('--cases', PLATFORM === 'mac' ? '1,2,3,4,5' : '1,2,4,5')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean)

const isWin = process.platform === 'win32'
const isMac = process.platform === 'darwin'
const WORKTREE = process.cwd()
const SCRIPT_DIR = import.meta.dirname
const RUN_ROOT = join(OUT_DIR, `work-${TAG}`)
mkdirSync(OUT_DIR, { recursive: true })
mkdirSync(RUN_ROOT, { recursive: true })

const SUMMARY_LOG = join(OUT_DIR, `${TAG}.jsonl`)
const LP_LOG = join(OUT_DIR, `${TAG}-logpoints.jsonl`)
writeFileSync(SUMMARY_LOG, '')
writeFileSync(LP_LOG, '')

const require = createRequire(join(WORKTREE, 'package.json'))
const { chromium } = require('playwright')

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
function record(stage, detail) {
  const row = JSON.stringify({ t: Date.now(), tag: TAG, stage, detail })
  appendFileSync(SUMMARY_LOG, `${row}\n`)
  process.stderr.write(`[${new Date().toISOString().slice(11, 23)}][${TAG}] ${stage} ${JSON.stringify(detail)}\n`)
}

function readCheckoutHead() {
  return execFileSync('git', ['-C', WORKTREE, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim()
}

function sha256File(p) {
  if (!existsSync(p)) return null
  return createHash('sha256').update(readFileSync(p)).digest('hex')
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value ?? null)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  const entries = Object.entries(value)
    .filter(([, entry]) => entry !== undefined)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalJson(entry)}`).join(',')}}`
}

async function sendChatPrompt(inst, sessionId, text) {
  const body = { kind: 'message', role: 'user', blocks: [{ type: 'text', text }] }
  const payloadFingerprint = createHash('sha256')
    .update(canonicalJson({ method: 'agentSession.send', sessionId, fields: { body } }))
    .digest('hex')
  const clientOperationId = `${Date.now()}-${randomUUID().replaceAll('-', '').toLowerCase()}`
  return inst.rpc('agentSession.send', {
    envelope: {
      sessionId,
      clientOperationId,
      expectedRuntimeFence: null,
      payloadFingerprint
    },
    body
  })
}

function readJsonl(p) {
  if (!existsSync(p)) return []
  return readFileSync(p, 'utf8')
    .trim()
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      try {
        return JSON.parse(line)
      } catch {
        return { raw: line }
      }
    })
}

async function waitForLogEvent(logPath, predicate, timeoutMs = 25000, fromIdx = 0) {
  const start = Date.now()
  while (Date.now() - start < timeoutMs) {
    const events = readJsonl(logPath)
    for (let i = fromIdx; i < events.length; i++) {
      if (predicate(events[i])) return { hit: events[i], index: i, events }
    }
    await sleep(150)
  }
  return { hit: null, index: -1, events: readJsonl(logPath) }
}

const OTHER_AGENT_STUBS = [
  'acli', 'aider', 'amp', 'ante', 'auggie', 'autohand', 'cbc', 'claude', 'cline', 'cn',
  'codebuddy', 'codebuff', 'codex', 'command-code', 'copilot', 'crush', 'cursor-agent',
  'devin', 'droid', 'dsh-tui', 'dst', 'freebuff', 'gemini', 'gh', 'goose', 'grok',
  'hermes', 'jcode', 'kilo', 'kimi', 'kimi-code', 'kiro-cli', 'mcode', 'mimo',
  'mistral-vibe', 'muse', 'omp', 'openclaude', 'openclaw', 'opencode', 'opencode2',
  'pi', 'prime-agent', 'qoder', 'qodercli', 'qoderclicn', 'qodercn', 'qwen',
  'reasonix', 'traecli', 'vibe', 'zcode'
]

function compileWindowsAgyExe(outExePath) {
  const csc = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe'
  if (!existsSync(csc)) throw new Error('csc.exe not found')
  const r = spawnSync(csc, ['/nologo', `/out:${outExePath}`, join(SCRIPT_DIR, 'standin-agy.cs')], {
    encoding: 'utf8'
  })
  if (r.status !== 0) throw new Error(`csc failed: ${r.stdout}\n${r.stderr}`)
}

function installStandinAgyInto(dir) {
  mkdirSync(dir, { recursive: true })
  const agyScript = join(SCRIPT_DIR, 'standin-agy.mjs')
  if (isWin) {
    const exe = join(dir, 'agy.exe')
    compileWindowsAgyExe(exe)
    writeFileSync(join(dir, 'node-path.txt'), process.execPath, 'utf8')
    writeFileSync(join(dir, 'script-path.txt'), agyScript, 'utf8')
    return exe
  }
  const wrapper = join(dir, 'agy')
  writeFileSync(
    wrapper,
    `#!/bin/sh\nexport QA_AGY_EXE="$0"\nexport QA_AGY_PID="$$"\nexec "${process.execPath}" "${agyScript}" "$@"\n`,
    { mode: 0o755 }
  )
  chmodSync(wrapper, 0o755)
  return wrapper
}

function populateOtherStubs(dir) {
  mkdirSync(dir, { recursive: true })
  for (const name of OTHER_AGENT_STUBS) {
    if (isWin) {
      writeFileSync(join(dir, `${name}.cmd`), '@echo off\r\nexit /b 1\r\n', 'utf8')
    } else {
      const p = join(dir, name)
      writeFileSync(p, '#!/bin/sh\nexit 1\n', { mode: 0o755 })
      chmodSync(p, 0o755)
    }
  }
}

function makeFakeCred(sub, gen) {
  const claims = {
    iss: 'https://accounts.google.com',
    sub,
    email: `${sub}@example.invalid`,
    email_verified: true,
    iat: gen
  }
  return JSON.stringify({
    auth_method: 'consumer',
    id_token: `e30.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.synthetic`,
    token: {
      access_token: `synthetic-${sub}-${gen}`,
      refresh_token: `refresh-${sub}-${gen}`,
      expiry: `2030-01-01T00:00:${String(gen).padStart(2, '0')}Z`
    }
  })
}

function ensureDemoRepo(runDir) {
  const demo = join(runDir, 'demo-app')
  if (!existsSync(join(demo, '.git'))) {
    mkdirSync(demo, { recursive: true })
    execFileSync('git', ['init', '-b', 'main'], { cwd: demo, stdio: 'ignore' })
    execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: demo, stdio: 'ignore' })
    execFileSync('git', ['config', 'user.email', 'test@example.invalid'], { cwd: demo, stdio: 'ignore' })
    writeFileSync(join(demo, 'README.md'), '# demo\n', 'utf8')
    execFileSync('git', ['add', '.'], { cwd: demo, stdio: 'ignore' })
    execFileSync('git', ['commit', '-m', 'init'], { cwd: demo, stdio: 'ignore' })
  }
  return demo.replaceAll('\\', '/')
}

function electronBinary() {
  if (isMac) return join(WORKTREE, 'node_modules/electron/dist/Electron.app/Contents/MacOS/Electron')
  if (isWin) return join(WORKTREE, 'node_modules/electron/dist/electron.exe')
  return join(WORKTREE, 'node_modules/electron/dist/electron')
}

function detectLiveTerminalHost() {
  if (isWin) {
    const r = spawnSync('powershell.exe', [
      '-NoLogo', '-NoProfile', '-Command',
      "Get-CimInstance Win32_Process -Filter \"Name='orca-terminal-host.exe'\" | Select-Object ProcessId,ExecutablePath | ConvertTo-Json -Compress"
    ], { encoding: 'utf8', timeout: 8000 })
    return (r.stdout || '').trim() || null
  }
  const r = spawnSync('/bin/sh', ['-c', 'ps -ax -o pid=,comm=,args= | grep orca-terminal-host | grep -v grep || true'], {
    encoding: 'utf8',
    timeout: 5000
  })
  return (r.stdout || '').trim() || null
}

function queryWindowsHkcuPath() {
  const r = spawnSync('reg.exe', ['query', 'HKCU\\Environment', '/v', 'Path'], { encoding: 'utf8' })
  if (r.status !== 0) return { existed: false, type: 'REG_EXPAND_SZ', value: '' }
  const m = r.stdout.match(/^\s*Path\s+(REG_\w+)\s+(.*)$/im)
  if (!m) return { existed: false, type: 'REG_EXPAND_SZ', value: '' }
  return { existed: true, type: m[1], value: m[2].trim() }
}

function setWindowsHkcuPath(entry) {
  if (!entry.existed) {
    spawnSync('reg.exe', ['delete', 'HKCU\\Environment', '/v', 'Path', '/f'], { stdio: 'ignore' })
    return
  }
  spawnSync('reg.exe', ['add', 'HKCU\\Environment', '/v', 'Path', '/t', entry.type || 'REG_EXPAND_SZ', '/d', entry.value, '/f'], {
    stdio: 'ignore'
  })
}

let portCursor = 0
function nextPorts() {
  const base = 9550 + portCursor * 10
  portCursor += 1
  return { cdpPort: base, inspectPort: base + 1, wsPort: base + 2 }
}

class HarnessInstance {
  constructor(name, { noAgyInitially = false } = {}) {
    this.name = name
    this.noAgyInitially = noAgyInitially
    this.dir = join(RUN_ROOT, name)
    this.home = join(this.dir, 'home')
    this.profile = join(this.dir, 'profile')
    this.standinBin = join(this.dir, 'standin-bin')
    this.standinBinNoAgy = join(this.dir, 'standin-bin-no-agy')
    this.newProgBin = join(this.dir, 'new-prog-bin')
    this.extraPath = join(this.dir, 'extra-path')
    this.fnmRoot = join(this.dir, 'fnm-root')
    this.shellLog = join(this.dir, 'shell.jsonl')
    this.agyLog = join(this.dir, 'agy.jsonl')
    this.appLog = join(this.dir, 'app.log')
    this.outShellLog = join(OUT_DIR, `${TAG}-${name}-shell.jsonl`)
    this.outAgyLog = join(OUT_DIR, `${TAG}-${name}-agy.jsonl`)
    this.outAppLog = join(OUT_DIR, `${TAG}-${name}-app.log`)
    this.shellDone = join(this.dir, 'shell.done')
    this.shellSeq = join(this.dir, 'shell.seq')
    this.shellCtrl = join(this.dir, isWin ? 'shell-ctrl.json' : 'shell-ctrl.sh')
    this.scenarioPath = join(this.home, '.gemini', 'antigravity-cli', 'qa-scenario.json')
    this.tokenPath = join(this.home, '.gemini', 'antigravity-cli', 'antigravity-oauth-token')
    this.ports = nextPorts()
    this.child = null
    this.browser = null
    this.page = null
    this.lp = null
    this.ids = {}
    this.worktreeId = null
    this.demoApp = null
    mkdirSync(this.dir, { recursive: true })
    mkdirSync(this.home, { recursive: true })
    mkdirSync(this.extraPath, { recursive: true })
    mkdirSync(this.fnmRoot, { recursive: true })
    writeFileSync(this.shellLog, '')
    writeFileSync(this.agyLog, '')
    populateOtherStubs(this.standinBin)
    populateOtherStubs(this.standinBinNoAgy)
    installStandinAgyInto(this.standinBin)
    if (!isWin) {
      chmodSync(join(SCRIPT_DIR, 'standin-shell.sh'), 0o755)
    }
  }

  writeShellCtrl({ mode = 'normal', delayMs = 0 } = {}) {
    if (existsSync(this.shellDone)) rmSync(this.shellDone, { force: true })
    if (isWin) {
      writeFileSync(
        this.shellCtrl,
        JSON.stringify({
          mode,
          delayMs,
          extraPath: this.extraPath,
          newProgBin: this.newProgBin,
          standinBin: this.standinBin,
          standinBinNoAgy: this.standinBinNoAgy,
          logFile: this.shellLog,
          doneFile: this.shellDone,
          seqFile: this.shellSeq
        }),
        'utf8'
      )
      return
    }
    const q = (v) => `'${String(v).replaceAll("'", "'\\''")}'`
    writeFileSync(
      this.shellCtrl,
      [
        `MODE=${q(mode)}`,
        `DELAY_MS=${q(delayMs)}`,
        `EXTRA_PATH=${q(this.extraPath)}`,
        `NEW_PROG_BIN=${q(this.newProgBin)}`,
        `STANDIN_BIN=${q(this.standinBin)}`,
        `STANDIN_BIN_NO_AGY=${q(this.standinBinNoAgy)}`,
        `FNM_ROOT=${q(this.fnmRoot)}`,
        `LOG_FILE=${q(this.shellLog)}`,
        `DONE_FILE=${q(this.shellDone)}`,
        `SEQ_FILE=${q(this.shellSeq)}`
      ].join('\n') + '\n',
      'utf8'
    )
  }

  writeToken(sub, gen) {
    const dir = dirname(this.tokenPath)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    writeFileSync(this.tokenPath, makeFakeCred(sub, gen), { mode: 0o600 })
    if (isWin) {
      const user = process.env.USERNAME || 'runneradmin'
      spawnSync(
        'icacls.exe',
        [dir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)(F)', '/grant:r', '*S-1-5-32-544:(OI)(CI)(F)', '/grant:r', `${user}:(OI)(CI)(F)`],
        { stdio: 'ignore' }
      )
      spawnSync(
        'icacls.exe',
        [this.tokenPath, '/inheritance:r', '/grant:r', '*S-1-5-18:(F)', '/grant:r', '*S-1-5-32-544:(F)', '/grant:r', `${user}:(F)`],
        { stdio: 'ignore' }
      )
    } else {
      chmodSync(this.tokenPath, 0o600)
    }
  }

  writeScenario(sc) {
    mkdirSync(dirname(this.scenarioPath), { recursive: true })
    writeFileSync(this.scenarioPath, JSON.stringify(sc, null, 2) + '\n', 'utf8')
  }

  async start(extraSettings = {}) {
    this.demoApp = ensureDemoRepo(this.dir)
    const now = Date.now()
    const repoId = 'repo-demo-app'
    this.worktreeId = `${repoId}::${this.demoApp}`
    mkdirSync(this.profile, { recursive: true })
    writeFileSync(
      join(this.profile, 'orca-data.json'),
      JSON.stringify(
        {
          schemaVersion: 2,
          repos: [
            {
              id: repoId,
              path: this.demoApp,
              displayName: 'demo-app',
              badgeColor: '#14b8a6',
              addedAt: now - 10000,
              kind: 'git',
              agentWorkspaceTrust: 'pre-trust'
            }
          ],
          settings: {
            workspaceDir: this.dir,
            machineName: 'Check Host',
            automaticUpdateMode: 'off',
            automaticUpdates: false,
            agentDefaultSurface: 'chat',
            automaticAccountSwitching: true,
            nativeChatAutoContinueAfterUsageLimit: true,
            agentStatusHooksEnabled: true,
            ...extraSettings
          },
          ui: { activeWorktreeId: this.worktreeId, activeRepoId: repoId },
          onboarding: {
            flowVersion: 1,
            closedAt: now - 5000,
            outcome: 'completed',
            lastCompletedStep: 5,
            checklist: {
              addedRepo: true,
              choseAgent: true,
              ranFirstAgent: true,
              ranSecondAgentOnSameTask: true,
              triedCmdJ: true,
              shapedSidebar: true,
              reviewedDiff: true,
              openedPr: true,
              addedFolder: true,
              openedFile: true,
              ranAgentOnFile: true,
              dismissed: true
            }
          }
        },
        null,
        2
      )
    )

    this.writeShellCtrl({ mode: this.noAgyInitially ? 'no-agy' : 'normal', delayMs: 0 })

    const baseBin = this.noAgyInitially ? this.standinBinNoAgy : this.standinBin
    const env = { ...process.env }
    for (const k of Object.keys(env)) {
      if (/^(ORCA_|AGY_|ANTHROPIC_|OPENAI_|GOOGLE_|GEMINI_|CODEX_|CLAUDE_|FNM_|STARSHIP_|ATUIN_|POSH_|MCFLY_|SSH_AUTH_SOCK|SSH_AGENT_PID)/i.test(k)) {
        delete env[k]
      }
    }

    if (isWin) {
      for (const k of Object.keys(env)) if (/^path$/i.test(k)) delete env[k]
      const dirs = ['Roaming', 'Local', 'tmp', 'config', 'cache', 'data', 'state', '.claude', '.codex', 'Documents\\WindowsPowerShell', 'Documents\\PowerShell']
      for (const d of dirs) mkdirSync(join(this.home, d), { recursive: true })
      copyFileSync(
        join(SCRIPT_DIR, 'standin-profile.ps1'),
        join(this.home, 'Documents', 'WindowsPowerShell', 'Microsoft.PowerShell_profile.ps1')
      )
      copyFileSync(
        join(SCRIPT_DIR, 'standin-profile.ps1'),
        join(this.home, 'Documents', 'PowerShell', 'Microsoft.PowerShell_profile.ps1')
      )
      Object.assign(env, {
        HOME: this.home,
        USERPROFILE: this.home,
        HOMEDRIVE: this.home.slice(0, 2),
        HOMEPATH: this.home.slice(2),
        APPDATA: join(this.home, 'Roaming'),
        LOCALAPPDATA: join(this.home, 'Local'),
        TEMP: join(this.home, 'tmp'),
        TMP: join(this.home, 'tmp'),
        XDG_CONFIG_HOME: join(this.home, 'config'),
        XDG_CACHE_HOME: join(this.home, 'cache'),
        XDG_DATA_HOME: join(this.home, 'data'),
        XDG_STATE_HOME: join(this.home, 'state'),
        CLAUDE_CONFIG_DIR: join(this.home, '.claude'),
        CODEX_HOME: join(this.home, '.codex'),
        PATH: [
          baseBin,
          dirname(process.execPath),
          'C:\\Windows\\System32',
          'C:\\Windows',
          'C:\\Windows\\System32\\WindowsPowerShell\\v1.0',
          'C:\\Program Files\\Git\\cmd',
          'C:\\Program Files\\Git\\mingw64\\bin'
        ].join(';')
      })
    } else {
      for (const d of ['tmp', 'config', 'cache', 'data', 'state', '.claude', '.codex', 'empty-zdotdir']) {
        mkdirSync(join(this.home, d), { recursive: true })
      }
      Object.assign(env, {
        HOME: this.home,
        TMPDIR: join(this.home, 'tmp'),
        XDG_CONFIG_HOME: join(this.home, 'config'),
        XDG_CACHE_HOME: join(this.home, 'cache'),
        XDG_DATA_HOME: join(this.home, 'data'),
        XDG_STATE_HOME: join(this.home, 'state'),
        CLAUDE_CONFIG_DIR: join(this.home, '.claude'),
        CODEX_HOME: join(this.home, '.codex'),
        SHELL: join(SCRIPT_DIR, 'standin-shell.sh'),
        ZDOTDIR: join(this.home, 'empty-zdotdir'),
        PATH: `${baseBin}:/usr/bin:/bin:/usr/sbin:/sbin`
      })
    }

    Object.assign(env, {
      AGY_CLI_FORCE_FILE_TOKEN_STORAGE: '1',
      ORCA_BACKGROUND_LAUNCH: '1',
      ORCA_E2E_HOME_DIR: this.home,
      ORCA_E2E_USER_DATA_DIR: this.profile,
      ORCA_E2E_RUNTIME_WS_PORT: String(this.ports.wsPort),
      QA_ROOT: this.dir,
      QA_AGY_LOG: this.agyLog,
      QA_AGY_SCENARIO: this.scenarioPath,
      QA_SHELL_CTRL: this.shellCtrl,
      HTTP_PROXY: 'http://127.0.0.1:9519',
      HTTPS_PROXY: 'http://127.0.0.1:9519',
      NO_PROXY: 'localhost,127.0.0.1',
      NODE_USE_ENV_PROXY: '1',
      GIT_CONFIG_NOSYSTEM: '1'
    })

    const args = [
      `--inspect=127.0.0.1:${this.ports.inspectPort}`,
      WORKTREE,
      `--user-data-dir=${this.profile}`,
      `--remote-debugging-port=${this.ports.cdpPort}`,
      '--remote-debugging-address=127.0.0.1',
      '--password-store=basic',
      '--use-mock-keychain',
      '--window-size=1440,900',
      '--proxy-server=http://127.0.0.1:9519',
      '--disable-background-networking',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost'
    ]

    writeFileSync(this.appLog, '')
    this.child = spawn(electronBinary(), args, {
      cwd: WORKTREE,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true
    })
    this.child.stdout.on('data', (d) => appendFileSync(this.appLog, d))
    this.child.stderr.on('data', (d) => appendFileSync(this.appLog, d))

    // Attach V8 Inspector logpoints ASAP so we catch startup shell capture too.
    this.lp = await attachMainLogpoints({
      inspectPort: this.ports.inspectPort,
      outMainDir: join(WORKTREE, 'out', 'main'),
      onEvent: (ev) => appendFileSync(LP_LOG, `${JSON.stringify({ inst: this.name, ...ev })}\n`),
      stderrLog: (msg) => record('inspector_warn', { inst: this.name, msg })
    })
    record('inspector_ready', { inst: this.name, ...this.lp.located })

    // Wait for CDP renderer
    const cdpUrl = `http://127.0.0.1:${this.ports.cdpPort}`
    const deadline = Date.now() + 90000
    while (Date.now() < deadline) {
      if (this.child.exitCode !== null) {
        throw new Error(`Electron exited early with code ${this.child.exitCode}`)
      }
      try {
        const browser = await chromium.connectOverCDP(cdpUrl, { timeout: 3000 })
        const pages = browser.contexts().flatMap((c) => c.pages())
        const page = pages.find((p) => p.url().includes('/out/renderer/index.html')) || pages[0]
        if (page) {
          const ready = await page.evaluate(() => Boolean(window.api?.runtime?.call)).catch(() => false)
          if (ready) {
            this.browser = browser
            this.page = page
            break
          }
        }
        await browser.close().catch(() => {})
      } catch {}
      await sleep(500)
    }
    if (!this.page) throw new Error('Timed out waiting for renderer CDP')
    await sleep(1200)
    await this.dismissOverlays()

    // Ensure at least one initial shell capture has settled.
    await this.rpc('accounts.antigravityList', { runtime: 'host' }).catch(() => {})
    const waitInit = Date.now() + 12000
    while (Date.now() < waitInit && this.lp.lastShellReplaceAt === 0 && readJsonl(this.shellLog).filter((e) => e.probe === 'env').length === 0) {
      await sleep(200)
    }
    await sleep(400)
    record('started', {
      inst: this.name,
      pid: this.child.pid,
      shellEnvCaptures: readJsonl(this.shellLog).filter((e) => e.probe === 'env').length,
      lpEvents: this.lp.events.length
    })
  }

  async rpc(method, params) {
    const res = await this.page.evaluate(
      async ({ method, params }) => window.api.runtime.call({ method, ...(params !== undefined ? { params } : {}) }),
      { method, params }
    )
    if (res && typeof res === 'object' && 'ok' in res) {
      if (!res.ok) throw new Error(`RPC ${method} failed: ${JSON.stringify(res)}`)
      return res.result
    }
    return res
  }

  async dismissOverlays() {
    for (let i = 0; i < 4; i++) {
      const overlay = this.page.locator('[data-onboarding-overlay="true"]')
      if (await overlay.isVisible().catch(() => false)) {
        const skip = overlay.getByRole('button', { name: /Skip|Close|Dismiss|Later/i }).first()
        if (await skip.isVisible().catch(() => false)) await skip.click({ timeout: 2000 }).catch(() => {})
        else await this.page.keyboard.press('Escape').catch(() => {})
        await sleep(200)
      }
      for (const label of ['Skip tour', 'Stay in terminal', 'Keep Minimal', 'Not now', 'Got it', 'Dismiss notice', 'Dismiss']) {
        const btn = this.page.getByRole('button', { name: label, exact: true }).first()
        if (await btn.isVisible().catch(() => false)) {
          await btn.click({ timeout: 1200 }).catch(() => {})
          await sleep(120)
        }
      }
    }
  }

  async seedAccounts(scenario) {
    this.writeScenario(scenario)
    await this.rpc('settings.update', {
      machineName: 'Check Host',
      agentDefaultSurface: 'chat',
      automaticAccountSwitching: true,
      nativeChatAutoContinueAfterUsageLimit: true,
      agentStatusHooksEnabled: true,
      pausedAccounts: { antigravity: [] }
    })
    let gen = 1
    for (const sub of ['a', 'b', 'c']) {
      this.writeToken(sub, gen++)
      const state = await this.rpc('accounts.antigravityAddCurrent', { runtime: 'host' })
      const found = (state.accounts || []).find((a) => a.subject === sub)
      if (!found) throw new Error(`Failed to seed account ${sub}`)
      this.ids[sub] = found.id
    }
    await this.rpc('accounts.antigravityReorder', {
      target: { runtime: 'host' },
      accountIds: ['a', 'b', 'c'].map((s) => this.ids[s])
    })
    for (const sub of ['c', 'b', 'a']) {
      const fromIdx = readJsonl(this.agyLog).length
      await this.rpc('accounts.antigravitySelect', {
        target: { runtime: 'host' },
        accountId: this.ids[sub],
        runningSessions: 'keep'
      })
      await sleep(250)
      await this.rpc('accounts.list', { refreshProvider: 'antigravity' })
      await waitForLogEvent(this.agyLog, (e) => e.account === sub && e.event === 'usage', 10000, fromIdx)
      await sleep(200)
    }
    await this.rpc('accounts.antigravitySelect', {
      target: { runtime: 'host' },
      accountId: this.ids.a,
      runningSessions: 'keep'
    })
    await sleep(300)
  }

  async resetToAccountA() {
    await this.rpc('settings.update', {
      accountCooldowns: {},
      accountFallbackCooldowns: {},
      pausedAccounts: { antigravity: [] }
    }).catch(() => {})
    await this.rpc('accounts.antigravitySelect', {
      target: { runtime: 'host' },
      accountId: this.ids.a,
      runningSessions: 'keep'
    })
    await sleep(300)
  }

  async getSelectedSub() {
    const s = await this.rpc('accounts.antigravityList', { runtime: 'host', usageMenu: true }).catch(() =>
      this.rpc('accounts.antigravityList', { runtime: 'host' })
    )
    return Object.keys(this.ids).find((k) => this.ids[k] === s.selectedAccountId) || s.selectedAccountId
  }

  async waitShellStale() {
    const shellEntries = readJsonl(this.shellLog).filter((e) => e.probe === 'env')
    const lastShellFileAt = shellEntries.length ? shellEntries[shellEntries.length - 1].t : 0
    const lastAt = Math.max(this.lp.lastShellStartAt, lastShellFileAt)
    const waitMs = Math.max(0, lastAt + 10_600 - Date.now())
    if (waitMs > 0) {
      record('wait_ttl', { inst: this.name, waitMs })
      await sleep(waitMs)
    }
  }

  async openAccountMenuTrigger() {
    // Click Usage menu button in UI (if visible), then also request the account list
    // (same RPC used by the account switcher menu / Accounts pane so hostShellEnvironment runs on macOS).
    const beforeStarts = this.lp.events.filter((e) => e.event === 'shellStart').length
    const usageBtn = this.page.locator('button[aria-label="Usage"]:visible').first()
    let clickedUsage = false
    if (await usageBtn.isVisible().catch(() => false)) {
      await usageBtn.click({ timeout: 2000, force: true }).catch(() => {})
      clickedUsage = true
      await sleep(120)
      const agyRow = this.page.locator('[role="menu"]:visible').getByText('Antigravity', { exact: true }).first()
      if (await agyRow.isVisible().catch(() => false)) {
        await agyRow.hover({ timeout: 1000 }).catch(() => {})
      }
      await sleep(120)
    }
    const afterUsageClick = this.lp.events.filter((e) => e.event === 'shellStart').length
    if (afterUsageClick === beforeStarts) {
      await this.rpc('accounts.antigravityList', { runtime: 'host' }).catch(() => {})
    }
    await this.page.keyboard.press('Escape').catch(() => {})
    const afterAccountList = this.lp.events.filter((e) => e.event === 'shellStart').length
    return {
      clickedUsage,
      startedOnUsageClick: afterUsageClick > beforeStarts,
      startedOnAccountList: afterAccountList > afterUsageClick,
      totalNewStarts: afterAccountList - beforeStarts
    }
  }

  async stop() {
    if (this.lp) await this.lp.close().catch(() => {})
    if (this.browser) await this.browser.close().catch(() => {})
    if (this.child && this.child.exitCode === null) {
      const pid = this.child.pid
      try {
        this.child.kill('SIGTERM')
      } catch {}
      const deadline = Date.now() + 5000
      while (Date.now() < deadline && this.child.exitCode === null) await sleep(100)
      if (this.child.exitCode === null) {
        if (isWin) {
          spawnSync('taskkill.exe', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore' })
        } else {
          try {
            process.kill(pid, 'SIGKILL')
          } catch {}
        }
      }
    }
    for (const [src, dst] of [
      [this.shellLog, this.outShellLog],
      [this.agyLog, this.outAgyLog],
      [this.appLog, this.outAppLog]
    ]) {
      if (existsSync(src)) copyFileSync(src, dst)
    }
  }
}

function makeBaseScenario(quotaDelayMs = 350) {
  const fixedEnd = Date.now() + 4 * 3600 * 1000
  const fixedEndIso = new Date(fixedEnd).toISOString()
  return {
    caseName: 'shell-refresh',
    contextNeedle: 'CTX-SHELL-CHECK',
    accounts: {
      a: {
        gemini5hRemaining: 0.9,
        geminiWeeklyRemaining: 0.9,
        geminiResetTime: fixedEndIso,
        quotaResetAtMs: fixedEnd,
        quotaTrigger: 'TRIGGER_LIMIT_A',
        tuiQuotaTrigger: 'TRIGGER_LIMIT_A',
        quotaDelayMs
      },
      b: {
        gemini5hRemaining: 0.9,
        geminiWeeklyRemaining: 0.9,
        geminiResetTime: fixedEndIso,
        quotaResetAtMs: fixedEnd,
        quotaTrigger: 'TRIGGER_LIMIT_B',
        quotaDelayMs: 250
      },
      c: {
        gemini5hRemaining: 0.0,
        geminiWeeklyRemaining: 0.0,
        geminiResetTime: fixedEndIso,
        quotaResetAtMs: fixedEnd,
        alwaysQuotaLimit: true
      }
    }
  }
}

function analyzeSwitchLp(lpSlice) {
  const swStart = lpSlice.find((e) => e.event === 'switchStart') || null
  const shStarts = lpSlice.filter((e) => e.event === 'shellStart')
  const shReplaces = lpSlice.filter((e) => e.event === 'shellReplace')
  const afterEnv = lpSlice.find((e) => e.event === 'afterLaunchEnv') || null
  const preCommit = lpSlice.find((e) => e.event === 'preCommit') || null
  const stops = lpSlice.filter((e) => e.event === 'switchStop')
  const endMarker = preCommit || afterEnv
  const replaceInsideSwitch = Boolean(
    swStart &&
      endMarker &&
      shReplaces.some((r) => r.t >= swStart.t && r.t <= endMarker.t)
  )
  const revAtStart = swStart?.rev ?? null
  const revAtEnd = afterEnv?.rev ?? (shReplaces.length ? shReplaces[shReplaces.length - 1].revAfter : revAtStart)
  const revDelta = revAtStart !== null && revAtEnd !== null ? revAtEnd - revAtStart : null
  return {
    switchStart: swStart,
    shellStarts: shStarts.length,
    shellReplaces: shReplaces.length,
    replaceInsideSwitch,
    revAtStart,
    revAtEnd,
    revDelta,
    afterLaunchEnv: afterEnv,
    preCommit: Boolean(preCommit),
    stops: stops.length
  }
}

async function runChatTrial(inst, { label, shellMode = 'normal', triggerMode = 'menu', expectContinue = true, expectShell = true }) {
  await inst.resetToAccountA()
  inst.writeShellCtrl({ mode: shellMode, delayMs: 0 })

  // Launch fresh Antigravity chat on account A
  const agyIdx0 = readJsonl(inst.agyLog).length
  const launched = await inst.rpc('agent.launch', {
    agent: 'antigravity',
    target: { kind: 'existing', worktree: inst.worktreeId },
    surface: 'chat',
    presentation: 'focused',
    prompt: { text: `Hello CTX-SHELL-CHECK ${label}`, delivery: 'submit' },
    sessionOptions: { model: 'gemini-3.1-pro' }
  })
  const agentId = launched?.outcome?.sessionId || launched?.outcome?.handle || launched?.id || launched?.sessionId
  if (!agentId) throw new Error(`agent.launch returned no id: ${JSON.stringify(launched)}`)

  const firstPrompt = await waitForLogEvent(
    inst.agyLog,
    (e) => e.account === 'a' && e.event === 'session/prompt',
    45000,
    agyIdx0
  )
  if (!firstPrompt.hit) throw new Error(`initial chat prompt on A missing (${label})`)
  const nativeSessionId = firstPrompt.hit.sessionId
  await sleep(700)

  // Wait >10s since last shell capture so TTL is expired
  await inst.waitShellStale()

  const shellDelayMs = expectShell ? 700 : 0
  inst.writeShellCtrl({ mode: shellMode, delayMs: shellDelayMs })
  const shellLogBefore = readJsonl(inst.shellLog).filter((e) => e.probe === 'env').length
  const lpIdx = inst.lp.events.length
  const agyIdx = readJsonl(inst.agyLog).length

  inst.lp.armSwitchHold({
    expectShell,
    doneFile: inst.shellDone,
    timeoutMs: 4500,
    settleMs: isWin ? 350 : 150,
    noShellWaitMs: 500
  })

  // Send limit-triggering prompt in the SAME chat via agentSession.send RPC
  const sendRes = await sendChatPrompt(inst, agentId, 'TRIGGER_LIMIT_A').catch((e) => ({
    error: String(e?.message || e)
  }))
  if (sendRes?.error) {
    throw new Error(`agentSession.send failed (${label}): ${sendRes.error}`)
  }
  await sleep(60)

  let triggerDetail
  if (triggerMode === 'menu') {
    triggerDetail = await inst.openAccountMenuTrigger()
  } else if (triggerMode === 'refreshAgents') {
    // Explicit recapture path (used on Windows where menu open keeps good reading)
    const before = inst.lp.events.filter((e) => e.event === 'shellStart').length
    const refP = inst.rpc('preflight.refreshAgents', { userInitiated: true }).catch(() => {})
    await sleep(300)
    triggerDetail = {
      explicitRefresh: true,
      started: inst.lp.events.filter((e) => e.event === 'shellStart').length - before
    }
    void refP
  } else {
    triggerDetail = { none: true }
  }

  // Wait for either continuation on B or settlement after refusal
  const contWait = await waitForLogEvent(
    inst.agyLog,
    (e) => e.account === 'b' && e.event === 'session/prompt',
    expectContinue ? 35000 : 10000,
    agyIdx
  )
  await sleep(800)
  inst.lp.disarmSwitchHold()
  inst.writeShellCtrl({ mode: shellMode, delayMs: 0 })

  const agyEvents = readJsonl(inst.agyLog).slice(agyIdx)
  const bPrompts = agyEvents.filter((e) => e.account === 'b' && e.event === 'session/prompt')
  const aRefusals = agyEvents.filter((e) => e.account === 'a' && e.event === 'session/quota_refusal')
  const shellLogAfter = readJsonl(inst.shellLog).filter((e) => e.probe === 'env').length
  const lpAnalysis = analyzeSwitchLp(inst.lp.sliceFrom(lpIdx))
  const selectedAfter = await inst.getSelectedSub()

  const sameConversation = bPrompts.length === 1 && bPrompts[0].sessionId === nativeSessionId
  const continuedOnce = bPrompts.length === 1 && sameConversation && selectedAfter === 'b'
  const stoppedOnA = bPrompts.length === 0 && selectedAfter === 'a'

  const result = {
    label,
    shellMode,
    triggerMode,
    expectContinue,
    expectShell,
    nativeSessionId,
    aRefusals: aRefusals.length,
    bPrompts: bPrompts.length,
    bSessionId: bPrompts[0]?.sessionId || null,
    sameConversation,
    selectedAfter,
    shellEnvRunsDuringTrial: shellLogAfter - shellLogBefore,
    triggerDetail,
    lp: lpAnalysis,
    passed: expectContinue
      ? continuedOnce && (!expectShell || (lpAnalysis.replaceInsideSwitch && lpAnalysis.revDelta === 0))
      : stoppedOnA && (!expectShell || (lpAnalysis.replaceInsideSwitch && (lpAnalysis.revDelta ?? 0) >= 1))
  }
  record('chat_trial', result)
  return result
}

async function runTerminalTrial(inst, { label, triggerMode = 'menu', expectShell = true }) {
  await inst.resetToAccountA()
  inst.writeShellCtrl({ mode: 'normal', delayMs: 0 })

  const agyIdx0 = readJsonl(inst.agyLog).length
  const launched = await inst.rpc('agent.launch', {
    agent: 'antigravity',
    target: { kind: 'existing', worktree: inst.worktreeId },
    surface: 'terminal'
  })
  const handle = launched?.outcome?.handle || launched?.handle || launched?.terminalHandle || launched?.id
  if (!handle) throw new Error(`terminal agent.launch returned no handle: ${JSON.stringify(launched)}`)

  const started = await waitForLogEvent(
    inst.agyLog,
    (e) => e.account === 'a' && e.event === 'tui/start',
    30000,
    agyIdx0
  )
  if (!started.hit) throw new Error(`terminal agy tui/start missing (${label})`)
  const convId = started.hit.convId
  const liveHost = detectLiveTerminalHost()
  await sleep(1200)

  if (triggerMode !== 'none') {
    await inst.waitShellStale()
  }

  const shellDelayMs = expectShell && triggerMode !== 'none' ? 700 : 0
  inst.writeShellCtrl({ mode: 'normal', delayMs: shellDelayMs })
  const shellLogBefore = readJsonl(inst.shellLog).filter((e) => e.probe === 'env').length
  const lpIdx = inst.lp.events.length
  const agyIdx = readJsonl(inst.agyLog).length

  if (triggerMode !== 'none') {
    inst.lp.armSwitchHold({
      expectShell,
      doneFile: inst.shellDone,
      timeoutMs: 4500,
      settleMs: isWin ? 350 : 150,
      noShellWaitMs: 500
    })
  }

  await inst.rpc('terminal.send', { handle, text: 'TRIGGER_LIMIT_A', enter: true })
  await sleep(80)

  let triggerDetail = { none: true }
  if (triggerMode === 'menu') {
    triggerDetail = await inst.openAccountMenuTrigger()
  } else if (triggerMode === 'refreshAgents') {
    const before = inst.lp.events.filter((e) => e.event === 'shellStart').length
    void inst.rpc('preflight.refreshAgents', { userInitiated: true }).catch(() => {})
    await sleep(300)
    triggerDetail = {
      explicitRefresh: true,
      started: inst.lp.events.filter((e) => e.event === 'shellStart').length - before
    }
  }

  await waitForLogEvent(
    inst.agyLog,
    (e) => e.account === 'b' && (e.event === 'tui/start' || e.event === 'tui/prompt'),
    18000,
    agyIdx
  )
  await sleep(1200)
  inst.lp.disarmSwitchHold()
  inst.writeShellCtrl({ mode: 'normal', delayMs: 0 })

  const agyEvents = readJsonl(inst.agyLog).slice(agyIdx)
  const aRefusals = agyEvents.filter((e) => e.account === 'a' && e.event === 'tui/quota_refusal')
  const bStarts = agyEvents.filter((e) => e.account === 'b' && e.event === 'tui/start')
  const bPrompts = agyEvents.filter((e) => e.account === 'b' && e.event === 'tui/prompt')
  const shellLogAfter = readJsonl(inst.shellLog).filter((e) => e.probe === 'env').length
  const lpAnalysis = analyzeSwitchLp(inst.lp.sliceFrom(lpIdx))
  const selectedAfter = await inst.getSelectedSub()

  await inst.rpc('terminal.close', { handle }).catch(() => {})
  await sleep(400)

  const result = {
    label,
    triggerMode,
    expectShell,
    convId,
    liveHostSeen: Boolean(liveHost),
    liveHostSample: liveHost ? liveHost.slice(0, 140) : null,
    aRefusals: aRefusals.length,
    bStarts: bStarts.length,
    bResumedSameConv: bStarts.some((s) => s.resumed && s.convId === convId),
    bPrompts: bPrompts.length,
    selectedAfter,
    shellEnvRunsDuringTrial: shellLogAfter - shellLogBefore,
    triggerDetail,
    lp: lpAnalysis
  }
  record('terminal_trial', result)
  return result
}

async function runCase5() {
  const inst = new HarnessInstance('case5', { noAgyInitially: true })
  const savedWinPath = isWin ? queryWindowsHkcuPath() : null
  try {
    await inst.start()
    const beforeDetect = await inst.rpc('preflight.detectAgents', {}).catch((e) => ({ error: String(e) }))
    const agyDetectedBefore = Array.isArray(beforeDetect?.agents)
      ? beforeDetect.agents.includes('antigravity')
      : Array.isArray(beforeDetect)
        ? beforeDetect.includes('antigravity')
        : false

    // Confirm launching antigravity chat before install fails (or spawns no agy) because agy is not in PATH.
    let launchBeforeError = null
    let launchBeforeOutcome = null
    try {
      const res = await inst.rpc('agent.launch', {
        agent: 'antigravity',
        target: { kind: 'existing', worktree: inst.worktreeId },
        surface: 'chat',
        prompt: { text: 'Hello before install', delivery: 'submit' }
      })
      launchBeforeOutcome = res?.outcome?.kind || 'ok'
    } catch (e) {
      launchBeforeError = String(e?.message || e).slice(0, 140)
    }
    await sleep(600)
    const agyStartsBefore = readJsonl(inst.agyLog).length

    // Install stand-in agy into a BRAND-NEW folder and add that folder to the shell's PATH (NO restart!)
    const installedExe = installStandinAgyInto(inst.newProgBin)
    inst.writeScenario(makeBaseScenario(150))
    inst.writeToken('a', 1)
    inst.writeShellCtrl({ mode: 'new-prog', delayMs: 0 })
    if (isWin) {
      const nextVal = savedWinPath?.value ? `${inst.newProgBin};${savedWinPath.value}` : inst.newProgBin
      setWindowsHkcuPath({ existed: true, type: savedWinPath?.type || 'REG_EXPAND_SZ', value: nextVal })
    }

    await inst.waitShellStale()
    const refreshRes = await inst.rpc('preflight.refreshAgents', { userInitiated: true }).catch((e) => ({ error: String(e) }))
    await sleep(600)

    const agyIdx = readJsonl(inst.agyLog).length
    const launched = await inst.rpc('agent.launch', {
      agent: 'antigravity',
      target: { kind: 'existing', worktree: inst.worktreeId },
      surface: 'chat',
      prompt: { text: 'Hello CASE5 after refresh', delivery: 'submit' },
      sessionOptions: { model: 'gemini-3.1-pro' }
    })
    const promptHit = await waitForLogEvent(
      inst.agyLog,
      (e) => e.event === 'session/prompt',
      45000,
      agyIdx
    )
    const startHit = readJsonl(inst.agyLog)
      .slice(agyIdx)
      .find((e) => e.event === 'start' && e.mode === 'acp')
    const foundFromNewDir = Boolean(startHit?.exeName?.includes('new-prog-bin'))

    const result = {
      agyDetectedBefore,
      launchBeforeFailed: Boolean(launchBeforeError) || agyStartsBefore === 0,
      launchBeforeError,
      launchBeforeOutcome,
      agyStartsBefore,
      installedExeBase: installedExe.split(/[\\/]/).slice(-2).join('/'),
      refreshFoundAgy: Array.isArray(refreshRes?.agents) ? refreshRes.agents.includes('antigravity') : null,
      launchedAfterId: launched?.outcome?.sessionId || launched?.outcome?.handle || launched?.id || null,
      promptHit: Boolean(promptHit.hit),
      startExeName: startHit?.exeName || null,
      foundFromNewDir,
      passed: !agyDetectedBefore && (Boolean(launchBeforeError) || agyStartsBefore === 0) && Boolean(promptHit.hit) && foundFromNewDir
    }
    record('case5', result)
    return result
  } finally {
    if (isWin && savedWinPath) setWindowsHkcuPath(savedWinPath)
    await inst.stop()
  }
}

async function main() {
  const hostBin = isMac
    ? join(WORKTREE, 'native/orca-terminal-host/.build/darwin-arm64/orca-terminal-host')
    : isWin
      ? join(WORKTREE, 'native/orca-terminal-host/.build/win32-x64/orca-terminal-host.exe')
      : join(WORKTREE, 'native/orca-terminal-host/.build/linux-x64/orca-terminal-host')

  record('begin', {
    tag: TAG,
    platform: PLATFORM,
    checkoutHead: readCheckoutHead(),
    cases: CASES_LIST,
    terminalHostSha256: sha256File(hostBin)
  })

  const results = {}

  if (CASES_LIST.some((c) => ['1', '2', '3', '4'].includes(c))) {
    const inst = new HarnessInstance('main')
    try {
      await inst.start()
      await inst.seedAccounts(makeBaseScenario(350))

      // Case 1: Chat limit with shell re-read during switch
      if (CASES_LIST.includes('1')) {
        try {
          if (TAG === 'head') {
            const trials = []
            for (let i = 1; i <= 5; i++) {
              trials.push(
                await runChatTrial(inst, {
                  label: `case1-chat-${i}`,
                  shellMode: 'normal',
                  triggerMode: 'menu',
                  expectContinue: true,
                  expectShell: !isWin
                })
              )
            }
            let winRecapture = null
            if (isWin) {
              winRecapture = await runChatTrial(inst, {
                label: 'case1-win-explicit-recapture',
                shellMode: 'normal',
                triggerMode: 'refreshAgents',
                expectContinue: true,
                expectShell: true
              })
            }
            results.case1 = { trials, winRecapture }
          } else {
            const trials = []
            const count = isMac ? 2 : 1
            for (let i = 1; i <= count; i++) {
              trials.push(
                await runChatTrial(inst, {
                  label: `base-case1-chat-${i}`,
                  shellMode: 'normal',
                  triggerMode: 'menu',
                  expectContinue: !isMac,
                  expectShell: !isWin
                })
              )
            }
            let winRecaptureBase = null
            if (isWin) {
              winRecaptureBase = await runChatTrial(inst, {
                label: 'base-case1-win-explicit-recapture',
                shellMode: 'normal',
                triggerMode: 'refreshAgents',
                expectContinue: false,
                expectShell: true
              })
            }
            results.case1 = { trials, winRecaptureBase }
          }
        } catch (err) {
          results.case1 = { error: String(err?.message || err) }
          record('case_error', { case: '1', error: results.case1.error })
        }
      }

      // Case 2: Terminal limit with shell re-read during switch
      if (CASES_LIST.includes('2')) {
        try {
          if (TAG === 'head') {
            const trials = []
            for (let i = 1; i <= 3; i++) {
              trials.push(
                await runTerminalTrial(inst, {
                  label: `case2-term-${i}`,
                  triggerMode: 'menu',
                  expectShell: !isWin
                })
              )
            }
            results.case2 = { trials }
          } else {
            const controlNoRefresh = await runTerminalTrial(inst, {
              label: 'base-case2-term-control',
              triggerMode: 'none',
              expectShell: false
            })
            const withMenu = await runTerminalTrial(inst, {
              label: 'base-case2-term-menu',
              triggerMode: 'menu',
              expectShell: !isWin
            })
            results.case2 = { controlNoRefresh, withMenu }
          }
        } catch (err) {
          results.case2 = { error: String(err?.message || err) }
          record('case_error', { case: '2', error: results.case2.error })
        }
      }

      // Case 3: Mac only - stand-in shell gives a new folder in PATH and FNM_MULTISHELL_PATH at each start, 3 times
      if (CASES_LIST.includes('3') && isMac && TAG === 'head') {
        try {
          inst.writeShellCtrl({ mode: 'fnm', delayMs: 0 })
          await inst.waitShellStale()
          await inst.openAccountMenuTrigger()
          await sleep(600)
          const trials = []
          for (let i = 1; i <= 3; i++) {
            trials.push(
              await runChatTrial(inst, {
                label: `case3-fnm-${i}`,
                shellMode: 'fnm',
                triggerMode: 'menu',
                expectContinue: true,
                expectShell: true
              })
            )
          }
          inst.writeShellCtrl({ mode: 'normal', delayMs: 0 })
          results.case3 = { trials }
        } catch (err) {
          results.case3 = { error: String(err?.message || err) }
          record('case_error', { case: '3', error: results.case3.error })
        }
      }

      // Case 4: Real new entry in PATH during the switch -> stops, and next one works
      if (CASES_LIST.includes('4') && TAG === 'head') {
        try {
          inst.writeShellCtrl({ mode: 'normal', delayMs: 0 })
          await inst.waitShellStale()
          if (isWin) {
            await inst.rpc('preflight.refreshAgents', { userInitiated: true }).catch(() => {})
          } else {
            await inst.openAccountMenuTrigger()
          }
          await sleep(700)

          const stopTrial = await runChatTrial(inst, {
            label: 'case4-path-change-stops',
            shellMode: 'extra-path',
            triggerMode: isWin ? 'refreshAgents' : 'menu',
            expectContinue: false,
            expectShell: true
          })
          const nextTrial = await runChatTrial(inst, {
            label: 'case4-next-works',
            shellMode: 'extra-path',
            triggerMode: isWin ? 'refreshAgents' : 'menu',
            expectContinue: true,
            expectShell: true
          })
          results.case4 = { stopTrial, nextTrial }
        } catch (err) {
          results.case4 = { error: String(err?.message || err) }
          record('case_error', { case: '4', error: results.case4.error })
        }
      }
    } finally {
      await inst.stop()
    }
  }

  // Case 5: New program installed into a new PATH folder found by a new chat after refresh, without restart
  if (CASES_LIST.includes('5') && TAG === 'head') {
    try {
      results.case5 = await runCase5()
    } catch (err) {
      results.case5 = { error: String(err?.message || err) }
      record('case_error', { case: '5', error: results.case5.error })
    }
  }

  record('done', results)
  writeFileSync(join(OUT_DIR, `${TAG}-summary.json`), JSON.stringify(results, null, 2) + '\n', 'utf8')
}

main().catch((err) => {
  record('fatal', { message: String(err?.message || err), stack: String(err?.stack || '').split('\n').slice(0, 6) })
  process.exitCode = 1
})
