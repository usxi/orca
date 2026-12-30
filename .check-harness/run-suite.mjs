import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { createRequire } from 'node:module'
import { DatabaseSync } from 'node:sqlite'

const IS_MAC = process.platform === 'darwin'
const IS_WIN = process.platform === 'win32'

const WORKTREE = resolve(process.env.CHECK_WORKTREE || process.cwd())
const WORK_DIR = resolve(process.env.CHECK_WORK_DIR || (IS_WIN ? 'C:\\work\\orca-check' : '/var/tmp/orca-check'))
const BIN_DIR = resolve(process.env.CHECK_BIN_DIR || join(WORK_DIR, 'bin'))
const OUT_DIR = resolve(process.env.CHECK_OUT_DIR || join(WORK_DIR, 'results'))
const TERM_HOST_BIN = resolve(process.env.CHECK_TERM_HOST_BIN || '')
const TERM_HOST_SHA = (process.env.CHECK_TERM_HOST_SHA || '').trim().toLowerCase()
const MAC_KEYCHAIN = process.env.CHECK_MAC_KEYCHAIN || ''
const MAC_KEYCHAIN_PW = process.env.CHECK_MAC_KEYCHAIN_PW || ''
const HEAD_MAIN_DIR = resolve(process.env.CHECK_HEAD_MAIN_DIR || join(WORK_DIR, 'out-head-main'))
const BASE_MAIN_DIR = resolve(process.env.CHECK_BASE_MAIN_DIR || join(WORK_DIR, 'out-base-main'))
const WIN_HOME = join(WORK_DIR, 'win-home')
const DEMO_APP = join(WORK_DIR, 'demo-app')
const TEMPLATE_PROFILE = join(WORK_DIR, 'template-profile')
const TEMPLATE_KEYCHAIN = join(WORK_DIR, 'fixture-template.keychain-db')
const CRED_WIN_EXE = join(BIN_DIR, 'cred-win.exe')
const AGY_BIN = join(BIN_DIR, IS_WIN ? 'agy.exe' : 'agy')
const HARNESS_CFG_PATH = join(BIN_DIR, 'config.json')
const SKIP_WAIT = process.env.CHECK_SKIP_WAIT === '1'

const require = createRequire(join(WORKTREE, 'package.json'))
const { chromium } = require('playwright-core')

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const log = (...args) => {
  process.stderr.write(
    `[${new Date().toISOString().slice(11, 23)}] ${args
      .map((a) => (typeof a === 'string' ? a : JSON.stringify(a)))
      .join(' ')}\n`
  )
}

mkdirSync(WORK_DIR, { recursive: true })
mkdirSync(OUT_DIR, { recursive: true })

function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function sha256Text(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex')
}

function readJsonl(path) {
  if (!existsSync(path)) return []
  return readFileSync(path, 'utf8')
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

function makeFakeCred(sub, { expired = false, gen = 1 } = {}) {
  const email = `${sub}@example.invalid`
  const claims = {
    iss: 'https://accounts.google.com',
    sub,
    email,
    email_verified: true,
    iat: gen
  }
  return JSON.stringify({
    auth_method: 'consumer',
    id_token_email: email,
    id_token: `e30.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.synthetic`,
    token: {
      access_token: `synthetic-${sub}-${gen}`,
      refresh_token: `refresh-${sub}-${gen}`,
      token_type: 'Bearer',
      expiry: expired ? '2020-01-01T00:00:00Z' : '2035-01-01T00:00:00Z'
    }
  })
}

function parseCredSummary(rawText) {
  if (!rawText) return { present: false, sha256: null, account: null, email: null, expiry: null, expired: null, accessTag: null }
  const digest = sha256Text(rawText)
  try {
    const obj = JSON.parse(rawText)
    let sub = null
    let email = typeof obj.id_token_email === 'string' ? obj.id_token_email : null
    const idToken = obj.id_token || obj.token?.id_token
    if (typeof idToken === 'string') {
      const parts = idToken.split('.')
      if (parts.length === 3) {
        const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
        if (typeof claims.sub === 'string') sub = claims.sub
        if (!email && typeof claims.email === 'string') email = claims.email
      }
    }
    const expiry = typeof obj.token?.expiry === 'string' ? obj.token.expiry : null
    const accessToken = typeof obj.token?.access_token === 'string' ? obj.token.access_token : ''
    return {
      present: true,
      sha256: digest,
      account: sub || (email ? email.split('@')[0] : null),
      email,
      authMethod: obj.auth_method || 'consumer',
      expiry,
      expired: expiry ? Date.parse(expiry) < Date.now() : false,
      accessTag: accessToken.replace(/^synthetic-/, '')
    }
  } catch {
    return { present: true, sha256: digest, account: 'unparseable', email: null, expiry: null, expired: null, accessTag: null }
  }
}

function deleteSystemCred(slot = 'antigravity') {
  if (IS_MAC) {
    spawnSync('/usr/bin/security', ['delete-generic-password', '-s', 'gemini', '-a', slot, MAC_KEYCHAIN], {
      stdio: 'ignore'
    })
  } else if (IS_WIN) {
    spawnSync(CRED_WIN_EXE, ['delete', `gemini:${slot}`], { stdio: 'ignore' })
  }
}

function writeSystemCred(jsonText, slot = 'antigravity') {
  if (IS_MAC) {
    deleteSystemCred(slot)
    const encoded = `go-keyring-base64:${Buffer.from(jsonText, 'utf8').toString('base64')}`
    const cmd = `add-generic-password -A -s gemini -a ${slot} -w ${encoded} "${MAC_KEYCHAIN}"\n`
    const r = spawnSync('/usr/bin/security', ['-i'], { input: cmd, encoding: 'utf8', timeout: 10000 })
    if (r.status !== 0) {
      throw new Error(`security add-generic-password failed: ${r.stderr}`)
    }
  } else if (IS_WIN) {
    const r = spawnSync(CRED_WIN_EXE, ['write', `gemini:${slot}`, slot], {
      input: jsonText,
      encoding: 'utf8',
      timeout: 10000
    })
    if (r.status !== 0) {
      throw new Error(`cred-win write failed: ${r.stderr}`)
    }
  }
}

function readSystemCredSummary(slot = 'antigravity') {
  if (IS_MAC) {
    const r = spawnSync(
      '/usr/bin/security',
      ['find-generic-password', '-s', 'gemini', '-a', slot, '-w'],
      { encoding: 'utf8', timeout: 8000 }
    )
    if (r.status !== 0) return parseCredSummary(null)
    const raw = (r.stdout || '').trim()
    const decoded = raw.startsWith('go-keyring-base64:')
      ? Buffer.from(raw.slice('go-keyring-base64:'.length), 'base64').toString('utf8')
      : raw
    return parseCredSummary(decoded)
  }
  if (IS_WIN) {
    const r = spawnSync(CRED_WIN_EXE, ['read', `gemini:${slot}`], { encoding: 'utf8', timeout: 8000 })
    if (r.status !== 0) return parseCredSummary(null)
    return parseCredSummary(r.stdout || null)
  }
  return parseCredSummary(null)
}

function restoreMacKeychainFromTemplate() {
  if (!IS_MAC) return
  cpSync(TEMPLATE_KEYCHAIN, MAC_KEYCHAIN)
  execFileSync('/usr/bin/security', ['unlock-keychain', '-p', MAC_KEYCHAIN_PW, MAC_KEYCHAIN])
  execFileSync('/usr/bin/security', ['set-keychain-settings', MAC_KEYCHAIN])
  execFileSync('/usr/bin/security', ['list-keychains', '-d', 'user', '-s', MAC_KEYCHAIN])
  execFileSync('/usr/bin/security', ['default-keychain', '-d', 'user', '-s', MAC_KEYCHAIN])
}

function ensureDemoApp() {
  if (!existsSync(join(DEMO_APP, '.git'))) {
    mkdirSync(DEMO_APP, { recursive: true })
    execFileSync('git', ['init', '-b', 'main'], { cwd: DEMO_APP, stdio: 'ignore' })
    execFileSync('git', ['config', 'user.name', 'Demo User'], { cwd: DEMO_APP, stdio: 'ignore' })
    execFileSync('git', ['config', 'user.email', 'demo@example.invalid'], { cwd: DEMO_APP, stdio: 'ignore' })
    writeFileSync(join(DEMO_APP, 'README.md'), '# demo-app\n', 'utf8')
    execFileSync('git', ['add', '.'], { cwd: DEMO_APP, stdio: 'ignore' })
    execFileSync('git', ['commit', '-m', 'init'], { cwd: DEMO_APP, stdio: 'ignore' })
  }
  return realpathSync(DEMO_APP).replaceAll('\\', '/')
}

function buildCleanPath() {
  const nodeDir = dirname(process.execPath)
  if (IS_WIN) {
    return [
      BIN_DIR,
      nodeDir,
      'C:\\Windows\\System32',
      'C:\\Windows',
      'C:\\Windows\\System32\\WindowsPowerShell\\v1.0',
      'C:\\Program Files\\Git\\cmd',
      'C:\\Program Files\\Git\\mingw64\\bin'
    ].join(';')
  }
  return [BIN_DIR, nodeDir, '/usr/bin', '/bin', '/usr/sbin', '/sbin'].join(':')
}

function checkPathIsolation() {
  const cleanPath = buildCleanPath()
  const env = { ...process.env, PATH: cleanPath }
  const found = {}
  for (const cmd of ['agy', 'claude', 'codex', 'gemini']) {
    const r = IS_WIN
      ? spawnSync('where.exe', [cmd], { env, encoding: 'utf8' })
      : spawnSync('/usr/bin/which', ['-a', cmd], { env, encoding: 'utf8' })
    found[cmd] =
      r.status === 0
        ? (r.stdout || '')
            .trim()
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean)
        : []
  }
  return found
}

function swapMainBundle(targetDir) {
  const dest = join(WORKTREE, 'out', 'main')
  rmSync(dest, { recursive: true, force: true })
  cpSync(targetDir, dest, { recursive: true })
}

let nextPort = 9520
function allocPorts() {
  const cdp = nextPort++
  const ws = nextPort++
  return { cdp, ws }
}

function electronExecutable() {
  if (IS_MAC) {
    return join(WORKTREE, 'node_modules/electron/dist/Electron.app/Contents/MacOS/Electron')
  }
  if (IS_WIN) {
    return join(WORKTREE, 'node_modules/electron/dist/electron.exe')
  }
  return join(WORKTREE, 'node_modules/electron/dist/electron')
}

function launchElectron({ profileDir, cdpPort, wsPort, appLogPath, freshData = false }) {
  const demoPath = ensureDemoApp()
  if (freshData) {
    const now = Date.now()
    const repoId = 'repo-demo-app'
    const worktreeId = `${repoId}::${demoPath}`
    mkdirSync(profileDir, { recursive: true })
    writeFileSync(
      join(profileDir, 'orca-data.json'),
      JSON.stringify(
        {
          schemaVersion: 2,
          repos: [
            {
              id: repoId,
              path: demoPath,
              displayName: 'demo-app',
              badgeColor: '#14b8a6',
              addedAt: now - 10000,
              kind: 'git',
              agentWorkspaceTrust: 'pre-trust'
            }
          ],
          settings: {
            workspaceDir: WORK_DIR,
            machineName: 'Local Machine',
            automaticUpdateMode: 'off',
            automaticUpdates: false,
            automaticAccountSwitching: true,
            nativeChatAutoContinueAfterUsageLimit: true,
            agentStatusHooksEnabled: true
          },
          ui: { activeWorktreeId: worktreeId, activeRepoId: repoId },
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
  }

  const env = {}
  for (const [k, v] of Object.entries(process.env)) {
    if (
      /^(ORCA_|AGY_|ANTHROPIC_|OPENAI_|GOOGLE_|GEMINI_|CODEX_|CLAUDE_|PATH$|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)/i.test(
        k
      )
    ) {
      continue
    }
    env[k] = v
  }
  env.PATH = buildCleanPath()
  env.ORCA_BACKGROUND_LAUNCH = '1'
  env.ORCA_E2E_USER_DATA_DIR = profileDir
  env.ORCA_E2E_RUNTIME_WS_PORT = String(wsPort)
  env.ORCA_TERMINAL_HOST_BIN = TERM_HOST_BIN
  env.ORCA_DISABLE_MACOS_LOGIN_SHELL = '1'
  env.GIT_CONFIG_NOSYSTEM = '1'

  if (IS_WIN) {
    mkdirSync(join(WIN_HOME, '.gemini', 'antigravity-cli'), { recursive: true })
    mkdirSync(join(WIN_HOME, 'Roaming'), { recursive: true })
    mkdirSync(join(WIN_HOME, 'Local'), { recursive: true })
    mkdirSync(join(WIN_HOME, 'tmp'), { recursive: true })
    env.HOME = WIN_HOME
    env.USERPROFILE = WIN_HOME
    env.HOMEDRIVE = WIN_HOME.slice(0, 2)
    env.HOMEPATH = WIN_HOME.slice(2)
    env.APPDATA = join(WIN_HOME, 'Roaming')
    env.LOCALAPPDATA = join(WIN_HOME, 'Local')
    env.TEMP = join(WIN_HOME, 'tmp')
    env.TMP = join(WIN_HOME, 'tmp')
    env.ORCA_E2E_HOME_DIR = WIN_HOME
  } else {
    // macOS keeps runner's own HOME so Keychain lookup works pathlessly.
    env.ORCA_E2E_HOME_DIR = env.HOME
    mkdirSync(join(env.HOME, '.gemini', 'antigravity-cli'), { recursive: true })
  }

  const args = [
    WORKTREE,
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${cdpPort}`,
    '--remote-debugging-address=127.0.0.1',
    '--window-size=1440,900',
    '--disable-background-networking',
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'
  ]
  if (IS_MAC) {
    args.push('--use-mock-keychain')
  } else if (IS_WIN) {
    args.push('--disable-gpu')
  }

  const proc = spawn(electronExecutable(), args, {
    cwd: WORKTREE,
    env,
    stdio: ['ignore', 'pipe', 'pipe']
  })
  const logChunks = []
  proc.stdout.on('data', (d) => logChunks.push(d.toString('utf8')))
  proc.stderr.on('data', (d) => logChunks.push(d.toString('utf8')))
  proc.on('close', () => {
    try {
      writeFileSync(appLogPath, logChunks.join(''))
    } catch {}
  })
  return { proc, cdpUrl: `http://127.0.0.1:${cdpPort}`, getLog: () => logChunks.join('') }
}

async function waitForCdp(cdpUrl, timeoutMs = 90000) {
  const start = Date.now()
  while (Date.now() - start < timeoutMs) {
    try {
      const browser = await chromium.connectOverCDP(cdpUrl, { timeout: 3000 })
      const pages = browser.contexts().flatMap((c) => c.pages())
      const page = pages.find((p) => p.url().includes('/out/renderer/index.html')) || pages[0]
      if (page) {
        const ready = await page.evaluate(() => Boolean(window.api?.runtime?.call)).catch(() => false)
        if (ready) return { browser, page }
      }
      await browser.close().catch(() => {})
    } catch {}
    await sleep(500)
  }
  throw new Error(`Timed out waiting for Electron CDP at ${cdpUrl}`)
}

async function stopElectron(handle, browser, page, profileDir = null) {
  try {
    if (page) {
      await page.evaluate(() => window.close()).catch(() => {})
    }
  } catch {}
  try {
    if (browser) await browser.close().catch(() => {})
  } catch {}

  const pid = handle.proc.pid
  const exited = await new Promise((resolveExit) => {
    if (handle.proc.exitCode !== null || handle.proc.killed) return resolveExit(true)
    const timer = setTimeout(() => resolveExit(false), 8000)
    handle.proc.once('exit', () => {
      clearTimeout(timer)
      resolveExit(true)
    })
    if (!IS_WIN && pid) {
      try {
        process.kill(pid, 'SIGTERM')
      } catch {}
    }
  })

  if (!exited && pid) {
    if (IS_WIN) {
      spawnSync('taskkill.exe', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore' })
    } else {
      try {
        process.kill(pid, 'SIGKILL')
      } catch {}
    }
    await sleep(800)
  }
  if (profileDir) {
    const daemonDir = join(profileDir, 'daemon')
    if (existsSync(daemonDir)) {
      for (const f of readdirSync(daemonDir)) {
        if (!f.endsWith('.pid')) continue
        try {
          const raw = readFileSync(join(daemonDir, f), 'utf8').trim()
          const m = raw.match(/\d+/)
          if (m) {
            const dpid = Number(m[0])
            if (dpid > 1 && dpid !== process.pid) {
              if (IS_WIN) {
                spawnSync('taskkill.exe', ['/PID', String(dpid), '/T', '/F'], { stdio: 'ignore' })
              } else {
                try {
                  process.kill(dpid, 'SIGTERM')
                } catch {}
              }
            }
          }
        } catch {}
      }
    }
  }
  await sleep(600)
}

async function rpc(page, method, params, extra = {}) {
  const res = await page.evaluate(
    async ({ method, params, extra }) => {
      return await window.api.runtime.call({
        method,
        ...(params !== undefined ? { params } : {}),
        ...extra
      })
    },
    { method, params, extra }
  )
  if (res && typeof res === 'object' && 'ok' in res) {
    if (!res.ok) throw new Error(`RPC ${method} failed: ${JSON.stringify(res)}`)
    return res.result
  }
  return res
}

async function dismissOverlays(page) {
  for (let i = 0; i < 6; i++) {
    const overlay = page.locator('[data-onboarding-overlay="true"]')
    if (await overlay.isVisible().catch(() => false)) {
      const skip = overlay.getByRole('button', { name: /Skip|Close|Dismiss|Later/i }).first()
      if (await skip.isVisible().catch(() => false)) await skip.click({ timeout: 1500 }).catch(() => {})
      else await page.keyboard.press('Escape').catch(() => {})
      await sleep(200)
    }
    const dialog = page.locator('[role="dialog"]').first()
    if (await dialog.isVisible().catch(() => false)) {
      const closeBtn = dialog.locator('button[aria-label*="Close" i], button:has(svg)').last()
      if (await closeBtn.isVisible().catch(() => false)) {
        await closeBtn.click({ force: true, timeout: 1200 }).catch(() => {})
      }
      await page.keyboard.press('Escape').catch(() => {})
      await sleep(200)
    }
    for (const label of ['Skip tour', 'Stay in terminal', 'Keep Minimal', 'Not now', 'Got it', 'Opt out', 'Dismiss notice', 'Dismiss', 'Close']) {
      const btn = page.getByRole('button', { name: label, exact: true }).first()
      if (await btn.isVisible().catch(() => false)) {
        await btn.click({ force: true, timeout: 1000 }).catch(() => {})
        await sleep(120)
      }
    }
    const telRegion = page.locator('[aria-label="Telemetry notice"]')
    if (await telRegion.isVisible().catch(() => false)) {
      const b = telRegion.getByRole('button').last()
      if (await b.isVisible().catch(() => false)) await b.click({ force: true, timeout: 1000 }).catch(() => {})
      await sleep(120)
    }
  }
}

async function waitForEvent(path, predicate, timeoutMs = 30000, fromIdx = 0) {
  const start = Date.now()
  while (Date.now() - start < timeoutMs) {
    const rows = readJsonl(path)
    for (let i = fromIdx; i < rows.length; i++) {
      if (predicate(rows[i])) return { hit: rows[i], index: i, rows }
    }
    await sleep(150)
  }
  return { hit: null, index: -1, rows: readJsonl(path) }
}

function writeHarnessConfig({ scenarioPath, eventsPath, startsPath, stateDir }) {
  writeFileSync(
    HARNESS_CFG_PATH,
    JSON.stringify(
      {
        scenarioPath,
        eventsPath,
        startsPath,
        stateDir,
        credHelper: IS_WIN ? CRED_WIN_EXE : '',
        hostHome: IS_WIN ? WIN_HOME : process.env.HOME
      },
      null,
      2
    )
  )
}

function listPrivateUsageDirs(profileDir) {
  const dir = join(profileDir, 'antigravity-usage')
  if (!existsSync(dir)) return []
  return readdirSync(dir)
}

function summarizeStarts(startsPath) {
  const rows = readJsonl(startsPath)
  const bySignature = {}
  const inactiveUsage = []
  for (const r of rows) {
    const sig = `${r.mode}: ${(r.argv || []).join(' ')}`
    bySignature[sig] = (bySignature[sig] || 0) + 1
    if (r.mode === 'usage' && r.forceFile) {
      inactiveUsage.push({ account: r.account, argv: r.argv, ms: r.ms, pid: r.pid })
    }
  }
  return { total: rows.length, bySignature, inactiveUsage, all: rows }
}

function summarizeRateLimits(accountsSnap, ids) {
  const idToLabel = Object.fromEntries(Object.entries(ids).map(([k, v]) => [v, k]))
  return (accountsSnap?.rateLimits?.antigravityAccounts || []).map((a) => ({
    account: idToLabel[a.accountId] || a.accountId,
    selected: Boolean(a.selected ?? a.active),
    status: a.rateLimits?.status ?? null,
    updatedAt: a.rateLimits?.updatedAt ?? null,
    buckets: (a.rateLimits?.buckets || []).map((b) => ({
      id: b.id,
      usedPercent: b.usedPercent,
      resetsAt: b.resetsAt
    }))
  }))
}

function findFileRecursive(root, filename, depth = 4) {
  if (depth < 0 || !existsSync(root)) return null
  let entries
  try {
    entries = readdirSync(root, { withFileTypes: true })
  } catch {
    return null
  }
  for (const e of entries) {
    const p = join(root, e.name)
    if (e.isFile() && e.name === filename) return p
  }
  for (const e of entries) {
    if (e.isDirectory() && e.name !== 'Cache' && e.name !== 'Code Cache') {
      const found = findFileRecursive(join(root, e.name), filename, depth - 1)
      if (found) return found
    }
  }
  return null
}

function readJournalItemsFromDb(profileDir, sessionId) {
  if (!profileDir || !sessionId) return []
  const dbPath = findFileRecursive(profileDir, 'agent-session-domain.db')
  if (!dbPath) return []
  let db
  try {
    db = new DatabaseSync(dbPath, { readOnly: true })
    const rows = db
      .prepare('SELECT item_id, kind, message_role, payload_json FROM journal_items WHERE session_id = ? ORDER BY ordinal')
      .all(sessionId)
    return rows.map((r) => {
      let payload = null
      try {
        payload = JSON.parse(r.payload_json)
      } catch {}
      return {
        itemId: r.item_id,
        kind: r.kind,
        role: r.message_role,
        text: typeof payload?.text === 'string' ? payload.text : typeof payload?.content === 'string' ? payload.content : null,
        createdAt: typeof payload?.createdAt === 'number' ? payload.createdAt : typeof payload?.timestamp === 'number' ? payload.timestamp : null,
        payloadPreview: r.payload_json ? r.payload_json.slice(0, 300) : ''
      }
    })
  } catch {
    return []
  } finally {
    try {
      db?.close()
    } catch {}
  }
}

async function readOrcaChatRecords(page, sessionId, profileDir = null) {
  const readRes = await rpc(page, 'agent.read', { id: sessionId, limit: 50 }).catch((e) => ({ error: String(e) }))
  const journalItems = readJournalItemsFromDb(profileDir, sessionId)
  const mainText = await page
    .evaluate(() => (document.querySelector('main') || document.body).innerText)
    .catch(() => '')
  return { agentRead: readRes, journalItems, mainText: mainText.slice(0, 3000) }
}

async function waitForNoticeText(page, sessionId, profileDir, needle, timeoutMs = 25000) {
  const start = Date.now()
  while (Date.now() - start < timeoutMs) {
    const rec = await readOrcaChatRecords(page, sessionId, profileDir)
    const entriesText = Array.isArray(rec.agentRead?.entries)
      ? rec.agentRead.entries.map((e) => e.text || '').join('\n')
      : ''
    const journalText = (rec.journalItems || [])
      .map((i) => `${i.text || ''} ${i.payloadPreview || ''}`)
      .join('\n')
    if (entriesText.includes(needle) || journalText.includes(needle) || rec.mainText.includes(needle)) {
      const matchedItem = (rec.journalItems || []).find(
        (i) => (i.text && i.text.includes(needle)) || (i.payloadPreview && i.payloadPreview.includes(needle))
      )
      return {
        found: true,
        foundAtMs: matchedItem?.createdAt ?? Date.now(),
        observedAtMs: Date.now(),
        records: rec
      }
    }
    await sleep(150)
  }
  return { found: false, foundAtMs: null, observedAtMs: null, records: await readOrcaChatRecords(page, sessionId, profileDir) }
}

async function captureScreenshot(page, filename, focusText = null) {
  await dismissOverlays(page)
  if (focusText) {
    const item = page.getByText(focusText, { exact: false }).first()
    if (await item.isVisible().catch(() => false)) {
      await item.click({ force: true, timeout: 2000 }).catch(() => {})
      await sleep(500)
    }
  }
  await dismissOverlays(page)
  const outPath = join(OUT_DIR, filename)
  const session = await page.context().newCDPSession(page)
  await session.send('Emulation.setDeviceMetricsOverride', {
    width: 1440,
    height: 900,
    deviceScaleFactor: 1,
    mobile: false
  })
  await sleep(400)
  const { data } = await session.send('Page.captureScreenshot', { format: 'png', fromSurface: true })
  writeFileSync(outPath, Buffer.from(data, 'base64'))
  return outPath
}

function inspectLiveTerminalHost(profileDir = null) {
  if (IS_MAC) {
    const pidSet = new Set()
    const pg = spawnSync('/usr/bin/pgrep', ['-f', 'orca-terminal-host'], { encoding: 'utf8' })
    for (const s of (pg.stdout || '').trim().split(/\s+/)) {
      if (/^\d+$/.test(s)) pidSet.add(s)
    }
    if (profileDir) {
      const pidFile = join(profileDir, 'daemon', 'pty-host-v2.pid')
      if (existsSync(pidFile)) {
        const m = readFileSync(pidFile, 'utf8').match(/\d+/)
        if (m) pidSet.add(m[0])
      }
    }
    const entries = [...pidSet].map((pid) => {
      const ps = spawnSync('/bin/ps', ['-o', 'pid=,ppid=,comm=,args=', '-p', pid], { encoding: 'utf8' })
      const lsof = spawnSync('/usr/sbin/lsof', ['-p', pid, '-Fn'], { encoding: 'utf8' })
      const txtLine = (lsof.stdout || '')
        .split('\n')
        .find((l) => l.startsWith('n') && l.includes('orca-terminal-host'))
      const execPath = txtLine ? txtLine.slice(1) : null
      return {
        pid: Number(pid),
        ps: (ps.stdout || '').trim(),
        execPath,
        sha256: execPath && existsSync(execPath) ? sha256File(execPath) : null
      }
    })
    return { expectedSha256: TERM_HOST_SHA, expectedBin: TERM_HOST_BIN, live: entries }
  }
  if (IS_WIN) {
    const psCmd =
      "Get-CimInstance Win32_Process -Filter \"Name='orca-terminal-host.exe'\" | ForEach-Object { [PSCustomObject]@{ pid=$_.ProcessId; ppid=$_.ParentProcessId; execPath=$_.ExecutablePath; cmd=$_.CommandLine } } | ConvertTo-Json -Compress"
    const r = spawnSync('powershell.exe', ['-NoProfile', '-Command', psCmd], { encoding: 'utf8', timeout: 15000 })
    let parsed = []
    try {
      const raw = (r.stdout || '').trim()
      if (raw) {
        const j = JSON.parse(raw)
        parsed = (Array.isArray(j) ? j : [j]).map((entry) => ({
          ...entry,
          sha256: entry.execPath && existsSync(entry.execPath) ? sha256File(entry.execPath) : null
        }))
      }
    } catch {}
    return { expectedSha256: TERM_HOST_SHA, expectedBin: TERM_HOST_BIN, live: parsed }
  }
  return { expectedSha256: TERM_HOST_SHA, expectedBin: TERM_HOST_BIN, live: [] }
}

function inspectWindowsProcesses(watchPids = []) {
  if (!IS_WIN) return null
  const psCmd =
    "Get-CimInstance Win32_Process | Where-Object { $_.Name -in @('agy.exe','sleep-helper.exe') -or $_.ProcessId -in @(" +
    (watchPids.length ? watchPids.join(',') : '-1') +
    ") } | ForEach-Object { [PSCustomObject]@{ pid=$_.ProcessId; ppid=$_.ParentProcessId; name=$_.Name; cmd=$_.CommandLine } } | ConvertTo-Json -Compress"
  const r = spawnSync('powershell.exe', ['-NoProfile', '-Command', psCmd], { encoding: 'utf8', timeout: 15000 })
  try {
    const raw = (r.stdout || '').trim()
    if (!raw) return []
    const j = JSON.parse(raw)
    return Array.isArray(j) ? j : [j]
  } catch {
    return { parseError: r.stdout, stderr: r.stderr }
  }
}

async function seedTemplate() {
  log('=== Step 0: Seeding template profile ===')
  swapMainBundle(HEAD_MAIN_DIR)
  rmSync(TEMPLATE_PROFILE, { recursive: true, force: true })
  const stateDir = join(WORK_DIR, 'seed-state')
  mkdirSync(stateDir, { recursive: true })
  const scenarioPath = join(stateDir, 'scenario.json')
  const eventsPath = join(stateDir, 'events.jsonl')
  const startsPath = join(stateDir, 'starts.jsonl')

  const fixedEnd = Date.now() + 5 * 3600_000
  const fixedEndIso = new Date(fixedEnd).toISOString()
  writeFileSync(
    scenarioPath,
    JSON.stringify({
      caseName: 'seed',
      agyVersion: '1.6.5',
      accounts: {
        a: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, geminiResetTime: fixedEndIso, renewExpired: false },
        b: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, geminiResetTime: fixedEndIso, renewExpired: false },
        c: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, geminiResetTime: fixedEndIso, renewExpired: false }
      }
    })
  )
  writeHarnessConfig({ scenarioPath, eventsPath, startsPath, stateDir })
  deleteSystemCred('antigravity')
  deleteSystemCred('antigravity-unified')

  const { cdp, ws } = allocPorts()
  const app = launchElectron({
    profileDir: TEMPLATE_PROFILE,
    cdpPort: cdp,
    wsPort: ws,
    appLogPath: join(OUT_DIR, 'seed-app.log'),
    freshData: true
  })

  const { browser, page } = await waitForCdp(app.cdpUrl)
  const ids = {}
  try {
    await sleep(1500)
    await dismissOverlays(page)
    await rpc(page, 'settings.mutateAgentLaunch', {
      type: 'command',
      agent: 'antigravity',
      value: AGY_BIN
    })
    await rpc(page, 'settings.update', {
      machineName: 'Local Machine',
      agentDefaultSurface: 'chat',
      automaticAccountSwitching: true,
      nativeChatAutoContinueAfterUsageLimit: true,
      agentStatusHooksEnabled: true,
      pausedAccounts: { antigravity: [] }
    })

    for (const [sub, expired] of [
      ['a', false],
      ['b', true],
      ['c', false]
    ]) {
      writeSystemCred(makeFakeCred(sub, { expired, gen: 1 }))
      const state = await rpc(page, 'accounts.antigravityAddCurrent', { runtime: 'host' })
      const found = (state.accounts || []).find((x) => x.email === `${sub}@example.invalid` || x.subject === sub)
      if (!found) throw new Error(`Failed to add account ${sub}: ${JSON.stringify(state)}`)
      ids[sub] = found.id
      await rpc(page, 'accounts.antigravityRename', {
        target: { runtime: 'host' },
        accountId: found.id,
        displayName: `Account ${sub.toUpperCase()}`
      })
    }

    await rpc(page, 'accounts.antigravityReorder', {
      target: { runtime: 'host' },
      accountIds: [ids.a, ids.b, ids.c]
    })

    // Seed old readings for C (0%), B (0%), then A (90%).
    for (const sub of ['c', 'b', 'a']) {
      const fromIdx = readJsonl(eventsPath).length
      await rpc(page, 'accounts.antigravitySelect', {
        target: { runtime: 'host' },
        accountId: ids[sub],
        runningSessions: 'keep'
      })
      await sleep(300)
      await rpc(page, 'accounts.list', { refreshProvider: 'antigravity' })
      const ev = await waitForEvent(eventsPath, (e) => e.event === 'usage' && e.account === sub, 15000, fromIdx)
      if (!ev.hit) throw new Error(`Failed to record seed usage for ${sub}`)
      await sleep(400)
    }

    const listState = await rpc(page, 'accounts.antigravityList', { runtime: 'host' })
    const acctSnap = await rpc(page, 'accounts.list', {})
    log('Seeded accounts:', {
      ids,
      selected: listState.selectedAccountId,
      active: listState.activeAccountId,
      readings: summarizeRateLimits(acctSnap, ids)
    })
    if (listState.selectedAccountId !== ids.a || listState.activeAccountId !== ids.a) {
      throw new Error(`Expected A selected & active after seed, got ${JSON.stringify(listState)}`)
    }
    await sleep(1000)
  } finally {
    await stopElectron(app, browser, page, TEMPLATE_PROFILE)
  }

  const seedDoneMs = Date.now()
  // Patch profile-state.db with cooldowns for B and C (refusal at seedDoneMs, reset at seedDoneMs + 5h).
  const dbPath = join(TEMPLATE_PROFILE, 'profiles', 'local-default', 'profile-state.db')
  const db = new DatabaseSync(dbPath)
  try {
    const row = db.prepare("SELECT payload FROM profile_state_documents WHERE domain='settings'").get()
    const doc = JSON.parse(row?.payload || '{}')
    const cooldownUntil = seedDoneMs + 5 * 3600_000
    const marks = {
      [`v1:m:${ids.b}:a.gemini`]: cooldownUntil,
      [`v1:m:${ids.c}:a.gemini`]: cooldownUntil
    }
    doc.accountCooldowns = { ...(doc.accountCooldowns || {}), antigravity: marks }
    doc.accountFallbackCooldowns = { ...(doc.accountFallbackCooldowns || {}), antigravity: marks }
    const nextPayload = JSON.stringify(doc)
    const nextHash = sha256Text(nextPayload)
    db.prepare("UPDATE profile_state_documents SET payload = ?, content_hash = ? WHERE domain='settings'").run(
      nextPayload,
      nextHash
    )
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);')
  } finally {
    db.close()
  }

  if (IS_MAC) {
    cpSync(MAC_KEYCHAIN, TEMPLATE_KEYCHAIN)
  }

  const demoPath = ensureDemoApp()
  const waitUntil = seedDoneMs + 310_000 // 5m 10s so B and C pass 5-min read floor & 60s coalesce window
  if (!SKIP_WAIT) {
    const remMs = waitUntil - Date.now()
    if (remMs > 0) {
      log(`Waiting ${Math.ceil(remMs / 1000)}s once so seeded B/C readings are >5 min old...`)
      await sleep(remMs)
    }
  }

  return { ids, worktreeId: `repo-demo-app::${demoPath}`, seedDoneMs }
}

async function openCaseEnv(caseId, scenario) {
  const caseDir = join(WORK_DIR, 'cases', caseId)
  rmSync(caseDir, { recursive: true, force: true })
  mkdirSync(caseDir, { recursive: true })
  const profileDir = join(caseDir, 'profile')
  cpSync(TEMPLATE_PROFILE, profileDir, { recursive: true })

  if (IS_MAC) {
    restoreMacKeychainFromTemplate()
  } else if (IS_WIN) {
    deleteSystemCred('antigravity-unified')
    writeSystemCred(makeFakeCred('a', { expired: false, gen: 1 }))
  }

  const scenarioPath = join(caseDir, 'scenario.json')
  const eventsPath = join(caseDir, 'events.jsonl')
  const startsPath = join(caseDir, 'starts.jsonl')
  writeFileSync(scenarioPath, JSON.stringify(scenario, null, 2))
  writeHarnessConfig({ scenarioPath, eventsPath, startsPath, stateDir: caseDir })

  const { cdp, ws } = allocPorts()
  const app = launchElectron({
    profileDir,
    cdpPort: cdp,
    wsPort: ws,
    appLogPath: join(OUT_DIR, `${caseId}-app.log`),
    freshData: false
  })
  try {
    const { browser, page } = await waitForCdp(app.cdpUrl)
    await sleep(1200)
    await dismissOverlays(page)
    return { caseDir, profileDir, eventsPath, startsPath, app, browser, page }
  } catch (err) {
    await stopElectron(app, null, null, profileDir)
    throw err
  }
}

async function getSelectedLabel(page, ids) {
  const st = await rpc(page, 'accounts.antigravityList', { runtime: 'host' })
  const idToLabel = Object.fromEntries(Object.entries(ids).map(([k, v]) => [v, k]))
  return {
    selected: idToLabel[st.selectedAccountId] || st.selectedAccountId,
    active: idToLabel[st.activeAccountId] || st.activeAccountId
  }
}

async function launchChatAndWait(page, worktreeId, promptText, eventsPath, expectAccount = 'a') {
  const fromIdx = readJsonl(eventsPath).length
  const launched = await rpc(page, 'agent.launch', {
    agent: 'antigravity',
    target: { kind: 'existing', worktree: `id:${worktreeId}` },
    surface: 'chat',
    presentation: 'focused',
    prompt: { text: promptText, delivery: 'submit' },
    sessionOptions: { model: 'gemini-4-neon' }
  })
  const sessionId = launched.outcome?.sessionId || launched.sessionId
  if (!sessionId) throw new Error(`Expected structured chat sessionId, got ${JSON.stringify(launched)}`)
  const firstPrompt = await waitForEvent(
    eventsPath,
    (e) => e.event === 'session/prompt' && e.account === expectAccount && !e.hitLimit,
    30000,
    fromIdx
  )
  if (!firstPrompt.hit) throw new Error(`Initial prompt on ${expectAccount} did not complete`)
  await sleep(800)
  return { sessionId, firstPrompt: firstPrompt.hit }
}

function saveCaseArtifacts(caseId, result, startsPath, eventsPath) {
  if (existsSync(startsPath)) cpSync(startsPath, join(OUT_DIR, `${caseId}-starts.jsonl`))
  if (existsSync(eventsPath)) cpSync(eventsPath, join(OUT_DIR, `${caseId}-events.jsonl`))
  writeFileSync(join(OUT_DIR, `${caseId}.json`), JSON.stringify(result, null, 2))
}

async function runChatCase({ tag, name, ids, worktreeId, scenario, screenshotName = null, verifyBVaultAfter = false, extraAction = null }) {
  const caseId = `${tag}-${name}`
  log(`=== Running ${caseId} ===`)
  const env = await openCaseEnv(caseId, scenario)
  const { caseDir, profileDir, eventsPath, startsPath, app, browser, page } = env
  try {
    const initialState = await getSelectedLabel(page, ids)
    const initialRatings = summarizeRateLimits(await rpc(page, 'accounts.list', {}), ids)

    let preCheckInfo = null
    if (extraAction?.beforeChat) {
      preCheckInfo = await extraAction.beforeChat({ page, caseDir, eventsPath, startsPath, ids })
    }

    const { sessionId, firstPrompt } = await launchChatAndWait(
      page,
      worktreeId,
      `Hello ${scenario.contextNeedle || 'CTX-TEST'}`,
      eventsPath,
      'a'
    )

    let midActionInfo = null
    if (extraAction?.beforeLimit) {
      midActionInfo = await extraAction.beforeLimit({ page, caseDir, eventsPath, startsPath, ids })
    }

    const beforeLimitIdx = readJsonl(eventsPath).length
    const beforeLimitStarts = readJsonl(startsPath).length
    await rpc(
      page,
      'agent.send',
      { id: sessionId, text: 'TRIGGER_LIMIT_A continue task' },
      { orchestration: { contractVersion: 1, requestId: randomUUID() } }
    )

    const refA = await waitForEvent(
      eventsPath,
      (e) => e.event === 'session/quota_refusal' && e.account === 'a',
      25000,
      beforeLimitIdx
    )
    const refusalMs = refA.hit?.ms ?? Date.now()

    let duringInfo = null
    if (extraAction?.duringCheck) {
      duringInfo = await extraAction.duringCheck({ page, caseDir, eventsPath, startsPath, ids })
    }

    let continued = null
    let noticeInfo = null
    if (extraAction?.expectContinuation) {
      const targetAcct = extraAction.expectContinuation
      const contEv = await waitForEvent(
        eventsPath,
        (e) => e.event === 'session/prompt' && e.account === targetAcct,
        35000,
        beforeLimitIdx
      )
      continued = contEv.hit
      await sleep(5000)
    } else {
      noticeInfo = await waitForNoticeText(
        page,
        sessionId,
        profileDir,
        'All saved Antigravity accounts are out of usage',
        25000
      )
      await sleep(4000)
    }

    const afterState = await getSelectedLabel(page, ids)
    const afterReadings = summarizeRateLimits(await rpc(page, 'accounts.list', {}), ids)
    const sysCredAfter = readSystemCredSummary()
    const orcaChat = await readOrcaChatRecords(page, sessionId, profileDir)

    let screenshot = null
    if (screenshotName) {
      screenshot = await captureScreenshot(page, screenshotName, scenario.contextNeedle || 'Hello CTX')
    }

    let postSelectBCred = null
    if (verifyBVaultAfter) {
      await rpc(page, 'accounts.antigravitySelect', {
        target: { runtime: 'host' },
        accountId: ids.b,
        runningSessions: 'keep'
      })
      await sleep(500)
      postSelectBCred = readSystemCredSummary()
    }

    const helperPidsFile = join(caseDir, 'helper-pids.jsonl')
    const helperPids = existsSync(helperPidsFile) ? readJsonl(helperPidsFile) : []
    const startsSummary = summarizeStarts(startsPath)
    const usageAgyPids = startsSummary.inactiveUsage.map((x) => x.pid).filter(Boolean)
    const watchPids = [
      ...helperPids.map((x) => x.pid).filter(Boolean),
      ...usageAgyPids
    ]
    const winProcsAfter = extraAction?.checkWinProcesses
      ? inspectWindowsProcesses(watchPids)
      : null
    const leftoverPrivateDirs = listPrivateUsageDirs(profileDir)
    const allEvents = readJsonl(eventsPath)
    const afterLimitEvents = allEvents.slice(beforeLimitIdx)
    const afterLimitStarts = readJsonl(startsPath).slice(beforeLimitStarts)

    const result = {
      caseId,
      tag,
      name,
      platform: process.platform,
      arch: process.arch,
      initialState,
      initialRatings,
      preCheckInfo,
      midActionInfo,
      duringInfo,
      sessionId,
      firstSessionId: firstPrompt.sessionId,
      refusalMs,
      continued,
      noticeFound: noticeInfo?.found ?? null,
      noticeElapsedMs: noticeInfo?.foundAtMs ? noticeInfo.foundAtMs - refusalMs : null,
      noticeObservedElapsedMs: noticeInfo?.observedAtMs ? noticeInfo.observedAtMs - refusalMs : null,
      afterState,
      afterReadings,
      sysCredAfter,
      postSelectBCred,
      helperPids,
      winProcsAfter,
      leftoverPrivateDirs,
      screenshot,
      promptsAfterLimit: afterLimitEvents
        .filter((e) => e.event === 'session/prompt')
        .map((e) => ({
          account: e.account,
          sessionId: e.sessionId,
          hitLimit: e.hitLimit,
          hasPriorContext: e.hasPriorContext,
          ms: e.ms
        })),
      usageEvents: allEvents.filter((e) => e.event === 'usage' || e.event === 'usage/renewed' || e.event === 'usage/helper_spawned'),
      startsSummary: {
        total: startsSummary.total,
        bySignature: startsSummary.bySignature,
        inactiveUsage: startsSummary.inactiveUsage,
        afterLimitCount: afterLimitStarts.length
      },
      orcaChat
    }
    saveCaseArtifacts(caseId, result, startsPath, eventsPath)
    log(`Finished ${caseId}`, {
      afterState,
      inactiveUsage: startsSummary.inactiveUsage.map((x) => x.account),
      prompts: result.promptsAfterLimit.map((x) => `${x.account}(limit=${x.hitLimit})`),
      noticeFound: result.noticeFound,
      noticeElapsedMs: result.noticeElapsedMs,
      leftoverPrivateDirs
    })
    return result
  } finally {
    await stopElectron(app, browser, page, profileDir)
  }
}

async function runCase2aTerminal({ tag, ids, worktreeId }) {
  const caseId = `${tag}-case2a-terminal`
  log(`=== Running ${caseId} ===`)
  const fixedEnd = Date.now() + 4 * 3600_000
  const scenario = {
    caseName: caseId,
    agyVersion: '1.6.5',
    accounts: {
      a: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, tuiQuotaTrigger: 'TRIGGER_LIMIT_A' },
      b: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, renewExpired: true, tuiQuotaTrigger: 'NEVER' },
      c: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, tuiAlwaysQuotaLimit: true }
    }
  }
  const env = await openCaseEnv(caseId, scenario)
  const { profileDir, eventsPath, startsPath, app, browser, page } = env
  try {
    await rpc(page, 'settings.update', {
      agentDefaultSurface: 'terminal',
      agentStatusHooksEnabled: true,
      automaticAccountSwitching: true
    })
    const hookHome = IS_WIN ? WIN_HOME : process.env.HOME
    const hooksPath = join(hookHome, '.gemini', 'config', 'hooks.json')
    for (let i = 0; i < 30 && !existsSync(hooksPath); i++) await sleep(200)
    const hooksInstalled = existsSync(hooksPath)

    const launched = await rpc(page, 'agent.launch', {
      agent: 'antigravity',
      target: { kind: 'existing', worktree: `id:${worktreeId}` },
      surface: 'terminal',
      presentation: 'focused'
    })
    const startA = await waitForEvent(eventsPath, (e) => e.event === 'tui/start' && e.account === 'a', 25000)
    if (!startA.hit) throw new Error(`Terminal failed to start on A: ${JSON.stringify(launched)}`)
    const convId = startA.hit.convId
    await sleep(1000)

    const terminalHostProof = inspectLiveTerminalHost(profileDir)
    const termHandle = launched.outcome?.handle || launched.handle
    const beforeLimitIdx = readJsonl(eventsPath).length
    await rpc(page, 'terminal.send', { terminal: termHandle, text: 'TRIGGER_LIMIT_A', enter: true })

    const refA = await waitForEvent(eventsPath, (e) => e.event === 'tui/quota_refusal' && e.account === 'a', 20000, beforeLimitIdx)
    const startB = await waitForEvent(eventsPath, (e) => e.event === 'tui/start' && e.account === 'b', 35000, beforeLimitIdx)
    const promptB = await waitForEvent(eventsPath, (e) => e.event === 'tui/prompt' && e.account === 'b', 25000, beforeLimitIdx)
    await sleep(5000)

    const afterState = await getSelectedLabel(page, ids)
    const sysCredAfter = readSystemCredSummary()
    const leftoverPrivateDirs = listPrivateUsageDirs(profileDir)
    const allEvents = readJsonl(eventsPath)
    const startsSummary = summarizeStarts(startsPath)
    const result = {
      caseId,
      tag,
      platform: process.platform,
      arch: process.arch,
      hooksInstalled,
      terminalHostProof,
      convId,
      refA: refA.hit,
      startB: startB.hit,
      promptB: promptB.hit,
      bResumedSameConv: Boolean(startB.hit && startB.hit.convId === convId && startB.hit.resumed === true),
      bPromptCount: allEvents.slice(beforeLimitIdx).filter((e) => e.event === 'tui/prompt' && e.account === 'b').length,
      afterState,
      sysCredAfter,
      leftoverPrivateDirs,
      usageEvents: allEvents.filter((e) => e.event === 'usage' || e.event === 'usage/renewed'),
      startsSummary: {
        total: startsSummary.total,
        bySignature: startsSummary.bySignature,
        inactiveUsage: startsSummary.inactiveUsage
      }
    }
    saveCaseArtifacts(caseId, result, startsPath, eventsPath)
    log(`Finished ${caseId}`, {
      afterState,
      bResumedSameConv: result.bResumedSameConv,
      bPromptCount: result.bPromptCount,
      hostLive: terminalHostProof.live
    })
    return result
  } finally {
    await stopElectron(app, browser, page, profileDir)
  }
}

async function runCase2bWorker({ tag, ids, worktreeId }) {
  const caseId = `${tag}-case2b-worker`
  log(`=== Running ${caseId} ===`)
  const fixedEnd = Date.now() + 4 * 3600_000
  const scenario = {
    caseName: caseId,
    agyVersion: '1.6.5',
    contextNeedle: 'CTX-C2B-WORKER',
    writeRefusalTranscript: true,
    accounts: {
      a: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, quotaTrigger: 'TRIGGER_LIMIT_A', quotaDelayMs: 600 },
      b: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, renewExpired: true },
      c: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true }
    }
  }
  const env = await openCaseEnv(caseId, scenario)
  const { profileDir, eventsPath, startsPath, app, browser, page } = env
  try {
    const termRes = await rpc(page, 'terminal.create', { worktree: `id:${worktreeId}`, title: 'Coord' })
    const coordHandle = termRes.terminal?.handle || termRes.handle
    await rpc(page, 'orchestration.runCreate', { objective: 'Worker switch check', from: coordHandle })
    const beforeIdx = readJsonl(eventsPath).length
    const startRes = await rpc(page, 'orchestration.workerStart', {
      from: coordHandle,
      agent: 'antigravity',
      model: 'gemini-4-neon',
      worktree: 'current',
      spec: 'Hello CTX-C2B-WORKER TRIGGER_LIMIT_A'
    })
    const refA = await waitForEvent(eventsPath, (e) => e.event === 'session/quota_refusal' && e.account === 'a', 30000, beforeIdx)
    const contB = await waitForEvent(eventsPath, (e) => e.event === 'session/prompt' && e.account === 'b', 35000, beforeIdx)
    await sleep(5000)

    const afterState = await getSelectedLabel(page, ids)
    const sysCredAfter = readSystemCredSummary()
    const leftoverPrivateDirs = listPrivateUsageDirs(profileDir)
    const allEvents = readJsonl(eventsPath)
    const startsSummary = summarizeStarts(startsPath)
    const bPrompts = allEvents.slice(beforeIdx).filter((e) => e.event === 'session/prompt' && e.account === 'b')
    const result = {
      caseId,
      tag,
      platform: process.platform,
      arch: process.arch,
      workerStart: startRes,
      refA: refA.hit,
      contB: contB.hit,
      sameConversation: Boolean(refA.hit && contB.hit && refA.hit.sessionId === contB.hit.sessionId),
      bPromptCount: bPrompts.length,
      afterState,
      sysCredAfter,
      leftoverPrivateDirs,
      usageEvents: allEvents.filter((e) => e.event === 'usage' || e.event === 'usage/renewed'),
      startsSummary: {
        total: startsSummary.total,
        bySignature: startsSummary.bySignature,
        inactiveUsage: startsSummary.inactiveUsage
      }
    }
    saveCaseArtifacts(caseId, result, startsPath, eventsPath)
    log(`Finished ${caseId}`, {
      afterState,
      sameConversation: result.sameConversation,
      bPromptCount: result.bPromptCount
    })
    return result
  } finally {
    await stopElectron(app, browser, page, profileDir)
  }
}

async function main() {
  const pathCheck = checkPathIsolation()
  const hostBinarySha = TERM_HOST_BIN && existsSync(TERM_HOST_BIN) ? sha256File(TERM_HOST_BIN) : null
  const meta = {
    startedAt: new Date().toISOString(),
    platform: process.platform,
    arch: process.arch,
    nodeVersion: process.version,
    pathCheck,
    termHostBin: TERM_HOST_BIN,
    termHostExpectedSha: TERM_HOST_SHA,
    termHostActualSha: hostBinarySha,
    termHostShaMatch: Boolean(TERM_HOST_SHA && hostBinarySha === TERM_HOST_SHA)
  }
  log('Environment metadata:', meta)
  writeFileSync(join(OUT_DIR, 'env-meta.json'), JSON.stringify(meta, null, 2))

  const { ids, worktreeId, seedDoneMs } = await seedTemplate()
  const summary = { meta, ids, seedDoneMs, results: {}, errors: {} }

  const runSafe = async (key, fn) => {
    try {
      summary.results[key] = await fn()
    } catch (err) {
      log(`ERROR in ${key}:`, String(err?.stack || err))
      summary.errors[key] = String(err?.stack || err)
    }
  }

  const fixedEnd = Date.now() + 4 * 3600_000
  const baseA = { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, quotaTrigger: 'TRIGGER_LIMIT_A', quotaDelayMs: 500 }

  // === HEAD (295f8cc4313) CASES ===
  swapMainBundle(HEAD_MAIN_DIR)

  // Case 1: Chat, B has room & expired login -> renewed, saved, continues once on B, same conv
  await runSafe('head-case1', () =>
    runChatCase({
      tag: 'head',
      name: 'case1',
      ids,
      worktreeId,
      screenshotName: 'shot-case1.png',
      scenario: {
        caseName: 'head-case1',
        agyVersion: '1.6.5',
        contextNeedle: 'CTX-C1',
        accounts: {
          a: baseA,
          b: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, renewExpired: true },
          c: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true }
        }
      },
      extraAction: { expectContinuation: 'b' }
    })
  )

  // Case 2a: Terminal
  await runSafe('head-case2a', () => runCase2aTerminal({ tag: 'head', ids, worktreeId }))

  // Case 2b: Orchestration worker
  await runSafe('head-case2b', () => runCase2bWorker({ tag: 'head', ids, worktreeId }))

  // Case 3: B still full, C free -> moves to C
  await runSafe('head-case3', () =>
    runChatCase({
      tag: 'head',
      name: 'case3',
      ids,
      worktreeId,
      scenario: {
        caseName: 'head-case3',
        agyVersion: '1.6.5',
        contextNeedle: 'CTX-C3',
        accounts: {
          a: baseA,
          b: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true },
          c: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd }
        }
      },
      extraAction: { expectContinuation: 'c' }
    })
  )

  // Case 4: All full -> message as today, measure elapsed time
  await runSafe('head-case4', () =>
    runChatCase({
      tag: 'head',
      name: 'case4',
      ids,
      worktreeId,
      screenshotName: 'shot-case4.png',
      scenario: {
        caseName: 'head-case4',
        agyVersion: '1.6.5',
        contextNeedle: 'CTX-C4',
        accounts: {
          a: baseA,
          b: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true },
          c: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true }
        }
      }
    })
  )

  // Case 5: B's reading names another address -> nothing saved for B, C asked, no move to B
  await runSafe('head-case5', () =>
    runChatCase({
      tag: 'head',
      name: 'case5',
      ids,
      worktreeId,
      verifyBVaultAfter: true,
      scenario: {
        caseName: 'head-case5',
        agyVersion: '1.6.5',
        contextNeedle: 'CTX-C5',
        accounts: {
          a: baseA,
          b: {
            gemini5hRemaining: 0.9,
            geminiWeeklyRemaining: 0.9,
            quotaResetAtMs: fixedEnd,
            renewExpired: true,
            logEmailOverride: 'other@example.invalid'
          },
          c: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd }
        }
      },
      extraAction: { expectContinuation: 'c' }
    })
  )

  // Case 6: agy really signed in to B while A is selected -> nobody asked, reason there, B's login unchanged
  await runSafe('head-case6', () =>
    runChatCase({
      tag: 'head',
      name: 'case6',
      ids,
      worktreeId,
      verifyBVaultAfter: true,
      scenario: {
        caseName: 'head-case6',
        agyVersion: '1.6.5',
        contextNeedle: 'CTX-C6',
        accounts: {
          a: baseA,
          b: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, renewExpired: true },
          c: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd }
        }
      },
      extraAction: {
        beforeLimit: async () => {
          writeSystemCred(makeFakeCred('b', { expired: true, gen: 1 }))
          await sleep(300)
          return { sysCredBeforeLimit: readSystemCredSummary() }
        }
      }
    })
  )

  // Case 7: Usage menu opened before switch (inactive NOT read) + opened DURING check (chat still goes on)
  await runSafe('head-case7', () =>
    runChatCase({
      tag: 'head',
      name: 'case7',
      ids,
      worktreeId,
      scenario: {
        caseName: 'head-case7',
        agyVersion: '1.6.5',
        contextNeedle: 'CTX-C7',
        accounts: {
          a: baseA,
          b: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, renewExpired: true, usageDelayMs: 3000 },
          c: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true }
        }
      },
      extraAction: {
        expectContinuation: 'b',
        beforeChat: async ({ page, startsPath }) => {
          const beforeIdx = readJsonl(startsPath).length
          const trigger = page.locator('[data-usage-trigger]').first()
          const triggerVisible = await trigger.isVisible().catch(() => false)
          if (triggerVisible) {
            await trigger.click({ force: true, timeout: 5000 }).catch(() => {})
          }
          await sleep(1500)
          await page.evaluate(async () => {
            await window.api?.rateLimits?.fetchInactiveAntigravityAccounts?.(false)
            await window.api?.rateLimits?.fetchInactiveAntigravityAccounts?.(true)
          })
          await sleep(1500)
          await page.keyboard.press('Escape').catch(() => {})
          await sleep(300)
          const startsDuringMenu = readJsonl(startsPath).slice(beforeIdx)
          return {
            triggerVisible,
            startsDuringMenu,
            inactiveReadsDuringMenu: startsDuringMenu.filter((s) => s.mode === 'usage' && s.forceFile)
          }
        },
        duringCheck: async ({ page, caseDir }) => {
          const marker = join(caseDir, 'check-in-flight.json')
          const start = Date.now()
          let inFlight = null
          while (Date.now() - start < 20000) {
            if (existsSync(marker)) {
              try {
                inFlight = JSON.parse(readFileSync(marker, 'utf8'))
                break
              } catch {}
            }
            await sleep(50)
          }
          const menuOpenedAtMs = Date.now()
          const trigger = page.locator('[data-usage-trigger]').first()
          const clicked = await trigger.click({ force: true, timeout: 3000 }).then(() => true).catch(() => false)
          await page.evaluate(() => {
            void window.api?.rateLimits?.fetchInactiveAntigravityAccounts?.(false)
          })
          return { sawInFlight: Boolean(inFlight), inFlight, menuOpenedAtMs, clicked }
        }
      }
    })
  )

  // Case 8: agy 1.6.4 -> nobody asked
  await runSafe('head-case8', () =>
    runChatCase({
      tag: 'head',
      name: 'case8',
      ids,
      worktreeId,
      scenario: {
        caseName: 'head-case8',
        agyVersion: '1.6.4',
        contextNeedle: 'CTX-C8',
        accounts: {
          a: baseA,
          b: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, renewExpired: true },
          c: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd }
        }
      }
    })
  )

  // Case 9 (Windows only): kill-on-close job with real helper process + private folder gone
  if (IS_WIN) {
    await runSafe('head-case9', () =>
      runChatCase({
        tag: 'head',
        name: 'case9',
        ids,
        worktreeId,
        scenario: {
          caseName: 'head-case9',
          agyVersion: '1.6.5',
          contextNeedle: 'CTX-C9',
          accounts: {
            a: baseA,
            b: {
              gemini5hRemaining: 0.9,
              geminiWeeklyRemaining: 0.9,
              quotaResetAtMs: fixedEnd,
              renewExpired: true,
              spawnHelperOnUsage: true
            },
            c: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true }
          }
        },
        extraAction: {
          expectContinuation: 'b',
          checkWinProcesses: true,
          getWatchPids: (caseDir) => {
            const p = join(caseDir, 'helper-pids.jsonl')
            return existsSync(p) ? readJsonl(p).map((x) => x.pid).filter(Boolean) : []
          }
        }
      })
    )
  }

  // === BASE (436b90880b8) COMPARISON FOR CASES 1, 4, 6 ===
  swapMainBundle(BASE_MAIN_DIR)

  await runSafe('base-case1', () =>
    runChatCase({
      tag: 'base',
      name: 'case1',
      ids,
      worktreeId,
      scenario: {
        caseName: 'base-case1',
        agyVersion: '1.6.5',
        contextNeedle: 'CTX-B1',
        accounts: {
          a: baseA,
          b: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, renewExpired: true },
          c: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true }
        }
      }
    })
  )

  await runSafe('base-case4', () =>
    runChatCase({
      tag: 'base',
      name: 'case4',
      ids,
      worktreeId,
      scenario: {
        caseName: 'base-case4',
        agyVersion: '1.6.5',
        contextNeedle: 'CTX-B4',
        accounts: {
          a: baseA,
          b: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true },
          c: { gemini5hRemaining: 0.0, geminiWeeklyRemaining: 0.0, quotaResetAtMs: fixedEnd, alwaysQuotaLimit: true }
        }
      }
    })
  )

  await runSafe('base-case6', () =>
    runChatCase({
      tag: 'base',
      name: 'case6',
      ids,
      worktreeId,
      verifyBVaultAfter: true,
      scenario: {
        caseName: 'base-case6',
        agyVersion: '1.6.5',
        contextNeedle: 'CTX-B6',
        accounts: {
          a: baseA,
          b: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd, renewExpired: true },
          c: { gemini5hRemaining: 0.9, geminiWeeklyRemaining: 0.9, quotaResetAtMs: fixedEnd }
        }
      },
      extraAction: {
        beforeLimit: async () => {
          writeSystemCred(makeFakeCred('b', { expired: true, gen: 1 }))
          await sleep(300)
          return { sysCredBeforeLimit: readSystemCredSummary() }
        }
      }
    })
  )

  // Restore head main bundle
  swapMainBundle(HEAD_MAIN_DIR)

  summary.finishedAt = new Date().toISOString()
  writeFileSync(join(OUT_DIR, 'summary.json'), JSON.stringify(summary, null, 2))
  log('Suite complete. Errors:', Object.keys(summary.errors))
  process.exit(Object.keys(summary.errors).length > 0 ? 1 : 0)
}

main().catch((err) => {
  log('FATAL:', String(err?.stack || err))
  writeFileSync(join(OUT_DIR, 'fatal.txt'), String(err?.stack || err))
  process.exit(1)
})
