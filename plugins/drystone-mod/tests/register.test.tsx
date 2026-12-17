import type { CommandSpec, EngineInterface, EventName, HookFor, Next, On, ResultOf, UiPane } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'
import { register, submitPhaseRequest } from '../hooks/register'

const CWD = '/audit/project'
const PLUGIN = 'drystone-mod'
const COMMANDS = ['phase', 'pending', 'summary'] as const
const LEGACY_COMMANDS = ['fase', 'pendientes', 'resumen'] as const
const DESCRIPTIONS = {
  en: [
    'Shows the current phase and opens the Drystone pane.',
    'Shows pending required items, findings, open client questions, and phases with later evidence.',
    'Shows the phase item table.',
  ],
  es: [
    'Muestra la fase actual y abre el panel de Drystone.',
    'Muestra obligatorios pendientes, hallazgos, preguntas abiertas al cliente y fases con evidencia posterior.',
    'Muestra la tabla de elementos de la fase.',
  ],
} as const
const specs = (language: keyof typeof DESCRIPTIONS) => COMMANDS.map((name, i) => ({
  name, description: DESCRIPTIONS[language][i],
}))
const BAND = {
  plugin: PLUGIN,
  component: 'AbovePrompt',
  props: {
    hasSurvey: false, isCollapsed: false, isWorking: false,
    maxRows: 3, bodyColumns: 100, scroll: { offset: 0, bodyRows: 3 }, view: {},
  },
} as const
const PANE = {
  plugin: PLUGIN,
  component: 'Pane',
  requestId: 'drystone',
  props: {
    title: 'Drystone', isFocused: false, bodyColumns: 40, placement: 'dock',
    scroll: { offset: 0, bodyRows: 20 }, view: {},
  },
} as const

const WELCOME = {
  plugin: PLUGIN, surface: 'terminal', component: 'Welcome',
  props: { version: '2.1.332', model: 'Opus', plan: 'Pro', cwd: '~/audit', agent: null, isLive: true },
} as const
const ENGINE_WELCOME = 'Default Claude Code welcome'

const STATE = {
  version: 1,
  project: { name: 'Acme', account_id: '123456789012', profile: 'staging', language: 'es' },
  snapshot: { name: 'noviembre', date: '2026-11-26', gaps: 2 },
  phase: {
    id: 'phase-1', title: 'Identidad', resolved: 1, total: 7,
    items: [
      { id: '1.1', title: 'MFA', required: true, state: 'addressed' },
      { id: '1.2', title: 'Roles', required: true, state: 'in_progress' },
      { id: '1.3', title: 'Políticas', required: true, state: 'pending' },
      { id: '1.4', title: 'Claves', required: true, state: 'blocked' },
      { id: '1.5', title: 'Federación', required: true, state: 'not_applicable' },
      { id: '1.6', title: 'Usuarios', required: false, state: 'pending' },
      { id: '1.7', title: 'Rotación', required: true, state: 'revalidate' },
    ],
  },
  proposed_findings: [{ id: 'H-1', title: 'Rol sin dueño', severity: 'medium' }],
  last_annotations: { turn_id: 'prior', lines: ['note: anterior'] },
}

function world(on: On, initial?: string, host: {
  open?: () => 'placed' | 'pending' | 'denied'
  close?: () => 'closed' | 'kept' | 'denied'
} = {}, source?: {
  path: string; env: Record<string, string | undefined>
  projectLink?: boolean; stateRealPath?: string
}) {
  const clock = mock.clock(on)
  const reads: string[] = []
  const stats: string[] = []
  const submissions: string[] = []
  const submissionRequests: { text: string; wait: boolean; origin: string }[] = []
  if (source) {
    on('env.get', (_, e) => ({ value: source.env[e.name] }))
    on('fs.stat', (_, e) => {
      stats.push(e.path)
      const root = source.env.DRYSTONE_PROJECTS_DIR
      const slug = source.env.DRYSTONE_PROJECT
      if (!root || !slug) return { deny: 'missing path' }
      const project = `${root}/${slug}`
      if (e.path === root) return { value: {
        kind: 'dir', size: 0, mtimeMs: 0, isLink: false, realPath: root,
      } }
      if (e.path === project) return { value: {
        kind: 'dir', size: 0, mtimeMs: 0, isLink: source.projectLink ?? false,
        realPath: source.projectLink ? '/outside/audit' : project,
      } }
      if (e.path === source.path) return { value: {
        kind: 'file', size: 0, mtimeMs: 0, isLink: false,
        realPath: source.stateRealPath ?? source.path,
      } }
      return { deny: 'missing path' }
    })
  }
  let file = initial
  let pane: UiPane | undefined
  const commands: CommandSpec[] = []
  const logs: { text: string; to: string }[] = []
  const status: (string | undefined)[] = []
  const panes: { id: string; title?: string }[] = []
  const closed: string[] = []
  const toasts: { text: string; timeoutMs?: number }[] = []
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('session.end', (_, e) => ({ sessionId: e.sessionId }))
  on('turn.start', (_, e) => ({ turnId: e.turnId }))
  on('turn.complete', (_, e) => ({ text: e.answer }))
  on('prompt.submit', (_, e) => {
    submissions.push(e.text)
    submissionRequests.push({ text: e.text, wait: e.wait, origin: e.origin.kind })
    return { text: e.text }
  })
  on('session.cwd', () => ({ value: CWD }))
  on('ui.render', { component: 'Welcome' }, ($, e) => $.ui.resolve(e).Text({ children: ENGINE_WELCOME }))
  on('fs.read', (_, e) => {
    reads.push(e.path)
    if (e.path !== (source?.path ?? `${CWD}/mcp/ui_state.json`) || file === undefined) {
      return { deny: 'missing file' }
    }
    return { value: file }
  })
  on('command.register', (_, e) => {
    commands.push(e)
    return { value: { command: e.name } }
  })
  on('ui.log', (_, e) => { logs.push({ text: e.text, to: e.to }); return { value: undefined } })
  on('ui.status', (_, e) => { status.push(e.text); return { value: undefined } })
  on('ui.open', (_, e) => {
    panes.push(e)
    const result = host.open?.() ?? 'placed'
    if (result === 'denied') return { deny: 'placement refused' }
    const isPlaced = result === 'placed'
    pane = { id: e.id, title: e.title ?? e.id, isPlaced, isShown: isPlaced, isFocused: false }
    return isPlaced ? { value: { isPlaced: true } }
      : { value: { isPlaced: false, reason: 'unasked below 144 columns' } }
  })
  on('ui.close', (_, e) => {
    closed.push(e.id)
    const result = host.close?.() ?? 'closed'
    if (result === 'denied') return { deny: 'closure refused' }
    if (result === 'closed' && pane?.id === e.id) pane = undefined
    return { value: undefined }
  })
  on('ui.panes', () => ({ value: pane ? [pane] : [] }))
  on('ui.toast', (_, e) => { toasts.push(e); return { value: undefined } })
  return {
    clock, commands, logs, status, panes, closed, toasts, reads, stats, submissions, submissionRequests,
    setFile: (text?: string) => { file = text },
    placePane: () => { if (pane) pane = { ...pane, isPlaced: true, isShown: true } },
  }
}

const invocation = (command: string) => ({
  command, args: '', origin: { kind: 'composer' },
  presentation: { isFullscreen: true, columns: 160 },
} as const)

for (const [label, file] of [
  ['missing', undefined],
  ['malformed', '{not JSON'],
  ['incomplete', '{"version":1,"project":{"name":true}}'],
] as const) {
  test(`${label} state leaves the session alone`, async ($, on) => {
    const seen = world(on, file)
    expect(await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true }))
      .toEqual({ cwd: CWD })
    for (const surface of ['terminal', 'desktop'] as const) {
      const band = await $.ui.mount({ ...BAND, surface })
      const pane = await $.ui.mount({ ...PANE, surface })
      expect((await band.find({ type: 'Text' }))?.text).toBeUndefined()
      expect(await band.find({ type: 'Button' })).toBeUndefined()
      expect((await pane.find({ type: 'Text' }))?.text).toBeUndefined()
      await band.unmount()
      await pane.unmount()
    }
    const welcome = await $.ui.mount(WELCOME)
    expect((await welcome.find({ type: 'Text' }))?.text).toBe(ENGINE_WELCOME)
    await welcome.unmount()
    expect(seen.logs).toEqual([])
    expect(seen.status).toEqual([])
    expect(seen.panes).toEqual([])
    expect(seen.toasts).toEqual([])
    expect(seen.commands).toEqual(specs('en'))
    for (const command of COMMANDS) {
      expect((await $.command.run(invocation(command)))?.text).toBe('No Drystone session')
    }
  })
}

for (const language of ['en', 'es', undefined, 'fr'] as const) {
  test(`startup registers only English-named commands for ${language ?? 'missing language'}`, async ($, on) => {
    const seen = world(on, JSON.stringify({ ...STATE, project: { ...STATE.project, language } }))
    // The harness dispatches command.run directly; a legacy name must reach the host unanswered.
    for (const command of LEGACY_COMMANDS) on('command.run', { command }, () => ({ text: 'Host fallback' }))
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const spanish = language === 'es'
    expect(seen.commands).toEqual(specs(spanish ? 'es' : 'en'))
    for (const command of LEGACY_COMMANDS) {
      expect((await $.command.run(invocation(command)))?.text).toBe('Host fallback')
    }
    const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
    expect((await band.find({ type: 'Text', text: /^(Fase|Phase) 1/ }))?.text)
      .toContain(`${spanish ? 'Fase' : 'Phase'} 1 · Identidad`)
    await band.unmount()
  })
}

test('descriptions refresh on project activation and language changes, but not on identical polls', async ($, on) => {
  const seen = world(on)
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  expect(seen.commands).toEqual(specs('en'))
  seen.setFile(JSON.stringify(STATE))
  await $.turn.complete(completed('activated'))
  expect(seen.commands).toEqual([...specs('en'), ...specs('es')])
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect(await band.find({ type: 'Text', text: /^Fase 1/ })).toBeDefined()

  seen.setFile(JSON.stringify({ ...STATE, project: { ...STATE.project, language: 'en' } }))
  await seen.clock.advance(3000)
  expect(seen.commands).toEqual([...specs('en'), ...specs('es'), ...specs('en')])
  expect(await band.find({ type: 'Text', text: /^Phase 1/ })).toBeDefined()
  await seen.clock.advance(6000)
  expect(seen.commands).toHaveLength(9)
  expect(seen.panes).toEqual([{ id: 'drystone', title: 'Drystone', rows: 1 }])
  await band.unmount()
})

test('without an active phase the band and pane do not claim phase proposals', async ($, on) => {
  world(on, JSON.stringify({ ...STATE, phase: null, snapshot: null }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /Sin fase activa/ }))?.text).toBeDefined()
  expect(await pane.find({ type: 'Text', text: /Rol sin dueño|Hallazgos propuestos: 1/ })).toBeUndefined()
  await band.unmount()
  await pane.unmount()
})

test('startup draws the phase and highlights untreated required items before any turn', async ($, on) => {
  const phase = { ...STATE.phase, status: 'in_progress', resolved: 3, total: 6 }
  const seen = world(on, JSON.stringify({ ...STATE, phase }))
  const start = { cwd: CWD, surface: 'terminal', isInteractive: true } as const
  await $.session.start(start)
  for (const surface of ['terminal', 'desktop'] as const) {
    const band = await $.ui.mount({ ...BAND, surface })
    const line = await band.find({ type: 'Text', text: /^Fase 1 · Identidad/ })
    expect(line?.text)
      .toBe('Fase 1 · Identidad · En curso · 3/6 obligatorios · 3 pendientes (1.2, 1.3, 1.7) · foto 2026-11-26 · 2 huecos')
    expect(line?.props.bold).toBe(true)
    const projectLine = await band.find({ type: 'Text', text: /^Acme · / })
    expect(projectLine?.text).toBe('Acme · 123456789012')
    expect(projectLine?.props.color).toBe('#BB9AF7')
    expect(projectLine?.props.dimColor).toBeUndefined()
    await band.unmount()
  }
  expect(seen.status).toEqual([])
  await $.session.start(start)
  expect(seen.logs).toEqual([])
})

test('dock and compact panes display intact live citations for treated items and findings', async ($, on) => {
  const citation = '[[file:live/20261127T080000.000001Z-123456789012/run.json]]'
  const malformed = '[[file:live/../run.json]]'
  const phase = { ...STATE.phase, items: STATE.phase.items.map(item => item.id === '1.1'
    ? { ...item, basis: 'evidence', live_citations: [citation, malformed] }
    : item) }
  const state = { ...STATE, phase, proposed_findings: [{ ...STATE.proposed_findings[0], live_citations: [citation] }] }
  world(on, JSON.stringify(state))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })

  for (const placement of ['dock', 'inline', 'widget'] as const) {
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal', props: { ...PANE.props, placement } })
    for (const id of ['1.1', 'H-1']) {
      const label = `${id} · ${citation}`
      expect((await pane.find({ type: 'Text', text: label }))?.text).toBe(label)
    }
    expect((await pane.find({ type: 'Text', text: /\.\.\/run\.json/ }))?.text).toBeUndefined()
    await pane.unmount()
  }
})

test('startup displays a neutral band with project identity even in a one-row slot', async ($, on) => {
  const seen = world(on, JSON.stringify({ ...STATE, phase: null, snapshot: null }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal', props: { ...BAND.props, maxRows: 1 } })
  const line = await band.find({ type: 'Text', text: /^Acme · Sin fase activa/ })
  expect(line?.text).toBe('Acme · Sin fase activa')
  expect(line?.props.bold).toBeUndefined()
  expect(seen.logs).toEqual([])
  expect(seen.toasts).toEqual([])
  await band.unmount()
})

test('startup marks later evidence without highlighting fully treated required items', async ($, on) => {
  const phase = {
    ...STATE.phase, status: 'closed', later_evidence: true, resolved: 1, total: 1,
    items: STATE.phase.items.filter(item => item.id === '1.1' || !item.required),
  }
  world(on, JSON.stringify({ ...STATE, phase, snapshot: null }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const line = await band.find({ type: 'Text', text: /^Fase 1/ })
  expect(line?.text).toBe('Fase 1 · Identidad · Cerrada · con evidencia posterior · 1/1 obligatorios')
  expect(line?.props.bold).toBeUndefined()
  await band.unmount()
})

test('band and panes show closure status and retain the last limitations after reopening', async ($, on) => {
  const closed = {
    ...STATE.phase, status: 'closed', last_closure: { declared_limitations: ['1.3', '1.7'] },
  }
  const seen = world(on, JSON.stringify({ ...STATE, phase: closed }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const inline = await $.ui.mount({ ...PANE, surface: 'terminal', props: {
    ...PANE.props, placement: 'inline', bodyColumns: 160,
  } })
  const limitations = 'Limitaciones del último cierre: 1.3, 1.7'
  expect((await inline.find({ type: 'Text', text: /Cerrada/ }))?.text).toContain(limitations)
  await inline.unmount()

  const dock = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /Fase 1/ }))?.text).toContain('Cerrada')
  expect((await dock.find({ type: 'Text', text: 'Cerrada' }))?.text).toBe('Cerrada')
  expect((await dock.find({ type: 'Text', text: limitations }))?.text).toBe(limitations)

  seen.setFile(JSON.stringify({ ...STATE, phase: { ...closed, status: 'in_progress' } }))
  await seen.clock.advance(3000)
  expect((await band.find({ type: 'Text', text: /Fase 1/ }))?.text).toContain('En curso')
  expect((await dock.find({ type: 'Text', text: 'En curso' }))?.text).toBe('En curso')
  expect((await dock.find({ type: 'Text', text: limitations }))?.text).toBe(limitations)
  expect((await $.command.run(invocation('phase')))?.text).toContain(limitations)
  await dock.unmount()
  await band.unmount()
})

test('later evidence coexists with findings and client questions until reclosure', async ($, on) => {
  const mark = 'con evidencia posterior'
  const marked = { ...STATE.phase, status: 'closed', later_evidence: true }
  const closed = {
    ...STATE, phase: marked, phases_with_later_evidence: ['phase-1'],
    accepted_findings: [{ id: 'H-2', title: 'Revisar permisos', severity: 'low', basis: 'evidence' }],
    open_client_questions: [{ id: 'Q-1', question: '¿Quién es el responsable?', unblocks: '1.3' }],
    open_client_question_count: 1,
  }
  const seen = world(on, JSON.stringify(closed))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const inline = await $.ui.mount({ ...PANE, surface: 'terminal', props: {
    ...PANE.props, placement: 'inline', bodyColumns: 160,
  } })
  const compact = (await inline.find({ type: 'Text', text: /Cerrada/ }))?.text
  expect(compact).toContain(mark)
  expect(compact).toContain('Preguntas abiertas al cliente: 1')
  expect(compact).toContain('Hallazgos propuestos: 1 · Aceptados: 1')
  await inline.unmount()

  const dock = await $.ui.mount({ ...PANE, surface: 'terminal' })
  const bandLine = async () => (await band.find({ type: 'Text', text: /Fase 1/ }))?.text
  const pending = async () => (await $.command.run(invocation('pending')))?.text
  const dockStatus = async (status: string) =>
    (await dock.find({ type: 'Text', text: new RegExp(`^${status}`) }))?.text
  expect(await bandLine()).toContain(`Cerrada · ${mark}`)
  expect(await dockStatus('Cerrada')).toBe(`Cerrada · ${mark}`)
  expect((await dock.find({ type: 'Text', text: /^Cerrada/ }))?.props.bold).toBeUndefined()
  const checklist = await pending()
  expect(checklist).toContain(`Fase 1 · ${mark}`)
  expect(checklist).toContain('H-1 · Rol sin dueño · medium')
  expect(checklist).toContain('H-2 · Revisar permisos · low · evidencia')
  expect(checklist).toContain('1.3 · ¿Quién es el responsable?')

  seen.setFile(JSON.stringify({ ...closed, phase: { ...marked, status: 'in_progress' } }))
  await seen.clock.advance(3000)
  expect(await bandLine()).toContain(`En curso · ${mark}`)
  expect(await dockStatus('En curso')).toBe(`En curso · ${mark}`)
  expect(await pending()).toContain(`Fase 1 · ${mark}`)

  seen.setFile(JSON.stringify({ ...closed, phase: null }))
  await seen.clock.advance(3000)
  expect((await band.find({ type: 'Text', text: /^Sin fase activa/ }))?.text).toContain(`Fases ${mark}: 1`)
  expect((await dock.find({ type: 'Text', text: `Fases ${mark}: 1` }))?.text).toBe(`Fases ${mark}: 1`)
  expect(await pending()).toContain(`Fase 1 · ${mark}`)

  seen.setFile(JSON.stringify({ ...closed, phase: { ...marked, later_evidence: false }, phases_with_later_evidence: [] }))
  await seen.clock.advance(3000)
  expect(await bandLine()).not.toContain(mark)
  expect(await dockStatus('Cerrada')).toBe('Cerrada')
  expect(await pending()).not.toContain(mark)
  expect(await pending()).toContain('1.3 · ¿Quién es el responsable?')
  await dock.unmount()
  await band.unmount()
})

test('the pane starts with phase status instead of the wordmark at every width tier', async ($, on) => {
  world(on, JSON.stringify({ ...STATE, phase: { ...STATE.phase, status: 'in_progress' } }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  for (const bodyColumns of [90, 82, 81, 59, 48, 47, 39, 38, 16]) {
    for (const placement of ['dock', 'inline', 'widget'] as const) {
      const pane = await $.ui.mount({ ...PANE, surface: 'terminal', props: { ...PANE.props, bodyColumns, placement } })
      expect((await pane.find({ type: 'Text' }))?.text).toMatch(/^En curso(?: ·|$)/)
      expect(await pane.find({ type: 'Text', text: /DRYSTONE|A\s+I\s+A\s*S\s*S\s*I\s*S\s*T\s*E\s*D|[█▀▄]/ })).toBeUndefined()
      await pane.unmount()
    }
  }
})

test('the terminal welcome draws the compact wordmark centred with a vertical gradient', async ($, on) => {
  world(on, JSON.stringify({ ...STATE, project: { ...STATE.project, language: 'en' } }))
  const welcome = await $.ui.mount({ ...WELCOME, viewport: { columns: 100, rows: 30 } })
  const left = ' '.repeat(Math.floor((100 - 60) / 2))
  const colors = ['#FF6A00', '#FB7F0D', '#F7931A', '#FBA331', '#FFB347']
  for (const [row, color] of colors.entries()) {
    const line = await welcome.find({ key: `wordmark-${row}` })
    const node = line?.children?.[0] as { type: string; props: Record<string, unknown> } | undefined
    expect(node?.type).toBe('Text')
    expect(node?.props).toMatchObject({ color, wrap: 'clip' })
    expect(node?.props.backgroundColor).toBeUndefined()
    expect(line?.text?.startsWith(left)).toBe(true)
    expect(line?.text?.slice(left.length)).toMatch(/^[█▀▄ ]+$/)
  }
  expect((await welcome.find({ key: 'wordmark-0' }))?.text).toBe(`${left}▄████▄  ▄█████▄ ██  ██ ▄█████▄ ██████ ▄█████▄ ██▄  ██ ▄█████`)
  expect(await welcome.find({ key: 'wordmark-5' })).toBeUndefined()
  const subtitle = '━━━  A I   A S S I S T E D   A U D I T  ━━━'
  const info = 'Claude Code v2.1.332 · Opus · ~/audit'
  for (const [line, color] of [[subtitle, '#BB9AF7'], [info, '#565F89']] as const) {
    const centered = ' '.repeat(Math.floor((100 - line.length) / 2)) + line
    const node = await welcome.find({ type: 'Text', text: centered })
    expect(node?.text).toBe(centered)
    expect(node?.props.color).toBe(color)
  }
  expect(await welcome.find({ type: 'Text', text: ENGINE_WELCOME })).toBeUndefined()
  await welcome.unmount()
})

test('the welcome chooses the widest tier that fits, never the full one, and falls back to text', async ($, on) => {
  world(on, JSON.stringify({ ...STATE, project: { ...STATE.project, language: 'en' } }))
  for (const [columns, width, rows] of [[200, 60, 5], [60, 60, 5], [59, 48, 4], [48, 48, 4],
    [47, 39, 3], [39, 39, 3], [38, 8, 1], [16, 8, 1]] as const) {
    const welcome = await $.ui.mount({ ...WELCOME, viewport: { columns, rows: 30 } })
    const logo = (await welcome.findAll({ type: 'Box' })).filter(node => /^wordmark-\d+$/.test(String(node.props.key)))
    expect(logo).toHaveLength(rows)
    const left = Math.floor((columns - width) / 2)
    expect(Math.max(...logo.map(row => [...(row.text ?? '')].length))).toBe(left + width)
    if (width === 8) {
      expect(logo[0]?.text?.trim()).toBe('DRYSTONE')
      const sub = await welcome.find({ type: 'Text', text: /AI ASSISTED AUDIT/ })
      expect(sub?.text?.trim()).toBe(columns === 38 ? 'AI ASSISTED AUDIT' : undefined)
    }
    await welcome.unmount()
  }
})

test('the live welcome shows a fitting Spanish subtitle before session.start', async ($, on) => {
  world(on, JSON.stringify(STATE))
  for (const columns of [60, 48, 39, 38, 16]) {
    const welcome = await $.ui.mount({ ...WELCOME, viewport: { columns, rows: 30 } })
    const subtitles = (await welcome.findAll({ type: 'Text' })).filter(node => node.props.color === '#BB9AF7')
    expect(subtitles).toHaveLength(columns === 16 ? 0 : 1)
    for (const { text = '' } of subtitles) {
      expect(text.replace(/[━ ]/g, '')).toBe('AUDITORÍAASISTIDAPORIA')
      expect(text.length).toBeLessThanOrEqual(columns)
      expect(text.length - text.trimStart().length).toBe(Math.floor((columns - text.trim().length) / 2))
    }
    expect((await welcome.find({ type: 'Text', text: /Claude Code v2\.1\.332/ }))?.text?.trim())
      .toBe('Claude Code v2.1.332 · Opus · ~/audit')
    await welcome.unmount()
  }
})

test('welcome previews retain the engine header even with a Drystone session open', async ($, on) => {
  world(on, JSON.stringify(STATE))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const welcome = await $.ui.mount({ ...WELCOME, props: { ...WELCOME.props, isLive: false } })
  expect((await welcome.find({ type: 'Text' }))?.text).toBe(ENGINE_WELCOME)
  await welcome.unmount()
})

test('explicitly inactive phase still shows the snapshot; display controls are stripped', async ($, on) => {
  const seen = world(on, JSON.stringify({
    ...STATE,
    project: { ...STATE.project, name: '\u001b[31mAcme\u001b[0m\u202e\n' },
    phase: null,
    snapshot: { ...STATE.snapshot, gaps: 1 },
  }))
  await $.session.start({ cwd: CWD, surface: 'desktop', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'desktop' })
  expect((await band.find({ type: 'Text', text: /^Sin fase activa/ }))?.text)
    .toBe('Sin fase activa · foto 2026-11-26 · 1 hueco')
  expect((await band.find({ type: 'Text', text: /Acme/ }))?.text).toBe('Acme · 123456789012')
  expect(seen.status).toEqual([])
  await band.unmount()
})

test('Drystone pane lists item markers, plain optional labels, and proposed findings', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  expect(seen.panes).toEqual([{ id: 'drystone', title: 'Drystone', rows: 1 }])
  for (const surface of ['terminal', 'desktop'] as const) {
    const pane = await $.ui.mount({ ...PANE, surface })
    for (const row of ['✓ 1.1 MFA', '● 1.2 Roles', '○ 1.3 Políticas', '⊘ 1.4 Claves',
      '⊘ 1.5 Federación', '○ 1.6 Usuarios', '○ 1.7 Rotación', 'H-1 · Rol sin dueño · medium']) {
      expect((await pane.find({ type: 'Text', text: row }))?.text).toBe(row)
    }
    const optional = await pane.find({ type: 'Text', text: /^ · opcional$/ })
    expect(optional?.props.dimColor).toBeUndefined()
    expect(optional?.props.bold).toBeUndefined()
    await pane.unmount()
  }
})

test('a narrow dock lets the title wrap before placing the intact optional label', async ($, on) => {
  const title = '○ 1.8 Entornos y responsables de producción'
  const label = ' · opcional'
  const items = [{ id: '1.8', title: title.slice('○ 1.8 '.length), required: false, state: 'pending' }]
  world(on, JSON.stringify({ ...STATE, phase: { ...STATE.phase, resolved: 0, total: 0, items } }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  for (const bodyColumns of [36, 60]) {
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal', props: { ...PANE.props, bodyColumns } })
    expect((await pane.find({ type: 'Text', text: label }))?.props.wrap).toBe('clip')
    expect((await pane.find({ type: 'Text', text: title }))?.props.wrap).toBe('wrap')
    const row = await pane.find({ type: 'Box', key: 'item-1.8' })
    expect(row?.text).toBe(title + label)
    expect(row?.props).toMatchObject({ flexDirection: 'row', flexWrap: 'wrap' })
    expect(row?.children).toMatchObject([
      { type: 'Box', props: { flexShrink: 1, minWidth: 0 }, children: [{ type: 'Text', children: [title] }] },
      { type: 'Box', props: { flexShrink: 0, width: label.length }, children: [{ type: 'Text', children: [label] }] },
    ])
    await pane.unmount()
  }
})

test('the pane labels every treatment basis in Spanish', async ($, on) => {
  const treatments = [
    { id: '1.1', title: 'MFA', required: true, state: 'addressed', basis: 'evidence' },
    { id: '1.2', title: 'Roles', required: true, state: 'addressed', basis: 'auditor_declaration' },
    { id: '1.3', title: 'Claves', required: true, state: 'blocked', basis: 'limitation' },
    { id: '1.4', title: 'Red', required: true, state: 'not_applicable', basis: 'not_applicable' },
    { id: '1.5', title: 'Ámbito', required: true, state: 'pending', basis: 'evidence' },
  ]
  world(on, JSON.stringify({ ...STATE, phase: { ...STATE.phase, resolved: 4, items: treatments } }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  for (const surface of ['terminal', 'desktop'] as const) {
    const pane = await $.ui.mount({ ...PANE, surface })
    for (const row of ['✓ 1.1 MFA · evidencia', '✓ 1.2 Roles · declaración del auditor',
      '⊘ 1.3 Claves · limitación', '⊘ 1.4 Red · no aplica', '○ 1.5 Ámbito']) {
      expect((await pane.find({ type: 'Text', text: row }))?.text).toBe(row)
    }
    await pane.unmount()
  }
  const inline = await $.ui.mount({ ...PANE, surface: 'terminal', props: {
    ...PANE.props, placement: 'inline', bodyColumns: 160,
  } })
  const compact = '1.1✓ (evidencia) 1.2✓ (declaración del auditor) 1.3⊘ (limitación) 1.4⊘ (no aplica) 1.5○'
  expect((await inline.find({ type: 'Text', text: /Hallazgos propuestos:/ }))?.text).toContain(compact)
  await inline.unmount()
})

test('an inline pane shows a single compact checklist row and proposed findings count', async ($, on) => {
  world(on, JSON.stringify(STATE))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal', props: {
    ...PANE.props, bodyColumns: 60, placement: 'inline',
  } })
  const compact = 'Hallazgos propuestos: 1 · 1.1✓ 1.2● 1.3○ 1.4⊘ 1.5⊘ 1.6○ 1.7○'
  const row = await pane.find({ type: 'Text', text: compact })
  expect(row?.text).toBe(compact)
  expect(row?.props.wrap).toBe('truncate-end')
  expect(await pane.find({ type: 'Text', text: /MFA|Rol sin dueño|opcional/ })).toBeUndefined()
  await pane.unmount()
})

const directPrompt = { text: 'Seguir', wait: false, origin: { kind: 'composer' } } as const
const terminalStart = { cwd: CWD, surface: 'terminal', isInteractive: true } as const
const toggle = { key: 'pane-visibility' } as const
const personClose = { id: 'drystone', origin: { kind: 'person' } } as const

const completed = (turnId: string) => ({
  answer: 'Respuesta intacta', turnId, durationMs: 100, isAborted: false, reason: 'answer',
} as const)

const MODEL_FALLBACK = {
  original_model: 'claude-sonnet-5-5', fallback_model: 'claude-sonnet-5',
  scope: 'session', category: 'cyber',
} as const

for (const [language, label] of [
  ['en', 'Safeguard fallback: claude-sonnet-5-5 → claude-sonnet-5 · category: cyber'],
  ['es', 'Cambio por salvaguarda: claude-sonnet-5-5 → claude-sonnet-5 · categoría: cyber'],
] as const) {
  test(`the ${language} safeguard notice belongs to the current session and persists across turns`, async ($, on) => {
    const state = { ...STATE, project: { ...STATE.project, language } }
    const withFallback = { ...state, model_fallback: MODEL_FALLBACK }
    const seen = world(on, JSON.stringify({ ...withFallback, model_fallback_session_id: 'older-session' }))
    on('session.id', () => ({ value: 'current-session' }))
    await $.session.start(terminalStart)
    const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
    const dock = await $.ui.mount({ ...PANE, surface: 'terminal' })
    const inline = await $.ui.mount({ ...PANE, surface: 'desktop', props: { ...PANE.props, placement: 'inline' } })
    const mounted = [band, dock, inline]
    for (const view of mounted) expect(await view.find({ type: 'Text', text: label })).toBeUndefined()

    const switched = { ...withFallback, model_fallback_session_id: 'current-session' }
    seen.setFile(JSON.stringify(switched))
    await seen.clock.advance(3000)
    for (const view of mounted) expect((await view.find({ type: 'Text', text: label }))?.text).toBe(label)

    await $.turn.start({ text: 'Next turn', turnId: 'later' })
    seen.setFile(JSON.stringify({ ...switched, last_annotations: { turn_id: 'later', lines: ['A note'] } }))
    await $.turn.complete(completed('later'))
    await seen.clock.advance(12000)
    for (const view of mounted) expect((await view.find({ type: 'Text', text: label }))?.text).toBe(label)

    // A project state refresh for another session must not clear an already seen notice.
    seen.setFile(JSON.stringify(state))
    await seen.clock.advance(3000)
    for (const view of mounted) {
      expect((await view.find({ type: 'Text', text: label }))?.text).toBe(label)
      await view.unmount()
    }
  })
}

test('an unplaced pane opens expanded on the next direct composer prompt, without taking focus', async ($, on) => {
  let canPlace = false
  const seen = world(on, JSON.stringify(STATE), { open: () => canPlace ? 'placed' : 'pending' })
  await $.session.start(terminalStart)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find(toggle))?.props.label).toBe('Mostrar panel')
  const prompt = directPrompt
  expect(seen.panes).toHaveLength(1)
  await $.prompt.submit({ ...prompt, wait: true })
  await $.prompt.submit({ ...prompt, origin: { kind: 'sdk' } })
  expect(seen.panes).toHaveLength(1)
  canPlace = true
  expect(await $.prompt.submit(prompt)).toMatchObject({ text: 'Seguir' })
  expect(seen.panes).toEqual(Array(2).fill({ id: 'drystone', title: 'Drystone', rows: 1 }))
  await $.prompt.submit(prompt)
  expect(seen.panes).toHaveLength(2)
  expect((await band.find(toggle))?.props.label).toBe('Ocultar panel')
  await band.unmount()
})

test('typing /phase can explicitly open a pending pane', async ($, on) => {
  let canPlace = false
  const seen = world(on, JSON.stringify(STATE), { open: () => canPlace ? 'placed' : 'pending' })
  await $.session.start(terminalStart)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find(toggle))?.props.label).toBe('Mostrar panel')
  canPlace = true
  expect((await $.command.run(invocation('phase')))?.text).toContain('Fase 1')
  expect(seen.panes).toEqual(Array(2).fill({ id: 'drystone', title: 'Drystone', rows: 1 }))
  expect((await band.find(toggle))?.props.label).toBe('Ocultar panel')
  await band.unmount()
})

for (const [language, hide, show] of [
  ['en', 'Hide pane', 'Show pane'],
  ['es', 'Ocultar panel', 'Mostrar panel'],
] as const) {
  test(`${language} band respects Hide across polls, turns and /phase until Show`, async ($, on) => {
    const project = { ...STATE.project, language }
    const seen = world(on, JSON.stringify({ ...STATE, project }))
    await $.session.start(terminalStart)
    const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
    const label = async () => (await band.find(toggle))?.props.label
    const buttons = await band.findAll({ type: 'Button' })
    expect(buttons).toHaveLength(1)
    expect(buttons[0]?.props.hotkey).toBeUndefined()
    expect(buttons[0]?.props.action).toBeUndefined()
    expect(await label()).toBe(hide)

    // The fold prop is host-owned. It is not a close and does not change the next action.
    await band.redraw({ ...BAND.props, isCollapsed: true })
    await band.redraw(BAND.props)
    expect(await label()).toBe(hide)
    expect(seen.panes).toHaveLength(1)
    expect(seen.closed).toEqual([])

    await band.press(toggle)
    expect(await label()).toBe(show)
    expect(seen.closed).toEqual(['drystone'])

    const phase = { ...STATE.phase, id: 'phase-2', title: 'New phase' }
    seen.setFile(JSON.stringify({ ...STATE, project, phase, pending_turn_count: 1 }))
    await seen.clock.advance(3000)
    expect(await band.find({ type: 'Text', text: /New phase/ })).toBeDefined()
    expect(await band.find({ type: 'Text', text: /retried|reintentará/ })).toBeDefined()
    expect(await $.prompt.submit(directPrompt)).toMatchObject({ text: directPrompt.text })
    await $.turn.start({ text: directPrompt.text, turnId: 'hidden' })
    expect(await $.turn.complete(completed('hidden'))).toEqual({ text: 'Respuesta intacta' })
    expect(await $.command.run(invocation('phase'))).toMatchObject({
      text: expect.stringContaining('✓ 1.1 MFA'), isTextDisplayOnly: true,
    })
    expect(await label()).toBe(show)
    expect(seen.panes).toHaveLength(1)

    // State can temporarily go away, then return without changing the session preference.
    seen.setFile(undefined)
    await seen.clock.advance(3000)
    expect(await band.find(toggle)).toBeUndefined()
    seen.setFile(JSON.stringify({ ...STATE, project, phase }))
    await seen.clock.advance(3000)
    expect(await label()).toBe(show)
    expect(seen.panes).toHaveLength(1)

    await band.press(toggle)
    expect(await label()).toBe(hide)
    expect(seen.panes).toEqual(Array(2).fill({ id: 'drystone', title: 'Drystone', rows: 1 }))
    await band.unmount()
  })
}

for (const [language, hide, show, status] of [
  ['en', 'Hide pane', 'Show pane', 'Phase 1 · IAM · 1/1 required'],
  ['es', 'Ocultar panel', 'Mostrar panel', 'Fase 1 · IAM · 1/1 obligatorios'],
] as const) {
  for (const maxRows of [1, 3]) {
    test(`${language} ${maxRows}-row band puts the toggle immediately before the status on the same row`, async ($, on) => {
      world(on, JSON.stringify({
        ...STATE,
        project: { ...STATE.project, name: 'Lab', language },
        phase: { ...STATE.phase, title: 'IAM', resolved: 1, total: 1 },
        snapshot: null,
        pending_turn_count: maxRows === 3 ? 1 : 0,
      }))
      await $.session.start(terminalStart)
      const band = await $.ui.mount({
        ...BAND, surface: 'terminal',
        props: { ...BAND.props, maxRows, bodyColumns: maxRows === 1 ? 56 : 100 },
      })
      const drawings = [await band.drawn()]
      await band.press(toggle)
      drawings.push(await band.drawn())
      for (const [index, label] of [hide, show].entries()) {
        const row = {
          type: 'Box', props: { flexDirection: 'row', gap: 1 }, children: [
            { type: 'Box', props: { flexShrink: 0 }, children: [
              { type: 'Button', props: { ...toggle, label, plain: true }, children: [
                { type: 'Text', props: { color: '#F7931A' }, children: [`[ ${label} ]`] },
              ] },
            ] },
            { type: 'Box', props: { flexShrink: 1, minWidth: 0 }, children: [
              { type: 'Text', props: { wrap: 'truncate-end' }, children: [maxRows === 1 ? `Lab · ${status}` : status] },
            ] },
          ],
        }
        // The mounted runner exposes layout props and child order, not painted cells.
        expect(drawings[index]).toMatchObject({
          type: 'Box', props: { flexDirection: 'column' },
          children: maxRows === 1 ? [row] : [
            { type: 'Text', props: { bold: true } },
            row,
            { type: 'Text', children: ['Lab · 123456789012'] },
          ],
        })
      }
      await band.unmount()
    })
  }
}

test('a ready project in a fresh session auto-opens even after a different session hid it', async ($, on) => {
  // Each runner test starts a new mod session, with the same unmodified project data.
  const seen = world(on, JSON.stringify(STATE))
  await $.session.start(terminalStart)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find(toggle))?.props.label).toBe('Ocultar panel')
  expect(seen.panes).toEqual([{ id: 'drystone', title: 'Drystone', rows: 1 }])
  expect(seen.closed).toEqual([])
  await band.unmount()
})

test('Show tracks pending and refused opens, and the host can later seat a waiting pane', async ($, on) => {
  let open: 'pending' | 'denied' = 'pending'
  const seen = world(on, JSON.stringify(STATE), { open: () => open })
  await $.session.start(terminalStart)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const label = async () => (await band.find(toggle))?.props.label
  expect(await label()).toBe('Mostrar panel')
  await band.press(toggle)
  expect(await label()).toBe('Mostrar panel')
  open = 'denied'
  await band.press(toggle)
  expect(await label()).toBe('Mostrar panel')
  expect(seen.panes).toHaveLength(3)
  expect(seen.closed).toEqual([])
  expect(seen.toasts).toEqual([])

  seen.placePane()
  await band.redraw() // A host redraw after placement (e.g. terminal widened).
  expect(await label()).toBe('Ocultar panel')
  expect(await $.prompt.submit(directPrompt)).toMatchObject({ text: directPrompt.text })
  expect(seen.panes).toHaveLength(3)
  await band.unmount()
})

test('a rejected or kept-open button close does not set manual hide', async ($, on) => {
  let close: 'closed' | 'kept' | 'denied' = 'denied'
  const seen = world(on, JSON.stringify(STATE), { close: () => close })
  const writes: string[] = []
  const session = mock.session(on)
  on('fs.write', (_, e) => { writes.push(e.path); return { deny: 'test is read only' } })
  await $.session.start(terminalStart)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const label = async () => (await band.find(toggle))?.props.label
  const before = await $.command.run(invocation('phase'))
  await band.press(toggle)
  expect(await label()).toBe('Ocultar panel')
  close = 'kept'
  await band.press(toggle)
  expect(await label()).toBe('Ocultar panel')
  expect(seen.closed).toEqual(Array(2).fill('drystone'))
  expect(await $.command.run(invocation('phase'))).toEqual(before)
  expect(seen.panes).toHaveLength(3)
  expect(seen.toasts).toEqual([])
  expect(writes).toEqual([])
  expect(session.appended()).toEqual([])

  close = 'closed'
  seen.setFile(undefined)
  await seen.clock.advance(3000)
  expect(await band.find(toggle)).toBeUndefined()
  expect(seen.closed).toHaveLength(3)
  seen.setFile(JSON.stringify(STATE))
  await seen.clock.advance(3000)
  expect(await label()).toBe('Ocultar panel')
  expect(seen.panes).toHaveLength(4)
  await band.unmount()
})

const stubNext = <E extends EventName>(run: () => ResultOf[E]) =>
  (async () => run()) as unknown as Next<E>

// The runner mounts/presses Buttons, but its Engine exposes no ui.close dispatcher.
// Drive the registered hook with the same input the host stamps on a native close.
function nativeCloseFixture() {
  const hooks = new Map<string, unknown>()
  register(((event: string, matcherOrHook: unknown, hook?: unknown) => {
    if (event === 'command.run' && (matcherOrHook as { command: string }).command !== 'phase') return
    hooks.set(event, hook ?? matcherOrHook)
  }) as On, {})
  const get = <E extends 'session.start' | 'ui.close' | 'prompt.submit' | 'turn.complete' | 'command.run'>(event: E) =>
    hooks.get(event) as HookFor<E>
  let file: string | undefined = JSON.stringify(STATE)
  let pane: UiPane | undefined
  const opens: string[] = []
  const $ = {
    fs: { read: async () => file },
    env: { get: async () => undefined },
    session: { cwd: async () => CWD },
    command: { register: async () => {} },
    state: {
      get: async () => ({ value: undefined, version: 0 }),
      set: async () => ({ isSet: true, version: 1 }),
    },
    clock: { every: () => ({ cancel: () => {} }) },
    ui: {
      open: async ({ id }: { id: string }) => {
        opens.push(id)
        pane = { id, title: 'Drystone', isPlaced: true, isShown: true, isFocused: false }
        return { isPlaced: true }
      },
      panes: async () => pane ? [pane] : [],
      invalidate: () => {},
    },
  } as unknown as EngineInterface
  return {
    opens, panes: $.ui.panes,
    setFile: (value?: string) => { file = value },
    start: () => get('session.start')($, terminalStart, stubNext<'session.start'>(() => ({ cwd: CWD }))),
    close: (outcome: 'denied' | 'kept' | 'closed') => get('ui.close')($, personClose, stubNext<'ui.close'>(() => {
      if (outcome === 'denied') return { deny: 'closure refused' }
      if (outcome === 'closed') pane = undefined
      return { value: undefined }
    })),
    submit: () => get('prompt.submit')($, directPrompt,
      stubNext<'prompt.submit'>(() => ({ text: directPrompt.text }))),
    turn: () => get('turn.complete')($, completed('native-close'),
      stubNext<'turn.complete'>(() => ({ text: 'Respuesta intacta' }))),
    phase: () => get('command.run')($, invocation('phase'), stubNext<'command.run'>(() => {
      throw new Error('unexpected fallback')
    })),
  }
}

test('a kept-open native close permits /phase to request placement; a successful native close suppresses it', async () => {
  const host = nativeCloseFixture()
  await host.start()
  expect(await host.close('denied')).toEqual({ deny: 'closure refused' })
  await host.close('kept')
  expect(await host.panes()).toMatchObject([{ id: 'drystone', isShown: true }])
  const phase = await host.phase()
  expect(phase).toMatchObject({ text: expect.stringContaining('✓ 1.1 MFA'), isTextDisplayOnly: true })
  expect(host.opens).toHaveLength(2)

  await host.close('closed')
  expect(await host.panes()).toEqual([])
  expect(await host.submit()).toMatchObject({ text: directPrompt.text })
  host.setFile(undefined)
  await host.turn()
  host.setFile(JSON.stringify(STATE))
  expect(await host.turn()).toEqual({ text: 'Respuesta intacta' })
  expect(await host.phase()).toEqual(phase)
  expect(host.opens).toHaveLength(2)
  expect(await host.panes()).toEqual([])

  const fresh = nativeCloseFixture()
  await fresh.start()
  expect(fresh.opens).toEqual(['drystone'])
  expect(await fresh.panes()).toMatchObject([{ id: 'drystone', isShown: true }])
})

test('a delayed scribe notice stays in the band through the next main turn and is only toasted once', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE))
  const { clock } = seen
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const notice = 'Anotado: note: guardada · item_addressed: 1.2'
  const findNotice = () => band.find({ type: 'Text', text: /^Anotado:/ })
  expect(await findNotice()).toBeUndefined()
  await $.turn.complete(completed('scribe-source'))
  await clock.advance(3000)
  expect(seen.toasts).toEqual([])

  const next = {
    ...STATE, phase: { ...STATE.phase, resolved: 2 },
    last_annotations: { turn_id: 'new', lines: ['note: guardada', 'item_addressed: 1.2'] },
  }
  seen.setFile(JSON.stringify(next))
  await clock.advance(3000)
  expect(seen.toasts).toMatchObject([{ text: notice, timeoutMs: 8000 }])
  expect((await band.find({ type: 'Text', text: /obligatorios/ }))?.text).toContain('2/7 obligatorios')
  expect((await findNotice())?.text).toBe(notice)
  const oneRow = await $.ui.mount({ ...BAND, surface: 'terminal', props: { ...BAND.props, maxRows: 1 } })
  expect((await oneRow.find({ type: 'Text', text: /^Anotado:/ }))?.text).toBe(notice)
  expect((await oneRow.find(toggle))?.props.label).toBe('Ocultar panel')
  await oneRow.unmount()
  await clock.advance(12000)
  expect((await findNotice())?.text).toBe(notice)
  await $.turn.start({ text: 'Seguir', turnId: 'following' })
  await $.turn.start({ text: 'Revisar', turnId: 'sub', agentId: 'agent' })
  await $.turn.complete({ ...completed('sub'), agentId: 'agent' })
  expect((await findNotice())?.text).toBe(notice)
  await $.turn.complete(completed('following'))
  expect(await findNotice()).toBeUndefined()
  expect(seen.toasts).toHaveLength(1)

  seen.setFile('{partial write')
  await clock.advance(3000)
  expect((await band.find({ type: 'Text' }))?.text).toBeUndefined()
  expect(seen.status).toEqual([])
  expect(seen.closed).toEqual(['drystone'])
  seen.setFile(JSON.stringify(next))
  await clock.advance(3000)
  expect(seen.toasts).toHaveLength(1)
  expect(await findNotice()).toBeUndefined()
  await $.turn.start({ text: 'Otro turno', turnId: 'another' })
  seen.setFile(JSON.stringify({ ...next, last_annotations: { turn_id: 'another', lines: ['note: nueva'] } }))
  // Unlike the first update, this write lands before turn.complete, with no poll.
  await $.turn.complete(completed('another'))
  expect(seen.toasts.map(toast => toast.text)).toEqual([notice, 'Anotado: note: nueva'])
  expect((await findNotice())?.text).toBe('Anotado: note: nueva')
  await band.unmount()
})

test('first state written by an MCP turn activates presentation without rewriting the answer', async ($, on) => {
  const seen = world(on)
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  seen.setFile(JSON.stringify(STATE))
  expect(await $.turn.complete(completed('new'))).toEqual({ text: 'Respuesta intacta' })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /Acme/ }))?.text).toBe('Acme · 123456789012')
  await band.unmount()
  expect(seen.status).toEqual([])
  expect(seen.panes).toEqual([{ id: 'drystone', title: 'Drystone', rows: 1 }])
  expect(seen.logs).toEqual([])
})

test('/phase reads the current file and reports the phase line and checklist', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  seen.setFile(JSON.stringify({ ...STATE, phase: { ...STATE.phase, resolved: 3 } }))
  const result = await $.command.run(invocation('phase'))
  expect(result).toEqual({
    text: [
      'Fase 1 · Identidad · 3/7 obligatorios · foto 2026-11-26 · 2 huecos',
      '✓ 1.1 MFA', '● 1.2 Roles', '○ 1.3 Políticas', '⊘ 1.4 Claves',
      '⊘ 1.5 Federación', '○ 1.6 Usuarios · opcional', '○ 1.7 Rotación',
    ].join('\n'),
    isTextDisplayOnly: true,
  })
})

test('presentation and commands use the effective titles from state, ignoring legacy overrides', async ($, on) => {
  world(on, JSON.stringify({
    ...STATE,
    project: { ...STATE.project, language: 'es' },
    phase: {
      ...STATE.phase, id: 'phase-4', title: 'Inventario', title_es: 'Ignored phase override',
      items: [
        { id: '4.1', required: true, state: 'pending', title: '\u001b[31mIdentidad y acceso de auditoría\u001b[0m',
          title_es: 'Ignored item override' },
        { id: '4.2', required: true, state: 'pending', title: 'Account and organization' },
      ],
    },
  }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /^Fase 4 · Inventario/ }))?.text).toContain('Fase 4 · Inventario')
  await band.unmount()
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  for (const title of ['○ 4.1 Identidad y acceso de auditoría', '○ 4.2 Account and organization']) {
    expect((await pane.find({ type: 'Text', text: title }))?.text).toBe(title)
  }
  await pane.unmount()
  for (const command of COMMANDS) {
    const result = await $.command.run(invocation(command))
    expect(result?.text).toContain('Identidad y acceso de auditoría')
    expect(result?.text).toContain('Account and organization')
    expect(result?.text).not.toContain('Ignored')
    expect(result?.text).not.toContain('\u001b')
  }
})

test('phase 4 renders catalog titles and eight pending required items in Spanish', async ($, on) => {
  // Replay UI state emitted after an in-memory MCP start with a synthetic full snapshot.
  const seen = world(on, JSON.stringify({
    version: 1,
    project: { ...STATE.project, profile: 'audit' },
    snapshot: { name: '123456789012-20250101T000000000000Z', date: '2025-01-01', gaps: 0 },
    phase: {
      id: 'phase-4', title: 'IAM y gestión de usuarios', status: 'in_progress',
      later_evidence: false, last_closure: null, resolved: 0, total: 8,
      items: [
        { id: '4.1', title: 'Usuario root', required: true, state: 'pending' },
        { id: '4.2', title: 'Inventario de identidades', required: true, state: 'pending' },
        { id: '4.3', title: 'Cómo entran las personas', required: true, state: 'pending' },
        { id: '4.4', title: 'Autenticación multifactor', required: true, state: 'pending' },
        { id: '4.5', title: 'Política de contraseñas', required: true, state: 'pending' },
        { id: '4.6', title: 'Antigüedad de credenciales', required: true, state: 'pending' },
        { id: '4.7', title: 'Identidades inactivas', required: true, state: 'pending' },
        { id: '4.8', title: 'Servicios y terceros', required: true, state: 'pending' },
        { id: '4.9', title: 'Acceso de emergencia', required: false, state: 'pending' },
        { id: '4.10', title: 'Ciclo de vida', required: false, state: 'pending' },
      ],
    },
  }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  expect(seen.commands).toEqual(specs('es'))

  const heading = 'Fase 4 · IAM y gestión de usuarios · En curso · 0/8 obligatorios'
  const band = await $.ui.mount({ ...BAND, surface: 'terminal', props: { ...BAND.props, bodyColumns: 160 } })
  expect((await band.find({ type: 'Text', text: /^Fase 4/ }))?.text).toContain(
    `${heading} · 8 pendientes (4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 4.8)`,
  )
  await band.unmount()

  const expectedTitles = [
    'Usuario root', 'Inventario de identidades', 'Cómo entran las personas', 'Autenticación multifactor',
    'Política de contraseñas', 'Antigüedad de credenciales', 'Identidades inactivas', 'Servicios y terceros',
    'Acceso de emergencia', 'Ciclo de vida',
  ]
  const checklist = expectedTitles.map((title, i) => `○ 4.${i + 1} ${title}`)
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal', props: { ...PANE.props, bodyColumns: 120 } })
  expect((await pane.find({ type: 'Text', text: 'En curso' }))?.text).toBe('En curso')
  for (const text of checklist) expect((await pane.find({ type: 'Text', text }))?.text).toBe(text)
  for (const [id, index] of [['4.9', 8], ['4.10', 9]] as const) {
    expect((await pane.find({ type: 'Box', key: `item-${id}` }))?.text).toBe(`${checklist[index]} · opcional`)
  }
  await pane.unmount()

  const phaseAnswer = await $.command.run(invocation('phase'))
  expect(phaseAnswer?.text?.split('\n')).toEqual([
    `${heading} · foto 2025-01-01 · 0 huecos`,
    ...checklist.map((row, i) => i < 8 ? row : `${row} · opcional`),
  ])
  const pending = await $.command.run(invocation('pending'))
  expect(pending?.text).toBe(['Obligatorios pendientes', ...checklist.slice(0, 8), '', 'Hallazgos propuestos', 'Ninguno.'].join('\n'))
  const summary = await $.command.run(invocation('summary'))
  expect(summary?.text?.split('\n').map(line => line.split('│').map(cell => cell.trim()))).toEqual([
    ['ID', 'Estado', 'Requisito', 'Elemento'],
    ...expectedTitles.map((title, i) => [`4.${i + 1}`, 'Pendiente', i < 8 ? 'Obligatorio' : 'Opcional', title]),
  ])
})

for (const [language, title, administrative, assignment, broad, privilegeChange, trust, externalTrust, workloadRoles, limits, securityControls, heading, count, pending, required] of [
  ['en', 'Permissions', 'Administrative permissions', 'Policy assignment', 'Broad permissions', 'Privilege escalation', 'Role trust', 'Cross-account and third-party trust', 'Compute and service roles', 'Permissions limits', 'Security control permissions', 'Phase 5', '0/9 required', 'Pending', 'Required'],
  ['es', 'Permisos', 'Permisos administrativos', 'Asignación de políticas', 'Permisos amplios', 'Escalada de privilegios', 'Confianza de rol', 'Confianza entre cuentas y con terceros', 'Roles de cómputo y servicios', 'Límites de permisos', 'Permisos sobre controles de seguridad', 'Fase 5', '0/9 obligatorios', 'Pendiente', 'Obligatorio'],
] as const) {
  test(`phase 5 renders the nine pending points (${language})`, async ($, on) => {
    // Replay the localized shape exercised by the in-memory MCP UI-state test.
    const seen = world(on, JSON.stringify({
      version: 1,
      project: { ...STATE.project, language },
      snapshot: STATE.snapshot,
      phase: {
        id: 'phase-5', title, status: 'in_progress',
        later_evidence: false, last_closure: null, resolved: 0, total: 9,
        items: [
          { id: '5.1', title: administrative, required: true, state: 'pending' },
          { id: '5.2', title: assignment, required: true, state: 'pending' },
          { id: '5.3', title: broad, required: true, state: 'pending' },
          { id: '5.4', title: privilegeChange, required: true, state: 'pending' },
          { id: '5.5', title: trust, required: true, state: 'pending' },
          { id: '5.6', title: externalTrust, required: true, state: 'pending' },
          { id: '5.7', title: workloadRoles, required: true, state: 'pending' },
          { id: '5.8', title: limits, required: true, state: 'pending' },
          { id: '5.9', title: securityControls, required: true, state: 'pending' },
        ],
      },
    }))
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    expect(seen.commands).toEqual(specs(language))

    const band = await $.ui.mount({ ...BAND, surface: 'terminal', props: { ...BAND.props, bodyColumns: 160 } })
    const bandText = (await band.find({ type: 'Text', text: /5\.1/ }))?.text
    expect(bandText).toContain(`${heading} · ${title}`)
    expect(bandText).toContain(`${count} · 9 ${language === 'es' ? 'pendientes' : 'pending'} (5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7, 5.8, 5.9)`)
    await band.unmount()

    for (const command of COMMANDS) {
      const result = await $.command.run(invocation(command))
      expect(result?.text).toContain(administrative)
      expect(result?.text).toContain(assignment)
      expect(result?.text).toContain(broad)
      expect(result?.text).toContain(privilegeChange)
      expect(result?.text).toContain(trust)
      expect(result?.text).toContain(externalTrust)
      expect(result?.text).toContain(workloadRoles)
      expect(result?.text).toContain(limits)
      expect(result?.text).toContain(securityControls)
      expect(result?.text?.match(/\b5\.\d+\b/g)).toEqual(['5.1', '5.2', '5.3', '5.4', '5.5', '5.6', '5.7', '5.8', '5.9'])
      if (command === 'summary') {
        expect(result?.text?.split('\n').slice(1).map(line => line.split('│').map(cell => cell.trim()))).toEqual([
          ['5.1', pending, required, administrative],
          ['5.2', pending, required, assignment],
          ['5.3', pending, required, broad],
          ['5.4', pending, required, privilegeChange],
          ['5.5', pending, required, trust],
          ['5.6', pending, required, externalTrust],
          ['5.7', pending, required, workloadRoles],
          ['5.8', pending, required, limits],
          ['5.9', pending, required, securityControls],
        ])
      }
    }
  })
}

test('/pending agrees with the band on untreated required items', async ($, on) => {
  const phase = { ...STATE.phase, resolved: 3, total: 6 }
  const seen = world(on, JSON.stringify({ ...STATE, phase }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const bandLine = async () => (await band.find({ type: 'Text', text: /^Fase 1/ }))?.text
  const pending = () => $.command.run(invocation('pending'))
  expect(await bandLine()).toContain('3/6 obligatorios · 3 pendientes (1.2, 1.3, 1.7)')
  expect(await pending()).toEqual({
    text: [
      'Obligatorios pendientes', '● 1.2 Roles', '○ 1.3 Políticas', '○ 1.7 Rotación',
      '', 'Hallazgos propuestos', 'H-1 · Rol sin dueño · medium',
    ].join('\n'),
    isTextDisplayOnly: true,
  })

  const items = phase.items.filter(item => ['addressed', 'blocked', 'not_applicable'].includes(item.state) || !item.required)
  seen.setFile(JSON.stringify({ ...STATE, phase: { ...phase, resolved: 3, total: 3, items } }))
  await seen.clock.advance(3000)
  expect(await bandLine()).toContain('3/3 obligatorios')
  expect(await bandLine()).not.toContain('pendiente')
  expect((await pending())?.text).toBe('Obligatorios pendientes\nNinguno.\n\nHallazgos propuestos\nH-1 · Rol sin dueño · medium')
  await band.unmount()
})

test('/pending lists open client questions and the panes show their count', async ($, on) => {
  const seen = world(on, JSON.stringify({
    ...STATE,
    open_client_questions: [
      { id: 'a'.repeat(32), question: '¿Quién mantiene el inventario?', unblocks: '1.8' },
      { id: 'b'.repeat(32), question: '¿Cuál es la región piloto?', unblocks: '1.3' },
      { id: 'c'.repeat(32), question: false, unblocks: '1.7' },
    ],
    open_client_question_count: 2,
  }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const result = await $.command.run(invocation('pending'))
  expect(result?.text).toContain('Preguntas abiertas al cliente\n1.8 · ¿Quién mantiene el inventario?\n1.3 · ¿Cuál es la región piloto?')
  expect(result?.text).not.toContain('1.7 · false')
  for (const placement of ['dock', 'inline'] as const) {
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal', props: {
      ...PANE.props, placement, bodyColumns: 160,
    } })
    expect((await pane.find({ type: 'Text', text: /Preguntas abiertas al cliente: 2/ }))?.text)
      .toContain('Preguntas abiertas al cliente: 2')
    await pane.unmount()
  }
  seen.setFile(JSON.stringify({ ...STATE, open_client_questions: [], open_client_question_count: 0 }))
  expect((await $.command.run(invocation('pending')))?.text).not.toContain('¿Quién mantiene')
})

test('the pane and /pending distinguish accepted findings and show their basis', async ($, on) => {
  world(on, JSON.stringify({
    ...STATE,
    accepted_findings: [
      { id: 'H-2', title: 'Alcance comprobado', severity: 'low', basis: 'evidence' },
      { id: 'H-3', title: 'Acceso declarado', severity: 'high', basis: 'auditor_declaration' },
      { id: 'H-4', title: 'Solo referencia', severity: 'high', basis: 'external_reference' },
    ],
  }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const lines = [
    'Hallazgos propuestos', 'H-1 · Rol sin dueño · medium', 'Hallazgos aceptados',
    'H-2 · Alcance comprobado · low · evidencia',
    'H-3 · Acceso declarado · high · declaración del auditor',
  ]
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  const result = await $.command.run(invocation('pending'))
  for (const line of lines) {
    expect((await pane.find({ type: 'Text', text: line }))?.text).toBe(line)
    expect(result?.text).toContain(line)
  }
  expect(result?.text).not.toContain('H-4')
  await pane.unmount()
})

test('the pane and /pending show discarded, edited and revalidation states', async ($, on) => {
  const revised = { id: 'H-2', title: 'Hallazgo revisado', severity: 'low', basis: 'evidence', edited: true }
  const seen = world(on, JSON.stringify({
    ...STATE,
    accepted_findings: [revised],
    discarded_findings: [{ id: 'H-3', title: 'Duplicado', severity: 'info', reason: 'Misma observación' }],
    findings_to_revalidate: [revised],
    findings_to_revalidate_count: 2,
  }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const result = await $.command.run(invocation('pending'))
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  for (const line of [
    'Hallazgos descartados', 'H-3 · Duplicado · info · Motivo: Misma observación',
    'H-2 · Hallazgo revisado · low · evidencia · editado', 'Hallazgos por revalidar',
    '… y 1 más.',
  ]) {
    expect(result?.text).toContain(line)
    expect((await pane.find({ type: 'Text', text: line }))?.text).toBe(line)
  }
  const proposedOnly = result?.text?.split('Hallazgos aceptados')[0]
  expect(proposedOnly).not.toContain('H-3')
  await pane.unmount()
  seen.setFile(JSON.stringify({ ...STATE, accepted_findings: [revised] }))
  expect((await $.command.run(invocation('pending')))?.text).not.toContain('Hallazgos por revalidar')
})

test('saved annotations and rejections appear on separate notice lines', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const reasons = [
    'no se pudo anotar: el hallazgo requiere una cita válida',
    'no se pudo anotar: la referencia requiere una URL HTTP o HTTPS',
  ]
  seen.setFile(JSON.stringify({
    ...STATE,
    last_annotations: {
      turn_id: 'mixed', lines: ['nota: observación sin cita'], rejections: reasons,
    },
  }))
  await $.turn.complete(completed('mixed'))
  const note = 'Anotado: nota: observación sin cita'
  const rejection = `No anotado: ${reasons.join(' · ')}`
  expect(seen.toasts.map(toast => toast.text)).toEqual([`${note}\n${rejection}`])
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /^Anotado:/ }))?.text).toBe(note)
  expect((await band.find({ type: 'Text', text: /^No anotado:/ }))?.text).toBe(rejection)
  await band.unmount()
})

test('a rejection-only turn shows no saved notice', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const reason = 'no se pudo anotar: los datos de la anotación no son válidos'
  seen.setFile(JSON.stringify({
    ...STATE,
    last_annotations: { turn_id: 'rejected', lines: [], rejections: [reason] },
  }))
  await $.turn.complete(completed('rejected'))
  const rejection = `No anotado: ${reason}`
  expect(seen.toasts.map(toast => toast.text)).toEqual([rejection])
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /^Anotado:/ }))?.text).toBeUndefined()
  expect((await band.find({ type: 'Text', text: /^No anotado:/ }))?.text).toBe(rejection)
  await band.unmount()
})

test('a refused item stays visible in a one-row band until recorded, without a stale transient notice', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal', props: { ...BAND.props, maxRows: 1 } })
  const reason = 'no se pudo marcar 1.3 como tratado: el punto requiere evidencias recopiladas'
  const findRefusal = () => band.find({ type: 'Text', text: /no se pudo marcar 1\.3/ })
  const history = { last_annotations: { turn_id: 'refusal', lines: [], rejections: [reason] },
    last_item_refusals: [reason] }
  seen.setFile(JSON.stringify({ ...STATE, ...history, phase: { ...STATE.phase, item_refusals: [reason] } }))
  await seen.clock.advance(3000)
  expect((await findRefusal())?.text).toBe(reason)

  await $.turn.start({ text: 'Siguiente turno', turnId: 'following' })
  await $.turn.complete(completed('following'))
  expect((await findRefusal())?.text).toBe(reason)

  seen.setFile(JSON.stringify({ ...STATE, ...history }))
  await seen.clock.advance(3000)
  expect(await findRefusal()).toBeUndefined()
  await band.unmount()
})

test('the pending scribe warning is visible until recovery and only toasted on first failure', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const warning = 'No se pudo anotar un turno todavía. Se reintentará.'
  const findWarning = () => band.find({ type: 'Text', text: /^No se pudo anotar un turno/ })
  expect(await findWarning()).toBeUndefined()

  const failed = { ...STATE, pending_turn_count: 1 }
  seen.setFile(JSON.stringify(failed))
  await seen.clock.advance(3000)
  expect((await findWarning())?.text).toBe(warning)
  expect(seen.toasts.map(toast => toast.text)).toEqual([warning])
  expect(await band.find({ type: 'Text', text: /^Anotado:/ })).toBeUndefined()

  await $.turn.start({ text: 'Siguiente turno', turnId: 'following' })
  await $.turn.complete(completed('following'))
  await seen.clock.advance(3000)
  expect((await findWarning())?.text).toBe(warning)
  expect(seen.toasts).toHaveLength(1)

  seen.setFile(JSON.stringify({
    ...failed,
    pending_turn_count: 0,
    last_annotations: { turn_id: 'recovered', lines: ['nota: guardada tras reintentar'] },
  }))
  await seen.clock.advance(3000)
  expect(await findWarning()).toBeUndefined()
  const success = 'Anotado: nota: guardada tras reintentar'
  expect((await band.find({ type: 'Text', text: /^Anotado:/ }))?.text).toBe(success)
  expect(seen.toasts.map(toast => toast.text)).toEqual([warning, success])
  await band.unmount()
})

test('/summary shows every item in a table with its state and requirement', async ($, on) => {
  world(on, JSON.stringify(STATE))
  const result = await $.command.run(invocation('summary'))
  expect(result?.isTextDisplayOnly).toBe(true)
  expect(result?.text?.split('\n').map(line => line.split('│').map(cell => cell.trim()))).toEqual([
    ['ID', 'Estado', 'Requisito', 'Elemento'],
    ['1.1', 'Atendido', 'Obligatorio', 'MFA'],
    ['1.2', 'En curso', 'Obligatorio', 'Roles'],
    ['1.3', 'Pendiente', 'Obligatorio', 'Políticas'],
    ['1.4', 'Bloqueado', 'Obligatorio', 'Claves'],
    ['1.5', 'No aplicable', 'Obligatorio', 'Federación'],
    ['1.6', 'Pendiente', 'Opcional', 'Usuarios'],
    ['1.7', 'Por revalidar', 'Obligatorio', 'Rotación'],
  ])
})

test('commands handle no active phase and skip malformed rows without losing valid findings', async ($, on) => {
  const seen = world(on, JSON.stringify({
    ...STATE, phase: null, snapshot: null, proposed_findings: [null, ...STATE.proposed_findings],
  }))
  expect((await $.command.run(invocation('phase')))?.text).toBe('Sin fase activa')
  expect((await $.command.run(invocation('summary')))?.text).toBe('Sin fase activa')
  expect((await $.command.run(invocation('pending')))?.text)
    .toBe('Obligatorios pendientes\nNinguno.\n\nHallazgos propuestos\nH-1 · Rol sin dueño · medium')
  seen.setFile('[]')
  expect((await $.command.run(invocation('summary')))?.text).toBe('No Drystone session')
})

test('English band, panes, notices and commands localize chrome without translating stored text', async ($, on) => {
  const finding = { id: 'H-2', title: 'Revisar acceso', severity: 'low', basis: 'evidence', edited: true }
  const bases: Record<string, string> = { '1.1': 'evidence', '1.4': 'limitation', '1.5': 'not_applicable' }
  const state = {
    ...STATE, project: { ...STATE.project, language: 'en' },
    phase: {
      ...STATE.phase, status: 'closed', later_evidence: true, resolved: 3, total: 6,
      last_closure: { declared_limitations: [] },
      items: STATE.phase.items.map(item => ({ ...item, basis: bases[item.id] })),
    },
    phases_with_later_evidence: ['phase-2'],
    accepted_findings: [finding], findings_to_revalidate: [finding], findings_to_revalidate_count: 2,
    discarded_findings: [{ id: 'H-3', title: 'Duplicado', severity: 'info', reason: 'Misma observación' }],
    open_client_questions: [{ id: 'Q-1', question: '¿Quién es el responsable?', unblocks: '1.3' }],
    open_client_question_count: 2,
  }
  const seen = world(on, JSON.stringify(state))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /^Phase 1 · Identidad/ }))?.text).toBe(
    'Phase 1 · Identidad · Closed · with later evidence · Phases with later evidence: 2 · 3/6 required · 3 pending (1.2, 1.3, 1.7) · snapshot 2026-11-26 · 2 gaps',
  )
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  const pending = await $.command.run(invocation('pending'))
  for (const line of [
    'Proposed findings', 'H-1 · Rol sin dueño · medium', 'Accepted findings', 'Findings to revalidate',
    'H-2 · Revisar acceso · low · evidence · edited', 'Discarded findings',
    'H-3 · Duplicado · info · Reason: Misma observación', '… and 1 more.',
  ]) {
    expect((await pane.find({ type: 'Text', text: line }))?.text).toBe(line)
    expect(pending?.text).toContain(line)
  }
  for (const line of [
    'Limitations from the last closure: none', 'Open client questions: 2',
    '✓ 1.1 MFA · evidence', '⊘ 1.4 Claves · limitation', '⊘ 1.5 Federación · not applicable', ' · optional',
  ]) expect((await pane.find({ type: 'Text', text: line }))?.text).toBe(line)
  await pane.unmount()
  const inline = await $.ui.mount({ ...PANE, surface: 'terminal', props: { ...PANE.props, placement: 'inline' } })
  const compact = (await inline.find({ type: 'Text' }))?.text
  expect(compact).toContain('Proposed findings: 1 · Accepted: 1 · To revalidate: 2 · Discarded: 1')
  expect(compact).toContain('1.1✓ (evidence) 1.2● 1.3○ 1.4⊘ (limitation) 1.5⊘ (not applicable) 1.6○ 1.7○')
  await inline.unmount()
  expect(pending?.text).toContain('Pending required items\n● 1.2 Roles\n○ 1.3 Políticas\n○ 1.7 Rotación')
  expect(pending?.text).toContain('Open client questions\n1.3 · ¿Quién es el responsable?\n… and 1 more.')
  expect(pending?.text).toContain('Phase 2 · with later evidence')
  const phase = await $.command.run(invocation('phase'))
  expect(phase?.text).toContain('Limitations from the last closure: none')
  expect(phase?.text).toContain('○ 1.6 Usuarios · optional')
  const summary = await $.command.run(invocation('summary'))
  expect(summary?.text?.split('\n').map(line => line.split('│').map(cell => cell.trim()))).toEqual([
    ['ID', 'State', 'Requirement', 'Item'],
    ['1.1', 'Addressed', 'Required', 'MFA'],
    ['1.2', 'In progress', 'Required', 'Roles'],
    ['1.3', 'Pending', 'Required', 'Políticas'],
    ['1.4', 'Blocked', 'Required', 'Claves'],
    ['1.5', 'Not applicable', 'Required', 'Federación'],
    ['1.6', 'Pending', 'Optional', 'Usuarios'],
    ['1.7', 'To revalidate', 'Required', 'Rotación'],
  ])

  const withNotices = { ...state, pending_turn_count: 2, last_annotations: {
    turn_id: 'later', lines: ['nota: guardada'], rejections: ['falta una cita'],
  } }
  seen.setFile(JSON.stringify(withNotices))
  await seen.clock.advance(3000)
  const lines = ['Could not record 2 turns yet. They will be retried.', 'Recorded: nota: guardada', 'Not recorded: falta una cita']
  expect(seen.toasts).toEqual([{ text: lines.join('\n'), timeoutMs: 8000 }])
  expect((await band.findAll({ type: 'Text' })).map(node => node.text))
    .toEqual([...lines.slice(0, 2), '[ Hide pane ]', lines[2]])

  seen.setFile(JSON.stringify({ ...withNotices, project: { ...STATE.project, language: 'es' } }))
  await seen.clock.advance(3000)
  expect((await band.findAll({ type: 'Text' })).map(node => node.text)).toEqual([
    'No se pudieron anotar 2 turnos todavía. Se reintentarán.', 'Anotado: nota: guardada',
    '[ Ocultar panel ]', 'No anotado: falta una cita',
  ])
  expect(seen.toasts).toHaveLength(1)
  await band.unmount()
})

// A pending audit starts at the projects root; only project_create writes its state.
const ROOT = '/audit/projects'
const PROJECT_STATE = `${ROOT}/new-audit/mcp/ui_state.json`
const projectEnv = { DRYSTONE_PROJECTS_DIR: ROOT, DRYSTONE_PROJECT: 'new-audit' }

test('a pending project activates its band and pane on the creation turn, without polling first', async ($, on) => {
  const seen = world(on, undefined, {}, { path: PROJECT_STATE, env: projectEnv })
  await $.session.start({ ...terminalStart, cwd: ROOT })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect(await band.find({ type: 'Text' })).toBeUndefined()
  expect(await pane.find({ type: 'Text' })).toBeUndefined()
  expect(seen.panes).toEqual([])
  expect(seen.reads).toEqual([PROJECT_STATE])
  seen.setFile(JSON.stringify(STATE))
  await seen.clock.advance(9000)
  expect(await band.find({ type: 'Text' })).toBeUndefined()
  expect(seen.reads).toEqual([PROJECT_STATE])
  expect(await $.turn.complete(completed('created'))).toEqual({ text: 'Respuesta intacta' })
  expect((await band.find({ type: 'Text', text: /Acme/ }))?.text).toBe('Acme · 123456789012')
  expect((await pane.find({ type: 'Text', text: '✓ 1.1 MFA' }))?.text).toBe('✓ 1.1 MFA')
  expect(seen.panes).toEqual([{ id: 'drystone', title: 'Drystone', rows: 1 }])
  expect(seen.reads).toEqual([PROJECT_STATE, PROJECT_STATE])
  await band.unmount()
  await pane.unmount()
})

for (const env of [
  { ...projectEnv, DRYSTONE_PROJECT: '../other' },
  { ...projectEnv, DRYSTONE_PROJECT: 'Uppercase' },
  { ...projectEnv, DRYSTONE_PROJECT: '' },
  { ...projectEnv, DRYSTONE_PROJECTS_DIR: 'relative/projects' },
] as const) {
  test(`invalid project environment ${JSON.stringify(env)} shows nothing, even with cwd state`, async ($, on) => {
    const seen = world(on, JSON.stringify(STATE), {}, { path: `${ROOT}/mcp/ui_state.json`, env })
    await $.session.start({ ...terminalStart, cwd: ROOT })
    await $.turn.complete(completed('created'))
    const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    expect(await band.find({ type: 'Text' })).toBeUndefined()
    expect(await pane.find({ type: 'Text' })).toBeUndefined()
    expect(seen.panes).toEqual([])
    expect(seen.reads).toEqual([])
    await band.unmount()
    await pane.unmount()
  })
}

test('without project environment the mod still reads the session cwd', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE), {}, { path: `${CWD}/mcp/ui_state.json`, env: {} })
  await $.session.start(terminalStart)
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /Acme/ }))?.text).toBe('Acme · 123456789012')
  expect(seen.reads).toEqual([`${CWD}/mcp/ui_state.json`])
  expect(seen.panes).toHaveLength(1)
  await band.unmount()
})

test('a symlinked project directory outside the projects root cannot activate presentation', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE), {}, {
    path: PROJECT_STATE, env: projectEnv, projectLink: true,
    stateRealPath: '/outside/audit/mcp/ui_state.json',
  })
  await $.session.start({ ...terminalStart, cwd: ROOT })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect(await band.find({ type: 'Text' })).toBeUndefined()
  expect(await pane.find({ type: 'Text' })).toBeUndefined()
  expect(seen.panes).toEqual([])
  expect(seen.reads).toEqual([])
  expect(seen.stats).toContain(`${ROOT}/new-audit`)
  await band.unmount()
  await pane.unmount()
})

test('a symlink below the project directory cannot redirect the state file outside', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE), {}, {
    path: PROJECT_STATE, env: projectEnv, stateRealPath: '/outside/ui_state.json',
  })
  await $.session.start({ ...terminalStart, cwd: ROOT })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect(await band.find({ type: 'Text' })).toBeUndefined()
  expect(seen.panes).toEqual([])
  expect(seen.reads).toEqual([])
  expect(seen.stats).toEqual([ROOT, `${ROOT}/new-audit`, PROJECT_STATE])
  await band.unmount()
})

test('reopening a project with both env vars shows its band from the existing project directory', async ($, on) => {
  const seen = world(on, JSON.stringify(STATE), {}, { path: PROJECT_STATE, env: projectEnv })
  await $.session.start({ ...terminalStart, cwd: `${ROOT}/new-audit` })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /Acme/ }))?.text).toBe('Acme · 123456789012')
  expect(seen.reads).toEqual([PROJECT_STATE])
  expect(seen.panes).toHaveLength(1)
  await band.unmount()
})

const navigationState = (language: 'en' | 'es' = 'en', active: string | null = 'phase-1') => ({
  ...STATE,
  project: { ...STATE.project, language },
  phase: active ? { ...STATE.phase, id: active, title: `Title ${active}`, status: 'in_progress',
    items: [{ id: `${active.replace('phase-', '')}.1`, title: `Item ${active.replace('phase-', '')}`,
      state: 'pending', required: true }] } : null,
  phases: Array.from({ length: 9 }, (_, i) => ({
    id: `phase-${i + 1}`, number: i + 1, title: `Title ${i + 1}`,
    status: i === 1 ? 'closed' : i === 0 ? 'in_progress' : 'not_started',
    resolved: i === 1 ? 1 : 0, total: 1, later_evidence: i === 1,
    items: [{ id: `${i + 1}.1`, title: `Item ${i + 1}`, state: 'pending', required: true }],
  })),
})

for (const language of ['en', 'es'] as const) {
  test(`phase browsing is read-only and localized (${language})`, async ($, on) => {
    const state = navigationState(language)
    const seen = world(on, JSON.stringify(state))
    const writes: string[] = []
    on('fs.write', (_, e) => { writes.push(e.path); return { deny: 'no writes' } })
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
    const up = { key: 'phase-list' } as const
    expect((await pane.find(up))?.props.label).toBe(language === 'es' ? '↑ Fases' : '↑ Phases')
    await pane.press(up)
    expect((await pane.find({ type: 'Button', key: 'view-phase-2' }))?.props.label).toContain('Title 2')
    expect((await pane.find({ type: 'Button', key: 'view-phase-2' }))?.props.label).toContain(
      language === 'es' ? 'con evidencia posterior' : 'with later evidence',
    )
    expect((await pane.find({ type: 'Button', key: 'view-phase-1' }))?.props.label).toContain(
      language === 'es' ? 'Fase activa' : 'Active phase',
    )
    expect((await pane.find({ type: 'Button', key: 'view-phase-1' }))?.props.label).toContain('0/1')
    expect((await pane.find({ type: 'Text', text: /Item 2/ }))?.text).toBeUndefined()
    await pane.press({ key: 'view-phase-2' })
    expect((await pane.find({ type: 'Text', text: /Item 2/ }))?.text).toContain('Item 2')
    expect((await pane.find({ type: 'Text', text: /Item 1/ }))?.text).toBeUndefined()
    await pane.press(up)
    expect((await pane.find({ type: 'Button', key: 'view-phase-1' }))?.props.label).toContain('Title 1')
    expect((await band.find({ type: 'Text', text: /Title phase-1/ }))?.text).toContain('Title phase-1')
    expect(seen.submissions).toEqual([])
    expect(writes).toEqual([])
    await pane.unmount()
    await band.unmount()
    expect(seen.closed).toEqual([])
  })
}

test('no active phase shows the list, and bad navigation data falls back to the old pane', async ($, on) => {
  const state = navigationState('en', null)
  const seen = world(on, JSON.stringify(state))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await pane.find({ type: 'Button', key: 'view-phase-9' }))?.props.label).toContain('Title 9')
  seen.setFile(JSON.stringify({ ...state, phases: [{ broken: true }] }))
  await seen.clock.advance(3000)
  expect(await pane.find({ type: 'Button', key: 'view-phase-9' })).toBeUndefined()
  expect((await pane.find({ type: 'Text', text: 'No active phase' }))?.text).toBe('No active phase')
  await pane.unmount()
})


test('active phase retains its treatment basis, live citations and last closure in the full pane', async ($, on) => {
  const citation = '[[file:live/phase-one/run.json]]'
  const base = navigationState('en')
  const active = {
    ...base.phase,
    last_closure: { declared_limitations: ['Synthetic access limit'] },
    items: [{ id: '1.1', title: 'Active item', state: 'addressed', required: true,
      basis: 'evidence', live_citations: [citation] }],
  }
  world(on, JSON.stringify({ ...base, phase: active }))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  expect((await pane.find({ type: 'Text', text: '✓ 1.1 Active item · evidence' }))?.text)
    .toBe('✓ 1.1 Active item · evidence')
  expect((await pane.find({ type: 'Text', text: 'Limitations from the last closure: Synthetic access limit' }))?.text)
    .toBe('Limitations from the last closure: Synthetic access limit')
  expect((await pane.find({ type: 'Text', text: `1.1 · ${citation}` }))?.text).toBe(`1.1 · ${citation}`)
  await pane.unmount()
})

test('phase browsing stays on the viewed phase until active changes; compact stays active', async ($, on) => {
  const state = navigationState()
  const seen = world(on, JSON.stringify(state))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const compact = await $.ui.mount({ ...PANE, surface: 'terminal', props: { ...PANE.props, placement: 'inline' } })
  expect((await compact.find({ type: 'Text', text: /1\.1/ }))?.text).toContain('1.1')
  expect(await compact.find({ type: 'Button', key: 'phase-list' })).toBeUndefined()
  await compact.unmount()
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await pane.press({ key: 'phase-list' })
  await pane.press({ key: 'view-phase-2' })
  seen.setFile(JSON.stringify({ ...state, snapshot: null }))
  await seen.clock.advance(3000)
  expect((await pane.find({ type: 'Text', text: /Item 2/ }))?.text).toContain('Item 2')
  seen.setFile(JSON.stringify({ ...state, phase: { ...state.phase, id: 'phase-3',
    items: [{ id: '3.1', title: 'Item 3', state: 'pending', required: true }] } }))
  await seen.clock.advance(3000)
  expect((await pane.find({ type: 'Text', text: /Item 3/ }))?.text).toContain('Item 3')
  expect((await pane.find({ type: 'Text', text: /Item 2/ }))?.text).toBeUndefined()
  await pane.unmount()
})

for (const [language, notice, phaseLabel] of [
  ['es', 'Estado parcialmente no disponible', 'Fase 9 · Title phase-9'],
  ['en', 'State partially unavailable', 'Phase 9 · Title phase-9'],
] as const) {
  test(`a partial state band names the active phase and says the state is partly unavailable (${language})`, async ($, on) => {
    const state = { ...STATE, project: { ...STATE.project, language }, state_partial: true, snapshot: null,
      phase: { id: 'phase-9', title: 'Title phase-9', resolved: 0, total: 0, items: [] } }
    world(on, JSON.stringify(state))
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
    expect((await band.find({ type: 'Text', text: new RegExp(notice) }))?.text).toBe(notice)
    expect((await band.find({ type: 'Text', text: /Title phase-9/ }))?.text).toContain(phaseLabel)
    expect(await band.find({ type: 'Text', text: /Title phase-1/ })).toBeUndefined()
    await band.unmount()
  })
}

test('the band keeps the active phase from state while the pane browses another phase', async ($, on) => {
  const state = navigationState()
  const seen = world(on, JSON.stringify(state))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await pane.press({ key: 'phase-list' })
  await pane.press({ key: 'view-phase-2' })
  const band = await $.ui.mount({ ...BAND, surface: 'terminal' })
  expect((await band.find({ type: 'Text', text: /Title phase-1/ }))?.text).toContain('Title phase-1')
  expect(await band.find({ type: 'Text', text: /Title phase-2/ })).toBeUndefined()
  seen.setFile(JSON.stringify({ ...state, phase: { ...state.phase, id: 'phase-3', title: 'Title phase-3',
    items: [{ id: '3.1', title: 'Item 3', state: 'pending', required: true }] } }))
  await seen.clock.advance(3000)
  expect((await band.find({ type: 'Text', text: /Title phase-3/ }))?.text).toContain('Title phase-3')
  expect(await band.find({ type: 'Text', text: /Title phase-1/ })).toBeUndefined()
  await band.unmount()
  await pane.unmount()
})


for (const language of ['en', 'es'] as const) {
  test(`loaded framework reference is visible per phase (${language})`, async ($, on) => {
    const base = navigationState(language)
    const state = { ...base, phases: base.phases.map(phase => phase.number === 3
      ? { ...phase, framework_reference: { framework: 'Synthetic framework', version: 'v1' } }
      : phase) }
    world(on, JSON.stringify(state))
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    await pane.press({ key: 'phase-list' })
    await pane.press({ key: 'view-phase-3' })
    const label = language === 'en' ? 'Framework reference' : 'Referencia normativa'
    expect((await pane.find({ type: 'Text', text: /Synthetic framework/ }))?.text)
      .toContain(`${label}: Synthetic framework · v1`)
    await pane.press({ key: 'phase-list' })
    await pane.press({ key: 'view-phase-2' })
    expect(await pane.find({ type: 'Text', text: /Synthetic framework/ })).toBeUndefined()
    await pane.unmount()
  })
  test(`automatic phase review shows progress and submits a separate turn (${language})`, async ($, on) => {
    const base = navigationState(language)
    const state = { ...base, phases: base.phases.map(phase => ({
      ...phase, review_available: phase.number === 1 || phase.number === 3,
      review_progress: { reviewed: phase.number === 3 ? 2 : 0, total: 4 },
      pending_proposals: phase.number === 3 ? 1 : 0,
    })) }
    const seen = world(on, JSON.stringify(state))
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    await pane.press({ key: 'phase-list' })
    await pane.press({ key: 'view-phase-3' })
    const label = language === 'en' ? 'Automatic phase review' : 'Revisión automática'
    expect((await pane.find({ type: 'Button', key: 'automatic-phase-review' }))?.props.label).toBe(label)
    expect((await pane.find({ type: 'Text', text: /2\/4/ }))?.text).toContain('2/4')
    await pane.press({ key: 'automatic-phase-review' })
    expect(seen.submissions).toEqual([language === 'en'
      ? 'Automatically review phase 3: Title 3. Use Drystone automatic_phase_review.'
      : 'Revisa automáticamente la fase 3: Title 3. Usa automatic_phase_review de Drystone.'])
    await pane.unmount()
  })
  test(`viewing a blocked non-active phase explains the missing full snapshot (${language})`, async ($, on) => {
    const base = navigationState(language)
    const state = { ...base, phases: base.phases.map(phase => ({ ...phase,
      status: phase.number === 3 ? 'in_progress' : phase.status,
      review_available: phase.number === 1, prerequisite_met: phase.number === 1 })) }
    world(on, JSON.stringify(state))
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    await pane.press({ key: 'phase-list' })
    await pane.press({ key: 'view-phase-3' })
    const warning = language === 'en'
      ? '⚠ needs a full snapshot' : '⚠ necesita un snapshot completo'
    const warningText = await pane.find({ type: 'Text', text: warning })
    expect(warningText?.text).toBe(warning)
    expect(warningText?.props.color).toBe('red')
    await pane.unmount()
  })
  test(`phase browsing explains a missing full snapshot without starting (${language})`, async ($, on) => {
    const base = navigationState(language)
    const state = { ...base, phases: base.phases.map(phase => ({
      ...phase, prerequisite_met: phase.number === 1,
    })) }
    const seen = world(on, JSON.stringify(state))
    const writes: string[] = []
    on('fs.write', (_, e) => { writes.push(e.path); return { deny: 'unexpected write' } })
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    const warning = language === 'en'
      ? '⚠ needs a full snapshot' : '⚠ necesita un snapshot completo'
    await pane.press({ key: 'phase-list' })
    const blockedPhase = await pane.find({ type: 'Button', key: 'view-phase-3' })
    expect(blockedPhase?.props.label).toContain(language === 'en' ? 'blocked' : 'bloqueada')
    expect(blockedPhase?.props.label).not.toContain('snapshot')
    expect(blockedPhase?.children[1]).toMatchObject({
      type: 'Text', props: { color: 'red' }, children: ['⚠'],
    })
    await pane.press({ key: 'view-phase-3' })
    const viewWarning = await pane.find({ type: 'Text', text: warning })
    expect(viewWarning?.text).toBe(warning)
    expect(viewWarning?.props.color).toBe('red')
    expect(await pane.find({ type: 'Button', key: 'phase-action' })).toBeUndefined()
    expect(seen.submissions).toEqual([])
    expect(writes).toEqual([])
    await pane.unmount()
  })
  const listCases = [
    { name: 'shows no line when no phase is blocked', blocked: [] as number[], line: null },
    { name: 'shows a range for contiguous blocked phases', blocked: [3, 4, 5],
      line: language === 'en' ? 'Phases 3 to 5 need a full snapshot'
        : 'Las fases 3 a 5 necesitan un snapshot completo' },
    { name: 'shows the number for a single blocked phase', blocked: [3],
      line: language === 'en' ? 'Phase 3 needs a full snapshot'
        : 'La fase 3 necesita un snapshot completo' },
    { name: 'says marked phases for non-contiguous blocked phases', blocked: [3, 5],
      line: language === 'en' ? 'Marked phases need a full snapshot'
        : 'Las fases marcadas necesitan un snapshot completo' },
  ]
  for (const listCase of listCases) {
    test(`phase list ${listCase.name} (${language})`, async ($, on) => {
      const base = navigationState(language)
      const state = { ...base, phases: base.phases.map(phase => ({
        ...phase, prerequisite_met: !listCase.blocked.includes(phase.number),
      })) }
      world(on, JSON.stringify(state))
      await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
      const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
      await pane.press({ key: 'phase-list' })
      const snapshotText = /snapshot completo|full snapshot/
      if (listCase.line === null) {
        expect(await pane.find({ type: 'Text', text: snapshotText })).toBeUndefined()
      } else {
        const lineText = `⚠ ${listCase.line}`
        const line = await pane.find({ type: 'Text', text: lineText })
        expect(line?.text).toBe(lineText)
        expect(line?.props.color).toBe('red')
      }
      for (const phase of state.phases) {
        const row = await pane.find({ type: 'Button', key: `view-phase-${phase.number}` })
        expect(row?.props.label).not.toContain('snapshot')
        if (listCase.blocked.includes(phase.number)) {
          expect(row?.props.label).toContain(language === 'en' ? 'blocked' : 'bloqueada')
          expect(row?.children[1]).toMatchObject({
            type: 'Text', props: { color: 'red' }, children: ['⚠'],
          })
        } else {
          expect(row?.props.label).not.toContain(language === 'en' ? 'blocked' : 'bloqueada')
        }
      }
      if (listCase.blocked.length === 1) {
        const fullWarning = language === 'en'
          ? '⚠ needs a full snapshot' : '⚠ necesita un snapshot completo'
        await pane.press({ key: 'view-phase-3' })
        const viewWarning = await pane.find({ type: 'Text', text: fullWarning })
        expect(viewWarning?.text).toBe(fullWarning)
        expect(viewWarning?.props.color).toBe('red')
      }
      await pane.unmount()
    })
  }
  const labels = language === 'en'
    ? { start: 'Start this phase', continue: 'Continue with this phase', reopen: 'Reopen this phase', back: 'Back to the active phase' }
    : { start: 'Empezar esta fase', continue: 'Continuar con esta fase', reopen: 'Reabrir esta fase', back: 'Volver a la fase activa' }
  const prompts = language === 'en'
    ? ['Start phase 3: Title 3.', 'Continue with phase 4: Title 4.', 'Reopen phase 2: Title 2.']
    : ['Empezar la fase 3: Title 3.', 'Continuar con la fase 4: Title 4.', 'Reabrir la fase 2: Title 2.']
  test(`phase actions submit localized user messages without changing the audit (${language})`, async ($, on) => {
    const base = navigationState(language)
    const state = { ...base, phases: base.phases.map(phase => ({
      ...phase, status: phase.number === 4 ? 'in_progress' as const : phase.status,
    })) }
    const seen = world(on, JSON.stringify(state))
    const writes: string[] = []
    on('fs.write', (_, e) => { writes.push(e.path); return { deny: 'unexpected write' } })
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    expect(await pane.find({ type: 'Button', key: 'phase-action' })).toBeUndefined()
    for (const [number, label] of [[3, labels.start], [4, labels.continue], [2, labels.reopen]] as const) {
      await pane.press({ key: 'phase-list' })
      await pane.press({ key: `view-phase-${number}` })
      expect((await pane.find({ type: 'Button', key: 'phase-action' }))?.props.label).toBe(label)
      await pane.press({ key: 'phase-action' })
      expect(seen.submissions).toHaveLength(number === 3 ? 1 : number === 4 ? 2 : 3)
      expect(writes).toEqual([])
    }
    expect(seen.submissions).toEqual(prompts)
    expect(seen.submissionRequests.map(({ text, origin }) => ({ text, origin }))).toEqual(
      prompts.map(text => ({ text, origin: 'plugin' })),
    )
    await pane.press({ key: 'back-active-phase' })
    expect(await pane.find({ type: 'Button', key: 'phase-action' })).toBeUndefined()
    expect(await pane.find({ type: 'Button', key: 'back-active-phase' })).toBeUndefined()
    await pane.unmount()
  })

  test(`viewing another phase shows localized notice and returns to active (${language})`, async ($, on) => {
    const state = navigationState(language)
    const seen = world(on, JSON.stringify(state))
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    await pane.press({ key: 'phase-list' })
    await pane.press({ key: 'view-phase-2' })
    const notice = language === 'es' ? 'Consultando fase 2 · la activa es la 1' : 'Viewing phase 2 · active is phase 1'
    expect((await pane.find({ type: 'Text', text: notice }))?.text).toBe(notice)
    expect((await pane.find({ type: 'Button', key: 'back-active-phase' }))?.props.label).toBe(labels.back)
    seen.setFile(JSON.stringify({ ...state, snapshot: null }))
    await seen.clock.advance(3000)
    expect((await pane.find({ type: 'Text', text: notice }))?.text).toBe(notice)
    await pane.press({ key: 'back-active-phase' })
    expect((await pane.find({ type: 'Text', text: /Item 1/ }))?.text).toContain('Item 1')
    expect(await pane.find({ type: 'Text', text: notice })).toBeUndefined()
    expect(seen.submissions).toEqual([])
    await pane.unmount()
  })
}

test('phase action queues like typed text while the agent is busy; active changes follow the state', async ($, on) => {
  const state = navigationState('en', null)
  const seen = world(on, JSON.stringify(state))
  await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
  const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await pane.press({ key: 'view-phase-3' })
  await $.turn.start({ text: 'Working', turnId: 'running' })
  await pane.press({ key: 'phase-action' })
  expect(seen.submissions).toEqual(['Start phase 3: Title 3.'])
  expect(seen.submissionRequests.map(({ text, origin }) => ({ text, origin }))).toEqual([
    { text: 'Start phase 3: Title 3.', origin: 'plugin' },
  ])
  // The mounted runner normalizes the event to wait:false, even when omitted.
  // Check the actual submission payload at the engine boundary: wait:false would
  // enter the running turn instead of scheduling a separate turn once idle.
  const requests: unknown[] = []
  const engine = { prompt: { submit: async (request: unknown) => { requests.push(request) } } } as unknown as EngineInterface
  await submitPhaseRequest(engine, 'Start phase 3: Title 3.')
  expect(requests).toEqual([{ text: 'Start phase 3: Title 3.' }])
  expect((await pane.find({ type: 'Text', text: /Item 3/ }))?.text).toContain('Item 3')
  seen.setFile(JSON.stringify({ ...state, phase: { ...navigationState('en').phase, status: 'in_progress' } }))
  await seen.clock.advance(3000)
  expect((await pane.find({ type: 'Text', text: /Item 1/ }))?.text).toContain('Item 1')
  expect(await pane.find({ type: 'Button', key: 'phase-action' })).toBeUndefined()
  await pane.unmount()
})


const REPORTS_ROOT = '/projects'
const reportSource = (slug = 'acme') => ({
  path: `${REPORTS_ROOT}/${slug}/mcp/ui_state.json`,
  env: { DRYSTONE_PROJECTS_DIR: REPORTS_ROOT, DRYSTONE_PROJECT: slug },
})
const listed = (name: string, kind: 'file' | 'dir' = 'file') => ({
  name, kind, size: 1, mtimeMs: 0, isLink: false,
})
const processExit = (exitCode: number) => ({
  exitCode, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false,
})

for (const language of ['en', 'es'] as const) {
  const label = language === 'es' ? 'Abrir último informe' : 'Open last report'
  const failed = language === 'es' ? 'No se pudo abrir el último informe.' : 'Could not open the last report.'

  test(`open last report shows only with a report and runs the CLI by argument (${language})`, async ($, on) => {
    let entries: ReturnType<typeof listed>[] = []
    const folders: string[] = []
    const runs: { argv: readonly string[] }[] = []
    on('fs.list', (_, e) => { folders.push(e.path); return { value: entries } })
    on('process.run', (_, e) => { runs.push(e); return { value: processExit(0) } })
    const seen = world(on, JSON.stringify(navigationState(language)), {}, reportSource())
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    expect(await pane.find({ type: 'Button', key: 'open-last-report' })).toBeUndefined()
    entries = [listed('notes.txt'), listed('folder.html', 'dir')]
    await seen.clock.advance(3000)
    expect(await pane.find({ type: 'Button', key: 'open-last-report' })).toBeUndefined()
    entries = [listed('report-2026-12-17-iam.html')]
    await seen.clock.advance(3000)
    expect((await pane.find({ type: 'Button', key: 'open-last-report' }))?.props.label).toBe(label)
    expect(folders).toContain(`${REPORTS_ROOT}/acme/reports`)
    await pane.press({ key: 'open-last-report' })
    expect(runs.map(run => run.argv)).toEqual([[
      'drystone', 'project', 'reports', 'acme', '--latest', '--projects-dir', REPORTS_ROOT,
    ]])
    expect(seen.toasts).toEqual([])
    await pane.unmount()
  })

  test(`open last report toasts when the CLI fails or cannot start (${language})`, async ($, on) => {
    let refuse = false
    on('fs.list', () => ({ value: [listed('report.html')] }))
    on('process.run', () => (refuse ? { deny: 'cannot start' } : { value: processExit(1) }))
    const seen = world(on, JSON.stringify(navigationState(language)), {}, reportSource())
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    await pane.press({ key: 'open-last-report' })
    refuse = true
    await pane.press({ key: 'open-last-report' })
    expect(seen.toasts).toEqual([
      { text: failed, timeoutMs: 8000 },
      { text: failed, timeoutMs: 8000 },
    ])
    await pane.unmount()
  })
}


for (const language of ['en', 'es'] as const) {
  test(`open last report needs the host projects folder; without it there is no button (${language})`, async ($, on) => {
    on('fs.list', () => ({ value: [listed('report.html')] }))
    const runs: unknown[] = []
    on('process.run', (_, e) => { runs.push(e); return { value: processExit(0) } })
    // No DRYSTONE_PROJECTS_DIR: the panel cannot name the folder the CLI must read.
    const seen = world(on, JSON.stringify(navigationState(language)), {}, {
      path: `${CWD}/mcp/ui_state.json`, env: { DRYSTONE_PROJECT: 'acme' },
    })
    await $.session.start({ cwd: CWD, surface: 'terminal', isInteractive: true })
    const pane = await $.ui.mount({ ...PANE, surface: 'terminal' })
    expect(await pane.find({ type: 'Button', key: 'open-last-report' })).toBeUndefined()
    expect(runs).toEqual([])
    expect(seen.toasts).toEqual([])
    await pane.unmount()
  })
}
