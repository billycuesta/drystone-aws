import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register, Timer } from 'claude-code'
import type {
  Annotations, BrowsePhase, ClientQuestion, Displayed, Finding, Item, ItemState, Phase, ProjectLanguage, Snapshot, TreatmentBasis, UiState,
} from '../types'
import { projectLanguage, strings, type ModStrings } from './i18n'

const STATE_FILE = 'mcp/ui_state.json'
const REPORTS_FOLDER = 'reports'
const SLUG_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/
const MAX_STATE_BYTES = 64 * 1024
const POLL_MS = 3000
const TOAST_MS = 8000
const PANE_ID = 'drystone'
const displayed = atom({ plugin: 'drystone-mod', key: 'displayed' } as const, null, {
  shape: 'ui-4',
})
const marker: Record<ItemState, string> = {
  addressed: '✓', in_progress: '●', pending: '○',
  blocked: '⊘', not_applicable: '⊘', revalidate: '○',
}

type MarkedPhase = Phase & { laterEvidence?: boolean; itemRefusals?: string[] }
type StatusUiState = UiState & {
  phase: MarkedPhase | null
  phases?: BrowsePhase[]
  phasesWithLaterEvidence?: string[]
  // Set when the presentation file could not be fully built and names only the active phase.
  partial?: boolean
}
type ModelFallback = { sessionId: string; original: string; fallback: string; category?: string }
type ParsedUiState = StatusUiState & { annotations: Annotations | null; modelFallback?: ModelFallback }
type DisplayedWithFallback = Displayed & { modelNotice?: string }

async function readDisplayed($: EngineInterface): Promise<DisplayedWithFallback | null> {
  return read($, displayed)
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined
}

function text(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  // The engine masks secrets; this reader strips terminal escapes, control and bidi characters.
  const clean = value
    .replace(/\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))/g, '')
    .replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, '')
    .trim()
  return Array.from(clean).slice(0, 120).join('') || undefined
}

function count(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined
}

function parseModelFallback(value: unknown, owner: unknown): ModelFallback | undefined {
  const data = record(value)
  const sessionId = text(owner)
  const original = text(data?.original_model)
  const fallback = text(data?.fallback_model)
  if (sessionId && original && fallback) {
    return { sessionId, original, fallback, category: text(data?.category) }
  }
}

function parseSnapshot(value: unknown): Snapshot | null {
  const data = record(value)
  const date = text(data?.date)
  const gaps = count(data?.gaps)
  return date && /^\d{4}-\d{2}-\d{2}$/.test(date) && gaps !== undefined ? { date, gaps } : null
}

function rows<T>(value: unknown, limit: number, parse: (row: unknown) => T | undefined): T[] {
  if (!Array.isArray(value)) return []
  return value.slice(0, limit).flatMap(row => {
    const parsed = parse(row)
    return parsed === undefined ? [] : [parsed]
  })
}

function liveCitationFields(value: unknown): { liveCitations?: string[] } {
  const liveCitations = rows(value, 3, raw => {
    const token = text(raw)
    return token && token === raw && /^\[\[file:live\/[A-Za-z0-9_-][A-Za-z0-9_.-]*\/run\.json\]\]$/.test(token)
      ? token : undefined
  })
  return liveCitations.length ? { liveCitations } : {}
}

function parseItem(value: unknown): Item | undefined {
  const data = record(value)
  const id = text(data?.id)
  const title = text(data?.title)
  const state = data?.state
  if (!id || !title || typeof data?.required !== 'boolean' ||
      typeof state !== 'string' || !Object.hasOwn(marker, state)) return undefined
  const basis = data.basis
  const treated = state === 'addressed' || state === 'not_applicable' || state === 'blocked'
  return {
    id, title, state: state as ItemState, required: data.required,
    ...(treated && typeof basis === 'string' && Object.hasOwn(strings('en').basis, basis)
      ? { basis: basis as TreatmentBasis, ...liveCitationFields(data.live_citations) } : {}),
  }
}

function parseFinding(value: unknown): Finding | undefined {
  const data = record(value)
  const id = text(data?.id)
  const title = text(data?.title)
  const severity = text(data?.severity)
  return id && title && severity ? { id, title, severity, ...liveCitationFields(data?.live_citations) } : undefined
}

function parseAcceptedFinding(value: unknown): Finding | undefined {
  const finding = parseFinding(value)
  const data = record(value)
  const basis = data?.basis
  return finding && (basis === 'evidence' || basis === 'auditor_declaration')
    ? { ...finding, basis, edited: data?.edited === true } : undefined
}

function parseDiscardedFinding(value: unknown): Finding | undefined {
  const finding = parseFinding(value)
  const reason = text(record(value)?.reason)
  return finding && reason ? { ...finding, reason } : undefined
}

function parseClientQuestion(value: unknown): ClientQuestion | undefined {
  const data = record(value)
  const id = text(data?.id)
  const question = text(data?.question)
  const unblocks = text(data?.unblocks)
  return id && question && unblocks ? { id, question, unblocks } : undefined
}

function parseAnnotations(value: unknown, itemRefusalLines: unknown): Annotations | null {
  const data = record(value)
  const turnId = text(data?.turn_id)
  const lines = rows(data?.lines, 5, text)
  // Item refusals have a persistent band line; do not cache them as transient notices.
  const tracked = new Set(rows(itemRefusalLines, 5, text))
  const rejections = rows(data?.rejections, 5, text).filter(line => !tracked.has(line))
  return turnId && (lines.length || rejections.length) ? { turnId, lines, rejections } : null
}

function parsePhase(value: unknown): MarkedPhase | null | undefined {
  if (value === null) return null
  const data = record(value)
  const id = text(data?.id)
  const title = text(data?.title)
  const resolved = count(data?.resolved)
  const total = count(data?.total)
  if (!id || !title || resolved === undefined || total === undefined || resolved > total) return undefined
  const status = data?.status
  const lastClosure = record(data?.last_closure)
  return {
    id, title, resolved, total, items: rows(data?.items, 30, parseItem),
    laterEvidence: data?.later_evidence === true,
    itemRefusals: rows(data?.item_refusals, 30, text),
    ...(status === 'closed' || status === 'in_progress' || status === 'not_started' ? { status } : {}),
    ...(lastClosure && Array.isArray(lastClosure.declared_limitations) ? {
      lastClosure: { declaredLimitations: rows(lastClosure.declared_limitations, 30, text) },
    } : {}),
  }
}

function parsePhases(value: unknown): BrowsePhase[] | undefined {
  if (!Array.isArray(value) || value.length !== 9) return undefined
  const phases: BrowsePhase[] = []
  for (let index = 0; index < 9; index++) {
    const data = record(value[index])
    const phase = parsePhase(value[index])
    const number = count(data?.number)
    if (!data || !phase || number !== index + 1 || phase.id !== `phase-${number}` ||
        !phase.status || typeof data.later_evidence !== 'boolean' ||
        !Array.isArray(data.items) || data.items.length > 30 ||
        phase.items.length !== data.items.length) return undefined
    if (data.prerequisite_met !== undefined && typeof data.prerequisite_met !== 'boolean') return undefined
    const progress = record(data.review_progress)
    const reviewed = count(progress?.reviewed)
    const reviewTotal = count(progress?.total)
    const pendingProposals = count(data.pending_proposals)
    const reference = record(data.framework_reference)
    const framework = text(reference?.framework)
    const version = text(reference?.version)
    phases.push({ ...phase, number, status: phase.status, prerequisiteMet: data.prerequisite_met as boolean | undefined,
      reviewAvailable: data.review_available === true,
      ...(reviewed !== undefined && reviewTotal !== undefined && reviewed <= reviewTotal
        ? { reviewProgress: { reviewed, total: reviewTotal } } : {}),
      pendingProposals,
      ...(framework && version ? { frameworkReference: { framework, version } } : {}),
    })
  }
  return phases
}

function itemLine({ state, id, title }: Item): string {
  return `${marker[state]} ${id} ${title}`
}

function paneItemLine(item: Item, copy: ModStrings): string {
  return `${itemLine(item)}${item.basis ? ` · ${copy.basis[item.basis]}` : ''}`
}

function compactItemLine({ id, state, basis }: Item, copy: ModStrings): string {
  return `${id}${marker[state]}${basis ? ` (${copy.basis[basis]})` : ''}`
}

function findingLine({ id, title, severity, basis, edited, reason }: Finding, copy: ModStrings): string {
  return [id, title, severity, basis && copy.basis[basis], edited && copy.edited, reason && copy.reason(reason)]
    .filter(Boolean).join(' · ')
}

function findingSections(state: UiState, copy: ModStrings) {
  const { findings, discardedFindings, findingsToRevalidate, findingsToRevalidateCount } = state
  const marked = findingsToRevalidate ?? []
  const count = Math.max(marked.length, findingsToRevalidateCount ?? 0)
  return {
    proposed: findings.filter(finding => !finding.basis),
    accepted: findings.filter(finding => finding.basis),
    discarded: discardedFindings ?? [],
    markedCount: count,
    revalidationLines: [
      ...marked.map(finding => findingLine(finding, copy)),
      ...(count > marked.length ? [copy.more(count - marked.length)] : []),
    ],
  }
}

const phaseNumber = (id: string) => id.replace(/^phase-/, '')

// Blocked means not started while its prerequisite (a full snapshot) is unmet.
const prerequisiteBlocked = (phase: BrowsePhase) =>
  phase.status === 'not_started' && phase.prerequisiteMet === false

// Expects the blocked phase numbers in ascending order and at least one of them.
function prerequisiteLine(numbers: number[], copy: ModStrings): string {
  const first = numbers[0]
  const last = numbers[numbers.length - 1]
  if (numbers.length === 1) return copy.phaseNeedsSnapshot(first)
  return last - first + 1 === numbers.length
    ? copy.phasesNeedSnapshot(first, last) : copy.markedPhasesNeedSnapshot
}

// Omitting wait schedules a new turn when idle; wait:false injects into a running turn.
export function submitPhaseRequest($: EngineInterface, prompt: string) {
  return $.prompt.submit({ text: prompt })
}

function statusLine(phase: MarkedPhase | null, copy: ModStrings): string {
  return [phase?.status && copy.phaseStatus[phase.status], phase?.laterEvidence && copy.laterEvidence]
    .filter(Boolean).join(' · ')
}

function markedPhaseIds({ phase, phasesWithLaterEvidence }: StatusUiState): string[] {
  return [...new Set([...(phasesWithLaterEvidence ?? []), ...(phase?.laterEvidence ? [phase.id] : [])])]
}

function otherMarksLine(state: StatusUiState, copy: ModStrings): string {
  const others = markedPhaseIds(state).filter(id => id !== state.phase?.id)
  return others.length ? copy.phasesWithLaterEvidence(others.map(phaseNumber).join(', ')) : ''
}

function closureLine(phase: Phase | null, copy: ModStrings): string | undefined {
  if (!phase?.lastClosure) return undefined
  return copy.closureLimitations(phase.lastClosure.declaredLimitations.join(', '))
}

function pendingRequired(phase: Phase | null): Item[] {
  // Match the progress engine: a limitation or not-applicable item is already treated.
  return phase?.items.filter(({ required, state }) => required && (
    state === 'pending' || state === 'in_progress' || state === 'revalidate'
  )) ?? []
}

function bandRefusals(phase: MarkedPhase | null): string[] {
  const lines = phase?.itemRefusals ?? []
  return lines.length ? [lines.join(' · ')] : []
}

function bandPending(phase: MarkedPhase | null, copy: ModStrings): string | undefined {
  if (!phase || phase.resolved === phase.total) return undefined
  const ids = pendingRequired(phase).map(item => item.id)
  return `${copy.pendingCount(phase.total - phase.resolved)}${ids.length ? ` (${ids.join(', ')})` : ''}`
}

function phaseLine(state: StatusUiState, copy: ModStrings, pending?: string): string {
  const { phase, snapshot } = state
  return [
    phase ? `${copy.phase(phaseNumber(phase.id))} · ${phase.title}` : copy.noPhase,
    statusLine(phase, copy), otherMarksLine(state, copy),
    phase && !state.partial && copy.requiredProgress(phase.resolved, phase.total), pending,
    snapshot && copy.snapshot(snapshot.date, snapshot.gaps),
  ].filter(Boolean).join(' · ')
}

// Only listing: the report files are not read. Any failure means no button.
async function hasReports($: EngineInterface, projectDir: string): Promise<boolean> {
  try {
    const entries = await $.fs.list(`${projectDir}/${REPORTS_FOLDER}`)
    return Array.isArray(entries) &&
      entries.some(entry => entry.kind === 'file' && entry.name.endsWith('.html'))
  } catch {
    return false
  }
}

// The argument vector goes to the process API as it is: no shell, nothing interpolated.
// The same projects folder the panel listed is passed explicitly, so both read one place.
async function openLastReport($: EngineInterface, copy: ModStrings): Promise<void> {
  const slug = await $.env.get('DRYSTONE_PROJECT').catch(() => undefined)
  const projectsDir = await $.env.get('DRYSTONE_PROJECTS_DIR').catch(() => undefined)
  if (slug === undefined || slug.length > 64 || !SLUG_PATTERN.test(slug) ||
      projectsDir === undefined || !projectsDir.startsWith('/')) {
    $.ui.toast(copy.openReportFailed, { timeoutMs: TOAST_MS })
    return
  }
  const result = await $.process.run(
    ['drystone', 'project', 'reports', slug, '--latest', '--projects-dir', projectsDir],
    { timeoutMs: 15000 },
  ).catch(() => undefined)
  if (result?.exitCode !== 0) $.ui.toast(copy.openReportFailed, { timeoutMs: TOAST_MS })
}

async function readState($: EngineInterface, cwd?: string): Promise<ParsedUiState | undefined> {
  try {
    const projectsDir = await $.env.get('DRYSTONE_PROJECTS_DIR').catch(() => undefined)
    const slug = await $.env.get('DRYSTONE_PROJECT').catch(() => undefined)
    let statePath: string
    let projectDir: string
    // Set only when the host names the projects folder; the button needs it.
    let projectsRoot: string | undefined
    if (projectsDir !== undefined && slug !== undefined) {
      if (!projectsDir.startsWith('/') || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug) || slug.length > 64) return undefined
      const root = await $.fs.stat(projectsDir, { resolve: true })
      if (root.kind !== 'dir' || !root.realPath) return undefined
      const projectPath = `${root.realPath.replace(/\/$/, '')}/${slug}`
      const project = await $.fs.stat(`${projectsDir.replace(/\/$/, '')}/${slug}`, { resolve: true })
      if (project.kind !== 'dir' || project.isLink || project.realPath !== projectPath) return undefined
      statePath = `${projectPath}/${STATE_FILE}`
      projectDir = projectPath
      projectsRoot = projectsDir
      const state = await $.fs.stat(`${projectsDir.replace(/\/$/, '')}/${slug}/${STATE_FILE}`, { resolve: true })
      if (state.kind !== 'file' || state.realPath !== statePath) return undefined
    } else {
      const root = cwd ?? await $.session.cwd()
      if (!root) return undefined
      projectDir = root.replace(/\/$/, '')
      statePath = `${projectDir}/${STATE_FILE}`
    }
    const raw = await $.fs.read(statePath, { length: MAX_STATE_BYTES })
    const state = record(JSON.parse(raw))
    if (state?.version !== 1) return undefined
    const project = record(state.project)
    const name = text(project?.name)
    const accountId = text(project?.account_id)
    const phase = parsePhase(state.phase)
    if (!name || !accountId || phase === undefined) return undefined
    const openClientQuestions = rows(state.open_client_questions, 20, parseClientQuestion)
    const findingsToRevalidate = rows(state.findings_to_revalidate, 20, row =>
      parseAcceptedFinding(row) ?? parseFinding(row))
    return {
      project: { name, accountId, language: projectLanguage(project?.language) },
      phase, phases: parsePhases(state.phases), snapshot: parseSnapshot(state.snapshot),
      partial: state.state_partial === true,
      phasesWithLaterEvidence: rows(state.phases_with_later_evidence, 9, row => {
        const id = text(row)
        return id && /^phase-[1-9]\d*$/.test(id) ? id : undefined
      }),
      findings: [
        ...rows(state.proposed_findings, 20, parseFinding),
        ...rows(state.accepted_findings, 20, parseAcceptedFinding),
      ],
      discardedFindings: rows(state.discarded_findings, 20, parseDiscardedFinding),
      findingsToRevalidate,
      findingsToRevalidateCount: count(state.findings_to_revalidate_count),
      openClientQuestions,
      openClientQuestionCount: Math.max(openClientQuestions.length, count(state.open_client_question_count) ?? 0),
      annotations: parseAnnotations(state.last_annotations, state.last_item_refusals),
      modelFallback: parseModelFallback(state.model_fallback, state.model_fallback_session_id),
      pendingTurnCount: count(state.pending_turn_count) ?? 0,
      reportsAvailable: projectsRoot !== undefined && await hasReports($, projectDir),
    }
  } catch {
    return undefined
  }
}

function phaseAnswer(state: StatusUiState, copy: ModStrings): string {
  const items = state.phase?.items ?? []
  return [phaseLine(state, copy), closureLine(state.phase, copy), ...items.map(item =>
    `${itemLine(item)}${item.required ? '' : copy.optionalSuffix}`,
  )].filter(Boolean).join('\n')
}

function pendingAnswer(state: StatusUiState, copy: ModStrings): string {
  const required = pendingRequired(state.phase)
  const marked = markedPhaseIds(state)
  const { proposed, accepted, discarded, revalidationLines } = findingSections(state, copy)
  const line = (finding: Finding) => findingLine(finding, copy)
  return [
    copy.pendingRequired, ...(required.length ? required.map(itemLine) : [copy.none]),
    '', copy.proposedFindings, ...(proposed.length ? proposed.map(line) : [copy.none]),
    ...(revalidationLines.length ? ['', copy.findingsToRevalidate, ...revalidationLines] : []),
    ...(accepted.length ? ['', copy.acceptedFindings, ...accepted.map(line)] : []),
    ...(discarded.length ? ['', copy.discardedFindings, ...discarded.map(line)] : []),
    ...(state.openClientQuestionCount ? [
      '', copy.openQuestions,
      ...state.openClientQuestions.map(({ question, unblocks }) => `${unblocks} · ${question}`),
      ...(state.openClientQuestionCount > state.openClientQuestions.length
        ? [copy.more(state.openClientQuestionCount - state.openClientQuestions.length)] : []),
    ] : []),
    ...(marked.length ? ['', ...marked.map(id => `${copy.phase(phaseNumber(id))} · ${copy.laterEvidence}`)] : []),
  ].join('\n')
}

function summaryAnswer({ phase }: UiState, copy: ModStrings): string {
  if (!phase) return copy.noPhase
  if (!phase.items.length) return copy.emptyPhase
  const { columns } = copy
  const table = [columns, ...phase.items.map(item => [
    item.id, copy.itemState[item.state], item.required ? copy.required : copy.optional, item.title,
  ])]
  const widths = columns.map((_, column) => Math.max(...table.map(row => row[column]?.length ?? 0)))
  return table.map(row => row.map((cell, column) => {
    const value = cell.replaceAll('│', '|')
    return column === columns.length - 1 ? value : value.padEnd(widths[column] ?? 0)
  }).join(' │ ')).join('\n')
}

async function answer($: EngineInterface, format: (state: StatusUiState, copy: ModStrings) => string) {
  const state = await readState($)
  const copy = strings(state?.project.language ?? 'en')
  return { text: state ? format(state, copy) : copy.noSession, isTextDisplayOnly: true } as const
}

// Half blocks encode two pixel rows per terminal row. Keep the original four tiers.
// The compact tier is the largest: the full 82-column tier read too large on entry.
const WORDMARKS = [
  {
    lines: [
      '▄████▄  ▄█████▄ ██  ██ ▄█████▄ ██████ ▄█████▄ ██▄  ██ ▄█████',
      '██  ▀█▄ ██  ▄█▀ ██▄▄██ ██   ▀▀   ██   ██   ██ ████▄██ ██  ▀▀',
      '██   ██ █████▀   ▀██▀  ▀█████▄   ██   ██   ██ ██ ▀███ █████',
      '██  ▄█▀ ██ ▀██▄   ██   ▄▄   ██   ██   ██   ██ ██   ██ ██  ▄▄',
      '█████▀  ██   ██   ██   ▀█████▀   ██   ▀█████▀ ██   ██ ▀████▀',
    ],
    subtitle: (tagline: string) => `━━━  ${tagline}  ━━━`,
  },
  {
    lines: [
      '████▄ ████▄ ██ ██ ▄████ █████ ▄███▄ ██▄ ██ █████',
      '██ ██ ██▄██ ▀███▀ ██▄▄   ███  ██ ██ ██████ ██▄▄',
      '██ ██ ██▀█▄  ███   ▀▀██  ███  ██ ██ ██ ▀██ ██▀▀',
      '████▀ ██ ██  ███  ████▀  ███  ▀███▀ ██  ██ █████',
    ],
    subtitle: (tagline: string) => `━━  ${tagline}  ━━`,
  },
  {
    lines: [
      '███▄ ███▄ █  █ ▄█▀▀ ████ ▄██▄ █▄ █ ██▀▀',
      '██ █ ██▄▀ ▀██▀  ▀█▄  ██  ██ █ █▀██ ██▀',
      '███▀ ██ █  ██  ▄▄█▀  ██  ▀██▀ █  █ ██▄▄',
    ],
    subtitle: (tagline: string) => `━ ${tagline} ━`,
  },
].map(mark => ({ ...mark, width: Math.max(...mark.lines.map(line => line.length)) }))

const ORANGE_STOPS = [[255, 106, 0], [247, 147, 26], [255, 179, 71]] as const
function gradientColor(step: number, steps: number): `#${string}` {
  const position = steps > 1 ? 2 * step / (steps - 1) : 0
  const [left, right, fraction] = position < 1
    ? [ORANGE_STOPS[0], ORANGE_STOPS[1], position] as const
    : [ORANGE_STOPS[1], ORANGE_STOPS[2], position - 1] as const
  const hex = (i: 0 | 1 | 2) => Math.round(left[i] + (right[i] - left[i]) * fraction)
    .toString(16).padStart(2, '0').toUpperCase()
  return `#${hex(0)}${hex(1)}${hex(2)}`
}

// Match the middle row of the welcome wordmark's gradient.
const PANE_BUTTON_COLOR = gradientColor(1, 3)
const TAGLINE_COLOR = '#BB9AF7'

type Runtime = {
  timer?: Timer
  ended?: boolean
  refreshing?: boolean
  fingerprint: string
  commandLanguage?: ProjectLanguage
  manuallyHidden?: boolean
  togglingPane?: boolean
  personClosingPane?: boolean
  lastTurn?: string
  pendingTurnCount?: number
  notice?: Annotations
  modelFallback?: ModelFallback
  noticeAtTurnStart?: { turnId: string; notice: Annotations }
  lastActivePhase?: string | null
  viewedPhase?: string | null
}

async function hostPane($: EngineInterface) {
  return (await $.ui.panes()).find(pane => pane.id === PANE_ID)
}

function canAutoOpen(runtime: Runtime): boolean {
  return !runtime.ended && !runtime.manuallyHidden && !runtime.togglingPane && !runtime.personClosingPane
}

async function openPane($: EngineInterface): Promise<void> {
  try {
    // Inline needs one checklist row; the dock ignores rows.
    await $.ui.open({ id: PANE_ID, title: 'Drystone', rows: 1 })
  } catch {
    // A refused UI operation cannot affect the audit.
  } finally {
    $.ui.invalidate('ui.render')
  }
}

async function togglePane($: EngineInterface, runtime: Runtime, hide: boolean): Promise<void> {
  if (runtime.ended || runtime.togglingPane || runtime.personClosingPane || runtime.fingerprint === 'null') return
  runtime.togglingPane = true
  try {
    if (hide) {
      await $.ui.close({ id: PANE_ID })
      // Close can settle successfully even if a downstream hook kept the pane.
      if (!await hostPane($)) runtime.manuallyHidden = true
      $.ui.invalidate('ui.render')
    } else {
      runtime.manuallyHidden = false
      await openPane($)
    }
  } catch {
    // A refusal leaves the label based on the host's state, not the request.
  } finally {
    runtime.togglingPane = false
  }
}

async function syncCommands($: EngineInterface, runtime: Runtime, language: ProjectLanguage): Promise<void> {
  if (runtime.ended || runtime.commandLanguage === language) return
  const { commands } = strings(language)
  runtime.commandLanguage = undefined
  let refused = false
  // A refusal must not stop other commands or the UI; retry on the next refresh.
  const onRefused = () => { refused = true }
  // Register replaces a same-named command in place, including its typeahead description.
  await $.command.register({ name: 'phase', description: commands.phase }).catch(onRefused)
  if (runtime.ended) return
  await $.command.register({ name: 'pending', description: commands.pending }).catch(onRefused)
  if (runtime.ended) return
  await $.command.register({ name: 'summary', description: commands.summary }).catch(onRefused)
  if (!refused) runtime.commandLanguage = language
}

async function refresh(
  $: EngineInterface,
  runtime: Runtime,
  { initialCwd, openRequested = false }: { initialCwd?: string; openRequested?: boolean } = {},
): Promise<void> {
  if (runtime.refreshing || runtime.ended) return
  runtime.refreshing = true
  try {
    const state = await readState($, initialCwd)
    if (runtime.ended) return
    if (state) {
      const active = state.phase?.id ?? null
      if (runtime.lastActivePhase !== active) {
        runtime.viewedPhase = active
        runtime.lastActivePhase = active
      }
    }
    const language = state?.project.language ?? 'en'
    await syncCommands($, runtime, language)
    if (runtime.ended) return
    const copy = strings(language)
    if (state && initialCwd !== undefined) runtime.lastTurn = state.annotations?.turnId
    const annotations = state?.annotations
    const newNotice = annotations && annotations.turnId !== runtime.lastTurn
    if (newNotice) {
      runtime.lastTurn = annotations.turnId
      runtime.notice = annotations
    }
    const newPendingNotice = state && state.pendingTurnCount > (runtime.pendingTurnCount ?? 0)
    if (state) runtime.pendingTurnCount = state.pendingTurnCount
    const notice = runtime.notice ? [
      ...(runtime.notice.lines.length ? [copy.recorded(runtime.notice.lines.join(' · '))] : []),
      ...(runtime.notice.rejections.length ? [copy.notRecorded(runtime.notice.rejections.join(' · '))] : []),
    ].join('\n') : null
    let modelNotice: string | undefined
    if (state && (state.modelFallback || runtime.modelFallback)) {
      // The project file is shared across launches; display only this session's fallback.
      const sessionId = await $.session.id().catch(() => undefined)
      if (runtime.ended) return
      if (state.modelFallback && state.modelFallback.sessionId === sessionId) {
        runtime.modelFallback = state.modelFallback
      }
      if (runtime.modelFallback && runtime.modelFallback.sessionId === sessionId) {
        const { original, fallback, category } = runtime.modelFallback
        modelNotice = copy.modelFallback(original, fallback, category)
      }
    }
    const view = state ? { state, notice, modelNotice } : null
    const wasActive = runtime.fingerprint !== 'null'
    const nextFingerprint = JSON.stringify(view)
    if (nextFingerprint !== runtime.fingerprint) {
      await update($, displayed, () => view)
      runtime.fingerprint = nextFingerprint
    }
    if (!state) {
      if (wasActive && !runtime.manuallyHidden) await $.ui.close({ id: PANE_ID }).catch(() => {})
      return
    }
    if ((!wasActive || openRequested) && canAutoOpen(runtime)) await openPane($)
    if (runtime.ended) return
    // The Stop hook starts extraction in the background; turn.complete alone can miss its write.
    runtime.timer ??= $.clock.every(POLL_MS, () => { void refresh($, runtime) })
    const toast = [
      newPendingNotice && copy.pendingTurns(state.pendingTurnCount),
      newNotice && notice,
    ].filter(Boolean).join('\n')
    if (toast) $.ui.toast(toast, { timeoutMs: TOAST_MS })
  } catch {
    // A refused UI operation (or losing the UI) cannot affect the audit.
  } finally {
    runtime.refreshing = false
  }
}

export const register: Register = on => {
  const runtime: Runtime = { fingerprint: 'null' }

  on('session.start', async ($, e, next) => {
    await refresh($, runtime, { initialCwd: e.cwd })
    return next(e)
  })

  on('session.end', ($, e, next) => {
    runtime.ended = true
    runtime.timer?.cancel()
    runtime.timer = undefined
    return next(e)
  })

  on('ui.close', { id: PANE_ID }, async ($, e, next) => {
    if (e.origin.kind !== 'person' || runtime.ended) return next(e)
    runtime.personClosingPane = true
    try {
      const result = await next(e)
      const pane = 'deny' in result ? null : await hostPane($).catch(() => null)
      if (pane === undefined) {
        runtime.manuallyHidden = true
        $.ui.invalidate('ui.render')
      }
      return result
    } finally {
      runtime.personClosingPane = false
    }
  })

  on('prompt.submit', async ($, e, next) => {
    // A direct gesture lets the surface seat a pane that startup left waiting.
    if (e.origin.kind === 'composer' && !e.isMeta && !e.wait && e.turnId === undefined &&
        runtime.fingerprint !== 'null' && canAutoOpen(runtime)) {
      const pane = await hostPane($).catch(() => undefined)
      if (pane && !pane.isPlaced && runtime.fingerprint !== 'null' && canAutoOpen(runtime)) await openPane($)
    }
    return next(e)
  })

  on('turn.start', ($, e, next) => {
    if (e.agentId === undefined) {
      runtime.noticeAtTurnStart = runtime.notice ? { turnId: e.turnId, notice: runtime.notice } : undefined
    }
    return next(e)
  })

  on('turn.complete', async ($, e, next) => {
    if (e.agentId === undefined) {
      // A notice discovered during this turn is new and must not expire with it.
      const previous = runtime.noticeAtTurnStart
      if (previous?.turnId === e.turnId) {
        if (previous.notice === runtime.notice) runtime.notice = undefined
        runtime.noticeAtTurnStart = undefined
      }
      await refresh($, runtime)
    }
    return next(e)
  })

  on('ui.render', { component: 'Welcome' }, async ($, e, next) => {
    // Welcome can paint before session.start; the display cwd may be abbreviated.
    if (!e.props.isLive || runtime.ended) return next(e)
    const state = await readState($)
    if (!state) return next(e)
    const { tagline } = strings(state.project.language)
    const { Box, Text } = $.ui.resolve(e)
    const columns = e.viewport?.columns
    const mark = WORDMARKS.find(candidate => candidate.width <= (columns ?? 0))
    const name = 'DRYSTONE'
    const width = mark?.width ?? name.length
    const span = columns ?? width
    const spaced = tagline.split(' ').map(word => [...word].join(' ')).join('   ')
    const subtitle = [mark?.subtitle(spaced), mark?.subtitle(tagline), tagline]
      .find(line => line && line.length <= span)
    // Centre every row in the transcript width, counting visible cells.
    const pad = (cells: number) => ' '.repeat(Math.max(0, Math.floor((span - cells) / 2)))
    const left = pad(width)
    const center = (line: string) => pad([...line].length) + line
    const lines = mark?.lines ?? [name]
    const info = [`Claude Code v${text(e.props.version) ?? ''}`, text(e.props.model), text(e.props.cwd)]
      .filter(Boolean).join(' · ')
    // Replacing (rather than rewriting) Welcome lets the engine append required notices.
    return (
      <Box flexDirection="column">
        {lines.map((line, index) => (
          // Vertical gradient: one solid colour per row, top to bottom.
          <Box key={`wordmark-${index}`}>
            <Text color={gradientColor(index, lines.length)} wrap="clip">{left + line}</Text>
          </Box>
        ))}
        {subtitle && <Box height={1} />}
        {subtitle && <Text color={TAGLINE_COLOR} wrap="clip">{center(subtitle)}</Text>}
        <Text color="#565F89" wrap="truncate-end">{center(info)}</Text>
      </Box>
    )
  })

  on('ui.render', { component: 'AbovePrompt' }, async ($, e, next) => {
    if (e.props.hasSurvey) return next(e)
    const view = await readDisplayed($)
    const { maxRows } = e.props
    if (!view || maxRows < 1) return next(e)
    const { state, notice, modelNotice } = view
    const { Box, Text, Button } = $.ui.resolve(e)
    const { name, accountId, language } = state.project
    const copy = strings(language)
    const noticeLines = [
      ...bandRefusals(state.phase),
      ...(state.partial ? [copy.statePartial] : []),
      ...(state.pendingTurnCount > 0 ? [copy.pendingTurns(state.pendingTurnCount)] : []),
      ...(notice?.split('\n') ?? []),
      ...(modelNotice ? [modelNotice] : []),
    ]
    const rowsForState = maxRows - noticeLines.length
    const pending = state.partial ? undefined : bandPending(state.phase, copy)
    const summary = phaseLine(state, copy, pending)
    // The terminal shows $.ui.status as a pinned engine notification with an icon.
    const lines = noticeLines.slice(0, maxRows).map((line, index) => (
      <Text key={`notice-${index}`} bold wrap="truncate-end">{line}</Text>
    ))
    // If notices take all the rows, keep them and share the last one with the control.
    const statusIndex = rowsForState > 0 ? lines.length : lines.length - 1
    if (rowsForState > 0) lines.push(
      <Text key="summary" bold={pending ? true : undefined} wrap="truncate-end">
        {rowsForState === 1 ? `${name} · ${summary}` : summary}
      </Text>,
    )
    if (rowsForState > 1) lines.push(<Text key="project" color={TAGLINE_COLOR} wrap="truncate-end">{`${name} · ${accountId}`}</Text>)

    // Ask the host on redraw: a pending pane may seat itself when the terminal widens.
    const pane = runtime.ended ? null : await hostPane($).catch(() => null)
    if (pane !== null) {
      const visible = Boolean(pane?.isPlaced && pane.isShown)
      const paneLabel = visible ? copy.hidePane : copy.showPane
      lines[statusIndex] = (
        <Box flexDirection="row" gap={1}>
          <Box flexShrink={0}>
            <Button key="pane-visibility" label={paneLabel} plain onPress={() => togglePane($, runtime, visible)}>
              <Text color={PANE_BUTTON_COLOR}>{`[ ${paneLabel} ]`}</Text>
            </Button>
          </Box>
          <Box flexGrow={1} flexShrink={1} minWidth={0}>{lines[statusIndex]}</Box>
        </Box>
      )
    }
    return <Box flexDirection="column">{lines}</Box>
  })

  on('ui.render', { component: 'Pane', requestId: PANE_ID }, async ($, e, next) => {
    const view = await readDisplayed($)
    if (!view || runtime.ended) return next(e)
    const { state, modelNotice } = view
    const { Box, Text, Button } = $.ui.resolve(e)
    const copy = strings(state.project.language)
    const { proposed, accepted, discarded, markedCount, revalidationLines } = findingSections(state, copy)
    const phases = state.phases
    const viewed = phases && runtime.viewedPhase
      ? phases.find(phase => phase.id === runtime.viewedPhase) : undefined
    const browsing = phases !== undefined
    const listed = browsing && !viewed
    const prerequisiteWarning = `⚠ ${copy.needsFullSnapshot}`
    const blockedNumbers = listed
      ? (phases ?? []).filter(prerequisiteBlocked).map(phase => phase.number).sort((a, b) => a - b)
      : []
    // The full active-phase block carries treatment basis, live citations and closure limits.
    // The catalog entry is intentionally smaller and is only for browsing other phases.
    const selected = browsing ? viewed
      ? viewed.id === state.phase?.id ? state.phase : viewed
      : null : state.phase
    const citationRows = [...new Set([
      ...(state.phase?.items ?? []), ...state.findings,
      ...(state.findingsToRevalidate ?? []), ...(state.discardedFindings ?? []),
    ].flatMap(({ id, liveCitations }) => (liveCitations ?? []).map(token => `${id} · ${token}`)))]
      .map(line => <Text key={line} wrap="wrap">{line}</Text>)
    const status = statusLine(selected, copy)
    const otherMarks = otherMarksLine(state, copy)
    const limits = closureLine(selected, copy)
    const reference = browsing && viewed?.frameworkReference
      ? `${copy.frameworkReference}: ${viewed.frameworkReference.framework} · ${viewed.frameworkReference.version}`
      : undefined
    const questions = state.openClientQuestionCount
      ? `${copy.openQuestions}: ${state.openClientQuestionCount}` : undefined
    if (e.props.placement === 'inline' || e.props.placement === 'widget') {
      const checklist = state.phase?.items.map(item => compactItemLine(item, copy)).join(' ')
      const counts = state.phase ? [
        `${copy.proposedFindings}: ${proposed.length}`, accepted.length && `${copy.accepted}: ${accepted.length}`,
        markedCount && `${copy.toRevalidate}: ${markedCount}`, discarded.length && `${copy.discarded}: ${discarded.length}`,
      ].filter(Boolean).join(' · ') : ''
      const summary = [statusLine(state.phase, copy), otherMarks, closureLine(state.phase, copy), reference, questions, counts, state.phase ? checklist || copy.noItems : copy.noPhase].filter(Boolean).join(' · ')
      return (
        <Box flexDirection="column">
          {modelNotice && <Text bold wrap="truncate-end">{modelNotice}</Text>}
          <Text wrap="truncate-end">{summary}</Text>
          {citationRows}
        </Box>
      )
    }
    return (
      <Box flexDirection="column">
        {modelNotice && <Text bold wrap="wrap">{modelNotice}</Text>}
        {status && <Text>{status}</Text>}
        {otherMarks && <Text>{otherMarks}</Text>}
        {state.reportsAvailable === true && (
          <Button key="open-last-report" label={copy.openLastReport} plain onPress={() => {
            void openLastReport($, copy)
          }} />
        )}
        {limits && <Text>{limits}</Text>}
        {reference && <Text>{reference}</Text>}
        {questions && <Text>{questions}</Text>}
        {browsing && viewed && <Button key="phase-list" label={copy.upPhases} plain onPress={() => {
          runtime.viewedPhase = null
          $.ui.invalidate('ui.render')
        }} />}
        {browsing && viewed && state.phase && viewed.id !== state.phase.id && (
          <>
            <Text>{copy.viewingPhase(viewed.number, phaseNumber(state.phase.id))}</Text>
            <Button key="back-active-phase" label={copy.backToActive} plain onPress={() => {
              runtime.viewedPhase = state.phase?.id ?? null
              $.ui.invalidate('ui.render')
            }} />
          </>
        )}
        {browsing && viewed && viewed.id !== state.phase?.id && (
          viewed.status === 'not_started' && viewed.prerequisiteMet === false
            ? <Text color="red">{prerequisiteWarning}</Text>
            : <Button key="phase-action" label={copy.phaseAction[viewed.status]} plain onPress={() =>
              submitPhaseRequest($, copy.phasePrompt[viewed.status](viewed.number, viewed.title))
            } />
        )}
        {browsing && viewed && viewed.status !== 'closed' && (
          viewed.reviewAvailable === true
            ? <Button key="automatic-phase-review" label={copy.automaticReview} plain onPress={() =>
              submitPhaseRequest($, copy.reviewPrompt(viewed.number, viewed.title))
            } />
            : viewed.prerequisiteMet === false && viewed.status !== 'not_started'
              ? <Text color="red">{prerequisiteWarning}</Text> : null
        )}
        {browsing && viewed?.reviewProgress && <Text>{copy.reviewProgress(
          viewed.reviewProgress.reviewed, viewed.reviewProgress.total, viewed.pendingProposals ?? 0,
        )}</Text>}
        {blockedNumbers.length > 0 && (
          <Text color="red">{`⚠ ${prerequisiteLine(blockedNumbers, copy)}`}</Text>
        )}
        {listed && phases?.map(phase => {
          const summary = [
            copy.phase(String(phase.number)), phase.title, copy.phaseStatus[phase.status],
            copy.requiredProgress(phase.resolved, phase.total),
            ...(phase.laterEvidence ? [copy.laterEvidence] : []),
            ...(phase.id === state.phase?.id ? [copy.activePhase] : []),
          ].join(' · ')
          const blocked = prerequisiteBlocked(phase)
          return (
            <Button
              key={`view-${phase.id}`}
              label={blocked ? `${summary} · ${copy.blockedPhase}` : summary}
              plain
              onPress={() => {
                runtime.viewedPhase = phase.id
                $.ui.invalidate('ui.render')
              }}
            >
              {blocked && `${summary} · `}
              {blocked && <Text color="red">⚠</Text>}
            </Button>
          )
        })}
        {selected ? selected.items.map(item => item.required ? (
          <Box key={`item-${item.id}`}><Text>{paneItemLine(item, copy)}</Text></Box>
        ) : (
          <Box key={`item-${item.id}`} flexDirection="row" flexWrap="wrap">
            <Box flexShrink={1} minWidth={0}>
              <Text wrap="wrap">{paneItemLine(item, copy)}</Text>
            </Box>
            <Box mono flexShrink={0} width={Math.min(copy.optionalSuffix.length, e.props.bodyColumns)}>
              <Text wrap="clip">{copy.optionalSuffix}</Text>
            </Box>
          </Box>
        )) : !listed && <Text>{copy.noPhase}</Text>}
        {state.phase && proposed.length > 0 && <Text>{copy.proposedFindings}</Text>}
        {state.phase && proposed.map(finding => <Text>{findingLine(finding, copy)}</Text>)}
        {revalidationLines.length > 0 && <Text>{copy.findingsToRevalidate}</Text>}
        {revalidationLines.map(line => <Text>{line}</Text>)}
        {accepted.length > 0 && <Text>{copy.acceptedFindings}</Text>}
        {accepted.map(finding => <Text>{findingLine(finding, copy)}</Text>)}
        {discarded.length > 0 && <Text>{copy.discardedFindings}</Text>}
        {discarded.map(finding => <Text>{findingLine(finding, copy)}</Text>)}
        {citationRows}
      </Box>
    )
  })

  on('command.run', { command: 'phase' }, async ($, e) => {
    if (e.origin.kind === 'composer') await refresh($, runtime, { openRequested: true })
    return answer($, phaseAnswer)
  })
  on('command.run', { command: 'pending' }, $ => answer($, pendingAnswer))
  on('command.run', { command: 'summary' }, $ => answer($, summaryAnswer))
}
