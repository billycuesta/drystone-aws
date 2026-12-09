import type { ItemState, Phase, ProjectLanguage, TreatmentBasis } from '../types'

const en = {
  tagline: 'AI ASSISTED AUDIT',
  showPane: 'Show pane',
  hidePane: 'Hide pane',
  commands: {
    phase: 'Shows the current phase and opens the Drystone pane.',
    pending: 'Shows pending required items, findings, open client questions, and phases with later evidence.',
    summary: 'Shows the phase item table.',
  },
  basis: {
    evidence: 'evidence',
    auditor_declaration: 'auditor declaration',
    not_applicable: 'not applicable',
    limitation: 'limitation',
  } satisfies Record<TreatmentBasis, string>,
  itemState: {
    addressed: 'Addressed', in_progress: 'In progress', pending: 'Pending',
    blocked: 'Blocked', not_applicable: 'Not applicable', revalidate: 'To revalidate',
  } satisfies Record<ItemState, string>,
  phaseStatus: {
    not_started: 'Not started', in_progress: 'In progress', closed: 'Closed',
  } satisfies Record<NonNullable<Phase['status']>, string>,
  laterEvidence: 'with later evidence',
  phasesWithLaterEvidence: (ids: string) => `Phases with later evidence: ${ids}`,
  phase: (number: string) => `Phase ${number}`,
  noPhase: 'No active phase',
  requiredProgress: (resolved: number, total: number) => `${resolved}/${total} required`,
  pendingCount: (count: number) => `${count} pending`,
  snapshot: (date: string, gaps: number) => `snapshot ${date} · ${gaps} ${gaps === 1 ? 'gap' : 'gaps'}`,
  closureLimitations: (limits: string) => `Limitations from the last closure: ${limits || 'none'}`,
  modelFallback: (original: string, fallback: string, category?: string) =>
    `Safeguard fallback: ${original} → ${fallback} · category: ${category ?? 'unknown'}`,
  recorded: (lines: string) => `Recorded: ${lines}`,
  notRecorded: (rejections: string) => `Not recorded: ${rejections}`,
  pendingTurns: (count: number) => count === 1
    ? 'Could not record one turn yet. It will be retried.'
    : `Could not record ${count} turns yet. They will be retried.`,
  pendingRequired: 'Pending required items',
  none: 'None.',
  proposedFindings: 'Proposed findings',
  acceptedFindings: 'Accepted findings',
  discardedFindings: 'Discarded findings',
  findingsToRevalidate: 'Findings to revalidate',
  accepted: 'Accepted',
  discarded: 'Discarded',
  toRevalidate: 'To revalidate',
  edited: 'edited',
  reason: (reason: string) => `Reason: ${reason}`,
  more: (count: number) => `… and ${count} more.`,
  openQuestions: 'Open client questions',
  noItems: 'No items',
  emptyPhase: 'There are no items in this phase.',
  columns: ['ID', 'State', 'Requirement', 'Item'],
  required: 'Required',
  optional: 'Optional',
  optionalSuffix: ' · optional',
  noSession: 'No Drystone session',
}

export type ModStrings = typeof en

const es: ModStrings = {
  tagline: 'AUDITORÍA ASISTIDA POR IA',
  showPane: 'Mostrar panel',
  hidePane: 'Ocultar panel',
  commands: {
    phase: 'Muestra la fase actual y abre el panel de Drystone.',
    pending: 'Muestra obligatorios pendientes, hallazgos, preguntas abiertas al cliente y fases con evidencia posterior.',
    summary: 'Muestra la tabla de elementos de la fase.',
  },
  basis: {
    evidence: 'evidencia',
    auditor_declaration: 'declaración del auditor',
    not_applicable: 'no aplica',
    limitation: 'limitación',
  },
  itemState: {
    addressed: 'Atendido', in_progress: 'En curso', pending: 'Pendiente',
    blocked: 'Bloqueado', not_applicable: 'No aplicable', revalidate: 'Por revalidar',
  },
  phaseStatus: { not_started: 'Sin iniciar', in_progress: 'En curso', closed: 'Cerrada' },
  laterEvidence: 'con evidencia posterior',
  phasesWithLaterEvidence: (ids: string) => `Fases con evidencia posterior: ${ids}`,
  phase: (number: string) => `Fase ${number}`,
  noPhase: 'Sin fase activa',
  requiredProgress: (resolved: number, total: number) => `${resolved}/${total} obligatorios`,
  pendingCount: (count: number) => `${count} ${count === 1 ? 'pendiente' : 'pendientes'}`,
  snapshot: (date: string, gaps: number) => `foto ${date} · ${gaps} ${gaps === 1 ? 'hueco' : 'huecos'}`,
  closureLimitations: (limits: string) => `Limitaciones del último cierre: ${limits || 'ninguna'}`,
  modelFallback: (original: string, fallback: string, category?: string) =>
    `Cambio por salvaguarda: ${original} → ${fallback} · categoría: ${category ?? 'desconocida'}`,
  recorded: (lines: string) => `Anotado: ${lines}`,
  notRecorded: (rejections: string) => `No anotado: ${rejections}`,
  pendingTurns: (count: number) => count === 1
    ? 'No se pudo anotar un turno todavía. Se reintentará.'
    : `No se pudieron anotar ${count} turnos todavía. Se reintentarán.`,
  pendingRequired: 'Obligatorios pendientes',
  none: 'Ninguno.',
  proposedFindings: 'Hallazgos propuestos',
  acceptedFindings: 'Hallazgos aceptados',
  discardedFindings: 'Hallazgos descartados',
  findingsToRevalidate: 'Hallazgos por revalidar',
  accepted: 'Aceptados',
  discarded: 'Descartados',
  toRevalidate: 'Por revalidar',
  edited: 'editado',
  reason: (reason: string) => `Motivo: ${reason}`,
  more: (count: number) => `… y ${count} más.`,
  openQuestions: 'Preguntas abiertas al cliente',
  noItems: 'Sin elementos',
  emptyPhase: 'No hay elementos en la fase.',
  columns: ['ID', 'Estado', 'Requisito', 'Elemento'],
  required: 'Obligatorio',
  optional: 'Opcional',
  optionalSuffix: ' · opcional',
  noSession: 'No hay sesión de Drystone',
}

export function projectLanguage(value: unknown): ProjectLanguage {
  return value === 'es' ? 'es' : 'en'
}

export function strings(language: ProjectLanguage): ModStrings {
  return language === 'es' ? es : en
}
