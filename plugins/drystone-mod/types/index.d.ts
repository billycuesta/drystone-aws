export type ProjectLanguage = 'en' | 'es'
export type Project = { name: string; accountId: string; language: ProjectLanguage }
export type Snapshot = { date: string; gaps: number }
export type ItemState = 'pending' | 'in_progress' | 'addressed' | 'blocked' | 'not_applicable' | 'revalidate'
export type TreatmentBasis = 'evidence' | 'auditor_declaration' | 'not_applicable' | 'limitation'
export type Item = {
  id: string; title: string; required: boolean; state: ItemState
  basis?: TreatmentBasis
  liveCitations?: string[]
}
export type Phase = {
  id: string; title: string; resolved: number; total: number; items: Item[]
  status?: 'not_started' | 'in_progress' | 'closed'
  lastClosure?: { declaredLimitations: string[] }
}
export type BrowsePhase = Phase & {
  number: number
  status: NonNullable<Phase['status']>
  laterEvidence?: boolean
  prerequisiteMet?: boolean
  reviewAvailable?: boolean
  reviewProgress?: { reviewed: number; total: number }
  pendingProposals?: number
  frameworkReference?: { framework: string; version: string }
}
export type Finding = {
  id: string; title: string; severity: string
  basis?: 'evidence' | 'auditor_declaration'
  edited?: boolean
  reason?: string
  liveCitations?: string[]
}
export type ClientQuestion = { id: string; question: string; unblocks: string }
export type Annotations = { turnId: string; lines: string[]; rejections: string[] }
export type UiState = {
  project: Project
  snapshot: Snapshot | null
  phase: Phase | null
  phases?: BrowsePhase[]
  findings: Finding[]
  discardedFindings?: Finding[]
  findingsToRevalidate?: Finding[]
  findingsToRevalidateCount?: number
  openClientQuestions: ClientQuestion[]
  openClientQuestionCount: number
  annotations: Annotations | null
  pendingTurnCount: number
  // True when the project's reports folder holds at least one .html report.
  reportsAvailable?: boolean
}

export type Displayed = { state: UiState; notice: string | null }

declare module 'claude-code' {
  interface PluginState {
    'drystone-mod': { displayed: Shaped<Displayed | null> }
  }
}
