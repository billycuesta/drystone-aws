# Drystone audit conversation

Shared language for a guided audit: addressing an item, providing evidence, and reaching an audit conclusion are different things.

## Language

### Conversation and records

**Conversation history**:
The original exchange between the auditor and the assistant, preserving the messages from which audit annotations originate.
_Spanish UI_: Historial de conversación
_Avoid_: Logbook, report.

**Logbook**:
A structured record of statements, conclusions, and decisions relevant to the audit, with each annotation linked to its original turn and source. It is not a transcript of the conversation.
_Spanish UI_: Bitácora
_Avoid_: Conversation history, report.

**Phase report**:
A summary of a phase's conclusions, observations, accepted findings, and open issues, drawn from the logbook. Updating it does not add conclusions, change severity, or treat an inference as verified.
_Spanish UI_: Informe de fase
_Avoid_: Transcript, logbook.

**Automatic annotation**:
An audit annotation added to the logbook without separate approval, distinguishing questions, hypotheses, and explicit decisions. The auditor can correct or undo it in conversation; automatically recording a finding as proposed does not mean accepting it. A recorded automatic annotation counts as admitted to the logbook; its provenance (auditor or assistant) is shown separately.
_Spanish UI_: Anotación automática
_Avoid_: Proposal awaiting approval for an annotation already recorded.

**Evidence snapshot**:
A finished capture of the collectors for a project: an inventory capture and the full capture linked to it, with their integrity hashes. Gaps are recorded, not hidden.
_Spanish UI_: Snapshot de evidencia
_Avoid_: Scan (reserved for vulnerability scanning), instantánea (AWS's own snapshots).

**Snapshot export**:
An encrypted file that carries an evidence snapshot unchanged to another computer, where it is imported only if its integrity verifies.
_Spanish UI_: Exportación de snapshot
_Avoid_: Backup, project export.

**Active phase**:
The phase the conversation is working on. It changes only through the conversation, and the change is recorded.
_Spanish UI_: Fase activa
_Avoid_: Open phase (confused with reopening a closed phase).

**Viewed phase**:
The phase the presentation mod's pane is showing. It is usually the active phase; browsing other phases in the pane changes only what is shown, never the active phase or the logbook.
_Spanish UI_: Fase consultada
_Avoid_: Open phase, selected phase.

**Phase prerequisite**:
The evidence that must exist before a phase can start. Phase 1 has none, since it guides the capture; every other phase needs a readable full snapshot, which already implies confirmed regions. It is not an order between phases: the order is free, and open mandatory items in earlier phases only produce a notice.
_Spanish UI_: Requisito de fase
_Avoid_: Phase order, blocked phase, phase dependency.

**Presentation mod**:
The part of an audit session that shows the project's band and pane beside the conversation, read-only, from the project's saved state. It shows nothing until the project exists, and appears in the same session once the project is created.
_Spanish UI_: Mod de presentación
_Avoid_: Plugin (the audit tools), sidebar.

**Annotation pending save**:
An annotation present in the conversation but not yet added to the logbook.
_Spanish UI_: Anotación pendiente de guardar
_Avoid_: Saved annotation.

### Coverage and evidence

**Addressed item**:
A checklist item addressed on one of four bases, always visible: cited evidence, an auditor statement, “not applicable” with a reason, or a limitation with a reason. Addressing an item does not mean it is verified or compliant, or that its open issues have been resolved.
_Spanish UI_: Punto tratado
_Avoid_: Resolved item, compliant control, verified item.

**Open issue**:
An unanswered question, evidence still to collect, or another unresolved matter, even if the corresponding item has already been addressed.
_Spanish UI_: Pendiente abierto
_Avoid_: Unaddressed item as a synonym.

**Declared limitation**:
An explicit gap in coverage or verification: it may serve as the basis for addressing an item if the reason is given (“could not be inspected”), or be recorded at closure for each unaddressed mandatory item. It does not prevent phase closure.
_Spanish UI_: Limitación declarada
_Avoid_: Phase blocker, “not applicable.”

**Auditor statement**:
An assertion supplied by the auditor, including content read from a screenshot they provided. It can serve as the basis for addressing an item or accepting a finding if identified as such, without being presented as a verified fact or as an inference by the assistant.
_Spanish UI_: Declaración del auditor
_Avoid_: Verified evidence, verified fact.

**External reference**:
Content from a web source, cited with its URL as a distinct basis for a note, not as evidence from the audited account. It cannot on its own be used to address an item with evidence or to accept a finding.
_Spanish UI_: Referencia externa
_Avoid_: Account evidence.

**Not applicable**:
A basis for addressing an item that does not apply to the audit scope or context, with the reason it does not apply.
_Spanish UI_: No aplica
_Avoid_: Could not verify, declared limitation.

**Verified fact**:
An assertion backed by valid, traceable evidence. Without that support, the assertion is not considered verified.
_Spanish UI_: Hecho comprobado
_Avoid_: Assistant assertion or auditor statement as synonyms.

### Closure and reopening

**Phase closure**:
A dated record of a phase's state at the auditor's request, with no verdict and no open issue preventing closure. If nothing is missing, closure is immediate; if any items are unaddressed or proposals undecided, a single dialog lists what is missing and offers “Close” or “Do not close”: only choosing “Close” records the closure, with unaddressed mandatory items recorded as declared limitations.
_Spanish UI_: Cierre de fase
_Avoid_: Phase verdict, objective met, blocked closure.

**Reopening**:
Returning a closed phase to “in progress,” only at the auditor's request and without a confirmation dialog. Prior closures remain in the logbook. The reopened phase becomes the phase being worked on.
_Spanish UI_: Reapertura
_Avoid_: Automatic reopening, deletion of the prior closure.

**Audit restart**:
Discarding a project's whole audit work so its evidence can be analysed again from scratch, only at the auditor's request and outside any audit session. Evidence snapshots, their capture records and the project context are kept; phases, closures, decisions, findings, questions, framework references, conversation and reports are archived inside the project, never deleted, and the restart itself is recorded.
_Spanish UI_: Reinicio de la auditoría
_Avoid_: Reset, reopening, re-import.

**With later evidence**:
A flag indicating that a new evidence snapshot affects items in a phase after closure, without reopening the phase or changing its recorded closure. The flag remains until the phase is reopened and closed again.
_Spanish UI_: Con evidencia posterior
_Avoid_: Automatically reopened phase, voided closure.

**Resumption recap**:
A brief summary of where a reopened phase, or an in-progress phase the auditor returns to, left off, what remains pending, and the proposed next step, without repeating the opening or duplicating annotations.
_Spanish UI_: Recapitulación de reanudación
_Avoid_: New phase opening.

### Findings

**Proposed finding**:
A potential finding awaiting the auditor's decision, recorded in the logbook with a stable identifier. It is proposed automatically only if the weakness is backed by a citation; without one, it remains a note.
_Spanish UI_: Hallazgo propuesto
_Avoid_: Accepted finding.

**Predefined finding**:
A proposed finding generated by the engine from a phase's facts according to a fixed definition in its script: one category per finding, with the affected entities, and never accepted automatically.
_Spanish UI_: Hallazgo predefinido
_Avoid_: Check, automated control.

**Accepted finding**:
A finding the auditor confirmed in an acceptance dialog for that particular proposal, with cited evidence or an auditor statement identified as such, not through a chat message. Changing its text or severity requires another confirmation from the auditor in a dialog showing the before and after versions.
_Spanish UI_: Hallazgo aceptado
_Avoid_: Proposed finding, acceptance through a chat message.

**Dismissed finding**:
A proposal the auditor decided not to accept in conversation, with a reason and no confirmation dialog. The dismissal is recorded in the logbook and can be undone.
_Spanish UI_: Hallazgo descartado
_Avoid_: Deleted finding, finding “pending revalidation.”

**Pending revalidation**:
A flag on a proposed or accepted finding whose basis has changed, for example because of a new evidence snapshot or a correction the finding depends on. This change neither rewrites the finding nor makes it lose its previous state; the auditor revalidates it by citing the current basis.
_Spanish UI_: Por revalidar
_Avoid_: Dismissed finding, automatically updated finding.

### Questions, scope, and corrections

**Client question**:
A question recorded as pending in the logbook, with the reason for asking and the item it helps address. Recording the answer with its source closes the question but does not turn the answer into verified evidence.
_Spanish UI_: Pregunta al cliente
_Avoid_: Verified evidence, verified answer.

**Scope decision**:
An explicit decision by the auditor about what the audit includes or excludes, recorded with its source. A suggestion or possibility does not change scope. It includes the regions in scope, which the auditor confirms; inventory evidence can only warn about resources outside them.
_Spanish UI_: Decisión de alcance
_Avoid_: Potential exclusion as a synonym.

**Discrepancy**:
A contradiction between statements or pieces of evidence, recorded with both versions and their sources. It does not by itself determine which version should be corrected.
_Spanish UI_: Discrepancia
_Avoid_: Correction, applied amendment.

**Correction**:
An amendment to an earlier note that preserves both the original and the corrected versions and their respective sources. Findings that depend on the note are marked “pending revalidation.”
_Spanish UI_: Corrección
_Avoid_: Deletion of the original note, unresolved discrepancy.

**Correction pending clarification**:
A correction raised by the auditor that has not been applied because what needs correcting has not been identified unambiguously.
_Spanish UI_: Corrección pendiente de aclaración
_Avoid_: Applied amendment.

**Screenshot awaiting handling**:
A screenshot supplied by the auditor that may contain credentials or other sensitive data and is awaiting the auditor's decision about how to handle it. A redacted copy does not replace the original.
_Spanish UI_: Captura pendiente de tratamiento
_Avoid_: Verified evidence.

### Reports and deliverables

**Outdated report**:
A report that does not reflect the latest audit annotations and is explicitly marked as out of date.
_Spanish UI_: Informe desactualizado
_Avoid_: Up-to-date report.

**Report edit conflict**:
A difference between the auditor-edited report and the version updated from the logbook, which must be resolved while preserving the auditor's version.
_Spanish UI_: Conflicto de edición del informe
_Avoid_: Logbook correction as a synonym.

**Draft deliverable**:
An explicitly provisional version that can be viewed or exported even if there are annotations pending save or outdated reports.
_Spanish UI_: Borrador de entrega
_Avoid_: Final deliverable.

**On-demand report**:
A self-contained HTML document the auditor requests for one item, several items or a whole phase. Its data comes straight from saved facts, its text cites evidence, and it is always a draft deliverable. It does not replace the phase report.
_Spanish UI_: Informe a petición
_Avoid_: Export, phase report.

**Diagram**:
A visual view the auditor asks the assistant for, about whatever they are looking at or any other subject. Each element cites evidence or is marked as an inference or an auditor statement; Drystone checks the citations before drawing it. It is neither a finding nor a report, and it goes stale when the evidence it cites changes.
_Spanish UI_: Diagrama
_Avoid_: Map, graph, scheme as synonyms.

**Report block**:
One unit of an on-demand report from a closed set (executive summary, title, paragraph, readable table, full item data, findings list, notice, evidence list, limits). The auditor's request decides which blocks appear and in what order; the style is fixed.
_Spanish UI_: Bloque de informe
_Avoid_: Section, widget.

**Executive summary**:
The first block of every on-demand report, written by the assistant as audit prose in four fixed parts: an overall assessment, a list of the main findings, recommendations, and a closing that states the risk level. Each finding in the list rests on one or more highlights; no evidence is shown in it. It is the report's conclusion.
_Spanish UI_: Resumen ejecutivo
_Avoid_: Conclusion paragraph, introduction, bullet points with citations.

**Highlight**:
A notable fact Drystone detects in a report's scope (for example an administrator without MFA, a credential over its threshold, or a proposed finding), with its severity and evidence. The executive summary's findings must rest on highlights.
_Spanish UI_: Destacado
_Avoid_: Insight, key point.

**Risk level**:
The overall level of an on-demand report (low, moderate or high), set by Drystone from the highest severity among its highlights. The assistant may word it but never contradict it.
_Spanish UI_: Nivel de riesgo
_Avoid_: Maturity, score, rating.

**Readable table**:
A table Drystone builds from an item's saved facts with columns chosen for reading, shown before the item's full data. The assistant never supplies its rows.
_Spanish UI_: Tabla legible
_Avoid_: Data table written by the assistant.

**Full item data**:
The item's data exactly as its item page gives it, kept in each report item as a closed section for traceability.
_Spanish UI_: Datos completos
_Avoid_: Raw dump, appendix.

### Regulatory frameworks

**Framework reference**:
An excerpt of a regulatory framework's controls for one phase of a project, either a bundled reference or one the auditor provides, optionally with a review focus, so the assistant can consult it and relate the phase to it. It is reference material, never evidence about the client.
_Spanish UI_: Referencia normativa
_Avoid_: Evidence, control catalog.

**Framework requirement**:
A principal grouping of a framework, such as PCI DSS Requirement 1, under which its framework controls sit.
_Spanish UI_: Requisito normativo
_Avoid_: Framework control, item.

**Framework control**:
A numbered, testable statement within a framework requirement, such as PCI DSS 1.3.1, with its testing procedures and guidance. It is what an automatic phase review relates the phase to. It is not a checklist item: an item is a question Drystone asks in a phase; a control is what the framework demands.
_Spanish UI_: Control normativo
_Avoid_: Control on its own (it means something else in AWS), requirement, item.

**Adapted control**:
The auditor's own wording of a framework control for one kind of environment, such as AWS, that keeps the control's number and framework requirement and says what to check and how, without reproducing the framework's text. A framework reference holds either framework controls or adapted controls.
_Spanish UI_: Control adaptado
_Avoid_: Paraphrase, translated control, interpretation.

**Bundled reference**:
A framework reference of adapted controls that ships with the Drystone installation for a supported framework, one per phase. The automatic phase review proposes it by default for the project's framework; the auditor can use it or provide another reference.
_Spanish UI_: Referencia incluida
_Avoid_: Default framework, built-in controls, template.

**Review focus**:
The evidence types, and optionally the specific resources, to which the auditor limits an automatic phase review, for all framework controls or for one. It bounds how deep the assistant goes; it does not change the audit's scope.
_Spanish UI_: Foco de la revisión
_Avoid_: Scope, scope decision.

**Automatic phase review**:
A run in which the assistant works through every pending item of one phase on its own, using only the captured evidence, and relates what it reviewed to framework controls. Everything it produces is an assistant proposal; it never concludes compliance.
_Spanish UI_: Revisión automática
_Avoid_: Automatic audit, auto-compliance.

**Assistant proposal**:
An item treatment, a finding, or a relation to a framework control that the assistant made during an automatic phase review, pending the auditor's review. It does not count as an addressed item or an accepted finding until the auditor accepts it.
_Spanish UI_: Propuesta del asistente
_Avoid_: Addressed item, accepted finding, draft.

### Identities

**Identity**:
A user, role, or federated principal that can authenticate to the audited account.
_Spanish UI_: Identidad
_Avoid_: Account (reserved for the AWS account), user as a generic term.

**Identity class**:
The classification of an identity as belonging to an identifiable person, a service, or a third party; a derived fact proposes it and gives the reasons, and the auditor determines it.
_Spanish UI_: Clase de identidad
_Avoid_: User type.

**Role trust policy**:
A role's policy that identifies the principals it trusts to assume it and the conditions on that trust. It does not by itself establish effective access.
_Spanish UI_: Política de confianza de rol
_Avoid_: Proof of access, permissions granted by the role.

**Workload role assignment**:
The configured association between a workload and the IAM role assigned to that workload. It is distinct from a role used by the platform to operate the workload, and it does not establish actual use or effective permissions.
_Spanish UI_: Asignación de rol a una carga
_Avoid_: Role trust policy, observed role use, effective access.

**ECS task role**:
The IAM role configured for the application containers in an ECS task. Its assignment does not establish observed use or effective permissions.
_Spanish UI_: Rol de tarea de ECS
_Avoid_: ECS task execution role, proof of effective access.

**ECS task execution role**:
The IAM role configured for the ECS platform to carry out operations needed to run a task. It is not an assignment to the application containers.
_Spanish UI_: Rol de ejecución de tareas de ECS
_Avoid_: ECS task role, application permissions.

**Cross-account trust**:
Trust declared by a role toward a principal from another AWS account, whether or not the two accounts belong to the same organization.
_Spanish UI_: Confianza entre cuentas
_Avoid_: Third-party access, effective access.

**Third party**:
An identity outside the audited organization that accesses the account, including external accounts or identity providers that can assume roles.
_Spanish UI_: Tercero
_Avoid_: External as a synonym for any cross-account role.

**Privileged identity**:
An identity with a full administrative policy attached; in the identity phase, this is used only for prioritization, not for permissions analysis.
_Spanish UI_: Identidad privilegiada
_Avoid_: Administrator as a conclusion about effective permissions.

**Privilege-change risk signal**:
A saved permission grant or assignment configuration that warrants review because it bears on the ability to change privileges. It is not proof of effective access or confirmed privilege escalation.
_Spanish UI_: Señal de riesgo de ampliación de permisos
_Avoid_: Confirmed privilege escalation, effective administrator.

**Security-control change signal**:
A saved permission grant or resource policy declaration that would allow disabling, deleting, or modifying a logging, detection, or network control. It is not proof of effective access or of intent.
_Spanish UI_: Señal de cambio en controles de seguridad
_Avoid_: Tampering, manipulation, confirmed ability to erase the trail.

**Data access signal**:
A saved permission grant that would allow reading a secret, decrypting with a key, or reading from a data store. It is not proof of effective access, and it does not establish that the data is sensitive.
_Spanish UI_: Señal de acceso a datos
_Avoid_: Confirmed access, access to sensitive data.

**Age threshold**:
The number of days beyond which a credential or an unused identity is flagged; the default is 90 days, with no verdict.
_Spanish UI_: Umbral de antigüedad
_Avoid_: Noncompliant or expired as a conclusion.

### Network

**Network path**:
A question about one source, one destination, and the protocols and ports between them; either end may be the internet. Resources take part through their network interfaces.
_Spanish UI_: Ruta de red
_Avoid_: Connection, traffic flow (nothing is observed).

**Reachability verdict**:
The answer for a network path: reachable, unreachable, or unknown, with the ports that have a path. It is calculated from saved rules, never tested with real traffic, and is unknown when a layer's evidence is missing or the path leaves what the account can see.
_Spanish UI_: Veredicto de alcanzabilidad
_Avoid_: Exposed or safe as a conclusion; reachable by default.

**Decision layer**:
One step of a network path where a rule allows or blocks traffic: the source security group, source network ACL, route table, destination network ACL, or destination security group. Each layer names the exact rule behind its decision.
_Spanish UI_: Capa de decisión
_Avoid_: Hop.

**Public entry point**:
A resource with a public address or a public name, according to the exposure surface catalog, whether or not it is reachable.
_Spanish UI_: Punto de entrada público
_Avoid_: Exposed resource; public as a synonym for reachable.

**Effective exposure**:
A resource that the reachability verdict shows as reachable from the internet once the whole chain is considered: public address or name, route, network ACL, security group, and listener where one applies.
_Spanish UI_: Exposición efectiva
_Avoid_: Exposed without qualification.

**Apparent exposure**:
An isolated sign of exposure, such as a rule open to the internet or a public address, without the full chain that would make the resource reachable.
_Spanish UI_: Exposición aparente
_Avoid_: Treating it as effective exposure; public as a synonym for reachable.

**Subnet tier**:
The classification of a subnet by its effective routes: public (a route to an internet gateway), private (internet egress only through NAT), or isolated (no route to the internet). Names and tags are shown only as hints.
_Spanish UI_: Nivel de subred
_Avoid_: Inferring the tier from the subnet's name or from automatic public IP assignment.

**Sensitive resource**:
A resource the auditor identifies as storing or processing sensitive data, used to ask which other resources can reach it over the network. The assistant may propose candidates by resource type, but a resource is sensitive only once the auditor confirms it.
_Spanish UI_: Recurso sensible
_Avoid_: Critical asset; confirmed sensitive data.

### Compute

**Workload**:
A deployed resource that runs customer code in the account: an EC2 instance in any state, a Lambda function, or an ECS task that is running or pending. A task definition or launch template with nothing deployed is not a workload.
_Spanish UI_: Carga de trabajo
_Avoid_: Asset, service, resource.

**Runtime inventory**:
The technologies and versions that workloads run, each with the workloads that use it. It shows the runtime or image AWS reports, not the libraries inside it.
_Spanish UI_: Inventario de runtimes
_Avoid_: Software inventory, dependency list.

**Unsupported runtime**:
A runtime or platform version whose vendor no longer provides security patches, established from an external reference at the time of review. A runtime that was not checked is not verified, never supported.
_Spanish UI_: Runtime sin soporte
_Avoid_: Outdated runtime, vulnerable runtime.

**Scan coverage**:
The resources a vulnerability scanning service actually inspects, as opposed to whether the service is enabled. A result with no findings means something only for the resources covered.
_Spanish UI_: Cobertura de escaneo
_Avoid_: Scanner enabled, clean result.

### Data and secrets

**Data store**:
A resource that holds customer data at rest: a bucket, database, table, queue, topic, file system or volume. Keys and secrets are not data stores; they have their own inventories.
_Spanish UI_: Almacén de datos
_Avoid_: Storage, repository, data lake.

**Sensitivity declaration**:
The auditor's statement, with its source, that a data store holds sensitive data. Without it no verdict on sensitivity is given. A hint taken from a name or a tag is not a declaration.
_Spanish UI_: Declaración de sensibilidad
_Avoid_: Classification, inferred sensitivity.

**Access route**:
One way an identity reaches a data store: direct, through administrative permissions, or indirect (by changing the code of a workload whose role has access). A route comes from saved declarations and is not proof of effective access.
_Spanish UI_: Ruta de acceso
_Avoid_: Effective access, confirmed access.

**Credential marker**:
The record that a configuration value matches a credential pattern: where it is, what kind it is and its length. It never contains the value.
_Spanish UI_: Marca de credencial
_Avoid_: Leaked secret, exposed credential.

### Logging and detection

**Log source**:
Any origin of events or traffic records that can be configured to be logged: a trail, a flow log, a load balancer, a distribution, a firewall, an API stage, a bucket. Whether the source is logged, where it delivers and how long it keeps is evidence; the log contents are never read.
_Spanish UI_: Fuente de log
_Avoid_: Log file, audit trail (as a generic term).

**Alert chain**:
The links from a log event to a person: metric filter, alarm, alarm action, topic, confirmed subscription. Each link is cited separately, and the chain counts as covering an event family only if every link holds.
_Spanish UI_: Cadena de aviso
_Avoid_: Alerting, monitoring (as a generic term).

**Service event subscription**:
An AWS service's own notification of its events (an RDS event subscription, a Directory Service event topic) to a topic. Unlike an alert chain it does not start at a log event; it reaches a person only if the topic has a confirmed subscription.
_Spanish UI_: Suscripción a eventos de servicio
_Avoid_: Event notification (as a generic term).

**Detection coverage**:
The detection services that are active in each enabled region, as opposed to whether a service exists in the account. A region with resources and no active service is a gap.
_Spanish UI_: Cobertura de detección
_Avoid_: Detection enabled, security tooling.

### Attack paths

**Attack path**:
An ordered chain of links from a starting point to an objective, each link backed by saved evidence. A path is modeled from evidence and never executed. Its state and severity are the auditor's judgement.
_Spanish UI_: Camino de ataque
_Avoid_: Exploit chain, kill chain.

**Path link**:
One step of an attack path: its type (entry, network, identity, indirect, data or credential), where it goes from and to, what allows it, and whether it is verified or only deduced. A path with a deduced link is never confirmable.
_Spanish UI_: Eslabón
_Avoid_: Hop, edge.

**Minimum cut**:
The smallest fix that breaks a confirmed attack path, and, across paths, the fix that breaks the most of them. It is a lead; the auditor sets the order.
_Spanish UI_: Corte mínimo
_Avoid_: Remediation plan, quick win.

### Field testing

**Field test**:
A scripted run in which an agent plays an independent auditor against a real project and records what Drystone does well or badly, without fixing anything. It is run in a separate environment from the one where fixes are made.
_Spanish UI_: Prueba de campo
_Avoid_: Audit, scan, QA run.

**Field observation**:
A sanitized note of something a field test found: an error, a wrong or misleading answer, a missing limit, a privacy leak, slowness, a collection problem, a wording issue or an improvement. It never contains real client values and is not an audit finding.
_Spanish UI_: Observación de campo
_Avoid_: Finding, hallazgo, bug report.

**Verification run**:
A field test run whose script is derived from the field observations of an earlier run: it repeats the original questions to judge each observation resolved, partial, persisting or regressed, and may add new observations.
_Spanish UI_: Ejecución de verificación
_Avoid_: Retest, regression run, second round.
