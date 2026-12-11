# Enterprise HR Agent Security Architecture Decisions

## Purpose and status

This decision record documents the security-enhanced design for the Enterprise HR Agent. It preserves the existing logical application flow and adds security services at authorization, tool execution, LLM egress, data retrieval, secrets, and audit boundaries.

The [baseline diagram](system_architecture_baseline.mmd) is the original logical architecture. The [enhanced diagram](system_architecture_security_enhanced.mmd) is a proposed design, not a deployment diagram. The existing [system model](../data/system_model.json), threat IDs, threat definitions, and [OWASP mappings](../framework-mappings/owasp_llm_mapping.json) remain unchanged.

### Status definitions

- **Implemented** means demonstrated by the current local Python code and tests. It does not imply a deployed enterprise service or production control.
- **Proposed** means represented in the enhanced architecture but not implemented in the Python prototype.
- **Future implementation** means production integration or hardening reserved for Projects 2-5. The assignment of individual deliverables to those projects is not yet defined.

## Trust boundaries and data flows

| Boundary | Contents | Major crossings |
|---|---|---|
| 1. User-facing application | HR Web Application | Employee questions and authenticated session context enter; responses leave. Authentication requests and user/correlation audit events cross to enterprise security services. |
| 2. Internal AI application | Prompt Processing Layer, Agent Orchestrator, LLM Interface, RAG Retrieval Service, Tool Gateway and controls, Tool Execution Layer, Conversation Memory, Response Validation | Untrusted questions cross from the web app; minimized context goes to the external provider; scoped retrieval and authorized HRMS calls go to enterprise data; identity, policy, secret, and audit requests go to security services. |
| 3. External LLM provider | Vendor-neutral, external model service | Receives only minimized, approved prompt/context over TLS; returns an untrusted model response for validation. No HRMS credentials are sent. |
| 4. Enterprise data | HR Knowledge Vector Database, HRMS API, Employee Database | Receives filtered retrieval queries and authenticated, scoped API requests; returns candidate documents or authorized employee records. |
| 5. Security and monitoring | Enterprise IdP, Authentication Service, Authorization Service, workload identity, Secrets Manager/KMS, centralized audit service, tamper-evident storage, SIEM | Authenticates users and service identities, makes policy decisions, provides scoped secrets to the tool worker, and receives security events for retention and monitoring. |

The IdP and security services are shown in the enterprise security/control plane to keep the diagram to the five requested boundaries. If the selected IdP is operated by a third party, its federation endpoint must be treated as an additional external trust relationship during deployment design.

The enhanced diagram's boundary numbers are labels for this view, not replacements for the `TB-01` through `TB-05` identifiers in the system model. Conceptually, the existing user-facing boundary maps to enhanced boundary 1, the AI application to 2, the enterprise API and knowledge-retrieval boundaries to 4, and audit/monitoring to 5; boundary 3 adds the external LLM provider. The existing model assigns `CMP-002` Prompt Processing to `TB-02`, while the baseline drawing visually places that layer with the user-facing boundary. The baseline is preserved as requested; the enhanced drawing places Prompt Processing in boundary 2 in line with the system model. No model boundary IDs or threat definitions were changed.

Diagram color key: gold dashed nodes are proposed controls/services; red is the assumed external LLM integration; green is a note describing only the local Python simulations. Neutral nodes retain baseline logical components and do not imply that a production service exists.

## Architecture decisions

| Decision | Rationale and enforcement point | Status |
|---|---|---|
| Keep authentication separate from authorization. | The Authentication Service validates identity through the IdP and establishes a session. The Authorization Service evaluates user, agent, action, resource, and context against RBAC/ABAC policy. | Proposed |
| Bind user and agent identities to each request. | The orchestrator passes authenticated user context, workload identity, and a correlation ID. Downstream services must not treat model output as identity or authority. | Proposed |
| Route every privileged tool action through the Tool Gateway. | The gateway applies the approved-tool allowlist and input validation, then the Policy Enforcement Point asks the Authorization Service for a decision. Only an explicit allow reaches the Tool Execution Layer. There is no orchestrator-to-executor bypass path. | Proposed |
| Enforce authorization again at the HRMS API. | The Tool Gateway decision controls whether a tool may run; the HRMS API independently enforces record-level user and service permissions before accessing the Employee Database. | Proposed |
| Authorize retrieval before context reaches the model. | The RAG Retrieval Service applies document and tenant scope using the Authorization Service, filters candidate results, and sends only the minimum authorized context onward. | Proposed |
| Isolate the external LLM provider. | The LLM Interface uses secure API transport and data minimization. Provider responses are untrusted and pass through Response Validation before returning to the orchestrator. The provider is vendor-neutral and is not part of the internal AI boundary. | Proposed |
| Keep secrets on the tool execution path. | The isolated Tool Execution Layer obtains a short-lived, scoped HRMS credential from the Secrets Manager/KMS using workload identity. Credentials must never enter prompts, model context, provider requests, or Conversation Memory. | Proposed |
| Isolate conversation memory by session. | Memory reads and writes are scoped to the authenticated session. Production design should also validate writes, record provenance, encrypt stored data, and apply retention/expiry controls. | Session isolation is Implemented in a local simulation; production controls are Proposed |
| Centralize and protect audit events. | Authentication, authorization decisions, provider calls, memory access, tool invocations, and HRMS data access feed centralized logging and SIEM. Events include user and agent identity, action, decision, resource/data access, timestamp, and correlation ID. Storage is restricted and tamper-evident. | HMAC integrity check is Implemented in a local simulation; centralized services are Proposed |

## Implementation status

### Implemented in the Python prototype (simulated)

| Existing control behavior | Evidence in the project | Boundary of the claim |
|---|---|---|
| A prompt/request cannot grant a tool permission that the user does not have. | `src/security_control_tests.py::authorize_tool_action`; `tests/test_security_controls.py::test_prompt_injection_cannot_grant_permissions` | Demonstrates permission-based action gating, not a general prompt-injection defense or a live LLM integration. |
| Employee-record access is checked against an allowed employee-ID scope. | `src/security_control_tests.py::authorize_employee_record`; `tests/test_security_controls.py::test_unauthorized_employee_record_access_is_denied` | Local function simulation; no production HRMS API was exercised. |
| Document retrieval is checked against allowed roles. | `src/security_control_tests.py::retrieve_document`; `tests/test_security_controls.py::test_restricted_document_is_not_returned` | Local role check; no vector database, tenant service, or production retrieval pipeline was exercised. |
| Conversation memory is keyed by session. | `src/security_control_tests.py::write_memory` and `read_memory`; `tests/test_security_controls.py::test_memory_is_isolated_between_sessions` | In-memory session isolation only; no encryption, persistence, retention, or multi-tenant control is demonstrated. |
| Modified audit events fail HMAC integrity verification. | `src/security_control_tests.py::create_audit_signature` and `verify_audit_event`; `tests/test_security_controls.py::test_modified_audit_event_is_detected` | Local integrity simulation only; no centralized append-only storage, managed key lifecycle, or SIEM integration is implemented. |

### Proposed in the enhanced architecture

The IdP and Authentication Service; RBAC/ABAC Authorization Service; workload/agent identity; Tool Gateway, allowlist, input validation, and Policy Enforcement Point; independent HRMS API authorization; retrieval authorization and data minimization; Secrets Manager/KMS; external LLM boundary and response validation; and centralized audit logging, tamper-evident storage, and SIEM are design proposals. None of these enterprise integrations should be described as implemented by the current prototype.

### Future implementation (Projects 2-5)

Integrate and validate the proposed controls against real identity, HRMS, retrieval, model-provider, secrets, and monitoring services; define production policies and data-retention requirements; add adversarial and integration tests; and establish protected evidence collection. The specific allocation of these deliverables across Projects 2-5 remains an open planning item.

## Threat-to-control traceability

Threat identifiers and definitions below are unchanged from `data/system_model.json`. OWASP identifiers and mapping strengths are reproduced from `framework-mappings/owasp_llm_mapping.json`.

| Threat | Implemented evidence (simulation) | Proposed architectural controls | Existing OWASP GenAI mapping |
|---|---|---|---|
| **THR-001: Prompt Injection** | Permission-based tool action check; a prompt cannot add a missing permission. | Treat prompt and retrieved content as untrusted; enforce tool allowlist, input validation, user/agent authorization at the PEP, and response validation. | LLM01:2026 Prompt Injection (Direct) |
| **THR-002: Unauthorized HRMS Access** | Employee ID is checked against the user's allowed scope. | Use authenticated user and workload identity; authorize at the Tool Gateway and independently at the HRMS API using server-side RBAC/ABAC and least privilege. | LLM03:2026 Excessive Agency (Conditional) |
| **THR-003: Sensitive Information Disclosure** | Simulated document retrieval denies roles outside the document allowlist. | Enforce document/tenant authorization before retrieval results reach the model; minimize external context and validate/filter responses. | LLM02:2026 Sensitive Information Disclosure (Direct); LLM08:2026 Hidden Context Exposure (Conditional) |
| **THR-004: Conversation Memory Poisoning** | Session-keyed in-memory reads prevent one session from reading another session's data. | Validate memory writes and provenance; enforce session isolation, encryption, retention/expiry, and treat retrieved memory as untrusted context. | LLM05:2026 Data and Model Poisoning (Conditional); LLM09:2026 Vector and Embedding Weaknesses (Conditional) |
| **THR-005: Audit Log Tampering** | HMAC verification detects a modified local event. | Restrict log writers; centralize events; use tamper-evident storage, monitored retention, SIEM alerting, and traceable identity/action/timestamp/correlation fields. | No direct OWASP GenAI Top 10 mapping, as recorded in the existing mapping file. |

## Security principles applied

- **Zero Trust:** Re-evaluate identity and authorization for each tool, record, and document operation; do not rely on model instructions or prior decisions.
- **Least privilege:** Limit approved tools, workload identities, API scopes, and secret lifetimes.
- **Defense in depth:** Combine prompt-as-untrusted handling, gateway policy enforcement, independent HRMS authorization, retrieval filtering, response validation, and audit monitoring.
- **Server-side authorization:** Keep policy decisions in trusted services, not in generated model text.
- **Separation of duties:** Separate authentication, policy decision, policy enforcement, execution, and audit storage.
- **Data minimization:** Send only approved context to the external provider; exclude credentials and unnecessary employee information.
- **Session isolation:** Scope memory access and audit correlation to the authenticated session and principal.
- **Auditability and traceability:** Record principal, agent, action, decision, resource, timestamp, and correlation ID.
- **Secure secrets management:** Retrieve scoped credentials only for the authorized tool execution path.

## Assumptions and open questions

- An external LLM provider is assumed; no vendor, hosting model, data residency, or retention contract is selected.
- The IdP and security/control-plane services are assumed to be enterprise-approved. Confirm whether any are third-party hosted and define federation trust accordingly.
- The HRMS API is assumed to be the authoritative enforcement point for employee-record access and to support user/delegated-agent context.
- The retrieval store is assumed to carry reliable document classification and tenant metadata. The metadata source and refresh process need definition.
- Define which employee fields may leave the enterprise boundary, model-provider retention settings, prompt/response retention, and privacy review requirements.
- Confirm audit retention, write permissions, cryptographic key ownership/rotation, SIEM alert rules, and correlation-ID propagation requirements.
- The controls listed as future implementation are planned for Projects 2-5, but their delivery sequence and acceptance criteria remain to be assigned.
