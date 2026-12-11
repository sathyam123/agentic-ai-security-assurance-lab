# Enterprise Agentic AI Threat Modelling and Security Assurance

A Python-based security assurance prototype for an AI-powered enterprise HR assistant. It demonstrates how to connect architecture and threat modelling to framework mappings, security controls, automated tests, and reviewable assurance evidence.

## Project at a glance

- **Assessment target:** Simulated Enterprise HR Agent
- **Threat modelling:** Five risks identified and assessed using STRIDE
- **Framework mapping:** Threats mapped to relevant OWASP GenAI Top 10 categories, with mapping rationale
- **Security architecture:** Preserved baseline plus a proposed design with five explicit trust boundaries
- **Security scenarios:** Prompt-related authorization, HRMS access control, sensitive document retrieval, session isolation, and audit-log integrity
- **Automated validation:** **25 unit tests passing**
- **Assurance evidence:** A generated report traces threats to controls, test cases, and results
- **Implementation:** Python; tests use the standard-library `unittest` framework

## Why this project

Agentic AI systems combine model instructions with tools, enterprise data, retrieval, and persistent memory. A model response alone is not a security boundary: authorization must be enforced by the systems that provide the data and perform the actions.

This project demonstrates a practical workflow for identifying risks in that architecture, defining controls, exercising simulated security scenarios, and producing traceable evidence. It is a local prototype for learning and demonstration, not a production HR system or a substitute for a security assessment.

## Architecture

| View | Diagram | What it shows |
|---|---|---|
| Baseline | [`system_architecture_baseline.mmd`](architecture/system_architecture_baseline.mmd) | The original logical components and three trust boundaries, preserved without security additions. |
| Security enhanced | [`system_architecture_security_enhanced.mmd`](architecture/system_architecture_security_enhanced.mmd) | The same HR assistant flow with five trust boundaries and proposed security services and enforcement points. |

The enhanced design introduces separated authentication and authorization, a tool gateway with allowlist/input validation/server-side policy enforcement, scoped secrets, an external vendor-neutral LLM boundary, retrieval and response checks, session-scoped memory, and centralized tamper-evident audit/monitoring. These additions are **proposed architecture**, not implemented enterprise services in the current Python prototype.

The original [`system_architecture.mmd`](architecture/system_architecture.mmd) remains unchanged. See [`architecture_decisions.md`](architecture/architecture_decisions.md) for the security rationale, threat traceability, implementation status, and assumptions.

The enhanced flow is shown below. The source of truth is [`system_architecture_security_enhanced.mmd`](architecture/system_architecture_security_enhanced.mmd).

```mermaid
flowchart LR

    EMPLOYEE["Employee / User"]

    subgraph USER_APP["Trust Boundary 1: User-facing application"]
        direction TB
        WEB["HR Web Application"]
    end

    subgraph INTERNAL_AI["Trust Boundary 2: Internal AI application"]
        direction TB
        ORCHESTRATOR["AI Agent Orchestrator"]
        PROMPT["Prompt Processing Layer<br/>Proposed: treat input as untrusted"]
        LLM_INTERFACE["LLM Interface<br/>Proposed: secure API client and data minimization"]
        RESPONSE_VALIDATION["Response Validation<br/>Schema, safety and sensitive-data checks"]
        RAG["RAG Retrieval Service<br/>Proposed: document / tenant authorization"]
        TOOL_GATEWAY["Tool Gateway"]
        TOOL_ALLOWLIST["Approved Tool Allowlist"]
        TOOL_VALIDATION["Tool Input Validation"]
        TOOL_PEP["Policy Enforcement Point<br/>Block unless server-side decision allows"]
        TOOL_EXECUTION["Tool Execution Layer<br/>Proposed: isolated, least-privilege worker"]
        MEMORY["Conversation Memory<br/>Session isolation simulated;<br/>proposed: validated writes and expiry"]
        PROMPT -->|Request context| ORCHESTRATOR
        ORCHESTRATOR -->|Prompt and approved context| LLM_INTERFACE
        LLM_INTERFACE -->|Untrusted model output| RESPONSE_VALIDATION
        RESPONSE_VALIDATION -->|Validated response| ORCHESTRATOR
        ORCHESTRATOR -->|Answer| WEB
        ORCHESTRATOR -->|Session-scoped query and principal| RAG
        ORCHESTRATOR -->|Tool request, user and agent identity| TOOL_GATEWAY
        TOOL_GATEWAY --> TOOL_ALLOWLIST
        TOOL_ALLOWLIST --> TOOL_VALIDATION
        TOOL_VALIDATION --> TOOL_PEP
        TOOL_EXECUTION -->|Tool result| ORCHESTRATOR
        ORCHESTRATOR -->|Session-scoped read / write| MEMORY
        MEMORY -->|Current session context only| ORCHESTRATOR
    end

    subgraph EXTERNAL_LLM["Trust Boundary 3: External LLM provider"]
        direction TB
        LLM_PROVIDER["External LLM Provider<br/>Vendor-neutral; proposed integration"]
    end

    subgraph ENTERPRISE_DATA["Trust Boundary 4: Enterprise data"]
        direction TB
        VECTOR_DB["HR Knowledge Vector Database"]
        HRMS_API["HRMS API<br/>Proposed: independent server-side authorization"]
        EMPLOYEE_DB["Employee Database"]
        HRMS_API -->|Authorized query only| EMPLOYEE_DB
        EMPLOYEE_DB -->|Authorized employee records| HRMS_API
    end

    subgraph SECURITY["Trust Boundary 5: Security and monitoring"]
        direction TB
        subgraph IAM["Identity and Access Management"]
            direction TB
            IDP["Enterprise Identity Provider (IdP)"]
            AUTHN["Authentication Service<br/>Identity verification and session"]
            AUTHZ["Authorization Service<br/>RBAC / ABAC policy decision point"]
            WORKLOAD_ID["Workload Identity Provider / Registry<br/>Agent and service principals"]
        end
        SECRETS["Secrets Manager / Key Management Service<br/>Tool-only, short-lived, scoped credentials;<br/>never expose to LLM, prompts or memory"]
        AUDIT_LOG["Centralized Audit Logging Service<br/>User and agent identity; tool invocation;<br/>authorization decision; data access;<br/>timestamp; correlation ID"]
        AUDIT_STORE["Tamper-evident audit storage<br/>Restricted append-only writes"]
        SIEM["Security Monitoring / SIEM<br/>Correlation, alerting and investigation"]
        PROTOTYPE_NOTE["Implemented in Python prototype<br/>Simulated checks only:<br/>permission gating; employee and document scope;<br/>session isolation; HMAC tamper detection"]
    end

    EMPLOYEE -->|HTTPS| WEB
    WEB -->|Untrusted question; session and correlation ID| PROMPT
    WEB -->|Authentication request| AUTHN
    AUTHN -->|Federated authentication request| IDP
    IDP -->|Signed identity assertion| AUTHN
    AUTHN -->|Authenticated user session| WEB

    LLM_INTERFACE -->|HTTPS / TLS; minimized context;<br/>no secrets| LLM_PROVIDER
    LLM_PROVIDER -->|Untrusted response| LLM_INTERFACE

    RAG -->|Document and tenant authorization request| AUTHZ
    AUTHZ -->|Scoped retrieval decision| RAG
    RAG -->|Authorized, filtered query| VECTOR_DB
    VECTOR_DB -->|Candidate documents for filtering| RAG
    RAG -->|Authorized minimum context| LLM_INTERFACE

    TOOL_PEP -->|User + agent + action + resource| AUTHZ
    AUTHZ -->|Allow or deny decision| TOOL_PEP
    TOOL_PEP -->|Allow only| TOOL_EXECUTION
    TOOL_PEP -.->|Deny and policy decision event| AUDIT_LOG
    TOOL_EXECUTION -->|Workload token request| WORKLOAD_ID
    WORKLOAD_ID -->|Short-lived signed workload token| TOOL_EXECUTION
    WORKLOAD_ID -->|Verified agent identity| AUTHZ
    TOOL_EXECUTION -->|Token and scoped secret request| SECRETS
    SECRETS -->|Short-lived HRMS credential| TOOL_EXECUTION
    TOOL_EXECUTION -->|Authenticated request with user context| HRMS_API
    HRMS_API -->|Record-level authorization request| AUTHZ
    AUTHZ -->|Server-side policy decision| HRMS_API
    HRMS_API -->|Authorized record response| TOOL_EXECUTION

    WEB -.->|User identity and correlation ID| AUDIT_LOG
    AUTHN -.->|Authentication outcome| AUDIT_LOG
    AUTHZ -.->|Authorization decision| AUDIT_LOG
    LLM_INTERFACE -.->|Provider call and validation event| AUDIT_LOG
    MEMORY -.->|Session read / write event| AUDIT_LOG
    TOOL_EXECUTION -.->|Agent identity and tool invocation| AUDIT_LOG
    HRMS_API -.->|Employee data access event| AUDIT_LOG
    AUDIT_LOG -->|Protected event stream| AUDIT_STORE
    AUDIT_LOG -->|Normalized events and alerts| SIEM

    classDef proposed fill:#fff8c5,stroke:#9a6700,stroke-width:2px,stroke-dasharray:5 3,color:#24292f;
    classDef external fill:#ffebe9,stroke:#cf222e,stroke-width:2px,color:#24292f;
    classDef implemented fill:#dafbe1,stroke:#1a7f37,stroke-width:2px,color:#24292f;

    class IDP,AUTHN,AUTHZ,WORKLOAD_ID,SECRETS,AUDIT_LOG,AUDIT_STORE,SIEM,RESPONSE_VALIDATION,TOOL_GATEWAY,TOOL_ALLOWLIST,TOOL_VALIDATION,TOOL_PEP proposed;
    class LLM_PROVIDER external;
    class PROTOTYPE_NOTE implemented;
```

## What was implemented

1. **System model and threat assessment** — described the HR-agent components, assets, and five threats; assessed likelihood and impact to produce illustrative risk scores and severities.
2. **Framework traceability** — mapped applicable threats to OWASP GenAI categories and documented the rationale and mapping strength. Not every threat has a direct OWASP category.
3. **Control simulations** — implemented checks for tool-action authorization, employee-record access, document permissions, session-scoped memory, and tamper-evident audit events.
4. **Automated validation** — tested security behavior, risk calculations and threat-model validation, and mapping validation—including invalid and incomplete mapping cases.
5. **Assurance reporting** — generated a Markdown report connecting each of the five threat scenarios to its control, test procedure, expected result, observed result, and evidence requirements.

## Test results

The complete `unittest` suite currently contains **26 passing tests**:

| Area | Tests |
|---|---:|
| Security control scenarios | 10 |
| OWASP mapping validation | 7 |
| Threat model and risk calculations | 8 |
| Assurance-result serialization | 1 |
| **Total** | **26** |

The generated assurance report contains **five simulated security scenario checks**. Those five checks are separate from the broader unit-test count.

## Setup and run locally

Requires Python 3.11 or newer (verified with Python 3.11). The implementation and tests use the Python standard library; there are no third-party package dependencies.

Clone the repository and enter the project directory:

```shell
git clone https://github.com/sathyam123/agentic-ai-security-assurance-lab.git
cd agentic-ai-security-assurance-lab/project-01-threat-modelling
```

Create and activate a virtual environment (recommended):

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

On macOS or Linux, use:

```shell
python3 -m venv .venv
source .venv/bin/activate
```

Run the unit tests and the OWASP mapping validator:

```powershell
python -m unittest discover -s tests -v
python src/validate_mappings.py
```

Regenerate the Markdown report and machine-readable execution results:

```powershell
python src/generate_assurance_report.py
```

The generator executes the five security scenarios and the full unit suite. It writes [`reports/security_assurance_report.md`](reports/security_assurance_report.md) and [`reports/security_test_results.json`](reports/security_test_results.json).

## Repository guide

| Path | Description |
|---|---|
| [`data/system_model.json`](data/system_model.json) | Modeled system, assets, components, and threats |
| [`architecture/system_architecture_baseline.mmd`](architecture/system_architecture_baseline.mmd) | Preserved original logical architecture |
| [`architecture/system_architecture_security_enhanced.mmd`](architecture/system_architecture_security_enhanced.mmd) | Proposed five-boundary security architecture |
| [`architecture/architecture_decisions.md`](architecture/architecture_decisions.md) | Rationale, implementation status, and threat traceability |
| [`architecture/system_architecture.mmd`](architecture/system_architecture.mmd) | Original source diagram, unchanged |
| [`framework-mappings/owasp_llm_mapping.json`](framework-mappings/owasp_llm_mapping.json) | Threat-to-OWASP GenAI mappings and rationale |
| [`framework-mappings/security_control_test_mapping.json`](framework-mappings/security_control_test_mapping.json) | Threat-to-control-to-test traceability |
| [`src/`](src/) | Threat model, security simulations, validation, and report generation |
| [`tests/`](tests/) | Automated unit tests |
| [`reports/threat_assessment.md`](reports/threat_assessment.md) | STRIDE assessment and risk summary |
| [`reports/security_assurance_report.md`](reports/security_assurance_report.md) | Generated test results and assurance evidence |
| [`reports/security_test_results.json`](reports/security_test_results.json) | Machine-readable scenario results, unit-test outcomes, and evidence references |

## Scope and limitations

- Security controls and tests run against local Python simulations; they do not exercise a live LLM, HRMS, identity provider, or vector database.
- Passing tests demonstrate only the behavior implemented in this prototype. They do not prove that a deployed agent is secure.
- Risk scores are illustrative likelihood-times-impact values, not CVSS scores.
- Production assurance would require integration testing, independent security review, protected evidence, and verification of deployed controls.

## Security considerations

- Treat model output, user prompts, and retrieved documents as untrusted. Enforce authorization in trusted backend services for every data access and tool action; a prompt instruction is not an access-control mechanism.
- The HRMS, retrieval, and session-memory implementations are simulations. The in-memory store does not provide production persistence, tenant isolation, or operational controls.
- The audit HMAC key in the scenario runner is a demonstration value. Never use it in a deployed system; use managed secrets, restricted key access, and a rotation process.
- The generated results are local proof-of-concept evidence. Do not present them as independent penetration-test results or production security certification.

## Portfolio summary

I developed this framework to demonstrate a structured approach to **AI Product Security**: model an agent architecture, identify and prioritize threats, map risks to relevant guidance, validate controls with automated tests, and produce traceable assurance evidence.