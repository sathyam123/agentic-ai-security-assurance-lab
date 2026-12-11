# Enterprise Agentic AI Threat Modelling and Security Assurance

A Python-based security assurance prototype for an AI-powered enterprise HR assistant. It demonstrates how to connect architecture and threat modelling to framework mappings, security controls, automated tests, and reviewable assurance evidence.

## Project at a glance

- **Assessment target:** Simulated Enterprise HR Agent
- **Threat modelling:** Five risks identified and assessed using STRIDE
- **Framework mapping:** Threats mapped to relevant OWASP GenAI Top 10 categories, with mapping rationale
- **Security scenarios:** Prompt-related authorization, HRMS access control, sensitive document retrieval, session isolation, and audit-log integrity
- **Automated validation:** **25 unit tests passing**
- **Assurance evidence:** A generated report traces threats to controls, test cases, and results
- **Implementation:** Python; tests use the standard-library `unittest` framework

## Why this project

Agentic AI systems combine model instructions with tools, enterprise data, retrieval, and persistent memory. A model response alone is not a security boundary: authorization must be enforced by the systems that provide the data and perform the actions.

This project demonstrates a practical workflow for identifying risks in that architecture, defining controls, exercising simulated security scenarios, and producing traceable evidence. It is a local prototype for learning and demonstration, not a production HR system or a substitute for a security assessment.

## Architecture

The modeled assistant uses a web application, prompt-processing layer, agent orchestrator, LLM interface, retrieval service, tool layer, HRMS API, conversation memory, and audit logging. Trust boundaries separate the user-facing application, AI application, and enterprise data.

```mermaid
flowchart TD
    U[Employee / User] --> UI[HR Web Application]
    subgraph UserBoundary["Trust boundary: user-facing application"]
        UI --> P[Prompt Processing]
    end
    P --> A[AI Agent Orchestrator]
    subgraph AIBoundary["Trust boundary: AI application"]
        A --> L[LLM Interface]
        A --> R[RAG Retrieval Service]
        A --> T[Tool Execution Layer]
        A --> M[Conversation Memory]
        A --> AU[Audit Logging Service]
    end
    subgraph DataBoundary["Trust boundary: enterprise data"]
        R --> V[HR Knowledge Vector Database]
        T --> API[HRMS API]
        API --> DB[Employee Database]
    end
```

The source diagram is available at [`architecture/system_architecture.mmd`](architecture/system_architecture.mmd).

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
| [`architecture/system_architecture.mmd`](architecture/system_architecture.mmd) | Agent architecture and trust boundaries |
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