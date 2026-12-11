# Agentic AI Security Assurance Lab

A Python portfolio project demonstrating a structured security assurance workflow for an enterprise agentic AI architecture.

## Featured project

### Enterprise HR Agent Threat Modelling and Security Assurance

The project models an AI-powered HR assistant, assesses five security threats using STRIDE, maps relevant threats to OWASP GenAI guidance, implements simulated security controls, and generates traceable assurance evidence.

- **5** simulated security scenarios: prompt-related authorization, HRMS access control, sensitive document retrieval, session isolation, and audit-log integrity
- **26** automated unit tests passing
- Machine-readable execution results with evidence references for the security scenarios and individual unit tests

See the [complete project README](project-01-threat-modelling/README.md) for implementation details, setup, results, limitations, and security considerations.

## Architecture

| View | Diagram | Purpose |
|---|---|---|
| Baseline | [Original logical architecture](project-01-threat-modelling/architecture/system_architecture_baseline.mmd) | Preserves the existing components, flow, and three trust boundaries without security redesign. |
| Security enhanced | [Proposed enterprise security architecture](project-01-threat-modelling/architecture/system_architecture_security_enhanced.mmd) | Retains the application flow and adds five trust boundaries, IAM, gated tool execution, secrets management, an external LLM boundary, and centralized audit/monitoring. |

The enhanced diagram is a **proposed design**, not a claim that these enterprise components are implemented in the Python prototype. See the [architecture decisions and threat traceability](project-01-threat-modelling/architecture/architecture_decisions.md) for implementation status and rationale. The earlier [`system_architecture.mmd`](project-01-threat-modelling/architecture/system_architecture.mmd) remains available as the original source diagram.

## Run the project

Requires Python 3.11 or newer. The project uses only the Python standard library.

```powershell
git clone https://github.com/sathyam123/agentic-ai-security-assurance-lab.git
cd agentic-ai-security-assurance-lab/project-01-threat-modelling
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m unittest discover -s tests -v
python src/validate_mappings.py
python src/generate_assurance_report.py
```

The report generator runs the five security scenarios and the complete unit-test suite. It writes:

- [Security assurance report](project-01-threat-modelling/reports/security_assurance_report.md)
- [Machine-readable results and evidence references](project-01-threat-modelling/reports/security_test_results.json)
- [STRIDE threat assessment](project-01-threat-modelling/reports/threat_assessment.md)

## Test results

| Test area | Result |
|---|---:|
| Security control unit tests | 10 |
| OWASP mapping validation | 7 |
| Threat model and risk calculations | 8 |
| Assurance-result serialization | 1 |
| **Total unit tests** | **26 passed** |
| Simulated assurance scenarios | **5 passed** |

The five simulated scenarios and the broader unit-test suite are distinct result sets.

## Limitations and security considerations

- This is a local proof of concept. It does not test a live LLM, HRMS, identity provider, or vector database, and passing tests do not establish production security.
- Treat prompts, retrieved documents, and model outputs as untrusted. Enforce authorization in trusted backend services for every data access and tool action.
- The HRMS, retrieval, and memory behaviors are simulations. The in-memory store does not provide production persistence or operational tenant isolation.
- The audit HMAC key is a demonstration value. Do not use it in production; use managed secrets, restricted key access, and key rotation.
- Risk scores are illustrative likelihood-times-impact values, not CVSS scores. Production assurance requires integration and adversarial testing, privacy validation, independent review, and verification of deployed controls.
