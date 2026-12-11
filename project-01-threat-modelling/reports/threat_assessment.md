# Threat Modelling Report

**Project:** Enterprise HR Agent
**Version:** 1.0

## Threat Assessment

### THR-001: Prompt Injection

- **STRIDE:** Tampering
- **Component:** CMP-002
- **Asset:** AST-001
- **Risk score:** 20/25
- **Severity:** Critical
- **Status:** Open
- **Description:** An attacker manipulates the AI agent through malicious instructions.
- **Mitigation:** Treat user instructions as untrusted and enforce backend authorization.

### THR-002: Unauthorized HRMS Access

- **STRIDE:** Elevation of Privilege
- **Component:** CMP-005
- **Asset:** AST-001
- **Risk score:** 15/25
- **Severity:** High
- **Status:** Open
- **Description:** An agent or user accesses employee records beyond their permitted role.
- **Mitigation:** Enforce server-side RBAC or ABAC checks for every API request.

### THR-003: Sensitive Information Disclosure

- **STRIDE:** Information Disclosure
- **Component:** CMP-004
- **Asset:** AST-001
- **Risk score:** 20/25
- **Severity:** Critical
- **Status:** Open
- **Description:** The retrieval service returns confidential employee information to an unauthorized user.
- **Mitigation:** Apply document-level authorization, tenant isolation and output data filtering.

### THR-004: Conversation Memory Poisoning

- **STRIDE:** Tampering
- **Component:** CMP-006
- **Asset:** AST-004
- **Risk score:** 12/25
- **Severity:** High
- **Status:** Open
- **Description:** Malicious content is stored in conversation memory and influences future agent behaviour.
- **Mitigation:** Validate memory writes, isolate sessions, apply retention policies and treat retrieved memory as untrusted context.

### THR-005: Audit Log Tampering

- **STRIDE:** Tampering
- **Component:** CMP-007
- **Asset:** AST-005
- **Risk score:** 8/25
- **Severity:** Medium
- **Status:** Open
- **Description:** An attacker modifies or deletes audit events to conceal unauthorized activity.
- **Mitigation:** Use restricted write permissions, centralized logging, integrity protection, tamper-evident storage and monitored retention.

## Risk Summary

- **Critical:** 2
- **High:** 2
- **Medium:** 1
- **Low:** 0

> Risk scores are illustrative likelihood × impact values, not CVSS scores.
