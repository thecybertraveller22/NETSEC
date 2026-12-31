# FYP Viva Summary (One-Page)

## Project Title
**Secure Network Device Auditing Tool**  
Production-style backend for controlled lab environments requiring elevated privileges.

## Problem Statement
Traditional student tools for network testing often combine scanning, attack simulation, and auditing in one script with weak security controls. This project refactors and secures that model into a modular backend with safer privilege handling, token lifecycle management, structured audit results, and automated testing.

## Key Contributions

1. **Security Hardening**
   - Enforced elevated startup requirement for local-lab execution.
   - Removed blind inline `sudo` usage in business logic.
   - Implemented controlled privileged execution with timeout-safe subprocess handling.
   - Added persistent, expiring, revocable authentication tokens.
   - Added standardized structured API error responses.

2. **Architecture Refactor**
   - Monolith split into dedicated modules:
     - `auth.py`
     - `audit_engine.py`
     - `remediation.py`
     - `scanner.py`
     - `reports.py`
     - `routes/*`
   - Route files now contain no business logic.
   - Dependency wiring centralized in `app_newerer.py`.

3. **Performance and Scalability**
   - Added asynchronous task execution for long operations (`scan`, `attack`, `brute`, `audit`).
   - API now returns immediately with `task_id`.
   - Added task polling endpoint for non-blocking client behavior.

4. **Quality Engineering**
   - Added comprehensive pytest suite across services and endpoints.
   - Covered auth edge cases, validation failures, async flows, and audit/remediation logic.
   - Achieved **83% test coverage**.

## Security Design Decisions

- **Privilege model**: explicit startup elevation check rather than hidden escalation.
- **Token model**: persisted SQLite token store with expiration and revocation.
- **Input validation**: strict IP/hostname and numeric bounds checks before execution.
- **Logging**: timestamped operational logs with reduced sensitive output exposure.

## Demonstration Flow (Viva)

1. User logs in and receives token + expiry.
2. User submits audit request (`202 Accepted` + `task_id`).
3. UI polls task endpoint.
4. Task completes with structured findings (`RULE_###`, severity, evidence, remediation).
5. User applies selected secure configs via remediation endpoint.
6. Session activity is logged and report metadata is accessible.

## Measurable Outcomes

- Coverage increased from ~42% to **83%**.
- API responsiveness improved for long-running tasks through async execution.
- Security posture improved through token lifecycle controls and explicit privilege model.

## Future Enhancements

- Replace in-process queue with distributed workers (Celery/RQ + Redis).
- Add role-based access control and audit trail signing.
- Extend rule engine with external policy packs and severity tuning.
- Add performance benchmark suite for 10–100 concurrent device tasks.
