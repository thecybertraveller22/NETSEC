# NetSec Tool Architecture

## High-Level Design

The backend is now a modular Flask application with clear separation between:

- **Routes (`routes/`)**: HTTP request/response orchestration only
- **Services/Engines (`auth.py`, `audit_engine.py`, `remediation.py`, `reports.py`)**: business logic
- **Infrastructure (`scanner.py`, `token_store.py`, `task_queue.py`)**: privileged execution, token persistence, async jobs
- **Application composition (`app_newerer.py`)**: dependency wiring and blueprint registration

## Module Responsibilities

- `app_newerer.py`
  - builds the Flask app
  - initializes dependencies/services
  - registers route blueprints
  - performs elevated privilege startup gate

- `auth.py` (`AuthService`)
  - signup/login/me/logout flows
  - token creation, validation, revocation integration
  - auth decorator (`require_auth_token`)

- `audit_engine.py` (`AuditEngine`)
  - device audit execution
  - profile resolution (`router/switch/firewall`)
  - summary mapping and structured findings generation

- `remediation.py` (`RemediationEngine`)
  - applies selected secure configuration controls

- `reports.py` (`ReportsService`)
  - session lifecycle
  - activity logging
  - report metadata listing

- `scanner.py`
  - privileged command execution for scanner binary
  - elevated startup check
  - timeout-safe subprocess execution

- `token_store.py`
  - persistent SQLite token store with:
    - expiration
    - revocation
    - cleanup

- `task_queue.py`
  - async task submission and polling via thread pool

## Request Flow

```mermaid
flowchart TD
    A[Client UI] --> B[Flask Route Blueprint]
    B --> C{Auth Required?}
    C -->|Yes| D[AuthService.require_auth_token]
    D --> E[TokenStore.validate_token]
    C -->|No| F[Route Handler]
    E --> F
    F --> G{Long-running Task?}
    G -->|Yes| H[TaskQueue.submit]
    H --> I[Engine/Service Job]
    I --> J[ReportsService.log_session_activity]
    J --> K[(session_logs/*.json)]
    H --> L[/api/tasks/<task_id>/]
    G -->|No| M[Direct Service Call]
    M --> N[JSON Response]
```

## Security Model

- Elevated privileges are required at startup (`require_elevated_startup`).
- Privileged command execution is controlled and non-shell:
  - argument arrays only
  - timeout-bound execution
  - no interactive password prompts in subprocess path
- Authentication tokens are persistent, expiring, and revocable.
- Input validation is enforced at route boundaries.
- Structured API errors reduce ambiguous failure handling.

## Async Execution Model

- `scan`, `attack`, `brute`, and `audit` requests return `202 Accepted`.
- A `task_id` is returned immediately.
- Clients poll `/api/tasks/<task_id>` to retrieve:
  - status (`queued`, `running`, `completed`, `failed`)
  - result payload or failure details

## Testability Design

- Services are dependency-injected and isolated.
- `app.extensions["services"]` exposes runtime service objects for controlled mocking in tests.
- Route tests focus on request contracts; engine tests focus on branch and parsing behavior.
