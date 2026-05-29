# AccessHub

AccessHub is a production-like MVP for internal access management. It helps a company see who has access to what, process access and revocation requests, run onboarding/offboarding, run access review campaigns, manage service ownership, audit sensitive actions, and handle shared secrets through an encrypted vault.

The implementation follows the original test assignment in [`docs/internal-access-management-tool-task.md`](docs/internal-access-management-tool-task.md).

## Quick Start

```bash
cp .env.example .env
docker compose up --build
```

Docker Compose reads `.env`. `.env.example` is a safe local-demo template only; replace secrets before any shared environment.

- Frontend: http://localhost:5173
- Backend API: http://localhost:8000
- OpenAPI docs: http://localhost:8000/docs

## Implemented MVP Capabilities

- Employee directory, service catalog, active/revoked/pending-revocation grants, access revocation requests, lifecycle plans, vault records with version/rotation metadata, dashboard and audit log with filters, export and integrity checks.
- Access requests with backend RBAC, policy-based approval, self-decision protection, duplicate outstanding grant protection and optional timezone-aware `expires_at` for temporary access.
- Date-only, timezone-naive and past `expires_at` values are rejected by the API; permanent access is represented by a missing `expires_at`.
- Seed approval policies cover low-risk auto-approval, privileged two-step approval, high-risk owner/security approval and default owner/security approval.
- Approval responses include the policy name/effect, route, recorded decisions and next required step so the UI can show the approval path.
- Provisioning job engine: approval creates a `ProvisioningJob`, and an active grant is created only by `/provisioning-jobs/{id}/run` or `/provisioning-jobs/{id}/complete`.
- Auto-approved requests create a provisioning job, but still do not create an active grant until the provisioning engine runs.
- Provisioning copies request expiry to the resulting `AccessGrant` and blocks grant creation if an approved temporary request expired before run/complete.
- Provisioning types: `api_mock`, `manual`, `invite`, `hybrid` and `vault`. Manual/invite/hybrid jobs wait for an explicit completion step; api_mock and vault jobs can auto-complete through the engine.
- Manual Task Workflow: manual/invite/hybrid provisioning, manual revoke follow-up and rotation/review work can create scoped `ManualTask` rows with assignee, due date, status, evidence, external reference, escalation/cancel/reject/complete actions, audit events, notifications and dashboard counters.
- Service records expose `provisioning_type`; internal `provisioning_config` is used by the backend but is not returned by public API responses.
- Feature 8 / Vault Maturity: the vault is an internal encrypted shared-secret workflow. Secret records track `current_version`, `SecretVersion` metadata, rotation due/required state, last rotation and last reveal. List and version APIs are metadata-only; only the reveal endpoint returns plaintext.
- Vault reveal is stricter than metadata visibility: Auditor cannot reveal, the reason must be nonblank with at least 8 trimmed characters, explicit sensitive-access acknowledgement is required, and explicit grants must be valid, unexpired, not exhausted/read-once consumed and backed by active linked service access when linked.
- Secret rotation is an explicit manual endpoint. It creates a new `SecretVersion`, advances `current_version`, refreshes masked hint/rotation metadata and records audit context; there is no external automatic rotation job.
- Access grant inventory exposes request lineage, expiry, expiration processing timestamp, revocation actor and revocation reason. Expiration filters cover `temporary`, `permanent`, `expiring`, `expired` and `pending_revocation`, with `within_days` for expiring windows.
- Temporary-access expiration is processed explicitly through `POST /access-expirations/process`. There is no background worker: Security Admin processes all scope, while Service Owners process owned services. Expired active grants move to `pending_revocation`, get or reuse a pending-action revocation request, and stale pending/approved temporary requests are rejected with open jobs canceled.
- Advanced Revoke Flow: `AccessRevocationRequest` manages revoke intent before final internal revoke. Normal requests start as `pending_approval`; approval moves them to `pending_action`, marks the grant `pending_revocation`, and creates a live `ManualTask(revoke_access)` for `manual`/`invite`/`hybrid` services. `api_mock` and `vault` revocations can be completed through `/access-revocation-requests/{id}/execute`.
- Revocation requests support statuses `pending_approval`, `pending_action`, `completed`, `rejected`, `canceled` and `failed`; reason codes `expired`, `manager_request`, `security_risk`, `role_change` and `campaign_decision`; and sources `user_request`, `manager_request`, `security_request`, `expiration` and `access_review`.
- Duplicate open revocation requests are idempotent and preserve existing security-sensitive metadata. Security Admin emergency revoke can immediately complete an open request using stored metadata and optional target-notification suppression, without overwriting existing request metadata.
- `POST /access-grants/{id}/revoke` still performs direct final internal revoke for active or pending-revocation grants, records actor/reason, completes relevant open revocation requests, and removes or relinks service-linked vault access based on whether another active grant still justifies it for the same employee/service.
- Access Review Campaigns: Security Admin creates draft campaigns, activates them over active grants, tracks `draft`/`active`/`completed`/`cancelled` status, and can complete or cancel campaigns.
- Review items are assigned to service owners and/or managers. Decisions are `keep`, `revoke` or `needs_investigation`; unresolved items have `null` decision. Security Admin can override unresolved items, Auditor is read-only, employees see their own access under review read-only, and backend self-keep protection blocks a reviewer from keeping their own grant.
- A review `revoke` decision creates or reuses a pending-action revocation request and marks the internal grant `pending_revocation`; final revocation remains explicit through request execution, manual task completion, direct grant revoke or offboarding, and does not deprovision an external SaaS tenant.
- Offboarding revokes active and pending-revocation grants, removes vault grants, rejects open requests and cancels non-terminal provisioning jobs.
- Offboarding emits one `access_grant.revoked` audit event per affected grant, plus lifecycle summary context for rejected requests, canceled jobs and vault cleanup.
- In-app notifications are created for access-request, approval, provisioning, expiration, revocation request, grant revocation, access-review, lifecycle and offboarding events. Security Admin/security revoke scenarios can suppress target notification; manual-task notifications respect that suppression. Users can open the bell drawer, see unread state, mark one item read, mark all read and jump to the related section.
- Notification delivery history is stored as mock `in_app`, `email_mock` and `slack_mock` rows for review by Security Admin/Auditor; no real email, Slack or push network delivery is performed.
- Audit Hardening: audit events include category, actor session/provider/MFA context, correlation/idempotency/request metadata, sanitized metadata and SHA-256 hash-chain fields. `/audit-events` supports filtering/pagination, `/audit-events/export` supports CSV/JSON with CSV formula neutralization, and `/audit-events/integrity` verifies the application-level chain.
- Audit and notification metadata use the shared sanitizer in `backend/app/sanitization.py`. It drops nested secret-like key variants, including API keys, provisioning config, configured secret-id lists, credentials, assertions, codes, tokens, passwords, secrets, cookies, authorization headers and plaintext/encrypted values, and truncates long values.
- SSO/MFA-ready authentication foundation: JWT access tokens are bound to an `AuthSession` through `sid`, revoked/expired/sidless session tokens are rejected, `/auth/logout` revokes the current session, and `/auth/config` publishes public auth-mode/provider/MFA readiness for the frontend.
- Auth modes are `demo_password`, `oidc_mock` and future `oidc`. Password login is only for demo/local mode when enabled. Mock OIDC is readiness/demo only: it maps only existing active employees, does not create users, does not elevate roles from provider claims, and accepts MFA only from configured provider claim values.
- Startup migrations create/backfill auth readiness, provisioning, approval-policy, access-review, manual-task, access-revocation-request, notification, access-expiration, Vault Maturity and audit-hardening schema, seed default policies/providers, backfill initial secret versions and audit hash-chain fields, backfill legacy pending-revocation grants into revocation requests/manual tasks where required, verify vault/review/revocation/manual-task/notification/audit indexes and verify the outstanding-grant unique partial index for SQLite/PostgreSQL.

## Demo Accounts

All demo users use password `demo123` only when `AUTH_MODE=demo_password`, `AUTH_DEMO_PASSWORD_ENABLED=true` and `SEED_DEMO_DATA=true`. Keep those settings only for a local review/demo. For production or non-demo staging, set `SEED_DEMO_DATA=false`, disable demo password login, and bootstrap real users separately.

| Role | Email | Expected result |
| --- | --- | --- |
| Security Admin | `admin@accesshub.local` | Full dashboard, access approvals, access review campaigns, lifecycle actions, vault and audit visibility. |
| HR | `hr@accesshub.local` | Employee lifecycle and onboarding/offboarding workflows. |
| Manager | `manager@accesshub.local` | Access requests and review items for direct reports. |
| Service Owner | `owner@accesshub.local` | Approve owned-service policy steps, review/provision owned service access and manage owned secrets. |
| Employee | `employee@accesshub.local` | Self-service access request flow and read-only own access under review. |
| Auditor | `auditor@accesshub.local` | Read-only audit/review-oriented views; sensitive actions should be unavailable. |

## Auth Configuration And API Summary

Auth environment:

- `AUTH_MODE`: `demo_password`, `oidc_mock` or future `oidc`.
- `AUTH_DEMO_PASSWORD_ENABLED`: enables `/auth/login` only when `AUTH_MODE=demo_password`.
- `AUTH_MOCK_OIDC_ENABLED`: enables mock SSO callback only when `AUTH_MODE=oidc_mock`.
- `AUTH_MOCK_OIDC_ALLOWED_DOMAINS`: comma-separated or JSON list of email domains accepted by mock OIDC.
- `AUTH_MFA_REQUIRED`: requires MFA readiness. Password login cannot satisfy this; mock OIDC must provide one of the configured provider claim values.

Auth endpoints:

- `GET /auth/config` is public and returns auth mode, password/demo availability, public providers and MFA readiness.
- `POST /auth/login` is demo/local password login only. It creates an `AuthSession` and returns a JWT with `sid`.
- `POST /auth/oidc/mock/callback` is a mock/demo SSO callback. It is not real OIDC code exchange, JWKS validation or production IdP login.
- `GET /auth/session` returns current session metadata such as auth method, provider key and MFA status.
- `POST /auth/logout` revokes the current session; later use of that session token is rejected.
- `GET /auth/me` returns the current employee, and normal app authorization still uses `Employee.role` from the database.
- `GET /auth/providers` is restricted to Security Admin/Auditor and shows configured provider metadata for review.

Real Okta, Azure AD, Microsoft Entra ID, Google, Auth0 or other production OIDC, JWKS, authorization-code exchange, refresh-token rotation, SAML and real MFA enrollment/challenges are not implemented. Mock OIDC is demo/readiness only.

Audit endpoints:

- `GET /audit-events` is restricted to Security Admin/Auditor and supports `actor_id`, `action`, `action_prefix`, `category`, `entity_type`, `entity_id`, `correlation_id`, `created_from`, `created_to`, `limit` and `offset`.
- `GET /audit-events/export?format=csv|json` uses the same filters, returns sanitized metadata and neutralizes CSV formula cells.
- `GET /audit-events/integrity` verifies the application-level SHA-256 hash chain and reports valid/broken event details.

Vault endpoints:

- `GET /vault/secrets` returns only visible secret metadata: service, owner, masked hint, current version, rotation status, rotation dates and capability flags.
- `POST /vault/secrets` creates an encrypted internal secret record and initial `SecretVersion`.
- `GET /vault/secrets/{id}/versions` returns version metadata only, including version number, key version, masked hint, creation context, rotation due date, reason and current marker.
- `POST /vault/secrets/{id}/reveal` is the only plaintext surface. It requires a valid reveal grant, reason and acknowledgement, then returns the value in the response only and audits sanitized context.
- `POST /vault/secrets/{id}/rotate` manually stores a new encrypted value, creates the next version and updates rotation metadata.

Access revocation request endpoints:

- `GET /access-revocation-requests` lists visible revocation requests with optional `status`, `reason`, `source`, `mine` and `grant_id` filters.
- `GET /access-revocation-requests/{id}` returns one visible request.
- `POST /access-revocation-requests` creates a request for an active or pending-revocation grant with `reason_code`, optional `reason_note`, optional Security Admin-only `suppress_target_notification` and optional Security Admin-only `emergency`.
- `POST /access-revocation-requests/{id}/approve` and `/reject` decide pending-approval requests.
- `POST /access-revocation-requests/{id}/cancel` cancels only pending-approval requests.
- `POST /access-revocation-requests/{id}/execute` finalizes only pending-action requests for `api_mock` and `vault` services with evidence; manual/invite/hybrid services are closed through the linked revoke manual task.

## 7-Minute Demo Script

1. 0:00-1:00 - Войти как `admin@accesshub.local` через demo password mode или показать mock SSO только как labeled demo/readiness flow, затем открыть dashboard. Ожидаемо: видны session/provider/MFA status chips, pending approvals, risk summary, services, grants, vault and audit areas.
2. 1:00-2:00 - Открыть access requests и посмотреть колонку Policy. Ожидаемо: видны policy name/effect, approval route, решения и next step. Для low-risk запроса ожидается auto-approve с созданным provisioning job без active grant; в колокольчике появляются in-app notifications для текущего пользователя.
3. 2:00-3:00 - Провести approval route: owner/security approval финализируется одним допустимым actor, privileged route требует service owner step и затем distinct Security Admin step. Ожидаемо: approve/reject доступны только для текущего next step, а approval/provisioning события попадают в notification drawer.
4. 3:00-4:00 - Открыть Provisioning jobs, запустить job. Для `api_mock`/`vault` ожидаемо: job auto-completed, request completed, active grant создан. Для `manual`/`invite`/`hybrid`: job переходит в waiting status, затем Complete создает active grant. Если у заявки задан `expires_at`, он копируется в grant.
5. 4:00-4:45 - Открыть Access Grants. Ожидаемо: видны expiration/status filters, `temporary`/`permanent`/`expiring`/`expired`/`pending_revocation` controls, кнопка ручной обработки expired access и revoke action для active/pending-revocation grants. Revoke action создает `AccessRevocationRequest`; emergency для Security Admin закрывает final revoke сразу. Важно проговорить: это manual process endpoint/workflow, не background auto-revoke worker.
6. 4:45-5:30 - Открыть Revocation Requests и Access Reviews под `admin@accesshub.local`. Ожидаемо: revoke request проходит `pending_approval` -> `pending_action`; `api_mock`/`vault` можно execute, а manual/invite/hybrid ждут revoke manual task. В Access Reviews `revoke` decision создает/reuses pending-action revocation request.
7. 5:30-6:05 - Войти как `hr@accesshub.local`, запустить offboarding для demo employee. Ожидаемо: active и pending-revocation grants сотрудника revoked, open requests rejected, open provisioning jobs canceled, lifecycle plan создан, audit отражает affected counts.
8. 6:05-6:35 - Вернуться под admin или service owner, открыть vault metadata/version/rotation status и reveal secret с reason + acknowledgement. Ожидаемо: plaintext показывается только в reveal response/UI state, его можно copy/hide, reveal записан в audit log.
9. 6:35-7:00 - Войти как `auditor@accesshub.local`. Ожидаемо: audit/dashboard/review campaigns доступны для просмотра, write actions и vault reveal недоступны; audit view показывает filters, detail, integrity summary/button and export actions; через OpenAPI можно проверить `/audit-events/integrity`, `/audit-events/export` и `/notification-deliveries`.

## What To Try

1. Log in as `admin@accesshub.local`.
2. Review the risk dashboard, open access requests, service catalog, active grants, vault records, and audit log.
3. Create a low-risk request such as Figma Viewer and confirm it is auto-approved with a provisioning job but no active grant.
4. Create another request with a future timezone-aware `expires_at` and confirm the UI/API show it as temporary. Through OpenAPI, try a date-only or timezone-naive value and confirm the API rejects it.
5. Approve a high-risk or privileged request and watch the Policy column move through owner/security or two-step approval.
6. Run or complete the created provisioning job and confirm the active grant appears only after provisioning succeeds, with `expires_at` copied from the request when present.
7. Use Access Grants expiration filters and run `POST /access-expirations/process`. The endpoint is explicit and idempotent; it marks expired active grants pending revocation and rejects stale temporary pending/approved requests in the caller's scope.
8. Create a revocation request for an active grant and confirm it starts as `pending_approval`. Approve it as Security Admin or Service Owner and confirm the grant becomes `pending_revocation`, the request becomes `pending_action`, and a revoke manual task appears for manual/invite/hybrid services.
9. Execute a pending-action request for an `api_mock` or `vault` service through `/access-revocation-requests/{id}/execute`, or complete the linked revoke manual task for manual/invite/hybrid, then confirm `revoked_by`, `revoked_at`, `revocation_reason` and request evidence are reflected.
10. Create and activate an Access Review Campaign through `/access-review-campaigns`, decide assigned items as a manager/service owner, and confirm dashboard counters for active campaigns, pending review items and items needing investigation.
11. Use a review `revoke` decision and confirm the grant becomes `pending_revocation` and gets or reuses a pending-action revocation request; then complete the request/task, directly call `/access-grants/{id}/revoke`, or offboard if the internal access should be fully revoked.
12. Open the notification bell after request/provisioning/expiration/revocation/review actions, mark one item read, then use the check icon to mark all current-user notifications read.
13. Start an offboarding plan for an employee and verify that active and pending-revocation grants are revoked, relevant open revocation requests are completed, open provisioning jobs are canceled and lifecycle/offboarding notifications appear for eligible active recipients.
14. Open vault metadata and version history, reveal a vault secret with an 8+ character reason and acknowledgement, then rotate it with a reason. Notification, audit/export and delivery payloads must not expose plaintext vault values, encrypted values, internal provisioning configuration or configured secret-id lists.
15. Call `GET /auth/config`, `GET /auth/session` and `POST /auth/logout` in OpenAPI. Confirm logout revokes the active session and a reused token is rejected.
16. Use `/audit-events` filters as Security Admin/Auditor, open an audit detail in the UI, export CSV/JSON and call `/audit-events/integrity`.
17. Log in as `auditor@accesshub.local` and confirm read-only behavior. Use `/notification-deliveries` in the API docs to inspect mock `in_app`, `email_mock` and `slack_mock` delivery rows.

## Local Backend Commands

```bash
cp .env.example .env
docker compose up -d postgres
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
export DATABASE_URL="postgresql+psycopg://accesshub:accesshub@localhost:5432/accesshub"
export JWT_SECRET="local-backend-dev-jwt-secret-change-before-shared-env-2026-5f6b7c8d9e0a"
export VAULT_MASTER_KEY="local-backend-dev-vault-master-key-change-before-shared-env-2026-1a2b3c4d5e6f"
export CORS_ORIGINS='["http://localhost:5173","http://127.0.0.1:5173"]'
export AUTO_MIGRATE=true
export SEED_DEMO_DATA=true
export AUTH_MODE=demo_password
export AUTH_DEMO_PASSWORD_ENABLED=true
export AUTH_MOCK_OIDC_ENABLED=true
export AUTH_MOCK_OIDC_ALLOWED_DOMAINS=accesshub.local
export AUTH_MFA_REQUIRED=false
uvicorn app.main:app --reload
pytest
```

When the backend runs outside Compose, use the localhost PostgreSQL URL above. Inside Compose, the backend uses the service DNS name `postgres`.

`AUTO_MIGRATE=true` runs the current startup migration helper. It supports `sqlite` and `postgresql`, creates/backfills auth readiness, provisioning, approval-policy, access-review, access-revocation-request, notification, access-expiration, Vault Maturity and audit-hardening columns/tables, seeds approval policies/providers, backfills request policy snapshots safely, backfills initial secret versions and audit hash-chain fields, rejects legacy expired temporary open requests, cancels stale jobs, backfills legacy pending-revocation grants and live revoke manual tasks where required, verifies vault/review/revocation/notification/audit indexes, and fails fast if duplicate outstanding grants, duplicate open revocation requests, an invalid outstanding-grant index, duplicate audit chain indexes or an invalid audit chain index would break the invariants.

## Local Frontend Commands

```bash
cd frontend
npm install
npm run dev
npm run typecheck
npm run build
```

## Delivery And Security Notes

- `frontend/Dockerfile` is intentionally dev-only for local Compose. Production static builds use `frontend/Dockerfile.prod`.
- `backend/Dockerfile` runs the API as a non-root user.
- `SEED_DEMO_DATA=true` creates demo accounts and sample workflows. Set it to `false` outside local demos.
- `JWT_SECRET`, `VAULT_MASTER_KEY` and `CORS_ORIGINS` must be environment-specific in staging/production.
- Auth is session-aware, but still readiness-level for enterprise identity. Do not describe `oidc_mock` as production SSO, and do not enable demo password login outside demo/local environments.
- MFA readiness records `mfa_required` and `mfa_status` from configured provider claims only. There is no TOTP, WebAuthn, push approval, device trust, recovery-code or step-up challenge flow.
- Audit integrity is application-level and tamper-evident: rows carry a SHA-256 hash chain and can be verified through `/audit-events/integrity`. The rows are still normal database records; this is not WORM storage, database-level append-only enforcement, external timestamping, SIEM streaming, notarization or compliance certification.
- The provisioning engine is still an internal/demo workflow. It does not perform real SCIM/OAuth changes in Google, Slack, GitHub or other external tenants.
- Temporary access expiration is not automatic. Operators must invoke `/access-expirations/process` from the UI/API or an external scheduler/runbook, then complete the resulting revocation request/manual task, directly revoke pending-revocation grants, or handle them through offboarding.
- Access review revocation is also internal and workflow-based: a `revoke` decision creates or reuses a pending-action revocation request and marks a grant `pending_revocation`; it is not a real SaaS deprovisioning action and does not replace explicit execution/manual evidence/direct grant revoke/offboarding.
- Notification delivery is also internal/demo only: `email_mock` and `slack_mock` are database delivery-log rows, not SMTP, Slack API, WebSocket, mobile push or retry-queue integrations.
- Vault Maturity is internal to AccessHub. The MVP does not claim HashiCorp Vault, AWS Secrets Manager, KMS/HSM-backed key custody, envelope encryption, external automatic credential rotation, break-glass workflow, browser plugin/password-manager behavior or real secret delivery.

## Documentation

- [`docs/product-concept.md`](docs/product-concept.md)
- [`docs/project-status.md`](docs/project-status.md)
- [`docs/software-presentation.md`](docs/software-presentation.md)
- [`docs/future-feature-ideas.md`](docs/future-feature-ideas.md)
- [`docs/architecture.md`](docs/architecture.md)
- [`docs/security-model.md`](docs/security-model.md)
- [`docs/deployment.md`](docs/deployment.md)
- [`docs/ai-usage.md`](docs/ai-usage.md)
