# Deployment

## Local Docker Compose Demo

```bash
cp .env.example .env
docker compose up --build
```

Compose reads `.env`. Do not point Compose at `.env.example`; that file is only a template for local review.

Services:

- `postgres`: PostgreSQL 16.
- `backend`: FastAPI on port `8000`.
- `frontend`: Vite dev server on port `5173` using the development-only `frontend/Dockerfile`.

## Environment Variables

- `DATABASE_URL`: SQLAlchemy database URL.
- `POSTGRES_PORT`: local host port for the Compose PostgreSQL service. The container port stays `5432`; use a different host port such as `5433` if local PostgreSQL already uses `5432`.
- `BACKEND_PORT`: local host port for the Compose backend service. The container port stays `8000`.
- `FRONTEND_PORT`: local host port for the Compose frontend service. The container port stays `5173`.
- `JWT_SECRET`: signing secret for access tokens. Use environment-specific random material.
- `VAULT_MASTER_KEY`: master material used to derive the Fernet vault key. Use environment-specific random material.
- `ACCESS_TOKEN_EXPIRE_MINUTES`: JWT lifetime.
- `AUTO_MIGRATE`: runs the MVP startup migration helper.
- `SEED_DEMO_DATA`: creates demo users and sample workflows. Use `true` only for local demo/review; production and non-demo staging must use `false`.
- `CORS_ORIGINS`: JSON array of allowed frontend origins, for example `["https://accesshub.example.com"]`.
- `AUTH_MODE`: authentication mode. Supported values are `demo_password`, `oidc_mock` and future placeholder `oidc`.
- `AUTH_DEMO_PASSWORD_ENABLED`: enables demo password login only when `AUTH_MODE=demo_password`.
- `AUTH_MOCK_OIDC_ENABLED`: enables mock OIDC callback only when `AUTH_MODE=oidc_mock`.
- `AUTH_MOCK_OIDC_ALLOWED_DOMAINS`: comma-separated or JSON list of email domains allowed by the mock OIDC provider, for example `accesshub.local` or `["accesshub.local"]`.
- `AUTH_MFA_REQUIRED`: requires MFA readiness. Password login cannot satisfy this; mock OIDC must provide configured provider claim values.
- `VITE_API_BASE_URL`: frontend API origin.
- `VITE_DEMO_MODE`: frontend build/runtime flag for local demo behavior.

There are no real production OIDC settings yet. Do not configure Okta, Azure AD, Microsoft Entra ID, Google, Auth0, JWKS URLs, authorization-code exchange, refresh-token rotation or SAML as if they were implemented.

There is also no external secrets infrastructure setting in the MVP. `VAULT_MASTER_KEY` powers the internal Fernet-based vault; do not configure HashiCorp Vault, AWS Secrets Manager, KMS/HSM, envelope encryption, browser secret delivery or automatic external rotation as if they were implemented.

## Startup Migration Helper

The current startup migration helper is intentionally narrow and supports only SQLAlchemy `sqlite` and `postgresql` dialects. Unsupported dialects fail at startup instead of attempting best-effort DDL.

When `AUTO_MIGRATE=true`, startup:

- creates missing tables, including `auth_providers`, `auth_identities`, `auth_sessions`, `provisioning_jobs`, `approval_policies`, `approval_decisions`, `access_review_campaigns`, `access_review_items`, `access_revocation_requests`, `manual_tasks`, `secret_versions`, `notifications` and `notification_deliveries`;
- adds audit hardening columns/indexes to legacy `audit_events`, including category, actor session/provider/MFA context, correlation/idempotency/request context and SHA-256 hash-chain fields;
- adds legacy-missing service columns for `provisioning_type`, `provisioning_config` and `contains_secrets`;
- adds legacy-missing request columns for `policy_id`, `policy_name`, `policy_effect`, `policy_snapshot` and `approval_decision_summary`;
- adds temporary-access columns/indexes, including `access_requests.expires_at`, `access_grants.request_id`, `access_grants.expires_at`, `access_grants.expiration_processed_at`, `access_grants.revoked_by_id` and non-null `access_grants.revocation_reason`;
- adds access-revocation-request columns/indexes, including request status/source/reason/priority/suppression, policy/grant snapshots, decision/evidence fields, actor timestamps, `manual_tasks.access_revocation_request_id` and the unique open-request guard on pending approval/action requests;
- adds Vault Maturity columns/indexes for `secret_records`, `secret_versions` and `secret_access_grants`, including current version, rotation-required metadata, last rotated/revealed timestamps, force-rotation-after-reveal, reveal leases/read limits and linked `access_grant_id`;
- seeds the default approval policies;
- backfills existing access requests with policy snapshots, decision summaries and safe handling for legacy pending `auto_approve` requests;
- backfills initial `SecretVersion` rows for legacy secrets and normalizes vault maturity defaults;
- backfills demo provisioning settings and creates jobs for already-approved requests;
- rejects legacy expired temporary pending/approved requests and cancels their non-terminal provisioning jobs during backfill;
- verifies/creates access-review indexes for campaign status, item campaign/grant/reviewer/decision fields and the unique campaign/grant/reviewer-type guard;
- verifies/creates access-revocation-request indexes and backfills legacy `pending_revocation` grants into pending-action revocation requests and live revoke manual tasks where required;
- repairs notification tables by adding missing columns and verifies/creates notification indexes for recipient, event type, entity, created time, delivery channel, delivery created time, delivery notification id and unique dedupe keys;
- backfills existing audit events into a deterministic application-level hash chain and verifies/creates the unique partial `uq_audit_events_chain_index` index on `audit_events(chain_index) WHERE chain_index IS NOT NULL`;
- verifies or creates the unique partial index `uq_access_grants_active_identity` on outstanding grants.

Approval-policy backfill uses the same backend policy helper as new requests. Auto-approved legacy requests are approved by the system policy effect and receive a provisioning job, but no arbitrary actor is recorded and no active grant is created until the provisioning engine runs. Pending approval routes are validated during backfill so impossible routes fail visibly instead of becoming dead pending work. Legacy temporary requests that already expired while still pending/approved are rejected, and their open provisioning jobs are canceled.

The audit chain index must be unique on `audit_events(chain_index)` with predicate `chain_index IS NOT NULL`. The outstanding grant index must be unique on `access_grants(employee_id, service_id, access_level_id)` with predicate covering `status IN ('active', 'pending_revocation')`. The open revocation request index must be unique on `access_revocation_requests(access_grant_id)` with predicate covering `status IN ('pending_approval', 'pending_action')`. Startup accepts a valid legacy active-only outstanding-grant index long enough to replace it, and fails if an expected index name exists but has an unrelated shape. Access-review, access-revocation-request and notification indexes are also shape-checked; startup fails if a named index exists with incompatible columns or uniqueness.

For legacy databases with duplicate outstanding grants, remediate before restart:

1. Find duplicate rows with `status IN ('active', 'pending_revocation')`, grouped by `employee_id`, `service_id` and `access_level_id`.
2. Decide which outstanding grant remains authoritative.
3. Revoke or merge extra active/pending-revocation rows so each tuple has at most one outstanding grant.
4. Restart with `AUTO_MIGRATE=true` so the helper can create or verify the partial unique index.

Do not bypass this check by dropping data blindly; the invariant is what prevents the provisioning engine from creating duplicate outstanding grants.

For legacy databases with duplicate open revocation requests, remediate before restart:

1. Find duplicate rows with `status IN ('pending_approval', 'pending_action')`, grouped by `access_grant_id`.
2. Decide which open request remains authoritative, preserving the security-sensitive source/reason/suppression metadata that should govern the grant.
3. Move extra open rows to a terminal status such as `canceled` or `completed` only after reviewing audit context.
4. Restart with `AUTO_MIGRATE=true` so the helper can create or verify the open-request partial unique index and backfill any missing live revoke manual tasks.

Do not merge by blindly overwriting request metadata; duplicate handling in the app is intentionally idempotent and metadata-preserving.

## Audit Hardening Operations

Audit Hardening needs no external infrastructure in the MVP. The backend stores audit events in the application database, sanitizes metadata before persistence/export and maintains an application-level SHA-256 chain with `chain_index`, `previous_hash` and `event_hash`.

Operational checks:

- Audit and notification producers use the shared `backend/app/sanitization.py` sanitizer, so runbooks should treat persisted/exported metadata as filtered operational context, not as a raw payload archive.
- Security Admin and Auditor can use `GET /audit-events` with filters and pagination for review.
- `GET /audit-events/export?format=csv|json` returns sanitized export data. CSV output neutralizes cells that could be interpreted as formulas.
- `GET /audit-events/integrity` recomputes the chain and reports valid/broken event details.
- Middleware captures bounded `X-Request-ID`, `X-Correlation-ID`, `Idempotency-Key`, method, path and client IP context. The response echoes `X-Request-ID` and `X-Correlation-ID`.

Boundary for runbooks: this is tamper-evident application-level audit integrity, not immutable storage. No WORM bucket, SIEM stream, external archive, external cryptographic timestamping, legal-grade signing/notarization or compliance certification is configured or required by the MVP.

## Vault Maturity Operations

Feature 8 needs no external secrets manager for the MVP. The backend uses `VAULT_MASTER_KEY` to derive the internal Fernet vault key, stores encrypted secret values in the application database and returns plaintext only from `POST /vault/secrets/{id}/reveal`.

Operational behavior:

- `GET /vault/secrets` and `GET /vault/secrets/{id}/versions` are metadata-only surfaces.
- Reveal requires a valid explicit grant, an 8+ character trimmed reason and `acknowledged_sensitive_access=true`; Auditor cannot reveal.
- Provisioning-created `SecretAccessGrant` rows are linked to the created `AccessGrant` and inherit its expiry where applicable.
- Linked secret grants are no longer revealable when the linked service access is no longer active; grant revoke/offboarding removes or relinks them where appropriate.
- Rotation status is computed from `rotation_required_at` and `rotation_due_at`. `POST /vault/secrets/{id}/rotate` is the manual operation that creates the next `SecretVersion` and updates current-version metadata.
- Dashboard overdue secret rotation counts are scoped through the same visible-secret rules as the vault API.
- Audit/export/notification payloads are sanitized and must not include plaintext, ciphertext, `provisioning_config` or configured secret-id lists.

Boundary for runbooks: do not describe this as HashiCorp Vault, AWS Secrets Manager, KMS/HSM-backed custody, envelope encryption, automatic external credential rotation, a break-glass process, browser plugin/password-manager behavior or real secret delivery.

## Temporary Access Expiration Runbook

AccessHub does not run a background worker, scheduler, cron loop or queue consumer for temporary access expiration. The backend exposes an explicit manual endpoint:

```bash
curl -X POST \
  -H "Authorization: Bearer <token>" \
  https://api.accesshub.example.com/access-expirations/process
```

Operational behavior:

- Security Admin processes all expired temporary grants and requests.
- Service Owners process only services they own.
- Expired active grants become `pending_revocation` and receive `expiration_processed_at`.
- Expired pending/approved temporary requests are rejected.
- Non-terminal provisioning jobs for expired requests are canceled.
- Audit events and in-app notifications are written.
- Re-running the endpoint is safe for already-processed rows because the query selects only active expired grants and still-open expired requests.

After processing, operators should review `pending_revocation` grants and the Revocation Requests view. Expired grants get or reuse a pending-action revocation request. Operators should execute the request for `api_mock`/`vault`, complete the linked revoke manual task for manual/invite/hybrid services, call `/access-grants/{id}/revoke` directly where appropriate, or close the access through offboarding. Final revocation records actor/reason and removes service-linked vault grants only when no other outstanding grant remains for the employee/service.

If production needs timed processing, schedule this endpoint from external infrastructure with a Security Admin service account and a reviewed runbook. Do not describe the MVP as having automatic background revocation or real external SaaS revoke.

## Access Revocation Operations

AccessHub does not run a background revoke worker or call external SCIM/OAuth deprovisioning APIs. The backend exposes explicit revocation request actions:

```bash
curl -X POST \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"grant_id":"<grant-id>","reason_code":"manager_request","reason_note":"Access no longer required."}' \
  https://api.accesshub.example.com/access-revocation-requests
```

Operational behavior:

- Normal active-grant revoke requests start as `pending_approval`.
- Approve moves the request to `pending_action`, marks the grant `pending_revocation` and creates a live `ManualTask(revoke_access)` for manual/invite/hybrid services.
- `POST /access-revocation-requests/{id}/execute` finalizes only `api_mock` and `vault` pending-action requests with evidence.
- Manual/invite/hybrid services are finalized through the linked manual task with evidence and optional external reference.
- Cancel is allowed only while the request is `pending_approval`; `pending_action` must be executed, manually completed, directly revoked or closed by offboarding.
- Security Admin can use emergency revoke for immediate final internal revoke and may suppress target notification for security scenarios.
- Duplicate open requests are intentionally idempotent and preserve existing source/reason/suppression metadata.
- Direct `/access-grants/{id}/revoke` and offboarding complete relevant open revocation requests.

Boundary for runbooks: do not document this as real SaaS deprovisioning, automatic rollback or mass revoke automation. External account closure still needs production connectors or a reviewed manual runbook outside the MVP.

## Notification Delivery Behavior

Notification delivery is local to the application database in this MVP:

- `in_app` rows back the frontend bell/drawer experience.
- `email_mock` rows record what an email delivery would have contained.
- `slack_mock` rows record what a Slack delivery would have contained.
- `/notification-deliveries` exposes those rows only to Security Admin and Auditor.

No SMTP server, Slack app token, webhook endpoint, WebSocket service, push provider or background retry worker is required or used. Do not configure production runbooks as if `email_mock` or `slack_mock` notify people outside AccessHub; they are review/demo delivery-log rows only.

Notification payloads are redacted before storage. They should contain compact workflow context and must not contain vault plaintext, encrypted values, `provisioning_config`, configured secret-id lists or full nested snapshots.

## Non-Demo Bootstrap

The current MVP does not include a dedicated first-admin bootstrap CLI. For non-demo environments, use this controlled process:

1. Provision PostgreSQL and create an environment-specific `.env`.
2. Replace `JWT_SECRET`, `VAULT_MASTER_KEY`, `DATABASE_URL`, `CORS_ORIGINS` and `VITE_API_BASE_URL`.
3. Set `SEED_DEMO_DATA=false`, `AUTH_DEMO_PASSWORD_ENABLED=false` and avoid `AUTH_MODE=demo_password` for real environments. Demo accounts and password `demo123` must not exist in non-demo environments.
4. For MVP bootstrap, set `AUTO_MIGRATE=true` only long enough to create the initial schema, approval-policy/provisioning/notification/expiration columns and outstanding-grant guardrails, or run equivalent reviewed migrations if external migration tooling is added.
5. Create the first Security Admin through a one-time reviewed bootstrap script or database migration that uses the application password hashing code. Keep that script out of normal startup.
6. After bootstrap, prefer `AUTO_MIGRATE=false` when schema changes are managed explicitly.

Do not temporarily enable `SEED_DEMO_DATA` in a real environment just to create an admin user; it creates known demo accounts and sample data.

## Auth Mode Runbook

Local password demo:

- `AUTH_MODE=demo_password`
- `AUTH_DEMO_PASSWORD_ENABLED=true`
- `SEED_DEMO_DATA=true`
- `AUTH_MFA_REQUIRED=false`

Mock SSO readiness demo:

- `AUTH_MODE=oidc_mock`
- `AUTH_MOCK_OIDC_ENABLED=true`
- `AUTH_MOCK_OIDC_ALLOWED_DOMAINS=accesshub.local`
- `SEED_DEMO_DATA=true` if using seeded employees
- optional `AUTH_MFA_REQUIRED=true` only when the mock provider claim can contain an accepted value such as `mfa`, `otp`, `webauthn` or `phishing_resistant`

The local frontend mock SSO button sends a demo `amr=["mfa"]` claim so the readiness flow can show an MFA-satisfied session when `AUTH_MFA_REQUIRED=true`. Mock OIDC maps only existing active employees. It does not create users, raise privileges, validate real IdP tokens, perform code exchange or issue refresh tokens. Normal authorization still uses `Employee.role` from the database.

Future real OIDC:

- `AUTH_MODE=oidc` is reserved as a future mode.
- No real Okta/Azure/Entra/Google/Auth0 provider configuration, JWKS verification, callback code exchange, refresh rotation or SAML handler is implemented yet.
- Keep production runbooks explicit about an external/manual identity bootstrap until real SSO is added.

## Frontend Production Image

`frontend/Dockerfile` is for local Compose and runs the Vite dev server. Production static hosting should use `frontend/Dockerfile.prod`, which builds Vite assets and serves them with Nginx:

```bash
docker build \
  -f frontend/Dockerfile.prod \
  --build-arg VITE_API_BASE_URL=https://api.accesshub.example.com \
  --build-arg VITE_DEMO_MODE=false \
  -t accesshub-frontend:prod \
  frontend
```

The production Dockerfile defaults `VITE_API_BASE_URL` to `http://localhost:8000` so a standalone image does not silently send `/api/*` calls to the static Nginx fallback. For real deployments, pass the final browser-visible API origin explicitly. If frontend and backend are served from the same origin behind an external reverse proxy, set `VITE_API_BASE_URL=/api` and route `/api` to the backend in that proxy. The bundled static Nginx config serves the SPA only; it does not proxy API traffic by itself. If frontend and backend are separate origins, set `CORS_ORIGINS` on the backend to the exact frontend URL.

## Cloud Deployment Notes

For Render, Railway or Fly:

1. Provision a PostgreSQL database.
2. Deploy backend with the `backend/Dockerfile`.
3. Deploy frontend with `frontend/Dockerfile.prod` or an equivalent static Vite build behind Nginx/CDN.
4. Set strong `JWT_SECRET` and `VAULT_MASTER_KEY`.
5. Set `CORS_ORIGINS` to the exact frontend origin.
6. Keep `SEED_DEMO_DATA=false` and demo password login disabled for real environments after bootstrapping initial admin users.

For a public demo, leave seed data enabled but use non-sensitive demo-only secrets.

## Delivery Archive Checklist

- `.env` is not included in the archive; `.env.example` is included.
- `docker compose config` succeeds after `cp .env.example .env`.
- `docker compose build` succeeds for backend and local frontend images.
- `docker compose up -d --wait` reaches healthy Postgres/backend and running frontend.
- Demo accounts are documented as demo-only and disabled in production plans.
- Frontend production image notes reference `frontend/Dockerfile.prod`, not the Vite dev-server Dockerfile.
- Security notes document remaining MVP limits, especially application-level audit integrity boundaries and internal vault key management.
- Startup migration notes are reviewed before using a legacy database, especially approval-policy backfill, temporary-access columns, access-review/access-revocation-request tables/indexes, Vault Maturity tables/columns/backfill, pending-revocation request/task backfill, stale temporary request handling, notification-index validation, audit hash-chain backfill and duplicate outstanding/open-revocation remediation.
- Temporary access runbook makes clear that `/access-expirations/process` is explicit and no background worker or automatic external revoke is included.
- Access revocation runbook makes clear that requests/manual tasks/direct revoke/offboarding are internal AccessHub controls, not real SCIM/OAuth deprovisioning, rollback or mass revoke automation.
- Notification delivery notes make clear that `email_mock` and `slack_mock` do not send external messages.
- Auth notes make clear that mock OIDC and MFA claim status are readiness/demo features, not production SSO/MFA.
- Audit notes make clear that hash-chain verification is tamper-evident inside the application database and is not WORM/SIEM/notarized/certified evidence.
- Vault notes make clear that Feature 8 is an internal encrypted workflow with manual rotation metadata/status, not external vault/KMS/HSM infrastructure, automatic external rotation or secret-delivery integration.
