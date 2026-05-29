# AccessHub Architecture

## System Shape

AccessHub is a monorepo with a FastAPI backend, React frontend and PostgreSQL database.

- Frontend: React, TypeScript, Vite, operational dashboard UI.
- Backend: FastAPI, SQLAlchemy, Pydantic, session-aware JWT auth, RBAC policies.
- Database: PostgreSQL in Docker Compose.
- Demo data: seeded automatically on startup for review scenarios.

## Backend Responsibilities

The backend owns all authorization and state transitions. The frontend can hide actions for convenience, but every sensitive operation is checked by the API.

Main API groups:

- `/auth`: public auth config, demo password login, mock OIDC callback, current session, logout, current user and provider metadata.
- `/employees`: employee directory and HR-created employees.
- `/services`: service catalog and access levels.
- `/connectors`: mock external connector sync status.
- `/access-requests`: access request lifecycle.
- `/provisioning-jobs`: job queue for approved requests, with run and completion actions.
- `/access-grants`: current, pending-revocation and revoked access records.
- `/access-revocation-requests`: revoke request workflow with create, approve, reject, cancel and execute actions before final internal revoke.
- `/access-expirations`: explicit processing endpoint for expired temporary access.
- `/access-review-campaigns`: access review campaign lifecycle and review-item decisions.
- `/manual-tasks`: manual operational tasks with scoped list/filtering and complete/reject/escalate/cancel actions.
- `/lifecycle`: onboarding and offboarding plans.
- `/vault`: internal encrypted secret records, metadata-only version history, rotation metadata, reveal audit and manual rotate.
- `/notifications`: current-user in-app notifications, unread count, mark one read and mark all read.
- `/notification-deliveries`: mock delivery history for Security Admin/Auditor review.
- `/audit-events`: Security Admin/Auditor audit history with filters, pagination, CSV/JSON export and integrity verification.
- `/dashboard`: risk and operations summary.

## Domain Model

Core entities:

- Employee belongs to a Department and has an application role.
- AuthProvider stores readiness metadata for demo password, mock OIDC and future provider records: provider type, display name, allowed domains, claim names, role mapping policy and MFA claim settings.
- AuthIdentity links an external provider subject to an existing Employee and stores a sanitized allowlist claims snapshot. It does not create employees.
- AuthSession represents an issued login session. JWT access tokens contain its `sid`; backend auth dependencies reject sidless tokens, revoked sessions and expired sessions.
- Service has an owner, criticality, connector type, provisioning type and access levels. It also has internal provisioning config that is not exposed by public response schemas.
- ApprovalPolicy stores seeded backend policy definitions with priority, effect, simple conditions and approval steps.
- AccessRequest captures requested access, decision and completion state. It also stores optional timezone-aware `expires_at` for temporary access, the evaluated policy name/effect, a policy snapshot and an approval decision summary for stable API responses.
- ApprovalDecision records each service-owner/security approval step, actor, note and decision metadata.
- ProvisioningJob is created when an access request is approved. It stores provisioning type, status, run log, internal config snapshot and actor timestamps.
- AccessGrant is the resulting access record created only by the provisioning engine. It stores request lineage, optional `expires_at`, `expiration_processed_at`, revocation actor and revocation reason.
- AccessRevocationRequest stores revoke intent and workflow state over an `AccessGrant`: status, source, reason code/note, priority, notification-suppression flag, policy/grant snapshots, decision/evidence fields, external reference and lifecycle actor timestamps. Open statuses are `pending_approval` and `pending_action`.
- AccessReviewCampaign stores a named review run, optional service scope, reviewer types, due date and lifecycle status: `draft`, `active`, `completed` or `cancelled`.
- AccessReviewItem stores one reviewer assignment for one active grant in a campaign. Reviewer types are `service_owner` and `manager`; decisions are `keep`, `revoke`, `needs_investigation` or `null` while unresolved.
- ManualTask stores assigned operational follow-up for manual provisioning, invite verification, manual revoke, secret rotation and access-review work. It tracks assignee, due date, priority, status, evidence, external reference, escalation reason and links back to provisioning jobs, requests, grants, review items, lifecycle plans or secrets.
- LifecyclePlan groups onboarding/offboarding actions for an employee.
- SecretRecord stores encrypted vault values, masked hints, current version, rotation metadata, last rotation and last reveal timestamps.
- SecretVersion stores per-version metadata and encrypted historical values: version number, key version, masked hint, creator, creation time, rotation due date and rotation reason. Public version responses are metadata-only.
- SecretAccessGrant gives a user explicit reveal access to a vault record. It can be linked to an `AccessGrant`, can expire and can be limited by reveal count/read-once behavior.
- Notification stores an in-app event for one active recipient, including event type, severity, entity link, target UI section, read timestamp and redacted metadata.
- NotificationDelivery stores mock per-channel delivery rows for `in_app`, `email_mock` and `slack_mock`, including payload, recipient address, status, attempts and provider message id. These rows are an audit/demo delivery log, not external network sends.
- AuditEvent records who did what, when and why, plus category, sanitized metadata, actor session/provider/MFA context, request/correlation context and application-level SHA-256 hash-chain fields.

Auth modes:

- `demo_password`: local/demo password login through `/auth/login` when explicitly enabled.
- `oidc_mock`: demo/readiness SSO flow through `/auth/oidc/mock/callback`.
- `oidc`: reserved future mode. Real production OIDC is not implemented.

Normal app authorization is not delegated to IdP claims. Backend authorization continues to use `Employee.role` from the database. Mock provider role/group claims are compared to that role for audit/enforcement, but they do not elevate or rewrite the employee role.

Provisioning types:

- `api_mock`: a simulated API step that auto-completes and creates the internal grant.
- `manual`: creates a manual task and waits for explicit completion.
- `invite`: records an invite step and waits for explicit completion.
- `hybrid`: records a mock API step plus a manual task, then waits for explicit completion.
- `vault`: prepares vault access, auto-completes through the engine and can grant configured secret reveal access without exposing plaintext.

## Data Flow

Authentication:

1. The frontend calls `GET /auth/config` before rendering login options. It shows demo accounts only when the backend reports password/demo availability and labels mock SSO as mock/demo.
2. In `demo_password` mode, `POST /auth/login` verifies the existing employee password, requires an active employee and creates an `AuthSession`. If `AUTH_MFA_REQUIRED=true`, password login is rejected because password mode cannot satisfy MFA.
3. In `oidc_mock` mode, `POST /auth/oidc/mock/callback` accepts only enabled mock providers and allowed email domains. It maps the subject/email to an existing active employee; it does not create users.
4. Mock OIDC MFA is satisfied only when the configured provider claim contains one of the configured accepted values. Client-controlled booleans are not trusted.
5. Provider role/group claims are audited when they do not match `Employee.role`; optional provider enforcement can reject the login. They do not grant application roles.
6. Login returns a JWT with `sid` plus session metadata. Every protected endpoint verifies the JWT and the active `AuthSession`.
7. `GET /auth/session` returns auth method, provider key and MFA status for the current session.
8. `POST /auth/logout` sets `AuthSession.revoked_at`; later use of that token fails.
9. Claims snapshots and auth audit metadata use sanitization. Tokens, passwords, secrets, codes, assertions, API keys and raw unknown claims are not stored.

Real Okta, Azure AD, Microsoft Entra ID, Google, Auth0 or other production OIDC, JWKS verification, authorization-code exchange, refresh-token rotation, SAML and real MFA enrollment/challenges are outside the implemented system.

Access request:

1. User creates request for self or an eligible target employee.
2. Backend evaluates enabled approval policies by priority and stores the selected policy snapshot on the request.
3. `auto_approve` requests are moved to approved by the policy engine and get a provisioning job immediately; no access grant exists yet.
4. `require_approval` requests expose a route and next step. The UI shows the route/decisions and only enables approve/reject for the current step.
5. Approve/reject writes an `ApprovalDecision`. A rejection closes the request; the final approval step moves the request to approved and creates one provisioning job.
6. Service owner or Security Admin runs the job through `/provisioning-jobs/{id}/run`.
7. `api_mock` and `vault` jobs can complete during run. `manual`, `invite` and `hybrid` jobs move to a waiting status.
8. Waiting jobs are finished through `/provisioning-jobs/{id}/complete`.
9. The provisioning engine rejects the job if the approved temporary request has already expired.
10. The provisioning engine creates the active access grant, copies `expires_at` from the request, marks the request completed and writes audit events.

Seeded approval policies:

- `Low risk auto-approve`: low-risk access on low/medium criticality services without secrets is approved by policy and queued for provisioning.
- `Privileged two-step approval`: risk score 9+ or privileged level names such as admin/root/owner/billing require service owner approval followed by a distinct Security Admin.
- `High risk owner or security approval`: high-risk, critical or secret-bearing access needs Service Owner or Security Admin approval.
- `Default owner approval`: all remaining requests need Service Owner or Security Admin approval.

The policy engine is intentionally narrow in the MVP. Conditions are simple backend data checks such as risk score, service criticality, secret-bearing services and privileged access-level names; there is no public policy CRUD UI or arbitrary policy language.

The legacy `/access-requests/{id}/complete` endpoint no longer creates grants. It returns a conflict directing callers to the provisioning job endpoints.

Temporary access and expiration:

1. A create-request payload can include `expires_at`. The API accepts only timezone-aware future datetimes; date-only, timezone-naive and past values are rejected.
2. Permanent access omits `expires_at`.
3. Provisioning copies request expiry to the grant and stores `request_id` on the grant for lineage.
4. `GET /access-grants` supports expiration filters: `temporary`, `permanent`, `expiring`, `expired` and `pending_revocation`; `within_days` controls the expiring window.
5. `POST /access-expirations/process` is an explicit manual operation. There is no background worker in the MVP.
6. Security Admin processes all grants/requests. Service Owners process only owned-service scope.
7. Expired active grants move to `pending_revocation`, receive `expiration_processed_at`, and get or reuse a pending-action `AccessRevocationRequest` with source `expiration` and reason `expired`. Audit and notification events are written.
8. Expired pending/approved temporary requests are rejected. Their non-terminal provisioning jobs are canceled.
9. The operation is idempotent for already-processed items because it selects only active expired grants and still-open temporary requests.
10. Final removal of access uses revocation request execution, linked revoke manual task completion, `POST /access-grants/{id}/revoke` or offboarding; expiration processing does not perform real external SaaS revocation.

Access revocation requests:

1. `POST /access-revocation-requests` creates a request for an active or pending-revocation grant. Normal active-grant requests start as `pending_approval`.
2. Statuses are `pending_approval`, `pending_action`, `completed`, `rejected`, `canceled` and `failed`.
3. Reason codes are `expired`, `manager_request`, `security_risk`, `role_change` and `campaign_decision`. Sources are `user_request`, `manager_request`, `security_request`, `expiration` and `access_review`.
4. Visibility follows grant visibility: Security Admin, Auditor and HR see the full revocation inventory; managers see self, direct reports and owned-service scope; other users see self/requester and owned-service scope.
5. Approval or system-generated pending-action paths move the request to `pending_action`, mark the grant `pending_revocation`, write the stable revocation reason and create a live `ManualTask(revoke_access)` for `manual`, `invite` and `hybrid` services.
6. `api_mock` and `vault` services can be finalized by `POST /access-revocation-requests/{id}/execute` with evidence and optional external reference. `manual`, `invite` and `hybrid` services finalize through the linked revoke manual task.
7. Reject closes only `pending_approval` requests as `rejected`. Cancel is allowed only from `pending_approval`. `pending_action` must be executed, completed through the linked manual task, directly revoked, or closed by offboarding.
8. Duplicate open request creation is idempotent. Existing open request metadata, suppression and reason/source snapshots are preserved; security-sensitive fields are not overwritten by later duplicate calls.
9. Security Admin emergency revoke can immediately mark pending action and complete final internal revoke. When an open request already exists, the emergency path completes it using stored metadata instead of replacing that metadata.
10. Pending-revocation grants get or reuse a pending-action request. Startup migration backfills legacy `pending_revocation` grants into revocation requests and creates live revoke manual tasks where required.
11. Dashboard counters `open_revocation_requests`, `revocation_requests_pending_approval` and `revocation_requests_pending_action` use the same scoped visibility query.

Offboarding:

1. HR or Security Admin starts offboarding.
2. Backend marks the employee as offboarding.
3. Non-terminal provisioning jobs for the employee are canceled.
4. Pending/approved requests are rejected.
5. Active and pending-revocation grants are revoked, relevant open revocation requests are completed and vault grants are deleted.
6. All affected items are listed in the lifecycle checklist.
7. Audit records one `access_grant.revoked` event per revoked grant, plus lifecycle summary context for completed revocation requests, revoked vault grants, rejected requests and canceled jobs.

Direct grant revoke:

1. Security Admin or the owning Service Owner calls `POST /access-grants/{id}/revoke` with a reason.
2. Only `active` and `pending_revocation` grants can be revoked.
3. The backend records `revoked_at`, `revoked_by` and `revocation_reason`, completes any relevant open revocation request, then writes audit and notification events.
4. Service-linked vault secret access is removed or relinked based on whether another active grant still justifies it for the same employee/service.

Access Review Campaigns:

1. Security Admin creates a campaign through `POST /access-review-campaigns` with name, optional description, optional timezone-aware `due_at`, optional `service_ids` scope and reviewer types.
2. Duplicate `reviewer_types` are rejected during request validation with `422`. Activation also deduplicates reviewer types from legacy stored scope so old bad data does not produce duplicate items or a server error.
3. A new campaign starts as `draft`. Only Security Admin can activate, complete or cancel it.
4. Activation selects matching `active` grants only. It creates `AccessReviewItem` rows for active service owners and/or managers depending on campaign scope. Each campaign/grant/reviewer-type tuple is protected by a unique constraint.
5. Security Admin and Auditor can read all campaigns/items. Other users see campaigns only when they are the assigned reviewer or the employee whose grant is under review.
6. Assigned manager/service-owner reviewers can decide their assigned items while the campaign is `active`. Security Admin can decide unresolved items as an override. Auditor and employees are read-only.
7. Backend self-review protection blocks `keep` when the actor is the employee on the grant. Reviewers can still choose `revoke` or `needs_investigation` where authorized.
8. Item decisions are terminal. Campaign completion is blocked while any item decision is still `null`.
9. A `revoke` decision creates or reuses a pending-action `AccessRevocationRequest`, marks the internal grant `pending_revocation` and records the decision note as revoke context. It does not run external SaaS deprovisioning and does not replace final request execution, linked manual task completion, direct `POST /access-grants/{id}/revoke` or offboarding.
10. Campaign cancel is allowed from `draft` or `active`; item decisions are blocked after completed/cancelled status.
11. Audit events are written for campaign create/activate/complete/cancel, item decisions and review-driven revocation requests.

Onboarding uses the same request creation helper as direct access requests. Template-generated requests are evaluated by the policy engine, so low-risk template items can be auto-approved into provisioning jobs while high-risk or privileged items stay on the appropriate approval route.

Vault Maturity:

1. `GET /vault/secrets` scopes secret records to Security Admins, owners, service owners and users with valid reveal grants. The response is metadata-only: masked hint, service/owner, current version, rotation status, rotation dates, last reveal time and capability flags.
2. `POST /vault/secrets` is limited to Security Admin or owning Service Owner authority. It encrypts the submitted value, stores a masked hint, creates `current_version=1`, writes the initial `SecretVersion` and grants the creator reveal access.
3. `GET /vault/secrets/{id}/versions` returns `SecretVersion` metadata only. It does not return plaintext or ciphertext.
4. `POST /vault/secrets/{id}/reveal` is the only plaintext surface. The request must include an 8+ character trimmed reason and `acknowledged_sensitive_access=true`.
5. Reveal authorization rejects Auditor and requires a valid explicit `SecretAccessGrant`. The grant must be unexpired, not exhausted by reveal count/read-once rules and, when linked to an `AccessGrant`, the linked service access must still be active for the same employee/service and not expired.
6. Reveal decrypts only for the response body, increments reveal usage, updates last-revealed timestamps and writes sanitized audit context. If the secret requires rotation after reveal, the record is marked rotation-required.
7. `POST /vault/secrets/{id}/rotate` is a manual operation for Security Admin or owning Service Owner. It encrypts the new value, creates the next `SecretVersion`, advances `current_version`, updates masked hint and rotation metadata, clears rotation-required state and audits the action.
8. Vault provisioning jobs create linked `SecretAccessGrant` rows from internal service `provisioning_config`. The job log and public schemas do not expose plaintext, ciphertext, `provisioning_config` or configured secret-id lists.
9. Access-grant revoke/offboarding cleans linked vault grants where the service access is no longer valid, while preserving or relinking access when another active grant for the same employee/service still justifies it.

Audit Hardening:

1. The HTTP middleware reads `X-Request-ID` and `X-Correlation-ID` separately. If a correlation id is absent, it falls back to the request id. Both values are bounded and echoed on the response.
2. The same middleware stores bounded request context for audit writers: correlation id, idempotency key, request method, request path and client IP.
3. Auth dependencies bind `AuthSession` context where feasible, so audit events can include session id, auth method, provider key and MFA status.
4. Audit and notification metadata pass through the central sanitizer in `backend/app/sanitization.py` before storage/export/delivery serialization. It drops secret-like keys across nested data, including token/password/secret/cookie/authorization variants, API keys, provisioning config, configured secret-id lists, credentials, assertions, plaintext and encrypted values; long strings and large containers are truncated.
5. Every new audit event is appended with `chain_index`, `previous_hash`, `event_hash`, `hash_algorithm=sha256` and `integrity_version`.
6. PostgreSQL append uses a transaction advisory lock and the unique chain-index guard. SQLite relies on the unique guard and retry path. This protects the application-level sequence from normal concurrent app writes.
7. `GET /audit-events` supports filters for actor, exact action, action prefix, category, entity type/id, correlation id and created-at range, plus `limit`/`offset`.
8. `GET /audit-events/export?format=csv|json` uses the same filters, emits sanitized metadata and neutralizes CSV formula-prefixed cells.
9. `GET /audit-events/integrity` recomputes the chain and reports valid status, checked event count, first/last event ids, last hash and broken event details when verification fails.
10. All audit read/export/integrity endpoints require Security Admin or Auditor.

This is an application-level tamper-evident chain over normal database rows. It is not database-level append-only enforcement, WORM storage, external retention/archive, SIEM streaming, legal-grade signing/notarization or external cryptographic timestamping.

Notifications:

1. Domain producers publish notifications from request, policy, provisioning, expiration, revocation request, grant revocation, access-review, lifecycle and offboarding flows.
2. Each notification is scoped to one active employee recipient. Non-active recipients are skipped by the publisher.
3. Request producers notify requesters, target employees and current eligible approvers for created, approval-required, step-advanced, final-approved, auto-approved and rejected events.
4. Provisioning producers notify eligible service owners/Security Admins, requesters and target employees for job-created, waiting, completed and offboarding-canceled events.
5. Expiration/revocation producers notify the target employee, service owner and Security Admins when temporary access becomes pending revocation, a revocation request changes state or a grant is revoked. Security Admin/security scenarios can suppress target notification, and manual-task notifications respect that suppression.
6. Access-review producers notify assigned reviewers, Security Admins and affected grant recipients for assignments, item decisions and review-driven revoke requests.
7. Lifecycle producers notify HR/Security Admins, the actor and affected service owners for offboarding started/completed events.
8. The backend writes one `Notification` row plus three mock `NotificationDelivery` rows: `in_app`, `email_mock` and `slack_mock`.
9. Metadata and delivery payloads pass through the same sanitizer, which removes secret-like keys, provisioning config, configured secret-id lists and large values.

Notification APIs:

- `GET /notifications?limit=&unread_only=` returns only `current_user.id` notifications ordered newest first.
- `GET /notifications/unread-count` counts only unread current-user notifications.
- `POST /notifications/{id}/read` marks only the current user's matching notification read; other users' ids return `404`.
- `POST /notifications/read-all` marks all unread current-user notifications read and returns the new unread count.
- `GET /notification-deliveries?limit=` is restricted to Security Admin and Auditor and returns mock delivery rows newest first.

Frontend notification behavior is request/refresh based. The React app loads the latest notifications and unread count with the main app data, updates them after read actions, shows a bell badge/drawer, marks individual/all items read and switches to the notification's target section when that section is visible to the current role. There is no WebSocket, push subscription or background retry worker in the MVP.

Dashboard review counters:

- `active_review_campaigns` counts active campaigns visible to the current user.
- `pending_review_items` counts unresolved active review items in the current user's scope.
- `review_items_needing_investigation` counts active review items decided as `needs_investigation` in the current user's scope.
- `pending_revocations` uses the same access-grant visibility scope as the grants API.
- `open_revocation_requests`, `revocation_requests_pending_approval` and `revocation_requests_pending_action` use the same revocation-request visibility scope as the revocation request API.
- `overdue_secret_rotations` counts visible vault secrets whose rotation is overdue or explicitly required.
- `open_manual_tasks`, `overdue_manual_tasks` and `my_manual_tasks` use the same backend manual-task visibility scope as the tasks API.

## Startup Migrations

When `AUTO_MIGRATE=true`, startup runs a small migration helper before demo seeding:

- validates that the SQLAlchemy dialect is `sqlite` or `postgresql`;
- creates missing tables, including `auth_providers`, `auth_identities`, `auth_sessions`, `provisioning_jobs`, `approval_policies`, `approval_decisions`, `access_review_campaigns`, `access_review_items`, `access_revocation_requests`, `manual_tasks`, `secret_versions`, `notifications` and `notification_deliveries`;
- adds and backfills audit hardening fields on legacy `audit_events`: category, actor session/provider/MFA context, correlation/idempotency/request context, chain index, previous hash, event hash, hash algorithm and integrity version;
- adds `services.provisioning_type`, `services.provisioning_config` and `services.contains_secrets` if a legacy services table is present;
- adds policy columns to `access_requests` if a legacy requests table is present;
- adds access-expiration columns and indexes: `access_requests.expires_at`, `access_grants.request_id`, `access_grants.expires_at`, `access_grants.expiration_processed_at`, `access_grants.revoked_by_id` and non-null `access_grants.revocation_reason`;
- adds Vault Maturity columns and indexes: `secret_records.current_version`, `rotation_required_at`, `rotation_required_reason`, `last_rotated_at`, `force_rotation_after_reveal`, `rotation_interval_days`, `last_revealed_at`; `secret_versions` indexes/unique version guard; and `secret_access_grants.access_grant_id`, `expires_at`, `max_reveals`, `reveals_used`, `last_revealed_at`;
- seeds the default approval policies and backfills request policy snapshots, summaries and legacy pending auto-approvals;
- backfills demo service provisioning types and creates jobs for already-approved legacy requests;
- rejects legacy expired temporary pending/approved requests and cancels their non-terminal provisioning jobs during policy/job backfill;
- creates or verifies access-review indexes for campaign status, item campaign/grant/reviewer/decision fields and the unique campaign/grant/reviewer-type guard;
- creates or verifies access-revocation-request indexes and the unique open-request guard on `access_revocation_requests(access_grant_id)` where status is `pending_approval` or `pending_action`;
- backfills legacy `pending_revocation` grants into pending-action revocation requests and creates live revoke manual tasks where required;
- repairs legacy notification tables by adding missing columns and validates/creates notification indexes, including recipient, event type, entity, created-at, delivery channel, delivery created-at, delivery notification id and unique dedupe-key indexes;
- validates/creates audit indexes, including category, correlation id, chain index, event hash and the unique partial `uq_audit_events_chain_index` guard where `chain_index IS NOT NULL`;
- backfills existing audit rows into a deterministic SHA-256 chain ordered by `created_at` and id, sanitizing existing metadata during the backfill;
- backfills initial `SecretVersion` rows for legacy secrets and normalizes vault maturity defaults;
- verifies the outstanding grant invariant with a unique partial index on `access_grants(employee_id, service_id, access_level_id)` where `status IN ('active', 'pending_revocation')`.

The helper fails fast instead of silently repairing unsafe data when duplicate outstanding grants already exist, when duplicate open revocation requests already exist, when the expected outstanding-grant, open-revocation-request or audit chain index exists with the wrong shape, when notification indexes have incompatible shapes, when a pending approval route cannot be resolved, or when the database dialect is unsupported.
