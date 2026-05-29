# Security Model

AccessHub is not a production secret manager, but the MVP intentionally treats security as part of the product rather than UI decoration.

## Authentication

- Users authenticate through the configured auth mode: demo password for local review, or mock OIDC for SSO/MFA readiness demos.
- Passwords are stored as PBKDF2-SHA256 hashes with per-password salts.
- API requests use signed JWT bearer tokens that include `sid`.
- Each token must map to an active `AuthSession`; sidless tokens, revoked sessions and expired sessions are rejected.
- `POST /auth/logout` revokes the current session by setting `revoked_at`.
- `GET /auth/config` is public and tells the frontend which auth mode, password/demo availability, public providers and MFA readiness are enabled.
- Demo users are seeded with password `demo123` only for local review/demo. Production deployments must disable seeded demo users and demo password login.

Auth mode boundaries:

- `demo_password`: password login works only when `AUTH_MODE=demo_password` and `AUTH_DEMO_PASSWORD_ENABLED=true`.
- `oidc_mock`: mock SSO works only when `AUTH_MODE=oidc_mock` and `AUTH_MOCK_OIDC_ENABLED=true`; it maps only existing active employees and allowed email domains.
- `oidc`: reserved for future production OIDC wiring; no real OIDC provider flow is implemented.

Mock OIDC is not production SSO. The MVP does not implement real Okta, Azure AD, Microsoft Entra ID, Google, Auth0 or other OIDC code exchange, JWKS validation, refresh-token rotation, SAML or IdP tenant setup.

## Authorization

Backend RBAC is enforced for sensitive operations.

- Security Admin: full access management, access revocation workflow, emergency revoke, access review administration and vault authority.
- HR: employee lifecycle operations, access requests and role-change revocation request creation.
- Manager: can request access for employees, request revocation in allowed scope and decide assigned manager review items.
- Service Owner: can approve relevant policy steps, decide owned-service review items, provision/revoke owned-service access and manage secrets for owned services.
- Employee: can request access for self, request self cleanup revocation and read own access under review.
- Auditor: read-only access to audit/review-oriented views; Auditor cannot mutate revocation requests or reveal vault plaintext.

The frontend hides disabled actions, but the API remains the source of truth.

MVP catalog visibility is intentionally broad: authenticated users can see the employee directory, service catalog and high-level operational dashboard. Sensitive workflows such as grants, revocation requests, reviews, manual tasks, vault reveal and audit use backend role/scope checks. A stricter production deployment should decide whether directory and dashboard data need department, manager-chain or role-based redaction.

Identity provider role or group claims do not change `Employee.role`. The application role in the database remains authoritative for RBAC. When mock provider claims disagree with the stored role, the backend writes an audit event and can reject the login if provider enforcement is enabled.

## MFA Readiness

MFA support is readiness metadata, not a built-in MFA product.

- `AUTH_MFA_REQUIRED` and provider `mfa_required` can require MFA for auth readiness flows.
- Password login cannot satisfy MFA and is rejected when MFA is required.
- Mock OIDC satisfies MFA only when the configured provider claim, such as `amr`, contains one of the configured accepted values.
- The session records `mfa_required` and `mfa_status`, and the frontend displays that status.
- Client-controlled booleans or arbitrary claims do not satisfy MFA.

There is no TOTP enrollment, WebAuthn/passkey registration, push approval, device trust, recovery-code handling, remembered-device flow or step-up challenge before sensitive actions.

## Sanitization

External identity snapshots and auth audit metadata store only sanitized allowlisted claim names and compact values. The sanitizer keeps expected identity fields such as subject, email, groups, role/roles and configured provider claim names, while dropping sensitive or unknown material.

Do not store tokens, passwords, secrets, authorization codes, assertions, credentials, API keys such as `api_key`, or raw unknown profile claims in `claims_snapshot` or audit metadata.

Audit and notification metadata use the central sanitizer in `backend/app/sanitization.py`. It walks nested dict/list structures, drops sensitive key variants such as `apiKey`, `api_key`, `provisioningConfig`, `provisioning_config`, configured secret-id lists, `clientSecret`, `accessToken`, `refreshToken`, `encryptedValue`, `plainText`, `credentials`, `assertion`, `code`, token/password/secret/cookie/authorization names, and truncates long strings and oversized containers before persistence, export or delivery-log serialization.

## Approval Policies

Access requests are governed by backend approval policies. The seeded MVP policy set is deliberately small:

- Low-risk access on low/medium criticality services without secrets is `auto_approve`.
- Privileged access, defined by risk score 9+ or privileged access-level names such as admin/root/owner/billing, requires a two-step route: Service Owner, then a distinct Security Admin.
- High-risk, critical or secret-bearing access requires Service Owner or Security Admin approval.
- Everything else falls back to Service Owner or Security Admin approval.

The API stores the selected policy name/effect, a policy snapshot, approval route summary and each `ApprovalDecision` on the request response. This keeps approval history stable even if policy definitions change later.

Policy decision rules:

- Auditor and other non-write actors cannot decide requests.
- The actor must satisfy the current route step: service owner, security admin, or service owner/security admin.
- Requester and target employee cannot approve or reject their own request.
- Distinct-step rules are enforced for privileged access, so the Security Admin step cannot be completed by the same actor who approved the service owner step.
- If a pending route has no eligible actors, request creation is rejected with `409` instead of leaving a permanently pending request.

Auto-approval is bounded. It is a system policy effect, not an actor bypass: it marks the request approved, creates a provisioning job and writes audit, but it does not create an `AccessGrant`. The later provisioning run/complete action still requires an eligible actor, an active target employee and no duplicate outstanding grant.

The MVP does not expose policy CRUD UI or an arbitrary policy language.

## Provisioning Jobs

Approved access requests are fulfilled through provisioning jobs. Approval creates a job, but it does not create an active grant.

Mutation rules for `/provisioning-jobs/{id}/run` and `/provisioning-jobs/{id}/complete`:

- The actor must be a write-capable user; Auditor is blocked.
- The actor must be Security Admin or the owner of the target service.
- The actor cannot run or complete provisioning for their own request or for access granted to themselves.
- The target request must still be approved.
- The target employee must still be active.
- A duplicate outstanding grant for the same employee, service and access level is blocked. Outstanding means `active` or `pending_revocation`.
- A temporary request must not have expired before the job creates the grant.

Job visibility is scoped: Security Admin, HR and Auditor see the full provisioning inventory; managers see self, direct reports and owned-service jobs; other users see self and owned-service jobs.

`api_mock` and `vault` jobs can complete during `run`. `manual`, `invite` and `hybrid` jobs move into a waiting status and require `complete`.

## Temporary Access And Expiration

Temporary access is represented by `expires_at` on the access request and grant. Permanent access leaves `expires_at` empty.

Input rules:

- `expires_at` is optional.
- When present, it must be a timezone-aware future datetime.
- Date-only and timezone-naive values are rejected by request validation.
- Past values are rejected before policy evaluation.

Processing rules:

- Expiration is explicit. The MVP has no background worker, scheduler or automatic external revoke.
- `POST /access-expirations/process` is the only built-in expiration processing action.
- Security Admin can process all expired temporary access.
- Service Owners can process only grants and requests for services they own.
- Auditor, HR without service ownership, Manager without service ownership and Employee cannot process expirations.
- Expired active grants move to `pending_revocation` and receive `expiration_processed_at`.
- Expired pending/approved temporary requests are rejected, and non-terminal provisioning jobs for those requests are canceled.
- The process writes audit events and in-app notifications. Re-running it is safe for already-processed rows because it selects only active expired grants and still-open expired requests.

`pending_revocation` is still outstanding access. It blocks a replacement grant for the same employee/service/access-level tuple until the old grant is actually revoked.

## Access Revocation Requests

Advanced Revoke Flow makes revoke intent explicit before final internal revoke.

Request fields and states:

- `AccessRevocationRequest` statuses are `pending_approval`, `pending_action`, `completed`, `rejected`, `canceled` and `failed`.
- Reason codes are `expired`, `manager_request`, `security_risk`, `role_change` and `campaign_decision`.
- Sources are `user_request`, `manager_request`, `security_request`, `expiration` and `access_review`.
- Open requests are `pending_approval` or `pending_action`; a unique open-request guard prevents more than one open request per grant.

Create rules:

- The target grant must be `active` or `pending_revocation`.
- Auditor and other read-only actors cannot create revocation requests.
- Security Admin can create in all scope and can use emergency revoke.
- Only Security Admin can set `suppress_target_notification`.
- HR can create only `role_change` revocation requests.
- Employees can request cleanup for their own access.
- Managers can request revocation for direct reports.
- Service Owners can request revocation for owned services.

Decision and execution rules:

- Normal active-grant create starts as `pending_approval`.
- Approve is limited to Security Admin or owning Service Owner and is blocked for requester/target self-action.
- Approve moves the request to `pending_action`, marks the grant `pending_revocation`, records the stable revocation reason and creates a `ManualTask(revoke_access)` for manual/invite/hybrid services.
- Reject is allowed only from `pending_approval`.
- Cancel is allowed only from `pending_approval`; the target employee cannot cancel their own revocation request.
- `pending_action` cannot be canceled back to open access. It must be executed, completed through the linked manual task, directly revoked or closed by offboarding.
- Execute is allowed only from `pending_action`, only for `api_mock` and `vault` services, and requires evidence. Manual/invite/hybrid services must be completed through the linked manual task.
- The target employee cannot execute their own revocation request.

Duplicate and emergency safety:

- Duplicate open request creation is idempotent and returns/reuses the existing open request.
- Existing open request reason/source/suppression metadata is not overwritten by a later duplicate request.
- Security Admin emergency revoke can immediately complete final internal revoke; if an open request already exists, emergency completion uses the stored request metadata instead of replacing it.
- Suppressed target notifications are intended for Security Admin/security scenarios and are respected by revocation-request and manual-task notifications.
- Startup migration backfills legacy `pending_revocation` grants into pending-action revocation requests and live revoke manual tasks where required.

## Grant Revoke Safety

`POST /access-grants/{id}/revoke` is a separate, explicit state transition:

- The actor must be Security Admin or owner of the grant's service.
- Only `active` and `pending_revocation` grants can be revoked.
- The request requires a reason.
- The backend records `revoked_at`, `revoked_by` and `revocation_reason`.
- Any relevant open revocation request is completed and linked revoke manual tasks are canceled.
- Audit and notification events are written.

Vault cleanup is conservative. When a grant is revoked, service-linked `SecretAccessGrant` rows for the employee are removed or relinked based on whether another active grant still justifies vault access for the same employee and service. This prevents revoking one access level from accidentally deleting vault access still justified by another active grant, while keeping reveal tied to active linked service access.

## Access Review Campaigns

Access Review Campaigns run periodic review over existing `AccessGrant` rows. They do not create grants and they do not perform real external SaaS revocation.

Campaign lifecycle rules:

- Only Security Admin can create, activate, complete or cancel campaigns.
- Campaign statuses are `draft`, `active`, `completed` and `cancelled`.
- Activation is allowed only from `draft` and selects matching `active` grants.
- Completion is allowed only from `active` and is blocked while any item decision is `null`.
- Cancellation is allowed from `draft` or `active`.
- Duplicate reviewer types in create payloads are rejected with `422`; activation also deduplicates legacy stored reviewer types before item creation.

Review item rules:

- Reviewer types are `service_owner` and `manager`.
- Decisions are `keep`, `revoke`, `needs_investigation` or `null` while unresolved.
- Manager/service-owner reviewers can see and decide only assigned items.
- Security Admin can see every item and can override unresolved items.
- Auditor can see every item but cannot decide or mutate campaigns.
- Employee can see own grants under review as read-only.
- The backend blocks self-`keep`, so an assigned reviewer cannot keep their own access grant.
- Item decisions are terminal; a later duplicate decision returns a conflict.

Revoke safety:

- A review `revoke` decision creates or reuses a pending-action revocation request, changes an `active` internal grant to `pending_revocation` and writes audit/notification events.
- It does not call external Google/Slack/GitHub/Figma APIs and does not remove real external roles or accounts.
- Final internal revocation remains explicit through revocation request execution, linked manual task completion, direct `POST /access-grants/{id}/revoke` or offboarding.
- `pending_revocation` remains outstanding and still blocks duplicate grants until final revoke.

Dashboard counts for `active_review_campaigns`, `pending_review_items`, `review_items_needing_investigation`, `pending_revocations`, `open_revocation_requests`, `revocation_requests_pending_approval` and `revocation_requests_pending_action` use backend scopes. Non-admin/non-auditor users see counts only for assigned review items or own access under review, pending revocations use the same access-grant visibility rules as the grants API, and revocation request counts use the same scope as the revocation request API.

## Audit

Audit events are normal database records written by the backend for sensitive actions, with application-level tamper-evident fields:

- event category and sanitized metadata;
- actor id plus session id, auth method, provider key and MFA status when an `AuthSession` is available;
- bounded correlation id, idempotency key, request method, request path and client IP from middleware context;
- `chain_index`, `previous_hash`, `event_hash`, `hash_algorithm=sha256` and `integrity_version`.

`GET /audit-events`, `/audit-events/export` and `/audit-events/integrity` require Security Admin or Auditor. The list/export endpoints support actor/action/action-prefix/category/entity/correlation/date filters and pagination. CSV export neutralizes formula-prefixed cells, and both CSV/JSON export use sanitized metadata.

`/audit-events/integrity` recomputes the chain and reports whether it is valid. If verification fails, the response identifies the broken event id, chain index and reason.

Boundary: this is not immutable audit storage. Database administrators or compromised database credentials could still modify rows and recompute fields. Production hardening should add database-level append-only controls, restricted write paths, external WORM/SIEM export, external cryptographic timestamps or legal-grade signing/notarization before treating audit rows as independent compliance evidence.

## Notifications

In-app notification APIs are current-user scoped:

- `/notifications` returns only rows where `recipient_id` is the authenticated user.
- `/notifications/unread-count` counts only the authenticated user's unread rows.
- `/notifications/{id}/read` can mark only the authenticated user's notification. A notification owned by another user is treated as not found.
- `/notifications/read-all` updates only unread rows for the authenticated user.

Notification producers target active recipients derived from the business flow: requesters, target employees, current eligible approvers, provisioning actors, review assignees, HR/Security Admins and affected service owners. The publisher skips non-active recipients.

Notification payloads are redacted before storage and delivery-log serialization. The sanitizer removes metadata keys that look like plaintext secrets, encrypted values, provisioning configuration, configured secret-id lists, tokens, passwords, API keys or raw values; nested lists are bounded and long strings are truncated. Notification payloads must not carry vault plaintext, encrypted vault values, `provisioning_config`, configured secret-id lists or full nested snapshots.

`NotificationDelivery` rows are visible only through `/notification-deliveries`, which requires Security Admin or Auditor. The rows are mock delivery evidence for `in_app`, `email_mock` and `slack_mock`; they are not proof that an external email, Slack message or push notification was sent.

## Vault

Feature 8 / Vault Maturity is an internal encrypted vault workflow. It is not HashiCorp Vault, AWS Secrets Manager, KMS/HSM custody, envelope encryption or a password-manager/browser-delivery product.

Secret values are encrypted with Fernet using a key derived from `VAULT_MASTER_KEY`. The database stores:

- encrypted value;
- masked hint;
- owner;
- service;
- key version;
- current version;
- rotation due date, required timestamp/reason, interval metadata and last rotation timestamp;
- last reveal timestamp.

`SecretVersion` stores version metadata and encrypted historical values. Public version responses are metadata-only: version number, key version, masked hint, creation context, rotation due date, rotation reason and whether the version is current. List responses are also metadata-only.

Plaintext is returned only by `/vault/secrets/{id}/reveal`. The reveal request requires an 8+ character trimmed reason and `acknowledged_sensitive_access=true`.

Reveal authorization rules:

- Auditor cannot reveal.
- A visible secret is not automatically revealable; reveal requires a valid explicit `SecretAccessGrant`.
- The grant must allow reveal, must not be expired and must not have exhausted `max_reveals`.
- Read-once grants are consumed when the reveal count reaches the configured limit.
- If the secret grant is linked to an `AccessGrant`, that service access must still be active, belong to the same employee/service and not be expired.
- The backend decrypts only for the response body and records last-revealed timestamps and sanitized audit context.

Rotation is operational state plus a manual endpoint. Rotation status is derived from `rotation_required_at` and `rotation_due_at`: `required`, `overdue`, `due_soon` or `ok`. A manual rotate writes a new encrypted value, creates the next `SecretVersion`, advances `current_version`, updates masked hint and due date, clears rotation-required state and writes audit metadata. There is no background scheduler or external automatic credential rotation job.

Vault provisioning does not expose plaintext. A `vault` provisioning job uses the service's internal `provisioning_config` to grant configured `SecretAccessGrant` rows, then the user still needs the normal reveal endpoint, authorization and reason to see a secret value.

`provisioning_config` can contain internal secret identifiers, so it is stored on `Service` and `ProvisioningJob` records but omitted from public service and job response schemas.

Linked secret grants created by provisioning reference the resulting `AccessGrant`. Reveal requires the linked service access to still be active when that link exists. Grant revoke/offboarding removes linked vault access when the service access is no longer valid, while preserving or relinking grants when another active grant for the same employee/service still justifies access.

Notification metadata, audit export and delivery payloads apply the same redaction rule. Vault provisioning events can mention high-level request/job context, but they must not expose plaintext secrets, encrypted values, provisioning configuration or configured secret-id lists.

## Outstanding Grant Invariant

The intended invariant is one outstanding grant per employee/service/access-level tuple. Outstanding means `active` or `pending_revocation`. The backend checks this before successful provisioning, converts database race-condition failures into `409 Active grant already exists`, and startup migrations verify a unique partial index named `uq_access_grants_active_identity`.

If legacy data already contains duplicate outstanding grants, startup migration fails instead of choosing which grant to keep. Operators must revoke or merge extra active/pending-revocation rows and restart.

## Known MVP Limits

- The master key is environment-based and not backed by KMS/HSM or an external vault.
- Fernet key rotation is represented by metadata, not full historical re-encryption workflows.
- Auth has session revocation through `AuthSession`, but there is no refresh-token rotation or token-family reuse detection.
- SSO/MFA is readiness-level only. Mock OIDC is not real production SSO, and MFA is provider-claim status only.
- Audit integrity is application-level tamper evidence over normal database rows, not database-level immutability, WORM storage, SIEM streaming, external notarization or compliance certification.
- The current MVP has no dedicated first-admin bootstrap CLI for non-demo environments.
- Demo seed data creates known accounts and must be disabled outside local review/demo.
- Provisioning actions are internal/demo workflows and do not change real external SaaS tenant permissions.
- Temporary access does not auto-revoke in the background. Operators must call `/access-expirations/process` from the UI/API or an external runbook, then complete the resulting revocation request/manual task, directly revoke pending-revocation grants or close them through offboarding.
- Grant revoke updates the internal AccessHub model and vault grants only. It does not remove real roles or accounts from external SaaS tenants.
- Access revocation requests update the internal AccessHub model and linked manual tasks only. They do not perform real SCIM/OAuth deprovisioning, run a background worker, provide rollback or automate mass revoke.
- Access review campaigns do not include complex certification frameworks, evidence attachments, legal/compliance export formats or automatic external revoke. Review-driven `revoke` creates internal pending-action revocation request follow-up only.
- Notification delivery has no real SMTP, Slack API, WebSocket, mobile push, user preference center or retry queue. The backend stores mock delivery rows and the frontend refreshes notifications on load/actions.
- Vault rotation is manual metadata/workflow state only; there is no automatic external credential rotation, break-glass workflow or real secret delivery/browser plugin/password manager behavior.

## Production Improvements

- Add real production OIDC/SAML SSO with Okta, Azure AD/Microsoft Entra ID, Google or Auth0, including JWKS validation, authorization-code exchange and reviewed tenant configuration.
- Add real MFA enrollment/challenge flows such as TOTP, WebAuthn/passkeys, push approval or device trust where appropriate.
- Move vault keys to AWS/GCP KMS, HSM-backed custody, HashiCorp Vault, AWS Secrets Manager or a managed password platform after a reviewed design.
- Add short-lived access tokens with refresh-token rotation and reuse detection.
- Add database row-level audit protection, WORM/SIEM export, external timestamping or legal-grade signing/notarization if audit evidence must stand outside the application database.
- Add alerting for secret reveals, critical approvals and offboarding delays.
- Add production notification delivery through reviewed email/Slack integrations, preferences, retries and alert routing.
- Add a reviewed scheduler/runbook integration for expiration processing if the deployment needs automatic timing, while keeping revocation auditable.
- Add external secret-manager integration, envelope encryption, approved break-glass workflow and automatic rotation only as future hardening.
