# AccessHub Product Concept

AccessHub is an internal AccessOps center for companies where access is currently managed by HR, managers, team leads, service owners and ad hoc chats.

## Product Idea

The first version focuses on four operating questions:

1. Who has access to which service?
2. Who owns the service and can approve access?
3. Which access changes are pending or risky?
4. What happened, when, by whom and why?

The MVP combines an employee directory, service catalog, policy-driven access request queue, revocation request queue, provisioning job queue, access review campaigns, lifecycle workflows, encrypted vault metadata and a hardened audit log. This gives business users one place to run onboarding, offboarding, revoke follow-up and access review without pretending that every external system is already integrated.

## MVP Capabilities

- Employee, department and role visibility.
- Service catalog with owners, criticality, access levels, public provisioning type and mock connector status.
- Access request flow: create, approve and reject through seeded approval policies, with optional timezone-aware `expires_at` for temporary access. Low-risk access can auto-approve into a provisioning job; high-risk and default access need owner/security approval; privileged access needs a two-step owner then distinct security-admin route.
- Request responses and UI show policy name/effect, approval route, recorded decisions and next step.
- Provisioning job engine and UI actions for `api_mock`, `manual`, `invite`, `hybrid` and `vault` job types.
- Manual task workflow for manual/invite/hybrid provisioning, revoke follow-up and operational work, with assignee, due date, evidence, external reference, escalation/reject/cancel/complete actions, notifications and dashboard counters.
- Temporary access lifecycle: provisioning copies expiry into grants, blocks stale approved requests, dashboard/grant filters expose expiring and expired access, and explicit processing moves expired active grants to `pending_revocation` with pending-action revocation follow-up.
- Advanced Revoke Flow: `AccessRevocationRequest` workflow over final internal revoke, with create/list/detail/approve/reject/cancel/execute API actions, reason codes, sources, approval-to-action state transition, evidence/external reference capture and dashboard counters for open/pending approval/pending action requests.
- Manual/invite/hybrid revocation creates live `ManualTask(revoke_access)` follow-up; `api_mock` and `vault` pending-action requests can be executed through the revocation request API. Security Admin emergency revoke can complete immediately without overwriting existing open-request metadata.
- Duplicate open revocation requests are idempotent and preserve security-sensitive metadata; direct grant revoke and offboarding complete relevant open revocation requests.
- Access Review Campaigns over active grants, with draft/active/completed/cancelled lifecycle, service-owner and manager review items, `keep`/`revoke`/`needs_investigation` decisions, Security Admin override, Auditor read-only visibility and employee read-only visibility for own access under review.
- Access-review revoke decisions create or reuse pending-action revocation requests and mark internal grants `pending_revocation`; final revocation still requires request execution, linked manual task completion, direct grant revoke or offboarding and does not perform external SaaS deprovisioning.
- Onboarding plan generation from a role template using the same policy helper as direct access requests.
- Offboarding plan that revokes active and pending-revocation grants, removes vault grants, rejects open requests, cancels open provisioning jobs and records the action.
- In-app notification center for request, approval, provisioning, expiration, revocation, access-review, lifecycle and offboarding events, with unread count, mark-read actions and section switching.
- Mock delivery log rows for `in_app`, `email_mock` and `slack_mock`, visible to Security Admin/Auditor for demo/review evidence without real external delivery.
- Feature 8 / Vault Maturity: internal encrypted vault for shared passwords, tokens and API keys, with metadata-only list/version surfaces, `SecretVersion` history, current-version tracking, rotation status and stricter reveal controls.
- Audit Hardening for sensitive actions: shared audit/notification metadata sanitization, actor session/provider/MFA context, request/correlation context, filters, pagination, CSV/JSON export and application-level integrity verification.
- SSO/MFA-ready auth foundation: session-aware JWT tokens with `sid`, active `AuthSession` checks, logout session revocation, public auth config, demo password mode and mock OIDC readiness mode.
- Backend RBAC remains based on `Employee.role` from the database. Provider role/group claims never elevate the stored application role; mismatches are audited and can optionally be enforced by provider config.

## Deliberately Out Of Scope

- Real OAuth/SCIM integrations with Google, Slack, GitHub or Figma.
- Production SSO/MFA integrations: real Okta, Azure AD, Microsoft Entra ID, Google or Auth0 OIDC, JWKS validation, authorization-code exchange, refresh-token rotation, SAML, device trust and real MFA enrollment/challenges.
- Production KMS/HSM-backed secret management, external vault integration, envelope encryption or real secret delivery.
- Public policy CRUD UI or arbitrary policy language for every service-specific permission.
- Multi-company tenancy and billing.
- Public exposure or editing of internal provisioning configuration.
- Background expiration worker, automatic SaaS auto-revoke, renewal/extension workflow for temporary access.
- Automatic external revoke from access-review campaign decisions.
- Background revoke worker, SCIM/OAuth deprovisioning, revoke rollback or mass revoke automation.
- External automatic credential rotation jobs or background secret-rotation scheduler.
- Real email/Slack sending, WebSocket or push notifications, notification preferences, escalation rules and retry queues.
- Real WORM storage, SIEM streaming, legal-grade signing/notarization, external cryptographic timestamps or compliance certification.

## Roadmap

1. Real SCIM/OAuth connectors for Google Workspace, Slack and GitHub.
2. Advanced access review evidence and recurring campaign scheduling.
3. Policy administration, toxic-combination rules and richer exception workflows.
4. Scheduled runbook integration and reporting for temporary access expiration/revocation follow-up.
5. External vault integration with 1Password, HashiCorp Vault or AWS Secrets Manager.
6. Production notification delivery with real email/Slack integrations, preferences, escalation rules and retry handling.
7. External audit evidence hardening such as WORM storage, SIEM streaming, legal-grade signing/notarization and external retention/archive.

## Feature 6 Demo Boundary

Feature 6 improves the auth architecture without claiming production SSO. Mock OIDC is a demo/readiness flow that maps only existing active employees and stores sanitized allowlisted claims. It does not create users, assign roles, call a real IdP, verify JWKS, exchange authorization codes or manage refresh tokens.

MFA readiness means the app can require and display `mfa_required`/`mfa_status` when a configured provider claim contains an accepted value. There is no TOTP, WebAuthn, push approval, recovery-code, device-trust or step-up challenge implementation.

## Feature 7 Audit Hardening Boundary

Feature 7 improves compliance-readiness for internal review: Security Admins and Auditors can filter audit events, inspect sanitized details, export CSV/JSON and verify an application-level SHA-256 hash chain. Audit events include request correlation data and session/provider/MFA context where the backend can derive it, and audit/notification metadata share the same sensitive-key sanitizer.

This is not a claim of immutable storage or external compliance evidence. The audit chain is tamper-evident inside the application database, while WORM storage, SIEM delivery, legal-grade signing/notarization, external cryptographic timestamps and certification-specific evidence packages remain future hardening.

## Feature 8 Vault Maturity Boundary

Feature 8 improves the internal encrypted vault workflow without turning AccessHub into an external secrets manager. Secret records now expose current version, metadata-only version history, rotation due/required status, last rotated/revealed timestamps and dashboard counts scoped to secrets the user can see.

Reveal remains the only plaintext path. Auditor cannot reveal; a reveal requires an explicit valid grant, an 8+ character trimmed reason and acknowledgement of sensitive access. Linked vault grants created by provisioning are tied back to `AccessGrant`, and linked reveal access depends on the underlying service access still being active when the link exists.

Rotation is operational metadata plus a manual rotate endpoint that writes the next `SecretVersion`. HashiCorp Vault, AWS Secrets Manager, KMS/HSM-backed custody, envelope encryption, automatic external rotation jobs, break-glass flows and browser/password-manager secret delivery remain future hardening, not delivered claims.

## Advanced Revoke Flow Boundary

The delivered revoke workflow makes access removal auditable inside AccessHub: requests are created, approved or rejected, moved to pending action, executed with evidence or closed through manual tasks/direct revoke/offboarding. `pending_revocation` remains outstanding until final internal revoke.

This is still not external SaaS deprovisioning. The MVP does not call SCIM/OAuth revoke APIs, run a background revoke worker, provide rollback, or automate mass revoke without operator review.
