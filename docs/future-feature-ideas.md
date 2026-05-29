# Future Feature Ideas

Этот документ фиксирует идеи по развитию AccessHub после уже реализованных базовых продуктовых блоков:

- provisioning engine;
- policy-based approval;
- in-app notifications и mock delivery log;
- temporary access и explicit expiration processing;
- Access Review Campaigns.
- Audit Hardening.
- Vault Maturity.
- Manual Task Workflow.
- Advanced Revoke Flow.

Цель документа - сохранить направление развития продукта и отмечать, какие roadmap items уже доставлены: что стоит добавить дальше, зачем это бизнесу, какой минимальный scope можно брать в работу и какие риски нужно учитывать.

## Принципы развития

Новые фичи должны усиливать AccessHub как AccessOps / Access Governance продукт, а не превращать его в набор несвязанных CRUD-экранов.

Приоритеты:

1. Сначала закрывать реальные security и operations workflows.
2. Сохранять backend как source of truth для policy, permissions и state transitions.
3. Не обещать реальные внешние интеграции там, где есть только mock/manual flow.
4. Любое чувствительное действие должно оставлять audit trail.
5. Новые capabilities должны быть видны бизнесу через dashboard, metrics, docs и demo flow.

## 5. Access Review Campaigns - implemented

### Delivered status

Feature 5 реализована как Access Review Campaigns workflow поверх `AccessGrant`.

Access review campaigns позволяют Security или IT запускать ревью доступов: владельцы сервисов и менеджеры подтверждают, что доступы все еще нужны, либо создают follow-up через `needs_investigation`/`pending_revocation`.

### Что уже реализовано

- снижает количество забытых доступов;
- помогает готовиться к audit/compliance review;
- распределяет ответственность между Security, managers и service owners;
- превращает разовый inventory в регулярный governance process.

- `AccessReviewCampaign`;
- `AccessReviewItem` по active grants при activation;
- campaign statuses: `draft`, `active`, `completed`, `cancelled`;
- item decisions: `keep`, `revoke`, `needs_investigation`, `null` for unresolved;
- reviewer types: `service_owner`, `manager`;
- Security Admin creates, activates, completes and cancels campaigns;
- Security Admin can override unresolved decisions;
- Auditor read-only visibility;
- manager/service owner see and decide assigned items;
- employee sees own access under review read-only;
- backend self-keep guard;
- duplicate `reviewer_types` rejected with `422`;
- activation dedupes legacy stored reviewer types to avoid duplicate items/500 errors;
- review `revoke` creates or reuses a pending-action `AccessRevocationRequest` and marks the internal grant `pending_revocation`;
- final revocation remains explicit through revocation request execution, linked manual task completion, `/access-grants/{id}/revoke` or offboarding;
- dashboard counters: `active_review_campaigns`, `pending_review_items`, `review_items_needing_investigation`, scoped `pending_revocations`;
- notifications for review assignments, decisions and revoke requests;
- metadata/delivery payload sanitization and mock `in_app`/`email_mock`/`slack_mock` delivery rows;
- audit events for campaign lifecycle, item decisions and review-driven revoke requests.

### Still future hardening

- complex certification frameworks;
- evidence attachments;
- automatic external revoke;
- legal/compliance export formats;
- recurring schedule engine;
- escalation/SLA rules for overdue reviews.

### Основные ограничения delivered scope

- reviewer scope должен быть строго backend-enforced;
- нельзя позволить reviewer подтверждать собственный high-risk access без дополнительного контроля;
- campaign completion не должна терять unresolved items;
- `revoke` decision is not a real SaaS deprovisioning action; it creates/reuses internal pending-action revocation follow-up and marks the grant `pending_revocation`;
- notifications remain in-app/mock delivery records, not real email/Slack integrations.

## 6. SSO / MFA Ready Auth

Status: implemented/readiness-delivered.

### Идея

Сделать auth-слой готовым к будущему enterprise SSO/MFA без заявления, что реальный production SSO уже реализован: session-aware JWT, explicit auth modes, mock OIDC demo flow, MFA readiness metadata и отключение demo password login вне demo/local окружений.

### Зачем бизнесу

- снижает риск credential reuse;
- приближает продукт к enterprise expectations;
- упрощает внедрение в компании с Google Workspace, Microsoft Entra ID, Okta или Auth0;
- повышает доверие к security posture проекта.

### Реализованный readiness scope

- password login работает только в `demo_password` mode when enabled;
- public `GET /auth/config` сообщает auth mode, password/demo availability, providers и MFA readiness;
- JWT содержит `sid`, backend требует active `AuthSession`, sidless/revoked/expired session tokens rejected;
- `POST /auth/logout` revokes current session;
- `oidc_mock` callback демонстрирует SSO flow без реального provider;
- mock OIDC maps only existing active employees and allowed domains; users are not auto-created;
- IdP/group role claims не меняют `Employee.role`; mismatch audited, optional provider enforcement;
- MFA readiness через `mfa_required`/`mfa_status`; satisfied only by configured provider claim values;
- frontend hides demo accounts unless backend config enables them and clearly labels mock SSO as mock/demo.

### Не реализовано и остается future hardening

- real Okta, Azure AD, Microsoft Entra ID, Google or Auth0 OIDC;
- JWKS validation and authorization-code exchange;
- refresh-token rotation and reuse detection;
- real SAML implementation;
- real MFA enrollment/challenges: TOTP, WebAuthn/passkeys, push approval, recovery codes, device trust and step-up auth.

### Guardrails

- нельзя смешать demo login и real auth в одном окружении без явных guardrails;
- role mapping должен быть controlled, а не trust arbitrary external claims;
- claims snapshots/audit must stay sanitized allowlist: no tokens, passwords, secrets, codes, assertions, API keys such as `api_key` or raw unknown claims;
- mock OIDC is demo/readiness only and must not be described as production SSO.

## 7. Audit Hardening - implemented

Status: delivered.

### Идея

Усилить audit log так, чтобы он выглядел ближе к production security workflow: filtering, export, sanitized detail view, request/session context and application-level tamper-evident integrity checks.

### Зачем бизнесу

- быстрее отвечать на вопросы audit/security;
- проверяемо внутри приложения показывать, кто и почему менял доступы;
- упростить incident review;
- отделить operational UI от security evidence trail.

### Delivered scope

- audit filtering by actor, exact action, action prefix, category, entity type/id, correlation id and created-at range;
- pagination with bounded limits;
- Security Admin/Auditor-only `/audit-events`, `/audit-events/export` and `/audit-events/integrity`;
- CSV/JSON export with sanitized metadata and CSV formula neutralization;
- centralized metadata sanitizer used by audit and notifications, with nested sensitive-key dropping and truncation of long values/large containers;
- audit categories inferred from action/entity;
- actor `AuthSession` context where available: session id, auth method, provider key and MFA status;
- middleware request context: separate `X-Request-ID` and `X-Correlation-ID`, idempotency key, method, path and client IP;
- application-level SHA-256 hash chain with `chain_index`, `previous_hash`, `event_hash`, `hash_algorithm` and `integrity_version`;
- unique partial index on audit `chain_index`, retry behavior and PostgreSQL advisory lock for concurrent appends;
- migration backfill of existing events and validation of the audit chain index predicate;
- frontend audit view with filters, detail view, integrity summary/button and export buttons;
- offboarding per-grant `access_grant.revoked` events.

### Still future hardening

- real WORM storage;
- Splunk/Datadog/Elastic integration;
- SIEM streaming;
- external retention/archive;
- legal-grade signing or notarization;
- external cryptographic timestamping;
- compliance certification.

### Guardrails

- audit events must not leak plaintext secrets;
- hash chain is application-level tamper evidence, not immutable storage;
- export permissions must stay restricted to Security Admin/Auditor;
- docs must not describe the delivered scope as WORM, SIEM, external notarization or certified compliance evidence.

## 8. Vault Maturity - implemented

Status: implemented/delivered.

### Delivered status

Feature 8 превратила vault из простого encrypted storage в controlled internal workflow для shared secrets: metadata-only inventory/version history, explicit reveal grants, stricter reveal policy, rotation metadata/status, manual rotate and provisioning-linked secret grants.

### Зачем бизнесу

- shared credentials перестают жить в чатах и Notion;
- reveal становится tracked action with reason and acknowledgement;
- version history and current version make rotations auditable;
- rotation status makes overdue secrets visible on the dashboard;
- provisioning-created secret grants follow service access validity instead of becoming detached plaintext access.

### Что уже реализовано

- internal encrypted vault, not an external secrets manager;
- `SecretRecord.current_version` and `SecretVersion` metadata/history;
- metadata-only `GET /vault/secrets` and `GET /vault/secrets/{id}/versions`;
- `POST /vault/secrets/{id}/reveal` as the only plaintext response;
- Auditor blocked from reveal;
- reveal reason requires nonblank trimmed text with minimum length;
- explicit sensitive-access acknowledgement required;
- reveal grant validation for `can_reveal`, expiry, reveal count/read-once consumption and linked active service access when `access_grant_id` exists;
- manual `POST /vault/secrets/{id}/rotate` with reason, next version, current-version update and rotation metadata/status refresh;
- forced rotation-after-reveal flag through `rotation_required_at`/reason;
- rotation statuses `ok`, `due_soon`, `overdue` and `required`;
- dashboard overdue secret rotation count scoped through visible vault secrets;
- provisioning-created `SecretAccessGrant` linked to `AccessGrant`;
- linked secret grants revoked or relinked when service access is no longer valid where appropriate;
- frontend vault table shows current version, rotation status, last reveal and version history;
- safer reveal modal with reason, acknowledgement, temporary plaintext, copy/hide state;
- rotate modal with required reason;
- audit/export/notification redaction for plaintext, ciphertext, `provisioning_config` and configured secret-id lists.

### Still future hardening

- real HashiCorp Vault, AWS Secrets Manager or managed password-platform integration;
- KMS/HSM-backed key custody or envelope encryption;
- automatic credential rotation in external SaaS;
- background scheduler/task workflow for rotation follow-up;
- reveal approval policy or break-glass workflow for high-risk secrets;
- browser plugin/password-manager behavior or real secret delivery.

### Основные риски

- secret ids and config should not leak into normal user-facing payloads;
- reveal must remain audited;
- list/version surfaces must remain metadata-only;
- rotation flow must not overwrite unrecoverable values accidentally;
- docs must not describe the delivered scope as external vault/KMS/HSM, automatic rotation or secret delivery.

## 9. Manual Task Workflow - implemented

Status: delivered.

### Идея

Формализовать ручные действия, которые сейчас существуют внутри provisioning/offboarding as implicit manual work: назначение владельцу, SLA, комментарии, evidence, escalation.

### Зачем бизнесу

- ручные действия перестают теряться;
- service owner понимает, что именно нужно сделать;
- Security видит aging и overdue actions;
- можно доказать, что manual provisioning/revoke действительно выполнен.

### Delivered scope

- `ManualTask`;
- task types: `provision_access`, `revoke_access`, `verify_invite`, `rotate_secret`, `review_access`;
- assignee, due_at, status, evidence_note, external_reference;
- priority, escalation_reason and dedupe key;
- scoped list/filter endpoint and role-aware visibility;
- complete, reject, escalate and cancel actions;
- notifications on assignment/completion/reject/escalate/cancel;
- task panel in UI;
- link task to provisioning job, access grant, lifecycle plan or secret.
- dashboard counters for open, overdue and current-user manual tasks.

### Не делать в MVP

- full ticketing integration;
- file attachments;
- recurring tasks;
- complex escalation chains.

### Основные риски

- task completion must not bypass core permission checks;
- evidence must not contain plaintext secrets;
- task status and domain object state must stay consistent.

## 10. Connector Framework

### Идея

Вынести current mock/manual connector behavior в явный connector framework: общий интерфейс для provision/revoke/sync/test_connection, typed results and safe failure handling.

### Зачем бизнесу

- показывает путь к реальным Google/Slack/GitHub integrations;
- отделяет domain workflow от integration mechanics;
- делает retries, failures и external references понятными;
- повышает инженерную зрелость проекта.

### MVP scope

- `Connector` interface;
- connector registry by service.connector_type;
- `ManualConnector`;
- `MockGoogleConnector`;
- `MockSlackConnector`;
- `MockGithubConnector`;
- common result object: status, external_reference, action_required, error;
- connector test endpoint for admin/service owner;
- no real network.

### Не делать в MVP

- real OAuth/SCIM calls;
- token storage for external APIs;
- automatic rollback.

### Основные риски

- connector errors must not create grants;
- idempotency is required before real integrations;
- external references must not be trusted as proof without connector result validation.

## 11. Advanced Revoke Flow - implemented

Status: delivered.

### Delivered status

Feature 11 реализована как `AccessRevocationRequest` workflow поверх final internal revoke. Раньше grant можно было явно закрыть direct revoke/offboarding; теперь revoke intent проходит отдельный request/approval/action слой с evidence, manual/API handling, dashboard counters и audit trail.

### Зачем бизнесу

- access removal becomes as controlled as access granting;
- supports user-initiated cleanup and manager/security-driven revokes;
- separates internal grant state from external SaaS revoke tasks;
- helps with incident response and least privilege.

### Что уже реализовано

- `AccessRevocationRequest`;
- API `/access-revocation-requests`: list/get/create/approve/reject/cancel/execute;
- statuses: `pending_approval`, `pending_action`, `completed`, `rejected`, `canceled`, `failed`;
- reason codes: `expired`, `manager_request`, `security_risk`, `role_change`, `campaign_decision`;
- sources: `user_request`, `manager_request`, `security_request`, `expiration`, `access_review`;
- normal create starts as `pending_approval`;
- approve moves request to `pending_action`, marks grant `pending_revocation` and records stable revoke reason context;
- manual/invite/hybrid services create or reuse live `ManualTask(revoke_access)` follow-up;
- `api_mock` and `vault` services can execute final internal revoke through the revocation request API;
- pending-revocation grants get or reuse pending-action requests;
- startup migration backfills legacy `pending_revocation` grants and live revoke manual tasks where required;
- duplicate open requests are idempotent and preserve existing source/reason/suppression/security-sensitive metadata;
- Security Admin emergency path can complete final internal revoke immediately without overwriting existing open request metadata;
- Security Admin can suppress target notification for security scenarios, and manual-task notifications respect the suppression flag;
- direct grant revoke/offboarding complete relevant open revocation requests;
- RBAC and state guards: auditor read-only, HR `role_change` create only, requester/target self-action guards, cancel only from `pending_approval`, `pending_action` must execute/manual-complete/direct-revoke/offboard;
- dashboard counters: `open_revocation_requests`, `revocation_requests_pending_approval`, `revocation_requests_pending_action`;
- UI section for revoke requests;
- audit and notifications for request lifecycle, pending action, completion/failure and emergency/direct/offboarding closure.

### Still future hardening

- real external deprovisioning;
- revocation rollback;
- mass revoke automation with preview/approval;
- connector-backed revoke retries and richer external status mapping;
- file attachments for revoke evidence;
- SLA/escalation policy beyond delivered manual-task workflow.

### Основные ограничения delivered scope

- revoke must not be blocked by the same rules as grant approval in security-critical cases;
- target notification may be suppressed for offboarding/security incidents;
- vault cleanup must remain conservative;
- delivered revoke still updates the internal AccessHub model and vault grants only;
- there is no background auto-revoke worker, SCIM/OAuth revoke call, rollback or mass automation.

## 12. Better Dashboard

### Идея

Развить dashboard из общей витрины в рабочий command center для Security, HR, service owners and managers.

### Зачем бизнесу

- руководители быстро видят risk posture;
- operators видят next actions;
- демо становится сильнее визуально и продуктово;
- зрелость проекта заметна без чтения кода.

### MVP scope

- role-aware dashboard widgets;
- pending approvals by owner;
- provisioning backlog;
- manual task backlog;
- expiring/expired access;
- pending revocations;
- overdue secret rotations;
- services without owners;
- access review campaign progress;
- notification/action inbox summary.

### Не делать в MVP

- custom dashboard builder;
- advanced analytics;
- BI integrations.

### Основные риски

- dashboard counts must use backend scope;
- no widget should leak data outside role permissions;
- metrics must match actual source-of-truth queries.

## 13. Search, Filtering And Pagination

### Идея

Добавить зрелую работу с большими списками: search, filters, pagination, saved views.

### Зачем бизнесу

- продукт становится пригодным для компаний с hundreds/thousands users;
- audit/security queries становятся быстрее;
- UI перестает быть demo-only при росте данных;
- service owners and managers can find their work faster.

### MVP scope

- pagination for employees, access requests, grants, audit events, notifications;
- search by employee email/name, service name, request id;
- filters by status, service, owner, criticality, policy, expiration;
- backend-enforced scoped queries;
- URL query params for filters;
- basic saved view definitions per user.

### Не делать в MVP

- full-text search engine;
- fuzzy matching;
- complex query builder.

### Основные риски

- pagination must be stable with created_at/id ordering;
- filters cannot bypass scope;
- saved views must not store sensitive hidden config.

## 14. Import / Export

### Идея

Добавить controlled import/export для employees, services, access grants and audit data.

### Зачем бизнесу

- проще загрузить initial inventory;
- проще показать adoption path for real company;
- audit/export makes product useful outside UI;
- supports migration from spreadsheets.

### MVP scope

- CSV import preview for employees/services/grants;
- validation report before commit;
- dry run mode;
- export access inventory CSV/JSON;
- export audit events for Security Admin/Auditor;
- import audit event summary;
- no secret value import in P0.

### Не делать в MVP

- background bulk import jobs;
- Excel-specific formatting;
- automatic reconciliation with external SaaS;
- import plaintext secrets.

### Основные риски

- imports must not create privileged users accidentally;
- access grant import should respect duplicate outstanding invariant;
- export must be permission-gated and redacted.

## 15. Admin Settings

### Идея

Сделать отдельный Admin Settings слой для управления services, access levels, ownership, approval policies, notification settings and connector configuration.

### Зачем бизнесу

- демо перестает зависеть только от seed data;
- Security Admin может настраивать продукт без кода;
- service ownership becomes maintainable;
- policy/connector settings become visible and governed.

### MVP scope

- manage services;
- manage access levels and risk score;
- assign service owners;
- toggle service criticality / contains secrets;
- read-only approval policy list first, then controlled policy edit;
- connector type selection from allowed registry;
- notification channel settings as mock-only flags;
- audit every settings change.

### Не делать в MVP

- arbitrary policy DSL editor;
- real connector credentials UI;
- tenant/multi-org admin.

### Основные риски

- settings changes can weaken security if not audited;
- policy edits need validation/simulation;
- connector config must never expose secrets in public schemas.

## Suggested Implementation Order

Recommended order after delivered Feature 11:

1. Better Dashboard.
2. Search, Filtering And Pagination.
3. Admin Settings.
4. Connector Framework.
5. Import / Export.

Reasoning:

- Access review, manual tasks and advanced revoke flow are now delivered and create follow-up signals for dashboard/search improvements.
- Dashboard/search/settings improve usability and demo quality across all existing modules.
- SSO/MFA readiness, Audit Hardening, Vault Maturity, Manual Task Workflow and Advanced Revoke Flow are delivered; remaining items are future tracks for connector depth, dashboard/search/settings, import/export and production hardening.

## Current Non-Goals

These ideas are intentionally not current implementation claims:

- real SCIM/OAuth provisioning;
- real Slack/email delivery;
- background auto-revoke worker;
- real external revoke/deprovisioning through SCIM/OAuth;
- revocation rollback or mass revoke automation;
- arbitrary policy language;
- real SSO/MFA provider setup beyond the delivered mock/readiness layer;
- WORM/SIEM integration, legal-grade signing/notarization and compliance certification;
- external vault integration;
- KMS/HSM custody, envelope encryption, automatic external secret rotation, break-glass and browser/password-manager secret delivery;
- multi-tenant administration.

They should remain documented as roadmap/future hardening until implemented and tested.
