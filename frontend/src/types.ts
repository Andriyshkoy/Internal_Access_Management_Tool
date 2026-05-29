export type Department = {
  id: string;
  name: string;
  description: string;
};

export type AuthProviderPublic = {
  key: string;
  provider_type: string;
  display_name: string;
  enabled: boolean;
  mfa_required: boolean;
  readiness_only: boolean;
};

export type AuthConfig = {
  auth_mode: string;
  password_login_enabled: boolean;
  demo_accounts_enabled: boolean;
  providers: AuthProviderPublic[];
  mfa: {
    available: boolean;
    readiness_only: boolean;
    required: boolean;
  };
};

export type TokenResponse = {
  access_token: string;
  token_type: string;
  expires_at: string | null;
  session_id: string | null;
  auth_method: string | null;
  provider_key: string | null;
  mfa_required: boolean;
  mfa_status: string;
};

export type AuthSession = {
  session_id: string;
  employee_id: string;
  auth_method: string;
  provider_key: string | null;
  mfa_required: boolean;
  mfa_status: string;
  external_subject: string | null;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
};

export type Employee = {
  id: string;
  full_name: string;
  email: string;
  title: string;
  role: string;
  status: string;
  department: Department | null;
  manager_id: string | null;
};

export type AccessLevel = {
  id: string;
  service_id: string;
  name: string;
  description: string;
  risk_score: number;
};

export type Service = {
  id: string;
  name: string;
  category: string;
  description: string;
  criticality: string;
  connector_type: string;
  provisioning_type: string;
  requires_approval: boolean;
  contains_secrets: boolean;
  owner: Employee;
  access_levels: AccessLevel[];
};

export type AccessRequest = {
  id: string;
  justification: string;
  status: string;
  decision_note: string;
  created_at: string;
  decided_at: string | null;
  completed_at: string | null;
  expires_at: string | null;
  requester: Employee;
  employee: Employee;
  service: Service;
  access_level: AccessLevel;
  decided_by: Employee | null;
  completed_by: Employee | null;
  policy_id: string | null;
  policy_name: string | null;
  policy_effect: string | null;
  policy_snapshot: Record<string, unknown> | null;
  approval_decision_summary: ApprovalDecisionSummary | null;
  approval_decisions: ApprovalDecision[];
};

export type ApprovalStep = {
  key: string;
  kind: string;
  label: string;
  index: number;
  distinct_from?: string[];
};

export type ApprovalDecision = {
  id: string;
  step_key: string;
  step_index: number;
  decision: string;
  note: string;
  created_at: string;
  decision_metadata: Record<string, unknown>;
  actor: Employee | null;
};

export type ApprovalDecisionSummary = {
  policy_name?: string | null;
  effect?: string | null;
  route?: ApprovalStep[];
  decisions?: Array<Record<string, unknown>>;
  next_step?: ApprovalStep | null;
  route_complete?: boolean;
};

export type AccessGrant = {
  id: string;
  request_id: string | null;
  status: string;
  reason: string;
  granted_at: string;
  revoked_at: string | null;
  expires_at: string | null;
  expiration_processed_at: string | null;
  revocation_reason: string;
  employee: Employee;
  service: Service;
  access_level: AccessLevel;
  revoked_by: Employee | null;
};

export type AccessRevocationRequest = {
  id: string;
  access_grant_id: string;
  status: string;
  source: string;
  reason_code: string;
  reason_note: string;
  priority: string;
  suppress_target_notification: boolean;
  policy_snapshot: Record<string, unknown> | null;
  decision_note: string;
  evidence_note: string;
  external_reference: string;
  access_review_item_id: string | null;
  requested_at: string;
  approved_at: string | null;
  rejected_at: string | null;
  canceled_at: string | null;
  completed_at: string | null;
  failed_at: string | null;
  grant_snapshot: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
  requester: Employee | null;
  employee: Employee;
  service: Service;
  access_level: AccessLevel;
  approved_by: Employee | null;
  rejected_by: Employee | null;
  canceled_by: Employee | null;
  completed_by: Employee | null;
  access_grant: AccessGrant;
};

export type AccessReviewProgress = {
  total_items: number;
  decided_items: number;
  unresolved_items: number;
  keep_items: number;
  revoke_items: number;
  needs_investigation_items: number;
};

export type AccessReviewItem = {
  id: string;
  campaign_id: string;
  grant_id: string;
  reviewer_type: string;
  decision: string | null;
  decision_note: string;
  decided_at: string | null;
  grant_snapshot: Record<string, unknown>;
  reviewer: Employee;
  decided_by: Employee | null;
  grant: AccessGrant;
};

export type AccessReviewCampaign = {
  id: string;
  name: string;
  description: string;
  status: string;
  scope: {
    service_ids?: string[];
    reviewer_types?: string[];
    [key: string]: unknown;
  };
  due_at: string | null;
  created_at: string;
  updated_at: string;
  activated_at: string | null;
  completed_at: string | null;
  cancelled_at: string | null;
  created_by: Employee;
  progress: AccessReviewProgress;
  items: AccessReviewItem[];
};

export type ProvisioningJob = {
  id: string;
  provisioning_type: string;
  status: string;
  run_log: Array<Record<string, unknown>>;
  failure_reason: string;
  created_at: string;
  updated_at: string;
  started_at: string | null;
  completed_at: string | null;
  canceled_at: string | null;
  access_request: AccessRequest;
  created_by: Employee | null;
  ran_by: Employee | null;
  completed_by: Employee | null;
  canceled_by: Employee | null;
};

export type ManualTask = {
  id: string;
  task_type: string;
  status: string;
  priority: string;
  title: string;
  description: string;
  due_at: string | null;
  assignee_id: string | null;
  created_by_id: string | null;
  completed_by_id: string | null;
  completed_at: string | null;
  rejected_at: string | null;
  escalated_at: string | null;
  canceled_at: string | null;
  evidence_note: string;
  external_reference: string;
  escalation_reason: string;
  dedupe_key: string | null;
  created_at: string;
  updated_at: string;
  provisioning_job_id: string | null;
  access_request_id: string | null;
  access_grant_id: string | null;
  access_review_item_id: string | null;
  access_revocation_request_id: string | null;
  lifecycle_plan_id: string | null;
  secret_id: string | null;
  assignee: Employee | null;
  created_by: Employee | null;
  completed_by: Employee | null;
};

export type Notification = {
  id: string;
  recipient_id: string;
  actor_id: string | null;
  event_type: string;
  severity: string;
  title: string;
  body: string;
  entity_type: string;
  entity_id: string;
  target_section: string;
  action_url: string | null;
  metadata: Record<string, unknown>;
  dedupe_key: string | null;
  read_at: string | null;
  created_at: string;
  actor: Employee | null;
};

export type NotificationUnreadCount = {
  unread_count: number;
};

export type NotificationReadAll = {
  updated: number;
  unread_count: number;
};

export type AccessExpirationProcess = {
  processed_at: string;
  processed_grants: number;
  expired_requests: number;
  canceled_jobs: number;
  grant_ids: string[];
  request_ids: string[];
  job_ids: string[];
};

export type LifecyclePlan = {
  id: string;
  plan_type: string;
  status: string;
  checklist: Array<Record<string, unknown>>;
  created_at: string;
  completed_at: string | null;
  employee: Employee;
  created_by: Employee;
};

export type SecretRecord = {
  id: string;
  service: Service;
  owner: Employee;
  name: string;
  kind: string;
  masked_hint: string;
  key_version: string;
  current_version: number;
  rotation_status: string;
  rotation_due_at: string | null;
  rotation_required_at: string | null;
  rotation_required_reason: string;
  last_rotated_at: string | null;
  force_rotation_after_reveal: boolean;
  last_revealed_at: string | null;
  created_at: string;
  can_reveal: boolean;
  can_rotate: boolean;
};

export type SecretVersion = {
  id: string;
  version_number: number;
  key_version: string;
  masked_hint: string;
  created_at: string;
  created_by: Employee | null;
  rotation_due_at: string | null;
  rotation_reason: string;
  is_current: boolean;
};

export type SecretRevealResponse = {
  id: string;
  value: string;
  revealed_at: string;
  current_version: number;
  lease_expires_at: string | null;
  read_once_consumed: boolean;
  rotation_required: boolean;
};

export type AuditEvent = {
  id: string;
  action: string;
  category: string;
  entity_type: string;
  entity_id: string;
  summary: string;
  event_metadata: Record<string, unknown>;
  created_at: string;
  actor_session_id: string | null;
  actor_auth_method: string | null;
  actor_provider_key: string | null;
  actor_mfa_status: string | null;
  correlation_id: string | null;
  idempotency_key: string | null;
  request_method: string | null;
  request_path: string | null;
  client_ip: string | null;
  chain_index: number | null;
  previous_hash: string | null;
  event_hash: string | null;
  hash_algorithm: string | null;
  integrity_version: number | null;
  actor: Employee | null;
};

export type AuditIntegrity = {
  valid: boolean;
  checked_events: number;
  first_event_id: string | null;
  last_event_id: string | null;
  last_chain_index: number | null;
  last_event_hash: string | null;
  broken_event_id: string | null;
  broken_chain_index: number | null;
  broken_reason: string | null;
  verified_at: string;
};

export type ConnectorRun = {
  id: string;
  status: string;
  message: string;
  pending_actions: Array<Record<string, unknown>>;
  last_synced_at: string;
  service: Service;
};

export type Dashboard = {
  active_employees: number;
  active_grants: number;
  pending_requests: number;
  active_review_campaigns: number;
  pending_review_items: number;
  review_items_needing_investigation: number;
  overdue_secret_rotations: number;
  critical_services: number;
  open_offboarding_plans: number;
  expiring_grants: number;
  expired_active_grants: number;
  pending_revocations: number;
  open_revocation_requests: number;
  revocation_requests_pending_approval: number;
  revocation_requests_pending_action: number;
  open_manual_tasks: number;
  overdue_manual_tasks: number;
  my_manual_tasks: number;
  risk_items: Array<{ level: string; title: string; count: number }>;
};
