import {
  Activity,
  Bell,
  CheckCheck,
  CheckCircle2,
  ClipboardCheck,
  ClipboardList,
  Copy,
  DatabaseZap,
  Download,
  Eye,
  EyeOff,
  History,
  KeyRound,
  LayoutDashboard,
  ListFilter,
  Lock,
  LogOut,
  Play,
  RefreshCw,
  RotateCw,
  Search,
  ShieldCheck,
  UserPlus,
  Users,
  XCircle,
} from "lucide-react";
import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { api, apiBlob, ApiError, getAuthConfig, login, mockOidcLogin } from "./api";
import type {
  AccessExpirationProcess,
  AccessGrant,
  AccessRevocationRequest,
  AccessReviewCampaign,
  AccessReviewItem,
  ApprovalStep,
  AccessRequest,
  AuthConfig,
  AuthProviderPublic,
  AuthSession,
  AuditEvent,
  AuditIntegrity,
  ConnectorRun,
  Dashboard,
  Employee,
  LifecyclePlan,
  ManualTask,
  Notification,
  NotificationReadAll,
  NotificationUnreadCount,
  ProvisioningJob,
  SecretRecord,
  SecretRevealResponse,
  SecretVersion,
  Service,
} from "./types";

type Section =
  | "dashboard"
  | "employees"
  | "grants"
  | "revocations"
  | "services"
  | "requests"
  | "reviews"
  | "tasks"
  | "provisioning"
  | "lifecycle"
  | "vault"
  | "audit";

type AppData = {
  dashboard: Dashboard | null;
  employees: Employee[];
  services: Service[];
  requests: AccessRequest[];
  grants: AccessGrant[];
  revocations: AccessRevocationRequest[];
  reviews: AccessReviewCampaign[];
  tasks: ManualTask[];
  jobs: ProvisioningJob[];
  plans: LifecyclePlan[];
  secrets: SecretRecord[];
  audit: AuditEvent[];
  connectors: ConnectorRun[];
};

type EmployeeCreatePayload = {
  full_name: string;
  email: string;
  title: string;
  role: string;
  department_id: string | null;
  manager_id: string | null;
  password: string;
};

type LifecycleAction = "onboarding" | "offboarding";
type RequestDecision = "approve" | "reject";
type ManualTaskAction = "complete" | "reject" | "escalate" | "cancel";
type RevocationDecisionAction = "approve" | "reject" | "cancel" | "execute";
type RevocationCreatePayload = {
  grant_id: string;
  reason_code: string;
  reason_note: string;
  suppress_target_notification: boolean;
  emergency: boolean;
};
type SecretReveal = {
  value: string;
  revealedAt: string;
  expiresAt: number;
  currentVersion: number;
  leaseExpiresAt: string | null;
  readOnceConsumed: boolean;
  rotationRequired: boolean;
};

const emptyData: AppData = {
  dashboard: null,
  employees: [],
  services: [],
  requests: [],
  grants: [],
  revocations: [],
  reviews: [],
  tasks: [],
  jobs: [],
  plans: [],
  secrets: [],
  audit: [],
  connectors: [],
};

const demoAccounts = [
  ["Администратор безопасности", "admin@accesshub.local"],
  ["HR", "hr@accesshub.local"],
  ["Руководитель", "manager@accesshub.local"],
  ["Владелец сервиса", "owner@accesshub.local"],
  ["Сотрудник", "employee@accesshub.local"],
  ["Аудитор", "auditor@accesshub.local"],
] as const;

const isDemoMode = import.meta.env.VITE_DEMO_MODE === "true";

const nav = [
  { id: "dashboard", label: "Обзор", icon: LayoutDashboard },
  { id: "employees", label: "Сотрудники", icon: Users },
  { id: "grants", label: "Доступы", icon: Lock },
  { id: "revocations", label: "Отзыв доступов", icon: XCircle },
  { id: "services", label: "Сервисы", icon: DatabaseZap },
  { id: "requests", label: "Заявки", icon: ClipboardList },
  { id: "reviews", label: "Ревью", icon: ClipboardCheck },
  { id: "tasks", label: "Задачи", icon: ClipboardList },
  { id: "provisioning", label: "Провижининг", icon: Play },
  { id: "lifecycle", label: "Жизненный цикл", icon: UserPlus },
  { id: "vault", label: "Секреты", icon: KeyRound },
  { id: "audit", label: "Аудит", icon: Activity },
] satisfies Array<{ id: Section; label: string; icon: typeof LayoutDashboard }>;

const statusText: Record<string, string> = {
  active: "Активен",
  invited: "Приглашен",
  offboarding: "Вывод из штата",
  terminated: "Уволен",
  pending: "Ожидает",
  approved: "Одобрена",
  rejected: "Отклонена",
  completed: "Выполнена",
  draft: "Черновик",
  cancelled: "Отменена",
  revoked: "Отозван",
  pending_revocation: "К отзыву",
  pending_approval: "Ожидает одобрения",
  pending_action: "Ожидает действия",
  waiting_manual: "Ручной шаг",
  waiting_invite: "Ожидает invite",
  canceled: "Отменена",
  failed: "Ошибка",
  keep: "Оставить",
  revoke: "Отозвать",
  needs_investigation: "Нужна проверка",
  open: "Открыт",
  in_progress: "В работе",
  escalated: "Эскалирована",
  low: "Низкий",
  medium: "Средний",
  high: "Высокий",
  critical: "Критичный",
  healthy: "В норме",
  attention: "Требует внимания",
  ok: "В норме",
  due_soon: "Скоро",
  overdue: "Просрочена",
  required: "Требуется",
};

const roleText: Record<string, string> = {
  security_admin: "Администратор безопасности",
  hr: "HR",
  manager: "Руководитель",
  service_owner: "Владелец сервиса",
  employee: "Сотрудник",
  auditor: "Аудитор",
};

const authMethodText: Record<string, string> = {
  password: "Demo password",
  oidc_mock: "Mock SSO",
};

const mfaStatusText: Record<string, string> = {
  not_required: "MFA не требуется",
  satisfied: "MFA подтверждена",
  not_satisfied: "MFA не подтверждена",
};

const provisioningTypeText: Record<string, string> = {
  api_mock: "API mock",
  manual: "Ручной",
  invite: "Invite",
  hybrid: "Гибридный",
  vault: "Vault",
};

const manualTaskTypeText: Record<string, string> = {
  provision_access: "Выдать доступ",
  revoke_access: "Отозвать доступ",
  verify_invite: "Проверить invite",
  rotate_secret: "Ротация секрета",
  review_access: "Проверить доступ",
};

const policyEffectText: Record<string, string> = {
  auto_approve: "Автоодобрение",
  require_approval: "Требует решения",
  deny: "Запрещает",
};

const approvalStepText: Record<string, string> = {
  service_owner: "Владелец сервиса",
  security_admin: "Администратор безопасности",
  service_owner_or_security_admin: "Владелец или безопасность",
};

const reviewerTypeText: Record<string, string> = {
  service_owner: "Владелец сервиса",
  manager: "Руководитель",
};

const reviewDecisionText: Record<string, string> = {
  keep: "Оставить",
  revoke: "Отозвать",
  needs_investigation: "Нужна проверка",
};

const revocationReasonText: Record<string, string> = {
  expired: "Истек срок",
  manager_request: "Запрос руководителя",
  security_risk: "Риск безопасности",
  role_change: "Смена роли",
  campaign_decision: "Решение ревью",
};

const revocationSourceText: Record<string, string> = {
  user_request: "Запрос сотрудника",
  manager_request: "Запрос менеджера",
  security_request: "Запрос безопасности",
  expiration: "Истечение",
  access_review: "Ревью доступов",
};

const auditCategoryText: Record<string, string> = {
  access_expiration: "Истечение доступа",
  access_grant: "Доступ",
  access_request: "Заявка",
  access_revocation_request: "Отзыв доступа",
  access_review: "Ревью",
  authentication: "Аутентификация",
  connector: "Коннектор",
  employee: "Сотрудник",
  lifecycle: "Жизненный цикл",
  notification: "Уведомление",
  provisioning: "Провижининг",
  system: "Система",
  vault: "Секреты",
  general: "Общее",
};

const auditCategoryOptions = [
  "authentication",
  "access_request",
  "access_grant",
  "access_revocation_request",
  "access_review",
  "access_expiration",
  "connector",
  "employee",
  "lifecycle",
  "notification",
  "provisioning",
  "system",
  "vault",
  "general",
];

const employeeRoleOptions = [
  "employee",
  "manager",
  "service_owner",
  "hr",
  "auditor",
  "security_admin",
] as const;

const hrAssignableEmployeeRoles = new Set<string>(["employee"]);

const secretTtlMs = 30_000;

function formatDate(value: string | null): string {
  if (!value) return "—";
  return new Intl.DateTimeFormat("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    year: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(value));
}

function formatJson(value: unknown): string {
  try {
    return JSON.stringify(value ?? {}, null, 2);
  } catch {
    return String(value);
  }
}

function toDateInputValue(value: string | null): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toISOString().slice(0, 10);
}

function endOfUtcDay(dateInputValue: string): string | null {
  if (!dateInputValue) return null;
  return `${dateInputValue}T23:59:59.999Z`;
}

function dateInputFromTodayOffset(days: number): string {
  const date = new Date();
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

function isAdmin(user: Employee | null): boolean {
  return user?.role === "security_admin";
}

function canLifecycle(user: Employee | null): boolean {
  return user?.role === "security_admin" || user?.role === "hr";
}

function canViewAudit(user: Employee | null): boolean {
  return user?.role === "security_admin" || user?.role === "auditor";
}

function isSection(value: string): value is Section {
  return nav.some((item) => item.id === value);
}

function isDirectReport(manager: Employee, employee: Employee): boolean {
  return employee.manager_id === manager.id;
}

function canRequestFor(user: Employee | null, employee: Employee): boolean {
  if (!user || user.role === "auditor") return false;
  if (user.role === "security_admin" || user.role === "hr") return true;
  if (employee.id === user.id) return true;
  return user.role === "manager" && isDirectReport(user, employee);
}

function canDecide(user: Employee | null, request: AccessRequest): boolean {
  if (!user || user.role === "auditor") return false;
  if (request.employee.id === user.id || request.requester.id === user.id) return false;
  if (request.status !== "pending") return false;
  if (request.policy_effect !== "require_approval") return false;
  const step = request.approval_decision_summary?.next_step;
  if (!step) return false;
  if (step.distinct_from?.some((stepKey) =>
    request.approval_decisions.some(
      (decision) =>
        decision.decision === "approved" &&
        decision.step_key === stepKey &&
        decision.actor?.id === user.id,
    ),
  )) {
    return false;
  }
  if (step.kind === "service_owner") return request.service.owner.id === user.id;
  if (step.kind === "security_admin") return isAdmin(user);
  return isAdmin(user) || request.service.owner.id === user.id;
}

function canProvision(user: Employee | null, job: ProvisioningJob): boolean {
  if (!user || user.role === "auditor") return false;
  if (job.access_request.employee.id === user.id || job.access_request.requester.id === user.id) {
    return false;
  }
  return isAdmin(user) || job.access_request.service.owner.id === user.id;
}

function canMutateTask(user: Employee | null, task: ManualTask, data: AppData): boolean {
  if (!user || user.role === "auditor") return false;
  if (isAdmin(user) || task.assignee_id === user.id) return true;
  const request =
    data.requests.find((item) => item.id === task.access_request_id) ??
    data.jobs.find((item) => item.id === task.provisioning_job_id)?.access_request;
  if (request?.service.owner.id === user.id) return true;
  const grant = data.grants.find((item) => item.id === task.access_grant_id);
  if (grant?.service.owner.id === user.id) return true;
  const reviewItem = data.reviews
    .flatMap((campaign) => campaign.items)
    .find((item) => item.id === task.access_review_item_id);
  if (reviewItem?.grant.service.owner.id === user.id) return true;
  const revocation = data.revocations.find((item) => item.id === task.access_revocation_request_id);
  if (revocation?.service.owner.id === user.id) return true;
  if (user.role === "manager") {
    if (request?.employee.manager_id === user.id) return true;
    if (grant?.employee.manager_id === user.id) return true;
    if (reviewItem?.grant.employee.manager_id === user.id) return true;
    if (revocation?.employee.manager_id === user.id) return true;
  }
  const secret = data.secrets.find((item) => item.id === task.secret_id);
  return secret?.service.owner.id === user.id;
}

function canCreateRevocationRequest(user: Employee | null, grant: AccessGrant): boolean {
  if (!user || user.role === "auditor") return false;
  if (isAdmin(user)) return true;
  if (user.role === "hr") return true;
  if (grant.employee.id === user.id) return true;
  if (user.role === "manager" && grant.employee.manager_id === user.id) return true;
  return grant.service.owner.id === user.id;
}

function revocationReasonOptionsForUser(user: Employee | null): Array<[string, string]> {
  const options = Object.entries(revocationReasonText);
  if (user?.role === "hr") {
    return options.filter(([value]) => value === "role_change");
  }
  return options;
}

function defaultRevocationReasonCode(user: Employee | null, grant: AccessGrant): string {
  if (user?.role === "hr") return "role_change";
  return grant.status === "pending_revocation" ? "expired" : "manager_request";
}

function defaultRevocationReasonNote(user: Employee | null, grant: AccessGrant): string {
  if (user?.role === "hr") return "Role changed.";
  return grant.status === "pending_revocation" ? "Temporary access expired." : "Access no longer required.";
}

function canApproveRevocation(user: Employee | null, request: AccessRevocationRequest): boolean {
  if (!user || user.role === "auditor" || request.status !== "pending_approval") return false;
  if (request.employee.id === user.id || request.requester?.id === user.id) return false;
  return isAdmin(user) || request.service.owner.id === user.id;
}

function canExecuteRevocation(user: Employee | null, request: AccessRevocationRequest): boolean {
  if (!user || user.role === "auditor" || request.status !== "pending_action") return false;
  if (request.employee.id === user.id) return false;
  return isAdmin(user) || request.service.owner.id === user.id;
}

function canCancelRevocation(user: Employee | null, request: AccessRevocationRequest): boolean {
  if (!user || user.role === "auditor") return false;
  if (request.status !== "pending_approval") return false;
  if (request.employee.id === user.id) return false;
  return isAdmin(user) || request.requester?.id === user.id || request.service.owner.id === user.id;
}

function canDecideReviewItem(
  user: Employee | null,
  campaign: AccessReviewCampaign,
  item: AccessReviewItem,
): boolean {
  if (!user || user.role === "auditor") return false;
  if (campaign.status !== "active" || item.decision) return false;
  return isAdmin(user) || item.reviewer.id === user.id;
}

function canProcessExpirations(user: Employee | null, services: Service[]): boolean {
  return isAdmin(user) || services.some((service) => service.owner.id === user?.id);
}

function canSync(user: Employee | null, service: Service): boolean {
  return isAdmin(user) || service.owner.id === user?.id;
}

function canReveal(user: Employee | null, secret: SecretRecord): boolean {
  if (!user || user.role === "auditor") return false;
  return Boolean(secret.can_reveal);
}

function canRotate(user: Employee | null, secret: SecretRecord): boolean {
  if (!user) return false;
  return Boolean(secret.can_rotate);
}

function activeGrantMatches(
  grant: AccessGrant,
  employeeId: string,
  serviceId: string,
  accessLevelId?: string,
): boolean {
  return (
    (grant.status === "active" || grant.status === "pending_revocation") &&
    grant.employee.id === employeeId &&
    grant.service.id === serviceId &&
    (!accessLevelId || grant.access_level.id === accessLevelId)
  );
}

function grantExpirationLabel(grant: AccessGrant): string {
  if (!grant.expires_at) return "Постоянный";
  if (grant.status === "pending_revocation") return `К отзыву · ${formatDate(grant.expires_at)}`;
  if (grant.status === "revoked") return formatDate(grant.expires_at);
  return formatDate(grant.expires_at);
}

function Badge({ value }: { value: string }) {
  return <span className={`badge badge-${value}`}>{statusText[value] ?? value}</span>;
}

function IconButton({
  label,
  icon,
  onClick,
  disabled,
  variant = "secondary",
}: {
  label: string;
  icon: React.ReactNode;
  onClick: () => void;
  disabled?: boolean;
  variant?: "primary" | "secondary" | "danger";
}) {
  return (
    <button
      className={`icon-button ${variant}`}
      onClick={onClick}
      disabled={disabled}
      type="button"
      title={label}
      aria-label={label}
    >
      {icon}
    </button>
  );
}

function App() {
  const [token, setToken] = useState(() => localStorage.getItem("accesshub_token"));
  const [me, setMe] = useState<Employee | null>(null);
  const [authConfig, setAuthConfig] = useState<AuthConfig | null>(null);
  const [authSession, setAuthSession] = useState<AuthSession | null>(null);
  const [section, setSection] = useState<Section>("dashboard");
  const [data, setData] = useState<AppData>(emptyData);
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const unreadCountSnapshotVersion = useRef(0);
  const pendingNotificationReadIds = useRef<Set<string>>(new Set());
  const [pendingNotificationIds, setPendingNotificationIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canAudit = canViewAudit(me);
  const mayRunLifecycle = canLifecycle(me);
  const visibleNav = useMemo(
    () => nav.filter((item) => item.id !== "lifecycle" || mayRunLifecycle),
    [mayRunLifecycle],
  );

  const beginUnreadCountSnapshot = useCallback(() => {
    unreadCountSnapshotVersion.current += 1;
    return unreadCountSnapshotVersion.current;
  }, []);

  const applyUnreadCountSnapshot = useCallback((count: number, snapshotVersion: number) => {
    if (snapshotVersion === unreadCountSnapshotVersion.current) {
      setUnreadCount(count);
    }
  }, []);

  const setAuthoritativeUnreadCount = useCallback((count: number) => {
    unreadCountSnapshotVersion.current += 1;
    setUnreadCount(count);
  }, []);

  const loadData = useCallback(
    async (activeToken: string, activeUser: Employee | null) => {
      if (!activeToken) return;
      const unreadCountSnapshot = beginUnreadCountSnapshot();
      setLoading(true);
      setError(null);
      try {
        const plansRequest = canLifecycle(activeUser)
          ? api<LifecyclePlan[]>("/lifecycle/plans", activeToken)
          : Promise.resolve<LifecyclePlan[]>([]);
        const auditRequest = canViewAudit(activeUser)
          ? api<AuditEvent[]>("/audit-events", activeToken).catch((err) => {
              if (err instanceof ApiError && err.status === 403) return [];
              throw err;
            })
          : Promise.resolve<AuditEvent[]>([]);
        const [
          dashboard,
          employees,
          services,
          requests,
          grants,
          revocations,
          reviews,
          tasks,
          jobs,
          plans,
          secrets,
          connectors,
          audit,
          notificationItems,
          notificationCount,
        ] =
          await Promise.all([
            api<Dashboard>("/dashboard", activeToken),
            api<Employee[]>("/employees", activeToken),
            api<Service[]>("/services", activeToken),
            api<AccessRequest[]>("/access-requests", activeToken),
            api<AccessGrant[]>("/access-grants", activeToken),
            api<AccessRevocationRequest[]>("/access-revocation-requests", activeToken),
            api<AccessReviewCampaign[]>("/access-review-campaigns", activeToken),
            api<ManualTask[]>("/manual-tasks", activeToken),
            api<ProvisioningJob[]>("/provisioning-jobs", activeToken),
            plansRequest,
            api<SecretRecord[]>("/vault/secrets", activeToken),
            api<ConnectorRun[]>("/connectors", activeToken),
            auditRequest,
            api<Notification[]>("/notifications?limit=25", activeToken),
            api<NotificationUnreadCount>("/notifications/unread-count", activeToken),
          ]);
        setData({
          dashboard,
          employees,
          services,
          requests,
          grants,
          revocations,
          reviews,
          tasks,
          jobs,
          plans,
          secrets,
          audit,
          connectors,
        });
        setNotifications(notificationItems);
        applyUnreadCountSnapshot(notificationCount.unread_count, unreadCountSnapshot);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Не удалось загрузить данные");
      } finally {
        setLoading(false);
      }
    },
    [applyUnreadCountSnapshot, beginUnreadCountSnapshot],
  );

  useEffect(() => {
    let active = true;
    getAuthConfig()
      .then((config) => {
        if (active) setAuthConfig(config);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Не удалось загрузить auth config");
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!token) return;
    let active = true;
    api<Employee>("/auth/me", token)
      .then(async (user) => {
        if (!active) return undefined;
        setMe(user);
        const session = await api<AuthSession>("/auth/session", token).catch(() => null);
        if (!active) return undefined;
        setAuthSession(session);
        return loadData(token, user);
      })
      .catch(() => {
        if (!active) return;
        localStorage.removeItem("accesshub_token");
        setToken(null);
        setAuthSession(null);
      });
    return () => {
      active = false;
    };
  }, [loadData, token]);

  useEffect(() => {
    if (me && section === "lifecycle" && !mayRunLifecycle) {
      setSection("dashboard");
    }
  }, [mayRunLifecycle, me, section]);

  async function finishLogin(payload: { access_token: string }) {
    const nextToken = payload.access_token;
    localStorage.setItem("accesshub_token", nextToken);
    setToken(nextToken);
    const user = await api<Employee>("/auth/me", nextToken);
    const session = await api<AuthSession>("/auth/session", nextToken).catch(() => null);
    setMe(user);
    setAuthSession(session);
    await loadData(nextToken, user);
  }

  async function handleLogin(email: string, password = isDemoMode ? "demo123" : "") {
    setError(null);
    setLoading(true);
    try {
      const payload = await login(email, password);
      await finishLogin(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Не удалось войти");
    } finally {
      setLoading(false);
    }
  }

  async function handleMockSso(providerKey: string, email: string) {
    setError(null);
    setLoading(true);
    try {
      const payload = await mockOidcLogin(providerKey, email);
      await finishLogin(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Не удалось войти через mock SSO");
    } finally {
      setLoading(false);
    }
  }

  async function logout() {
    const activeToken = token;
    if (activeToken) {
      await api<{ revoked: boolean }>("/auth/logout", activeToken, { method: "POST" }).catch(() => undefined);
    }
    localStorage.removeItem("accesshub_token");
    setToken(null);
    setMe(null);
    setAuthSession(null);
    setData(emptyData);
    setNotifications([]);
    setAuthoritativeUnreadCount(0);
    setSection("dashboard");
  }

  async function action<T>(fn: () => Promise<T>): Promise<T | undefined> {
    if (!token) return undefined;
    setError(null);
    setLoading(true);
    try {
      const result = await fn();
      await loadData(token, me);
      return result;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Операция не выполнена");
      return undefined;
    } finally {
      setLoading(false);
    }
  }

  function setNotificationReadPending(notificationId: string, pending: boolean) {
    const next = new Set(pendingNotificationReadIds.current);
    if (pending) {
      next.add(notificationId);
    } else {
      next.delete(notificationId);
    }
    pendingNotificationReadIds.current = next;
    setPendingNotificationIds(next);
  }

  async function refreshUnreadNotificationCount(activeToken: string | null): Promise<void> {
    if (!activeToken) return;
    const unreadCountSnapshot = beginUnreadCountSnapshot();
    const notificationCount = await api<NotificationUnreadCount>(
      "/notifications/unread-count",
      activeToken,
    );
    applyUnreadCountSnapshot(notificationCount.unread_count, unreadCountSnapshot);
  }

  async function markNotificationRead(notification: Notification): Promise<Notification | undefined> {
    if (pendingNotificationReadIds.current.has(notification.id)) return undefined;

    setError(null);
    setNotificationReadPending(notification.id, true);
    try {
      const updated = await api<Notification>(`/notifications/${notification.id}/read`, token, {
        method: "POST",
      });
      setNotifications((current) =>
        current.map((item) => (item.id === updated.id ? updated : item)),
      );
      await refreshUnreadNotificationCount(token);
      return updated;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Не удалось обновить уведомление");
      return undefined;
    } finally {
      setNotificationReadPending(notification.id, false);
    }
  }

  async function markAllNotificationsRead(): Promise<void> {
    setError(null);
    try {
      const result = await api<NotificationReadAll>("/notifications/read-all", token, {
        method: "POST",
      });
      const now = new Date().toISOString();
      setNotifications((current) =>
        current.map((item) => (item.read_at ? item : { ...item, read_at: now })),
      );
      setAuthoritativeUnreadCount(result.unread_count);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Не удалось обновить уведомления");
    }
  }

  async function selectNotification(notification: Notification): Promise<void> {
    await markNotificationRead(notification);
    if (isSection(notification.target_section)) {
      const isVisible = visibleNav.some((item) => item.id === notification.target_section);
      if (isVisible) setSection(notification.target_section);
    }
  }

  if (!token || !me) {
    return (
      <LoginScreen
        authConfig={authConfig}
        loading={loading}
        error={error}
        onLogin={handleLogin}
        onMockSso={handleMockSso}
      />
    );
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <ShieldCheck size={30} />
          <div>
            <strong>AccessHub</strong>
            <span>Центр управления доступами</span>
          </div>
        </div>
        <nav>
          {visibleNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={section === item.id ? "active" : ""}
                onClick={() => setSection(item.id)}
                type="button"
                aria-label={item.label}
              >
                <Icon size={18} />
                {item.label}
              </button>
            );
          })}
        </nav>
      </aside>

      <main>
        <header className="topbar">
          <div>
            <h1>{nav.find((item) => item.id === section)?.label}</h1>
            <p className="topbar-meta">
              <span>{me.full_name} · {roleText[me.role] ?? me.role}</span>
              {authSession && (
                <>
                  <span className="auth-chip">
                    {authMethodText[authSession.auth_method] ?? authSession.auth_method}
                  </span>
                  {authSession.provider_key && <span className="auth-chip">{authSession.provider_key}</span>}
                  <span className="auth-chip">
                    {mfaStatusText[authSession.mfa_status] ?? authSession.mfa_status}
                  </span>
                </>
              )}
            </p>
          </div>
          <div className="topbar-actions">
            <NotificationCenter
              notifications={notifications}
              unreadCount={unreadCount}
              pendingNotificationIds={pendingNotificationIds}
              onMarkAllRead={markAllNotificationsRead}
              onSelect={selectNotification}
            />
            <button className="text-button" onClick={() => loadData(token, me)} type="button">
              <RefreshCw size={16} /> Обновить
            </button>
            <button className="text-button" onClick={logout} type="button">
              <LogOut size={16} /> Выйти
            </button>
          </div>
        </header>

        {error && <div className="alert" role="alert">{error}</div>}
        {loading && <div className="loading" aria-live="polite">Загрузка данных...</div>}

        {section === "dashboard" && <DashboardView data={data} />}
        {section === "employees" && (
          <EmployeesView
            data={data}
            me={me}
            canManageLifecycle={mayRunLifecycle}
            actionPending={loading}
            onCreate={(payload) =>
              action(() =>
                api<Employee>("/employees", token, {
                  method: "POST",
                  body: JSON.stringify(payload),
                }),
              )
            }
            onOnboard={(employeeId) =>
              action(() =>
                api<LifecyclePlan>("/lifecycle/onboarding", token, {
                  method: "POST",
                  body: JSON.stringify({ employee_id: employeeId }),
                }),
              )
            }
            onOffboard={(employeeId) =>
              action(() =>
                api<LifecyclePlan>("/lifecycle/offboarding", token, {
                  method: "POST",
                  body: JSON.stringify({ employee_id: employeeId }),
                }),
              )
            }
          />
        )}
        {section === "grants" && (
          <GrantsView
            grants={data.grants}
            revocations={data.revocations}
            employees={data.employees}
            services={data.services}
            me={me}
            actionPending={loading}
            onProcessExpirations={() =>
              action(() =>
                api<AccessExpirationProcess>("/access-expirations/process", token, {
                  method: "POST",
                }),
              )
            }
            onRequestRevoke={(payload) =>
              action(() =>
                api<AccessRevocationRequest>("/access-revocation-requests", token, {
                  method: "POST",
                  body: JSON.stringify(payload),
                }),
              )
            }
          />
        )}
        {section === "revocations" && (
          <RevocationRequestsView
            requests={data.revocations}
            me={me}
            token={token}
            actionPending={loading}
            onAction={action}
          />
        )}
        {section === "services" && (
          <ServicesView
            data={data}
            me={me}
            onSync={(serviceId) =>
              action(() => api<ConnectorRun>(`/connectors/${serviceId}/sync`, token, { method: "POST" }))
            }
          />
        )}
        {section === "requests" && (
          <RequestsView
            data={data}
            me={me}
            token={token}
            onAction={action}
          />
        )}
        {section === "reviews" && (
          <ReviewsView
            campaigns={data.reviews}
            services={data.services}
            me={me}
            token={token}
            actionPending={loading}
            onAction={action}
          />
        )}
        {section === "tasks" && (
          <ManualTasksView
            data={data}
            me={me}
            token={token}
            actionPending={loading}
            onAction={action}
          />
        )}
        {section === "provisioning" && (
          <ProvisioningView
            jobs={data.jobs}
            tasks={data.tasks}
            me={me}
            actionPending={loading}
            onRun={(jobId) =>
              action(() =>
                api<ProvisioningJob>(`/provisioning-jobs/${jobId}/run`, token, {
                  method: "POST",
                }),
              )
            }
            onComplete={(jobId) =>
              action(() =>
                api<ProvisioningJob>(`/provisioning-jobs/${jobId}/complete`, token, {
                  method: "POST",
                }),
              )
            }
          />
        )}
        {section === "lifecycle" && mayRunLifecycle && (
          <LifecycleView
            plans={data.plans}
            canManageLifecycle={mayRunLifecycle}
            actionPending={loading}
            onComplete={(planId) =>
              action(() =>
                api<LifecyclePlan>(`/lifecycle/plans/${planId}/complete`, token, {
                  method: "POST",
                }),
              )
            }
          />
        )}
        {section === "vault" && (
          <VaultView
            me={me}
            secrets={data.secrets}
            token={token}
            onError={(message) => setError(message)}
            onRotate={(secret, value, rotationDueAt, reason) =>
              action(() =>
                api<SecretRecord>(`/vault/secrets/${secret.id}/rotate`, token, {
                  method: "POST",
                  body: JSON.stringify({
                    value,
                    rotation_due_at: rotationDueAt,
                    reason,
                  }),
                }),
              )
            }
          />
        )}
        {section === "audit" && <AuditView events={data.audit} canAudit={canAudit} token={token} />}
      </main>
    </div>
  );
}

function LoginScreen({
  authConfig,
  loading,
  error,
  onLogin,
  onMockSso,
}: {
  authConfig: AuthConfig | null;
  loading: boolean;
  error: string | null;
  onLogin: (email: string, password?: string) => Promise<void>;
  onMockSso: (providerKey: string, email: string) => Promise<void>;
}) {
  const [email, setEmail] = useState(() => (isDemoMode ? "admin@accesshub.local" : ""));
  const [password, setPassword] = useState(() => (isDemoMode ? "demo123" : ""));
  const passwordLoginEnabled = authConfig?.password_login_enabled ?? false;
  const demoAccountsEnabled = isDemoMode && Boolean(authConfig?.demo_accounts_enabled);
  const mockProvider = authConfig?.providers.find(
    (provider: AuthProviderPublic) => provider.provider_type === "oidc_mock",
  );

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!passwordLoginEnabled) return;
    await onLogin(email, password);
  }

  return (
    <div className="login-page">
      <section className="login-panel">
        <div className="brand login-brand">
          <ShieldCheck size={34} />
          <div>
            <strong>AccessHub</strong>
            <span>Внутреннее управление доступами</span>
          </div>
        </div>
        {!authConfig && <div className="loading" aria-live="polite">Загрузка auth config...</div>}
        <label className="login-label">
          Email
          <input
            aria-label="Email"
            autoComplete="username"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
          />
        </label>
        {passwordLoginEnabled && (
          <form onSubmit={submit}>
            <label>
              Пароль
              <input
                aria-label="Пароль"
                autoComplete="current-password"
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </label>
            {error && <div className="alert" role="alert">{error}</div>}
            <button className="primary-wide" disabled={loading} type="submit">
              <Lock size={16} /> Войти
            </button>
          </form>
        )}
        {!passwordLoginEnabled && error && <div className="alert" role="alert">{error}</div>}
        {mockProvider && (
          <div className="login-options">
            <button
              className="sso-button"
              disabled={loading || !email}
              type="button"
              onClick={() => onMockSso(mockProvider.key, email)}
            >
              <ShieldCheck size={16} /> Mock corporate SSO
            </button>
          </div>
        )}
        {authConfig && !passwordLoginEnabled && !mockProvider && (
          <div className="empty-state">Вход для режима {authConfig.auth_mode} пока не реализован.</div>
        )}
        {demoAccountsEnabled && (
          <div className="demo-grid">
            {demoAccounts.map(([role, account]) => (
              <button key={account} type="button" onClick={() => onLogin(account, "demo123")}>
                <span>{role}</span>
                <strong>{account}</strong>
              </button>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function NotificationCenter({
  notifications,
  unreadCount,
  pendingNotificationIds,
  onMarkAllRead,
  onSelect,
}: {
  notifications: Notification[];
  unreadCount: number;
  pendingNotificationIds: Set<string>;
  onMarkAllRead: () => Promise<void>;
  onSelect: (notification: Notification) => Promise<void>;
}) {
  const [open, setOpen] = useState(false);

  async function selectItem(notification: Notification) {
    await onSelect(notification);
    setOpen(false);
  }

  return (
    <div className="notification-center">
      <button
        className="notification-trigger"
        onClick={() => setOpen((current) => !current)}
        type="button"
        aria-label="Уведомления"
        title="Уведомления"
      >
        <Bell size={17} />
        {unreadCount > 0 && <span>{unreadCount > 99 ? "99+" : unreadCount}</span>}
      </button>
      {open && (
        <div className="notification-drawer">
          <div className="notification-header">
            <strong>Уведомления</strong>
            <button
              className="icon-button"
              disabled={unreadCount === 0}
              onClick={onMarkAllRead}
              type="button"
              aria-label="Отметить все прочитанными"
              title="Отметить все прочитанными"
            >
              <CheckCheck size={16} />
            </button>
          </div>
          <div className="notification-list">
            {notifications.map((notification) => (
              <button
                className={notification.read_at ? "notification-item" : "notification-item unread"}
                disabled={pendingNotificationIds.has(notification.id)}
                key={notification.id}
                onClick={() => selectItem(notification)}
                type="button"
              >
                <span className={`notification-dot severity-${notification.severity}`} />
                <span>
                  <strong>{notification.title}</strong>
                  <small>{formatDate(notification.created_at)} · {notification.event_type}</small>
                  <em>{notification.body}</em>
                </span>
              </button>
            ))}
            {notifications.length === 0 && (
              <div className="notification-empty">Новых событий нет.</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function DashboardView({ data }: { data: AppData }) {
  const cards = [
    ["Сотрудники", data.dashboard?.active_employees ?? 0],
    ["Активные доступы", data.dashboard?.active_grants ?? 0],
    ["Заявки", data.dashboard?.pending_requests ?? 0],
    ["Активные ревью", data.dashboard?.active_review_campaigns ?? 0],
    ["Задачи ревью", data.dashboard?.pending_review_items ?? 0],
    ["Manual tasks", data.dashboard?.open_manual_tasks ?? 0],
    ["Мои задачи", data.dashboard?.my_manual_tasks ?? 0],
    ["Просроченные задачи", data.dashboard?.overdue_manual_tasks ?? 0],
    ["Расследования", data.dashboard?.review_items_needing_investigation ?? 0],
    ["Истекают скоро", data.dashboard?.expiring_grants ?? 0],
    ["Истекшие активные", data.dashboard?.expired_active_grants ?? 0],
    ["К отзыву", data.dashboard?.pending_revocations ?? 0],
    ["Запросы отзыва", data.dashboard?.open_revocation_requests ?? 0],
    ["Отзыв: approval", data.dashboard?.revocation_requests_pending_approval ?? 0],
    ["Отзыв: action", data.dashboard?.revocation_requests_pending_action ?? 0],
    ["Просроченные ротации", data.dashboard?.overdue_secret_rotations ?? 0],
    ["Критичные сервисы", data.dashboard?.critical_services ?? 0],
    ["Вывод из штата", data.dashboard?.open_offboarding_plans ?? 0],
  ];

  return (
    <section className="stack">
      <div className="metric-grid">
        {cards.map(([label, value]) => (
          <article className="metric" key={label}>
            <span>{label}</span>
            <strong>{value}</strong>
          </article>
        ))}
      </div>
      <div className="content-grid">
        <Panel title="Риски">
          <div className="risk-list">
            {data.dashboard?.risk_items.map((item) => (
              <div className="risk-row" key={item.title}>
                <Badge value={item.level} />
                <span>{item.title}</span>
                <strong>{item.count}</strong>
              </div>
            ))}
          </div>
        </Panel>
        <Panel title="Последние заявки">
          <CompactRequests requests={data.requests.slice(0, 5)} />
        </Panel>
      </div>
    </section>
  );
}

function EmployeesView({
  data,
  me,
  canManageLifecycle,
  actionPending,
  onCreate,
  onOnboard,
  onOffboard,
}: {
  data: AppData;
  me: Employee;
  canManageLifecycle: boolean;
  actionPending: boolean;
  onCreate: (payload: EmployeeCreatePayload) => Promise<Employee | undefined>;
  onOnboard: (employeeId: string) => Promise<unknown>;
  onOffboard: (employeeId: string) => Promise<unknown>;
}) {
  const departments = useMemo(() => {
    const byId = new Map<string, NonNullable<Employee["department"]>>();
    data.employees.forEach((employee) => {
      if (employee.department) byId.set(employee.department.id, employee.department);
    });
    return Array.from(byId.values()).sort((left, right) => left.name.localeCompare(right.name));
  }, [data.employees]);
  const managerOptions = useMemo(
    () => data.employees.filter((employee) => employee.status !== "terminated"),
    [data.employees],
  );
  const roleOptions = useMemo<Array<(typeof employeeRoleOptions)[number]>>(
    () =>
      me.role === "security_admin"
        ? [...employeeRoleOptions]
        : employeeRoleOptions.filter((option) => hrAssignableEmployeeRoles.has(option)),
    [me.role],
  );
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [title, setTitle] = useState("");
  const [departmentId, setDepartmentId] = useState("");
  const [managerId, setManagerId] = useState("");
  const [role, setRole] = useState<(typeof employeeRoleOptions)[number]>("employee");
  const [password, setPassword] = useState("temporary123");
  const [createdEmployee, setCreatedEmployee] = useState<Employee | null>(null);
  const [lifecycleIntent, setLifecycleIntent] = useState<{
    type: LifecycleAction;
    employee: Employee;
  } | null>(null);
  const [pendingLifecycle, setPendingLifecycle] = useState<string | null>(null);

  useEffect(() => {
    if (!roleOptions.includes(role)) {
      setRole("employee");
    }
  }, [role, roleOptions]);

  async function createEmployee(event: FormEvent) {
    event.preventDefault();
    const created = await onCreate({
      full_name: fullName,
      email,
      title,
      role,
      department_id: departmentId || null,
      manager_id: managerId || null,
      password,
    });
    if (!created) return;
    setCreatedEmployee(created);
    setFullName("");
    setEmail("");
    setTitle("");
    setDepartmentId("");
    setManagerId("");
    setRole("employee");
    setPassword("temporary123");
  }

  async function confirmLifecycle() {
    if (!lifecycleIntent) return;
    const pendingKey = `${lifecycleIntent.type}:${lifecycleIntent.employee.id}`;
    setPendingLifecycle(pendingKey);
    if (lifecycleIntent.type === "onboarding") {
      await onOnboard(lifecycleIntent.employee.id);
    } else {
      await onOffboard(lifecycleIntent.employee.id);
    }
    setPendingLifecycle(null);
    setLifecycleIntent(null);
  }

  const lifecycleEmployee = lifecycleIntent?.employee;
  const lifecycleGrants = lifecycleEmployee
    ? data.grants.filter(
        (grant) =>
          grant.employee.id === lifecycleEmployee.id &&
          (grant.status === "active" || grant.status === "pending_revocation"),
      )
    : [];

  return (
    <section className="stack">
      {canManageLifecycle && (
        <Panel title="Новый сотрудник">
          <form className="employee-form" onSubmit={createEmployee}>
            <label>
              ФИО
              <input
                aria-label="ФИО сотрудника"
                required
                value={fullName}
                onChange={(event) => setFullName(event.target.value)}
              />
            </label>
            <label>
              Email
              <input
                aria-label="Email сотрудника"
                required
                type="email"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
              />
            </label>
            <label>
              Должность
              <input
                aria-label="Должность сотрудника"
                required
                value={title}
                onChange={(event) => setTitle(event.target.value)}
              />
            </label>
            <label>
              Отдел
              <select
                aria-label="Отдел сотрудника"
                value={departmentId}
                onChange={(event) => setDepartmentId(event.target.value)}
              >
                <option value="">Без отдела</option>
                {departments.map((department) => (
                  <option key={department.id} value={department.id}>{department.name}</option>
                ))}
              </select>
            </label>
            <label>
              Руководитель
              <select
                aria-label="Руководитель сотрудника"
                value={managerId}
                onChange={(event) => setManagerId(event.target.value)}
              >
                <option value="">Не выбран</option>
                {managerOptions.map((employee) => (
                  <option key={employee.id} value={employee.id}>{employee.full_name}</option>
                ))}
              </select>
            </label>
            <label>
              Роль
              <select
                aria-label="Роль сотрудника"
                value={role}
                onChange={(event) => setRole(event.target.value as (typeof employeeRoleOptions)[number])}
              >
                {roleOptions.map((option) => (
                  <option key={option} value={option}>{roleText[option]}</option>
                ))}
              </select>
            </label>
            <label>
              Временный пароль
              <input
                aria-label="Временный пароль"
                minLength={8}
                required
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </label>
            <button className="primary" disabled={actionPending} type="submit">
              <UserPlus size={16} /> Создать
            </button>
          </form>
          {createdEmployee && (
            <div className="inline-result" aria-live="polite">
              <div>
                <strong>{createdEmployee.full_name}</strong>
                <span>{createdEmployee.email}</span>
              </div>
              <button
                className="text-button"
                disabled={actionPending}
                onClick={() => setLifecycleIntent({ type: "onboarding", employee: createdEmployee })}
                type="button"
              >
                <UserPlus size={16} /> Запустить адаптацию
              </button>
            </div>
          )}
        </Panel>
      )}

      <Panel title="Сотрудники и активные доступы">
        <div className="table-wrap">
          <table className="employees-table">
            <thead>
              <tr>
                <th>Сотрудник</th>
                <th>Отдел</th>
                <th>Роль</th>
                <th>Статус</th>
                <th>Активные доступы</th>
                <th aria-label="Действия"></th>
              </tr>
            </thead>
            <tbody>
              {data.employees.map((employee) => {
                const grants = data.grants.filter(
                  (grant) =>
                    grant.employee.id === employee.id &&
                    (grant.status === "active" || grant.status === "pending_revocation"),
                );
                return (
                  <tr key={employee.id}>
                    <td>
                      <strong>{employee.full_name}</strong>
                      <span>{employee.email}</span>
                    </td>
                    <td>{employee.department?.name ?? "—"}</td>
                    <td>{roleText[employee.role] ?? employee.role}</td>
                    <td><Badge value={employee.status} /></td>
                    <td><ActiveGrantsList grants={grants} /></td>
                    <td className="row-actions">
                      <IconButton
                        label="Запустить адаптацию"
                        icon={<UserPlus size={16} />}
                        onClick={() => setLifecycleIntent({ type: "onboarding", employee })}
                        disabled={
                          !canManageLifecycle ||
                          actionPending ||
                          pendingLifecycle === `onboarding:${employee.id}`
                        }
                      />
                      <IconButton
                        label="Запустить вывод из штата"
                        icon={<XCircle size={16} />}
                        onClick={() => setLifecycleIntent({ type: "offboarding", employee })}
                        disabled={
                          !canManageLifecycle ||
                          actionPending ||
                          employee.status === "terminated" ||
                          pendingLifecycle === `offboarding:${employee.id}`
                        }
                        variant="danger"
                      />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      {lifecycleIntent && lifecycleEmployee && (
        <Modal
          title={
            lifecycleIntent.type === "onboarding"
              ? "Подтвердить запуск адаптации"
              : "Подтвердить вывод из штата"
          }
          onClose={() => setLifecycleIntent(null)}
        >
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Сотрудник</dt><dd>{lifecycleEmployee.full_name}</dd></div>
              <div><dt>Email</dt><dd>{lifecycleEmployee.email}</dd></div>
              <div><dt>Должность</dt><dd>{lifecycleEmployee.title}</dd></div>
              <div><dt>Отдел</dt><dd>{lifecycleEmployee.department?.name ?? "—"}</dd></div>
            </dl>
            {lifecycleIntent.type === "offboarding" && (
              <div>
                <h3>Затронутые активные доступы</h3>
                <ActiveGrantsList grants={lifecycleGrants} expanded />
              </div>
            )}
            <div className="modal-actions">
              <button className="text-button" onClick={() => setLifecycleIntent(null)} type="button">
                Отмена
              </button>
              <button className="primary" disabled={actionPending || Boolean(pendingLifecycle)} onClick={confirmLifecycle} type="button">
                {lifecycleIntent.type === "onboarding" ? "Запустить адаптацию" : "Запустить вывод из штата"}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

function GrantsView({
  grants,
  revocations,
  employees,
  services,
  me,
  actionPending,
  onProcessExpirations,
  onRequestRevoke,
}: {
  grants: AccessGrant[];
  revocations: AccessRevocationRequest[];
  employees: Employee[];
  services: Service[];
  me: Employee;
  actionPending: boolean;
  onProcessExpirations: () => Promise<unknown>;
  onRequestRevoke: (payload: RevocationCreatePayload) => Promise<unknown>;
}) {
  const [employeeId, setEmployeeId] = useState("");
  const [serviceId, setServiceId] = useState("");
  const [status, setStatus] = useState("");
  const [expirationFilter, setExpirationFilter] = useState("");
  const [withinDays, setWithinDays] = useState(7);
  const [revokeIntent, setRevokeIntent] = useState<AccessGrant | null>(null);
  const [revokeReasonCode, setRevokeReasonCode] = useState("manager_request");
  const [revokeReasonNote, setRevokeReasonNote] = useState("Access no longer required.");
  const [suppressTargetNotification, setSuppressTargetNotification] = useState(false);
  const [emergencyRevoke, setEmergencyRevoke] = useState(false);
  const [pendingRevoke, setPendingRevoke] = useState(false);
  const revokeReasonOptions = revocationReasonOptionsForUser(me);
  const selectedRevokeReasonCode = revokeReasonOptions.some(([value]) => value === revokeReasonCode)
    ? revokeReasonCode
    : revokeReasonOptions[0]?.[0] ?? "manager_request";
  const filteredGrants = grants.filter((grant) => {
    if (employeeId && grant.employee.id !== employeeId) return false;
    if (serviceId && grant.service.id !== serviceId) return false;
    if (status && grant.status !== status) return false;
    if (expirationFilter === "temporary" && !grant.expires_at) return false;
    if (expirationFilter === "permanent" && grant.expires_at) return false;
    if (expirationFilter === "pending_revocation" && grant.status !== "pending_revocation") return false;
    if (expirationFilter === "expired") {
      if (!grant.expires_at || grant.status !== "active" || new Date(grant.expires_at).getTime() > Date.now()) {
        return false;
      }
    }
    if (expirationFilter === "expiring") {
      if (!grant.expires_at || grant.status !== "active") return false;
      const expiresAt = new Date(grant.expires_at).getTime();
      const windowEnd = Date.now() + withinDays * 24 * 60 * 60 * 1000;
      if (expiresAt <= Date.now() || expiresAt > windowEnd) return false;
    }
    return true;
  });
  const statusOptions = Array.from(new Set(grants.map((grant) => grant.status))).sort();
  const mayProcessExpirations = canProcessExpirations(me, services);

  async function confirmRevoke() {
    if (!revokeIntent) return;
    setPendingRevoke(true);
    try {
      const result = await onRequestRevoke({
        grant_id: revokeIntent.id,
        reason_code: selectedRevokeReasonCode,
        reason_note: revokeReasonNote.trim(),
        suppress_target_notification: isAdmin(me) && suppressTargetNotification,
        emergency: isAdmin(me) && emergencyRevoke,
      });
      if (result !== undefined) {
        setRevokeIntent(null);
        setRevokeReasonCode("manager_request");
        setRevokeReasonNote("Access no longer required.");
        setSuppressTargetNotification(false);
        setEmergencyRevoke(false);
      }
    } finally {
      setPendingRevoke(false);
    }
  }

  return (
    <section className="stack">
      <Panel title="Фильтры доступов">
        <div className="filter-grid">
          <label>
            Сотрудник
            <select
              aria-label="Фильтр по сотруднику"
              value={employeeId}
              onChange={(event) => setEmployeeId(event.target.value)}
            >
              <option value="">Все сотрудники</option>
              {employees.map((employee) => (
                <option key={employee.id} value={employee.id}>{employee.full_name}</option>
              ))}
            </select>
          </label>
          <label>
            Сервис
            <select
              aria-label="Фильтр по сервису"
              value={serviceId}
              onChange={(event) => setServiceId(event.target.value)}
            >
              <option value="">Все сервисы</option>
              {services.map((service) => (
                <option key={service.id} value={service.id}>{service.name}</option>
              ))}
            </select>
          </label>
          <label>
            Статус
            <select
              aria-label="Фильтр по статусу доступа"
              value={status}
              onChange={(event) => setStatus(event.target.value)}
            >
              <option value="">Все статусы</option>
              {statusOptions.map((option) => (
                <option key={option} value={option}>{statusText[option] ?? option}</option>
              ))}
            </select>
          </label>
          <label>
            Истечение
            <select
              aria-label="Фильтр по истечению доступа"
              value={expirationFilter}
              onChange={(event) => setExpirationFilter(event.target.value)}
            >
              <option value="">Все доступы</option>
              <option value="temporary">Временные</option>
              <option value="permanent">Постоянные</option>
              <option value="expiring">Истекают скоро</option>
              <option value="expired">Истекшие активные</option>
              <option value="pending_revocation">К отзыву</option>
            </select>
          </label>
          {expirationFilter === "expiring" && (
            <label>
              Дней до истечения
              <input
                aria-label="Дней до истечения"
                min={1}
                max={365}
                type="number"
                value={withinDays}
                onChange={(event) => setWithinDays(Number(event.target.value) || 1)}
              />
            </label>
          )}
          <button
            className="primary"
            disabled={!mayProcessExpirations || actionPending}
            onClick={onProcessExpirations}
            type="button"
          >
            <RefreshCw size={16} /> Обработать истекшие
          </button>
        </div>
      </Panel>

      <Panel title="Текущие и отозванные доступы">
        <div className="table-wrap">
          <table className="grants-table">
            <thead>
              <tr>
                <th>Сотрудник</th>
                <th>Сервис</th>
                <th>Уровень</th>
                <th>Статус</th>
                <th>Выдан</th>
                <th>Истекает</th>
                <th>Отозван</th>
                <th>Причина</th>
                <th aria-label="Действия"></th>
              </tr>
            </thead>
            <tbody>
              {filteredGrants.map((grant) => {
                const canRevokeGrant =
                  canCreateRevocationRequest(me, grant) &&
                  (grant.status === "active" || grant.status === "pending_revocation");
                const openRevocation = revocations.find(
                  (request) =>
                    request.access_grant_id === grant.id &&
                    ["pending_approval", "pending_action"].includes(request.status),
                );
                return (
                  <tr key={grant.id}>
                    <td><strong>{grant.employee.full_name}</strong><span>{grant.employee.email}</span></td>
                    <td>{grant.service.name}</td>
                    <td>{grant.access_level.name}</td>
                    <td><Badge value={grant.status} /></td>
                    <td>{formatDate(grant.granted_at)}</td>
                    <td>
                      {grantExpirationLabel(grant)}
                      {grant.expiration_processed_at && (
                        <span>Обработан {formatDate(grant.expiration_processed_at)}</span>
                      )}
                    </td>
                    <td>
                      {formatDate(grant.revoked_at)}
                      {grant.revoked_by && <span>{grant.revoked_by.full_name}</span>}
                    </td>
                    <td>
                      {grant.revocation_reason || grant.reason || "—"}
                      {openRevocation && (
                        <span>
                          Запрос: {statusText[openRevocation.status] ?? openRevocation.status}
                        </span>
                      )}
                    </td>
                    <td className="row-actions">
                      <IconButton
                        label="Отозвать"
                        icon={<XCircle size={16} />}
                        disabled={!canRevokeGrant || actionPending}
                        onClick={() => {
                          setRevokeIntent(grant);
                          setRevokeReasonCode(defaultRevocationReasonCode(me, grant));
                          setRevokeReasonNote(defaultRevocationReasonNote(me, grant));
                          setEmergencyRevoke(false);
                          setSuppressTargetNotification(false);
                        }}
                        variant="danger"
                      />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {filteredGrants.length === 0 && <div className="empty-state">Доступы не найдены.</div>}
        </div>
      </Panel>

      {revokeIntent && (
        <Modal title="Запросить отзыв доступа" onClose={() => setRevokeIntent(null)}>
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Сотрудник</dt><dd>{revokeIntent.employee.full_name}</dd></div>
              <div><dt>Сервис</dt><dd>{revokeIntent.service.name}</dd></div>
              <div><dt>Уровень</dt><dd>{revokeIntent.access_level.name}</dd></div>
              <div><dt>Статус</dt><dd><Badge value={revokeIntent.status} /></dd></div>
              <div><dt>Истекает</dt><dd>{grantExpirationLabel(revokeIntent)}</dd></div>
            </dl>
            <label>
              Причина
              <select
                aria-label="Код причины отзыва"
                value={selectedRevokeReasonCode}
                onChange={(event) => setRevokeReasonCode(event.target.value)}
              >
                {revokeReasonOptions.map(([value, label]) => (
                  <option key={value} value={value}>{label}</option>
                ))}
              </select>
            </label>
            <label>
              Комментарий
              <textarea
                aria-label="Комментарий к отзыву доступа"
                value={revokeReasonNote}
                onChange={(event) => setRevokeReasonNote(event.target.value)}
              />
            </label>
            {isAdmin(me) && (
              <>
                <label className="checkbox-line">
                  <input
                    checked={suppressTargetNotification}
                    onChange={(event) => setSuppressTargetNotification(event.target.checked)}
                    type="checkbox"
                  />
                  Не уведомлять сотрудника
                </label>
                <label className="checkbox-line">
                  <input
                    checked={emergencyRevoke}
                    onChange={(event) => {
                      setEmergencyRevoke(event.target.checked);
                      if (event.target.checked) setRevokeReasonCode("security_risk");
                    }}
                    type="checkbox"
                  />
                  Экстренный отзыв
                </label>
              </>
            )}
            <div className="modal-actions">
              <button className="text-button" onClick={() => setRevokeIntent(null)} type="button">
                Отмена
              </button>
              <button
                className="danger-button"
                disabled={pendingRevoke || revokeReasonOptions.length === 0}
                onClick={confirmRevoke}
                type="button"
              >
                {emergencyRevoke ? "Отозвать сейчас" : "Создать запрос"}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

function ServicesView({
  data,
  me,
  onSync,
}: {
  data: AppData;
  me: Employee;
  onSync: (serviceId: string) => void;
}) {
  const connectorByService = new Map(data.connectors.map((connector) => [connector.service.id, connector]));
  return (
    <Panel title="Каталог сервисов">
      <div className="service-grid">
        {data.services.map((service) => {
          const connector = connectorByService.get(service.id);
          return (
            <article className="service-card" key={service.id}>
              <div>
                <h3>{service.name}</h3>
                <p>{service.description}</p>
              </div>
              <dl>
                <div><dt>Владелец</dt><dd>{service.owner.full_name}</dd></div>
                <div><dt>Критичность</dt><dd><Badge value={service.criticality} /></dd></div>
                <div><dt>Интеграция</dt><dd>{service.connector_type}</dd></div>
                <div><dt>Провижининг</dt><dd>{provisioningTypeText[service.provisioning_type] ?? service.provisioning_type}</dd></div>
                <div><dt>Синхронизация</dt><dd>{connector?.message ?? "—"}</dd></div>
              </dl>
              <div className="level-row">
                {service.access_levels.map((level) => (
                  <span key={level.id}>{level.name} · R{level.risk_score}</span>
                ))}
              </div>
              <button
                className="text-button"
                disabled={!canSync(me, service)}
                onClick={() => onSync(service.id)}
                type="button"
              >
                <RefreshCw size={16} /> Синхронизировать
              </button>
            </article>
          );
        })}
      </div>
    </Panel>
  );
}

function RequestsView({
  data,
  me,
  token,
  onAction,
}: {
  data: AppData;
  me: Employee;
  token: string;
  onAction: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}) {
  const [employeeId, setEmployeeId] = useState("");
  const [serviceId, setServiceId] = useState("");
  const [levelId, setLevelId] = useState("");
  const [justification, setJustification] = useState("Нужен доступ для выполнения рабочей задачи.");
  const [expiresAtDate, setExpiresAtDate] = useState("");
  const [decisionIntent, setDecisionIntent] = useState<{
    type: RequestDecision;
    request: AccessRequest;
  } | null>(null);
  const [decisionNote, setDecisionNote] = useState("");
  const [pendingDecision, setPendingDecision] = useState(false);

  const eligibleEmployees = useMemo(
    () => data.employees.filter((employee) => canRequestFor(me, employee)),
    [data.employees, me],
  );

  const selectedService = useMemo(
    () => data.services.find((service) => service.id === serviceId) ?? data.services[0],
    [data.services, serviceId],
  );
  const selectedLevel = selectedService?.access_levels.find((level) => level.id === levelId);
  const selectedEmployee = eligibleEmployees.find((employee) => employee.id === employeeId);
  const duplicateActiveGrant = Boolean(
    employeeId &&
    selectedService &&
    levelId &&
    data.grants.some((grant) => activeGrantMatches(grant, employeeId, selectedService.id, levelId)),
  );

  useEffect(() => {
    if (eligibleEmployees.length && !eligibleEmployees.some((employee) => employee.id === employeeId)) {
      setEmployeeId(eligibleEmployees[0].id);
    }
    if (!serviceId && data.services[0]) setServiceId(data.services[0].id);
  }, [data.services, eligibleEmployees, employeeId, serviceId]);

  useEffect(() => {
    if (!selectedService) return;
    if (!selectedService.access_levels.some((level) => level.id === levelId)) {
      setLevelId(selectedService.access_levels[0]?.id ?? "");
    }
  }, [levelId, selectedService]);

  async function createRequest(event: FormEvent) {
    event.preventDefault();
    if (!employeeId || !selectedService || !levelId || duplicateActiveGrant) return;
    await onAction(() =>
      api<AccessRequest>("/access-requests", token, {
        method: "POST",
        body: JSON.stringify({
          employee_id: employeeId,
          service_id: selectedService.id,
          access_level_id: levelId,
          justification,
          expires_at: endOfUtcDay(expiresAtDate),
        }),
      }),
    );
  }

  async function confirmDecision() {
    if (!decisionIntent || !decisionNote.trim()) return;
    setPendingDecision(true);
    await onAction(() =>
      api<AccessRequest>(
        `/access-requests/${decisionIntent.request.id}/${decisionIntent.type}`,
        token,
        {
          method: "POST",
          body: JSON.stringify({ note: decisionNote.trim() }),
        },
      ),
    );
    setPendingDecision(false);
    setDecisionIntent(null);
    setDecisionNote("");
  }

  return (
    <section className="stack">
      {eligibleEmployees.length > 0 && (
        <Panel title="Новая заявка">
          <form className="request-form" onSubmit={createRequest}>
            <label>
              Сотрудник
              <select
                aria-label="Сотрудник для заявки"
                value={employeeId}
                onChange={(event) => setEmployeeId(event.target.value)}
              >
                {eligibleEmployees.map((employee) => (
                  <option key={employee.id} value={employee.id}>{employee.full_name}</option>
                ))}
              </select>
            </label>
            <label>
              Сервис
              <select
                aria-label="Сервис для заявки"
                value={selectedService?.id ?? ""}
                onChange={(event) => {
                  const nextService = data.services.find((service) => service.id === event.target.value);
                  setServiceId(event.target.value);
                  setLevelId(nextService?.access_levels[0]?.id ?? "");
                }}
              >
                {data.services.map((service) => (
                  <option key={service.id} value={service.id}>{service.name}</option>
                ))}
              </select>
            </label>
            <label>
              Уровень
              <select
                aria-label="Уровень доступа"
                value={levelId}
                onChange={(event) => setLevelId(event.target.value)}
              >
                {selectedService?.access_levels.map((level) => (
                  <option key={level.id} value={level.id}>{level.name}</option>
                ))}
              </select>
            </label>
            <label>
              Обоснование
              <input
                aria-label="Обоснование заявки"
                required
                minLength={8}
                value={justification}
                onChange={(event) => setJustification(event.target.value)}
              />
            </label>
            <label>
              Истекает (конец дня UTC)
              <input
                aria-label="Дата истечения доступа"
                min={dateInputFromTodayOffset(0)}
                type="date"
                value={expiresAtDate}
                onChange={(event) => setExpiresAtDate(event.target.value)}
              />
            </label>
            <div className="quick-presets" aria-label="Быстрые сроки доступа">
              {[1, 7, 30].map((days) => (
                <button
                  key={days}
                  className={expiresAtDate === dateInputFromTodayOffset(days) ? "active" : ""}
                  onClick={() => setExpiresAtDate(dateInputFromTodayOffset(days))}
                  type="button"
                >
                  {days} дн.
                </button>
              ))}
              <button onClick={() => setExpiresAtDate("")} type="button">Постоянно</button>
            </div>
            <button
              className="primary"
              disabled={!employeeId || !selectedService || !levelId || duplicateActiveGrant}
              type="submit"
            >
              <ClipboardList size={16} /> Создать
            </button>
          </form>
          <div className="request-context" aria-live="polite">
            <div><span>Получатель</span><strong>{selectedEmployee?.full_name ?? "—"}</strong></div>
            <div><span>Владелец сервиса</span><strong>{selectedService?.owner.full_name ?? "—"}</strong></div>
            <div><span>Критичность</span>{selectedService ? <Badge value={selectedService.criticality} /> : "—"}</div>
            <div><span>Риск уровня</span><strong>{selectedLevel ? `R${selectedLevel.risk_score}` : "—"}</strong></div>
            <div><span>Истекает</span><strong>{expiresAtDate ? formatDate(endOfUtcDay(expiresAtDate)) : "Постоянный"}</strong></div>
            <div><span>Запрашивает</span><strong>{me.full_name}</strong></div>
            {duplicateActiveGrant && (
              <div className="warning-note" role="alert">
                У сотрудника уже есть активный или ожидающий отзыва доступ с таким уровнем.
              </div>
            )}
          </div>
        </Panel>
      )}
      <Panel title="Очередь заявок">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Кому</th>
                <th>Сервис</th>
                <th>Уровень</th>
                <th>Риск</th>
                <th>Запросил</th>
                <th>Policy</th>
                <th>Истекает</th>
                <th>Статус</th>
                <th>Обоснование</th>
                <th aria-label="Действия"></th>
              </tr>
            </thead>
            <tbody>
              {data.requests.map((request) => {
                const allowedToDecide = canDecide(me, request);
                const hasDuplicateGrant = data.grants.some((grant) =>
                  activeGrantMatches(grant, request.employee.id, request.service.id, request.access_level.id),
                );
                const job = data.jobs.find((item) => item.access_request.id === request.id);
                const nextStep = request.approval_decision_summary?.next_step;
                return (
                  <tr key={request.id}>
                    <td><strong>{request.employee.full_name}</strong><span>{request.employee.email}</span></td>
                    <td>
                      <strong>{request.service.name}</strong>
                      <span>{request.service.owner.full_name} · {statusText[request.service.criticality] ?? request.service.criticality}</span>
                    </td>
                    <td>
                      {request.access_level.name}
                      {hasDuplicateGrant && <span className="warning-text">Активный доступ уже есть</span>}
                    </td>
                    <td>R{request.access_level.risk_score}</td>
                    <td><strong>{request.requester.full_name}</strong><span>{request.requester.email}</span></td>
                    <td>
                      <PolicySummary request={request} nextStep={nextStep ?? null} />
                    </td>
                    <td>{request.expires_at ? formatDate(request.expires_at) : "Постоянный"}</td>
                    <td>
                      <Badge value={request.status} />
                      {job && (
                        <span className="job-inline-status">
                          Job: <Badge value={job.status} />
                        </span>
                      )}
                    </td>
                    <td>{request.justification}</td>
                    <td className="row-actions">
                      {allowedToDecide && (
                        <>
                          <IconButton
                            label="Одобрить"
                            icon={<CheckCircle2 size={16} />}
                            disabled={request.status !== "pending"}
                            onClick={() => {
                              setDecisionIntent({ type: "approve", request });
                              setDecisionNote(request.decision_note ?? "");
                            }}
                            variant="primary"
                          />
                          <IconButton
                            label="Отклонить"
                            icon={<XCircle size={16} />}
                            disabled={request.status !== "pending"}
                            onClick={() => {
                              setDecisionIntent({ type: "reject", request });
                              setDecisionNote(request.decision_note ?? "");
                            }}
                            variant="danger"
                          />
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      {decisionIntent && (
        <Modal
          title={decisionIntent.type === "approve" ? "Одобрить заявку" : "Отклонить заявку"}
          onClose={() => setDecisionIntent(null)}
        >
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Сотрудник</dt><dd>{decisionIntent.request.employee.full_name}</dd></div>
              <div><dt>Сервис</dt><dd>{decisionIntent.request.service.name}</dd></div>
              <div><dt>Уровень</dt><dd>{decisionIntent.request.access_level.name}</dd></div>
              <div><dt>Запросил</dt><dd>{decisionIntent.request.requester.full_name}</dd></div>
              <div><dt>Policy</dt><dd>{decisionIntent.request.policy_name ?? "—"}</dd></div>
              <div>
                <dt>Следующий шаг</dt>
                <dd>
                  {formatApprovalStep(decisionIntent.request.approval_decision_summary?.next_step)}
                </dd>
              </div>
            </dl>
            <PolicyDecisionList request={decisionIntent.request} />
            <label>
              Комментарий решения
              <textarea
                aria-label="Комментарий решения"
                required
                value={decisionNote}
                onChange={(event) => setDecisionNote(event.target.value)}
              />
            </label>
            <div className="modal-actions">
              <button className="text-button" onClick={() => setDecisionIntent(null)} type="button">
                Отмена
              </button>
              <button
                className={decisionIntent.type === "approve" ? "primary" : "danger-button"}
                disabled={pendingDecision || !decisionNote.trim()}
                onClick={confirmDecision}
                type="button"
              >
                {decisionIntent.type === "approve" ? "Одобрить" : "Отклонить"}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

function formatApprovalStep(step: ApprovalStep | null | undefined): string {
  if (!step) return "—";
  return step.label || approvalStepText[step.kind] || step.kind;
}

function PolicySummary({
  request,
  nextStep,
}: {
  request: AccessRequest;
  nextStep: ApprovalStep | null;
}) {
  const route = request.approval_decision_summary?.route ?? [];
  const effect = request.policy_effect ?? request.approval_decision_summary?.effect ?? "";
  return (
    <div className="policy-summary">
      <strong>{request.policy_name ?? "—"}</strong>
      {effect && <span>{policyEffectText[effect] ?? effect}</span>}
      {route.length > 0 && (
        <div className="policy-route" aria-label="Approval route">
          {route.map((step) => (
            <span key={`${request.id}-${step.key}`}>{approvalStepText[step.kind] ?? step.label}</span>
          ))}
        </div>
      )}
      {effect === "require_approval" && <span>Next: {formatApprovalStep(nextStep)}</span>}
      {effect && effect !== "require_approval" && (
        <span>{statusText[request.status] ?? request.status}</span>
      )}
      {request.approval_decisions.length > 0 && (
        <span>{request.approval_decisions.length} decision(s)</span>
      )}
    </div>
  );
}

function PolicyDecisionList({ request }: { request: AccessRequest }) {
  if (request.approval_decisions.length === 0) {
    return <div className="policy-decisions muted">Решений по policy route пока нет.</div>;
  }
  return (
    <div className="policy-decisions">
      {request.approval_decisions.map((decision) => (
        <div key={decision.id}>
          <Badge value={decision.decision} />
          <span>{decision.step_key}</span>
          <strong>{decision.actor?.full_name ?? "система"}</strong>
          <span>{formatDate(decision.created_at)}</span>
        </div>
      ))}
    </div>
  );
}

function RevocationRequestsView({
  requests,
  me,
  token,
  actionPending,
  onAction,
}: {
  requests: AccessRevocationRequest[];
  me: Employee;
  token: string;
  actionPending: boolean;
  onAction: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}) {
  const [statusFilter, setStatusFilter] = useState("");
  const [reasonFilter, setReasonFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [intent, setIntent] = useState<{
    request: AccessRevocationRequest;
    action: RevocationDecisionAction;
  } | null>(null);
  const [note, setNote] = useState("");
  const [externalReference, setExternalReference] = useState("");
  const [pending, setPending] = useState(false);

  const filteredRequests = requests.filter((request) => {
    if (statusFilter && request.status !== statusFilter) return false;
    if (reasonFilter && request.reason_code !== reasonFilter) return false;
    if (sourceFilter && request.source !== sourceFilter) return false;
    return true;
  });
  const statusOptions = Array.from(new Set(requests.map((request) => request.status))).sort();
  const reasonOptions = Array.from(new Set(requests.map((request) => request.reason_code))).sort();
  const sourceOptions = Array.from(new Set(requests.map((request) => request.source))).sort();

  function openIntent(request: AccessRevocationRequest, action: RevocationDecisionAction) {
    setIntent({ request, action });
    setNote(action === "execute" ? "Revocation completed in target system." : "");
    setExternalReference("");
  }

  async function confirm() {
    if (!intent) return;
    if (intent.action === "execute" && note.trim().length < 3) return;
    setPending(true);
    try {
      const body =
        intent.action === "execute"
          ? {
              evidence_note: note.trim(),
              external_reference: externalReference.trim(),
            }
          : { note: note.trim() };
      const result = await onAction(() =>
        api<AccessRevocationRequest>(
          `/access-revocation-requests/${intent.request.id}/${intent.action}`,
          token,
          {
            method: "POST",
            body: JSON.stringify(body),
          },
        ),
      );
      if (result !== undefined) {
        setIntent(null);
        setNote("");
        setExternalReference("");
      }
    } finally {
      setPending(false);
    }
  }

  const actionLabel: Record<RevocationDecisionAction, string> = {
    approve: "Одобрить",
    reject: "Отклонить",
    cancel: "Отменить",
    execute: "Выполнить",
  };

  return (
    <section className="stack">
      <Panel title="Фильтры отзывов">
        <div className="filter-grid">
          <label>
            Статус
            <select
              aria-label="Фильтр отзывов по статусу"
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value)}
            >
              <option value="">Все статусы</option>
              {statusOptions.map((option) => (
                <option key={option} value={option}>{statusText[option] ?? option}</option>
              ))}
            </select>
          </label>
          <label>
            Причина
            <select
              aria-label="Фильтр отзывов по причине"
              value={reasonFilter}
              onChange={(event) => setReasonFilter(event.target.value)}
            >
              <option value="">Все причины</option>
              {reasonOptions.map((option) => (
                <option key={option} value={option}>{revocationReasonText[option] ?? option}</option>
              ))}
            </select>
          </label>
          <label>
            Источник
            <select
              aria-label="Фильтр отзывов по источнику"
              value={sourceFilter}
              onChange={(event) => setSourceFilter(event.target.value)}
            >
              <option value="">Все источники</option>
              {sourceOptions.map((option) => (
                <option key={option} value={option}>{revocationSourceText[option] ?? option}</option>
              ))}
            </select>
          </label>
        </div>
      </Panel>

      <Panel title="Запросы на отзыв">
        <div className="table-wrap">
          <table className="revocations-table">
            <thead>
              <tr>
                <th>Сотрудник</th>
                <th>Доступ</th>
                <th>Статус</th>
                <th>Причина</th>
                <th>Источник</th>
                <th>Запросил</th>
                <th>Evidence</th>
                <th aria-label="Действия"></th>
              </tr>
            </thead>
            <tbody>
              {filteredRequests.map((request) => {
                const apiExecutable = ["api_mock", "vault"].includes(request.service.provisioning_type);
                return (
                  <tr key={request.id}>
                    <td>
                      <strong>{request.employee.full_name}</strong>
                      <span>{request.employee.email}</span>
                    </td>
                    <td>
                      <strong>{request.service.name}</strong>
                      <span>{request.access_level.name} · {provisioningTypeText[request.service.provisioning_type] ?? request.service.provisioning_type}</span>
                    </td>
                    <td>
                      <Badge value={request.status} />
                      <span>{formatDate(request.requested_at)}</span>
                    </td>
                    <td>
                      {revocationReasonText[request.reason_code] ?? request.reason_code}
                      {request.reason_note && <span>{request.reason_note}</span>}
                    </td>
                    <td>{revocationSourceText[request.source] ?? request.source}</td>
                    <td>
                      <strong>{request.requester?.full_name ?? "система"}</strong>
                      <span>{request.requester?.email ?? "—"}</span>
                    </td>
                    <td>
                      {request.evidence_note || request.decision_note || "—"}
                      {request.external_reference && <span>{request.external_reference}</span>}
                    </td>
                    <td className="row-actions">
                      <IconButton
                        label="Одобрить"
                        icon={<CheckCircle2 size={16} />}
                        disabled={!canApproveRevocation(me, request) || actionPending}
                        onClick={() => openIntent(request, "approve")}
                        variant="primary"
                      />
                      <IconButton
                        label="Отклонить"
                        icon={<XCircle size={16} />}
                        disabled={!canApproveRevocation(me, request) || actionPending}
                        onClick={() => openIntent(request, "reject")}
                        variant="danger"
                      />
                      <IconButton
                        label="Выполнить"
                        icon={<Play size={16} />}
                        disabled={!apiExecutable || !canExecuteRevocation(me, request) || actionPending}
                        onClick={() => openIntent(request, "execute")}
                        variant="primary"
                      />
                      <IconButton
                        label="Отменить"
                        icon={<XCircle size={16} />}
                        disabled={!canCancelRevocation(me, request) || actionPending}
                        onClick={() => openIntent(request, "cancel")}
                        variant="danger"
                      />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {filteredRequests.length === 0 && <div className="empty-state">Запросы на отзыв не найдены.</div>}
        </div>
      </Panel>

      {intent && (
        <Modal title={`${actionLabel[intent.action]} отзыв`} onClose={() => setIntent(null)}>
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Сотрудник</dt><dd>{intent.request.employee.full_name}</dd></div>
              <div><dt>Сервис</dt><dd>{intent.request.service.name}</dd></div>
              <div><dt>Уровень</dt><dd>{intent.request.access_level.name}</dd></div>
              <div><dt>Статус</dt><dd><Badge value={intent.request.status} /></dd></div>
              <div><dt>Причина</dt><dd>{revocationReasonText[intent.request.reason_code] ?? intent.request.reason_code}</dd></div>
              <div><dt>Источник</dt><dd>{revocationSourceText[intent.request.source] ?? intent.request.source}</dd></div>
            </dl>
            <label>
              {intent.action === "execute" ? "Evidence note" : "Комментарий"}
              <textarea
                aria-label={intent.action === "execute" ? "Evidence note" : "Комментарий к отзыву"}
                required={intent.action === "execute"}
                value={note}
                onChange={(event) => setNote(event.target.value)}
              />
            </label>
            {intent.action === "execute" && (
              <label>
                External reference
                <input
                  aria-label="External reference отзыва"
                  value={externalReference}
                  onChange={(event) => setExternalReference(event.target.value)}
                />
              </label>
            )}
            <div className="modal-actions">
              <button className="text-button" onClick={() => setIntent(null)} type="button">
                Отмена
              </button>
              <button
                className={intent.action === "reject" || intent.action === "cancel" ? "danger-button" : "primary"}
                disabled={pending || (intent.action === "execute" && note.trim().length < 3)}
                onClick={confirm}
                type="button"
              >
                {actionLabel[intent.action]}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

function ReviewsView({
  campaigns,
  services,
  me,
  token,
  actionPending,
  onAction,
}: {
  campaigns: AccessReviewCampaign[];
  services: Service[];
  me: Employee;
  token: string;
  actionPending: boolean;
  onAction: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [dueAtDate, setDueAtDate] = useState("");
  const [selectedServiceIds, setSelectedServiceIds] = useState<string[]>([]);
  const [reviewerTypes, setReviewerTypes] = useState<string[]>(["service_owner", "manager"]);
  const [decisionIntent, setDecisionIntent] = useState<{
    campaign: AccessReviewCampaign;
    item: AccessReviewItem;
    decision: string;
  } | null>(null);
  const [decisionNote, setDecisionNote] = useState("");
  const [pendingDecision, setPendingDecision] = useState(false);

  const serviceNameById = useMemo(
    () => new Map(services.map((service) => [service.id, service.name])),
    [services],
  );
  const itemRows = campaigns.flatMap((campaign) =>
    campaign.items.map((item) => ({ campaign, item })),
  );

  function toggleService(serviceId: string) {
    setSelectedServiceIds((current) =>
      current.includes(serviceId)
        ? current.filter((item) => item !== serviceId)
        : [...current, serviceId],
    );
  }

  function toggleReviewerType(reviewerType: string) {
    setReviewerTypes((current) => {
      if (current.includes(reviewerType)) {
        return current.length === 1 ? current : current.filter((item) => item !== reviewerType);
      }
      return [...current, reviewerType];
    });
  }

  async function createCampaign(event: FormEvent) {
    event.preventDefault();
    if (!name.trim() || reviewerTypes.length === 0) return;
    const created = await onAction(() =>
      api<AccessReviewCampaign>("/access-review-campaigns", token, {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          description: description.trim(),
          due_at: endOfUtcDay(dueAtDate),
          service_ids: selectedServiceIds.length ? selectedServiceIds : null,
          reviewer_types: reviewerTypes,
        }),
      }),
    );
    if (!created) return;
    setName("");
    setDescription("");
    setDueAtDate("");
    setSelectedServiceIds([]);
    setReviewerTypes(["service_owner", "manager"]);
  }

  async function confirmDecision() {
    if (!decisionIntent || !decisionNote.trim()) return;
    if (decisionIntent.decision === "keep" && decisionIntent.item.grant.employee.id === me.id) return;
    setPendingDecision(true);
    try {
      const result = await onAction(() =>
        api<AccessReviewCampaign>(
          `/access-review-campaigns/${decisionIntent.campaign.id}/items/${decisionIntent.item.id}/decision`,
          token,
          {
            method: "POST",
            body: JSON.stringify({
              decision: decisionIntent.decision,
              note: decisionNote.trim(),
            }),
          },
        ),
      );
      if (result !== undefined) {
        setDecisionIntent(null);
        setDecisionNote("");
      }
    } finally {
      setPendingDecision(false);
    }
  }

  function scopeLabel(campaign: AccessReviewCampaign): string {
    const serviceIds = campaign.scope.service_ids ?? [];
    if (!serviceIds.length) return "Все сервисы";
    return serviceIds.map((serviceId) => serviceNameById.get(serviceId) ?? serviceId).join(", ");
  }

  return (
    <section className="stack">
      {isAdmin(me) && (
        <Panel title="Новая кампания ревью">
          <form className="review-form" onSubmit={createCampaign}>
            <label>
              Название
              <input
                aria-label="Название кампании"
                minLength={3}
                required
                value={name}
                onChange={(event) => setName(event.target.value)}
              />
            </label>
            <label>
              Описание
              <input
                aria-label="Описание кампании"
                value={description}
                onChange={(event) => setDescription(event.target.value)}
              />
            </label>
            <label>
              Срок
              <input
                aria-label="Срок ревью"
                type="date"
                value={dueAtDate}
                onChange={(event) => setDueAtDate(event.target.value)}
              />
            </label>
            <div className="review-scope">
              <strong>Каналы ревью</strong>
              <label>
                <input
                  checked={reviewerTypes.includes("service_owner")}
                  onChange={() => toggleReviewerType("service_owner")}
                  type="checkbox"
                />
                Владелец сервиса
              </label>
              <label>
                <input
                  checked={reviewerTypes.includes("manager")}
                  onChange={() => toggleReviewerType("manager")}
                  type="checkbox"
                />
                Руководитель
              </label>
            </div>
            <div className="review-scope service-scope">
              <strong>Сервисы</strong>
              {services.map((service) => (
                <label key={service.id}>
                  <input
                    checked={selectedServiceIds.includes(service.id)}
                    onChange={() => toggleService(service.id)}
                    type="checkbox"
                  />
                  {service.name}
                </label>
              ))}
            </div>
            <button
              className="primary"
              disabled={actionPending || !name.trim() || reviewerTypes.length === 0}
              type="submit"
            >
              <ClipboardCheck size={16} /> Создать
            </button>
          </form>
        </Panel>
      )}

      <Panel title="Кампании ревью">
        <div className="table-wrap">
          <table className="reviews-table">
            <thead>
              <tr>
                <th>Кампания</th>
                <th>Статус</th>
                <th>Срок</th>
                <th>Scope</th>
                <th>Прогресс</th>
                <th aria-label="Действия"></th>
              </tr>
            </thead>
            <tbody>
              {campaigns.map((campaign) => (
                <tr key={campaign.id}>
                  <td>
                    <strong>{campaign.name}</strong>
                    <span>{campaign.description || campaign.created_by.full_name}</span>
                  </td>
                  <td><Badge value={campaign.status} /></td>
                  <td>{formatDate(campaign.due_at)}</td>
                  <td>
                    {scopeLabel(campaign)}
                    <span>
                      {(campaign.scope.reviewer_types ?? [])
                        .map((type) => reviewerTypeText[type] ?? type)
                        .join(", ")}
                    </span>
                  </td>
                  <td><ReviewProgressBar progress={campaign.progress} /></td>
                  <td className="row-actions">
                    <IconButton
                      label="Активировать"
                      icon={<Play size={16} />}
                      disabled={!isAdmin(me) || actionPending || campaign.status !== "draft"}
                      onClick={() =>
                        onAction(() =>
                          api<AccessReviewCampaign>(
                            `/access-review-campaigns/${campaign.id}/activate`,
                            token,
                            { method: "POST" },
                          ),
                        )
                      }
                      variant="primary"
                    />
                    <IconButton
                      label="Завершить"
                      icon={<CheckCircle2 size={16} />}
                      disabled={
                        !isAdmin(me) ||
                        actionPending ||
                        campaign.status !== "active" ||
                        campaign.progress.unresolved_items > 0
                      }
                      onClick={() =>
                        onAction(() =>
                          api<AccessReviewCampaign>(
                            `/access-review-campaigns/${campaign.id}/complete`,
                            token,
                            { method: "POST" },
                          ),
                        )
                      }
                    />
                    <IconButton
                      label="Отменить"
                      icon={<XCircle size={16} />}
                      disabled={
                        !isAdmin(me) ||
                        actionPending ||
                        !["draft", "active"].includes(campaign.status)
                      }
                      onClick={() =>
                        onAction(() =>
                          api<AccessReviewCampaign>(
                            `/access-review-campaigns/${campaign.id}/cancel`,
                            token,
                            { method: "POST" },
                          ),
                        )
                      }
                      variant="danger"
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {campaigns.length === 0 && <div className="empty-state">Кампании ревью не найдены.</div>}
        </div>
      </Panel>

      <Panel title="Review items">
        <div className="table-wrap">
          <table className="review-items-table">
            <thead>
              <tr>
                <th>Кампания</th>
                <th>Сотрудник</th>
                <th>Доступ</th>
                <th>Канал</th>
                <th>Ревьюер</th>
                <th>Решение</th>
                <th>Комментарий</th>
                <th aria-label="Действия"></th>
              </tr>
            </thead>
            <tbody>
              {itemRows.map(({ campaign, item }) => {
                const allowed = canDecideReviewItem(me, campaign, item);
                const selfKeepBlocked = item.grant.employee.id === me.id;
                return (
                  <tr key={item.id}>
                    <td>
                      <strong>{campaign.name}</strong>
                      <span>{formatDate(campaign.due_at)}</span>
                    </td>
                    <td>
                      <strong>{item.grant.employee.full_name}</strong>
                      <span>{item.grant.employee.email}</span>
                    </td>
                    <td>
                      <strong>{item.grant.service.name}</strong>
                      <span>{item.grant.access_level.name} · R{item.grant.access_level.risk_score}</span>
                    </td>
                    <td>{reviewerTypeText[item.reviewer_type] ?? item.reviewer_type}</td>
                    <td>
                      <strong>{item.reviewer.full_name}</strong>
                      <span>{item.reviewer.email}</span>
                    </td>
                    <td>
                      {item.decision ? <Badge value={item.decision} /> : <Badge value="pending" />}
                      {item.decided_by && <span>{item.decided_by.full_name} · {formatDate(item.decided_at)}</span>}
                    </td>
                    <td>{item.decision_note || "—"}</td>
                    <td className="row-actions">
                      <IconButton
                        label="Оставить"
                        icon={<CheckCircle2 size={16} />}
                        disabled={!allowed || selfKeepBlocked || actionPending}
                        onClick={() => {
                          setDecisionIntent({ campaign, item, decision: "keep" });
                          setDecisionNote("");
                        }}
                        variant="primary"
                      />
                      <IconButton
                        label="Отозвать"
                        icon={<XCircle size={16} />}
                        disabled={!allowed || actionPending}
                        onClick={() => {
                          setDecisionIntent({ campaign, item, decision: "revoke" });
                          setDecisionNote("");
                        }}
                        variant="danger"
                      />
                      <IconButton
                        label="Нужна проверка"
                        icon={<Eye size={16} />}
                        disabled={!allowed || actionPending}
                        onClick={() => {
                          setDecisionIntent({ campaign, item, decision: "needs_investigation" });
                          setDecisionNote("");
                        }}
                      />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {itemRows.length === 0 && <div className="empty-state">Review items не найдены.</div>}
        </div>
      </Panel>

      {decisionIntent && (
        <Modal title="Решение по review item" onClose={() => setDecisionIntent(null)}>
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Кампания</dt><dd>{decisionIntent.campaign.name}</dd></div>
              <div><dt>Сотрудник</dt><dd>{decisionIntent.item.grant.employee.full_name}</dd></div>
              <div><dt>Сервис</dt><dd>{decisionIntent.item.grant.service.name}</dd></div>
              <div><dt>Уровень</dt><dd>{decisionIntent.item.grant.access_level.name}</dd></div>
              <div><dt>Канал</dt><dd>{reviewerTypeText[decisionIntent.item.reviewer_type] ?? decisionIntent.item.reviewer_type}</dd></div>
              <div><dt>Ревьюер</dt><dd>{decisionIntent.item.reviewer.full_name}</dd></div>
            </dl>
            <label>
              Решение
              <select
                aria-label="Решение по доступу"
                value={decisionIntent.decision}
                onChange={(event) =>
                  setDecisionIntent((current) =>
                    current ? { ...current, decision: event.target.value } : current,
                  )
                }
              >
                {Object.entries(reviewDecisionText).map(([value, label]) => (
                  <option
                    disabled={value === "keep" && decisionIntent.item.grant.employee.id === me.id}
                    key={value}
                    value={value}
                  >
                    {label}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Комментарий
              <textarea
                aria-label="Комментарий решения ревью"
                required
                value={decisionNote}
                onChange={(event) => setDecisionNote(event.target.value)}
              />
            </label>
            <div className="modal-actions">
              <button className="text-button" onClick={() => setDecisionIntent(null)} type="button">
                Отмена
              </button>
              <button
                className={decisionIntent.decision === "revoke" ? "danger-button" : "primary"}
                disabled={
                  pendingDecision ||
                  !decisionNote.trim() ||
                  (decisionIntent.decision === "keep" && decisionIntent.item.grant.employee.id === me.id)
                }
                onClick={confirmDecision}
                type="button"
              >
                Сохранить решение
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

function ReviewProgressBar({ progress }: { progress: AccessReviewCampaign["progress"] }) {
  const percent = progress.total_items
    ? Math.round((progress.decided_items / progress.total_items) * 100)
    : 0;
  return (
    <div className="review-progress">
      <div aria-hidden="true">
        <span style={{ width: `${percent}%` }} />
      </div>
      <strong>{progress.decided_items}/{progress.total_items}</strong>
      <span>
        {progress.unresolved_items} pending · {progress.needs_investigation_items} investigation
      </span>
    </div>
  );
}

function ManualTasksView({
  data,
  me,
  token,
  actionPending,
  onAction,
}: {
  data: AppData;
  me: Employee;
  token: string;
  actionPending: boolean;
  onAction: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}) {
  const [statusFilter, setStatusFilter] = useState("");
  const [typeFilter, setTypeFilter] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("");
  const [mineOnly, setMineOnly] = useState(false);
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [taskIntent, setTaskIntent] = useState<{
    task: ManualTask;
    action: ManualTaskAction;
  } | null>(null);
  const [evidenceNote, setEvidenceNote] = useState("");
  const [externalReference, setExternalReference] = useState("");
  const [pendingTaskAction, setPendingTaskAction] = useState(false);

  const filteredTasks = data.tasks.filter((task) => {
    if (statusFilter && task.status !== statusFilter) return false;
    if (typeFilter && task.task_type !== typeFilter) return false;
    if (priorityFilter && task.priority !== priorityFilter) return false;
    if (mineOnly && task.assignee_id !== me.id) return false;
    if (overdueOnly) {
      if (!task.due_at) return false;
      if (!["open", "in_progress", "escalated"].includes(task.status)) return false;
      if (new Date(task.due_at).getTime() >= Date.now()) return false;
    }
    return true;
  });
  const statusOptions = Array.from(new Set(data.tasks.map((task) => task.status))).sort();
  const typeOptions = Array.from(new Set(data.tasks.map((task) => task.task_type))).sort();
  const priorityOptions = Array.from(new Set(data.tasks.map((task) => task.priority))).sort();

  function linkedTaskLabel(task: ManualTask): string {
    const job = data.jobs.find((item) => item.id === task.provisioning_job_id);
    const request =
      data.requests.find((item) => item.id === task.access_request_id) ?? job?.access_request;
    if (request) {
      return `${request.service.name} · ${request.employee.email}`;
    }
    const grant = data.grants.find((item) => item.id === task.access_grant_id);
    if (grant) {
      return `${grant.service.name} · ${grant.employee.email}`;
    }
    const reviewItem = data.reviews
      .flatMap((campaign) => campaign.items)
      .find((item) => item.id === task.access_review_item_id);
    if (reviewItem) {
      return `${reviewItem.grant.service.name} · ${reviewItem.grant.employee.email}`;
    }
    const revocation = data.revocations.find((item) => item.id === task.access_revocation_request_id);
    if (revocation) {
      return `${revocation.service.name} · ${revocation.employee.email}`;
    }
    const secret = data.secrets.find((item) => item.id === task.secret_id);
    if (secret) {
      return `${secret.service.name} · ${secret.name}`;
    }
    return "—";
  }

  function openTaskAction(task: ManualTask, action: ManualTaskAction) {
    setTaskIntent({ task, action });
    setEvidenceNote(action === "cancel" ? "Canceled" : "");
    setExternalReference("");
  }

  async function confirmTaskAction() {
    if (!taskIntent) return;
    const note = evidenceNote.trim();
    if (note.length < 3) return;
    setPendingTaskAction(true);
    try {
      const body =
        taskIntent.action === "escalate"
          ? {
              escalation_reason: note,
              external_reference: externalReference.trim(),
            }
          : {
              evidence_note: note,
              external_reference: externalReference.trim(),
            };
      const result = await onAction(() =>
        api<ManualTask>(`/manual-tasks/${taskIntent.task.id}/${taskIntent.action}`, token, {
          method: "POST",
          body: JSON.stringify(body),
        }),
      );
      if (result !== undefined) {
        setTaskIntent(null);
        setEvidenceNote("");
        setExternalReference("");
      }
    } finally {
      setPendingTaskAction(false);
    }
  }

  const actionLabel: Record<ManualTaskAction, string> = {
    complete: "Завершить",
    reject: "Отклонить",
    escalate: "Эскалировать",
    cancel: "Отменить",
  };

  return (
    <section className="stack">
      <Panel title="Фильтры задач">
        <div className="filter-grid">
          <label>
            Статус
            <select
              aria-label="Фильтр задач по статусу"
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value)}
            >
              <option value="">Все статусы</option>
              {statusOptions.map((option) => (
                <option key={option} value={option}>{statusText[option] ?? option}</option>
              ))}
            </select>
          </label>
          <label>
            Тип
            <select
              aria-label="Фильтр задач по типу"
              value={typeFilter}
              onChange={(event) => setTypeFilter(event.target.value)}
            >
              <option value="">Все типы</option>
              {typeOptions.map((option) => (
                <option key={option} value={option}>{manualTaskTypeText[option] ?? option}</option>
              ))}
            </select>
          </label>
          <label>
            Приоритет
            <select
              aria-label="Фильтр задач по приоритету"
              value={priorityFilter}
              onChange={(event) => setPriorityFilter(event.target.value)}
            >
              <option value="">Все приоритеты</option>
              {priorityOptions.map((option) => (
                <option key={option} value={option}>{statusText[option] ?? option}</option>
              ))}
            </select>
          </label>
          <label className="checkbox-line task-filter-check">
            <input
              checked={mineOnly}
              onChange={(event) => setMineOnly(event.target.checked)}
              type="checkbox"
            />
            Только мои
          </label>
          <label className="checkbox-line task-filter-check">
            <input
              checked={overdueOnly}
              onChange={(event) => setOverdueOnly(event.target.checked)}
              type="checkbox"
            />
            Просроченные
          </label>
        </div>
      </Panel>

      <Panel title="Manual tasks">
        <div className="table-wrap">
          <table className="manual-tasks-table">
            <thead>
              <tr>
                <th>Задача</th>
                <th>Статус</th>
                <th>Приоритет</th>
                <th>Назначена</th>
                <th>Связь</th>
                <th>Срок</th>
                <th>Evidence</th>
                <th aria-label="Действия"></th>
              </tr>
            </thead>
            <tbody>
              {filteredTasks.map((task) => {
                const actionable = ["open", "in_progress", "escalated"].includes(task.status);
                const canAct = canMutateTask(me, task, data) && actionable;
                const linkedRevocationTask =
                  task.task_type === "revoke_access" && task.access_revocation_request_id !== null;
                const isOverdue =
                  task.due_at &&
                  actionable &&
                  new Date(task.due_at).getTime() < Date.now();
                return (
                  <tr key={task.id}>
                    <td>
                      <strong>{task.title}</strong>
                      <span>{manualTaskTypeText[task.task_type] ?? task.task_type}</span>
                      {task.description && <span>{task.description}</span>}
                    </td>
                    <td><Badge value={task.status} /></td>
                    <td><Badge value={task.priority} /></td>
                    <td>
                      <strong>{task.assignee?.full_name ?? "—"}</strong>
                      <span>{task.assignee?.email ?? "Не назначена"}</span>
                    </td>
                    <td>{linkedTaskLabel(task)}</td>
                    <td>
                      {formatDate(task.due_at)}
                      {isOverdue && <span className="warning-text">Просрочена</span>}
                    </td>
                    <td>
                      {task.evidence_note || task.escalation_reason || "—"}
                      {task.external_reference && <span>{task.external_reference}</span>}
                    </td>
                    <td className="row-actions">
                      <IconButton
                        label="Завершить"
                        icon={<CheckCircle2 size={16} />}
                        disabled={!canAct || actionPending}
                        onClick={() => openTaskAction(task, "complete")}
                        variant="primary"
                      />
                      <IconButton
                        label="Отклонить"
                        icon={<XCircle size={16} />}
                        disabled={!canAct || linkedRevocationTask || actionPending}
                        onClick={() => openTaskAction(task, "reject")}
                        variant="danger"
                      />
                      <IconButton
                        label="Эскалировать"
                        icon={<ShieldCheck size={16} />}
                        disabled={!canAct || actionPending}
                        onClick={() => openTaskAction(task, "escalate")}
                      />
                      <IconButton
                        label="Отменить"
                        icon={<XCircle size={16} />}
                        disabled={!canAct || linkedRevocationTask || actionPending}
                        onClick={() => openTaskAction(task, "cancel")}
                        variant="danger"
                      />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {filteredTasks.length === 0 && <div className="empty-state">Задачи не найдены.</div>}
        </div>
      </Panel>

      {taskIntent && (
        <Modal title={`${actionLabel[taskIntent.action]} задачу`} onClose={() => setTaskIntent(null)}>
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Задача</dt><dd>{taskIntent.task.title}</dd></div>
              <div><dt>Тип</dt><dd>{manualTaskTypeText[taskIntent.task.task_type] ?? taskIntent.task.task_type}</dd></div>
              <div><dt>Статус</dt><dd><Badge value={taskIntent.task.status} /></dd></div>
              <div><dt>Связь</dt><dd>{linkedTaskLabel(taskIntent.task)}</dd></div>
              <div><dt>Срок</dt><dd>{formatDate(taskIntent.task.due_at)}</dd></div>
              <div><dt>Назначена</dt><dd>{taskIntent.task.assignee?.full_name ?? "—"}</dd></div>
            </dl>
            <label>
              {taskIntent.action === "escalate" ? "Причина эскалации" : "Evidence note"}
              <textarea
                aria-label={taskIntent.action === "escalate" ? "Причина эскалации" : "Evidence note"}
                minLength={3}
                required
                value={evidenceNote}
                onChange={(event) => setEvidenceNote(event.target.value)}
              />
            </label>
            <label>
              External reference
              <input
                aria-label="External reference"
                value={externalReference}
                onChange={(event) => setExternalReference(event.target.value)}
              />
            </label>
            <div className="modal-actions">
              <button className="text-button" onClick={() => setTaskIntent(null)} type="button">
                Отмена
              </button>
              <button
                className={taskIntent.action === "reject" || taskIntent.action === "cancel" ? "danger-button" : "primary"}
                disabled={pendingTaskAction || evidenceNote.trim().length < 3}
                onClick={confirmTaskAction}
                type="button"
              >
                {actionLabel[taskIntent.action]}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

function ProvisioningView({
  jobs,
  tasks,
  me,
  actionPending,
  onRun,
  onComplete,
}: {
  jobs: ProvisioningJob[];
  tasks: ManualTask[];
  me: Employee;
  actionPending: boolean;
  onRun: (jobId: string) => Promise<unknown>;
  onComplete: (jobId: string) => Promise<unknown>;
}) {
  const waitingStatuses = new Set(["waiting_manual", "waiting_invite"]);
  const taskByJob = useMemo(() => {
    const map = new Map<string, ManualTask>();
    tasks.forEach((task) => {
      if (task.provisioning_job_id) map.set(task.provisioning_job_id, task);
    });
    return map;
  }, [tasks]);

  return (
    <Panel title="Provisioning jobs">
      <div className="table-wrap">
        <table className="jobs-table">
          <thead>
            <tr>
              <th>Получатель</th>
              <th>Сервис</th>
              <th>Тип</th>
              <th>Статус</th>
              <th>Создан</th>
              <th>Последний шаг</th>
              <th>Manual task</th>
              <th aria-label="Действия"></th>
            </tr>
          </thead>
          <tbody>
            {jobs.map((job) => {
              const request = job.access_request;
              const lastStep = job.run_log[job.run_log.length - 1];
              const task = taskByJob.get(job.id);
              const allowed = canProvision(me, job);
              const canRun = allowed && job.status === "pending";
              const canComplete = allowed && waitingStatuses.has(job.status);
              return (
                <tr key={job.id}>
                  <td>
                    <strong>{request.employee.full_name}</strong>
                    <span>{request.employee.email}</span>
                  </td>
                  <td>
                    <strong>{request.service.name}</strong>
                    <span>{request.access_level.name} · {request.service.owner.full_name}</span>
                    <span>
                      {request.policy_name ?? "No policy"} ·{" "}
                      {policyEffectText[request.policy_effect ?? ""] ?? request.policy_effect ?? "—"}
                    </span>
                    <span>Истекает: {request.expires_at ? formatDate(request.expires_at) : "Постоянный"}</span>
                  </td>
                  <td>{provisioningTypeText[job.provisioning_type] ?? job.provisioning_type}</td>
                  <td>
                    <Badge value={job.status} />
                    {job.failure_reason && <span className="warning-text">{job.failure_reason}</span>}
                  </td>
                  <td>{formatDate(job.created_at)}</td>
                  <td>{String(lastStep?.step ?? "—")}</td>
                  <td>
                    {task ? (
                      <>
                        <Badge value={task.status} />
                        <span>{task.title}</span>
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="row-actions">
                    <IconButton
                      label="Запустить"
                      icon={<Play size={16} />}
                      disabled={!canRun || actionPending}
                      onClick={() => onRun(job.id)}
                      variant="primary"
                    />
                    <IconButton
                      label="Завершить"
                      icon={<CheckCircle2 size={16} />}
                      disabled={!canComplete || actionPending}
                      onClick={() => onComplete(job.id)}
                    />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {jobs.length === 0 && <div className="empty-state">Provisioning jobs не найдены.</div>}
      </div>
    </Panel>
  );
}

function LifecycleView({
  plans,
  canManageLifecycle,
  actionPending,
  onComplete,
}: {
  plans: LifecyclePlan[];
  canManageLifecycle: boolean;
  actionPending: boolean;
  onComplete: (planId: string) => Promise<unknown>;
}) {
  const [completeIntent, setCompleteIntent] = useState<LifecyclePlan | null>(null);
  const [pendingComplete, setPendingComplete] = useState(false);

  async function confirmComplete() {
    if (!completeIntent) return;
    setPendingComplete(true);
    try {
      const completed = await onComplete(completeIntent.id);
      if (completed !== undefined) {
        setCompleteIntent(null);
      }
    } finally {
      setPendingComplete(false);
    }
  }

  const completedChecklistItems =
    completeIntent?.checklist.filter((item) => String(item.status ?? "open") === "completed").length ?? 0;

  return (
    <>
      <Panel title="Планы адаптации и вывода из штата">
        <div className="plan-list">
          {plans.map((plan) => (
            <article className="plan-row" key={plan.id}>
              <div>
                <strong>{plan.plan_type === "onboarding" ? "Адаптация" : "Вывод из штата"} · {plan.employee.full_name}</strong>
                <span>{formatDate(plan.created_at)} · {plan.created_by.full_name}</span>
              </div>
              <div className="plan-actions">
                <Badge value={plan.status} />
                {canManageLifecycle && plan.status === "open" && (
                  <button
                    className="text-button"
                    disabled={actionPending || pendingComplete}
                    onClick={() => setCompleteIntent(plan)}
                    type="button"
                  >
                    <CheckCircle2 size={16} /> Завершить план
                  </button>
                )}
              </div>
              <ul>
                {plan.checklist.map((item, index) => (
                  <li key={`${plan.id}-${index}`}>
                    {String(item.label ?? "Пункт плана")} <Badge value={String(item.status ?? "open")} />
                  </li>
                ))}
              </ul>
            </article>
          ))}
        </div>
      </Panel>

      {completeIntent && (
        <Modal title="Завершить lifecycle-план" onClose={() => setCompleteIntent(null)}>
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Тип плана</dt><dd>{completeIntent.plan_type === "onboarding" ? "Адаптация" : "Вывод из штата"}</dd></div>
              <div><dt>Сотрудник</dt><dd>{completeIntent.employee.full_name}</dd></div>
              <div><dt>Email</dt><dd>{completeIntent.employee.email}</dd></div>
              <div><dt>Текущий статус</dt><dd>{statusText[completeIntent.employee.status] ?? completeIntent.employee.status}</dd></div>
              <div><dt>Создан</dt><dd>{formatDate(completeIntent.created_at)}</dd></div>
              <div><dt>Автор</dt><dd>{completeIntent.created_by.full_name}</dd></div>
              <div>
                <dt>Чеклист</dt>
                <dd>{completedChecklistItems} из {completeIntent.checklist.length} выполнено</dd>
              </div>
            </dl>
            <div className="warning-note" role="alert">
              {completeIntent.plan_type === "offboarding"
                ? "После завершения сотрудник будет переведен в статус «Уволен», а план будет закрыт."
                : "После завершения план будет закрыт; заявки и доступы не изменяются автоматически."}
            </div>
            <div>
              <h3>Пункты плана</h3>
              <ul>
                {completeIntent.checklist.map((item, index) => (
                  <li key={`${completeIntent.id}-confirm-${index}`}>
                    {String(item.label ?? "Пункт плана")} <Badge value={String(item.status ?? "open")} />
                  </li>
                ))}
              </ul>
            </div>
            <div className="modal-actions">
              <button className="text-button" onClick={() => setCompleteIntent(null)} type="button">
                Отмена
              </button>
              <button
                className={completeIntent.plan_type === "offboarding" ? "danger-button" : "primary"}
                disabled={actionPending || pendingComplete}
                onClick={confirmComplete}
                type="button"
              >
                Завершить план
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}

function VaultView({
  me,
  secrets,
  token,
  onError,
  onRotate,
}: {
  me: Employee;
  secrets: SecretRecord[];
  token: string;
  onError: (message: string) => void;
  onRotate: (
    secret: SecretRecord,
    value: string,
    rotationDueAt: string | null,
    reason: string,
  ) => Promise<unknown>;
}) {
  const [revealed, setRevealed] = useState<Record<string, SecretReveal>>({});
  const [revealIntent, setRevealIntent] = useState<SecretRecord | null>(null);
  const [revealReason, setRevealReason] = useState("");
  const [revealAcknowledged, setRevealAcknowledged] = useState(false);
  const [rotateIntent, setRotateIntent] = useState<SecretRecord | null>(null);
  const [rotateValue, setRotateValue] = useState("");
  const [rotateDueAt, setRotateDueAt] = useState("");
  const [rotateReason, setRotateReason] = useState("");
  const [versionsIntent, setVersionsIntent] = useState<SecretRecord | null>(null);
  const [versionsBySecret, setVersionsBySecret] = useState<Record<string, SecretVersion[]>>({});
  const [pendingSecret, setPendingSecret] = useState<string | null>(null);
  const [pendingVersions, setPendingVersions] = useState<string | null>(null);
  const [copiedSecret, setCopiedSecret] = useState<string | null>(null);

  useEffect(() => {
    setRevealed({});
  }, [secrets]);

  useEffect(() => () => setRevealed({}), []);

  useEffect(() => {
    const timers = Object.entries(revealed).map(([secretId, item]) =>
      window.setTimeout(() => {
        setRevealed((current) => {
          const next = { ...current };
          delete next[secretId];
          return next;
        });
      }, Math.max(0, item.expiresAt - Date.now())),
    );
    return () => timers.forEach(window.clearTimeout);
  }, [revealed]);

  function closeRevealModal() {
    setRevealIntent(null);
    setRevealReason("");
    setRevealAcknowledged(false);
  }

  function closeRotateModal() {
    setRotateIntent(null);
    setRotateValue("");
    setRotateDueAt("");
    setRotateReason("");
  }

  async function confirmReveal() {
    if (!revealIntent || !revealReason.trim() || !revealAcknowledged) return;
    setPendingSecret(revealIntent.id);
    try {
      const response = await api<SecretRevealResponse>(`/vault/secrets/${revealIntent.id}/reveal`, token, {
        method: "POST",
        body: JSON.stringify({
          reason: revealReason.trim(),
          acknowledged_sensitive_access: true,
        }),
      });
      const leaseTime = response.lease_expires_at ? new Date(response.lease_expires_at).getTime() : null;
      const expiresAt = leaseTime ? Math.min(Date.now() + secretTtlMs, leaseTime) : Date.now() + secretTtlMs;
      setRevealed((current) => ({
        ...current,
        [revealIntent.id]: {
          value: response.value,
          revealedAt: response.revealed_at,
          expiresAt,
          currentVersion: response.current_version,
          leaseExpiresAt: response.lease_expires_at,
          readOnceConsumed: response.read_once_consumed,
          rotationRequired: response.rotation_required,
        },
      }));
      closeRevealModal();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Не удалось раскрыть секрет");
    } finally {
      setPendingSecret(null);
    }
  }

  async function confirmRotate() {
    if (!rotateIntent || rotateValue.length < 4 || rotateReason.trim().length < 8) return;
    setPendingSecret(rotateIntent.id);
    try {
      const dueAt = rotateDueAt ? new Date(`${rotateDueAt}T00:00:00`).toISOString() : null;
      await onRotate(rotateIntent, rotateValue, dueAt, rotateReason.trim());
      closeRotateModal();
    } finally {
      setPendingSecret(null);
    }
  }

  async function openVersions(secret: SecretRecord) {
    setVersionsIntent(secret);
    if (versionsBySecret[secret.id]) return;
    setPendingVersions(secret.id);
    try {
      const versions = await api<SecretVersion[]>(`/vault/secrets/${secret.id}/versions`, token);
      setVersionsBySecret((current) => ({ ...current, [secret.id]: versions }));
    } catch (err) {
      onError(err instanceof Error ? err.message : "Не удалось загрузить версии секрета");
    } finally {
      setPendingVersions(null);
    }
  }

  async function copyReveal(secretId: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedSecret(secretId);
      window.setTimeout(() => setCopiedSecret((current) => (current === secretId ? null : current)), 1400);
    } catch {
      onError("Не удалось скопировать значение");
    }
  }

  return (
    <Panel title="Хранилище секретов">
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Секрет</th>
              <th>Сервис</th>
              <th>Версия</th>
              <th>Владелец</th>
              <th>Ротация</th>
              <th>Последнее раскрытие</th>
              <th>Подсказка</th>
              <th aria-label="Действия"></th>
            </tr>
          </thead>
          <tbody>
            {secrets.map((secret) => {
              const reveal = revealed[secret.id];
              const rotationDate = secret.rotation_required_at ?? secret.rotation_due_at;
              return (
                <tr key={secret.id}>
                  <td className="vault-secret-cell">
                    <strong>{secret.name}</strong>
                    <span>{secret.kind} · key {secret.key_version}</span>
                  </td>
                  <td>{secret.service.name}</td>
                  <td>v{secret.current_version}</td>
                  <td>{secret.owner.full_name}</td>
                  <td>
                    <div className="vault-status-cell">
                      <Badge value={secret.rotation_status} />
                      <span>{formatDate(rotationDate)}</span>
                    </div>
                  </td>
                  <td>{formatDate(reveal?.revealedAt ?? secret.last_revealed_at)}</td>
                  <td className="secret-value">
                    {reveal ? (
                      <div className="secret-reveal-box">
                        <span>{reveal.value}</span>
                        <small>
                          v{reveal.currentVersion}
                          {reveal.readOnceConsumed ? " · read-once used" : ""}
                          {reveal.rotationRequired ? " · rotation required" : ""}
                        </small>
                      </div>
                    ) : (
                      secret.masked_hint
                    )}
                  </td>
                  <td className="row-actions">
                    {reveal ? (
                      <>
                        <IconButton
                          label={copiedSecret === secret.id ? "Скопировано" : "Скопировать"}
                          icon={<Copy size={16} />}
                          onClick={() => copyReveal(secret.id, reveal.value)}
                        />
                        <IconButton
                          label="Скрыть"
                          icon={<EyeOff size={16} />}
                          onClick={() =>
                            setRevealed((current) => {
                              const next = { ...current };
                              delete next[secret.id];
                              return next;
                            })
                          }
                        />
                      </>
                    ) : (
                      <IconButton
                        label="Раскрыть"
                        icon={<Eye size={16} />}
                        onClick={() => setRevealIntent(secret)}
                        disabled={!canReveal(me, secret) || pendingSecret === secret.id}
                      />
                    )}
                    <IconButton
                      label="Версии"
                      icon={<History size={16} />}
                      onClick={() => openVersions(secret)}
                      disabled={pendingVersions === secret.id}
                    />
                    <IconButton
                      label="Ротировать"
                      icon={<RotateCw size={16} />}
                      onClick={() => {
                        setRotateIntent(secret);
                        setRotateDueAt(toDateInputValue(secret.rotation_due_at));
                      }}
                      disabled={!canRotate(me, secret) || pendingSecret === secret.id}
                    />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {revealIntent && (
        <Modal title="Раскрыть секрет" onClose={closeRevealModal}>
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Секрет</dt><dd>{revealIntent.name}</dd></div>
              <div><dt>Сервис</dt><dd>{revealIntent.service.name}</dd></div>
              <div><dt>Текущая версия</dt><dd>v{revealIntent.current_version}</dd></div>
              <div><dt>Статус ротации</dt><dd>{statusText[revealIntent.rotation_status] ?? revealIntent.rotation_status}</dd></div>
            </dl>
            <label>
              Причина раскрытия
              <textarea
                aria-label="Причина раскрытия секрета"
                required
                value={revealReason}
                onChange={(event) => setRevealReason(event.target.value)}
              />
            </label>
            <label className="checkbox-line">
              <input
                checked={revealAcknowledged}
                onChange={(event) => setRevealAcknowledged(event.target.checked)}
                type="checkbox"
              />
              Подтверждаю доступ к чувствительному значению
            </label>
            <div className="modal-actions">
              <button className="text-button" onClick={closeRevealModal} type="button">
                Отмена
              </button>
              <button
                className="primary"
                disabled={
                  pendingSecret === revealIntent.id ||
                  revealReason.trim().length < 8 ||
                  !revealAcknowledged
                }
                onClick={confirmReveal}
                type="button"
              >
                Раскрыть
              </button>
            </div>
          </div>
        </Modal>
      )}

      {rotateIntent && (
        <Modal title="Ротация секрета" onClose={closeRotateModal}>
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Секрет</dt><dd>{rotateIntent.name}</dd></div>
              <div><dt>Сервис</dt><dd>{rotateIntent.service.name}</dd></div>
              <div><dt>Текущая версия</dt><dd>v{rotateIntent.current_version}</dd></div>
            </dl>
            <label>
              Новое значение
              <input
                aria-label="Новое значение секрета"
                minLength={4}
                required
                type="password"
                value={rotateValue}
                onChange={(event) => setRotateValue(event.target.value)}
              />
            </label>
            <label>
              Следующая ротация
              <input
                aria-label="Дата следующей ротации"
                type="date"
                value={rotateDueAt}
                onChange={(event) => setRotateDueAt(event.target.value)}
              />
            </label>
            <label>
              Причина ротации
              <textarea
                aria-label="Причина ротации секрета"
                required
                value={rotateReason}
                onChange={(event) => setRotateReason(event.target.value)}
              />
            </label>
            <div className="modal-actions">
              <button className="text-button" onClick={closeRotateModal} type="button">
                Отмена
              </button>
              <button
                className="primary"
                disabled={
                  pendingSecret === rotateIntent.id ||
                  rotateValue.length < 4 ||
                  rotateReason.trim().length < 8
                }
                onClick={confirmRotate}
                type="button"
              >
                Ротировать
              </button>
            </div>
          </div>
        </Modal>
      )}

      {versionsIntent && (
        <Modal title="Версии секрета" onClose={() => setVersionsIntent(null)}>
          <div className="modal-stack">
            <dl className="detail-grid">
              <div><dt>Секрет</dt><dd>{versionsIntent.name}</dd></div>
              <div><dt>Сервис</dt><dd>{versionsIntent.service.name}</dd></div>
            </dl>
            <div className="table-wrap compact-table">
              <table>
                <thead>
                  <tr>
                    <th>Версия</th>
                    <th>Key</th>
                    <th>Подсказка</th>
                    <th>Создана</th>
                    <th>Автор</th>
                    <th>Ротация до</th>
                    <th>Причина</th>
                  </tr>
                </thead>
                <tbody>
                  {(versionsBySecret[versionsIntent.id] ?? []).map((version) => (
                    <tr key={version.id}>
                      <td>
                        v{version.version_number}
                        {version.is_current ? " · current" : ""}
                      </td>
                      <td>{version.key_version}</td>
                      <td className="secret-value">{version.masked_hint}</td>
                      <td>{formatDate(version.created_at)}</td>
                      <td>{version.created_by?.full_name ?? "—"}</td>
                      <td>{formatDate(version.rotation_due_at)}</td>
                      <td>{version.rotation_reason || "—"}</td>
                    </tr>
                  ))}
                  {pendingVersions === versionsIntent.id && (
                    <tr><td colSpan={7}>Загрузка...</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </Modal>
      )}
    </Panel>
  );
}

type AuditFilters = {
  actor_id: string;
  action: string;
  action_prefix: string;
  category: string;
  entity_type: string;
  entity_id: string;
  correlation_id: string;
  created_from: string;
  created_to: string;
};

const emptyAuditFilters: AuditFilters = {
  actor_id: "",
  action: "",
  action_prefix: "",
  category: "",
  entity_type: "",
  entity_id: "",
  correlation_id: "",
  created_from: "",
  created_to: "",
};

function auditQuery(filters: AuditFilters, limit: string, offset: string, maxLimit: number): string {
  const params = new URLSearchParams();
  (Object.keys(filters) as Array<keyof AuditFilters>).forEach((key) => {
    const value = filters[key].trim();
    if (!value) return;
    if (key === "created_from") {
      params.set(key, `${value}T00:00:00.000Z`);
    } else if (key === "created_to") {
      const end = endOfUtcDay(value);
      if (end) params.set(key, end);
    } else {
      params.set(key, value);
    }
  });
  const parsedLimit = Number.parseInt(limit, 10);
  const parsedOffset = Number.parseInt(offset, 10);
  params.set("limit", String(Math.min(Math.max(Number.isFinite(parsedLimit) ? parsedLimit : 200, 1), maxLimit)));
  params.set("offset", String(Math.max(Number.isFinite(parsedOffset) ? parsedOffset : 0, 0)));
  return params.toString();
}

function AuditView({
  events,
  canAudit,
  token,
}: {
  events: AuditEvent[];
  canAudit: boolean;
  token: string | null;
}) {
  const [visibleEvents, setVisibleEvents] = useState(events);
  const [filters, setFilters] = useState<AuditFilters>(emptyAuditFilters);
  const [limit, setLimit] = useState("200");
  const [offset, setOffset] = useState("0");
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);
  const [integrity, setIntegrity] = useState<AuditIntegrity | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditPending, setAuditPending] = useState<"list" | "integrity" | "csv" | "json" | null>(null);

  useEffect(() => {
    setVisibleEvents(events);
  }, [events]);

  function setFilter(key: keyof AuditFilters, value: string) {
    setFilters((current) => ({ ...current, [key]: value }));
  }

  async function fetchAudit(event?: FormEvent) {
    event?.preventDefault();
    if (!token) return;
    setAuditPending("list");
    setAuditError(null);
    try {
      const query = auditQuery(filters, limit, offset, 500);
      setVisibleEvents(await api<AuditEvent[]>(`/audit-events?${query}`, token));
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : "Не удалось загрузить аудит");
    } finally {
      setAuditPending(null);
    }
  }

  async function checkIntegrity() {
    if (!token) return;
    setAuditPending("integrity");
    setAuditError(null);
    try {
      setIntegrity(await api<AuditIntegrity>("/audit-events/integrity", token));
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : "Не удалось проверить целостность");
    } finally {
      setAuditPending(null);
    }
  }

  async function exportAudit(format: "csv" | "json") {
    if (!token) return;
    setAuditPending(format);
    setAuditError(null);
    try {
      const query = auditQuery(filters, "5000", offset, 5000);
      const blob = await apiBlob(`/audit-events/export?${query}&format=${format}`, token);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `audit-events.${format}`;
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : "Не удалось экспортировать аудит");
    } finally {
      setAuditPending(null);
    }
  }

  if (!canAudit) {
    return <Panel title="Аудит"><div className="empty-state">Недостаточно прав для просмотра журнала аудита.</div></Panel>;
  }
  return (
    <Panel title="Журнал аудита">
      {auditError && <div className="alert audit-alert" role="alert">{auditError}</div>}
      <form className="filter-grid audit-filter-grid" onSubmit={fetchAudit}>
        <label>
          Actor ID
          <input value={filters.actor_id} onChange={(event) => setFilter("actor_id", event.target.value)} />
        </label>
        <label>
          Action
          <input value={filters.action} onChange={(event) => setFilter("action", event.target.value)} />
        </label>
        <label>
          Action prefix
          <input value={filters.action_prefix} onChange={(event) => setFilter("action_prefix", event.target.value)} />
        </label>
        <label>
          Category
          <select value={filters.category} onChange={(event) => setFilter("category", event.target.value)}>
            <option value="">Все</option>
            {auditCategoryOptions.map((category) => (
              <option key={category} value={category}>{auditCategoryText[category] ?? category}</option>
            ))}
          </select>
        </label>
        <label>
          Entity type
          <input value={filters.entity_type} onChange={(event) => setFilter("entity_type", event.target.value)} />
        </label>
        <label>
          Entity ID
          <input value={filters.entity_id} onChange={(event) => setFilter("entity_id", event.target.value)} />
        </label>
        <label>
          Correlation ID
          <input value={filters.correlation_id} onChange={(event) => setFilter("correlation_id", event.target.value)} />
        </label>
        <label>
          From
          <input type="date" value={filters.created_from} onChange={(event) => setFilter("created_from", event.target.value)} />
        </label>
        <label>
          To
          <input type="date" value={filters.created_to} onChange={(event) => setFilter("created_to", event.target.value)} />
        </label>
        <label>
          Limit
          <input min="1" max="500" type="number" value={limit} onChange={(event) => setLimit(event.target.value)} />
        </label>
        <label>
          Offset
          <input min="0" type="number" value={offset} onChange={(event) => setOffset(event.target.value)} />
        </label>
        <div className="audit-filter-actions">
          <button className="primary" disabled={auditPending === "list"} type="submit">
            <Search size={16} /> Фильтровать
          </button>
          <button className="text-button" onClick={() => setFilters(emptyAuditFilters)} type="button">
            <ListFilter size={16} /> Сброс
          </button>
        </div>
      </form>

      <div className="audit-toolbar">
        <div className={integrity?.valid === false ? "audit-integrity invalid" : "audit-integrity"}>
          <strong>{integrity ? (integrity.valid ? "Цепочка валидна" : "Цепочка нарушена") : "Целостность не проверена"}</strong>
          {integrity && (
            <span>
              {integrity.checked_events} events · index {integrity.last_chain_index ?? "—"} · {formatDate(integrity.verified_at)}
            </span>
          )}
          {integrity?.broken_event_id && (
            <span>{integrity.broken_reason} · {integrity.broken_event_id}</span>
          )}
        </div>
        <div className="audit-toolbar-actions">
          <button className="text-button" disabled={auditPending === "integrity"} onClick={checkIntegrity} type="button">
            <ShieldCheck size={16} /> Проверить цепочку
          </button>
          <button className="text-button" disabled={auditPending === "csv"} onClick={() => exportAudit("csv")} type="button">
            <Download size={16} /> CSV
          </button>
          <button className="text-button" disabled={auditPending === "json"} onClick={() => exportAudit("json")} type="button">
            <Download size={16} /> JSON
          </button>
        </div>
      </div>

      <div className="audit-list">
        {visibleEvents.map((event) => (
          <button className="audit-event-row" key={event.id} onClick={() => setSelectedEvent(event)} type="button">
            <span>{formatDate(event.created_at)} · {event.actor?.email ?? "система"}</span>
            <div>
              <strong>{event.action}</strong>
              <span className="audit-category">{auditCategoryText[event.category] ?? event.category}</span>
            </div>
            <p>{event.summary}</p>
            <small>{event.entity_type}:{event.entity_id}</small>
          </button>
        ))}
        {visibleEvents.length === 0 && <div className="empty-state">События не найдены.</div>}
      </div>
      {selectedEvent && (
        <Modal title="Audit event" onClose={() => setSelectedEvent(null)}>
          <div className="modal-stack audit-detail">
            <dl className="detail-grid">
              <div><dt>Action</dt><dd>{selectedEvent.action}</dd></div>
              <div><dt>Category</dt><dd>{auditCategoryText[selectedEvent.category] ?? selectedEvent.category}</dd></div>
              <div><dt>Created</dt><dd>{formatDate(selectedEvent.created_at)}</dd></div>
              <div><dt>Actor</dt><dd>{selectedEvent.actor?.email ?? "система"}</dd></div>
              <div><dt>Entity</dt><dd>{selectedEvent.entity_type}:{selectedEvent.entity_id}</dd></div>
              <div><dt>Correlation</dt><dd>{selectedEvent.correlation_id ?? "—"}</dd></div>
              <div><dt>Idempotency</dt><dd>{selectedEvent.idempotency_key ?? "—"}</dd></div>
              <div><dt>Request</dt><dd>{selectedEvent.request_method ?? "—"} {selectedEvent.request_path ?? ""}</dd></div>
              <div><dt>Client IP</dt><dd>{selectedEvent.client_ip ?? "—"}</dd></div>
              <div><dt>Session</dt><dd>{selectedEvent.actor_session_id ?? "—"}</dd></div>
              <div><dt>Auth method</dt><dd>{selectedEvent.actor_auth_method ?? "—"}</dd></div>
              <div><dt>Provider</dt><dd>{selectedEvent.actor_provider_key ?? "—"}</dd></div>
              <div><dt>MFA</dt><dd>{selectedEvent.actor_mfa_status ?? "—"}</dd></div>
              <div><dt>Chain index</dt><dd>{selectedEvent.chain_index ?? "—"}</dd></div>
              <div><dt>Algorithm</dt><dd>{selectedEvent.hash_algorithm ?? "—"} v{selectedEvent.integrity_version ?? "—"}</dd></div>
            </dl>
            <div className="audit-hash-block">
              <span>Previous hash</span>
              <code>{selectedEvent.previous_hash ?? "—"}</code>
              <span>Event hash</span>
              <code>{selectedEvent.event_hash ?? "—"}</code>
            </div>
            <div>
              <h3>Summary</h3>
              <p>{selectedEvent.summary}</p>
            </div>
            <div>
              <h3>Metadata</h3>
              <pre className="json-block">{formatJson(selectedEvent.event_metadata)}</pre>
            </div>
          </div>
        </Modal>
      )}
    </Panel>
  );
}

function CompactRequests({ requests }: { requests: AccessRequest[] }) {
  return (
    <div className="compact-list">
      {requests.map((request) => (
        <div key={request.id}>
          <span>{request.service.name}</span>
          <strong>{request.employee.full_name}</strong>
          <Badge value={request.status} />
        </div>
      ))}
    </div>
  );
}

function ActiveGrantsList({ grants, expanded = false }: { grants: AccessGrant[]; expanded?: boolean }) {
  if (grants.length === 0) {
    return <span className="muted">Нет действующих доступов</span>;
  }
  const visibleGrants = expanded ? grants : grants.slice(0, 3);
  return (
    <div className={expanded ? "grant-list expanded" : "grant-list"}>
      {visibleGrants.map((grant) => (
        <span className="grant-chip" key={grant.id}>
          {grant.service.name} · {grant.access_level.name}
          {grant.status === "pending_revocation" ? " · к отзыву" : ""}
        </span>
      ))}
      {!expanded && grants.length > visibleGrants.length && (
        <span className="grant-chip muted">+{grants.length - visibleGrants.length}</span>
      )}
    </div>
  );
}

function Modal({
  title,
  children,
  onClose,
}: {
  title: string;
  children: React.ReactNode;
  onClose: () => void;
}) {
  return (
    <div className="modal-backdrop">
      <section className="modal" role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-header">
          <h2>{title}</h2>
          <IconButton label="Закрыть" icon={<XCircle size={16} />} onClick={onClose} />
        </div>
        {children}
      </section>
    </div>
  );
}

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="panel">
      <div className="panel-header">
        <h2>{title}</h2>
      </div>
      {children}
    </section>
  );
}

export default App;
