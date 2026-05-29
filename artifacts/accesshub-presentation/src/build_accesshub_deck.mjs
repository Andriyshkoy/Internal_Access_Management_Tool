const {
  Presentation,
  PresentationFile,
  drawSlideToCtx,
  column,
  row,
  grid,
  layers,
  panel,
  text,
  image,
  shape,
  rule,
  fill,
  hug,
  fixed,
  wrap,
  fr,
} = await import("@oai/artifact-tool");
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";

const require = createRequire(import.meta.url);
const { createCanvas } = require("C:/Users/andri/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/@napi-rs/canvas");

const W = 1920;
const H = 1080;

const c = {
  ink: "#10242A",
  slate: "#31515A",
  muted: "#6D8288",
  soft: "#E9F0F2",
  paper: "#F7FAFA",
  white: "#FFFFFF",
  teal: "#0F766E",
  tealDark: "#134E4A",
  mint: "#CFF7E7",
  amber: "#D97706",
  rose: "#B42318",
  blue: "#2563EB",
  line: "#D7E2E5",
  dark: "#12242C",
};

const font = "Segoe UI";

function t(value, opts = {}) {
  return text(value, {
    width: opts.width ?? fill,
    height: opts.height ?? hug,
    columnSpan: opts.columnSpan,
    rowSpan: opts.rowSpan,
    style: {
      fontFamily: font,
      color: opts.color ?? c.ink,
      fontSize: opts.size ?? 28,
      bold: opts.bold ?? false,
      lineHeight: opts.lineHeight ?? 1.12,
      ...(opts.style ?? {}),
    },
  });
}

function kicker(value, color = c.teal) {
  return t(value.toUpperCase(), {
    width: fill,
    size: 20,
    bold: true,
    color,
    style: { letterSpacing: 0.8 },
  });
}

function title(value, sub) {
  const children = [
    kicker("AccessHub"),
    t(value, { size: 56, bold: true, width: wrap(1380), lineHeight: 1.02 }),
  ];
  if (sub) children.push(t(sub, { size: 24, color: c.slate, width: wrap(1280), lineHeight: 1.22 }));
  return column({ width: fill, height: hug, gap: 12 }, children);
}

function pill(value, color = c.tealDark, fillColor = "#E4F7F1") {
  return panel(
    {
      width: hug,
      height: fixed(44),
      padding: { x: 18, y: 8 },
      fill: fillColor,
      line: { fill: "transparent", width: 0 },
      borderRadius: "rounded-full",
    },
    t(value, { width: hug, size: 18, bold: true, color }),
  );
}

function card(heading, body, accent = c.teal) {
  return panel(
    {
      width: fill,
      height: fill,
      padding: { x: 28, y: 24 },
      fill: c.white,
      line: { fill: c.line, width: 1 },
      borderRadius: "rounded-lg",
    },
    column({ width: fill, height: fill, gap: 12 }, [
      rule({ width: fixed(92), stroke: accent, weight: 5 }),
      t(heading, { size: 28, bold: true, lineHeight: 1.08 }),
      t(body, { size: 22, color: c.slate, lineHeight: 1.2 }),
    ]),
  );
}

function screen(source, alt) {
  return panel(
    {
      width: fill,
      height: fill,
      padding: 10,
      fill: c.white,
      line: { fill: "#C9D7DC", width: 1 },
      borderRadius: "rounded-lg",
    },
    image({ ...source, width: fill, height: fill, fit: "contain", alt }),
  );
}

function bullets(items, size = 25) {
  return column(
    { width: fill, height: hug, gap: 14 },
    items.map((item) =>
      row({ width: fill, height: hug, gap: 14, align: "start" }, [
        shape({ width: fixed(10), height: fixed(10), fill: c.teal, line: { fill: c.teal, width: 0 }, borderRadius: "rounded-full" }),
        t(item, { size, color: c.slate, width: fill, lineHeight: 1.18 }),
      ]),
    ),
  );
}

function flowStep(num, heading, body, accent = c.teal) {
  return panel(
    {
      width: fill,
      height: fill,
      padding: { x: 24, y: 22 },
      fill: c.white,
      line: { fill: c.line, width: 1 },
      borderRadius: "rounded-lg",
    },
    column({ width: fill, height: fill, gap: 12 }, [
      row({ width: fill, height: hug, gap: 12, align: "center" }, [
        panel(
          {
            width: fixed(42),
            height: fixed(42),
            padding: 0,
            fill: accent,
            line: { fill: accent, width: 0 },
            borderRadius: "rounded-full",
            align: "center",
            justify: "center",
          },
          t(String(num), { size: 20, bold: true, color: c.white, style: { align: "center" } }),
        ),
        t(heading, { size: 25, bold: true, width: fill }),
      ]),
      t(body, { size: 20, color: c.slate, lineHeight: 1.2 }),
    ]),
  );
}

function addSlide(presentation, root) {
  const slide = presentation.slides.add();
  slide.compose(root, { frame: { left: 0, top: 0, width: W, height: H }, baseUnit: 8 });
}

function base(children, bg = c.paper) {
  return layers({ width: fill, height: fill }, [
    shape({ width: fill, height: fill, fill: bg, line: { fill: bg, width: 0 } }),
    column({ width: fill, height: fill, padding: { x: 84, y: 62 }, gap: 34 }, children),
  ]);
}

const asset = (name) => ({
  dataUrl: `data:image/png;base64,${fs.readFileSync(path.resolve("scratch/assets", name)).toString("base64")}`,
  contentType: "image/png",
});
const presentation = Presentation.create({ slideSize: { width: W, height: H } });

addSlide(
  presentation,
  layers({ width: fill, height: fill }, [
    shape({ width: fill, height: fill, fill: c.dark, line: { fill: c.dark, width: 0 } }),
    grid(
      {
        width: fill,
        height: fill,
        columns: [fr(0.9), fr(1.1)],
        rows: [fr(1)],
        columnGap: 48,
        padding: { x: 86, y: 78 },
      },
      [
        column({ width: fill, height: fill, gap: 26, justify: "center" }, [
          pill("production-like MVP", c.mint, "rgba(207, 247, 231, 0.14)"),
          t("AccessHub", { size: 104, bold: true, color: c.white, lineHeight: 0.96 }),
          t("Внутренний AccessOps-центр для заявок, ревью, lifecycle, vault и аудита доступов", {
            size: 34,
            color: "#C8D8DC",
            width: wrap(780),
            lineHeight: 1.18,
          }),
          rule({ width: fixed(260), stroke: c.mint, weight: 6 }),
          t("Бизнесовая и техническая презентация проекта", { size: 24, color: "#9FB4BA" }),
        ]),
        screen(asset("01-dashboard.png"), "Dashboard AccessHub"),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("Какая бизнес-проблема закрывается", "Доступы перестают быть набором сообщений в чатах и превращаются в управляемый процесс с владельцами, статусами и проверяемой историей."),
    grid(
      { width: fill, height: fill, columns: [fr(1), fr(1), fr(1)], columnGap: 26 },
      [
        card("Разрозненные решения", "Заявки, выдача, отзыв и shared-секреты часто живут в разных местах: Slack, email, таблицы, личная память.", c.rose),
        card("Операционный риск", "При onboarding/offboarding сложно быстро доказать, что нужные доступы выданы, лишние отозваны, а исключения не потеряны.", c.amber),
        card("AccessHub как слой контроля", "Единый inventory сотрудников, сервисов, access grants, approvals, revocations, reviews, vault и audit trail.", c.teal),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("Операционный центр показывает, где нужно действие", "Dashboard сводит business-readable показатели: активные доступы, pending approvals, revocation backlog, review workload и секреты с overdue rotation."),
    grid(
      { width: fill, height: fill, columns: [fr(1.25), fr(0.75)], columnGap: 32 },
      [
        screen(asset("01-dashboard.png"), "Dashboard with counters and risks"),
        column({ width: fill, height: fill, gap: 18 }, [
          card("Для Security/IT", "Видно, где есть риск: pending approvals, critical services, expired access, pending revocation, overdue secret rotations.", c.teal),
          card("Для Leadership", "Появляются KPI: time-to-provision, ownership coverage, offboarding hygiene, доля изменений с audit trail.", c.blue),
          card("Для HR и владельцев", "Жизненный цикл сотрудника и очереди действий становятся прозрачными, а не зависят от ручной координации.", c.amber),
        ]),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("Ролевая модель не просто скрывает кнопки", "Frontend помогает пользователю, но чувствительные переходы состояния и scope проверяются backend-авторизацией."),
    grid(
      { width: fill, height: fill, columns: [fr(1), fr(1.1)], columnGap: 34 },
      [
        screen(asset("02-employees.png"), "Employee directory"),
        column({ width: fill, height: fill, gap: 16 }, [
          grid({ width: fill, height: hug, columns: [fr(1), fr(1)], columnGap: 16, rowGap: 16 }, [
            card("Security Admin", "Полная картина, approval/provisioning, vault, audit, lifecycle и override в сложных случаях.", c.teal),
            card("HR", "Создаёт сотрудников, запускает onboarding/offboarding, но не становится источником privilege escalation.", c.blue),
            card("Manager / Owner", "Manager действует по команде; Service Owner принимает решения только по своим сервисам.", c.amber),
            card("Auditor", "Read-only audit/dashboard контекст без участия в изменениях и без vault reveal.", c.rose),
          ]),
        ]),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("Заявка проходит policy route до provisioning", "Low-risk может auto-approve, high-risk требует owner/security, privileged route идёт в два шага. Активный grant появляется только после provisioning engine."),
    grid(
      { width: fill, height: fill, columns: [fr(1.08), fr(0.92)], rows: [fr(1)], columnGap: 30 },
      [
        screen(asset("04-requests.png"), "Access requests with policy route"),
        grid({ width: fill, height: fill, columns: [fr(1), fr(1)], rows: [fr(1), fr(1)], columnGap: 16, rowGap: 16 }, [
          flowStep(1, "Request", "Сотрудник, manager или HR создаёт заявку: сервис, уровень доступа, target employee, optional expires_at.", c.teal),
          flowStep(2, "Policy", "Backend сохраняет evaluated policy snapshot: effect, route, next step и decisions.", c.blue),
          flowStep(3, "Approval", "Approve/reject доступен только допустимому actor для текущего шага; self-decision protection блокирует конфликт.", c.amber),
          flowStep(4, "Provisioning", "Approved request создаёт job. Grant появляется только после run/complete, не после approval.", c.rose),
        ]),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("Provisioning и grant inventory разделяют решение и факт доступа", "Это важная доменная граница: согласование ещё не означает, что доступ уже выдан во внутренней модели AccessHub."),
    grid(
      { width: fill, height: fill, columns: [fr(1), fr(1)], columnGap: 30 },
      [
        screen(asset("05-provisioning.png"), "Provisioning jobs"),
        screen(asset("06-grants.png"), "Access grants inventory"),
      ],
    ),
    row({ width: fill, height: hug, gap: 14, align: "center" }, [
      pill("api_mock"),
      pill("manual", c.ink, "#EEF2FF"),
      pill("invite", c.ink, "#FFF7ED"),
      pill("hybrid", c.ink, "#F5F3FF"),
      pill("vault", c.ink, "#ECFDF5"),
      t("Поддерживаются разные типы выдачи: от mock API до ручного шага с evidence.", { size: 22, color: c.slate, width: fill }),
    ]),
  ]),
);

addSlide(
  presentation,
  base([
    title("Отзыв доступа — отдельный auditable workflow", "AccessRevocationRequest фиксирует intent, approval/action state, source, reason, evidence и путь до final internal revoke."),
    grid(
      { width: fill, height: fill, columns: [fr(1.05), fr(0.95)], columnGap: 30 },
      [
        screen(asset("07-revocations.png"), "Revocation requests"),
        column({ width: fill, height: fill, gap: 18 }, [
          flowStep(1, "pending_approval", "Обычный revoke request сначала требует решения. Security Admin emergency path может завершить сразу.", c.amber),
          flowStep(2, "pending_action", "Grant становится pending_revocation; manual/invite/hybrid создают ManualTask(revoke_access).", c.blue),
          flowStep(3, "completed", "Final internal revoke закрывается через execute, manual task, direct revoke или offboarding.", c.teal),
          t("Важно для презентации: MVP не делает реальный SCIM/OAuth revoke во внешнем SaaS. Он управляет внутренним процессом и evidence.", {
            size: 22,
            bold: true,
            color: c.rose,
            lineHeight: 1.18,
          }),
        ]),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("Access reviews и lifecycle закрывают регулярный контроль", "Security Admin запускает кампании ревью по active grants, а HR/Security закрывают joiner/mover/leaver сценарии через lifecycle-планы."),
    grid(
      { width: fill, height: fill, columns: [fr(1), fr(1)], columnGap: 30 },
      [
        screen(asset("08-reviews.png"), "Access review campaigns"),
        screen(asset("10-lifecycle.png"), "Lifecycle plans"),
      ],
    ),
    grid({ width: fill, height: hug, columns: [fr(1), fr(1), fr(1)], columnGap: 18 }, [
      card("Review decisions", "keep / revoke / needs_investigation; Security Admin может override unresolved items.", c.teal),
      card("Offboarding hygiene", "Отзывает active и pending-revocation grants, чистит vault grants, отменяет jobs и rejects open requests.", c.blue),
      card("Повторяемость", "Lifecycle checklist превращает ручной процесс в отслеживаемую операцию с audit context.", c.amber),
    ]),
  ]),
);

addSlide(
  presentation,
  base([
    title("Vault и audit делают чувствительные действия проверяемыми", "Секреты видны metadata-only, plaintext раскрывается только через reveal с reason и acknowledgement; audit получает sanitized metadata и hash-chain integrity."),
    grid(
      { width: fill, height: fill, columns: [fr(1), fr(1)], columnGap: 30 },
      [
        screen(asset("11-vault.png"), "Vault metadata"),
        screen(asset("12-audit.png"), "Audit log"),
      ],
    ),
    row({ width: fill, height: hug, gap: 16, align: "center" }, [
      pill("metadata-only vault"),
      pill("reason + acknowledgement", c.ink, "#FEF3C7"),
      pill("sanitizer"),
      pill("CSV/JSON export", c.ink, "#DBEAFE"),
      pill("SHA-256 chain", c.ink, "#EDE9FE"),
    ]),
  ]),
);

addSlide(
  presentation,
  base([
    title("Архитектура: backend владеет инвариантами", "React UI — операционная панель. FastAPI отвечает за авторизацию, state transitions, audit, notifications и доменную модель. PostgreSQL хранит все workflow-сущности."),
    grid(
      { width: fill, height: fill, columns: [fr(1), fr(1), fr(1)], columnGap: 24 },
      [
        panel({ width: fill, height: fill, padding: 30, fill: "#E8F7F4", line: { fill: "#B5E4DA", width: 1 }, borderRadius: "rounded-lg" },
          column({ width: fill, height: fill, gap: 18 }, [
            t("Frontend", { size: 36, bold: true, color: c.tealDark }),
            t("React + TypeScript + Vite", { size: 26, bold: true }),
            bullets(["Ролевая навигация и формы", "Dashboard и operational views", "Notification drawer", "Human-readable policy route"], 23),
          ])),
        panel({ width: fill, height: fill, padding: 30, fill: "#EEF2FF", line: { fill: "#C7D2FE", width: 1 }, borderRadius: "rounded-lg" },
          column({ width: fill, height: fill, gap: 18 }, [
            t("Backend", { size: 36, bold: true, color: "#3730A3" }),
            t("FastAPI + SQLAlchemy + Pydantic", { size: 26, bold: true }),
            bullets(["RBAC и scope checks", "Policy engine и approval decisions", "Provisioning/revocation engines", "Audit/notification producers"], 23),
          ])),
        panel({ width: fill, height: fill, padding: 30, fill: "#FFF7ED", line: { fill: "#FED7AA", width: 1 }, borderRadius: "rounded-lg" },
          column({ width: fill, height: fill, gap: 18 }, [
            t("Data layer", { size: 36, bold: true, color: "#9A3412" }),
            t("PostgreSQL + startup migrations", { size: 26, bold: true }),
            bullets(["Employees, services, grants", "AuthSession и provider readiness", "Vault versions и access grants", "Audit hash-chain fields"], 23),
          ])),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("Кодовые фичи, которые стоит подчеркнуть", "Проект демонстрирует не CRUD, а production-like доменную механику: invariants, idempotency, sanitizer, explicit execution и безопасные границы MVP."),
    grid(
      { width: fill, height: fill, columns: [fr(1), fr(1)], rows: [fr(1), fr(1), fr(1)], columnGap: 20, rowGap: 18 },
      [
        card("Session-aware JWT", "Token привязан к AuthSession через sid; logout revoke делает повторное использование токена недействительным.", c.teal),
        card("Backend-owned RBAC", "UI скрывает лишнее для удобства, но sensitive endpoints проверяют actor role, ownership и visibility scope.", c.blue),
        card("Policy snapshots", "AccessRequest хранит выбранную policy/effect/route/decisions, чтобы UI и аудит показывали стабильную историю.", c.amber),
        card("Explicit engines", "Approval создаёт job, но active grant создаёт только provisioning run/complete. Expiration тоже запускается явным endpoint.", c.rose),
        card("Vault maturity", "Secret list/version surfaces metadata-only; reveal требует grant, reason, acknowledgement и пишет sanitized audit.", c.teal),
        card("Audit hardening", "Metadata sanitizer, request/correlation context, CSV neutralization и application-level SHA-256 integrity chain.", c.blue),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("Инструментарий и delivery-пакет", "Приложение запускается как локальный production-like MVP и покрыто тестовым контуром backend plus frontend build/typecheck."),
    grid(
      { width: fill, height: fill, columns: [fr(1.05), fr(0.95)], columnGap: 30 },
      [
        column({ width: fill, height: fill, gap: 20 }, [
          card("Docker Compose", "PostgreSQL, FastAPI backend и Vite frontend поднимаются одной командой; demo data seed включён для review-сценариев.", c.teal),
          card("Startup migrations", "Helper создаёт/бэкфиллит auth, provisioning, revocation, review, notification, vault и audit-hardening schema.", c.blue),
          card("Quality commands", "Backend: pytest. Frontend: npm run typecheck, npm run build, npm run lint. OpenAPI доступен через FastAPI docs.", c.amber),
        ]),
        screen(asset("03-services.png"), "Service catalog"),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("MVP boundary и roadmap", "Сильная презентация должна честно отделять реализованную внутреннюю модель от production-интеграций, которые остаются следующим этапом."),
    grid(
      { width: fill, height: fill, columns: [fr(1), fr(1)], columnGap: 30 },
      [
        panel({ width: fill, height: fill, padding: 30, fill: c.white, line: { fill: c.line, width: 1 }, borderRadius: "rounded-lg" },
          column({ width: fill, height: fill, gap: 18 }, [
            t("Что уже есть", { size: 38, bold: true }),
            bullets([
              "Единый каталог сотрудников, сервисов, grants и заявок",
              "Policy-based approval + provisioning jobs",
              "Advanced revoke flow + access reviews + lifecycle",
              "Encrypted internal vault workflow",
              "Audit filters, export и integrity check",
            ], 25),
          ])),
        panel({ width: fill, height: fill, padding: 30, fill: "#FFF7ED", line: { fill: "#FED7AA", width: 1 }, borderRadius: "rounded-lg" },
          column({ width: fill, height: fill, gap: 18 }, [
            t("Следующий production-шаг", { size: 38, bold: true, color: "#9A3412" }),
            bullets([
              "SCIM/OAuth connectors для Google, Slack, GitHub",
              "Настоящий OIDC/MFA: JWKS, code exchange, refresh flow",
              "External vault/KMS/HSM и автоматическая ротация",
              "SIEM/WORM/retention для compliance evidence",
              "Real email/Slack delivery, retries и escalation rules",
            ], 25),
          ])),
      ],
    ),
  ]),
);

addSlide(
  presentation,
  base([
    title("Рекомендуемый demo flow на 7 минут", "Показать продукт лучше как цепочку операционных решений: от risk overview до audit evidence."),
    grid(
      { width: fill, height: fill, columns: [fr(1), fr(1)], rows: [fr(1), fr(1)], columnGap: 20, rowGap: 18 },
      [
        flowStep(1, "Обзор и роли", "Войти как admin, показать dashboard, session/provider/MFA chips, risk items и pending approvals.", c.teal),
        flowStep(2, "Заявка и policy", "Открыть заявки: policy name/effect, approval route, decisions, next step и auto-approve boundary.", c.blue),
        flowStep(3, "Provisioning и grants", "Запустить/завершить job, показать что active grant появляется только после engine action.", c.amber),
        flowStep(4, "Контроль и доказуемость", "Показать revocation, review, offboarding, vault reveal controls и audit integrity/export.", c.rose),
      ],
    ),
    t("Финальный акцент: AccessHub уже решает внутренний AccessOps-процесс, а roadmap подключает реальные внешние tenant-интеграции.", {
      size: 28,
      bold: true,
      color: c.tealDark,
      width: wrap(1500),
    }),
  ]),
);

const pptx = await PresentationFile.exportPptx(presentation);
await pptx.save("output/accesshub-product-tech-presentation.pptx");

fs.mkdirSync("scratch/previews", { recursive: true });
for (const [index, slide] of presentation.slides.items.entries()) {
  const canvas = createCanvas(W, H);
  const ctx = canvas.getContext("2d");
  try {
    await drawSlideToCtx(slide, presentation, ctx);
  } catch (error) {
    ctx.fillStyle = c.paper;
    ctx.fillRect(0, 0, W, H);
    ctx.fillStyle = c.ink;
    ctx.font = `600 34px ${font}`;
    ctx.fillText(`Preview render fallback: slide ${index + 1}`, 80, 120);
    ctx.font = `24px ${font}`;
    ctx.fillStyle = c.slate;
    ctx.fillText("PPTX package contains embedded screenshots; artifact canvas renderer could not decode data URLs here.", 80, 170);
  }
  fs.writeFileSync(
    `scratch/previews/slide-${String(index + 1).padStart(2, "0")}.png`,
    canvas.toBuffer("image/png"),
  );
}

console.log("Saved output/accesshub-product-tech-presentation.pptx");
console.log("Rendered scratch/previews/slide-01.png ... slide-14.png");
