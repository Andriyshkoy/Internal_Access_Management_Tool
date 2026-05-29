# AccessHub - презентация продукта и функциональности

## 1. Executive Summary

AccessHub - это внутренний AccessOps-центр для управления доступами сотрудников к корпоративным сервисам.

Продукт отвечает на четыре главных вопроса бизнеса:

1. У кого какие доступы есть прямо сейчас?
2. Кто отвечает за конкретный сервис и может согласовывать доступ?
3. Какие доступы нужно выдать, отозвать, проверить или закрыть после expiry?
4. Кто, когда, кому и почему выдал или раскрыл доступ?

AccessHub сделан как production-like MVP: это не статичный макет и не frontend-only прототип, а рабочая система с backend-авторизацией, базой данных, audit log, lifecycle-процессами, encrypted vault и Docker-запуском.

Основной фокус продукта - не просто хранить список сервисов, а дать компании операционный инструмент для ежедневной работы с доступами: onboarding, offboarding, approval queue, service ownership, секреты, история действий и контроль рисков.

### Быстрая навигация для презентации

- Бизнес-контекст: зачем продукт нужен, кому он полезен и какие KPI улучшает.
- Продуктовая модель: сотрудники, сервисы, владельцы, заявки, access grants и lifecycle.
- Ролевая модель: кто что видит и кто может принимать решения.
- Demo flow: 5-7 минутный сценарий с demo-аккаунтами.
- Архитектура и API: как реализованы backend, frontend, база, Docker и интеграционные точки.
- Ограничения MVP и roadmap: что работает сейчас, а что требует production-интеграций.

### Бизнесовый фокус перед архитектурой

| Блок | Смысл для бизнеса |
| --- | --- |
| Проблема | Доступы живут в чатах, spreadsheets и памяти владельцев сервисов; при onboarding/offboarding сложно быстро понять, что нужно выдать или отозвать. |
| Возможность продукта | AccessHub создает единый операционный слой: каталог сервисов, ownership, заявки, внутренние access grants, lifecycle-планы, audit log и vault-контроль shared-секретов. |
| Бизнес-эффект | Меньше ручных согласований, меньше забытых доступов, быстрее ответы на audit-вопросы, понятнее ответственность владельцев сервисов. |
| Метрика | Time-to-provision, процент сервисов с owner, доля access changes с audit trail, количество internal active grants после offboarding, pending temporary revocations, overdue secret rotations. |

### Терминология

В документе используются русские и английские термины, потому что домен AccessOps обычно смешивает оба языка. Правило: первый раз термин раскрывается по смыслу, дальше используется короткая форма.

| Термин | Значение |
| --- | --- |
| Access request / заявка на доступ | Запрос на выдачу доступа сотруднику к сервису на конкретном уровне. |
| Access grant / доступ | Внутренняя запись AccessHub о том, что сотрудник имеет, имел или потерял доступ к сервису. |
| Access revocation request / запрос на отзыв | Workflow-запись, которая фиксирует намерение отозвать доступ, approval/action статус, reason/source, evidence и путь до final internal revoke. |
| Provisioning / провижининг | В MVP - job-based workflow выдачи во внутренней модели AccessHub; реальные изменения во внешних системах требуют интеграций. |
| Provisioning job | Задача, созданная после approve. Только provisioning engine создает internal active grant. |
| Access Review Campaign / кампания ревью доступов | Периодическая проверка active grants: Security Admin запускает campaign, service owners/managers принимают решения по assigned items, Auditor смотрит read-only. |
| Approval policy / route | Backend-правило, которое выбирает auto-approve или маршрут согласования: owner/security или privileged two-step. |
| Notification / уведомление | In-app событие для конкретного пользователя с unread/read состоянием и ссылкой на связанный раздел. Email/Slack в MVP представлены только mock delivery rows. |
| Service Owner / владелец сервиса | Ответственный за конкретный сервис и решения по доступам к нему. |
| Lifecycle plan / lifecycle-план | План onboarding/offboarding с шагами, статусами и audit trail. |
| Vault / хранилище секретов | Internal encrypted storage для shared-секретов MVP с metadata-only inventory/versions, reveal reason, acknowledgement, rotation status и audit event. |
| Temporary access / временный доступ | Access request/grant с timezone-aware `expires_at`; обработка expiry запускается явным endpoint, не фоновым worker'ом. |
| Auth session / сессия | Запись `AuthSession`, к которой привязан JWT через `sid`; revoked/expired/sidless session tokens backend отклоняет. |
| Mock SSO | Demo/readiness OIDC flow без реального IdP, JWKS validation, code exchange или refresh token rotation. |
| Audit Hardening | Delivered audit layer: sanitized metadata, request/session context, filters, CSV/JSON export and application-level hash-chain integrity checks. |

## 2. Почему такой продукт нужен бизнесу

В компании с 100+ сотрудниками и десятками сервисов доступы быстро становятся неуправляемыми.

Типичные проблемы:

- HR создает сотрудника, но не знает полный список сервисов, которые ему нужны.
- Руководитель просит доступ в Slack или GitHub в личном сообщении.
- Владелец сервиса выдает права вручную и не фиксирует причину.
- При увольнении непонятно, какие доступы нужно отозвать.
- Shared-пароли, API-ключи и recovery codes могут жить отдельно от процессов безопасности.
- Руководители хотят управлять своими сервисами, но не должны выдавать все подряд.
- Бизнес не видит прозрачной истории: кто, кому, когда и зачем дал доступ.

Последствия:

- лишние и забытые доступы;
- риск доступа бывших сотрудников;
- нет владельцев у критичных сервисов;
- сложнее проходить внутренний аудит;
- больше ручной работы для HR, managers, service owners и security;
- больше зависимость от личных договоренностей и чатов.

AccessHub решает это через единый операционный слой над доступами.

## 3. Продуктовая концепция

AccessHub - это не замена Google Workspace, Slack, GitHub или 1Password. Это центральная система учета, контроля и workflow.

В первой версии продукт:

- хранит сотрудников, отделы и роли;
- хранит каталог сервисов и владельцев;
- показывает уровни доступа к сервисам;
- показывает текущие активные и отозванные доступы;
- управляет заявками на доступ;
- применяет seeded approval policies: low-risk auto-approve, high-risk owner/security approval, privileged two-step approval и default owner/security approval;
- поддерживает согласование и ProvisioningJob engine для `api_mock`, `manual`, `invite`, `hybrid` и `vault` типов;
- поддерживает temporary access через `expires_at`, expiration filters, manual processing endpoint и статус `pending_revocation`;
- поддерживает Advanced Revoke Flow: `AccessRevocationRequest` поверх final internal revoke, approve/reject/cancel/execute actions, manual/API handling, evidence и emergency path для Security Admin;
- поддерживает Access Review Campaigns по active grants: Security Admin создает/активирует/закрывает campaigns, service owners и managers решают assigned review items, Auditor смотрит read-only;
- фиксирует review decisions `keep`, `revoke`, `needs_investigation`, а unresolved items остаются с `null` decision;
- запускает onboarding и offboarding для internal access grants и lifecycle-планов;
- создает in-app notifications для access-request, approval, provisioning, expiration, revocation request, grant revocation, access-review, lifecycle и offboarding событий;
- хранит mock delivery log rows для `in_app`, `email_mock` и `slack_mock` без реальной отправки во внешние сети;
- ведет hardened audit log чувствительных действий с sanitized metadata, filters, export и integrity check;
- хранит секреты в internal encrypted vault с current version, metadata-only version history, rotation status и manual rotate endpoint;
- показывает risk dashboard;
- имитирует внешние интеграции через mock connectors.

Главная идея: компания может начать управлять реестром доступов, заявками и ответственностью уже до того, как будут подключены реальные SCIM/OAuth-интеграции.

Важная граница MVP: AccessHub в текущем виде не меняет фактические права в Google Workspace, Slack, GitHub, Figma или других внешних сервисах. Он управляет внутренней моделью доступов и provisioning jobs; `api_mock`/`hybrid` имитируют API-шаги, `manual`/`invite` требуют подтверждения, `vault` выдает внутренний доступ к настроенным secret records без раскрытия plaintext через provisioning. Temporary access processing, access-review revoke decisions, revocation requests и vault rotation остаются внутренними и явными: нет background worker'а, SCIM/OAuth revoke во внешнем SaaS, revoke rollback, mass revoke automation, автоматической внешней ротации credentials, renew или extend workflow. Review decision `revoke` создает/reuses pending-action revocation request и переводит grant в `pending_revocation`; финальный revoke остается отдельным execute/manual-task/direct-revoke/offboarding action. Реальные изменения во внешних tenant'ах, SCIM/OAuth flows, Slack/GitHub/Google provisioning, external vault/KMS/HSM и синхронизация с IdP относятся к roadmap.

## 4. Для кого сделан AccessHub

### ICP: компании, которым это особенно полезно

AccessHub особенно хорошо подходит для внутренних IT/Security-команд в компаниях, где уже есть 100+ сотрудников, несколько десятков SaaS/внутренних сервисов и заметный поток joiner/mover/leaver процессов.

Наиболее релевантные признаки:

- компания быстро нанимает и регулярно меняет команды;
- доступы выдаются через Slack, email, tickets или личные договоренности;
- сервисы имеют разных владельцев, но ownership не формализован;
- есть shared-секреты, recovery codes или API keys вне централизованного процесса;
- руководство хочет видеть операционные риски по доступам до формального compliance-аудита;
- Security/IT нужно доказуемо отвечать на вопросы "у кого есть доступ", "кто согласовал" и "что было отозвано".

### Buyer, sponsor и внутренние стейкхолдеры

Типичный экономический buyer - Head of IT, Head of Security, CTO/CISO или COO, если проблема доступов уже влияет на скорость операционных процессов. Внутренний sponsor часто находится в Security/IT, потому что именно эта команда отвечает за риски и auditability. HR становится сильным co-sponsor, когда onboarding/offboarding занимает много ручной координации.

Для leadership продукт полезен не как очередная техническая панель, а как управленческий контроль: видно, где нет владельцев, сколько доступов требует действий, как быстро закрывается offboarding и насколько изменения подтверждены audit trail.

### Выгоды по ролям

| Роль | Что получает |
| --- | --- |
| Security/IT | Единый inventory доступов, policy-based approvals, audit trail, контроль секретов и меньше ручного разбора "кто кому что выдал". |
| HR | Повторяемые onboarding/offboarding процессы, видимый статус lifecycle-планов и меньше ручной координации с сервисными владельцами. |
| Manager | Возможность запрашивать доступ для direct reports в разрешенном scope и видеть командные access items без обхода Security. |
| Service Owner | Очередь заявок по своим сервисам, понятная ответственность за решения и контроль сервисных секретов в рамках ownership. |
| Auditor | Read-only audit/dashboard-oriented обзор demo-данных, позволяющий проверить историю действий и полноту процесса без участия в изменениях. |
| Leadership | KPI по скорости выдачи, полноте ownership, offboarding hygiene, рискам секретов и готовности к внутреннему аудиту. |

### Security Admin

Security Admin отвечает за общую модель доступа.

Что он делает:

- видит всю картину по сотрудникам, сервисам, заявкам и секретам;
- может создавать пользователей с любыми ролями;
- может согласовывать заявки и запускать/завершать provisioning jobs;
- может видеть vault-записи и управлять секретами;
- видит audit log;
- может запускать и завершать lifecycle-планы;
- выступает как override-роль в сложных случаях.

### HR

HR отвечает за жизненный цикл сотрудника.

Что он делает:

- создает новых сотрудников;
- запускает onboarding;
- запускает offboarding;
- видит lifecycle-планы;
- может инициировать заявки на доступ;
- не может повышать роли до привилегированных;
- не может назначать Security Admin, Auditor, Service Owner или HR.

Это сознательное ограничение: HR должен управлять процессом, но не должен сам становиться источником privilege escalation.

### Manager

Manager отвечает за свою команду.

Что он делает:

- видит свои и командные access requests/grants в разрешенном scope;
- может запросить доступ для direct reports;
- не может запросить доступ для любого сотрудника компании;
- не может согласовывать все подряд;
- получает owner-capabilities только если он назначен владельцем конкретного сервиса.

Роль Manager сама по себе не дает права approve или provisioning по сервису. Эти действия зависят от ownership сервиса: один и тот же человек может быть manager в оргструктуре и service owner для отдельного сервиса, но это разные основания доступа.

### Service Owner

Service Owner отвечает за конкретные сервисы.

Что он делает:

- видит заявки и доступы по сервисам, которыми владеет;
- может approve/reject текущий policy step по своим сервисам;
- может запускать и завершать provisioning jobs по своим сервисам;
- может управлять секретами своих сервисов;
- не может согласовывать собственные заявки или выдавать доступ самому себе.

### Employee

Обычный сотрудник использует self-service сценарии.

Что он делает:

- видит свои доступы;
- может запросить доступ для себя;
- не видит vault inventory, если у него нет явного права;
- не видит lifecycle-планы компании;
- не может согласовывать или провижинить доступы.

### Auditor

Auditor нужен для контроля.

Что он делает:

- в demo имеет read-only audit/dashboard-oriented scope;
- смотрит audit log, dashboard и ограниченный контекст, достаточный для проверки процесса;
- по intended demo policy не участвует в создании заявок, изменении доступов, reveal секретов или lifecycle-действиях.

Это не утверждение об абсолютной технической гарантии для любых будущих данных и конфигураций. Production-версия должна закреплять auditor policy в backend authorization, тестах, секретных grants и deployment-настройках.

## 5. Главные модули продукта

### 5.1 Dashboard

Dashboard - первый экран для операционного контроля.

Он показывает:

- количество активных сотрудников;
- количество активных доступов;
- количество pending access requests;
- количество active review campaigns;
- количество pending review items;
- количество review items needing investigation;
- количество temporary grants, которые истекают в ближайшие 7 дней;
- количество expired active grants;
- количество grants в `pending_revocation`;
- количество open revocation requests, pending approval revoke requests и pending action revoke requests;
- количество просроченных ротаций секретов;
- количество критичных сервисов;
- количество открытых offboarding-планов;
- список risk items.

Зачем это бизнесу:

- Security видит, где есть операционные риски.
- HR видит lifecycle-нагрузку.
- Managers и Service Owners понимают, что требует review/action.
- Проверяющий сразу видит, что продукт не просто CRUD, а операционный центр.

### 5.2 Сотрудники

Модуль сотрудников отвечает за people inventory.

Текущий UI employee directory показывает:

- ФИО;
- email;
- отдел;
- роль в AccessHub;
- статус сотрудника;
- компактный операционный контекст по сотруднику.

Что важно не переобещать:

- таблица сотрудников в текущем UI не показывает должность/title и manager relationship отдельными колонками;
- эти данные подходят для расширения модели/API и roadmap UI, но не являются текущим UI claim;
- в MVP directory доступен для authenticated users как общий справочник с ограниченным набором полей;
- production-версия может потребовать PII minimization, role-based directory visibility и отдельные правила видимости оргструктуры.

Что можно делать:

- создать нового сотрудника;
- выбрать роль с учетом текущих прав;
- запустить onboarding;
- запустить offboarding;
- увидеть компактный список активных доступов сотрудника.

Важное ограничение:

- HR может создать только обычного employee.
- Security Admin может назначить любую роль.

### 5.3 Доступы

Раздел "Доступы" отвечает на главный вопрос задания: "у кого какие доступы есть".

Таблица показывает:

- сотрудника;
- сервис;
- уровень доступа;
- статус доступа;
- дату выдачи;
- expiry для temporary access;
- дату отзыва;
- actor/reason для revoke, если доступ уже отозван;
- причину выдачи или отзыва.

Связанная модель сервиса содержит критичность, но текущая grants table не показывает criticality как отдельную колонку. Для demo корректнее говорить, что раздел отвечает на вопрос "у кого есть какой доступ", а анализ критичности доступен через сервисный контекст, dashboard/API или Access Review Campaigns.

Фильтры:

- по сотруднику;
- по сервису;
- по статусу;
- по expiration-состоянию: `temporary`, `permanent`, `expiring`, `expired`, `pending_revocation`;
- по окну `within_days` для expiring grants.

Важная модель статусов:

- `active` - доступ сейчас считается действующим во внутренней модели;
- `pending_revocation` - временный доступ истек и был обработан, но финальный revoke еще не выполнен;
- `revoked` - доступ закрыт во внутренней модели, с сохранением actor/reason.

`pending_revocation` считается outstanding grant и блокирует создание дубля для того же employee/service/access-level до явного revoke.

Revoke action в разделе доступов теперь создает `AccessRevocationRequest`, а не обязательно сразу закрывает grant. Normal flow: request появляется как `pending_approval`, approve переводит его в `pending_action`, grant становится `pending_revocation`, а final revoke закрывается execute/manual task/direct revoke/offboarding. Security Admin emergency path может выполнить final internal revoke сразу, но не должен перезаписывать metadata уже существующего open request.

Зачем это важно:

- можно быстро проверить доступы конкретного человека;
- можно проверить, кто имеет доступ к известному критичному сервису;
- можно контролировать отозванные доступы;
- можно использовать раздел для access review.

### 5.4 Каталог сервисов

Каталог сервисов фиксирует, за что отвечает компания.

Текущий UI каталога сервисов показывает операционную карточку сервиса:

- название;
- описание;
- владелец;
- критичность;
- тип connector;
- тип provisioning;
- уровни доступа.

В модели/API и roadmap логично держать больше атрибутов:

- категория;
- признак contains secrets;
- risk score у access levels;
- статус mock sync;
- pending connector actions.

Важно: service catalog UI в MVP не показывает category, contains secrets и pending actions как явные поля каталога. Эти данные лучше подавать как часть модели, API, connector view или следующего UI шага.

Примеры сервисов в demo seed:

- Google Workspace;
- Slack;
- GitHub;
- Figma;
- Stripe.

Зачем это нужно:

- у каждого сервиса появляется владелец;
- заявки уходят не "в никуда", а конкретному responsible person;
- можно отделить обычные сервисы от критичных;
- в модели можно связывать сервисы с секретами, а текущий UI не должен обещать явный contains secrets flag.

### 5.5 Заявки на доступ

Заявки - это workflow выдачи доступа.

Жизненный цикл заявки:

1. Создание заявки.
2. Если указан `expires_at`, API требует timezone-aware future datetime; date-only, timezone-naive и past values отклоняются.
3. Проверка прав инициатора.
4. Backend выбирает approval policy по risk score, criticality, contains secrets и имени access level.
5. Policy snapshot сохраняется на заявке вместе с effect, route и next step.
6. `auto_approve` сразу переводит заявку в approved и создает `ProvisioningJob`; active grant еще не создается.
7. `require_approval` показывает текущий approval step. Approve/reject пишет `ApprovalDecision`.
8. Reject закрывает заявку; последний approve в route переводит заявку в approved и создает `ProvisioningJob`.
9. Job запускается через `/provisioning-jobs/{id}/run`.
10. `api_mock` и `vault` могут auto-complete; `manual`, `invite` и `hybrid` ждут `/complete`.
11. Provisioning engine блокирует stale temporary request, если срок истек до grant creation.
12. Provisioning engine создает internal active access grant и копирует `expires_at` из request.
13. Audit event.

Seeded policy engine:

- `Low risk auto-approve`: низкий риск, low/medium service criticality и no secrets. Результат - approved request + provisioning job без grant до run/complete.
- `Privileged two-step approval`: risk score 9+ или access level с admin/root/owner/billing/highest-risk в названии. Route - Service Owner, затем distinct Security Admin.
- `High risk owner or security approval`: high-risk, critical или secret-bearing доступ требует Service Owner или Security Admin.
- `Default owner approval`: fallback для остальных заявок через Service Owner или Security Admin.

Граница MVP: продукт не обещает public policy CRUD UI или произвольный policy language. Правила живут в backend seed definitions и покрывают демонстрационные risk routes.

Что видит пользователь:

- requester;
- target employee;
- service;
- access level;
- expires at / permanent marker;
- owner;
- criticality;
- risk score;
- policy name/effect;
- approval route, recorded decisions and next step;
- justification;
- status;
- inline job status для approved requests;
- duplicate grant warning.

Защиты:

- employee может запросить только для себя;
- manager может запросить только для direct reports;
- actor может решать только текущий policy step, на который у него есть право;
- requester/target employee не может approve/reject собственную заявку;
- privileged two-step требует разных actors для owner и security_admin steps;
- impossible self-owned privileged route возвращает `409`, а не создает dead pending request;
- non-active target employee блокирует create/approve/run/complete;
- UI блокирует очевидный duplicate outstanding grant при создании заявки;
- backend блокирует provisioning job success, если для сотрудника и access level уже существует active или pending-revocation grant;
- expired temporary request нельзя approve/provision в grant.

Тонкость MVP: backend блокирует duplicate open request и duplicate outstanding grant creation, а UI дополнительно предупреждает об очевидном active/pending-revocation duplicate. Корректный claim: второй outstanding grant не создается при provisioning success.

Старый direct complete endpoint для access request больше не выдает grant: он возвращает conflict и указывает использовать provisioning job endpoints.

Зачем это бизнесу:

- доступы выдаются не через чат, а через прозрачный процесс;
- у каждого решения есть причина;
- ownership и separation of duties становятся явными;
- можно восстановить историю.

### 5.6 Temporary access и expiration processing

Temporary access нужен для сценариев вроде contractor access, incident support, short-term finance/reporting access или временного участия в проекте.

Как это работает в MVP:

1. В заявке можно указать `expires_at`.
2. Backend принимает только timezone-aware future datetime.
3. Date-only и timezone-naive значения отклоняются, чтобы не было неявной локальной даты.
4. Approval route работает так же, как для постоянного доступа.
5. Provisioning копирует expiry в `AccessGrant`.
6. Dashboard показывает expiring grants, expired active grants и pending revocations.
7. Grants view показывает expiration-фильтры и manual action "Обработать истекшие".
8. `POST /access-expirations/process` переводит expired active grants в `pending_revocation`.
9. Этот же endpoint отклоняет stale pending/approved temporary requests и отменяет их open provisioning jobs.
10. Финальный revoke выполняется отдельным действием `/access-grants/{id}/revoke` или через offboarding.

Почему не auto-revoke worker:

- MVP остается явным и проверяемым: оператор видит, что было обработано;
- нет скрытого фонового процесса, который сложно показать в demo;
- нет обещания реального внешнего revoke в Google/Slack/GitHub;
- production-версия может добавить внешний scheduler/runbook вокруг того же endpoint.

Security смысл:

- истекший временный доступ становится видимым операционным долгом;
- `pending_revocation` блокирует выдачу дубля до явного закрытия;
- revoke хранит actor/reason;
- service-linked vault access удаляется или перевязывается, если другой active grant все еще обосновывает доступ для того же employee/service.

### 5.6.1 Advanced Revoke Flow

Advanced Revoke Flow делает отзыв доступа таким же явным workflow, как выдача доступа.

Что реализовано:

- `AccessRevocationRequest` поверх final internal revoke;
- API `/access-revocation-requests`: list/get/create/approve/reject/cancel/execute;
- statuses: `pending_approval`, `pending_action`, `completed`, `rejected`, `canceled`, `failed`;
- reason codes: `expired`, `manager_request`, `security_risk`, `role_change`, `campaign_decision`;
- sources: `user_request`, `manager_request`, `security_request`, `expiration`, `access_review`;
- UI section "Запросы на отзыв" с фильтрами по status/reason/source и действиями approve/reject/cancel/execute;
- dashboard counters: `open_revocation_requests`, `revocation_requests_pending_approval`, `revocation_requests_pending_action`;
- suppress target notification для Security Admin/security scenarios.

Normal flow:

1. Пользователь с правом создает request на active или pending-revocation grant.
2. Active-grant request стартует как `pending_approval`.
3. Security Admin или owning Service Owner approve/reject. Requester/target self-action blocked.
4. Approve переводит request в `pending_action`.
5. Grant становится `pending_revocation` и остается outstanding до final revoke.
6. Для `manual`, `invite`, `hybrid` создается live `ManualTask(revoke_access)`.
7. Для `api_mock` и `vault` Security Admin/owner может выполнить `/execute` с evidence.
8. Final internal revoke записывает `revoked_at`, `revoked_by`, `revocation_reason`, evidence и audit/notifications.

Специальные случаи:

- expired access processing создает или переиспользует pending-action request с source `expiration`;
- access review `revoke` создает или переиспользует pending-action request с source `access_review`;
- direct `/access-grants/{id}/revoke` и offboarding закрывают relevant open requests;
- pending-revocation legacy grants backfilled startup migration'ом в revocation requests and live revoke manual tasks where required;
- duplicate open request handling idempotent и не перезаписывает reason/source/suppression metadata;
- Security Admin emergency path может завершить final internal revoke immediately, сохраняя metadata существующего open request.

Граница MVP: это internal AccessHub workflow. Нет реального SCIM/OAuth deprovisioning, background revoke worker, rollback или mass revoke automation.

### 5.7 Onboarding

Onboarding помогает выдать базовые доступы новому сотруднику.

Как это работает:

1. HR или Security Admin создает сотрудника.
2. HR запускает onboarding.
3. Backend ищет lifecycle template.
4. Создается lifecycle plan.
5. Создаются access requests по шаблону через тот же policy helper, что и ручные заявки.
6. Low-risk шаблонные доступы могут auto-approve в provisioning jobs; high-risk/privileged остаются на своем approval route.
7. Service owners или Security Admin согласовывают требуемые policy steps, после финального approve появляются provisioning jobs.
8. Provisioning jobs запускаются и при необходимости завершаются отдельным action.
9. Во внутренней модели AccessHub появляются active grants.

Что дает продукт:

- onboarding становится повторяемым;
- набор доступов привязан к роли/отделу;
- меньше ручной работы;
- виден статус процесса.

MVP-ограничение:

- шаблоны пока простые;
- реальные внешние provisioning-интеграции заменены internal job workflow и demo/manual actions;
- Google Workspace, Slack, GitHub, SCIM/OAuth и IdP-изменения требуют интеграций из roadmap.

### 5.8 Offboarding

Offboarding - один из самых важных security-сценариев.

Как это работает:

1. HR или Security Admin выбирает сотрудника.
2. UI показывает подтверждение и список затрагиваемых доступов.
3. Backend переводит сотрудника в `offboarding`.
4. Open provisioning jobs сотрудника отменяются.
5. Internal active и pending-revocation access grants становятся `revoked`.
6. Vault access grants удаляются.
7. Pending/approved requests сотрудника автоматически отклоняются.
8. Создается lifecycle plan.
9. В audit log пишется, что было отозвано, отклонено и отменено.
10. HR/Security Admin завершает lifecycle plan.
11. После completion сотрудник становится `terminated`.

Почему это важно:

- во внутренней модели AccessHub у бывшего сотрудника не остается active grants;
- pending-revocation grants тоже закрываются при offboarding;
- нельзя случайно завершить старую заявку и восстановить доступ после offboarding;
- vault-права тоже отзываются;
- есть история действий.

Граница MVP: offboarding в AccessHub не удаляет реальные аккаунты и роли в Google Workspace, Slack, GitHub или других внешних системах. Для production-нужд это должно закрываться SCIM/OAuth/API-коннекторами, IdP automation или обязательным manual runbook, подтвержденным в lifecycle-плане.

### 5.9 Секреты и shared-доступы

AccessHub содержит Feature 8 / Vault Maturity: internal encrypted vault для shared-паролей, API-ключей и токенов. Это не внешний secrets manager, а controlled workflow внутри AccessHub.

Что хранится и показывается в metadata:

- название секрета;
- тип секрета;
- сервис;
- владелец;
- masked hint;
- current version;
- metadata-only `SecretVersion` history;
- rotation due date;
- rotation required status/reason;
- last rotated timestamp;
- last revealed timestamp;
- key version;
- capabilities: can reveal, can rotate.

Plaintext и ciphertext не возвращаются в list/version responses. Version history показывает номер версии, key version, masked hint, created at/by, rotation due date, reason и marker current version.

Как работает reveal:

1. Пользователь открывает раздел "Секреты".
2. Backend возвращает только visible metadata.
3. Для reveal требуется valid explicit grant.
4. Auditor не может reveal.
5. Причина должна быть непустой после trim и не короче 8 символов.
6. Пользователь явно подтверждает sensitive access.
7. Если `SecretAccessGrant` связан с `AccessGrant`, linked service access должен быть active, не expired и относиться к тому же employee/service.
8. Grant не должен быть expired или exhausted/read-once consumed.
9. Значение расшифровывается только для plaintext response.
10. UI показывает plaintext временно, дает copy/hide state и очищает локальный reveal state.
11. Reveal записывается в audit log с sanitized context.

Как работает rotate:

1. Владелец сервиса или Security Admin вводит новое значение.
2. Вводит reason минимум 8 символов.
3. Backend шифрует новое значение.
4. Создает следующую `SecretVersion`.
5. Обновляет `current_version`, masked hint, last rotated и rotation metadata.
6. Снимает rotation-required flag.
7. Пишет audit event.

Как работает vault provisioning:

1. Сервис может иметь provisioning type `vault` и внутренний config со списком secret records.
2. При run/complete provisioning engine создает internal access grant и linked `SecretAccessGrant` для настроенных секретов.
3. Linked secret grant хранит `access_grant_id` и expiry where applicable.
4. Plaintext не передается через provisioning job и не попадает в run log.
5. Public API не возвращает `provisioning_config` или configured secret-id lists.
6. Пользователь все равно видит значение только через обычный reveal flow с reason, acknowledgement и audit event.
7. Когда linked service access больше не valid, linked secret reveal перестает проходить; revoke/offboarding удаляет или relinks vault grants where appropriate.

Почему в MVP выбран encrypted vault:

- это демонстрирует понимание проблемы shared-доступов;
- секреты не лежат plaintext в базе;
- list/version surfaces остаются metadata-only;
- reveal привязан к explicit grants, acknowledgement, reason и audit;
- есть current-version tracking и rotation metadata/status.

Почему это еще не production-grade secret manager:

- нет KMS/HSM или external vault custody;
- нет envelope encryption;
- нет real MFA/step-up challenge перед reveal;
- key rotation пока не полноценный MultiFernet/KMS workflow;
- нет external vault integration;
- нет background scheduler/automatic external credential rotation;
- нет break-glass workflow;
- нет browser plugin/password-manager secret delivery behavior.

Это осознанный tradeoff MVP: показать подход и риски, не строя полноценный 1Password/Vault clone.

### 5.10 Audit Log

Audit log фиксирует чувствительные действия.

Примеры событий:

- login;
- employee created;
- access request created;
- access request approved/rejected/completed;
- access request expired;
- provisioning job created/run/completed/canceled;
- access grant expiration processed;
- access revocation request created/approved/pending-action/rejected/canceled/completed/failed;
- access grant revoked;
- onboarding started;
- offboarding started;
- lifecycle completed;
- secret created;
- secret revealed;
- secret rotated;
- vault access revoked.

Что добавляет Audit Hardening:

- category для событий и sanitized metadata без token/password/secret/cookie/authorization-like keys;
- actor session/provider/MFA context там, где backend может вывести его из `AuthSession`;
- request/correlation context: separate `X-Request-ID`, `X-Correlation-ID`, idempotency key, method, path and client IP;
- фильтры по actor, action, action prefix, category, entity, correlation id and created-at range;
- pagination with bounded limits;
- CSV/JSON export только для Security Admin/Auditor, с sanitized metadata и CSV formula neutralization;
- `/audit-events/integrity` для проверки application-level SHA-256 hash chain.

Для чего нужен audit:

- восстановить историю решений;
- понять, кто выдал доступ;
- понять, зачем раскрывался секрет;
- видеть действия по offboarding;
- подготовиться к внутреннему аудиту.

MVP-оговорка:

- audit records являются обычными строками БД;
- приложение не дает workflow для их изменения;
- hash chain является application-level tamper evidence, а не immutable/WORM storage;
- для independent compliance evidence нужны отдельные production controls: DB-level append-only enforcement, restricted write paths, external WORM/SIEM/archive, cryptographic timestamping, legal-grade signing/notarization или certification-specific evidence packages.

### 5.11 SSO/MFA-Ready Auth

Auth в Feature 6 сделан как readiness layer: безопаснее, чем простой stateless demo JWT, но без claim'а production SSO.

Что реализовано:

- `GET /auth/config` public endpoint для auth mode, password/demo availability, providers и MFA readiness;
- modes: `demo_password`, `oidc_mock`, future `oidc`;
- demo password login только для local/demo mode when enabled;
- mock OIDC callback только как demo/readiness flow;
- `AuthSession` table and JWT `sid`;
- backend rejects sidless, revoked and expired session tokens;
- `POST /auth/logout` revokes current session;
- session/provider/MFA status shown in frontend;
- demo accounts hidden unless backend config enables them;
- claims snapshots/audit use sanitized allowlist.

Login flow:

1. Frontend loads `/auth/config`.
2. If password/demo is enabled, it shows demo password login and demo accounts.
3. If mock provider is enabled, it shows mock SSO with clear mock/demo labeling.
4. Password login creates a session only for an existing active employee and cannot satisfy MFA when `AUTH_MFA_REQUIRED=true`.
5. Mock OIDC maps subject/email only to an existing active employee and allowed domain; it does not create users.
6. MFA status is `satisfied` only when configured provider claim values are present.
7. Provider role/group claims do not change `Employee.role`; mismatch is audited and can be provider-enforced.
8. Normal app authorization still uses `Employee.role` from the database.

Граница MVP: real Okta, Azure AD, Microsoft Entra ID, Google, Auth0 OIDC, JWKS, authorization-code exchange, refresh-token rotation, SAML, TOTP/WebAuthn/push MFA, recovery codes and device trust are not implemented.

### 5.12 Mock Connectors

Mock connectors показывают будущую модель интеграций.

Сейчас они:

- показывают last sync status;
- показывают pending actions;
- позволяют выполнить mock sync;
- не делают реального OAuth/SCIM provisioning.

Почему так:

- тестовое задание не требует реальных интеграций;
- настоящие интеграции сильно зависят от tenant/account setup;
- mock connectors показывают, как продукт будет развиваться без риска зависнуть на OAuth.

### 5.13 Notifications

Notifications связывают workflow с пользователями, которым нужно действие или контекст.

Что реализовано:

- bell/drawer во frontend;
- unread badge;
- список последних current-user notifications;
- mark one read;
- mark all read;
- переход в связанный раздел по `target_section`, если раздел доступен текущей роли;
- backend APIs `/notifications`, `/notifications/unread-count`, `/notifications/{id}/read`, `/notifications/read-all`;
- privileged delivery log API `/notification-deliveries` для Security Admin и Auditor.

Какие события попадают в notifications:

- заявка создана и требует approval;
- текущему approver нужен action;
- approval route перешел на следующий шаг;
- заявка auto-approved, approved или rejected;
- provisioning job created/waiting/completed/canceled during offboarding;
- temporary access expired and pending revocation;
- access revocation request created/approval-required/approved/pending-action/rejected/canceled/completed/failed;
- access grant revoked;
- access review assigned/decided/revoke requested;
- offboarding started/completed.

Важная граница:

- это in-app notification capability с delivery-log evidence;
- `email_mock` и `slack_mock` - строки в БД, а не реальные SMTP/Slack API sends;
- нет WebSocket/push, пользовательских notification preferences, escalation engine или retry queue;
- frontend обновляет данные при загрузке и действиях пользователя.

Security смысл:

- пользователь видит только свои notifications;
- delivery log видят только Security Admin/Auditor;
- metadata/payload редактируются sanitizer'ом: без plaintext secrets, encrypted values, `provisioning_config`, configured secret-id lists и больших nested snapshots.

### 5.14 Access Review Campaigns

Access Review Campaigns превращают inventory доступов в регулярный governance workflow.

Что реализовано:

- `AccessReviewCampaign` со статусами `draft`, `active`, `completed`, `cancelled`;
- `AccessReviewItem` создается при activation по matching active grants;
- reviewer types: `service_owner` и `manager`;
- item decisions: `keep`, `revoke`, `needs_investigation`; unresolved item хранит `null`;
- Security Admin создает, активирует, завершает и отменяет campaigns;
- Security Admin может override unresolved review item;
- Auditor видит campaigns/items read-only;
- manager/service owner видят и решают только назначенные items;
- employee видит own access under review read-only;
- backend блокирует self-`keep`;
- duplicate reviewer types в create payload отклоняются с `422`, а activation dedupe защищает legacy stored scope от 500;
- review assignment/decision/revoke-request notifications пишутся как in-app/mock delivery rows.

Business flow:

1. Security Admin создает campaign, выбирает service scope и reviewer types.
2. Пока campaign в `draft`, review items еще не созданы.
3. При activation backend берет только `active` grants и создает items для active service owners/managers.
4. Reviewers принимают решения по assigned items.
5. `keep` закрывает item как подтвержденный доступ.
6. `needs_investigation` оставляет явный follow-up signal для Security.
7. `revoke` создает или переиспользует pending-action `AccessRevocationRequest` и переводит internal grant в `pending_revocation`.
8. Финальный revoke остается отдельным request execute/manual task/direct `/access-grants/{id}/revoke` или offboarding action.
9. Campaign можно завершить только когда нет unresolved items.

Граница MVP: campaign не вызывает Google/Slack/GitHub/Figma API, не отправляет реальные email/Slack messages и не является legal-grade certification export. Это внутренний review workflow с audit trail, scoped dashboard counters и mock notification delivery evidence.

## 6. Ролевая модель и права

| Действие | Security Admin | HR | Manager | Service Owner | Employee | Auditor |
| --- | --- | --- | --- | --- | --- | --- |
| Смотреть dashboard | Да | Да | Да | Да | Да | Да |
| Смотреть employee directory | Да | Да | Да, limited fields | Да, limited fields | Да, limited fields | Да, limited fields |
| Создать сотрудника | Да | Только employee | Нет | Нет | Нет | Нет |
| Назначить privileged role | Да | Нет | Нет | Нет | Нет | Нет |
| Смотреть все access grants | Да | Да | Direct reports/self | Owned services/self | Self | Да |
| Создать заявку для себя | Да | Да | Да | Да | Да | Нет |
| Создать заявку для другого | Да | Да | Direct reports | Нет | Нет | Нет |
| Approve/reject текущий policy step | Security steps и owner/security steps | Нет | Если владелец сервиса | Owned services | Нет | Нет |
| Run/complete provisioning job | Да | Нет | Если владелец сервиса | Owned services | Нет | Нет |
| Process temporary expirations | Да | Нет | Если владелец сервиса | Owned services | Нет | Нет |
| Create revocation request | Да | Role-change only | Direct reports/owned services/self | Owned services/self | Self | Нет |
| Approve/reject revocation request | Да | Нет | Если владелец сервиса и не self-action | Owned services, не self-action | Нет | Нет |
| Execute revoke request / final revoke | Да | Нет | Если владелец сервиса и не target | Owned services, не target | Нет | Нет |
| Emergency revoke / suppress target notification | Да | Нет | Нет | Нет | Нет | Нет |
| Manage access review campaigns | Да | Нет | Нет | Нет | Нет | Нет |
| Смотреть access review campaigns/items | Да | Own access only | Assigned/self | Assigned/self | Self | Да, read-only |
| Decide review item | Override unresolved | Нет | Assigned manager items | Assigned owner items | Нет | Нет |
| Запустить onboarding/offboarding | Да | Да | Нет | Нет | Нет | Нет |
| Смотреть lifecycle plans | Да | Да | Нет | Нет | Нет | Нет |
| Смотреть vault inventory | Да | Только разрешенное | Только разрешенное | Owned services | Только разрешенное | Нет в demo policy |
| Смотреть vault versions | Да | Только видимые секреты | Только видимые секреты | Owned services | Только видимые секреты | Нет в demo policy |
| Reveal secret | Да, при valid grant | Только valid explicit grant | Только valid explicit grant | Owned services + valid grant | Только valid explicit grant | Нет |
| Смотреть audit log | Да | Нет | Нет | Нет | Нет | Да |
| Смотреть свои in-app notifications | Да | Да | Да | Да | Да | Да |
| Смотреть notification delivery log | Да | Нет | Нет | Нет | Нет | Да |

Принцип: frontend скрывает или блокирует недоступные действия, но backend остается source of truth. Directory visibility в MVP широкая для authenticated users, но с ограниченным набором полей; для production может потребоваться более строгая role-based visibility и PII minimization. Owner-capabilities зависят от ownership конкретного сервиса, а не от базовой роли Manager.

## 7. Основные пользовательские сценарии

### Сценарий 1: новый сотрудник выходит на работу

Участники:

- HR;
- Manager;
- Service Owners;
- Security Admin.

Шаги:

1. HR входит в AccessHub.
2. HR создает сотрудника.
3. HR запускает onboarding.
4. Система создает lifecycle plan.
5. Система создает access requests по шаблону.
6. Policy engine auto-approves low-risk items или оставляет заявки на owner/security route.
7. Service owners и Security Admin закрывают необходимые policy steps; система создает provisioning jobs после финального approve.
8. Provisioning jobs запускаются и завершаются по типу сервиса.
9. Система показывает in-app notifications участникам процесса: requester/target, eligible approvers и provisioning actors.
10. Сотрудник получает internal active grants в AccessHub.
11. В audit log остается история.

Результат:

- понятный список доступов;
- меньше ручных сообщений;
- onboarding можно повторять;
- виден статус процесса.

### Сценарий 2: сотрудник запрашивает доступ

Участники:

- Employee;
- Service Owner;
- Security Admin.

Шаги:

1. Employee выбирает сервис и access level.
2. Пишет justification.
3. UI предупреждает или блокирует очевидный duplicate outstanding grant.
4. Создается access request, backend выбирает policy и сохраняет route/next step.
5. Low-risk request может стать approved автоматически и получить provisioning job без active grant.
6. В notification bell появляются in-app события для текущего пользователя; нажатие отмечает notification read и переводит в связанный раздел, если роль имеет к нему доступ.
7. High-risk/default request ждет Service Owner или Security Admin; privileged request проходит Service Owner, затем distinct Security Admin.
8. После финального approve появляется provisioning job.
9. Service Owner или Security Admin запускает job; waiting jobs завершаются отдельным complete action.
10. Backend создает internal access grant только если outstanding grant еще не существует.
11. Audit log фиксирует весь путь.

Результат:

- доступ выдан с причиной;
- владелец сервиса контролирует выдачу;
- employee не получает лишние права напрямую.

### Сценарий 3: manager запрашивает доступ для direct report

Шаги:

1. Manager открывает раздел заявок.
2. Выбирает только доступных target employees.
3. Создает заявку для direct report.
4. Service owner согласует, если он действительно владеет выбранным сервисом.

Ограничение:

- manager не может запросить доступ для любого сотрудника компании;
- это снижает риск горизонтального расширения прав.

### Сценарий 4: service owner управляет своим сервисом

Шаги:

1. Service owner входит в AccessHub.
2. Видит заявки и доступы по owned services.
3. Согласует только те policy steps, где текущий route требует service owner или owner/security.
4. Видит provisioning jobs по owned services.
5. Запускает и завершает jobs во внутренней модели AccessHub.
6. Управляет секретами своего сервиса.

Ограничение:

- service owner не может согласовать собственную заявку;
- privileged route требует отдельного Security Admin после owner step;
- это separation of duties.

### Сценарий 5: temporary access expiry

Шаги:

1. Security Admin или Service Owner создает/согласует temporary request с future `expires_at`.
2. Provisioning job создает active grant с тем же expiry.
3. Grants view показывает доступ как temporary.
4. Когда срок уже прошел, оператор запускает `POST /access-expirations/process` через UI/API.
5. Expired active grant переходит в `pending_revocation`.
6. Система создает или переиспользует pending-action revocation request, пишет audit event и notifications.
7. Оператор выполняет request для `api_mock`/`vault`, закрывает linked revoke manual task для manual/invite/hybrid, явно вызывает direct revoke или закрывает доступ через offboarding.

Результат:

- временный доступ не исчезает незаметно;
- pending-revocation становится видимым action item;
- revoke follow-up получает owner, status и evidence;
- нет обещания background auto-revoke или реального внешнего SaaS revoke.

### Сценарий 6: offboarding сотрудника

Шаги:

1. HR выбирает сотрудника.
2. UI показывает подтверждение и затрагиваемые доступы.
3. HR запускает offboarding.
4. Система отменяет open provisioning jobs.
5. Система отзывает internal active и pending-revocation grants.
6. Система завершает relevant open revocation requests.
7. Система удаляет vault grants.
8. Система отклоняет pending/approved access requests сотрудника.
9. Система создает lifecycle/offboarding notifications для HR/Security Admin, actor и affected service owners.
10. Создается lifecycle plan.
11. HR завершает план отдельным подтверждением.
12. Сотрудник становится terminated.

Результат:

- в AccessHub не остается internal active или pending-revocation grants для сотрудника;
- нельзя восстановить доступ через старую заявку;
- видно, что именно было отозвано.

Реальные внешние доступы в Google/Slack/GitHub/SCIM/OAuth-системах требуют интеграций из roadmap или отдельного manual runbook.

### Сценарий 7: раскрытие shared-секрета

Шаги:

1. Пользователь открывает раздел "Секреты".
2. Видит только разрешенные записи.
3. Нажимает reveal.
4. Указывает причину.
5. Система проверяет право reveal.
6. Plaintext временно отображается.
7. Reveal пишется в audit.
8. Значение скрывается вручную или по TTL.

Результат:

- секреты не раздаются в чатах;
- есть accountability;
- бизнес видит, кто и зачем раскрывал секрет.

### Сценарий 8: access review campaign

Шаги:

1. Security Admin создает campaign с service scope и reviewer types `service_owner`/`manager`.
2. Security Admin активирует campaign.
3. Backend создает review items только по active grants и назначает active reviewers.
4. Manager видит items для direct reports, Service Owner - items по owned services.
5. Employee видит own access under review read-only.
6. Reviewer выбирает `keep`, `revoke` или `needs_investigation` и оставляет note.
7. Если reviewer пытается сохранить собственный grant, backend блокирует self-`keep`.
8. Если выбрано `revoke`, grant становится `pending_revocation`, а система создает или переиспользует pending-action revocation request.
9. Security Admin закрывает unresolved items override'ом при необходимости и завершает campaign, когда unresolved items больше нет.

Результат:

- бизнес получает проверяемый periodic access review;
- responsibility распределена между manager/service owner/security;
- revoke decision не обещает внешнее удаление доступа, а создает internal revocation request follow-up для явного execute/manual-task/direct-revoke/offboarding closure;
- audit и notifications фиксируют assignments, decisions и revoke requests.

## 8. Архитектура решения

### Общая схема

AccessHub построен как monorepo:

- `backend` - FastAPI API;
- `frontend` - React + TypeScript UI;
- `postgres` - основная БД;
- `docker-compose.yml` - локальный запуск;
- `docs` - документация;
- `.github/workflows/ci.yml` - CI-проверки.

### Backend

Технологии:

- Python 3.12;
- FastAPI;
- SQLAlchemy 2.x;
- Pydantic v2;
- PostgreSQL;
- session-aware JWT;
- Fernet encryption;
- pytest;
- ruff.

Ответственность backend:

- auth;
- RBAC;
- проверка статусов сотрудников;
- provisioning job state transitions;
- access revocation request state transitions;
- access review campaign lifecycle and item decision rules;
- lifecycle state transitions;
- scoping данных;
- notification producers and current-user notification APIs;
- шифрование/расшифровка секретов;
- audit events;
- auth mode config, session validation and logout;
- seed demo data.

### Frontend

Технологии:

- React;
- TypeScript;
- Vite;
- lucide-react icons;
- CSS без тяжелого UI framework.

Ответственность frontend:

- операционный UI;
- role-aware controls/views and restricted data loading;
- filters;
- confirmation dialogs;
- readable errors;
- auth config-driven login screen with demo password and clearly labeled mock SSO modes;
- notification bell/drawer, unread count, mark-read actions and section switching;
- provisioning jobs view with run/complete actions;
- access grant expiration filters, manual expiration processing action and revoke dialog;
- access review campaign list/form, progress display and item decision actions;
- vault metadata/version/rotation status UI with safer reveal modal, acknowledgement, copy/hide state and rotate reason;
- responsive layout.

### Database

Основные сущности:

- Department;
- Employee;
- Service;
- AccessLevel;
- AccessRequest;
- ProvisioningJob;
- AccessGrant;
- AccessRevocationRequest;
- AccessReviewCampaign;
- AccessReviewItem;
- LifecycleTemplate;
- LifecyclePlan;
- SecretRecord;
- SecretAccessGrant;
- Notification;
- NotificationDelivery;
- AuditEvent;
- MockConnectorRun.

### Docker

Локальный запуск:

- PostgreSQL container;
- backend container;
- frontend dev container.

Production frontend:

- отдельный `frontend/Dockerfile.prod`;
- multi-stage build;
- Nginx static serving.

## 9. API группы

### `/auth`

- public config;
- demo password login;
- mock OIDC callback;
- current session;
- logout;
- current user;
- provider metadata for Security Admin/Auditor.

### `/employees`

- список сотрудников;
- создание сотрудника;
- профиль сотрудника.

### `/services`

- список сервисов;
- карточка сервиса.

### `/connectors`

- mock connector status;
- mock sync.

### `/access-requests`

- список заявок с RBAC scoping;
- создание заявки;
- optional timezone-aware `expires_at` for temporary access;
- policy evaluation on create;
- approve/reject текущего approval step;
- response fields for policy name/effect, route, decisions and next step;
- deprecated direct complete, which no longer creates grants.

### `/provisioning-jobs`

- список jobs с RBAC scoping;
- detail по job;
- run;
- complete.

### `/access-grants`

- список доступов с RBAC scoping;
- фильтрация по статусу;
- expiration filters: `temporary`, `permanent`, `expiring`, `expired`, `pending_revocation`;
- `within_days` для expiring window;
- direct final revoke active/pending-revocation grant with reason; completes relevant open revocation requests.

### `/access-revocation-requests`

- list/get revocation requests with backend scoping and optional status/reason/source/mine/grant filters;
- create request for active/pending-revocation grant;
- reason codes: `expired`, `manager_request`, `security_risk`, `role_change`, `campaign_decision`;
- statuses: `pending_approval`, `pending_action`, `completed`, `rejected`, `canceled`, `failed`;
- approve/reject pending-approval request;
- cancel pending-approval request only;
- execute pending-action request for `api_mock` and `vault` with evidence;
- manual/invite/hybrid closure through linked `ManualTask(revoke_access)`;
- Security Admin emergency path and target-notification suppression.

### `/access-expirations`

- explicit `POST /access-expirations/process`;
- Security Admin all-scope processing;
- Service Owner owned-service processing;
- expired active grants -> `pending_revocation`;
- stale temporary pending/approved requests rejected and open jobs canceled;
- audit and notifications;
- no background worker.

### `/access-review-campaigns`

- list campaigns with backend scoping and optional status filter;
- create draft campaign as Security Admin;
- reject duplicate `reviewer_types` with `422`;
- activate draft campaign and create review items from active grants;
- decide item with `keep`, `revoke` or `needs_investigation`;
- Security Admin override for unresolved items;
- complete active campaign only after all items are resolved;
- cancel draft/active campaign;
- review `revoke` creates/reuses pending-action revocation request and marks the internal grant `pending_revocation`; it is not an external SaaS revocation.

### `/lifecycle`

- onboarding;
- offboarding;
- lifecycle plans;
- complete plan.

### `/vault`

- `GET /vault/secrets`: список видимых секретов, metadata-only;
- `POST /vault/secrets`: создание encrypted internal secret record и initial `SecretVersion`;
- `GET /vault/secrets/{id}/versions`: metadata-only version history;
- `POST /vault/secrets/{id}/reveal`: единственный plaintext response, требует valid grant, reason и acknowledgement;
- `POST /vault/secrets/{id}/rotate`: manual rotate, next `SecretVersion`, current-version/rotation metadata update.

### `/audit-events`

- audit log для Security Admin и Auditor;
- filters/pagination by actor, action, action prefix, category, entity, correlation id and created-at range;
- `/audit-events/export?format=csv|json` with sanitized metadata and CSV formula neutralization;
- `/audit-events/integrity` application-level SHA-256 chain verification.

### `/notifications`

- current-user notification list;
- unread count;
- mark one notification read;
- mark all current-user notifications read.

### `/notification-deliveries`

- mock delivery log для Security Admin и Auditor;
- rows for `in_app`, `email_mock` and `slack_mock`;
- no real external delivery.

### `/dashboard`

- агрегированный risk/ops summary;
- temporary access metrics: expiring grants, expired active grants and pending revocations;
- revocation request metrics: open, pending approval and pending action requests;
- access review metrics: active campaigns, pending review items and items needing investigation;
- vault rotation metric: overdue secret rotations scoped to visible vault secrets.

## 10. Безопасность и ограничения

### Что реализовано

- session-aware JWT auth with `sid` and active `AuthSession` checks;
- logout session revocation;
- public auth config for demo password/mock SSO/MFA readiness;
- mock OIDC mapping only to existing active employees;
- provider role/group claim mismatch audit without `Employee.role` elevation;
- MFA readiness status from configured provider claim values;
- password hashing;
- backend RBAC;
- scoped access inventory;
- scoped vault visibility;
- policy-based approval engine with seeded low-risk, high-risk/default and privileged two-step routes;
- persisted policy snapshot, approval decisions, route summary and next-step metadata on access request responses;
- frontend display and action gating by policy effect and next step;
- employee status check;
- blocked self-approval/self-rejection and self-provisioning;
- distinct-actor enforcement for privileged two-step approvals;
- 409 rejection for unresolvable approval routes instead of dead pending requests;
- provisioning job engine with scoped run/complete permissions;
- service `provisioning_type` and hidden internal `provisioning_config`;
- temporary access `expires_at` validation with timezone-aware future datetime requirement;
- provisioning block when approved temporary request expired before grant creation;
- access-grant expiration filters and dashboard risk counts;
- explicit access expiration processing endpoint with admin all-scope and service-owner owned-scope behavior;
- pending-revocation status before final revoke;
- access revocation request workflow with create/approve/reject/cancel/execute;
- revoke statuses/reason codes/sources and evidence/external-reference capture;
- approve-to-pending-action transition that marks grant `pending_revocation`;
- revoke manual tasks for manual/invite/hybrid services;
- execute path for `api_mock` and `vault` revocations;
- duplicate open revocation request idempotency without metadata overwrite;
- Security Admin emergency revoke and target-notification suppression for security scenarios;
- direct grant revoke with actor/reason and open-request completion;
- conservative vault cleanup/relinking based on remaining active same employee/service grants;
- access review campaign lifecycle with Security Admin create/activate/complete/cancel;
- scoped manager/service-owner review item decisions and Auditor read-only access;
- employee read-only visibility for own access under review;
- server-side self-keep guard for review items;
- review `revoke` decision creating/reusing pending-action revocation request before explicit final revoke;
- duplicate reviewer-type validation and legacy activation dedupe;
- access review and revocation request dashboard counters with backend scoping;
- UI duplicate warning/block for obvious outstanding grant duplicates;
- backend block for duplicate open requests and duplicate outstanding grant creation at provisioning stage;
- DB-level partial unique index for outstanding grants;
- startup migration helper for provisioning, approval-policy, notification, revocation request and expiration schema/backfill plus outstanding-grant/open-revocation and notification-index checks;
- current-user notification scoping and read-state APIs;
- notification metadata/payload redaction before storage and mock delivery logging;
- Security Admin/Auditor-only notification delivery log;
- Security Admin/Auditor-only audit list/export/integrity endpoints;
- audit metadata sanitization, request/session/provider/MFA context and application-level SHA-256 hash chain;
- blocked non-active access lifecycle;
- demo mode separation;
- secret encryption at rest;
- Vault Maturity with `SecretVersion`, current-version tracking and metadata-only list/version surfaces;
- reveal with valid explicit grant, 8+ character reason and acknowledgement;
- Auditor blocked from vault reveal;
- reveal grants with expiry and reveal-count/read-once enforcement;
- linked `SecretAccessGrant` validation against active linked service access;
- manual secret rotate endpoint with reason, next version and rotation metadata/status update;
- visible-secret scoped dashboard count for overdue secret rotations;
- reveal audit;
- offboarding active/pending-revocation internal grant and vault grant revocation;
- offboarding cancellation of open provisioning jobs;
- non-root backend container;
- env validation for secrets;
- production frontend Dockerfile.

### Что сознательно не сделано в MVP

- real production OIDC/SAML SSO and real MFA enrollment/challenges;
- SCIM/OAuth real connectors;
- KMS-backed encryption;
- refresh-token rotation/reuse detection;
- database-level immutable audit;
- Alembic migrations;
- policy CRUD UI and arbitrary policy language;
- complex access certification frameworks, evidence attachments or legal/compliance export formats;
- background worker/scheduler for expiration processing;
- automatic external SaaS revoke for expired access;
- automatic external SaaS revoke from access-review decisions;
- real SCIM/OAuth deprovisioning from revocation requests;
- revocation rollback or mass revoke automation;
- renew/extend workflow for temporary access;
- external vault/KMS/HSM custody, envelope encryption or real secret delivery;
- automatic external credential rotation or background secret-rotation scheduler;
- break-glass workflow or browser plugin/password-manager behavior;
- real email/Slack notification delivery;
- WebSocket/push notifications, notification preferences, escalation engine and retry queues;
- external SIEM/WORM export.

### Почему это нормально для MVP

Тестовое задание просит показать продуктовую и инженерную зрелость, но не построить enterprise IAM за несколько итераций.

AccessHub показывает:

- правильные границы ответственности;
- понимание security risks;
- работающий backend;
- реальный UI;
- прозрачные docs;
- честный список production improvements.

## 11. Локальный demo-запуск

```bash
cp .env.example .env
docker compose up --build
```

После запуска:

- UI: `http://localhost:5173`
- API: `http://localhost:8000`
- OpenAPI: `http://localhost:8000/docs`

Demo users:

- `admin@accesshub.local`
- `hr@accesshub.local`
- `manager@accesshub.local`
- `owner@accesshub.local`
- `employee@accesshub.local`
- `auditor@accesshub.local`

Пароль:

- `demo123`

Guardrail для запуска:

- demo users, seeded data и demo secrets предназначены только для local review;
- эти данные не должны использоваться как staging/prod baseline;
- для staging/prod нужно следовать `docs/deployment.md`, заменить `JWT_SECRET` и `VAULT_MASTER_KEY`, отключить seed demo data и настроить реальные секреты окружения;
- production-подключения к Google/Slack/GitHub/SCIM/OAuth не включаются этим demo-запуском.
- mock SSO в demo-запуске не является production OIDC/SAML provider flow.

## 12. Что показать на демо

Короткий demo flow рассчитан на 5-7 минут. Основные аккаунты: `admin@accesshub.local`, `hr@accesshub.local`, `owner@accesshub.local`, `employee@accesshub.local`, `auditor@accesshub.local`; пароль в local demo - `demo123`.

### 0:00-0:45 - Dashboard под Security Admin

Показать:

- счетчики;
- risk items;
- pending requests;
- active review campaigns, pending review items, investigation items;
- expiring/expired temporary access and pending revocations;
- open revocation requests and pending approval/action revoke counters;
- доступ к разделам.

Сказать:

"Система сразу показывает операционную картину: сколько сотрудников, внутренних доступов, заявок, review campaigns/items, временных доступов около expiry, pending revocations, revoke requests, просроченных ротаций и критичных сервисов. Это не просто справочник, а рабочая панель контроля."

### 0:45-1:30 - Доступы и каталог сервисов

Показать:

- grants table;
- фильтры;
- active/revoked statuses;
- pending_revocation status, если есть обработанный expired grant;
- expiration filters;
- причины выдачи;
- service owner и criticality в каталоге сервисов.

Сказать:

"Главная ценность - прозрачность. Мы можем быстро ответить, у кого какие internal access grants есть, когда они выданы, когда истекают и почему были отозваны. Критичность сервиса есть в сервисном контексте; grants table в текущем UI не обещает отдельную колонку criticality."

### 1:30-2:20 - Self-service заявка под Employee

Показать:

- создание заявки;
- optional expiry для temporary access;
- justification;
- owner/risk context, если он виден в форме;
- low-risk пример вроде Figma Viewer: auto-approve создает provisioning job без active grant;
- notification bell: unread badge, request/provisioning item, mark read;
- duplicate warning/block в очевидном UI-сценарии.

Сказать:

"Выдача доступа превращена в контролируемый workflow. Low-risk доступ может пройти auto-approve, но это не bypass: появляется provisioning job, а active grant создается только после provisioning run/complete. Если задан expiry, backend хранит его на request и grant. UI помогает избежать очевидного duplicate outstanding grant, а backend и outstanding-grant invariant блокируют дубль на provisioning этапе."

"Notifications показывают текущему пользователю, что произошло и где продолжать работу. Это in-app UX: внешние email/Slack доставки в MVP не отправляются."

### 2:20-3:20 - Policy route и complete под Service Owner/Admin

Показать:

- вход под `owner@accesshub.local`;
- заявки по owned services;
- policy column: name/effect, route, recorded decisions, next step;
- approve/reject только текущего owner step;
- для privileged GitHub Admin request после owner step нужен distinct Security Admin;
- вход под `admin@accesshub.local` для security_admin step, если показываете two-step целиком;
- появление provisioning job после approve;
- Provisioning jobs view;
- run job и, если status waiting, complete job;
- notification drawer после approval/provisioning action;
- появление internal active grant;
- `expires_at` на grant, если request был temporary.

Сказать:

"Owner-capabilities зависят от ownership конкретного сервиса и текущего policy step. High-risk/default routes закрываются owner или security, а privileged route требует owner step и отдельного Security Admin. Final approve создает job, но не grant; grant появляется только когда provisioning engine успешно выполняет run/complete. Это внутренняя модель AccessHub, а не реальное изменение в Google, Slack или GitHub."

"Temporary access processing сделан как explicit control: оператор запускает обработку истекших доступов в grants view/API, expired active grants становятся pending_revocation и получают revocation request follow-up, а затем закрываются execute/manual task/direct revoke/offboarding. Это не background auto-revoke worker."

### 3:20-4:05 - Access review campaign

Показать:

- Access Reviews section под `admin@accesshub.local`;
- Revocation Requests section после revoke decision;
- создание campaign с service scope и reviewer types;
- activation и progress;
- assigned items под manager/service owner;
- decision `keep`/`needs_investigation`/`revoke`;
- pending-action revocation request created/reused;
- dashboard counters после решения.

Сказать:

"Access Review Campaigns превращают grants inventory в регулярный governance process. Security Admin запускает campaign, backend создает items по active grants, reviewers видят только свой scope, Auditor смотрит read-only. Если решение `revoke`, AccessHub создает или переиспользует revocation request, помечает internal grant как pending_revocation и требует явного execute/manual task/direct revoke/offboarding для final internal revoke. Реальное внешнее удаление остается production connector/manual runbook."

### 4:05-4:45 - Revocation Requests

Показать:

- Access Grants revoke action;
- create request as Security Admin or Service Owner;
- `pending_approval` -> approve -> `pending_action`;
- linked `ManualTask(revoke_access)` for manual/invite/hybrid or execute button for `api_mock`/`vault`;
- optional Security Admin emergency revoke and suppress target notification toggle.

Сказать:

"Отзыв доступа теперь не просто кнопка delete. Это отдельный workflow с reason/source, approval, pending action, evidence и audit trail. Для ручных сервисов задача уходит в Manual Tasks, для mock API/vault можно выполнить internal revoke через execute. Emergency path нужен для security incidents, но даже он не обещает SCIM/OAuth deprovisioning во внешнем SaaS."

### 4:45-5:25 - HR lifecycle: onboarding и offboarding

Показать:

- вход под `hr@accesshub.local`;
- создание сотрудника с допустимой ролью;
- запуск onboarding и lifecycle plan;
- confirmation dialog для offboarding;
- revoked internal grants;
- pending-revocation grants becoming revoked;
- canceled provisioning jobs;
- отклоненные pending/approved requests.

Сказать:

"HR управляет процессом, но не становится источником privilege escalation. Offboarding закрывает внутренние access grants, vault grants, open provisioning jobs и старые заявки; реальные внешние аккаунты требуют production-коннекторов или manual runbook."

### 5:25-6:05 - Секреты и audit

Показать:

- vault records;
- masked hints;
- current version, version history and rotation status;
- reveal reason and acknowledgement;
- temporary plaintext;
- copy/hide state;
- rotate;
- rotate reason;
- audit event.
- notification delivery log можно показать через OpenAPI как privileged mock log, если нужно подчеркнуть Security Admin/Auditor visibility.

Сказать:

"Shared-секреты нельзя просто хранить в Notion или чатах. В MVP они шифруются, имеют version/rotation metadata и раскрываются только через explicit grant, причину и acknowledgement. Это не замена enterprise vault, но показывает правильный risk model."

### 6:05-6:45 - Auditor и role scoping

Показать вход под:

- `auditor@accesshub.local`;
- при необходимости `employee@accesshub.local` или `owner@accesshub.local`.

Сказать:

"Auditor в demo - read-only audit/dashboard-oriented роль. Он не может reveal vault plaintext. Презентационный claim здесь про intended policy и scoping, а не про универсальную гарантию для любых будущих данных. Главная защита должна оставаться в backend authorization."

"Auditor также может смотреть `/notification-deliveries`: это delivery evidence для mock in-app/email/Slack rows, а не внешний отправленный email или Slack message."

### 6:45-7:00 - Закрытие на бизнес-метрики

Показать или проговорить:

- time-to-provision;
- owner coverage;
- offboarding hygiene;
- access changes with audit trail;
- overdue secret rotations.

Сказать:

"AccessHub ценен тем, что переводит доступы из неформальной коммуникации в измеримый процесс: у каждого доступа есть владелец, причина, статус и история."

## 13. Бизнес-ценность

### Понятная ценность

Продукт решает болезненную операционную проблему: доступы перестают жить в чатах и личных договоренностях.

Для бизнеса это не только security hygiene, но и операционная предсказуемость: onboarding быстрее, offboarding проверяемее, ownership видимее, а audit-вопросы перестают требовать ручного расследования.

### Видно продуктовое мышление

В MVP есть не только код, но и:

- roles;
- workflows;
- lifecycle;
- auditability;
- security tradeoffs;
- roadmap;
- docs;
- demo flow.

### Видно инженерное мышление

Реализованы:

- backend RBAC;
- policy-based approval state machine;
- access review campaign workflow;
- scoped queries;
- state transitions;
- tests;
- Docker;
- CI;
- encrypted vault;
- runtime validation;
- production Dockerfile для frontend.

### Продукт выглядит развиваемым

В него естественно добавлять:

- реальные SCIM connectors;
- recurring access review scheduling, evidence attachments and export formats;
- production email/Slack notification delivery;
- KMS/HSM or external vault hardening;
- real SSO/MFA provider integrations;
- approval exceptions and escalations;
- temporary access and revocation request reporting/escalation beyond delivered counters;
- scheduled runbook integration around explicit expiration processing;
- policy administration UI.

## 14. Метрики успеха

Если AccessHub внедрять в реальную компанию, успех можно мерить так:

| KPI | Источник данных | Целевой эффект / target examples |
| --- | --- | --- |
| Time-to-provision для стандартного доступа | Access requests и provisioning jobs: created/approved/started/completed timestamps | Сократить среднее время выдачи с дней до часов для типовых сервисов. |
| Offboarding hygiene | Lifecycle plans, revoked internal grants, canceled provisioning jobs, rejected pending/approved requests | 100% внутренних active и pending-revocation grants переведены в revoked до completion lifecycle plan; внешние системы закрываются через connector/manual runbook. |
| Service owner coverage | Service catalog ownership fields | 95-100% критичных сервисов имеют назначенного owner. |
| Access changes with audit trail | Audit events и access request history | 100% approve/reject/complete/reveal действий имеют actor, timestamp и reason/comment там, где он требуется. |
| Timely workflow attention | Notifications: unread/read state, event type, target section | Сократить пропущенные approval/provisioning/lifecycle действия; в MVP это измеряется in-app events, не внешними доставками. |
| Обоснованность заявок | Access request justification | Снизить долю заявок без понятного justification до 0% для сервисов medium/high criticality. |
| Duplicate outstanding grant prevention | UI duplicate checks, provisioning validation, outstanding-grant partial unique index, rejected/failed duplicate completions | Снизить количество дублей active/pending-revocation grants; backend не должен создавать второй outstanding grant при provisioning success. |
| Temporary access hygiene | Access grants: `expires_at`, `expiration_processed_at`, `pending_revocation`, revoke events | Истекающие доступы видны до expiry; expired active grants переводятся в pending_revocation через explicit process endpoint и затем явно закрываются revoke/offboarding. |
| Revocation follow-up hygiene | Access revocation requests: status/source/reason, approved_at, completed_at, evidence_note, external_reference | Open revocation requests не висят без owner/action; pending-action закрывается execute/manual task/direct revoke/offboarding без обещания external SaaS revoke. |
| Access review completion | Access review campaigns/items: status, decision, reviewer type, decided_at | 100% campaign items получают `keep`, `revoke` или `needs_investigation`; revoke decisions создают pending-action revocation request без обещания external SaaS revoke. |
| Secret rotation hygiene | Secret records and versions: current version, rotation status, rotation due/required dates, last rotated/revealed | Уменьшить overdue rotations и вынести shared credentials из чатов в controlled vault process. |
| Audit response time | Время ответа на вопросы "у кого есть доступ к сервису X" и "кто согласовал доступ Y" | Сократить ручной сбор данных с часов до минут. |

## 15. Roadmap

### Следующий этап

- Replace startup migration helper with reviewed Alembic migrations.
- Более строгая модель secrets key rotation beyond delivered Vault Maturity metadata.
- Cross-module search/filtering/pagination beyond the delivered audit filters.
- Улучшенный access review workflow: recurring scheduling, evidence attachments, exports and escalations.
- Revoke hardening beyond delivered workflow: connector-backed external revoke, retries/status mapping and bulk-preview controls.
- Notification delivery hardening: preferences, escalation rules and retry handling.

### Интеграции

- Google Workspace SCIM/OAuth;
- Slack;
- GitHub;
- Figma;
- 1Password или HashiCorp Vault;
- real email/Slack notification delivery.

### Security hardening

- real Okta/Azure/Entra/Google/Auth0 OIDC or SAML;
- real MFA enrollment/challenges;
- short-lived access tokens;
- refresh token rotation;
- refresh-token reuse detection;
- KMS/HSM-backed custody or envelope encryption;
- WORM/SIEM audit export;
- admin bootstrap flow.

### Product expansion

- recurring/evidence/export layer for access review campaigns;
- scheduled execution/runbook around `/access-expirations/process`;
- connector-backed revoke execution beyond internal `AccessRevocationRequest`;
- emergency break-glass flow;
- external vault integration and automatic credential rotation jobs;
- service risk scoring;
- policy-as-code beyond seeded MVP rules;
- configurable approval chains by criticality.

## 16. Что сознательно не делалось в первой версии

Не делались реальные внешние интеграции.

Причина:

- OAuth/SCIM требуют tenant setup;
- integration work заняло бы время, но не показало бы core product logic;
- mock connectors достаточно показывают архитектурное место интеграций.

Не делался полноценный enterprise vault.

Причина:

- задача не в том, чтобы заменить 1Password/Vault;
- важно показать, что секреты не должны храниться plaintext;
- MVP показывает internal encryption, metadata-only version surfaces, reveal permissions, acknowledgement, reason, manual rotation metadata/status и audit;
- external vault/KMS/HSM custody, automatic external rotation, break-glass and secret delivery остаются production hardening.

Не делался production SSO/MFA provider flow.

Причина:

- это важный production пункт;
- Feature 6 реализует SSO/MFA-ready foundation: auth modes, mock OIDC demo, session-aware JWT, logout revocation, provider/MFA status and sanitized claims;
- real Okta/Azure/Entra/Google/Auth0 OIDC, JWKS, authorization-code exchange, refresh rotation, SAML, TOTP/WebAuthn/push MFA and device trust требуют отдельной production integration work;
- mock OIDC остается demo/readiness only и не должен продаваться как real SSO.

Не делался legal-grade access certification suite.

Причина:

- реализован operational Access Review Campaign workflow;
- evidence attachments, formal compliance exports, recurring schedules и external revoke automation относятся к hardening roadmap;
- review `revoke` в MVP создает internal pending-action revocation request, а не закрывает доступ во внешнем SaaS.

Не делался multi-tenant SaaS.

Причина:

- продукт позиционируется как внутренний инструмент одной компании;
- multi-tenancy добавила бы лишнюю сложность без пользы для задания.

## 17. Итоговое позиционирование

AccessHub - это рабочий MVP внутреннего продукта для управления доступами.

Он показывает:

- понимание бизнес-проблемы;
- умение превратить размытое задание в продукт;
- аккуратную доменную модель;
- backend security и RBAC;
- понятный operational UI;
- честную работу с секретами;
- onboarding/offboarding как ключевые workflows;
- Access Review Campaigns как governance workflow поверх active grants;
- Advanced Revoke Flow как controlled workflow для удаления internal access с approval, action и evidence;
- in-app notifications for operational follow-up without promising external delivery;
- документацию и delivery readiness.

Главная мысль презентации:

"Мы не просто сделали таблицу доступов. Мы собрали основу AccessOps-процесса, где у каждого доступа есть владелец, причина, статус, история и понятный lifecycle."
