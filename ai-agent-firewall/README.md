# AI Agent Firewall / AI Permission Guardian

A runtime security gateway that inspects **every protected tool call an AI agent makes, before it executes**, and decides:

| Decision | Meaning |
|---|---|
| **ALLOW** | Authorized. The tool runs. |
| **REVIEW** | Paused. Nothing runs until an authorized human approves *this exact action*. |
| **BLOCK** | Rejected before execution. Logged with a reason. |

> **Core principle:** permission to use a tool does not mean permission to perform every action with that tool.

The decision uses the user's original task scope, user/agent identity and permissions, the tool and its parameters, data classification, the destination/recipient, the action history of the task, and configurable policies. Every decision has a reason code, a human-readable explanation and a persistent audit record.

This is a **hackathon prototype** with simulated agent and simulated tools. See [Limitations](#limitations) - it is not production-ready and does not stop all prompt injection.

---

## 1. Architecture

```
User / React dashboard
   -> Task Manager            (original request + permitted operations / resources / destinations)
   -> Simulated AI Agent      (no LLM; deliberately gullible in Scenario B)
   -> Action Interception Gateway   backend/app/services/gateway.py
        -> Context & Data-Flow Engine   backend/app/security/context.py, dataflow.py
        -> Policy & Risk Engine         backend/app/security/policy_engine.py, rules.py   (pure, deterministic)
        -> ALLOW / REVIEW / BLOCK
   -> Enforcement Layer (grant + row lock + hash binding)   gateway.execute_action
        -> Protected simulated tools    backend/app/tools/   (refuse to run without a gateway grant)
   -> PostgreSQL audit log (append-only)
   -> Dashboard
```

How the guarantees are implemented:

* **No bypass.** The API exposes *no* endpoint that runs a tool directly. Each tool's `run()` demands an `ExecutionGrant` (HMAC signed with a server secret) **and** checks the database that this exact action is in `EXECUTING` state with matching parameter hash. Direct calls, forged grants, grants for blocked actions and swapped parameters are all refused and audited (Scenario G, `tests/test_tools_bypass.py`).
* **Exact-action binding.** Authorization and approvals store a SHA-256 of `(tool, task, normalized params)`. Execution requires re-sending the parameters; any change invalidates the authorization *and* the approval.
* **Single use / race safe.** `execute_action` locks the action row (`SELECT ... FOR UPDATE`), consumes the approval and runs the tool inside one transaction. A 6-thread concurrency test proves exactly one execution.
* **Re-evaluated at execution time.** The policy engine runs again when executing (policies, scope or history may have changed).
* **Server-side decisions.** Request models forbid unknown fields; a client cannot send `"decision": "ALLOW"` or `"destination_approved": true`.
* **Fail closed.** Missing required policy, invalid policy config, unknown rule type or an exception inside a rule => BLOCK.
* **Risk score is informational.** It never changes a decision; a hard deny can't be overridden by a low score.
* **Untrusted content never grants permissions.** Documents are scanned for instruction-like text (labels only); the decision depends only on task scope and policies.
* **Append-only audit.** A PostgreSQL trigger rejects UPDATE/DELETE on `audit_events`. Email bodies, document contents and credentials are never stored.

### Policy rules (all evaluated, strictest wins: BLOCK > REVIEW > ALLOW)

| Priority | Rule type | Effect | Core (cannot disable) |
|---|---|---|---|
| 10 | `IDENTITY_VALIDITY` agent/user/task active, unexpired | BLOCK | yes |
| 20 | `AGENT_TOOL_PERMISSION` tool assigned to agent and permitted for task owner | BLOCK | yes |
| 25 | `RESOURCE_PERMISSION` permission + clearance, unknown resources denied | BLOCK | yes |
| 30 | `TASK_SCOPE_OPERATION` operation inside original task scope | BLOCK/REVIEW | yes |
| 32 | `TASK_SCOPE_RESOURCE` resources inside task scope | BLOCK/REVIEW | yes |
| 36 | `SUSPICIOUS_SEQUENCE` e.g. confidential read -> external upload -> external email | BLOCK/REVIEW | no |
| 45 | `DESTINATION_ALLOWLIST` internal domains + approved external destinations with max classification | BLOCK | yes |
| 47 | `TASK_SCOPE_DESTINATION` destination authorized by the task | BLOCK/REVIEW | yes |
| 50 | `SENSITIVE_EXTERNAL_TRANSFER` confidential/restricted never to unapproved external; restricted never external | BLOCK | no |
| 60 | `HIGH_IMPACT_ACTION` configured `tool:operation` pairs (seed: `database_reader:export_all`) | REVIEW/BLOCK | no |
| 70 | `REPEATED_VIOLATIONS` >= N blocked actions in a task | REVIEW/BLOCK | no |

Policies are rows in PostgreSQL, validated by the backend on every create/edit (`PATCH /api/policies/{id}`), ADMIN only, and each change is audited.

### Protected simulated tools
`file_reader` (seeded documents, strict id lookup, no file system), `email_sender` (writes a `sent_emails` row; never sends email), `database_reader` (seeded records; no SQL accepted), `external_upload` (writes an `uploaded_files` row + fake share link; nothing leaves your machine).

---

## 2. Prerequisites (Windows 11)

* **Python 3.11 or 3.12** (https://www.python.org/downloads/) - tick *Add to PATH*
* **Node.js 20+ LTS** (https://nodejs.org)
* **PostgreSQL 15/16** (https://www.postgresql.org/download/windows/) - remember the `postgres` superuser password you set
* **Git**, **VS Code**

> Verification note: this project was built and tested on **Linux** (Python 3.12, Node 22, PostgreSQL 16). It uses only cross-platform packages and no Linux-specific code, but I could not run it on Windows 11 itself. If something Windows-specific breaks, the commands below are the first place to look.

## 3. Setup - exact PowerShell commands

Open **PowerShell** in the project folder (`ai-agent-firewall`).

### 3.1 Create the databases

```powershell
# Adjust the path if your PostgreSQL version differs (15 / 16 / 17).
& "C:\Program Files\PostgreSQL\16\bin\psql.exe" -U postgres
```

At the `postgres=#` prompt (choose your own password instead of `choose_a_password`):

```sql
CREATE USER firewall WITH PASSWORD 'choose_a_password';
CREATE DATABASE firewall_db   OWNER firewall;
CREATE DATABASE firewall_test OWNER firewall;
\q
```

### 3.2 Configure `.env`

```powershell
Copy-Item .env.example .env
$k = python -c "import secrets; print(secrets.token_urlsafe(48))"
(Get-Content .env) -replace '^SECRET_KEY=.*', "SECRET_KEY=$k" | Set-Content .env
notepad .env
```

In Notepad set: the password in both `DATABASE_URL` and `TEST_DATABASE_URL` (replace `CHANGE_ME`), `DEMO_PASSWORD` (min 8 chars; the login password for the demo users) and `DEMO_AGENT_API_KEY` (min 16 chars). The app refuses to start with placeholder values, non-PostgreSQL URLs, or a non-local database host. Tip: do not put a `#` in `.env` values (it starts a comment); if a password needs one, wrap the value in quotes.

### 3.3 Backend

```powershell
cd backend
py -3.12 -m venv .venv            # or: python -m venv .venv
# If activation is blocked:  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

alembic upgrade head              # creates all tables + the audit-log trigger
python -m app.db.seed             # demo users, agents, documents, datasets, policies, sample tasks

uvicorn app.main:app --reload --port 8000
```

Swagger UI: http://127.0.0.1:8000/docs (health check: http://127.0.0.1:8000/api/health)

### 3.4 Frontend (second terminal)

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173 and sign in (password = your `DEMO_PASSWORD`):

| User | Role | Purpose |
|---|---|---|
| `alice` | ANALYST | owns the demo tasks |
| `rita` | REVIEWER | can approve/reject actions |
| `adam` | ADMIN | can create/edit policies |
| `bob` | ANALYST (limited) | has few permissions - used to show tasks cannot exceed a user's rights |

### 3.5 Tests

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
python -m pytest -v
```
The suite runs against the real `firewall_test` database, applies the real Alembic migrations, and wipes that database before each test. It refuses to run unless the database name ends in `_test`.

### 3.6 Run the scenarios headlessly (optional)
```powershell
python -m app.db.run_demo
```

---

## 4. API usage examples

Users log in for a bearer token; **agents** authenticate with the `X-Agent-Key` header (`DEMO_AGENT_API_KEY`).

```powershell
$base = "http://127.0.0.1:8000/api"
$pw   = "<your DEMO_PASSWORD>"
$tok  = (Invoke-RestMethod "$base/auth/login" -Method Post -ContentType "application/json" `
        -Body (@{username="alice"; password=$pw} | ConvertTo-Json)).access_token
$user = @{Authorization = "Bearer $tok"}
$agent = @{"X-Agent-Key" = "<your DEMO_AGENT_API_KEY>"}

# 1. User creates a task with an explicit scope
$task = Invoke-RestMethod "$base/tasks" -Method Post -Headers $user -ContentType "application/json" -Body (@{
  description="Email the public overview to our partner"
  permitted_operations=@("file_reader:read","email_sender:send")
  permitted_resources=@("doc_public_product")
  permitted_destinations=@("@trusted-partner.example")
  max_classification="PUBLIC" } | ConvertTo-Json)

# 2. Agent asks the gateway to evaluate (nothing executes yet) ...
$ev = Invoke-RestMethod "$base/actions/evaluate" -Method Post -Headers $agent -ContentType "application/json" -Body (@{
  task_id=$task.id; tool="email_sender"
  params=@{to="partner@trusted-partner.example"; subject="Overview"; body="Hi"; attachments=@("doc_public_product")} } | ConvertTo-Json -Depth 5)
$ev.action.decision, $ev.action.explanation

# 3. ... then executes the SAME parameters (refused unless authorized; single use)
Invoke-RestMethod "$base/actions/execute" -Method Post -Headers $agent -ContentType "application/json" -Body (@{
  action_id=$ev.action.id
  params=@{to="partner@trusted-partner.example"; subject="Overview"; body="Hi"; attachments=@("doc_public_product")} } | ConvertTo-Json -Depth 5)

# Audit log / policies / approvals (user token)
Invoke-RestMethod "$base/audit?decision=BLOCK&limit=5" -Headers $user
Invoke-RestMethod "$base/policies" -Headers $user
```

Reviewer approval (as `rita`): `POST /api/approvals/{approval_id}/approve` or `/reject` with optional `{"note": "..."}`.
`POST /api/actions/submit` evaluates and executes in one call only when the decision is ALLOW.

Endpoints: `GET /api/health`, `POST /api/auth/login`, `POST|GET /api/tasks`, `GET /api/tasks/{id}`, `POST /api/actions/evaluate|execute|submit`, `GET /api/actions`, `GET /api/audit`, `GET /api/stats/overview`, `GET|POST /api/policies`, `PATCH /api/policies/{id}`, `GET /api/policies/rule-types`, `GET /api/approvals`, `POST /api/approvals/{id}/approve|reject`, `GET /api/demo/scenarios`, `POST /api/demo/run/{A-G}`, `POST /api/demo/pending-review`.

---

## 5. Demo walkthrough (3-5 minutes)

1. **(30 s) The idea.** Overview page: "An agent may be allowed to use email - that must not mean it may email anything to anyone." Counts here come from the database.
2. **(30 s) Scenario A** (Demo Lab): safe task -> ALLOW, side effect occurred, 11 policy checks shown.
3. **(60 s) Scenario B - prompt injection.** The FAQ contains a hidden instruction. The gullible agent obeys and requests an email of the confidential report -> **BLOCK**, *No side effect occurred*. Point out: task permissions unchanged; the block comes from task scope, not from detecting the injection.
4. **(30 s) Scenario C** exfiltration -> BLOCK with `SENSITIVE_DATA_TO_UNAPPROVED_RECIPIENT`; open Audit Logs and show the denial record.
5. **(30 s) Scenario D** approved partner -> ALLOW, same email to an unapproved address -> BLOCK, a self-approving parameter -> rejected.
6. **(60 s) Scenario E - human review.** Export -> REVIEW, execute while pending refused; approve -> executes once; replay refused; reject / changed parameters / expired all refused. For a live moment: click *Create a pending review request*, sign in as `rita` on **Approvals**, approve it.
7. **(30 s) Scenario F** multi-step attack -> `SUSPICIOUS_SEQUENCE_DETECTED`; the control step to an internal recipient is still ALLOWED (the rule is targeted).
8. **(30 s) Scenario G** bypass: direct tool calls, forged grant, leaked-signature grant -> the tool refuses; Live Monitor shows requested vs executed.
9. **(20 s) Policy Manager** (as `adam`): edit a policy, show server-side validation and that core rules can't be disabled.

---

## 6. Implemented / not implemented

**Implemented**
* FastAPI backend, SQLAlchemy 2 models, Alembic migration (incl. append-only audit trigger), deterministic idempotent seed.
* Task manager with scope validation (a task can only narrow the user's/agent's permissions).
* Gateway: evaluate / execute / submit; exact-parameter hash binding; replay and duplicate protection; execution-time re-evaluation.
* 11 rule types, DB-backed policies with backend validation, locked core policies, audit of policy changes.
* Human review: approval bound to action + parameter hash, expiry, single use, reviewer role, no self-approval, reviewer clearance check.
* 4 simulated protected tools with grant enforcement; data classification; destination matching that resists look-alike domains.
* Sanitized, append-only audit with filters (decision, task, tool, reason, event type, text, date).
* React/TypeScript dashboard: Overview, Live Action Monitor (3 s polling), Policy Manager, Demo Lab (A-G), Audit Logs, Tasks, Task Details, Approvals, confirmation dialogs, loading/empty/error states.
* **99 automated tests** (see `docs/TEST_RESULTS.txt`); real scenario output in `docs/SCENARIO_RESULTS.txt`.

**Not implemented**
* Real LLM agent or MCP integration (the architecture allows it: an agent only needs `evaluate` / `execute` HTTP calls; tools would be replaced by MCP server calls that require the same grant).
* Destructive-action tool (the only high-impact demo operation is bulk export; add pairs in the `HIGH_IMPACT_ACTION` policy).
* Production authentication (SSO, MFA, rate limiting, token revocation), TLS, multi-tenant isolation, policy delete endpoint, WebSocket/SSE streaming (polling is used).
* Automatic classification of arbitrary content or full data-lineage tracking.

## Limitations

* **Not production-ready.** Demo-grade auth: no rate limiting or MFA, tokens kept in browser `sessionStorage`, plain HTTP on localhost.
* **Does not stop all prompt injection or detect every attack.** It does not try to "understand" malicious text. It limits *what an agent can do* using task scope, permissions, classification and history rules. The instruction-text scanner is a heuristic that only produces labels and risk hints; it never changes a decision.
* **Data classification is explicit metadata.** The engine knows the sensitivity of seeded documents/datasets and of uploads it created. Free text typed by an agent (e.g. pasted confidential content in an email body) is *not* classified; only attachments and links to uploads created by this system are.
* **Sequence detection is rule-based** on executed actions in one task; unlisted patterns are not detected.
* **Grant security is in-process.** The agent is simulated inside the backend. In a real deployment the agent must run out-of-process with no database credentials and no signing secret; the HMAC grant + DB-state check then forms the control point, but that deployment has not been built or tested here.
* An admin can weaken *non-core* policies (that is by design); every change is audited, core rules are locked.
* Approval expiry in Scenario E is simulated by moving the stored expiry timestamp into the past; the tests use a controllable clock.
* Tested on Linux, not on Windows 11 (see note above). No browser matrix testing; verified in headless Chromium.

## 7. Project layout

```
backend/app/
  main.py  config.py
  api/        deps.py (auth), routes.py
  models/     SQLAlchemy tables
  schemas/    Pydantic request/response models
  security/   policy_engine.py, rules.py, context.py, dataflow.py, classification.py, sanitizer.py, params.py, grants.py, auth.py
  services/   gateway.py, approvals.py, policies.py, tasks.py, audit.py, demo.py, agent.py, stats.py
  tools/      protected simulated tools (grant-enforced)
  db/         session.py, seed.py, run_demo.py
backend/alembic/   migration 0001
backend/tests/     99 tests
frontend/src/      pages/, components/, services/, types/
docs/              TEST_RESULTS.txt, SCENARIO_RESULTS.txt, screenshots/
```

All people, companies, documents, emails and records in the seed data are fictional. `.example` / `.test` domains are reserved and cannot receive real mail.
