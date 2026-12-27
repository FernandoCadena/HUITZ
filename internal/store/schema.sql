-- HUITZ schema (SQLite). The two graphs that ARTEX keeps separate live here as
-- well: the shared asset graph (assets, asset_edges) says what exists; the
-- per-task exploration graph (intents) says what was tried and why. Findings
-- bind back to the commands that prove them, and every autonomous step appends
-- to audit_events.

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS companies (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    created_at  TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_rules (
    id          TEXT PRIMARY KEY,
    company_id  TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,            -- domain | cidr
    value       TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scope_company ON scope_rules(company_id);

-- Asset graph -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS assets (
    id          TEXT PRIMARY KEY,
    company_id  TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    value       TEXT NOT NULL,
    attrs       TEXT NOT NULL DEFAULT '{}',   -- JSON object
    first_task  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMP NOT NULL,
    updated_at  TIMESTAMP NOT NULL,
    UNIQUE(company_id, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_assets_company ON assets(company_id);

CREATE TABLE IF NOT EXISTS asset_edges (
    id          TEXT PRIMARY KEY,
    company_id  TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    from_id     TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    to_id       TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    relation    TEXT NOT NULL,
    created_at  TIMESTAMP NOT NULL,
    UNIQUE(company_id, from_id, to_id, relation)
);

-- Tasks and exploration graph --------------------------------------------
CREATE TABLE IF NOT EXISTS tasks (
    id            TEXT PRIMARY KEY,
    company_id    TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    goal          TEXT NOT NULL,
    state         TEXT NOT NULL,
    llm_profile   TEXT NOT NULL DEFAULT '',
    skills        TEXT NOT NULL DEFAULT '[]',  -- JSON array of enabled skill IDs
    budget        TEXT NOT NULL DEFAULT '{}',  -- JSON domain.Budget
    spent         TEXT NOT NULL DEFAULT '{}',  -- JSON domain.Budget
    error         TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMP NOT NULL,
    updated_at    TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_company ON tasks(company_id);
CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(state);

CREATE TABLE IF NOT EXISTS intents (
    id          TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    parent_id   TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL,
    rationale   TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL,
    result      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMP NOT NULL,
    updated_at  TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_intents_task ON intents(task_id);

-- Tool execution (evidence primitive) ------------------------------------
CREATE TABLE IF NOT EXISTS commands (
    id          TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    intent_id   TEXT NOT NULL DEFAULT '',
    argv        TEXT NOT NULL,            -- JSON array
    exit_code   INTEGER NOT NULL DEFAULT 0,
    stdout      TEXT NOT NULL DEFAULT '',
    stderr      TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    truncated   INTEGER NOT NULL DEFAULT 0,
    started_at  TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_commands_task ON commands(task_id);

-- Findings ---------------------------------------------------------------
CREATE TABLE IF NOT EXISTS findings (
    id           TEXT PRIMARY KEY,
    company_id   TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    task_id      TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    state        TEXT NOT NULL,
    summary      TEXT NOT NULL DEFAULT '',
    evidence     TEXT NOT NULL DEFAULT '',
    fingerprint  TEXT NOT NULL,
    asset_ids    TEXT NOT NULL DEFAULT '[]',   -- JSON array
    command_ids  TEXT NOT NULL DEFAULT '[]',   -- JSON array
    evidence_ids TEXT NOT NULL DEFAULT '[]',   -- JSON array (traffic/evidence record ids)
    created_at   TIMESTAMP NOT NULL,
    updated_at   TIMESTAMP NOT NULL,
    UNIQUE(company_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_findings_company ON findings(company_id);

-- Evidence ledger (tamper-evident) ---------------------------------------
-- Every captured artifact (HTTP traffic flow, a saved blob) is appended here as
-- a content-addressed, hash-chained record, optionally Ed25519-signed. The
-- bytes live on disk under <data_dir>/evidence/<task>/<sha256>; this row is the
-- verifiable index. `huitz evidence verify` recomputes the chain and checks
-- signatures, so edits to a blob or a row are detectable.
CREATE TABLE IF NOT EXISTS evidence (
    id              TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,            -- per-task monotonic position
    kind            TEXT NOT NULL,               -- traffic | blob
    content_sha256  TEXT NOT NULL,               -- sha256 of the stored bytes
    prev_chain      TEXT NOT NULL DEFAULT '',    -- previous record's chain_hash
    chain_hash      TEXT NOT NULL,               -- sha256(prev_chain|content|meta)
    signature       TEXT NOT NULL DEFAULT '',    -- base64 Ed25519 over chain_hash
    size            INTEGER NOT NULL DEFAULT 0,
    meta            TEXT NOT NULL DEFAULT '{}',  -- JSON: method,url,status,host...
    created_at      TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_task ON evidence(task_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_evidence_task_seq ON evidence(task_id, seq);

-- Approvals (human-in-the-loop brakes) -----------------------------------
CREATE TABLE IF NOT EXISTS approvals (
    id          TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    intent_id   TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL,
    argv        TEXT NOT NULL DEFAULT '[]',   -- JSON array
    state       TEXT NOT NULL,
    decided_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMP NOT NULL,
    decided_at  TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_approvals_task ON approvals(task_id);
CREATE INDEX IF NOT EXISTS idx_approvals_state ON approvals(state);

-- Audit trail ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_events (
    id          TEXT PRIMARY KEY,
    company_id  TEXT NOT NULL DEFAULT '',
    task_id     TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    message     TEXT NOT NULL DEFAULT '',
    fields      TEXT NOT NULL DEFAULT '{}',   -- JSON object
    at          TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_task ON audit_events(task_id);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_events(at);

-- Web UI authentication -------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id             TEXT PRIMARY KEY,
    username       TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL,            -- bcrypt
    mfa_secret     TEXT NOT NULL DEFAULT '', -- base32 TOTP secret (empty = none)
    mfa_enabled    INTEGER NOT NULL DEFAULT 0,
    must_change    INTEGER NOT NULL DEFAULT 0,
    failed_count   INTEGER NOT NULL DEFAULT 0,
    locked_until   TIMESTAMP,
    created_at     TIMESTAMP NOT NULL,
    updated_at     TIMESTAMP NOT NULL
);

-- Opaque server-side sessions. id is sha256(token) so a DB leak never yields a
-- usable cookie; the raw token lives only in the client cookie.
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,           -- sha256(raw token) hex
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token  TEXT NOT NULL,
    -- mfa_pending marks a half-authenticated session awaiting a TOTP code.
    mfa_pending INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMP NOT NULL,
    expires_at  TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

-- Finding retests: each re-verification of a finding keeps its own receipts
-- (fresh commands + captured evidence) and a verdict.
CREATE TABLE IF NOT EXISTS finding_retests (
    id            TEXT PRIMARY KEY,
    finding_id    TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    task_id       TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    outcome       TEXT NOT NULL,               -- reproduced | fixed | inconclusive | running | error
    note          TEXT NOT NULL DEFAULT '',
    command_ids   TEXT NOT NULL DEFAULT '[]',  -- JSON array of fresh command ids
    evidence_ids  TEXT NOT NULL DEFAULT '[]',  -- JSON array of fresh evidence ids
    by            TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMP NOT NULL,
    finished_at   TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_retests_finding ON finding_retests(finding_id);

-- Exploration coverage frontier: concrete surfaces to probe, tagged by phase,
-- tracked from pending -> active -> covered/skipped so progress and gaps show.
CREATE TABLE IF NOT EXISTS coverage_items (
    id          TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    label       TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'pending',
    note        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMP NOT NULL,
    updated_at  TIMESTAMP NOT NULL,
    UNIQUE(task_id, label)
);
CREATE INDEX IF NOT EXISTS idx_coverage_task ON coverage_items(task_id);

-- Operator side-questions: the agent pauses to ask the operator something
-- (beyond an approval gate); the answer is injected back on resume.
CREATE TABLE IF NOT EXISTS questions (
    id           TEXT PRIMARY KEY,
    task_id      TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    prompt       TEXT NOT NULL,
    answer       TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL DEFAULT 'pending',
    answered_by  TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMP NOT NULL,
    answered_at  TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_questions_task ON questions(task_id);

-- Agent profiles: reusable worker personas (role + instructions + default
-- skills) the planner can dispatch workers under. Operator-editable data.
CREATE TABLE IF NOT EXISTS agents (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    role         TEXT NOT NULL DEFAULT '',
    instructions TEXT NOT NULL DEFAULT '',
    skills       TEXT NOT NULL DEFAULT '[]',
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   TIMESTAMP NOT NULL,
    updated_at   TIMESTAMP NOT NULL
);

-- Lessons: reusable knowledge distilled from runs and recalled into future
-- prompts (HUITZ's lightweight cross-run self-improvement memory).
CREATE TABLE IF NOT EXISTS lessons (
    id          TEXT PRIMARY KEY,
    scope       TEXT NOT NULL DEFAULT 'generic',
    kind        TEXT NOT NULL DEFAULT 'tip',
    text        TEXT NOT NULL,
    source      TEXT NOT NULL DEFAULT '',
    uses        INTEGER NOT NULL DEFAULT 0,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TIMESTAMP NOT NULL,
    updated_at  TIMESTAMP NOT NULL,
    UNIQUE(scope, text)
);
CREATE INDEX IF NOT EXISTS idx_lessons_scope ON lessons(scope);

-- OOB tokens: unique correlation handles planted in blind payloads, each with
-- the reason it tests. A callback to the OOB webhook is matched back by token.
CREATE TABLE IF NOT EXISTS oob_tokens (
    token       TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL,
    company_id  TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oob_tokens_task ON oob_tokens(task_id);

-- OOB interactions: inbound callbacks a target made to the OOB webhook. Each is
-- proof of an out-of-band vulnerability, bound to its token/task and to the
-- evidence-ledger record that preserves the raw request.
CREATE TABLE IF NOT EXISTS oob_interactions (
    id           TEXT PRIMARY KEY,
    token        TEXT NOT NULL,
    task_id      TEXT NOT NULL,
    proto        TEXT NOT NULL DEFAULT 'http',
    method       TEXT NOT NULL DEFAULT '',
    path         TEXT NOT NULL DEFAULT '',
    remote_addr  TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    body_sha256  TEXT NOT NULL DEFAULT '',
    evidence_id  TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oob_interactions_task ON oob_interactions(task_id);
CREATE INDEX IF NOT EXISTS idx_oob_interactions_token ON oob_interactions(token);

-- Settings: small runtime key/value store for web-configurable options that
-- override startup environment config (currently the LLM profile). Values are
-- JSON blobs; secrets (e.g. the LLM API key) live here on the local host only.
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

-- Operator directives: free-form steering messages sent to a running task and
-- injected into the agent's context on its next turn (a chat to redirect it).
CREATE TABLE IF NOT EXISTS directives (
    id         TEXT PRIMARY KEY,
    task_id    TEXT NOT NULL,
    text       TEXT NOT NULL,
    by         TEXT NOT NULL DEFAULT '',
    consumed   INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_directives_task ON directives(task_id);

-- Phase transitions: the agent's reasoning for advancing the methodology and the
-- plan for the next phase. Edges of the decision graph between phases.
CREATE TABLE IF NOT EXISTS phase_transitions (
    id         TEXT PRIMARY KEY,
    task_id    TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    from_phase TEXT NOT NULL DEFAULT '',
    to_phase   TEXT NOT NULL,
    rationale  TEXT NOT NULL DEFAULT '',
    plan       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_phase_transitions_task ON phase_transitions(task_id);

-- Conclusions ("truths"): validated facts the agent derived from gathered
-- information, carried across phases and into the report.
CREATE TABLE IF NOT EXISTS conclusions (
    id         TEXT PRIMARY KEY,
    task_id    TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    company_id TEXT NOT NULL DEFAULT '',
    phase      TEXT NOT NULL DEFAULT '',
    statement  TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT '',
    basis      TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_conclusions_task ON conclusions(task_id);
CREATE INDEX IF NOT EXISTS idx_conclusions_company ON conclusions(company_id);

-- Dead ends: command primitives that died deterministically in a task, so the
-- agent does not re-run them (anti-loop, persists across workers and resume).
CREATE TABLE IF NOT EXISTS dead_ends (
    id         TEXT PRIMARY KEY,
    task_id    TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    key        TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    hits       INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    UNIQUE(task_id, key)
);
CREATE INDEX IF NOT EXISTS idx_deadends_task ON dead_ends(task_id);

-- Loot: intelligence harvested from a compromised target (credentials, tokens,
-- critical paths, logs, system info). Scope-bound engagement data, never
-- exfiltrated. Deduped per task by (kind, value).
CREATE TABLE IF NOT EXISTS loot (
    id         TEXT PRIMARY KEY,
    task_id    TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    company_id TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL DEFAULT '',
    value      TEXT NOT NULL,
    source     TEXT NOT NULL DEFAULT '',
    notes      TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL,
    UNIQUE(task_id, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_loot_task ON loot(task_id);
CREATE INDEX IF NOT EXISTS idx_loot_company ON loot(company_id);

-- Attack chain: the ordered steps of an exploitation scenario (e.g. LFI → read
-- config → upload webshell → RCE). Lets the brain model and the UI show the
-- adversary's path, not just isolated findings. Deduped per task by step label.
CREATE TABLE IF NOT EXISTS chain_steps (
    id         TEXT PRIMARY KEY,
    task_id    TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    company_id TEXT NOT NULL DEFAULT '',
    seq        INTEGER NOT NULL DEFAULT 0,
    label      TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'planned',
    detail     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    UNIQUE(task_id, label)
);
CREATE INDEX IF NOT EXISTS idx_chain_task ON chain_steps(task_id);

-- Per-user API keys for the HTTP API. Only the SHA-256 of the key is stored; the
-- raw key is shown once at creation. A request authenticated with a member's key
-- gets that member's role and ownership scope.
CREATE TABLE IF NOT EXISTS api_keys (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL DEFAULT '',
    prefix       TEXT NOT NULL DEFAULT '',
    hash         TEXT NOT NULL UNIQUE,
    revoked      INTEGER NOT NULL DEFAULT 0,
    created_at   TIMESTAMP NOT NULL,
    last_used_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_apikeys_user ON api_keys(user_id);
