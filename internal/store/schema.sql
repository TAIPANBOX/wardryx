CREATE TABLE IF NOT EXISTS approvals (
    approval_id  TEXT PRIMARY KEY,
    agent_id     TEXT NOT NULL,
    run_id       TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at   TIMESTAMPTZ,
    decided_by   TEXT,
    decision     TEXT,
    context_json JSONB NOT NULL DEFAULT '{}'::jsonb
);

-- Additive migration style, matching Idryx's internal/graph/schema.sql: every
-- change is an IF NOT EXISTS create or an ADD COLUMN IF NOT EXISTS, so an
-- existing database upgrades in place and re-applying this file is always a
-- no-op.
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS agent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS run_id TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS context_json JSONB NOT NULL DEFAULT '{}'::jsonb;
-- The display text a decision was sent with, kept apart from decided_by, which
-- names the key that decided (F-012 of the 2026-10-17 review). NULL on every
-- row decided before the column existed, and when no text was sent.
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS decided_by_label TEXT;

-- The question a held tool call puts to a person (approval.PendingKey), which keeps a
-- repeated call to one pending row (CLAUDE.md invariant 48). A column of its own
-- rather than an expression over context_json: a database may already hold
-- identical pending rows, and an index over them would fail at this line, which is
-- a process that does not start. Every existing row is NULL here, and NULL is
-- outside the index, so this upgrades in place. A decided row leaves the index, so
-- the same call held after a person answered is a new row.
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS pending_key TEXT;

CREATE INDEX IF NOT EXISTS approvals_agent_id ON approvals (agent_id);
CREATE INDEX IF NOT EXISTS approvals_requested_at ON approvals (requested_at);
CREATE UNIQUE INDEX IF NOT EXISTS approvals_pending_call
    ON approvals (agent_id, run_id, pending_key)
    WHERE decision IS NULL AND pending_key IS NOT NULL;
-- What the unanswered-approval sweep reads, and the per-agent count beside it.
CREATE INDEX IF NOT EXISTS approvals_pending ON approvals (agent_id, requested_at)
    WHERE decision IS NULL;

-- WARDRYX_APPROVAL_SINGLE_USE redemption tracking. A v2 approval_token's
-- claims do not carry its originating approval_id (see
-- internal/approval.Keys.Redeem), so a redemption cannot be recorded as a
-- redeemed_at column on the approvals row it came from: /v1/decide never
-- sees that row, only the token. Instead each redemption claims a row here,
-- keyed by a sha256 hex digest of the token string, and for a v3 token also by
-- "v3:" plus the approval id its signed claims name; Store.TryRedeem is an
-- INSERT .. ON CONFLICT DO NOTHING, so the first claim for a given key
-- inserts a row (redeemed_at defaults to now()) and every later claim for
-- the same key affects zero rows -- the atomic check-and-set single-use
-- mode needs, enforced by Postgres itself rather than by a client-side lock.
CREATE TABLE IF NOT EXISTS approval_redemptions (
    redemption_key TEXT PRIMARY KEY,
    redeemed_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Who cancelled, on a slot a cancellation claimed (POST /v1/approvals/{id}/cancel-grant);
-- NULL on a use. The claim and this are one write, so a cancelled grant never reads as a
-- call that was opened.
ALTER TABLE approval_redemptions ADD COLUMN IF NOT EXISTS cancelled_by TEXT;

-- The record of accepted DPoP proofs, one row per proof, shared by every
-- wardryx on this database (CLAUDE.md invariant 44). proof_key is the digest
-- internal/agenttoken computes, never what the client wrote. expires_at is when
-- the longest proof window from the proof's iat closes. No index on it: a row is
-- written once per proof on the decide path and read back by a purge a minute
-- apart, and an index would cost every write to save that one scan.
CREATE TABLE IF NOT EXISTS agent_proof_replays (
    proof_key  TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

-- Policy-as-code documents written through the admin policy API
-- (internal/api's POST/PUT/DELETE /v1/policies), so an API-managed policy
-- survives a restart the way -policy's file-based rules always did.
-- policy_json stores one policy.Policy (JSON-tagged, see internal/policy),
-- keyed by an operator-assigned id, not the policy's own Name (which need
-- not be unique or URL-safe). A write here does not by itself change what
-- internal/pdp's Engine decides against -- internal/api recompiles the
-- full set via policy.Compile and calls Engine.SetPolicies after every
-- successful write, so a partially-applied policy is never live.
CREATE TABLE IF NOT EXISTS policies (
    policy_id   TEXT PRIMARY KEY,
    policy_json JSONB NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS policies_updated_at ON policies (updated_at);

-- What a person deciding a held tool call is shown of its arguments, sealed to
-- the console's preview key (CLAUDE.md invariant 51): ciphertext only, never the
-- arguments and never the preview in the clear. A row lives until the hold is
-- decided, when DecideApproval deletes it in the same transaction, or until
-- expires_at, after which it is never served and a purge removes it. The hold
-- records only the preview's digest (pvd) and ruleset, in context_json.
CREATE TABLE IF NOT EXISTS approval_previews (
    approval_id TEXT PRIMARY KEY,
    org         TEXT NOT NULL DEFAULT '',
    sealed      BYTEA NOT NULL,
    pvd         TEXT NOT NULL,
    ruleset     TEXT NOT NULL,
    suite       TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL
);

-- A granted approval kept for delivery at the retry of its call (CLAUDE.md invariant
-- 59). token is the signed approval token, a live credential for at most ten minutes:
-- it is set to NULL when it is used at the retry or cancelled, and by a purge within a
-- minute of its expiry or of a use by hand. It opens one call, for the agent and run
-- it names, through an enforcement point key that speaks for that agent. The row
-- itself stays a day more and says what became of the grant.
--
-- grant_key names the call (approval.GrantKey). redemption_key is the slot of
-- approval_redemptions a use of this token claims. state is NULL until the grant is
-- redeemed at the retry or cancelled. A build from before this table ignores it: after
-- a rollback, DELETE FROM approval_grants drops tokens nothing would purge.
CREATE TABLE IF NOT EXISTS approval_grants (
    approval_id    TEXT PRIMARY KEY,
    grant_key      TEXT NOT NULL,
    token          TEXT,
    redemption_key TEXT NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    state          TEXT,
    settled_at     TIMESTAMPTZ,
    settled_by     TEXT
);

CREATE INDEX IF NOT EXISTS approval_grants_waiting ON approval_grants (grant_key)
    WHERE token IS NOT NULL;
