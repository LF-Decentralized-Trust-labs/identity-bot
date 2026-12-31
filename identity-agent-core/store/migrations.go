package store

import (
	"database/sql"
	"fmt"
	"log"
	"strings"

	"identity-agent-core/actions"
)

// identityMigrations defines the schema evolution for identity.db (Identity Core domain).
// Follow the same versioned migration pattern as activitylog/migrations.go.
var identityMigrations = []struct {
	Version     int
	Description string
	SQL         string
}{
	{
		Version:     1,
		Description: "Initial Identity Core schema",
		SQL: `
CREATE TABLE IF NOT EXISTS identity (
    aid              TEXT NOT NULL,
    public_key       TEXT NOT NULL,
    next_key_digest  TEXT NOT NULL,
    created          TEXT NOT NULL,
    event_count      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS kel (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    aid              TEXT NOT NULL,
    seq_num          INTEGER NOT NULL,
    event_type       TEXT NOT NULL,
    event_json       TEXT NOT NULL,
    public_key       TEXT NOT NULL,
    next_key_digest  TEXT NOT NULL,
    timestamp        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_kel_aid ON kel(aid);
CREATE INDEX IF NOT EXISTS idx_kel_seq ON kel(aid, seq_num);

CREATE TABLE IF NOT EXISTS contacts (
    aid              TEXT PRIMARY KEY,
    alias            TEXT NOT NULL DEFAULT '',
    public_key       TEXT NOT NULL DEFAULT '',
    oobi_url         TEXT NOT NULL DEFAULT '',
    verified         INTEGER NOT NULL DEFAULT 0,
    discovered_at    TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT '',
    role             TEXT NOT NULL DEFAULT '',
    jcard_json       TEXT NOT NULL DEFAULT '',
    photo            TEXT NOT NULL DEFAULT '',
    updated_at       TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_contacts_status ON contacts(status);

CREATE TABLE IF NOT EXISTS pending_requests (
    aid              TEXT PRIMARY KEY,
    alias            TEXT NOT NULL DEFAULT '',
    public_key       TEXT NOT NULL DEFAULT '',
    oobi_url         TEXT NOT NULL DEFAULT '',
    received_at      TEXT NOT NULL DEFAULT '',
    expires_at       TEXT NOT NULL DEFAULT '',
    error_reason     TEXT NOT NULL DEFAULT '',
    jcard_json       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS profile (
    full_name        TEXT NOT NULL DEFAULT '',
    family_name      TEXT NOT NULL DEFAULT '',
    given_name       TEXT NOT NULL DEFAULT '',
    org              TEXT NOT NULL DEFAULT '',
    title            TEXT NOT NULL DEFAULT '',
    email            TEXT NOT NULL DEFAULT '',
    tel              TEXT NOT NULL DEFAULT '',
    note             TEXT NOT NULL DEFAULT '',
    photo            TEXT NOT NULL DEFAULT '',
    uid              TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS settings (
    tunnel_provider          TEXT NOT NULL DEFAULT '',
    ngrok_auth_token         TEXT NOT NULL DEFAULT '',
    cloudflare_tunnel_token  TEXT NOT NULL DEFAULT '',
    tunnel_domain            TEXT NOT NULL DEFAULT '',
    tunnel_extension         TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS endpoint (
    url              TEXT NOT NULL DEFAULT '',
    source           TEXT NOT NULL DEFAULT '',
    updated_at       TEXT NOT NULL DEFAULT ''
);
`,
	},
	{
		Version:     2,
		Description: "Add contact_kels table and cesr_signature column to kel",
		SQL: `
ALTER TABLE kel ADD COLUMN cesr_signature TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS contact_kels (
    aid                TEXT PRIMARY KEY,
    kel_json           TEXT NOT NULL DEFAULT '[]',
    kel_verified       INTEGER NOT NULL DEFAULT 0,
    current_public_key TEXT NOT NULL DEFAULT '',
    events_validated   INTEGER NOT NULL DEFAULT 0,
    validation_errors  TEXT NOT NULL DEFAULT '[]',
    validated_at       TEXT NOT NULL DEFAULT ''
);
`,
	},
	{
		Version:     3,
		Description: "Add credentials table for ACDC credential issuance",
		SQL: `
CREATE TABLE IF NOT EXISTS credentials (
    said           TEXT PRIMARY KEY,
    issuer_aid     TEXT NOT NULL DEFAULT '',
    holder_aid     TEXT NOT NULL DEFAULT '',
    schema_said    TEXT NOT NULL DEFAULT '',
    acdc_json      TEXT NOT NULL DEFAULT '',
    ixn_said       TEXT NOT NULL DEFAULT '',
    cesr_signature TEXT NOT NULL DEFAULT '',
    issued_at      TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'issued'
);

CREATE INDEX IF NOT EXISTS idx_credentials_issuer ON credentials(issuer_aid);
CREATE INDEX IF NOT EXISTS idx_credentials_holder ON credentials(holder_aid);
`,
	},
	{
		Version:     4,
		Description: "Add presentations table for verifiable credential presentations",
		SQL: `
CREATE TABLE IF NOT EXISTS presentations (
    said                   TEXT PRIMARY KEY,
    credential_said        TEXT NOT NULL DEFAULT '',
    holder_aid             TEXT NOT NULL DEFAULT '',
    issuer_aid             TEXT NOT NULL DEFAULT '',
    presentation_json_b64  TEXT NOT NULL DEFAULT '',
    cesr_signature         TEXT NOT NULL DEFAULT '',
    created_at             TEXT NOT NULL DEFAULT '',
    status                 TEXT NOT NULL DEFAULT 'created'
);

CREATE INDEX IF NOT EXISTS idx_presentations_credential ON presentations(credential_said);
CREATE INDEX IF NOT EXISTS idx_presentations_holder ON presentations(holder_aid);
`,
	},
	{
		Version:     5,
		Description: "Add witness_receipts table for KERL phase 7",
		SQL: `
CREATE TABLE IF NOT EXISTS witness_receipts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_said      TEXT NOT NULL,
    witness_aid     TEXT NOT NULL,
    cesr_signature  TEXT NOT NULL,
    received_at     TEXT NOT NULL DEFAULT '',
    UNIQUE(event_said, witness_aid)
);

CREATE INDEX IF NOT EXISTS idx_witness_receipts_event ON witness_receipts(event_said);
`,
	},
	{
		Version:     6,
		Description: "Contacts: replace role/trusted with contact_type/is_witness; add tasks table",
		SQL: `
DROP TABLE IF EXISTS contacts;
CREATE TABLE contacts (
    aid           TEXT PRIMARY KEY,
    alias         TEXT NOT NULL DEFAULT '',
    public_key    TEXT NOT NULL DEFAULT '',
    oobi_url      TEXT NOT NULL DEFAULT '',
    verified      INTEGER NOT NULL DEFAULT 0,
    discovered_at TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT '',
    contact_type  TEXT NOT NULL DEFAULT 'general',
    is_witness    INTEGER NOT NULL DEFAULT 0,
    jcard_json    TEXT NOT NULL DEFAULT '',
    photo         TEXT NOT NULL DEFAULT '',
    updated_at    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_contacts_status ON contacts(status);
CREATE INDEX IF NOT EXISTS idx_contacts_type ON contacts(contact_type);

CREATE TABLE IF NOT EXISTS tasks (
    id          TEXT PRIMARY KEY,
    type        TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'pending',
    contact_aid TEXT NOT NULL DEFAULT '',
    progress    INTEGER NOT NULL DEFAULT 0,
    detail      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
`,
	},
	{
		Version:     7,
		Description: "Add share_actions table with default engagement actions",
		SQL: `
CREATE TABLE IF NOT EXISTS share_actions (
    id          TEXT PRIMARY KEY,
    action_key  TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL DEFAULT '',
    subtitle    TEXT NOT NULL DEFAULT '',
    icon        TEXT NOT NULL DEFAULT '',
    is_enabled  INTEGER NOT NULL DEFAULT 1,
    sort_order  INTEGER NOT NULL DEFAULT 0,
    updated_at  TEXT NOT NULL DEFAULT ''
);

INSERT OR IGNORE INTO share_actions (id, action_key, name, subtitle, icon, is_enabled, sort_order, updated_at) VALUES
    ('sa-add-contact',      'add_contact',      'Add Contact',      'Generate a shareable link so others can add you as a contact', 'person_add_outlined', 1, 1, datetime('now')),
    ('sa-show-id',          'show_id',          'Show ID',          'Display your identity QR code',                               'badge_outlined',      0, 2, datetime('now')),
    ('sa-request-payment',  'request_payment',  'Request Payment',  'Send a payment request to a contact',                        'payment_outlined',    0, 3, datetime('now')),
    ('sa-share-file',       'share_file',       'Share a File',     'Send an encrypted file to a contact',                        'attach_file',         0, 4, datetime('now')),
    ('sa-credential-request', 'credential_request', 'Credential Request', 'Present a verifiable credential', 'verified_outlined', 0, 5, datetime('now'));
`,
	},
	{
		Version:     8,
		Description: "Add guardianships table",
		SQL: `
CREATE TABLE IF NOT EXISTS guardianships (
    id                    TEXT PRIMARY KEY,
    type                  TEXT NOT NULL DEFAULT '',
    guardian_aid          TEXT NOT NULL DEFAULT '',
    dependent_aid         TEXT NOT NULL DEFAULT '',
    dependent_name        TEXT NOT NULL DEFAULT '',
    delegated_aid_prefix  TEXT NOT NULL DEFAULT '',
    status                TEXT NOT NULL DEFAULT 'active',
    hosting_type          TEXT NOT NULL DEFAULT '',
    hosting_url           TEXT NOT NULL DEFAULT '',
    created_at            TEXT NOT NULL DEFAULT '',
    updated_at            TEXT NOT NULL DEFAULT '',
    emancipation_json     TEXT NOT NULL DEFAULT '{}',
    co_guardians_json     TEXT NOT NULL DEFAULT '[]',
    multisig_threshold    INTEGER NOT NULL DEFAULT 0,
    metadata_json         TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_guardianships_guardian ON guardianships(guardian_aid);
CREATE INDEX IF NOT EXISTS idx_guardianships_dependent ON guardianships(dependent_aid);
CREATE INDEX IF NOT EXISTS idx_guardianships_status ON guardianships(status);
`,
	},
	{
		Version:     9,
		Description: "Credentials: add multi-format columns; add credential_schemas table",
		SQL: `
ALTER TABLE credentials ADD COLUMN format          TEXT NOT NULL DEFAULT 'acdc';
ALTER TABLE credentials ADD COLUMN credential_type TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN issuer_name     TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN issuer_logo_url TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN expiry_date     TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN raw_json        TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS credential_schemas (
    said        TEXT PRIMARY KEY,
    schema_json TEXT NOT NULL DEFAULT '',
    fetched_at  TEXT NOT NULL DEFAULT ''
);
`,
	},
	{
		Version:     10,
		Description: "Guardianship: add credential_said column for chain-of-trust linkage",
		SQL: `
ALTER TABLE guardianships ADD COLUMN credential_said TEXT NOT NULL DEFAULT '';
`,
	},
	{
		Version:     11,
		Description: "Add service_providers table",
		SQL: `
CREATE TABLE IF NOT EXISTS service_providers (
    id                 TEXT PRIMARY KEY,
    provider_name      TEXT NOT NULL DEFAULT '',
    provider_aid       TEXT NOT NULL DEFAULT '',
    category           TEXT NOT NULL DEFAULT '',
    display_name       TEXT NOT NULL DEFAULT '',
    endpoint_url       TEXT NOT NULL DEFAULT '',
    status             TEXT NOT NULL DEFAULT 'available',
    health             TEXT NOT NULL DEFAULT 'unknown',
    health_checked_at  TEXT NOT NULL DEFAULT '',
    company_hq         TEXT NOT NULL DEFAULT '',
    server_region      TEXT NOT NULL DEFAULT '',
    identity_level     INTEGER NOT NULL DEFAULT 0,
    grape_score        INTEGER NOT NULL DEFAULT 0,
    capabilities_json  TEXT NOT NULL DEFAULT '[]',
    terms_url          TEXT NOT NULL DEFAULT '',
    terms_accepted_at  TEXT NOT NULL DEFAULT '',
    terms_version      TEXT NOT NULL DEFAULT '',
    connected_at       TEXT NOT NULL DEFAULT '',
    configuration_json TEXT NOT NULL DEFAULT '{}',
    is_default         INTEGER NOT NULL DEFAULT 0,
    source             TEXT NOT NULL DEFAULT 'manual',
    created_at         TEXT NOT NULL DEFAULT '',
    updated_at         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_service_providers_category ON service_providers(category);
CREATE INDEX IF NOT EXISTS idx_service_providers_status ON service_providers(status);

INSERT OR IGNORE INTO service_providers (id, provider_name, provider_aid, category, display_name, endpoint_url, status, health, company_hq, server_region, identity_level, grape_score, capabilities_json, terms_url, is_default, source, created_at, updated_at) VALUES
    ('sp-grapeid-infra',   'Grape ID', '', 'infrastructure', 'Grape ID Infrastructure', 'https://grapeid.org/api/infrastructure', 'available', 'unknown', 'United States', 'US-West', 0, 0, '["host_instance","tee_enclave","auto_provision"]',       'https://grapeid.org/terms', 1, 'builtin', datetime('now'), datetime('now')),
    ('sp-grapeid-witness', 'Grape ID', '', 'witness',        'Grape ID Witness',        'https://keri.grapeid.org',               'available', 'unknown', 'United States', 'US-West', 0, 0, '["witness_events","store_kel_replica","serve_kel"]',     'https://grapeid.org/terms', 1, 'builtin', datetime('now'), datetime('now')),
    ('sp-grapeid-hsm',     'Grape ID', '', 'cloud_hsm',      'Grape ID Cloud HSM',      'https://grapeid.org/api/hsm',            'available', 'unknown', 'United States', 'US-West', 0, 0, '["key_storage","sign_operations","seal_unseal"]',        'https://grapeid.org/terms', 1, 'builtin', datetime('now'), datetime('now')),
    ('sp-grapeid-tunnel',  'Grape ID', '', 'tunneling',       'Grape ID Tunnel',         'https://grapeid.org/api/tunnel',          'available', 'unknown', 'United States', 'US-West', 0, 0, '["tunnel_chisel","custom_domain"]',                      'https://grapeid.org/terms', 1, 'builtin', datetime('now'), datetime('now'));
`,
	},
	{
		Version:     12,
		Description: "KERI Watchers: kel_first_seen, duplicity_alerts, watcher config",
		SQL: `
CREATE TABLE IF NOT EXISTS kel_first_seen (
    aid                TEXT     NOT NULL,
    sequence_num       INTEGER  NOT NULL,
    kel_digest         TEXT     NOT NULL,
    first_seen_at      TEXT     NOT NULL,
    last_confirmed_at  TEXT     NOT NULL,
    seen_count         INTEGER  DEFAULT 1,
    source_type        TEXT     NOT NULL,
    source_url         TEXT,
    PRIMARY KEY (aid, sequence_num)
);
CREATE INDEX IF NOT EXISTS idx_kel_first_seen_aid ON kel_first_seen(aid);

CREATE TABLE IF NOT EXISTS duplicity_alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    aid             TEXT     NOT NULL,
    sequence_num    INTEGER  NOT NULL,
    our_digest      TEXT     NOT NULL,
    their_digest    TEXT     NOT NULL,
    source_url      TEXT,
    detected_at     TEXT     NOT NULL,
    resolved        INTEGER  DEFAULT 0,
    resolution_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_duplicity_alerts_aid ON duplicity_alerts(aid);

CREATE TABLE IF NOT EXISTS watcher_opt_out (
    aid TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS watcher_config (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

INSERT OR IGNORE INTO watcher_config (key, value) VALUES
    ('default_l2_url', 'https://watcher.grapeid.org/public/kel-digest'),
    ('watcher_hints', '[]');
`,
	},
	{
		Version:     13,
		Description: "KERI Witnesses: pool meta, KEL replicas, finalization",
		SQL: `
ALTER TABLE contacts ADD COLUMN contact_source TEXT NOT NULL DEFAULT 'manual';

CREATE TABLE IF NOT EXISTS witness_contact_meta (
    contact_aid       TEXT PRIMARY KEY,
    backend_type      TEXT NOT NULL DEFAULT '',
    witness_status    TEXT NOT NULL DEFAULT 'online',
    offline_count     INTEGER NOT NULL DEFAULT 0,
    is_mutual         INTEGER NOT NULL DEFAULT 0,
    is_commercial     INTEGER NOT NULL DEFAULT 0,
    enrolled_at       TEXT NOT NULL DEFAULT '',
    last_receipt_at   TEXT NOT NULL DEFAULT '',
    last_health_check TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS witness_kel_events (
    signer_aid    TEXT NOT NULL,
    sequence_num  INTEGER NOT NULL,
    event_json    TEXT NOT NULL,
    event_said    TEXT NOT NULL DEFAULT '',
    stored_at     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (signer_aid, sequence_num)
);

CREATE TABLE IF NOT EXISTS witness_receipts_issued (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    signer_aid      TEXT NOT NULL,
    event_said      TEXT NOT NULL,
    sequence_num    INTEGER NOT NULL,
    witness_aid     TEXT NOT NULL,
    receipt_json    TEXT NOT NULL,
    cesr_signature  TEXT NOT NULL DEFAULT '',
    issued_at       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS witness_finalization (
    event_said     TEXT PRIMARY KEY,
    signer_aid     TEXT NOT NULL,
    sequence_num   INTEGER NOT NULL,
    state          TEXT NOT NULL,
    receipt_count  INTEGER NOT NULL DEFAULT 0,
    threshold      INTEGER NOT NULL,
    started_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS witness_config (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS witness_self_heal_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    contact_aid  TEXT NOT NULL,
    attempted_at TEXT NOT NULL
);

INSERT OR IGNORE INTO witness_config (key, value) VALUES
    ('threshold', '5'),
    ('max_witnesses', '9'),
    ('target_contacts', '7'),
    ('backend_type', 'desktop');
`,
	},
	{
		Version:     14,
		Description: "URL relay allocations",
		SQL: `
CREATE TABLE IF NOT EXISTS relay_allocations (
    raid              TEXT PRIMARY KEY,
    public_url        TEXT NOT NULL,
    public_hostname   TEXT NOT NULL,
    allocation_token  TEXT NOT NULL,
    relay_provider    TEXT NOT NULL DEFAULT '',
    enrollment_aid    TEXT NOT NULL DEFAULT '',
    created_at        TEXT NOT NULL DEFAULT ''
);
`,
	},
	{
		Version:     15,
		Description: "witness mutual enrollment: witnessing_for direction flag",
		SQL: `
ALTER TABLE witness_contact_meta ADD COLUMN witnessing_for INTEGER NOT NULL DEFAULT 0;
`,
	},
	{
		Version:     16,
		Description: "Contacts two-axis model + relationship_aid: add contact_category, relationship_aid; backfill from legacy contact_type; drop coworker",
		SQL: `
ALTER TABLE contacts ADD COLUMN contact_category TEXT NOT NULL DEFAULT '';
ALTER TABLE contacts ADD COLUMN relationship_aid TEXT NOT NULL DEFAULT '';
-- Backfill: legacy contact_type values become category (coworker -> professional per model cleanup)
UPDATE contacts SET contact_category = CASE
	WHEN contact_type = 'coworker' THEN 'professional'
	WHEN contact_type IN ('general','trusted','professional','transactional') THEN contact_type
	ELSE 'general'
END WHERE contact_category = '' OR contact_category IS NULL;
-- Ensure source has sane default if missing (added in prior migration as 'manual')
UPDATE contacts SET contact_source = 'manual' WHERE contact_source = '' OR contact_source IS NULL;
-- relationship_aid left empty here; generated on-demand or at next contact use (standalone icp)
CREATE INDEX IF NOT EXISTS idx_contacts_category ON contacts(contact_category);
`,
	},
	{
		Version:     17,
		Description: "Add relationship_seed_b64 column for per-contact P-AID seeds (to support real engine-backed signing)",
		SQL: `
ALTER TABLE contacts ADD COLUMN relationship_seed_b64 TEXT NOT NULL DEFAULT '';
`,
	},
	{
		Version:     18,
		Description: "Add stable relationship_index column for HD pairwise key derivation (monotonic, persisted at creation for root+index recovery)",
		SQL: `
ALTER TABLE contacts ADD COLUMN relationship_index INTEGER NOT NULL DEFAULT 0;
-- Backfill sequential indices for any pre-existing contacts (order by discovery/aid)
WITH ordered AS (
  SELECT aid, (ROW_NUMBER() OVER (ORDER BY discovered_at, aid) - 1) AS idx
  FROM contacts
)
UPDATE contacts SET relationship_index = (SELECT idx FROM ordered o WHERE o.aid = contacts.aid)
WHERE relationship_index = 0;
`,
	},
	{
		Version:     19,
		Description: "Add relationship_counters table for true monotonic never-reused high-water-mark indices (survives deletes, separate namespaces for contacts vs login)",
		SQL: `
CREATE TABLE IF NOT EXISTS relationship_counters (
    namespace  TEXT PRIMARY KEY,
    next_index INTEGER NOT NULL DEFAULT 1
);
INSERT OR IGNORE INTO relationship_counters (namespace, next_index) VALUES ('contacts', 1);
INSERT OR IGNORE INTO relationship_counters (namespace, next_index) VALUES ('login', 1000001);
-- ensure counters are at least one past any backfilled indices
UPDATE relationship_counters SET next_index = (
  SELECT MAX(next_index, (SELECT COALESCE(MAX(relationship_index), 0) + 1 FROM contacts))
) WHERE namespace = 'contacts';
`,
	},
	{
		Version:     20,
		Description: "Profile: add organization fields (entity_type, org_name, org_type, jurisdiction) — previously accepted by the API but silently dropped",
		SQL: `
ALTER TABLE profile ADD COLUMN entity_type  TEXT NOT NULL DEFAULT '';
ALTER TABLE profile ADD COLUMN org_name     TEXT NOT NULL DEFAULT '';
ALTER TABLE profile ADD COLUMN org_type     TEXT NOT NULL DEFAULT '';
ALTER TABLE profile ADD COLUMN jurisdiction TEXT NOT NULL DEFAULT '';
`,
	},
	{
		Version:     21,
		Description: "Credential registries (TEL): credential_registries table + registry_said/iss_said on credentials for cryptographic revocation",
		SQL: `
CREATE TABLE IF NOT EXISTS credential_registries (
    registry_said TEXT PRIMARY KEY,
    issuer_aid    TEXT NOT NULL,
    vcp_json      TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_registry_issuer ON credential_registries(issuer_aid);
ALTER TABLE credentials ADD COLUMN registry_said TEXT NOT NULL DEFAULT '';
ALTER TABLE credentials ADD COLUMN iss_said      TEXT NOT NULL DEFAULT '';
`,
	},
	{
		Version:     22,
		Description: "Endpoint records: signed statements of where an identity currently is, held by its witnesses so a counterparty holding a dead address has somewhere stable to ask",
		SQL: `
CREATE TABLE IF NOT EXISTS endpoint_records (
    said        TEXT PRIMARY KEY,
    cid         TEXT NOT NULL,
    eid         TEXT NOT NULL DEFAULT '',
    role        TEXT NOT NULL DEFAULT '',
    scheme      TEXT NOT NULL DEFAULT '',
    url         TEXT NOT NULL DEFAULT '',
    route       TEXT NOT NULL,
    record_json TEXT NOT NULL,
    signature   TEXT NOT NULL DEFAULT '',
    stamp       TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL DEFAULT ''
);
-- Lookups are always "where is this identity now", so the controller leads.
CREATE INDEX IF NOT EXISTS idx_endpoint_cid ON endpoint_records(cid, route);
`,
	},
	{
		Version:     23,
		Description: "Drop an internal contract name that was leaking into a user-visible label",
		SQL: `
-- This subtitle is shown to people. It carried an internal identifier that
-- means nothing outside our own planning documents, so it said less than the
-- same sentence without it. Fixed in the seed too, for databases created after
-- this; the update is for those created before.
UPDATE share_actions
   SET subtitle = 'Present a verifiable credential'
 WHERE action_key = 'credential_request'
   AND subtitle LIKE '%SEAM-7%';
`,
	},
	{
		Version:     24,
		Description: "Signing requests: things only the device holding the keys can sign, waiting for it to be opened",
		SQL: `
CREATE TABLE IF NOT EXISTS signing_requests (
    id               TEXT PRIMARY KEY,
    aid              TEXT NOT NULL,
    kind             TEXT NOT NULL,
    summary          TEXT NOT NULL DEFAULT '',
    detail           TEXT NOT NULL DEFAULT '',
    payload_b64      TEXT NOT NULL,
    -- How this is put to the person: consent | notify | automatic.
    -- Not a boolean, because "must decide", "just tap" and "do not ask at all"
    -- are three different things and collapsing any two loses the distinction
    -- that matters.
    presentation     TEXT NOT NULL DEFAULT 'notify',
    status           TEXT NOT NULL DEFAULT 'pending',
    signature        TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL DEFAULT '',
    resolved_at      TEXT NOT NULL DEFAULT '',
    expires_at       TEXT NOT NULL DEFAULT ''
);
-- The only question asked of this table is "what is still waiting", oldest
-- first, so that is what is indexed.
CREATE INDEX IF NOT EXISTS idx_signing_pending ON signing_requests(status, created_at);
`},
	{
		Version:     25,
		Description: "Notifications: things another agent told this one, waiting to be read",
		SQL: `
CREATE TABLE IF NOT EXISTS notifications (
    id           TEXT PRIMARY KEY,
    -- Who said it, and which of our identifiers they said it to. Both are the
    -- authenticated envelope headers, never a field from inside the message: a
    -- sender that could name itself could impersonate anyone.
    from_aid     TEXT NOT NULL DEFAULT '',
    to_aid       TEXT NOT NULL DEFAULT '',
    -- What sort of thing this is, in the sender's vocabulary. The core does not
    -- interpret it; it exists so a client can group and filter.
    kind         TEXT NOT NULL DEFAULT '',
    -- info | warning | critical. How loudly to say it, decided by the sender
    -- because only the sender knows whether this is a receipt or a deadline.
    severity     TEXT NOT NULL DEFAULT 'info',
    title        TEXT NOT NULL DEFAULT '',
    body         TEXT NOT NULL DEFAULT '',
    -- The original message, verbatim, for anything that wants more than the
    -- text. Opaque here on purpose: a core that parsed it would have to know
    -- what every sender means.
    payload      TEXT NOT NULL DEFAULT '',
    -- unread | read | dismissed. Three states rather than a boolean, because
    -- "I have seen this" and "stop showing me this" are different intentions
    -- and collapsing them loses the one that matters.
    status       TEXT NOT NULL DEFAULT 'unread',
    -- Whether the envelope's signature verified. Always 1 for anything stored
    -- through the inbound path, which refuses everything else; recorded rather
    -- than assumed so an unverified row is visibly unverified.
    verified     INTEGER NOT NULL DEFAULT 0,
    received_at  TEXT NOT NULL DEFAULT '',
    read_at      TEXT NOT NULL DEFAULT '',
    expires_at   TEXT NOT NULL DEFAULT ''
);
-- Two questions get asked: "what is waiting for me", newest first, and "show me
-- everything from this agent".
CREATE INDEX IF NOT EXISTS idx_notifications_unread ON notifications(status, received_at);
CREATE INDEX IF NOT EXISTS idx_notifications_from ON notifications(from_aid);
`},
	{
		Version:     26,
		Description: "Record where an identity's keys were derived from, so it can rotate at all",
		SQL: `
-- Without these an identity created from a derived seed cannot ROTATE. A
-- rotation must carry the key the previous event committed to, and that key
-- comes from the root seed at a particular index — so an agent that recorded
-- the AID and forgot the index has an identity whose keys it can never change.
--
-- derivation_index is the branch; key_generation is how far along it the
-- identity is. Inception is generation 0: current key at key-index 0, committed
-- successor at 1. Each rotation advances both by one.
ALTER TABLE identity ADD COLUMN derivation_index INTEGER NOT NULL DEFAULT 0;
ALTER TABLE identity ADD COLUMN key_generation INTEGER NOT NULL DEFAULT 0;

-- Collapse the table to its oldest row, which is the one every read has been
-- returning. The table has no primary key, so every SaveIdentity inserted
-- instead of updating and the later rows were never read by anything. Keeping
-- them would mean the row writes now pin to is not the row reads returned.
DELETE FROM identity WHERE rowid NOT IN (SELECT MIN(rowid) FROM identity);
UPDATE identity SET rowid = 1 WHERE rowid = (SELECT MIN(rowid) FROM identity);
`},
	{
		Version:     27,
		Description: "Keep the bytes KERI serialised a key event as",
		SQL: `
-- event_json is not what KERI signed. A KERI event is ordered — the version
-- string comes first and states the length — and an event that has been through
-- any JSON encoder here comes back with its keys in alphabetical order, which
-- puts the version string last and makes its stated length wrong.
--
-- So the bytes a signature covers, and the bytes an event's own digest is taken
-- over, were produced at inception, handed out to be signed, and then dropped.
-- Without them a signature cannot be checked against the event it covers, and
-- the identifier an event claims for itself can be read but never verified.
--
-- Empty on events written before this. Those are rebuilt from the protocol's
-- own field order, which works and depends on every field being one the schema
-- defines — so the bytes are kept from here on rather than reconstructed.
ALTER TABLE kel ADD COLUMN raw_bytes_b64 TEXT NOT NULL DEFAULT '';

-- One row per event, which was never enforced.
--
-- Saving an event always INSERTed, so writing the same event twice left two
-- rows. Reads return every row ordered by sequence number, so a duplicate makes
-- a key history contain the same event twice — and a history whose sequence
-- numbers do not increase by one fails its own chain check. The identity then
-- appears corrupt to everybody including itself.
--
-- The newest row per event wins: a later write carries later information, and
-- the case that produced duplicates is exactly a second write adding something
-- the first lacked.
DELETE FROM kel WHERE id NOT IN (
    SELECT MAX(id) FROM kel GROUP BY aid, seq_num
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_kel_aid_seq_unique ON kel(aid, seq_num);
`},
	{
		Version:     28,
		Description: "Let a witness keep what it needs to verify an event, instead of receipting it unchecked",
		SQL: `
-- A witness receipt is meant to be third-party evidence that a named controller
-- published a specific event. It could not be that: the event arrived parsed,
-- with no controller signature anywhere on the wire, and was re-encoded before
-- storage — which sorts the fields and destroys the byte sequence the digest and
-- the signature are over. So the witness could not check who authorised what it
-- was attesting to, and could not check later either.
--
-- raw_bytes_b64 is the event exactly as published; cesr_signature is the
-- controller's signature over those bytes. Empty on rows written before this,
-- which are readable and were never verifiable.
ALTER TABLE witness_kel_events ADD COLUMN raw_bytes_b64 TEXT NOT NULL DEFAULT '';
ALTER TABLE witness_kel_events ADD COLUMN cesr_signature TEXT NOT NULL DEFAULT '';
`},
	{
		Version:     29,
		Description: "Remember the key a contact signs receipts with, so it can be designated",
		SQL: `
-- What an event names when it designates a witness is the witness KEY, not the
-- contact. Without somewhere to keep a contact's published key, a contact can be
-- asked to witness and can never be written into an inception event — so the
-- peer-to-peer model could never actually replace the bootstrap witnesses.
ALTER TABLE witness_contact_meta ADD COLUMN witness_key TEXT NOT NULL DEFAULT '';
`},
	{
		Version:     30,
		Description: "Remember whether a contact is a person or an organization, so the two are not mixed as witnesses",
		SQL: `
-- A witness list is named in the inception event, so it is public and permanent.
-- An organization publishes its root identifier by design; an individual's is
-- meant to stay unexposed, because everything naming it is a way to correlate
-- them. So an organization witnessing an individual writes that organization
-- permanently into the individual's founding event, where anyone can read it.
--
-- Peers therefore witness only for their own kind, and that needs knowing which
-- kind a contact is. Dedicated witness services are exempt: they serve a large
-- population, so naming one discloses nothing about its subject.
ALTER TABLE witness_contact_meta ADD COLUMN entity_type TEXT NOT NULL DEFAULT '';
`},
	{
		Version:     31,
		Description: "Remember the agents this identity has adopted",
		SQL: `
-- An owner adopts a machine, issues a delegation over the key it generated, and
-- until now remembered none of it. The adoption result went back to whoever
-- asked and nothing was written down, so an app that restarted had no idea the
-- machine existed — while the machine itself knew exactly who its owner was.
--
-- One row per machine this identity has adopted. The delegated identifier is
-- what it signs as; the address is where it is reached, which changes over the
-- machine's life and is therefore the one field expected to be updated.
CREATE TABLE IF NOT EXISTS adopted_agents (
    aid           TEXT PRIMARY KEY,
    delegated_aid TEXT NOT NULL,
    url           TEXT NOT NULL,
    kind          TEXT NOT NULL DEFAULT 'individual',
    label         TEXT NOT NULL DEFAULT '',
    -- Whether the hardware proved itself when it was adopted, and what it was
    -- running. Kept because "is this machine sealed" is a question a person
    -- asks about a machine they already own, and re-deriving it later would
    -- mean trusting whatever the machine says about itself today.
    sealed        INTEGER NOT NULL DEFAULT 0,
    measurement   TEXT NOT NULL DEFAULT '',
    adopted_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_seen_at  DATETIME
);
`},
	{
		Version:     32,
		Description: "Remember which identity of mine owns each machine",
		SQL: `
-- A machine is now adopted by a PAIRWISE identity of this owner's rather than by
-- their root, so that the machine's own published event names nothing that
-- identifies them anywhere else.
--
-- Which one has to be written down. The identity is derived from the root seed
-- at an index, and the index is the only way back to it: without it the owner
-- can never sign to that machine again, never rotate the relationship, and
-- never revoke it. Losing this column is losing the machine.
--
-- Empty on rows written before this: those machines were adopted by the root
-- identity, and an empty owner means exactly that rather than an unknown.
ALTER TABLE adopted_agents ADD COLUMN owner_aid TEXT NOT NULL DEFAULT '';
ALTER TABLE adopted_agents ADD COLUMN owner_index INTEGER NOT NULL DEFAULT 0;
`},
	{
		Version:     33,
		Description: "Remember an identity minted for a machine that does not exist yet",
		SQL: `
-- A machine is told who may claim it BEFORE it starts, so its owner identity
-- has to be minted before the machine is asked for — earlier than adoption,
-- which is where it would otherwise be created.
--
-- What has to survive that gap is the index, because the key is derived rather
-- than stored and the index is the only way back to it. Keeping it here means
-- adoption LOOKS UP what was minted instead of being told: an index supplied by
-- a caller would have to be trusted or verified, and there is no need for
-- either when this side already knows.
--
-- Rows are consumed by adoption and are meaningless afterwards; nothing here is
-- secret, since a pairwise identifier says nothing about who holds it.
CREATE TABLE IF NOT EXISTS machine_owner_identities (
    aid        TEXT PRIMARY KEY,
    key_index  INTEGER NOT NULL,
    minted_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);
`},
	{
		Version:     34,
		Description: "Name the machine's identity for what it is, not what it used to be",
		SQL: `
-- delegated_aid held the identity a machine signs as, back when that identity
-- was delegated from this owner. It is not delegated any more: the machine
-- founds its own root and names a pairwise owner in a seal.
--
-- The value was already correct. Only the name was wrong, and a wrong name is
-- not cosmetic here — the next person to change pairing reads "delegated_aid",
-- concludes a delegation is what happens, and reintroduces the published
-- delegator this was written to remove.
--
-- signs_as_aid says what the column holds and stays true under either
-- ceremony, so a delegated machine recorded here later needs no third name.
ALTER TABLE adopted_agents RENAME COLUMN delegated_aid TO signs_as_aid;
`},
	{
		Version:     35,
		Description: "Record what a paired machine signs its backups with",
		SQL: `
-- Sealing an archive to somebody proves it was encrypted TO them and nothing
-- about who encrypted it, and sealing needs only a public key. So an owner had
-- no way to tell one of their machine's archives from one somebody had
-- substituted, and restoring the substitute writes that person's files,
-- contacts and credentials into the agent.
--
-- Recorded at pairing, because that is the one moment the machine's hardware
-- vouches for what it hands over. A key learned later is a key anything
-- terminating the connection can replace, after which every forgery verifies.
ALTER TABLE adopted_agents ADD COLUMN backup_signing_key_b64 TEXT;
`},
	{
		Version:     36,
		Description: "Persist the default ingress mode and relay operator on settings",
		SQL: `
-- How this agent becomes reachable from outside is now an explicit, persisted
-- choice rather than an unconditional public-tunnel fallback. ingress_mode is
-- one of '', 'relay', 'tunnel', 'direct'; empty means the server resolves a
-- default from the entity type instead of pinning one at first write.
-- relay_operator is the URL-relay base URL this instance enrolls with; empty
-- falls back to the RELAY_BASE_URL env var. Both default to '' so existing
-- single-row settings keep working unchanged.
ALTER TABLE settings ADD COLUMN ingress_mode   TEXT NOT NULL DEFAULT '';
ALTER TABLE settings ADD COLUMN relay_operator TEXT NOT NULL DEFAULT '';
`},
	{
		Version:     37,
		Description: "Persist the public relay operator and the public name asked for",
		SQL: `
-- A public address comes from a relay deployment of its own, separate from the
-- private relay, so it is configured separately. Both default to '' so the
-- single settings row keeps working unchanged.
ALTER TABLE settings ADD COLUMN public_relay_operator TEXT NOT NULL DEFAULT '';
ALTER TABLE settings ADD COLUMN public_relay_name     TEXT NOT NULL DEFAULT '';
`},
	{
		Version:     38,
		Description: "Retire the Chisel tunnel provider: a notice for the owner, and no catalogue entry for it",
		SQL: `
-- The Chisel tunnel provider is gone (ADR-048). An instance that used it is
-- moved to a public relay address at start-up, and told so through this
-- notice until the owner next saves reachability.
ALTER TABLE settings ADD COLUMN reachability_notice TEXT NOT NULL DEFAULT '';
-- Nothing can be connected to it any more, so it is not offered.
DELETE FROM service_providers WHERE id = 'sp-grapeid-tunnel';
`},
	{
		Version:     39,
		Description: "Keep credential transaction logs as published, so revocation can be proved after a restart",
		SQL: `
-- The registry's inception event as published. vcp_json holds a re-serialised
-- copy, which digests differently and cannot be verified.
ALTER TABLE credential_registries ADD COLUMN vcp_raw_b64 TEXT NOT NULL DEFAULT '';
-- Each issuance and revocation, as published, in order per credential. Kept
-- when a credential record is deleted: the log is the proof of what happened
-- to it, and is what a verifier asks for.
CREATE TABLE IF NOT EXISTS credential_tel_events (
    registry_said TEXT NOT NULL,
    acdc_said     TEXT NOT NULL,
    seq           INTEGER NOT NULL,
    said          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    raw_b64       TEXT NOT NULL,
    recorded_at   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (registry_said, acdc_said, seq)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_credential_tel_said ON credential_tel_events(said);
`},
	{
		Version:     40,
		Description: "Keep each received message's signed form and its sender's keys, so the sender's signature can be checked again later",
		SQL: `
-- The envelope's contents were kept and the sender's signature over them was
-- thrown away, so nobody could later show who sent a message. Both default to
-- '' for messages received before this.
ALTER TABLE notifications ADD COLUMN signed_message TEXT NOT NULL DEFAULT '';
ALTER TABLE notifications ADD COLUMN sender_did     TEXT NOT NULL DEFAULT '';
-- How the sender's keys were tied to the sender when the message arrived, and
-- how far the sender's key history went then, so the tie can be checked again
-- against that history rather than against whatever key the sender holds now.
ALTER TABLE notifications ADD COLUMN sender_key_trust  TEXT    NOT NULL DEFAULT '';
ALTER TABLE notifications ADD COLUMN sender_kel_said   TEXT    NOT NULL DEFAULT '';
ALTER TABLE notifications ADD COLUMN sender_kel_events INTEGER NOT NULL DEFAULT 0;
-- The sender's key history as it stood then, cut at that point and kept with
-- the message. The contact's own record is replaced on every refetch and goes
-- when the contact is removed; the proof must not go with it.
ALTER TABLE notifications ADD COLUMN sender_kel        TEXT    NOT NULL DEFAULT '';
`},
	{
		Version:     41,
		Description: "Keep each anchoring of the record",
		SQL: `
-- One row per interaction in the record identity's key log. The statement is
-- what was digested, so a verifier recomputes the seal from it; seq is the
-- interaction's place in that key log.
CREATE TABLE IF NOT EXISTS record_anchors (
    seq        INTEGER PRIMARY KEY,
    said       TEXT NOT NULL,
    statement  TEXT NOT NULL,
    digest     TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT ''
);
`},
	{
		Version:     42,
		Description: "Keep the request each credential was issued on",
		SQL: `
-- The request each AI agent grant or body credential was issued on, with its
-- body: kept here, not in the credential, which is public, because a body can
-- hold what is nobody else's business. One request authorises one credential,
-- so its digest is unique.
CREATE TABLE IF NOT EXISTS credential_requests (
    credential_said TEXT PRIMARY KEY,
    request_digest  TEXT NOT NULL UNIQUE,
    body            TEXT NOT NULL
);
`},
	{
		Version:     43,
		Description: "Keep each issuance prepared for the device that holds the identity's key",
		SQL: `
-- An issuance built where the identity's key is not held, waiting for the
-- device that holds it to sign its anchoring interaction. Keyed by the
-- signing request that asks for that signature.
CREATE TABLE IF NOT EXISTS pending_issuances (
    signing_request_id TEXT PRIMARY KEY,
    body               TEXT NOT NULL,
    created_at         TEXT NOT NULL DEFAULT ''
);
`},
	{
		Version:     44,
		Description: "Keep what the device signed for another Identity Agent",
		SQL: `
-- On the device that holds the identity's key: the parts it was shown with
-- each interaction it signed for another Identity Agent (the credential and
-- its issuance or revocation, or a registry's inception), so that Identity
-- Agent can be given them again if it lost the reply.
CREATE TABLE IF NOT EXISTS signed_for_others (
    ixn_said   TEXT PRIMARY KEY,
    parts      TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT ''
);
`},
	{
		Version:     45,
		Description: "Forget key log observations recorded with the sequence number read as decimal",
		SQL: `
-- The watcher read a key event's sequence number as decimal, where KERI writes
-- it in hexadecimal. A log of up to ten events (0 to 9) reads the same either
-- way, so what was recorded below position 9 is sound. From the eleventh event
-- on, "a" to "f" read as 0, so a log of 11 to 16 events was recorded at
-- position 9 with a digest over all of them, and every later event changed that
-- digest at the same position. "10" onwards read as the decimal number, so
-- every position from 10 up was recorded for the wrong event. Kept, those
-- observations make each identity they cover look as if it had published two
-- histories, and it is refused as duplicitous.
--
-- They cannot be told apart from sound ones at position 9, and a digest cannot
-- be recomputed without the log it was taken over, so every observation at
-- position 9 or above is forgotten. The identity is then met as it is next
-- seen, as at first contact, and checked against the standing watcher.
DELETE FROM kel_first_seen WHERE sequence_num >= 9;

-- The alerts those observations raised are kept, as a record that they were
-- raised, and closed with the reason.
UPDATE duplicity_alerts
   SET resolved = 1,
       resolution_note = 'raised by a sequence number read as decimal; the observation it compared against has been discarded'
 WHERE resolved = 0 AND sequence_num >= 9;
`},
	{
		Version:     46,
		Description: "Give each row that was identified only by a counter an identity of its own",
		SQL: `
-- A backup is merged into a database by primary key. For a table whose only
-- key is an auto-incrementing counter, the backup's row 7 and this database's
-- row 7 are different things that happen to share a number, so the merge has
-- to match on what a row IS rather than on its counter. These unique indexes
-- are that identity. (kel and witness_receipts already have one.)
--
-- Rows already present twice are collapsed first, keeping the oldest, or the
-- index could not be built.
DELETE FROM duplicity_alerts WHERE id NOT IN (
    SELECT MIN(id) FROM duplicity_alerts
     GROUP BY aid, sequence_num, our_digest, their_digest, detected_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_duplicity_alerts_identity
    ON duplicity_alerts(aid, sequence_num, our_digest, their_digest, detected_at);

DELETE FROM witness_receipts_issued WHERE id NOT IN (
    SELECT MIN(id) FROM witness_receipts_issued
     GROUP BY signer_aid, event_said, witness_aid, issued_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_witness_receipts_issued_identity
    ON witness_receipts_issued(signer_aid, event_said, witness_aid, issued_at);

DELETE FROM witness_self_heal_log WHERE id NOT IN (
    SELECT MIN(id) FROM witness_self_heal_log GROUP BY contact_aid, attempted_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_witness_self_heal_log_identity
    ON witness_self_heal_log(contact_aid, attempted_at);
`},
	{
		Version:     47,
		Description: "Let a witness keep the transaction logs of the registries of the identities it witnesses",
		SQL: `
-- A witness serves the whole transaction log of the registries an identity it
-- witnesses has founded, so that a verifier who is not that identity can read
-- whether a credential was issued and whether it has been revoked. Every event
-- is kept as the bytes the issuer published, with the place in the issuer's key
-- log (anchor_sn) whose seal vouches for it: an event with no such seal is never
-- stored. The witness authors none of it.
CREATE TABLE IF NOT EXISTS witness_tel_events (
    issuer_aid  TEXT NOT NULL,
    said        TEXT NOT NULL,
    registry    TEXT NOT NULL,
    ilk         TEXT NOT NULL,
    subject     TEXT NOT NULL,
    sn          INTEGER NOT NULL,
    anchor_sn   INTEGER NOT NULL,
    raw_b64     TEXT NOT NULL,
    stored_at   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (issuer_aid, said)
);
CREATE INDEX IF NOT EXISTS idx_witness_tel_events_range
    ON witness_tel_events(issuer_aid, anchor_sn);
`},
	{
		Version:     48,
		Description: "Keep registry events this identity made until its witnesses have them",
		SQL: `
-- Every registry event this identity makes (a registry's inception, an
-- issuance, a revocation) is sent to the witnesses its key log names, so that
-- someone outside can read it from them. The sending can fail, and a failure
-- must not fail the issuance, so an event waits here, in the order it was made,
-- until every one of those witnesses has taken it, and is tried again on every
-- tick. A row is the event as published; nothing here is a second source of
-- truth for the log, which is credential_tel_events and credential_registries.
CREATE TABLE IF NOT EXISTS tel_push_outbox (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    issuer_aid  TEXT NOT NULL,
    said        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    raw_b64     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    last_error  TEXT NOT NULL DEFAULT '',
    UNIQUE (issuer_aid, said)
);
`},
	{
		Version:     49,
		Description: "Remember that the registry events made before the outbox existed were queued",
		SQL: `
-- Those events are queued once, on the first start that has the outbox; the
-- outbox empties as witnesses take them, so without this the whole log would
-- be queued again at every start.
CREATE TABLE IF NOT EXISTS tel_backfill (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    done_at TEXT NOT NULL
);
`},
	{
		Version:     50,
		Description: "Retry registry events that cannot be sent with growing gaps, never giving one up",
		SQL: `
-- A stuck issuer is tried again after a gap that grows with each failure, so it
-- does not take a pass away from every other issuer, and nothing leaves the
-- outbox except by a witness having it: a revocation kept back for good is a
-- revoked credential that checks as live.
CREATE TABLE IF NOT EXISTS tel_push_retry (
    issuer_aid      TEXT NOT NULL,
    said            TEXT NOT NULL,
    next_attempt_at TEXT NOT NULL,
    PRIMARY KEY (issuer_aid, said)
);
`},
	{
		Version:     51,
		Description: "Keep every signature over a key event, mark the events already unsigned, and keep what a recovery rotation supersedes",
		SQL: `
-- An event with several signers carries several signatures, so they are kept
-- as a JSON list; cesr_signature stays the first, for readers of one.
ALTER TABLE kel ADD COLUMN signatures TEXT NOT NULL DEFAULT '';

-- Every event already in a log without a signature is marked, once, here.
-- Only a marked event may have a signature attached after it was added; an
-- event added from now on is added signed or not at all.
ALTER TABLE kel ADD COLUMN unsigned_at_upgrade INTEGER NOT NULL DEFAULT 0;
UPDATE kel SET unsigned_at_upgrade = 1 WHERE cesr_signature = '';

-- Interactions a recovery rotation supersedes are moved here, never deleted.
-- Keyed by the event itself, not a counter, so a restored backup's rows are
-- added beside this machine's rather than written over rows that happen to
-- share a number.
CREATE TABLE IF NOT EXISTS kel_superseded (
    aid                 TEXT NOT NULL,
    seq_num             INTEGER NOT NULL,
    event_type          TEXT NOT NULL,
    event_json          TEXT NOT NULL,
    public_key          TEXT NOT NULL DEFAULT '',
    next_key_digest     TEXT NOT NULL DEFAULT '',
    timestamp           TEXT NOT NULL DEFAULT '',
    cesr_signature      TEXT NOT NULL DEFAULT '',
    raw_bytes_b64       TEXT NOT NULL DEFAULT '',
    signatures          TEXT NOT NULL DEFAULT '',
    unsigned_at_upgrade INTEGER NOT NULL DEFAULT 0,
    superseded_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (aid, seq_num, event_json)
);
CREATE INDEX IF NOT EXISTS idx_kel_superseded_aid ON kel_superseded(aid);
`},
	{
		Version:     52,
		Description: "Keep every signature over an event a witness holds, what a recovery rotation supersedes there, and a conflicting event as evidence",
		SQL: `
-- A JSON list of the controller signatures that verified; cesr_signature
-- stays the first, for readers of one.
ALTER TABLE witness_kel_events ADD COLUMN signatures TEXT NOT NULL DEFAULT '';

-- Interactions a recovery rotation supersedes at a witness, never deleted;
-- keyed by the event, so a restored backup's rows are added, not written over.
CREATE TABLE IF NOT EXISTS witness_kel_superseded (
    signer_aid     TEXT NOT NULL,
    sequence_num   INTEGER NOT NULL,
    event_said     TEXT NOT NULL,
    raw_bytes_b64  TEXT NOT NULL DEFAULT '',
    signatures     TEXT NOT NULL DEFAULT '',
    superseded_by  TEXT NOT NULL,
    superseded_at  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (signer_aid, event_said)
);
CREATE INDEX IF NOT EXISTS idx_witness_kel_superseded_aid ON witness_kel_superseded(signer_aid);

-- A correctly signed event at a place the witness already holds a different
-- one at, which may not replace it: with the held event, that is evidence of
-- duplicity, kept once per event.
CREATE TABLE IF NOT EXISTS witness_kel_conflicts (
    signer_aid     TEXT NOT NULL,
    sequence_num   INTEGER NOT NULL,
    event_said     TEXT NOT NULL,
    raw_bytes_b64  TEXT NOT NULL,
    signatures     TEXT NOT NULL DEFAULT '',
    held_said      TEXT NOT NULL,
    seen_at        TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (signer_aid, event_said)
);
`},
	{
		Version:     53,
		Description: "Stop an old seeded default L2 watcher address from shadowing the shipped one",
		SQL: `
-- Migration 12 seeded a host with no DNS and INSERT OR IGNORE kept it, so the
-- shipped address never took effect. The row is removed only where it still
-- holds that seeded value (or its trailing-slash spelling): an address an owner
-- chose is left alone. With the row gone the shipped constant answers, and a
-- later correction to it reaches this agent too.
DELETE FROM watcher_config
 WHERE key = 'default_l2_url'
   AND value IN ('https://watcher.grapeid.org/public/kel-digest',
                 'https://watcher.grapeid.org/public/kel-digest/');
`},
	{
		Version:     54,
		Description: "The owner can acknowledge a duplicity alert, and the last check of each contact is kept",
		SQL: `
-- When the owner saw an alert. An alert stays an alert until it is resolved:
-- acknowledging only records it was read. A table of its own rather than a
-- column, so this migration can be run again without failing.
CREATE TABLE IF NOT EXISTS watcher_alert_ack (
    alert_id        INTEGER PRIMARY KEY,
    acknowledged_at TEXT NOT NULL
);

-- The newest watcher check of each identity, kept so a screen can say what was
-- found and when without running the check again. One row per identity, and it
-- carries per-source outcomes only: never a digest.
CREATE TABLE IF NOT EXISTS watcher_contact_check (
    aid          TEXT PRIMARY KEY,
    checked_at   TEXT NOT NULL,
    verdict      TEXT NOT NULL,
    reason       TEXT NOT NULL DEFAULT '',
    sources_json TEXT NOT NULL DEFAULT '[]'
);
`},
	{
		Version:     55,
		Description: "An alert has a kind: duplicity blocks, escalation never does",
		SQL: `
-- 'duplicity' (the default, so every alert already stored keeps blocking) or
-- 'escalation' (a peer disagreed: shown to the owner, never blocks). This is
-- the only statement here, because SQLite cannot add a column only if it is
-- missing; execMigration accepts "duplicate column name" for a migration that
-- is one ADD COLUMN, so it can be run again.
ALTER TABLE duplicity_alerts ADD COLUMN kind TEXT NOT NULL DEFAULT 'duplicity';
`},
	{
		Version:     56,
		Description: "An alert keeps the evidence it rests on: the two signed events, or the faulty watcher's reply",
		SQL: `
-- JSON, empty for an alert stored before this one. For a proven duplicity it holds
-- both events at the contested place with their controller signatures, so anybody
-- can check the fork without trusting this agent; for an alert about a watcher it
-- holds why that watcher's answer was set aside.
ALTER TABLE duplicity_alerts ADD COLUMN evidence_json TEXT NOT NULL DEFAULT '';
`},
	{
		Version:     57,
		Description: "Remember whether a first sighting of a key log was of a log its own controller signed",
		SQL: `
-- 1 when the log first seen verified (self-certifying, every event signed by the
-- key in force), 0 when it came as bare records. Only a proven sighting may be
-- contradicted by a later log: a digest planted from a made-up log must never get
-- the identity's real log refused.
ALTER TABLE kel_first_seen ADD COLUMN proven INTEGER NOT NULL DEFAULT 0;
`},
	{
		Version:     58,
		Description: "Keep the signed key log this agent last accepted for each contact, so a later log can be judged against it with KERI's superseding rules",
		SQL: `
-- JSON array of the log's signed messages (base64, one per event, in order), as
-- keri.ValidateSignedKEL judges them. Only a log that verified is kept. A digest
-- cannot say whether two logs that differ at one place are duplicity or a
-- recovery rotation replacing interactions, and the events can.
CREATE TABLE IF NOT EXISTS kel_seen_log (
    aid TEXT PRIMARY KEY,
    messages_json TEXT NOT NULL,
    sequence_num INTEGER NOT NULL,
    saved_at TEXT NOT NULL
);
`},
	{
		Version:     59,
		Description: "Mark an identity whose keys an ownership change handed to its owners",
		SQL: `
-- After a hand-over the record keeps an owner's public key beside the
-- derivation index and key generation of the key this Identity Agent held before. Those
-- are inert, but nothing said so. handed_over says it, so nothing here derives
-- or signs a key of the identity on the strength of them.
ALTER TABLE identity ADD COLUMN handed_over INTEGER NOT NULL DEFAULT 0;
`},
	{
		Version:     60,
		Description: "Guardianship is a multi-signature on the dependent's own identifier: keep the dependent's identifier and the keys in its key set, and no guardian's identifier",
		SQL: `
-- ADR-019 amendment. The delegation columns (guardian_aid, delegated_aid_prefix,
-- co_guardians_json) held identifiers of guardians; none is kept now. Guardianship
-- had not shipped, so what they held is dropped, not converted: an identifier
-- cannot be turned into the key a guardian would place in the key set.
DROP INDEX IF EXISTS idx_guardianships_guardian;
DROP INDEX IF EXISTS idx_guardianships_dependent;
DROP INDEX IF EXISTS idx_guardianships_status;
CREATE TABLE guardianships_multisig (
    id                          TEXT PRIMARY KEY,
    type                        TEXT NOT NULL DEFAULT '',
    dependent_aid               TEXT NOT NULL DEFAULT '',
    dependent_name              TEXT NOT NULL DEFAULT '',
    status                      TEXT NOT NULL DEFAULT 'active',
    hosting_type                TEXT NOT NULL DEFAULT '',
    hosting_url                 TEXT NOT NULL DEFAULT '',
    created_at                  TEXT NOT NULL DEFAULT '',
    updated_at                  TEXT NOT NULL DEFAULT '',
    emancipation_json           TEXT NOT NULL DEFAULT '{}',
    multisig_participants_json  TEXT NOT NULL DEFAULT '[]',
    multisig_threshold          INTEGER NOT NULL DEFAULT 0,
    metadata_json               TEXT NOT NULL DEFAULT '{}',
    credential_said             TEXT NOT NULL DEFAULT ''
);
INSERT INTO guardianships_multisig (id, type, dependent_aid, dependent_name, status, hosting_type, hosting_url,
    created_at, updated_at, emancipation_json, multisig_threshold, metadata_json, credential_said)
SELECT id, type, dependent_aid, dependent_name, status, hosting_type, hosting_url,
    created_at, updated_at, emancipation_json, multisig_threshold, metadata_json, COALESCE(credential_said, '')
FROM guardianships;
DROP TABLE guardianships;
ALTER TABLE guardianships_multisig RENAME TO guardianships;
CREATE INDEX IF NOT EXISTS idx_guardianships_dependent ON guardianships(dependent_aid);
CREATE INDEX IF NOT EXISTS idx_guardianships_status ON guardianships(status);
`},
	{
		Version:     63,
		Description: "An owner identity keeps what it was minted to own and which Identity Agent it anchors, and its log is extended only at a place reserved first",
		SQL: `
-- ADR-087. An owner identity's key log gains events after it is minted: an
-- interaction that anchors the establishment event of the Identity Agent it
-- owns. What the log cannot say is kept beside the index its key comes from.
--
-- kind           what it was minted to own, stored at mint (decision 13).
-- anchored_m     the one Identity Agent its log anchors (decision 8). Set in
--                the transaction that reserves the anchor's place, so it is
--                fixed before anything is signed.
-- given_up_for   the Identity Agent it was given up for (decision 7). A
--                given-up owner identity never anchors or signs an owner
--                request again.
-- duplicitous_at the first sequence number at which two events of its log
--                are known, or NULL.
ALTER TABLE machine_owner_identities ADD COLUMN kind TEXT NOT NULL DEFAULT '';
ALTER TABLE machine_owner_identities ADD COLUMN anchored_m TEXT NOT NULL DEFAULT '';
ALTER TABLE machine_owner_identities ADD COLUMN given_up_for TEXT NOT NULL DEFAULT '';
ALTER TABLE machine_owner_identities ADD COLUMN duplicitous_at INTEGER;

-- A place in an owner identity's log is reserved before the event there is
-- signed (ADR-061 section 4): the exact bytes are written down first, and no
-- other digest is ever signed at that place. The primary key is the rule.
-- state is 'reserved' until the signed event is kept, then 'done'.
CREATE TABLE IF NOT EXISTS owner_log_reservations (
    owner_aid        TEXT NOT NULL,
    seq_num          INTEGER NOT NULL,
    prior_digest     TEXT NOT NULL,
    digest           TEXT NOT NULL,
    event_bytes_b64  TEXT NOT NULL,
    state            TEXT NOT NULL DEFAULT 'reserved',
    reserved_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (owner_aid, seq_num)
);
`},
	{
		Version:     64,
		Description: "A founding is an exchange both sides keep: the machine its exchange and the owner log it verified, the owner's device its attempt, and the founded identity the salt its keys are derived through",
		SQL: `
-- ADR-087 Amendment 1 item 4. Every key a founding by an exchange names or
-- commits to is derived through a founding salt. Kept with the identity from
-- commit, so a backup of this store carries it and a restore finds the keys.
-- NULL for an identity that has none, which derives as before.
ALTER TABLE identity ADD COLUMN founding_salt BLOB;

-- The machine's side (ADR-087 decision 7 and Amendment 1, ADR-034 Amendment
-- 1). One row per exchange, from offer to its end. Everything but the
-- identifier, the state and the derivation index is erased when the exchange
-- ends; after commit only the identifier and the state stay.
--
-- state        offered, prepared, committing (the founding is kept and the
--              rest of the commit is being finished), committed or expired
--              (which a cancellation is too).
-- live         1 while the exchange is offered, prepared or committing, and
--              NULL after: the unique constraint is the rule that a machine
--              holds one exchange at a time.
-- request      the request to prepare exactly as received.
CREATE TABLE IF NOT EXISTS founding_exchanges (
    exchange_id         TEXT PRIMARY KEY,
    state               TEXT NOT NULL,
    live                INTEGER UNIQUE,
    derivation_index    INTEGER NOT NULL,
    salt                BLOB,
    challenge           TEXT NOT NULL DEFAULT '',
    offer               TEXT NOT NULL DEFAULT '',
    expected            TEXT NOT NULL DEFAULT '',
    request             BLOB,
    signed_text         TEXT NOT NULL DEFAULT '',
    claimer_signature   TEXT NOT NULL DEFAULT '',
    founder_signature   TEXT NOT NULL DEFAULT '',
    claimer_kel         TEXT NOT NULL DEFAULT '',
    founder_kel         TEXT NOT NULL DEFAULT '',
    prepared_event      BLOB,
    prepared_signature  TEXT NOT NULL DEFAULT '',
    machine_aid         TEXT NOT NULL DEFAULT '',
    owner_kel           TEXT NOT NULL DEFAULT '',
    prepared_at         TEXT NOT NULL DEFAULT '',
    expires_at          TEXT NOT NULL DEFAULT '',
    ended_at            TEXT NOT NULL DEFAULT ''
);

-- The owner log a machine verified at founding, kept and served beside its
-- own so the proof of ownership can be found again (ADR-087 decision 4).
CREATE TABLE IF NOT EXISTS founding_owner_logs (
    owner_aid    TEXT PRIMARY KEY,
    machine_aid  TEXT NOT NULL,
    kel          TEXT NOT NULL,
    kept_at      TEXT NOT NULL DEFAULT ''
);

-- What a founding established about a machine its owner's device keeps:
-- anchored or confirmed, and empty where it is named and not anchored, which
-- is never treated as owned (ADR-087 decision 14). Every machine recorded
-- before this rule is named and not anchored.
ALTER TABLE adopted_agents ADD COLUMN standing TEXT NOT NULL DEFAULT '';

-- The owner's device's side (ADR-087 decision 7). An attempt is written
-- before anything is sent, and each step is written before it is taken.
CREATE TABLE IF NOT EXISTS founding_attempts (
    attempt_id         TEXT PRIMARY KEY,
    exchange_id        TEXT NOT NULL DEFAULT '',
    machine_url        TEXT NOT NULL,
    claimer_aid        TEXT NOT NULL DEFAULT '',
    owner_aid          TEXT NOT NULL DEFAULT '',
    kind               TEXT NOT NULL DEFAULT '',
    params             TEXT NOT NULL DEFAULT '',
    offer              TEXT NOT NULL DEFAULT '',
    prepare_request    BLOB,
    checked_event      BLOB,
    checked_signature  TEXT NOT NULL DEFAULT '',
    machine_aid        TEXT NOT NULL DEFAULT '',
    anchor_said        TEXT NOT NULL DEFAULT '',
    expires_at         TEXT NOT NULL DEFAULT '',
    standing           TEXT NOT NULL DEFAULT '',
    state              TEXT NOT NULL,
    reason             TEXT NOT NULL DEFAULT '',
    error              TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL DEFAULT '',
    updated_at         TEXT NOT NULL DEFAULT ''
);
`},
	{
		Version:     65,
		Description: "A machine keeps a founding and a restore in one exchange store, each exchange with its kind",
		SQL: `
-- ADR-034 Amendment 3: one exchange at a time, of either kind. kind is
-- founding, restore_identity or backup_check; every exchange kept before is a
-- founding.
ALTER TABLE founding_exchanges ADD COLUMN kind TEXT NOT NULL DEFAULT 'founding';
`},
	{
		Version:     66,
		Description: "An exchange that ended refused keeps the reason's code",
		SQL: `
ALTER TABLE founding_exchanges ADD COLUMN refusal TEXT NOT NULL DEFAULT '';
`},
	{
		Version:     67,
		Description: "A restore keeps the key its offer was attested with, so its answers stay signed by it after the import replaces the seed it came from",
		SQL: `
ALTER TABLE founding_exchanges ADD COLUMN status_key BLOB;
`},
	{
		Version:     68,
		Description: "An alert's kind is part of what identifies it, and one presented log has one open alert against its rival",
		SQL: `
-- A watcher alert and a duplicity alert can otherwise share every value that
-- identified a row, including the second they were detected in. The duplicity
-- insert was then silently ignored, and with no duplicity alert open nothing
-- held the identifier. The kind is now part of the identity, so the two are
-- kept apart. So is the watcher's address, for an alert about a watcher: two
-- watchers flagged in one check answer the same digest in the same second, and
-- each is an alert of its own. A duplicity alert's source is not part of its
-- identity.
DROP INDEX IF EXISTS idx_duplicity_alerts_identity;
DELETE FROM duplicity_alerts WHERE id NOT IN (
    SELECT MIN(id) FROM duplicity_alerts
     GROUP BY aid, sequence_num, our_digest, their_digest, detected_at, kind,
              CASE WHEN kind = 'watcher' THEN COALESCE(source_url, '') ELSE '' END);
CREATE UNIQUE INDEX IF NOT EXISTS idx_duplicity_alerts_identity
    ON duplicity_alerts(aid, sequence_num, our_digest, their_digest, detected_at, kind,
                        (CASE WHEN kind = 'watcher' THEN COALESCE(source_url, '') ELSE '' END));

-- Two writers in different seconds used to be able to add two open alerts for
-- the same presented log and rival. One open alert is enough: a resolve of that
-- one must free the log. Rows already duplicated are collapsed, keeping the
-- oldest. Before the others go, the oldest takes what they hold: the earliest
-- time the owner acknowledged any of them, and, when it has no evidence of its
-- own, the evidence of the oldest row that has some.
-- This is about a contact's fork only: alerts about watchers are not collapsed.
INSERT OR REPLACE INTO watcher_alert_ack (alert_id, acknowledged_at)
SELECT (SELECT MIN(k.id) FROM duplicity_alerts k
         WHERE k.kind = 'duplicity' AND COALESCE(k.resolved, 0) = 0
           AND k.aid = d.aid AND k.sequence_num = d.sequence_num
           AND k.our_digest = d.our_digest AND k.their_digest = d.their_digest),
       MIN(a.acknowledged_at)
  FROM watcher_alert_ack a
  JOIN duplicity_alerts d ON d.id = a.alert_id
 WHERE d.kind = 'duplicity' AND COALESCE(d.resolved, 0) = 0
 GROUP BY d.aid, d.sequence_num, d.our_digest, d.their_digest;
UPDATE duplicity_alerts AS keep
   SET evidence_json = (SELECT d.evidence_json FROM duplicity_alerts d
                         WHERE d.kind = 'duplicity' AND COALESCE(d.resolved, 0) = 0
                           AND d.aid = keep.aid AND d.sequence_num = keep.sequence_num
                           AND d.our_digest = keep.our_digest AND d.their_digest = keep.their_digest
                           AND d.evidence_json <> ''
                         ORDER BY d.id LIMIT 1)
 WHERE keep.kind = 'duplicity' AND COALESCE(keep.resolved, 0) = 0 AND keep.evidence_json = ''
   AND EXISTS (SELECT 1 FROM duplicity_alerts d
                WHERE d.kind = 'duplicity' AND COALESCE(d.resolved, 0) = 0
                  AND d.aid = keep.aid AND d.sequence_num = keep.sequence_num
                  AND d.our_digest = keep.our_digest AND d.their_digest = keep.their_digest
                  AND d.evidence_json <> '');
DELETE FROM duplicity_alerts
 WHERE kind = 'duplicity'
   AND COALESCE(resolved, 0) = 0
   AND id NOT IN (
    SELECT MIN(id) FROM duplicity_alerts
     WHERE kind = 'duplicity' AND COALESCE(resolved, 0) = 0
     GROUP BY aid, sequence_num, our_digest, their_digest);
-- An acknowledgement of an alert that is gone points at nothing.
DELETE FROM watcher_alert_ack WHERE alert_id NOT IN (SELECT id FROM duplicity_alerts);
CREATE UNIQUE INDEX IF NOT EXISTS idx_duplicity_alerts_open_fork
    ON duplicity_alerts(aid, sequence_num, our_digest, their_digest)
    WHERE kind = 'duplicity' AND COALESCE(resolved, 0) = 0;
`},
	{
		Version:     69,
		Description: "An owner's device keeps what it approved a machine to restore, so it learns the outcome after it restarts",
		SQL: `
-- ADR-029 Amendment 8. Public values only: no content key, nothing secret.
-- A row is removed once the device has learned the outcome, or once it is
-- older than a restore can take.
CREATE TABLE IF NOT EXISTS restore_approvals (
    exchange_id        TEXT PRIMARY KEY,
    identity_aid       TEXT NOT NULL,
    owner_aid          TEXT NOT NULL,
    origin             TEXT NOT NULL,
    backup_signing_key TEXT NOT NULL,
    archive_made_at    TEXT NOT NULL DEFAULT '',
    measurement        TEXT NOT NULL DEFAULT '',
    development        INTEGER NOT NULL DEFAULT 0,
    approved_at        TEXT NOT NULL
);
`},
	{
		Version:     70,
		Description: "A key made from random bytes keeps them in its row, and every draw is recorded so none is used twice",
		SQL: `
-- ADR-089 Amendment 1. A contact's key and an owner identity's key are made
-- from 32 random bytes kept in the row (scheme 1); a row of any other scheme
-- is not read. key_draws holds the SHA-256 of every draw that makes
-- a key: its primary key is what refuses a repeat.
ALTER TABLE contacts ADD COLUMN key_scheme INTEGER NOT NULL DEFAULT 0;
ALTER TABLE contacts ADD COLUMN key_bytes BLOB;
CREATE UNIQUE INDEX IF NOT EXISTS idx_contacts_key_bytes
    ON contacts(key_bytes) WHERE key_bytes IS NOT NULL;
ALTER TABLE machine_owner_identities ADD COLUMN key_scheme INTEGER NOT NULL DEFAULT 0;
ALTER TABLE machine_owner_identities ADD COLUMN key_bytes BLOB;
CREATE UNIQUE INDEX IF NOT EXISTS idx_machine_owner_identities_key_bytes
    ON machine_owner_identities(key_bytes) WHERE key_bytes IS NOT NULL;
CREATE TABLE IF NOT EXISTS key_draws (
    digest   BLOB PRIMARY KEY,
    purpose  INTEGER NOT NULL,
    drawn_at TEXT NOT NULL
);
`},
	{
		Version:     71,
		Description: "Mark a machine whose identity's witnessed log no longer lists its key",
		SQL: `
-- ADR-087 Amendment 6, rule 10. A machine whose owners named another machine
-- key, or none, stops signing as the organisation. no_longer_listed holds the
-- digest of the witnessed establishment event that lists none of its keys, and
-- is emptied once the witnessed log lists one of them again.
ALTER TABLE identity ADD COLUMN no_longer_listed TEXT NOT NULL DEFAULT '';
`},
	{
		Version:     72,
		Description: "An owner's device keeps the one rotation of an organisation it signed from each establishment event",
		SQL: `
-- ADR-087 Amendment 6, rule 6. One row per owner identity on this device and
-- rotation of an organisation it signed, under the newest establishment event
-- of the log the rotation follows (est_seq_num, est_digest): the one whose
-- next threshold it meets. A rotation can follow that event at two places
-- (after the end of the log, or straight after the event), so the place
-- (seq_num, prior_digest) is kept as data. A different rotation from an
-- establishment event with a row is never signed, whichever request asks,
-- until the person confirms that the earlier one, past its bound and held by
-- no witness, is abandoned: abandoned_at then records when, and that rotation
-- is never signed again. Rows are kept for good.
CREATE TABLE IF NOT EXISTS owner_rotation_signatures (
    organisation_aid TEXT NOT NULL,
    est_seq_num      INTEGER NOT NULL,
    est_digest       TEXT NOT NULL,
    seq_num          INTEGER NOT NULL,
    prior_digest     TEXT NOT NULL,
    owner_aid        TEXT NOT NULL,
    digest           TEXT NOT NULL,
    generation       INTEGER NOT NULL,
    key_index        INTEGER NOT NULL,
    ondex            INTEGER NOT NULL,
    current_only     INTEGER NOT NULL DEFAULT 0,
    signed_at        TEXT NOT NULL,
    abandoned_at     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (organisation_aid, est_digest, owner_aid, digest)
);
`},
	{
		Version:     73,
		Description: "Mark an identity whose key log was rotated by somebody else and taken up here",
		SQL: `
-- ADR-016, "A recovery rotation a witness holds". rotated_elsewhere holds the
-- digest of the newest establishment event this device took up from the
-- identity's witnesses after somebody else rotated its key log. While the
-- kept log's newest establishment event is that one, or the kept log does not
-- hold it yet, the device signs nothing as the identity. It is never emptied:
-- an establishment event made on this device after it ends the stop.
ALTER TABLE identity ADD COLUMN rotated_elsewhere TEXT NOT NULL DEFAULT '';
`},
	{
		Version:     74,
		Description: "One fork has one open alert, whichever of its two logs it was seen from",
		SQL: `
-- ADR-075 Amendment 2. An open duplicity alert was kept once per presented log
-- and rival digest, so a fork met from both of its logs, or from a log one
-- event longer, had several, and resolving one left the identifier held by the
-- others. The key is now the fork itself: the place and the two signed events
-- the evidence names, in one order; or, for an alert whose evidence names no
-- events, the place and the two digests, in one order.
--
-- Open alerts about one fork are collapsed first. The oldest with proof is
-- kept as it is, or the oldest where none has proof, with the earliest time
-- the owner acknowledged any of them. An alert that names no events is taken
-- for the fork of one that does where both were raised on the same two digests
-- at the same place. A resolved alert is left alone, and so is an open one
-- beside it: the fork may have been met again after the owner resolved it, and
-- nothing stored tells the two apart. Alerts about watchers and recovery
-- alerts are not touched.
DROP INDEX IF EXISTS idx_duplicity_alerts_open_fork;
DROP TABLE IF EXISTS temp.open_forks;
DROP TABLE IF EXISTS temp.kept_forks;
CREATE TEMP TABLE open_forks AS
SELECT id, aid, sequence_num, detected_at, evidence_json <> '' AS proven,
       MIN(our_digest, their_digest) AS one_digest, MAX(our_digest, their_digest) AS other_digest,
       CASE WHEN CASE WHEN json_valid(evidence_json)
          THEN COALESCE(json_extract(evidence_json, '$.events[0].said'), '') <> ''
           AND COALESCE(json_extract(evidence_json, '$.events[1].said'), '') <> ''
          ELSE 0 END
     THEN 'events ' || COALESCE(json_extract(evidence_json, '$.sequence_number'), sequence_num) || ' ' ||
          MIN(json_extract(evidence_json, '$.events[0].said'), json_extract(evidence_json, '$.events[1].said')) || ' ' ||
          MAX(json_extract(evidence_json, '$.events[0].said'), json_extract(evidence_json, '$.events[1].said'))
     ELSE 'digests ' || sequence_num || ' ' || MIN(our_digest, their_digest) || ' ' || MAX(our_digest, their_digest)
     END AS own_key,
       NULL AS fork_key
  FROM duplicity_alerts
 WHERE kind = 'duplicity' AND COALESCE(resolved, 0) = 0;
UPDATE open_forks SET fork_key = own_key WHERE own_key LIKE 'events %';
UPDATE open_forks AS bare
   SET fork_key = COALESCE((SELECT e.own_key FROM open_forks e
                             WHERE e.own_key LIKE 'events %' AND bare.one_digest <> ''
                               AND e.aid = bare.aid AND e.sequence_num = bare.sequence_num
                               AND e.one_digest = bare.one_digest AND e.other_digest = bare.other_digest
                             ORDER BY e.detected_at, e.id LIMIT 1), own_key)
 WHERE fork_key IS NULL;
CREATE TEMP TABLE kept_forks AS
SELECT id, FIRST_VALUE(id) OVER (PARTITION BY aid, fork_key
                                 ORDER BY own_key = fork_key DESC, proven DESC, detected_at, id) AS keep
  FROM open_forks;
INSERT OR REPLACE INTO watcher_alert_ack (alert_id, acknowledged_at)
SELECT k.keep, MIN(a.acknowledged_at)
  FROM watcher_alert_ack a JOIN kept_forks k ON k.id = a.alert_id
 GROUP BY k.keep;
DELETE FROM duplicity_alerts WHERE id IN (SELECT id FROM kept_forks WHERE id <> keep);
DELETE FROM watcher_alert_ack WHERE alert_id IN (SELECT id FROM kept_forks WHERE id <> keep);
DROP TABLE temp.kept_forks;
DROP TABLE temp.open_forks;
CREATE UNIQUE INDEX IF NOT EXISTS idx_duplicity_alerts_open_fork
    ON duplicity_alerts(aid, (CASE WHEN CASE WHEN json_valid(evidence_json)
          THEN COALESCE(json_extract(evidence_json, '$.events[0].said'), '') <> ''
           AND COALESCE(json_extract(evidence_json, '$.events[1].said'), '') <> ''
          ELSE 0 END
     THEN 'events ' || COALESCE(json_extract(evidence_json, '$.sequence_number'), sequence_num) || ' ' ||
          MIN(json_extract(evidence_json, '$.events[0].said'), json_extract(evidence_json, '$.events[1].said')) || ' ' ||
          MAX(json_extract(evidence_json, '$.events[0].said'), json_extract(evidence_json, '$.events[1].said'))
     ELSE 'digests ' || sequence_num || ' ' || MIN(our_digest, their_digest) || ' ' || MAX(our_digest, their_digest)
     END))
    WHERE kind = 'duplicity' AND COALESCE(resolved, 0) = 0;
`},
	{
		Version:     82,
		Description: "What an issuer's records say of a credential received from somebody, and when they said it",
		SQL: `
-- ADR-025 Amendment 1. One row per credential received whose issuer was asked.
-- answer is the last one the issuer's records gave, empty where they gave none;
-- unanswered counts the questions since that gave none, and reason is why.
CREATE TABLE IF NOT EXISTS credential_issuer_answers (
	credential_said TEXT PRIMARY KEY,
	answer          TEXT NOT NULL DEFAULT '',
	answered_at     TEXT NOT NULL DEFAULT '',
	asked_at        TEXT NOT NULL DEFAULT '',
	unanswered      INTEGER NOT NULL DEFAULT 0,
	reason          TEXT NOT NULL DEFAULT '',
	missing_since   TEXT NOT NULL DEFAULT ''
);
`},
}

// execMigration runs a migration's SQL. A migration that is one ALTER TABLE ... ADD
// COLUMN and nothing else is safe to run twice: SQLite cannot add a column only
// if it is missing, so "duplicate column name" for the very column being added
// is taken to mean it was already done. Any other statement, one alongside
// others, or an error naming a different column keeps its error.
func execMigration(x interface {
	Exec(string, ...any) (sql.Result, error)
}, body string) error {
	_, err := x.Exec(body)
	if err != nil && strings.Contains(err.Error(), "duplicate column name") {
		if col, ok := oneAddColumn(body); ok && namesColumn(err.Error(), col) {
			return nil
		}
	}
	return err
}

// namesColumn says whether a SQLite "duplicate column name: <col>" error, which
// may end in a code such as " (1)", is about exactly col.
func namesColumn(msg, col string) bool {
	i := strings.LastIndex(msg, "duplicate column name: ")
	if i < 0 {
		return false
	}
	rest := msg[i+len("duplicate column name: "):]
	return rest == col || strings.HasPrefix(rest, col+" (")
}

// oneAddColumn returns the column added when body is exactly one
// ALTER TABLE <t> ADD COLUMN <c> ...; statement.
func oneAddColumn(body string) (string, bool) {
	var stmt []string
	for _, line := range strings.Split(body, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "--") {
			stmt = append(stmt, t)
		}
	}
	one := strings.Join(stmt, " ")
	if strings.Count(one, ";") != 1 || !strings.HasSuffix(one, ";") {
		return "", false
	}
	f := strings.Fields(one)
	if len(f) < 6 || !strings.EqualFold(f[0], "ALTER") || !strings.EqualFold(f[1], "TABLE") ||
		!strings.EqualFold(f[3], "ADD") || !strings.EqualFold(f[4], "COLUMN") {
		return "", false
	}
	return strings.Trim(f[5], "\"`[]"), true
}

// ReapplyIdentityMigration runs one identity migration's SQL again, for a test
// that proves what that migration does to data it did not see the first time.
// It records nothing, and no later migration is involved.
func ReapplyIdentityMigration(db *sql.DB, version int) error {
	for _, m := range identityMigrations {
		if m.Version == version {
			return execMigration(db, m.SQL)
		}
	}
	return fmt.Errorf("there is no identity migration %d", version)
}

// everyUnrecordedMigrationRunsFrom is the lowest migration number that is run
// whenever it has no record, however high the numbers already recorded are.
//
// Migration numbers are taken before the work that uses them lands, so they can
// land out of order: 63 can be merged and run before 61 exists. Judged by the
// highest number recorded alone, such a database would skip 61 for ever. So
// from this number up, a migration runs exactly when its own number is not
// recorded.
//
// Below it the highest number recorded still decides, as it always has: older
// databases can lack records for migrations that did run, under numbers that
// were later changed (see renumberBranchMigrations), and running those again
// would fail. Every migration below this number had landed when the rule
// changed, so none of them can arrive late. The number is one above the newest
// migration at that time and it never moves.
//
// What this means for a migration's author: migrations run in the order the
// list gives, but a migration numbered lower than one already landed may run
// after it on some databases. A migration may rely on every migration below
// this number and on any migration that had landed when it was written, never
// on one with a higher number or one not yet landed.
//
// Two rules keep every database on the same order. A migration is added at the
// end of the list when it lands, whatever its number, and is never inserted by
// number: placed before one that had already landed, it would run first on a
// new database and second on an existing one, and only one of those orders
// would have been tested. And a migration that has shipped is never taken out
// of the list; it is undone by a new one. A backup that recorded a migration
// from this number up that the build does not list is refused on restore
// (unknownMigrationIn), so removing one would strand every backup that ran it.
const everyUnrecordedMigrationRunsFrom = 61

// ApplyIdentityMigrations creates the migrations table and applies any pending
// migrations: each one whose number is not recorded, except below
// everyUnrecordedMigrationRunsFrom, where only those above the highest number
// recorded are pending.
func ApplyIdentityMigrations(db *sql.DB) error {
	if err := ensureIdentityMigrationsTable(db); err != nil {
		return fmt.Errorf("failed to create identity migrations table: %w", err)
	}

	if err := renumberBranchMigrations(db); err != nil {
		return err
	}

	recorded, err := identityRecordedVersions(db)
	if err != nil {
		return fmt.Errorf("failed to read the identity migrations recorded: %w", err)
	}
	current := 0
	for v := range recorded {
		current = max(current, v)
	}

	for _, m := range identityMigrations {
		if recorded[m.Version] || (m.Version < everyUnrecordedMigrationRunsFrom && m.Version <= current) {
			continue
		}

		log.Printf("[store] Applying identity migration %d: %s", m.Version, m.Description)

		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("failed to begin transaction for identity migration %d: %w", m.Version, err)
		}

		if err := execMigration(tx, m.SQL); err != nil {
			tx.Rollback()
			return fmt.Errorf("failed to apply identity migration %d: %w", m.Version, err)
		}

		if _, err := tx.Exec(
			`INSERT INTO identity_schema_migrations (version, description) VALUES (?, ?)`,
			m.Version, m.Description,
		); err != nil {
			tx.Rollback()
			return fmt.Errorf("failed to record identity migration %d: %w", m.Version, err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("failed to commit identity migration %d: %w", m.Version, err)
		}

		log.Printf("[store] Identity migration %d applied successfully", m.Version)
	}

	// Seed share_actions from the canonical action registry. Runs after
	// migrations so the table exists; non-destructive (see seedShareActionsFromRegistry).
	if err := seedShareActionsFromRegistry(db); err != nil {
		return fmt.Errorf("failed to seed share actions from registry: %w", err)
	}

	return nil
}

// signatureMigrations are the two migrations that keep every signature over a
// key event, by the start of their description. They were recorded under other
// numbers on installs made before main's migrations 46 to 50 landed: 46 and 47,
// then 47 and 48.
var signatureMigrations = []string{
	"Keep every signature over a key event",
	"Keep every signature over an event a witness holds",
}

// renumberBranchMigrations brings a database that ran the signature migrations
// under an earlier number to the numbers they have now. Left alone, such a
// database would count main's migrations at those numbers as done without
// ever running them, and then run a signature migration a second time and fail
// on a column it already has.
//
// A migration is recognised by what it was recorded as, not by its number. The
// signature migrations' records move to their numbers, and every other
// migration below the newest of them that has no record at its number is run
// and recorded: each of those adds only tables and indexes, guarded, so it
// is safe on any database. Does nothing for any other database.
func renumberBranchMigrations(db *sql.DB) error {
	rows, err := db.Query(`SELECT version, description FROM identity_schema_migrations`)
	if err != nil {
		return fmt.Errorf("failed to read identity migrations: %w", err)
	}
	recorded := map[int]string{}
	for rows.Next() {
		var v int
		var d string
		if err := rows.Scan(&v, &d); err != nil {
			rows.Close()
			return fmt.Errorf("failed to read identity migrations: %w", err)
		}
		recorded[v] = d
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("failed to read identity migrations: %w", err)
	}

	numberOf := func(prefix string) int {
		for _, m := range identityMigrations {
			if strings.HasPrefix(m.Description, prefix) {
				return m.Version
			}
		}
		return 0
	}
	moves := map[int]int{} // recorded number -> number now
	newest := 0
	for _, prefix := range signatureMigrations {
		now := numberOf(prefix)
		if now == 0 {
			return fmt.Errorf("there is no identity migration %q", prefix)
		}
		for v, d := range recorded {
			if strings.HasPrefix(d, prefix) && v != now {
				moves[v] = now
				if now > newest {
					newest = now
				}
			}
		}
	}
	if len(moves) == 0 {
		return nil
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Moved, not rewritten, so each keeps when it was applied. Every number a
	// record moves to is above every number one moves from, so no move lands
	// on a record still to be moved.
	for from, to := range moves {
		if _, err := tx.Exec(`UPDATE identity_schema_migrations SET version = ? WHERE version = ?`, to, from); err != nil {
			return fmt.Errorf("failed to renumber identity migrations: %w", err)
		}
		delete(recorded, from)
	}
	for _, m := range identityMigrations {
		if m.Version >= newest {
			break
		}
		// A number with a record is done, whatever its description says: the
		// descriptions of some early migrations were reworded after installs
		// recorded them.
		if _, done := recorded[m.Version]; done || isSignatureMigration(m.Description) {
			continue
		}
		if _, err := tx.Exec(m.SQL); err != nil {
			return fmt.Errorf("failed to apply identity migration %d: %w", m.Version, err)
		}
		if _, err := tx.Exec(`INSERT INTO identity_schema_migrations (version, description) VALUES (?, ?)`,
			m.Version, m.Description); err != nil {
			return fmt.Errorf("failed to record identity migration %d: %w", m.Version, err)
		}
	}
	return tx.Commit()
}

func isSignatureMigration(description string) bool {
	for _, prefix := range signatureMigrations {
		if strings.HasPrefix(description, prefix) {
			return true
		}
	}
	return false
}

// seedShareActionsFromRegistry inserts any share-menu actions declared in the
// canonical action registry (actions/registry.json) that are not already present
// in share_actions. INSERT OR IGNORE (keyed on action_key) keeps it
// non-destructive: existing rows and any runtime edits (enable/disable,
// Data-Manager changes) are preserved; only missing actions are added. This makes
// "add a share action" a registry change rather than a code change. Actions
// without an assigned wire code yet (e.g. legacy UI placeholders seeded by an
// earlier migration) simply stay as they are until they gain a registry entry.
func seedShareActionsFromRegistry(db *sql.DB) error {
	reg, err := actions.Load()
	if err != nil {
		return err
	}
	for _, a := range reg.ShareMenuActions() {
		enabled := 0
		if a.UI.Enabled {
			enabled = 1
		}
		if _, err := db.Exec(
			`INSERT OR IGNORE INTO share_actions
			   (id, action_key, name, subtitle, icon, is_enabled, sort_order, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))`,
			"sa-"+a.Key, a.Key, a.Name, a.UI.Subtitle, a.UI.Icon, enabled, a.UI.SortOrder,
		); err != nil {
			return fmt.Errorf("seed share action %q: %w", a.Key, err)
		}
	}
	return nil
}

func ensureIdentityMigrationsTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS identity_schema_migrations (
			version      INTEGER PRIMARY KEY,
			description  TEXT NOT NULL,
			applied_at   DATETIME DEFAULT CURRENT_TIMESTAMP
		)
	`)
	return err
}

// identityRecordedVersions returns every migration number recorded as applied.
func identityRecordedVersions(db *sql.DB) (map[int]bool, error) {
	rows, err := db.Query(`SELECT version FROM identity_schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	recorded := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		recorded[v] = true
	}
	return recorded, rows.Err()
}
