'use strict';

//-----------------------------------------------------------------------------
// NELO Permissions Module — per-Issabel-group permissions for the
// middleware (design: nelo-permissions-module-design.md, decisions
// locked by the owner 2026-12-06).
//
// Three layers — page access, action visibility, data scope — defined
// per Issabel ACL group. Issabel stays the identity/group authority:
// groups are READ from acl.db (through acl.js), never written. The
// one exception (owner's order 2026-12-10): extra group memberships
// managed from the Permissions tab are written to acl_membership and
// re-asserted, because Issabel's user screen keeps a single group
// per user while the resolver unions several. The matrix lives here,
// keyed by acl_group.id.
//
// Rules that govern everything below:
//   * union — a user in several groups gets the most permissive grant;
//   * bypass — Issabel group 1 (administrator) passes everything and
//     is never a matrix column; its edits are audited like anyone's;
//   * fail closed — a capability granted to none of the user's groups
//     is denied; a brand-new group starts empty;
//   * until the one-time seed is confirmed (see confirmSeed), the
//     resolver stays OFF and callers fall back to the legacy role
//     matrix, so day one changes nothing.
//-----------------------------------------------------------------------------

const crmdb = require('./crmdb');
const acl = require('./acl');

const BYPASS_GROUP = 1;
const RESOLVE_TTL_MS = 15 * 60 * 1000;

//-----------------------------------------------------------------------------
// the capability catalog (code-defined; every feature ships its own)
//-----------------------------------------------------------------------------
const DATA_LABELS = {
    'customers.view': 'View customers (list & profile)',
    'customers.edit': 'Edit a customer',
    'customers.assign': 'Change a customer owner',
    'customers.claim': 'Claim an unowned customer',
    'tickets.edit': 'Edit / comment on a ticket',
    'tickets.collaborate': 'Collaborate on a ticket (note & status only)',
    'tickets.claim': 'Claim a ticket',
    'tickets.bulk': 'Bulk actions on tickets',
    'tickets.transfer': 'Transfer a ticket',
    'deals.edit': 'Edit / move a deal',
    'deals.assign': 'Change a deal owner',
    'tasks.edit': 'Edit a task',
    'companies.edit': 'Edit a company',
    'quotations.edit': 'Create / edit / send a quotation',
    'quotations.catalog': 'Manage the product catalog',
    'campaigns.edit': 'Create / run campaigns',
    'calls.view': 'View call-center data (monitor, recordings, reports)',
    'wa_tickets.view': 'View WhatsApp chats (whose records)',
};
const PAGE_LABELS = {
    'pages.monitor': 'Live Monitor page',
    'pages.agents': 'Manage Agents page',
    'pages.pauses': 'Pause Reasons page',
    'pages.reports': 'Reports page',
    'pages.report_builder': 'Report Builder page',
    'pages.recordings': 'Call Recordings page',
    'pages.crm_customers': 'CRM — Customers page',
    'pages.crm_tickets': 'CRM — Tickets page',
    'pages.crm_tasks': 'CRM — Tasks page',
    'pages.crm_companies': 'CRM — Companies page',
    'pages.crm_pipeline': 'CRM — Sales Pipeline page',
    'pages.crm_quotations': 'CRM — Quotations page',
    'pages.crm_catalog': 'CRM — Catalog page',
    'pages.crm_campaigns': 'CRM — Campaigns page',
    'pages.crm_reports': 'CRM — Reports page',
    'pages.crm_settings': 'CRM — Settings page',
    'pages.crm_scorecard': 'CRM — KPI Scorecard page',
    'pages.crm_automation': 'CRM — Automation page',
    'pages.wa_tickets': 'WhatsApp — Tickets page',
    'pages.wa_dashboard': 'WhatsApp — Dashboard page',
    'pages.wa_queue': 'WhatsApp — Chat Hub page',
    'pages.wa_settings': 'WhatsApp — Settings page',
    'pages.wa_reports': 'WhatsApp — Reports page',
    'pages.wa_ivr': 'WhatsApp — IVR page',
};
const ACTION_LABELS = {
    'customers.create': 'Create a customer',
    'customers.delete': 'Delete a customer',
    'customers.merge': 'Merge duplicate customers',
    'tickets.create': 'Create a ticket from the queue page',
    'tickets.merge': 'Merge tickets',
    'campaigns.create': 'Create a campaign',
    'campaigns.launch': 'Launch / pause a campaign',
    'reports.export': 'Export / download reports',
    'recordings.play': 'Play a call recording',
    'recordings.download': 'Download a call recording',
    'agents.provision': 'Provision agents (one-click wizard)',
    'settings.manage': 'Edit CRM Settings (incl. this tab)',
    'wa.send_template': 'WhatsApp — Send a template message',
    'wa.transfer': 'WhatsApp — Transfer a chat',
    'wa.unassign': 'WhatsApp — Unassign a chat (back to the queue)',
    'wa.escalate': 'WhatsApp — Escalate to a CRM ticket',
    'wa.edit_contact': 'WhatsApp — Save / edit contact details',
    'wa.close_chat': 'WhatsApp — Close / reopen a chat',
};
const CATALOG = [
    ...Object.keys(PAGE_LABELS).map((key) => ({ key, label: PAGE_LABELS[key], layer: 'page' })),
    ...Object.keys(ACTION_LABELS).map((key) => ({ key, label: ACTION_LABELS[key], layer: 'action' })),
    ...Object.keys(DATA_LABELS).map((key) => ({ key, label: DATA_LABELS[key], layer: 'data' })),
];
const CATALOG_BY_KEY = {};
for (const c of CATALOG) CATALOG_BY_KEY[c.key] = c;

// Page capability -> the Issabel acl_resource (module shell) that is
// its outer door. Used only for the tab's reachability warnings.
const PAGE_RESOURCE = {
    'pages.monitor': 'cc_monitor',
    'pages.agents': 'cc_agents_mgr',
    'pages.pauses': 'cc_pauses',
    'pages.reports': 'cc_reports',
    'pages.report_builder': 'cc_report_builder',
    'pages.recordings': 'cc_recordings',
    'pages.crm_customers': 'cc_crm',
    'pages.crm_tickets': 'cc_crm',
    'pages.crm_companies': 'cc_crm',
    'pages.crm_pipeline': 'cc_crm',
    'pages.crm_reports': 'cc_crm',
    'pages.crm_tasks': 'cc_tasks',
    'pages.crm_settings': 'cc_crm_settings',
    'pages.crm_scorecard': 'cc_crm_scorecard',
    'pages.crm_automation': 'cc_crm_automation',
    'pages.crm_quotations': 'cc_crm_quotations',
    'pages.crm_catalog': 'cc_crm_products',
    'pages.crm_campaigns': 'cc_crm_campaigns',
    'pages.wa_tickets': 'omnichannel_whatsapp',
    'pages.wa_dashboard': 'omnichannel_dashboard',
    'pages.wa_queue': 'omnichannel_queue',
    'pages.wa_settings': 'omnichannel_settings',
    'pages.wa_reports': 'omnichannel_reports',
    'pages.wa_ivr': 'omnichannel_ivr',
};

//-----------------------------------------------------------------------------
// schema (lazy, like the rest of the CRM store)
//-----------------------------------------------------------------------------
let schemaReady = null;
function ensureSchema() {
    if (schemaReady) return schemaReady;
    schemaReady = (async () => {
        const ddl = [
            'CREATE TABLE IF NOT EXISTS perm_group_caps ('
            + 'issabel_group_id INT NOT NULL, '
            + 'capability VARCHAR(64) NOT NULL, '
            + 'value VARCHAR(255) NOT NULL, '
            + 'PRIMARY KEY (issabel_group_id, capability))',
            'CREATE TABLE IF NOT EXISTS perm_user_groups ('
            + 'issabel_user_id INT NOT NULL, '
            + 'issabel_group_id INT NOT NULL, '
            + 'refreshed_at DATETIME NOT NULL, '
            + 'PRIMARY KEY (issabel_user_id, issabel_group_id), '
            + 'INDEX idx_group (issabel_group_id))',
            'CREATE TABLE IF NOT EXISTS perm_audit ('
            + 'id BIGINT AUTO_INCREMENT PRIMARY KEY, '
            + 'actor_issabel_user_id INT NOT NULL, '
            + 'actor_name VARCHAR(64) NULL, '
            + 'issabel_group_id INT NOT NULL, '
            + 'capability VARCHAR(64) NOT NULL, '
            + 'old_value VARCHAR(255) NULL, '
            + 'new_value VARCHAR(255) NULL, '
            + 'created_at DATETIME NOT NULL)',
            'CREATE TABLE IF NOT EXISTS perm_meta ('
            + 'k VARCHAR(64) PRIMARY KEY, '
            + 'v VARCHAR(255) NULL)',
            'CREATE TABLE IF NOT EXISTS perm_group_flags ('
            + 'issabel_group_id INT NOT NULL, '
            + 'flag VARCHAR(32) NOT NULL, '
            + 'PRIMARY KEY (issabel_group_id, flag))',
            'CREATE TABLE IF NOT EXISTS perm_managed_memberships ('
            + 'issabel_user_id INT NOT NULL, '
            + 'issabel_group_id INT NOT NULL, '
            + 'added_by VARCHAR(64) NULL, '
            + 'created_at DATETIME NOT NULL, '
            + 'PRIMARY KEY (issabel_user_id, issabel_group_id))',
            'CREATE TABLE IF NOT EXISTS perm_supervisor_overrides ('
            + 'issabel_user_id INT NOT NULL PRIMARY KEY, '
            + 'cc TINYINT NOT NULL DEFAULT 0, '
            + 'wa TINYINT NOT NULL DEFAULT 0, '
            + 'origin VARCHAR(16) NOT NULL DEFAULT \'grandfather\', '
            + 'wa_synced TINYINT NULL, '
            + 'updated_at DATETIME NOT NULL)',
        ];
        for (const sql of ddl) await crmdb.pool.execute(sql);
    })().catch((e) => { schemaReady = null; throw e; });
    return schemaReady;
}

async function metaGet(key) {
    await ensureSchema();
    const [rows] = await crmdb.pool.execute('SELECT v FROM perm_meta WHERE k = ?', [key]);
    return rows.length ? rows[0].v : null;
}
async function metaSet(key, value) {
    await ensureSchema();
    await crmdb.pool.execute(
        'INSERT INTO perm_meta (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)',
        [key, value == null ? null : String(value)]);
}

//-----------------------------------------------------------------------------
// membership snapshot (acl.db -> memory + perm_user_groups cache)
//-----------------------------------------------------------------------------
let memberSnap = { at: 0, userGroups: new Map(), groupMembers: new Map(), agentByIssabel: new Map(), issabelByAgent: new Map() };
let memberRefreshRunning = null;

async function refreshMemberships() {
    if (memberRefreshRunning) return memberRefreshRunning;
    memberRefreshRunning = (async () => {
        await ensureSchema();
        const rows = await acl.allMemberships();
        const userGroups = new Map();
        const groupMembers = new Map();
        for (const r of rows) {
            if (!userGroups.has(r.user_id)) userGroups.set(r.user_id, new Set());
            userGroups.get(r.user_id).add(r.group_id);
            if (!groupMembers.has(r.group_id)) groupMembers.set(r.group_id, new Set());
            groupMembers.get(r.group_id).add(r.user_id);
        }
        const agentByIssabel = new Map();
        const issabelByAgent = new Map();
        try {
            for (const a of await crmdb.eligibleAgents()) {
                if (a.issabel_user_id) {
                    issabelByAgent.set(Number(a.id), Number(a.issabel_user_id));
                    if (!agentByIssabel.has(Number(a.issabel_user_id))) agentByIssabel.set(Number(a.issabel_user_id), Number(a.id));
                }
            }
        } catch (e) { /* the agent map rebuilds on the next refresh */ }
        // persist the cache table (the group-scope SQL reads it too)
        await crmdb.pool.execute('DELETE FROM perm_user_groups');
        if (rows.length) {
            const vals = [];
            const params = [];
            for (const r of rows) { vals.push('(?, ?, NOW())'); params.push(r.user_id, r.group_id); }
            for (let i = 0; i < vals.length; i += 400) {
                await crmdb.pool.execute(
                    'INSERT INTO perm_user_groups (issabel_user_id, issabel_group_id, refreshed_at) VALUES '
                    + vals.slice(i, i + 400).join(', '), params.slice(i * 2, (i + 400) * 2));
            }
        }
        memberSnap = { at: Date.now(), userGroups, groupMembers, agentByIssabel, issabelByAgent };
        return memberSnap;
    })().catch((e) => {
        console.warn('perm: membership refresh failed: ' + e.message);
        return memberSnap;
    }).finally(() => { memberRefreshRunning = null; });
    return memberRefreshRunning;
}

async function snapshot() {
    if (Date.now() - memberSnap.at > RESOLVE_TTL_MS) await refreshMemberships();
    return memberSnap;
}

//-----------------------------------------------------------------------------
// scope values: 'none' | 'own' | 'any' | 'groups:<id,id,...>'
//-----------------------------------------------------------------------------
function parseScope(value) {
    const v = String(value || 'none');
    if (v === 'any' || v === 'own' || v === 'none') return { mode: v, groups: [] };
    if (v.startsWith('groups:')) {
        const groups = v.slice(7).split(',').map((x) => Number(x)).filter((n) => Number.isFinite(n) && n > 0);
        return { mode: 'groups', groups: [...new Set(groups)].sort((a, b) => a - b) };
    }
    return { mode: 'none', groups: [] };
}
function formatScope(parsed) {
    if (parsed.mode === 'groups') return parsed.groups.length ? 'groups:' + parsed.groups.join(',') : 'none';
    return parsed.mode;
}
// Union — the most permissive wins; group sets merge. A groups grant
// always includes the viewer's own records at enforcement time, so
// groups outranks own here.
function unionScopes(values) {
    let any = false;
    let own = false;
    const gset = new Set();
    for (const v of values) {
        const p = parseScope(v);
        if (p.mode === 'any') any = true;
        else if (p.mode === 'own') own = true;
        else if (p.mode === 'groups') p.groups.forEach((g) => gset.add(g));
    }
    if (any) return 'any';
    if (gset.size) return 'groups:' + [...gset].sort((a, b) => a - b).join(',');
    if (own) return 'own';
    return 'none';
}
function validValue(cap, value) {
    const c = CATALOG_BY_KEY[cap];
    if (!c) return false;
    if (c.layer === 'data') {
        const p = parseScope(value);
        return formatScope(p) === String(value);
    }
    return value === 'allow' || value === '';
}

//-----------------------------------------------------------------------------
// the matrix
//-----------------------------------------------------------------------------
let matrixCache = null;
let matrixCacheAt = 0;
async function loadMatrix() {
    if (matrixCache && Date.now() - matrixCacheAt < 30000) return matrixCache;
    await ensureSchema();
    const [rows] = await crmdb.pool.execute('SELECT issabel_group_id, capability, value FROM perm_group_caps');
    const out = {};
    for (const r of rows) {
        if (!CATALOG_BY_KEY[r.capability]) continue;
        (out[r.issabel_group_id] = out[r.issabel_group_id] || {})[r.capability] = r.value;
    }
    matrixCache = out;
    matrixCacheAt = Date.now();
    return out;
}
function invalidateMatrix() { matrixCache = null; resolveCache.clear(); }

// Save a batch of cell changes. Computes the diff against the stored
// matrix, writes only real changes, and writes one audit row per
// changed cell — the audit is generated FROM the diff.
async function saveChanges(actor, changes) {
    await ensureSchema();
    const matrix = await loadMatrix();
    const diff = [];
    for (const ch of changes || []) {
        const gid = Number(ch.group);
        const cap = String(ch.capability || '');
        if (!Number.isFinite(gid) || gid <= 0 || gid === BYPASS_GROUP) continue;
        if (!CATALOG_BY_KEY[cap]) continue;
        let value = String(ch.value == null ? '' : ch.value);
        if (CATALOG_BY_KEY[cap].layer === 'data') {
            if (!validValue(cap, value)) continue;
        } else {
            value = value === 'allow' ? 'allow' : '';
        }
        const old = (matrix[gid] || {})[cap] || '';
        if (old === value) continue;
        diff.push({ group: gid, capability: cap, old_value: old || null, new_value: value || null });
    }
    for (const d of diff) {
        if (d.new_value == null) {
            await crmdb.pool.execute('DELETE FROM perm_group_caps WHERE issabel_group_id = ? AND capability = ?', [d.group, d.capability]);
        } else {
            await crmdb.pool.execute(
                'INSERT INTO perm_group_caps (issabel_group_id, capability, value) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)',
                [d.group, d.capability, d.new_value]);
        }
        await crmdb.pool.execute(
            'INSERT INTO perm_audit (actor_issabel_user_id, actor_name, issabel_group_id, capability, old_value, new_value, created_at) VALUES (?, ?, ?, ?, ?, ?, NOW())',
            [Number(actor.id) || 0, String(actor.name || '').slice(0, 64), d.group, d.capability, d.old_value, d.new_value]);
    }
    if (diff.length) invalidateMatrix();
    return diff;
}

async function listAudit(limit) {
    await ensureSchema();
    const n = Math.min(200, Math.max(1, Number(limit) || 50));
    const [rows] = await crmdb.pool.execute(
        'SELECT id, actor_issabel_user_id, actor_name, issabel_group_id, capability, old_value, new_value, created_at FROM perm_audit ORDER BY id DESC LIMIT ' + n);
    return rows;
}

//-----------------------------------------------------------------------------
// the seed: one-time migration of the legacy role matrix
//-----------------------------------------------------------------------------
const AGENT_PAGE_DEFAULTS = ['pages.crm_customers', 'pages.crm_tickets', 'pages.crm_tasks'];
const AGENT_ACTION_DEFAULTS = ['customers.create', 'tickets.create'];

// One-time completion of the seed: the legacy matrix only carried
// data scopes, so the page/action layers started empty for the seed
// groups — including the supervisors, who can open everything
// today. Backfill them to today's behaviour exactly once (guarded
// by a meta flag); only cells with no stored row are written, and
// every write is audited. Later edits in the tab are never undone.
async function backfillPageSeed() {
    await ensureSchema();
    const st = await seedState();
    if (!st.confirmed) return 0;
    const sup = Number(st.supervisor_group) || 0;
    const ag = Number(st.agent_group) || 0;
    let written = 0;
    // Stage 1: the page/action layers for both seed groups.
    if (!(await metaGet('page_seed_v1'))) {
        const matrix = await loadMatrix();
        const changes = [];
        const grant = (gid, cap) => {
            if (!gid || gid === 1) return;
            const cur = (matrix[gid] || {})[cap];
            if (cur === undefined || cur === '') changes.push({ group: gid, capability: cap, value: 'allow' });
        };
        for (const c of CATALOG) {
            if (c.layer === 'page' || c.layer === 'action') grant(sup, c.key);
        }
        for (const k of AGENT_PAGE_DEFAULTS.concat(AGENT_ACTION_DEFAULTS)) grant(ag, k);
        if (changes.length) written += (await saveChanges({ id: 0, name: 'system (seed backfill)' }, changes)).length;
        await metaSet('page_seed_v1', new Date().toISOString());
    }
    // Stage 2: agents play call recordings from the customer
    // timeline today, and recordings.play became an enforced action
    // in phase 2 — the seed agent group must hold it. This stage
    // grants that ONE cell and nothing else, so it can never
    // resurrect a grant the owner removed after stage 1.
    if (!(await metaGet('page_seed_v2'))) {
        if (ag && ag !== 1) {
            const matrix = await loadMatrix();
            const cur = (matrix[ag] || {})['recordings.play'];
            if (cur === undefined || cur === '') {
                written += (await saveChanges({ id: 0, name: 'system (seed backfill)' },
                    [{ group: ag, capability: 'recordings.play', value: 'allow' }])).length;
            }
        }
        await metaSet('page_seed_v2', new Date().toISOString());
    }
    // Stage 3: the same story for campaigns — the data layer
    // (campaigns.edit = own) lets an agent create and launch his own
    // campaigns today, so the new action caps start granted for the
    // seed agent group; the owner can revoke them in the tab and the
    // revocation now actually bites. Only these two cells, only if
    // still empty.
    if (!(await metaGet('page_seed_v3'))) {
        if (ag && ag !== 1) {
            const matrix = await loadMatrix();
            const changes = [];
            for (const cap of ['campaigns.create', 'campaigns.launch']) {
                const cur = (matrix[ag] || {})[cap];
                if (cur === undefined || cur === '') changes.push({ group: ag, capability: cap, value: 'allow' });
            }
            if (changes.length) written += (await saveChanges({ id: 0, name: 'system (seed backfill)' }, changes)).length;
        }
        await metaSet('page_seed_v3', new Date().toISOString());
    }
    // Stage 4: the view/edit split (owner's call, 2026-12-08) —
    // customers.view starts as an exact copy of customers.edit for
    // every group that has one, so the day the read sites move to
    // the view scope nothing changes for anyone; the owner then
    // widens view (e.g. agents: view any, edit own) in the tab.
    if (!(await metaGet('view_seed_v1'))) {
        written += await backfillViewScopes();
        await metaSet('view_seed_v1', new Date().toISOString());
    }
    // Stage 5: the WhatsApp pages enter the matrix (owner's call,
    // 2026-12-09) — day-one equivalents, so the day the WA service
    // starts enforcing the caps nothing changes for anyone: groups
    // flagged WhatsApp-supervisor (and the seed supervisor group)
    // get all six pages; every other group WITH MEMBERS gets
    // tickets + dashboard, the same grant register-menu.sh gives
    // extra groups today. Empty groups are skipped (nobody to
    // affect); only empty cells are ever written.
    if (!(await metaGet('wa_page_seed_v1'))) {
        written += await backfillWaPages();
        await metaSet('wa_page_seed_v1', new Date().toISOString());
    }
    // Stage 6: the Call Center data cap (phase 3 completion,
    // 2026-12-09) — calls.view starts at 'any' for every group in
    // the matrix, exactly today's visibility; the owner narrows it
    // (own / specific groups) in the tab when he wants a group's
    // monitor, recordings and reports scoped to its own calls.
    if (!(await metaGet('calls_view_seed_v1'))) {
        written += await backfillCallsView();
        await metaSet('calls_view_seed_v1', new Date().toISOString());
    }
    // Stage 7: the WhatsApp matrix completion (2026-12-09) — the
    // six action caps and the wa_tickets.view data scope, seeded to
    // today's behaviour (see the planners above).
    if (!(await metaGet('wa_actions_seed_v1'))) {
        written += await backfillWaActions();
        await metaSet('wa_actions_seed_v1', new Date().toISOString());
    }
    return written;
}

// Apply the stage-7 planners: WA action caps + the WA data scope.
// Idempotent; only absent cells are written.
async function backfillWaActions() {
    const matrix = await loadMatrix();
    const flags = await loadGroupFlags();
    const snap = await snapshot();
    const st = await seedState();
    const memberCounts = {};
    for (const [gid, members] of snap.groupMembers) memberCounts[gid] = members.size;
    const supSeed = Number(st.supervisor_group) || 0;
    const changes = [
        ...planWaPageBackfill(matrix, flags, memberCounts, supSeed, WA_ACTION_CAPS, WA_ACTION_CAPS),
        ...planWaScopeBackfill(matrix, flags, memberCounts, supSeed),
    ];
    if (!changes.length) return 0;
    return (await saveChanges({ id: 0, name: 'system (seed backfill)' }, changes)).length;
}

// calls.view = 'any' wherever a group has any matrix presence and
// no calls.view cell yet. Idempotent; never overwrites a scope the
// owner set. Exported for the self-test.
async function backfillCallsView() {
    const matrix = await loadMatrix();
    const st = await seedState();
    const gids = new Set(Object.keys(matrix).map(Number));
    if (Number(st.supervisor_group)) gids.add(Number(st.supervisor_group));
    if (Number(st.agent_group)) gids.add(Number(st.agent_group));
    const changes = [];
    for (const gid of gids) {
        if (!gid || gid === BYPASS_GROUP) continue;
        const cur = (matrix[gid] || {})['calls.view'];
        if (cur === undefined || cur === '') changes.push({ group: gid, capability: 'calls.view', value: 'any' });
    }
    if (!changes.length) return 0;
    return (await saveChanges({ id: 0, name: 'system (seed backfill)' }, changes)).length;
}

const WA_PAGE_CAPS = [
    'pages.wa_tickets', 'pages.wa_dashboard', 'pages.wa_queue',
    'pages.wa_settings', 'pages.wa_reports', 'pages.wa_ivr',
];

// The pure planner for the WhatsApp page backfill: which cells
// SHOULD be written, given the matrix, the group flags, a
// gid -> member-count map and the seed supervisor group. Rules:
// a WhatsApp-supervisor group (flag or seed) gets all six pages;
// any other group WITH MEMBERS gets tickets + dashboard (the
// register-menu.sh extra-group grant); empty groups get nothing;
// group 1 is skipped (bypass needs no cells); a cell that already
// holds a value is never touched. Exported for the self-test.
function planWaPageBackfill(matrix, flags, memberCounts, supSeed, supCaps, memberCaps) {
    const gids = new Set();
    for (const gid of Object.keys(matrix || {})) gids.add(Number(gid));
    for (const gid of Object.keys(flags || {})) gids.add(Number(gid));
    for (const gid of Object.keys(memberCounts || {})) gids.add(Number(gid));
    if (supSeed) gids.add(Number(supSeed));
    const changes = [];
    for (const gid of gids) {
        if (!gid || gid === BYPASS_GROUP) continue;
        const isWaSup = !!((flags || {})[gid] || {}).wa_supervisor || gid === Number(supSeed);
        const caps = isWaSup ? (supCaps || WA_PAGE_CAPS)
            : ((memberCounts || {})[gid] > 0 ? (memberCaps || ['pages.wa_tickets', 'pages.wa_dashboard']) : []);
        for (const cap of caps) {
            const cur = ((matrix || {})[gid] || {})[cap];
            if (cur === undefined || cur === '') changes.push({ group: gid, capability: cap, value: 'allow' });
        }
    }
    return changes;
}

// The WhatsApp action caps (matrix completion, 2026-12-09):
// buttons & operations inside the module. Every agent can do all
// of these today, so the backfill grants them to every group the
// page backfill touched (supervisor-flagged, seed, or membered).
const WA_ACTION_CAPS = [
    'wa.send_template', 'wa.transfer', 'wa.unassign',
    'wa.escalate', 'wa.edit_contact', 'wa.close_chat',
];

// The WhatsApp data-scope seed: wa_tickets.view starts at 'any'
// for WhatsApp-supervisor groups and 'own' for membered groups —
// exactly today's visibility (supervisors see everything, agents
// see their own + the pool). Pure planner; exported for tests.
function planWaScopeBackfill(matrix, flags, memberCounts, supSeed) {
    const gids = new Set();
    for (const gid of Object.keys(matrix || {})) gids.add(Number(gid));
    for (const gid of Object.keys(flags || {})) gids.add(Number(gid));
    for (const gid of Object.keys(memberCounts || {})) gids.add(Number(gid));
    if (supSeed) gids.add(Number(supSeed));
    const changes = [];
    for (const gid of gids) {
        if (!gid || gid === BYPASS_GROUP) continue;
        const cur = ((matrix || {})[gid] || {})['wa_tickets.view'];
        if (cur !== undefined && cur !== '') continue;
        const isWaSup = !!((flags || {})[gid] || {}).wa_supervisor || gid === Number(supSeed);
        if (isWaSup) changes.push({ group: gid, capability: 'wa_tickets.view', value: 'any' });
        else if ((memberCounts || {})[gid] > 0) changes.push({ group: gid, capability: 'wa_tickets.view', value: 'own' });
    }
    return changes;
}

// Resolve a wa_tickets.view scope VALUE into the concrete owner
// set the WhatsApp service enforces: { kind:'any' } or
// { kind:'set', user_ids, pool }. groupMembers is the membership
// snapshot's Map(gid -> Set of issabel user ids). Pure; exported.
function waScopeFromValue(value, uid, groupMembers) {
    const v = String(value || 'none');
    if (v === 'any') return { kind: 'any' };
    if (v === 'own') return { kind: 'set', user_ids: [Number(uid)], pool: true };
    if (v.startsWith('groups:')) {
        const ids = new Set([Number(uid)]);
        for (const part of v.slice(7).split(',')) {
            const gid = Number(part);
            if (!gid || !groupMembers || !groupMembers.get(gid)) continue;
            for (const member of groupMembers.get(gid)) ids.add(Number(member));
        }
        return { kind: 'set', user_ids: [...ids], pool: false };
    }
    return { kind: 'set', user_ids: [], pool: false };
}

// Fill the WhatsApp page cells to today's behaviour (see stage 5
// above). Idempotent: only absent cells are written, so a cell the
// owner deliberately cleared is never resurrected. Exported for
// the self-test.
async function backfillWaPages() {
    const matrix = await loadMatrix();
    const flags = await loadGroupFlags();
    const snap = await snapshot();
    const st = await seedState();
    const memberCounts = {};
    for (const [gid, members] of snap.groupMembers) memberCounts[gid] = members.size;
    const changes = planWaPageBackfill(matrix, flags, memberCounts, Number(st.supervisor_group) || 0);
    if (!changes.length) return 0;
    return (await saveChanges({ id: 0, name: 'system (seed backfill)' }, changes)).length;
}

// Copy customers.edit -> customers.view wherever a group has an
// edit scope but no view scope yet. Idempotent by construction (it
// only fills absent cells) and never overwrites a view scope the
// owner set deliberately. Exported for the self-test.
async function backfillViewScopes() {
    const matrix = await loadMatrix();
    const changes = [];
    for (const gid of Object.keys(matrix)) {
        const g = matrix[gid] || {};
        const cur = g['customers.view'];
        if ((cur === undefined || cur === '') && g['customers.edit'] !== undefined && g['customers.edit'] !== '') {
            changes.push({ group: Number(gid), capability: 'customers.view', value: g['customers.edit'] });
        }
    }
    if (!changes.length) return 0;
    return (await saveChanges({ id: 0, name: 'system (seed backfill)' }, changes)).length;
}

//-----------------------------------------------------------------------------
// supervisor as a GROUP property (the owner's design, 2026-12-07):
// a group can be flagged a call-center supervisor group and/or a
// WhatsApp supervisor group. Membership then DERIVES the agent's
// supervisor flags — the hub no longer asks. Agents who were
// supervisors before the derivation existed keep their status
// through a grandfather override until the owner clears it in the
// tab, so the switch-over never silently demotes anyone.
//-----------------------------------------------------------------------------
const GROUP_FLAGS = ['cc_supervisor', 'wa_supervisor'];
let flagsCache = { at: 0, map: null };

async function loadGroupFlags() {
    if (flagsCache.map && Date.now() - flagsCache.at < 30000) return flagsCache.map;
    await ensureSchema();
    const [rows] = await crmdb.pool.execute('SELECT issabel_group_id, flag FROM perm_group_flags');
    const map = {};
    for (const r of rows) {
        const gid = Number(r.issabel_group_id);
        if (!map[gid]) map[gid] = { cc_supervisor: false, wa_supervisor: false };
        if (GROUP_FLAGS.includes(r.flag)) map[gid][r.flag] = true;
    }
    flagsCache = { at: Date.now(), map };
    return map;
}

async function saveGroupFlags(actor, changes) {
    await ensureSchema();
    const current = await loadGroupFlags();
    const diff = [];
    for (const ch of changes || []) {
        const gid = Number(ch.group);
        const flag = String(ch.flag || '');
        if (!gid || gid === 1 || !GROUP_FLAGS.includes(flag)) continue;
        const value = !!ch.value;
        const old = !!((current[gid] || {})[flag]);
        if (old === value) continue;
        diff.push({ group: gid, flag, value, old });
    }
    for (const d of diff) {
        if (d.value) {
            await crmdb.pool.execute(
                'INSERT IGNORE INTO perm_group_flags (issabel_group_id, flag) VALUES (?, ?)', [d.group, d.flag]);
        } else {
            await crmdb.pool.execute(
                'DELETE FROM perm_group_flags WHERE issabel_group_id = ? AND flag = ?', [d.group, d.flag]);
        }
        await crmdb.pool.execute(
            'INSERT INTO perm_audit (actor_issabel_user_id, actor_name, issabel_group_id, capability, old_value, new_value, created_at) VALUES (?, ?, ?, ?, ?, ?, NOW())',
            [actor && actor.id || 0, actor && actor.name || '', d.group, 'flag:' + d.flag, d.old ? '1' : '0', d.value ? '1' : '0']);
    }
    if (diff.length) flagsCache = { at: 0, map: null };
    return diff;
}

async function getOverride(uid) {
    await ensureSchema();
    const [rows] = await crmdb.pool.execute(
        'SELECT issabel_user_id, cc, wa, origin, wa_synced FROM perm_supervisor_overrides WHERE issabel_user_id = ?', [Number(uid)]);
    if (!rows.length) return null;
    const r = rows[0];
    return { cc: !!r.cc, wa: !!r.wa, origin: r.origin, wa_synced: r.wa_synced === null ? null : !!r.wa_synced };
}

async function listOverrides() {
    await ensureSchema();
    const [rows] = await crmdb.pool.execute(
        'SELECT issabel_user_id, cc, wa, origin, wa_synced FROM perm_supervisor_overrides ORDER BY issabel_user_id');
    return rows.map((r) => ({
        issabel_user_id: Number(r.issabel_user_id), cc: !!r.cc, wa: !!r.wa,
        origin: r.origin, wa_synced: r.wa_synced === null ? null : !!r.wa_synced,
    }));
}

async function setOverride(uid, patch) {
    await ensureSchema();
    const cur = (await getOverride(uid)) || { cc: false, wa: false, origin: 'grandfather', wa_synced: null };
    const next = {
        cc: patch.cc !== undefined ? !!patch.cc : cur.cc,
        wa: patch.wa !== undefined ? !!patch.wa : cur.wa,
        origin: patch.origin || cur.origin || 'grandfather',
        wa_synced: patch.wa_synced !== undefined ? patch.wa_synced : cur.wa_synced,
    };
    await crmdb.pool.execute(
        'INSERT INTO perm_supervisor_overrides (issabel_user_id, cc, wa, origin, wa_synced, updated_at) VALUES (?, ?, ?, ?, ?, NOW()) '
        + 'ON DUPLICATE KEY UPDATE cc = VALUES(cc), wa = VALUES(wa), origin = VALUES(origin), wa_synced = VALUES(wa_synced), updated_at = NOW()',
        [Number(uid), next.cc ? 1 : 0, next.wa ? 1 : 0, next.origin, next.wa_synced === null ? null : (next.wa_synced ? 1 : 0)]);
    return next;
}

async function clearOverride(uid) {
    await ensureSchema();
    await crmdb.pool.execute('DELETE FROM perm_supervisor_overrides WHERE issabel_user_id = ?', [Number(uid)]);
}

//-----------------------------------------------------------------------------
// Managed memberships: Issabel's user screen keeps ONE group per
// user, but acl_membership accepts several rows and the resolver
// unions them. Memberships added from the Permissions tab are
// recorded here and re-asserted by housekeeping, so re-saving the
// user in Issabel's screen (which resets him to the single group in
// its dropdown) cannot silently drop the extra groups. Memberships
// Issabel created itself are not managed and are never touched.
//-----------------------------------------------------------------------------
async function listManagedMemberships() {
    await ensureSchema();
    const [rows] = await crmdb.pool.execute(
        'SELECT issabel_user_id, issabel_group_id FROM perm_managed_memberships ORDER BY issabel_user_id, issabel_group_id');
    return rows.map((r) => ({ issabel_user_id: Number(r.issabel_user_id), issabel_group_id: Number(r.issabel_group_id) }));
}

async function recordManagedMembership(uid, gid, actorName) {
    await ensureSchema();
    await crmdb.pool.execute(
        'INSERT INTO perm_managed_memberships (issabel_user_id, issabel_group_id, added_by, created_at) VALUES (?, ?, ?, NOW()) '
        + 'ON DUPLICATE KEY UPDATE added_by = VALUES(added_by)',
        [Number(uid), Number(gid), actorName || null]);
}

async function forgetManagedMembership(uid, gid) {
    await ensureSchema();
    await crmdb.pool.execute(
        'DELETE FROM perm_managed_memberships WHERE issabel_user_id = ? AND issabel_group_id = ?',
        [Number(uid), Number(gid)]);
}

async function auditMembership(actor, gid, capability, oldValue, newValue) {
    await ensureSchema();
    await crmdb.pool.execute(
        'INSERT INTO perm_audit (actor_issabel_user_id, actor_name, issabel_group_id, capability, old_value, new_value, created_at) VALUES (?, ?, ?, ?, ?, ?, NOW())',
        [actor && actor.id || 0, actor && actor.name || '', Number(gid), capability, oldValue || null, newValue || null]);
}

// Pure: which managed memberships need restoring into acl.db, and
// which are orphans (user or group deleted in Issabel) to forget.
function planMembershipReassert(managed, actualPairs, liveUserIds, liveGroupIds) {
    const actual = new Set((actualPairs || []).map((p) => Number(p.user_id) + '|' + Number(p.group_id)));
    const users = new Set((liveUserIds || []).map(Number));
    const groups = new Set((liveGroupIds || []).map(Number));
    const restore = [];
    const forget = [];
    for (const m of managed || []) {
        const uid = Number(m.issabel_user_id);
        const gid = Number(m.issabel_group_id);
        if (!users.has(uid) || !groups.has(gid)) { forget.push({ issabel_user_id: uid, issabel_group_id: gid }); continue; }
        if (!actual.has(uid + '|' + gid)) restore.push({ issabel_user_id: uid, issabel_group_id: gid });
    }
    return { restore, forget };
}

// The membership guard, run by housekeeping: put back any managed
// membership Issabel's user screen dropped, forget orphans.
async function reassertManagedMemberships() {
    await ensureSchema();
    const managed = await listManagedMemberships();
    if (!managed.length) return 0;
    const [actual, users, groups] = await Promise.all([
        acl.allMemberships(), acl.listUsers(), acl.listGroups(),
    ]);
    const plan = planMembershipReassert(managed, actual, users.map((u) => u.id), groups.map((g) => g.id));
    const nameOf = new Map(users.map((u) => [Number(u.id), u.name]));
    for (const m of plan.restore) {
        await acl.addMembership(m.issabel_user_id, m.issabel_group_id);
        await auditMembership({ id: 0, name: 'system (membership guard)' }, m.issabel_group_id,
            'membership:reassert', null, nameOf.get(m.issabel_user_id) || String(m.issabel_user_id));
    }
    for (const m of plan.forget) await forgetManagedMembership(m.issabel_user_id, m.issabel_group_id);
    return plan.restore.length;
}

// Pure: what supervision a set of group memberships confers.
function supervisorFromGroups(groupIds, flagsByGroup) {
    const out = { cc: false, wa: false, viaCc: [], viaWa: [] };
    for (const gid of groupIds || []) {
        const f = (flagsByGroup || {})[gid];
        if (!f) continue;
        if (f.cc_supervisor) { out.cc = true; out.viaCc.push(Number(gid)); }
        if (f.wa_supervisor) { out.wa = true; out.viaWa.push(Number(gid)); }
    }
    return out;
}

// The effective supervisor state of one Issabel user: group flags
// UNION the grandfather override (when one exists).
async function supervisorFor(uid) {
    const snap = await snapshot();
    const groups = snap.userGroups.get(Number(uid)) || [];
    const flags = await loadGroupFlags();
    const fromGroups = supervisorFromGroups(groups, flags);
    const override = await getOverride(uid);
    return {
        cc: fromGroups.cc || !!(override && override.cc),
        wa: fromGroups.wa || !!(override && override.wa),
        viaCc: fromGroups.viaCc, viaWa: fromGroups.viaWa,
        groups, override: override || null,
    };
}

// One-time activation of the derivation: the seed supervisor group
// is flagged for both surfaces, and every agent who is a supervisor
// TODAY gets a grandfather override so nobody is demoted by the
// switch itself. Runs once (meta flag); later flag edits are the
// owner's, in the tab.
async function seedSupervisorDerivation() {
    await ensureSchema();
    if (await metaGet('supervisor_derivation_v1')) return 0;
    const st = await seedState();
    if (!st.confirmed) return 0;
    let written = 0;
    const sup = Number(st.supervisor_group) || 0;
    if (sup && sup !== 1) {
        const diff = await saveGroupFlags({ id: 0, name: 'system (derivation seed)' }, [
            { group: sup, flag: 'cc_supervisor', value: true },
            { group: sup, flag: 'wa_supervisor', value: true },
        ]);
        written += diff.length;
    }
    const [rows] = await crmdb.pool.execute(
        'SELECT issabel_user_id FROM ' + crmdb.AGENTS + ' WHERE is_supervisor = 1 AND issabel_user_id IS NOT NULL');
    for (const r of rows) {
        await setOverride(Number(r.issabel_user_id), { cc: true, wa: true, origin: 'grandfather', wa_synced: true });
        written++;
    }
    await metaSet('supervisor_derivation_v1', new Date().toISOString());
    return written;
}

// The derivation sweep: recompute every linked agent's supervisor
// state from his groups (+ override) and bring cc_agents.is_supervisor
// in line, auditing each change. Returns the WhatsApp re-sync work
// list (agents whose desired WA supervisor differs from the last
// value known to be synced) for the caller to execute — perm.js has
// no WhatsApp client of its own.
async function deriveSupervisors() {
    await ensureSchema();
    if (!(await isSeeded())) return { changed: [], waWork: [] };
    await seedSupervisorDerivation();
    const [rows] = await crmdb.pool.execute(
        'SELECT id, issabel_user_id, is_supervisor FROM ' + crmdb.AGENTS + ' WHERE issabel_user_id IS NOT NULL AND is_active = 1');
    const changed = [];
    const waWork = [];
    for (const r of rows) {
        const uid = Number(r.issabel_user_id);
        const sup = await supervisorFor(uid);
        const wantCc = !!sup.cc;
        if (wantCc !== !!r.is_supervisor) {
            await crmdb.pool.execute('UPDATE ' + crmdb.AGENTS + ' SET is_supervisor = ? WHERE id = ?', [wantCc ? 1 : 0, r.id]);
            await crmdb.pool.execute(
                'INSERT INTO perm_audit (actor_issabel_user_id, actor_name, issabel_group_id, capability, old_value, new_value, created_at) VALUES (0, ?, ?, ?, ?, ?, NOW())',
                ['system (derivation)', sup.viaCc[0] || 0, 'derived:cc_supervisor', r.is_supervisor ? '1' : '0', wantCc ? '1' : '0']);
            changed.push({ agent_id: r.id, issabel_user_id: uid, cc: wantCc });
        }
        const ov = await getOverride(uid);
        const synced = ov ? ov.wa_synced : null;
        if (synced === null || synced !== !!sup.wa) {
            waWork.push({ agent_id: r.id, issabel_user_id: uid, wa: !!sup.wa, unknown: synced === null });
        }
    }
    return { changed, waWork };
}

async function markWaSynced(uid, value) {
    const cur = await getOverride(uid);
    if (cur) await setOverride(uid, { wa_synced: !!value });
    else await setOverride(uid, { cc: false, wa: false, origin: 'derived', wa_synced: !!value });
}

// The phase-2 enforcement predicate, kept pure for the self-test:
// an inactive resolution (null) never blocks, the bypass group
// never blocks, otherwise the resolved union decides.
function actionAllowed(eff, capKey) {
    if (!eff) return true;
    if (eff.bypass) return true;
    return !!(eff.caps && eff.caps[capKey]);
}

async function seedState() {
    await ensureSchema();
    const confirmed = (await metaGet('seed_confirmed')) === '1';
    const sup = Number(await metaGet('seed_supervisor_group')) || null;
    const ag = Number(await metaGet('seed_agent_group')) || null;
    return { confirmed, supervisor_group: sup, agent_group: ag, proposal: confirmed ? null : await proposeMapping() };
}

// Propose which Issabel group is "the supervisors" and which is "the
// agents" by membership overlap with cc_agents.is_supervisor. Group 1
// is never proposed (it bypasses; it is not an audience).
async function proposeMapping() {
    const snap = await snapshot();
    let agents = [];
    try {
        const [rows] = await crmdb.pool.execute(
            'SELECT id, issabel_user_id, is_supervisor FROM ' + crmdb.AGENTS + ' WHERE is_active = 1 AND issabel_user_id IS NOT NULL');
        agents = rows;
    } catch (e) { agents = []; }
    const supScore = new Map();
    const agScore = new Map();
    for (const a of agents) {
        if (!a.issabel_user_id) continue;
        const gs = snap.userGroups.get(Number(a.issabel_user_id));
        if (!gs) continue;
        for (const g of gs) {
            if (g === BYPASS_GROUP) continue;
            const m = a.is_supervisor ? supScore : agScore;
            m.set(g, (m.get(g) || 0) + 1);
        }
    }
    const best = (m, exclude) => {
        let pick = null;
        let bestN = 0;
        for (const [g, n] of m) {
            if (exclude && exclude.has(g)) continue;
            if (n > bestN || (n === bestN && (pick == null || g < pick))) { pick = g; bestN = n; }
        }
        return pick;
    };
    const sup = best(supScore, null);
    const ag = best(agScore, sup == null ? null : new Set([sup]));
    return { supervisor_group: sup, agent_group: ag };
}

// Copy the legacy matrix into the two chosen groups and retire the
// legacy table (renamed, never dropped — the rollback path). Safe to
// call again: a re-confirm clears the previously seeded groups' data
// rows first, then copies fresh.
async function confirmSeed(actor, supervisorGroup, agentGroup) {
    await ensureSchema();
    const sup = Number(supervisorGroup);
    const ag = Number(agentGroup);
    if (!Number.isFinite(sup) || sup <= 0 || sup === BYPASS_GROUP) throw new Error('pick a supervisor group (not the administrator group)');
    if (!Number.isFinite(ag) || ag <= 0 || ag === BYPASS_GROUP) throw new Error('pick an agent group (not the administrator group)');
    if (sup === ag) throw new Error('the supervisor and agent groups must differ');
    const prevSup = Number(await metaGet('seed_supervisor_group')) || null;
    const prevAg = Number(await metaGet('seed_agent_group')) || null;
    const dataCaps = Object.keys(crmdb.PERMISSION_DEFAULTS);
    for (const g of [prevSup, prevAg]) {
        if (g) {
            await crmdb.pool.execute(
                'DELETE FROM perm_group_caps WHERE issabel_group_id = ? AND capability IN (' + dataCaps.map(() => '?').join(', ') + ')',
                [g, ...dataCaps]);
        }
    }
    const legacy = await crmdb.permissions();
    for (const cap of dataCaps) {
        const row = legacy[cap] || {};
        for (const [gid, aud] of [[sup, 'supervisor'], [ag, 'agent']]) {
            const v = row[aud];
            if (['none', 'own', 'any'].indexOf(v) !== -1) {
                await crmdb.pool.execute(
                    'INSERT INTO perm_group_caps (issabel_group_id, capability, value) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)',
                    [gid, cap, v]);
            }
        }
    }
    await metaSet('seed_supervisor_group', sup);
    await metaSet('seed_agent_group', ag);
    await metaSet('seed_confirmed', '1');
    await metaSet('seed_by', String(actor.name || ''));
    // retire the legacy table (rename only — rollback renames it back)
    try {
        const [has] = await crmdb.pool.execute(
            "SELECT COUNT(*) AS c FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'crm_permissions_legacy'");
        if (!has[0].c) await crmdb.pool.execute('RENAME TABLE crm_permissions TO crm_permissions_legacy');
    } catch (e) { console.warn('perm: legacy rename skipped: ' + e.message); }
    invalidateMatrix();
    return seedState();
}

let seedConfirmedCache = null;
let seedConfirmedAt = 0;
async function isSeeded() {
    if (seedConfirmedCache != null && Date.now() - seedConfirmedAt < 30000) return seedConfirmedCache;
    seedConfirmedCache = (await metaGet('seed_confirmed')) === '1';
    seedConfirmedAt = Date.now();
    return seedConfirmedCache;
}

//-----------------------------------------------------------------------------
// resolution
//-----------------------------------------------------------------------------
const resolveCache = new Map(); // issabel_user_id -> { at, result }
function invalidateResolve(issabelUserId) {
    if (issabelUserId == null) resolveCache.clear();
    else resolveCache.delete(Number(issabelUserId));
}
async function resolveEffective(issabelUserId) {
    const uid = Number(issabelUserId);
    if (!Number.isFinite(uid) || uid <= 0) return null;
    if (!(await isSeeded())) return null;
    const hit = resolveCache.get(uid);
    if (hit && Date.now() - hit.at < RESOLVE_TTL_MS) return hit.result;
    const snap = await snapshot();
    const groups = [...(snap.userGroups.get(uid) || [])].sort((a, b) => a - b);
    const matrix = await loadMatrix();
    const caps = {};
    if (groups.includes(BYPASS_GROUP)) {
        for (const c of CATALOG) caps[c.key] = c.layer === 'data' ? 'any' : true;
        const result = { groups, bypass: true, caps };
        resolveCache.set(uid, { at: Date.now(), result });
        return result;
    }
    for (const c of CATALOG) {
        if (c.layer === 'data') {
            caps[c.key] = unionScopes(groups.map((g) => (matrix[g] || {})[c.key]).filter((v) => v != null && v !== ''));
        } else {
            caps[c.key] = groups.some((g) => (matrix[g] || {})[c.key] === 'allow');
        }
    }
    const result = { groups, bypass: false, caps };
    resolveCache.set(uid, { at: Date.now(), result });
    return result;
}

// The visible set a data scope gives a viewer, for list clamping:
// null for 'any' (no clamp), otherwise { ids, pool } — the cc_agents
// ids whose records are visible, and whether the unassigned pool is
// included. The pool belongs to 'own' only: it is inside no group
// scope (it belongs to no group) and 'none' means nothing at all.
// A group scope includes the viewer himself: gaining a group grant
// never hides your own records.
async function ownerAgentIds(scopeValue, viewerAgentId) {
    const p = parseScope(scopeValue);
    if (p.mode === 'any') return null;
    const me = Number(viewerAgentId) || null;
    if (p.mode === 'none') return { ids: [], pool: false };
    if (p.mode === 'own') return { ids: me ? [me] : [], pool: true };
    const snap = await snapshot();
    const ids = new Set();
    if (me) ids.add(me);
    for (const g of p.groups) {
        const members = snap.groupMembers.get(g);
        if (!members) continue;
        for (const uid of members) {
            const aid = snap.agentByIssabel.get(uid);
            if (aid) ids.add(aid);
        }
    }
    return { ids: [...ids], pool: false };
}

// Is a record (owner/creator are cc_agents ids) inside a data scope?
async function ownerInScope(scopeValue, viewerAgentId, ownerAgentId, creatorAgentId) {
    const p = parseScope(scopeValue);
    if (p.mode === 'any') return true;
    if (p.mode === 'none') return false;
    const me = Number(viewerAgentId) || null;
    const owner = ownerAgentId == null ? null : Number(ownerAgentId);
    const creator = creatorAgentId == null ? null : Number(creatorAgentId);
    if (owner == null || owner === 0) {
        // the unassigned pool: inside 'own' only — under a group
        // scope just for a record the viewer created himself
        if (p.mode === 'own') return true;
        return !!(me && creator != null && creator === me);
    }
    if (me && owner === me) return true;
    if (p.mode === 'own') return !!(me && creator != null && creator === me);
    const set = await ownerAgentIds(scopeValue, viewerAgentId);
    if (set && set.ids.includes(owner)) return true;
    if (set && creator != null && set.ids.includes(creator)) return true;
    return false;
}

//-----------------------------------------------------------------------------
// reachability warnings (read-only cross-check of the two doors)
//-----------------------------------------------------------------------------
async function reachabilityWarnings() {
    const matrix = await loadMatrix();
    const grants = await acl.groupResourceGrants().catch(() => ({}));
    const known = new Set(Object.values(PAGE_RESOURCE));
    const warnings = [];
    for (const gid of Object.keys(matrix)) {
        const g = Number(gid);
        if (g === BYPASS_GROUP) continue;
        const have = new Set(grants[g] || []);
        for (const cap of Object.keys(PAGE_RESOURCE)) {
            const res = PAGE_RESOURCE[cap];
            const allowed = matrix[g][cap] === 'allow';
            if (allowed && have.size && !have.has(res)) warnings.push({ group: g, capability: cap, kind: 'no-menu', resource: res });
            if (!allowed && have.has(res) && known.has(res)) {
                // only warn once per resource, on its first mapped cap
                const firstCap = Object.keys(PAGE_RESOURCE).find((k) => PAGE_RESOURCE[k] === res);
                if (firstCap === cap) warnings.push({ group: g, capability: cap, kind: 'no-cap', resource: res });
            }
        }
    }
    return warnings;
}

module.exports = {
    BYPASS_GROUP,
    CATALOG,
    CATALOG_BY_KEY,
    PAGE_RESOURCE,
    ensureSchema,
    refreshMemberships,
    listManagedMemberships,
    recordManagedMembership,
    forgetManagedMembership,
    auditMembership,
    planMembershipReassert,
    reassertManagedMemberships,
    snapshot,
    parseScope,
    formatScope,
    unionScopes,
    validValue,
    loadMatrix,
    saveChanges,
    listAudit,
    seedState,
    proposeMapping,
    confirmSeed,
    backfillPageSeed,
    backfillViewScopes,
    WA_PAGE_CAPS,
    planWaPageBackfill,
    backfillWaPages,
    backfillCallsView,
    WA_ACTION_CAPS,
    planWaScopeBackfill,
    waScopeFromValue,
    backfillWaActions,
    isSeeded,
    resolveEffective,
    actionAllowed,
    GROUP_FLAGS, loadGroupFlags, saveGroupFlags,
    getOverride, listOverrides, setOverride, clearOverride,
    supervisorFromGroups, supervisorFor, seedSupervisorDerivation,
    deriveSupervisors, markWaSynced,
    invalidateResolve,
    ownerAgentIds,
    ownerInScope,
    reachabilityWarnings,
};
