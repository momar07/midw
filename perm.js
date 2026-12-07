'use strict';

//-----------------------------------------------------------------------------
// NELO Permissions Module — per-Issabel-group permissions for the
// middleware (design: nelo-permissions-module-design.md, decisions
// locked by the owner 2026-12-06).
//
// Three layers — page access, action visibility, data scope — defined
// per Issabel ACL group. Issabel stays the identity/group authority:
// groups and membership are READ from acl.db (through acl.js), never
// written. The matrix lives here, keyed by acl_group.id.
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
    'customers.edit': 'Edit a customer',
    'customers.assign': 'Change a customer owner',
    'customers.claim': 'Claim an unowned customer',
    'tickets.edit': 'Edit / comment on a ticket',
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
    return written;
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
    isSeeded,
    resolveEffective,
    actionAllowed,
    invalidateResolve,
    ownerAgentIds,
    ownerInScope,
    reachabilityWarnings,
};
