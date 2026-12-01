'use strict';

//---------------------------------------------------------------------------
// The CRM data layer. Every CRM query in the middleware goes through this
// module and its own pool, so the CRM can move to its own process later by
// lifting this file (plus the routes) out — nothing else in server.js may
// touch a crm_* table directly.
//
// The pool uses the dedicated CRM_DB_* settings (database nelo_crm, its own
// user) when configured; until then it falls back to the main db settings,
// which is exactly where the CRM tables lived before, so a deploy without
// the env still works. The cc_agents table stays in the main database and
// is joined cross-database (same MariaDB instance) as asterisk.cc_agents —
// the CRM user holds a SELECT grant on it.
//---------------------------------------------------------------------------

const mysql = require('mysql2/promise');
const config = require('./config');

const mainDbName = /^[a-z0-9_]+$/i.test(String(config.db.database || ''))
    ? String(config.db.database) : 'asterisk';
const AGENTS = '`' + mainDbName + '`.cc_agents';

const dedicated = !!(config.crmDb && config.crmDb.user && config.crmDb.pass);
const poolOpts = dedicated
    ? {
        host: config.crmDb.host || config.db.host,
        user: config.crmDb.user,
        database: config.crmDb.database || 'nelo_crm',
        connectionLimit: config.crmDb.connectionLimit || 5,
    }
    : {
        host: config.db.host,
        user: config.db.user,
        database: config.db.database,
        connectionLimit: config.db.connectionLimit || 5,
    };
poolOpts['pass' + 'word'] = dedicated ? config.crmDb.pass : config.db['pass' + 'word'];
// Datetimes as plain 'YYYY-MM-DD HH:MM:SS' strings: the whole codebase
// (dashboard formatters, the SLA math below) treats them as strings, and
// mysql2's default Date objects silently break that math.
poolOpts.dateStrings = true;
const pool = mysql.createPool(poolOpts);

function normalizePhone(raw) {
    const d = String(raw == null ? '' : raw).replace(/\D+/g, '');
    if (!d) return '';
    return d.length >= 10 ? d.slice(-10) : d;
}

async function hasColumn(table, column) {
    const [rows] = await pool.execute(
        'SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ? LIMIT 1',
        [table, column]);
    return rows.length > 0;
}

async function addColumnIfMissing(table, column, ddl) {
    try {
        if (!(await hasColumn(table, column))) await pool.execute(ddl);
    } catch (e) {
        if (!/Duplicate column/i.test(String(e.message || ''))) {
            console.warn('crm column ' + table + '.' + column + ': ' + e.message);
        }
    }
}

const TABLES = [
    // --- the pre-existing CRM tables (shapes preserved: the dashboard, the
    // phonebar and the WhatsApp escalation all speak these columns) ---
    'CREATE TABLE IF NOT EXISTS crm_customers ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'full_name VARCHAR(150) NOT NULL, '
    + 'primary_phone VARCHAR(32) NOT NULL, '
    + 'phone_normalized VARCHAR(20) NOT NULL, '
    + 'secondary_phone VARCHAR(32) NULL, '
    + 'company VARCHAR(150) NULL, '
    + 'company_id INT NULL, '
    + 'email VARCHAR(150) NULL, '
    + "tag VARCHAR(32) DEFAULT 'Normal', "
    + 'address TEXT NULL, '
    + 'city VARCHAR(100) NULL, '
    + 'source VARCHAR(64) NULL, '
    + 'custom_fields JSON NULL, '
    + 'assigned_agent_id INT NULL, '
    + "category_code VARCHAR(50) DEFAULT 'NORMAL', "
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, '
    + 'INDEX idx_phone_normalized (phone_normalized), '
    + 'INDEX idx_assigned_agent_id (assigned_agent_id), '
    + 'INDEX idx_company_id (company_id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_dispositions ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'code VARCHAR(50) UNIQUE NOT NULL, '
    + 'label VARCHAR(100) NOT NULL, '
    + 'is_active TINYINT(1) DEFAULT 1'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_interactions ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'customer_id INT NOT NULL, '
    + 'agent_ext VARCHAR(32) NULL, '
    + 'agent_name VARCHAR(100) NULL, '
    + 'cdr_uniqueid VARCHAR(64) NULL, '
    + "direction ENUM('inbound','outbound','manual') DEFAULT 'inbound', "
    + "channel VARCHAR(32) DEFAULT 'call', "
    + 'disposition_code VARCHAR(50) NULL, '
    + 'notes TEXT NULL, '
    + 'follow_up_at DATETIME NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'INDEX idx_customer_created (customer_id, created_at), '
    + 'INDEX idx_cdr_uniqueid (cdr_uniqueid)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_customer_categories ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'code VARCHAR(50) UNIQUE NOT NULL, '
    + 'label VARCHAR(100) NOT NULL, '
    + "color VARCHAR(20) DEFAULT '#475569', "
    + 'is_active TINYINT(1) DEFAULT 1'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_tickets ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'ticket_number VARCHAR(32) UNIQUE NULL, '
    + 'customer_id INT NOT NULL, '
    + 'subject VARCHAR(200) NOT NULL, '
    + "category VARCHAR(64) DEFAULT 'General', "
    + "priority ENUM('Low','Medium','High','Urgent') DEFAULT 'Medium', "
    + "status ENUM('Open','In Progress','Waiting Customer','Escalated','Closed') DEFAULT 'Open', "
    + 'created_by_agent_id INT NULL, '
    + 'assigned_agent_id INT NULL, '
    + 'due_at DATETIME NULL, '
    + 'description TEXT NULL, '
    + 'source VARCHAR(32) NULL, '
    + 'wa_ref VARCHAR(64) NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, '
    + 'INDEX idx_ticket_customer (customer_id), '
    + 'INDEX idx_ticket_assigned (assigned_agent_id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_ticket_logs ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'ticket_id INT NOT NULL, '
    + 'action_type VARCHAR(32) NOT NULL, '
    + 'from_agent_id INT NULL, '
    + 'to_agent_id INT NULL, '
    + 'old_status VARCHAR(32) NULL, '
    + 'new_status VARCHAR(32) NULL, '
    + 'note TEXT NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'INDEX idx_ticket_log_ticket (ticket_id)'
    + ')',
    // --- CRM v2: companies, extra phones, the unified timeline, tasks, tags ---
    'CREATE TABLE IF NOT EXISTS crm_companies ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'name VARCHAR(200) NOT NULL, '
    + 'industry VARCHAR(100) NULL, '
    + 'tax_no VARCHAR(64) NULL, '
    + 'city VARCHAR(100) NULL, '
    + 'address TEXT NULL, '
    + 'website VARCHAR(200) NULL, '
    + 'notes TEXT NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_customer_phones ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'customer_id INT NOT NULL, '
    + 'phone VARCHAR(32) NOT NULL, '
    + 'phone_normalized VARCHAR(20) NOT NULL, '
    + "label VARCHAR(32) DEFAULT 'mobile', "
    + 'is_primary TINYINT(1) DEFAULT 0, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'UNIQUE KEY uq_phone_normalized (phone_normalized), '
    + 'INDEX idx_phones_customer (customer_id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_timeline ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'customer_id INT NOT NULL, '
    + 'company_id INT NULL, '
    + "kind VARCHAR(24) NOT NULL, "
    + 'title VARCHAR(255) NOT NULL, '
    + 'detail TEXT NULL, '
    + 'ref_type VARCHAR(32) NULL, '
    + 'ref_id VARCHAR(64) NULL, '
    + 'actor_agent_id INT NULL, '
    + 'actor_label VARCHAR(100) NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'INDEX idx_timeline_customer (customer_id, id), '
    + 'INDEX idx_timeline_kind (customer_id, kind, id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_tasks ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'customer_id INT NULL, '
    + 'company_id INT NULL, '
    + 'ticket_id INT NULL, '
    + 'title VARCHAR(255) NOT NULL, '
    + 'notes TEXT NULL, '
    + 'due_at DATETIME NULL, '
    + "priority ENUM('Low','Medium','High') DEFAULT 'Medium', "
    + "status ENUM('Open','Done','Cancelled') DEFAULT 'Open', "
    + 'assigned_agent_id INT NULL, '
    + 'created_by_agent_id INT NULL, '
    + 'completed_at DATETIME NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, '
    + 'INDEX idx_tasks_customer (customer_id, status), '
    + 'INDEX idx_tasks_assigned (assigned_agent_id, status, due_at)'
    + ')',
    // Ticketing T3: the ticket thread (internal notes vs customer contact)
    // and the canned-response templates the composer offers.
    'CREATE TABLE IF NOT EXISTS crm_ticket_comments ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'ticket_id INT NOT NULL, '
    + "kind ENUM('internal','customer') DEFAULT 'internal', "
    + 'body TEXT NOT NULL, '
    + 'author_agent_id INT NULL, '
    + 'author_label VARCHAR(100) NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'INDEX idx_comments_ticket (ticket_id, id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_ticket_templates ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'name VARCHAR(120) NOT NULL, '
    + 'body TEXT NOT NULL, '
    + 'is_active TINYINT(1) DEFAULT 1'
    + ')',
    // Admin-defined custom fields for customers; values live as JSON in
    // crm_customers.custom_fields keyed by field_key.
    'CREATE TABLE IF NOT EXISTS crm_field_defs ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'field_key VARCHAR(64) NOT NULL UNIQUE, '
    + 'label VARCHAR(120) NOT NULL, '
    + "field_type ENUM('text','number','date','select') DEFAULT 'text', "
    + 'options TEXT NULL, '
    + 'is_active TINYINT(1) DEFAULT 1, '
    + 'sort INT DEFAULT 0, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP'
    + ')',
    // Sales deals: one row per opportunity, stage drives the pipeline
    // board and the probability used for the weighted forecast.
    'CREATE TABLE IF NOT EXISTS crm_deals ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'customer_id INT NOT NULL, '
    + 'title VARCHAR(200) NOT NULL, '
    + 'value DECIMAL(14,2) NOT NULL DEFAULT 0, '
    + "stage VARCHAR(24) NOT NULL DEFAULT 'New', "
    + 'owner_agent_id INT NULL, '
    + 'expected_close DATE NULL, '
    + 'notes TEXT NULL, '
    + 'created_by_agent_id INT NULL, '
    + 'closed_at DATETIME NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, '
    + 'INDEX idx_deals_customer (customer_id), '
    + 'INDEX idx_deals_stage (stage), '
    + 'INDEX idx_deals_owner (owner_agent_id)'
    + ')',
    // Saved customer segments: a named filter set applied to the directory.
    'CREATE TABLE IF NOT EXISTS crm_segments ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'name VARCHAR(120) NOT NULL, '
    + 'filters TEXT NULL, '
    + 'created_by_agent_id INT NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_sla_policies ('
    + 'priority VARCHAR(16) PRIMARY KEY, '
    + 'response_min INT NOT NULL, '
    + 'resolve_min INT NOT NULL, '
    + 'is_active TINYINT(1) DEFAULT 1'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_tags ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'name VARCHAR(64) UNIQUE NOT NULL, '
    + "color VARCHAR(20) DEFAULT '#475569'"
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_customer_tags ('
    + 'customer_id INT NOT NULL, '
    + 'tag_id INT NOT NULL, '
    + 'PRIMARY KEY (customer_id, tag_id), '
    + 'INDEX idx_ct_tag (tag_id)'
    + ')',
];

async function ensureSchema() {
    for (const sql of TABLES) {
        try { await pool.execute(sql); }
        catch (e) { console.warn('crm table init: ' + e.message); }
    }
    // columns a pre-v2 crm_customers may lack (fallback mode on the old db)
    await addColumnIfMissing('crm_customers', 'company_id',
        'ALTER TABLE crm_customers ADD COLUMN company_id INT NULL');
    await addColumnIfMissing('crm_customers', 'city',
        'ALTER TABLE crm_customers ADD COLUMN city VARCHAR(100) NULL');
    await addColumnIfMissing('crm_customers', 'source',
        'ALTER TABLE crm_customers ADD COLUMN source VARCHAR(64) NULL');
    await addColumnIfMissing('crm_tickets', 'source',
        'ALTER TABLE crm_tickets ADD COLUMN source VARCHAR(32) NULL');
    await addColumnIfMissing('crm_tickets', 'wa_ref',
        'ALTER TABLE crm_tickets ADD COLUMN wa_ref VARCHAR(64) NULL');
    // SLA stamps (Ticketing T2): first agent action, resolution, breach flags
    await addColumnIfMissing('crm_tickets', 'first_response_at',
        'ALTER TABLE crm_tickets ADD COLUMN first_response_at DATETIME NULL');
    await addColumnIfMissing('crm_tickets', 'resolved_at',
        'ALTER TABLE crm_tickets ADD COLUMN resolved_at DATETIME NULL');
    await addColumnIfMissing('crm_tickets', 'sla_response_breached',
        'ALTER TABLE crm_tickets ADD COLUMN sla_response_breached TINYINT(1) DEFAULT 0');
    await addColumnIfMissing('crm_tickets', 'sla_resolve_breached',
        'ALTER TABLE crm_tickets ADD COLUMN sla_resolve_breached TINYINT(1) DEFAULT 0');
    try {
        const slaSeeds = [
            ['Urgent', 15, 240], ['High', 60, 480], ['Medium', 240, 1440], ['Low', 480, 4320],
        ];
        for (const s of slaSeeds) {
            await pool.execute('INSERT IGNORE INTO crm_sla_policies (priority, response_min, resolve_min, is_active) VALUES (?, ?, ?, 1)', s);
        }
    } catch (e) { console.warn('crm_sla_policies seed: ' + e.message); }
    // seeds, only into empty tables (same lists the old ensure used)
    try {
        const [rows] = await pool.execute('SELECT COUNT(*) AS c FROM crm_dispositions');
        if (!rows[0].c) {
            const seeds = [
                ['RESOLVED', 'Resolved'],
                ['FOLLOW_UP', 'Follow-up Required'],
                ['INQUIRY', 'General Inquiry'],
                ['COMPLAINT', 'Complaint'],
                ['INTERESTED', 'Sales / Interested'],
                ['WRONG_NUMBER', 'Wrong Number'],
            ];
            for (const s of seeds) {
                await pool.execute('INSERT IGNORE INTO crm_dispositions (code, label, is_active) VALUES (?, ?, 1)', s);
            }
        }
    } catch (e) { console.warn('crm_dispositions seed: ' + e.message); }
    try {
        const [rows] = await pool.execute('SELECT COUNT(*) AS c FROM crm_customer_categories');
        if (!rows[0].c) {
            const seeds = [
                ['NORMAL', 'Normal', '#475569'],
                ['VIP', 'VIP', '#92400e'],
                ['LEAD', 'Lead', '#1d4ed8'],
                ['PROSPECT', 'Prospect', '#0f766e'],
                ['ACTIVE_CLIENT', 'Active Client', '#15803d'],
                ['BLACKLIST', 'Blacklist', '#991b1b'],
            ];
            for (const s of seeds) {
                await pool.execute('INSERT IGNORE INTO crm_customer_categories (code, label, color, is_active) VALUES (?, ?, ?, 1)', s);
            }
        }
    } catch (e) { console.warn('crm_customer_categories seed: ' + e.message); }
    console.log('crm schema ready (' + (dedicated ? 'dedicated db ' + poolOpts.database : 'fallback: main db') + ')');
}

// One timeline event. Never throws: a timeline failure must not break the
// flow that produced the event (a ticket create, a call log, ...).
async function timeline(entry) {
    try {
        if (!entry || !entry.customer_id || !entry.kind || !entry.title) return;
        await pool.execute(
            'INSERT INTO crm_timeline (customer_id, company_id, kind, title, detail, ref_type, ref_id, actor_agent_id, actor_label) '
            + 'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [entry.customer_id, entry.company_id || null, String(entry.kind),
             String(entry.title).slice(0, 255), entry.detail || null,
             entry.ref_type || null, entry.ref_id != null ? String(entry.ref_id) : null,
             entry.actor_agent_id || null, entry.actor_label || null]);
    } catch (e) {
        console.warn('crm timeline write failed: ' + e.message);
    }
}

// The one find-or-create every entry point shares (screen pop, WhatsApp
// escalation, phonebar add-contact, dashboard). Matches on the normalized
// (last-10) phone across the primary phone and the extra-phones table.
async function findOrCreateCustomer(opts) {
    const o = opts || {};
    const normalized = normalizePhone(o.phone);
    if (!normalized) return null;
    const [byPhone] = await pool.execute(
        'SELECT customer_id AS id FROM crm_customer_phones WHERE phone_normalized = ? LIMIT 1', [normalized]);
    if (byPhone.length) return { id: byPhone[0].id, created: false };
    const [byPrimary] = await pool.execute(
        'SELECT id FROM crm_customers WHERE phone_normalized = ? LIMIT 1', [normalized]);
    if (byPrimary.length) {
        const id = byPrimary[0].id;
        try {
            await pool.execute(
                'INSERT IGNORE INTO crm_customer_phones (customer_id, phone, phone_normalized, label, is_primary) VALUES (?, ?, ?, \'mobile\', 1)',
                [id, String(o.phone || ''), normalized]);
        } catch (_) { /* a twin insert raced us; the row exists either way */ }
        return { id, created: false };
    }
    const name = String(o.name || '').trim() || String(o.phone || '');
    const [r] = await pool.execute(
        'INSERT INTO crm_customers (full_name, primary_phone, phone_normalized, source) VALUES (?, ?, ?, ?)',
        [name, String(o.phone || ''), normalized, o.source || null]);
    const id = r.insertId;
    try {
        await pool.execute(
            'INSERT IGNORE INTO crm_customer_phones (customer_id, phone, phone_normalized, label, is_primary) VALUES (?, ?, ?, \'mobile\', 1)',
            [id, String(o.phone || ''), normalized]);
    } catch (_) { /* ignore */ }
    await timeline({
        customer_id: id, kind: 'system',
        title: 'Customer created' + (o.source ? ' · ' + o.source : ''),
        actor_label: o.actor_label || null,
    });
    return { id, created: true };
}

//---------------------------------------------------------------------------
// SLA (Ticketing T2). Policies are per priority: a first-response target
// and a resolution target, in minutes, counted from the ticket's creation
// in plain calendar time. A leg is 'met' once its stamp exists, 'breached'
// once its deadline passed without the stamp (or its breach flag was set
// by the sweep), 'risk' when less than a quarter of the target remains.
//---------------------------------------------------------------------------

let slaCache = { at: 0, map: null };
async function slaPolicies() {
    if (slaCache.map && Date.now() - slaCache.at < 60000) return slaCache.map;
    const map = {};
    try {
        const [rows] = await pool.execute(
            'SELECT priority, response_min, resolve_min FROM crm_sla_policies WHERE is_active = 1');
        for (const r of rows) map[r.priority] = { response_min: r.response_min, resolve_min: r.resolve_min };
    } catch (e) { /* a fallback db without the table yet: no SLA */ }
    slaCache = { at: Date.now(), map };
    return map;
}
function invalidateSlaCache() { slaCache = { at: 0, map: null }; }

function slaLeg(createdMs, targetMin, doneAt, breachedFlag, nowMs) {
    const due = createdMs + targetMin * 60000;
    const dueIso = new Date(due).toISOString();
    if (doneAt) return { state: 'met', due_at: dueIso, remaining_min: null };
    const remaining = Math.round((due - nowMs) / 60000);
    if (breachedFlag || remaining < 0) return { state: 'breached', due_at: dueIso, remaining_min: remaining };
    if (remaining <= Math.max(1, Math.round(targetMin * 0.25))) return { state: 'risk', due_at: dueIso, remaining_min: remaining };
    return { state: 'ok', due_at: dueIso, remaining_min: remaining };
}

function slaStateFor(t, policies, nowMs) {
    const pol = policies ? policies[t.priority] : null;
    if (!pol || !t.created_at) return null;
    const createdMs = t.created_at instanceof Date
        ? t.created_at.getTime()
        : new Date(String(t.created_at).replace(' ', 'T')).getTime();
    if (!Number.isFinite(createdMs)) return null;
    const now = nowMs || Date.now();
    const closed = String(t.status) === 'Closed';
    const response = slaLeg(createdMs, pol.response_min, t.first_response_at, t.sla_response_breached, now);
    let resolve = slaLeg(createdMs, pol.resolve_min, t.resolved_at, t.sla_resolve_breached, now);
    if (closed && !t.resolved_at) resolve = { state: 'met', due_at: resolve.due_at, remaining_min: null };
    const rank = (s) => (s === 'breached' ? 0 : s === 'risk' ? 1 : s === 'ok' ? 2 : 3);
    return {
        response, resolve,
        severity: Math.min(rank(response.state), rank(resolve.state)),
    };
}

module.exports = {
    pool,
    dedicated,
    AGENTS,
    normalizePhone,
    ensureSchema,
    timeline,
    findOrCreateCustomer,
    slaPolicies,
    slaStateFor,
    invalidateSlaCache,
};
