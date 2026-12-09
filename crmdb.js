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
    'CREATE TABLE IF NOT EXISTS crm_sources ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'name VARCHAR(80) UNIQUE NOT NULL, '
    + 'is_active TINYINT(1) DEFAULT 1, '
    + 'sort_order INT DEFAULT 0'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_products ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'name VARCHAR(160) NOT NULL, '
    + 'sku VARCHAR(60) DEFAULT \'\', '
    + 'unit VARCHAR(30) DEFAULT \'\', '
    + 'price DECIMAL(14,2) DEFAULT 0, '
    + 'is_active TINYINT(1) DEFAULT 1, '
    + 'sort_order INT DEFAULT 0, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_quotations ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'number VARCHAR(20) UNIQUE, '
    + 'customer_id INT NOT NULL, '
    + 'deal_id INT NULL, '
    + 'created_by_agent_id INT NULL, '
    + 'owner_agent_id INT NULL, '
    + 'status VARCHAR(12) DEFAULT \'draft\', '
    + 'revision INT DEFAULT 1, '
    + 'parent_id INT NULL, '
    + 'currency VARCHAR(8) DEFAULT \'EGP\', '
    + 'subtotal DECIMAL(14,2) DEFAULT 0, '
    + 'discount_value DECIMAL(14,2) DEFAULT 0, '
    + 'discount_is_percent TINYINT(1) DEFAULT 0, '
    + 'discount_amount DECIMAL(14,2) DEFAULT 0, '
    + 'tax_enabled TINYINT(1) DEFAULT 0, '
    + 'tax_rate DECIMAL(5,2) DEFAULT 0, '
    + 'tax_amount DECIMAL(14,2) DEFAULT 0, '
    + 'total DECIMAL(14,2) DEFAULT 0, '
    + 'valid_until DATE NULL, '
    + 'notes TEXT NULL, '
    + 'terms TEXT NULL, '
    + 'sent_at DATETIME NULL, '
    + 'sent_via VARCHAR(20) DEFAULT \'\', '
    + 'decided_at DATETIME NULL, '
    + 'followup_task_id INT NULL, '
    + 'expired_notified TINYINT(1) DEFAULT 0, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, '
    + 'INDEX idx_customer (customer_id), INDEX idx_status (status), INDEX idx_owner (owner_agent_id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_quotation_items ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'quotation_id INT NOT NULL, '
    + 'product_id INT NULL, '
    + 'description VARCHAR(300) NOT NULL, '
    + 'qty DECIMAL(12,2) DEFAULT 1, '
    + 'unit_price DECIMAL(14,2) DEFAULT 0, '
    + 'line_total DECIMAL(14,2) DEFAULT 0, '
    + 'sort_order INT DEFAULT 0, '
    + 'INDEX idx_quotation (quotation_id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_permissions ('
    + 'capability VARCHAR(64) NOT NULL, '
    + 'audience VARCHAR(16) NOT NULL, '
    + 'scope VARCHAR(8) NOT NULL DEFAULT \'own\', '
    + 'PRIMARY KEY (capability, audience)'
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
    // Notification Center (Phase 1+2, his approval 2026-12-02): the
    // persistent memory behind the dashboard bell. Toasts stay
    // live-only; every important event ALSO writes a row here so an
    // agent who was away finds it. recipient_agent_id = cc_agents.id;
    // for_admins rows serve the platform-admin sessions (no agent id).
    // Read rows are swept after 90 days; unread rows are never swept.
    'CREATE TABLE IF NOT EXISTS crm_notifications ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'recipient_agent_id INT NULL, '
    + 'for_admins TINYINT NOT NULL DEFAULT 0, '
    + 'kind VARCHAR(40) NOT NULL, '
    + 'title VARCHAR(200) NOT NULL, '
    + 'body VARCHAR(500) NULL, '
    + 'link_kind VARCHAR(30) NULL, '
    + 'link_id INT NULL, '
    + 'is_read TINYINT NOT NULL DEFAULT 0, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'INDEX idx_notif_recipient (recipient_agent_id, is_read, created_at), '
    + 'INDEX idx_notif_admins (for_admins, is_read, created_at)'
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
    // Campaigns module (2026-12-02): one module, three channels
    // (call / whatsapp / sms). Leads carry their own owner from the
    // campaign distribution — separate from customer ownership.
    'CREATE TABLE IF NOT EXISTS crm_campaigns ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'name VARCHAR(160) NOT NULL, '
    + "channel VARCHAR(16) NOT NULL DEFAULT 'whatsapp', "
    + 'mode VARCHAR(16) NULL, '
    + "status VARCHAR(16) NOT NULL DEFAULT 'draft', "
    + 'audience TEXT NULL, '
    + 'message_text TEXT NULL, '
    + 'script_notes TEXT NULL, '
    + 'channel_account_id INT NULL, '
    + 'sms_provider_id INT NULL, '
    + 'strategy VARCHAR(24) NULL, '
    + 'rate_per_min INT NOT NULL DEFAULT 20, '
    + "work_start VARCHAR(5) NOT NULL DEFAULT '09:00', "
    + "work_end VARCHAR(5) NOT NULL DEFAULT '21:00', "
    + "work_days VARCHAR(32) NOT NULL DEFAULT '0,1,2,3,4,5,6', "
    + 'retry_max INT NOT NULL DEFAULT 2, '
    + 'retry_delay_min INT NOT NULL DEFAULT 60, '
    + 'start_at DATETIME NULL, '
    + 'created_by_agent_id INT NULL, '
    + 'started_at DATETIME NULL, '
    + 'finished_at DATETIME NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, '
    + 'INDEX idx_camp_status (status)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_campaign_agents ('
    + 'campaign_id INT NOT NULL, '
    + 'agent_id INT NOT NULL, '
    + 'PRIMARY KEY (campaign_id, agent_id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_campaign_leads ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'campaign_id INT NOT NULL, '
    + 'customer_id INT NULL, '
    + 'phone VARCHAR(20) NOT NULL, '
    + 'name VARCHAR(160) NULL, '
    + 'extra TEXT NULL, '
    + 'owner_agent_id INT NULL, '
    + "state VARCHAR(16) NOT NULL DEFAULT 'new', "
    + 'attempts INT NOT NULL DEFAULT 0, '
    + 'next_attempt_at DATETIME NULL, '
    + 'last_result VARCHAR(60) NULL, '
    + 'last_error VARCHAR(300) NULL, '
    + 'wa_ticket_id INT NULL, '
    + 'provider_msg_id VARCHAR(120) NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, '
    + 'INDEX idx_clead_camp_state (campaign_id, state), '
    + 'INDEX idx_clead_phone (phone), '
    + 'INDEX idx_clead_owner (owner_agent_id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_campaign_attempts ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'campaign_id INT NOT NULL, '
    + 'lead_id INT NOT NULL, '
    + 'agent_id INT NULL, '
    + 'result VARCHAR(60) NULL, '
    + 'detail VARCHAR(300) NULL, '
    + 'ref VARCHAR(120) NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'INDEX idx_catt_camp (campaign_id), '
    + 'INDEX idx_catt_lead (lead_id)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_sms_providers ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'name VARCHAR(120) NOT NULL, '
    + 'config TEXT NULL, '
    + 'secret VARCHAR(300) NULL, '
    + 'webhook_token VARCHAR(48) NULL, '
    + 'is_active TINYINT(1) DEFAULT 1, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_dnc ('
    + 'phone VARCHAR(20) PRIMARY KEY, '
    + 'reason VARCHAR(200) NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP'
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
    'CREATE TABLE IF NOT EXISTS crm_settings ('
    + 'skey VARCHAR(64) PRIMARY KEY, '
    + 'svalue TEXT NULL'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_kpi_targets ('
    + 'agent_id INT NOT NULL, '
    + 'ym CHAR(7) NOT NULL, '
    + 'won_value DECIMAL(14,2) DEFAULT 0, '
    + 'activity_calls INT DEFAULT 0, '
    + 'deals_created INT DEFAULT 0, '
    + 'PRIMARY KEY (agent_id, ym)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_rules ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'name VARCHAR(120) NOT NULL, '
    + 'trigger_type VARCHAR(32) NOT NULL, '
    + 'conditions TEXT NULL, '
    + 'actions TEXT NULL, '
    + 'is_active TINYINT(1) DEFAULT 1, '
    + 'created_by_agent_id INT NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'INDEX idx_rules_trigger (trigger_type, is_active)'
    + ')',
    'CREATE TABLE IF NOT EXISTS crm_rule_runs ('
    + 'id INT AUTO_INCREMENT PRIMARY KEY, '
    + 'rule_id INT NOT NULL, '
    + 'entity_type VARCHAR(24) NOT NULL, '
    + 'entity_id INT NOT NULL, '
    + 'fired_key VARCHAR(120) NOT NULL, '
    + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
    + 'UNIQUE KEY uq_rule_run (rule_id, entity_type, entity_id, fired_key)'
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
    // Ownership & distribution (CRM Phase 2): assignment stamps.
    await addColumnIfMissing('crm_customers', 'owner_assigned_at',
        'ALTER TABLE crm_customers ADD COLUMN owner_assigned_at DATETIME NULL');
    await addColumnIfMissing('crm_quotations', 'replied_at',
        'ALTER TABLE crm_quotations ADD COLUMN replied_at DATETIME NULL');
    await addColumnIfMissing('crm_tasks', 'overdue_notified_at',
        'ALTER TABLE crm_tasks ADD COLUMN overdue_notified_at DATETIME NULL');
    await addColumnIfMissing('crm_customers', 'first_contact_at',
        'ALTER TABLE crm_customers ADD COLUMN first_contact_at DATETIME NULL');
    await addColumnIfMissing('crm_customers', 'first_contact_breaches',
        'ALTER TABLE crm_customers ADD COLUMN first_contact_breaches INT DEFAULT 0');
    // Call dispositions (wrap-up): chip color, follow-up requirement, the
    // optional quick action (materialized as a real automation rule,
    // rule_id), and display order.
    await addColumnIfMissing('crm_dispositions', 'color',
        "ALTER TABLE crm_dispositions ADD COLUMN color VARCHAR(16) DEFAULT '#0d6efd'");
    await addColumnIfMissing('crm_dispositions', 'requires_follow_up',
        'ALTER TABLE crm_dispositions ADD COLUMN requires_follow_up TINYINT(1) DEFAULT 0');
    await addColumnIfMissing('crm_dispositions', 'quick_action',
        "ALTER TABLE crm_dispositions ADD COLUMN quick_action VARCHAR(24) DEFAULT 'none'");
    await addColumnIfMissing('crm_dispositions', 'quick_stage',
        'ALTER TABLE crm_dispositions ADD COLUMN quick_stage VARCHAR(24) NULL');
    await addColumnIfMissing('crm_dispositions', 'rule_id',
        'ALTER TABLE crm_dispositions ADD COLUMN rule_id INT NULL');
    await addColumnIfMissing('crm_dispositions', 'sort_order',
        'ALTER TABLE crm_dispositions ADD COLUMN sort_order INT DEFAULT 0');
    // The follow-up task a wrap-up created for an interaction (create once).
    await addColumnIfMissing('crm_interactions', 'followup_task_id',
        'ALTER TABLE crm_interactions ADD COLUMN followup_task_id INT NULL');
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
        const [rows] = await pool.execute('SELECT COUNT(*) AS c FROM crm_sources');
        if (!rows[0].c) {
            const seeds = ['WhatsApp', 'Facebook', 'Phone call', 'Walk-in', 'Website', 'Other'];
            for (let i = 0; i < seeds.length; i++) {
                await pool.execute('INSERT IGNORE INTO crm_sources (name, is_active, sort_order) VALUES (?, 1, ?)', [seeds[i], i + 1]);
            }
        }
    } catch (e) { console.warn('crm_sources seed: ' + e.message); }
    try {
        for (const cap of Object.keys(PERMISSION_DEFAULTS)) {
            for (const aud of ['agent', 'supervisor']) {
                await pool.execute('INSERT IGNORE INTO crm_permissions (capability, audience, scope) VALUES (?, ?, ?)',
                    [cap, aud, PERMISSION_DEFAULTS[cap][aud]]);
            }
        }
    } catch (e) { console.warn('crm_permissions seed: ' + e.message); }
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

// Lookup ONLY (never creates): the customer a phone number belongs to,
// or null. The call auto-logger uses this — an unknown number must not
// spawn a customer record just because it called.
async function findCustomerByPhone(rawPhone) {
    const normalized = normalizePhone(rawPhone);
    if (!normalized) return null;
    const [extra] = await pool.execute(
        'SELECT customer_id AS id FROM crm_customer_phones WHERE phone_normalized = ? LIMIT 1', [normalized]);
    if (extra.length) {
        const [c] = await pool.execute('SELECT * FROM crm_customers WHERE id = ?', [extra[0].id]);
        return c[0] || null;
    }
    const [main] = await pool.execute(
        'SELECT * FROM crm_customers WHERE phone_normalized = ? LIMIT 1', [normalized]);
    return main[0] || null;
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

// ---------------------------------------------------------------------
// CRM settings + ownership & distribution (Phase 2). Settings live in
// crm_settings (key/value); the typed view below carries the defaults
// the owner picked: strategy selectable, first-contact SLA optional.
const SETTINGS_DEFAULTS = {
    distribution_strategy: 'least_loaded', // least_loaded | round_robin | top_kpi | manual
    first_contact_sla_enabled: 1,
    first_contact_sla_minutes: 120,
    owner_ring_seconds: 20,
    // Call dispositions (wrap-up): master switch + mandatory flag. The
    // choices themselves live in crm_dispositions (per-company data).
    dispositions_enabled: 1,
    dispositions_required: 0,
    // Phonebar wrap-up popup display seconds (his design, 2026-12-08):
    // configured here in the Call Center settings, read by the phonebar
    // at login. The call-blocking itself is Asterisk's native queue
    // wrapuptime — the two values should be kept equal.
    wrapup_popup_seconds: 4,
    // Per-company kill switch for the phonebar popup itself (his ask,
    // 2026-12-08): some companies do not want it at all. Off = the
    // phonebar shows no popup and no badge; the web wrap-up remains.
    wrapup_popup_enabled: 1,
    // Per-company WhatsApp switch for the phonebar (his ask, 2026-12-08):
    // companies that do not run WhatsApp get no WhatsApp button in the
    // phonebar, no relayed updates, and no bridge traffic. The flag
    // rides the /api/login response into the agent state.
    phonebar_whatsapp_enabled: 1,
    team_chat_enabled: 1,
    // Quotations: tax, validity and follow-up defaults plus the
    // company block printed on the document — all Settings options.
    quo_tax_enabled: 0,
    quo_tax_rate: 14,
    quo_valid_days: 14,
    quo_followup_days: 2,
    quo_company_name: 'Nelo',
    quo_company_address: '',
    quo_company_phone: '',
    quo_company_tax: '',
    quo_terms: '',
    // KPI scorecard family weights (his approved defaults, Settings-editable)
    kpi_w_results: 30,
    kpi_w_activity: 20,
    kpi_w_pipeline: 20,
    kpi_w_speed: 15,
    kpi_w_quality: 15,
};
let settingsCache = null;
let settingsCacheAt = 0;

async function getSettings() {
    if (settingsCache && Date.now() - settingsCacheAt < 30000) return settingsCache;
    const out = Object.assign({}, SETTINGS_DEFAULTS);
    try {
        const [rows] = await pool.execute('SELECT skey, svalue FROM crm_settings');
        for (const r of rows) {
            if (!(r.skey in out)) continue;
            if (typeof SETTINGS_DEFAULTS[r.skey] === 'number') {
                const n = parseInt(r.svalue, 10);
                if (Number.isFinite(n)) out[r.skey] = n;
            } else {
                out[r.skey] = String(r.svalue);
            }
        }
    } catch (e) { /* table may not exist yet on first boot */ }
    settingsCache = out;
    settingsCacheAt = Date.now();
    return out;
}

async function setSetting(key, value) {
    await pool.execute(
        'INSERT INTO crm_settings (skey, svalue) VALUES (?, ?) ON DUPLICATE KEY UPDATE svalue = VALUES(svalue)',
        [key, String(value)]);
    settingsCache = null;
}

//---------------------------------------------------------------------------
// Record-level permissions: a dynamic matrix (CRM Settings edits it;
// the API guards and the dashboard buttons read the same rows).
// scope per capability per audience: 'any' = any record, 'own' =
// his own or unowned (creations count as his), 'none' = never.
// Admins (non-agent sessions) always pass and are not in the matrix.
//---------------------------------------------------------------------------
const PERMISSION_DEFAULTS = {
    'customers.view': { agent: 'own', supervisor: 'any' },
    'customers.edit': { agent: 'own', supervisor: 'any' },
    'customers.assign': { agent: 'none', supervisor: 'any' },
    'customers.claim': { agent: 'own', supervisor: 'any' },
    'tickets.edit': { agent: 'own', supervisor: 'any' },
    'tickets.collaborate': { agent: 'none', supervisor: 'any' },
    'tickets.claim': { agent: 'own', supervisor: 'any' },
    'tickets.bulk': { agent: 'none', supervisor: 'any' },
    'tickets.transfer': { agent: 'own', supervisor: 'any' },
    'deals.edit': { agent: 'own', supervisor: 'any' },
    'deals.assign': { agent: 'none', supervisor: 'any' },
    'tasks.edit': { agent: 'own', supervisor: 'any' },
    'companies.edit': { agent: 'none', supervisor: 'any' },
    'quotations.edit': { agent: 'own', supervisor: 'any' },
    'quotations.catalog': { agent: 'none', supervisor: 'any' },
    'campaigns.edit': { agent: 'own', supervisor: 'any' },
    'calls.view': { agent: 'any', supervisor: 'any' },
};
let permCache = null;
let permCacheAt = 0;

async function permissions() {
    if (permCache && Date.now() - permCacheAt < 30000) return permCache;
    const out = {};
    for (const cap of Object.keys(PERMISSION_DEFAULTS)) out[cap] = Object.assign({}, PERMISSION_DEFAULTS[cap]);
    try {
        let rows;
        try {
            [rows] = await pool.execute('SELECT capability, audience, scope FROM crm_permissions');
        } catch (e) {
            // The Permissions Module seed renames the table on
            // migration; the legacy matrix still answers from the
            // renamed copy so a rollback (or the fallback path)
            // keeps the owner's customized values, not the defaults.
            [rows] = await pool.execute('SELECT capability, audience, scope FROM crm_permissions_legacy');
        }
        for (const r of rows) {
            if (out[r.capability] && (r.audience === 'agent' || r.audience === 'supervisor')
                && ['none', 'own', 'any'].indexOf(r.scope) !== -1) {
                out[r.capability][r.audience] = r.scope;
            }
        }
    } catch (e) { /* table may not exist yet on first boot */ }
    permCache = out;
    permCacheAt = Date.now();
    return out;
}

async function setPermission(capability, audience, scope) {
    await pool.execute(
        'INSERT INTO crm_permissions (capability, audience, scope) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE scope = VALUES(scope)',
        [capability, audience, scope]);
    permCache = null;
}

async function eligibleAgents() {
    const [rows] = await pool.execute(
        'SELECT id, username, agent_name, sip_extension, issabel_user_id FROM ' + AGENTS + ' WHERE is_active = 1 ORDER BY id');
    return rows;
}

async function agentLoads() {
    const [rows] = await pool.execute(
        'SELECT a.id AS agent_id, ('
        + '(SELECT COUNT(*) FROM crm_tickets t WHERE t.assigned_agent_id = a.id AND t.status <> \'Closed\') + '
        + '(SELECT COUNT(*) FROM crm_tasks tk WHERE tk.assigned_agent_id = a.id AND tk.status = \'Open\') + '
        + '(SELECT COUNT(*) FROM crm_deals d WHERE d.owner_agent_id = a.id AND d.stage NOT IN (\'Won\', \'Lost\'))'
        + ') AS load_count FROM ' + AGENTS + ' a WHERE a.is_active = 1');
    const map = {};
    for (const r of rows) map[r.agent_id] = r.load_count;
    return map;
}

// Provisional KPI score (last 30 days) until the full scorecard lands:
// won value dominates, then resolutions, done tasks and logged calls.
async function agentScores() {
  try {
    const [rows] = await pool.execute(
        'SELECT a.id AS agent_id, ('
        + '(SELECT COALESCE(SUM(d.value), 0) / 1000 FROM crm_deals d WHERE d.owner_agent_id = a.id AND d.stage = \'Won\' AND d.closed_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) + '
        + '(SELECT COUNT(*) * 10 FROM crm_tickets t WHERE t.assigned_agent_id = a.id AND t.status = \'Closed\' AND t.resolved_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) + '
        + '(SELECT COUNT(*) * 2 FROM crm_tasks tk WHERE tk.assigned_agent_id = a.id AND tk.status = \'Done\' AND tk.completed_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) + '
        + '(SELECT COUNT(*) FROM crm_interactions i WHERE i.agent_ext = a.sip_extension AND i.created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY))'
        + ') AS score FROM ' + AGENTS + ' a WHERE a.is_active = 1');
    const map = {};
    for (const r of rows) map[r.agent_id] = Number(r.score) || 0;
    return map;
  } catch (e) { return {}; }
}

async function pickDistAgent(strategy, excludeId, scoreMap) {
    const agents = (await eligibleAgents()).filter(a => !excludeId || a.id !== excludeId);
    if (!agents.length) return null;
    if (strategy === 'round_robin') {
        let cursor = 0;
        try {
            const [rows] = await pool.execute("SELECT svalue FROM crm_settings WHERE skey = 'rr_cursor'");
            if (rows.length) cursor = parseInt(rows[0].svalue, 10) || 0;
        } catch (e) { /* first run */ }
        const next = agents.find(a => a.id > cursor) || agents[0];
        await setSetting('rr_cursor', next.id);
        return next.id;
    }
    if (strategy === 'top_kpi') {
        // A caller-computed scorecard map wins; the built-in provisional
        // score is only the fallback.
        const scores = scoreMap || await agentScores();
        const loads = await agentLoads();
        let best = null;
        for (const a of agents) {
            const s = scores[a.id] || 0;
            const l = loads[a.id] || 0;
            if (!best || s > best.s || (s === best.s && l < best.l)) best = { id: a.id, s, l };
        }
        return best ? best.id : null;
    }
    // least_loaded (default)
    const loads = await agentLoads();
    let best = null;
    for (const a of agents) {
        const l = loads[a.id] || 0;
        if (!best || l < best.l) best = { id: a.id, l };
    }
    return best ? best.id : null;
}

// Give a customer an owner: stamps the assignment clock, resets the
// first-contact state (unless keepBreaches), opens the first-contact
// task when the SLA is on, and writes the timeline event.
async function assignOwner(customerId, agentId, via, actorAgentId, keepBreaches) {
    const [agents] = await pool.execute(
        'SELECT COALESCE(agent_name, username) AS name FROM ' + AGENTS + ' WHERE id = ? LIMIT 1', [agentId]);
    const agentName = agents.length ? agents[0].name : ('agent ' + agentId);
    const [cust] = await pool.execute('SELECT full_name FROM crm_customers WHERE id = ? LIMIT 1', [customerId]);
    const custName = cust.length ? cust[0].full_name : ('customer ' + customerId);
    await pool.execute(
        'UPDATE crm_customers SET assigned_agent_id = ?, owner_assigned_at = NOW(), first_contact_at = NULL'
        + (keepBreaches ? '' : ', first_contact_breaches = 0') + ' WHERE id = ?',
        [agentId, customerId]);
    const settings = await getSettings();
    if (settings.first_contact_sla_enabled) {
        // A previous owner's still-open first-contact task is superseded.
        await pool.execute(
            "UPDATE crm_tasks SET status = 'Done', completed_at = NOW() WHERE customer_id = ? AND status = 'Open' AND title LIKE 'First contact%'",
            [customerId]);
        await pool.execute(
            'INSERT INTO crm_tasks (customer_id, title, assigned_agent_id, created_by_agent_id, priority, due_at) VALUES (?, ?, ?, ?, \'High\', DATE_ADD(NOW(), INTERVAL ? MINUTE))',
            [customerId, 'First contact — ' + custName, agentId, actorAgentId || null, settings.first_contact_sla_minutes]);
    }
    await timeline({
        customer_id: customerId, kind: 'system',
        title: 'Lead assigned · ' + agentName + (via ? ' · ' + via : ''),
        actor_agent_id: actorAgentId || null,
    });
    return agentName;
}

async function markFirstContact(customerId) {
    if (!customerId) return;
    try {
        const [r] = await pool.execute(
            'UPDATE crm_customers SET first_contact_at = NOW() WHERE id = ? AND first_contact_at IS NULL AND assigned_agent_id IS NOT NULL',
            [customerId]);
        if (r && r.affectedRows) {
            await pool.execute(
                "UPDATE crm_tasks SET status = 'Done', completed_at = NOW() WHERE customer_id = ? AND status = 'Open' AND title LIKE 'First contact%'",
                [customerId]);
        }
    } catch (e) { /* never break the caller's flow */ }
}

module.exports = {
    pool,
    dedicated,
    AGENTS,
    normalizePhone,
    ensureSchema,
    timeline,
    findOrCreateCustomer,
    permissions,
    setPermission,
    PERMISSION_DEFAULTS,
    findCustomerByPhone,
    slaPolicies,
    slaStateFor,
    invalidateSlaCache,
    getSettings,
    setSetting,
    eligibleAgents,
    agentLoads,
    agentScores,
    pickDistAgent,
    assignOwner,
    markFirstContact,
};
