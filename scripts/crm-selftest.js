#!/usr/bin/env node
/*
 * NELO CRM self-test — exercises every CRM function and workflow in the
 * middleware over its real HTTP API, plus the minute-sweep workflows
 * (ticket SLA risk/breach, first-contact SLA breach, task overdue,
 * automation rules) by backdating fixture rows and waiting for a sweep.
 *
 * Run it ON the Issabel server (it reads /opt/middleware/.env itself):
 *   node scripts/crm-selftest.js [--keep] [--only api|flows|auto] [--verbose]
 *
 * Safety: every fixture name carries a unique TEST-<run> prefix and all
 * created ids are tracked; cleanup deletes exactly those rows and
 * restores any global setting the run changed (distribution strategy,
 * first-contact SLA minutes, SLA policies, KPI targets). It never
 * touches pre-existing customers, tickets, deals or rules — assertions
 * always filter by the fixture prefix, so rules the team already has
 * (e.g. the five example rules) firing on fixtures do not disturb it.
 *
 * Note: a full run takes ~4-6 minutes (three sweep waits) and WILL pop
 * supervisor toasts on the dashboard while the breach tests run.
 */
'use strict';

const fs = require('fs');
const http = require('http');
const path = require('path');

// ---------------------------------------------------------------- config
const args = process.argv.slice(2);
const KEEP = args.includes('--keep');
const VERBOSE = args.includes('--verbose');
const ONLY = (args.find(a => a.startsWith('--only=')) || '').split('=')[1]
    || (args.includes('--only') ? args[args.indexOf('--only') + 1] : '');

function loadEnv() {
    const candidates = [
        process.env.MIDW_ENV,
        '/opt/middleware/.env',
        path.join(__dirname, '..', '.env'),
    ].filter(Boolean);
    for (const p of candidates) {
        try {
            const text = fs.readFileSync(p, 'utf8');
            const out = {};
            for (const line of text.split(/\r?\n/)) {
                const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/i);
                if (m) out[m[1]] = m[2].replace(/^["']|["']$/g, '');
            }
            return out;
        } catch (e) { /* try next */ }
    }
    return {};
}
const ENV = loadEnv();
const TOKEN = ENV.ADMIN_TOKEN || '';
const PORT = parseInt(ENV.PORT || '8080', 10);
const BASE = 'http://127.0.0.1:' + PORT;

const RUN = Date.now().toString(36).toUpperCase();
const TAG = 'TEST-' + RUN;
const phone = n => '0100' + String(1000000 + (Date.now() % 800000) + n * 137).slice(-7);

// ---------------------------------------------------------------- harness
const results = [];
function check(name, cond, detail) {
    results.push({ name, pass: !!cond });
    console.log((cond ? '  ✓ ' : '  ✗ ') + name + (!cond && detail ? '  — ' + detail : ''));
}
function group(title) { console.log('\n== ' + title); }
async function step(name, fn) {
    try { await fn(); } catch (e) { check(name + ' (exception)', false, e.message); }
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
async function waitFor(desc, fn, timeoutMs) {
    const deadline = Date.now() + (timeoutMs || 120000);
    for (;;) {
        let v = null;
        try { v = await fn(); } catch (e) { /* keep polling */ }
        if (v) return v;
        if (Date.now() > deadline) throw new Error('timeout waiting for: ' + desc);
        await sleep(5000);
    }
}

// ---------------------------------------------------------------- http api
function api(method, p, body) {
    return new Promise((resolve, reject) => {
        const data = body === undefined ? null : JSON.stringify(body);
        const req = http.request(BASE + p, {
            method,
            headers: {
                'Authorization': 'Bearer ' + TOKEN,
                'Content-Type': 'application/json',
                ...(data ? { 'Content-Length': Buffer.byteLength(data) } : {}),
            },
            timeout: 30000,
        }, res => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try { json = JSON.parse(text); } catch (e) { /* leave null */ }
                if (VERBOSE) console.log('    ' + method + ' ' + p + ' -> ' + res.statusCode);
                resolve({ status: res.statusCode, json, text });
            });
        });
        req.on('error', reject);
        req.on('timeout', () => req.destroy(new Error('request timeout: ' + method + ' ' + p)));
        if (data) req.write(data);
        req.end();
    });
}

// Same as api() but with NO credentials — the Issabel SSO checks
// must present the identity token alone, like a fresh browser.
function apiAnon(method, p) {
    return new Promise((resolve, reject) => {
        const req = http.request(BASE + p, { method, timeout: 30000 }, res => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try { json = JSON.parse(text); } catch (e) { /* leave null */ }
                resolve({ status: res.statusCode, json, text });
            });
        });
        req.on('error', reject);
        req.on('timeout', () => req.destroy(new Error('request timeout: ' + method + ' ' + p)));
        req.end();
    });
}

// ---------------------------------------------------------------- database
let pool = null;
async function dbInit() {
    const mysql = require('mysql2/promise');
    const crmUser = ENV.CRM_DB_USER || '';
    pool = mysql.createPool({
        host: (crmUser ? (ENV.CRM_DB_HOST || 'localhost') : (ENV.DB_HOST || 'localhost')),
        user: crmUser || ENV.DB_USER || 'cc_middleware',
        password: crmUser ? (ENV.CRM_DB_PASSWORD || '') : (ENV.DB_PASSWORD || ''),
        database: crmUser ? (ENV.CRM_DB_NAME || 'nelo_crm') : (ENV.DB_NAME || 'asterisk'),
        port: parseInt(ENV.DB_PORT || '3306', 10),
        waitForConnections: true,
        connectionLimit: 3,
        dateStrings: true,
    });
}
async function q(sql, params) {
    const [rows] = await pool.execute(sql, params || []);
    return rows;
}
async function q1(sql, params) {
    const rows = await q(sql, params);
    return rows.length ? rows[0] : null;
}

// ---------------------------------------------------------------- fixtures
const fx = {
    customers: [], companies: [], tickets: [], deals: [], tasks: [],
    rules: [], segments: [], tags: [], fieldDefs: [], interactions: [],
    dispositions: [],
    sources: [],
    products: [],
    campaigns: [], smsProviders: [], dnc: [],
};
let A1 = null; // first active agent
let A2 = null; // second active agent (may be null)
const saved = { settings: null, slaPolicies: null, kpiTarget: null, crmSettingsRows: {} };

async function makeCustomer(n, extra) {
    const body = Object.assign({
        full_name: TAG + ' Customer ' + n,
        primary_phone: phone(n),
        city: TAG + ' City',
    }, extra || {});
    const r = await api('POST', '/api/crm/customers', body);
    if (r.status < 200 || r.status >= 300) throw new Error('customer create HTTP ' + r.status + ': ' + r.text.slice(0, 200));
    const row = await q1('SELECT id FROM crm_customers WHERE primary_phone = ?', [body.primary_phone]);
    if (!row) throw new Error('customer not found in DB after create');
    fx.customers.push(row.id);
    return row.id;
}
async function makeTicket(customerId, extra) {
    const body = Object.assign({ customer_id: customerId, subject: TAG + ' ticket', priority: 'Medium' }, extra || {});
    const r = await api('POST', '/api/crm/tickets', body);
    if (r.status < 200 || r.status >= 300) throw new Error('ticket create HTTP ' + r.status + ': ' + r.text.slice(0, 200));
    const row = await q1('SELECT id FROM crm_tickets WHERE customer_id = ? AND subject = ? ORDER BY id DESC LIMIT 1', [customerId, body.subject]);
    if (!row) throw new Error('ticket not found in DB after create');
    fx.tickets.push(row.id);
    return row.id;
}
async function makeDeal(customerId, extra) {
    const body = Object.assign({ customer_id: customerId, title: TAG + ' deal', value: 1000, stage: 'New' }, extra || {});
    const r = await api('POST', '/api/crm/deals', body);
    if (r.status < 200 || r.status >= 300) throw new Error('deal create HTTP ' + r.status + ': ' + r.text.slice(0, 200));
    const row = await q1('SELECT id FROM crm_deals WHERE customer_id = ? AND title = ? ORDER BY id DESC LIMIT 1', [customerId, body.title]);
    if (!row) throw new Error('deal not found in DB after create');
    fx.deals.push(row.id);
    return row.id;
}
async function makeTask(customerId, extra) {
    const body = Object.assign({ customer_id: customerId, title: TAG + ' task' }, extra || {});
    const r = await api('POST', '/api/crm/tasks', body);
    if (r.status < 200 || r.status >= 300) throw new Error('task create HTTP ' + r.status + ': ' + r.text.slice(0, 200));
    const row = await q1('SELECT id FROM crm_tasks WHERE customer_id = ? AND title = ? ORDER BY id DESC LIMIT 1', [customerId, body.title]);
    if (!row) throw new Error('task not found in DB after create');
    fx.tasks.push(row.id);
    return row.id;
}
async function makeRule(name, trigger, conditions, actions) {
    const r = await api('POST', '/api/crm/rules', { name: TAG + ' ' + name, trigger_type: trigger, conditions, actions });
    if (r.status < 200 || r.status >= 300 || !r.json || !r.json.id) throw new Error('rule create HTTP ' + r.status + ': ' + r.text.slice(0, 200));
    fx.rules.push(r.json.id);
    return r.json.id;
}

// ---------------------------------------------------------------- API tests
async function testApi() {
    group('API · session & companies');
    await step('session', async () => {
        const r = await api('GET', '/api/crm/session');
        check('GET /api/crm/session answers', r.status === 200 && r.json && r.json.ok !== false, 'HTTP ' + r.status);
    });
    await step('companies CRUD', async () => {
        const r = await api('POST', '/api/crm/companies', { name: TAG + ' Company', city: TAG + ' City' });
        check('company create', r.status >= 200 && r.status < 300, 'HTTP ' + r.status + ' ' + r.text.slice(0, 120));
        const row = await q1('SELECT id FROM crm_companies WHERE name = ?', [TAG + ' Company']);
        if (row) fx.companies.push(row.id);
        check('company in DB', !!row);
        if (row) {
            const u = await api('PUT', '/api/crm/companies/' + row.id, { industry: 'Testing' });
            check('company update', u.status >= 200 && u.status < 300, 'HTTP ' + u.status);
            const d = await api('GET', '/api/crm/companies/' + row.id);
            check('company detail', d.status === 200 && d.json && d.json.company && d.json.company.industry === 'Testing', 'HTTP ' + d.status);
        }
    });

    group('API · customers, 360, phones, tags, custom fields');
    let custId = null;
    await step('customer create + profile', async () => {
        custId = await makeCustomer(1);
        const p = await api('GET', '/api/crm/customers/' + custId + '/profile');
        check('360 profile payload', p.status === 200 && p.json && p.json.customer && p.json.customer.id === custId && !!p.json.stats, 'HTTP ' + p.status);
        const wa = await api('GET', '/api/crm/customers/' + custId + '/whatsapp');
        check('360 whatsapp conversations endpoint answers with a list', wa.status === 200 && wa.json && Array.isArray(wa.json.tickets), 'HTTP ' + wa.status);
        const wl = await api('GET', '/api/crm/whatsapp-link');
        check('whatsapp-link answers (signed link or a graceful reason)', wl.status === 200 && wl.json && typeof wl.json.ok === 'boolean', 'HTTP ' + wl.status);
    });
    await step('customer create persists city + source', async () => {
        const row = await q1('SELECT city FROM crm_customers WHERE id = ?', [custId]);
        check('city saved by the create call', row && row.city === TAG + ' City', row ? String(row.city) : 'no row');
    });
    await step('customer update', async () => {
        const u = await api('PUT', '/api/crm/customers/' + custId, { source: 'selftest', notes: TAG + ' note' });
        check('customer update', u.status >= 200 && u.status < 300, 'HTTP ' + u.status);
        const row = await q1('SELECT source FROM crm_customers WHERE id = ?', [custId]);
        check('update persisted', row && row.source === 'selftest', row ? String(row.source) : 'no row');
    });
    await step('extra phone + find-or-create by extra phone', async () => {
        const extra = phone(91);
        const r = await api('POST', '/api/crm/customers/' + custId + '/phones', { phone: extra, label: 'Selftest' });
        check('extra phone add', r.status >= 200 && r.status < 300, 'HTTP ' + r.status + ' ' + r.text.slice(0, 120));
        const again = await api('POST', '/api/crm/customers', { full_name: TAG + ' Duplicate', primary_phone: extra });
        const row = await q1('SELECT id FROM crm_customers WHERE primary_phone = ?', [extra]);
        check('find-or-create matched the extra phone (no duplicate customer)', !row, row ? 'created customer ' + row.id : '');
        check('duplicate create answered 2xx with the existing customer', again.status >= 200 && again.status < 300, 'HTTP ' + again.status);
    });
    await step('tags attach + show on profile', async () => {
        const t = await api('POST', '/api/crm/tags', { name: TAG + ' Tag' });
        check('tag create', t.status >= 200 && t.status < 300, 'HTTP ' + t.status);
        const trow = await q1('SELECT id FROM crm_tags WHERE name = ?', [TAG + ' Tag']);
        if (trow) fx.tags.push(trow.id);
        const a = await api('POST', '/api/crm/customers/' + custId + '/tags', { tag_id: trow ? trow.id : 0 });
        check('tag attach', a.status >= 200 && a.status < 300, 'HTTP ' + a.status);
        const p = await api('GET', '/api/crm/customers/' + custId + '/profile');
        const names = ((p.json && p.json.tags) || []).map(x => x.name || x);
        check('tag visible on 360', names.indexOf(TAG + ' Tag') !== -1, names.join(','));
    });
    await step('custom field def + value round-trip', async () => {
        const d = await api('POST', '/api/crm/field-defs', { label: TAG + ' Field', field_type: 'text' });
        check('field def create', d.status >= 200 && d.status < 300, 'HTTP ' + d.status + ' ' + d.text.slice(0, 120));
        const drow = await q1("SELECT id, field_key FROM crm_field_defs WHERE label = ?", [TAG + ' Field']);
        if (drow) fx.fieldDefs.push(drow.id);
        if (drow) {
            const cf = {};
            cf[drow.field_key] = 'hello-' + RUN;
            const u = await api('PUT', '/api/crm/customers/' + custId, { custom_fields: cf });
            check('custom field value save', u.status >= 200 && u.status < 300, 'HTTP ' + u.status);
            const row = await q1('SELECT custom_fields FROM crm_customers WHERE id = ?', [custId]);
            let parsed = {};
            try { parsed = JSON.parse((row && row.custom_fields) || '{}'); } catch (e) {}
            check('custom field value persisted', parsed[drow.field_key] === 'hello-' + RUN, JSON.stringify(parsed).slice(0, 120));
        }
    });
    await step('global search finds the fixture customer', async () => {
        const s = await api('GET', '/api/crm/search?q=' + encodeURIComponent(TAG));
        const found = s.json && Array.isArray(s.json.customers) && s.json.customers.some(c => c.id === custId);
        check('search by fixture tag', s.status === 200 && found, 'HTTP ' + s.status);
    });
    await step('segments', async () => {
        const s = await api('POST', '/api/crm/segments', { name: TAG + ' Segment', filters: { city: TAG + ' City' } });
        check('segment create', s.status >= 200 && s.status < 300, 'HTTP ' + s.status + ' ' + s.text.slice(0, 120));
        const srow = await q1('SELECT id FROM crm_segments WHERE name = ?', [TAG + ' Segment']);
        if (srow) fx.segments.push(srow.id);
        if (srow) {
            const list = await api('GET', '/api/crm/segments/' + srow.id + '/customers');
            const found = list.json && Array.isArray(list.json.customers) && list.json.customers.some(c => c.id === custId);
            check('segment customers include the fixture', list.status === 200 && !!found, 'HTTP ' + list.status);
        }
    });

    group('API · tasks');
    await step('task lifecycle', async () => {
        const tid = await makeTask(custId, { assigned_agent_id: A1.id, priority: 'High' });
        const list = await api('GET', '/api/crm/tasks?assigned_agent_id=' + A1.id);
        const found = list.json && Array.isArray(list.json.tasks) && list.json.tasks.some(t => t.id === tid);
        check('task listed for its assignee', list.status === 200 && !!found, 'HTTP ' + list.status);
        const done = await api('PATCH', '/api/crm/tasks/' + tid, { status: 'Done' });
        check('task done', done.status >= 200 && done.status < 300, 'HTTP ' + done.status);
        const row = await q1('SELECT status, completed_at FROM crm_tasks WHERE id = ?', [tid]);
        check('completed_at stamped', row && row.status === 'Done' && !!row.completed_at);
    });

    group('API · tickets, workspace, merge, reports');
    let t1 = null;
    let t2 = null;
    await step('ticket create + workspace + comment stamps first response', async () => {
        t1 = await makeTicket(custId, { priority: 'High' });
        const row = await q1('SELECT ticket_number FROM crm_tickets WHERE id = ?', [t1]);
        check('ticket number assigned', !!row && /^TCK-\d+$/.test(row.ticket_number || ''), row ? row.ticket_number : 'none');
        const w = await api('GET', '/api/crm/tickets/' + t1 + '/workspace');
        check('workspace payload', w.status === 200 && w.json && w.json.ticket && w.json.ticket.id === t1, 'HTTP ' + w.status);
        const c = await api('POST', '/api/crm/tickets/' + t1 + '/comments', { kind: 'internal', body: TAG + ' internal note' });
        check('comment add', c.status >= 200 && c.status < 300, 'HTTP ' + c.status + ' ' + c.text.slice(0, 120));
        const after = await q1('SELECT first_response_at FROM crm_tickets WHERE id = ?', [t1]);
        check('first_response_at stamped by the comment', !!(after && after.first_response_at));
    });
    await step('comment templates', async () => {
        const t = await api('POST', '/api/crm/ticket-templates', { name: TAG + ' Template', body: 'Hello from ' + TAG });
        check('template create', t.status >= 200 && t.status < 300, 'HTTP ' + t.status);
        const list = await api('GET', '/api/crm/ticket-templates');
        const found = list.json && Array.isArray(list.json.templates) && list.json.templates.some(x => x.name === TAG + ' Template');
        check('template listed', !!found);
    });
    await step('bulk assign', async () => {
        const b = await api('POST', '/api/crm/tickets/bulk', { ids: [t1], action: 'assign', value: A1.id });
        check('bulk assign answers', b.status >= 200 && b.status < 300, 'HTTP ' + b.status);
        const row = await q1('SELECT assigned_agent_id FROM crm_tickets WHERE id = ?', [t1]);
        check('bulk assign persisted', row && row.assigned_agent_id === A1.id, row ? String(row.assigned_agent_id) : 'none');
    });
    await step('merge carries the source into the survivor', async () => {
        t2 = await makeTicket(custId, { subject: TAG + ' ticket source', description: TAG + ' source description' });
        const m = await api('POST', '/api/crm/tickets/' + t2 + '/merge', { into_id: t1 });
        check('merge answers', m.status >= 200 && m.status < 300, 'HTTP ' + m.status + ' ' + m.text.slice(0, 160));
        const src = await q1('SELECT status FROM crm_tickets WHERE id = ?', [t2]);
        check('source ticket closed by merge', src && src.status === 'Closed', src ? src.status : 'none');
        const w = await api('GET', '/api/crm/tickets/' + t1 + '/workspace');
        const from = (w.json && w.json.merged_from) || [];
        check('survivor workspace shows merged_from lineage', from.some(x => x.id === t2), JSON.stringify(from).slice(0, 160));
    });
    await step('ticket reports + SLA policies read', async () => {
        const r = await api('GET', '/api/crm/tickets/report');
        check('ticket report answers with totals', r.status === 200 && r.json && typeof r.json.created === 'number', 'HTTP ' + r.status);
        const p = await api('GET', '/api/crm/sla-policies');
        check('SLA policies list', p.status === 200 && p.json && Array.isArray(p.json.policies) && p.json.policies.length >= 4, 'HTTP ' + p.status);
    });

    group('API · deals & pipeline');
    await step('deal lifecycle + board + timeline filter', async () => {
        const did = await makeDeal(custId, { owner_agent_id: A1.id, value: 5000 });
        const board = await api('GET', '/api/crm/deals/board?owner=all');
        const newCol = board.json && Array.isArray(board.json.stages)
            ? board.json.stages.find(s => s.stage === 'New') : null;
        const inNew = !!(newCol && newCol.deals.some(d => d.id === did));
        check('deal appears in the New column', board.status === 200 && !!inNew, 'HTTP ' + board.status);
        const mv = await api('PATCH', '/api/crm/deals/' + did, { stage: 'Negotiation' });
        check('deal stage move', mv.status >= 200 && mv.status < 300, 'HTTP ' + mv.status);
        const won = await api('PATCH', '/api/crm/deals/' + did, { stage: 'Won' });
        check('deal won', won.status >= 200 && won.status < 300, 'HTTP ' + won.status);
        const row = await q1('SELECT stage, closed_at FROM crm_deals WHERE id = ?', [did]);
        check('closed_at stamped on Won', row && row.stage === 'Won' && !!row.closed_at);
        const tl = await api('GET', '/api/crm/customers/' + custId + '/timeline?kind=deal');
        const onlyDeals = tl.json && Array.isArray(tl.json.events) && tl.json.events.length > 0
            && tl.json.events.every(e => e.kind === 'deal');
        check('timeline kind=deal returns ONLY deal events (+ total)', !!onlyDeals && typeof tl.json.total === 'number',
            tl.json ? 'events=' + (tl.json.events || []).length + ' total=' + tl.json.total : 'HTTP ' + tl.status);
        const prof = await api('GET', '/api/crm/customers/' + custId + '/profile');
        const inProfile = prof.json && Array.isArray(prof.json.deals) && prof.json.deals.some(d => d.id === did);
        check('deal visible on the 360 profile', !!inProfile);
    });
}

// ---------------------------------------------------------------- flow tests
async function snapshotSettings() {
    const r = await api('GET', '/api/crm/settings');
    if (r.status === 200 && r.json && r.json.settings) saved.settings = r.json.settings;
    saved.slaPolicies = await q('SELECT priority, response_min, resolve_min FROM crm_sla_policies');
    for (const k of ['first_contact_sla_minutes', 'first_contact_sla_enabled', 'distribution_strategy', 'dispositions_enabled', 'dispositions_required']) {
        const row = await q1('SELECT svalue FROM crm_settings WHERE skey = ?', [k]);
        saved.crmSettingsRows[k] = row ? row.svalue : null;
    }
}
async function setSettings(patch) {
    const r = await api('PUT', '/api/crm/settings', patch);
    if (r.status < 200 || r.status >= 300) throw new Error('settings PUT HTTP ' + r.status + ': ' + r.text.slice(0, 160));
}

async function testFlows() {
    group('Flows · distribution & ownership');
    let pooledId = null;
    await step('manual strategy leaves a new customer in the pool', async () => {
        await setSettings({ distribution_strategy: 'manual' });
        pooledId = await makeCustomer(2);
        const row = await q1('SELECT assigned_agent_id FROM crm_customers WHERE id = ?', [pooledId]);
        check('unassigned under manual', row && row.assigned_agent_id === null, row ? String(row.assigned_agent_id) : 'none');
        const s = await api('GET', '/api/crm/settings');
        check('pool count reflects the pooled lead', s.json && s.json.pool_count >= 1, 'pool_count=' + (s.json && s.json.pool_count));
        const bad = await api('POST', '/api/crm/customers/distribute-pool', {});
        check('distribute-pool refuses under manual (400)', bad.status === 400, 'HTTP ' + bad.status);
    });
    await step('least_loaded distributes the pool + opens the first-contact task', async () => {
        await setSettings({ distribution_strategy: 'least_loaded', first_contact_sla_enabled: true, first_contact_sla_minutes: 120 });
        const d = await api('POST', '/api/crm/customers/distribute-pool', {});
        check('distribute-pool answers', d.status >= 200 && d.status < 300, 'HTTP ' + d.status + ' ' + d.text.slice(0, 120));
        const row = await q1('SELECT assigned_agent_id, owner_assigned_at FROM crm_customers WHERE id = ?', [pooledId]);
        check('pool lead got an owner + assignment clock', !!(row && row.assigned_agent_id && row.owner_assigned_at));
        const t = await q1("SELECT id FROM crm_tasks WHERE customer_id = ? AND title LIKE 'First contact%' AND status = 'Open'", [pooledId]);
        if (t) fx.tasks.push(t.id);
        check('first-contact task opened', !!t);
    });
    await step('logging a call marks first contact + completes the task', async () => {
        const r = await api('POST', '/api/crm/interactions', {
            customer_id: pooledId, direction: 'outbound', disposition_code: 'SELFTEST', notes: TAG + ' call',
        });
        check('interaction log answers', r.status >= 200 && r.status < 300, 'HTTP ' + r.status + ' ' + r.text.slice(0, 120));
        const irow = await q1('SELECT id FROM crm_interactions WHERE customer_id = ? AND disposition_code = ? ORDER BY id DESC LIMIT 1', [pooledId, 'SELFTEST']);
        if (irow) fx.interactions.push(irow.id);
        const row = await q1('SELECT first_contact_at FROM crm_customers WHERE id = ?', [pooledId]);
        check('first_contact_at stamped', !!(row && row.first_contact_at));
        const t = await q1("SELECT status FROM crm_tasks WHERE customer_id = ? AND title LIKE 'First contact%' ORDER BY id DESC LIMIT 1", [pooledId]);
        check('first-contact task completed', t && t.status === 'Done', t ? t.status : 'none');
    });
    await step('round_robin assigns owners to new customers', async () => {
        await setSettings({ distribution_strategy: 'round_robin' });
        const c1 = await makeCustomer(3);
        const c2 = await makeCustomer(4);
        const r1 = await q1('SELECT assigned_agent_id FROM crm_customers WHERE id = ?', [c1]);
        const r2 = await q1('SELECT assigned_agent_id FROM crm_customers WHERE id = ?', [c2]);
        check('both customers owned', !!(r1 && r1.assigned_agent_id && r2 && r2.assigned_agent_id));
        if (A2) check('round robin alternates owners', r1.assigned_agent_id !== r2.assigned_agent_id,
            'both went to agent ' + (r1 && r1.assigned_agent_id));
    });

    group('Flows · scorecard');
    await step('scorecard reflects targets + won deals', async () => {
        const ym = new Date().toISOString().slice(0, 7);
        const prev = await q1('SELECT won_value, activity_calls, deals_created FROM crm_kpi_targets WHERE agent_id = ? AND ym = ?', [A1.id, ym]);
        saved.kpiTarget = { agent_id: A1.id, ym, prev };
        const t = await api('PUT', '/api/crm/kpi-targets', { agent_id: A1.id, ym, won_value: 100000, activity_calls: 50, deals_created: 10 });
        check('target save', t.status >= 200 && t.status < 300, 'HTTP ' + t.status);
        const scCust = await makeCustomer(6);
        const scDeal = await makeDeal(scCust, { owner_agent_id: A1.id, value: 5000 });
        await api('PATCH', '/api/crm/deals/' + scDeal, { stage: 'Won' });
        const sc = await api('GET', '/api/crm/scorecard?ym=' + ym);
        const me = sc.json && Array.isArray(sc.json.agents) ? sc.json.agents.find(a => a.agent_id === A1.id) : null;
        check('scorecard lists the agent', !!me, 'HTTP ' + sc.status);
        if (me) {
            check('score is a 0..100 number', typeof me.score === 'number' && me.score >= 0 && me.score <= 100, String(me.score));
            check('won value includes the fixture deal (5000)', Number(me.won_value) >= 5000,
                'won_value=' + me.won_value);
        }
    });

    group('Flows · internal WhatsApp escalation + owner lookup');
    await step('internal ticket find-or-create + owner-by-phone', async () => {
        const p = phone(55);
        const r = await api('POST', '/internal/crm/tickets', { phone: p, name: TAG + ' WA Customer', subject: TAG + ' escalation' });
        check('internal ticket create answers', r.status >= 200 && r.status < 300, 'HTTP ' + r.status + ' ' + r.text.slice(0, 160));
        const cust = await q1('SELECT id FROM crm_customers WHERE primary_phone = ?', [p]);
        if (cust && !fx.customers.includes(cust.id)) fx.customers.push(cust.id);
        const tick = cust ? await q1("SELECT id, source FROM crm_tickets WHERE customer_id = ? AND subject = ? ORDER BY id DESC LIMIT 1", [cust.id, TAG + ' escalation']) : null;
        if (tick) fx.tickets.push(tick.id);
        check('escalation ticket exists with whatsapp source', !!tick && tick.source === 'whatsapp', tick ? String(tick.source) : 'none');
        if (cust) {
            const tl = await q1("SELECT id FROM crm_timeline WHERE customer_id = ? AND kind = 'whatsapp' LIMIT 1", [cust.id]);
            check('whatsapp timeline event written', !!tl);
        }
        const owned = await q1('SELECT id, primary_phone FROM crm_customers WHERE id = ? AND assigned_agent_id IS NOT NULL', [pooledId]);
        if (owned) {
            const o = await api('GET', '/internal/crm/owner-by-phone?phone=' + encodeURIComponent(owned.primary_phone));
            check('owner-by-phone returns the owner', o.status === 200 && o.json && !!o.json.owner_agent_id, 'HTTP ' + o.status + ' ' + o.text.slice(0, 120));
        }
    });
}

// ---------------------------------------------------------------- automation tests
async function testWrapup() {
    group('Wrap-up · dispositions, quick actions, pending call');
    const custId = await makeCustomer('Wrapup');
    const d = await api('POST', '/api/crm/dispositions', { label: TAG + ' Interested', color: '#198754', quick_action: 'create_deal' });
    check('disposition create answers', d.status === 201 && !!(d.json && d.json.id), 'HTTP ' + d.status);
    if (d.json && d.json.id) fx.dispositions.push(d.json.id);
    const dispCode = d.json && d.json.code;
    const rules = await api('GET', '/api/crm/rules');
    const drule = ((rules.json && rules.json.rules) || []).find(r => r.name === 'Disposition · ' + TAG + ' Interested');
    check('quick action materialized as an active rule', !!drule && Number(drule.is_active) === 1, drule ? 'is_active=' + drule.is_active : 'rule missing');
    const uid = 'TESTUID-' + RUN;
    const ins = await api('POST', '/api/crm/interactions', { customer_id: custId, direction: 'outbound', channel: 'call', cdr_uniqueid: uid });
    check('call insert answers', ins.status === 201 && !!(ins.json && ins.json.id), 'HTTP ' + ins.status);
    const pend = await api('GET', '/api/crm/customers/' + custId + '/pending-call');
    check('pending-call returns the unwrapped call', !!(pend.json && pend.json.pending && ins.json && pend.json.pending.interaction_id === ins.json.id), JSON.stringify(pend.json && pend.json.pending));
    const fu = new Date(Date.now() + 2 * 86400000);
    const fuTxt = fu.getFullYear() + '-' + String(fu.getMonth() + 1).padStart(2, '0') + '-' + String(fu.getDate()).padStart(2, '0') + ' 10:00:00';
    const upd = await api('POST', '/api/crm/interactions', { cdr_uniqueid: uid, disposition_code: dispCode, notes: TAG + ' wrap note', follow_up_at: fuTxt });
    check('wrap-up updates the same row (no duplicate)', upd.status === 200 && !!upd.json && upd.json.updated === true && ins.json && upd.json.id === ins.json.id, 'HTTP ' + upd.status + ' ' + JSON.stringify(upd.json));
    const prof = await api('GET', '/api/crm/customers/' + custId + '/profile');
    check('quick-action rule opened a deal', (((prof.json && prof.json.deals) || []).some(x => String(x.title || '').indexOf('Deal from call') === 0)), JSON.stringify(((prof.json && prof.json.deals) || []).map(x => x.title)));
    const tasks = await api('GET', '/api/crm/tasks?customer_id=' + custId);
    check('follow-up task created by the wrap-up', (((tasks.json && tasks.json.tasks) || []).some(t => String(t.title || '').indexOf('Follow up') === 0)), 'tasks=' + (((tasks.json && tasks.json.tasks) || []).length));
    const pend2 = await api('GET', '/api/crm/customers/' + custId + '/pending-call');
    check('pending-call clears after the wrap-up', !!(pend2.json && pend2.json.pending === null), JSON.stringify(pend2.json && pend2.json.pending));
    await setSettings({ dispositions_enabled: true, dispositions_required: true });
    const ins2 = await api('POST', '/api/crm/interactions', { customer_id: custId, direction: 'inbound', channel: 'call', cdr_uniqueid: 'TESTUID2-' + RUN, disposition_code: dispCode });
    check('insert with an outcome passes under mandatory', ins2.status === 201, 'HTTP ' + ins2.status);
    const bad = await api('POST', '/api/crm/interactions', { customer_id: custId, direction: 'inbound', channel: 'call' });
    check('outcome-less log refused under mandatory (400)', bad.status === 400, 'HTTP ' + bad.status);
    await setSettings({
        dispositions_enabled: saved.settings ? !!saved.settings.dispositions_enabled : true,
        dispositions_required: saved.settings ? !!saved.settings.dispositions_required : false,
    });
    const off = await api('PUT', '/api/crm/dispositions/' + (d.json && d.json.id), { quick_action: 'none' });
    check('disposition update answers', off.status === 200, 'HTTP ' + off.status);
    const rules2 = await api('GET', '/api/crm/rules');
    const drule2 = ((rules2.json && rules2.json.rules) || []).find(r => r.name === 'Disposition · ' + TAG + ' Interested');
    check('rule deactivated with the quick action', !!drule2 && Number(drule2.is_active) === 0, drule2 ? 'is_active=' + drule2.is_active : 'rule missing');
}

async function testSources() {
    group('Sources · managed list + WhatsApp registration');
    const s = await api('POST', '/api/crm/sources', { name: TAG + ' Source' });
    check('source create answers', s.status === 201 && !!(s.json && s.json.id), 'HTTP ' + s.status);
    if (s.json && s.json.id) fx.sources.push(s.json.id);
    const list = await api('GET', '/api/crm/sources');
    const names = ((list.json && list.json.rows) || []).map(r => r.name);
    check('sources list carries the seeds + the fixture', names.indexOf('WhatsApp') !== -1 && names.indexOf(TAG + ' Source') !== -1, names.join(','));
    const off = await api('PUT', '/api/crm/sources/' + (s.json && s.json.id), { is_active: false });
    check('source deactivate answers', off.status === 200, 'HTTP ' + off.status);
    const list2 = await api('GET', '/api/crm/sources');
    check('deactivated source leaves the active list', ((list2.json && list2.json.rows) || []).every(r => r.name !== TAG + ' Source'), '');
    // WhatsApp registration: find-or-create + owner claim by the saver.
    const linked = await q('SELECT id FROM asterisk.cc_agents WHERE issabel_user_id IS NOT NULL AND is_active = 1 ORDER BY id LIMIT 1');
    if (linked.length) {
        const uidRows = await q('SELECT issabel_user_id FROM asterisk.cc_agents WHERE id = ?', [linked[0].id]);
        const phone = '017' + String(Math.floor(10000000 + Math.random() * 89999999));
        const reg = await api('POST', '/internal/crm/register-contact', { phone, name: TAG + ' WA Reg', issabel_user_id: uidRows[0].issabel_user_id });
        check('register-contact creates the customer', reg.status === 200 && !!(reg.json && reg.json.ok) && reg.json.created === true, 'HTTP ' + reg.status + ' ' + JSON.stringify(reg.json));
        if (reg.json && reg.json.customer_id) fx.customers.push(reg.json.customer_id);
        const prof = await api('GET', '/api/crm/customers/' + (reg.json && reg.json.customer_id) + '/profile');
        const cust = (prof.json && prof.json.customer) || {};
        check('registered customer carries source WhatsApp', cust.source === 'WhatsApp', 'source=' + cust.source);
        check('saver claims the unowned customer', Number(cust.assigned_agent_id) === Number(linked[0].id), 'owner=' + cust.assigned_agent_id + ' saver=' + linked[0].id);
        const reg2 = await api('POST', '/internal/crm/register-contact', { phone, name: TAG + ' WA Reg' });
        check('second registration finds, never duplicates or steals', reg2.status === 200 && !!reg2.json && reg2.json.created === false && Number(reg2.json.owner_agent_id) === Number(linked[0].id), JSON.stringify(reg2.json));
    } else {
        check('register-contact checks need an agent with issabel_user_id', false, 'none found in cc_agents');
    }
    // Profile edits land on the timeline with a field-level diff.
    const ec = await makeCustomer('EditLog');
    const put = await api('PUT', '/api/crm/customers/' + ec, { email: TAG.toLowerCase() + '@example.com', source: 'WhatsApp' });
    check('profile edit answers', put.status === 200, 'HTTP ' + put.status);
    const after = await api('GET', '/api/crm/customers/' + ec + '/timeline');
    const evs = ((after.json && after.json.events) || []).filter(e => e.title === 'Profile updated');
    check('profile edit logged with the changed fields', evs.length === 1 && String(evs[0].detail || '').indexOf('@example.com') !== -1 && String(evs[0].detail || '').indexOf('WhatsApp') !== -1, JSON.stringify(evs[0] || null));
    await api('PUT', '/api/crm/customers/' + ec, { email: TAG.toLowerCase() + '@example.com', source: 'WhatsApp' });
    const after2 = await api('GET', '/api/crm/customers/' + ec + '/timeline');
    check('a no-change save logs nothing', ((after2.json && after2.json.events) || []).filter(e => e.title === 'Profile updated').length === 1, '');
    // Permission matrix: readable, writable, restored after the flip.
    const perms = await api('GET', '/api/crm/permissions');
    check('permissions matrix answers with the capabilities', !!(perms.json && perms.json.matrix && perms.json.matrix['customers.assign']), 'HTTP ' + perms.status);
    const origBulk = perms.json && perms.json.matrix && perms.json.matrix['tickets.bulk'] ? perms.json.matrix['tickets.bulk'].agent : 'none';
    const flipped = origBulk === 'any' ? 'none' : 'any';
    const flip = await api('PUT', '/api/crm/permissions', { matrix: { 'tickets.bulk': { agent: flipped } } });
    check('permissions update answers', flip.status === 200 && !!(flip.json && flip.json.matrix), 'HTTP ' + flip.status);
    const perms2 = await api('GET', '/api/crm/permissions');
    check('permissions change persisted', !!perms2.json && perms2.json.matrix['tickets.bulk'].agent === flipped, JSON.stringify(perms2.json && perms2.json.matrix['tickets.bulk']));
    await api('PUT', '/api/crm/permissions', { matrix: { 'tickets.bulk': { agent: origBulk } } });
    const claim = await api('POST', '/api/crm/customers/' + ec + '/claim', {});
    check('claim refuses a session without an agent identity', claim.status === 400, 'HTTP ' + claim.status);
    await step('quotations: catalog + totals + follow-up flow', async () => {
        await setSettings({ quo_followup_days: 2 });
        const custId = await makeCustomer(7);
        const prod = await api('POST', '/api/crm/products', { name: TAG + ' widget', sku: 'ST-1', unit: 'piece', price: 100 });
        check('catalog item created', prod.status === 201 && !!prod.json && !!prod.json.id, 'HTTP ' + prod.status);
        if (prod.json && prod.json.id) fx.products.push(prod.json.id);
        const created = await api('POST', '/api/crm/quotations', {
            customer_id: custId,
            items: [
                { product_id: prod.json && prod.json.id, description: TAG + ' widget', qty: 2, unit_price: 100 },
                { description: TAG + ' manual line', qty: 1, unit_price: 50 },
            ],
            discount_value: 10, discount_is_percent: 1,
            tax_enabled: 1, tax_rate: 10,
        });
        check('quotation created', created.status === 201 && !!created.json && !!created.json.id, 'HTTP ' + created.status + ' ' + created.text.slice(0, 120));
        const qid = created.json && created.json.id;
        check('totals: subtotal 250, discount 25, tax 22.5, total 247.5',
            !!created.json && Number(created.json.quotation.subtotal) === 250 && Number(created.json.quotation.discount_amount) === 25
            && Number(created.json.quotation.tax_amount) === 22.5 && Number(created.json.quotation.total) === 247.5,
            created.json ? JSON.stringify({ s: created.json.quotation.subtotal, d: created.json.quotation.discount_amount, t: created.json.quotation.tax_amount, g: created.json.quotation.total }) : 'none');
        check('number assigned (QUO-…)', !!created.json && /^QUO-\d+$/.test(created.json.number || ''), created.json ? String(created.json.number) : 'none');
        const autoDealId = created.json && created.json.quotation && created.json.quotation.deal_id;
        check('quotation auto-created its deal', !!autoDealId, 'deal_id=' + autoDealId);
        if (autoDealId) {
            fx.deals.push(autoDealId);
            const ad = await q1('SELECT stage, value FROM crm_deals WHERE id = ?', [autoDealId]);
            check('auto deal starts at Proposal with the quotation total', !!ad && ad.stage === 'Proposal' && Number(ad.value) === 247.5, ad ? ad.stage + '/' + ad.value : 'none');
        }
        const sent = await api('POST', '/api/crm/quotations/' + qid + '/status', { status: 'sent' });
        check('mark sent answers', sent.status === 200 && !!sent.json && sent.json.quotation.status === 'sent', 'HTTP ' + sent.status);
        const ft = await q1('SELECT followup_task_id FROM crm_quotations WHERE id = ?', [qid]);
        check('follow-up task opened on send', !!(ft && ft.followup_task_id), ft ? String(ft.followup_task_id) : 'none');
        if (ft && ft.followup_task_id) fx.tasks.push(ft.followup_task_id);
        const custRow = await q1('SELECT phone FROM crm_customers WHERE id = ?', [custId]);
        const reply = await api('POST', '/internal/crm/whatsapp-reply', { phone: custRow && custRow.phone });
        check('whatsapp-reply matches the sent quotation', reply.status === 200 && !!reply.json && reply.json.matched === true, 'HTTP ' + reply.status + ' ' + JSON.stringify(reply.json));
        const qr = await q1('SELECT replied_at FROM crm_quotations WHERE id = ?', [qid]);
        check('reply stamps replied_at', !!(qr && qr.replied_at), qr ? String(qr.replied_at) : 'none');
        if (ft && ft.followup_task_id) {
            const t2 = await q1('SELECT status FROM crm_tasks WHERE id = ?', [ft.followup_task_id]);
            check('reply completes the follow-up task', t2 && t2.status === 'Done', t2 ? t2.status : 'none');
        }
        const editSent = await api('PUT', '/api/crm/quotations/' + qid, { items: [{ description: 'x', qty: 1, unit_price: 1 }] });
        check('a sent quotation refuses direct edit (409)', editSent.status === 409, 'HTTP ' + editSent.status);
        const rev = await api('POST', '/api/crm/quotations/' + qid + '/revise', {});
        check('revise creates a new draft (…-R2)', rev.status === 201 && !!rev.json && !!rev.json.id && rev.json.id !== qid && /-R2$/.test(rev.json.number || ''), 'HTTP ' + rev.status + ' ' + (rev.json ? String(rev.json.number) : ''));
        const acc = await api('POST', '/api/crm/quotations/' + qid + '/status', { status: 'accepted' });
        check('accept answers', acc.status === 200 && !!acc.json && acc.json.quotation.status === 'accepted', 'HTTP ' + acc.status);
        if (autoDealId) {
            const ad2 = await q1('SELECT stage FROM crm_deals WHERE id = ?', [autoDealId]);
            check('accepting the quotation moved its deal to Won', !!ad2 && ad2.stage === 'Won', ad2 ? ad2.stage : 'none');
        }
        if (ft && ft.followup_task_id) {
            const t = await q1('SELECT status FROM crm_tasks WHERE id = ?', [ft.followup_task_id]);
            check('follow-up task completed on decision', t && t.status === 'Done', t ? t.status : 'none');
        }
        const zd = await api('POST', '/api/crm/deals', { customer_id: custId, title: TAG + ' zero deal', value: 0 });
        check('zero-value deal created', zd.status === 201 || zd.status === 200, 'HTTP ' + zd.status);
        const zdId = zd.json && (zd.json.id || (zd.json.deal && zd.json.deal.id));
        if (zdId) fx.deals.push(zdId);
        const q2 = await api('POST', '/api/crm/quotations', { customer_id: custId, deal_id: zdId, items: [{ description: TAG + ' priced line', qty: 1, unit_price: 300 }] });
        check('quotation linked to the zero deal', q2.status === 201 && !!q2.json && !!q2.json.id, 'HTTP ' + q2.status);
        if (q2.json && q2.json.id) {
            await api('POST', '/api/crm/quotations/' + q2.json.id + '/status', { status: 'sent' });
            await api('POST', '/api/crm/quotations/' + q2.json.id + '/status', { status: 'accepted' });
            const dv = await q1('SELECT value FROM crm_deals WHERE id = ?', [zdId]);
            check('accepting the quotation fills the zero deal value (300)', !!dv && Number(dv.value) === 300, dv ? String(dv.value) : 'none');
            const ds = await q1('SELECT stage FROM crm_deals WHERE id = ?', [zdId]);
            check('accepting also won the linked deal', !!ds && ds.stage === 'Won', ds ? ds.stage : 'none');
        }
        const sw = await api('POST', '/api/crm/quotations/' + qid + '/send-whatsapp', { mode: 'text' });
        check('WhatsApp send refuses a decided quotation (409)', sw.status === 409, 'HTTP ' + sw.status);
        const anon = await apiAnon('POST', '/internal/crm/whatsapp-reply', { phone: '01000000000' });
        check('whatsapp-reply refuses anonymous callers (401)', anon.status === 401 || anon.status === 404, 'HTTP ' + anon.status);
        const d3 = await api('POST', '/api/crm/deals', { customer_id: custId, title: TAG + ' reject deal', value: 0 });
        const d3Id = d3.json && (d3.json.id || (d3.json.deal && d3.json.deal.id));
        if (d3Id) fx.deals.push(d3Id);
        const q3 = await api('POST', '/api/crm/quotations', { customer_id: custId, deal_id: d3Id, items: [{ description: TAG + ' reject line', qty: 1, unit_price: 80 }] });
        check('reject-flow quotation created', q3.status === 201 && !!q3.json && !!q3.json.id, 'HTTP ' + q3.status);
        if (q3.json && q3.json.id) {
            await api('POST', '/api/crm/quotations/' + q3.json.id + '/status', { status: 'sent' });
            await api('POST', '/api/crm/quotations/' + q3.json.id + '/status', { status: 'rejected' });
            const d3row = await q1('SELECT stage FROM crm_deals WHERE id = ?', [d3Id]);
            check('rejecting the quotation moved its deal to Lost', !!d3row && d3row.stage === 'Lost', d3row ? d3row.stage : 'none');
        }
        const tl = await api('GET', '/api/crm/customers/' + custId + '/timeline?kind=quotation&limit=100');
        check('timeline kind=quotation filter returns only quotations', tl.status === 200 && !!tl.json && (tl.json.events || []).length > 0 && (tl.json.events || []).every(ev => ev.kind === 'quotation'),
            'HTTP ' + tl.status + ' n=' + (tl.json && tl.json.events ? tl.json.events.length : -1));
        // Notification Center: the WA bridge writes supervisor rows,
        // the admin bell scope reads them, read-all clears the count.
        const nw = await api('POST', '/internal/notifications/wa', { kind: 'queue_waiting', ticket_id: 999001, queue_name: TAG });
        check('WA bridge accepts a queue-waiting event', nw.status === 200 && !!nw.json && nw.json.ok === true, 'HTTP ' + nw.status);
        const nList = await api('GET', '/api/crm/notifications?limit=50');
        const nRow = nList.json && (nList.json.notifications || []).find(n => n.kind === 'wa_queue_waiting' && Number(n.link_id) === 999001);
        check('the bell list shows the stored WA event', !!nRow, 'kinds=' + ((nList.json && nList.json.notifications || []).map(n => n.kind).join(',')));
        check('unread count includes the new row', !!nList.json && Number(nList.json.unread) >= 1, 'unread=' + (nList.json && nList.json.unread));
        const nBad = await api('POST', '/internal/notifications/wa', { kind: 'bogus' });
        check('WA bridge refuses unknown kinds (400)', nBad.status === 400, 'HTTP ' + nBad.status);
        const nAnon = await apiAnon('GET', '/api/crm/notifications');
        check('bell list refuses anonymous callers (401)', nAnon.status === 401, 'HTTP ' + nAnon.status);
        await api('POST', '/api/crm/notifications/read-all', {});
        const nAfter = await api('GET', '/api/crm/notifications?limit=5');
        check('read-all clears the unread count', !!nAfter.json && Number(nAfter.json.unread) === 0, 'unread=' + (nAfter.json && nAfter.json.unread));
    });

    // Issabel SSO identity: forged refused, real resolves + exchanges
    // exactly once, replay refused, unlinked user locked OUT (never
    // admin — the fail-closed rule).
    const ssoSecret = ENV.ISSABEL_SSO_SECRET || '';
    if (ssoSecret) {
        const crypto = require('crypto');
        const mint = (user, secret) => {
            const body = Buffer.from(JSON.stringify({ issabel_user: user, exp: Math.floor(Date.now() / 1000) + 600, jti: crypto.randomBytes(8).toString('hex') })).toString('base64url');
            return body + '.' + crypto.createHmac('sha256', secret).update(body).digest('base64url');
        };
        const forged = await apiAnon('GET', '/api/crm/session?issabel_sso=' + encodeURIComponent(mint('whoever', 'the-wrong-secret')));
        check('a forged Issabel token is refused', forged.status === 401, 'HTTP ' + forged.status);
        const ghost = await apiAnon('GET', '/api/crm/session?issabel_sso=' + encodeURIComponent(mint(TAG + '-ghost', ssoSecret)));
        check('an unlinked Issabel user is locked out, not made admin', ghost.status === 403 && !!ghost.json && ghost.json.error === 'not_linked', 'HTTP ' + ghost.status + ' ' + ghost.text.slice(0, 80));
        let linked = await q1('SELECT id, issabel_username FROM asterisk.cc_agents WHERE id = ? AND issabel_username IS NOT NULL AND issabel_username <> \'\'', [A1.id]);
        if (!linked && A2) linked = await q1('SELECT id, issabel_username FROM asterisk.cc_agents WHERE id = ? AND issabel_username IS NOT NULL AND issabel_username <> \'\'', [A2.id]);
        if (linked) {
            const good = mint(linked.issabel_username, ssoSecret);
            const sess = await apiAnon('GET', '/api/crm/session?issabel_sso=' + encodeURIComponent(good));
            check('a real Issabel token resolves its agent', sess.status === 200 && !!sess.json && sess.json.role === 'agent' && Number(sess.json.agent_id) === Number(linked.id), 'HTTP ' + sess.status);
            check('the exchange returns a session token', !!(sess.json && sess.json.session_token), '');
            const replay = await apiAnon('GET', '/api/crm/session?issabel_sso=' + encodeURIComponent(good));
            check('the same identity token cannot be replayed', replay.status === 401, 'HTTP ' + replay.status);
            const bellTok = mint(linked.issabel_username, ssoSecret);
            const bell = await apiAnon('GET', '/api/crm/notifications?limit=1&issabel_sso=' + encodeURIComponent(bellTok));
            check('the bell count resolves on a fresh Issabel token (pre-exchange)', bell.status === 200 && !!bell.json && typeof bell.json.unread === 'number', 'HTTP ' + bell.status);
        } else {
            console.log('  (note: no agent with an issabel_username — positive SSO resolution checks skipped)');
        }
    } else {
        console.log('  (note: ISSABEL_SSO_SECRET not set in .env — SSO identity checks skipped)');
    }
}

// ------------------------------------------------------- agent read scoping
// A plain agent must never READ another agent's records: every list
// is clamped server-side to his own + the unassigned pool, and a
// foreign customer's profile is refused. (Regression guard for the
// owner-filter trust bug: the lists used to honor owner=all and even
// owner=<another agent's id> from any agent session.)
function apiAs(token, method, p, body) {
    return new Promise((resolve, reject) => {
        const data = body === undefined ? null : JSON.stringify(body);
        const req = http.request(BASE + p, {
            method,
            headers: {
                'Authorization': 'Bearer ' + token,
                'Content-Type': 'application/json',
                ...(data ? { 'Content-Length': Buffer.byteLength(data) } : {}),
            },
            timeout: 30000,
        }, res => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try { json = JSON.parse(text); } catch (e) { /* leave null */ }
                resolve({ status: res.statusCode, json, text });
            });
        });
        req.on('error', reject);
        req.on('timeout', () => req.destroy(new Error('request timeout: ' + method + ' ' + p)));
        if (data) req.write(data);
        req.end();
    });
}

async function testAgentReadScoping() {
    group('Agent read scoping · own + pool only');
    const ssoSecret = ENV.ISSABEL_SSO_SECRET || '';
    if (!ssoSecret || !A1 || !A2) { console.log('  (note: needs ISSABEL_SSO_SECRET and two agents — skipped)'); return; }
    const a1 = await q1('SELECT id, issabel_username, is_supervisor, sip_extension FROM asterisk.cc_agents WHERE id = ?', [A1.id]);
    const a2 = await q1('SELECT id, issabel_username, is_supervisor, sip_extension FROM asterisk.cc_agents WHERE id = ?', [A2.id]);
    if (!a1 || !a2 || !a1.issabel_username || !a2.issabel_username) { console.log('  (note: both agents need an issabel_username — skipped)'); return; }
    // viewer = a plain (non-supervisor) agent; other = the record owner
    const viewer = !a1.is_supervisor ? a1 : (!a2.is_supervisor ? a2 : null);
    if (!viewer) { console.log('  (note: both fixture agents are supervisors — skipped)'); return; }
    const other = viewer.id === a1.id ? a2 : a1;
    const crypto = require('crypto');
    const mint = (user) => {
        const body = Buffer.from(JSON.stringify({ issabel_user: user, exp: Math.floor(Date.now() / 1000) + 600, jti: crypto.randomBytes(8).toString('hex') })).toString('base64url');
        return body + '.' + crypto.createHmac('sha256', ssoSecret).update(body).digest('base64url');
    };
    const sess = await apiAnon('GET', '/api/crm/session?issabel_sso=' + encodeURIComponent(mint(viewer.issabel_username)));
    const tok = sess.json && sess.json.session_token;
    check('viewer session exchanged', sess.status === 200 && !!tok, 'HTTP ' + sess.status);
    if (!tok) return;

    const cOther = await makeCustomer(950);
    await q('UPDATE crm_customers SET assigned_agent_id = ? WHERE id = ?', [other.id, cOther]);
    const cMine = await makeCustomer(951);
    await q('UPDATE crm_customers SET assigned_agent_id = ? WHERE id = ?', [viewer.id, cMine]);
    const cPool = await makeCustomer(952);
    const tOther = await makeTicket(cOther);
    await q('UPDATE crm_tickets SET assigned_agent_id = ? WHERE id = ?', [other.id, tOther]);
    const tkOther = await makeTask(cOther);
    await q('UPDATE crm_tasks SET assigned_agent_id = ? WHERE id = ?', [other.id, tkOther]);
    const dOther = await makeDeal(cOther);
    await q('UPDATE crm_deals SET owner_agent_id = ? WHERE id = ?', [other.id, dOther]);

    const custList = await apiAs(tok, 'GET', '/api/crm/customers?owner=all&limit=100');
    const custIds = ((custList.json && custList.json.rows) || []).map(r => Number(r.id));
    check('customers list hides other agents\' customers', custList.status === 200 && !custIds.includes(Number(cOther)), 'HTTP ' + custList.status);
    check('customers list still shows own + pool', custIds.includes(Number(cMine)) && custIds.includes(Number(cPool)), '');
    const prof = await apiAs(tok, 'GET', '/api/crm/customers/' + cOther);
    check('a foreign customer profile is refused (403)', prof.status === 403, 'HTTP ' + prof.status);
    const profMine = await apiAs(tok, 'GET', '/api/crm/customers/' + cMine);
    check('his own customer profile opens', profMine.status === 200, 'HTTP ' + profMine.status);
    const tickList = await apiAs(tok, 'GET', '/api/crm/tickets?owner=all&limit=100');
    const tickIds = ((tickList.json && tickList.json.rows) || []).map(r => Number(r.id));
    check('tickets queue hides other agents\' tickets', tickList.status === 200 && !tickIds.includes(Number(tOther)), 'HTTP ' + tickList.status);
    const taskList = await apiAs(tok, 'GET', '/api/crm/tasks');
    const taskIds = ((taskList.json && taskList.json.tasks) || []).map(r => Number(r.id));
    check('tasks list hides other agents\' tasks', taskList.status === 200 && !taskIds.includes(Number(tkOther)), 'HTTP ' + taskList.status);
    const board = await apiAs(tok, 'GET', '/api/crm/deals/board?owner=all');
    const dealIds = [];
    (((board.json && board.json.stages) || [])).forEach(s => (s.deals || []).forEach(d => dealIds.push(Number(d.id))));
    check('deals board hides other agents\' deals', board.status === 200 && !dealIds.includes(Number(dOther)), 'HTTP ' + board.status);
    const search = await apiAs(tok, 'GET', '/api/crm/search?q=' + encodeURIComponent(TAG + ' Customer 950'));
    const searchIds = ((search.json && search.json.customers) || []).map(r => Number(r.id));
    check('global search hides other agents\' customers', search.status === 200 && !searchIds.includes(Number(cOther)), 'HTTP ' + search.status);

    const byPhoneLocked = await apiAs(tok, 'GET', '/api/crm/customers/by-phone?phone=' + encodeURIComponent(phone(950)));
    check('the screen-pop resolver refuses a foreign customer', byPhoneLocked.status === 403, 'HTTP ' + byPhoneLocked.status);

    // The call exception: a call interaction with the foreign
    // customer opens his record for the wrap-up window, and only then.
    const viewerRow = viewer.id === a1.id ? a1 : a2;
    if (viewerRow.sip_extension) {
        const [ins] = await q("INSERT INTO crm_interactions (customer_id, agent_ext, agent_name, cdr_uniqueid, direction, channel, disposition_code, notes) VALUES (?, ?, 'selftest', ?, 'inbound', 'call', NULL, NULL)",
            [cOther, String(viewerRow.sip_extension), TAG + '-uid']);
        const profCall = await apiAs(tok, 'GET', '/api/crm/customers/' + cOther);
        check('a call with a foreign customer opens his profile (call exception)', profCall.status === 200, 'HTTP ' + profCall.status);
        const byPhoneOpen = await apiAs(tok, 'GET', '/api/crm/customers/by-phone?phone=' + encodeURIComponent(phone(950)));
        check('the screen-pop resolver opens the called customer', byPhoneOpen.status === 200 && !!byPhoneOpen.json && !!byPhoneOpen.json.customer && Number(byPhoneOpen.json.customer.id) === Number(cOther), 'HTTP ' + byPhoneOpen.status);
        const custList2 = await apiAs(tok, 'GET', '/api/crm/customers?owner=all&limit=100');
        const custIds2 = ((custList2.json && custList2.json.rows) || []).map(r => Number(r.id));
        check('the called customer appears in his directory during the window', custIds2.includes(Number(cOther)), '');
        await q('DELETE FROM crm_interactions WHERE id = ?', [ins.insertId]);
        const profAfter = await apiAs(tok, 'GET', '/api/crm/customers/' + cOther);
        check('the profile locks again once the call interaction is gone', profAfter.status === 403, 'HTTP ' + profAfter.status);
    }
}

// ---------------------------------------------------------------- campaigns
async function testCampaigns() {
    group('Campaigns · providers, audience, distribution, runner');
    let providerId = null;
    await step('SMS provider create + graceful test failure', async () => {
        const r = await api('POST', '/api/crm/sms-providers', {
            name: TAG + ' Provider',
            config: { base_url: 'http://127.0.0.1:9/send', method: 'POST', body_type: 'json', auth_type: 'none', params: { to: '{phone}', text: '{message}' } },
            secret: 'test-secret',
        });
        check('SMS provider created', r.status === 201 && !!r.json && !!r.json.provider && !!r.json.provider.id, 'HTTP ' + r.status + ' ' + r.text.slice(0, 120));
        check('provider secret is never echoed', !!r.json && !!r.json.provider && r.json.provider.secret_set === true && !('secret' in r.json.provider), JSON.stringify(r.json && r.json.provider).slice(0, 120));
        if (r.json && r.json.provider) { providerId = r.json.provider.id; fx.smsProviders.push(providerId); }
        if (providerId) {
            const t = await api('POST', '/api/crm/sms-providers/' + providerId + '/test', { phone: phone(970), message: 'self-test' });
            check('test-send to an unreachable provider fails gracefully (ok=false)', t.status === 200 && !!t.json && t.json.ok === false, 'HTTP ' + t.status + ' ' + t.text.slice(0, 120));
        }
    });

    let dncPhone = null;
    await step('DNC add', async () => {
        const r = await api('POST', '/api/crm/dnc', { phone: phone(977), reason: TAG });
        check('DNC number stored', r.status === 200 && !!r.json && !!r.json.phone, 'HTTP ' + r.status);
        if (r.json && r.json.phone) { dncPhone = r.json.phone; fx.dnc.push(dncPhone); }
    });

    await step('audience build counts dupes / DNC / invalid', async () => {
        const text = [phone(981) + ' | ' + TAG + ' One', phone(981), phone(977), '123', phone(982) + ' | ' + TAG + ' Two'].join('\n');
        const r = await api('POST', '/api/crm/campaigns', {
            name: TAG + ' WA draft', channel: 'whatsapp', message_text: 'Hello {name}',
            sources: [{ kind: 'manual', text }],
        });
        check('campaign created (201)', r.status === 201 && !!r.json && !!r.json.campaign && !!r.json.campaign.id, 'HTTP ' + r.status + ' ' + r.text.slice(0, 120));
        if (r.json && r.json.campaign) fx.campaigns.push(r.json.campaign.id);
        const rep = (r.json && r.json.audience_report) || {};
        check('audience report: 2 added', Number(rep.added) === 2, JSON.stringify(rep));
        check('audience report: 1 dupe', Number(rep.dupes) === 1, JSON.stringify(rep));
        check('audience report: 1 DNC excluded', Number(rep.dnc) === 1, JSON.stringify(rep));
        check('audience report: 1 invalid', Number(rep.invalid) === 1, JSON.stringify(rep));
    });

    await step('SMS launch without a provider is refused (422)', async () => {
        const r = await api('POST', '/api/crm/campaigns', {
            name: TAG + ' SMS no provider', channel: 'sms', message_text: 'hi',
            sources: [{ kind: 'manual', text: phone(983) }],
        });
        if (r.json && r.json.campaign) fx.campaigns.push(r.json.campaign.id);
        check('campaign created', r.status === 201 && !!r.json && !!r.json.campaign, 'HTTP ' + r.status);
        if (r.json && r.json.campaign) {
            const l = await api('POST', '/api/crm/campaigns/' + r.json.campaign.id + '/launch', {});
            check('launch refused without a provider (422)', l.status === 422, 'HTTP ' + l.status + ' ' + l.text.slice(0, 120));
        }
    });

    await step('call campaign launch waits for phase 2 (422)', async () => {
        const r = await api('POST', '/api/crm/campaigns', {
            name: TAG + ' Call draft', channel: 'call', mode: 'predictive', script_notes: 'self-test',
            sources: [{ kind: 'manual', text: phone(984) }],
        });
        if (r.json && r.json.campaign) fx.campaigns.push(r.json.campaign.id);
        check('call campaign created', r.status === 201 && !!r.json && !!r.json.campaign, 'HTTP ' + r.status);
        if (r.json && r.json.campaign) {
            const l = await api('POST', '/api/crm/campaigns/' + r.json.campaign.id + '/launch', {});
            check('call launch refused in phase 1 (422)', l.status === 422, 'HTTP ' + l.status + ' ' + l.text.slice(0, 120));
        }
    });

    await step('round-robin distribution + SMS runner drains to done/failed', async () => {
        if (!providerId) throw new Error('no provider from the earlier step');
        if (!A2) { console.log('  (note: only one active agent — distribution alternation checks skipped)'); }
        const agentIds = A2 ? [A1.id, A2.id] : [A1.id];
        const text = [985, 986, 987, 988].map(n => phone(n)).join('\n');
        const r = await api('POST', '/api/crm/campaigns', {
            name: TAG + ' SMS run', channel: 'sms', message_text: 'Hello {name}', sms_provider_id: providerId,
            strategy: 'round_robin', agent_ids: agentIds, retry_max: 0, rate_per_min: 120,
            work_start: '00:00', work_end: '23:59', work_days: [0, 1, 2, 3, 4, 5, 6],
            sources: [{ kind: 'manual', text }],
        });
        check('SMS campaign created', r.status === 201 && !!r.json && !!r.json.campaign && !!r.json.campaign.id, 'HTTP ' + r.status + ' ' + r.text.slice(0, 120));
        if (!r.json || !r.json.campaign) return;
        const cid = r.json.campaign.id;
        fx.campaigns.push(cid);
        const l = await api('POST', '/api/crm/campaigns/' + cid + '/launch', {});
        check('SMS campaign launched', l.status === 200 && !!l.json && l.json.campaign && l.json.campaign.status === 'running', 'HTTP ' + l.status + ' ' + l.text.slice(0, 120));
        const leads = await q('SELECT owner_agent_id FROM crm_campaign_leads WHERE campaign_id = ? ORDER BY id', [cid]);
        check('every lead has an owner', leads.length === 4 && leads.every(x => x.owner_agent_id), 'owners=' + leads.map(x => x.owner_agent_id).join(','));
        if (A2 && leads.length === 4) {
            const seq = leads.map(x => Number(x.owner_agent_id));
            check('round-robin alternates A1/A2', seq[0] === Number(A1.id) && seq[1] === Number(A2.id) && seq[2] === Number(A1.id) && seq[3] === Number(A2.id), 'seq=' + seq.join(','));
        }
        const done = await waitFor('SMS campaign drains to done', async () => {
            const row = await q1('SELECT status FROM crm_campaigns WHERE id = ?', [cid]);
            return row && row.status === 'done' ? row : null;
        }, 60000);
        check('campaign completes when the audience is drained', !!done);
        const failed = await q("SELECT COUNT(*) AS n FROM crm_campaign_leads WHERE campaign_id = ? AND state = 'failed'", [cid]);
        check('unreachable provider leaves every lead failed (none lost)', Number(failed[0].n) === 4, 'failed=' + failed[0].n);
    });

    await step('campaigns list refuses anonymous callers (401)', async () => {
        const r = await apiAnon('GET', '/api/crm/campaigns');
        check('anon GET /api/crm/campaigns refused (401)', r.status === 401, 'HTTP ' + r.status);
    });
}

async function testAuto() {
    group('Automation · instant triggers');
    let custA = null;
    await step('rule: customer_created -> create_task', async () => {
        await makeRule('on-new-customer', 'customer_created', {}, [
            { type: 'create_task', title: TAG + ' follow-up', assign: 'owner', due_hours: 24, priority: 'High' },
        ]);
        custA = await makeCustomer(7);
        const t = await q1('SELECT id FROM crm_tasks WHERE customer_id = ? AND title = ?', [custA, TAG + ' follow-up']);
        if (t) fx.tasks.push(t.id);
        check('follow-up task created by the rule', !!t);
        const tl = await q1("SELECT id FROM crm_timeline WHERE customer_id = ? AND kind = 'system' AND title LIKE 'Rule fired%'", [custA]);
        check('Rule fired event on the timeline', !!tl);
    });
    await step('rule: deal_stage Won -> ticket + tag, and fires only once', async () => {
        await makeRule('on-won', 'deal_stage', { to_stage: 'Won' }, [
            { type: 'create_ticket', subject: TAG + ' fulfillment', priority: 'High' },
            { type: 'add_tag', tag: TAG + ' WonTag' },
        ]);
        const did = await makeDeal(custA, { value: 7000 });
        await api('PATCH', '/api/crm/deals/' + did, { stage: 'Won' });
        const t = await q1('SELECT id FROM crm_tickets WHERE customer_id = ? AND subject = ?', [custA, TAG + ' fulfillment']);
        if (t) fx.tickets.push(t.id);
        check('fulfillment ticket created', !!t);
        const tag = await q1('SELECT ct.customer_id FROM crm_customer_tags ct JOIN crm_tags tg ON tg.id = ct.tag_id WHERE ct.customer_id = ? AND tg.name = ?', [custA, TAG + ' WonTag']);
        check('tag added by the rule', !!tag);
        await api('PATCH', '/api/crm/deals/' + did, { stage: 'Negotiation' });
        await api('PATCH', '/api/crm/deals/' + did, { stage: 'Won' });
        const cnt = await q1('SELECT COUNT(*) AS n FROM crm_tickets WHERE customer_id = ? AND subject = ?', [custA, TAG + ' fulfillment']);
        check('re-entering Won does NOT duplicate the ticket (dedupe)', cnt && cnt.n === 1, 'count=' + (cnt && cnt.n));
    });
    await step('rule: call_logged with a disposition -> create_deal', async () => {
        await makeRule('on-interested', 'call_logged', { disposition: 'SELFTESTDEAL' }, [
            { type: 'create_deal', title: TAG + ' from call', value: 0, stage: 'New' },
        ]);
        const r = await api('POST', '/api/crm/interactions', { customer_id: custA, direction: 'inbound', disposition_code: 'SELFTESTDEAL' });
        check('interaction answers', r.status >= 200 && r.status < 300, 'HTTP ' + r.status);
        const irow = await q1('SELECT id FROM crm_interactions WHERE customer_id = ? AND disposition_code = ? ORDER BY id DESC LIMIT 1', [custA, 'SELFTESTDEAL']);
        if (irow) fx.interactions.push(irow.id);
        const d = await q1('SELECT id FROM crm_deals WHERE customer_id = ? AND title = ?', [custA, TAG + ' from call']);
        if (d) fx.deals.push(d.id);
        check('deal created by the rule', !!d);
    });
    await step('rule: ticket_created (source condition) -> set_ticket_priority', async () => {
        await makeRule('on-r4-ticket', 'ticket_created', { source: 'selftest-r4' }, [
            { type: 'set_ticket_priority', priority: 'Urgent' },
        ]);
        const tid = await makeTicket(custA, { priority: 'Low', source: 'selftest-r4' });
        const row = await q1('SELECT priority FROM crm_tickets WHERE id = ?', [tid]);
        check('priority raised to Urgent by the rule', row && row.priority === 'Urgent', row ? row.priority : 'none');
    });

    group('Automation · sweep triggers (these wait for the minute sweep)');
    await step('rule: task_overdue fires once', async () => {
        const rid = await makeRule('on-overdue', 'task_overdue', {}, [
            { type: 'notify_supervisor', message: TAG + ' overdue' },
        ]);
        const due = new Date(Date.now() - 2 * 3600000).toISOString().slice(0, 19).replace('T', ' ');
        await makeTask(custA, { title: TAG + ' overdue task', due_at: due });
        const run = await waitFor('task_overdue rule run', async () =>
            q1('SELECT id FROM crm_rule_runs WHERE rule_id = ? LIMIT 1', [rid]), 150000);
        check('overdue rule fired in the sweep', !!run);
    });
    await step('ticket SLA risk + breach rules fire in the sweep', async () => {
        const riskRule = await makeRule('on-sla-risk', 'ticket_sla_risk', { priority: 'Medium', leg: 'response' }, [
            { type: 'notify_supervisor', message: TAG + ' risk' },
        ]);
        const breachRule = await makeRule('on-sla-breach', 'ticket_sla_breached', { priority: 'Low', leg: 'response' }, [
            { type: 'notify_supervisor', message: TAG + ' breach' },
        ]);
        const put = await api('PUT', '/api/crm/sla-policies', { policies: [
            { priority: 'Medium', response_min: 10, resolve_min: 600 },
            { priority: 'Low', response_min: 1, resolve_min: 600 },
        ] });
        check('test SLA policies saved', put.status >= 200 && put.status < 300, 'HTTP ' + put.status);
        const riskTicket = await makeTicket(custA, { priority: 'Medium', subject: TAG + ' risk ticket' });
        await q('UPDATE crm_tickets SET created_at = DATE_SUB(NOW(), INTERVAL 510 SECOND) WHERE id = ?', [riskTicket]);
        const breachTicket = await makeTicket(custA, { priority: 'Low', subject: TAG + ' breach ticket' });
        await q('UPDATE crm_tickets SET created_at = DATE_SUB(NOW(), INTERVAL 5 MINUTE) WHERE id = ?', [breachTicket]);
        const riskRun = await waitFor('ticket_sla_risk rule run', async () =>
            q1('SELECT id FROM crm_rule_runs WHERE rule_id = ? LIMIT 1', [riskRule]), 150000);
        check('SLA risk rule fired', !!riskRun);
        const flagged = await waitFor('breach flag on the ticket', async () => {
            const row = await q1('SELECT sla_response_breached FROM crm_tickets WHERE id = ?', [breachTicket]);
            return row && row.sla_response_breached ? row : null;
        }, 150000);
        check('breach flag stamped by the sweep', !!flagged);
        const breachRun = await waitFor('ticket_sla_breached rule run', async () =>
            q1('SELECT id FROM crm_rule_runs WHERE rule_id = ? LIMIT 1', [breachRule]), 60000);
        check('SLA breach rule fired', !!breachRun);
    });
    await step('rule: first-contact SLA breach fires in the lead sweep', async () => {
        const rid = await makeRule('on-lead-breach', 'lead_sla_breached', {}, [
            { type: 'notify_supervisor', message: TAG + ' lead breach' },
        ]);
        await q("INSERT INTO crm_settings (skey, svalue) VALUES ('first_contact_sla_minutes', '1') "
            + "ON DUPLICATE KEY UPDATE svalue = '1'");
        await q("INSERT INTO crm_settings (skey, svalue) VALUES ('first_contact_sla_enabled', '1') "
            + "ON DUPLICATE KEY UPDATE svalue = '1'");
        const cust = await makeCustomer(8);
        const u = await api('PUT', '/api/crm/customers/' + cust, { assigned_agent_id: A1.id });
        check('owner assigned for the lead test', u.status >= 200 && u.status < 300, 'HTTP ' + u.status);
        await q('UPDATE crm_customers SET owner_assigned_at = DATE_SUB(NOW(), INTERVAL 5 MINUTE), first_contact_at = NULL WHERE id = ?', [cust]);
        const run = await waitFor('lead_sla_breached rule run', async () =>
            q1('SELECT id FROM crm_rule_runs WHERE rule_id = ? LIMIT 1', [rid]), 200000);
        check('lead breach rule fired', !!run);
        const row = await q1('SELECT first_contact_breaches FROM crm_customers WHERE id = ?', [cust]);
        check('breach counted on the customer', !!(row && row.first_contact_breaches >= 1), 'breaches=' + (row && row.first_contact_breaches));
    });
}

// ---------------------------------------------------------------- cleanup
async function cleanup() {
    console.log('\n== Cleanup');
    try {
        for (const id of fx.campaigns) {
            await q('DELETE FROM crm_campaign_attempts WHERE campaign_id = ?', [id]);
            await q('DELETE FROM crm_campaign_leads WHERE campaign_id = ?', [id]);
            await q('DELETE FROM crm_campaign_agents WHERE campaign_id = ?', [id]);
            await q('DELETE FROM crm_campaigns WHERE id = ?', [id]);
        }
        for (const id of fx.smsProviders) await q('DELETE FROM crm_sms_providers WHERE id = ?', [id]);
        for (const p of fx.dnc) await q('DELETE FROM crm_dnc WHERE phone = ?', [p]);
        for (const id of fx.rules) {
            await api('DELETE', '/api/crm/rules/' + id);
            await q('DELETE FROM crm_rule_runs WHERE rule_id = ?', [id]);
        }
        for (const id of fx.dispositions) {
            await q('DELETE FROM crm_rule_runs WHERE rule_id IN (SELECT rule_id FROM crm_dispositions WHERE id = ? AND rule_id IS NOT NULL)', [id]);
            await q('DELETE FROM crm_rules WHERE id IN (SELECT rule_id FROM crm_dispositions WHERE id = ? AND rule_id IS NOT NULL)', [id]);
            await q('DELETE FROM crm_dispositions WHERE id = ?', [id]);
        }
        for (const id of fx.sources) {
            await q('DELETE FROM crm_sources WHERE id = ?', [id]);
        }
        for (const id of fx.products) {
            await q('DELETE FROM crm_products WHERE id = ?', [id]);
        }
        if (fx.customers.length) {
            const inList = fx.customers.map(() => '?').join(',');
            await q('DELETE FROM crm_quotation_items WHERE quotation_id IN (SELECT id FROM crm_quotations WHERE customer_id IN (' + inList + '))', fx.customers);
            await q('DELETE FROM crm_quotations WHERE customer_id IN (' + inList + ')', fx.customers);
            await q('DELETE FROM crm_ticket_comments WHERE ticket_id IN (SELECT id FROM crm_tickets WHERE customer_id IN (' + inList + '))', fx.customers);
            await q('DELETE FROM crm_ticket_logs WHERE ticket_id IN (SELECT id FROM crm_tickets WHERE customer_id IN (' + inList + '))', fx.customers);
            await q('DELETE FROM crm_tasks WHERE customer_id IN (' + inList + ')', fx.customers);
            await q('DELETE FROM crm_tickets WHERE customer_id IN (' + inList + ')', fx.customers);
            await q('DELETE FROM crm_deals WHERE customer_id IN (' + inList + ')', fx.customers);
            await q('DELETE FROM crm_interactions WHERE customer_id IN (' + inList + ')', fx.customers);
            await q('DELETE FROM crm_timeline WHERE customer_id IN (' + inList + ')', fx.customers);
            await q('DELETE FROM crm_customer_tags WHERE customer_id IN (' + inList + ')', fx.customers);
            await q('DELETE FROM crm_customer_phones WHERE customer_id IN (' + inList + ')', fx.customers);
            await q('DELETE FROM crm_customers WHERE id IN (' + inList + ')', fx.customers);
        }
        for (const id of fx.tickets) {
            await q('DELETE FROM crm_ticket_comments WHERE ticket_id = ?', [id]);
            await q('DELETE FROM crm_ticket_logs WHERE ticket_id = ?', [id]);
            await q('DELETE FROM crm_tickets WHERE id = ?', [id]);
        }
        for (const id of fx.companies) await q('DELETE FROM crm_companies WHERE id = ?', [id]);
        for (const id of fx.segments) await q('DELETE FROM crm_segments WHERE id = ?', [id]);
        for (const id of fx.fieldDefs) await q('DELETE FROM crm_field_defs WHERE id = ?', [id]);
        for (const id of fx.tags) await q('DELETE FROM crm_tags WHERE id = ?', [id]);
        await q("DELETE FROM crm_ticket_templates WHERE name LIKE ?", [TAG + '%']);
        // Restore globals the run changed.
        for (const k of Object.keys(saved.crmSettingsRows)) {
            if (saved.crmSettingsRows[k] === null) await q('DELETE FROM crm_settings WHERE skey = ?', [k]);
            else {
                await q('INSERT INTO crm_settings (skey, svalue) VALUES (?, ?) ON DUPLICATE KEY UPDATE svalue = VALUES(svalue)',
                    [k, saved.crmSettingsRows[k]]);
            }
        }
        if (saved.settings) {
            await api('PUT', '/api/crm/settings', {
                distribution_strategy: saved.settings.distribution_strategy,
                first_contact_sla_enabled: !!saved.settings.first_contact_sla_enabled,
                first_contact_sla_minutes: Number(saved.settings.first_contact_sla_minutes) || 120,
                owner_ring_seconds: Number(saved.settings.owner_ring_seconds) || 20,
            }).catch(() => {});
        }
        if (Array.isArray(saved.slaPolicies)) {
            for (const p of saved.slaPolicies) {
                await q('INSERT INTO crm_sla_policies (priority, response_min, resolve_min, is_active) VALUES (?, ?, ?, 1) '
                    + 'ON DUPLICATE KEY UPDATE response_min = VALUES(response_min), resolve_min = VALUES(resolve_min)',
                    [p.priority, p.response_min, p.resolve_min]);
            }
        }
        if (saved.kpiTarget) {
            if (!saved.kpiTarget.prev) {
                await q('DELETE FROM crm_kpi_targets WHERE agent_id = ? AND ym = ?', [saved.kpiTarget.agent_id, saved.kpiTarget.ym]);
            } else {
                await q('INSERT INTO crm_kpi_targets (agent_id, ym, won_value, activity_calls, deals_created) VALUES (?, ?, ?, ?, ?) '
                    + 'ON DUPLICATE KEY UPDATE won_value = VALUES(won_value), activity_calls = VALUES(activity_calls), deals_created = VALUES(deals_created)',
                    [saved.kpiTarget.agent_id, saved.kpiTarget.ym, saved.kpiTarget.prev.won_value, saved.kpiTarget.prev.activity_calls, saved.kpiTarget.prev.deals_created]);
            }
        }
        console.log('  fixtures removed, settings restored');
    } catch (e) {
        console.log('  cleanup problem: ' + e.message + ' (fixtures carry the prefix ' + TAG + ' for manual removal)');
    }
}

// ---------------------------------------------------------------- main
(async () => {
    console.log('NELO CRM self-test · run ' + RUN + ' · target ' + BASE);
    if (!TOKEN) {
        console.error('ADMIN_TOKEN not found — run this on the server, or set MIDW_ENV to the middleware .env path.');
        process.exit(2);
    }
    await dbInit();
    const agents = await q('SELECT id, username FROM asterisk.cc_agents WHERE is_active = 1 ORDER BY id LIMIT 2');
    if (!agents.length) {
        console.error('No active agents in cc_agents — distribution tests need at least one.');
        process.exit(2);
    }
    A1 = agents[0];
    A2 = agents[1] || null;
    console.log('Agents under test: ' + agents.map(a => a.username + ' (#' + a.id + ')').join(', '));
    console.log('Options: keep=' + KEEP + ' · only=' + (ONLY || 'all') + ' · verbose=' + VERBOSE);
    await snapshotSettings();
    try {
        if (!ONLY || ONLY === 'api') { await testApi(); await testSources(); await testCampaigns(); await testAgentReadScoping(); }
        if (!ONLY || ONLY === 'flows') await testFlows();
        if (!ONLY || ONLY === 'auto') { await testWrapup(); await testAuto(); }
    } finally {
        if (KEEP) console.log('\n(--keep: fixtures left in place, prefix ' + TAG + ')');
        else await cleanup();
    }
    const failed = results.filter(r => !r.pass);
    console.log('\n========================================');
    console.log('Result: ' + (results.length - failed.length) + ' passed, ' + failed.length + ' failed, ' + results.length + ' checks');
    for (const f of failed) console.log('  FAILED: ' + f.name);
    if (pool) await pool.end();
    process.exit(failed.length ? 1 : 0);
})().catch(e => {
    console.error('self-test crashed: ' + e.message);
    process.exit(2);
});
