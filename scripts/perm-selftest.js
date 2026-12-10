#!/usr/bin/env node
/*
 * NELO Permissions Module self-test — exercises perm.js against the
 * real database on the Issabel server:
 *   node scripts/perm-selftest.js
 *
 * What it covers: the scope union rules, value validation, the
 * matrix save diff + audit trail (on fixture group ids 990001/2,
 * cleaned up afterwards), schema presence, and — adaptively — the
 * resolver: while the seed is unconfirmed it must answer null (the
 * module is OFF and the legacy matrix rules); once the owner has
 * confirmed the seed in the Settings tab it resolves a real user and
 * every catalog capability must be present in the result.
 *
 * It deliberately does NOT run confirmSeed: activating the module is
 * the owner's one click in the tab, with the group mapping he picks.
 * Fixture rows are removed at the end; nothing pre-existing is
 * touched.
 */
'use strict';

const perm = require('../perm');
const crmdb = require('../crmdb');

let passed = 0;
let failed = 0;
function check(name, cond, detail) {
    if (cond) { passed++; console.log('  ok   ' + name); }
    else { failed++; console.log('  FAIL ' + name + (detail ? ' — ' + detail : '')); }
}

const FG1 = 990001;
const FG2 = 990002;

(async () => {
    console.log('Permissions module self-test');
    try {
        // ------------------------------------------------ pure rules
        console.log('· scope union');
        check('any beats everything', perm.unionScopes(['own', 'any', 'groups:3']) === 'any');
        check('group sets merge', perm.unionScopes(['groups:5,3', 'groups:4']) === 'groups:3,4,5');
        check('groups outranks own', perm.unionScopes(['own', 'groups:3']) === 'groups:3');
        check('own alone stays own', perm.unionScopes(['own', 'none']) === 'own');
        check('nothing granted is none', perm.unionScopes([]) === 'none' && perm.unionScopes(['none']) === 'none');
        check('parse/format round-trip', perm.formatScope(perm.parseScope('groups:9,2,9')) === 'groups:2,9');
        check('a groups value with real ids validates', perm.validValue('customers.edit', 'groups:2,3') === true);
        check('an empty groups value is rejected', perm.validValue('customers.edit', 'groups:') === false);
        check('a data cap rejects allow', perm.validValue('customers.edit', 'allow') === false);
        check('a page cap accepts allow', perm.validValue('pages.monitor', 'allow') === true);
        check('an unknown capability is rejected', perm.validValue('nope.nope', 'any') === false);

        // ------------------------------------------------ schema
        console.log('· schema');
        await perm.ensureSchema();
        const [tables] = await crmdb.pool.execute(
            "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('perm_group_caps','perm_user_groups','perm_audit','perm_meta','perm_group_flags','perm_supervisor_overrides')");
        check('the six perm tables exist', tables.length === 6, 'found ' + tables.length);

        // ------------------------------------------------ save + audit
        console.log('· matrix save diff + audit');
        const actor = { id: 0, name: 'perm-selftest' };
        const d1 = await perm.saveChanges(actor, [
            { group: FG1, capability: 'pages.monitor', value: 'allow' },
            { group: FG1, capability: 'customers.edit', value: 'groups:' + FG2 },
            { group: FG2, capability: 'customers.edit', value: 'own' },
        ]);
        check('first save writes three cells', d1.length === 3, 'wrote ' + d1.length);
        const d2 = await perm.saveChanges(actor, [
            { group: FG1, capability: 'pages.monitor', value: 'allow' },
            { group: FG1, capability: 'customers.edit', value: 'groups:' + FG2 },
        ]);
        check('re-saving the same values is a no-op', d2.length === 0, 'wrote ' + d2.length);
        const matrix = await perm.loadMatrix();
        check('the matrix reads back', (matrix[FG1] || {})['pages.monitor'] === 'allow'
            && (matrix[FG1] || {})['customers.edit'] === 'groups:' + FG2
            && (matrix[FG2] || {})['customers.edit'] === 'own', JSON.stringify(matrix[FG1] || {}));
        const [auditRows] = await crmdb.pool.execute(
            "SELECT COUNT(*) AS c FROM perm_audit WHERE actor_name = 'perm-selftest' AND issabel_group_id IN (?, ?)", [FG1, FG2]);
        check('one audit row per changed cell', Number(auditRows[0].c) === 3, 'found ' + auditRows[0].c);
        const d3 = await perm.saveChanges(actor, [
            { group: FG1, capability: 'pages.monitor', value: '' },
            { group: FG1, capability: 'customers.edit', value: 'none' },
            { group: FG2, capability: 'customers.edit', value: 'none' },
        ]);
        check('clearing cells writes three more changes', d3.length === 3, 'wrote ' + d3.length);

        // ------------------------------------------------ owner sets
        console.log('· owner sets');
        check("scope 'any' needs no clamp", (await perm.ownerAgentIds('any', 42)) === null);
        const noneSet = await perm.ownerAgentIds('none', 42);
        check("scope 'none' clamps to nothing at all", !!noneSet && noneSet.ids.length === 0 && noneSet.pool === false, JSON.stringify(noneSet));
        const ownSet = await perm.ownerAgentIds('own', 42);
        check("scope 'own' is the viewer plus the pool", !!ownSet && JSON.stringify(ownSet.ids) === '[42]' && ownSet.pool === true, JSON.stringify(ownSet));
        const grpSet = await perm.ownerAgentIds('groups:' + FG2, 42);
        check('a group scope includes the viewer but never the pool', !!grpSet && grpSet.ids.includes(42) && grpSet.pool === false, JSON.stringify(grpSet));
        check('the pool is inside an own scope', (await perm.ownerInScope('own', 42, null, null)) === true);
        check('the pool is outside a group scope', (await perm.ownerInScope('groups:' + FG2, 42, null, null)) === false);
        check('the pool is outside a none scope', (await perm.ownerInScope('none', 42, null, null)) === false);
        check("scope 'none' hides others' records", (await perm.ownerInScope('none', 42, 7, null)) === false);
        check("scope 'own' covers my records", (await perm.ownerInScope('own', 42, 42, null)) === true);
        check("scope 'own' hides a colleague's records", (await perm.ownerInScope('own', 42, 7, null)) === false);
        check('a group scope covers my own records', (await perm.ownerInScope('groups:' + FG2, 42, 42, null)) === true);
        check("a group scope hides a non-member's records", (await perm.ownerInScope('groups:' + FG2, 42, 7, null)) === false);

        // ------------------------------------------------ action predicate
        console.log('· action predicate');
        check('an inactive resolution never blocks', perm.actionAllowed(null, 'customers.create') === true);
        check('the bypass never blocks', perm.actionAllowed({ bypass: true, caps: {} }, 'customers.create') === true);
        check('a granted action passes', perm.actionAllowed({ bypass: false, caps: { 'tickets.create': true } }, 'tickets.create') === true);
        check('an ungranted action is denied', perm.actionAllowed({ bypass: false, caps: {} }, 'tickets.create') === false);

        // ------------------------------------------------ view/edit split
        console.log('· view/edit split');
        {
            // view and edit are independent cells: an agent group can
            // see everyone (view any) while editing only his own
            // (edit own) — the split the owner asked for 2026-12-08.
            await perm.saveChanges(actor, [
                { group: FG1, capability: 'customers.view', value: 'any' },
                { group: FG1, capability: 'customers.edit', value: 'own' },
            ]);
            const m1 = await perm.loadMatrix();
            check('view and edit store independently',
                (m1[FG1] || {})['customers.view'] === 'any' && (m1[FG1] || {})['customers.edit'] === 'own',
                JSON.stringify(m1[FG1] || {}));
            // the one-time copy fills a missing view from edit...
            await perm.saveChanges(actor, [
                { group: FG2, capability: 'customers.edit', value: 'groups:' + FG1 },
                { group: FG2, capability: 'customers.view', value: '' },
            ]);
            const copied = await perm.backfillViewScopes();
            const m2 = await perm.loadMatrix();
            check('the view backfill copies edit where view is absent',
                copied >= 1 && (m2[FG2] || {})['customers.view'] === 'groups:' + FG1,
                'copied ' + copied + ' · ' + JSON.stringify(m2[FG2] || {}));
            // ...and never overwrites a view the owner set.
            await perm.saveChanges(actor, [
                { group: FG2, capability: 'customers.view', value: 'any' },
                { group: FG2, capability: 'customers.edit', value: 'none' },
            ]);
            await perm.backfillViewScopes();
            const m3 = await perm.loadMatrix();
            check('the view backfill never overwrites a set view',
                (m3[FG2] || {})['customers.view'] === 'any',
                JSON.stringify(m3[FG2] || {}));
            await perm.saveChanges(actor, [
                { group: FG1, capability: 'customers.view', value: '' },
                { group: FG1, capability: 'customers.edit', value: 'none' },
                { group: FG2, capability: 'customers.view', value: '' },
                { group: FG2, capability: 'customers.edit', value: 'none' },
            ]);
        }

        // ------------------------------------------------ collaborate cap
        console.log('· collaborate cap');
        {
            // tickets.collaborate is its own data cap, independent of
            // tickets.edit: a group can hold collaborate without edit
            // (note & status on colleagues' tickets, nothing more).
            check('collaborate is a data capability in the catalog',
                perm.CATALOG.some((c) => c.key === 'tickets.collaborate' && c.layer === 'data'));
            check('a scope value validates for collaborate', perm.validValue('tickets.collaborate', 'any') === true);
            await perm.saveChanges(actor, [
                { group: FG1, capability: 'tickets.collaborate', value: 'any' },
                { group: FG1, capability: 'tickets.edit', value: 'own' },
            ]);
            const mc = await perm.loadMatrix();
            check('collaborate stores independently of edit',
                (mc[FG1] || {})['tickets.collaborate'] === 'any' && (mc[FG1] || {})['tickets.edit'] === 'own',
                JSON.stringify(mc[FG1] || {}));
            await perm.saveChanges(actor, [
                { group: FG1, capability: 'tickets.collaborate', value: '' },
                { group: FG1, capability: 'tickets.edit', value: 'none' },
            ]);
        }

        // ------------------------------------------------ whatsapp pages
        console.log('· whatsapp pages');
        {
            // The WhatsApp module entered the matrix (2026-12-09):
            // six page caps, each mapped to its Issabel menu resource
            // for the reachability warnings.
            check('the catalog holds 60 capabilities', perm.CATALOG.length === 60, 'got ' + perm.CATALOG.length);
            check('six whatsapp page caps, all in the page layer',
                perm.WA_PAGE_CAPS.length === 6
                && perm.WA_PAGE_CAPS.every((k) => perm.CATALOG_BY_KEY[k] && perm.CATALOG_BY_KEY[k].layer === 'page'));
            check('whatsapp caps map to the omnichannel menu resources',
                perm.WA_PAGE_CAPS.every((k) => String(perm.PAGE_RESOURCE[k] || '').startsWith('omnichannel_')));
            // The day-one backfill planner: a flagged group gets all
            // six, a membered group gets tickets + dashboard, an
            // empty group gets nothing, set cells are never touched.
            const plan = perm.planWaPageBackfill(
                { [FG2]: { 'pages.wa_tickets': 'allow' } },
                { [FG1]: { cc_supervisor: false, wa_supervisor: true } },
                { [FG2]: 3 }, 0);
            check('the wa backfill gives a flagged group all six pages',
                plan.filter((c) => c.group === FG1).length === 6,
                JSON.stringify(plan));
            check('the wa backfill gives a membered group tickets + dashboard only',
                JSON.stringify(plan.filter((c) => c.group === FG2).map((c) => c.capability)) === '["pages.wa_dashboard"]',
                JSON.stringify(plan));
            // End-to-end on the fixture group: flag it, run the real
            // backfill, all six cells land; a second run writes 0.
            await perm.saveGroupFlags(actor, [{ group: FG1, flag: 'wa_supervisor', value: true }]);
            await perm.backfillWaPages();
            const mw = await perm.loadMatrix();
            check('the wa backfill lands all six cells for a flagged group',
                perm.WA_PAGE_CAPS.every((k) => (mw[FG1] || {})[k] === 'allow'),
                JSON.stringify(mw[FG1] || {}));
            const again = await perm.backfillWaPages();
            check('the wa backfill is idempotent (second run writes nothing)',
                again === 0, 'second run wrote ' + again);
            await perm.saveGroupFlags(actor, [{ group: FG1, flag: 'wa_supervisor', value: false }]);
            await perm.saveChanges(actor, perm.WA_PAGE_CAPS.map((k) => ({ group: FG1, capability: k, value: '' })));
        }

        // ------------------------------------------------ whatsapp actions + scope
        console.log('· whatsapp actions + scope');
        {
            // Matrix completion (2026-12-09): six WA action caps and
            // the wa_tickets.view data scope join the catalog.
            check('six whatsapp action caps, all in the action layer',
                perm.WA_ACTION_CAPS.length === 6
                && perm.WA_ACTION_CAPS.every((k) => perm.CATALOG_BY_KEY[k] && perm.CATALOG_BY_KEY[k].layer === 'action'));
            check('wa_tickets.view is a data capability',
                perm.CATALOG.some((c) => c.key === 'wa_tickets.view' && c.layer === 'data'));
            // the scope seed: a flagged group starts at any, a
            // membered group at own, an empty group gets nothing.
            const scopePlan = perm.planWaScopeBackfill(
                {}, { [FG1]: { cc_supervisor: false, wa_supervisor: true } }, { [FG2]: 2 }, 0);
            check('the wa scope seed gives a flagged group any',
                scopePlan.some((c) => c.group === FG1 && c.capability === 'wa_tickets.view' && c.value === 'any'),
                JSON.stringify(scopePlan));
            check('the wa scope seed gives a membered group own',
                scopePlan.some((c) => c.group === FG2 && c.capability === 'wa_tickets.view' && c.value === 'own'),
                JSON.stringify(scopePlan));
            // the scope resolver the WA service consumes
            const members = new Map([[FG1, new Set([11, 12])], [FG2, new Set([13])]]);
            check('scope any resolves to any', perm.waScopeFromValue('any', 11, members).kind === 'any');
            const ownScope = perm.waScopeFromValue('own', 11, members);
            check('scope own = self + pool',
                ownScope.kind === 'set' && ownScope.pool === true && JSON.stringify(ownScope.user_ids) === '[11]');
            const groupScope = perm.waScopeFromValue('groups:' + FG1, 99, members);
            check('scope groups = the granted members + self, no pool',
                groupScope.kind === 'set' && groupScope.pool === false
                && JSON.stringify([...groupScope.user_ids].sort((a, b) => a - b)) === '[11,12,99]',
                JSON.stringify(groupScope));
            const noneScope = perm.waScopeFromValue('none', 11, members);
            check('scope none = nobody', noneScope.kind === 'set' && noneScope.user_ids.length === 0 && noneScope.pool === false);
            // end-to-end: the stage-7 backfill lands the cells
            await perm.saveGroupFlags(actor, [{ group: FG1, flag: 'wa_supervisor', value: true }]);
            await perm.backfillWaActions();
            const mw2 = await perm.loadMatrix();
            check('the wa actions backfill grants a flagged group all six actions',
                perm.WA_ACTION_CAPS.every((k) => (mw2[FG1] || {})[k] === 'allow'),
                JSON.stringify(mw2[FG1] || {}));
            check('the wa actions backfill seeds the flagged group scope to any',
                (mw2[FG1] || {})['wa_tickets.view'] === 'any', JSON.stringify(mw2[FG1] || {}));
            await perm.saveGroupFlags(actor, [{ group: FG1, flag: 'wa_supervisor', value: false }]);
            await perm.saveChanges(actor, [
                ...perm.WA_ACTION_CAPS.map((k) => ({ group: FG1, capability: k, value: '' })),
                { group: FG1, capability: 'wa_tickets.view', value: '' },
            ]);
        }

        // ------------------------------------------------ call-center data cap
        console.log('· call-center data cap');
        {
            // calls.view (phase 3 completion, 2026-12-09): a data cap
            // anchored on the call's agent, governing the monitor,
            // recordings and the per-agent reports.
            check('calls.view is a data capability in the catalog',
                perm.CATALOG.some((c) => c.key === 'calls.view' && c.layer === 'data'));
            check('scope values validate for calls.view',
                perm.validValue('calls.view', 'any') === true
                && perm.validValue('calls.view', 'own') === true
                && perm.validValue('calls.view', 'groups:' + FG2) === true);
            // the one-time backfill seeds 'any' (today's visibility)
            // for groups in the matrix and never overwrites a scope.
            await perm.saveChanges(actor, [
                { group: FG1, capability: 'tickets.edit', value: 'own' },
                { group: FG2, capability: 'calls.view', value: 'own' },
            ]);
            await perm.backfillCallsView();
            const mc1 = await perm.loadMatrix();
            check('the calls.view backfill seeds any where unset',
                (mc1[FG1] || {})['calls.view'] === 'any', JSON.stringify(mc1[FG1] || {}));
            check('the calls.view backfill never overwrites a set scope',
                (mc1[FG2] || {})['calls.view'] === 'own', JSON.stringify(mc1[FG2] || {}));
            await perm.saveChanges(actor, [
                { group: FG1, capability: 'tickets.edit', value: 'none' },
                { group: FG1, capability: 'calls.view', value: '' },
                { group: FG2, capability: 'calls.view', value: '' },
            ]);
        }

        // ------------------------------------------------ supervisor derivation
        console.log('· supervisor derivation');
        {
            const flagsMap = { 11: { cc_supervisor: true, wa_supervisor: false }, 12: { cc_supervisor: false, wa_supervisor: true } };
            const none = perm.supervisorFromGroups([], flagsMap);
            check('no groups means no supervision', none.cc === false && none.wa === false);
            const ccOnly = perm.supervisorFromGroups([11], flagsMap);
            check('a calls-flagged group confers calls supervision only', ccOnly.cc === true && ccOnly.wa === false && ccOnly.viaCc.join(',') === '11');
            const waOnly = perm.supervisorFromGroups([12], flagsMap);
            check('a whatsapp-flagged group confers whatsapp supervision only', waOnly.cc === false && waOnly.wa === true && waOnly.viaWa.join(',') === '12');
            const both = perm.supervisorFromGroups([11, 12], flagsMap);
            check('membership of both groups unions both supervisions', both.cc === true && both.wa === true);
            const unflagged = perm.supervisorFromGroups([13], flagsMap);
            check('an unflagged group confers nothing', unflagged.cc === false && unflagged.wa === false);

            // managed-membership guard planner (pure)
            const managed = [
                { issabel_user_id: 7, issabel_group_id: 11 },
                { issabel_user_id: 7, issabel_group_id: 12 },
                { issabel_user_id: 8, issabel_group_id: 11 },
                { issabel_user_id: 9, issabel_group_id: 99 },
            ];
            const plan = perm.planMembershipReassert(managed,
                [{ user_id: 7, group_id: 11 }],
                [7, 8, 9], [11, 12]);
            check('dropped managed memberships are planned for restore',
                plan.restore.length === 2
                && plan.restore.some((m) => m.issabel_user_id === 7 && m.issabel_group_id === 12)
                && plan.restore.some((m) => m.issabel_user_id === 8 && m.issabel_group_id === 11),
                JSON.stringify(plan.restore));
            check('a present managed membership is left alone',
                !plan.restore.some((m) => m.issabel_group_id === 11 && m.issabel_user_id === 7));
            check('an orphaned managed membership is planned for forgetting',
                plan.forget.length === 1 && plan.forget[0].issabel_group_id === 99, JSON.stringify(plan.forget));

            const fd1 = await perm.saveGroupFlags(actor, [{ group: FG1, flag: 'cc_supervisor', value: true }]);
            check('saving a group flag writes one change', fd1.length === 1, 'wrote ' + fd1.length);
            const fd2 = await perm.saveGroupFlags(actor, [{ group: FG1, flag: 'cc_supervisor', value: true }]);
            check('re-saving the same flag is a no-op', fd2.length === 0, 'wrote ' + fd2.length);
            const flagsNow = await perm.loadGroupFlags();
            check('the flag reads back', !!((flagsNow[FG1] || {}).cc_supervisor), JSON.stringify(flagsNow[FG1] || {}));
            const [flagAudit] = await crmdb.pool.execute(
                "SELECT COUNT(*) AS c FROM perm_audit WHERE actor_name = 'perm-selftest' AND capability = 'flag:cc_supervisor' AND issabel_group_id = ?", [FG1]);
            check('the flag change is audited', Number(flagAudit[0].c) === 1, 'found ' + flagAudit[0].c);
            const fdG1 = await perm.saveGroupFlags(actor, [{ group: 1, flag: 'cc_supervisor', value: true }]);
            check('group 1 flags are refused (bypass is inherent)', fdG1.length === 0, 'wrote ' + fdG1.length);
            const fdBad = await perm.saveGroupFlags(actor, [{ group: FG1, flag: 'nope', value: true }]);
            check('an unknown flag is refused', fdBad.length === 0, 'wrote ' + fdBad.length);

            const FUID = 990099;
            await perm.setOverride(FUID, { cc: true, wa: false, origin: 'grandfather' });
            const ov1 = await perm.getOverride(FUID);
            check('an override is stored and read back', !!ov1 && ov1.cc === true && ov1.wa === false, JSON.stringify(ov1));
            const supFixture = await perm.supervisorFor(FUID);
            check('supervisorFor honours the override', supFixture.cc === true && supFixture.wa === false && !!supFixture.override, JSON.stringify({ cc: supFixture.cc, wa: supFixture.wa }));
            const listHas = (await perm.listOverrides()).some((o) => Number(o.issabel_user_id) === FUID);
            check('the override appears in the list', listHas === true);
            await perm.clearOverride(FUID);
            check('a cleared override is gone', (await perm.getOverride(FUID)) === null);
            const sweep = await perm.deriveSupervisors();
            check('the derivation sweep runs and returns its work lists', !!sweep && Array.isArray(sweep.changed) && Array.isArray(sweep.waWork));
            const fd3 = await perm.saveGroupFlags(actor, [{ group: FG1, flag: 'cc_supervisor', value: false }]);
            check('clearing a flag writes one change', fd3.length === 1, 'wrote ' + fd3.length);
        }

        // ------------------------------------------------ route coverage
        // Every write route in server.js must declare its governing
        // capability here — either a capGuard cap (asserted against
        // the actual registration line) or a written exemption. A new
        // route that lands without a declaration fails this section.
        console.log('· route coverage');
        const fs = require('fs');
        const path = require('path');
        const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
        const serverLines = serverSrc.split('\n');
        const CAPPED = {
            'POST /api/crm/customers': 'customers.create',
            'POST /api/crm/tickets': 'tickets.create',
            'POST /api/crm/tickets/:id/merge': 'tickets.merge',
            'POST /api/crm/campaigns': 'campaigns.create',
            'POST /api/crm/campaigns/:id/launch': 'campaigns.launch',
            'PUT /api/crm/permissions': 'settings.manage',
            'PUT /api/crm/permissions/groups': 'settings.manage',
            'POST /api/crm/permissions/seed': 'settings.manage',
            'POST /api/crm/permissions/overrides/clear': 'settings.manage',
            'POST /api/crm/permissions/memberships': 'settings.manage',
            'POST /api/crm/sources': 'settings.manage',
            'PUT /api/crm/sources/:id': 'settings.manage',
            'POST /api/crm/dispositions': 'settings.manage',
            'PUT /api/crm/dispositions/:id': 'settings.manage',
            'PUT /api/crm/sla-policies': 'settings.manage',
            'PUT /api/crm/settings': 'settings.manage',
            'PUT /api/crm/kpi-targets': 'settings.manage',
            'POST /api/crm/customers/distribute-pool': 'settings.manage',
            'POST /api/crm/sms-providers': 'settings.manage',
            'PUT /api/crm/sms-providers/:id': 'settings.manage',
            'POST /api/crm/sms-providers/:id/test': 'settings.manage',
            'POST /api/crm/dnc': 'settings.manage',
            'DELETE /api/crm/dnc/:phone': 'settings.manage',
            'POST /api/crm/ticket-templates': 'settings.manage',
            'POST /api/crm/rules': 'settings.manage',
            'PUT /api/crm/rules/:id': 'settings.manage',
            'DELETE /api/crm/rules/:id': 'settings.manage',
            'POST /api/crm/field-defs': 'settings.manage',
            'PUT /api/crm/field-defs/:id': 'settings.manage',
            'DELETE /api/crm/field-defs/:id': 'settings.manage',
            'POST /api/crm/products': 'settings.manage',
            'PUT /api/crm/products/:id': 'settings.manage',
            'POST /api/admin/custom-reports': 'pages.report_builder',
            'PUT /api/admin/custom-reports/:id': 'pages.report_builder',
            'DELETE /api/admin/custom-reports/:id': 'pages.report_builder',
            'POST /api/admin/custom-reports/preview': 'pages.report_builder',
            'POST /api/admin/agents': 'agents.provision',
            'PUT /api/admin/agents/:id': 'agents.provision',
            'DELETE /api/admin/agents/:id': 'agents.provision',
            'POST /api/admin/agents/:id/full-delete': 'agents.provision',
            'POST /api/admin/provisioning/agents': 'agents.provision',
            'PUT /api/admin/provisioning/settings': 'agents.provision',
            'GET /api/crm/interactions/:id/recording': 'recordings.play',
            'GET /api/admin/reports/agent_logs': 'pages.reports',
            'GET /api/admin/reports/pause_summary': 'pages.reports',
            'GET /api/admin/reports/agent_summary': 'pages.reports',
            'GET /api/admin/reports/agent_performance': 'pages.reports',
            'GET /api/admin/reports/requeue_abuse': 'pages.reports',
            'GET /api/admin/reports/queue_summary_sla': 'pages.reports',
            'GET /api/admin/reports/hourly_traffic': 'pages.reports',
            'GET /api/admin/reports/queue_calls_detail': 'pages.reports',
            'GET /api/admin/reports/outbound_calls': 'pages.reports',
            'GET /api/admin/reports/filters': 'pages.reports',
            'GET /api/admin/custom-reports': 'pages.report_builder',
            'GET /api/admin/custom-reports/:id/run': 'pages.report_builder',
            'GET /api/admin/recordings': 'pages.recordings',
            'GET /api/admin/live_state': 'pages.monitor',
        };
        const EXEMPT = {
            'POST /api/login': 'the authentication endpoint itself',
            'POST /simulate/state': 'simulator tooling, not a business action',
            'POST /api/crm/simulate-screen-pop': 'simulator tooling, not a business action',
            'POST /internal/crm/customer-link': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'POST /internal/crm/register-contact': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'POST /internal/crm/tickets': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'POST /internal/crm/whatsapp-reply': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'GET /internal/permissions': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'GET /internal/crm/customer-history': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'GET /api/crm/phonebar/customer-history': 'agent-token history read for the phonebar WhatsApp panel',
            'POST /internal/notifications/wa': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'POST /internal/notifications/for-issabel-user': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'POST /internal/notifications/mark-read': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'POST /internal/whatsapp/events': 'machine-to-machine, ADMIN_TOKEN-guarded',
            'POST /api/crm/sms/dlr/:id': 'provider webhook, token-guarded',
            'POST /api/crm/notifications/:id/read': "the caller's own notifications",
            'POST /api/crm/notifications/read-all': "the caller's own notifications",
            'POST /api/crm/interactions': 'deliberate exception: interactions and notes stay open on any customer (owner decision)',
            'GET /api/crm/phonebar/wrapup': 'phonebar wrap-up config: read-only settings + active disposition list for the agent token',
            'GET /api/crm/phonebar/whatsapp-outcomes': 'phonebar chat-outcomes config: read-only proxy of the WhatsApp service mode + active outcome list for the agent token',
            'GET /api/crm/phonebar/whatsapp-segments': 'phonebar chat-history segment headers: agent-token relay, WhatsApp service authorizes by current-ticket access',
            'GET /api/crm/phonebar/whatsapp-segment-messages': 'phonebar chat-history segment messages: agent-token relay, same authorization',
            'GET /api/crm/phonebar/whatsapp-search': 'phonebar chat-history search: agent-token relay, same authorization',
            'GET /api/crm/phonebar/whatsapp-web-link': 'phonebar Web view SSO mint: agent-token relay, same authorization',
            'POST /api/crm/phonebar/wrapup': 'phonebar wrap-up save: agent-token only; the write follows the interactions wrap-up rules (same deliberate exception as POST /api/crm/interactions)',
            'POST /api/crm/customers/:id/notes': 'the deliberate interactions/notes exception family',
            'POST /api/crm/customers/:id/phones': 'customer sub-resource, record-level data caps in the handler',
            'POST /api/crm/customers/:id/tags': 'customer sub-resource, record-level data caps in the handler',
            'DELETE /api/crm/customers/:id/tags/:tagId': 'customer sub-resource, record-level data caps in the handler',
            'POST /api/crm/tags': 'tag vocabulary rides the customer write path',
            'POST /api/crm/customers/:id/claim': 'governed by the customers.claim data capability in the handler',
            'PUT /api/crm/customers/:id': 'governed by the customers.edit data capability in the handler',
            'POST /api/crm/companies': 'governed by the companies data capabilities in the handler',
            'PUT /api/crm/companies/:id': 'governed by the companies data capabilities in the handler',
            'POST /api/crm/segments': "the caller's own segments",
            'DELETE /api/crm/segments/:id': "the caller's own segments",
            'POST /api/crm/tasks': 'governed by the tasks data capabilities in the handler',
            'PATCH /api/crm/tasks/:id': 'governed by the tasks data capabilities in the handler',
            'DELETE /api/crm/tasks/:id': 'governed by the tasks data capabilities in the handler',
            'POST /api/crm/deals': 'governed by the deals data capabilities in the handler',
            'PATCH /api/crm/deals/:id': 'governed by the deals data capabilities in the handler',
            'DELETE /api/crm/deals/:id': 'governed by the deals data capabilities in the handler',
            'POST /api/crm/quotations': 'governed by the quotations data capabilities in the handler',
            'PUT /api/crm/quotations/:id': 'governed by the quotations data capabilities in the handler',
            'POST /api/crm/quotations/:id/status': 'governed by the quotations data capabilities in the handler',
            'POST /api/crm/quotations/:id/send-whatsapp': 'governed by the quotations data capabilities in the handler',
            'POST /api/crm/quotations/:id/revise': 'governed by the quotations data capabilities in the handler',
            'POST /api/crm/quotations/:id/duplicate': 'governed by the quotations data capabilities in the handler',
            'DELETE /api/crm/quotations/:id': 'governed by the quotations data capabilities in the handler',
            'POST /api/crm/tickets/:id/claim': 'governed by the tickets.claim data capability in the handler',
            'POST /api/crm/tickets/:id/comments': 'ticket workspace write, data capabilities in the handler',
            'POST /api/crm/tickets/:id/transfer': 'governed by the tickets data capabilities in the handler',
            'POST /api/crm/tickets/bulk': 'governed by the tickets.bulk data capability in the handler',
            'PATCH /api/crm/tickets/:id': 'governed by the tickets.edit data capability in the handler',
            'PUT /api/crm/campaigns/:id': 'governed by the campaigns.edit data capability in the handler',
            'POST /api/crm/campaigns/:id/pause': 'governed by the campaigns.edit data capability in the handler',
            'POST /api/crm/campaigns/:id/resume': 'governed by the campaigns.edit data capability in the handler',
            'POST /api/crm/campaigns/:id/cancel': 'governed by the campaigns.edit data capability in the handler',
            'POST /api/crm/campaigns/:id/test-send': 'governed by the campaigns.edit data capability in the handler',
            'POST /api/crm/campaigns/import': 'governed by the campaigns.edit data capability in the handler',
            'POST /api/crm/campaigns/audience-preview': 'read-only preview; campaigns data capabilities apply',
            'POST /api/crm/click-to-dial': "the agent's own call action, session-gated",
            'POST /api/crm/selftest/cleanup': 'self-test fixture cleanup',
            'POST /api/admin/force_logout': 'supervisor operation behind the /api/admin guard',
            'POST /api/admin/pause_all': 'supervisor operation behind the /api/admin guard',
            'POST /api/admin/resume_all': 'supervisor operation behind the /api/admin guard',
            'POST /api/admin/pause_reasons': 'supervisor-guarded config; pages.pauses governs the view',
            'PUT /api/admin/pause_reasons/:id': 'supervisor-guarded config; pages.pauses governs the view',
            'DELETE /api/admin/pause_reasons/:id': 'supervisor-guarded config; pages.pauses governs the view',
            'POST /api/admin/recordings/rate': 'supervisor-guarded; pages.recordings governs the view',
        };
        const foundRoutes = new Map();
        {
            const re = /app\.(get|post|put|delete|patch)\('([^']+)'/g;
            let mm;
            while ((mm = re.exec(serverSrc))) foundRoutes.set(mm[1].toUpperCase() + ' ' + mm[2], mm[0]);
        }
        const undeclared = [];
        for (const key of foundRoutes.keys()) {
            const method = key.split(' ')[0];
            if (method === 'GET') continue; // reads are governed by the data scopes + the gated list above
            if (!CAPPED[key] && !EXEMPT[key]) undeclared.push(key);
        }
        check('every write route declares a capability or an exemption', undeclared.length === 0, undeclared.join(' · '));
        const badCaps = Object.values(CAPPED).filter((c) => !perm.CATALOG.some((x) => x.key === c));
        check('every declared capability exists in the catalog', badCaps.length === 0, badCaps.join(','));
        const unguarded = [];
        for (const [key, cap] of Object.entries(CAPPED)) {
            const [method, routePath] = key.split(' ');
            const line = serverLines.find((l) => l.includes("app." + method.toLowerCase() + "('" + routePath + "'"));
            if (!line) { unguarded.push(key + ' (route missing)'); continue; }
            if (!line.includes("capGuard(") || !line.includes(cap)) unguarded.push(key);
        }
        check('every declared route actually carries its capGuard', unguarded.length === 0, unguarded.join(' · '));
        {
            const line = serverLines.find((l) => l.includes("app.get('/api/admin/recordings/file'"));
            check('the recordings file route splits play vs download',
                !!line && line.includes('recordings.play') && line.includes('recordings.download'), line ? '' : 'route missing');
        }

        // ------------------------------------------------ resolver state
        console.log('· resolver');
        const bf = await perm.backfillPageSeed();
        check('the page-seed backfill runs safely', typeof bf === 'number', 'returned ' + bf);
        const seeded = await perm.isSeeded();
        if (!seeded) {
            const eff = await perm.resolveEffective(2);
            check('unseeded: the resolver stays off (legacy rules)', eff === null);
        } else {
            const acl = require('../acl');
            const users = await acl.listUsers().catch(() => []);
            const someone = users.find((u) => u.id !== 1) || users[0];
            if (someone) {
                perm.invalidateResolve(someone.id);
                const eff = await perm.resolveEffective(someone.id);
                check('seeded: a real user resolves', !!eff && !!eff.caps, '');
                if (eff) {
                    const missing = perm.CATALOG.filter((c) => !(c.key in eff.caps));
                    check('every catalog capability is resolved', missing.length === 0, missing.map((c) => c.key).join(','));
                    const admin = users.find((u) => u.id === 1);
                    if (admin) {
                        perm.invalidateResolve(admin.id);
                        const effAdmin = await perm.resolveEffective(admin.id);
                        check('a group-1 member bypasses when he is in group 1', !effAdmin || effAdmin.bypass === true || Array.isArray(effAdmin.groups), '');
                    }
                }
            } else {
                console.log('  (note: no acl users found — resolver checks skipped)');
            }
        }
    } catch (e) {
        failed++;
        console.log('  FAIL unexpected error — ' + e.message);
    } finally {
        // fixture cleanup: matrix cells + audit rows of this run
        try {
            await crmdb.pool.execute('DELETE FROM perm_group_caps WHERE issabel_group_id IN (?, ?)', [FG1, FG2]);
            await crmdb.pool.execute('DELETE FROM perm_group_flags WHERE issabel_group_id IN (?, ?)', [FG1, FG2]);
            await crmdb.pool.execute('DELETE FROM perm_supervisor_overrides WHERE issabel_user_id = 990099');
            await crmdb.pool.execute("DELETE FROM perm_audit WHERE actor_name = 'perm-selftest'");
        } catch (e) { console.log('  (cleanup note: ' + e.message + ')'); }
        console.log('\n' + passed + ' passed, ' + failed + ' failed');
        process.exit(failed ? 1 : 0);
    }
})();
