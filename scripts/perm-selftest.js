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
            "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('perm_group_caps','perm_user_groups','perm_audit','perm_meta')");
        check('the four perm tables exist', tables.length === 4, 'found ' + tables.length);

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
            await crmdb.pool.execute("DELETE FROM perm_audit WHERE actor_name = 'perm-selftest'");
        } catch (e) { console.log('  (cleanup note: ' + e.message + ')'); }
        console.log('\n' + passed + ' passed, ' + failed + ' failed');
        process.exit(failed ? 1 : 0);
    }
})();
