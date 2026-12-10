'use strict';

// Issabel ACL store access for one-click agent provisioning.
//
// The ACL database is a SQLite file (/var/www/db/acl.db) owned by
// Issabel's web stack. The ground truth, verified on the owner's
// server on 2026-11-30:
//   acl_user(id INTEGER PK, name varchar(50) = the login username,
//            description, md5_password varchar(50) — every live row
//            holds a 32-char md5 —, extension varchar(20): the
//            user's own extension number, carried on the user row)
//   acl_group(id, name, description)
//   acl_membership(id PK, id_user, id_group) — one row links a user
//            to his permission group.
//   acl_user_profile rows are NOT required: a live, working user on
//   the box has none (they appear lazily).
//
// Access goes through the sqlite3 CLI, the same mechanism the
// WhatsApp service's identity sync already relies on. Writes run as
// ONE invocation wrapped in BEGIN IMMEDIATE … COMMIT with -bail: a
// failing statement aborts the process, the open transaction rolls
// back on close, and the caller gets the sqlite error text — a
// half-written user can never survive.

const { execFile } = require('child_process');
const crypto = require('crypto');
const config = require('./config');

function dbPath() {
    return config.aclDbPath || '/var/www/db/acl.db';
}

// Values that reach SQL are validated to tight character classes by
// the callers (username, digits, md5 hex); quote-doubling is the
// second line of defence for the free-text description.
function q(value) {
    return "'" + String(value == null ? '' : value).replace(/'/g, "''") + "'";
}

function runSql(sql, opts) {
    const options = opts || {};
    return new Promise((resolve, reject) => {
        const args = ['-batch', '-bail', '-cmd', '.timeout 5000'];
        if (options.readonly) args.push('-readonly');
        if (options.separator) args.push('-separator', options.separator);
        args.push(dbPath(), sql);
        execFile('sqlite3', args, { timeout: options.timeoutMs || 15000, maxBuffer: 4 * 1024 * 1024 },
            (err, stdout, stderr) => {
                if (err) {
                    const detail = String(stderr || '').trim() || err.message;
                    const e = new Error('acl.db: ' + detail);
                    e.detail = detail;
                    return reject(e);
                }
                resolve(String(stdout || ''));
            });
    });
}

async function listGroups() {
    const out = await runSql('SELECT id, name FROM acl_group ORDER BY id;', { readonly: true, separator: '\t' });
    return out.split('\n').map((line) => line.trim()).filter(Boolean).map((line) => {
        const tab = line.indexOf('\t');
        return { id: Number(line.slice(0, tab)), name: line.slice(tab + 1).trim() };
    }).filter((g) => Number.isFinite(g.id) && g.name);
}

async function findUserByName(name) {
    const out = await runSql(
        'SELECT id, name, extension FROM acl_user WHERE name = ' + q(name) + ' LIMIT 1;',
        { readonly: true, separator: '\t' });
    const line = out.split('\n').map((l) => l.trim()).filter(Boolean)[0];
    if (!line) return null;
    const parts = line.split('\t');
    return { id: Number(parts[0]), name: parts[1] || '', extension: parts[2] || '' };
}

// Every user row that already carries an extension number — one of
// the three collision sources for the next-free computation.
async function usersWithExtension() {
    const out = await runSql(
        "SELECT name, extension FROM acl_user WHERE extension IS NOT NULL AND extension <> '';",
        { readonly: true, separator: '\t' });
    return out.split('\n').map((l) => l.trim()).filter(Boolean).map((line) => {
        const tab = line.indexOf('\t');
        return { name: line.slice(0, tab), extension: line.slice(tab + 1).trim() };
    });
}

// Every acl_user row (id + login name) — the Permissions tab's
// effective-permissions preview picks from this list.
async function listUsers() {
    const out = await runSql('SELECT id, name FROM acl_user ORDER BY name;', { readonly: true, separator: '\t' });
    return out.split('\n').map((line) => line.trim()).filter(Boolean).map((line) => {
        const tab = line.indexOf('\t');
        return { id: Number(line.slice(0, tab)), name: line.slice(tab + 1).trim() };
    }).filter((u) => Number.isFinite(u.id) && u.name);
}

// The groups one user belongs to (acl_membership). Read-only; the
// permissions module never writes Issabel's ACL tables.
async function groupsForUser(userId) {
    const uid = Number(userId);
    if (!Number.isFinite(uid) || uid <= 0) return [];
    const out = await runSql(
        'SELECT id_group FROM acl_membership WHERE id_user = ' + uid + ' ORDER BY id_group;',
        { readonly: true, separator: '\t' });
    return out.split('\n').map((line) => Number(line.trim())).filter((n) => Number.isFinite(n) && n > 0);
}

// The whole membership map in one read: [{ user_id, group_id }].
// The permissions module caches this into perm_user_groups.
async function allMemberships() {
    const out = await runSql(
        'SELECT id_user, id_group FROM acl_membership ORDER BY id_user, id_group;',
        { readonly: true, separator: '\t' });
    return out.split('\n').map((line) => line.trim()).filter(Boolean).map((line) => {
        const parts = line.split('\t');
        return { user_id: Number(parts[0]), group_id: Number(parts[1]) };
    }).filter((m) => Number.isFinite(m.user_id) && Number.isFinite(m.group_id));
}

// Which Issabel module resources each group may open (acl_resource
// joined through acl_group_permission) — used READ-ONLY by the
// Permissions tab's reachability warnings. Returns
// { <groupId>: [resourceName, ...] }; resource names are the module
// directory names (e.g. 'cc_crm_customers'). A schema surprise yields
// an empty map and the warnings simply stay off.
async function groupResourceGrants() {
    try {
        const out = await runSql(
            'SELECT gp.id_group, r.name FROM acl_group_permission gp JOIN acl_resource r ON r.id = gp.id_resource WHERE gp.id_action = 1 ORDER BY gp.id_group, r.name;',
            { readonly: true, separator: '\t' });
        const map = {};
        for (const line of out.split('\n')) {
            const t = line.trim();
            if (!t) continue;
            const tab = t.indexOf('\t');
            if (tab === -1) continue;
            const gid = Number(t.slice(0, tab));
            const name = t.slice(tab + 1).trim();
            if (!Number.isFinite(gid) || !name) continue;
            (map[gid] = map[gid] || []).push(name);
        }
        return map;
    } catch (e) {
        return {};
    }
}

function md5Hex(plain) {
    return crypto.createHash('md5').update(String(plain), 'utf8').digest('hex');
}

// Creates the acl_user row and its group membership atomically.
// The plaintext password never reaches SQL or any log: only its md5.
async function createUser(user) {
    const name = String(user.name || '').trim();
    const groupId = Number(user.groupId);
    if (!/^[A-Za-z0-9_.\-]{2,50}$/.test(name)) {
        throw new Error('acl: the username has characters Issabel does not accept');
    }
    if (!Number.isInteger(groupId) || groupId <= 0) {
        throw new Error('acl: a permission group is required');
    }
    const extension = String(user.extension || '').trim();
    if (extension && !/^\d{1,20}$/.test(extension)) {
        throw new Error('acl: the extension must be digits');
    }
    const sql =
        'BEGIN IMMEDIATE;\n' +
        'INSERT INTO acl_user (name, description, md5_password, extension) VALUES (' +
            q(name) + ', ' + q(user.description || '') + ', ' + q(md5Hex(user.password)) + ', ' +
            (extension ? q(extension) : 'NULL') + ');\n' +
        'INSERT INTO acl_membership (id_user, id_group) VALUES (last_insert_rowid(), ' + groupId + ');\n' +
        'COMMIT;';
    await runSql(sql);
    const created = await findUserByName(name);
    if (!created) throw new Error('acl: the user was written but cannot be read back');
    return created;
}

// Removes the membership first, then the user — one transaction.
async function deleteUser(id) {
    const uid = Number(id);
    if (!Number.isInteger(uid) || uid <= 0) throw new Error('acl: a numeric user id is required');
    await runSql(
        'BEGIN IMMEDIATE;\n' +
        'DELETE FROM acl_membership WHERE id_user = ' + uid + ';\n' +
        'DELETE FROM acl_user WHERE id = ' + uid + ';\n' +
        'COMMIT;');
}

// Adds ONE membership row. Issabel's user screen keeps a single
// group per user, but acl_membership itself accepts several rows
// and the permissions module unions them — this is how the tab's
// multi-group management writes. Idempotent.
async function addMembership(userId, groupId) {
    const uid = Number(userId);
    const gid = Number(groupId);
    if (!Number.isInteger(uid) || uid <= 0 || !Number.isInteger(gid) || gid <= 0) {
        throw new Error('acl: numeric user and group ids are required');
    }
    await runSql(
        'BEGIN IMMEDIATE;\n' +
        'INSERT INTO acl_membership (id_user, id_group) SELECT ' + uid + ', ' + gid +
        ' WHERE NOT EXISTS (SELECT 1 FROM acl_membership WHERE id_user = ' + uid + ' AND id_group = ' + gid + ');\n' +
        'COMMIT;');
}

async function removeMembership(userId, groupId) {
    const uid = Number(userId);
    const gid = Number(groupId);
    if (!Number.isInteger(uid) || uid <= 0 || !Number.isInteger(gid) || gid <= 0) {
        throw new Error('acl: numeric user and group ids are required');
    }
    await runSql(
        'BEGIN IMMEDIATE;\n' +
        'DELETE FROM acl_membership WHERE id_user = ' + uid + ' AND id_group = ' + gid + ';\n' +
        'COMMIT;');
}

module.exports = { listGroups, findUserByName, usersWithExtension, listUsers, groupsForUser, allMemberships, groupResourceGrants, createUser, deleteUser, addMembership, removeMembership, md5Hex };
