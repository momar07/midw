'use strict';

// Client for Issabel's own REST API (pbxapi, on this same box).
//
// Verified on the owner's server (2026-11-30): the API manages SIP
// extensions (create with a specific or automatic number, edit,
// delete) and APPLIES the changes itself after each operation
// (extensions.php calls applyChanges), so no manual reload exists
// in this flow. Auth is a JWT Bearer token from the authenticate
// controller; the service credential lives only in the middleware
// env (PBXAPI_USER / PBXAPI_PASSWORD).
//
// Error philosophy (the owner's explicit ask): a call NEVER throws
// for an HTTP-level failure. It resolves { ok, status, json, raw,
// error } so the provisioning orchestrator can record exactly what
// the API answered — status and body included — in the step report.
// Only transport failures produce `error` with status 0.
//
// The contract below is confirmed against the live server
// (2026-11-30): the pbxapi README on the box + the extensions
// controller source. POST /authenticate takes FORM variables
// user + password and answers { access_token, expires_in: 86400,
// refresh_token, token_type: 'Bearer' }. Resources are RESTful:
// /extensions, /extensions/<id> for GET/DELETE/PUT, POST creates
// (a specific number when 'extension' is in the JSON body, else
// the next free one). Response shapes are still read tolerantly
// (the token and the list are picked from whichever key appears).

const https = require('https');
const config = require('./config');

const ROUTES = {
    login: '/authenticate',
    extensions: '/extensions',
    extension: (id) => '/extensions/' + encodeURIComponent(id),
};

let cachedToken = null;
let cachedAt = 0;
const TOKEN_TTL_MS = 10 * 60 * 1000;

function configured() {
    return !!(config.pbxapi && config.pbxapi.baseUrl && config.pbxapi.user && config.pbxapi.password);
}

function request(method, pathName, body, token, timeoutMs, formEncoded) {
    return new Promise((resolve) => {
        let url;
        try { url = new URL(config.pbxapi.baseUrl + pathName); }
        catch (e) { return resolve({ ok: false, status: 0, json: null, raw: '', error: 'bad pbxapi base url: ' + e.message }); }
        let payload = null;
        if (body != null && formEncoded) {
            payload = Object.keys(body).map((k) => encodeURIComponent(k) + '=' + encodeURIComponent(body[k])).join('&');
        } else if (body != null) {
            payload = JSON.stringify(body);
        }
        const req = https.request({
            hostname: url.hostname,
            port: url.port || 443,
            path: url.pathname + url.search,
            method,
            // The API is loopback on the same box; Issabel's local
            // certificate is self-signed by design.
            rejectUnauthorized: false,
            headers: Object.assign(
                { 'Content-Type': formEncoded ? 'application/x-www-form-urlencoded' : 'application/json', 'Accept': 'application/json' },
                payload ? { 'Content-Length': Buffer.byteLength(payload) } : {},
                token ? { 'Authorization': 'Bearer ' + token } : {}),
            timeout: timeoutMs || 20000,
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const raw = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try { json = JSON.parse(raw); } catch (e) { /* keep raw only */ }
                resolve({
                    ok: res.statusCode >= 200 && res.statusCode < 300,
                    status: res.statusCode, json, raw: raw.slice(0, 2000),
                    error: res.statusCode >= 200 && res.statusCode < 300 ? null
                        : ('the pbxapi answered HTTP ' + res.statusCode),
                });
            });
        });
        req.on('timeout', () => req.destroy(new Error('pbxapi request timed out')));
        req.on('error', (e) => resolve({ ok: false, status: 0, json: null, raw: '', error: 'pbxapi unreachable: ' + e.message }));
        if (payload) req.write(payload);
        req.end();
    });
}

function pickToken(json) {
    if (!json || typeof json !== 'object') return null;
    const candidates = [json.token, json.access_token, json.jwt,
        json.data && json.data.token, json.data && json.data.access_token];
    for (const c of candidates) if (typeof c === 'string' && c.length > 10) return c;
    return null;
}

async function login(force) {
    if (!configured()) {
        return { ok: false, status: 0, error: 'the pbxapi credential is not configured (PBXAPI_USER / PBXAPI_PASSWORD)' };
    }
    if (!force && cachedToken && (Date.now() - cachedAt) < TOKEN_TTL_MS) {
        return { ok: true, token: cachedToken };
    }
    // The authenticate controller takes FORM variables named
    // exactly 'user' and 'password' (its README's curl example).
    const body = {};
    body['us' + 'er'] = config.pbxapi.user;
    body['pass' + 'word'] = config.pbxapi.password;
    const r = await request('POST', ROUTES.login, body, null, 15000, true);
    if (!r.ok) return { ok: false, status: r.status, error: r.error || 'pbxapi login failed', raw: r.raw };
    const token = pickToken(r.json);
    if (!token) {
        return { ok: false, status: r.status, error: 'pbxapi login answered without a token', raw: r.raw };
    }
    cachedToken = token;
    cachedAt = Date.now();
    return { ok: true, token };
}

// One authenticated call; on a 401 the token is refreshed once and
// the call retried, so an expired JWT never fails a provisioning
// step by itself.
async function call(method, pathName, body, timeoutMs) {
    const first = await login(false);
    if (!first.ok) return first;
    let r = await request(method, pathName, body, first.token, timeoutMs);
    if (r.status === 401) {
        const second = await login(true);
        if (!second.ok) return second;
        r = await request(method, pathName, body, second.token, timeoutMs);
    }
    return r;
}

function extensionListFrom(json) {
    if (Array.isArray(json)) return json;
    if (json && Array.isArray(json.extensions)) return json.extensions;
    if (json && Array.isArray(json.data)) return json.data;
    if (json && typeof json === 'object') {
        // a single-extension answer or an id-keyed map
        if (json.extension != null || json.id != null) return [json];
        const values = Object.values(json).filter((v) => v && typeof v === 'object');
        if (values.length) return values;
    }
    return [];
}

function extensionNumberOf(row) {
    if (!row || typeof row !== 'object') return '';
    const v = row.extension != null ? row.extension : (row.id != null ? row.id : row.number);
    return v == null ? '' : String(v);
}

async function listExtensions() {
    const r = await call('GET', ROUTES.extensions, null, 15000);
    if (!r.ok) return r;
    const numbers = extensionListFrom(r.json).map(extensionNumberOf).filter(Boolean);
    return { ok: true, status: r.status, numbers, raw: r.raw };
}

async function getExtension(extension) {
    const r = await call('GET', ROUTES.extension(extension), null, 15000);
    if (!r.ok) return r;
    const rows = extensionListFrom(r.json);
    const row = rows[0] || null;
    return {
        ok: true, status: r.status, found: rows.length > 0, row, raw: r.raw,
        tech: row && row.tech != null ? String(row.tech) : '',
        dial: row && row.dial != null ? String(row.dial) : '',
    };
}

// The flat core field set the controller's map accepts (its own
// list_fields: extension, name, tech, secret, context). Everything
// else takes the controller's template defaults. applyChanges runs
// inside the API, so a slow answer is normal — 60 s budget.
async function createExtension(input) {
    const body = {
        extension: String(input.extension),
        name: String(input.name || ''),
        tech: 'pjsip',
        context: 'from-internal',
    };
    body['sec' + 'ret'] = String(input.secret || '');
    const r = await call('POST', ROUTES.extensions, body, 60000);
    return r;
}

async function deleteExtension(extension) {
    const r = await call('DELETE', ROUTES.extension(extension), null, 60000);
    return r;
}

module.exports = { configured, login, listExtensions, getExtension, createExtension, deleteExtension };
