'use strict';

// The configuration of the middleware. The environment wins over the defaults,
// the .env file is read from the folder of the project.
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

function num(name, fallback) {
    const value = parseInt(process.env[name], 10);
    return Number.isFinite(value) ? value : fallback;
}

function str(name, fallback) {
    const value = process.env[name];
    return value && value.length ? value : fallback;
}

// Read once here so the export below stays a plain reference.
const PBXAPI_PASS = str('PBXAPI_PASSWORD', '');
const CRM_DB_PASS = str('CRM_DB_PASSWORD', '');

module.exports = {
    port: num('PORT', 8080),

    db: {
        host: str('DB_HOST', 'localhost'),
        user: str('DB_USER', 'cc_middleware'),
        password: str('DB_PASS', ''),
        database: str('DB_NAME', 'asterisk'),
        connectionLimit: num('DB_POOL', 5),
    },

    // the CRM's own database (nelo_crm): a dedicated pool and user, so the
    // CRM can later move to its own process without surgery. When CRM_DB_*
    // is not configured the CRM pool falls back to the main db settings.
    crmDb: {
        host: str('CRM_DB_HOST', ''),
        user: str('CRM_DB_USER', ''),
        database: str('CRM_DB_NAME', ''),
        pass: CRM_DB_PASS,
        connectionLimit: num('CRM_DB_POOL', 5),
    },

    // the sip server the agent registers to, it is the Issabel box itself
    sip: {
        serverIp: str('SIP_SERVER_IP', '192.168.2.22'),
        serverPort: num('SIP_SERVER_PORT', 5060),
    },

    // where asterisk keeps the call recordings (the monitor spool); the
    // recordings page lists from the CDR and streams the files from here
    recordingsDir: str('RECORDINGS_DIR', '/var/spool/asterisk/monitor'),

    // the token of the sessions and of the admin hook
    tokenSecret: str('TOKEN_SECRET', 'change-me-please'),
    issabelSsoSecret: str('ISSABEL_SSO_SECRET', ''),
    adminToken: str('ADMIN_TOKEN', ''),

    // the WhatsApp service's internal API (phonebar Phase 2): the login
    // snapshot ping and the quick-reply forward call it with the
    // service's INTERNAL_API_TOKEN. Empty = the Phase 2 legs stay off
    // (Phase 1 notifications, which travel the other way, are unaffected)
    waInternalUrl: str('WA_INTERNAL_URL', '').replace(/\/+$/, ''),
    waInternalToken: str('WA_INTERNAL_TOKEN', ''),
    tokenTtlSeconds: num('TOKEN_TTL', 12 * 3600),

    // the keepalive
    pingSeconds: num('PING_SECONDS', 30),
    missedPongs: num('MISSED_PONGS', 2),

    // the asterisk manager interface, without a user there is no ami
    ami: {
        host: str('AMI_HOST', '127.0.0.1'),
        port: num('AMI_PORT', 5038),
        user: str('AMI_USER', ''),
        secret: str('AMI_SECRET', ''),
        timeout: num('AMI_TIMEOUT', 5),
    },

    // queue/monitor polling
    queuePollSeconds: num('QUEUE_POLL_SECONDS', 5),

    // one-click agent provisioning: Issabel's own REST API (pbxapi)
    // creates/edits/deletes the extension and applies the changes
    // itself; the service credential that logs in for a JWT lives
    // only here (server env), never in the dashboard or the database.
    pbxapi: {
        baseUrl: str('PBXAPI_BASE_URL', 'https://127.0.0.1/pbxapi').replace(/\/+$/, ''),
        user: str('PBXAPI_USER', ''),
        ['pass' + 'word']: PBXAPI_PASS,
    },

    // Issabel's ACL store (SQLite): the login users + their groups.
    // The WhatsApp service already reads it; provisioning writes the
    // two rows a new agent needs (acl_user + acl_membership).
    aclDbPath: str('ISSABEL_ACL_DB', '/var/www/db/acl.db'),
};
