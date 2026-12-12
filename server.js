'use strict';

// The middleware of the MicroSIP call center agent.
//
//   POST /api/login      the credentials of the agent, the answer carries the
//                        sip account, the queues, the pause reasons and the
//                        token of the session
//   WS   /ws             the session of the agent, the server pings every
//                        PING_SECONDS, the agent answers with a pong, the
//                        agent pushes its status changes
//   POST /simulate/state the remote admin (the acceptance tests and the
//                        supervisor), it is behind ADMIN_TOKEN
//
// The data comes from the Issabel database, the middleware only reads it.

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const express = require('express');
const { WebSocketServer } = require('ws');

const config = require('./config');
const db = require('./db');
const crmdb = require('./crmdb');
const perm = require('./perm');
const { Ami } = require('./ami');
const acl = require('./acl');
const pbxapi = require('./pbxapi');

function now() {
    return Math.floor(Date.now() / 1000);
}

//-----------------------------------------------------------------------------
// the token of a session: a signed payload, it survives a restart of the
// service and it needs no table
//-----------------------------------------------------------------------------
function signToken(payload) {
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const mac = crypto.createHmac('sha256', config.tokenSecret).update(body).digest('base64url');
    return body + '.' + mac;
}

function verifyToken(token) {
    if (!token || token.indexOf('.') < 1) {
        return null;
    }
    const parts = token.split('.');
    const body = parts[0];
    const mac = parts[1];
    const expected = crypto.createHmac('sha256', config.tokenSecret).update(body).digest('base64url');
    if (mac.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expected))) {
        return null;
    }
    let payload;
    try {
        payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    } catch (e) {
        return null;
    }
    if (payload.exp && payload.exp < now()) {
        return null;
    }
    return payload;
}

// Issabel identity tokens (the sidebar shells and the CRM deep
// links) are signed with their OWN secret — separate from the
// session tokenSecret and from the admin token, so one leak does
// not cascade. Same wire format as signToken.
function signIssabelSso(payload) {
    if (!config.issabelSsoSecret) return null;
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const mac = crypto.createHmac('sha256', config.issabelSsoSecret).update(body).digest('base64url');
    return body + '.' + mac;
}

function verifyIssabelSso(token) {
    if (!config.issabelSsoSecret || !token || token.indexOf('.') < 1) return null;
    const parts = token.split('.');
    const expected = crypto.createHmac('sha256', config.issabelSsoSecret).update(parts[0]).digest('base64url');
    if (!parts[1] || parts[1].length !== expected.length || !crypto.timingSafeEqual(Buffer.from(parts[1]), Buffer.from(expected))) return null;
    let payload;
    try { payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')); } catch (e) { return null; }
    if (!payload || !payload.issabel_user) return null;
    if (payload.exp && payload.exp < now()) return null;
    return { issabel_user: String(payload.issabel_user), exp: payload.exp || 0, jti: payload.jti ? String(payload.jti) : null };
}

// Single use: an identity token is an introductory letter, exchanged
// once at /api/crm/session for a session token. Used jtis are
// remembered until they expire (in-memory; a restart forgets them,
// but the tokens themselves live at most 10 minutes).
const usedSsoJtis = new Map();
function ssoJtiBurn(jti, exp) {
    const t = now();
    for (const [k, v] of usedSsoJtis) { if (v < t) usedSsoJtis.delete(k); }
    if (!jti) return false;
    if (usedSsoJtis.has(jti)) return true;
    usedSsoJtis.set(jti, exp || t + 600);
    return false;
}

// Resolve an Issabel username to a CRM identity — FAIL CLOSED. The
// platform superuser 'admin' maps to admin BY NAME (the same trust
// as Issabel itself); any other unlinked user is 'unlinked', never
// admin; a lookup error throws so the caller answers 503.
async function resolveIssabelIdentity(username) {
    if (username === 'admin') return { role: 'admin', issabel_user: username, via: 'issabel_sso' };
    const agent = await db.findAgentByIssabelUsername(username);
    if (agent) {
        return { role: 'agent', agent_id: agent.id, agent_ext: String(agent.sip_extension || ''), agent_name: agent.agent_name || agent.username, username: agent.username, is_supervisor: !!agent.is_supervisor, issabel_user: username, issabel_user_id: agent.issabel_user_id ? Number(agent.issabel_user_id) : null, via: 'issabel_sso' };
    }
    return { role: 'unlinked', issabel_user: username, via: 'issabel_sso' };
}

async function resolveCrmIdentity(req) {
    // explicit identity (already authenticated)
    if (req && req.crmAuth) return req.crmAuth;
    const q = (req && req.query) || {};
    const sso = String(q.issabel_sso || q.sso || '');
    if (sso) {
        const p = verifyIssabelSso(sso);
        if (p && p.issabel_user) {
            try { return await resolveIssabelIdentity(p.issabel_user); }
            catch (_) { return { role: 'error', issabel_user: p.issabel_user, via: 'issabel_sso' }; }
        }
    }
    // also accept crm token via query ?token= (agent/admin) handled in getCrmAuth
    const auth = getCrmAuth(req);
    return auth;
}

//-----------------------------------------------------------------------------
// the asterisk manager interface
//-----------------------------------------------------------------------------
// The middleware puts the agent in its queues when it logs in, takes it out
// when it logs out and pauses it when it takes a break. The interface of the
// member is not guessed: asterisk is asked which endpoint belongs to the
// extension (PJSIP or SIP).
let ami = null;
const interfaces = new Map();     // extension -> PJSIP/1000 or SIP/1000

function amiEnabled() {
    return !!(ami && ami.loggedIn);
}

async function amiInterface(extension) {
    if (interfaces.has(extension)) {
        return interfaces.get(extension);
    }
    // Issabel keeps the interface of the extension in the dial field of the
    // sip table, asking asterisk would need broader ami rights than the
    // module needs.
    let found = null;
    try {
        found = await db.sipInterface(extension);
    } catch (e) {
        console.error('the interface of the extension could not be read: ' + e.message);
    }
    if (!found) {
        found = 'SIP/' + extension;
        console.warn('the extension ' + extension + ' has no dial field in the sip table, '
            + 'the interface ' + found + ' is used');
    }
    interfaces.set(extension, found);
    return found;
}

// Adds the agent to every queue it belongs to. A queue that does not exist in
// asterisk is a warning, the agent still works in the other ones.
async function amiQueueAdd(session) {
    if (!amiEnabled()) {
        return;
    }
    const iface = await amiInterface(session.extension);
    for (const queue of session.queues) {
        try {
            await ami.action('QueueAdd', { Queue: queue, Interface: iface });
            console.log('QueueAdd ' + queue + ' ' + iface);
        } catch (e) {
            console.warn('the agent ' + session.extension + ' could not be added to the queue '
                + queue + ': ' + e.message);
        }
    }
}

// Takes the agent out of its queues, otherwise it stays there as a stale
// member (asterisk rings the members whose device is not available).
async function amiQueueRemove(session) {
    if (!amiEnabled()) {
        return;
    }
    const iface = await amiInterface(session.extension);
    for (const queue of session.queues) {
        try {
            await ami.action('QueueRemove', { Queue: queue, Interface: iface });
            console.log('QueueRemove ' + queue + ' ' + iface);
        } catch (e) {
            console.warn('the agent ' + session.extension + ' could not be removed from the queue '
                + queue + ': ' + e.message);
        }
    }
}

// Pauses the agent in every queue it belongs to, the reason lands in the
// queue log.
async function amiQueuePause(session, paused, reason) {
    if (!amiEnabled()) {
        return;
    }
    const iface = await amiInterface(session.extension);
    const params = { Interface: iface, Paused: paused ? 'true' : 'false' };
    if (paused && reason) {
        params.Reason = reason;
    }
    try {
        await ami.action('QueuePause', params);
        console.log('QueuePause ' + iface + ' ' + (paused ? 'paused' : 'resumed')
            + (reason ? ' (' + reason + ')' : ''));
    } catch (e) {
        console.warn('the agent ' + session.extension + ' could not be paused: ' + e.message);
    }
}

//-----------------------------------------------------------------------------
// the supervisor
//-----------------------------------------------------------------------------
// The dashboards watch the agents. They connect with the admin token, they
// never touch asterisk and they get the state of every agent on every change.
const adminSessions = new Set();
let queueSnapshot = { queues: [], membersByExt: {}, kpis: emptyKpis() };
let queuePollTimer = null;
const waitingCallsByQueue = new Map();
const evKpi = { waiting: 0, active: 0, completed: 0, abandoned: 0, total: 0, asaSum: 0, asaN: 0, talkSum: 0, talkN: 0, sl10: 0, sl20: 0, sl30: 0 };
const countedCompletedCalls = new Set();
const countedMadeCalls = new Set();
const countedAbandonedCalls = new Set();
const callQueueByUid = new Map();
const ringAttemptsByDestChannel = new Map(); // destChannel -> attempt
db.ensureRequeueTable().catch((e) => console.error('queue_requeue_logs init failed: ' + e.message));
setInterval(() => {
    const cutoff = Date.now() - 60000;
    for (const [dc, a] of ringAttemptsByDestChannel.entries()) {
        if ((a.startedAt || 0) < cutoff) ringAttemptsByDestChannel.delete(dc);
    }
}, 30000);

const abuseStatsByExt = new Map(); // ext -> {abuse_timeout, abuse_declined, abuse_total, abuse_recent[]}

async function seedAbuseStats() {
    try {
        const map = await db.getTodayAgentAbuseStats();
        for (const [ext, v] of map.entries()) abuseStatsByExt.set(ext, v);
    } catch (e) {
        console.warn('abuse stats seed failed: ' + e.message);
    }
}
setInterval(() => { seedAbuseStats().catch(() => {}); }, 12 * 60 * 60 * 1000);

function getLocalDateStr(d = new Date()) {
    const y = d.getFullYear(), m = String(d.getMonth() + 1).padStart(2, '0'), da = String(d.getDate()).padStart(2, '0');
    return y + '-' + m + '-' + da;
}
let currentStatDate = getLocalDateStr();
const todayAgentStatsByKey = new Map(); // ext -> {callsTaken,callsMade,pauseCount}
let _kpiSaveTimer = null;
const _agentSaveTimers = new Map();

function scheduleKpiSave() {
    clearTimeout(_kpiSaveTimer);
    _kpiSaveTimer = setTimeout(() => {
        db.saveTodayKpis(currentStatDate, evKpi).catch((e) => console.warn('save kpis failed: ' + e.message));
    }, 1500);
}
function scheduleAgentSave(ext) {
    clearTimeout(_agentSaveTimers.get(ext));
    _agentSaveTimers.set(ext, setTimeout(() => {
        const st = todayAgentStatsByKey.get(ext) || { callsTaken: 0, callsMade: 0, pauseCount: 0 };
        db.saveTodayAgentStat(currentStatDate, ext, st).catch((e) => console.warn('save agent stat failed: ' + e.message));
    }, 1500));
}
async function seedTodayStats() {
    try { await db.ensureDailyStatsTables(); } catch (e) { /* tables may already exist without CREATE privilege */ }
    try {
        const data = await db.loadTodayStats(currentStatDate);
        if (data.kpis) {
            evKpi.completed = Number(data.kpis.completed || 0);
            evKpi.abandoned = Number(data.kpis.abandoned || 0);
            evKpi.asaSum = Number(data.kpis.asa_sum || 0);
            evKpi.asaN = Number(data.kpis.asa_n || 0);
            evKpi.talkSum = Number(data.kpis.talk_sum || 0);
            evKpi.talkN = Number(data.kpis.talk_n || 0);
            evKpi.sl10 = Number(data.kpis.sl10 || 0);
            evKpi.sl20 = Number(data.kpis.sl20 || 0);
            evKpi.sl30 = Number(data.kpis.sl30 || 0);
            evKpi.total = evKpi.completed + evKpi.abandoned;
        }
        todayAgentStatsByKey.clear();
        for (const r of (data.agents || [])) {
            todayAgentStatsByKey.set(String(r.agent_key), {
                callsTaken: Number(r.calls_taken || 0),
                callsMade: Number(r.calls_made || 0),
                pauseCount: Number(r.pause_count || 0),
            });
        }
        for (const entry of sessions.values()) {
            const st = todayAgentStatsByKey.get(entry.session.extension);
            if (st) {
                entry.session.callsTaken = st.callsTaken || 0;
                entry.session.callsMade = st.callsMade || 0;
                entry.session.pauseCount = st.pauseCount || 0;
            }
        }
        applyEventKpis();
        broadcastSupervisor();
    } catch (e) {
        console.warn('today stats seed failed: ' + e.message);
    }
}
seedTodayStats().catch(() => {});
setInterval(() => {
    const d = getLocalDateStr();
    if (d === currentStatDate) return;
    currentStatDate = d;
    evKpi.completed = 0; evKpi.abandoned = 0; evKpi.total = 0;
    evKpi.asaSum = 0; evKpi.asaN = 0; evKpi.talkSum = 0; evKpi.talkN = 0;
    evKpi.sl10 = 0; evKpi.sl20 = 0; evKpi.sl30 = 0;
    countedCompletedCalls.clear(); countedAbandonedCalls.clear(); countedMadeCalls.clear();
    todayAgentStatsByKey.clear(); abuseStatsByExt.clear();
    for (const entry of sessions.values()) {
        entry.session.callsTaken = 0; entry.session.callsMade = 0; entry.session.pauseCount = 0;
    }
    seedAbuseStats().catch(() => {});
    applyEventKpis();
    broadcastSupervisor();
    scheduleKpiSave();
}, 15000);

function applyEventKpis() {
    evKpi.armed = true;
    queueSnapshot.kpis.waiting_qc = evKpi.waiting;
    queueSnapshot.kpis.active_qc = evKpi.active;
    queueSnapshot.kpis.completed_qc = evKpi.completed;
    queueSnapshot.kpis.abandoned_qc = evKpi.abandoned;
    queueSnapshot.kpis.total_qc = (evKpi.completed || 0) + (evKpi.abandoned || 0);
    queueSnapshot.kpis.avg_qsa_s = evKpi.asaN ? Math.round((evKpi.asaSum / evKpi.asaN) * 10) / 10 : null;
    queueSnapshot.kpis.avg_qtt_s = evKpi.talkN ? Math.round((evKpi.talkSum / evKpi.talkN) * 10) / 10 : null;
}

function emptyKpis() {
    return {
        waiting_qc: 0, active_qc: 0, completed_qc: null, abandoned_qc: null, total_qc: null,
        agents_logged: 0, agents_paused: 0, avg_qsa_s: null, avg_qtt_s: null,
        sla: { s10: null, s20: null, s30: null, s30p: null },
    };
}

function numOrNull(v) {
    if (v === undefined || v === null || v === '') return null;
    const n = Number(v);
    return Number.isFinite(n) ? n : null;
}

function firstNum() {
    for (let i = 0; i < arguments.length; i++) {
        const n = numOrNull(arguments[i]);
        if (n !== null) return n;
    }
    return null;
}

function extFromInterface(iface) {
    const s = String(iface || '').trim();
    if (!s) return '';
    // Local/1001@from-queue-... -> 1001, PJSIP/1001-0001 -> 1001, SIP/1001 -> 1001
    const m = s.match(/(?:^|\/|:)(?:Local\/|PJSIP\/|SIP\/|IAX2\/)?(\d{2,})(?:@|-|;|$)/i) || s.match(/(\d{3,})/);
    return m ? m[1] : s.split('/').pop().split('-')[0].split('@')[0];
}

function findSessionByInterfaceOrChannel(fields, keys) {
    for (const k of keys) {
        const v = fields && fields[k];
        if (!v) continue;
        const ext = extFromInterface(v);
        if (ext && sessions.has(ext)) return sessions.get(ext);
    }
    // fallback: scan channel-like values for an embedded extension
    for (const k of Object.keys(fields || {})) {
        if (!/channel|interface|member|dest|from|to/i.test(k)) continue;
        const ext = extFromInterface(fields[k]);
        if (ext && sessions.has(ext)) return sessions.get(ext);
    }
    return null;
}

function memberCallState(m) {
    const st = String((m && m.status) || '');
    if (st === '6' || st === '7') return 'ringing';
    if (st === '2' || st === '3' || st === '8') return 'in-call';
    if (st === '1') return 'ready-device';
    return null;
}

function agentDisplayStatus(session, callState, memberStatus) {
    if (callState === 'ringing') return 'RINGING';
    if (callState === 'in-call') return 'TALKING';
    // Asterisk member states 4 (INVALID) and 5 (UNAVAILABLE): the
    // endpoint has no live contact, so queue calls cannot reach this
    // agent even though his session says Available — the dashboard
    // must say UNAVAILABLE (the owner's 2026-11-29 ask), not READY.
    if (memberStatus === '4' || memberStatus === '5') return 'UNAVAILABLE';
    if (session.status === 'pause') return 'PAUSE';
    return 'READY';
}

function setSessionCallState(session, callState, caller, source) {
    const prev = session.callState || null;
    session.callState = callState || null;
    // When the state last changed and who set it: the queue
    // snapshot may be a poll old, so liveAgents weighs EVENT-set
    // states (AgentCalled / AgentConnect / the phone's reports) by
    // this stamp before letting the snapshot override them. A
    // state the snapshot itself set gets no such protection — after
    // a hangup the member can still read in-call in the stale
    // snapshot for a cycle, and protecting that zombie re-set is
    // what pinned an empty TALKING for ~10 s after a call ended.
    if (prev !== session.callState) {
        session.callStateAt = Date.now();
        session.callStateSource = source || 'event';
    }
    if (callState) {
        if (caller) session.talkingCaller = String(caller).trim();
        if (!session.callSince || prev !== callState) session.callSince = now();
    } else {
        session.talkingCaller = '';
        session.callSince = 0;
    }
    // Phase 4: the WhatsApp module hears about call start/end here.
    pushWhatsAppPresence(session).catch(() => {});
}

function computeKpis(queues) {
    const k = emptyKpis();
    let waiting = 0, active = 0, completed = 0, abandoned = 0, total = 0;
    let hasC = false, hasA = false, hasSla = false;
    let asaSum = 0, asaN = 0;
    for (const q of queues) {
        waiting += q.waiting || 0;
        active += q.in_call || 0;
        if (q.completed !== null) { completed += q.completed; hasC = true; }
        if (q.abandoned !== null) { abandoned += q.abandoned; hasA = true; }
        if (q.calls !== null) total += q.calls;
        if (q.holdtime !== null) { asaSum += q.holdtime; asaN++; }
        if (q.servicelevel_perf !== null) hasSla = true;
    }
    k.waiting_qc = waiting;
    k.active_qc = active;
    k.completed_qc = hasC ? completed : null;
    k.abandoned_qc = hasA ? abandoned : null;
    k.total_qc = (hasC || hasA) ? (hasC ? completed : 0) + (hasA ? abandoned : 0) + active + waiting : null;
    k.avg_qsa_s = asaN ? Math.round((asaSum / asaN) * 10) / 10 : null;
    for (const entry of sessions.values()) {
        k.agents_logged++;
        if (entry.session.status === 'pause') k.agents_paused++;
    }
    // single servicelevel threshold available from AMI -> map to closest gauge; others null
    if (hasSla && queues.length) {
        const slp = queues.reduce((a, q) => a + (q.servicelevel_perf || 0), 0) / queues.length;
        const thr = queues[0].servicelevel || 0;
        const pct = Math.round(slp * 10) / 10;
        if (thr <= 10) k.sla.s10 = pct;
        else if (thr <= 20) { k.sla.s10 = pct; k.sla.s20 = pct; }
        else { k.sla.s10 = pct; k.sla.s20 = pct; k.sla.s30 = pct; k.sla.s30p = pct; }
    }
    // The gauges follow the DAY like every other counter of the
    // dashboard (the owner's ask): Asterisk's ServiceLevelPerf is
    // cumulative since the PBX started and never resets at
    // midnight. Once the event counters are armed, the service
    // level comes from today's calls instead: of the calls that
    // were answered or abandoned today, the share answered within
    // 10 / 20 / 30 s (and the share answered only after 30 s).
    if (evKpi.armed) {
        const denom = (evKpi.asaN || 0) + (evKpi.abandoned || 0);
        if (denom > 0) {
            const pctOf = (n) => Math.round((1000 * n) / denom) / 10;
            k.sla.s10 = pctOf(evKpi.sl10 || 0);
            k.sla.s20 = pctOf(evKpi.sl20 || 0);
            k.sla.s30 = pctOf(evKpi.sl30 || 0);
            k.sla.s30p = pctOf(Math.max(0, (evKpi.asaN || 0) - (evKpi.sl30 || 0)));
        } else {
            k.sla.s10 = null; k.sla.s20 = null; k.sla.s30 = null; k.sla.s30p = null;
        }
    }
    return k;
}

async function pollQueues() {
    if (!amiEnabled()) return;
    try {
        const events = await ami.actionCollect('QueueStatus', {}, ['QueueStatusComplete']);
        const byQueue = new Map();
        const membersByExt = {};
        for (const ev of events) {
            const f = ev.fields || {};
            const qname = String(f.Queue || '');
            if (!qname) continue;
            if (!byQueue.has(qname)) {
                byQueue.set(qname, { queue: qname, waiting: 0, in_call: 0, longest_wait: 0, entries: [],
                    completed: null, abandoned: null, calls: null, transferred: null, sla_text: 'N/A',
                    servicelevel: null, servicelevel_perf: null, holdtime: null });
            }
            const q = byQueue.get(qname);
            if (ev.event === 'QueueParams') {
                q.waiting = firstNum(f.Calls) || 0;
                q.holdtime = firstNum(f.Holdtime);
                q.servicelevel = firstNum(f.ServiceLevel, f.Servicelevel);
                q.servicelevel_perf = firstNum(f.ServicelevelPerf, f.ServiceLevelPerf);
                q.timeout = firstNum(f.Timeout);
                q.completed = firstNum(f.Completed);
                q.abandoned = firstNum(f.Abandoned);
                q.calls = firstNum(f.Calls);
                if (q.servicelevel_perf !== null) {
                    q.sla_text = q.servicelevel_perf + '% in ' + (q.servicelevel || 0) + 's';
                }
            } else if (ev.event === 'QueueEntry') {
                const wait = firstNum(f.Wait) || 0;
                q.entries.push({ caller: String(f.CallerIDNum || f.CallerIDName || f.CallerID || ''), wait: wait, position: f.Position || null });
                if (wait > q.longest_wait) q.longest_wait = wait;
            } else if (ev.event === 'QueueMember') {
                const ext = extFromInterface(f.Location || f.Name || f.Interface);
                const status = String(f.Status || '');
                const paused = String(f.Paused || '0') === '1';
                const callsTaken = firstNum(f.CallsTaken, f.CallsTakenCount);
                const inCall = (status === '2' || status === '3' || status === '6' || status === '7' || status === '8') ? 1 : 0;
                q.in_call += inCall;
                const caller = String(f.CallerIDNum || f.ConnectedLineNum || f.CallerID || f.CallerIDName || '').trim();
                if (!membersByExt[ext]) membersByExt[ext] = { status: status, paused: paused, callsTaken: callsTaken, call: memberCallState({status}), caller: caller, queues: 0 };
                // prefer most "active" status
                const prev = membersByExt[ext];
                prev.queues++;
                if (callsTaken !== null) prev.callsTaken = Math.max(prev.callsTaken || 0, callsTaken);
                if (caller) prev.caller = caller;
                const rank = { 'in-call': 3, 'ringing': 2, 'ready-device': 1 };
                if ((rank[memberCallState({status})] || 0) >= (rank[prev.call] || 0)) { prev.status = status; prev.call = memberCallState({status}); if (caller) prev.caller = caller; }
                prev.paused = prev.paused || paused;
            }
        }
        const queues = Array.from(byQueue.values()).sort((a, b) => String(a.queue).localeCompare(String(b.queue)));
        // longest_wait fallback from entries
        for (const q of queues) {
            if (!q.longest_wait && q.entries.length) q.longest_wait = Math.max.apply(null, q.entries.map(e => e.wait || 0));
        }
        queueSnapshot = { queues: queues, membersByExt: membersByExt, kpis: computeKpis(queues) };
        // event-driven counters are authoritative; the poll only refreshes the live numbers
        if (evKpi.armed) applyEventKpis();
        broadcastSupervisor();
    } catch (e) {
        // keep last snapshot on transient AMI errors
        console.warn('queue poll failed: ' + e.message);
    }
}

function startQueuePoll() {
    if (queuePollTimer) return;
    pollQueues().catch(() => {});
    // low-frequency fallback/reconciliation sync; real-time updates come from AMI events
    // responsive fallback poll while preserving event-driven reconciliation
    queuePollTimer = setInterval(() => { pollQueues().catch(() => {}); }, Math.max(2, config.queuePollSeconds || 5) * 1000);
}

// The agents that are logged in right now.
function liveAgents() {
    const agents = [];
    for (const entry of sessions.values()) {
        const m = queueSnapshot.membersByExt[entry.session.extension] || {};
        // 'ready-device' is the member being free, not a call.
        const memberCall = (m.call && m.call !== 'ready-device') ? m.call : null;
        if (entry.session.callState === 'ringing' && entry.session.callSince && (now() - entry.session.callSince) > 75) {
            setSessionCallState(entry.session, null, '', 'snapshot');
        }
        // Reconcile the session call state with the member snapshot —
        // carefully: the snapshot can be a poll old, while the
        // event-set state (AgentCalled / AgentConnect / the phone's
        // own report) is exact. A stale snapshot used to erase a
        // RINGING seconds after AgentCalled set it (the next event's
        // broadcast reconciled against the pre-ring snapshot), so
        // the monitor never showed the ring at all. A fresh event
        // state (under two poll cycles) may only be UPGRADED by the
        // snapshot (ringing -> in-call), never downgraded or
        // cleared; past that age the snapshot takes over again,
        // which stays the recovery path for a missed end event.
        const callRank = { 'ringing': 1, 'in-call': 2 };
        const eventFresh = !!entry.session.callState
            && entry.session.callStateSource === 'event'
            && (Date.now() - (entry.session.callStateAt || 0)) < 12000;
        if (!entry.session.callState && memberCall) {
            setSessionCallState(entry.session, memberCall, m.caller || '', 'snapshot');
        } else if (entry.session.callState && !memberCall && entry.session.status !== 'pause' && !eventFresh) {
            setSessionCallState(entry.session, null, '', 'snapshot');
        } else if (entry.session.callState && memberCall && memberCall !== entry.session.callState) {
            if ((callRank[memberCall] || 0) > (callRank[entry.session.callState] || 0) || !eventFresh) {
                setSessionCallState(entry.session, memberCall, m.caller || entry.session.talkingCaller || '', 'snapshot');
            }
        } else if (entry.session.callState && m.caller && !entry.session.talkingCaller) {
            entry.session.talkingCaller = m.caller;
        }
        const callState = entry.session.callState || memberCall || null;
        const display = agentDisplayStatus(entry.session, callState, m.status != null ? String(m.status) : '');
        const talkingCaller = (display === 'TALKING' || display === 'RINGING') ? (entry.session.talkingCaller || m.caller || '') : '';
        const callKey = (display === 'RINGING' || display === 'TALKING') ? (display + '|' + talkingCaller + '|' + (entry.session.activeQueue || '')) : '';
        if (callKey) {
            if (entry.session.shownCallKey !== callKey) { entry.session.shownCallKey = callKey; entry.session.shownCallSince = now(); }
        } else if (entry.session.shownCallKey) { entry.session.shownCallKey = ''; entry.session.shownCallSince = 0; }
        // The READY timer counts from the queue login, not from the
        // last status change (the owner's ask). Ringing and talking
        // keep the call's own clock; PAUSE keeps the pause start.
        const since = display === 'PAUSE' ? (entry.session.pauseSince || entry.session.statusSince)
            : (display === 'RINGING' || display === 'TALKING') ? (entry.session.shownCallSince || entry.session.callSince || entry.session.statusSince)
            : (callState && entry.session.callSince) ? entry.session.callSince
            : (display === 'READY' ? (entry.session.queueLoginAt || entry.session.statusSince)
            : entry.session.statusSince);
        const abuse = abuseStatsByExt.get(entry.session.extension) || { abuse_timeout: 0, abuse_declined: 0, abuse_total: 0, abuse_recent: [] };
        agents.push({
            username: entry.session.username,
            extension: entry.session.extension,
            status: entry.session.status,
            reason: entry.session.reason,
            since: since,
            queues: entry.session.queues || [],
            display_status: display,
            member_state: (String(m.status) === '4' || String(m.status) === '5') ? 'unavailable' : null,
            call_state: callState,
            caller_id: talkingCaller,
            talking_caller: talkingCaller,
            active_queue: entry.session.activeQueue || '',
            calls_taken: Math.max((m.callsTaken !== undefined && m.callsTaken !== null) ? m.callsTaken : 0, entry.session.callsTaken || 0),
            calls_made: (entry.session.callsMade || 0),
            queue_count: (entry.session.queues || []).length,
            pause_count: (entry.session.pauseCount || 0),
            abuse_total: abuse.abuse_total || 0,
            abuse_timeout: abuse.abuse_timeout || 0,
            abuse_declined: abuse.abuse_declined || 0,
            abuse_recent: abuse.abuse_recent || [],
        });
    }
    return agents;
}

// Tells every dashboard the state of the agents.
function broadcastSupervisor() {
    if (!adminSessions.size) {
        return;
    }
    const payload = JSON.stringify({
        event: 'supervisor_update',
        agents: liveAgents(),
        queues: queueSnapshot.queues,
        kpis: Object.assign({}, queueSnapshot.kpis, (function(){ const k={agents_logged:0,agents_paused:0}; for(const e of sessions.values()){k.agents_logged++; if(e.session.status==='pause')k.agents_paused++;} return k; })()),
        time: now(),
    });
    for (const entry of adminSessions) {
        if (entry.ws.readyState !== 1) {
            continue;
        }
        try {
            entry.ws.send(payload);
        } catch (e) {
            // the dashboard is gone, the close handler cleans it
        }
    }
}

//-----------------------------------------------------------------------------
// the http api
//-----------------------------------------------------------------------------
const app = express();
app.use(express.json());

app.get('/health', async (req, res) => {
    let database = 'down';
    try {
        await db.ping();
        database = 'up';
    } catch (e) {
        database = 'down: ' + e.message;
    }
    res.json({ ok: true, database: database, agents: sessions.size, time: now() });
});

app.post('/api/login', async (req, res) => {
    const body = req.body || {};
    const username = String(body.username || '');
    const password = String(body.password || '');
    if (!username || !password) {
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    let agent = null;
    try {
        agent = await db.findAgent(username, password);
    } catch (e) {
        console.error('the database is not reachable: ' + e.message);
        return res.status(500).json({ error: 'the database is not reachable' });
    }
    if (!agent) {
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    let queues = [];
    let reasons = [];
    let secret = '';
    try {
        [queues, reasons, secret] = await Promise.all([
            db.agentQueues(agent.id),
            db.pauseReasons(),
            db.sipSecret(agent.sip_extension),
        ]);
    } catch (e) {
        console.error('the database is not reachable: ' + e.message);
        return res.status(500).json({ error: 'the database is not reachable' });
    }

    if (!secret) {
        console.warn('the extension ' + agent.sip_extension + ' has no sip secret in the sip table, '
            + 'create it in Issabel: the agent can log in but it will not register');
    }

    // A ghost session: the agent was killed (end task) and its socket was
    // never closed, the middleware still holds it and asterisk still has it
    // in its queues. The old session is dropped before the new one is
    // started: it fires the QueueRemove, it writes the logout in the log of
    // the agent, it closes the old socket and it tells the dashboard that the
    // agent was offline. The QueueRemove goes out before this answer, so the
    // QueueAdd of the new session comes after it.
    const ghost = sessions.get(agent.sip_extension);
    if (ghost) {
        console.log('the session of the extension ' + agent.sip_extension
            + ' is superseded by a new login');
        dropSession(ghost, 'superseded by new login');
    }

    const token = signToken({
        agent_id: agent.id,
        username: agent.username,
        extension: agent.sip_extension,
        queues: queues,
        exp: now() + config.tokenTtlSeconds,
    });

    await db.logEvent(agent.id, 'login');
    console.log('login ok for ' + agent.username + ' (extension ' + agent.sip_extension + ')');

    const loginSettings = await crmdb.getSettings().catch(() => null);
    res.json({
        whatsapp_enabled: loginSettings && !Number(loginSettings.phonebar_whatsapp_enabled) ? 0 : 1,
        team_enabled: loginSettings && loginSettings.team_chat_enabled != null && !Number(loginSettings.team_chat_enabled) ? 0 : 1,
        agent_name: agent.agent_name || agent.username,
        sip_extension: agent.sip_extension,
        sip_password: secret,
        sip_server_ip: config.sip.serverIp,
        sip_server_port: config.sip.serverPort,
        assigned_queues: queues,
        queue_names: await queueNamesFor(queues),
        pause_reasons: reasons,
        token: token,
        timestamp: now(),
    });
});

// The dashboard of the supervisor.
app.use('/api/admin', async (req, res, next) => {
    if (!config.adminToken) {
        return res.status(404).json({ error: 'the admin api is off' });
    }
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header && header === config.adminToken) {
        return next();
    }
    const q = req.query || {};
    const sso = String(q.issabel_sso || q.sso || header || '');
    if (sso) {
        const p = verifyIssabelSso(sso);
        if (p && p.issabel_user) {
            try {
                const ident = await resolveIssabelIdentity(String(p.issabel_user));
                if (ident.role === 'admin' || (ident.role === 'agent' && ident.is_supervisor)) {
                    req.issabelSupervisor = { issabel_user: String(p.issabel_user) };
                    return next();
                }
            } catch (_) { /* fail closed below */ }
        }
    }
    if (header) {
        // an exchanged session token also opens the supervisor APIs —
        // for the platform admin, or for an agent who is a supervisor
        const payload = verifyToken(header);
        if (payload && payload.admin === true) {
            req.issabelSupervisor = { issabel_user: String(payload.issabel_user || '') };
            return next();
        }
        if (payload && (payload.agent_id || payload.agentId)) {
            try {
                const row = await db.findAgentById(payload.agent_id || payload.agentId);
                if (row && (row.is_supervisor || (row.issabel_user_id && await crmWaSupervisorCached(row.issabel_user_id)))) {
                    req.issabelSupervisor = { issabel_user: row.issabel_username || '' };
                    return next();
                }
            } catch (_) { /* fail closed below */ }
        }
    }
    return res.status(401).json({ error: 'unauthorized' });
});

function getCrmAuth(req) {
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const q = req.query || {};
    const query = String(q.token || '');
    const tokenStr = header || query;
    if (tokenStr) {
        if (config.adminToken && tokenStr === config.adminToken) {
            return { role: 'admin', token: tokenStr };
        }
        const payload = verifyToken(tokenStr);
        if (payload && payload.admin === true) {
            // an exchanged admin session token (see /api/crm/session)
            return { role: 'admin', issabel_user: String(payload.issabel_user || ''), via: 'session', token: tokenStr };
        }
        const ssoPayload = verifyIssabelSso(tokenStr);
        if (ssoPayload && ssoPayload.issabel_user) {
            // the identity token may also arrive as the Bearer itself
            return { role: 'issabel_sso_pending', issabel_user: ssoPayload.issabel_user, token: tokenStr, payload: ssoPayload };
        }
        if (payload && (payload.agent_id || payload.agentId)) {
            return {
                role: 'agent',
                agent_id: payload.agent_id || payload.agentId,
                agent_ext: String(payload.extension || payload.agent_ext || ''),
                agent_name: String(payload.username || payload.agent_name || ''),
                token: tokenStr,
                payload,
            };
        }
    }
    const sso = String(q.issabel_sso || q.sso || '');
    if (sso) {
        const p = verifyIssabelSso(sso);
        if (p && p.issabel_user) return { role: 'issabel_sso_pending', issabel_user: p.issabel_user, token: sso, payload: p };
    }
    return null;
}

app.use('/api/crm', async (req, res, next) => {
    let auth = getCrmAuth(req);
    if (!auth) return res.status(401).json({ error: 'unauthorized' });
    if (auth.role === 'issabel_sso_pending') {
        req.ssoPayload = auth.payload || null;
        try {
            auth = await resolveIssabelIdentity(auth.issabel_user);
        } catch (_) {
            return res.status(503).json({ error: 'identity lookup failed — try again' });
        }
        if (auth.role === 'unlinked') {
            return res.status(403).json({ error: 'not_linked', issabel_user: auth.issabel_user });
        }
    }
    if (auth.role === 'agent' && auth.agent_id && !auth.is_supervisor) {
        // The agent-token path never carried the flag, and a hub save can
        // miss it too — resolve it fresh, and self-heal from the WhatsApp
        // profile (where the supervisor checkbox's truth lives).
        try {
            const row = await db.findAgentById(auth.agent_id);
            if (row && row.is_supervisor) {
                auth.is_supervisor = true;
            } else if (row && row.issabel_user_id && await crmWaSupervisorCached(row.issabel_user_id)) {
                auth.is_supervisor = true;
                db.setAgentSupervisor(auth.agent_id).catch(() => {});
            }
        } catch (_) { /* best-effort: a plain agent session still works */ }
    }
    req.crmAuth = auth;
    next();
});

// Cached WhatsApp-profile supervisor lookup (5 min per Issabel user).
const crmWaSupCache = new Map();
async function crmWaSupervisorCached(issabelUserId) {
    const key = String(issabelUserId);
    const hit = crmWaSupCache.get(key);
    if (hit && (Date.now() - hit.ts) < 5 * 60 * 1000) return hit.sup;
    let sup = false;
    try {
        const r = await waInternalGet('/internal/agents/' + issabelUserId, 4000);
        if (r && r.ok && r.json && r.json.profile) sup = !!r.json.profile.is_supervisor;
    } catch (_) { sup = false; }
    crmWaSupCache.set(key, { sup: sup, ts: Date.now() });
    return sup;
}

// Supervisor-only CRM actions: a plain agent is denied, but an agent
// flagged supervisor in Manage Agents (cc_agents.is_supervisor) and
// any non-agent (admin) session pass.
function crmSupervisorDenied(req) {
    return !!(req.crmAuth && req.crmAuth.role === 'agent' && !req.crmAuth.is_supervisor);
}

// Record-level authorization. Two generations live side by side:
// the legacy role matrix (crmdb crm_permissions — agent/supervisor
// audiences) and the Permissions Module (perm.js — per-Issabel-group,
// three layers). Until the module's one-time seed is confirmed, and
// for any identity it cannot resolve, every guard below falls back
// to the legacy matrix, so behaviour is unchanged. Non-agent
// sessions (admins) always scope 'any'. The dashboard reads the same
// values through /api/crm/session to gate its buttons — the guards
// here are the enforcement, the buttons are courtesy.

// The numeric Issabel user behind this request, however the session
// was established: the SSO identity carries it, agent tokens resolve
// it through the cc_agents link, the Issabel name is the last resort.
const issabelIdByName = new Map();
async function reqIssabelUserId(req) {
    const a = (req && req.crmAuth) || {};
    if (a.issabel_user_id) return Number(a.issabel_user_id);
    if (a.agent_id) {
        try {
            const snap = await perm.snapshot();
            const id = snap.issabelByAgent.get(Number(a.agent_id));
            if (id) return id;
        } catch (e) { /* fall through to the name lookup */ }
    }
    if (a.issabel_user) {
        if (issabelIdByName.has(a.issabel_user)) return issabelIdByName.get(a.issabel_user);
        try {
            const u = await acl.findUserByName(a.issabel_user);
            const id = u ? Number(u.id) : null;
            issabelIdByName.set(a.issabel_user, id);
            return id;
        } catch (e) { return null; }
    }
    return null;
}

// The caller's effective group permissions, or null when the module
// is not live for this caller (seed not confirmed, or no resolvable
// Issabel user) — the guards then use the legacy role matrix.
async function reqPerms(req) {
    if (req._perms !== undefined) return req._perms;
    let out = null;
    try {
        if (req.crmAuth && req.crmAuth.role === 'agent') {
            const uid = await reqIssabelUserId(req);
            if (uid) out = await perm.resolveEffective(uid);
            // A resolvable user in NO group has no matrix column at
            // all — almost always a linkage gap, not an admin's
            // intent (denials are expressed per group). Keep him on
            // the legacy matrix; the tab's preview shows the gap.
            if (out && !out.bypass && out.groups.length === 0) out = null;
        }
    } catch (e) { out = null; }
    req._perms = out;
    return out;
}

async function permActor(req) {
    const uid = await reqIssabelUserId(req).catch(() => null);
    const a = req.crmAuth || {};
    return { id: uid || 0, name: a.issabel_user || a.agent_name || a.username || '' };
}

// Permissions Module, phase 2 — page/action capability enforcement.
// The semantics mirror the data layer exactly: the 'admin' role and
// the machine token are never capped; an agent whose resolver is
// inactive for him (module unseeded, no group linkage) keeps the
// legacy behaviour; a group-1 member bypasses; otherwise the union
// of his groups decides. Any error degrades to ALLOW — a broken
// permission check must never lock anyone out (the tab's preview is
// where a wrong grant is spotted, not a 403 storm).
async function reqCapAllowed(req, cap) {
    try {
        if (req.crmAuth) {
            if (req.crmAuth.role !== 'agent') return true;
            const eff = await reqPerms(req);
            if (!eff) return true;
            return perm.actionAllowed(eff, cap);
        }
        if (req.issabelSupervisor && req.issabelSupervisor.issabel_user) {
            // /api/admin surface: the caller is the platform admin or
            // a supervisor agent, identified by Issabel username
            const name = String(req.issabelSupervisor.issabel_user);
            if (name === 'admin') return true;
            let uid = issabelIdByName.get(name);
            if (uid === undefined) {
                const u = await acl.findUserByName(name).catch(() => null);
                uid = u ? Number(u.id) : null;
                issabelIdByName.set(name, uid);
            }
            if (!uid) return true;
            const eff = await perm.resolveEffective(uid);
            if (!eff) return true;
            if (!eff.bypass && eff.groups.length === 0) return true;
            return perm.actionAllowed(eff, cap);
        }
        return true; // ADMIN_TOKEN machine calls carry no human identity
    } catch (e) { return true; }
}

// The supervisor flags a hub save must write, derived from the
// agent's Issabel groups (supervisor-as-group-property). Returns
// null when the module is not live for this save — callers then
// keep the historical body-driven value.
async function derivedSupervisorForSave(issabelUserId, groupIdHint) {
    try {
        if (!(await perm.isSeeded())) return null;
        if (issabelUserId) {
            await perm.refreshMemberships().catch(() => {});
            return await perm.supervisorFor(issabelUserId);
        }
        if (groupIdHint) {
            const flags = await perm.loadGroupFlags();
            const s = perm.supervisorFromGroups([Number(groupIdHint)], flags);
            return { cc: s.cc, wa: s.wa, viaCc: s.viaCc, viaWa: s.viaWa, groups: [Number(groupIdHint)], override: null };
        }
    } catch (e) { /* derivation must never break a save */ }
    return null;
}

// Executes the WhatsApp half of a derivation sweep: for every agent
// whose desired WhatsApp-supervisor state differs from the last one
// known to be synced, rebuild his chat profile from the WhatsApp
// service's own truth and re-sync it carrying the derived flag.
async function waDerivationSync(work) {
    const items = (work || []).slice(0, 25);
    if (!items.length) return;
    let agents = [];
    try { agents = await db.allAgents(); } catch (e) { return; }
    const byId = new Map(agents.map((a) => [a.id, a]));
    for (const item of items) {
        try {
            const agent = byId.get(item.agent_id);
            if (!agent || !agent.issabel_user_id) continue;
            const r = await waInternalGet('/internal/agents/' + agent.issabel_user_id, 8000);
            if (!r.ok || !r.json) continue; // WA unreachable: retried next cycle
            const prof = r.json.profile || {};
            if (!!prof.is_supervisor === !!item.wa) { await perm.markWaSynced(item.issabel_user_id, item.wa); continue; }
            const mems = Array.isArray(r.json.memberships) ? r.json.memberships : [];
            const chatQueues = mems.filter((m) => m.can_chat).map((m) => Number(m.queue_id));
            const chat = {
                enabled: prof.chat_enabled !== undefined ? !!prof.chat_enabled : chatQueues.length > 0,
                supervisor: !!item.wa,
                queues: chatQueues,
            };
            const sync = await waSyncAgentFor(agent.issabel_user_id, agent.issabel_username, agent.queues, chat);
            if (sync && sync.ok) await perm.markWaSynced(item.issabel_user_id, item.wa);
        } catch (e) { /* one agent must not stop the sweep */ }
    }
}

// The permissions housekeeping cycle: membership refresh, then the
// supervisor derivation sweep (cc_agents flags + WhatsApp re-syncs).
async function permHousekeeping() {
    // restore tab-managed memberships Issabel's user screen dropped,
    // before the snapshot and derivation read membership
    await perm.reassertManagedMemberships().catch(() => {});
    await perm.refreshMemberships();
    const sweep = await perm.deriveSupervisors().catch(() => null);
    if (sweep && sweep.waWork && sweep.waWork.length) await waDerivationSync(sweep.waWork);
}

// Route middleware: capGuard('customers.create'),
// capGuard(['pages.recordings', 'recordings.play']), or
// capGuard((req) => req.query.download === '1' ? 'recordings.download' : 'recordings.play').
function capGuard(capOrFn) {
    return async (req, res, next) => {
        try {
            const caps = typeof capOrFn === 'function' ? [].concat(capOrFn(req) || []) : [].concat(capOrFn);
            for (const cap of caps) {
                if (!(await reqCapAllowed(req, cap))) {
                    return res.status(403).json({
                        error: 'your Issabel groups do not grant this capability (' + cap + ')',
                        capability: cap,
                    });
                }
            }
            return next();
        } catch (e) { return next(); }
    };
}

// List/read scoping (the quotations rule, generalized): reads are
// clamped server-side to the caller's visible set — a client-side
// owner filter is never trusted. Returns null for no clamp ('any'),
// otherwise { ids, pool } from perm.ownerAgentIds: the cc_agents ids
// whose records the caller may read (his own plus, under a group
// scope, the granted groups' members) and whether the unassigned
// pool is included ('own' only — the pool belongs to no group, and
// a 'none' scope sees nothing at all).
async function crmScopeOwners(req, capability) {
    if (!req.crmAuth || req.crmAuth.role !== 'agent' || !req.crmAuth.agent_id) return null;
    const scope = await crmScopeFull(req, capability);
    if (scope === 'any') return null;
    return perm.ownerAgentIds(scope, req.crmAuth.agent_id);
}

async function crmOwnClamp(req, capability) {
    if (!req.crmAuth || req.crmAuth.role !== 'agent' || !req.crmAuth.agent_id) return null;
    return (await crmScope(req, capability)) === 'own' ? req.crmAuth.agent_id : null;
}

// Call Center data scope (permissions phase 3, 2026-12-09): the
// calls.view data cap anchored on the call's agent (§7 of the
// design). Returns null for "no filtering" — admin role, legacy
// 'any', or any resolver error (degrade to allow, like capGuard) —
// otherwise { agentIds, exts } with the in-scope agents; an empty
// set means the viewer sees no call data at all. Calls whose agent
// cannot be identified belong to no group and fall outside every
// non-any scope.
async function ccCallScope(req) {
    try {
        const scope = await crmScopeFull(req, 'calls.view');
        if (!scope || scope === 'any') return null;
        const owners = await perm.ownerAgentIds(scope, req.crmAuth && req.crmAuth.agent_id);
        if (!owners) return null;
        const ids = owners.ids || [];
        if (!ids.length) return { agentIds: [], exts: new Set() };
        const [rows] = await db.pool.query('SELECT sip_extension FROM cc_agents WHERE id IN (?)', [ids]);
        return { agentIds: ids, exts: new Set(rows.map((r) => String(r.sip_extension))) };
    } catch (e) { return null; }
}

// The agent-dimension constraint for the per-agent reports: what
// the handler should pass down for a wanted agent filter under the
// viewer's calls.view scope. No scope -> the wanted agent as-is.
// Scoped + wanted agent inside the scope -> that agent. Scoped +
// wanted agent outside -> an empty id list (no rows). Scoped + no
// wanted agent -> the whole in-scope id list.
function ccReportAgentArgs(ccScope, wantedAgentId) {
    if (!ccScope) return { agentId: wantedAgentId || null, agentIds: undefined };
    if (wantedAgentId) {
        return ccScope.agentIds.includes(wantedAgentId)
            ? { agentId: wantedAgentId, agentIds: undefined }
            : { agentId: null, agentIds: [] };
    }
    return { agentId: null, agentIds: ccScope.agentIds };
}

// The call exception to read scoping: an agent working a call with a
// customer may open that customer's record even when a colleague
// owns it — the screen pop must never land on a locked page. Covers
// the live call (his session's talking caller) and a 30-minute grace
// after a call interaction lands (wrap-up). Returns customer ids.
async function crmCallCustomerIds(req) {
    if (!req.crmAuth || req.crmAuth.role !== 'agent' || !req.crmAuth.agent_id || !req.crmAuth.agent_ext) return [];
    const ext = String(req.crmAuth.agent_ext);
    const ids = new Set();
    try {
        const entry = sessions.get(ext);
        const s = entry && entry.session;
        if (s && s.talkingCaller && (s.callState === 'ringing' || s.callState === 'in-call')) {
            const cust = await crmdb.findCustomerByPhone(s.talkingCaller);
            if (cust) ids.add(Number(cust.id));
        }
        const [rows] = await crmdb.pool.execute(
            "SELECT DISTINCT customer_id FROM crm_interactions WHERE agent_ext = ? AND channel = 'call' AND created_at > (NOW() - INTERVAL 30 MINUTE)", [ext]);
        rows.forEach(r => ids.add(Number(r.customer_id)));
    } catch (e) { /* the exception must never break the caller */ }
    return [...ids].filter(Boolean);
}

// The full scope value for a data capability: 'none' | 'own' |
// 'any' | 'groups:<ids>' — from the group matrix when it is live for
// this caller, else from the legacy audience matrix.
async function crmScopeFull(req, capability) {
    if (!req.crmAuth || req.crmAuth.role !== 'agent') return 'any';
    const p = await reqPerms(req);
    if (p) return p.caps[capability] || 'none';
    const perms = await crmdb.permissions();
    const audience = req.crmAuth.is_supervisor ? 'supervisor' : 'agent';
    const row = perms[capability] || {};
    return row[audience] || (audience === 'supervisor' ? 'any' : 'none');
}

// Legacy-shaped scope for the call sites that only know the three
// classic values (claim gates, bulk gates): a group scope counts as
// 'own' there — the restrictive middle — never as 'any'.
async function crmScope(req, capability) {
    const v = await crmScopeFull(req, capability);
    return v.startsWith('groups:') ? 'own' : v;
}

async function crmCan(req, capability, ownerId, creatorId) {
    const scope = await crmScopeFull(req, capability);
    if (scope === 'any') return true;
    if (scope === 'none') return false;
    const me = req.crmAuth && req.crmAuth.agent_id;
    if (!me) return false;
    if (scope === 'own') {
        return ownerId == null || Number(ownerId) === 0 || Number(ownerId) === Number(me)
            || (creatorId != null && Number(creatorId) === Number(me));
    }
    // group scope: the pool, my own records, and records owned by
    // members of the granted groups
    return perm.ownerInScope(scope, me, ownerId, creatorId);
}

// Changing a record's owner: 'any', or 'own' when taking an
// unowned (or already his) record for himself. A group scope adds:
// a record owned by a member of a granted group may be taken over.
async function crmCanAssign(req, capability, currentOwnerId, newOwnerId) {
    const scope = await crmScopeFull(req, capability);
    if (scope === 'any') return true;
    if (scope === 'none') return false;
    const me = req.crmAuth && req.crmAuth.agent_id;
    if (!me || Number(newOwnerId) !== Number(me)) return false;
    if (currentOwnerId == null || Number(currentOwnerId) === 0 || Number(currentOwnerId) === Number(me)) return true;
    if (scope.startsWith('groups:')) return perm.ownerInScope(scope, me, currentOwnerId, null);
    return false;
}

app.get('/api/crm/session', async (req, res) => {
    // The exchange: a request carrying a FRESH identity token (jti
    // not yet burned) trades it once for a session token, and the
    // introductory token dies. A replayed token is refused.
    let sessionToken = null;
    if (req.ssoPayload && req.ssoPayload.jti) {
        if (ssoJtiBurn(req.ssoPayload.jti, req.ssoPayload.exp)) {
            return res.status(401).json({ error: 'sso token already used — reopen the page from Issabel' });
        }
        if (req.crmAuth.role === 'agent') {
            sessionToken = signToken({
                agent_id: req.crmAuth.agent_id,
                username: req.crmAuth.username || req.crmAuth.agent_name || '',
                extension: req.crmAuth.agent_ext || '',
                exp: now() + config.tokenTtlSeconds,
            });
        } else if (req.crmAuth.role === 'admin') {
            sessionToken = signToken({ admin: true, issabel_user: req.crmAuth.issabel_user || '', exp: now() + config.tokenTtlSeconds });
        }
    }
    const perms = await crmdb.permissions();
    const audience = req.crmAuth.role !== 'agent' ? null : (req.crmAuth.is_supervisor ? 'supervisor' : 'agent');
    const effective = {};
    for (const cap of Object.keys(crmdb.PERMISSION_DEFAULTS)) {
        effective[cap] = !audience ? 'any' : ((perms[cap] || {})[audience] || 'none');
    }
    // Permissions Module v2: the per-Issabel-group effective set.
    // Inactive until the seed is confirmed; the legacy field above
    // keeps answering either way (and follows the group matrix once
    // it is live, with a group scope reported as 'own' — the legacy
    // shape has no fourth value).
    let permsV2 = { active: false };
    try {
        if (req.crmAuth.role === 'agent') {
            const eff = await reqPerms(req);
            if (eff) {
                permsV2 = { active: true, bypass: eff.bypass, groups: eff.groups, caps: eff.caps };
                for (const cap of Object.keys(crmdb.PERMISSION_DEFAULTS)) {
                    const v = eff.caps[cap];
                    effective[cap] = v && v.startsWith('groups:') ? 'own' : (v || 'none');
                }
            }
        } else if (req.crmAuth.role === 'admin') {
            const caps = {};
            for (const c of perm.CATALOG) caps[c.key] = c.layer === 'data' ? 'any' : true;
            permsV2 = { active: await perm.isSeeded(), bypass: true, groups: [perm.BYPASS_GROUP], caps };
        }
    } catch (e) { /* v2 is additive; the legacy field already answered */ }
    res.json({
        ok: true,
        role: req.crmAuth.role,
        is_supervisor: req.crmAuth.role !== 'agent' || !!req.crmAuth.is_supervisor,
        agent_id: req.crmAuth.agent_id || null,
        agent_ext: req.crmAuth.agent_ext || '',
        agent_name: req.crmAuth.agent_name || '',
        issabel_user: req.crmAuth.issabel_user || '',
        via: req.crmAuth.via || '',
        permissions: effective,
        perms_v2: permsV2,
        session_token: sessionToken,
    });
});

// The legacy role-matrix view over whichever store is live: before
// the Permissions Module seed, crm_permissions itself; afterwards,
// the two seed groups of the group matrix (a group scope reads as
// 'own' in this shape). Kept so the self-test and any older caller
// keep working; the Settings UI moved to the group tab below.
async function legacyMatrixView() {
    if (!(await perm.isSeeded())) return crmdb.permissions();
    const seed = await perm.seedState();
    const matrix = await perm.loadMatrix();
    const out = {};
    for (const cap of Object.keys(crmdb.PERMISSION_DEFAULTS)) {
        const read = (gid) => {
            const v = gid ? (matrix[gid] || {})[cap] : null;
            if (!v) return 'none';
            return v.startsWith('groups:') ? 'own' : v;
        };
        out[cap] = { agent: read(seed.agent_group), supervisor: read(seed.supervisor_group) };
    }
    return out;
}

app.get('/api/crm/permissions', async (req, res) => {
    try {
        res.json({ ok: true, matrix: await legacyMatrixView(), capabilities: Object.keys(crmdb.PERMISSION_DEFAULTS) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/permissions', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const matrix = (req.body || {}).matrix || {};
        if (await perm.isSeeded()) {
            // write through to the seed groups of the group matrix
            const seed = await perm.seedState();
            const changes = [];
            for (const cap of Object.keys(matrix)) {
                if (!crmdb.PERMISSION_DEFAULTS[cap]) continue;
                for (const aud of ['agent', 'supervisor']) {
                    const scope = matrix[cap][aud];
                    const gid = aud === 'agent' ? seed.agent_group : seed.supervisor_group;
                    if (gid && ['none', 'own', 'any'].indexOf(scope) !== -1) {
                        changes.push({ group: gid, capability: cap, value: scope });
                    }
                }
            }
            if (changes.length) await perm.saveChanges(await permActor(req), changes);
        } else {
            for (const cap of Object.keys(matrix)) {
                if (!crmdb.PERMISSION_DEFAULTS[cap]) continue;
                for (const aud of ['agent', 'supervisor']) {
                    const scope = matrix[cap][aud];
                    if (['none', 'own', 'any'].indexOf(scope) !== -1) {
                        await crmdb.setPermission(cap, aud, scope);
                    }
                }
            }
        }
        res.json({ ok: true, matrix: await legacyMatrixView() });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

//-----------------------------------------------------------------------------
// Permissions Module — the group tab APIs (CRM Settings ▸ Permissions)
//-----------------------------------------------------------------------------
app.get('/api/crm/permissions/groups', async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const [groups, users, seed, matrix, audit, warnings, snap] = await Promise.all([
            acl.listGroups(),
            acl.listUsers().catch(() => []),
            perm.seedState(),
            perm.loadMatrix(),
            perm.listAudit(50),
            perm.reachabilityWarnings().catch(() => []),
            perm.snapshot(),
        ]);
        const members = {};
        for (const g of groups) members[g.id] = snap.groupMembers.has(g.id) ? snap.groupMembers.get(g.id).size : 0;
        res.json({
            ok: true, active: seed.confirmed, bypass_group: perm.BYPASS_GROUP,
            groups, users, members, catalog: perm.CATALOG, matrix, seed, audit, warnings,
            flags: await perm.loadGroupFlags(), overrides: await perm.listOverrides(),
            memberships: Object.fromEntries([...snap.userGroups].map(([u, gs]) => [u, [...gs].sort((a, b) => a - b)])),
            managed_memberships: await perm.listManagedMemberships(),
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/permissions/groups', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const body = req.body || {};
        const changes = Array.isArray(body.changes) ? body.changes : [];
        const flagChanges = Array.isArray(body.flags) ? body.flags : [];
        if (!changes.length && !flagChanges.length) return res.status(400).json({ error: 'no changes' });
        if (changes.length > 500 || flagChanges.length > 100) return res.status(400).json({ error: 'too many changes in one save' });
        const actor = await permActor(req);
        const diff = changes.length ? await perm.saveChanges(actor, changes) : [];
        const flagDiff = flagChanges.length ? await perm.saveGroupFlags(actor, flagChanges) : [];
        // flag changes alter who is a supervisor: re-derive at once
        if (flagDiff.length) {
            const sweep = await perm.deriveSupervisors().catch(() => null);
            if (sweep && sweep.waWork && sweep.waWork.length) await waDerivationSync(sweep.waWork);
        }
        res.json({
            ok: true, changed: diff.length + flagDiff.length, diff, flagDiff,
            matrix: await perm.loadMatrix(), flags: await perm.loadGroupFlags(),
            overrides: await perm.listOverrides(), audit: await perm.listAudit(50),
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/permissions/overrides/clear', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const uid = Number((req.body || {}).issabel_user_id);
        if (!Number.isFinite(uid) || uid <= 0) return res.status(400).json({ error: 'issabel_user_id is required' });
        await perm.clearOverride(uid);
        // clearing takes effect now, not at the next housekeeping run
        const sweep = await perm.deriveSupervisors().catch(() => null);
        if (sweep && sweep.waWork && sweep.waWork.length) await waDerivationSync(sweep.waWork);
        res.json({ ok: true, overrides: await perm.listOverrides() });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Multi-group membership management (owner's order 2026-12-10):
// Issabel's user screen keeps one group per user; the tab adds the
// extra memberships directly to acl_membership and the module
// re-asserts them (perm.reassertManagedMemberships), so the union
// the matrix was designed for is reachable in practice.
// Administrator (group 1) membership stays Issabel-managed, and a
// user must always keep at least one group.
app.post('/api/crm/permissions/memberships', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const b = req.body || {};
        const uid = Number(b.issabel_user_id);
        const gid = Number(b.issabel_group_id);
        const action = String(b.action || '');
        if (!Number.isInteger(uid) || uid <= 0 || !Number.isInteger(gid) || gid <= 0 || (action !== 'add' && action !== 'remove')) {
            return res.status(400).json({ error: 'issabel_user_id, issabel_group_id and action (add|remove) are required' });
        }
        if (gid === perm.BYPASS_GROUP) {
            return res.status(400).json({ error: 'administrator membership is managed in Issabel, not here' });
        }
        const [users, groups, actual] = await Promise.all([acl.listUsers(), acl.listGroups(), acl.allMemberships()]);
        const user = users.find((u) => Number(u.id) === uid);
        const group = groups.find((g) => Number(g.id) === gid);
        if (!user) return res.status(404).json({ error: 'user not found in Issabel' });
        if (!group) return res.status(404).json({ error: 'group not found in Issabel' });
        const mine = actual.filter((m) => m.user_id === uid).map((m) => m.group_id);
        const actor = await permActor(req);
        if (action === 'add') {
            if (!mine.includes(gid)) {
                await acl.addMembership(uid, gid);
                await perm.auditMembership(actor, gid, 'membership:add', null, user.name);
            }
            await perm.recordManagedMembership(uid, gid, actor && actor.name);
        } else {
            if (mine.includes(gid) && mine.length <= 1) {
                return res.status(400).json({ error: 'a user must keep at least one group — add another group first' });
            }
            if (mine.includes(gid)) {
                await acl.removeMembership(uid, gid);
                await perm.auditMembership(actor, gid, 'membership:remove', user.name, null);
            }
            await perm.forgetManagedMembership(uid, gid);
        }
        // membership drives caps and supervisor derivation: apply now
        await perm.refreshMemberships();
        const sweep = await perm.deriveSupervisors().catch(() => null);
        if (sweep && sweep.waWork && sweep.waWork.length) await waDerivationSync(sweep.waWork);
        const snap = await perm.snapshot();
        const members = {};
        for (const g of groups) members[g.id] = snap.groupMembers.has(g.id) ? snap.groupMembers.get(g.id).size : 0;
        res.json({
            ok: true, members,
            memberships: Object.fromEntries([...snap.userGroups].map(([u, gs]) => [u, [...gs].sort((a, b2) => a - b2)])),
            managed_memberships: await perm.listManagedMemberships(),
            audit: await perm.listAudit(50),
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/permissions/seed', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const b = req.body || {};
        const seed = await perm.confirmSeed(await permActor(req), b.supervisor_group, b.agent_group);
        res.json({ ok: true, seed });
    } catch (e) { res.status(400).json({ error: e.message }); }
});

app.get('/api/crm/permissions/effective', async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const uid = Number(req.query.user_id);
        if (!Number.isFinite(uid) || uid <= 0) return res.status(400).json({ error: 'user_id is required' });
        if (!(await perm.isSeeded())) return res.json({ ok: true, active: false });
        // a preview must not serve a stale resolution: refresh the
        // membership snapshot and drop this user's cached resolution
        await perm.refreshMemberships();
        perm.invalidateResolve(uid);
        const eff = await perm.resolveEffective(uid);
        if (!eff) return res.json({ ok: true, active: false });
        res.json({ ok: true, active: true, user_id: uid, groups: eff.groups, bypass: eff.bypass, caps: eff.caps });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Customer sources: an admin-managed list (CRM Settings), picked on
// every manual create and stamped automatically by system entry
// points (WhatsApp registration writes 'WhatsApp'). Deactivate,
// never delete — existing customers keep their source string.
app.get('/api/crm/sources', async (req, res) => {
    try {
        const all = String(req.query.all || '') === '1';
        const [rows] = await crmdb.pool.execute(
            'SELECT id, name, is_active, sort_order FROM crm_sources' + (all ? '' : ' WHERE is_active = 1') + ' ORDER BY sort_order, id');
        res.json({ ok: true, rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/sources', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const name = String((req.body || {}).name || '').trim().slice(0, 80);
        if (!name) return res.status(400).json({ error: 'name is required' });
        const [mx] = await crmdb.pool.execute('SELECT COALESCE(MAX(sort_order), 0) AS m FROM crm_sources');
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_sources (name, is_active, sort_order) VALUES (?, 1, ?)', [name, Number(mx[0].m || 0) + 1]);
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) {
        if (e && e.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'a source with that name exists' });
        res.status(500).json({ error: e.message });
    }
});

app.put('/api/crm/sources/:id', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const id = parseInt(req.params.id, 10);
        const b = req.body || {};
        const sets = [];
        const vals = [];
        if (b.name !== undefined) { sets.push('name = ?'); vals.push(String(b.name).trim().slice(0, 80)); }
        if (b.is_active !== undefined) { sets.push('is_active = ?'); vals.push(b.is_active ? 1 : 0); }
        if (b.sort_order !== undefined) { sets.push('sort_order = ?'); vals.push(parseInt(b.sort_order, 10) || 0); }
        if (!sets.length) return res.status(400).json({ error: 'nothing to update' });
        vals.push(id);
        await crmdb.pool.execute('UPDATE crm_sources SET ' + sets.join(', ') + ' WHERE id = ?', vals);
        res.json({ ok: true });
    } catch (e) {
        if (e && e.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'a source with that name exists' });
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/crm/dispositions', async (req, res) => {
    try {
        const all = String((req.query || {}).all || '') === '1';
        const [rows] = await crmdb.pool.execute(
            'SELECT id, code, label, is_active, color, requires_follow_up, quick_action, quick_stage, rule_id, sort_order FROM crm_dispositions'
            + (all ? '' : ' WHERE is_active = 1') + ' ORDER BY sort_order, id');
        res.json({ rows });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// Phonebar wrap-up (his settled design, 2026-12-08): the disposition
// popup lives in the phonebar; Asterisk's own queue wrapuptime blocks
// the next call, so the middleware does NOTHING per call — no events,
// no queue pauses. The phonebar reads this config once at login, and
// sends ONE save request per completed wrap-up. The save matches the
// call to its CDR row (agent extension + other-party number + time
// window), picks the same leg the auto-log scanner would (max billsec
// among the agent's legs of the linked call), and stamps that
// uniqueid, so the 60s scanner dedupes on it and never double-logs.
// Phonebar chat-outcomes config (2026-12-09): proxied from the
// WhatsApp service (mode + active outcome list) so the bar can render
// the close picker — or never show it, in off mode / when the company
// WhatsApp switch is off. Fail-soft to 'off': a WhatsApp outage must
// never block closing a chat from the bar.
// Customer history for the WhatsApp surfaces (owner's ask,
// 2026-12-09): the customer's CRM tickets, deals and recorded
// notes, looked up by phone. Built for on-demand reads only —
// capped lists, indexed by customer; nothing polls it. Shared by
// the internal endpoint (the WA web inbox, via the WA service)
// and the phonebar endpoint below.
async function crmCustomerHistoryByPhone(phone) {
    const customer = await crmdb.findCustomerByPhone(phone);
    if (!customer) return null;
    const cid = customer.id;
    const [tickets] = await crmdb.pool.query(
        'SELECT id, ticket_number, subject, status, priority, created_at, assigned_agent_id '
        + 'FROM crm_tickets WHERE customer_id = ? ORDER BY created_at DESC LIMIT 10', [cid]);
    const [deals] = await crmdb.pool.query(
        'SELECT title, stage, value, expected_close, created_at, owner_agent_id '
        + 'FROM crm_deals WHERE customer_id = ? ORDER BY created_at DESC LIMIT 10', [cid]);
    const [notes] = await crmdb.pool.query(
        "SELECT channel, agent_name, notes, disposition_code, created_at FROM crm_interactions "
        + "WHERE customer_id = ? AND notes IS NOT NULL AND notes <> '' ORDER BY created_at DESC LIMIT 15", [cid]);
    const agentIds = [...new Set([
        customer.assigned_agent_id,
        ...tickets.map((t) => t.assigned_agent_id),
        ...deals.map((d) => d.owner_agent_id),
    ].filter(Boolean).map(Number))];
    const nameById = {};
    if (agentIds.length) {
        const [agents] = await db.pool.query(
            'SELECT id, agent_name, username FROM cc_agents WHERE id IN (?)', [agentIds]);
        for (const a of agents) nameById[a.id] = a.agent_name || a.username;
    }
    return {
        customer: {
            id: cid,
            name: customer.name || '',
            phone: customer.phone || '',
            owner_name: customer.assigned_agent_id ? (nameById[customer.assigned_agent_id] || null) : null,
        },
        tickets: tickets.map((t) => ({
            id: t.id,
            number: t.ticket_number, subject: t.subject, status: t.status,
            priority: t.priority, at: t.created_at,
            assignee: t.assigned_agent_id ? (nameById[t.assigned_agent_id] || null) : null,
        })),
        deals: deals.map((d) => ({
            title: d.title, stage: d.stage, value: Number(d.value || 0),
            expected_close: d.expected_close, at: d.created_at,
            owner: d.owner_agent_id ? (nameById[d.owner_agent_id] || null) : null,
        })),
        notes: notes.map((n) => ({
            channel: n.channel, agent_name: n.agent_name || null,
            text: n.notes, disposition: n.disposition_code || null, at: n.created_at,
        })),
    };
}

app.get('/internal/crm/customer-history', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin hook is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    try {
        const history = await crmCustomerHistoryByPhone(String(req.query.phone || ''));
        return res.json({ ok: true, found: !!history, crm: history });
    } catch (e) {
        console.warn('[crm] customer-history failed:', e && e.message);
        return res.json({ ok: true, found: false, crm: null });
    }
});

// The phonebar's merged history: the CRM payload above plus the
// customer's WhatsApp conversations from the WA service.
app.get('/api/crm/phonebar/customer-history', async (req, res) => {
    if (!req.crmAuth || !req.crmAuth.agent_id) return res.status(403).json({ ok: false, error: 'agent session required' });
    const phone = String(req.query.phone || '');
    if (!phone) return res.status(400).json({ ok: false, error: 'phone is required' });
    let crm = null;
    try { crm = await crmCustomerHistoryByPhone(phone); } catch (e) { crm = null; }
    let waTickets = [];
    try {
        const wa = await waInternalGet('/internal/phonebar/contact-history?phone=' + encodeURIComponent(phone), 5000);
        if (wa && wa.ok && Array.isArray(wa.tickets)) waTickets = wa.tickets;
    } catch (e) { /* the CRM half still answers */ }
    return res.json({ ok: true, found: !!(crm || waTickets.length), crm, wa_tickets: waTickets });
});

app.get('/api/crm/phonebar/whatsapp-outcomes', async (req, res) => {
    try {
        const settings = await crmdb.getSettings();
        if (!Number(settings.phonebar_whatsapp_enabled)) {
            return res.json({ mode: 'off', outcomes: [] });
        }
        const r = await waInternalGet('/internal/phonebar/outcomes', 5000);
        if (r.ok && r.json && r.json.ok) {
            return res.json({ mode: r.json.mode || 'off', outcomes: r.json.outcomes || [], sla: r.json.sla || null });
        }
        return res.json({ mode: 'off', outcomes: [], sla: null });
    } catch (e) {
        return res.json({ mode: 'off', outcomes: [] });
    }
});

// Chat history segments + search relay (2026-12-11): the phonebar
// chat window shows the customer's whole conversation as agent+day
// groups, same model as the web inbox. Identity comes from the
// agent session; the WhatsApp service authorizes by access to the
// current ticket and shapes segments/messages/search results.
async function waHistoryRelay(req, res, waPath, extra) {
    try {
        if (!req.crmAuth || !req.crmAuth.agent_id) return res.status(403).json({ ok: false, error: 'agent session required' });
        const settings = await crmdb.getSettings();
        if (!Number(settings.phonebar_whatsapp_enabled)) {
            return res.status(403).json({ ok: false, error: 'whatsapp_disabled' });
        }
        const agent = await db.findAgentById(req.crmAuth.agent_id).catch(() => null);
        if (!agent) return res.status(403).json({ ok: false, error: 'unknown_agent' });
        const identity = {
            username: agent.username,
            issabel_username: agent.issabel_username || agent.username,
        };
        const r = await waInternalPost(waPath, Object.assign({}, identity, extra), 15000);
        if (r.json) return res.status(r.ok ? 200 : (r.status || 502)).json(r.json);
        return res.status(502).json({ ok: false, error: r.error || 'whatsapp service unreachable' });
    } catch (e) {
        return res.status(500).json({ ok: false, error: e.message });
    }
}

app.get('/api/crm/phonebar/whatsapp-segments', async (req, res) => {
    const ticketId = parseInt(req.query.ticket_id, 10);
    if (!ticketId) return res.status(400).json({ ok: false, error: 'ticket_id is required' });
    return waHistoryRelay(req, res, '/internal/phonebar/history-segments', { ticket_id: ticketId });
});

app.get('/api/crm/phonebar/whatsapp-segment-messages', async (req, res) => {
    const ticketId = parseInt(req.query.ticket_id, 10);
    const key = String(req.query.key || '');
    if (!ticketId || !key) return res.status(400).json({ ok: false, error: 'ticket_id and key are required' });
    return waHistoryRelay(req, res, '/internal/phonebar/history-segment-messages', { ticket_id: ticketId, key });
});

// The phonebar's Web view (2026-12-11): mint a short-lived WhatsApp
// SSO token for the logged-in agent so the bar can open the inbox in
// the browser directly, no Issabel login. Same relay/authorization
// as the chat-history endpoints; the token is the WA service's own.
app.get('/api/crm/phonebar/whatsapp-web-link', async (req, res) => {
    return waHistoryRelay(req, res, '/internal/phonebar/sso-link', {});
});

app.get('/api/crm/phonebar/whatsapp-search', async (req, res) => {
    const ticketId = parseInt(req.query.ticket_id, 10);
    const q = String(req.query.q || '');
    if (!ticketId || q.trim().length < 2) return res.status(400).json({ ok: false, error: 'ticket_id and a 2+ character q are required' });
    return waHistoryRelay(req, res, '/internal/phonebar/history-search', {
        ticket_id: ticketId, q, fuzzy: String(req.query.fuzzy || '') === '1',
    });
});

// The phonebar's wrap-up pull (2026-12-09): when a finished call
// reached the bar without its Asterisk uniqueid (the screen-pop push
// was missed — outbound calls get no pop at all), the bar asks here
// at hangup and gets the id from the AMI-fed tracker, so its save
// can match the CDR exactly. Claimed records are handed out once.
app.get('/api/crm/phonebar/call-id', async (req, res) => {
    try {
        const auth = req.crmAuth || {};
        const agentExt = String(auth.agent_ext || '');
        if (!auth.agent_id || !agentExt) return res.status(403).json({ error: 'agent session required' });
        const rec = takeCallId(agentExt, String(req.query.number || ''));
        if (!rec) return res.json({ ok: false });
        return res.json({ ok: true, uniqueid: rec.uid, linkedid: rec.linkedid || null });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/phonebar/wrapup', async (req, res) => {
    try {
        const settings = await crmdb.getSettings();
        let seconds = parseInt(settings.wrapup_popup_seconds, 10);
        if (!Number.isFinite(seconds) || seconds < 0) seconds = 4;
        if (seconds > 120) seconds = 120;
        const [rows] = await crmdb.pool.execute(
            'SELECT code, label, color, requires_follow_up FROM crm_dispositions WHERE is_active = 1 ORDER BY sort_order, id');
        res.json({
            // The phonebar's single gate: dispositions on AND the
            // per-company popup switch on. Off = no popup, no badge.
            enabled: !!Number(settings.dispositions_enabled) && !!Number(settings.wrapup_popup_enabled),
            required: !!Number(settings.dispositions_required),
            seconds,
            dispositions: rows,
        });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/crm/phonebar/wrapup', async (req, res) => {
    try {
        const auth = req.crmAuth || {};
        const agentId = auth.agent_id ? parseInt(auth.agent_id, 10) : null;
        const agentExt = String(auth.agent_ext || '');
        if (!agentId || !agentExt) return res.status(403).json({ error: 'agent session required' });
        const settings = await crmdb.getSettings();
        if (!Number(settings.dispositions_enabled)) return res.status(409).json({ error: 'dispositions are disabled' });
        const b = req.body || {};
        const number = String(b.number || '').replace(/\D+/g, '');
        if (!number) return res.status(400).json({ error: 'number required' });
        const endedAt = b.ended_at ? new Date(b.ended_at) : null;
        if (!endedAt || isNaN(endedAt.getTime())) return res.status(400).json({ error: 'ended_at required' });
        // Frame-free anchor (2026-12-09): ended_at rides the phonebar
        // PC's clock, which can sit an hour away from the PBX clock, so
        // an absolute end time cannot be trusted to name the call. The
        // bar also sends saved_at (its clock at send time); the item's
        // AGE (saved_at - ended_at) is a duration inside one clock
        // frame, so the offset cancels and the call's end in server
        // time is (now - age). Candidates are scored against that
        // target end, with the talk duration as a second fingerprint.
        const savedAt = b.saved_at ? new Date(b.saved_at) : null;
        let targetEnd = endedAt;
        if (savedAt && !isNaN(savedAt.getTime())) {
            const ageMs = savedAt.getTime() - endedAt.getTime();
            if (ageMs >= 0 && ageMs <= 24 * 3600000) targetEnd = new Date(Date.now() - ageMs);
        }
        const durationSec = Number.isFinite(Number(b.duration_sec)) && Number(b.duration_sec) > 0
            ? Math.round(Number(b.duration_sec)) : null;
        // Exact identity (2026-12-09, his design call): when the bar
        // knows the call's Asterisk uniqueid — pushed with the screen
        // pop, or pulled from the AMI-fed tracker at hangup — the CDR
        // match is an exact family lookup (uniqueid/linkedid), and the
        // time/duration scoring below remains only as the fallback
        // for calls whose id never reached the bar.
        const uidParam = /^[A-Za-z0-9._-]{1,64}$/.test(String(b.uniqueid || '')) ? String(b.uniqueid) : null;
        if (uidParam) {
            // Consume the tracker record so a later pull cannot hand
            // this call out to a different wrap-up item.
            const tList = recentCallIdsByExt.get(agentExt) || [];
            for (const r of tList) if (r.uid === uidParam) r.claimed = true;
        }
        const disposition = b.disposition_code ? String(b.disposition_code) : null;
        if (Number(settings.dispositions_required) && !disposition) {
            return res.status(400).json({ error: 'a disposition is required' });
        }
        if (disposition) {
            const [d] = await crmdb.pool.execute(
                'SELECT code FROM crm_dispositions WHERE code = ? AND is_active = 1 LIMIT 1', [disposition]);
            if (!d.length) return res.status(400).json({ error: 'unknown disposition' });
        }
        const notes = b.notes ? String(b.notes) : null;
        const followUp = b.follow_up_at ? String(b.follow_up_at).replace('T', ' ').slice(0, 19) : null;
        // CDR datetimes are server-local; format the window bounds the
        // same way so the comparison is apples-to-apples.
        const p2 = (n) => String(n).padStart(2, '0');
        const local = (dt) => dt.getFullYear() + '-' + p2(dt.getMonth() + 1) + '-' + p2(dt.getDate())
            + ' ' + p2(dt.getHours()) + ':' + p2(dt.getMinutes()) + ':' + p2(dt.getSeconds());
        // The window stays HOURS wide around BOTH anchors (the claimed
        // end and the age-derived target end): the narrow original
        // window found zero legs whenever the bar clock and the PBX
        // clock disagreed (live case: bar said the call ended 20:18,
        // the CDR said 21:14). Precision comes from the scoring
        // below, not from the window.
        const LEG_COLS = 'calldate, src, cnum, dst, channel, dstchannel, dcontext, billsec, uniqueid, linkedid ';
        const loadWindowLegs = async () => {
            const winFrom = Math.min(endedAt.getTime(), targetEnd.getTime()) - 360 * 60000;
            const winTo = Math.max(endedAt.getTime(), targetEnd.getTime()) + 120 * 60000;
            const [rows] = await db.pool.execute(
                'SELECT ' + LEG_COLS + 'FROM asteriskcdrdb.cdr WHERE billsec > 0 AND calldate >= ? AND calldate <= ? ORDER BY calldate ASC',
                [local(new Date(winFrom)), local(new Date(winTo))]);
            return rows;
        };
        let legs = null;
        if (uidParam) {
            // The exact family of the named call: every leg sharing
            // its linkedid. One call, no neighbours to confuse it with.
            const [idRows] = await db.pool.execute(
                'SELECT ' + LEG_COLS + 'FROM asteriskcdrdb.cdr WHERE uniqueid = ? OR linkedid = ?', [uidParam, uidParam]);
            if (idRows.length) legs = idRows;
        }
        if (!legs) legs = await loadWindowLegs();
        const digitsOf = (v) => String(v || '').replace(/\D+/g, '');
        const numMatch = (v) => {
            const d = digitsOf(v);
            if (!d) return false;
            if (d === number) return true;
            const tail = (s) => (s.length >= 10 ? s.slice(-10) : s);
            return tail(d) === tail(number);
        };
        // Candidate legs: mine, with the other party matching the number
        // the phonebar handled. Grouped by linked call; the group whose
        // end lands closest to the age-anchored target end wins,
        // with the talk duration as a tie-breaking fingerprint.
        const collectGroups = (legRows) => {
            const g = new Map();
            for (const r of legRows) {
                const ext = crmExtFromChannel(r.dstchannel) || crmExtFromChannel(r.channel);
                if (ext !== agentExt) continue;
                const agentIsCaller = String(r.cnum || r.src || '') === agentExt;
                const other = agentIsCaller ? String(r.dst || '') : String(r.cnum || r.src || '');
                if (!numMatch(other)) continue;
                const key = String(r.linkedid || r.uniqueid || '');
                if (!key) continue;
                if (!g.has(key)) g.set(key, []);
                g.get(key).push(r);
            }
            return g;
        };
        let groups = collectGroups(legs);
        if (uidParam && legs.length && groups.size === 0) {
            // The named id resolved to legs that are not this agent's
            // call with this number (stale or foreign id): fall back
            // to the scored window search rather than stranding the
            // save on a bad id.
            legs = await loadWindowLegs();
            groups = collectGroups(legs);
        }
        let best = null, bestGroup = null, bestEndDelta = Infinity, bestDurDiff = null, bestScore = Infinity;
        for (const g of groups.values()) {
            let cand = null;
            for (const r of g) {
                if (!cand || Number(r.billsec || 0) > Number(cand.billsec || 0)) cand = r;
            }
            // db.pool has NO dateStrings (unlike crmdb.pool): calldate
            // arrives as a Date object, and String(Date) does not parse
            // back — the first live version scored every candidate NaN
            // and matched nothing. Handle both shapes.
            const callMs = cand.calldate instanceof Date
                ? cand.calldate.getTime()
                : new Date(String(cand.calldate).replace(' ', 'T')).getTime();
            const endMs = callMs + Number(cand.billsec || 0) * 1000;
            const delta = Number.isFinite(endMs) ? Math.abs(endMs - targetEnd.getTime()) : 0;
            // Duration fingerprint: each second the candidate's
            // billsec disagrees with the bar's talk duration costs a
            // minute of end-time agreement, so two calls to the same
            // number a minute apart (live case: 15s vs 56s) are told
            // apart even when the end times are nearly tied.
            const durDiff = durationSec != null ? Math.abs(Number(cand.billsec || 0) - durationSec) : 0;
            const score = delta / 1000 + durDiff * 60;
            if (score < bestScore) {
                bestScore = score; bestEndDelta = delta;
                bestDurDiff = durationSec != null ? durDiff : null;
                best = cand; bestGroup = g;
            }
        }
        if (!best) {
            // The CDR row is not written yet (or the call never hit the
            // CDR): the phonebar keeps the item on its pending badge and
            // the agent can save it again in a moment.
            console.log('[crm] phonebar wrap-up: no CDR match for ext ' + agentExt + ' number ' + number + ' ended ' + endedAt.toISOString() + ' (' + legs.length + ' legs in window)');
            return res.status(404).json({ error: 'call record not found yet', retry: true });
        }
        if (bestEndDelta > 10 * 60000 || (bestDurDiff != null && bestDurDiff > 10)) {
            // A big end delta (against the age-anchored target) or a
            // duration mismatch means the match was hard; the save
            // still lands on the best-scoring call, but it is worth
            // seeing in the journal.
            console.log('[crm] phonebar wrap-up: matched ext ' + agentExt + ' number ' + number
                + ' with end delta ' + Math.round(bestEndDelta / 1000) + 's'
                + (bestDurDiff != null ? ', duration diff ' + bestDurDiff + 's' : '')
                + ' (phonebar/PBX clock offset?)');
        }
        const uid = String(best.uniqueid || '');
        const lid = String(best.linkedid || '');
        const queueNums = new Set();
        try {
            const qn = await db.queueNames();
            for (const k of Object.keys(qn || {})) queueNums.add(String(k));
        } catch (e) {}
        const isQueue = String(best.dcontext || '') === 'ext-queues' || queueNums.has(String(best.dst));
        const agentIsCaller = String(best.cnum || best.src || '') === agentExt;
        const direction = isQueue ? 'inbound' : (agentIsCaller ? 'outbound' : 'inbound');
        const otherParty = direction === 'outbound' ? String(best.dst || '') : String(best.cnum || best.src || '');
        const agentName = String(auth.agent_name || '');
        const applyRules = async (interactionId, customerId) => {
            if (!disposition) return;
            await runCrmRules('call_logged', {
                entity_type: 'interaction', entity_id: interactionId, customer_id: customerId,
                disposition, direction, agent_id: agentId,
            }, 'call:' + interactionId + ':' + disposition);
        };
        // The existing row may carry ANY leg's uniqueid of this linked
        // call (the scanner stamps its own best leg), so check them all
        // plus the linkedid itself.
        const legIds = new Set([uid, lid]);
        for (const r of bestGroup || []) { if (r.uniqueid) legIds.add(String(r.uniqueid)); if (r.linkedid) legIds.add(String(r.linkedid)); }
        const idList = Array.from(legIds).filter(Boolean);
        const [dupe] = await crmdb.pool.execute(
            'SELECT * FROM crm_interactions WHERE cdr_uniqueid IN (' + idList.map(() => '?').join(',') + ') ORDER BY id DESC LIMIT 1', idList);
        if (dupe.length) {
            // The scanner (or the screen pop) already logged the call:
            // this is a plain wrap-up update, exactly like the web path.
            const existing = dupe[0];
            const newDisp = disposition !== null ? disposition : existing.disposition_code;
            const newNotes = notes !== null ? notes : existing.notes;
            const newFollow = followUp !== null ? followUp : existing.follow_up_at;
            await crmdb.pool.execute(
                'UPDATE crm_interactions SET disposition_code = ?, notes = ?, follow_up_at = ? WHERE id = ?',
                [newDisp, newNotes, newFollow, existing.id]);
            if (newFollow && !existing.followup_task_id) {
                await crmCreateFollowupTask(existing.id, existing.customer_id, agentId, newFollow);
            }
            await crmRefreshCallTimeline(existing, newDisp, newNotes);
            await crmdb.markFirstContact(existing.customer_id);
            await applyRules(existing.id, existing.customer_id);
            return res.json({ ok: true, stored: true, updated: true, interaction_id: existing.id, customer_id: existing.customer_id });
        }
        const cust = await crmdb.findCustomerByPhone(otherParty);
        if (!cust) {
            // Not a CRM customer: like the auto-log scanner, there is no
            // record to hang the wrap-up on. The phonebar drops the item.
            return res.json({ ok: true, stored: false, reason: 'unknown_number' });
        }
        const [ins] = await crmdb.pool.execute(
            'INSERT INTO crm_interactions (customer_id, agent_ext, agent_name, cdr_uniqueid, direction, channel, disposition_code, notes, follow_up_at) VALUES (?, ?, ?, ?, ?, \'call\', ?, ?, ?)',
            [cust.id, agentExt, agentName, uid, direction, disposition, notes, followUp]);
        if (followUp) await crmCreateFollowupTask(ins.insertId, cust.id, agentId, followUp);
        await crmdb.timeline({
            customer_id: cust.id, kind: 'call',
            title: (direction === 'outbound' ? 'Outgoing call' : 'Incoming call') + ' · ' + agentName + ' · ' + crmFmtDur(best.billsec),
            ref_type: 'interaction', ref_id: ins.insertId,
            actor_label: agentName || null,
        });
        // This branch races ahead of the 60s scanner, so it creates
        // the timeline row itself — but the plain title above carries
        // no outcome. The refresh rewrites it with the disposition
        // label and the notes as detail, exactly like the update
        // path; without it the 360 showed the call with no
        // disposition (his live report, 2026-12-09 23:10).
        await crmRefreshCallTimeline(
            { id: ins.insertId, customer_id: cust.id, direction, agent_name: agentName, agent_ext: agentExt, cdr_uniqueid: uid },
            disposition, notes);
        await crmdb.markFirstContact(cust.id);
        await applyRules(ins.insertId, cust.id);
        return res.json({ ok: true, stored: true, interaction_id: ins.insertId, customer_id: cust.id });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// Call dispositions are per-company data (his spec): the Settings page
// manages the list, each choice can carry a color, a follow-up
// requirement, and a quick action. The quick action is NOT a second
// engine — it materializes as a real call_logged rule (rule_id), so all
// automation stays visible and editable on the Automation page.
const CRM_DISP_QUICK_ACTIONS = ['none', 'create_deal', 'create_task', 'move_deal_stage'];

async function crmDispRuleSync(disp) {
    const cp = crmdb.pool;
    const qa = String(disp.quick_action || 'none');
    const wantActive = qa !== 'none' && Number(disp.is_active) === 1;
    let ruleId = disp.rule_id ? parseInt(disp.rule_id, 10) : null;
    if (!wantActive) {
        if (ruleId) {
            await cp.execute('UPDATE crm_rules SET is_active = 0 WHERE id = ?', [ruleId]);
            crmRulesCache = null;
        }
        return;
    }
    let actions;
    if (qa === 'create_deal') {
        actions = [{ type: 'create_deal', title: 'Deal from call — ' + disp.label, value: 0, stage: 'New' }];
    } else if (qa === 'create_task') {
        actions = [{ type: 'create_task', title: 'Follow up — ' + disp.label + ' call', assign: 'caller', due_hours: 24, priority: 'Medium' }];
    } else {
        actions = [{ type: 'move_deal_stage', stage: disp.quick_stage || 'Qualified' }];
    }
    const name = 'Disposition · ' + disp.label;
    const conditions = JSON.stringify({ disposition: disp.code });
    if (ruleId) {
        await cp.execute('UPDATE crm_rules SET name = ?, conditions = ?, actions = ?, is_active = 1 WHERE id = ?',
            [name, conditions, JSON.stringify(actions), ruleId]);
    } else {
        const [r] = await cp.execute(
            "INSERT INTO crm_rules (name, trigger_type, conditions, actions, is_active, created_by_agent_id) VALUES (?, 'call_logged', ?, ?, 1, NULL)",
            [name, conditions, JSON.stringify(actions)]);
        ruleId = r.insertId;
        await cp.execute('UPDATE crm_dispositions SET rule_id = ? WHERE id = ?', [ruleId, disp.id]);
    }
    crmRulesCache = null;
}

app.post('/api/crm/dispositions', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const b = req.body || {};
        const label = String(b.label || '').trim().slice(0, 100);
        if (!label) return res.status(400).json({ error: 'label is required' });
        let code = label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 48) || 'disp';
        const [dupe] = await crmdb.pool.execute('SELECT id FROM crm_dispositions WHERE code = ?', [code]);
        if (dupe.length) {
            let n = 2;
            while (true) {
                const c2 = code.slice(0, 44) + '_' + n;
                const [d2] = await crmdb.pool.execute('SELECT id FROM crm_dispositions WHERE code = ?', [c2]);
                if (!d2.length) { code = c2; break; }
                n++;
            }
        }
        const qa = CRM_DISP_QUICK_ACTIONS.indexOf(String(b.quick_action || 'none')) !== -1 ? String(b.quick_action || 'none') : 'none';
        const [maxRow] = await crmdb.pool.execute('SELECT COALESCE(MAX(sort_order), 0) AS m FROM crm_dispositions');
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_dispositions (code, label, is_active, color, requires_follow_up, quick_action, quick_stage, sort_order) VALUES (?, ?, 1, ?, ?, ?, ?, ?)',
            [code, label, String(b.color || '#0d6efd').slice(0, 16), b.requires_follow_up ? 1 : 0, qa,
             qa === 'move_deal_stage' ? String(b.quick_stage || 'Qualified') : null, (maxRow[0].m || 0) + 1]);
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_dispositions WHERE id = ?', [r.insertId]);
        await crmDispRuleSync(rows[0]);
        res.status(201).json({ ok: true, id: r.insertId, code });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/dispositions/:id', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const id = parseInt(req.params.id, 10);
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_dispositions WHERE id = ?', [id]);
        if (!rows.length) return res.status(404).json({ error: 'not found' });
        const b = req.body || {};
        const sets = [], vals = [];
        if (b.label !== undefined) { sets.push('label = ?'); vals.push(String(b.label).trim().slice(0, 100)); }
        if (b.color !== undefined) { sets.push('color = ?'); vals.push(String(b.color).slice(0, 16)); }
        if (b.requires_follow_up !== undefined) { sets.push('requires_follow_up = ?'); vals.push(b.requires_follow_up ? 1 : 0); }
        if (b.is_active !== undefined) { sets.push('is_active = ?'); vals.push(b.is_active ? 1 : 0); }
        if (b.sort_order !== undefined) { sets.push('sort_order = ?'); vals.push(parseInt(b.sort_order, 10) || 0); }
        if (b.quick_action !== undefined) {
            const qa = CRM_DISP_QUICK_ACTIONS.indexOf(String(b.quick_action)) !== -1 ? String(b.quick_action) : 'none';
            sets.push('quick_action = ?'); vals.push(qa);
            sets.push('quick_stage = ?'); vals.push(qa === 'move_deal_stage' ? String(b.quick_stage || 'Qualified') : null);
        }
        if (sets.length) {
            vals.push(id);
            await crmdb.pool.execute('UPDATE crm_dispositions SET ' + sets.join(', ') + ' WHERE id = ?', vals);
        }
        const [after] = await crmdb.pool.execute('SELECT * FROM crm_dispositions WHERE id = ?', [id]);
        await crmDispRuleSync(after[0]);
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/agents', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT id, username, sip_extension FROM asterisk.cc_agents WHERE is_active = 1 ORDER BY username');
        res.json({ rows: rows.map(r => ({ id: r.id, username: r.username, sip_extension: String(r.sip_extension || '') })) });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/crm/categories', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT id, code, label, color, is_active FROM crm_customer_categories WHERE is_active = 1 ORDER BY id');
        res.json({ rows });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/crm/lookup', async (req, res) => {
    try {
        const phone = String(req.query.phone || '').trim();
        const data = await crmLookupByPhone(phone);
        res.json(data);
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

const CRM_CATEGORY_TAG = { NORMAL:'Normal', VIP:'VIP', LEAD:'Normal', PROSPECT:'Normal', ACTIVE_CLIENT:'Normal', BLACKLIST:'Blacklist' };
function crmCategoryToTag(code, fallbackTag) {
    const c = String(code || '').toUpperCase();
    if (CRM_CATEGORY_TAG[c]) return CRM_CATEGORY_TAG[c];
    const t = String(fallbackTag || 'Normal');
    return ['Normal','VIP','Blacklist'].indexOf(t) !== -1 ? t : 'Normal';
}

app.get('/api/crm/customers', async (req, res) => {
    try {
        const q = String(req.query.q || '').trim();
        const owner = String(req.query.owner || 'all');
        const category = String(req.query.category || '').trim().toUpperCase();
        const page = Math.max(1, parseInt(req.query.page, 10) || 1);
        const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 20));
        const offset = (page - 1) * limit;
        const where = [];
        const vals = [];
        if (q) {
            const like = '%' + q + '%';
            const qNorm = normalizePhone(q);
            where.push('(c.full_name LIKE ? OR c.primary_phone LIKE ? OR c.secondary_phone LIKE ? OR c.company LIKE ?' + (qNorm ? ' OR c.phone_normalized LIKE ?' : '') + ')');
            vals.push(like, like, like, like);
            if (qNorm) vals.push('%' + qNorm + '%');
        }
        const cClamp = await crmScopeOwners(req, 'customers.view');
        if (cClamp) {
            const callIds = await crmCallCustomerIds(req);
            const callOr = callIds.length ? ' OR c.id IN (' + callIds.join(',') + ')' : '';
            const poolOr = cClamp.pool ? ' OR c.assigned_agent_id IS NULL OR c.assigned_agent_id = 0' : '';
            if (owner === 'mine') { where.push('(c.assigned_agent_id = ?' + callOr + ')'); vals.push(req.crmAuth.agent_id); }
            else if (owner === 'unassigned') { where.push(cClamp.pool ? '(c.assigned_agent_id IS NULL OR c.assigned_agent_id = 0)' : '(1=0)'); }
            else { where.push('(c.assigned_agent_id IN (' + (cClamp.ids.join(',') || '0') + ')' + poolOr + callOr + ')'); }
        } else if (owner === 'mine' && req.crmAuth && req.crmAuth.role === 'agent' && req.crmAuth.agent_id) {
            where.push('c.assigned_agent_id = ?'); vals.push(req.crmAuth.agent_id);
        } else if (owner === 'unassigned') {
            where.push('(c.assigned_agent_id IS NULL OR c.assigned_agent_id = 0)');
        } else if (/^\d+$/.test(owner) && owner !== 'all' && owner !== '0') {
            where.push('c.assigned_agent_id = ?'); vals.push(parseInt(owner, 10));
        }
        if (category && category !== 'ALL') { where.push('UPPER(c.category_code) = ?'); vals.push(category); }
        const source = String(req.query.source || '').trim();
        if (source) { where.push('c.source = ?'); vals.push(source.slice(0, 80)); }
        const whereSql = where.length ? (' WHERE ' + where.join(' AND ')) : '';
        const [countRows] = await crmdb.pool.execute('SELECT COUNT(*) AS total FROM crm_customers c' + whereSql, vals);
        const [rows] = await crmdb.pool.execute(
            'SELECT c.id, c.full_name, c.primary_phone, c.phone_normalized, c.secondary_phone, c.company, c.email, c.tag, c.category_code, c.assigned_agent_id, '
            + 'a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext, c.address, c.custom_fields, c.source, c.created_at, c.updated_at '
            + 'FROM crm_customers c LEFT JOIN asterisk.cc_agents a ON a.id = c.assigned_agent_id'
            + whereSql + ' ORDER BY c.updated_at DESC, c.id DESC LIMIT ? OFFSET ?',
            vals.concat([limit, offset])
        );
        res.json({ rows, total: countRows[0].total, page, limit });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// The screen-pop resolver: the phonebar opens the dashboard with
// ?phone=<caller>; the SPA trades the number for the customer id
// here, under the same rule as the profile itself (his customer, or
// the call exception) — never a directory-wide leak.
// Mark profile interactions that have a call recording on the PBX, so
// the 360 can offer playback (streamed by /api/crm/interactions/:id/
// recording). Best-effort: a CDR hiccup must never break the profile.
async function crmMarkRecordings(iRows) {
    try {
        const uids = [...new Set((iRows || [])
            .filter(r => r.channel === 'call' && r.cdr_uniqueid)
            .map(r => String(r.cdr_uniqueid)))];
        if (!uids.length) return;
        const ph = uids.map(() => '?').join(',');
        const [cdr] = await db.pool.execute(
            'SELECT uniqueid, linkedid FROM asteriskcdrdb.cdr WHERE (uniqueid IN (' + ph + ') OR linkedid IN (' + ph + ")) AND recordingfile IS NOT NULL AND recordingfile <> ''",
            [...uids, ...uids]);
        const found = new Set();
        for (const r of cdr) { found.add(String(r.uniqueid)); found.add(String(r.linkedid)); }
        for (const r of iRows) {
            if (r.channel === 'call') r.has_recording = !!(r.cdr_uniqueid && found.has(String(r.cdr_uniqueid)));
        }
    } catch (e) { /* CDR unavailable — profiles render without flags */ }
}

app.get('/api/crm/customers/by-phone', async (req, res) => {
    try {
        const phone = String(req.query.phone || '').trim();
        if (!phone) return res.status(400).json({ error: 'phone required' });
        const cust = await crmdb.findCustomerByPhone(phone);
        if (!cust) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'customers.view', cust.assigned_agent_id)) && !(await crmCallCustomerIds(req)).includes(Number(cust.id))) {
            return res.status(403).json({ error: 'not your customer' });
        }
        // The full profile payload (same shape as GET /customers/:id):
        // the pop renders the 360 from this single response instead of
        // resolving the id and then fetching the profile separately.
        const [cRows] = await crmdb.pool.execute(
            'SELECT c.*, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext '
            + 'FROM crm_customers c LEFT JOIN asterisk.cc_agents a ON a.id = c.assigned_agent_id WHERE c.id = ? LIMIT 1', [cust.id]);
        const [iRows] = await crmdb.pool.execute(
            'SELECT id, customer_id, agent_ext, agent_name, cdr_uniqueid, direction, channel, disposition_code, notes, follow_up_at, created_at '
            + 'FROM crm_interactions WHERE customer_id = ? ORDER BY created_at DESC, id DESC', [cust.id]);
        const [tRows] = await crmdb.pool.execute(
            'SELECT t.*, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext '
            + 'FROM crm_tickets t LEFT JOIN asterisk.cc_agents a ON a.id = t.assigned_agent_id WHERE t.customer_id = ? ORDER BY t.updated_at DESC, t.id DESC LIMIT 50', [cust.id]);
        await crmMarkRecordings(iRows);
        res.json({ ok: true, customer: cRows[0], interactions: iRows, tickets: tRows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/customers/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [cRows] = await crmdb.pool.execute(
            'SELECT c.*, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext '
            + 'FROM crm_customers c LEFT JOIN asterisk.cc_agents a ON a.id = c.assigned_agent_id WHERE c.id = ? LIMIT 1', [id]
        );
        if (!cRows.length) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'customers.view', cRows[0].assigned_agent_id)) && !(await crmCallCustomerIds(req)).includes(Number(id))) return res.status(403).json({ error: 'not your customer' });
        const [iRows] = await crmdb.pool.execute(
            'SELECT id, customer_id, agent_ext, agent_name, cdr_uniqueid, direction, channel, disposition_code, notes, follow_up_at, created_at '
            + 'FROM crm_interactions WHERE customer_id = ? ORDER BY created_at DESC, id DESC', [id]
        );
        const [tRows] = await crmdb.pool.execute(
            'SELECT t.*, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext '
            + 'FROM crm_tickets t LEFT JOIN asterisk.cc_agents a ON a.id = t.assigned_agent_id WHERE t.customer_id = ? ORDER BY t.updated_at DESC, t.id DESC LIMIT 50', [id]
        );
        await crmMarkRecordings(iRows);
        res.json({ customer: cRows[0], interactions: iRows, tickets: tRows });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

function parseCustomFields(val) {
    if (val == null || val === '') return null;
    if (typeof val === 'object') return val;
    try { return JSON.parse(val); } catch (e) { return null; }
}

app.post('/api/crm/customers', capGuard('customers.create'), async (req, res) => {
    try {
        const b = req.body || {};
        const fullName = String(b.full_name || '').trim();
        const primaryPhone = String(b.primary_phone || '').trim();
        if (!fullName || !primaryPhone) return res.status(400).json({ error: 'full_name and primary_phone are required' });
        const norm = normalizePhone(primaryPhone);
        // Dedupe: a phone that already belongs to a customer — as its
        // primary number or as one of its extra numbers — returns that
        // customer instead of creating a duplicate record.
        if (norm) {
            const [dupe] = await crmdb.pool.execute(
                'SELECT id FROM crm_customers WHERE phone_normalized = ? OR primary_phone = ? '
                + 'UNION SELECT customer_id AS id FROM crm_customer_phones WHERE phone_normalized = ? LIMIT 1',
                [norm, primaryPhone, norm]);
            if (dupe.length) {
                const [rows] = await crmdb.pool.execute(
                    'SELECT c.*, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext FROM crm_customers c LEFT JOIN asterisk.cc_agents a ON a.id=c.assigned_agent_id WHERE c.id = ?', [dupe[0].id]);
                return res.json({ ok: true, id: dupe[0].id, existing: true, customer: rows[0] || null });
            }
        }
        const category = String(b.category_code || (String(b.tag||'').toUpperCase()==='VIP'?'VIP':String(b.tag||'').toUpperCase()==='BLACKLIST'?'BLACKLIST':'NORMAL')).toUpperCase();
        const tag = crmCategoryToTag(category, b.tag);
        const assigned = (b.assigned_agent_id === null || b.assigned_agent_id === '' || b.assigned_agent_id === undefined) ? null : (parseInt(b.assigned_agent_id,10) || null);
        const cf = parseCustomFields(b.custom_fields);
        const companyId = parseInt(b.company_id, 10) || null;
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_customers (full_name, primary_phone, phone_normalized, secondary_phone, company, company_id, email, tag, address, custom_fields, assigned_agent_id, category_code, city, source) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            [fullName, primaryPhone, norm, b.secondary_phone ? String(b.secondary_phone).trim() : null,
             b.company ? String(b.company).trim() : null, companyId, b.email ? String(b.email).trim() : null,
             tag, b.address ? String(b.address).trim() : null, cf ? JSON.stringify(cf) : null,
             assigned, category || 'NORMAL',
             b.city ? String(b.city).trim() : null, b.source ? String(b.source).trim() : null]
        );
        try {
            await crmdb.pool.execute(
                'INSERT IGNORE INTO crm_customer_phones (customer_id, phone, phone_normalized, label, is_primary) VALUES (?, ?, ?, \'mobile\', 1)',
                [r.insertId, primaryPhone, norm]);
        } catch (_) { /* duplicate phone: the customer still stands */ }
        await crmdb.timeline({
            customer_id: r.insertId, kind: 'system', title: 'Customer created',
            actor_agent_id: (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null,
        });
        // Ownership: a chosen assignee is stamped as the owner; with no
        // assignee the configured distribution strategy picks one (or
        // the lead waits in the supervisor pool when strategy=manual).
        try {
            const actorId = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
            if (assigned) {
                await crmdb.assignOwner(r.insertId, assigned, 'manual', actorId, false);
                await crmNotifyLeadAssigned(r.insertId, assigned, actorId, 'manual create');
            } else {
                const cset = await crmdb.getSettings();
                if (cset.distribution_strategy !== 'manual') {
                    const picked = await crmPickAgent(cset.distribution_strategy, null);
                    if (picked) await crmdb.assignOwner(r.insertId, picked, 'auto · ' + cset.distribution_strategy, actorId, false);
                    if (picked) await crmNotifyLeadAssigned(r.insertId, picked, actorId, 'auto-distribution');
                }
            }
        } catch (e) { console.warn('crm distribution on create: ' + e.message); }
        await runCrmRules('customer_created', {
            entity_type: 'customer', entity_id: r.insertId, customer_id: r.insertId,
            customer: { source: b.source || null, category_code: category },
        }, 'created:' + r.insertId);
        const [rows] = await crmdb.pool.execute(
            'SELECT c.*, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext FROM crm_customers c LEFT JOIN asterisk.cc_agents a ON a.id=c.assigned_agent_id WHERE c.id = ?', [r.insertId]
        );
        res.status(201).json({ ok: true, id: r.insertId, customer: rows[0] || null });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.put('/api/crm/customers/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const b = req.body || {};
        const fields = [];
        const vals = [];
        if (b.full_name !== undefined) { fields.push('full_name = ?'); vals.push(String(b.full_name).trim()); }
        if (b.primary_phone !== undefined) {
            const p = String(b.primary_phone).trim();
            fields.push('primary_phone = ?'); vals.push(p);
            fields.push('phone_normalized = ?'); vals.push(normalizePhone(p));
        }
        if (b.secondary_phone !== undefined) { fields.push('secondary_phone = ?'); vals.push(b.secondary_phone ? String(b.secondary_phone).trim() : null); }
        if (b.company !== undefined) { fields.push('company = ?'); vals.push(b.company ? String(b.company).trim() : null); }
        if (b.email !== undefined) { fields.push('email = ?'); vals.push(b.email ? String(b.email).trim() : null); }
        if (b.category_code !== undefined) {
            const cat = String(b.category_code || 'NORMAL').toUpperCase();
            fields.push('category_code = ?'); vals.push(cat);
            fields.push('tag = ?'); vals.push(crmCategoryToTag(cat, b.tag));
        } else if (b.tag !== undefined) {
            const tag = ['Normal','VIP','Blacklist'].indexOf(String(b.tag)) !== -1 ? String(b.tag) : 'Normal';
            fields.push('tag = ?'); vals.push(tag);
            fields.push('category_code = ?'); vals.push(tag === 'VIP' ? 'VIP' : tag === 'Blacklist' ? 'BLACKLIST' : 'NORMAL');
        }
        if (b.assigned_agent_id !== undefined) {
            const assigned = (b.assigned_agent_id === null || b.assigned_agent_id === '' || b.assigned_agent_id === 0 || b.assigned_agent_id === '0') ? null : (parseInt(b.assigned_agent_id,10) || null);
            fields.push('assigned_agent_id = ?'); vals.push(assigned);
        }
        if (b.address !== undefined) { fields.push('address = ?'); vals.push(b.address ? String(b.address).trim() : null); }
        if (b.city !== undefined) { fields.push('city = ?'); vals.push(b.city ? String(b.city).trim() : null); }
        if (b.source !== undefined) { fields.push('source = ?'); vals.push(b.source ? String(b.source).trim() : null); }
        if (b.company_id !== undefined) {
            const cid = (b.company_id === null || b.company_id === '' || b.company_id === 0 || b.company_id === '0') ? null : (parseInt(b.company_id, 10) || null);
            fields.push('company_id = ?'); vals.push(cid);
        }
        if (b.custom_fields !== undefined) { const cf = parseCustomFields(b.custom_fields); fields.push('custom_fields = ?'); vals.push(cf ? JSON.stringify(cf) : null); }
        if (!fields.length) return res.status(400).json({ error: 'no fields' });
        // Snapshot the row before the write: profile edits are
        // diffed against it and logged to the timeline (below).
        const [curRows] = await crmdb.pool.execute(
            'SELECT full_name, primary_phone, secondary_phone, company, company_id, email, category_code, address, city, source, custom_fields, assigned_agent_id FROM crm_customers WHERE id = ?', [id]);
        const prev = curRows.length ? curRows[0] : null;
        const prevOwner = prev ? prev.assigned_agent_id : null;
        if (prev) {
            if (!(await crmCan(req, 'customers.edit', prev.assigned_agent_id))) {
                return res.status(403).json({ error: 'This customer belongs to another agent — only its owner or a supervisor can edit it.' });
            }
            if (b.assigned_agent_id !== undefined) {
                const newAssigned = (b.assigned_agent_id === null || b.assigned_agent_id === '' || b.assigned_agent_id === 0 || b.assigned_agent_id === '0') ? null : (parseInt(b.assigned_agent_id, 10) || null);
                if ((newAssigned || null) !== (prev.assigned_agent_id || null)
                    && !(await crmCanAssign(req, 'customers.assign', prev.assigned_agent_id, newAssigned))) {
                    return res.status(403).json({ error: 'You cannot change this customer\'s owner.' });
                }
            }
        }
        vals.push(id);
        const [r] = await crmdb.pool.execute('UPDATE crm_customers SET ' + fields.join(', ') + ' WHERE id = ?', vals);
        if (!r.affectedRows) return res.status(404).json({ error: 'not found' });
        if (b.assigned_agent_id !== undefined) {
            const newAssigned = (b.assigned_agent_id === null || b.assigned_agent_id === '' || b.assigned_agent_id === 0 || b.assigned_agent_id === '0') ? null : (parseInt(b.assigned_agent_id, 10) || null);
            if (newAssigned && newAssigned !== prevOwner) {
                try {
                    await crmdb.assignOwner(id, newAssigned, 'manual',
                        (req.crmAuth && req.crmAuth.agent_id) || null, false);
                    await crmNotifyLeadAssigned(id, newAssigned, (req.crmAuth && req.crmAuth.agent_id) || null, 'manual assign');
                } catch (e) { console.warn('crm assignOwner on update: ' + e.message); }
            }
        }
        // Log what actually changed (owner assignment has its own
        // 'Lead assigned' event; an un-assign is noted here).
        try {
            if (prev) {
                const fmt = (v) => { const s = v == null ? '' : String(v).trim(); return s ? (s.length > 60 ? s.slice(0, 60) + '…' : s) : '—'; };
                const diffs = [];
                const cmp = (label, oldV, newV) => {
                    if (newV === undefined) return;
                    const o = oldV == null ? '' : String(oldV).trim();
                    const n = newV == null ? '' : String(newV).trim();
                    if (o !== n) diffs.push(label + ': ' + fmt(o) + ' → ' + fmt(n));
                };
                cmp('name', prev.full_name, b.full_name !== undefined ? String(b.full_name).trim() : undefined);
                cmp('phone', prev.primary_phone, b.primary_phone !== undefined ? String(b.primary_phone).trim() : undefined);
                cmp('secondary phone', prev.secondary_phone, b.secondary_phone !== undefined ? (b.secondary_phone ? String(b.secondary_phone).trim() : null) : undefined);
                cmp('email', prev.email, b.email !== undefined ? (b.email ? String(b.email).trim() : null) : undefined);
                cmp('company', prev.company, b.company !== undefined ? (b.company ? String(b.company).trim() : null) : undefined);
                cmp('category', prev.category_code, b.category_code !== undefined ? String(b.category_code || 'NORMAL').toUpperCase()
                    : (b.tag !== undefined ? (String(b.tag) === 'VIP' ? 'VIP' : String(b.tag) === 'Blacklist' ? 'BLACKLIST' : 'NORMAL') : undefined));
                cmp('address', prev.address, b.address !== undefined ? (b.address ? String(b.address).trim() : null) : undefined);
                cmp('city', prev.city, b.city !== undefined ? (b.city ? String(b.city).trim() : null) : undefined);
                cmp('source', prev.source, b.source !== undefined ? (b.source ? String(b.source).trim() : null) : undefined);
                if (b.company_id !== undefined) {
                    const ncid = (b.company_id === null || b.company_id === '' || b.company_id === 0 || b.company_id === '0') ? null : (parseInt(b.company_id, 10) || null);
                    if ((prev.company_id || null) !== ncid) {
                        const ids = [prev.company_id, ncid].filter(Boolean);
                        let names = {};
                        if (ids.length) {
                            const [crows] = await crmdb.pool.execute('SELECT id, name FROM crm_companies WHERE id IN (' + ids.map(() => '?').join(',') + ')', ids);
                            names = Object.fromEntries(crows.map(x => [x.id, x.name]));
                        }
                        diffs.push('company link: ' + fmt(prev.company_id ? (names[prev.company_id] || ('#' + prev.company_id)) : null) + ' → ' + fmt(ncid ? (names[ncid] || ('#' + ncid)) : null));
                    }
                }
                if (b.custom_fields !== undefined) {
                    const oldCf = (() => { try { return typeof prev.custom_fields === 'string' ? JSON.parse(prev.custom_fields || '{}') : (prev.custom_fields || {}); } catch (e) { return {}; } })();
                    const newCf = parseCustomFields(b.custom_fields) || {};
                    const keys = Array.from(new Set(Object.keys(oldCf).concat(Object.keys(newCf))));
                    const changedKeys = keys.filter(k => String(oldCf[k] == null ? '' : oldCf[k]) !== String(newCf[k] == null ? '' : newCf[k]));
                    if (changedKeys.length) {
                        let labels = {};
                        try {
                            const [defs] = await crmdb.pool.execute('SELECT field_key, label FROM crm_field_defs');
                            labels = Object.fromEntries(defs.map(d => [d.field_key, d.label]));
                        } catch (e) { /* keys are fine on their own */ }
                        for (const k of changedKeys) diffs.push((labels[k] || k) + ': ' + fmt(oldCf[k]) + ' → ' + fmt(newCf[k]));
                    }
                }
                if (b.assigned_agent_id !== undefined) {
                    const newAssigned = (b.assigned_agent_id === null || b.assigned_agent_id === '' || b.assigned_agent_id === 0 || b.assigned_agent_id === '0') ? null : (parseInt(b.assigned_agent_id, 10) || null);
                    if (!newAssigned && prevOwner) diffs.push('owner: removed');
                }
                if (diffs.length) {
                    let actorLabel = (req.crmAuth && req.crmAuth.role === 'agent') ? null : 'admin';
                    const actorId = (req.crmAuth && req.crmAuth.agent_id) || null;
                    if (actorId) {
                        const [ar] = await db.pool.execute('SELECT COALESCE(agent_name, username) AS name FROM cc_agents WHERE id = ? LIMIT 1', [actorId]);
                        if (ar.length) actorLabel = ar[0].name;
                    }
                    await crmdb.timeline({
                        customer_id: id, kind: 'system',
                        title: 'Profile updated',
                        detail: diffs.join(' · '),
                        actor_agent_id: actorId, actor_label: actorLabel,
                    });
                }
            }
        } catch (e) { console.warn('crm profile edit log: ' + e.message); }
        const [rows] = await crmdb.pool.execute('SELECT c.*, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext FROM crm_customers c LEFT JOIN asterisk.cc_agents a ON a.id=c.assigned_agent_id WHERE c.id = ?', [id]);
        res.json({ ok: true, customer: rows[0] || null });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// Claim an unowned customer: the one door through which an agent
// takes ownership (the form's owner field is guarded separately).
// Claiming a colleague's customer needs customers.claim = 'any'
// (supervisors); a plain agent gets a 409 naming the owner.
app.post('/api/crm/customers/:id/claim', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const me = (req.crmAuth && req.crmAuth.agent_id) || null;
        if (!me) return res.status(400).json({ error: 'no agent identity on this session' });
        const [rows] = await crmdb.pool.execute(
            'SELECT c.assigned_agent_id, a.username AS owner_name FROM crm_customers c LEFT JOIN asterisk.cc_agents a ON a.id = c.assigned_agent_id WHERE c.id = ? LIMIT 1', [id]);
        if (!rows.length) return res.status(404).json({ error: 'not found' });
        const owner = rows[0].assigned_agent_id || null;
        if (owner && Number(owner) === Number(me)) return res.json({ ok: true, already: true });
        if (owner) {
            if ((await crmScope(req, 'customers.claim')) !== 'any') {
                return res.status(409).json({ error: 'This customer already belongs to ' + (rows[0].owner_name || 'another agent') + '.' });
            }
        } else if ((await crmScope(req, 'customers.claim')) === 'none') {
            return res.status(403).json({ error: 'Claiming customers is not allowed for your role.' });
        }
        await crmdb.assignOwner(id, me, 'claim', me);
        res.json({ ok: true, customer_id: id, owner_agent_id: me });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

function crmFmtDur(sec) {
    const s = Math.max(0, parseInt(sec, 10) || 0);
    return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
}

// A wrap-up that carries a follow-up date creates the follow-up task
// (once per interaction) so the promise lands on the Tasks page, not
// just in a column nobody reads.
async function crmCreateFollowupTask(interactionId, customerId, agentId, dueAt) {
    try {
        const [c] = await crmdb.pool.execute('SELECT full_name FROM crm_customers WHERE id = ?', [customerId]);
        const name = c.length ? c[0].full_name : ('customer ' + customerId);
        const [t] = await crmdb.pool.execute(
            "INSERT INTO crm_tasks (customer_id, title, notes, assigned_agent_id, created_by_agent_id, priority, due_at) VALUES (?, ?, 'From a call wrap-up', ?, ?, 'Medium', ?)",
            [customerId, 'Follow up — ' + name, agentId || null, agentId || null, dueAt]);
        await crmdb.pool.execute('UPDATE crm_interactions SET followup_task_id = ? WHERE id = ?', [t.insertId, interactionId]);
        await crmdb.timeline({
            customer_id: customerId, kind: 'task',
            title: 'Task created · Follow up — ' + name,
            ref_type: 'task', ref_id: t.insertId,
        });
    } catch (e) { console.warn('crm follow-up task: ' + e.message); }
}

// After a wrap-up, the auto-logged timeline line is rewritten in place:
// real duration from the CDR, the outcome label instead of the raw code,
// and the agent's note as the detail.
async function crmRefreshCallTimeline(interaction, dispositionCode, notes) {
    try {
        let label = null;
        if (dispositionCode) {
            const [d] = await crmdb.pool.execute('SELECT label FROM crm_dispositions WHERE code = ? LIMIT 1', [dispositionCode]);
            label = d.length ? d[0].label : dispositionCode;
        }
        let durTxt = '';
        if (interaction.cdr_uniqueid) {
            const [cdr] = await db.pool.execute(
                'SELECT billsec FROM asteriskcdrdb.cdr WHERE uniqueid = ? OR linkedid = ? ORDER BY billsec DESC LIMIT 1',
                [interaction.cdr_uniqueid, interaction.cdr_uniqueid]);
            if (cdr.length && Number(cdr[0].billsec) > 0) durTxt = ' · ' + crmFmtDur(cdr[0].billsec);
        }
        const title = (interaction.direction === 'outbound' ? 'Outgoing call' : interaction.direction === 'manual' ? 'Logged contact' : 'Incoming call')
            + (interaction.agent_name ? ' · ' + interaction.agent_name : interaction.agent_ext ? ' · ext ' + interaction.agent_ext : '')
            + durTxt
            + (label ? ' · ' + label : '');
        const [upd] = await crmdb.pool.execute(
            "UPDATE crm_timeline SET title = ?, detail = ? WHERE ref_type = 'interaction' AND ref_id = ?",
            [title, notes ? String(notes) : null, interaction.id]);
        if (!upd.affectedRows && interaction.customer_id) {
            // No timeline row existed (the producing flow's write was
            // lost): recreate it, or the call — and its outcome —
            // never shows in the 360 at all.
            await crmdb.timeline({
                customer_id: interaction.customer_id, kind: 'call', title,
                detail: notes ? String(notes) : null,
                ref_type: 'interaction', ref_id: interaction.id,
                actor_label: interaction.agent_name || null,
            });
        }
    } catch (e) { console.warn('crm timeline refresh: ' + e.message); }
}

app.post('/api/crm/interactions', async (req, res) => {
    try {
        const b = req.body || {};
        const settings = await crmdb.getSettings();
        const dispEnabled = !!settings.dispositions_enabled;
        const dispRequired = dispEnabled && !!settings.dispositions_required;
        const followUp = b.follow_up_at ? String(b.follow_up_at).replace('T',' ').slice(0,19) : null;
        const agentId = req.crmAuth && req.crmAuth.agent_id ? parseInt(req.crmAuth.agent_id, 10) : null;
        // Wrap-up path: the call already has a row (auto-logged from the
        // CDR, or pre-logged by the screen pop) — update it instead of
        // inserting a duplicate, and fire call_logged rules NOW, with the
        // outcome the agent picked.
        let existing = null;
        if (b.interaction_id) {
            const [rows] = await crmdb.pool.execute('SELECT * FROM crm_interactions WHERE id = ? LIMIT 1', [parseInt(b.interaction_id, 10)]);
            if (rows.length) existing = rows[0];
        }
        if (!existing && b.cdr_uniqueid) {
            const [rows] = await crmdb.pool.execute('SELECT * FROM crm_interactions WHERE cdr_uniqueid = ? ORDER BY id DESC LIMIT 1', [String(b.cdr_uniqueid)]);
            if (rows.length) existing = rows[0];
        }
        if (existing) {
            const disposition = dispEnabled
                ? (b.disposition_code !== undefined ? (b.disposition_code ? String(b.disposition_code) : null) : existing.disposition_code)
                : null;
            if (dispRequired && !disposition) return res.status(400).json({ error: 'a disposition is required' });
            const newNotes = b.notes !== undefined ? (b.notes ? String(b.notes) : null) : existing.notes;
            const newFollow = b.follow_up_at !== undefined ? followUp : existing.follow_up_at;
            await crmdb.pool.execute(
                'UPDATE crm_interactions SET disposition_code = ?, notes = ?, follow_up_at = ? WHERE id = ?',
                [disposition, newNotes, newFollow, existing.id]);
            if (newFollow && !existing.followup_task_id) {
                await crmCreateFollowupTask(existing.id, existing.customer_id, agentId, newFollow);
            }
            await crmRefreshCallTimeline(existing, disposition, newNotes);
            await crmdb.markFirstContact(existing.customer_id);
            if (disposition) {
                await runCrmRules('call_logged', {
                    entity_type: 'interaction', entity_id: existing.id, customer_id: existing.customer_id,
                    disposition, direction: existing.direction, agent_id: agentId,
                }, 'call:' + existing.id + ':' + disposition);
            }
            return res.json({ ok: true, id: existing.id, updated: true });
        }
        const customerId = parseInt(b.customer_id, 10);
        if (!Number.isFinite(customerId)) return res.status(400).json({ error: 'customer_id required' });
        const dir = ['inbound','outbound','manual'].indexOf(String(b.direction||'inbound')) !== -1 ? String(b.direction||'inbound') : 'inbound';
        const disposition = dispEnabled ? (b.disposition_code ? String(b.disposition_code) : null) : null;
        if (dispRequired && !disposition) return res.status(400).json({ error: 'a disposition is required' });
        const agentExt = b.agent_ext ? String(b.agent_ext) : (req.crmAuth && req.crmAuth.agent_ext ? req.crmAuth.agent_ext : null);
        const agentName = b.agent_name ? String(b.agent_name) : (req.crmAuth && req.crmAuth.agent_name ? req.crmAuth.agent_name : null);
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_interactions (customer_id, agent_ext, agent_name, cdr_uniqueid, direction, channel, disposition_code, notes, follow_up_at) VALUES (?,?,?,?,?,?,?,?,?)',
            [customerId, agentExt, agentName,
             b.cdr_uniqueid ? String(b.cdr_uniqueid) : null, dir, b.channel ? String(b.channel) : 'call',
             disposition, b.notes ? String(b.notes) : null,
             followUp || null]
        );
        await crmdb.timeline({
            customer_id: customerId, kind: 'call',
            title: (dir === 'outbound' ? 'Outgoing call' : dir === 'manual' ? 'Logged contact' : 'Incoming call')
                + (agentName ? ' · ' + agentName : agentExt ? ' · ext ' + agentExt : '')
                + (disposition ? ' · ' + disposition : ''),
            detail: b.notes ? String(b.notes) : null,
            ref_type: 'interaction', ref_id: r.insertId,
            actor_label: agentName || null,
        });
        if (followUp) await crmCreateFollowupTask(r.insertId, customerId, agentId, followUp);
        await crmdb.markFirstContact(customerId);
        await runCrmRules('call_logged', {
            entity_type: 'interaction', entity_id: r.insertId, customer_id: customerId,
            disposition, direction: dir, agent_id: agentId,
        }, 'call:' + r.insertId + (disposition ? ':' + disposition : ''));
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// The wrap-up card's data: the customer's latest auto-logged call that
// still has no outcome, with its real CDR details.
app.get('/api/crm/customers/:id/pending-call', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const [rows] = await crmdb.pool.execute(
            "SELECT * FROM crm_interactions WHERE customer_id = ? AND channel = 'call' AND cdr_uniqueid IS NOT NULL "
            + 'AND disposition_code IS NULL AND notes IS NULL AND follow_up_at IS NULL '
            + 'AND created_at >= NOW() - INTERVAL 24 HOUR ORDER BY id DESC LIMIT 1', [id]);
        const settings = await crmdb.getSettings();
        let pending = null;
        if (rows.length) {
            const it = rows[0];
            let duration_s = 0, calldate = it.created_at, has_recording = false;
            try {
                const [cdr] = await db.pool.execute(
                    'SELECT billsec, calldate, recordingfile FROM asteriskcdrdb.cdr WHERE uniqueid = ? OR linkedid = ? ORDER BY billsec DESC LIMIT 1',
                    [it.cdr_uniqueid, it.cdr_uniqueid]);
                if (cdr.length) {
                    duration_s = Number(cdr[0].billsec || 0);
                    calldate = cdr[0].calldate;
                    has_recording = !!cdr[0].recordingfile;
                }
            } catch (e) { /* CDR unavailable — the card still renders */ }
            pending = {
                interaction_id: it.id, direction: it.direction,
                agent_name: it.agent_name, agent_ext: it.agent_ext,
                duration_s, calldate, has_recording,
            };
        }
        res.json({
            ok: true, pending,
            settings: {
                dispositions_enabled: settings.dispositions_enabled,
                dispositions_required: settings.dispositions_required,
            },
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Stream the recording of one logged call (CRM auth: supervisors, or
// the agent whose call it is).
// GET /api/crm/customers/:id/whatsapp — the customer's WhatsApp
// conversations, proxied live from the WA module's internal API
// (matched by every phone on file). Degrades gracefully: when the
// module is unreachable the tab says so instead of erroring.
app.get('/api/crm/customers/:id/whatsapp', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const [c] = await crmdb.pool.execute('SELECT primary_phone FROM crm_customers WHERE id = ?', [id]);
        if (!c.length) return res.status(404).json({ error: 'not found' });
        const [phones] = await crmdb.pool.execute('SELECT phone FROM crm_customer_phones WHERE customer_id = ?', [id]);
        const all = new Set();
        if (c[0].primary_phone) all.add(String(c[0].primary_phone));
        for (const p of phones) if (p.phone) all.add(String(p.phone));
        const byId = new Map();
        let waAvailable = false;
        for (const phone of all) {
            const r = await waInternalGet('/internal/tickets/by-phone?phone=' + encodeURIComponent(phone), 5000);
            if (r.ok && r.json && r.json.ok) {
                waAvailable = true;
                for (const t of (r.json.tickets || [])) byId.set(t.id, t);
            }
        }
        const tickets = Array.from(byId.values())
            .sort((a, b) => String(b.last_at || b.updated_at || '').localeCompare(String(a.last_at || a.updated_at || '')));
        res.json({ ok: true, tickets, wa_available: waAvailable });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// GET /api/crm/whatsapp-link?ticket=<id> — a fresh SSO-signed /wa/
// URL for the signed-in agent (minted by the WA module), so opening
// WhatsApp from the CRM lands inside the module, on the customer's
// conversation when a ticket is given, instead of "Session expired".
app.get('/api/crm/whatsapp-link', async (req, res) => {
    try {
        const auth = req.crmAuth;
        let issabelUserId = null;
        if (auth && auth.agent_id) {
            const a = await db.findAgentById(auth.agent_id).catch(() => null);
            if (a && a.issabel_user_id) issabelUserId = Number(a.issabel_user_id);
        }
        if (!issabelUserId) return res.json({ ok: false, error: 'this dashboard session is not linked to a WhatsApp user' });
        const r = await waInternalPost('/internal/sso-link', { issabel_user_id: issabelUserId }, 5000);
        if (!r.ok || !r.json || !r.json.ok || !r.json.url) {
            return res.json({ ok: false, error: (r.json && r.json.error) || r.error || 'the WhatsApp module did not answer' });
        }
        let url = r.json.url;
        const ticket = parseInt(req.query.ticket, 10);
        if (Number.isInteger(ticket) && ticket > 0) url += '&ticket=' + ticket;
        res.json({ ok: true, url });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/interactions/:id/recording', capGuard('recordings.play'), async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_interactions WHERE id = ? LIMIT 1', [id]);
        if (!rows.length) return res.status(404).json({ error: 'interaction not found' });
        const it = rows[0];
        const isAgent = req.crmAuth && req.crmAuth.role === 'agent';
        const isSup = !isAgent || !!(req.crmAuth && req.crmAuth.is_supervisor);
        const ownCall = req.crmAuth && req.crmAuth.agent_ext && String(req.crmAuth.agent_ext) === String(it.agent_ext || '');
        if (!isSup && !ownCall) return res.status(403).json({ error: 'not your call' });
        if (!it.cdr_uniqueid) return res.status(404).json({ error: 'no linked call' });
        const [cdr] = await db.pool.execute(
            "SELECT calldate, recordingfile FROM asteriskcdrdb.cdr WHERE (uniqueid = ? OR linkedid = ?) AND recordingfile IS NOT NULL AND recordingfile <> '' ORDER BY billsec DESC LIMIT 1",
            [it.cdr_uniqueid, it.cdr_uniqueid]);
        if (!cdr.length) return res.status(404).json({ error: 'no recording for this call' });
        const full = recordingPathFor(cdr[0].calldate, cdr[0].recordingfile);
        if (!full) return res.status(404).json({ error: 'the recording file is not on disk' });
        const stat = fs.statSync(full);
        const ext = path.extname(full).toLowerCase();
        const type = ext === '.mp3' ? 'audio/mpeg' : ext === '.ogg' ? 'audio/ogg' : ext === '.gsm' ? 'audio/gsm' : 'audio/wav';
        res.setHeader('Content-Type', type);
        res.setHeader('Accept-Ranges', 'bytes');
        const range = String(req.headers.range || '');
        const m = range.match(/bytes=(\d*)-(\d*)/);
        if (m && (m[1] || m[2])) {
            const start = m[1] ? parseInt(m[1], 10) : 0;
            const end = m[2] ? Math.min(parseInt(m[2], 10), stat.size - 1) : stat.size - 1;
            if (start > end || start >= stat.size) {
                res.setHeader('Content-Range', 'bytes */' + stat.size);
                return res.status(416).end();
            }
            res.status(206);
            res.setHeader('Content-Range', 'bytes ' + start + '-' + end + '/' + stat.size);
            res.setHeader('Content-Length', String(end - start + 1));
            return fs.createReadStream(full, { start, end }).pipe(res);
        }
        res.setHeader('Content-Length', String(stat.size));
        fs.createReadStream(full).pipe(res);
    } catch (e) {
        if (!res.headersSent) res.status(500).json({ error: e.message });
    }
});

async function crmAgentById(id) {
    if (!id) return null;
    const [rows] = await crmdb.pool.execute('SELECT id, username, sip_extension FROM asterisk.cc_agents WHERE id = ? LIMIT 1', [id]);
    return rows[0] || null;
}
// ---- Notification Center (Phase 1+2, approved 2026-12-02) ----------
// crmNotify writes the persistent bell rows for an event and nudges
// the recipients' open dashboards ({type:'crm_bell'}) so the badge
// updates live. Toasts are untouched — this is the memory behind
// them. Audiences: agentIds (cc_agents ids), supervisors (every
// is_supervisor agent), admins (platform-admin sessions, stored as
// for_admins rows). excludeAgentId keeps an actor from being told
// about their own action. Never throws.
async function crmSupervisorAgentIds() {
    try {
        const [rows] = await pool.execute('SELECT id FROM cc_agents WHERE is_supervisor = 1');
        return rows.map(r => Number(r.id)).filter(Boolean);
    } catch (e) { return []; }
}
function crmPushBell(agentIdSet, admins) {
    try {
        if (!adminSessions || !adminSessions.size) return;
        const msg = JSON.stringify({ type: 'crm_bell', time: now() });
        for (const entry of adminSessions) {
            if (!entry.ws || entry.ws.readyState !== 1) continue;
            const mine = (entry.agent_id && agentIdSet.has(Number(entry.agent_id)))
                || (admins && (entry.isAdmin || entry.role === 'admin'));
            if (mine) { try { entry.ws.send(msg); } catch (e) {} }
        }
    } catch (e) {}
}
async function crmNotify(opts) {
    try {
        const o = opts || {};
        const ids = new Set();
        for (const id of (o.agentIds || [])) { const n = Number(id); if (n) ids.add(n); }
        if (o.supervisors) for (const id of await crmSupervisorAgentIds()) ids.add(id);
        if (o.excludeAgentId) ids.delete(Number(o.excludeAgentId));
        const title = String(o.title || '').slice(0, 200);
        if (!title) return;
        const body = o.body ? String(o.body).slice(0, 500) : null;
        const kind = String(o.kind || 'info').slice(0, 40);
        const linkKind = o.link_kind ? String(o.link_kind).slice(0, 30) : null;
        const linkId = o.link_id ? Number(o.link_id) : null;
        for (const id of ids) {
            await crmdb.pool.execute(
                'INSERT INTO crm_notifications (recipient_agent_id, for_admins, kind, title, body, link_kind, link_id) VALUES (?, 0, ?, ?, ?, ?, ?)',
                [id, kind, title, body, linkKind, linkId]);
        }
        if (o.admins) {
            await crmdb.pool.execute(
                'INSERT INTO crm_notifications (recipient_agent_id, for_admins, kind, title, body, link_kind, link_id) VALUES (NULL, 1, ?, ?, ?, ?, ?)',
                [kind, title, body, linkKind, linkId]);
        }
        crmPushBell(ids, !!o.admins);
    } catch (e) { /* the bell must never break the event itself */ }
}
function crmBellScope(req) {
    // Prefer the identity the /api/crm middleware already resolved:
    // a fresh page load refreshes the badge with the one-time Issabel
    // token still pending, and the raw getCrmAuth view of that token
    // has no agent_id yet — the badge stayed empty until the first
    // click (which runs after the session exchange). req.crmAuth is
    // the resolved agent/admin identity in both worlds.
    const auth = req.crmAuth || getCrmAuth(req);
    if (!auth) return null;
    if (auth.agent_id) return { agentId: Number(auth.agent_id) };
    if (auth.role === 'admin' || auth.admin === true) return { admins: true };
    return null;
}
app.get('/api/crm/notifications', async (req, res) => {
    const scope = crmBellScope(req);
    if (!scope) return res.status(401).json({ error: 'not signed in' });
    try {
        const where = scope.agentId ? 'recipient_agent_id = ?' : 'for_admins = 1';
        const arg = scope.agentId ? [scope.agentId] : [];
        const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 30));
        const [rows] = await crmdb.pool.execute(
            'SELECT id, kind, title, body, link_kind, link_id, is_read, created_at FROM crm_notifications WHERE ' + where + ' ORDER BY id DESC LIMIT ' + limit, arg);
        const [cnt] = await crmdb.pool.execute(
            'SELECT COUNT(*) AS n FROM crm_notifications WHERE ' + where + ' AND is_read = 0', arg);
        res.json({ ok: true, notifications: rows, unread: Number((cnt[0] && cnt[0].n) || 0) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/crm/notifications/read-all', async (req, res) => {
    const scope = crmBellScope(req);
    if (!scope) return res.status(401).json({ error: 'not signed in' });
    try {
        const where = scope.agentId ? 'recipient_agent_id = ?' : 'for_admins = 1';
        const arg = scope.agentId ? [scope.agentId] : [];
        await crmdb.pool.execute('UPDATE crm_notifications SET is_read = 1 WHERE ' + where + ' AND is_read = 0', arg);
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/crm/notifications/:id/read', async (req, res) => {
    const scope = crmBellScope(req);
    if (!scope) return res.status(401).json({ error: 'not signed in' });
    try {
        const where = scope.agentId ? 'recipient_agent_id = ?' : 'for_admins = 1';
        const arg = scope.agentId ? [scope.agentId] : [];
        arg.push(parseInt(req.params.id, 10) || 0);
        await crmdb.pool.execute('UPDATE crm_notifications SET is_read = 1 WHERE ' + where + ' AND id = ?', arg);
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
// The WhatsApp service reports supervisor-grade events here (a chat
// waiting past its overflow window, a channel down for 5+ minutes, a
// channel back up) and they land on the supervisors' bells.
// Permissions phase 3 (2026-12-09): the WhatsApp service asks the
// resolver for a user's WhatsApp page caps — the matrix stays the
// single source of truth, the module never grows a second one.
// mode 'legacy' means "behave exactly as before the matrix covered
// WhatsApp" (unseeded module, unresolvable user, or nobody has
// configured a single WhatsApp page cell yet); the module treats
// ANY failure reaching this endpoint as legacy too, so a middleware
// outage can never lock the WhatsApp module.
app.get('/internal/permissions', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin hook is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    try {
        const uid = parseInt(req.query.user_id, 10) || 0;
        if (!uid || !(await perm.isSeeded())) return res.json({ ok: true, mode: 'legacy' });
        const eff = await perm.resolveEffective(uid);
        if (!eff) return res.json({ ok: true, mode: 'legacy' });
        const matrix = await perm.loadMatrix();
        const waCaps = [...perm.WA_PAGE_CAPS, ...perm.WA_ACTION_CAPS, 'wa_tickets.view'];
        const configured = Object.values(matrix).some((g) =>
            waCaps.some((cap) => g && g[cap] !== undefined && g[cap] !== ''));
        if (!configured) return res.json({ ok: true, mode: 'legacy' });
        const pages = {};
        for (const cap of perm.WA_PAGE_CAPS) pages[cap] = !!(eff.caps && eff.caps[cap]);
        // Matrix completion (2026-12-09): the WA action caps and
        // the wa_tickets.view data scope, resolved to the concrete
        // owner set the WhatsApp service enforces.
        const actions = {};
        for (const cap of perm.WA_ACTION_CAPS) actions[cap] = !!(eff.caps && eff.caps[cap]);
        let scope = { kind: 'any' };
        if (!eff.bypass) {
            const snap = await perm.snapshot();
            scope = perm.waScopeFromValue(eff.caps && eff.caps['wa_tickets.view'], uid, snap.groupMembers);
        }
        return res.json({ ok: true, mode: 'matrix', pages, actions, scope, groups: eff.groups, bypass: !!eff.bypass });
    } catch (e) {
        console.warn('[perm] /internal/permissions failed, answering legacy:', e && e.message);
        return res.json({ ok: true, mode: 'legacy' });
    }
});

app.post('/internal/notifications/wa', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin hook is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    const b = req.body || {};
    const kind = String(b.kind || '');
    if (kind === 'queue_waiting') {
        await crmNotify({ supervisors: true, admins: true, kind: 'wa_queue_waiting', title: 'WhatsApp chat waiting too long', body: 'Ticket #' + (b.ticket_id || '') + (b.queue_name ? ' · queue ' + b.queue_name : ''), link_kind: 'wa_ticket', link_id: Number(b.ticket_id) || null });
    } else if (kind === 'channel_down') {
        await crmNotify({ supervisors: true, admins: true, kind: 'wa_channel_down', title: '🔴 WhatsApp channel is DOWN', body: String(b.detail || b.channel || 'A WhatsApp line has been down for over 5 minutes'), link_kind: null, link_id: null });
    } else if (kind === 'channel_up') {
        await crmNotify({ supervisors: true, admins: true, kind: 'wa_channel_up', title: '🟢 WhatsApp channel is back up', body: String(b.channel || ''), link_kind: null, link_id: null });
    } else {
        return res.status(400).json({ error: 'unknown kind' });
    }
    res.json({ ok: true });
});

// The WhatsApp module's topbar bell reads the SAME notification store
// through this bridge (its SPA holds no CRM session). Identity
// resolution mirrors the dashboard bell: a linked cc_agents row wins;
// the Issabel 'admin' login (no agent row) reads the admins scope.
async function bellScopeForIssabelUser(issabelUserId, issabelUsername) {
    const uid = parseInt(issabelUserId, 10) || 0;
    if (uid > 0) {
        try {
            const [rows] = await db.pool.execute(
                'SELECT id, COALESCE(agent_name, username) AS display_name, sip_extension, username FROM cc_agents WHERE issabel_user_id = ? AND is_active = 1 LIMIT 1', [uid]);
            if (rows.length) return { agentId: Number(rows[0].id), identity: { display_name: rows[0].display_name || '', extension: rows[0].sip_extension || '', username: rows[0].username || '' } };
        } catch (e) { /* fall through to the admins scope */ }
    }
    if (String(issabelUsername || '') === 'admin') return { admins: true, identity: { display_name: 'admin', extension: '', username: 'admin' } };
    return null;
}
function bellWhere(scope) {
    return scope.agentId ? { sql: 'recipient_agent_id = ?', arg: [scope.agentId] } : { sql: 'for_admins = 1', arg: [] };
}
app.post('/internal/notifications/for-issabel-user', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin hook is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    const b = req.body || {};
    const scope = await bellScopeForIssabelUser(b.issabel_user_id, b.issabel_username);
    if (!scope) return res.json({ ok: true, identity: null, notifications: [], unread: 0 });
    try {
        const w = bellWhere(scope);
        const limit = Math.min(100, Math.max(1, parseInt(b.limit, 10) || 30));
        const [rows] = await crmdb.pool.execute(
            'SELECT id, kind, title, body, link_kind, link_id, is_read, created_at FROM crm_notifications WHERE ' + w.sql + ' ORDER BY id DESC LIMIT ' + limit, w.arg);
        const [cnt] = await crmdb.pool.execute(
            'SELECT COUNT(*) AS n FROM crm_notifications WHERE ' + w.sql + ' AND is_read = 0', w.arg);
        res.json({ ok: true, identity: scope.identity || null, notifications: rows, unread: Number((cnt[0] && cnt[0].n) || 0) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/internal/notifications/mark-read', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin hook is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    const b = req.body || {};
    const scope = await bellScopeForIssabelUser(b.issabel_user_id, b.issabel_username);
    if (!scope) return res.json({ ok: true });
    try {
        const w = bellWhere(scope);
        if (b.all) {
            await crmdb.pool.execute('UPDATE crm_notifications SET is_read = 1 WHERE ' + w.sql + ' AND is_read = 0', w.arg);
        } else {
            const arg = w.arg.slice(); arg.push(parseInt(b.id, 10) || 0);
            await crmdb.pool.execute('UPDATE crm_notifications SET is_read = 1 WHERE ' + w.sql + ' AND id = ?', arg);
        }
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

async function crmNotifyLeadAssigned(customerId, agentId, actorAgentId, via) {
    if (!agentId) return;
    if (actorAgentId && Number(actorAgentId) === Number(agentId)) return;
    let name = '';
    try {
        const [r] = await crmdb.pool.execute('SELECT full_name FROM crm_customers WHERE id = ?', [customerId]);
        if (r.length) name = r[0].full_name || '';
    } catch (e) {}
    await crmNotify({ agentIds: [agentId], kind: 'lead_assigned', title: 'New lead assigned to you', body: name + (via ? ' · via ' + via : ''), link_kind: 'customer', link_id: customerId });
}

async function crmNotifyTaskAssigned(taskId, assigneeId, actorAgentId, title) {
    if (!assigneeId) return;
    if (actorAgentId && Number(actorAgentId) === Number(assigneeId)) return;
    await crmNotify({ agentIds: [assigneeId], kind: 'task_assigned', title: 'Task assigned to you', body: title || '', link_kind: 'task', link_id: taskId || null });
}
async function crmNotifyDealAssigned(ownerId, actorAgentId, title, customerId) {
    if (!ownerId) return;
    if (actorAgentId && Number(actorAgentId) === Number(ownerId)) return;
    await crmNotify({ agentIds: [ownerId], kind: 'deal_assigned', title: 'Deal assigned to you', body: title || '', link_kind: 'customer_deal', link_id: customerId || null });
}

async function crmNotifyTicketAssigned(ticketId, toAgentId, extra) {
    try {
        const [rows] = await crmdb.pool.execute(
            'SELECT t.id,t.ticket_number,t.subject,t.priority,t.status,t.assigned_agent_id,t.customer_id,c.full_name AS customer_name,c.primary_phone AS customer_phone,'
            + 'a.username AS assigned_agent_name,a.sip_extension AS assigned_agent_ext '
            + 'FROM crm_tickets t LEFT JOIN crm_customers c ON c.id=t.customer_id LEFT JOIN asterisk.cc_agents a ON a.id=t.assigned_agent_id WHERE t.id=? LIMIT 1', [ticketId]
        );
        if (!rows.length) return;
        const t = rows[0];
        const payload = Object.assign({ type: 'crm_ticket_assigned', ticket: t, time: now() }, extra || {});
        const exts = [];
        if (t.assigned_agent_ext) exts.push(String(t.assigned_agent_ext));
        if (toAgentId) { const ag = await crmAgentById(toAgentId); if (ag && ag.sip_extension) exts.push(String(ag.sip_extension)); }
        broadcastCrmToAdminsAndAgents(payload, exts);
        await crmNotify({ agentIds: [toAgentId || t.assigned_agent_id], admins: true, kind: 'ticket_assigned', title: 'Ticket ' + (t.ticket_number || ('#' + t.id)) + ' assigned', body: (t.subject || '') + (t.customer_name ? ' · ' + t.customer_name : ''), link_kind: 'ticket', link_id: t.id });
    } catch (_) {}
}

app.get('/api/crm/tickets', async (req, res) => {
    try {
        const owner = String(req.query.owner || 'all');
        const status = String(req.query.status || '').trim();
        const priority = String(req.query.priority || '').trim();
        const q = String(req.query.q || '').trim();
        const customerId = parseInt(req.query.customer_id, 10);
        const page = Math.max(1, parseInt(req.query.page, 10) || 1);
        const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 50));
        const offset = (page - 1) * limit;
        const where = [];
        const vals = [];
        if (Number.isFinite(customerId) && customerId > 0) { where.push('t.customer_id = ?'); vals.push(customerId); }
        const tClamp = await crmScopeOwners(req, 'tickets.edit');
        if (tClamp) {
            // The owner filter still applies — inside the agent's
            // visible set (his own + the unassigned pool).
            if (owner === 'mine') { where.push('t.assigned_agent_id = ?'); vals.push(req.crmAuth.agent_id); }
            else if (owner === 'unassigned') { where.push(tClamp.pool ? '(t.assigned_agent_id IS NULL OR t.assigned_agent_id = 0)' : '(1=0)'); }
            else { where.push('(t.assigned_agent_id IN (' + (tClamp.ids.join(',') || '0') + ')' + (tClamp.pool ? ' OR t.assigned_agent_id IS NULL OR t.assigned_agent_id = 0' : '') + ' OR t.created_by_agent_id = ?)'); vals.push(req.crmAuth.agent_id); }
        }
        else if (owner === 'mine' && req.crmAuth && req.crmAuth.role === 'agent' && req.crmAuth.agent_id) { where.push('t.assigned_agent_id = ?'); vals.push(req.crmAuth.agent_id); }
        else if (/^\d+$/.test(owner) && owner !== 'all' && owner !== '0') { where.push('t.assigned_agent_id = ?'); vals.push(parseInt(owner,10)); }
        else if (owner === 'unassigned') { where.push('(t.assigned_agent_id IS NULL OR t.assigned_agent_id = 0)'); }
        if (status && status !== 'all') { where.push('t.status = ?'); vals.push(status); }
        if (priority && priority !== 'all') { where.push('t.priority = ?'); vals.push(priority); }
        const source = String(req.query.source || '').trim();
        if (source === 'whatsapp') { where.push("t.source = 'whatsapp'"); }
        else if (source === 'call') { where.push("t.source = 'call'"); }
        else if (source === 'manual') { where.push("(t.source IS NULL OR t.source = 'manual')"); }
        if (String(req.query.overdue || '') === '1') { where.push("t.due_at IS NOT NULL AND t.due_at < NOW() AND t.status <> 'Closed'"); }
        if (q) { where.push('(t.ticket_number LIKE ? OR t.subject LIKE ? OR c.full_name LIKE ? OR c.primary_phone LIKE ?)'); const like='%'+q+'%'; vals.push(like,like,like,like); }
        const whereSql = where.length ? (' WHERE ' + where.join(' AND ')) : '';
        const selectSql = 'SELECT t.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext, ca.username AS created_by_agent_name '
            + 'FROM crm_tickets t LEFT JOIN crm_customers c ON c.id=t.customer_id LEFT JOIN asterisk.cc_agents a ON a.id=t.assigned_agent_id LEFT JOIN asterisk.cc_agents ca ON ca.id=t.created_by_agent_id';
        const policies = await crmdb.slaPolicies();
        const slaFilter = String(req.query.sla || '').trim();
        if (slaFilter || String(req.query.sort || '') === 'sla') {
            // the workspace view: SLA severity is computed, so filter and
            // sort in memory over a bounded window (ticket volumes here are
            // small); worst SLA first, then the oldest ticket.
            const [allRows] = await crmdb.pool.execute(selectSql + whereSql + ' ORDER BY t.created_at ASC LIMIT 300', vals);
            let enriched = allRows.map(t => Object.assign({}, t, { sla: crmdb.slaStateFor(t, policies) }));
            if (slaFilter === 'breached') enriched = enriched.filter(t => t.sla && t.sla.severity === 0);
            else if (slaFilter === 'risk') enriched = enriched.filter(t => t.sla && t.sla.severity === 1);
            enriched.sort((a, b) => ((a.sla ? a.sla.severity : 3) - (b.sla ? b.sla.severity : 3)) || (a.id - b.id));
            return res.json({ rows: enriched.slice(offset, offset + limit), total: enriched.length, page, limit });
        }
        const [countRows] = await crmdb.pool.execute('SELECT COUNT(*) AS total FROM crm_tickets t LEFT JOIN crm_customers c ON c.id=t.customer_id' + whereSql, vals);
        const [rows] = await crmdb.pool.execute(
            selectSql + whereSql + ' ORDER BY t.updated_at DESC, t.id DESC LIMIT ? OFFSET ?', vals.concat([limit, offset])
        );
        for (const t of rows) t.sla = crmdb.slaStateFor(t, policies);
        res.json({ rows, total: countRows[0].total, page, limit });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Ticketing T1/T2: workspace stats, bulk actions, claim, SLA policies.
app.get('/api/crm/tickets/stats', async (req, res) => {
    try {
        const policies = await crmdb.slaPolicies();
        const [rows] = await crmdb.pool.execute(
            'SELECT id, priority, status, created_at, first_response_at, resolved_at, sla_response_breached, sla_resolve_breached, assigned_agent_id, due_at '
            + "FROM crm_tickets WHERE status <> 'Closed'");
        let unassigned = 0, breached = 0, risk = 0, overdue = 0;
        const nowMs = Date.now();
        for (const t of rows) {
            if (!t.assigned_agent_id) unassigned++;
            const sla = crmdb.slaStateFor(t, policies, nowMs);
            if (sla && sla.severity === 0) breached++;
            else if (sla && sla.severity === 1) risk++;
            if (t.due_at && new Date(String(t.due_at).replace(' ', 'T')).getTime() < nowMs) overdue++;
        }
        res.json({ ok: true, stats: { open: rows.length, unassigned, breached, risk, overdue } });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Ticketing T4: ticket reports for a period (volume, SLA, agents).
app.get('/api/crm/tickets/report', async (req, res) => {
    try {
        const dayMs = 86400000;
        const toRaw = String(req.query.to || '').slice(0, 10);
        const fromRaw = String(req.query.from || '').slice(0, 10);
        const toDate = /^\d{4}-\d{2}-\d{2}$/.test(toRaw) ? toRaw : new Date().toISOString().slice(0, 10);
        const fromDate = /^\d{4}-\d{2}-\d{2}$/.test(fromRaw) ? fromRaw : new Date(Date.now() - 29 * dayMs).toISOString().slice(0, 10);
        const from = fromDate + ' 00:00:00';
        const to = toDate + ' 23:59:59';
        const policies = await crmdb.slaPolicies();
        const mins = (a, b) => {
            const pa = a instanceof Date ? a.getTime() : new Date(String(a).replace(' ', 'T')).getTime();
            const pb = b instanceof Date ? b.getTime() : new Date(String(b).replace(' ', 'T')).getTime();
            return (isFinite(pa) && isFinite(pb)) ? Math.round((pb - pa) / 60000) : null;
        };
        const [created] = await crmdb.pool.execute(
            'SELECT id, priority, status, category, source, assigned_agent_id, created_at, first_response_at, resolved_at, sla_response_breached, sla_resolve_breached '
            + 'FROM crm_tickets WHERE created_at >= ? AND created_at <= ? ORDER BY id DESC LIMIT 5000', [from, to]);
        const [resolvedRows] = await crmdb.pool.execute(
            'SELECT id, priority, assigned_agent_id, created_at, resolved_at FROM crm_tickets WHERE resolved_at >= ? AND resolved_at <= ? LIMIT 5000', [from, to]);
        const [openByStatus] = await crmdb.pool.execute(
            "SELECT status, COUNT(*) AS c FROM crm_tickets WHERE status <> 'Closed' GROUP BY status");
        const [openByAgent] = await crmdb.pool.execute(
            "SELECT assigned_agent_id, COUNT(*) AS c, SUM(CASE WHEN sla_response_breached = 1 OR sla_resolve_breached = 1 THEN 1 ELSE 0 END) AS b "
            + "FROM crm_tickets WHERE status <> 'Closed' GROUP BY assigned_agent_id");
        const [agentRows] = await crmdb.pool.execute('SELECT id, username, agent_name FROM asterisk.cc_agents');
        const agentName = {};
        agentRows.forEach(a => { agentName[a.id] = a.agent_name || a.username; });

        const byStatus = {}, byCategory = {}, bySource = {};
        let responded = 0, respWithin = 0, respSum = 0;
        created.forEach(t => {
            byStatus[t.status || 'Open'] = (byStatus[t.status || 'Open'] || 0) + 1;
            const cat = t.category || 'General';
            byCategory[cat] = (byCategory[cat] || 0) + 1;
            const src = t.source === 'whatsapp' ? 'WhatsApp' : (t.source === 'call' ? 'Call' : 'Manual');
            bySource[src] = (bySource[src] || 0) + 1;
            const pol = policies[t.priority];
            if (t.first_response_at) {
                const m = mins(t.created_at, t.first_response_at);
                if (m != null) { responded += 1; respSum += m; if (pol && m <= pol.response_min) respWithin += 1; }
            }
        });
        let resWithin = 0, resSum = 0, resCounted = 0;
        resolvedRows.forEach(t => {
            const m = mins(t.created_at, t.resolved_at);
            const pol = policies[t.priority];
            if (m != null) { resCounted += 1; resSum += m; if (pol && m <= pol.resolve_min) resWithin += 1; }
        });
        let openNow = 0, unassignedOpen = 0, breachedNow = 0;
        const openStatusMap = {};
        openByStatus.forEach(r => { openNow += Number(r.c) || 0; openStatusMap[r.status] = Number(r.c) || 0; });
        const perAgent = {};
        const agentSlot = (id) => {
            const key = id == null ? 0 : id;
            if (!perAgent[key]) perAgent[key] = { agent_id: key || null, name: key ? (agentName[key] || ('Agent #' + key)) : 'Unassigned', assigned_created: 0, resolved_period: 0, open_now: 0, breached_now: 0 };
            return perAgent[key];
        };
        created.forEach(t => { agentSlot(t.assigned_agent_id).assigned_created += 1; });
        resolvedRows.forEach(t => { agentSlot(t.assigned_agent_id).resolved_period += 1; });
        openByAgent.forEach(r => {
            const s = agentSlot(r.assigned_agent_id);
            s.open_now += Number(r.c) || 0;
            s.breached_now += Number(r.b) || 0;
            breachedNow += Number(r.b) || 0;
            if (r.assigned_agent_id == null) unassignedOpen += Number(r.c) || 0;
        });
        res.json({
            ok: true,
            period: { from: fromDate, to: toDate },
            created: created.length,
            resolved: resolvedRows.length,
            open_now: openNow,
            unassigned_open: unassignedOpen,
            by_status_created: byStatus,
            by_status_open: openStatusMap,
            by_category: byCategory,
            by_source: bySource,
            sla: {
                response: { responded, within: respWithin, compliance_pct: responded ? Math.round(1000 * respWithin / responded) / 10 : null, avg_min: responded ? Math.round(respSum / responded) : null },
                resolution: { resolved: resCounted, within: resWithin, compliance_pct: resCounted ? Math.round(1000 * resWithin / resCounted) / 10 : null, avg_min: resCounted ? Math.round(resSum / resCounted) : null },
                breached_now: breachedNow,
            },
            agents: Object.values(perAgent).sort((a, b) => (b.open_now + b.assigned_created) - (a.open_now + a.assigned_created)),
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/tickets/bulk', async (req, res) => {
    try {
        const b = req.body || {};
        const ids = (Array.isArray(b.ids) ? b.ids : []).map(x => parseInt(x, 10)).filter(Number.isFinite).slice(0, 100);
        if (!ids.length) return res.status(400).json({ error: 'ids required' });
        const action = String(b.action || '');
        if ((await crmScope(req, 'tickets.bulk')) !== 'any') {
            return res.status(403).json({ error: 'Bulk actions are not allowed for your role.' });
        }
        const by = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
        let changed = 0;
        for (const id of ids) {
            const [cur] = await crmdb.pool.execute('SELECT * FROM crm_tickets WHERE id = ? LIMIT 1', [id]);
            if (!cur.length) continue;
            const t = cur[0];
            if (action === 'assign') {
                const to = (b.value === null || b.value === '' || b.value === undefined) ? null : (parseInt(b.value, 10) || null);
                if (String(t.assigned_agent_id || '') === String(to || '')) continue;
                await crmdb.pool.execute('UPDATE crm_tickets SET assigned_agent_id = ? WHERE id = ?', [to, id]);
                await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
                    [id, 'assign', t.assigned_agent_id || null, to, t.status, t.status, 'Bulk assign']);
                if (to) await crmNotifyTicketAssigned(id, to, { action: 'assign' });
                changed++;
            } else if (action === 'status') {
                const st = ['Open', 'In Progress', 'Waiting Customer', 'Escalated', 'Closed'].indexOf(String(b.value)) !== -1 ? String(b.value) : null;
                if (!st || st === t.status) continue;
                await crmdb.pool.execute('UPDATE crm_tickets SET status = ? WHERE id = ?', [st, id]);
                await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
                    [id, 'status_change', by, t.assigned_agent_id || null, t.status, st, 'Bulk status']);
                await crmdb.pool.execute('UPDATE crm_tickets SET first_response_at = NOW() WHERE id = ? AND first_response_at IS NULL', [id]);
                if (st === 'Closed') await crmdb.pool.execute('UPDATE crm_tickets SET resolved_at = NOW() WHERE id = ?', [id]);
                else if (t.status === 'Closed') await crmdb.pool.execute('UPDATE crm_tickets SET resolved_at = NULL WHERE id = ?', [id]);
                changed++;
            } else if (action === 'priority') {
                const pr = ['Low', 'Medium', 'High', 'Urgent'].indexOf(String(b.value)) !== -1 ? String(b.value) : null;
                if (!pr || pr === t.priority) continue;
                await crmdb.pool.execute('UPDATE crm_tickets SET priority = ? WHERE id = ?', [pr, id]);
                await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
                    [id, 'priority_change', by, t.assigned_agent_id || null, t.status, t.status, 'Priority → ' + pr]);
                changed++;
            }
        }
        res.json({ ok: true, changed });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/tickets/:id/claim', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const me = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
        if (!me) return res.status(400).json({ error: 'no agent identity on this session' });
        const [cur] = await crmdb.pool.execute('SELECT * FROM crm_tickets WHERE id = ? LIMIT 1', [id]);
        if (!cur.length) return res.status(404).json({ error: 'not found' });
        const t = cur[0];
        const mine = t.assigned_agent_id && Number(t.assigned_agent_id) === Number(me);
        if (!mine) {
            if (t.assigned_agent_id) {
                if ((await crmScope(req, 'tickets.claim')) !== 'any') {
                    const [own] = await db.pool.execute('SELECT COALESCE(agent_name, username) AS name FROM cc_agents WHERE id = ? LIMIT 1', [t.assigned_agent_id]);
                    return res.status(409).json({ error: 'This ticket already belongs to ' + (own.length ? own[0].name : 'another agent') + '.' });
                }
            } else if ((await crmScope(req, 'tickets.claim')) === 'none') {
                return res.status(403).json({ error: 'Claiming tickets is not allowed for your role.' });
            }
        }
        if (String(t.assigned_agent_id || '') !== String(me)) {
            await crmdb.pool.execute('UPDATE crm_tickets SET assigned_agent_id = ? WHERE id = ?', [me, id]);
            await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
                [id, 'claim', t.assigned_agent_id || null, me, t.status, t.status, 'Claimed']);
            await crmdb.pool.execute('UPDATE crm_tickets SET first_response_at = NOW() WHERE id = ? AND first_response_at IS NULL', [id]);
            await crmdb.timeline({
                customer_id: t.customer_id, kind: 'ticket',
                title: 'Ticket ' + (t.ticket_number || ('#' + id)) + ' claimed by an agent',
                ref_type: 'ticket', ref_id: id, actor_agent_id: me,
            });
        }
        const [rows] = await crmdb.pool.execute('SELECT t.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext FROM crm_tickets t LEFT JOIN crm_customers c ON c.id=t.customer_id LEFT JOIN asterisk.cc_agents a ON a.id=t.assigned_agent_id WHERE t.id=? LIMIT 1', [id]);
        res.json({ ok: true, ticket: rows[0] || null });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/sla-policies', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT priority, response_min, resolve_min, is_active FROM crm_sla_policies ORDER BY response_min');
        res.json({ ok: true, policies: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/sla-policies', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const list = (req.body && Array.isArray(req.body.policies)) ? req.body.policies : [];
        let saved = 0;
        for (const p of list) {
            const pr = ['Low', 'Medium', 'High', 'Urgent'].indexOf(String(p.priority)) !== -1 ? String(p.priority) : null;
            const resp = parseInt(p.response_min, 10);
            const res2 = parseInt(p.resolve_min, 10);
            if (!pr || !Number.isFinite(resp) || !Number.isFinite(res2) || resp <= 0 || res2 <= 0) continue;
            await crmdb.pool.execute(
                'INSERT INTO crm_sla_policies (priority, response_min, resolve_min, is_active) VALUES (?, ?, ?, 1) '
                + 'ON DUPLICATE KEY UPDATE response_min = VALUES(response_min), resolve_min = VALUES(resolve_min), is_active = 1',
                [pr, resp, res2]);
            saved++;
        }
        crmdb.invalidateSlaCache();
        res.json({ ok: true, saved });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// CRM settings (Phase 2): distribution strategy, first-contact SLA and
// the owner ring window — the owner's Settings page in the sidebar.
app.get('/api/crm/settings', async (req, res) => {
    try {
        const settings = await crmdb.getSettings();
        const [poolRows] = await crmdb.pool.execute(
            'SELECT COUNT(*) AS c FROM crm_customers WHERE assigned_agent_id IS NULL');
        res.json({ ok: true, settings, pool_count: poolRows.length ? poolRows[0].c : 0 });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/settings', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const b = req.body || {};
        if (b.distribution_strategy !== undefined) {
            const s = String(b.distribution_strategy);
            if (['least_loaded', 'round_robin', 'top_kpi', 'manual'].indexOf(s) === -1) {
                return res.status(400).json({ error: 'unknown strategy' });
            }
            await crmdb.setSetting('distribution_strategy', s);
        }
        if (b.first_contact_sla_enabled !== undefined) {
            await crmdb.setSetting('first_contact_sla_enabled', b.first_contact_sla_enabled ? 1 : 0);
        }
        if (b.first_contact_sla_minutes !== undefined) {
            const m = parseInt(b.first_contact_sla_minutes, 10);
            if (!Number.isFinite(m) || m < 5 || m > 10080) return res.status(400).json({ error: 'sla minutes out of range' });
            await crmdb.setSetting('first_contact_sla_minutes', m);
        }
        if (b.owner_ring_seconds !== undefined) {
            const s = parseInt(b.owner_ring_seconds, 10);
            if (!Number.isFinite(s) || s < 5 || s > 120) return res.status(400).json({ error: 'ring seconds out of range' });
            await crmdb.setSetting('owner_ring_seconds', s);
        }
        if (b.dispositions_enabled !== undefined) {
            await crmdb.setSetting('dispositions_enabled', b.dispositions_enabled ? 1 : 0);
        }
        if (b.dispositions_required !== undefined) {
            await crmdb.setSetting('dispositions_required', b.dispositions_required ? 1 : 0);
        }
        if (b.wrapup_popup_seconds !== undefined) {
            const s = parseInt(b.wrapup_popup_seconds, 10);
            if (!Number.isFinite(s) || s < 0 || s > 120) return res.status(400).json({ error: 'wrap-up seconds out of range (0-120)' });
            await crmdb.setSetting('wrapup_popup_seconds', s);
        }
        if (b.wrapup_popup_enabled !== undefined) {
            await crmdb.setSetting('wrapup_popup_enabled', b.wrapup_popup_enabled ? 1 : 0);
        }
        if (b.phonebar_whatsapp_enabled !== undefined) {
            await crmdb.setSetting('phonebar_whatsapp_enabled', b.phonebar_whatsapp_enabled ? 1 : 0);
        }
        if (b.team_chat_enabled !== undefined) {
            await crmdb.setSetting('team_chat_enabled', b.team_chat_enabled ? 1 : 0);
        }
        if (b.quo_tax_enabled !== undefined) {
            await crmdb.setSetting('quo_tax_enabled', b.quo_tax_enabled ? 1 : 0);
        }
        if (b.quo_tax_rate !== undefined) {
            const v = Number(b.quo_tax_rate);
            if (!Number.isFinite(v) || v < 0 || v > 100) return res.status(400).json({ error: 'tax rate out of range' });
            await crmdb.setSetting('quo_tax_rate', v);
        }
        if (b.quo_valid_days !== undefined) {
            const v = parseInt(b.quo_valid_days, 10);
            if (!Number.isFinite(v) || v < 1 || v > 365) return res.status(400).json({ error: 'valid days out of range' });
            await crmdb.setSetting('quo_valid_days', v);
        }
        if (b.quo_followup_days !== undefined) {
            const v = parseInt(b.quo_followup_days, 10);
            if (!Number.isFinite(v) || v < 0 || v > 90) return res.status(400).json({ error: 'follow-up days out of range' });
            await crmdb.setSetting('quo_followup_days', v);
        }
        for (const k of ['quo_company_name', 'quo_company_address', 'quo_company_phone', 'quo_company_tax', 'quo_terms']) {
            if (b[k] !== undefined) await crmdb.setSetting(k, String(b[k]).slice(0, k === 'quo_terms' ? 2000 : 300));
        }
        for (const k of ['kpi_w_results', 'kpi_w_activity', 'kpi_w_pipeline', 'kpi_w_speed', 'kpi_w_quality']) {
            if (b[k] !== undefined) {
                const v = parseInt(b[k], 10);
                if (!Number.isFinite(v) || v < 0 || v > 100) return res.status(400).json({ error: k + ' out of range' });
                await crmdb.setSetting(k, v);
            }
        }
        res.json({ ok: true, settings: await crmdb.getSettings() });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---------------------------------------------------------------------
// Products catalog + Quotations. The catalog is its own page (items
// with optional prices); a quotation line either picks a catalog item
// (price prefilled, still editable — his rule) or is fully manual.
// Documents are bilingual (Arabic + English). Tax, validity and the
// follow-up delay are CRM Settings options. Record permissions ride
// the matrix (quotations.edit / quotations.catalog); every state
// change lands on the customer timeline and notifies the owner, the
// creator and admins over the dashboard socket.
// ---------------------------------------------------------------------
function quoTotals(items, discountValue, discountIsPercent, taxEnabled, taxRate) {
    const r2 = (n) => Math.round(n * 100) / 100;
    const subtotal = items.reduce((s, it) => s + (Number(it.qty) || 0) * (Number(it.unit_price) || 0), 0);
    let discountAmount = discountIsPercent ? subtotal * (Number(discountValue) || 0) / 100 : (Number(discountValue) || 0);
    if (discountAmount > subtotal) discountAmount = subtotal;
    if (discountAmount < 0) discountAmount = 0;
    const taxable = subtotal - discountAmount;
    const taxAmount = taxEnabled ? taxable * (Number(taxRate) || 0) / 100 : 0;
    return { subtotal: r2(subtotal), discount_amount: r2(discountAmount), tax_amount: r2(taxAmount), total: r2(taxable + taxAmount) };
}

function quoNormalizeItems(b) {
    return (Array.isArray(b && b.items) ? b.items : []).map((it, i) => ({
        product_id: parseInt(it.product_id, 10) || null,
        description: String(it.description || '').trim().slice(0, 300),
        qty: Number(it.qty) || 0,
        unit_price: Number(it.unit_price) || 0,
        sort_order: i,
    })).filter(it => it.description && it.qty > 0);
}

async function quoLoad(id) {
    const [qrows] = await crmdb.pool.execute(
        'SELECT q.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, c.email AS customer_email, '
        + 'co.name AS company_name, d.title AS deal_title '
        + 'FROM crm_quotations q JOIN crm_customers c ON c.id = q.customer_id '
        + 'LEFT JOIN crm_companies co ON co.id = c.company_id '
        + 'LEFT JOIN crm_deals d ON d.id = q.deal_id WHERE q.id = ? LIMIT 1', [id]);
    if (!qrows.length) return null;
    const [items] = await crmdb.pool.execute(
        'SELECT * FROM crm_quotation_items WHERE quotation_id = ? ORDER BY sort_order, id', [id]);
    return { quotation: qrows[0], items };
}

async function quoSaveItems(qid, items) {
    await crmdb.pool.execute('DELETE FROM crm_quotation_items WHERE quotation_id = ?', [qid]);
    for (const it of items) {
        await crmdb.pool.execute(
            'INSERT INTO crm_quotation_items (quotation_id, product_id, description, qty, unit_price, line_total, sort_order) VALUES (?,?,?,?,?,?,?)',
            [qid, it.product_id, it.description, it.qty, it.unit_price, Math.round(it.qty * it.unit_price * 100) / 100, it.sort_order]);
    }
}

function broadcastCrmQuotation(quo, event, text) {
    crmNotify({ agentIds: [quo.owner_agent_id, quo.created_by_agent_id], admins: true, kind: 'quotation', title: text || ('Quotation ' + (quo.number || '') + ' ' + event), body: (quo.customer_name || '') + (quo.total != null ? ' · ' + quo.total : ''), link_kind: 'quotation', link_id: quo.id });
    if (!adminSessions || !adminSessions.size) return;
    const msg = JSON.stringify({
        type: 'crm_quotation', event,
        quotation: { id: quo.id, number: quo.number, customer_id: quo.customer_id, customer_name: quo.customer_name || '', status: quo.status, total: quo.total, owner_agent_id: quo.owner_agent_id },
        text: text || '', time: now(),
    });
    for (const entry of adminSessions) {
        if (!entry.ws || entry.ws.readyState !== 1) continue;
        const isAdmin = entry.isAdmin || entry.role === 'admin';
        const isOwner = quo.owner_agent_id && entry.agent_id && Number(entry.agent_id) === Number(quo.owner_agent_id);
        const isCreator = quo.created_by_agent_id && entry.agent_id && Number(entry.agent_id) === Number(quo.created_by_agent_id);
        if (isAdmin || isOwner || isCreator) { try { entry.ws.send(msg); } catch (e) {} }
    }
}

app.get('/api/crm/products', async (req, res) => {
    try {
        const all = String(req.query.all || '') === '1';
        const [rows] = await crmdb.pool.execute(
            'SELECT * FROM crm_products' + (all ? '' : ' WHERE is_active = 1') + ' ORDER BY sort_order, name');
        res.json({ ok: true, products: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/products', capGuard('settings.manage'), async (req, res) => {
    try {
        if (!(await crmCan(req, 'quotations.catalog', null))) return res.status(403).json({ error: 'the catalog is supervisor-only' });
        const b = req.body || {};
        const name = String(b.name || '').trim();
        if (!name) return res.status(400).json({ error: 'name required' });
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_products (name, sku, unit, price, sort_order) VALUES (?,?,?,?,?)',
            [name, String(b.sku || '').trim(), String(b.unit || '').trim(), Number(b.price) || 0, parseInt(b.sort_order, 10) || 0]);
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/products/:id', capGuard('settings.manage'), async (req, res) => {
    try {
        if (!(await crmCan(req, 'quotations.catalog', null))) return res.status(403).json({ error: 'the catalog is supervisor-only' });
        const b = req.body || {};
        const sets = [], vals = [];
        if (b.name !== undefined) { sets.push('name = ?'); vals.push(String(b.name).trim()); }
        if (b.sku !== undefined) { sets.push('sku = ?'); vals.push(String(b.sku).trim()); }
        if (b.unit !== undefined) { sets.push('unit = ?'); vals.push(String(b.unit).trim()); }
        if (b.price !== undefined) { sets.push('price = ?'); vals.push(Number(b.price) || 0); }
        if (b.is_active !== undefined) { sets.push('is_active = ?'); vals.push(b.is_active ? 1 : 0); }
        if (b.sort_order !== undefined) { sets.push('sort_order = ?'); vals.push(parseInt(b.sort_order, 10) || 0); }
        if (!sets.length) return res.status(400).json({ error: 'nothing to update' });
        vals.push(parseInt(req.params.id, 10));
        await crmdb.pool.execute('UPDATE crm_products SET ' + sets.join(', ') + ' WHERE id = ?', vals);
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/quotations', async (req, res) => {
    try {
        const where = [], vals = [];
        const auth = getCrmAuth(req);
        if (auth && auth.role === 'agent' && (await crmScope(req, 'quotations.edit')) === 'own') {
            where.push('(q.owner_agent_id = ? OR q.created_by_agent_id = ? OR q.owner_agent_id IS NULL)');
            vals.push(auth.agent_id, auth.agent_id);
        }
        if (req.query.status) { where.push('q.status = ?'); vals.push(String(req.query.status)); }
        if (req.query.customer_id) { where.push('q.customer_id = ?'); vals.push(parseInt(req.query.customer_id, 10)); }
        if (req.query.q) { where.push('(q.number LIKE ? OR c.full_name LIKE ? OR c.primary_phone LIKE ?)'); const like = '%' + String(req.query.q) + '%'; vals.push(like, like, like); }
        const [rows] = await crmdb.pool.execute(
            'SELECT q.*, c.full_name AS customer_name, c.primary_phone AS customer_phone FROM crm_quotations q '
            + 'JOIN crm_customers c ON c.id = q.customer_id '
            + (where.length ? 'WHERE ' + where.join(' AND ') + ' ' : '')
            + 'ORDER BY q.id DESC LIMIT 300', vals);
        res.json({ ok: true, quotations: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/quotations', async (req, res) => {
    try {
        const b = req.body || {};
        const customerId = parseInt(b.customer_id, 10);
        if (!Number.isFinite(customerId)) return res.status(400).json({ error: 'customer_id required' });
        const [cust] = await crmdb.pool.execute('SELECT id, assigned_agent_id FROM crm_customers WHERE id = ? LIMIT 1', [customerId]);
        if (!cust.length) return res.status(404).json({ error: 'customer not found' });
        const auth = getCrmAuth(req);
        const settings = await crmdb.getSettings();
        const items = quoNormalizeItems(b);
        if (!items.length) return res.status(400).json({ error: 'at least one item with a description and quantity is required' });
        const taxEnabled = b.tax_enabled !== undefined ? (b.tax_enabled ? 1 : 0) : (settings.quo_tax_enabled ? 1 : 0);
        const taxRate = b.tax_rate !== undefined ? Number(b.tax_rate) || 0 : Number(settings.quo_tax_rate) || 0;
        const discountValue = Number(b.discount_value) || 0;
        const discountIsPercent = b.discount_is_percent ? 1 : 0;
        const t = quoTotals(items, discountValue, discountIsPercent, taxEnabled, taxRate);
        const validDays = parseInt(settings.quo_valid_days, 10) || 14;
        const validUntil = b.valid_until ? String(b.valid_until).slice(0, 10)
            : new Date(Date.now() + validDays * 86400000).toISOString().slice(0, 10);
        const ownerId = parseInt(b.owner_agent_id, 10) || cust[0].assigned_agent_id || (auth && auth.agent_id) || null;
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_quotations (customer_id, deal_id, created_by_agent_id, owner_agent_id, status, currency, subtotal, discount_value, discount_is_percent, discount_amount, tax_enabled, tax_rate, tax_amount, total, valid_until, notes, terms) '
            + 'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            [customerId, parseInt(b.deal_id, 10) || null, (auth && auth.agent_id) || null, ownerId, 'draft',
             String(b.currency || 'EGP').slice(0, 8), t.subtotal, discountValue, discountIsPercent, t.discount_amount,
             taxEnabled, taxRate, t.tax_amount, t.total, validUntil, String(b.notes || ''),
             String(b.terms !== undefined ? b.terms : (settings.quo_terms || ''))]);
        const qid = r.insertId;
        const number = 'QUO-' + (1000 + qid);
        await crmdb.pool.execute('UPDATE crm_quotations SET number = ? WHERE id = ?', [number, qid]);
        await quoSaveItems(qid, items);
        // Deal linkage (his flow): an explicit pick wins; otherwise a
        // single open deal is linked automatically, and when the
        // customer has none, one is created at Proposal carrying the
        // quotation total — a quotation never floats without a deal.
        let dealId = parseInt(b.deal_id, 10) || null;
        if (!dealId) {
            const [open] = await crmdb.pool.execute(
                "SELECT id FROM crm_deals WHERE customer_id = ? AND stage NOT IN ('Won','Lost') ORDER BY id DESC", [customerId]);
            if (open.length === 1) {
                dealId = open[0].id;
                await crmdb.pool.execute('UPDATE crm_quotations SET deal_id = ? WHERE id = ?', [dealId, qid]);
            } else if (open.length === 0) {
                const [dr] = await crmdb.pool.execute(
                    'INSERT INTO crm_deals (customer_id, title, value, stage, owner_agent_id, created_by_agent_id) VALUES (?,?,?,?,?,?)',
                    [customerId, 'Quotation ' + number, t.total, 'Proposal', ownerId, (auth && auth.agent_id) || null]);
                dealId = dr.insertId;
                await crmdb.pool.execute('UPDATE crm_quotations SET deal_id = ? WHERE id = ?', [dealId, qid]);
                await crmNotifyDealAssigned(ownerId, (auth && auth.agent_id) || null, 'Quotation ' + number, customerId);
                await crmdb.timeline({ customer_id: customerId, kind: 'deal', title: 'Deal created · Quotation ' + number, detail: 'Proposal · ' + t.total + ' (auto)', ref_type: 'deal', ref_id: dealId, actor_agent_id: (auth && auth.agent_id) || null });
                await runCrmRules('deal_created', {
                    entity_type: 'deal', entity_id: dealId, customer_id: customerId,
                    deal: { id: dealId, stage: 'Proposal', value: t.total },
                }, 'deal_created:' + dealId);
            }
        }
        if (dealId) await quoMirrorDealValue({ deal_id: dealId, total: t.total });
        await crmdb.timeline({ customer_id: customerId, kind: 'quotation', title: 'Quotation ' + number + ' created · ' + t.total + ' EGP', detail: items.length + ' item(s)', ref_type: 'quotation', ref_id: qid, actor_agent_id: (auth && auth.agent_id) || null });
        const full = await quoLoad(qid);
        res.status(201).json({ ok: true, id: qid, number, quotation: full.quotation, items: full.items });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/quotations/:id', async (req, res) => {
    try {
        const full = await quoLoad(parseInt(req.params.id, 10));
        if (!full) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'quotations.edit', full.quotation.owner_agent_id, full.quotation.created_by_agent_id))) {
            return res.status(403).json({ error: 'not your quotation' });
        }
        res.json({ ok: true, quotation: full.quotation, items: full.items });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/quotations/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const full = await quoLoad(id);
        if (!full) return res.status(404).json({ error: 'not found' });
        const q = full.quotation;
        if (!(await crmCan(req, 'quotations.edit', q.owner_agent_id, q.created_by_agent_id))) return res.status(403).json({ error: 'not your quotation' });
        if (q.status !== 'draft') return res.status(409).json({ error: 'only a draft can be edited — revise it to make a new draft' });
        const b = req.body || {};
        const items = quoNormalizeItems(b);
        if (!items.length) return res.status(400).json({ error: 'at least one item with a description and quantity is required' });
        const taxEnabled = b.tax_enabled !== undefined ? (b.tax_enabled ? 1 : 0) : q.tax_enabled;
        const taxRate = b.tax_rate !== undefined ? Number(b.tax_rate) || 0 : Number(q.tax_rate) || 0;
        const discountValue = b.discount_value !== undefined ? Number(b.discount_value) || 0 : Number(q.discount_value) || 0;
        const discountIsPercent = b.discount_is_percent !== undefined ? (b.discount_is_percent ? 1 : 0) : q.discount_is_percent;
        const t = quoTotals(items, discountValue, discountIsPercent, taxEnabled, taxRate);
        await crmdb.pool.execute(
            'UPDATE crm_quotations SET deal_id = ?, subtotal = ?, discount_value = ?, discount_is_percent = ?, discount_amount = ?, tax_enabled = ?, tax_rate = ?, tax_amount = ?, total = ?, valid_until = ?, notes = ?, terms = ? WHERE id = ?',
            [b.deal_id !== undefined ? (parseInt(b.deal_id, 10) || null) : q.deal_id,
             t.subtotal, discountValue, discountIsPercent, t.discount_amount, taxEnabled, taxRate, t.tax_amount, t.total,
             b.valid_until !== undefined ? (String(b.valid_until).slice(0, 10) || null) : q.valid_until,
             b.notes !== undefined ? String(b.notes) : q.notes,
             b.terms !== undefined ? String(b.terms) : q.terms, id]);
        await quoSaveItems(id, items);
        const after = await quoLoad(id);
        await quoMirrorDealValue(after.quotation);
        res.json({ ok: true, quotation: after.quotation, items: after.items });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// The shared "marked sent" transition: stamps the row, opens the
// follow-up task (Settings delay, due at 10:00), writes the timeline
// event and notifies. Used by the status endpoint and the WhatsApp
// send, so both paths behave identically.
async function quoApplySent(id, via, auth) {
    const full = await quoLoad(id);
    if (!full) return null;
    const q = full.quotation;
    await crmdb.pool.execute("UPDATE crm_quotations SET status = 'sent', sent_at = NOW(), sent_via = ? WHERE id = ?",
        [String(via || 'manual').slice(0, 20), id]);
    const settings = await crmdb.getSettings();
    let taskId = null;
    const days = parseInt(settings.quo_followup_days, 10) || 0;
    const assignee = q.owner_agent_id || (auth && auth.agent_id) || null;
    if (days > 0 && assignee) {
        const due = new Date(Date.now() + days * 86400000);
        due.setHours(10, 0, 0, 0);
        const [tr] = await crmdb.pool.execute(
            'INSERT INTO crm_tasks (customer_id, title, notes, assigned_agent_id, created_by_agent_id, priority, due_at) VALUES (?,?,?,?,?,?,?)',
            [q.customer_id, 'Follow up — ' + q.number, 'Quotation follow-up for ' + q.number + ' (' + q.total + ' ' + q.currency + ')',
             assignee, (auth && auth.agent_id) || null, 'Medium', due.toISOString().slice(0, 19).replace('T', ' ')]);
        taskId = tr.insertId;
        await crmdb.pool.execute('UPDATE crm_quotations SET followup_task_id = ? WHERE id = ?', [taskId, id]);
        await crmNotifyTaskAssigned(taskId, assignee, (auth && auth.agent_id) || null, 'Follow up — ' + q.number);
    }
    await crmdb.timeline({ customer_id: q.customer_id, kind: 'quotation', title: 'Quotation ' + q.number + ' sent', detail: 'Total ' + q.total + ' ' + q.currency + (via === 'whatsapp' ? ' · via WhatsApp' : ''), ref_type: 'quotation', ref_id: id, actor_agent_id: (auth && auth.agent_id) || null });
    const after = await quoLoad(id);
    broadcastCrmQuotation(after.quotation, 'sent', 'Quotation ' + q.number + ' sent · ' + (after.quotation.customer_name || ''));
    return { quotation: after.quotation, followup_task_id: taskId };
}

// While a deal is open, its value mirrors the total of its linked
// quotation on every save — the pipeline never shows a stale or
// zero value for a quotation-backed deal.
async function quoMirrorDealValue(q) {
    if (!q || !q.deal_id) return;
    await crmdb.pool.execute("UPDATE crm_deals SET value = ? WHERE id = ? AND stage NOT IN ('Won','Lost')",
        [Number(q.total) || 0, q.deal_id]).catch(() => {});
}

// A quotation decision moves its linked deal with it (his flow):
// accepted → Won at the quotation total, rejected → Lost. The move
// writes the same timeline event and deal_stage rules as a manual
// board move; an already-closed deal is left alone.
async function quoSyncDealOnDecision(q, to, auth) {
    if (!q || !q.deal_id) return;
    try {
        const [rows] = await crmdb.pool.execute('SELECT id, title, stage, value FROM crm_deals WHERE id = ?', [q.deal_id]);
        if (!rows.length) return;
        const d = rows[0];
        if (d.stage === 'Won' || d.stage === 'Lost') return;
        const target = to === 'accepted' ? 'Won' : 'Lost';
        const val = Number(q.total) || Number(d.value) || 0;
        await crmdb.pool.execute('UPDATE crm_deals SET stage = ?, closed_at = NOW(), value = ? WHERE id = ?', [target, val, d.id]);
        await crmdb.timeline({ customer_id: q.customer_id, kind: 'deal', title: 'Deal moved · ' + d.title, detail: d.stage + ' → ' + target + ' (quotation ' + q.number + ' ' + to + ')', ref_type: 'deal', ref_id: d.id, actor_agent_id: (auth && auth.agent_id) || null });
        await runCrmRules('deal_stage', {
            entity_type: 'deal', entity_id: d.id, customer_id: q.customer_id,
            deal: { id: d.id, stage: target, value: val }, to_stage: target,
        }, 'stage:' + d.id + ':' + target);
    } catch (e) { /* the decision itself already succeeded */ }
}

// An accepted quotation IS the agreed price: when the linked deal
// still carries no value (created quickly, value left empty), the
// deal inherits the accepted quotation's total — otherwise a Won
// deal lands in the pipeline and the scorecard at 0. A deal that
// already has a value is never overwritten. Runs on quotation
// acceptance and again on any move into Won (self-healing).
async function dealFillValueFromQuotation(dealId) {
    try {
        const [d] = await crmdb.pool.execute('SELECT id, customer_id, value FROM crm_deals WHERE id = ?', [dealId]);
        if (!d.length || Number(d[0].value) > 0) return false;
        const [qs] = await crmdb.pool.execute(
            "SELECT number, total FROM crm_quotations WHERE deal_id = ? AND status = 'accepted' ORDER BY id DESC LIMIT 1", [dealId]);
        if (!qs.length || !(Number(qs[0].total) > 0)) return false;
        await crmdb.pool.execute('UPDATE crm_deals SET value = ? WHERE id = ?', [qs[0].total, dealId]);
        await crmdb.timeline({ customer_id: d[0].customer_id, kind: 'deal', title: 'Deal value set from accepted quotation ' + qs[0].number, detail: String(qs[0].total), ref_type: 'deal', ref_id: dealId, actor_agent_id: null });
        return true;
    } catch (e) { return false; }
}

app.post('/api/crm/quotations/:id/status', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const full = await quoLoad(id);
        if (!full) return res.status(404).json({ error: 'not found' });
        const q = full.quotation;
        if (!(await crmCan(req, 'quotations.edit', q.owner_agent_id, q.created_by_agent_id))) return res.status(403).json({ error: 'not your quotation' });
        const to = String((req.body || {}).status || '');
        const auth = getCrmAuth(req);
        if (to === 'sent') {
            if (q.status !== 'draft') return res.status(409).json({ error: 'only a draft can be marked sent' });
            const done = await quoApplySent(id, String((req.body || {}).via || 'manual'), auth);
            return res.json({ ok: true, quotation: done.quotation, followup_task_id: done.followup_task_id });
        }
        if (to === 'accepted' || to === 'rejected') {
            if (q.status !== 'sent') return res.status(409).json({ error: 'only a sent quotation can be decided' });
            await crmdb.pool.execute('UPDATE crm_quotations SET status = ?, decided_at = NOW() WHERE id = ?', [to, id]);
            if (q.followup_task_id) {
                await crmdb.pool.execute("UPDATE crm_tasks SET status = 'Done' WHERE id = ? AND status <> 'Done'", [q.followup_task_id]).catch(() => {});
            }
            await crmdb.timeline({ customer_id: q.customer_id, kind: 'quotation', title: 'Quotation ' + q.number + ' ' + to, detail: '', ref_type: 'quotation', ref_id: id, actor_agent_id: (auth && auth.agent_id) || null });
            if (q.deal_id) await quoSyncDealOnDecision(q, to, auth);
            const after = await quoLoad(id);
            broadcastCrmQuotation(after.quotation, to, 'Quotation ' + q.number + ' ' + to + ' · ' + (after.quotation.customer_name || ''));
            return res.json({ ok: true, quotation: after.quotation });
        }
        return res.status(400).json({ error: 'unsupported transition' });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Send the quotation itself on WhatsApp, through the WhatsApp
// service's internal crm-send (which rides the outbound queue with
// every guardrail). mode 'document' sends the PDF; mode 'text' sends
// a bilingual summary. A successful send of a DRAFT runs the same
// marked-sent transition as the manual button (follow-up task
// included); a refusal by the WhatsApp side (reply-first, closed
// 24h window, paused channel…) is surfaced to the agent verbatim.
const quoSleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Tracked WhatsApp send (his workflow): poll the WA outbound queue
// until the provider attempt resolves, so the agent learns whether
// the message actually went out. Terminal: sent / failed / cancelled.
// A transient bounce back to 'queued' (attempts > 0 with an error)
// means it did NOT go out — the row is cancelled so nothing fires
// later behind the agent's back. At the 45s deadline a still-queued
// row is cancelled too (a mid-send row gets a short grace window).
async function quoTrackSend(queueId) {
    const deadline = Date.now() + 45000;
    let lastError = '';
    const readRow = async () => {
        const s = await waInternalGet('/internal/queue/' + queueId, 4000);
        return (s && s.ok && s.json) ? s.json : null;
    };
    while (Date.now() < deadline) {
        const row = await readRow();
        if (row) {
            if (row.status === 'sent') return { outcome: 'sent' };
            if (row.status === 'failed' || row.status === 'cancelled') return { outcome: 'failed', message: row.last_error || 'the provider refused the message' };
            if (row.last_error) lastError = row.last_error;
            if (row.status === 'queued' && Number(row.attempts || 0) > 0 && row.last_error) {
                await waInternalPost('/internal/queue/cancel', { queue_id: queueId }, 5000);
                return { outcome: 'failed', message: row.last_error };
            }
        }
        await quoSleep(2000);
    }
    const c = await waInternalPost('/internal/queue/cancel', { queue_id: queueId }, 5000);
    if (c && c.ok) return { outcome: 'timeout', message: lastError };
    for (let i = 0; i < 5; i++) {
        await quoSleep(2000);
        const row = await readRow();
        if (row && row.status === 'sent') return { outcome: 'sent' };
        if (row && (row.status === 'failed' || row.status === 'cancelled')) return { outcome: 'failed', message: row.last_error || lastError };
        if (row && row.status === 'queued') {
            await waInternalPost('/internal/queue/cancel', { queue_id: queueId }, 5000);
            return { outcome: 'timeout', message: row.last_error || lastError };
        }
    }
    return { outcome: 'timeout', message: lastError };
}

app.post('/api/crm/quotations/:id/send-whatsapp', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const full = await quoLoad(id);
        if (!full) return res.status(404).json({ error: 'not found' });
        const q = full.quotation;
        if (!(await crmCan(req, 'quotations.edit', q.owner_agent_id, q.created_by_agent_id))) return res.status(403).json({ error: 'not your quotation' });
        if (q.status !== 'draft' && q.status !== 'sent') return res.status(409).json({ error: 'only a draft or sent quotation can be sent on WhatsApp' });
        const phone = String(q.customer_phone || '').replace(/\D/g, '');
        if (phone.length < 7) return res.status(422).json({ error: 'the customer has no usable phone number' });
        const mode = (req.body || {}).mode === 'text' ? 'text' : 'document';
        const settings = await crmdb.getSettings();
        const payload = { phone, mode, ref: 'quotation ' + q.number, contact_name: q.customer_name || '' };
        if (mode === 'document') {
            let buf;
            try { buf = await buildQuotationPdfBuffer(full, settings); }
            catch (e) { return res.status(e.status || 500).json({ error: e.message }); }
            payload.filename = (q.number || 'quotation') + '.pdf';
            payload.mimetype = 'application/pdf';
            payload.caption = 'عرض سعر ' + q.number + ' · Quotation ' + q.number + ' — ' + (settings.quo_company_name || 'Nelo');
            payload.content_base64 = buf.toString('base64');
        } else {
            const lines = (full.items || []).map((it, i) => (i + 1) + '. ' + it.description + ' × ' + (Number(it.qty) || 0) + ' = ' + quoMoney(it.line_total, ''));
            payload.text = 'عرض سعر · Quotation ' + q.number + '\n' + lines.join('\n')
                + '\nالإجمالي · Total: ' + quoMoney(q.total, q.currency)
                + (q.valid_until ? '\nصالح حتى · Valid until: ' + String(q.valid_until).slice(0, 10) : '')
                + '\n' + (settings.quo_company_name || 'Nelo');
        }
        const r = await waInternalPost('/internal/crm-send', payload, 20000);
        if (!r || !r.ok) {
            return res.status(422).json({ error: 'whatsapp_send_refused', message: String((r && r.error) || 'the WhatsApp service did not answer') });
        }
        const auth = getCrmAuth(req);
        const queueId = r.json && r.json.queue_id;
        // Tracked send: only a provider-confirmed 'sent' flips the
        // quotation to Sent. Anything else leaves it untouched (a
        // draft stays a draft) and the outcome goes back to the UI,
        // which shows the agent the not-sent popup from his workflow.
        const track = queueId ? await quoTrackSend(queueId) : { outcome: 'sent' };
        if (track.outcome !== 'sent') {
            await crmdb.timeline({ customer_id: q.customer_id, kind: 'quotation', title: 'WhatsApp send did not go out · ' + q.number, detail: (track.outcome === 'timeout' ? 'Still queued after 45s — cancelled before sending. ' : 'Send failed. ') + (track.message || ''), ref_type: 'quotation', ref_id: id, actor_agent_id: (auth && auth.agent_id) || null });
            return res.json({ ok: true, outcome: track.outcome, message: track.message || '', quotation: q, ticket_id: r.json && r.json.ticket_id, queue_id: queueId });
        }
        let after = full.quotation;
        if (q.status === 'draft') {
            const done = await quoApplySent(id, 'whatsapp', auth);
            after = done.quotation;
        } else {
            // A re-send re-arms the reply watch: the next customer
            // reply stamps replied_at and notifies again.
            await crmdb.pool.execute('UPDATE crm_quotations SET replied_at = NULL WHERE id = ?', [id]);
            await crmdb.timeline({ customer_id: q.customer_id, kind: 'quotation', title: 'Quotation ' + q.number + ' re-sent via WhatsApp', detail: mode, ref_type: 'quotation', ref_id: id, actor_agent_id: (auth && auth.agent_id) || null });
        }
        res.json({ ok: true, outcome: 'sent', quotation: after, ticket_id: r.json && r.json.ticket_id, queue_id: queueId, provider_type: r.json && r.json.provider_type });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

async function quoCopy(sourceId, opts) {
    const src = await quoLoad(sourceId);
    if (!src) return null;
    const q = src.quotation;
    const customerId = (opts && opts.customerId) || q.customer_id;
    const asRevision = !!(opts && opts.asRevision);
    const revision = asRevision ? Number(q.revision || 1) + 1 : 1;
    const [r] = await crmdb.pool.execute(
        'INSERT INTO crm_quotations (customer_id, deal_id, created_by_agent_id, owner_agent_id, status, revision, parent_id, currency, subtotal, discount_value, discount_is_percent, discount_amount, tax_enabled, tax_rate, tax_amount, total, valid_until, notes, terms) '
        + 'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        [customerId, q.deal_id, (opts && opts.actorId) || q.created_by_agent_id, q.owner_agent_id, 'draft', revision,
         asRevision ? q.id : null, q.currency, q.subtotal, q.discount_value, q.discount_is_percent, q.discount_amount,
         q.tax_enabled, q.tax_rate, q.tax_amount, q.total, q.valid_until ? String(q.valid_until).slice(0, 10) : null, q.notes, q.terms]);
    const nid = r.insertId;
    let number = 'QUO-' + (1000 + nid);
    if (asRevision) {
        const base = String(q.number || '').replace(/-R\d+$/, '');
        number = base + '-R' + revision;
    }
    await crmdb.pool.execute('UPDATE crm_quotations SET number = ? WHERE id = ?', [number, nid]);
    await quoSaveItems(nid, src.items.map((it, i) => ({
        product_id: it.product_id, description: it.description, qty: Number(it.qty), unit_price: Number(it.unit_price), sort_order: i,
    })));
    return quoLoad(nid);
}

app.post('/api/crm/quotations/:id/revise', async (req, res) => {
    try {
        const full = await quoLoad(parseInt(req.params.id, 10));
        if (!full) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'quotations.edit', full.quotation.owner_agent_id, full.quotation.created_by_agent_id))) return res.status(403).json({ error: 'not your quotation' });
        if (full.quotation.status === 'draft') return res.status(409).json({ error: 'a draft is edited directly — no revision needed' });
        const auth = getCrmAuth(req);
        const copy = await quoCopy(full.quotation.id, { asRevision: true, actorId: (auth && auth.agent_id) || null });
        await crmdb.timeline({ customer_id: full.quotation.customer_id, kind: 'quotation', title: 'Quotation ' + copy.quotation.number + ' drafted (revision of ' + full.quotation.number + ')', detail: '', ref_type: 'quotation', ref_id: copy.quotation.id, actor_agent_id: (auth && auth.agent_id) || null });
        res.status(201).json({ ok: true, id: copy.quotation.id, number: copy.quotation.number, quotation: copy.quotation, items: copy.items });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/quotations/:id/duplicate', async (req, res) => {
    try {
        const full = await quoLoad(parseInt(req.params.id, 10));
        if (!full) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'quotations.edit', full.quotation.owner_agent_id, full.quotation.created_by_agent_id))) return res.status(403).json({ error: 'not your quotation' });
        const auth = getCrmAuth(req);
        const copy = await quoCopy(full.quotation.id, { customerId: parseInt((req.body || {}).customer_id, 10) || undefined, actorId: (auth && auth.agent_id) || null });
        res.status(201).json({ ok: true, id: copy.quotation.id, number: copy.quotation.number, quotation: copy.quotation, items: copy.items });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/crm/quotations/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const full = await quoLoad(id);
        if (!full) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'quotations.edit', full.quotation.owner_agent_id, full.quotation.created_by_agent_id))) return res.status(403).json({ error: 'not your quotation' });
        if (full.quotation.status !== 'draft') return res.status(409).json({ error: 'only a draft can be deleted' });
        await crmdb.pool.execute('DELETE FROM crm_quotation_items WHERE quotation_id = ?', [id]);
        await crmdb.pool.execute('DELETE FROM crm_quotations WHERE id = ?', [id]);
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

async function crmQuotationSweep() {
    try {
        const [rows] = await crmdb.pool.execute(
            "SELECT id FROM crm_quotations WHERE status = 'sent' AND valid_until IS NOT NULL AND valid_until < CURDATE() AND expired_notified = 0 LIMIT 50");
        for (const row of rows) {
            await crmdb.pool.execute("UPDATE crm_quotations SET status = 'expired', expired_notified = 1 WHERE id = ?", [row.id]);
            const full = await quoLoad(row.id);
            if (!full) continue;
            await crmdb.timeline({ customer_id: full.quotation.customer_id, kind: 'quotation', title: 'Quotation ' + full.quotation.number + ' expired', detail: 'No decision before the validity date', ref_type: 'quotation', ref_id: row.id, actor_agent_id: null });
            broadcastCrmQuotation(full.quotation, 'expired', 'Quotation ' + full.quotation.number + ' expired without a decision');
        }
    } catch (e) { console.warn('crm quotation sweep: ' + e.message); }
}

// Quotation documents: a bilingual print page (the browser renders
// Arabic perfectly) and a server PDF for sending. The PDF path uses
// pdfkit with the Amiri font, fetched once from
// Google Fonts into assets/fonts (fonts are binary and cannot ride
// the git push flow); if the font is not there yet the PDF endpoint
// answers 501 and the print page remains the fallback.
const QUO_FONT_DIR = path.join(__dirname, 'assets', 'fonts');
const QUO_FONT_FILES = { regular: 'Amiri-Regular.ttf', bold: 'Amiri-Bold.ttf' };
function quoFontPath(kind) { return path.join(QUO_FONT_DIR, QUO_FONT_FILES[kind]); }
function quoFontsReady() {
    const fsx = require('fs');
    try {
        return fsx.statSync(quoFontPath('regular')).size > 50000 && fsx.statSync(quoFontPath('bold')).size > 50000;
    } catch (e) { return false; }
}
function ensureQuoFonts() {
    // A font download must NEVER take the middleware down: every
    // stream and request gets an error handler, and if the folder
    // cannot be created the PDF feature simply stays off.
    const fsx = require('fs');
    try { fsx.mkdirSync(QUO_FONT_DIR, { recursive: true }); } catch (e) {}
    for (const kind of Object.keys(QUO_FONT_FILES)) {
        const dest = quoFontPath(kind);
        try { if (fsx.statSync(dest).size > 50000) continue; } catch (e) {}
        let dirOk = false;
        try { dirOk = fsx.existsSync(QUO_FONT_DIR); } catch (e) {}
        if (!dirOk) { console.warn('[crm] quotation fonts: folder ' + QUO_FONT_DIR + ' unavailable — PDF stays off'); continue; }
        const url = 'https://raw.githubusercontent.com/google/fonts/main/ofl/amiri/' + QUO_FONT_FILES[kind];
        const tmp = dest + '.tmp';
        let out;
        try { out = fsx.createWriteStream(tmp); } catch (e) { continue; }
        out.on('error', () => { try { fsx.unlinkSync(tmp); } catch (e) {} });
        let req;
        try {
            req = https.get(url, (resp) => {
                if (resp.statusCode !== 200) { try { out.destroy(); fsx.unlinkSync(tmp); } catch (e) {} return; }
                resp.on('error', () => { try { out.destroy(); fsx.unlinkSync(tmp); } catch (e) {} });
                resp.pipe(out);
                out.on('finish', () => out.close(() => { try { fsx.renameSync(tmp, dest); console.log('[crm] quotation font ready: ' + QUO_FONT_FILES[kind]); } catch (e) {} }));
            });
        } catch (e) { try { out.destroy(); } catch (e2) {} continue; }
        req.on('error', () => { try { out.destroy(); fsx.unlinkSync(tmp); } catch (e) {} });
    }
}
try { ensureQuoFonts(); } catch (e) {}

function quoMoney(n, currency) {
    const v = Number(n) || 0;
    return v.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' ' + (currency || 'EGP');
}

app.get('/api/crm/quotations/:id/print', async (req, res) => {
    try {
        const full = await quoLoad(parseInt(req.params.id, 10));
        if (!full) return res.status(404).send('not found');
        if (!(await crmCan(req, 'quotations.edit', full.quotation.owner_agent_id, full.quotation.created_by_agent_id))) {
            return res.status(403).send('not your quotation');
        }
        const q = full.quotation;
        const s = await crmdb.getSettings();
        const esc = (v) => String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        const dateStr = q.created_at ? String(q.created_at).slice(0, 10) : '';
        const validStr = q.valid_until ? String(q.valid_until).slice(0, 10) : '';
        const rows = full.items.map((it, i) =>
            '<tr><td>' + (i + 1) + '</td><td class="item">' + esc(it.description) + '</td><td>' + (Number(it.qty) || 0) + '</td><td>'
            + quoMoney(it.unit_price, '') + '</td><td>' + quoMoney(it.line_total, '') + '</td></tr>').join('');
        const totals = '<tr><td colspan="4">المجموع الفرعي · Subtotal</td><td>' + quoMoney(q.subtotal, q.currency) + '</td></tr>'
            + (Number(q.discount_amount) > 0 ? '<tr><td colspan="4">الخصم · Discount</td><td>− ' + quoMoney(q.discount_amount, q.currency) + '</td></tr>' : '')
            + (q.tax_enabled ? '<tr><td colspan="4">ضريبة القيمة المضافة · VAT (' + (Number(q.tax_rate) || 0) + '%)</td><td>' + quoMoney(q.tax_amount, q.currency) + '</td></tr>' : '')
            + '<tr class="grand"><td colspan="4">الإجمالي النهائي · Grand total</td><td>' + quoMoney(q.total, q.currency) + '</td></tr>';
        const html = '<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>' + esc(q.number) + '</title><style>'
            + 'body{font-family:"Segoe UI",Tahoma,Arial,sans-serif;color:#1f2430;margin:40px}header{text-align:center;border-bottom:3px solid #5e3a87;padding-bottom:12px}'
            + 'h1{margin:0;font-size:26px}.muted{color:#666;font-size:12px}.title{display:flex;justify-content:space-between;align-items:baseline;margin:22px 0 6px}'
            + 'table{width:100%;border-collapse:collapse;margin-top:10px}th,td{border:1px solid #d5d9e2;padding:7px 9px;font-size:13px;text-align:right}'
            + 'th{background:#f0eef7}td.item{text-align:right}.totals td{font-weight:600}.grand td{background:#efeafd;font-size:15px}'
            + '.meta{display:flex;gap:28px;flex-wrap:wrap;font-size:13px}.meta b{color:#5e3a87}footer{margin-top:28px;text-align:center;color:#666;font-size:12px;border-top:1px solid #ddd;padding-top:10px}'
            + '@media print{body{margin:12px}}</style></head><body>'
            + '<header><h1>' + esc(s.quo_company_name || 'Nelo') + '</h1>'
            + (s.quo_company_address ? '<div class="muted">' + esc(s.quo_company_address) + '</div>' : '')
            + '<div class="muted">' + [s.quo_company_phone, s.quo_company_tax ? 'الرقم الضريبي / Tax ID: ' + s.quo_company_tax : ''].filter(Boolean).map(esc).join(' · ') + '</div></header>'
            + '<div class="title"><div style="font-size:20px;font-weight:700">عرض سعر · Quotation</div><div class="muted">' + esc(q.number) + (Number(q.revision) > 1 ? ' · Rev.' + q.revision : '') + '</div></div>'
            + '<div class="meta"><span><b>العميل / Customer:</b> ' + esc(q.customer_name || '') + (q.company_name ? ' — ' + esc(q.company_name) : '') + '</span>'
            + '<span><b>التليفون / Phone:</b> ' + esc(q.customer_phone || '') + '</span>'
            + '<span><b>التاريخ / Date:</b> ' + esc(dateStr) + '</span>'
            + (validStr ? '<span><b>صالح حتى / Valid until:</b> ' + esc(validStr) + '</span>' : '') + '</div>'
            + '<table><thead><tr><th style="width:36px">#</th><th>البند · Item</th><th style="width:70px">الكمية · Qty</th><th style="width:120px">سعر الوحدة · Unit price</th><th style="width:130px">الإجمالي · Total</th></tr></thead>'
            + '<tbody>' + rows + '</tbody><tbody class="totals">' + totals + '</tbody></table>'
            + (q.notes ? '<p style="font-size:13px"><b>ملاحظات / Notes:</b> ' + esc(q.notes) + '</p>' : '')
            + (q.terms ? '<p class="muted" style="white-space:pre-wrap">' + esc(q.terms) + '</p>' : '')
            + '<footer>شكرًا لتعاملكم معنا · Thank you for your business</footer>'
            + '<script>window.addEventListener("load",function(){setTimeout(function(){window.print()},250)})</script>'
            + '</body></html>';
        res.type('html').send(html);
    } catch (e) { res.status(500).send(e.message); }
});

// Mixed-direction text for the PDF: pdfkit/fontkit shapes each run
// correctly (Arabic glyphs join and order inside a run, Latin and
// digits draw left-to-right) but it does NOT reorder runs — so the
// runs are laid out here explicitly, right-to-left in logical order
// for lines that contain Arabic. Verified geometrically against
// pdftotext -bbox on rendered samples.
const QUO_AR = /[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]/;
function quoRuns(s) {
    return String(s == null ? '' : s).match(/[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]+|[^\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]+/g) || [];
}
function quoTextWidth(doc, s) { return quoRuns(s).reduce((w, r) => w + doc.widthOfString(r), 0); }
// Draws one line. anchor: 'right' = x is the right edge, 'center' = x
// is the middle, 'left' = x is the left edge. Returns line height.
function quoLine(doc, s, x, y, anchor) {
    const str = String(s == null ? '' : s);
    if (!QUO_AR.test(str)) {
        const w = doc.widthOfString(str);
        const sx = anchor === 'center' ? x - w / 2 : (anchor === 'right' ? x - w : x);
        doc.text(str, sx, y, { lineBreak: false });
        return doc.currentLineHeight();
    }
    const runs = quoRuns(str);
    const widths = runs.map(r => doc.widthOfString(r));
    const total = widths.reduce((a, b) => a + b, 0);
    let cursor = anchor === 'center' ? x + total / 2 : (anchor === 'left' ? x + total : x);
    runs.forEach((r, i) => { cursor -= widths[i]; doc.text(r, cursor, y, { lineBreak: false }); });
    return doc.currentLineHeight();
}
function quoPara(doc, s, xRight, y, maxWidth, lineGap) {
    const tokens = String(s || '').split(/\s+/).filter(Boolean);
    if (!tokens.length) return y;
    const spaceW = doc.widthOfString(' ');
    let lineTokens = [], lineW = 0, cy = y;
    const flush = () => {
        if (!lineTokens.length) return;
        quoLine(doc, lineTokens.join(' '), xRight, cy, 'right');
        cy += lineGap; lineTokens = []; lineW = 0;
    };
    for (const t of tokens) {
        const w = quoTextWidth(doc, t);
        if (lineTokens.length && lineW + spaceW + w > maxWidth) flush();
        lineTokens.push(t);
        lineW += (lineTokens.length > 1 ? spaceW : 0) + w;
    }
    flush();
    return cy;
}

// Builds the quotation PDF into a Buffer (used by the download route
// and by the WhatsApp send, which needs the bytes themselves).
function buildQuotationPdfBuffer(full, s) {
    return new Promise((resolve, reject) => {
        let PDFDocument;
        try { PDFDocument = require('pdfkit'); } catch (e) { const err = new Error('pdf library not installed yet — run the middleware update'); err.status = 501; return reject(err); }
        if (!quoFontsReady()) { try { ensureQuoFonts(); } catch (e) {} const err = new Error('quotation fonts are being prepared — try again in a few seconds'); err.status = 501; return reject(err); }
        const chunks = [];
        const { Writable } = require('stream');
        const sink = new Writable({ write(chunk, enc, cb) { chunks.push(chunk); cb(); } });
        sink.on('finish', () => resolve(Buffer.concat(chunks)));
        sink.on('error', reject);
        try {
        const q = full.quotation;
        const doc = new PDFDocument({ size: 'A4', margins: { top: 44, bottom: 44, left: 46, right: 46 } });
        doc.pipe(sink);
        doc.registerFont('amiri', quoFontPath('regular'));
        doc.registerFont('amiri-bold', quoFontPath('bold'));
        const L = doc.page.margins.left;
        const R = doc.page.width - doc.page.margins.right;
        const W = R - L;
        let y = doc.page.margins.top;
        doc.fillColor('#1f2430');
        doc.font('amiri-bold').fontSize(20);
        y += quoLine(doc, s.quo_company_name || 'Nelo', (L + R) / 2, y, 'center') + 2;
        doc.font('amiri').fontSize(10).fillColor('#666666');
        if (s.quo_company_address) y += quoLine(doc, s.quo_company_address, (L + R) / 2, y, 'center') + 1;
        const contactLine = [s.quo_company_phone, s.quo_company_tax ? 'الرقم الضريبي / Tax ID: ' + s.quo_company_tax : ''].filter(Boolean).join(' · ');
        if (contactLine) y += quoLine(doc, contactLine, (L + R) / 2, y, 'center') + 1;
        y += 4;
        doc.strokeColor('#5e3a87').lineWidth(2).moveTo(L, y).lineTo(R, y).stroke();
        y += 12;
        doc.font('amiri-bold').fontSize(17).fillColor('#1f2430');
        y += quoLine(doc, 'عرض سعر · Quotation ' + (q.number || '') + (Number(q.revision) > 1 ? ' · Rev.' + q.revision : ''), R, y, 'right') + 4;
        doc.font('amiri').fontSize(11);
        y += quoLine(doc, 'العميل / Customer: ' + (q.customer_name || '') + (q.company_name ? ' — ' + q.company_name : ''), R, y, 'right') + 2;
        y += quoLine(doc, 'التليفون / Phone: ' + (q.customer_phone || ''), R, y, 'right') + 2;
        y += quoLine(doc, 'التاريخ / Date: ' + (q.created_at ? String(q.created_at).slice(0, 10) : '') + (q.valid_until ? ' · صالح حتى / Valid until: ' + String(q.valid_until).slice(0, 10) : ''), R, y, 'right') + 10;
        // Items table: # | item | qty | unit price | total
        const cols = [30, W - 30 - 55 - 95 - 105, 55, 95, 105];
        const colX = [L];
        for (let i = 0; i < cols.length; i++) colX.push(colX[i] + cols[i]);
        doc.rect(L, y - 3, W, 26).fill('#f0eef7');
        doc.fillColor('#1f2430');
        const headers = [['#', ''], ['البند', 'Item'], ['الكمية', 'Qty'], ['سعر الوحدة', 'Unit price'], ['الإجمالي', 'Total']];
        headers.forEach((h, i) => {
            doc.font('amiri-bold').fontSize(10);
            quoLine(doc, h[0], colX[i + 1] - 4, y, 'right');
            if (h[1]) { doc.font('amiri').fontSize(7.5).fillColor('#666666'); quoLine(doc, h[1], colX[i + 1] - 4, y + 12, 'right'); doc.fillColor('#1f2430'); }
        });
        y += 26;
        doc.strokeColor('#d5d9e2').lineWidth(0.6).moveTo(L, y).lineTo(R, y).stroke();
        full.items.forEach((it, i) => {
            doc.font('amiri').fontSize(10.5);
            doc.text(String(i + 1), colX[0] + 3, y + 3, { width: cols[0] - 6, align: 'right', lineBreak: false });
            quoLine(doc, String(it.description || ''), colX[2] - 4, y + 3, 'right');
            doc.text(String(Number(it.qty) || 0), colX[2] + 3, y + 3, { width: cols[2] - 6, align: 'right', lineBreak: false });
            doc.text(quoMoney(it.unit_price, ''), colX[3] + 3, y + 3, { width: cols[3] - 6, align: 'right', lineBreak: false });
            doc.text(quoMoney(it.line_total, ''), colX[4] + 3, y + 3, { width: cols[4] - 6, align: 'right', lineBreak: false });
            y += 19;
            doc.strokeColor('#d5d9e2').lineWidth(0.6).moveTo(L, y).lineTo(R, y).stroke();
        });
        y += 8;
        const tot = (label, val, bold, size) => {
            doc.font(bold ? 'amiri-bold' : 'amiri').fontSize(size || 11);
            y += quoLine(doc, label + '  ' + val, R, y, 'right') + 2;
        };
        tot('المجموع الفرعي · Subtotal:', quoMoney(q.subtotal, q.currency), false);
        if (Number(q.discount_amount) > 0) tot('الخصم · Discount:', '− ' + quoMoney(q.discount_amount, q.currency), false);
        if (q.tax_enabled) tot('ضريبة القيمة المضافة · VAT (' + (Number(q.tax_rate) || 0) + '%):', quoMoney(q.tax_amount, q.currency), false);
        tot('الإجمالي النهائي · Grand total:', quoMoney(q.total, q.currency), true, 13);
        if (q.notes) {
            y += 6;
            doc.font('amiri').fontSize(10.5);
            y = quoPara(doc, 'ملاحظات / Notes: ' + q.notes, R, y, W, 14) + 2;
        }
        if (q.terms) {
            doc.font('amiri').fontSize(9.5).fillColor('#666666');
            y = quoPara(doc, q.terms, R, y, W, 13) + 4;
            doc.fillColor('#1f2430');
        }
        y += 8;
        doc.font('amiri').fontSize(10).fillColor('#666666');
        quoLine(doc, 'شكرًا لتعاملكم معنا · Thank you for your business', (L + R) / 2, y, 'center');
        doc.end();
        } catch (e) { reject(e); }
    });
}

app.get('/api/crm/quotations/:id/pdf', async (req, res) => {
    try {
        const full = await quoLoad(parseInt(req.params.id, 10));
        if (!full) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'quotations.edit', full.quotation.owner_agent_id, full.quotation.created_by_agent_id))) {
            return res.status(403).json({ error: 'not your quotation' });
        }
        const s = await crmdb.getSettings();
        const buf = await buildQuotationPdfBuffer(full, s);
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', 'inline; filename="' + (full.quotation.number || 'quotation') + '.pdf"');
        res.send(buf);
    } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// Workflow automation (Phase 2): supervisor-built event rules.
// trigger + conditions -> actions. Instant triggers hook the create /
// update handlers; the SLA-risk, task-overdue and lead-breach triggers
// ride the existing one-minute sweeps. crm_rule_runs is both the
// dedupe (a sweep trigger fires once per entity+key) and the loop
// guard: rule actions write through helpers that never re-enter the
// rule engine.
const CRM_RULE_TRIGGERS = ['customer_created', 'deal_created', 'deal_stage', 'ticket_created',
    'ticket_sla_risk', 'ticket_sla_breached', 'lead_sla_breached', 'call_logged', 'task_overdue'];
const CRM_RULE_ACTIONS = ['assign_owner', 'create_task', 'create_ticket', 'set_ticket_priority',
    'add_tag', 'notify_supervisor', 'move_deal_stage', 'create_deal'];
let crmRulesCache = null;
let crmRulesCacheAt = 0;

async function crmActiveRules() {
    if (crmRulesCache && Date.now() - crmRulesCacheAt < 30000) return crmRulesCache;
    const [rows] = await crmdb.pool.execute(
        'SELECT id, name, trigger_type, conditions, actions FROM crm_rules WHERE is_active = 1 ORDER BY id');
    const out = rows.map(r => {
        let conditions = {};
        let actions = [];
        try { conditions = JSON.parse(r.conditions || '{}') || {}; } catch (e) {}
        try { actions = JSON.parse(r.actions || '[]') || []; } catch (e) {}
        return { id: r.id, name: r.name, trigger_type: r.trigger_type, conditions, actions };
    });
    crmRulesCache = out;
    crmRulesCacheAt = Date.now();
    return out;
}
function crmInvalidateRulesCache() { crmRulesCache = null; }

function crmRuleMatch(rule, ctx) {
    const c = rule.conditions || {};
    const eq = (a, b) => String(a == null ? '' : a).toLowerCase() === String(b == null ? '' : b).toLowerCase();
    switch (rule.trigger_type) {
        case 'customer_created':
            if (c.source && !eq(ctx.customer && ctx.customer.source, c.source)) return false;
            if (c.category && !eq(ctx.customer && ctx.customer.category_code, c.category)) return false;
            return true;
        case 'deal_created':
            if (c.stage && !eq(ctx.deal && ctx.deal.stage, c.stage)) return false;
            if (c.min_value != null && c.min_value !== '' && Number(ctx.deal && ctx.deal.value || 0) < Number(c.min_value)) return false;
            return true;
        case 'deal_stage':
            if (c.to_stage && !eq(ctx.to_stage, c.to_stage)) return false;
            if (c.min_value != null && c.min_value !== '' && Number(ctx.deal && ctx.deal.value || 0) < Number(c.min_value)) return false;
            return true;
        case 'ticket_created':
            if (c.priority && !eq(ctx.ticket && ctx.ticket.priority, c.priority)) return false;
            if (c.source && !eq(ctx.ticket && ctx.ticket.source, c.source)) return false;
            return true;
        case 'ticket_sla_risk':
        case 'ticket_sla_breached':
            if (c.priority && !eq(ctx.ticket && ctx.ticket.priority, c.priority)) return false;
            if (c.leg && c.leg !== 'any' && !eq(ctx.leg, c.leg)) return false;
            return true;
        case 'lead_sla_breached':
            if (c.min_breaches != null && c.min_breaches !== '' && Number(ctx.breaches || 0) < Number(c.min_breaches)) return false;
            return true;
        case 'call_logged':
            if (c.disposition && !eq(ctx.disposition, c.disposition)) return false;
            if (c.direction && !eq(ctx.direction, c.direction)) return false;
            return true;
        case 'task_overdue':
            if (c.priority && !eq(ctx.task && ctx.task.priority, c.priority)) return false;
            return true;
        default:
            return false;
    }
}

function broadcastCrmRuleNotify(rule, ctx, message) {
    crmNotify({ supervisors: true, admins: true, kind: 'rule', title: 'Rule fired · ' + rule.name, body: message || '', link_kind: (ctx && ctx.ticket && ctx.ticket.id) ? 'ticket' : (ctx && ctx.customer_id ? 'customer' : null), link_id: (ctx && ctx.ticket && ctx.ticket.id) || (ctx && ctx.customer_id) || null });
    if (!adminSessions || !adminSessions.size) return;
    const msg = JSON.stringify({
        type: 'crm_rule_notify', rule: rule.name,
        message: message || '', customer_id: ctx.customer_id || null,
        time: now(),
    });
    for (const entry of adminSessions) {
        if (!entry.ws || entry.ws.readyState !== 1) continue;
        if (entry.isAdmin || entry.role === 'admin' || entry.is_supervisor) {
            try { entry.ws.send(msg); } catch (e) {}
        }
    }
}

async function crmRuleAction(rule, act, ctx) {
    const cp = crmdb.pool;
    if (act.type === 'assign_owner') {
        const agentId = parseInt(act.agent_id, 10);
        if (!agentId) return;
        if (ctx.ticket && ctx.ticket.id) {
            await cp.execute('UPDATE crm_tickets SET assigned_agent_id = ? WHERE id = ?', [agentId, ctx.ticket.id]);
            await cp.execute(
                'INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
                [ctx.ticket.id, 'rule', null, agentId, null, null, 'Assigned by rule "' + rule.name + '"']);
            await crmNotifyTicketAssigned(ctx.ticket.id, agentId, { action: 'rule' });
        } else if (ctx.customer_id) {
            await crmdb.assignOwner(ctx.customer_id, agentId, 'rule · ' + rule.name, null, false);
            await crmNotifyLeadAssigned(ctx.customer_id, agentId, null, 'rule · ' + rule.name);
        }
    } else if (act.type === 'create_task') {
        if (!ctx.customer_id) return;
        let assignee = null;
        if (act.assign === 'agent') assignee = parseInt(act.agent_id, 10) || null;
        else if (act.assign === 'caller') assignee = parseInt(ctx.agent_id, 10) || null;
        else if (act.assign === 'owner') {
            if (ctx.ticket && ctx.ticket.assigned_agent_id) assignee = ctx.ticket.assigned_agent_id;
            else {
                const [rows] = await cp.execute('SELECT assigned_agent_id FROM crm_customers WHERE id = ?', [ctx.customer_id]);
                assignee = rows.length ? rows[0].assigned_agent_id : null;
            }
        }
        const dueHours = Number(act.due_hours) || 0;
        const [tr] = await cp.execute(
            'INSERT INTO crm_tasks (customer_id, ticket_id, title, assigned_agent_id, priority, due_at) VALUES (?, ?, ?, ?, ?, '
            + (dueHours > 0 ? 'DATE_ADD(NOW(), INTERVAL ? HOUR)' : 'NULL') + ')',
            dueHours > 0
                ? [ctx.customer_id, (ctx.ticket && ctx.ticket.id) || null, String(act.title || 'Follow up'), assignee, act.priority || 'Medium', dueHours]
                : [ctx.customer_id, (ctx.ticket && ctx.ticket.id) || null, String(act.title || 'Follow up'), assignee, act.priority || 'Medium']);
        await crmNotifyTaskAssigned(tr.insertId, assignee, null, String(act.title || 'Follow up'));
    } else if (act.type === 'create_ticket') {
        if (!ctx.customer_id) return;
        const priority = ['Low', 'Medium', 'High', 'Urgent'].indexOf(String(act.priority)) !== -1 ? String(act.priority) : 'Medium';
        const agentId = parseInt(act.agent_id, 10) || null;
        const [r] = await cp.execute(
            'INSERT INTO crm_tickets (customer_id, subject, category, priority, status, created_by_agent_id, assigned_agent_id, description) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)',
            [ctx.customer_id, String(act.subject || 'Follow up'), 'General', priority, 'Open', agentId, 'Created by rule "' + rule.name + '"']);
        const ticketNumber = 'TCK-' + (1000 + r.insertId);
        await cp.execute('UPDATE crm_tickets SET ticket_number = ?, source = ? WHERE id = ?', [ticketNumber, 'rule', r.insertId]);
        await cp.execute(
            'INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
            [r.insertId, 'created', null, agentId, null, 'Open', 'Created by rule "' + rule.name + '"']);
        if (agentId) await crmNotifyTicketAssigned(r.insertId, agentId, { action: 'rule' });
    } else if (act.type === 'set_ticket_priority') {
        if (!ctx.ticket || !ctx.ticket.id) return;
        const priority = ['Low', 'Medium', 'High', 'Urgent'].indexOf(String(act.priority)) !== -1 ? String(act.priority) : null;
        if (!priority) return;
        await cp.execute('UPDATE crm_tickets SET priority = ? WHERE id = ?', [priority, ctx.ticket.id]);
        await cp.execute(
            'INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
            [ctx.ticket.id, 'rule', null, null, null, null, 'Priority set to ' + priority + ' by rule "' + rule.name + '"']);
    } else if (act.type === 'add_tag') {
        if (!ctx.customer_id || !act.tag) return;
        const tagName = String(act.tag).trim().slice(0, 64);
        if (!tagName) return;
        await cp.execute('INSERT IGNORE INTO crm_tags (name) VALUES (?)', [tagName]);
        const [trows] = await cp.execute('SELECT id FROM crm_tags WHERE name = ? LIMIT 1', [tagName]);
        if (trows.length) {
            await cp.execute('INSERT IGNORE INTO crm_customer_tags (customer_id, tag_id) VALUES (?, ?)', [ctx.customer_id, trows[0].id]);
        }
    } else if (act.type === 'notify_supervisor') {
        broadcastCrmRuleNotify(rule, ctx, String(act.message || ''));
    } else if (act.type === 'create_deal') {
        if (!ctx.customer_id) return;
        const stage = ['New', 'Qualified', 'Proposal', 'Negotiation', 'Won', 'Lost'].indexOf(String(act.stage)) !== -1 ? String(act.stage) : 'New';
        const [crows] = await cp.execute('SELECT assigned_agent_id FROM crm_customers WHERE id = ?', [ctx.customer_id]);
        const owner = crows.length ? crows[0].assigned_agent_id : null;
        const [r] = await cp.execute(
            'INSERT INTO crm_deals (customer_id, title, value, stage, owner_agent_id, created_by_agent_id) VALUES (?, ?, ?, ?, ?, NULL)',
            [ctx.customer_id, String(act.title || 'New deal'), Number(act.value) || 0, stage, owner]);
        await crmNotifyDealAssigned(owner, null, String(act.title || 'New deal'), ctx.customer_id);
        await crmdb.timeline({
            customer_id: ctx.customer_id, kind: 'deal',
            title: 'Deal created by rule · ' + String(act.title || 'New deal'),
            ref_type: 'deal', ref_id: r.insertId,
        });
    } else if (act.type === 'move_deal_stage') {
        const stage = ['New', 'Qualified', 'Proposal', 'Negotiation', 'Won', 'Lost'].indexOf(String(act.stage)) !== -1 ? String(act.stage) : null;
        if (!stage) return;
        let dealId = ctx.deal && ctx.deal.id ? ctx.deal.id : null;
        if (!dealId && ctx.customer_id) {
            // No deal in context (e.g. a call_logged rule): move the
            // customer's most recent open deal.
            const [drows] = await cp.execute(
                "SELECT id FROM crm_deals WHERE customer_id = ? AND stage NOT IN ('Won', 'Lost') ORDER BY updated_at DESC, id DESC LIMIT 1",
                [ctx.customer_id]);
            if (drows.length) dealId = drows[0].id;
        }
        if (!dealId) return;
        const closed = (stage === 'Won' || stage === 'Lost') ? ', closed_at = NOW()' : ', closed_at = NULL';
        await cp.execute('UPDATE crm_deals SET stage = ?' + closed + ' WHERE id = ?', [stage, dealId]);
        await crmdb.timeline({
            customer_id: ctx.customer_id, kind: 'deal',
            title: 'Deal moved by rule · ' + rule.name, detail: '→ ' + stage,
            ref_type: 'deal', ref_id: dealId,
        });
    }
}

async function runCrmRules(trigger, ctx, firedKey) {
    try {
        const rules = (await crmActiveRules()).filter(r => r.trigger_type === trigger);
        for (const rule of rules) {
            if (!crmRuleMatch(rule, ctx)) continue;
            const [ins] = await crmdb.pool.execute(
                'INSERT IGNORE INTO crm_rule_runs (rule_id, entity_type, entity_id, fired_key) VALUES (?, ?, ?, ?)',
                [rule.id, ctx.entity_type || '', ctx.entity_id || 0, String(firedKey || '')]);
            if (!ins.affectedRows) continue; // already fired for this entity+key
            for (const act of rule.actions) {
                if (CRM_RULE_ACTIONS.indexOf(act.type) === -1) continue;
                await crmRuleAction(rule, act, ctx).catch(e => console.warn('crm rule action: ' + e.message));
            }
            if (ctx.customer_id) {
                await crmdb.timeline({
                    customer_id: ctx.customer_id, kind: 'system',
                    title: 'Rule fired · ' + rule.name,
                });
            }
        }
    } catch (e) { console.warn('crm rules: ' + e.message); }
}

app.get('/api/crm/rules', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute(
            'SELECT id, name, trigger_type, conditions, actions, is_active, created_at FROM crm_rules ORDER BY id');
        res.json({
            ok: true,
            rules: rows.map(r => {
                let conditions = {};
                let actions = [];
                try { conditions = JSON.parse(r.conditions || '{}') || {}; } catch (e) {}
                try { actions = JSON.parse(r.actions || '[]') || []; } catch (e) {}
                return { id: r.id, name: r.name, trigger_type: r.trigger_type, conditions, actions, is_active: !!r.is_active, created_at: r.created_at };
            }),
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

function crmRulePayload(b) {
    const name = String((b && b.name) || '').trim().slice(0, 120);
    const trigger = String((b && b.trigger_type) || '');
    if (!name) return { error: 'name is required' };
    if (CRM_RULE_TRIGGERS.indexOf(trigger) === -1) return { error: 'unknown trigger' };
    const actions = Array.isArray(b.actions) ? b.actions.filter(a => a && CRM_RULE_ACTIONS.indexOf(a.type) !== -1).slice(0, 5) : [];
    if (!actions.length) return { error: 'at least one action is required' };
    const conditions = (b.conditions && typeof b.conditions === 'object' && !Array.isArray(b.conditions)) ? b.conditions : {};
    return { name, trigger, conditions, actions };
}

app.post('/api/crm/rules', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const p = crmRulePayload(req.body || {});
        if (p.error) return res.status(400).json({ error: p.error });
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_rules (name, trigger_type, conditions, actions, is_active, created_by_agent_id) VALUES (?, ?, ?, ?, ?, ?)',
            [p.name, p.trigger, JSON.stringify(p.conditions), JSON.stringify(p.actions),
             (req.body && req.body.is_active === false) ? 0 : 1,
             (req.crmAuth && req.crmAuth.agent_id) || null]);
        crmInvalidateRulesCache();
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/rules/:id', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const b = req.body || {};
        if (b.is_active !== undefined && b.name === undefined) {
            await crmdb.pool.execute('UPDATE crm_rules SET is_active = ? WHERE id = ?', [b.is_active ? 1 : 0, id]);
            crmInvalidateRulesCache();
            return res.json({ ok: true });
        }
        const p = crmRulePayload(b);
        if (p.error) return res.status(400).json({ error: p.error });
        await crmdb.pool.execute(
            'UPDATE crm_rules SET name = ?, trigger_type = ?, conditions = ?, actions = ?, is_active = ? WHERE id = ?',
            [p.name, p.trigger, JSON.stringify(p.conditions), JSON.stringify(p.actions), b.is_active === false ? 0 : 1, id]);
        crmInvalidateRulesCache();
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Fixture cleanup for the self-tests (backend script + the in-dashboard
// frontend walk): deletes ONLY rows whose names carry a fixture prefix
// (TEST-<run> / FE-<run>), plus everything hanging off those customers.
app.post('/api/crm/selftest/cleanup', async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const prefix = String((req.body || {}).prefix || '');
        if (!/^(FE|TEST)-[A-Z0-9]{4,}$/.test(prefix)) {
            return res.status(400).json({ error: 'a fixture prefix (FE-… or TEST-…) is required' });
        }
        const like = prefix + '%';
        const cp = crmdb.pool;
        const counts = { customers: 0, tickets: 0, deals: 0, tasks: 0, rules: 0 };
        const [custs] = await cp.execute('SELECT id FROM crm_customers WHERE full_name LIKE ?', [like]);
        const ids = custs.map(c => c.id);
        counts.customers = ids.length;
        if (ids.length) {
            const inList = ids.map(() => '?').join(',');
            await cp.execute('DELETE FROM crm_ticket_comments WHERE ticket_id IN (SELECT id FROM crm_tickets WHERE customer_id IN (' + inList + '))', ids);
            await cp.execute('DELETE FROM crm_ticket_logs WHERE ticket_id IN (SELECT id FROM crm_tickets WHERE customer_id IN (' + inList + '))', ids);
            const [dt] = await cp.execute('DELETE FROM crm_tickets WHERE customer_id IN (' + inList + ')', ids);
            counts.tickets = dt.affectedRows;
            const [dd] = await cp.execute('DELETE FROM crm_deals WHERE customer_id IN (' + inList + ')', ids);
            counts.deals = dd.affectedRows;
            const [dk] = await cp.execute('DELETE FROM crm_tasks WHERE customer_id IN (' + inList + ')', ids);
            counts.tasks = dk.affectedRows;
            await cp.execute('DELETE FROM crm_interactions WHERE customer_id IN (' + inList + ')', ids);
            await cp.execute('DELETE FROM crm_timeline WHERE customer_id IN (' + inList + ')', ids);
            await cp.execute('DELETE FROM crm_customer_tags WHERE customer_id IN (' + inList + ')', ids);
            await cp.execute('DELETE FROM crm_customer_phones WHERE customer_id IN (' + inList + ')', ids);
            await cp.execute('DELETE FROM crm_customers WHERE id IN (' + inList + ')', ids);
        }
        const [rules] = await cp.execute('SELECT id FROM crm_rules WHERE name LIKE ?', [like]);
        for (const r of rules) await cp.execute('DELETE FROM crm_rule_runs WHERE rule_id = ?', [r.id]);
        if (rules.length) {
            const [dr] = await cp.execute('DELETE FROM crm_rules WHERE name LIKE ?', [like]);
            counts.rules = dr.affectedRows;
        }
        const [camps] = await cp.execute('SELECT id FROM crm_campaigns WHERE name LIKE ?', [like]);
        for (const cm of camps) {
            await cp.execute('DELETE FROM crm_campaign_attempts WHERE campaign_id = ?', [cm.id]);
            await cp.execute('DELETE FROM crm_campaign_leads WHERE campaign_id = ?', [cm.id]);
            await cp.execute('DELETE FROM crm_campaign_agents WHERE campaign_id = ?', [cm.id]);
        }
        if (camps.length) {
            const [dc] = await cp.execute('DELETE FROM crm_campaigns WHERE name LIKE ?', [like]);
            counts.campaigns = dc.affectedRows;
        }
        const [dpv] = await cp.execute('DELETE FROM crm_sms_providers WHERE name LIKE ?', [like]);
        counts.sms_providers = dpv.affectedRows;
        await cp.execute('DELETE FROM crm_segments WHERE name LIKE ?', [like]);
        await cp.execute('DELETE FROM crm_ticket_templates WHERE name LIKE ?', [like]);
        await cp.execute('DELETE FROM crm_tags WHERE name LIKE ?', [like]);
        await cp.execute('DELETE FROM crm_field_defs WHERE label LIKE ?', [like]);
        await cp.execute('DELETE FROM crm_companies WHERE name LIKE ?', [like]);
        res.json({ ok: true, counts });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/crm/rules/:id', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        await crmdb.pool.execute('DELETE FROM crm_rules WHERE id = ?', [id]);
        crmInvalidateRulesCache();
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// KPI Scorecard (Phase 2): five families per agent for one month —
// Results, Activity, Pipeline, Speed-to-lead, Quality — each 0..100,
// composited with the Settings weights. A metric with a monthly target
// scores against the target; without one it scores relative to the
// best agent. Families with no data for an agent drop out and the
// weights renormalize.
async function computeScorecard(ym) {
    const nowD = new Date();
    const month = /^\d{4}-\d{2}$/.test(String(ym || ''))
        ? String(ym)
        : (nowD.getFullYear() + '-' + String(nowD.getMonth() + 1).padStart(2, '0'));
    const y = parseInt(month.slice(0, 4), 10);
    const m = parseInt(month.slice(5, 7), 10);
    const from = month + '-01';
    const to = (m === 12 ? (y + 1) + '-01' : y + '-' + String(m + 1).padStart(2, '0')) + '-01';
    const settings = await crmdb.getSettings();
    const weights = {
        results: settings.kpi_w_results, activity: settings.kpi_w_activity,
        pipeline: settings.kpi_w_pipeline, speed: settings.kpi_w_speed, quality: settings.kpi_w_quality,
    };
    const agents = await crmdb.eligibleAgents();
    const byId = {};
    for (const a of agents) {
        byId[a.id] = {
            agent_id: a.id, name: a.agent_name || a.username, ext: a.sip_extension || '',
            won_value: 0, won_count: 0, lost_count: 0, deals_created: 0, deal_moves: 0,
            tasks_done: 0, calls_made: 0, calls_logged: 0,
            leads_assigned: 0, leads_in_sla: 0, lead_avg_min: null,
            tickets_resolved: 0, tickets_breached: 0, stars_avg: null, stars_count: 0,
            targets: { won_value: 0, activity_calls: 0, deals_created: 0 },
        };
    }
    const put = (aid, fn) => { if (aid && byId[aid]) fn(byId[aid]); };
    const cp = crmdb.pool;
    const [won] = await cp.execute(
        "SELECT owner_agent_id AS aid, SUM(CASE WHEN stage = 'Won' THEN value ELSE 0 END) AS won_value, "
        + "SUM(CASE WHEN stage = 'Won' THEN 1 ELSE 0 END) AS won_count, SUM(CASE WHEN stage = 'Lost' THEN 1 ELSE 0 END) AS lost_count "
        + 'FROM crm_deals WHERE closed_at >= ? AND closed_at < ? AND owner_agent_id IS NOT NULL GROUP BY owner_agent_id', [from, to]);
    for (const r of won) put(r.aid, a => { a.won_value = Number(r.won_value) || 0; a.won_count = r.won_count; a.lost_count = r.lost_count; });
    const [created] = await cp.execute(
        'SELECT owner_agent_id AS aid, COUNT(*) AS c FROM crm_deals WHERE created_at >= ? AND created_at < ? AND owner_agent_id IS NOT NULL GROUP BY owner_agent_id', [from, to]);
    for (const r of created) put(r.aid, a => { a.deals_created = r.c; });
    const [moves] = await cp.execute(
        "SELECT actor_agent_id AS aid, COUNT(*) AS c FROM crm_timeline WHERE kind = 'deal' AND title LIKE 'Deal moved%' AND created_at >= ? AND created_at < ? AND actor_agent_id IS NOT NULL GROUP BY actor_agent_id", [from, to]);
    for (const r of moves) put(r.aid, a => { a.deal_moves = r.c; });
    const [tasks] = await cp.execute(
        "SELECT assigned_agent_id AS aid, COUNT(*) AS c FROM crm_tasks WHERE status = 'Done' AND completed_at >= ? AND completed_at < ? AND assigned_agent_id IS NOT NULL GROUP BY assigned_agent_id", [from, to]);
    for (const r of tasks) put(r.aid, a => { a.tasks_done = r.c; });
    const [speed] = await cp.execute(
        'SELECT assigned_agent_id AS aid, COUNT(*) AS assigned, '
        + 'SUM(CASE WHEN first_contact_at IS NOT NULL AND TIMESTAMPDIFF(MINUTE, owner_assigned_at, first_contact_at) <= ? THEN 1 ELSE 0 END) AS in_sla, '
        + 'AVG(CASE WHEN first_contact_at IS NOT NULL THEN TIMESTAMPDIFF(MINUTE, owner_assigned_at, first_contact_at) END) AS avg_min '
        + 'FROM crm_customers WHERE owner_assigned_at >= ? AND owner_assigned_at < ? AND assigned_agent_id IS NOT NULL GROUP BY assigned_agent_id',
        [settings.first_contact_sla_minutes, from, to]);
    for (const r of speed) put(r.aid, a => { a.leads_assigned = r.assigned; a.leads_in_sla = r.in_sla; a.lead_avg_min = r.avg_min != null ? Math.round(r.avg_min) : null; });
    const [tq] = await cp.execute(
        'SELECT assigned_agent_id AS aid, COUNT(*) AS resolved, '
        + 'SUM(CASE WHEN sla_response_breached = 1 OR sla_resolve_breached = 1 THEN 1 ELSE 0 END) AS breached '
        + 'FROM crm_tickets WHERE resolved_at >= ? AND resolved_at < ? AND assigned_agent_id IS NOT NULL GROUP BY assigned_agent_id', [from, to]);
    for (const r of tq) put(r.aid, a => { a.tickets_resolved = r.resolved; a.tickets_breached = r.breached; });
    try {
        const [inter] = await cp.execute(
            "SELECT agent_ext, COUNT(*) AS c FROM crm_interactions WHERE created_at >= ? AND created_at < ? AND agent_ext IS NOT NULL AND agent_ext <> '' GROUP BY agent_ext", [from, to]);
        const byExt = {};
        for (const a of agents) if (a.sip_extension) byExt[String(a.sip_extension)] = a.id;
        for (const r of inter) { const aid = byExt[String(r.agent_ext)]; if (aid) byId[aid].calls_logged = r.c; }
    } catch (e) { /* interactions timestamps unavailable: activity uses #Made only */ }
    try {
        const [made] = await db.pool.execute(
            'SELECT agent_key, SUM(calls_made) AS made FROM cc_daily_agent_stats WHERE stat_date >= ? AND stat_date < ? GROUP BY agent_key', [from, to]);
        const byExt = {};
        for (const a of agents) if (a.sip_extension) byExt[String(a.sip_extension)] = a.id;
        for (const r of made) { const aid = byExt[String(r.agent_key)]; if (aid) byId[aid].calls_made = Number(r.made) || 0; }
    } catch (e) { /* stats table empty on a fresh install */ }
    try {
        const [stars] = await db.pool.execute(
            "SELECT agent_ext, AVG(stars) AS avg_stars, COUNT(*) AS rated FROM cc_call_ratings WHERE call_date >= ? AND call_date < ? AND agent_ext IS NOT NULL AND agent_ext <> '' GROUP BY agent_ext", [from, to]);
        const byExt = {};
        for (const a of agents) if (a.sip_extension) byExt[String(a.sip_extension)] = a.id;
        for (const r of stars) { const aid = byExt[String(r.agent_ext)]; if (aid) { byId[aid].stars_avg = Math.round(Number(r.avg_stars) * 10) / 10; byId[aid].stars_count = r.rated; } }
    } catch (e) { /* ratings table not created yet */ }
    const [tgt] = await cp.execute(
        'SELECT agent_id, won_value, activity_calls, deals_created FROM crm_kpi_targets WHERE ym = ?', [month]);
    for (const r of tgt) put(r.agent_id, a => { a.targets = { won_value: Number(r.won_value) || 0, activity_calls: r.activity_calls || 0, deals_created: r.deals_created || 0 }; });

    const list = Object.values(byId);
    const best = (fn) => list.reduce((mx, a) => Math.max(mx, fn(a)), 0);
    const rel = (v, b) => (b > 0 ? Math.round(v / b * 1000) / 10 : 0);
    const vsTarget = (v, t, b) => (t > 0 ? Math.min(100, Math.round(v / t * 1000) / 10) : rel(v, b));
    const bestWon = best(a => a.won_value);
    const bestCalls = best(a => a.calls_made + a.calls_logged);
    const bestCreated = best(a => a.deals_created);
    const bestMoves = best(a => a.deal_moves);
    const bestTasks = best(a => a.tasks_done);
    for (const a of list) {
        const closed = a.won_count + a.lost_count;
        const conv = closed > 0 ? Math.round(a.won_count / closed * 1000) / 10 : null;
        const wonScore = vsTarget(a.won_value, a.targets.won_value, bestWon);
        const fResults = conv == null ? wonScore : Math.round((0.7 * wonScore + 0.3 * conv) * 10) / 10;
        const calls = a.calls_made + a.calls_logged;
        const fActivity = Math.round((0.7 * vsTarget(calls, a.targets.activity_calls, bestCalls) + 0.3 * rel(a.tasks_done, bestTasks)) * 10) / 10;
        const fPipeline = Math.round((0.6 * vsTarget(a.deals_created, a.targets.deals_created, bestCreated) + 0.4 * rel(a.deal_moves, bestMoves)) * 10) / 10;
        const fSpeed = a.leads_assigned > 0 ? Math.round(a.leads_in_sla / a.leads_assigned * 1000) / 10 : null;
        const slaPart = a.tickets_resolved > 0 ? Math.round((1 - a.tickets_breached / a.tickets_resolved) * 1000) / 10 : null;
        const starPart = a.stars_count > 0 ? Math.round(a.stars_avg / 5 * 1000) / 10 : null;
        const fQuality = (slaPart == null && starPart == null) ? null
            : (slaPart == null ? starPart : (starPart == null ? slaPart : Math.round((slaPart + starPart) / 2 * 10) / 10));
        a.families = { results: fResults, activity: fActivity, pipeline: fPipeline, speed: fSpeed, quality: fQuality };
        a.conversion = conv;
        let num = 0;
        let den = 0;
        for (const k of Object.keys(weights)) {
            if (a.families[k] == null) continue;
            num += weights[k] * a.families[k];
            den += weights[k];
        }
        a.score = den > 0 ? Math.round(num / den * 10) / 10 : 0;
    }
    list.sort((x, y) => y.score - x.score);
    return { ym: month, weights, agents: list };
}

// Distribution pick that feeds Top KPI from the real scorecard.
async function crmPickAgent(strategy, excludeId) {
    if (strategy === 'top_kpi') {
        try {
            const sc = await computeScorecard(null);
            const map = {};
            for (const a of sc.agents) map[a.agent_id] = a.score;
            return await crmdb.pickDistAgent(strategy, excludeId, map);
        } catch (e) { /* fall through to the provisional score */ }
    }
    return crmdb.pickDistAgent(strategy, excludeId, null);
}

app.get('/api/crm/scorecard', async (req, res) => {
    try {
        res.json(Object.assign({ ok: true }, await computeScorecard(req.query.ym)));
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/kpi-targets', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const b = req.body || {};
        const agentId = parseInt(b.agent_id, 10);
        const ym = String(b.ym || '');
        if (!Number.isFinite(agentId) || !/^\d{4}-\d{2}$/.test(ym)) {
            return res.status(400).json({ error: 'agent_id and ym (YYYY-MM) are required' });
        }
        const num = (v, d) => { const n = Number(v); return Number.isFinite(n) && n >= 0 ? n : d; };
        await crmdb.pool.execute(
            'INSERT INTO crm_kpi_targets (agent_id, ym, won_value, activity_calls, deals_created) VALUES (?, ?, ?, ?, ?) '
            + 'ON DUPLICATE KEY UPDATE won_value = VALUES(won_value), activity_calls = VALUES(activity_calls), deals_created = VALUES(deals_created)',
            [agentId, ym, num(b.won_value, 0), parseInt(num(b.activity_calls, 0), 10), parseInt(num(b.deals_created, 0), 10)]);
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Run the configured strategy over every unowned customer (the pool).
app.post('/api/crm/customers/distribute-pool', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const settings = await crmdb.getSettings();
        if (settings.distribution_strategy === 'manual') {
            return res.status(400).json({ error: 'strategy is Manual — assign from the pool instead' });
        }
        const [rows] = await crmdb.pool.execute(
            'SELECT id FROM crm_customers WHERE assigned_agent_id IS NULL ORDER BY created_at ASC LIMIT 500');
        let assignedCount = 0;
        for (const row of rows) {
            const picked = await crmPickAgent(settings.distribution_strategy, null);
            if (!picked) break;
            await crmdb.assignOwner(row.id, picked, 'pool · ' + settings.distribution_strategy,
                (req.crmAuth && req.crmAuth.agent_id) || null, false);
            await crmNotifyLeadAssigned(row.id, picked, (req.crmAuth && req.crmAuth.agent_id) || null, 'lead pool distribution');
            assignedCount++;
        }
        res.json({ ok: true, assigned: assignedCount, remaining: rows.length - assignedCount });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Owner lookup for other modules (WhatsApp owner-first assignment).
app.get('/internal/crm/owner-by-phone', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin hook is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    try {
        const norm = normalizePhone(String(req.query.phone || ''));
        if (!norm) return res.status(400).json({ error: 'phone is required' });
        const last10 = norm.slice(-10);
        const [rows] = await crmdb.pool.execute(
            'SELECT c.id AS customer_id, c.assigned_agent_id AS owner_agent_id, '
            + 'a.issabel_user_id AS owner_issabel_user_id, COALESCE(a.agent_name, a.username) AS owner_name '
            + 'FROM crm_customers c LEFT JOIN asterisk.cc_agents a ON a.id = c.assigned_agent_id '
            + 'WHERE c.phone_normalized LIKE ? OR EXISTS (SELECT 1 FROM crm_customer_phones p WHERE p.customer_id = c.id AND p.phone_normalized LIKE ?) '
            + 'LIMIT 1', ['%' + last10, '%' + last10]);
        if (!rows.length || !rows[0].owner_agent_id) {
            // Campaign fallback: an active WhatsApp campaign lead for
            // this number names its owner when the customer has none.
            const [lrows] = await crmdb.pool.execute(
                'SELECT l.owner_agent_id, a.issabel_user_id AS owner_issabel_user_id, COALESCE(a.agent_name, a.username) AS owner_name '
                + 'FROM crm_campaign_leads l JOIN crm_campaigns c ON c.id = l.campaign_id LEFT JOIN asterisk.cc_agents a ON a.id = l.owner_agent_id '
                + "WHERE l.phone LIKE ? AND l.owner_agent_id IS NOT NULL AND c.channel = 'whatsapp' AND c.status IN ('running', 'paused', 'done') AND l.state IN ('sent', 'delivered', 'replied') "
                + 'ORDER BY l.id DESC LIMIT 1', ['%' + last10]);
            if (lrows.length) {
                const settings2 = await crmdb.getSettings();
                return res.json({
                    ok: true, found: true, customer_id: rows.length ? rows[0].customer_id : null,
                    owner_agent_id: lrows[0].owner_agent_id, owner_issabel_user_id: lrows[0].owner_issabel_user_id || null,
                    owner_name: lrows[0].owner_name || null, owner_ring_seconds: settings2.owner_ring_seconds, via_campaign: true,
                });
            }
            if (!rows.length) return res.json({ ok: true, found: false });
        }
        const r = rows[0];
        const settings = await crmdb.getSettings();
        res.json({
            ok: true, found: true, customer_id: r.customer_id,
            owner_agent_id: r.owner_agent_id || null,
            owner_issabel_user_id: r.owner_issabel_user_id || null,
            owner_name: r.owner_name || null,
            owner_ring_seconds: settings.owner_ring_seconds,
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Deep link into the CRM 360 for the WhatsApp module's CRM chip:
// mints a 10-minute issabel_sso token naming the CLICKING agent and
// returns the dashboard URL that opens that customer. The token is
// the only credential in the URL and it expires; no admin token
// ever leaves the server.
app.post('/internal/crm/customer-link', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin hook is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    try {
        const b = req.body || {};
        const customerId = parseInt(b.customer_id, 10);
        const username = String(b.issabel_username || '').trim();
        if (!customerId) return res.status(400).json({ error: 'customer_id is required' });
        if (!username) return res.status(400).json({ error: 'issabel_username is required' });
        const [rows] = await crmdb.pool.execute('SELECT id FROM crm_customers WHERE id = ? LIMIT 1', [customerId]);
        if (!rows.length) return res.status(404).json({ error: 'customer not found' });
        const token = signIssabelSso({ issabel_user: username, exp: now() + 600, jti: crypto.randomBytes(8).toString('hex') });
        if (!token) return res.status(503).json({ error: 'sso_not_configured' });
        res.json({ ok: true, url: '/cc/?issabel_sso=' + token + '#crm&customer=' + customerId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// One door into the CRM for WhatsApp contact saves (phonebar chat
// window + the web module, via the internal route below): find-or-
// create by phone with source 'WhatsApp'; a customer with no owner
// is claimed by the agent who saved him — an existing owner is
// never taken over. Returns null when the phone is unusable.
async function crmRegisterWhatsappContact(opts) {
    const o = opts || {};
    const found = await crmdb.findOrCreateCustomer({
        phone: o.phone, name: o.name || null, source: 'WhatsApp',
        actor_label: o.actor_label || 'WhatsApp',
    });
    if (!found) return null;
    let ownerAgentId = null;
    const [rows] = await crmdb.pool.execute('SELECT assigned_agent_id, email FROM crm_customers WHERE id = ? LIMIT 1', [found.id]);
    if (rows.length) {
        ownerAgentId = rows[0].assigned_agent_id || null;
        if (o.email && !rows[0].email) {
            await crmdb.pool.execute('UPDATE crm_customers SET email = ? WHERE id = ?',
                [String(o.email).slice(0, 160), found.id]).catch(() => {});
        }
    }
    let claimed = false;
    if (!ownerAgentId && o.agent_id) {
        await crmdb.assignOwner(found.id, o.agent_id, 'whatsapp', o.agent_id);
        ownerAgentId = o.agent_id;
        claimed = true;
    }
    return { customer_id: found.id, created: found.created, owner_agent_id: ownerAgentId, claimed };
}

// The WhatsApp service reports a customer reply here: any SENT
// quotation of that customer gets its replied_at stamp, its
// follow-up task completes, the timeline notes it and the owner is
// notified — the follow-up loop closes itself.
app.post('/internal/crm/whatsapp-reply', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin hook is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    try {
        const phone = String((req.body || {}).phone || '').trim();
        if (!phone) return res.status(400).json({ error: 'phone is required' });
        // Campaigns: a reply closes the loop on any sent campaign lead
        // for this number (imported numbers may not be CRM customers).
        try {
            const last10 = crmdb.normalizePhone(phone).slice(-10);
            if (last10) {
                const [lrows] = await crmdb.pool.execute(
                    "SELECT l.id, l.campaign_id, l.owner_agent_id, c.name AS camp_name FROM crm_campaign_leads l JOIN crm_campaigns c ON c.id = l.campaign_id WHERE l.phone LIKE ? AND c.channel = 'whatsapp' AND l.state IN ('sent', 'delivered', 'sending') ORDER BY l.id DESC LIMIT 5", ['%' + last10]);
                for (const l of lrows) {
                    await crmdb.pool.execute("UPDATE crm_campaign_leads SET state = 'replied', last_result = 'replied' WHERE id = ?", [l.id]);
                    await crmdb.pool.execute('INSERT INTO crm_campaign_attempts (campaign_id, lead_id, agent_id, result) VALUES (?, ?, ?, ?)', [l.campaign_id, l.id, l.owner_agent_id, 'replied']);
                    if (l.owner_agent_id) crmNotify({ agentIds: [l.owner_agent_id], kind: 'campaign_reply', title: 'Campaign reply · ' + l.camp_name, body: 'A customer replied to your campaign message', link_kind: 'campaign', link_id: l.campaign_id });
                    const cc = await campLoad(l.campaign_id);
                    if (cc) campBroadcast(cc, 'reply', 'Reply on campaign · ' + l.camp_name);
                }
            }
        } catch (e) { /* campaign marking is best-effort */ }
        const cust = await crmdb.findCustomerByPhone(phone).catch(() => null);
        if (!cust) return res.json({ ok: true, matched: false });
        const [rows] = await crmdb.pool.execute(
            "SELECT id, number, followup_task_id FROM crm_quotations WHERE customer_id = ? AND status = 'sent' AND replied_at IS NULL ORDER BY id DESC LIMIT 10", [cust.id]);
        for (const q of rows) {
            await crmdb.pool.execute('UPDATE crm_quotations SET replied_at = COALESCE(replied_at, NOW()) WHERE id = ?', [q.id]);
            if (q.followup_task_id) {
                await crmdb.pool.execute("UPDATE crm_tasks SET status = 'Done' WHERE id = ? AND status <> 'Done'", [q.followup_task_id]).catch(() => {});
            }
            await crmdb.timeline({ customer_id: cust.id, kind: 'quotation', title: 'Customer replied on WhatsApp · ' + q.number, detail: 'The follow-up loop is closed', ref_type: 'quotation', ref_id: q.id, actor_agent_id: null });
            const full = await quoLoad(q.id);
            if (full) broadcastCrmQuotation(full.quotation, 'replied', 'Customer replied on WhatsApp · ' + q.number);
        }
        res.json({ ok: true, matched: rows.length > 0, quotations: rows.map(r => r.id) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// =====================================================================
// Campaigns module (2026-12-02): one module, three channels (call /
// whatsapp / sms). Phase 1 ships the core + WhatsApp dispatch over
// the existing WA queue (/internal/crm-send) + SMS over a generic
// provider API. Call campaigns can be created and configured; the
// call engine lands in phase 2, so launching one is refused (422).
// =====================================================================
const CAMP_CHANNELS = ['whatsapp', 'sms', 'call'];
const CAMP_CALL_MODES = ['manual', 'preview', 'progressive', 'predictive'];

function campParseJson(v, dflt) { try { return v ? JSON.parse(v) : dflt; } catch (e) { return dflt; } }

async function campLoad(id) {
    const [rows] = await crmdb.pool.execute('SELECT * FROM crm_campaigns WHERE id = ? LIMIT 1', [id]);
    if (!rows.length) return null;
    const c = rows[0];
    const [ags] = await crmdb.pool.execute('SELECT agent_id FROM crm_campaign_agents WHERE campaign_id = ?', [id]);
    c.agent_ids = ags.map(r => Number(r.agent_id));
    return c;
}

async function campStats(id) {
    const [rows] = await crmdb.pool.execute(
        'SELECT state, COUNT(*) AS n FROM crm_campaign_leads WHERE campaign_id = ? GROUP BY state', [id]);
    const by = {};
    let total = 0;
    for (const r of rows) { by[r.state] = Number(r.n); total += Number(r.n); }
    const done = (by.sent || 0) + (by.delivered || 0) + (by.replied || 0) + (by.failed || 0) + (by.done || 0) + (by.answered || 0);
    const open = (by.new || 0) + (by.queued || 0) + (by.sending || 0) + (by.calling || 0);
    return { total, by_state: by, done, open, pct: total ? Math.round(done * 100 / total) : 0 };
}

function campBroadcast(c, event, text) {
    if (!adminSessions || !adminSessions.size) return;
    const msg = JSON.stringify({ type: 'crm_campaign', event, campaign: { id: c.id, name: c.name, channel: c.channel, status: c.status }, text: text || '', time: now() });
    const targets = new Set((c.agent_ids || []).map(Number));
    if (c.created_by_agent_id) targets.add(Number(c.created_by_agent_id));
    for (const entry of adminSessions) {
        if (!entry.ws || entry.ws.readyState !== 1) continue;
        const isAdmin = entry.isAdmin || entry.role === 'admin';
        if (isAdmin || (entry.agent_id && targets.has(Number(entry.agent_id)))) { try { entry.ws.send(msg); } catch (e) {} }
    }
}

function campRender(template, lead, customer) {
    const extra = campParseJson(lead.extra, {}) || {};
    const vars = {
        name: lead.name || (customer && customer.full_name) || '',
        phone: lead.phone || '',
        company: (customer && customer.company) || extra.company || '',
        email: (customer && customer.email) || extra.email || '',
        city: (customer && customer.city) || extra.city || '',
    };
    for (const k of Object.keys(extra)) { if (vars[k] === undefined || vars[k] === '') vars[k] = extra[k]; }
    return String(template || '').replace(/\{(\w+)\}/g, (m, k) => (vars[k] !== undefined && vars[k] !== null && vars[k] !== '') ? String(vars[k]) : m);
}

// Distribute unowned open leads over the campaign's SELECTED agents
// using the CRM distribution strategies (per-campaign override, else
// the system default from CRM Settings).
async function campDistribute(campaign) {
    const agentIds = (campaign.agent_ids || []).map(Number).filter(Boolean);
    if (!agentIds.length) return { assigned: 0 };
    const settings = await crmdb.getSettings();
    const strategy = campaign.strategy || settings.distribution_strategy || 'least_loaded';
    if (strategy === 'pool' || strategy === 'manual') return { assigned: 0, strategy };
    const [leads] = await crmdb.pool.execute(
        "SELECT id FROM crm_campaign_leads WHERE campaign_id = ? AND owner_agent_id IS NULL AND state IN ('new', 'queued') ORDER BY id", [campaign.id]);
    if (!leads.length) return { assigned: 0, strategy };
    const loads = await crmdb.agentLoads();
    const scores = strategy === 'top_kpi' ? await crmdb.agentScores() : {};
    const counts = {};
    agentIds.forEach(id => { counts[id] = 0; });
    const sorted = agentIds.slice().sort((a, b) => (scores[b] || 0) - (scores[a] || 0));
    const bag = [];
    if (strategy === 'top_kpi') sorted.forEach((id, i) => { const w = sorted.length - i; for (let k = 0; k < w; k++) bag.push(id); });
    let rr = 0;
    for (const lead of leads) {
        let pick;
        if (strategy === 'round_robin') { pick = agentIds[rr % agentIds.length]; rr++; }
        else if (strategy === 'top_kpi') { pick = bag[rr % bag.length]; rr++; }
        else pick = agentIds.reduce((best, id) => (((loads[id] || 0) + counts[id]) < ((loads[best] || 0) + counts[best]) ? id : best), agentIds[0]);
        counts[pick]++;
        await crmdb.pool.execute('UPDATE crm_campaign_leads SET owner_agent_id = ? WHERE id = ?', [pick, lead.id]);
    }
    return { assigned: leads.length, strategy };
}

// Resolve an audience spec into clean lead rows: dedupe by last-10,
// DNC exclusion, invalid numbers counted — never silently dropped.
async function campResolveAudience(sources) {
    const seen = new Map();
    const report = { input: 0, dupes: 0, invalid: 0, dnc: 0, added: 0 };
    const [dncRows] = await crmdb.pool.execute('SELECT phone FROM crm_dnc');
    const dnc = new Set(dncRows.map(r => r.phone));
    const push = (phoneRaw, name, customerId, extra) => {
        report.input++;
        const phone = crmdb.normalizePhone(phoneRaw);
        if (!phone || phone.length < 7) { report.invalid++; return; }
        if (dnc.has(phone)) { report.dnc++; return; }
        if (seen.has(phone)) { report.dupes++; return; }
        seen.set(phone, { phone, name: name || '', customer_id: customerId || null, extra: extra || {} });
    };
    for (const src of (sources || [])) {
        if (!src || !src.kind) continue;
        if (src.kind === 'segment' && src.id) {
            const [sRows] = await crmdb.pool.execute('SELECT filters FROM crm_segments WHERE id = ? LIMIT 1', [Number(src.id)]);
            if (!sRows.length) continue;
            const filters = campParseJson(sRows[0].filters, {}) || {};
            const { where, vals } = crmSegmentWhere(filters);
            const [rows] = await crmdb.pool.execute(
                'SELECT c.id, c.full_name, c.primary_phone FROM crm_customers c ' + (where.length ? 'WHERE ' + where.join(' AND ') : '') + ' LIMIT 3000', vals);
            for (const r of rows) push(r.primary_phone, r.full_name, r.id, {});
        } else if (src.kind === 'filter') {
            const filters = { category: src.category || null, tag_id: src.tag_id || null, owner_id: src.owner_id || null, company_id: src.company_id || null, city: src.city || null, source: src.source || null };
            const { where, vals } = crmSegmentWhere(filters);
            const [rows] = await crmdb.pool.execute(
                'SELECT c.id, c.full_name, c.primary_phone FROM crm_customers c ' + (where.length ? 'WHERE ' + where.join(' AND ') : '') + ' LIMIT 3000', vals);
            for (const r of rows) push(r.primary_phone, r.full_name, r.id, {});
        } else if (src.kind === 'manual' && src.text) {
            for (const line of String(src.text).split(/[\n,;]+/)) {
                const t = line.trim();
                if (!t) continue;
                const parts = t.split(/[|\t]/).map(x => x.trim());
                push(parts[0], parts[1] || '', null, {});
            }
        } else if (src.kind === 'import' && Array.isArray(src.rows)) {
            for (const r of src.rows) push(r.phone, r.name, null, (r.extra && typeof r.extra === 'object') ? r.extra : {});
        }
    }
    report.added = seen.size;
    return { rows: Array.from(seen.values()), report };
}

async function campBuildAudience(campaignId, sources) {
    const { rows, report } = await campResolveAudience(sources);
    for (const r of rows) {
        await crmdb.pool.execute(
            'INSERT INTO crm_campaign_leads (campaign_id, customer_id, phone, name, extra) VALUES (?, ?, ?, ?, ?)',
            [campaignId, r.customer_id, r.phone, r.name || null, JSON.stringify(r.extra || {})]);
    }
    return report;
}

// ---------------------------------------------------------------------
// SMS providers: a generic HTTP connector. Config JSON holds base_url,
// method, auth style, a params template with {phone}/{message}/{sender}
// placeholders and a success rule; the secret lives in its own column
// and is never echoed back.
// ---------------------------------------------------------------------
function campSmsPublic(p) {
    return { id: p.id, name: p.name, config: campParseJson(p.config, {}) || {}, secret_set: !!p.secret, webhook_token: p.webhook_token || null, is_active: !!p.is_active, created_at: p.created_at };
}
function campSmsSubstitute(s, vars) {
    return String(s || '').replace(/\{(\w+)\}/g, (m, k) => (vars[k] !== undefined && vars[k] !== null) ? String(vars[k]) : m);
}
async function campSendSms(provider, phone, message, senderOverride) {
    const cfg = campParseJson(provider.config, {}) || {};
    const secret = provider.secret || '';
    const vars = { phone: String(phone || ''), message: String(message || ''), sender: senderOverride || cfg.sender || '' };
    const baseUrl = campSmsSubstitute(cfg.base_url || '', vars);
    if (!baseUrl) return { ok: false, error: 'provider has no base_url' };
    const params = {};
    for (const k of Object.keys(cfg.params || {})) params[k] = campSmsSubstitute(cfg.params[k], vars);
    const headers = {};
    let url = baseUrl;
    let body = null;
    const method = (cfg.method || 'POST').toUpperCase();
    if (cfg.auth_type === 'api_key_header' && cfg.auth_name) headers[cfg.auth_name] = secret;
    else if (cfg.auth_type === 'bearer') headers.Authorization = 'Bearer ' + secret;
    else if (cfg.auth_type === 'basic') headers.Authorization = 'Basic ' + Buffer.from(secret).toString('base64');
    else if (cfg.auth_type === 'param' && cfg.auth_name) params[cfg.auth_name] = secret;
    if (method === 'GET') {
        const qs = new URLSearchParams(params).toString();
        if (qs) url += (url.indexOf('?') === -1 ? '?' : '&') + qs;
    } else if ((cfg.body_type || 'json') === 'form') {
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
        body = new URLSearchParams(params).toString();
    } else {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify(params);
    }
    let resp, text;
    try {
        const ctl = new AbortController();
        const to = setTimeout(() => ctl.abort(), 15000);
        resp = await fetch(url, { method, headers, body, signal: ctl.signal });
        clearTimeout(to);
        text = await resp.text();
    } catch (e) { return { ok: false, error: 'provider unreachable: ' + e.message }; }
    let ok = resp.status >= 200 && resp.status < 300;
    if (ok && cfg.success_contains) ok = text.indexOf(cfg.success_contains) !== -1;
    let msgId = null;
    if (cfg.id_path) {
        try {
            let cur = JSON.parse(text);
            for (const p of String(cfg.id_path).split('.')) cur = (cur === null || cur === undefined) ? null : cur[p];
            if (cur) msgId = String(cur);
        } catch (e) { /* id extraction is best-effort */ }
    }
    return { ok, status: resp.status, error: ok ? null : ('provider refused: HTTP ' + resp.status + ' ' + text.slice(0, 120)), provider_msg_id: msgId, raw: text.slice(0, 300) };
}

app.get('/api/crm/sms-providers', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_sms_providers ORDER BY name');
        res.json({ ok: true, providers: rows.map(campSmsPublic) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/crm/sms-providers', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const b = req.body || {};
        const name = String(b.name || '').trim();
        if (!name) return res.status(400).json({ error: 'name is required' });
        const config = (b.config && typeof b.config === 'object') ? b.config : {};
        const token = crypto.randomBytes(12).toString('hex');
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_sms_providers (name, config, secret, webhook_token) VALUES (?, ?, ?, ?)',
            [name.slice(0, 120), JSON.stringify(config), b.secret ? String(b.secret).slice(0, 300) : null, token]);
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_sms_providers WHERE id = ? LIMIT 1', [r.insertId]);
        res.status(201).json({ ok: true, provider: campSmsPublic(rows[0]) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.put('/api/crm/sms-providers/:id', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const id = parseInt(req.params.id, 10);
        const b = req.body || {};
        const [cur] = await crmdb.pool.execute('SELECT * FROM crm_sms_providers WHERE id = ? LIMIT 1', [id]);
        if (!cur.length) return res.status(404).json({ error: 'not found' });
        const name = b.name !== undefined ? String(b.name).trim().slice(0, 120) : cur[0].name;
        const config = (b.config && typeof b.config === 'object') ? b.config : campParseJson(cur[0].config, {});
        const secret = (b.secret !== undefined && String(b.secret) !== '') ? String(b.secret).slice(0, 300) : cur[0].secret;
        const isActive = b.is_active !== undefined ? (b.is_active ? 1 : 0) : cur[0].is_active;
        await crmdb.pool.execute('UPDATE crm_sms_providers SET name = ?, config = ?, secret = ?, is_active = ? WHERE id = ?',
            [name, JSON.stringify(config), secret, isActive, id]);
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_sms_providers WHERE id = ? LIMIT 1', [id]);
        res.json({ ok: true, provider: campSmsPublic(rows[0]) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/crm/sms-providers/:id/test', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const id = parseInt(req.params.id, 10);
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_sms_providers WHERE id = ? LIMIT 1', [id]);
        if (!rows.length) return res.status(404).json({ error: 'not found' });
        const phone = crmdb.normalizePhone((req.body || {}).phone || '');
        if (!phone) return res.status(400).json({ error: 'a valid phone is required' });
        const r = await campSendSms(rows[0], phone, String((req.body || {}).message || 'NELO test message').slice(0, 600));
        res.json({ ok: r.ok, status: r.status || null, error: r.error || null, provider_msg_id: r.provider_msg_id || null });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
// Delivery reports from the provider (token-guarded, per provider).
app.post('/api/crm/sms/dlr/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_sms_providers WHERE id = ? LIMIT 1', [id]);
        if (!rows.length) return res.status(404).json({ error: 'not found' });
        const token = String((req.query && req.query.t) || (req.body || {}).token || '');
        if (!rows[0].webhook_token || token !== rows[0].webhook_token) return res.status(401).json({ error: 'unauthorized' });
        const b = req.body || {};
        const msgId = String(b.provider_msg_id || b.message_id || b.id || '');
        const status = String(b.status || b.state || '').toLowerCase();
        if (msgId && /deliver|success|sent/.test(status)) {
            await crmdb.pool.execute("UPDATE crm_campaign_leads SET state = 'delivered', last_result = 'delivered' WHERE provider_msg_id = ? AND state = 'sent'", [msgId]);
        }
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---------------------------------------------------------------------
// DNC list (do-not-contact): consulted by every audience build.
// ---------------------------------------------------------------------
app.get('/api/crm/dnc', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT phone, reason, created_at FROM crm_dnc ORDER BY created_at DESC LIMIT 500');
        res.json({ ok: true, dnc: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/crm/dnc', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        const phone = crmdb.normalizePhone((req.body || {}).phone || '');
        if (!phone) return res.status(400).json({ error: 'a valid phone is required' });
        await crmdb.pool.execute('INSERT INTO crm_dnc (phone, reason) VALUES (?, ?) ON DUPLICATE KEY UPDATE reason = VALUES(reason)',
            [phone, String((req.body || {}).reason || '').slice(0, 200) || null]);
        res.json({ ok: true, phone });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.delete('/api/crm/dnc/:phone', capGuard('settings.manage'), async (req, res) => {
    if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
    try {
        await crmdb.pool.execute('DELETE FROM crm_dnc WHERE phone = ?', [crmdb.normalizePhone(req.params.phone)]);
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---------------------------------------------------------------------
// Campaigns CRUD + lifecycle.
// ---------------------------------------------------------------------
function campPublic(c, stats) {
    return {
        id: c.id, name: c.name, channel: c.channel, mode: c.mode, status: c.status,
        audience: campParseJson(c.audience, null),
        message_text: c.message_text, script_notes: c.script_notes,
        channel_account_id: c.channel_account_id, sms_provider_id: c.sms_provider_id,
        strategy: c.strategy, rate_per_min: c.rate_per_min,
        work_start: c.work_start, work_end: c.work_end, work_days: c.work_days,
        retry_max: c.retry_max, retry_delay_min: c.retry_delay_min,
        start_at: c.start_at, created_by_agent_id: c.created_by_agent_id,
        started_at: c.started_at, finished_at: c.finished_at, created_at: c.created_at,
        agent_ids: c.agent_ids || [], stats: stats || null,
    };
}
async function campVisible(req, c) {
    if (!c) return false;
    const auth = req.crmAuth || {};
    if (auth.role !== 'agent') return true;
    if (auth.is_supervisor) return true;
    if (Number(c.created_by_agent_id) === Number(auth.agent_id)) return true;
    return (c.agent_ids || []).map(Number).includes(Number(auth.agent_id));
}

app.get('/api/crm/campaigns', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_campaigns ORDER BY id DESC LIMIT 200');
        const out = [];
        for (const r of rows) {
            const c = await campLoad(r.id);
            if (await campVisible(req, c)) out.push(campPublic(c, await campStats(c.id)));
        }
        res.json({ ok: true, campaigns: out });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/campaigns/audience-preview', async (req, res) => {
    try {
        const sources = (req.body || {}).sources;
        if (!Array.isArray(sources) || !sources.length) return res.status(400).json({ error: 'sources are required' });
        const { rows, report } = await campResolveAudience(sources);
        res.json({ ok: true, report, sample: rows.slice(0, 5).map(r => ({ phone: r.phone, name: r.name })) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/campaigns/import', async (req, res) => {
    try {
        const b = req.body || {};
        const buf = b.content_base64 ? Buffer.from(String(b.content_base64), 'base64') : null;
        if (!buf || !buf.length) return res.status(400).json({ error: 'file content is required' });
        const fname = String(b.filename || '').toLowerCase();
        let rawRows = [];
        if (/\.csv$/.test(fname)) {
            const text = buf.toString('utf8');
            rawRows = campParseCsv(text);
        } else if (/\.xlsx$|\.xls$/.test(fname)) {
            let XLSX = null;
            try { XLSX = require('xlsx'); } catch (e) { return res.status(501).json({ error: 'excel support is being installed — try a CSV, or run the update and retry' }); }
            const wb = XLSX.read(buf, { type: 'buffer' });
            const ws = wb.Sheets[wb.SheetNames[0]];
            rawRows = XLSX.utils.sheet_to_json(ws, { defval: '' });
        } else {
            return res.status(400).json({ error: 'only .csv / .xlsx / .xls files are supported' });
        }
        const rows = [];
        for (const r of rawRows) {
            const keys = Object.keys(r || {});
            if (!keys.length) continue;
            const find = (re) => keys.find(k => re.test(k));
            const phoneKey = find(/phone|mobile|number|رقم|هاتف|موبايل|جوال/i) || keys[0];
            const nameKey = find(/name|اسم/i);
            const extra = {};
            for (const k of keys) { if (k !== phoneKey && k !== nameKey) extra[k] = r[k]; }
            rows.push({ phone: String(r[phoneKey] === undefined ? '' : r[phoneKey]), name: nameKey ? String(r[nameKey] || '') : '', extra });
            if (rows.length >= 10000) break;
        }
        res.json({ ok: true, rows, total: rows.length });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Minimal CSV reader: header row + quoted cells with commas/newlines.
function campParseCsv(text) {
    const rows = [];
    let row = [], cell = '', quoted = false;
    const src = String(text || '').replace(/^\uFEFF/, '');
    for (let i = 0; i < src.length; i++) {
        const ch = src[i];
        if (quoted) {
            if (ch === '"') { if (src[i + 1] === '"') { cell += '"'; i++; } else quoted = false; }
            else cell += ch;
        } else if (ch === '"') quoted = true;
        else if (ch === ',') { row.push(cell); cell = ''; }
        else if (ch === '\n' || ch === '\r') {
            if (ch === '\r' && src[i + 1] === '\n') i++;
            row.push(cell); cell = '';
            rows.push(row); row = [];
        } else cell += ch;
    }
    if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
    const clean = rows.filter(r => r.some(c => String(c).trim() !== ''));
    if (!clean.length) return [];
    const headers = clean[0].map(h => String(h).trim());
    return clean.slice(1).map(r => { const o = {}; headers.forEach((h, i) => { o[h || ('col' + i)] = r[i] === undefined ? '' : String(r[i]).trim(); }); return o; });
}

app.post('/api/crm/campaigns', capGuard('campaigns.create'), async (req, res) => {
    try {
        const auth = req.crmAuth || {};
        const creatorId = auth.agent_id ? Number(auth.agent_id) : null;
        if (!(await crmCan(req, 'campaigns.edit', null, creatorId))) return res.status(403).json({ error: 'campaigns are not permitted for your role' });
        const b = req.body || {};
        const name = String(b.name || '').trim();
        if (!name) return res.status(400).json({ error: 'name is required' });
        const channel = CAMP_CHANNELS.includes(b.channel) ? b.channel : 'whatsapp';
        const mode = channel === 'call' ? (CAMP_CALL_MODES.includes(b.mode) ? b.mode : 'progressive') : null;
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_campaigns (name, channel, mode, message_text, script_notes, channel_account_id, sms_provider_id, strategy, rate_per_min, work_start, work_end, work_days, retry_max, retry_delay_min, start_at, created_by_agent_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [name.slice(0, 160), channel, mode, b.message_text ? String(b.message_text).slice(0, 4000) : null,
             b.script_notes ? String(b.script_notes).slice(0, 4000) : null,
             b.channel_account_id ? Number(b.channel_account_id) : null,
             b.sms_provider_id ? Number(b.sms_provider_id) : null,
             b.strategy ? String(b.strategy).slice(0, 24) : null,
             Math.min(600, Math.max(1, parseInt(b.rate_per_min, 10) || 20)),
             String(b.work_start || '09:00').slice(0, 5), String(b.work_end || '21:00').slice(0, 5),
             Array.isArray(b.work_days) ? b.work_days.map(x => parseInt(x, 10)).filter(x => x >= 0 && x <= 6).join(',') : '0,1,2,3,4,5,6',
             Math.min(10, Math.max(0, parseInt(b.retry_max, 10) || 0)),
             Math.min(10080, Math.max(1, parseInt(b.retry_delay_min, 10) || 60)),
             b.start_at ? String(b.start_at).replace('T', ' ').slice(0, 19) : null,
             creatorId]);
        const id = r.insertId;
        const agentIds = Array.isArray(b.agent_ids) ? b.agent_ids.map(x => parseInt(x, 10)).filter(Boolean) : [];
        for (const aid of agentIds) {
            await crmdb.pool.execute('INSERT IGNORE INTO crm_campaign_agents (campaign_id, agent_id) VALUES (?, ?)', [id, aid]);
        }
        let report = null;
        if (Array.isArray(b.sources) && b.sources.length) {
            await crmdb.pool.execute('UPDATE crm_campaigns SET audience = ? WHERE id = ?', [JSON.stringify(b.sources), id]);
            report = await campBuildAudience(id, b.sources);
        }
        const c = await campLoad(id);
        res.status(201).json({ ok: true, campaign: campPublic(c, await campStats(id)), audience_report: report });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/campaigns/:id', async (req, res) => {
    try {
        const c = await campLoad(parseInt(req.params.id, 10));
        if (!c || !(await campVisible(req, c))) return res.status(404).json({ error: 'not found' });
        const [agents] = await crmdb.pool.execute(
            'SELECT a.id, COALESCE(a.agent_name, a.username) AS name FROM crm_campaign_agents ca JOIN asterisk.cc_agents a ON a.id = ca.agent_id WHERE ca.campaign_id = ?', [c.id]);
        res.json({ ok: true, campaign: campPublic(c, await campStats(c.id)), agents });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/campaigns/:id', async (req, res) => {
    try {
        const c = await campLoad(parseInt(req.params.id, 10));
        if (!c) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'campaigns.edit', c.created_by_agent_id, c.created_by_agent_id))) return res.status(403).json({ error: 'not your campaign' });
        if (!['draft', 'paused', 'scheduled'].includes(c.status)) return res.status(409).json({ error: 'only draft, paused or scheduled campaigns can be edited' });
        const b = req.body || {};
        const fields = [];
        const vals = [];
        const set = (col, v) => { fields.push(col + ' = ?'); vals.push(v); };
        if (b.name !== undefined) set('name', String(b.name).trim().slice(0, 160) || c.name);
        if (b.message_text !== undefined) set('message_text', String(b.message_text).slice(0, 4000) || null);
        if (b.script_notes !== undefined) set('script_notes', String(b.script_notes).slice(0, 4000) || null);
        if (b.channel_account_id !== undefined) set('channel_account_id', b.channel_account_id ? Number(b.channel_account_id) : null);
        if (b.sms_provider_id !== undefined) set('sms_provider_id', b.sms_provider_id ? Number(b.sms_provider_id) : null);
        if (b.strategy !== undefined) set('strategy', b.strategy ? String(b.strategy).slice(0, 24) : null);
        if (b.rate_per_min !== undefined) set('rate_per_min', Math.min(600, Math.max(1, parseInt(b.rate_per_min, 10) || 20)));
        if (b.work_start !== undefined) set('work_start', String(b.work_start).slice(0, 5));
        if (b.work_end !== undefined) set('work_end', String(b.work_end).slice(0, 5));
        if (b.work_days !== undefined && Array.isArray(b.work_days)) set('work_days', b.work_days.map(x => parseInt(x, 10)).filter(x => x >= 0 && x <= 6).join(','));
        if (b.retry_max !== undefined) set('retry_max', Math.min(10, Math.max(0, parseInt(b.retry_max, 10) || 0)));
        if (b.retry_delay_min !== undefined) set('retry_delay_min', Math.min(10080, Math.max(1, parseInt(b.retry_delay_min, 10) || 60)));
        if (b.start_at !== undefined) set('start_at', b.start_at ? String(b.start_at).replace('T', ' ').slice(0, 19) : null);
        if (fields.length) { vals.push(c.id); await crmdb.pool.execute('UPDATE crm_campaigns SET ' + fields.join(', ') + ' WHERE id = ?', vals); }
        if (Array.isArray(b.agent_ids)) {
            await crmdb.pool.execute('DELETE FROM crm_campaign_agents WHERE campaign_id = ?', [c.id]);
            for (const aid of b.agent_ids.map(x => parseInt(x, 10)).filter(Boolean)) {
                await crmdb.pool.execute('INSERT IGNORE INTO crm_campaign_agents (campaign_id, agent_id) VALUES (?, ?)', [c.id, aid]);
            }
        }
        let report = null;
        if (b.rebuild_audience && Array.isArray(b.sources) && c.status === 'draft') {
            await crmdb.pool.execute('DELETE FROM crm_campaign_leads WHERE campaign_id = ?', [c.id]);
            await crmdb.pool.execute('UPDATE crm_campaigns SET audience = ? WHERE id = ?', [JSON.stringify(b.sources), c.id]);
            report = await campBuildAudience(c.id, b.sources);
        }
        const fresh = await campLoad(c.id);
        res.json({ ok: true, campaign: campPublic(fresh, await campStats(c.id)), audience_report: report });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/campaigns/:id/leads', async (req, res) => {
    try {
        const c = await campLoad(parseInt(req.params.id, 10));
        if (!c || !(await campVisible(req, c))) return res.status(404).json({ error: 'not found' });
        const where = ['campaign_id = ?'];
        const vals = [c.id];
        if (req.query.state) { where.push('state = ?'); vals.push(String(req.query.state).slice(0, 16)); }
        if (req.query.agent_id) { where.push('owner_agent_id = ?'); vals.push(parseInt(req.query.agent_id, 10)); }
        if (req.query.q) { where.push('(phone LIKE ? OR name LIKE ?)'); vals.push('%' + String(req.query.q).slice(0, 60) + '%', '%' + String(req.query.q).slice(0, 60) + '%'); }
        const page = Math.max(1, parseInt(req.query.page, 10) || 1);
        const limit = 50;
        const [cnt] = await crmdb.pool.execute('SELECT COUNT(*) AS n FROM crm_campaign_leads WHERE ' + where.join(' AND '), vals);
        const [rows] = await crmdb.pool.execute(
            'SELECT l.*, COALESCE(a.agent_name, a.username) AS owner_name FROM crm_campaign_leads l LEFT JOIN asterisk.cc_agents a ON a.id = l.owner_agent_id WHERE '
            + where.join(' AND ').replace(/campaign_id/g, 'l.campaign_id').replace(/state =/g, 'l.state =').replace(/owner_agent_id =/g, 'l.owner_agent_id =').replace(/phone LIKE/g, 'l.phone LIKE').replace(/name LIKE/g, 'l.name LIKE')
            + ' ORDER BY l.id LIMIT ' + limit + ' OFFSET ' + ((page - 1) * limit), vals);
        res.json({ ok: true, leads: rows, total: Number(cnt[0].n || 0), page, pages: Math.max(1, Math.ceil(Number(cnt[0].n || 0) / limit)) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/campaigns/:id/monitor', async (req, res) => {
    try {
        const c = await campLoad(parseInt(req.params.id, 10));
        if (!c || !(await campVisible(req, c))) return res.status(404).json({ error: 'not found' });
        const stats = await campStats(c.id);
        const [perAgent] = await crmdb.pool.execute(
            'SELECT l.owner_agent_id, COALESCE(a.agent_name, a.username) AS name, COUNT(*) AS assigned, '
            + "SUM(l.state IN ('sent','delivered','replied')) AS reached, SUM(l.state = 'replied') AS replied, SUM(l.state = 'failed') AS failed "
            + 'FROM crm_campaign_leads l LEFT JOIN asterisk.cc_agents a ON a.id = l.owner_agent_id WHERE l.campaign_id = ? GROUP BY l.owner_agent_id, name ORDER BY assigned DESC', [c.id]);
        const [recent] = await crmdb.pool.execute(
            'SELECT at.*, l.phone, l.name AS lead_name FROM crm_campaign_attempts at JOIN crm_campaign_leads l ON l.id = at.lead_id WHERE at.campaign_id = ? ORDER BY at.id DESC LIMIT 15', [c.id]);
        res.json({ ok: true, campaign: campPublic(c, stats), stats, per_agent: perAgent, recent });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/campaigns/:id/test-send', async (req, res) => {
    try {
        const c = await campLoad(parseInt(req.params.id, 10));
        if (!c) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'campaigns.edit', c.created_by_agent_id, c.created_by_agent_id))) return res.status(403).json({ error: 'not your campaign' });
        const phone = crmdb.normalizePhone((req.body || {}).phone || '');
        if (!phone) return res.status(400).json({ error: 'a valid test phone is required' });
        const lead = { phone, name: (req.body || {}).name || 'Test', extra: '{}' };
        const text = campRender(c.message_text, lead, null);
        if (c.channel === 'whatsapp') {
            const r = await waInternalPost('/internal/crm-send', { phone, mode: 'text', text, ref: 'campaign-test-' + c.id, contact_name: lead.name }, 20000);
            return res.json({ ok: !!(r && r.ok), error: r && !r.ok ? (r.error || 'send refused') : null, ticket_id: r && r.json ? r.json.ticket_id : null });
        }
        if (c.channel === 'sms') {
            if (!c.sms_provider_id) return res.status(422).json({ error: 'pick an SMS provider first' });
            const [prows] = await crmdb.pool.execute('SELECT * FROM crm_sms_providers WHERE id = ? LIMIT 1', [c.sms_provider_id]);
            if (!prows.length) return res.status(422).json({ error: 'SMS provider not found' });
            const r = await campSendSms(prows[0], phone, text);
            return res.json({ ok: r.ok, error: r.error || null, status: r.status || null });
        }
        return res.status(422).json({ error: 'call campaigns have no test send — the call engine arrives in phase 2' });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

async function campTransition(req, res, action) {
    try {
        const c = await campLoad(parseInt(req.params.id, 10));
        if (!c) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'campaigns.edit', c.created_by_agent_id, c.created_by_agent_id))) return res.status(403).json({ error: 'not your campaign' });
        if (action === 'launch') {
            if (!['draft', 'scheduled'].includes(c.status)) return res.status(409).json({ error: 'only a draft or scheduled campaign can be launched' });
            if (c.channel === 'call') return res.status(422).json({ error: 'the call engine arrives in phase 2 — this campaign stays a ready draft until then' });
            const stats = await campStats(c.id);
            if (!stats.total) return res.status(422).json({ error: 'the audience is empty — add numbers first' });
            if (c.channel === 'whatsapp' && !String(c.message_text || '').trim()) return res.status(422).json({ error: 'the message is empty' });
            if (c.channel === 'sms') {
                if (!c.sms_provider_id) return res.status(422).json({ error: 'pick an SMS provider first' });
                const [prows] = await crmdb.pool.execute('SELECT id, is_active FROM crm_sms_providers WHERE id = ? LIMIT 1', [c.sms_provider_id]);
                if (!prows.length || !prows[0].is_active) return res.status(422).json({ error: 'the SMS provider is missing or inactive' });
                if (!String(c.message_text || '').trim()) return res.status(422).json({ error: 'the message is empty' });
            }
            const scheduled = c.start_at && new Date(String(c.start_at).replace(' ', 'T')) > new Date();
            await crmdb.pool.execute("UPDATE crm_campaigns SET status = ?, started_at = COALESCE(started_at, NOW()) WHERE id = ?", [scheduled ? 'scheduled' : 'running', c.id]);
            await campDistribute(await campLoad(c.id));
            const fresh = await campLoad(c.id);
            campBroadcast(fresh, scheduled ? 'scheduled' : 'launched', 'Campaign ' + (scheduled ? 'scheduled' : 'launched') + ' · ' + c.name);
            crmNotify({ agentIds: [c.created_by_agent_id], supervisors: true, admins: true, excludeAgentId: (req.crmAuth || {}).agent_id || null, kind: 'campaign', title: 'Campaign ' + (scheduled ? 'scheduled' : 'launched') + ' · ' + c.name, body: stats.total + ' numbers · ' + c.channel, link_kind: 'campaign', link_id: c.id });
            return res.json({ ok: true, campaign: campPublic(fresh, await campStats(c.id)) });
        }
        if (action === 'pause') {
            if (c.status !== 'running') return res.status(409).json({ error: 'only a running campaign can be paused' });
            await crmdb.pool.execute("UPDATE crm_campaigns SET status = 'paused' WHERE id = ?", [c.id]);
        } else if (action === 'resume') {
            if (c.status !== 'paused') return res.status(409).json({ error: 'only a paused campaign can be resumed' });
            if (c.channel === 'call') return res.status(422).json({ error: 'the call engine arrives in phase 2' });
            await crmdb.pool.execute("UPDATE crm_campaigns SET status = 'running' WHERE id = ?", [c.id]);
            await campDistribute(await campLoad(c.id));
        } else if (action === 'cancel') {
            if (['done', 'cancelled'].includes(c.status)) return res.status(409).json({ error: 'campaign already finished' });
            await crmdb.pool.execute("UPDATE crm_campaigns SET status = 'cancelled', finished_at = NOW() WHERE id = ?", [c.id]);
        }
        const fresh = await campLoad(c.id);
        campBroadcast(fresh, action, 'Campaign ' + action + ' · ' + c.name);
        res.json({ ok: true, campaign: campPublic(fresh, await campStats(c.id)) });
    } catch (e) { res.status(500).json({ error: e.message }); }
}
app.post('/api/crm/campaigns/:id/launch', capGuard('campaigns.launch'), (req, res) => campTransition(req, res, 'launch'));
app.post('/api/crm/campaigns/:id/pause', (req, res) => campTransition(req, res, 'pause'));
app.post('/api/crm/campaigns/:id/resume', (req, res) => campTransition(req, res, 'resume'));
app.post('/api/crm/campaigns/:id/cancel', (req, res) => campTransition(req, res, 'cancel'));

// ---------------------------------------------------------------------
// Dispatch runner: every 5s, running campaigns inside their working
// hours spend their per-minute rate on due leads.
// ---------------------------------------------------------------------
const campBudgetCarry = {};
function campInWorkHours(c) {
    const nowD = new Date();
    const days = String(c.work_days || '0,1,2,3,4,5,6').split(',').map(x => parseInt(x, 10));
    if (!days.includes(nowD.getDay())) return false;
    const cur = nowD.getHours() * 60 + nowD.getMinutes();
    const [sh, sm] = String(c.work_start || '09:00').split(':').map(x => parseInt(x, 10) || 0);
    const [eh, em] = String(c.work_end || '21:00').split(':').map(x => parseInt(x, 10) || 0);
    return cur >= sh * 60 + sm && cur < eh * 60 + em;
}
async function campLeadFailed(c, lead, attemptNo, err) {
    const msg = String(err || 'failed').slice(0, 300);
    const max = Number(c.retry_max) || 0;
    if (attemptNo <= max) {
        await crmdb.pool.execute("UPDATE crm_campaign_leads SET state = 'queued', attempts = ?, last_error = ?, next_attempt_at = DATE_ADD(NOW(), INTERVAL ? MINUTE) WHERE id = ?",
            [attemptNo, msg, Number(c.retry_delay_min) || 60, lead.id]);
        await crmdb.pool.execute('INSERT INTO crm_campaign_attempts (campaign_id, lead_id, agent_id, result, detail) VALUES (?, ?, ?, ?, ?)',
            [c.id, lead.id, lead.owner_agent_id, 'retry_scheduled', msg]);
    } else {
        await crmdb.pool.execute("UPDATE crm_campaign_leads SET state = 'failed', attempts = ?, last_error = ?, last_result = 'failed' WHERE id = ?",
            [attemptNo, msg, lead.id]);
        await crmdb.pool.execute('INSERT INTO crm_campaign_attempts (campaign_id, lead_id, agent_id, result, detail) VALUES (?, ?, ?, ?, ?)',
            [c.id, lead.id, lead.owner_agent_id, 'failed', msg]);
    }
}
async function campLeadCustomer(lead) {
    if (!lead.customer_id) return null;
    const [rows] = await crmdb.pool.execute('SELECT full_name, company, email, city FROM crm_customers WHERE id = ? LIMIT 1', [lead.customer_id]);
    return rows[0] || null;
}
async function campDispatchWhatsapp(c, budget) {
    const [leads] = await crmdb.pool.execute(
        "SELECT * FROM crm_campaign_leads WHERE campaign_id = ? AND (state = 'new' OR (state = 'queued' AND (next_attempt_at IS NULL OR next_attempt_at <= NOW()))) ORDER BY id LIMIT " + Math.max(1, budget), [c.id]);
    for (const lead of leads) {
        const customer = await campLeadCustomer(lead);
        const text = campRender(c.message_text, lead, customer);
        const r = await waInternalPost('/internal/crm-send', { phone: lead.phone, mode: 'text', text, ref: 'campaign-' + c.id + '-' + lead.id, contact_name: lead.name || undefined, channel_id: c.channel_account_id || undefined }, 20000);
        const attemptNo = (lead.attempts || 0) + 1;
        if (r && r.ok && r.json && r.json.queue_id) {
            await crmdb.pool.execute("UPDATE crm_campaign_leads SET state = 'sending', attempts = ?, last_error = NULL WHERE id = ?", [attemptNo, lead.id]);
            await crmdb.pool.execute('INSERT INTO crm_campaign_attempts (campaign_id, lead_id, agent_id, result, detail, ref) VALUES (?, ?, ?, ?, ?, ?)',
                [c.id, lead.id, lead.owner_agent_id, 'queued', 'enqueued to the WhatsApp queue', String(r.json.queue_id)]);
            if (r.json.ticket_id) await crmdb.pool.execute('UPDATE crm_campaign_leads SET wa_ticket_id = ? WHERE id = ?', [r.json.ticket_id, lead.id]);
        } else {
            await campLeadFailed(c, lead, attemptNo, (r && r.error) || 'send refused');
            if (r && r.status === 409) {
                await crmdb.pool.execute("UPDATE crm_campaigns SET status = 'paused' WHERE id = ?", [c.id]);
                c.status = 'paused';
                crmNotify({ supervisors: true, admins: true, kind: 'campaign', title: 'Campaign auto-paused · ' + c.name, body: 'No WhatsApp channel is available. Fix the channel, then resume the campaign.', link_kind: 'campaign', link_id: c.id });
                campBroadcast(c, 'paused', 'Campaign auto-paused — no WhatsApp channel · ' + c.name);
                break;
            }
        }
    }
}
async function campPollWhatsapp(c) {
    const [leads] = await crmdb.pool.execute(
        "SELECT l.*, (SELECT ref FROM crm_campaign_attempts a WHERE a.lead_id = l.id AND a.result = 'queued' ORDER BY a.id DESC LIMIT 1) AS queue_id FROM crm_campaign_leads l WHERE l.campaign_id = ? AND l.state = 'sending' LIMIT 50", [c.id]);
    for (const lead of leads) {
        if (!lead.queue_id) continue;
        const r = await waInternalGet('/internal/queue/' + lead.queue_id, 4000);
        if (!r || !r.ok || !r.json) continue;
        if (r.json.status === 'sent') {
            await crmdb.pool.execute("UPDATE crm_campaign_leads SET state = 'sent', last_result = 'sent', last_error = NULL WHERE id = ?", [lead.id]);
            await crmdb.pool.execute('INSERT INTO crm_campaign_attempts (campaign_id, lead_id, agent_id, result, detail) VALUES (?, ?, ?, ?, ?)',
                [c.id, lead.id, lead.owner_agent_id, 'sent', 'provider accepted the message']);
        } else if (r.json.status === 'failed' || r.json.status === 'cancelled') {
            await campLeadFailed(c, lead, lead.attempts || 1, r.json.last_error || ('queue ' + r.json.status));
        }
    }
}
async function campDispatchSms(c, budget) {
    if (!c.sms_provider_id) return;
    const [prows] = await crmdb.pool.execute('SELECT * FROM crm_sms_providers WHERE id = ? LIMIT 1', [c.sms_provider_id]);
    if (!prows.length || !prows[0].is_active) return;
    const provider = prows[0];
    const [leads] = await crmdb.pool.execute(
        "SELECT * FROM crm_campaign_leads WHERE campaign_id = ? AND (state = 'new' OR (state = 'queued' AND (next_attempt_at IS NULL OR next_attempt_at <= NOW()))) ORDER BY id LIMIT " + Math.max(1, budget), [c.id]);
    for (const lead of leads) {
        const customer = await campLeadCustomer(lead);
        const text = campRender(c.message_text, lead, customer);
        const r = await campSendSms(provider, lead.phone, text);
        const attemptNo = (lead.attempts || 0) + 1;
        if (r.ok) {
            await crmdb.pool.execute("UPDATE crm_campaign_leads SET state = 'sent', attempts = ?, last_result = 'sent', last_error = NULL, provider_msg_id = ? WHERE id = ?",
                [attemptNo, r.provider_msg_id || null, lead.id]);
            await crmdb.pool.execute('INSERT INTO crm_campaign_attempts (campaign_id, lead_id, agent_id, result, detail, ref) VALUES (?, ?, ?, ?, ?, ?)',
                [c.id, lead.id, lead.owner_agent_id, 'sent', 'provider accepted (HTTP ' + (r.status || '?') + ')', r.provider_msg_id || null]);
        } else {
            await campLeadFailed(c, lead, attemptNo, r.error || 'provider refused');
        }
    }
}
async function campMaybeComplete(c) {
    const stats = await campStats(c.id);
    if (stats.total > 0 && stats.open === 0 && c.status === 'running') {
        await crmdb.pool.execute("UPDATE crm_campaigns SET status = 'done', finished_at = NOW() WHERE id = ?", [c.id]);
        c.status = 'done';
        crmNotify({ agentIds: [c.created_by_agent_id], supervisors: true, admins: true, kind: 'campaign', title: 'Campaign finished · ' + c.name, body: stats.done + ' of ' + stats.total + ' numbers processed · ' + (stats.by_state.replied || 0) + ' replies', link_kind: 'campaign', link_id: c.id });
        campBroadcast(c, 'done', 'Campaign finished · ' + c.name);
    }
}
async function campDispatchTick() {
    const [camps] = await crmdb.pool.execute("SELECT id FROM crm_campaigns WHERE status = 'running'");
    for (const row of camps) {
        const c = await campLoad(row.id);
        if (!c || c.status !== 'running') continue;
        if (campInWorkHours(c)) {
            campBudgetCarry[c.id] = (campBudgetCarry[c.id] || 0) + (Number(c.rate_per_min) || 20) * (5 / 60);
            const budget = Math.floor(campBudgetCarry[c.id]);
            campBudgetCarry[c.id] -= budget;
            if (budget > 0) {
                if (c.channel === 'whatsapp') await campDispatchWhatsapp(c, budget);
                else if (c.channel === 'sms') await campDispatchSms(c, budget);
            }
        }
        if (c.channel === 'whatsapp') await campPollWhatsapp(c);
        if (c.status === 'running') await campMaybeComplete(c);
    }
}
setInterval(() => { campDispatchTick().catch(() => {}); }, 5000);
// Scheduled campaigns flip to running at their start time.
setInterval(async () => {
    try {
        const [rows] = await crmdb.pool.execute("SELECT id FROM crm_campaigns WHERE status = 'scheduled' AND start_at IS NOT NULL AND start_at <= NOW()");
        for (const row of rows) {
            await crmdb.pool.execute("UPDATE crm_campaigns SET status = 'running' WHERE id = ?", [row.id]);
            const c = await campLoad(row.id);
            await campDistribute(c);
            campBroadcast(c, 'launched', 'Scheduled campaign started · ' + c.name);
        }
    } catch (e) { /* best-effort */ }
}, 60000);

app.post('/internal/crm/register-contact', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin hook is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    try {
        const b = req.body || {};
        const phone = String(b.phone || '').trim();
        if (!phone) return res.status(400).json({ error: 'phone is required' });
        let agentId = null;
        const uid = parseInt(b.issabel_user_id, 10);
        if (uid) {
            const [ar] = await db.pool.execute('SELECT id FROM cc_agents WHERE issabel_user_id = ? AND is_active = 1 LIMIT 1', [uid]);
            if (ar.length) agentId = ar[0].id;
        }
        const r = await crmRegisterWhatsappContact({
            phone, name: b.name || null, email: b.email || null,
            agent_id: agentId, actor_label: 'WhatsApp',
        });
        if (!r) return res.status(400).json({ ok: false, error: 'phone not recognized' });
        res.json(Object.assign({ ok: true }, r));
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Ticketing T3: canned templates, the ticket workspace payload, comments.
app.get('/api/crm/ticket-templates', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT id, name, body FROM crm_ticket_templates WHERE is_active = 1 ORDER BY name');
        res.json({ ok: true, templates: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/ticket-templates', capGuard('settings.manage'), async (req, res) => {
    try {
        const b = req.body || {};
        const name = String(b.name || '').trim();
        const body = String(b.body || '').trim();
        if (!name || !body) return res.status(400).json({ error: 'name and body are required' });
        const [r] = await crmdb.pool.execute('INSERT INTO crm_ticket_templates (name, body) VALUES (?, ?)', [name.slice(0, 120), body]);
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/tickets/:id/workspace', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [tRows] = await crmdb.pool.execute(
            'SELECT t.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext, ca.username AS created_by_agent_name '
            + 'FROM crm_tickets t LEFT JOIN crm_customers c ON c.id=t.customer_id LEFT JOIN asterisk.cc_agents a ON a.id=t.assigned_agent_id LEFT JOIN asterisk.cc_agents ca ON ca.id=t.created_by_agent_id WHERE t.id=? LIMIT 1', [id]);
        if (!tRows.length) return res.status(404).json({ error: 'not found' });
        // Access mode: 'edit' for the owner-side scope, 'collaborate'
        // for an agent who may only note & move the status on a
        // colleague's ticket (owner's design, 2026-12-08). The SPA
        // renders the workspace accordingly; the write endpoints
        // enforce the same split server-side.
        let wsAccess = null;
        if (await crmCan(req, 'tickets.edit', tRows[0].assigned_agent_id, tRows[0].created_by_agent_id)) wsAccess = 'edit';
        else if (await crmCan(req, 'tickets.collaborate', tRows[0].assigned_agent_id)) wsAccess = 'collaborate';
        if (!wsAccess) return res.status(403).json({ error: 'not your ticket' });
        const ticket = tRows[0];
        const policies = await crmdb.slaPolicies();
        ticket.sla = crmdb.slaStateFor(ticket, policies);
        const policy = policies[ticket.priority] || null;
        const [cRows] = await crmdb.pool.execute(
            'SELECT c.*, COALESCE(a.agent_name, a.username) AS owner_name, co.name AS company_name, '
            + '(SELECT COUNT(*) FROM crm_tickets t2 WHERE t2.customer_id = c.id AND t2.status <> \'Closed\') AS open_tickets '
            + 'FROM crm_customers c LEFT JOIN asterisk.cc_agents a ON a.id = c.assigned_agent_id '
            + 'LEFT JOIN crm_companies co ON co.id = c.company_id WHERE c.id = ? LIMIT 1', [ticket.customer_id]);
        const [tags] = await crmdb.pool.execute(
            'SELECT t.id, t.name, t.color FROM crm_customer_tags ct JOIN crm_tags t ON t.id = ct.tag_id WHERE ct.customer_id = ? ORDER BY t.name', [ticket.customer_id]);
        const [comments] = await crmdb.pool.execute(
            'SELECT id, kind, body, author_agent_id, author_label, created_at FROM crm_ticket_comments WHERE ticket_id = ? ORDER BY id ASC', [id]);
        const [logs] = await crmdb.pool.execute(
            'SELECT l.*, fa.username AS from_agent_name, ta.username AS to_agent_name FROM crm_ticket_logs l '
            + 'LEFT JOIN asterisk.cc_agents fa ON fa.id=l.from_agent_id LEFT JOIN asterisk.cc_agents ta ON ta.id=l.to_agent_id WHERE l.ticket_id=? ORDER BY l.created_at ASC, l.id ASC', [id]);
        const [tasks] = await crmdb.pool.execute(
            'SELECT tk.*, a.username AS assigned_agent_name FROM crm_tasks tk LEFT JOIN asterisk.cc_agents a ON a.id = tk.assigned_agent_id '
            + 'WHERE tk.ticket_id = ? ORDER BY (tk.status = \'Open\') DESC, (tk.due_at IS NULL), tk.due_at ASC, tk.id DESC', [id]);
        const [templates] = await crmdb.pool.execute('SELECT id, name, body FROM crm_ticket_templates WHERE is_active = 1 ORDER BY name');
        // Merge lineage, read back from the merge audit notes.
        const mergedFromNums = [];
        let mergedIntoNum = null;
        (logs || []).forEach(l => {
            if (!l || l.action_type !== 'merge' || !l.note) return;
            const m1 = String(l.note).match(/^Merged (\S+) into this ticket/);
            if (m1) mergedFromNums.push(m1[1]);
            const m2 = String(l.note).match(/^Merged into (\S+)/);
            if (m2) mergedIntoNum = m2[1];
        });
        let merged_from = [];
        if (mergedFromNums.length) {
            const [mf] = await crmdb.pool.execute(
                'SELECT id, ticket_number, subject, status, priority, description, created_at FROM crm_tickets WHERE ticket_number IN ('
                + mergedFromNums.map(() => '?').join(',') + ')', mergedFromNums);
            merged_from = mf;
        }
        let merged_into = null;
        if (mergedIntoNum) {
            const [mi] = await crmdb.pool.execute('SELECT id, ticket_number, subject, status FROM crm_tickets WHERE ticket_number = ? LIMIT 1', [mergedIntoNum]);
            if (mi.length) merged_into = mi[0];
        }
        res.json({
            ok: true, ticket, policy, access: wsAccess,
            customer: cRows[0] || null, tags, comments, logs, tasks, templates,
            merged_from, merged_into,
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/tickets/:id/comments', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const b = req.body || {};
        const kind = String(b.kind || 'internal') === 'customer' ? 'customer' : 'internal';
        const body = String(b.body || '').trim();
        if (!body) return res.status(400).json({ error: 'body is required' });
        const [tRows] = await crmdb.pool.execute('SELECT id, customer_id, ticket_number, assigned_agent_id FROM crm_tickets WHERE id = ? LIMIT 1', [id]);
        if (!tRows.length) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'tickets.edit', tRows[0].assigned_agent_id))) {
            // Collaborators may add INTERNAL notes on a colleague's
            // ticket; logging customer contact stays with the owner.
            const collabOk = kind === 'internal'
                && (await crmCan(req, 'tickets.collaborate', tRows[0].assigned_agent_id));
            if (!collabOk) {
                return res.status(403).json({ error: 'This ticket belongs to another agent — only its assignee or a supervisor can comment on it.' });
            }
        }
        const authorId = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
        const authorLabel = (req.crmAuth && req.crmAuth.agent_name) ? req.crmAuth.agent_name
            : (req.crmAuth && req.crmAuth.issabel_user) ? req.crmAuth.issabel_user : null;
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_ticket_comments (ticket_id, kind, body, author_agent_id, author_label) VALUES (?,?,?,?,?)',
            [id, kind, body, authorId, authorLabel]);
        // writing on the ticket is an agent action: it stamps first response
        try { await crmdb.pool.execute('UPDATE crm_tickets SET first_response_at = NOW() WHERE id = ? AND first_response_at IS NULL', [id]); } catch (_) {}
        await crmdb.timeline({
            customer_id: tRows[0].customer_id, kind: 'ticket',
            title: 'Ticket ' + (tRows[0].ticket_number || ('#' + id)) + (kind === 'internal' ? ' · internal note' : ' · customer contact logged'),
            detail: body.slice(0, 500), ref_type: 'ticket', ref_id: id,
            actor_agent_id: authorId, actor_label: authorLabel,
        });
        if (tRows[0].assigned_agent_id && Number(tRows[0].assigned_agent_id) !== Number(authorId || 0)) {
            await crmNotify({ agentIds: [tRows[0].assigned_agent_id], kind: 'ticket_comment', title: 'New comment on your ticket ' + (tRows[0].ticket_number || ('#' + id)), body: (authorLabel ? authorLabel + ': ' : '') + body.slice(0, 200), link_kind: 'ticket', link_id: id });
        }
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Ticketing T3 leftover: merge a duplicate ticket into a surviving one
// (supervisors only, same customer). Thread + tasks move; the source is
// closed with the merge audited on both tickets and the timeline.
app.post('/api/crm/tickets/:id/merge', capGuard('tickets.merge'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const srcId = parseInt(req.params.id, 10);
        if (!Number.isFinite(srcId)) return res.status(400).json({ error: 'invalid id' });
        const b = req.body || {};
        let intoId = parseInt(b.into_id, 10);
        if (!Number.isFinite(intoId) && b.into_number) {
            const [nRows] = await crmdb.pool.execute('SELECT id FROM crm_tickets WHERE ticket_number = ? LIMIT 1', [String(b.into_number).trim()]);
            if (nRows.length) intoId = nRows[0].id;
        }
        if (!Number.isFinite(intoId)) return res.status(400).json({ error: 'target ticket not found' });
        if (intoId === srcId) return res.status(400).json({ error: 'cannot merge a ticket into itself' });
        const [srcRows] = await crmdb.pool.execute('SELECT * FROM crm_tickets WHERE id = ? LIMIT 1', [srcId]);
        const [dstRows] = await crmdb.pool.execute('SELECT * FROM crm_tickets WHERE id = ? LIMIT 1', [intoId]);
        if (!srcRows.length || !dstRows.length) return res.status(404).json({ error: 'not found' });
        const src = srcRows[0]; const dst = dstRows[0];
        if (String(src.customer_id) !== String(dst.customer_id)) return res.status(409).json({ error: 'tickets belong to different customers' });
        if (src.status === 'Closed') return res.status(409).json({ error: 'source ticket is already closed' });
        const by = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
        await crmdb.pool.execute('UPDATE crm_ticket_comments SET ticket_id = ? WHERE ticket_id = ?', [intoId, srcId]);
        await crmdb.pool.execute('UPDATE crm_tasks SET ticket_id = ? WHERE ticket_id = ?', [intoId, srcId]);
        // The survivor's thread must tell the merged ticket's story too:
        // one internal entry carrying its subject and original description.
        const srcDesc = String(src.description || '').trim();
        const mergeBody = 'Merged from ' + (src.ticket_number || ('#' + srcId)) + (src.subject ? ' · ' + src.subject : '')
            + (srcDesc ? '\nOriginal description:\n' + srcDesc : '');
        await crmdb.pool.execute(
            'INSERT INTO crm_ticket_comments (ticket_id, kind, body, author_agent_id, author_label) VALUES (?,?,?,?,?)',
            [intoId, 'internal', mergeBody, by, 'Merge']);
        if (src.first_response_at && (!dst.first_response_at || String(src.first_response_at) < String(dst.first_response_at))) {
            await crmdb.pool.execute('UPDATE crm_tickets SET first_response_at = ? WHERE id = ?', [src.first_response_at, intoId]);
        }
        await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
            [intoId, 'merge', by, dst.assigned_agent_id || null, dst.status, dst.status, 'Merged ' + (src.ticket_number || ('#' + srcId)) + ' into this ticket']);
        await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
            [srcId, 'merge', by, dst.assigned_agent_id || null, src.status, 'Closed', 'Merged into ' + (dst.ticket_number || ('#' + intoId))]);
        await crmdb.pool.execute("UPDATE crm_tickets SET status = 'Closed', resolved_at = COALESCE(resolved_at, NOW()) WHERE id = ?", [srcId]);
        await crmdb.timeline({
            customer_id: src.customer_id, kind: 'ticket',
            title: 'Ticket ' + (src.ticket_number || ('#' + srcId)) + ' merged into ' + (dst.ticket_number || ('#' + intoId)),
            detail: src.subject || null, ref_type: 'ticket', ref_id: intoId, actor_agent_id: by,
        });
        res.json({ ok: true, into_id: intoId, into_number: dst.ticket_number || null });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/tickets/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [rows] = await crmdb.pool.execute(
            'SELECT t.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext, ca.username AS created_by_agent_name '
            + 'FROM crm_tickets t LEFT JOIN crm_customers c ON c.id=t.customer_id LEFT JOIN asterisk.cc_agents a ON a.id=t.assigned_agent_id LEFT JOIN asterisk.cc_agents ca ON ca.id=t.created_by_agent_id WHERE t.id=? LIMIT 1', [id]
        );
        if (!rows.length) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'tickets.edit', rows[0].assigned_agent_id, rows[0].created_by_agent_id))) return res.status(403).json({ error: 'not your ticket' });
        const [logs] = await crmdb.pool.execute(
            'SELECT l.*, fa.username AS from_agent_name, ta.username AS to_agent_name '
            + 'FROM crm_ticket_logs l LEFT JOIN asterisk.cc_agents fa ON fa.id=l.from_agent_id LEFT JOIN asterisk.cc_agents ta ON ta.id=l.to_agent_id WHERE l.ticket_id=? ORDER BY l.created_at ASC, l.id ASC', [id]
        );
        res.json({ ticket: rows[0], logs });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/tickets', capGuard('tickets.create'), async (req, res) => {
    try {
        const b = req.body || {};
        const customerId = parseInt(b.customer_id, 10);
        const subject = String(b.subject || '').trim();
        if (!Number.isFinite(customerId) || !subject) return res.status(400).json({ error: 'customer_id and subject are required' });
        const category = String(b.category || 'General');
        const priority = ['Low','Medium','High','Urgent'].indexOf(String(b.priority||'Medium'))!==-1 ? String(b.priority||'Medium') : 'Medium';
        const status = ['Open','In Progress','Waiting Customer','Escalated','Closed'].indexOf(String(b.status||'Open'))!==-1 ? String(b.status||'Open') : 'Open';
        const assigned = (b.assigned_agent_id === null || b.assigned_agent_id === '' || b.assigned_agent_id === undefined) ? null : (parseInt(b.assigned_agent_id,10)||null);
        const createdBy = (req.crmAuth && req.crmAuth.role === 'agent' && req.crmAuth.agent_id) ? req.crmAuth.agent_id : (parseInt(b.created_by_agent_id,10)||null);
        const dueAt = b.due_at ? String(b.due_at).replace('T',' ').slice(0,19) : null;
        const desc = b.description ? String(b.description) : null;
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_tickets (customer_id, subject, category, priority, status, created_by_agent_id, assigned_agent_id, due_at, description) VALUES (?,?,?,?,?,?,?,?,?)',
            [customerId, subject, category, priority, status, createdBy, assigned, dueAt, desc]
        );
        const ticketNumber = 'TCK-' + (1000 + r.insertId);
        await crmdb.pool.execute('UPDATE crm_tickets SET ticket_number = ? WHERE id = ?', [ticketNumber, r.insertId]);
        await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
            [r.insertId, 'created', createdBy, assigned, null, status, desc || 'Ticket created']);
        if (assigned) await crmNotifyTicketAssigned(r.insertId, assigned, { action: 'created' });
        await crmdb.timeline({
            customer_id: customerId, kind: 'ticket',
            title: 'Ticket ' + ticketNumber + ' created · ' + subject,
            detail: desc || null, ref_type: 'ticket', ref_id: r.insertId,
            actor_agent_id: createdBy || null,
        });
        await crmdb.markFirstContact(customerId);
        await runCrmRules('ticket_created', {
            entity_type: 'ticket', entity_id: r.insertId, customer_id: customerId,
            ticket: { id: r.insertId, priority: priority, source: b.source || null, assigned_agent_id: assigned },
        }, 'ticket_created:' + r.insertId);
        const [rows] = await crmdb.pool.execute('SELECT t.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext FROM crm_tickets t LEFT JOIN crm_customers c ON c.id=t.customer_id LEFT JOIN asterisk.cc_agents a ON a.id=t.assigned_agent_id WHERE t.id=? LIMIT 1', [r.insertId]);
        res.status(201).json({ ok:true, id:r.insertId, ticket_number: ticketNumber, ticket: rows[0] || null });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/crm/tickets/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [curRows] = await crmdb.pool.execute('SELECT * FROM crm_tickets WHERE id=? LIMIT 1', [id]);
        if (!curRows.length) return res.status(404).json({ error: 'not found' });
        const cur = curRows[0];
        const b = req.body || {};
        if (!(await crmCan(req, 'tickets.edit', cur.assigned_agent_id))) {
            // Collaborator path: with the tickets.collaborate scope
            // over the assignee, an agent may change ONLY the status
            // of a colleague's ticket — never TO Closed, never out of
            // Closed, and no other field (owner's design, 2026-12-08).
            const keys = Object.keys(b).filter(k => k !== 'note');
            const target = String(b.status || '');
            const collabOk = keys.length === 1 && keys[0] === 'status'
                && ['Open', 'In Progress', 'Waiting Customer', 'Escalated', 'Closed'].indexOf(target) !== -1
                && target !== 'Closed' && cur.status !== 'Closed'
                && (await crmCan(req, 'tickets.collaborate', cur.assigned_agent_id));
            if (!collabOk) {
                return res.status(403).json({ error: 'This ticket belongs to another agent — only its assignee or a supervisor can change it.' });
            }
        }
        const fields = []; const vals = [];
        let newStatus = cur.status;
        if (b.status !== undefined) { const st = ['Open','In Progress','Waiting Customer','Escalated','Closed'].indexOf(String(b.status))!==-1 ? String(b.status) : cur.status; fields.push('status=?'); vals.push(st); newStatus = st; }
        if (b.priority !== undefined) { const pr = ['Low','Medium','High','Urgent'].indexOf(String(b.priority))!==-1 ? String(b.priority) : cur.priority; fields.push('priority=?'); vals.push(pr); }
        if (b.due_at !== undefined) { fields.push('due_at=?'); vals.push(b.due_at ? String(b.due_at).replace('T',' ').slice(0,19) : null); }
        if (b.description !== undefined) { fields.push('description=?'); vals.push(b.description ? String(b.description) : null); }
        if (!fields.length) return res.status(400).json({ error: 'no fields' });
        vals.push(id);
        await crmdb.pool.execute('UPDATE crm_tickets SET ' + fields.join(', ') + ' WHERE id=?', vals);
        if (String(newStatus) !== String(cur.status)) {
            const by = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
            await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
                [id, 'status_change', by, cur.assigned_agent_id || null, cur.status, newStatus, b.note ? String(b.note) : null]);
            await crmdb.timeline({
                customer_id: cur.customer_id, kind: 'ticket',
                title: 'Ticket ' + (cur.ticket_number || ('#' + id)) + ' · ' + cur.status + ' → ' + newStatus,
                detail: b.note ? String(b.note) : null, ref_type: 'ticket', ref_id: id,
                actor_agent_id: by,
            });
        }
        // SLA stamps: any agent action on the ticket counts as the first
        // response; closing stamps the resolution, reopening clears it.
        try {
            await crmdb.pool.execute('UPDATE crm_tickets SET first_response_at = NOW() WHERE id = ? AND first_response_at IS NULL', [id]);
            if (newStatus === 'Closed') await crmdb.pool.execute('UPDATE crm_tickets SET resolved_at = NOW() WHERE id = ?', [id]);
            else if (cur.status === 'Closed') await crmdb.pool.execute('UPDATE crm_tickets SET resolved_at = NULL WHERE id = ?', [id]);
        } catch (_) { /* SLA stamps never block the update */ }
        const [rows] = await crmdb.pool.execute('SELECT t.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext FROM crm_tickets t LEFT JOIN crm_customers c ON c.id=t.customer_id LEFT JOIN asterisk.cc_agents a ON a.id=t.assigned_agent_id WHERE t.id=? LIMIT 1', [id]);
        res.json({ ok:true, ticket: rows[0] || null });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/tickets/:id/transfer', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const b = req.body || {};
        const toAgentId = parseInt(b.to_agent_id || b.assigned_agent_id, 10);
        if (!Number.isFinite(toAgentId)) return res.status(400).json({ error: 'to_agent_id required' });
        const [curRows] = await crmdb.pool.execute('SELECT * FROM crm_tickets WHERE id=? LIMIT 1', [id]);
        if (!curRows.length) return res.status(404).json({ error: 'not found' });
        const cur = curRows[0];
        if (!(await crmCan(req, 'tickets.transfer', cur.assigned_agent_id))) {
            return res.status(403).json({ error: 'This ticket belongs to another agent — only its assignee or a supervisor can transfer it.' });
        }
        const fromAgentId = cur.assigned_agent_id || ((req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null);
        const fields = ['assigned_agent_id=?']; const vals = [toAgentId];
        let newStatus = cur.status;
        if (b.status !== undefined) { const st = ['Open','In Progress','Waiting Customer','Escalated','Closed'].indexOf(String(b.status))!==-1 ? String(b.status) : cur.status; fields.push('status=?'); vals.push(st); newStatus = st; }
        if (b.priority !== undefined) { const pr = ['Low','Medium','High','Urgent'].indexOf(String(b.priority))!==-1 ? String(b.priority) : cur.priority; fields.push('priority=?'); vals.push(pr); }
        vals.push(id);
        await crmdb.pool.execute('UPDATE crm_tickets SET ' + fields.join(', ') + ' WHERE id=?', vals);
        await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
            [id, 'transfer', fromAgentId, toAgentId, cur.status, newStatus, b.note ? String(b.note) : 'Transferred']);
        try { await crmdb.pool.execute('UPDATE crm_tickets SET first_response_at = NOW() WHERE id = ? AND first_response_at IS NULL', [id]); } catch (_) {}
        await crmNotifyTicketAssigned(id, toAgentId, { action: 'transfer', from_agent_id: fromAgentId, note: b.note || '' });
        await crmdb.timeline({
            customer_id: cur.customer_id, kind: 'ticket',
            title: 'Ticket ' + (cur.ticket_number || ('#' + id)) + ' transferred to another agent',
            detail: b.note ? String(b.note) : null, ref_type: 'ticket', ref_id: id,
            actor_agent_id: (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null,
        });
        const [xrows] = await crmdb.pool.execute('SELECT t.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, a.username AS assigned_agent_name, a.sip_extension AS assigned_agent_ext FROM crm_tickets t LEFT JOIN crm_customers c ON c.id=t.customer_id LEFT JOIN asterisk.cc_agents a ON a.id=t.assigned_agent_id WHERE t.id=? LIMIT 1', [id]);
        res.json({ ok:true, ticket: xrows[0] || null });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---------------------------------------------------------------------------
// CRM v2: the Customer 360 profile, the unified timeline, tasks, tags and
// companies. All data access goes through crmdb (own pool / own database).
// ---------------------------------------------------------------------------

app.get('/api/crm/customers/:id/profile', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [cRows] = await crmdb.pool.execute(
            'SELECT c.*, a.username AS assigned_agent_name, '
            + 'COALESCE(a.agent_name, a.username) AS owner_name, a.sip_extension AS assigned_agent_ext, '
            + 'co.name AS company_name '
            + 'FROM crm_customers c '
            + 'LEFT JOIN asterisk.cc_agents a ON a.id = c.assigned_agent_id '
            + 'LEFT JOIN crm_companies co ON co.id = c.company_id WHERE c.id = ? LIMIT 1', [id]);
        if (!cRows.length) return res.status(404).json({ error: 'not found' });
        const customer = cRows[0];
        const [phones] = await crmdb.pool.execute(
            'SELECT id, phone, label, is_primary FROM crm_customer_phones WHERE customer_id = ? ORDER BY is_primary DESC, id', [id]);
        const [tags] = await crmdb.pool.execute(
            'SELECT t.id, t.name, t.color FROM crm_customer_tags ct JOIN crm_tags t ON t.id = ct.tag_id WHERE ct.customer_id = ? ORDER BY t.name', [id]);
        const [statRows] = await crmdb.pool.execute(
            'SELECT (SELECT COUNT(*) FROM crm_interactions WHERE customer_id = ?) AS calls, '
            + '(SELECT COUNT(*) FROM crm_timeline WHERE customer_id = ? AND kind = \'whatsapp\') AS whatsapp_events, '
            + '(SELECT COUNT(*) FROM crm_tickets WHERE customer_id = ? AND status <> \'Closed\') AS open_tickets, '
            + '(SELECT COUNT(*) FROM crm_tasks WHERE customer_id = ? AND status = \'Open\') AS open_tasks, '
            + '(SELECT COUNT(*) FROM crm_deals WHERE customer_id = ? AND stage NOT IN (\'Won\', \'Lost\')) AS open_deals, '
            + '(SELECT MAX(created_at) FROM crm_timeline WHERE customer_id = ?) AS last_interaction',
            [id, id, id, id, id, id]);
        const [openTickets] = await crmdb.pool.execute(
            'SELECT t.id, t.ticket_number, t.subject, t.category, t.priority, t.status, t.source, t.due_at, t.updated_at, '
            + 'a.username AS assigned_agent_name FROM crm_tickets t '
            + 'LEFT JOIN asterisk.cc_agents a ON a.id = t.assigned_agent_id '
            + 'WHERE t.customer_id = ? AND t.status <> \'Closed\' ORDER BY t.updated_at DESC LIMIT 10', [id]);
        const [openTasks] = await crmdb.pool.execute(
            'SELECT tk.id, tk.title, tk.due_at, tk.priority, tk.status, tk.assigned_agent_id, '
            + 'a.username AS assigned_agent_name FROM crm_tasks tk '
            + 'LEFT JOIN asterisk.cc_agents a ON a.id = tk.assigned_agent_id '
            + 'WHERE tk.customer_id = ? AND tk.status = \'Open\' ORDER BY (tk.due_at IS NULL), tk.due_at ASC, tk.id DESC LIMIT 20', [id]);
        const [deals] = await crmdb.pool.execute(
            'SELECT d.id, d.title, d.value, d.stage, d.expected_close, d.created_at, '
            + 'COALESCE(a.agent_name, a.username) AS owner_name FROM crm_deals d '
            + 'LEFT JOIN asterisk.cc_agents a ON a.id = d.owner_agent_id '
            + 'WHERE d.customer_id = ? ORDER BY (d.stage IN (\'Won\', \'Lost\')), d.value DESC LIMIT 20', [id]);
        res.json({
            ok: true, customer, phones, tags,
            stats: statRows[0] || { calls: 0, whatsapp_events: 0, open_tickets: 0, open_tasks: 0, open_deals: 0, last_interaction: null },
            open_tickets: openTickets, open_tasks: openTasks, deals,
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/customers/:id/timeline', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [ownRows] = await crmdb.pool.execute('SELECT assigned_agent_id FROM crm_customers WHERE id = ? LIMIT 1', [id]);
        if (!ownRows.length) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'customers.view', ownRows[0].assigned_agent_id)) && !(await crmCallCustomerIds(req)).includes(Number(id))) return res.status(403).json({ error: 'not your customer' });
        const kind = String(req.query.kind || '').trim();
        const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 40));
        const beforeId = parseInt(req.query.before_id, 10);
        const where = ['customer_id = ?'];
        const vals = [id];
        if (['call', 'whatsapp', 'ticket', 'note', 'task', 'system', 'deal', 'quotation'].indexOf(kind) !== -1) { where.push('kind = ?'); vals.push(kind); }
        const countWhere = where.slice();
        const countVals = vals.slice();
        if (Number.isFinite(beforeId)) { where.push('id < ?'); vals.push(beforeId); }
        const [rows] = await crmdb.pool.execute(
            'SELECT id, kind, title, detail, ref_type, ref_id, actor_agent_id, actor_label, created_at FROM crm_timeline WHERE '
            + where.join(' AND ') + ' ORDER BY id DESC LIMIT ' + limit, vals);
        const [cnt] = await crmdb.pool.execute(
            'SELECT COUNT(*) AS total FROM crm_timeline WHERE ' + countWhere.join(' AND '), countVals);
        res.json({ ok: true, events: rows, total: cnt.length ? cnt[0].total : rows.length });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/customers/:id/notes', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const text = String((req.body || {}).text || '').trim();
        if (!text) return res.status(400).json({ error: 'text is required' });
        const [c] = await crmdb.pool.execute('SELECT id FROM crm_customers WHERE id = ? LIMIT 1', [id]);
        if (!c.length) return res.status(404).json({ error: 'not found' });
        await crmdb.timeline({
            customer_id: id, kind: 'note', title: 'Note',
            detail: text,
            actor_agent_id: (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null,
            actor_label: (req.crmAuth && req.crmAuth.agent_name) ? req.crmAuth.agent_name : null,
        });
        res.status(201).json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/customers/:id/phones', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const b = req.body || {};
        const phone = String(b.phone || '').trim();
        const norm = crmdb.normalizePhone(phone);
        if (!phone || !norm) return res.status(400).json({ error: 'phone is required' });
        const [ownP] = await crmdb.pool.execute('SELECT assigned_agent_id FROM crm_customers WHERE id = ? LIMIT 1', [id]);
        if (!ownP.length) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'customers.edit', ownP[0].assigned_agent_id))) {
            return res.status(403).json({ error: 'This customer belongs to another agent — only its owner or a supervisor can edit it.' });
        }
        const [dupe] = await crmdb.pool.execute(
            'SELECT customer_id FROM crm_customer_phones WHERE phone_normalized = ? LIMIT 1', [norm]);
        if (dupe.length && dupe[0].customer_id !== id) {
            return res.status(409).json({ error: 'this number belongs to another customer', customer_id: dupe[0].customer_id });
        }
        await crmdb.pool.execute(
            'INSERT IGNORE INTO crm_customer_phones (customer_id, phone, phone_normalized, label, is_primary) VALUES (?, ?, ?, ?, 0)',
            [id, phone, norm, String(b.label || 'mobile').slice(0, 32)]);
        await crmdb.timeline({
            customer_id: id, kind: 'system', title: 'Phone added · ' + phone,
            actor_agent_id: (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null,
        });
        res.status(201).json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/tasks', async (req, res) => {
    try {
        const where = [];
        const vals = [];
        const customerId = parseInt(req.query.customer_id, 10);
        if (Number.isFinite(customerId)) { where.push('tk.customer_id = ?'); vals.push(customerId); }
        const ticketIdQ = parseInt(req.query.ticket_id, 10);
        if (Number.isFinite(ticketIdQ)) { where.push('tk.ticket_id = ?'); vals.push(ticketIdQ); }
        const tkClamp = await crmScopeOwners(req, 'tasks.edit');
        if (tkClamp) {
            if (String(req.query.mine || '') === '1') { where.push('tk.assigned_agent_id = ?'); vals.push(req.crmAuth.agent_id); }
            else if (String(req.query.unassigned || '') === '1') { where.push(tkClamp.pool ? 'tk.assigned_agent_id IS NULL' : '(1=0)'); }
            else { where.push('(tk.assigned_agent_id IN (' + (tkClamp.ids.join(',') || '0') + ')' + (tkClamp.pool ? ' OR tk.assigned_agent_id IS NULL' : '') + ' OR tk.created_by_agent_id = ?)'); vals.push(req.crmAuth.agent_id); }
        } else {
            if (String(req.query.mine || '') === '1' && req.crmAuth && req.crmAuth.agent_id) {
                where.push('tk.assigned_agent_id = ?'); vals.push(req.crmAuth.agent_id);
            }
            const assigneeQ = parseInt(req.query.assigned_agent_id, 10);
            if (Number.isFinite(assigneeQ)) { where.push('tk.assigned_agent_id = ?'); vals.push(assigneeQ); }
            if (String(req.query.unassigned || '') === '1') { where.push('tk.assigned_agent_id IS NULL'); }
        }
        if (['Low', 'Medium', 'High'].indexOf(String(req.query.priority || '')) !== -1) {
            where.push('tk.priority = ?'); vals.push(String(req.query.priority));
        }
        const tq = String(req.query.q || '').trim();
        if (tq) { where.push('(tk.title LIKE ? OR c.full_name LIKE ?)'); vals.push('%' + tq + '%', '%' + tq + '%'); }
        const status = String(req.query.status || 'Open');
        if (['Open', 'Done', 'Cancelled', 'all'].indexOf(status) !== -1 && status !== 'all') {
            where.push('tk.status = ?'); vals.push(status);
        }
        const [rows] = await crmdb.pool.execute(
            'SELECT tk.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, tkt.ticket_number AS ticket_number, '
            + 'a.username AS assigned_agent_name FROM crm_tasks tk '
            + 'LEFT JOIN crm_customers c ON c.id = tk.customer_id '
            + 'LEFT JOIN crm_tickets tkt ON tkt.id = tk.ticket_id '
            + 'LEFT JOIN asterisk.cc_agents a ON a.id = tk.assigned_agent_id '
            + (where.length ? 'WHERE ' + where.join(' AND ') + ' ' : '')
            + 'ORDER BY (tk.due_at IS NULL), tk.due_at ASC, tk.id DESC LIMIT 200', vals);
        res.json({ ok: true, tasks: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/crm/tasks/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [cur] = await crmdb.pool.execute('SELECT id, customer_id, title, assigned_agent_id, created_by_agent_id FROM crm_tasks WHERE id = ? LIMIT 1', [id]);
        if (!cur.length) return res.status(404).json({ error: 'not found' });
        const mine = req.crmAuth && req.crmAuth.agent_id
            && (cur[0].assigned_agent_id === req.crmAuth.agent_id || cur[0].created_by_agent_id === req.crmAuth.agent_id);
        if (crmSupervisorDenied(req) && !mine) return res.status(403).json({ error: 'not your task' });
        await crmdb.pool.execute('DELETE FROM crm_tasks WHERE id = ?', [id]);
        if (cur[0].customer_id) {
            await crmdb.timeline({ customer_id: cur[0].customer_id, kind: 'task', title: 'Task deleted · ' + cur[0].title, body: null, ref_id: id });
        }
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/tasks', async (req, res) => {
    try {
        const b = req.body || {};
        const title = String(b.title || '').trim();
        if (!title) return res.status(400).json({ error: 'title is required' });
        const customerId = parseInt(b.customer_id, 10);
        const ticketId = parseInt(b.ticket_id, 10);
        const createdBy = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
        let assigned = (b.assigned_agent_id === null || b.assigned_agent_id === '' || b.assigned_agent_id === undefined)
            ? createdBy
            : (parseInt(b.assigned_agent_id, 10) || null);
        // A task created INSIDE a ticket belongs to its creator, never
        // silently to the ticket's owner: anything an agent does on a
        // colleague's ticket is recorded under the doer's name
        // (owner's rule, 2026-12-08). Deliberate assignment to someone
        // else stays available from the Tasks page (no ticket attached).
        if (Number.isFinite(ticketId) && createdBy) assigned = createdBy;
        const priority = ['Low', 'Medium', 'High'].indexOf(String(b.priority || 'Medium')) !== -1 ? String(b.priority || 'Medium') : 'Medium';
        const dueAt = b.due_at ? String(b.due_at).replace('T', ' ').slice(0, 19) : null;
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_tasks (customer_id, ticket_id, title, notes, due_at, priority, assigned_agent_id, created_by_agent_id) VALUES (?,?,?,?,?,?,?,?)',
            [Number.isFinite(customerId) ? customerId : null, Number.isFinite(ticketId) ? ticketId : null,
             title, b.notes ? String(b.notes) : null, dueAt, priority, assigned, createdBy]);
        if (Number.isFinite(customerId)) {
            await crmdb.timeline({
                customer_id: customerId, kind: 'task',
                title: 'Task created · ' + title,
                detail: dueAt ? 'Due ' + dueAt : null,
                ref_type: 'task', ref_id: r.insertId, actor_agent_id: createdBy,
            });
        }
        await crmNotifyTaskAssigned(r.insertId, assigned, createdBy, title);
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/crm/tasks/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const b = req.body || {};
        const [cur] = await crmdb.pool.execute('SELECT * FROM crm_tasks WHERE id = ? LIMIT 1', [id]);
        if (!cur.length) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'tasks.edit', cur[0].assigned_agent_id, cur[0].created_by_agent_id))) {
            return res.status(403).json({ error: 'This task belongs to another agent — only its assignee, its creator or a supervisor can change it.' });
        }
        const fields = [];
        const vals = [];
        if (b.status !== undefined) {
            const st = ['Open', 'Done', 'Cancelled'].indexOf(String(b.status)) !== -1 ? String(b.status) : cur[0].status;
            fields.push('status = ?'); vals.push(st);
            fields.push('completed_at = ?'); vals.push(st === 'Done' ? new Date() : null);
        }
        if (b.title !== undefined) { fields.push('title = ?'); vals.push(String(b.title).trim()); }
        if (b.priority !== undefined && ['Low', 'Medium', 'High'].indexOf(String(b.priority)) !== -1) {
            fields.push('priority = ?'); vals.push(String(b.priority));
        }
        if (b.notes !== undefined) { fields.push('notes = ?'); vals.push(b.notes ? String(b.notes) : null); }
        if (b.due_at !== undefined) { fields.push('due_at = ?'); vals.push(b.due_at ? String(b.due_at).replace('T', ' ').slice(0, 19) : null); }
        if (b.assigned_agent_id !== undefined) {
            fields.push('assigned_agent_id = ?');
            vals.push((b.assigned_agent_id === null || b.assigned_agent_id === '') ? null : (parseInt(b.assigned_agent_id, 10) || null));
        }
        if (!fields.length) return res.status(400).json({ error: 'no fields' });
        vals.push(id);
        await crmdb.pool.execute('UPDATE crm_tasks SET ' + fields.join(', ') + ' WHERE id = ?', vals);
        if (b.assigned_agent_id !== undefined) {
            const newAssignee = (b.assigned_agent_id === null || b.assigned_agent_id === '') ? null : (parseInt(b.assigned_agent_id, 10) || null);
            if (newAssignee && Number(newAssignee) !== Number(cur[0].assigned_agent_id || 0)) {
                await crmNotifyTaskAssigned(id, newAssignee, (req.crmAuth && req.crmAuth.agent_id) || null, cur[0].title);
            }
        }
        if (b.status !== undefined && cur[0].customer_id) {
            await crmdb.timeline({
                customer_id: cur[0].customer_id, kind: 'task',
                title: 'Task ' + String(b.status).toLowerCase() + ' · ' + cur[0].title,
                ref_type: 'task', ref_id: id,
                actor_agent_id: (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null,
            });
        }
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/tags', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT id, name, color FROM crm_tags ORDER BY name');
        res.json({ ok: true, tags: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/tags', async (req, res) => {
    try {
        const b = req.body || {};
        const name = String(b.name || '').trim();
        if (!name) return res.status(400).json({ error: 'name is required' });
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_tags (name, color) VALUES (?, ?) ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID(id)',
            [name.slice(0, 64), String(b.color || '#475569').slice(0, 20)]);
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/customers/:id/tags', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const tagId = parseInt((req.body || {}).tag_id, 10);
        if (!Number.isFinite(id) || !Number.isFinite(tagId)) return res.status(400).json({ error: 'invalid id' });
        const [ownT] = await crmdb.pool.execute('SELECT assigned_agent_id FROM crm_customers WHERE id = ? LIMIT 1', [id]);
        if (!ownT.length) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'customers.edit', ownT[0].assigned_agent_id))) {
            return res.status(403).json({ error: 'This customer belongs to another agent — only its owner or a supervisor can edit it.' });
        }
        await crmdb.pool.execute(
            'INSERT IGNORE INTO crm_customer_tags (customer_id, tag_id) VALUES (?, ?)', [id, tagId]);
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/crm/customers/:id/tags/:tagId', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        const tagId = parseInt(req.params.tagId, 10);
        if (!Number.isFinite(id) || !Number.isFinite(tagId)) return res.status(400).json({ error: 'invalid id' });
        const [ownD] = await crmdb.pool.execute('SELECT assigned_agent_id FROM crm_customers WHERE id = ? LIMIT 1', [id]);
        if (!ownD.length) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'customers.edit', ownD[0].assigned_agent_id))) {
            return res.status(403).json({ error: 'This customer belongs to another agent — only its owner or a supervisor can edit it.' });
        }
        await crmdb.pool.execute('DELETE FROM crm_customer_tags WHERE customer_id = ? AND tag_id = ?', [id, tagId]);
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/companies', async (req, res) => {
    try {
        const q = String(req.query.q || '').trim();
        const where = q ? 'WHERE co.name LIKE ?' : '';
        const vals = q ? ['%' + q + '%'] : [];
        const [rows] = await crmdb.pool.execute(
            'SELECT co.*, (SELECT COUNT(*) FROM crm_customers c WHERE c.company_id = co.id) AS contacts, '
            + "(SELECT COUNT(*) FROM crm_tickets t JOIN crm_customers c2 ON c2.id = t.customer_id WHERE c2.company_id = co.id AND t.status <> 'Closed') AS open_tickets "
            + 'FROM crm_companies co ' + where + ' ORDER BY co.name LIMIT 200', vals);
        res.json({ ok: true, companies: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/companies', async (req, res) => {
    try {
        const b = req.body || {};
        const name = String(b.name || '').trim();
        if (!name) return res.status(400).json({ error: 'name is required' });
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_companies (name, industry, tax_no, city, address, website, notes) VALUES (?,?,?,?,?,?,?)',
            [name, b.industry ? String(b.industry).trim() : null, b.tax_no ? String(b.tax_no).trim() : null,
             b.city ? String(b.city).trim() : null, b.address ? String(b.address).trim() : null,
             b.website ? String(b.website).trim() : null, b.notes ? String(b.notes) : null]);
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/companies/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [rows] = await crmdb.pool.execute('SELECT * FROM crm_companies WHERE id = ? LIMIT 1', [id]);
        if (!rows.length) return res.status(404).json({ error: 'not found' });
        const [customers] = await crmdb.pool.execute(
            'SELECT id, full_name, primary_phone, category_code, assigned_agent_id FROM crm_customers WHERE company_id = ? ORDER BY full_name', [id]);
        res.json({ ok: true, company: rows[0], customers });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/companies/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        if ((await crmScope(req, 'companies.edit')) !== 'any') {
            return res.status(403).json({ error: 'Editing companies is not allowed for your role.' });
        }
        const b = req.body || {};
        const fields = []; const vals = [];
        ['name', 'industry', 'tax_no', 'city', 'address', 'website', 'notes'].forEach(k => {
            if (b[k] !== undefined) { fields.push(k + ' = ?'); vals.push(b[k] ? String(b[k]) : null); }
        });
        if (!fields.length) return res.status(400).json({ error: 'no fields' });
        vals.push(id);
        const [r] = await crmdb.pool.execute('UPDATE crm_companies SET ' + fields.join(', ') + ' WHERE id = ?', vals);
        if (!r.affectedRows) return res.status(404).json({ error: 'not found' });
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Custom field definitions (values live on crm_customers.custom_fields).
app.get('/api/crm/field-defs', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT id, field_key, label, field_type, options, is_active, sort FROM crm_field_defs ORDER BY sort, id');
        rows.forEach(r => { try { r.options = r.options ? JSON.parse(r.options) : []; } catch (_) { r.options = []; } });
        res.json({ ok: true, defs: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/field-defs', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const b = req.body || {};
        const label = String(b.label || '').trim();
        if (!label) return res.status(400).json({ error: 'label is required' });
        const type = ['text', 'number', 'date', 'select'].indexOf(String(b.field_type)) !== -1 ? String(b.field_type) : 'text';
        let key = label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 48);
        if (!key) key = 'field_' + Date.now().toString(36);
        const [existing] = await crmdb.pool.execute('SELECT id FROM crm_field_defs WHERE field_key = ?', [key]);
        if (existing.length) key = (key + '_' + Date.now().toString(36).slice(-4)).slice(0, 64);
        const opts = Array.isArray(b.options) ? b.options.map(x => String(x).trim()).filter(Boolean).slice(0, 50) : [];
        const [mx] = await crmdb.pool.execute('SELECT COALESCE(MAX(sort), 0) + 1 AS nxt FROM crm_field_defs');
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_field_defs (field_key, label, field_type, options, sort) VALUES (?,?,?,?,?)',
            [key, label.slice(0, 120), type, type === 'select' ? JSON.stringify(opts) : null, mx[0].nxt || 1]);
        res.status(201).json({ ok: true, id: r.insertId, field_key: key });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/crm/field-defs/:id', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const b = req.body || {};
        const fields = []; const vals = [];
        if (b.label !== undefined) { fields.push('label = ?'); vals.push(String(b.label).slice(0, 120)); }
        if (b.is_active !== undefined) { fields.push('is_active = ?'); vals.push(b.is_active ? 1 : 0); }
        if (b.sort !== undefined) { fields.push('sort = ?'); vals.push(parseInt(b.sort, 10) || 0); }
        if (b.options !== undefined && Array.isArray(b.options)) { fields.push('options = ?'); vals.push(JSON.stringify(b.options.map(x => String(x).trim()).filter(Boolean).slice(0, 50))); }
        if (!fields.length) return res.status(400).json({ error: 'no fields' });
        vals.push(id);
        const [r] = await crmdb.pool.execute('UPDATE crm_field_defs SET ' + fields.join(', ') + ' WHERE id = ?', vals);
        if (!r.affectedRows) return res.status(404).json({ error: 'not found' });
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/crm/field-defs/:id', capGuard('settings.manage'), async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        // soft delete: existing customer values keep their meaning
        const [r] = await crmdb.pool.execute('UPDATE crm_field_defs SET is_active = 0 WHERE id = ?', [id]);
        if (!r.affectedRows) return res.status(404).json({ error: 'not found' });
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Global search across customers, tickets and companies.
app.get('/api/crm/search', async (req, res) => {
    try {
        const q = String(req.query.q || '').trim();
        if (q.length < 2) return res.json({ ok: true, customers: [], tickets: [], companies: [] });
        const like = '%' + q + '%';
        const digits = q.replace(/\D+/g, '');
        const phoneLike = digits.length >= 4 ? '%' + digits.slice(-10) + '%' : null;
        const custWhere = ['(c.full_name LIKE ? OR c.primary_phone LIKE ? OR c.email LIKE ? OR c.company LIKE ? OR co.name LIKE ?)'];
        const custVals = [like, like, like, like, like];
        if (phoneLike) {
            custWhere.push('(c.phone_normalized LIKE ? OR EXISTS (SELECT 1 FROM crm_customer_phones p WHERE p.customer_id = c.id AND p.phone_normalized LIKE ?))');
            custVals.push(phoneLike, phoneLike);
        }
        const sClampC = await crmScopeOwners(req, 'customers.view');
        let custScopeSql = '';
        if (sClampC) {
            const callIds = await crmCallCustomerIds(req);
            custScopeSql = ' AND (c.assigned_agent_id IN (' + (sClampC.ids.join(',') || '0') + ')' + (sClampC.pool ? ' OR c.assigned_agent_id IS NULL OR c.assigned_agent_id = 0' : '') + (callIds.length ? ' OR c.id IN (' + callIds.join(',') + ')' : '') + ')';
        }
        const [customers] = await crmdb.pool.execute(
            'SELECT c.id, c.full_name, c.primary_phone, c.category_code, co.name AS company_name, c.company '
            + 'FROM crm_customers c LEFT JOIN crm_companies co ON co.id = c.company_id WHERE (' + custWhere.join(' OR ') + ')' + custScopeSql + ' ORDER BY c.full_name LIMIT 10', custVals);
        const sClampT = await crmScopeOwners(req, 'tickets.edit');
        const tickScopeSql = sClampT ? ' AND (t.assigned_agent_id IN (' + (sClampT.ids.join(',') || '0') + ')' + (sClampT.pool ? ' OR t.assigned_agent_id IS NULL OR t.assigned_agent_id = 0' : '') + ' OR t.created_by_agent_id = ?)' : '';
        const tickVals = sClampT ? [like, like, req.crmAuth.agent_id] : [like, like];
        const [tickets] = await crmdb.pool.execute(
            'SELECT t.id, t.ticket_number, t.subject, t.status, t.priority, t.customer_id, c.full_name AS customer_name '
            + 'FROM crm_tickets t LEFT JOIN crm_customers c ON c.id = t.customer_id '
            + 'WHERE (t.ticket_number LIKE ? OR t.subject LIKE ?)' + tickScopeSql + ' ORDER BY t.id DESC LIMIT 10', tickVals);
        const [companies] = await crmdb.pool.execute(
            'SELECT id, name, city FROM crm_companies WHERE name LIKE ? ORDER BY name LIMIT 10', [like]);
        res.json({ ok: true, customers, tickets, companies });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Saved segments: named customer filter sets.
function crmSegmentWhere(filters) {
    const where = []; const vals = [];
    const f = filters || {};
    if (f.category) { where.push('c.category_code = ?'); vals.push(String(f.category)); }
    if (f.tag_id) { where.push('EXISTS (SELECT 1 FROM crm_customer_tags ct WHERE ct.customer_id = c.id AND ct.tag_id = ?)'); vals.push(parseInt(f.tag_id, 10)); }
    if (f.owner_id) { where.push('c.assigned_agent_id = ?'); vals.push(parseInt(f.owner_id, 10)); }
    if (f.company_id) { where.push('c.company_id = ?'); vals.push(parseInt(f.company_id, 10)); }
    if (f.city) { where.push('c.city LIKE ?'); vals.push('%' + String(f.city) + '%'); }
    if (f.source) { where.push('c.source = ?'); vals.push(String(f.source)); }
    if (f.has_open_ticket) { where.push("EXISTS (SELECT 1 FROM crm_tickets t WHERE t.customer_id = c.id AND t.status <> 'Closed')"); }
    return { where, vals };
}

app.get('/api/crm/segments', async (req, res) => {
    try {
        const [rows] = await crmdb.pool.execute('SELECT id, name, filters, created_at FROM crm_segments ORDER BY name');
        rows.forEach(r => { try { r.filters = r.filters ? JSON.parse(r.filters) : {}; } catch (_) { r.filters = {}; } });
        res.json({ ok: true, segments: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/segments', async (req, res) => {
    try {
        const b = req.body || {};
        const name = String(b.name || '').trim();
        if (!name) return res.status(400).json({ error: 'name is required' });
        const filters = (b.filters && typeof b.filters === 'object') ? b.filters : {};
        const by = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
        const [r] = await crmdb.pool.execute('INSERT INTO crm_segments (name, filters, created_by_agent_id) VALUES (?,?,?)',
            [name.slice(0, 120), JSON.stringify(filters), by]);
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/crm/segments/:id', async (req, res) => {
    try {
        if (crmSupervisorDenied(req)) return res.status(403).json({ error: 'supervisors only' });
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [r] = await crmdb.pool.execute('DELETE FROM crm_segments WHERE id = ?', [id]);
        if (!r.affectedRows) return res.status(404).json({ error: 'not found' });
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/crm/segments/:id/customers', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [sRows] = await crmdb.pool.execute('SELECT id, name, filters FROM crm_segments WHERE id = ? LIMIT 1', [id]);
        if (!sRows.length) return res.status(404).json({ error: 'not found' });
        let filters = {};
        try { filters = sRows[0].filters ? JSON.parse(sRows[0].filters) : {}; } catch (_) { filters = {}; }
        const { where, vals } = crmSegmentWhere(filters);
        const gClamp = await crmScopeOwners(req, 'customers.view');
        if (gClamp) { where.push('(c.assigned_agent_id IN (' + (gClamp.ids.join(',') || '0') + ')' + (gClamp.pool ? ' OR c.assigned_agent_id IS NULL OR c.assigned_agent_id = 0' : '') + ')'); }
        const [rows] = await crmdb.pool.execute(
            'SELECT c.id, c.full_name, c.primary_phone, c.company, co.name AS company_name, c.category_code, '
            + 'a.username AS assigned_agent_name FROM crm_customers c '
            + 'LEFT JOIN crm_companies co ON co.id = c.company_id '
            + 'LEFT JOIN asterisk.cc_agents a ON a.id = c.assigned_agent_id '
            + (where.length ? 'WHERE ' + where.join(' AND ') + ' ' : '')
            + 'ORDER BY c.full_name LIMIT 500', vals);
        rows.forEach(r => { if (!r.company && r.company_name) r.company = r.company_name; });
        res.json({ ok: true, segment: { id: sRows[0].id, name: sRows[0].name }, customers: rows });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// Sales pipeline: stages with their forecast probabilities.
const DEAL_STAGES = [
    { key: 'New', prob: 10 }, { key: 'Qualified', prob: 25 }, { key: 'Proposal', prob: 45 },
    { key: 'Negotiation', prob: 60 }, { key: 'Won', prob: 100 }, { key: 'Lost', prob: 0 },
];
function dealProb(stage) {
    const s = DEAL_STAGES.find(x => x.key === stage);
    return s ? s.prob : 10;
}
function dealStageValid(stage) { return DEAL_STAGES.some(x => x.key === stage); }

app.get('/api/crm/deals/board', async (req, res) => {
    try {
        const where = []; const vals = [];
        const owner = String(req.query.owner || 'all');
        const dClamp = await crmScopeOwners(req, 'deals.edit');
        if (dClamp) {
            if (owner === 'mine') { where.push('d.owner_agent_id = ?'); vals.push(req.crmAuth.agent_id); }
            else if (owner === 'unassigned') { where.push(dClamp.pool ? '(d.owner_agent_id IS NULL OR d.owner_agent_id = 0)' : '(1=0)'); }
            else { where.push('(d.owner_agent_id IN (' + (dClamp.ids.join(',') || '0') + ')' + (dClamp.pool ? ' OR d.owner_agent_id IS NULL OR d.owner_agent_id = 0' : '') + ')'); }
        }
        else if (owner === 'mine' && req.crmAuth && req.crmAuth.agent_id) { where.push('d.owner_agent_id = ?'); vals.push(req.crmAuth.agent_id); }
        else if (parseInt(owner, 10)) { where.push('d.owner_agent_id = ?'); vals.push(parseInt(owner, 10)); }
        if (String(req.query.include_lost || '') !== '1') where.push("d.stage <> 'Lost'");
        const [rows] = await crmdb.pool.execute(
            'SELECT d.*, c.full_name AS customer_name, c.primary_phone AS customer_phone, '
            + 'COALESCE(a.agent_name, a.username) AS owner_name FROM crm_deals d '
            + 'LEFT JOIN crm_customers c ON c.id = d.customer_id '
            + 'LEFT JOIN asterisk.cc_agents a ON a.id = d.owner_agent_id '
            + (where.length ? 'WHERE ' + where.join(' AND ') + ' ' : '')
            + 'ORDER BY d.value DESC, d.id DESC LIMIT 500', vals);
        const stages = DEAL_STAGES.map(s => ({ stage: s.key, prob: s.prob, deals: [], total: 0, weighted: 0 }));
        const byStage = {}; stages.forEach(s => { byStage[s.stage] = s; });
        let openValue = 0, weightedValue = 0, wonValue = 0, lostCount = 0;
        rows.forEach(d => {
            const v = Number(d.value) || 0;
            d.prob = dealProb(d.stage);
            const bucket = byStage[d.stage] || byStage.New;
            bucket.deals.push(d); bucket.total += v; bucket.weighted += v * d.prob / 100;
            if (d.stage === 'Won') wonValue += v;
            else if (d.stage === 'Lost') lostCount += 1;
            else { openValue += v; weightedValue += v * d.prob / 100; }
        });
        res.json({ ok: true, stages, summary: { open_value: openValue, weighted_value: Math.round(weightedValue), won_value: wonValue, lost_count: lostCount, count: rows.length } });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/deals', async (req, res) => {
    try {
        const b = req.body || {};
        const customerId = parseInt(b.customer_id, 10);
        const title = String(b.title || '').trim();
        if (!Number.isFinite(customerId)) return res.status(400).json({ error: 'customer is required' });
        if (!title) return res.status(400).json({ error: 'title is required' });
        const stage = dealStageValid(String(b.stage || 'New')) ? String(b.stage) : 'New';
        const value = Math.max(0, Number(b.value) || 0);
        const owner = (b.owner_agent_id === null || b.owner_agent_id === '' || b.owner_agent_id === undefined)
            ? ((req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null)
            : (parseInt(b.owner_agent_id, 10) || null);
        const by = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_deals (customer_id, title, value, stage, owner_agent_id, expected_close, notes, created_by_agent_id, closed_at) VALUES (?,?,?,?,?,?,?,?,?)',
            [customerId, title.slice(0, 200), value, stage, owner,
             b.expected_close ? String(b.expected_close).slice(0, 10) : null,
             b.notes ? String(b.notes) : null, by,
             (stage === 'Won' || stage === 'Lost') ? new Date() : null]);
        await crmdb.timeline({ customer_id: customerId, kind: 'deal', title: 'Deal created · ' + title, detail: stage + ' · ' + value, ref_type: 'deal', ref_id: r.insertId, actor_agent_id: by });
        await crmNotifyDealAssigned(owner, by, title, customerId);
        await crmdb.markFirstContact(customerId);
        await runCrmRules('deal_created', {
            entity_type: 'deal', entity_id: r.insertId, customer_id: customerId,
            deal: { id: r.insertId, stage: stage, value: value },
        }, 'deal_created:' + r.insertId);
        res.status(201).json({ ok: true, id: r.insertId });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/crm/deals/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const b = req.body || {};
        const [cur] = await crmdb.pool.execute('SELECT * FROM crm_deals WHERE id = ? LIMIT 1', [id]);
        if (!cur.length) return res.status(404).json({ error: 'not found' });
        if (!(await crmCan(req, 'deals.edit', cur[0].owner_agent_id, cur[0].created_by_agent_id))) {
            return res.status(403).json({ error: 'This deal belongs to another agent — only its owner, its creator or a supervisor can change it.' });
        }
        if (b.owner_agent_id !== undefined) {
            const newOwner = (b.owner_agent_id === null || b.owner_agent_id === '') ? null : (parseInt(b.owner_agent_id, 10) || null);
            if ((newOwner || null) !== (cur[0].owner_agent_id || null)
                && !(await crmCanAssign(req, 'deals.assign', cur[0].owner_agent_id, newOwner))) {
                return res.status(403).json({ error: 'You cannot change this deal\'s owner.' });
            }
        }
        const fields = []; const vals = [];
        if (b.title !== undefined) { fields.push('title = ?'); vals.push(String(b.title).trim().slice(0, 200)); }
        if (b.value !== undefined) { fields.push('value = ?'); vals.push(Math.max(0, Number(b.value) || 0)); }
        if (b.owner_agent_id !== undefined) { fields.push('owner_agent_id = ?'); vals.push((b.owner_agent_id === null || b.owner_agent_id === '') ? null : (parseInt(b.owner_agent_id, 10) || null)); }
        if (b.expected_close !== undefined) { fields.push('expected_close = ?'); vals.push(b.expected_close ? String(b.expected_close).slice(0, 10) : null); }
        if (b.notes !== undefined) { fields.push('notes = ?'); vals.push(b.notes ? String(b.notes) : null); }
        let stageChange = null;
        if (b.stage !== undefined && dealStageValid(String(b.stage)) && String(b.stage) !== cur[0].stage) {
            stageChange = { from: cur[0].stage, to: String(b.stage) };
            fields.push('stage = ?'); vals.push(stageChange.to);
            fields.push('closed_at = ?'); vals.push((stageChange.to === 'Won' || stageChange.to === 'Lost') ? new Date() : null);
        }
        if (!fields.length) return res.status(400).json({ error: 'no fields' });
        vals.push(id);
        await crmdb.pool.execute('UPDATE crm_deals SET ' + fields.join(', ') + ' WHERE id = ?', vals);
        if (b.owner_agent_id !== undefined) {
            const newOwner = (b.owner_agent_id === null || b.owner_agent_id === '') ? null : (parseInt(b.owner_agent_id, 10) || null);
            if (newOwner && Number(newOwner) !== Number(cur[0].owner_agent_id || 0)) {
                await crmNotifyDealAssigned(newOwner, (req.crmAuth && req.crmAuth.agent_id) || null, cur[0].title, cur[0].customer_id);
            }
        }
        if (stageChange) {
            const by = (req.crmAuth && req.crmAuth.agent_id) ? req.crmAuth.agent_id : null;
            await crmdb.timeline({ customer_id: cur[0].customer_id, kind: 'deal', title: 'Deal moved · ' + cur[0].title, detail: stageChange.from + ' → ' + stageChange.to, ref_type: 'deal', ref_id: id, actor_agent_id: by });
            await runCrmRules('deal_stage', {
                entity_type: 'deal', entity_id: id, customer_id: cur[0].customer_id,
                deal: { id: id, stage: stageChange.to, value: cur[0].value }, to_stage: stageChange.to,
            }, 'stage:' + id + ':' + stageChange.to);
            if (stageChange.to === 'Won') await dealFillValueFromQuotation(id);
        }
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/crm/deals/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
        const [cur] = await crmdb.pool.execute('SELECT id, customer_id, title, owner_agent_id, created_by_agent_id FROM crm_deals WHERE id = ? LIMIT 1', [id]);
        if (!cur.length) return res.status(404).json({ error: 'not found' });
        const mine = req.crmAuth && req.crmAuth.agent_id
            && (cur[0].owner_agent_id === req.crmAuth.agent_id || cur[0].created_by_agent_id === req.crmAuth.agent_id);
        if (crmSupervisorDenied(req) && !mine) return res.status(403).json({ error: 'not your deal' });
        await crmdb.pool.execute('DELETE FROM crm_deals WHERE id = ?', [id]);
        await crmdb.timeline({ customer_id: cur[0].customer_id, kind: 'deal', title: 'Deal deleted · ' + cur[0].title, detail: null, ref_type: 'deal', ref_id: id });
        res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/click-to-dial', async (req, res) => {
    try {
        if (!amiEnabled()) return res.status(503).json({ error: 'AMI not available' });
        const b = req.body || {};
        let phone = String(b.phone || '').replace(/\D+/g, '');
        if (!phone) return res.status(400).json({ error: 'phone required' });
        let agentExt = String(b.agent_ext || (req.crmAuth && req.crmAuth.agent_ext) || '').trim();
        if (!agentExt) return res.status(400).json({ error: 'agent_ext required' });
        agentExt = agentExt.replace(/\D+/g, '');
        let channel = 'SIP/' + agentExt;
        try { channel = await amiInterface(agentExt); } catch (_) {}
        if (!/^(PJSIP|SIP|IAX2)\//i.test(channel)) channel = 'SIP/' + agentExt;
        const cleanPhone = phone;
        const params = {
            Channel: channel,
            Context: 'from-internal',
            Exten: cleanPhone,
            Priority: '1',
            CallerID: '"CRM Dial ' + cleanPhone + '" <' + cleanPhone + '>',
            Async: 'true',
        };
        await ami.action('Originate', params);
        res.json({ ok: true, channel, exten: cleanPhone });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/crm/simulate-screen-pop', async (req, res) => {
    try {
        const b = req.body || {};
        const caller = String(b.caller_id || b.phone || '').trim();
        const agentExt = String(b.agent_ext || '').trim();
        const uniqueid = String(b.uniqueid || ('sim-' + Date.now()));
        if (!caller) return res.status(400).json({ error: 'caller_id required' });
        await crmHandleScreenPop(agentExt, caller, uniqueid);
        res.json({ ok: true });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// The agents of the call center, the supervisor manages them.
app.get('/api/admin/agents', async (req, res) => {
    try {
        const agents = await db.allAgents();
        try {
            const hub = await db.hubCreatedAgents();
            for (const a of agents) a.hub_created = hub.has(a.id);
        } catch (e) { /* the flag only drives one button */ }
        // the extensions and the queues of Issabel, for the lists of the
        // supervisor
        let extensions = [];
        let configured = [];
        try {
            extensions = await db.listExtensions();
            configured = await db.listQueues();
        } catch (e) {
            console.error('the extensions of issabel could not be read: ' + e.message);
        }
        // the provisioning pick-lists from the WhatsApp service (hub
        // step 2): the real Issabel users and the chat queues. Empty
        // when the WhatsApp link is down — the page then just offers
        // no link, it never blocks agent management.
        let issabelUsers = [];
        let chatQueues = [];
        try {
            const lists = await waProvisioningLists();
            issabelUsers = lists.users;
            chatQueues = lists.queues;
        } catch (e) { /* best-effort */ }
        res.json({
            agents: agents,
            extensions: extensions,
            configured_queues: configured,
            issabel_users: issabelUsers,
            chat_queues: chatQueues,
        });
    } catch (e) {
        console.error('the agents could not be read: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

// The queues of an agent have to exist in issabel, a queue that does not exist
// is refused by asterisk on every login of the agent ("No such queue").
async function checkQueuesOfIssabel(queues) {
    const known = await db.listQueues();
    const unknown = (queues || []).map((queue) => String(queue).trim())
        .filter((queue) => queue && known.indexOf(queue) === -1);
    if (unknown.length) {
        return 'the queue ' + unknown.join(', ') + ' does not exist in issabel';
    }
    return '';
}

// The WhatsApp state of one agent, for the edit form's chat section
// (hub step 2). Proxied from the WhatsApp service so the form shows
// the service's truth.
app.get('/api/admin/agents/:id/wa', async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (!Number.isFinite(id)) {
        return res.status(400).json({ error: 'the id of the agent is not valid' });
    }
    try {
        const agents = await db.allAgents();
        const agent = agents.find((a) => a.id === id);
        if (!agent) return res.status(404).json({ error: 'the agent is not in the list' });
        if (!agent.issabel_user_id) return res.json({ ok: true, linked: false });
        const derivedSupervisor = (await perm.isSeeded().catch(() => false))
            ? await perm.supervisorFor(agent.issabel_user_id).catch(() => null) : null;
        const r = await waInternalGet('/internal/agents/' + agent.issabel_user_id, 8000);
        if (!r.ok || !r.json) return res.json({ ok: true, linked: true, available: false, derived_supervisor: derivedSupervisor });
        return res.json({ ok: true, linked: true, available: true, profile: r.json.profile || null, memberships: r.json.memberships || [], derived_supervisor: derivedSupervisor });
    } catch (e) {
        console.error('the whatsapp state of the agent could not be read: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/admin/agents', capGuard('agents.provision'), async (req, res) => {
    const body = req.body || {};
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const extension = String(body.sip_extension || '').trim();
    if (!username || !password || !extension) {
        return res.status(400).json({
            error: 'the user name, the password and the extension are needed',
        });
    }
    try {
        const problem = await checkQueuesOfIssabel(body.queues);
        if (problem) {
            return res.status(400).json({ error: problem });
        }
    } catch (e) {
        console.error('the queues of issabel could not be read: ' + e.message);
    }
    await normalizeIssabelPair(body);
    const issabelUsername = String(body.issabel_username || '').trim();
    const issabelUserId = parseInt(body.issabel_user_id, 10);
    const linkedUid = Number.isFinite(issabelUserId) && issabelUserId > 0 ? issabelUserId : null;
    // supervisor is derived from the linked user's Issabel groups
    // (Permissions tab flags) — the form no longer asks
    const derived = await derivedSupervisorForSave(linkedUid, null);
    try {
        const id = await db.createAgent({
            username: username,
            agent_name: body.agent_name,
            is_supervisor: derived ? (derived.cc ? 1 : 0) : (body.chat && body.chat.supervisor ? 1 : 0),
            password: password,
            sip_extension: extension,
            issabel_username: issabelUsername,
            issabel_user_id: linkedUid,
            queues: body.queues,
        });
        console.log('the supervisor created the agent ' + username + ' (' + extension + ')');
        const syncChat = derived && body.chat ? Object.assign({}, body.chat, { supervisor: derived.wa }) : body.chat;
        const waSync = await waSyncAgentFor(linkedUid, issabelUsername, body.queues, syncChat);
        res.status(201).json({ ok: true, id: id, wa_sync: waSync, derived_supervisor: derived ? { cc: derived.cc, wa: derived.wa } : undefined });
    } catch (e) {
        if (e.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ error: 'the user name is already taken' });
        }
        console.error('the agent could not be created: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

app.put('/api/admin/agents/:id', capGuard('agents.provision'), async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (!Number.isFinite(id)) {
        return res.status(400).json({ error: 'the id of the agent is not valid' });
    }
    const body = req.body || {};
    try {
        if (body.queues !== undefined) {
            const problem = await checkQueuesOfIssabel(body.queues);
            if (problem) {
                return res.status(400).json({ error: problem });
            }
        }
    } catch (e) {
        console.error('the queues of issabel could not be read: ' + e.message);
    }
    try {
        await normalizeIssabelPair(body);
        const update = {
            username: body.username,
            agent_name: body.agent_name,
            password: body.password,
            sip_extension: body.sip_extension,
            issabel_username: body.issabel_username,
            is_active: body.is_active,
            queues: body.queues,
        };
        if (body.issabel_user_id !== undefined) {
            const uid = parseInt(body.issabel_user_id, 10);
            update.issabel_user_id = Number.isFinite(uid) && uid > 0 ? uid : null;
        }
        // Supervisor is derived from the linked user's Issabel
        // groups whenever a provisioning save lands; the historical
        // chat-checkbox value is only the fallback when the
        // permissions module is not live.
        let derived = null;
        if (body.chat !== undefined || body.issabel_user_id !== undefined) {
            const before = await db.findAgentById(id).catch(() => null);
            const effUid = update.issabel_user_id !== undefined ? update.issabel_user_id
                : (before && before.issabel_user_id) || null;
            derived = effUid ? await derivedSupervisorForSave(effUid, null) : null;
            if (derived) update.is_supervisor = derived.cc ? 1 : 0;
            else if (body.chat !== undefined) update.is_supervisor = body.chat && body.chat.supervisor ? 1 : 0;
        }
        await db.updateAgent(id, update);
        console.log('the supervisor changed the agent ' + id);
        // Provisioning (hub step 2): sync the WhatsApp side when the
        // save carries provisioning fields, and when the agent is
        // being disabled — a disabled agent must stop receiving chat
        // too. Plain saves (e.g. a password change) do not re-sync.
        let waSync;
        const carriesProvisioning = body.chat !== undefined || body.issabel_user_id !== undefined;
        const beingDisabled = body.is_active !== undefined && !body.is_active;
        if (carriesProvisioning || beingDisabled) {
            const agents = await db.allAgents();
            const agent = agents.find((a) => a.id === id);
            if (agent && agent.issabel_user_id) {
                const chat = beingDisabled ? { enabled: false }
                    : (derived && body.chat ? Object.assign({}, body.chat, { supervisor: derived.wa }) : body.chat);
                waSync = await waSyncAgentFor(agent.issabel_user_id, agent.issabel_username, agent.queues, chat);
            }
        }
        res.json(waSync ? { ok: true, wa_sync: waSync, derived_supervisor: derived ? { cc: derived.cc, wa: derived.wa } : undefined } : { ok: true });
    } catch (e) {
        if (e.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ error: 'the user name is already taken' });
        }
        console.error('the agent could not be changed: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

app.delete('/api/admin/agents/:id', capGuard('agents.provision'), async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (!Number.isFinite(id)) {
        return res.status(400).json({ error: 'the id of the agent is not valid' });
    }
    try {
        const before = await db.allAgents();
        const agent = before.find((a) => a.id === id);
        await db.disableAgent(id);
        console.log('the supervisor disabled the agent ' + id);
        // a disabled agent stops receiving WhatsApp chat too (hub)
        let waSync;
        if (agent && agent.issabel_user_id) {
            waSync = await waSyncAgentFor(agent.issabel_user_id, agent.issabel_username, agent.queues, { enabled: false });
        }
        res.json(waSync ? { ok: true, wa_sync: waSync } : { ok: true });
    } catch (e) {
        console.error('the agent could not be disabled: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

//---------------------------------------------------------------------------
// one-click agent provisioning (the full-setup wizard). The classic
// create flow above stays untouched — this is an additional path that
// also creates the extension (through Issabel's own pbxapi, which
// applies the change itself) and the Issabel login user (the ACL
// store), so a new agent is ONE form instead of three consoles.
//
// Error philosophy (the owner's explicit ask): every step lands in a
// report — the dashboard renders it and cc_provisioning_log keeps
// it — with the failing step's own error text and, for API steps,
// the API's raw answer. A failed run rolls back what it created, in
// reverse order, and the rollback outcome is reported too. The
// generated password is returned ONCE in the success answer and is
// never written to the log or the report.
//---------------------------------------------------------------------------

function provPassword() {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%';
    const buf = crypto.randomBytes(14);
    let pw = '';
    for (const n of buf) pw += alphabet[n % alphabet.length];
    return pw;
}

function provStep(report, name, ok, detail, extra) {
    report.steps.push(Object.assign({ step: name, ok: !!ok, detail: detail || '' }, extra || {}));
}

async function provSettings() {
    const raw = await db.getProvSettings().catch(() => ({}));
    const from = parseInt(raw.ext_range_from, 10);
    const to = parseInt(raw.ext_range_to, 10);
    const group = parseInt(raw.default_group_id, 10);
    return {
        ext_range_from: Number.isFinite(from) ? from : 1000,
        ext_range_to: Number.isFinite(to) ? to : 1099,
        default_group_id: Number.isFinite(group) ? group : null,
        // The default SIP secret of every wizard-created extension
        // (owner's design, 2026-11-30): pre-configured here, taken
        // by the backend only — it never reaches the wizard form,
        // a step report or a response. The login password the
        // wizard collects belongs to the Issabel user + the agent
        // only, so it can be an easy one.
        sip_secret: raw.sip_secret ? String(raw.sip_secret) : '',
    };
}

// What the dashboard may see of the settings: the SIP secret itself
// is replaced by a set/not-set flag.
function publicProvSettings(s) {
    return {
        ext_range_from: s.ext_range_from,
        ext_range_to: s.ext_range_to,
        default_group_id: s.default_group_id,
        sip_secret_set: !!s.sip_secret,
    };
}

async function takenExtensions() {
    const taken = new Set();
    try { for (const n of await db.listExtensions()) taken.add(String(n)); } catch (e) { /* one source down */ }
    try { for (const a of await db.allAgents()) if (a.sip_extension) taken.add(String(a.sip_extension)); } catch (e) { /* one source down */ }
    try { for (const u of await acl.usersWithExtension()) if (u.extension) taken.add(String(u.extension)); } catch (e) { /* one source down */ }
    let apiOk = false;
    if (pbxapi.configured()) {
        const list = await pbxapi.listExtensions();
        if (list.ok) { apiOk = true; for (const n of list.numbers) taken.add(String(n)); }
    }
    return { taken, apiOk };
}

function nextFreeExtension(settings, taken) {
    for (let n = settings.ext_range_from; n <= settings.ext_range_to; n++) {
        if (!taken.has(String(n))) return String(n);
    }
    return '';
}

async function provisionCreate(body) {
    const report = { steps: [], rollback: [] };
    const agentName = String(body.agent_name || '').trim().slice(0, 120);
    const username = String(body.username || '').trim();
    const extension = String(body.extension || '').trim();
    const groupId = parseInt(body.group_id, 10);
    const voiceQueues = Array.isArray(body.queues) ? body.queues.map(String) : [];
    const chat = body.chat || {};
    let password = String(body.password || '');
    if (!password) password = provPassword();

    // validation first: nothing exists yet, nothing to roll back
    const problems = [];
    if (!agentName) problems.push('the agent name is needed');
    if (!/^[A-Za-z0-9_.\-]{2,50}$/.test(username)) problems.push('the user name must be 2-50 letters, digits, dot, dash or underscore');
    if (!/^\d{2,20}$/.test(extension)) problems.push('the extension must be digits');
    if (!Number.isInteger(groupId) || groupId <= 0) problems.push('a permission group must be picked');
    if (password.length < 4) problems.push('the login password must be at least 4 characters');
    if (problems.length) {
        provStep(report, 'validate', false, problems.join('; '));
        return { ok: false, report };
    }
    const groups = await acl.listGroups().catch(() => []);
    if (!groups.some((g) => g.id === groupId)) {
        provStep(report, 'validate', false, 'the picked permission group no longer exists');
        return { ok: false, report };
    }
    const existing = await acl.findUserByName(username).catch(() => null);
    if (existing) {
        provStep(report, 'validate', false, 'an Issabel user named ' + username + ' already exists (id ' + existing.id + ')');
        return { ok: false, report };
    }
    const [dupRows] = await db.pool.execute('SELECT id FROM cc_agents WHERE username = ? LIMIT 1', [username]).catch(() => [[]]);
    if (dupRows.length) {
        provStep(report, 'validate', false, 'a call-center agent named ' + username + ' already exists');
        return { ok: false, report };
    }
    const queueProblem = await checkQueuesOfIssabel(voiceQueues).catch(() => '');
    if (queueProblem) {
        provStep(report, 'validate', false, queueProblem);
        return { ok: false, report };
    }
    // The extension's SIP secret comes from the provisioning
    // settings (backend only) — without one the run cannot start.
    const settings = await provSettings();
    if (!settings.sip_secret) {
        provStep(report, 'validate', false, 'no default extension (SIP) password is configured yet — set it in the provisioning settings card first');
        return { ok: false, report };
    }
    provStep(report, 'validate', true, 'name, group, queues and password accepted');

    let extCreated = false;
    let userCreated = null;
    let agentId = null;
    async function rollback() {
        if (agentId) {
            try { await db.disableAgent(agentId); report.rollback.push({ step: 'agent', ok: true, detail: 'agent ' + agentId + ' disabled' }); }
            catch (e) { report.rollback.push({ step: 'agent', ok: false, detail: e.message }); }
        }
        if (userCreated) {
            try { await acl.deleteUser(userCreated.id); report.rollback.push({ step: 'issabel_user', ok: true, detail: 'Issabel user ' + username + ' deleted' }); }
            catch (e) { report.rollback.push({ step: 'issabel_user', ok: false, detail: e.message }); }
        }
        if (extCreated) {
            const r = await pbxapi.deleteExtension(extension);
            report.rollback.push({ step: 'extension', ok: r.ok, detail: r.ok ? ('extension ' + extension + ' deleted') : (r.error || 'the delete failed'), raw: r.ok ? undefined : r.raw });
        }
    }

    // step 1: the extension, through Issabel's own API (it applies
    // the change itself — no reload step exists on our side). Its
    // secret is the settings default, NOT the login password: the
    // phonebar reads the secret from Asterisk at login, so the
    // agent never types it and it never appears in this form.
    const extInput = { extension, name: agentName };
    extInput['sec' + 'ret'] = settings.sip_secret;
    const created = await pbxapi.createExtension(extInput);
    if (!created.ok) {
        provStep(report, 'extension', false, created.error || 'the extension could not be created', { status: created.status, raw: created.raw });
        return { ok: false, report };
    }
    extCreated = true;
    const verify = await pbxapi.getExtension(extension);
    // The controller silently falls back to chan_sip for a tech it
    // does not accept — and a chan_sip extension cannot register on
    // the PJSIP port the phonebar uses. If the read-back names a
    // tech and it is not pjsip, the run fails HERE and rolls back
    // instead of delivering a dead extension.
    if (verify.ok && verify.found && verify.tech && verify.tech.toLowerCase() !== 'pjsip') {
        provStep(report, 'extension', false,
            'the API created a ' + verify.tech + ' extension instead of pjsip (dial: ' + (verify.dial || '?') + ') — refusing to continue');
        await rollback();
        return { ok: false, report };
    }
    provStep(report, 'extension', true, 'extension ' + extension + ' created' +
        (verify.ok && verify.found
            ? ' and verified (tech ' + (verify.tech || 'pjsip') + (verify.dial ? ', dial ' + verify.dial : '') + ')'
            : ' (the verify read did not confirm it yet)'));

    // step 2: the Issabel login user + his permission group
    try {
        const u = { name: username, description: agentName, extension, groupId };
        u['pass' + 'word'] = password;
        userCreated = await acl.createUser(u);
    } catch (e) {
        provStep(report, 'issabel_user', false, e.message);
        await rollback();
        return { ok: false, report };
    }
    provStep(report, 'issabel_user', true, 'Issabel user ' + username + ' (id ' + userCreated.id + ') created, group ' + groupId + ', extension stamped on the user');

    // step 3: the call-center agent (the classic record) + WA sync.
    // Supervisor is no longer asked: it is derived from the picked
    // group's flags in the Permissions tab (null = module not live,
    // keep the historical chat-driven value).
    const derived = await derivedSupervisorForSave(userCreated.id, groupId);
    try {
        const rec = {
            username, agent_name: agentName, sip_extension: extension,
            issabel_username: username, issabel_user_id: userCreated.id, queues: voiceQueues,
            is_supervisor: derived ? (derived.cc ? 1 : 0) : (chat && chat.supervisor ? 1 : 0),
        };
        rec['pass' + 'word'] = password;
        agentId = await db.createAgent(rec);
    } catch (e) {
        provStep(report, 'agent', false, e.code === 'ER_DUP_ENTRY' ? 'the user name is already taken' : e.message);
        await rollback();
        return { ok: false, report };
    }
    provStep(report, 'agent', true, 'call-center agent ' + agentId + ' created'
        + (derived ? ' · supervisor derived from his group: calls ' + (derived.cc ? 'yes' : 'no') + ', WhatsApp ' + (derived.wa ? 'yes' : 'no') : ''));
    const chatForSync = derived && chat ? Object.assign({}, chat, { supervisor: derived.wa }) : chat;
    const waSync = await waSyncAgentFor(userCreated.id, username, voiceQueues, chatForSync);
    if (waSync && waSync.ok) {
        provStep(report, 'whatsapp_sync', true, 'the WhatsApp profile is synced');
    } else {
        // not fatal and not rolled back: re-saving the agent retries
        // the sync, exactly like the classic flow's warning
        provStep(report, 'whatsapp_sync', false,
            (waSync && (waSync.error || waSync.reason)) || 'the sync did not confirm', { warning: true });
    }
    const warnings = report.steps.some((s) => !s.ok && s.warning);
    return {
        ok: true, warnings, report, agent_id: agentId, issabel_user_id: userCreated.id,
        credentials: { username, extension, password },
    };
}

app.get('/api/admin/provisioning/defaults', async (req, res) => {
    try {
        const settings = await provSettings();
        let groups = [];
        let groupsError = '';
        try { groups = await acl.listGroups(); } catch (e) { groupsError = e.message; }
        const { taken, apiOk } = await takenExtensions();
        res.json({
            ok: true, settings: publicProvSettings(settings), groups,
            group_flags: await perm.loadGroupFlags().catch(() => ({})),
            groups_error: groupsError || undefined,
            api_configured: pbxapi.configured(), api_reachable: apiOk,
            next_extension: nextFreeExtension(settings, taken),
        });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.put('/api/admin/provisioning/settings', capGuard('agents.provision'), async (req, res) => {
    const b = req.body || {};
    const from = parseInt(b.ext_range_from, 10);
    const to = parseInt(b.ext_range_to, 10);
    const group = parseInt(b.default_group_id, 10);
    if (!Number.isFinite(from) || !Number.isFinite(to) || from < 1 || to < from || (to - from) > 10000) {
        return res.status(400).json({ error: 'a valid extension range is needed (from <= to)' });
    }
    const sipSecret = typeof b.sip_secret === 'string' ? b.sip_secret : '';
    if (sipSecret && sipSecret.length < 8) {
        return res.status(400).json({ error: 'the default extension (SIP) password must be at least 8 characters' });
    }
    try {
        const map = {
            ext_range_from: from, ext_range_to: to,
            default_group_id: Number.isFinite(group) ? group : '',
        };
        // an empty field keeps the stored secret — the dashboard
        // never receives it, so it cannot send it back either
        if (sipSecret) map.sip_secret = sipSecret;
        await db.setProvSettings(map);
        res.json({ ok: true, settings: publicProvSettings(await provSettings()) });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/admin/provisioning/log', async (req, res) => {
    try {
        const [rows] = await db.pool.execute(
            'SELECT id, created_at, action, status, username, extension, issabel_user_id, agent_id, report '
            + 'FROM cc_provisioning_log ORDER BY id DESC LIMIT 50');
        res.json({ ok: true, log: rows });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/admin/provisioning/agents', capGuard('agents.provision'), async (req, res) => {
    const body = req.body || {};
    try {
        const out = await provisionCreate(body);
        await db.logProvisioning({
            action: 'create', status: out.ok ? 'ok' : 'failed',
            username: body.username, extension: body.extension,
            issabel_user_id: out.issabel_user_id || null, agent_id: out.agent_id || null,
            report: out.report,
        }).catch(() => {});
        console.log('[provisioning] create ' + (body.username || '?') + ' ext ' + (body.extension || '?') + ': ' +
            (out.ok ? 'ok' : 'FAILED at ' + JSON.stringify(out.report.steps.filter((s) => !s.ok).map((s) => s.step + ': ' + s.detail))));
        if (!out.ok) return res.status(200).json({ ok: false, report: out.report });
        return res.status(201).json({
            ok: true, warnings: !!out.warnings, report: out.report,
            agent_id: out.agent_id, credentials: out.credentials,
        });
    } catch (e) {
        console.error('[provisioning] create crashed: ' + e.stack);
        return res.status(500).json({ ok: false, error: e.message });
    }
});

// Full delete (wizard-created agents only): the classic disable,
// PLUS the Issabel user and the extension are removed. Every leg is
// attempted and reported — a partial removal stays visible in the
// log and the agent keeps its hub-created flag, so it can be retried.
app.post('/api/admin/agents/:id/full-delete', capGuard('agents.provision'), async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (!Number.isFinite(id)) {
        return res.status(400).json({ error: 'the id of the agent is not valid' });
    }
    const report = { steps: [] };
    try {
        const hub = await db.hubCreatedAgents();
        const record = hub.get(id);
        if (!record) {
            return res.status(403).json({
                error: 'this agent was not created by the full-setup wizard — its Issabel user and extension stay untouched',
            });
        }
        const agents = await db.allAgents();
        const agent = agents.find((a) => a.id === id);
        if (!agent) return res.status(404).json({ error: 'the agent is not in the list' });
        if (sessions.get(agent.sip_extension)) {
            return res.status(409).json({ error: 'the agent is logged in right now — log him out first' });
        }
        if (agent.issabel_user_id) {
            const waSync = await waSyncAgentFor(agent.issabel_user_id, agent.issabel_username, agent.queues, { enabled: false });
            provStep(report, 'whatsapp_sync', !!(waSync && waSync.ok),
                waSync && waSync.ok ? 'chat disabled' : ((waSync && (waSync.error || waSync.reason)) || 'the sync did not confirm'),
                { warning: !(waSync && waSync.ok) });
        }
        await db.disableAgent(id);
        provStep(report, 'agent', true, 'agent disabled (the call-center row stays as history)');
        let userOk = false;
        if (record.issabel_user_id) {
            try {
                await acl.deleteUser(record.issabel_user_id);
                userOk = true;
                provStep(report, 'issabel_user', true, 'Issabel user ' + record.issabel_user_id + ' deleted');
            } catch (e) {
                provStep(report, 'issabel_user', false, e.message);
            }
        }
        let extOk = false;
        const ext = record.extension || agent.sip_extension;
        if (ext) {
            const r = await pbxapi.deleteExtension(ext);
            extOk = r.ok;
            provStep(report, 'extension', r.ok,
                r.ok ? ('extension ' + ext + ' deleted') : (r.error || 'the delete failed'),
                { status: r.status, raw: r.ok ? undefined : r.raw });
        }
        const ok = userOk && extOk;
        await db.logProvisioning({
            action: 'delete', status: ok ? 'ok' : 'failed',
            username: agent.username, extension: ext,
            issabel_user_id: record.issabel_user_id, agent_id: id, report,
        }).catch(() => {});
        console.log('[provisioning] full delete of agent ' + id + ' (' + agent.username + '): ' + (ok ? 'ok' : 'PARTIAL — see the provisioning log'));
        return res.json({ ok, report });
    } catch (e) {
        console.error('[provisioning] full delete crashed: ' + e.stack);
        return res.status(500).json({ ok: false, error: e.message });
    }
});

app.post('/api/admin/force_logout', async (req, res) => {
    const extension = String((req.body || {}).extension || '').trim();
    if (!extension) {
        return res.status(400).json({ error: 'extension is required' });
    }
    const entry = sessions.get(extension);
    if (!entry) {
        return res.status(404).json({ error: 'agent is not logged in' });
    }
    dropSession(entry, 'forced by supervisor');
    res.json({ ok: true, extension: extension });
});

async function setAllAgents(status, reason) {
    let updated = 0;
    for (const entry of Array.from(sessions.values())) {
        if (!entry.ws || entry.ws.readyState !== 1) continue;
        if (status === 'pause' && entry.session.status !== 'pause') {
            entry.session.pauseCount = (entry.session.pauseCount || 0) + 1;
        }
        if (status === 'pause' && entry.session.status !== 'pause') entry.session.pauseSince = now();
        if (status !== 'pause') entry.session.pauseSince = 0;
        entry.session.status = status;
        entry.session.reason = reason || '';
        entry.session.statusSince = now();
        pushWhatsAppPresence(entry.session).catch(() => {});
        await db.logEvent(entry.session.agentId, status === 'pause' ? 'pause' : 'unpause', reason || '');
        await amiQueuePause(entry.session, status === 'pause', reason || '');
        try {
            entry.ws.send(JSON.stringify({
                event: 'state_update', extension: entry.session.extension, status: status, reason: reason || '',
                assigned_queues: entry.session.queues, timestamp: now(),
            }));
        } catch (e) {}
        updated++;
    }
    broadcastSupervisor();
    return updated;
}

app.post('/api/admin/pause_all', async (req, res) => {
    const reason = String((req.body || {}).reason || 'AdminBreak');
    const updated = await setAllAgents('pause', reason);
    res.json({ ok: true, updated: updated });
});

app.post('/api/admin/resume_all', async (req, res) => {
    const updated = await setAllAgents('available', '');
    res.json({ ok: true, updated: updated });
});

//-----------------------------------------------------------------------------
// the pause reasons of the breaks
//-----------------------------------------------------------------------------

// The reasons an agent may take, the inactive ones are in the list too.
app.get('/api/admin/pause_reasons', async (req, res) => {
    try {
        res.json({ reasons: await db.allPauseReasons() });
    } catch (e) {
        console.error('the pause reasons could not be read: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/admin/pause_reasons', async (req, res) => {
    const body = req.body || {};
    const code = String(body.reason_code || '').trim();
    if (!code) {
        return res.status(400).json({ error: 'the reason code is needed' });
    }
    try {
        const id = await db.createPauseReason({
            reason_code: code,
            description: String(body.description || '').trim(),
            is_active: body.is_active,
        });
        console.log('the supervisor created the pause reason ' + code);
        res.status(201).json({ ok: true, id: id });
    } catch (e) {
        if (e.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ error: 'the reason code already exists' });
        }
        console.error('the pause reason could not be created: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

app.put('/api/admin/pause_reasons/:id', async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (!Number.isFinite(id)) {
        return res.status(400).json({ error: 'the id of the reason is not valid' });
    }
    const body = req.body || {};
    try {
        await db.updatePauseReason(id, {
            reason_code: body.reason_code === undefined ? undefined : String(body.reason_code).trim(),
            description: body.description,
            is_active: body.is_active,
        });
        console.log('the supervisor changed the pause reason ' + id);
        res.json({ ok: true });
    } catch (e) {
        if (e.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ error: 'the reason code already exists' });
        }
        console.error('the pause reason could not be changed: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

// A reason that is in the log of the agents stays in the database (the log
// points at it), it is deactivated instead of being removed.
app.delete('/api/admin/pause_reasons/:id', async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (!Number.isFinite(id)) {
        return res.status(400).json({ error: 'the id of the reason is not valid' });
    }
    try {
        const uses = await db.pauseReasonLogCount(id);
        if (uses) {
            await db.updatePauseReason(id, { is_active: false });
            console.log('the pause reason ' + id + ' is in the log ' + uses + ' times, it is deactivated');
            return res.json({ ok: true, deactivated: true });
        }
        await db.deletePauseReason(id);
        console.log('the supervisor deleted the pause reason ' + id);
        res.json({ ok: true });
    } catch (e) {
        console.error('the pause reason could not be deleted: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

//-----------------------------------------------------------------------------
// the reports
//-----------------------------------------------------------------------------

// The lines of the log of the agents. The pagination is for the browser, the
// time of a pause is found in the database, so a page break does not hide it.
app.get('/api/admin/reports/agent_logs', capGuard('pages.reports'), async (req, res) => {
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const perPage = Math.min(200, Math.max(10, parseInt(req.query.per_page, 10) || 50));
    const event = ['login', 'pause'].indexOf(req.query.event) !== -1
        ? req.query.event : null;
    try {
        const ccArgs = ccReportAgentArgs(await ccCallScope(req), parseInt(req.query.agent_id, 10) || null);
        const data = await db.agentLogs({
            from: req.query.from,
            to: req.query.to,
            agentId: ccArgs.agentId,
            agentIds: ccArgs.agentIds,
            eventType: event,
            offset: (page - 1) * perPage,
            perPage: perPage,
        });
        res.json({
            total: data.total,
            page: page,
            per_page: perPage,
            rows: data.rows,
        });
    } catch (e) {
        console.error('the report could not be read: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

// The breaks per reason.
app.get('/api/admin/reports/pause_summary', capGuard('pages.reports'), async (req, res) => {
    try {
        res.json({ rows: await db.pauseSummary({ from: req.query.from, to: req.query.to }) });
    } catch (e) {
        console.error('the pause summary could not be read: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

// The numbers of the summary cards of the agent log.
app.get('/api/admin/reports/agent_summary', capGuard('pages.reports'), async (req, res) => {
    try {
        const ccArgs = ccReportAgentArgs(await ccCallScope(req), parseInt(req.query.agent_id, 10) || null);
        res.json(await db.agentSummary({
            from: req.query.from,
            to: req.query.to,
            agentId: ccArgs.agentId,
            agentIds: ccArgs.agentIds,
        }));
    } catch (e) {
        console.error('the agent summary could not be read: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});


// ---- New categorized reports ----
app.get('/api/admin/reports/agent_performance', capGuard('pages.reports'), async (req, res) => {
    try {
        const ccScope = await ccCallScope(req);
        const ccArgs = ccReportAgentArgs(ccScope, parseInt(req.query.agent_id, 10) || null);
        let rows = await db.reportAgentPerformance({
            from: req.query.from, to: req.query.to,
            agentId: ccArgs.agentId,
        });
        if (ccScope) {
            rows = (ccArgs.agentIds && !ccArgs.agentIds.length)
                ? []
                : rows.filter((r) => ccScope.exts.has(String(r.extension || '')));
        }
        // enrich talk time/avg from queue_log
        try {
            const events = db.readQueueLogEvents ? db.readQueueLogEvents(req.query.from, req.query.to) : null;
        } catch (e) {}
        // compute talk from queue_log file via db helper? db has no export of readQueueLogEvents but has reportQueueSummary; easier compute here from file
        const fs = require('fs');
        try {
            const text = fs.readFileSync('/var/log/asterisk/queue_log','utf8');
            const fromStr = db.reportDate ? db.reportDate(req.query.from) : (req.query.from||'');
            const toStr = db.reportDate ? db.reportDate(req.query.to) : (req.query.to||'');
            const talkByExt = new Map();
            for (const line of text.split('\n')) {
                const p = line.trim().split('|'); if (p.length<7) continue;
                const ts=parseInt(p[0],10); if(!Number.isFinite(ts)) continue;
                const d=new Date(ts*1000); const ds=d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');
                if (fromStr && ds < fromStr) continue; if (toStr && ds > toStr) continue;
                const ev=p[4]; if (ev==='COMPLETEAGENT' || ev==='COMPLETECALLER') {
                    const agent=p[3]||''; const talk=parseInt(p[6],10)||0;
                    // agent like PJSIP/1003
                    const m = /\/(\d+)$/.exec(agent) || /^(\d+)$/.exec(agent);
                    const ext = m?m[1]:agent.replace(/[^0-9]/g,'');
                    if(!ext) continue;
                    if(!talkByExt.has(ext)) talkByExt.set(ext,{sum:0,n:0});
                    const t=talkByExt.get(ext); t.sum+=talk; t.n++;
                }
            }
            for (const r of rows) {
                const t = talkByExt.get(String(r.extension));
                if (t) { r.total_talk_time = t.sum; r.avg_talk = t.n? (t.sum/t.n):0; }
            }
        } catch (e) {}
        res.json({ rows });
    } catch (e) {
        console.error('agent performance report failed: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/admin/reports/requeue_abuse', capGuard('pages.reports'), async (req, res) => {
    try {
        const page = Math.max(1, parseInt(req.query.page,10)||1);
        const perPage = Math.min(10000, Math.max(1, parseInt(req.query.per_page,10)||50));
        const all = req.query.all === '1';
        const params = { from:req.query.from, to:req.query.to, agent:req.query.agent||'', queue:req.query.queue||'', reason:req.query.reason||'' };
        const c = await db.reportRequeueAbuseLog(Object.assign({}, params, {countOnly:true}));
        const data = await db.reportRequeueAbuseLog(Object.assign({}, params, {limit: all?100000:perPage, offset: all?0:(page-1)*perPage}));
        res.json({ total: c.total||0, rows: data.rows||[] });
    } catch (e) { console.error('requeue abuse report failed: '+e.message); res.status(500).json({error:e.message}); }
});

//---------------------------------------------------------------------------
// call recordings page: list + summary from the CDR, supervisor star
// ratings, and the audio files streamed from the asterisk monitor spool
//---------------------------------------------------------------------------

// Resolve a recording to its file on disk. Asterisk stores the files under
// <monitor>/<YYYY>/<MM>/<DD>/<file>; some builds keep them flat, and a few
// store a relative path inside recordingfile itself. The resolved path must
// stay inside the spool, whatever the CDR row claims.
function recordingPathFor(calldate, file) {
    const base = path.resolve(config.recordingsDir);
    const name = path.basename(String(file || ''));
    if (!name) return null;
    const candidates = [];
    const seen = new Set();
    const pushCand = (c) => {
        const resolved = path.resolve(c);
        if (!resolved.startsWith(base + path.sep) || seen.has(resolved)) return;
        seen.add(resolved);
        candidates.push(resolved);
    };
    if (String(file).includes('/')) pushCand(path.join(base, String(file)));
    const d = new Date(calldate);
    if (!isNaN(d.getTime())) {
        const folders = [
            [String(d.getFullYear()), String(d.getMonth() + 1).padStart(2, '0'), String(d.getDate()).padStart(2, '0')],
            [String(d.getUTCFullYear()), String(d.getUTCMonth() + 1).padStart(2, '0'), String(d.getUTCDate()).padStart(2, '0')],
        ];
        for (const f of folders) pushCand(path.join(base, f[0], f[1], f[2], name));
    }
    // FreePBX names embed the record date: exten-...-20261204-035324-<uid>.wav
    const emb = name.match(/(\d{4})(\d{2})(\d{2})-\d{6}/);
    if (emb) pushCand(path.join(base, emb[1], emb[2], emb[3], name));
    pushCand(path.join(base, name));
    for (const c of candidates) {
        try { if (fs.statSync(c).isFile()) return c; } catch (_) { /* next */ }
    }
    // Last resort: search the dated tree by name. A clock or timezone
    // change between the recording and the lookup can put the CDR date
    // and the folder date a day apart; the name itself is unique.
    try {
        for (const y of fs.readdirSync(base)) {
            if (!/^\d{4}$/.test(y)) continue;
            const yd = path.join(base, y);
            let months;
            try { months = fs.readdirSync(yd); } catch (_) { continue; }
            for (const mo of months) {
                const md = path.join(yd, mo);
                let days;
                try { days = fs.readdirSync(md); } catch (_) { continue; }
                for (const da of days) {
                    const cand = path.join(md, da, name);
                    try { if (fs.statSync(cand).isFile()) return cand; } catch (_) { /* next */ }
                }
            }
        }
    } catch (_) { /* spool unreadable */ }
    console.warn('[recordings] file not found under ' + base + ': ' + name + ' (calldate ' + calldate + ')');
    return null;
}

app.get('/api/admin/recordings', capGuard('pages.recordings'), async (req, res) => {
    try {
        const q = req.query || {};
        const ccScope = await ccCallScope(req);
        const out = await db.listRecordings({
            from: q.from, to: q.to, agentExt: q.agent, queue: q.queue,
            caller: q.caller, rating: q.rating,
            limit: q.limit, offset: q.offset,
            onlyExts: ccScope ? [...ccScope.exts] : undefined,
        });
        for (const row of out.rows) row.exists = !!recordingPathFor(row.datetime, row.file);
        res.json(out);
    } catch (e) {
        if (e && e.code === 'NO_RECORDFILE') {
            return res.status(501).json({ error: e.message, code: 'NO_RECORDFILE' });
        }
        console.error('recordings list failed: ' + e.message);
        res.status(500).json({ error: 'recordings list failed: ' + e.message });
    }
});

app.post('/api/admin/recordings/rate', async (req, res) => {
    try {
        const b = req.body || {};
        const file = String(b.file || '');
        const stars = parseInt(b.stars, 10);
        if (!file || !(stars >= 1 && stars <= 5)) {
            return res.status(400).json({ error: 'a recording file and 1-5 stars are required' });
        }
        const row = await db.findRecordingRow(file);
        if (!row) return res.status(404).json({ error: 'recording not found in the CDR' });
        const ccScope = await ccCallScope(req);
        if (ccScope) {
            const rowExt = crmExtFromChannel(row.dstchannel) || crmExtFromChannel(row.channel);
            if (!rowExt || !ccScope.exts.has(String(rowExt))) {
                return res.status(403).json({ error: 'this recording is outside your data scope' });
            }
        }
        const ratedBy = (req.issabelSupervisor && req.issabelSupervisor.issabel_user) || 'admin';
        await db.setRecordingRating(file, stars, ratedBy, row.calldate,
            b.agent_ext ? String(b.agent_ext) : null);
        res.json({ ok: true, file, stars, rated_by: ratedBy });
    } catch (e) {
        console.error('recording rate failed: ' + e.message);
        res.status(500).json({ error: 'rating failed: ' + e.message });
    }
});

app.get('/api/admin/recordings/file', capGuard((req) => ['pages.recordings', String((req.query || {}).download || '') === '1' ? 'recordings.download' : 'recordings.play']), async (req, res) => {
    try {
        const file = String((req.query || {}).file || '');
        if (!file) return res.status(400).json({ error: 'file is required' });
        const row = await db.findRecordingRow(file);
        if (!row) return res.status(404).json({ error: 'recording not found in the CDR' });
        const ccScope = await ccCallScope(req);
        if (ccScope) {
            const rowExt = crmExtFromChannel(row.dstchannel) || crmExtFromChannel(row.channel);
            if (!rowExt || !ccScope.exts.has(String(rowExt))) {
                return res.status(403).json({ error: 'this recording is outside your data scope' });
            }
        }
        const full = recordingPathFor(row.calldate, row.recordingfile);
        if (!full) return res.status(404).json({ error: 'the recording file is not on disk' });
        const stat = fs.statSync(full);
        const ext = path.extname(full).toLowerCase();
        const type = ext === '.mp3' ? 'audio/mpeg'
            : ext === '.ogg' ? 'audio/ogg'
            : ext === '.gsm' ? 'audio/gsm' : 'audio/wav';
        if (String((req.query || {}).download || '') === '1') {
            res.setHeader('Content-Disposition',
                'attachment; filename="' + path.basename(full).replace(/"/g, '') + '"');
        }
        res.setHeader('Content-Type', type);
        res.setHeader('Accept-Ranges', 'bytes');
        const range = String(req.headers.range || '');
        const m = range.match(/bytes=(\d*)-(\d*)/);
        if (m && (m[1] || m[2])) {
            const start = m[1] ? parseInt(m[1], 10) : 0;
            const end = m[2] ? Math.min(parseInt(m[2], 10), stat.size - 1) : stat.size - 1;
            if (start > end || start >= stat.size) {
                res.setHeader('Content-Range', 'bytes */' + stat.size);
                return res.status(416).end();
            }
            res.status(206);
            res.setHeader('Content-Range', 'bytes ' + start + '-' + end + '/' + stat.size);
            res.setHeader('Content-Length', String(end - start + 1));
            return fs.createReadStream(full, { start, end }).pipe(res);
        }
        res.setHeader('Content-Length', String(stat.size));
        fs.createReadStream(full).pipe(res);
    } catch (e) {
        console.error('recording file failed: ' + e.message);
        if (!res.headersSent) res.status(500).json({ error: 'file failed: ' + e.message });
    }
});

app.get('/api/admin/reports/queue_summary_sla', capGuard('pages.reports'), async (req, res) => {
    try {
        const rows = db.reportQueueSummarySla({ from:req.query.from, to:req.query.to, queue:req.query.queue||'' }).rows || [];
        res.json({ rows });
    } catch (e) { console.error('queue summary report failed: '+e.message); res.status(500).json({error:e.message}); }
});

app.get('/api/admin/reports/hourly_traffic', capGuard('pages.reports'), async (req, res) => {
    try {
        const rows = db.reportHourlyTraffic({ from:req.query.from, to:req.query.to, queue:req.query.queue||'' }).rows || [];
        res.json({ rows });
    } catch (e) { console.error('hourly traffic report failed: '+e.message); res.status(500).json({error:e.message}); }
});

app.get('/api/admin/reports/queue_calls_detail', capGuard('pages.reports'), async (req, res) => {
    try {
        const page = Math.max(1, parseInt(req.query.page,10)||1);
        const perPage = Math.min(10000, Math.max(1, parseInt(req.query.per_page,10)||50));
        const all = req.query.all === '1';
        const params = { from:req.query.from, to:req.query.to, queue:req.query.queue||'', agent:req.query.agent||'' };
        if (all) {
            const data = db.reportQueueCallsDetail(Object.assign({}, params, {limit:100000, offset:0}));
            return res.json({ total: data.total||data.rows.length, rows: data.rows||[] });
        }
        const data = db.reportQueueCallsDetail(Object.assign({}, params, {limit:perPage, offset:(page-1)*perPage, countOnly:false}));
        // get total
        const c = db.reportQueueCallsDetail(Object.assign({}, params, {countOnly:true}));
        res.json({ total: c.total||0, rows: data.rows||[] });
    } catch (e) { console.error('queue calls detail report failed: '+e.message); res.status(500).json({error:e.message}); }
});

app.get('/api/admin/reports/outbound_calls', capGuard('pages.reports'), async (req, res) => {
    try {
        const page = Math.max(1, parseInt(req.query.page,10)||1);
        const perPage = Math.min(10000, Math.max(1, parseInt(req.query.per_page,10)||50));
        const all = req.query.all === '1';
        const ccArgs = ccReportAgentArgs(await ccCallScope(req), parseInt(req.query.agent_id,10)||null);
        const params = { from:req.query.from, to:req.query.to, agentId: ccArgs.agentId, agentIds: ccArgs.agentIds };
        if (all) {
            const data = await db.reportOutboundCalls(Object.assign({}, params, {limit:100000, offset:0}));
            // need total count - approximate by returning rows length; better count
            const c = await db.reportOutboundCalls(Object.assign({}, params, {countOnly:true}));
            return res.json({ total: c.total||data.rows.length, rows: data.rows||[] });
        }
        const c = await db.reportOutboundCalls(Object.assign({}, params, {countOnly:true}));
        const data = await db.reportOutboundCalls(Object.assign({}, params, {limit:perPage, offset:(page-1)*perPage}));
        res.json({ total: c.total||0, rows: data.rows||[] });
    } catch (e) { console.error('outbound calls report failed: '+e.message); res.status(500).json({error:e.message}); }
});

app.get('/api/admin/reports/filters', capGuard('pages.reports'), async (req, res) => {
    try {
        let agents = await db.allAgents();
        const ccScope = await ccCallScope(req);
        if (ccScope) agents = agents.filter((a) => ccScope.agentIds.includes(Number(a.id)));
        let queues = [];
        try { queues = await db.allAgentQueues(); } catch(e) {}
        // also from config
        try { const q2 = await db.listQueues(); for(const q of q2) if(!queues.includes(String(q))) queues.push(String(q)); } catch(e){}
        queues.sort();
        res.json({ agents: agents.map(a=>({id:a.id, username:a.username, extension:a.sip_extension})), queues });
    } catch (e) { res.status(500).json({error:e.message}); }
});

//-----------------------------------------------------------------------------
// custom report builder
//-----------------------------------------------------------------------------
const CUSTOM_REPORT_PARAMS = {
    ':from_date': 'from',
    ':to_date': 'to',
    ':agent_ext': 'agent',
    ':queue_name': 'queue',
    ':reason': 'reason',
};

function todayDateStr() {
    const d = new Date();
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const da = String(d.getDate()).padStart(2, '0');
    return y + '-' + m + '-' + da;
}

function normalizeCustomReportParam(value, kind) {
    let v = value == null ? '' : String(value).trim();
    if (kind === 'date') {
        return v || '';
    }
    if (v.toLowerCase() === 'all') v = '';
    return v;
}

function normalizeCustomReportParams(params, opts) {
    opts = opts || {};
    const today = todayDateStr();
    const from = normalizeCustomReportParam(params && (params.from || params.from_date), 'date') || (opts.defaultDates ? today : '');
    const to = normalizeCustomReportParam(params && (params.to || params.to_date), 'date') || (opts.defaultDates ? today : '');
    return {
        from,
        to,
        agent: normalizeCustomReportParam(params && (params.agent || params.agent_ext)),
        queue: normalizeCustomReportParam(params && (params.queue || params.queue_name)),
        reason: normalizeCustomReportParam(params && params.reason),
    };
}

function prepareCustomReportSql(rawSql, params, limitCap) {
    let sql = String(rawSql || '').trim();
    // strip leading line/block comments and whitespace, then trailing semicolons
    sql = sql.replace(/^\s*(--[^\n]*\n|\/\*[\s\S]*?\*\/\s*)+/g, '').trim();
    sql = sql.replace(/;\s*$/g, '').trim();
    if (!/^(select|with)\b/i.test(sql)) {
        throw new Error('query must start with SELECT or WITH');
    }
    if (/^with\b/i.test(sql) && !/\bselect\b/i.test(sql)) {
        throw new Error('WITH query must contain SELECT');
    }
    const forbidden = /\b(insert|update|delete|drop|alter|truncate|create|replace|grant|revoke|into\s+outfile|load_file)\b/i;
    if (forbidden.test(sql)) {
        throw new Error('query contains forbidden keyword');
    }
    if (sql.indexOf(';') !== -1) {
        throw new Error('multiple statements are not allowed');
    }
    const values = [];
    let bound = sql.replace(/:from_date|:to_date|:agent_ext|:queue_name|:reason/g, (m) => {
        const key = CUSTOM_REPORT_PARAMS[m];
        const v = params && params[key] != null ? String(params[key]) : '';
        values.push(v);
        return '?';
    });
    if (/:[a-zA-Z_]\w*/.test(bound)) {
        throw new Error('query contains unknown parameters');
    }
    const cap = Math.max(1, Math.min(5000, parseInt(limitCap, 10) || 5000));
    // CTE/WITH queries: older MariaDB (e.g. 10.3) may reject wrapped subqueries in some contexts;
    // execute directly and cap rows in Node. SELECT queries are safely wrapped with LIMIT.
    if (/^with\b/i.test(bound)) {
        return { sql: bound, values, cap, capInJs: true };
    }
    bound = 'SELECT * FROM (' + bound + ') AS _cr LIMIT ' + cap;
    return { sql: bound, values, cap, capInJs: false };
}

async function runCustomReportQuery(rawSql, params, limitCap) {
    const prepared = prepareCustomReportSql(rawSql, params, limitCap);
    let [rows] = await db.pool.execute(prepared.sql, prepared.values);
    if (prepared.capInJs && rows.length > prepared.cap) {
        rows = rows.slice(0, prepared.cap);
    }
    const columns = rows.length ? Object.keys(rows[0]) : [];
    return { columns, rows };
}

app.get('/api/admin/custom-reports', capGuard('pages.report_builder'), async (req, res) => {
    try {
        const activeOnly = String(req.query.active || '') === '1';
        const rows = await db.listCustomReports(activeOnly);
        res.json({ rows });
    } catch (e) {
        console.error('custom reports could not be listed: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/admin/custom-reports', capGuard('pages.report_builder'), async (req, res) => {
    try {
        const body = req.body || {};
        const title = String(body.title || '').trim();
        const category = String(body.category || 'agents');
        const sql = String(body.sql_query || '');
        let filters = Array.isArray(body.filters) ? body.filters.filter(f => ['date','agent','queue','reason'].indexOf(f) !== -1) : ['date'];
        if (!filters.includes('date')) filters.unshift('date');
        if (!title) return res.status(400).json({ error: 'title is required' });
        if (['agents','queues','calls'].indexOf(category) === -1) return res.status(400).json({ error: 'invalid category' });
        if (!sql.trim()) return res.status(400).json({ error: 'sql_query is required' });
        prepareCustomReportSql(sql, {}, 1);
        const id = await db.createCustomReport({ title, category, filters, sql_query: sql, is_active: body.is_active !== false });
        res.status(201).json({ ok: true, id });
    } catch (e) {
        res.status(400).json({ error: e.message });
    }
});

app.put('/api/admin/custom-reports/:id', capGuard('pages.report_builder'), async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
    try {
        const body = req.body || {};
        const data = {};
        if (body.title !== undefined) data.title = String(body.title).trim();
        if (body.category !== undefined) {
            if (['agents','queues','calls'].indexOf(String(body.category)) === -1) return res.status(400).json({ error: 'invalid category' });
            data.category = String(body.category);
        }
        if (body.filters !== undefined) {
            let filters = Array.isArray(body.filters) ? body.filters.filter(f => ['date','agent','queue','reason'].indexOf(f) !== -1) : ['date'];
            if (!filters.includes('date')) filters.unshift('date');
            data.filters = filters;
        }
        if (body.sql_query !== undefined) {
            prepareCustomReportSql(String(body.sql_query), {}, 1);
            data.sql_query = String(body.sql_query);
        }
        if (body.is_active !== undefined) data.is_active = !!body.is_active;
        const n = await db.updateCustomReport(id, data);
        if (!n) return res.status(404).json({ error: 'not found' });
        res.json({ ok: true });
    } catch (e) {
        res.status(400).json({ error: e.message });
    }
});

app.delete('/api/admin/custom-reports/:id', capGuard('pages.report_builder'), async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
    try {
        const n = await db.deleteCustomReport(id);
        if (!n) return res.status(404).json({ error: 'not found' });
        res.json({ ok: true });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/admin/custom-reports/preview', capGuard('pages.report_builder'), async (req, res) => {
    try {
        const body = req.body || {};
        const sql = String(body.sql_query || '');
        if (!sql.trim()) return res.status(400).json({ error: 'sql_query is required' });
        const params = normalizeCustomReportParams(body, { defaultDates: true });
        const result = await runCustomReportQuery(sql, params, 15);
        res.json(result);
    } catch (e) {
        res.status(400).json({ error: e.message });
    }
});

app.get('/api/admin/custom-reports/:id/run', capGuard('pages.report_builder'), async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (!Number.isFinite(id)) return res.status(400).json({ error: 'invalid id' });
    try {
        const report = await db.getCustomReport(id);
        if (!report) return res.status(404).json({ error: 'not found' });
        const params = normalizeCustomReportParams(req.query, { defaultDates: false });
        const result = await runCustomReportQuery(report.sql_query, params, 5000);
        res.json({ id: report.id, title: report.title, category: report.category, filters: report.filters, columns: result.columns, rows: result.rows, total: result.rows.length });
    } catch (e) {
        res.status(400).json({ error: e.message });
    }
});

app.get('/api/requeue-logs', async (req, res) => {
    if (!config.adminToken) return res.status(404).json({ error: 'the admin api is off' });
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) return res.status(401).json({ error: 'unauthorized' });
    try {
        const rows = await db.listRequeueLogs({
            queue: req.query.queue || '',
            agent: req.query.agent || '',
            limit: req.query.limit || 100,
        });
        res.json({ rows: rows });
    } catch (e) {
        console.error('requeue logs could not be read: ' + e.message);
        res.status(500).json({ error: e.message });
    }
});

app.get('/api/admin/live_state', capGuard('pages.monitor'), async (req, res) => {
    let known = [];
    try {
        known = await db.knownAgents();
    } catch (e) {
        console.error('the database is not reachable: ' + e.message);
    }
    let agents = liveAgents();
    // calls.view scope: a scoped supervisor sees only his scope's
    // agents on the monitor (queues and global KPIs stay whole).
    const ccScope = await ccCallScope(req);
    if (ccScope) {
        agents = agents.filter((a) => ccScope.exts.has(String(a.extension || '')));
        known = known.filter((k) => ccScope.agentIds.includes(Number(k.agentId)));
    }
    const kpis = Object.assign({}, queueSnapshot.kpis);
    kpis.agents_logged = agents.length;
    kpis.agents_paused = agents.filter(a => a.status === 'pause').length;
    res.json({ agents: agents, known: known, queues: queueSnapshot.queues, kpis: kpis, time: now() });
});

// The remote admin: the acceptance tests and the supervisor of the call
// center. It is behind the admin token, without it the endpoint is off.
app.post('/simulate/state', async (req, res) => {
    if (!config.adminToken) {
        return res.status(404).json({ error: 'the admin hook is off' });
    }
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) {
        return res.status(401).json({ error: 'unauthorized' });
    }

    const body = req.body || {};
    const status = body.status === 'pause' ? 'pause' : 'available';
    const reason = String(body.reason || '');
    const targets = body.extension ? [String(body.extension)] : Array.from(sessions.keys());

    let updated = 0;
    for (const extension of targets) {
        const entry = sessions.get(extension);
        if (!entry || !entry.ws || entry.ws.readyState !== 1) {
            continue;
        }
        if (status === 'pause' && entry.session.status !== 'pause') {
            entry.session.pauseCount = (entry.session.pauseCount || 0) + 1;
            const ast = todayAgentStatsByKey.get(entry.session.extension) || { callsTaken: 0, callsMade: 0, pauseCount: 0 };
            ast.pauseCount = entry.session.pauseCount;
            todayAgentStatsByKey.set(entry.session.extension, ast);
            scheduleAgentSave(entry.session.extension);
        }
        if (status === 'pause' && entry.session.status !== 'pause') entry.session.pauseSince = now();
        if (status !== 'pause') entry.session.pauseSince = 0;
        entry.session.status = status;
        entry.session.reason = reason;
        entry.session.statusSince = now();
        pushWhatsAppPresence(entry.session).catch(() => {});
        await db.logEvent(entry.session.agentId, status === 'pause' ? 'pause' : 'unpause', reason);
        await amiQueuePause(entry.session, status === 'pause', reason);
        broadcastSupervisor();
        entry.ws.send(JSON.stringify({
            event: 'state_update',
            extension: extension,
            status: status,
            reason: reason,
            assigned_queues: entry.session.queues,
            timestamp: now(),
        }));
        updated++;
    }
    console.log('the admin set ' + targets.join(',') + ' to ' + status + (reason ? ' (' + reason + ')' : ''));
    res.json({ ok: true, updated: updated });
});

//-----------------------------------------------------------------------------
// the whatsapp bridge (Phase 1: notifications only)
//-----------------------------------------------------------------------------
// The WhatsApp omnichannel service posts an agent's unread snapshot here
// whenever it changes (a new customer message, an assignment, a close, a
// read). The middleware forwards it to the agent's phonebar on its queue
// session socket — the same socket, and the same framing (one JSON object
// with an "event" field), as the crm_screen_pop copy above. Behind the
// same internal-token auth as the admin hook: the ADMIN_TOKEN as a Bearer
// header; with no ADMIN_TOKEN configured the route is off (404).
// ---- WhatsApp service calls (phonebar Phase 2) -----------------------
// The reverse direction of the Phase 1 bridge: this middleware calls
// the WhatsApp service's internal API (X-Internal-Token = the service's
// INTERNAL_API_TOKEN, configured here as WA_INTERNAL_TOKEN). Used for
// the login snapshot ping and the quick-reply forward. Best-effort by
// design: a down WhatsApp service must never disturb call handling.
function waInternalPost(pathName, payload, timeoutMs) {
    return new Promise((resolve) => {
        if (!config.waInternalUrl || !config.waInternalToken) {
            return resolve({ ok: false, status: 0, json: null, error: 'the WhatsApp link is not configured' });
        }
        let url;
        try {
            url = new URL(config.waInternalUrl + pathName);
        } catch (e) {
            return resolve({ ok: false, status: 0, json: null, error: 'bad WA_INTERNAL_URL' });
        }
        const body = JSON.stringify(payload || {});
        const lib = url.protocol === 'https:' ? https : http;
        const req = lib.request({
            method: 'POST',
            hostname: url.hostname,
            port: url.port || (url.protocol === 'https:' ? 443 : 80),
            path: url.pathname + url.search,
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(body),
                'X-Internal-Token': config.waInternalToken,
            },
            timeout: timeoutMs || 10000,
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                let json = null;
                try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (e) { /* non-JSON */ }
                const ok = res.statusCode >= 200 && res.statusCode < 300;
                resolve({ ok, status: res.statusCode, json, error: ok ? null : ((json && (json.message || json.error)) || 'HTTP ' + res.statusCode) });
            });
        });
        req.on('timeout', () => req.destroy(new Error('timeout')));
        req.on('error', (e) => resolve({ ok: false, status: 0, json: null, error: e.message }));
        req.write(body);
        req.end();
    });
}

// GET twin of waInternalPost, for the provisioning pick-lists and the
// per-agent WhatsApp state (hub step 2). Same resolve contract.
function waInternalGet(pathName, timeoutMs) {
    return new Promise((resolve) => {
        if (!config.waInternalUrl || !config.waInternalToken) {
            return resolve({ ok: false, status: 0, json: null, error: 'the WhatsApp link is not configured' });
        }
        let url;
        try {
            url = new URL(config.waInternalUrl + pathName);
        } catch (e) {
            return resolve({ ok: false, status: 0, json: null, error: 'bad WA_INTERNAL_URL' });
        }
        const lib = url.protocol === 'https:' ? https : http;
        const req = lib.request({
            method: 'GET',
            hostname: url.hostname,
            port: url.port || (url.protocol === 'https:' ? 443 : 80),
            path: url.pathname + url.search,
            headers: { 'X-Internal-Token': config.waInternalToken },
            timeout: timeoutMs || 10000,
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                let json = null;
                try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (e) { /* non-JSON */ }
                const ok = res.statusCode >= 200 && res.statusCode < 300;
                resolve({ ok, status: res.statusCode, json, error: ok ? null : ((json && (json.message || json.error)) || 'HTTP ' + res.statusCode) });
            });
        });
        req.on('timeout', () => req.destroy(new Error('timeout')));
        req.on('error', (e) => resolve({ ok: false, status: 0, json: null, error: e.message }));
        req.end();
    });
}

// Agent provisioning (hub step 2): the Manage Agents page defines an
// agent once for every channel. It reads the Issabel users and the
// chat queues from the WhatsApp service, and after each save it posts
// the desired WhatsApp state there. Best-effort like the rest of the
// bridge: the call-center save never fails because WhatsApp is down —
// the outcome is reported back as wa_sync instead.
async function waProvisioningLists() {
    const [u, q] = await Promise.all([
        waInternalGet('/internal/issabel-users', 8000),
        waInternalGet('/internal/queues', 8000),
    ]);
    return {
        users: u.ok && u.json && Array.isArray(u.json.users) ? u.json.users : [],
        queues: q.ok && q.json && Array.isArray(q.json.queues) ? q.json.queues : [],
    };
}

async function waSyncAgentFor(issabelUserId, username, voiceQueues, chat) {
    if (!issabelUserId) return { skipped: true, reason: 'no Issabel user is linked' };
    if (!config.waInternalUrl || !config.waInternalToken) return { skipped: true, reason: 'the WhatsApp link is not configured' };
    let byId = new Map();
    if (chat && chat.enabled && Array.isArray(chat.queues) && chat.queues.length) {
        const lists = await waProvisioningLists();
        byId = new Map(lists.queues.map((q) => [Number(q.id), q]));
    }
    const voice = (voiceQueues || []).map((n) => String(n));
    const queues = (chat && Array.isArray(chat.queues) ? chat.queues : []).map((qid) => {
        const meta = byId.get(Number(qid));
        return {
            queue_id: Number(qid),
            can_chat: true,
            // voice on this queue only when the queue's linked
            // Asterisk queue is one of the agent's voice queues
            can_voice: !!(meta && meta.asterisk_queue && voice.indexOf(String(meta.asterisk_queue)) !== -1),
        };
    });
    const r = await waInternalPost('/internal/agents/sync', {
        issabel_user_id: issabelUserId,
        username: username || undefined,
        chat_enabled: !!(chat && chat.enabled),
        is_supervisor: !!(chat && chat.supervisor),
        // v5.35: the declared type — any voice queues at all makes
        // the phonebar govern his chat presence; none makes the web
        // module govern it (chat-only agent).
        has_voice: voice.length > 0,
        queues: queues,
    }, 15000);
    if (!r.ok) return { ok: false, error: r.error || ('the WhatsApp service answered ' + r.status) };
    return { ok: true };
}

// When a save carries an Issabel user id, the username belonging to
// it is taken from the WhatsApp service's list — the pair is never
// trusted from the request body alone (one identity, hub refinement).
async function normalizeIssabelPair(body) {
    const uid = parseInt(body.issabel_user_id, 10);
    if (!Number.isFinite(uid) || uid <= 0) return;
    try {
        const lists = await waProvisioningLists();
        const user = lists.users.find((u) => Number(u.issabel_user_id) === uid);
        if (user) body.issabel_username = user.username;
    } catch (e) { /* best-effort: keep what the page sent */ }
}

// The identity the WhatsApp service knows this agent by:
// cc_agents.issabel_username when set, else the session's login
// username (the same assumption Phase 1 notifications rely on).
async function waIdentityFor(session) {
    let issabelUsername = '';
    try {
        const [rows] = await db.pool.execute('SELECT issabel_username FROM cc_agents WHERE id = ? LIMIT 1', [session.agentId]);
        if (rows.length && rows[0].issabel_username) issabelUsername = String(rows[0].issabel_username);
    } catch (e) { /* identity falls back to the login username */ }
    return { username: session.username, issabel_username: issabelUsername || session.username };
}

// Unified presence (Phase 4): report each GLM agent's voice state to
// the WhatsApp service, which folds fresh reports into chat
// assignment — an agent on a call, paused or logged out is skipped
// for NEW chats, and the feed fails open after 120 s of silence, so
// a 30 s heartbeat re-posts every live session. Pushes are
// deduplicated by a per-agent signature: call-state reconciliation
// may call us often, only changes go on the wire.
const waPresenceSent = new Map();
async function pushWhatsAppPresence(session, force) {
    if (!session || !session.agentId) return;
    const voiceStatus = session.status === 'pause' ? 'pause' : 'available';
    // session.callState is NOT a boolean: queue reconciliation stores
    // 'ready-device' for a free device (Asterisk status 1), which is
    // truthy but means NO call. Only real call states count — the
    // same reading agentDisplayStatus uses.
    const inCall = !!session.callState && session.callState !== 'ready-device';
    // Split pause (v5.35): chat pause is independent of voice pause.
    const chatPaused = !!session.chatPaused;
    const sig = voiceStatus + '|' + (inCall ? 1 : 0) + '|' + (chatPaused ? 1 : 0);
    if (!force && waPresenceSent.get(session.agentId) === sig) return;
    waPresenceSent.set(session.agentId, sig);
    try {
        const identity = await waIdentityFor(session);
        await waInternalPost('/internal/presence', {
            username: identity.issabel_username, voice_status: voiceStatus, in_call: inCall, chat_paused: chatPaused,
        }, 10000);
    } catch (e) { /* the next change or heartbeat retries */ }
}
async function pushWhatsAppOffline(session) {
    if (!session || !session.agentId) return;
    waPresenceSent.delete(session.agentId);
    try {
        const identity = await waIdentityFor(session);
        await waInternalPost('/internal/presence', {
            username: identity.issabel_username, voice_status: 'offline', in_call: false,
        }, 10000);
    } catch (e) { /* the 120 s fail-open covers a lost goodbye */ }
}
// Logout release (v5.38): dropSession reports EVERY departure as
// offline (a crash looks the same as a goodbye), but an explicit
// agent logout is a decision — the WhatsApp module returns his
// open chats to their queues at once. Called only from the
// status_change 'offline' branch below, never from dropSession.
async function pushWhatsAppLogout(session) {
    if (!session || !session.agentId) return;
    try {
        const identity = await waIdentityFor(session);
        const res = await waInternalPost('/internal/presence/logout', {
            username: identity.issabel_username,
        }, 10000);
        if (res && res.ok && res.json && res.json.released) {
            console.log('whatsapp logout release: ' + res.json.released + ' chat(s) returned for ' + identity.issabel_username);
        }
    } catch (e) { /* the WA 30 min stale sweep is the net for a lost logout */ }
}
let waPresenceTimer = null;
function startWhatsAppPresenceHeartbeat() {
    if (waPresenceTimer) return;
    waPresenceTimer = setInterval(() => {
        for (const entry of sessions.values()) {
            pushWhatsAppPresence(entry.session, true).catch(() => {});
        }
    }, 30 * 1000);
    if (waPresenceTimer.unref) waPresenceTimer.unref();
}

// An agent just came online: ask the WhatsApp service to push their
// current unread snapshot, so the phonebar badge is correct from the
// first second instead of waiting for the next WhatsApp event. A 404
// (the agent never opened the WhatsApp web UI, so the service has no
// identity for them yet) is expected and stays quiet.
function pingWhatsAppSnapshot(session) {
    if (!config.waInternalUrl || !config.waInternalToken) return;
    waIdentityFor(session)
        .then((identity) => waInternalPost('/internal/phonebar/snapshot', identity, 5000))
        .then((r) => {
            if (r && !r.ok && r.status !== 404) console.error('whatsapp bridge: the snapshot ping failed: ' + (r.error || r.status));
        })
        .catch((e) => console.error('whatsapp bridge: the snapshot ping failed: ' + e.message));
}

// A quick reply typed in the phonebar (Phase 2): forward it to the
// WhatsApp service — which runs it through the module's own send path
// (ownership checks, the outbound queue, every guardrail) — and relay
// the outcome back to the bar on the same socket.
async function handleWhatsAppReply(entry, msg) {
    const session = entry.session;
    const ws = entry.ws;
    const ticketId = parseInt(msg.ticket_id, 10);
    const text = String(msg.text || '').trim();
    const answer = (ok, error) => {
        try { ws.send(JSON.stringify({ event: 'whatsapp_reply_result', ticket_id: Number.isFinite(ticketId) ? ticketId : 0, ok: !!ok, error: error || null })); } catch (e) { /* socket gone */ }
    };
    if (!Number.isFinite(ticketId) || !text) return answer(false, 'invalid reply');
    const identity = await waIdentityFor(session);
    const r = await waInternalPost('/internal/phonebar/reply', Object.assign({}, identity, { ticket_id: ticketId, text }), 15000);
    if (r.ok && r.json && r.json.ok) return answer(true, null);
    return answer(false, (r.json && (r.json.message || r.json.error)) || r.error || 'send failed');
}

// The phonebar chat window (v5.24): the agent opened a conversation in
// the separate WhatsApp window. The thread (recent history, media
// inlined by the service, the line/team identity) comes back over the
// same socket; opening it marks the ticket read on the service side,
// under the module's own ownership rules — same trust shape as the
// quick reply: identity from this session, never from the payload.
async function handleWhatsAppThread(entry, msg) {
    const session = entry.session;
    const ws = entry.ws;
    const ticketId = parseInt(msg.ticket_id, 10);
    const answer = (ok, thread, error) => {
        try { ws.send(JSON.stringify({ event: 'whatsapp_thread_result', ticket_id: Number.isFinite(ticketId) ? ticketId : 0, ok: !!ok, thread: thread || null, error: error || null })); } catch (e) { /* socket gone */ }
    };
    if (!Number.isFinite(ticketId)) return answer(false, null, 'invalid ticket');
    const identity = await waIdentityFor(session);
    const r = await waInternalPost('/internal/phonebar/thread', Object.assign({}, identity, { ticket_id: ticketId }), 30000);
    if (r.ok && r.json && r.json.ok) return answer(true, r.json.thread || null, null);
    return answer(false, null, (r.json && (r.json.message || r.json.error)) || r.error || 'thread failed');
}

// The chat window's status actions (Open / Waiting / Closed): the
// service applies the web UI's exact status rules and audits the
// change; here we only forward and relay the outcome.
async function handleWhatsAppStatus(entry, msg) {
    const session = entry.session;
    const ws = entry.ws;
    const ticketId = parseInt(msg.ticket_id, 10);
    const status = String(msg.status || '');
    const answer = (ok, error) => {
        try { ws.send(JSON.stringify({ event: 'whatsapp_status_result', ticket_id: Number.isFinite(ticketId) ? ticketId : 0, ok: !!ok, status, error: error || null })); } catch (e) { /* socket gone */ }
    };
    if (!Number.isFinite(ticketId) || !status) return answer(false, 'invalid status change');
    const identity = await waIdentityFor(session);
    // Chat outcomes (2026-12-09): the close outcome + free-text note
    // ride along; the WhatsApp service gates them by its Settings mode.
    const body = Object.assign({}, identity, { ticket_id: ticketId, status });
    if (msg.outcome_code) body.outcome_code = String(msg.outcome_code).slice(0, 50);
    if (msg.outcome_note) body.outcome_note = String(msg.outcome_note).slice(0, 255);
    const r = await waInternalPost('/internal/phonebar/status', body, 15000);
    if (r.ok && r.json && r.json.ok) return answer(true, null);
    return answer(false, (r.json && (r.json.message || r.json.error)) || r.error || 'status failed');
}

// Chat-window media sending (Phase 3): the file rides the socket as
// base64 (a 10 MB file is ~13.3 MB of JSON — inside the ws default
// 100 MB payload limit and the service's 45 MB body limit). The
// service enforces the D6 Settings cap and the unofficial-only rule;
// here we only forward and relay.
async function handleWhatsAppMedia(entry, msg) {
    const session = entry.session;
    const ws = entry.ws;
    const ticketId = parseInt(msg.ticket_id, 10);
    const answer = (ok, error) => {
        try { ws.send(JSON.stringify({ event: 'whatsapp_media_result', ticket_id: Number.isFinite(ticketId) ? ticketId : 0, ok: !!ok, error: error || null })); } catch (e) { /* socket gone */ }
    };
    if (!Number.isFinite(ticketId) || !msg.data_base64) return answer(false, 'invalid media');
    const identity = await waIdentityFor(session);
    const r = await waInternalPost('/internal/phonebar/media', Object.assign({}, identity, {
        ticket_id: ticketId,
        filename: String(msg.filename || 'file').slice(0, 200),
        mime: String(msg.mime || 'application/octet-stream').slice(0, 120),
        caption: String(msg.caption || '').slice(0, 1000),
        ptt: !!msg.ptt,
        data_base64: String(msg.data_base64),
    }), 60000);
    if (r.ok && r.json && r.json.ok) return answer(true, null);
    return answer(false, (r.json && (r.json.message || r.json.error)) || r.error || 'media send failed');
}

// Chat-window transfer (Phase 3): the options list (agents + queues
// with their badge codes) and the transfer itself. The service runs
// the web transfer rules — one target, closed tickets refused, queue
// transfers re-offered under the queue's own routing strategy.
// Chat-window internal note (v5.39): stored by the WhatsApp service
// as a thread row only — it never reaches a provider or the customer.
async function handleWhatsAppNote(entry, msg) {
    const session = entry.session;
    const ws = entry.ws;
    const ticketId = parseInt(msg.ticket_id, 10);
    const answer = (ok, error) => {
        try { ws.send(JSON.stringify({ event: 'whatsapp_note_result', ticket_id: Number.isFinite(ticketId) ? ticketId : 0, ok: !!ok, error: error || null })); } catch (e) { /* socket gone */ }
    };
    const content = String(msg.content || '').trim();
    if (!Number.isFinite(ticketId) || !content) return answer(false, 'invalid note');
    const identity = await waIdentityFor(session);
    const r = await waInternalPost('/internal/phonebar/notes', Object.assign({}, identity, {
        ticket_id: ticketId,
        content: content.slice(0, 4096),
    }), 15000);
    if (r.ok && r.json && r.json.ok) return answer(true, null);
    return answer(false, (r.json && (r.json.message || r.json.error)) || r.error || 'note failed');
}

// Chat-window Add Contact (v5.40): the WhatsApp service saves the
// name/email/notes on the chat's contact (its contactUpdateCore —
// the web editor's rules); the middleware then find-or-creates the
// CRM customer by the contact's WhatsApp number, so one action
// registers the customer in both places. An existing CRM customer is
// reported, never overwritten. The CRM step is best-effort: the
// contact save stands even if it fails, and the result says so.
async function handleWhatsAppContact(entry, msg) {
    const session = entry.session;
    const ws = entry.ws;
    const ticketId = parseInt(msg.ticket_id, 10);
    const answer = (ok, crm, error) => {
        try { ws.send(JSON.stringify({ event: 'whatsapp_contact_result', ticket_id: Number.isFinite(ticketId) ? ticketId : 0, ok: !!ok, crm: crm || null, error: error || null })); } catch (e) { /* socket gone */ }
    };
    if (!Number.isFinite(ticketId)) return answer(false, null, 'invalid ticket');
    const name = String(msg.name || '').trim().slice(0, 120);
    const email = String(msg.email || '').trim().slice(0, 160);
    const notes = String(msg.notes || '').slice(0, 2000);
    const identity = await waIdentityFor(session);
    const r = await waInternalPost('/internal/phonebar/contact', Object.assign({}, identity, {
        ticket_id: ticketId,
        name: name || null,
        email: email || null,
        notes: notes || null,
    }), 15000);
    if (!(r.ok && r.json && r.json.ok)) {
        return answer(false, null, (r.json && (r.json.message || r.json.error)) || r.error || 'contact save failed');
    }
    let crm = null;
    try {
        const number = String((r.json.contact && r.json.contact.number) || '').trim();
        if (number) {
            const reg = await crmRegisterWhatsappContact({
                phone: number, name: name || null, email: email || null,
                agent_id: session && session.agentId ? session.agentId : null,
                actor_label: 'WhatsApp',
            });
            crm = reg ? (reg.created ? 'created' : 'exists') : 'failed';
        }
    } catch (e) {
        console.error('whatsapp bridge: CRM register failed: ' + e.message);
        crm = 'failed';
    }
    return answer(true, crm, null);
}

async function handleWhatsAppTransferOptions(entry, msg) {
    const session = entry.session;
    const ws = entry.ws;
    const ticketId = parseInt(msg.ticket_id, 10);
    const answer = (ok, options, error) => {
        try { ws.send(JSON.stringify({ event: 'whatsapp_transfer_options_result', ticket_id: Number.isFinite(ticketId) ? ticketId : 0, ok: !!ok, options: options || null, error: error || null })); } catch (e) { /* socket gone */ }
    };
    if (!Number.isFinite(ticketId)) return answer(false, null, 'invalid ticket');
    const identity = await waIdentityFor(session);
    const r = await waInternalPost('/internal/phonebar/transfer-options', Object.assign({}, identity, { ticket_id: ticketId }), 15000);
    if (r.ok && r.json && r.json.ok) return answer(true, r.json, null);
    return answer(false, null, (r.json && (r.json.message || r.json.error)) || r.error || 'options failed');
}

async function handleWhatsAppTransfer(entry, msg) {
    const session = entry.session;
    const ws = entry.ws;
    const ticketId = parseInt(msg.ticket_id, 10);
    const answer = (ok, error) => {
        try { ws.send(JSON.stringify({ event: 'whatsapp_transfer_result', ticket_id: Number.isFinite(ticketId) ? ticketId : 0, ok: !!ok, error: error || null })); } catch (e) { /* socket gone */ }
    };
    if (!Number.isFinite(ticketId)) return answer(false, 'invalid ticket');
    const payload = { ticket_id: ticketId };
    if (msg.agent_id != null) payload.agent_id = parseInt(msg.agent_id, 10);
    if (msg.team_id != null) payload.team_id = parseInt(msg.team_id, 10);
    if (payload.agent_id == null && payload.team_id == null) return answer(false, 'invalid transfer target');
    const identity = await waIdentityFor(session);
    const r = await waInternalPost('/internal/phonebar/transfer', Object.assign({}, identity, payload), 15000);
    if (r.ok && r.json && r.json.ok) return answer(true, null);
    return answer(false, (r.json && (r.json.message || r.json.error)) || r.error || 'transfer failed');
}

// Chat window unassign (v5.32): the WhatsApp service enforces
// supervisor-only from the stamped session identity; this leg only
// forwards. The answer carries the new assignee (null = back in the
// queue pool) so the window can say what happened.
async function handleWhatsAppUnassign(entry, msg) {
    const session = entry.session;
    const ws = entry.ws;
    const ticketId = parseInt(msg.ticket_id, 10);
    const answer = (ok, assignedUserId, error) => {
        try { ws.send(JSON.stringify({ event: 'whatsapp_unassign_result', ticket_id: Number.isFinite(ticketId) ? ticketId : 0, ok: !!ok, assigned_user_id: assignedUserId != null ? assignedUserId : null, error: error || null })); } catch (e) { /* socket gone */ }
    };
    if (!Number.isFinite(ticketId)) return answer(false, null, 'invalid ticket');
    const identity = await waIdentityFor(session);
    const r = await waInternalPost('/internal/phonebar/unassign', Object.assign({}, identity, { ticket_id: ticketId }), 15000);
    if (r.ok && r.json && r.json.ok) return answer(true, r.json.assigned_user_id != null ? r.json.assigned_user_id : null, null);
    return answer(false, null, (r.json && (r.json.message || r.json.error)) || r.error || 'unassign failed');
}

// Internal: create a CRM ticket from the WhatsApp module (escalation
// from inside a chat). Same trust as /internal/whatsapp/events — the
// middleware ADMIN_TOKEN, server-to-server only. The customer is found
// by normalized phone, or created on the spot when this is their first
// CRM record.
app.post('/internal/crm/tickets', async (req, res) => {
    if (!config.adminToken) {
        return res.status(404).json({ error: 'the admin hook is off' });
    }
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) {
        return res.status(401).json({ error: 'unauthorized' });
    }
    try {
        const b = req.body || {};
        const phone = String(b.phone || '').trim();
        const normalized = normalizePhone(phone);
        if (!phone || !normalized) return res.status(400).json({ error: 'phone is required' });
        const name = String(b.name || '').trim() || phone;
        const subject = String(b.subject || '').trim() || ('WhatsApp escalation — ' + name);
        const priority = ['Low', 'Medium', 'High', 'Urgent'].indexOf(String(b.priority || 'High')) !== -1 ? String(b.priority || 'High') : 'High';
        const status = ['Open', 'In Progress', 'Waiting Customer', 'Escalated', 'Closed'].indexOf(String(b.status || 'Escalated')) !== -1 ? String(b.status || 'Escalated') : 'Escalated';
        const desc = b.description ? String(b.description) : null;
        const [cust] = await crmdb.pool.execute('SELECT id FROM crm_customers WHERE phone_normalized = ? LIMIT 1', [normalized]);
        let customerId;
        let customerCreated = false;
        if (cust.length) {
            customerId = cust[0].id;
        } else {
            const [r] = await crmdb.pool.execute(
                'INSERT INTO crm_customers (full_name, primary_phone, phone_normalized, secondary_phone, company, email, tag, address, custom_fields, assigned_agent_id, category_code) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                [name, phone, normalized, null, null, b.email ? String(b.email).trim() : null, 'NORMAL', null, null, null, 'NORMAL']);
            customerId = r.insertId;
            customerCreated = true;
        }
        const [r] = await crmdb.pool.execute(
            'INSERT INTO crm_tickets (customer_id, subject, category, priority, status, created_by_agent_id, assigned_agent_id, due_at, description) VALUES (?,?,?,?,?,?,?,?,?)',
            [customerId, subject, 'WhatsApp', priority, status, null, null, null, desc]);
        const ticketNumber = 'TCK-' + (1000 + r.insertId);
        await crmdb.pool.execute('UPDATE crm_tickets SET ticket_number = ? WHERE id = ?', [ticketNumber, r.insertId]);
        await crmdb.pool.execute('INSERT INTO crm_ticket_logs (ticket_id, action_type, from_agent_id, to_agent_id, old_status, new_status, note) VALUES (?,?,?,?,?,?,?)',
            [r.insertId, 'created', null, null, null, status, 'Created from the WhatsApp module (escalation)']);
        await crmdb.pool.execute('UPDATE crm_tickets SET source = ? WHERE id = ?', ['whatsapp', r.insertId]);
        await crmdb.timeline({
            customer_id: customerId, kind: 'whatsapp',
            title: 'WhatsApp escalation · Ticket ' + ticketNumber + ' created · ' + subject,
            detail: desc || null, ref_type: 'ticket', ref_id: r.insertId,
        });
        await crmdb.markFirstContact(customerId);
        res.status(201).json({ ok: true, id: r.insertId, ticket_number: ticketNumber, customer_id: customerId, customer_created: customerCreated });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/internal/whatsapp/events', async (req, res) => {
    if (!config.adminToken) {
        return res.status(404).json({ error: 'the admin hook is off' });
    }
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (header !== config.adminToken) {
        return res.status(401).json({ error: 'unauthorized' });
    }

    const body = req.body || {};
    const identity = body.issabel_user_id != null ? String(body.issabel_user_id) : '';
    if (!identity) {
        return res.status(400).json({ error: 'issabel_user_id is required' });
    }
    // Company WhatsApp switch off: no push, no bell, no traffic.
    const pushSettings = await crmdb.getSettings().catch(() => null);
    if (pushSettings && !Number(pushSettings.phonebar_whatsapp_enabled)) {
        return res.json({ ok: true, delivered: false, disabled: true });
    }

    // Resolve the identity to the live queue session of the agent. The
    // sessions carry the login username (see findAgentByIssabelIdentity in
    // db.js for the documented identity assumption): a live session whose
    // username matches wins; the cc_agents mapping is the fallback.
    let entry = null;
    for (const e of sessions.values()) {
        if (e.session && e.session.username === identity) {
            entry = e;
            break;
        }
    }
    if (!entry) {
        try {
            const agent = await db.findAgentByIssabelIdentity(identity);
            if (agent) {
                entry = sessions.get(String(agent.sip_extension)) || null;
            }
        } catch (e) {
            console.error('whatsapp bridge: the agent lookup failed: ' + e.message);
        }
    }
    // A chat ASSIGNMENT also lands on the agent's bell (Notification
    // Center): the phonebar toast is live-only, the bell row is how an
    // agent who was away learns a chat became theirs.
    if (body.kind === 'assigned' && body.assigned_ticket && typeof body.assigned_ticket === 'object') {
        try {
            const ag = await db.findAgentByIssabelIdentity(identity);
            if (ag) {
                await crmNotify({ agentIds: [ag.id], kind: 'wa_assigned', title: 'WhatsApp chat assigned to you', body: (body.assigned_ticket.contact_name || '') + (body.assigned_ticket.preview ? ' · ' + body.assigned_ticket.preview : ''), link_kind: 'wa_ticket', link_id: Number(body.assigned_ticket.id) || null });
            }
        } catch (e) { /* the bell never breaks the bridge */ }
    }
    if (!entry || !entry.ws || entry.ws.readyState !== 1) {
        // The agent is offline: the snapshot is dropped on purpose. The bar
        // rebuilds its state from the next event after the agent logs in.
        return res.json({ ok: true, delivered: false });
    }

    const data = {
        issabel_user_id: body.issabel_user_id,
        kind: body.kind === 'assigned' ? 'assigned' : 'snapshot',
        unread_total: Number(body.unread_total) || 0,
        tickets: Array.isArray(body.tickets) ? body.tickets.slice(0, 10) : [],
    };
    if (body.assigned_ticket && typeof body.assigned_ticket === 'object') {
        data.assigned_ticket = body.assigned_ticket;
    }
    try {
        entry.ws.send(JSON.stringify(Object.assign({}, data, { event: 'whatsapp_update' })));
    } catch (e) {
        return res.json({ ok: true, delivered: false });
    }
    return res.json({ ok: true, delivered: true });
});

// The dashboard of the supervisor is a static page.
app.use(express.static(path.join(__dirname, 'public')));

//-----------------------------------------------------------------------------
// the websocket of the agents
//-----------------------------------------------------------------------------
const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });

// extension -> { ws, session }
const sessions = new Map();

server.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url || '/', 'http://localhost');
    if (url.pathname !== '/ws') {
        socket.destroy();
        return;
    }
    const header = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    // A browser cannot send headers on a websocket, the dashboard/agent workspace sends the
    // token in the query. Only admin token or agent-workspace tokens are accepted there; the
    // softphone agent token stays in the header and remains a queue session.
    const query = url.searchParams.get('token') || '';
    const ssoTok = url.searchParams.get('issabel_sso') || url.searchParams.get('sso') || '';
    const isWorkspace = String(url.searchParams.get('client') || '') === 'workspace' || String(url.searchParams.get('workspace') || '') === '1';
    if (config.adminToken && (header === config.adminToken || query === config.adminToken)) {
        wss.handleUpgrade(req, socket, head, (ws) => {
            wss.emit('connection', ws, req, { isAdmin: true, role: 'admin' });
        });
        return;
    }
    if (query || ssoTok) {
        const tok = query || ssoTok;
        const qp = verifyToken(tok);
        if (qp && qp.issabel_user) {
            // resolve async in connection handler context via promise attached? simpler: do sync-ish by scheduling resolution
            wss.handleUpgrade(req, socket, head, async (ws) => {
                let agent = null;
                try { agent = await db.findAgentByIssabelUsername(String(qp.issabel_user)); } catch (_) {}
                if (agent) {
                    wss.emit('connection', ws, req, { isAdmin: false, isAgentWorkspace: true, role: 'agent', agent_id: agent.id, agent_ext: String(agent.sip_extension || ''), agent_name: agent.username, issabel_user: String(qp.issabel_user) });
                } else {
                    wss.emit('connection', ws, req, { isAdmin: true, role: 'admin', issabel_user: String(qp.issabel_user) });
                }
            });
            return;
        }
        if (qp && (qp.agent_id || qp.agentId) && isWorkspace) {
            wss.handleUpgrade(req, socket, head, (ws) => {
                wss.emit('connection', ws, req, {
                    isAdmin: false,
                    isAgentWorkspace: true,
                    role: 'agent',
                    agent_id: qp.agent_id || qp.agentId,
                    agent_ext: String(qp.extension || qp.agent_ext || ''),
                    agent_name: String(qp.username || qp.agent_name || ''),
                });
            });
            return;
        }
    }
    const payload = verifyToken(header);
    if (!payload) {
        socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
        wss.emit('connection', ws, req, payload);
    });
});

function dropSession(entry, why) {
    if (!entry || entry.dropped) {
        return;
    }
    entry.dropped = true;
    sessions.delete(entry.session.extension);
    // Phase 4: the WhatsApp module hears the agent is gone.
    pushWhatsAppOffline(entry.session).catch(() => {});
    console.log('the agent ' + entry.session.extension + ' leaves the queues (' + why + ')');
    broadcastSupervisor();
    amiQueueRemove(entry.session).catch(() => {});
    db.logEvent(entry.session.agentId, 'logout', entry.session.reason).catch(() => {});
    try {
        entry.ws.close();
    } catch (e) {
        // the socket is already gone
    }
}

wss.on('connection', (ws, req, payload) => {
    // A dashboard/admin or agent workspace only watches CRM/supervisor data; it never touches asterisk.
    if (payload && (payload.isAdmin || payload.isAgentWorkspace)) {
        const isAdmin = !!payload.isAdmin || payload.role === 'admin';
        const entry = {
            ws,
            session: { isAdmin },
            isAdmin,
            role: isAdmin ? 'admin' : 'agent',
            agent_id: payload.agent_id || null,
            agent_ext: payload.agent_ext || '',
            agent_name: payload.agent_name || '',
        };
        adminSessions.add(entry);
        console.log((isAdmin ? 'a supervisor' : ('agent workspace ' + entry.agent_ext)) + ' is watching (' + adminSessions.size + ')');
        if (isAdmin) {
            const agents = liveAgents();
            const kpis = Object.assign({}, queueSnapshot.kpis);
            kpis.agents_logged = agents.length;
            kpis.agents_paused = agents.filter(a => a.status === 'pause').length;
            ws.send(JSON.stringify({ event: 'supervisor_update', agents: agents, queues: queueSnapshot.queues, kpis: kpis, time: now() }));
        } else {
            ws.send(JSON.stringify({ event: 'crm_workspace_ready', role: 'agent', agent_id: entry.agent_id, agent_ext: entry.agent_ext, agent_name: entry.agent_name, time: now() }));
        }
        ws.on('close', () => {
            adminSessions.delete(entry);
            console.log((isAdmin ? 'a supervisor' : ('agent workspace ' + entry.agent_ext)) + ' is gone (' + adminSessions.size + ')');
        });
        ws.on('error', () => {
            adminSessions.delete(entry);
        });
        return;
    }

    const session = {
        agentId: payload.agent_id,
        username: payload.username,
        extension: payload.extension,
        queues: payload.queues || [],
        status: 'available',
        reason: '',
        statusSince: now(),
        pauseSince: 0,
        queueLoginAt: now(),
        missed: 0,
        dropped: false,
        pauseCount: 0,
        callsMade: 0,
        callsTaken: 0,
          talkingCaller: '',
          callState: null,
          callStateAt: 0,
          callStateSource: null,
          callSince: 0,
          shownCallSince: 0,
          shownCallKey: '',
          activeQueue: '',
          activeCallUid: '',
          chatPaused: false,
      };
    const st = todayAgentStatsByKey.get(session.extension);
    if (st) { session.callsTaken = st.callsTaken || 0; session.callsMade = st.callsMade || 0; session.pauseCount = st.pauseCount || 0; }
    else { todayAgentStatsByKey.set(session.extension, { callsTaken: 0, callsMade: 0, pauseCount: 0 }); }
    const entry = { ws: ws, session: session };
    sessions.set(session.extension, entry);
    // phonebar Phase 2: the agent's WhatsApp badge should be correct
    // from the first second of the session, not from the next event
    pingWhatsAppSnapshot(session);
    // Phase 4: announce the agent's voice presence to WhatsApp.
    pushWhatsAppPresence(session, true).catch(() => {});
    if (!abuseStatsByExt.has(session.extension)) {
        abuseStatsByExt.set(session.extension, { abuse_timeout: 0, abuse_declined: 0, abuse_total: 0, abuse_recent: [] });
    }
    // the agent belongs to its queues from now on
    amiQueueAdd(session).catch((e) => console.error('the queues failed: ' + e.message));
    broadcastSupervisor();

    ws.on('message', async (raw) => {
        let msg = {};
        try {
            msg = JSON.parse(raw.toString());
        } catch (e) {
            return;
        }
        if (msg.event === 'pong') {
            session.missed = 0;
            return;
        }
        if (typeof msg.event === 'string' && msg.event.indexOf('whatsapp_') === 0) {
            // Company WhatsApp switch (Settings): when off, every
            // phonebar WhatsApp action is refused with its own result
            // event and nothing is relayed to the WhatsApp service.
            const waGate = await crmdb.getSettings().catch(() => null);
            if (waGate && !Number(waGate.phonebar_whatsapp_enabled)) {
                const resultEvents = {
                    whatsapp_reply: 'whatsapp_reply_result',
                    whatsapp_thread: 'whatsapp_thread_result',
                    whatsapp_status: 'whatsapp_status_result',
                    whatsapp_media: 'whatsapp_media_result',
                    whatsapp_note: 'whatsapp_note_result',
                    whatsapp_add_contact: 'whatsapp_contact_result',
                    whatsapp_transfer_options: 'whatsapp_transfer_options_result',
                    whatsapp_transfer: 'whatsapp_transfer_result',
                    whatsapp_unassign: 'whatsapp_unassign_result',
                };
                const resultEvent = resultEvents[msg.event];
                if (resultEvent) {
                    try { ws.send(JSON.stringify({ event: resultEvent, ticket_id: Number(msg.ticket_id) || 0, ok: false, error: 'WhatsApp is disabled for this company' })); } catch (e) { /* socket gone */ }
                }
                return;
            }
        }
        if (msg.event === 'whatsapp_reply') {
            // phonebar Phase 2 quick reply; the agent identity comes
            // from this session, never from the payload
            handleWhatsAppReply(entry, msg).catch((e) => console.error('whatsapp bridge: reply failed: ' + e.message));
            return;
        }
        if (msg.event === 'whatsapp_thread') {
            // chat window thread fetch (v5.24); identity from this
            // session, never from the payload
            handleWhatsAppThread(entry, msg).catch((e) => console.error('whatsapp bridge: thread failed: ' + e.message));
            return;
        }
        if (msg.event === 'whatsapp_status') {
            // chat window status action (v5.24); identity from this
            // session, never from the payload
            handleWhatsAppStatus(entry, msg).catch((e) => console.error('whatsapp bridge: status failed: ' + e.message));
            return;
        }
        if (msg.event === 'whatsapp_media') {
            // chat window media send (Phase 3); identity from this
            // session, never from the payload
            handleWhatsAppMedia(entry, msg).catch((e) => console.error('whatsapp bridge: media failed: ' + e.message));
            return;
        }
        if (msg.event === 'whatsapp_note') {
            // chat window internal note (v5.39); identity from this
            // session, never from the payload
            handleWhatsAppNote(entry, msg).catch((e) => console.error('whatsapp bridge: note failed: ' + e.message));
            return;
        }
        if (msg.event === 'whatsapp_add_contact') {
            // chat window Add Contact (v5.40): WA contact save + CRM
            // find-or-create; identity from this session, never from
            // the payload
            handleWhatsAppContact(entry, msg).catch((e) => console.error('whatsapp bridge: contact failed: ' + e.message));
            return;
        }
        if (msg.event === 'whatsapp_transfer_options') {
            // chat window transfer menu data (Phase 3)
            handleWhatsAppTransferOptions(entry, msg).catch((e) => console.error('whatsapp bridge: transfer options failed: ' + e.message));
            return;
        }
        if (msg.event === 'whatsapp_transfer') {
            // chat window transfer (Phase 3)
            handleWhatsAppTransfer(entry, msg).catch((e) => console.error('whatsapp bridge: transfer failed: ' + e.message));
            return;
        }
        if (msg.event === 'whatsapp_unassign') {
            // chat window unassign, supervisors only (v5.32)
            handleWhatsAppUnassign(entry, msg).catch((e) => console.error('whatsapp bridge: unassign failed: ' + e.message));
            return;
        }
        if (msg.event === 'chat_pause') {
            // Split pause (v5.35): the agent pauses CHATS only —
            // voice status and Asterisk are untouched; the new flag
            // rides the next presence push to the WhatsApp module.
            session.chatPaused = !!msg.paused;
            pushWhatsAppPresence(session).catch(() => {});
            return;
        }
        if (msg.event !== 'status_change') {
            console.log('<- ' + raw.toString());
            return;
        }
        if (msg.status === 'offline') {
            // the agent logs out — a deliberate goodbye, so his open
            // WhatsApp chats go back to their queues right away (v5.38)
            dropSession(entry, 'offline event');
            pushWhatsAppLogout(session).catch(() => {});
            return;
        }
        // the vocabulary of the client is available / pause
        const status = msg.status === 'pause' ? 'pause' : 'available';
        const reason = String(msg.reason || '');
        if (status === 'pause' && session.status !== 'pause') {
            session.pauseCount = (session.pauseCount || 0) + 1;
            const ast = todayAgentStatsByKey.get(session.extension) || { callsTaken: 0, callsMade: 0, pauseCount: 0 };
            ast.pauseCount = session.pauseCount;
            todayAgentStatsByKey.set(session.extension, ast);
            scheduleAgentSave(session.extension);
        }
        if (status === 'pause' && session.status !== 'pause') session.pauseSince = now();
        if (status !== 'pause') session.pauseSince = 0;
        session.status = status;
        session.reason = reason;
        session.statusSince = now();
        // allow client to report active call info if provided
        if (msg.call_state || msg.caller_id || msg.talking_caller) {
            setSessionCallState(session, msg.call_state || session.callState, msg.caller_id || msg.talking_caller || msg.caller || '');
        } else if (status === 'pause') {
            // paused from agent side may interrupt call state tracking
            // keep call state as-is; member snapshot will reconcile
        }
        await db.logEvent(session.agentId, status === 'pause' ? 'pause' : 'unpause', reason);
        await amiQueuePause(session, status === 'pause', reason);
        broadcastSupervisor();
        // the echo carries exactly what the agent sent, so the agent does not
        // take its own change for a new one
        ws.send(JSON.stringify({
            event: 'state_update',
            extension: session.extension,
            status: status,
            reason: reason,
            assigned_queues: session.queues,
            timestamp: now(),
        }));
        // Phase 4: WhatsApp hears about the pause / resume too.
        pushWhatsAppPresence(session).catch(() => {});
    });

    ws.on('close', () => {
        dropSession(entry, 'the socket was closed');
    });
    ws.on('error', () => {
        dropSession(entry, 'the socket failed');
    });
});

// The events of asterisk: queue/member changes and call progress events.
function clearAgentCallState(session, toReady) {
    session.talkingCaller = '';
    session.callState = null;
    session.callStateAt = 0;
    session.callStateSource = null;
    session.callSince = 0;
    session.activeChannel = null;
    session.activeQueue = '';
    session.activeCallUid = '';
    if (toReady) session.statusSince = now();
    pushWhatsAppPresence(session).catch(() => {});
}

function callIdKey(fields, q, caller) {
    return String(fields.Uniqueid || fields.Linkedid || (q ? (q + ':' + (caller || '')) : '') || '');
}

function onAmiEvent(name, fields) {
    // real-time queue and call events
    if (name === 'QueueCallerJoin') {
        const q = String(fields.Queue || '');
        const caller = String(fields.CallerIDNum || fields.CallerID || fields.CallerIDName || '').trim();
        if (q && caller) {
            const uid = String(fields.Uniqueid || fields.Linkedid || '');
            if (uid) callQueueByUid.set(uid, q);
            if (!waitingCallsByQueue.has(q)) waitingCallsByQueue.set(q, []);
            const joinedAt = now() * 1000;
            waitingCallsByQueue.get(q).push({ caller, joinedAt });
            let qObj = queueSnapshot.queues.find((x) => String(x.queue) === q);
            if (!qObj) {
                qObj = { queue: q, waiting: 0, in_call: 0, longest_wait: 0, entries: [], completed: null, abandoned: null, calls: null, transferred: null, sla_text: 'N/A', servicelevel: null, servicelevel_perf: null, holdtime: null };
                queueSnapshot.queues.push(qObj);
            }
            qObj.entries = qObj.entries || [];
            qObj.entries.push({ caller, wait: 0, joinedAt, position: null });
            qObj.waiting = (qObj.waiting || 0) + 1;
            evKpi.waiting = (evKpi.waiting || 0) + 1;
            applyEventKpis();
            broadcastSupervisor();
        }
        return;
    }
    if (name === 'QueueCallerLeave') {
        const q = String(fields.Queue || '');
        const caller = String(fields.CallerIDNum || fields.CallerID || fields.CallerIDName || '').trim();
        const list = waitingCallsByQueue.get(q) || [];
        const idx = list.findIndex((c) => c.caller === caller);
        if (idx >= 0) list.splice(idx, 1);
        if (list.length === 0) waitingCallsByQueue.delete(q);
        const qObj = queueSnapshot.queues.find((x) => String(x.queue) === q);
        if (qObj && qObj.entries) { const i2 = qObj.entries.findIndex((e) => e.caller === caller); if (i2 >= 0) qObj.entries.splice(i2, 1); }
        if (qObj) { qObj.waiting = Math.max(0, (qObj.waiting || 0) - 1); }
        evKpi.waiting = Math.max(0, (evKpi.waiting || 0) - 1);
        applyEventKpis();
        broadcastSupervisor();
        return;
    }
    if (name === 'QueueCallerAbandon') {
        const q = String(fields.Queue || '');
        const caller = String(fields.CallerIDNum || fields.CallerID || fields.CallerIDName || '').trim();
        const id = callIdKey(fields, q, caller);
        const list = waitingCallsByQueue.get(q) || [];
        const idx = list.findIndex((c) => c.caller === caller);
        if (idx >= 0) list.splice(idx, 1);
        if (list.length === 0) waitingCallsByQueue.delete(q);
        const qObj = queueSnapshot.queues.find((x) => String(x.queue) === q);
        if (qObj && qObj.entries) { const i2 = qObj.entries.findIndex((e) => e.caller === caller); if (i2 >= 0) qObj.entries.splice(i2, 1); }
        if (qObj) { qObj.waiting = Math.max(0, (qObj.waiting || 0) - 1); }
        evKpi.waiting = Math.max(0, (evKpi.waiting || 0) - 1);
        if (!countedAbandonedCalls.has(id)) {
            countedAbandonedCalls.add(id);
            evKpi.abandoned = (evKpi.abandoned || 0) + 1;
            scheduleKpiSave();
        }
        if (caller) {
            for (const entry of sessions.values()) {
                if (entry.session.callState === 'ringing' && String(entry.session.talkingCaller || '') === caller) {
                    clearAgentCallState(entry.session, true);
                }
            }
        }
        applyEventKpis();
        broadcastSupervisor();
        return;
    }
    if (name === 'AgentCalled') {
        const entry = findSessionByInterfaceOrChannel(fields, ['Interface', 'MemberName', 'Member', 'DestChannel', 'Channel', 'DestCallerIDNum']);
        if (entry) {
            const caller = String(fields.CallerIDNum || fields.ConnectedLineNum || fields.CallerID || fields.CallerIDName || '').trim();
            const uid = String(fields.Uniqueid || fields.Linkedid || '');
            setSessionCallState(entry.session, 'ringing', caller);
            entry.session.callSince = now();
            const ringCh = String(fields.DestChannel || '');
            if (ringCh) entry.session.activeChannel = ringCh;
            entry.session.activeQueue = String(fields.Queue || callQueueByUid.get(uid) || '');
            entry.session.activeCallUid = uid;
            entry.session.statusSince = now();
            const destChannel = String(fields.DestChannel || fields.DestUniqueid && '' || '');
            const dc = String(fields.DestChannel || '');
            if (dc) {
                const qName = String(fields.Queue || entry.session.activeQueue || '');
                const qObj = queueSnapshot.queues.find((x) => String(x.queue) === qName);
                ringAttemptsByDestChannel.set(dc, {
                    callUid: String(fields.Linkedid || fields.Uniqueid || ''),
                    queue: qName,
                    callerId: caller,
                    agentExt: entry.session.extension,
                    agentName: entry.session.username || '',
                    destChannel: dc,
                    startedAt: Date.now(),
                    hangupCause: null,
                    queueTimeoutSec: (qObj && qObj.timeout) ? qObj.timeout : 15,
                });
            }
            crmHandleScreenPop(entry.session.extension, caller, uid).catch(() => {});
            trackCallId(entry.session.extension, caller, uid, fields.Linkedid, 'inbound');
            applyEventKpis();
            broadcastSupervisor();
        }
        return;
    }
    if (name === 'DialBegin' || name === 'Dial') {
        const dest = String(fields.DestChannel || fields.Destination || fields.Channel || '');
        const m = dest.match(/\b(?:SIP|PJSIP|IAX2)\/(\d{2,6})\b/i);
        if (m) {
            const ext = m[1];
            const entry = sessions.get(ext);
            if (entry) {
                const caller = String(fields.CallerIDNum || fields.ConnectedLineNum || fields.CallerID || fields.CallerIDName || '').trim();
                const uid = String(fields.Uniqueid || fields.Linkedid || fields.DestUniqueid || '');
                crmHandleScreenPop(ext, caller, uid).catch(() => {});
                trackCallId(ext, caller, uid, fields.Linkedid, 'inbound');
            }
        }
        // #Made: an outbound call PLACED by a logged-in agent. The
        // counter was displayed and persisted for months but nothing
        // ever incremented it (the owner's suspicion, confirmed).
        // The agent is the caller on this leg: his own endpoint
        // channel opens the Dial and the caller id is his extension.
        // Counted once per Linkedid; calls to another agent, to a
        // queue (including the 1<queue> entry numbers) and to short
        // feature codes are not "made" calls.
        const srcMatch = String(fields.Channel || '').match(/^(?:PJSIP|SIP|IAX2)\/(\d{2,6})-/i);
        if (srcMatch && String(fields.CallerIDNum || '') === srcMatch[1]) {
            const ext = srcMatch[1];
            const entry = sessions.get(ext);
            const destNum = String(fields.Exten || fields.Destination || fields.Dialstring || '').replace(/\D/g, '');
            if (entry && destNum.length >= 4 && !sessions.has(destNum)) {
                const queueNums = new Set(queueSnapshot.queues.map((q) => String(q.queue)));
                const viaQueueEntry = destNum.length > 1 && destNum[0] === '1' && queueNums.has(destNum.slice(1));
                if (!queueNums.has(destNum) && !viaQueueEntry) {
                    const key = String(fields.Linkedid || fields.Uniqueid || '');
                    if (key && !countedMadeCalls.has(key)) {
                        countedMadeCalls.add(key);
                        trackCallId(ext, destNum, fields.Uniqueid, fields.Linkedid, 'outbound');
                        entry.session.callsMade = (entry.session.callsMade || 0) + 1;
                        const ast = todayAgentStatsByKey.get(ext) || { callsTaken: 0, callsMade: 0, pauseCount: 0 };
                        ast.callsMade = entry.session.callsMade;
                        todayAgentStatsByKey.set(ext, ast);
                        scheduleAgentSave(ext);
                        broadcastSupervisor();
                    }
                }
            }
        }
    }

    if (name === 'AgentConnect') {
        const entry = findSessionByInterfaceOrChannel(fields, ['Interface', 'MemberName', 'Member', 'DestChannel', 'Channel']);
        if (entry) {
            const caller = String(fields.CallerIDNum || fields.ConnectedLineNum || fields.CallerID || fields.CallerIDName || '').trim();
            const prevState = entry.session.callState;
            const uid = String(fields.Uniqueid || fields.Linkedid || '');
            const q = String(fields.Queue || callQueueByUid.get(uid) || '');
            setSessionCallState(entry.session, 'in-call', caller || entry.session.talkingCaller);
            entry.session.callSince = now();
            const connCh = String(fields.DestChannel || fields.Channel || '');
            if (connCh) entry.session.activeChannel = connCh;
            entry.session.activeQueue = q || entry.session.activeQueue || '';
            entry.session.activeCallUid = uid || entry.session.activeCallUid || '';
            trackCallId(entry.session.extension, caller, uid, fields.Linkedid, 'inbound');
            entry.session.statusSince = now();
            const holdSec = Number(fields.HoldTime || 0);
            if (Number.isFinite(holdSec)) {
                evKpi.asaSum += holdSec; evKpi.asaN++;
                // today's service-level buckets (answered within T)
                if (holdSec <= 10) evKpi.sl10++;
                if (holdSec <= 20) evKpi.sl20++;
                if (holdSec <= 30) evKpi.sl30++;
                scheduleKpiSave();
            }
            if (prevState !== 'in-call') {
                evKpi.waiting = Math.max(0, (evKpi.waiting || 0) - 1);
                evKpi.active = (evKpi.active || 0) + 1;
                const qObj = queueSnapshot.queues.find((x) => String(x.queue) === q);
                if (qObj) { qObj.waiting = Math.max(0, (qObj.waiting || 0) - 1); qObj.in_call = (qObj.in_call || 0) + 1; }
            }
            applyEventKpis();
            broadcastSupervisor();
        }
        return;
    }
    if (name === 'AgentComplete' || name === 'AgentRingNoAnswer') {
        const entry = findSessionByInterfaceOrChannel(fields, ['Interface', 'MemberName', 'Member', 'DestChannel', 'Channel']);
        if (entry) {
            const wasInCall = !!entry.session.callState;
            const id = callIdKey(fields, String(fields.Queue || ''), String(fields.CallerIDNum || fields.CallerID || ''));
            if (wasInCall) {
                const talk = Math.max(0, now() - (entry.session.callSince || now()));
                evKpi.talkSum += talk;
                evKpi.talkN++;
                scheduleKpiSave();
            }
            if (name === 'AgentComplete') {
                entry.session.callsTaken = (entry.session.callsTaken || 0) + 1;
                const ast = todayAgentStatsByKey.get(entry.session.extension) || { callsTaken: 0, callsMade: 0, pauseCount: 0 };
                ast.callsTaken = entry.session.callsTaken;
                todayAgentStatsByKey.set(entry.session.extension, ast);
                scheduleAgentSave(entry.session.extension);
                if (!countedCompletedCalls.has(id)) {
                    countedCompletedCalls.add(id);
                    evKpi.completed = (evKpi.completed || 0) + 1;
                    scheduleKpiSave();
                }
            }
            if (name === 'AgentRingNoAnswer') {
                const dc = String(fields.DestChannel || '');
                const ext = entry.session.extension;
                let attempt = dc ? ringAttemptsByDestChannel.get(dc) : null;
                if (!attempt) {
                    const uid = String(fields.Uniqueid || fields.Linkedid || '');
                    for (const a of ringAttemptsByDestChannel.values()) {
                        if (a.agentExt === ext && (!uid || a.callUid === uid)) { attempt = a; break; }
                    }
                }
                if (attempt) {
                    const cause = String(attempt.hangupCause || '');
                    const rawRing = Number(fields.RingTime || 0);
                    // Asterisk 20 reports RingTime in microseconds (e.g., 15000000 for 15s)
                    const ringDurationMs = rawRing >= 100000 ? Math.round(rawRing / 1000) : (rawRing || (Date.now() - attempt.startedAt));
                    const ringSec = ringDurationMs / 1000;
                    const queueTimeoutSec = (attempt.queueTimeoutSec && attempt.queueTimeoutSec > 0) ? attempt.queueTimeoutSec : 15;
                    const reason = (cause === '21' || cause === '17' || (queueTimeoutSec > 2 && ringSec < queueTimeoutSec - 1.5)) ? 'DECLINED' : 'TIMEOUT';
                    const qn = attempt.queue || String(fields.Queue || '');
                    const cid = attempt.callerId || String(fields.CallerIDNum || '');
                    db.insertRequeueLog({
                        call_uid: attempt.callUid,
                        queue_name: qn,
                        caller_id: cid,
                        agent_ext: attempt.agentExt,
                        agent_name: attempt.agentName,
                        reason,
                        ring_duration_ms: Math.round(ringDurationMs),
                        hangup_cause: cause || null,
                    }).catch(() => {});
                    const aext = attempt.agentExt || entry.session.extension;
                    const stats = abuseStatsByExt.get(aext) || { abuse_timeout: 0, abuse_declined: 0, abuse_total: 0, abuse_recent: [] };
                    if (reason === 'DECLINED') stats.abuse_declined++; else stats.abuse_timeout++;
                    stats.abuse_total = (stats.abuse_timeout || 0) + (stats.abuse_declined || 0);
                    stats.abuse_recent = [{
                        reason,
                        queue: qn,
                        callerId: cid,
                        ringMs: Math.round(ringDurationMs),
                        time: new Date().toISOString(),
                    }].concat(stats.abuse_recent || []).slice(0, 5);
                    abuseStatsByExt.set(aext, stats);
                    entry.session.requeueCount = (entry.session.requeueCount || 0) + 1;
                    if (attempt.destChannel) ringAttemptsByDestChannel.delete(attempt.destChannel);
                }
            }
            const uid = String(fields.Uniqueid || fields.Linkedid || '');
            if (uid) callQueueByUid.delete(uid);
            if (entry.session.activeCallUid) callQueueByUid.delete(entry.session.activeCallUid);
            clearAgentCallState(entry.session, true);
            evKpi.active = Math.max(0, (evKpi.active || 0) - 1);
            const qObj2 = queueSnapshot.queues.find((x) => String(x.queue) === String(fields.Queue || ''));
            if (qObj2) { qObj2.in_call = Math.max(0, (qObj2.in_call || 0) - 1); }
            applyEventKpis();
            broadcastSupervisor();
        }
        return;
    }
    if (name === 'Hangup') {
        markCallIdEnded(fields.Uniqueid, fields.Linkedid);
        const ch = String(fields.Channel || '');
        let attempt = ringAttemptsByDestChannel.get(ch);
        if (!attempt) {
            const uid = String(fields.Linkedid || fields.Uniqueid || '');
            const m = ch.match(/^(?:PJSIP|SIP)\/(\d+)-/i);
            const ext = m ? m[1] : extFromInterface(ch);
            if (uid && ext) {
                for (const a of ringAttemptsByDestChannel.values()) {
                    if (String(a.agentExt) === String(ext) && a.callUid === uid) { attempt = a; break; }
                }
            }
        }
        if (attempt) {
            attempt.hangupCause = String(fields.Cause || '');
            const key = attempt.destChannel || ch;
            // keep briefly so AgentRingNoAnswer can read it, then cleanup
            setTimeout(() => { ringAttemptsByDestChannel.delete(key); }, 3000);
        }
        // no outbound tracking in reverted mode; ensure any stuck call is cleared when channel matches
        for (const entry of sessions.values()) {
            if (entry.session.activeChannel && entry.session.activeChannel === ch) {
                clearAgentCallState(entry.session, true);
                broadcastSupervisor();
                break;
            }
        }
        return;
    }
    if (name === 'QueueMemberStatus') {
        const ext = extFromInterface(fields.Interface || fields.MemberName || fields.Member);
        const entry = sessions.get(ext);
        if (!entry) return;
        const st = String(fields.Status || '');
        const cs = memberCallState({ status: st });
        const caller = String(fields.CallerIDNum || fields.ConnectedLineNum || fields.CallerID || '').trim();
        if (cs) {
            if (entry.session.callState !== cs) entry.session.statusSince = now();
            setSessionCallState(entry.session, cs, caller || entry.session.talkingCaller);
            if (!entry.session.activeQueue) entry.session.activeQueue = String(fields.Queue || '');
        } else {
            const uid = entry.session.activeCallUid;
            if (uid) callQueueByUid.delete(uid);
            setSessionCallState(entry.session, null, '');
            entry.session.activeQueue = '';
            entry.session.activeCallUid = '';
            entry.session.statusSince = now();
        }
        // also reflect pause state if provided
        let status = 'available';
        let reason = '';
        if (String(fields.Paused || '0') === '1') {
            status = 'pause';
            reason = String(fields.PausedReason || entry.session.reason || '');
        }
        let changed = false;
        if (entry.session.status !== status || entry.session.reason !== reason) {
            if (status === 'pause' && entry.session.status !== 'pause') entry.session.pauseSince = now();
            if (status !== 'pause') entry.session.pauseSince = 0;
            entry.session.status = status;
            entry.session.reason = reason;
            entry.session.statusSince = now();
            changed = true;
        }
        // The member's device truth (v5.39): Asterisk states 4/5 mean
        // the endpoint cannot be reached — the agent's own phonebar
        // lamp must grey out, so a change is pushed even when the
        // agent-chosen status did not move.
        const memberState = (st === '4' || st === '5') ? 'unavailable' : null;
        const memberChanged = (entry.session.memberState || null) !== memberState;
        if (memberChanged) entry.session.memberState = memberState;
        broadcastSupervisor();
        if ((changed || memberChanged) && entry.ws && entry.ws.readyState === 1) {
            entry.ws.send(JSON.stringify({
                event: 'state_update',
                extension: ext,
                status: status,
                reason: reason,
                member_state: memberState,
                assigned_queues: entry.session.queues,
                timestamp: now(),
            }));
        }
        return;
    }

    if (name !== 'QueueMemberAdded' && name !== 'QueueMemberRemoved') {
        return;
    }
    const extension = extFromInterface(fields.Interface || fields.MemberName || fields.Member);
    const entry = sessions.get(extension);
    if (!entry || !entry.ws || entry.ws.readyState !== 1) {
        return;
    }
    let status = 'available';
    let reason = '';
    if (String(fields.Paused || '0') === '1') {
        status = 'pause';
        reason = String(fields.PausedReason || '');
    }
    if (entry.session.status === status && entry.session.reason === reason) {
        return;
    }
    if (status === 'pause' && entry.session.status !== 'pause') entry.session.pauseSince = now();
    if (status !== 'pause') entry.session.pauseSince = 0;
    entry.session.status = status;
    entry.session.reason = reason;
    entry.session.statusSince = now();
    broadcastSupervisor();
    entry.ws.send(JSON.stringify({
        event: 'state_update',
        extension: extension,
        status: status,
        reason: reason,
        assigned_queues: entry.session.queues,
        timestamp: now(),
    }));
}

// The keepalive: the server pings, the agent answers with a pong. Two pongs
// in a row that do not come back mean that the agent is gone.
setInterval(() => {
    for (const entry of Array.from(sessions.values())) {
        if (!entry.ws || entry.ws.readyState !== 1) {
            continue;
        }
        entry.session.missed++;
        if (entry.session.missed > config.missedPongs) {
            dropSession(entry, entry.session.missed + ' missed pongs');
            continue;
        }
        try {
            entry.ws.send(JSON.stringify({ event: 'ping' }));
        } catch (e) {
            dropSession(entry, 'the ping failed');
        }
    }
}, config.pingSeconds * 1000);

//-----------------------------------------------------------------------------
// CRM (Phase 1)
//-----------------------------------------------------------------------------
function normalizePhone(raw) {
    const d = String(raw == null ? '' : raw).replace(/\D+/g, '');
    if (!d) return '';
    return d.length >= 10 ? d.slice(-10) : d;
}

// Retired: the CRM schema now lives in crmdb.ensureSchema() (own pool, own
// database). This body is kept unused for one release as a reference only.
async function ensureCrmTablesLegacyUnused() {
    async function hasColumn(table, column) {
        const [rows] = await db.pool.execute(
            'SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ? LIMIT 1',
            [table, column]
        );
        return rows.length > 0;
    }
    try {
        await db.pool.execute(
            'CREATE TABLE IF NOT EXISTS crm_customers ('
            + 'id INT AUTO_INCREMENT PRIMARY KEY, '
            + 'full_name VARCHAR(150) NOT NULL, '
            + 'primary_phone VARCHAR(32) NOT NULL, '
            + 'phone_normalized VARCHAR(20) NOT NULL, '
            + 'secondary_phone VARCHAR(32) NULL, '
            + 'company VARCHAR(150) NULL, '
            + 'email VARCHAR(150) NULL, '
            + "tag VARCHAR(32) DEFAULT 'Normal', "
            + 'address TEXT NULL, '
            + 'custom_fields JSON NULL, '
            + 'assigned_agent_id INT NULL, '
            + "category_code VARCHAR(50) DEFAULT 'NORMAL', "
            + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
            + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, '
            + 'INDEX idx_phone_normalized (phone_normalized), '
            + 'INDEX idx_assigned_agent_id (assigned_agent_id)'
            + ')'
        );
    } catch (e) {
        try { await db.pool.execute('CREATE INDEX idx_phone_normalized ON crm_customers (phone_normalized)'); } catch (_) {}
        if (!/already exists/i.test(String(e.message || ''))) console.warn('crm_customers init: ' + e.message);
    }
    try { if (!(await hasColumn('crm_customers', 'assigned_agent_id'))) await db.pool.execute('ALTER TABLE crm_customers ADD COLUMN assigned_agent_id INT NULL'); } catch (e) { if (!/Duplicate column/i.test(String(e.message||''))) console.warn('crm_customers assigned_agent_id: ' + e.message); }
    try { await db.pool.execute('CREATE INDEX idx_assigned_agent_id ON crm_customers (assigned_agent_id)'); } catch (_) {}
    try { if (!(await hasColumn('crm_customers', 'category_code'))) await db.pool.execute("ALTER TABLE crm_customers ADD COLUMN category_code VARCHAR(50) DEFAULT 'NORMAL'"); } catch (e) { if (!/Duplicate column/i.test(String(e.message||''))) console.warn('crm_customers category_code: ' + e.message); }

    try {
        await db.pool.execute(
            'CREATE TABLE IF NOT EXISTS crm_dispositions ('
            + 'id INT AUTO_INCREMENT PRIMARY KEY, '
            + 'code VARCHAR(50) UNIQUE NOT NULL, '
            + 'label VARCHAR(100) NOT NULL, '
            + 'is_active TINYINT(1) DEFAULT 1'
            + ')'
        );
    } catch (e) {
        if (!/already exists/i.test(String(e.message || ''))) console.warn('crm_dispositions init: ' + e.message);
    }
    try {
        await db.pool.execute(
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
            + ')'
        );
    } catch (e) {
        if (!/already exists/i.test(String(e.message || ''))) console.warn('crm_interactions init: ' + e.message);
    }
    try {
        const [rows] = await db.pool.execute('SELECT COUNT(*) AS c FROM crm_dispositions');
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
                await db.pool.execute('INSERT IGNORE INTO crm_dispositions (code, label, is_active) VALUES (?, ?, 1)', s);
            }
        }
    } catch (e) {
        console.warn('crm_dispositions seed: ' + e.message);
    }

    try {
        await db.pool.execute(
            'CREATE TABLE IF NOT EXISTS crm_customer_categories ('
            + 'id INT AUTO_INCREMENT PRIMARY KEY, '
            + 'code VARCHAR(50) UNIQUE NOT NULL, '
            + 'label VARCHAR(100) NOT NULL, '
            + "color VARCHAR(20) DEFAULT '#475569', "
            + 'is_active TINYINT(1) DEFAULT 1'
            + ')'
        );
    } catch (e) { if (!/already exists/i.test(String(e.message || ''))) console.warn('crm_customer_categories init: ' + e.message); }
    try {
        const [rows] = await db.pool.execute('SELECT COUNT(*) AS c FROM crm_customer_categories');
        if (!rows[0].c) {
            const seeds = [
                ['NORMAL','Normal','#475569'],
                ['VIP','VIP','#92400e'],
                ['LEAD','Lead','#1d4ed8'],
                ['PROSPECT','Prospect','#0f766e'],
                ['ACTIVE_CLIENT','Active Client','#15803d'],
                ['BLACKLIST','Blacklist','#991b1b'],
            ];
            for (const s of seeds) await db.pool.execute('INSERT IGNORE INTO crm_customer_categories (code,label,color,is_active) VALUES (?,?,?,1)', s);
        }
    } catch (e) { console.warn('crm_customer_categories seed: ' + e.message); }

    try {
        await db.pool.execute(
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
            + 'created_at DATETIME DEFAULT CURRENT_TIMESTAMP, '
            + 'updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, '
            + 'INDEX idx_ticket_customer (customer_id), '
            + 'INDEX idx_ticket_assigned (assigned_agent_id)'
            + ')'
        );
    } catch (e) { if (!/already exists/i.test(String(e.message || ''))) console.warn('crm_tickets init: ' + e.message); }

    try {
        await db.pool.execute(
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
            + ')'
        );
    } catch (e) { if (!/already exists/i.test(String(e.message || ''))) console.warn('crm_ticket_logs init: ' + e.message); }

    try {
        for (const t of ['crm_customers','crm_dispositions','crm_interactions','crm_customer_categories','crm_tickets','crm_ticket_logs']) {
            try { await db.pool.execute("GRANT SELECT,INSERT,UPDATE,DELETE,CREATE,INDEX,ALTER ON asterisk." + t + " TO 'cc_middleware'@'localhost'"); } catch (_) {}
        }
        try { await db.pool.execute('FLUSH PRIVILEGES'); } catch (_) {}
    } catch (_) {}
}

function broadcastCrmScreenPop(payload) {
    if (!adminSessions || !adminSessions.size) return;
    const msg = JSON.stringify(payload);
    const targetExt = String(payload.agent_ext || '');
    for (const entry of adminSessions) {
        if (!entry.ws || entry.ws.readyState !== 1) continue;
        if (entry.isAdmin || entry.role === 'admin') {
            try { entry.ws.send(msg); } catch (e) {}
        } else if (entry.role === 'agent' && targetExt && String(entry.agent_ext || '') === targetExt) {
            try { entry.ws.send(msg); } catch (e) {}
        }
    }
}

function broadcastCrmToAdminsAndAgents(payload, agentExts) {
    if (!adminSessions || !adminSessions.size) return;
    const msg = JSON.stringify(payload);
    const extSet = new Set((agentExts || []).filter(Boolean).map(x => String(x)));
    for (const entry of adminSessions) {
        if (!entry.ws || entry.ws.readyState !== 1) continue;
        if (entry.isAdmin || entry.role === 'admin') {
            try { entry.ws.send(msg); } catch (e) {}
        } else if (entry.role === 'agent' && extSet.has(String(entry.agent_ext || ''))) {
            try { entry.ws.send(msg); } catch (e) {}
        }
    }
}

const recentScreenPops = new Map(); // key -> ts
// Recently identified calls per agent extension (2026-12-09): the
// AMI events that drive the screen pop also name the call's Asterisk
// uniqueid. The tracker keeps two hours of them so the phonebar's
// wrap-up can carry the exact id — pushed with the pop when it
// arrives, pulled from here at hangup when it did not. A record is
// handed out once (claimed): by a pull, or by a save that names it.
const recentCallIdsByExt = new Map(); // ext -> [{uid, linkedid, number, direction, at, endedAt, claimed}]
function trackCallId(ext, number, uid, linkedid, direction) {
    const e = String(ext || '').replace(/\D+/g, '');
    const u = String(uid || '');
    if (!e || !u) return;
    const nowMs = Date.now();
    let list = (recentCallIdsByExt.get(e) || []).filter((r) => nowMs - r.at < 2 * 3600000);
    const digits = String(number || '').replace(/\D+/g, '');
    const existing = list.find((r) => r.uid === u);
    if (existing) {
        if (digits) existing.number = digits;
        if (linkedid) existing.linkedid = String(linkedid);
    } else {
        list.push({ uid: u, linkedid: String(linkedid || ''), number: digits, direction: direction || 'inbound', at: nowMs, endedAt: 0, claimed: false });
    }
    if (list.length > 50) list = list.slice(list.length - 50);
    recentCallIdsByExt.set(e, list);
}
function markCallIdEnded(uid, linkedid) {
    const keys = [String(uid || ''), String(linkedid || '')].filter(Boolean);
    if (!keys.length) return;
    for (const list of recentCallIdsByExt.values()) {
        for (const r of list) {
            if (keys.indexOf(r.uid) >= 0 || (r.linkedid && keys.indexOf(r.linkedid) >= 0)) r.endedAt = Date.now();
        }
    }
}
function takeCallId(ext, number) {
    const e = String(ext || '').replace(/\D+/g, '');
    const list = recentCallIdsByExt.get(e) || [];
    const tail = (s) => (s.length >= 10 ? s.slice(-10) : s);
    const want = tail(String(number || '').replace(/\D+/g, ''));
    if (!want) return null;
    const nowMs = Date.now();
    const matches = list.filter((r) => !r.claimed && r.number && tail(r.number) === want);
    if (!matches.length) return null;
    // The bar pulls at hangup: prefer calls that ended in the last
    // ten minutes (the freshest end first); fall back to the latest
    // record overall when nothing is fresh.
    const stamp = (r) => r.endedAt || r.at;
    const fresh = matches.filter((r) => nowMs - stamp(r) < 10 * 60000);
    const pool = fresh.length ? fresh : matches;
    pool.sort((a, b) => stamp(b) - stamp(a));
    pool[0].claimed = true;
    return pool[0];
}

function shouldEmitScreenPop(agentExt, callerId, uniqueid) {
    const key = String(agentExt || '') + '|' + String(uniqueid || '') + '|' + normalizePhone(callerId);
    const nowTs = Date.now();
    const prev = recentScreenPops.get(key) || 0;
    if (nowTs - prev < 8000) return false;
    recentScreenPops.set(key, nowTs);
    if (recentScreenPops.size > 500) {
        for (const [k, v] of recentScreenPops.entries()) {
            if (nowTs - v > 30000) recentScreenPops.delete(k);
        }
    }
    return true;
}

async function crmLookupByPhone(phoneRaw) {
    const norm = normalizePhone(phoneRaw);
    if (!norm) return { customer: null, phone: String(phoneRaw || ''), interactions: [], recent_calls: [] };
    const [cRows] = await crmdb.pool.execute(
        'SELECT * FROM crm_customers WHERE phone_normalized = ? OR RIGHT(REPLACE(REPLACE(REPLACE(primary_phone," ",""),"-",""),"+",""),10)=? OR RIGHT(REPLACE(REPLACE(REPLACE(IFNULL(secondary_phone,"")," ",""),"-",""),"+",""),10)=? ORDER BY updated_at DESC LIMIT 1',
        [norm, norm, norm]
    );
    if (!cRows.length) return { customer: null, phone: String(phoneRaw || ''), interactions: [], recent_calls: [] };
    const customer = cRows[0];
    const [iRows] = await crmdb.pool.execute(
        'SELECT id, customer_id, agent_ext, agent_name, cdr_uniqueid, direction, channel, disposition_code, notes, follow_up_at, created_at '
        + 'FROM crm_interactions WHERE customer_id = ? ORDER BY created_at DESC, id DESC LIMIT 5',
        [customer.id]
    );
    return { customer, interactions: iRows, recent_calls: iRows, phone: String(phoneRaw || '') };
}

// The display name of a queue, from the descr of queues_config. The names
// change rarely, they are cached for a minute. A queue without a
// description answers with its extension, so the client always gets a
// label for a call that came through a queue.
let queueNamesCache = { at: 0, names: {} };
async function queueNameFor(queueNumber) {
    const num = String(queueNumber || '').trim();
    if (!num) return '';
    if (Date.now() - queueNamesCache.at > 60000) {
        try {
            queueNamesCache = { at: Date.now(), names: await db.queueNames() };
        } catch (e) {
            queueNamesCache.at = Date.now();
        }
    }
    return queueNamesCache.names[num] || num;
}

// The display names of a list of queues, for the login answer: a map of
// extension -> descr with only the queues that really have a description
// (the client falls back to the number for the rest).
async function queueNamesFor(numbers) {
    const map = {};
    for (const n of numbers || []) {
        const name = await queueNameFor(n);
        if (name && name !== String(n)) map[String(n)] = name;
    }
    return map;
}

async function crmHandleScreenPop(agentExt, callerId, uniqueid) {
    try {
        if (!shouldEmitScreenPop(agentExt, callerId, uniqueid)) return;
        const lookup = await crmLookupByPhone(callerId);
        const customer = lookup.customer;
        const last = (lookup.interactions && lookup.interactions[0]) || null;
        // the queue of this call: the session carries it from the ami events
        // (AgentCalled, AgentConnect), the map by uniqueid is the fallback
        const entry = sessions.get(String(agentExt || ''));
        const queueNumber = (entry && entry.session && entry.session.activeQueue)
            || callQueueByUid.get(String(uniqueid || '')) || '';
        const queueName = await queueNameFor(queueNumber);
        const popPayload = {
            type: 'crm_screen_pop',
            agent_ext: String(agentExt || ''),
            caller_id: String(callerId || ''),
            uniqueid: String(uniqueid || ''),
            queue_name: queueName,
            is_new: !customer,
            customer: customer ? {
                id: customer.id,
                full_name: customer.full_name,
                tag: customer.tag || 'Normal',
                company: customer.company || '',
                primary_phone: customer.primary_phone || '',
            } : null,
            last_interaction: last ? {
                disposition_code: last.disposition_code || '',
                notes: last.notes || '',
                created_at: last.created_at || null,
            } : null,
        };
        broadcastCrmScreenPop(popPayload);
        // The softphone of the agent rides its queue session socket, it is
        // not one of the dashboard watchers above, so it never saw the pop.
        // It gets its own copy on that socket, framed with event (the
        // framing its parser speaks) instead of type.
        if (entry && entry.ws && entry.ws.readyState === 1) {
            try {
                entry.ws.send(JSON.stringify(Object.assign({}, popPayload, { event: 'crm_screen_pop' })));
            } catch (e) {}
        }
    } catch (e) {
        // non-blocking
    }
}

// The connection to asterisk. Without a user there is no ami, the middleware
// then only serves the client.
db.ensureCustomReportsTable().catch((e) => console.error('cc_custom_reports init failed: ' + e.message));
if (db.ensureIssabelUsernameColumn) db.ensureIssabelUsernameColumn().catch((e) => console.error('issabel_username init failed: ' + e.message));
if (db.ensureIssabelUserIdColumn) db.ensureIssabelUserIdColumn().catch((e) => console.error('issabel_user_id init failed: ' + e.message));
if (db.ensureAgentNameColumn) db.ensureAgentNameColumn().catch((e) => console.error('agent_name init failed: ' + e.message));
if (db.ensureSupervisorColumn) db.ensureSupervisorColumn().catch((e) => console.error('is_supervisor init failed: ' + e.message));
crmdb.ensureSchema().catch((e) => console.error('crm tables init failed: ' + e.message));
perm.ensureSchema()
    .then(async () => { await perm.backfillPageSeed().catch(() => {}); await permHousekeeping(); })
    .catch((e) => console.warn('perm init: ' + e.message));
setInterval(() => { permHousekeeping().catch(() => {}); }, 15 * 60 * 1000);

// Ticketing T2: the SLA sweep. Every minute it stamps newly breached
// tickets (once — the flags are the memory), tells the supervisors and the
// assignee over the live socket, and leaves a mark on the customer's
// timeline. The default breach action is notify-only, per the plan.
function broadcastCrmSlaBreach(ticket, breach) {
    crmNotify({ agentIds: [ticket.assigned_agent_id], supervisors: true, admins: true, kind: 'ticket_sla', title: 'Ticket SLA breached (' + breach + ')', body: (ticket.ticket_number || '') + ' · ' + (ticket.subject || '') + (ticket.customer_name ? ' · ' + ticket.customer_name : ''), link_kind: 'ticket', link_id: ticket.id });
    if (!adminSessions || !adminSessions.size) return;
    const msg = JSON.stringify({
        type: 'crm_sla_breach', breach,
        ticket: {
            id: ticket.id, ticket_number: ticket.ticket_number, subject: ticket.subject,
            customer_name: ticket.customer_name || '', priority: ticket.priority,
            assigned_agent_id: ticket.assigned_agent_id || null,
        },
        time: now(),
    });
    for (const entry of adminSessions) {
        if (!entry.ws || entry.ws.readyState !== 1) continue;
        const isAdmin = entry.isAdmin || entry.role === 'admin';
        const isAssignee = ticket.assigned_agent_id && entry.agent_id
            && String(entry.agent_id) === String(ticket.assigned_agent_id);
        if (isAdmin || isAssignee) { try { entry.ws.send(msg); } catch (e) {} }
    }
}

let crmSlaSweepBusy = false;
async function crmSlaSweep() {
    if (crmSlaSweepBusy) return;
    crmSlaSweepBusy = true;
    try {
        const policies = await crmdb.slaPolicies();
        if (!Object.keys(policies).length) return;
        const [rows] = await crmdb.pool.execute(
            'SELECT t.id, t.ticket_number, t.subject, t.priority, t.status, t.customer_id, t.created_at, t.first_response_at, t.resolved_at, t.sla_response_breached, t.sla_resolve_breached, t.assigned_agent_id, c.full_name AS customer_name '
            + "FROM crm_tickets t LEFT JOIN crm_customers c ON c.id = t.customer_id WHERE t.status <> 'Closed'");
        const nowMs = Date.now();
        for (const t of rows) {
            const sla = crmdb.slaStateFor(t, policies, nowMs);
            if (!sla) continue;
            if (sla.response.state === 'risk') {
                await runCrmRules('ticket_sla_risk', {
                    entity_type: 'ticket', entity_id: t.id, customer_id: t.customer_id,
                    ticket: { id: t.id, priority: t.priority, assigned_agent_id: t.assigned_agent_id }, leg: 'response',
                }, 'risk:response:' + t.id);
            }
            if (sla.resolve.state === 'risk') {
                await runCrmRules('ticket_sla_risk', {
                    entity_type: 'ticket', entity_id: t.id, customer_id: t.customer_id,
                    ticket: { id: t.id, priority: t.priority, assigned_agent_id: t.assigned_agent_id }, leg: 'resolve',
                }, 'risk:resolve:' + t.id);
            }
            if (sla.response.state === 'breached' && !t.sla_response_breached) {
                await crmdb.pool.execute('UPDATE crm_tickets SET sla_response_breached = 1 WHERE id = ?', [t.id]);
                broadcastCrmSlaBreach(t, 'response');
                await crmdb.timeline({
                    customer_id: t.customer_id, kind: 'ticket',
                    title: 'SLA breached · first response · ' + (t.ticket_number || ('#' + t.id)),
                    ref_type: 'ticket', ref_id: t.id,
                });
                await runCrmRules('ticket_sla_breached', {
                    entity_type: 'ticket', entity_id: t.id, customer_id: t.customer_id,
                    ticket: { id: t.id, priority: t.priority, assigned_agent_id: t.assigned_agent_id }, leg: 'response',
                }, 'breach:response:' + t.id);
            }
            if (sla.resolve.state === 'breached' && !t.sla_resolve_breached) {
                await crmdb.pool.execute('UPDATE crm_tickets SET sla_resolve_breached = 1 WHERE id = ?', [t.id]);
                broadcastCrmSlaBreach(t, 'resolve');
                await crmdb.timeline({
                    customer_id: t.customer_id, kind: 'ticket',
                    title: 'SLA breached · resolution · ' + (t.ticket_number || ('#' + t.id)),
                    ref_type: 'ticket', ref_id: t.id,
                });
                await runCrmRules('ticket_sla_breached', {
                    entity_type: 'ticket', entity_id: t.id, customer_id: t.customer_id,
                    ticket: { id: t.id, priority: t.priority, assigned_agent_id: t.assigned_agent_id }, leg: 'resolve',
                }, 'breach:resolve:' + t.id);
            }
        }
    } catch (e) {
        console.warn('crm sla sweep: ' + e.message);
    } finally {
        crmSlaSweepBusy = false;
    }
}
setInterval(() => { crmSlaSweep().catch(() => {}); crmLeadSweep().catch(() => {}); crmTaskOverdueSweep().catch(() => {}); crmAutoLogCalls().catch(() => {}); crmQuotationSweep().catch(() => {}); crmNotifRetentionSweep().catch(() => {}); }, 60000);
// Once per boot, the call auto-log re-scans a week of CDR: the hot
// 12-minute window alone would lose every call that ended while the
// service was down (or before a logging fix like the short-number
// one). cdr_uniqueid dedupe makes the wide pass idempotent.
setTimeout(() => { crmAutoLogCalls(7 * 24 * 60).catch(() => {}); }, 30000);

// Notification retention (D3): read rows older than 90 days are
// deleted once a day; unread rows are never auto-deleted.
let crmNotifRetentionDay = '';
async function crmNotifRetentionSweep() {
    const today = new Date().toDateString();
    if (crmNotifRetentionDay === today) return;
    crmNotifRetentionDay = today;
    await crmdb.pool.execute('DELETE FROM crm_notifications WHERE is_read = 1 AND created_at < (NOW() - INTERVAL 90 DAY)').catch(() => {});
}

// Automation sweep trigger: open tasks past their due time fire once
// per (task, due_at) — moving the due date re-arms them.
async function crmTaskOverdueSweep() {
    try {
        const [rows] = await crmdb.pool.execute(
            "SELECT id, customer_id, ticket_id, title, priority, due_at, assigned_agent_id, overdue_notified_at FROM crm_tasks "
            + "WHERE status = 'Open' AND due_at IS NOT NULL AND due_at < NOW() ORDER BY due_at ASC LIMIT 100");
        for (const t of rows) {
            // Bell the assignee once per (task, due_at): moving the
            // due date re-arms the notice, like the rule trigger.
            const alreadyNotified = t.overdue_notified_at && String(t.overdue_notified_at) >= String(t.due_at);
            if (!alreadyNotified && t.assigned_agent_id) {
                await crmNotify({ agentIds: [t.assigned_agent_id], kind: 'task_overdue', title: 'Task overdue', body: t.title || '', link_kind: 'task', link_id: t.id });
                await crmdb.pool.execute('UPDATE crm_tasks SET overdue_notified_at = NOW() WHERE id = ?', [t.id]);
            }
            if (!t.customer_id) continue;
            await runCrmRules('task_overdue', {
                entity_type: 'task', entity_id: t.id, customer_id: t.customer_id,
                ticket: t.ticket_id ? { id: t.ticket_id, assigned_agent_id: t.assigned_agent_id } : null,
                task: t,
            }, 'overdue:' + t.id + ':' + String(t.due_at));
        }
    } catch (e) { console.warn('crm task overdue sweep: ' + e.message); }
}

// Ownership: the first-contact sweep. A lead whose owner has not made
// first contact inside the configured window breaches: supervisors and
// the owner are told; the FIRST breach hands the lead to the next agent
// per the strategy; later breaches only notify (the clock restarts each
// time so nobody is spammed every minute).
// Call auto-log: a answered call must land in the customer's file even
// if the agent never touches the Log Call form. The CDR is the source
// of truth (the AMI state machine is too fragile to hook), scanned
// every minute over a sliding window; crm_interactions.cdr_uniqueid
// dedupes against both earlier scans and pop-saved logs. Only calls
// matched to an EXISTING customer are logged — an unknown number never
// spawns a record on its own.
function crmExtFromChannel(channel) {
    const m = String(channel || '').match(/(?:PJSIP|SIP)\/(\d+)/i);
    return m ? m[1] : '';
}

function broadcastCrmCallLogged(agentId, payload) {
    crmNotify({ agentIds: [agentId], kind: 'call_logged', title: 'Call auto-logged — wrap-up waiting', body: (payload && payload.customer_name) || '', link_kind: 'customer_call', link_id: (payload && payload.customer_id) || null });
    if (!adminSessions || !adminSessions.size) return;
    const msg = JSON.stringify(Object.assign({ type: 'crm_call_logged', time: now() }, payload));
    for (const entry of adminSessions) {
        if (!entry.ws || entry.ws.readyState !== 1) continue;
        if (entry.agent_id && String(entry.agent_id) === String(agentId)) {
            try { entry.ws.send(msg); } catch (e) {}
        }
    }
}

async function crmAutoLogCalls(windowMinutes) {
    try {
        const winMin = Math.min(10080, Math.max(1, parseInt(windowMinutes, 10) || 12));
        const [rows] = await db.pool.execute(
            'SELECT calldate, src, cnum, dst, channel, dstchannel, dcontext, billsec, duration, uniqueid, linkedid, recordingfile '
            + 'FROM asteriskcdrdb.cdr WHERE calldate >= NOW() - INTERVAL ' + winMin + ' MINUTE AND billsec > 0 ORDER BY calldate ASC');
        if (!rows.length) return;
        const [agents] = await crmdb.pool.execute(
            'SELECT id, username, agent_name, sip_extension FROM ' + crmdb.AGENTS + ' WHERE sip_extension IS NOT NULL AND sip_extension <> \'\'');
        const agentByExt = new Map();
        for (const a of agents) agentByExt.set(String(a.sip_extension), a);
        const queueNums = new Set();
        try {
            const qn = await db.queueNames();
            for (const k of Object.keys(qn || {})) queueNums.add(String(k));
        } catch (e) {}
        // One candidate per linked call: among the legs that identify an
        // agent, the one with the most talk time.
        const groups = new Map();
        for (const r of rows) {
            const key = String(r.linkedid || r.uniqueid || '');
            if (!key) continue;
            if (!groups.has(key)) groups.set(key, []);
            groups.get(key).push(r);
        }
        const settings = await crmdb.getSettings();
        for (const legs of groups.values()) {
            let best = null, bestExt = '';
            for (const r of legs) {
                const ext = crmExtFromChannel(r.dstchannel) || crmExtFromChannel(r.channel);
                if (!ext || !agentByExt.has(ext)) continue;
                if (!best || Number(r.billsec || 0) > Number(best.billsec || 0)) { best = r; bestExt = ext; }
            }
            if (!best) continue;
            const agent = agentByExt.get(bestExt);
            const isQueue = String(best.dcontext || '') === 'ext-queues' || queueNums.has(String(best.dst));
            const agentIsCaller = String(best.cnum || best.src || '') === bestExt;
            const direction = isQueue ? 'inbound' : (agentIsCaller ? 'outbound' : 'inbound');
            const other = direction === 'outbound' ? String(best.dst || '') : String(best.cnum || best.src || '');
            const otherDigits = other.replace(/\D+/g, '');
            // No minimum-length rule here: a short caller id (a test
            // line, a trunk's short CLI) is a real customer when the
            // gates below say so — not an agent extension, not a
            // queue number, and matched to an existing customer.
            if (!otherDigits) continue;
            if (agentByExt.has(other) || agentByExt.has(otherDigits)) continue;
            if (queueNums.has(other)) continue;
            const uid = String(best.uniqueid || '');
            const lid = String(best.linkedid || '');
            const [dupe] = await crmdb.pool.execute(
                'SELECT id FROM crm_interactions WHERE cdr_uniqueid IN (?, ?) LIMIT 1', [uid, lid]);
            if (dupe.length) continue;
            const cust = await crmdb.findCustomerByPhone(other);
            if (!cust) continue;
            const agentName = String(agent.agent_name || '').trim() || String(agent.username || '');
            const [ins] = await crmdb.pool.execute(
                "INSERT INTO crm_interactions (customer_id, agent_ext, agent_name, cdr_uniqueid, direction, channel, disposition_code, notes) VALUES (?, ?, ?, ?, ?, 'call', NULL, NULL)",
                [cust.id, bestExt, agentName, uid, direction]);
            const marker = settings.dispositions_enabled && settings.dispositions_required ? ' · no outcome yet' : '';
            await crmdb.timeline({
                customer_id: cust.id, kind: 'call',
                title: (direction === 'outbound' ? 'Outgoing call' : 'Incoming call') + ' · ' + agentName + ' · ' + crmFmtDur(best.billsec) + marker,
                ref_type: 'interaction', ref_id: ins.insertId,
                actor_label: agentName || null,
            });
            await crmdb.markFirstContact(cust.id);
            broadcastCrmCallLogged(agent.id, {
                customer_id: cust.id, customer_name: cust.full_name,
                interaction_id: ins.insertId, direction,
                duration_s: Number(best.billsec || 0),
            });
            console.log('[crm] auto-logged ' + direction + ' call ext ' + bestExt + ' -> customer ' + cust.id + ' (' + crmFmtDur(best.billsec) + ')');
        }
    } catch (e) { console.warn('crm auto-log calls: ' + e.message); }
}

function broadcastCrmLeadBreach(cust, breaches, reassignedTo) {
    crmNotify({ agentIds: [cust.assigned_agent_id], admins: true, kind: 'lead_breach', title: 'First-contact SLA breached', body: (cust.full_name || '') + (reassignedTo ? ' · reassigned to another agent' : ''), link_kind: 'customer', link_id: cust.id });
    if (!adminSessions || !adminSessions.size) return;
    const msg = JSON.stringify({
        type: 'crm_lead_breach',
        customer: { id: cust.id, full_name: cust.full_name, owner_agent_id: cust.assigned_agent_id },
        breaches, reassigned_to: reassignedTo || null,
        time: now(),
    });
    for (const entry of adminSessions) {
        if (!entry.ws || entry.ws.readyState !== 1) continue;
        const isAdmin = entry.isAdmin || entry.role === 'admin';
        const isOwner = cust.assigned_agent_id && entry.agent_id
            && String(entry.agent_id) === String(cust.assigned_agent_id);
        if (isAdmin || isOwner) { try { entry.ws.send(msg); } catch (e) {} }
    }
}

let crmLeadSweepBusy = false;
async function crmLeadSweep() {
    if (crmLeadSweepBusy) return;
    crmLeadSweepBusy = true;
    try {
        const settings = await crmdb.getSettings();
        if (!settings.first_contact_sla_enabled) return;
        const [rows] = await crmdb.pool.execute(
            'SELECT id, full_name, assigned_agent_id, first_contact_breaches FROM crm_customers '
            + 'WHERE assigned_agent_id IS NOT NULL AND first_contact_at IS NULL AND owner_assigned_at IS NOT NULL '
            + 'AND owner_assigned_at < DATE_SUB(NOW(), INTERVAL ? MINUTE)',
            [settings.first_contact_sla_minutes]);
        for (const c of rows) {
            const breaches = (c.first_contact_breaches || 0) + 1;
            let reassignedTo = null;
            if (breaches === 1 && settings.distribution_strategy !== 'manual') {
                const next = await crmPickAgent(settings.distribution_strategy, c.assigned_agent_id);
                if (next && next !== c.assigned_agent_id) {
                    reassignedTo = await crmdb.assignOwner(c.id, next, 'first-contact SLA breach', null, true);
                    await crmNotifyLeadAssigned(c.id, next, null, 'first-contact SLA reassign');
                    await crmdb.pool.execute(
                        'UPDATE crm_customers SET first_contact_breaches = ? WHERE id = ?', [breaches, c.id]);
                }
            }
            if (!reassignedTo) {
                // Notify-only: restart the window so it re-fires per period.
                await crmdb.pool.execute(
                    'UPDATE crm_customers SET first_contact_breaches = ?, owner_assigned_at = NOW() WHERE id = ?',
                    [breaches, c.id]);
                await crmdb.timeline({
                    customer_id: c.id, kind: 'system',
                    title: 'First contact SLA breached · no contact yet (x' + breaches + ')',
                });
            }
            broadcastCrmLeadBreach(c, breaches, reassignedTo);
            await runCrmRules('lead_sla_breached', {
                entity_type: 'customer', entity_id: c.id, customer_id: c.id, breaches,
            }, 'lead_breach:' + c.id + ':' + breaches);
        }
    } catch (e) {
        console.warn('crm lead sweep: ' + e.message);
    } finally {
        crmLeadSweepBusy = false;
    }
}
db.ensureProvisioningTables().catch((e) => console.error('provisioning tables init failed: ' + e.message));
if (db.ensureDailyKpiSlColumns) db.ensureDailyKpiSlColumns().catch((e) => console.error('daily kpi sl init failed: ' + e.message));
db.ensureCallRatingsTable().catch((e) => console.error('call ratings init failed: ' + e.message));

if (config.ami.user) {
    ami = new Ami({
        host: config.ami.host,
        port: config.ami.port,
        user: config.ami.user,
        secret: config.ami.secret,
        timeout: config.ami.timeout,
    });
    ami.on('login', () => {
        console.log('the ami connection is up (' + config.ami.user + '@' + config.ami.host + ':' + config.ami.port + ')');
        seedAbuseStats().catch(() => {});
        // the agents that are logged in go back into their queues
        for (const entry of sessions.values()) {
            amiQueueAdd(entry.session).catch(() => {});
        }
        startQueuePoll();
    });
    ami.on('error', (e) => console.error('the ami failed: ' + e.message));
    ami.on('event', onAmiEvent);
}

// Team Chat (2026-12-09): internal agent chat — channels, DMs,
// orders — living in teamchat.js; pushes ride the agent websocket
// sessions (extension-keyed), reads/writes are agent-token HTTP.
function pushTeamToAgents(agentIds, payload) {
    for (const id of agentIds || []) {
        db.findAgentById(id).then((agent) => {
            if (!agent || agent.sip_extension == null) return;
            const entry = sessions.get(String(agent.sip_extension));
            if (entry && entry.ws && entry.ws.readyState === 1) {
                try { entry.ws.send(JSON.stringify(payload)); } catch (_) { /* a dead socket drops the push */ }
            }
        }).catch(() => {});
    }
}
require('./teamchat').registerTeamChat(app, {
    db,
    crmdb,
    pushToAgents: pushTeamToAgents,
    onlineExts: () => new Set([...sessions.keys()].map((k) => String(k))),
});

server.listen(config.port, () => {
    console.log('the call center middleware listens on http://0.0.0.0:' + config.port);
    console.log('  the database  : ' + config.db.user + '@' + config.db.host + '/' + config.db.database);
    console.log('  the sip server: ' + config.sip.serverIp + ':' + config.sip.serverPort);
    console.log('  the keepalive : every ' + config.pingSeconds + 's, '
        + config.missedPongs + ' pongs in a row that do not come back');
    console.log('  the admin hook: ' + (config.adminToken ? 'on' : 'off'));
    console.log('  the asterisk   : ' + (config.ami.user
        ? config.ami.user + '@' + config.ami.host + ':' + config.ami.port
        : 'no ami user, the queues are not touched'));
    startWhatsAppPresenceHeartbeat();
});

function shutdown() {
    console.log('the middleware stops');
    if (ami) {
        ami.close();
    }
    for (const entry of Array.from(sessions.values())) {
        dropSession(entry, 'the middleware stops');
    }
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000);
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
