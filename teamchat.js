'use strict';

// Team Chat (2026-12-09, the owner's design): an internal chat
// between agents, phonebar-first. Named channels (e.g. the orders
// channel for a queue whose agents sit in two locations), 1:1 DMs,
// @mentions, and order cards an agent posts (optionally assigned to a
// specific agent) that ANY channel member can mark done.
//
// Owner's locked decisions (2026-12-09):
//   - Channels are created by SUPERVISORS only.
//   - Membership is combined: named agents AND whole queues (a queue
//     brings its agents with it; queue membership follows
//     cc_agent_queues live, nobody edits the channel when the queue
//     changes).
//   - ANY member of the channel can close an order.
//   - Phase 1 is text only.
// Company switch: crm_settings.team_chat_enabled (default on) — off
// hides the phonebar icon and refuses traffic, same pattern as the
// phonebar WhatsApp switch.
//
// Tables live in the middleware DB (db.pool), next to cc_agents.
// Routes mount under /api/crm/team/* so the CRM agent-token auth
// middleware applies unchanged.

let schemaReady = null;

function registerTeamChat(app, deps) {
  const { db, crmdb, pushToAgents, onlineExts } = deps;
  const pool = db.pool;

  function ensureSchema() {
    if (!schemaReady) {
      schemaReady = (async () => {
        await pool.execute(`CREATE TABLE IF NOT EXISTS team_channels (
          id INT AUTO_INCREMENT PRIMARY KEY,
          name VARCHAR(120) NOT NULL,
          kind VARCHAR(8) NOT NULL DEFAULT 'group',
          created_by INT NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          archived_at DATETIME NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
        await pool.execute(`CREATE TABLE IF NOT EXISTS team_channel_agents (
          channel_id INT NOT NULL, agent_id INT NOT NULL,
          PRIMARY KEY (channel_id, agent_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
        await pool.execute(`CREATE TABLE IF NOT EXISTS team_channel_queues (
          channel_id INT NOT NULL, queue_number VARCHAR(32) NOT NULL,
          PRIMARY KEY (channel_id, queue_number)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
        await pool.execute(`CREATE TABLE IF NOT EXISTS team_messages (
          id INT AUTO_INCREMENT PRIMARY KEY,
          channel_id INT NOT NULL,
          sender_agent_id INT NOT NULL,
          body TEXT NOT NULL,
          kind VARCHAR(8) NOT NULL DEFAULT 'msg',
          assignee_agent_id INT NULL,
          mentions TEXT NULL,
          order_status VARCHAR(8) NULL,
          order_closed_by INT NULL,
          order_closed_at DATETIME NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_team_msg_channel (channel_id, id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
        await pool.execute(`CREATE TABLE IF NOT EXISTS team_reads (
          agent_id INT NOT NULL, channel_id INT NOT NULL, last_read_id INT NOT NULL DEFAULT 0,
          PRIMARY KEY (agent_id, channel_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
      })().catch((e) => { schemaReady = null; throw e; });
    }
    return schemaReady;
  }

  async function enabled() {
    const s = await crmdb.getSettings().catch(() => null);
    return !s || s.team_chat_enabled == null ? true : !!Number(s.team_chat_enabled);
  }

  function agentIdOf(req) {
    return req.crmAuth && req.crmAuth.agent_id ? Number(req.crmAuth.agent_id) : 0;
  }
  function supervisorDenied(req) {
    return !!(req.crmAuth && req.crmAuth.role === 'agent' && !req.crmAuth.is_supervisor);
  }

  // ---- membership -------------------------------------------------
  // Direct agents + every agent sitting in a linked queue.
  async function memberIds(channelId) {
    const [direct] = await pool.execute(
      'SELECT agent_id FROM team_channel_agents WHERE channel_id = ?', [channelId]);
    const [viaQueue] = await pool.execute(
      `SELECT DISTINCT aq.agent_id FROM cc_agent_queues aq
         JOIN team_channel_queues tq ON tq.queue_number = aq.queue_number
        WHERE tq.channel_id = ?`, [channelId]);
    const set = new Set(direct.map((r) => Number(r.agent_id)));
    for (const r of viaQueue) set.add(Number(r.agent_id));
    return set;
  }

  async function channelRow(id) {
    const [rows] = await pool.execute(
      'SELECT id, name, kind, created_by, created_at, archived_at FROM team_channels WHERE id = ?', [id]);
    return rows.length ? rows[0] : null;
  }

  async function agentDirectory() {
    const all = await db.allAgents();
    const online = onlineExts ? onlineExts() : new Set();
    return all.filter((a) => a.active).map((a) => ({
      id: a.id,
      name: a.agent_name || a.username,
      username: a.username,
      ext: a.sip_extension != null ? String(a.sip_extension) : '',
      online: a.sip_extension != null && online.has(String(a.sip_extension)),
      queues: a.queues || [],
    }));
  }

  function shapeMessage(r, nameById) {
    let mentions = [];
    try { mentions = r.mentions ? JSON.parse(r.mentions) : []; } catch (_) { mentions = []; }
    return {
      id: Number(r.id),
      channel_id: Number(r.channel_id),
      sender_agent_id: Number(r.sender_agent_id),
      sender_name: nameById.get(Number(r.sender_agent_id)) || ('agent ' + r.sender_agent_id),
      body: r.body,
      kind: r.kind || 'msg',
      assignee_agent_id: r.assignee_agent_id != null ? Number(r.assignee_agent_id) : null,
      assignee_name: r.assignee_agent_id != null ? (nameById.get(Number(r.assignee_agent_id)) || null) : null,
      mentions,
      order_status: r.order_status || null,
      order_closed_by: r.order_closed_by != null ? Number(r.order_closed_by) : null,
      order_closed_by_name: r.order_closed_by != null ? (nameById.get(Number(r.order_closed_by)) || null) : null,
      order_closed_at: r.order_closed_at || null,
      created_at: r.created_at,
    };
  }

  async function unreadFor(agentId, channelId) {
    const [[r]] = await pool.execute(
      `SELECT COUNT(*) AS c FROM team_messages m
         LEFT JOIN team_reads rd ON rd.agent_id = ? AND rd.channel_id = m.channel_id
        WHERE m.channel_id = ? AND m.id > COALESCE(rd.last_read_id, 0) AND m.sender_agent_id <> ?`,
      [agentId, channelId, agentId]);
    return Number(r.c || 0);
  }

  async function myChannels(agentId, dir) {
    const nameById = new Map(dir.map((a) => [a.id, a.name]));
    const [groups] = await pool.execute(
      `SELECT DISTINCT c.id, c.name, c.kind, c.created_by, c.created_at
         FROM team_channels c
         LEFT JOIN team_channel_agents ca ON ca.channel_id = c.id AND ca.agent_id = ?
         LEFT JOIN team_channel_queues cq ON cq.channel_id = c.id
         LEFT JOIN cc_agent_queues aq ON aq.queue_number = cq.queue_number AND aq.agent_id = ?
        WHERE c.archived_at IS NULL AND c.kind = 'group' AND (ca.agent_id IS NOT NULL OR aq.agent_id IS NOT NULL)
        ORDER BY c.id`, [agentId, agentId]);
    const [dms] = await pool.execute(
      `SELECT c.id, c.name, c.kind, c.created_by, c.created_at
         FROM team_channels c
         JOIN team_channel_agents ca ON ca.channel_id = c.id AND ca.agent_id = ?
        WHERE c.archived_at IS NULL AND c.kind = 'dm'
        ORDER BY c.id`, [agentId]);
    const out = [];
    for (const c of [...groups, ...dms]) {
      const members = await memberIds(c.id);
      const [[last]] = await pool.execute(
        'SELECT id, body, sender_agent_id, created_at FROM team_messages WHERE channel_id = ? ORDER BY id DESC LIMIT 1',
        [c.id]);
      const unread = await unreadFor(agentId, c.id);
      let dmPeer = null;
      if (c.kind === 'dm') {
        const peerId = [...members].find((m) => m !== agentId);
        dmPeer = peerId != null ? { id: peerId, name: nameById.get(peerId) || ('agent ' + peerId) } : null;
      }
      out.push({
        id: Number(c.id),
        kind: c.kind,
        name: c.kind === 'dm' ? (dmPeer ? dmPeer.name : 'Direct') : c.name,
        member_count: members.size,
        dm_peer: dmPeer,
        unread,
        last: last ? {
          id: Number(last.id), body: String(last.body || '').slice(0, 90),
          sender_agent_id: Number(last.sender_agent_id),
          sender_name: nameById.get(Number(last.sender_agent_id)) || '',
          created_at: last.created_at,
        } : null,
      });
    }
    // Conversations with recent activity first, quiet ones by id.
    out.sort((a, b) => ((b.last ? b.last.id : 0) - (a.last ? a.last.id : 0)) || (a.id - b.id));
    return out;
  }

  async function pushMessage(message, channel, exceptAgentId) {
    const members = await memberIds(channel.id);
    const dir = await agentDirectory().catch(() => []);
    for (const mid of members) {
      if (mid === exceptAgentId) continue;
      const personal = channel.kind === 'dm'
        || (message.assignee_agent_id != null && message.assignee_agent_id === mid)
        || (Array.isArray(message.mentions) && message.mentions.includes(mid));
      const chans = await myChannels(mid, dir).catch(() => []);
      const total = chans.reduce((s, c) => s + (c.unread || 0), 0);
      pushToAgents([mid], {
        event: 'team_update', kind: 'message', personal,
        channel_id: channel.id, message, unread_total: total,
      });
    }
  }

  // ---- routes ------------------------------------------------------
  const base = '/api/crm/team';

  app.get(base + '/bootstrap', async (req, res) => {
    try {
      const me = agentIdOf(req);
      if (!me) return res.status(403).json({ ok: false, error: 'agents_only' });
      if (!(await enabled())) return res.json({ ok: true, enabled: false });
      await ensureSchema();
      const dir = await agentDirectory();
      const channels = await myChannels(me, dir);
      const queueNames = await db.queueNames().catch(() => ({}));
      const queueNumbers = await db.allAgentQueues().catch(() => []);
      const meRow = dir.find((a) => a.id === me);
      return res.json({
        ok: true, enabled: true,
        me: { id: me, name: meRow ? meRow.name : '', is_supervisor: !!req.crmAuth.is_supervisor },
        channels,
        agents: dir,
        queues: queueNumbers.map((n) => ({ number: String(n), name: queueNames[String(n)] || '' })),
        unread_total: channels.reduce((s, c) => s + (c.unread || 0), 0),
      });
    } catch (e) {
      console.error('team bootstrap failed:', e.message);
      return res.status(500).json({ ok: false, error: String(e.message || e) });
    }
  });

  app.get(base + '/channels/:id/messages', async (req, res) => {
    try {
      const me = agentIdOf(req);
      if (!me) return res.status(403).json({ ok: false, error: 'agents_only' });
      if (!(await enabled())) return res.status(403).json({ ok: false, error: 'team_disabled' });
      await ensureSchema();
      const cid = parseInt(req.params.id, 10);
      const ch = await channelRow(cid);
      if (!ch || ch.archived_at) return res.status(404).json({ ok: false, error: 'channel_not_found' });
      const members = await memberIds(cid);
      if (!members.has(me)) return res.status(403).json({ ok: false, error: 'not_a_member' });
      const before = parseInt(req.query.before_id, 10) || 0;
      const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 100));
      const dir = await agentDirectory();
      const nameById = new Map(dir.map((a) => [a.id, a.name]));
      const [rows] = before
        ? await pool.execute('SELECT * FROM team_messages WHERE channel_id = ? AND id < ? ORDER BY id DESC LIMIT ?', [cid, before, limit])
        : await pool.execute('SELECT * FROM team_messages WHERE channel_id = ? ORDER BY id DESC LIMIT ?', [cid, limit]);
      const direct = await pool.execute('SELECT agent_id FROM team_channel_agents WHERE channel_id = ?', [cid]);
      const queues = await pool.execute('SELECT queue_number FROM team_channel_queues WHERE channel_id = ?', [cid]);
      return res.json({
        ok: true,
        channel: {
          id: Number(ch.id), name: ch.name, kind: ch.kind, created_by: ch.created_by,
          member_ids: [...members],
          direct_agent_ids: direct[0].map((r) => Number(r.agent_id)),
          queue_numbers: queues[0].map((r) => String(r.queue_number)),
        },
        messages: rows.reverse().map((r) => shapeMessage(r, nameById)),
      });
    } catch (e) {
      return res.status(500).json({ ok: false, error: String(e.message || e) });
    }
  });

  app.post(base + '/channels/:id/messages', async (req, res) => {
    try {
      const me = agentIdOf(req);
      if (!me) return res.status(403).json({ ok: false, error: 'agents_only' });
      if (!(await enabled())) return res.status(403).json({ ok: false, error: 'team_disabled' });
      await ensureSchema();
      const cid = parseInt(req.params.id, 10);
      const ch = await channelRow(cid);
      if (!ch || ch.archived_at) return res.status(404).json({ ok: false, error: 'channel_not_found' });
      const members = await memberIds(cid);
      if (!members.has(me)) return res.status(403).json({ ok: false, error: 'not_a_member' });
      const body = String((req.body || {}).body || '').trim().slice(0, 4000);
      if (!body) return res.status(400).json({ ok: false, error: 'empty_message' });
      const isOrder = !!(req.body || {}).is_order && ch.kind === 'group';
      let assignee = (req.body || {}).assignee_agent_id != null ? Number((req.body || {}).assignee_agent_id) : null;
      if (assignee != null && !members.has(assignee)) assignee = null;
      if (!isOrder) assignee = null;
      // Mentions: @username or @first-name of a channel member.
      const dir = await agentDirectory();
      const nameById = new Map(dir.map((a) => [a.id, a.name]));
      const mentions = [];
      for (const mid of members) {
        if (mid === me) continue;
        const a = dir.find((x) => x.id === mid);
        if (!a) continue;
        const first = String(a.name || '').split(/\s+/)[0];
        if (body.includes('@' + a.username) || (first && body.includes('@' + first))) mentions.push(mid);
      }
      const [ins] = await pool.execute(
        `INSERT INTO team_messages (channel_id, sender_agent_id, body, kind, assignee_agent_id, mentions, order_status)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [cid, me, body, isOrder ? 'order' : 'msg', assignee, JSON.stringify(mentions), isOrder ? 'open' : null]);
      const [rows] = await pool.execute('SELECT * FROM team_messages WHERE id = ?', [ins.insertId]);
      const message = shapeMessage(rows[0], nameById);
      // The sender has read up to his own message.
      await pool.execute(
        'INSERT INTO team_reads (agent_id, channel_id, last_read_id) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE last_read_id = GREATEST(last_read_id, VALUES(last_read_id))',
        [me, cid, message.id]);
      pushMessage(message, ch, me).catch((e) => console.error('team push failed:', e.message));
      return res.json({ ok: true, message });
    } catch (e) {
      return res.status(500).json({ ok: false, error: String(e.message || e) });
    }
  });

  app.post(base + '/messages/:id/order', async (req, res) => {
    try {
      const me = agentIdOf(req);
      if (!me) return res.status(403).json({ ok: false, error: 'agents_only' });
      if (!(await enabled())) return res.status(403).json({ ok: false, error: 'team_disabled' });
      await ensureSchema();
      const mid = parseInt(req.params.id, 10);
      const action = String((req.body || {}).action || '');
      if (action !== 'close' && action !== 'reopen') return res.status(400).json({ ok: false, error: 'bad_action' });
      const [rows] = await pool.execute('SELECT * FROM team_messages WHERE id = ?', [mid]);
      if (!rows.length || rows[0].kind !== 'order') return res.status(404).json({ ok: false, error: 'order_not_found' });
      const members = await memberIds(Number(rows[0].channel_id));
      if (!members.has(me)) return res.status(403).json({ ok: false, error: 'not_a_member' });
      // The owner's rule: ANY channel member may close (or reopen).
      if (action === 'close') {
        await pool.execute(
          "UPDATE team_messages SET order_status = 'done', order_closed_by = ?, order_closed_at = NOW() WHERE id = ?", [me, mid]);
      } else {
        await pool.execute(
          "UPDATE team_messages SET order_status = 'open', order_closed_by = NULL, order_closed_at = NULL WHERE id = ?", [mid]);
      }
      const dir = await agentDirectory();
      const nameById = new Map(dir.map((a) => [a.id, a.name]));
      const [after] = await pool.execute('SELECT * FROM team_messages WHERE id = ?', [mid]);
      const message = shapeMessage(after[0], nameById);
      const ch = await channelRow(Number(rows[0].channel_id));
      for (const m of members) {
        if (m === me) continue;
        pushToAgents([m], { event: 'team_update', kind: 'order', personal: false, channel_id: Number(rows[0].channel_id), message, unread_total: null });
      }
      return res.json({ ok: true, message });
    } catch (e) {
      return res.status(500).json({ ok: false, error: String(e.message || e) });
    }
  });

  app.post(base + '/channels/:id/read', async (req, res) => {
    try {
      const me = agentIdOf(req);
      if (!me) return res.status(403).json({ ok: false, error: 'agents_only' });
      await ensureSchema();
      const cid = parseInt(req.params.id, 10);
      const lastId = parseInt((req.body || {}).last_id, 10) || 0;
      await pool.execute(
        'INSERT INTO team_reads (agent_id, channel_id, last_read_id) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE last_read_id = GREATEST(last_read_id, VALUES(last_read_id))',
        [me, cid, lastId]);
      const dir = await agentDirectory();
      const channels = await myChannels(me, dir).catch(() => []);
      return res.json({ ok: true, unread_total: channels.reduce((s, c) => s + (c.unread || 0), 0) });
    } catch (e) {
      return res.status(500).json({ ok: false, error: String(e.message || e) });
    }
  });

  app.post(base + '/dm', async (req, res) => {
    try {
      const me = agentIdOf(req);
      if (!me) return res.status(403).json({ ok: false, error: 'agents_only' });
      if (!(await enabled())) return res.status(403).json({ ok: false, error: 'team_disabled' });
      await ensureSchema();
      const other = Number((req.body || {}).agent_id);
      if (!other || other === me) return res.status(400).json({ ok: false, error: 'bad_agent' });
      const [found] = await pool.execute(
        `SELECT c.id FROM team_channels c
          WHERE c.kind = 'dm' AND c.archived_at IS NULL
            AND EXISTS (SELECT 1 FROM team_channel_agents WHERE channel_id = c.id AND agent_id = ?)
            AND EXISTS (SELECT 1 FROM team_channel_agents WHERE channel_id = c.id AND agent_id = ?)
          LIMIT 1`, [me, other]);
      if (found.length) return res.json({ ok: true, channel_id: Number(found[0].id) });
      const [ins] = await pool.execute(
        "INSERT INTO team_channels (name, kind, created_by) VALUES ('Direct', 'dm', ?)", [me]);
      const cid = ins.insertId;
      await pool.execute('INSERT INTO team_channel_agents (channel_id, agent_id) VALUES (?, ?), (?, ?)', [cid, me, cid, other]);
      return res.json({ ok: true, channel_id: Number(cid) });
    } catch (e) {
      return res.status(500).json({ ok: false, error: String(e.message || e) });
    }
  });

  // ---- supervisor channel management --------------------------------
  app.post(base + '/channels', async (req, res) => {
    try {
      const me = agentIdOf(req);
      if (!me) return res.status(403).json({ ok: false, error: 'agents_only' });
      if (supervisorDenied(req)) return res.status(403).json({ ok: false, error: 'supervisor_only' });
      if (!(await enabled())) return res.status(403).json({ ok: false, error: 'team_disabled' });
      await ensureSchema();
      const b = req.body || {};
      const name = String(b.name || '').trim().slice(0, 120);
      if (!name) return res.status(400).json({ ok: false, error: 'name_required' });
      const [ins] = await pool.execute(
        "INSERT INTO team_channels (name, kind, created_by) VALUES (?, 'group', ?)", [name, me]);
      const cid = ins.insertId;
      await replaceMembers(cid, b);
      return res.json({ ok: true, channel_id: Number(cid) });
    } catch (e) {
      return res.status(500).json({ ok: false, error: String(e.message || e) });
    }
  });

  app.put(base + '/channels/:id', async (req, res) => {
    try {
      const me = agentIdOf(req);
      if (!me) return res.status(403).json({ ok: false, error: 'agents_only' });
      if (supervisorDenied(req)) return res.status(403).json({ ok: false, error: 'supervisor_only' });
      await ensureSchema();
      const cid = parseInt(req.params.id, 10);
      const ch = await channelRow(cid);
      if (!ch || ch.kind !== 'group' || ch.archived_at) return res.status(404).json({ ok: false, error: 'channel_not_found' });
      const b = req.body || {};
      if (b.name != null && String(b.name).trim()) {
        await pool.execute('UPDATE team_channels SET name = ? WHERE id = ?', [String(b.name).trim().slice(0, 120), cid]);
      }
      if (b.agent_ids !== undefined || b.queue_numbers !== undefined) await replaceMembers(cid, b);
      return res.json({ ok: true });
    } catch (e) {
      return res.status(500).json({ ok: false, error: String(e.message || e) });
    }
  });

  app.delete(base + '/channels/:id', async (req, res) => {
    try {
      const me = agentIdOf(req);
      if (!me) return res.status(403).json({ ok: false, error: 'agents_only' });
      if (supervisorDenied(req)) return res.status(403).json({ ok: false, error: 'supervisor_only' });
      await ensureSchema();
      const cid = parseInt(req.params.id, 10);
      await pool.execute('UPDATE team_channels SET archived_at = NOW() WHERE id = ? AND kind = \'group\'', [cid]);
      return res.json({ ok: true });
    } catch (e) {
      return res.status(500).json({ ok: false, error: String(e.message || e) });
    }
  });

  async function replaceMembers(cid, b) {
    const agentIds = Array.isArray(b.agent_ids) ? b.agent_ids.map((x) => Number(x)).filter((x) => x > 0) : [];
    const queues = Array.isArray(b.queue_numbers) ? b.queue_numbers.map((x) => String(x).trim()).filter(Boolean) : [];
    await pool.execute('DELETE FROM team_channel_agents WHERE channel_id = ?', [cid]);
    await pool.execute('DELETE FROM team_channel_queues WHERE channel_id = ?', [cid]);
    for (const aid of [...new Set(agentIds)]) {
      await pool.execute('INSERT INTO team_channel_agents (channel_id, agent_id) VALUES (?, ?)', [cid, aid]);
    }
    for (const q of [...new Set(queues)]) {
      await pool.execute('INSERT INTO team_channel_queues (channel_id, queue_number) VALUES (?, ?)', [cid, q]);
    }
  }
}

module.exports = { registerTeamChat };
