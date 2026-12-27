
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT || 3000);
const db = new DatabaseSync(path.join(__dirname, 'chat.db'));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    pass_hash TEXT NOT NULL,
    color TEXT NOT NULL DEFAULT '#35e5ff',
    role TEXT NOT NULL DEFAULT 'user',
    muted_until INTEGER NOT NULL DEFAULT 0,
    banned_until INTEGER NOT NULL DEFAULT 0,
    perm_ban INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    color TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    text TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS private_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_user TEXT NOT NULL,
    from_color TEXT NOT NULL,
    to_user TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
`);

function hashPass(pass, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(pass, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPass(pass, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const check = crypto.scryptSync(pass, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  return keyBuf.length === check.length && crypto.timingSafeEqual(keyBuf, check);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 10000) req.destroy();
    });
    req.on('end', () => {
      try { resolve(JSON.parse(body || '{}')); }
      catch { reject(new Error('JSON invalid')); }
    });
    req.on('error', reject);
  });
}

function sendJson(res, code, data) {
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*'
  });
  res.end(JSON.stringify(data));
}

function banMessage(row) {
  if (row.perm_ban) return 'Contul este banat permanent.';
  if (row.banned_until > Date.now()) {
    const mins = Math.ceil((row.banned_until - Date.now()) / 60000);
    return `Cont blocat temporar încă ${mins} min.`;
  }
  return null;
}

function getSessionUser(token) {
  if (!token) return null;
  return db.prepare(`
    SELECT u.id, u.username, u.color, u.role, u.muted_until, u.banned_until, u.perm_ban
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token = ?
  `).get(String(token)) || null;
}
const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  const urlPath = (req.url || '/').split('?')[0];
  if (req.method === 'GET' && (urlPath === '/' || urlPath === '/index.html' || urlPath === '/tv.html')) {
    const fileName = urlPath === '/tv.html' ? 'tv.html' : 'index.html';
    const filePath = path.join(__dirname, fileName);
    if (!fs.existsSync(filePath)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Lipseste fisierul ' + fileName + ' in folderul chatbox.');
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(fs.readFileSync(filePath));
  }

  if (req.method === 'POST' && urlPath === '/api/logout') {
    try {
      const { token } = await readJson(req);
      if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(String(token));
    } catch {}
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === 'POST' && (urlPath === '/api/register' || urlPath === '/api/login')) {
    try {
      const { username, password, color } = await readJson(req);
      const user = String(username || '').trim();
      const pass = String(password || '');

      if (user.length < 3 || user.length > 20 || !/^[a-zA-Z0-9_.-]+$/.test(user)) {
        return sendJson(res, 400, { error: 'Numele trebuie să aibă 3–20 caractere (litere, cifre, _ . -).' });
      }
      if (pass.length < 4) {
        return sendJson(res, 400, { error: 'Parola trebuie să aibă minim 4 caractere.' });
      }

      if (urlPath === '/api/register') {
        const exists = db.prepare('SELECT id FROM users WHERE lower(username) = lower(?)').get(user);
        if (exists) return sendJson(res, 409, { error: 'Numele există deja.' });
        const safeColor = /^#[0-9a-fA-F]{6}$/.test(color || '') ? color : '#35e5ff';
        const total = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
        const role = total === 0 ? 'owner' : 'user';
        db.prepare(
          'INSERT INTO users (username, pass_hash, color, role, created_at) VALUES (?, ?, ?, ?, ?)'
        ).run(user, hashPass(pass), safeColor, role, Date.now());
      }

      const row = db.prepare('SELECT * FROM users WHERE lower(username) = lower(?)').get(user);
      if (!row || !verifyPass(pass, row.pass_hash)) {
        return sendJson(res, 401, { error: 'Nume sau parolă greșite.' });
      }

      const blocked = banMessage(row);
      if (blocked) return sendJson(res, 403, { error: blocked });

      const token = crypto.randomBytes(24).toString('hex');
      db.prepare('INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)').run(token, row.id, Date.now());
      return sendJson(res, 200, { token, username: row.username, color: row.color, role: row.role });
    } catch {
      return sendJson(res, 400, { error: 'Cerere invalidă.' });
    }
  }

  res.writeHead(404);
  res.end('Not found');
});

const wss = new WebSocketServer({ server });
const online = new Map();

function broadcast(payload) {
  const raw = JSON.stringify(payload);
  for (const client of wss.clients) {
    if (client.readyState === 1) client.send(raw);
  }
}

function sendSys(ws, text) {
  if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'sys', text, created_at: Date.now() }));
}

function sendUsers() {
  const unique = new Map();
  for (const u of online.values()) {
    unique.set(u.username.toLowerCase(), { username: u.username, color: u.color, role: u.role });
  }
  broadcast({ type: 'users', list: Array.from(unique.values()) });
}

function disconnectUser(targetName, reason) {
  const key = targetName.toLowerCase();
  for (const [sock, u] of online.entries()) {
    if (u.username.toLowerCase() === key) {
      sock.send(JSON.stringify({ type: 'kicked', reason }));
      sock.close();
    }
  }
}wss.on('connection', ws => {
  ws.on('message', raw => {
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return; }

    if (msg.type === 'auth') {
      const user = getSessionUser(msg.token);
      if (!user) {
        ws.send(JSON.stringify({ type: 'auth_error' }));
        return ws.close();
      }
      const blocked = banMessage(user);
      if (blocked) {
        ws.send(JSON.stringify({ type: 'kicked', reason: blocked }));
        return ws.close();
      }
      online.set(ws, user);
      const history = db.prepare(
        'SELECT id, username, color, role, text, created_at FROM messages ORDER BY id DESC LIMIT 50'
      ).all().reverse();
      const pms = db.prepare(
        'SELECT from_user, from_color, to_user, text, created_at FROM private_messages WHERE lower(from_user) = lower(?) OR lower(to_user) = lower(?) ORDER BY id DESC LIMIT 20'
      ).all(user.username, user.username).reverse();
      ws.send(JSON.stringify({
        type: 'history',
        me: { username: user.username, color: user.color, role: user.role },
        items: history,
        pms
      }));
      sendUsers();
      return;
    }

    const sessionUser = online.get(ws);
    if (!sessionUser) return;
    const me = db.prepare(
      'SELECT id, username, color, role, muted_until, banned_until, perm_ban FROM users WHERE id = ?'
    ).get(sessionUser.id);
    if (!me) return ws.close();
    online.set(ws, me);

    const blocked = banMessage(me);
    if (blocked) {
      ws.send(JSON.stringify({ type: 'kicked', reason: blocked }));
      return ws.close();
    }

    const isOwner = me.role === 'owner';
    const isStaff = isOwner || me.role === 'admin';

    if (msg.type === 'delete_msg') {
      if (!isStaff) return;
      const id = Number(msg.id);
      if (!Number.isInteger(id) || id <= 0) return;
      db.prepare('DELETE FROM messages WHERE id = ?').run(id);
      broadcast({ type: 'delete_msg', id });
      return;
    }

    if (msg.type !== 'chat') return;
    const text = String(msg.text || '').trim().slice(0, 300);
    if (!text) return;

    if (text.startsWith('/pm ')) {
      const rest = text.slice(4).trim();
      const sp = rest.indexOf(' ');
      if (sp === -1) return sendSys(ws, 'Folosire: /pm nume mesaj');
      const targetName = rest.slice(0, sp).trim();
      const body = rest.slice(sp + 1).trim();
      const target = db.prepare('SELECT username FROM users WHERE lower(username) = lower(?)').get(targetName);
      if (!target) return sendSys(ws, `Utilizatorul ${targetName} nu există.`);
      if (!body) return;
      const now = Date.now();
      db.prepare(
        'INSERT INTO private_messages (from_user, from_color, to_user, text, created_at) VALUES (?, ?, ?, ?, ?)'
      ).run(me.username, me.color, target.username, body, now);
      const payload = JSON.stringify({
        type: 'pm',
        from_user: me.username,
        from_color: me.color,
        to_user: target.username,
        text: body,
        created_at: now
      });
      for (const [sock, u] of online.entries()) {
        if (sock.readyState === 1 && (u.username.toLowerCase() === me.username.toLowerCase() || u.username.toLowerCase() === target.username.toLowerCase())) {
          sock.send(payload);
        }
      }
      return;
    }

    if (text.startsWith('/')) {
      const parts = text.slice(1).split(/\s+/);
      const cmd = parts[0].toLowerCase();
      const targetName = parts[1];
      const arg = parts[2];

      if (cmd === 'clear' && isStaff) {
        db.prepare('DELETE FROM messages').run();
        broadcast({ type: 'history', items: [] });
        return;
      }

      if (['admin', 'unadmin', 'ban', 'unban'].includes(cmd)) {
        if (!isOwner) return sendSys(ws, 'Doar owner-ul poate folosi această comandă.');
        const target = targetName && db.prepare('SELECT * FROM users WHERE lower(username) = lower(?)').get(targetName);
        if (!target || target.role === 'owner') return sendSys(ws, 'Utilizator invalid.');

        if (cmd === 'admin') {
          db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(target.id);
          sendUsers();
          broadcast({ type: 'sys', text: `${target.username} a primit gradul admin.`, created_at: Date.now() });
        } else if (cmd === 'unadmin') {
          db.prepare("UPDATE users SET role = 'user' WHERE id = ?").run(target.id);
          sendUsers();
          broadcast({ type: 'sys', text: `${target.username} nu mai este admin.`, created_at: Date.now() });
        } else if (cmd === 'ban') {
          db.prepare('UPDATE users SET perm_ban = 1 WHERE id = ?').run(target.id);
          db.prepare('DELETE FROM sessions WHERE user_id = ?').run(target.id);
          disconnectUser(target.username, 'Ai primit ban permanent de la owner.');
          broadcast({ type: 'sys', text: `${target.username} a primit ban permanent.`, created_at: Date.now() });
        } else if (cmd === 'unban') {
          db.prepare('UPDATE users SET perm_ban = 0, banned_until = 0 WHERE id = ?').run(target.id);
          sendSys(ws, `Banul lui ${target.username} a fost scos.`);
        }
        return;
      }

      if (['mute', 'unmute', 'tempban', 'kick'].includes(cmd)) {
        if (!isStaff) return sendSys(ws, 'Nu ai permisiuni de moderare.');
        const target = targetName && db.prepare('SELECT * FROM users WHERE lower(username) = lower(?)').get(targetName);
        if (!target || target.role === 'owner' || (!isOwner && target.role === 'admin')) {
          return sendSys(ws, 'Nu poți aplica comanda pe acest utilizator.');
        }

        if (cmd === 'mute') {
          const mins = Math.max(1, Math.min(1440, Number(arg) || 5));
          db.prepare('UPDATE users SET muted_until = ? WHERE id = ?').run(Date.now() + mins * 60000, target.id);
          broadcast({ type: 'sys', text: `${target.username} a primit mute ${mins} min.`, created_at: Date.now() });
        } else if (cmd === 'unmute') {
          db.prepare('UPDATE users SET muted_until = 0 WHERE id = ?').run(target.id);
          broadcast({ type: 'sys', text: `${target.username} poate scrie din nou.`, created_at: Date.now() });
        } else if (cmd === 'tempban') {
          const mins = Math.max(1, Math.min(10080, Number(arg) || 30));
          db.prepare('UPDATE users SET banned_until = ? WHERE id = ?').run(Date.now() + mins * 60000, target.id);
          db.prepare('DELETE FROM sessions WHERE user_id = ?').run(target.id);
          disconnectUser(target.username, `Ai fost blocat temporar ${mins} min.`);
          broadcast({ type: 'sys', text: `${target.username} a fost blocat ${mins} min.`, created_at: Date.now() });
        } else if (cmd === 'kick') {
          disconnectUser(target.username, 'Ai fost scos de pe chat.');
        }
        return;
      }
    }

    if (me.muted_until > Date.now()) {
      const mins = Math.ceil((me.muted_until - Date.now()) / 60000);
      return sendSys(ws, `Ai mute încă ${mins} min.`);
    }

    const now = Date.now();
    const info = db.prepare(
      'INSERT INTO messages (username, color, role, text, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run(me.username, me.color, me.role, text, now);

    broadcast({
      type: 'chat',
      id: Number(info.lastInsertRowid),
      username: me.username,
      color: me.color,
      role: me.role,
      text,
      created_at: now
    });
  });

  ws.on('close', () => {
    if (online.delete(ws)) sendUsers();
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('PC: http://localhost:' + PORT + '/tv.html');
  for (const list of Object.values(os.networkInterfaces())) {
    for (const net of list || []) {
      if (net.family === 'IPv4' && !net.internal) {
        console.log('Wi-Fi telefon/tableta: http://' + net.address + ':' + PORT + '/tv.html');
      }
    }
  }
});
