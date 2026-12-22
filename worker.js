/* ITC · Ruleta de regalos · Cloudflare Worker + D1
   Todo lo importante ocurre aqui: probabilidades, hora, identidad, un solo giro por periodo. */
const PRIZES = {
  p1: { name: 'IMPERIUM 15/11/2026', code: 'imperium15/11/2026', items: ['1 skin para camión', '1 skin para carro', '1 skin para remolque'] },
  p2: { name: 'IMPERIUM 2027', code: 'Imperium2027', items: ['1 skin para camión', '1 skin para remolque'] },
  p3: { name: 'IMPERIUM NEW CORPORATION', code: 'imperiumnewcorporation', items: ['1 skin para carro'] }
};
const DEF = { p1: 5, p2: 7, p3: 10, none: 78 };
const KEYS = ['p1', 'p2', 'p3', 'none'];
const enc = new TextEncoder();

/* ---------- utilidades ---------- */
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0));
const jsonPart = (s) => JSON.parse(new TextDecoder().decode(unb64u(s)));
async function hmacKey(env) { return crypto.subtle.importKey('raw', enc.encode(env.SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']); }
async function sign(env, text) { return b64u(await crypto.subtle.sign('HMAC', await hmacKey(env), enc.encode(text))); }
async function verifySig(env, text, sig) { try { return await crypto.subtle.verify('HMAC', await hmacKey(env), unb64u(sig), enc.encode(text)); } catch { return false; } }
function randInt(n) { // entero uniforme 0..n-1 sin sesgo
  const lim = Math.floor(0x100000000 / n) * n, a = new Uint32Array(1);
  do { crypto.getRandomValues(a); } while (a[0] >= lim);
  return a[0] % n;
}
function randCode(len) { const A = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; let s = ''; for (let i = 0; i < len; i++) s += A[randInt(A.length)]; return s; }
const cooldown = (env) => Math.max(1, parseFloat(env.COOLDOWN_HOURS || '5')) * 3600000;

/* ---------- probabilidades (en centesimas de %, suman 10000) ---------- */
export function pick(probs) {
  const w = KEYS.map((k) => Math.round(probs[k] * 100));
  const r = randInt(10000);
  let acc = 0;
  for (let i = 0; i < KEYS.length; i++) { acc += w[i]; if (r < acc) return KEYS[i]; }
  return 'none';
}
function validProbs(p) {
  if (!p || typeof p !== 'object') return null;
  const o = {};
  for (const k of KEYS) { const v = Number(p[k]); if (!isFinite(v) || v < 0 || v > 100) return null; o[k] = Math.round(v * 100) / 100; }
  return Math.round(KEYS.reduce((a, k) => a + o[k] * 100, 0)) === 10000 ? o : null;
}
async function getConfig(env) {
  const rows = (await env.DB.prepare('SELECT k,v FROM config').all()).results || [];
  const m = Object.fromEntries(rows.map((r) => [r.k, r.v]));
  let probs = DEF; try { probs = validProbs(JSON.parse(m.probs)) || DEF; } catch {}
  return { probs, enabled: m.enabled !== '0' };
}

/* ---------- Google + sesion propia ---------- */
async function verifyGoogle(token, env) {
  const [h, p, s] = String(token).split('.');
  if (!h || !p || !s) throw new Error('token');
  const head = jsonPart(h), pay = jsonPart(p);
  if (head.alg !== 'RS256') throw new Error('alg');
  if (!['accounts.google.com', 'https://accounts.google.com'].includes(pay.iss)) throw new Error('iss');
  if (pay.aud !== env.GOOGLE_CLIENT_ID) throw new Error('aud');
  if (!pay.exp || pay.exp * 1000 < Date.now()) throw new Error('exp');
  if (!pay.email_verified) throw new Error('email');
  const jwks = await (await fetch('https://www.googleapis.com/oauth2/v3/certs', { cf: { cacheTtl: 3600, cacheEverything: true } })).json();
  const jwk = jwks.keys.find((k) => k.kid === head.kid);
  if (!jwk) throw new Error('kid');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, unb64u(s), enc.encode(h + '.' + p)))) throw new Error('firma');
  return pay;
}
async function makeSession(env, pay) {
  const body = b64u(enc.encode(JSON.stringify({ sub: pay.sub, email: pay.email, name: pay.name || pay.email, exp: Date.now() + 30 * 86400000 })));
  return body + '.' + (await sign(env, 's.' + body));
}
async function readSession(env, tok) {
  try {
    const [b, s] = String(tok).split('.');
    if (!(await verifySig(env, 's.' + b, s))) return null;
    const o = jsonPart(b);
    return o.exp > Date.now() ? o : null;
  } catch { return null; }
}
async function readDevice(env, tok) {
  try {
    const [id, s] = String(tok).split('.');
    return id && (await verifySig(env, 'd.' + id, s)) ? id : null;
  } catch { return null; }
}
async function identity(req, env) {
  const a = req.headers.get('Authorization') || '';
  const user = a.startsWith('Bearer ') ? await readSession(env, a.slice(7)) : null;
  let dev = await readDevice(env, req.headers.get('X-Device'));
  let newDevice = null;
  if (!dev) { dev = randCode(20); newDevice = dev + '.' + (await sign(env, 'd.' + dev)); }
  return { user, dev, newDevice };
}

/* ---------- HTTP ---------- */
function cors(req, env) {
  const origin = req.headers.get('Origin') || '';
  const ok = (env.ALLOWED_ORIGIN || '').split(',').map((x) => x.trim()).includes(origin);
  return { 'Access-Control-Allow-Origin': ok ? origin : 'null', 'Access-Control-Allow-Headers': 'Authorization,X-Device,Content-Type', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Vary': 'Origin' };
}
const out = (req, env, data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...cors(req, env) } });
const prizeOut = (r) => (r === 'none' ? null : { key: r, name: PRIZES[r].name, code: PRIZES[r].code, items: PRIZES[r].items });

async function status(req, env, who) {
  const cfg = await getConfig(env), now = Date.now();
  const did = 'd:' + who.dev, gid = who.user ? 'g:' + who.user.sub : null;
  const ids = gid ? [gid, did] : [did];
  const rows = (await env.DB.prepare('SELECT COALESCE(MAX(next_at),0) n FROM players WHERE id IN (' + ids.map(() => '?').join(',') + ')').bind(...ids).all()).results;
  const nextAt = Math.max(rows[0]?.n || 0, 0);
  const pid = gid || did;
  const lw = await env.DB.prepare("SELECT ticket,at,result,claimed FROM spins WHERE (player_id=? OR device_id=?) AND result!='none' ORDER BY at DESC LIMIT 1").bind(pid, who.dev).first();
  return { now, enabled: cfg.enabled, probs: cfg.probs, nextAt: nextAt > now ? nextAt : 0, cooldownMs: cooldown(env), requireGoogle: env.REQUIRE_GOOGLE === '1',
    user: who.user ? { email: who.user.email, name: who.user.name } : null, device: who.newDevice,
    lastWin: lw ? { ticket: lw.ticket, at: lw.at, claimed: !!lw.claimed, prize: prizeOut(lw.result) } : null };
}

async function spin(req, env, who) {
  const cfg = await getConfig(env), now = Date.now();
  if (!cfg.enabled) return out(req, env, { error: 'off', msg: 'La ruleta está desactivada temporalmente.' }, 503);
  if (env.REQUIRE_GOOGLE === '1' && !who.user) return out(req, env, { error: 'login', msg: 'Debes iniciar sesión con Google para participar.' }, 401);
  const did = 'd:' + who.dev, gid = who.user ? 'g:' + who.user.sub : null, pid = gid || did, cd = cooldown(env), nx = now + cd;
  const result = pick(cfg.probs), pr = prizeOut(result), ticket = 'ITC-' + randCode(4) + '-' + randCode(4);
  const P = (id, kind, email) => env.DB.prepare('INSERT OR IGNORE INTO players(id,kind,email,next_at) VALUES(?,?,?,0)').bind(id, kind, email);
  const st = [P(did, 'device', null)];
  if (gid) st.push(P(gid, 'google', who.user.email));
  if (gid) {
    st.push(env.DB.prepare('UPDATE players SET next_at=?1,spins=spins+1 WHERE id=?2 AND next_at<=?3 AND (SELECT COALESCE(MAX(next_at),0) FROM players WHERE id=?4)<=?3').bind(nx, gid, now, did));
    st.push(env.DB.prepare('UPDATE players SET next_at=?1,spins=spins+1 WHERE id=?2 AND changes()>0').bind(nx, did));
  } else {
    st.push(env.DB.prepare('UPDATE players SET next_at=?1,spins=spins+1 WHERE id=?2 AND next_at<=?3').bind(nx, did, now));
  }
  st.push(env.DB.prepare('INSERT INTO spins(ticket,player_id,google_sub,email,device_id,at,result,prize,code) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE changes()>0')
    .bind(ticket, pid, who.user?.sub || null, who.user?.email || null, who.dev, now, result, pr?.name || null, pr?.code || null));
  const r = await env.DB.batch(st);
  if (r[r.length - 1].meta.changes !== 1) {
    const s = await status(req, env, who);
    return out(req, env, { error: 'wait', msg: 'Todavía no puedes girar.', nextAt: s.nextAt, now: Date.now() }, 429);
  }
  return out(req, env, { now, result, prize: pr, ticket: pr ? ticket : null, nextAt: nx, device: who.newDevice });
}

/* ---------- administracion ---------- */
const isAdmin = (env, u) => !!u && (env.ADMIN_EMAILS || '').toLowerCase().split(',').map((x) => x.trim()).includes(String(u.email).toLowerCase());
async function admin(req, env, who, path, url) {
  if (!isAdmin(env, who.user)) return out(req, env, { error: 'forbidden' }, 403);
  if (path === '/admin/data') {
    const q = (url.searchParams.get('q') || '').trim(), onlyWin = url.searchParams.get('w') === '1';
    const where = [], b = [];
    if (onlyWin) where.push("result!='none'");
    if (q) { where.push('(ticket LIKE ?1 OR code LIKE ?1 OR email LIKE ?1 OR device_id LIKE ?1)'); b.push('%' + q + '%'); }
    const list = (await env.DB.prepare('SELECT * FROM spins' + (where.length ? ' WHERE ' + where.join(' AND ') : '') + ' ORDER BY at DESC LIMIT 300').bind(...b).all()).results;
    const num = async (sql) => (await env.DB.prepare(sql).first()).n;
    const stats = { spins: await num('SELECT COUNT(*) n FROM spins'), players: await num('SELECT COUNT(*) n FROM players'), wins: await num("SELECT COUNT(*) n FROM spins WHERE result!='none'"),
      claimed: await num('SELECT COUNT(*) n FROM spins WHERE claimed=1'), last24: await num('SELECT COUNT(*) n FROM spins WHERE at>' + (Date.now() - 86400000)) };
    const byPrize = (await env.DB.prepare('SELECT result,COUNT(*) n FROM spins GROUP BY result').all()).results;
    return out(req, env, { config: await getConfig(env), stats, byPrize, spins: list });
  }
  if (path === '/admin/config' && req.method === 'POST') {
    const body = await req.json().catch(() => ({}));
    const sets = [];
    if (body.probs !== undefined) {
      const p = validProbs(body.probs);
      if (!p) return out(req, env, { error: 'probs', msg: 'Los porcentajes deben ser números y sumar exactamente 100.' }, 400);
      sets.push(env.DB.prepare("INSERT INTO config(k,v) VALUES('probs',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(p)));
    }
    if (body.enabled !== undefined) sets.push(env.DB.prepare("INSERT INTO config(k,v) VALUES('enabled',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(body.enabled ? '1' : '0'));
    if (sets.length) await env.DB.batch(sets);
    return out(req, env, { ok: true, config: await getConfig(env) });
  }
  if (path === '/admin/claim' && req.method === 'POST') {
    const b = await req.json().catch(() => ({}));
    const on = b.claimed ? 1 : 0;
    const r = await env.DB.prepare("UPDATE spins SET claimed=?1,claimed_at=?2,claimed_by=?3 WHERE ticket=?4 AND result!='none'").bind(on, on ? Date.now() : null, on ? who.user.email : null, String(b.ticket || '')).run();
    return out(req, env, { ok: r.meta.changes === 1 });
  }
  return out(req, env, { error: 'nf' }, 404);
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(req, env) });
    const url = new URL(req.url), path = url.pathname.replace(/\/+$/, '') || '/';
    try {
      if (path === '/login' && req.method === 'POST') {
        const b = await req.json().catch(() => ({}));
        const pay = await verifyGoogle(b.credential, env).catch(() => null);
        if (!pay) return out(req, env, { error: 'google', msg: 'No se pudo verificar tu cuenta de Google.' }, 401);
        return out(req, env, { session: await makeSession(env, pay), user: { email: pay.email, name: pay.name || pay.email } });
      }
      const who = await identity(req, env);
      if (path === '/status' && req.method === 'GET') return out(req, env, await status(req, env, who));
      if (path === '/spin' && req.method === 'POST') return await spin(req, env, who);
      if (path.startsWith('/admin/')) return await admin(req, env, who, path, url);
      return out(req, env, { error: 'nf' }, 404);
    } catch (e) {
      return out(req, env, { error: 'server', msg: 'Error del servidor. Intenta de nuevo.' }, 500);
    }
  }
};
