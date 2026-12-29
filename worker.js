/* مرسل تنبيهات «وقتي» على Cloudflare (المجاني). يعرف ثلاث أشياء بس: رقم عشوائي للجهاز، عنوان الدفع، وأوقات معاها كلام مقفول.
   المفتاح اللي يفك الكلام ما يطلع من التلفون أبداً. اللي ينرسل ينمسح.
     GET    /key      المفتاح العام حق التنبيهات (الخاص ينولد هني بأول مرة ويتم بقاعدة البيانات، فما في سر بالكود)
     PUT    /d/<رقم>  {sub, items:[{t, c}]}  يبدل كل مواعيد الجهاز
     DELETE /d/<رقم>  يمسح الجهاز وكل مواعيده */
const C = crypto.subtle, EC = n => ({name: n, namedCurve: 'P-256'}), enc = s => new TextEncoder().encode(s);
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), un64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.byteLength, 0)); let i = 0; for (const x of a) { o.set(new Uint8Array(x), i); i += x.byteLength; } return o; };
/* نرسل بس لخدمات التنبيه المعروفة: قوقل وأبل وموزيلا ومايكروسوفت */
const GOOD = /^(fcm\.googleapis\.com|jmt17\.google\.com|([\w-]+\.)*push\.apple\.com|updates\.push\.services\.mozilla\.com|[\w-]+\.notify\.windows\.com)$/;
const good = u => { try { const x = new URL(u); return x.protocol === 'https:' && !x.port && u.length < 1000 && GOOD.test(x.hostname); } catch { return false; } }, len = s => { try { return un64(String(s)).length; } catch { return 0; } };
const HOUR = 36e5, MAXI = 200, MAXB = 3e5;

const ready = new WeakSet(); async function db(env) { if (!ready.has(env.DB)) { await env.DB.batch([env.DB.prepare('CREATE TABLE IF NOT EXISTS d (id TEXT PRIMARY KEY, sub TEXT NOT NULL, items TEXT NOT NULL, next INTEGER, at INTEGER NOT NULL)'), env.DB.prepare('CREATE INDEX IF NOT EXISTS d_next ON d (next)'), env.DB.prepare('CREATE TABLE IF NOT EXISTS k (id TEXT PRIMARY KEY, v TEXT NOT NULL)')]); ready.add(env.DB); } return env.DB; }
const keys = new WeakMap(); async function vapid(env) {
  if (keys.has(env.DB)) return keys.get(env.DB); const D = await db(env), get = () => D.prepare('SELECT v FROM k WHERE id = ?').bind('vapid').first(); let r = await get();
  if (!r) { const p = await C.generateKey(EC('ECDSA'), true, ['sign', 'verify']); await D.prepare('INSERT OR IGNORE INTO k (id, v) VALUES (?, ?)').bind('vapid', JSON.stringify({pub: b64(await C.exportKey('raw', p.publicKey)), key: await C.exportKey('jwk', p.privateKey)})).run(); r = await get(); }
  const j = JSON.parse(r.v), k = {pub: j.pub, key: await C.importKey('jwk', j.key, EC('ECDSA'), false, ['sign']), t: new Map()}; keys.set(env.DB, k); return k;
}
async function pass(k, aud, sub, now) { const h = k.t.get(aud), s = Math.floor(now / 1000); if (h && h.exp > s + 3600) return h.t; const exp = s + 43200, m = b64(enc('{"typ":"JWT","alg":"ES256"}')) + '.' + b64(enc(JSON.stringify({aud, exp, sub}))), t = m + '.' + b64(await C.sign({name: 'ECDSA', hash: 'SHA-256'}, k.key, enc(m))); k.t.set(aud, {t, exp}); return t; }
/* قفل الطريق (RFC 8291) فوق القفل اللي سواه التلفون */
async function seal(sub, text) {
  const ua = un64(sub.p256dh), me = await C.generateKey(EC('ECDH'), true, ['deriveBits']), pub = await C.exportKey('raw', me.publicKey), salt = crypto.getRandomValues(new Uint8Array(16)), hk = async (s, ikm, info, n) => C.deriveBits({name: 'HKDF', hash: 'SHA-256', salt: s, info}, await C.importKey('raw', ikm, 'HKDF', false, ['deriveBits']), n * 8);
  const both = await C.deriveBits({name: 'ECDH', public: await C.importKey('raw', ua, EC('ECDH'), false, [])}, me.privateKey, 256), ikm = await hk(un64(sub.auth), both, cat(enc('WebPush: info\0'), ua, pub), 32), key = await C.importKey('raw', await hk(salt, ikm, enc('Content-Encoding: aes128gcm\0'), 16), 'AES-GCM', false, ['encrypt']), iv = await hk(salt, ikm, enc('Content-Encoding: nonce\0'), 12);
  return cat(salt, new Uint8Array([0, 0, 16, 0, 65]), pub, await C.encrypt({name: 'AES-GCM', iv}, key, cat(enc(text), new Uint8Array([2]))));
}
async function ring(env, sub, c, now, again) {
  const k = await vapid(env), t = await pass(k, new URL(sub.endpoint).origin, env.ORIGINS.split(',')[0], now), r = await fetch(sub.endpoint, {method: 'POST', headers: {ttl: '3600', urgency: 'high', 'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream', authorization: `vapid t=${t}, k=${k.pub}`}, body: await seal(sub, JSON.stringify({c}))}).catch(() => new Response(null, {status: 503}));
  if (!again && (r.status === 429 || r.status >= 500)) { await new Promise(f => setTimeout(f, 1200)); return ring(env, sub, c, now, 1); } return r.status;
}
/* كل دقيقة: الأجهزة اللي عندها شي وصل وقته بس */
export async function tick(env, now) {
  const D = await db(env), {results: L} = await D.prepare('SELECT * FROM d WHERE next <= ? ORDER BY next LIMIT 20').bind(now).all();
  for (const r of L) { const sub = JSON.parse(r.sub), I = JSON.parse(r.items), due = I.filter(x => x.t <= now), left = I.filter(x => x.t > now); let gone = false, stuck = [];
    for (const x of due) { if (x.t < now - HOUR) continue; const s = await ring(env, sub, x.c, now); if (s === 404 || s === 410) { gone = true; break; } if (s === 429 || s >= 500) stuck.push(x); }
    if (gone) await D.prepare('DELETE FROM d WHERE id = ? AND at = ?').bind(r.id, r.at).run(); else { const K = stuck.concat(left); await D.prepare('UPDATE d SET items = ?, next = ? WHERE id = ? AND at = ?').bind(JSON.stringify(K), K.length ? Math.min(...K.map(x => x.t)) : null, r.id, r.at).run(); } }
  if (new Date(now).getUTCHours() === 0 && new Date(now).getUTCMinutes() === 0) await D.prepare('DELETE FROM d WHERE at < ?').bind(now - 60 * 24 * HOUR).run();   // جهاز ما انفتح من شهرين
}
const J = (st, o, h = {}) => new Response(JSON.stringify(o), {status: st, headers: {'content-type': 'application/json', 'cache-control': 'no-store', ...h}});
async function run(q, env, now) {
  const u = new URL(q.url), m = /^\/d\/([\w-]{20,40})$/.exec(u.pathname); if (u.pathname === '/key') return q.method === 'GET' ? J(200, {key: (await vapid(env)).pub}) : J(405, {error: 'method'}); if (!m) return J(404, {error: 'path'}); const D = await db(env), id = m[1];
  if (q.method === 'DELETE') { await D.prepare('DELETE FROM d WHERE id = ?').bind(id).run(); return J(200, {ok: 1}); } if (q.method !== 'PUT') return J(405, {error: 'method'});
  if (+(q.headers.get('content-length') || 0) > MAXB) return J(413, {error: 'big'}); const txt = await q.text(); if (txt.length > MAXB) return J(413, {error: 'big'}); let b; try { b = JSON.parse(txt); } catch { return J(400, {error: 'json'}); }
  const {endpoint, p256dh, auth} = b?.sub || {}; if (!good(endpoint) || len(p256dh) !== 65 || len(auth) !== 16) return J(400, {error: 'sub'}); if (!Array.isArray(b.items) || b.items.length > MAXI) return J(400, {error: 'items'});
  const items = []; for (const x of b.items) { if (!x || !Number.isFinite(x.t) || typeof x.c !== 'string' || !/^[\w-]{24,1400}$/.test(x.c)) return J(400, {error: 'item'}); if (x.t > now && x.t < now + 32 * 24 * HOUR) items.push({t: Math.round(x.t), c: x.c}); }
  if (!await D.prepare('SELECT id FROM d WHERE id = ?').bind(id).first()) { const n = await D.prepare('SELECT COUNT(*) AS n FROM d').first(); if (n.n >= (+env.MAX || 20)) return J(507, {error: 'full'}); }
  await D.batch([D.prepare('DELETE FROM d WHERE id <> ? AND sub = ?').bind(id, JSON.stringify({endpoint, p256dh, auth})), D.prepare('INSERT INTO d (id, sub, items, next, at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET sub = excluded.sub, items = excluded.items, next = excluded.next, at = excluded.at').bind(id, JSON.stringify({endpoint, p256dh, auth}), JSON.stringify(items), items.length ? Math.min(...items.map(x => x.t)) : null, now)]); return J(200, {ok: 1, n: items.length});
}
export default {
  async fetch(q, env) {
    const o = q.headers.get('origin'), ok = env.ORIGINS.split(',').includes(o), H = ok ? {'access-control-allow-origin': o, vary: 'origin'} : {}; if (!ok) return J(403, {error: 'origin'});
    if (q.method === 'OPTIONS') return new Response(null, {status: 204, headers: {...H, 'access-control-allow-methods': 'GET, PUT, DELETE', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '86400'}});
    let r; try { r = await run(q, env, Date.now()); } catch (e) { console.error(e.message); r = J(500, {error: 'error'}); } for (const k in H) r.headers.set(k, H[k]); return r;
  },
  scheduled(ev, env, ctx) { ctx.waitUntil(tick(env, ev.scheduledTime)); }
};
