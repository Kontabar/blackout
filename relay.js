// Relay mínimo: reenvía bloques cifrados. Solo ve IDs de enrutado (hash) y ruido cifrado.
// Guarda los últimos mensajes cifrados 10 min SOLO EN MEMORIA (para reenviar si la conexión del
// móvil se cortó sin avisar). Los mensajes no se guardan nunca en disco; se pierden al reiniciar.
const http = require("http");
const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "mensajeria-demo");
const PORT = process.env.PORT || 8790;
const HOST = process.env.HOST || "127.0.0.1"; // en Docker/servidor usa 0.0.0.0
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".woff2": "font/woff2",
  ".json": "application/json; charset=utf-8",
};

const crypto = require("crypto");
// Si defines DATA_DIR (p. ej. un disco persistente), la clave de avisos y las suscripciones push
// (id de enrutado -> dirección del servicio push del móvil) sobreviven a reinicios. Los mensajes NUNCA se guardan.
const DATA_DIR = process.env.DATA_DIR || "";
const dataFile = (n) => path.join(DATA_DIR, n);

const subs = new Map();   // routingId -> Set de conexiones SSE abiertas (una por pestaña/dispositivo)
// Búfer de reenvío (solo en memoria, solo bloques cifrados, 10 min): en móvil la conexión se corta
// sin avisar al pasar a segundo plano; al reconectar el cliente pide lo que le falta con ?last=<seq>.
const bufs = new Map();   // routingId -> [{seq, t, data}]
const BUF_TTL_MS = 10 * 60 * 1000, BUF_MAX_PER_ID = 200, BUF_MAX_TOTAL = 20000;
const ICE_SERVERS = (() => {
  try { const a = JSON.parse(process.env.ICE_SERVERS || ""); if (Array.isArray(a) && a.length && a.every(s => s && (typeof s.urls === "string" || Array.isArray(s.urls)))) return a; } catch (e) {}
  return [{ urls: "stun:stun.l.google.com:19302" }];
})();
// TURN (relé de voz para llamadas entre redes móviles). Si pones en Render TURN_KEY_ID y TURN_KEY_API_TOKEN (de Cloudflare Realtime → TURN),
// el servidor pide credenciales temporales a Cloudflare y las reparte en /ice. Sin ellas, solo STUN. El audio sigue cifrado de extremo a extremo (DTLS-SRTP).
const CF_ID = process.env.TURN_KEY_ID || "", CF_TOKEN = process.env.TURN_KEY_API_TOKEN || "";
let cfCache = null, cfAt = 0, cfBusy = null;
function cfIce() {
  if (!CF_ID || !CF_TOKEN) return Promise.resolve(null);
  if (cfCache && Date.now() - cfAt < 6 * 3600 * 1000) return Promise.resolve(cfCache);   // las credenciales duran 24 h; se renuevan cada 6
  if (cfBusy) return cfBusy;
  cfBusy = (async () => {
    try {
      const r = await fetch("https://rtc.live.cloudflare.com/v1/turn/keys/" + encodeURIComponent(CF_ID) + "/credentials/generate-ice-servers", {
        method: "POST", headers: { Authorization: "Bearer " + CF_TOKEN, "Content-Type": "application/json" },
        body: JSON.stringify({ ttl: 86400 }), signal: AbortSignal.timeout(6000) });
      if (r.ok) { const j = await r.json(); if (Array.isArray(j.iceServers) && j.iceServers.length) { cfCache = j.iceServers; cfAt = Date.now(); } }
      else console.log("TURN: Cloudflare respondio", r.status);
    } catch (e) { console.log("TURN:", e.message); }
    return cfCache;
  })().finally(() => { cfBusy = null; });
  return cfBusy;
}
const BUFFERED_KINDS =new Set(["m", "hi", "r", "d", "e", "s", "sa", "sx", "sv", "sl", "pf", "pp", "pa"]); // mensajes, saludo, acuses, reacciones y estados de 12 h (cifrados, 10 min como todo; no señales de llamada)
let lastSeq = 0, bufTotal = 0, bufBytes = 0;
const BUF_MAX_BYTES = 150 * 1024 * 1024;
const bufSz = (d) => 300 + ((d && typeof d.blob === "string" && d.blob.length) || 0);
const nextSeq = () => (lastSeq = Math.max(lastSeq + 1, Date.now())); // creciente aunque el servidor se reinicie

// ---- Avisos push (sin contenido) -------------------------------------------------
// El aviso NO lleva texto del mensaje: solo despierta al teléfono ("Tienes un mensaje").
// Claves VAPID: si defines VAPID_PRIVATE_JWK (JSON de la clave privada P-256) se usan siempre;
// si no, se generan al arrancar (los avisos se re-registran solos al abrir la app).
const b64u = (buf) => Buffer.from(buf).toString("base64url");
let vapidPriv, vapidPubB64u;
(function initVapid() {
  try {
    if (process.env.VAPID_PRIVATE_JWK) {
      const jwk = JSON.parse(process.env.VAPID_PRIVATE_JWK);
      vapidPriv = crypto.createPrivateKey({ key: jwk, format: "jwk" });
      vapidPubB64u = b64u(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]));
      return;
    }
  } catch (e) { console.log("VAPID_PRIVATE_JWK no válida, genero claves nuevas"); }
  try {
    if (DATA_DIR && fs.existsSync(dataFile("vapid.json"))) {
      const jwk = JSON.parse(fs.readFileSync(dataFile("vapid.json"), "utf8"));
      vapidPriv = crypto.createPrivateKey({ key: jwk, format: "jwk" });
      vapidPubB64u = b64u(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]));
      return;
    }
  } catch (e) { console.log("vapid.json no válido, genero claves nuevas"); }
  const kp = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  vapidPriv = kp.privateKey;
  const j = kp.publicKey.export({ format: "jwk" });
  if (DATA_DIR) { try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(dataFile("vapid.json"), JSON.stringify(kp.privateKey.export({ format: "jwk" })), { mode: 0o600 }); } catch (e) { console.log("no puedo guardar vapid.json:", e.message); } }
  vapidPubB64u = b64u(Buffer.concat([Buffer.from([4]), Buffer.from(j.x, "base64url"), Buffer.from(j.y, "base64url")]));
})();
const VAPID_SUBJECT = process.env.VAPID_SUBJECT || "https://blackout-rrxv.onrender.com";

function vapidHeader(endpointUrl) {
  const aud = new URL(endpointUrl).origin;
  const head = b64u(JSON.stringify({ typ: "JWT", alg: "ES256" }));
  const body = b64u(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: VAPID_SUBJECT }));
  const sig = crypto.sign("sha256", Buffer.from(head + "." + body), { key: vapidPriv, dsaEncoding: "ieee-p1363" });
  return "vapid t=" + head + "." + body + "." + b64u(sig) + ", k=" + vapidPubB64u;
}

// Solo aceptamos servicios push reales (evita usar el relay para llamar a direcciones arbitrarias).
function pushHostOk(h) {
  return h === "fcm.googleapis.com" || h === "updates.push.services.mozilla.com" ||
    h.endsWith(".push.apple.com") || h.endsWith(".notify.windows.com") || h.endsWith(".push.services.mozilla.com");
}
const pushSubs = new Map(); // routingId -> Set(endpoint)  (solo en memoria)
const MAX_PUSH_IDS = 50000;
try { // cargar suscripciones guardadas (solo si hay DATA_DIR)
  if (DATA_DIR && fs.existsSync(dataFile("push.json"))) {
    const o = JSON.parse(fs.readFileSync(dataFile("push.json"), "utf8"));
    for (const [id, arr] of Object.entries(o)) if (Array.isArray(arr)) pushSubs.set(id, new Set(arr.filter((x) => typeof x === "string")));
  }
} catch (e) { console.log("push.json no válido, empiezo sin suscripciones"); }
let saveTimer = null;
function writePushSubs() {
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); const o = {}; for (const [id, set] of pushSubs) if (set.size) o[id] = [...set]; fs.writeFileSync(dataFile("push.json"), JSON.stringify(o), { mode: 0o600 }); }
  catch (e) { console.log("no puedo guardar push.json:", e.message); }
}
function savePushSubs() {
  if (!DATA_DIR || saveTimer) return;
  saveTimer = setTimeout(() => { saveTimer = null; writePushSubs(); }, 2000);
}
// Al apagarse (cada actualización de Render envía SIGTERM) se guarda lo pendiente antes de salir.
for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => { if (DATA_DIR && saveTimer) { clearTimeout(saveTimer); writePushSubs(); } process.exit(0); });
const testLast = new Map();
const pushStats = { ok: 0, gone: 0, fail: 0, porServicio: {} };
const statHost = (endpoint, k) => { try { const h = new URL(endpoint).hostname; const o = (pushStats.porServicio[h] = pushStats.porServicio[h] || { ok: 0, gone: 0, fail: 0 }); o[k]++; } catch (e) {} };

// Devuelve cuántos teléfonos tienen avisos registrados para ese id (0 = no recibirá aviso).
const lastPush = new Map(); // id -> { k: "m" | "c", t }  (solo en memoria; dice al móvil si el aviso es de mensaje o de llamada, sin contenido)
function pushNotify(id, kind) {
  const set = pushSubs.get(id); if (!set || !set.size) return 0;
  if (lastPush.size > 5000) lastPush.clear();
  lastPush.set(id, { k: kind === "c" ? "c" : "m", t: Date.now() });
  for (const endpoint of [...set]) {
    fetch(endpoint, { method: "POST", headers: { Authorization: vapidHeader(endpoint), TTL: "86400", Urgency: "high", "Content-Length": "0" } })
      .then((r) => {
        if (r.status === 404 || r.status === 410) { set.delete(endpoint); pushStats.gone++; statHost(endpoint, "gone"); savePushSubs(); }
        else if (r.status >= 200 && r.status < 300) { pushStats.ok++; statHost(endpoint, "ok"); }
        else { pushStats.fail++; statHost(endpoint, "fail"); console.log("push rechazado:", new URL(endpoint).hostname, r.status); }
      })
      .catch((e) => { pushStats.fail++; statHost(endpoint, "fail"); console.log("push error:", e.message); });
  }
  return set.size;
}

function pruneBuf(id) {
  const arr = bufs.get(id); if (!arr) return;
  const lim = Date.now() - BUF_TTL_MS;
  let i = 0; while (i < arr.length && arr[i].t < lim) i++;
  if (i) { for (const e of arr.splice(0, i)) bufBytes -= (e.n || 0); bufTotal -= i; }
  if (!arr.length) bufs.delete(id);
}
setInterval(() => { try { for (const id of [...bufs.keys()]) pruneBuf(id); const lim = Date.now() - 300000; for (const [k, v] of lastPush) if (v.t < lim) lastPush.delete(k); } catch (e) {} }, 60000).unref();
process.on("uncaughtException", (e) => { try { console.log("error no controlado:", e && e.message); } catch (_) {} });
function evt(seq, data) { return "id: " + seq + "\ndata: " + JSON.stringify(Object.assign({}, data, { _s: seq })) + "\n\n"; }

// Devuelve true si había alguna conexión abierta (no garantiza que no esté muerta: por eso el búfer).
function deliver(id, data) {
  const seq = nextSeq();
  if (data && (BUFFERED_KINDS.has(data.k) || (data.k === "c" && data.sub === "offer"))) { // las llamadas se guardan solo al ofrecerse: si contestan tarde, la app lo ve como «perdida»
    pruneBuf(id);
    if (!bufs.has(id)) bufs.set(id, []);
    const arr = bufs.get(id);
    const nb = bufSz(data); arr.push({ seq, t: Date.now(), data, n: nb }); bufTotal++; bufBytes += nb;
    if (arr.length > BUF_MAX_PER_ID) { const o = arr.shift(); bufTotal--; bufBytes -= (o.n || 0); }
    while ((bufTotal > BUF_MAX_TOTAL || bufBytes > BUF_MAX_BYTES) && bufs.size) { // tope global (nº y bytes): descarta los más antiguos
      const k = bufs.keys().next().value; const g = bufs.get(k); bufTotal -= g.length; for (const e of g) bufBytes -= (e.n || 0); bufs.delete(k);
    }
  }
  const set = subs.get(id);
  if (!set || !set.size) return false;
  for (const r of set) { try { r.write(evt(seq, data)); } catch (e) {} }
  return true;
}

// ---- Acceso de pago (licencias) ------------------------------------------------------------
// Cada persona tiene un código de acceso (BO-XXXX-XXXX-XXXX-XXXX) con fecha de caducidad. Se canjea una
// vez y queda ligado a esa identidad (el servidor solo guarda el id de enrutado: ni nombres ni números).
// Mientras "exigir" esté apagado (por defecto) todo funciona como siempre; el administrador lo enciende.
const ADMIN_KEY = process.env.ADMIN_KEY || "";            // contraseña del panel /admin.html (la pones tú en Render)
const STRIPE_KEY = process.env.STRIPE_SECRET_KEY || "";   // cobro con tarjeta (opcional)
const STRIPE_WH = process.env.STRIPE_WEBHOOK_SECRET || "";
const STRIPE_API = process.env.STRIPE_API || "https://api.stripe.com";
const PUBLIC_URL = (process.env.PUBLIC_URL || "https://blackout-rrxv.onrender.com").replace(/\/+$/, "");
const PLANES = { prueba: { n: "Prueba 15 días", dias: 15 }, m1: { n: "1 mes", meses: 1 }, m6: { n: "6 meses", meses: 6 }, m12: { n: "12 meses", meses: 12 } };
const PRECIOS = { m1: Number(process.env.PRECIO_M1) || 0, m6: Number(process.env.PRECIO_M6) || 0, m12: Number(process.env.PRECIO_M12) || 0 }; // céntimos, IVA incluido
const PAGO_ON = !!(STRIPE_KEY && STRIPE_WH && (PRECIOS.m1 || PRECIOS.m6 || PRECIOS.m12));
const planesPago = () => PAGO_ON ? ["m1", "m6", "m12"].filter((p) => PRECIOS[p] > 0).map((p) => ({ id: p, n: PLANES[p].n, precio: PRECIOS[p] })) : [];
const AVISO_DIAS = 7, CORTESIA_MS = 3 * 864e5;            // aviso 7 días antes; 3 días de cortesía tras caducar
const lic = { exigir: false, codigos: {}, sesiones: {} };  // codigos[codigo] = {plan, t, rid, exp, cambios, nota}
try {
  if (DATA_DIR && fs.existsSync(dataFile("licencias.json"))) {
    try {
      const o = JSON.parse(fs.readFileSync(dataFile("licencias.json"), "utf8"));
      lic.exigir = !!o.exigir; lic.codigos = o.codigos || {}; lic.sesiones = o.sesiones || {};
    } catch (e) { // no se pisa: se aparta el fichero dañado
      console.log("licencias.json no válido: lo aparto como licencias.json.malo");
      try { fs.renameSync(dataFile("licencias.json"), dataFile("licencias.json.malo")); } catch (e2) {}
    }
  }
} catch (e) {}
if (ADMIN_KEY && !DATA_DIR) console.log("AVISO: sin DATA_DIR las licencias se pierden al reiniciar");
// Se guarda al instante (cambian pocas veces) y de forma atómica: nunca queda un fichero a medias.
function licGuardar() {
  if (!DATA_DIR) return;
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = dataFile("licencias.json.tmp");
    fs.writeFileSync(tmp, JSON.stringify(lic), { mode: 0o600 }); fs.renameSync(tmp, dataFile("licencias.json"));
  } catch (e) { console.log("no puedo guardar licencias.json:", e.message); }
}
const ALFA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function genCode() { const b = crypto.randomBytes(16); let s = ""; for (let i = 0; i < 16; i++) s += ALFA[b[i] % 32]; return s; }
const fmtCode = (c) => "BO-" + c.match(/.{4}/g).join("-");
function norm(c) { let s = String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, ""); if (s.length === 18 && s.startsWith("BO")) s = s.slice(2); return s.length === 16 ? s : ""; }
function addMonths(ts, n) { const d = new Date(ts); d.setUTCMonth(d.getUTCMonth() + n); return +d; }
const expDesde = (base, plan) => { const P = PLANES[plan]; return P.dias ? base + P.dias * 864e5 : addMonths(base, P.meses); };
function crearCodigo(plan, nota) { let c; do c = genCode(); while (lic.codigos[c]); lic.codigos[c] = { plan, t: Date.now(), rid: null, exp: null, cambios: 0, nota: String(nota || "").slice(0, 60) }; licGuardar(); return c; }
function licEstado(L) {
  if (!L) return { estado: "sin" };
  if (!L.exp) return { estado: "nueva" };
  const ms = L.exp - Date.now(), dias = Math.max(0, Math.ceil(ms / 864e5));
  if (ms < -CORTESIA_MS) return { estado: "caducada", exp: L.exp, dias: 0 };
  if (ms <= AVISO_DIAS * 864e5) return { estado: "aviso", exp: L.exp, dias };
  return { estado: "activa", exp: L.exp, dias };
}
function licPermite(code, id) {
  if (!lic.exigir) return true;
  const L = lic.codigos[norm(code)]; if (!L) return false;
  if (id && L.rid !== id) return false;
  const e = licEstado(L).estado; return e === "activa" || e === "aviso";
}

// Límites por IP (frenan inundaciones y pruebas de códigos al azar)
const rl = new Map();
function limite(clave, max, ms) {
  const n = Date.now(); let o = rl.get(clave);
  if (!o || o.t < n) { o = { t: n + ms, c: 0 }; rl.set(clave, o); }
  o.c++; if (rl.size > 50000) rl.clear();
  return o.c <= max;
}
const ipDe = (req) => String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress || "?";
function J(res, code, obj) { res.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" }); res.end(JSON.stringify(obj)); }
function leer(req, res, max, cb) {
  const parts = []; let n = 0, corte = false;
  req.on("data", (c) => { if (corte) return; n += c.length; if (n > max) { corte = true; res.writeHead(413); res.end("grande"); return; } parts.push(c); });
  req.on("end", () => { if (!corte) cb(Buffer.concat(parts)); });
}
function leerJson(req, res, max, cb) {
  leer(req, res, max, (buf) => {
    let o; try { o = JSON.parse(buf.toString("utf8")); } catch (e) { res.writeHead(400); return res.end("bad"); }
    try { cb(o); } catch (e) { if (!res.headersSent) { res.writeHead(400); res.end("bad"); } }
  });
}
function adminOk(req) {
  const k = String(req.headers["x-admin"] || ""); if (!ADMIN_KEY || !k) return false;
  const h = (s) => crypto.createHash("sha256").update(s).digest();
  return crypto.timingSafeEqual(h(k), h(ADMIN_KEY));
}
function stripeFirmaOk(raw, header, secret) {
  if (!header || !secret) return false;
  let t = 0; const v1 = [];
  for (const p of String(header).split(",")) { const i = p.indexOf("="); if (i < 0) continue; const k = p.slice(0, i).trim(), v = p.slice(i + 1).trim(); if (k === "t") t = Number(v); else if (k === "v1") v1.push(v); }
  if (!t || Math.abs(Date.now() / 1000 - t) > 300) return false;
  const esp = crypto.createHmac("sha256", secret).update(Buffer.concat([Buffer.from(t + "."), raw])).digest("hex");
  return v1.some((v) => v.length === esp.length && crypto.timingSafeEqual(Buffer.from(v), Buffer.from(esp)));
}

// Devuelve true si la petición era de licencias/pagos y ya está respondida.
function rutaLic(req, res, u) {
  const p = u.pathname, ipc = ipDe(req);

  if (p === "/lic/estado" && req.method === "GET") {
    if (!limite(ipc + "e", 120, 60000)) { res.writeHead(429); res.end("espera"); return true; }
    const code = norm(req.headers["x-lic"] || u.searchParams.get("lic")), id = u.searchParams.get("id") || "";
    const L = lic.codigos[code];
    const e = (L && (!L.rid || L.rid === id)) ? licEstado(L) : { estado: "sin" };
    J(res, 200, Object.assign({ exigir: lic.exigir }, e, { pago: { activo: PAGO_ON, planes: planesPago() } }));
    return true;
  }

  if (p === "/lic/canjear" && req.method === "POST") {
    leerJson(req, res, 2048, (o) => {
      if (!limite(ipc + "c", 20, 60000)) return J(res, 429, { error: "espera" });
      const code = norm(o.code), id = String(o.id || "");
      if (!code || id.length < 8 || id.length > 64) return J(res, 400, { error: "formato" });
      const L = lic.codigos[code]; if (!L) return J(res, 404, { error: "codigo" });
      if (L.rid && L.rid !== id) { if ((L.cambios || 0) >= 3) return J(res, 409, { error: "usado" }); L.cambios = (L.cambios || 0) + 1; }
      if (!L.exp) { // primer canje: la caducidad empieza ahora (o al acabar la que ya tuviera esta identidad)
        let base = Date.now();
        const prev = lic.codigos[norm(o.prev)];
        if (prev && prev.rid === id && prev.exp && prev.exp > base) base = prev.exp;
        L.exp = expDesde(base, L.plan);
      }
      L.rid = id; licGuardar();
      J(res, 200, Object.assign({ code: fmtCode(code), exigir: lic.exigir }, licEstado(L)));
    });
    return true;
  }

  if (p === "/admin/api" && req.method === "POST") {
    if (!limite(ipc + "a", 60, 60000)) { res.writeHead(429); res.end("espera"); return true; }
    if (!adminOk(req)) { if (!limite(ipc + "af", 8, 600000)) { res.writeHead(429); return res.end("espera"), true; } J(res, ADMIN_KEY ? 401 : 503, { error: ADMIN_KEY ? "clave" : "sin-clave" }); return true; }
    leerJson(req, res, 4096, (o) => {
      const a = o.accion;
      if (a === "crear") {
        const plan = PLANES[o.plan] ? o.plan : null, n = Math.max(1, Math.min(50, parseInt(o.n, 10) || 1));
        if (!plan) return J(res, 400, { error: "plan" });
        const out = []; for (let i = 0; i < n; i++) out.push(fmtCode(crearCodigo(plan, o.nota)));
        return J(res, 200, { codigos: out });
      }
      if (a === "revocar") { const c = norm(o.code); if (!lic.codigos[c]) return J(res, 404, { error: "codigo" }); delete lic.codigos[c]; licGuardar(); return J(res, 200, { ok: true }); }
      if (a === "liberar") { const L = lic.codigos[norm(o.code)]; if (!L) return J(res, 404, { error: "codigo" }); L.rid = null; L.cambios = 0; licGuardar(); return J(res, 200, { ok: true }); }
      if (a === "exigir") { lic.exigir = !!o.valor; licGuardar(); return J(res, 200, { exigir: lic.exigir }); }
      if (a === "listar") {
        const lista = Object.entries(lic.codigos).sort((x, y) => y[1].t - x[1].t).slice(0, 500)
          .map(([c, L]) => ({ code: fmtCode(c), plan: L.plan, nota: L.nota || "", creado: L.t, exp: L.exp, usado: !!L.rid, cambios: L.cambios || 0, estado: licEstado(L).estado }));
        return J(res, 200, { exigir: lic.exigir, pagoActivo: PAGO_ON, persistente: !!DATA_DIR, total: Object.keys(lic.codigos).length, codigos: lista });
      }
      J(res, 400, { error: "accion" });
    });
    return true;
  }

  // Cobro con tarjeta (Stripe Checkout, pago único por adelantado). Solo si hay claves y precios configurados.
  if (p === "/pago/crear" && req.method === "POST") {
    leerJson(req, res, 1024, (o) => {
      if (!PAGO_ON) return J(res, 503, { error: "pago-no-activo" });
      if (!limite(ipc + "p", 10, 60000)) return J(res, 429, { error: "espera" });
      const plan = o.plan; if (!["m1", "m6", "m12"].includes(plan) || !(PRECIOS[plan] > 0)) return J(res, 400, { error: "plan" });
      const f = new URLSearchParams({
        mode: "payment", success_url: PUBLIC_URL + "/gracias.html?s={CHECKOUT_SESSION_ID}", cancel_url: PUBLIC_URL + "/",
        "line_items[0][quantity]": "1", "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": String(PRECIOS[plan]),
        "line_items[0][price_data][product_data][name]": "Sigilo · acceso " + PLANES[plan].n, "metadata[plan]": plan,
      });
      fetch(STRIPE_API + "/v1/checkout/sessions", { method: "POST", headers: { Authorization: "Bearer " + STRIPE_KEY, "Content-Type": "application/x-www-form-urlencoded" }, body: f })
        .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
        .then(({ ok, j }) => { if (ok && j.url) J(res, 200, { url: j.url }); else { console.log("stripe checkout:", j && j.error && j.error.message); J(res, 502, { error: "stripe" }); } })
        .catch((e) => { console.log("stripe error:", e.message); J(res, 502, { error: "stripe" }); });
    });
    return true;
  }
  if (p === "/pago/webhook" && req.method === "POST") {
    leer(req, res, 262144, (raw) => {
      if (!stripeFirmaOk(raw, req.headers["stripe-signature"], STRIPE_WH)) { res.writeHead(400); return res.end("firma"); }
      let ev; try { ev = JSON.parse(raw.toString("utf8")); } catch (e) { res.writeHead(400); return res.end("bad"); }
      const s = ev && ev.data && ev.data.object;
      if (ev.type === "checkout.session.completed" || ev.type === "checkout.session.async_payment_succeeded") {
        if (s && s.id && s.payment_status === "paid" && !lic.sesiones[s.id]) {
          const plan = s.metadata && PLANES[s.metadata.plan] && s.metadata.plan !== "prueba" ? s.metadata.plan : null;
          if (plan) { lic.sesiones[s.id] = crearCodigo(plan, "stripe"); licGuardar(); }
          else console.log("pago sin plan reconocible:", s.id);
        }
      }
      res.writeHead(200); res.end("ok"); // siempre 200 si la firma es válida: Stripe no debe reintentar eventos que no nos interesan
    });
    return true;
  }
  if (p === "/pago/codigo" && req.method === "GET") {
    if (!limite(ipc + "g", 60, 60000)) { res.writeHead(429); res.end("espera"); return true; }
    const s = u.searchParams.get("s") || "";
    const c = /^cs_[A-Za-z0-9_]{8,200}$/.test(s) ? lic.sesiones[s] : null;
    if (!c) { J(res, 404, { error: "aun-no" }); return true; }
    J(res, 200, { code: fmtCode(c) }); return true;
  }
  return false;
}

http.createServer((req, res) => {
  let u; try { u = new URL(req.url, "http://x"); } catch (e) { res.writeHead(400); return res.end("bad"); }
  if (rutaLic(req, res, u)) return;

  if (u.pathname === "/subscribe") {
    const id = u.searchParams.get("id") || "";
    if (!licPermite(u.searchParams.get("lic"), id)) { res.writeHead(402); return res.end("licencia"); }
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      "Connection": "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.write("\n");
    if (!subs.has(id)) subs.set(id, new Set());
    subs.get(id).add(res);
    // Reenvía lo que el cliente aún no tiene (seq > last). Sin "last" = todo lo que haya en el búfer.
    const last = Number(u.searchParams.get("last")) || 0;
    pruneBuf(id);
    for (const e of (bufs.get(id) || [])) if (e.seq > last) res.write(evt(e.seq, e.data));
    // Latido visible para el cliente: si deja de llegar, la app sabe que la conexión murió y reconecta.
    const ping = setInterval(() => { try { res.write("event: ping\ndata: 1\n\n"); } catch (e) {} }, 20000);
    res.write("event: ping\ndata: 1\n\n");
    req.on("close", () => {
      clearInterval(ping);
      const set = subs.get(id); if (set) { set.delete(res); if (!set.size) subs.delete(id); }
    });
    return;
  }

  if (u.pathname === "/send" && req.method === "POST") {
    if (!licPermite(req.headers["x-lic"])) { res.writeHead(402); return res.end("licencia"); }
    if (!limite(ipDe(req) + "s", 300, 60000)) { res.writeHead(429); return res.end("espera"); }
    leer(req, res, 4194304, (buf) => {
      try {
        const { to, data } = JSON.parse(buf.toString("utf8"));
        const ok = deliver(to, data);
        const pushed = (data && (data.k === "m" || (data.k === "c" && data.sub === "offer"))) ? pushNotify(to, data.k === "c" ? "c" : "m") : 0; // aviso sin contenido (también al recibir una llamada)
        res.writeHead(200); res.end((ok ? "delivered" : "queued") + (pushed ? "+push" : ""));
      }
      catch (e) { res.writeHead(400); res.end("bad"); }
    });
    return;
  }

  // Aviso de prueba: el móvil pide un aviso para sí mismo a los 8 s (da tiempo a salir de la app)
  if (u.pathname === "/push-test" && req.method === "POST") {
    let b = "";
    req.on("data", c => { if (b.length < 1024) b += c; });
    req.on("end", () => {
      try {
        const { id } = JSON.parse(b);
        if (typeof id !== "string" || id.length < 8 || id.length > 64) throw new Error("bad");
        const now = Date.now(); if ((testLast.get(id) || 0) > now - 15000) { res.writeHead(429); return res.end("espera"); }
        testLast.set(id, now); if (testLast.size > 5000) testLast.clear();
        const n = pushSubs.get(id) ? pushSubs.get(id).size : 0;
        if (n) setTimeout(() => pushNotify(id), 8000);
        res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify({ n }));
      } catch (e) { res.writeHead(400); res.end("bad"); }
    });
    return;
  }

  if (u.pathname === "/push-stats") { // solo contadores agregados, sin identificadores
    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    return res.end(JSON.stringify({ suscritos: pushSubs.size, persistente: !!DATA_DIR, ...pushStats, licencias: { exigir: lic.exigir, codigos: Object.keys(lic.codigos).length } }));
  }

  // Servidores ICE para las llamadas. STUN por defecto; para añadir TURN, pon en Render la variable ICE_SERVERS con un JSON
  // como [{"urls":"turn:host:3478","username":"...","credential":"..."}]. Se ve desde la app, como en cualquier llamada WebRTC.
  if (u.pathname === "/push-kind") { // el móvil pregunta qué tipo de aviso le ha llegado (solo "m" o "c", nunca contenido)
    if (!limite(ipDe(req) + "k", 120, 60000)) { res.writeHead(429); return res.end("espera"); }
    const id = String(u.searchParams.get("id") || ""); const e = lastPush.get(id);
    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    return res.end(JSON.stringify({ k: e && Date.now() - e.t < 120000 ? e.k : "m" }));
  }
  if (u.pathname === "/ice") {
    if (!limite(ipDe(req) + "i", 60, 60000)) { res.writeHead(429); return res.end("espera"); }
    cfIce().then(cf => {
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      // Con TURN activo: todas las llamadas pasan por el relé (relay:true) y así ninguno de los dos móviles ve la IP del otro ni se usa STUN de Google.
      res.end(JSON.stringify(cf && cf.length ? { iceServers: cf, relay: true } : { iceServers: ICE_SERVERS }));
    }).catch(() => { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify({ iceServers: ICE_SERVERS })); });
    return;
  }

  if (u.pathname === "/vapid-public") {
    res.writeHead(200, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
    return res.end(vapidPubB64u);
  }

  if (u.pathname === "/push-subscribe" && req.method === "POST") {
    let b = "";
    req.on("data", c => { if (b.length < 4096) b += c; });
    req.on("end", () => {
      try {
        const { id, endpoint } = JSON.parse(b);
        const url = new URL(endpoint);
        if (typeof id !== "string" || id.length < 8 || id.length > 64 || url.protocol !== "https:" || !pushHostOk(url.hostname)) throw new Error("bad");
        if (!pushSubs.has(id) && pushSubs.size >= MAX_PUSH_IDS) throw new Error("full");
        if (!pushSubs.has(id)) pushSubs.set(id, new Set());
        const set = pushSubs.get(id); if (set.size >= 5) set.clear(); set.add(endpoint);
        savePushSubs();
        res.writeHead(200); res.end("ok");
      } catch (e) { res.writeHead(400); res.end("bad"); }
    });
    return;
  }

  if (u.pathname === "/manifest.webmanifest" && (u.searchParams.has("n") || u.searchParams.has("c"))) {
    try {
      const base = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.webmanifest"), "utf8"));
      const n = String(u.searchParams.get("n") || "").replace(/[\u0000-\u001f<>]/g, "").trim().slice(0, 30);
      const c = String(u.searchParams.get("c") || "").slice(0, 16000);
      if (n) { base.name = n; base.short_name = n.slice(0, 12); }
      base.start_url = "/" + (c ? "?c=" + encodeURIComponent(c) : "");
      res.writeHead(200, { "Content-Type": TYPES[".webmanifest"], "Cache-Control": "no-store" });
      return res.end(JSON.stringify(base));
    } catch (e) { /* si algo falla, se sirve el manifiesto normal */ }
  }

  // archivos estáticos
  let rel = u.pathname; if (rel === "/" || rel === "") rel = "/index.html";
  const file = path.join(ROOT, path.normalize(rel));
  if (!file.startsWith(ROOT)) { res.writeHead(403); return res.end("no"); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end("not found"); }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(file)] || "application/octet-stream" });
    res.end(data);
  });
}).listen(PORT, HOST, () => console.log("relay escuchando en " + HOST + ":" + PORT));
