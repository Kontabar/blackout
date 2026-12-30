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
  ".jpg": "image/jpeg",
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
const CALL_TTL_MS = 90 * 1000;   // las señales de una llamada (oferta, candidatos de red, colgar) se guardan solo 90 s: si contestan tarde, la app ve la oferta y el «colgar»
const isCallSig = (d) => !!d && d.k === "c" && (d.sub === "offer" || d.sub === "ice" || d.sub === "end");
const BUF_LOW = new Set(["s", "sa", "sx", "sv", "sl", "sn", "pf", "pp", "pa", "pn"]);   // estados y perfil: se reenvían solos cada pocos minutos, se pueden perder antes que un mensaje
const BUFFERED_KINDS =new Set(["m", "hi", "r", "d", "e", "s", "sa", "sx", "sv", "sl", "sn", "pf", "pp", "pa", "pn", "ev", "evk", "vm", "it", "ia", "ik"]); // mensajes, saludo, acuses, reacciones y estados de 12 h (cifrados, 10 min como todo; no señales de llamada)
let lastSeq = 0, bufTotal = 0, bufBytes = 0;
const BUF_MAX_BYTES = 150 * 1024 * 1024;
// Tamaño aproximado de lo guardado: TODOS los campos del mensaje cuentan (antes solo «blob» y se podía llenar la memoria con otro campo).
const bufSz = (d) => { let n = 300; if (d && typeof d === "object") for (const v of Object.values(d)) n += typeof v === "string" ? v.length : (v && typeof v === "object" ? JSON.stringify(v).length : 16); return n; };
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
const CORTOS = new Map();                     // código corto -> { v: código de contacto, exp }
const CORTO_TTL = 15 * 60000, CORTO_MAX = 20000;
const CORTO_ALF = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";   // sin I, L, O, 0, 1 para que no se confundan
function cortoNuevo() { let s = ""; while (s.length < 8) { const b = crypto.randomBytes(16); for (const x of b) { if (x < 248 && s.length < 8) s += CORTO_ALF[x % 31]; } } return s; }
setInterval(() => { const n = Date.now(); for (const [k, e] of CORTOS) if (e.exp < n) CORTOS.delete(k); }, 60000).unref();
const pushStats = { ok: 0, gone: 0, fail: 0, porServicio: {} };
const statHost = (endpoint, k) => { try { const h = new URL(endpoint).hostname; const o = (pushStats.porServicio[h] = pushStats.porServicio[h] || { ok: 0, gone: 0, fail: 0 }); o[k]++; } catch (e) {} };

// Devuelve cuántos teléfonos tienen avisos registrados para ese id (0 = no recibirá aviso).
const lastPush = new Map(); // id -> { k: "m" | "c", t }  (solo en memoria; dice al móvil si el aviso es de mensaje o de llamada, sin contenido)
function pushNotify(id, kind) {
  const set = pushSubs.get(id); if (!set || !set.size) return 0;
  if (lastPush.size > 5000) lastPush.clear();
  lastPush.set(id, { k: kind === "c" ? "c" : kind === "a" ? "a" : "m", t: Date.now() });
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
  const lim2 = Date.now() - CALL_TTL_MS;
  if (arr.some(e => e.t < lim2 && isCallSig(e.data))) {   // señales de llamada ya viejas: fuera (los mensajes siguen sus 10 min)
    for (let j = arr.length - 1; j >= 0; j--) if (arr[j].t < lim2 && isCallSig(arr[j].data)) { bufBytes -= (arr[j].n || 0); bufTotal--; arr.splice(j, 1); }
  }
  if (!arr.length) bufs.delete(id);
}
setInterval(() => { try { for (const id of [...bufs.keys()]) pruneBuf(id); const lim = Date.now() - 300000; for (const [k, v] of lastPush) if (v.t < lim) lastPush.delete(k); } catch (e) {} }, 60000).unref();
process.on("uncaughtException", (e) => { try { console.log("error no controlado:", e && e.message); } catch (_) {} });
function evt(seq, data) { return "id: " + seq + "\ndata: " + JSON.stringify(Object.assign({}, data, { _s: seq })) + "\n\n"; }

// Devuelve true si había alguna conexión abierta (no garantiza que no esté muerta: por eso el búfer).
function deliver(id, data) {
  const seq = nextSeq();
  if (data && (BUFFERED_KINDS.has(data.k) || isCallSig(data))) { // la oferta de llamada, sus candidatos de red y el «colgar» se guardan 90 s: quien abre la app desde el aviso puede contestar y ve si ya colgaron
    pruneBuf(id);
    if (!bufs.has(id)) bufs.set(id, []);
    const arr = bufs.get(id);
    const nb = bufSz(data); arr.push({ seq, t: Date.now(), data, n: nb }); bufTotal++; bufBytes += nb;
    if (arr.length > BUF_MAX_PER_ID) { // al pasar el tope se tira antes lo que se reenvía solo (estados y perfil) que un mensaje de texto
      let qi = arr.findIndex(e => e.data && (BUF_LOW.has(e.data.k) || (e.data.k === "c" && e.data.sub === "ice"))); if (qi < 0) qi = 0;
      const o = arr.splice(qi, 1)[0]; bufTotal--; bufBytes -= (o.n || 0);
    }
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
const PLANES = { gratis7: { n: "Prueba gratuita 20 días", dias: 20 }, prueba: { n: "Prueba 15 días", dias: 15 }, m1: { n: "1 mes", meses: 1 }, m6: { n: "6 meses", meses: 6 }, m12: { n: "12 meses", meses: 12 } };
const PRECIOS = { m1: Number(process.env.PRECIO_M1) || 0, m6: Number(process.env.PRECIO_M6) || 0, m12: Number(process.env.PRECIO_M12) || 0 }; // céntimos, IVA incluido
const PAGO_ON = !!(STRIPE_KEY && STRIPE_WH && (PRECIOS.m1 || PRECIOS.m6 || PRECIOS.m12));
// Oferta de fundadores: las primeras FUND_MAX compras tienen FUND_DTO % de descuento, y quien la consigue la conserva al renovar.
const FUND_MAX = 100, FUND_DTO = 30;
const fundUsados = () => { let n = 0; for (const L of Object.values(lic.codigos)) if (L && L.fund === true) n++; return n; };
const fundAplica = (L) => (!!L && L.fund === true) || fundUsados() < FUND_MAX;
const precioDe = (plan, fund) => fund ? Math.round(PRECIOS[plan] * (100 - FUND_DTO) / 100) : PRECIOS[plan];
const planesPago = (fund) => PAGO_ON ? ["m1", "m6", "m12"].filter((p) => PRECIOS[p] > 0).map((p) => Object.assign({ id: p, n: PLANES[p].n, precio: precioDe(p, !!fund) }, fund ? { antes: PRECIOS[p] } : {})) : [];
// Invita y ganad: quien se apunta con el enlace de otra persona y la añade como contacto, y esa persona, ganan REF_DIAS días cada uno. Tope REF_MAX invitaciones por persona.
const REF_DIAS = 5, REF_MAX = 10;
const PRUEBAS_DIA = process.env.PRUEBAS_DIA === undefined ? 300 : Math.max(0, parseInt(process.env.PRUEBAS_DIA, 10) || 0); // tope de pruebas gratuitas nuevas cada 24 h
const AVISO_DIAS = 7, CORTESIA_MS = 3 * 864e5;           // aviso 7 días antes; 3 días de cortesía tras caducar
const lic = { exigir: false, codigos: {}, sesiones: {}, ips: {}, salt: "" };  // codigos[codigo] = {plan, t, rid, exp, cambios, nota}
try {
  if (DATA_DIR && fs.existsSync(dataFile("licencias.json"))) {
    try {
      const o = JSON.parse(fs.readFileSync(dataFile("licencias.json"), "utf8"));
      lic.exigir = !!o.exigir; lic.codigos = o.codigos || {}; lic.sesiones = o.sesiones || {}; lic.ips = o.ips || {}; lic.salt = o.salt || "";
    } catch (e) { // no se pisa: se aparta el fichero dañado
      console.log("licencias.json no válido: lo aparto como licencias.json.malo");
      try { fs.renameSync(dataFile("licencias.json"), dataFile("licencias.json.malo")); } catch (e2) {}
    }
  }
} catch (e) {}
if (!lic.salt) lic.salt = crypto.randomBytes(16).toString("hex");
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
// ---- Copias de seguridad de las licencias (lo único que no se puede volver a crear) ----------------
// Una copia al día en DATA_DIR/respaldos (se guardan 14). Protege de borrados por error o ficheros dañados.
// Para proteger del fallo del disco entero, el panel de administración permite descargar y restaurar una copia.
// No incluye mensajes, contactos, avisos del móvil ni agenda: eso se vuelve a crear solo.
const respaldoDir = () => path.join(DATA_DIR, "respaldos");
const RESP_DIA = /^licencias-\d{4}-\d{2}-\d{2}\.json$/;
function respaldoLista() { try { return fs.readdirSync(respaldoDir()).filter((f) => RESP_DIA.test(f)).sort(); } catch (e) { return []; } }
function licRespaldo(prefijo) { // sin prefijo: la copia diaria; con prefijo: copia puntual (p. ej. antes de restaurar)
  if (!DATA_DIR) return false;
  try {
    fs.mkdirSync(respaldoDir(), { recursive: true });
    const hoy = new Date().toISOString().slice(0, 10);
    const f = path.join(respaldoDir(), prefijo ? prefijo + "-" + Date.now() + ".json" : "licencias-" + hoy + ".json");
    if (!prefijo && fs.existsSync(f)) return false;
    fs.writeFileSync(f, JSON.stringify(lic), { mode: 0o600 });
    const dia = respaldoLista(); for (const v of dia.slice(0, Math.max(0, dia.length - 14))) { try { fs.unlinkSync(path.join(respaldoDir(), v)); } catch (e) {} }
    const puntuales = fs.readdirSync(respaldoDir()).filter((x) => x.startsWith("antes-de-")).sort();
    for (const v of puntuales.slice(0, Math.max(0, puntuales.length - 5))) { try { fs.unlinkSync(path.join(respaldoDir(), v)); } catch (e) {} }
    return true;
  } catch (e) { console.log("no puedo hacer la copia de seguridad:", e.message); return false; }
}
const respaldoInfo = () => { const l = respaldoLista(); return { n: l.length, ultimo: l.length ? l[l.length - 1].slice(10, 20) : null }; };
if (DATA_DIR) { setTimeout(() => licRespaldo(), 8000).unref(); setInterval(() => licRespaldo(), 6 * 3600e3).unref(); }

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
  const prueba = L.plan === "gratis7", cortesia = prueba ? 0 : CORTESIA_MS; // la prueba gratuita no tiene días de cortesía
  const ms = L.exp - Date.now(), dias = Math.max(0, Math.ceil(ms / 864e5)), x = prueba ? { prueba: true } : {};
  if (ms < -cortesia) return Object.assign({ estado: "caducada", exp: L.exp, dias: 0 }, x);
  if (ms <= AVISO_DIAS * 864e5) return Object.assign({ estado: "aviso", exp: L.exp, dias }, x);
  return Object.assign({ estado: "activa", exp: L.exp, dias }, x);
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
// IP del visitante. Medido en producción (23/12/2026): Render + Cloudflare ponen la IP real en la PENÚLTIMA posición de
// X-Forwarded-For y la IP de Cloudflare en la última; lo que escriba el visitante queda siempre al principio. Por eso
// NO se usa la primera entrada (falseable). Sin proxy (pruebas locales) se usa la única entrada o la conexión directa.
const ipDe = (req) => {
  const p = String(req.headers["x-forwarded-for"] || "").split(",").map((s) => s.trim()).filter(Boolean);
  return (p.length >= 2 ? p[p.length - 2] : p[0]) || req.socket.remoteAddress || "?";
};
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
    const fOn = PAGO_ON && fundAplica(L);
    J(res, 200, Object.assign({ exigir: lic.exigir }, e, { pago: { activo: PAGO_ON, planes: planesPago(fOn) } }, fOn ? { fund: { dto: FUND_DTO, quedan: Math.max(0, FUND_MAX - fundUsados()), mio: !!(L && L.fund) } } : {}, (L && (!L.rid || L.rid === id)) ? { refs: L.refs || 0, refMax: REF_MAX, refDias: REF_DIAS } : {}));
    return true;
  }

  // Prueba gratuita de 20 días (id interno «gratis7» por compatibilidad): solo cuando el cobro está encendido. Una por identidad y como mucho 3 por conexión cada 30 días
  // (de la conexión solo se guarda un resumen irreconocible, no la dirección, y se borra a los 30 días).
  if (p === "/lic/prueba" && req.method === "POST") {
    leerJson(req, res, 1024, (o) => {
      if (!limite(ipc + "pr", 20, 60000)) return J(res, 429, { error: "espera" });   // clave propia (antes compartía contador con /pago/crear)
      const id = String(o.id || ""); if (id.length < 8 || id.length > 64) return J(res, 400, { error: "formato" });
      if (!lic.exigir) return J(res, 200, { exigir: false });
      for (const [c, L] of Object.entries(lic.codigos)) if (L.plan === "gratis7" && L.rid === id) return J(res, 200, Object.assign({ code: fmtCode(c), exigir: true }, licEstado(L)));
      // En IPv6 una misma conexión puede cambiar de dirección dentro de su bloque /64: se cuenta el bloque, no la dirección.
      const m4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ipc), ipb = m4 ? m4[1] : (ipc.includes(":") ? ipc.split(":").slice(0, 4).join(":") : ipc);
      const n = Date.now(), h = crypto.createHash("sha256").update(lic.salt + ipb).digest("hex").slice(0, 24);
      if (Object.keys(lic.ips).length > 50000) lic.ips = {};
      for (const [k, v] of Object.entries(lic.ips)) { const w = v.filter((t) => t > n - 30 * 864e5); if (w.length) lic.ips[k] = w; else delete lic.ips[k]; }
      const lst = lic.ips[h] || [];
      if (lst.length >= 3) return J(res, 429, { error: "limite" });
      // Tope global: protege de que alguien (con la IP falseada) cree miles de pruebas. Con PRUEBAS_DIA=0 no hay tope.
      if (PRUEBAS_DIA > 0) { let hoy = 0; for (const L of Object.values(lic.codigos)) if (L.plan === "gratis7" && L.t > n - 864e5) hoy++; if (hoy >= PRUEBAS_DIA) return J(res, 429, { error: "limite" }); }
      const c = crearCodigo("gratis7", "prueba automática"), L = lic.codigos[c];
      L.rid = id; L.exp = n + PLANES.gratis7.dias * 864e5; lst.push(n); lic.ips[h] = lst; licGuardar();
      J(res, 200, Object.assign({ code: fmtCode(c), exigir: true }, licEstado(L)));
    });
    return true;
  }

  // Invita y ganad. id = quien se apunta; inv = identidad (routingId) de la persona que lo invitó.
  if (p === "/lic/referido" && req.method === "POST") {
    leerJson(req, res, 1024, (o) => {
      if (!limite(ipc + "rf", 10, 60000)) return J(res, 429, { error: "espera" });
      const id = String(o.id || ""), inv = String(o.inv || "");
      if (id.length < 8 || id.length > 64 || inv.length < 8 || inv.length > 64) return J(res, 400, { error: "formato" });
      if (id === inv) return J(res, 200, { ok: false, motivo: "mismo" });
      let LN = null, LI = null;
      for (const L of Object.values(lic.codigos)) { if (!L || !L.rid) continue; if (L.rid === id && (!LN || L.plan === "gratis7")) LN = L; if (L.rid === inv && (!LI || (L.exp || 0) > (LI.exp || 0))) LI = L; }
      if (!LN || LN.plan !== "gratis7" || LN.ref || LN.t < Date.now() - 7 * 864e5) return J(res, 200, { ok: false, motivo: "nuevo" });   // solo cuentas nuevas (prueba de menos de 7 días) y una vez
      if (!LI) return J(res, 200, { ok: false, motivo: "invitador" });
      const eI = licEstado(LI).estado; if (eI !== "activa" && eI !== "aviso") return J(res, 200, { ok: false, motivo: "invitador" });
      if ((LI.refs || 0) >= REF_MAX) return J(res, 200, { ok: false, motivo: "tope" });
      const d = REF_DIAS * 864e5;
      LN.exp = Math.max(LN.exp || 0, Date.now()) + d; LN.ref = 1;
      LI.exp = Math.max(LI.exp || 0, Date.now()) + d; LI.refs = (LI.refs || 0) + 1;
      licGuardar();
      J(res, 200, Object.assign({ ok: true, dias: REF_DIAS }, licEstado(LN)));
    });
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
    leerJson(req, res, 3e6, (o) => {
      const a = o.accion;
      if (a === "crear") {
        const plan = PLANES[o.plan] ? o.plan : null, n = Math.max(1, Math.min(50, parseInt(o.n, 10) || 1));
        if (!plan) return J(res, 400, { error: "plan" });
        const out = []; for (let i = 0; i < n; i++) out.push(fmtCode(crearCodigo(plan, o.nota)));
        return J(res, 200, { codigos: out });
      }
      if (a === "revocar") { const c = norm(o.code); if (!lic.codigos[c]) return J(res, 404, { error: "codigo" }); delete lic.codigos[c]; licGuardar(); return J(res, 200, { ok: true }); }
      if (a === "liberar") { const L = lic.codigos[norm(o.code)]; if (!L) return J(res, 404, { error: "codigo" }); L.rid = null; L.cambios = 0; licGuardar(); return J(res, 200, { ok: true }); }
      if (a === "ampliar") { // suma días a todas las pruebas gratuitas ya canjeadas (en uso y caducadas). Sin confirmar: solo cuenta.
        const ahora = Date.now();
        if (o.total !== undefined) { // «llevar a N días en total»: cada prueba automática pasa a durar N días desde que se activó (nunca se acorta)
          const T = Math.max(1, Math.min(60, parseInt(o.total, 10) || 20));
          const ids = Object.keys(lic.codigos).filter((k) => { const L = lic.codigos[k]; return L && L.exp && L.plan === "gratis7"; });
          const cambian = ids.filter((k) => { const L = lic.codigos[k]; return L.t + T * 864e5 > L.exp; });
          const caducadas = cambian.filter((k) => lic.codigos[k].exp <= ahora).length;
          if (o.confirmar !== true) return J(res, 200, { pruebas: ids.length, cambian: cambian.length, caducadas, total: T });
          licRespaldo("antes-de-ampliar"); // por si te equivocas
          for (const k of cambian) { const L = lic.codigos[k]; L.exp = L.t + T * 864e5; }
          licGuardar();
          return J(res, 200, { ok: true, pruebas: ids.length, ampliadas: cambian.length, caducadas, total: T });
        }
        const d = Math.max(1, Math.min(60, parseInt(o.dias, 10) || 10));
        const ids = Object.keys(lic.codigos).filter((k) => { const L = lic.codigos[k]; return L && L.exp && (L.plan === "gratis7" || L.plan === "prueba"); });
        const enUso = ids.filter((k) => lic.codigos[k].exp > ahora).length;
        if (o.confirmar !== true) return J(res, 200, { enUso, caducadas: ids.length - enUso, dias: d });
        licRespaldo("antes-de-ampliar"); // por si te equivocas
        for (const k of ids) { const L = lic.codigos[k]; L.exp = Math.max(L.exp, ahora) + d * 864e5; } // las caducadas cuentan desde hoy
        licGuardar();
        return J(res, 200, { ok: true, ampliadas: ids.length, enUso, caducadas: ids.length - enUso, dias: d });
      }
      if (a === "exigir") { lic.exigir = !!o.valor; licGuardar(); return J(res, 200, { exigir: lic.exigir }); }
      if (a === "listar") {
        const lista = Object.entries(lic.codigos).sort((x, y) => y[1].t - x[1].t).slice(0, 500)
          .map(([c, L]) => ({ code: fmtCode(c), plan: L.plan, nota: L.nota || "", creado: L.t, exp: L.exp, usado: !!L.rid, cambios: L.cambios || 0, estado: licEstado(L).estado, refs: L.refs || 0, fund: L.fund === true }));
        return J(res, 200, { exigir: lic.exigir, pagoActivo: PAGO_ON, persistente: !!DATA_DIR, total: Object.keys(lic.codigos).length, codigos: lista, respaldos: respaldoInfo() });
      }
      if (a === "actividad") {
        const dias = Object.keys(ana).sort().reverse().slice(0, 30).map((k) => Object.assign({ dia: k }, ana[k]));
        return J(res, 200, { dias, avisos: pushSubs.size, nota: "Solo totales. Si el servidor se reinicia a mitad de día, ese día puede contar de más a las personas y chats." });
      }
      if (a === "respaldo") return J(res, 200, { version: 1, fecha: new Date().toISOString(), datos: lic });
      if (a === "restaurar") {
        const d = o.datos;
        if (o.confirmar !== true || !d || typeof d !== "object" || !d.codigos || typeof d.codigos !== "object" || Array.isArray(d.codigos)) return J(res, 400, { error: "formato" });
        const ks = Object.keys(d.codigos); if (ks.length > 50000) return J(res, 400, { error: "formato" });
        for (const k of ks) { const L = d.codigos[k]; if (!/^[A-Z0-9]{8,32}$/.test(k) || !L || typeof L !== "object" || !PLANES[L.plan]) return J(res, 400, { error: "formato" }); }
        licRespaldo("antes-de-restaurar"); // por si te equivocas de archivo
        const obj = (x) => (x && typeof x === "object" && !Array.isArray(x)) ? x : {};
        lic.exigir = !!d.exigir; lic.codigos = d.codigos; lic.sesiones = obj(d.sesiones); lic.ips = obj(d.ips);
        if (typeof d.salt === "string" && d.salt) lic.salt = d.salt;
        licGuardar();
        return J(res, 200, { ok: true, codigos: ks.length, exigir: lic.exigir });
      }
      J(res, 400, { error: "accion" });
    });
    return true;
  }

  // Cobro con tarjeta (Stripe Checkout, pago único por adelantado). Solo si hay claves y precios configurados.
  if (p === "/pago/crear" && req.method === "POST") {
    leerJson(req, res, 1024, (o) => {
      if (!PAGO_ON) return J(res, 503, { error: "pago-no-activo" });
      if (!limite(ipc + "pg", 10, 60000)) return J(res, 429, { error: "espera" });
      const plan = o.plan; if (!["m1", "m6", "m12"].includes(plan) || !(PRECIOS[plan] > 0)) return J(res, 400, { error: "plan" });
      const fund = fundAplica(lic.codigos[norm(o.lic)]);
      if (o.consent !== true) return J(res, 400, { error: "consentimiento" }); // sin la casilla de acceso inmediato / desistimiento no se cobra
      const f = new URLSearchParams({
        mode: "payment", success_url: PUBLIC_URL + "/gracias.html?s={CHECKOUT_SESSION_ID}", cancel_url: PUBLIC_URL + "/",
        "line_items[0][quantity]": "1", "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": String(precioDe(plan, fund)),
        "line_items[0][price_data][product_data][name]": "Sigilo · acceso " + PLANES[plan].n + (fund ? " (precio de fundador −" + FUND_DTO + " %)" : ""), "metadata[plan]": plan, "metadata[fundador]": fund ? "si" : "no",
        "metadata[consent_inicio_inmediato]": "si", "metadata[consent_fecha]": new Date().toISOString(), "metadata[consent_texto]": "v1",
        "custom_text[submit][message]": "Pides que tu acceso empiece ya. Si desistes dentro de 14 días pagarás la parte proporcional del tiempo disfrutado; pierdes el derecho cuando el servicio se haya prestado por completo. Pago único, sin renovación automática.",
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
          if (plan) { const cc = crearCodigo(plan, "stripe"); lic.sesiones[s.id] = cc; if (s.metadata && s.metadata.fundador === "si") lic.codigos[cc].fund = true; licGuardar(); }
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

// --- Actividad: SOLO totales por día (nada de quién ni con quién) y solo visibles con la clave de administración.
// Para contar "personas distintas" y "chats" se usan conjuntos EN MEMORIA con una sal que cambia cada día; esos conjuntos no se guardan nunca.
const anaFile = () => path.join(DATA_DIR, "analiticas.json");
let ana = {};
try { if (DATA_DIR && fs.existsSync(anaFile())) { const o = JSON.parse(fs.readFileSync(anaFile(), "utf8")); if (o && typeof o === "object" && !Array.isArray(o)) ana = o; } } catch (e) { console.log("no puedo leer analiticas.json:", e.message); }
const anaHoy = () => new Date().toLocaleDateString("sv-SE", { timeZone: "Europe/Madrid" });
let anaDia = "", anaSal = null, anaPers = new Set(), anaPares = new Set(), anaDir = new Set(), anaBi = new Set(), anaTimer = 0;
function anaSave() {
  if (!DATA_DIR || anaTimer) return;
  anaTimer = setTimeout(() => { anaTimer = 0; try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(anaFile(), JSON.stringify(ana), { mode: 0o600 }); } catch (e) {} }, 5000);
}
function anaCuenta(to, data) {
  try {
    if (!data || typeof data.k !== "string") return;
    const k = data.k;
    const col = k === "m" ? "mensajes" : k === "hi" ? "saludos" : (k === "c" && data.sub === "offer") ? "llamadas" : k === "s" ? "estados" : k === "ev" ? "citas" : k === "it" ? "presentaciones" : (k === "sn" || k === "pn") ? "notas" : null;
    if (!col) return;
    const dia = anaHoy();
    if (dia !== anaDia) {
      anaDia = dia; anaSal = crypto.randomBytes(16); anaPers = new Set(); anaPares = new Set(); anaDir = new Set(); anaBi = new Set();
      const ks = Object.keys(ana).sort(); while (ks.length > 120) delete ana[ks.shift()];   // se guardan como mucho 120 días
    }
    const d = ana[dia] || (ana[dia] = {});
    d[col] = (d[col] || 0) + 1;
    if (typeof data.from === "string" && data.from.length > 20 && data.from.length < 200 && typeof to === "string" && to.length < 80 && anaPers.size < 100000) {
      const hf = crypto.createHash("sha256").update(data.from).digest("hex").slice(0, 16);
      const h = (s) => crypto.createHmac("sha256", anaSal).update(s).digest("hex").slice(0, 16);
      const hp = h("p" + hf); if (!anaPers.has(hp)) { anaPers.add(hp); d.personas = (d.personas || 0) + 1; }
      if (k === "m") {
        const par = h("c" + [hf, to].sort().join("|")), dir = h("d" + hf + ">" + to), rev = h("d" + to + ">" + hf);
        if (!anaPares.has(par)) { anaPares.add(par); d.chats = (d.chats || 0) + 1; }
        anaDir.add(dir);
        if (anaDir.has(rev) && !anaBi.has(par)) { anaBi.add(par); d.idayvuelta = (d.idayvuelta || 0) + 1; }
      }
    }
    anaSave();
  } catch (e) {}
}

// --- Agenda: el servidor guarda SOLO horas sueltas (sin título, sin persona) por identidad para avisar con la app cerrada ---
const agenda = new Map(); // id -> { h: sha256(token) , at: [ms...] }
const agFile = () => path.join(DATA_DIR, "agenda.json");
try { if (DATA_DIR && fs.existsSync(agFile())) { const o = JSON.parse(fs.readFileSync(agFile(), "utf8")); for (const [k, v] of Object.entries(o)) if (v && typeof v.h === "string" && Array.isArray(v.at)) agenda.set(k, v); } } catch (e) { console.log("no puedo leer agenda.json:", e.message); }
let agTimer = 0;
function agSave() {
  if (!DATA_DIR || agTimer) return;
  agTimer = setTimeout(() => { agTimer = 0; try { const o = {}; for (const [k, v] of agenda) if (v.at.length) o[k] = v; fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(agFile(), JSON.stringify(o), { mode: 0o600 }); } catch (e) {} }, 1500);
}
setInterval(() => {
  const now = Date.now(); let ch = false;
  for (const [id, v] of agenda) {
    const due = v.at.filter((t) => t <= now);
    if (!due.length) continue;
    v.at = v.at.filter((t) => t > now); ch = true;
    if (now - Math.min(...due) < 20 * 60 * 1000) pushNotify(id, "a"); // si el servidor estuvo caído más de 20 min, ese aviso ya no tiene sentido
    if (!v.at.length) agenda.delete(id);
  }
  if (ch) agSave();
}, 15000).unref();
function agenda_post(req, res) {
  if (!limite(ipDe(req) + "ag", 60, 60000)) { res.writeHead(429); return res.end("espera"); }
  leerJson(req, res, 8192, (o) => {
    const id = String(o.id || ""), tok = String(o.tok || "");
    if (!/^[0-9a-f]{16,64}$/.test(id) || tok.length < 16 || tok.length > 80 || !Array.isArray(o.at)) { res.writeHead(400); return res.end("bad"); }
    if (!pushSubs.get(id) || !pushSubs.get(id).size) { res.writeHead(404); return res.end("sin avisos"); }
    const now = Date.now();
    const at = [...new Set(o.at.map(Number).filter((t) => Number.isFinite(t) && t > now - 60000 && t < now + 400 * 86400000))].sort((a, b) => a - b).slice(0, 60);
    const h = crypto.createHash("sha256").update(tok).digest("hex"), cur = agenda.get(id);
    if (cur && cur.h !== h) { res.writeHead(403); return res.end("no"); }
    if (!cur && agenda.size >= 20000) { res.writeHead(503); return res.end("lleno"); }
    if (at.length) agenda.set(id, { h, at }); else if (cur) agenda.set(id, { h, at: [] });
    agSave(); res.writeHead(200); res.end("ok");
  });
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

  if (u.pathname === "/agenda" && req.method === "POST") return agenda_post(req, res);

  // Códigos cortos para añadir un contacto sin pasar el código largo. Solo en memoria (no se escribe en disco), 15 min y un solo uso.
  // Guardan únicamente el código de contacto (público) que ya va en el enlace de invitación; se borran al canjearse o caducar.
  if (u.pathname === "/cod/crear" && req.method === "POST") {
    if (!licPermite(req.headers["x-lic"])) { res.writeHead(402); return res.end("licencia"); }
    if (!limite(ipDe(req) + "cc", 12, 600000)) return J(res, 429, { error: "espera" });
    return leerJson(req, res, 4096, (o) => {
      const v = o && o.v;
      if (typeof v !== "string" || v.length < 40 || v.length > 2000) return J(res, 400, { error: "bad" });
      const n = Date.now();
      const mios = [];
      for (const [k, e] of CORTOS) { if (e.exp < n) CORTOS.delete(k); else if (e.v === v) mios.push(k); }   // caducados fuera; hasta 5 activos por persona
      while (mios.length >= 5) CORTOS.delete(mios.shift());                                                  // el más antiguo deja paso al nuevo
      if (CORTOS.size >= CORTO_MAX) return J(res, 503, { error: "lleno" });
      let c; do { c = cortoNuevo(); } while (CORTOS.has(c));
      CORTOS.set(c, { v, exp: n + CORTO_TTL });
      J(res, 200, { code: c, exp: n + CORTO_TTL });
    });
  }
  if (u.pathname === "/cod/canjear" && req.method === "POST") {
    if (!limite(ipDe(req) + "cx", 15, 60000)) return J(res, 429, { error: "espera" });
    return leerJson(req, res, 1024, (o) => {
      const c = String((o && o.c) || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
      if (!/^[A-Z0-9]{8}$/.test(c)) return J(res, 400, { error: "bad" });
      const e = CORTOS.get(c);
      if (!e || e.exp < Date.now()) { CORTOS.delete(c); return J(res, 404, { error: "no" }); }
      CORTOS.delete(c);   // un solo uso
      J(res, 200, { v: e.v });
    });
  }

  if (u.pathname === "/send" && req.method === "POST") {
    if (!licPermite(req.headers["x-lic"])) { res.writeHead(402); return res.end("licencia"); }
    if (!limite(ipDe(req) + "s", 300, 60000)) { res.writeHead(429); return res.end("espera"); }
    leer(req, res, 4194304, (buf) => {
      try {
        const { to, data } = JSON.parse(buf.toString("utf8"));
        const ok = deliver(to, data);
        anaCuenta(to, data);
        const pushed = (data && (data.k === "m" || data.k === "ev" || data.k === "it" || (data.k === "c" && data.sub === "offer"))) ? pushNotify(to, data.k === "c" ? "c" : "m") : 0; // aviso sin contenido (también al recibir una llamada)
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
  if (path.extname(file) === ".mp4") {   // vídeo: se sirve por trozos (el iPhone exige «Range» para reproducirlo) y sin cargarlo entero en memoria
    return fs.stat(file, (e, st) => {
      if (e || !st.isFile()) { res.writeHead(404); return res.end("not found"); }
      const size = st.size, m = /^bytes=(\d*)-(\d*)$/.exec(String(req.headers.range || ""));
      let s = 0, en = size - 1, code = 200;
      if (m && (m[1] || m[2])) {
        if (m[1] === "") { s = Math.max(0, size - Number(m[2])); } else { s = Number(m[1]); if (m[2]) en = Math.min(size - 1, Number(m[2])); }
        if (!(s <= en && s < size)) { res.writeHead(416, { "Content-Range": "bytes */" + size }); return res.end(); }
        code = 206;
      }
      const h = { "Content-Type": "video/mp4", "Accept-Ranges": "bytes", "Content-Length": en - s + 1, "Cache-Control": "public, max-age=3600" };
      if (code === 206) h["Content-Range"] = "bytes " + s + "-" + en + "/" + size;
      res.writeHead(code, h);
      if (req.method === "HEAD") return res.end();
      const rs = fs.createReadStream(file, { start: s, end: en });
      rs.on("error", () => res.destroy());
      res.on("close", () => rs.destroy());
      rs.pipe(res);
    });
  }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end("not found"); }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(file)] || "application/octet-stream" });
    res.end(data);
  });
}).listen(PORT, HOST, () => console.log("relay escuchando en " + HOST + ":" + PORT));
