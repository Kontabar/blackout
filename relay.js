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
const BUFFERED_KINDS = new Set(["m", "hi", "r", "d"]); // mensajes, saludo, acuse de lectura y de entrega (no señales de llamada)
let lastSeq = 0, bufTotal = 0;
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
const MAX_PUSH_IDS = 5000;
try { // cargar suscripciones guardadas (solo si hay DATA_DIR)
  if (DATA_DIR && fs.existsSync(dataFile("push.json"))) {
    const o = JSON.parse(fs.readFileSync(dataFile("push.json"), "utf8"));
    for (const [id, arr] of Object.entries(o)) if (Array.isArray(arr)) pushSubs.set(id, new Set(arr.filter((x) => typeof x === "string")));
  }
} catch (e) { console.log("push.json no válido, empiezo sin suscripciones"); }
let saveTimer = null;
function savePushSubs() {
  if (!DATA_DIR || saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try { fs.mkdirSync(DATA_DIR, { recursive: true }); const o = {}; for (const [id, set] of pushSubs) if (set.size) o[id] = [...set]; fs.writeFileSync(dataFile("push.json"), JSON.stringify(o), { mode: 0o600 }); }
    catch (e) { console.log("no puedo guardar push.json:", e.message); }
  }, 2000);
}
const testLast = new Map();
const pushStats = { ok: 0, gone: 0, fail: 0, porServicio: {} };
const statHost = (endpoint, k) => { try { const h = new URL(endpoint).hostname; const o = (pushStats.porServicio[h] = pushStats.porServicio[h] || { ok: 0, gone: 0, fail: 0 }); o[k]++; } catch (e) {} };

// Devuelve cuántos teléfonos tienen avisos registrados para ese id (0 = no recibirá aviso).
function pushNotify(id) {
  const set = pushSubs.get(id); if (!set || !set.size) return 0;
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
  if (i) { arr.splice(0, i); bufTotal -= i; }
  if (!arr.length) bufs.delete(id);
}
function evt(seq, data) { return "id: " + seq + "\ndata: " + JSON.stringify(Object.assign({}, data, { _s: seq })) + "\n\n"; }

// Devuelve true si había alguna conexión abierta (no garantiza que no esté muerta: por eso el búfer).
function deliver(id, data) {
  const seq = nextSeq();
  if (data && BUFFERED_KINDS.has(data.k)) {
    pruneBuf(id);
    if (!bufs.has(id)) bufs.set(id, []);
    const arr = bufs.get(id);
    arr.push({ seq, t: Date.now(), data }); bufTotal++;
    if (arr.length > BUF_MAX_PER_ID) { arr.shift(); bufTotal--; }
    while (bufTotal > BUF_MAX_TOTAL && bufs.size) { // tope global: descarta los más antiguos
      const k = bufs.keys().next().value; bufTotal -= bufs.get(k).length; bufs.delete(k);
    }
  }
  const set = subs.get(id);
  if (!set || !set.size) return false;
  for (const r of set) { try { r.write(evt(seq, data)); } catch (e) {} }
  return true;
}

http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");

  if (u.pathname === "/subscribe") {
    const id = u.searchParams.get("id") || "";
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
    let b = "";
    req.on("data", c => (b += c));
    req.on("end", () => {
      try {
        const { to, data } = JSON.parse(b);
        const ok = deliver(to, data);
        const pushed = (data && data.k === "m") ? pushNotify(to) : 0; // aviso sin contenido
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
    return res.end(JSON.stringify({ suscritos: pushSubs.size, persistente: !!DATA_DIR, ...pushStats }));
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
