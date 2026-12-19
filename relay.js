// Relay mínimo: reenvía bloques cifrados y NO los guarda tras entregarlos.
// Solo ve IDs de enrutado (hash) y ruido cifrado. Nada en disco.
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
  ".json": "application/json; charset=utf-8",
};

const crypto = require("crypto");

const subs = new Map();   // routingId -> response SSE abierta
const queue = new Map();  // routingId -> [data] mientras está desconectado (solo en memoria)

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
  const kp = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  vapidPriv = kp.privateKey;
  const j = kp.publicKey.export({ format: "jwk" });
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

function pushNotify(id) {
  const set = pushSubs.get(id); if (!set) return;
  for (const endpoint of [...set]) {
    fetch(endpoint, { method: "POST", headers: { Authorization: vapidHeader(endpoint), TTL: "86400", Urgency: "high", "Content-Length": "0" } })
      .then((r) => { if (r.status === 404 || r.status === 410) set.delete(endpoint); })
      .catch(() => {});
  }
}

function deliver(id, data) {
  const res = subs.get(id);
  if (res) { res.write("data: " + JSON.stringify(data) + "\n\n"); return true; }
  if (!queue.has(id)) queue.set(id, []);
  queue.get(id).push(data);
  return false;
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
    subs.set(id, res);
    const q = queue.get(id) || []; queue.delete(id);
    for (const d of q) res.write("data: " + JSON.stringify(d) + "\n\n");
    const ping = setInterval(() => { try { res.write(": ping\n\n"); } catch (e) {} }, 25000);
    req.on("close", () => { clearInterval(ping); if (subs.get(id) === res) subs.delete(id); });
    return;
  }

  if (u.pathname === "/send" && req.method === "POST") {
    let b = "";
    req.on("data", c => (b += c));
    req.on("end", () => {
      try {
        const { to, data } = JSON.parse(b);
        const ok = deliver(to, data);
        if (data && data.k === "m") pushNotify(to); // aviso sin contenido
        res.writeHead(200); res.end(ok ? "delivered" : "queued");
      }
      catch (e) { res.writeHead(400); res.end("bad"); }
    });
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
