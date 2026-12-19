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

const subs = new Map();   // routingId -> response SSE abierta
const queue = new Map();  // routingId -> [data] mientras está desconectado (solo en memoria)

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
      try { const { to, data } = JSON.parse(b); const ok = deliver(to, data); res.writeHead(200); res.end(ok ? "delivered" : "queued"); }
      catch (e) { res.writeHead(400); res.end("bad"); }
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
