// Service worker "network-first": siempre intenta la última versión de la red;
// la caché es solo respaldo cuando no hay conexión. No toca el relay (tiempo real).
const CACHE = "blackout-v2";
const SHELL = ["./", "./index.html", "./manifest.webmanifest", "./icon.svg", "./qrcode.js"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).catch(()=>{}));
  self.skipWaiting();
});

self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(ks =>
    Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))));
  self.clients.claim();
});

self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  // No interceptar el relay (mensajes/llamadas en vivo) ni lo que no sea GET.
  if (e.request.method !== "GET" || url.pathname === "/subscribe" || url.pathname === "/send") return;
  e.respondWith(
    fetch(e.request).then(res => {
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put(e.request, copy)).catch(()=>{});
      return res;
    }).catch(() => caches.match(e.request))
  );
});
