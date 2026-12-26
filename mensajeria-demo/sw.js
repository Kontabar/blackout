// Service worker "network-first": siempre intenta la última versión de la red;
// la caché es solo respaldo cuando no hay conexión. No toca el relay (tiempo real).
const CACHE = "blackout-v36";
const SHELL = ["./", "./index.html", "./manifest.webmanifest", "./icon.svg", "./qrcode.js"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).catch(()=>{}));
  self.skipWaiting();
});

self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(ks =>
    Promise.all(ks.filter(k => k !== CACHE && k !== "bo-meta").map(k => caches.delete(k)))));
  self.clients.claim();
});

// Aviso push SIN contenido: solo dice que hay algo nuevo. Si la app está abierta y a la vista
// no se muestra nada (en iPhone sí se muestra siempre, Safari lo exige).
self.addEventListener("push", e => {
  e.waitUntil((async () => {
    const cs = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const ios = /iPhone|iPad|iPod/.test(self.navigator.userAgent);
    if (!ios && cs.some(c => c.visibilityState === "visible" && c.focused)) return;
    // si la persona ha cambiado el nombre/icono de la app, el aviso sale con ellos (guardados en la caché "bo-meta")
    let nom = "Sigilo", ico = "icon-180.png";
    try { const r = await (await caches.open("bo-meta")).match(new Request(self.location.origin + "/__meta")); if (r) { const j = await r.json(); if (j.n) nom = String(j.n).slice(0, 30); if (j.i) ico = j.i; } } catch (_) {}
    // ¿mensaje o llamada? el servidor solo dice "m" o "c" (nunca quién ni qué); si no responde pronto, aviso de mensaje
    let kind = "m";
    try {
      const idr = await (await caches.open("bo-meta")).match(new Request(self.location.origin + "/__id"));
      const id = idr ? (await idr.text()).trim() : "";
      if (id) {
        const ctl = new AbortController(); const to = setTimeout(() => ctl.abort(), 2500);
        const r = await fetch("/push-kind?id=" + encodeURIComponent(id), { cache: "no-store", signal: ctl.signal }); clearTimeout(to);
        if (r.ok) { const k = (await r.json()).k; kind = k === "c" ? "c" : k === "a" ? "a" : "m"; }
      }
    } catch (_) {}
    const call = kind === "c", agd = kind === "a";
    const body = call ? "📞 Te está llegando una llamada" : agd ? "⏰ Tienes un recordatorio" : "Tienes un mensaje nuevo";
    try {
      await self.registration.showNotification(nom, call
        ? { body, tag: "sigilo-call", renotify: true, requireInteraction: true, icon: ico, vibrate: [500, 200, 500, 200, 500, 200, 500] }
        : { body, tag: agd ? "sigilo-ag" : "blackout-msg", renotify: true, icon: ico, vibrate: agd ? [200, 100, 200, 100, 200] : [120, 60, 120] });
    } catch (_) {
      await self.registration.showNotification("Sigilo", { body });   // plan B sin icono ni opciones: el aviso nunca se queda sin mostrar
    }
  })());
});
self.addEventListener("notificationclick", e => {
  e.notification.close();
  e.waitUntil((async () => {
    const cs = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    if (cs.length) return cs[0].focus();
    return self.clients.openWindow("./");
  })());
});

self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  // No interceptar el relay (mensajes/llamadas en vivo) ni lo que no sea GET.
  if (e.request.method !== "GET" || url.pathname === "/subscribe" || url.pathname === "/send" ||
      url.pathname === "/vapid-public" || url.pathname === "/push-kind" || url.pathname === "/push-subscribe" || url.pathname === "/ice" ||
      url.pathname.startsWith("/lic/") || url.pathname.startsWith("/pago/") || url.pathname.startsWith("/admin") || url.pathname === "/gracias.html" ||
      url.pathname.startsWith("/novedades/")) return;   // el vídeo se pide por trozos y lo sirve el servidor directamente; el cartel de novedades siempre fresco
  e.respondWith(
    fetch(e.request).then(res => {
      if (!res.ok) return caches.match(e.request).then(c => c || res); // error del servidor (p. ej. arrancando): no se guarda; se usa la copia buena si existe
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put(e.request, copy)).catch(()=>{});
      return res;
    }).catch(() => caches.match(e.request))
  );
});
