# Desplegar Blackout como web app (en 2 días, sin tiendas ni Apple)

La app **ya es una web app**. El propio `relay.js` sirve la página **y** reenvía los
mensajes cifrados, así que al subirlo a un servidor tienes **todo en una sola URL con
HTTPS**. No hay que tocar nada en el código del cliente: la app habla con el relay que
la sirvió (mismo origen).

Lo que entregas al final es un enlace tipo `https://blackout-xxxx.onrender.com`. Quien
lo abra, lo añade a la pantalla de inicio ("Añadir a inicio") y lo usa como una app.

---

## Qué necesitas (lo pones tú, no puedo crear cuentas por ti)

1. Una cuenta gratuita de **GitHub** (para guardar el código).
2. Una cuenta gratuita de **Render.com** (hospeda el relay con HTTPS automático).

No hace falta comprar dominio: Render te da uno `*.onrender.com` con candado HTTPS.

---

## Pasos (camino más rápido: Render + Docker)

Ya tienes en el proyecto todo lo necesario: `relay.js`, la carpeta `mensajeria-demo/`
y un `Dockerfile` listo.

1. **Sube el proyecto a GitHub.** Crea un repositorio nuevo (privado vale) y sube estos
   archivos y carpetas: `relay.js`, `Dockerfile`, `mensajeria-demo/`.
2. **Entra en Render.com** → *New* → *Web Service* → conecta tu GitHub y elige el repo.
3. Render detecta el `Dockerfile` solo. Deja todo por defecto y pulsa **Create Web
   Service**. (Plan: el gratis sirve para probar; ver nota abajo.)
4. En 1–2 minutos te da una URL `https://....onrender.com`. **Esa es tu app.** Ábrela,
   compártela, añádela a la pantalla de inicio.

Listo: cifrado de extremo a extremo, mensajes/fotos que se borran a los 15 s, llamadas,
código de seguridad y cuentas por invitación, todo funcionando por internet.

---

## Alternativas equivalentes (si prefieres otra)

- **Railway.app**: igual que Render, detecta el `Dockerfile`, da URL con HTTPS.
- **Fly.io**: `fly launch` desde el proyecto; algo más técnico.
- **VPS propio** (Hetzner/DigitalOcean, ~4–6 €/mes) con **Caddy** para HTTPS
  automático: es lo de `DEPLOY.md`. Más control, un poco más de trabajo.

---

## Notas honestas

- **Plan gratis de Render**: el servidor "se duerme" tras un rato sin uso; la primera
  carga tarda y las conexiones abiertas (recepción de mensajes en vivo) se cortan al
  dormirse. Para uso real entre personas, el plan de pago (~7 $/mes) o un VPS pequeño
  lo mantienen siempre despierto. Para **probar con alguien estos 2 días**, el gratis
  llega.
- **Nada se guarda en disco.** Los mensajes para alguien desconectado se guardan solo
  en memoria y se pierden si el servidor se reinicia. Es coherente con el diseño "sin
  residuos", pero quien esté offline puede perder un mensaje pendiente.
- **Llamadas detrás de redes difíciles**: WebRTC necesita a veces un servidor TURN
  (ver `DEPLOY.md`). Entre móviles normales suele ir sin él.
- Esto te da algo **funcional y probable entre personas en 2 días**, no auditado ni en
  tiendas. La app Android (APK con bloqueo de capturas en negro) y la auditoría son la
  siguiente fase.
