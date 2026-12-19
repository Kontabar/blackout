# Blackout

Mensajería cifrada para **gente importante que busca la máxima privacidad**.
Cifrado de extremo a extremo, identidad anónima, mensajes y fotos que se autodestruyen,
llamadas limitadas, bloqueo de capturas y red cerrada **solo por invitación**.

> Prototipo funcional. No auditado. Léelo entero antes de usarlo con datos reales.

## Qué hace

- **Cifrado de extremo a extremo** (ECDH P-256 + AES-GCM 256). El servidor solo ve ruido.
- **Identidad anónima**: sin número ni nombre; tu "código" es tu clave pública (con QR).
- **Autodestrucción a los 15 s** tras leerse, en los dos aparatos.
- **Fotos** con el mismo cifrado y borrado.
- **Cuentas por invitación del administrador** (una organización firma a sus miembros).
- **Código de seguridad** por contacto, contra suplantación.
- **Llamadas de voz** cifradas (WebRTC) con corte a los 2 minutos.
- Interfaz estilo WhatsApp, en oro sobre negro.

## Estructura

```
relay.js              Servidor: sirve la app y reenvía los bloques cifrados. No guarda nada.
Dockerfile            Imagen lista para desplegar (Render, Railway, Fly, VPS…).
mensajeria-demo/      La web app (PWA)
  index.html          Toda la app (cifrado, chat, fotos, llamadas, organización)
  qrcode.js           Generación de QR (local)
  manifest.webmanifest, sw.js, icon.svg   PWA
native/               Plantillas nativas Capacitor (FLAG_SECURE Android, privacidad iOS) — fase posterior
server.js             Servidor estático antiguo (sustituido por relay.js)
```

## Probar en local

```
node relay.js
```

Abre `http://127.0.0.1:8790` en dos pestañas y prueba entre ellas.

## Desplegar como web app (recomendado)

Ver **[DEPLOY-WEB.md](DEPLOY-WEB.md)**: el camino más rápido es subir este repo a GitHub
y crear un *Web Service* en Render.com, que detecta el `Dockerfile` y te da una URL con
HTTPS. Como `relay.js` sirve también la página, **todo queda en una sola URL** y no hay
que configurar nada en el cliente.

Otras vías: `DEPLOY.md` (VPS + Caddy, TURN) y `CAPACITOR.md` (app Android nativa).

## Qué protege y qué no

Protege contra espías de red, servidor reventado o móvil robado y bloqueado. **No** protege
contra un teléfono ya infectado con espía de nivel estado (tipo Pegasus) ni contra una foto
a la pantalla con otro móvil — eso no lo evita ninguna app. No se promete ni se vende como
"imposible de interceptar por la policía".
