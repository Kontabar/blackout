# Blackout — desplegar para que funcione entre móviles reales

En local todo va por `127.0.0.1`. Para que dos teléfonos de verdad se comuniquen
hacen falta tres cosas: un **relay con HTTPS**, apuntar la app a él, y un
**TURN** para que las llamadas crucen redes móviles. Todo es software libre.

---

## 1. Relay con HTTPS

El relay (`relay.js`) solo reenvía bloques cifrados; no puede leerlos y no guarda
nada en disco. Necesita un dominio con TLS, p. ej. `relay.tudominio.com`.

### Opción Docker
```
docker build -t blackout-relay .
docker run -d -p 8790:8790 --name relay blackout-relay
```

### TLS por delante (Caddy, el más simple)
`Caddyfile`:
```
relay.tudominio.com {
    reverse_proxy 127.0.0.1:8790
}
```
Caddy saca el certificado solo. Con esto ya tienes `https://relay.tudominio.com`.

### Si usas nginx, desactiva el buffer (el relay usa SSE)
```
location / {
    proxy_pass http://127.0.0.1:8790;
    proxy_http_version 1.1;
    proxy_set_header Connection '';
    proxy_buffering off;      # imprescindible para Server-Sent Events
    proxy_read_timeout 1h;
}
```

---

## 2. Apuntar la app al relay y al TURN

Al principio de `mensajeria-demo/index.html`, antes del `<script>` principal:
```html
<script>
  window.BLACKOUT_RELAY = "https://relay.tudominio.com";
  window.BLACKOUT_ICE = {
    iceServers: [
      { urls: "stun:relay.tudominio.com:3478" },
      { urls: "turn:relay.tudominio.com:3478",
        username: "USUARIO_TEMPORAL", credential: "CLAVE_TEMPORAL" }
    ]
  };
</script>
```

---

## 3. TURN con coturn (relé de voz para las llamadas)

En muchas redes móviles la conexión directa de voz no se establece y hace falta
un TURN. Instala **coturn** en el mismo servidor.

`turnserver.conf` (mínimo):
```
listening-port=3478
fingerprint
use-auth-secret
static-auth-secret=PON_AQUI_UN_SECRETO_LARGO
realm=relay.tudominio.com
```

> **Importante (seguridad):** no pongas un usuario/clave fijos en la app. Usa
> **credenciales TURN temporales**: tu servidor genera, con el `static-auth-secret`,
> un usuario y clave que caducan en unos minutos y se los da al cliente al abrir
> la app. Así nadie reutiliza tu TURN aunque lea el código de la app.

---

## 4. Pendiente antes de lanzar en serio
- **Iconos PNG** 192 y 512 px (ahora el icono es SVG).
- **Credenciales TURN temporales** servidas por un pequeño endpoint.
- **Auditoría de seguridad externa** antes de prometer nada a clientes.
- Opcional: cifrado **post-cuántico** para ir por delante de Signal.
- Persistencia opcional de contactos (hoy se pierden al recargar, por diseño
  de "sin residuos"); si se añade, cifrada y con bloqueo de la app.
