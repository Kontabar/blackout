# Blackout — pasar a app nativa con Capacitor

Esto envuelve la web que ya funciona (`mensajeria-demo/`) en una app nativa de
Android e iOS. El objetivo del salto es el **bloqueo de captura en negro**, que
una web no puede hacer y una app nativa sí.

> Nota honesta: estos pasos se ejecutan en TU equipo, con Android Studio y/o
> Xcode instalados. El bloqueo de captura solo se ve en un móvil o emulador
> real, no en un navegador.

## Requisitos
- Node.js 18+
- Android: Android Studio + SDK (para el APK).
- iOS: un Mac con Xcode (Apple no deja compilar iOS en Windows).

## 1. Instalar dependencias
Desde la carpeta que contiene `package.json` y `capacitor.config.json`:
```
npm install
```

## 2. Apuntar la app a tu relay
En una app nativa no hay servidor local. Hospeda `relay.js` en un servidor con
HTTPS y, al principio de `mensajeria-demo/index.html` (antes del `<script>`
principal), define la URL:
```html
<script>window.BLACKOUT_RELAY = "https://relay.tudominio.com";</script>
```
La web servida por `relay.js` no necesita esto (usa el mismo origen).

## 3. Android — captura en NEGRO
```
npx cap add android
```
Reemplaza el archivo generado
`android/app/src/main/java/com/blackout/app/MainActivity.java`
por el de `native/MainActivity.java` (añade `FLAG_SECURE`).
Luego:
```
npx cap sync
npx cap open android
```
Ejecuta en un móvil/emulador y prueba a hacer una captura: saldrá **en negro**.

## 4. iOS — tapado en segundo plano + aviso de captura
```
npx cap add ios
```
En `ios/App/App/AppDelegate.swift` incorpora lo de
`native/AppDelegate+Privacy.swift` y llama a `setupPrivacy()` al final de
`didFinishLaunchingWithOptions`. iOS **no** permite el negro en la captura
(limitación de Apple); esto tapa la app en segundo plano y detecta la captura
para avisar al contacto.
```
npx cap sync
npx cap open ios
```

## 5. Cada vez que cambies la web
```
npx cap sync
```

## Pendiente para producción (no es de este paso)
- Servidor **TURN** además de STUN para que las llamadas crucen redes móviles.
- Iconos **PNG** 192/512 (ahora el icono es SVG).
- Auditoría de seguridad externa antes de prometer nada serio.
- Cifrado **post-cuántico** si quieres ir por delante de Signal.
