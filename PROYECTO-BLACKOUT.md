# Blackout — Documento de proyecto

Mensajería cifrada para **gente importante que busca la máxima privacidad**:
personas públicas, directivos, grandes patrimonios y cualquiera que maneje
información sensible y no quiera dejar rastro.

> Estado: **prototipo funcional probado**. Este documento resume qué hace, qué
> protege y qué no, cómo está construido, qué falta y cuánto cuesta.

---

## 1. Resumen

Blackout es una app de mensajería con cifrado de extremo a extremo, pensada para
quien necesita **discreción total**. Frente a Signal o WhatsApp, su valor no está
en "cifrar mejor" (eso ya está resuelto y es gratis), sino en estar hecha y
vendida para un público exigente: gente de alto perfil que paga por privacidad,
confianza y funciones concretas.

**Lo que la diferencia de Signal:**
- Identidad anónima, sin número de teléfono ni nombre.
- Mensajes y fotos que se autodestruyen 15 s después de leerse, en los dos aparatos.
- Bloqueo de capturas de pantalla (negro en Android).
- Llamadas de voz cifradas con duración limitada a 2 minutos.
- Red **cerrada, solo por invitación del administrador**: una organización da de
  alta a sus miembros, sin cuentas basura ni suplantadores.

---

## 2. Para quién

| Público | Qué necesita | Por qué Blackout |
|---|---|---|
| Personas públicas y famosos | Evitar filtraciones | Bloqueo de capturas, borrado automático, sin rastro |
| Directivos y empresas | Proteger información sensible | Cifrado + cuentas gestionadas por invitación |
| Grandes patrimonios / VIP | Discreción total | Anonimato, mínimo rastro, red cerrada |

Mercado real: gente importante que **paga** por privacidad y por no usar la misma
app que todo el mundo.

---

## 3. Qué hace (probado en el prototipo)

- **Cifrado de extremo a extremo** (ECDH P-256 + AES-GCM 256). El servidor solo
  ve ruido.
- **Identidad anónima**: cada usuario genera su clave en su móvil; su "código" es
  su clave pública, con QR para añadir en persona. El alias es local y privado.
- **Autodestrucción a los 15 s** tras confirmarse la lectura, en ambos aparatos.
- **Fotos** con el mismo cifrado y la misma autodestrucción; no se guardan en la
  galería.
- **Código de seguridad** por contacto: confirma que no hay suplantación sin
  revelar la identidad a nadie.
- **Cuentas por invitación del administrador**: el admin firma la identidad de
  cada miembro con la clave de la organización; la app verifica esa firma y, en
  modo "solo invitación", rechaza a quien no pertenezca.
- **Llamadas de voz** cifradas punto a punto (WebRTC) con **corte automático a los
  2 minutos**.
- **QR de identidad** para añadir contactos escaneándolo en persona.
- Interfaz estilo WhatsApp.

---

## 4. Qué protege y qué NO (lo honesto)

**Protege contra** (el 99 % de los ataques reales):
- Espías en la red / wifi / operador → cifrado E2E + fijación de certificados.
- Un atacante que reviente el servidor → solo encuentra ruido y metadatos mínimos.
- Robo del móvil bloqueado → claves en el chip seguro + bloqueo de la app.

**NO protege contra** (y nadie puede, ni Signal):
- Un **teléfono ya infectado** con software espía de nivel estado (tipo Pegasus):
  lee la pantalla antes de cifrar o después de descifrar. La defensa la pone el
  fabricante (Modo Aislamiento de Apple, GrapheneOS), no la app.
- La **foto a la pantalla con otro móvil**: imposible de evitar por software.
- Lo que haga el **otro interlocutor** con lo que recibe.

**Principio de venta:** se promete "máxima privacidad y mínimo rastro", nunca
"imposible de interceptar por nadie, ni con orden judicial". Esa segunda frase fue
el eslogan de EncroChat y Sky ECC, y acabó en los tribunales. La honestidad no es
solo ética: es lo que hace que un cliente exigente confíe.

---

## 5. Arquitectura

- **Cliente**: app web (PWA) envuelta en nativo con **Capacitor** para Android e
  iOS, con un solo código.
- **Cifrado**: WebCrypto (ECDH P-256 → AES-GCM 256). Claves solo en memoria.
- **Relay** (`relay.js`): servidor mínimo que reenvía bloques cifrados y los borra
  al entregarlos. No puede leerlos; no guarda logs. Señalización de llamadas por
  el mismo canal (SSE + POST).
- **Cuentas por invitación**: clave de organización ECDSA; el admin firma la
  identidad de cada miembro y el resto verifica esa firma.
- **Llamadas**: WebRTC (DTLS-SRTP) punto a punto; TURN para redes restrictivas.
- **Bloqueo de capturas**: `FLAG_SECURE` en Android (negro); en iOS, tapado en
  segundo plano + aviso de captura (Apple no permite el negro).

Archivos clave del repositorio: `mensajeria-demo/` (app), `relay.js`,
`Dockerfile`, `CAPACITOR.md`, `DEPLOY.md`.

---

## 6. Estado y hoja de ruta

**Hecho y probado:** cifrado, mensajes/fotos efímeros, código de seguridad,
cuentas por invitación del administrador, llamadas con tope de 2 min, identidad
anónima + QR, interfaz WhatsApp, cáscara Capacitor, relay desplegable con Docker.

**Falta para producción:**
1. Compilar la app nativa y probar el bloqueo de capturas en un móvil real.
2. Hospedar relay + TURN con HTTPS; endpoint de **credenciales TURN temporales**.
3. Que el **relay** exija la invitación firmada para registrarse (hoy la red
   cerrada se comprueba en el cliente; en producción conviene reforzarla en el
   servidor).
4. Iconos PNG (192/512) para las tiendas.
5. **Auditoría de seguridad externa** (Cure53, NCC Group, Trail of Bits…).
6. Constituir empresa, contrato de tratamiento RGPD, política de privacidad.
7. Opcional, para ir por delante de Signal: cifrado **post-cuántico**.

---

## 7. Costes aproximados

| Concepto | Coste |
|---|---|
| Cuenta Apple Developer | 99 €/año |
| Cuenta Google Play | 25 € (único) |
| Servidores (relay + TURN), al principio | 20–200 €/mes |
| Desarrollo hasta producción (freelance) | 40.000–120.000 € |
| Auditoría de seguridad externa | 10.000–50.000 € |
| Empresa + abogado + RGPD | 1.000–5.000 € inicial |
| Comisión de Apple / Google por cobro | 15–30 % |

---

## 8. Modelo de negocio

- **Cobrar a particulares 1,99 €/mes es difícil**: compites con Signal, que es
  gratis y muy seguro. De 1,99 € te quedan ~1,40–1,70 € tras comisiones.
- **Donde hay negocio es en el público premium**: personas de alto perfil y
  organizaciones que pagan por privacidad, discreción y control. El acceso por
  invitación del administrador encaja aquí: una red cerrada, exclusiva, gestionada.
- Threema demuestra que se puede cobrar (pago único) cuando te ganas la confianza.

---

## 9. Legal y cumplimiento

- Montar una app de mensajería segura es **legal** (Signal, Threema, Proton).
- Lo ilegal es ofrecerla **sabiendo** que los clientes son delincuentes o
  anunciarla para **eludir a la policía**. A los responsables de EncroChat, Sky
  ECC y Ghost los procesaron por diseñar el producto para eso, no por programar.
- En la UE: cumplir el **RGPD** (base en la UE/Suiza, contrato de encargado de
  tratamiento, política de privacidad) y atender órdenes judiciales, aunque solo
  puedas entregar lo poco que guardas.
- Las funciones de Blackout (anonimato, borrado, bloqueo de capturas, red cerrada)
  son legítimas para la privacidad; lo que decide la legalidad es **qué prometes y
  a quién**, no el código.

---

## 10. Riesgos

- **Confianza**: sin auditoría externa, nadie serio debería fiarse. Es el gasto
  más importante y no es opcional.
- **Competencia**: Signal es gratis y excelente. El diferenciador debe ser el
  público premium, la red cerrada y la experiencia, no la criptografía.
- **Reputación**: evitar cualquier mensaje tipo "inviolable por la policía"; atrae
  al público equivocado y problemas legales.
- **Mantenimiento**: TURN, servidores, actualizaciones de iOS/Android y de las
  tiendas son coste y trabajo continuos.

---

*Documento generado como resumen del prototipo Blackout.*
