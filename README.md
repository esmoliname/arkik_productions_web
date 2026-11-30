# Arkik Productions â€” Sistema Operativo Ejecutivo & Plataforma Web SPA

> **ProducciÃ³n:** Vercel Serverless + Neon PostgreSQL â€” Costa Rica (`America/Costa_Rica` / `UTC-6`)
>
> **Despliegue Oficial en Vivo:** https://arkik-productions.vercel.app/
> **Repositorio Fuente:** https://github.com/esmoliname/arkik_productions_web
> **Vista Previa EstÃ¡tica (GitHub Pages):** https://esmoliname.github.io/arkik_productions_web/

Plataforma web ejecutiva (SPA) y sistema operativo de reservas musicales, cotizaciones dinÃ¡micas, validaciÃ³n bancaria **SINPE MÃ³vil**, consola administrativa Zero-Trust y exportaciÃ³n documental (**PDF A4** y **Word `.docx`**) para **Arkik Productions** (Granadilla, San JosÃ©, Costa Rica).

---

## 1. Arquitectura del Sistema y Flujo de Datos

### Estructura real del proyecto

```
arkik_productions_web/
â”œâ”€â”€ index.html                  # SPA Ãºnica (cotizador, portal staff, biblioteca, docs)
â”œâ”€â”€ css/styles.css              # Sistema de diseÃ±o Dark Obsidian / Glassmorphism
â”œâ”€â”€ js/
â”‚   â”œâ”€â”€ data.js                 # CatÃ¡logo, configuraciÃ³n, motor de calendario/precios
â”‚   â”œâ”€â”€ api.js                  # Cliente HTTP tipado (Zero-Trust, sin montos en cliente)
â”‚   â””â”€â”€ app.js                  # LÃ³gica de UI, wizard, RBAC, CloudSync, exportaciÃ³n
â”œâ”€â”€ api/                        # Funciones Serverless Vercel (Node 22+)
â”‚   â”œâ”€â”€ _lib/                   # Dominio puro, repositorio, servicio, auth, rate-limit
â”‚   â”œâ”€â”€ bookings/, availability/, pricing/, health/, ready/
â”‚   â””â”€â”€ admin/                  # login, session, logout, dashboard, pricing, audit, stats
â”œâ”€â”€ db/                         # Migraciones SQL, provisioning least-privilege, seeds
â”œâ”€â”€ test/                       # 18+ suites offline (node:test), contrato y seguridad
â”œâ”€â”€ scripts/                    # predeploy-check, dev-server, build-publish, preflight Neon
â”œâ”€â”€ .github/workflows/          # GitHub Pages (preview) y Cloudflare Pages (preview)
â”œâ”€â”€ vercel.json                 # Rewrites, headers de seguridad, cache
â””â”€â”€ .env.example                # Plantilla de variables (sin valores reales)
```

### Arquitectura HÃ­brida / Dual-Branch

- **`main` â€” ProducciÃ³n Zero-Trust.** Respaldada por API Serverless (`api/bookings`, `api/availability`, `api/admin/*`) y base de datos PostgreSQL (Neon). Sesiones `HttpOnly` / `SameSite=Strict`, hashes `scrypt`, rate-limiting persistente en PostgreSQL y autoridad de precios exclusivamente en servidor (`PRICE_MISMATCH`).
- **`preview/cloudflare` â€” Vista previa estÃ¡tica.** Despliegue en GitHub Pages / Cloudflare Pages con motor resiliente `SafeStorage` / `MemoryStorage` y cliente HTTP fail-closed (sin colas offline no verificadas).

### Diagrama de flujo (cliente â†’ persistencia â†’ auditorÃ­a)

```
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”      HTTPS Same-Origin      â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚  Navegador (SPA)   â”‚  â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â–º  â”‚  Vercel Serverless (Node) â”‚
â”‚  Wizard 4 pasos    â”‚   POST /api/bookings        â”‚  api/_lib/service.js      â”‚
â”‚  SINPE 50 %        â”‚   (sin montos)             â”‚  api/_lib/logic.js        â”‚
â”‚  compresiÃ³n canvas â”‚                            â”‚  api/_lib/repo.js         â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜                            â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
       â–²                                                      â”‚
       â”‚  CloudSync (focus/visibility, throttled)              â”‚ Pooled TLS + SQL param.
       â”‚  KPIs / calendario / auditorÃ­a                       â–¼
â”Œâ”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”                            â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚  Portal Staff RBAC  â”‚  â—„â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€  â”‚   Neon PostgreSQL        â”‚
â”‚  owner / it         â”‚   GET /api/admin/*         â”‚  bookings, availability, â”‚
â”‚  KPIs, tarifas,     â”‚                            â”‚  admin_sessions,         â”‚
â”‚  bloqueos, auditorÃ­aâ”‚                            â”‚  rate_limits, config     â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜                            â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
```

---

## 2. MÃ³dulos Funcionales y Reglas de Negocio

### Cotizador PÃºblico Interactivo (Wizard en 4 Pasos)

- **CatÃ¡logo de formatos musicales y tÃ©cnicos** con tiempos exactos de montaje y desmontaje.
- **CÃ¡lculo dinÃ¡mico de extras:** horas adicionales al 50 % con tope mÃ¡ximo, DJ en recesos, subwoofers.
- **Recargo automÃ¡tico del 12 % de viÃ¡ticos fuera del GAM**, evaluado por Provincia + CantÃ³n (7 provincias / 84 cantones).
- **Motor de calendario y disponibilidad:** antelaciÃ³n mÃ­nima estricta de **72 horas**, horizonte de **365 dÃ­as**, mÃ¡ximo 2 eventos diarios y margen logÃ­stico de traslado/descanso (5â€“6 horas) anti-colisiones.
- **Flujo SINPE MÃ³vil:** prima del **50 %**, compresiÃ³n nativa de comprobantes en `<canvas>` y generaciÃ³n de cÃ³digo Ãºnico `ARK-XXXXXXXX` con envÃ­o estructurado a WhatsApp.

### Portal Staff con Control de Acceso Basado en Roles (RBAC)

- **Vista Propietario (`owner`):** KPIs financieros dinÃ¡micos con filtros temporales (`Hoy`, `Esta Semana`, `Este Mes`, `Este AÃ±o`, `HistÃ³rico Total`), grÃ¡fico de flujo de caja, gestiÃ³n de estados de reserva (`pendiente â†’ confirmada â†’ realizada / cancelada`), reprogramaciÃ³n, bloqueo de fechas y gestiÃ³n dinÃ¡mica de tarifas.
- **Suite de IngenierÃ­a TI (`it`):** matriz de tarifas en vivo, bloqueo/desbloqueo de fechas en agenda, gestor de biblioteca multimedia e integridad/respaldo de base de datos JSON. Sin permisos de mutaciÃ³n sobre precios, disponibilidad ni reservas.

> **Nota de seguridad:** este README no incluye PINs, contraseÃ±as ni llaves privadas. Las credenciales se gestionan exclusivamente mediante variables de entorno y migraciones.

### RAG Analytics Studio & Motor de ExportaciÃ³n (PDF / DOCX)

- IndexaciÃ³n analÃ­tica de registros, cÃ¡lculo de tasa de conversiÃ³n en tiempo real y visor lateral de inspecciÃ³n.
- GeneraciÃ³n de comprobantes/reportes en **PDF A4** (`html2pdf.js`) y **Word** (`docx`) con logotipo incrustado, con degradaciÃ³n limpia a vista de impresiÃ³n controlada ante bloqueos de CDN.

### Rendimiento MÃ³vil y Sistema de DiseÃ±o

- EstÃ©tica Dark Obsidian / Glassmorphism, tipografÃ­a `Plus Jakarta Sans` + `JetBrains Mono`.
- `AnimationRegistry` con pausa automÃ¡tica de `requestAnimationFrame` en modales/scroll.
- PrevenciÃ³n de auto-zoom en iOS Safari (`16px` en inputs).

---

## 3. Seguridad Zero-Trust

- **AutenticaciÃ³n y Sesiones:** PINs administrativos validados exclusivamente en servidor con `scrypt` + salt Ãºnico y comparaciÃ³n en tiempo constante. Sesiones persistidas en PostgreSQL (`admin_sessions`) con expiraciÃ³n deslizante de 15 minutos y cookie `__Host-session` (`HttpOnly; Secure; SameSite=Strict; Path=/`).
- **Autoridad de Precios (`PRICE_MISMATCH`):** El cliente **no** envÃ­a montos en `POST /api/bookings`. El servidor recalcula tarifa base, horas extra, DJ, subwoofers, recargo fuera de GAM (12 %) y adelanto SINPE (50 %) directamente desde PostgreSQL.
- **Rate Limiting Distribuido:** Control de tasa por IP real respaldado por PostgreSQL (`rate_limits`), complementado por `ClientThrottler` persistente en `SafeStorage`.
- **Zona Horaria Oficial (`UTC-6`):** Backend y calendario del cliente anclan "hoy", la antelaciÃ³n mÃ­nima de 72 horas y el horizonte de 365 dÃ­as a hora fija de Costa Rica (`UTC-6`, sin DST).
- **Anti-XSS y SanitizaciÃ³n:** escape de entradas, lista blanca estricta de estados (`sanitizeBookingStatusClass`) y renderizado seguro con `textContent`.
- **Endurecimiento HTTP (`vercel.json`):** `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy` y `Content-Security-Policy-Report-Only`.

---

## 4. InstalaciÃ³n Local, Variables de Entorno y Pruebas

### Requisitos

- **Node.js 22+** y **npm**
- Base de datos **Neon PostgreSQL**

### InstalaciÃ³n y configuraciÃ³n local

```bash
npm install
cp .env.example .env.local
```

Genera un secreto de sesiÃ³n seguro (`ADMIN_SESSION_SECRET`, mÃ­nimo 64 caracteres hex):

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Completa en `.env.local` tu `DATABASE_URL` (pooled), `DIRECT_DATABASE_URL` (direct, solo migraciones), `ADMIN_OWNER_PIN`, `ADMIN_IT_PIN` y `ADMIN_SESSION_SECRET`. **Nunca subas `.env`, `.env.local` ni `.dev.vars` al repositorio.**

### Migraciones y arranque local

```bash
# Aplicar esquema y semillas de configuraciÃ³n inicial en Neon
npm run db:migrate

# Iniciar servidor full-stack local (SPA + /api/*)
npm run dev
```

### ValidaciÃ³n y pruebas

```bash
# VerificaciÃ³n de sintaxis JS en frontend, DB y scripts
node --check js/app.js
node --check js/data.js
npm run check

# Suite completa de pruebas unitarias, de integraciÃ³n y seguridad (offline mocks)
npm test

# Compuerta completa pre-despliegue (sintaxis + 18+ suites + invariantes estÃ¡ticos RBAC/SQL/headers)
npm run predeploy:check
```

---

## 5. Despliegue en Vercel + Neon

1. Conecta el repositorio en **Vercel** y configura las variables de entorno en **Project Settings > Environment Variables**:
   - `DATABASE_URL` (endpoint `-pooler` de Neon con rol mÃ­nimo `arkik_app`)
   - `ADMIN_SESSION_SECRET` (64+ caracteres aleatorios)
   - `APP_ENV=production`
   - `SEED_MODE=false`
   - `ALLOWED_ORIGINS` (vacÃ­o para *same-origin*)
   - *(No agregues `DIRECT_DATABASE_URL` ni `DIRECT_ADMIN_DATABASE_URL` al runtime de Vercel).*
2. Ejecuta `npm run db:migrate` desde tu entorno seguro apuntando a la base de producciÃ³n antes del primer trÃ¡fico.
3. Verifica liveness y readiness tras el despliegue:
   - `GET /api/health` â†’ `200 OK`
   - `GET /api/ready` â†’ `200 OK` (confirma conectividad real con Neon `SELECT 1`)

El preview estÃ¡tico se publica automÃ¡ticamente en **GitHub Pages** desde la rama `preview/cloudflare` y en **Cloudflare Pages** (`arkik-productions`, rama `cloudflare-preview`).

---

Â
---

## 6. Auditoría de 20 Puntos — Cumplimiento Legal, SEO y Analítica

### Cumplimiento legal (Costa Rica)

- **Política de Privacidad** alineada con la **Ley N.º 8968** (Protección de la Persona frente al Tratamiento de sus Datos Personales), incluyendo derechos **ARCO** (Acceso, Rectificación, Cancelación, Oposición).
- **Términos y Condiciones** publicados y accesibles desde el footer y el Cookie Consent Banner.
- **Cookie Consent Banner** con aceptación/rechazo granular; la carga de Google Analytics 4 está condicionada al consentimiento explícito del usuario.

### SEO técnico y rastreo

- **obots.txt** y **sitemap.xml** en la raíz del sitio para rastreo e indexación.
- **404.html** personalizado con la identidad visual del proyecto.
- **Open Graph / Twitter Cards** en index.html para previsualización en redes sociales.

### Activación de Google Analytics 4

Para activar GA4, reemplaza el marcador en js/data.js:

\\\js
const GA4_MEASUREMENT_ID = "G-XXXXXXXXXX"; // <- reemplaza con tu ID real (formato G-XXXXXXXXXX)
\\\

El tracking se activa automáticamente una vez configurado el ID y aceptado el consentimiento de cookies.

© 2026 **Arkik Productions** â€” MÃºsica en Vivo & Sonido Profesional â€” Granadilla, San JosÃ©, Costa Rica.

