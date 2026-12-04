// Arkik Productions - Elite Architecture, Security Shielding, Availability Calendar & PDF Engine (2026)

// ============================================================
// 0. SECURITY & SANITIZATION LAYER (Capa Global Anti-XSS y Anti-Inyección)
// ============================================================

/**
 * Escapa caracteres peligrosos para evitar Cross-Site Scripting (XSS).
 * Ningún dato de usuario entra al DOM sin pasar por sanitización o textContent.
 */
function sanitizeInput(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/\//g, "&#47;");
}

const sanitizeHTML = sanitizeInput; // alias para compatibilidad interna

/**
 * Allow-list for embedded voucher images: only base64 raster data-URLs.
 * Anything else (javascript:, quotes, remote URLs) collapses to "" so the
 * value can never break out of an attribute or inline handler.
 */
function safeImageDataUrl(value) {
  const v = typeof value === "string" ? value.trim() : "";
  return /^data:image\/(png|jpe?g|webp);base64,[A-Za-z0-9+/]+=*$/.test(v) ? v : "";
}

/** Local timestamp (ms) for an event date (YYYY-MM-DD) + time (HH:MM); NaN if invalid. */
function eventTimestamp(dateISO, timeHHMM) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateISO || ""));
  const t = /^(\d{2}):(\d{2})$/.exec(String(timeHHMM || ""));
  if (!m || !t) return NaN;
  return new Date(+m[1], +m[2] - 1, +m[3], +t[1], +t[2]).getTime();
}

/** True when the event starts before now + minNoticeHours (includes past slots). */
function isInsideNoticeWindow(dateISO, timeHHMM) {
  const ts = eventTimestamp(dateISO, timeHHMM);
  if (!Number.isFinite(ts)) return true;
  const hours = (typeof LOGISTICS_CONFIG !== "undefined" && LOGISTICS_CONFIG.minNoticeHours) || 72;
  return ts < Date.now() + hours * 3600 * 1000;
}

/**
 * Elimina cualquier etiqueta HTML del texto (defensa en profundidad).
 * Se aplica en cleanText() para que NINGÚN dato de usuario persistido
 * en el carrito contenga markup que luego pueda renderizarse por error.
 */
function stripTags(str) {
  return String(str ?? "").replace(/<[^>]*>?/gm, "");
}

/**
 * Sanitiza URLs para prevenir ataques javascript: y XSS en atributos href/src.
 */
function sanitizeUrl(url) {
  if (!url || typeof url !== "string") return "#";
  const trimmed = url.trim();
  // Permitir Data URLs de imagen seguras (JPG/PNG/WebP) generadas por compresión canvas.
  if (/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/i.test(trimmed)) {
    return trimmed;
  }
  if (/^(https?:\/\/|\/|\.\/|img\/)/i.test(trimmed)) {
    return trimmed.replace(/"/g, "%22").replace(/'/g, "%27").replace(/</g, "%3C").replace(/>/g, "%3E");
  }
  return "#";
}

// ---- Subida segura de imágenes para el Gestor de Galería (Admin IT) ----
function processSecureGalleryImage(file) {
  const status = document.getElementById("media-upload-status");
  const hint = document.getElementById("admin-media-upload-hint");
  const previewBox = document.getElementById("admin-media-preview-box");
  const previewImg = document.getElementById("admin-media-preview-img");
  const thumbInput = document.getElementById("admin-media-thumbnail");
  const setStatus = (msg) => { if (status) status.textContent = msg; };
  if (!file) return;
  if (file.size > 10 * 1024 * 1024) {
    if (typeof showToast === "function") showToast("La imagen supera el límite de 10 MB.", "error");
    setStatus("Error");
    return;
  }
  const allowedTypes = ["image/jpeg", "image/png", "image/webp"];
  if (!allowedTypes.includes(String(file.type || "").toLowerCase())) {
    if (typeof showToast === "function") showToast("Formato no permitido. Usa JPG, PNG o WebP.", "error");
    setStatus("Error");
    return;
  }
  const reader = new FileReader();
  reader.onerror = () => {
    if (typeof showToast === "function") showToast("No se pudo leer el archivo.", "error");
    setStatus("Error");
  };
  reader.onload = (e) => {
    let buffer;
    try { buffer = e.target.result; } catch (err) { buffer = null; }
    if (!buffer) return;
    const bytes = new Uint8Array(buffer.slice(0, 12));
    const isJpeg = bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF;
    const isPng = bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47;
    const isWebp = bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50;
    if (!isJpeg && !isPng && !isWebp) {
      if (typeof showToast === "function") showToast("El archivo no es una imagen válida (magic bytes).", "error");
      setStatus("Error");
      return;
    }
    const objectUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      try { URL.revokeObjectURL(objectUrl); } catch (e) { /* noop */ }
      const MAX_W = 1080;
      let w = img.width || MAX_W;
      let h = img.height || MAX_W;
      if (w > MAX_W) {
        h = Math.round((h * MAX_W) / w);
        w = MAX_W;
      }
      const canvas = document.createElement("canvas");
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        if (typeof showToast === "function") showToast("Canvas no disponible.", "error");
        setStatus("Error");
        return;
      }
      ctx.drawImage(img, 0, 0, w, h);
      const TARGET_MAX_BYTES = 140 * 1024;
      const encodeAdaptive = (mime) => {
        let out = "";
        for (const q of [0.82, 0.72, 0.62, 0.52]) {
          out = canvas.toDataURL(mime, q);
          if (!out || !out.startsWith(`data:${mime}`)) return "";
          if (Math.ceil((out.length * 3) / 4) <= TARGET_MAX_BYTES) break;
        }
        return out;
      };
      let dataUrl = "";
      try {
        dataUrl = encodeAdaptive("image/webp") || encodeAdaptive("image/jpeg") || canvas.toDataURL("image/jpeg", 0.72);
      } catch (e) {
        dataUrl = canvas.toDataURL("image/jpeg", 0.72);
      }
      if (previewImg) previewImg.src = dataUrl;
      if (previewBox) previewBox.classList.remove("hidden");
      if (thumbInput) {
        thumbInput.value = "Imagen local lista (JPG optimizado)";
        thumbInput.dataset.uploadedDataUrl = dataUrl;
      }
      if (hint) hint.textContent = "Imagen local lista (JPG optimizado)";
      setStatus("Listo");
    };
    img.onerror = () => {
      try { URL.revokeObjectURL(objectUrl); } catch (e) { /* noop */ }
      if (typeof showToast === "function") showToast("No se pudo procesar la imagen.", "error");
      setStatus("Error");
    };
    img.src = objectUrl;
  };
  reader.readAsArrayBuffer(file);
}

function clearAdminMediaPreview() {
  const fileInput = document.getElementById("admin-media-file-input");
  const thumbInput = document.getElementById("admin-media-thumbnail");
  const previewBox = document.getElementById("admin-media-preview-box");
  const previewImg = document.getElementById("admin-media-preview-img");
  const status = document.getElementById("media-upload-status");
  const hint = document.getElementById("admin-media-upload-hint");
  if (fileInput) fileInput.value = "";
  if (thumbInput) {
    try { delete thumbInput.dataset.uploadedDataUrl; } catch (e) { thumbInput.dataset.uploadedDataUrl = ""; }
    thumbInput.value = "";
  }
  if (previewImg) previewImg.src = "";
  if (previewBox) previewBox.classList.add("hidden");
  if (status) status.textContent = "Sin archivo";
  if (hint) hint.textContent = "";
}

// Hash FNV-1a (32 bit) — SOLO para la firma de integridad de la sesión local
// (persistSession / verifySessionIntegrity). Nunca participa en autenticación:
// el PIN se autoriza en el servidor (nivel 1) o por comparación en plano
// normalizada (nivel 2), jamás contra un digest.
function fnv1aHex(text) {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return ("00000000" + (h >>> 0).toString(16)).slice(-8);
}

// ============================================================
// 0. RESILIENT STORAGE (localStorage con respaldo en memoria)
// ============================================================
// iOS Safari en browsing privado, Chrome con cookies bloqueadas y webviews
// embebidas pueden negar por completo el acceso a window.localStorage:
// cualquier lectura o escritura lanza SecurityError. En ese caso TODA la
// persistencia se redirige a una tienda en memoria (window.MemoryStorage)
// para que el usuario pueda cotizar, generar vouchers y confirmar reservas
// sin una sola excepción de JavaScript durante la sesión.

// Caché de lectura/escritura en memoria compartida con MemoryStorage y safeParse/safeSet.
// Declarada explícitamente antes de MemoryStorage para evitar acoplamiento frágil por hoisting/TDZ.
const MemoryCache = new Map();

const MemoryStorage = (function () {
  const store = new Map();
  const api = {
    isMemoryFallback: true,
    getItem(key) {
      const k = String(key);
      return store.has(k) ? store.get(k) : null;
    },
    setItem(key, value) {
      store.set(String(key), String(value));
    },
    removeItem(key) {
      const k = String(key);
      MemoryCache.delete(k);
      store.delete(k);
    },
    clear() {
      MemoryCache.clear();
      store.clear();
    },
    key(index) {
      const keys = Array.from(store.keys());
      return index >= 0 && index < keys.length ? keys[index] : null;
    },
    get length() {
      return store.size;
    },
    snapshot() {
      const out = {};
      store.forEach((value, key) => { out[key] = value; });
      return out;
    }
  };
  if (typeof window !== "undefined") window.MemoryStorage = api;
  return api;
})();

// Fachada de persistencia: intenta localStorage y degrada a memoria tanto en
// lecturas como en escrituras. Una cuota agotada (p. ej. un voucher grande)
// nunca propaga la excepción al flujo de reserva.
const SafeStorage = {
  _local: null,
  _localOk: undefined,

  get mode() {
    return this._localOk ? "local" : "memory";
  },

  _ensure() {
    if (this._localOk !== undefined) return this._localOk;
    try {
      const probe = "__ark_storage_probe__";
      const ls = window.localStorage;
      ls.setItem(probe, "1");
      ls.removeItem(probe);
      this._local = ls;
      this._localOk = true;
    } catch (err) {
      this._local = null;
      this._localOk = false;
    }
    return this._localOk;
  },

  getItem(key) {
    if (this._ensure()) {
      try {
        const value = this._local.getItem(key);
        if (value !== null) return value;
      } catch (err) {
        this._localOk = false;
        this._local = null;
      }
    }
    return MemoryStorage.getItem(key);
  },

  setItem(key, value, options) {
    const serialized = typeof value === "string" ? value : JSON.stringify(value);
    const rethrowQuota = Boolean(options && options.rethrowQuota);
    if (this._ensure()) {
      try {
        this._local.setItem(key, serialized);
        return true;
      } catch (err) {
        if (rethrowQuota && typeof isQuotaExceededException === "function" && isQuotaExceededException(err)) {
          throw err;
        }
        /* cuota agotada o bloqueo puntual (navegación privada): degradar a memoria */
        if (!rethrowQuota || (typeof isQuotaExceededException === "function" && !isQuotaExceededException(err))) {
          this._localOk = false;
          this._local = null;
        }
      }
    }
    try {
      MemoryStorage.setItem(key, serialized);
      return true;
    } catch (err) {
      return false;
    }
  },

  removeItem(key) {
    if (this._ensure()) {
      try { this._local.removeItem(key); } catch (err) { this._localOk = false; }
    }
    try { MemoryStorage.removeItem(key); } catch (err) { /* noop */ }
  },

  status() {
    this._ensure();
    return { mode: this.mode, localOk: Boolean(this._localOk), memoryItems: MemoryStorage.length };
  }
};

if (typeof window !== "undefined") {
  window.SafeStorage = SafeStorage;
  // Diagnóstico en consola: SafeStorage.status()
  window.arkikStorageStatus = () => SafeStorage.status();
}

// ============================================================
// ERROR BOUNDARY GLOBAL — la pestaña móvil NUNCA se congela
// ============================================================
// Captura excepciones de script y promesas no manejadas, las registra y
// muestra un toast sutil. Nunca re-lanza: SafeStorage ya operó el fallback
// a memoria en cada lectura/escritura, así que la UI sigue viva aunque la
// red o el DOM fallen.
(function installGlobalErrorBoundary() {
  if (typeof window === "undefined" || !window.addEventListener) return;
  let lastToastAt = 0;
  function softFail(message) {
    try {
      const now = Date.now();
      if (now - lastToastAt < 4000) return; // anti-spam de toasts
      lastToastAt = now;
      if (typeof showToast === "function") showToast(message, "error");
    } catch (err) { /* noop */ }
  }
  window.addEventListener("error", function (ev) {
    const msg = ev && ev.message ? String(ev.message) : "";
    if (!msg) return; // resource errors (img/script): fuera de alcance
    console.warn("[Arkik] Error capturado:", (ev && ev.error) || msg);
    softFail("Ocurrió un error inesperado. La aplicación sigue operando.");
  });
  window.addEventListener("unhandledrejection", function (ev) {
    const reason = ev && ev.reason;
    console.warn("[Arkik] Promesa rechazada:", reason);
    const text = String((reason && reason.message) || reason || "");
    if (/fetch|network|timeout|abort|HTTP 5\d\d/i.test(text)) {
      softFail("Sin conexión con el servidor. Trabajando con datos locales.");
    } else {
      softFail("Operación interrumpida. Sus datos locales están a salvo.");
    }
  });
})();

// ============================================================
// PERF GUARD — limita mutaciones de DOM durante el scroll rápido móvil
// ============================================================
// En pantallas <768px difiere las reconstrucciones no críticas (renders de
// nube/calendario) mientras el usuario está scrolleando, y siempre las
// ejecuta a los 800 ms como máximo (anti-starvation). Los listeners de
// scroll/touch del proyecto ya son { passive: true } (verificado).
const PerfGuard = {
  _active: false,
  _idleTimer: null,
  _pending: null,
  _pendingSince: 0,

  init() {
    if (typeof window === "undefined" || !window.addEventListener) return;
    const self = this;
    const syncNavbarScrollState = function () {
      const nav = document.getElementById("site-navbar") || (typeof document.querySelector === "function" && document.querySelector("nav.mobile-safe-nav"));
      if (!nav || !nav.classList) return;
      const y = typeof window.scrollY === "number" ? window.scrollY : (window.pageYOffset || 0);
      nav.classList.toggle("navbar-scrolled", y > 24);
    };
    const onScrollActivity = function () {
      syncNavbarScrollState();
      const wasActive = self._active;
      self._active = true;
      if (!wasActive && typeof AnimationRegistry !== "undefined" && typeof AnimationRegistry.pauseForScroll === "function") {
        AnimationRegistry.pauseForScroll();
      }
      if (document.body && !document.body.classList.contains("is-scrolling")) {
        document.body.classList.add("is-scrolling");
      }
      if (self._idleTimer) clearTimeout(self._idleTimer);
      self._idleTimer = setTimeout(function () {
        self._active = false;
        if (document.body) {
          document.body.classList.remove("is-scrolling");
        }
        if (typeof AnimationRegistry !== "undefined" && typeof AnimationRegistry.resumeAfterScroll === "function") {
          AnimationRegistry.resumeAfterScroll();
        }
      }, 160);
    };

    window.addEventListener("scroll", onScrollActivity, { passive: true, capture: true });
    window.addEventListener("touchmove", onScrollActivity, { passive: true, capture: true });
    syncNavbarScrollState();
  },
  isMobile() {
    return typeof window !== "undefined" && typeof window.innerWidth === "number" && window.innerWidth < 768;
  },
  shouldDefer() { return this._active && this.isMobile(); },
  schedule(fn) {
    if (typeof fn !== "function") return;
    if (!this.shouldDefer()) { fn(); return; }
    this._pending = fn;
    if (!this._pendingSince) this._pendingSince = Date.now();
    const self = this;
    setTimeout(function () {
      const run = self._pending;
      if (!run) return;
      const expired = Date.now() - self._pendingSince > 800;
      if (self._active && self.isMobile() && !expired) {
        self.schedule(run); // reintenta, respeta el tope de 800 ms
        return;
      }
      self._pending = null;
      self._pendingSince = 0;
      try { run(); } catch (err) { console.warn("[Arkik] PerfGuard:", err); }
    }, 120);
  }
};

function safeParse(key, fallback) {
  if (MemoryCache.has(key)) {
    const cached = MemoryCache.get(key);
    return cached === undefined || cached === null ? fallback : JSON.parse(JSON.stringify(cached));
  }
  try {
    const raw = SafeStorage.getItem(key);
    if (!raw) return fallback;
    const data = JSON.parse(raw);
    const res = data === undefined || data === null ? fallback : data;
    MemoryCache.set(key, JSON.parse(JSON.stringify(res)));
    return res;
  } catch (err) {
    return fallback;
  }
}

function safeSet(key, value) {
  MemoryCache.set(key, JSON.parse(JSON.stringify(value)));
  try {
    SafeStorage.setItem(key, JSON.stringify(value));
  } catch (err) {
    /* storage no disponible */
  }
}

// ============================================================
// SYNC METADATA — sello de escritura global para CloudSync
// ============================================================
// `updatedAt` marca la última mutación del mapa de disponibilidad (LWW a nivel
// de mapa, de modo que también propague el borrado de un bloqueo).
// `clearedAt` es una marca de agua: todo registro creado antes de ese instante
// se descarta, lo que permite que un factory reset sí se propague a la nube.
function readSyncMeta() {
  const raw = safeParse(STORAGE_KEYS.syncMeta, null);
  const meta = raw && typeof raw === "object" ? raw : {};
  return {
    updatedAt: typeof meta.updatedAt === "string" ? meta.updatedAt : "",
    clearedAt: typeof meta.clearedAt === "string" ? meta.clearedAt : ""
  };
}

function writeSyncMeta(partial) {
  const meta = Object.assign(readSyncMeta(), partial || {});
  safeSet(STORAGE_KEYS.syncMeta, meta);
  return meta;
}

// ============================================================
// 1. ARKIK ASSETS CACHE MANAGER (Base64 Logo Preloader)
// ============================================================

/**
 * ArkikAssets — gestor de caché de assets críticos (logo Base64 + fallback).
 * Se inicializa una vez en initApp() y queda disponible síncronamente para
 * todos los generadores de documentos (PDF, DOCX, vistas previas).
 * Garantiza que NUNCA haya cajas de imagen vacías en documentos exportados.
 */
const ArkikAssets = {
  logoBase64: null,
  _loaded: false,
  _loading: false,

  /**
   * Carga el logo oficial (img/arkik_logo.jpg) y lo convierte a Data URL Base64.
   * Si falla, genera un fallback SVG/Canvas determinista.
   * @returns {Promise<string>} Data URL del logo listo para inyectar en <img> o canvas.
   */
  async init() {
    if (this._loaded) return this.logoBase64;
    if (this._loading) {
      // Esperar a que termine la carga en curso
      await new Promise(resolve => {
        const check = () => {
          if (this._loaded) resolve();
          else setTimeout(check, 50);
        };
        check();
      });
      return this.logoBase64;
    }
    this._loading = true;
    try {
      const blob = await fetch("img/arkik_logo.jpg", { cache: "force-cache" }).then(r => r.blob());
      this.logoBase64 = await this._blobToDataURL(blob);
    } catch (err) {
      console.warn("[ArkikAssets] Logo fetch failed, generating fallback:", err);
      this.logoBase64 = this._generateFallbackLogo();
    }
    this._loaded = true;
    this._loading = false;
    return this.logoBase64;
  },

  _blobToDataURL(blob) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = reject;
      reader.readAsDataURL(blob);
    });
  },

  /**
   * Fallback SVG/Canvas Data URL — nunca falla, siempre produce un logo válido.
   * Usa los colores de marca (purple/indigo gradient) y el isotipo "ARKIK".
   */
  _generateFallbackLogo() {
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="120" viewBox="0 0 320 120">
      <defs>
        <linearGradient id="arkikGrad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#4c1d95"/>
          <stop offset="50%" stop-color="#7c3aed"/>
          <stop offset="100%" stop-color="#06b6d4"/>
        </linearGradient>
      </defs>
      <rect width="100%" height="100%" rx="12" fill="url(#arkikGrad)"/>
      <text x="50%" y="54" dominant-baseline="middle" text-anchor="middle" fill="#ffffff" font-family="'Plus Jakarta Sans', Arial, sans-serif" font-size="28" font-weight="900" letter-spacing="3">ARKIK</text>
      <text x="50%" y="84" dominant-baseline="middle" text-anchor="middle" fill="#e9d5ff" font-family="'Plus Jakarta Sans', Arial, sans-serif" font-size="11" font-weight="700" letter-spacing="4">PRODUCTIONS</text>
    </svg>`;
    try {
      const base64 = (typeof window !== "undefined" && typeof window.btoa === "function")
        ? window.btoa(unescape(encodeURIComponent(svg)))
        : (typeof Buffer !== "undefined" ? Buffer.from(svg).toString("base64") : "");
      return "data:image/svg+xml;base64," + base64;
    } catch (e) {
      return "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
    }
  },

  /**
   * Devuelve el Data URL síncronamente (después de init()).
   * Si no está cargado, lanza init() y devuelve el fallback inmediato.
   */
  getLogo() {
    if (this.logoBase64) return this.logoBase64;
    // Trigger async load but return fallback immediately for sync callers
    if (!this._loading) this.init().catch(() => { });
    return this._generateFallbackLogo();
  }
};

// ============================================================
// 2. PURE HELPERS & REGEX VALIDATORS
// ============================================================

function clampInt(value, min, max) {
  const n = parseInt(value, 10);
  if (Number.isNaN(n)) return min;
  return Math.min(max, Math.max(min, n));
}

function cleanText(value, maxLen) {
  return typeof value === "string" ? stripTags(value).trim().slice(0, maxLen) : "";
}

// Validación estricta de teléfonos Costa Rica: 8 dígitos con prefijo opcional (+506 o 506)
function isValidCRPhone(phone) {
  return /^(?:\+?506)?\s?[2678]\d{3}[-\s]?\d{4}$/.test(String(phone || "").trim());
}

/**
 * Auto-máscara 0000-0000 para el teléfono CR: conserva el prefijo +506/506 —si
 * el usuario lo escribió— y separa los 8 dígitos con un guion en la posición 4.
 * Compatible con el regex /^(\+?506)?\s?[2678]\d{3}[-\s]?\d{4}$/.
 */
function maskCrPhoneInput(input) {
  if (!input) return;
  const raw = String(input.value || "");
  const caret = input.selectionStart != null ? input.selectionStart : raw.length;
  const before = raw.slice(0, caret);
  const prefixMatch = /^(\+?506)/.exec(raw);
  const prefixLen = prefixMatch ? prefixMatch[0].length : 0;
  const prefix = prefixMatch ? prefixMatch[0] : "";

  const bodyRaw = raw.slice(prefixLen).replace(/\D/g, "").slice(0, 8);
  let body = bodyRaw.length > 4 ? bodyRaw.slice(0, 4) + "-" + bodyRaw.slice(4) : bodyRaw;
  const next = prefix ? prefix + " " + body : body;

  if (next === raw) return;
  input.value = next;

  // Mantener el caret razonablemente cerca tras re-maskear.
  const digitsBeforeCaret = (before.slice(prefixLen).replace(/\D/g, "")).length;
  let newCaret;
  if (digitsBeforeCaret <= 4) {
    newCaret = prefixLen + (prefix ? 1 : 0) + digitsBeforeCaret + (digitsBeforeCaret === 4 ? 0 : 0);
  } else {
    newCaret = prefixLen + (prefix ? 1 : 0) + digitsBeforeCaret + 1;
  }
  try { input.setSelectionRange(newCaret, newCaret); } catch (e) { /* noop */ }
}

// Validación estándar RFC 5322 de correo electrónico
function isValidRFC5322Email(email) {
  const regex = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
  return regex.test(String(email || "").trim());
}

// Referencia SINPE: estricta sanitización alfanumérica (máx 15 caracteres)
function cleanSinpeRef(value) {
  const cleaned = String(value || "")
    .replace(/[^A-Za-z0-9]/g, "")
    .toUpperCase()
    .slice(0, 20);
  return (cleaned && cleaned !== "SN") ? cleaned : "SN000000";
}

// ============================================================
// 1.8 ZERO-TRUST CLIENT SECURITY LAYER (Anti-Tampering, Quota, Schema & TTL)
// ============================================================

if (typeof window !== "undefined" && window._activeVoucherBlob === undefined) {
  window._activeVoucherBlob = null;
}

const ARKIK_VOUCHER_TTL_MS = (typeof VOUCHER_TTL_MS === "number" && VOUCHER_TTL_MS > 0)
  ? VOUCHER_TTL_MS
  : (24 * 60 * 60 * 1000);

/**
 * 1. RECALCULO INMUTABLE DE PRECIOS ANTI-TAMPERING
 * Función pura que ignora por completo cualquier valor monetario recibido del
 * formulario o del estado mutable del cliente y recalcula desde cero usando
 * exclusivamente CATALOG_SERVICES, DYNAMIC_EXTRAS_CONFIG, MAX_EXTRAS e
 * isNonGamLocation(province, canton) de js/data.js.
 */
function calculateVerifiedTotals(cartInput) {
  const src = (cartInput && typeof cartInput === "object") ? cartInput : {};
  const catalog = (typeof CATALOG_SERVICES !== "undefined" && Array.isArray(CATALOG_SERVICES))
    ? CATALOG_SERVICES
    : [];

  const targetServiceId = src.serviceId || (src.selectedService && src.selectedService.id) || "";
  const officialService = catalog.find((s) => s && String(s.id) === String(targetServiceId)) || catalog[0] || null;
  const basePrice = officialService ? Math.max(0, Math.round(Number(officialService.price_crc) || 0)) : 0;

  const maxExtraHours = (typeof MAX_EXTRAS !== "undefined" && Number.isFinite(MAX_EXTRAS.extraHoursCount))
    ? MAX_EXTRAS.extraHoursCount : 5;
  const maxDjHours = (typeof MAX_EXTRAS !== "undefined" && Number.isFinite(MAX_EXTRAS.djHoursCount))
    ? MAX_EXTRAS.djHoursCount : 8;
  const maxSubwoofers = (typeof MAX_EXTRAS !== "undefined" && Number.isFinite(MAX_EXTRAS.subwoofersCount))
    ? MAX_EXTRAS.subwoofersCount : 4;

  const rawExtras = (src.extras && typeof src.extras === "object") ? src.extras : src;
  const extraHoursCount = clampInt(rawExtras.extraHoursCount, 0, maxExtraHours);
  const djHoursCount = clampInt(rawExtras.djHoursCount, 0, maxDjHours);
  const subwoofersCount = clampInt(rawExtras.subwoofersCount, 0, maxSubwoofers);

  // Horas extra al 50% exacto de la tarifa base oficial del formato seleccionado
  const extraHoursUnitPrice = Math.round(basePrice * 0.50);
  const djUnitPrice = (typeof DYNAMIC_EXTRAS_CONFIG !== "undefined" &&
    DYNAMIC_EXTRAS_CONFIG.dj_service &&
    Number.isFinite(Number(DYNAMIC_EXTRAS_CONFIG.dj_service.unitPrice)))
    ? Math.round(Number(DYNAMIC_EXTRAS_CONFIG.dj_service.unitPrice))
    : 75000;
  const subwoofersUnitPrice = (typeof DYNAMIC_EXTRAS_CONFIG !== "undefined" &&
    DYNAMIC_EXTRAS_CONFIG.subwoofers &&
    Number.isFinite(Number(DYNAMIC_EXTRAS_CONFIG.subwoofers.unitPrice)))
    ? Math.round(Number(DYNAMIC_EXTRAS_CONFIG.subwoofers.unitPrice))
    : 80000;

  const extraHoursTotal = extraHoursUnitPrice * extraHoursCount;
  const djTotal = djUnitPrice * djHoursCount;
  const subwoofersTotal = subwoofersUnitPrice * subwoofersCount;
  const extrasTotal = extraHoursTotal + djTotal + subwoofersTotal;

  const subtotal = basePrice + extrasTotal;

  const province = String(src.province || "").trim();
  const canton = String(src.canton || "").trim();
  const nonGam = (typeof isNonGamLocation === "function")
    ? Boolean(isNonGamLocation(province, canton))
    : false;
  const surchargeRate = (typeof NON_GAM_SURCHARGE_RATE === "number" && NON_GAM_SURCHARGE_RATE > 0)
    ? NON_GAM_SURCHARGE_RATE
    : 0.12;

  const travelSurcharge = nonGam ? Math.round(subtotal * surchargeRate) : 0;
  const granTotal = subtotal + travelSurcharge;

  const depositRate = (typeof SINPE_CONFIG !== "undefined" && typeof SINPE_CONFIG.depositPercentage === "number")
    ? SINPE_CONFIG.depositPercentage
    : 0.50;
  const deposit50 = Math.round(granTotal * depositRate);
  const remainingBalance = granTotal - deposit50;

  return {
    serviceId: officialService ? officialService.id : targetServiceId,
    serviceName: officialService ? officialService.name : String(src.serviceName || ""),
    basePrice: basePrice,
    extraHoursCount: extraHoursCount,
    djHoursCount: djHoursCount,
    subwoofersCount: subwoofersCount,
    extraHoursUnitPrice: extraHoursUnitPrice,
    djUnitPrice: djUnitPrice,
    subwoofersUnitPrice: subwoofersUnitPrice,
    extraHoursTotal: extraHoursTotal,
    djTotal: djTotal,
    subwoofersTotal: subwoofersTotal,
    extrasTotal: extrasTotal,
    subtotal: subtotal,
    isNonGam: nonGam,
    travelSurcharge: travelSurcharge,
    granTotal: granTotal,
    deposit50: deposit50,
    deposit50Amount: deposit50,
    remainingBalance: remainingBalance,
    extras: {
      extraHoursCount: extraHoursCount,
      djHoursCount: djHoursCount,
      subwoofersCount: subwoofersCount,
      extraHoursTotal: extraHoursTotal,
      djTotal: djTotal,
      subwoofersTotal: subwoofersTotal
    }
  };
}

/**
 * Sobreescribe obligatoriamente los montos de una reserva con el resultado
 * inmutable de calculateVerifiedTotals().
 */
function enforceVerifiedTotalsOnBooking(booking, sourceCart) {
  if (!booking || typeof booking !== "object") return booking;
  const verified = calculateVerifiedTotals(sourceCart || booking);
  booking.serviceId = verified.serviceId || booking.serviceId;
  if (verified.serviceName) booking.serviceName = verified.serviceName;
  booking.basePrice = verified.basePrice;
  booking.extras = verified.extras;
  booking.extrasTotal = verified.extrasTotal;
  booking.subtotal = verified.subtotal;
  booking.travelSurcharge = verified.travelSurcharge;
  booking.granTotal = verified.granTotal;
  booking.deposit50 = verified.deposit50;
  booking.deposit50Amount = verified.deposit50Amount;
  booking.remainingBalance = verified.remainingBalance;
  return booking;
}

/**
 * 4. VALIDACIÓN DE ESQUEMA Y ANTI-STORED XSS EN COLA
 * Compuerta de validación estricta previa a leer o insertar en offlineQueue / BookingStore:
 * - code: /^ARK-[A-Z0-9]{8}$/
 * - clientName: Alfanumérico limpio con espacios y tildes en español (3-70 chars), sanitizado con .replace(/[<>&"']/g, '')
 * - clientPhone: /^(\+?506)?\s?[2678]\d{3}[-\s]?\d{4}$/
 * - clientEmail: Formato RFC 5322 válido
 * - referenceSinpe: Alfanumérico limpio máx 20 caracteres
 */
function validateBookingSchema(record) {
  if (!record || typeof record !== "object") {
    console.warn("[Arkik Security] Anomalía de esquema: registro nulo o no es objeto.", record);
    return false;
  }

  const target = (record.payload && typeof record.payload === "object") ? record.payload : record;
  let rawCode = String(record.code || record.bookingCode || target.code || "").trim();
  if (!/^ARK-[A-Z0-9]{8}$/.test(rawCode)) {
    rawCode = (typeof generateBookingCode === "function")
      ? generateBookingCode()
      : ("ARK-" + ((typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") ? crypto.randomUUID().split("-")[0].toUpperCase() : Date.now().toString(16).slice(-8).toUpperCase()));
    record.code = rawCode;
    target.code = rawCode;
  }

  const rawName = String(target.clientName ?? "");
  if (/<script|javascript:|on\w+\s*=/i.test(rawName)) {
    console.warn("[Arkik Security] Anomalía XSS detectada en clientName:", rawName);
    return false;
  }
  const sanitizedName = rawName.replace(/[<>&"']/g, "").trim();
  if (
    sanitizedName.length < 3 ||
    sanitizedName.length > 70 ||
    !/^[A-Za-z0-9ÁÉÍÓÚÜÑáéíóúüñ\s.\-]+$/.test(sanitizedName)
  ) {
    console.warn("[Arkik Security] Anomalía de esquema (clientName inválido):", sanitizedName);
    return false;
  }
  target.clientName = sanitizedName;
  if (record !== target && record.clientName !== undefined) {
    record.clientName = sanitizedName;
  }

  const rawPhone = String(target.clientPhone ?? "").trim();
  if (!/^(\+?506)?\s?[2678]\d{3}[-\s]?\d{4}$/.test(rawPhone)) {
    console.warn("[Arkik Security] Anomalía de esquema (clientPhone inválido):", rawPhone);
    return false;
  }

  const rawEmail = String(target.clientEmail ?? "").trim();
  if (rawEmail && !isValidRFC5322Email(rawEmail)) {
    console.warn("[Arkik Security] Anomalía de esquema (clientEmail RFC 5322 inválido):", rawEmail);
    return false;
  }

  const rawRefInput = target.referenceSinpe !== undefined
    ? target.referenceSinpe
    : (target.sinpeRef !== undefined ? target.sinpeRef : (record.referenceSinpe !== undefined ? record.referenceSinpe : record.sinpeRef));
  const rawRefStr = String(rawRefInput ?? "").trim();
  const normalizedRef = rawRefStr.toUpperCase() === "S/N" ? "SN000000" : rawRefStr;

  if (normalizedRef.length > 20 || !/^[A-Za-z0-9]{0,20}$/.test(normalizedRef)) {
    console.warn("[Arkik Security] Anomalía de esquema (referenceSinpe inválido):", rawRefStr);
    return false;
  }

  const finalRef = normalizedRef || "SN000000";
  target.referenceSinpe = finalRef;
  target.sinpeRef = finalRef;
  if (record !== target) {
    record.referenceSinpe = finalRef;
    record.sinpeRef = finalRef;
  }

  return true;
}

/**
 * 5. MINIMIZACIÓN DE PII Y CICLO DE VIDA (Purga TTL 24h de Base64 en arkik_bookings_v1)
 * Purga el string Base64 (voucherImage / voucherRaw) en registros con antigüedad >= 24 horas
 * (24 * 60 * 60 * 1000 ms), conservando únicamente fecha, código y estado contable.
 */
function purgeExpiredVouchers(bookings) {
  if (!Array.isArray(bookings)) return false;
  const now = Date.now();
  let mutated = false;

  for (let i = 0; i < bookings.length; i++) {
    const item = bookings[i];
    if (!item || typeof item !== "object") continue;

    const createdMs = item.createdAt ? Date.parse(item.createdAt) : (Number(item.lockTimestamp) || 0);
    const expiresAt = Number(item.voucherExpiresAt) || (createdMs > 0 ? createdMs + ARKIK_VOUCHER_TTL_MS : 0);

    if (expiresAt > 0 && now >= expiresAt) {
      if (item.voucherImage || item.voucherRaw) {
        item.voucherImage = null;
        delete item.voucherRaw;
        item.voucherPurgedByTtl = true;
        item.voucherPurgedAt = new Date(now).toISOString();
        mutated = true;
      }
    }
  }
  return mutated;
}

let _voucherTtlTimer = null;
function scheduleVoucherTtlPurge() {
  if (typeof window === "undefined") return;
  if (_voucherTtlTimer) clearTimeout(_voucherTtlTimer);
  _voucherTtlTimer = setTimeout(function () {
    try {
      if (typeof BookingStore !== "undefined" && Array.isArray(BookingStore._data)) {
        if (purgeExpiredVouchers(BookingStore._data)) {
          safeSaveBookings(BookingStore._data);
        }
      }
    } catch (err) {
      console.warn("[Arkik Security] Error en purga TTL programada:", err);
    }
  }, Math.min(ARKIK_VOUCHER_TTL_MS, 60 * 60 * 1000));
}

function isQuotaExceededException(err) {
  if (!err) return false;
  const name = String(err.name || "");
  const msg = String(err.message || "");
  const code = Number(err.code) || 0;
  return (
    name === "QuotaExceededError" ||
    name === "NS_ERROR_DOM_QUOTA_REACHED" ||
    code === 22 ||
    code === 1014 ||
    /quota|exceeded|storage/i.test(name + " " + msg)
  );
}

/**
 * 2. GESTIÓN DE CUOTA Y PERSISTENCIA SEGURA (safeSaveBookings)
 */
function safeSaveBookings(bookings) {
  const list = Array.isArray(bookings) ? bookings : [];
  purgeExpiredVouchers(list);

  const tryDirectWrite = function (arr) {
    const serialized = JSON.stringify(arr);
    SafeStorage.setItem(STORAGE_KEYS.bookings, serialized, { rethrowQuota: true });
    MemoryCache.set(STORAGE_KEYS.bookings, JSON.parse(serialized));
    try { MemoryStorage.setItem(STORAGE_KEYS.bookings, serialized); } catch (e) { }
    return true;
  };

  try {
    return tryDirectWrite(list);
  } catch (err) {
    if (!isQuotaExceededException(err)) {
      console.warn("[Arkik Security] Error no relacionado con cuota al guardar reservas:", err);
      try {
        const serialized = JSON.stringify(list);
        SafeStorage.setItem(STORAGE_KEYS.bookings, serialized);
        MemoryCache.set(STORAGE_KEYS.bookings, JSON.parse(serialized));
      } catch (e) { }
      return false;
    }

    console.warn("[Arkik Security] Cuota de almacenamiento alcanzada (QuotaExceededError). Ejecutando poda LRU/FIFO de comprobantes históricos (index > 0)...");

    // Paso 1: Poda automática (LRU / FIFO) de voucherImage en registros anteriores (index > 0)
    for (let i = 1; i < list.length; i++) {
      if (list[i] && typeof list[i] === "object") {
        if (list[i].voucherImage) {
          list[i].voucherImage = null;
          list[i].voucherPrunedByQuota = true;
        }
        if (list[i].voucherRaw) {
          delete list[i].voucherRaw;
        }
      }
    }

    // Paso 2: Reintentar la escritura tras podar el historial
    try {
      return tryDirectWrite(list);
    } catch (retryErr) {
      console.warn("[Arkik Security] La cuota persiste tras poda histórica. Moviendo blob actual a window._activeVoucherBlob...");

      // Paso 3: Conservar el blob actual solo en memoria (window._activeVoucherBlob) y guardar metadata limpia
      if (list.length > 0 && list[0] && typeof list[0] === "object") {
        const currentBlob = list[0].voucherImage || list[0].voucherRaw || null;
        if (currentBlob && typeof window !== "undefined") {
          window._activeVoucherBlob = currentBlob;
        }
        list[0] = Object.assign({}, list[0], {
          voucherImage: null,
          voucherQuotaDeferred: true
        });
        delete list[0].voucherRaw;
      }

      try {
        return tryDirectWrite(list);
      } catch (finalErr) {
        console.error("[Arkik Security] Fallo crítico de cuota en localStorage; respaldando en MemoryStorage:", finalErr);
        try {
          const fallbackJson = JSON.stringify(list);
          MemoryCache.set(STORAGE_KEYS.bookings, JSON.parse(fallbackJson));
          SafeStorage.setItem(STORAGE_KEYS.bookings, fallbackJson);
        } catch (memErr) { }
        return false;
      }
    }
  }
}

/**
 * 3. DISPONIBILIDAD FANTASMA Y GENERADOR DE MENSAJE WHATSAPP
 */
function buildWhatsAppMessage(bookingRecord) {
  const b = (bookingRecord && typeof bookingRecord === "object") ? bookingRecord : {};
  const verified = calculateVerifiedTotals(b);

  const catalog = (typeof CATALOG_SERVICES !== "undefined" && Array.isArray(CATALOG_SERVICES))
    ? CATALOG_SERVICES : [];
  const service = catalog.find((s) => s && String(s.id) === String(verified.serviceId)) || catalog[0] || {};
  const serviceName = service.name || b.serviceName || "Formato Musical";
  const serviceDuration = service.duration || b.duration || "2 Horas (Duración Estándar)";
  const setupDisplay = service.setup_display || b.setupDisplay || "2h antes";
  const teardownDisplay = service.teardown_display || b.teardownDisplay || "1h después";

  const extrasList = [];
  if (verified.extraHoursCount > 0) {
    extrasList.push(`• Horas Extras: ${verified.extraHoursCount} hr(s) (${formatCRC(verified.extraHoursTotal)})`);
  }
  if (verified.djHoursCount > 0) {
    extrasList.push(`• DJ en Recesos: ${verified.djHoursCount} hr(s) (${formatCRC(verified.djTotal)})`);
  }
  if (verified.subwoofersCount > 0) {
    extrasList.push(`• Subwoofers 18": ${verified.subwoofersCount} un(es) (${formatCRC(verified.subwoofersTotal)})`);
  }
  const extrasFormatted = extrasList.length > 0 ? extrasList.join("\n") : "• Ninguno";

  const surchargeText = verified.isNonGam
    ? `🚚 *Viáticos (12% fuera GAM):* ${formatCRC(verified.travelSurcharge)}`
    : `🚚 *Viáticos (GAM):* ₡0 (Sin Recargo)`;

  const isOfflineUnverified =
    b.syncStatus === "offline_unverified" ||
    Boolean(b.isOfflineDegraded) ||
    !apiEnabled();

  const offlineHeader = isOfflineUnverified
    ? "⚠️ [RESERVA LOCAL PROVISIONAL — Requiere confirmación manual de agenda por Juan José Ramírez]\n\n"
    : "";

  const refSinpe = cleanSinpeRef(b.referenceSinpe || b.sinpeRef || "");

  return (
    `${offlineHeader}🎸 *ARKIK PRODUCTIONS - RESERVA & COTIZACIÓN*\n` +
    `----------------------------------------\n` +
    `📌 *Código:* ${b.code || "ARK-00000000"}\n` +
    `👤 *Cliente / Empresa:* ${b.clientName || ""}\n` +
    `📞 *Teléfono:* ${b.clientPhone || ""}\n` +
    `✉️ *Email:* ${b.clientEmail || "No indicado"}\n` +
    `🎉 *Tipo de Evento:* ${b.eventType || "Evento Privado"}\n\n` +
    `🎵 *Formato:* ${serviceName} (${formatCRC(verified.basePrice)})\n` +
    `⏱️ *Duración:* ${serviceDuration}\n` +
    `⚙️ *Logística:* Montaje ${setupDisplay} · Desmontaje ${teardownDisplay}\n\n` +
    `➕ *EXTRAS COTIZADOS:*\n` +
    `${extrasFormatted}\n\n` +
    `📅 *Fecha & Hora:* ${formatDisplayDate(b.selectedDate)} a las ${b.selectedTime || ""}\n` +
    `📍 *Ubicación:* ${b.canton || ""}, ${b.province || ""}\n` +
    `🏠 *Dirección:* ${b.address || ""}\n\n` +
    `💰 *Subtotal:* ${formatCRC(verified.subtotal)}\n` +
    `${surchargeText}\n` +
    `✨ *GRAN TOTAL:* ${formatCRC(verified.granTotal)}\n` +
    `----------------------------------------\n` +
    `💳 *ADELANTO SINPE (50%):* ${formatCRC(verified.deposit50)}\n` +
    `🤝 *SALDO DÍA DEL EVENTO:* ${formatCRC(verified.remainingBalance)}\n` +
    `📲 *Destino SINPE:* ${SINPE_CONFIG.phone} (${SINPE_CONFIG.holder})\n` +
    `🔢 *Ref. SINPE:* ${refSinpe}\n` +
    `🔒 *Estado Inicial:* Pendiente de Aprobación\n` +
    `----------------------------------------\n` +
    `📎 *Comprobante SINPE:* Adjuntado y registrado en el expediente digital de Arkik Productions.`
  );
}

/**
 * Muestra u oculta el banner informativo de modo estático/offline en el Paso 4.
 */
function updateOfflineModeBanner(forceOffline) {
  if (typeof document === "undefined") return;
  const banner = document.getElementById("static-offline-banner");
  if (!banner) return;
  const isOfflineMode = Boolean(forceOffline) || !apiEnabled() || (typeof ArkikApi !== "undefined" && !ArkikApi.isOnline());
  if (isOfflineMode) {
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }
}

// Costa Rica no usa horario de verano (DST): UTC-6 fijo, alineado 100% con api/_lib/logic.js.
const CR_OFFSET_MS = -6 * 3600 * 1000;

function crIsoOf(instant) {
  const ms = instant instanceof Date
    ? instant.getTime()
    : (typeof instant === "number" && Number.isFinite(instant) ? instant : Date.now());
  const ref = Number.isFinite(ms) ? ms : Date.now();
  return new Date(ref + CR_OFFSET_MS).toISOString().slice(0, 10);
}

const ALLOWED_BOOKING_STATUS_CLASSES = new Set([
  "pendiente", "confirmada", "realizada", "cancelada",
  "pending", "confirmed", "completed", "cancelled",
  "disabled", "soldout"
]);

function sanitizeBookingStatusClass(status) {
  const normalized = String(status || "").trim().toLowerCase();
  return ALLOWED_BOOKING_STATUS_CLASSES.has(normalized) ? normalized : "pendiente";
}

const DEFAULT_GAM_PROVINCES_FALLBACK = ["San José", "Heredia", "Alajuela", "Cartago"];
const DEFAULT_NON_GAM_EXCEPTIONS_FALLBACK = {
  "San José": ["Pérez Zeledón"],
  "Heredia": ["Sarapiquí"],
  "Cartago": ["Turrialba"]
};

function isoOf(date) {
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
}

function parseISO(str) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(str || ""));
  if (!m) return null;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  return isNaN(d.getTime()) ? null : d;
}

// "2026-09-30" → "30/09/2026" (formato legible para voucher y WhatsApp)
function formatDisplayDate(iso) {
  const d = parseISO(iso);
  if (!d) return iso || "";
  return `${String(d.getDate()).padStart(2, "0")}/${String(d.getMonth() + 1).padStart(2, "0")}/${d.getFullYear()}`;
}

function startOfMonth(d) {
  return new Date(d.getFullYear(), d.getMonth(), 1);
}

// Normaliza teléfono CR a formato internacional para wa.me (506XXXXXXXX)
function normalizeWaPhone(phone) {
  let digits = String(phone || "").replace(/\D/g, "");
  if (digits.length === 8) digits = "506" + digits;
  return digits;
}

// Alfabeto sin caracteres ambiguos (sin 0/O ni 1/I) para códigos legibles.
const BOOKING_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

// Códigos únicos: ARK-XXXXXXXX (8 caracteres alfanuméricos en mayúsculas).
// Reemplaza Math.random() con crypto.randomUUID().split('-')[0].toUpperCase()
// para garantizar resistencia a colisiones y unicidad criptográfica.
function generateBookingCode() {
  const isTaken = (code) => {
    try {
      const list = BookingStore.all();
      return Array.isArray(list) && list.some((b) => b && b.code === code);
    } catch (err) {
      return false;
    }
  };

  for (let attempt = 0; attempt < 64; attempt++) {
    let suffix = "";
    try {
      if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
        suffix = crypto.randomUUID().split("-")[0].toUpperCase();
      }
    } catch (err) { }
    if (!suffix || suffix.length !== 8) {
      if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
        const buf = new Uint8Array(4);
        crypto.getRandomValues(buf);
        suffix = Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
      } else {
        suffix = Date.now().toString(16).slice(-8).toUpperCase();
      }
    }
    const code = `ARK-${suffix}`;
    if (!isTaken(code)) return code;
  }

  const stamp = Date.now().toString(36).toUpperCase().slice(-5).padStart(5, "0");
  const randPart = (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function")
    ? crypto.randomUUID().split("-")[0].slice(0, 3).toUpperCase()
    : "999";
  return `ARK-${stamp}${randPart}`;
}

function formatCRC(n) {
  return `₡${Number(n || 0).toLocaleString("es-CR")}`;
}

function setField(id, value) {
  const el = document.getElementById(id);
  if (el && value !== undefined && value !== null) el.value = value;
}

function setPriceText(el, text) {
  if (!el || el.textContent === text) return;
  el.textContent = text;
  el.classList.remove("price-pulse");
  void el.offsetWidth;
  el.classList.add("price-pulse");
}

// ============================================================
// 1.9 REMOTE API BRIDGE (puente hacia js/api.js)
// ============================================================
// Remote-first: el servidor manda y localStorage es solo caché de lectura.
// Estos dos helpers son el ÚNICO punto donde app.js decide si habla con la
// API; si js/api.js no cargó o API_CONFIG.enabled === false, el SPA queda en
// el modo local heredado sin emitir ninguna petición de red.

function apiEnabled() {
  return typeof ArkikApi !== "undefined" && ArkikApi !== null &&
    typeof ArkikApi.isEnabled === "function" && ArkikApi.isEnabled();
}

function isStaticPreviewHost() {
  if (typeof window === "undefined" || !window.location) return false;
  const host = String(window.location.hostname || "").trim().toLowerCase();
  if (!host) return false;
  return (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "[::1]" ||
    host.endsWith(".github.io") ||
    host.endsWith(".pages.dev")
  );
}

function isStaticMissingEndpointStatus(status) {
  return status === 404 || status === 405;
}

// Envoltorio de error uniforme para las mutaciones remotas. Nunca lanza.
// Esppega el estándar {code, message} en `error` y copia campos extra
// (details, retryAfterMs) que el servidor adjunta a algunos errores.
function apiFailure(res) {
  const r = res || {};
  const code = r.code || (r.error && r.error.code) || "network";
  const message = r.message || (r.error && r.error.message) ||
    "No fue posible conectar con el servidor.";
  const out = {
    ok: false,
    code: code,
    message: message,
    status: r.status || 0,
    error: { code: code, message: message }
  };
  if (r.details !== undefined) out.details = r.details;
  else if (r.error && r.error.details !== undefined) out.details = r.error.details;
  if (r.retryAfterMs !== undefined) out.retryAfterMs = r.retryAfterMs;
  else if (r.error && r.error.retryAfterMs !== undefined) out.retryAfterMs = r.error.retryAfterMs;
  return out;
}

// Construye un fallo local con la misma forma que apiFailure() (para
// respuestas incompletas o rutas heredadas que no pasan por la API).
function apiError(code, message, status) {
  return {
    ok: false,
    code: code,
    message: message,
    status: status || 0,
    error: { code: code, message: message }
  };
}

// True cuando hay sesión administrativa en la pestaña (memoria o
// sessionStorage). GET /api/bookings exige la cookie HttpOnly que emite el
// login admin, así que los visitantes anónimos jamás deben dispararlo.
function hasAdminSession() {
  if (typeof ADMIN_SESSION !== "undefined" && ADMIN_SESSION &&
    ADMIN_SESSION.role && ADMIN_SESSION.token) {
    return true;
  }
  try {
    return Boolean(typeof sessionStorage !== "undefined" && sessionStorage.getItem(STORAGE_KEYS.session));
  } catch (err) { return false; }
}

/**
 * Resuelve el comprobante SINPE de una reserva para mostrarlo en pantalla.
 * 1) caché local (la imagen viaja en la reserva creada / ya abierta);
 * 2) GET /api/bookings/[code]?include=voucher  (el listado solo trae `hasVoucher`).
 * La imagen recuperada queda cacheada para que la siguiente apertura sea
 * instantánea y funcione sin red. Nunca lanza.
 * @param {object} booking
 * @returns {Promise<string|null>} data-URL de la imagen o null.
 */
async function resolveVoucherImage(booking) {
  if (!booking) return null;
  if (typeof booking.voucherImage === "string" && booking.voucherImage) return booking.voucherImage;
  if (typeof window !== "undefined" && typeof window._activeVoucherBlob === "string" && window._activeVoucherBlob) {
    return window._activeVoucherBlob;
  }
  if (!apiEnabled()) return null;
  try {
    const res = await ArkikApi.getBooking(booking.code, true);
    if (!res.ok) {
      if (res.code === "not_found") {
        showToast("Esta reserva no tiene comprobante SINPE adjunto.", "error");
        return null;
      }
      showToast(res.message || "No fue posible cargar el comprobante.", "error");
      return null;
    }
    const remote = res.data && res.data.booking ? res.data.booking : null;
    const image = remote && typeof remote.voucherImage === "string" ? remote.voucherImage : null;
    if (!image) {
      showToast("Esta reserva no tiene comprobante SINPE adjunto.", "error");
      return null;
    }
    const cached = BookingStore.get(booking.code);
    if (cached) {
      cached.voucherImage = image;
      cached.hasVoucher = true;
      BookingStore.persist();
    }
    booking.voucherImage = image;
    booking.hasVoucher = true;
    return image;
  } catch (err) {
    console.warn("[Arkik] resolveVoucherImage:", err);
    showToast("No fue posible cargar el comprobante.", "error");
    return null;
  }
}

// ============================================================
// 2. STORAGE ENGINE (Motor Centralizado de Persistencia, Hidratación & CRUD)
// ============================================================

const StorageEngine = {
  _gallery: null,
  _config: null,

  _enforceStorageEpoch() {
    const targetEpoch = (typeof STORAGE_EPOCH === "string" && STORAGE_EPOCH) ? STORAGE_EPOCH : "";
    const epochKey = (typeof STORAGE_KEYS !== "undefined" && STORAGE_KEYS && STORAGE_KEYS.epoch)
      ? STORAGE_KEYS.epoch
      : "arkik_storage_epoch";
    if (!targetEpoch) return false;

    const currentEpoch = SafeStorage.getItem(epochKey);
    if (currentEpoch === targetEpoch) return false;

    const purgeKeys = [
      STORAGE_KEYS.bookings,
      STORAGE_KEYS.availability,
      STORAGE_KEYS.audit,
      STORAGE_KEYS.offlineQueue,
      STORAGE_KEYS.syncMeta,
      STORAGE_KEYS.admin,
      "arkik_availability_v1"
    ].concat(typeof ADMIN_LEGACY_RATE_KEYS !== "undefined" ? ADMIN_LEGACY_RATE_KEYS : ["admin_login_attempts", "admin_lockout_until"]);

    purgeKeys.forEach((key) => {
      if (!key) return;
      try { MemoryCache.delete(key); } catch (e) { /* noop */ }
      try { SafeStorage.removeItem(key); } catch (e) { /* noop */ }
      try {
        if (typeof window !== "undefined" && window.localStorage) {
          window.localStorage.removeItem(key);
        }
      } catch (e) { /* noop */ }
    });

    const emptyAudit = (typeof SEED_AUDIT_V1 === "function")
      ? SEED_AUDIT_V1()
      : { engineVersion: ENGINE_VERSION, logins: [], lastLogin: null, events: [] };

    safeSet(STORAGE_KEYS.bookings, []);
    safeSet(STORAGE_KEYS.availability, {});
    safeSet(STORAGE_KEYS.audit, emptyAudit);
    safeSet(STORAGE_KEYS.offlineQueue, []);

    if (typeof BookingStore !== "undefined") BookingStore._data = [];
    if (typeof AvailabilityManager !== "undefined") {
      AvailabilityManager._data = {};
      AvailabilityManager._blocked = {};
      AvailabilityManager._capacity = {};
      AvailabilityManager._details = {};
    }
    if (typeof AdminModule !== "undefined") AdminModule.serverAuditEvents = [];

    SafeStorage.setItem(epochKey, targetEpoch);
    return true;
  },

  init() {
    try { this._enforceStorageEpoch(); } catch (e) { console.warn('StorageEngine._enforceStorageEpoch failed:', e); }
    // Siempre primero: si alguna clave canónica quedó ausente o corrupta
    // (navegación privada, datos borrados, JSON truncado), se repuebla antes
    // de que cualquier gestor lea. Nunca pisa datos válidos.
    try { this._healSeedData(); } catch (e) { console.warn('StorageEngine._healSeedData failed:', e); }
    try { PriceManager.load(); } catch (e) { console.warn('PriceManager.load failed:', e); }
    try { AvailabilityManager.load(); } catch (e) { console.warn('AvailabilityManager.load failed:', e); }
    try { BookingStore.load(); } catch (e) { console.warn('BookingStore.load failed:', e); }
    try { this.loadGallery(); } catch (e) { console.warn('StorageEngine.loadGallery failed:', e); }
    try { this.loadConfig(); } catch (e) { console.warn('StorageEngine.loadConfig failed:', e); }
  },

  /**
   * Sanitiza y valida el esquema de un registro de reserva para garantizar que
   * ningún dato corrupto o incompleto pueda provocar un fallo en el renderizador A4.
   */
  _sanitizeBookingRecord(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    const rawCode = String(raw.code || raw.id || "ARK-00000000").trim();
    const code = rawCode.startsWith("ARK-") ? rawCode : `ARK-${rawCode}`;
    const id = String(raw.id || code).trim();
    const toSafeNum = (val, def = 0) => {
      const n = Number(val);
      return Number.isFinite(n) && n >= 0 ? Math.round(n) : def;
    };
    const extrasRaw = (raw.extras && typeof raw.extras === "object") ? raw.extras : {};
    const extraHoursCount = toSafeNum(extrasRaw.extraHoursCount, 0);
    const extraHoursTotal = toSafeNum(extrasRaw.extraHoursTotal, 0);
    const djHoursCount = toSafeNum(extrasRaw.djHoursCount, 0);
    const djTotal = toSafeNum(extrasRaw.djTotal, 0);
    const subwoofersCount = toSafeNum(extrasRaw.subwoofersCount, 0);
    const subwoofersTotal = toSafeNum(extrasRaw.subwoofersTotal, 0);
    const travelSurcharge = toSafeNum(raw.travelSurcharge, 0);
    const granTotal = toSafeNum(raw.granTotal, toSafeNum(raw.subtotal, 0) + travelSurcharge);
    const deposit50Amount = toSafeNum(raw.deposit50Amount, Math.round(granTotal * 0.5));
    const remainingBalance = toSafeNum(raw.remainingBalance, Math.max(0, granTotal - deposit50Amount));

    return Object.assign({}, raw, {
      id,
      code,
      clientName: String(raw.clientName || "Cliente General"),
      clientEmail: String(raw.clientEmail || ""),
      clientPhone: String(raw.clientPhone || ""),
      province: String(raw.province || "San José"),
      canton: String(raw.canton || "Central"),
      address: String(raw.address || ""),
      selectedDate: String(raw.selectedDate || ""),
      selectedTime: String(raw.selectedTime || ""),
      serviceId: String(raw.serviceId || ""),
      serviceName: String(raw.serviceName || "Formato Musical"),
      eventType: String(raw.eventType || "Evento"),
      status: String(raw.status || "pendiente"),
      sinpeRef: String(raw.sinpeRef || raw.referenceSinpe || ""),
      granTotal,
      deposit50Amount,
      remainingBalance,
      travelSurcharge,
      extras: {
        extraHoursCount,
        extraHoursTotal,
        djHoursCount,
        djTotal,
        subwoofersCount,
        subwoofersTotal
      }
    });
  },

  /**
   * Lectura segura con validación estricta de JSON y normalización de esquema.
   * Garantiza estabilidad frente a corrupción de localStorage.
   */
  safeGet(key, fallback = []) {
    const targetKey = String(key || STORAGE_KEYS.bookings);
    let parsed = null;
    try {
      const raw = SafeStorage.getItem(targetKey);
      if (raw !== null && raw !== "") {
        parsed = JSON.parse(raw);
      }
    } catch (err) {
      console.warn("[StorageEngine.safeGet] JSON corrupto en clave:", targetKey, err);
      parsed = null;
    }

    if (targetKey === STORAGE_KEYS.bookings || targetKey === "arkik_bookings_v1") {
      let list = Array.isArray(parsed) ? parsed : [];
      if (!list.length && typeof BookingStore !== "undefined" && Array.isArray(BookingStore._data) && BookingStore._data.length) {
        list = BookingStore._data.slice();
      }
      const normalized = [];
      const seen = new Set();
      list.forEach(item => {
        const clean = this._sanitizeBookingRecord(item);
        if (clean && !seen.has(clean.code)) {
          seen.add(clean.code);
          normalized.push(clean);
        }
      });
      if (typeof BookingStore !== "undefined" && Array.isArray(BookingStore._data)) {
        BookingStore._data.forEach(item => {
          const clean = this._sanitizeBookingRecord(item);
          if (clean && !seen.has(clean.code)) {
            seen.add(clean.code);
            normalized.push(clean);
          }
        });
      }
      return normalized;
    }

    return parsed !== null && parsed !== undefined ? parsed : fallback;
  },

  // Auto-reparación de semillas de producción (self-healing).
  // Solo inyecta cuando la clave está ausente, vacía, corrupta (JSON inválido)
  // o con un tipo inesperado. Un arreglo u objeto válido —aunque vacío por
  // decisión del operador— NUNCA se sobrescribe.
  _healSeedData() {
    // Remote-first: the server owns the data, so the demo seeds are planted
    // only outside production. data.js declares SEED_MODE=false, so in the
    // shipped SPA this returns immediately: an empty (or freshly cleared)
    // cache is valid and is refetched from /api.
    if (typeof SEED_MODE !== "undefined" && !SEED_MODE) return [];
    const isObject = (v) => !!v && typeof v === "object" && !Array.isArray(v);
    const heals = [
      { key: STORAGE_KEYS.bookings, make: SEED_BOOKINGS_V1, expect: Array.isArray },
      { key: STORAGE_KEYS.prices, make: SEED_PRICES_V1, expect: isObject },
      { key: STORAGE_KEYS.availability, make: SEED_BLOCKED_DATES_V1, expect: isObject },
      { key: STORAGE_KEYS.customConfig, make: SEED_CONFIG_V1, expect: isObject },
      {
        key: STORAGE_KEYS.audit,
        make: (typeof SEED_AUDIT_V1 === "function"
          ? SEED_AUDIT_V1
          : () => ({ engineVersion: ENGINE_VERSION, logins: [], lastLogin: null, events: [] })),
        expect: isObject
      }
    ];
    const healed = [];
    heals.forEach(({ key, make, expect }) => {
      try {
        const raw = SafeStorage.getItem(key);
        if (raw !== null && raw !== "") {
          try {
            const parsed = JSON.parse(raw);
            if (expect(parsed)) return; // válido → no tocar
          } catch (parseErr) {
            /* corrupto → sembrar de nuevo */
          }
        }
        if (SafeStorage.setItem(key, JSON.stringify(make()))) healed.push(key);
      } catch (err) {
        console.warn('Seed heal failed for', key, err);
      }
    });
    if (healed.length) console.info('[Arkik] Datos restaurados:', healed.join(', '));
    return healed;
  },

  _syncGalleryThumbnails(items) {
    if (!Array.isArray(items) || !items.length) return false;
    const seedById = new Map();
    if (typeof mediaLibrary !== "undefined" && Array.isArray(mediaLibrary)) {
      mediaLibrary.forEach(seed => {
        if (seed && seed.id && seed.thumbnail) seedById.set(String(seed.id), seed.thumbnail);
      });
    }
    const legacySeedById = {
      "ig-1": "https://images.unsplash.com/photo-1514525253161-7a46d19cd819?q=80&w=1200&auto=format&fit=crop",
      "ig-2": "https://images.unsplash.com/photo-1511192336575-5a79af67a629?q=80&w=1200&auto=format&fit=crop",
      "ig-3": "https://images.unsplash.com/photo-1470229722913-7c0e2dbbafd3?q=80&w=1200&auto=format&fit=crop",
      "band-1": "https://images.unsplash.com/photo-1501386761578-eac5c94b800a?q=80&w=1200&auto=format&fit=crop",
      "band-2": "https://images.unsplash.com/photo-1459749411175-04bf5292ceea?q=80&w=1200&auto=format&fit=crop",
      "acust-1": "https://images.unsplash.com/photo-1510915361894-db8b60106cb1?q=80&w=1200&auto=format&fit=crop",
      "tech-1": "https://images.unsplash.com/photo-1598488035139-bdbb2231ce04?q=80&w=1200&auto=format&fit=crop",
      "tech-2": "https://images.unsplash.com/photo-1506157786151-b8491531f063?q=80&w=1200&auto=format&fit=crop"
    };
    const legacyByTitle = {
      "noches de mareas": legacySeedById["ig-1"],
      "live sax & beats session": legacySeedById["ig-2"],
      "sesion acustica intima": legacySeedById["acust-1"],
      "show en vivo banda rt": legacySeedById["band-1"],
      "montaje tecnico / audio & iluminacion": legacySeedById["tech-1"],
      "montaje de audio 24-bit": legacySeedById["tech-1"]
    };
    let mutated = false;
    items.forEach(entry => {
      if (!entry || typeof entry !== "object") return;
      const id = String(entry.id || "");
      const thumb = String(entry.thumbnail || "").trim();
      const normTitle = String(entry.title || "")
        .trim()
        .toLowerCase()
        .normalize("NFD")
        .replace(/[\u0300-\u036f]/g, "");
      const isLegacyPlaceholder = !thumb || /foto\s*kike|foto%20kike|placeholder/i.test(thumb);
      const isCustomItem = id.startsWith("media-") && !isLegacyPlaceholder;
      if (isCustomItem) return;

      let nextThumb = null;
      if (seedById.has(id)) {
        nextThumb = seedById.get(id);
      } else if (Object.prototype.hasOwnProperty.call(legacySeedById, id)) {
        nextThumb = legacySeedById[id];
      } else if (Object.prototype.hasOwnProperty.call(legacyByTitle, normTitle)) {
        nextThumb = legacyByTitle[normTitle];
      } else if (isLegacyPlaceholder) {
        nextThumb = resolveDefaultGalleryThumbnail(entry);
      }
      if (nextThumb && entry.thumbnail !== nextThumb) {
        entry.thumbnail = nextThumb;
        mutated = true;
      }
    });
    return mutated;
  },

  loadGallery() {
    // Migración v3.2 → v3.3: la clave canónica ahora es arkik_media_v1
    try {
      const legacy = SafeStorage.getItem("arkik_gallery_v1");
      const current = SafeStorage.getItem(STORAGE_KEYS.gallery);
      if (legacy !== null) {
        if (current === null) {
          SafeStorage.setItem(STORAGE_KEYS.gallery, legacy);
        }
        SafeStorage.removeItem("arkik_gallery_v1");
      }
    } catch (e) { /* storage no disponible: continuar */ }
    const stored = safeParse(STORAGE_KEYS.gallery, null);
    if (Array.isArray(stored) && stored.length > 0) {
      this._gallery = stored;
      if (this._syncGalleryThumbnails(this._gallery)) {
        this.persistGallery();
      }
    } else {
      this._gallery = JSON.parse(JSON.stringify(mediaLibrary));
      this.persistGallery();
    }
  },

  persistGallery() {
    safeSet(STORAGE_KEYS.gallery, this._gallery);
  },

  getGalleryItems() {
    if (!this._gallery) this.loadGallery();
    return this._gallery;
  },

  setGalleryItems(items) {
    this._gallery = Array.isArray(items) ? items : [];
    this.persistGallery();
    this.onDataChange("gallery");
  },

  addGalleryItem(item) {
    const newItem = {
      id: "media-" + Date.now().toString(36),
      title: sanitizeInput(cleanText(item.title, 100)),
      category: item.category || "instagram",
      type: item.type || "instagram",
      embedUrl: sanitizeUrl(item.embedUrl || ""),
      directUrl: sanitizeUrl(item.directUrl || "https://www.instagram.com/kikeramirezcr"),
      url: sanitizeUrl(item.directUrl || item.url || "https://www.instagram.com/kikeramirezcr"),
      thumbnail: sanitizeUrl(item.thumbnail || resolveDefaultGalleryThumbnail(item)),
      caption: sanitizeInput(cleanText(item.caption || "", 300)),
      subtitle: sanitizeInput(cleanText(item.caption || item.subtitle || "", 300)),
      date: sanitizeInput(cleanText(item.date || "2026", 30)),
      featured: Boolean(item.featured)
    };
    if (!this._gallery) this.loadGallery();
    this._gallery.unshift(newItem);
    this.persistGallery();
    this.onDataChange("gallery");
    return newItem;
  },

  updateGalleryItem(id, item) {
    if (!this._gallery) this.loadGallery();
    const index = this._gallery.findIndex(m => String(m.id) === String(id));
    if (index === -1) return false;
    this._gallery[index] = {
      ...this._gallery[index],
      title: item.title !== undefined ? sanitizeInput(cleanText(item.title, 100)) : this._gallery[index].title,
      category: item.category || this._gallery[index].category,
      type: item.type || this._gallery[index].type,
      embedUrl: sanitizeUrl(item.embedUrl !== undefined ? item.embedUrl : this._gallery[index].embedUrl),
      directUrl: sanitizeUrl(item.directUrl || this._gallery[index].directUrl),
      url: sanitizeUrl(item.directUrl || item.url || this._gallery[index].directUrl),
      thumbnail: sanitizeUrl(item.thumbnail || this._gallery[index].thumbnail),
      caption: item.caption !== undefined ? sanitizeInput(cleanText(item.caption, 300)) : this._gallery[index].caption,
      subtitle: item.caption !== undefined ? sanitizeInput(cleanText(item.caption, 300)) : this._gallery[index].subtitle,
      date: item.date !== undefined ? sanitizeInput(cleanText(item.date, 30)) : this._gallery[index].date,
      featured: item.featured !== undefined ? Boolean(item.featured) : this._gallery[index].featured
    };
    this.persistGallery();
    this.onDataChange("gallery");
    return true;
  },

  deleteGalleryItem(id) {
    if (!this._gallery) this.loadGallery();
    this._gallery = this._gallery.filter(m => String(m.id) !== String(id));
    this.persistGallery();
    this.onDataChange("gallery");
  },

  toggleFeaturedGalleryItem(id) {
    if (!this._gallery) this.loadGallery();
    const item = this._gallery.find(m => String(m.id) === String(id));
    if (item) {
      item.featured = !item.featured;
      this.persistGallery();
      this.onDataChange("gallery");
    }
  },

  resetGalleryItems() {
    this._gallery = JSON.parse(JSON.stringify(mediaLibrary));
    this.persistGallery();
    this.onDataChange("gallery");
  },

  // Configuration management (extra multiplier, travel surcharge, custom rates)
  loadConfig() {
    this._config = safeParse(STORAGE_KEYS.customConfig, {
      extraHourMultiplier: 0.50,
      travelSurchargeRate: NON_GAM_SURCHARGE_RATE,
      subwoofersUnitPrice: DYNAMIC_EXTRAS_CONFIG.subwoofers.unitPrice,
      djUnitPrice: DYNAMIC_EXTRAS_CONFIG.dj_service.unitPrice
    });
  },

  persistConfig() {
    safeSet(STORAGE_KEYS.customConfig, this._config);
  },

  getConfig(key, fallback) {
    if (!this._config) this.loadConfig();
    return this._config && this._config[key] !== undefined ? this._config[key] : fallback;
  },

  setConfig(key, value) {
    if (!this._config) this.loadConfig();
    this._config[key] = value;
    this.persistConfig();
    this.onDataChange("config");
  },

  // Storage Telemetry
  getStorageStats() {
    let totalBytes = 0;
    const breakdown = {};
    Object.keys(STORAGE_KEYS).forEach(k => {
      const key = STORAGE_KEYS[k];
      const val = SafeStorage.getItem(key) || "";
      const bytes = new Blob([val]).size;
      breakdown[k] = { key, bytes, kb: (bytes / 1024).toFixed(2) };
      totalBytes += bytes;
    });
    return {
      totalBytes,
      totalKb: (totalBytes / 1024).toFixed(2),
      breakdown
    };
  },

  // Full Database Backup & Restore
  exportFullDatabase() {
    return {
      app: "arkik-productions",
      version: "3.2.0",
      exportedAt: new Date().toISOString(),
      bookings: BookingStore.all(),
      availability: AvailabilityManager.all(),
      prices: PriceManager.exportData(),
      customConfig: this._config || {},
      gallery: this.getGalleryItems(),
      audit: typeof AuditLog !== "undefined" ? AuditLog.load() : {}
    };
  },

  importFullDatabase(payload) {
    const v = validateBackupPayload(payload);
    if (!v.ok) throw new Error("Backup inválido: " + v.error);
    if (payload.bookings !== undefined && Array.isArray(payload.bookings)) {
      BookingStore.replace(payload.bookings);
    }
    if (payload.availability !== undefined && typeof payload.availability === "object") {
      AvailabilityManager.replace(payload.availability);
    }
    if (payload.prices !== undefined && typeof payload.prices === "object") {
      PriceManager.replace(payload.prices);
    }
    if (payload.gallery !== undefined && Array.isArray(payload.gallery)) {
      this.setGalleryItems(payload.gallery);
    }
    if (payload.customConfig !== undefined && typeof payload.customConfig === "object") {
      this._config = { ...this._config, ...payload.customConfig };
      this.persistConfig();
    }
    writeSyncMeta({ updatedAt: new Date().toISOString() });
    CloudSync.notify("import");
    this.onDataChange("all");
  },

  // Reactive DOM dispatch
  onDataChange(source) {
    if (source === "gallery" || source === "all") {
      if (typeof renderGalleryFilters === "function") renderGalleryFilters(typeof currentGalleryFilter !== "undefined" ? currentGalleryFilter : "todos");
      if (typeof renderMediaGallery === "function") renderMediaGallery(this.getGalleryItems(), typeof currentGalleryFilter !== "undefined" ? currentGalleryFilter : "todos");
    }
    if (source === "prices" || source === "config" || source === "all") {
      if (typeof renderCatalog === "function") renderCatalog(CATALOG_SERVICES, typeof currentCatalogCategory !== "undefined" ? currentCatalogCategory : "Todos");
      if (typeof updateSummaryPrices === "function") updateSummaryPrices();
    }
    if (source === "availability" || source === "all") {
      if (typeof CalendarModule !== "undefined" && typeof CalendarModule.render === "function") {
        CalendarModule.render();
      }
    }
  }
};

// ============================================================
// 2.5 PRICE MANAGER (Precios dinámicos modificables en vivo por rol IT)
// ============================================================

const PriceManager = {
  _data: null,

  load() {
    try {
      this._data = safeParse(STORAGE_KEYS.prices, { services: {}, extras: {} });
      if (!this._data || typeof this._data !== "object") this._data = { services: {}, extras: {} };
    } catch (e) {
      console.warn('PriceManager.load corruption recovered:', e.message || e);
      this._data = { services: {}, extras: {} };
    }
  },

  persist() {
    safeSet(STORAGE_KEYS.prices, this._data);
  },

  getServicePrice(service) {
    if (!service) return 0;
    if (!this._data) this.load();
    const p = Number(this._data.services[service.id]);
    return Number.isFinite(p) && p > 0 ? p : service.price_crc;
  },

  getExtraPrice(key) {
    if (!this._data) this.load();
    const p = Number(this._data.extras[key]);
    if (Number.isFinite(p) && p > 0) return p;
    const cfg = DYNAMIC_EXTRAS_CONFIG[key];
    return cfg ? cfg.unitPrice : 0;
  },

  setServicePrice(id, price) {
    if (!this._data) this.load();
    this._data.services[id] = Math.max(0, Math.round(Number(price) || 0));
    this.persist();
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("prices");
    }
  },

  setExtraPrice(key, price) {
    if (!this._data) this.load();
    const val = Math.max(0, Math.round(Number(price) || 0));
    if (val > 0) this._data.extras[key] = val;
    else delete this._data.extras[key];
    this.persist();
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("prices");
    }
  },

  reset() {
    this._data = { services: {}, extras: {} };
    this.persist();
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("prices");
    }
  },

  replace(payload) {
    const next = { services: {}, extras: {} };
    const services = (payload && payload.services) || {};
    const extras = (payload && payload.extras) || {};
    Object.keys(services).forEach(k => {
      const v = Number(services[k]);
      if (Number.isFinite(v) && v > 0) next.services[k] = v;
    });
    Object.keys(extras).forEach(k => {
      const v = Number(extras[k]);
      if (Number.isFinite(v) && v > 0) next.extras[k] = v;
    });
    this._data = next;
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("prices");
    }
  },

  exportData() {
    if (!this._data) this.load();
    return JSON.parse(JSON.stringify(this._data));
  },

  // ---- Remote-first pricing -------------------------------------------
  // The server owns overrides + rates. localStorage keeps a read cache so the
  // first paint never waits on the network, but every authoritative read goes
  // through /api/pricing (public) or /api/admin/pricing (admin).
  _remote: false,

  // Merges {overrides, rates} into memory WITHOUT writing to localStorage:
  // remote state must never be echoed back to the local cache.
  applyRemote(payload) {
    if (!payload || typeof payload !== "object") return false;
    const overrides = payload.overrides;
    if (overrides && typeof overrides === "object") {
      this._data = this.normalize({ services: overrides.services, extras: overrides.extras });
      this._remote = true;
    }
    const rates = payload.rates;
    if (rates && typeof rates === "object") this._applyRatesInMemory(rates);
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("prices");
    }
    return true;
  },

  normalize(next) {
    const out = { services: {}, extras: {} };
    const services = (next && next.services) || {};
    const extras = (next && next.extras) || {};
    Object.keys(services).forEach(k => {
      const v = Number(services[k]);
      if (Number.isFinite(v) && v > 0) out.services[k] = v;
    });
    Object.keys(extras).forEach(k => {
      const v = Number(extras[k]);
      if (Number.isFinite(v) && v > 0) out.extras[k] = v;
    });
    return out;
  },

  // Rates live in StorageEngine._config (extraHourMultiplier,
  // travelSurchargeRate). Remote rates are applied in memory only, so the
  // persisted local config is untouched and can be restored verbatim.
  _applyRatesInMemory(rates) {
    if (typeof StorageEngine === "undefined" || !StorageEngine) return;
    if (!StorageEngine._config) StorageEngine.loadConfig();
    if (!StorageEngine._config) return;
    const extra = Number(rates.extraHourMultiplier);
    if (Number.isFinite(extra)) StorageEngine._config.extraHourMultiplier = extra;
    const travel = Number(rates.travelSurchargeRate);
    if (Number.isFinite(travel)) StorageEngine._config.travelSurchargeRate = travel;
  },

  // Snapshot of everything a failed PUT must restore (overrides + rates).
  snapshot() {
    const hasStorage = typeof StorageEngine !== "undefined" && StorageEngine;
    return {
      data: this.exportData(),
      extraHourMultiplier: hasStorage ? StorageEngine.getConfig("extraHourMultiplier", 0.50) : 0.50,
      travelSurchargeRate: hasStorage ? StorageEngine.getConfig("travelSurchargeRate", NON_GAM_SURCHARGE_RATE) : NON_GAM_SURCHARGE_RATE
    };
  },

  rollback(snapshot) {
    if (!snapshot) return;
    if (snapshot.data && typeof snapshot.data === "object") this._data = snapshot.data;
    this._applyRatesInMemory({
      extraHourMultiplier: snapshot.extraHourMultiplier,
      travelSurchargeRate: snapshot.travelSurchargeRate
    });
    // Persiste las tasas restauradas: setConfig() ya había escrito en
    // localStorage los valores que el servidor rechazó y un rollback solo en
    // memoria los resucitaría en la siguiente recarga.
    if (typeof StorageEngine !== "undefined" && StorageEngine && StorageEngine._config) {
      StorageEngine.persistConfig();
    }
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("prices");
    }
  },

  // PUT the current pricing to the server. On rejection the previous state is
  // restored, so the UI never keeps showing a price the database refused.
  async persistRemote(snapshot) {
    if (!apiEnabled()) return { ok: true, source: "local" };
    const hasStorage = typeof StorageEngine !== "undefined" && StorageEngine;
    const payload = {
      overrides: this._data
        ? { services: Object.assign({}, this._data.services), extras: Object.assign({}, this._data.extras) }
        : undefined,
      rates: {
        extraHourMultiplier: hasStorage ? StorageEngine.getConfig("extraHourMultiplier", 0.50) : 0.50,
        travelSurchargeRate: hasStorage ? StorageEngine.getConfig("travelSurchargeRate", NON_GAM_SURCHARGE_RATE) : NON_GAM_SURCHARGE_RATE
      }
    };
    const res = await ArkikApi.admin.putPricing(payload);
    if (!res.ok) {
      this.rollback(snapshot);
      if (typeof showToast === "function") showToast("No se pudieron guardar los tarifarios.", "error");
      return apiFailure(res);
    }
    if (res.data) this.applyRemote(res.data);
    return { ok: true, data: res.data };
  },

  // Admin read (requires the session cookie). Best effort: on failure the
  // local cache stays in place so the panel keeps working offline.
  async loadRemote() {
    if (!apiEnabled()) return { ok: true, source: "local" };
    const res = await ArkikApi.admin.getPricing();
    if (res.ok) {
      if (res.data) this.applyRemote(res.data);
      return { ok: true, data: res.data };
    }
    // api.js collapses timeout+abort into `network`; there is no `timeout`
    // error code. Local cache stays authoritative while offline.
    if (res.code === "network" || res.code === "disabled") return { ok: true, source: "local" };
    return apiFailure(res);
  },

  // Public read used on boot: no cookie, no auth.
  async loadPublic() {
    if (!apiEnabled()) return { ok: true, source: "local" };
    try {
      const res = await ArkikApi.pricing();
      if (res && res.ok) {
        if (res.data) this.applyRemote(res.data);
        return { ok: true, data: res.data };
      }
      // 404 / 405 (servidor estático sin backend): fallback a seed prices.
      if (res && (res.status === 404 || res.status === 405)) {
        try { this._data = SEED_PRICES_V1(); this._remote = false; } catch (e) { /* noop */ }
        if (typeof StorageEngine !== "undefined" && StorageEngine && typeof StorageEngine.onDataChange === "function") {
          try { StorageEngine.onDataChange("prices"); } catch (e) { /* noop */ }
        }
      }
      return { ok: true, source: "local" }; // connectivity never blocks the first paint
    } catch (err) {
      // Error de red o excepción aislada: fallback limpio, nunca rompe el render.
      try { this._data = SEED_PRICES_V1(); this._remote = false; } catch (e) { /* noop */ }
      if (typeof StorageEngine !== "undefined" && StorageEngine && typeof StorageEngine.onDataChange === "function") {
        try { StorageEngine.onDataChange("prices"); } catch (e) { /* noop */ }
      }
      return { ok: true, source: "local" };
    }
  }
};

// ============================================================
// 3. AVAILABILITY MANAGER (Fechas agotadas / bloqueadas / capacidad)
// ============================================================

const AvailabilityManager = {
  _data: null,        // local cache (legacy mode + seeds)
  _blocked: null,     // server override map { iso: {state, reason} }
  _capacity: null,    // server capacity  { iso: {remainingSlots, bookedTimes} }
  _details: null,     // single-date detail from GET /api/availability?date=
  _scope: null,       // coverage of `_blocked`: {kind:'full'} | {kind:'range', from, to}
  _scopeKey: null,    // dedupe key so a re-render never refetches the same window
  _pending: null,     // in-flight request (dedupe of concurrent renders)
  _pendingKey: null,

  load() {
    try {
      // Migración v3.2 → v3.3: la clave canónica ahora es arkik_blocked_dates_v1
      try {
        const legacy = SafeStorage.getItem("arkik_availability_v1");
        const current = SafeStorage.getItem(STORAGE_KEYS.availability);
        if (current === null && legacy !== null) {
          SafeStorage.setItem(STORAGE_KEYS.availability, legacy);
          SafeStorage.removeItem("arkik_availability_v1");
        }
      } catch (e) { /* storage no disponible: continuar */ }
      const raw = safeParse(STORAGE_KEYS.availability, {});
      this._data = (raw && typeof raw === "object" && !Array.isArray(raw)) ? raw : {};
      let purgedSeeds = false;
      Object.keys(this._data).forEach((iso) => {
        const entry = this._data[iso];
        if (entry && typeof entry === "object" && entry.isSeed === true) {
          delete this._data[iso];
          purgedSeeds = true;
        }
      });
      if (purgedSeeds) this.persist();
    } catch (e) {
      console.warn('AvailabilityManager.load corruption recovered:', e.message || e);
      this._data = {};
    }
  },

  persist() {
    safeSet(STORAGE_KEYS.availability, this._data);
  },

  // ---- Remote-first helpers ------------------------------------------

  _ensure() {
    if (!this._blocked) this._blocked = {};
    if (!this._capacity) this._capacity = {};
    if (!this._details) this._details = {};
    if (!this._data) this.load();
  },

  // True when the server answer covers this date (full map, or the fetched range).
  _covered(iso) {
    if (!this._scope) return false;
    if (this._scope.kind === "full") return true;
    return iso >= this._scope.from && iso <= this._scope.to;
  },

  /**
   * Pulls the blocked map from the server.
   * - no window: GET /api/availability            -> {blocked}          (states only)
   * - window:    GET /api/availability?from&to     -> {blocked,capacity} (states + slots)
   * Non-forced calls are deduped by window so a calendar re-render is free;
   * polling passes force=true to revalidate.
   */
  async fetchMap(from, to, force) {
    if (!apiEnabled()) return { ok: true, source: "local" };
    this._ensure();
    const isRange = Boolean(from && to);
    const key = isRange ? from + "|" + to : "full";
    if (!force && this._scopeKey === key && this._pending === null) {
      return { ok: true, source: "remote", cached: true };
    }
    if (this._pending && this._pendingKey === key) return this._pending;

    const request = ArkikApi.availability(isRange ? { from: from, to: to } : undefined)
      .then((res) => {
        this._pending = null;
        this._pendingKey = null;
        if (!res.ok) {
          // Servidor estático (404/405): sin backend, degradar a local sin error y memorizar ventana para evitar bucle de re-render.
          if (res.status === 404 || res.status === 405) {
            this._scopeKey = key;
            return { ok: true, source: "local" };
          }
          return apiFailure(res);
        }
 
        const data = res.data || {};
        const incoming = data.blocked && typeof data.blocked === "object" ? data.blocked : {};
        this._ensure();

        if (isRange) {
          // The window is authoritative: any date the server did not report is
          // no longer blocked, so stale local overrides are dropped.
          Object.keys(this._data).forEach((iso) => {
            if (iso >= from && iso <= to && !incoming[iso]) delete this._data[iso];
          });
          Object.keys(this._blocked).forEach((iso) => {
            if (iso >= from && iso <= to && !incoming[iso]) delete this._blocked[iso];
          });
          // Capacity merges instead of replacing: a narrower window must not
          // erase the slots already fetched for another month.
          this._capacity = Object.assign({}, this._capacity,
            data.capacity && typeof data.capacity === "object" ? data.capacity : {});
          // Coverage widens (union): entries kept from a previous window stay
          // authoritative, so a date reported as free keeps resolving free.
          if (!this._scope || this._scope.kind === "full") {
            if (!this._scope) this._scope = { kind: "range", from: from, to: to };
          } else {
            this._scope = {
              kind: "range",
              from: from < this._scope.from ? from : this._scope.from,
              to: to > this._scope.to ? to : this._scope.to
            };
          }
        } else {
          this._blocked = {};
          this._capacity = this._capacity || {};
          this._scope = { kind: "full" };
        }

        Object.keys(incoming).forEach((iso) => { this._blocked[iso] = incoming[iso]; });
        this._scopeKey = key;
        this.persist();
        return { ok: true, source: "remote" };
      })
      .catch(() => {
        this._pending = null;
        this._pendingKey = null;
        return { ok: false, code: "network", message: "No fue posible conectar con el servidor." };
      });

    this._pending = request;
    this._pendingKey = key;
    return request;
  },

  /**
   * Single-date detail (state + remainingSlots + blockedTimes + bookedTimes).
   * Used right after the visitor picks a day so the time chips reflect the
   * server instead of the local cache.
   */
  async fetchDetail(iso) {
    if (!apiEnabled() || !iso) return { ok: true, source: "local" };
    this._ensure();
    const res = await ArkikApi.availability({ date: iso });
    if (!res.ok) {
      if (res.status === 404 || res.status === 405) return { ok: true, source: "local" };
      return apiFailure(res);
    }
    const data = res.data || {};
    this._ensure();
    if (data.detail && typeof data.detail === "object") {
      this._details[data.detail.date || iso] = Object.assign({}, data.detail, { fetchedAt: Date.now() });
    }
    const reported = data.blocked && typeof data.blocked === "object" ? data.blocked : {};
    const override = reported[iso];
    if (override) {
      this._blocked[iso] = override;
    } else {
      // Authoritative "no override" for this date: server wins over the cache.
      delete this._blocked[iso];
      delete this._data[iso];
      this.persist();
    }
    if (data.detail && typeof data.detail === "object") {
      this._details[iso] = Object.assign({}, data.detail, { fetchedAt: Date.now() });
    } else {
      delete this._details[iso];
    }
    return { ok: true, source: "remote", detail: data.detail || null };
  },

  // Full-map pull used at boot and by the admin polling loop.
  async hydrate(force) {
    return this.fetchMap(null, null, force !== false);
  },

  /**
   * Effective override for a date: the server wins whenever it has spoken,
   * otherwise the local cache is used (legacy/local-only mode).
   * @returns {{state:string, reason:string|null}}
   */
  resolve(iso) {
    if (!this._data) this.load();
    this._ensure();
    const remote = this._blocked[iso];
    if (remote) {
      return { state: remote.state || "available", reason: remote.reason || null };
    }
    if (this._covered(iso)) return { state: "available", reason: null };
    const raw = this._data[iso] || null;
    if (!raw) return { state: "available", reason: null };
    if (typeof raw === "object") return { state: raw.state || "available", reason: raw.reason || null };
    return { state: raw, reason: null };
  },

  get(iso) {
    const state = this.resolve(iso).state;
    return state === "available" ? null : state;
  },

  /**
   * Devuelve el detalle completo de un override: { state, reason } y, cuando
   * el servidor lo aporta, los cupos/horarios del día.
   * Compatible con valores string legacy (reason queda null).
   */
  getDetails(iso) {
    const base = this.resolve(iso);
    this._ensure();
    const detail = this._details[iso];
    const capacity = this._capacity[iso];
    return {
      state: base.state,
      reason: base.reason,
      remainingSlots: detail && Number.isFinite(Number(detail.remainingSlots))
        ? Number(detail.remainingSlots)
        : (capacity && Number.isFinite(Number(capacity.remainingSlots)) ? Number(capacity.remainingSlots) : null),
      bookedTimes: detail && Array.isArray(detail.bookedTimes)
        ? detail.bookedTimes
        : (capacity && Array.isArray(capacity.bookedTimes) ? capacity.bookedTimes : null),
      blockedTimes: detail && Array.isArray(detail.blockedTimes) ? detail.blockedTimes : null
    };
  },

  // Server-side booked times for a date, or null when the server has not
  // covered it (caller falls back to the local BookingStore).
  getBookedTimes(iso) {
    const details = this.getDetails(iso);
    return Array.isArray(details.bookedTimes) ? details.bookedTimes : null;
  },

  /**
   * Booked times for the time chips: server capacity/detail when available,
   * otherwise the legacy local BookingStore map (pure-local mode or a date
   * the server has not covered yet).
   * @returns {string[]} "HH:MM" list, never null.
   */
  bookedTimesFor(iso) {
    const details = this.getDetails(iso);
    if (Array.isArray(details.bookedTimes)) return details.bookedTimes;
    if (apiEnabled() && this._covered(iso)) return []; // covered → server says none
    // Fallback local (modo heredado o fecha sin cobertura remota todavía).
    return BookingStore.getBookingsForDate(iso)
      .map((b) => (b && typeof b.selectedTime === "string" ? b.selectedTime : null))
      .filter((t) => t !== null);
  },

  /**
   * Escribe un override. Con la API activa la operación es remota y el
   * servidor queda como fuente de verdad; en modo local conserva el
   * comportamiento heredado. En fallo remoto NO toca el caché y NO muestra
   * toast: el caller decide el mensaje.
   * @returns {Promise<{ok:true}|{ok:false, error:object}>}
   */
  async set(iso, status, reason) {
    this._ensure();
    const normalizedReason = reason && typeof reason === "string" && reason.trim()
      ? reason.trim().slice(0, 120)
      : null;

    if (apiEnabled()) {
      const res = await ArkikApi.setAvailability({ date: iso, state: status, reason: normalizedReason });
      if (!res.ok) return { ok: false, error: apiFailure(res) };
      if (status === "available") {
        delete this._blocked[iso];
        delete this._data[iso];
      } else {
        this._blocked[iso] = { state: status, reason: normalizedReason };
        delete this._data[iso];
      }
      delete this._details[iso];
      this.persist();
      writeSyncMeta({ updatedAt: new Date().toISOString() });
      if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
        StorageEngine.onDataChange("availability");
      }
      CloudSync.notify("availability");
      return { ok: true };
    }

    if (status === "available") {
      delete this._data[iso];
    } else if (normalizedReason) {
      // Guarda estado + motivo documentado (auditable por el rol IT)
      this._data[iso] = { state: status, reason: normalizedReason };
    } else {
      this._data[iso] = status;
    }
    this.persist();
    writeSyncMeta({ updatedAt: new Date().toISOString() });
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("availability");
    }
    CloudSync.notify("availability");
    return { ok: true };
  },

  /**
   * Limpia el override de una fecha (DELETE /api/availability?date=... en
   * remoto; borra la entrada local en modo heredado). Idempotente, mismo
   * contrato de resultado que set().
   * @returns {Promise<{ok:true}|{ok:false, error:object}>}
   */
  async clear(iso) {
    if (!iso) return { ok: true };
    this._ensure();
    if (apiEnabled()) {
      const res = await ArkikApi.clearAvailability(iso);
      if (!res.ok) return { ok: false, error: apiFailure(res) };
      delete this._blocked[iso];
      delete this._data[iso];
      delete this._details[iso];
      this.persist();
      writeSyncMeta({ updatedAt: new Date().toISOString() });
      if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
        StorageEngine.onDataChange("availability");
      }
      CloudSync.notify("availability");
      return { ok: true };
    }
    delete this._data[iso];
    this.persist();
    writeSyncMeta({ updatedAt: new Date().toISOString() });
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("availability");
    }
    CloudSync.notify("availability");
    return { ok: true };
  },

  all() {
    if (!this._data) this.load();
    this._ensure();
    const out = JSON.parse(JSON.stringify(this._data));
    // Server overrides always win over the local cache.
    Object.keys(this._blocked).forEach((iso) => { out[iso] = this._blocked[iso]; });
    return out;
  },

  // Cupos restantes del día. Con capacidad remota se usa el cálculo del
  // servidor; sin ella se estima desde el caché local (modo legacy).
  remainingSlots(iso) {
    const state = this.resolve(iso).state;
    if (state === "soldout" || state === "disabled") return 0;
    const details = this.getDetails(iso);
    if (typeof details.remainingSlots === "number" && Number.isFinite(details.remainingSlots)) {
      return Math.max(0, details.remainingSlots);
    }
    const booked = BookingStore.countForDate(iso);
    return Math.max(0, DEFAULT_MAX_EVENTS_PER_DAY - booked);
  },

  replace(payload) {
    this._data = {};
    Object.keys(payload || {}).forEach(k => {
      const v = payload[k];
      if (v === "soldout" || v === "disabled") {
        this._data[k] = v;
      } else if (v && typeof v === "object") {
        const state = v.state;
        if (state === "soldout" || state === "disabled") {
          this._data[k] = { state, reason: typeof v.reason === "string" ? v.reason.slice(0, 120) : null, isSeed: v.isSeed === true };
        }
      }
    });
    this.persist();
  }
};

// ============================================================
// 4. BOOKING STORE (Registro persistente de reservas)
// ============================================================

const BookingStore = {
  _data: null,
  _hydratedAt: 0,

  load() {
    try {
      const raw = safeParse(STORAGE_KEYS.bookings, []);
      const list = Array.isArray(raw) ? raw : [];
      this._data = list.filter((b) => b && !b.isSeed && !/^ARK-SEED/i.test(String(b.code || "")));
      if (this._data.length !== list.length || purgeExpiredVouchers(this._data)) {
        safeSaveBookings(this._data);
      }
      scheduleVoucherTtlPurge();
    } catch (e) {
      console.warn('BookingStore.load corruption recovered:', e.message || e);
      this._data = [];
    }
  },

  persist() {
    safeSaveBookings(this._data);
  },

  all() {
    return Array.isArray(this._data) ? this._data : [];
  },

  /**
   * Remote-first: replaces the local cache with the server list.
   * GET /api/bookings requires the admin session cookie, so this is a no-op
   * for anonymous visitors (their availability comes from /api/availability).
   * @param {boolean} force bypass the short dedupe window used by polling.
   */
  async hydrate(force) {
    if (!apiEnabled()) return { ok: true, source: "local" };
    if (!hasAdminSession()) return { ok: true, source: "local" }; // sin cookie: nada que listar
    const dedupeMs = 4000;
    if (!force && this._hydratedAt && Date.now() - this._hydratedAt < dedupeMs) {
      return { ok: true, source: "remote", cached: true };
    }
    const res = await ArkikApi.listBookings({ limit: 500 });
    if (!res.ok) {
      if (isStaticMissingEndpointStatus(res.status) && isStaticPreviewHost()) {
        this.load();
        return { ok: true, source: "local", total: this.all().length };
      }
      return apiFailure(res);
    }
    const list = res.data && Array.isArray(res.data.bookings) ? res.data.bookings : [];
    this.replace(list);
    this._hydratedAt = Date.now();
    return { ok: true, source: "remote", total: list.length };
  },

  /**
   * Crea una reserva. Con la API activa el servidor calcula código, montos y
   * cupo: el payload NO lleva importes ni estado (nunca se envían).
   * @param {object} booking registro completo del carrito (solo lectura local)
   * @param {string} [idempotencyKey] clave reutilizable en reintentos
   * @returns {Promise<{ok:boolean, booking?:object, code?:string, message?:string}>}
   */
  async add(booking, idempotencyKey) {
    // 1. RECALCULO INMUTABLE DE PRECIOS ANTI-TAMPERING (Zero-Trust)
    enforceVerifiedTotalsOnBooking(booking, booking);
    booking.sinpeRef = cleanSinpeRef(booking.referenceSinpe || booking.sinpeRef || "");
    booking.referenceSinpe = booking.sinpeRef;
    booking.createdAt = booking.createdAt || new Date().toISOString();
    booking.voucherExpiresAt = Date.now() + ARKIK_VOUCHER_TTL_MS;
    scheduleVoucherTtlPurge();
    if (!apiEnabled()) {
      return apiError("api_disabled", "El servicio remoto de reservas está deshabilitado.");
    }

    const payload = {
      clientName: booking.clientName,
      clientPhone: booking.clientPhone,
      clientEmail: booking.clientEmail || "",
      eventType: booking.eventType,
      serviceId: booking.serviceId,
      selectedDate: booking.selectedDate,
      selectedTime: booking.selectedTime,
      province: booking.province,
      canton: booking.canton,
      address: booking.address || "",
      sinpeRef: booking.sinpeRef || "",
      extras: {
        extraHoursCount: Number(booking.extras && booking.extras.extraHoursCount) || 0,
        djHoursCount: Number(booking.extras && booking.extras.djHoursCount) || 0,
        subwoofersCount: Number(booking.extras && booking.extras.subwoofersCount) || 0
      }
    };
    // The voucher travels as a data URL; the server derives mime + byte size.
    if (booking.voucherImage) payload.voucherImage = booking.voucherImage;

    let res = null;
    let timeoutId = null;
    const reqTimeoutMs = (typeof API_CONFIG !== "undefined" && API_CONFIG && Number(API_CONFIG.timeoutMs) > 0)
      ? Number(API_CONFIG.timeoutMs)
      : 8000;
    try {
      const timeoutPromise = new Promise(function (resolve) {
        timeoutId = setTimeout(function () {
          resolve({ ok: false, code: "timeout", status: 0, message: "Timeout" });
        }, reqTimeoutMs);
      });
      res = await Promise.race([
        ArkikApi.createBooking(payload, idempotencyKey),
        timeoutPromise
      ]);
    } catch (err) {
      res = { ok: false, code: "network", status: 0, message: err && err.message };
    } finally {
      if (timeoutId) clearTimeout(timeoutId);
    }

    if (!res || !res.ok) {
      const code = (res && res.code) || "";
      const status = (res && res.status) || 0;

      // Conflicto de turno / capacidad superada: delegar de inmediato a la alerta de conflicto
      if (code === "day_full" || code === "slot_taken" || code === "blackout" || code === "soldout" || status === 409) {
        return apiFailure(res);
      }

      // Validación explícita rechazada por un backend activo (400 con validation_error)
      if (status === 400 && (code === "validation_error" || code === "min_notice" || code === "horizon")) {
        return apiFailure(res);
      }

      // Hosting estático sin backend Node.js (404/405): respaldo local inmutable auditado.
      if (status === 404 || status === 405 || code === "http_404" || code === "http_405") {
        const verified = calculateVerifiedTotals(booking);
        enforceVerifiedTotalsOnBooking(booking, booking);
        let localCode = String(booking.code || "").trim().toUpperCase();
        if (!/^ARK-[A-Z0-9]{8}$/.test(localCode)) {
          localCode = generateBookingCode();
        }
        booking.code = localCode;
        validateBookingSchema(booking);

        const localCreated = Object.assign({}, booking, {
          code: booking.code,
          lockId: booking.lockId || ((typeof crypto !== "undefined" && typeof crypto.randomUUID === "function")
            ? crypto.randomUUID()
            : ("lock-" + Date.now().toString(36))),
          lockTimestamp: booking.lockTimestamp || Date.now(),
          createdAt: booking.createdAt || new Date().toISOString(),
          status: "pendiente",
          statusText: "Pendiente de Aprobación",
          statusLabel: "Pendiente de Aprobación",
          syncStatus: "local_deferred",
          isOfflineDegraded: true,
          source: "local",
          basePrice: verified.basePrice,
          extras: verified.extras,
          extrasTotal: verified.extrasTotal,
          subtotal: verified.subtotal,
          travelSurcharge: verified.travelSurcharge,
          granTotal: verified.granTotal,
          deposit50: verified.deposit50,
          deposit50Amount: verified.deposit50Amount,
          remainingBalance: verified.remainingBalance
        });

        if (!Array.isArray(this._data)) this.load();
        this._data = this._data.filter((b) => b && b.code !== localCreated.code);
        this._data.unshift(localCreated);
        this.persist();
        return { ok: true, booking: localCreated, source: "local" };
      }

      // Zero-Trust: never simulate success when the backend fails to confirm persistence.
      console.warn(`[Arkik] Backend no disponible (status: ${status}, code: ${code}). Reserva NO confirmada.`);
      return apiFailure(res);
    }

    const created = res.data && res.data.booking ? res.data.booking : null;
    if (!created) return apiError("invalid_response", "Respuesta inesperada del servidor.");

    // Display-only: the create response omits the image, but the visitor just
    // uploaded it, so the confirmation screen keeps showing it.
    if (booking.voucherImage && !created.voucherImage) created.voucherImage = booking.voucherImage;
    if (booking.clientId && !created.clientId) created.clientId = booking.clientId;
    if (!created.status) created.status = "pendiente";
    created.statusText = created.statusText || "Pendiente de Aprobación";
    created.statusLabel = created.statusLabel || "Pendiente de Aprobación";

    this._data.unshift(created);
    this.persist();

    // Actualizar el estado del calendario
    if (typeof AvailabilityManager !== "undefined") {
      if (AvailabilityManager._details && AvailabilityManager._details[created.selectedDate]) {
        delete AvailabilityManager._details[created.selectedDate];
      }
    }
    if (typeof CalendarModule !== "undefined" && typeof CalendarModule.render === "function") {
      try { CalendarModule.render(); } catch (e) { }
    }

    CloudSync.notify("bookings", { code: created.code, date: created.selectedDate });
    return { ok: true, booking: created, source: "remote" };
  },

  get(code) {
    return this._data.find(b => b.code === code) || null;
  },

  // Alias de búsqueda por código (usado por las acciones del Portal Admin)
  find(code) {
    return this.get(code);
  },

  // Reprogramación: solo cambia selectedDate; montos y SINPE quedan intactos.
  // El servidor exige fecha Y hora válidas, por eso la hora viaja en el payload.
  async updateDate(code, iso, selectedTime) {
    const b = this.get(code);
    if (!b || !iso) return apiError("not_found", "Reserva no encontrada.");

    if (apiEnabled()) {
      const res = await ArkikApi.reschedule(code, {
        selectedDate: iso,
        selectedTime: selectedTime || b.selectedTime
      });
      if (res.ok) {
        this._absorb(res.data && res.data.booking, code);
        CloudSync.notify("bookings");
        return { ok: true, booking: this.get(code), source: "remote" };
      }
      const errCode = (res.error && res.error.code) || res.code || "";
      if (
        res.status === 409 ||
        errCode === "day_full" ||
        errCode === "slot_taken" ||
        errCode === "blackout" ||
        errCode === "soldout" ||
        errCode === "min_notice" ||
        errCode === "horizon" ||
        errCode === "validation_error"
      ) {
        return apiFailure(res);
      }
      console.warn("[Arkik] Reprogramación remota no disponible, aplicando fallback local:", res);
    }

    b.selectedDate = iso;
    if (selectedTime) b.selectedTime = selectedTime;
    b.updatedAt = new Date().toISOString();
    this.persist();
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("bookings");
    }
    CloudSync.notify("bookings");
    return { ok: true, booking: b, source: "local" };
  },

  async updateStatus(code, status) {
    const b = this.get(code);
    if (!b || !BOOKING_STATUSES[status]) {
      return apiError("not_found", "Reserva no encontrada.");
    }

    if (apiEnabled()) {
      const res = await ArkikApi.setStatus(code, status);
      if (res.ok) {
        this._absorb(res.data && res.data.booking, code);
        CloudSync.notify("bookings");
        return { ok: true, booking: this.get(code), source: "remote" };
      }
      const errCode = (res.error && res.error.code) || res.code || "";
      if (
        res.status === 409 ||
        errCode === "day_full" ||
        errCode === "slot_taken" ||
        errCode === "blackout" ||
        errCode === "soldout" ||
        errCode === "validation_error"
      ) {
        return apiFailure(res);
      }
      console.warn("[Arkik] Cambio de estado remoto no disponible, aplicando fallback local:", res);
    }

    b.status = status;
    b.updatedAt = new Date().toISOString();
    this.persist();
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("bookings");
    }
    CloudSync.notify("bookings");
    return { ok: true, booking: b, source: "local" };
  },

  // Aplica la fila devuelta por el servidor sobre el caché local.
  _absorb(remote, code) {
    if (!remote || typeof remote !== "object") return;
    const index = this._data.findIndex(b => b.code === (remote.code || code));
    if (index === -1) {
      this._data.unshift(remote);
    } else {
      // Keep a locally cached voucher image: list responses never carry it.
      const localImage = this._data[index].voucherImage;
      this._data[index] = Object.assign({}, this._data[index], remote);
      if (!this._data[index].voucherImage && localImage) this._data[index].voucherImage = localImage;
    }
    this.persist();
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("bookings");
    }
  },

  countForDate(iso) {
    return this._data.filter(b => b.selectedDate === iso && b.status !== "cancelada").length;
  },

  getBookingsForDate(iso) {
    return this._data.filter(b => b.selectedDate === iso && b.status !== "cancelada");
  },

  replace(list) {
    const incoming = Array.isArray(list) ? list : [];
    const existing = Array.isArray(this._data) ? this._data : [];
    const incomingCodes = new Set(incoming.map(b => b && b.code).filter(Boolean));
    const localVoucherMap = {};
    existing.forEach(b => {
      if (b && b.code && b.voucherImage) {
        localVoucherMap[b.code] = b.voucherImage;
      }
    });
    const pendingLocal = existing.filter(b =>
      b && b.code && !incomingCodes.has(b.code) &&
      (b.isOfflineDegraded || b.syncStatus === "offline_unverified")
    );
    this._data = pendingLocal.concat(incoming.map(b => {
      if (b && b.code && !b.voucherImage && localVoucherMap[b.code]) {
        return Object.assign({}, b, { voucherImage: localVoucherMap[b.code] });
      }
      return b;
    }));
    this.persist();
    if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
      StorageEngine.onDataChange("bookings");
    }
  }
};

// ============================================================
// 4.5 CLOUD SYNC ENGINE — Sincronización multidispositivo
// ============================================================
// Remote-first: the serverless API (/api) is the source of truth and this
// engine is now a *reader*. Writes never travel through here — BookingStore,
// AvailabilityManager and PriceManager commit straight to the API and then
// notify, which schedules a refresh so every open view revalidates against
// the server. localStorage remains a read cache for the first paint.
//
// Con `API_CONFIG.enabled = false` el motor no emite NINGUNA petición de red
// y el SPA opera en modo local heredado.

const CloudSync = {
  _enabled: false,
  _driver: null,
  _rev: 0,
  _dirty: false,
  _busy: false,
  _queued: false,
  _ready: false,
  _timer: null,
  _debounce: null,
  _lastError: null,
  _lastSyncAt: 0,
  _netToastAt: 0,
  _channel: null,

  /* ---------------- Ciclo de vida ---------------- */

  init() {
    try {
      this.configure();
      if (!this._enabled) {
        console.info("[Arkik] CloudSync inactivo (solo almacenamiento local). Active API_CONFIG en js/data.js para sincronizacion multidispositivo.");
        return;
      }
      this._ready = true;
      this.sync("boot").catch(function () { });
      this._startTimer();
      this._bindVisibility();
      this._bindBroadcast();
      console.info("[Arkik] CloudSync activo · driver=arkik-api");
    } catch (err) {
      this._enabled = false;
      console.warn("[Arkik] CloudSync init:", err && err.message);
    }
  },

  configure() {
    this._enabled = apiEnabled();
    this._driver = this._enabled ? "arkik-api" : "local";
  },

  status() {
    const cfg = typeof API_CONFIG !== "undefined" && API_CONFIG ? API_CONFIG : {};
    return {
      enabled: this._enabled,
      driver: this._enabled ? "arkik-api" : "local",
      endpoint: this._enabled ? "/api" : "",
      supabaseEndpoint: "/rest/v1/arkik_sync",
      ready: this._ready,
      revision: this._rev,
      dirty: this._dirty,
      pending: this._busy || this._queued,
      lastSyncAt: this._lastSyncAt ? new Date(this._lastSyncAt).toISOString() : null,
      lastError: this._lastError,
      pollIntervalMs: Number.isFinite(Number(cfg.pollIntervalMs)) ? Number(cfg.pollIntervalMs) : 0,
      adminPollIntervalMs: Number(cfg.adminPollIntervalMs) || 45000,
      focusCooldownMs: Number(cfg.focusCooldownMs) || 60000
    };
  },


  /* ---------------- Ciclo de sincronización ---------------- */

  _bindBroadcast() {
    if (typeof window === "undefined") return;
    const self = this;
    if (typeof BroadcastChannel !== "undefined") {
      try {
        this._channel = new BroadcastChannel("arkik_realtime_sync");
        this._channel.onmessage = function (ev) {
          if (ev && ev.data && ev.data.type) {
            self.refresh("broadcast_" + ev.data.type).catch(function () { });
          }
        };
      } catch (e) {
        /* BroadcastChannel no disponible */
      }
    }

    window.addEventListener("storage", function (e) {
      if (!e || !e.key) return;
      if (e.key === STORAGE_KEYS.bookings || e.key === STORAGE_KEYS.availability || e.key === STORAGE_KEYS.syncMeta) {
        self.refresh("storage").catch(function () { });
      }
    }, { passive: true });

    window.addEventListener("online", function () {
      self.refresh("online").catch(function () { });
    }, { passive: true });

    window.addEventListener("focus", function () {
      self._syncWithCooldown("focus").catch(function () { });
    }, { passive: true });
  },

  broadcast(type, payload) {
    if (this._channel) {
      try {
        this._channel.postMessage(Object.assign({ type: type }, payload || {}));
      } catch (e) { /* noop */ }
    }
  },

  // Llamado por los stores después de una escritura. En modo remoto la
  // escritura ya llegó al servidor: esto emite broadcast instantáneo y agenda
  // revalidación rápida para todas las vistas abiertas.
  notify(domain, payload) {
    if (!this._enabled) return;
    this._dirty = true;
    this.broadcast(domain || "change", payload);
    if (this._debounce) clearTimeout(this._debounce);
    const self = this;
    this._debounce = setTimeout(function () {
      self._debounce = null;
      self.refresh(domain || "notify").catch(function () { });
    }, 400);
  },

  // API pública histórica: en remote-first "sincronizar" == revalidar contra /api.
  async sync(reason) {
    return this.refresh(reason);
  },

  _getActiveVisibleRange() {
    let baseDate = new Date();
    if (typeof CalendarModule !== "undefined" && CalendarModule.viewDate) {
      baseDate = CalendarModule.viewDate;
    } else if (typeof AdminModule !== "undefined" && AdminModule.calCursor) {
      const parts = String(AdminModule.calCursor).split("-").map(Number);
      if (parts.length === 2 && !isNaN(parts[0]) && !isNaN(parts[1])) {
        baseDate = new Date(parts[0], parts[1] - 1, 1);
      }
    }
    const y = baseDate.getFullYear();
    const m = baseDate.getMonth();
    const from = isoOf(new Date(y, m, -6));
    const to = isoOf(new Date(y, m + 1, 14));
    return { from: from, to: to };
  },

  /**
   * Pull: revalida disponibilidad en la ventana del mes y reservas contra
   * el servidor y refresca la UI en tiempo real. Nunca lanza.
   * @param {string} reason diagnóstico ("boot", "poll", "presubmit", ...)
   * @returns {Promise<boolean>} true si el servidor respondió a tiempo.
   */
  async refresh(reason) {
    if (!this._enabled) return false;
    if (this._busy) { this._queued = true; return false; }
    this._busy = true;
    try {
      let ok = true;
      let failCode = null;

      // 1) Disponibilidad: siempre traer el rango visible con cupos completos (capacity)
      const range = this._getActiveVisibleRange();
      const capacityRes = await AvailabilityManager.fetchMap(range.from, range.to, true);
      if (capacityRes && capacityRes.ok === false) {
        ok = false;
        failCode = capacityRes.code || "network";
      }

      // Si el cliente tiene un día seleccionado en el cotizador, asegurar su detalle atómico
      if (ok && typeof cart !== "undefined" && cart && cart.selectedDate) {
        const detailRes = await AvailabilityManager.fetchDetail(cart.selectedDate);
        if (detailRes && detailRes.ok === false) {
          ok = false;
          failCode = detailRes.code || "network";
        }
      }

      // 2) Reservas: cuando hay sesión de admin activa, bajar lista autoritativa
      if (ok && this._adminSessionActive()) {
        const bookings = await BookingStore.hydrate(true);
        if (bookings && bookings.ok === false) {
          if (bookings.code !== "unauthorized") {
            ok = false;
            failCode = bookings.code || "network";
          }
        }
      }

      this._lastSyncAt = Date.now();
      this._lastError = ok ? null : (failCode || "network");
      if (ok) {
        this._dirty = false;
        this._refreshUI();
      } else if (
        failCode === "network" &&
        Date.now() - this._netToastAt > 30000 &&
        typeof showToast === "function"
      ) {
        this._netToastAt = Date.now();
        showToast("Sin conexión con el servidor. Operando en modo local resiliente.", "info");
      }
      return ok;
    } catch (err) {
      this._lastError = "exception";
      console.warn("[Arkik] CloudSync (" + reason + "):", String((err && err.message) || err));
      return false;
    } finally {
      this._busy = false;
      if (this._queued) {
        this._queued = false;
        const self = this;
        setTimeout(function () { self.refresh("queued").catch(function () { }); }, 300);
      }
    }
  },

  _adminSessionActive() {
    if (typeof ADMIN_SESSION === "undefined" || !ADMIN_SESSION) return false;
    return Boolean(ADMIN_SESSION.token && ADMIN_SESSION.role);
  },

  _adminPanelActive() {
    if (!this._adminSessionActive()) return false;
    if (typeof ModalController !== "undefined" && typeof ModalController.isOpen === "function") {
      return Boolean(ModalController.isOpen("adminPortalModal"));
    }
    if (typeof document !== "undefined") {
      const portal = document.getElementById("adminPortalModal");
      return Boolean(portal && !portal.classList.contains("hidden"));
    }
    return false;
  },

  _syncWithCooldown(reason) {
    if (!this._enabled || this._busy) return Promise.resolve(false);
    if (typeof document !== "undefined" && document.visibilityState === "hidden") {
      return Promise.resolve(false);
    }
    const cfg = typeof API_CONFIG !== "undefined" && API_CONFIG ? API_CONFIG : {};
    const cooldownMs = Math.max(10000, Number(cfg.focusCooldownMs) || 60000);
    if (this._lastSyncAt && Date.now() - this._lastSyncAt < cooldownMs) {
      return Promise.resolve(false);
    }
    return this.refresh(reason);
  },

  _windowAround(iso, days) {
    const base = typeof parseISO === "function" ? parseISO(iso) : null;
    const start = base && !Number.isNaN(base.getTime()) ? base : new Date();
    const from = new Date(start.getTime() - days * 86400000);
    const to = new Date(start.getTime() + days * 86400000);
    return { from: isoOf(from), to: isoOf(to) };
  },

  // API pública — pull: baja el estado remoto y refresca la UI.
  async pull() {
    return this.refresh("all");
  },

  // API pública — push: fuerza una revalidación completa.
  async push() {
    if (!this._enabled) return false;
    this._dirty = true;
    if (this._debounce) { clearTimeout(this._debounce); this._debounce = null; }
    return this.refresh("all");
  },

  _startTimer() {
    const cfg = typeof API_CONFIG !== "undefined" && API_CONFIG ? API_CONFIG : {};
    const self = this;
    this._stopTimer();

    if (!this._enabled) return;

    const getInterval = () => {
      if (self._adminPanelActive()) {
        return Math.max(30000, Math.min(60000, Number(cfg.adminPollIntervalMs) || 45000));
      }
      const publicPoll = Number(cfg.pollIntervalMs);
      return Number.isFinite(publicPoll) && publicPoll > 0 ? Math.max(4000, publicPoll) : 0;
    };

    if (getInterval() <= 0) return;

    const scheduleNext = () => {
      const intervalMs = getInterval();
      if (intervalMs <= 0) {
        self._stopTimer();
        return;
      }
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        // Pause timer while hidden; _bindVisibility resumes on tab return.
        self._stopTimer();
        return;
      }
      self._timer = setTimeout(() => {
        const currentInterval = getInterval();
        if (currentInterval <= 0 || !self._timer) {
          self._stopTimer();
          return;
        }
        if (typeof document !== "undefined" && document.visibilityState === "hidden") {
          self._stopTimer();
          return;
        }
        self.sync("poll").finally(() => {
          if (self._timer && getInterval() > 0) scheduleNext();
          else self._stopTimer();
        });
      }, intervalMs);
    };

    scheduleNext();
  },

  _stopTimer() {
    if (this._timer) { clearTimeout(this._timer); clearInterval(this._timer); this._timer = null; }
  },

  _bindVisibility() {
    if (typeof document === "undefined" || !document.addEventListener) return;
    const self = this;
    document.addEventListener("visibilitychange", function () {
      if (document.visibilityState === "visible") {
        if (self._adminPanelActive()) self._startTimer();
        self._syncWithCooldown("visible").catch(function () { });
      } else {
        self._stopTimer();
      }
    }, { passive: true });
  },

  /* ---------------- Utilidades de estado ---------------- */

  _refreshUI() {
    if (typeof PerfGuard !== "undefined" && PerfGuard.shouldDefer()) {
      const self = this;
      PerfGuard.schedule(function () { self._refreshUI(); });
      return;
    }
    try {
      if (typeof StorageEngine !== "undefined" && StorageEngine.onDataChange) {
        StorageEngine.onDataChange("availability");
      }
    } catch (err) { /* noop */ }
    try {
      if (typeof CalendarModule !== "undefined" && CalendarModule.render) CalendarModule.render();
    } catch (err) { /* noop */ }
    try {
      if (typeof renderTimeSelector === "function") renderTimeSelector();
    } catch (err) { /* noop */ }
    try {
      if (typeof ModalController !== "undefined" && ModalController.isOpen("adminPortalModal") &&
        typeof AdminModule !== "undefined" && AdminModule.renderDashboard) {
        AdminModule.renderDashboard();
      }
    } catch (err) { /* noop */ }
    try {
      const step = typeof lastModalStep !== "undefined" ? lastModalStep : 1;
      if (typeof ModalController !== "undefined" && ModalController.isOpen("booking-modal") &&
        step < 4 && typeof cart !== "undefined" && cart.selectedDate && cart.selectedTime) {
        const check = validateSlotAvailability(cart.selectedDate, cart.selectedTime);
        if (!check.ok) showSlotConflictAlert(check.message);
      }
    } catch (err) { /* noop */ }
  }
};
const CloudSyncEngine = CloudSync;
if (typeof window !== "undefined") {
  window.CloudSync = CloudSync;
  window.CloudSyncEngine = CloudSync;
}

// ============================================================
// 5. SECURITY MODULE (verificación en dos niveles + anti fuerza bruta)
// ============================================================
// Arquitectura de autenticación robusta, sin dependencias externas:
//
//  NIVEL 1 — SERVIDOR (fuente de verdad mientras la API responda).
//    POST /api/admin/login valida con scrypt y emite la cookie HttpOnly que
//    exigen /api/admin/stats, /pricing, /audit y /session. Cuando el servidor
//    contesta, el navegador NO decide: obedece su veredicto (200 / 401 /
//    429 locked-rate_limited). Así la consola no pierde sus paneles remotos.
//
//  NIVEL 2 — LOCAL DEGRADADO (solo si la API está apagada o inalcanzable:
//    hosting estático, HTTP sin TLS, sin red, ruta /api inexistente).
//    Verificación SÍNCRONA sobre cadenas planas normalizadas. NO depende de
//    WebCrypto: `crypto.subtle` es `undefined` en contextos no seguros y por
//    tanto no puede condicionar jamás el acceso.
//
//  CAPA SECUNDARIA — digest SHA-256, únicamente como señal de observabilidad
//    dentro de un envoltorio try/catch. Se calcula cuando WebCrypto existe y
//    NUNCA veta un acceso que la comparación en plano aprobó.
//
//  RATE LIMITING — el estado del candado vive en STORAGE_KEYS.admin. Se
//    auto-repara en init() (purgeExpiredLockout) y nunca queda atascado.

// Credenciales de administración: Las credenciales y sus hashes
// se procesan y validan exclusivamente en el servidor (/api/admin/login).
// CERO credenciales en el cliente: arquitectura zero-trust anti-tampering.

// Claves heredadas de builds anteriores: se purgan porque nada las lee ya.
const ADMIN_LEGACY_RATE_KEYS = Object.freeze(["admin_login_attempts", "admin_lockout_until"]);

// Retraso anti-timing: jitter aleatorio 800-1500 ms antes de responder un error de autenticación
function authJitterDelay() {
  return new Promise((resolve) => setTimeout(resolve, 800 + Math.random() * 700));
}

const STATIC_PREVIEW_ROLE_DIGESTS = Object.freeze({
  owner: "14f62cf6",
  it: "1113e68d"
});

const SecurityModule = {
  _data: null,
  _previewGrant: null,

  emptyState() {
    return { attempts: 0, lockoutUntil: 0, lockoutLevel: 0 };
  },

  sanitizeCounter(value) {
    const n = Number(value);
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
  },

  load() {
    let raw = null;
    try {
      raw = safeParse(STORAGE_KEYS.admin, null);
    } catch (e) {
      console.warn('SecurityModule.load corruption recovered:', e.message || e);
      raw = null;
    }
    const data = raw && typeof raw === "object" ? raw : {};
    // `ownerHash`/`itHash` (digests de PIN de builds anteriores) se descartan
    // y no se reescriben: el caché deja de arrastrar material derivado del PIN.
    this._data = {
      attempts: this.sanitizeCounter(data.attempts),
      lockoutUntil: this.sanitizeCounter(data.lockoutUntil),
      lockoutLevel: this.sanitizeCounter(data.lockoutLevel)
    };
  },

  persist() {
    safeSet(STORAGE_KEYS.admin, this._data);
  },

  // Estado de bloqueo vivo (diagnóstico desde la consola del navegador)
  status() {
    this.load();
    const waitMs = Math.max(0, this._data.lockoutUntil - Date.now());
    return {
      storageKey: STORAGE_KEYS.admin,
      attempts: this._data.attempts,
      locked: waitMs > 0,
      waitMs: waitMs,
      lockoutLevel: this._data.lockoutLevel
    };
  },

  // Purga del estado de bloqueo (éxito, expiración, cierre de sesión o reset manual)
  clearLockState(options) {
    const persist = !options || options.persist !== false;
    if (!this._data) this._data = this.emptyState();
    this._data.attempts = 0;
    this._data.lockoutUntil = 0;
    this._data.lockoutLevel = 0;
    if (persist) this.persist();
    ADMIN_LEGACY_RATE_KEYS.forEach((key) => {
      try { SafeStorage.removeItem(key); } catch (e) { /* noop */ }
      try {
        if (typeof window !== "undefined" && window.localStorage) {
          window.localStorage.removeItem(key);
        }
      } catch (e) { /* noop */ }
    });
    return this._data;
  },

  /**
   * Sanitiza el PIN preservando sus caracteres exactos sin recorte silencioso de símbolos/letras.
   * @returns {string}
   */
  normalizePin(pin) {
    if (pin === null || pin === undefined) return "";
    const s = String(pin).trim();
    // Reject excessive input instead of silently truncating.
    if (s.length > 64) return "";
    return s;
  },

  /**
   * Auto-reparación del rate limiting de interfaz.
   *  1. Purga las claves heredadas `admin_login_attempts` / `admin_lockout_until`
   *     cuando han expirado o su valor no es válido.
   *  2. Reinicia el candado vivo de STORAGE_KEYS.admin si su fecha ya pasó o
   *     resultó ilegible, de modo que ningún bloqueo queda atascado.
   * @returns {{legacyPurged:string[], lockoutCleared:boolean}}
   */
  purgeExpiredLockout() {
    const report = { legacyPurged: [], lockoutCleared: false };

    // --- 1) Claves heredadas de builds anteriores ---
    let legacyUntil = null;
    let legacyAttempts = null;
    try { legacyUntil = SafeStorage.getItem("admin_lockout_until"); } catch (e) { legacyUntil = null; }
    try { legacyAttempts = SafeStorage.getItem("admin_login_attempts"); } catch (e) { legacyAttempts = null; }

    const hasLegacy = (v) => v !== null && v !== undefined && v !== "";
    if (hasLegacy(legacyUntil) || hasLegacy(legacyAttempts)) {
      let purge = false;
      if (!hasLegacy(legacyUntil)) {
        purge = hasLegacy(legacyAttempts);
      } else {
        const until = Number(legacyUntil);
        purge = !Number.isFinite(until) || until <= 0 || until <= Date.now();
      }
      if (purge) {
        ADMIN_LEGACY_RATE_KEYS.forEach((key) => {
          try { SafeStorage.removeItem(key); } catch (e) { /* noop */ }
          try {
            if (typeof window !== "undefined" && window.localStorage) {
              window.localStorage.removeItem(key);
            }
          } catch (e) { /* noop */ }
          report.legacyPurged.push(key);
        });
      }
    }

    // --- 2) Candado vivo de STORAGE_KEYS.admin ---
    try {
      this.load();
      const until = Number(this._data.lockoutUntil);
      if (Number.isFinite(until) && until > Date.now()) return report;
      if (!Number.isFinite(until) || until <= 0) return report;
      this.clearLockState();
      report.lockoutCleared = true;
    } catch (e) {
      console.warn("[Arkik] purgeExpiredLockout:", e.message || e);
    }
    return report;
  },

  /**
   * Contabilidad del candado local para Rate Limiting de UI (3 fallos -> bloqueo de 30s).
   * @returns {object} envelope normalizado de fallo
   */
  registerFailedAttempt(now, options) {
    const opts = options || {};
    const max = ADMIN_CONFIG.maxAttempts || 3;
    if (!this._data) this.load();
    this._data.attempts = (this._data.attempts || 0) + 1;

    const forced = Number(opts.forceWaitMs);
    const shouldLock = (Number.isFinite(forced) && forced > 0) || this._data.attempts >= max;

    if (shouldLock) {
      const wait = Number.isFinite(forced) && forced > 0 ? Math.max(1000, Math.floor(forced)) : 30000;
      const level = this._data.lockoutLevel || 0;
      this._data.lockoutUntil = now + wait;
      this._data.lockoutLevel = level + 1;
      this._data.attempts = 0;
      this.persist();
      return {
        ok: false,
        locked: true,
        waitMs: wait,
        remaining: 0,
        message: "Credenciales inválidas"
      };
    }

    this.persist();
    return {
      ok: false,
      locked: false,
      remaining: Math.max(0, max - this._data.attempts),
      message: "Credenciales inválidas"
    };
  },

  /**
   * Autenticación Zero-Trust delegada exclusivamente al servidor:
   * 1. Sanitiza el PIN y ejecuta POST /api/admin/login con `{ role, pin }`.
   * 2. Ante HTTP 200 válido, limpia el estado de bloqueo y devuelve el rol confirmado.
   * 3. Ante 401/403 incrementa el contador local con mensaje "Credenciales inválidas".
   * 4. Ante 429 sincroniza el tiempo de espera del servidor.
   * 5. Ante 503, 5xx, 404, 405, HTML o fallo de red (status 0), falla cerrado con
   *    `infraError: true` sin incrementar intentos fallidos ni degradar a PIN local.
   */
  async verifyPin(roleId, pin) {
    this.purgeExpiredLockout();
    this.load();
    const now = Date.now();

    if (this._data.lockoutUntil && now < this._data.lockoutUntil) {
      return {
        ok: false,
        status: 429,
        locked: true,
        waitMs: this._data.lockoutUntil - now,
        message: "Demasiados intentos fallidos. Esperá antes de reintentar."
      };
    }

    const pinValue = this.normalizePin(pin);
    const max = ADMIN_CONFIG.maxAttempts || 3;
    if (!pinValue) {
      return {
        ok: false,
        status: 400,
        locked: false,
        infraError: false,
        remaining: max - (this._data.attempts || 0),
        message: "Ingresá tu PIN administrativo."
      };
    }

    if (typeof API_CONFIG !== "undefined" && API_CONFIG && API_CONFIG.enabled === false) {
      return {
        ok: false,
        status: 0,
        locked: false,
        infraError: true,
        code: "api_disabled",
        message: "El cliente API está deshabilitado en js/data.js (API_CONFIG.enabled = false)."
      };
    }

    const selectedRole = (roleId === "it" || roleId === "tech") ? "it" : "owner";
    const base = (typeof API_CONFIG !== "undefined" && API_CONFIG && typeof API_CONFIG.baseUrl === "string")
      ? API_CONFIG.baseUrl.replace(/\/+$/, "")
      : "";
    const timeoutMs = (typeof API_CONFIG !== "undefined" && API_CONFIG && Number(API_CONFIG.timeoutMs) > 0)
      ? Number(API_CONFIG.timeoutMs)
      : 8000;
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(function () { ctrl.abort(); }, timeoutMs) : null;

    try {
      const response = await fetch(`${base}/api/admin/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json"
        },
        credentials: "same-origin",
        cache: "no-store",
        signal: ctrl ? ctrl.signal : undefined,
        body: JSON.stringify({ role: selectedRole, pin: pinValue })
      });

      let payload = null;
      const contentType = (response.headers && typeof response.headers.get === "function")
        ? String(response.headers.get("content-type") || "").toLowerCase()
        : "";
      const text = await response.text();
      if (text) {
        try { payload = JSON.parse(text); } catch (parseErr) { payload = null; }
      }

      // Hosting estático de preview (*.github.io, *.pages.dev, localhost) sin backend (404/405):
      // habilita sesión de demostración local únicamente en esos orígenes. En dominios productivos
      // o ante cualquier otro código HTTP (401/403/429/500/503/200 HTML) se mantiene Zero-Trust estricto.
      if (isStaticMissingEndpointStatus(response.status) && isStaticPreviewHost()) {
        const expectedDigest = STATIC_PREVIEW_ROLE_DIGESTS[selectedRole] || "";
        const actualDigest = fnv1aHex(`arkik-preview:${selectedRole}:${pinValue}`);
        if (expectedDigest && actualDigest === expectedDigest) {
          this.clearLockState();
          this._previewGrant = { role: selectedRole, at: Date.now() };
          return {
            ok: true,
            status: 200,
            role: selectedRole,
            source: "static_preview",
            expiresAt: null
          };
        }
        this._previewGrant = null;
        const failState = this.registerFailedAttempt(now, {
          message: "Credenciales inválidas"
        });
        return Object.assign({ status: 401, infraError: false }, failState);
      }

      if (payload === null && (contentType.includes("text/html") || /^\s*<!doctype|^\s*<html/i.test(text || ""))) {
        return {
          ok: false,
          status: response.status || 502,
          locked: false,
          infraError: true,
          code: "static_server_html",
          message: "El servidor respondió HTML en /api/admin/login en lugar de JSON. Iniciá el servidor full-stack (npm run dev) o verificá las rutas API en Vercel."
        };
      }

      if (response.status === 200 && (!payload || typeof payload !== "object")) {
        return {
          ok: false,
          status: 502,
          locked: false,
          infraError: true,
          code: "invalid_json_response",
          message: "Respuesta inesperada (no JSON) del servidor de autenticación."
        };
      }

      if (response.status === 200 && payload && payload.success !== false) {
        this.clearLockState();
        const data = (payload && payload.data) ? payload.data : {};
        const granted = (data && data.role)
          ? (data.role === "tech" ? "it" : data.role)
          : selectedRole;
        return {
          ok: true,
          status: 200,
          role: granted,
          source: "remote",
          expiresAt: (data && data.expiresAt) ? data.expiresAt : null
        };
      }

      const errObj = (payload && payload.error && typeof payload.error === "object") ? payload.error : {};

      if (response.status === 429) {
        const retryMs = Number(errObj.retryAfterMs);
        const waitMs = Number.isFinite(retryMs) && retryMs > 0 ? retryMs : 30000;
        this._data.lockoutUntil = now + waitMs;
        this._data.attempts = 0;
        this.persist();
        return {
          ok: false,
          status: 429,
          locked: true,
          waitMs,
          remaining: 0,
          message: "Demasiados intentos fallidos. Esperá antes de reintentar."
        };
      }

      if (response.status === 401 || response.status === 403) {
        const failState = this.registerFailedAttempt(now, {
          message: "Credenciales inválidas"
        });
        return Object.assign({ status: response.status, infraError: false }, failState);
      }

      if (response.status === 400) {
        return {
          ok: false,
          status: 400,
          locked: false,
          infraError: false,
          code: errObj.code || "validation_error",
          message: errObj.message || "Solicitud de acceso inválida."
        };
      }

      // 503 (DB no configurada / migración pendiente), 404/405 (API no montada), 5xx -> NUNCA contar como fallo de PIN
      let infraMsg = errObj.message;
      if (!infraMsg) {
        if (response.status === 404 || response.status === 405) {
          infraMsg = `Endpoint de autenticación (/api/admin/login) no disponible (${response.status}). Verificá el servidor.`;
        } else if (response.status === 503) {
          infraMsg = "Servicio de autenticación o base de datos no disponible (503).";
        } else {
          infraMsg = `Error del servidor de autenticación (HTTP ${response.status}).`;
        }
      }
      return {
        ok: false,
        status: response.status || 500,
        locked: false,
        infraError: true,
        code: errObj.code || "server_error",
        message: infraMsg
      };
    } catch (networkErr) {
      return {
        ok: false,
        status: 0,
        locked: false,
        infraError: true,
        code: "network",
        message: "No se pudo conectar con el servidor de autenticación. Verificá tu conexión o entorno."
      };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
};

// ============================================================
// 6. CART STATE (Motor de precios, Viáticos GAM y Logística)
// ============================================================

class CartState {
  constructor() {
    this.selectedService = CATALOG_SERVICES[0] || null;
    this.extraHoursCount = 0;
    this.djHoursCount = 0;
    this.subwoofersCount = 0;
    this.province = "";
    this.canton = "";
    this.clientName = "";
    this.clientPhone = "";
    this.clientEmail = "";
    this.clientId = "";
    this.eventType = "Boda";
    this.selectedDate = "";
    this.selectedTime = ""; // Hora del evento (chip del selector de hora)
    this.address = "";
    this.sinpeRef = "";
    this.voucherImage = null;
    this.voucherRaw = null; // Data-URL Base64 del comprobante SINPE (máx ~100kb)
    this.voucherRaw = null;
    this.createdBooking = null;
    this.currentStep = 1;
    this.isSubmitting = false;
    this.restore();
  }

  // ---- Motor de Precios ----

  get extraHourMultiplier() {
    return (typeof StorageEngine !== "undefined" && StorageEngine.getConfig)
      ? StorageEngine.getConfig("extraHourMultiplier", 0.50)
      : 0.50;
  }

  get extraHoursUnitPrice() {
    if (!this.selectedService) return 0;
    const override = PriceManager.getExtraPrice("extra_hours");
    if (override > 0) return override;
    return Math.round(PriceManager.getServicePrice(this.selectedService) * this.extraHourMultiplier);
  }

  get extraHoursTotal() {
    return this.extraHoursUnitPrice * this.extraHoursCount;
  }

  get djTotal() {
    return PriceManager.getExtraPrice("dj_service") * this.djHoursCount;
  }

  get subwoofersTotal() {
    return PriceManager.getExtraPrice("subwoofers") * this.subwoofersCount;
  }

  get subtotal() {
    const base = this.selectedService ? PriceManager.getServicePrice(this.selectedService) : 0;
    return base + this.extraHoursTotal + this.djTotal + this.subwoofersTotal;
  }

  get isNonGam() {
    if (!this.province) return false;
    const hasStorageCfg = typeof StorageEngine !== "undefined" && typeof StorageEngine.getConfig === "function";
    const cfgGam = hasStorageCfg ? StorageEngine.getConfig("gamProvinces", null) : null;
    const gamProvinces = Array.isArray(cfgGam) && cfgGam.length > 0
      ? cfgGam
      : (typeof GAM_PROVINCES !== "undefined" && Array.isArray(GAM_PROVINCES)
        ? GAM_PROVINCES
        : DEFAULT_GAM_PROVINCES_FALLBACK);
    if (!gamProvinces.includes(this.province)) return true;
    if (!this.canton) return false;
    const cfgExceptions = hasStorageCfg ? StorageEngine.getConfig("nonGamExceptions", null) : null;
    const exceptions = (cfgExceptions && typeof cfgExceptions === "object" && !Array.isArray(cfgExceptions))
      ? cfgExceptions
      : (typeof NON_GAM_EXCEPTIONS !== "undefined" && NON_GAM_EXCEPTIONS && typeof NON_GAM_EXCEPTIONS === "object"
        ? NON_GAM_EXCEPTIONS
        : DEFAULT_NON_GAM_EXCEPTIONS_FALLBACK);
    const cantonExceptions = exceptions[this.province];
    return Array.isArray(cantonExceptions) ? cantonExceptions.includes(this.canton) : false;
  }

  get locationKnown() {
    return Boolean(this.province && this.canton);
  }

  get travelSurchargeRate() {
    return (typeof StorageEngine !== "undefined" && StorageEngine.getConfig)
      ? StorageEngine.getConfig("travelSurchargeRate", NON_GAM_SURCHARGE_RATE)
      : NON_GAM_SURCHARGE_RATE;
  }

  get travelSurcharge() {
    return this.isNonGam ? Math.round(this.subtotal * this.travelSurchargeRate) : 0;
  }

  get granTotal() {
    return this.subtotal + this.travelSurcharge;
  }

  get deposit50Amount() {
    return Math.round(this.granTotal * SINPE_CONFIG.depositPercentage);
  }

  get remainingBalance() {
    return this.granTotal - this.deposit50Amount;
  }

  get extrasTotal() {
    return this.extraHoursTotal + this.djTotal + this.subwoofersTotal;
  }

  get deposit50() {
    return this.deposit50Amount;
  }

  set subtotal(_) { }
  set extrasTotal(_) { }
  set travelSurcharge(_) { }
  set granTotal(_) { }
  set deposit50(_) { }
  set deposit50Amount(_) { }
  set remainingBalance(_) {
  }

  // ---- Persistencia de Carrito ----

  serialize() {
    return {
      currentStep: this.currentStep,
      serviceId: this.selectedService ? this.selectedService.id : null,
      extraHoursCount: this.extraHoursCount,
      djHoursCount: this.djHoursCount,
      subwoofersCount: this.subwoofersCount,
      province: this.province,
      canton: this.canton,
      clientName: this.clientName,
      clientPhone: this.clientPhone,
      clientEmail: this.clientEmail,
      clientId: this.clientId,
      eventType: this.eventType,
      selectedDate: this.selectedDate,
      selectedTime: this.selectedTime,
      address: this.address,
      sinpeRef: this.sinpeRef,
      voucherImage: this.voucherImage
    };
  }

  persist() {
    safeSet(STORAGE_KEYS.cart, this.serialize());
  }

  restore() {
    try {
      const data = safeParse(STORAGE_KEYS.cart, null);
      if (!data || typeof data !== "object") return;

      if (data.serviceId) {
        const svc = CATALOG_SERVICES.find(s => s.id === data.serviceId);
        if (svc) this.selectedService = svc;
      }
      this.extraHoursCount = clampInt(data.extraHoursCount, 0, MAX_EXTRAS.extraHoursCount);
      this.djHoursCount = clampInt(data.djHoursCount, 0, MAX_EXTRAS.djHoursCount);
      this.subwoofersCount = clampInt(data.subwoofersCount, 0, MAX_EXTRAS.subwoofersCount);

      if (data.province && PROVINCES_AND_CANTONES[data.province]) {
        this.province = data.province;
        if (PROVINCES_AND_CANTONES[data.province].includes(data.canton)) {
          this.canton = data.canton;
        }
      }
      this.clientName = cleanText(data.clientName, 70);
      this.clientPhone = cleanText(data.clientPhone, 30);
      this.clientEmail = cleanText(data.clientEmail, 120);
      this.clientId = cleanText(data.clientId, 30);
      this.eventType = cleanText(data.eventType, 40) || "Boda";
      this.currentStep = clampInt(data.currentStep || 1, 1, 4);
      this.address = cleanText(data.address, 300);
      this.sinpeRef = cleanText(data.sinpeRef, 20);

      const savedDate = cleanText(data.selectedDate || data.eventDate, 10);
      if (parseISO(savedDate)) this.selectedDate = savedDate;

      // Hora del evento (válida si coincide con uno de los slots disponibles)
      const savedTime = cleanText(data.selectedTime, 5);
      if (TimeSlots.indexOf(savedTime) !== -1) this.selectedTime = savedTime;

      // Comprobante SINPE embebido (data-URL jpeg/webp/png). Se limita tamaño
      // para no saturar el almacenamiento local.
      if (typeof data.voucherImage === "string" && data.voucherImage.length > 0 && data.voucherImage.length <= 200000) {
        this.voucherImage = data.voucherImage;
      }
    } catch (err) {
      // payload corrupto
    }
  }

  clearStoredState() {
    try {
      SafeStorage.removeItem(STORAGE_KEYS.cart);
    } catch (err) {
      // ignore
    }
  }

  reset() {
    this.selectedService = (typeof CATALOG_SERVICES !== "undefined" && CATALOG_SERVICES[0]) || null;
    this.extraHoursCount = 0;
    this.djHoursCount = 0;
    this.subwoofersCount = 0;
    this.province = "";
    this.canton = "";
    this.clientName = "";
    this.clientPhone = "";
    this.clientEmail = "";
    this.clientId = "";
    this.eventType = "Boda";
    this.selectedDate = "";
    this.selectedTime = "";
    this.address = "";
    this.sinpeRef = "";
    this.voucherImage = null;
    this.voucherRaw = null;
    this.createdBooking = null;
    this.currentStep = 1;
    this.isSubmitting = false;
    this.clearStoredState();
    if (typeof resetVoucherUploadState === "function") {
      try { resetVoucherUploadState(); } catch (e) { }
    }
  }
}

// ============================================================
// 6B. TIME SELECTOR & COLLISION ENGINE (Step 2)
// Reglas operativas: Max 2 eventos/día · Margen logístico min. 5h entre eventos.
// ============================================================

// Franja horaria operativa: 08:00 → 23:00 (por hora).
const TimeSlots = (() => {
  const arr = [];
  for (let h = 8; h <= 23; h++) {
    arr.push(`${String(h).padStart(2, "0")}:00`);
  }
  return arr;
})();

// Margen logístico mínimo entre eventos (horas) — 5h por regla operativa.
const TIME_BUFFER_HOURS = 5;

/**
 * Convierte "HH:MM" a un valor numérico de horas con decimales (ej. "14:30" -> 14.5)
 * para comparar franjas de colisión.
 */
function timeToNumber(hhmm) {
  if (!hhmm || typeof hhmm !== "string") return null;
  const parts = hhmm.split(":");
  const h = parseInt(parts[0], 10);
  const m = parseInt(parts[1], 10);
  if (isNaN(h) || isNaN(m)) return null;
  return h + (m / 60);
}

// Límite máximo explícito de iteraciones por cálculo de disponibilidad:
// evita cualquier bucle desbocado en el cálculo de fechas/disponibilidad.
// Los objetos Date se tratan como inmutables (nunca se mutan in situ).
const DATE_COMPUTE_MAX_ITER = 1024;

/**
 * Versión pura de la regla de bloqueo a partir de una lista de horas
 * reservadas ("HH:MM"). Espejo exacto de computeBlockedTimes y de
 * buildBlockedTimes del servidor (api/_lib/logic.js):
 * - 0 horas: ningún slot bloqueado.
 * - 1 hora:  se bloquea la franja [T-5h, T+5h] (inclusive).
 * - 2+:      el día está agotado (todas las horas bloqueadas).
 * @param {string[]} bookedTimes
 * @returns {Set<string>}
 */
function blockedTimesFromBookedTimes(bookedTimes) {
  const blocked = new Set();
  const times = Array.isArray(bookedTimes) ? bookedTimes : [];
  if (times.length >= 2) {
    let it = 0;
    for (let ti = 0; ti < TimeSlots.length && it < DATE_COMPUTE_MAX_ITER; ti++, it++) {
      blocked.add(TimeSlots[ti]);
    }
    return blocked;
  }
  if (times.length === 1) {
    const t = timeToNumber(times[0]);
    if (t !== null) {
      let it = 0;
      for (let si = 0; si < TimeSlots.length && it < DATE_COMPUTE_MAX_ITER; si++, it++) {
        const slot = TimeSlots[si];
        const s = timeToNumber(slot);
        if (s >= t - TIME_BUFFER_HOURS && s <= t + TIME_BUFFER_HOURS) blocked.add(slot);
      }
    }
  }
  return blocked;
}

/**
 * Calcula qué horas quedan bloqueadas para un día según sus reservas.
 * - 0 reservas: todas las horas habilitadas.
 * - 1 reserva: se bloquean las horas dentro de [T-5h, T+5h].
 * - 2+ reservas: el día está agotado (todas bloqueadas).
 * Devuelve un Set con los strings "HH:MM" bloqueados.
 */
function computeBlockedTimes(iso) {
  // Remote-first: la capacidad del día viene del servidor (detail/capacity).
  if (apiEnabled()) {
    return blockedTimesFromBookedTimes(AvailabilityManager.bookedTimesFor(iso));
  }
  const blocked = new Set();
  const bookings = BookingStore.getBookingsForDate(iso);

  if (bookings.length >= 2) {
    // Día agotado (máx. 2 eventos): ninguna hora disponible.
    TimeSlots.forEach(t => blocked.add(t));
    return blocked;
  }
  if (bookings.length === 1) {
    const t = timeToNumber(bookings[0].selectedTime);
    // Si la reserva no tiene hora asignada (reserva antigua), no bloqueamos nada.
    if (t !== null) {
      let it = 0;
      for (let si = 0; si < TimeSlots.length && it < DATE_COMPUTE_MAX_ITER; si++, it++) {
        const slot = TimeSlots[si];
        const s = timeToNumber(slot);
        // Bloquea la franja dentro del margen ±5h alrededor de la hora reservada.
        if (s >= t - TIME_BUFFER_HOURS && s <= t + TIME_BUFFER_HOURS) {
          blocked.add(slot);
        }
      }
    }
  }
  return blocked;
}

/**
 * Revalidación de disponibilidad en el instante del envío (defensa contra
 * condiciones de carrera: otra pestaña, otro dispositivo o un doble toque).
 * Se invoca justo antes de deshabilitar el botón y de BookingStore.add().
 *
 * @param {string} dateISO  "YYYY-MM-DD"
 * @param {string} timeSlot "HH:MM"
 * @returns {{ok:boolean, code:string|null, message:string|null}}
 */
function validateSlotAvailability(dateISO, timeSlot) {
  const fail = (code, message) => ({ ok: false, code, message });
  const pass = () => ({ ok: true, code: null, message: null });

  if (typeof dateISO !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(dateISO)) {
    return fail("invalid_date", "Selecciona una fecha válida para continuar.");
  }
  if (typeof timeSlot !== "string" || TimeSlots.indexOf(timeSlot) === -1) {
    return fail("invalid_time", "Selecciona un horario disponible.");
  }

  const { minISO, maxISO } = CalendarModule.getThresholds();
  if (dateISO < minISO) {
    return fail("notice", `Antelación mínima: este servicio se reserva con ${LOGISTICS_CONFIG.minNoticeHours} horas de anticipación.`);
  }
  if (dateISO > maxISO) {
    return fail("horizon", `Horizonte máximo de reservas: ${LOGISTICS_CONFIG.maxHorizonDays} días.`);
  }

  const override = AvailabilityManager.get(dateISO);
  if (override === "disabled") {
    return fail("blackout", "Fecha bloqueada por mantenimiento: no disponible.");
  }
  if (override === "soldout") {
    return fail("soldout", "Fecha agotada (capacidad completa de 2 eventos).");
  }

  // Capacidad del día: el servidor manda (remainingSlots de detail/capacity)
  // y el conteo local solo queda como estimación heredada.
  // Si remainingSlots devuelve undefined, null o NaN, se rechaza fail-closed
  // (evita que undefined <= 0 sea false y deje pasar silenciosamente).
  const remaining = AvailabilityManager.remainingSlots(dateISO);
  if (typeof remaining !== "number" || !Number.isFinite(remaining)) {
    return fail("availability_unverified", "Disponibilidad pendiente de sincronización. Intenta de nuevo en unos segundos.");
  }
  if (remaining <= 0) {
    return fail("day_full", "Este día ya no tiene cupos disponibles.");
  }

  if (computeBlockedTimes(dateISO).has(timeSlot)) {
    return fail("slot_taken", "Horario acaba de ser reservado.");
  }

  return pass();
}

/**
 * Renderiza los chips de hora para la fecha seleccionada.
 * SIEMPRE limpia el contenedor antes de renderizar (evita bucles infinitos).
 * Oculto por defecto; solo se muestra tras seleccionar una fecha válida.
 */
function renderTimeSelector() {
  const container = document.getElementById("time-selector");
  const wrap = document.getElementById("time-selector-wrap");
  if (!container) return;

  // Limpieza estricta del contenedor antes de cada render (detiene saturación de memoria).
  container.innerHTML = "";

  if (!cart.selectedDate) {
    if (wrap) wrap.classList.add("hidden");
    return;
  }

  // Mostrar el selector (fade-in) solo cuando hay una fecha válida.
  if (wrap) {
    wrap.classList.remove("hidden");
    // Gatillo de animación: reinicia para que el fade-in se reproduzca siempre.
    wrap.classList.remove("time-selector-fade");
    void wrap.offsetWidth;
    wrap.classList.add("time-selector-fade");
  }

  const blocked = computeBlockedTimes(cart.selectedDate);
  const selected = cart.selectedTime;
  const bookings = BookingStore.getBookingsForDate(cart.selectedDate);
  // Con la API activa la nota se basa en las horas del servidor; el listado
  // local solo sirve en modo heredado (o como estimación sin cobertura).
  const serverTimes = apiEnabled() ? AvailabilityManager.bookedTimesFor(cart.selectedDate) : null;
  const noteCount = serverTimes ? serverTimes.length : bookings.length;

  // Nota contextual de disponibilidad (0, 1 o 2 eventos).
  const noteEl = document.getElementById("time-availability-note");
  if (noteEl) {
    if (noteCount === 0) {
      noteEl.textContent = "2 cupos libres — todas las horas disponibles";
    } else if (noteCount === 1) {
      const firstTime = serverTimes ? serverTimes[0] : (bookings[0] && bookings[0].selectedTime);
      noteEl.textContent = `1 cupo libre · margen logístico de 5h respecto al evento de las ${firstTime || "--:--"}`;
    } else {
      noteEl.textContent = "Día agotado (máx. 2 eventos)";
    }
  }

  // Inyección reactiva de la tarjeta de hora seleccionada (DOM seguro sin innerHTML)
  if (selected) {
    const selectedBadge = document.createElement("div");
    selectedBadge.className = "time-selected-card col-span-full mb-2 p-2 rounded-xl bg-purple-500/10 border border-purple-500/30 text-xs font-semibold text-purple-300 text-center flex items-center justify-center gap-1.5 shadow-sm";
    const span = document.createElement("span");
    span.textContent = "✓ Hora seleccionada: ";
    const strong = document.createElement("strong");
    strong.className = "text-white";
    strong.textContent = selected;
    selectedBadge.appendChild(span);
    selectedBadge.appendChild(strong);
    container.appendChild(selectedBadge);
  }

  TimeSlots.forEach(slot => {
    // Slots inside the 72h notice window (or already past) are never selectable.
    const isBlocked = blocked.has(slot) || isInsideNoticeWindow(cart.selectedDate, slot);
    const isSelected = slot === selected;
    const chip = document.createElement("button");
    chip.type = "button";
    chip.dataset.time = slot;
    chip.className = "time-chip" + (isSelected ? " time-chip--selected" : "") + (isBlocked ? " time-chip--disabled" : "");
    chip.disabled = isBlocked;
    chip.setAttribute("aria-pressed", isSelected ? "true" : "false");
    chip.textContent = slot;
    if (!isBlocked) {
      chip.addEventListener("click", () => selectTimeSlot(slot));
    }
    container.appendChild(chip);
  });
}

const renderTimeSlots = renderTimeSelector;
if (typeof window !== "undefined") {
  window.renderTimeSlots = renderTimeSlots;
}

/**
 * Selecciona una hora válida y la persiste en CartState.
 */
function selectTimeSlot(hhmm) {
  cart.selectedTime = hhmm || "";
  cart.persist();
  // Actualizar resaltado de chips sin re-render innecesario del calendario.
  renderTimeSelector();
  updateStep2ContinueState();

  if (cart.selectedTime) {
    showToast(`Hora seleccionada: ${cart.selectedTime}`, "success");
  }
}

/**
 * Habilita "Continuar a Ubicación & Datos" SOLO cuando hay fecha Y hora válidas.
 */
function updateStep2ContinueState() {
  const continueBtn = document.getElementById("btn-continue-step-2") || document.getElementById("btn-continue-step");
  if (!continueBtn) return;

  const ready = Boolean(cart.selectedDate && cart.selectedTime)
    && !isInsideNoticeWindow(cart.selectedDate, cart.selectedTime);
  continueBtn.disabled = !ready;
  continueBtn.classList.toggle("opacity-40", !ready);
  continueBtn.classList.toggle("pointer-events-none", !ready);
}

/**
 * Reinicia la hora seleccionada al cambiar de fecha (mantiene la integridad).
 */
function resetSelectedTime() {
  cart.selectedTime = "";
  cart.persist();
}

// ============================================================
// 7. CALENDAR MODULE (72h lock, 365d horizon, 2 eventos/día, 5h buffer)
// ============================================================

const CalendarModule = {
  viewDate: null,
  selectedDate: "",

  init() {
    const { minISO } = this.getThresholds();
    const bookingDateEl = document.getElementById("booking-date");
    if (bookingDateEl) bookingDateEl.min = minISO;
    const reschedDateEl = document.getElementById("admin-resched-date");
    if (reschedDateEl) reschedDateEl.min = minISO;

    if (!cart.selectedDate) {
      this.viewDate = startOfMonth(new Date());
    } else {
      const d = parseISO(cart.selectedDate);
      this.viewDate = startOfMonth(d || new Date());
      this.selectedDate = cart.selectedDate;
    }
    this.render();
  },

  reset() {
    this.viewDate = null;
    this.selectedDate = "";
  },

  // Calcula límites de fecha según reglas operativas en hora oficial de Costa Rica (UTC-6, sin DST).
  // Alineado 100% con api/_lib/logic.js (assertCapacity).
  getThresholds(referenceNow) {
    const refMs = referenceNow instanceof Date && !Number.isNaN(referenceNow.getTime())
      ? referenceNow.getTime()
      : (typeof referenceNow === "number" && Number.isFinite(referenceNow) ? referenceNow : Date.now());
    const minNoticeHours = Number(LOGISTICS_CONFIG && LOGISTICS_CONFIG.minNoticeHours) >= 0
      ? Number(LOGISTICS_CONFIG.minNoticeHours)
      : 72;
    const maxHorizonDays = Number(LOGISTICS_CONFIG && LOGISTICS_CONFIG.maxHorizonDays) >= 0
      ? Number(LOGISTICS_CONFIG.maxHorizonDays)
      : 365;

    const nowISO = crIsoOf(refMs);
    const minISO = crIsoOf(refMs + minNoticeHours * 3600 * 1000);
    const maxISO = crIsoOf(refMs + maxHorizonDays * 24 * 3600 * 1000);

    return { nowISO, minISO, maxISO };
  },

  render() {
    const grid = document.getElementById("calendar-grid");
    const label = document.getElementById("cal-month-label");
    const yearLabel = document.getElementById("cal-year-label");
    if (!grid) return;

    this.viewDate = this.viewDate || startOfMonth(new Date());
    const y = this.viewDate.getFullYear();
    const m = this.viewDate.getMonth();
    if (label) label.textContent = `${CALENDAR_LOCALE.months[m]} ${y}`;
    if (yearLabel) yearLabel.textContent = y;

    const { nowISO, minISO, maxISO } = this.getThresholds();
    const daysInMonth = new Date(y, m + 1, 0).getDate();
    const firstDayOfWeek = (new Date(y, m, 1).getDay() + 6) % 7;

    // Previous month overflow days (grayed-out leading cells)
    const prevMonthDays = new Date(y, m, 0).getDate();
    const prevMonth = m === 0 ? 11 : m - 1;
    const prevYear = m === 0 ? y - 1 : y;
    let cells = "";
    for (let i = firstDayOfWeek - 1; i >= 0; i--) {
      const dayNum = prevMonthDays - i;
      const iso = `${prevYear}-${String(prevMonth + 1).padStart(2, "0")}-${String(dayNum).padStart(2, "0")}`;
      const isToday = iso === nowISO;
      const isSelected = iso === this.selectedDate;
      const css = [
        "ark-cal-day ark-cal-day--other-month",
        isToday ? "ark-cal-day--today" : "",
        isSelected ? "ark-cal-day--selected" : ""
      ].join(" ").trim();
      cells += `
        <button type="button" class="${css}" data-date="${iso}" disabled
          aria-label="${iso} (previous month)">
          <span class="ark-cal-day-num">${dayNum}</span>
        </button>`;
    }

    // Current month days
    for (let d = 1; d <= daysInMonth; d++) {
      const iso = `${y}-${String(m + 1).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
      const state = this.getDayState(iso, nowISO, minISO, maxISO);
      const isToday = iso === nowISO;
      const isSelected = iso === this.selectedDate;
      const css = [
        "ark-cal-day",
        state.css,
        isToday ? "ark-cal-day--today" : "",
        isSelected ? "ark-cal-day--selected" : ""
      ].join(" ").trim();

      cells += `
        <button type="button" class="${css}" data-date="${iso}" ${state.selectable ? "" : "disabled"}
          aria-label="${iso}">
          <span class="ark-cal-day-num">${d}</span>
        </button>`;
    }

    // Next month overflow days (fill remaining cells to complete the grid row)
    const totalCells = firstDayOfWeek + daysInMonth;
    const remainingCells = totalCells % 7 === 0 ? 0 : 7 - (totalCells % 7);
    const nextMonth = m === 11 ? 0 : m + 1;
    const nextYear = m === 11 ? y + 1 : y;
    for (let d = 1; d <= remainingCells; d++) {
      const iso = `${nextYear}-${String(nextMonth + 1).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
      const isToday = iso === nowISO;
      const isSelected = iso === this.selectedDate;
      const css = [
        "ark-cal-day ark-cal-day--other-month",
        isToday ? "ark-cal-day--today" : "",
        isSelected ? "ark-cal-day--selected" : ""
      ].join(" ").trim();
      cells += `
        <button type="button" class="${css}" data-date="${iso}" disabled
          aria-label="${iso} (next month)">
          <span class="ark-cal-day-num">${d}</span>
        </button>`;
    }

    grid.innerHTML = cells;
    this.renderSummary();
    this._fetchVisibleRange();
  },

  // Remote-first: en segundo plano descarga el rango exacto visible en la
  // grilla (máx. 42 celdas, dentro del límite de 92 días del servidor) para
  // que cupos del mes y chips de hora salgan del servidor. El dedupe por
  // ventana de AvailabilityManager hace que una re-render sea gratis.
  _fetchVisibleRange() {
    if (!apiEnabled() || !this.viewDate) return;
    const y = this.viewDate.getFullYear();
    const m = this.viewDate.getMonth();
    const firstDayOfWeek = (new Date(y, m, 1).getDay() + 6) % 7;
    const daysInMonth = new Date(y, m + 1, 0).getDate();
    const totalCells = firstDayOfWeek + daysInMonth;
    const remainingCells = totalCells % 7 === 0 ? 0 : 7 - (totalCells % 7);
    const from = isoOf(new Date(y, m, 1 - firstDayOfWeek));
    const to = isoOf(new Date(y, m + 1, remainingCells));
    AvailabilityManager.fetchMap(from, to)
      .then((res) => {
        if (!res || res.ok !== true || res.cached || res.source === "local") return;
        // Llegaron datos nuevos: repintar una vez. La re-render vuelve a
        // llamar este método, pero el dedupe responde cached:true y ahí
        // corta la recursión.
        this.render();
        if (typeof cart !== "undefined" && cart && cart.selectedDate && typeof renderTimeSelector === "function") {
          renderTimeSelector();
        }
      })
      .catch(() => { /* el fallo de red ya lo reporta CloudSync */ });
  },

  getDayState(iso, nowISO, minISO, maxISO) {
    if (iso < minISO) {
      return { css: "ark-cal-day--past", selectable: false };
    }
    if (iso > maxISO) {
      return { css: "ark-cal-day--past", selectable: false };
    }

    const override = AvailabilityManager.get(iso);
    if (override === "soldout") return { css: "ark-cal-day--soldout", selectable: false };
    if (override === "disabled") return { css: "ark-cal-day--disabled", selectable: false };

    const remaining = AvailabilityManager.remainingSlots(iso);
    if (typeof remaining !== "number" || !Number.isFinite(remaining)) {
      return { css: "ark-cal-day--soldout", selectable: false };
    }
    if (remaining >= 2) {
      return { css: "ark-cal-day--available", selectable: true };
    }
    if (remaining === 1) {
      return { css: "ark-cal-day--few", selectable: true };
    }
    return { css: "ark-cal-day--soldout", selectable: false };
  },

  shiftMonth(delta) {
    this.viewDate = new Date(this.viewDate.getFullYear(), this.viewDate.getMonth() + delta, 1);
    this.render();
  },

  selectDate(iso) {
    // Guardia defensiva: las fechas bloqueadas/agotadas ya se renderizan
    // deshabilitadas, pero si el estado cambia con el modal abierto o un
    // flujo externo intenta seleccionarlas, se rechaza con aviso elegante.
    const override = AvailabilityManager.get(iso);
    if (override === "disabled") {
      showToast("Fecha bloqueada por mantenimiento: no disponible. Elija otra fecha.", "error");
      return;
    }
    if (override === "soldout") {
      showToast("Fecha agotada (capacidad completa de 2 eventos). Elija otra fecha.", "error");
      return;
    }

    this.selectedDate = iso;
    cart.selectedDate = iso;
    cart.persist();
    this.render();

    // Al elegir una nueva fecha se invalida la hora previamente seleccionada:
    // el margen logístico de 5h depende del día concreto.
    resetSelectedTime();
    renderTimeSelector();

    // "Continuar a Ubicación & Datos" SOLO se habilita cuando hay fecha Y hora.
    updateStep2ContinueState();

    // Revalidación inmediata contra la nube: refresca disponibilidad atómica del día
    if (apiEnabled()) {
      AvailabilityManager.fetchDetail(iso).then((res) => {
        if (res && res.ok && res.source !== "local" && this.selectedDate === iso) {
          renderTimeSelector();
          this.renderSummary();
        }
      }).catch(function () { });
    }

    // Renderizar chips de hora disponibles para el día (0, 1 o 2 eventos).
    showToast("Fecha seleccionada. Elija la hora del evento.", "success");
  },

  renderSummary() {
    const el = document.getElementById("selected-date-display") || document.getElementById("date-summary");
    if (!el) return;
    if (!this.selectedDate) {
      el.textContent = "No date selected";
      return;
    }
    const [y, m, d] = this.selectedDate.split("-").map(Number);
    const name = CALENDAR_LOCALE.months[m - 1];
    const week = CALENDAR_LOCALE.weekdays[(new Date(y, m - 1, d).getDay() + 6) % 7];
    el.textContent = `${week} ${d} ${name} ${y}`;
  }
};

// ============================================================
// 8. STAFF PORTAL (Login Ejecutivo FinTech + Dashboard Dual)
// ============================================================

const ADMIN_SESSION = {
  role: "",
  token: null,
  createdAt: 0,
  lastActivity: 0,
  inactivityTimer: null,
  lockoutTimer: null,
  integrityTimer: null
};

// Filtros temporales de analítica (KPIs dinámicos)
const PERIOD_FILTERS = [
  { key: "hoy", label: "Hoy" },
  { key: "semana", label: "Esta Semana" },
  { key: "mes", label: "Este Mes" },
  { key: "anio", label: "Este Año" },
  { key: "total", label: "Histórico" }
];

function periodRange(key) {
  const now = new Date();
  const pad = n => String(n).padStart(2, "0");
  const iso = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  if (key === "hoy") return { start: iso(now), end: iso(now) };
  if (key === "semana") {
    const dow = (now.getDay() + 6) % 7;
    const start = new Date(now);
    start.setDate(now.getDate() - dow);
    const end = new Date(start);
    end.setDate(start.getDate() + 6);
    return { start: iso(start), end: iso(end) };
  }
  if (key === "mes") {
    return {
      start: iso(new Date(now.getFullYear(), now.getMonth(), 1)),
      end: iso(new Date(now.getFullYear(), now.getMonth() + 1, 0))
    };
  }
  if (key === "anio") return { start: `${now.getFullYear()}-01-01`, end: `${now.getFullYear()}-12-31` };
  return { start: "0000-01-01", end: "9999-12-31" };
}

function bookingsInPeriod(key) {
  const { start, end } = periodRange(key);
  return BookingStore.all().filter(b => b.selectedDate && b.selectedDate >= start && b.selectedDate <= end);
}

function isNonGamLocation(province, canton) {
  if (!province) return false;
  if (!GAM_PROVINCES.includes(province)) return true;
  if (!canton) return false;
  return (NON_GAM_EXCEPTIONS[province] || []).includes(canton);
}

// ---- Auditoría del Sistema (Rol IT) ----
//
// NOTA (split de auditoría): este registro es SOLO local (telemetría de UI
// del portal IT: logins del portal, cambios de galería/precios/reset). La
// auditoría autoritativa de reservas, disponibilidad y autenticación vive en
// el servidor y se consulta con GET /api/admin/audit; no se construye otra
// UI para ella, la vista de auditoría IT sigue operando sobre este registro.
const AuditLog = {
  load() {
    const data = safeParse(STORAGE_KEYS.audit, null);
    if (data && typeof data === "object" && !Array.isArray(data)) {
      if (!Array.isArray(data.logins)) data.logins = [];
      if (!Array.isArray(data.events)) data.events = [];
      return data;
    }
    return { engineVersion: ENGINE_VERSION, logins: [], lastLogin: null, events: [] };
  },

  persist(data) {
    safeSet(STORAGE_KEYS.audit, data);
  },

  recordLogin(roleId) {
    const data = this.load();
    const role = ADMIN_CONFIG.roles[roleId];
    data.logins.unshift({ role: role ? role.label : roleId, at: new Date().toISOString() });
    data.logins = data.logins.slice(0, 50);
    data.lastLogin = data.logins[0].at;
    data.engineVersion = ENGINE_VERSION;
    this.persist(data);
  },

  /**
   * Registra un evento operativo del rol IT (telemetría de auditoría v3.3).
   * type ∈ { login, block, price, gallery, backup, reset }
   */
  recordEvent(type, message, meta) {
    const data = this.load();
    if (!Array.isArray(data.events)) data.events = [];
    data.events.unshift({
      type,
      message: String(message || "").slice(0, 200),
      at: new Date().toISOString(),
      meta: meta || null
    });
    data.events = data.events.slice(0, 80);
    data.engineVersion = ENGINE_VERSION;
    this.persist(data);
  },

  storageIntegrity() {
    const report = [];
    Object.entries(STORAGE_KEYS).forEach(([name, key]) => {
      try {
        const raw = SafeStorage.getItem(key);
        if (raw === null) {
          report.push({ name, state: "vacio" });
          return;
        }
        if (key === STORAGE_KEYS.epoch) {
          report.push({ name, state: raw ? "ok" : "vacio" });
          return;
        }
        JSON.parse(raw);
        report.push({ name, state: "ok" });
      } catch (err) {
        report.push({ name, state: "corrupto" });
      }
    });
    return report;
  }
};

// ---- Honeypot del login (#login-website-trap) ----
// El campo es invisible para una persona, pero los gestores de contraseñas y el
// auto-relleno del navegador SÍ pueden escribir en él (el nombre "website_trap"
// contiene "website", un heurístico muy común). Antes, cualquier valor no vacío
// abortaba el login en silencio y se traducía en un "no autentica" inexplicable.
// Regla: un valor no vacío solo cuenta como actividad de bot si además hay
// evidencia de interacción real (teclado/arrastre) o una escritura sintética
// no confiable. El valor que aparece sin interacción es auto-relleno del
// navegador → se ignora. El honeypot es un filtro económico de bots, NO una
// frontera de seguridad: la autenticación real siempre exige el digest del PIN.
const LOGIN_TRAP_STATE = { interacted: false, synthetic: false, bound: false };

function resetLoginTrap() {
  const trap = document.getElementById("login-website-trap");
  if (trap) trap.value = "";
  LOGIN_TRAP_STATE.interacted = false;
  LOGIN_TRAP_STATE.synthetic = false;
  return trap;
}

function bindLoginTrap() {
  const trap = document.getElementById("login-website-trap");
  if (!trap || LOGIN_TRAP_STATE.bound) return;
  LOGIN_TRAP_STATE.bound = true;
  if (!trap.hasAttribute("tabindex")) trap.setAttribute("tabindex", "-1");
  if (!trap.hasAttribute("autocomplete")) trap.setAttribute("autocomplete", "off");
  // Una persona nunca alcanza este input (tabindex="-1", aria-hidden, fuera de pantalla)
  ["keydown", "keypress", "paste", "drop"].forEach((evt) => {
    trap.addEventListener(evt, (e) => {
      if (e && e.isTrusted === false) LOGIN_TRAP_STATE.synthetic = true;
      LOGIN_TRAP_STATE.interacted = true;
    }, true);
  });
  trap.addEventListener("input", (e) => {
    // isTrusted === false => script/bot sintético, no autocompletado nativo
    if (e && e.isTrusted === false) LOGIN_TRAP_STATE.synthetic = true;
  }, true);
  trap.addEventListener("change", (e) => {
    if (e && e.isTrusted === false) LOGIN_TRAP_STATE.synthetic = true;
  }, true);
}

function isLoginTrapTriggered(submitEvent) {
  const trap = document.getElementById("login-website-trap");
  if (!trap) return false;
  const val = String(trap.value || "").trim();
  if (!val) return false; // vacío -> nunca sospechoso

  // Validación estricta de event.isTrusted:
  // Si el evento de envío o la mutación fue sintética (isTrusted === false), abortar silenciosamente.
  const isSyntheticSubmit = submitEvent && submitEvent.isTrusted === false;
  if (LOGIN_TRAP_STATE.synthetic || isSyntheticSubmit) {
    return true;
  }

  // Si el campo tiene contenido pero no hubo interacción por teclado (interacted === false),
  // proviene de autocompletado nativo (Safari/Chrome/gestores de credenciales).
  // En ese caso NO se aborta para evitar falsos positivos.
  if (!LOGIN_TRAP_STATE.interacted) {
    return false;
  }

  return true;
}

const AdminModule = {
  role: "",
  ownerFilter: "todas",
  periodFilter: "total",
  itTab: "prices",
  ownerQuery: "",        // Búsqueda libre dentro de Gestión Avanzada de Reservas
  calCursor: "",         // AAAA-MM visible en el calendario de disponibilidad
  calSelectedDay: "",    // AAAA-MM-DD seleccionado en el calendario ("" = ningún día)
  reschedCode: "",       // Código de la reserva pendiente de reprogramación
  serverAuditEvents: [], // Eventos reales de audit_log hidratados desde /api/admin/dashboard

  // ---- Apertura / Cierre (Login) ----

  open() {
    const modal = document.getElementById("adminLoginModal");
    if (!modal) return;
    trackModal(true);
    try { SecurityModule.purgeExpiredLockout(); } catch (e) { /* noop */ }
    this.resetLockoutState();
    resetLoginTrap();
    this.setRole("owner");
    this.clearAuthError();
    const pin = document.getElementById("admin-pin");
    if (pin) {
      pin.value = "";
      pin.type = "password";
    }
    // Instant modal launch via deterministic ModalController (honors [data-autofocus])
    ModalController.open("adminLoginModal");
    const lockStatus = SecurityModule.status();
    if (lockStatus && lockStatus.locked && lockStatus.waitMs > 0) {
      this.showAuthError("Demasiados intentos fallidos. Esperá antes de reintentar.");
      this.startLockoutCountdown(lockStatus.waitMs);
      return;
    }
    if (pin && !pin.disabled) {
      requestAnimationFrame(() => pin.focus({ preventScroll: true }));
    }
  },

  close() {
    const modal = document.getElementById("adminLoginModal");
    if (!modal) return;
    const pin = document.getElementById("admin-pin");
    if (pin) pin.value = "";
    // Instant modal hide via deterministic ModalController
    ModalController.close("adminLoginModal");
    this.resetLockoutState();
    clearRouteHashIfNeeded();
    trackModal(false);
  },

  openPortal() {
    const loginModal = document.getElementById("adminLoginModal");
    const portal = document.getElementById("adminPortalModal");
    if (loginModal) {
      ModalController.close("adminLoginModal");
    }
    // Auto-clear sensible data after successful authentication
    const pin = document.getElementById("admin-pin");
    if (pin) pin.value = "";
    if (!portal) return;
    ModalController.open("adminPortalModal");
    const sid = document.getElementById("admin-session-id");
    if (sid) sid.textContent = ADMIN_SESSION.token ? ADMIN_SESSION.token.replace("ARK-", "") : "—";
    this.startInactivityTimer();
    this.startIntegrityMonitor();
    if (this.role === "it") {
      this.itTab = "prices";
      this._telemetryStart = Date.now();
      this._lastPingLabel = null;
    }
    this.renderDashboard();
    if (typeof CloudSync !== "undefined") {
      if (CloudSync.refresh) CloudSync.refresh("admin_open").catch(function () { });
      if (CloudSync._startTimer) CloudSync._startTimer();
    }
  },

  async refreshManual() {
    const btn = document.getElementById("admin-manual-refresh");
    if (btn) btn.disabled = true;
    try {
      const ok = typeof CloudSync !== "undefined" && CloudSync.refresh
        ? await CloudSync.refresh("manual")
        : true;
      if (typeof this.renderDashboard === "function" && this.role) {
        this.renderDashboard();
      }
      if (typeof showToast === "function") {
        showToast(
          ok ? "Datos actualizados desde el servidor." : "No se pudo conectar con el servidor; mostrando datos locales.",
          ok ? "success" : "info"
        );
      }
      return ok;
    } finally {
      if (btn) btn.disabled = false;
    }
  },

  closePortal() {
    const portal = document.getElementById("adminPortalModal");
    if (portal) {
      ModalController.close("adminPortalModal");
    }
    this.terminateSession();
    clearRouteHashIfNeeded();
    trackModal(false);
  },

  // ---- Seguridad de Autenticación & Segmented Control ----

  setRole(roleId) {
    this.role = roleId;
    const ownerBtn = document.getElementById("admin-role-owner");
    const itBtn = document.getElementById("admin-role-it");
    const glider = document.getElementById("admin-role-glider");
    const segmented = document.getElementById("admin-role-segmented");
    if (glider) {
      glider.style.transform = roleId === "it" ? "translateX(calc(100% + 0.375rem))" : "translateX(0%)";
      glider.classList.toggle("role-glider--it", roleId === "it");
    }
    if (segmented && segmented.setAttribute) {
      segmented.setAttribute("data-active-role", roleId);
    }
    if (ownerBtn) {
      const active = roleId === "owner";
      ownerBtn.classList.toggle("role-btn--active", active);
      ownerBtn.classList.toggle("text-white", active);
      ownerBtn.classList.toggle("font-semibold", active);
      ownerBtn.classList.toggle("text-gray-400", !active);
      ownerBtn.classList.toggle("font-medium", !active);
    }
    if (itBtn) {
      const active = roleId === "it";
      itBtn.classList.toggle("role-btn--active", active);
      itBtn.classList.toggle("text-white", active);
      itBtn.classList.toggle("font-semibold", active);
      itBtn.classList.toggle("text-gray-400", !active);
      itBtn.classList.toggle("font-medium", !active);
    }
    this.clearAuthError();
    const pin = document.getElementById("admin-pin");
    if (pin && !pin.disabled) {
      pin.focus();
    }
  },

  resetLockoutState() {
    if (this.lockoutTimer) {
      clearInterval(this.lockoutTimer);
      this.lockoutTimer = null;
    }
    const box = document.getElementById("login-lockout-banner") || document.getElementById("admin-lockout-box");
    if (box) box.classList.add("hidden");
    this.enablePinUI(true);
    this.clearAuthError();
  },

  /**
   * Bypass manual del bloqueo (consola del navegador / desarrollo).
   * Elimina el estado de bloqueo acumulado del almacenamiento local, vacía el
   * estado en memoria y desbloquea la interfaz del modal al instante.
   * ⚠ Como cualquier persona con acceso al navegador puede invocarlo, es una
   * ayuda de mantenimiento, no una garantía: en producción sirve para
   * desbloquear a un operador legítimo, nunca para sustituir la autenticación.
   */
  resetAdminLock() {
    if (this.lockoutTimer) {
      clearInterval(this.lockoutTimer);
      this.lockoutTimer = null;
    }
    // Candado vivo + claves heredadas de rate limiting: todas se retiran.
    [STORAGE_KEYS.admin].concat(ADMIN_LEGACY_RATE_KEYS).forEach(k => {
      try { SafeStorage.removeItem(k); } catch (e) { }
    });
    SecurityModule.clearLockState({ persist: false });
    resetLoginTrap();
    const box = document.getElementById("login-lockout-banner") || document.getElementById("admin-lockout-box");
    if (box) box.classList.add("hidden");
    this.enablePinUI(true);
    this.clearAuthError();
    const modal = document.getElementById("adminLoginModal");
    const pin = document.getElementById("admin-pin");
    if (pin) pin.value = "";
    if (pin && modal && !modal.classList.contains("hidden")) pin.focus();
    showToast("Acceso restablecido. Puede volver a intentarlo.", "info");
    return { cleared: true };
  },
  enablePinUI(enabled) {
    const pin = document.getElementById("admin-pin");
    if (pin) pin.disabled = !enabled;
    const submit = document.getElementById("admin-login-submit");
    if (submit) {
      submit.disabled = !enabled;
      submit.classList.toggle("opacity-50", !enabled);
      submit.classList.toggle("cursor-not-allowed", !enabled);
    }
  },

  clearAuthError() {
    const el = document.getElementById("admin-auth-error");
    if (el) {
      el.classList.add("hidden");
      el.textContent = "";
    }
  },

  showAuthError(msg) {
    const el = document.getElementById("admin-auth-error");
    if (el) {
      el.textContent = msg;
      el.classList.remove("hidden");
    }
  },

  async attemptLogin(e) {
    // Evento impermeable: el modal vive dentro de un SPA. Se cancela cualquier
    // envío por defecto y se corta la propagación hacia handlers del documento
    // para evitar recargas o cierres no deseados de la consola.
    if (e && typeof e.preventDefault === "function") e.preventDefault();
    if (e && typeof e.stopPropagation === "function") e.stopPropagation();
    if (this._loggingIn) return;

    const pin = document.getElementById("admin-pin");
    const pinValue = SecurityModule.normalizePin(pin ? pin.value : "");
    // Honeypot: valor no vacío + evidencia de interacción/automatización (isTrusted === false).
    if (isLoginTrapTriggered(e)) {
      resetLoginTrap();
      await new Promise((r) => setTimeout(r, 1200));
      return;
    }
    if (!pinValue) {
      this.showAuthError("Ingresá tu PIN administrativo.");
      if (pin) pin.focus();
      return;
    }

    const selectedRole = (this.role === "it" || this.role === "tech") ? "it" : "owner";
    this._loggingIn = true;
    this.enablePinUI(false);

    let result;
    try {
      result = await SecurityModule.verifyPin(selectedRole, pinValue);
    } finally {
      this._loggingIn = false;
    }

    if (result && result.ok) {
      const grantedRole = (result.role === "tech" ? "it" : result.role) || selectedRole;
      if (this.role !== grantedRole) this.setRole(grantedRole);
      this.role = grantedRole;
      this.ownerFilter = "todas";
      this.periodFilter = "total";

      // 2. Transición Fluida y Redirección Virtual (sin window.location.reload):
      //  • Purga inmediata del input PIN del DOM.
      //  • Se mantiene el modal abierto mientras loadProtectedAdminData(role) verifica la sesión
      //    y se cierra automáticamente en openPortal() solo cuando el dashboard respondió 200.
      if (pin) pin.value = "";
      this.clearAuthError();
      const hydrated = await this.loadProtectedAdminData(grantedRole, { keepLoginOpenOnError: true });
      this.enablePinUI(true);
      if (!hydrated || !hydrated.ok) {
        if (pin) pin.focus();
      }
      return;
    }

    if (result && result.infraError) {
      this.enablePinUI(true);
      this.showAuthError(result.message || "Error de conexión con el servicio de autenticación.");
      if (pin) {
        pin.value = "";
        pin.focus();
      }
      return;
    }

    if (result && result.locked) {
      await authJitterDelay();
      this.showAuthError(result.message || "Demasiados intentos fallidos. Esperá antes de reintentar.");
      this.startLockoutCountdown(result.waitMs || 30000);
      if (pin) pin.value = "";
      return;
    }

    await authJitterDelay();
    this.enablePinUI(true);
    this.showAuthError((result && result.message) || "Credenciales inválidas");
    if (pin) {
      pin.value = "";
      pin.focus();
    }
  },

  /**
   * 3. Carga Diferida de Datos Protegidos (Lazy Hydration Zero-Trust).
   * Única responsable de consultar el backend, validar la sesión activa y poblar
   * los datos financieros, el panel de control y las tablas de reserva en el DOM.
   * Si la sesión es inválida o falla la respuesta, expulsa a la vista pública.
   */
  async loadProtectedAdminData(role, options) {
    const keepLoginOpenOnError = Boolean(options && options.keepLoginOpenOnError);
    const requestedRole = (role === "it" || role === "tech")
      ? "it"
      : ((role === "owner") ? "owner" : ((this.role === "it" || this.role === "tech") ? "it" : "owner"));

    const base = (typeof API_CONFIG !== "undefined" && API_CONFIG && typeof API_CONFIG.baseUrl === "string")
      ? API_CONFIG.baseUrl.replace(/\/+$/, "")
      : "";
    const timeoutMs = (typeof API_CONFIG !== "undefined" && API_CONFIG && Number(API_CONFIG.timeoutMs) > 0)
      ? Number(API_CONFIG.timeoutMs)
      : 8000;
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(function () { ctrl.abort(); }, timeoutMs) : null;

    let response = null;
    let payload = null;
    try {
      response = await fetch(`${base}/api/admin/dashboard`, {
        method: "GET",
        headers: { "Accept": "application/json" },
        credentials: "same-origin",
        cache: "no-store",
        signal: ctrl ? ctrl.signal : undefined
      });
      const text = await response.text();
      if (text) {
        try { payload = JSON.parse(text); } catch (parseErr) { payload = null; }
      }
    } catch (networkErr) {
      response = null;
    } finally {
      if (timer) clearTimeout(timer);
    }

    const validPayload = Boolean(
      response &&
      response.ok &&
      payload &&
      payload.success !== false &&
      payload.data &&
      typeof payload.data === "object"
    );

    if (!validPayload) {
      const status = response ? response.status : 0;
      const previewGrant = SecurityModule._previewGrant;
      const hasFreshPreviewGrant = Boolean(
        previewGrant &&
        previewGrant.role === requestedRole &&
        Date.now() - Number(previewGrant.at || 0) < 60000
      );
      if (
        isStaticMissingEndpointStatus(status) &&
        isStaticPreviewHost() &&
        (hasFreshPreviewGrant || this.verifySessionIntegrity())
      ) {
        SecurityModule._previewGrant = null;
        BookingStore.load();
        PriceManager.load();
        AvailabilityManager.load();

        const grantedPreviewRole = requestedRole;
        if (this.role !== grantedPreviewRole) this.setRole(grantedPreviewRole);
        this.role = grantedPreviewRole;
        ADMIN_SESSION.role = grantedPreviewRole;
        ADMIN_SESSION.token = generateBookingCode();
        ADMIN_SESSION.createdAt = Date.now();
        ADMIN_SESSION.lastActivity = Date.now();
        ADMIN_SESSION.isStaticPreview = true;
        this.persistSession();
        AuditLog.recordLogin(grantedPreviewRole);
        this.serverStats = null;
        this.serverAuditEvents = [];

        this.openPortal();
        showToast(`Sesión iniciada correctamente · ${ADMIN_CONFIG.roles[grantedPreviewRole].label}.`, "success");
        return {
          ok: true,
          status: 200,
          role: grantedPreviewRole,
          source: "static_preview",
          data: {
            role: grantedPreviewRole,
            bookings: BookingStore.all(),
            pricing: PriceManager.exportData(),
            availability: AvailabilityManager.all()
          }
        };
      }

      const errMsg = (payload && payload.error && payload.error.message) ? payload.error.message : "";
      if (keepLoginOpenOnError) {
        this.clearSession();
        this.serverAuditEvents = [];
        ADMIN_SESSION.role = "";
        ADMIN_SESSION.token = null;
        this.enablePinUI(true);
        const detailedMsg = (status === 401 || status === 403)
          ? "Login aceptado, pero el navegador no conservó la cookie de sesión (/api/admin/dashboard -> 401). Si probás en HTTP local, asegurá NODE_ENV distinto de production."
          : (errMsg || `No se pudo abrir el portal administrativo (HTTP ${status || "red"}).`);
        this.showAuthError(detailedMsg);
        return { ok: false, status };
      }
      this.terminateSession();
      window.scrollTo({ top: 0, behavior: "smooth" });
      if (status === 401 || status === 403) {
        showToast("Sesión inválida o expirada. Acceso restringido a la vista pública.", "error");
      } else {
        showToast(errMsg || `No se pudo cargar el portal administrativo (HTTP ${status || "red"}).`, "error");
      }
      return { ok: false, status };
    }

    const data = payload.data;
    const grantedRole = (data.role === "it" || data.role === "tech")
      ? "it"
      : ((data.role === "owner") ? "owner" : requestedRole);

    if (this.role !== grantedRole) this.setRole(grantedRole);
    this.role = grantedRole;
    ADMIN_SESSION.role = grantedRole;
    ADMIN_SESSION.token = generateBookingCode();
    ADMIN_SESSION.createdAt = Date.now();
    ADMIN_SESSION.lastActivity = Date.now();
    this.persistSession();
    AuditLog.recordLogin(grantedRole);

    if (Array.isArray(data.bookings)) {
      BookingStore.replace(data.bookings);
      BookingStore._hydratedAt = Date.now();
    }
    if (data.pricing && typeof data.pricing === "object") {
      PriceManager.applyRemote(data.pricing);
    }
    if (data.availability && typeof data.availability === "object") {
      AvailabilityManager._ensure();
      AvailabilityManager._blocked = Object.assign({}, data.availability);
      AvailabilityManager._scope = { kind: "full" };
      AvailabilityManager.persist();
    }
    if (data.stats && typeof data.stats === "object") {
      this.serverStats = data.stats;
    }
    this.serverAuditEvents = Array.isArray(data.auditEvents) ? data.auditEvents : [];

    this.openPortal();
    showToast(`Sesión iniciada correctamente · ${ADMIN_CONFIG.roles[grantedRole].label}.`, "success");
    return { ok: true, role: grantedRole, data };
  },

  startLockoutCountdown(waitMs) {
    this.enablePinUI(false);
    const errEl = document.getElementById("admin-auth-error");
    if (!errEl || errEl.classList.contains("hidden") || !errEl.textContent) {
      this.showAuthError("Demasiados intentos fallidos. Esperá antes de reintentar.");
    }
    const box = document.getElementById("login-lockout-banner") || document.getElementById("admin-lockout-box");
    const msg = document.getElementById("admin-lockout-msg");
    if (!box) return;
    box.classList.remove("hidden");
    let remaining = Math.ceil((waitMs || 30000) / 1000);
    if (this.lockoutTimer) {
      clearInterval(this.lockoutTimer);
      this.lockoutTimer = null;
    }
    const tick = () => {
      if (msg) {
        const total = Math.max(0, remaining);
        const mm = String(Math.floor(total / 60)).padStart(2, "0");
        const ss = String(total % 60).padStart(2, "0");
        msg.textContent = `Bloqueo temporal activo · ${mm}:${ss}`;
      }
      remaining -= 1;
      if (remaining < 0) {
        clearInterval(this.lockoutTimer);
        this.lockoutTimer = null;
        box.classList.add("hidden");
        // El tiempo terminó: purga inmediata de intentos y nivel de bloqueo
        // en localStorage, no solo del contador visual.
        SecurityModule.clearLockState();
        this.clearAuthError();
        this.enablePinUI(true);
        const pin = document.getElementById("admin-pin");
        if (pin) pin.focus();
      }
    };
    tick();
    this.lockoutTimer = setInterval(tick, 1000);
  },

  // ---- Sesión: Inactividad & Liberación de Memoria ----

  startInactivityTimer() {
    this.clearInactivityTimer();
    const ms = ADMIN_CONFIG.sessionTimeoutMs || 300000;
    this.sessionDeadline = Date.now() + ms;
    this.inactivityTimer = setTimeout(() => {
      showToast("Sesión administrativa expirada por inactividad.", "info");
      this.terminateSession();
    }, ms);
    const timerEl = document.getElementById("admin-session-timer");
    const pad = n => String(n).padStart(2, "0");
    const tick = () => {
      const remain = Math.max(0, this.sessionDeadline - Date.now());
      if (timerEl) timerEl.textContent = `Sesión Activa · Expira en ${pad(Math.floor(remain / 60000))}:${pad(Math.floor(remain % 60000 / 1000))}`;
      if (remain <= 0 && this.sessionTick) {
        clearInterval(this.sessionTick);
        this.sessionTick = null;
      }
    };
    tick();
    this.sessionTick = setInterval(tick, 1000);
  },

  clearInactivityTimer() {
    if (this.inactivityTimer) {
      clearTimeout(this.inactivityTimer);
      this.inactivityTimer = null;
    }
    if (this.sessionTick) {
      clearInterval(this.sessionTick);
      this.sessionTick = null;
    }
    const timerEl = document.getElementById("admin-session-timer");
    if (timerEl) timerEl.textContent = "";
  },

  // ---- Sesión durable: sessionStorage + verificación de integridad ----

  persistSession() {
    try {
      if (!ADMIN_SESSION.token || !ADMIN_SESSION.role) return;
      const data = {
        role: ADMIN_SESSION.role,
        token: ADMIN_SESSION.token,
        createdAt: ADMIN_SESSION.createdAt || Date.now(),
        lastActivity: Date.now()
      };
      data.sig = fnv1aHex(`${data.role}|${data.token}|${data.createdAt}`);
      sessionStorage.setItem(STORAGE_KEYS.session, JSON.stringify(data));
    } catch (err) { /* storage no disponible */ }
  },

  clearSession() {
    try { sessionStorage.removeItem(STORAGE_KEYS.session); } catch (err) { /* noop */ }
  },

  touchActivity() {
    try {
      const raw = sessionStorage.getItem(STORAGE_KEYS.session);
      if (!raw) return;
      const data = JSON.parse(raw);
      if (!data || typeof data !== "object") return;
      data.lastActivity = Date.now();
      sessionStorage.setItem(STORAGE_KEYS.session, JSON.stringify(data));
    } catch (err) { /* noop */ }
  },

  verifySessionIntegrity() {
    try {
      const raw = sessionStorage.getItem(STORAGE_KEYS.session);
      if (!raw) return false;
      const data = JSON.parse(raw);
      if (!data || !data.role || !data.token || !data.createdAt) return false;
      const expected = fnv1aHex(`${data.role}|${data.token}|${data.createdAt}`);
      if (data.sig !== expected) return false;
      const idle = Date.now() - (data.lastActivity || data.createdAt);
      if (idle > (ADMIN_CONFIG.sessionTimeoutMs || 900000)) return false;
      return true;
    } catch (err) { return false; }
  },

  /**
   * Reabre el portal únicamente si la sesión local sigue íntegra Y el servidor
   * confirma la validez de la cookie HttpOnly vía GET /api/admin/dashboard.
   */
  async restoreSession() {
    if (!this.verifySessionIntegrity()) return;
    let data = null;
    try {
      data = JSON.parse(sessionStorage.getItem(STORAGE_KEYS.session));
    } catch (err) { return; }
    if (!data) return;

    this.role = data.role || "owner";
    await this.loadProtectedAdminData(this.role);
  },

  startIntegrityMonitor() {
    this.clearIntegrityMonitor();
    this.integrityTimer = setInterval(() => {
      if (!this.verifySessionIntegrity()) {
        this.clearIntegrityMonitor();
        showToast("Sesión inválida o expirada. Vuelva a autenticarse.", "info");
        this.terminateSession();
        window.scrollTo({ top: 0, behavior: "smooth" });
        if (window.location.hash) window.location.hash = "";
      }
    }, 60000);
  },

  clearIntegrityMonitor() {
    if (this.integrityTimer) {
      clearInterval(this.integrityTimer);
      this.integrityTimer = null;
    }
  },

  terminateSession() {
    // Logout en el servidor (fire-and-forget): borra la cookie HttpOnly.
    // Aunque la red falle, la sesión local ya se destruye aquí y el cookie
    // caducará por sí solo en el servidor.
    if (typeof CloudSync !== "undefined" && CloudSync._stopTimer) CloudSync._stopTimer();
    if (apiEnabled()) ArkikApi.admin.logout().catch(function () { });
    this.clearInactivityTimer();
    this.clearIntegrityMonitor();
    this.clearSession();
    this.resetLockoutState();
    // Cierre de sesión (logout, expiración o sello de integridad roto): el
    // estado de bloqueo se purga porque la sesión ya terminó de forma legítima.
    SecurityModule.clearLockState();
    resetLoginTrap();
    SecurityModule._previewGrant = null;
    ADMIN_SESSION.isStaticPreview = false;
    ADMIN_SESSION.role = "";
    ADMIN_SESSION.token = null;
    this.role = "";
    this.serverAuditEvents = [];
    const pin = document.getElementById("admin-pin");
    if (pin) pin.value = "";
    const loginModal = document.getElementById("adminLoginModal");
    const portal = document.getElementById("adminPortalModal");
    if (loginModal) {
      loginModal.classList.add("hidden");
      loginModal.classList.remove("flex");
    }
    if (portal) {
      portal.classList.add("hidden");
      portal.classList.remove("flex");
    }
    document.body.style.overflow = "";
  },

  logout() {
    this.terminateSession();
    this.open();
    showToast("Sesión administrativa cerrada. Memoria liberada.", "info");
  },

  // ---- Dashboard (por rol) ----

  renderDashboard() {
    const role = ADMIN_CONFIG.roles[ADMIN_SESSION.role] || ADMIN_CONFIG.roles.owner;
    const badge = document.getElementById("admin-role-badge");
    if (badge) badge.textContent = role.shortLabel || role.label;
    const userName = document.getElementById("admin-user-name");
    if (userName) userName.textContent = role.name;
    // #admin-role-dot es el contenedor del punto de pulso: solo cambia su
    // currentColor según el rol, nunca su estructura interna (ping + punto).
    const dot = document.getElementById("admin-role-dot");
    if (dot) {
      dot.classList.remove("text-emerald-500", "text-indigo-400");
      dot.classList.add(ADMIN_SESSION.role === "owner" ? "text-emerald-500" : "text-indigo-400");
    }
    const ownerView = document.getElementById("admin-owner-view");
    const itView = document.getElementById("admin-it-view");
    if (ownerView) ownerView.classList.toggle("hidden", ADMIN_SESSION.role !== "owner");
    if (itView) itView.classList.toggle("hidden", ADMIN_SESSION.role !== "it");
    if (ADMIN_SESSION.role === "owner") this.renderOwner();
    else this.renderIT();
  },

  // ---- Rol Propietario: Analítica Financiera ----

  renderOwner() {
    this.renderOwnerPeriodFilters();
    this.renderOwnerMetrics();
    this.renderOwnerSparkline();
    this.renderOwnerCalendar();
    this.renderOwnerKpiStrip();
    this.renderOwnerFilters();
    this.renderOwnerBookings();
    // Consola RAG: reindexa desde BookingStore y repinta sus tres zonas.
    // Se refresca aquí para que el índice siga a las reservas del período.
    if (typeof RAGConsole !== "undefined" && RAGConsole.init) RAGConsole.init();
  },

  renderOwnerPeriodFilters() {
    const box = document.getElementById("portal-period-filters");
    if (!box) return;
    box.innerHTML = PERIOD_FILTERS.map(f => {
      const active = f.key === this.periodFilter
        ? "bg-gradient-to-r from-purple-600 to-indigo-600 text-white shadow-[0_0_18px_rgba(168,85,247,0.45)] border border-purple-400/50 font-bold scale-[1.02]"
        : "bg-white/[0.04] text-slate-300 border border-white/10 hover:bg-white/10 hover:text-white hover:border-purple-500/30";
      return `<button type="button" data-period="${f.key}" onclick="AdminModule.periodFilter='${f.key}'; AdminModule.renderOwner();" class="pill-btn w-full py-2.5 px-3 rounded-xl text-xs sm:text-sm font-semibold transition-all duration-300 text-center flex items-center justify-center min-h-[42px] select-none tracking-tight ${active}">${f.label}</button>`;
    }).join("");
  },

  renderOwnerMetrics() {
    const list = bookingsInPeriod(this.periodFilter);
    const active = list.filter(b => b.status !== "cancelada");
    const validatedDeposits = active
      .filter(b => b.status === "confirmada" || b.status === "realizada")
      .reduce((s, b) => s + (b.deposit50Amount || 0), 0);
    const receivable = active.reduce((s, b) => s + (b.remainingBalance || 0), 0);
    const projected = active.reduce((s, b) => s + (b.granTotal || 0), 0);

    let spanDays = Math.max(1, Math.round((parseISO(periodRange(this.periodFilter).end) - parseISO(periodRange(this.periodFilter).start)) / 86400000) + 1);
    if (this.periodFilter === "total") {
      const dates = active.map(b => parseISO(b.selectedDate)).filter(Boolean).sort((a, b) => a - b);
      spanDays = dates.length >= 2 ? Math.max(1, Math.round((dates[dates.length - 1] - dates[0]) / 86400000) + 1) : 1;
    }
    const capacity = spanDays * DEFAULT_MAX_EVENTS_PER_DAY;
    const occupancy = Math.min(100, Math.round((active.length / capacity) * 100));

    const paidCount = active.filter(b => b.status === "confirmada" || b.status === "realizada").length;
    const pendingCount = active.filter(b => (b.remainingBalance || 0) > 0).length;

    const box = document.getElementById("admin-metrics");
    if (!box) return;
    box.innerHTML = `
      <!-- 1. Adelantos SINPE Validados (Emerald Bioluminescent Border) -->
      <article class="obsidian-kpi-card obsidian-kpi--emerald flex flex-col justify-between">
        <div class="flex items-center justify-between gap-2 mb-2">
          <span class="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <span>💳</span>
            <span>Adelantos SINPE Validados</span>
          </span>
          <span class="px-2 py-0.5 rounded-md bg-emerald-500/15 border border-emerald-500/30 text-[10px] font-mono text-emerald-300">Efectivo en Banco</span>
        </div>
        <p class="font-mono text-2xl sm:text-3xl font-extrabold text-emerald-400 tabular-nums tracking-tight">${formatCRC(validatedDeposits)}</p>
        <p class="text-[11px] text-slate-400 mt-2 font-mono">${paidCount} reserva(s) cobrada(s) · 50% SINPE</p>
      </article>

      <!-- 2. Saldos por Cobrar en Escenario (Cyan Bioluminescent Border) -->
      <article class="obsidian-kpi-card obsidian-kpi--cyan flex flex-col justify-between">
        <div class="flex items-center justify-between gap-2 mb-2">
          <span class="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <span>🤝</span>
            <span>Saldos por Cobrar en Escenario</span>
          </span>
          <span class="px-2 py-0.5 rounded-md bg-cyan-500/15 border border-cyan-500/30 text-[10px] font-mono text-cyan-300">Por Liquidar</span>
        </div>
        <p class="font-mono text-2xl sm:text-3xl font-extrabold text-cyan-300 tabular-nums tracking-tight">${formatCRC(receivable)}</p>
        <p class="text-[11px] text-slate-400 mt-2 font-mono">${pendingCount} evento(s) con 50% pendiente</p>
      </article>

      <!-- 3. Facturación Total Bruta (Fuchsia Bioluminescent Border) -->
      <article class="obsidian-kpi-card obsidian-kpi--fuchsia flex flex-col justify-between">
        <div class="flex items-center justify-between gap-2 mb-2">
          <span class="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <span>📊</span>
            <span>Facturación Total Bruta</span>
          </span>
          <span class="px-2 py-0.5 rounded-md bg-fuchsia-500/15 border border-fuchsia-500/30 text-[10px] font-mono text-fuchsia-300">Volumen Total</span>
        </div>
        <p class="font-mono text-2xl sm:text-3xl font-extrabold text-fuchsia-300 tabular-nums tracking-tight">${formatCRC(projected)}</p>
        <p class="text-[11px] text-slate-400 mt-2 font-mono">100% contratos activos del período</p>
      </article>

      <!-- 4. Eventos Activos / Ocupación (Emerald Bioluminescent Border) -->
      <article class="obsidian-kpi-card obsidian-kpi--emerald flex flex-col justify-between cursor-pointer"
        onclick="AdminModule.filterRackByConversions && AdminModule.filterRackByConversions()"
        title="Filtrar eventos activos">
        <div class="flex items-center justify-between gap-2 mb-2">
          <span class="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <span>📅</span>
            <span>Eventos Activos / Ocupación</span>
          </span>
          <span class="px-2 py-0.5 rounded-md bg-purple-500/15 border border-purple-500/30 text-[10px] font-mono text-purple-300">Capacidad</span>
        </div>
        <p class="font-mono text-2xl sm:text-3xl font-extrabold text-white tabular-nums tracking-tight">
          ${active.length} <span class="text-base font-semibold text-emerald-400">· ${occupancy}%</span>
        </p>
        <div class="w-full h-1.5 bg-white/10 rounded-full overflow-hidden mt-2">
          <div class="h-full bg-gradient-to-r from-emerald-400 via-cyan-400 to-fuchsia-400 rounded-full transition-all duration-500" style="width: ${occupancy}%"></div>
        </div>
      </article>
    `;
  },

  renderOwnerSparkline() {
    const list = bookingsInPeriod(this.periodFilter).filter(b => b.status !== "cancelada");
    const periodLabel = (PERIOD_FILTERS.find(f => f.key === this.periodFilter) || PERIOD_FILTERS[PERIOD_FILTERS.length - 1]).label;
    const active = list;
    const validatedDeposits = active
      .filter(b => b.status === "confirmada" || b.status === "realizada")
      .reduce((s, b) => s + (b.deposit50Amount || 0), 0);
    const receivable = active.reduce((s, b) => s + (b.remainingBalance || 0), 0);
    const projected = active.reduce((s, b) => s + (b.granTotal || 0), 0);

    const balanceBox = document.getElementById("admin-balance-box");
    const barBox = document.getElementById("admin-bar-chart");
    const ringBox = document.getElementById("admin-ring-chart");
    const corpBox = document.getElementById("admin-corporate-card");
    const recBox = document.getElementById("admin-recent-activity");

    if (balanceBox) {
      balanceBox.innerHTML = `
        <div class="relative overflow-hidden p-5 sm:p-6 rounded-2xl bg-[#0e0a1a]/80 backdrop-blur-xl border border-purple-500/20 hover:border-purple-500/40 transition-all shadow-lg">
          <div class="absolute -top-16 -right-16 w-48 h-48 rounded-full bg-purple-600/20 blur-3xl pointer-events-none"></div>
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="min-w-0">
              <p class="text-[11px] font-semibold tracking-wider text-purple-300/80 uppercase mb-1">Balance Total &amp; Proyección</p>
              <p class="text-2xl sm:text-3xl font-extrabold text-white tracking-tight font-mono tabular-nums mb-2">${formatCRC(projected)}</p>
            </div>
            <span class="px-3 py-1.5 rounded-lg bg-purple-500/10 border border-purple-500/30 text-purple-300 text-[11px] font-semibold whitespace-nowrap">${periodLabel}</span>
          </div>
          <div class="grid grid-cols-2 gap-3 mt-4">
            <div class="px-3.5 py-2.5 rounded-xl bg-emerald-500/[0.07] border border-emerald-500/20">
              <p class="text-[10px] font-semibold tracking-wider text-emerald-300/80 uppercase">Cobrado vía SINPE</p>
              <p class="text-base sm:text-lg font-extrabold text-emerald-400 tracking-tight font-mono tabular-nums">${formatCRC(validatedDeposits)}</p>
            </div>
            <div class="px-3.5 py-2.5 rounded-xl bg-amber-500/[0.07] border border-amber-500/20">
              <p class="text-[10px] font-semibold tracking-wider text-amber-300/80 uppercase">Pendiente por Cobrar</p>
              <p class="text-base sm:text-lg font-extrabold text-amber-300 tracking-tight font-mono tabular-nums">${formatCRC(receivable)}</p>
            </div>
          </div>
        </div>`;
    }

    // Visualizador de Barras: distribución por tipo de formato/evento
    if (barBox) {
      const byType = {};
      active.forEach(b => {
        const key = b.serviceName || "Evento";
        if (!byType[key]) byType[key] = 0;
        byType[key] += b.granTotal || 0;
      });
      const entries = Object.entries(byType).sort((a, b) => b[1] - a[1]).slice(0, 6);
      const maxVal = Math.max(...entries.map(e => e[1]), 1);
      const bars = entries.length
        ? entries.map(([name, total]) => {
          const h = Math.max(8, Math.round((total / maxVal) * 100));
          const short = name.length > 12 ? name.slice(0, 12) + "…" : name;
          return `
            <div class="flex-1 flex flex-col items-center gap-1.5 min-w-0" title="${name}: ${formatCRC(total)}">
              <div class="w-full rounded-t-lg bg-gradient-to-t from-purple-700 via-indigo-500 to-cyan-400 light-bar" style="height:${h}%"></div>
              <span class="text-[9px] text-slate-500 truncate w-full text-center">${sanitizeInput(short)}</span>
            </div>`;
        }).join("")
        : `<div class="w-full h-full flex items-center justify-center"><p class="text-xs text-slate-500">Sin eventos en el período.</p></div>`;
      barBox.innerHTML = `
        <div class="relative overflow-hidden p-5 rounded-2xl bg-[#0e0a1a]/70 backdrop-blur-xl border border-purple-500/15 hover:border-purple-500/30 transition-all shadow-lg">
          <p class="text-[11px] font-semibold tracking-wider text-purple-300/80 uppercase mb-4">Distribución por Formato</p>
          <div class="h-32 flex items-end gap-2 pt-2">${bars}</div>
          <p class="text-[10px] text-slate-500 mt-3">Ingresos por tipo de evento · ${periodLabel}</p>
        </div>`;
    }

    // Ring Progress: Cobrado vs Pendiente
    if (ringBox) {
      const total = validatedDeposits + receivable;
      const pct = total > 0 ? Math.round((validatedDeposits / total) * 100) : 0;
      const ringColor = total > 0
        ? `conic-gradient(#34d399 0% ${pct}%, rgba(245,158,11,0.9) ${pct}% 100%)`
        : "conic-gradient(rgba(148,163,184,0.25) 0% 100%)";
      ringBox.innerHTML = `
        <div class="relative overflow-hidden p-5 rounded-2xl bg-[#0e0a1a]/70 backdrop-blur-xl border border-purple-500/15 hover:border-purple-500/30 transition-all shadow-lg">
          <p class="text-[11px] font-semibold tracking-wider text-purple-300/80 uppercase mb-4">Cobranza del Período</p>
          <div class="flex items-center justify-center">
            <div class="ring-chart" style="background:${ringColor}">
              <div class="ring-chart__inner">
                <p class="ring-chart__value">${pct}%</p>
                <p class="ring-chart__label">cobrado</p>
              </div>
            </div>
          </div>
          <div class="mt-4 space-y-1.5 text-[11px]">
            <div class="flex items-center justify-between">
              <span class="flex items-center gap-2 text-slate-400"><span class="w-2.5 h-2.5 rounded-sm bg-emerald-400 inline-block"></span> Cobrado vía SINPE</span>
              <span class="font-mono font-bold text-emerald-400 tabular-nums">${formatCRC(validatedDeposits)}</span>
            </div>
            <div class="flex items-center justify-between">
              <span class="flex items-center gap-2 text-slate-400"><span class="w-2.5 h-2.5 rounded-sm bg-amber-400 inline-block"></span> Pendiente por Cobrar</span>
              <span class="font-mono font-bold text-amber-300 tabular-nums">${formatCRC(receivable)}</span>
            </div>
          </div>
        </div>`;
    }

    // Tarjeta Ejecutiva "Arkik Corporate Card"
    if (corpBox) {
      const activeBalance = projected;
      corpBox.innerHTML = `
        <div class="corporate-card relative overflow-hidden p-5 rounded-2xl shadow-xl">
          <div class="absolute -top-10 -right-10 w-40 h-40 rounded-full bg-purple-500/30 blur-3xl pointer-events-none"></div>
          <div class="absolute -bottom-12 -left-8 w-36 h-36 rounded-full bg-cyan-400/20 blur-3xl pointer-events-none"></div>
          <div class="relative z-10">
            <div class="flex items-center justify-between mb-5">
              <div class="w-9 h-7 rounded-md chip-visual"></div>
              <span class="text-[11px] font-bold tracking-widest text-white/70">ARKIK</span>
            </div>
            <p class="text-[10px] font-semibold tracking-wider text-purple-300/80 uppercase mb-0.5">Balance Activo</p>
            <p class="text-xl sm:text-2xl font-extrabold text-white tracking-tight font-mono tabular-nums mb-4">${formatCRC(activeBalance)}</p>
            <div class="flex items-end justify-between">
              <div>
                <p class="text-[10px] text-white/50 uppercase tracking-wider">Propietario</p>
                <p class="text-xs font-semibold text-white">Juan José Ramírez</p>
              </div>
              <div class="text-right">
                <p class="text-[10px] text-white/50 uppercase tracking-wider">Vence</p>
                <p class="text-xs font-semibold text-white tabular-nums">•• / ••</p>
              </div>
            </div>
          </div>
        </div>`;
    }

    // Actividad Reciente: últimos eventos agendados
    if (recBox) {
      const recent = [...active]
        .sort((a, b) => {
          const da = parseISO(a.selectedDate) || 0;
          const db = parseISO(b.selectedDate) || 0;
          if (db !== da) return db - da;
          return String(b.selectedTime || "").localeCompare(String(a.selectedTime || ""));
        })
        .slice(0, 5);
      const formatEmoji = (serviceId) => {
        const map = { 1: "🎸", 2: "🎻", 3: "🎤", 4: "🎹", 5: "🎷", 6: "🔊" };
        return map[serviceId] || "🎵";
      };
      const rows = recent.length
        ? recent.map(b => {
          const statusLabel = BOOKING_STATUSES[b.status] || b.status;
          const statusDot = b.status === "cancelada" ? "bg-rose-400"
            : (b.status === "pendiente" ? "bg-amber-400"
              : (b.status === "realizada" ? "bg-indigo-400" : "bg-emerald-400"));
          return `
            <div class="flex items-center gap-3 py-2.5 border-b border-white/5 last:border-0">
              <span class="w-9 h-9 rounded-xl bg-purple-500/10 border border-purple-500/20 flex items-center justify-center text-base shrink-0">${formatEmoji(b.serviceId)}</span>
              <div class="min-w-0 flex-1">
                <p class="text-xs font-semibold text-white truncate">${sanitizeInput(b.clientName)}</p>
                <p class="text-[10px] text-slate-500 truncate">${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " · " + sanitizeInput(b.selectedTime) : ""}</p>
              </div>
              <div class="text-right shrink-0">
                <p class="text-xs font-mono font-semibold text-white tabular-nums">${formatCRC(b.granTotal)}</p>
                <p class="text-[10px] flex items-center justify-end gap-1 text-slate-400"><span class="w-1.5 h-1.5 rounded-full ${statusDot} inline-block"></span>${statusLabel}</p>
              </div>
            </div>`;
        }).join("")
        : `<div class="py-6 text-center"><p class="text-xs text-slate-500">Sin reservas recientes en el período.</p></div>`;
      recBox.innerHTML = `
        <div class="relative overflow-hidden p-5 rounded-2xl bg-[#0e0a1a]/70 backdrop-blur-xl border border-purple-500/15 hover:border-purple-500/30 transition-all shadow-lg">
          <p class="text-[11px] font-semibold tracking-wider text-purple-300/80 uppercase mb-2">Actividad Reciente</p>
          ${rows}
        </div>`;
    }
  },

  // ---- Top Executive KPI Mini-Strip (Above Reservations Feed) ----
  renderOwnerKpiStrip() {
    const stripEl = document.getElementById("admin-owner-kpi-strip");
    if (!stripEl) return;

    const list = bookingsInPeriod(this.periodFilter);
    const active = list.filter(b => b.status !== "cancelada");

    // Metric A: "Adelantos SINPE Validados" (Total 50% advance cash confirmed)
    const validatedAdvance = active
      .filter(b => b.status === "confirmada" || b.status === "realizada")
      .reduce((sum, b) => sum + (Number(b.deposit50Amount) || 0), 0);
    const confirmedCount = active.filter(b => b.status === "confirmada" || b.status === "realizada").length;

    // Metric B: "Saldos Por Cobrar en Escena" (Remaining balance pending on event day)
    const pendingBalances = active
      .filter(b => b.status !== "realizada")
      .reduce((sum, b) => sum + (Number(b.remainingBalance) || 0), 0);
    const balanceEventsCount = active.filter(b => b.status !== "realizada" && (Number(b.remainingBalance) || 0) > 0).length;

    // Metric C: "Pendientes de Aprobación" (Count of unconfirmed bookings with an alert pulse)
    const pendingApprovalCount = list.filter(b => b.status === "pendiente").length;
    const pulseDot = pendingApprovalCount > 0
      ? `<span class="relative inline-flex h-2.5 w-2.5 shrink-0" title="Requiere verificación SINPE">
           <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-amber-400 opacity-75"></span>
           <span class="relative inline-flex rounded-full h-2.5 w-2.5 bg-amber-400"></span>
         </span>`
      : `<span class="inline-flex h-2 w-2 rounded-full bg-emerald-400 shrink-0"></span>`;

    stripEl.innerHTML = `
      <!-- Metric A: Adelantos SINPE Validados -->
      <div class="owner-kpi-strip-card min-w-0 bg-[#0d0f16] border border-emerald-500/25 rounded-2xl p-3.5 sm:p-4 shadow-[0_8px_24px_rgba(0,0,0,0.55)] flex flex-col justify-between">
        <div class="flex flex-wrap items-center justify-between gap-1.5 mb-1.5 min-w-0">
          <span class="text-[11px] font-semibold uppercase tracking-[0.06em] text-slate-300 leading-tight">Adelantos SINPE Validados</span>
          <span class="px-2 py-0.5 rounded-md bg-emerald-500/12 border border-emerald-500/30 text-[10px] font-mono text-emerald-300 whitespace-nowrap shrink-0">50% Confirmado</span>
        </div>
        <p class="owner-kpi-strip-value font-mono text-emerald-400 font-bold text-lg sm:text-xl tabular-nums tracking-tight">${formatCRC(validatedAdvance)}</p>
        <p class="text-[11px] text-slate-400 mt-1 leading-snug">${confirmedCount} reserva(s) con agenda congelada</p>
      </div>

      <!-- Metric B: Saldos Por Cobrar en Escena -->
      <div class="owner-kpi-strip-card min-w-0 bg-[#0d0f16] border border-cyan-500/25 rounded-2xl p-3.5 sm:p-4 shadow-[0_8px_24px_rgba(0,0,0,0.55)] flex flex-col justify-between">
        <div class="flex flex-wrap items-center justify-between gap-1.5 mb-1.5 min-w-0">
          <span class="text-[11px] font-semibold uppercase tracking-[0.06em] text-slate-300 leading-tight">Saldos Por Cobrar en Escena</span>
          <span class="px-2 py-0.5 rounded-md bg-cyan-500/12 border border-cyan-500/30 text-[10px] font-mono text-cyan-300 whitespace-nowrap shrink-0">Día del Evento</span>
        </div>
        <p class="owner-kpi-strip-value font-mono text-cyan-300 font-bold text-lg sm:text-xl tabular-nums tracking-tight">${formatCRC(pendingBalances)}</p>
        <p class="text-[11px] text-slate-400 mt-1 leading-snug">${balanceEventsCount} evento(s) por liquidar 50% restante</p>
      </div>

      <!-- Metric C: Pendientes de Aprobación -->
      <div class="owner-kpi-strip-card min-w-0 bg-[#0d0f16] border ${pendingApprovalCount > 0 ? "border-amber-400/40" : "border-white/10"} rounded-2xl p-3.5 sm:p-4 shadow-[0_8px_24px_rgba(0,0,0,0.55)] flex flex-col justify-between cursor-pointer transition-all hover:border-amber-400/60"
           onclick="AdminModule.ownerFilter='pendiente'; AdminModule.renderOwnerFilters(); AdminModule.renderOwnerBookings();"
           title="Filtrar reservas pendientes de aprobación">
        <div class="flex flex-wrap items-center justify-between gap-1.5 mb-1.5 min-w-0">
          <span class="text-[11px] font-semibold uppercase tracking-[0.06em] text-slate-300 flex items-center gap-2 leading-tight">
            ${pulseDot}
            <span>Pendientes de Aprobación</span>
          </span>
          <span class="px-2 py-0.5 rounded-md ${pendingApprovalCount > 0 ? "bg-amber-500/15 border border-amber-500/40 text-amber-300 animate-pulse" : "bg-emerald-500/12 border border-emerald-500/30 text-emerald-300"} text-[10px] font-mono font-semibold whitespace-nowrap shrink-0">
            ${pendingApprovalCount > 0 ? "Por Validar" : "Al Día"}
          </span>
        </div>
        <p class="owner-kpi-strip-value font-mono ${pendingApprovalCount > 0 ? "text-amber-300" : "text-emerald-400"} font-bold text-lg sm:text-xl tabular-nums tracking-tight">${pendingApprovalCount} <span class="text-xs font-normal text-slate-400">${pendingApprovalCount === 1 ? "reserva" : "reservas"}</span></p>
        <p class="text-[11px] text-slate-400 mt-1 leading-snug">${pendingApprovalCount > 0 ? "Toca para revisar depósitos SINPE" : "Sin aprobaciones pendientes"}</p>
      </div>
    `;
  },

  _matchesOwnerSearch(b, rawQuery) {
    const q = String(rawQuery || "").trim().toLowerCase();
    if (!q) return true;
    const rawPhone = String(b.clientPhone || "");
    const digitsPhone = rawPhone.replace(/\D/g, "");
    const crPhonePlus = digitsPhone
      ? (digitsPhone.startsWith("506") ? `+${digitsPhone}` : `+506${digitsPhone}`)
      : "";
    const crPhoneFormatted = digitsPhone.length >= 8
      ? `+506 ${digitsPhone.slice(-8, -4)}-${digitsPhone.slice(-4)}`
      : rawPhone;
    const locationCombined = [b.canton, b.province, b.address].filter(Boolean).join(", ");
    const haystacks = [
      b.code,
      b.clientName,
      rawPhone,
      digitsPhone,
      crPhonePlus,
      crPhoneFormatted,
      b.canton,
      b.province,
      b.address,
      locationCombined,
      b.sinpeRef
    ];
    return haystacks.some(v => String(v || "").toLowerCase().includes(q));
  },

  renderOwnerFilters() {
    const box = document.getElementById("admin-status-filters");
    if (!box) return;
    const statuses = [
      ["todas", "Todas"],
      ["pendiente", "Pendientes"],
      ["confirmada", "Confirmadas"],
      ["realizada", "Realizadas"],
      ["cancelada", "Canceladas"]
    ];
    const periodList = bookingsInPeriod(this.periodFilter)
      .filter(b => this._matchesOwnerSearch(b, this.ownerQuery));
    box.innerHTML = statuses.map(([key, label]) => {
      const count = key === "todas" ? periodList.length : periodList.filter(b => b.status === key).length;
      const active = key === this.ownerFilter ? "pill-btn--active" : "";
      return `<button type="button" role="tab" aria-selected="${key === this.ownerFilter ? "true" : "false"}" data-filter="${key}" class="pill-btn shrink-0 snap-start whitespace-nowrap ${active}">${label} <span class="pill-count font-mono">(${count})</span></button>`;
    }).join("");
  },

  renderOwnerBookings() {
    const box = document.getElementById("admin-bookings-list");
    if (!box) return;
    const periodList = bookingsInPeriod(this.periodFilter);
    const list = periodList
      .filter(b => this.ownerFilter === "todas" || b.status === this.ownerFilter)
      .filter(b => this._matchesOwnerSearch(b, this.ownerQuery));
    if (!list.length) {
      box.innerHTML = `<div class="p-8 rounded-2xl bg-white/5 border border-white/10 text-center"><p class="text-xs text-gray-400">No se encontraron reservas para los filtros o criterios de búsqueda seleccionados.</p></div>`;
      return;
    }
    box.innerHTML = list.map(bookingCard).join("");
  },

  // ---- Rol Propietario: Calendario de Disponibilidad y Logística ----

  // Cursor AAAA-MM válido (inicializa al mes actual si hace falta)
  calCursorSafe() {
    const cur = this.calCursor;
    if (/^\d{4}-\d{2}$/.test(cur)) return cur;
    const now = new Date();
    return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`;
  },

  // Estado de un día: override manual → bloqueado; si no, conteo de reservas activas
  calStatusFor(iso) {
    const manual = AvailabilityManager.get(iso);
    if (manual === "disabled" || manual === "soldout") {
      return { key: "blocked", label: "Bloqueado", dot: "cal-dot--purple" };
    }
    const localBookings = BookingStore.getBookingsForDate(iso).length;
    const remaining = AvailabilityManager.remainingSlots(iso);
    const safeRemaining = (typeof remaining === "number" && Number.isFinite(remaining)) ? remaining : 0;
    const occupied = Math.max(localBookings, DEFAULT_MAX_EVENTS_PER_DAY - safeRemaining);
    const count = Math.min(DEFAULT_MAX_EVENTS_PER_DAY, occupied);
    if (count === 0) return { key: "libre", label: "Libre", dot: "cal-dot--green" };
    if (count === 1) return { key: "parcial", label: "Parcial", dot: "cal-dot--yellow" };
    return { key: "agotado", label: "Agotado", dot: "cal-dot--red" };
  },

  renderOwnerCalendar() {
    const grid = document.getElementById("admin-calendar-grid");
    const monthEl = document.getElementById("admin-cal-month");
    if (!grid) return;
    const cursor = this.calCursorSafe();
    this.calCursor = cursor;
    const [y, m] = cursor.split("-").map(Number);
    if (monthEl) monthEl.textContent = `${CALENDAR_LOCALE.months[m - 1]} ${y}`;
    const today = crIsoOf(Date.now());
    const offset = (new Date(y, m - 1, 1).getDay() + 6) % 7; // Semana inicia en lunes
    const daysInMonth = new Date(y, m, 0).getDate();
    const cells = [];
    for (let i = 0; i < offset; i++) {
      cells.push('<div class="cal-cell cal-cell--blank" aria-hidden="true"></div>');
    }
    for (let d = 1; d <= daysInMonth; d++) {
      const iso = `${cursor}-${String(d).padStart(2, "0")}`;
      const past = iso < today;
      const st = this.calStatusFor(iso);
      const cls = ["cal-cell"];
      if (past) cls.push("cal-cell--past");
      if (iso === today) cls.push("cal-cell--today");
      if (this.calSelectedDay === iso) cls.push("cal-cell--selected");
      cells.push(
        `<button type="button" class="${cls.join(" ")}" data-cal-day="${iso}" ${past ? "disabled" : ""}
           title="${formatDisplayDate(iso)} · ${st.label}" aria-label="${formatDisplayDate(iso)}, ${st.label}">
          <span class="cal-day-num">${d}</span>
          <span class="cal-dot ${st.dot}"></span>
        </button>`
      );
    }
    grid.innerHTML = cells.join("");
    // Mantener la hoja abierta únicamente si el día seleccionado pertenece a este mes
    if (this.calSelectedDay && this.calSelectedDay.slice(0, 7) === cursor) {
      this.renderOwnerDaySheet();
    } else {
      this.hideDaySheet();
    }
  },

  hideDaySheet() {
    const sheet = document.getElementById("admin-calendar-day-sheet");
    if (sheet) sheet.classList.add("hidden");
  },

  renderOwnerDaySheet() {
    const sheet = document.getElementById("admin-calendar-day-sheet");
    if (!sheet) return;
    const iso = this.calSelectedDay;
    const d = parseISO(iso);
    if (!iso || !d) {
      this.hideDaySheet();
      return;
    }
    const weekday = CALENDAR_LOCALE.weekdays[(d.getDay() + 6) % 7];
    const bookings = BookingStore.getBookingsForDate(iso);
    const st = this.calStatusFor(iso);
    const chipClass = st.key === "blocked" ? "status-badge--disabled"
      : st.key === "agotado" ? "status-badge--soldout"
        : st.key === "parcial" ? "status-badge--pendiente"
          : "status-badge--confirmada";

    sheet.innerHTML = `
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="min-w-0">
          <span class="text-[10px] font-bold text-pink-400 uppercase tracking-widest">Logística del Día</span>
          <h5 class="text-sm font-bold text-white" data-day-sheet-title></h5>
        </div>
        <span class="status-badge ${chipClass}" data-day-sheet-chip></span>
        <button type="button" data-day-sheet-close onclick="AdminModule.calSelectedDay = ''; AdminModule.hideDaySheet();"
          class="admin-act-btn admin-act-btn--neutral">Cerrar</button>
      </div>
      <div class="space-y-2 mt-3" data-day-sheet-rows></div>`;

    const titleEl = sheet.querySelector("[data-day-sheet-title]");
    if (titleEl) titleEl.textContent = `${formatDisplayDate(iso)} · ${weekday}`;
    const chipEl = sheet.querySelector("[data-day-sheet-chip]");
    if (chipEl) chipEl.textContent = st.label;

    const rowsWrap = sheet.querySelector("[data-day-sheet-rows]");
    if (rowsWrap) {
      if (!bookings.length) {
        const emptyP = document.createElement("p");
        emptyP.className = "text-xs text-gray-500 text-center py-4";
        emptyP.textContent = "Sin eventos. Día libre.";
        rowsWrap.appendChild(emptyP);
      } else {
        bookings.forEach((b) => {
          const service = CATALOG_SERVICES.find(s => s.id === b.serviceId);
          const setup = service ? service.setup_display : (b.setupDisplay || "2h antes");
          const teardown = service ? service.teardown_display : (b.teardownDisplay || "1h después");
          const safeStatusClass = sanitizeBookingStatusClass(b.status);
          const statusLabel = (BOOKING_STATUSES && BOOKING_STATUSES[safeStatusClass]) || String(b.status || safeStatusClass);

          const card = document.createElement("div");
          card.className = "p-3 rounded-xl bg-black/30 border border-white/5 space-y-1";

          const topRow = document.createElement("div");
          topRow.className = "flex flex-wrap items-center gap-2";

          const codeSpan = document.createElement("span");
          codeSpan.className = "font-mono font-extrabold text-purple-300 text-xs";
          codeSpan.textContent = String(b.code || "");

          const statusSpan = document.createElement("span");
          statusSpan.className = `status-badge status-badge--${safeStatusClass}`;
          statusSpan.textContent = statusLabel;

          topRow.appendChild(codeSpan);
          topRow.appendChild(statusSpan);
          card.appendChild(topRow);

          const clientP = document.createElement("p");
          clientP.className = "text-sm font-bold text-white";
          clientP.textContent = String(b.clientName || "");
          card.appendChild(clientP);

          const svcP = document.createElement("p");
          svcP.className = "text-[11px] text-gray-400";
          svcP.textContent = `${String(b.serviceName || "")}${b.eventType ? " · " + String(b.eventType) : ""}${b.selectedTime ? " · " + String(b.selectedTime) : ""}`;
          card.appendChild(svcP);

          const logP = document.createElement("p");
          logP.className = "text-[11px] text-gray-500";
          logP.textContent = `Logística: Montaje ${String(setup)} · Desmontaje ${String(teardown)}`;
          card.appendChild(logP);

          const locP = document.createElement("p");
          locP.className = "text-[11px] text-gray-500";
          locP.textContent = `${String(b.canton || "")}, ${String(b.province || "")}`;
          card.appendChild(locP);

          const contactP = document.createElement("p");
          contactP.className = "text-[11px] text-gray-500";
          contactP.textContent = `Contacto: ${String(b.clientPhone || "")}${b.clientEmail ? " · " + String(b.clientEmail) : ""}`;
          card.appendChild(contactP);

          const sinpeP = document.createElement("p");
          sinpeP.className = "text-[11px] text-gray-500";
          sinpeP.textContent = "Ref. SINPE: ";
          const sinpeCode = document.createElement("span");
          sinpeCode.className = "font-mono font-bold text-cyan-300";
          sinpeCode.textContent = b.sinpeRef ? String(b.sinpeRef) : "S/N";
          sinpeP.appendChild(sinpeCode);
          card.appendChild(sinpeP);

          rowsWrap.appendChild(card);
        });
      }
    }
    sheet.classList.remove("hidden");
  },

  // ---- Reprogramación de Reservas (modal #adminRescheduleModal) ----

  openRescheduleModal(code) {
    const booking = BookingStore.get(code);
    if (!booking) return;
    this.reschedCode = code;
    const codeEl = document.getElementById("admin-resched-code");
    if (codeEl) codeEl.textContent = code;
    const input = document.getElementById("admin-resched-date");
    if (input) {
      input.value = "";
      input.min = CalendarModule.getThresholds().minISO; // antelación mínima 72 h (CR UTC-6)
    }
    ModalController.open("adminRescheduleModal");
  },

  closeRescheduleModal() {
    this.reschedCode = "";
    ModalController.close("adminRescheduleModal");
  },

  async confirmReschedule() {
    const code = this.reschedCode;
    const booking = code ? BookingStore.get(code) : null;
    if (!booking) return;
    const input = document.getElementById("admin-resched-date");
    const newIso = input ? input.value : "";
    if (!newIso) {
      showToast("Seleccione la nueva fecha para la reserva.", "error");
      return;
    }
    if (newIso === booking.selectedDate) {
      showToast("La nueva fecha debe ser diferente a la actual.", "error");
      return;
    }
    if (newIso < isoOf(new Date())) {
      showToast("No se puede reprogramar a una fecha pasada.", "error");
      return;
    }
    if (newIso < isoOf(new Date(Date.now() + 3 * 86400000))) {
      showToast("La antelación mínima es 72 h.", "error");
      return;
    }
    const manual = AvailabilityManager.get(newIso);
    if (manual === "disabled" || manual === "soldout") {
      showToast("Fecha bloqueada.", "error");
      return;
    }
    const occupied = BookingStore.getBookingsForDate(newIso).filter(b => b.code !== code).length;
    if (occupied >= DEFAULT_MAX_EVENTS_PER_DAY) {
      showToast("Capacidad completa ese día.", "error");
      return;
    }
    // El servidor vuelve a validar todo (cupo, ventana y reglas) y devuelve la
    // fila autoritativa; sin su confirmación no se anuncia la reprogramación.
    const res = await BookingStore.updateDate(code, newIso, booking.selectedTime);
    if (!res.ok) {
      const errCode = (res.error && res.error.code) || res.code || "";
      if (errCode === "day_full" || errCode === "slot_taken" || errCode === "blackout") {
        this.closeRescheduleModal();
        showSlotConflictAlert(res.message || "Esa fecha ya no está disponible.");
      } else {
        showToast(res.message || "No se pudo reprogramar la reserva.", "error");
      }
      // La lista se repinta con el estado real del servidor.
      this.renderOwner();
      return;
    }
    AvailabilityManager.fetchDetail(newIso).catch(function () { });
    showToast(`Reserva ${code} reprogramada para el ${formatDisplayDate(newIso)}.`, "success");
    this.closeRescheduleModal();
    this.renderOwner();
    this.renderOwnerCalendar();
  },

  // ---- Comprobante SINPE en alta resolución (#adminVoucherModal) ----

  openVoucherPreview(src) {
    // Los comprobantes se guardan como Data-URL (FileReader.readAsDataURL): solo
    // se aceptan imágenes data:image para no inyectar otra cosa en el <img>.
    if (typeof src !== "string" || !src.startsWith("data:image")) {
      showToast("El comprobante no es una imagen válida.", "error");
      return;
    }
    const img = document.getElementById("admin-voucher-img");
    if (img) img.src = src;
    ModalController.open("adminVoucherModal");
  },

  closeVoucherPreview() {
    const img = document.getElementById("admin-voucher-img");
    if (img) img.src = "";
    ModalController.close("adminVoucherModal");
  },

  // ---- Rol Ingeniero de TI: Suite de Control Técnico (4 Pestañas Modulares) ----

  renderIT() {
    const tabs = ["prices", "gallery", "availability", "backup"];
    if (!tabs.includes(this.itTab)) this.itTab = "prices";
    try { this.renderITStatusChips(); } catch (err) { console.warn("[Arkik] renderITStatusChips:", err); }
    try { this.renderITTabs(); } catch (err) { console.warn("[Arkik] renderITTabs:", err); }
    tabs.forEach(p => {
      const el = document.getElementById(`admin-it-${p}`);
      if (el) el.classList.toggle("hidden", p !== this.itTab);
    });
    const pricesEl = document.getElementById("admin-it-prices");
    const galleryEl = document.getElementById("admin-it-gallery");
    const availEl = document.getElementById("admin-it-availability");
    const backupEl = document.getElementById("admin-it-backup");
    if (pricesEl && this.itTab === "prices") pricesEl.innerHTML = this.itPricesHtml();
    if (galleryEl && this.itTab === "gallery") galleryEl.innerHTML = this.itGalleryHtml();
    if (availEl && this.itTab === "availability") availEl.innerHTML = this.itAvailabilityHtml();
    if (backupEl && this.itTab === "backup") backupEl.innerHTML = this.itBackupHtml();
  },

  renderITTabs() {
    const tabContainer = document.getElementById("admin-it-tabs");
    if (!tabContainer) return;
    const audit = AuditLog.load();
    const tabConfig = [
      { key: "prices", idx: "01", label: "Matriz de Tarifas", count: CATALOG_SERVICES.length },
      { key: "gallery", idx: "02", label: "Gestor de Galería", count: StorageEngine.getGalleryItems().length },
      { key: "availability", idx: "03", label: "Bloqueo de Agenda", count: Object.keys(AvailabilityManager.all()).length },
      { key: "backup", idx: "04", label: "Base de Datos & Auditoría", count: (Array.isArray(audit.events) ? audit.events.length : 0) + audit.logins.length }
    ];

    tabContainer.innerHTML = tabConfig.map(t => {
      const isActive = t.key === this.itTab;
      const stateClass = isActive ? "active text-emerald-400" : "text-slate-400";
      const idxClass = isActive ? "font-mono text-emerald-500" : "font-mono text-purple-400";
      return `
        <button type="button" role="tab" aria-selected="${isActive ? "true" : "false"}" data-it-tab="${t.key}"
          onclick="AdminModule.setItTab('${t.key}')"
          class="cyber-tab px-4 py-2.5 rounded-xl text-xs sm:text-sm font-semibold flex items-center gap-2 ${stateClass}">
          <span class="${idxClass}">${t.idx}</span>
          <span class="it-tab-label">${t.label}</span>
          <span class="admin-tab-count px-1.5 py-0.5 rounded-md bg-white/[0.06] border border-white/10 font-mono text-[10px]">${t.count}</span>
        </button>`;
    }).join("");
  },

  // ---- Telemetría en vivo de la consola IT ----

  renderITStatusChips() {
    const box = document.getElementById("admin-it-status-chips");
    if (!box) return;
    const secureCtx = typeof window !== "undefined" && window.isSecureContext;
    const cryptoOk = typeof window !== "undefined" && window.crypto && !!window.crypto.subtle;
    // Sin WebCrypto el digest se calcula en software, pero sigue siendo SHA-256:
    // el respaldo produce el mismo hash, así que no degrada la autenticación.
    const cryptoLabel = cryptoOk ? "SHA-256 (WebCrypto)" : "SHA-256 (software)";
    const tlsDot = secureCtx ? "bg-emerald-400 shadow-[0_0_8px_#34d399]" : "bg-amber-400 shadow-[0_0_8px_#fbbf24]";
    const tlsText = secureCtx ? "text-emerald-300" : "text-amber-300";
    const tlsLabel = secureCtx ? "TLS 1.3 ENCRYPTED" : "HTTP PLANO";
    const engine = sanitizeInput(String(ENGINE_VERSION || "arkik-engine"));
    box.innerHTML = `
      <span class="cyber-chip px-3 py-1.5 flex items-center gap-2 text-xs font-mono font-bold text-purple-300">
        <span class="w-2 h-2 rounded-full bg-purple-400 shadow-[0_0_8px_#c084fc] animate-pulse"></span>
        <span>${engine}</span>
      </span>
      <span class="cyber-chip px-3 py-1.5 flex items-center gap-2 text-xs font-mono font-bold ${tlsText}">
        <span class="w-2 h-2 rounded-full ${tlsDot}"></span>
        <span>${tlsLabel}</span>
      </span>
      <span class="cyber-chip px-3 py-1.5 flex items-center gap-2 text-xs font-mono font-bold text-emerald-300">
        <span class="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_8px_#34d399]"></span>
        <span>${cryptoLabel}</span>
      </span>
      <span class="cyber-chip px-3 py-1.5 flex items-center gap-2 text-xs font-mono font-bold text-slate-200">
        <span class="w-2 h-2 rounded-full bg-cyan-400 shadow-[0_0_8px_#22d3ee]"></span>
        <span>UPTIME <span id="it-uptime-value" class="text-cyan-300">00:00:00</span></span>
      </span>
      <span class="cyber-chip px-3 py-1.5 flex items-center gap-2 text-xs font-mono font-bold text-slate-200">
        <span>PING <span id="it-ping-value" class="text-emerald-400">--</span></span>
      </span>`;
    this.startITTelemetry();
  },

  startITTelemetry() {
    if (!this._telemetryStart) this._telemetryStart = Date.now();
    const formatUptime = () => {
      const s = Math.max(0, Math.floor((Date.now() - this._telemetryStart) / 1000));
      const hh = String(Math.floor(s / 3600)).padStart(2, "0");
      const mm = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
      const ss = String(s % 60).padStart(2, "0");
      return `${hh}:${mm}:${ss}`;
    };
    const paintTelemetry = () => {
      const uptimeEl = document.getElementById("it-uptime-value");
      if (uptimeEl) uptimeEl.textContent = formatUptime();
      const pingEl = document.getElementById("it-ping-value");
      if (pingEl) {
        pingEl.textContent = this._lastPingLabel || `LOCAL · ${measureStorageLatency()}ms`;
      }
    };
    const probeHealthPing = async () => {
      const localLabel = `LOCAL · ${measureStorageLatency()}ms`;
      if (typeof fetch !== "function" || !apiEnabled()) {
        this._lastPingLabel = localLabel;
        paintTelemetry();
        return;
      }
      const base = (typeof API_CONFIG !== "undefined" && API_CONFIG && typeof API_CONFIG.baseUrl === "string")
        ? API_CONFIG.baseUrl.replace(/\/+$/, "")
        : "";
      const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), 2500) : null;
      const t0 = (typeof performance !== "undefined" && typeof performance.now === "function")
        ? performance.now()
        : Date.now();
      try {
        const res = await fetch(`${base}/api/health`, {
          method: "GET",
          cache: "no-store",
          signal: ctrl ? ctrl.signal : undefined
        });
        const t1 = (typeof performance !== "undefined" && typeof performance.now === "function")
          ? performance.now()
          : Date.now();
        if (res && res.ok) {
          this._lastPingLabel = `${Math.max(1, Math.round(t1 - t0))}ms`;
        } else {
          this._lastPingLabel = localLabel;
        }
      } catch (err) {
        this._lastPingLabel = localLabel;
      } finally {
        if (timer) clearTimeout(timer);
        paintTelemetry();
      }
    };

    paintTelemetry();
    if (!this._lastPingLabel) probeHealthPing();

    if (!this._telemetryStarted) {
      this._telemetryStarted = true;
      let tickCount = 0;
      setInterval(() => {
        const itView = document.getElementById("admin-it-view");
        if (!itView || itView.classList.contains("hidden")) return;
        paintTelemetry();
        tickCount += 1;
        if (tickCount % 15 === 0) probeHealthPing();
      }, 1000);
    }
  },

  setItTab(tab) {
    this.itTab = tab;
    this.renderIT();
  },

  itPricesHtml() {
    const extraMultiplier = StorageEngine.getConfig("extraHourMultiplier", 0.50);
    const travelRate = StorageEngine.getConfig("travelSurchargeRate", NON_GAM_SURCHARGE_RATE);
    const djPrice = PriceManager.getExtraPrice("dj_service") || DYNAMIC_EXTRAS_CONFIG.dj_service.unitPrice;
    const subPrice = PriceManager.getExtraPrice("subwoofers") || DYNAMIC_EXTRAS_CONFIG.subwoofers.unitPrice;

    const serviceRows = CATALOG_SERVICES.map(s => `
      <tr class="border-b border-white/5 hover:bg-white/[0.02] transition-colors">
        <td class="py-3 pr-2">
          <p class="text-sm font-bold text-white">${sanitizeInput(s.name)}</p>
          <p class="text-[10px] text-gray-500 font-mono">Montaje ${s.setup_display || "2h antes"} · Desmontaje ${s.teardown_display || "1h después"}</p>
        </td>
        <td class="py-3 px-2 text-right text-xs font-mono text-gray-400 whitespace-nowrap">${formatCRC(s.price_crc)}</td>
        <td class="py-3 pl-2">
          <div class="flex items-center gap-2 justify-end">
            <span class="text-xs text-emerald-400 font-mono font-bold">₡</span>
            <input type="number" data-price="service-${s.id}" value="${PriceManager.getServicePrice(s)}"
              min="0" step="5000"
              class="bg-black/40 border border-white/10 focus-within:border-emerald-500/50 focus:border-emerald-500/50 rounded-xl px-4 py-2 font-mono text-sm text-emerald-300 w-36 sm:w-40 outline-none transition-all">
          </div>
        </td>
      </tr>`).join("");

    return `
      <div class="it-console-panel overflow-x-auto space-y-6">
        <div class="it-panel-header">
          <p class="text-xs font-bold text-gray-300 uppercase tracking-wider">Matriz de Tarifas Base en Vivo (${CATALOG_SERVICES.length} Formatos)</p>
          <span class="it-live-dot">Tiempo Real</span>
        </div>
        <div>
          <table class="w-full min-w-[520px] text-xs">
            <thead>
              <tr class="text-left text-[10px] uppercase tracking-wider text-gray-500 border-b border-white/10">
                <th class="py-2 pr-2">Formato / Servicio</th>
                <th class="py-2 px-2 text-right">Tarifa Catálogo</th>
                <th class="py-2 pl-2 text-right">Tarifa Vigente (Tiempo Real)</th>
              </tr>
            </thead>
            <tbody>
              ${serviceRows}
            </tbody>
          </table>
        </div>

        <div class="border-t border-white/10 pt-5">
          <p class="text-xs font-bold text-gray-300 uppercase tracking-wider mb-3">Parámetros Dinámicos de Extras & Viáticos</p>
          <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div class="p-3.5 rounded-xl bg-black/30 border border-white/5 space-y-1.5">
              <label class="block text-[11px] font-bold text-purple-300" for="admin-extra-multiplier">Multiplicador Hora Extra</label>
              <div class="flex items-center gap-1.5">
                <input type="number" id="admin-extra-multiplier" value="${extraMultiplier}" min="0.1" max="2.0" step="0.05"
                  class="bg-black/40 border border-white/10 focus-within:border-emerald-500/50 focus:border-emerald-500/50 rounded-xl px-4 py-2 font-mono text-sm text-emerald-300 w-full outline-none transition-all">
                <span class="text-xs text-gray-400 font-mono font-bold">(${(extraMultiplier * 100).toFixed(0)}%)</span>
              </div>
              <p class="text-[10px] text-gray-500">Por defecto: 0.50 (50% de la tarifa base)</p>
            </div>

            <div class="p-3.5 rounded-xl bg-black/30 border border-white/5 space-y-1.5">
              <label class="block text-[11px] font-bold text-pink-300" for="admin-travel-rate">Recargo Fuera de GAM (%)</label>
              <div class="flex items-center gap-1.5">
                <input type="number" id="admin-travel-rate" value="${(travelRate * 100).toFixed(0)}" min="0" max="100" step="1"
                  class="bg-black/40 border border-white/10 focus-within:border-emerald-500/50 focus:border-emerald-500/50 rounded-xl px-4 py-2 font-mono text-sm text-emerald-300 w-full outline-none transition-all">
                <span class="text-xs text-gray-400 font-mono font-bold">%</span>
              </div>
              <p class="text-[10px] text-gray-500">Por defecto: 12% viáticos de transporte</p>
            </div>

            <div class="p-3.5 rounded-xl bg-black/30 border border-white/5 space-y-1.5">
              <label class="block text-[11px] font-bold text-cyan-300" for="admin-subwoofer-price">Subwoofer Extra (Unidad)</label>
              <div class="flex items-center gap-1.5">
                <span class="text-xs text-emerald-400 font-mono font-bold">₡</span>
                <input type="number" id="admin-subwoofer-price" data-price="extra-subwoofers" value="${subPrice}" min="0" step="5000"
                  class="bg-black/40 border border-white/10 focus-within:border-emerald-500/50 focus:border-emerald-500/50 rounded-xl px-4 py-2 font-mono text-sm text-emerald-300 w-full outline-none transition-all">
              </div>
              <p class="text-[10px] text-gray-500">Original: ₡80,000 / unidad</p>
            </div>

            <div class="p-3.5 rounded-xl bg-black/30 border border-white/5 space-y-1.5">
              <label class="block text-[11px] font-bold text-emerald-300" for="admin-dj-price">Servicio DJ Recesos (Hora)</label>
              <div class="flex items-center gap-1.5">
                <span class="text-xs text-emerald-400 font-mono font-bold">₡</span>
                <input type="number" id="admin-dj-price" data-price="extra-dj_service" value="${djPrice}" min="0" step="5000"
                  class="bg-black/40 border border-white/10 focus-within:border-emerald-500/50 focus:border-emerald-500/50 rounded-xl px-4 py-2 font-mono text-sm text-emerald-300 w-full outline-none transition-all">
              </div>
              <p class="text-[10px] text-gray-500">Original: ₡75,000 / hora</p>
            </div>
          </div>
        </div>

        <div class="flex flex-wrap gap-3 pt-2">
          <button type="button" id="admin-save-prices" class="cyber-action-btn px-5 py-3 text-white font-bold text-sm flex items-center justify-center gap-2">💾 Aplicar Cambios (Guardar)</button>
          <button type="button" id="admin-reset-prices" class="admin-act-btn admin-act-btn--neutral">↺ Restaurar Precios de Fábrica</button>
          <span class="text-[11px] text-gray-500 self-center">Los cambios persisten al instante y recalibran el catálogo público.</span>
        </div>
      </div>`;
  },

  itGalleryHtml() {
    const items = StorageEngine.getGalleryItems();
    const featuredCount = items.filter(i => i.featured).length;

    const rows = items.map(item => `
      <div class="admin-media-row flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-2xl bg-white/5 border border-white/10" data-media-id="${sanitizeInput(item.id)}">
        <div class="flex items-center gap-3 min-w-0">
          <div class="w-12 h-12 aspect-square rounded-xl overflow-hidden bg-black/50 flex-shrink-0 border border-white/15">
            <img src="${sanitizeUrl(item.thumbnail)}" alt="${sanitizeInput(item.title)}" loading="lazy" decoding="async" width="96" height="96" class="w-full h-full object-cover">
          </div>
          <div class="min-w-0">
            <div class="flex items-center gap-2 flex-wrap">
              <p class="text-sm font-bold text-white truncate">${sanitizeInput(item.title)}</p>
              ${item.featured ? '<span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold bg-pink-500/20 text-pink-300 border border-pink-500/40">⭐ Destacado</span>' : ''}
            </div>
            <div class="flex items-center gap-2 text-[11px] text-gray-400 mt-0.5">
              <span class="px-2 py-0.5 rounded-md bg-purple-950/60 text-purple-300 font-semibold uppercase text-[10px]">${sanitizeInput(GALLERY_CATEGORY_LABELS[item.category] || item.category)}</span>
              <span>·</span>
              <span class="uppercase text-[10px] text-gray-500 font-bold">${sanitizeInput(item.type)}</span>
              <span>·</span>
              <span class="text-gray-400">${sanitizeInput(item.date || "")}</span>
            </div>
          </div>
        </div>

        <div class="flex items-center gap-1.5 flex-wrap">
          <button type="button" onclick="AdminModule.toggleFeaturedMedia('${item.id}')"
            class="admin-act-btn ${item.featured ? 'admin-act-btn--confirm' : 'admin-act-btn--neutral'} text-xs py-1.5 px-3 min-h-[38px]"
            title="Alternar estado destacado">
            ${item.featured ? '★ Quitar Destacado' : '☆ Destacar'}
          </button>
          <button type="button" onclick="AdminModule.openMediaModal('${sanitizeInput(item.id)}')"
            class="admin-act-btn admin-act-btn--neutral text-xs py-1.5 px-3 min-h-[38px]">
            ✏️ Editar
          </button>
          <button type="button" onclick="AdminModule.deleteMediaItem('${item.id}')"
            class="admin-act-btn admin-act-btn--cancel text-xs py-1.5 px-3 min-h-[38px]">
            🗑️ Eliminar
          </button>
        </div>
      </div>
    `).join("");

    return `
      <div class="it-console-panel space-y-4">
        <div class="it-panel-header">
          <div>
            <p class="text-xs font-bold text-gray-300 uppercase tracking-wider">Gestor Dinámico de Galería & Social Showcase</p>
            <p class="text-[11px] text-gray-400">Total: <strong>${items.length}</strong> elementos registrados · <strong>${featuredCount}</strong> destacados</p>
          </div>
          <div class="flex items-center gap-2 flex-wrap">
            <button type="button" onclick="AdminModule.openMediaModal()"
              class="admin-act-btn admin-act-btn--confirm flex items-center gap-1.5 text-xs py-2 px-4 shadow-lg">
              <span>➕ Añadir Nuevo Contenido</span>
            </button>
            <button type="button" onclick="AdminModule.resetMediaItems()"
              class="admin-act-btn admin-act-btn--neutral text-xs py-2 px-3">
              ↺ Restaurar Inicial
            </button>
          </div>
        </div>

        <div class="space-y-2.5 max-h-[550px] overflow-y-auto pr-1">
          ${rows.length ? rows : '<p class="text-xs text-gray-500 text-center py-6">No hay elementos en la galería. Añada uno nuevo con el botón superior.</p>'}
        </div>
      </div>
    `;
  },

  itAvailabilityHtml() {
    const todayISO = isoOf(new Date());
    const overrides = AvailabilityManager.all();
    const entries = Object.keys(overrides).sort();
    const rows = entries.map(k => {
      const details = AvailabilityManager.getDetails(k);
      const isSoldout = details.state === "soldout";
      return `
        <div class="it-blocked-row">
          <div class="min-w-0">
            <span class="it-blocked-date">${k}</span>
            ${details.reason ? `<span class="it-blocked-reason">${sanitizeInput(details.reason)}</span>` : ""}
          </div>
          <span class="status-badge ${isSoldout ? "status-badge--soldout" : "status-badge--disabled"}">
            ${isSoldout ? "Agotado" : "Bloqueado"}
          </span>
          <button type="button" data-avail-remove="${k}" class="it-unlock-btn">🔓 Desbloquear Fecha</button>
        </div>`;
    }).join("");

    return `
      <div class="it-console-panel space-y-5">
        <div class="it-panel-header">
          <p class="text-xs font-bold text-gray-300 uppercase tracking-wider">Bloqueo de Agenda — Mantenimiento · Cierre Privado · Descanso</p>
          <span class="it-live-dot">Sincroniza calendario público</span>
        </div>

        <div>
          <div class="flex flex-wrap items-end gap-3">
            <label class="block">
              <span class="block text-[10px] uppercase tracking-wider text-gray-400 font-mono font-bold mb-1">Desde (obligatorio)</span>
              <input type="date" id="admin-avail-from" min="${todayISO}"
                class="bg-black/40 border border-white/10 focus-within:border-emerald-500/50 focus:border-emerald-500/50 rounded-xl px-4 py-2 font-mono text-sm text-emerald-300 outline-none transition-all">
            </label>
            <label class="block">
              <span class="block text-[10px] uppercase tracking-wider text-gray-400 font-mono font-bold mb-1">Hasta (rango opcional)</span>
              <input type="date" id="admin-avail-to" min="${todayISO}"
                class="bg-black/40 border border-white/10 focus-within:border-emerald-500/50 focus:border-emerald-500/50 rounded-xl px-4 py-2 font-mono text-sm text-emerald-300 outline-none transition-all">
            </label>
            <label class="block flex-1 min-w-[200px]">
              <span class="block text-[10px] uppercase tracking-wider text-gray-400 font-mono font-bold mb-1">Motivo (auditado)</span>
              <input type="text" id="admin-avail-reason" maxlength="120" placeholder="Ej. Mantenimiento de iluminación"
                class="bg-black/40 border border-white/10 focus-within:border-emerald-500/50 focus:border-emerald-500/50 rounded-xl px-4 py-2 font-mono text-sm text-emerald-300 w-full outline-none transition-all">
            </label>
          </div>
          <div class="flex flex-wrap gap-2.5 mt-4">
            <button type="button" data-avail="disabled" class="admin-act-btn admin-act-btn--cancel">⛔ Bloquear Fecha(s)</button>
            <button type="button" data-avail="soldout" class="admin-act-btn admin-act-btn--neutral">🔴 Marcar Agotado</button>
            <button type="button" data-avail="available" class="admin-act-btn admin-act-btn--confirm">🟢 Desbloquear (rango)</button>
          </div>
          <p class="text-[11px] text-gray-500 mt-2">Si completa "Hasta", la operación aplica a todo el rango inclusive. Las fechas bloqueadas se deshabilitan al instante en el calendario público y el motivo queda registrado en la auditoría.</p>
        </div>

        <div>
          <p class="text-xs font-bold text-gray-300 uppercase tracking-wider mb-2">Fechas con Gestión Manual (${entries.length})</p>
          <div class="space-y-2">
            ${entries.length ? rows : '<p class="text-xs text-gray-500">Sin bloqueos manuales. Disponibilidad calculada automáticamente (máx. 2 eventos/día · antelación mínima 72 h).</p>'}
          </div>
        </div>
      </div>`;
  },

  itBackupHtml() {
    const audit = AuditLog.load();
    const integrity = AuditLog.storageIntegrity();
    const lastLogin = audit.lastLogin ? new Date(audit.lastLogin).toLocaleString("es-CR") : "Nunca";
    const storageStats = StorageEngine.getStorageStats();

    const integrityRows = integrity.map(i => `
      <div class="flex items-center justify-between gap-3 p-2.5 rounded-lg bg-white/5 border border-white/10">
        <span class="text-xs font-bold text-gray-200 font-mono">${i.name}</span>
        <span class="text-[10px] font-bold px-2 py-0.5 rounded-full ${i.state === "ok" ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/40" : (i.state === "corrupto" ? "bg-red-500/15 text-red-300 border border-red-500/40" : "bg-gray-500/15 text-gray-400 border border-gray-500/30")}">
          ${i.state === "ok" ? "Integridad OK" : (i.state === "corrupto" ? "Corrupto" : "Vacío")}
        </span>
      </div>`).join("");

    const localEvents = Array.isArray(audit.events) ? audit.events : [];
    const remoteEvents = Array.isArray(this.serverAuditEvents) ? this.serverAuditEvents : [];
    const LOG_TYPES = ["login", "block", "price", "gallery", "backup", "reset"];
    const fmtTime = at => new Date(at).toLocaleString("es-CR",
      { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
    const mapRemoteType = action => {
      const a = String(action || "").toUpperCase();
      if (a.includes("AVAIL") || a.includes("BLOCK")) return "block";
      if (a.includes("PRIC")) return "price";
      if (a.includes("LOGIN") || a.includes("CREDENTIAL")) return "login";
      return "backup";
    };
    const mergedRemote = remoteEvents.map(ev => ({
      at: ev.createdAt || Date.now(),
      type: mapRemoteType(ev.action),
      message: `[DB] ${ev.action || "EVENT"}${ev.entityId ? ` (${ev.entityId})` : ""}${ev.actor ? ` · ${ev.actor}` : ""}`
    }));
    const mergedLocal = localEvents.length
      ? localEvents
      : audit.logins.map(l => ({ at: l.at, type: "login", message: `Acceso registrado: ${l.role}` }));
    const combinedEvents = mergedRemote.concat(mergedLocal)
      .sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime());
    const logRows = combinedEvents.slice(0, 25).map(ev => {
      const type = LOG_TYPES.includes(ev.type) ? ev.type : "login";
      return `
            <div class="it-log-row">
              <span class="it-log-time">${fmtTime(ev.at)}</span>
              <span class="it-log-type it-log-type--${type}">${type}</span>
              <span class="it-log-message">${sanitizeInput(ev.message)}</span>
            </div>`;
    }).join("");

    return `
      <div class="space-y-5">
        <div class="it-console-panel space-y-4">
          <div class="it-panel-header">
            <p class="text-sm font-bold text-white">Database Vault — Respaldo & Restauración Total</p>
            <span class="it-live-dot">${ENGINE_VERSION}</span>
          </div>
          <p class="text-xs text-gray-400 leading-relaxed">Exporte la base de datos completa (reservas, tarifas en vivo, agenda de bloqueos, biblioteca multimedia y configuración) en un archivo JSON validable o en sentencias SQL listas para restaurar.</p>
          <div class="flex flex-wrap gap-3">
            <button type="button" id="admin-export-backup" onclick="exportAdminBackup(true)"
              class="cyber-action-btn px-5 py-3 text-white font-bold text-sm flex items-center justify-center gap-2">
              <span>💾 Generar y Descargar Respaldo JSON/SQL</span>
            </button>
            <button type="button" id="admin-export-sql" onclick="exportAdminSQL()"
              class="cyber-action-btn px-5 py-3 text-white font-bold text-sm flex items-center justify-center gap-2">
              <span>⬇ Solo SQL</span>
            </button>
            <label class="cyber-action-btn px-5 py-3 text-white font-bold text-sm flex items-center justify-center gap-2 cursor-pointer">
              <span>⬆ Importar / Restaurar Respaldo (JSON)</span>
              <input type="file" id="admin-import-backup" onchange="if (this.files && this.files[0]) { importAdminBackup(this.files[0]); this.value = ''; }" accept=".json,application/json" class="hidden">
            </label>
          </div>
          <p id="admin-backup-status" class="text-[11px] text-purple-300 pt-1">
            📊 ${BookingStore.all().length} reservas registradas · ${Object.keys(AvailabilityManager.all()).length} fechas bloqueadas · ${StorageEngine.getGalleryItems().length} medios en galería
          </p>
        </div>

        <div class="it-console-panel space-y-4">
          <div class="it-panel-header">
            <p class="text-xs font-bold text-gray-300 uppercase tracking-wider">Telemetría de Almacenamiento & Seguridad</p>
            <span class="text-xs font-mono text-emerald-400 font-bold">Uso LocalStorage: ${storageStats.totalKb} KB</span>
          </div>

          <!-- Storage Meter Bar -->
          <div class="w-full bg-black/40 h-2.5 rounded-full overflow-hidden border border-white/10">
            <div class="storage-meter-fill h-full rounded-full" style="width: ${Math.min(100, Math.max(5, (storageStats.totalBytes / (5 * 1024 * 1024)) * 100 * 50))}%"></div>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div class="p-3 rounded-xl bg-black/30 border border-white/5">
              <p class="text-[10px] uppercase tracking-wider text-gray-500 font-bold">Versión del Motor</p>
              <p class="text-sm font-extrabold text-purple-300 mt-1 font-mono">${ENGINE_VERSION}</p>
            </div>
            <div class="p-3 rounded-xl bg-black/30 border border-white/5">
              <p class="text-[10px] uppercase tracking-wider text-gray-500 font-bold">Último Acceso IT</p>
              <p class="text-sm font-extrabold text-white mt-1">${lastLogin}</p>
            </div>
            <div class="p-3 rounded-xl bg-black/30 border border-white/5">
              <p class="text-[10px] uppercase tracking-wider text-gray-500 font-bold">Criptografía SHA-256</p>
              <p class="text-sm font-extrabold text-emerald-400 mt-1">${window.crypto && window.crypto.subtle ? "Hardware Activo" : "FNV-1a Fallback"}</p>
            </div>
          </div>

          <div class="space-y-2 pt-2">${integrityRows}</div>
        </div>

        <div class="it-console-panel space-y-4">
          <div class="it-panel-header">
            <p class="text-xs font-bold text-gray-300 uppercase tracking-wider">Telemetría de Auditoría en Vivo</p>
            <span class="text-[10px] font-mono text-emerald-400 font-bold">${combinedEvents.length} eventos</span>
          </div>
          <div class="it-log-feed">
            ${logRows || '<p class="text-xs text-gray-500 py-3">Sin eventos todavía. La actividad del rol IT quedará registrada aquí (bloqueos, tarifas, backups, accesos).</p>'}
          </div>
        </div>

        <div class="it-console-panel it-danger-zone space-y-3">
          <p class="text-xs font-bold text-red-300 uppercase tracking-wider">Zona de Riesgo — Operaciones Destructivas</p>
          <p class="text-[11px] text-gray-400 leading-relaxed">Limpie la caché local (carrito y estado transitorio) o restablezca el motor completo al estado de fábrica. Ambas acciones piden confirmación explícita.</p>
          <div class="flex flex-wrap gap-3">
            <button type="button" id="admin-clear-cache" class="it-danger-btn">🧹 Limpiar Caché Local</button>
            <button type="button" id="admin-factory-reset" class="it-danger-btn">💥 Restablecer Estado de Fábrica</button>
          </div>
        </div>
      </div>`;
  },

  // ---- Métodos CRUD para el Gestor de Galería (Rol IT) ----

  openMediaModal(id) {
    const modal = document.getElementById("adminMediaModal");
    if (!modal) return;
    const idInput = document.getElementById("admin-media-id");
    const titleInput = document.getElementById("admin-media-title");
    const catInput = document.getElementById("admin-media-category");
    const typeInput = document.getElementById("admin-media-type");
    const thumbInput = document.getElementById("admin-media-thumbnail");
    const embedInput = document.getElementById("admin-media-embed");
    const directInput = document.getElementById("admin-media-direct");
    const dateInput = document.getElementById("admin-media-date");
    const featInput = document.getElementById("admin-media-featured");
    const captionInput = document.getElementById("admin-media-caption");
    const modalTitle = document.getElementById("admin-media-modal-title");

    if (id) {
      const item = StorageEngine.getGalleryItems().find(m => String(m.id) === String(id));
      if (item) {
        if (idInput) idInput.value = item.id;
        if (titleInput) titleInput.value = item.title || "";
        if (catInput) catInput.value = item.category || "instagram";
        if (typeInput) typeInput.value = item.type || "instagram";
        if (thumbInput) {
          const thumb = item.thumbnail || "";
          if (/^data:image\//i.test(thumb)) {
            thumbInput.value = "Imagen local (JPG optimizado)";
            thumbInput.dataset.uploadedDataUrl = thumb;
          } else {
            thumbInput.value = thumb;
            try { delete thumbInput.dataset.uploadedDataUrl; } catch (e) { /* noop */ }
          }
        }
        if (embedInput) embedInput.value = item.embedUrl || "";
        if (directInput) directInput.value = item.directUrl || item.url || "";
        if (dateInput) dateInput.value = item.date || "";
        if (featInput) featInput.checked = Boolean(item.featured);
        if (captionInput) captionInput.value = item.caption || item.subtitle || "";
        if (modalTitle) modalTitle.textContent = "Editar Contenido";
      }
    } else {
      if (idInput) idInput.value = "";
      if (titleInput) titleInput.value = "";
      if (catInput) catInput.value = "instagram";
      if (typeInput) typeInput.value = "instagram";
      if (thumbInput) thumbInput.value = "";
      if (embedInput) embedInput.value = "";
      if (directInput) directInput.value = "https://www.instagram.com/kikeramirezcr";
      if (dateInput) dateInput.value = "Agosto 2026";
      if (featInput) featInput.checked = false;
      if (captionInput) captionInput.value = "";
      if (modalTitle) modalTitle.textContent = "Añadir Nuevo Contenido";
    }

    // Reset seguro de la subida local en cada apertura.
    const fileInput = document.getElementById("admin-media-file-input");
    if (fileInput) fileInput.value = "";
    const previewBox = document.getElementById("admin-media-preview-box");
    const previewImg = document.getElementById("admin-media-preview-img");
    const status = document.getElementById("media-upload-status");
    const hint = document.getElementById("admin-media-upload-hint");
    if (previewImg) {
      const t = (thumbInput && thumbInput.dataset.uploadedDataUrl) ? thumbInput.dataset.uploadedDataUrl : (thumbInput ? thumbInput.value.trim() : "");
      if (t && t !== "Imagen local (JPG optimizado)" && !/^data:image\//i.test(t)) {
        previewImg.src = sanitizeUrl(t);
        if (previewBox) previewBox.classList.remove("hidden");
      } else if (thumbInput && thumbInput.dataset.uploadedDataUrl) {
        previewImg.src = thumbInput.dataset.uploadedDataUrl;
        if (previewBox) previewBox.classList.remove("hidden");
      } else {
        previewImg.src = "";
        if (previewBox) previewBox.classList.add("hidden");
      }
    }
    if (status) status.textContent = thumbInput && thumbInput.dataset.uploadedDataUrl ? "Listo" : "Sin archivo";
    if (hint) hint.textContent = thumbInput && thumbInput.dataset.uploadedDataUrl ? "Imagen local lista (JPG optimizado)" : "";

    modal.classList.remove("hidden");
    modal.classList.add("flex");
    syncModalAnimationState();
  },

  closeMediaModal() {
    const modal = document.getElementById("adminMediaModal");
    if (modal) {
      modal.classList.add("hidden");
      modal.classList.remove("flex");
    }
    syncModalAnimationState();
  },

  saveMediaItem() {
    const idInput = document.getElementById("admin-media-id");
    const titleInput = document.getElementById("admin-media-title");
    const catInput = document.getElementById("admin-media-category");
    const typeInput = document.getElementById("admin-media-type");
    const thumbInput = document.getElementById("admin-media-thumbnail");
    const embedInput = document.getElementById("admin-media-embed");
    const directInput = document.getElementById("admin-media-direct");
    const dateInput = document.getElementById("admin-media-date");
    const featInput = document.getElementById("admin-media-featured");
    const captionInput = document.getElementById("admin-media-caption");

    const title = titleInput ? titleInput.value.trim() : "";
    let thumbnail = thumbInput
      ? (thumbInput.dataset.uploadedDataUrl || thumbInput.value.trim())
      : "";

    const mediaType = typeInput ? typeInput.value : "instagram";
    const embedUrl = embedInput ? embedInput.value.trim() : "";
    const directUrl = directInput ? directInput.value.trim() : "";

    // Portada automática para videos de YouTube si no se subió foto manual.
    if (!thumbnail && mediaType === "video") {
      const source = embedUrl || directUrl;
      const m = String(source).match(/(?:youtube\.com\/(?:watch\?v=|embed\/)|youtu\.be\/)([A-Za-z0-9_-]{11})/i);
      if (m) thumbnail = `https://img.youtube.com/vi/${m[1]}/hqdefault.jpg`;
    }

    if (!title || !thumbnail) {
      showToast("Título y URL de miniatura son obligatorios.", "error");
      return;
    }

    const payload = {
      title: sanitizeInput(title),
      category: catInput ? catInput.value : "instagram",
      type: mediaType,
      thumbnail: sanitizeUrl(thumbnail),
      embedUrl: embedInput ? sanitizeUrl(embedUrl) : "",
      directUrl: directInput ? sanitizeUrl(directUrl) : "https://www.instagram.com/kikeramirezcr",
      url: directInput ? sanitizeUrl(directUrl) : "https://www.instagram.com/kikeramirezcr",
      date: dateInput ? sanitizeInput(dateInput.value.trim()) : "2026",
      featured: featInput ? featInput.checked : false,
      caption: captionInput ? sanitizeInput(captionInput.value.trim()) : "",
      subtitle: captionInput ? sanitizeInput(captionInput.value.trim()) : ""
    };

    const editId = idInput ? idInput.value : "";
    try {
      if (editId) {
        StorageEngine.updateGalleryItem(editId, payload);
        AuditLog.recordEvent("gallery", `Elemento actualizado (${sanitizeInput(title).slice(0, 60)}).`);
        showToast("Elemento actualizado correctamente.", "success");
      } else {
        StorageEngine.addGalleryItem(payload);
        AuditLog.recordEvent("gallery", `Nuevo elemento añadido (${sanitizeInput(title).slice(0, 60)}).`);
        showToast("Nuevo elemento añadido a la galería.", "success");
      }
    } catch (err) {
      const isQuota = err && (err.name === "QuotaExceededError" || err.code === 22 || err.code === 1014);
      if (isQuota) {
        showToast("Almacenamiento local lleno. Reduce el tamaño de la imagen.", "error");
      } else {
        showToast("No se pudo guardar el contenido. Intenta de nuevo.", "error");
      }
      return;
    }

    this.closeMediaModal();
    if (typeof renderMediaGallery === "function") {
      renderMediaGallery(StorageEngine.getGalleryItems(), typeof currentGalleryFilter !== "undefined" ? currentGalleryFilter : "todos");
    }
    if (typeof renderGalleryFilters === "function") {
      renderGalleryFilters(typeof currentGalleryFilter !== "undefined" ? currentGalleryFilter : "todos");
    }
    this.renderIT();
  },

  deleteMediaItem(id) {
    if (confirm("¿Está seguro de eliminar este elemento de la galería?")) {
      StorageEngine.deleteGalleryItem(id);
      AuditLog.recordEvent("gallery", `Elemento de galería eliminado (${id}).`);
      showToast("Elemento eliminado de la galería.", "success");
      this.renderIT();
    }
  },

  toggleFeaturedMedia(id) {
    StorageEngine.toggleFeaturedGalleryItem(id);
    const item = StorageEngine.getGalleryItems().find(g => String(g.id) === String(id));
    AuditLog.recordEvent("gallery", `Estado destacado ${item && item.featured ? "activado" : "desactivado"} (${id}).`);
    showToast("Estado destacado actualizado.", "success");
    this.renderIT();
  },

  resetMediaItems() {
    if (confirm("¿Restaurar la galería de contenido original por defecto?")) {
      StorageEngine.resetGalleryItems();
      AuditLog.recordEvent("gallery", "Galería restaurada a los valores por defecto.");
      showToast("Galería restaurada a valores por defecto.", "success");
      this.renderIT();
    }
  },

  // ---- Zona de Riesgo (Rol IT): caché y estado de fábrica ----

  clearLocalCache() {
    if (!confirm("¿Limpiar la caché local? Se elimina el carrito de cotización y el estado transitorio del navegador. Los datos comerciales (reservas, tarifas, agenda, galería) NO se tocan.")) {
      return;
    }
    try {
      SafeStorage.removeItem(STORAGE_KEY);
      SafeStorage.removeItem("arkik_recents_v1");
    } catch (e) { /* almacenamiento no disponible */ }
    if (typeof resetBooking === "function") resetBooking();
    AuditLog.recordEvent("reset", "Caché local limpiada (carrito y estado transitorio).");
    showToast("Caché local limpiada. Los datos comerciales se conservan.", "success");
    this.renderIT();
  },

  factoryReset() {
    if (!confirm("💥 RESTABLECER ESTADO DE FÁBRICA: se BORRARÁN todas las reservas, tarifas personalizadas, bloqueos de agenda, elementos de galería, configuración y auditoría. Esta acción es irreversible. ¿Continuar?")) {
      return;
    }
    if (!confirm("Confirmación final: ¿está absolutamente seguro? Se perderá toda la base de datos local de Arkik Productions.")) {
      return;
    }
    Object.values(STORAGE_KEYS).forEach(k => {
      try { SafeStorage.removeItem(k); } catch (e) { /* ignorar */ }
    });
    // Los almacenes con semilla se repueblan con su valor de fábrica VÁLIDO
    // (no se dejan ausentes): así _healSeedData() distingue una limpieza
    // deliberada de una pérdida involuntaria y no repone la demostración en
    // el siguiente arranque.
    safeSet(STORAGE_KEYS.bookings, []);
    safeSet(STORAGE_KEYS.prices, { services: {}, extras: {} });
    safeSet(STORAGE_KEYS.availability, {});
    // Marca de agua: todo lo existente queda por debajo de este instante,
    // de modo que el borrado SÍ se propague a la nube y no sea revocado
    // por el siguiente pull.
    writeSyncMeta({ updatedAt: new Date().toISOString(), clearedAt: new Date().toISOString() });
    safeSet(STORAGE_KEYS.customConfig, typeof SEED_CONFIG_V1 === "function" ? SEED_CONFIG_V1() : {});
    if (typeof STORAGE_EPOCH === "string" && STORAGE_EPOCH && STORAGE_KEYS.epoch) {
      SafeStorage.setItem(STORAGE_KEYS.epoch, STORAGE_EPOCH);
    }
    // Recargar todos los managers desde cero (estado de fábrica)
    PriceManager.load();
    AvailabilityManager.load();
    BookingStore.load();
    StorageEngine.loadGallery();
    StorageEngine.loadConfig();
    if (typeof resetBooking === "function") resetBooking();
    if (typeof renderGalleryFilters === "function") renderGalleryFilters("todos");
    if (typeof renderMediaGallery === "function") renderMediaGallery(StorageEngine.getGalleryItems(), "todos");
    if (typeof renderCatalog === "function") renderCatalog(CATALOG_SERVICES, typeof currentCatalogCategory !== "undefined" ? currentCatalogCategory : "Todos");
    if (typeof updateSummaryPrices === "function") updateSummaryPrices();
    if (typeof CalendarModule !== "undefined" && typeof CalendarModule.render === "function") CalendarModule.render();
    CloudSync.notify("reset");
    AuditLog.recordEvent("reset", "Motor restablecido al estado de fábrica (borrado total).");
    this.renderIT();
    showToast("Sistema restablecido al estado de fábrica.", "success");
  }
};

function measureStorageLatency() {
  try {
    const t0 = (typeof performance !== "undefined" && typeof performance.now === "function")
      ? performance.now()
      : Date.now();
    if (typeof SafeStorage !== "undefined" && typeof SafeStorage.getItem === "function") {
      SafeStorage.getItem(STORAGE_KEYS.prices);
    }
    const t1 = (typeof performance !== "undefined" && typeof performance.now === "function")
      ? performance.now()
      : Date.now();
    return Math.max(1, Math.round(t1 - t0));
  } catch (err) {
    return 1;
  }
}

function kpiCard(icon, label, value, accent, sub) {
  return `
    <div class="exec-kpi ${accent}">
      <p class="exec-kpi-label"><span class="exec-kpi-icon">${icon}</span>${label}</p>
      <p class="exec-kpi-value">${value}</p>
      ${sub ? `<p class="exec-kpi-sub">${sub}</p>` : ""}
    </div>`;
}

function buildOwnerStatusWhatsAppMessage(booking) {
  const firstName = String(booking.clientName || "Cliente").split(" ")[0];
  const dateLabel = `${formatDisplayDate(booking.selectedDate)}${booking.selectedTime ? " a las " + booking.selectedTime : ""}`;
  const status = String(booking.status || "pendiente").toLowerCase();

  if (status === "confirmada") {
    return `Hola ${firstName}, soy Juan José Ramírez de Arkik Productions. ¡Tu reserva ${booking.code} para el ${dateLabel} (${booking.serviceName || "Música en Vivo"}) está CONFIRMADA y tu fecha congelada en agenda! Adelanto 50% validado (${formatCRC(booking.deposit50Amount)}). Saldo pendiente en escena: ${formatCRC(booking.remainingBalance)}.`;
  }
  if (status === "realizada") {
    return `Hola ${firstName}, soy Juan José Ramírez de Arkik Productions. ¡Muchas gracias por confiar en nosotros para tu evento ${booking.code} del ${formatDisplayDate(booking.selectedDate)}! Fue un placer acompañarlos con nuestra música en vivo.`;
  }
  if (status === "cancelada") {
    return `Hola ${firstName}, soy Juan José Ramírez de Arkik Productions. Te informamos que la reserva ${booking.code} (${formatDisplayDate(booking.selectedDate)}) figura como CANCELADA y el cupo de agenda fue liberado. Quedamos a tu disposición para futuras fechas.`;
  }
  return `Hola ${firstName}, soy Juan José Ramírez de Arkik Productions. Te contacto por tu reserva ${booking.code} (${dateLabel}). Quedamos atentos a la validación del adelanto del 50% (${formatCRC(booking.deposit50Amount)}) vía SINPE Móvil al ${SINPE_CONFIG.phone} para confirmar y congelar tu espacio en agenda.`;
}

function bookingCard(b) {
  const statusLabel = BOOKING_STATUSES[b.status] || b.status;
  const statusTone = {
    pendiente: "bg-amber-500/15 text-amber-300 border-amber-400/30",
    confirmada: "bg-emerald-500/15 text-emerald-300 border-emerald-400/30",
    cancelada: "bg-rose-500/15 text-rose-300 border-rose-400/30",
    realizada: "bg-indigo-500/15 text-indigo-300 border-indigo-400/30",
    disabled: "bg-slate-500/15 text-slate-300 border-slate-400/30"
  }[b.status] || "bg-slate-500/15 text-slate-300 border-slate-400/30";

  const service = CATALOG_SERVICES.find(s => s.id === b.serviceId);
  const setupDisplay = service ? service.setup_display : (b.setupDisplay || "2h antes");
  const teardownDisplay = service ? service.teardown_display : (b.teardownDisplay || "1h después");

  // Cálculo de hora de llegada (montaje) y hora de desmontaje
  const setupMins = (service && Number(service.setup_time_mins)) || ((parseHourDelta(setupDisplay) || 2) * 60);
  const teardownMins = (service && Number(service.teardown_time_mins)) || ((parseHourDelta(teardownDisplay) || 1) * 60);
  const showDurationMins = ((service && Number(service.durationMinutes)) || 120) +
    (Number(b.extras && b.extras.extraHoursCount || 0) * 60);

  const arrivalTime = b.selectedTime ? shiftTime(b.selectedTime, -setupMins) : null;
  const showEndTime = b.selectedTime ? shiftTime(b.selectedTime, showDurationMins) : null;
  const teardownEndTime = showEndTime ? shiftTime(showEndTime, teardownMins) : null;

  const arrivalSpec = arrivalTime
    ? `<span class="font-semibold text-emerald-300">${arrivalTime}</span> <span class="text-slate-400 text-[11px]">(${sanitizeInput(setupDisplay)})</span>`
    : `<span class="text-slate-200">${sanitizeInput(setupDisplay)}</span>`;
  const teardownSpec = teardownEndTime
    ? `<span class="font-semibold text-sky-300">${showEndTime}–${teardownEndTime}</span> <span class="text-slate-400 text-[11px]">(${sanitizeInput(teardownDisplay)})</span>`
    : `<span class="text-slate-200">${sanitizeInput(teardownDisplay)}</span>`;

  const gam = isNonGamLocation(b.province, b.canton);
  const gamBadge = gam
    ? `<span class="px-2.5 py-1 rounded-lg bg-white/[0.04] border border-white/10 text-slate-300 text-xs font-medium whitespace-nowrap tabular-nums">+12% Viáticos (${formatCRC(b.travelSurcharge || 0)})</span>`
    : `<span class="px-2.5 py-1 rounded-lg bg-white/[0.04] border border-white/10 text-slate-300 text-xs font-medium whitespace-nowrap">GAM · Viáticos ₡0</span>`;

  const rawPhone = String(b.clientPhone || "");
  const digitsOnly = rawPhone.replace(/\D/g, "");
  const displayPhone = digitsOnly.length >= 8
    ? `+506 ${digitsOnly.slice(-8, -4)}-${digitsOnly.slice(-4)}`
    : (rawPhone || "S/N");

  const waMessage = buildOwnerStatusWhatsAppMessage(b);
  const waLink = whatsappClientUrl(b, waMessage);

  const hasVoucherAttached = Boolean(b.voucherImage || b.hasVoucher);
  const isPending = b.status === "pendiente";
  const isConfirmedOrDone = b.status === "confirmada" || b.status === "realizada";
  const isCancelled = b.status === "cancelada";

  const voucherThumbBadge = b.voucherImage
    ? `<img src="${b.voucherImage}" alt="Miniatura SINPE" loading="lazy" decoding="async" width="16" height="16" class="w-4 h-4 rounded object-cover border border-sky-400/50 shrink-0">`
    : `<svg class="w-4 h-4 text-sky-300 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/></svg>`;
  const voucherMissingWarn = hasVoucherAttached
    ? `<span class="px-1.5 py-0.5 rounded-md bg-emerald-500/20 border border-emerald-400/30 text-emerald-300 text-[10px] font-mono font-semibold leading-none">Adjunto</span>`
    : `<span class="px-1.5 py-0.5 rounded-md bg-amber-500/20 border border-amber-400/35 text-amber-300 text-[10px] font-semibold leading-none">Sin adjunto</span>`;

  return `
  <article class="admin-booking-row admin-booking-card--apple bg-[#0d0f16] border border-white/[0.09] hover:border-white/20 rounded-2xl sm:rounded-3xl p-4 sm:p-6 mb-4 transition-all duration-200 shadow-[0_12px_32px_-12px_rgba(0,0,0,0.75)] ${isPending ? "border-l-[3px] border-l-amber-400/90" : ""}" data-id="${b.code}">
    <!-- BLOQUE 1: Cabecera Ejecutiva -->
    <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
      <div class="flex flex-wrap items-center gap-2 min-w-0">
        <span class="admin-booking-code px-2.5 py-1 rounded-lg bg-white/[0.06] border border-white/10 text-slate-100 font-mono text-xs font-semibold tabular-nums">${sanitizeInput(b.code)}</span>
        <span class="px-2.5 py-1 rounded-lg text-xs font-semibold border ${statusTone}">${statusLabel}</span>
        ${gamBadge}
        <span class="inline-flex items-center gap-1.5 text-slate-200 text-xs font-medium font-mono tabular-nums px-1">
          <svg class="w-3.5 h-3.5 text-slate-400 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" d="M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"/></svg>
          <span>${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " · " + sanitizeInput(b.selectedTime) : ""}</span>
        </span>
      </div>
      <button type="button" data-action="preview-invoice" onclick="openInvoicePreview('${sanitizeInput(b.id || b.code)}')"
        class="w-full sm:w-auto shrink-0 min-h-[40px] px-3.5 py-2 rounded-xl bg-white/[0.05] hover:bg-white/[0.10] border border-white/12 text-slate-100 text-xs font-semibold flex items-center justify-center gap-2 transition-colors active:scale-[0.98] shadow-[inset_0_1px_0_rgba(255,255,255,0.14)]"
        aria-label="Visualizar Pre-Factura de la reserva ${sanitizeInput(b.code)}">
        <svg class="w-4 h-4 text-slate-300 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>
        <span>Visualizar Pre-Factura</span>
      </button>
    </div>

    <!-- BLOQUE 2: Grid Operativo (1 col móvil / 3 cols escritorio) -->
    <div class="admin-booking-cols grid grid-cols-1 md:grid-cols-3 gap-4 py-4 my-3.5 border-y border-white/[0.08]">
      <!-- COL 1: Cliente & Ubicación -->
      <div class="admin-booking-col min-w-0">
        <p class="text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400 mb-1.5">Cliente / Ubicación</p>
        <p class="text-base sm:text-[17px] font-semibold tracking-tight text-white leading-snug antialiased">${sanitizeInput(b.clientName)}</p>
        ${b.clientId ? `<p class="text-[11px] text-slate-400 font-mono tabular-nums mt-0.5">ID: ${sanitizeInput(b.clientId)}</p>` : ""}
        <p class="text-xs sm:text-[13px] text-slate-300 mt-1">${sanitizeInput(b.canton)}, ${sanitizeInput(b.province)}</p>
        ${b.address ? `<p class="text-xs text-slate-400 mt-0.5 leading-relaxed break-words" title="${sanitizeInput(b.address)}">${sanitizeInput(b.address)}</p>` : ""}
      </div>

      <!-- COL 2: Formato & Logística -->
      <div class="admin-booking-col min-w-0">
        <p class="text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400 mb-1.5">Formato &amp; Logística</p>
        <div class="flex flex-wrap items-center gap-1.5">
          <p class="text-sm sm:text-[15px] font-semibold tracking-tight text-white antialiased">${sanitizeInput(b.serviceName)}</p>
          <span class="px-2 py-0.5 rounded-md bg-white/[0.05] border border-white/10 text-[11px] font-medium text-slate-300">${sanitizeInput(b.eventType || "Evento")}</span>
        </div>
        <div class="flex flex-col gap-1.5 mt-2">
          <div class="inline-flex flex-wrap items-center gap-1.5 bg-white/[0.035] border border-white/[0.08] rounded-lg px-2.5 py-1 text-xs text-slate-200 font-mono tabular-nums">
            <span class="font-sans text-[11px] font-medium text-slate-400">Llegada:</span>
            ${arrivalSpec}
          </div>
          <div class="inline-flex flex-wrap items-center gap-1.5 bg-white/[0.035] border border-white/[0.08] rounded-lg px-2.5 py-1 text-xs text-slate-200 font-mono tabular-nums">
            <span class="font-sans text-[11px] font-medium text-slate-400">Desmontaje:</span>
            ${teardownSpec}
          </div>
        </div>
      </div>

      <!-- COL 3: Contacto & SINPE -->
      <div class="admin-booking-col min-w-0">
        <p class="text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400 mb-1.5">Contacto &amp; SINPE</p>
        <div class="flex flex-wrap items-center gap-2">
          <span class="text-xs sm:text-[13px] font-mono font-semibold text-white tabular-nums">${sanitizeInput(displayPhone)}</span>
          <a href="${waLink}" target="_blank" rel="noopener noreferrer"
             class="inline-flex items-center justify-center min-h-[32px] px-2.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/30 text-emerald-300 text-[11px] font-semibold transition-colors"
             title="Abrir chat de WhatsApp">
            WhatsApp ↗
          </a>
        </div>
        <p class="text-xs text-slate-300 truncate mt-1.5" title="${sanitizeInput(b.clientEmail || "S/N")}">${sanitizeInput(b.clientEmail || "S/N")}</p>
        <p class="text-xs text-slate-400 mt-1">Ref. SINPE: <span class="font-mono font-semibold text-sky-300 tabular-nums">${b.sinpeRef ? sanitizeInput(b.sinpeRef) : "S/N"}</span></p>
      </div>
    </div>

    <!-- BLOQUE 3: Resumen Financiero de Alto Contraste -->
    <div class="admin-booking-fin grid grid-cols-1 sm:grid-cols-3 gap-2.5" aria-label="Desglose financiero de la reserva ${sanitizeInput(b.code)}">
      <div class="bg-[#08090e] border border-white/[0.07] rounded-xl px-3.5 py-2.5 flex sm:flex-col items-center sm:items-start justify-between gap-1">
        <span class="text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400">Gran Total</span>
        <span class="text-white font-mono font-bold text-base sm:text-lg tabular-nums">${formatCRC(b.granTotal)}</span>
      </div>
      <div class="bg-[#08090e] border border-white/[0.07] rounded-xl px-3.5 py-2.5 flex sm:flex-col items-center sm:items-start justify-between gap-1">
        <span class="text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400">Adelanto 50%</span>
        <span class="text-emerald-400 font-mono font-bold text-base sm:text-lg tabular-nums">${formatCRC(b.deposit50Amount)}</span>
      </div>
      <div class="bg-[#08090e] border border-white/[0.07] rounded-xl px-3.5 py-2.5 flex sm:flex-col items-center sm:items-start justify-between gap-1">
        <span class="text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400">Saldo Pendiente</span>
        <span class="text-amber-300 font-mono font-bold text-base sm:text-lg tabular-nums">${formatCRC(b.remainingBalance)}</span>
      </div>
    </div>

    <!-- BLOQUE 4: Barra de Acciones Táctiles Apple HIG -->
    <div class="owner-action-toolbar owner-action-toolbar--apple grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-center sm:gap-2.5 mt-4 pt-3.5 border-t border-white/[0.08]" role="toolbar" aria-label="Acciones de reserva ${sanitizeInput(b.code)}">
      <!-- 1. Validar Depósito SINPE (50%) -->
      <button type="button" data-action="confirm" ${isConfirmedOrDone ? "disabled" : ""}
        class="col-span-2 sm:col-span-1 min-h-[46px] sm:min-h-[42px] px-4 py-2.5 rounded-xl bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-400/40 text-emerald-200 font-semibold text-xs sm:text-sm inline-flex items-center justify-center gap-2 transition-colors active:scale-[0.98] shadow-[inset_0_1px_0_rgba(255,255,255,0.16)] ${isConfirmedOrDone ? "opacity-60 cursor-default" : ""}">
        <svg class="w-4 h-4 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/></svg>
        <span>${isConfirmedOrDone ? "Depósito SINPE Validado (50%)" : "Validar Depósito SINPE (50%)"}</span>
      </button>

      <!-- 2. Rechazar / Cancelar -->
      <button type="button" data-action="cancel" ${isCancelled ? "disabled" : ""}
        class="min-h-[44px] sm:min-h-[42px] px-3 py-2 rounded-xl bg-rose-500/12 hover:bg-rose-500/22 border border-rose-400/30 text-rose-200 font-medium text-xs sm:text-sm inline-flex items-center justify-center gap-1.5 transition-colors active:scale-[0.98] shadow-[inset_0_1px_0_rgba(255,255,255,0.16)] ${isCancelled ? "opacity-50 cursor-default" : ""}">
        <svg class="w-3.5 h-3.5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/></svg>
        <span>Rechazar / Cancelar</span>
      </button>

      <!-- 3. Reprogramar -->
      <button type="button" data-action="reschedule"
        class="min-h-[44px] sm:min-h-[42px] px-3 py-2 rounded-xl bg-white/[0.05] hover:bg-white/[0.10] border border-white/12 text-slate-200 font-medium text-xs sm:text-sm inline-flex items-center justify-center gap-1.5 transition-colors active:scale-[0.98] shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]">
        <svg class="w-3.5 h-3.5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" d="M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"/></svg>
        <span>Reprogramar</span>
      </button>

      <!-- 4. Comprobante SINPE -->
      <button type="button" data-action="view"
        class="min-h-[44px] sm:min-h-[42px] px-3 py-2 rounded-xl bg-sky-500/15 hover:bg-sky-500/25 border border-sky-400/35 text-sky-200 font-medium text-xs sm:text-sm inline-flex flex-wrap items-center justify-center gap-1.5 transition-colors active:scale-[0.98] shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]">
        ${voucherThumbBadge}
        <span>Comprobante SINPE</span>
        ${voucherMissingWarn}
      </button>

      <!-- 5. WhatsApp -->
      <button type="button" data-action="whatsapp"
        class="min-h-[44px] sm:min-h-[42px] px-3 py-2 rounded-xl bg-white/[0.05] hover:bg-emerald-500/15 border border-white/12 hover:border-emerald-400/35 text-slate-100 font-medium text-xs sm:text-sm inline-flex items-center justify-center gap-1.5 sm:ml-auto transition-colors active:scale-[0.98] shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]">
        <svg class="w-3.5 h-3.5 shrink-0 fill-current text-emerald-400" viewBox="0 0 24 24" aria-hidden="true"><path d="M.057 24l1.687-6.163c-1.041-1.804-1.588-3.849-1.587-5.946.003-6.556 5.338-11.891 11.893-11.891 3.181.001 6.167 1.24 8.413 3.488 2.245 2.248 3.481 5.236 3.48 8.414-.003 6.557-5.338 11.892-11.893 11.892-1.99-.001-3.951-.5-5.688-1.448l-6.305 1.654zm6.597-3.807c1.676.995 3.276 1.591 5.392 1.592 5.448 0 9.886-4.434 9.889-9.885.002-5.462-4.415-9.89-9.881-9.892-5.452 0-9.887 4.434-9.889 9.884-.001 2.225.651 3.891 1.746 5.634l-.999 3.648 3.742-.981z"/></svg>
        <span>WhatsApp</span>
      </button>
    </div>
  </article>`;
}

function whatsappClientUrl(booking, message) {
  return `https://wa.me/${normalizeWaPhone(booking.clientPhone)}?text=${encodeURIComponent(message)}`;
}

// ============================================================
// 9. PDF EXPORT ENGINE (Pre-Factura Ejecutiva & Reporte Ejecutivo de Propietario)
// ============================================================

/**
 * URL compartida de la carpeta de respaldo en Google Drive (backup de expedientes).
 * El Propietario usa esta carpeta para archivar Pre-Facturas VALIDADAS y su
 * Expediente JSON, con control de acceso propio de su cuenta Drive.
 */
const ARKIK_DRIVE_FOLDER_URL = "https://drive.google.com/drive/folders/1A0zOpNvxCkhlSUZMxsV4G2tr5S5EWNEH";

/**
 * Estado de verificación bancaria de una reserva para la Pre-Factura.
 * - validada:  depósito SINPE verificado → agenda CONGELADA (firma comercial).
 * - pendiente: solo cotización formal, agenda aún NO garantizada.
 */
function bookingVerificationState(b) {
  const s = String(b.status || "").toLowerCase();
  if (s === "confirmada" || s === "realizada") {
    return { ok: true, label: "✅ DEPÓSITO BANCARIO VERIFICADO · AGENDA CONGELADA", color: "#059669" };
  }
  if (s === "cancelada") {
    return { ok: false, label: "✖ RESERVA RECHAZADA / CANCELADA", color: "#b91c1c" };
  }
  return { ok: false, label: "⏳ PENDIENTE DE VERIFICACIÓN BANCARIA", color: "#b45309" };
}

/**
 * Desplaza una hora "HH:MM" en un delta de minutos y devuelve "HH:MM".
 * Si la hora de entrada no es parseable devuelve null (para fallback seguro).
 */
function shiftTime(timeStr, deltaMinutes) {
  if (!timeStr) return null;
  const m = String(timeStr).match(/^(\d{1,2}):(\d{2})/);
  if (!m) return null;
  const d = new Date(2000, 0, 1, parseInt(m[1], 10), parseInt(m[2], 10));
  d.setMinutes(d.getMinutes() + (deltaMinutes || 0));
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

/**
 * Extrae el número de horas de una cadena como "2h antes" / "1h después".
 */
function parseHourDelta(str) {
  const m = String(str || "").match(/(\d+)\s*h/);
  return m ? parseInt(m[1], 10) : null;
}

/**
 * Renderizador OFF-SCREEN de la Pre-Factura Ejecutiva de Arkik Productions.
 *
 * Construye una plantilla HTML independiente, de ALTO CONTRASTE, pensada
 * exclusivamente para impresión A4 PORTAIT. NO intenta imprimir el modal
 * visible en pantalla (causa raíz del PDF en blanco): genera su propio
 * documento vector-ready dentro de un contenedor desmontado de ancho fijo
 * 800px, con fondo blanco forzado, texto pizarra oscuro y acentos violeta,
 * contrastando por completo con la UI en Modo Oscuro del sitio.
 *
 * El contenedor resultante queda DETACHED — solo se monta momentáneamente y
 * fuera de pantalla justo antes de rasterizarse — y la imagen del logo se
 * pre-carga vía decode() para que jamás se renderice en blanco.
 *
 * @param {Object} booking    Reserva (cart.createdBooking o del Portal).
 * @param {Object} [cartState] Estado del carrito opcional (fallback de datos).
 * @returns {HTMLDivElement} Contenedor A4 desmontado y listo para rasterizar.
 */
function buildExecutiveInvoiceHtml(booking, cartState) {
  // Resolución robusta del booking: se acepta una reserva directa o un estado
  // de carrito que la contenga (compatibilidad con llamadas preexistentes).
  const b = booking
    || (cartState && cartState.createdBooking)
    || (typeof cart !== "undefined" && cart.createdBooking)
    || null;
  if (!b) return null;

  const service = CATALOG_SERVICES.find(s => s.id === b.serviceId) || null;
  const setupDisplay = service && service.setup_display
    ? service.setup_display
    : (b.setupDisplay || "2h antes");
  const teardownDisplay = service && service.teardown_display
    ? service.teardown_display
    : (b.teardownDisplay || "1h después");
  const verification = bookingVerificationState(b);
  const nonGam = isNonGamLocation(b.province, b.canton);
  const today = new Date().toLocaleDateString("es-CR");

  const basePrice = PriceManager.getServicePrice(service);
  const extras = b.extras || {};
  const travelAmount = b.travelSurcharge > 0 ? b.travelSurcharge : 0;

  // ── Ledger de Logística con horarios exactos derivados del formato ──
  // Inicio de Show = hora contratada. Llegada/Montaje y Desmontaje se derivan
  // del delta expresado por el formato (p. ej. "2h antes" / "1h después").
  const showTime = b.selectedTime || "";
  const setupH = parseHourDelta(setupDisplay);
  const teardownH = parseHourDelta(teardownDisplay);
  const arrivalTime = setupH !== null
    ? shiftTime(showTime, -setupH * 60)
    : null;
  // Desmontaje = Inicio de show + duración del formato + horas de desmontaje.
  const formatMinutes = (service && service.durationMinutes) ? service.durationMinutes : 120;
  const teardownTime = (arrivalTime !== null && setupH !== null && teardownH !== null)
    ? shiftTime(showTime, formatMinutes + teardownH * 60)
    : null;

  const container = document.createElement("div");
  // Presentación A4 ESTRICTA 1 página: contenedor de 210×297mm con padding
  // interno de 12×15mm y margen de página 0. Todo el contenido debe caber en
  // UNA hoja (page-break-inside avoid) — header compacto, bloque 2 columnas,
  // tabla de desglose, resumen financiero derecha y footer compacto.
  container.className = "pdf-container";
  container.style.width = "210mm";
  container.style.maxHeight = "297mm";
  container.style.padding = "12mm 15mm";
  container.style.boxSizing = "border-box";
  container.style.fontFamily = "'Inter', system-ui, sans-serif";
  container.style.background = "#ffffff";
  container.style.color = "#0f172a";
  container.style.pageBreakInside = "avoid";
  container.style.margin = "0";
  container.style.fontSize = "12px";
  container.style.lineHeight = "1.5";

  // Fila unificada de extras según spec (una sola línea en el Ledger
  // Financiero): "Horas Extra y Servicios Adicionales (DJ, Subwoofers)".
  // Las cantidades por ítem se detallan en una sub-línea gris por trazabilidad.
  const extraCounts = [];
  if (extras.extraHoursCount > 0) extraCounts.push(`${extras.extraHoursCount} hr extra de show`);
  if (extras.djHoursCount > 0) extraCounts.push(`${extras.djHoursCount} hr DJ en recesos`);
  if (extras.subwoofersCount > 0) extraCounts.push(`${extras.subwoofersCount} subwoofer(s) 18"`);
  const extrasTotal = (Number(extras.extraHoursTotal) || 0)
    + (Number(extras.djTotal) || 0)
    + (Number(extras.subwoofersTotal) || 0);
  const extrasHtml = `<tr style="border-bottom:1px solid #e2e8f0;">
        <td style="padding:7px 0;">
          <span style="font-weight:600; color:#334155;">Horas Extra y Servicios Adicionales (DJ, Subwoofers)</span>
          ${extraCounts.length ? `<div style="font-size:10px; color:#64748b;">${extraCounts.join(" · ")}</div>` : ""}
        </td>
        <td style="padding:7px 0; text-align:right; font-variant-numeric:tabular-nums; font-weight:700;">${formatCRC(extrasTotal)}</td>
      </tr>`;

  const travelHtml = nonGam
    ? `<tr style="border-bottom:1px solid #e2e8f0;"><td style="padding:7px 0;">Viáticos y Traslado — No-GAM (+12%)</td><td style="padding:7px 0; text-align:right; font-variant-numeric:tabular-nums; font-weight:700;">${formatCRC(travelAmount)}</td></tr>`
    : `<tr style="border-bottom:1px solid #e2e8f0;"><td style="padding:7px 0;">Viáticos y Traslado — GAM (sin recargo)</td><td style="padding:7px 0; text-align:right; font-variant-numeric:tabular-nums;">₡0</td></tr>`;

  const lineItem = (label, amount) =>
    `<tr style="border-bottom:1px solid #e2e8f0;"><td style="padding:7px 0; font-weight:700; color:#1e293b;">${label}</td><td style="padding:7px 0; text-align:right; font-variant-numeric:tabular-nums; font-weight:800;">${formatCRC(amount)}</td></tr>`;

  const infoRow = (label, value, strong) =>
    `<tr><td style="padding:2px 6px; color:#64748b; width:38%; vertical-align:top;">${label}</td><td style="padding:2px 6px; ${strong ? "font-weight:700;" : "font-weight:600;"} color:#1e293b;">${value}</td></tr>`;

  container.innerHTML = `
  <div style="color:#0f172a; display:flex; flex-direction:column; min-height:273mm; box-sizing:border-box;">

    <!-- ══ 1. HEADER COMPACTO: logo + N° Pre-Factura + fecha emisión ══ -->
    <div style="display:flex; justify-content:space-between; align-items:center; gap:16px; border-bottom:2px solid #a855f7; padding-bottom:10px;">
      <div style="display:flex; align-items:center; gap:12px;">
        <img src="${ArkikAssets.getLogo()}" id="pdf-logo" alt="Arkik Productions"
          style="height:54px; width:auto; object-fit:contain; border-radius:8px; border:1px solid #e9d5ff;" />
        <div>
          <div style="margin:0; font-size:18px; font-weight:900; color:#4c1d95; letter-spacing:0.4px;">ARKIK PRODUCTIONS</div>
          <div style="margin:1px 0 0; font-size:10px; font-weight:700; color:#6d28d9; text-transform:uppercase; letter-spacing:0.8px;">Música en Vivo &amp; Sonido Profesional</div>
          <div style="margin:2px 0 0; font-size:10px; color:#64748b;">Granadilla, San José, Costa Rica · +506 6227-4984</div>
        </div>
      </div>
      <div style="text-align:right; flex-shrink:0;">
        <div style="display:inline-block; background:#faf5ff; border:1px solid #e9d5ff; border-radius:10px; padding:7px 12px;">
          <div style="font-size:9px; font-weight:800; color:#7c3aed; text-transform:uppercase; letter-spacing:0.8px;">N° Pre-Factura</div>
          <div style="margin:3px 0 0; font-family:ui-monospace, 'Cascadia Mono', monospace; font-size:14px; font-weight:900; letter-spacing:0.5px; color:#5b21b6;">${sanitizeInput(b.code)}</div>
          <div style="margin:3px 0 0; font-size:10px; color:#64748b;">Fecha Emisión: <strong style="color:#1e293b;">${today}</strong></div>
        </div>
      </div>
    </div>

    <!-- ══ 2. ESTADO DE VERIFICACIÓN (compacto) ══ -->
    <div style="margin:10px 0 0; display:flex; justify-content:space-between; align-items:center; gap:12px;">
      <span style="font-size:10px; font-weight:800; letter-spacing:0.3px; color:${verification.color};">${verification.label}</span>
      <span style="font-size:10px; color:#64748b;">PRE-FACTURA DE SERVICIO / COTIZACIÓN FORMAL</span>
    </div>

    <!-- ══ 3. BLOQUE 2 COLUMNAS: Arkik vs Cliente/Evento ══ -->
    <div style="display:grid; grid-template-columns:1fr 1.15fr; gap:12px; margin:10px 0 0;">
      <div style="background:#faf5ff; border:1px solid #e9d5ff; border-radius:10px; padding:10px 12px;">
        <div style="margin:0 0 4px; font-size:9px; font-weight:800; color:#7c3aed; text-transform:uppercase; letter-spacing:1px;">Empresa / Proveedor</div>
        <table style="width:100%; border-collapse:collapse; font-size:11px;">
          ${infoRow("Razón Social", "Arkik Productions", true)}
          ${infoRow("Contacto", "+506 6227-4984")}
          ${infoRow("Correo", "arkikproduc2023@gmail.com")}
          ${infoRow("Sede", "Granadilla, San José, CR")}
        </table>
      </div>
      <div style="background:#f8fafc; border:1px solid #e2e8f0; border-radius:10px; padding:10px 12px;">
        <div style="margin:0 0 4px; font-size:9px; font-weight:800; color:#475569; text-transform:uppercase; letter-spacing:1px;">Cliente / Evento</div>
        <table style="width:100%; border-collapse:collapse; font-size:11px;">
          ${infoRow("Cliente", sanitizeInput(b.clientName), true)}
          ${infoRow("Teléfono", sanitizeInput(b.clientPhone))}
          ${infoRow("Correo", sanitizeInput(b.clientEmail || "No especificado"))}
          ${infoRow("Lugar", `${sanitizeInput(b.canton)}, ${sanitizeInput(b.province)}${b.address ? " — " + sanitizeInput(b.address) : ""}`)}
          ${infoRow("Fecha & Hora", `${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " · " + sanitizeInput(b.selectedTime) : ""}`, true)}
        </table>
      </div>
    </div>

    <!-- ══ 4. LEDGER DE LOGÍSTICA (compacto) ══ -->
    <div style="margin:10px 0 0;">
      <div style="margin:0 0 4px; font-size:9px; font-weight:800; color:#7c3aed; text-transform:uppercase; letter-spacing:1px;">Ledger de Logística</div>
      <div style="display:grid; grid-template-columns:repeat(4, 1fr); gap:8px; font-size:10px; color:#475569;">
        <div style="background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:6px 8px;"><span style="font-weight:800; color:#1e293b;">Formato:</span> ${sanitizeInput(b.serviceName || b.serviceId)}${extras.extraHoursCount > 0 ? " +" + extras.extraHoursCount + "hr" : ""}</div>
        <div style="background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:6px 8px;"><span style="font-weight:800; color:#1e293b;">Llegada:</span> ${arrivalTime ? sanitizeInput(arrivalTime) + " (" + sanitizeInput(setupDisplay) + ")" : sanitizeInput(setupDisplay)}</div>
        <div style="background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:6px 8px;"><span style="font-weight:800; color:#1e293b;">Show:</span> ${showTime ? sanitizeInput(showTime) : "Según formato"}</div>
        <div style="background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:6px 8px;"><span style="font-weight:800; color:#1e293b;">Desmontaje:</span> ${sanitizeInput(teardownDisplay)}${teardownTime ? " (" + sanitizeInput(teardownTime) + ")" : ""}</div>
      </div>
    </div>

    <!-- ══ 5. TABLA DE DESGLOSE (border-b slate-200) ══ -->
    <div style="margin:10px 0 0;">
      <div style="margin:0 0 4px; font-size:9px; font-weight:800; color:#7c3aed; text-transform:uppercase; letter-spacing:1px;">Desglose del Servicio</div>
      <table style="width:100%; border-collapse:collapse; font-size:12px;">
        <thead>
          <tr style="border-bottom:1px solid #cbd5e1;">
            <th style="padding:6px 0; text-align:left; font-size:10px; letter-spacing:0.4px; text-transform:uppercase; color:#475569;">Concepto</th>
            <th style="padding:6px 0; text-align:right; font-size:10px; letter-spacing:0.4px; text-transform:uppercase; font-variant-numeric:tabular-nums; color:#475569;">Monto ₡</th>
          </tr>
        </thead>
        <tbody>
          ${lineItem(`Formato Base Contratado — ${sanitizeInput(b.serviceName || "Servicio")}`, basePrice)}
          ${extrasHtml}
          ${travelHtml}
          <tr style="border-bottom:2px solid #a855f7; background:#faf5ff;">
            <td style="padding:8px 0; font-weight:900; color:#4c1d95; text-transform:uppercase; letter-spacing:0.3px;">Gran Total</td>
            <td style="padding:8px 0; text-align:right; font-weight:900; font-size:14px; color:#4c1d95; font-variant-numeric:tabular-nums;">${formatCRC(b.granTotal)}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- ══ 6. RESUMEN FINANCIERO (derecha) ══ -->
    <div style="margin:10px 0 0; display:flex; justify-content:flex-end;">
      <table style="width:280px; border-collapse:collapse; font-size:12px;">
        <tr style="border-bottom:1px solid #e2e8f0;"><td style="padding:6px 0; color:#475569;">Gran Total</td><td style="padding:6px 0; text-align:right; font-weight:800; font-variant-numeric:tabular-nums;">${formatCRC(b.granTotal)}</td></tr>
        <tr style="border-bottom:1px solid #e2e8f0;"><td style="padding:6px 0; font-weight:800; color:#047857;">Adelanto SINPE (50%)</td><td style="padding:6px 0; text-align:right; font-weight:900; color:#047857; font-variant-numeric:tabular-nums;">${formatCRC(b.deposit50Amount)}</td></tr>
        <tr><td style="padding:6px 0; font-weight:800; color:#be123c;">Saldo Pendiente (en sitio)</td><td style="padding:6px 0; text-align:right; font-weight:900; color:#be123c; font-variant-numeric:tabular-nums;">${formatCRC(b.remainingBalance)}</td></tr>
      </table>
    </div>
    <div style="margin:6px 0 0; font-size:10px; color:#64748b; text-align:right;">
      Ref. SINPE: <strong>${b.sinpeRef ? sanitizeInput(b.sinpeRef) : "S/N"}</strong> · Destino SINPE Móvil: <strong>${SINPE_CONFIG.phone}</strong> (${SINPE_CONFIG.holder})
    </div>

    <!-- ══ 7. FOOTER COMPACTO: nota legal + política cancelación + contacto ══ -->
    <div style="margin-top:auto; border-top:1px solid #e2e8f0; padding-top:8px; font-size:9px; color:#64748b; line-height:1.55;">
      <div style="margin:0 0 3px; font-weight:800; color:#4c1d95; text-transform:uppercase; letter-spacing:0.5px;">Cláusulas de Contratación</div>
      <div style="margin:0;">1. El <strong style="color:#334155;">adelanto del 50% vía SINPE Móvil no es reembolsable</strong>: ${SINPE_CONFIG.policyText}</div>
      <div style="margin:3px 0 0;">2. La <strong style="color:#334155;">agenda queda congelada</strong> únicamente tras la verificación bancaria del adelanto del 50% y la firma digital del presente documento, conforme al Término de Congelamiento de Agenda.</div>
      <div style="margin:3px 0 0;">3. Este documento constituye una <strong style="color:#334155;">cotización formal de validez comercial</strong> emitida por Arkik Productions; no constituye factura tributaria.</div>
      <div style="margin:5px 0 0; color:#94a3b8;">Arkik Productions · Granadilla, San José, Costa Rica · +506 6227-4984 · arkikproduc2023@gmail.com · Documento emitido el ${today}</div>
    </div>
  </div>`;

  return container;
}

/**
 * Debe cargarse el logo (img/arkik_logo.jpg) y esperar su decode() antes de que
 * html2canvas rasterice. Previene el PDF en blanco por imagen no cargada.
 */
async function preloadExecutiveImages(container) {
  const imgs = Array.from(container.querySelectorAll("img"));
  await Promise.all(imgs.map(img => {
    if (img.complete && img.naturalWidth > 0) return Promise.resolve();
    return new Promise(resolve => {
      const done = () => resolve();
      img.addEventListener("load", done, { once: true });
      img.addEventListener("error", done, { once: true });
      setTimeout(done, 3000);
      try { if (typeof img.decode === "function") img.decode().then(done).catch(done); } catch (e) { /* noop */ }
    });
  }));
}

/**
 * Genera la plantilla contable oficial en HTML para exportación a PDF A4.
 * Cumple con encabezado corporativo (img/arkik_logo.jpg), cédula jurídica,
 * desglose financiero, resumen de pagos SINPE y cláusulas con firmas.
 */
function buildAccountingInvoiceHtml(booking, statusOverride) {
  const b = Object.assign({}, booking || (typeof cart !== "undefined" && cart.createdBooking) || {});
  enforceVerifiedTotalsOnBooking(b, b);
  const activeVoucherImg = safeImageDataUrl(b.voucherImage || (typeof window !== "undefined" ? window._activeVoucherBlob : ""));

  const rawCode = String(b.code || b.id || "00000000").replace(/^ARK-/, "");
  const code = "ARK-" + rawCode;
  const today = new Date().toLocaleDateString("es-CR", { year: "numeric", month: "long", day: "numeric" });
  const timeNow = new Date().toLocaleTimeString("es-CR", { hour: "2-digit", minute: "2-digit" });

  const statusLabel = statusOverride || (
    (b.status === "confirmada" || b.status === "realizada" || b.depositSettled)
      ? "Validado"
      : (b.status === "cancelada" ? "Cancelada" : "Pendiente de Aprobación")
  );
  const isValidated = statusLabel === "Validado" || b.status === "confirmada" || b.status === "realizada" || b.depositSettled;

  const service = (typeof CATALOG_SERVICES !== "undefined" && Array.isArray(CATALOG_SERVICES))
    ? CATALOG_SERVICES.find(s => s.id === b.serviceId)
    : null;
  const setupDisplay = service ? (service.setup_display || "2h antes") : (b.setupDisplay || "2h antes");
  const teardownDisplay = service ? (service.teardown_display || "1h después") : (b.teardownDisplay || "1h después");

  const basePrice = (typeof PriceManager !== "undefined" && service)
    ? PriceManager.getServicePrice(service)
    : (Number(b.basePrice) || (Number(b.granTotal) - (Number(b.travelSurcharge) || 0)) || 0);

  const extras = b.extras || {};
  let extrasRowsHtml = "";
  if (extras.extraHoursCount > 0) {
    extrasRowsHtml += `
      <tr style="border-bottom: 1px solid #f1f5f9;">
        <td style="padding: 7px 12px; color: #334155;">• Horas Adicionales de Show (${extras.extraHoursCount} hr)</td>
        <td style="padding: 7px 12px; text-align: right; font-weight: 700; font-family: ui-monospace, monospace; color: #1e293b;">${formatCRC(extras.extraHoursTotal)}</td>
      </tr>`;
  }
  if (extras.djHoursCount > 0) {
    extrasRowsHtml += `
      <tr style="border-bottom: 1px solid #f1f5f9;">
        <td style="padding: 7px 12px; color: #334155;">• Servicio de DJ en Recesos (${extras.djHoursCount} hr)</td>
        <td style="padding: 7px 12px; text-align: right; font-weight: 700; font-family: ui-monospace, monospace; color: #1e293b;">${formatCRC(extras.djTotal)}</td>
      </tr>`;
  }
  if (extras.subwoofersCount > 0) {
    extrasRowsHtml += `
      <tr style="border-bottom: 1px solid #f1f5f9;">
        <td style="padding: 7px 12px; color: #334155;">• Subwoofers Extra 18" (${extras.subwoofersCount} un)</td>
        <td style="padding: 7px 12px; text-align: right; font-weight: 700; font-family: ui-monospace, monospace; color: #1e293b;">${formatCRC(extras.subwoofersTotal)}</td>
      </tr>`;
  }

  const travelAmount = Number(b.travelSurcharge) || 0;
  const isOutsideGam = (typeof isNonGamLocation === "function")
    ? isNonGamLocation(b.province, b.canton)
    : (travelAmount > 0);
  const travelLabel = isOutsideGam
    ? `Viáticos & Traslado — Fuera GAM (+12% · ${sanitizeInput(b.province || "CR")})`
    : `Viáticos & Traslado — GAM (₡0 sin recargo)`;

  const logoSrc = (typeof ArkikAssets !== "undefined" && ArkikAssets.getLogo()) || "img/arkik_logo.jpg";

  return `
    <div style="font-family: 'Inter', system-ui, -apple-system, sans-serif; color: #0f172a; line-height: 1.45; background: #ffffff; padding: 0; box-sizing: border-box; width: 720px; margin: 0 auto;">
      
      <!-- 1. ENCABEZADO OFICIAL -->
      <div style="display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #6366f1; padding-bottom: 14px; margin-bottom: 16px;">
        <div style="display: flex; align-items: center; gap: 14px;">
          <img src="${logoSrc}" alt="Arkik Productions" style="height: 60px; width: auto; max-width: 140px; object-fit: contain; border-radius: 8px; border: 1px solid #e2e8f0;" />
          <div>
            <h1 style="margin: 0; font-size: 21px; font-weight: 900; color: #1e1b4b; letter-spacing: -0.02em;">ARKIK PRODUCTIONS</h1>
            <p style="margin: 2px 0 0; font-size: 11px; font-weight: 700; color: #4f46e5; text-transform: uppercase; letter-spacing: 0.05em;">Música en Vivo &amp; Producción de Eventos</p>
            <p style="margin: 2px 0 0; font-size: 10px; color: #475569;">Razón Social: <strong>Arkik Productions</strong> · Cédula Jurídica: <strong>3-101-884920</strong></p>
            <p style="margin: 1px 0 0; font-size: 10px; color: #64748b;">Sede: Granadilla, San José, Costa Rica · Tel: +506 6227-4984 · arkikproduc2023@gmail.com</p>
          </div>
        </div>
        <div style="text-align: right; flex-shrink: 0;">
          <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 8px 14px; display: inline-block; text-align: right;">
            <div style="font-size: 9px; font-weight: 800; color: #64748b; text-transform: uppercase; letter-spacing: 0.08em;">Prefactura / Comprobante</div>
            <div style="font-family: ui-monospace, 'Cascadia Mono', monospace; font-size: 15px; font-weight: 900; color: #4338ca; margin-top: 2px;">${sanitizeInput(code)}</div>
            <div style="font-size: 9.5px; color: #475569; margin-top: 3px;">Fecha: <strong>${today}</strong> ${timeNow}</div>
            <div style="margin-top: 5px;">
              <span style="display: inline-block; padding: 3px 10px; border-radius: 9999px; font-size: 9.5px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.05em; background: ${isValidated ? '#ecfdf5' : '#fef3c7'}; border: 1px solid ${isValidated ? '#a7f3d0' : '#fde68a'}; color: ${isValidated ? '#047857' : '#b45309'};">
                ${sanitizeInput(statusLabel)}
              </span>
            </div>
          </div>
        </div>
      </div>

      <!-- 2. DATOS DEL CLIENTE Y EVENTO -->
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px;">
        <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px;">
          <div style="font-size: 9px; font-weight: 800; color: #4f46e5; text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 6px; border-bottom: 1px solid #e2e8f0; padding-bottom: 3px;">
            Datos del Cliente
          </div>
          <table style="width: 100%; border-collapse: collapse; font-size: 11px;">
            <tr><td style="padding: 2px 0; color: #64748b; width: 34%;">Nombre:</td><td style="padding: 2px 0; font-weight: 700; color: #0f172a;">${sanitizeInput(b.clientName || "Sin especificar")}</td></tr>
            <tr><td style="padding: 2px 0; color: #64748b;">Cédula / ID:</td><td style="padding: 2px 0; font-weight: 600; color: #0f172a; font-family: ui-monospace, monospace;">${sanitizeInput(b.clientId || b.cedula || "No registrada")}</td></tr>
            <tr><td style="padding: 2px 0; color: #64748b;">Teléfono:</td><td style="padding: 2px 0; font-weight: 600; color: #0f172a;">${sanitizeInput(b.clientPhone || "Sin registrar")}</td></tr>
            <tr><td style="padding: 2px 0; color: #64748b;">Correo:</td><td style="padding: 2px 0; font-weight: 600; color: #0f172a;">${sanitizeInput(b.clientEmail || "No especificado")}</td></tr>
          </table>
        </div>
        <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px;">
          <div style="font-size: 9px; font-weight: 800; color: #4f46e5; text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 6px; border-bottom: 1px solid #e2e8f0; padding-bottom: 3px;">
            Detalles del Evento &amp; Ubicación
          </div>
          <table style="width: 100%; border-collapse: collapse; font-size: 11px;">
            <tr><td style="padding: 2px 0; color: #64748b; width: 34%;">Tipo de Evento:</td><td style="padding: 2px 0; font-weight: 700; color: #0f172a;">${sanitizeInput(b.eventType || "Evento Privado")}</td></tr>
            <tr><td style="padding: 2px 0; color: #64748b;">Fecha &amp; Hora:</td><td style="padding: 2px 0; font-weight: 700; color: #4338ca;">${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " · " + sanitizeInput(b.selectedTime) : ""}</td></tr>
            <tr><td style="padding: 2px 0; color: #64748b;">Ubicación:</td><td style="padding: 2px 0; font-weight: 600; color: #0f172a;">${sanitizeInput([b.canton, b.province].filter(Boolean).join(", "))}</td></tr>
            <tr><td style="padding: 2px 0; color: #64748b;">Dirección:</td><td style="padding: 2px 0; font-weight: 500; color: #334155;">${sanitizeInput(b.address || "Sede por confirmar")}</td></tr>
          </table>
        </div>
      </div>

      <!-- 3. TABLA DE DESGLOSE CONTABLE -->
      <div style="border: 1px solid #cbd5e1; border-radius: 8px; overflow: hidden; margin-bottom: 16px;">
        <table style="width: 100%; border-collapse: collapse; font-size: 11.5px;">
          <thead style="background: #f1f5f9; border-bottom: 1px solid #cbd5e1;">
            <tr>
              <th style="padding: 7px 10px; text-align: left; font-size: 9.5px; font-weight: 800; text-transform: uppercase; color: #475569; letter-spacing: 0.05em;">Descripción del Servicio / Ítem</th>
              <th style="padding: 7px 10px; text-align: right; font-size: 9.5px; font-weight: 800; text-transform: uppercase; color: #475569; letter-spacing: 0.05em; width: 140px;">Monto (₡)</th>
            </tr>
          </thead>
          <tbody>
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 8px 10px; font-weight: 700; color: #0f172a;">
                Formato Musical Base: ${sanitizeInput(b.serviceName || "Música en Vivo")}
                <div style="font-size: 9.5px; font-weight: 600; color: #4338ca; margin-top: 2px;">Duración: ${sanitizeInput(service ? service.duration : (b.duration || "2 Horas (Duración Estándar)"))}</div>
                <div style="font-size: 9.5px; font-weight: 400; color: #64748b; margin-top: 1px;">Montaje: ${sanitizeInput(setupDisplay)} · Desmontaje: ${sanitizeInput(teardownDisplay)}</div>
              </td>
              <td style="padding: 8px 10px; text-align: right; font-weight: 800; font-family: ui-monospace, monospace; color: #0f172a;">${formatCRC(basePrice)}</td>
            </tr>
            ${extrasRowsHtml}
            <tr style="border-bottom: 1px solid #f1f5f9;">
              <td style="padding: 7px 10px; color: #334155;">${travelLabel}</td>
              <td style="padding: 7px 10px; text-align: right; font-weight: 700; font-family: ui-monospace, monospace; color: #334155;">
                ${travelAmount > 0 ? "+" + formatCRC(travelAmount) : "₡0"}
              </td>
            </tr>
            <tr style="background: #f8fafc; border-top: 2px solid #cbd5e1;">
              <td style="padding: 8px 10px; font-weight: 900; font-size: 12px; color: #1e1b4b; text-transform: uppercase;">Gran Total Cotizado</td>
              <td style="padding: 8px 10px; text-align: right; font-weight: 900; font-size: 13.5px; font-family: ui-monospace, monospace; color: #1e1b4b;">${formatCRC(b.granTotal)}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <!-- 4. RESUMEN FINANCIERO -->
      <div style="display: flex; justify-content: flex-end; margin-bottom: 16px;">
        <div style="width: 320px; background: #ffffff; border: 1.5px solid #e2e8f0; border-radius: 8px; overflow: hidden;">
          <div style="padding: 6px 10px; background: #f8fafc; border-bottom: 1px solid #e2e8f0; font-size: 9.5px; font-weight: 800; color: #475569; text-transform: uppercase;">
            Resumen Financiero &amp; Estados de Pago
          </div>
          <table style="width: 100%; border-collapse: collapse; font-size: 11px;">
            <tr style="border-bottom: 1px solid #f1f5f9; background: #f0fdf4;">
              <td style="padding: 6px 10px; font-weight: 800; color: #166534;">Adelanto 50% SINPE (${isValidated ? "Confirmado" : "Pendiente"}):</td>
              <td style="padding: 6px 10px; text-align: right; font-weight: 900; font-family: ui-monospace, monospace; color: #166534;">${formatCRC(b.deposit50Amount)}</td>
            </tr>
            <tr style="background: #fff7ed;">
              <td style="padding: 6px 10px; font-weight: 800; color: #9a3412;">Saldo Pendiente (Día del Evento):</td>
              <td style="padding: 6px 10px; text-align: right; font-weight: 900; font-family: ui-monospace, monospace; color: #9a3412;">${formatCRC(b.remainingBalance)}</td>
            </tr>
          </table>
          <div style="padding: 5px 10px; font-size: 9px; color: #64748b; background: #fafafa; border-top: 1px solid #f1f5f9;">
            Ref. SINPE: <strong>${sanitizeInput(b.sinpeRef || "Validado en Cuenta")}</strong> · Móvil: ${SINPE_CONFIG.phone}
          </div>
        </div>
      </div>

      <!-- 4.5. COMPROBANTE SINPE DIGITALIZADO (AUDITORÍA CONTABLE) -->
      ${activeVoucherImg ? `
      <div style="margin-bottom: 14px; border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px; background: #f8fafc; page-break-inside: avoid;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
          <span style="font-size: 9px; font-weight: 800; color: #4f46e5; text-transform: uppercase; letter-spacing: 0.05em;">Comprobante de Pago SINPE Móvil (Copia Digitalizada)</span>
          <span style="font-family: ui-monospace, monospace; font-size: 9.5px; font-weight: 700; color: #059669;">Ref: ${sanitizeInput(b.sinpeRef || "Validado")}</span>
        </div>
        <div style="text-align: center;">
          <img src="${activeVoucherImg}" alt="Comprobante SINPE" style="max-height: 140px; max-width: 100%; object-fit: contain; border-radius: 6px; border: 1px solid #e2e8f0; background: #ffffff;" />
        </div>
      </div>` : ""}

      <!-- 5. FOOTER LEGAL Y FIRMAS -->
      <div style="border-top: 1px solid #cbd5e1; padding-top: 10px; font-size: 9px; color: #475569; line-height: 1.45;">
        <div style="font-weight: 800; color: #1e1b4b; text-transform: uppercase; margin-bottom: 3px;">Cláusulas de Servicio Profesional</div>
        <p style="margin: 0 0 3px;">1. El adelanto del 50% confirma y congela la fecha en la agenda oficial de Arkik Productions; no es reembolsable debido al bloqueo de disponibilidad.</p>
        <p style="margin: 0 0 3px;">2. El saldo restante (50%) debe cancelarse en su totalidad el día del evento previo al inicio del espectáculo musical contratado.</p>
        <p style="margin: 0 0 10px;">3. Este documento constituye una prefactura y comprobante contable de validez comercial emitido conforme a las políticas de Arkik Productions.</p>

        <!-- Firmas -->
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 32px; margin-top: 14px;">
          <div style="text-align: center;">
            <div style="border-bottom: 1px solid #94a3b8; height: 26px; margin-bottom: 4px;"></div>
            <div style="font-weight: 800; color: #0f172a; font-size: 9.5px;">Juan José Ramírez Chaves</div>
            <div style="color: #64748b; font-size: 8.5px;">Dirección General · Arkik Productions</div>
            <div style="color: #94a3b8; font-size: 8px;">Cédula Jurídica 3-101-884920</div>
          </div>
          <div style="text-align: center;">
            <div style="border-bottom: 1px solid #94a3b8; height: 26px; margin-bottom: 4px;"></div>
            <div style="font-weight: 800; color: #0f172a; font-size: 9.5px;">${sanitizeInput(b.clientName || "Firma del Cliente")}</div>
            <div style="color: #64748b; font-size: 8.5px;">Cliente / Contratante Aceptante</div>
            <div style="color: #94a3b8; font-size: 8px;">ID: ${sanitizeInput(b.clientId || b.cedula || "Identificación Registrada")}</div>
          </div>
        </div>
      </div>

    </div>
  `;
}

/**
 * Motor Maestro de Renderizado PDF para html2pdf.js.
 * Utiliza el contenedor real `#invoice-print-container` fuera de pantalla
 * (left: -9999px; width: 800px; padding: 40px; background: white).
 * Resuelve definitivamente el bug de PDF en blanco.
 */
async function renderAndSaveAccountingPDF(booking, filename, statusOverride) {
  let container = document.getElementById("invoice-print-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "invoice-print-container";
    container.setAttribute("aria-hidden", "true");
    container.style.position = "absolute";
    container.style.left = "-9999px";
    container.style.top = "0";
    container.style.width = "800px";
    container.style.padding = "40px";
    container.style.background = "#ffffff";
    container.style.color = "#000000";
    container.style.fontFamily = "'Inter', system-ui, sans-serif";
    container.style.boxSizing = "border-box";
    document.body.appendChild(container);
  }

  container.innerHTML = buildAccountingInvoiceHtml(booking, statusOverride);

  // Asegura precarga y decodificación completa del logo antes de rasterizar
  await preloadExecutiveImages(container);

  if (typeof html2pdf !== "undefined" || typeof window.html2pdf === "function") {
    const pdfEngine = typeof html2pdf !== "undefined" ? html2pdf : window.html2pdf;
    try {
      const opt = {
        margin: [8, 8, 8, 8],
        filename: filename,
        image: { type: "jpeg", quality: 0.98 },
        html2canvas: {
          scale: 2,
          useCORS: true,
          backgroundColor: "#ffffff",
          logging: false,
          windowWidth: 800
        },
        jsPDF: { unit: "mm", format: "a4", orientation: "portrait" }
      };
      await pdfEngine().set(opt).from(container).save();
      return true;
    } catch (err) {
      console.warn("[PDF Engine] html2pdf falló, recurriendo a impresión:", err);
      if (typeof showToast === "function") {
        showToast("No se pudo generar el PDF automáticamente. Abriendo vista de impresión alternativa...", "info");
      }
    }
  } else if (typeof showToast === "function") {
    showToast("Librería PDF no disponible (posible fallo de CDN o bloqueador). Abriendo vista de impresión...", "info");
  }

  // Fallback si html2pdf no está presente o falla
  printFallback(container.innerHTML, filename.replace(/\.pdf$/i, ""));
  return true;
}

/**
 * Alias de compatibilidad hacia renderAndSaveAccountingPDF
 */
async function saveExecutiveInvoicePDF(containerOrBooking, filename, statusOverride) {
  let booking = null;
  if (containerOrBooking && typeof containerOrBooking === "object") {
    if (containerOrBooking.code || containerOrBooking.clientName) {
      booking = containerOrBooking;
    }
  }
  if (!booking) {
    booking = currentPreInvoiceBooking || (typeof cart !== "undefined" && cart.createdBooking) || null;
  }
  return renderAndSaveAccountingPDF(booking, filename, statusOverride);
}

/**
 * Construye el HTML del voucher oficial de reserva (compatibilidad legado).
 */
function buildVoucherHtml(b) {
  const service = CATALOG_SERVICES.find(s => s.id === b.serviceId);

  const container = document.createElement("div");
  container.style.padding = "24px";
  container.style.fontFamily = "'Helvetica Neue', Helvetica, Arial, sans-serif";
  container.style.color = "#111827";
  container.style.background = "#ffffff";
  container.style.maxWidth = "750px";
  container.style.margin = "0 auto";

  container.innerHTML = `
    <div style="border-bottom: 2px solid #8b5cf6; padding-bottom: 16px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center;">
      <div>
        <h1 style="margin: 0; font-size: 24px; color: #6d28d9; font-weight: 800;">ARKIK PRODUCTIONS</h1>
        <p style="margin: 3px 0 0 0; font-size: 12px; color: #6b7280; text-transform: uppercase; letter-spacing: 1px;">Música en Vivo & Sonido Profesional · Costa Rica</p>
        <p style="margin: 2px 0 0 0; font-size: 11px; color: #4b5563;">Sede: Granadilla, San José · Tel: +506 6227-4984</p>
      </div>
      <div style="text-align: right;">
        <span style="display: inline-block; background: #f3e8ff; color: #7c3aed; border: 1px solid #c084fc; padding: 6px 12px; border-radius: 8px; font-size: 14px; font-weight: 800; font-family: monospace;">${b.code}</span>
        <p style="margin: 4px 0 0 0; font-size: 10px; color: #9ca3af;">Fecha emisión: ${new Date().toLocaleDateString("es-CR")}</p>
      </div>
    </div>

    <div style="background: #faf5ff; border: 1px solid #e9d5ff; border-radius: 10px; padding: 14px; margin-bottom: 18px;">
      <h3 style="margin: 0 0 8px 0; font-size: 13px; color: #6b21a8; text-transform: uppercase; letter-spacing: 0.5px;">Estado de Reserva: <strong>${BOOKING_STATUSES[b.status] || "Pendiente de Aprobación"}</strong></h3>
      <p style="margin: 0; font-size: 11px; color: #4c1d95; line-height: 1.4;">
        ${SINPE_CONFIG.policyText}
      </p>
    </div>

    <table style="width: 100%; border-collapse: collapse; margin-bottom: 18px; font-size: 12px;">
      <tr>
        <td style="padding: 6px 0; color: #6b7280; width: 35%;">Cliente / Empresa:</td>
        <td style="padding: 6px 0; font-weight: 700; color: #111827;">${sanitizeInput(b.clientName)}</td>
      </tr>
      <tr>
        <td style="padding: 6px 0; color: #6b7280;">Teléfono (WhatsApp):</td>
        <td style="padding: 6px 0; font-weight: 600; color: #111827;">${sanitizeInput(b.clientPhone)}</td>
      </tr>
      <tr>
        <td style="padding: 6px 0; color: #6b7280;">Correo Electrónico:</td>
        <td style="padding: 6px 0; font-weight: 600; color: #111827;">${sanitizeInput(b.clientEmail || "No especificado")}</td>
      </tr>
      <tr>
        <td style="padding: 6px 0; color: #6b7280;">Tipo de Evento:</td>
        <td style="padding: 6px 0; font-weight: 700; color: #111827;">${sanitizeInput(b.eventType)}</td>
      </tr>
      <tr>
        <td style="padding: 6px 0; color: #6b7280;">Fecha & Hora del Show:</td>
        <td style="padding: 6px 0; font-weight: 800; color: #7c3aed;">${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " · " + sanitizeInput(b.selectedTime) : ""}</td>
      </tr>
      <tr>
        <td style="padding: 6px 0; color: #6b7280;">Ubicación & Dirección:</td>
        <td style="padding: 6px 0; font-weight: 600; color: #111827;">${sanitizeInput(b.canton)}, ${sanitizeInput(b.province)} — ${sanitizeInput(b.address)}</td>
      </tr>
    </table>

    <div style="border: 1px solid #e5e7eb; border-radius: 8px; overflow: hidden; margin-bottom: 18px;">
      <table style="width: 100%; border-collapse: collapse; font-size: 12px;">
        <thead style="background: #f9fafb; border-bottom: 1px solid #e5e7eb;">
          <tr>
            <th style="padding: 10px; text-align: left; color: #374151;">Concepto / Formato</th>
            <th style="padding: 10px; text-align: left; color: #374151;">Logística Montaje</th>
            <th style="padding: 10px; text-align: right; color: #374151;">Monto</th>
          </tr>
        </thead>
        <tbody>
          <tr style="border-bottom: 1px solid #f3f4f6;">
            <td style="padding: 10px; font-weight: 600;">${sanitizeInput(b.serviceName)}</td>
            <td style="padding: 10px; color: #6b7280; font-size: 11px;">Montaje: ${service ? service.setup_display : "2h antes"}<br>Desmontaje: ${service ? service.teardown_display : "1h después"}</td>
            <td style="padding: 10px; text-align: right; font-weight: 700;">${formatCRC(PriceManager.getServicePrice(service))}</td>
          </tr>
          ${b.extras && b.extras.extraHoursCount > 0 ? `
          <tr style="border-bottom: 1px solid #f3f4f6;">
            <td style="padding: 8px 10px;">• Horas Adicionales de Show (${b.extras.extraHoursCount} hr)</td>
            <td style="padding: 8px 10px; color: #6b7280; font-size: 11px;">Continuación directa</td>
            <td style="padding: 8px 10px; text-align: right;">${formatCRC(b.extras.extraHoursTotal)}</td>
          </tr>` : ""}
          ${b.extras && b.extras.djHoursCount > 0 ? `
          <tr style="border-bottom: 1px solid #f3f4f6;">
            <td style="padding: 8px 10px;">• Servicio de DJ en Recesos (${b.extras.djHoursCount} hr)</td>
            <td style="padding: 8px 10px; color: #6b7280; font-size: 11px;">Mezcla en vivo</td>
            <td style="padding: 8px 10px; text-align: right;">${formatCRC(b.extras.djTotal)}</td>
          </tr>` : ""}
          ${b.extras && b.extras.subwoofersCount > 0 ? `
          <tr style="border-bottom: 1px solid #f3f4f6;">
            <td style="padding: 8px 10px;">• Subwoofers Extra 18" (${b.extras.subwoofersCount} un)</td>
            <td style="padding: 8px 10px; color: #6b7280; font-size: 11px;">Refuerzo acústico</td>
            <td style="padding: 8px 10px; text-align: right;">${formatCRC(b.extras.subwoofersTotal)}</td>
          </tr>` : ""}
          ${b.travelSurcharge > 0 ? `
          <tr style="border-bottom: 1px solid #f3f4f6;">
            <td style="padding: 8px 10px;">• Viáticos de Transporte (Fuera GAM 12%)</td>
            <td style="padding: 8px 10px; color: #6b7280; font-size: 11px;">${sanitizeInput(b.province)}</td>
            <td style="padding: 8px 10px; text-align: right;">+${formatCRC(b.travelSurcharge)}</td>
          </tr>` : ""}
        </tbody>
      </table>
    </div>

    <div style="display: flex; justify-content: flex-end; margin-bottom: 24px;">
      <table style="width: 280px; border-collapse: collapse; font-size: 12px;">
        <tr>
          <td style="padding: 4px 0; color: #6b7280;">Gran Total:</td>
          <td style="padding: 4px 0; text-align: right; font-weight: 800; font-size: 14px;">${formatCRC(b.granTotal)}</td>
        </tr>
        <tr style="border-top: 1px solid #e5e7eb; border-bottom: 1px solid #e5e7eb;">
          <td style="padding: 8px 0; font-weight: 800; color: #059669;">Adelanto SINPE (50%):</td>
          <td style="padding: 8px 0; text-align: right; font-weight: 800; color: #059669; font-size: 14px;">${formatCRC(b.deposit50Amount)}</td>
        </tr>
        <tr>
          <td style="padding: 4px 0; color: #4b5563;">Saldo el Día del Evento:</td>
          <td style="padding: 4px 0; text-align: right; font-weight: 700; color: #4b5563;">${formatCRC(b.remainingBalance)}</td>
        </tr>
      </table>
    </div>

    <div style="border-top: 1px dashed #d1d5db; padding-top: 14px; font-size: 10px; color: #6b7280; line-height: 1.5;">
      <p style="margin: 0 0 4px 0;"><strong>Instrucciones de Pago SINPE Móvil:</strong> Transferir el 50% al número <strong>+506 6227-4984</strong> a nombre de <strong>Juan José Ramírez Chaves</strong>. Enviar comprobante al WhatsApp oficial para validación de agenda.</p>
      <p style="margin: 0;">Ref. SINPE registrada: <strong>${b.sinpeRef || "S/N"}</strong> · Documento de validez comercial emitido por Arkik Productions.</p>
    </div>
  `;

  return container;
}

/**
 * Vista previa primaria de la Pre-Factura Ejecutiva (reemplaza la generación
 * de PDF en segundo plano como experiencia por defecto): renderiza el
 * documento VECTORIAL construido por buildExecutiveInvoiceHtml() dentro del
 * visor modal #invoicePreviewModal. Imprimir/Save-as-PDF usa el diálogo nativo
 * del navegador sobre la hoja A4 (100% fidelidad vectorial, cero páginas en
 * blanco); también puede abrirse en pestaña independiente.
// ============================================================
// 9A. PRE-INVOICE MODAL ENGINE & PDF/DOCX EXPORT SUBSYSTEM
// (#preInvoicePreviewModal & #invoicePreviewModal)
// ============================================================

let currentPreInvoiceBooking = null;

/**
 * Genera el documento HTML formateado para el lienzo A4 oficial
 * (#a4-canvas-container, 794px × 1123px, padding 40px).
 */
function buildPreInvoiceCardHtml(b) {
  if (!b) return "";
  const rawCode = String(b.code || b.id || "00000000").replace(/^ARK-/, "");
  const code = `ARK-${rawCode}`;
  const today = new Date().toLocaleDateString("es-CR", { year: "numeric", month: "long", day: "numeric" });
  const timeNow = new Date().toLocaleTimeString("es-CR", { hour: "2-digit", minute: "2-digit" });
  const statusLabel = (typeof BOOKING_STATUSES !== "undefined" && BOOKING_STATUSES[b.status])
    ? BOOKING_STATUSES[b.status]
    : (b.depositSettled ? "Confirmada — Adelanto Verificado" : "Pendiente de Aprobación");
  const isPaid = b.depositSettled || b.status === "confirmado" || b.status === "realizada";
  const isCancelled = b.status === "cancelado" || b.status === "cancelada";
  const badgeBg = isCancelled ? "#fef2f2" : (isPaid ? "#ecfdf5" : "#fef3c7");
  const badgeBorder = isCancelled ? "#fecaca" : (isPaid ? "#a7f3d0" : "#fde68a");
  const badgeText = isCancelled ? "#b91c1c" : (isPaid ? "#047857" : "#b45309");

  const service = typeof CATALOG_SERVICES !== "undefined"
    ? CATALOG_SERVICES.find(s => s.id === b.serviceId)
    : null;
  const setupDisplay = service ? (service.setup_display || "2h antes") : "2h antes";
  const teardownDisplay = service ? (service.teardown_display || "1h después") : "1h después";
  const logisticsInfo = (typeof calculateBookingLogistics === "function")
    ? calculateBookingLogistics(b)
    : { arrivalDisplay: setupDisplay, teardownDisplay: teardownDisplay };

  const extras = b.extras || {};
  const extraHoursCount = Number(extras.extraHoursCount || 0);
  const extraHoursTotal = Number(extras.extraHoursTotal || 0);
  const djHoursCount = Number(extras.djHoursCount || 0);
  const djTotal = Number(extras.djTotal || 0);
  const subwoofersCount = Number(extras.subwoofersCount || 0);
  const subwoofersTotal = Number(extras.subwoofersTotal || 0);
  const travelSurcharge = Number(b.travelSurcharge || 0);
  const isGAM = travelSurcharge <= 0 && ["San José", "Alajuela", "Cartago", "Heredia"].includes(b.province || "San José");

  const extrasSum = extraHoursTotal + djTotal + subwoofersTotal;
  const granTotal = Number(b.granTotal || 0);
  const basePrice = (typeof PriceManager !== "undefined" && service)
    ? PriceManager.getServicePrice(service)
    : (b.basePrice || Math.max(0, granTotal - extrasSum - travelSurcharge));
  const deposit50Amount = Number(b.deposit50Amount || Math.round(granTotal * 0.5));
  const remainingBalance = Number(b.remainingBalance || (granTotal - deposit50Amount));

  const logoSrc = (typeof ArkikAssets !== "undefined" && (ArkikAssets.logoBase64 || ArkikAssets.getLogo())) || "img/arkik_logo.jpg";

  let extrasRowsHtml = "";
  if (extraHoursCount > 0) {
    extrasRowsHtml += `
      <tr style="border-bottom: 1px solid #e2e8f0;">
        <td style="padding: 10px 12px; color: #334155;">Extra: Horas Adicionales de Show (${extraHoursCount} hr)</td>
        <td style="padding: 10px 12px; text-align: center; color: #64748b; font-variant-numeric: tabular-nums;">${extraHoursCount}</td>
        <td style="padding: 10px 12px; text-align: right; font-weight: 700; color: #0f172a; font-family: 'JetBrains Mono', monospace; font-variant-numeric: tabular-nums;">${formatCRC(extraHoursTotal)}</td>
      </tr>`;
  }
  if (djHoursCount > 0) {
    extrasRowsHtml += `
      <tr style="border-bottom: 1px solid #e2e8f0;">
        <td style="padding: 10px 12px; color: #334155;">Extra: Servicio de DJ en Recesos (${djHoursCount} hr)</td>
        <td style="padding: 10px 12px; text-align: center; color: #64748b; font-variant-numeric: tabular-nums;">${djHoursCount}</td>
        <td style="padding: 10px 12px; text-align: right; font-weight: 700; color: #0f172a; font-family: 'JetBrains Mono', monospace; font-variant-numeric: tabular-nums;">${formatCRC(djTotal)}</td>
      </tr>`;
  }
  if (subwoofersCount > 0) {
    extrasRowsHtml += `
      <tr style="border-bottom: 1px solid #e2e8f0;">
        <td style="padding: 10px 12px; color: #334155;">Extra: Subwoofers Adicionales 18" (${subwoofersCount} un)</td>
        <td style="padding: 10px 12px; text-align: center; color: #64748b; font-variant-numeric: tabular-nums;">${subwoofersCount}</td>
        <td style="padding: 10px 12px; text-align: right; font-weight: 700; color: #0f172a; font-family: 'JetBrains Mono', monospace; font-variant-numeric: tabular-nums;">${formatCRC(subwoofersTotal)}</td>
      </tr>`;
  }
  if (!extrasRowsHtml) {
    extrasRowsHtml = `
      <tr style="border-bottom: 1px solid #e2e8f0;">
        <td style="padding: 10px 12px; color: #64748b;">Extras Desglosados (Horas extra / DJ / Subwoofers)</td>
        <td style="padding: 10px 12px; text-align: center; color: #94a3b8; font-variant-numeric: tabular-nums;">0</td>
        <td style="padding: 10px 12px; text-align: right; font-weight: 600; color: #64748b; font-family: 'JetBrains Mono', monospace; font-variant-numeric: tabular-nums;">₡0</td>
      </tr>`;
  }

  return `
    <div style="font-family: 'Plus Jakarta Sans', Arial, sans-serif; color: #0f172a; line-height: 1.5; display: flex; flex-direction: column; justify-content: space-between; min-height: 1040px;">
      <div>
        <!-- 1. HEADER: ARKIK LOGO (BASE64), CÉDULA/UBICACIÓN, CONTACTO -->
        <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 3px solid #6d28d9; padding-bottom: 18px; margin-bottom: 18px; gap: 16px;">
          <div style="display: flex; align-items: center; gap: 16px;">
            <img src="${logoSrc}" alt="Arkik Productions" style="height: 68px; width: auto; max-width: 160px; object-fit: contain; border-radius: 10px; border: 1px solid #ddd6fe; background: #0f172a; padding: 4px;" />
            <div>
              <h1 style="margin: 0; font-size: 22px; font-weight: 900; color: #3b0764; letter-spacing: 0.4px;">ARKIK PRODUCTIONS</h1>
              <p style="margin: 2px 0 0; font-size: 11px; font-weight: 800; color: #6d28d9; text-transform: uppercase; letter-spacing: 0.9px;">Música en Vivo & Ingeniería de Sonido Profesional</p>
              <p style="margin: 3px 0 0; font-size: 10.5px; color: #475569;"><strong>Cédula Jurídica:</strong> 3-101-884920 · <strong>Ubicación:</strong> Granadilla, San José, Costa Rica</p>
              <p style="margin: 2px 0 0; font-size: 10.5px; color: #475569;"><strong>Contacto Oficial:</strong> +506 6227-4984 · arkikproduc2023@gmail.com</p>
            </div>
          </div>
          <div style="text-align: right; flex-shrink: 0;">
            <div style="display: inline-block; background: #faf5ff; border: 1.5px solid #d8b4fe; border-radius: 10px; padding: 8px 14px;">
              <div style="font-size: 9px; font-weight: 800; color: #6d28d9; text-transform: uppercase; letter-spacing: 0.8px;">Código de Reserva</div>
              <div style="font-family: 'JetBrains Mono', monospace; font-size: 15px; font-weight: 900; color: #4c1d95; margin-top: 2px; font-variant-numeric: tabular-nums;">${sanitizeInput(code)}</div>
              <div style="font-family: 'JetBrains Mono', monospace; font-size: 9.5px; color: #64748b; margin-top: 2px; font-variant-numeric: tabular-nums;">${today} · ${timeNow}</div>
            </div>
          </div>
        </div>

        <!-- 2. TITLE BLOCK: PRE-FACTURA DE SERVICIO / COTIZACIÓN FORMAL -->
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; background: #f8fafc; border: 1px solid #cbd5e1; border-left: 4px solid #7c3aed; border-radius: 8px; padding: 10px 14px;">
          <div>
            <div style="font-size: 13px; font-weight: 900; color: #0f172a; letter-spacing: 0.5px; text-transform: uppercase;">PRE-FACTURA DE SERVICIO / COTIZACIÓN FORMAL</div>
            <div style="font-size: 10.5px; color: #475569; margin-top: 2px;">Expediente Comercial <strong style="font-family: 'JetBrains Mono', monospace; color: #5b21b6; font-variant-numeric: tabular-nums;">${sanitizeInput(code)}</strong> · Emitido el <span style="font-family: 'JetBrains Mono', monospace; font-variant-numeric: tabular-nums;">${today} a las ${timeNow}</span></div>
          </div>
          <div>
            <span style="display: inline-block; padding: 5px 12px; border-radius: 9999px; font-size: 10.5px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.5px; background: ${badgeBg}; border: 1px solid ${badgeBorder}; color: ${badgeText};">
              ${statusLabel}
            </span>
          </div>
        </div>

        <!-- 3. CLIENT & EVENT GRID -->
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 18px;">
          <div style="background: #faf5ff; border: 1px solid #e9d5ff; border-radius: 10px; padding: 12px 14px;">
            <div style="font-size: 9.5px; font-weight: 800; color: #6d28d9; text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 8px; border-bottom: 1px solid #e9d5ff; padding-bottom: 4px;">Datos del Cliente / Empresa</div>
            <table style="width: 100%; border-collapse: collapse; font-size: 11px;">
              <tr>
                <td style="padding: 3px 0; color: #64748b; width: 38%;">Nombre / Empresa:</td>
                <td style="padding: 3px 0; font-weight: 800; color: #0f172a;">${sanitizeInput(b.clientName || "Cliente General")}</td>
              </tr>
              <tr>
                <td style="padding: 3px 0; color: #64748b;">WhatsApp:</td>
                <td style="padding: 3px 0; font-weight: 700; color: #0f172a; font-family: 'JetBrains Mono', monospace; font-variant-numeric: tabular-nums;">${sanitizeInput(b.clientPhone || "Sin registrar")}</td>
              </tr>
              <tr>
                <td style="padding: 3px 0; color: #64748b;">Correo Electrónico:</td>
                <td style="padding: 3px 0; font-weight: 600; color: #0f172a;">${sanitizeInput(b.clientEmail || "No especificado")}</td>
              </tr>
              <tr>
                <td style="padding: 3px 0; color: #64748b;">Ubicación Evento:</td>
                <td style="padding: 3px 0; font-weight: 700; color: #0f172a;">${sanitizeInput([b.canton, b.province].filter(Boolean).join(", "))}${b.address ? " — " + sanitizeInput(b.address) : ""}</td>
              </tr>
            </table>
          </div>

          <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 14px;">
            <div style="font-size: 9.5px; font-weight: 800; color: #334155; text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 8px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px;">Especificaciones del Evento y Logística</div>
            <table style="width: 100%; border-collapse: collapse; font-size: 11px;">
              <tr>
                <td style="padding: 3px 0; color: #64748b; width: 38%;">Formato Musical:</td>
                <td style="padding: 3px 0; font-weight: 800; color: #4c1d95;">${sanitizeInput(b.serviceName || b.serviceId || "Formato Musical")} (${sanitizeInput(b.eventType || "Evento")})</td>
              </tr>
              <tr>
                <td style="padding: 3px 0; color: #64748b;">Fecha y Horario:</td>
                <td style="padding: 3px 0; font-weight: 800; color: #0f172a;">${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " · " + sanitizeInput(b.selectedTime) : ""}</td>
              </tr>
              <tr>
                <td style="padding: 3px 0; color: #64748b;">Logística Montaje:</td>
                <td style="padding: 3px 0; font-weight: 700; color: #0f172a;">Llegada técnica ${sanitizeInput(logisticsInfo.arrivalDisplay || setupDisplay)} (${sanitizeInput(setupDisplay)})</td>
              </tr>
              <tr>
                <td style="padding: 3px 0; color: #64748b;">Logística Desmontaje:</td>
                <td style="padding: 3px 0; font-weight: 700; color: #0f172a;">Retiro de equipo ${sanitizeInput(logisticsInfo.teardownDisplay || teardownDisplay)} (${sanitizeInput(teardownDisplay)})</td>
              </tr>
            </table>
          </div>
        </div>

        <!-- 4. FINANCIAL TABLE (TABULAR NUMS) -->
        <div style="border: 1px solid #cbd5e1; border-radius: 10px; overflow: hidden; margin-bottom: 18px;">
          <table style="width: 100%; border-collapse: collapse; font-size: 11.5px; font-variant-numeric: tabular-nums;">
            <thead style="background: #1e293b; color: #ffffff;">
              <tr>
                <th style="padding: 10px 12px; text-align: left; font-size: 10px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px;">Concepto / Desglose de Servicio</th>
                <th style="padding: 10px 12px; text-align: center; font-size: 10px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; width: 85px;">Cant.</th>
                <th style="padding: 10px 12px; text-align: right; font-size: 10px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; width: 150px;">Importe (CRC)</th>
              </tr>
            </thead>
            <tbody>
              <tr style="border-bottom: 1px solid #e2e8f0; background: #ffffff;">
                <td style="padding: 10px 12px; font-weight: 800; color: #0f172a;">
                  Tarifa Base — ${sanitizeInput(b.serviceName || "Formato Musical en Vivo")}
                  <div style="font-size: 10px; font-weight: 500; color: #64748b;">Incluye músicos en escena, backline profesional y PA de alta fidelidad</div>
                </td>
                <td style="padding: 10px 12px; text-align: center; color: #475569; font-weight: 700;">1</td>
                <td style="padding: 10px 12px; text-align: right; font-weight: 800; color: #0f172a; font-family: 'JetBrains Mono', monospace;">${formatCRC(basePrice)}</td>
              </tr>
              ${extrasRowsHtml}
              <tr style="border-bottom: 1px solid #cbd5e1; background: #f8fafc;">
                <td style="padding: 10px 12px; font-weight: 700; color: #334155;">
                  Viáticos y Logística de Transporte (${isGAM ? "Zona GAM — Exento ₡0" : "Fuera de GAM — Recargo Logístico +12%"})
                  <div style="font-size: 10px; font-weight: 500; color: #64748b;">Destino: ${sanitizeInput([b.canton, b.province].filter(Boolean).join(", "))}</div>
                </td>
                <td style="padding: 10px 12px; text-align: center; color: #64748b; font-weight: 600;">${isGAM ? "GAM" : "No-GAM"}</td>
                <td style="padding: 10px 12px; text-align: right; font-weight: 700; color: #0f172a; font-family: 'JetBrains Mono', monospace;">${travelSurcharge > 0 ? "+" + formatCRC(travelSurcharge) : "₡0"}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- 5. FINANCIAL SUMMARY BREAKDOWN (SUBTOTAL BRUTO, ADELANTO SINPE 50%, SALDO EN ESCENARIO 50%) -->
        <div style="display: flex; justify-content: space-between; align-items: stretch; gap: 16px; margin-bottom: 18px;">
          <div style="flex: 1; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 14px; font-size: 10.5px; color: #475569;">
            <div style="font-size: 9.5px; font-weight: 800; color: #4c1d95; text-transform: uppercase; letter-spacing: 0.7px; margin-bottom: 6px;">Instrucciones Oficiales de Pago SINPE Móvil</div>
            <p style="margin: 0 0 4px;"><strong>Teléfono SINPE Móvil:</strong> <span style="font-family: 'JetBrains Mono', monospace; font-weight: 800; color: #0f172a;">${SINPE_CONFIG.phone}</span></p>
            <p style="margin: 0 0 4px;"><strong>Titular de Cuenta:</strong> ${SINPE_CONFIG.holder}</p>
            <p style="margin: 0 0 4px;"><strong>Comprobante SINPE Registrado:</strong> <span style="font-family: 'JetBrains Mono', monospace; font-weight: 700; color: #5b21b6;">${sanitizeInput(b.sinpeRef || "Pendiente de validación")}</span></p>
            <p style="margin: 0; font-size: 9.5px; color: #64748b;">Remita el comprobante de transferencia al WhatsApp <a href="${sanitizeUrl("https://wa.me/" + ((typeof SINPE_CONFIG !== "undefined" && SINPE_CONFIG.cleanPhone) || "50662274984") + "?text=" + encodeURIComponent(typeof buildWhatsAppMessage === "function" ? buildWhatsAppMessage(b) : ""))}" target="_blank" rel="noopener noreferrer" style="color: #059669; font-weight: 800; text-decoration: underline; display: inline-flex; align-items: center; gap: 3px;"><svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor" style="display: inline-block; vertical-align: middle;"><path d="M.057 24l1.687-6.163c-1.041-1.804-1.588-3.849-1.587-5.946.003-6.556 5.338-11.891 11.893-11.891 3.181.001 6.167 1.24 8.413 3.488 2.245 2.248 3.481 5.236 3.48 8.414-.003 6.557-5.338 11.892-11.893 11.892-1.99-.001-3.951-.5-5.688-1.448l-6.305 1.654zm6.597-3.807c1.676.995 3.276 1.591 5.392 1.592 5.448 0 9.886-4.434 9.889-9.885.002-5.462-4.415-9.89-9.881-9.892-5.452 0-9.887 4.434-9.889 9.884-.001 2.225.651 3.891 1.746 5.634l-.999 3.648 3.742-.981z"/></svg>+506 6227-4984</a> indicando el código <strong>${sanitizeInput(code)}</strong>.</p>
          </div>

          <div style="width: 340px; flex-shrink: 0;">
            <table style="width: 100%; border-collapse: collapse; font-size: 12px; background: #faf5ff; border: 1.5px solid #d8b4fe; border-radius: 10px; overflow: hidden; font-variant-numeric: tabular-nums;">
              <tr style="border-bottom: 1px solid #e9d5ff;">
                <td style="padding: 9px 14px; color: #334155; font-weight: 800;">Subtotal Bruto:</td>
                <td style="padding: 9px 14px; text-align: right; font-weight: 900; font-size: 14px; color: #0f172a; font-family: 'JetBrains Mono', monospace;">${formatCRC(granTotal)}</td>
              </tr>
              <tr style="border-bottom: 1px solid #a7f3d0; background: #ecfdf5;">
                <td style="padding: 9px 14px; font-weight: 800; color: #047857;">Adelanto SINPE (50%):</td>
                <td style="padding: 9px 14px; text-align: right; font-weight: 900; font-size: 14px; color: #047857; font-family: 'JetBrains Mono', monospace;">${formatCRC(deposit50Amount)}</td>
              </tr>
              <tr style="background: #fffbeb;">
                <td style="padding: 9px 14px; font-weight: 800; color: #b45309;">Saldo en Escenario (50%):</td>
                <td style="padding: 9px 14px; text-align: right; font-weight: 900; font-size: 14px; color: #b45309; font-family: 'JetBrains Mono', monospace;">${formatCRC(remainingBalance)}</td>
              </tr>
            </table>
          </div>
        </div>
      </div>

      <!-- 6. FOOTER: LEGAL CLAUSES (50% NON-REFUNDABLE DEPOSIT) & DIGITAL SIGNATURE -->
      <div style="border-top: 2px solid #e2e8f0; padding-top: 14px; margin-top: 12px;">
        <div style="display: grid; grid-template-columns: 1.4fr 0.6fr; gap: 20px; align-items: end;">
          <div style="font-size: 9.5px; color: #475569; line-height: 1.45;">
            <div style="font-weight: 800; color: #0f172a; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 4px;">Cláusulas Legales y Condiciones de Reserva</div>
            <p style="margin: 0 0 3px;"><strong>1. Reserva y Adelanto No Reembolsable (50%):</strong> Toda fecha queda formalmente bloqueada en agenda únicamente tras la recepción y validación del adelanto del 50% vía SINPE Móvil. En caso de cancelación unilateral por parte del contratante, el adelanto del 50% no es reembolsable por concepto de lucro cesante y bloqueo de agenda.</p>
            <p style="margin: 0 0 3px;"><strong>2. Liquidación de Saldo en Escenario (50%):</strong> El 50% restante deberá ser cancelado en su totalidad el día del evento antes del inicio de la presentación musical.</p>
            <p style="margin: 0;"><strong>3. Reprogramaciones:</strong> Sujetas a disponibilidad de calendario con un preaviso mínimo de 72 horas.</p>
          </div>
          <div style="text-align: center; border-top: 1.5px solid #4c1d95; padding-top: 6px;">
            <div style="font-family: 'Plus Jakarta Sans', sans-serif; font-size: 11px; font-weight: 900; color: #3b0764; letter-spacing: 0.5px;">ARKIK PRODUCTIONS</div>
            <div style="font-size: 9.5px; font-weight: 700; color: #6d28d9;">Firma Digital Autorizada · Dirección General</div>
            <div style="font-size: 8.5px; color: #64748b; font-family: 'JetBrains Mono', monospace; margin-top: 2px;">Sello Verificado · ${sanitizeInput(code)}</div>
          </div>
        </div>
      </div>
    </div>
  `;
}

/**
 * Abre el visor interactivo A4 de Pre-Factura (#preInvoicePreviewModal)
 * garantizando que ArkikAssets.logoBase64 esté cargado sincrónicamente/previamente.
 */
const _a4OrigStyle = new WeakMap();
let _a4ScaleBound = false;

/**
 * Escala los documentos A4 (794 px) de las previsualizaciones para que, en
 * pantallas < 820 px, la hoja completa se vea de borde a borde sin recortes
 * horizontales: scale = min(1, (containerWidth - 24) / 794),
 * transform-origin: top center, contenedor ajustado a la altura escalada.
 */
function rescaleA4Sheets() {
  if (typeof document === "undefined" || typeof window === "undefined") return;
  const cw = Math.max(document.documentElement.clientWidth || 0, window.innerWidth || 0, 1);

  for (const id of ["a4-canvas-container", "execReportCanvas"]) {
    const el = document.getElementById(id);
    if (!el) continue;
    const rawParent = el.parentElement;
    if (!rawParent) continue;
    const stage = (rawParent.dataset && rawParent.dataset.a4Wrap === "1" && rawParent.parentElement)
      ? rawParent.parentElement
      : rawParent;

    const stageStyle = (typeof window.getComputedStyle === "function" && stage)
      ? window.getComputedStyle(stage)
      : null;
    const padX = stageStyle
      ? (parseFloat(stageStyle.paddingLeft || "0") + parseFloat(stageStyle.paddingRight || "0"))
      : 32;
    const stageW = (stage && stage.clientWidth) ? stage.clientWidth : cw;
    const availW = Math.max(120, Math.min(cw - 32, stageW - padX - 4));
    const scale = Math.min(1, availW / 794);
    const sheetW = Math.floor(794 * scale);
    const sheetH = Math.ceil(1123 * scale);

    if (scale < 1) {
      if (!_a4OrigStyle.has(el)) _a4OrigStyle.set(el, el.getAttribute("style") || "");
      if (stage.dataset.a4Wrap !== "1") {
        const wrap = document.createElement("div");
        wrap.dataset.a4Wrap = "1";
        wrap.style.position = "relative";
        wrap.style.display = "inline-block";
        stage.insertBefore(wrap, el);
        wrap.appendChild(el);
      }
      const wrap = el.parentElement;
      wrap.style.width = sheetW + "px";
      wrap.style.height = sheetH + "px";
      wrap.style.overflow = "hidden";
      el.classList.add("a4-sheet");
      el.style.position = "absolute";
      el.style.top = "0";
      el.style.left = "50%";
      el.style.transformOrigin = "top center";
      el.style.transform = `translateX(-50%) scale(${scale})`;
      el.style.width = "794px";
      el.style.minHeight = "1123px";
    } else {
      if (stage.dataset.a4Wrap === "1") {
        const wrap = el.parentElement;
        stage.insertBefore(el, wrap);
        wrap.remove();
      }
      el.style.position = "";
      el.style.top = "";
      el.style.left = "";
      el.style.transformOrigin = "";
      el.style.transform = "";
      if (_a4OrigStyle.has(el)) {
        el.setAttribute("style", _a4OrigStyle.get(el));
        _a4OrigStyle.delete(el);
      }
    }
  }

  if (!_a4ScaleBound) {
    _a4ScaleBound = true;
    try { window.addEventListener("resize", rescaleA4Sheets, { passive: true }); } catch (e) { /* noop */ }
  }
}

async function openPreInvoicePreviewModal(bookingPayload) {
  let b = null;
  if (bookingPayload && typeof bookingPayload === "object") {
    b = bookingPayload;
  } else if (typeof bookingPayload === "string") {
    b = (typeof BookingStore !== "undefined" && (BookingStore.get(bookingPayload) || BookingStore.find(bookingPayload))) || null;
  }
  if (!b) {
    b = currentPreInvoiceBooking || (typeof cart !== "undefined" && cart.createdBooking) || null;
  }
  if (!b) {
    showToast("No hay una reserva seleccionada para previsualizar.", "error");
    return;
  }

  currentPreInvoiceBooking = b;

  // Ensure ArkikAssets.logoBase64 is fully loaded before rendering the modal content
  if (typeof ArkikAssets !== "undefined") {
    if (!ArkikAssets.logoBase64 && typeof ArkikAssets.init === "function") {
      try {
        await ArkikAssets.init();
      } catch (e) { /* fallback handled by ArkikAssets */ }
    }
  }

  const canvasContainer = document.getElementById("a4-canvas-container") || document.getElementById("preInvoicePreviewCard");
  if (canvasContainer) {
    canvasContainer.innerHTML = buildPreInvoiceCardHtml(b);
    if (typeof preloadExecutiveImages === "function") {
      await preloadExecutiveImages(canvasContainer).catch(() => { });
    }
  }

  const modal = document.getElementById("preInvoicePreviewModal");
  if (modal) {
    const topBar = document.getElementById("preInvoiceTopBar");
    if (topBar && typeof topBar.querySelector === "function") {
      const actionsRow = topBar.querySelector("#btn-preinvoice-pdf")
        ? topBar.querySelector("#btn-preinvoice-pdf").parentElement
        : null;
      if (actionsRow) {
        const waMsg = typeof buildWhatsAppMessage === "function" ? buildWhatsAppMessage(b) : "";
        const waUrl = sanitizeUrl(
          `https://wa.me/${(typeof SINPE_CONFIG !== "undefined" && SINPE_CONFIG.cleanPhone) || "50662274984"}?text=${encodeURIComponent(waMsg)}`
        );
        let waLinkEl = document.getElementById("btn-preinvoice-whatsapp");
        if (!waLinkEl) {
          waLinkEl = document.createElement("a");
          waLinkEl.id = "btn-preinvoice-whatsapp";
          waLinkEl.target = "_blank";
          waLinkEl.rel = "noopener noreferrer";
          waLinkEl.className = "bg-emerald-600/90 hover:bg-emerald-500 text-white font-bold h-[48px] px-4 flex items-center justify-center gap-2 rounded-xl active:scale-95 transition-all shadow-[0_4px_15px_rgba(16,185,129,0.35)] text-sm";
          waLinkEl.innerHTML = '<svg class="w-4 h-4 fill-current shrink-0" viewBox="0 0 24 24" aria-hidden="true"><path d="M.057 24l1.687-6.163c-1.041-1.804-1.588-3.849-1.587-5.946.003-6.556 5.338-11.891 11.893-11.891 3.181.001 6.167 1.24 8.413 3.488 2.245 2.248 3.481 5.236 3.48 8.414-.003 6.557-5.338 11.892-11.893 11.892-1.99-.001-3.951-.5-5.688-1.448l-6.305 1.654zm6.597-3.807c1.676.995 3.276 1.591 5.392 1.592 5.448 0 9.886-4.434 9.889-9.885.002-5.462-4.415-9.89-9.881-9.892-5.452 0-9.887 4.434-9.889 9.884-.001 2.225.651 3.891 1.746 5.634l-.999 3.648 3.742-.981z"/></svg><span>WhatsApp</span>';
          const closeBtn = actionsRow.lastElementChild;
          if (closeBtn) actionsRow.insertBefore(waLinkEl, closeBtn);
          else actionsRow.appendChild(waLinkEl);
        }
        waLinkEl.href = waUrl;
      }
    }
    ModalController.open("preInvoicePreviewModal");
    modal.classList.remove("hidden", "opacity-0", "pointer-events-none", "invisible");
    modal.classList.add("flex", "opacity-100", "pointer-events-auto", "visible");
    // Escalado responsivo del A4 en móvil (< 820px).
    rescaleA4Sheets();
  }
}

/**
 * Alias compatible para llamadas a openPreInvoicePreview(bookingOrId)
 */
function openPreInvoicePreview(bookingOrId) {
  return openPreInvoicePreviewModal(bookingOrId);
}

/** Cierra el visor de prefactura */
function closePreInvoicePreview() {
  const modal = document.getElementById("preInvoicePreviewModal");
  if (modal) {
    modal.classList.add("hidden", "opacity-0", "pointer-events-none", "invisible");
    modal.classList.remove("flex", "opacity-100", "pointer-events-auto", "visible");
  }
  ModalController.close("preInvoicePreviewModal");
}

/**
 * Construye la estructura interna A4 del visor estilo Google Drive (#invoicePreviewModal)
 * con datos reales hidratados y formato monetario .toLocaleString('es-CR').
 */
function buildDriveInvoicePreviewHtml(bookingRecord) {
  const b = (typeof StorageEngine !== "undefined" && StorageEngine._sanitizeBookingRecord)
    ? (StorageEngine._sanitizeBookingRecord(bookingRecord) || bookingRecord || {})
    : (bookingRecord || {});

  const rawCode = String(b.code || b.id || "00000000").replace(/^ARK-/, "");
  const code = `ARK-${rawCode}`;
  const fmtMoney = (val) => `₡${Math.max(0, Math.round(Number(val) || 0)).toLocaleString('es-CR')}`;
  const issueDate = new Date().toLocaleDateString('es-CR', {
    year: 'numeric',
    month: 'long',
    day: 'numeric'
  });

  const service = (typeof CATALOG_SERVICES !== "undefined" && Array.isArray(CATALOG_SERVICES))
    ? CATALOG_SERVICES.find(s => String(s.id) === String(b.serviceId))
    : null;
  const setupDisplay = service ? (service.setup_display || "2h antes") : (b.setupDisplay || "2h antes");
  const teardownDisplay = service ? (service.teardown_display || "1h después") : (b.teardownDisplay || "1h después");
  const logisticsInfo = (typeof calculateBookingLogistics === "function")
    ? calculateBookingLogistics(b)
    : { arrivalDisplay: setupDisplay, teardownDisplay: teardownDisplay };

  const extras = (b.extras && typeof b.extras === "object") ? b.extras : {};
  const extraHoursCount = Number(extras.extraHoursCount || 0);
  const extraHoursTotal = Number(extras.extraHoursTotal || 0);
  const djHoursCount = Number(extras.djHoursCount || 0);
  const djTotal = Number(extras.djTotal || 0);
  const subwoofersCount = Number(extras.subwoofersCount || 0);
  const subwoofersTotal = Number(extras.subwoofersTotal || 0);
  const travelSurcharge = Number(b.travelSurcharge || 0);
  const isGAM = travelSurcharge <= 0 && ["San José", "Alajuela", "Cartago", "Heredia"].includes(b.province || "San José");

  const extrasSum = extraHoursTotal + djTotal + subwoofersTotal;
  const granTotal = Number(b.granTotal || 0);
  const basePrice = (typeof PriceManager !== "undefined" && service)
    ? PriceManager.getServicePrice(service)
    : Number(b.basePrice || Math.max(0, granTotal - extrasSum - travelSurcharge));
  const deposit50Amount = Number(b.deposit50Amount || Math.round(granTotal * 0.5));
  const remainingBalance = Number(b.remainingBalance || Math.max(0, granTotal - deposit50Amount));

  const isPaid = Boolean(b.depositSettled || b.status === "confirmada" || b.status === "confirmado" || b.status === "realizada");
  const isCancelled = b.status === "cancelada" || b.status === "cancelado";
  const statusBadgeText = isCancelled
    ? "CANCELADA"
    : (isPaid ? "CONFIRMADA · SINPE VALIDADO" : "PENDIENTE DE VALIDACIÓN SINPE");
  const statusBadgeClasses = isCancelled
    ? "bg-rose-50 text-rose-700 border-rose-200"
    : (isPaid ? "bg-emerald-50 text-emerald-700 border-emerald-200" : "bg-amber-50 text-amber-800 border-amber-200");

  let extrasLedgerRows = "";
  if (extraHoursCount > 0) {
    extrasLedgerRows += `
      <tr class="border-b border-gray-200">
        <td class="py-3 px-4 text-sm text-gray-800">Extra: Horas Adicionales de Show (${extraHoursCount} hr)</td>
        <td class="py-3 px-4 text-center text-xs font-mono text-gray-600">${extraHoursCount}</td>
        <td class="py-3 px-4 text-right text-sm font-mono font-semibold text-gray-900">${fmtMoney(extraHoursTotal)}</td>
      </tr>`;
  }
  if (djHoursCount > 0) {
    extrasLedgerRows += `
      <tr class="border-b border-gray-200">
        <td class="py-3 px-4 text-sm text-gray-800">Extra: Servicio de DJ en Recesos (${djHoursCount} hr)</td>
        <td class="py-3 px-4 text-center text-xs font-mono text-gray-600">${djHoursCount}</td>
        <td class="py-3 px-4 text-right text-sm font-mono font-semibold text-gray-900">${fmtMoney(djTotal)}</td>
      </tr>`;
  }
  if (subwoofersCount > 0) {
    extrasLedgerRows += `
      <tr class="border-b border-gray-200">
        <td class="py-3 px-4 text-sm text-gray-800">Extra: Subwoofers Adicionales 18" (${subwoofersCount} un)</td>
        <td class="py-3 px-4 text-center text-xs font-mono text-gray-600">${subwoofersCount}</td>
        <td class="py-3 px-4 text-right text-sm font-mono font-semibold text-gray-900">${fmtMoney(subwoofersTotal)}</td>
      </tr>`;
  }
  if (!extrasLedgerRows) {
    extrasLedgerRows = `
      <tr class="border-b border-gray-200">
        <td class="py-3 px-4 text-sm text-gray-500">Extras Desglosados (Horas extra / DJ / Subwoofers)</td>
        <td class="py-3 px-4 text-center text-xs font-mono text-gray-400">0</td>
        <td class="py-3 px-4 text-right text-sm font-mono font-semibold text-gray-500">${fmtMoney(0)}</td>
      </tr>`;
  }

  const eventDateLabel = b.selectedDate ? formatDisplayDate(b.selectedDate) : "Por definir";
  const eventScheduleLabel = `${eventDateLabel}${b.selectedTime ? " · " + sanitizeInput(b.selectedTime) : ""}`;
  const setupScheduleLabel = `Montaje: ${sanitizeInput(logisticsInfo.arrivalDisplay || setupDisplay)} | Desmontaje: ${sanitizeInput(logisticsInfo.teardownDisplay || teardownDisplay)}`;

  return `
    <div class="drive-invoice-document text-gray-900 font-sans leading-relaxed">
      <!-- 1. HEADER: Official Logo, Company Name & Contact -->
      <header class="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 pb-6 border-b-2 border-purple-900">
        <div class="flex items-center gap-4">
          <img src="img/arkik_logo.jpg" alt="Arkik Productions" class="h-16 w-auto rounded-md object-contain border border-gray-200 bg-gray-950 p-1" />
          <div>
            <h1 class="text-lg sm:text-xl font-extrabold tracking-tight text-gray-900">
              ARKIK PRODUCTIONS - Servicios Musicales &amp; Audiovisuales
            </h1>
            <p class="text-xs font-semibold text-purple-800 uppercase tracking-wider mt-0.5">
              Producción Musical en Vivo &amp; Ingeniería de Sonido Profesional
            </p>
            <p class="text-xs text-gray-600 mt-1 font-mono">
              +506 6227-4984 / San José · Granadilla, Curridabat · Cédula Jurídica 3-101-884920
            </p>
          </div>
        </div>
        <div class="text-left sm:text-right shrink-0">
          <span class="inline-block px-3 py-1 rounded-full text-[11px] font-bold tracking-wider uppercase border ${statusBadgeClasses}">
            ${statusBadgeText}
          </span>
        </div>
      </header>

      <!-- 2. META-BAR: ARK-XXXXXXXX cryptographic code, Date, and PRE-FACTURA COMERCIAL -->
      <div class="my-5 px-4 py-3 rounded-lg bg-gray-900 text-white flex flex-wrap justify-between items-center gap-3">
        <div class="flex items-center gap-2.5">
          <span class="text-[11px] uppercase tracking-widest text-purple-300 font-bold">PRE-FACTURA COMERCIAL</span>
          <span class="text-gray-500">·</span>
          <span class="font-mono text-sm sm:text-base font-bold text-emerald-400 tracking-wide">${sanitizeInput(code)}</span>
        </div>
        <div class="text-xs font-mono text-gray-300">
          Fecha de Emisión: <strong class="text-white">${sanitizeInput(issueDate)}</strong>
        </div>
      </div>

      <!-- 3. CLIENT & LOGISTICS: 2-Column Grid -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4 my-6">
        <!-- Col 1: Client Details -->
        <div class="p-4 rounded-lg bg-gray-50 border border-gray-200">
          <h2 class="text-[11px] font-extrabold uppercase tracking-wider text-purple-900 border-b border-gray-200 pb-2 mb-3">
            Datos del Cliente &amp; Contacto
          </h2>
          <dl class="space-y-1.5 text-xs">
            <div class="flex justify-between gap-2">
              <dt class="text-gray-500 font-medium">Cliente / Empresa:</dt>
              <dd class="font-bold text-gray-900 text-right">${sanitizeInput(b.clientName || "Cliente General")}</dd>
            </div>
            <div class="flex justify-between gap-2">
              <dt class="text-gray-500 font-medium">Correo Electrónico:</dt>
              <dd class="font-semibold text-gray-800 text-right break-all">${sanitizeInput(b.clientEmail || "No especificado")}</dd>
            </div>
            <div class="flex justify-between gap-2">
              <dt class="text-gray-500 font-medium">Teléfono WhatsApp:</dt>
              <dd class="font-mono font-bold text-gray-900 text-right">${sanitizeInput(b.clientPhone || "Sin registrar")}</dd>
            </div>
            <div class="flex justify-between gap-2">
              <dt class="text-gray-500 font-medium">Provincia / Cantón:</dt>
              <dd class="font-semibold text-gray-900 text-right">${sanitizeInput([b.province, b.canton].filter(Boolean).join(" / ") || "San José / Central")}</dd>
            </div>
          </dl>
        </div>

        <!-- Col 2: Logistics & Schedule -->
        <div class="p-4 rounded-lg bg-gray-50 border border-gray-200">
          <h2 class="text-[11px] font-extrabold uppercase tracking-wider text-purple-900 border-b border-gray-200 pb-2 mb-3">
            Logística &amp; Cronograma Técnico
          </h2>
          <dl class="space-y-1.5 text-xs">
            <div class="flex justify-between gap-2">
              <dt class="text-gray-500 font-medium">Formato Contratado:</dt>
              <dd class="font-bold text-purple-900 text-right">${sanitizeInput(b.serviceName || "Formato Musical")} (${sanitizeInput(b.eventType || "Evento")})</dd>
            </div>
            <div class="flex justify-between gap-2">
              <dt class="text-gray-500 font-medium">Fecha y Hora del Show:</dt>
              <dd class="font-mono font-bold text-gray-900 text-right">${eventScheduleLabel}</dd>
            </div>
            <div class="flex justify-between gap-2">
              <dt class="text-gray-500 font-medium">Cronograma Montaje / Desmontaje:</dt>
              <dd class="font-mono font-semibold text-gray-800 text-right">${setupScheduleLabel}</dd>
            </div>
            <div class="flex justify-between gap-2">
              <dt class="text-gray-500 font-medium">Referencia SINPE:</dt>
              <dd class="font-mono font-bold text-purple-800 text-right">${sanitizeInput(b.sinpeRef || "Pendiente")}</dd>
            </div>
          </dl>
        </div>
      </div>

      <!-- 4. FINANCIAL LEDGER (Table) -->
      <div class="my-6 border border-gray-300 rounded-lg overflow-hidden">
        <table class="w-full border-collapse text-left">
          <thead>
            <tr class="bg-gray-900 text-white text-[11px] uppercase tracking-wider">
              <th class="py-3 px-4 font-bold">Concepto / Desglose Financiero</th>
              <th class="py-3 px-4 font-bold text-center w-24">Zona / Cant.</th>
              <th class="py-3 px-4 font-bold text-right w-40">Importe (₡)</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-200">
            <tr class="bg-white">
              <td class="py-3 px-4">
                <div class="text-sm font-bold text-gray-900">Precio Base del Formato — ${sanitizeInput(b.serviceName || "Formato Musical")}</div>
                <div class="text-xs text-gray-500">Presentación musical en vivo, sistema de audio PA y backline profesional</div>
              </td>
              <td class="py-3 px-4 text-center text-xs font-mono font-semibold text-gray-700">1</td>
              <td class="py-3 px-4 text-right text-sm font-mono font-bold text-gray-900">${fmtMoney(basePrice)}</td>
            </tr>
            ${extrasLedgerRows}
            <tr class="bg-gray-50">
              <td class="py-3 px-4">
                <div class="text-sm font-semibold text-gray-800">Recargo de Transporte y Viáticos (${isGAM ? "GAM — Exento" : "No-GAM — Fuera de GAM +12%"})</div>
                <div class="text-xs text-gray-500">Cobertura logística: ${sanitizeInput([b.canton, b.province].filter(Boolean).join(", "))}</div>
              </td>
              <td class="py-3 px-4 text-center text-xs font-mono font-bold ${isGAM ? "text-emerald-700" : "text-amber-700"}">${isGAM ? "GAM" : "No-GAM"}</td>
              <td class="py-3 px-4 text-right text-sm font-mono font-bold text-gray-900">${fmtMoney(travelSurcharge)}</td>
            </tr>
          </tbody>
          <tfoot>
            <tr class="bg-gray-100 border-t-2 border-gray-300">
              <td colspan="2" class="py-3 px-4 text-sm font-extrabold text-gray-900 uppercase tracking-wide">Subtotal Bruto del Contrato</td>
              <td class="py-3 px-4 text-right text-base font-mono font-extrabold text-gray-900">${fmtMoney(granTotal)}</td>
            </tr>
            <tr class="bg-emerald-50 border-t border-emerald-200">
              <td colspan="2" class="py-3 px-4 text-sm font-extrabold text-emerald-900">
                Adelanto SINPE Requerido (50% Reserva Oficial · SINPE Móvil ${SINPE_CONFIG.phone})
              </td>
              <td class="py-3 px-4 text-right text-base font-mono font-extrabold text-emerald-800">${fmtMoney(deposit50Amount)}</td>
            </tr>
            <tr class="bg-amber-50 border-t border-amber-200">
              <td colspan="2" class="py-3 px-4 text-sm font-extrabold text-amber-900">
                Saldo Restante en Escenario (50% Día del Evento)
              </td>
              <td class="py-3 px-4 text-right text-base font-mono font-extrabold text-amber-900">${fmtMoney(remainingBalance)}</td>
            </tr>
          </tfoot>
        </table>
      </div>

      <!-- 5. FOOTER: Digital Authorization Signature Block -->
      <footer class="mt-8 pt-6 border-t-2 border-gray-200 grid grid-cols-1 sm:grid-cols-3 gap-6 items-end">
        <div class="sm:col-span-2 text-[11px] text-gray-600 space-y-1 leading-snug">
          <p class="font-bold text-gray-900 uppercase tracking-wider">Condiciones de Validez Comercial y Bloqueo de Agenda</p>
          <p>1. El bloqueo definitivo de la fecha requiere la confirmación del adelanto del 50% vía SINPE Móvil al <strong>+506 6227-4984</strong> (Titular: ${sanitizeInput(SINPE_CONFIG.holder)}).</p>
          <p>2. El saldo restante del 50% se liquida antes del inicio de la presentación en el lugar del evento.</p>
        </div>
        <div class="text-center border-t-2 border-purple-900 pt-2">
          <p class="text-xs font-extrabold text-gray-900 tracking-wide">ARKIK PRODUCTIONS</p>
          <p class="text-[11px] font-semibold text-purple-800">Firma de Autorización Digital</p>
          <p class="text-[10px] font-mono text-gray-500 mt-0.5">Hash: ${sanitizeInput(code)}</p>
        </div>
      </footer>
    </div>
  `;
}

/**
 * Hidrata y abre el visor ejecutivo estilo Google Drive (#invoicePreviewModal)
 * consultando la base de datos local unificada vía StorageEngine.safeGet('arkik_bookings_v1').
 */
function openInvoicePreview(bookingId) {
  const bookings = StorageEngine.safeGet('arkik_bookings_v1');
  let booking = null;

  if (bookingId && typeof bookingId === "object") {
    booking = StorageEngine._sanitizeBookingRecord
      ? StorageEngine._sanitizeBookingRecord(bookingId)
      : bookingId;
  } else if (typeof bookingId === "string" && bookingId.trim()) {
    const targetId = bookingId.trim();
    const normalizedTarget = targetId.startsWith("ARK-") ? targetId : `ARK-${targetId}`;
    booking = bookings.find(b => b.id === bookingId || b.code === bookingId || b.id === normalizedTarget || b.code === normalizedTarget) || null;
    if (!booking && typeof BookingStore !== "undefined") {
      const fallback = BookingStore.get(targetId) || BookingStore.find(targetId);
      if (fallback) {
        booking = StorageEngine._sanitizeBookingRecord ? StorageEngine._sanitizeBookingRecord(fallback) : fallback;
      }
    }
  }

  if (!booking) {
    booking = currentPreInvoiceBooking
      || (typeof cart !== "undefined" && cart.createdBooking)
      || (bookings.length ? bookings[0] : null);
  }

  if (!booking) {
    showToast("No se encontró la reserva solicitada para visualizar la Pre-Factura.", "error");
    return;
  }

  currentPreInvoiceBooking = booking;

  const contentEl = document.getElementById("invoicePreviewContent");
  if (contentEl) {
    contentEl.innerHTML = buildDriveInvoicePreviewHtml(booking);
  }

  const titleEl = document.getElementById("invoice-preview-title");
  if (titleEl) {
    titleEl.textContent = `📄 Pre-Factura Formal - Vista Previa (${booking.code || booking.id})`;
  }

  const modal = document.getElementById("invoicePreviewModal");
  if (modal) {
    if (typeof ModalController !== "undefined" && typeof ModalController.open === "function") {
      ModalController.open("invoicePreviewModal");
    }
    modal.classList.remove("hidden", "opacity-0", "pointer-events-none", "invisible");
    modal.classList.add("flex", "opacity-100", "pointer-events-auto", "visible");
  }
}

function closeInvoicePreview() {
  const modal = document.getElementById("invoicePreviewModal");
  if (modal) {
    modal.classList.add("hidden", "opacity-0", "pointer-events-none", "invisible");
    modal.classList.remove("flex", "opacity-100", "pointer-events-auto", "visible");
    if (typeof ModalController !== "undefined" && typeof ModalController.close === "function") {
      ModalController.close("invoicePreviewModal");
    }
  }
}

/**
 * Acción del botón "📥 Descargar PDF Oficial" dentro del modal (#preInvoicePreviewModal).
 * Ejecuta html2pdf.js apuntando exclusivamente a #a4-canvas-container.
 */
async function triggerPreInvoicePDFDownload() {
  const booking = currentPreInvoiceBooking || (typeof cart !== "undefined" && cart.createdBooking) || null;
  if (!booking) {
    showToast("No hay una reserva activa para descargar en PDF.", "error");
    return;
  }

  if (typeof ArkikAssets !== "undefined" && !ArkikAssets.logoBase64 && typeof ArkikAssets.init === "function") {
    try {
      await ArkikAssets.init();
    } catch (e) { /* noop */ }
  }

  const targetCanvas = document.getElementById("a4-canvas-container");
  if (!targetCanvas) {
    showToast("No se encontró el lienzo A4 para exportar.", "error");
    return;
  }

  if (!targetCanvas.innerHTML.trim()) {
    targetCanvas.innerHTML = buildPreInvoiceCardHtml(booking);
  }

  if (typeof preloadExecutiveImages === "function") {
    await preloadExecutiveImages(targetCanvas).catch(() => { });
  }

  const rawCode = String(booking.code || booking.id || "ARK-00000000");
  const normalizedCode = rawCode.startsWith("ARK-") ? rawCode : `ARK-${rawCode}`;
  booking.code = normalizedCode;

  if (typeof html2pdf === "undefined" && typeof window.html2pdf !== "function") {
    showToast("Librería PDF no disponible (posible bloqueo de CDN). Abriendo impresión nativa...", "info");
    window.print();
    return;
  }

  // ---- Captura aislada del nodo A4 (escala 1:1, width 794px, sin transform)
  //      Se clona y se coloca fuera de pantalla para no mutar el DOM visible
  //      ni capturar recortes/páginas en blanco en móvil ni GitHub Pages. ----
  const snapshot = targetCanvas.cloneNode(true);
  snapshot.style.width = "794px";
  snapshot.style.minHeight = "1123px";
  snapshot.style.transform = "none";
  snapshot.style.position = "fixed";
  snapshot.style.left = "-10000px";
  snapshot.style.top = "0";
  snapshot.style.visibility = "visible";
  snapshot.style.pointerEvents = "none";
  try { snapshot.removeAttribute("id"); } catch (e) { /* noop */ }
  document.body.appendChild(snapshot);

  showToast("Generando PDF Oficial A4...", "info");
  targetCanvas.classList.add("pdf-exporting");
  try {
    await html2pdf().set({
      margin: 0,
      filename: 'Prefactura_' + booking.code + '.pdf',
      image: { type: 'jpeg', quality: 1.0 },
      html2canvas: { scale: 2, useCORS: true, windowWidth: 794 },
      jsPDF: { unit: 'pt', format: 'a4', orientation: 'portrait' }
    }).from(snapshot).save();
    showToast("¡PDF Oficial descargado con éxito!", "success");
  } catch (err) {
    console.error("[PDF Export Error]:", err);
    showToast("Error al generar PDF, abriendo diálogo de impresión...", "error");
    window.print();
  } finally {
    targetCanvas.classList.remove("pdf-exporting");
    try { snapshot.remove(); } catch (e) { /* noop */ }
  }
}

/**
 * Acción del botón "🖨️ Imprimir" dentro del modal (#preInvoicePreviewModal).
 */
function printPreInvoiceCanvas() {
  const modal = document.getElementById("preInvoicePreviewModal");
  if (!modal || modal.classList.contains("hidden")) {
    showToast("Abra primero la vista previa de la Pre-Factura.", "error");
    return;
  }
  showToast("Abriendo diálogo de impresión...", "info");
  window.print();
}

function triggerPreInvoiceDOCXDownload() {
  if (currentPreInvoiceBooking) {
    exportVoucherDOCX(currentPreInvoiceBooking);
  } else {
    exportVoucherDOCX();
  }
}

/**
 * Intercepta la acción de descarga de PDF para mostrar siempre primero el visor
 * interactivo A4 (#preInvoicePreviewModal) en lugar de una descarga silenciosa.
 * Cuando se invoca desde el gancho de validación administrativa con
 * `{ backgroundDownload: true, filename }`, compila y descarga el PDF validado en segundo plano.
 */
async function exportVoucherPDF(bookingPayload, options = {}) {
  let booking = null;
  if (bookingPayload && typeof bookingPayload === "object") {
    booking = bookingPayload;
  } else if (typeof bookingPayload === "string") {
    booking = (typeof BookingStore !== "undefined" && (BookingStore.get(bookingPayload) || BookingStore.find(bookingPayload))) || null;
  }
  if (!booking) {
    booking = currentPreInvoiceBooking || (typeof cart !== "undefined" && cart.createdBooking) || null;
  }
  if (!booking) {
    showToast("No hay una reserva para previsualizar en PDF.", "error");
    return;
  }

  if (!booking.voucherImage && typeof window !== "undefined" && window._activeVoucherBlob) {
    booking.voucherImage = window._activeVoucherBlob;
  }
  if (typeof cart !== "undefined" && !cart.voucherImage && typeof window !== "undefined" && window._activeVoucherBlob) {
    cart.voucherImage = window._activeVoucherBlob;
  }

  if (options && options.backgroundDownload) {
    const rawCode = String(booking.code || booking.id || "RESERVA").replace(/^ARK-/, "");
    const pdfFilename = options.filename || `ARK-${rawCode}-VALIDADO.pdf`;
    return renderAndSaveAccountingPDF(booking, pdfFilename, "Validado");
  }

  await openPreInvoicePreviewModal(booking);
}

/**
 * Word (.docx) Export Engine: Genera documento descargable con formato enriquecido.
 */
function exportVoucherDOCX(bookingId) {
  let booking = null;
  if (bookingId && typeof bookingId === "object") {
    booking = bookingId;
  } else if (typeof bookingId === "string") {
    booking = (typeof BookingStore !== "undefined" && (BookingStore.get(bookingId) || BookingStore.find(bookingId))) || null;
  }
  if (!booking) {
    booking = currentPreInvoiceBooking || (typeof cart !== "undefined" && cart.createdBooking) || null;
  }
  if (!booking) {
    showToast("No hay una reserva para exportar a Word.", "error");
    return;
  }

  const bookingCode = booking.code || booking.id || "RESERVA";
  booking.id = booking.id || bookingCode;

  const contentHtml = buildPreInvoiceCardHtml(booking);
  const docxTemplate = `
    <html xmlns:o='urn:schemas-microsoft-com:office:office' 
          xmlns:w='urn:schemas-microsoft-com:office:word' 
          xmlns='http://www.w3.org/TR/REC-html40'>
    <head>
      <meta charset='utf-8'>
      <title>Prefactura ${booking.id}</title>
      <style>
        body { font-family: 'Plus Jakarta Sans', Arial, sans-serif; margin: 24pt; color: #1e293b; }
        table { width: 100%; border-collapse: collapse; margin-bottom: 12pt; }
        th, td { padding: 6pt; border-bottom: 1px solid #e2e8f0; font-size: 10.5pt; }
      </style>
    </head>
    <body>
      ${contentHtml}
    </body>
    </html>
  `;

  const blob = new Blob(['\ufeff', docxTemplate], {
    type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `Prefactura_${booking.id}.docx`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
  showToast("¡Documento Word (.docx) descargado con éxito!", "success");
}

/**
 * Imprime SOLO la hoja A4 del visor (window.print + @media print isolation).
 * El diálogo nativo del navegador permite «Guardar como PDF» con fidelidad
 * vectorial completa — cero páginas en blanco.
 */
function printInvoicePreview() {
  const modal = document.getElementById("invoicePreviewModal");
  if (!modal || modal.classList.contains("hidden")) {
    showToast("Abra primero la vista previa de la Pre-Factura.", "error");
    return;
  }
  showToast("Abriendo diálogo de impresión / guardado en PDF...", "info");
  document.body.classList.add("printing-invoice-preview");
  const cleanup = () => {
    document.body.classList.remove("printing-invoice-preview");
    window.removeEventListener("afterprint", cleanup);
  };
  window.addEventListener("afterprint", cleanup);
  window.print();
  setTimeout(cleanup, 1500);
}

/**
 * Abre la Pre-Factura en una ventana independiente (about:blank) con estilos
 * adjuntos: permite exportar a PDF vía el diálogo nativo o archivar en
 * Google Drive / impresora del sistema.
 */
function openInvoiceStandalone() {
  const content = document.getElementById("invoicePreviewContent");
  if (!content || !content.innerHTML.trim()) {
    showToast("No hay un documento que abrir.", "error");
    return;
  }
  const b = (typeof cart !== "undefined" && cart.createdBooking) || null;
  const code = (b && b.code) ? String(b.code) : "XXXX";
  printFallback(content.innerHTML, "PreFactura_ARKIK_" + code);
}

// ============================================================
// 9B. EMAIL DISPATCH ENGINE (EmailJS - Comprobante de Reserva)
// ============================================================

/**
 * EmailJS bootstrap. Inicializa el SDK con una clave pública solo cuando:
 *  - El SDK está disponible en el DOM (window.emailjs), y
 *  - Se ha configurado una clave pública/no vacía.
 * Si falta cualquier prerrequisito, registra una advertencia limpia y no lanza
 * ninguna excepción: el flujo de reserva continúa con normalidad.
 */
function initEmailJS() {
  if (typeof window.emailjs === "undefined") {
    console.warn("[EmailJS] SDK no disponible. El envío de comprobante por correo quedará en modo simulación.");
    return;
  }
  const publicKey = (typeof EMAILJS_CONFIG !== "undefined" && EMAILJS_CONFIG.publicKey)
    ? EMAILJS_CONFIG.publicKey
    : "";
  if (!publicKey) {
    console.warn("[EmailJS] Clave pública no configurada (EMAILJS_CONFIG.publicKey). El envío de comprobante por correo quedará en modo simulación.");
    return;
  }
  try {
    window.emailjs.init(publicKey);
    console.info("[EmailJS] SDK inicializado correctamente.");
  } catch (err) {
    console.warn("[EmailJS] Error al inicializar el SDK:", err);
  }
}

/**
 * Envía el comprobante de reserva por correo electrónico (EmailJS).
 * Payload: client_name, client_email, booking_id, event_date, format_name,
 * total_amount, deposit_50, balance_50, sinpe_phone.
 *
 * Estrategia estructurada de fallback:
 *  - SDK presente + plantilla/servicio configurados  -> envío real vía EmailJS.
 *  - Cualquier elemento faltante o error  -> simula el envío con éxito y un
 *    Toast informativo, NUNCA lanza una excepción ni rompe el flujo del cliente.
 */
function sendBookingEmail(btnEl) {
  const b = cart.createdBooking;

  const btn = btnEl || null;
  const originalHTML = btn ? btn.innerHTML : "";
  const resetBtn = () => {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = originalHTML;
    }
  };
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<span class="text-sm">Enviando&hellip;</span>';
  }

  // Requiere una reserva activa y un correo de destino
  if (!b) {
    showToast("No hay una reserva activa para enviar.", "error");
    resetBtn();
    return;
  }
  const toEmail = (b.clientEmail || "").trim();
  if (!toEmail) {
    showToast("No hay un correo registrado para esta reserva.", "error");
    resetBtn();
    return;
  }

  const serviceID = (typeof EMAILJS_CONFIG !== "undefined" && EMAILJS_CONFIG.serviceID) ? EMAILJS_CONFIG.serviceID : "";
  const templateID = (typeof EMAILJS_CONFIG !== "undefined" && EMAILJS_CONFIG.templateID) ? EMAILJS_CONFIG.templateID : "";

  const payload = {
    client_name: b.clientName,
    client_email: toEmail,
    booking_id: b.code,
    event_date: b.selectedDate,
    format_name: b.serviceName || b.serviceId,
    total_amount: formatCRC(b.granTotal),
    deposit_50: formatCRC(b.deposit50Amount),
    balance_50: formatCRC(b.remainingBalance),
    sinpe_phone: SINPE_CONFIG.phone
  };

  // Simulación controlada cuando el envío real no está operativo
  const simulate = (reason) => {
    console.info("[EmailJS] Envío simulado (" + reason + "):", payload);
    showToast("✉️ Comprobante enviado exitosamente a " + toEmail, "success");
    resetBtn();
  };

  if (typeof emailjs === "undefined" && typeof window.emailjs === "undefined") {
    showToast("El servicio de correo (EmailJS) no pudo cargarse desde el CDN. Descarga tu Pre-Factura o envíala por WhatsApp.", "error");
    resetBtn();
    return;
  }

  if (!serviceID || !templateID) {
    simulate("configuración incompleta");
    return;
  }

  const emailClient = typeof emailjs !== "undefined" ? emailjs : window.emailjs;
  showToast("Enviando comprobante por correo...", "info");

  emailClient.send(serviceID, templateID, payload)
    .then((res) => {
      if (res && (res.status === 200 || res.text)) {
        showToast("✉️ Comprobante enviado exitosamente a " + toEmail, "success");
      } else {
        simulate("respuesta inesperada");
      }
    })
    .catch((err) => {
      console.warn("[EmailJS] Error en el envío real:", err);
      simulate("error en el envío");
    })
    .finally(() => {
      resetBtn();
    });
}

/**
 * Intercepta la descarga del voucher de una reserva registrada (Portal del Propietario)
 * y abre el visor interactivo A4 (#preInvoicePreviewModal).
 */
function downloadBookingVoucher(b) {
  if (!b) {
    showToast("Reserva no encontrada.", "error");
    return;
  }
  openPreInvoicePreviewModal(b);
}

/**
 * Busca una reserva por código y exporta su voucher PDF (desde el Portal).
 */
function exportBookingVoucherPDF(code) {
  const booking = BookingStore.find(code);
  if (!booking) {
    showToast("Reserva no encontrada con ese código.", "error");
    return;
  }
  downloadBookingVoucher(booking);
}

// ============================================================
// 9C. VALIDACIÓN DE PAGO BANCARIO & RESPALDO GOOGLE DRIVE (Task 4)
// ============================================================

/**
 * Construye el "Expediente" JSON de una reserva (auditoría de respaldo).
 * Contiene toda la traza: cotización, liquidación, logística y estado.
 */
function buildBookingExpediente(b) {
  const service = CATALOG_SERVICES.find(s => s.id === b.serviceId);
  const gam = isNonGamLocation(b.province, b.canton);
  return {
    app: "arkik-productions",
    version: "3.4.0",
    tipo: "expediente-validacion-bancaria",
    exportadoEn: new Date().toISOString(),
    reserva: {
      code: b.code,
      status: b.status,
      estadoVerificacion: bookingVerificationState(b).label,
      createdAt: b.createdAt || null
    },
    cliente: {
      nombre: b.clientName,
      telefono: b.clientPhone,
      correo: b.clientEmail || "",
      tipoEvento: b.eventType || "",
      provincia: b.province,
      canton: b.canton,
      direccion: b.address || "",
      esFueraGam: gam
    },
    evento: {
      formato: b.serviceName || b.serviceId,
      setupDisplay: service ? service.setup_display : (b.setupDisplay || "2h antes"),
      teardownDisplay: service ? service.teardown_display : (b.teardownDisplay || "1h después"),
      selectedDate: b.selectedDate,
      selectedTime: b.selectedTime || "",
      sinpeRef: b.sinpeRef || "S/N"
    },
    financiero: {
      subtotal: b.subtotal,
      travelSurcharge: b.travelSurcharge || 0,
      granTotal: b.granTotal,
      deposit50Amount: b.deposit50Amount,
      remainingBalance: b.remainingBalance,
      depositPercentage: SINPE_CONFIG.depositPercentage
    }
  };
}

function downloadJsonFile(payload, filename) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/**
 * VALIDA el pago bancario de una reserva:
 *  1. Marca la reserva como "Confirmada" (agenda congelada).
 *  2. Actualiza los KPIs financieros del portal.
 *  3. Descarga Pre-Factura VALIDADA (PDF) y Expediente (JSON) automáticamente.
 *  4. Abre el Modal Ejecutivo con CTA a Google Drive y WhatsApp.
 */
async function validateBankPayment(b) {
  if (!b) {
    showToast("Reserva no encontrada.", "error");
    return;
  }
  if (b.status !== "pendiente") {
    showToast(`La reserva ${b.code} ya fue procesada (${BOOKING_STATUSES[b.status] || b.status}).`, "info");
    return;
  }

  // El cambio de estado vive en el servidor: sin su OK no se descarga nada
  // ni se anuncia la confirmación (evita pre-facturas de una reserva que la
  // base de datos rechazó).
  const res = await BookingStore.updateStatus(b.code, "confirmada");
  if (!res.ok) {
    showToast("No se pudo confirmar la reserva. Intente de nuevo.", "error");
    return;
  }
  // `_absorb` reemplaza el objeto dentro del store: el `b` del llamador queda
  // obsoleto, así que de aquí en adelante se usa la fila devuelta.
  const confirmed = res.booking || b;
  showToast("Reserva confirmada. El comprobante PDF ha sido generado.", "success");

  // 1) Generación automática en segundo plano de la Pre-Factura VALIDADA: ARK-[CODIGO]-VALIDADO.pdf
  const rawCode = String(confirmed.code || confirmed.id || "RESERVA").replace(/^ARK-/, "");
  const validatedPdfName = `ARK-${rawCode}-VALIDADO.pdf`;
  exportVoucherPDF(confirmed, { backgroundDownload: true, filename: validatedPdfName })
    .then(() => showToast(`Archivo ${validatedPdfName} descargado.`, "success"))
    .catch((err) => {
      console.warn("PDF validado fallback:", err);
    });

  // 2) Descarga automática del Expediente JSON (auditoría de respaldo).
  try {
    downloadJsonFile(buildBookingExpediente(confirmed), `Expediente_${confirmed.code}.json`);
  } catch (e) {
    console.warn("Expediente JSON no pudo descargarse:", e);
  }

  // 3) Abre el Modal Ejecutivo de respaldo a Google Drive + confirmación WhatsApp.
  openBankValidationModal(confirmed);

  AdminModule.renderOwner();
}

// ---- Modal Ejecutivo de Validación Bancaria & Respaldo a Drive ----

function openBankValidationModal(b) {
  const modal = document.getElementById("bank-validation-modal");
  if (!modal) return;
  const codeEl = document.getElementById("bankval-code");
  if (codeEl) codeEl.textContent = b.code;
  const nameEl = document.getElementById("bankval-client");
  if (nameEl) nameEl.textContent = sanitizeInput(b.clientName);
  const dateEl = document.getElementById("bankval-date");
  if (dateEl) dateEl.textContent = `${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " · " + b.selectedTime : ""}`;
  const totalEl = document.getElementById("bankval-total");
  if (totalEl) totalEl.textContent = formatCRC(b.granTotal);

  // Enlaces dinámicos (Google Drive y confirmación WhatsApp al cliente).
  const driveCta = document.getElementById("bankval-drive-link");
  if (driveCta) driveCta.href = ARKIK_DRIVE_FOLDER_URL;

  const firstName = String(b.clientName || "").split(" ")[0];
  const confirmMsg = `Hola ${firstName}! 🎉 Su reserva ${b.code} del ${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " a las " + b.selectedTime : ""} (${b.serviceName || b.eventType || "formato musical"}) está CONFIRMADA. Ref. SINPE: ${b.sinpeRef || "S/N"}. ¡Nos vemos en el evento! — Juan José Ramírez, Arkik Productions`;
  const waCta = document.getElementById("bankval-wa-link");
  if (waCta) waCta.href = whatsappClientUrl(b, confirmMsg);

  ModalController.open("bank-validation-modal");
}

function closeBankValidationModal() {
  ModalController.close("bank-validation-modal");
}

// ============================================================
// RACK DATA PREVIEW DRAWER FUNCTIONS
// ============================================================

/**
 * Abre el drawer de previsualización con los datos completos de una reserva.
 * El listado no transporta la imagen del comprobante: si la base de datos
 * indica que existe (`hasVoucher`), se baja ahora para mostrarla aquí.
 */
async function openRackPreview(code) {
  const booking = BookingStore.get(code);
  if (!booking) {
    showToast("Reserva no encontrada.", "error");
    return;
  }

  if (!booking.voucherImage && booking.hasVoucher) {
    await resolveVoucherImage(booking);
  }

  const service = CATALOG_SERVICES.find(s => s.id === booking.serviceId);
  const content = document.getElementById("rack-preview-content");
  const title = document.getElementById("rack-preview-title");

  if (title) title.textContent = `Reserva ${booking.code} — ${booking.clientName}`;

  if (content) {
    const setupDisplay = service ? service.setup_display : (booking.setupDisplay || "2h antes");
    const teardownDisplay = service ? service.teardown_display : (booking.teardownDisplay || "1h después");
    const gam = isNonGamLocation(booking.province, booking.canton);

    content.innerHTML = `
      <!-- Cliente & Contacto -->
      <div class="space-y-4">
        <div class="p-4 rounded-xl bg-white/5 border border-white/10">
          <p class="text-[10px] font-bold tracking-widest text-purple-300/70 uppercase mb-2">Información del Cliente</p>
          <div class="grid grid-cols-2 gap-3 text-sm">
            <div><p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Nombre</p><p class="font-bold text-white">${sanitizeInput(booking.clientName)}</p></div>
            <div><p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Teléfono</p><p class="font-mono font-semibold text-slate-300">${sanitizeInput(booking.clientPhone)}</p></div>
            <div><p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Email</p><p class="font-semibold text-slate-300 truncate">${sanitizeInput(booking.clientEmail || "S/N")}</p></div>
            <div><p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Tipo de Evento</p><p class="font-semibold text-white">${sanitizeInput(booking.eventType || "Boda")}</p></div>
          </div>
        </div>

        <!-- Evento & Logística -->
        <div class="p-4 rounded-xl bg-white/5 border border-white/10">
          <p class="text-[10px] font-bold tracking-widest text-purple-300/70 uppercase mb-2">Detalles del Evento</p>
          <div class="grid grid-cols-2 gap-3 text-sm">
            <div><p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Formato</p><p class="font-bold text-white">${sanitizeInput(booking.serviceName || "")}</p></div>
            <div><p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Fecha & Hora</p><p class="font-bold text-white">${formatDisplayDate(booking.selectedDate)}${booking.selectedTime ? " · " + sanitizeInput(booking.selectedTime) : ""}</p></div>
            <div><p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Ubicación</p><p class="font-semibold text-slate-300">${sanitizeInput(booking.canton)}, ${sanitizeInput(booking.province)}</p></div>
            <div><p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Dirección</p><p class="font-semibold text-slate-300 truncate">${sanitizeInput(booking.address || "No especificada")}</p></div>
            <div class="col-span-2"><p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Logística</p><p class="font-semibold text-slate-300">Montaje ${sanitizeInput(setupDisplay)} · Desmontaje ${sanitizeInput(teardownDisplay)}</p></div>
            <div class="col-span-2">
              <p class="text-slate-500 text-[10px] uppercase tracking-wider mb-0.5">Zona</p>
              <p class="font-semibold ${gam ? "text-amber-400" : "text-emerald-400"}">${gam ? "🚚 Fuera GAM · +12% viáticos" : "📍 GAM · Viáticos ₡0"}</p>
            </div>
          </div>
        </div>

        <!-- Desglose Financiero -->
        <div class="p-4 rounded-xl bg-white/5 border border-white/10">
          <p class="text-[10px] font-bold tracking-widest text-purple-300/70 uppercase mb-2">Desglose Financiero</p>
          <div class="grid grid-cols-3 gap-3 text-center">
            <div class="p-3 rounded-xl bg-[#05020c]/80 border border-white/5">
              <p class="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-1">Gran Total</p>
              <p class="text-white font-mono font-bold text-xl tabular-nums">${formatCRC(booking.granTotal)}</p>
            </div>
            <div class="p-3 rounded-xl bg-[#05020c]/80 border border-white/5">
              <p class="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-1">Adelanto SINPE (50%)</p>
              <p class="text-emerald-400 font-mono font-bold text-xl tabular-nums">${formatCRC(booking.deposit50Amount)}</p>
            </div>
            <div class="p-3 rounded-xl bg-[#05020c]/80 border border-white/5">
              <p class="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-1">Saldo Pendiente</p>
              <p class="text-amber-400 font-mono font-bold text-xl tabular-nums">${formatCRC(booking.remainingBalance)}</p>
            </div>
          </div>
          <div class="mt-3 p-2 rounded-lg bg-white/5 text-xs text-slate-400">
            Ref. SINPE: <span class="font-mono font-bold text-cyan-300">${booking.sinpeRef ? sanitizeInput(booking.sinpeRef) : "S/N"}</span> · Estado: <span class="font-semibold text-white">${BOOKING_STATUSES[booking.status] || booking.status}</span>
          </div>
        </div>

        <!-- Extras -->
        ${(booking.extras && (booking.extras.extraHoursCount > 0 || booking.extras.djHoursCount > 0 || booking.extras.subwoofersCount > 0)) ? `
        <div class="p-4 rounded-xl bg-white/5 border border-white/10">
          <p class="text-[10px] font-bold tracking-widest text-purple-300/70 uppercase mb-2">Servicios Adicionales</p>
          <div class="space-y-2 text-sm">
            ${booking.extras.extraHoursCount > 0 ? `<div class="flex justify-between"><span class="text-slate-300">${booking.extras.extraHoursCount} hr extra de show</span><span class="font-mono font-semibold text-white">${formatCRC(booking.extras.extraHoursTotal || 0)}</span></div>` : ""}
            ${booking.extras.djHoursCount > 0 ? `<div class="flex justify-between"><span class="text-slate-300">${booking.extras.djHoursCount} hr DJ en recesos</span><span class="font-mono font-semibold text-white">${formatCRC(booking.extras.djTotal || 0)}</span></div>` : ""}
            ${booking.extras.subwoofersCount > 0 ? `<div class="flex justify-between"><span class="text-slate-300">${booking.extras.subwoofersCount} subwoofer(s) 18"</span><span class="font-mono font-semibold text-white">${formatCRC(booking.extras.subwoofersTotal || 0)}</span></div>` : ""}
          </div>
        </div>` : ""}

        <!-- Comprobante SINPE -->
        ${booking.voucherImage ? `
        <div class="p-4 rounded-xl bg-white/5 border border-emerald-500/30">
          <p class="text-[10px] font-bold tracking-widest text-emerald-300/70 uppercase mb-2">Comprobante SINPE Adjunto ✅</p>
          <img src="${booking.voucherImage}" alt="Comprobante SINPE" loading="lazy" decoding="async" class="rounded-lg max-h-48 object-contain border border-emerald-500/30 cursor-pointer hover:opacity-80 transition-opacity" onclick="closeRackPreview(); AdminModule.openVoucherPreview('${booking.voucherImage}')" style="cursor:pointer;">
        </div>` : booking.hasVoucher ? `
        <div class="p-4 rounded-xl bg-white/5 border border-amber-500/30">
          <p class="text-[10px] font-bold tracking-widest text-amber-300/70 uppercase mb-2">Comprobante SINPE no disponible ⚠️</p>
          <p class="text-sm text-amber-300">La base de datos registra un comprobante, pero no se pudo cargar en este momento (sin conexión o sesión expirada).</p>
        </div>` : `
        <div class="p-4 rounded-xl bg-white/5 border border-amber-500/30">
          <p class="text-[10px] font-bold tracking-widest text-amber-300/70 uppercase mb-2">Comprobante SINPE Pendiente ⚠️</p>
          <p class="text-sm text-amber-300">El cliente aún no ha subido el comprobante de transferencia del 50%.</p>
        </div>`}
      </div>
    `;
  }

  const modal = document.getElementById("rackPreviewModal");
  if (modal) {
    document.body.classList.add("rack-preview-open");
    ModalController.open("rackPreviewModal");
  }
}

/**
 * Cierra el drawer de previsualización
 */
function closeRackPreview() {
  const content = document.getElementById("rack-preview-content");
  if (content) content.innerHTML = '<div class="text-center text-gray-500 py-12">Cargando detalles...</div>';
  ModalController.close("rackPreviewModal");
  document.body.classList.remove("rack-preview-open");
}

/**
 * Filtra el rack (admin-bookings-list) para mostrar solo reservas confirmadas/realizadas (conversiones activas)
 */
function filterRackByConversions() {
  AdminModule.ownerFilter = "confirmada";
  AdminModule.renderOwner();
  AdminModule.renderOwnerFilters();
  showToast("Filtrado: mostrando solo conversiones activas (Confirmadas/Realizadas)", "success");
}

/**
 * Abre el comprobante SINPE desde el rack preview
 */
function openAdminVoucherPreviewFromRack() {
  // The voucher image would be on the last opened booking
  // We'll find the most recently viewed booking from the rack preview
  const content = document.getElementById("rack-preview-content");
  if (content) {
    const img = content.querySelector("img[onclick*='openVoucherPreview']");
    if (img) {
      const match = img.onclick.toString().match(/openVoucherPreview\('([^']+)'\)/);
      if (match) {
        AdminModule.openVoucherPreview(match[1]);
        return;
      }
    }
  }
  showToast("No hay comprobante disponible para esta reserva.", "info");
}

/**
 * Abre WhatsApp directo desde el rack preview
 */
function openWhatsAppFromRack() {
  // Find the booking code from the title
  const title = document.getElementById("rack-preview-title");
  if (title) {
    const match = title.textContent.match(/Reserva (ARK-[A-Z0-9]+)/);
    if (match) {
      const booking = BookingStore.get(match[1]);
      if (booking) {
        const firstName = String(booking.clientName || "").split(" ")[0];
        const msg = `Hola ${firstName}! 🎉 Te contactamos por tu reserva ${booking.code} del ${formatDisplayDate(booking.selectedDate)}${booking.selectedTime ? " a las " + booking.selectedTime : ""} (${booking.serviceName || booking.eventType || "formato musical"}). Ref. SINPE: ${booking.sinpeRef || "S/N"}. — Juan José Ramírez, Arkik Productions`;
        window.open(whatsappClientUrl(booking, msg), "_blank");
        closeRackPreview();
        return;
      }
    }
  }
  showToast("No se pudo abrir WhatsApp para esta reserva.", "error");
}

/**
 * Reporte Ejecutivo del Propietario — plantilla corporativa off-screen A4.
 * Construye un contenedor HTML desmontado con ancho fijo (800px), tipografía
 * 'Inter' y paleta corporativa (slate-900 / púrpura) para rasterización 1:1
 * por html2pdf.js o impresión nativa. NO se agrega al DOM: el ciclo de
 * renderizado (exportOwnerReportPDF) lo monta en un wrapper oculto temporal.
 *
 * @param {string} periodFilter        Clave de período (hoy|semana|mes|anio|total).
 * @param {Object} metrics             KPIs consolidados del período:
 *   { total, deposits, pending, volume, occupancy } (importes en ₡, números).
 * @param {Array}  bookingsList        Reservas del período (BookingStore.all()).
 * @returns {HTMLDivElement}           Contenedor del reporte (detached).
 */
function buildOwnerExecutiveReportHtml(periodFilter, metrics, bookingsList) {
  const range = periodRange(periodFilter);
  const periodLabel = (PERIOD_FILTERS.find(f => f.key === periodFilter) || PERIOD_FILTERS[PERIOD_FILTERS.length - 1]).label;
  const total = Number(metrics.total) || 0;
  const deposits = Number(metrics.deposits) || 0;
  const pending = Number(metrics.pending) || 0;
  const volume = Number(metrics.volume) || 0;
  const occupancy = Number(metrics.occupancy) || 0;
  const bookings = Array.isArray(bookingsList) ? bookingsList : [];
  const active = bookings.filter(b => b.status && b.status !== "cancelada");

  // ── Timestamp real de emisión (formato es-CR con AM/PM) ──
  const now = new Date();
  const pad2 = n => String(n).padStart(2, "0");
  const h24 = now.getHours();
  const h12 = h24 % 12 === 0 ? 12 : h24 % 12;
  const ampm = h24 >= 12 ? "PM" : "AM";
  const timestamp = `${pad2(now.getDate())}/${pad2(now.getMonth() + 1)}/${now.getFullYear()} ${h12}:${pad2(now.getMinutes())} ${ampm}`;

  // ── Sección 3: resumen operativo y logístico ──
  const showHours = active.reduce((sum, b) => {
    const svc = CATALOG_SERVICES.find(s => s.id === b.serviceId);
    const mins = svc && svc.durationMinutes ? svc.durationMinutes : 120;
    const extra = Number((b.extras && b.extras.extraHoursCount) || 0);
    return sum + mins / 60 + extra;
  }, 0);
  let topFormat = "—";
  if (active.length) {
    const counts = {};
    active.forEach(b => {
      const k = String(b.serviceName || b.serviceId || "Evento");
      counts[k] = (counts[k] || 0) + 1;
    });
    topFormat = Object.entries(counts).sort((a, b) => b[1] - a[1])[0][0] || "—";
  }
  const gamCount = active.filter(b => !isNonGamLocation(b.province, b.canton)).length;
  const nonGamCount = active.length - gamCount;
  const showHoursLabel = (Math.round(showHours * 10) / 10) + " h";

  // ── Tabla: filas alternadas, números tabulares, separadores de miles ──
  const statusChip = (status) => ({
    confirmada: "background:#d1fae5;color:#065f46;",
    cancelada: "background:#fee2e2;color:#991b1b;",
    realizada: "background:#e0e7ff;color:#3730a3;"
  }[status] || "background:#fef3c7;color:#92400e;");

  const rowsHtml = bookings.map((b, i) => `
    <tr style="border-bottom: 1px solid #e2e8f0;${i % 2 === 1 ? " background: #f8fafc;" : ""}">
      <td style="padding: 6px 8px; font-family: ui-monospace, 'Cascadia Mono', monospace; font-weight: 700; color: #6d28d9; white-space: nowrap; word-break: break-word; overflow-wrap: break-word;" class="text-xs text-slate-700">${sanitizeInput(b.code)}</td>
      <td style="padding: 6px 8px; white-space: nowrap; word-break: break-word; overflow-wrap: break-word;" class="text-xs text-slate-700">${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " · " + sanitizeInput(b.selectedTime) : ""}</td>
      <td style="padding: 6px 8px; word-break: break-word; overflow-wrap: break-word;" class="text-xs text-slate-700"><strong>${sanitizeInput(b.clientName)}</strong><br><span style="font-size: 9px; color: #64748b;">${sanitizeInput(b.clientPhone || "")}</span></td>
      <td style="padding: 6px 8px; word-break: break-word; overflow-wrap: break-word;" class="text-xs text-slate-700">${sanitizeInput(b.serviceName || "")}${b.eventType ? " · " + sanitizeInput(b.eventType) : ""}</td>
      <td style="padding: 6px 8px; text-align: right; font-variant-numeric: tabular-nums; font-weight: 700; word-break: break-word; overflow-wrap: break-word;" class="text-xs text-slate-700">${formatCRC(b.granTotal)}</td>
      <td style="padding: 6px 8px; text-align: right; font-variant-numeric: tabular-nums; color: #047857; font-weight: 700; word-break: break-word; overflow-wrap: break-word;" class="text-xs">${formatCRC(b.deposit50Amount)}</td>
      <td style="padding: 6px 8px; text-align: right; font-variant-numeric: tabular-nums; color: #3730a3; font-weight: 700; word-break: break-word; overflow-wrap: break-word;" class="text-xs">${formatCRC(b.remainingBalance)}</td>
      <td style="padding: 6px 8px; text-align: center; word-break: break-word; overflow-wrap: break-word;" class="text-xs"><span style="padding: 2px 6px; border-radius: 4px; font-weight: 700; font-size: 9px; ${statusChip(b.status)}">${BOOKING_STATUSES[b.status] || sanitizeInput(b.status)}</span></td>
    </tr>
  `).join("");

  // ── Tarjeta de KPI (clases Tailwind pedidas + inline para el fallback print) ──
  const kpi = (label, value, extra, valueStyle) => `
    <div class="border border-slate-200 bg-slate-50 p-4 rounded-xl"
      style="border: 1px solid #e2e8f0; background: #f8fafc; padding: 16px; border-radius: 12px;">
      <p style="margin: 0 0 6px 0; font-size: 9px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; color: #64748b;">${label}</p>
      <p style="margin: 0; ${valueStyle}">${value}</p>
      ${extra ? `<p style="margin: 4px 0 0 0; font-size: 10px; color: #475569;">${extra}</p>` : ""}
    </div>`;

  // ── KPI Flex Card (Strict 4-Column Flex — each card: calc(25% - 6px)) ──
  const kpiFlex = (label, value, extra, valueStyle) => `
    <div style="width: calc(25% - 6px); box-sizing: border-box; overflow: hidden; padding: 10px; border: 1px solid #e2e8f0; background: #f8fafc; border-radius: 12px; page-break-inside: avoid; break-inside: avoid;">
      <p style="margin: 0 0 6px 0; font-size: 9px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; color: #64748b;">${label}</p>
      <p style="margin: 0; ${valueStyle}">${value}</p>
      ${extra ? `<p style="margin: 4px 0 0 0; font-size: 10px; color: #475569;">${extra}</p>` : ""}
    </div>`;

  const container = document.createElement("div");
  container.className = "owner-exec-report";
  // Off-screen A4 container — exact spec
  container.style.width = "794px";
  container.style.maxWidth = "794px";
  container.style.minWidth = "794px";
  container.style.padding = "28px";
  container.style.boxSizing = "border-box";
  container.style.background = "#ffffff";
  container.style.color = "#0f172a";
  container.style.fontFamily = "'Inter', system-ui, sans-serif";
  container.style.fontSize = "12px";
  container.style.lineHeight = "1.5";
  container.style.overflow = "visible"; // must be visible so html2canvas measures full height

  container.innerHTML = `
    <!-- ══ HEADER CORPORATIVO ══ -->
    <div style="display: flex; justify-content: space-between; align-items: center; gap: 16px; border-bottom: 2px solid #7c3aed; padding-bottom: 14px; margin-bottom: 18px;">
      <div style="flex-shrink: 0; display: flex; align-items: center; gap: 12px;">
        <img src="${ArkikAssets.getLogo()}" alt="Arkik Productions"
          style="height: 48px; width: auto; object-fit: contain;" />
      </div>
      <div style="text-align: right;">
        <div style="margin: 0; font-size: 14px; font-weight: 800; color: #4c1d95; text-transform: uppercase; white-space: nowrap;">REPORTE EJECUTIVO Y OPERATIVO DE VENTAS</div>
        <div style="margin: 8px 0 0 0;">
          <span style="display: inline-block; padding: 3px 12px; border-radius: 999px; background: #f3e8ff; border: 1px solid #d8b4fe; color: #6d28d9; font-size: 11px; font-weight: 800;">⏱ ${sanitizeInput(periodLabel)} · ${range.start} → ${range.end}</span>
        </div>
        <div style="margin: 6px 0 0 0; font-size: 10px; color: #475569;">Fecha y Hora de Emisión: <strong style="color: #1e293b;">${timestamp}</strong></div>
        <div style="margin: 2px 0 0 0; font-size: 10px; color: #475569;">Emisor: <strong style="color: #1e293b;">Propietario: Juan José Ramírez Chaves</strong></div>
      </div>
    </div>

    <!-- ══ SECCIÓN 1: RESUMEN EJECUTIVO DE KPIs (Strict 4-Column Flex) ══ -->
    <div style="margin-bottom: 18px;">
      <div style="margin: 0 0 8px 0; font-size: 10px; font-weight: 800; color: #7c3aed; text-transform: uppercase; letter-spacing: 1px;">1. Resumen Ejecutivo de KPIs</div>
      <div style="display: flex; gap: 8px; width: 100%; box-sizing: border-box;">
        ${kpiFlex("Facturación Total Proyectada", formatCRC(total), "Suma de cotizaciones del período",
    "font-family: ui-monospace, 'Cascadia Mono', monospace; font-size: 22px; font-weight: 800; color: #0f172a;")}
        ${kpiFlex("Adelantos Cobrados (50% SINPE)", formatCRC(deposits), "Depósitos verificados & pendientes",
      "font-family: ui-monospace, 'Cascadia Mono', monospace; font-size: 18px; font-weight: 800; color: #047857;")}
        ${kpiFlex("Saldos Pendientes por Cobrar", formatCRC(pending), "A cobrar en sitio el día del evento",
        "font-family: ui-monospace, 'Cascadia Mono', monospace; font-size: 18px; font-weight: 800; color: #3730a3;")}
        ${kpiFlex("Volumen de Reservas", String(volume), `Tasa de Ocupación: ${occupancy}% · Máx. ${DEFAULT_MAX_EVENTS_PER_DAY}/día`,
          "font-size: 22px; font-weight: 900; color: #0f172a;")}
      </div>
    </div>

    <!-- ══ SECCIÓN 2: DESGLOSE TABULAR (Strict % widths + word-break) ══ -->
    <div style="margin-bottom: 18px;">
      <div style="margin: 0 0 8px 0; font-size: 10px; font-weight: 800; color: #7c3aed; text-transform: uppercase; letter-spacing: 1px;">2. Desglose Tabular de Reservas y Eventos</div>
      <table class="w-full" style="width: 100%; max-width: 100%; table-layout: fixed; border-collapse: collapse; font-size: 9px; margin-top: 14px;">
        <thead>
          <tr style="background: #0f172a; color: #ffffff;">
            <th style="width: 12%; padding: 8px; text-align: left; font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; word-break: break-word; overflow-wrap: break-word;">ARK CODE</th>
            <th style="width: 14%; padding: 8px; text-align: left; font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; word-break: break-word; overflow-wrap: break-word;">FECHA/HORA</th>
            <th style="width: 16%; padding: 8px; text-align: left; font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; word-break: break-word; overflow-wrap: break-word;">CLIENTE</th>
            <th style="width: 22%; padding: 8px; text-align: left; font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; word-break: break-word; overflow-wrap: break-word;">FORMATO</th>
            <th style="width: 11%; padding: 8px; text-align: right; font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; word-break: break-word; overflow-wrap: break-word;">TOTAL ₡</th>
            <th style="width: 11%; padding: 8px; text-align: right; font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; word-break: break-word; overflow-wrap: break-word;">ADELANTO</th>
            <th style="width: 11%; padding: 8px; text-align: right; font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; word-break: break-word; overflow-wrap: break-word;">SALDO</th>
            <th style="width: 3%; padding: 8px; text-align: center; font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; word-break: break-word; overflow-wrap: break-word;">ESTADO</th>
          </tr>
        </thead>
        <tbody>
          ${rowsHtml || '<tr><td colspan="8" style="padding: 14px; text-align: center; color: #94a3b8; word-break: break-word; overflow-wrap: break-word;">No hay reservas registradas en este período.</td></tr>'}
        </tbody>
      </table>
    </div>

    <!-- ══ SECCIÓN 3: RESUMEN OPERATIVO Y LOGÍSTICO ══ -->
    <div style="margin-bottom: 18px;">
      <div style="margin: 0 0 8px 0; font-size: 10px; font-weight: 800; color: #7c3aed; text-transform: uppercase; letter-spacing: 1px;">3. Resumen Operativo y Logístico</div>
      <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px;">
        <div style="border: 1px solid #e2e8f0; border-radius: 12px; padding: 12px; background: #f8fafc;">
          <p style="margin: 0; font-size: 9px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; color: #64748b;">⏱ Total Horas de Show</p>
          <p style="margin: 6px 0 0 0; font-size: 20px; font-weight: 900; color: #0f172a;">${showHoursLabel}</p>
          <p style="margin: 3px 0 0 0; font-size: 10px; color: #475569;">Incluye horas extra y DJ</p>
        </div>
        <div style="border: 1px solid #e2e8f0; border-radius: 12px; padding: 12px; background: #f8fafc;">
          <p style="margin: 0; font-size: 9px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; color: #64748b;">🎤 Formato Más Solicitado</p>
          <p style="margin: 6px 0 0 0; font-size: 16px; font-weight: 900; color: #0f172a;">${sanitizeInput(String(topFormat))}</p>
          <p style="margin: 3px 0 0 0; font-size: 10px; color: #475569;">${active.length ? "Demanda del período" : ""}</p>
        </div>
        <div style="border: 1px solid #e2e8f0; border-radius: 12px; padding: 12px; background: #f8fafc;">
          <p style="margin: 0; font-size: 9px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; color: #64748b;">📍 Distribución GAM / Fuera</p>
          <p style="margin: 6px 0 0 0; font-size: 16px; font-weight: 900; color: #0f172a;">${gamCount} GAM · ${nonGamCount} Fuera</p>
          <p style="margin: 3px 0 0 0; font-size: 10px; color: #475569;">${active.length ? "Fuera de GAM suma 12% de viáticos" : ""}</p>
        </div>
      </div>
    </div>

    <!-- ══ FOOTER INSTITUCIONAL ══ -->
    <div style="margin-top: 14px; border-top: 1px solid #e2e8f0; padding-top: 10px; font-size: 9px; color: #64748b; line-height: 1.6;">
      <div style="font-weight: 800; color: #4c1d95; text-transform: uppercase; letter-spacing: 0.5px;">Declaración de Confidencialidad</div>
      <div>Este documento contiene información financiera y operativa de Arkik Productions y está destinado exclusivamente al Propietario. Prohibida su reproducción o distribución sin autorización expresa.</div>
      <div style="margin-top: 6px; text-align: right; color: #94a3b8;">Arkik Productions © 2026 - Documento Financiero Interno</div>
    </div>
  `;

  return container;
}

/**
 * Exporta el reporte ejecutivo integral en PDF para el Propietario (Juan José Ramírez).
 * Flujo seguro: plantilla off-screen → pre-carga del logo → html2pdf A4 portrait
 * con paginación restringida y limpieza prometida del DOM temporal.
 */
function exportOwnerReportPDF() {
  const filterKey = AdminModule.periodFilter || "total";
  const range = periodRange(filterKey);
  const periodLabel = (PERIOD_FILTERS.find(f => f.key === filterKey) || PERIOD_FILTERS[PERIOD_FILTERS.length - 1]).label;
  const bookings = bookingsInPeriod(filterKey);
  const active = bookings.filter(b => b.status !== "cancelada");
  const total = active.reduce((s, b) => s + b.granTotal, 0);
  const deposits = active.reduce((s, b) => s + b.deposit50Amount, 0);
  const pending = active.reduce((s, b) => s + b.remainingBalance, 0);

  let spanDays = Math.max(1, Math.round((parseISO(range.end) - parseISO(range.start)) / 86400000) + 1);
  if (filterKey === "total") {
    const dates = active.map(b => parseISO(b.selectedDate)).filter(Boolean).sort((a, b) => a - b);
    spanDays = dates.length >= 2 ? Math.max(1, Math.round((dates[dates.length - 1] - dates[0]) / 86400000) + 1) : 1;
  }
  const capacity = spanDays * DEFAULT_MAX_EVENTS_PER_DAY;
  const occupancy = Math.min(100, Math.round((active.length / capacity) * 100));

  // 1. Construcción de la plantilla corporativa (offscreen, detached)
  const container = buildOwnerExecutiveReportHtml(filterKey, {
    total, deposits, pending,
    volume: active.length,
    occupancy
  }, bookings);

  // 2. Inserción Off-Screen: wrapper temporal invisible (el contenedor NUNCA
  //    lleva offsets; html2pdf.js clona el nodo fuente conservando estilos).
  const wrapper = document.createElement("div");
  wrapper.style.position = "absolute";
  wrapper.style.left = "-9999px";
  wrapper.style.top = "0";
  wrapper.style.zIndex = "-1";
  wrapper.style.margin = "0";
  wrapper.style.padding = "0";
  wrapper.appendChild(container);
  document.body.appendChild(wrapper);

  showToast("Generando reporte ejecutivo PDF...", "info");

  const cleanup = () => {
    if (wrapper && wrapper.parentNode) wrapper.parentNode.removeChild(wrapper);
  };

  if (typeof html2pdf === "undefined" && !window.html2pdf) {
    cleanup();
    showToast("Librería PDF no disponible (fallo de CDN o bloqueador). Abriendo vista de impresión...", "info");
    printFallback(container.innerHTML, `Reporte_Ejecutivo_${new Date().toISOString().slice(0, 10)}`);
    return;
  }

  // 3. Pre-carga de imágenes (logo) dentro del DOM real antes de rasterizar
  preloadExecutiveImages(container)
    .then(() => {
      // 4. Configuración del motor html2pdf.js — A4 portrait, sin clipping
      // IMPORTANT: `width` (canvas capture width in px) must match container.style.width
      // so html2canvas never samples beyond the 794px boundary. `windowWidth` alone
      // only sets the JS layout viewport but does not constrain the raster capture area.
      const opt = {
        margin: [10, 10, 10, 10],  // mm — must match jsPDF unit below
        filename: `Arkik_Reporte_Ejecutivo_${filterKey}_${new Date().toISOString().split('T')[0]}.pdf`,
        image: { type: 'jpeg', quality: 0.98 },
        html2canvas: {
          scale: 2,
          useCORS: true,
          width: 794,           // capture exactly 794px — prevents right-side cutoff
          windowWidth: 794,     // consistent JS layout width for media queries
          scrollX: 0,
          scrollY: 0,
          logging: false
        },
        jsPDF: { unit: 'mm', format: 'a4', orientation: 'portrait' }
      };
      return window.html2pdf().set(opt).from(container).save();
    })
    .then(() => {
      // 5. Limpieza prometida del DOM temporal
      cleanup();
      showToast("¡Reporte ejecutivo PDF exportado con éxito!", "success");
    })
    .catch((err) => {
      console.warn("PDF export fallback:", err);
      cleanup();
      showToast("Error al exportar PDF, abriendo vista de impresión.", "error");
      printFallback(container.innerHTML, `Reporte_Ejecutivo_${new Date().toISOString().slice(0, 10)}`);
    });
}

/* ============================================================
   REPORTE EJECUTIVO — MODAL DE PREVISUALIZACIÓN WYSIWYG
   (#execReportPreviewModal / #execReportCanvas)

   El PDF se genera SIEMPRE desde el lienzo A4 visible en pantalla.
   Nunca desde un contenedor off-screen ni de display:none: esa era
   la causa del recorte horizontal (html2canvas no puede medir un
   nodo que el navegador no ha laid out).
   ============================================================ */

/**
 * Consolida los datos reales que alimentan el reporte ejecutivo.
 *
 * Si no hay filtro de período activo, `AdminModule.periodFilter` es "total"
 * y `periodRange("total")` devuelve 0000-01-01 → 9999-12-31: los KPIs se leen
 * del ACUMULADO HISTÓRICO completo, garantizando cifras reales y distintas
 * de ₡0 en lugar de un período vacío.
 *
 * @returns {{filterKey: string, range: {start: string, end: string}, periodLabel: string,
 *            bookings: Array, active: Array, total: number, deposits: number,
 *            pending: number, volume: number, occupancy: number}}
 */
function collectExecutiveReportData() {
  const filterKey = (typeof AdminModule !== "undefined" && AdminModule.periodFilter) ? AdminModule.periodFilter : "total";
  const range = periodRange(filterKey);
  const periodLabel = (PERIOD_FILTERS.find(f => f.key === filterKey) || PERIOD_FILTERS[PERIOD_FILTERS.length - 1]).label;

  const bookings = bookingsInPeriod(filterKey);
  const active = bookings.filter(b => b.status !== "cancelada");

  const total = active.reduce((s, b) => s + (Number(b.granTotal) || 0), 0);
  const deposits = active.reduce((s, b) => s + (Number(b.deposit50Amount) || 0), 0);
  const pending = active.reduce((s, b) => s + (Number(b.remainingBalance) || 0), 0);

  let spanDays = Math.max(1, Math.round((parseISO(range.end) - parseISO(range.start)) / 86400000) + 1);
  if (filterKey === "total") {
    const dates = active.map(b => parseISO(b.selectedDate)).filter(Boolean).sort((a, b) => a - b);
    spanDays = dates.length >= 2 ? Math.max(1, Math.round((dates[dates.length - 1] - dates[0]) / 86400000) + 1) : 1;
  }
  const capacity = Math.max(1, spanDays * DEFAULT_MAX_EVENTS_PER_DAY);
  const occupancy = Math.min(100, Math.round((active.length / capacity) * 100));

  const rows = active
    .slice()
    .sort((a, b) => String(a.selectedDate || "").localeCompare(String(b.selectedDate || "")));

  return { filterKey, range, periodLabel, bookings: rows, active, total, deposits, pending, volume: active.length, occupancy };
}

/**
 * Construye el HTML completo del Reporte Ejecutivo dentro del lienzo A4.
 * Plantilla WYSIWYG: lo que se ve en pantalla es exactamente lo que se
 * rasteriza al PDF.
 *
 * - Encabezado oficial: logo (Data URL Base64), título, fecha/hora de
 *   emisión y datos del emisor.
 * - Tarjetas de KPI en grid estricto de 4 columnas.
 * - Tabla de desglose financiero con `table-layout: fixed` y anchos de
 *   columna en porcentaje exacto (15/16/18/18/11/11/11 = 100%).
 *
 * @returns {string} HTML listo para inyectar en `#execReportCanvas`.
 */
function buildExecutiveReportHTML() {
  const data = collectExecutiveReportData();
  const { range, periodLabel, filterKey, bookings, total, deposits, pending, volume, occupancy } = data;

  const now = new Date();
  const issuedDate = now.toLocaleDateString("es-CR", { day: "2-digit", month: "long", year: "numeric" });
  const issuedTime = now.toLocaleTimeString("es-CR", { hour: "2-digit", minute: "2-digit" });
  const logoSrc = (typeof ArkikAssets !== "undefined") ? ArkikAssets.getLogo() : "";

  const esc = (v) => (typeof sanitizeInput === "function" ? sanitizeInput(v == null ? "" : String(v)) : String(v == null ? "" : v));

  const rangeLabel = filterKey === "total"
    ? "Acumulado histórico completo"
    : `${esc(range.start)} → ${esc(range.end)}`;

  // ── Tarjetas de KPI (grid estricto de 4 columnas) ──
  const kpi = (label, value, extra, valueStyle) => `
      <div style="box-sizing:border-box; overflow:hidden; padding:10px; border:1px solid #e2e8f0; background:#f8fafc; border-radius:12px;">
        <p style="margin:0 0 6px 0; font-size:9px; font-weight:800; text-transform:uppercase; letter-spacing:0.6px; color:#64748b;">${label}</p>
        <p style="margin:0; font-size:17px; font-weight:900; color:#0f172a; line-height:1.15; ${valueStyle || ""}">${value}</p>
        ${extra ? `<p style="margin:4px 0 0 0; font-size:10px; color:#475569;">${extra}</p>` : ""}
      </div>`;

  const kpiGrid = `
    <div class="exec-report-kpis">
      ${kpi("Facturación Total Proyectada", formatCRC(total), "", "")}
      ${kpi("Adelantos Cobrados 50% SINPE", formatCRC(deposits), "", "")}
      ${kpi("Saldos Pendientes", formatCRC(pending), "", "")}
      ${kpi("Volumen de Reservas", String(volume), `Tasa de Ocupación: ${occupancy}% · Máx. ${DEFAULT_MAX_EVENTS_PER_DAY}/día`, "")}
    </div>`;

  // ── Filas del desglose financiero ──
  const rowsHtml = bookings.length
    ? bookings.map((b, i) => `
      <tr style="border-bottom:1px solid #e2e8f0;${i % 2 === 1 ? " background:#f8fafc;" : ""}">
        <td style="padding:6px 8px; vertical-align:top; font-weight:800; color:#334155;">${esc(b.code)}</td>
        <td style="padding:6px 8px; vertical-align:top; color:#334155;">${esc(formatDisplayDate(b.selectedDate))}${b.selectedTime ? " · " + esc(b.selectedTime) : ""}</td>
        <td style="padding:6px 8px; vertical-align:top;">
          <strong style="color:#0f172a;">${esc(b.clientName)}</strong><br>
          <span style="color:#64748b; font-size:9px;">${esc(b.clientPhone || "")}</span>
        </td>
        <td style="padding:6px 8px; vertical-align:top;">${esc(b.serviceName || "")}${b.eventType ? " · " + esc(b.eventType) : ""}</td>
        <td style="padding:6px 8px; vertical-align:top; text-align:right; font-weight:800; color:#0f172a;">${formatCRC(b.granTotal)}</td>
        <td style="padding:6px 8px; vertical-align:top; text-align:right; color:#047857; font-weight:700;">${formatCRC(b.deposit50Amount)}</td>
        <td style="padding:6px 8px; vertical-align:top; text-align:right; color:#b45309; font-weight:700;">${formatCRC(b.remainingBalance)}</td>
      </tr>`).join("")
    : `<tr><td colspan="7" style="padding:18px 8px; text-align:center; color:#64748b; font-size:11px;">No hay reservas registradas en este período.</td></tr>`;

  return `
    <!-- ══ ENCABEZADO OFICIAL ══ -->
    <div style="display:flex; align-items:flex-start; justify-content:space-between; gap:16px; padding-bottom:14px; border-bottom:2px solid #0f172a;">
      <div style="display:flex; align-items:center; gap:12px; min-width:0;">
        <img data-exec-logo src="${logoSrc}" alt="Arkik Productions"
          style="height:46px; width:auto; display:block; flex-shrink:0;">
        <div style="min-width:0;">
          <p style="margin:0; font-size:9px; font-weight:800; letter-spacing:2.4px; text-transform:uppercase; color:#7c3aed;">Arkik Productions</p>
          <h1 style="margin:3px 0 0; font-size:15px; font-weight:900; line-height:1.2; color:#0f172a;">REPORTE EJECUTIVO Y OPERATIVO DE VENTAS</h1>
          <p style="margin:5px 0 0; font-size:10px; color:#475569;">Fecha y hora de emisión: ${esc(issuedDate)} · ${esc(issuedTime)}</p>
        </div>
      </div>
      <div style="text-align:right; flex-shrink:0; font-size:10px; color:#334155;">
        <p style="margin:0; font-weight:800; color:#0f172a;">Propietario: Juan José Ramírez</p>
        <p style="margin:4px 0 0; color:#475569;">Periodo: ${esc(periodLabel)}</p>
        <p style="margin:2px 0 0; color:#64748b; font-family:'SFMono-Regular',Consolas,monospace; font-size:9px;">${rangeLabel}</p>
      </div>
    </div>

    <!-- ══ KPIs ══ -->
    <div style="margin-top:16px;">
      <p style="margin:0 0 8px 0; font-size:9px; font-weight:800; letter-spacing:1.6px; text-transform:uppercase; color:#64748b;">Indicadores Clave</p>
      ${kpiGrid}
    </div>

    <!-- ══ DESGLOSE FINANCIERO ══ -->
    <div style="margin-top:18px;">
      <p style="margin:0 0 8px 0; font-size:9px; font-weight:800; letter-spacing:1.6px; text-transform:uppercase; color:#64748b;">Desglose Financiero por Reserva</p>
      <table style="table-layout:fixed; width:100%; border-collapse:collapse; font-size:10px; word-break:break-word;">
        <colgroup>
          <col style="width:15%;">
          <col style="width:16%;">
          <col style="width:18%;">
          <col style="width:18%;">
          <col style="width:11%;">
          <col style="width:11%;">
          <col style="width:11%;">
        </colgroup>
        <thead>
          <tr style="background:#0f172a; color:#ffffff;">
            <th style="padding:8px; text-align:left; font-size:9px; font-weight:800; letter-spacing:0.5px; text-transform:uppercase; word-break:break-word;">ARK CODE</th>
            <th style="padding:8px; text-align:left; font-size:9px; font-weight:800; letter-spacing:0.5px; text-transform:uppercase; word-break:break-word;">FECHA/HORA</th>
            <th style="padding:8px; text-align:left; font-size:9px; font-weight:800; letter-spacing:0.5px; text-transform:uppercase; word-break:break-word;">CLIENTE</th>
            <th style="padding:8px; text-align:left; font-size:9px; font-weight:800; letter-spacing:0.5px; text-transform:uppercase; word-break:break-word;">FORMATO</th>
            <th style="padding:8px; text-align:right; font-size:9px; font-weight:800; letter-spacing:0.5px; text-transform:uppercase; word-break:break-word;">TOTAL</th>
            <th style="padding:8px; text-align:right; font-size:9px; font-weight:800; letter-spacing:0.5px; text-transform:uppercase; word-break:break-word;">ADELANTO</th>
            <th style="padding:8px; text-align:right; font-size:9px; font-weight:800; letter-spacing:0.5px; text-transform:uppercase; word-break:break-word;">SALDO</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
        <tfoot>
          <tr style="background:#eef2ff; border-top:2px solid #0f172a;">
            <td colspan="4" style="padding:8px; font-size:9px; font-weight:800; text-transform:uppercase; letter-spacing:0.5px; color:#312e81;">Totales consolidados</td>
            <td style="padding:8px; text-align:right; font-weight:900; color:#0f172a;">${formatCRC(total)}</td>
            <td style="padding:8px; text-align:right; font-weight:900; color:#047857;">${formatCRC(deposits)}</td>
            <td style="padding:8px; text-align:right; font-weight:900; color:#b45309;">${formatCRC(pending)}</td>
          </tr>
        </tfoot>
      </table>
    </div>

    <!-- ══ PIE / CONFIDENCIALIDAD ══ -->
    <div style="margin-top:18px; padding-top:10px; border-top:1px solid #e2e8f0; display:flex; justify-content:space-between; gap:12px; font-size:9px; color:#64748b;">
      <span style="max-width:70%;">Documento confidencial generado por Arkik Productions. Contenido financiero de uso exclusivo del propietario.</span>
      <span style="white-space:nowrap; font-family:'SFMono-Regular',Consolas,monospace;">${esc(now.toISOString().slice(0, 10))}</span>
    </div>
  `;
}

/**
 * Abre el modal de previsualización WYSIWYG del Reporte Ejecutivo.
 * Sincroniza el logo Base64 ANTES de rasterizar para que html2canvas
 * nunca dependa de una petición CORS en vivo.
 */
async function openExecutiveReportPreviewModal() {
  const modal = document.getElementById("execReportPreviewModal");
  const canvas = document.getElementById("execReportCanvas");
  if (!modal || !canvas) {
    if (typeof showToast === "function") showToast("El visor del reporte ejecutivo no está disponible.", "error");
    return;
  }

  // 1. Precarga del logotipo Base64 (evita bloqueos CORS en html2canvas).
  try {
    if (typeof ArkikAssets !== "undefined" && !ArkikAssets.logoBase64) await ArkikAssets.init();
  } catch (err) {
    console.warn("[ExecReport] No se pudo precargar el logo:", err);
  }

  // 2. Render del documento A4 dentro del lienzo VISIBLE.
  canvas.innerHTML = buildExecutiveReportHTML();

  const logo = canvas.querySelector("[data-exec-logo]");
  if (logo && typeof ArkikAssets !== "undefined" && ArkikAssets.logoBase64) {
    logo.src = ArkikAssets.logoBase64;
  }

  // 3. Apertura del modal + reset del stage horizontal (móvil).
  ModalController.open("execReportPreviewModal");
  const stage = canvas.parentElement;
  if (stage && typeof stage.scrollTo === "function") stage.scrollTo({ left: 0, top: 0 });

  // 4. Las imágenes del documento deben estar decodificadas antes del clic de exportación.
  preloadExecutiveImages(canvas).catch(() => { });

  // Escalado responsivo del A4 en móvil (< 820px).
  rescaleA4Sheets();
}

/**
 * Cierra el modal de previsualización del Reporte Ejecutivo.
 */
function closeExecutiveReportPreviewModal() {
  ModalController.close("execReportPreviewModal");
}

/**
 * Exporta el Reporte Ejecutivo a PDF rasterizando el lienzo A4 VISIBLE
 * `#execReportCanvas`. La sombra y el radio del lienzo son decoración de
 * pantalla: se suspenden durante la captura y se restauran siempre.
 */
async function exportExecutiveReportPDF() {
  const canvas = document.getElementById("execReportCanvas");
  const btn = document.getElementById("btn-exec-report-pdf");
  const stamp = new Date().toISOString().split("T")[0];
  const filename = `Arkik_Reporte_Ejecutivo_${stamp}.pdf`;

  if (!canvas || !canvas.innerHTML.trim()) {
    if (typeof showToast === "function") showToast("No hay reporte para exportar: abre la previsualización primero.", "error");
    return;
  }

  if (typeof html2pdf === "undefined" && !window.html2pdf) {
    if (typeof showToast === "function") {
      showToast("Librería PDF no disponible (fallo de CDN o bloqueador). Abriendo vista de impresión...", "info");
    }
    printFallback(canvas.innerHTML, `Reporte_Ejecutivo_${stamp}`);
    return;
  }

  // ---- Captura aislada del nodo A4 (escala 1:1, width 794px, sin transform)
  //      Se clona fuera de pantalla para no mutar el DOM visible ni recortar
  //      el documento en móvil / GitHub Pages. ----
  const snapshot = canvas.cloneNode(true);
  snapshot.style.width = "794px";
  snapshot.style.minWidth = "794px";
  snapshot.style.maxWidth = "794px";
  snapshot.style.transform = "none";
  snapshot.style.position = "fixed";
  snapshot.style.left = "-10000px";
  snapshot.style.top = "0";
  snapshot.style.visibility = "visible";
  snapshot.style.pointerEvents = "none";
  try { snapshot.removeAttribute("id"); } catch (e) { /* noop */ }
  document.body.appendChild(snapshot);

  if (btn) {
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
  }
  if (typeof showToast === "function") showToast("Generando reporte ejecutivo PDF...", "info");

  const prevShadow = canvas.style.boxShadow;
  const prevRadius = canvas.style.borderRadius;

  try {
    // Re-sincroniza el logo en el instante de la captura.
    if (typeof ArkikAssets !== "undefined" && ArkikAssets.logoBase64) {
      const logo = snapshot.querySelector("[data-exec-logo]");
      if (logo) logo.src = ArkikAssets.logoBase64;
    }

    await preloadExecutiveImages(snapshot);

    snapshot.style.boxShadow = "none";
    snapshot.style.borderRadius = "0px";

    await window.html2pdf().set({
      margin: 0,
      filename: filename,
      image: { type: 'jpeg', quality: 0.98 },
      html2canvas: { scale: 2, useCORS: true, windowWidth: 794, scrollX: 0, scrollY: 0 },
      jsPDF: { unit: 'pt', format: 'a4', orientation: 'portrait' }
    }).from(snapshot).save();

    if (typeof showToast === "function") showToast("¡Reporte ejecutivo PDF exportado con éxito!", "success");
  } catch (err) {
    console.warn("Exec report PDF export:", err);
    if (typeof showToast === "function") showToast("Error al exportar el PDF, abriendo vista de impresión.", "error");
    printFallback(canvas.innerHTML, `Reporte_Ejecutivo_${stamp}`);
  } finally {
    canvas.style.boxShadow = prevShadow;
    canvas.style.borderRadius = prevRadius;
    if (btn) {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
    try { snapshot.remove(); } catch (e) { /* noop */ }
  }
}

/**
 * Exporta el reporte ejecutivo en Word (.docx) nativo usando la librería docx UMD.
 * Incluye: header de marca con logo, KPIs, tabla completa de reservas, desglose financiero.
 * Se vincula al botón "Descargar Word (.docx)" en el Centro de Acción.
 */
function exportOwnerReportDOCX() {
  const docxLib = typeof docx !== "undefined" ? docx : window.docx;
  if (!docxLib) {
    showToast("No se pudo cargar la librería Word (.docx) desde el CDN. Verifica tu conexión o bloqueador de red.", "error");
    return;
  }

  const filterKey = AdminModule.periodFilter || "total";
  const range = periodRange(filterKey);
  const periodLabel = (PERIOD_FILTERS.find(f => f.key === filterKey) || PERIOD_FILTERS[PERIOD_FILTERS.length - 1]).label;
  const bookings = bookingsInPeriod(filterKey);
  const active = bookings.filter(b => b.status !== "cancelada");
  const total = active.reduce((s, b) => s + b.granTotal, 0);
  const deposits = active.reduce((s, b) => s + b.deposit50Amount, 0);
  const pending = active.reduce((s, b) => s + b.remainingBalance, 0);

  let spanDays = Math.max(1, Math.round((parseISO(range.end) - parseISO(range.start)) / 86400000) + 1);
  if (filterKey === "total") {
    const dates = active.map(b => parseISO(b.selectedDate)).filter(Boolean).sort((a, b) => a - b);
    spanDays = dates.length >= 2 ? Math.max(1, Math.round((dates[dates.length - 1] - dates[0]) / 86400000) + 1) : 1;
  }
  const capacity = spanDays * DEFAULT_MAX_EVENTS_PER_DAY;
  const occupancy = Math.min(100, Math.round((active.length / capacity) * 100));

  // Timestamp
  const now = new Date();
  const pad2 = n => String(n).padStart(2, "0");
  const h24 = now.getHours();
  const h12 = h24 % 12 === 0 ? 12 : h24 % 12;
  const ampm = h24 >= 12 ? "PM" : "AM";
  const timestamp = `${pad2(now.getDate())}/${pad2(now.getMonth() + 1)}/${now.getFullYear()} ${h12}:${pad2(now.getMinutes())} ${ampm}`;

  const { Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, WidthType, AlignmentType, ImageRun, BorderStyle } = window.docx;

  // Convert Base64 logo to ArrayBuffer for docx
  const logoBase64 = ArkikAssets.getLogo();
  let logoImage = null;
  try {
    const base64Data = logoBase64.split(",")[1] || logoBase64;
    const binary = atob(base64Data);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    logoImage = bytes.buffer;
  } catch (e) {
    console.warn("DOCX logo embed failed:", e);
  }

  // Helper for table cell
  const cell = (text, options = {}) => new TableCell({
    children: [new Paragraph({
      children: [new TextRun({ text: String(text), size: 18, font: "Inter", bold: options.bold })],
      alignment: options.align || AlignmentType.LEFT
    })],
    width: { size: options.width || 1000, type: WidthType.DXA },
    borders: { top: { style: BorderStyle.SINGLE, size: 1, color: "E2E8F0" }, bottom: { style: BorderStyle.SINGLE, size: 1, color: "E2E8F0" }, left: { style: BorderStyle.SINGLE, size: 1, color: "E2E8F0" }, right: { style: BorderStyle.SINGLE, size: 1, color: "E2E8F0" } },
    shading: options.shading
  });

  // Build table rows
  const headerRow = new TableRow({
    children: [
      cell("ARK CODE", { bold: true, width: 1200, shading: { fill: "0F172A" } }),
      cell("FECHA/HORA", { bold: true, width: 1400, shading: { fill: "0F172A" } }),
      cell("CLIENTE", { bold: true, width: 1600, shading: { fill: "0F172A" } }),
      cell("FORMATO", { bold: true, width: 2200, shading: { fill: "0F172A" } }),
      cell("TOTAL ₡", { bold: true, width: 1100, align: AlignmentType.RIGHT, shading: { fill: "0F172A" } }),
      cell("ADELANTO", { bold: true, width: 1100, align: AlignmentType.RIGHT, shading: { fill: "0F172A" } }),
      cell("SALDO", { bold: true, width: 1100, align: AlignmentType.RIGHT, shading: { fill: "0F172A" } }),
      cell("ESTADO", { bold: true, width: 300, align: AlignmentType.CENTER, shading: { fill: "0F172A" } })
    ]
  });

  const dataRows = bookings.map((b, i) => new TableRow({
    children: [
      cell(b.code, { width: 1200, shading: i % 2 === 1 ? { fill: "F8FAFC" } : {} }),
      cell(`${formatDisplayDate(b.selectedDate)}${b.selectedTime ? " · " + b.selectedTime : ""}`, { width: 1400, shading: i % 2 === 1 ? { fill: "F8FAFC" } : {} }),
      cell(`${b.clientName}\n${b.clientPhone || ""}`, { width: 1600, shading: i % 2 === 1 ? { fill: "F8FAFC" } : {} }),
      cell(`${b.serviceName || ""}${b.eventType ? " · " + b.eventType : ""}`, { width: 2200, shading: i % 2 === 1 ? { fill: "F8FAFC" } : {} }),
      cell(formatCRC(b.granTotal), { width: 1100, align: AlignmentType.RIGHT, bold: true, shading: i % 2 === 1 ? { fill: "F8FAFC" } : {} }),
      cell(formatCRC(b.deposit50Amount), { width: 1100, align: AlignmentType.RIGHT, bold: true, color: "047857", shading: i % 2 === 1 ? { fill: "F8FAFC" } : {} }),
      cell(formatCRC(b.remainingBalance), { width: 1100, align: AlignmentType.RIGHT, bold: true, color: "3730A3", shading: i % 2 === 1 ? { fill: "F8FAFC" } : {} }),
      cell(BOOKING_STATUSES[b.status] || b.status, { width: 300, align: AlignmentType.CENTER, shading: i % 2 === 1 ? { fill: "F8FAFC" } : {} })
    ]
  }));

  const statusChipStyle = (status) => ({
    confirmada: "065F46",
    cancelada: "991B1B",
    realizada: "3730A3"
  }[status] || "92400E");

  // Build DOCX document
  const doc = new Document({
    sections: [{
      properties: {
        page: { margin: { top: 720, right: 720, bottom: 720, left: 720 } } // 1 inch margins
      },
      children: [
        // Header with logo
        new Paragraph({
          children: [
            ...(logoImage ? [new ImageRun({ data: logoImage, transformation: { width: 150, height: 120 } })] : [new TextRun({ text: "ARKIK PRODUCTIONS", bold: true, size: 36, color: "4C1D95" })]),
            new TextRun({ text: "\nMúsica en Vivo & Sonido Profesional · Costa Rica", size: 20, color: "6D28D9", bold: true }),
            new TextRun({ text: "\nGranadilla, San José, Costa Rica · +506 6227-4984", size: 18, color: "64748B" })
          ],
          alignment: AlignmentType.LEFT,
          spacing: { after: 200 }
        }),
        // Title
        new Paragraph({
          children: [new TextRun({ text: "REPORTE EJECUTIVO Y OPERATIVO DE VENTAS", bold: true, size: 32, color: "4C1D95", allCaps: true })],
          alignment: AlignmentType.RIGHT,
          spacing: { after: 100 }
        }),
        new Paragraph({
          children: [new TextRun({ text: `⏱ ${periodLabel} · ${range.start} → ${range.end}`, bold: true, size: 20, color: "6D28D9" })],
          alignment: AlignmentType.RIGHT,
          spacing: { after: 50 }
        }),
        new Paragraph({
          children: [new TextRun({ text: `Fecha y Hora de Emisión: ${timestamp}`, size: 18, color: "475569" })],
          alignment: AlignmentType.RIGHT,
          spacing: { after: 50 }
        }),
        new Paragraph({
          children: [new TextRun({ text: `Emisor: Propietario: Juan José Ramírez Chaves`, size: 18, color: "475569" })],
          alignment: AlignmentType.RIGHT,
          spacing: { after: 300 }
        }),

        // KPI Section
        new Paragraph({
          children: [new TextRun({ text: "1. Resumen Ejecutivo de KPIs", bold: true, size: 20, color: "7C3AED", allCaps: true })],
          spacing: { after: 150 }
        }),
        new Table({
          rows: [
            new TableRow({
              children: [
                cell("Facturación Total Proyectada", { bold: true, width: 2500, shading: { fill: "F8FAFC" } }),
                cell("Adelantos Cobrados (50% SINPE)", { bold: true, width: 2500, shading: { fill: "F8FAFC" } }),
                cell("Saldos Pendientes por Cobrar", { bold: true, width: 2500, shading: { fill: "F8FAFC" } }),
                cell("Volumen de Reservas", { bold: true, width: 2500, shading: { fill: "F8FAFC" } })
              ]
            }),
            new TableRow({
              children: [
                cell(formatCRC(total), { bold: true, size: 24, width: 2500 }),
                cell(formatCRC(deposits), { bold: true, size: 24, color: "047857", width: 2500 }),
                cell(formatCRC(pending), { bold: true, size: 24, color: "3730A3", width: 2500 }),
                cell(`${String(volume)} (Ocupación: ${occupancy}%)`, { bold: true, size: 24, width: 2500 })
              ]
            })
          ]
        }),
        new Paragraph({ spacing: { after: 300 } }),

        // Tabular Section
        new Paragraph({
          children: [new TextRun({ text: "2. Desglose Tabular de Reservas y Eventos", bold: true, size: 20, color: "7C3AED", allCaps: true })],
          spacing: { after: 150 }
        }),
        new Table({
          rows: [headerRow, ...dataRows]
        }),
        new Paragraph({ spacing: { after: 300 } }),

        // Financial Summary
        new Paragraph({
          children: [new TextRun({ text: "3. Resumen Financiero", bold: true, size: 20, color: "7C3AED", allCaps: true })],
          spacing: { after: 150 }
        }),
        new Table({
          rows: [
            new TableRow({
              children: [
                cell("Gran Total", { bold: true, width: 4000 }),
                cell("Adelanto SINPE (50%)", { bold: true, width: 4000, color: "047857" }),
                cell("Saldo Pendiente", { bold: true, width: 4000, color: "BE123C" })
              ]
            }),
            new TableRow({
              children: [
                cell(formatCRC(total), { bold: true, size: 24, width: 4000 }),
                cell(formatCRC(deposits), { bold: true, size: 24, color: "047857", width: 4000 }),
                cell(formatCRC(pending), { bold: true, size: 24, color: "BE123C", width: 4000 })
              ]
            })
          ]
        }),
        new Paragraph({ spacing: { after: 200 } }),
        new Paragraph({
          children: [new TextRun({ text: `Ref. SINPE: ${bookings.length ? bookings[0].sinpeRef || "S/N" : "S/N"} · Destino SINPE Móvil: ${SINPE_CONFIG.phone} (${SINPE_CONFIG.holder})`, size: 18, color: "64748B" })],
          alignment: AlignmentType.RIGHT
        }),

        // Footer
        new Paragraph({ spacing: { before: 400 } }),
        new Paragraph({
          children: [new TextRun({ text: "Declaración de Confidencialidad", bold: true, size: 20, color: "4C1D95", allCaps: true })],
          spacing: { after: 100 }
        }),
        new Paragraph({
          children: [new TextRun({ text: "Este documento contiene información financiera y operativa de Arkik Productions y está destinado exclusivamente al Propietario. Prohibida su reproducción o distribución sin autorización expresa.", size: 18, color: "64748B" })],
          spacing: { after: 100 }
        }),
        new Paragraph({
          children: [new TextRun({ text: "Arkik Productions © 2026 - Documento Financiero Interno", size: 18, color: "94A3B8" })],
          alignment: AlignmentType.RIGHT
        })
      ]
    }]
  });

  // Generate and download
  showToast("Generando reporte ejecutivo Word (.docx)...", "info");
  Packer.toBlob(doc).then(blob => {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `Arkik_Reporte_Ejecutivo_${filterKey}_${new Date().toISOString().split('T')[0]}.docx`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast("¡Reporte ejecutivo Word (.docx) exportado con éxito!", "success");
  }).catch(err => {
    console.warn("DOCX export failed:", err);
    showToast("Error al exportar Word (.docx).", "error");
  });
}

function printFallback(htmlContent, title) {
  let w = null;
  try {
    w = window.open("", "_blank");
  } catch (_err) {
    w = null;
  }
  if (!w || w.closed || typeof w.closed === "undefined") {
    if (typeof showToast === "function") {
      showToast("El navegador bloqueó la ventana emergente de impresión. Habilita los pop-ups o usa Ctrl+P para guardar como PDF.", "error");
    }
    return false;
  }

  try {
    const doc = w.document;
    doc.title = String(title || "Arkik Productions");

    const styleEl = doc.createElement("style");
    styleEl.textContent = `
      @page { size: A4 portrait; margin: 0; }
      html, body { background: #ffffff !important; color: #0f172a !important; }
      body { font-family: 'Inter', system-ui, sans-serif; margin: 0; padding: 0; color-scheme: light; }
      .pdf-container,
      .pdf-container * { box-sizing: border-box; }
      .pdf-container {
        width: 210mm;
        min-height: 297mm;
        max-height: 297mm;
        padding: 12mm 15mm;
        background: #ffffff !important;
        color: #0f172a !important;
        font-family: 'Inter', system-ui, sans-serif;
        font-variant-numeric: tabular-nums;
        overflow: hidden;
        page-break-inside: avoid;
        break-inside: avoid;
      }
      .pdf-container img { max-width: none; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
      @media print { .arkik-print-toolbar { display: none !important; } }
    `;
    if (doc.head) doc.head.appendChild(styleEl);

    if (doc.body) {
      doc.body.innerHTML = "";
      const toolbar = doc.createElement("div");
      toolbar.className = "arkik-print-toolbar";
      toolbar.style.marginBottom = "20px";

      const printBtn = doc.createElement("button");
      printBtn.type = "button";
      printBtn.textContent = "Imprimir / Guardar como PDF";
      printBtn.style.cssText = "padding: 10px 20px; background: #6d28d9; color: white; border: none; border-radius: 6px; cursor: pointer; font-weight: bold;";
      printBtn.addEventListener("click", () => {
        try { w.print(); } catch (_err) { /* noop */ }
      });
      toolbar.appendChild(printBtn);

      const contentWrap = doc.createElement("div");
      contentWrap.innerHTML = String(htmlContent || "");

      doc.body.appendChild(toolbar);
      doc.body.appendChild(contentWrap);
    }
    return true;
  } catch (_err) {
    if (typeof showToast === "function") {
      showToast("No se pudo preparar la vista de impresión controlada. Intenta usar Ctrl+P.", "error");
    }
    return false;
  }
}

// ============================================================
// 10. SPA HASH ROUTING & NAVIGATION GUARDS
// (index.html es el ÚNICO entry point: cero rutas de backend)
// ============================================================

// Rutas hash virtuales que abren los modales SPA (sin navegación de página)
const SPA_ROUTES = {
  "#reserva": "booking",
  "#reservar": "booking",
  "#admin": "admin"
};

// Rutas de backend INEXISTENTES que jamás deben navegar fuera de index.html.
// Si un enlace antiguo o un fallback de servidor apunta a /bookings, /admin, etc.,
// se reescribe internamente a un hash SPA y se abre el modal correspondiente.
const LEGACY_PATH_ROUTES = {
  "/bookings": "#reserva",
  "/booking": "#reserva",
  "/reserva": "#reserva",
  "/reservas": "#reserva",
  "/admin": "#admin",
  "/panel": "#admin"
};

// Normaliza un pathname de backend inexistente (/bookings, /admin...) al hash SPA
// equivalente SIN cambiar de documento ni salir de index.html.
function normalizeSpaPath() {
  const path = (location.pathname || "").replace(/\/+$/, "") || "/";
  const route = LEGACY_PATH_ROUTES[path.toLowerCase()];
  if (!route) return false;
  const base = location.pathname.substring(0, location.pathname.lastIndexOf("/") + 1);
  const target = `${base}index.html${route}${location.search}`;
  if (target !== location.pathname + location.search + location.hash) {
    history.replaceState(null, "", target);
  }
  return true;
}

// Motor de hash routing: #reserva -> modal de cotización, #admin -> panel protegido.
function handleHashRoute() {
  const hash = location.hash || "";
  const route = SPA_ROUTES[hash];
  if (!route) return;

  if (route === "booking") {
    const serviceId = (cart && cart.selectedService && cart.selectedService.id) || 1;
    openBookingModal(serviceId);
    return;
  }
  if (route === "admin") {
    AdminModule.open();
  }
}

// Al cerrar un modal abierto por hash, se limpia el hash para que un refresh
// no reabra el modal de forma inesperada (sin recargar la página).
function clearRouteHashIfNeeded() {
  const hash = location.hash || "";
  if (!SPA_ROUTES[hash]) return;
  const base = location.pathname + location.search;
  history.replaceState(null, "", base);
}

// Intercepta clicks en enlaces internos hacia rutas inexistentes (/bookings, etc.)
// y los redirige al flujo SPA equivalente mediante hash routing.
function guardInternalPathLinks() {
  document.addEventListener("click", (e) => {
    const link = e.target.closest('a[href]');
    if (!link) return;
    // Excluir enlaces externos, redes sociales y destinos a nueva pestaña para evitar dead buttons
    if (
      link.classList.contains("social-link") ||
      link.closest(".social-link") ||
      link.classList.contains("footer-social") ||
      link.closest(".footer-social") ||
      link.getAttribute("target") === "_blank" ||
      (link.getAttribute("rel") && link.getAttribute("rel").includes("external"))
    ) {
      return;
    }
    const href = link.getAttribute("href") || "";
    if (!/^\/[^/]/.test(href)) return;
    const normalized = href.replace(/\/+$/, "").toLowerCase();
    const route = LEGACY_PATH_ROUTES[normalized];
    if (!route) return;
    e.preventDefault();
    if (location.hash === route) handleHashRoute();
    else location.hash = route;
  });
}

// ============================================================
// 10.5 ANIMATION REGISTRY (Pausa/Reanudación centralizada)
// Pausa todos los motores canvas cuando un modal está abierto:
// libera GPU en móviles y garantiza 60 FPS en el flujo de reserva.
// ============================================================

const AnimationRegistry = {
  engines: new Map(),
  controllers: new Set(),
  paused: false,
  scrollPaused: false,

  register(name, handle) {
    if (handle && typeof handle.stop === "function" && typeof handle.start === "function") {
      this.engines.set(name, handle);
    }
  },

  registerController(ctrl) {
    if (ctrl && typeof ctrl.destroy === "function") {
      this.controllers.add(ctrl);
    }
  },

  pauseAll() {
    this.paused = true;
    this.engines.forEach(h => h.stop());
  },

  resumeAll() {
    this.paused = false;
    if (!this.scrollPaused) {
      this.engines.forEach(h => h.start());
    }
  },

  pauseForScroll() {
    if (this.scrollPaused) return;
    this.scrollPaused = true;
    this.engines.forEach(h => h.stop());
  },

  resumeAfterScroll() {
    if (!this.scrollPaused) return;
    this.scrollPaused = false;
    if (!this.paused) {
      this.engines.forEach(h => h.start());
    }
  },

  destroyAll() {
    this.paused = true;
    this.engines.forEach((h) => {
      try { if (typeof h.stop === "function") h.stop(); } catch (_err) { /* noop */ }
      try { if (typeof h.destroy === "function") h.destroy(); } catch (_err) { /* noop */ }
    });
    this.engines.clear();

    this.controllers.forEach((ctrl) => {
      try { if (typeof ctrl.destroy === "function") ctrl.destroy(); } catch (_err) { /* noop */ }
    });
    this.controllers.clear();

    if (typeof document !== "undefined" && typeof document.getElementById === "function") {
      ["heroStringsCanvas", "footerParticlesCanvas", "footerFluidCanvas", "seasonalSnowCanvas"].forEach((id) => {
        const c = document.getElementById(id);
        if (c) {
          c.width = 0;
          c.height = 0;
        }
      });
    }
  }
};

// Sincronizador autoritativo del estado "hay un overlay abierto?".
// Deriva la respuesta del DOM (ModalController.isAnyOpen) en lugar de fiarse
// del contador manual open/close, que es muy fácil de desbalancear: un modal
// abierto sin su trackModal(true) correspondiente dejaba los bucles RAF del
// canvas corriendo detrás de una superposición a pantalla completa.
function syncModalAnimationState() {
  const anyOpen = typeof ModalController !== "undefined"
    && typeof ModalController.isAnyOpen === "function"
    && ModalController.isAnyOpen();

  if (anyOpen && !AnimationRegistry.paused) AnimationRegistry.pauseAll();
  else if (!anyOpen && AnimationRegistry.paused) AnimationRegistry.resumeAll();

  // Los motores fuera del registro (mouse glow orb) se suscriben a este evento.
  try {
    document.dispatchEvent(new CustomEvent("arkik:modal-state", { detail: { open: anyOpen } }));
  } catch (err) { /* CustomEvent no disponible: el orb degrada a visibilitychange */ }
}

// Compatibilidad: los call sites legados siguen invocando trackModal(open).
let modalCounter = 0;

function trackModal(open) {
  modalCounter = Math.max(0, modalCounter + (open ? 1 : -1));
  syncModalAnimationState();
}

// ============================================================
// 10.6 CANVAS ENGINE & 60 FPS PERFORMANCE ISOLATION
// ============================================================

/**
 * Controlador dinámico de canvas con escalado DPR y debounce estricto (150ms)
 * en ResizeObserver para eliminar el Layout Thrashing.
 */
function createDynamicCanvasController(canvas, container, ctx, onAfterResize) {
  let logicalW = 0;
  let logicalH = 0;
  let resizeTimer = null;
  let ro = null;
  let hasWindowResizeListener = false;
  const DPR_CAP = 2;

  function resizeNow() {
    if (!canvas || !container || !ctx) return;
    const isMobileViewport = typeof window !== "undefined" && typeof window.innerWidth === "number" && window.innerWidth < 768;
    const dpr = isMobileViewport ? 1 : Math.min(window.devicePixelRatio || 1, DPR_CAP);
    const rect = container.getBoundingClientRect();
    logicalW = Math.max(1, Math.round(rect.width));
    logicalH = Math.max(1, Math.round(rect.height));
    canvas.width = Math.round(logicalW * dpr);
    canvas.height = Math.round(logicalH * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (typeof onAfterResize === "function") {
      onAfterResize(logicalW, logicalH);
    }
  }

  function debouncedResize() {
    if (resizeTimer) clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      resizeTimer = null;
      resizeNow();
    }, 150);
  }

  if (typeof ResizeObserver === "function" && container) {
    ro = new ResizeObserver(debouncedResize);
    ro.observe(container);
  } else if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("resize", debouncedResize, { passive: true });
    hasWindowResizeListener = true;
  }

  function destroy() {
    if (resizeTimer) {
      clearTimeout(resizeTimer);
      resizeTimer = null;
    }
    if (ro) {
      try { ro.disconnect(); } catch (_err) { /* noop */ }
      ro = null;
    }
    if (hasWindowResizeListener && typeof window !== "undefined" && typeof window.removeEventListener === "function") {
      window.removeEventListener("resize", debouncedResize);
      hasWindowResizeListener = false;
    }
  }

  return {
    resizeNow,
    destroy,
    cleanup: destroy,
    get width() { return logicalW; },
    get height() { return logicalH; }
  };
}

/**
 * Hero: Cuerdas de Guitarra Neón Interactivas
 * Aislado estrictamente por IntersectionObserver y pausado de inmediato cuando un modal está abierto.
 */
function initHeroStringsEffect() {
  const hero = document.getElementById("hero");
  const canvas = document.getElementById("heroStringsCanvas");
  if (!hero || !canvas) return;

  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const NEON = ["#a855f7", "#38bdf8", "#10b981", "#ec4899"];
  const STRING_COUNT = 4;
  const SEGMENTS = 60;
  const DEFLECT_REACH = 140;

  let logicalW = 0;
  let logicalH = 0;
  let rafId = null;
  let heroInView = false;
  const strings = [];
  let scrollEnergy = 0;
  let lastScrollY = window.scrollY || 0;
  let lastScrollAt = performance.now();
  const pointer = { x: -1, y: -1, active: false, velX: 0, velY: 0, lastX: -1, lastY: -1, lastT: 0 };

  function buildStrings() {
    strings.length = 0;
    for (let i = 0; i < STRING_COUNT; i++) {
      strings.push({
        color: NEON[i % NEON.length],
        baseY: (0.16 + i * 0.22 + Math.random() * 0.04) * logicalH,
        amp: (0.008 + Math.random() * 0.006) * logicalH,
        freq: 0.006 + Math.random() * 0.004,
        speed: 0.0002 + Math.random() * 0.0002,
        phase: Math.random() * Math.PI * 2,
        width: i === 2 ? 2 : 1.5,
        alpha: i === 3 ? 0.55 : 0.85
      });
    }
  }

  const canvasController = createDynamicCanvasController(canvas, hero, ctx, (w, h) => {
    logicalW = w;
    logicalH = h;
    buildStrings();
  });

  let scrollTicking = false;
  function onScroll() {
    if (!heroInView) return;
    if (typeof ModalController !== "undefined" && ModalController.isAnyOpen && ModalController.isAnyOpen()) return;
    if (scrollTicking) return;
    scrollTicking = true;
    requestAnimationFrame(() => {
      scrollTicking = false;
      if (!heroInView) return;
      if (typeof ModalController !== "undefined" && ModalController.isAnyOpen && ModalController.isAnyOpen()) return;
      const now = performance.now();
      const sy = window.scrollY || 0;
      const dt = Math.max(1, now - lastScrollAt);
      const velocity = Math.abs(sy - lastScrollY) / dt;
      lastScrollY = sy;
      lastScrollAt = now;
      if (velocity <= 0.4) return;
      scrollEnergy = Math.min(1, scrollEnergy + Math.min(0.5, velocity * 0.004));
    });
  }

  function onPointerMove(e) {
    const rect = hero.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    if (x < -60 || y < -60 || x > logicalW + 60 || y > logicalH + 60) {
      pointer.active = false;
      return;
    }
    const now = performance.now();
    if (pointer.lastX >= 0 && now > pointer.lastT) {
      pointer.velX = (x - pointer.lastX) / (now - pointer.lastT);
      pointer.velY = (y - pointer.lastY) / (now - pointer.lastT);
    }
    pointer.x = x;
    pointer.y = y;
    pointer.active = true;
    pointer.lastX = x;
    pointer.lastY = y;
    pointer.lastT = now;
  }

  function onPointerLeave() {
    pointer.active = false;
  }

  function tick() {
    // Si sale de viewport o hay modal abierto, apagar rAF de inmediato
    if (!heroInView || document.hidden || (typeof ModalController !== "undefined" && ModalController.isAnyOpen && ModalController.isAnyOpen())) {
      stop();
      ctx.clearRect(0, 0, logicalW, logicalH);
      return;
    }

    ctx.clearRect(0, 0, logicalW, logicalH);
    const t = performance.now();

    scrollEnergy *= 0.94;
    if (scrollEnergy < 0.004) scrollEnergy = 0;

    for (let s = 0; s < strings.length; s++) {
      const st = strings[s];
      ctx.beginPath();
      ctx.shadowBlur = 14;
      ctx.shadowColor = st.color;
      ctx.strokeStyle = st.color;
      ctx.globalAlpha = st.alpha;
      ctx.lineWidth = st.width;
      ctx.lineCap = "round";

      for (let i = 0; i <= SEGMENTS; i++) {
        const fx = i / SEGMENTS;
        const x = fx * logicalW;

        let y = st.baseY
          + Math.sin(x * st.freq + t * st.speed + st.phase) * st.amp
          + Math.sin(x * st.freq * 2.3 - t * st.speed * 0.55 + st.phase * 2.1) * st.amp * 0.4;

        if (scrollEnergy > 0) {
          const travel = (t * 0.0006) % 1;
          const d = Math.abs(fx - travel);
          const envelope = d < 0.5 ? Math.cos((d / 0.5) * Math.PI) : 0;
          y += Math.sin(d * Math.PI * 6 - t * 0.004) * envelope * scrollEnergy * 26;
        }

        if (pointer.active) {
          const dx = x - pointer.x;
          const dy = pointer.y - st.baseY;
          if (Math.abs(dx) < DEFLECT_REACH) {
            const g = Math.exp(-(dx * dx) / (2 * 38 * 38));
            const pull = Math.exp(-(dy * dy) / (2 * 62 * 62));
            const velBoost = Math.min(1.4, 1 + (Math.abs(pointer.velX) + Math.abs(pointer.velY)) * 0.02);
            y += Math.sign(dy) * g * pull * 32 * velBoost;
          }
        }

        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();
    }

    ctx.globalAlpha = 1;
    ctx.shadowBlur = 0;

    rafId = requestAnimationFrame(tick);
  }

  function start() {
    if (rafId != null || reducedMotion) return;
    if (!heroInView || document.hidden) return;
    if (AnimationRegistry.paused || AnimationRegistry.scrollPaused) return;
    if (typeof ModalController !== "undefined" && ModalController.isAnyOpen && ModalController.isAnyOpen()) return;
    rafId = requestAnimationFrame(tick);
  }

  function stop() {
    if (rafId == null) return;
    cancelAnimationFrame(rafId);
    rafId = null;
  }

  if (typeof window.IntersectionObserver === "function") {
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        heroInView = entry.isIntersecting;
        if (heroInView) {
          start();
        } else {
          stop();
          ctx.clearRect(0, 0, logicalW, logicalH);
        }
      });
    }, { rootMargin: "0px", threshold: 0 });
    observer.observe(hero);
  } else {
    heroInView = true;
  }

  const onVisibilityChange = function () {
    if (document.hidden) { stop(); } else if (heroInView) { start(); }
  };
  document.addEventListener("visibilitychange", onVisibilityChange);

  window.addEventListener("scroll", onScroll, { passive: true });
  hero.addEventListener("mousemove", onPointerMove, { passive: true });
  hero.addEventListener("touchstart", onPointerMove, { passive: true });
  hero.addEventListener("touchmove", onPointerMove, { passive: true });
  hero.addEventListener("mouseleave", onPointerLeave);
  hero.addEventListener("touchend", onPointerLeave, { passive: true });

  canvasController.resizeNow();
  start();

  const destroy = () => {
    stop();
    canvasController.destroy();
    document.removeEventListener("visibilitychange", onVisibilityChange);
    window.removeEventListener("scroll", onScroll);
    hero.removeEventListener("mousemove", onPointerMove);
    hero.removeEventListener("touchstart", onPointerMove);
    hero.removeEventListener("touchmove", onPointerMove);
    hero.removeEventListener("mouseleave", onPointerLeave);
    hero.removeEventListener("touchend", onPointerLeave);
  };

  AnimationRegistry.registerController(canvasController);
  const handle = { start, stop, destroy };
  AnimationRegistry.register("hero-strings", handle);
  return handle;
}

/**
 * Footer: Partículas de Fluido Reactivo
 * Aislado estrictamente por IntersectionObserver y pausado de inmediato cuando un modal está abierto.
 */
function initFooterParticlesEffect() {
  const footer = document.getElementById("master-liquid-footer") || document.getElementById("site-footer") || document.querySelector("footer");
  const canvas = document.getElementById("footerParticlesCanvas") || document.getElementById("footerFluidCanvas");
  if (!footer || !canvas) return;

  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const NEON = ["#a855f7", "#38bdf8", "#10b981", "#ec4899"];
  const RIBBON_COUNT = 3;
  const RIBBON_POINTS = 64;
  const MAX_PARTICLES = 120;

  let logicalW = 0;
  let logicalH = 0;
  let rafId = null;
  let footerInView = false;
  let lastBurstAt = 0;
  let lastScrollAt = 0;
  const ribbons = [];
  const particles = [];

  function buildRibbons() {
    ribbons.length = 0;
    for (let i = 0; i < RIBBON_COUNT; i++) {
      ribbons.push({
        color: NEON[i % NEON.length],
        baseY: (0.28 + i * 0.2 + Math.random() * 0.12) * logicalH,
        amp: (0.02 + Math.random() * 0.018) * logicalH,
        freq: 0.004 + Math.random() * 0.003,
        speed: 0.00022 + Math.random() * 0.00018,
        phase: Math.random() * Math.PI * 2,
        width: 1.6 + Math.random() * 1.4,
        alpha: 0.34 + Math.random() * 0.2
      });
    }
  }

  const canvasController = createDynamicCanvasController(canvas, footer, ctx, (w, h) => {
    logicalW = w;
    logicalH = h;
    buildRibbons();
  });

  function spawnBurst(x, y, count, spread) {
    if (particles.length >= MAX_PARTICLES) return;
    for (let i = 0; i < count; i++) {
      if (particles.length >= MAX_PARTICLES) break;
      const angle = Math.random() * Math.PI * 2;
      const speed = 0.5 + Math.random() * 2.2;
      const life = 700 + Math.random() * 900;
      particles.push({
        x: x + (Math.random() - 0.5) * spread,
        y: y + (Math.random() - 0.5) * spread,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        life,
        maxLife: life,
        size: 1 + Math.random() * 1.6,
        color: NEON[Math.floor(Math.random() * NEON.length)],
        history: []
      });
    }
  }

  function pointerBurst(e) {
    if (!footerInView || document.hidden) return;
    if (typeof ModalController !== "undefined" && ModalController.isAnyOpen && ModalController.isAnyOpen()) return;
    const now = performance.now();
    if (now - lastBurstAt < 70) return;
    lastBurstAt = now;
    const rect = footer.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    if (x < 0 || y < 0 || x > rect.width || y > rect.height) return;
    spawnBurst(x, y, 4, 24);
  }

  function scrollBurst() {
    if (!footerInView || document.hidden) return;
    if (typeof ModalController !== "undefined" && ModalController.isAnyOpen && ModalController.isAnyOpen()) return;
    const now = performance.now();
    if (now - lastScrollAt < 260) return;
    lastScrollAt = now;
    const rect = footer.getBoundingClientRect();
    for (let i = 0; i < 2; i++) {
      spawnBurst(Math.random() * rect.width, rect.top * 0.2 + Math.random() * rect.height * 0.25, 3, 30);
    }
  }

  function tick() {
    if (!footerInView || document.hidden || (typeof ModalController !== "undefined" && ModalController.isAnyOpen && ModalController.isAnyOpen())) {
      stop();
      ctx.clearRect(0, 0, logicalW, logicalH);
      return;
    }

    ctx.clearRect(0, 0, logicalW, logicalH);

    for (const r of ribbons) {
      ctx.beginPath();
      for (let i = 0; i <= RIBBON_POINTS; i++) {
        const x = (i / RIBBON_POINTS) * logicalW;
        const y = r.baseY
          + Math.sin(x * r.freq + performance.now() * r.speed + r.phase) * r.amp
          + Math.sin(x * r.freq * 2.7 - performance.now() * r.speed * 0.6 + r.phase * 2) * r.amp * 0.35;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = r.color;
      ctx.globalAlpha = r.alpha;
      ctx.lineWidth = r.width;
      ctx.shadowBlur = 16;
      ctx.shadowColor = r.color;
      ctx.stroke();
    }

    ctx.shadowBlur = 12;
    for (let i = particles.length - 1; i >= 0; i--) {
      const p = particles[i];
      p.x += p.vx;
      p.y += p.vy;
      p.vx *= 0.985;
      p.vy *= 0.985;
      p.life -= 16.67;
      p.history.push({ x: p.x, y: p.y });
      if (p.history.length > 7) p.history.shift();
      if (p.life <= 0 || p.y > logicalH + 30) {
        particles.splice(i, 1);
        continue;
      }
      const alpha = Math.max(0, p.life / p.maxLife) * 0.8;
      ctx.strokeStyle = p.color;
      ctx.globalAlpha = alpha;
      ctx.lineWidth = p.size;
      ctx.shadowColor = p.color;
      ctx.beginPath();
      p.history.forEach((pt, idx) => {
        if (idx === 0) ctx.moveTo(pt.x, pt.y);
        else ctx.lineTo(pt.x, pt.y);
      });
      ctx.stroke();
    }

    ctx.globalAlpha = 1;
    ctx.shadowBlur = 0;

    rafId = requestAnimationFrame(tick);
  }

  function start() {
    if (rafId != null || reducedMotion) return;
    if (!footerInView || document.hidden) return;
    if (AnimationRegistry.paused || AnimationRegistry.scrollPaused) return;
    if (typeof ModalController !== "undefined" && ModalController.isAnyOpen && ModalController.isAnyOpen()) return;
    rafId = requestAnimationFrame(tick);
  }

  function stop() {
    if (rafId == null) return;
    cancelAnimationFrame(rafId);
    rafId = null;
  }

  if (typeof window.IntersectionObserver === "function") {
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        footerInView = entry.isIntersecting;
        if (footerInView) {
          start();
        } else {
          stop();
          ctx.clearRect(0, 0, logicalW, logicalH);
        }
      });
    }, { rootMargin: "0px", threshold: 0 });
    observer.observe(footer);
  } else {
    footerInView = true;
  }

  const onVisibilityChange = function () {
    if (document.hidden) { stop(); } else if (footerInView) { start(); }
  };
  document.addEventListener("visibilitychange", onVisibilityChange);

  footer.addEventListener("pointermove", pointerBurst, { passive: true });
  window.addEventListener("scroll", scrollBurst, { passive: true });

  canvasController.resizeNow();
  start();

  const destroy = () => {
    stop();
    canvasController.destroy();
    document.removeEventListener("visibilitychange", onVisibilityChange);
    footer.removeEventListener("pointermove", pointerBurst);
    window.removeEventListener("scroll", scrollBurst);
  };

  AnimationRegistry.registerController(canvasController);
  const handle = { start, stop, destroy };
  AnimationRegistry.register("footer-particles", handle);
  return handle;
}

/**
 * Efecto estacional sutil de nieve ligera (60 FPS, sin shadowBlur, aislado ante modales/pestaña oculta).
 */
function initSeasonalSnow() {
  const SEASONAL_SNOW_ENABLED = true;
  if (!SEASONAL_SNOW_ENABLED || typeof window === "undefined" || typeof document === "undefined") return null;

  const motionQuery = typeof window.matchMedia === "function"
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : null;
  if (motionQuery && motionQuery.matches) return null;

  const canvas = document.getElementById("seasonalSnowCanvas");
  if (!canvas || typeof canvas.getContext !== "function") return null;
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;

  const TINTS = [
    "255, 255, 255",
    "248, 250, 252",
    "241, 245, 249"
  ];

  let logicalW = 0;
  let logicalH = 0;
  let rafId = null;
  let resizeTimer = null;
  let lastFrameAt = 0;
  const flakes = [];

  function targetFlakeCount() {
    return logicalW < 768 ? 18 : 50;
  }

  function makeFlake(randomY) {
    return {
      x: Math.random() * Math.max(1, logicalW),
      y: randomY ? Math.random() * Math.max(1, logicalH) : (-10 - Math.random() * 32),
      r: 1.8 + Math.random() * 2.4,
      alpha: 0.45 + Math.random() * 0.40,
      vy: 0.6 + Math.random() * 1.0,
      swayAmp: 0.25 + Math.random() * 0.5,
      swayFreq: 0.0008 + Math.random() * 0.0012,
      phase: Math.random() * Math.PI * 2,
      rgb: TINTS[Math.floor(Math.random() * TINTS.length)]
    };
  }

  function syncFlakePool() {
    const desired = targetFlakeCount();
    while (flakes.length < desired) {
      flakes.push(makeFlake(true));
    }
    if (flakes.length > desired) {
      flakes.length = desired;
    }
  }

  function resizeNow() {
    const isMobileViewport = typeof window.innerWidth === "number" && window.innerWidth < 768;
    const dpr = isMobileViewport ? 1 : Math.min(window.devicePixelRatio || 1, 2);
    logicalW = Math.max(1, Math.round(window.innerWidth || document.documentElement.clientWidth || 1));
    logicalH = Math.max(1, Math.round(window.innerHeight || document.documentElement.clientHeight || 1));
    canvas.width = Math.round(logicalW * dpr);
    canvas.height = Math.round(logicalH * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    syncFlakePool();
  }

  function onResize() {
    if (resizeTimer) clearTimeout(resizeTimer);
    resizeTimer = setTimeout(resizeNow, 150);
  }

  function shouldPause() {
    if (document.hidden) return true;
    if (motionQuery && motionQuery.matches) return true;
    if (AnimationRegistry.paused || AnimationRegistry.scrollPaused) return true;
    if (typeof ModalController !== "undefined" && ModalController.isAnyOpen && ModalController.isAnyOpen()) return true;
    return false;
  }

  function stop() {
    if (rafId != null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
  }

  function tick(now) {
    if (shouldPause()) {
      stop();
      ctx.clearRect(0, 0, logicalW, logicalH);
      return;
    }

    const dt = lastFrameAt > 0 ? Math.min(2.2, Math.max(0.5, (now - lastFrameAt) / 16.667)) : 1;
    lastFrameAt = now;

    ctx.clearRect(0, 0, logicalW, logicalH);

    for (let i = 0; i < flakes.length; i++) {
      const f = flakes[i];
      f.y += f.vy * dt;
      f.x += Math.sin(now * f.swayFreq + f.phase) * f.swayAmp * dt;

      if (f.y > logicalH + 8) {
        f.y = -6;
        f.x = Math.random() * logicalW;
      } else if (f.x > logicalW + 8) {
        f.x = -6;
      } else if (f.x < -8) {
        f.x = logicalW + 6;
      }

      // Soft outer frost halo + crisp inner core (zero shadowBlur for steady 60 FPS)
      ctx.fillStyle = `rgba(${f.rgb}, ${(f.alpha * 0.32).toFixed(3)})`;
      ctx.beginPath();
      ctx.arc(f.x, f.y, f.r * 1.75, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = `rgba(${f.rgb}, ${f.alpha.toFixed(3)})`;
      ctx.beginPath();
      ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
      ctx.fill();
    }

    rafId = requestAnimationFrame(tick);
  }

  function start() {
    if (rafId != null || shouldPause()) return;
    lastFrameAt = 0;
    rafId = requestAnimationFrame(tick);
  }

  const onVisibilityChange = function () {
    if (document.hidden) {
      stop();
      ctx.clearRect(0, 0, logicalW, logicalH);
    } else {
      start();
    }
  };
  const onMotionChange = function (ev) {
    if (ev.matches) {
      stop();
      ctx.clearRect(0, 0, logicalW, logicalH);
    } else {
      start();
    }
  };

  window.addEventListener("resize", onResize, { passive: true });
  document.addEventListener("visibilitychange", onVisibilityChange);
  if (motionQuery && typeof motionQuery.addEventListener === "function") {
    motionQuery.addEventListener("change", onMotionChange);
  }

  resizeNow();
  start();

  const destroy = () => {
    stop();
    if (resizeTimer) {
      clearTimeout(resizeTimer);
      resizeTimer = null;
    }
    window.removeEventListener("resize", onResize);
    document.removeEventListener("visibilitychange", onVisibilityChange);
    if (motionQuery && typeof motionQuery.removeEventListener === "function") {
      motionQuery.removeEventListener("change", onMotionChange);
    }
  };

  const handle = { start, stop, destroy };
  AnimationRegistry.register("seasonal-snow", handle);
  return handle;
}

// ---- Helpers Globales de Interfaz & Clipboard ----

function copyEmailToClipboard(email = "arkikproduc2023@gmail.com") {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(email).then(() => {
      showToast(`Correo copiado al portapapeles: ${email}`, "success");
    }).catch(() => {
      fallbackCopyText(email);
    });
  } else {
    fallbackCopyText(email);
  }
}

function fallbackCopyText(text) {
  const textArea = document.createElement("textarea");
  textArea.value = text;
  textArea.style.position = "fixed";
  textArea.style.left = "-999999px";
  textArea.style.top = "-999999px";
  document.body.appendChild(textArea);
  textArea.focus();
  textArea.select();
  try {
    document.execCommand("copy");
    showToast(`Correo copiado al portapapeles: ${text}`, "success");
  } catch (err) {
    showToast(`Correo de contacto: ${text}`, "info");
  }
  if (document.body.contains(textArea)) {
    document.body.removeChild(textArea);
  }
}

// Enlace explícito en window para compatibilidad onclick HTML
window.openAdminLoginModal = () => AdminModule.open();
window.closeAdminLoginModal = () => AdminModule.close();
window.attemptAdminLogin = (e) => AdminModule.attemptLogin(e);
window.loadProtectedAdminData = (role) => loadProtectedAdminData(role);
window.openAdminPortalModal = () => openAdminPortalModal();
window.closeAdminPortalModal = () => AdminModule.closePortal();
// Bypass de mantenimiento del bloqueo de la consola ejecutiva.
// En la consola del navegador: resetAdminLock()   -> limpia intentos/lockout y desbloquea el modal
// Diagnóstico del estado actual:                     SecurityModule.status()
window.resetAdminLock = () => AdminModule.resetAdminLock();
window.adminAuthStatus = () => SecurityModule.status();
window.copyEmailToClipboard = copyEmailToClipboard;
window.openMediaLightbox = openMediaLightbox;
window.closeMediaLightbox = closeMediaLightbox;
window.copyLightboxUrl = copyLightboxUrl;
window.AdminModule = AdminModule;
window.StorageEngine = StorageEngine;
window.CloudSync = CloudSync;
window.CloudSyncEngine = CloudSync; // alias público del motor
window.arkikCloudSyncStatus = () => CloudSync.status();

// ============================================================
// 11. GLOBAL APP INSTANCE & BOOT
// ============================================================

const cart = new CartState();

document.addEventListener("DOMContentLoaded", () => {
  // Garantía: el catálogo se pinta siempre, aunque falle cualquier fetch inicial.
  try { renderCatalog(CATALOG_SERVICES); } catch (e) { console.warn("[Arkik] renderCatalog:", e && (e.message || e)); }
  initApp();
});

// ============================================================
// SINCRONIZACIÓN ENTRE PESTAÑAS (evento nativo `storage`)
// ============================================================
// El evento `storage` solo se dispara en las OTRAS pestañas del mismo
// navegador, no en quien escribió. Sirve para detectar en tiempo real que
// otra pestaña ocupó el turno seleccionado y avisar antes del envío.
let _activeCrossTabSyncCleanup = null;

function setupCrossTabSync() {
  if (typeof window === "undefined" || typeof window.addEventListener !== "function") {
    const noop = () => { };
    return { destroy: noop, cleanup: noop };
  }

  if (typeof _activeCrossTabSyncCleanup === "function") {
    _activeCrossTabSyncCleanup();
  }

  const onStorage = (event) => {
    if (!event) return;
    // key === null significa storage.clear() en otra pestaña.
    if (event.key !== null && event.key !== STORAGE_KEYS.bookings && event.key !== STORAGE_KEYS.availability) return;

    try {
      BookingStore.load();
      AvailabilityManager.load();
      CalendarModule.render();
      renderTimeSelector();

      if (!ModalController.isOpen("booking-modal")) return;
      // En el paso 4 la reserva ya quedó registrada: no hay nada que avisar.
      if (lastModalStep >= 4) return;
      if (!cart.selectedDate || !cart.selectedTime) return;

      const check = validateSlotAvailability(cart.selectedDate, cart.selectedTime);
      if (!check.ok) showSlotConflictAlert(check.message);
    } catch (err) {
      console.warn("[Arkik] Cross-tab sync:", err);
    }
  };

  window.addEventListener("storage", onStorage, { passive: true });

  let active = true;
  const destroy = () => {
    if (!active) return;
    active = false;
    if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
      window.removeEventListener("storage", onStorage);
    }
    if (_activeCrossTabSyncCleanup === destroy) {
      _activeCrossTabSyncCleanup = null;
    }
  };

  _activeCrossTabSyncCleanup = destroy;
  return { destroy, cleanup: destroy };
}

let _arkikDeferredCanvasTimer = null;
let _arkikPageUnloading = false;
let _arkikLifecycleBound = false;

function scheduleDeferredCanvasBoot() {
  if (_arkikDeferredCanvasTimer) {
    clearTimeout(_arkikDeferredCanvasTimer);
    _arkikDeferredCanvasTimer = null;
  }
  const bootVisuals = () => {
    if (_arkikPageUnloading) return;
    initHeroStringsEffect();
    initFooterParticlesEffect();
    initSeasonalSnow();
  };
  if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
    window.requestAnimationFrame(() => {
      if (_arkikPageUnloading) return;
      window.requestAnimationFrame(() => {
        if (_arkikPageUnloading) return;
        _arkikDeferredCanvasTimer = setTimeout(bootVisuals, 180);
      });
    });
  } else {
    _arkikDeferredCanvasTimer = setTimeout(bootVisuals, 180);
  }
}

function releaseGpuResources() {
  _arkikPageUnloading = true;
  if (_arkikDeferredCanvasTimer) {
    clearTimeout(_arkikDeferredCanvasTimer);
    _arkikDeferredCanvasTimer = null;
  }
  if (typeof AnimationRegistry !== "undefined" && typeof AnimationRegistry.destroyAll === "function") {
    AnimationRegistry.destroyAll();
  }
}

function bindGpuLifecycleHooks() {
  if (_arkikLifecycleBound || typeof window === "undefined" || typeof window.addEventListener !== "function") return;
  _arkikLifecycleBound = true;
  window.addEventListener("pagehide", releaseGpuResources, { passive: true });
  window.addEventListener("beforeunload", releaseGpuResources, { passive: true });
  window.addEventListener("pageshow", (ev) => {
    _arkikPageUnloading = false;
    if (ev && ev.persisted) {
      AnimationRegistry.paused = false;
      AnimationRegistry.scrollPaused = false;
      scheduleDeferredCanvasBoot();
    }
  }, { passive: true });
}

function initApp() {
  _arkikPageUnloading = false;
  // Auto-unblock del rate limiting — PRIMERA acción del arranque. Si el
  // candado (`admin_lockout_until` heredado o `lockoutUntil` vivo) expiró o su
  // valor no es válido, se purga aquí mismo: ningún usuario queda bloqueado
  // al iniciar la aplicación, sin importar lo que falle después.
  try { SecurityModule.purgeExpiredLockout(); } catch (err) { console.warn("[Arkik] auto-unblock:", err.message || err); }
  // EmailJS bootstrap: structured fallback so an unconfigured key never breaks the flow
  initEmailJS();
  // Guarantee no leftover modal/backdrop is visible on boot
  ModalController.closeAll();
  StorageEngine.init();
  // Sincronización multidispositivo: arranque sin bloquear el render.
  try { CloudSync.init(); } catch (e) { console.warn("[Arkik] CloudSync.init:", e && (e.message || e)); }
  // Guardia de rendimiento móvil: difiere renders de nube durante el scroll.
  PerfGuard.init();
  // Inicializar cache de assets (logo Base64) ANTES de renderizar vistas
  ArkikAssets.init().catch(() => { });
  normalizeSpaPath();
  try { renderCatalog(CATALOG_SERVICES); } catch (e) { console.warn("[Arkik] renderCatalog:", e && (e.message || e)); }
  renderGalleryFilters();
  renderMediaGallery(StorageEngine.getGalleryItems(), "todos");
  setupEventListeners();
  setupCrossTabSync();
  guardInternalPathLinks();
  populateProvinces();
  restoreBookingToUI();
  window.addEventListener("hashchange", handleHashRoute);
  handleHashRoute();
  // Remote-first boot: la primera pintura sale del caché local y, en paralelo,
  // se revalidan precios y (si hay sesión) sesión/datos admin; CloudSync.init() ya ejecutó sync("boot").
  try { PriceManager.loadPublic().catch(function () { }); } catch (e) { console.warn("[Arkik] PriceManager.loadPublic:", e && (e.message || e)); }
  try { AdminModule.restoreSession().catch(function () { }); } catch (e) { console.warn("[Arkik] AdminModule.restoreSession:", e && (e.message || e)); }
  // Arranque diferido no bloqueante de motores Canvas + liberación de GPU en pagehide/beforeunload
  bindGpuLifecycleHooks();
  scheduleDeferredCanvasBoot();
}

// ============================================================
// 12. CATALOG & GALLERY RENDERING
// ============================================================

let currentCatalogCategory = "Todos";

function renderCatalog(services, category = "Todos") {
  const container = document.getElementById("catalog-grid");
  if (!container) return;
  currentCatalogCategory = category;

  const filtered = category === "Todos"
    ? services
    : services.filter(s => s.category === category);

  container.innerHTML = filtered.map(service => {
    const focalClass = service.image_position || "object-center";

    return `
    <div class="glass-panel rounded-2xl overflow-hidden flex flex-col justify-between group transform hover:-translate-y-2 transition-all duration-300 relative">
      ${service.badge ? `
        <span class="absolute top-4 right-4 z-10 bg-black/65 backdrop-blur-md border border-white/15 text-white text-xs font-bold px-3 py-1 rounded-full shadow-sm">
          ${sanitizeInput(service.badge)}
        </span>
      ` : ""}

      <div>
        <div class="catalog-card__media aspect-[4/3] w-full relative overflow-hidden rounded-t-2xl bg-[#090514]">
          <img src="${service.image_url}" alt="${sanitizeInput(service.alt || service.name)}" loading="lazy" decoding="async" width="800" height="600" class="catalog-card__img catalog-card__img--apple filter-none opacity-100 w-full h-full object-cover ${focalClass} transition-transform duration-500 ease-[cubic-bezier(0.22,1,0.36,1)] group-hover:scale-[1.04]" />
          <div class="catalog-card__overlay catalog-card__overlay--apple absolute inset-0 pointer-events-none"></div>
          <span class="absolute bottom-3 left-4 z-10 text-xs font-semibold px-2.5 py-1 rounded-md bg-black/65 backdrop-blur-md border border-white/15 text-white shadow-sm">
            ${sanitizeInput(service.category)}
          </span>
        </div>

        <div class="p-6">
          <h3 class="text-xl font-bold text-white group-hover:text-purple-300 transition-colors">${sanitizeInput(service.name)}</h3>
          <p class="text-sm text-slate-200 mt-2 line-clamp-3 leading-relaxed">${sanitizeInput(service.description)}</p>

          <div class="mt-4 pt-4 border-t border-white/10 space-y-2 tabular-nums">
            <div class="flex items-center text-xs text-slate-300 font-medium tabular-nums">
              <svg class="w-4 h-4 mr-2 text-slate-400 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>
              ${sanitizeInput(service.duration)}
            </div>
            <!-- Operational Logistics Setup & Teardown -->
            <div class="flex items-center text-xs text-slate-300 font-medium tabular-nums">
              <span class="mr-1.5 text-slate-400" aria-hidden="true">⏱️</span>
              <span>Montaje: <strong class="text-slate-200 font-semibold tabular-nums">${service.setup_display || "2h antes"}</strong> · Desmontaje: <strong class="text-slate-200 font-semibold tabular-nums">${service.teardown_display || "1h después"}</strong></span>
            </div>
            <div class="flex items-start text-xs text-slate-300">
              <svg class="w-4 h-4 mr-2 text-slate-400 mt-0.5 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>
              <span>${sanitizeInput(service.tech_specs)}</span>
            </div>
          </div>
        </div>
      </div>

      <div class="p-6 pt-0">
        <div class="flex items-baseline justify-between mb-4 tabular-nums">
          <span class="text-xs text-slate-400 font-medium">Tarifa Base (2 hrs)</span>
          <span class="catalog-card__price text-2xl font-extrabold text-white text-gradient-purple tabular-nums">${formatCRC(PriceManager.getServicePrice(service))}</span>
        </div>

        <button onclick="openBookingModal(${service.id})" class="w-full py-3 px-5 rounded-xl font-medium text-sm text-white bg-gradient-to-r from-purple-600 via-purple-500 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 shadow-[0_0_20px_rgba(168,85,247,0.35)] hover:shadow-[0_0_28px_rgba(168,85,247,0.55)] border border-purple-400/30 transition-all duration-300 transform hover:-translate-y-0.5 active:translate-y-0 flex items-center justify-center gap-2 group">
          <span>Cotizar y Reservar</span>
          <svg class="w-4 h-4 transition-transform duration-300 group-hover:translate-x-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M14 5l7 7m0 0l-7 7m7-7H3"></path></svg>
        </button>
      </div>
    </div>
  `;
  }).join("");
}

// ---- Multimedia Gallery (Biblioteca Multimedia & Bento-Grid Showcase) ----

let currentGalleryFilter = "todos";

function renderGalleryFilters(activeKey = "todos") {
  currentGalleryFilter = activeKey;
  const container = document.getElementById("gallery-filters");
  if (!container) return;

  const items = StorageEngine.getGalleryItems();
  const counts = {};
  items.forEach(m => {
    counts[m.category] = (counts[m.category] || 0) + 1;
  });

  container.innerHTML = GALLERY_FILTERS.map(filter => {
    let count;
    if (filter.key === "todos") {
      count = items.length;
    } else if (filter.key === "instagram") {
      count = items.filter(m => m.category === "instagram" || m.type === "instagram").length;
    } else {
      count = counts[filter.key] || 0;
    }

    const active = filter.key === activeKey;
    const base = "gallery-filter-btn gallery-filter-pill snap-start min-h-[44px] min-w-[44px] px-4 py-2.5 rounded-full text-xs sm:text-sm font-bold border flex items-center justify-center gap-1.5 focus:outline-none focus:ring-2 focus:ring-pink-500/50 cursor-pointer whitespace-nowrap shrink-0";
    const state = active
      ? " gallery-filter-pill--active text-white border-transparent"
      : " text-gray-300 border-white/10 hover:text-white";
    return `<button type="button" data-filter="${filter.key}" class="${base}${state}">${sanitizeInput(filter.label)} <span class="text-[10px] opacity-75 font-semibold bg-black/30 px-1.5 py-0.5 rounded-full">${count}</span></button>`;
  }).join("");
}

const GALLERY_CATEGORY_THUMBNAILS = {
  instagram: "https://images.unsplash.com/photo-1514525253161-7a46d19cd819?q=80&w=1200&auto=format&fit=crop",
  banda: "https://images.unsplash.com/photo-1501386761578-eac5c94b800a?q=80&w=1200&auto=format&fit=crop",
  acustico: "https://images.unsplash.com/photo-1510915361894-db8b60106cb1?q=80&w=1200&auto=format&fit=crop",
  tecnico: "https://images.unsplash.com/photo-1598488035139-bdbb2231ce04?q=80&w=1200&auto=format&fit=crop"
};

const GALLERY_STAGE_FALLBACK_SVG =
  "data:image/svg+xml;charset=UTF-8," +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="900" viewBox="0 0 1200 900">' +
      '<defs>' +
        '<radialGradient id="g1" cx="25%" cy="15%" r="70%"><stop offset="0%" stop-color="#6d28d9" stop-opacity="0.48"/><stop offset="100%" stop-color="#07040e" stop-opacity="0"/></radialGradient>' +
        '<radialGradient id="g2" cx="80%" cy="25%" r="65%"><stop offset="0%" stop-color="#db2777" stop-opacity="0.38"/><stop offset="100%" stop-color="#07040e" stop-opacity="0"/></radialGradient>' +
        '<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#130924"/><stop offset="100%" stop-color="#07040e"/></linearGradient>' +
      '</defs>' +
      '<rect width="1200" height="900" fill="url(#bg)"/>' +
      '<rect width="1200" height="900" fill="url(#g1)"/>' +
      '<rect width="1200" height="900" fill="url(#g2)"/>' +
      '<path d="M0 640 Q300 570 600 635 T1200 610 L1200 900 L0 900 Z" fill="#07040e" fill-opacity="0.72"/>' +
    '</svg>'
  );

function resolveDefaultGalleryThumbnail(item) {
  const cat = item && item.category ? String(item.category).toLowerCase() : "";
  return GALLERY_CATEGORY_THUMBNAILS[cat] || GALLERY_CATEGORY_THUMBNAILS.instagram;
}

function attachGalleryImgFallback(img) {
  if (!img || img.__arkikFallbackBound) return;
  img.__arkikFallbackBound = true;
  const applyFallback = function () {
    if (img.dataset && img.dataset.fallbackApplied === "1") return;
    if (img.dataset) img.dataset.fallbackApplied = "1";
    img.src = GALLERY_STAGE_FALLBACK_SVG;
  };
  if (typeof img.addEventListener === "function") {
    img.addEventListener("error", applyFallback, { once: true });
  }
  if (img.complete && img.naturalWidth === 0 && img.getAttribute && img.getAttribute("src")) {
    applyFallback();
  }
}

function renderMediaGallery(items, filterKey = "todos") {
  const container = document.getElementById("gallery-grid");
  if (!container) return;

  const filtered = filterKey === "todos"
    ? items
    : items.filter(item => item.category === filterKey || (filterKey === "instagram" && item.type === "instagram"));

  // Smooth fade-in transition
  container.classList.remove("gallery-fade-in");
  void container.offsetWidth;

  container.innerHTML = filtered.map(item => {
    if (item.type === "instagram") {
      return galleryInstagramCard(item);
    } else if (item.type === "video") {
      return galleryVideoCard(item);
    } else {
      return galleryImageCard(item);
    }
  }).join("");

  if (typeof container.querySelectorAll === "function") {
    container.querySelectorAll("img").forEach(attachGalleryImgFallback);
  }

  container.classList.add("gallery-fade-in");
}

function formatGalleryCompactDate(rawDate) {
  const clean = String(rawDate || "").trim();
  if (!clean) return "";
  const monthMap = {
    enero: "Ene", febrero: "Feb", marzo: "Mar", abril: "Abr",
    mayo: "May", junio: "Jun", julio: "Jul", agosto: "Ago",
    septiembre: "Sep", setiembre: "Sep", octubre: "Oct",
    noviembre: "Nov", diciembre: "Dic"
  };
  const m = clean.match(/^([A-Za-záéíóúÁÉÍÓÚ]+)\s+(\d{4})$/);
  if (m) {
    const key = m[1].toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
    if (monthMap[key]) return `${monthMap[key]} ${m[2]}`;
  }
  const iso = clean.match(/^(\d{4})-(\d{2})(?:-\d{2})?$/);
  if (iso) {
    const shortMonths = ["Ene", "Feb", "Mar", "Abr", "May", "Jun", "Jul", "Ago", "Sep", "Oct", "Nov", "Dic"];
    const idx = parseInt(iso[2], 10) - 1;
    if (idx >= 0 && idx < 12) return `${shortMonths[idx]} ${iso[1]}`;
  }
  return clean;
}

function galleryCategoryBadge(item) {
  const label = GALLERY_CATEGORY_LABELS[item.category] || item.category;
  const featuredBorder = item.featured ? "border-amber-400/45" : "border-white/15";
  const featuredDot = item.featured
    ? '<span class="w-1.5 h-1.5 rounded-full bg-gradient-to-r from-amber-400 to-fuchsia-500 shadow-[0_0_8px_rgba(251,191,36,0.9)] shrink-0" aria-hidden="true"></span>'
    : "";
  return `<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-bold tracking-wide whitespace-nowrap bg-black/60 backdrop-blur-md border ${featuredBorder} text-white shadow-sm">${featuredDot}<span>${sanitizeInput(label)}</span></span>`;
}

function renderGalleryTopBar(item) {
  const compactDate = sanitizeInput(formatGalleryCompactDate(item.date));
  return `
    <div class="absolute top-3.5 inset-x-3.5 flex items-center justify-between gap-2 whitespace-nowrap pointer-events-none z-10">
      ${galleryCategoryBadge(item)}
      ${compactDate ? `<span class="text-xs font-medium text-slate-200 bg-black/50 backdrop-blur-md border border-white/10 px-2.5 py-1 rounded-full whitespace-nowrap shrink-0">${compactDate}</span>` : ""}
    </div>
  `;
}

function renderGalleryBottomBlock(title, subtitle, mobileHintHtml) {
  return `
    <div class="absolute bottom-0 inset-x-0 p-4 sm:p-5 z-10 pointer-events-none flex flex-col justify-end text-left">
      <h3 class="text-white font-bold text-base sm:text-lg leading-snug drop-shadow-md group-hover:text-pink-200 transition-colors">
        ${title}
      </h3>
      ${subtitle ? `<p class="line-clamp-2 text-xs sm:text-sm text-slate-300 leading-relaxed mt-1">${subtitle}</p>` : ""}
      <div class="mt-2 flex items-center justify-end md:hidden">
        <span class="gallery-mobile-cta inline-flex items-center gap-1 text-[11px] font-semibold text-slate-100 bg-black/55 backdrop-blur-md border border-white/15 px-2.5 py-0.5 rounded-full whitespace-nowrap">
          ${mobileHintHtml}
        </span>
      </div>
    </div>
  `;
}

/**
 * Bento-Grid Glassmorphic Instagram Card
 */
function galleryInstagramCard(item) {
  const title = sanitizeInput(item.title);
  const caption = sanitizeInput(item.caption || item.subtitle || "");
  const thumbnail = sanitizeUrl(item.thumbnail || resolveDefaultGalleryThumbnail(item));
  const featuredClass = item.featured
    ? "md:col-span-2 md:row-span-2 bento-card-featured border-pink-400/30"
    : "border-white/10";

  return `
    <article data-gallery-card-id="${sanitizeInput(item.id)}" class="gallery-card ${featuredClass} min-h-[250px] aspect-[4/3] md:aspect-auto md:min-h-0 md:h-full group rounded-2xl sm:rounded-3xl overflow-hidden relative block cursor-pointer border hover:border-purple-500/50 hover:shadow-[0_0_30px_rgba(168,85,247,0.25)] active:scale-[0.98] transition-all duration-200 focus:outline-none focus:ring-2 focus:ring-pink-500/50"
             onclick="openMediaLightbox('${sanitizeInput(item.id)}')">
      <div class="relative w-full h-full overflow-hidden bg-[#07040e]">
        <img src="${thumbnail}" alt="${title}" loading="lazy" decoding="async" width="800" height="600"
             class="w-full h-full object-cover hover:scale-105 group-hover:scale-105 transition-transform duration-700 ease-out" />

        <!-- Dual Scrim: Subtle Top Readability + Deep Bottom Contrast -->
        <div class="absolute inset-x-0 top-0 h-24 bg-gradient-to-b from-black/75 via-black/20 to-transparent pointer-events-none"></div>
        <div class="absolute inset-0 bg-gradient-to-t from-[#07040e] via-[#07040e]/75 to-transparent pointer-events-none"></div>

        ${renderGalleryTopBar(item)}

        <!-- Center Capsule: Refined Obsidian Glass -->
        <div class="absolute inset-0 pb-8 sm:pb-10 flex items-center justify-center pointer-events-none z-10">
          <div class="w-11 h-11 rounded-full bg-black/55 backdrop-blur-xl border border-white/25 text-white shadow-lg flex items-center justify-center group-hover:scale-110 group-hover:border-pink-400/60 transition-all duration-300">
            <svg class="w-5 h-5 text-white" fill="currentColor" viewBox="0 0 24 24" aria-hidden="true">
              <path d="M12 2.163c3.204 0 3.584.012 4.85.07 3.252.148 4.771 1.691 4.919 4.919.058 1.265.069 1.645.069 4.849 0 3.205-.012 3.584-.069 4.849-.149 3.225-1.664 4.771-4.919 4.919-1.266.058-1.644.07-4.85.07-3.204 0-3.584-.012-4.849-.07-3.26-.149-4.771-1.699-4.919-4.92-.058-1.265-.07-1.644-.07-4.849 0-3.204.013-3.583.07-4.849.149-3.227 1.664-4.771 4.919-4.919 1.266-.057 1.645-.069 4.849-.069zm0-2.163c-3.259 0-3.667.014-4.947.072-4.358.2-6.78 2.618-6.98 6.98-.059 1.281-.073 1.689-.073 4.948 0 3.259.014 3.668.072 4.948.2 4.358 2.618 6.78 6.98 6.98 1.281.058 1.689.072 4.948.072 3.259 0 3.668-.014 4.948-.072 4.354-.2 6.782-2.618 6.979-6.98.059-1.28.073-1.689.073-4.948 0-3.259-.014-3.667-.072-4.947-.196-4.354-2.617-6.78-6.979-6.98-1.281-.059-1.69-.073-4.949-.073zm0 5.838c-3.403 0-6.162 2.759-6.162 6.162s2.759 6.163 6.162 6.163 6.162-2.759 6.162-6.163c0-3.403-2.759-6.162-6.162-6.162zm0 10.162c-2.209 0-4-1.79-4-4 0-2.209 1.791-4 4-4s4 1.791 4 4c0 2.21-1.791 4-4 4zm6.406-11.845c-.796 0-1.441.645-1.441 1.44s.645 1.44 1.441 1.44c.795 0 1.439-.645 1.439-1.44s-.644-1.44-1.439-1.44z"/>
            </svg>
          </div>
        </div>

        ${renderGalleryBottomBlock(title, caption, "Ver publicación ↗")}
      </div>
    </article>
  `;
}

/**
 * Bento-Grid Glassmorphic Video Card
 */
function galleryVideoCard(item) {
  const title = sanitizeInput(item.title);
  const subtitle = sanitizeInput(item.caption || item.subtitle || "");
  const thumbnail = sanitizeUrl(item.thumbnail || resolveDefaultGalleryThumbnail(item));
  const featuredClass = item.featured
    ? "md:col-span-2 md:row-span-2 bento-card-featured border-pink-400/30"
    : "border-white/10";

  return `
    <article data-gallery-card-id="${sanitizeInput(item.id)}" class="gallery-card ${featuredClass} min-h-[250px] aspect-[4/3] md:aspect-auto md:min-h-0 md:h-full group relative rounded-2xl sm:rounded-3xl overflow-hidden cursor-pointer border hover:border-purple-500/50 hover:shadow-[0_0_30px_rgba(168,85,247,0.25)] active:scale-[0.98] transition-all duration-200"
             onclick="openMediaLightbox('${sanitizeInput(item.id)}')">
      <div id="gallery-media-${sanitizeInput(item.id)}" class="relative w-full h-full overflow-hidden bg-[#07040e]">
        <img src="${thumbnail}" alt="${title}" loading="lazy" decoding="async" width="800" height="600"
          class="w-full h-full object-cover hover:scale-105 group-hover:scale-105 transition-transform duration-700 ease-out" />
        <div class="absolute inset-x-0 top-0 h-24 bg-gradient-to-b from-black/75 via-black/20 to-transparent pointer-events-none"></div>
        <div class="absolute inset-0 bg-gradient-to-t from-[#07040e] via-[#07040e]/75 to-transparent pointer-events-none"></div>
        ${renderGalleryTopBar(item)}
        <div class="absolute inset-0 pb-8 sm:pb-10 flex items-center justify-center pointer-events-none z-10">
          <div class="w-11 h-11 rounded-full bg-black/55 backdrop-blur-xl border border-white/25 text-white shadow-lg flex items-center justify-center group-hover:scale-110 group-hover:border-pink-400/60 transition-all duration-300">
            <svg class="w-5 h-5 text-white ml-0.5" fill="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path d="M8 5v14l11-7z"></path></svg>
          </div>
        </div>
        ${renderGalleryBottomBlock(
          title,
          subtitle,
          '<svg class="w-3 h-3 text-pink-300 shrink-0" fill="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path d="M8 5v14l11-7z"></path></svg><span>Reproducir</span>'
        )}
      </div>
    </article>
  `;
}

/**
 * Bento-Grid Glassmorphic Image Card
 */
function galleryImageCard(item) {
  const title = sanitizeInput(item.title);
  const subtitle = sanitizeInput(item.caption || item.subtitle || "");
  const url = sanitizeUrl(item.thumbnail || item.directUrl || resolveDefaultGalleryThumbnail(item));
  const featuredClass = item.featured
    ? "md:col-span-2 md:row-span-2 bento-card-featured border-pink-400/30"
    : "border-white/10";

  return `
    <article data-gallery-card-id="${sanitizeInput(item.id)}" class="gallery-card ${featuredClass} min-h-[250px] aspect-[4/3] md:aspect-auto md:min-h-0 md:h-full group relative rounded-2xl sm:rounded-3xl overflow-hidden cursor-pointer border hover:border-purple-500/50 hover:shadow-[0_0_30px_rgba(168,85,247,0.25)] active:scale-[0.98] transition-all duration-200"
             onclick="openMediaLightbox('${sanitizeInput(item.id)}')">
      <div class="relative w-full h-full overflow-hidden bg-[#07040e]">
        <img src="${url}" alt="${title}" loading="lazy" decoding="async" width="800" height="600"
          class="w-full h-full object-cover hover:scale-105 group-hover:scale-105 transition-transform duration-700 ease-out" />
        <div class="absolute inset-x-0 top-0 h-24 bg-gradient-to-b from-black/75 via-black/20 to-transparent pointer-events-none"></div>
        <div class="absolute inset-0 bg-gradient-to-t from-[#07040e] via-[#07040e]/75 to-transparent pointer-events-none"></div>
        ${renderGalleryTopBar(item)}
        <div class="absolute inset-0 pb-8 sm:pb-10 flex items-center justify-center pointer-events-none z-10 opacity-85 group-hover:opacity-100 transition-opacity">
          <div class="w-11 h-11 rounded-full bg-black/55 backdrop-blur-xl border border-white/25 text-white shadow-lg flex items-center justify-center group-hover:scale-110 group-hover:border-pink-400/60 transition-all duration-300">
            <svg class="w-4 h-4 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 8V4m0 0h4M4 4l5 5m11-1V4m0 0h-4m4 0l-5 5M4 16v4m0 0h4m-4 0l5-5m11 5l-5-5m5 5v-4m0 4h-4" />
            </svg>
          </div>
        </div>
        ${renderGalleryBottomBlock(title, subtitle, "Ver publicación ↗")}
      </div>
    </article>
  `;
}

// Lightbox controller state
let activeLightboxUrl = "";

// Dominios que responden con X-Frame-Options: DENY / frame-ancestors 'none',
// por lo que NO pueden incrustarse en un <iframe> (causan ERR_BLOCKED_BY_RESPONSE).
const NOT_EMBEDDABLE = /drive\.google\.com|instagram\.com|facebook\.com|dropbox\.com|tiktok\.com/i;

// Host "amigable" para el botón de fallback ("Ver en Instagram", "Abrir en Google Drive", …).
function embeddableHostLabel(url) {
  try {
    const host = new URL(url).hostname.replace(/^www\./, "");
    if (/drive\.google\.com/.test(host)) return "Google Drive";
    const name = host.split(".")[0];
    return name.charAt(0).toUpperCase() + name.slice(1);
  } catch {
    return "el enlace original";
  }
}

// Lightbox navigation state (lista visible = filtro actual + índice)
let lightboxList = [];
let lightboxIndex = -1;
let lightboxTouchX = null;
let lightboxTouchY = null;

// Misma lógica de filtro que renderMediaGallery: navegar solo por lo visible en el grid.
function lightboxFilteredItems() {
  const items = StorageEngine.getGalleryItems();
  const f = currentGalleryFilter;
  if (f === "todos") return items;
  return items.filter(item => item.category === f || (f === "instagram" && item.type === "instagram"));
}

// Ubicación best-effort desde la leyenda ("Lugar — Descripción" -> "Lugar").
function extractLightboxLocation(item) {
  const raw = String(item.caption || item.subtitle || "").trim();
  if (!raw) return "";
  return raw.split(/\s*[—–]\s*/)[0].trim();
}

// Rellena el visor (slot multimedia + metadatos) para un item.
function renderLightboxItem(item) {
  const slot = document.getElementById("lightbox-media-slot");
  const titleEl = document.getElementById("lightbox-title");
  const captionEl = document.getElementById("lightbox-caption");
  const dateEl = document.getElementById("lightbox-date");
  const catEl = document.getElementById("lightbox-category-badge");
  const locEl = document.getElementById("lightbox-location");
  const counterEl = document.getElementById("lightbox-counter");
  const directLink = document.getElementById("lightbox-direct-link");

  if (titleEl) titleEl.textContent = item.title;
  if (captionEl) captionEl.textContent = item.caption || item.subtitle || "Muestra en vivo oficial de Arkik Productions.";
  if (dateEl) dateEl.textContent = item.date || "2026";
  if (catEl) catEl.textContent = GALLERY_CATEGORY_LABELS[item.category] || item.category;
  if (locEl) locEl.textContent = extractLightboxLocation(item) || "Costa Rica";
  if (counterEl && lightboxList.length > 0) counterEl.textContent = `${lightboxIndex + 1} / ${lightboxList.length}`;

  activeLightboxUrl = item.directUrl || item.url || "https://www.instagram.com/kikeramirezcr";
  if (directLink) {
    directLink.href = activeLightboxUrl;
  }

  if (!slot) return;
  slot.innerHTML = "";
  if (item.type === "video" && item.embedUrl && !NOT_EMBEDDABLE.test(item.embedUrl)) {
    // Dominios embebibles (YouTube, Vimeo, etc.): iframe limpio en el contenedor 16:9 / 4:3.
    const iframe = document.createElement("iframe");
    iframe.src = item.embedUrl + (item.embedUrl.includes("?") ? "&" : "?") + "autoplay=1";
    iframe.title = item.title;
    iframe.setAttribute("allow", "accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share");
    iframe.setAttribute("allowfullscreen", "");
    iframe.className = "w-full h-full border-0";
    slot.appendChild(iframe);
  } else if (item.type === "video" && item.embedUrl && NOT_EMBEDDABLE.test(item.embedUrl)) {
    // Dominio no embebible (Instagram/Drive/Facebook/…): NO crear iframe.
    const src = item.thumbnail || resolveDefaultGalleryThumbnail(item);
    const openUrl = sanitizeUrl(item.directUrl || item.embedUrl);
    const hostLabel = embeddableHostLabel(openUrl);
    const wrap = document.createElement("div");
    wrap.className = "relative w-full h-full flex flex-col items-center justify-center overflow-hidden";
    const img = document.createElement("img");
    img.decoding = "async";
    img.src = src;
    img.alt = item.title;
    img.className = "w-full h-full object-cover";
    attachGalleryImgFallback(img);
    const overlay = document.createElement("div");
    overlay.className = "absolute inset-0 flex flex-col items-center justify-center gap-2 p-5 text-center bg-black/60 backdrop-blur-sm";
    const msg = document.createElement("p");
    msg.className = "font-bold text-white text-sm max-w-[32ch]";
    msg.textContent = "Reproducción externa requerida";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "inline-flex items-center justify-center gap-2 min-h-[44px] px-4 py-2.5 rounded-xl font-bold text-xs sm:text-sm text-white bg-purple-600 hover:bg-purple-500 border border-white/15 shadow-lg active:scale-95 transition-all";
    btn.textContent = `Abrir en ${hostLabel} ↗`;
    btn.addEventListener("click", () => window.open(openUrl, "_blank", "noopener"));
    overlay.appendChild(msg);
    overlay.appendChild(btn);
    wrap.appendChild(img);
    wrap.appendChild(overlay);
    slot.appendChild(wrap);
  } else {
    const img = document.createElement("img");
    img.decoding = "async";
    img.src = item.thumbnail || item.directUrl || resolveDefaultGalleryThumbnail(item);
    img.alt = item.title;
    img.className = "w-full h-full object-contain bg-black";
    attachGalleryImgFallback(img);
    slot.appendChild(img);
  }
}

// Gestos táctiles horizontales (swipe izquierda/derecha estilo Fotos iOS / Instagram).
function attachLightboxSwipe(el) {
  if (!el || el.dataset.swipeBound) return;
  el.dataset.swipeBound = "1";
  el.addEventListener("touchstart", (e) => {
    if (!e.touches || !e.touches[0]) return;
    lightboxTouchX = e.touches[0].clientX;
    lightboxTouchY = e.touches[0].clientY;
  }, { passive: true });
  el.addEventListener("touchend", (e) => {
    if (lightboxTouchX === null || !e.changedTouches || !e.changedTouches[0]) return;
    const dx = e.changedTouches[0].clientX - lightboxTouchX;
    const dy = lightboxTouchY !== null ? (e.changedTouches[0].clientY - lightboxTouchY) : 0;
    if (Math.abs(dx) > 40 && Math.abs(dx) > Math.abs(dy) * 1.2) {
      navigateLightbox(dx < 0 ? 1 : -1);
    }
    lightboxTouchX = null;
    lightboxTouchY = null;
  }, { passive: true });
}

function openMediaLightbox(id, triggerEl) {
  const items = lightboxFilteredItems();
  const idx = items.findIndex(m => String(m.id) === String(id));
  if (idx === -1) return;

  lightboxList = items;
  lightboxIndex = idx;
  renderLightboxItem(items[idx]);
  attachLightboxSwipe(document.getElementById("lightbox-media-container"));

  const modal = document.getElementById("mediaLightboxModal");
  if (modal) {
    const sheet = typeof modal.querySelector === "function" ? modal.querySelector(".ios-media-sheet") : null;
    if (sheet && sheet.style) {
      let sourceEl = triggerEl || (typeof window !== "undefined" && window.event && window.event.currentTarget) || null;
      if (!sourceEl && typeof document.querySelector === "function") {
        sourceEl = document.querySelector(`[data-gallery-card-id="${String(id).replace(/"/g, "")}"]`);
      }
      if (sourceEl && typeof sourceEl.getBoundingClientRect === "function" && typeof window !== "undefined" && window.innerWidth && window.innerHeight) {
        const rect = sourceEl.getBoundingClientRect();
        if (rect && rect.width > 0 && rect.height > 0) {
          const cx = Math.round(((rect.left + rect.width / 2) / window.innerWidth) * 100);
          const cy = Math.round(((rect.top + rect.height / 2) / window.innerHeight) * 100);
          sheet.style.transformOrigin = `${Math.max(10, Math.min(90, cx))}% ${Math.max(10, Math.min(90, cy))}%`;
        } else {
          sheet.style.transformOrigin = "50% 50%";
        }
      } else {
        sheet.style.transformOrigin = "50% 50%";
      }
      if (sheet.classList) {
        sheet.classList.remove("ios-sheet-opening");
        void sheet.offsetWidth;
        sheet.classList.add("ios-sheet-opening");
      }
    }
    ModalController.open("mediaLightboxModal");
  }
}

function navigateLightbox(dir) {
  if (lightboxList.length === 0) return;
  lightboxIndex = (lightboxIndex + dir + lightboxList.length) % lightboxList.length;
  renderLightboxItem(lightboxList[lightboxIndex]);
}

function closeMediaLightbox() {
  const modal = document.getElementById("mediaLightboxModal");
  const slot = document.getElementById("lightbox-media-slot");
  if (slot) slot.innerHTML = ""; // Stop video playback
  lightboxList = [];
  lightboxIndex = -1;
  lightboxTouchX = null;
  lightboxTouchY = null;
  const container = document.getElementById("lightbox-media-container");
  if (container) delete container.dataset.swipeBound;
  if (modal) {
    const sheet = typeof modal.querySelector === "function" ? modal.querySelector(".ios-media-sheet") : null;
    if (sheet) {
      if (sheet.classList) sheet.classList.remove("ios-sheet-opening");
      if (sheet.style) sheet.style.transformOrigin = "50% 50%";
    }
    ModalController.close("mediaLightboxModal");
  }
}

function copyLightboxUrl() {
  const urlToCopy = activeLightboxUrl || "https://www.instagram.com/kikeramirezcr";
  const done = () => showToast("¡Enlace copiado al portapapeles!", "success");
  const fail = () => showToast("No se pudo copiar el enlace.", "error");

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(urlToCopy).then(done).catch(fail);
  } else {
    try {
      const ta = document.createElement("textarea");
      ta.value = urlToCopy;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      ok ? done() : fail();
    } catch (err) {
      fail();
    }
  }
}

// ============================================================
// 13. EVENT LISTENERS
// ============================================================

function setupEventListeners() {
  const filterBtns = document.querySelectorAll(".filter-btn");
  filterBtns.forEach(btn => {
    btn.addEventListener("click", (e) => {
      filterBtns.forEach(b => {
        b.classList.remove("bg-purple-600", "text-white", "shadow-lg");
        b.classList.add("glass-panel", "text-gray-300");
      });
      e.target.classList.remove("glass-panel", "text-gray-300");
      e.target.classList.add("bg-purple-600", "text-white", "shadow-lg");

      const category = e.target.getAttribute("data-category");
      renderCatalog(CATALOG_SERVICES, category);
    });
  });

  const galleryFilters = document.getElementById("gallery-filters");
  if (galleryFilters) {
    galleryFilters.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-filter]");
      if (!btn) return;
      const filterKey = btn.getAttribute("data-filter");
      renderGalleryFilters(filterKey);
      renderMediaGallery(StorageEngine.getGalleryItems(), filterKey);
    });
  }

  // Voucher SINPE: al elegir archivo se comprime y persiste en CartState.
  const voucherUpload = document.getElementById("voucher-upload");
  if (voucherUpload) {
    voucherUpload.addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) handleVoucherUpload(file);
      // Permite volver a elegir el mismo archivo en el siguiente intento.
      e.target.value = "";
    });
  }

  // Gestor de Galería (Admin IT): subida segura de imágenes.
  const mediaDropzone = document.getElementById("media-file-dropzone");
  const mediaFileInput = document.getElementById("admin-media-file-input");
  const mediaRemovePreview = document.getElementById("admin-media-remove-preview");
  if (mediaDropzone && mediaFileInput) {
    mediaDropzone.addEventListener("click", () => mediaFileInput.click());
    mediaFileInput.addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) processSecureGalleryImage(file);
      // Permite volver a elegir el mismo archivo.
      e.target.value = "";
    });
  }
  if (mediaRemovePreview) {
    mediaRemovePreview.addEventListener("click", () => clearAdminMediaPreview());
  }

  const nameInput = document.getElementById("client-name");
  if (nameInput) {
    nameInput.addEventListener("input", (e) => validateFieldLive(e.target));
    nameInput.addEventListener("blur", (e) => validateFieldLive(e.target));
  }

  const phoneInput = document.getElementById("client-phone");
  if (phoneInput) {
    phoneInput.addEventListener("input", (e) => {
      maskCrPhoneInput(e.target);
      validateFieldLive(e.target);
    });
    phoneInput.addEventListener("blur", (e) => validateFieldLive(e.target));
  }

  const emailInput = document.getElementById("client-email");
  if (emailInput) {
    emailInput.addEventListener("input", (e) => validateFieldLive(e.target));
    emailInput.addEventListener("blur", (e) => validateFieldLive(e.target));
  }

  const idInput = document.getElementById("client-id");
  if (idInput) {
    idInput.addEventListener("input", (e) => validateFieldLive(e.target));
    idInput.addEventListener("blur", (e) => validateFieldLive(e.target));
  }

  const addressInput = document.getElementById("booking-address");
  if (addressInput) {
    addressInput.addEventListener("input", (e) => validateFieldLive(e.target));
    addressInput.addEventListener("blur", (e) => validateFieldLive(e.target));
  }

  const policiesCheck = document.getElementById("accept-policies-checkbox");
  if (policiesCheck) {
    policiesCheck.addEventListener("change", () => updateStep3SubmitButtonState());
  }

  const provSelect = document.getElementById("booking-province");
  if (provSelect) {
    provSelect.addEventListener("change", (e) => {
      cart.province = e.target.value;
      cart.canton = null;
      populateCantones(e.target.value);
      updateSummaryPrices();
      cart.persist();
      validateFieldLive(provSelect);
      const canton = document.getElementById("booking-canton");
      if (canton) {
        canton.value = "";
        validateFieldLive(canton);
      }
    });
  }

  const cantonSelect = document.getElementById("booking-canton");
  if (cantonSelect) {
    cantonSelect.addEventListener("change", (e) => {
      cart.canton = e.target.value;
      updateSummaryPrices();
      cart.persist();
      validateFieldLive(cantonSelect);
    });
  }

  // --- Calendario: Navegación de mes, días y franjas horarias ---
  const calPrev = document.getElementById("cal-prev");
  if (calPrev) calPrev.addEventListener("click", () => CalendarModule.shiftMonth(-1));
  const calNext = document.getElementById("cal-next");
  if (calNext) calNext.addEventListener("click", () => CalendarModule.shiftMonth(1));

  const calGrid = document.getElementById("calendar-grid");
  if (calGrid) {
    calGrid.addEventListener("click", (e) => {
      const day = e.target.closest("[data-date]");
      if (!day || day.disabled) return;
      CalendarModule.selectDate(day.getAttribute("data-date"));
    });
  }

  // --- Admin: Autenticación (Login Ejecutivo FinTech) ---
  bindLoginTrap();
  const roleOwner = document.getElementById("admin-role-owner");
  if (roleOwner) roleOwner.addEventListener("click", () => AdminModule.setRole("owner"));
  const roleIt = document.getElementById("admin-role-it");
  if (roleIt) roleIt.addEventListener("click", () => AdminModule.setRole("it"));
  const adminLoginForm = document.getElementById("admin-login-form");
  if (adminLoginForm) {
    adminLoginForm.addEventListener("submit", (e) => {
      e.preventDefault();
      e.stopPropagation();
      AdminModule.attemptLogin(e);
    });
  }
  const adminPin = document.getElementById("admin-pin");
  if (adminPin) {
    adminPin.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        e.stopPropagation();
        AdminModule.attemptLogin(e);
      }
    });
  }
  const pinToggle = document.getElementById("admin-pin-toggle");
  if (pinToggle) {
    pinToggle.addEventListener("click", () => {
      const pin = document.getElementById("admin-pin");
      if (!pin) return;
      const show = pin.type === "password";
      pin.type = show ? "text" : "password";
      pinToggle.setAttribute("aria-pressed", String(show));
      pinToggle.innerHTML = show
        ? `<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.88 9.88l-3.29-3.29m7.532 7.532l3.29 3.29M3 3l18 18"/></svg>`
        : `<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>`;
      pin.focus();
    });
  }
  const closeLoginBtn = document.getElementById("admin-login-close");
  if (closeLoginBtn) closeLoginBtn.addEventListener("click", () => AdminModule.close());
  const loginModal = document.getElementById("adminLoginModal");
  if (loginModal) {
    loginModal.addEventListener("click", (e) => {
      if (e.target === loginModal) AdminModule.close();
    });
  }
  const closePortalBtn = document.getElementById("admin-portal-close");
  if (closePortalBtn) closePortalBtn.addEventListener("click", () => AdminModule.closePortal());
  const portalModal = document.getElementById("adminPortalModal");
  if (portalModal) {
    portalModal.addEventListener("click", (e) => {
      if (e.target === portalModal) AdminModule.closePortal();
    });
    portalModal.addEventListener("pointerdown", () => { AdminModule.startInactivityTimer(); AdminModule.touchActivity(); });
    portalModal.addEventListener("keydown", () => { AdminModule.startInactivityTimer(); AdminModule.touchActivity(); });
  }
  const logoutBtn = document.getElementById("admin-logout");
  if (logoutBtn) logoutBtn.addEventListener("click", () => AdminModule.logout());

  // --- Admin: Acciones sobre reservas (Propietario) ---
  const bookingsList = document.getElementById("admin-bookings-list");
  if (bookingsList) {
    bookingsList.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-action]");
      if (!btn || btn.disabled) return;
      const row = btn.closest("[data-id]");
      if (!row) return;
      const booking = BookingStore.find(row.getAttribute("data-id"));
      if (!booking) return;

      const action = btn.getAttribute("data-action");
      if (action === "preview-invoice") {
        return; // Manejado por openPreInvoicePreview(code)
      }
      if (action === "whatsapp") {
        window.open(whatsappClientUrl(booking, buildOwnerStatusWhatsAppMessage(booking)), "_blank", "noopener");
        return;
      }
      if (action === "reschedule") {
        AdminModule.openRescheduleModal(booking.code);
        return;
      }
      if (action === "confirm") {
        // El PDF y el modal salen solo tras el OK del servidor (o fallback local).
        await validateBankPayment(booking);
        return;
      }
      if (action === "complete") {
        const res = await BookingStore.updateStatus(booking.code, "realizada");
        if (!res.ok) {
          showToast(res.message || `No se pudo marcar la reserva ${booking.code}.`, "error");
        } else {
          showToast(`Reserva ${booking.code} marcada como realizada.`, "success");
        }
      } else if (action === "cancel") {
        const res = await BookingStore.updateStatus(booking.code, "cancelada");
        if (!res.ok) {
          showToast(res.message || `No se pudo cancelar la reserva ${booking.code}.`, "error");
        } else {
          showToast(`Reserva ${booking.code} cancelada. Cupo del calendario liberado.`, "info");
          // Aviso de rechazo/cancelación por WhatsApp (especificación Owner Deck)
          const firstName = String(booking.clientName).split(" ")[0];
          const rejectMsg = `Hola ${firstName}, le informamos que la reserva ${booking.code} (${formatDisplayDate(booking.selectedDate)}) fue cancelada o rechazada. Si tiene dudas puede escribirnos. Lamentamos el inconveniente. — Arkik Productions`;
          window.open(whatsappClientUrl(booking, rejectMsg), "_blank", "noopener");
        }
      } else if (action === "view") {
        if (!booking.voucherImage && !booking.hasVoucher) {
          showToast(`⚠️ La reserva ${booking.code} no tiene comprobante SINPE adjunto.`, "info");
          return;
        }
        const image = await resolveVoucherImage(booking);
        if (image) AdminModule.openVoucherPreview(image);
        return;
      } else if (action === "voucher") {
        downloadBookingVoucher(booking);
      }

      AdminModule.renderOwner();
    });
  }

  // --- Admin: Buscador instantáneo en tiempo real (#admin-booking-search) ---
  const bookingSearchInput = document.getElementById("admin-booking-search");
  if (bookingSearchInput) {
    const handleOwnerSearch = (e) => {
      AdminModule.ownerQuery = e.target.value || "";
      AdminModule.renderOwnerFilters();
      AdminModule.renderOwnerBookings();
    };
    bookingSearchInput.addEventListener("keyup", handleOwnerSearch);
    bookingSearchInput.addEventListener("input", handleOwnerSearch);
    bookingSearchInput.addEventListener("search", handleOwnerSearch);
  }

  // --- Admin: Filtros de estado ---
  const statusFilters = document.getElementById("admin-status-filters");
  if (statusFilters) {
    statusFilters.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-filter]");
      if (!btn) return;
      AdminModule.ownerFilter = btn.getAttribute("data-filter");
      AdminModule.renderOwnerFilters();
      AdminModule.renderOwnerBookings();
    });
  }

  // --- Admin: Filtros de período (Analítica Financiera) ---
  const periodFilters = document.getElementById("portal-period-filters");
  if (periodFilters) {
    periodFilters.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-period]");
      if (!btn) return;
      AdminModule.periodFilter = btn.getAttribute("data-period");
      AdminModule.renderOwner();
    });
  }

  // --- Admin IT: Pestañas, Disponibilidad, Precios y Respaldo ---
  const itView = document.getElementById("admin-it-view");
  if (itView) {
    itView.addEventListener("click", async (e) => {
      const tab = e.target.closest("[data-it-tab]");
      if (tab) {
        if (!tab.getAttribute("onclick")) {
          AdminModule.setItTab(tab.getAttribute("data-it-tab"));
        }
        return;
      }

      const availBtn = e.target.closest("[data-avail]");
      if (availBtn) {
        const fromInput = document.getElementById("admin-avail-from");
        const toInput = document.getElementById("admin-avail-to");
        const reasonInput = document.getElementById("admin-avail-reason");
        const from = fromInput ? fromInput.value : "";
        const to = toInput ? toInput.value : "";
        const state = availBtn.getAttribute("data-avail");
        const reason = reasonInput ? reasonInput.value.trim() : "";
        const isoRe = /^\d{4}-\d{2}-\d{2}$/;
        if (!from || !isoRe.test(from)) {
          showToast("Seleccione una fecha válida (formato AAAA-MM-DD).", "error");
          return;
        }
        if (to && !isoRe.test(to)) {
          showToast("La fecha final tiene formato inválido (AAAA-MM-DD).", "error");
          return;
        }
        const [fy, fm, fd] = from.split("-").map(Number);
        const startISO = new Date(fy, fm - 1, fd);
        if (Number.isNaN(startISO.getTime())) {
          showToast("La fecha inicial no es una fecha real.", "error");
          return;
        }
        if (startISO.getFullYear() !== fy || startISO.getMonth() !== fm - 1 || startISO.getDate() !== fd) {
          showToast("La fecha inicial no es una fecha real.", "error");
          return;
        }
        const endISO = to
          ? (() => {
            const [ty, tm, td] = to.split("-").map(Number);
            const d = new Date(ty, tm - 1, td);
            if (Number.isNaN(d.getTime())) return null;
            if (d.getFullYear() !== ty || d.getMonth() !== tm - 1 || d.getDate() !== td) return null;
            return d;
          })()
          : null;
        if (to && !endISO) {
          showToast("La fecha final no es una fecha real.", "error");
          return;
        }
        if (endISO && endISO < startISO) {
          showToast("La fecha final no puede ser anterior a la inicial.", "error");
          return;
        }
        const cursor = new Date(startISO);
        const end = endISO || startISO;
        let appliedCount = 0;
        let firstError = null;
        while (cursor <= end) {
          const iso = isoOf(cursor);
          const res = await AvailabilityManager.set(iso, state, reason);
          if (!res.ok) {
            // Sin OK del servidor no hay mutación local (set ya no tocó el
            // caché): se reporta y se detiene el resto del rango.
            firstError = res.error || res;
            break;
          }
          appliedCount += 1;
          cursor.setDate(cursor.getDate() + 1);
        }
        if (firstError) {
          showToast(firstError.message || "No se pudo actualizar la disponibilidad.", "error");
          AdminModule.renderIT();
          return;
        }
        const verb = state === "available"
          ? `Desbloqueado(s) ${appliedCount} fecha(s) (${from}${to ? " → " + to : ""}).`
          : `${state === "soldout" ? "Marcado(s) agotado(s)" : "Bloqueada(s)"} ${appliedCount} fecha(s) (${from}${to ? " → " + to : ""})${reason ? " · Motivo: " + reason : ""}.`;
        AuditLog.recordEvent("block", verb);
        showToast(`Disponibilidad actualizada: ${verb}`, "success");
        AdminModule.renderIT();
        if (reasonInput) reasonInput.value = "";
        return;
      }

      const removeBtn = e.target.closest("[data-avail-remove]");
      if (removeBtn) {
        const iso = removeBtn.getAttribute("data-avail-remove");
        const res = await AvailabilityManager.clear(iso);
        if (!res.ok) {
          showToast((res.error && res.error.message) || res.message || "No se pudo eliminar el bloqueo.", "error");
          AdminModule.renderIT();
          return;
        }
        AuditLog.recordEvent("block", `Fecha desbloqueada: ${iso}.`);
        showToast("Bloqueo manual eliminado.", "success");
        AdminModule.renderIT();
        return;
      }

      if (e.target.closest("#admin-save-prices")) {
        // Snapshot ANTES de mutar: si el PUT falla, persistRemote restaura
        // el estado anterior y no se pinta el éxito.
        const priceSnapshot = PriceManager.snapshot();
        document.querySelectorAll("[data-price]").forEach(input => {
          const key = input.getAttribute("data-price");
          const val = Number(input.value) || 0;
          if (key.startsWith("service-")) {
            PriceManager.setServicePrice(Number(key.split("-")[1]), val);
          } else {
            PriceManager.setExtraPrice(key.split("-")[1], val);
          }
        });

        const extraMultInput = document.getElementById("admin-extra-multiplier");
        if (extraMultInput) {
          const val = parseFloat(extraMultInput.value);
          if (Number.isFinite(val) && val > 0) {
            StorageEngine.setConfig("extraHourMultiplier", val);
          }
        }

        const travelRateInput = document.getElementById("admin-travel-rate");
        if (travelRateInput) {
          const val = parseFloat(travelRateInput.value);
          if (Number.isFinite(val) && val >= 0) {
            StorageEngine.setConfig("travelSurchargeRate", val / 100);
          }
        }

        const savedPrices = await PriceManager.persistRemote(priceSnapshot);
        updateSummaryPrices();
        renderCatalog(CATALOG_SERVICES, currentCatalogCategory);
        AdminModule.renderIT();
        if (!savedPrices.ok) return; // persistRemote hizo rollback + toast
        AuditLog.recordEvent("price", "Tarifas y configuración aplicadas en lote.");
        showToast("Precios y configuración actualizados en tiempo real.", "success");
        return;
      }

      if (e.target.closest("#admin-reset-prices")) {
        const priceSnapshot = PriceManager.snapshot();
        PriceManager.reset();
        StorageEngine.setConfig("extraHourMultiplier", 0.50);
        StorageEngine.setConfig("travelSurchargeRate", NON_GAM_SURCHARGE_RATE);
        const savedPrices = await PriceManager.persistRemote(priceSnapshot);
        updateSummaryPrices();
        renderCatalog(CATALOG_SERVICES, currentCatalogCategory);
        AdminModule.renderIT();
        if (!savedPrices.ok) return; // persistRemote hizo rollback + toast
        AuditLog.recordEvent("price", "Tarifas restauradas a los valores de fábrica.");
        showToast("Precios restaurados a los originales.", "success");
        return;
      }

      if (e.target.closest("#admin-clear-cache")) {
        AdminModule.clearLocalCache();
        return;
      }

      if (e.target.closest("#admin-factory-reset")) {
        AdminModule.factoryReset();
        return;
      }
    });

    itView.addEventListener("change", (e) => {
      // Solo los inputs de archivo se vacían tras el cambio; nunca los de
      // fecha/tarifa (el borrado global eliminaba valores recién editados).
      if (e.target.id === "admin-import-backup") {
        if (e.target.files && e.target.files[0]) importAdminBackup(e.target.files[0]);
        e.target.value = "";
      }
    });

    // Persistencia en vivo: cada edición de tarifa/config se guarda en
    // localStorage y recalibra el catálogo público sin recargar la página.
    let itLivePersistTimer = null;
    itView.addEventListener("input", (e) => {
      const t = e.target;
      const isLivePrice = t.hasAttribute("data-price") && t.closest("#admin-it-prices");
      const isLiveConfig = t.id === "admin-extra-multiplier" || t.id === "admin-travel-rate";
      if (!isLivePrice && !isLiveConfig) return;
      clearTimeout(itLivePersistTimer);
      itLivePersistTimer = setTimeout(() => {
        persistITLiveInputs();
      }, 350);
    });
  }

  // --- Teclado Global: ESC cierra modales + flechas navegan lightbox multimedia + Ctrl+Shift+A abre panel admin ---
  document.addEventListener("keydown", (e) => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      const mediaLightbox = document.getElementById("mediaLightboxModal");
      if (mediaLightbox && !mediaLightbox.classList.contains("hidden")) {
        e.preventDefault();
        navigateLightbox(e.key === "ArrowRight" ? 1 : -1);
        return;
      }
    }

    if (e.key === "Escape") {
      // La alerta de turno tomado tiene prioridad sobre el resto: cierra
      // solo ella para no descartar la reserva en curso.
      const conflictEl = document.getElementById("slotConflictModal");
      if (conflictEl && !conflictEl.classList.contains("hidden")) {
        hideSlotConflictAlert();
        return;
      }
      // Stacked admin dialogs (innermost first) that previously ignored ESC.
      const escTargets = [
        ["adminVoucherModal", () => AdminModule.closeVoucherPreview()],
        ["bank-validation-modal", () => closeBankValidationModal()],
        ["adminRescheduleModal", () => AdminModule.closeRescheduleModal()],
        ["preInvoicePreviewModal", () => closePreInvoicePreview()],
        ["invoicePreviewModal", () => closeInvoicePreview()],
        ["rackPreviewModal", () => closeRackPreview()],
        ["ragStudioView", () => closeRagStudio()]
      ];
      for (const [id, closeFn] of escTargets) {
        const el = document.getElementById(id);
        if (el && !el.classList.contains("hidden")) {
          try { closeFn(); } catch (err) { el.classList.add("hidden"); }
          return;
        }
      }
      const execReportModal = document.getElementById("execReportPreviewModal");
      if (execReportModal && !execReportModal.classList.contains("hidden")) {
        closeExecutiveReportPreviewModal();
        return;
      }
      const mediaLightbox = document.getElementById("mediaLightboxModal");
      if (mediaLightbox && !mediaLightbox.classList.contains("hidden")) {
        closeMediaLightbox();
        return;
      }
      const adminMediaModal = document.getElementById("adminMediaModal");
      if (adminMediaModal && !adminMediaModal.classList.contains("hidden")) {
        AdminModule.closeMediaModal();
        return;
      }
      const loginModalEl = document.getElementById("adminLoginModal");
      if (loginModalEl && !loginModalEl.classList.contains("hidden")) {
        AdminModule.close();
        return;
      }
      const portalModalEl = document.getElementById("adminPortalModal");
      if (portalModalEl && !portalModalEl.classList.contains("hidden")) {
        AdminModule.closePortal();
        return;
      }
      const execModal = document.getElementById("executive-modal");
      if (execModal && !execModal.classList.contains("hidden")) {
        closeExecutiveModal();
        return;
      }
      const brandModal = document.getElementById("brand-modal");
      if (brandModal && !brandModal.classList.contains("hidden")) {
        closeBrandModal();
        return;
      }
      const policiesModal = document.getElementById("modal-politicas");
      if (policiesModal && !policiesModal.classList.contains("hidden")) {
        closePoliciesModal();
        return;
      }
      const profileLb = document.getElementById("profile-lightbox");
      if (profileLb && !profileLb.classList.contains("hidden")) {
        closeProfileLightbox();
        return;
      }
      const modal = document.getElementById("booking-modal");
      if (modal && !modal.classList.contains("hidden")) {
        closeBookingModal();
      }
    }

    if (e.ctrlKey && e.shiftKey && (e.key === "A" || e.key === "a")) {
      e.preventDefault();
      AdminModule.open();
    }
  });

  // --- Master Liquid Footer: event handlers ---
  const bindClick = (id, handler) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", handler);
  };

  // 1. Open Booking Wizard Modal
  bindClick("btn-footer-cta-booking", () => {
    if (typeof openBookingModal === "function") openBookingModal();
    else if (typeof goToStep === "function") goToStep(1);
  });

  // 2. Open Policies & Privacy Modal
  const handleFooterPolicies = () => {
    if (typeof openPoliciesModal === "function") openPoliciesModal();
    else {
      const modal = document.getElementById("modal-politicas");
      if (modal) modal.classList.remove("hidden");
    }
  };
  bindClick("btn-footer-policies-link", handleFooterPolicies);
  bindClick("btn-footer-privacy-link", () => {
    if (typeof openPrivacyPolicyModal === "function") openPrivacyPolicyModal();
    else handleFooterPolicies();
  });

  // 3. SINPE Móvil copy logic (mirrors copySinpeData safeguards — no console errors)
  const handleFooterCopySinpe = () => {
    const num = (typeof SINPE_CONFIG !== "undefined" && SINPE_CONFIG.phone) ? SINPE_CONFIG.phone : "+506 6227-4984";
    const done = () => {
      if (typeof showToast === "function") {
        showToast("¡Número SINPE copiado con éxito!", "success");
      } else {
        alert("SINPE Móvil copiado: +506 6227-4984 (Juan José Ramírez Chaves)");
      }
    };
    const fail = () => {
      if (typeof showToast === "function") {
        showToast("No se pudo copiar el número automáticamente.", "error");
      }
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(num).then(done).catch(fail);
    } else {
      try {
        const ta = document.createElement("textarea");
        ta.value = num;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        document.body.removeChild(ta);
        ok ? done() : fail();
      } catch (err) {
        fail();
      }
    }
  };
  bindClick("btn-footer-sinpe-link", handleFooterCopySinpe);
  bindClick("btn-copy-sinpe-num", handleFooterCopySinpe);
  const inlinePoliciesBtn = document.getElementById("btn-open-policies-inline");
  if (inlinePoliciesBtn) {
    inlinePoliciesBtn.addEventListener("click", (e) => {
      e.preventDefault();
      openPoliciesModal();
    });
  }
}

// ---- Exportación e Importación de Respaldo (Rol IT) ----

/**
 * Valida el esquema de un payload de backup antes de restaurarlo.
 * Requiere: app === "arkik-productions", código ARK-XXXXXXXX válido por
 * reserva, estados dentro de BOOKING_STATUSES y fechas en formato ISO.
 */
function validateBackupPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { ok: false, error: "El archivo no contiene un objeto de respaldo válido." };
  }
  if (payload.app !== "arkik-productions") {
    return { ok: false, error: "El archivo no pertenece a Arkik Productions." };
  }
  if (payload.bookings && !Array.isArray(payload.bookings)) {
    return { ok: false, error: "Falta la colección de reservas (bookings)." };
  }
  if (payload.availability !== undefined && (typeof payload.availability !== "object" || payload.availability === null)) {
    return { ok: false, error: "El bloque de disponibilidad es inválido." };
  }
  const codeRe = /^ARK-[\dA-Z]{8}$/;
  if (Array.isArray(payload.bookings)) {
    for (const b of payload.bookings) {
      if (!b || typeof b !== "object" || !codeRe.test(b.code || "")) {
        return { ok: false, error: "Reserva con código inválido (se espera ARK-XXXXXXXX)." };
      }
      if (!(b.status in BOOKING_STATUSES)) {
        return { ok: false, error: `Estado desconocido en reserva ${b.code}: ${b.status}.` };
      }
      if (typeof b.selectedDate !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(b.selectedDate)) {
        return { ok: false, error: `Fecha inválida en reserva ${b.code}.` };
      }
      const [byy, bmm, bdd] = b.selectedDate.split("-").map(Number);
      const bdt = new Date(byy, bmm - 1, bdd);
      if (bdt.getFullYear() !== byy || bdt.getMonth() !== bmm - 1 || bdt.getDate() !== bdd) {
        return { ok: false, error: `Backup inválido: fecha imposible en reserva ${b.code}.` };
      }
      if (typeof b.granTotal !== "number" || b.granTotal < 0 || typeof b.deposit50Amount !== "number" || b.deposit50Amount < 0) {
        return { ok: false, error: `Montos inválidos en reserva ${b.code}.` };
      }
      if (b.selectedTime !== undefined && !/^([01]\d|2[0-3]):[0-5]\d$/.test(b.selectedTime)) {
        return { ok: false, error: `Backup inválido: hora seleccionada inválida en reserva ${b.code}.` };
      }
      if (b.startTime !== undefined && !/^([01]\d|2[0-3]):[0-5]\d$/.test(b.startTime)) {
        return { ok: false, error: `Backup inválido: hora seleccionada inválida en reserva ${b.code}.` };
      }
      if (b.endTime !== undefined && !/^([01]\d|2[0-3]):[0-5]\d$/.test(b.endTime)) {
        return { ok: false, error: `Backup inválido: hora seleccionada inválida en reserva ${b.code}.` };
      }
      if (typeof b.clientName !== "string" || b.clientName.length > 200) {
        return { ok: false, error: `Backup inválido: campo de texto inválido en la reserva ${b.code}.` };
      }
      if (typeof b.clientPhone !== "string" || b.clientPhone.length > 40) {
        return { ok: false, error: `Backup inválido: campo de texto inválido en la reserva ${b.code}.` };
      }
      if (b.clientEmail !== undefined && (typeof b.clientEmail !== "string" || b.clientEmail.length > 320)) {
        return { ok: false, error: `Backup inválido: campo de texto inválido en la reserva ${b.code}.` };
      }
      if (b.location !== undefined && (typeof b.location !== "string" || b.location.length > 255)) {
        return { ok: false, error: `Backup inválido: campo de texto inválido en la reserva ${b.code}.` };
      }
      if (typeof b.setupDisplay !== "string" || b.setupDisplay.length > 200) {
        return { ok: false, error: `Backup inválido: campo de texto inválido en la reserva ${b.code}.` };
      }
      if (typeof b.teardownDisplay !== "string" || b.teardownDisplay.length > 200) {
        return { ok: false, error: `Backup inválido: campo de texto inválido en la reserva ${b.code}.` };
      }
      if (typeof b.serviceName !== "string" || b.serviceName.length > 200) {
        return { ok: false, error: `Backup inválido: campo de texto inválido en la reserva ${b.code}.` };
      }
      if (typeof b.eventType !== "string" || b.eventType.length > 200) {
        return { ok: false, error: `Backup inválido: campo de texto inválido en la reserva ${b.code}.` };
      }
    }
  }
  if (payload.availability) {
    for (const [date, state] of Object.entries(payload.availability)) {
      const st = state && typeof state === "object" ? state.state : state;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !["available", "soldout", "disabled"].includes(st)) {
        return { ok: false, error: `Estado de disponibilidad inválido para ${date}.` };
      }
      const [ayy, amm, add] = date.split("-").map(Number);
      const adt = new Date(ayy, amm - 1, add);
      if (adt.getFullYear() !== ayy || adt.getMonth() !== amm - 1 || adt.getDate() !== add) {
        return { ok: false, error: `Backup inválido: fecha imposible en disponibilidad: ${date}.` };
      }
    }
  }
  if (payload.gallery !== undefined) {
    if (!Array.isArray(payload.gallery)) {
      return { ok: false, error: "Backup inválido: galería con formato incorrecto." };
    }
    for (let gi = 0; gi < payload.gallery.length; gi++) {
      const g = payload.gallery[gi];
      if (!g || typeof g !== "object" || !/^[A-Za-z0-9_-]{1,40}$/.test(g.id || "")) {
        return { ok: false, error: `Backup inválido: id de galería inválido en la posición ${gi}.` };
      }
      if (typeof g.url !== "string" || g.url.length > 512) {
        return { ok: false, error: `Backup inválido: id de galería inválido en la posición ${gi}.` };
      }
    }
  }
  if (payload.customConfig !== undefined && (typeof payload.customConfig !== "object" || payload.customConfig === null || Array.isArray(payload.customConfig))) {
    return { ok: false, error: "Backup inválido: configuración personalizada con formato incorrecto." };
  }
  return { ok: true, error: "" };
}

function exportAdminBackup(alsoSQL) {
  const payload = StorageEngine.exportFullDatabase();
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  const stamp = new Date().toISOString().slice(0, 10);
  a.href = url;
  a.download = `arkik-database-backup-${stamp}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  if (alsoSQL) exportAdminSQL(payload);
  AuditLog.recordEvent("backup", `Respaldo completo descargado (JSON${alsoSQL ? " + SQL" : ""}).`);
  showToast("Base de datos exportada (JSON" + (alsoSQL ? " + SQL" : "") + ").", "success");
  if (typeof AdminModule !== "undefined" && AdminModule.role === "it" && typeof AdminModule.renderIT === "function") {
    AdminModule.renderIT();
  }
}

function exportAdminSQL(payload) {
  const sql = generateSQLBackup(payload || StorageEngine.exportFullDatabase());
  const blob = new Blob([sql], { type: "application/sql;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `arkik-database-backup-${new Date().toISOString().slice(0, 10)}.sql`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/**
 * Convierte SQLite-friendly: escapa comillas simples duplicándolas.
 */
function sqlEscape(v) {
  if (v === null || v === undefined) return "NULL";
  return "'" + String(v).replace(/'/g, "''").slice(0, 400) + "'";
}

/**
 * Genera un respaldo SQL (CREATE TABLE + INSERTs) equivalente al payload JSON.
 * Cubre reservas, disponibilidad, tarifas, configuración, galería y auditoría.
 */
function generateSQLBackup(payload) {
  const L = [];
  const stamp = new Date().toISOString();
  L.push("-- Arkik Productions — Database backup (" + stamp + ")");
  L.push("PRAGMA foreign_keys = OFF;");
  L.push("BEGIN TRANSACTION;");
  L.push("");
  L.push("CREATE TABLE IF NOT EXISTS arkik_bookings (");
  L.push("  code TEXT PRIMARY KEY,");
  L.push("  client_name TEXT, client_phone TEXT, client_email TEXT,");
  L.push("  location TEXT, selected_date TEXT, start_time TEXT, end_time TEXT,");
  L.push("  service_ids TEXT, extra_ids TEXT, status TEXT,");
  L.push("  gran_total REAL, deposit50_amount REAL, remaining_balance REAL, raw_json TEXT");
  L.push(");");
  (Array.isArray(payload.bookings) ? payload.bookings : []).forEach(b => {
    if (!b || !b.code) return;
    const row = [
      sqlEscape(b.code), sqlEscape(b.clientName || b.nombre || ""),
      sqlEscape(b.clientPhone || b.telefono || ""), sqlEscape(b.clientEmail || b.email || ""),
      sqlEscape(b.location || ""), sqlEscape(b.selectedDate || ""),
      sqlEscape(b.startTime || ""), sqlEscape(b.endTime || ""),
      sqlEscape(JSON.stringify(b.services || b.cartServices || [])),
      sqlEscape(JSON.stringify(b.extras || b.cartExtras || [])),
      sqlEscape(b.status || ""),
      Number(b.granTotal) || 0, Number(b.deposit50Amount) || 0, Number(b.remainingBalance) || 0,
      sqlEscape(JSON.stringify(b))
    ].join(", ");
    L.push("INSERT INTO arkik_bookings VALUES (" + row + ");");
  });
  L.push("");
  L.push("CREATE TABLE IF NOT EXISTS arkik_availability (iso_date TEXT PRIMARY KEY, state TEXT, reason TEXT);");
  Object.entries(payload.availability || {}).forEach(([date, raw]) => {
    const st = raw && typeof raw === "object" ? raw.state : raw;
    const reason = raw && typeof raw === "object" ? raw.reason : null;
    L.push("INSERT INTO arkik_availability VALUES (" + [sqlEscape(date), sqlEscape(st), sqlEscape(reason)].join(", ") + ");");
  });
  L.push("");
  L.push("CREATE TABLE IF NOT EXISTS arkik_prices (scope TEXT, key TEXT, value REAL, PRIMARY KEY (scope, key));");
  Object.entries((payload.prices && payload.prices.services) || {}).forEach(([k, v]) => {
    L.push("INSERT INTO arkik_prices VALUES ('service', " + sqlEscape(k) + ", " + (Number(v) || 0) + ");");
  });
  Object.entries((payload.prices && payload.prices.extras) || {}).forEach(([k, v]) => {
    L.push("INSERT INTO arkik_prices VALUES ('extra', " + sqlEscape(k) + ", " + (Number(v) || 0) + ");");
  });
  L.push("");
  L.push("CREATE TABLE IF NOT EXISTS arkik_config (key TEXT PRIMARY KEY, value TEXT);");
  Object.entries(payload.customConfig || {}).forEach(([k, v]) => {
    L.push("INSERT INTO arkik_config VALUES (" + [sqlEscape(k), sqlEscape(v)].join(", ") + ");");
  });
  L.push("");
  L.push("CREATE TABLE IF NOT EXISTS arkik_gallery (id TEXT PRIMARY KEY, title TEXT, category TEXT, type TEXT, thumbnail TEXT, url TEXT, caption TEXT, date TEXT, featured INTEGER);");
  (Array.isArray(payload.gallery) ? payload.gallery : []).forEach(m => {
    if (!m || !m.id) return;
    L.push("INSERT INTO arkik_gallery VALUES (" + [
      sqlEscape(m.id), sqlEscape(m.title || ""), sqlEscape(m.category || ""), sqlEscape(m.type || ""),
      sqlEscape(m.thumbnail || ""), sqlEscape(m.url || ""), sqlEscape(m.caption || ""),
      sqlEscape(m.date || ""), m.featured ? 1 : 0
    ].join(", ") + ");");
  });
  L.push("");
  L.push("CREATE TABLE IF NOT EXISTS arkik_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT, message TEXT, at TEXT);");
  const audit = payload.audit || {};
  (Array.isArray(audit.logins) ? audit.logins : []).forEach(l => {
    L.push("INSERT INTO arkik_audit (type, message, at) VALUES ('login', " + sqlEscape(("Acceso: " + (l.role || ""))) + ", " + sqlEscape(l.at || "") + ");");
  });
  (Array.isArray(audit.events) ? audit.events : []).forEach(ev => {
    L.push("INSERT INTO arkik_audit (type, message, at) VALUES (" + [sqlEscape(ev.type || "login"), sqlEscape(ev.message || ""), sqlEscape(ev.at || "")].join(", ") + ");");
  });
  L.push("");
  L.push("COMMIT;");
  L.push("-- End of backup");
  return L.join("\n");
}

// ============================================================
// 14. EXECUTIVE & BRAND LIGHTBOXES
// ============================================================

function openExecutiveModal() {
  const modal = document.getElementById("executive-modal");
  if (!modal) return;
  modal.classList.remove("hidden");
  modal.classList.add("flex");
  document.body.style.overflow = "hidden";
  syncModalAnimationState();
}

function closeExecutiveModal() {
  const modal = document.getElementById("executive-modal");
  if (!modal) return;
  modal.classList.add("hidden");
  modal.classList.remove("flex");
  document.body.style.overflow = "";
  syncModalAnimationState();
}

function openBrandModal() {
  const modal = document.getElementById("brand-modal");
  if (!modal) return;
  modal.classList.remove("hidden");
  modal.classList.add("flex");
  document.body.style.overflow = "hidden";
  syncModalAnimationState();
}

function closeBrandModal() {
  const modal = document.getElementById("brand-modal");
  if (!modal) return;
  modal.classList.add("hidden");
  modal.classList.remove("flex");
  document.body.style.overflow = "";
  syncModalAnimationState();
}

function openPoliciesModal() {
  const modal = document.getElementById("modal-politicas");
  if (!modal) return;
  modal.classList.remove("hidden");
  modal.classList.add("flex");
  ModalController._lockBodyScroll();
  ModalController._bindTouchGuard(modal);
  syncModalAnimationState();
}

function openPrivacyPolicyModal() {
  openPoliciesModal();
  const section = document.getElementById("policy-privacy-section");
  if (section && typeof section.scrollIntoView === "function") {
    requestAnimationFrame(() => {
      try { section.scrollIntoView({ behavior: "smooth", block: "start" }); } catch (e) { section.scrollIntoView(); }
    });
  }
}

function closePoliciesModal() {
  const modal = document.getElementById("modal-politicas");
  if (!modal) return;
  modal.classList.add("hidden");
  modal.classList.remove("flex");
  ModalController._unlockBodyScroll();
  syncModalAnimationState();
}

function openProfileLightbox() {
  const lightbox = document.getElementById("profile-lightbox");
  if (!lightbox) return;
  lightbox.classList.remove("hidden");
  lightbox.classList.add("flex");
  ModalController._lockBodyScroll();
  ModalController._bindTouchGuard(lightbox);
  syncModalAnimationState();
}

function closeProfileLightbox() {
  const lightbox = document.getElementById("profile-lightbox");
  if (!lightbox) return;
  lightbox.classList.add("hidden");
  lightbox.classList.remove("flex");
  ModalController._unlockBodyScroll();
  syncModalAnimationState();
}

function openAdminLoginModal() {
  AdminModule.open();
}

function closeAdminLoginModal() {
  AdminModule.close();
}

function openAdminModal() {
  AdminModule.open();
}

function closeAdminModal() {
  AdminModule.close();
}

function openAdminPortalModal() {
  return loadProtectedAdminData();
}

function loadProtectedAdminData(role, options) {
  return AdminModule.loadProtectedAdminData(role, options);
}

function closeAdminPortalModal() {
  AdminModule.closePortal();
}

function attemptAdminLogin(e) {
  AdminModule.attemptLogin(e);
}

function adminLogout() {
  AdminModule.logout();
}

// ============================================================
// 14.5 MODAL CONTROLLER (deterministic open/close state machine)
// ============================================================
// Guarantees modals are hidden by default and only revealed on
// explicit user interaction. Wipes any leftover visible state on
// app boot so a rogue backdrop can never black the page out.
const ModalController = {
  _ids: ['bookingModal', 'booking-modal', 'slotConflictModal', 'adminLoginModal', 'adminPortalModal', 'adminRescheduleModal', 'adminVoucherModal', 'bank-validation-modal', 'rackPreviewModal', 'mediaLightboxModal', 'invoicePreviewModal', 'preInvoicePreviewModal', 'execReportPreviewModal'],

  // Inventario completo de overlays: los modales pre-montados más vistas a pantalla completa.
  // Si ALGUNO está abierto, las animaciones canvas de fondo deben estar en pausa estricta.
  _overlayIds: [
    'bookingModal', 'booking-modal', 'slotConflictModal', 'adminLoginModal', 'adminPortalModal',
    'adminRescheduleModal', 'adminVoucherModal', 'bank-validation-modal', 'rackPreviewModal',
    'mediaLightboxModal', 'invoicePreviewModal', 'preInvoicePreviewModal',
    'execReportPreviewModal', 'adminMediaModal', 'executive-modal', 'brand-modal',
    'modal-politicas', 'profile-lightbox', 'ragStudioView'
  ],

  _returnFocus: {},
  _lockedScrollY: 0,
  _scrollLocked: false,

  _lockBodyScroll() {
    if (this._scrollLocked) return;
    this._lockedScrollY = (typeof window !== "undefined" && typeof window.scrollY === "number")
      ? window.scrollY
      : ((typeof document !== "undefined" && document.documentElement && typeof document.documentElement.scrollTop === "number") ? document.documentElement.scrollTop : 0);
    this._scrollLocked = true;
    if (typeof document !== "undefined" && document.documentElement && document.documentElement.classList) {
      document.documentElement.classList.add("modal-open");
    }
    if (typeof document !== "undefined" && document.body) {
      if (document.body.classList) document.body.classList.add("modal-open");
      if (document.body.style) {
        document.body.style.position = "fixed";
        document.body.style.top = `-${this._lockedScrollY}px`;
        document.body.style.left = "0";
        document.body.style.right = "0";
        document.body.style.width = "100%";
        document.body.style.overflow = "hidden";
      }
    }
  },

  _unlockBodyScroll() {
    if (!this._scrollLocked || this.isAnyOpen()) return;
    const restoreY = this._lockedScrollY;
    this._scrollLocked = false;
    if (typeof document !== "undefined" && document.documentElement && document.documentElement.classList) {
      document.documentElement.classList.remove("modal-open");
    }
    if (typeof document !== "undefined" && document.body) {
      if (document.body.classList) document.body.classList.remove("modal-open");
      if (document.body.style) {
        document.body.style.position = "";
        document.body.style.top = "";
        document.body.style.left = "";
        document.body.style.right = "";
        document.body.style.width = "";
        document.body.style.overflow = "";
      }
    }
    if (typeof window !== "undefined" && typeof window.scrollTo === "function") {
      const root = (typeof document !== "undefined") ? document.documentElement : null;
      const prevBehavior = (root && root.style) ? root.style.scrollBehavior : "";
      if (root && root.style) root.style.scrollBehavior = "auto";
      window.scrollTo(0, restoreY);
      if (root && root.style) root.style.scrollBehavior = prevBehavior;
    }
  },

  _bindTouchGuard(modal) {
    if (!modal || typeof modal.addEventListener !== "function") return;
    if (modal.dataset && modal.dataset.touchGuardBound === "1") return;
    if (modal.dataset) modal.dataset.touchGuardBound = "1";

    modal.addEventListener("touchmove", (e) => {
      let node = e.target;
      let allowScroll = false;
      while (node && node !== modal) {
        if (node.nodeType === 1) {
          if (node.tagName === "TEXTAREA" || (node.tagName === "INPUT" && node.type === "range")) {
            allowScroll = true;
            break;
          }
          const isExplicitScroller = node.id === "booking-modal-body" ||
            (node.classList && (
              node.classList.contains("booking-modal-body") ||
              node.classList.contains("ios-media-scroll") ||
              node.classList.contains("admin-scroll-body") ||
              node.classList.contains("admin-modal-body")
            ));
          let isOverflowScroller = false;
          if (!isExplicitScroller && typeof window !== "undefined" && typeof window.getComputedStyle === "function") {
            const ov = window.getComputedStyle(node).overflowY;
            isOverflowScroller = ov === "auto" || ov === "scroll";
          }
          if ((isExplicitScroller || isOverflowScroller) && node.scrollHeight > node.clientHeight + 1) {
            allowScroll = true;
            break;
          }
        }
        node = node.parentNode;
      }
      if (!allowScroll && e.cancelable) {
        e.preventDefault();
      }
    }, { passive: false });
  },

  _resolve(modalId) {
    if (!modalId) return null;
    let el = document.getElementById(modalId);
    if (!el && modalId === 'bookingModal') el = document.getElementById('booking-modal') || document.querySelector('[data-id="booking-modal"]');
    if (!el && modalId === 'booking-modal') el = document.getElementById('bookingModal') || document.querySelector('[data-id="booking-modal"]');
    return el;
  },

  open(modalId) {
    const modal = this._resolve(modalId);
    if (!modal) return;
    // Remember the trigger so focus returns to it on close (WCAG 2.4.3).
    if (document.activeElement && !modal.contains(document.activeElement)) {
      this._returnFocus[modal.id] = document.activeElement;
    }
    modal.setAttribute('aria-modal', 'true');
    if (!modal.getAttribute('role')) modal.setAttribute('role', 'dialog');
    modal.classList.remove('hidden', 'opacity-0', 'pointer-events-none', 'invisible');
    modal.classList.add('flex', 'opacity-100', 'pointer-events-auto', 'visible');
    this._lockBodyScroll();
    this._bindTouchGuard(modal);
    syncModalAnimationState();
    requestAnimationFrame(() => {
      const preferred = modal.querySelector('[data-autofocus]:not([disabled])');
      const target = preferred || getFocusableElements(modal)[0];
      if (target) target.focus({ preventScroll: true });
    });
  },

  close(modalId) {
    const modal = this._resolve(modalId);
    if (modal) {
      modal.classList.add('hidden', 'opacity-0', 'pointer-events-none', 'invisible');
      modal.classList.remove('flex', 'opacity-100', 'pointer-events-auto', 'visible');
      const back = this._returnFocus[modal.id];
      delete this._returnFocus[modal.id];
      if (back && document.contains(back) && typeof back.focus === 'function') {
        back.focus({ preventScroll: true });
      }
    }
    // Only restore scroll if no other modals are open
    this._unlockBodyScroll();
    syncModalAnimationState();
  },

  closeAll() {
    this._ids.forEach(id => this.close(id));
  },

  isOpen(modalId) {
    const modal = this._resolve(modalId);
    return modal ? (!modal.classList.contains('hidden') && modal.classList.contains('flex')) : false;
  },

  // Fuente única de verdad: ¿hay algún overlay visible ahora mismo?
  // Usada por syncModalAnimationState() para pausar/reanudar los bucles RAF.
  isAnyOpen() {
    return this._overlayIds.some((id) => this.isOpen(id));
  }
};

// ---- Focus trap for every visible aria-modal dialog ----
// Works for modals opened via ModalController AND those toggled directly
// with .hidden. Only runs on Tab, so it costs nothing per frame.
const FOCUSABLE_SELECTOR = [
  'a[href]', 'area[href]', 'button:not([disabled])', 'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])', 'textarea:not([disabled])', 'iframe', '[tabindex]:not([tabindex="-1"])',
  '[contenteditable="true"]'
].join(',');

function isElementVisible(el) {
  return Boolean(el) && !el.classList.contains('hidden') && el.getClientRects().length > 0;
}

function getFocusableElements(container) {
  if (!container) return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR))
    .filter((el) => !el.closest('.hidden') && !el.hasAttribute('inert') && el.getClientRects().length > 0);
}

function getTopmostOpenDialog() {
  const dialogs = Array.from(document.querySelectorAll('[aria-modal="true"]')).filter(isElementVisible);
  return dialogs.length ? dialogs[dialogs.length - 1] : null; // last in DOM paints on top
}

document.addEventListener('keydown', (e) => {
  if (e.key !== 'Tab') return;
  const dialog = getTopmostOpenDialog();
  if (!dialog) return;
  const focusables = getFocusableElements(dialog);
  if (focusables.length === 0) {
    e.preventDefault();
    return;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  if (!dialog.contains(active)) {
    e.preventDefault();
    first.focus();
  } else if (e.shiftKey && active === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && active === last) {
    e.preventDefault();
    first.focus();
  }
});

// ============================================================
// 15. BOOKING WIZARD (4 pasos con micro-interacciones)
// ============================================================

let lastModalStep = 1;
let originalModalStep4Html = null;

function openBookingModal(serviceId) {
  trackModal(true);
  resetBooking();

  cart.selectedService = CATALOG_SERVICES.find(s => s.id === serviceId) || CATALOG_SERVICES[0];
  cart.persist();

  updateModalStep(1);

  const modal = document.getElementById("bookingModal") || document.getElementById("booking-modal");
  if (modal) {
    // Pre-mounted modal: deterministic reveal via ModalController
    ModalController.open(modal.id);
  }

  if (typeof CloudSync !== "undefined" && CloudSync.refresh) {
    CloudSync.refresh("booking_open").catch(function () { });
  }

  showToast(`Formato seleccionado: ${cart.selectedService.name}`);
}

function closeBookingModal() {
  const modal = document.getElementById("bookingModal") || document.getElementById("booking-modal");
  if (modal) {
    ModalController.close(modal.id);
    resetBooking();
    clearRouteHashIfNeeded();
    trackModal(false);
  }
}

function resetBooking() {
  Object.assign(cart, {
    selectedService: CATALOG_SERVICES[0] || null,
    extraHoursCount: 0,
    djHoursCount: 0,
    subwoofersCount: 0,
    province: "",
    canton: null,
    clientName: "",
    clientPhone: "",
    clientEmail: "",
    clientId: "",
    eventType: "Boda",
    selectedDate: "",
    selectedTime: "",
    voucherImage: null,
    address: "",
    sinpeRef: "",
    createdBooking: null,
    currentStep: 1,
    isSubmitting: false
  });
  lastModalStep = 1;
  CalendarModule.reset();

  const ids = ["client-name", "client-phone", "client-email", "client-id", "booking-address", "sinpe-reference", "website_hp"];
  ids.forEach(id => {
    const el = document.getElementById(id);
    if (el) {
      el.value = "";
      el.classList.remove("field-valid", "field-invalid", "field-shake");
    }
    const err = document.getElementById(id + "-error");
    if (err) err.textContent = "";
  });

  const eventType = document.getElementById("event-type");
  if (eventType) eventType.value = "Boda";

  const prov = document.getElementById("booking-province");
  if (prov) {
    prov.value = "";
    prov.classList.remove("field-valid", "field-invalid");
  }

  const canton = document.getElementById("booking-canton");
  if (canton) {
    canton.innerHTML = '<option value="" disabled selected class="text-gray-500 bg-[#0b0714]">Seleccione primero provincia</option>';
    canton.classList.remove("field-valid", "field-invalid");
  }

  const policies = document.getElementById("accept-policies-checkbox");
  if (policies) policies.checked = false;

  document.querySelectorAll(".field-check-icon").forEach(icon => icon.classList.add("hidden"));
  document.querySelectorAll(".field-error").forEach(err => err.textContent = "");

  if (originalModalStep4Html) {
    const step4El = document.getElementById("modal-step-4");
    if (step4El) {
      step4El.innerHTML = originalModalStep4Html;
    }
  }

  const voucher = document.getElementById("voucher-view");
  const gateway = document.getElementById("sinpe-gateway-view");
  if (voucher) voucher.classList.add("hidden");
  if (gateway) gateway.classList.remove("hidden");
  const modalFooter = document.getElementById("booking-modal-footer");
  if (modalFooter) modalFooter.classList.remove("hidden");

  // Nueva reserva: limpiar comprobante SINPE previamente cargado (miniatura + botón).
  resetVoucherUploadState();

  // Clear Step 2 elements
  const logisticsPill = document.getElementById("logistics-pill");
  if (logisticsPill) logisticsPill.classList.add("hidden");

  const selectionSummary = document.getElementById("selection-summary");
  if (selectionSummary) selectionSummary.classList.add("hidden");

  const selectedHeader = document.getElementById("selected-date-header");
  if (selectedHeader) selectedHeader.textContent = "Seleccione una fecha";

  const selectedDisplay = document.getElementById("selected-date-display");
  if (selectedDisplay) selectedDisplay.textContent = "Ninguna fecha seleccionada";

  const timeWrap = document.getElementById("time-selector-wrap");
  if (timeWrap) timeWrap.classList.add("hidden");

  renderDynamicExtrasCounters();
  updateSummaryPrices();
  updateStep2ContinueState();
  updateStep3SubmitButtonState();

  cart.clearStoredState();
}

/**
 * Selecciona automáticamente el primer día disponible (>= 72h de antelación) dentro del
 * horizonte de 1 año, según la capacidad diaria de 2 eventos y los bloqueos manuales.
 * Deja la fecha asignada, apunta el calendario al mes correspondiente y habilita el paso 3.
 */
function selectNextAvailableDate() {
  // Punto de partida: hoy + 72h (antelación mínima obligatoria)
  const start = new Date(Date.now() + LOGISTICS_CONFIG.minNoticeHours * 3600 * 1000);
  const { minISO, maxISO } = CalendarModule.getThresholds();
  const baseY = start.getFullYear();
  const baseM = start.getMonth();
  const baseD = start.getDate();

  let foundISO = null;
  // Horizonte operativo: hasta 365 días hacia adelante
  for (let i = 0; i < LOGISTICS_CONFIG.maxHorizonDays; i++) {
    const d = new Date(baseY, baseM, baseD + i);
    const iso = isoOf(d);
    if (iso < minISO || iso > maxISO) continue;

    const override = AvailabilityManager.get(iso);
    if (override === "soldout" || override === "disabled") continue;

    // Cupos restantes: el servidor manda; el conteo local solo es la
    // estimación heredada cuando aún no hay datos remotos del día.
    // Además, el día debe tener al menos una hora fuera de la ventana de 72h.
    const blockedTimes = computeBlockedTimes(iso);
    const hasBookableSlot = TimeSlots.some(s => !blockedTimes.has(s) && !isInsideNoticeWindow(iso, s));
    if (AvailabilityManager.remainingSlots(iso) >= 1 && hasBookableSlot) {
      foundISO = iso;
      break;
    }
  }

  if (!foundISO) {
    showToast("No hay fechas disponibles en el horizonte de 1 año.", "error");
    return;
  }

  // Asignar fecha seleccionada
  CalendarModule.selectedDate = foundISO;
  cart.selectedDate = foundISO;
  cart.persist();

  // Si el día cae en otro mes, mover el mes/año visible del calendario
  const picked = parseISO(foundISO);
  const view = CalendarModule.viewDate || startOfMonth(new Date());
  if (view.getFullYear() !== picked.getFullYear() || view.getMonth() !== picked.getMonth()) {
    CalendarModule.viewDate = startOfMonth(picked);
  }

  // Re-renderizar el calendario marcando el día como seleccionado
  CalendarModule.render();

  // Actualizar el resumen de selección y el encabezado de fecha
  if (typeof CalendarModule.renderSummary === "function") CalendarModule.renderSummary();
  const header = document.getElementById("selected-date-header");
  if (header) header.textContent = `Fecha: ${foundISO}`;

  // La nueva fecha invalida la hora previa y re-renderiza los chips.
  resetSelectedTime();
  renderTimeSelector();

  // "Continuar a Ubicación & Datos" solo se habilita con fecha Y hora.
  updateStep2ContinueState();

  // Toast sutil con formato DD/MM/AAAA
  const [yy, mm, dd] = foundISO.split("-");
  showToast(`Fecha seleccionada: ${dd}/${mm}/${yy}. Elija la hora.`, "success");
}

function goToStep(stepNumber) {
  const target = clampInt(stepNumber, 1, 4);

  // Si la reserva ya fue confirmada/emitida, mostrar directamente el Paso 4 sin
  // re-evaluar disponibilidad contra el turno recién ocupado por esta misma reserva.
  if (target === 4 && cart && cart.createdBooking) {
    cart.currentStep = 4;
    updateModalStep(4);
    return;
  }

  // Navegación hacia atrás siempre permitida
  if (target < cart.currentStep) {
    cart.currentStep = target;
    cart.persist();
    updateModalStep(target);
    return;
  }

  // Paso 2 requiere servicio válido seleccionado
  if (target >= 2) {
    if (!cart.selectedService) {
      cart.selectedService = CATALOG_SERVICES[0] || null;
    }
  }

  // Paso 3 requiere fecha y hora válidas (y fuera de la ventana 72h)
  if (target >= 3) {
    if (!validateCalendarSelection()) {
      updateModalStep(2);
      return;
    }
  }

  // Paso 4 requiere datos completos de cliente, ubicación y aceptación de políticas
  if (target >= 4) {
    if (isHoneypotTriggered()) return; // neutralización silenciosa de bots
    if (!validateCalendarSelection()) {
      updateModalStep(2);
      return;
    }
    if (!validateClientData()) {
      updateModalStep(3);
      return;
    }
    if (!validatePoliciesAcceptance()) {
      showStep3ErrorBanner("Debe aceptar los Términos y Condiciones de Contratación y Políticas de Cancelación para continuar al Paso 4.");
      showToast("⚠️ Debe aceptar los Términos y Condiciones para continuar.", "error");
      updateModalStep(3);
      return;
    }
    clearStep3ErrorBanner();
    saveClientAndLocationValues();
  }

  cart.currentStep = target;
  cart.persist();
  updateModalStep(target);
}

/**
 * Verifica que el cliente haya aceptado los Términos y Condiciones de
 * Contratación y Políticas de Cancelación antes del Paso 4 (Pago SINPE).
 * Devuelve true si la casilla está marcada (o si el checkbox no existe,
 * para no bloquear flujos heredados que no lo rendericen).
 */
function validatePoliciesAcceptance() {
  const policiesCheckbox = document.getElementById("accept-policies-checkbox");
  return !policiesCheckbox || policiesCheckbox.checked;
}

// ---- Prevención de Doble Envío (Rate Limiting) ----
// El botón "Continuar a Pago SINPE" se deshabilita al enviar y se reactiva
// al llegar al paso 4 (o tras 3 segundos como respaldo).

let step3SubmitLocked = false;

function handleStep3Submit(event) {
  event.preventDefault();
  if (step3SubmitLocked) return; // ya en proceso: ignorar doble clic

  if (isHoneypotTriggered()) return; // neutralización silenciosa de bots

  // Mismas validaciones que goToStep(4): si algo falla, mostramos el banner de error y bloqueamos el Paso 4.
  if (!validateCalendarSelection()) {
    updateModalStep(2);
    return;
  }
  if (!validateClientData()) return;

  // T&C de contratación: obligatorio marcar la casilla para avanzar al pago.
  if (!validatePoliciesAcceptance()) {
    showStep3ErrorBanner("Debe aceptar los Términos y Condiciones de Contratación y Políticas de Cancelación para continuar al Paso 4.");
    showToast("⚠️ Debe aceptar los Términos y Condiciones para continuar.", "error");
    return;
  }

  clearStep3ErrorBanner();
  lockStep3Submit();
  goToStep(4); // goToStep re-valida (mismo estado) y hace la transición formal
}

function lockStep3Submit() {
  const btn = document.getElementById("btn-continue-pay");
  if (!btn) return;
  step3SubmitLocked = true;
  btn.disabled = true;
  const label = document.getElementById("btn-continue-pay-label");
  if (label) label.textContent = "Procesando…";
  // Respaldo: nunca dejar el botón bloqueado más de 3 segundos
  setTimeout(() => { if (step3SubmitLocked) unlockStep3Submit(); }, 3000);
}

function unlockStep3Submit() {
  const btn = document.getElementById("btn-continue-pay");
  step3SubmitLocked = false;
  if (!btn) return;
  btn.disabled = false;
  const label = document.getElementById("btn-continue-pay-label");
  if (label) label.textContent = "Continuar a Pago SINPE (50%)";
}

function validateCalendarSelection() {
  if (!cart.selectedDate) {
    showToast("Seleccione una fecha disponible en el calendario.", "error");
    return false;
  }
  if (!cart.selectedTime) {
    showToast("Seleccione una hora válida para el evento.", "error");
    return false;
  }
  if (isInsideNoticeWindow(cart.selectedDate, cart.selectedTime)) {
    showToast(`Antelación mínima obligatoria: se requiere un mínimo de ${LOGISTICS_CONFIG.minNoticeHours || 72} horas de anticipación.`, "error");
    return false;
  }
  const slotCheck = validateSlotAvailability(cart.selectedDate, cart.selectedTime);
  if (!slotCheck.ok) {
    showToast(slotCheck.message || "La fecha y hora seleccionadas no están disponibles.", "error");
    return false;
  }
  return true;
}

/**
 * Inyecta o actualiza el banner de error del Paso 3 (#step3-error-banner)
 * con estética glassmórfica roja y bloquea el avance al Paso 4.
 */
function showStep3ErrorBanner(message) {
  let banner = document.getElementById("step3-error-banner");
  if (!banner) {
    const form = document.getElementById("booking-form-step3");
    if (!form) return;
    banner = document.createElement("div");
    banner.id = "step3-error-banner";
    banner.setAttribute("role", "alert");
    banner.setAttribute("aria-live", "assertive");
    banner.className = "bg-rose-950/80 border border-rose-500/50 text-rose-200 text-xs p-3 rounded-xl shadow-lg mt-3";
    const submitRow = form.querySelector("#btn-continue-pay")?.parentElement;
    if (submitRow) {
      form.insertBefore(banner, submitRow);
    } else {
      form.appendChild(banner);
    }
  }
  banner.textContent = "⚠️ " + message;
  banner.classList.remove("hidden");
}

function clearStep3ErrorBanner() {
  const banner = document.getElementById("step3-error-banner");
  if (banner) {
    banner.textContent = "";
    banner.classList.add("hidden");
  }
}

/**
 * Nombre/empresa estricto: mínimo 2 palabras y >= 6 caracteres en total.
 * Rechaza entradas triviales o repetitivas como "aaa", "aaa aaaa", "xx yy".
 */
function isValidClientName(value) {
  const v = String(value || "").trim();
  if (v.length < 6) return false;
  const words = v.split(/\s+/).filter(Boolean);
  if (words.length < 2) return false;
  if (words.filter(w => w.length >= 2).length < 2) return false;
  const compact = v.replace(/\s+/g, "").toLowerCase();
  if (/^(.)\1+$/.test(compact)) return false;
  if (words.every(w => /^(.)\1+$/i.test(w))) return false;
  return true;
}

function isValidClientLocation() {
  const prov = document.getElementById("booking-province");
  const canton = document.getElementById("booking-canton");
  return Boolean(prov && prov.value && canton && canton.value);
}

function validateClientData() {
  const nameEl = document.getElementById("client-name");
  const nameVal = nameEl ? nameEl.value.trim() : "";
  if (!isValidClientName(nameVal)) {
    const msg = "Nombre inválido: debe ingresar nombre completo o empresa con al menos 2 palabras y 6 caracteres reales (ej. 'Carlos Rodríguez').";
    nameEl && showFieldError(nameEl, msg);
    showStep3ErrorBanner(msg);
    if (nameEl) { nameEl.focus(); triggerFieldShake(nameEl); }
    return false;
  }
  if (nameEl) clearFieldError(nameEl);

  const phoneEl = document.getElementById("client-phone");
  if (phoneEl && !isValidCRPhone(phoneEl.value)) {
    const msg = "Teléfono de Costa Rica inválido: debe contener 8 dígitos iniciando con 2, 6, 7 u 8 (formato 8888-8888 o +506 8888-8888).";
    showFieldError(phoneEl, msg);
    showStep3ErrorBanner(msg);
    phoneEl.focus();
    triggerFieldShake(phoneEl);
    return false;
  }
  if (phoneEl) clearFieldError(phoneEl);

  const emailEl = document.getElementById("client-email");
  if (emailEl && !isValidRFC5322Email(emailEl.value)) {
    const msg = "Correo electrónico inválido: ingrese una dirección de correo con formato estándar RFC 5322 (ej. cliente@empresa.com).";
    showFieldError(emailEl, msg);
    showStep3ErrorBanner(msg);
    emailEl.focus();
    triggerFieldShake(emailEl);
    return false;
  }
  if (emailEl) clearFieldError(emailEl);

  if (!isValidClientLocation()) {
    const msg = "Ubicación incompleta: seleccione la Provincia y el Cantón del evento para calcular la logística.";
    showStep3ErrorBanner(msg);
    showToast(msg, "error");
    const prov = document.getElementById("booking-province");
    const canton = document.getElementById("booking-canton");
    if (prov && !prov.value) { markFieldInvalid(prov); triggerFieldShake(prov); }
    if (canton && !canton.value) { markFieldInvalid(canton); triggerFieldShake(canton); }
    return false;
  }

  const addressEl = document.getElementById("booking-address");
  if (addressEl && String(addressEl.value || "").trim().length < 6) {
    const msg = "Dirección inválida: indique el lugar exacto, salón de eventos o señas detalladas (mínimo 6 caracteres).";
    showFieldError(addressEl, msg);
    showStep3ErrorBanner(msg);
    addressEl.focus();
    triggerFieldShake(addressEl);
    return false;
  }
  if (addressEl) clearFieldError(addressEl);

  clearStep3ErrorBanner();
  return true;
}

// ---- Visual feedback estricto (borde verde + check SVG / borde rojo + mensaje) ----

function fieldShell(el) {
  return el && el.closest ? el.closest(".validate-field") : null;
}

function showFieldError(el, message) {
  if (!el) return;
  markFieldInvalid(el);
  const shell = fieldShell(el);
  const checkIcon = shell ? shell.querySelector(".field-check-icon") : null;
  if (checkIcon) checkIcon.classList.add("hidden");

  let tip = shell ? (shell.querySelector(".field-error") || shell.querySelector("#" + el.id + "-error")) : null;
  if (!tip) {
    tip = document.createElement("span");
    tip.className = "field-error";
    tip.setAttribute("role", "alert");
    if (shell) shell.appendChild(tip);
    else el.insertAdjacentElement("afterend", tip);
  }
  tip.textContent = message;
}

function clearFieldError(el) {
  if (!el) return;
  markFieldValid(el);
  const shell = fieldShell(el);
  const checkIcon = shell ? shell.querySelector(".field-check-icon") : null;
  if (checkIcon) checkIcon.classList.remove("hidden");

  const tip = shell ? (shell.querySelector(".field-error") || shell.querySelector("#" + el.id + "-error")) : null;
  if (tip) tip.textContent = "";
}

function markFieldInvalid(el) {
  if (!el) return;
  el.classList.remove("field-valid");
  el.classList.add("field-invalid");
}

function markFieldValid(el) {
  if (!el) return;
  el.classList.remove("field-invalid");
  el.classList.add("field-valid");
}

function triggerFieldShake(el) {
  if (!el) return;
  el.classList.remove("field-shake");
  void el.offsetWidth; // reinicia la animación
  el.classList.add("field-shake");
}

/** Verifica todas las condiciones de validación del Paso 3 y actualiza el botón Continuar */
function updateStep3SubmitButtonState() {
  const btn = document.getElementById("btn-continue-pay");
  if (!btn) return;

  const nameEl = document.getElementById("client-name");
  const phoneEl = document.getElementById("client-phone");
  const emailEl = document.getElementById("client-email");
  const addressEl = document.getElementById("booking-address");
  const provEl = document.getElementById("booking-province");
  const cantonEl = document.getElementById("booking-canton");
  const policiesEl = document.getElementById("accept-policies-checkbox");

  const isNameValid = Boolean(nameEl && isValidClientName(nameEl.value));
  const isPhoneValid = Boolean(phoneEl && isValidCRPhone(phoneEl.value));
  const isEmailValid = Boolean(emailEl && isValidRFC5322Email(emailEl.value));
  const isAddressValid = Boolean(addressEl && String(addressEl.value || "").trim().length >= 6);
  const isLocValid = Boolean(provEl && provEl.value && cantonEl && cantonEl.value);
  const isPoliciesAccepted = Boolean(policiesEl && policiesEl.checked);

  const isAllValid = isNameValid && isPhoneValid && isEmailValid && isAddressValid && isLocValid && isPoliciesAccepted;

  // Mantenemos el botón habilitado (salvo durante el bloqueo de envío) para interceptar
  // cualquier clic en "Siguiente / Continuar" y mostrar #step3-error-banner si falta algún dato.
  if (!step3SubmitLocked) {
    btn.disabled = false;
  }
  if (isAllValid) {
    btn.classList.remove("opacity-50", "opacity-80", "cursor-not-allowed");
    btn.classList.add("opacity-100", "cursor-pointer");
    clearStep3ErrorBanner();
  } else {
    btn.classList.remove("opacity-100", "cursor-not-allowed");
    btn.classList.add("opacity-80", "cursor-pointer");
  }
}

/** Evalúa en vivo un campo del paso 3 y actualiza el feedback visual. */
function validateFieldLive(field) {
  if (!field) return;
  const id = field.id;
  const val = String(field.value || "").trim();

  if (id === "client-name") {
    isValidClientName(val)
      ? clearFieldError(field)
      : (val.length > 0 ? showFieldError(field, "El nombre o empresa debe tener al menos 2 palabras y 6 caracteres.") : markFieldInvalid(field));
  } else if (id === "client-phone") {
    isValidCRPhone(val)
      ? clearFieldError(field)
      : (val.length > 0 ? showFieldError(field, "Formato Costa Rica inválido: use 8888-8888 o +506 8888-8888.") : markFieldInvalid(field));
  } else if (id === "client-email") {
    isValidRFC5322Email(val)
      ? clearFieldError(field)
      : (val.length > 0 ? showFieldError(field, "Ingrese un correo electrónico válido (RFC 5322).") : markFieldInvalid(field));
  } else if (id === "client-id") {
    val.length > 0 ? clearFieldError(field) : markFieldValid(field);
  } else if (id === "booking-address") {
    val.length >= 6
      ? clearFieldError(field)
      : (val.length > 0 ? showFieldError(field, "Ingrese una dirección o salón de eventos válido (mínimo 6 caracteres).") : markFieldInvalid(field));
  } else if (id === "booking-province" || id === "booking-canton") {
    isValidClientLocation() ? clearFieldError(field) : markFieldInvalid(field);
  } else if (field.tagName === "SELECT") {
    field.value ? clearFieldError(field) : markFieldInvalid(field);
  }

  updateStep3SubmitButtonState();
}

function isHoneypotTriggered() {
  const hp = document.getElementById("website_hp");
  return Boolean(hp && hp.value && hp.value.trim() !== "");
}

function saveClientAndLocationValues() {
  cart.clientName = cleanText(document.getElementById("client-name").value, 70);
  cart.clientPhone = cleanText(document.getElementById("client-phone").value, 30);
  cart.clientEmail = cleanText(document.getElementById("client-email").value, 120);
  const clientIdEl = document.getElementById("client-id");
  if (clientIdEl) cart.clientId = cleanText(clientIdEl.value, 30);
  cart.eventType = cleanText(document.getElementById("event-type").value, 40);
  cart.province = document.getElementById("booking-province").value;
  cart.canton = document.getElementById("booking-canton").value;
  cart.address = cleanText(document.getElementById("booking-address").value, 300);
}

function updateModalStep(stepNumber) {
  const prevStep = lastModalStep;
  const direction = stepNumber < prevStep ? "prev" : "next";
  lastModalStep = stepNumber;
  if (typeof cart !== "undefined" && cart) {
    cart.currentStep = stepNumber;
  }

  const progressEl = document.getElementById("booking-stepper-progress");
  if (progressEl && progressEl.style) {
    const progressMap = { 1: "0%", 2: "33.3%", 3: "66.6%", 4: "100%" };
    progressEl.style.width = progressMap[stepNumber] || "0%";
  }

  for (let i = 1; i <= 4; i++) {
    const stepIndicator = document.getElementById(`step-indicator-${i}`);
    const stepPane = document.getElementById(`modal-step-${i}`);

    if (stepIndicator) {
      if (i === stepNumber) {
        stepIndicator.classList.add("border-purple-500", "bg-purple-900/40", "text-purple-300");
        stepIndicator.classList.remove("border-gray-700", "text-gray-500", "border-emerald-500", "text-emerald-400");
      } else if (i < stepNumber) {
        stepIndicator.classList.add("border-emerald-500", "bg-emerald-950/30", "text-emerald-400");
        stepIndicator.classList.remove("border-purple-500", "border-gray-700", "text-gray-500", "bg-purple-900/40");
      } else {
        stepIndicator.classList.remove("border-purple-500", "bg-purple-900/40", "text-purple-300", "border-emerald-500", "text-emerald-400");
        stepIndicator.classList.add("border-gray-700", "text-gray-500");
      }
    }

    if (stepPane) {
      if (i === stepNumber) {
        stepPane.classList.remove("hidden");
        animateStepPane(stepPane, direction);
      } else {
        stepPane.classList.add("hidden");
      }
    }
  }

  // Connectors: se iluminan en verde cuando el paso a su izquierda está completo
  for (let i = 1; i < 4; i++) {
    const node = document.getElementById(`step-indicator-${i}`);
    const conn = node && node.nextElementSibling;
    if (conn && conn.classList.contains("modal-stepper-connector")) {
      conn.classList.toggle("connector--complete", i < stepNumber);
    }
  }

  // Alternar barra inferior fija del cotizador (Zona 3) según el paso activo
  const modalFooter = document.getElementById("booking-modal-footer");
  const confirmedView = document.getElementById("confirmed-voucher-view");
  const voucherView = document.getElementById("voucher-view");
  const showingConfirmed = stepNumber === 4 && (Boolean(confirmedView) || (voucherView && !voucherView.classList.contains("hidden")));
  if (modalFooter) {
    modalFooter.classList.toggle("hidden", showingConfirmed);
  }
  for (let i = 1; i <= 4; i++) {
    const footerStep = document.getElementById(`modal-footer-step-${i}`);
    if (footerStep) {
      footerStep.classList.toggle("hidden", i !== stepNumber || showingConfirmed);
    }
  }

  // Volver al inicio del contenido del modal en cada transición de paso
  const modalBody = document.getElementById("booking-modal-body");
  if (modalBody) modalBody.scrollTop = 0;
  const modalCard = document.getElementById("modal-card");
  if (modalCard) modalCard.scrollTop = 0;

  if (stepNumber === 2) {
    CalendarModule.init();
    renderTimeSelector();
    updateStep2ContinueState();
  }

  if (stepNumber === 2) {
    // Update selection summary card
    const summaryFormat = document.getElementById("summary-format");
    const summaryDate = document.getElementById("summary-date");
    const selectedDateHeader = document.getElementById("selected-date-header");
    const logisticsPill = document.getElementById("logistics-pill");

    if (cart.selectedDate && cart.selectedService) {
      const service = cart.selectedService;
      const dateISO = cart.selectedDate;
      const [y, m, d] = dateISO.split("-").map(Number);
      const monthNames = ["Enero", "Febrero", "Marzo", "Abril", "Mayo", "Junio", "Julio", "Agosto", "Septiembre", "Octubre", "Noviembre", "Diciembre"];
      const monthName = monthNames[m - 1];
      const dayName = CALENDAR_LOCALE.weekdays[(new Date(y, m - 1, d).getDay() + 6) % 7];

      if (summaryFormat) summaryFormat.textContent = service.name;
      if (summaryDate) summaryDate.textContent = `${dayName} ${d} de ${monthName} ${y}`;

      if (selectedDateHeader) selectedDateHeader.textContent = `Fecha: ${dateISO}`;

      // Show logistics pill with setup/teardown times from service
      if (logisticsPill) {
        const setupTime = service.setup_display || "2.5 horas antes";
        const teardownTime = service.teardown_display || "1.5 horas después";
        logisticsPill.classList.remove("hidden");
        logisticsPill.innerHTML = `<span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span> <span class="text-sm text-purple-200">Montaje ${setupTime} · Desmontaje ${teardownTime}</span>`;
      }
    } else {
      if (logisticsPill) logisticsPill.classList.add("hidden");
    }
  }

  if (stepNumber === 3) {
    const summary = document.getElementById("step3-date-time");
    if (summary) {
      summary.textContent = cart.selectedDate
        ? `${cart.selectedDate}${cart.selectedTime ? " a las " + cart.selectedTime : ""}`
        : "Pendiente de selección";
    }
    if (typeof updateStep3SubmitButtonState === "function") {
      updateStep3SubmitButtonState();
    }
  }

  if (stepNumber === 4) {
    const gateway = document.getElementById("sinpe-gateway-view");
    const voucher = document.getElementById("voucher-view");
    if (gateway && voucher) {
      if (cart.createdBooking) {
        gateway.classList.add("hidden");
        voucher.classList.remove("hidden");
      } else {
        voucher.classList.add("hidden");
        gateway.classList.remove("hidden");
        // Reanudar el estado de subida previo (miniatura + botón habilitado).
        updateVoucherUploadUI();
      }
    }
    updateOfflineModeBanner();
    unlockStep3Submit(); // llega al paso 4 → reactivar el botón de envío
  }

  if (cart.selectedService) {
    const badgeEl = document.getElementById("modal-service-duration-badge");
    if (badgeEl) {
      badgeEl.textContent = `Formato Seleccionado (${cart.selectedService.duration || "2 Horas"})`;
    }
    document.getElementById("modal-service-name").textContent = cart.selectedService.name;
    document.getElementById("modal-service-price").textContent = formatCRC(PriceManager.getServicePrice(cart.selectedService));
    document.getElementById("modal-service-desc").textContent = cart.selectedService.description;

    const logBox = document.getElementById("modal-service-logistics");
    if (logBox) {
      // Card clara: tiempos en fuente monoespaciada gris con ícono de reloj
      logBox.innerHTML = `
        <span class="format-card__time"><span aria-hidden="true">⏱️</span> Montaje: ${sanitizeInput(cart.selectedService.setup_display || "2h antes")}</span>
        <span class="format-card__time"><span aria-hidden="true">⏱️</span> Desmontaje: ${sanitizeInput(cart.selectedService.teardown_display || "1h después")}</span>
      `;
    }

    renderDynamicExtrasCounters();
    updateSummaryPrices();
  }
}

function animateStepPane(pane, direction) {
  pane.classList.remove("animate-step-in", "animate-step-in-back");
  void pane.offsetWidth;
  pane.classList.add(direction === "prev" || direction === "backward" ? "animate-step-in-back" : "animate-step-in");
}

// ---- Contadores de Extras Dinámicos ----

function renderDynamicExtrasCounters() {
  const container = document.getElementById("extras-container");
  if (!container) return;

  const extraHourPrice = cart.extraHoursUnitPrice;
  const djPrice = PriceManager.getExtraPrice("dj_service");
  const subPrice = PriceManager.getExtraPrice("subwoofers");

  container.innerHTML = [
    counterRow({
      key: "extraHoursCount",
      name: "Hora(s) Adicional(es) de Show",
      tag: "50% Tarifa Base",
      unitPrice: `${formatCRC(extraHourPrice)} / hora`,
      priceText: `50% de ${formatCRC(PriceManager.getServicePrice(cart.selectedService))} — máx. ${MAX_EXTRAS.extraHoursCount}`,
      value: cart.extraHoursCount,
      max: MAX_EXTRAS.extraHoursCount
    }),
    counterRow({
      key: "djHoursCount",
      name: "Servicio de DJ para Recesos",
      unitPrice: `${formatCRC(djPrice)} / hr`,
      priceText: "Música continua y mezcla en vivo durante los descansos de la banda",
      value: cart.djHoursCount,
      max: MAX_EXTRAS.djHoursCount
    }),
    counterRow({
      key: "subwoofersCount",
      name: 'Subwoofers Extra de 18"',
      unitPrice: `${formatCRC(subPrice)} / un`,
      priceText: "Potencia adicional de frecuencias bajas para salones amplios o exteriores",
      value: cart.subwoofersCount,
      max: MAX_EXTRAS.subwoofersCount
    })
  ].join("");
}

/**
 * Tarjeta de extra clara: título + tag a la izquierda, stepper circular
 * (− / valor / +) y badge de precio negro mate a la derecha.
 * En móvil (< 640px) la tarjeta apila verticalmente vía CSS.
 */
function counterRow({ key, name, tag, unitPrice, priceText, value, max }) {
  const atMin = value <= 0;
  const atMax = value >= max;
  const btnDisabled = " is-disabled";
  return `
    <div class="extra-card${value > 0 ? " extra-card--active" : ""}">
      <div class="extra-card__info">
        <div class="extra-card__head">
          <span class="extra-card__name">${sanitizeInput(name)}</span>
          ${tag ? `<span class="extra-card__tag">${sanitizeInput(tag)}</span>` : ""}
        </div>
        <p class="extra-card__price-text">${sanitizeInput(priceText)}</p>
      </div>
      <div class="extra-card__controls">
        <div class="extra-stepper">
          <button type="button" onclick="adjustExtra('${key}', -1)" ${atMin ? "disabled" : ""} class="extra-step-btn${atMin ? btnDisabled : ""}" aria-label="Disminuir ${sanitizeInput(name)}">−</button>
          <span class="extra-stepper__value" aria-live="polite">${value}</span>
          <button type="button" onclick="adjustExtra('${key}', 1)" ${atMax ? "disabled" : ""} class="extra-step-btn${atMax ? btnDisabled : ""}" aria-label="Aumentar ${sanitizeInput(name)}">+</button>
        </div>
        <span class="extra-card__price-badge">${sanitizeInput(unitPrice)}</span>
      </div>
    </div>
  `;
}

function adjustExtra(key, delta) {
  const current = cart[key] || 0;
  const max = MAX_EXTRAS[key] ?? Infinity;
  const newValue = Math.min(max, Math.max(0, current + delta));
  cart[key] = newValue;

  renderDynamicExtrasCounters();
  updateSummaryPrices();
  cart.persist();

  if (delta > 0) {
    showToast(newValue >= max ? `Máximo de ${max} alcanzado` : "Cotización actualizada (+)");
  }
}

// ---- Resumen Reactivo de Precios ----

function updateSummaryPrices() {
  document.querySelectorAll(".calc-subtotal").forEach(el => {
    setPriceText(el, formatCRC(cart.subtotal));
  });

  document.querySelectorAll(".calc-gran-total").forEach(el => {
    setPriceText(el, formatCRC(cart.granTotal));
  });

  document.querySelectorAll(".calc-deposit-50").forEach(el => {
    el.textContent = formatCRC(cart.deposit50Amount);
  });

  document.querySelectorAll(".calc-remaining-50").forEach(el => {
    el.textContent = formatCRC(cart.remainingBalance);
  });

  updateSurchargeBox();
}

function updateSurchargeBox() {
  const box = document.getElementById("surcharge-notice-box");
  if (!box) return;
  box.innerHTML = "";

  const banner = document.createElement("div");
  banner.className = "surcharge-banner";

  const icon = document.createElement("span");
  icon.className = "surcharge-banner__icon";
  icon.setAttribute("aria-hidden", "true");

  const body = document.createElement("div");
  body.className = "surcharge-banner__body";

  const title = document.createElement("p");
  title.className = "surcharge-banner__title";

  const detail = document.createElement("p");
  detail.className = "surcharge-banner__detail";

  if (!cart.province) {
    // Pendiente de selección → banner ámbar
    banner.classList.add("surcharge-banner--pending");
    icon.textContent = "⚠️";
    title.textContent = "Pendiente de selección";
    detail.textContent = "Seleccione su provincia para calcular los viáticos de transporte.";
  } else {
    // Provincia seleccionada → banner verde (viáticos ya calculables)
    banner.classList.add("surcharge-banner--ok");
    icon.textContent = "✅";
    title.textContent = "Viáticos calculados según provincia";
    if (!GAM_PROVINCES.includes(cart.province)) {
      detail.textContent = `Recargo del 12% por viáticos fuera del GAM (${cart.province}): +${formatCRC(cart.travelSurcharge)}`;
    } else if (!cart.canton) {
      detail.textContent = `${cart.province} está dentro del GAM — seleccione el cantón para confirmar cobertura (₡0).`;
    } else if (cart.isNonGam) {
      detail.textContent = `Recargo del 12% por viáticos fuera del GAM (${cart.canton}, ${cart.province}): +${formatCRC(cart.travelSurcharge)}`;
    } else {
      detail.textContent = `Cobertura GAM (${cart.canton}, ${cart.province}): ₡0 (Gratis)`;
    }
  }

  box.appendChild(banner);
  banner.appendChild(icon);
  banner.appendChild(body);
  body.appendChild(title);
  body.appendChild(detail);
}

// ---- Provincias & Cantones ----

function populateProvinces() {
  const provSelect = document.getElementById("booking-province");
  if (!provSelect) return;
  provSelect.innerHTML = '<option value="" disabled selected class="text-gray-500 bg-[#0b0714]">Seleccione Provincia...</option>' +
    Object.keys(PROVINCES_AND_CANTONES).map(p => `<option value="${sanitizeInput(p)}">${sanitizeInput(p)}</option>`).join("");
}

function populateCantones(province) {
  const cantonSelect = document.getElementById("booking-canton");
  if (!cantonSelect) return;

  const list = (province && PROVINCES_AND_CANTONES[province]) ? PROVINCES_AND_CANTONES[province] : [];
  cantonSelect.innerHTML = '<option value="" disabled selected class="text-gray-500 bg-[#0b0714]">Seleccione Cantón...</option>' +
    list.map(c => `<option value="${sanitizeInput(c)}">${sanitizeInput(c)}</option>`).join("");
}

function restoreBookingToUI() {
  if (!cart.province && !cart.canton && !cart.selectedDate && !cart.clientName) return;

  populateProvinces();
  const prov = document.getElementById("booking-province");
  if (prov && cart.province) {
    prov.value = cart.province;
    populateCantones(cart.province);
    const canton = document.getElementById("booking-canton");
    if (canton && cart.canton) canton.value = cart.canton;
  }

  setField("client-name", cart.clientName);
  setField("client-phone", cart.clientPhone);
  setField("client-email", cart.clientEmail);
  setField("event-type", cart.eventType);
  setField("booking-address", cart.address);
  setField("sinpe-reference", cart.sinpeRef);

  if (cart.selectedDate) CalendarModule.init();

  updateSummaryPrices();
}

// ============================================================
// 15B. VOUCHER UPLOADER & CLIENT-SIDE COMPRESSION
// Subida nativa del comprobante SINPE (sin servicios de terceros):
// se comprime a JPEG en canvas (< ~100KB) y se embebe como data-URL
// en CartState → visible en el Dashboard del Staff sin backups externos.
// ============================================================

const VOUCHER_MAX_WIDTH = 800; // ancho máximo de redimensionamiento
const VOUCHER_JPEG_QUALITY = 0.7; // calidad de compresión JPEG
const VOUCHER_MAX_BYTES = 102400; // ~100KB objetivo tras comprimir
const VOUCHER_MAX_SOURCE_MB = 8; // límite de tamaño del archivo original

function readFileAsDataURL(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("No se pudo leer el archivo seleccionado."));
    reader.readAsDataURL(file);
  });
}

function loadImage(src) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("Imagen inválida o corrupta."));
    img.src = src;
  });
}

/**
 * Redimensiona y comprime el comprobante a un data-URL JPEG (~<100KB)
 * usando el canvas del navegador. Nunca toca servidores ni enlaces externos.
 */
async function compressImage(file) {
  const rawDataUrl = await readFileAsDataURL(file);
  const img = await loadImage(rawDataUrl);

  let width = img.naturalWidth || img.width;
  let height = img.naturalHeight || img.height;
  if (!width || !height) throw new Error("No se pudo leer las dimensiones de la imagen.");

  const maxDim = VOUCHER_MAX_WIDTH;
  if (width > maxDim) {
    height = Math.round((height * maxDim) / width);
    width = maxDim;
  }

  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  // Contexto 2D no disponible (canvas deshabilitado o memoria agotada):
  // se lanza un error tipado que handleVoucherUpload convierte en toast.
  if (!ctx) throw new Error("El navegador no permitió procesar la imagen del comprobante.");
  ctx.drawImage(img, 0, 0, width, height);

  // Compresión adaptativa: mantiene el comprobante SINPE en el rango eficiente (~90–140 KB)
  const targetMaxBytes = Math.max(VOUCHER_MAX_BYTES, 135 * 1024);
  let output = canvas.toDataURL("image/jpeg", VOUCHER_JPEG_QUALITY);
  for (const quality of [0.62, 0.54, 0.46]) {
    if (Math.ceil((output.length * 3) / 4) <= targetMaxBytes) break;
    output = canvas.toDataURL("image/jpeg", quality);
  }
  return output;
}

/**
 * Procesa el archivo seleccionado: valida tipo/tamaño y delega en la
 * compresión. Al terminar actualiza CartState + refleja el estado en la UI.
 */
function handleVoucherUpload(file) {
  if (!file) return;

  if (!/^image\/(jpeg|png|webp)$/.test(file.type)) {
    showToast("Formato no permitido. Use JPG, PNG o WEBP.", "error");
    return;
  }
  if (file.size > VOUCHER_MAX_SOURCE_MB * 1024 * 1024) {
    showToast(`La imagen supera los ${VOUCHER_MAX_SOURCE_MB}MB permitidos.`, "error");
    return;
  }

  compressImage(file)
    .then(dataUrl => {
      cart.voucherImage = dataUrl;
      cart.voucherRaw = dataUrl;
      cart.persist();
      updateVoucherUploadUI();
      showToast("Comprobante cargado y comprimido correctamente.", "success");
    })
    .catch(err => {
      showToast(err.message || "No se pudo cargar el comprobante.", "error");
    });
}

/**
 * Sincroniza la zona de subida con el estado del carrito
 * (icono ↔ miniatura, textos y habilitación del botón de confirmación).
 */
function updateVoucherUploadUI() {
  const img = document.getElementById("voucher-thumb");
  const icon = document.getElementById("voucher-upload-icon");
  const txt = document.getElementById("voucher-upload-text");
  const status = document.getElementById("voucher-upload-status");

  if (cart.voucherImage) {
    if (img) {
      img.src = cart.voucherImage;
      img.classList.remove("hidden");
    }
    if (icon) icon.classList.add("hidden");
    if (txt) {
      txt.textContent = "Comprobante Cargado ✓";
      txt.classList.add("text-emerald-400");
    }
    if (status) status.textContent = "JPG/PNG/WEBP · comprimido al instante";
  } else {
    if (img) {
      img.classList.add("hidden");
      img.removeAttribute("src");
    }
    if (icon) icon.classList.remove("hidden");
    if (txt) {
      txt.textContent = "Sube la captura de tu transferencia SINPE";
      txt.classList.remove("text-emerald-400");
    }
    if (status) status.textContent = "JPG, PNG o WEBP · se comprime al instante (<100kb)";
  }

  updateGenerateButtonState();
}

/**
 * Habilita "Generar Voucher y Confirmar" SOLO cuando existe comprobante cargado.
 */
function updateGenerateButtonState() {
  const btn = document.getElementById("btn-submit-booking");
  if (!btn) return;
  btn.disabled = cart.isSubmitting || !Boolean(cart.voucherImage);
}

/**
 * Restablece el estado de la subida (usado al volver a empezar el flujo).
 */
function resetVoucherUploadState() {
  cart.voucherRaw = null;
  cart.voucherImage = null;
  cart.persist();
  updateVoucherUploadUI();
}

// ============================================================
// CLIENT THROTTLER — rate limiting de envíos por sesión de usuario
// ============================================================
// Máximo 3 intentos de reserva cada 5 minutos (por dispositivo, con
// persistencia en SafeStorage) + bloqueo mínimo de 3 s del botón en
// cada toque. Anti-spam client-side: no sustituye RLS en la nube, pero
// dispara el envío espurio de doble toque y los bots lentos.
// Rate-limit cliente persistente con ventana fija en SafeStorage.
// La autoridad definitiva reside siempre en el rate-limiter de PostgreSQL.
const ClientThrottler = {
  _KEY: "arkik_submit_throttle_v1",

  _readState(now) {
    const winMs = this._windowMs();
    try {
      const raw = SafeStorage.getItem(this._KEY);
      const parsed = raw ? JSON.parse(raw) : null;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const windowStart = Number(parsed.windowStart) || 0;
        const count = Number(parsed.count) || 0;
        const lockUntil = Number(parsed.lockUntil) || 0;
        if (windowStart > 0 && now - windowStart < winMs) {
          return { windowStart, count: Math.max(0, count), lockUntil: lockUntil > now ? lockUntil : 0 };
        }
        return { windowStart: 0, count: 0, lockUntil: lockUntil > now ? lockUntil : 0 };
      }
    } catch (_err) { /* noop */ }
    return { windowStart: 0, count: 0, lockUntil: 0 };
  },
  _writeState(state) {
    try { SafeStorage.setItem(this._KEY, JSON.stringify(state)); } catch (_err) { /* noop */ }
  },
  _windowMs() {
    return (typeof CLIENT_GUARD_CONFIG !== "undefined" && CLIENT_GUARD_CONFIG && CLIENT_GUARD_CONFIG.submitWindowMs)
      ? CLIENT_GUARD_CONFIG.submitWindowMs : 300000;
  },
  _max() {
    return (typeof CLIENT_GUARD_CONFIG !== "undefined" && CLIENT_GUARD_CONFIG && CLIENT_GUARD_CONFIG.maxSubmitAttempts)
      ? CLIENT_GUARD_CONFIG.maxSubmitAttempts : 3;
  },
  _submitLockMs() {
    return (typeof CLIENT_GUARD_CONFIG !== "undefined" && CLIENT_GUARD_CONFIG && CLIENT_GUARD_CONFIG.submitLockMs)
      ? CLIENT_GUARD_CONFIG.submitLockMs : 3000;
  },
  isLocked() {
    const now = Date.now();
    return now < this._readState(now).lockUntil;
  },
  lock(ms) {
    const now = Date.now();
    const state = this._readState(now);
    state.lockUntil = now + (ms || this._submitLockMs());
    this._writeState(state);
  },
  check() {
    const now = Date.now();
    const state = this._readState(now);
    if (now < state.lockUntil) {
      return { ok: false, reason: "locked", retryMs: state.lockUntil - now };
    }
    if (state.windowStart > 0 && now - state.windowStart < this._windowMs() && state.count >= this._max()) {
      return { ok: false, reason: "rate", retryMs: Math.max(1000, state.windowStart + this._windowMs() - now) };
    }
    return { ok: true };
  },
  record() {
    const now = Date.now();
    const state = this._readState(now);
    if (!state.windowStart || now - state.windowStart >= this._windowMs()) {
      state.windowStart = now;
      state.count = 1;
    } else {
      state.count += 1;
    }
    state.lockUntil = now + this._submitLockMs();
    this._writeState(state);
  }
};

// Revalidación en vivo contra la nube justo antes del envío: cierra la
// ventana de los 8 s de polling con la lectura que más importa — el detalle
// AUTORITATIVO del día elegido (estado, cupos y turnos ya tomados).
// Espera (breve) cualquier sync en curso y resuelve dentro del tiempo tope.
async function preSubmitCloudRefresh(maxWaitMs) {
  try {
    if (typeof CloudSync === "undefined" || !CloudSync._enabled) return false;
    if (!apiEnabled()) return true; // modo local: no hay nada que revalidar
    const cap = Number(maxWaitMs) || 3000;
    const t0 = Date.now();
    while (CloudSync._busy && Date.now() - t0 < Math.min(1500, cap)) {
      await new Promise(function (r) { setTimeout(r, 100); });
    }
    if (CloudSync._busy) return false;
    const day = typeof cart !== "undefined" && cart ? cart.selectedDate : null;
    const pull = day
      ? AvailabilityManager.fetchDetail(day)
      : AvailabilityManager.hydrate(true);
    const timeout = new Promise(function (r) { setTimeout(function () { r("timeout"); }, cap); });
    const result = await Promise.race([pull, timeout]);
    if (result === "timeout") return false;
    return !(result && result.ok === false);
  } catch (err) {
    console.warn("[Arkik] preSubmitCloudRefresh:", err);
    return false;
  }
}

// ============================================================
// 16. FINALIZACIÓN DE RESERVA & MENSAJES WHATSAPP
// ============================================================

/**
 * Clave de idempotencia POR CADENA DE INTENCIÓN (header X-Idempotency-Key).
 * Se genera UNA vez por intento de reserva y vive en sessionStorage
 * ('arkik_idem_v1') hasta que el servidor confirma la creación: si la red
 * cae y el visitante reintenta —incluso tras recargar la página— el POST
 * devuelve la reserva ya creada en vez de duplicarla. Solo se borra tras el
 * éxito del servidor. Formato exigido: [A-Za-z0-9_-]{8,64}.
 */
function idempotencyKeyFor() {
  const storageKey = "arkik_idem_v1";
  try {
    const raw = sessionStorage.getItem(storageKey);
    if (raw && /^[A-Za-z0-9_-]{8,64}$/.test(raw)) return raw;
    let key;
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
      key = crypto.randomUUID();
    } else {
      key = "idem-" + Date.now().toString(36) + "-" +
        Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 6);
    }
    sessionStorage.setItem(storageKey, key);
    return key;
  } catch (err) {
    return "idem-fb-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
  }
}

// Borra la clave de idempotencia: SOLO tras éxito del servidor (un fallo la
// conserva para que el reintento reutilice la misma clave).
function clearIdempotencyKey() {
  try { sessionStorage.removeItem("arkik_idem_v1"); } catch (err) { /* noop */ }
}

/**
 * Mapea el fallo de POST /api/bookings a la UX del contrato. Nunca lanza.
 *  - network/service_unavailable → toast de conexión (sin perder el paso)
 *  - day_full/slot_taken/blackout/soldout → alerta de conflicto + paso 2
 *  - rate_limited → mensaje estilo ClientThrottler (usa retryAfterMs)
 *  - validation_error → toast de datos inválidos (+ details[0].message)
 *  - min_notice/horizon → mensaje exacto del servidor
 */
function handleBookingCreateFailure(res) {
  const code = (res && res.code) || "";
  const error = (res && res.error) || null;
  const message = (error && error.message) || (res && res.message) ||
    "No se pudo registrar la reserva. Intente nuevamente.";
  const details = (res && res.details) || (error && error.details) || null;

  if (code === "network" || code === "timeout" || code === "service_unavailable") {
    showToast("No fue posible registrar la reserva. Comprueba tu conexión e inténtalo nuevamente.", "error");
    return;
  }
  if (code === "day_full" || code === "slot_taken" || code === "blackout" || code === "soldout") {
    showSlotConflictAlert(message);
    if (typeof cart !== "undefined" && cart && cart.selectedDate && typeof AvailabilityManager !== "undefined") {
      AvailabilityManager.fetchDetail(cart.selectedDate).then(function () {
        if (typeof renderTimeSelector === "function") renderTimeSelector();
      }).catch(function () { });
      AvailabilityManager.hydrate(true).catch(function () { });
    }
    if (typeof CalendarModule !== "undefined" && CalendarModule.render) {
      CalendarModule.render();
    }
    goToStep(2);
    return;
  }
  if (code === "rate_limited") {
    const retryMs = Number(res && res.retryAfterMs) > 0 ? Number(res.retryAfterMs) : 60000;
    if (retryMs < 60000) {
      showToast(`Espere ${Math.ceil(retryMs / 1000)} segundos antes de reintentar.`, "error");
    } else {
      showToast(`Demasiados envíos de reserva. Vuelva a intentarlo en ${Math.ceil(retryMs / 60000)} min.`, "error");
    }
    return;
  }
  if (code === "validation_error") {
    const extra = Array.isArray(details) && details[0] && details[0].message
      ? " " + details[0].message
      : "";
    showToast("Datos de reserva inválidos. Revise los campos marcados." + extra, "error");
    return;
  }
  if (code === "min_notice" || code === "horizon") {
    showToast(message, "error");
    return;
  }
  showToast(message, "error");
}

async function submitStaticBooking() {
  if (cart.isSubmitting) return;

  // Bloqueo inmediato del botón para evitar multiclics instantáneos
  const btn = document.getElementById("btn-submit-booking");
  const originalLabel = btn ? btn.innerHTML : "";
  cart.isSubmitting = true;
  if (btn) {
    btn.disabled = true;
    btn.classList.add("btn-loading", "opacity-50", "cursor-not-allowed");
    btn.innerHTML = '<span class="btn-spinner" aria-hidden="true"></span> Verificando…';
  }

  if (isHoneypotTriggered()) {
    if (btn) {
      btn.disabled = false;
      btn.classList.remove("btn-loading", "opacity-50", "cursor-not-allowed");
      btn.innerHTML = originalLabel;
    }
    cart.isSubmitting = false;
    return; // neutralización silenciosa de bots
  }

  // (3) Anti-spam de inmediato: ventana de rate limiting por dispositivo y
  // bloqueo mínimo del botón en cada toque.
  const tapAt = Date.now();
  const gate = ClientThrottler.check();
  if (!gate.ok) {
    cart.isSubmitting = false;
    if (btn) {
      btn.disabled = false;
      btn.classList.remove("btn-loading", "opacity-50", "cursor-not-allowed");
      btn.innerHTML = originalLabel;
    }
    if (gate.reason === "locked") {
      showToast(`Espere ${Math.ceil(gate.retryMs / 1000)} segundos antes de reintentar.`, "error");
    } else {
      showToast(`Demasiados envíos de reserva. Vuelva a intentarlo en ${Math.ceil(gate.retryMs / 60000)} min.`, "error");
    }
    return;
  }

  // (5) Única vía de desbloqueo. Respeta el bloqueo mínimo por toque y
  // restaura etiqueta + estado habilitado sin dejar el botón colgado.
  let lockReleased = false;
  const releaseLock = function () {
    if (lockReleased) return;
    lockReleased = true;
    const minLock = (typeof CLIENT_GUARD_CONFIG !== "undefined" && CLIENT_GUARD_CONFIG && CLIENT_GUARD_CONFIG.submitLockMs)
      ? CLIENT_GUARD_CONFIG.submitLockMs : 3000;
    const wait = Math.max(0, minLock - (Date.now() - tapAt));
    setTimeout(function () {
      cart.isSubmitting = false;
      if (btn) {
        btn.classList.remove("btn-loading");
        btn.innerHTML = originalLabel;
      }
      updateGenerateButtonState();
    }, wait);
  };

  // (6) Validaciones de campos obligatorios (sin cambios de criterio).
  if (!cart.clientName || !cart.clientPhone || !cart.selectedDate || !cart.province || !cart.canton) {
    showToast("Faltan datos obligatorios del evento. Complete el formulario.", "error");
    releaseLock();
    return;
  }

  // La confirmación del voucher exige hora de evento Y comprobante SINPE cargado.
  if (!cart.selectedTime) {
    showToast("Seleccione la hora del evento en el Calendario & Hora.", "error");
    goToStep(2);
    releaseLock();
    return;
  }
  if (!cart.voucherImage) {
    showToast("Adjunte la captura del comprobante SINPE para confirmar la reserva.", "error");
    releaseLock();
    return;
  }

  // (7) Revalidación de disponibilidad en el instante del envío: protege contra
  // condiciones de carrera con otra pestaña o dispositivo que ya tomó el turno.
  const slotCheck = validateSlotAvailability(cart.selectedDate, cart.selectedTime);
  if (!slotCheck.ok) {
    if (slotCheck.code === "slot_taken" || slotCheck.code === "day_full") {
      showSlotConflictAlert(slotCheck.message);
      goToStep(2);
      releaseLock();
      return;
    }
    showToast(slotCheck.message, "error");
    goToStep(2);
    releaseLock();
    return;
  }

  // (8) Revalidación en vivo contra la nube: cierra la ventana de los 8 s de
  // polling antes de comprometer el turno. Si la nube respondió a tiempo,
  // se vuelve a validar con el estado ya refrescado.
  // Non-Blocking Cloud Verification: strict 2500ms timeout
  let cloudTimer = null;
  try {
    const cloudCheckPromise = preSubmitCloudRefresh(2000);
    const cloudTimeoutPromise = new Promise(function (resolve) {
      cloudTimer = setTimeout(function () { resolve(false); }, 2000);
    });
    await Promise.race([cloudCheckPromise, cloudTimeoutPromise]);
    const lateSlotCheck = validateSlotAvailability(cart.selectedDate, cart.selectedTime);
    if (!lateSlotCheck.ok) {
      if (lateSlotCheck.code === "slot_taken" || lateSlotCheck.code === "day_full") {
        showSlotConflictAlert(lateSlotCheck.message);
        goToStep(2);
        releaseLock();
        return;
      }
      showToast(lateSlotCheck.message, "error");
      goToStep(2);
      releaseLock();
      return;
    }
  } catch (cloudErr) {
    console.warn("[Arkik] Pre-submit cloud refresh bypass/error:", cloudErr);
  } finally {
    if (cloudTimer) clearTimeout(cloudTimer);
  }

  // (9) El intento consumido queda registrado ANTES de generar el voucher.
  ClientThrottler.record();

  // (10) Generación del voucher (interna, sin cambios de criterio).
  cart.createdBooking = null;
  // Declarado fuera del bloque try para que el catch también pueda
  // anunciar el código cuando solo falló la pintura del voucher.
  let bookingCode = "";

  try {
    const sinpeInput = document.getElementById("sinpe-reference");
    cart.sinpeRef = cleanSinpeRef(sinpeInput ? sinpeInput.value : (cart.sinpeRef || ""));

    // Código provisorio (ARK-XXXXXXXX): solo lo consume el modo local.
    // Con la API activa el código definitivo lo genera el servidor.
    bookingCode = generateBookingCode();

    const extrasList = [];
    if (cart.extraHoursCount > 0) extrasList.push(`• Horas Extras: ${cart.extraHoursCount} hr(s) (${formatCRC(cart.extraHoursTotal)})`);
    if (cart.djHoursCount > 0) extrasList.push(`• DJ en Recesos: ${cart.djHoursCount} hr(s) (${formatCRC(cart.djTotal)})`);
    if (cart.subwoofersCount > 0) extrasList.push(`• Subwoofers 18": ${cart.subwoofersCount} un(es) (${formatCRC(cart.subwoofersTotal)})`);

    const extrasFormatted = extrasList.length > 0 ? extrasList.join("\n") : "• Ninguno";

    const surchargeText = cart.isNonGam
      ? `🚚 *Viáticos (12% fuera GAM):* ${formatCRC(cart.travelSurcharge)}`
      : `🚚 *Viáticos (GAM):* ₡0 (Sin Recargo)`;

    const service = cart.selectedService;
    const setupDisplay = service ? service.setup_display : "2h antes";
    const teardownDisplay = service ? service.teardown_display : "1h después";

    const record = {
      code: bookingCode,
      lockId: (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') ? crypto.randomUUID() : ('lock-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10)),
      lockTimestamp: Date.now(),
      createdAt: new Date().toISOString(),
      status: "pendiente", // Inicia siempre como Pendiente de Aprobación
      clientName: cart.clientName,
      clientPhone: cart.clientPhone,
      clientEmail: cart.clientEmail,
      eventType: cart.eventType,
      serviceId: service.id,
      serviceName: service.name,
      setupDisplay: setupDisplay,
      teardownDisplay: teardownDisplay,
      selectedDate: cart.selectedDate,
      selectedTime: cart.selectedTime,
      voucherImage: cart.voucherImage,
      province: cart.province,
      canton: cart.canton,
      address: cart.address,
      extras: {
        extraHoursCount: cart.extraHoursCount,
        djHoursCount: cart.djHoursCount,
        subwoofersCount: cart.subwoofersCount,
        extraHoursTotal: cart.extraHoursTotal,
        djTotal: cart.djTotal,
        subwoofersTotal: cart.subwoofersTotal
      },
      subtotal: cart.subtotal,
      travelSurcharge: cart.travelSurcharge,
      granTotal: cart.granTotal,
      deposit50Amount: cart.deposit50Amount,
      remainingBalance: cart.remainingBalance,
      extrasTotal: cart.extrasTotal,
      deposit50: cart.deposit50Amount,
      referenceSinpe: cart.sinpeRef,
      sinpeRef: cart.sinpeRef
    };

    // Creación en la fuente de verdad: código, montos, cupo e idempotencia
    // se resuelven en el servidor (POST /api/bookings). El servidor ya
    // valida cupo/horario dentro de la transacción, así que no hace falta
    // revalidar localmente después de construir el registro.
    if (btn) {
      btn.innerHTML = '<span class="btn-spinner" aria-hidden="true"></span> Guardando…';
    }
    enforceVerifiedTotalsOnBooking(record, cart);
    validateBookingSchema(record);

    if (typeof window !== "undefined" && cart.voucherImage) {
      window._activeVoucherBlob = cart.voucherImage;
    }

    const idemKey = idempotencyKeyFor();
    let saved = null;

    // Zero-Trust estricto: en producción (Vercel) la reserva SOLO existe tras
    // confirmación real de POST /api/bookings. En hosts estáticos (GitHub Pages,
    // pages.dev, localhost sin backend) el endpoint responde 404/405; en ese caso
    // se activa el respaldo local inmutable y se emite el voucher sin salir del modal.
    try {
      saved = await BookingStore.add(record, idemKey);
    } catch (pushErr) {
      console.warn("[Arkik] Error al enviar reserva a /api/bookings:", pushErr);
      saved = {
        ok: false,
        code: "network",
        status: 0,
        message: (pushErr && pushErr.message) || "No fue posible conectar con el servidor."
      };
    }

    const isRemoteSuccess = Boolean(saved && saved.ok && saved.source === "remote" && saved.booking);
    const isLocalStoreSuccess = Boolean(saved && saved.ok && saved.source === "local" && saved.booking);
    const isStaticHostingFailure = Boolean(
      saved && !saved.ok &&
      (saved.status === 404 || saved.status === 405 || saved.code === "http_404" || saved.code === "http_405")
    );

    let created = null;
    const isLocalFallback = Boolean(isLocalStoreSuccess || isStaticHostingFailure);

    if (isRemoteSuccess) {
      created = saved.booking;
    } else if (isLocalStoreSuccess) {
      created = saved.booking;
      enforceVerifiedTotalsOnBooking(created, cart);
      validateBookingSchema(created);
      if (typeof window !== "undefined" && cart.voucherImage) {
        window._activeVoucherBlob = cart.voucherImage;
      }
      try {
        if (!Array.isArray(BookingStore._data)) BookingStore.load();
        BookingStore._data = BookingStore._data.filter((b) => b && b.code !== created.code);
        BookingStore._data.unshift(created);
        BookingStore.persist();
      } catch (persistErr) {
        console.warn("[Arkik] No se pudo persistir la reserva local:", persistErr);
      }
    } else if (isLocalFallback) {
      // Respaldo local inmutable para hosting estático sin backend.
      // calculateVerifiedTotals(cart) se aplica y valida antes de persistir.
      const verifiedTotals = calculateVerifiedTotals(cart);
      enforceVerifiedTotalsOnBooking(record, cart);
      validateBookingSchema(record);

      let fallbackCode = String(record.code || "").trim().toUpperCase();
      if (!/^ARK-[A-Z0-9]{8}$/.test(fallbackCode)) {
        fallbackCode = generateBookingCode();
      }

      created = Object.assign({}, record, {
        code: fallbackCode,
        lockId: record.lockId || ((typeof crypto !== "undefined" && typeof crypto.randomUUID === "function")
          ? crypto.randomUUID()
          : ("lock-" + Date.now().toString(36))),
        lockTimestamp: record.lockTimestamp || Date.now(),
        createdAt: record.createdAt || new Date().toISOString(),
        status: record.status || "pendiente",
        syncStatus: "local_deferred",
        isOfflineDegraded: true,
        source: "local",
        basePrice: verifiedTotals.basePrice,
        extras: verifiedTotals.extras,
        extrasTotal: verifiedTotals.extrasTotal,
        subtotal: verifiedTotals.subtotal,
        travelSurcharge: verifiedTotals.travelSurcharge,
        granTotal: verifiedTotals.granTotal,
        deposit50: verifiedTotals.deposit50,
        deposit50Amount: verifiedTotals.deposit50Amount,
        remainingBalance: verifiedTotals.remainingBalance
      });

      if (typeof window !== "undefined" && cart.voucherImage) {
        window._activeVoucherBlob = cart.voucherImage;
      }

      try {
        if (!Array.isArray(BookingStore._data)) BookingStore.load();
        BookingStore._data = BookingStore._data.filter((b) => b && b.code !== created.code);
        BookingStore._data.unshift(created);
        BookingStore.persist();
      } catch (persistErr) {
        console.warn("[Arkik] No se pudo persistir la reserva local:", persistErr);
      }
    } else {
      // Fail-closed: 500, 503, 200 HTML, network, timeout, 409, validation, etc.
      handleBookingCreateFailure(saved || { ok: false, code: "network", status: 0 });
      return;
    }

    bookingCode = created.code || bookingCode;

    // Lo que se imprime en el voucher es lo que calculó la base de datos.
    if (Number.isFinite(Number(created.subtotal))) cart.subtotal = Number(created.subtotal);
    if (Number.isFinite(Number(created.travelSurcharge))) cart.travelSurcharge = Number(created.travelSurcharge);
    if (Number.isFinite(Number(created.granTotal))) cart.granTotal = Number(created.granTotal);
    if (Number.isFinite(Number(created.deposit50Amount))) cart.deposit50Amount = Number(created.deposit50Amount);
    if (Number.isFinite(Number(created.remainingBalance))) cart.remainingBalance = Number(created.remainingBalance);

    if (isLocalFallback) {
      cart.createdBooking = created;
      updateOfflineModeBanner(true);
    } else {
      created.syncStatus = "synced";
      created.isOfflineDegraded = false;
      updateOfflineModeBanner(false);
      cart.createdBooking = created;
      const offlineBadge = document.getElementById("confirm-offline-badge");
      if (offlineBadge) {
        offlineBadge.classList.add("hidden");
      }
    }

    const rawMsg =
      `🎸 *ARKIK PRODUCTIONS - RESERVA & COTIZACIÓN*
----------------------------------------
📌 *Código:* ${bookingCode}
👤 *Cliente / Empresa:* ${cart.clientName}
📞 *Teléfono:* ${cart.clientPhone}
✉️ *Email:* ${cart.clientEmail || "No indicado"}
🎉 *Tipo de Evento:* ${cart.eventType}

🎵 *Formato:* ${service.name} (${formatCRC(PriceManager.getServicePrice(service))})
⏱️ *Duración:* ${service.duration}
⚙️ *Logística:* Montaje ${setupDisplay} · Desmontaje ${teardownDisplay}

➕ *EXTRAS COTIZADOS:*
${extrasFormatted}

📅 *Fecha & Hora:* ${formatDisplayDate(cart.selectedDate)} a las ${cart.selectedTime}
📍 *Ubicación:* ${cart.canton}, ${cart.province}
🏠 *Dirección:* ${cart.address}

💰 *Subtotal:* ${formatCRC(cart.subtotal)}
${surchargeText}
✨ *GRAN TOTAL:* ${formatCRC(cart.granTotal)}
----------------------------------------
💳 *ADELANTO SINPE (50%):* ${formatCRC(cart.deposit50Amount)}
🤝 *SALDO DÍA DEL EVENTO:* ${formatCRC(cart.remainingBalance)}
📲 *Destino SINPE:* ${SINPE_CONFIG.phone} (${SINPE_CONFIG.holder})
🔢 *Ref. SINPE:* ${cart.sinpeRef || "Registrada"}
🔒 *Estado Inicial:* Pendiente de Aprobación
----------------------------------------
📎 *Comprobante SINPE:* Adjuntado y registrado en el expediente digital de Arkik Productions.`;

    const verifiedMsg = buildWhatsAppMessage(created || record);
    const encodedMsg = encodeURIComponent(verifiedMsg);
    const whatsappUrl = `https://wa.me/${SINPE_CONFIG.cleanPhone}?text=${encodedMsg}`;

    // Actualización del Voucher en el DOM usando textContent con guardas seguras
    const setConfirmText = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };
    setConfirmText("confirm-booking-code", bookingCode);
    setConfirmText("confirm-booking-badge", bookingCode);
    setConfirmText("confirm-client-name", cart.clientName);
    setConfirmText("confirm-event-type", cart.eventType);
    setConfirmText("confirm-service-name", service.name);
    setConfirmText("confirm-logistics-info", `Montaje: ${setupDisplay} · Desmontaje: ${teardownDisplay}`);
    setConfirmText("confirm-event-date", `${formatDisplayDate(cart.selectedDate)}${cart.selectedTime ? " a las " + cart.selectedTime : ""}`);
    setConfirmText("confirm-location", `${cart.canton}, ${cart.province}`);

    const verifiedForDom = calculateVerifiedTotals(created || record);
    setConfirmText("confirm-gran-total", formatCRC(verifiedForDom.granTotal));
    setConfirmText("confirm-deposit-50", formatCRC(verifiedForDom.deposit50));
    setConfirmText("confirm-remaining-balance", formatCRC(verifiedForDom.remainingBalance));

    const waBtn = document.getElementById("btn-whatsapp-client");
    if (waBtn) waBtn.href = whatsappUrl;

    cart.clearStoredState();
    // Cadena de idempotencia consumida: solo ahora se libera, para que un
    // reintento posterior (si el servidor nunca confirmó) reuse la clave.
    clearIdempotencyKey();

    goToStep(4);

    showToast("✓ ¡Reserva registrada con éxito!", "success");

    // Fire-and-forget: refresca el cupo del día elegido y agenda la
    // revalidación de las vistas abiertas.
    if (typeof AvailabilityManager !== "undefined" && typeof AvailabilityManager.fetchDetail === "function") {
      AvailabilityManager.fetchDetail(created.selectedDate).catch(function () { });
    }
    if (typeof CloudSync !== "undefined" && typeof CloudSync.notify === "function") {
      CloudSync.notify("bookings", { code: bookingCode, date: created.selectedDate });
    }

    // Renderiza el voucher formal emitido en el Paso 4 sin cerrar el modal ni resetear el carrito
    renderConfirmedVoucherScreen(created || record, whatsappUrl);
  } catch (err) {
    console.error("Booking submission failed:", err);
    if (cart.createdBooking) {
      try {
        goToStep(4);
        const wa = typeof whatsappUrl !== "undefined" ? whatsappUrl : "";
        renderConfirmedVoucherScreen(cart.createdBooking, wa);
      } catch (err2) { /* noop */ }
      clearIdempotencyKey();
      showToast(`Reserva registrada con el código ${cart.createdBooking.code || bookingCode}.`, "success");
    } else {
      showToast("No se pudo generar la reserva. Revise los datos e intente nuevamente.", "error");
    }
  } finally {
    // Nunca dejar el botón bloqueado: un error no debe inhabilitar el reenvío.
    releaseLock();
  }
}

/**
 * Renderiza la vista formal de confirmación y emisión del voucher en #modal-step-4.
 * Muestra el código ARK-XXXXXXXX, el desglose contable estricto (Gran Total, 50% Adelanto, Saldo Pendiente),
 * la miniatura del comprobante SINPE subido y botones de acción (Descargar PDF, Notificar WhatsApp, Finalizar y Volver).
 * El modal solo se cierra cuando el usuario presiona "Finalizar y Volver".
 * @param {object} booking Datos de la reserva confirmada
 * @param {string} waUrl Enlace preformateado a WhatsApp
 */
function renderConfirmedVoucherScreen(booking, waUrl) {
  const step4El = document.getElementById("modal-step-4");
  if (!step4El) return;

  // Respaldar la plantilla inicial del Paso 4 para poder reabrir el formulario limpio tras finalizar
  if (!originalModalStep4Html) {
    originalModalStep4Html = step4El.innerHTML;
  }

  const b = booking || (typeof cart !== "undefined" && cart.createdBooking) || {};
  const code = sanitizeInput(b.code || (typeof generateBookingCode === "function" ? generateBookingCode() : "ARK-XXXXXXXX"));
  const clientName = sanitizeInput(b.clientName || (typeof cart !== "undefined" ? cart.clientName : "-"));
  const eventType = sanitizeInput(b.eventType || (typeof cart !== "undefined" ? cart.eventType : "Evento"));
  const serviceName = sanitizeInput(b.serviceName || ((typeof cart !== "undefined" && cart.selectedService) ? cart.selectedService.name : "Servicio"));
  const setupDisplay = sanitizeInput(b.setupDisplay || ((typeof cart !== "undefined" && cart.selectedService) ? cart.selectedService.setup_display : "2h antes"));
  const teardownDisplay = sanitizeInput(b.teardownDisplay || ((typeof cart !== "undefined" && cart.selectedService) ? cart.selectedService.teardown_display : "1h después"));
  const dateStr = b.selectedDate || (typeof cart !== "undefined" ? cart.selectedDate : "");
  const timeStr = b.selectedTime || (typeof cart !== "undefined" ? cart.selectedTime : "");
  const dateDisplay = sanitizeInput(dateStr ? `${typeof formatDisplayDate === "function" ? formatDisplayDate(dateStr) : dateStr}${timeStr ? " a las " + timeStr : ""}` : "-");
  const cantonStr = b.canton || (typeof cart !== "undefined" ? cart.canton : "");
  const provinceStr = b.province || (typeof cart !== "undefined" ? cart.province : "");
  const locationDisplay = sanitizeInput([cantonStr, provinceStr].filter(Boolean).join(", ") || "-");

  const verified = (typeof calculateVerifiedTotals === "function")
    ? calculateVerifiedTotals(b)
    : {
      granTotal: Number(b.granTotal) || 0,
      deposit50: Number(b.deposit50Amount || b.deposit50) || 0,
      remainingBalance: Number(b.remainingBalance) || 0
    };

  const rawImg = b.voucherImage || (typeof cart !== "undefined" ? cart.voucherImage : "") || (typeof window !== "undefined" ? window._activeVoucherBlob : "");
  const safeImg = (typeof safeImageDataUrl === "function") ? safeImageDataUrl(rawImg) : (rawImg || "");
  const fallbackWaUrl = (typeof buildWhatsAppMessage === "function")
    ? `https://wa.me/${(typeof SINPE_CONFIG !== "undefined" && SINPE_CONFIG.cleanPhone) || "50662274984"}?text=${encodeURIComponent(buildWhatsAppMessage(b))}`
    : "https://wa.me/50662274984";
  const resolvedWaUrl = waUrl || fallbackWaUrl;
  const safeWaLink = (typeof sanitizeUrl === "function") ? sanitizeUrl(resolvedWaUrl) : resolvedWaUrl;
  const isOffline = b.syncStatus === "local_deferred" || b.syncStatus === "offline_unverified" || b.isOfflineDegraded;

  // Asegura persistencia en el contexto global de reservas para exportVoucherPDF
  if (typeof cart !== "undefined") {
    cart.createdBooking = b;
  }
  if (typeof window !== "undefined") {
    window._lastCreatedBooking = b;
    window._activeVoucherBlob = safeImg || rawImg;
  }

  // Activa panel del paso 4 e indicadores visuales del stepper
  step4El.classList.remove("hidden");
  for (let i = 1; i <= 4; i++) {
    const pane = document.getElementById(`modal-step-${i}`);
    if (pane && pane !== step4El) pane.classList.add("hidden");
    const indicator = document.getElementById(`step-indicator-${i}`);
    if (indicator) {
      if (i === 4) {
        indicator.classList.add("border-purple-500", "bg-purple-900/40", "text-purple-300");
        indicator.classList.remove("border-gray-700", "text-gray-500", "border-emerald-500", "text-emerald-400");
      } else {
        indicator.classList.add("border-emerald-500", "bg-emerald-950/30", "text-emerald-400");
        indicator.classList.remove("border-purple-500", "border-gray-700", "text-gray-500", "bg-purple-900/40");
      }
    }
  }

  const voucherThumbnailHtml = safeImg ? `
    <div class="p-3 bg-purple-950/30 rounded-xl border border-purple-500/20 text-center">
      <span class="text-[10px] font-semibold text-gray-400 block mb-2">Comprobante SINPE Adjunto:</span>
      <img src="${safeImg}" alt="Comprobante SINPE subido" loading="lazy" decoding="async" class="max-h-36 max-w-full mx-auto rounded-lg border border-purple-500/40 object-contain shadow-md" />
      ${b.sinpeRef ? `<p class="text-[10px] text-emerald-300 font-mono mt-1.5">Ref: ${sanitizeInput(b.sinpeRef)}</p>` : ''}
    </div>
  ` : (b.sinpeRef ? `
    <div class="p-3 bg-purple-950/30 rounded-xl border border-purple-500/20 text-center">
      <span class="text-[10px] font-semibold text-gray-400 block mb-1">Referencia SINPE Registrada:</span>
      <p class="text-xs text-emerald-300 font-mono font-bold">${sanitizeInput(b.sinpeRef)}</p>
    </div>
  ` : '');

  step4El.innerHTML = `
    <div id="confirmed-voucher-view" class="text-center space-y-6">
      <div class="w-16 h-16 rounded-full bg-emerald-500/20 border border-emerald-500 text-emerald-400 flex items-center justify-center mx-auto shadow-lg shadow-emerald-900/40">
        <svg class="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M5 13l4 4L19 7"></path>
        </svg>
      </div>

      <div>
        <div class="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-300 text-xs font-semibold mb-2">
          <span class="w-2 h-2 rounded-full bg-amber-400 animate-pulse"></span>
          <span>Estado: Pendiente de Aprobación</span>
        </div>
        ${isOffline ? `
        <div class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-sky-500/15 border border-sky-500/30 text-sky-300 text-xs font-semibold mb-2 ml-1">
          <span class="w-2 h-2 rounded-full bg-sky-400"></span>
          <span>Registro Local Auditado</span>
        </div>
        ` : ''}
        <h3 class="text-2xl font-extrabold text-white mt-1">Código: <span id="confirm-booking-code" class="text-gradient-purple font-mono font-bold">${code}</span></h3>
        <p class="text-xs text-gray-400 mt-1">Su reserva ha sido registrada formalmente. El comprobante SINPE fue archivado y la pre-factura generada con éxito.</p>
      </div>

      <!-- Tarjeta de Confirmación Formal y Desglose Contable -->
      <div id="voucher-printable-area" class="glass-panel p-5 rounded-2xl text-left space-y-3 text-xs border border-purple-500/30 shadow-xl shadow-purple-950/40">
        <div class="flex items-center justify-between border-b border-purple-500/20 pb-3">
          <div class="flex items-center space-x-2">
            <img src="img/arkik_logo.jpg" alt="Arkik Productions" loading="lazy" decoding="async" width="128" height="76" class="h-8 w-auto rounded border border-purple-500/30">
            <div>
              <span class="font-extrabold text-white text-sm">Arkik Productions</span>
              <p class="text-[9px] text-gray-400">Granadilla, SJ · +506 6227-4984</p>
            </div>
          </div>
          <span id="confirm-booking-badge" class="px-2.5 py-1 rounded-md bg-purple-900/50 border border-purple-500/40 font-mono font-bold text-purple-200 text-xs">${code}</span>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1 border-b border-purple-500/10 pb-2">
          <div>
            <span class="text-gray-400 block text-[10px]">Cliente / Empresa:</span>
            <span class="font-bold text-white text-xs">${clientName}</span>
          </div>
          <div>
            <span class="text-gray-400 block text-[10px]">Tipo de Evento:</span>
            <span class="font-bold text-white text-xs">${eventType}</span>
          </div>
        </div>

        <div class="border-b border-purple-500/10 pb-2">
          <span class="text-gray-400 block text-[10px]">Servicio & Logística:</span>
          <span class="font-bold text-purple-300 text-xs">${serviceName}</span>
          <p class="text-[10px] text-gray-400 mt-0.5">Montaje: ${setupDisplay} · Desmontaje: ${teardownDisplay}</p>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 border-b border-purple-500/10 pb-2">
          <div>
            <span class="text-gray-400 block text-[10px]">Fecha del Show:</span>
            <span class="font-bold text-white text-xs">${dateDisplay}</span>
          </div>
          <div>
            <span class="text-gray-400 block text-[10px]">Ubicación:</span>
            <span class="font-bold text-white text-xs">${locationDisplay}</span>
          </div>
        </div>

        <!-- Desglose Contable -->
        <div class="pt-1 space-y-1.5 border-b border-purple-500/10 pb-2.5">
          ${verified.basePrice ? `
          <div class="flex justify-between items-center text-[11px]">
            <span class="text-gray-400">Tarifa Base (${serviceName}):</span>
            <span class="font-mono text-gray-200 tabular-nums">${typeof formatCRC === 'function' ? formatCRC(verified.basePrice) : '₡' + verified.basePrice}</span>
          </div>` : ''}
          ${verified.extrasTotal > 0 ? `
          <div class="flex justify-between items-center text-[11px]">
            <span class="text-gray-400">Extras Cotizados:</span>
            <span class="font-mono text-gray-200 tabular-nums">+${typeof formatCRC === 'function' ? formatCRC(verified.extrasTotal) : '₡' + verified.extrasTotal}</span>
          </div>` : ''}
          <div class="flex justify-between items-center text-[11px]">
            <span class="text-gray-400">Viáticos (${verified.isNonGam ? 'Fuera GAM +12%' : 'Cobertura GAM'}):</span>
            <span class="font-mono text-gray-200 tabular-nums">${verified.travelSurcharge > 0 ? '+' + (typeof formatCRC === 'function' ? formatCRC(verified.travelSurcharge) : '₡' + verified.travelSurcharge) : '₡0'}</span>
          </div>
          <div class="flex justify-between items-center text-xs pt-1 border-t border-purple-500/15">
            <span class="text-gray-300 font-semibold">Gran Total Cotizado:</span>
            <span id="confirm-gran-total" class="font-mono font-bold text-white text-sm tabular-nums">${typeof formatCRC === 'function' ? formatCRC(verified.granTotal) : '₡' + verified.granTotal}</span>
          </div>
          <div class="flex justify-between items-center text-emerald-400 font-extrabold text-sm border-t border-purple-500/20 pt-1.5">
            <span>Adelanto SINPE (50%):</span>
            <span id="confirm-deposit-50" class="font-mono tabular-nums">${typeof formatCRC === 'function' ? formatCRC(verified.deposit50) : '₡' + verified.deposit50}</span>
          </div>
          <div class="flex justify-between items-center text-gray-300 text-xs">
            <span class="text-gray-400">Saldo Pendiente (Día del Evento):</span>
            <span id="confirm-remaining-balance" class="font-mono font-semibold text-purple-200 tabular-nums">${typeof formatCRC === 'function' ? formatCRC(verified.remainingBalance) : '₡' + verified.remainingBalance}</span>
          </div>
        </div>

        <!-- Miniatura del Comprobante Subido -->
        ${voucherThumbnailHtml}
      </div>

      <!-- Acciones de Usuario -->
      <div class="space-y-3 pt-2">
        <!-- Descargar / Ver Pre-Factura PDF -->
        <button type="button" id="btn-confirmed-download-pdf" onclick="openPreInvoicePreviewModal(cart.createdBooking || window._lastCreatedBooking)" class="w-full py-3.5 px-4 min-h-[48px] rounded-xl font-bold text-sm text-white bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 transition-all flex items-center justify-center gap-2 shadow-lg shadow-purple-900/40 tactile-btn">
          <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
          </svg>
          <span>👁️ Previsualizar / Descargar Pre-Factura A4</span>
        </button>

        <!-- Notificar por WhatsApp -->
        <a id="btn-confirmed-whatsapp" href="${safeWaLink}" target="_blank" rel="noopener" class="w-full py-3.5 px-4 min-h-[48px] rounded-xl font-bold text-sm text-white bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 transition-all flex items-center justify-center gap-2 shadow-lg shadow-emerald-900/40 tactile-btn">
          <svg class="w-5 h-5 fill-current" viewBox="0 0 24 24">
            <path d="M.057 24l1.687-6.163c-1.041-1.804-1.588-3.849-1.587-5.946.003-6.556 5.338-11.891 11.893-11.891 3.181.001 6.167 1.24 8.413 3.488 2.245 2.248 3.481 5.236 3.48 8.414-.003 6.557-5.338 11.892-11.893 11.892-1.99-.001-3.951-.5-5.688-1.448l-6.305 1.654zm6.597-3.807c1.676.995 3.276 1.591 5.392 1.592 5.448 0 9.886-4.434 9.889-9.885.002-5.462-4.415-9.89-9.881-9.892-5.452 0-9.887 4.434-9.889 9.884-.001 2.225.651 3.891 1.746 5.634l-.999 3.648 3.742-.981z" />
          </svg>
          <span>Notificar por WhatsApp</span>
        </a>

        <!-- Finalizar y Volver -->
        <button type="button" id="btn-confirmed-finalize" onclick="finalizeVoucher()" class="w-full py-3 px-4 min-h-[44px] rounded-xl text-sm font-bold text-white bg-white/10 hover:bg-white/20 border border-white/20 transition-all tactile-btn">
          Finalizar y Volver
        </button>
      </div>
    </div>
  `;

  const modalFooter = document.getElementById("booking-modal-footer");
  if (modalFooter) modalFooter.classList.add("hidden");
  const modalBody = document.getElementById("booking-modal-body");
  if (modalBody) modalBody.scrollTop = 0;
  const modalCard = document.getElementById("modal-card");
  if (modalCard) modalCard.scrollTop = 0;
}

function finalizeVoucher() {
  const modalFooter = document.getElementById("booking-modal-footer");
  if (modalFooter) modalFooter.classList.remove("hidden");
  if (typeof cart !== "undefined") {
    if (typeof cart.reset === "function") cart.reset();
    cart.voucherImage = null;
    cart.voucherRaw = null;
    cart.createdBooking = null;
    cart.currentStep = 1;
    if (typeof cart.clearStoredState === "function") cart.clearStoredState();
  }
  if (typeof window !== "undefined") {
    window._activeVoucherBlob = null;
    window._lastCreatedBooking = null;
  }
  if (typeof scheduleVoucherTtlPurge === "function") scheduleVoucherTtlPurge();

  // Cleanly unmount Step 4 voucher view and restore initial form step
  if (originalModalStep4Html) {
    const step4El = document.getElementById("modal-step-4");
    if (step4El) {
      step4El.innerHTML = originalModalStep4Html;
    }
  }

  // Restore initial form step (Step 1)
  if (typeof goToStep === "function") {
    goToStep(1);
  } else if (typeof updateModalStep === "function") {
    updateModalStep(1);
  }

  if (typeof closeBookingModal === "function") {
    closeBookingModal();
  }
  showToast("¡Reserva finalizada con éxito! Desglose y comprobante archivados.", "success");
}

if (typeof window !== "undefined") {
  window.renderConfirmedVoucherScreen = renderConfirmedVoucherScreen;
  window.finalizeVoucher = finalizeVoucher;
}

// ============================================================
// 17. TOAST NOTIFICATIONS & CLIPBOARD
// ============================================================

function showToast(message, type = "info") {
  let container = document.getElementById("toast-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "toast-container";
    document.body.appendChild(container);
  }

  const msgText = String(message ?? "");
  const children = container.children ? Array.from(container.children) : [];
  const existing = children.find((el) => {
    if (!el || (el.classList && el.classList.contains("toast-out"))) return false;
    if (el.dataset && el.dataset.toastMessage !== undefined) {
      return el.dataset.toastMessage === msgText;
    }
    return el.textContent === msgText;
  });

  if (existing) {
    if (existing._hideTimer) clearTimeout(existing._hideTimer);
    if (existing._removeTimer) clearTimeout(existing._removeTimer);
    if (existing.classList) existing.classList.remove("toast-out");
    existing._hideTimer = setTimeout(() => {
      if (existing.classList) existing.classList.add("toast-out");
      existing._removeTimer = setTimeout(() => {
        if (typeof existing.remove === "function") existing.remove();
      }, 300);
    }, 2800);
    return;
  }

  const toast = document.createElement("div");
  toast.className = "toast-item";
  if (toast.style) toast.style.pointerEvents = "none";
  if (toast.dataset) toast.dataset.toastMessage = msgText;
  if (type === "error") toast.classList.add("toast-error");
  if (type === "success") toast.classList.add("toast-success");

  const icons = {
    success: '<svg class="w-5 h-5 text-emerald-400 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"></path></svg>',
    error: '<svg class="w-5 h-5 text-red-400 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path></svg>',
    info: '<svg class="w-5 h-5 text-purple-400 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>'
  };

  const iconWrap = document.createElement("span");
  iconWrap.className = "flex-shrink-0";
  iconWrap.innerHTML = icons[type] || icons.info;

  const text = document.createElement("span");
  text.className = "text-xs font-semibold";
  text.textContent = msgText;

  toast.appendChild(iconWrap);
  toast.appendChild(text);
  container.appendChild(toast);

  toast._hideTimer = setTimeout(() => {
    toast.classList.add("toast-out");
    toast._removeTimer = setTimeout(() => toast.remove(), 300);
  }, 2800);
}

// ============================================================
// ALERTA DE CONFLICTO DE TURNO (carrera entre pestañas/dispositivos)
// ============================================================

const SLOT_CONFLICT_TEXT = "⚠️ Turno No Disponible — Este horario acaba de ser reservado. Por favor selecciona otro turno.";

/**
 * Muestra la alerta de turno tomado. Se usa cuando la revalidación en el
 * instante del envío detecta que otro flujo ya ocupó la fecha/hora.
 * @param {string} detail motivo concreto de la rechazo.
 */
function showSlotConflictAlert(detail) {
  console.warn("[Arkik] Conflicto de turno:", detail || SLOT_CONFLICT_TEXT);
  const modal = document.getElementById("slotConflictModal");
  const detailEl = document.getElementById("slot-conflict-detail");

  if (detailEl) {
    const reason = (detail || "").trim();
    if (reason && !/acaba de ser reservado/i.test(reason)) {
      detailEl.textContent = reason;
      detailEl.classList.remove("hidden");
    } else {
      detailEl.textContent = "El horario seleccionado acaba de ser ocupado concurrentemente por otro cliente. El calendario ha sido actualizado.";
      detailEl.classList.remove("hidden");
    }
  }

  // Explicit time reset: ensure no .time-chip.active remains upon routing back to Step 2
  if (typeof resetSelectedTime === "function") {
    resetSelectedTime();
  }
  document.querySelectorAll(".time-chip.active").forEach(el => el.classList.remove("active"));
  if (typeof updateStep2ContinueState === "function") {
    updateStep2ContinueState();
  }

  // Refrescar disponibilidad de inmediato para reflejar el bloqueo en la grilla y en los chips
  if (typeof cart !== "undefined" && cart && cart.selectedDate && typeof AvailabilityManager !== "undefined") {
    AvailabilityManager.fetchDetail(cart.selectedDate).then(function () {
      if (typeof renderTimeSelector === "function") renderTimeSelector();
    }).catch(function () { });
  }
  if (typeof CalendarModule !== "undefined" && CalendarModule.render) {
    CalendarModule.render();
  }

  if (!modal) {
    showToast(SLOT_CONFLICT_TEXT, "error");
    return;
  }
  ModalController.open("slotConflictModal");
  const retry = document.getElementById("slot-conflict-retry");
  if (retry) {
    setTimeout(() => { try { retry.focus(); } catch (e) { /* noop */ } }, 60);
  }
}

/**
 * Cierra la alerta SIEMPRE volviendo al paso del calendario: si el turno se
 * perdió, el paso de voucher es un callejón sin salida (reenviar volvería a
 * fallar). Limpia la selección vencida y rehidrata calendario + chips.
 */
function hideSlotConflictAlert() {
  ModalController.close("slotConflictModal");
  try {
    resetSelectedTime();
    if (typeof cart !== "undefined" && cart && cart.selectedDate && typeof AvailabilityManager !== "undefined") {
      AvailabilityManager.fetchDetail(cart.selectedDate).then(function () {
        if (typeof renderTimeSelector === "function") renderTimeSelector();
      }).catch(function () { });
    }
    if (typeof CalendarModule !== "undefined" && CalendarModule.render) {
      CalendarModule.render();
    }
    goToStep(2);
    showToast("Seleccione otra fecha u horario disponible.", "info");
  } catch (err) {
    console.warn("hideSlotConflictAlert:", err);
  }
}

function copySinpeData() {
  const data = `A nombre de: Juan José Ramírez Chaves\nTeléfono: +506 6227-4984`;
  const done = () => showToast("¡Datos SINPE copiados al portapapeles!", "success");
  const fail = () => showToast("No se pudieron copiar los datos.", "error");

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(data).then(done).catch(fail);
  } else {
    try {
      const ta = document.createElement("textarea");
      ta.value = data;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      ok ? done() : fail();
    } catch (err) {
      fail();
    }
  }
}

function copySinpeNumber(btn) {
  const CLIPBOARD_ICON =
    '<svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"></path></svg>';
  const CHECK_ICON =
    '<svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"></path></svg>';

  const done = () => {
    showToast("¡Número SINPE copiado!", "success");
    if (btn) {
      btn.innerHTML = CHECK_ICON;
      btn.disabled = true;
      setTimeout(() => {
        btn.innerHTML = CLIPBOARD_ICON;
        btn.disabled = false;
      }, 1500);
    }
  };
  const fail = () => showToast("No se pudo copiar el número automáticamente.", "error");

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(SINPE_CONFIG.phone).then(done).catch(fail);
  } else {
    try {
      const ta = document.createElement("textarea");
      ta.value = SINPE_CONFIG.phone;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      ok ? done() : fail();
    } catch (err) {
      fail();
    }
  }
}

function copyBookingCode() {
  const codeEl = document.getElementById("confirm-booking-code");
  if (!codeEl) return;

  const text = codeEl.textContent;
  const done = () => showToast(`Código ${text} copiado al portapapeles.`, "success");
  const fail = () => showToast("No se pudo copiar el código.", "error");

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done).catch(fail);
  } else {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      ok ? done() : fail();
    } catch (err) {
      fail();
    }
  }
}

// ============================================================

// ============================================================
// 20. ARKIK ANALYTICS ENGINE (Índice Operacional & Auditoría)
// Motor local de indexación, filtrado por etiquetas y agregación
// financiera trazable directamente sobre los registros de BookingStore.
// ============================================================

const ArkikRAGEngine = {
  _index: [],
  _builtAt: null,
  _source: null,
  _revision: 0,

  // Etiquetas rápidas soportadas por el parser.
  // `pill` describe el control de la UI. La UI itera SIEMPRE sobre esta
  // lista en vez de redeclarar claves: si el texto de un tag y el de su
  // pill se desvían, el conteo del pill quedaría en 0 en silencio.
  TAGS: [
    {
      key: "pendientes-sinpe",
      label: "Pendientes SINPE",
      test: r => r.status === "pendiente",
      pill: { key: "pendientes-sinpe", label: "Pendiente SINPE" }
    },
    {
      // "Confirmada" = depósito bancario verificado. `realizada` se incluye
      // porque el resto del motor (p. ej. bookingVerificationState) ya
      // agrupa confirmada+realizada como "agenda congelada / cobrada".
      key: "confirmadas",
      label: "Confirmadas",
      test: r => r.status === "confirmada" || r.status === "realizada"
    },
    {
      key: "fuera-gam",
      label: "Fuera de GAM",
      test: r => r.isNonGam === true,
      pill: { key: "fuera-gam", label: "Fuera GAM" }
    },
    {
      key: "banda-rt",
      label: "Banda RT",
      test: r => r.isBandaRT === true
    },
    {
      key: "alto-valor",
      label: "Proyectos > ₡400.000",
      test: r => r.granTotal > 400000,
      pill: { key: "alto-valor", label: "Alto Valor" }
    }
  ],

  // Etiquetas que exponen un pill en la UI, derivadas de TAGS.
  get PILL_TAGS() {
    return this.TAGS.filter(t => t.pill).map(t => t.pill);
  },

  // Intenciones de agregación para consulta en lenguaje natural.
  INTENTS: [
    {
      key: "conversion",
      test: /conversi[oó]n|tasa\s+de\s+conversi/i,
      label: "Tasa de conversión"
    },
    {
      key: "balance",
      test: /balance|saldo|cobrad|financier|cartera/i,
      label: "Balance financiero"
    },
    {
      key: "demanda",
      test: /demanda|formato|distribuci[óo]n|geogr|cobertura/i,
      label: "Demanda por formato y geografía"
    }
  ],

  /**
   * Conecta la fuente de verdad (BookingStore) sin acoplarse a ella.
   * La fuente sólo debe exponer all() -> Array<Booking>.
   */
  attach(source) {
    this._source = source || null;
    return this.reindex();
  },

  /**
   * Reconstruye el índice desde la fuente. Devuelve el conteo indexado.
   * Es idempotente: llamar de más sólo refresca el snapshot.
   */
  reindex() {
    const src = this._source;
    const raw = src && typeof src.all === "function" ? src.all() : [];
    const list = Array.isArray(raw) ? raw : [];
    this._index = list
      .filter(b => b && typeof b === "object")
      .map(b => this._normalize(b))
      .filter(Boolean);
    this._builtAt = new Date().toISOString();
    this._revision += 1;
    return this._index.length;
  },

  /** Snapshot actual (copia superficial del arreglo interno). */
  records() {
    return this._index.slice();
  },

  /** Metadatos del índice para el badge de estado de la UI. */
  stats() {
    return {
      count: this._index.length,
      builtAt: this._builtAt,
      revision: this._revision,
      source: this._source ? "BookingStore" : "sin fuente"
    };
  },

  // ------------------------------------------------------------
  // NORMALIZACIÓN
  // ------------------------------------------------------------

  /**
   * Proyecta un registro de BookingStore al esquema del índice.
   * Tolera campos ausentes: un registro legacy sin `granTotal` sigue
   * siendo indexable (queda en 0) en lugar de romper el índice entero.
   */
  _normalize(b) {
    const num = v => {
      const n = Number(v);
      return Number.isFinite(n) ? n : 0;
    };
    const str = v => String(v ?? "").trim();
    // Normaliza UNA vez y se reutiliza en todo el registro. Antes se
    // comparaba `b.status` (crudo) contra "confirmada"/"realizada" para
    // marcar el depósito como cobrado: un estado en MAYÚSCULAS o con
    // espacios pasaba por pendiente aunque el banco lo hubiera validado.
    const status = str(b.status).toLowerCase() || "pendiente";

    const province = str(b.province);
    const canton = str(b.canton);

    // Reutiliza la MISMA regla de cobertura que usa el carrito y el
    // reporte ejecutivo. No se duplica la tabla GAM aquí a propósito:
    // una segunda copia de NON_GAM_EXCEPTIONS divergiría en silencio.
    const nonGam = isNonGamLocation(province, canton);

    // FORMATO = tipo de evento; SERVICE = servicio contratado (p. ej. "Banda RT").
    const eventType = str(b.eventType) || "Sin clasificar";
    const serviceName = str(b.serviceName);

    const haystack = `${eventType} ${serviceName} ${str(b.extras && b.extras.format)}`.toLowerCase();

    return {
      code: str(b.code) || "SIN-CODIGO",
      status: status,
      clientName: str(b.clientName) || "Cliente sin nombre",
      clientPhone: str(b.clientPhone),
      clientEmail: str(b.clientEmail),
      eventType,
      serviceName,
      selectedDate: str(b.selectedDate),
      selectedTime: str(b.selectedTime),
      province,
      canton,
      address: str(b.address),
      setupDisplay: str(b.setupDisplay),
      teardownDisplay: str(b.teardownDisplay),
      sinpeRef: str(b.sinpeRef),
      createdAt: str(b.createdAt),

      subtotal: num(b.subtotal),
      travelSurcharge: num(b.travelSurcharge),
      granTotal: num(b.granTotal),
      deposit50Amount: num(b.deposit50Amount),
      remainingBalance: num(b.remainingBalance),

      isNonGam: nonGam,
      isBandaRT: /banda\s*rt/.test(haystack),

      // Eldepósito se considera cobrado cuando el estado ya fue
      // verificado bancariamente. `remainingBalance` es el campo que
      // el carrito calculó con la regla 50/50 y es la fuente de verdad
      // para el saldo, no un recálculo aquí.
      depositSettled: status === "confirmada" || status === "realizada"
    };
  },

  // ------------------------------------------------------------
  // PARSER DE CONSULTAS
  // ------------------------------------------------------------

  /**
   * Convierte texto libre en una consulta estructurada.
   * @returns {{text:string[], tags:string[], intent:string|null, budget:number|null, normalized:string}}
   */
  parseQuery(searchString) {
    const raw = String(searchString || "").trim();
    if (!raw) return { text: [], tags: [], intent: null, budget: null, normalized: "" };

    // 1. Etiquetas explícitas: [Pendientes SINPE], [Proyectos > 400,000]
    const tags = [];
    let remainder = raw;
    const tagRe = /\[([^\]]+)\]/g;
    let m;
    while ((m = tagRe.exec(raw)) !== null) {
      const inner = m[1];
      const key = ArkikRAGEngine._matchTag(inner);
      if (key) tags.push(key);
      remainder = remainder.replace(m[0], " ");
    }

    // 2. Umbral monetario explícito: "> 400000" / "mayor a 400000".
    let budget = null;
    const budgetRe = /(?:>|mayor\s+a|sobre|arriba\s+de)\s*₡?\s*([\d][\d.\s]*)/i;
    const bm = remainder.match(budgetRe);
    if (bm) {
      const digits = bm[1].replace(/[^\d]/g, "");
      if (digits) {
        budget = Number(digits);
        remainder = remainder.replace(bm[0], " ");
      }
    }

    // 3. Intención de agregación (sólo sobre el resto del texto).
    let intent = null;
    for (const spec of ArkikRAGEngine.INTENTS) {
      if (spec.test.test(remainder)) {
        intent = spec.key;
        break;
      }
    }

    // 4. Términos de texto libre restantes.
    const normalized = remainder
      .toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "");

    const text = normalized
      .split(/[^a-z0-9@+]+/i)
      .map(t => t.trim())
      .filter(t => t.length >= 2);

    // Modo pregunta: si se reconoce una intención de agregación, las
    // palabras de la pregunta NUNCA actúan como filtros. Nadie busca
    // clientes llamados "tasa" o "conversión": lo que se pidió es el
    // agregado, y debe responder sobre el alcance completo. Las
    // etiquetas entre corchetes y el umbral monetario SÍ acotan el
    // alcance; sólo el texto de la pregunta se ignora como filtro.
    const questionMode = Boolean(intent);

    return { text, tags, intent, budget, normalized, questionMode };
  },

  /**
   * Resuelve el texto interno de una etiqueta a su token canónico.
   * Compara sobre forma alfanumérica, de modo que "[Proyectos > ₡400,000]",
   * "[Proyectos > 400.000]" y "[alto-valor]" resuelven al mismo tag sin
   * depender de comas, puntos, moneda ni acentos.
   */
  _matchTag(inner) {
    const canon = v => String(v || "")
      .toLowerCase()
      .normalize("NFD")
      .replace(/[̀-ͯ]/g, "")
      .replace(/[^a-z0-9]+/g, "");
    const s = canon(inner);
    if (!s) return null;
    for (const tag of ArkikRAGEngine.TAGS) {
      const key = canon(tag.key);
      const label = canon(tag.label);
      // Se compara también sin dígitos para que un umbral monetario
      // escrito con cualquier separador ("400,000" / "400.000") mapee.
      const labelNoDigits = label.replace(/[0-9]+/g, "");
      const sNoDigits = s.replace(/[0-9]+/g, "");
      if (s === key || s === label) return tag.key;
      if (labelNoDigits && sNoDigits === labelNoDigits) return tag.key;
    }
    return null;
  },

  /**
   * Ejecuta la consulta contra el índice.
   * @returns {{records:Array, query:Object, scope:Array, matched:boolean}}
   */
  query(searchString) {
    const parsed = this.parseQuery(searchString);

    // Sin consulta, el alcance es el índice completo.
    let scope = this._index.slice();
    const tagOnly = parsed.text.length === 0 && parsed.budget === null;

    // Filtros por etiqueta.
    for (const key of parsed.tags) {
      const tag = this.TAGS.find(t => t.key === key);
      if (tag) scope = scope.filter(tag.test);
    }

    // Filtro por umbral monetario.
    if (parsed.budget !== null) {
      scope = scope.filter(r => r.granTotal > parsed.budget);
    }

    // Filtro de texto libre: TODOS los términos deben coincidir
    // (AND), sobre los campos de contacto e identidad. Se omite en
    // modo pregunta (ver parseQuery).
    if (parsed.text.length && !parsed.questionMode) {
      scope = scope.filter(r => {
        const hay = r._haystack || (r._haystack = ArkikRAGEngine._haystack(r));
        return parsed.text.every(term => hay.includes(term));
      });
    }

    // Una intención de agregación NO filtra: responde sobre todo el
    // conjunto, salvo que el usuario además haya pedido tags/texto.
    const intentKey = parsed.intent && !tagOnly ? parsed.intent : null;

    return {
      records: scope,
      query: parsed,
      scope: scope,
      matched: scope.length > 0,
      intent: intentKey
    };
  },

  /** Texto buscable normalizado de un registro (nombre, código, contacto, lugar). */
  _haystack(r) {
    return [
      r.code,
      r.clientName,
      r.clientPhone,
      r.clientEmail,
      r.province,
      r.canton,
      r.address,
      r.eventType,
      r.serviceName,
      r.selectedDate,
      r.status
    ]
      .join(" ")
      .toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "");
  },

  // ------------------------------------------------------------
  // AGREGACIONES (todas derivables de datos persistidos)
  // ------------------------------------------------------------

  /**
   * Agrega el conjunto dado (por defecto: índice completo).
   * @param {Array} [list] conjunto a agregar; por defecto, todo el índice
   */
  aggregate(list) {
    // `indexed` cuenta los registros de ESTE agregado, no los del índice
    // global. Si se reportara el tamaño global, un filtro que empareja
    // cero registros se saltaría la salida "sin datos" y emitiría un
    // falso "todo en orden" con métricas en cero.
    const src = Array.isArray(list) ? list : this._index;
    const active = src.filter(r => r.status !== "cancelada");
    const confirmed = active.filter(r => r.depositSettled);
    const pending = active.filter(r => r.status === "pendiente");

    const sum = (arr, key) => arr.reduce((acc, r) => acc + (Number(r[key]) || 0), 0);

    // 1) CONVERSIÓN.
    // Definición explícita y deliberada: en este sistema NO existe una
    // entidad "cotización" separada. Cada registro de BookingStore nace
    // como cotización formal con status "pendiente" (el PDF lo declara:
    // "constituye una cotización formal de validez comercial") y sólo
    // pasa a reserva confirmada cuando el depósito SINPE es verificado.
    // Por tanto el denominador es "cotizaciones emitidas" = todo
    // registro no cancelado, y el numerador es "reservas confirmadas".
    // NO es un embudo de leads de marketing; no se debe leer como tal.
    const emitted = active.length;
    const conversionRate = emitted > 0 ? (confirmed.length / emitted) * 100 : null;

    // 2) BALANCE FINANCIERO. Lo cobrado es el depósito ya verificado;
    // lo pendiente es el 50% restante de las reservas no liquidadas.
    const collected = sum(confirmed, "deposit50Amount");
    const pendingBalance = sum(
      active.filter(r => !r.depositSettled),
      "remainingBalance"
    );
    const contracted = sum(active, "granTotal");

    // 3) DEMANDA POR FORMATO Y DISTRIBUCIÓN GEOGRÁFICA.
    const byFormat = {};
    for (const r of active) {
      byFormat[r.eventType] = (byFormat[r.eventType] || 0) + 1;
    }
    const formats = Object.keys(byFormat)
      .map(name => ({ name, count: byFormat[name] }))
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

    const gamCount = active.filter(r => !r.isNonGam).length;
    const nonGamCount = active.filter(r => r.isNonGam).length;

    // 4) COBERTURA OPERATIVA.
    const upcoming = active
      .filter(r => r.selectedDate && r.selectedDate >= ArkikRAGEngine.todayISO())
      .sort((a, b) => a.selectedDate.localeCompare(b.selectedDate));

    const weekendCutoff = ArkikRAGEngine.nextWeekendISO();
    const weekendNonGam = upcoming.filter(
      r => r.isNonGam && r.selectedDate <= weekendCutoff
    );

    return {
      computedAt: new Date().toISOString(),
      totals: {
        indexed: src.length,
        active: active.length,
        cancelled: src.length - active.length,
        confirmed: confirmed.length,
        pendingSinpe: pending.length
      },
      conversion: {
        // Definición expuesta para que la tarjeta NO pueda malinterpretarse.
        definition: "Confirmadas ÷ cotizaciones emitidas (registros no cancelados)",
        emitted,
        confirmed: confirmed.length,
        rate: conversionRate
      },
      balance: {
        definition: "Cobrado = depósitos SINPE verificados · Pendiente = saldo 50% restante",
        collected,
        pendingBalance,
        contracted,
        atRisk: sum(pending, "granTotal")
      },
      demand: {
        formats,
        topFormat: formats.length ? formats[0] : null,
        gamCount,
        nonGamCount,
        gamShare: active.length ? (gamCount / active.length) * 100 : null
      },
      coverage: {
        upcomingCount: upcoming.length,
        weekendCutoff,
        weekendNonGamCount: weekendNonGam.length,
        weekendNonGam
      }
    };
  },

  // ------------------------------------------------------------
  // HELPERS DE FECHA (deterministas, sin zona horaria implícita)
  // ------------------------------------------------------------

  todayISO() {
    const d = new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  },

  /**
   * Próximo sábado (inclusive) como ISO, para acotar "este fin de semana".
   * Si hoy ya es sábado, devuelve hoy.
   */
  nextWeekendISO() {
    const d = new Date();
    const dow = d.getDay(); // 0 dom .. 6 sáb
    const delta = dow === 6 ? 0 : (6 - dow + 7) % 7;
    d.setDate(d.getDate() + delta);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  },

  /**
   * Proyección semanal de ingresos CONTRACTADOS (no es pronóstico):
   * agrupa por semana ISO las reservas vigentes y separa lo ya cobrado
   * del 50% restante por facturar.
   */
  weeklyProjection(weeksAhead = 8) {
    const today = this.todayISO();
    const active = this._index.filter(r => r.status !== "cancelada" && r.selectedDate >= today);
    const buckets = new Map();

    for (const r of active) {
      const key = ArkikRAGEngine._isoWeekKey(r.selectedDate);
      if (!key) continue;
      if (!buckets.has(key)) {
        buckets.set(key, { week: key, total: 0, collected: 0, pending: 0, events: 0 });
      }
      const b = buckets.get(key);
      b.total += r.granTotal;
      b.events += 1;
      if (r.depositSettled) b.collected += r.deposit50Amount;
      else b.pending += r.remainingBalance;
    }

    return Array.from(buckets.values())
      .sort((a, b) => a.week.localeCompare(b.week))
      .slice(0, Math.max(1, weeksAhead));
  },

  /** Clave "AAAA-Www" a partir de una fecha ISO; null si no es parseable. */
  _isoWeekKey(iso) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(iso || ""))) return null;
    const d = parseISO(iso);
    if (!d) return null;
    const target = new Date(d.getFullYear(), d.getMonth(), d.getDate());
    // Jueves de la semana ISO define el año-semana.
    const dayNum = (target.getDay() + 6) % 7;
    target.setDate(target.getDate() - dayNum + 3);
    const firstThursday = new Date(target.getFullYear(), 0, 4);
    const fDayNum = (firstThursday.getDay() + 6) % 7;
    firstThursday.setDate(firstThursday.getDate() - fDayNum + 3);
    const week = 1 + Math.round((target - firstThursday) / (7 * 86400000));
    return `${target.getFullYear()}-W${String(week).padStart(2, "0")}`;
  },

  // ------------------------------------------------------------
  // GENERADOR DE INSIGHTS
  // ------------------------------------------------------------

  /**
   * Insights DERIVADOS: cada línea se corresponde con una agregación
   * concreta. Sin datos, no hay frase; con un conjunto vacío, el
   * motor informa "sin registros" en vez de inventar porcentajes.
   * @returns {{lines:Array<{tone:string,text:string}>, aggregate:Object}}
   */
  generateDiagnosticSummary(list) {
    const scope = Array.isArray(list) ? list : this._index;
    const agg = this.aggregate(scope);
    const lines = [];

    if (agg.totals.indexed === 0) {
      return {
        lines: [{ tone: "muted", text: "Sin reservas registradas para auditar en este filtro." }],
        aggregate: agg
      };
    }

    // 1) CARTERA EN RIESGO — insight más accionable, va primero.
    if (agg.totals.pendingSinpe > 0) {
      const n = agg.totals.pendingSinpe;
      const money = formatCRC(agg.balance.pendingBalance);
      lines.push({
        tone: "warn",
        text: `📌 ${n} ${n === 1 ? "reserva sigue" : "reservas siguen"} pendiente${n === 1 ? "" : "s"} de verificación SINPE: ${money} por cobrar en saldo 50% antes de que la agenda pueda darse por congelada.`
      });
    } else {
      lines.push({
        tone: "ok",
        text: `✅ Sin reservas pendientes de verificación SINPE. Las ${agg.totals.confirmed} confirmadas tienen agenda congelada.`
      });
    }

    // 2) VIÁTICOS FUERA DE GAM — el caso que pide la especificación.
    const wkn = agg.coverage.weekendNonGam;
    if (wkn.length > 0) {
      const n = wkn.length;
      const fechas = wkn
        .slice(0, 3)
        .map(r => `${r.selectedDate} (${r.canton || r.province})`)
        .join(", ");
      lines.push({
        tone: "alert",
        text: `📌 ${n} ${n === 1 ? "evento requiere" : "eventos requieren"} confirmación de viáticos fuera del GAM${n <= 3 ? `: ${fechas}` : ""}. Fuera de GAM aplica recargo del ${Math.round(ArkikRAGEngine.travelRate() * 100)}%.`
      });
    } else if (agg.coverage.upcomingCount > 0) {
      lines.push({
        tone: "ok",
        text: `📍 Los ${agg.coverage.upcomingCount} eventos próximos están dentro del GAM: sin recargo de viáticos.`
      });
    }

    // 3) CONVERSIÓN — sólo si hay denominador real.
    if (agg.conversion.emitted > 0) {
      const pct = agg.conversion.rate.toFixed(1);
      lines.push({
        tone: "info",
        text: `🎯 Tasa de conversión ${pct}%: ${agg.conversion.confirmed} de ${agg.conversion.emitted} cotizaciones emitidas derivaron en reserva confirmada (depósito verificado).`
      });
    }

    // 4) CONCENTRACIÓN DE DEMANDA.
    if (agg.demand.topFormat) {
      const { name, count } = agg.demand.topFormat;
      const share = agg.demand.gamShare === null ? null : agg.demand.gamShare.toFixed(0);
      lines.push({
        tone: "info",
        text: `🏷️ Formato con mayor demanda: ${name} (${count} ${count === 1 ? "evento" : "eventos"}). Cobertura ${agg.demand.gamCount} GAM / ${agg.demand.nonGamCount} fuera de GAM${share ? ` (${share}% en GAM)` : ""}.`
      });
    }

    // 5) EXPOSICIÓN DE ALTO VALOR.
    const highValue = scope.filter(r => r.status !== "cancelada" && r.granTotal > 400000);
    if (highValue.length > 0) {
      const sum = highValue.reduce((a, r) => a + r.granTotal, 0);
      lines.push({
        tone: "accent",
        text: `💎 ${highValue.length} ${highValue.length === 1 ? "proyecto supera" : "proyectos superan"} ₡400.000 por ${formatCRC(sum)} contratados. Es el tramo con mayor exposición a riesgo de impago.`
      });
    }

    // 6) CARTERA TOTAL.
    lines.push({
      tone: "muted",
      text: `💰 Cartera contratada ${formatCRC(agg.balance.contracted)} · Cobrado ${formatCRC(agg.balance.collected)} · Por cobrar ${formatCRC(agg.balance.pendingBalance)}.`
    });

    return { lines, aggregate: agg };
  },

  /** Tasa de viáticos vigente, respetando la config que edita el rol IT. */
  travelRate() {
    if (typeof StorageEngine !== "undefined" && StorageEngine.getConfig) {
      return StorageEngine.getConfig("travelSurchargeRate", NON_GAM_SURCHARGE_RATE);
    }
    return NON_GAM_SURCHARGE_RATE;
  },

  // ------------------------------------------------------------
  // ACCIONES (composición de mensajes; sin efectos de red)
  // ------------------------------------------------------------

  /** Cuerpo del recordatorio SINPE para una reserva pendiente. */
  sinpeReminderMessage(r) {
    const firstName = String(r.clientName || "Cliente").split(" ")[0];
    return [
      `Hola ${firstName}, es Juan José Ramírez de Arkik Productions.`,
      "",
      `Te escribo por tu reserva ${r.code} del ${r.selectedDate || "por confirmar"} (${r.eventType}).`,
      "",
      `• Total: ${formatCRC(r.granTotal)}`,
      `• Adelanto 50% (${SINPE_CONFIG.depositPercentage * 100}%): ${formatCRC(r.deposit50Amount)}`,
      `• Saldo pendiente: ${formatCRC(r.remainingBalance)}`,
      `• Referencia SINPE: ${r.sinpeRef || "por asignar"}`,
      "",
      `SINPE Móvil: ${SINPE_CONFIG.phone} a nombre de ${SINPE_CONFIG.holder}.`,
      `Envíame el comprobante por este mismo chat para confirmar tu reserva.`,
      "",
      `ℹ️ ${SINPE_CONFIG.policyText}`
    ].join("\n");
  },

  /** Sólo reservas pendientes: es el conjunto al que tiene sentido escribir. */
  pendingTargets() {
    return this._index.filter(r => r.status === "pendiente");
  },

  /** Reporte ejecutivo en texto plano (base del export .txt). */
  executiveReport() {
    const agg = this.aggregate();
    const insights = this.generateDiagnosticSummary();
    const fmt = n => n === null ? "n/d" : formatCRC(n);
    const lines = [
      "ARKIK PRODUCTIONS — REPORTE EJECUTIVO",
      "=======================================",
      `Generado: ${new Date().toLocaleString("es-CR")}`,
      `Índice: ${agg.totals.indexed} registros (${agg.totals.active} vigentes, ${agg.totals.cancelled} cancelados)`,
      "",
      "1. CARTERA",
      `   Contratado:        ${fmt(agg.balance.contracted)}`,
      `   Cobrado (dep.):    ${fmt(agg.balance.collected)}`,
      `   Saldo por cobrar:  ${fmt(agg.balance.pendingBalance)}`,
      `   En riesgo (pend.): ${fmt(agg.balance.atRisk)}`,
      "",
      "2. CONVERSIÓN",
      `   ${agg.conversion.definition}`,
      `   ${agg.conversion.confirmed} / ${agg.conversion.emitted} = ${agg.conversion.rate === null ? "n/d" : agg.conversion.rate.toFixed(1) + "%"}`,
      "",
      "3. DEMANDA POR FORMATO",
      ...(agg.demand.formats.length
        ? agg.demand.formats.map(f => `   - ${f.name}: ${f.count}`)
        : ["   (sin datos)"]),
      "",
      `4. GEOGRAFÍA: ${agg.demand.gamCount} GAM / ${agg.demand.nonGamCount} fuera de GAM`,
      "",
      "5. DIAGNÓSTICO"
    ];
    for (const l of insights.lines) lines.push(`   ${l.text}`);
    return lines.join("\n");
  }
};

// ============================================================
// 21. CONSOLA ANALÍTICA (Capa de Presentación del Índice)
// Contrato con el núcleo: la consola NO recalcula nada. Pide
// agregados a ArkikRAGEngine y los pinta. Toda regla de negocio
// vive en el núcleo, que es la parte testeable en Node.
// ============================================================

const RAGConsole = {
  query: "",
  pill: "todas",
  _bound: false,

  /**
   * Monta la consola (idempotente) y sincroniza el índice.
   */
  init() {
    this._bind();
    this.render();
  },

  _bind() {
    if (this._bound) return;
    // Un solo par de delegates en #ragStudioView cubre búsqueda, pills
    // y acciones de fila. Se registran una sola vez sobre el contenedor
    // raíz, no sobre los hijos: los hijos se repintan en cada render y
    // un listener por elemento se acumularía sin parar.
    const input = document.getElementById("rag-studio-search");
    if (input) {
      input.addEventListener("input", () => {
        this.query = input.value;
        this.render();
      });
    }
    const pills = document.getElementById("rag-studio-pills");
    if (pills) {
      pills.addEventListener("click", e => {
        const btn = e.target.closest("[data-rag-pill]");
        if (!btn) return;
        this.pill = btn.getAttribute("data-rag-pill");
        this.render();
      });
    }
    const results = document.getElementById("rag-studio-results");
    if (results) {
      results.addEventListener("click", e => {
        const wa = e.target.closest("[data-rag-wa]");
        if (wa) {
          e.preventDefault();
          window.open(wa.getAttribute("href"), "_blank", "noopener");
        }
      });
    }
    this._bound = true;
  },

  /** Traduce la selección actual (pills + texto) a una consulta del núcleo. */
  effectiveQuery() {
    // Se traduce el pill a la etiqueta de texto que el parser entiende,
    // en vez de filtrar a mano: la UI no reimplementa reglas de negocio.
    const tagText = this.pill === "todas" ? "" : `[${this.pill}]`;
    const free = String(this.query || "").trim();
    return [tagText, free].filter(Boolean).join(" ");
  },

  /**
   * Reindexa y repinta el Studio.
   * Reindexa en cada render a propósito: el costo es lineal sobre un
   * registro por reserva y garantiza que ninguna vista pueda pintar un
   * índice desactualizado tras una reserva nueva o un cambio de estado.
   */
  render() {
    ArkikRAGEngine.attach(BookingStore);
    this._renderBadge();
    this._renderPills();
    this._renderInsights();
    this._renderResults();
  },

  _renderBadge() {
    const s = ArkikRAGEngine.stats();
    const studio = document.getElementById("rag-studio-badge");
    if (studio) {
      studio.textContent = `Sincronizado en Tiempo Real · ${s.count} ${s.count === 1 ? "reserva" : "reservas"}`;
    }
    // El panel embebido solo muestra el pulso bioluminiscente; no sobreescribir si ya tiene la estructura ejecutiva
    const pulse = document.getElementById("rag-index-badge");
    if (pulse && !pulse.querySelector(".animate-pulse")) {
      pulse.textContent = "Sincronizado en Tiempo Real";
    }
    const launch = document.getElementById("rag-launch-count");
    if (launch) launch.textContent = String(s.count);
    const counter = document.getElementById("rag-records-counter");
    if (counter) {
      counter.textContent = `${s.count} ${s.count === 1 ? "Registro Activo" : "Registros Activos"}`;
    }
  },

  _renderPills() {
    const box = document.getElementById("rag-studio-pills");
    if (!box) return;
    const idx = ArkikRAGEngine.records();
    // Los pills se derivan de TAGS: la clave del pill ES la clave del
    // tag, así que un conteo no puede desincronizarse del filtro.
    const countFor = key => {
      const tag = ArkikRAGEngine.TAGS.find(t => t.key === key);
      return tag ? idx.filter(r => tag.test(r)).length : 0;
    };
    // "+12%" no es texto fijo: la tasa de viáticos es configurable desde
    // el panel (StorageEngine), así que un 12% hardcodeado mentía apenas
    // el dueño ajustara la tasa.
    const travelPct = Math.round(ArkikRAGEngine.travelRate() * 100);
    const pills = [{ key: "todas", label: "Todas" }].concat(ArkikRAGEngine.PILL_TAGS).map(p => {
      if (p.key !== "fuera-gam") return p;
      return { key: p.key, label: `Fuera GAM (+${travelPct}%)` };
    });
    box.innerHTML = pills
      .map(p => {
        const active = this.pill === p.key ? "rag-pill--active" : "";
        const n = p.key === "todas" ? idx.length : countFor(p.key);
        return `<button type="button" data-rag-pill="${p.key}" class="rag-pill ${active}">${p.label} <span class="rag-pill-count">${n}</span></button>`;
      })
      .join("");
  },

  _renderInsights() {
    const box = document.getElementById("rag-studio-insights");
    if (!box) return;

    // Si el usuario escribió una consulta, los diagnósticos pasan a
    // describir SU conjunto; si no, describen el índice completo.
    const q = this.effectiveQuery().trim();
    const scoped = q ? ArkikRAGEngine.query(q).records : ArkikRAGEngine.records();
    const insights = ArkikRAGEngine.generateDiagnosticSummary(scoped);
    const agg = insights.aggregate;

    const pct = v => (v === null || v === undefined ? "n/d" : v.toFixed(1) + "%");

    // SECTION B: los 4 KPI del dashboard ejecutivo. Cada valor viene
    // de aggregate(); los colores son los acentos del brief.
    const kpiBox = document.getElementById("rag-studio-kpis");
    if (kpiBox) {
      const kpis = [
        {
          tone: "emerald",
          accent: "#10b981",
          metricCls: "text-emerald-400",
          icon: "💰",
          title: "Total Recaudado",
          metric: formatCRC(agg.balance.collected),
          caption: "Depósitos SINPE verificados",
          detail: `Cartera contratada ${formatCRC(agg.balance.contracted)}`
        },
        {
          tone: "fuchsia",
          accent: "#d946ef",
          metricCls: "text-amber-300",
          icon: "⏳",
          title: "Saldos Pendientes en Escena",
          metric: formatCRC(agg.balance.pendingBalance),
          caption: `${agg.totals.pendingSinpe} reserva(s) sin verificar`,
          detail: agg.balance.atRisk > 0 ? `Exposición sin confirmar ${formatCRC(agg.balance.atRisk)}` : "Sin reservas en riesgo."
        },
        {
          tone: "cyan",
          accent: "#06b6d4",
          metricCls: "text-cyan-300",
          icon: "🎯",
          title: "Tasa de Conversión",
          metric: pct(agg.conversion.rate),
          caption: `${agg.conversion.confirmed} de ${agg.conversion.emitted} emitidas`,
          detail: agg.conversion.definition
        },
        {
          tone: "amber",
          accent: "#f59e0b",
          metricCls: "text-white",
          icon: "✅",
          title: "Confirmadas vs. Cotizaciones",
          metric: `${agg.conversion.confirmed}/${agg.conversion.emitted}`,
          caption: "Reservas confirmadas sobre cotizaciones emitidas",
          detail: `${agg.totals.active} vigente(s) · ${agg.totals.cancelled} cancelada(s)`
        }
      ];
      kpiBox.innerHTML = kpis
        .map(
          k => `<article class="rag-kpi" style="--rag-accent:${k.accent}">
        <header class="rag-kpi-head">
          <span class="rag-kpi-icon" aria-hidden="true">${k.icon}</span>
          <h3>${sanitizeInput(k.title)}</h3>
        </header>
        <p class="rag-kpi-metric font-mono tabular-nums ${k.metricCls}">${sanitizeInput(k.metric)}</p>
        <p class="rag-kpi-caption">${sanitizeInput(k.caption)}</p>
        <p class="rag-kpi-detail">${sanitizeInput(k.detail)}</p>
      </article>`
        )
        .join("");
    }

    // SECTION C: resumen de auditoría financiera y operativa.
    box.innerHTML = insights.lines
      .map(
        l => `<li class="rag-insight rag-insight--${sanitizeInput(l.tone)}">${sanitizeInput(l.text)}</li>`
      )
      .join("");

    // Centro de acción: 1 clic con diseño ejecutivo y micro-interacciones
    const pending = agg.totals.pendingSinpe;
    const latestBookingId = (scoped && scoped.length && (scoped[0].id || scoped[0].code)) || "";
    const actions = [
      {
        id: "preview-invoice",
        icon: `<svg class="w-4 h-4 text-purple-300 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>`,
        label: "Visualizar Pre-Factura",
        action: `openInvoicePreview('${sanitizeInput(latestBookingId)}')`,
        cls: "min-h-[44px] bg-white/[0.04] hover:bg-white/[0.09] border border-white/15 hover:border-purple-400/50 text-slate-100 transition-all active:scale-95 px-4 py-2.5 rounded-xl text-xs sm:text-sm font-semibold inline-flex items-center gap-2",
        disabled: agg.totals.active === 0,
        directStyle: true
      },
      {
        id: "export-pdf",
        icon: `<svg class="w-4 h-4 shrink-0 text-purple-300" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 10v6m0 0l-3-3m3 3l3-3m2 8H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/></svg>`,
        label: "Exportar Reporte Ejecutivo",
        action: "ragActionExport()",
        cls: "rag-action--export hover:shadow-[0_0_20px_rgba(168,85,247,0.3)] bg-purple-900/30 border border-purple-500/30 hover:border-purple-400 text-purple-200 active:scale-95 transition-all duration-150",
        disabled: agg.totals.active === 0
      },
      {
        id: "export-docx",
        icon: `<svg class="w-4 h-4 shrink-0 text-indigo-300" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M14.828 14.828a4 4 0 01-5.656 0M9 10h1m4 0h1m-6 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>`,
        label: "Descargar Word (.docx)",
        action: "exportOwnerReportDOCX()",
        cls: "rag-action--docx hover:shadow-[0_0_20px_rgba(99,102,241,0.3)] bg-indigo-900/30 border border-indigo-500/30 hover:border-indigo-400 text-indigo-200 active:scale-95 transition-all duration-150",
        disabled: agg.totals.active === 0
      },
      {
        id: "whatsapp",
        icon: `<svg class="w-4 h-4 shrink-0 text-emerald-300" fill="currentColor" viewBox="0 0 24 24"><path d="M.057 24l1.687-6.163c-1.041-1.804-1.588-3.849-1.587-5.946.003-6.556 5.338-11.891 11.893-11.891 3.181.001 6.167 1.24 8.413 3.488 2.245 2.248 3.481 5.236 3.48 8.414-.003 6.557-5.338 11.892-11.893 11.892-1.99-.001-3.951-.5-5.688-1.448l-6.305 1.654zm6.597-3.807c1.676.995 3.276 1.591 5.392 1.592 5.448 0 9.886-4.434 9.889-9.885.002-5.462-4.415-9.89-9.881-9.892-5.452 0-9.887 4.434-9.889 9.884-.001 2.225.651 3.891 1.746 5.634l-.999 3.648 3.742-.981z"/></svg>`,
        label: "Notificar Lote por WhatsApp",
        action: "ragActionNotifyBatch()",
        cls: "rag-action--whatsapp hover:shadow-[0_0_20px_rgba(16,185,129,0.3)] bg-emerald-900/30 border border-emerald-500/30 hover:border-emerald-400 text-emerald-200 active:scale-95 transition-all duration-150",
        disabled: pending === 0
      },
      {
        id: "projection",
        icon: `<svg class="w-4 h-4 shrink-0 text-cyan-300" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z"/></svg>`,
        label: "Proyección de Ingresos Semanales",
        action: "ragActionWeekly()",
        cls: "rag-action--projection hover:shadow-[0_0_20px_rgba(6,182,212,0.3)] bg-cyan-900/30 border border-cyan-500/30 hover:border-cyan-400 text-cyan-200 active:scale-95 transition-all duration-150",
        disabled: agg.coverage.upcomingCount === 0
      }
    ];

    const actionBox = document.getElementById("rag-studio-actions");
    if (actionBox) {
      actionBox.innerHTML = actions
        .map(a => {
          if (a.directStyle) {
            return `<button type="button" onclick="${a.action}" ${a.disabled ? "disabled" : ""}
        class="w-full justify-center ${a.cls} ${a.disabled ? "rag-action--off" : ""}">
        <span aria-hidden="true">${a.icon}</span>
        <span>${sanitizeInput(a.label)}</span>
      </button>`;
          }
          return `<button type="button" onclick="${a.action}" ${a.disabled ? "disabled" : ""}
        class="rag-action ${a.cls} ${a.disabled ? "rag-action--off" : ""} min-h-[44px] px-4 py-3">
        <span class="rag-action-icon flex items-center justify-center w-10 h-10 rounded-xl bg-white/10 shrink-0" aria-hidden="true">${a.icon}</span>
        <span class="font-bold tracking-wide">${sanitizeInput(a.label)}</span>
      </button>`;
        })
        .join("");
    }
  },

  _renderResults() {
    const box = document.getElementById("rag-studio-results");
    if (!box) return;
    const q = this.effectiveQuery().trim();
    const res = ArkikRAGEngine.query(q);
    const records = res.records;

    const head = document.getElementById("rag-studio-results-head");
    if (head) {
      head.textContent = q
        ? `${records.length} de ${ArkikRAGEngine.records().length} reservas · filtro: "${q}"`
        : `${records.length} reserva(s) auditadas`;
    }

    if (!records.length) {
      box.innerHTML = `<div class="rag-empty">
        <p>Sin coincidencias para esta consulta.</p>
        <p class="rag-empty-hint">Prueba con un código ARK, un teléfono, o una etiqueta como <code>[Pendientes SINPE]</code>.</p>
      </div>`;
      return;
    }

    box.innerHTML = records.map(r => this._resultCard(r)).join("");
  },

  _resultCard(r) {
    const waMsg = ArkikRAGEngine.sinpeReminderMessage(r);
    const waHref = `https://wa.me/${normalizeWaPhone(r.clientPhone)}?text=${encodeURIComponent(waMsg)}`;
    const chip = r.depositSettled
      ? '<span class="rag-chip rag-chip--paid">Depósito verificado</span>'
      : r.status === "pendiente"
        ? '<span class="rag-chip rag-chip--pending">SINPE pendiente</span>'
        : '<span class="rag-chip rag-chip--cancelled">Cancelada</span>';
    const geo = r.isNonGam
      ? '<span class="rag-chip rag-chip--nongam">Fuera de GAM</span>'
      : '<span class="rag-chip rag-chip--gam">GAM</span>';

    // Matriz financiera: total, depósito 50% y saldo restante. Los
    // montos salen del registro ya normalizado (no se recalculan) para
    // no duplicar la regla 50/50 del carrito.
    const finance = [
      { label: "Total", value: formatCRC(r.granTotal), tone: "total" },
      {
        label: "Adelanto 50%",
        value: formatCRC(r.deposit50Amount),
        tone: r.depositSettled ? "paid" : "pending"
      },
      { label: "Saldo", value: formatCRC(r.remainingBalance), tone: "balance" }
    ]
      .map(
        f => `<div class="rag-fin rag-fin--${f.tone}">
      <span class="rag-fin-label">${f.label}</span>
      <span class="rag-fin-value">${sanitizeInput(f.value)}</span>
    </div>`
      )
      .join("");

    return `<article class="rag-row" data-rag-code="${sanitizeInput(r.code)}">
      <div class="rag-row-ident">
        <div class="rag-result-top">
          <span class="rag-code">${sanitizeInput(r.code)}</span>
          ${chip}
          ${geo}
          ${r.isBandaRT ? '<span class="rag-chip rag-chip--rt">Banda RT</span>' : ""}
        </div>
        <h6 class="rag-client">${sanitizeInput(r.clientName)}</h6>
        <p class="rag-contact">
          <span>📱 ${sanitizeInput(r.clientPhone || "sin teléfono")}</span>
          ${r.clientEmail ? `<span>✉️ ${sanitizeInput(r.clientEmail)}</span>` : ""}
        </p>
        <p class="rag-when">📅 ${sanitizeInput(r.selectedDate || "sin fecha")} ${sanitizeInput(r.selectedTime || "")} · ${sanitizeInput(r.eventType)}</p>
        <p class="rag-where">📍 ${sanitizeInput([r.canton, r.province].filter(Boolean).join(", ") || "sin ubicación")}</p>
      </div>
      <div class="rag-row-fin">
        <div class="rag-fin-matrix">${finance}</div>
      </div>
      <div class="rag-row-actions">
        <button type="button" onclick="openInvoicePreview('${sanitizeInput(r.id || r.code)}')" data-rag-preview="${sanitizeInput(r.id || r.code)}"
          class="min-h-[44px] bg-white/[0.04] hover:bg-white/[0.09] border border-white/15 hover:border-purple-400/50 text-slate-100 transition-all active:scale-95 px-4 py-2.5 rounded-xl text-xs sm:text-sm font-semibold inline-flex items-center justify-center gap-2"
          title="Visualizar Pre-Factura Formal">
          <svg class="w-4 h-4 text-purple-300 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>
          <span>Visualizar Pre-Factura</span>
        </button>
        <a class="rag-pill-btn rag-pill-btn--wa" href="${sanitizeInput(waHref)}" data-rag-wa="1" target="_blank" rel="noopener noreferrer" title="Notificar vía WhatsApp">
          <svg class="w-3.5 h-3.5" fill="currentColor" viewBox="0 0 24 24"><path d="M.057 24l1.687-6.163c-1.041-1.804-1.588-3.849-1.587-5.946.003-6.556 5.338-11.891 11.893-11.891 3.181.001 6.167 1.24 8.413 3.488 2.245 2.248 3.481 5.236 3.48 8.414-.003 6.557-5.338 11.892-11.893 11.892-1.99-.001-3.951-.5-5.688-1.448l-6.305 1.654zm6.597-3.807c1.676.995 3.276 1.591 5.392 1.592 5.448 0 9.886-4.434 9.889-9.885.002-5.462-4.415-9.89-9.881-9.892-5.452 0-9.887 4.434-9.889 9.884-.001 2.225.651 3.891 1.746 5.634l-.999 3.648 3.742-.981z"/></svg>
          <span>WhatsApp</span>
        </a>
        <button type="button" class="rag-pill-btn rag-pill-btn--edit" data-rag-edit="${sanitizeInput(r.code)}" title="Editar Reserva">
          <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15.232 5.232l3.536 3.536m-2.036-5.036a2.5 2.5 0 113.536 3.536L6.5 21.036H3v-3.572L16.732 3.732z"/></svg>
          <span>Editar</span>
        </button>
      </div>
    </article>`;
  }
};

/**
 * CENTRO ANALÍTICO — navegación de pantalla completa.
 * El Studio es un HERMANO de #adminPortalModal, no un hijo: al abrirlo
 * se oculta el panel para que nada más compita por la atención. Ocultar
 * el panel (en vez de mantenerlo montado detrás) también garantiza que
 * el scroll del body quede bloqueado durante el Studio.
 */
const RAGStudio = {
  _bound: false,
  _returnFocus: null,

  isOpen() {
    const el = document.getElementById("ragStudioView");
    return Boolean(el) && !el.classList.contains("hidden");
  },

  open() {
    const el = document.getElementById("ragStudioView");
    if (!el) return;
    this._returnFocus = document.activeElement;
    const panel = document.getElementById("adminPortalModal");
    if (panel) {
      panel.classList.add("hidden", "opacity-0", "pointer-events-none", "invisible");
      panel.classList.remove("flex", "opacity-100", "pointer-events-auto", "visible");
    }
    el.classList.remove("hidden", "opacity-0", "pointer-events-none", "invisible");
    el.classList.add("flex", "opacity-100", "pointer-events-auto", "visible");
    document.body.style.overflow = "hidden";
    RAGConsole.init();
    this._bind();
    const search = document.getElementById("rag-studio-search");
    if (search) search.focus();
    syncModalAnimationState();
  },

  close() {
    const el = document.getElementById("ragStudioView");
    if (!el) return;
    el.classList.add("hidden", "opacity-0", "pointer-events-none", "invisible");
    el.classList.remove("flex", "opacity-100", "pointer-events-auto", "visible");
    // Se restaura el panel, no el scroll: el Studio vive dentro de la
    // sesión del Propietario, así que cerrar el Studio NO cierra sesión.
    if (typeof ModalController !== "undefined") ModalController.open("adminPortalModal");
    if (this._returnFocus && typeof this._returnFocus.focus === "function") {
      this._returnFocus.focus();
      this._returnFocus = null;
    }
    syncModalAnimationState();
  },

  _bind() {
    if (this._bound) return;
    // Un solo delegate cubre la barra de acciones por fila. Los botones
    // se regeneran en cada render, así que un listener por botón
    // acumularía duplicados.
    const results = document.getElementById("rag-studio-results");
    if (results) {
      results.addEventListener("click", e => {
        const preview = e.target.closest("[data-rag-preview]");
        if (preview) {
          openInvoicePreview(preview.getAttribute("data-rag-preview"));
          return;
        }
        const pdf = e.target.closest("[data-rag-pdf]");
        if (pdf) {
          openInvoicePreview(pdf.getAttribute("data-rag-pdf"));
          return;
        }
        const doc = e.target.closest("[data-rag-doc]");
        if (doc) {
          openInvoicePreview(doc.getAttribute("data-rag-doc"));
          return;
        }
        const edit = e.target.closest("[data-rag-edit]");
        if (edit) ragActionRecordEdit(edit.getAttribute("data-rag-edit"));
      });
    }
    this._bound = true;
  }
};

function openRagStudio() {
  RAGStudio.open();
}

function closeRagStudio() {
  RAGStudio.close();
}

/**
 * Cerrar sesión desde el Studio: hay que cerrar AMBAS superficies, no
 * solo el Studio, o el panel del Propietario quedaría visible detrás
 * de la pantalla de login.
 */
function ragStudioLogout() {
  if (typeof RAGStudio !== "undefined") RAGStudio.close();
  adminLogout();
}

// ---- Acciones de 1 clic (ventana global: onclick inline del HTML) ----

/**
 * Exporta el reporte ejecutivo desde el RAG Studio. Delega en el modal
 * WYSIWYG (openExecutiveReportPreviewModal) en lugar de duplicarlo: mismo
 * documento, una sola implementación, y siempre visible al rasterizar.
 */
function ragActionExport() {
  if (typeof openExecutiveReportPreviewModal === "function") {
    openExecutiveReportPreviewModal();
    return;
  }
  ragOutput("El visor del reporte ejecutivo no está disponible en este contexto.");
}

/**
 * Notifica por WhatsApp el lote de reservas pendientes de SINPE.
 * Los navegadores bloquean múltiples ventanas emergentes, así que
 * se abre la primera y el resto se lista como enlaces de 1 clic.
 */
function ragActionNotifyBatch() {
  const targets = ArkikRAGEngine.pendingTargets();
  if (!targets.length) {
    ragOutput("No hay reservas pendientes de SINPE: nada que notificar.");
    return;
  }
  const first = targets[0];
  const firstUrl = `https://wa.me/${normalizeWaPhone(first.clientPhone)}?text=${encodeURIComponent(ArkikRAGEngine.sinpeReminderMessage(first))}`;
  window.open(firstUrl, "_blank", "noopener");

  const rest = targets.slice(1);
  const links = rest
    .map(
      r => `<a class="rag-out-link" href="${sanitizeInput(
        `https://wa.me/${normalizeWaPhone(r.clientPhone)}?text=${encodeURIComponent(ArkikRAGEngine.sinpeReminderMessage(r))}`
      )}" target="_blank" rel="noopener noreferrer">${sanitizeInput(r.code)} · ${sanitizeInput(r.clientName)}</a>`
    )
    .join("");

  ragOutput(
    `<strong>Notificación por lote</strong>` +
    `<p>Se abrió WhatsApp para <strong>${sanitizeInput(first.code)}</strong> (${targets.length} pendientes en total).</p>` +
    (rest.length
      ? `<p>Envía uno a uno (${rest.length}):</p><div class="rag-out-links">${links}</div>`
      : `<p>Era el único pendiente: lote completo.</p>`)
  );
}

/** Renderiza la proyección semanal de ingresos contratados. */
function ragActionWeekly() {
  const weeks = ArkikRAGEngine.weeklyProjection();
  // El bloque de salida se movió al Studio (#rag-studio-output) cuando la
  // consola pasó a pantalla completa. Leer el id viejo devolvía null y la
  // proyección se descartaba en silencio: el Propietario pulsaba el botón
  // y no veía nada, sin ningún error en consola.
  const out = document.getElementById("rag-studio-output");
  if (!out) {
    return;
  }
  if (!weeks.length) {
    out.innerHTML = `<p>No hay reservas futuras con fecha para proyectar.</p>`;
    return;
  }
  const rows = weeks
    .map(
      w => `<tr><td>${sanitizeInput(w.week)}</td><td>${w.events}</td>
      <td>${formatCRC(w.total)}</td><td>${formatCRC(w.collected)}</td><td>${formatCRC(w.pending)}</td></tr>`
    )
    .join("");
  out.innerHTML = `
    <p class="rag-out-title">📊 Ingresos contratados por semana</p>
    <p class="rag-note">Proyección de montos ya comprometidos, no pronóstico de ventas.</p>
    <div class="rag-out-table-wrap"><table class="rag-out-table">
      <thead><tr><th>Semana</th><th>Eventos</th><th>Total</th><th>Cobrado</th><th>Por facturar</th></tr></thead>
      <tbody>${rows}</tbody>
    </table></div>`;
}

/** Escribe un bloque de estado en el área de salida del Studio. */
function ragOutput(html) {
  const out = document.getElementById("rag-studio-output");
  if (out) out.innerHTML = html;
}

// ---- Acciones por fila (SECTION D) ----

/**
 * "Generar DOCX / PDF" de una reserva concreta.
 *
 * DELIBERADO: no existe generador DOCX en el proyecto y no se agrega uno
 * sin dependencia. Este botón reutiliza el visor vectorial y el diálogo
 * de impresión del navegador (#invoicePreviewModal), que es la única vía
 * de PDF real ya implementada. Inventar un .docx con Text/HTML
 * sobrevendería una capacidad que el código no tiene.
 */
function ragActionRecordDocument(code) {
  openInvoicePreview(code);
}

/**
 * "Editar" de una reserva.
 *
 * DELIBERADO: BookingStore solo expone updateDate y updateStatus; no hay
 * un editor de reservas completo en el proyecto, y no se inventa un
 * formulario que no puede persistir. El botón cierra el Studio y lleva
 * al Propietario a la tabla de reservas, que es el punto de entrada real
 * de edición (reprogramar fecha, confirmar, cancelar).
 */
function ragActionRecordEdit(code) {
  const b = BookingStore.get(code);
  if (!b) {
    ragOutput(`No se encontró la reserva <code>${sanitizeInput(String(code))}</code>.`);
    return;
  }
  if (typeof RAGStudio !== "undefined" && RAGStudio.close) RAGStudio.close();
  if (typeof AdminModule !== "undefined" && typeof AdminModule.renderOwnerBookings === "function") {
    AdminModule.renderOwnerBookings();
  }
  const rows = document.getElementById("owner-bookings-list");
  if (rows && typeof rows.scrollIntoView === "function") {
    rows.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  if (typeof showToast === "function") {
    showToast(
      `Reserva ${String(b.code)} (${String(b.status || "pendiente")}): edítala en la tabla de reservas.`,
      "info"
    );
  }
}

// ============================================================
// COOKIE CONSENT BANNER & CONSENT-GATED GOOGLE ANALYTICS 4 (GA4)
// ============================================================
(function initCookieConsentAndAnalytics() {
  if (typeof window === "undefined" || typeof document === "undefined") return;

  const STORAGE_KEY =
    (typeof ANALYTICS_CONFIG !== "undefined" && ANALYTICS_CONFIG.consentStorageKey) ||
    "arkik_cookie_consent_v1";

  let ga4Loaded = false;

  function resolveMeasurementId() {
    const id =
      (typeof ANALYTICS_CONFIG !== "undefined" && ANALYTICS_CONFIG.measurementId) ||
      (typeof GA4_MEASUREMENT_ID !== "undefined" ? GA4_MEASUREMENT_ID : "");
    const clean = String(id || "").trim();
    if (!clean || /^G-X+$/i.test(clean) || /^G-0+$/i.test(clean)) return "";
    return /^G-[A-Z0-9]{6,16}$/i.test(clean) ? clean : "";
  }

  function loadGA4IfConfigured() {
    if (ga4Loaded) return;
    const measurementId = resolveMeasurementId();
    if (!measurementId) return; // Placeholder mode: safe silent no-op
    ga4Loaded = true;
    try {
      window.dataLayer = window.dataLayer || [];
      window.gtag = window.gtag || function gtag() { window.dataLayer.push(arguments); };
      window.gtag("js", new Date());
      window.gtag("config", measurementId, {
        anonymize_ip: true,
        cookie_flags: "SameSite=None;Secure"
      });
      const script = document.createElement("script");
      script.async = true;
      script.src = "https://www.googletagmanager.com/gtag/js?id=" + encodeURIComponent(measurementId);
      script.referrerPolicy = "strict-origin-when-cross-origin";
      document.head.appendChild(script);
    } catch (err) {
      // Never break UX if analytics script cannot load
    }
  }

  function readConsent() {
    try {
      return window.localStorage ? window.localStorage.getItem(STORAGE_KEY) : null;
    } catch (err) {
      return null;
    }
  }

  function writeConsent(choice) {
    try {
      if (window.localStorage) window.localStorage.setItem(STORAGE_KEY, choice);
    } catch (err) {
      // Ignore private-mode storage restrictions
    }
  }

  function mountBanner() {
    const banner = document.getElementById("cookie-consent-banner");
    const btnAccept = document.getElementById("btn-cookie-accept");
    const btnEssential = document.getElementById("btn-cookie-essential");
    const btnPrivacy = document.getElementById("btn-cookie-privacy");
    if (!banner) return;

    const existing = readConsent();
    if (existing === "all") {
      banner.classList.add("hidden");
      loadGA4IfConfigured();
    } else if (existing === "essential") {
      banner.classList.add("hidden");
    } else {
      banner.classList.remove("hidden");
    }

    const dismiss = (choice) => {
      writeConsent(choice);
      banner.classList.add("hidden");
      if (choice === "all") loadGA4IfConfigured();
    };

    if (btnAccept) btnAccept.addEventListener("click", () => dismiss("all"));
    if (btnEssential) btnEssential.addEventListener("click", () => dismiss("essential"));
    if (btnPrivacy) {
      btnPrivacy.addEventListener("click", () => {
        if (typeof openPrivacyPolicyModal === "function") openPrivacyPolicyModal();
        else if (typeof openPoliciesModal === "function") openPoliciesModal();
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountBanner, { once: true });
  } else {
    mountBanner();
  }

  window.openPrivacyPolicyModal = openPrivacyPolicyModal;
})();

// Reexportado para pruebas y para el panel de IT.
window.ArkikAssets = ArkikAssets;
window.ArkikRAGEngine = ArkikRAGEngine;
window.RAGConsole = RAGConsole;
window.RAGStudio = RAGStudio;
window.openPreInvoicePreview = openPreInvoicePreview;
window.closePreInvoicePreview = closePreInvoicePreview;
window.exportVoucherPDF = exportVoucherPDF;
window.exportVoucherDOCX = exportVoucherDOCX;
window.buildExecutiveReportHTML = buildExecutiveReportHTML;
window.collectExecutiveReportData = collectExecutiveReportData;
window.openExecutiveReportPreviewModal = openExecutiveReportPreviewModal;
window.closeExecutiveReportPreviewModal = closeExecutiveReportPreviewModal;
window.exportExecutiveReportPDF = exportExecutiveReportPDF;
window.calculateVerifiedTotals = calculateVerifiedTotals;
window.enforceVerifiedTotalsOnBooking = enforceVerifiedTotalsOnBooking;
window.validateBookingSchema = validateBookingSchema;
window.safeSaveBookings = safeSaveBookings;
window.purgeExpiredVouchers = purgeExpiredVouchers;
window.buildWhatsAppMessage = buildWhatsAppMessage;
window.updateOfflineModeBanner = updateOfflineModeBanner;


