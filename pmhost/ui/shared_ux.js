/* Shared Vanilla JS UX Contract for pmhost (App 1 /, App 2 /slo)
 * Implements:
 * 1. Bidirectional URL Query State (readHostUrlState, syncHostStateToUrl, rewriteNavLinks)
 * 2. Strict Open-Redirect Return URL Validator (validateReturnUrl)
 * 3. Subsystem Focus Band Mapping (FOCUS_TO_BAND_ID) & Source Normalization
 */
(function (global) {
  "use strict";

  const HOST_DEFAULTS = Object.freeze({
    window: "60",
    refresh: "2000",
    source: "auto",
    host: "",
    focus: "",
    from_fleet: ""
  });

  const ALLOWED_WINDOW = new Set(["30", "60", "120", "300", "600", "900", "1800", "3600"]);
  const ALLOWED_REFRESH = new Set(["0", "500", "1000", "2000", "5000", "10000"]);
  const ALLOWED_SOURCES = new Set([
    "auto",
    "pcp",
    "sim:healthy",
    "sim:cpu_bound",
    "sim:memory_pressure",
    "sim:disk_bottleneck",
    "sim:network_saturation",
    "sim:gpu_saturation",
    "sim:stale_unknown"
  ]);
  const LEGACY_MODE_TO_SOURCE = Object.freeze({
    live: "auto",
    io_stall: "sim:disk_bottleneck",
    mem_thrash: "sim:memory_pressure",
    dpc_storm: "sim:cpu_bound",
    stale_unknown: "sim:stale_unknown"
  });
  const SOURCE_TO_PRESET = Object.freeze({
    auto: "live",
    pcp: "live",
    "sim:healthy": "live",
    "sim:cpu_bound": "dpc_storm",
    "sim:memory_pressure": "mem_thrash",
    "sim:disk_bottleneck": "io_stall",
    "sim:network_saturation": "io_stall",
    "sim:gpu_saturation": "dpc_storm",
    "sim:stale_unknown": "stale_unknown"
  });
  const HOST_RE = /^[a-zA-Z0-9._-]{1,64}$/;

  const FOCUS_TO_BAND_ID = Object.freeze({
    slo: "band-1",
    verdict: "band-1",
    memory: "band-3",
    mem: "band-3",
    cpu: "band-4",
    compute: "band-4",
    storage: "band-5",
    disk: "band-5",
    io: "band-5",
    network: "band-6",
    net: "band-6",
    gpu: "band-7",
    accelerator: "band-7",
    holistic: "holistic-six-lens-strip",
    posture: "holistic-six-lens-strip"
  });

  function validateReturnUrl(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) return "";
    if (rawUrl.indexOf("\\") !== -1) return "";
    try {
      const parsed = new URL(rawUrl.trim(), global.location.origin);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      if (parsed.username || parsed.password) return "";
      const host = parsed.hostname.toLowerCase();
      const allowedHosts = new Set(["127.0.0.1", "localhost", (global.location.hostname || "").toLowerCase()]);
      if (!allowedHosts.has(host)) return "";
      const allowedPorts = new Set(["8775", String(global.location.port || "")]);
      if (!allowedPorts.has(String(parsed.port || ""))) return "";
      const allowedPaths = new Set(["/", "/slo", "/posture"]);
      if (!allowedPaths.has(parsed.pathname)) return "";
      parsed.username = "";
      parsed.password = "";
      return parsed.origin + parsed.pathname + parsed.search + parsed.hash;
    } catch (_e) {
      return "";
    }
  }

  function normalizeHostSource(rawSource, rawMode) {
    const s = String(rawSource || "").trim().toLowerCase();
    if (ALLOWED_SOURCES.has(s)) return s;
    if (Object.prototype.hasOwnProperty.call(LEGACY_MODE_TO_SOURCE, s)) {
      return LEGACY_MODE_TO_SOURCE[s];
    }
    const m = String(rawMode || "").trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(LEGACY_MODE_TO_SOURCE, m)) {
      return LEGACY_MODE_TO_SOURCE[m];
    }
    if (ALLOWED_SOURCES.has(m)) return m;
    return HOST_DEFAULTS.source;
  }

  function sourceToPresetKey(source) {
    const norm = normalizeHostSource(source, "");
    return SOURCE_TO_PRESET[norm] || "live";
  }

  function presetKeyToSource(presetKey) {
    const k = String(presetKey || "").trim().toLowerCase();
    if (ALLOWED_SOURCES.has(k)) return k;
    return LEGACY_MODE_TO_SOURCE[k] || "auto";
  }

  function readHostUrlState(searchStr) {
    const qs = typeof searchStr === "string" ? searchStr : global.location.search;
    const params = new URLSearchParams(qs);
    const out = Object.assign({}, HOST_DEFAULTS);

    const rawWin = (params.get("window") || "").trim();
    if (ALLOWED_WINDOW.has(rawWin)) {
      out.window = rawWin;
    }

    const rawRefresh = (params.get("refresh") || "").trim();
    if (ALLOWED_REFRESH.has(rawRefresh)) {
      out.refresh = rawRefresh;
    }

    out.source = normalizeHostSource(params.get("source"), params.get("mode"));

    const rawHost = (params.get("host") || "").trim();
    if (rawHost && HOST_RE.test(rawHost)) {
      out.host = rawHost;
    }

    const rawFocus = (params.get("focus") || "").trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(FOCUS_TO_BAND_ID, rawFocus)) {
      out.focus = rawFocus;
    }

    const rawReturn = params.get("from_fleet") || params.get("return_url") || "";
    out.from_fleet = validateReturnUrl(rawReturn);

    return out;
  }

  function serializeHostParams(state) {
    const params = new URLSearchParams();
    const keys = ["window", "refresh", "source", "host", "focus", "from_fleet"];
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      const val = state && state[k] != null ? String(state[k]).trim() : HOST_DEFAULTS[k];
      if (!val || val === HOST_DEFAULTS[k]) continue;
      params.set(k, val);
    }
    return params.toString();
  }

  function rewriteNavLinks(queryStr) {
    const qs = typeof queryStr === "string"
      ? queryStr.replace(/^\?/, "")
      : global.location.search.replace(/^\?/, "");
    const links = global.document.querySelectorAll('a[data-preserve-query="true"]');
    links.forEach(function (a) {
      let basePath = a.getAttribute("data-base-href");
      if (!basePath) {
        const rawHref = a.getAttribute("href") || "/";
        basePath = rawHref.split("?")[0].split("#")[0] || "/";
        a.setAttribute("data-base-href", basePath);
      }
      const hashPart = a.getAttribute("data-preserve-hash") || "";
      a.setAttribute("href", basePath + (qs ? "?" + qs : "") + hashPart);
    });
  }

  function syncHostStateToUrl(state) {
    const qs = serializeHostParams(state);
    const nextUrl = global.location.pathname + (qs ? "?" + qs : "") + (global.location.hash || "");
    try {
      global.history.replaceState(null, "", nextUrl);
    } catch (_e) {
      // Ignore in restricted history contexts
    }
    rewriteNavLinks(qs);
    return qs;
  }

  function applyFocusHighlight(focusKey) {
    const bandId = FOCUS_TO_BAND_ID[String(focusKey || "").toLowerCase()];
    if (!bandId) return false;
    const el = global.document.getElementById(bandId);
    if (!el) return false;
    el.classList.add("focus-highlight");
    try {
      el.scrollIntoView({ behavior: "smooth", block: "center" });
    } catch (_e) {
      el.scrollIntoView();
    }
    return true;
  }

  const api = {
    HOST_DEFAULTS: HOST_DEFAULTS,
    FOCUS_TO_BAND_ID: FOCUS_TO_BAND_ID,
    validateReturnUrl: validateReturnUrl,
    normalizeHostSource: normalizeHostSource,
    sourceToPresetKey: sourceToPresetKey,
    presetKeyToSource: presetKeyToSource,
    readHostUrlState: readHostUrlState,
    serializeHostParams: serializeHostParams,
    syncHostStateToUrl: syncHostStateToUrl,
    rewriteNavLinks: rewriteNavLinks,
    applyFocusHighlight: applyFocusHighlight
  };

  global.PMHostUX = api;
  global.FOCUS_TO_BAND_ID = FOCUS_TO_BAND_ID;
  global.validateReturnUrl = validateReturnUrl;
  global.readHostUrlState = readHostUrlState;
  global.syncHostStateToUrl = syncHostStateToUrl;
  global.rewriteNavLinks = rewriteNavLinks;
})(window);
