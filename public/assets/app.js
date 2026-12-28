(() => {
  const state = window.__FCC_STATE__ || {
    locale: "en-US",
    rtl: false,
    supportedLocales: ["en-US"],
    messages: {},
    csrfToken: "",
    user: null,
    apiBase: "/api/v1",
  };

  const root = document.getElementById("app");
  const overlay = document.getElementById("overlayHost");

  const TOKEN_SCOPE = "scan:read scan:write report:read";
  const FINISHED = ["completed", "partial", "failed", "cancelled"];
  const LOCALE_NAMES = {
    "en-US": "English (US)",
    "tr-TR": "Türkçe",
    "es-ES": "Español",
    "fr-FR": "Français",
    "de-DE": "Deutsch",
    "it-IT": "Italiano",
    "pt-BR": "Português (Brasil)",
    "nl-NL": "Nederlands",
    "ar-SA": "العربية",
    "ru-RU": "Русский",
  };

  let shownView = null; // "splash", "login" or "app"
  let sessionEpoch = 0; // changes with every login, logout and expiry; older responses are dropped
  let localeRequest = 0;
  let menuOpen = false;
  let currentSection = "scan";
  let sectionObserver = null;
  let dialog = null;
  let notice = null;

  const drafts = {}; // form values by element id, kept across render()
  let draftOwner = null;
  const errors = new Map(); // element id -> message function
  const busy = new Set(); // names of the actions waiting for the server
  const focusBeforeBusy = new Map();
  const repaints = new WeakMap();

  // ── Text ────────────────────────────────────────────────────
  const t = (key, fallback, vars = {}) =>
    String(state.messages[key] || fallback || key)
      .replace(/\{(\w+)\}/g, (all, name) => (name in vars ? String(vars[name]) : all));

  /** A message that is translated when it is shown, so it follows a language change. */
  const msg = (key, fallback, vars) => () => t(key, fallback, vars);
  const textOf = (message) => (typeof message === "function" ? message() : String(message));

  // Gregorian calendar and Latin digits in Arabic, in every browser.
  const intlLocale = () => (state.locale === "ar-SA" ? "ar-SA-u-ca-gregory-nu-latn" : state.locale);
  const formatNumber = (value) => new Intl.NumberFormat(intlLocale()).format(Number(value || 0));

  /** Date and time parts of a timestamp; the time never breaks from its zone on screen. */
  const splitTimestamp = (value) => {
    if (!value) {
      return ["-", ""];
    }

    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return [String(value), ""];
    }

    const parts = new Intl.DateTimeFormat(intlLocale(), {
      year: "numeric", month: "short", day: "numeric",
      hour: "2-digit", minute: "2-digit", hourCycle: "h23",
      timeZone: "UTC", timeZoneName: "short",
    }).formatToParts(date);
    const hour = parts.findIndex((part) => part.type === "hour");
    const join = (list) => list.map((part) => part.value).join("");
    // Russian: the year mark "г." stays with its year.
    return [join(parts.slice(0, hour)).replace(" г.", "\u00a0г."), join(parts.slice(hour))];
  };

  const formatTimestamp = (value) => splitTimestamp(value).join("");

  /** The database stores UTC as "2026-12-28 02:00:00"; without the zone it would be read as local time. */
  const utcTimestamp = (value) =>
    /^\d{4}-\d\d-\d\d \d\d:\d\d(:\d\d)?$/.test(value || "") ? `${value.replace(" ", "T")}Z` : value;

  // ── DOM ─────────────────────────────────────────────────────
  const byId = (id) => document.getElementById(id);

  const clear = (el) => {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  };

  const setAttributes = (el, attrs) => {
    Object.entries(attrs).forEach(([name, value]) => {
      if (value !== undefined && value !== null && value !== false) {
        el.setAttribute(name, value === true ? "" : value);
      }
    });
    return el;
  };

  const create = (tag, className, text, attrs = {}) => {
    const el = document.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (text !== undefined) {
      el.textContent = text;
    }
    return setAttributes(el, attrs);
  };

  /** Appends nodes and strings; empty values and nested lists are allowed. */
  const add = (el, ...children) => {
    el.append(...children.flat(Infinity).filter((child) => child || child === 0));
    return el;
  };

  const svg = (className, viewBox, shapes) => {
    const make = (tag, attrs) => setAttributes(document.createElementNS("http://www.w3.org/2000/svg", tag), attrs);
    const el = make("svg", { class: className, viewBox, "aria-hidden": "true" });
    shapes.forEach(([tag, attrs]) => el.appendChild(make(tag, attrs)));
    return el;
  };

  const path = (d, attrs) => ["path", { d, ...attrs }];
  const circle = (cx, cy, r) => ["circle", { cx, cy, r }];
  const rect = (x, y, width, height, rx, attrs) => ["rect", { x, y, width, height, rx, ...attrs }];

  const ICONS = {
    check: [path("M4 12.5l5 5L20 6.5")],
    x: [path("M6 6l12 12M18 6L6 18")],
    alert: [path("M12 3.5L2.5 20h19L12 3.5z"), path("M12 10v4.5M12 17.2v.1")],
    error: [circle(12, 12, 9), path("M12 7.5v5.5M12 16.4v.1")],
    info: [circle(12, 12, 9), path("M12 11v5.5M12 7.6v.1")],
    half: [circle(12, 12, 8.5), path("M12 3.5a8.5 8.5 0 0 1 0 17z", { fill: "currentColor" })],
    minus: [path("M5 12h14")],
    clock: [circle(12, 12, 8.5), path("M12 7v5l3.5 2")],
    ext: [path("M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5")],
    globe: [circle(12, 12, 9), path("M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18")],
    key: [circle(8, 15, 4.5), path("M11.2 11.8L20 3M16.5 6.5l3 3")],
    out: [path("M14 4H6a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h8M10 12h11M17.5 8.5L21 12l-3.5 3.5")],
    menu: [path("M4 7h16M4 12h16M4 17h16")],
    pause: [path("M8.5 5v14M15.5 5v14")],
    play: [path("M7 4.5l12 7.5-12 7.5z")],
    down: [path("M12 4v11M7.5 11L12 15.5 16.5 11M5 20h14")],
    map: [
      path("M12 4v5M5 15v-2.5h14V15M12 9v6"),
      rect(9.5, 2.5, 5, 4, 1), rect(2.5, 16, 5, 5, 1), rect(9.5, 16, 5, 5, 1), rect(16.5, 16, 5, 5, 1),
    ],
    paste: [rect(5, 5, 14, 16, 1.5), path("M9 5V3h6v2M9 11h6M9 15h6")],
  };

  const icon = (name, flip = false) => svg(flip ? "i flip" : "i", "0 0 24 24", ICONS[name]);

  const mark = () => svg("mark-sq", "0 0 36 36", [
    rect(0, 0, 36, 36, 7, { fill: "#0B4A5F" }),
    rect(7, 8, 16, 4, 1, { fill: "#FFFFFF" }),
    rect(7, 16, 5, 4, 1, { fill: "#FFFFFF" }),
    rect(14, 13.5, 15, 9, 1.5, { fill: "#FFE27A" }),
    rect(7, 24, 20, 4, 1, { fill: "#FFFFFF" }),
  ]);

  const spinner = () => create("span", "spin", undefined, { "aria-hidden": "true" });

  /** Fades the edge of a sideways scroller while content continues past it. */
  const markEdges = (el) => {
    const max = el.scrollWidth - el.clientWidth;
    const at = Math.abs(el.scrollLeft); // negative in right-to-left layouts
    el.dataset.more = [at > 1 && "start", at < max - 1 && "end"].filter(Boolean).join(" ");
  };

  const watchEdges = (el) => {
    el.addEventListener("scroll", () => markEdges(el), { passive: true });
    new ResizeObserver(() => markEdges(el)).observe(el);
    document.fonts?.ready.then(() => markEdges(el));
  };

  /** Width of the container that the stylesheet queries, not of the window. */
  const appWidth = () => root.getBoundingClientRect().width;

  // ── Focus ───────────────────────────────────────────────────
  const captureFocus = () => {
    const el = document.activeElement;
    if (!el || el === document.body || el === root) {
      return null;
    }
    return {
      el,
      id: el.id,
      panel: el.closest(".panel")?.id,
      selection: el.matches("input, textarea") && el.selectionStart !== null ? [el.selectionStart, el.selectionEnd] : null,
    };
  };

  /** Returns focus to the element or its replacement, else to the heading of its panel. */
  const restoreFocus = (saved) => {
    if (!saved || (saved.el === document.activeElement && saved.el.isConnected && !saved.el.disabled)) {
      return;
    }

    const el = saved.id ? byId(saved.id) : saved.el;
    if (el && el.isConnected && !el.disabled && el.getClientRects().length > 0) {
      el.focus({ preventScroll: true });
      if (saved.selection && el !== saved.el) {
        el.setSelectionRange(...saved.selection);
      }
      return;
    }

    const heading = byId(`${saved.panel}-h`);
    if (heading) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    }
  };

  const keepFocus = (change) => {
    const saved = captureFocus();
    change();
    restoreFocus(saved);
  };

  // ── Server ──────────────────────────────────────────────────
  // Catalog keys by error code. The server answers in the language of the user profile, which can
  // differ from the language chosen on screen, and some of its messages are English only.
  const SERVER_MESSAGES = {
    unauthorized: "error.unauthorized",
    auth_failed: "error.auth_failed",
    forbidden: "error.forbidden",
    csrf_invalid: "error.csrf_invalid",
    rate_limited: "error.rate_limited",
    validation_error: "error.validation",
    not_found: "error.not_found",
    limit_exceeded: "error.limit_exceeded",
    scan_create_failed: "error.scan_create_failed",
    report_export_failed: "error.report_export_failed",
    sitemap_discovery_failed: "error.sitemap_failed",
    bulk_import_failed: "error.bulk_import_failed",
    tag_create_failed: "error.validation",
    schedule_create_failed: "error.validation",
    update_check_failed: "error.internal",
    update_approval_failed: "error.update_approve",
    update_revoke_failed: "error.update_revoke",
    internal_error: "error.internal",
  };

  const requestError = (message, status) => {
    const error = new Error(textOf(message));
    error.text = message;
    error.status = status;
    return error;
  };

  const networkError = () =>
    requestError(msg("error.network", "Could not reach the server. Check your connection and try again."));

  /** For an answer without a message of its own. The code of a successful response explains nothing. */
  const statusMessage = (response) => (response.ok
    ? t("error.unexpected_response", "The server sent an unexpected response.")
    : `HTTP ${response.status}`);

  /** The request belongs to a session that is over; nothing is left to report. */
  const abandoned = () => Object.assign(new Error("Session ended."), { abandoned: true });

  /**
   * @param {object} options session: whether the answer belongs to the current session;
   *   file: the answer is a download, returned as { blob, name } instead of the JSON envelope.
   */
  const api = async (method, path, body, extraHeaders = {}, { session = true, file = false } = {}) => {
    const epoch = sessionEpoch;
    const headers = {
      Accept: file ? "*/*" : "application/json",
      ...extraHeaders,
    };

    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }

    const response = await fetch(`${state.apiBase}${path}`, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    }).catch(() => null);
    // Without a file name it is something else, like the login page of a proxy.
    const name = file && response?.ok && /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") || "")?.[1];
    const blob = name ? await response.blob().catch(() => null) : null;
    const json = name ? null : await response?.json().catch(() => null);

    if (session && epoch !== sessionEpoch) {
      throw abandoned();
    }
    if (!response || (name && !blob)) {
      throw networkError();
    }
    if (session && response.status === 401) {
      endSession(msg("error.session_ended", "Your session has ended. Log in again."), "warning");
      throw abandoned();
    }
    if (blob) {
      return { blob, name };
    }
    if (file || !response.ok || !json || json.success !== true) {
      const error = json?.error || {};
      const key = SERVER_MESSAGES[error.code];
      throw requestError(
        () => (key ? t(key, error.message) : error.message || statusMessage(response)),
        response.status
      );
    }

    return json;
  };

  const notifyError = (error) => {
    if (!error?.abandoned) {
      notify(error?.text || error?.message || String(error), "error");
    }
  };

  // ── Messages ────────────────────────────────────────────────
  const NOTICE_ICONS = { success: "check", error: "error", warning: "alert", info: "info" };

  const closeNotice = () => {
    if (!notice) {
      return;
    }
    const { box, timer, cameFrom } = notice;
    const hadFocus = box.contains(document.activeElement);
    clearTimeout(timer);
    box.remove();
    notice = null;
    if (hadFocus) {
      restoreFocus(cameFrom);
    }
  };

  const notify = (message, type = "success") => {
    closeNotice();

    const kind = NOTICE_ICONS[type] ? type : "info";
    const box = create("div", `toast ${kind}`);
    const text = create("p", "", textOf(message));
    const close = iconButton("x", t("action.close", "Close"), closeNotice);
    add(box, icon(NOTICE_ICONS[kind]), text, close);

    const current = { box, message, text, close };
    notice = current;
    box.addEventListener("focusin", ({ relatedTarget: from }) => {
      if (from && !box.contains(from)) {
        current.cameFrom = { el: from, id: from.id, panel: from.closest(".panel")?.id };
      }
    });
    // The region announces the message, politely or at once; a role on the box would do it again.
    byId(["error", "warning"].includes(kind) ? "noticeAlert" : "noticeStatus").appendChild(box);

    if (kind === "success") {
      // Nobody sees a message behind an open dialog, so its time starts when the dialog closes.
      const expire = () => {
        if (dialog) {
          current.timer = setTimeout(expire, 5000);
        } else {
          closeNotice();
        }
      };
      current.timer = setTimeout(expire, 5000);
    }
  };

  const translateNotice = () => {
    if (notice) {
      notice.text.textContent = textOf(notice.message);
      notice.close.setAttribute("aria-label", t("action.close", "Close"));
    }
  };

  // ── Buttons and fields ──────────────────────────────────────
  const iconButton = (name, label, onClick, attrs = {}) => {
    const btn = add(create("button", "icon-btn", undefined, { type: "button", "aria-label": label, ...attrs }), icon(name));
    btn.addEventListener("click", onClick);
    return btn;
  };

  /**
   * @param {object} options action: name in `busy` that turns the button into its waiting state;
   *   locked: disabled for another reason (value or function); extra: text for screen readers only.
   */
  const button = (label, { kind, icon: iconName, flip, type = "button", action, busyLabel, locked, extra, onClick, ...attrs } = {}) => {
    const btn = create("button", kind ? `btn ${kind}` : "btn", undefined, { type, ...attrs });
    let painted = null;
    const paint = () => {
      const waiting = busy.has(action);
      const disabled = Boolean(waiting || (typeof locked === "function" ? locked() : locked));
      if (painted === `${waiting} ${disabled}`) {
        return;
      }
      painted = `${waiting} ${disabled}`;
      btn.disabled = disabled;
      // Keeps its width while it waits, so the controls next to it stay in place.
      const { width } = btn.getBoundingClientRect();
      btn.style.minWidth = waiting && width ? `min(${width}px, 100vw - 64px)` : "";
      if (waiting) {
        btn.setAttribute("aria-busy", "true");
      } else {
        btn.removeAttribute("aria-busy");
      }
      clear(btn);
      add(
        btn,
        waiting ? spinner() : iconName && icon(iconName, flip),
        add(create("span", "", waiting && busyLabel ? busyLabel : label), extra && create("span", "sr", extra))
      );
    };
    paint();
    repaints.set(btn, paint);
    if (onClick) {
      btn.addEventListener("click", onClick);
    }
    return btn;
  };

  /** Starts or ends the waiting state of an action: its buttons, its fields and the focus they had. */
  const setBusy = (action, on) => {
    if (on) {
      focusBeforeBusy.set(action, captureFocus());
      busy.add(action);
    } else {
      busy.delete(action);
    }
    document.querySelectorAll("button").forEach((btn) => repaints.get(btn)?.());
    document.querySelectorAll(`[data-lock="${action}"]`).forEach((el) => {
      el.disabled = on;
    });
    if (!on) {
      const active = document.activeElement;
      if (!active || active === document.body || active.disabled) {
        restoreFocus(focusBeforeBusy.get(action));
      }
      focusBeforeBusy.delete(action);
    }
  };

  /**
   * Builds an input, select or textarea with its kept value.
   * @param {object} options lock: action that disables the field while it runs; locked: always disabled.
   */
  const control = (tag, id, { value = "", options = [], lock, locked, className, ...attrs } = {}) => {
    const el = create(tag, className, undefined, { id, "data-lock": lock, ...attrs });
    options.forEach(([optionValue, label, lang]) => {
      el.appendChild(create("option", "", label, { value: optionValue, lang }));
    });
    el.value = drafts[id] ?? value;
    el.disabled = Boolean(locked || busy.has(lock));
    return el;
  };

  const checkbox = (id, label, locked) => {
    const input = create("input", "", undefined, { type: "checkbox", id });
    input.checked = Boolean(drafts[id]);
    input.disabled = Boolean(locked);
    return add(create("label", "check"), input, create("span", "", label));
  };

  const drawError = (el) => {
    const { id } = el;
    const message = errors.get(id);
    byId(`${id}-err`)?.remove();
    if (message) {
      el.after(add(create("p", "err", undefined, { id: `${id}-err` }), icon("error"), create("span", "", textOf(message))));
      el.setAttribute("aria-invalid", "true");
    } else {
      el.removeAttribute("aria-invalid");
    }
    const describedBy = [message && `${id}-err`, el.dataset.hint].filter(Boolean).join(" ");
    if (describedBy) {
      el.setAttribute("aria-describedby", describedBy);
    } else {
      el.removeAttribute("aria-describedby");
    }
  };

  const setError = (id, message) => {
    if (message) {
      errors.set(id, message);
    } else if (!errors.delete(id)) {
      return;
    }
    const el = byId(id);
    if (el) {
      drawError(el);
    }
  };

  /** Shows the message of every empty field and moves focus to the first one. */
  const requireFields = (checks) => {
    checks.forEach(([id, filled, message]) => setError(id, filled ? null : message));
    const firstEmpty = checks.find(([, filled]) => !filled);
    if (firstEmpty) {
      byId(firstEmpty[0])?.focus();
    }
    return !firstEmpty;
  };

  const field = (label, el, hint) => {
    const box = add(create("div", "f"), create("label", "", label, { for: el.id }), el);
    if (hint) {
      el.dataset.hint = `${el.id}-hint`;
      box.appendChild(create("p", "hint", hint, { id: `${el.id}-hint` }));
    }
    el.addEventListener("input", () => setError(el.id, null));
    drawError(el);
    return box;
  };

  const saveDrafts = () => {
    root.querySelectorAll("form input[id], form select[id], form textarea[id]").forEach((el) => {
      if (!["loginPassword", "loginOtp"].includes(el.id)) {
        drafts[el.id] = el.type === "checkbox" ? el.checked : el.value;
      }
    });
  };

  const setFieldValue = (id, value) => {
    drafts[id] = value;
    setError(id, null);
    const el = byId(id);
    if (el) {
      el.value = value;
    }
  };

  const lines = (value) => value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);

  const sanitizeKeywordList = (raw) => {
    return raw
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
  };

  // ── Panels, notes and badges ────────────────────────────────
  const panel = (id, title, { subtitle, className } = {}, ...children) => add(
    create("section", className ? `panel ${className}` : "panel", undefined, { id, "aria-labelledby": `${id}-h` }),
    add(create("div", "panel-h"), create("h2", "", title, { id: `${id}-h` }), subtitle && create("p", "", subtitle)),
    children
  );

  const note = (text, { kind, icon: iconName = "info", title } = {}) => add(
    create("div", kind ? `note ${kind}` : "note", undefined, { role: kind === "error" ? "alert" : null }),
    icon(iconName),
    add(create("div"), title && create("strong", "", title), create("span", "", text))
  );

  const empty = (title, text) =>
    add(create("div", "empty"), create("strong", "", title), text && create("span", "", text));

  const loading = (text, rows = 3) => add(
    create("div", "stack", undefined, { role: "status" }),
    add(create("p", "loading-t"), spinner(), create("span", "", text)),
    [72, 90, 58, 80].slice(0, rows).map((width) => {
      const bar = create("span", "sk", undefined, { "aria-hidden": "true" });
      bar.style.width = `${width}%`;
      return bar;
    })
  );

  const loadError = (title, error) => {
    const message = textOf(error.text || error.message);
    const text = error.status
      ? `${message.replace(/([^.!?。؟])$/, "$1.")} ${t("error.reload_hint", "Reload the page to try again.")}`
      : message;
    return note(text, { kind: "error", icon: "error", title });
  };

  /** Label and value boxes; a value is text or a list of nodes. */
  const statList = (cells) => add(create("dl", "stats"), cells.map(([label, value, isText]) => add(
    create("div", "stat"),
    create("dt", "", label),
    add(create("dd", isText ? "txt" : ""), value)
  )));

  const BADGE_ICONS = {
    completed: "check", partial: "half", failed: "x", cancelled: "minus", pending: "clock",
    active: "play", paused: "pause",
    idle: "minus", update_available: "down", approved: "check", applied: "check", rolled_back: "alert",
  };

  const badge = (kind, label) => add(
    create("span", `badge ${kind}`),
    ["running", "applying"].includes(kind) ? spinner() : BADGE_ICONS[kind] && icon(BADGE_ICONS[kind]),
    create("span", "", label)
  );

  const statusBadge = (status) => {
    const labels = {
      pending: t("status.pending", "Pending"),
      running: t("status.running", "Running"),
      completed: t("status.completed", "Completed"),
      partial: t("status.partial", "Partial"),
      failed: t("status.failed", "Failed"),
      cancelled: t("status.cancelled", "Cancelled"),
    };
    const kind = status === "queued" ? "pending" : status; // the server queues a job before a worker takes it
    return labels[kind] ? badge(kind, labels[kind]) : badge("", String(status));
  };

  /** A list that loads by itself: waiting, error and data states share one host element. */
  const createFeed = ({ hostId, className, path: url, loadingRows, loadingText, errorTitle, draw }) => {
    let result = null; // { data } or { error }
    let latest = 0;
    const content = () => {
      if (!result) {
        return loading(loadingText(), loadingRows);
      }
      return result.error ? loadError(errorTitle(), result.error) : draw(result.data);
    };
    return {
      host: () => add(create("div", className, undefined, { id: hostId }), content()),
      reset: () => {
        result = null;
        latest += 1;
      },
      load: async () => {
        latest += 1;
        const request = latest;
        const next = await api("GET", url).then(({ data }) => ({ data }), (error) => ({ error }));
        const host = byId(hostId);
        if (request !== latest || next.error?.abandoned || !host) {
          return;
        }
        result = next;
        keepFocus(() => {
          clear(host);
          add(host, content());
        });
      },
    };
  };

  // ── Dialogs ─────────────────────────────────────────────────
  const closeDialog = () => {
    if (!dialog) {
      return;
    }
    const { el, opener } = dialog;
    dialog = null;
    el.close();
    el.remove();
    ["tokenName", "bulkText"].forEach((id) => errors.delete(id));
    restoreFocus(opener);
  };

  /** Opens a modal dialog, or replaces the content of the open one. */
  const showDialog = (title, { body, actions, focus }) => {
    const isNew = !dialog;
    if (isNew) {
      const el = create("dialog", "dialog", undefined, { "aria-labelledby": "dlg-t" });
      dialog = { el, opener: captureFocus() };
      el.addEventListener("close", () => {
        if (dialog?.el === el) {
          closeDialog();
        }
      });
      overlay.appendChild(el);
    }

    const { el } = dialog;
    clear(el);
    add(
      el,
      add(
        create("div", "dialog-h"),
        create("h2", "", title, { id: "dlg-t" }),
        iconButton("x", t("action.close", "Close"), closeDialog)
      ),
      body,
      add(create("div", "actions"), actions)
    );
    if (isNew) {
      el.showModal();
    }
    focus.focus();
    return el;
  };

  /** An error inside the open dialog; messages behind it cannot be read or closed. */
  const showDialogError = (el, error) => {
    el.querySelector(".note.error")?.remove();
    if (error) {
      el.querySelector(".dialog-h").after(note(textOf(error.text || error.message), { kind: "error", icon: "error" }));
    }
  };

  const cancelButton = () => button(t("action.cancel", "Cancel"), { kind: "secondary", onClick: closeDialog });

  // ── Roles ───────────────────────────────────────────────────
  const hasRole = (role) => {
    return Boolean(state.user && Array.isArray(state.user.roles) && state.user.roles.includes(role));
  };

  const isAdminUser = () => hasRole("admin");
  const canWrite = () => isAdminUser() || hasRole("analyst");

  // ── Scan ────────────────────────────────────────────────────
  let currentScan = null;
  let results = null; // { scan, rows, legacy, signature }, what the summary and the findings show
  let progress = { value: 0, text: "0/0" };
  let pollTimer = null;
  let pollFailed = false;
  let scanRun = 0; // the newest run owns the screen; answers of earlier runs are ignored

  const stopPolling = () => {
    clearInterval(pollTimer);
    pollTimer = null;
    pollFailed = false;
  };

  const resetScan = () => {
    stopPolling();
    scanRun += 1;
    currentScan = null;
    results = null;
    progress = { value: 0, text: "0/0" };
  };

  /** The two kinds of run share the progress bar and the results, so only one can be started at a time. */
  const isStarting = () => busy.has("startScan") || busy.has("runLegacy");

  const showProgress = (value, text) => {
    progress = { value, text };
    const bar = byId("scanProgress");
    if (bar) {
      bar.value = value;
      byId("progressText").textContent = text;
    }
  };

  const deterministicWorkerPool = async (items, worker, concurrency) => {
    const safeConcurrency = Math.max(1, Number(concurrency || 1));
    const queue = [...items];
    const output = [];

    const runners = Array.from({ length: Math.min(safeConcurrency, queue.length) }).map(async () => {
      while (queue.length > 0) {
        const item = queue.shift();
        if (item === undefined) {
          continue;
        }
        try {
          const value = await worker(item);
          output.push({ status: "fulfilled", value, item });
        } catch (error) {
          output.push({ status: "rejected", reason: error, item });
        }
      }
    });

    await Promise.all(runners);
    return output;
  };

  /** Pattern that finds a keyword in a title or URL, in the way the scanner matched it. */
  const keywordPattern = (keyword, isRegex) => {
    if (!keyword || keyword === "-") {
      return null;
    }
    try {
      return new RegExp(isRegex ? keyword : keyword.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&"), "giu");
    } catch (_error) {
      return null; // valid for the server, not for the browser
    }
  };

  const highlight = (text, pattern) => {
    const nodes = [];
    let from = 0;
    for (const match of pattern ? text.matchAll(pattern) : []) {
      if (match[0]) {
        nodes.push(text.slice(from, match.index), create("mark", "hit", match[0]));
        from = match.index + match[0].length;
      }
    }
    return [...nodes, text.slice(from)];
  };

  const newTabNote = () => ` (${t("report.new_tab", "opens in a new tab")})`;

  /** The parts of a finding, shared by the table row and the card. */
  const findingParts = (row, index) => {
    const pattern = keywordPattern(row.keyword, results?.scan.options?.keyword_mode === "regex");
    const sources = {
      wordpress_search: t("source.wordpress_search", "WordPress search"),
      wordpress_rest: t("source.wordpress_rest", "WordPress REST API"),
      generic_html: t("source.generic_html", "Page links"),
      legacy: t("source.legacy", "Legacy"),
    };

    let link = "-";
    if (row.url) {
      const address = add(create("bdi", "mono", undefined, { dir: "ltr" }), highlight(row.url, pattern));
      link = /^https?:/i.test(row.url)
        ? add(
          create("a", "ext any", undefined, { id: `finding-${index}`, href: row.url, target: "_blank", rel: "noopener noreferrer" }),
          address, icon("ext", true), create("span", "sr", newTabNote())
        )
        : address;
    }

    let severity = "-";
    if (row.severity !== null && row.severity !== undefined) {
      const bar = create("i", "", undefined, { "aria-hidden": "true" });
      bar.style.setProperty("--v", `${Number(row.severity)}%`);
      severity = add(create("div", "sev"), create("span", "", String(row.severity)), bar);
    }

    return {
      target: create("bdi", "mono", row.target || "-", { dir: "ltr" }),
      status: statusBadge(row.status || "failed"),
      keyword: pattern || (row.keyword && row.keyword !== "-")
        ? add(create("bdi", "kwm"), create("mark", "hit", row.keyword))
        : "-",
      title: add(create("bdi"), row.title ? highlight(row.title, pattern) : "-"),
      link,
      severity,
      source: row.source ? sources[row.source] || row.source : "-",
    };
  };

  const findingsTable = (rows) => {
    const headRow = add(create("tr"), [
      [t("table.target", "Target"), 18],
      [t("table.status", "Status"), 11],
      [t("table.keyword", "Keyword"), 9],
      [t("table.col_title", "Title"), 19],
      [t("table.url", "URL"), 22],
      [t("table.severity", "Severity"), 9],
      [t("table.source", "Source"), 12],
    ].map(([label, width]) => {
      const th = create("th", "", label, { scope: "col" });
      th.style.width = `${width}%`;
      return th;
    }));

    const body = add(create("tbody"), rows.map((row, index) => {
      const parts = findingParts(row, index);
      return add(
        create("tr"),
        add(create("th", "any", undefined, { scope: "row" }), parts.target),
        add(create("td"), parts.status),
        add(create("td"), parts.keyword),
        add(create("td", "title any"), parts.title),
        add(create("td"), parts.link),
        add(create("td"), parts.severity),
        add(create("td"), parts.source)
      );
    }));

    return add(
      create("div", "table-wrap", undefined, {
        id: "findingsScroll", role: "region", tabindex: "0",
        "aria-label": t("table.scroll_label", "Findings table, scrolls sideways"),
      }),
      add(create("table", "finds-t"), add(create("thead"), headRow), body)
    );
  };

  const findingsCards = (rows) => add(create("ul", "finds-c"), rows.map((row, index) => {
    const parts = findingParts(row, index);
    return add(
      create("li"),
      add(create("div", "fc-top"), add(create("strong", "any"), parts.target), parts.status),
      add(
        create("dl"),
        create("dt", "", t("table.col_title", "Title")), add(create("dd", "fc-title any"), parts.title),
        create("dt", "", t("table.keyword", "Keyword")), add(create("dd"), parts.keyword),
        create("dt", "", t("table.url", "URL")), add(create("dd"), parts.link),
        create("dt", "", t("table.severity", "Severity")), add(create("dd"), parts.severity),
        create("dt", "", t("table.source", "Source")), add(create("dd"), parts.source)
      )
    );
  }));

  /** @param {Array|null} rows null before the first scan */
  const renderResultsTable = (rows) => {
    const container = byId("resultTableHost");
    const scrolled = byId("findingsScroll")?.scrollLeft || 0;
    clear(container);

    if (rows === null) {
      add(container, empty(canWrite()
        ? t("table.before", "Findings appear here after you start a scan.")
        : t("stats.before", "No scan yet")));
    } else if (!rows.length) {
      // An unfinished scan has no result yet, which is not the same as finding nothing.
      add(container, FINISHED.includes(results.scan.status)
        ? empty(t("scan.no_results", "No results found."))
        : empty(statusBadge(results.scan.status).textContent));
    } else if (appWidth() < 720) {
      add(container, findingsCards(rows));
    } else {
      const wrap = findingsTable(rows);
      add(container, wrap);
      wrap.scrollLeft = scrolled;
      watchEdges(wrap);
    }
  };

  /** Saves a report. Fetched here and not opened in a tab, where an error would be shown as JSON. */
  const downloadReport = async (scanId, format) => {
    const action = `export-${format}`;
    setBusy(action, true);
    try {
      const { blob, name } = await api("GET", `/reports/${scanId}.${format}`, undefined, {}, { file: true });
      const url = URL.createObjectURL(blob);
      const link = create("a", "", undefined, { href: url, download: name, hidden: true });
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000); // some browsers read it later
    } catch (error) {
      notifyError(error);
    } finally {
      setBusy(action, false);
    }
  };

  const exportButtons = (scan) => add(
    create("div", "exports", undefined, { id: "exportHost" }),
    create("h3", "", t("report.exports", "Exports")),
    add(create("ul"), ["csv", "json", "xlsx", "pdf"].map((format) => add(create("li"), button(format.toUpperCase(), {
      kind: "secondary",
      id: `export-${format}`,
      action: `export-${format}`,
      onClick: () => downloadReport(scan.id, format),
    }))))
  );

  const summaryPanel = () => {
    const title = t("stats.title", "Scan Summary");
    if (!results) {
      return panel("summary", title, {},
        add(create("div", "", undefined, { id: "statsHost" }), empty(
          t("stats.before", "No scan yet"),
          canWrite() && t("stats.before_hint", "Enter targets and start a scan to see its summary.")
        )),
        create("div", "", undefined, { id: "exportHost", hidden: true })
      );
    }

    const { scan, legacy } = results;
    const count = (name) => Number(scan[`${name}_count`] || 0);
    const failed = count("failed") + count("partial") + count("cancelled");
    const breakdown = failed > 0 && create("small", "", t("stats.failed_breakdown", "{failed}\u00a0failed, {partial}\u00a0partial, {cancelled}\u00a0cancelled", {
      failed: formatNumber(count("failed")),
      partial: formatNumber(count("partial")),
      cancelled: formatNumber(count("cancelled")),
    }));

    const hidden = count("suppressed") > 0 && create("small", "", t("stats.suppressed", "{count} hidden by suppression rules", {
      count: formatNumber(count("suppressed")),
    }));

    let exportHost;
    if (legacy) {
      exportHost = create("div", "", undefined, { id: "exportHost", hidden: true });
    } else if (FINISHED.includes(scan.status)) {
      exportHost = exportButtons(scan);
    } else {
      exportHost = create("p", "muted small exp-note", t("report.pending", "Exports are available when the scan finishes."), { id: "exportHost" });
    }

    return panel("summary", title, { className: "sum" },
      add(create("div", "", undefined, { id: "statsHost" }), statList([
        [t("stats.status", "Status"), statusBadge(scan.status || "unknown"), true],
        [t("stats.targets", "Targets"), formatNumber(count("target"))],
        [t("stats.matches", "Matches"), [formatNumber(count("match")), hidden]],
        [t("stats.completed", "Completed"), formatNumber(count("completed"))],
        [t("stats.failed", "Failed"), [formatNumber(failed), breakdown]],
      ])),
      // The legacy run is not stored, so there is nothing to compare it with.
      failed > 0 && !legacy && create("p", "muted small", t(
        "stats.unverified", "Some targets were not read completely. In comparisons, their earlier findings count as unverified, not as resolved."
      ), { id: "unverifiedNote" }),
      exportHost
    );
  };

  const findingsPanel = () =>
    panel("findings", t("table.title", "Findings"), {
      // Nobody should take "no findings" for more than it is.
      subtitle: t("table.scope", "Only the text of links is checked, not the text of pages, scripts or images. A target without findings is not proven to be clean."),
    }, create("div", "", undefined, { id: "resultTableHost" }));

  /** Swaps the content of a panel; the section stays, so links and scroll tracking keep their target. */
  const refreshPanel = (next) => {
    const current = byId(next.id);
    if (current) {
      keepFocus(() => {
        current.className = next.className;
        clear(current);
        add(current, [...next.childNodes]);
      });
    }
  };

  const showResults = () => {
    if (byId("resultTableHost")) {
      refreshPanel(summaryPanel());
      keepFocus(() => renderResultsTable(results ? results.rows : null));
    }
  };

  const summarize = (scan, rows, { legacy = false } = {}) => {
    const byResult = new Map();
    rows.forEach((entry) => {
      const row = {
        target: entry.target,
        status: entry.status,
        keyword: entry.keyword,
        title: entry.title,
        url: entry.url,
        severity: entry.severity,
        source: entry.source,
      };
      const key = `${entry.id}`;
      byResult.set(byResult.has(key) ? `${entry.id}-${entry.keyword}-${entry.url}` : key, row);
    });

    const merged = [...byResult.values()].filter((r) => r.keyword || r.url || r.title || r.status);
    const counts = ["target", "completed", "partial", "failed", "cancelled", "match"].map((name) => scan[`${name}_count`]);
    const signature = JSON.stringify([scan.id, scan.status, counts, merged, legacy]);
    if (results?.signature !== signature) {
      results = { scan, rows: merged, legacy, signature };
      showResults();
    }
  };

  const notifyFinished = (status) =>
    notify(msg("scan.finished", "Scan finished."), status === "completed" ? "success" : "warning");

  const refreshScan = async (scanId) => {
    const run = scanRun;
    const scanRes = await api("GET", `/scans/${scanId}`);
    const resultRes = await api("GET", `/scans/${scanId}/results`);
    if (run !== scanRun) {
      return;
    }

    const scan = scanRes.data.scan;
    currentScan = scan;
    pollFailed = false;

    // The server writes these counts when the job ends, so a running scan shows 0.
    const checked = Number(scan.completed_count || 0) + Number(scan.partial_count || 0) + Number(scan.failed_count || 0) + Number(scan.cancelled_count || 0);
    const total = Math.max(1, Number(scan.target_count || 1));
    const pct = Math.min(100, Math.round((checked / total) * 100));
    showProgress(pct, `${checked}/${total} (${pct}%)`);
    summarize(scan, resultRes.data.results || []);

    if (FINISHED.includes(scan.status) && pollTimer) {
      stopPolling();
      notifyFinished(scan.status);
    }
  };

  const followScan = (scanId) => {
    let waiting = false;
    pollTimer = setInterval(async () => {
      if (waiting) {
        return;
      }
      waiting = true;
      try {
        await refreshScan(scanId);
      } catch (error) {
        if (!pollFailed) {
          notifyError(error); // once per outage, not on every attempt
        }
        pollFailed = !error.abandoned;
      } finally {
        waiting = false;
      }
    }, 2500);
  };

  /** Returns the target list, or null after pointing out that it is empty. */
  const readTargets = () => {
    const targets = lines(byId("targets").value);
    const message = msg("scan.target_required", "Please enter at least one target.");
    if (!requireFields([["targets", targets.length > 0, message]])) {
      notify(message, "warning");
      return null;
    }
    return targets;
  };

  const startScan = async (event) => {
    event.preventDefault();
    const targets = isStarting() ? null : readTargets();
    if (!targets) {
      return;
    }

    const payload = {
      targets,
      keywords: sanitizeKeywordList(byId("keywords").value || "casino"),
      excludeKeywords: sanitizeKeywordList(byId("excludeKeywords").value || ""),
      keywordMode: byId("keywordMode").value,
      exactMatch: byId("exactMatch").checked,
      sync: byId("syncMode").checked,
    };

    setBusy("startScan", true);
    try {
      const response = await api("POST", "/scans", payload);
      const scan = response.data.scan;
      stopPolling();
      scanRun += 1;
      currentScan = scan;

      if (FINISHED.includes(scan.status)) {
        await refreshScan(scan.id);
        notifyFinished(scan.status);
      } else {
        notify(msg("scan.started", "Scan started."), "success");
        followScan(scan.id);
        await refreshScan(scan.id);
      }
    } catch (error) {
      notifyError(error);
    } finally {
      setBusy("startScan", false);
    }
  };

  const legacyRequest = async (target, keywords, epoch) => {
    const response = await fetch("/forbidden_checker.php", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "XMLHttpRequest",
        "X-CSRF-Token": state.csrfToken || "",
      },
      body: JSON.stringify({ domain: target, extraKeywords: keywords }),
    }).catch(() => null);
    const data = await response?.json().catch(() => null);

    if (epoch !== sessionEpoch) {
      throw abandoned();
    }
    if (!response) {
      throw networkError();
    }
    if (response.status === 401) {
      endSession(msg("error.session_ended", "Your session has ended. Log in again."), "warning");
      throw abandoned();
    }
    if (!response.ok || !data) {
      throw requestError(data?.error?.message || data?.error || statusMessage(response), response.status);
    }
    return data;
  };

  const legacyRows = (item) => {
    const failure = (message) => ({
      target: String(item.item),
      status: "failed",
      keyword: "-",
      title: String(message || "Legacy scan failed"),
      url: "",
      severity: 0,
      source: "legacy",
    });
    if (item.status !== "fulfilled") {
      return [failure(item.reason?.message)];
    }

    const data = item.value;
    const status = data.status === "completed" ? "completed" : "failed";
    const matches = (tuples, keyword, severity) => (tuples || []).map((tuple) => ({
      target: data.domain,
      status,
      keyword: tuple[2] || keyword,
      title: tuple[0],
      url: tuple[1],
      severity,
      source: "legacy",
    }));
    const rows = [...matches(data.casinoResults, "casino", 70), ...matches(data.extraKeywordResults, "keyword", 65)];
    return status === "failed" && !rows.length ? [failure(data.error)] : rows;
  };

  const runLegacyBatch = async () => {
    const targets = isStarting() ? null : readTargets();
    if (!targets) {
      return;
    }

    const keywords = byId("keywords").value;
    const epoch = sessionEpoch;
    stopPolling();
    scanRun += 1;
    const run = scanRun;
    currentScan = null;

    let completed = 0;
    const total = targets.length;
    showProgress(0, `0/${total}`);
    setBusy("runLegacy", true);

    const output = await deterministicWorkerPool(
      targets,
      async (target) => {
        try {
          return await legacyRequest(target, keywords, epoch);
        } finally {
          completed += 1;
          if (run === scanRun) {
            showProgress(Math.round((completed / total) * 100), `${completed}/${total}`);
          }
        }
      },
      5
    );

    if (run === scanRun) {
      const rows = output.flatMap(legacyRows);
      summarize(
        {
          status: "completed",
          target_count: targets.length,
          completed_count: targets.length,
          partial_count: 0,
          failed_count: 0,
          cancelled_count: 0,
          match_count: rows.length,
        },
        rows.map((row, idx) => ({ id: idx + 1, ...row })),
        { legacy: true }
      );
      notify(msg("scan.legacy_done", "Legacy batch run completed."), "success");
    }
    setBusy("runLegacy", false);
  };

  const discoverSitemap = async () => {
    const firstTarget = byId("targets").value.split(/\r?\n/)[0]?.trim();
    if (!firstTarget) {
      notify(msg("sitemap.enter_domain", "Enter a domain first."), "warning");
      return;
    }

    setBusy("discoverSitemap", true);
    try {
      const res = await api("POST", "/sitemap/discover", { domain: firstTarget });
      const urls = res.data.urls || [];
      if (urls.length === 0) {
        notify(msg("sitemap.no_urls", "No URLs found in sitemap."), "info");
        return;
      }
      setFieldValue("targets", urls.join("\n"));
      notify(msg("sitemap.found_count", "Found {count} URLs", { count: formatNumber(urls.length) }), "success");
    } catch (error) {
      notifyError(error);
    } finally {
      setBusy("discoverSitemap", false);
    }
  };

  const openBulkImport = () => {
    const content = control("textarea", "bulkText", {
      rows: "8", dir: "ltr", spellcheck: "false", placeholder: "https://example.com/page", lock: "bulkImport",
    });
    const form = add(
      create("form", "", undefined, { id: "bulkForm", novalidate: true }),
      field(t("bulk.paste_prompt", "Paste URLs (one per line or CSV):"), content, t("bulk.replace_note", "Imported URLs replace the current target list."))
    );
    const el = showDialog(t("bulk.import", "Bulk Import"), {
      body: form,
      actions: [
        cancelButton(),
        button(t("bulk.import", "Bulk Import"), {
          type: "submit", form: "bulkForm", action: "bulkImport", busyLabel: t("bulk.importing", "Importing URLs..."),
        }),
      ],
      focus: content,
    });

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const noUrls = msg("bulk.no_urls", "No valid URLs found.");
      if (busy.has("bulkImport") || !requireFields([["bulkText", content.value.trim(), noUrls]])) {
        return;
      }

      showDialogError(el, null);
      setBusy("bulkImport", true);
      let urls = null;
      try {
        const res = await api("POST", "/bulk-import", { content: content.value, format: "auto" });
        if (!el.isConnected) {
          return; // cancelled while the server was reading the list
        }
        urls = res.data.urls || [];
        if (urls.length > 0) {
          setFieldValue("targets", urls.join("\n"));
          closeDialog();
          notify(msg("bulk.imported_count", "Imported {count} URLs ({skipped} skipped)", {
            count: formatNumber(urls.length),
            skipped: formatNumber(res.data.skipped),
          }), "success");
        }
      } catch (error) {
        if (el.isConnected) {
          showDialogError(el, error);
        }
      } finally {
        setBusy("bulkImport", false);
      }
      if (urls?.length === 0) {
        requireFields([["bulkText", false, noUrls]]);
      }
    });
  };

  const scanPanel = () => {
    const locked = !canWrite();
    const input = (id, attrs) => control("input", id, { type: "text", dir: "auto", locked, ...attrs });

    const left = add(
      create("div", "stack"),
      field(
        t("scan.targets", "Targets (one per line)"),
        control("textarea", "targets", {
          rows: "7", dir: "ltr", spellcheck: "false", placeholder: "example.com\nhttps://news.example.org", locked,
        }),
        t("scan.targets_hint", "Domains or URLs. SSRF-safe validation is enforced.")
      ),
      add(
        create("div", "actions"),
        button(t("sitemap.discover", "Discover from Sitemap"), {
          kind: "secondary", icon: "map", id: "discoverSitemap", action: "discoverSitemap",
          busyLabel: t("sitemap.searching", "Searching sitemap..."), locked, onClick: discoverSitemap,
        }),
        button(t("bulk.import", "Bulk Import"), {
          kind: "secondary", icon: "paste", id: "bulkImport", locked, onClick: openBulkImport,
        })
      )
    );

    const right = add(
      create("div", "stack"),
      field(t("scan.keywords", "Keywords"), input("keywords", { value: "casino", placeholder: "casino, betting, slot" }),
        t("scan.keywords_hint", "Separate with commas. If empty, casino is used.")),
      field(t("scan.exclude_keywords", "Exclude Keywords"), input("excludeKeywords", { placeholder: "test, demo" }),
        t("scan.exclude_hint", "Removes exact, case-sensitive matches from Keywords. Findings are not filtered.")),
      add(
        create("div", "two"),
        field(t("scan.keyword_mode", "Keyword Mode"), control("select", "keywordMode", {
          value: "exact",
          options: [
            ["exact", t("scan.mode_exact", "Exact/contains")],
            ["regex", t("scan.mode_regex", "Regex")],
          ],
          locked,
        })),
        add(
          create("div", "opts"),
          checkbox("exactMatch", t("scan.exact_match", "Strict exact title match"), locked),
          checkbox("syncMode", t("scan.sync", "Run synchronously (small batches)"), locked)
        )
      )
    );

    const foot = add(
      create("div", "scan-foot"),
      add(
        create("div", "actions"),
        button(t("scan.start", "Start Scan"), {
          type: "submit", id: "startScan", action: "startScan", busyLabel: t("scan.starting", "Starting scan..."),
          locked: () => locked || isStarting(),
        }),
        state.legacyEnabled !== false && button(t("scan.legacy_run", "Run Legacy Worker Pool"), {
          kind: "secondary", id: "runLegacy", action: "runLegacy",
          busyLabel: t("scan.legacy_running", "Running legacy pool..."),
          locked: () => locked || isStarting(), onClick: runLegacyBatch,
        })
      ),
      add(
        create("div", "prog"),
        add(
          create("div", "prog-t"),
          create("span", "", t("scan.progress", "Scan progress"), { id: "progLabel" }),
          create("strong", "num", progress.text, { id: "progressText", dir: "ltr" })
        ),
        create("progress", "", undefined, { id: "scanProgress", max: "100", value: progress.value, "aria-labelledby": "progLabel" })
      )
    );

    const form = add(create("form", "scan-form", undefined, { novalidate: true }), left, right, foot);
    form.addEventListener("submit", startScan);
    return panel("scan", t("scan.title", "New scan"), {},
      locked && note(t("role.scan_readonly", "Your role can view the dashboard, tags and schedules. Scans and API tokens need the analyst or admin role.")),
      form
    );
  };

  // ── Dashboard ───────────────────────────────────────────────
  const dashboardFeed = createFeed({
    hostId: "dashboardHost",
    className: "stack",
    path: "/dashboard",
    loadingRows: 4,
    loadingText: msg("dashboard.loading", "Loading dashboard..."),
    errorTitle: msg("error.dashboard_load", "Could not load the dashboard"),
    draw: (data) => {
      const overview = data.overview || {};
      const stats = statList([
        [t("dashboard.total_scans", "Total Scans"), formatNumber(overview.total_scans)],
        [t("dashboard.total_targets", "Total Targets"), formatNumber(overview.total_targets)],
        [t("dashboard.total_matches", "Total Matches"), formatNumber(overview.total_matches)],
        [t("dashboard.active_schedules", "Active Schedules"), formatNumber(overview.active_schedules)],
        [t("dashboard.total_tags", "Tags"), formatNumber(overview.total_tags)],
      ]);

      const keywords = data.top_keywords || [];
      if (!keywords.length) {
        return stats;
      }

      const most = Math.max(...keywords.map((entry) => Number(entry.match_count)), 1);
      return [stats, add(
        create("div", "stack"),
        create("h3", "", t("dashboard.top_keywords", "Top Keywords")),
        add(create("ol", "kw"), keywords.map((entry) => {
          const bar = create("span", "b", undefined, { "aria-hidden": "true" });
          bar.style.setProperty("--v", `${Math.round((Number(entry.match_count) / most) * 100)}%`);
          return add(
            create("li"),
            create("bdi", "k", String(entry.keyword)),
            create("span", "n", `${formatNumber(entry.match_count)} ${t("dashboard.matches", "matches")}`),
            bar
          );
        }))
      )];
    },
  });

  const dashboardPanel = () =>
    panel("dashboard", t("dashboard.title", "Dashboard"), {}, dashboardFeed.host());

  // ── Tags ────────────────────────────────────────────────────
  const DEFAULT_TAG_COLOR = "#6b7280";

  const luminance = (hex) => {
    const [r, g, b] = [1, 3, 5]
      .map((at) => parseInt(hex.slice(at, at + 2), 16) / 255)
      .map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const contrast = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  /** White or black, whichever is easier to read on the color. */
  const inkOn = (hex) => (contrast(luminance(hex), 1) >= contrast(luminance(hex), 0) ? "#FFFFFF" : "#000000");

  const tagsFeed = createFeed({
    hostId: "tagsHost",
    path: "/tags",
    loadingRows: 3,
    loadingText: msg("tags.loading", "Loading tags..."),
    errorTitle: msg("error.tags_load", "Could not load tags"),
    draw: (data) => {
      const tags = data.items || [];
      if (!tags.length) {
        return empty(t("tags.empty", "No tags yet."));
      }
      return add(create("ul", "tags"), tags.map((tag) => {
        const color = /^#[0-9a-f]{6}$/i.test(tag.color || "") ? tag.color : DEFAULT_TAG_COLOR;
        const chip = create("bdi", "chip", tag.name);
        chip.style.setProperty("--c", color);
        chip.style.setProperty("--ct", inkOn(color));
        const count = t("tags.scan_count", "{count} scans", { count: formatNumber(tag.scan_count) });
        return add(create("li"), chip, create("span", "muted num", count));
      }));
    },
  });

  const refreshTags = () => tagsFeed.load();

  const addTag = async (event) => {
    event.preventDefault();
    const name = byId("newTagName").value.trim();
    if (busy.has("addTag") || !requireFields([["newTagName", name, msg("tags.name_required", "Enter a tag name.")]])) {
      return;
    }

    const color = byId("tagColor").value;
    setBusy("addTag", true);
    try {
      await api("POST", "/tags", { name, color });
      setFieldValue("newTagName", "");
      notify(msg("tags.created", "Tag created."), "success");
      refreshTags();
    } catch (error) {
      notifyError(error);
    } finally {
      setBusy("addTag", false);
    }
  };

  const tagsPanel = () => {
    const locked = !canWrite();
    const color = control("input", "tagColor", {
      type: "color", className: "swatch", value: DEFAULT_TAG_COLOR, lock: "addTag", locked,
    });
    const colorCode = create("span", "mono", color.value, { dir: "ltr" });
    color.addEventListener("input", () => {
      colorCode.textContent = color.value;
    });

    const form = add(
      create("form", "stack sc-form", undefined, { novalidate: true }),
      locked && note(t("role.tags_readonly", "Your role can view tags. Adding a tag needs the analyst or admin role.")),
      field(t("tags.name_placeholder", "Tag name"), control("input", "newTagName", {
        type: "text", autocomplete: "off", lock: "addTag", locked,
      })),
      add(
        create("div", "f"),
        create("label", "", t("tags.color", "Color"), { for: "tagColor" }),
        add(create("div", "color-row"), color, colorCode)
      ),
      add(create("div", "actions"), button(t("tags.add", "Add Tag"), {
        kind: "secondary", type: "submit", id: "addTag", action: "addTag", busyLabel: t("tags.adding", "Adding tag..."), locked,
      }))
    );
    form.addEventListener("submit", addTag);

    return panel("tags", t("tags.title", "Tags"), { subtitle: t("tags.subtitle", "Organize your scans with color-coded tags.") },
      add(create("div", "split"), tagsFeed.host(), form));
  };

  // ── Scheduled scans ─────────────────────────────────────────
  const frequencies = () => ({
    daily: t("schedules.daily", "Daily"),
    weekly: t("schedules.weekly", "Weekly"),
    monthly: t("schedules.monthly", "Monthly"),
    hourly: t("schedules.hourly", "Hourly"),
  });

  const scheduleRow = (schedule) => {
    const active = Number(schedule.is_active) === 1;
    const action = `toggleSchedule-${schedule.id}`;
    // Everybody sees all schedules; only the creator and administrators change them.
    const foreign = canWrite() && !isAdminUser() && Number(schedule.created_by) !== Number(state.user.id);
    const [day, time] = splitTimestamp(utcTimestamp(schedule.next_run_at));
    const info = add(
      create("div", "stack"),
      add(
        create("div", "sc-name"),
        create("bdi", "any", schedule.name),
        active ? badge("active", t("schedules.active", "Active")) : badge("paused", t("schedules.paused", "Paused"))
      ),
      add(
        create("div", "sc-meta"),
        add(create("span"), frequencies()[schedule.schedule_cron] || create("bdi", "mono any", schedule.schedule_cron, { dir: "ltr" })),
        add(
          create("span", "", `${t("schedules.next", "Next")}: `),
          add(create("bdi", "d num"), day, time && create("span", "nb", time))
        ),
        !active && create("span", "", t("schedules.paused_note", "Does not run while paused."))
      )
    );
    info.style.gap = "6px";

    return add(create("li"), info, button(active ? t("schedules.pause", "Pause") : t("schedules.resume", "Resume"), {
      kind: "secondary",
      icon: active ? "pause" : "play",
      id: action,
      action,
      extra: `: ${schedule.name}`,
      locked: !canWrite() || foreign,
      ...(foreign && { title: t("error.forbidden", "You do not have permission for this action.") }),
      onClick: async () => {
        setBusy(action, true);
        try {
          await api("POST", `/schedules/${schedule.id}/toggle`, { active: !active });
          await refreshSchedules();
        } catch (error) {
          notifyError(error);
        } finally {
          setBusy(action, false);
        }
      },
    }));
  };

  const schedulesFeed = createFeed({
    hostId: "schedulesHost",
    path: "/schedules",
    loadingRows: 4,
    loadingText: msg("schedules.loading", "Loading schedules..."),
    errorTitle: msg("error.schedules_load", "Could not load schedules"),
    draw: (data) => {
      const items = data.items || [];
      return items.length
        ? add(create("ul", "scheds"), items.map(scheduleRow))
        : empty(t("schedules.empty", "No scheduled scans."));
    },
  });

  const refreshSchedules = () => schedulesFeed.load();

  const createSchedule = async (event) => {
    event.preventDefault();
    if (busy.has("createSchedule")) {
      return;
    }

    const name = byId("schedName").value.trim();
    const targets = lines(byId("schedTargets").value);
    const keywords = sanitizeKeywordList(byId("schedKeywords").value || "casino");
    const cron = byId("schedCron").value;
    const filled = requireFields([
      ["schedName", name, msg("schedules.name_required", "Enter a schedule name.")],
      ["schedTargets", targets.length > 0, msg("scan.target_required", "Please enter at least one target.")],
    ]);
    if (!filled) {
      notify(msg("schedules.fill_required", "Fill in name and targets."), "warning");
      return;
    }

    setBusy("createSchedule", true);
    try {
      await api("POST", "/schedules", { name, targets, keywords, cron });
      setFieldValue("schedName", "");
      setFieldValue("schedTargets", "");
      notify(msg("schedules.created", "Schedule created."), "success");
      refreshSchedules();
    } catch (error) {
      notifyError(error);
    } finally {
      setBusy("createSchedule", false);
    }
  };

  const schedulesPanel = () => {
    const locked = !canWrite();
    const entry = (tag, id, attrs) => control(tag, id, { lock: "createSchedule", locked, ...attrs });
    const form = add(
      create("form", "stack sc-form", undefined, { novalidate: true }),
      locked && note(t("role.schedules_readonly", "Your role can view schedules. Changing them needs the analyst or admin role.")),
      field(t("schedules.name_placeholder", "Schedule name"), entry("input", "schedName", { type: "text", autocomplete: "off" })),
      field(t("schedules.frequency", "Frequency"), entry("select", "schedCron", { value: "daily", options: Object.entries(frequencies()) })),
      field(t("schedules.targets_placeholder", "Targets (one per line)"), entry("textarea", "schedTargets", {
        rows: "3", dir: "ltr", spellcheck: "false", placeholder: "example.com",
      })),
      field(t("schedules.keywords_placeholder", "Keywords (comma-separated)"), entry("input", "schedKeywords", {
        type: "text", dir: "auto", value: "casino",
      })),
      add(create("div", "actions"), button(t("schedules.create", "Create Schedule"), {
        type: "submit", id: "createSchedule", action: "createSchedule",
        busyLabel: t("schedules.creating", "Creating schedule..."), locked,
      }))
    );
    form.addEventListener("submit", createSchedule);

    return panel("schedules", t("schedules.title", "Scheduled Scans"), {
      subtitle: t("schedules.subtitle", "Set up recurring scans on a schedule."),
    }, add(create("div", "split wide"), schedulesFeed.host(), form));
  };

  // ── Software updates ────────────────────────────────────────
  const UPDATE_COMMAND = "php bin/updater.php --apply-approved";
  const UPDATE_ACTIONS = ["checkUpdates", "approveUpdate", "revokeApproval"];

  let updaterStatus = null;
  let updaterStatusLoading = false;

  const resetUpdater = () => {
    updaterStatus = null;
    updaterStatusLoading = false;
  };

  const refreshUpdaterStatus = async (silent = true) => {
    if (!isAdminUser()) {
      updaterStatus = null;
      return null;
    }

    updaterStatusLoading = true;
    try {
      const res = await api("GET", "/updates/status");
      updaterStatus = res?.data?.update || null;
      return updaterStatus;
    } catch (error) {
      if (!silent) {
        notifyError(error);
      }
      throw error;
    } finally {
      updaterStatusLoading = false;
    }
  };

  /** Loads the status once per session; the panel shows its waiting state until then. */
  const loadUpdater = async () => {
    if (!isAdminUser() || updaterStatus !== null || updaterStatusLoading) {
      return;
    }

    try {
      await refreshUpdaterStatus(true);
      updaterStatus = updaterStatus || {};
    } catch (error) {
      if (error.abandoned) {
        return;
      }
      updaterStatus = { status: "failed", lastError: error.text || error.message };
    }
    if (isAdminUser()) {
      refreshPanel(updaterPanel());
    }
  };

  /** Runs one update request; `done` turns the new status into a message. */
  const updaterRequest = async (action, path, payload, done) => {
    setBusy(action, true);
    try {
      const res = await api("POST", path, payload);
      updaterStatus = res?.data?.update || updaterStatus;
      notify(...done(updaterStatus));
    } catch (error) {
      notifyError(error);
    } finally {
      setBusy(action, false);
      if (isAdminUser()) {
        refreshPanel(updaterPanel());
      }
    }
  };

  const checkForUpdatesAction = (force = false) =>
    // A failed request to GitHub also answers 200; only the status tells.
    updaterRequest("checkUpdates", "/updates/check", { force }, (update) => (update?.status === "failed"
      ? [msg("update.check_failed", "Update check failed. See Last Error."), "error"]
      : [msg("update.check_success", "Update check completed."), "success"]));

  const approveUpdateAction = async () => {
    const version = updaterStatus?.latestVersion || "";
    if (!version) {
      notify(msg("update.no_pending", "No pending update found."), "warning");
      return;
    }

    // The commit shown here is what gets approved, even if the release changes in the meantime.
    const commit = updaterStatus.latestCommit;
    await updaterRequest("approveUpdate", "/updates/approve", commit ? { version, commit } : { version }, () =>
      [msg("update.approve_success", "Update approved."), "success"]);
  };

  const revokeApprovalAction = () => {
    const version = updaterStatus?.approvedVersion || "";
    const cancel = cancelButton();
    showDialog(t("update.revoke_title", "Revoke approval for {version}?", { version }), {
      body: create("p", "", t("update.revoke_body", "The CLI will not apply this version until it is approved again.")),
      actions: [
        cancel,
        button(t("update.revoke", "Revoke approval"), {
          kind: "danger solid",
          onClick: () => {
            closeDialog();
            updaterRequest("revokeApproval", "/updates/revoke-approval", version ? { version } : {}, () =>
              [msg("update.revoke_success", "Approval revoked."), "success"]);
          },
        }),
      ],
      focus: cancel,
    });
  };

  const updateStatusBadge = (status) => {
    const labels = {
      idle: t("update.status_idle", "Idle"),
      update_available: t("update.status_update_available", "Update available"),
      approved: t("update.status_approved", "Approved"),
      applying: t("update.status_applying", "Installing"),
      applied: t("update.status_applied", "Installed"),
      rolled_back: t("update.status_rolled_back", "Rolled back"),
      failed: t("update.status_failed", "Failed"),
    };
    return labels[status] ? badge(status, labels[status]) : badge("", String(status));
  };

  const updateSteps = (status) => {
    const current = { update_available: 1, approved: 2, applying: 2, rolled_back: 2, applied: 3 }[status] || 0;
    return add(create("ol", "steps"), [
      t("update.step_check", "Check"),
      t("update.step_approve", "Approve"),
      t("update.step_apply", "Apply from the CLI"),
    ].map((label, index) => create("li", index < current ? "done" : "", label, {
      "aria-current": index === current && "step",
    })));
  };

  const updaterPanel = () => {
    const title = t("update.title", "Software Updates");
    const subtitle = t("update.subtitle", "Check GitHub releases and approve safe updates for CLI apply.");

    if (updaterStatus === null) {
      return panel("updates", title, { subtitle }, loading(t("update.loading", "Loading update status..."), 4));
    }

    const status = updaterStatus;
    const phase = status.status || "idle";
    const time = (value) => {
      const [day, hour] = splitTimestamp(value);
      return [day, hour && create("span", "nb", hour)];
    };
    const fact = (label, value) => add(
      create("div"),
      create("dt", "", label),
      add(create("dd"), create("bdi", "", value ? textOf(value) : "-"))
    );
    const withCommit = (version, commit) => (version && commit ? `${version} (${commit.slice(0, 7)})` : version);
    const waiting = () => UPDATE_ACTIONS.some((action) => busy.has(action));

    return panel("updates", title, { subtitle },
      updateSteps(phase),
      statList([
        [t("update.installed", "Installed"), create("bdi", "", status.installedVersion || "-")],
        [t("update.latest", "Latest"), create("bdi", "", withCommit(status.latestVersion, status.latestCommit) || "-")],
        [t("update.status", "Status"), updateStatusBadge(phase), true],
        [t("update.last_check", "Last Check"), time(status.lastCheckAt), true],
        [t("update.last_apply", "Last Apply"), time(status.lastApplyAt), true],
      ]),
      add(
        create("dl", "facts"),
        fact(t("update.approved", "Approved"), withCommit(status.approvedVersion, status.approvedCommit)),
        fact(t("update.transport", "Last Transport"), status.lastTransport),
        fact(t("update.error", "Last Error"), status.lastError)
      ),
      add(
        create("div", "actions"),
        button(t("update.check", "Check for updates"), {
          kind: "secondary", id: "checkUpdates", action: "checkUpdates",
          busyLabel: t("update.checking", "Checking for updates..."), onClick: () => checkForUpdatesAction(true),
        }),
        button(t("update.approve", "Approve update"), {
          id: "approveUpdate", action: "approveUpdate", busyLabel: t("update.approving", "Approving update..."),
          locked: () => waiting() || !(status.latestVersion && phase === "update_available"), onClick: approveUpdateAction,
        }),
        button(t("update.revoke", "Revoke approval"), {
          kind: "danger", id: "revokeApproval", action: "revokeApproval", busyLabel: t("update.revoking", "Revoking approval..."),
          locked: () => waiting() || !status.approvedVersion, onClick: revokeApprovalAction,
        })
      ),
      add(
        create("div"),
        create("p", "hint", t("update.apply_note", "Applying updates runs only via CLI/cron:")),
        create("code", "cmd", UPDATE_COMMAND, { tabindex: "0" })
      )
    );
  };

  // ── Language ────────────────────────────────────────────────
  const localeSelect = (id) => {
    const select = create("select", "locale", undefined, { id, "aria-label": t("app.locale_select", "Select language") });
    state.supportedLocales.forEach((code) => {
      select.appendChild(create("option", "", LOCALE_NAMES[code] || code, { value: code, lang: code }));
    });
    select.value = state.locale;
    select.addEventListener("change", (event) => loadLocales(event.target.value));
    return add(create("span", "locale-wrap"), icon("globe"), select);
  };

  const loadLocales = async (newLocale) => {
    localeRequest += 1;
    const request = localeRequest;
    try {
      const path = `/locales${newLocale ? `?lang=${encodeURIComponent(newLocale)}` : ""}`;
      const response = await api("GET", path, undefined, {}, { session: false });
      if (request !== localeRequest) {
        return;
      }
      const data = response.data;
      state.locale = data.current;
      state.messages = data.messages || state.messages;
      state.rtl = Boolean(data.rtl);
      [document.documentElement, root, overlay].forEach((el) => {
        el.lang = state.locale;
        el.dir = state.rtl ? "rtl" : "ltr";
      });
      render();
      translateNotice();
    } catch (error) {
      if (request === localeRequest) {
        root.querySelectorAll("select.locale").forEach((select) => {
          select.value = state.locale;
        });
        notifyError(error);
      }
    }
  };

  // ── Session ─────────────────────────────────────────────────
  const startSession = ({ user, csrfToken }) => {
    state.user = user;
    state.csrfToken = csrfToken;
    sessionEpoch += 1;
    if (draftOwner !== user.id) {
      Object.keys(drafts).forEach((id) => delete drafts[id]);
      draftOwner = user.id;
    }
  };

  /** Drops everything that belongs to the session and shows the login screen. */
  const endSession = (message, type) => {
    state.user = null;
    state.csrfToken = "";
    sessionEpoch += 1;
    if (dialog) {
      dialog.opener = null;
      closeDialog();
    }
    resetScan();
    resetUpdater();
    [dashboardFeed, tagsFeed, schedulesFeed].forEach((feed) => feed.reset());
    busy.clear();
    focusBeforeBusy.clear();
    errors.clear();
    menuOpen = false;
    currentSection = "scan";
    render();
    notify(message, type);
  };

  const login = async (event) => {
    event.preventDefault();
    if (busy.has("login")) {
      return;
    }

    const email = byId("loginEmail").value.trim();
    const password = byId("loginPassword").value;
    const otpCode = byId("loginOtp").value.trim();
    const filled = requireFields([
      ["loginEmail", email, msg("auth.email_required", "Enter your email address.")],
      ["loginPassword", password, msg("auth.password_required", "Enter your password.")],
    ]);
    if (!filled) {
      return;
    }

    setBusy("login", true);
    try {
      const res = await api("POST", "/auth/login", {
        email,
        password,
        otpCode: otpCode || null,
      }, {}, { session: false });
      startSession(res.data);
      render();
      delete drafts.loginEmail;
      notify(msg("auth.logged_in", "Logged in."), "success");
    } catch (error) {
      notifyError(error);
    } finally {
      setBusy("login", false);
    }
  };

  const logout = async () => {
    setBusy("logout", true);
    try {
      await api("POST", "/auth/logout", {});
      endSession(msg("auth.logged_out", "Logged out."), "success");
    } catch (error) {
      notifyError(error);
    } finally {
      setBusy("logout", false);
    }
  };

  // ── API token ───────────────────────────────────────────────
  const issueToken = () => {
    const nameInput = control("input", "tokenName", { type: "text", value: "automation-token", lock: "issueToken" });
    const form = add(
      create("form", "stack", undefined, { id: "tokenForm", novalidate: true }),
      field(t("token.name_prompt", "Token name"), nameInput),
      add(create("dl", "facts"), add(
        create("div"),
        create("dt", "", t("token.scope", "Scope")),
        add(create("dd"), create("bdi", "mono", TOKEN_SCOPE, { dir: "ltr" }))
      )),
      create("p", "hint", t("token.expiry_days", "This token expires after {days} days.", { days: formatNumber(state.tokenDays || 90) }))
    );
    form.querySelector(".facts").style.gridTemplateColumns = "minmax(0,1fr)";

    const el = showDialog(t("token.issue", "Issue API Token"), {
      body: form,
      actions: [
        cancelButton(),
        button(t("token.issue", "Issue API Token"), {
          type: "submit", form: "tokenForm", action: "issueToken", busyLabel: t("token.issuing", "Issuing token..."),
        }),
      ],
      focus: nameInput,
    });
    nameInput.select();

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const name = nameInput.value.trim();
      if (busy.has("issueToken") || !requireFields([["tokenName", name, msg("token.name_required", "Enter a token name.")]])) {
        return;
      }

      showDialogError(el, null);
      setBusy("issueToken", true);
      try {
        const res = await api("POST", "/auth/tokens", { name, scope: TOKEN_SCOPE });
        // Shown even if the dialog was closed meanwhile: the token exists and cannot be read again.
        await showToken(res.data.token);
      } catch (error) {
        if (el.isConnected) {
          showDialogError(el, error);
        } else {
          notifyError(error);
        }
      } finally {
        setBusy("issueToken", false);
      }
    });
  };

  const copyText = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_error) {
      return false; // no permission, or no clipboard outside HTTPS
    }
  };

  const showToken = async (token) => {
    const result = (copied) => (copied
      ? note(t("token.issued", "Token issued and copied to clipboard."), { kind: "ok", icon: "check" })
      : note(t("token.copy_failed", "The token was issued but not copied. Select it and copy it yourself."), { kind: "error", icon: "error" }));

    const epoch = sessionEpoch;
    let status = result(await copyText(token));
    if (epoch !== sessionEpoch) {
      return;
    }

    const value = create("code", "token", token, { tabindex: "0" });
    const group = add(
      create("div", "stack"),
      create("span", "lbl", t("token.value", "Token")),
      value,
      create("p", "hint", t("token.once", "Save this token now. It is shown only once."))
    );
    group.style.gap = "6px";

    showDialog(t("token.issue", "Issue API Token"), {
      body: [status, group],
      actions: [
        button(t("token.copy", "Copy token"), {
          kind: "secondary",
          icon: "paste",
          onClick: async () => {
            const next = result(await copyText(token));
            status.replaceWith(next);
            status = next;
          },
        }),
        button(t("action.close", "Close"), { onClick: closeDialog }),
      ],
      focus: value,
    });
  };

  // ── Top bar and sections ────────────────────────────────────
  const sections = () => [
    ["scan", t("nav.scan", "Scan")],
    ["findings", t("table.title", "Findings")],
    ["dashboard", t("dashboard.title", "Dashboard")],
    ["tags", t("tags.title", "Tags")],
    ["schedules", t("schedules.title", "Scheduled Scans")],
    ...(isAdminUser() ? [["updates", t("update.title", "Software Updates")]] : []),
  ];

  const setMenu = (open) => {
    menuOpen = open;
    const toggle = byId("menuToggle");
    if (toggle) {
      byId("menu").hidden = !open;
      toggle.setAttribute("aria-expanded", String(open));
      clear(toggle);
      add(toggle, icon(open ? "x" : "menu"));
    }
  };

  const setCurrentSection = (id) => {
    currentSection = id;
    root.querySelectorAll(".secnav a").forEach((link) => {
      if (link.hash === `#${id}`) {
        link.setAttribute("aria-current", "true");
      } else {
        link.removeAttribute("aria-current");
      }
    });
  };

  /** Marks the link of the panel that lies under the top bar while the page scrolls. */
  const watchSections = () => {
    sectionObserver?.disconnect();
    const line = parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--bar-space")) || 0;
    const panels = [...root.querySelectorAll(".page > .panel")];
    const known = sections().map(([id]) => id);
    sectionObserver = new IntersectionObserver(() => {
      const top = panels.find((el) => el.getBoundingClientRect().bottom > line);
      if (!top) {
        return;
      }
      // The last panels cannot reach the bar. Keep the one that was chosen while the page is at its end.
      const chosen = byId(currentSection);
      const atEnd = window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 2;
      if (!(atEnd && window.scrollY > 0 && chosen && chosen.getBoundingClientRect().top >= line)) {
        setCurrentSection(known.includes(top.id) ? top.id : "scan"); // the summary belongs to the scan
      }
    }, { rootMargin: `-${Math.round(line)}px 0px 0px 0px`, threshold: [0, 1] });
    panels.forEach((el) => sectionObserver.observe(el));
  };

  const topBar = () => {
    // The phone menu and the wide bar hold the same controls; the stylesheet shows one of them.
    const tools = (place) => [
      localeSelect(`locale${place}`),
      button(t("token.issue", "Issue API Token"), {
        kind: "secondary", icon: "key", id: `issueToken${place}`, locked: !canWrite(), onClick: issueToken,
      }),
      button(t("auth.logout", "Logout"), {
        kind: "danger", icon: "out", flip: true, id: `logout${place}`, action: "logout",
        busyLabel: t("auth.logging_out", "Logging out..."), onClick: logout,
      }),
    ];

    const list = add(create("ul"), sections().map(([id, label]) => {
      const link = create("a", "", label, { href: `#${id}`, id: `nav-${id}`, "aria-current": id === currentSection && "true" });
      link.addEventListener("click", () => setCurrentSection(id));
      return add(create("li"), link);
    }));
    watchEdges(list);

    const menuLinks = add(
      create("nav", "", undefined, { "aria-label": t("nav.label", "Sections") }),
      sections().map(([id, label]) => {
        const link = create("a", "", label, { href: `#${id}`, id: `menu-${id}` });
        link.addEventListener("click", () => {
          setMenu(false);
          setCurrentSection(id);
        });
        return link;
      })
    );

    const bar = add(
      create("header", "bar"),
      add(
        create("div", "bar-in"),
        add(create("div", "brand"), mark(), add(
          create("div"),
          create("h1", "", t("app.title", "Cybokron Forbidden Content Checker v3")),
          create("p", "", t("app.subtitle", "WordPress-first scanning with multilingual UI, queueing, and secure exports."))
        )),
        add(create("div", "tools"), tools("Bar")),
        iconButton(menuOpen ? "x" : "menu", t("nav.menu", "Menu"), () => setMenu(!menuOpen), {
          id: "menuToggle", "aria-expanded": String(menuOpen), "aria-controls": "menu",
        })
      ),
      add(create("div", "menu", undefined, { id: "menu", hidden: !menuOpen }), menuLinks, tools("Menu")),
      add(create("nav", "secnav", undefined, { "aria-label": t("nav.label", "Sections") }), list)
    );
    bar.querySelector("#menuToggle").classList.add("menu-btn");
    return bar;
  };

  // The phone menu closes with Escape, and as soon as somebody goes on elsewhere. A dialog that was
  // opened from the menu belongs to it: focus returns to the menu when the dialog closes.
  const leaveMenu = (event) => {
    const inside = event.composedPath().some((el) => ["menu", "menuToggle"].includes(el.id) || el.localName === "dialog");
    if (menuOpen && !inside) {
      setMenu(false);
    }
  };
  document.addEventListener("focusin", leaveMenu);
  document.addEventListener("pointerdown", leaveMenu);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menuOpen && !dialog) {
      setMenu(false);
      byId("menuToggle").focus();
    }
  });

  // ── Screens ─────────────────────────────────────────────────
  // Bar widths of the login pattern; "m" is the marked one.
  const PATTERN = [
    "72 120 m84 48 160 48 96 160", "48 160 72 48 48 120 120 48 72 48 160", "48 160 m84 210 210 160 48 160",
    "160 120 48 72 48 160 72 96 120 72", "48 160 96 m128 72 48 160 160", "210 72 96 48 160 210 48 160",
    "160 m104 210 160 120 96 120", "160 120 96 96 72 72 210 72 48", "96 160 120 m128 120 96 160 48 48",
    "160 120 72 96 72 120 120 48 210", "160 m104 96 210 96 160 120", "160 120 48 48 96 120 210 210",
    "48 m128 96 210 160 210", "120 96 210 120 210 96 48", "96 72 m84 120 48 72 96 72 210",
    "72 120 120 120 48 72 120 120 160", "72 120 m104 210 120 96 210", "120 72 72 48 72 72 72 210 72 48 120",
    "72 96 96 m84 120 160 96 160 160", "96 72 210 160 160 210", "210 48 120 m128 120 120 120",
    "120 48 120 210 120 48 72 48 72 120", "48 m128 48 48 48 160 72 160 48 96 160", "48 48 72 160 120 72 210 96 96",
    "96 120 48 m104 120 120 120 96 48 72 48", "210 96 210 96 120 210", "160 m84 160 96 72 210 160",
    "48 160 96 210 48 210 96 160", "72 96 m128 160 160 96 210 72",
  ];

  const pattern = () => add(create("div", "pattern", undefined, { "aria-hidden": "true" }), PATTERN.map((row) => add(
    create("div"),
    row.split(" ").map((width) => {
      const bar = create("i", width.startsWith("m") ? "m" : "");
      bar.style.width = `${width.replace("m", "")}px`;
      return bar;
    })
  )));

  const authPanel = () => {
    const input = (id, attrs) => control("input", id, { dir: "ltr", lock: "login", ...attrs });
    const form = add(
      create("form", "", undefined, { id: "loginForm", novalidate: true }),
      create("h2", "", t("auth.title", "Authentication")),
      field(t("auth.email", "Email"), input("loginEmail", {
        type: "email", placeholder: "admin@example.com", autocomplete: "username", required: true,
      })),
      field(t("auth.password", "Password"), input("loginPassword", {
        type: "password", placeholder: "••••••••", autocomplete: "current-password", required: true,
      })),
      field(t("auth.otp", "MFA Code (optional)"), input("loginOtp", {
        type: "text", inputmode: "numeric", maxlength: "6", placeholder: "123456", autocomplete: "one-time-code",
      }), t("auth.otp_hint", "Six digits. Leave empty if your account has no MFA.")),
      button(t("auth.login", "Login"), {
        type: "submit", id: "loginSubmit", action: "login", busyLabel: t("auth.logging_in", "Logging in..."),
      })
    );
    form.addEventListener("submit", login);
    return form;
  };

  const loginScreen = () => add(create("main", "login"), pattern(), add(
    create("div", "login-main"),
    localeSelect("localeLogin"),
    add(
      create("div", "login-id"),
      mark(),
      create("h1", "", t("app.title", "Cybokron Forbidden Content Checker v3")),
      create("p", "", t("app.subtitle", "WordPress-first scanning with multilingual UI, queueing, and secure exports.")),
      create("p", "req", t("auth.required", "Please authenticate to continue."))
    ),
    authPanel()
  ));

  const splashScreen = () => add(
    create("main", "splash", undefined, { "aria-busy": "true" }),
    mark(),
    add(create("p", "loading-t", undefined, { role: "status" }), spinner(), create("span", "", t("app.loading", "Loading...")))
  );

  const appPanel = () => [
    create("a", "skip", t("nav.skip", "Skip to content"), { href: "#main" }),
    topBar(),
    add(
      create("main", "page", undefined, { id: "main" }),
      create("p", "lede", t("app.subtitle", "WordPress-first scanning with multilingual UI, queueing, and secure exports.")),
      scanPanel(),
      summaryPanel(),
      findingsPanel(),
      dashboardPanel(),
      tagsPanel(),
      schedulesPanel(),
      isAdminUser() && updaterPanel()
    ),
  ];

  /** Draws the current screen. Form values, focus and scroll position survive a redraw of the same screen. */
  const render = () => {
    const view = state.user ? "app" : "login";
    const sameView = view === shownView;
    const focus = captureFocus();
    const scroll = window.scrollY;

    saveDrafts();
    sectionObserver?.disconnect();
    clear(root);
    add(root, state.user ? appPanel() : loginScreen());

    if (sameView) {
      window.scrollTo(0, scroll);
      restoreFocus(focus);
    } else {
      window.scrollTo(0, 0);
      if (shownView === "login" || shownView === "app") {
        // The old screen took the focus with it. The notice tells screen readers what has happened.
        const start = byId(state.user ? "scan-h" : "loginEmail");
        if (state.user) {
          start.tabIndex = -1;
        }
        start.focus();
      }
    }
    shownView = view;

    if (state.user) {
      showResults();
      watchSections();
      dashboardFeed.load();
      refreshTags();
      refreshSchedules();
      loadUpdater();
    }
  };

  const bootstrap = async () => {
    if (state.user) {
      shownView = "splash";
      add(root, splashScreen());
      try {
        const res = await api("GET", "/me", undefined, {}, { session: false });
        startSession(res.data);
      } catch (error) {
        state.user = null;
        render();
        if (error.status !== 401) {
          notifyError(error);
        }
        return;
      }
    }

    render();
  };

  // The findings are cards on narrow screens and a table on wide ones.
  let wide = null;
  new ResizeObserver(() => {
    const width = appWidth();
    if (menuOpen && width >= 800) {
      setMenu(false);
    }
    if (wide !== null && wide !== width >= 720 && shownView === "app") {
      showResults();
      watchSections();
    }
    wide = width >= 720;
  }).observe(root);

  bootstrap();
})();
