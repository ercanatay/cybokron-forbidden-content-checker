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
  // Catalog keys of the messages the server translates. It answers in the language of the user
  // profile, which can differ from the language chosen on screen.
  const SERVER_MESSAGES = {
    unauthorized: "error.unauthorized",
    auth_failed: "error.auth_failed",
    forbidden: "error.forbidden",
    csrf_invalid: "error.csrf_invalid",
    rate_limited: "error.rate_limited",
    validation_error: "error.validation",
    not_found: "error.not_found",
    scan_create_failed: "error.scan_create_failed",
    sitemap_discovery_failed: "error.sitemap_failed",
    bulk_import_failed: "error.bulk_import_failed",
    tag_create_failed: "error.validation",
    schedule_create_failed: "error.validation",
  };

  const requestError = (message, status) => {
    const error = new Error(textOf(message));
    error.text = message;
    error.status = status;
    return error;
  };

  const networkError = () =>
    requestError(msg("error.network", "Could not reach the server. Check your connection and try again."));

  /** The request belongs to a session that is over; nothing is left to report. */
  const abandoned = () => Object.assign(new Error("Session ended."), { abandoned: true });

  const api = async (method, path, body, extraHeaders = {}, { session = true } = {}) => {
    const epoch = sessionEpoch;
    const headers = {
      Accept: "application/json",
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
    const json = await response?.json().catch(() => null);

    if (session && epoch !== sessionEpoch) {
      throw abandoned();
    }
    if (!response) {
      throw networkError();
    }
    if (session && response.status === 401) {
      endSession(msg("error.session_ended", "Your session has ended. Log in again."), "warning");
      throw abandoned();
    }
    if (!response.ok || !json || json.success !== true) {
      const error = json?.error || {};
      const message = error.message || `HTTP ${response.status}`;
      const key = SERVER_MESSAGES[error.code];
      throw requestError(() => (key && error.locale !== state.locale ? t(key, message) : message), response.status);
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
    const box = create("div", `toast ${kind}`, undefined, { role: ["error", "warning"].includes(kind) ? "alert" : "status" });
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
    byId("noticeHost").appendChild(box);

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

  let currentScan = null;
  let pollTimer = null;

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

  const renderResultsTable = (rows) => {
    const container = document.getElementById("resultTableHost");
    clear(container);

    const wrap = create("div", "table-wrap");
    const table = create("table");
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");

    [
      t("table.target", "Target"),
      t("table.status", "Status"),
      t("table.keyword", "Keyword"),
      t("table.title", "Title"),
      t("table.url", "URL"),
      t("table.severity", "Severity"),
      t("table.source", "Source"),
    ].forEach((label) => {
      const th = create("th", "", label);
      th.scope = "col";
      headRow.appendChild(th);
    });

    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");

    if (!rows.length) {
      const tr = document.createElement("tr");
      const td = create("td", "", t("scan.no_results", "No results found."));
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      rows.forEach((row) => {
        const tr = document.createElement("tr");

        const targetTd = create("td", "mono", row.target || "-");
        const statusTd = create("td");
        statusTd.appendChild(statusBadge(row.status || "failed"));

        const keywordTd = create("td", "mono", row.keyword || "-");
        const titleTd = create("td", "", row.title || "-");

        const linkTd = create("td");
        if (row.url) {
          const a = create("a", "mono", row.url);
          a.href = row.url;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          linkTd.appendChild(a);
        } else {
          linkTd.textContent = "-";
        }

        const severityTd = create("td", "mono", String(row.severity ?? "-"));
        const sourceTd = create("td", "mono", row.source || "-");

        [targetTd, statusTd, keywordTd, titleTd, linkTd, severityTd, sourceTd].forEach((td) => tr.appendChild(td));
        tbody.appendChild(tr);
      });
    }

    table.appendChild(tbody);
    wrap.appendChild(table);
    container.appendChild(wrap);
  };

  const summarize = (scan, rows) => {
    const stats = {
      status: scan.status || "unknown",
      targets: Number(scan.target_count || 0),
      completed: Number(scan.completed_count || 0),
      partial: Number(scan.partial_count || 0),
      failed: Number(scan.failed_count || 0),
      cancelled: Number(scan.cancelled_count || 0),
      matches: Number(scan.match_count || 0),
    };

    const host = document.getElementById("statsHost");
    clear(host);

    const cards = [
      [t("stats.status", "Status"), stats.status],
      [t("stats.targets", "Targets"), String(stats.targets)],
      [t("stats.matches", "Matches"), String(stats.matches)],
      [t("stats.completed", "Completed"), String(stats.completed)],
      [t("stats.failed", "Failed"), String(stats.failed + stats.partial + stats.cancelled)],
    ];

    const grid = create("div", "stats");
    cards.forEach(([label, value]) => {
      const card = create("div", "stat");
      const l = create("div", "label", label);
      const v = create("div", "value", value);
      card.appendChild(l);
      card.appendChild(v);
      grid.appendChild(card);
    });

    host.appendChild(grid);

    const mergedRows = [];
    const byResult = new Map();
    rows.forEach((entry) => {
      const key = `${entry.id}`;
      if (!byResult.has(key)) {
        byResult.set(key, {
          target: entry.target,
          status: entry.status,
          keyword: entry.keyword,
          title: entry.title,
          url: entry.url,
          severity: entry.severity,
          source: entry.source,
        });
      } else {
        byResult.set(`${entry.id}-${entry.keyword}-${entry.url}`, {
          target: entry.target,
          status: entry.status,
          keyword: entry.keyword,
          title: entry.title,
          url: entry.url,
          severity: entry.severity,
          source: entry.source,
        });
      }
    });

    byResult.forEach((value) => mergedRows.push(value));
    renderResultsTable(mergedRows.filter((r) => r.keyword || r.url || r.title || r.status));
  };

  const refreshScan = async (scanId) => {
    const scanRes = await api("GET", `/scans/${scanId}`);
    const resultRes = await api("GET", `/scans/${scanId}/results`);
    const scan = scanRes.data.scan;
    const rows = resultRes.data.results || [];

    currentScan = scan;
    summarize(scan, rows);

    const done = ["completed", "partial", "failed", "cancelled"].includes(scan.status);
    if (done && pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
      notify(t("scan.finished", "Scan finished."), scan.status === "completed" ? "success" : "warning");
    }

    const progress = document.getElementById("scanProgress");
    const checked = Number(scan.completed_count || 0) + Number(scan.partial_count || 0) + Number(scan.failed_count || 0) + Number(scan.cancelled_count || 0);
    const total = Math.max(1, Number(scan.target_count || 1));
    const pct = Math.min(100, Math.round((checked / total) * 100));
    progress.value = pct;
    document.getElementById("progressText").textContent = `${checked}/${total} (${pct}%)`;

    const exportHost = document.getElementById("exportHost");
    clear(exportHost);
    if (done) {
      ["csv", "json", "xlsx", "pdf"].forEach((fmt) => {
        const btn = create("button", "secondary", fmt.toUpperCase());
        btn.addEventListener("click", () => {
          window.open(`${state.apiBase}/reports/${scan.id}.${fmt}`, "_blank");
        });
        exportHost.appendChild(btn);
      });
    }
  };

  const startScan = async (event) => {
    event.preventDefault();
    try {
      const targets = document
        .getElementById("targets")
        .value.split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);

      const keywords = sanitizeKeywordList(document.getElementById("keywords").value || "casino");
      const excludeKeywords = sanitizeKeywordList(document.getElementById("excludeKeywords").value || "");
      const keywordMode = document.getElementById("keywordMode").value;
      const exactMatch = document.getElementById("exactMatch").checked;
      const sync = document.getElementById("syncMode").checked;

      if (!targets.length) {
        notify(t("scan.target_required", "Please enter at least one target."), "warning");
        return;
      }

      notify(t("scan.started", "Scan started."), "success");

      const response = await api("POST", "/scans", {
        targets,
        keywords,
        excludeKeywords,
        keywordMode,
        exactMatch,
        sync,
      });

      const scan = response.data.scan;
      await refreshScan(scan.id);

      if (!["completed", "partial", "failed", "cancelled"].includes(scan.status)) {
        if (pollTimer) {
          clearInterval(pollTimer);
        }
        pollTimer = setInterval(() => {
          refreshScan(scan.id).catch((e) => notify(e.message, "error"));
        }, 2500);
      }
    } catch (error) {
      notify(error.message || String(error), "error");
    }
  };

  const runLegacyBatch = async () => {
    const targets = document
      .getElementById("targets")
      .value.split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const keywords = document.getElementById("keywords").value;

    if (!targets.length) {
      notify(t("scan.target_required", "Please enter at least one target."), "warning");
      return;
    }

    const progress = document.getElementById("scanProgress");
    progress.value = 0;

    let completed = 0;
    const total = targets.length;

    const results = await deterministicWorkerPool(
      targets,
      async (target) => {
        const response = await fetch("/forbidden_checker.php", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Requested-With": "XMLHttpRequest",
          },
          body: JSON.stringify({ domain: target, extraKeywords: keywords }),
        });
        const data = await response.json();
        completed += 1;
        progress.value = Math.round((completed / total) * 100);
        document.getElementById("progressText").textContent = `${completed}/${total}`;
        return data;
      },
      5
    );

    const rows = [];
    results.forEach((item) => {
      if (item.status === "fulfilled") {
        const data = item.value;
        const status = data.status === "completed" ? "completed" : "failed";
        (data.casinoResults || []).forEach((tuple) => {
          rows.push({
            target: data.domain,
            status,
            keyword: tuple[2] || "casino",
            title: tuple[0],
            url: tuple[1],
            severity: 70,
            source: "legacy",
          });
        });
        (data.extraKeywordResults || []).forEach((tuple) => {
          rows.push({
            target: data.domain,
            status,
            keyword: tuple[2] || "keyword",
            title: tuple[0],
            url: tuple[1],
            severity: 65,
            source: "legacy",
          });
        });
      } else {
        rows.push({
          target: String(item.item),
          status: "failed",
          keyword: "-",
          title: String(item.reason?.message || "Legacy scan failed"),
          url: "",
          severity: 0,
          source: "legacy",
        });
      }
    });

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
      rows.map((row, idx) => ({ id: idx + 1, ...row }))
    );

    notify(t("scan.legacy_done", "Legacy batch run completed."), "success");
  };

  const resetScan = () => {
    currentScan = null;
    clearInterval(pollTimer);
    pollTimer = null;
  };

  const showResults = () => {
    if (currentScan && currentScan.id) {
      refreshScan(currentScan.id).catch(notifyError);
    }
  };

  const scanPanel = () => {
    const formCard = create("section", "card");
    const form = create("form", "shell");

    const gridA = create("div", "grid-2");

    const targetsBlock = create("div");
    targetsBlock.appendChild(create("label", "", t("scan.targets", "Targets (one per line)"), { for: "targets" }));
    const targets = create("textarea");
    targets.id = "targets";
    targets.rows = 7;
    targets.placeholder = "example.com\nhttps://news.example.org";
    targetsBlock.appendChild(targets);
    // Sitemap discovery and bulk import buttons
    const targetTools = create("div", "controls");
    targetTools.style.marginTop = "6px";

    const sitemapBtn = create("button", "secondary", t("sitemap.discover", "Discover from Sitemap"));
    sitemapBtn.type = "button";
    sitemapBtn.addEventListener("click", async () => {
      const firstTarget = targets.value.split(/\r?\n/)[0]?.trim();
      if (!firstTarget) {
        notify(t("sitemap.enter_domain", "Enter a domain first."), "warning");
        return;
      }
      try {
        sitemapBtn.disabled = true;
        const res = await api("POST", "/sitemap/discover", { domain: firstTarget });
        const urls = res.data.urls || [];
        if (urls.length === 0) {
          notify(t("sitemap.no_urls", "No URLs found in sitemap."), "info");
          return;
        }
        targets.value = urls.join("\n");
        notify(t("sitemap.found", "Found") + ` ${urls.length} URLs`, "success");
      } catch (error) {
        notify(error.message || String(error), "error");
      } finally {
        sitemapBtn.disabled = false;
      }
    });

    const bulkImportBtn = create("button", "secondary", t("bulk.import", "Bulk Import"));
    bulkImportBtn.type = "button";
    bulkImportBtn.addEventListener("click", async () => {
      const content = prompt(t("bulk.paste_prompt", "Paste URLs (one per line or CSV):"));
      if (!content) return;
      try {
        const res = await api("POST", "/bulk-import", { content, format: "auto" });
        const urls = res.data.urls || [];
        if (urls.length === 0) {
          notify(t("bulk.no_urls", "No valid URLs found."), "warning");
          return;
        }
        targets.value = urls.join("\n");
        notify(t("bulk.imported", "Imported") + ` ${urls.length} URLs (${res.data.skipped || 0} skipped)`, "success");
      } catch (error) {
        notify(error.message || String(error), "error");
      }
    });

    targetTools.appendChild(sitemapBtn);
    targetTools.appendChild(bulkImportBtn);
    targetsBlock.appendChild(targetTools);

    targetsBlock.appendChild(create("small", "hint", t("scan.targets_hint", "Domains or URLs. SSRF-safe validation is enforced.")));

    const keywordsBlock = create("div", "shell");

    const keywordsWrap = create("div");
    keywordsWrap.appendChild(create("label", "", t("scan.keywords", "Keywords"), { for: "keywords" }));
    const keywords = create("input");
    keywords.id = "keywords";
    keywords.value = "casino";
    keywords.placeholder = "casino, betting, slot";
    keywordsWrap.appendChild(keywords);

    const excludesWrap = create("div");
    excludesWrap.appendChild(create("label", "", t("scan.exclude_keywords", "Exclude Keywords"), { for: "excludeKeywords" }));
    const excludeKeywords = create("input");
    excludeKeywords.id = "excludeKeywords";
    excludeKeywords.placeholder = "example: test, demo";
    excludesWrap.appendChild(excludeKeywords);

    const optionsGrid = create("div", "grid-2");

    const modeWrap = create("div");
    modeWrap.appendChild(create("label", "", t("scan.keyword_mode", "Keyword Mode"), { for: "keywordMode" }));
    const mode = create("select");
    mode.id = "keywordMode";
    [
      ["exact", t("scan.mode_exact", "Exact/contains")],
      ["regex", t("scan.mode_regex", "Regex")],
    ].forEach(([value, label]) => {
      const opt = create("option", "", label);
      opt.value = value;
      mode.appendChild(opt);
    });
    modeWrap.appendChild(mode);

    const toggles = create("div", "shell");
    const exactWrap = create("label", "", "");
    const exact = create("input");
    exact.id = "exactMatch";
    exact.type = "checkbox";
    exactWrap.appendChild(exact);
    exactWrap.appendChild(document.createTextNode(" " + t("scan.exact_match", "Strict exact title match")));

    const syncWrap = create("label", "", "");
    const sync = create("input");
    sync.id = "syncMode";
    sync.type = "checkbox";
    syncWrap.appendChild(sync);
    syncWrap.appendChild(document.createTextNode(" " + t("scan.sync", "Run synchronously (small batches)")));

    toggles.appendChild(exactWrap);
    toggles.appendChild(syncWrap);

    optionsGrid.appendChild(modeWrap);
    optionsGrid.appendChild(toggles);

    keywordsBlock.appendChild(keywordsWrap);
    keywordsBlock.appendChild(excludesWrap);
    keywordsBlock.appendChild(optionsGrid);

    gridA.appendChild(targetsBlock);
    gridA.appendChild(keywordsBlock);

    form.appendChild(gridA);

    const actionRow = create("div", "controls");
    const startBtn = create("button", "", t("scan.start", "Start Scan"));
    startBtn.type = "submit";

    const legacyBtn = create("button", "secondary", t("scan.legacy_run", "Run Legacy Worker Pool"));
    legacyBtn.type = "button";
    legacyBtn.addEventListener("click", runLegacyBatch);

    actionRow.appendChild(startBtn);
    actionRow.appendChild(legacyBtn);

    form.appendChild(actionRow);

    const progress = create("progress", "progress");
    progress.id = "scanProgress";
    progress.max = 100;
    progress.value = 0;
    progress.setAttribute("aria-label", t("scan.progress", "Scan progress"));
    form.appendChild(progress);

    const progressText = create("div", "mono", "0/0");
    progressText.id = "progressText";
    form.appendChild(progressText);

    form.addEventListener("submit", startScan);

    formCard.appendChild(form);

    const statsCard = create("section", "card");
    const statsTitle = create("h2", "title", t("stats.title", "Scan Summary"));
    statsCard.appendChild(statsTitle);

    const statsHost = create("div");
    statsHost.id = "statsHost";
    statsCard.appendChild(statsHost);

    const exportTitle = create("h3", "title", t("report.exports", "Exports"));
    exportTitle.style.fontSize = "1rem";
    statsCard.appendChild(exportTitle);

    const exportHost = create("div", "controls");
    exportHost.id = "exportHost";
    statsCard.appendChild(exportHost);


    const tableCard = create("section", "card");
    tableCard.appendChild(create("h2", "title", t("table.title", "Findings")));
    const tableHost = create("div");
    tableHost.id = "resultTableHost";
    tableCard.appendChild(tableHost);

    return [formCard, statsCard, tableCard];
  };

  const summaryPanel = () => null;
  const findingsPanel = () => null;

  // ── Dashboard Panel ──────────────────────────────────────────
  const dashboardPanel = () => {
    const card = create("section", "card");
    card.appendChild(create("h2", "title", t("dashboard.title", "Dashboard")));

    const host = create("div");
    host.id = "dashboardHost";
    host.textContent = t("dashboard.loading", "Loading dashboard...");
    card.appendChild(host);

    (async () => {
      try {
        const res = await api("GET", "/dashboard");
        clear(host);

        const overview = res.data.overview || {};
        const statsGrid = create("div", "stats");
        [
          [t("dashboard.total_scans", "Total Scans"), String(overview.total_scans || 0)],
          [t("dashboard.total_targets", "Total Targets"), String(overview.total_targets || 0)],
          [t("dashboard.total_matches", "Total Matches"), String(overview.total_matches || 0)],
          [t("dashboard.active_schedules", "Active Schedules"), String(overview.active_schedules || 0)],
          [t("dashboard.total_tags", "Tags"), String(overview.total_tags || 0)],
        ].forEach(([label, value]) => {
          const stat = create("div", "stat");
          stat.appendChild(create("div", "label", label));
          stat.appendChild(create("div", "value", value));
          statsGrid.appendChild(stat);
        });
        host.appendChild(statsGrid);

        const topKw = res.data.top_keywords || [];
        if (topKw.length > 0) {
          host.appendChild(create("h3", "title", t("dashboard.top_keywords", "Top Keywords")));
          const kwList = create("div", "shell");
          topKw.forEach((kw) => {
            kwList.appendChild(create("div", "mono", `${kw.keyword}: ${kw.match_count} ${t("dashboard.matches", "matches")}`));
          });
          host.appendChild(kwList);
        }
      } catch (error) {
        host.textContent = error.message || String(error);
      }
    })();

    return card;
  };

  // ── Tags Panel ──────────────────────────────────────────────
  const tagsPanel = () => {
    const card = create("section", "card");
    card.appendChild(create("h2", "title", t("tags.title", "Tags")));
    card.appendChild(create("p", "subtitle", t("tags.subtitle", "Organize your scans with color-coded tags.")));

    const host = create("div");
    host.id = "tagsHost";
    card.appendChild(host);

    const controls = create("div", "controls");
    controls.style.marginTop = "10px";

    const nameInput = create("input");
    nameInput.placeholder = t("tags.name_placeholder", "Tag name");
    nameInput.style.maxWidth = "200px";

    const colorInput = create("input");
    colorInput.type = "color";
    colorInput.value = "#6b7280";
    colorInput.style.width = "40px";
    colorInput.style.height = "32px";
    colorInput.style.padding = "2px";

    const addBtn = create("button", "secondary", t("tags.add", "Add Tag"));
    addBtn.type = "button";
    addBtn.addEventListener("click", async () => {
      const name = nameInput.value.trim();
      if (!name) return;
      try {
        await api("POST", "/tags", { name, color: colorInput.value });
        nameInput.value = "";
        notify(t("tags.created", "Tag created."), "success");
        refreshTags();
      } catch (error) {
        notify(error.message || String(error), "error");
      }
    });

    controls.appendChild(nameInput);
    controls.appendChild(colorInput);
    controls.appendChild(addBtn);
    card.appendChild(controls);

    const refreshTags = async () => {
      try {
        const res = await api("GET", "/tags");
        const tags = res.data.items || [];
        clear(host);
        if (tags.length === 0) {
          host.appendChild(create("div", "mono", t("tags.empty", "No tags yet.")));
          return;
        }
        tags.forEach((tag) => {
          const row = create("div", "controls");
          row.style.marginBottom = "4px";
          const badge = create("span", "badge", tag.name);
          badge.style.backgroundColor = tag.color || "#6b7280";
          badge.style.color = "#fff";
          badge.style.padding = "2px 8px";
          badge.style.borderRadius = "4px";
          const count = create("span", "mono", `(${tag.scan_count || 0} scans)`);
          row.appendChild(badge);
          row.appendChild(count);
          host.appendChild(row);
        });
      } catch (error) {
        host.textContent = error.message || String(error);
      }
    };
    refreshTags();

    return card;
  };

  // ── Scheduled Scans Panel ───────────────────────────────────
  const schedulesPanel = () => {
    const card = create("section", "card");
    card.appendChild(create("h2", "title", t("schedules.title", "Scheduled Scans")));
    card.appendChild(create("p", "subtitle", t("schedules.subtitle", "Set up recurring scans on a schedule.")));

    const host = create("div");
    host.id = "schedulesHost";
    card.appendChild(host);

    const form = create("div", "shell");
    form.style.marginTop = "10px";

    const nameInput = create("input");
    nameInput.placeholder = t("schedules.name_placeholder", "Schedule name");

    const cronSelect = create("select");
    [
      ["daily", t("schedules.daily", "Daily")],
      ["weekly", t("schedules.weekly", "Weekly")],
      ["monthly", t("schedules.monthly", "Monthly")],
      ["hourly", t("schedules.hourly", "Hourly")],
    ].forEach(([value, label]) => {
      const opt = create("option", "", label);
      opt.value = value;
      cronSelect.appendChild(opt);
    });

    const schedTargets = create("textarea");
    schedTargets.rows = 3;
    schedTargets.placeholder = t("schedules.targets_placeholder", "Targets (one per line)");

    const schedKeywords = create("input");
    schedKeywords.placeholder = t("schedules.keywords_placeholder", "Keywords (comma-separated)");
    schedKeywords.value = "casino";

    const addBtn = create("button", "", t("schedules.create", "Create Schedule"));
    addBtn.type = "button";
    addBtn.addEventListener("click", async () => {
      const name = nameInput.value.trim();
      const targets = schedTargets.value.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
      const keywords = sanitizeKeywordList(schedKeywords.value || "casino");
      const cron = cronSelect.value;
      if (!name || !targets.length) {
        notify(t("schedules.fill_required", "Fill in name and targets."), "warning");
        return;
      }
      try {
        await api("POST", "/schedules", { name, targets, keywords, cron });
        nameInput.value = "";
        schedTargets.value = "";
        notify(t("schedules.created", "Schedule created."), "success");
        refreshSchedules();
      } catch (error) {
        notify(error.message || String(error), "error");
      }
    });

    form.appendChild(nameInput);
    form.appendChild(cronSelect);
    form.appendChild(schedTargets);
    form.appendChild(schedKeywords);
    form.appendChild(addBtn);
    card.appendChild(form);

    const refreshSchedules = async () => {
      try {
        const res = await api("GET", "/schedules");
        const items = res.data.items || [];
        clear(host);
        if (items.length === 0) {
          host.appendChild(create("div", "mono", t("schedules.empty", "No scheduled scans.")));
          return;
        }
        items.forEach((s) => {
          const row = create("div", "controls");
          row.style.marginBottom = "6px";
          const active = Number(s.is_active) === 1;
          const badge = create("span", `badge ${active ? "completed" : "cancelled"}`, active ? "ACTIVE" : "PAUSED");
          const info = create("span", "mono", `${s.name} | ${s.schedule_cron} | ${t("schedules.next", "Next")}: ${s.next_run_at || "-"}`);
          const toggleBtn = create("button", "secondary", active ? t("schedules.pause", "Pause") : t("schedules.resume", "Resume"));
          toggleBtn.type = "button";
          toggleBtn.addEventListener("click", async () => {
            try {
              await api("POST", `/schedules/${s.id}/toggle`, { active: !active });
              refreshSchedules();
            } catch (error) {
              notify(error.message || String(error), "error");
            }
          });
          row.appendChild(badge);
          row.appendChild(info);
          row.appendChild(toggleBtn);
          host.appendChild(row);
        });
      } catch (error) {
        host.textContent = error.message || String(error);
      }
    };
    refreshSchedules();

    return card;
  };

  const dashboardFeed = { reset: () => {}, load: () => {} };
  const tagsFeed = dashboardFeed;
  const schedulesFeed = dashboardFeed;
  const refreshTags = () => {};
  const refreshSchedules = () => {};

  let updaterStatus = null;
  let updaterStatusLoading = false;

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
        notify(error.message || String(error), "error");
      }
      throw error;
    } finally {
      updaterStatusLoading = false;
    }
  };

  const checkForUpdatesAction = async (force = false) => {
    try {
      const res = await api("POST", "/updates/check", { force });
      updaterStatus = res?.data?.update || updaterStatus;
      notify(t("update.check_success", "Update check completed."), "success");
      render();
    } catch (error) {
      notify(error.message || String(error), "error");
    }
  };

  const approveUpdateAction = async () => {
    const version = updaterStatus?.latestVersion || "";
    if (!version) {
      notify(t("update.no_pending", "No pending update found."), "warning");
      return;
    }

    try {
      const res = await api("POST", "/updates/approve", { version });
      updaterStatus = res?.data?.update || updaterStatus;
      notify(t("update.approve_success", "Update approved."), "success");
      render();
    } catch (error) {
      notify(error.message || String(error), "error");
    }
  };

  const revokeApprovalAction = async () => {
    const version = updaterStatus?.approvedVersion || "";
    try {
      const payload = version ? { version } : {};
      const res = await api("POST", "/updates/revoke-approval", payload);
      updaterStatus = res?.data?.update || updaterStatus;
      notify(t("update.revoke_success", "Approval revoked."), "success");
      render();
    } catch (error) {
      notify(error.message || String(error), "error");
    }
  };

  const updaterPanel = () => {
    const card = create("section", "card");
    card.appendChild(create("h2", "title", t("update.title", "Software Updates")));
    card.appendChild(create("p", "subtitle", t("update.subtitle", "Check GitHub releases and approve safe updates for CLI apply.")));

    if (updaterStatusLoading && updaterStatus === null) {
      card.appendChild(create("div", "mono", t("update.loading", "Loading update status...")));
      return card;
    }

    const status = updaterStatus || {};
    const statsGrid = create("div", "stats");
    const cards = [
      [t("update.installed", "Installed"), status.installedVersion || "-"],
      [t("update.latest", "Latest"), status.latestVersion || "-"],
      [t("update.status", "Status"), status.status || "idle"],
      [t("update.last_check", "Last Check"), formatTimestamp(status.lastCheckAt)],
      [t("update.last_apply", "Last Apply"), formatTimestamp(status.lastApplyAt)],
    ];

    cards.forEach(([label, value]) => {
      const stat = create("div", "stat");
      stat.appendChild(create("div", "label", label));
      stat.appendChild(create("div", "value", String(value)));
      statsGrid.appendChild(stat);
    });

    card.appendChild(statsGrid);

    const meta = create("div", "shell");
    meta.appendChild(create("div", "mono", `${t("update.approved", "Approved")}: ${status.approvedVersion || "-"}`));
    meta.appendChild(create("div", "mono", `${t("update.transport", "Last Transport")}: ${status.lastTransport || "-"}`));
    meta.appendChild(create("div", "mono", `${t("update.error", "Last Error")}: ${status.lastError || "-"}`));
    card.appendChild(meta);

    const controls = create("div", "controls");
    const checkBtn = create("button", "secondary", t("update.check", "Check for updates"));
    checkBtn.type = "button";
    checkBtn.addEventListener("click", () => checkForUpdatesAction(true));

    const approveBtn = create("button", "", t("update.approve", "Approve update"));
    approveBtn.type = "button";
    const canApprove = Boolean(status.latestVersion && status.status === "update_available");
    approveBtn.disabled = !canApprove;
    approveBtn.addEventListener("click", approveUpdateAction);

    const revokeBtn = create("button", "danger", t("update.revoke", "Revoke approval"));
    revokeBtn.type = "button";
    revokeBtn.disabled = !status.approvedVersion;
    revokeBtn.addEventListener("click", revokeApprovalAction);

    controls.appendChild(checkBtn);
    controls.appendChild(approveBtn);
    controls.appendChild(revokeBtn);
    card.appendChild(controls);

    card.appendChild(create("small", "hint", t("update.apply_hint", "Applying updates runs only via CLI/cron: `php bin/updater.php --apply-approved`.")));
    return card;
  };

  const resetUpdater = () => {
    updaterStatus = null;
    updaterStatusLoading = false;
  };

  const loadUpdater = async () => {
    if (isAdminUser() && updaterStatus === null && !updaterStatusLoading) {
      await refreshUpdaterStatus(true).catch((error) => {
        updaterStatus = { status: "failed", lastError: error?.message || String(error) };
      });
      if (isAdminUser()) {
        render();
      }
    }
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
      create("p", "hint", t("token.no_expiry", "This token does not expire."))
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
    const line = parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 0;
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
        kind: "danger", icon: "out", flip: true, id: `logout${place}`, action: "logout", onClick: logout,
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
    bar.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && menuOpen) {
        setMenu(false);
        byId("menuToggle").focus();
      }
    });
    return bar;
  };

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
        // A new screen is read from its start, as after loading a page.
        root.tabIndex = -1;
        root.focus({ preventScroll: true });
        root.removeAttribute("tabindex");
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
