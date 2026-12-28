// Runs in a headless browser after public/assets/app.js, see UiBehaviorTest.php.
// Requests are answered by hand, so the order of the answers is under control.
(() => {
  const { messages } = window.__FCC_STATE__;
  const results = [];
  const waiting = [];
  const el = (selector) => document.querySelector(selector);
  const check = (name, passed, seen) => results.push({ name, passed: Boolean(passed), seen: String(seen ?? "") });
  const settle = () => new Promise((resolve) => setTimeout(resolve, 60));

  const scan = {
    id: 1, status: "completed", target_count: 1, completed_count: 1, partial_count: 0, failed_count: 0, cancelled_count: 0, match_count: 0, suppressed_count: 3,
  };
  const update = { status: "update_available", installedVersion: "1.0.0", latestVersion: "2.0.0", approvedVersion: null };
  const answers = {
    "/api/v1/me": { user: window.__FCC_STATE__.user, csrfToken: "x" },
    "/api/v1/dashboard": { overview: {}, top_keywords: [] },
    "/api/v1/tags": { items: [] },
    "/api/v1/schedules": {
      items: [
        { id: 1, name: "Nightly", schedule_cron: "1,".repeat(29) + "10", is_active: 1, next_run_at: null, created_by: 1 },
        { id: 2, name: "Of a colleague", schedule_cron: "daily", is_active: 1, next_run_at: null, created_by: 2 },
      ],
    },
    "/api/v1/updates/status": { update },
    "/api/v1/scans/1": { scan },
    "/api/v1/scans/1/results": { results: [] },
  };

  // The browser reads the body of a real response in its own time, on a slow computer after settle().
  // These bodies are there at once, so all that follows an answer has happened when settle() returns.
  const reply = (body, status = 200, headers = {}, blob = null) => {
    const text = typeof body === "string" ? body : JSON.stringify(body);
    return Object.assign(new Response(text, { status, headers }), { json: async () => JSON.parse(text), blob: async () => blob });
  };
  window.fetch = (url, options = {}) => (options.method === "GET" && answers[url]
    ? Promise.resolve(reply({ success: true, data: answers[url] }))
    : new Promise((resolve) => waiting.push({ url, resolve })));
  const answer = async (url, body, status, headers, blob) => {
    const at = waiting.findIndex((request) => request.url === url);
    if (at < 0) {
      throw new Error(`No request to ${url}`);
    }
    waiting.splice(at, 1)[0].resolve(reply(body, status, headers, blob));
    await settle();
  };
  const legacyAnswer = {
    domain: "a.example", status: "completed", casinoResults: [["Legacy title", "https://a.example/casino"]], extraKeywordResults: [], error: null,
  };
  const notice = () => el("#noticeHost .toast p")?.textContent;
  // Every live region around a message announces it.
  const LIVE = "[role=status], [role=alert], [role=log], [aria-live]";
  const emptyRegions = [...document.querySelectorAll(`#noticeHost ${LIVE.replaceAll(", ", ", #noticeHost ")}`)];
  const checkAnnouncement = (name, key, role) => {
    const regions = [...document.querySelectorAll(LIVE)].filter((region) => region.textContent.includes(messages[key]));
    check(
      `${name} is announced once, as ${role}`,
      regions.length === 1 && regions[0].getAttribute("role") === role && emptyRegions.includes(regions[0]),
      regions.map((region) => region.cloneNode().outerHTML).join()
    );
  };

  // Downloads and new tabs are recorded instead of carried out.
  const saved = [];
  const opened = [];
  const { createObjectURL } = URL;
  URL.createObjectURL = (blob) => {
    saved.push({ blob });
    return createObjectURL.call(URL, blob);
  };
  window.open = (url) => opened.push(url);
  document.addEventListener("click", (event) => {
    if (event.target.matches("a[download]")) {
      event.preventDefault();
      Object.assign(saved.at(-1), { name: event.target.download, url: event.target.href });
    }
  });

  const run = async () => {
    await settle();
    el("#targets").value = "a.example";

    // A run must not be started while the other one waits: its result would be lost.
    el("#startScan").click();
    check("legacy run is locked while a scan starts", el("#runLegacy").disabled);
    el("#runLegacy").click();
    check("no legacy request while a scan starts", !waiting.some(({ url }) => url === "/forbidden_checker.php"));
    await answer("/api/v1/scans", { success: true, data: { scan } }, 201);
    check("hidden matches are mentioned", el("#statsHost").textContent.includes(messages["stats.suppressed"].replace("{count}", "3")), el("#statsHost").textContent);
    check("the findings say what was checked", el("#findings").textContent.includes(messages["table.scope"]), el("#findings").textContent);
    check("nothing is unverified after a complete scan", !el("#unverifiedNote"));
    check("both runs are open after the scan", !el("#startScan").disabled && !el("#runLegacy").disabled);

    el("#runLegacy").click();
    check("scan is locked during a legacy run", el("#startScan").disabled);
    el("#targets").form.dispatchEvent(new Event("submit", { cancelable: true }));
    check("no scan request during a legacy run", !waiting.some(({ url }) => url === "/api/v1/scans"));
    await answer("/forbidden_checker.php", legacyAnswer);
    check("legacy result is shown", el("#findings").textContent.includes("Legacy title"), el("#findings").textContent);
    check("legacy run is reported", notice() === messages["scan.legacy_done"], notice());
    check("both runs are open after the legacy run", !el("#startScan").disabled && !el("#runLegacy").disabled);

    el("#runLegacy").click();
    await answer("/forbidden_checker.php", "<b>Warning</b>");
    check(
      "unreadable legacy answer is explained",
      el("#findings").textContent.includes(messages["error.unexpected_response"]) && !el("#findings").textContent.includes("HTTP 200"),
      el("#findings").textContent
    );

    // A site that did not answer has not resolved its findings.
    answers["/api/v1/scans/2"] = { scan: { ...scan, id: 2, status: "failed", completed_count: 0, failed_count: 1 } };
    answers["/api/v1/scans/2/results"] = { results: [{ id: 1, target: "a.example", status: "failed" }] };
    el("#startScan").click();
    await answer("/api/v1/scans", { success: true, data: answers["/api/v1/scans/2"] }, 201);
    check("findings of an unread target are called unverified", el("#summary").textContent.includes(messages["stats.unverified"]), el("#summary").textContent);

    // A report is saved under the name the server gives it. An error is a message on this page.
    const report = "/api/v1/reports/2.xlsx";
    const file = new Blob(["a,b"]);
    const attachment = { "Content-Disposition": 'attachment; filename="scan-2.csv"' };
    el("#export-xlsx").focus();
    el("#export-xlsx").click();
    check("an export waits for the server", el("#export-xlsx").disabled && !el("#export-pdf").disabled);
    await answer(report, "a,b", 200, attachment, file);
    check("a report is saved", saved.length === 1 && saved[0].name === "scan-2.csv" && saved[0].url.startsWith("blob:"), JSON.stringify(saved));
    check("a report is saved unchanged", saved[0]?.blob === file);
    check("the export button is ready again", !el("#export-xlsx").disabled && document.activeElement === el("#export-xlsx") && !el("body > a"), document.activeElement.id);
    for (const [name, key, ...rest] of [
      ["a failed export", "error.report_export_failed", { success: false, error: { code: "report_export_failed", message: "x" } }, 422],
      ["a missing permission", "error.forbidden", { success: false, error: { code: "forbidden", message: "x" } }, 403],
      ["the page of a proxy", "error.unexpected_response", "<h1>Login</h1>", 200],
    ]) {
      el("#export-xlsx").click();
      await answer(report, ...rest);
      check(`${name} is explained`, notice() === messages[key], notice());
      checkAnnouncement(name, key, "alert");
      check(`${name} can be tried again`, !el("#export-xlsx").disabled);
    }
    check("an export opens no tab and saves no error", opened.length === 0 && saved.length === 1, opened.join());
    check("export buttons do not announce a new tab", el("#export-csv").textContent === "CSV", el("#export-csv").textContent);

    // While a button waits, its text changes and its height does not.
    const press = (selector, waitingText) => {
      const { height } = el(selector).getBoundingClientRect();
      el(selector).click();
      check(`${selector} names the waiting state`, el(selector).textContent === messages[waitingText], el(selector).textContent);
      check(`${selector} keeps its height`, el(selector).getBoundingClientRect().height === height, `${height} -> ${el(selector).getBoundingClientRect().height}`);
    };
    // The server sends this text in English only.
    const failure = (code) => ({ success: false, error: { code, message: "An internal error occurred.", locale: "de-DE" } });
    const checkNotice = (name, key) => check(name, notice() === messages[key], notice());

    press("#approveUpdate", "update.approving");
    await answer("/api/v1/updates/approve", failure("update_approval_failed"), 422);
    checkNotice("approval error is translated", "error.update_approve");
    checkAnnouncement("an error", "error.update_approve", "alert");

    press("#checkUpdates", "update.checking");
    await answer("/api/v1/updates/check", failure("update_check_failed"), 500);
    checkNotice("update check error is translated", "error.internal");

    el("#approveUpdate").click();
    await answer("/api/v1/updates/approve", { success: true, data: { update: { ...update, status: "approved", approvedVersion: "2.0.0" } } });
    el("#revokeApproval").click();
    el("dialog .btn.danger").click();
    check("#revokeApproval names the waiting state", el("#revokeApproval").textContent === messages["update.revoking"], el("#revokeApproval").textContent);
    await answer("/api/v1/updates/revoke-approval", failure("update_revoke_failed"), 422);
    checkNotice("revocation error is translated", "error.update_revoke");

    el("#bulkImport").click();
    el("#bulkText").value = "https://a.example/";
    press("dialog [type=submit]", "bulk.importing");
    await answer("/api/v1/bulk-import", failure("bulk_import_failed"), 422);
    check("bulk import error is shown in the dialog", el("dialog .note.error")?.textContent === messages["error.bulk_import_failed"], el("dialog")?.textContent);
    el("dialog .btn.secondary").click();

    press("#logoutBar", "auth.logging_out");
    await answer("/api/v1/auth/logout", failure("internal_error"), 500);
    checkNotice("internal error is translated", "error.internal");
    checkAnnouncement("the next error", "error.internal", "alert");
    check("a message replaces the one before", document.querySelectorAll("#noticeHost .toast").length === 1);
    el("#createSchedule").click();
    checkAnnouncement("a warning", "schedules.fill_required", "alert");
    el("#noticeHost .toast .icon-btn").click();
    check("a closed message leaves its region empty", emptyRegions.length === 2 && emptyRegions.every((region) => region.isConnected && !region.hasChildNodes()));

    // Page position and sticky bar.
    document.activeElement.blur();
    window.scrollTo(0, 600);
    const before = window.scrollY;
    el("#menuToggle, #localeBar").focus();
    el("#localeBar").focus();
    check("focus in the bar keeps the page position", before === 600 && window.scrollY === before, `${before} -> ${window.scrollY}`);
    window.scrollTo(0, window.scrollY + el("#newTagName").getBoundingClientRect().top - 10);
    el("#newTagName").focus();
    check(
      "a focused field is not covered by the bar",
      el("#newTagName").getBoundingClientRect().top >= el(".bar").getBoundingClientRect().bottom,
      el("#newTagName").getBoundingClientRect().top
    );

    el("#app").style.width = "320px";
    await settle();
    const host = el("#schedulesHost").getBoundingClientRect();
    const cron = el("#schedulesHost .sc-meta bdi").getBoundingClientRect();
    check("a long cron expression wraps", cron.right <= host.right + 1, `${cron.right} > ${host.right}`);

    // The phone menu closes when somebody goes on elsewhere, and with Escape from everywhere.
    const menuIsOpen = () => !el("#menu").hidden && el("#menuToggle").getAttribute("aria-expanded") === "true";
    const fire = (target, type, init) => target.dispatchEvent(new (type === "keydown" ? KeyboardEvent : PointerEvent)(type, { bubbles: true, composed: true, ...init }));
    const top = () => el("#scan").getBoundingClientRect().top;
    const topBefore = top();
    const openMenu = () => {
      fire(el("#menuToggle svg"), "pointerdown");
      el("#menuToggle").focus();
      el("#menuToggle").click();
    };
    openMenu();
    check("the menu opens over the page", menuIsOpen() && top() === topBefore, `${topBefore} -> ${top()}`);
    el("#menu-scan").focus();
    fire(el("#menu-scan"), "pointerdown");
    el("#logoutMenu").focus();
    check("the menu stays open while it is used", menuIsOpen());
    el("#targets").focus();
    check("the menu closes when focus leaves it", !menuIsOpen() && document.activeElement === el("#targets"), document.activeElement.id);
    openMenu();
    fire(el("#scan"), "pointerdown");
    check("the menu closes when the page is pressed", !menuIsOpen());
    openMenu();
    document.activeElement.blur();
    fire(document.body, "keydown", { key: "Escape" });
    check("Escape closes the menu from everywhere", !menuIsOpen() && document.activeElement === el("#menuToggle"), document.activeElement.id);
    el("#targets").focus();
    fire(el("#targets"), "keydown", { key: "Escape" });
    check("Escape moves nothing while the menu is closed", document.activeElement === el("#targets"), document.activeElement.id);
    openMenu();
    el("#issueTokenMenu").focus();
    el("#issueTokenMenu").click();
    fire(document.activeElement, "keydown", { key: "Escape" });
    check("the menu stays open behind its dialog", menuIsOpen() && el("dialog").contains(document.activeElement), document.activeElement.id);
    el("dialog .btn.secondary").click();
    check("focus returns from the dialog to the menu", menuIsOpen() && document.activeElement === el("#issueTokenMenu"), document.activeElement.id);
    fire(document.activeElement, "keydown", { key: "Escape" });
    check("Escape closes the menu from inside", !menuIsOpen() && document.activeElement === el("#menuToggle"), document.activeElement.id);

    // Next login, with the legacy endpoint turned off.
    window.__FCC_STATE__.legacyEnabled = false;
    el("#logoutBar").click();
    await answer("/api/v1/auth/logout", { success: true, data: {} });
    check("focus is in the first field after the logout", document.activeElement === el("#loginEmail"), document.activeElement.id);
    checkAnnouncement("the logout", "auth.logged_out", "status");
    el("#loginEmail").value = "a@example.com";
    el("#loginPassword").value = "x";
    el("#loginEmail").form.dispatchEvent(new Event("submit", { cancelable: true }));
    await answer("/api/v1/auth/login", { success: true, data: { user: { id: 1, roles: ["admin"] }, csrfToken: "y" } });
    check("focus is on the heading of the page after the login", document.activeElement === el("main #scan-h"), document.activeElement.id);
    check("the heading is no tab stop", el("#scan-h").tabIndex === -1, el("#scan-h").tabIndex);
    checkAnnouncement("the login", "auth.logged_in", "status");
    check("the legacy button follows the switch of the endpoint", el("#startScan") && !el("#runLegacy"), el("#app").textContent.slice(0, 200));

    const canToggle = () => [1, 2].map((id) => !el(`#toggleSchedule-${id}`).disabled).join();
    check("an administrator changes every schedule", canToggle() === "true,true", canToggle());
    el("#logoutBar").click();
    await answer("/api/v1/auth/logout", { success: true, data: {} });
    el("#loginEmail").value = "b@example.com";
    el("#loginPassword").value = "x";
    el("#loginEmail").form.dispatchEvent(new Event("submit", { cancelable: true }));
    await answer("/api/v1/auth/login", { success: true, data: { user: { id: 1, roles: ["analyst"] }, csrfToken: "z" } });
    check("an analyst changes own schedules only", canToggle() === "true,false", canToggle());

    check("the page respects its Content-Security-Policy", window.__cspViolations.length === 0, window.__cspViolations.join("; "));
  };

  run().catch((error) => check(`script stopped after "${results.at(-1)?.name}"`, false, error.stack)).finally(() => {
    // Not with fetch, which is replaced above. The test waits for this request.
    const request = new XMLHttpRequest();
    request.open("POST", "/results");
    request.send(JSON.stringify(results));
  });
})();
