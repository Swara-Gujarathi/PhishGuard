/* PHISHGUARD frontend controller — uses Fetch API and safe DOM construction. */

(function () {
  "use strict";

  const THEME_STORAGE_KEY = "phishguard_theme";
  const page = document.body.dataset.page || "dashboard";

  function getSavedTheme() {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      return saved === "light" || saved === "dark" ? saved : "dark";
    } catch (_err) {
      return "dark";
    }
  }

  function applyTheme(theme) {
    const normalized = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", normalized);

    const btn = document.getElementById("themeToggle");
    const label = document.getElementById("themeToggleLabel");
    if (btn) {
      const isLight = normalized === "light";
      btn.setAttribute("aria-pressed", String(isLight));
      btn.setAttribute(
        "aria-label",
        isLight ? "Switch to dark theme" : "Switch to light theme"
      );
    }
    if (label) {
      label.textContent = normalized === "light" ? "Dark Theme" : "Light Theme";
    }
  }

  function initThemeToggle() {
    applyTheme(getSavedTheme());

    const btn = document.getElementById("themeToggle");
    if (!btn) return;

    btn.addEventListener("click", () => {
      const active = document.documentElement.getAttribute("data-theme") || "dark";
      const next = active === "dark" ? "light" : "dark";
      applyTheme(next);
      try {
        localStorage.setItem(THEME_STORAGE_KEY, next);
      } catch (_err) {
        // Ignore storage quota or privacy-mode errors.
      }
    });
  }

  /**
   * Format a scan timestamp into Asia/Kolkata (IST) as YYYY-MM-DD HH:MM:SS.
   * - Timezone-less SQLite timestamps (YYYY-MM-DD HH:MM:SS) are treated as UTC.
   * - Strings with explicit offsets (Z, +HH:MM, -HH:MM, GMT, UTC) keep their offset.
   */
  function formatTimestampIST(rawTimestamp) {
    if (!rawTimestamp || typeof rawTimestamp !== "string") return "";
    const trimmed = rawTimestamp.trim();

    let dateObj;
    const sqliteNaiveMatch =
      /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?$/.exec(trimmed);

    if (sqliteNaiveMatch) {
      dateObj = new Date(
        Date.UTC(
          Number(sqliteNaiveMatch[1]),
          Number(sqliteNaiveMatch[2]) - 1,
          Number(sqliteNaiveMatch[3]),
          Number(sqliteNaiveMatch[4]),
          Number(sqliteNaiveMatch[5]),
          Number(sqliteNaiveMatch[6])
        )
      );
    } else {
      const hasExplicitTz = /(?:Z|[+-]\d{2}:?\d{2}|GMT|UTC)$/i.test(trimmed);
      if (!hasExplicitTz) {
        return trimmed;
      }
      const parsedMs = Date.parse(trimmed);
      if (Number.isNaN(parsedMs)) return trimmed;
      dateObj = new Date(parsedMs);
    }

    try {
      const formatter = new Intl.DateTimeFormat("en-CA", {
        timeZone: "Asia/Kolkata",
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      });
      const parts = formatter.formatToParts(dateObj);
      const map = {};
      for (const part of parts) {
        if (part.type !== "literal") map[part.type] = part.value;
      }
      const hour = map.hour === "24" ? "00" : map.hour;
      return `${map.year}-${map.month}-${map.day} ${hour}:${map.minute}:${map.second}`;
    } catch (_err) {
      const istDate = new Date(dateObj.getTime() + 330 * 60 * 1000);
      const pad = (n) => String(n).padStart(2, "0");
      return (
        `${istDate.getUTCFullYear()}-${pad(istDate.getUTCMonth() + 1)}-${pad(istDate.getUTCDate())} ` +
        `${pad(istDate.getUTCHours())}:${pad(istDate.getUTCMinutes())}:${pad(istDate.getUTCSeconds())}`
      );
    }
  }

  function initSidebar() {
    const toggle = document.getElementById("menuToggle");
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    if (!toggle || !sidebar || !backdrop) return;

    function closeSidebar() {
      sidebar.classList.remove("open");
      backdrop.classList.remove("open");
    }

    toggle.addEventListener("click", () => {
      sidebar.classList.toggle("open");
      backdrop.classList.toggle("open");
    });

    backdrop.addEventListener("click", closeSidebar);
  }

  function setHidden(el, hidden) {
    if (!el) return;
    el.classList.toggle("hidden", Boolean(hidden));
  }

  function riskBadgeClass(level) {
    if (level === "High Risk") return "badge badge-high";
    if (level === "Medium Risk") return "badge badge-medium";
    return "badge badge-low";
  }

  function createFindingElement(finding) {
    const li = document.createElement("li");
    li.className = "finding-item";

    const top = document.createElement("div");
    top.className = "finding-top";

    const nameSpan = document.createElement("span");
    nameSpan.textContent = finding.rule_name || "Indicator";

    const sevSpan = document.createElement("span");
    const severity = finding.severity || "Low";
    const weight = Number(finding.weight ?? 0);
    sevSpan.textContent = `${severity} (+${weight})`;

    top.appendChild(nameSpan);
    top.appendChild(sevSpan);

    const desc = document.createElement("div");
    desc.className = "finding-text";
    desc.textContent = finding.explanation || "";

    li.appendChild(top);
    li.appendChild(desc);
    return li;
  }

  async function fetchJson(url, options) {
    const response = await fetch(url, options);
    let data = {};
    try {
      data = await response.json();
    } catch (_err) {
      data = {};
    }
    if (!response.ok) {
      const message = data.error || `Request failed (${response.status}).`;
      const error = new Error(message);
      error.status = response.status;
      throw error;
    }
    return data;
  }

  function updateDashboardStats(scans) {
    const totalEl = document.getElementById("statTotal");
    const highEl = document.getElementById("statHigh");
    const mediumEl = document.getElementById("statMedium");
    const lowEl = document.getElementById("statLow");
    if (!totalEl || !highEl || !mediumEl || !lowEl) return;

    let high = 0;
    let medium = 0;
    let low = 0;

    for (const scan of scans) {
      if (scan.risk_level === "High Risk") high += 1;
      else if (scan.risk_level === "Medium Risk") medium += 1;
      else low += 1;
    }

    totalEl.textContent = String(scans.length);
    highEl.textContent = String(high);
    mediumEl.textContent = String(medium);
    lowEl.textContent = String(low);
  }

  async function loadDashboardStats() {
    try {
      const data = await fetchJson("/api/history");
      updateDashboardStats(Array.isArray(data.scans) ? data.scans : []);
    } catch (_err) {
      // Leave default zeros if history is unavailable on initial load.
    }
  }

  function renderScanResult(result) {
    const section = document.getElementById("resultsSection");
    const urlEl = document.getElementById("resultUrl");
    const metaEl = document.getElementById("resultMeta");
    const scoreEl = document.getElementById("resultScore");
    const badgeEl = document.getElementById("resultBadge");
    const summaryEl = document.getElementById("resultSummary");
    const findingsList = document.getElementById("findingsList");
    const recsList = document.getElementById("recommendationsList");
    if (!section) return;

    urlEl.textContent = result.url || "";
    const metaParts = [];
    if (result.scan_id !== undefined) metaParts.push(`Scan #${result.scan_id}`);
    if (result.scanned_at) metaParts.push(`Scanned: ${formatTimestampIST(result.scanned_at)}`);
    metaEl.textContent = metaParts.join(" · ");

    scoreEl.textContent = "";
    scoreEl.appendChild(document.createTextNode(String(result.risk_score ?? 0)));
    const denom = document.createElement("span");
    denom.textContent = "/100";
    scoreEl.appendChild(denom);

    badgeEl.className = riskBadgeClass(result.risk_level);
    badgeEl.textContent = result.risk_level || "Low Risk";

    summaryEl.textContent = result.summary || "";

    findingsList.textContent = "";
    const findings = Array.isArray(result.findings) ? result.findings : [];
    if (findings.length === 0) {
      const emptyLi = document.createElement("li");
      emptyLi.className = "finding-text";
      emptyLi.textContent = "No static phishing indicators were triggered.";
      findingsList.appendChild(emptyLi);
    } else {
      for (const finding of findings) {
        findingsList.appendChild(createFindingElement(finding));
      }
    }

    recsList.textContent = "";
    const recs = Array.isArray(result.recommendations) ? result.recommendations : [];
    for (const rec of recs) {
      const li = document.createElement("li");
      li.textContent = rec;
      recsList.appendChild(li);
    }

    setHidden(section, false);
  }

  function initDashboard() {
    loadDashboardStats();

    const form = document.getElementById("scanForm");
    const input = document.getElementById("urlInput");
    const button = document.getElementById("scanBtn");
    const errorEl = document.getElementById("scanError");
    const loadingEl = document.getElementById("scanLoading");
    if (!form || !input || !button) return;

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setHidden(errorEl, true);

      const url = input.value.trim();
      if (!url) {
        errorEl.textContent = "Please enter a URL to scan.";
        setHidden(errorEl, false);
        return;
      }

      button.disabled = true;
      setHidden(loadingEl, false);

      try {
        const result = await fetchJson("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url }),
        });
        renderScanResult(result);
        await loadDashboardStats();
      } catch (err) {
        errorEl.textContent = err.message || "Unable to scan URL.";
        setHidden(errorEl, false);
      } finally {
        button.disabled = false;
        setHidden(loadingEl, true);
      }
    });
  }

    function initQRScanner() {
    const form = document.getElementById("qrForm");
    const input = document.getElementById("qrImageInput");
    const button = document.getElementById("qrScanBtn");
    const preview = document.getElementById("qrPreview");
    const errorEl = document.getElementById("qrError");
    const loadingEl = document.getElementById("qrLoading");
    const resultEl = document.getElementById("qrResult");

    if (!form || !input || !button) return;

    let previewUrl = null;

    input.addEventListener("change", () => {
      setHidden(errorEl, true);
      setHidden(resultEl, true);
      preview.textContent = "";

      if (previewUrl) {
        URL.revokeObjectURL(previewUrl);
        previewUrl = null;
      }

      const file = input.files && input.files[0];
      if (!file) {
        setHidden(preview, true);
        return;
      }

      const allowedTypes = ["image/png", "image/jpeg", "image/webp"];

      if (!allowedTypes.includes(file.type)) {
        errorEl.textContent = "Please select a PNG, JPG, JPEG, or WEBP image.";
        setHidden(errorEl, false);
        input.value = "";
        setHidden(preview, true);
        return;
      }

      if (file.size > 5 * 1024 * 1024) {
        errorEl.textContent = "Image size must not exceed 5 MB.";
        setHidden(errorEl, false);
        input.value = "";
        setHidden(preview, true);
        return;
      }

      previewUrl = URL.createObjectURL(file);

      const img = document.createElement("img");
      img.src = previewUrl;
      img.alt = "Selected QR code image preview";

      preview.appendChild(img);
      setHidden(preview, false);
    });

    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      setHidden(errorEl, true);
      setHidden(resultEl, true);

      const file = input.files && input.files[0];

      if (!file) {
        errorEl.textContent = "Please choose a QR code image first.";
        setHidden(errorEl, false);
        return;
      }

      const formData = new FormData();
      formData.append("image", file);

      button.disabled = true;
      setHidden(loadingEl, false);

      try {
        const result = await fetchJson("/api/scan-qr", {
          method: "POST",
          body: formData
        });

        renderScanResult(result);

        resultEl.textContent = "";

        const heading = document.createElement("h3");
        heading.textContent = "QR Code Scan Result";

        const message = document.createElement("p");
        message.textContent = "The URL extracted from your QR code has been analyzed below.";

        resultEl.appendChild(heading);
        resultEl.appendChild(message);

        setHidden(resultEl, false);

        await loadDashboardStats();

      } catch (err) {
        errorEl.textContent = err.message || "Unable to scan QR code.";
        setHidden(errorEl, false);

      } finally {
        button.disabled = false;
        setHidden(loadingEl, true);
      }
    });
  }

  function openDetailModal(scan) {
    const modal = document.getElementById("detailModal");
    const titleEl = document.getElementById("modalTitle");
    const metaEl = document.getElementById("modalMeta");
    const listEl = document.getElementById("modalFindingsList");
    if (!modal || !titleEl || !metaEl || !listEl) return;

    titleEl.textContent = scan.url || "";
    metaEl.textContent =
      `Score: ${scan.risk_score}/100 · ${scan.risk_level} · ` +
      `Source: ${scan.source_type || "URL"} · Scanned: ${formatTimestampIST(scan.scanned_at)}`;

    listEl.textContent = "";
    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    if (findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-text";
      li.textContent = "No findings recorded for this scan.";
      listEl.appendChild(li);
    } else {
      for (const finding of findings) {
        listEl.appendChild(createFindingElement(finding));
      }
    }

    setHidden(modal, false);
  }

  function initHistoryPage() {
    const tableWrap = document.getElementById("historyTableWrap");
    const tbody = document.getElementById("historyTableBody");
    const emptyEl = document.getElementById("emptyHistory");
    const errorEl = document.getElementById("historyError");
    const loadingEl = document.getElementById("historyLoading");
    const modal = document.getElementById("detailModal");
    const closeModalBtn = document.getElementById("closeModalBtn");

    if (closeModalBtn && modal) {
      closeModalBtn.addEventListener("click", () => setHidden(modal, true));
      modal.addEventListener("click", (event) => {
        if (event.target === modal) setHidden(modal, true);
      });
    }

    async function loadHistory() {
      setHidden(errorEl, true);
      setHidden(loadingEl, false);
      setHidden(tableWrap, true);
      setHidden(emptyEl, true);

      try {
        const data = await fetchJson("/api/history");
        const scans = Array.isArray(data.scans) ? data.scans : [];
        tbody.textContent = "";

        if (scans.length === 0) {
          setHidden(emptyEl, false);
          return;
        }

        for (const scan of scans) {
          const tr = document.createElement("tr");

          const urlTd = document.createElement("td");
          urlTd.className = "url-cell";
          urlTd.textContent = scan.url || "";

          const scoreTd = document.createElement("td");
          scoreTd.textContent = `${scan.risk_score}/100`;

          const levelTd = document.createElement("td");
          const badge = document.createElement("span");
          badge.className = riskBadgeClass(scan.risk_level);
          badge.textContent = scan.risk_level || "Low Risk";
          levelTd.appendChild(badge);

          const dateTd = document.createElement("td");
          dateTd.textContent = formatTimestampIST(scan.scanned_at);

          const actionsTd = document.createElement("td");
          actionsTd.className = "actions-cell";

          const viewBtn = document.createElement("button");
          viewBtn.type = "button";
          viewBtn.className = "btn-secondary";
          viewBtn.textContent = "Details";
          viewBtn.addEventListener("click", async () => {
            try {
              const detail = await fetchJson(`/api/history/${scan.id}`);
              if (detail.scan) openDetailModal(detail.scan);
            } catch (err) {
              errorEl.textContent = err.message || "Failed to load scan details.";
              setHidden(errorEl, false);
            }
          });

          const deleteBtn = document.createElement("button");
          deleteBtn.type = "button";
          deleteBtn.className = "btn-danger";
          deleteBtn.textContent = "Delete";
          deleteBtn.addEventListener("click", async () => {
            try {
              await fetchJson(`/api/history/${scan.id}`, { method: "DELETE" });
              await loadHistory();
            } catch (err) {
              errorEl.textContent = err.message || "Failed to delete scan.";
              setHidden(errorEl, false);
            }
          });

          actionsTd.appendChild(viewBtn);
          actionsTd.appendChild(deleteBtn);

          tr.appendChild(urlTd);
          tr.appendChild(scoreTd);
          tr.appendChild(levelTd);
          tr.appendChild(dateTd);
          tr.appendChild(actionsTd);
          tbody.appendChild(tr);
        }

        setHidden(tableWrap, false);
      } catch (err) {
        errorEl.textContent = err.message || "Failed to load scan history.";
        setHidden(errorEl, false);
      } finally {
        setHidden(loadingEl, true);
      }
    }

    loadHistory();
  }

  document.addEventListener("DOMContentLoaded", () => {
    initThemeToggle();
    initSidebar();
    if (page === "dashboard") {
      initDashboard();
      initQRScanner();
    }
    if (page === "history") initHistoryPage();
  });
})();