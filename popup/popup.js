/**
 * Popup Script — Orchestrates the UI rendering.
 */

const LEVEL_CONFIG = {
    Safe: {
        icon: "🛡️",
        description: "This website appears safe. Encryption is active, no major threats detected.",
        ringColor: "#22c55e",
        className: "safe"
    },
    Medium: {
        icon: "⚠️",
        description: "Some risks detected. Proceed with caution, especially with personal data.",
        ringColor: "#f59e0b",
        className: "medium"
    },
    Risk: {
        icon: "🚨",
        description: "Significant security threats detected. Avoid entering personal information.",
        ringColor: "#ef4444",
        className: "risk"
    }
};

// DOM refs
const loadingEl = document.getElementById("loading-state");
const errorEl = document.getElementById("error-state");
const mainEl = document.getElementById("main-content");

function showError(msg) {
    loadingEl.classList.add("hidden");
    errorEl.classList.remove("hidden");
    document.getElementById("error-message").textContent = msg;
}

function formatHostname(url) {
    try { return new URL(url).hostname || url; } catch (_) { return url; }
}

function animateScore(el, target) {
    let current = 0;
    const step = () => {
        current = Math.min(current + 2, target);
        el.textContent = current;
        if (current < target) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
}

function setRing(score, color) {
    const fill = document.getElementById("score-ring-fill");
    const circumference = 314; // 2 * π * 50
    const offset = circumference - (score / 100) * circumference;
    fill.style.stroke = color;
    // brief delay so CSS transition fires
    setTimeout(() => { fill.style.strokeDashoffset = offset; }, 80);

    document.getElementById("score-number").style.color = color;
}

function setChip(id, text, cls) {
    const chip = document.getElementById(id);
    chip.querySelector("span:last-child").textContent = text;
    chip.classList.remove("good", "warn", "bad");
    if (cls) chip.classList.add(cls);
}

function renderReasons(reasons) {
    const list = document.getElementById("reasons-list");
    list.innerHTML = "";
    reasons.forEach((r, i) => {
        const li = document.createElement("li");
        li.className = `reason-item ${r.type}`;
        li.style.animationDelay = `${i * 0.06}s`;
        li.innerHTML = `<span class="reason-text">${r.text}</span>`;
        list.appendChild(li);
    });
}

function valClass(val, goodIf, badIf) {
    if (goodIf(val)) return "good";
    if (badIf(val)) return "bad";
    return "warn";
}

function renderDetails(details) {
    const grid = document.getElementById("details-grid");
    grid.innerHTML = "";

    const cards = [
        {
            label: "Protocol",
            value: details.https === true ? "HTTPS" : details.https === false ? "HTTP" : "Local",
            cls: details.https === true ? "good" : details.https === false ? "bad" : ""
        },
        {
            label: "Trackers",
            value: `${details.trackerCount ?? 0} found`,
            cls: details.trackerCount === 0 ? "good" : details.trackerCount > 5 ? "bad" : "warn"
        },
        {
            label: "Mixed Content",
            value: details.mixedContent ? "Detected" : "Clean",
            cls: details.mixedContent ? "bad" : "good"
        },
        {
            label: "Password on HTTP",
            value: details.passwordOnHttp ? "⚠ Yes" : "No",
            cls: details.passwordOnHttp ? "bad" : "good"
        },
        {
            label: "External Forms",
            value: details.externalFormAction ? "Detected" : "None",
            cls: details.externalFormAction ? "bad" : "good"
        },
        {
            label: "IP Address",
            value: details.isIpAddress ? "Yes (suspicious)" : "No",
            cls: details.isIpAddress ? "bad" : "good"
        },
        {
            label: "Subdomain Depth",
            value: `${details.subdomainDepth ?? 0} level(s)`,
            cls: (details.subdomainDepth ?? 0) >= 3 ? "warn" : "good"
        },
        {
            label: "URL Length",
            value: `${details.urlLength ?? 0} chars`,
            cls: (details.urlLength ?? 0) > 200 ? "warn" : "good"
        },
        {
            label: "Punycode",
            value: details.punycode ? "Detected" : "None",
            cls: details.punycode ? "bad" : "good"
        },
        {
            label: "Trusted Domain",
            value: details.knownSafe ? "Yes" : "Unknown",
            cls: details.knownSafe ? "good" : ""
        }
    ];

    cards.forEach(card => {
        const div = document.createElement("div");
        div.className = "detail-card";
        div.innerHTML = `
      <div class="d-label">${card.label}</div>
      <div class="d-value ${card.cls || ""}">${card.value}</div>
    `;
        grid.appendChild(div);
    });
}

function renderResult(url, result, pageTitle) {
    const config = LEVEL_CONFIG[result.level];

    // Section: Site info
    const hostname = formatHostname(url);
    document.getElementById("site-url").textContent = hostname;
    document.getElementById("site-title").textContent = pageTitle || "—";

    // Favicon
    const faviconEl = document.getElementById("site-favicon");
    const faviconUrl = `https://www.google.com/s2/favicons?domain=${hostname}&sz=32`;
    faviconEl.innerHTML = `<img src="${faviconUrl}" alt="" onerror="this.parentElement.innerHTML='<span class=favicon-fallback>🌐</span>'" />`;

    // Score ring
    setRing(result.score, config.ringColor);
    animateScore(document.getElementById("score-number"), result.score);

    // Level badge
    const badge = document.getElementById("level-badge");
    badge.className = `level-badge ${config.className}`;
    document.getElementById("level-icon").textContent = config.icon;
    document.getElementById("level-text").textContent = result.level;
    document.getElementById("level-description").textContent = config.description;

    // Quick chips
    const d = result.details;
    setChip("chip-https",
        d.https === true ? "HTTPS ✓" : d.https === false ? "HTTP ✗" : "Local",
        d.https === true ? "good" : d.https === false ? "bad" : "warn"
    );
    setChip("chip-trackers",
        `${d.trackerCount ?? 0} Trackers`,
        d.trackerCount === 0 ? "good" : d.trackerCount > 5 ? "bad" : "warn"
    );
    setChip("chip-domain",
        d.knownSafe ? "Trusted" : d.suspiciousTld ? "Suspicious TLD" : "Unknown",
        d.knownSafe ? "good" : d.suspiciousTld ? "bad" : ""
    );

    // Reasons + details
    renderReasons(result.reasons);
    renderDetails(d);

    // Scan time
    document.getElementById("scan-time").textContent =
        `Scanned ${new Date().toLocaleTimeString()}`;

    // Show main content
    loadingEl.classList.add("hidden");
    mainEl.classList.remove("hidden");
}

// ─── Init ─────────────────────────────────────────────────────────────────

async function init() {
    try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab) { showError("No active tab found."); return; }

        const url = tab.url || "";

        // Handle special pages
        if (url.startsWith("chrome://") || url.startsWith("chrome-extension://") || url.startsWith("about:")) {
            const result = {
                score: 95,
                level: "Safe",
                reasons: [
                    { type: "positive", text: "✅ This is an internal browser page — no external threats" }
                ],
                details: {
                    https: null, trackerCount: 0, mixedContent: false,
                    passwordOnHttp: false, externalFormAction: false,
                    isIpAddress: false, subdomainDepth: 0, urlLength: url.length,
                    punycode: false, knownSafe: true, suspiciousTld: null
                }
            };
            renderResult(url, result, tab.title || "Browser Page");
            return;
        }

        // Request page data from background
        chrome.runtime.sendMessage({ type: "GET_TAB_DATA", tabId: tab.id }, (response) => {
            let pageData = {};
            if (response && response.data) {
                pageData = response.data;
            }

            const result = analyzeUrl(url, pageData);
            renderResult(url, result, pageData.title || tab.title || "");
        });

    } catch (err) {
        showError("An error occurred. Try reopening the extension.");
        console.error(err);
    }
}

// Refresh button
document.getElementById("refresh-btn").addEventListener("click", () => {
    mainEl.classList.add("hidden");
    errorEl.classList.add("hidden");
    loadingEl.classList.remove("hidden");

    // Re-inject content script then re-analyze
    chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
        if (!tab) { showError("No tab found."); return; }
        chrome.scripting.executeScript(
            { target: { tabId: tab.id }, files: ["content.js"] },
            () => setTimeout(init, 400)
        );
    });
});

init();
