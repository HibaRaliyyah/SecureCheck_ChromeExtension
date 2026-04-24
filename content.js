/**
 * Content Script — Collects page-level security signals.
 * Runs in the context of the visited page.
 */

(function collectPageSignals() {
    const data = {};

    // 1. Detect mixed content (HTTP resources on HTTPS page)
    if (location.protocol === "https:") {
        const allResources = [
            ...document.querySelectorAll("img[src], script[src], link[href], iframe[src]")
        ];
        const mixed = allResources.some(el => {
            const src = el.src || el.href || "";
            return src.startsWith("http://");
        });
        data.hasMixedContent = mixed;
    } else {
        data.hasMixedContent = false;
    }

    // 2. Detect password fields on non-HTTPS pages
    if (location.protocol !== "https:") {
        const passwordFields = document.querySelectorAll("input[type='password']");
        data.passwordOnHttp = passwordFields.length > 0;
    } else {
        data.passwordOnHttp = false;
    }

    // 3. Detect forms that submit to external domains
    const currentHost = location.hostname;
    const forms = document.querySelectorAll("form[action]");
    let externalFormAction = false;
    forms.forEach(form => {
        const action = form.getAttribute("action") || "";
        if (action.startsWith("http://") || action.startsWith("https://")) {
            try {
                const actionUrl = new URL(action);
                if (actionUrl.hostname !== currentHost) {
                    externalFormAction = true;
                }
            } catch (_) { }
        }
    });
    data.externalFormAction = externalFormAction;

    // 4. Count tracking scripts
    const TRACKER_PATTERNS = [
        "google-analytics", "googletagmanager", "doubleclick",
        "facebook.net", "fbevents", "hotjar", "mixpanel",
        "segment.io", "amplitude", "mouseflow", "fullstory",
        "crazyegg", "clicky", "pingdom", "newrelic", "datadog",
        "twitterads", "linkedin.com/insight", "adroll", "quantserve"
    ];
    const allScripts = [...document.querySelectorAll("script[src]")];
    const trackerCount = allScripts.filter(s =>
        TRACKER_PATTERNS.some(pattern => (s.src || "").toLowerCase().includes(pattern))
    ).length;
    data.trackerCount = trackerCount;

    // 5. Page title and meta description for display
    data.title = document.title || "Untitled Page";
    const metaDesc = document.querySelector('meta[name="description"]');
    data.metaDescription = metaDesc ? metaDesc.getAttribute("content") : "";

    // 6. Count total external scripts (third-party JS)
    const externalScripts = allScripts.filter(s => {
        try {
            return new URL(s.src).hostname !== currentHost;
        } catch (_) { return false; }
    });
    data.externalScriptCount = externalScripts.length;

    // Send data to popup via background
    chrome.runtime.sendMessage({
        type: "PAGE_DATA",
        data: data
    });
})();
