/**
 * Website Security Analyzer — Core Scoring Engine
 * Analyzes URL and page data to produce a risk score and level.
 */

const SUSPICIOUS_TLDS = [
  ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw",
  ".top", ".click", ".loan", ".work", ".bid", ".win",
  ".download", ".stream", ".gdn", ".racing", ".online",
  ".science", ".accountant", ".review", ".party", ".trade"
];

const PHISHING_KEYWORDS = [
  "login", "signin", "verify", "secure", "account", "update",
  "confirm", "banking", "paypal", "amazon", "apple", "microsoft",
  "google", "password", "credential", "support", "helpdesk"
];

const SAFE_TLDS = [".gov", ".edu", ".mil"];

const KNOWN_SAFE_DOMAINS = [
  "google.com", "microsoft.com", "apple.com", "github.com",
  "stackoverflow.com", "wikipedia.org", "amazon.com", "youtube.com",
  "cloudflare.com", "mozilla.org", "w3.org", "npmjs.com"
];

/**
 * Main analysis function.
 * @param {string} url - The full URL of the current tab.
 * @param {object} pageData - Data collected from content.js.
 * @returns {{ score: number, level: string, reasons: string[], details: object }}
 */
function analyzeUrl(url, pageData = {}) {
  let score = 60; // Start at neutral
  const reasons = [];
  const details = {};

  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch (e) {
    return {
      score: 0,
      level: "Risk",
      reasons: ["Unable to parse URL — this page may be dangerous."],
      details: { url }
    };
  }

  const protocol = parsedUrl.protocol;
  const hostname = parsedUrl.hostname.toLowerCase();
  const fullUrl = url.toLowerCase();

  details.url = url;
  details.protocol = protocol;
  details.hostname = hostname;

  // ─── 1. HTTPS Check ───────────────────────────────────────────────────
  if (protocol === "https:") {
    score += 20;
    reasons.push({ type: "positive", text: "✅ Connection is encrypted (HTTPS)" });
    details.https = true;
  } else if (protocol === "http:") {
    score -= 30;
    reasons.push({ type: "danger", text: "🔴 No encryption — plain HTTP connection (data can be intercepted)" });
    details.https = false;
  } else {
    // chrome://, file://, etc.
    score += 10;
    reasons.push({ type: "info", text: "ℹ️ Internal or local page (not a web server)" });
    details.https = null;
  }

  // ─── 2. Known Safe Domains ────────────────────────────────────────────
  const isKnownSafe = KNOWN_SAFE_DOMAINS.some(d => hostname === d || hostname.endsWith("." + d));
  if (isKnownSafe) {
    score += 20;
    reasons.push({ type: "positive", text: "✅ Domain is a well-known trusted website" });
    details.knownSafe = true;
  } else {
    details.knownSafe = false;
  }

  // ─── 3. Safe TLD Check ────────────────────────────────────────────────
  const isSafeTld = SAFE_TLDS.some(tld => hostname.endsWith(tld));
  if (isSafeTld) {
    score += 15;
    reasons.push({ type: "positive", text: "✅ Government / Educational domain (.gov / .edu)" });
    details.safeTld = true;
  } else {
    details.safeTld = false;
  }

  // ─── 4. Suspicious TLD Check ─────────────────────────────────────────
  const suspiciousTld = SUSPICIOUS_TLDS.find(tld => hostname.endsWith(tld));
  if (suspiciousTld) {
    score -= 25;
    reasons.push({ type: "danger", text: `🔴 Suspicious top-level domain detected: "${suspiciousTld}"` });
    details.suspiciousTld = suspiciousTld;
  } else {
    details.suspiciousTld = null;
  }

  // ─── 5. Phishing Keywords in Domain ───────────────────────────────────
  const foundKeywords = PHISHING_KEYWORDS.filter(kw => hostname.includes(kw));
  if (foundKeywords.length > 0 && !isKnownSafe) {
    score -= foundKeywords.length * 8;
    reasons.push({ type: "danger", text: `🔴 Suspicious keywords in domain: "${foundKeywords.join('", "')}" — possible phishing` });
    details.phishingKeywords = foundKeywords;
  } else {
    details.phishingKeywords = [];
  }

  // ─── 6. Homoglyph / Punycode Detection ───────────────────────────────
  if (hostname.startsWith("xn--")) {
    score -= 20;
    reasons.push({ type: "warning", text: "🟡 Punycode / internationalized domain detected — possible lookalike attack" });
    details.punycode = true;
  } else {
    details.punycode = false;
  }

  // ─── 7. Excessive Subdomains ──────────────────────────────────────────
  const subdomainCount = hostname.split(".").length - 2;
  if (subdomainCount >= 3) {
    score -= 10;
    reasons.push({ type: "warning", text: `🟡 Unusually deep subdomain structure (${subdomainCount} levels) — common in phishing` });
    details.subdomainDepth = subdomainCount;
  } else {
    details.subdomainDepth = subdomainCount;
  }

  // ─── 8. IP Address Usage ─────────────────────────────────────────────
  const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
  if (ipRegex.test(hostname)) {
    score -= 20;
    reasons.push({ type: "danger", text: "🔴 Domain is an IP address — legitimate sites don't typically use raw IPs" });
    details.isIpAddress = true;
  } else {
    details.isIpAddress = false;
  }

  // ─── 9. Long URL / Data Encoding ─────────────────────────────────────
  if (url.length > 200) {
    score -= 10;
    reasons.push({ type: "warning", text: `🟡 Very long URL (${url.length} chars) — may be used to hide true destination` });
    details.urlLength = url.length;
  } else {
    details.urlLength = url.length;
  }

  if (url.includes("%") && (url.match(/%[0-9a-fA-F]{2}/g) || []).length > 5) {
    score -= 10;
    reasons.push({ type: "warning", text: "🟡 Heavily percent-encoded URL — common obfuscation technique" });
    details.encodedUrl = true;
  } else {
    details.encodedUrl = false;
  }

  // ─── 10. Mixed Content (from page data) ──────────────────────────────
  if (pageData.hasMixedContent) {
    score -= 15;
    reasons.push({ type: "warning", text: "🟡 Mixed content detected — page loads insecure HTTP resources over HTTPS" });
    details.mixedContent = true;
  } else {
    details.mixedContent = pageData.hasMixedContent === false ? false : null;
  }

  // ─── 11. Password Field on HTTP ──────────────────────────────────────
  if (pageData.passwordOnHttp) {
    score -= 30;
    reasons.push({ type: "danger", text: "🔴 Password field on non-HTTPS page — credentials will be sent unencrypted!" });
    details.passwordOnHttp = true;
  } else {
    details.passwordOnHttp = false;
  }

  // ─── 12. External Form Actions ────────────────────────────────────────
  if (pageData.externalFormAction) {
    score -= 20;
    reasons.push({ type: "danger", text: "🔴 Form submits data to an external/different domain — possible data theft" });
    details.externalFormAction = true;
  } else {
    details.externalFormAction = false;
  }

  // ─── 13. Too Many Trackers ────────────────────────────────────────────
  const trackerCount = pageData.trackerCount || 0;
  if (trackerCount > 10) {
    score -= 10;
    reasons.push({ type: "warning", text: `🟡 High tracker density (${trackerCount} detected) — heavy surveillance of your activity` });
  } else if (trackerCount > 0) {
    reasons.push({ type: "info", text: `ℹ️ ${trackerCount} tracking script(s) detected` });
  }
  details.trackerCount = trackerCount;

  // ─── 14. No Issues Found ─────────────────────────────────────────────
  const dangerCount = reasons.filter(r => r.type === "danger").length;
  if (dangerCount === 0 && score >= 70) {
    reasons.push({ type: "positive", text: "✅ No major security threats detected" });
  }

  // ─── Final Scoring ────────────────────────────────────────────────────
  score = Math.min(100, Math.max(0, Math.round(score)));

  let level;
  if (score >= 70) {
    level = "Safe";
  } else if (score >= 40) {
    level = "Medium";
  } else {
    level = "Risk";
  }

  details.finalScore = score;
  details.level = level;

  return { score, level, reasons, details };
}
