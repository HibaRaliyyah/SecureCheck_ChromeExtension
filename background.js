/**
 * Background Service Worker
 * Stores per-tab page data from content.js and serves it to the popup.
 */

const tabData = {};

// Listen for messages from content.js
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === "PAGE_DATA" && sender.tab) {
        tabData[sender.tab.id] = {
            data: message.data,
            url: sender.tab.url,
            timestamp: Date.now()
        };
        sendResponse({ ok: true });
    }

    // Popup requests tab data
    if (message.type === "GET_TAB_DATA") {
        const tabId = message.tabId;
        if (tabData[tabId]) {
            sendResponse(tabData[tabId]);
        } else {
            sendResponse(null);
        }
    }

    return true; // keep message channel open for async response
});

// Clean up old data when tab is closed
chrome.tabs.onRemoved.addListener((tabId) => {
    delete tabData[tabId];
});

// Re-inject content script if tab navigates
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === "complete" && tab.url && !tab.url.startsWith("chrome://")) {
        chrome.scripting.executeScript({
            target: { tabId },
            files: ["content.js"]
        }).catch(() => { }); // ignore injection errors (e.g. chrome:// pages)
    }
});
