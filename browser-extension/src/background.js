import { addSiteException, evaluateNavigationUrl, removeSiteException } from "./protection.js";

const MENU_ID = "osd-check-selection";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: MENU_ID,
    title: "Check selected text with OpenScamDefense",
    contexts: ["selection"],
  });
  chrome.storage.local.get(
    ["protectionLevel", "realtimeProtectionEnabled", "allowedSites", "localIntelDomains"],
    (res) => {
      const updates = {};
      if (!res.protectionLevel) updates.protectionLevel = "local_only";
      if (typeof res.realtimeProtectionEnabled !== "boolean") updates.realtimeProtectionEnabled = false;
      if (!Array.isArray(res.allowedSites)) updates.allowedSites = [];
      if (!Array.isArray(res.localIntelDomains)) updates.localIntelDomains = [];
      if (Object.keys(updates).length > 0) {
        chrome.storage.local.set(updates);
      }
    }
  );
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === MENU_ID && info.selectionText) {
    // Store only explicitly selected snippet transiently; never store browsing history
    chrome.storage.local.set({ pendingSelectionText: info.selectionText.slice(0, 10000) });
  }
});

// Register navigation check strictly if optional webNavigation permission was granted by user opt-in
if (chrome.webNavigation && chrome.webNavigation.onCommitted) {
  chrome.webNavigation.onCommitted.addListener((details) => {
    if (details.frameId !== 0) return;
    chrome.storage.local.get(
      ["realtimeProtectionEnabled", "allowedSites", "localIntelDomains"],
      (cfg) => {
        const result = evaluateNavigationUrl(details.url, {
          enabled: Boolean(cfg.realtimeProtectionEnabled),
          allowedSites: cfg.allowedSites || [],
          localIntelDomains: cfg.localIntelDomains || [],
        });
        if (result.action === "warn_interstitial") {
          chrome.action.setBadgeText({ text: "RISK", tabId: details.tabId });
        } else {
          chrome.action.setBadgeText({ text: "", tabId: details.tabId });
        }
      }
    );
  });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || typeof msg !== "object") return false;
  if (msg.type === "osd_add_exception") {
    chrome.storage.local.get(["allowedSites"], (cfg) => {
      const updated = addSiteException(msg.url, cfg.allowedSites || []);
      chrome.storage.local.set({ allowedSites: updated }, () => sendResponse({ allowedSites: updated }));
    });
    return true;
  }
  if (msg.type === "osd_remove_exception") {
    chrome.storage.local.get(["allowedSites"], (cfg) => {
      const updated = removeSiteException(msg.url, cfg.allowedSites || []);
      chrome.storage.local.set({ allowedSites: updated }, () => sendResponse({ allowedSites: updated }));
    });
    return true;
  }
  return false;
});
