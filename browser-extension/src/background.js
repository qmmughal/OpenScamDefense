const MENU_ID = "osd-check-selection";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: MENU_ID,
    title: "Check selected text with OpenScamDefense",
    contexts: ["selection"],
  });
  chrome.storage.local.get(["protectionLevel"], (res) => {
    if (!res.protectionLevel) {
      chrome.storage.local.set({ protectionLevel: "local_only" });
    }
  });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === MENU_ID && info.selectionText) {
    // Store only the explicitly selected text temporarily for popup display; never record browsing history
    chrome.storage.local.set({ pendingSelectionText: info.selectionText.slice(0, 10000) });
  }
});
