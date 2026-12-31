// Right-click a link -> stash it in session storage and light the badge.
// No network here: the popup explains and the user confirms before sending.
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "phish-or-not-check",
    title: "Check with phish-or-not / Verificar com phish-or-not",
    contexts: ["link"],
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== "phish-or-not-check" || !info.linkUrl) return;
  await chrome.storage.session.set({ pendingLink: info.linkUrl });
  await chrome.action.setBadgeText({ text: "1" });
});
