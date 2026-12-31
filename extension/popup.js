import { STRINGS, pickLang, checkLink } from "./logic.js";

const lang = pickLang(navigator.language);
const t = STRINGS[lang];
const $ = (id) => document.getElementById(id);
$("title").textContent = t.title;
$("explain").textContent = t.explain;
$("link").placeholder = t.placeholder;
$("analyze").textContent = t.analyze;
$("cancel").textContent = t.cancel;

chrome.storage.session.get("pendingLink").then(({ pendingLink }) => {
  if (pendingLink) $("link").value = pendingLink;
});

$("cancel").addEventListener("click", async () => {
  await chrome.storage.session.remove("pendingLink");
  await chrome.action.setBadgeText({ text: "" });
  $("link").value = "";
  $("result").textContent = t.cancelled;  // nothing was sent
});

$("analyze").addEventListener("click", async () => {
  const result = await checkLink($("link").value, fetch);
  await chrome.storage.session.remove("pendingLink");
  await chrome.action.setBadgeText({ text: "" });
  if (!result.ok) {
    $("result").textContent =
      result.error === "invalid" ? t.invalid : t.failure;
    return;
  }
  const box = $("result");
  box.textContent = "";
  const head = document.createElement("p");
  head.textContent = `${t.score}: ${result.score}/100 — ${result.level}`;
  const list = document.createElement("ul");
  for (const f of result.findings) {
    const li = document.createElement("li");
    li.textContent = `(+${f.points}) ${f[lang] || f.en}`;
    list.appendChild(li);
  }
  const note = document.createElement("p");
  note.className = "small";
  note.textContent = t.limitations;
  box.append(head, list, note);
});
