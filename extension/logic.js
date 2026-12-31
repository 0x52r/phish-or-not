// Pure logic shared by popup and tests. No browser APIs, no network here.
export const API_URL = "https://phish-or-not-0x52r.vercel.app/api/analyze";

export const STRINGS = {
  en: {
    title: "Check a link",
    explain: "Only the link below is sent, to the phish-or-not API, " +
      "and only when you press Analyze. Nothing is sent while browsing.",
    placeholder: "Paste a link",
    analyze: "Analyze",
    cancel: "Cancel",
    cancelled: "Cancelled — nothing was sent.",
    invalid: "That does not look like an http(s) link.",
    failure: "The check failed. A failure does NOT mean the link is safe.",
    score: "Risk",
    limitations: "Heuristic score, not a guarantee. When in doubt, " +
      "open the official app or type the address yourself.",
  },
  pt: {
    title: "Verificar um link",
    explain: "Só o link abaixo é enviado, para a API do phish-or-not, " +
      "e só quando você aperta Analisar. Nada é enviado navegando.",
    placeholder: "Cole um link",
    analyze: "Analisar",
    cancel: "Cancelar",
    cancelled: "Cancelado — nada foi enviado.",
    invalid: "Isso não parece um link http(s).",
    failure: "A verificação falhou. Falha NÃO significa que o link é seguro.",
    score: "Risco",
    limitations: "Pontuação heurística, não é garantia. Na dúvida, " +
      "abra o app oficial ou digite o endereço você mesmo.",
  },
};

export function pickLang(navLang) {
  return String(navLang || "").toLowerCase().startsWith("pt") ? "pt" : "en";
}

export function validateLink(raw) {
  if (typeof raw !== "string") return null;
  const value = raw.trim();
  if (!value || /\s/.test(value)) return null;
  let url;
  try {
    url = new URL(/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value)
      ? value : `https://${value}`);
  } catch {
    return null;
  }
  if (!["http:", "https:"].includes(url.protocol) || !url.hostname) return null;
  return value;
}

export async function checkLink(raw, fetchFn) {
  const link = validateLink(raw);
  if (!link) return { ok: false, error: "invalid" };
  let response;
  try {
    response = await fetchFn(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: link }),
    });
  } catch {
    return { ok: false, error: "network" };
  }
  if (!response.ok) return { ok: false, error: `http_${response.status}` };
  const body = await response.json();
  return { ok: true, score: body.score, level: body.level,
           findings: body.findings || [] };
}
