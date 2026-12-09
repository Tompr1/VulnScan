// Gemini free tier: what the AI Providers panel shows and sends.
// Kept free of React so it is testable with node --test.

export const GEMINI_KEY_PAGE = "https://aistudio.google.com/apikey";
export const GEMINI_DEFAULT_RPM = 5;

// Badge next to a provider: only Gemini carries a tier.
export function tierLabel(p) {
  if (!p || p.free_tier === undefined) return null;
  if (!p.free_tier) return "Paid";
  return `Free tier · ${p.rpm} req/min`;
}

// "one request every 12 s" for the pacing applied to a free key.
export function paceNote(rpm) {
  const n = Number(rpm);
  if (!Number.isInteger(n) || n < 1) return "";
  const s = 60 / n;
  return `one request every ${Number.isInteger(s) ? s : s.toFixed(1)} s`;
}

// The `extra` sent for a Gemini provider, or an error message.
export function geminiExtra(freeTier, rpm) {
  const n = Number(String(rpm).trim());
  if (!Number.isInteger(n) || n < 1 || n > 1000) {
    return { error: "Requests per minute must be a whole number from 1 to 1000." };
  }
  return { extra: { free_tier: !!freeTier, rpm: n } };
}

// Option text in the model picker.
export function modelOptionLabel(m) {
  const tags = [];
  if (m.preview) tags.push("preview");
  if (m.thinking) tags.push("thinking");
  const name = m.name && m.name !== m.id ? `${m.name} — ${m.id}` : m.id;
  return tags.length ? `${name} (${tags.join(", ")})` : name;
}
