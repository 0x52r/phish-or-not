// Run: node --test extension/logic.test.mjs  (mocked API, no network)
import test from "node:test";
import assert from "node:assert";
import { STRINGS, pickLang, validateLink, checkLink } from "./logic.js";

test("idle and invalid input send nothing", async () => {
  let calls = 0;
  const fetchFn = async () => { calls++; throw new Error("must not run"); };
  assert.equal((await checkLink("not a link", fetchFn)).error, "invalid");
  assert.equal((await checkLink("javascript:alert(1)", fetchFn)).error, "invalid");
  assert.equal(calls, 0);
});

test("confirmed check posts only the link and renders verdict data", async () => {
  let sent;
  const fetchFn = async (url, opts) => {
    sent = { url, body: JSON.parse(opts.body) };
    return { ok: true, json: async () => ({
      score: 70, level: "HIGH",
      findings: [{ points: 30, en: "brand", pt: "marca" }] }) };
  };
  const r = await checkLink("https://nubank-seguro.xyz", fetchFn);
  assert.equal(r.ok, true); assert.equal(r.score, 70);
  assert.deepEqual(Object.keys(sent.body), ["url"]);
});

test("offline failure is explicit, never safety", async () => {
  const r = await checkLink("https://example.com", async () => {
    throw new Error("offline");
  });
  assert.equal(r.ok, false); assert.equal(r.error, "network");
  assert.match(STRINGS.en.failure, /NOT mean/);
  assert.match(STRINGS.pt.failure, /NÃO significa/);
});

test("bilingual strings and validation", () => {
  assert.equal(pickLang("pt-BR"), "pt"); assert.equal(pickLang("en-US"), "en");
  assert.equal(validateLink("example.com/login"), "example.com/login");
  assert.equal(validateLink(""), null);
  for (const lang of ["en", "pt"])
    for (const key of Object.keys(STRINGS.en))
      assert.ok(STRINGS[lang][key], `${lang}.${key}`);
});
