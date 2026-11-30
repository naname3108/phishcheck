import { createEngine, InvalidURL } from "./engine.js";

// Leave empty to run the model in the browser. Set to your API's address
// (for example "https://phishcheck-api.onrender.com") to use the Flask API instead,
// and add that address to connect-src in index.html.
const API_URL = "";

const $ = (id) => document.getElementById(id);
const form = $("form"), input = $("url"), go = $("go");
const LABELS = {
  phishing: ["Likely phishing", "var(--coral)", "Don't enter passwords or payment details on this site."],
  suspicious: ["Be careful", "var(--warn)", "Something about this link is unusual. Check it before you trust it."],
  safe: ["No red flags found", "var(--ok)", "Nothing obvious looks wrong, but that doesn't prove it's safe."],
};

let engine;

async function load() {
  const [model, rules, known] = await Promise.all([
    fetch("model/model.json").then((r) => r.json()),
    fetch("model/rules.json").then((r) => r.json()),
    fetch("model/known_domains.txt").then((r) => r.text()),
  ]);
  engine = createEngine(model, rules, new Set(known.split("\n").filter(Boolean)));
  const m = model.metrics.full_check_unseen_domains;
  if (m) $("metrics").textContent =
    `On 20,000 test links from websites it never saw in training, PhishCheck scored ${pct(m.accuracy)} accuracy, ` +
    `${pct(m.precision)} precision and ${pct(m.recall)} recall.`;
  go.disabled = false;
  go.textContent = "Check link";
}

const pct = (x) => `${(x * 100).toFixed(1)}%`;

async function check(url) {
  if (!API_URL) return engine.checkUrl(url);
  const r = await fetch(`${API_URL}/api/check`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }),
  });
  const data = await r.json();
  if (!r.ok) throw new InvalidURL(data.error || "Something went wrong.");
  return data;
}

function show(res) {
  const [label, color, summary] = LABELS[res.verdict];
  const box = $("result");
  box.style.setProperty("--c", color);
  box.style.setProperty("--r", res.risk);
  $("needle").textContent = Math.round(res.risk * 100);
  $("label").textContent = label;
  $("summary").textContent = res.known_site && !res.flags.length
    ? "This is a well-known website." : summary;
  $("domain").textContent = res.domain;
  $("risk").textContent = `${Math.round(res.risk * 100)} / 100`;
  $("model").textContent = res.model_score === null ? "not used" : `${Math.round(res.model_score * 100)} / 100`;
  const list = $("flags");
  list.replaceChildren();
  $("flagsTitle").textContent = res.flags.length ? `Red flags (${res.flags.length})` : "Red flags";
  if (!res.flags.length) {
    const li = document.createElement("li");
    li.textContent = res.known_site ? "None. The address belongs to a known website." : "None of our rules matched.";
    list.append(li);
  }
  for (const f of res.flags) {
    const li = document.createElement("li");
    const b = document.createElement("b");
    const s = document.createElement("span");
    b.textContent = f.title;           // textContent only: user input is never parsed as HTML
    s.textContent = f.detail;
    li.append(b, s);
    list.append(li);
  }
  $("error").hidden = true;
  box.hidden = false;
}

function fail(msg) {
  $("result").hidden = true;
  $("error").textContent = msg;
  $("error").hidden = false;
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!engine && !API_URL) return;
  try { show(await check(input.value)); }
  catch (err) { fail(err instanceof InvalidURL ? err.message : "Something went wrong. Please try again."); }
});

document.querySelectorAll(".examples button").forEach((b) =>
  b.addEventListener("click", () => { input.value = b.dataset.url; form.requestSubmit(); }));

load().catch(() => fail("Couldn't load the model. Please refresh the page."));
