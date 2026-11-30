// PhishCheck engine for the browser: a line-for-line port of phishcheck/engine.py.
// It scores a link from its text only. It never opens or fetches the link.

export const MAX_URL_LENGTH = 2048;
const SECOND_LEVEL = new Set(["co", "com", "ac", "edu", "gov", "org", "net", "ne", "or", "go"]);
const URL_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^\/?#]*)([\s\S]*)$/;
const HOST_RE = /^[a-z0-9_.-]+$/;

export class InvalidURL extends Error {}

// ------------------------------------------------------------------ parsing

function toAscii(host) {
  return host.split(".").map((label) => {
    if (/^[\x00-\x7f]*$/.test(label)) return label;
    // The browser's URL parser does the punycode encoding for us.
    try { return new URL("http://" + label + ".x").hostname.slice(0, -2); }
    catch { return label; }
  }).join(".");
}

export function isIP(host) {
  const v4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  if (v4.test(host)) return true;
  if (!host.includes(":") || !/^[0-9a-f:.]+$/.test(host)) return false;
  try { return new URL("http://[" + host + "]/").hostname.length > 2; } catch { return false; }
}

export function parse(url) {
  if (typeof url !== "string") throw new InvalidURL("URL must be text.");
  url = url.trim();
  if (!url) throw new InvalidURL("Paste a link to check.");
  if (url.length > MAX_URL_LENGTH) throw new InvalidURL(`That link is longer than ${MAX_URL_LENGTH} characters.`);
  if (/\s/.test(url)) throw new InvalidURL("Links can't contain spaces.");
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url)) url = "http://" + url;
  let [, scheme, netloc, rest] = url.match(URL_RE);
  scheme = scheme.toLowerCase();
  if (scheme !== "http" && scheme !== "https") throw new InvalidURL("Only http and https links can be checked.");
  const hostport = netloc.split("@").pop();
  let host;
  if (hostport.startsWith("[")) host = hostport.includes("]") ? hostport.slice(1, hostport.indexOf("]")) : "";
  else host = hostport.split(":")[0];
  host = toAscii(host.toLowerCase().replace(/\.+$/, ""));
  if (!(isIP(host) || (HOST_RE.test(host) && host.includes(".") && !host.includes(".."))))
    throw new InvalidURL("That doesn't look like a valid link.");
  return { url, scheme, host, hasUserinfo: netloc.includes("@"), rest };
}

export const stripWww = (h) => (h.startsWith("www.") ? h.slice(4) : h);

export function registrableDomain(host) {
  if (isIP(host)) return host;
  const labels = host.split(".").filter(Boolean);
  if (labels.length >= 3 && SECOND_LEVEL.has(labels.at(-2)) && labels.at(-1).length === 2)
    return labels.slice(-3).join(".");
  return labels.slice(-2).join(".");
}

const matchesSuffix = (host, domains) => domains.some((d) => host === d || host.endsWith("." + d));

// ------------------------------------------------------------------ model

export function charNgrams(text, lo, hi) {
  const w = " " + text + " ";
  const out = [];
  for (let n = lo; n <= hi; n++) {
    let offset = 0;
    out.push(w.slice(offset, offset + n));
    while (offset + n < w.length) { offset++; out.push(w.slice(offset, offset + n)); }
    if (offset === 0) break;
  }
  return out;
}

const title = (s) => s.charAt(0).toUpperCase() + s.slice(1);

export function createEngine(model, rules, known) {
  const [lo, hi] = model.ngram_range;
  const vocab = new Map(model.features.map(([g, idf, coef]) => [g, [idf, coef]]));
  const risky = new Set(model.risky_tlds);
  const trusted = new Set(rules.trusted);
  const brands = Object.entries(rules.brands);

  function domainScore(domain) {
    const counts = new Map();
    for (const g of charNgrams(domain.toLowerCase(), lo, hi))
      if (vocab.has(g)) counts.set(g, (counts.get(g) || 0) + 1);
    const weights = [...counts].map(([g, c]) => [g, (1 + Math.log(c)) * vocab.get(g)[0]]);
    const norm = Math.sqrt(weights.reduce((s, [, v]) => s + v * v, 0)) || 1;
    const z = model.intercept + weights.reduce((s, [g, v]) => s + (v / norm) * vocab.get(g)[1], 0);
    return 1 / (1 + Math.exp(-z));
  }

  function findBrand(host, domain) {
    const tokens = host.split(/[.\-]/);
    for (const [brand, official] of brands) {
      const hit = tokens.includes(brand) || (brand.length >= 5 && host.includes(brand));
      if (hit && !official.includes(domain) && !matchesSuffix(host, official)) return brand;
    }
    return null;
  }

  function checkUrl(url) {
    const p = parse(url);
    const host = stripWww(p.host);
    const domain = registrableDomain(host);
    const tld = domain.split(".").pop();
    const flags = [];
    const flag = (weight, t, detail) => flags.push({ weight, title: t, detail });

    const ip = isIP(host);
    const hosting = matchesSuffix(host, rules.hosting);
    if (ip) flag(0.55, "Uses a raw IP address", "Real companies use names like paypal.com, not numbers like 192.168.4.20.");
    if (p.hasUserinfo) flag(0.40, "Has an @ in the address", "Browsers ignore everything before the @, so the real site may not be the one you read first.");
    if (host.includes("xn--")) flag(0.35, "Uses look-alike letters (punycode)", "The name may use foreign letters that look like English ones, such as a Cyrillic 'а' in 'аpple'.");
    const brand = ip ? null : findBrand(host, domain);
    if (brand) flag(0.45, `Mentions ${title(brand)} but isn't ${title(brand)}'s site`,
      `The real site is ${rules.brands[brand][0]}. This link actually belongs to ${domain}.`);
    const path = p.rest.toLowerCase();
    if (!brand && !ip) {
      const inPath = brands.filter(([b, official]) => b.length >= 5 && path.includes(b) && !official.includes(domain)).map(([b]) => b);
      if (inPath.length) flag(0.25, `Mentions ${title(inPath[0])} in the link path`,
        `The page is on ${domain}, not on ${title(inPath[0])}'s real site ${rules.brands[inPath[0]][0]}.`);
    }
    if (hosting) {
      const platform = rules.hosting.filter((d) => matchesSuffix(host, [d])).sort((a, b) => b.length - a.length)[0];
      flag(0.35, "Hosted on a free website platform", `Anyone can make a page on ${platform}. Check who made it before logging in.`);
    }
    if (!ip && risky.has(tld)) flag(0.20, `Ends in .${tld}`, `In our training data, almost every .${tld} link was phishing.`);
    const words = rules.suspicious_words.filter((w) => host.includes(w));
    if (words.length && !brand) flag(0.15, "Pressure words in the site name", `The name includes '${words[0]}', a word phishing sites use to look official.`);
    if (!ip && host.split(".").length - domain.split(".").length >= 3)
      flag(0.15, "Lots of subdomains", `The real site is ${domain}; everything in front of it can be made up.`);
    if ((host.replaceAll("xn--", "").match(/-/g) || []).length >= 3)
      flag(0.10, "Many hyphens", "Names like secure-login-verify-account are a common phishing pattern.");
    if (p.scheme === "http") flag(0.10, "No HTTPS", "The connection isn't encrypted. Most real login pages use https://.");
    if (p.url.length > 120) flag(0.05, "Very long link", "Long links can hide the real destination.");

    const isKnown = (trusted.has(domain) || known.has(domain)) && !hosting && !ip;
    const modelScore = ip || hosting ? null : domainScore(domain);
    let risk = isKnown
      ? flags.filter((f) => f.title !== "No HTTPS").reduce((s, f) => s + f.weight, 0)
      : 0.55 * (modelScore || 0) + flags.reduce((s, f) => s + f.weight, 0);
    risk = Math.min(1, Math.round(risk * 1e4) / 1e4);
    const verdict = risk >= 0.6 ? "phishing" : risk >= 0.35 ? "suspicious" : "safe";

    flags.sort((a, b) => b.weight - a.weight);
    return {
      url: url.trim(), host: p.host, domain, verdict, risk,
      model_score: modelScore === null ? null : Math.round(modelScore * 1e4) / 1e4,
      known_site: isKnown,
      flags: flags.map(({ title: t, detail }) => ({ title: t, detail })),
    };
  }

  return { checkUrl, domainScore, metrics: model.metrics };
}
