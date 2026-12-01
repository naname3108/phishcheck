# PhishCheck: project notes

Background notes for preparing to explain this project (interviews, demos, write-ups).
To get a study cheat sheet, give this file, `README.md` and `phishcheck/engine.py` to an AI assistant and ask for "an interview cheat sheet with likely questions and answers".

## Origin

- Built November 2026 as a follow-up to [phishing-detection](https://github.com/naname3108/phishing-detection), my ITC 740 team project with Duy Duc Le (Spring 2026, Missouri State).
- That project's URL model scored 0.996 F1 (Random Forest, 18 URL features, PhiUSIIL dataset).
- PhishCheck reuses the same dataset and goal. It replaces the model and adds a web app, an API and tests. It was written with help from an AI coding assistant (Claude); the commits are co-authored.

## The key story: why the 0.996 model couldn't be deployed

- In PhiUSIIL, all 134,850 legitimate URLs are bare homepages: 100% `https://`, 100% `www.`, no path, length 16 to 58 characters.
- Phishing URLs: only 49% use HTTPS, 42% use `www.`, and 60% have a path.
- So the original features (`IsHTTPS` was 38% of importance, plus length, digits and special characters) partly learned "homepage or not". On a real link like `https://github.com/naname3108` (no `www.`, has a path), that model would lean towards phishing.
- Fix: learn only from the **registrable domain** (the part both classes share), and handle everything else with explainable rules.
- Lesson: a near-perfect test score can come from dataset artifacts. Check what the model learned before trusting it, and evaluate the way it will be used.

## How a link is scored (phishcheck/engine.py, mirrored in web/engine.js)

1. **Parse** the text with a regex (no network calls): scheme, host, `@` userinfo, the rest. Non-ASCII hosts are converted to punycode (`xn--`). Only http/https, max 2,048 characters, no spaces.
2. **Registrable domain** (approximate eTLD+1): last two labels, or last three for endings like `co.uk`. Example: `secure-update-appleid.com.verify-user.info` → `verify-user.info`.
3. **Model score**: TF-IDF of character 2–4-grams (`char_wb`, sublinear tf, min_df 20, about 28,000 n-grams), then logistic regression (C=2, balanced class weights). Exported to JSON so the browser can run it.
4. **Red-flag rules** (weights add to the risk):
   raw IP 0.55 · brand in hostname but not the brand's domain 0.45 · `@` in address 0.40 · punycode 0.35 · free hosting platform 0.35 · brand in path 0.25 · risky TLD 0.20 · pressure words (login, verify…) 0.15 · 3+ extra subdomains 0.15 · 3+ hyphens 0.10 · no HTTPS 0.10 · over 120 characters 0.05.
5. **Combine**: risk = 0.55 × model score + rule weights (capped at 1). Known sites (about 130,000 legitimate domains from the dataset plus a hand-picked brand list) skip the model. For IP addresses and hosting platforms the model isn't used either.
   Verdict: 0.60 or more → "Likely phishing", 0.35 or more → "Be careful", otherwise "No red flags found".
6. Risky TLDs are computed from the data (300+ links and 95%+ phishing): app, cf, cloud, dev, fun, ga, gd, gq, link, ml, page, shop, site, top, xyz.

## Evaluation

- Split **by domain** (`GroupShuffleSplit`, 80/20): no website appears in both train and test. A random split would let the model memorise platforms like `web.app` (5,754 phishing links).
- Full check on 20,000 test URLs from unseen domains: **87.0% accuracy, 88.2% precision, 82.2% recall, F1 0.851**.
- Domain model alone, one row per domain: 77.6% accuracy, F1 0.603. The rules add most of the explainability and a lot of the accuracy.

## Engineering and security choices

- **Never fetches the link**: avoids SSRF and drive-by downloads, and makes checks instant.
- **Runs in the browser**: links stay on the user's device, hosting is free (GitHub Pages), and there's no server to scale.
- **XSS**: results are written with `textContent` only, and the page has a strict Content-Security-Policy (`script-src 'self'`).
- **Flask API** (`api/app.py`): input validation, 8 KB body limit, sliding-window rate limit (30 a minute per IP), CORS allow-list, `X-Frame-Options`, `nosniff`, `no-referrer`. `X-Forwarded-For` is only trusted with `TRUST_PROXY=1`.
- **Two engines, one answer**: Python serves the API and training, JavaScript serves the page. `tests/test_parity.py` runs both on the same links and fails if they disagree.
- **Tests**: 47 pytest tests (engine, API, parity), run on every push with GitHub Actions.

## Limitations and next steps

- Judges the address only, not page content, so a phishing page on a hacked legitimate site gets through.
- The registrable-domain logic approximates the Public Suffix List.
- One dataset from 2024, so new naming tricks will be missed.
- Ideas: use the real Public Suffix List, add domain-age (WHOIS) or certificate checks through the API, a browser extension, and a feedback button to collect new examples.
