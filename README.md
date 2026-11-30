# PhishCheck

**Paste a link, find out if it looks like phishing, and see why in plain English. The link is never opened.**

**Live demo: [naname3108.github.io/phishcheck](https://naname3108.github.io/phishcheck/)**

![PhishCheck flagging a fake Apple ID link](docs/screenshot.png)

PhishCheck turns my [phishing detection research](https://github.com/naname3108/phishing-detection) into a tool anyone can use. It combines a machine learning model with explainable red-flag rules, runs entirely in the browser, and also ships as a Flask API.

## Features

- **Instant verdict:** "Likely phishing", "Be careful" or "No red flags found", with a 0–100 risk score.
- **Plain-English reasons**, for example *"Mentions Apple but isn't Apple's site. The real site is apple.com. This link actually belongs to verify-user.info."*
- **Safe by design:** it only reads the text of the link. It never visits, fetches or previews it.
- **Private:** the web version runs the model in your browser, so links you check never leave your device.
- **Flask API** with input validation, rate limiting, CORS allow-listing and security headers.

## How it works

1. **Parse the address** with plain text rules (no network calls) and find the *registrable domain*, the part that tells you who really owns the site: `paypal.com` in `login.paypal.com`, but `verify-user.info` in `secure-update-appleid.com.verify-user.info`.
2. **Score the domain name** with a logistic regression on character n-grams (TF-IDF, 2–4 characters, about 28,000 features), trained on 235,787 labelled URLs from PhiUSIIL.
3. **Check red flags** with rules that a person can understand: brand impersonation, raw IP addresses, look-alike (punycode) letters, an `@` in the address, free hosting platforms, risky endings like `.top` (computed from the data), pressure words like *verify* or *login*, many subdomains or hyphens, and no HTTPS.
4. **Combine them** into a risk score. Domains on a list of about 130,000 known legitimate sites (from the dataset, plus a hand-picked list of major brands) only get flagged by the rules.

## Results

Evaluated on websites the model **never saw** during training (the split is by domain, so no site appears in both train and test):

| | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Full check (model + rules), 20,000 test URLs | **87.0%** | 88.2% | 82.2% | **0.851** |
| Domain-name model alone, one row per domain | 77.6% | 54.2% | 67.8% | 0.603 |

## What I learned: a 0.996 F1 model that couldn't be deployed

My original research model scored **0.996 F1** on PhiUSIIL URL features. Before putting it behind a web form, I checked what it would see on real links, and found a problem in the data:

- **Every** legitimate URL in PhiUSIIL is a bare homepage (`https://www.<site>`): 100% use HTTPS, 100% start with `www.`, and none has a path.
- So features like `IsHTTPS` and URL length mostly told the model *"this looks like a homepage"*. A normal link such as `https://github.com/naname3108` (no `www.`, has a path) looks like phishing to a model trained that way. That's true in the dataset and useless on the real web.

PhishCheck fixes this by only learning from the **domain name** (the part both classes share), and handling everything else with explainable rules. The test score is lower (0.85 instead of 0.996), but it's an honest number that holds up on links people actually paste. It's also why the evaluation splits by domain: a random split lets the model memorise sites like `web.app` that appear thousands of times.

## Security decisions

| Risk | What PhishCheck does |
|---|---|
| Visiting a malicious link (SSRF, drive-by downloads) | Never fetches the URL. Parsing is pure string handling. |
| Cross-site scripting through the pasted link | Results are rendered with `textContent` only, plus a strict Content-Security-Policy (`script-src 'self'`). |
| Abuse of the API | Sliding-window rate limit per IP (30 requests a minute by default), 8 KB body limit, 2,048-character URL limit. |
| Spoofed client IPs | `X-Forwarded-For` is only trusted when `TRUST_PROXY=1` is set behind a real proxy. |
| Cross-origin use | CORS is only allowed for listed origins. |
| Clickjacking and sniffing | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`. |

## Run it

```bash
python -m venv .venv
source .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

# Web page (in-browser model)
cd web && python -m http.server 8000   # open http://localhost:8000

# API
python api/app.py
curl -X POST localhost:5000/api/check -H "Content-Type: application/json" \
     -d '{"url": "http://paypal-login-verify-account.xyz/secure"}'

# Tests (47 tests: engine, API, and Python-vs-browser parity; parity needs Node.js)
pytest

# Retrain (download the dataset first, see data/README.md)
python training/train.py
```

Example API response:

```json
{
  "verdict": "phishing",
  "risk": 1.0,
  "domain": "paypal-login-verify-account.xyz",
  "model_score": 0.9994,
  "known_site": false,
  "flags": [
    {"title": "Mentions Paypal but isn't Paypal's site", "detail": "The real site is paypal.com. This link actually belongs to paypal-login-verify-account.xyz."},
    {"title": "Ends in .xyz", "detail": "In our training data, almost every .xyz link was phishing."},
    {"title": "Many hyphens", "detail": "Names like secure-login-verify-account are a common phishing pattern."},
    {"title": "No HTTPS", "detail": "The connection isn't encrypted. Most real login pages use https://."}
  ]
}
```

## Project structure

```
phishcheck/engine.py    URL parsing, the model and the red-flag rules (Python)
phishcheck/brands.py    Brand, trusted-site, hosting-platform and keyword lists
web/engine.js           Line-for-line JavaScript port of engine.py
web/                    The web page (HTML, CSS, JS) and the exported model in web/model/
api/app.py              Flask API
training/train.py       Trains, evaluates and exports the model
tests/                  pytest suite, including a Python-vs-JavaScript parity test
render.yaml             Optional one-click deploy of the API on Render
```

## Limitations

- It judges the address only, not the page content, so a phishing page on a compromised legitimate site won't be caught.
- The domain model learned from one dataset (PhiUSIIL, 2024) and will miss new naming tricks.
- The registrable-domain logic is a simple approximation of the Public Suffix List.
- It's a learning project, not a replacement for your browser's or email provider's protection.

## Tech

Python, Flask, scikit-learn, pandas, JavaScript (ES modules), HTML, CSS, pytest, Node.js.

Built by [Anh Minh Nhat Doan](https://naname3108.github.io).
