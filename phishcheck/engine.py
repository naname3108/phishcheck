"""PhishCheck engine: score a URL without ever visiting it.

Two parts:
1. A character n-gram logistic regression on the registrable domain
   (trained on PhiUSIIL, exported to web/model/model.json).
2. Rule checks that explain the verdict in plain English.

web/engine.js is a line-for-line port of this file. tests/test_parity.py
checks that both give the same answer.
"""
import ipaddress
import json
import math
import re
from pathlib import Path

from .brands import BRANDS, HOSTING, SUSPICIOUS_WORDS, TRUSTED

MODEL_DIR = Path(__file__).resolve().parent.parent / "web" / "model"   # shared with the browser
MAX_URL_LENGTH = 2048
SECOND_LEVEL = {"co", "com", "ac", "edu", "gov", "org", "net", "ne", "or", "go"}


class InvalidURL(ValueError):
    pass


# ---------------------------------------------------------------- parsing

URL_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]*)(.*)$", re.S)
HOST_RE = re.compile(r"^[a-z0-9_.-]+$")


def to_ascii(host):
    """Punycode-encode any non-ASCII label, the way browsers show look-alike domains."""
    out = []
    for label in host.split("."):
        if label.isascii():
            out.append(label)
        else:
            out.append("xn--" + label.encode("punycode").decode("ascii"))
    return ".".join(out)


def parse(url):
    """Split a URL into scheme, host and the rest, using plain text rules only."""
    if not isinstance(url, str):
        raise InvalidURL("URL must be text.")
    url = url.strip()
    if not url:
        raise InvalidURL("Paste a link to check.")
    if len(url) > MAX_URL_LENGTH:
        raise InvalidURL(f"That link is longer than {MAX_URL_LENGTH} characters.")
    if re.search(r"\s", url):
        raise InvalidURL("Links can't contain spaces.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    scheme, netloc, rest = URL_RE.match(url).groups()
    scheme = scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidURL("Only http and https links can be checked.")
    hostport = netloc.split("@")[-1]
    if hostport.startswith("["):
        host = hostport[1:hostport.find("]")] if "]" in hostport else ""
    else:
        host = hostport.split(":")[0]
    host = to_ascii(host.lower().rstrip("."))
    if not (is_ip(host) or (HOST_RE.match(host) and "." in host and ".." not in host)):
        raise InvalidURL("That doesn't look like a valid link.")
    return {"url": url, "scheme": scheme, "host": host, "has_userinfo": "@" in netloc, "rest": rest}


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def strip_www(host):
    return host[4:] if host.startswith("www.") else host


def registrable_domain(host):
    """Approximate eTLD+1: 'login.paypal.com' -> 'paypal.com', 'a.b.co.uk' -> 'b.co.uk'."""
    if is_ip(host):
        return host
    labels = [l for l in host.split(".") if l]
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def matches_suffix(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


# ---------------------------------------------------------------- model

def char_ngrams(text, lo, hi):
    """Same n-grams as scikit-learn's analyzer='char_wb' for one word."""
    w = " " + text + " "
    out = []
    for n in range(lo, hi + 1):
        offset = 0
        out.append(w[offset:offset + n])
        while offset + n < len(w):
            offset += 1
            out.append(w[offset:offset + n])
        if offset == 0:
            break
    return out


class Model:
    def __init__(self, path=MODEL_DIR / "model.json", known_path=MODEL_DIR / "known_domains.txt"):
        m = json.loads(Path(path).read_text())
        self.lo, self.hi = m["ngram_range"]
        self.vocab = {g: (idf, coef) for g, idf, coef in m["features"]}
        self.intercept = m["intercept"]
        self.risky_tlds = set(m["risky_tlds"])
        self.metrics = m["metrics"]
        self.known = set(Path(known_path).read_text().split())

    def domain_score(self, domain):
        counts = {}
        for g in char_ngrams(domain.lower(), self.lo, self.hi):
            if g in self.vocab:
                counts[g] = counts.get(g, 0) + 1
        weights = {g: (1 + math.log(c)) * self.vocab[g][0] for g, c in counts.items()}
        norm = math.sqrt(sum(v * v for v in weights.values())) or 1.0
        z = self.intercept + sum(v / norm * self.vocab[g][1] for g, v in weights.items())
        return 1 / (1 + math.exp(-z))


_model = None


def get_model():
    global _model
    if _model is None:
        _model = Model()
    return _model


# ---------------------------------------------------------------- rules

def find_brand(host, domain):
    tokens = re.split(r"[.\-]", host)
    for brand, official in BRANDS.items():
        hit = brand in tokens or (len(brand) >= 5 and brand in host)
        if hit and domain not in official and not matches_suffix(host, official):
            return brand
    return None


def check_url(url, model=None):
    model = model or get_model()
    p = parse(url)
    host = strip_www(p["host"])
    domain = registrable_domain(host)
    tld = domain.rsplit(".", 1)[-1]
    flags = []

    def flag(weight, title, detail):
        flags.append({"weight": weight, "title": title, "detail": detail})

    ip = is_ip(host)
    hosting = matches_suffix(host, HOSTING)
    if ip:
        flag(0.55, "Uses a raw IP address", "Real companies use names like paypal.com, not numbers like 192.168.4.20.")
    if p["has_userinfo"]:
        flag(0.40, "Has an @ in the address", "Browsers ignore everything before the @, so the real site may not be the one you read first.")
    if "xn--" in host:
        flag(0.35, "Uses look-alike letters (punycode)", "The name may use foreign letters that look like English ones, such as a Cyrillic 'а' in 'аpple'.")
    brand = None if ip else find_brand(host, domain)
    if brand:
        flag(0.45, f"Mentions {brand.title()} but isn't {brand.title()}'s site",
             f"The real site is {BRANDS[brand][0]}. This link actually belongs to {domain}.")
    path = p["rest"].lower()
    if not brand and not ip:
        in_path = [b for b, official in BRANDS.items()
                   if len(b) >= 5 and b in path and domain not in official]
        if in_path:
            flag(0.25, f"Mentions {in_path[0].title()} in the link path",
                 f"The page is on {domain}, not on {in_path[0].title()}'s real site {BRANDS[in_path[0]][0]}.")
    if hosting:
        flag(0.35, "Hosted on a free website platform",
             f"Anyone can make a page on {max((d for d in HOSTING if matches_suffix(host, [d])), key=len)}. Check who made it before logging in.")
    if not ip and tld in model.risky_tlds:
        flag(0.20, f"Ends in .{tld}", f"In our training data, almost every .{tld} link was phishing.")
    words = [w for w in SUSPICIOUS_WORDS if w in host]
    if words and not brand:
        flag(0.15, "Pressure words in the site name", f"The name includes '{words[0]}', a word phishing sites use to look official.")
    if not ip and len(host.split(".")) - len(domain.split(".")) >= 3:
        flag(0.15, "Lots of subdomains", f"The real site is {domain}; everything in front of it can be made up.")
    if host.replace("xn--", "").count("-") >= 3:
        flag(0.10, "Many hyphens", "Names like secure-login-verify-account are a common phishing pattern.")
    if p["scheme"] == "http":
        flag(0.10, "No HTTPS", "The connection isn't encrypted. Most real login pages use https://.")
    if len(p["url"]) > 120:
        flag(0.05, "Very long link", "Long links can hide the real destination.")

    known = (domain in TRUSTED or domain in model.known) and not hosting and not ip
    model_score = None if (ip or hosting) else model.domain_score(domain)
    if known:
        risk = sum(f["weight"] for f in flags if f["title"] != "No HTTPS")
    else:
        risk = 0.55 * (model_score or 0) + sum(f["weight"] for f in flags)
    risk = min(1.0, round(risk, 4))

    if risk >= 0.6:
        verdict = "phishing"
    elif risk >= 0.35:
        verdict = "suspicious"
    else:
        verdict = "safe"

    flags.sort(key=lambda f: -f["weight"])
    return {
        "url": url.strip(),
        "host": p["host"],
        "domain": domain,
        "verdict": verdict,
        "risk": risk,
        "model_score": None if model_score is None else round(model_score, 4),
        "known_site": known,
        "flags": [{"title": f["title"], "detail": f["detail"]} for f in flags],
    }
