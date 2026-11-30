"""Hand-curated lists used by the rule checks.

BRANDS maps a brand word that phishers put in hostnames to the brand's real
registrable domains. TRUSTED adds other well-known sites missing from the
training data's legitimate list. HOSTING lists platforms where anyone can
publish a page under the platform's domain, which phishers use heavily in the
PhiUSIIL data (web.app, firebaseapp.com, weeblysite.com and others).
"""

BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "apple": ["apple.com", "icloud.com"],
    "icloud": ["icloud.com", "apple.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"],
    "office365": ["office.com", "microsoft.com"],
    "outlook": ["outlook.com", "live.com", "office.com"],
    "google": ["google.com", "gmail.com", "youtube.com"],
    "gmail": ["gmail.com", "google.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazon.in", "amazonaws.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "linkedin": ["linkedin.com"],
    "chase": ["chase.com", "jpmorganchase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "citibank": ["citi.com", "citibank.com"],
    "usps": ["usps.com"],
    "fedex": ["fedex.com"],
    "dhl": ["dhl.com"],
    "ups": ["ups.com"],
    "irs": ["irs.gov"],
    "docusign": ["docusign.com", "docusign.net"],
    "dropbox": ["dropbox.com"],
    "adobe": ["adobe.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "metamask": ["metamask.io"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "walmart": ["walmart.com"],
    "ebay": ["ebay.com"],
    "venmo": ["venmo.com"],
    "zelle": ["zellepay.com"],
    "github": ["github.com", "github.io"],
}

TRUSTED = {
    "google.com", "youtube.com", "gmail.com", "microsoft.com", "microsoftonline.com",
    "live.com", "office.com", "outlook.com", "apple.com", "icloud.com", "paypal.com",
    "amazon.com", "netflix.com", "facebook.com", "instagram.com", "whatsapp.com",
    "linkedin.com", "x.com", "twitter.com", "reddit.com", "wikipedia.org", "github.com",
    "gitlab.com", "stackoverflow.com", "python.org", "mozilla.org", "chase.com",
    "wellsfargo.com", "bankofamerica.com", "citi.com", "capitalone.com", "usps.com",
    "fedex.com", "ups.com", "dhl.com", "irs.gov", "docusign.com", "dropbox.com",
    "adobe.com", "zoom.us", "slack.com", "walmart.com", "target.com", "ebay.com",
    "venmo.com", "coinbase.com", "spotify.com", "yahoo.com", "bing.com",
    "duckduckgo.com", "cloudflare.com", "openai.com", "anthropic.com", "claude.ai",
    "missouristate.edu", "nytimes.com", "bbc.com", "cnn.com", "hackthebox.com",
}

HOSTING = {
    "web.app", "firebaseapp.com", "repl.co", "replit.app", "weeblysite.com", "weebly.com",
    "ipfs.io", "dweb.link", "cf-ipfs.com", "cloudflare-ipfs.com", "workers.dev",
    "pages.dev", "square.site", "pantheonsite.io", "godaddysites.com", "duckdns.org",
    "webwave.dev", "glitch.me", "fleek.co", "wixsite.com", "github.io", "netlify.app",
    "vercel.app", "herokuapp.com", "000webhostapp.com", "blogspot.com", "ngrok.io",
    "ngrok-free.app", "windows.net", "amazonaws.com", "azurewebsites.net",
    "sites.google.com", "forms.gle", "bit.ly", "tinyurl.com", "t.co", "is.gd",
}

SUSPICIOUS_WORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "account",
    "update", "confirm", "billing", "wallet", "unlock", "suspend", "support",
    "recovery", "password", "invoice", "refund", "claim", "gift", "bonus",
]
