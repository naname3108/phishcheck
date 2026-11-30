"""The browser engine (web/engine.js) must agree with the Python engine."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from phishcheck.engine import InvalidURL, check_url

ROOT = Path(__file__).resolve().parent.parent
URLS = [
    "https://www.google.com", "https://github.com/naname3108", "https://naname3108.github.io",
    "http://paypal-login-verify-account.xyz/secure", "https://secure-update-appleid.com.verify-user.info/",
    "http://192.168.4.20/login.php", "https://xn--pple-43d.com", "https://аpple.com/login",
    "https://sites.google.com/view/paypal-verify", "https://my-shop-xyz.web.app",
    "https://randomsite.com/paypal/login", "https://www.startups.com", "https://groups.io",
    "https://qwkxjzv-bnk.com", "https://www.kaggle.com", "https://randomlocalbakery.com",
    "HTTP://user:pw@Example.COM:8080/a?b#c", "http://[::1]:8080/x", "ftp://x.com", "example",
    "https://a..b.com", "javascript:alert(1)", "https://bbc.co.uk", "https://shop.example.co.uk/login",
    "https://www.paypal.com@evil.example/login", "https://chase-secure-alerts.com",
    "https://" + "a" * 130 + ".com/", "www.amazon.com/gp/cart",
]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js not installed")
def test_python_and_browser_agree():
    js = json.loads(subprocess.run(["node", str(ROOT / "tests" / "run_js.mjs")], input="\n".join(URLS),
                                   capture_output=True, text=True, check=True).stdout)
    for url, j in zip(URLS, js):
        try:
            py = check_url(url)
        except InvalidURL as e:
            assert j == {"error": str(e)}, url
            continue
        assert "error" not in j, (url, j)
        assert j["verdict"] == py["verdict"], url
        assert j["flags"] == py["flags"], url
        assert j["domain"] == py["domain"] and j["host"] == py["host"], url
        assert abs(j["risk"] - py["risk"]) < 1e-3, url
        assert (j["model_score"] is None) == (py["model_score"] is None), url
        if py["model_score"] is not None:
            assert abs(j["model_score"] - py["model_score"]) < 1e-3, url
