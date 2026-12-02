"""Demo shop app that MicroSOC protects.

* Writes every request as a JSON line to ``logs/access.log`` (the log source MicroSOC tails).
* Enforces MicroSOC's **simulated firewall**: blocked IPs get 403, rate-limited IPs get 429.
* The client IP is taken from ``X-Forwarded-For`` so the local attack simulator can
  pretend to be many different attackers.

The app itself is not vulnerable (parameterised lookups, auto-escaped templates);
it only needs to *receive* attack traffic so MicroSOC can detect it.

Run:  python -m demo_app.app   (http://127.0.0.1:5000)
"""

from __future__ import annotations

import json
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from flask import Flask, g, render_template_string, request

from microsoc.store import Store

LOG_PATH = Path(os.environ.get("MICROSOC_ACCESS_LOG", "logs/access.log"))
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
store = Store()
_hits: dict[str, deque[float]] = defaultdict(deque)

PRODUCTS = {1: ("Cotton Kurta", 799), 2: ("Wireless Headphones", 2499), 3: ("Running Shoes", 3199),
            4: ("Steel Bottle", 499), 5: ("Laptop Bag", 1299)}
USERS = {"admin": "admin@123", "priya": "sunflower42"}

PAGE = """<!doctype html><title>NeoMart</title>
<h1>NeoMart</h1>
<form action="/search"><input name="q" value="{{ q }}"><button>Search</button></form>
<p><a href="/login">Login</a></p>
{% if message %}<p>{{ message }}</p>{% endif %}
<ul>{% for pid, (name, price) in items %}<li><a href="/products?id={{ pid }}">{{ name }}</a>: ₹{{ price }}</li>{% endfor %}</ul>
"""
LOGIN = """<!doctype html><title>Login</title><h1>Login</h1>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
<form method="post"><input name="username"><input name="password" type="password"><button>Login</button></form>"""


def client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    return forwarded.split(",")[0].strip() or request.remote_addr or "0.0.0.0"


@app.before_request
def firewall():
    ip = g.ip = client_ip()
    if store.is_blocked(ip):
        return "Blocked by MicroSOC", 403
    limit = store.rate_limit_for(ip)
    if limit:
        now, window = time.time(), _hits[ip]
        window.append(now)
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) > limit:
            return "Too many requests", 429
    return None


@app.after_request
def access_log(response):
    if request.headers.get("X-MicroSOC-Probe"):
        return response  # verifier probes are not user traffic
    body = ""
    if request.method in ("POST", "PUT"):
        # Form parsing consumes the raw stream, so rebuild the body from the parsed form.
        body = urlencode(list(request.form.items(multi=True))) if request.form else request.get_data(as_text=True)
        body = body[:2000]
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": getattr(g, "ip", client_ip()),
        "method": request.method,
        "path": request.path,
        "query": request.query_string.decode("latin-1"),
        "body": body,
        "status": response.status_code,
        "bytes_sent": response.calculate_content_length() or 0,
        "user_agent": request.headers.get("User-Agent", ""),
        "referrer": request.headers.get("Referer", ""),
    }
    with LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return response


@app.get("/")
def home():
    return render_template_string(PAGE, q="", message="", items=PRODUCTS.items())


@app.get("/search")
def search():
    q = request.args.get("q", "")
    items = [(pid, p) for pid, p in PRODUCTS.items() if q.lower() in p[0].lower()]
    return render_template_string(PAGE, q=q, message=f"{len(items)} result(s) for {q}", items=items)


@app.get("/products")
def product():
    try:
        pid = int(request.args.get("id", ""))
    except ValueError:
        return "Invalid product id", 400
    if pid not in PRODUCTS:
        return "Not found", 404
    name, price = PRODUCTS[pid]
    return {"id": pid, "name": name, "price": price}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template_string(LOGIN, error="")
    user, pwd = request.form.get("username", ""), request.form.get("password", "")
    if USERS.get(user) == pwd:
        return f"Welcome {user}"
    return render_template_string(LOGIN, error="Invalid credentials"), 401


@app.get("/health")
def health():
    return {"ok": True}


def _register_plugins() -> None:
    """Register every blueprint ``bp`` found in demo_app/plugins/ (honeypot, ...)."""
    import importlib
    import pkgutil

    from demo_app import plugins

    for info in pkgutil.iter_modules(plugins.__path__):
        mod = importlib.import_module(f"demo_app.plugins.{info.name}")
        if hasattr(mod, "bp"):
            app.register_blueprint(mod.bp)


_register_plugins()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("DEMO_APP_PORT", 5000)))
