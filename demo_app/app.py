"""Demo shop app that MicroSOC protects.

* Writes every request as a JSON line to ``logs/access.log`` (the log source MicroSOC tails).
* Enforces MicroSOC's **simulated firewall**: blocked IPs get 403, rate-limited IPs get 429.
* The client IP is taken from ``X-Forwarded-For`` so the local attack simulator can
  pretend to be many different attackers.

The app itself is not vulnerable (parameterised lookups, auto-escaped templates);
it only needs to *receive* attack traffic so MicroSOC can detect it.

It runs as its own process and shares only two things with the backend: the access log (shop -> MicroSOC)
and the SQLite file with the firewall tables (MicroSOC -> shop).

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

from flask import Flask, g, render_template, request

from microsoc.store import Store

LOG_PATH = Path(os.environ.get("MICROSOC_ACCESS_LOG", "logs/access.log"))
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
store = Store()  # same database file as the backend
_hits: dict[str, deque[float]] = defaultdict(deque)  # ip -> times of its recent requests, for rate limits

# Product id -> (name, price in rupees).
PRODUCTS = {1: ("Cotton Kurta", 799), 2: ("Wireless Headphones", 2499), 3: ("Running Shoes", 3199),
            4: ("Steel Bottle", 499), 5: ("Laptop Bag", 1299)}
# Demo accounts, with nothing real behind them.
USERS = {"admin": "admin@123", "priya": "sunflower42"}


def client_ip() -> str:
    """Visitor's IP. Trusting X-Forwarded-For is for the demo only: any client can fake this header."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    return forwarded.split(",")[0].strip() or request.remote_addr or "0.0.0.0"


@app.before_request
def firewall():
    """Runs before every page: enforce what the MicroSOC agents decided."""
    ip = g.ip = client_ip()
    if store.is_blocked(ip):
        return "Blocked by MicroSOC", 403
    limit = store.rate_limit_for(ip)
    if limit:
        now, window = time.time(), _hits[ip]
        window.append(now)  # refused requests count too
        # Sliding window: forget requests older than 60 seconds, then count what is left.
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) > limit:
            return "Too many requests", 429
    return None  # None = let the request through to the page


@app.after_request
def access_log(response):
    """Runs after every page, refused ones included: append one JSON line for MicroSOC to read."""
    if request.headers.get("X-MicroSOC-Probe"):
        return response  # verifier probes are not user traffic
    body = ""
    # The body matters: attacks in login forms never show up in the URL.
    if request.method in ("POST", "PUT"):
        # Form parsing consumes the raw stream, so rebuild the body from the parsed form.
        body = urlencode(list(request.form.items(multi=True))) if request.form else request.get_data(as_text=True)
        body = body[:2000]
    # Field names match what microsoc/parser.py reads.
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
    """All products."""
    return render_template("shop.html", heading="Everyday things, fairly priced", message="Five products we stand behind.",
                           items=PRODUCTS.items())


@app.get("/search")
def search():
    """Search by product name. q is shown on the page, but Jinja escapes it, so XSS does not work."""
    q = request.args.get("q", "")
    items = [(pid, p) for pid, p in PRODUCTS.items() if q.lower() in p[0].lower()]
    return render_template("shop.html", q=q, heading=f"Results for {q}", message=f"{len(items)} result(s)", items=items)


@app.get("/products")
def product():
    """One product. int() refuses anything but a number, so an injected id never gets further."""
    try:
        pid = int(request.args.get("id", ""))
    except ValueError:
        return render_template("notice.html", heading="Invalid product id", message="Pick a product from the shop."), 400
    if pid not in PRODUCTS:
        return render_template("notice.html", heading="Not found", message="We do not sell that product."), 404
    name, price = PRODUCTS[pid]
    return render_template("product.html", pid=pid, name=name, price=price)


@app.route("/login", methods=["GET", "POST"])
def login():
    """Login form. A wrong password answers 401, which is what the brute-force detectors count."""
    if request.method == "GET":
        return render_template("login.html", error="")
    user, pwd = request.form.get("username", ""), request.form.get("password", "")
    if USERS.get(user) == pwd:
        return render_template("notice.html", heading=f"Welcome {user}", message="You are logged in.")
    return render_template("login.html", error="Invalid credentials"), 401


@app.get("/health")
def health():
    """Lets the backend's health page check that the shop is up."""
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


# Local run: listens on this machine only. Docker starts it with `flask run` instead.
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("DEMO_APP_PORT", 5000)))
