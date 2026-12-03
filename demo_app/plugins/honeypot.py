"""Honeypot pages for the demo shop.

These URLs are not linked anywhere, so a real customer never opens them. Anyone who does is
almost certainly a scanner or an attacker looking for an admin panel or leaked secrets. Each
page looks real enough to keep them interested, and every request is written to the access
log like any other, where MicroSOC's honeypot rule (HP-001) flags it.

Registered by ``_register_plugins`` in ``demo_app/app.py``. Keep the paths in step with TRAP_REGEX in
``microsoc/plugins/honeypot.py``.
"""

from flask import Blueprint, render_template_string, request

bp = Blueprint("honeypot", __name__)

# The trap URLs; the routes below serve them.
TRAP_PATHS = ["/admin", "/wp-login.php", "/phpmyadmin", "/.env", "/backup.zip"]

# One fake login page for all three panels. Its input names are the ones a real WordPress login uses.
FAKE_LOGIN = """<!doctype html><title>{{ title }}</title>
<h2>{{ title }}</h2>
{% if failed %}<p style="color:red">Invalid username or password.</p>{% endif %}
<form method="post"><input name="log" placeholder="Username"><input name="pwd" type="password" placeholder="Password">
<button>Log in</button></form>"""

# Fake secrets ("canary tokens"): if these ever show up in a real login attempt, we know the
# attacker read them here.
FAKE_ENV = """APP_ENV=production
DB_HOST=10.0.3.12
DB_USER=shop_admin
DB_PASSWORD=canary-7f3a91-do-not-use
AWS_ACCESS_KEY_ID=AKIACANARY000000TRAP
"""


@bp.route("/admin", methods=["GET", "POST"])
@bp.route("/wp-login.php", methods=["GET", "POST"])
@bp.route("/phpmyadmin", methods=["GET", "POST"])
def fake_login():
    """Fake admin login: any POST is answered with "invalid password", so the attacker keeps trying."""
    title = {"/admin": "Admin panel", "/wp-login.php": "WordPress", "/phpmyadmin": "phpMyAdmin"}[request.path]
    return render_template_string(FAKE_LOGIN, title=title, failed=request.method == "POST")


@bp.get("/.env")
def fake_env():
    """Fake settings file with the canary values above."""
    return FAKE_ENV, 200, {"Content-Type": "text/plain"}


@bp.get("/backup.zip")
def fake_backup():
    """Fake archive: a ZIP file signature followed by zeros, so it looks like a real download."""
    return b"PK\x03\x04" + b"\x00" * 64, 200, {"Content-Type": "application/zip"}
