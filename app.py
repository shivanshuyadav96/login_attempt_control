"""Login attempt control demo — Flask app.

Run:  python app.py     (then open http://127.0.0.1:5000)

Settings come from environment variables so the demo is easy to speed up:
    MAX_ATTEMPTS=5          wrong passwords before the first lock
    BASE_LOCKOUT_SECONDS=30 seconds locked after that failure
    MAX_LOCKOUT_SECONDS=900 ceiling for the doubling cool-down
    IP_MAX_FAILURES=20      failures from one IP inside the window
    IP_WINDOW_SECONDS=300   window length for that IP limit
    DB_PATH=login_demo.db   where login state is stored
"""

from __future__ import annotations

import os
import secrets
import time

from flask import Flask, jsonify, redirect, render_template, request, session, url_for

from auth import AttemptLimiter, IpThrottle, Policy

VERSION = "1.0.0"
BUILD_STAMP = "2026-12-04 09:20 IST"

DEMO_USERS = {
    "alice": "password123",
    "bob": "hunter2",
    "carol": "correct-horse",
}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)
    app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    policy = Policy(
        max_attempts=_env_int("MAX_ATTEMPTS", 5),
        base_lockout=float(_env_int("BASE_LOCKOUT_SECONDS", 30)),
        max_lockout=float(_env_int("MAX_LOCKOUT_SECONDS", 900)),
    )
    limiter = AttemptLimiter(db_path or os.environ.get("DB_PATH", "login_demo.db"), policy)
    throttle = IpThrottle(
        max_failures=_env_int("IP_MAX_FAILURES", 20),
        window_seconds=float(_env_int("IP_WINDOW_SECONDS", 300)),
    )

    for username, password in DEMO_USERS.items():
        if not limiter.user_exists(username):
            limiter.add_user(username, password)

    def client_ip() -> str:
        forwarded = request.headers.get("X-Forwarded-For", "")
        return (forwarded.split(",")[0].strip() or request.remote_addr or "unknown")

    # ------------------------------------------------------------------ pages
    @app.get("/")
    def index():
        if session.get("user"):
            return redirect(url_for("welcome"))
        return render_template(
            "login.html",
            policy=policy,
            version=VERSION,
            build_stamp=BUILD_STAMP,
            demo_users=DEMO_USERS,
        )

    @app.get("/welcome")
    def welcome():
        user = session.get("user")
        if not user:
            return redirect(url_for("index"))
        return render_template(
            "welcome.html", user=user, policy=policy, version=VERSION, build_stamp=BUILD_STAMP
        )

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.get("/admin")
    def admin():
        return render_template(
            "admin.html",
            rows=limiter.snapshot(),
            policy=policy,
            ip_limit=throttle.max_failures,
            ip_window=int(throttle.window),
            version=VERSION,
            build_stamp=BUILD_STAMP,
        )

    @app.get("/admin/data")
    def admin_data():
        return jsonify({"rows": limiter.snapshot(), "server_time": time.time()})

    @app.post("/admin/reset")
    def admin_reset():
        username = (request.form.get("username") or "").strip()
        if username:
            limiter.reset(username)
        else:
            limiter.reset_all()
            throttle.reset()
        return redirect(url_for("admin"))

    # -------------------------------------------------------------------- API
    @app.post("/api/login")
    def api_login():
        payload = request.get_json(silent=True) or request.form
        username = (payload.get("username") or "").strip()
        password = payload.get("password") or ""
        ip = client_ip()

        blocked = throttle.blocked_for(ip)
        if blocked > 0:
            return jsonify({
                "ok": False,
                "reason": "ip_throttled",
                "message": f"Too many attempts from this address. Try again in {max(1, round(blocked))}s.",
                "retry_after": round(blocked, 1),
                "max_attempts": policy.max_attempts,
            }), 429

        outcome = limiter.authenticate(username, password)

        if outcome.ok:
            session["user"] = username.lower()
            return jsonify({
                "ok": True,
                "reason": "ok",
                "message": f"Welcome, {username.lower()}.",
                "redirect": url_for("welcome"),
            }), 200

        if outcome.reason != "locked":
            throttle.record_failure(ip)

        if outcome.reason == "locked":
            message = (
                f"Account locked after {policy.max_attempts} failed attempts. "
                f"Try again in {max(1, round(outcome.retry_after))}s."
            )
            status = 423
        else:
            left = outcome.attempts_left
            message = (
                f"Incorrect username or password. {left} attempt{'s' if left != 1 else ''} left "
                f"before a {int(policy.base_lockout)}s lockout."
            )
            status = 401

        return jsonify({
            "ok": False,
            "reason": outcome.reason,
            "message": message,
            "attempts_left": outcome.attempts_left,
            "max_attempts": policy.max_attempts,
            "retry_after": round(outcome.retry_after, 1),
            "locked_until": outcome.locked_until,
            "lock_level": outcome.lock_level,
        }), status

    @app.get("/api/status")
    def api_status():
        username = request.args.get("username", "")
        state = limiter.status(username)
        state["server_time"] = time.time()
        return jsonify(state)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=_env_int("PORT", 5000), debug=bool(os.environ.get("FLASK_DEBUG")))
