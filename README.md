# Login attempt control

A small Flask app that shows how a login endpoint defends itself against repeated
wrong passwords: the account is counted, then locked for a cool-down period, and
the lock grows if the same account keeps getting attacked.

## Run it

```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:5000
```

Demo accounts (seeded on first run): `alice / password123`, `bob / hunter2`,
`carol / correct-horse`.

## See the lockout in 20 seconds

1. Open the login page and sign in as `alice` with a wrong password.
   The page shows "4 attempts left before a 30s lockout".
2. Repeat. The pips under the form count down 4 → 3 → 2 → 1.
3. On the fifth failure the account locks: HTTP `423 Locked`, the Sign in button
   is disabled, and a countdown runs to zero. The correct password is refused
   while the lock is active.
4. Open **Attempt monitor** (`/admin`) to see failures, lock state and the lock
   counter for every username. "Reset" clears one account, "Reset all" clears
   everything.
5. Wait for the countdown, or press Reset, then sign in with the correct
   password — the counter goes back to zero.

For a faster loop: `BASE_LOCKOUT_SECONDS=5 MAX_ATTEMPTS=3 python app.py`.

## How it works

Two independent layers, both in `auth.py`:

| Layer | Rule | Where |
|---|---|---|
| Per account | 5 consecutive failures → 30s lock; each later lock doubles (30 → 60 → 120 → … capped at 900s). Success resets counter and level. | `AttemptLimiter.authenticate` |
| Per IP | 20 failures in 5 minutes from one address → HTTP `429` for the rest of the window, so one client cannot spray many usernames. | `IpThrottle` |

Decisions worth noting:

- **State is in SQLite**, not in memory, so restarting the server does not hand
  an attacker a fresh set of attempts. `login_state` holds `failures`,
  `locked_until`, `lock_level`.
- **Passwords are stored as PBKDF2-HMAC-SHA256** with a per-user random salt,
  200,000 iterations, compared with `hmac.compare_digest` (constant time).
- **Unknown usernames are counted too** and are hashed against a dummy hash, so
  both the response time and the message look the same as a real account. This
  avoids telling an attacker which usernames exist.
- **The lock is checked before the password**, so a correct password during the
  lock still returns `423`. The lock only expires with time (or an admin reset).
- **Expiry keeps the escalation level**: after the first lock is served the
  account gets 5 fresh attempts, but a second lock lasts twice as long.
- **Boundary check**: the lock triggers on the failure that reaches
  `max_attempts` (the 5th for a limit of 5), and the counter never goes above it.

## Configuration

| Env var | Default | Meaning |
|---|---|---|
| `MAX_ATTEMPTS` | 5 | Wrong passwords before the first lock |
| `BASE_LOCKOUT_SECONDS` | 30 | Length of the first lock |
| `MAX_LOCKOUT_SECONDS` | 900 | Ceiling for the doubling lock |
| `IP_MAX_FAILURES` | 20 | Failures per IP before it is throttled |
| `IP_WINDOW_SECONDS` | 300 | Sliding window for the IP limit |
| `DB_PATH` | `login_demo.db` | SQLite file holding accounts and lock state |
| `PORT` | 5000 | Port to listen on |
| `SECRET_KEY` | random per start | Flask session key |

## API

| Route | Behaviour |
|---|---|
| `POST /api/login` | JSON `{username, password}` → `200` on success, `401` wrong password (`attempts_left`), `423` locked (`retry_after`), `429` IP throttled |
| `GET /api/status?username=` | Lock state for a username without attempting a login |
| `GET /admin`, `GET /admin/data` | Attempt monitor page and its JSON feed |
| `POST /admin/reset` | `username` form field clears one account, empty clears all |

## Tests

```bash
python -m unittest discover -s tests -v
```

22 tests cover the counter, the lock boundary, refusal of correct passwords
during a lock, expiry, escalation and its ceiling, persistence across a restart,
the IP window, and the HTTP status codes for each outcome.

## Not production-ready as is

This is a teaching demo. A real deployment also needs: HTTPS, MFA or a CAPTCHA
after a couple of failures, a notification to the account owner when a lock
happens, exponential back-off that also considers device/IP reputation, a shared
store (Redis) if more than one app server runs, and log monitoring for
credential-stuffing patterns. `SECRET_KEY` and the demo passwords must not be
used as they are.

## Files

```
app.py                 Flask routes, JSON API, demo users
auth.py                AttemptLimiter (per account), IpThrottle (per IP), hashing
templates/             login.html, welcome.html, admin.html, base.html
static/                style.css, login.js, admin.js
tests/test_lockout.py  unit + HTTP tests
```
