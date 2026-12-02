# TOTP-IAM

An OAuth 2.0 authorization server with TOTP multi-factor authentication, written in Python (Flask + Authlib). It automates two identity and access management jobs:

1. **Step-up MFA for sensitive API actions.** Reading your profile only needs a password sign-in, but making a payment needs a TOTP code from the last 5 minutes. When a token isn't strong enough, the API answers with the standard step-up challenge ([RFC 9470](https://www.rfc-editor.org/rfc/rfc9470)), and the client automatically sends the user to enter a code, then retries.
2. **Identity lifecycle over SCIM 2.0.** An identity provider such as Okta or Microsoft Entra ID creates and removes accounts through a SCIM API. New accounts automatically get a TOTP secret and must scan a QR code at first sign-in. A scheduled sweep locks accounts that miss their enrollment deadline or go unused for 90 days. Deactivating someone wipes their TOTP secret, ends their sessions and revokes every token in one step.

## How step-up works

```mermaid
sequenceDiagram
    participant C as Client (demo_client.py)
    participant AS as Authorization server
    participant API as Payments API
    C->>AS: /authorize (PKCE), user signs in with a password
    AS-->>C: access token (acr=pwd)
    C->>API: POST /api/payments
    API-->>C: 401 insufficient_user_authentication, acr_values="mfa", max_age="300"
    C->>AS: /authorize?acr_values=mfa&max_age=300
    Note over AS: user enters a TOTP code
    AS-->>C: access token (acr=mfa, amr=[pwd, otp])
    C->>API: retry POST /api/payments
    API-->>C: 201 approved
```

## Account lifecycle

```mermaid
stateDiagram-v2
    [*] --> PendingMFA: SCIM POST /Users (TOTP secret generated)
    PendingMFA --> Active: first sign-in, QR code scanned, code confirmed
    PendingMFA --> Disabled: enrollment deadline missed
    Active --> Disabled: SCIM deactivate or delete, or 90 days unused
    Disabled --> PendingMFA: SCIM reactivate (new secret, enroll again)
    note right of Disabled: TOTP secret wiped, sessions ended, tokens revoked
```

## Quick start

Requires Python 3.10+.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

flask --app iam seed-demo                 # demo clients + user "alice" (prints her password)
flask --app iam run --port 8000           # macOS uses port 5000 for AirPlay
```

In a second terminal:

```bash
python demo_client.py            # sign in as alice; first time, scan the QR code into an authenticator app
python demo_client.py --fresh    # password-only sign-in: the payment triggers step-up
flask --app iam audit            # see everything that happened
```

The second run prints something like:

```
2. GET /api/me -> 200
   {'assurance': 'pwd', 'signed_in_with': ['pwd'], 'username': 'alice', ...}
3. POST /api/payments {amount: 25, to: bob}
   API says: A different authentication level is required {'acr_values': 'mfa', 'max_age': '300'}
   Stepping up: opening the browser for a TOTP code, then retrying...
   -> 201 {'amount': 25, 'id': 'pay_15e65e83fb46', 'status': 'approved', 'to': 'bob'}
```

## Provisioning with SCIM

`seed-demo` prints a secret for the `hr-provisioning` client, which stands in for an identity provider.

```bash
SECRET=...   # from seed-demo
TOKEN=$(curl -s -u "hr-provisioning:$SECRET" -d grant_type=client_credentials -d scope=scim:provision \
  http://127.0.0.1:8000/oauth/token | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

# Joiner: TOTP setup starts automatically; bob must enroll within 7 days
curl -s -X POST http://127.0.0.1:8000/scim/v2/Users \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/scim+json" \
  -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bob","password":"change-me-123"}'

# Leaver: wipes bob's TOTP secret, ends his sessions, revokes his tokens
curl -s -X PATCH http://127.0.0.1:8000/scim/v2/Users/<id> \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/scim+json" \
  -d '{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}'
```

Supported: `POST`, `GET` (by id, or `filter=userName eq "..."`), `PATCH`, `PUT` and `DELETE` on `/scim/v2/Users`. PATCH accepts both Okta's and Entra ID's request styles, including Entra's `"op": "Replace"` and `"active": "False"`. Each user also carries an extension (`urn:totp-iam:params:scim:schemas:extension:mfa:2.0:User`) showing whether they've enrolled, the enrollment deadline and why the account was disabled.

## Scheduled sweep

```bash
flask --app iam sweep
# cron, hourly:  0 * * * *  cd /path/to/project && .venv/bin/flask --app iam sweep
```

It disables accounts that missed the TOTP enrollment deadline or haven't signed in for 90 days. Sign-in enforces the enrollment deadline too, so an overdue account is refused even before the sweep runs.

## Standards

| Area | Standard |
| --- | --- |
| One-time passwords | TOTP ([RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)), HOTP ([RFC 4226](https://www.rfc-editor.org/rfc/rfc4226)) |
| Authorization | OAuth 2.0 ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)): authorization code, refresh token, client credentials |
| PKCE | [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), S256 required for every client ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)) |
| Native-app redirects | Loopback redirect on any port ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252) section 7.3) |
| Access tokens | JWT profile ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) with `acr`, `amr` ([RFC 8176](https://www.rfc-editor.org/rfc/rfc8176)) and `auth_time` |
| Step-up | [RFC 9470](https://www.rfc-editor.org/rfc/rfc9470) challenge, bearer errors per [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) |
| Revocation and metadata | [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009), [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414), JWKS at `/.well-known/jwks.json` |
| Provisioning | SCIM 2.0 ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643), [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)) |

## Security details

- **Secrets at rest:** TOTP secrets are encrypted (Fernet). Access and refresh tokens are stored only as SHA-256 hashes. Passwords and client secrets are hashed with scrypt.
- **TOTP checks:** codes are accepted one 30-second step early or late to allow for clock drift. Each code works only once. Five failed passwords or codes lock the account for 15 minutes.
- **OAuth:** PKCE (S256) is required. Refresh tokens rotate on every use, and a refreshed token keeps the original sign-in's `acr` and `auth_time`, because refreshing isn't signing in again. Clients only get scopes they're registered for, including with client credentials, which Authlib doesn't check by default.
- **Web forms:** CSRF tokens on every form, `next` redirects limited to this site, and sign-in errors that don't reveal whether a username exists, either in the message or in response timing.
- **Audit trail:** sign-ins, TOTP checks, step-up challenges, token issues, provisioning and offboarding are all recorded (`flask --app iam audit`).

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `IAM_ISSUER` | `http://127.0.0.1:8000` | Issuer URL in tokens and metadata |
| `IAM_STEP_UP_MAX_AGE` | `300` | Seconds a TOTP check counts for payments |
| `IAM_ENROLLMENT_GRACE` | `604800` (7 days) | Time a new account has to set up TOTP |
| `IAM_DORMANT_AFTER` | `7776000` (90 days) | Unused time before the sweep disables an account |
| `IAM_SECRET_KEY`, `IAM_TOTP_ENCRYPTION_KEY`, `IAM_JWT_PRIVATE_KEY` | generated | Secrets. If unset, they're created once in `instance/secrets.json` (git-ignored, owner-only permissions) |

## Project layout

```
iam/
  totp.py        TOTP/HOTP: generate, verify (drift window, replay guard), otpauth:// URIs
  oauth.py       Authorization server: grants, strict PKCE, revocation, metadata
  tokens.py      JWT access tokens (RFC 9068) and the JWKS
  guard.py       Bearer-token checks and the RFC 9470 step-up challenge
  views.py       Sign-in, TOTP check, QR enrollment, /authorize
  authn.py       Password and TOTP checks with lockout
  lifecycle.py   Provisioning, offboarding, scheduled sweep
  scim.py        SCIM 2.0 Users API
  api.py         Demo API (/api/me, /api/payments)
  cli.py         flask seed-demo | sweep | audit
demo_client.py   OAuth client that handles step-up challenges automatically
tests/           pytest suite, including an end-to-end run over real HTTP
```

## Tests

```bash
pytest
```

70 tests cover the RFC 4226 and RFC 6238 test vectors, the OAuth flows (PKCE, refresh rotation, revocation, redirect rules, scope limits), step-up challenges, SCIM provisioning and offboarding, the sweep, lockouts, and an end-to-end run where the demo client signs in through a scripted browser, gets challenged and steps up over real HTTP.

## Limitations

This is a learning and portfolio project, not production software. It uses SQLite and Flask's development server, and Authlib only allows plain HTTP on localhost, so a real deployment needs HTTPS. Only first-party clients exist, so there's no consent screen. SCIM covers Users only (no Groups), and filtering supports only `userName eq`.

## History

This started as a C++ TOTP generator (`totp1.cpp`, built on liboath; see the [video demonstration](https://vimeo.com/846209083211)). The Python port in `iam/totp.py` fixes a Base32 decoding bug in the original that made its codes disagree with authenticator apps. Despite the similar names, TOTP comes from OATH (the Initiative for Open Authentication), not OAuth. This project uses both: OATH's TOTP proves who the user is, and OAuth 2.0 controls what each app can do.

## Acknowledgements

Inspired by the Duo two-factor authentication app used at the University of Waterloo. Parts of the original idea drew on Chapter 9 (RSA) of the University of Waterloo's Math 135 textbook.
