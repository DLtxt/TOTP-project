# TOTP-IAM

An OAuth 2.0 authorization server with TOTP multi-factor authentication, written in Python (Flask + Authlib). It automates three identity and access management jobs:

1. **Step-up MFA for sensitive API actions.** Reading your profile only needs a password sign-in, but making a payment needs a TOTP code from the last 5 minutes. When a token isn't strong enough, the API answers with the standard step-up challenge ([RFC 9470](https://www.rfc-editor.org/rfc/rfc9470)), and the client automatically sends the user to enter a code, then retries.
2. **Identity lifecycle over SCIM 2.0.** An identity provider such as Okta or Microsoft Entra ID creates and removes accounts through a SCIM API. New accounts automatically get a TOTP secret and must scan a QR code at first sign-in. A scheduled sweep locks accounts that miss their enrollment deadline or go unused for 90 days. Deactivating someone wipes their TOTP secret, ends their sessions and revokes every token in one step.
3. **Device compliance (Conditional Access).** Tokens are bound to a key on the user's device with DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)), so a copied token is useless anywhere else. A device management system (MDM) enrolls each device and reports its state. Tokens are only issued to devices that pass the policy: enrolled for that user, running a recent OS, with disk encryption and screen lock on, not jailbroken, and reported on in the last 7 days. The API checks again on every request, so access stops as soon as a device falls out of compliance.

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

## How device compliance works

```mermaid
sequenceDiagram
    participant MDM as Device management (MDM)
    participant C as Client on the device
    participant AS as Authorization server
    participant API as API
    MDM->>AS: enroll the device's public key for alice, report its OS and security settings
    C->>AS: token request + DPoP proof signed with the device key
    Note over AS: is this key enrolled for alice, and is the device compliant?
    AS-->>C: access token bound to the key (cnf.jkt)
    C->>API: request + token + a fresh DPoP proof
    API-->>C: 200
    MDM->>AS: report: disk encryption is off
    C->>API: next request
    API-->>C: 401 invalid_token: disk encryption is off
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
python demo_client.py            # sign in as alice and scan the QR code: no token yet, the device isn't enrolled
flask --app iam device-report alice demo-device-key.json   # stand-in for an MDM: enroll it as compliant
python demo_client.py            # now it works: profile, then a payment
python demo_client.py --fresh    # password-only sign-in: the payment triggers step-up
flask --app iam device-report alice demo-device-key.json --no-disk-encryption
python demo_client.py            # refused again, with the reason
flask --app iam audit            # see everything that happened
```

`demo_client.py` creates its device key in `demo-device-key.json` on first run. The `--fresh` run prints something like:

```
2. GET /api/me -> 200
   {'assurance': 'pwd', 'device': 'Demo laptop', 'signed_in_with': ['pwd'], 'username': 'alice', ...}
3. POST /api/payments {amount: 25, to: bob}
   API says: A different authentication level is required {'acr_values': 'mfa', 'max_age': '300'}
   Stepping up: opening the browser for a TOTP code, then retrying...
   -> 201 {'amount': 25, 'id': 'pay_3293a45acfee', 'status': 'approved', 'to': 'bob'}
```

and once the device is out of compliance:

```
1. Signing in through your browser...
   No token: This device doesn't meet the device policy: disk encryption is off.
```

## Provisioning with SCIM

`seed-demo` prints a secret for the `hr-provisioning` client, which stands in for an identity provider.

```bash
SECRET=...   # SCIM secret from seed-demo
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

## Device management API

An MDM such as Intune or Jamf calls this API with the `device-management` client (secret printed by `seed-demo`, scope `devices:manage`). The MDM only ever handles the device's public key.

```bash
SECRET=...   # MDM secret from seed-demo
TOKEN=$(curl -s -u "device-management:$SECRET" -d grant_type=client_credentials -d scope=devices:manage \
  http://127.0.0.1:8000/oauth/token | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

# Enroll a device: its public key, its owner and its current state
curl -s -X POST http://127.0.0.1:8000/api/devices \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"owner":"alice","name":"Alice MacBook","platform":"macos","osVersion":"26.1",
       "diskEncrypted":true,"screenLock":true,"jailbroken":false,
       "publicKey":{"kty":"EC","crv":"P-256","x":"...","y":"..."}}'

# Check-in: report the current state; the answer says whether the device is compliant, and why not
curl -s -X PUT http://127.0.0.1:8000/api/devices/<id>/posture \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"osVersion":"26.2","diskEncrypted":true,"screenLock":false,"jailbroken":false}'

# Lost or wiped: retire the device and revoke every token bound to it
curl -s -X DELETE http://127.0.0.1:8000/api/devices/<id> -H "Authorization: Bearer $TOKEN"
```

`GET /api/devices?owner=alice` and `GET /api/devices/<id>` show each device's state and compliance result. The policy:

| Check | Requirement |
| --- | --- |
| Enrollment | The DPoP key is enrolled as a device of the user asking for the token |
| OS version | At least macOS 15.0, Windows 10.0.26100 (11 24H2), iOS 18.0 or Android 14; other platforms are refused |
| Disk encryption, screen lock | On |
| Jailbreak or root | Not detected |
| Freshness | Device management reported on the device in the last 7 days |

A device that fails the policy gets `access_denied` from the token endpoint, and its existing tokens get `401 invalid_token` from the API. Both responses list the problems in `device_problems`. Compliance is checked at each use instead of being written into the token, so the same tokens work again once the problem is fixed. Retiring a device revokes its tokens for good.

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
| Access tokens | JWT profile ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) with `acr`, `amr` ([RFC 8176](https://www.rfc-editor.org/rfc/rfc8176)), `auth_time` and `cnf` ([RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)) |
| Device-bound tokens | DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) with ES256 keys, identified by JWK thumbprint ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)) |
| Step-up | [RFC 9470](https://www.rfc-editor.org/rfc/rfc9470) challenge, bearer errors per [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) |
| Revocation and metadata | [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009), [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414), JWKS at `/.well-known/jwks.json` |
| Provisioning | SCIM 2.0 ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643), [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)) |

## Security details

- **Secrets at rest:** TOTP secrets are encrypted (Fernet). Access and refresh tokens are stored only as SHA-256 hashes. Passwords and client secrets are hashed with scrypt.
- **TOTP checks:** codes are accepted one 30-second step early or late to allow for clock drift. Each code works only once. Five failed passwords or codes lock the account for 15 minutes.
- **OAuth:** PKCE (S256) is required. Refresh tokens rotate on every use, and a refreshed token keeps the original sign-in's `acr` and `auth_time`, because refreshing isn't signing in again. Clients only get scopes they're registered for, including with client credentials, which Authlib doesn't check by default.
- **Device binding:** a user's tokens only work with a DPoP proof signed by the device key they're bound to. The API rejects them when sent as plain Bearer tokens or with a proof from any other key, and refresh tokens only work with the same key. Each proof must match the request's method and URL and the access token's hash, must be under 60 seconds old, and is accepted only once.
- **Web forms:** CSRF tokens on every form, `next` redirects limited to this site, and sign-in errors that don't reveal whether a username exists, either in the message or in response timing.
- **Audit trail:** sign-ins, TOTP checks, step-up challenges, token issues and refusals, device reports, provisioning and offboarding are all recorded (`flask --app iam audit`).

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `IAM_ISSUER` | `http://127.0.0.1:8000` | Issuer URL in tokens and metadata |
| `IAM_STEP_UP_MAX_AGE` | `300` | Seconds a TOTP check counts for payments |
| `IAM_ENROLLMENT_GRACE` | `604800` (7 days) | Time a new account has to set up TOTP |
| `IAM_DORMANT_AFTER` | `7776000` (90 days) | Unused time before the sweep disables an account |
| `IAM_REQUIRE_COMPLIANT_DEVICE` | on | Set to `0` to issue user tokens without the device policy |
| `IAM_DEVICE_REPORT_MAX_AGE` | `604800` (7 days) | How long a device stays trusted without a report from device management |
| `IAM_SECRET_KEY`, `IAM_TOTP_ENCRYPTION_KEY`, `IAM_JWT_PRIVATE_KEY` | generated | Secrets. If unset, they're created once in `instance/secrets.json` (git-ignored, owner-only permissions) |

Minimum OS versions are set in `DEVICE_MIN_OS_VERSIONS` in `iam/__init__.py`.

## Project layout

```
iam/
  totp.py        TOTP/HOTP: generate, verify (drift window, replay guard), otpauth:// URIs
  oauth.py       Authorization server: grants, strict PKCE, device checks, revocation, metadata
  tokens.py      JWT access tokens (RFC 9068) and the JWKS
  dpop.py        DPoP proof verification (RFC 9449) and replay protection
  guard.py       API token checks: device binding, device policy, scopes, RFC 9470 step-up
  devices.py     Device compliance policy, enrollment, reports and retirement
  device_api.py  Device management API for MDMs
  views.py       Sign-in, TOTP check, QR enrollment, /authorize
  authn.py       Password and TOTP checks with lockout
  lifecycle.py   Provisioning, offboarding, scheduled sweep
  scim.py        SCIM 2.0 Users API
  api.py         Demo API (/api/me, /api/payments)
  cli.py         flask seed-demo | sweep | audit | device-report
demo_client.py   OAuth client with a device key that handles step-up challenges automatically
tests/           pytest suite, including end-to-end runs over real HTTP
```

## Tests

```bash
pytest
```

101 tests cover:

- the RFC 4226 and RFC 6238 test vectors
- the OAuth flows: PKCE, refresh rotation, revocation, redirect rules and scope limits
- step-up challenges
- DPoP proof checks: wrong keys, replays, tampered claims and stale times
- the device policy, at the token endpoint and the API
- the device management API
- SCIM provisioning and offboarding, the sweep, and lockouts
- end-to-end runs over real HTTP, where the demo client signs in through a scripted browser, steps up when challenged, and is cut off when its device falls out of compliance

## Limitations

This is a learning and portfolio project, not production software.

- It uses SQLite and Flask's development server, and Authlib only allows plain HTTP on localhost, so a real deployment needs HTTPS.
- Only first-party clients exist, so there's no consent screen.
- SCIM covers Users only (no Groups), and filtering supports only `userName eq`.
- The demo's device key is a software key in a file. A real client keeps it in a TPM or Secure Enclave where it can't be copied, and the MDM vouches for it with hardware attestation, which this server doesn't check. It trusts the MDM's reports.
- `flask device-report` stands in for a real MDM.
- Two optional parts of DPoP aren't implemented: server nonces (RFC 9449 section 8) and binding the authorization code to the device key with `dpop_jkt` (section 10). Proofs are limited by the 60-second window and one-time use instead, and PKCE ties each code to the client that started the sign-in.
- There are no database migrations. `db.create_all()` only adds missing tables, so after pulling a schema change, delete `instance/iam.sqlite3` and run `seed-demo` again.

## History

This started as a C++ TOTP generator (`totp1.cpp`, built on liboath; see the [video demonstration](https://vimeo.com/846209083211)). The Python port in `iam/totp.py` fixes a Base32 decoding bug in the original that made its codes disagree with authenticator apps. Despite the similar names, TOTP comes from OATH (the Initiative for Open Authentication), not OAuth. This project uses both: OATH's TOTP proves who the user is, and OAuth 2.0 controls what each app can do.

## Acknowledgements

Inspired by the Duo two-factor authentication app used at the University of Waterloo. Parts of the original idea drew on Chapter 9 (RSA) of the University of Waterloo's Math 135 textbook.
