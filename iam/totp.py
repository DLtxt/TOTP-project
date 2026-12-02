#!/usr/bin/env python3
"""Time-based one-time passwords (TOTP, RFC 6238).

Python port of the project's original totp1.cpp. HOTP (RFC 4226) is computed
with the standard library instead of liboath, and Base32 secrets are decoded
per RFC 4648, so codes match standard authenticator apps.

Run ``python -m iam.totp`` for the original command-line generator.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode


def decode_base32_secret(base32_secret: str) -> bytes:
    """Decode a Base32 shared secret, ignoring case, whitespace and padding.

    Raises ValueError if the secret is empty or not valid Base32.
    """
    cleaned = "".join(base32_secret.split()).rstrip("=")
    if not cleaned:
        raise ValueError("secret is empty")
    # Authenticator apps usually omit the '=' padding that b32decode requires.
    padded = cleaned + "=" * (-len(cleaned) % 8)
    try:
        return base64.b32decode(padded, casefold=True)
    except ValueError as exc:  # binascii.Error, or non-ASCII input
        raise ValueError(f"not valid Base32 ({exc})") from None


def generate_secret(num_bytes: int = 20) -> str:
    """Return a new random Base32 secret (160 bits by default, per RFC 4226)."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode().rstrip("=")


def hotp(key: bytes, counter: int, digits: int = 6) -> str:
    """Return the RFC 4226 HOTP code (HMAC-SHA1) for `counter`, zero-padded."""
    if digits not in (6, 7, 8):
        raise ValueError("digits must be 6, 7 or 8")
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF
    return str(code % 10**digits).zfill(digits)


class TOTP:
    """TOTP generator and verifier for one shared secret."""

    def __init__(self, base32_secret: str, time_step: int = 30, t0: int = 0,
                 digits: int = 6) -> None:
        if time_step <= 0:
            raise ValueError("time_step must be positive")
        self._key = decode_base32_secret(base32_secret)
        self.time_step = time_step
        self.t0 = t0
        self.digits = digits

    def counter(self, for_time: float | None = None) -> int:
        """Return the time-step number for Unix time `for_time`, or for now."""
        now = time.time() if for_time is None else for_time
        return int((now - self.t0) // self.time_step)

    def generate(self, for_time: float | None = None) -> str:
        """Return the code for Unix time `for_time`, or for now if omitted."""
        return hotp(self._key, self.counter(for_time), self.digits)

    def verify(self, code: str, for_time: float | None = None, window: int = 1,
               last_counter: int | None = None) -> int | None:
        """Check `code`, allowing `window` time steps of clock drift either way.

        Returns the time-step counter the code matched, or None. Store that
        counter and pass it back as `last_counter` next time: codes for that
        step or any earlier one are then refused, so each code works only once
        (RFC 6238 section 5.2).
        """
        code = "".join(code.split())
        if len(code) != self.digits or not (code.isascii() and code.isdigit()):
            return None
        current = self.counter(for_time)
        for counter in range(current - window, current + window + 1):
            if counter < 0 or (last_counter is not None and counter <= last_counter):
                continue
            if hmac.compare_digest(hotp(self._key, counter, self.digits), code):
                return counter
        return None

    def provisioning_uri(self, account_name: str, issuer: str) -> str:
        """Return the otpauth:// URI that authenticator apps read from a QR code."""
        secret = base64.b32encode(self._key).decode().rstrip("=")
        label = f"{quote(issuer, safe='')}:{quote(account_name, safe='')}"
        query = urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1",
                           "digits": self.digits, "period": self.time_step},
                          quote_via=quote)
        return f"otpauth://totp/{label}?{query}"


def main() -> None:
    secret = input("Enter your Base32-encoded shared secret: ")
    try:
        token = TOTP(secret).generate()
    except ValueError as exc:
        raise SystemExit(f"Invalid secret: {exc}") from None
    print(f"Your TOTP token is: {token}")


if __name__ == "__main__":
    main()
