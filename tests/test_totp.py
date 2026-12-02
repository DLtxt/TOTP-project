"""TOTP core: RFC test vectors, verification, replay protection, enrollment URIs."""

import pytest

from iam import totp as totp_module
from iam.totp import TOTP, decode_base32_secret, generate_secret, hotp

# The ASCII key "12345678901234567890" used by both RFCs, and its Base32 form.
RFC_KEY = b"12345678901234567890"
RFC_KEY_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def test_decodes_rfc_key():
    assert decode_base32_secret(RFC_KEY_BASE32) == RFC_KEY


def test_ignores_case_spaces_and_padding():
    assert decode_base32_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq") == RFC_KEY
    assert decode_base32_secret("MZXW6===") == b"foo"
    assert decode_base32_secret("MZXW6") == b"foo"


@pytest.mark.parametrize("bad", ["", "   ", "MZXW1", "A"])  # empty, blank, '1' not Base32, too short
def test_rejects_bad_secrets(bad):
    with pytest.raises(ValueError):
        decode_base32_secret(bad)


def test_hotp_matches_rfc4226_appendix_d():
    expected = ["755224", "287082", "359152", "969429", "338314",
                "254676", "287922", "162583", "399871", "520489"]
    assert [hotp(RFC_KEY, counter) for counter in range(10)] == expected


@pytest.mark.parametrize("t, code", [
    (59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
    (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130"),
])
def test_totp_matches_rfc6238_appendix_b(t, code):
    assert TOTP(RFC_KEY_BASE32, digits=8).generate(t) == code


def test_six_digit_codes_keep_leading_zeros():
    assert TOTP(RFC_KEY_BASE32).generate(1111111109) == "081804"


def test_custom_time_step_and_t0():
    totp = TOTP(RFC_KEY_BASE32, time_step=60, t0=1000)
    assert totp.generate(1000 + 60 * 5 + 59) == hotp(RFC_KEY, 5)


def test_verify_allows_one_step_of_clock_drift():
    totp, t = TOTP(RFC_KEY_BASE32), 1111111109
    current = totp.counter(t)
    assert totp.verify(totp.generate(t), for_time=t) == current
    assert totp.verify(totp.generate(t - 30), for_time=t) == current - 1
    assert totp.verify(totp.generate(t + 30), for_time=t) == current + 1
    assert totp.verify(totp.generate(t - 60), for_time=t) is None


def test_verify_refuses_replayed_and_older_codes():
    totp, t = TOTP(RFC_KEY_BASE32), 1111111109
    used = totp.verify(totp.generate(t), for_time=t)
    assert totp.verify(totp.generate(t), for_time=t, last_counter=used) is None
    assert totp.verify(totp.generate(t - 30), for_time=t, last_counter=used) is None
    assert totp.verify(totp.generate(t + 30), for_time=t, last_counter=used) == used + 1


@pytest.mark.parametrize("code", ["", "12345", "1234567", "12a456", "１２３４５６"])
def test_verify_rejects_malformed_codes(code):
    assert TOTP(RFC_KEY_BASE32).verify(code, for_time=59) is None


def test_verify_accepts_a_space_in_the_code():
    totp = TOTP(RFC_KEY_BASE32)
    code = totp.generate(59)
    assert totp.verify(f"{code[:3]} {code[3:]}", for_time=59) == 1


def test_generated_secrets_are_160_random_bits():
    secret = generate_secret()
    assert len(secret) == 32 and len(decode_base32_secret(secret)) == 20
    assert generate_secret() != secret


def test_provisioning_uri_for_authenticator_apps():
    uri = TOTP(RFC_KEY_BASE32).provisioning_uri("alice@example.com", "TOTP IAM")
    assert uri == ("otpauth://totp/TOTP%20IAM:alice%40example.com"
                   "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=TOTP%20IAM"
                   "&algorithm=SHA1&digits=6&period=30")


def test_command_line_generator(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt: RFC_KEY_BASE32)
    totp_module.main()
    assert capsys.readouterr().out == f"Your TOTP token is: {TOTP(RFC_KEY_BASE32).generate()}\n"
