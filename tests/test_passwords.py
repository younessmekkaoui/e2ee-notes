"""Evidence for threat S1 (password guessing / stolen hashes): passwords are stored only as Argon2id hashes."""
from server.auth import hash_password, verify_password

PASSWORD = "correct horse battery staple"


def test_correct_password_is_accepted():
    stored = hash_password(PASSWORD)
    assert verify_password(stored, PASSWORD)


def test_wrong_password_is_rejected():
    stored = hash_password(PASSWORD)
    assert not verify_password(stored, "wrong password")


def test_hash_does_not_contain_the_password():
    assert PASSWORD not in hash_password(PASSWORD)


def test_hash_uses_argon2id():
    assert hash_password(PASSWORD).startswith("$argon2id$")


def test_same_password_gives_different_hashes():
    # Each hash gets its own random salt.
    assert hash_password(PASSWORD) != hash_password(PASSWORD)


def test_broken_hash_is_rejected_without_crashing():
    assert not verify_password("not-a-real-hash", PASSWORD)
