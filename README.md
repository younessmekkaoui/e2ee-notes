# e2ee-notes

[![CI](https://github.com/younessmekkaoui/e2ee-notes/actions/workflows/ci.yml/badge.svg)](https://github.com/younessmekkaoui/e2ee-notes/actions/workflows/ci.yml)

A small notes service where notes are **encrypted on the user's computer**, so the server only
ever stores ciphertext. The project's main claim is:

> **The server cannot read user notes, and each user can reach only their own notes.**

Every part of that claim is linked to evidence (tests, scans or design decisions) in the
[**assurance case**](docs/assurance-case.md).

> This is a learning project, built with AI assistance, and it has **not** had an
> independent security review. Do not use it for real secrets.

## What it protects

- **Note contents from the server.** The client encrypts each note with a random key that
  never leaves the user's computer. The server and its database see only ciphertext.
- **Notes from other users.** Every request is checked against the note's owner.
  Other users' notes look exactly like notes that do not exist.
- **Accounts.** Passwords are stored as Argon2id hashes, login is rate-limited,
  and session tokens are stored only as hashes, expire after 1 hour and end at logout.
- **Note integrity.** Encryption is authenticated: if anyone changes a stored note,
  the client refuses to decrypt it.

## What it does not protect

- A user's computer with malware on it (it can read the notes and the key).
- Metadata: the server knows usernames, how many notes each user has, their approximate size and when they were saved.
- A hacked server can still delete notes, refuse to return them, or return an older version.
- There is no HTTPS: the server is meant to run on `localhost` only.
- If you lose your key file, your notes cannot be recovered. By design, nobody can recover them.
- `/register` reveals whether a username is already taken.
- Rate limiting is per IP address, so an attacker with many addresses gets more attempts.

The full list, with every threat and its evidence, is in the [threat model](docs/threat-model.md).

## How it works

```
your computer                                   server
-------------                                   ------
note text --[encrypt with your key]--> ciphertext --> stored as ciphertext
note text <--[decrypt with your key]-- ciphertext <-- returned as ciphertext
key file: stays here, never sent
```

- Encryption: [PyNaCl](https://pynacl.readthedocs.io/) `SecretBox` (libsodium, XSalsa20-Poly1305),
  with a random 24-byte nonce per note. All cryptography is in one file: [`client/crypto.py`](client/crypto.py).
  No custom cryptography is written in this project.
- Key: 32 random bytes, created when you register, saved in `~/.e2ee-notes/key`.
  It is not made from your login password, because the server sees that password at login.
- Passwords: [argon2-cffi](https://argon2-cffi.readthedocs.io/) (Argon2id), minimum 12 characters.
- Server: [FastAPI](https://fastapi.tiangolo.com/) with SQLite and parameterised queries only.

## Security testing

| Check | What it shows | Result |
|---|---|---|
| 50 automated tests (pytest) | the claims hold, including attack tests: another user's notes, guessed ids, SQL injection, tampered ciphertext, expired tokens, 100 parallel requests | all pass |
| Semgrep | no risky code patterns or hard-coded secrets (188 community rules) | 0 findings |
| pip-audit | no libraries with known vulnerabilities | none found |
| Gitleaks | no secrets anywhere in the Git history | none found |
| OWASP ZAP API scan | the running server, attacked from outside with a logged-in user | 0 warnings |

All of these run on every push in [GitHub Actions](.github/workflows/ci.yml).

**What the scanner found:** the first OWASP ZAP scan reported 5 warnings. Investigating them
found two real bugs. Unusual characters in rejected input crashed the error response (which
also echoed rejected passwords back), and parallel requests crashed the database layer
(191 of 200 failed in a reproduction). Both were fixed, each got a test that failed before
the fix, and the next scan reported 0 warnings. The reports from before and after are in
[`docs/evidence/`](docs/evidence).

## Try it

Requires Python 3.12+.

```bash
git clone https://github.com/younessmekkaoui/e2ee-notes.git
cd e2ee-notes
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1     macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q                       # run the tests
```

Run the server in one terminal:

```bash
uvicorn server.main:create_default_app --factory
```

Use the client in another (with the virtual environment activated):

```bash
python -m client.cli register alice       # also creates your key file
python -m client.cli login alice
python -m client.cli add "my secret note"
python -m client.cli list
python -m client.cli read 1
python -m client.cli delete 1
python -m client.cli logout
```

The API documentation is at http://127.0.0.1:8000/docs while the server runs.

## Project layout

```
client/crypto.py     all cryptography (PyNaCl only)
client/api.py        talks to the server; sends only ciphertext
client/cli.py        command-line client
server/main.py       API: register, login, logout, notes
server/auth.py       Argon2id password hashing, session tokens
server/db.py         SQLite tables
tests/               50 tests, including attack tests
docs/                threat model, assurance case, scan evidence
.github/workflows/   CI: tests, Semgrep, pip-audit, Gitleaks, OWASP ZAP
```

## Credits

- [PyNaCl](https://github.com/pyca/pynacl) and [libsodium](https://libsodium.org) for encryption.
- [argon2-cffi](https://github.com/hynek/argon2-cffi) for password hashing.
- [FastAPI](https://fastapi.tiangolo.com/), [uvicorn](https://www.uvicorn.org/), [httpx](https://www.python-httpx.org/), [pytest](https://pytest.org/).
- Scanners: [Semgrep](https://semgrep.dev/), [pip-audit](https://github.com/pypa/pip-audit), [Gitleaks](https://github.com/gitleaks/gitleaks), [OWASP ZAP](https://www.zaproxy.org/).
- STRIDE (Kohnfelder and Garg, Microsoft, 1999); the [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html);
  Goal Structuring Notation (GSN Community Standard, SCSC Assurance Case Working Group).
- Built by Youness Mekkaoui as a learning project, with AI assistance (Claude, by Anthropic).
