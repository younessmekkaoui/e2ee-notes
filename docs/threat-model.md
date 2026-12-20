# Threat model

Method: STRIDE, applied to the data-flow diagram below.
Status: first written before the code (20 Dec 2026), then updated with the evidence
for each threat once the tests and scans existed. See also the
[assurance case](assurance-case.md), which links the main claims to this evidence.

## Assets

| Asset | Where it lives |
|---|---|
| Note contents | Plain text only on the user's computer; ciphertext on the server |
| Encryption key | Only in a key file on the user's computer (`~/.e2ee-notes/key`) |
| User password | Typed by the user; sent to the server at login; never stored |
| Password hashes (Argon2id) | Server database |
| Session tokens | Client token file; the server stores only a SHA-256 hash of each token |
| Metadata (usernames, note count, note sizes, times) | Server database, not encrypted |

## Data-flow diagram

```mermaid
flowchart LR
  subgraph Z1["Zone 1: user's computer (trusted)"]
    U([User])
    C[CLI client]
    K[(Key file)]
  end
  subgraph Z3["Zone 3: server (not trusted with note contents)"]
    A[FastAPI server]
    D[(SQLite database)]
  end
  U -- "commands, note text" --> C
  C -- "read / write key" --> K
  C -- "Zone 2 network: username, password, token, ciphertext" --> A
  A -- "token, ciphertext" --> C
  A -- "password hash, token hash, ciphertext" --> D
```

## Entry points

`POST /register`, `POST /login`, `POST /logout`, `GET /me`, `POST /notes`, `GET /notes`,
`GET /notes/{id}`, `DELETE /notes/{id}`, and the API description `GET /openapi.json`.

## Key design decision

The encryption key is a random 32-byte key created on the client. It is **not** derived
from the login password, because the server sees the password at login and could
otherwise rebuild the key.

## STRIDE threats and evidence

Test names refer to files in [`tests/`](../tests). All tests and scans run on every push
in [GitHub Actions](../.github/workflows/ci.yml).

| | Threat | Mitigation | Evidence | Status |
|---|---|---|---|---|
| S | Attacker guesses a user's password online | Login rate limit: 5 failures per account and IP address, 20 per IP address, in 15 minutes | `test_rate_limit.py` (6 tests) | Mitigated |
| S | Attacker cracks stolen password hashes | Argon2id with a random salt per password | `test_passwords.py` (6 tests) | Mitigated (weak passwords can still be guessed; minimum 12 characters) |
| S | Attacker steals or reuses a session token | Random 32-byte tokens; only their hash is stored; expire after 1 hour; deleted at logout | `test_auth_api.py`: expired, logged-out and made-up tokens are rejected; database never contains the token | Mitigated |
| T | Someone changes a stored note | Authenticated encryption (PyNaCl SecretBox, XSalsa20-Poly1305): any change makes decryption fail | `test_changed_ciphertext_is_detected`, `test_server_side_change_to_a_note_is_detected` | Mitigated |
| R | A user denies an action | Server access log (uvicorn) records time, IP address, method, path and result. **No per-user audit log** | Server output | **Partly mitigated** (see limits) |
| I | Attacker copies the whole database | Notes are ciphertext; key never on server; passwords hashed; tokens hashed | `test_note_text_is_not_in_the_database_file`, `test_database_never_contains_the_password_or_the_token` | Mitigated (metadata still visible) |
| I | Server reads notes or the key in transit | Client encrypts before sending; key is never sent | `test_note_text_was_never_sent_to_the_server`, `test_encryption_key_was_never_sent_to_the_server` | Mitigated |
| I | User A reads user B's note via `GET /notes/{id}` | Every query is filtered by the owner's user id; other users' notes answer 404 like missing notes | `test_notes_api.py` (10 tests), OWASP ZAP scan | Mitigated |
| I | Error messages reveal data | Same message for unknown user and wrong password; rejected input is not echoed back | `test_wrong_password_and_unknown_user_look_the_same`, `test_rejected_password_is_not_echoed_back` | Mitigated |
| I | `/register` reveals that a username exists ("already taken") | None | — | **Accepted risk** |
| D | Login flooding, huge notes | Rate limit on `/login`; notes limited to 100,000 characters | `test_rate_limit.py`, `test_too_large_note_is_rejected` | Mitigated |
| D | Unusual input or parallel requests crash the server (**found by OWASP ZAP**) | Validation errors answered cleanly; database connections safe across worker threads | `test_robustness.py` (6 tests); ZAP: 5 warnings before the fix, 0 after ([evidence](evidence)) | Fixed |
| E | User A deletes user B's note via `DELETE /notes/{id}` | Same owner check | `test_other_user_cannot_delete_a_note` | Mitigated |
| E | SQL injection through user input | Parameterised SQL queries only (`?` placeholders) | `test_sql_injection_in_username_does_not_log_in`; Semgrep (188 rules, 0 findings); ZAP injection rules pass | Mitigated |

## Out of scope (not protected)

- Malware on the user's computer: it can read notes and the key directly.
- Metadata: the server knows usernames, how many notes exist, their approximate sizes and times.
- A hacked server can still delete notes, refuse to return them, or return an older version of a note (rollback is not detected).
- No HTTPS: the server runs on `localhost` only. A real deployment would need HTTPS.
- Losing the key file means losing the notes, by design.
- Rate limiting is per IP address: an attacker with many addresses gets more attempts.
- No per-user audit log.
- This is a learning project with no independent security review.

## Credits

STRIDE was created by Loren Kohnfelder and Praerit Garg at Microsoft (1999). Structure follows the OWASP Threat Modeling Cheat Sheet.
