\# Threat model



Method: STRIDE, applied to the data-flow diagram below.

Status: written before the code. The "Evidence" column will be filled in as tests and scans are added.



\## Assets



| Asset | Where it lives |

|---|---|

| Note contents | Plain text only on the user's computer; ciphertext on the server |

| Encryption key | Only in a key file on the user's computer |

| User password | Typed by the user; sent to the server at login; never stored |

| Password hashes (Argon2id) | Server database |

| Session tokens | Client memory/file; server stores only a hash of each token |

| Metadata (usernames, note count, sizes, times) | Server database, not encrypted |



\## Data-flow diagram



```mermaid

flowchart LR

&#x20; subgraph Z1\["Zone 1: user's computer (trusted)"]

&#x20;   U(\[User])

&#x20;   C\[CLI client]

&#x20;   K\[(Key file)]

&#x20; end

&#x20; subgraph Z3\["Zone 3: server (not trusted with note contents)"]

&#x20;   A\[FastAPI server]

&#x20;   D\[(SQLite database)]

&#x20; end

&#x20; U -- "commands, note text" --> C

&#x20; C -- "read / write key" --> K

&#x20; C -- "Zone 2 network: username, password, token, ciphertext" --> A

&#x20; A -- "token, ciphertext" --> C

&#x20; A -- "password hash, token hash, ciphertext" --> D

```



\## Entry points



`POST /register`, `POST /login`, `POST /logout`, `POST /notes`, `GET /notes`, `GET /notes/{id}`, `DELETE /notes/{id}`



\## Key design decision



The encryption key is a random key created on the client. It is \*\*not\*\* derived from the login password, because the server sees the password at login and could otherwise rebuild the key.



\## STRIDE threats



| | Threat | Mitigation | Evidence |

|---|---|---|---|

| S | Attacker guesses a user's password | Argon2id hashing; rate limit on `/login` | planned |

| S | Attacker steals a session token | Tokens expire; server stores only token hashes | planned |

| T | Someone changes a stored ciphertext | Authenticated encryption (PyNaCl SecretBox): a changed note fails to decrypt | planned |

| R | A user denies having deleted a note | Server logs logins and deletions (user id + time, never note contents) | planned |

| I | Attacker copies the whole database | Notes are ciphertext; key never on server; passwords hashed; token hashes only | planned |

| I | User A reads user B's note via `GET /notes/{id}` | Server checks the note's owner on every request | planned |

| D | Login flooding or huge notes | Rate limit on `/login`; maximum note size | planned |

| E | User A deletes user B's note via `DELETE /notes/{id}` | Same owner check | planned |

| E | SQL injection through user input | Parameterised SQL queries only; Semgrep scan | planned |



\## Out of scope (not protected)



\- Malware on the user's computer: it can read notes and the key directly.

\- Metadata: the server knows usernames, how many notes exist, their sizes and times.

\- A hacked server can still delete notes, refuse to return them, or return an older version of a note.

\- No HTTPS: the server runs on `localhost` only. A real deployment would need HTTPS.

\- Losing the key file means losing the notes, by design.

\- This is a learning project with no independent security review.



\## Credits



STRIDE was created by Loren Kohnfelder and Praerit Garg at Microsoft (1999). Structure follows the OWASP Threat Modeling Cheat Sheet.

