# Assurance case

An assurance case is a structured argument that a system has a property, with every
claim linked to evidence. This one uses the ideas of **Goal Structuring Notation (GSN)**:

- **Goal (G)**: a claim.
- **Strategy (S)**: how a claim is broken into smaller claims.
- **Solution (Sn)**: the evidence for a claim (a test, a scan result or a design decision).
- **Context (C)** and **Assumption (A)**: what the argument depends on.

The evidence is listed in the table under the diagram. All tests and scans run on every
push in [GitHub Actions](../.github/workflows/ci.yml).

## Diagram

```mermaid
%%{init: {"flowchart": {"htmlLabels": false}} }%%
flowchart TD
  G1["G1<br/>Main claim"]
  C1(["C1<br/>Threat model"])
  A1(["A1<br/>Client not compromised"])
  A2(["A2<br/>Libraries correct"])
  S1[/"S1<br/>One sub-claim per<br/>way to fail"/]

  G2["G2<br/>No plain text sent"]
  G3["G3<br/>Key never sent"]
  G4["G4<br/>Changes detected"]
  G5["G5<br/>Users isolated"]
  G6["G6<br/>Accounts protected"]
  G7["G7<br/>Scans clean"]

  Sn1(("Sn1"))
  Sn2(("Sn2"))
  Sn3(("Sn3"))
  Sn4(("Sn4"))
  Sn5(("Sn5"))
  Sn6(("Sn6"))
  Sn7(("Sn7"))
  Sn8(("Sn8"))
  Sn9(("Sn9"))
  Sn10(("Sn10"))
  Sn11(("Sn11"))
  Sn12(("Sn12"))

  G1 --- C1
  G1 --- A1
  G1 --- A2
  G1 --> S1
  S1 --> G2 & G3 & G4 & G5 & G6 & G7

  G2 --> Sn1 & Sn2 & Sn3
  G3 --> Sn4 & Sn5
  G4 --> Sn6
  G5 --> Sn7
  G6 --> Sn8 & Sn9 & Sn10
  G7 --> Sn11 & Sn12

  classDef goal fill:#e8f1fb,stroke:#1f5fa8,color:#000
  classDef evidence fill:#e9f7ec,stroke:#2e7d32,color:#000
  classDef ctx fill:#f4f4f4,stroke:#777,color:#000
  class G1,G2,G3,G4,G5,G6,G7 goal
  class Sn1,Sn2,Sn3,Sn4,Sn5,Sn6,Sn7,Sn8,Sn9,Sn10,Sn11,Sn12 evidence
  class C1,A1,A2 ctx
```

## Claims

| Id | Full text |
|---|---|
| G1 | **The server cannot read user notes, and each user can reach only their own notes.** |
| C1 | Context: the threat model, [docs/threat-model.md](threat-model.md) |
| A1 | Assumption: the user's computer is not compromised |
| A2 | Assumption: PyNaCl / libsodium and Argon2 are implemented correctly |
| S1 | Strategy: argue over each way the main claim could fail |
| G2 | Note text never leaves the client unencrypted |
| G3 | The server never receives the encryption key |
| G4 | A changed note is detected when it is read |
| G5 | Users cannot reach each other's notes |
| G6 | Accounts are hard to take over |
| G7 | Automated scans find no known weaknesses |

## Evidence

| Id | Evidence | Where |
|---|---|---|
| Sn1 | Test: everything the client sends is recorded; the note text is not in it | `tests/test_server_cannot_read_notes.py::test_note_text_was_never_sent_to_the_server` |
| Sn2 | Test: the raw database file does not contain the note text | `test_note_text_is_not_in_the_database_file` |
| Sn3 | Design + tests: all cryptography is in one file and uses only PyNaCl SecretBox; ciphertext never contains the text; equal notes encrypt differently | `client/crypto.py`, `tests/test_crypto.py` |
| Sn4 | Test: the key (in any common encoding) is not in anything sent to the server | `test_encryption_key_was_never_sent_to_the_server` |
| Sn5 | Design decision: the key is random, not derived from the login password, which the server sees | [threat-model.md, key design decision](threat-model.md#key-design-decision) |
| Sn6 | Tests: a flipped bit, a server-side edit and a wrong key all make decryption fail | `test_changed_ciphertext_is_detected`, `test_server_side_change_to_a_note_is_detected`, `test_wrong_key_cannot_decrypt` |
| Sn7 | Tests: an attacker account cannot read, delete or detect another user's notes, even by guessing ids | `tests/test_notes_api.py` (10 tests) |
| Sn8 | Tests: passwords are stored only as salted Argon2id hashes | `tests/test_passwords.py` (6 tests) |
| Sn9 | Tests: login is blocked after repeated failures, even for the right password | `tests/test_rate_limit.py` (6 tests) |
| Sn10 | Tests: tokens are stored as hashes, expire, and stop working at logout | `tests/test_auth_api.py` (10 tests) |
| Sn11 | Scans in CI: Semgrep (188 rules, 0 findings), pip-audit (no known vulnerable dependencies), Gitleaks (no secrets in history) | GitHub Actions run logs |
| Sn12 | OWASP ZAP API scan, authenticated: 5 warnings at first (two crash bugs), fixed and covered by `tests/test_robustness.py`; 0 warnings after | [`docs/evidence/`](evidence) |

## What this argument does not show

- Passing tests and clean scans show that the specific checks pass. They do not prove there
  are no other weaknesses.
- The argument depends on assumptions A1 and A2. If the user's computer is compromised, or
  the libraries have a flaw, the claim can fail.
- It covers note **contents**, not metadata (who has notes, how many, how large, when).
- See "Out of scope" in the [threat model](threat-model.md#out-of-scope-not-protected).

## Credits

GSN is defined in the GSN Community Standard, maintained by the Assurance Case Working Group
of the Safety-Critical Systems Club (SCSC).
