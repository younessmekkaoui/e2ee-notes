"""Command-line client.

Examples (with the server running):
    python -m client.cli register alice
    python -m client.cli login alice
    python -m client.cli add "my secret note"
    python -m client.cli list
    python -m client.cli read 1
    python -m client.cli delete 1
    python -m client.cli logout

Files are kept in a folder in your home directory (change it with E2EE_NOTES_HOME):
    key    - your encryption key. Back it up. If you lose it, your notes are gone.
    token  - your current login token.
"""
import argparse
import getpass
import os
import sys
from datetime import datetime
from pathlib import Path

import httpx

from client.api import NotesClient
from client.crypto import CryptoError, generate_key, load_key, save_key

HOME = Path(os.environ.get("E2EE_NOTES_HOME", Path.home() / ".e2ee-notes"))
KEY_FILE = HOME / "key"
TOKEN_FILE = HOME / "token"
SERVER = os.environ.get("E2EE_NOTES_SERVER", "http://127.0.0.1:8000")


def make_client() -> NotesClient:
    if not KEY_FILE.exists():
        sys.exit(f"No key found at {KEY_FILE}. Run 'register' first, or copy your key file there.")
    token = TOKEN_FILE.read_text().strip() if TOKEN_FILE.exists() else None
    return NotesClient(httpx.Client(base_url=SERVER, timeout=10), load_key(KEY_FILE), token)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(prog="e2ee-notes")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("register").add_argument("username")
    sub.add_parser("login").add_argument("username")
    sub.add_parser("logout")
    sub.add_parser("add").add_argument("text")
    sub.add_parser("list")
    sub.add_parser("read").add_argument("id", type=int)
    sub.add_parser("delete").add_argument("id", type=int)
    args = parser.parse_args(argv)

    if args.command == "register" and not KEY_FILE.exists():
        save_key(KEY_FILE, generate_key())
        print(f"New encryption key saved to {KEY_FILE}. Back it up!")

    client = make_client()
    try:
        if args.command == "register":
            client.register(args.username, getpass.getpass("Choose a password (12+ characters): "))
            print("Registered.")
        elif args.command == "login":
            client.login(args.username, getpass.getpass("Password: "))
            TOKEN_FILE.write_text(client.token)
            print("Logged in.")
        elif args.command == "logout":
            client.logout()
            TOKEN_FILE.unlink(missing_ok=True)
            print("Logged out.")
        elif args.command == "add":
            print(f"Saved note {client.add_note(args.text)}.")
        elif args.command == "list":
            for note in client.list_notes():
                when = datetime.fromtimestamp(note["created_at"]).strftime("%Y-%m-%d %H:%M")
                print(f"[{note['id']}] {when}  {note['text']}")
        elif args.command == "read":
            print(client.read_note(args.id))
        elif args.command == "delete":
            client.delete_note(args.id)
            print("Deleted.")
    except CryptoError:
        sys.exit("Could not decrypt: the note was changed, or this is not the right key.")
    except (RuntimeError, httpx.HTTPError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
