"""
Login Attempt Control System
Limits repeated incorrect password attempts and temporarily locks accounts
after too many failures.
"""

import hashlib
import time
import json
import os
import getpass
from datetime import datetime, timedelta

# --- Configuration ---
MAX_ATTEMPTS = 3          # failures before lockout
LOCKOUT_SECONDS = 30      # lockout duration in seconds
ACCOUNTS_FILE = "accounts.json"


def hash_password(password: str) -> str:
    """Hash a password using SHA-256."""
    return hashlib.sha256(password.encode()).hexdigest()


def load_accounts() -> dict:
    """Load account data from file, or create defaults if absent."""
    if os.path.isfile(ACCOUNTS_FILE):
        with open(ACCOUNTS_FILE, "r") as f:
            return json.load(f)

    # Default accounts for demo (passwords: admin123, user@pass, test1234)
    defaults = {
        "admin": {
            "password_hash": hash_password("admin123"),
            "failed_attempts": 0,
            "locked_until": None
        },
        "alice": {
            "password_hash": hash_password("user@pass"),
            "failed_attempts": 0,
            "locked_until": None
        },
        "testuser": {
            "password_hash": hash_password("test1234"),
            "failed_attempts": 0,
            "locked_until": None
        }
    }
    save_accounts(defaults)
    return defaults


def save_accounts(accounts: dict):
    with open(ACCOUNTS_FILE, "w") as f:
        json.dump(accounts, f, indent=2)


def is_locked(account: dict) -> tuple[bool, int]:
    """Return (is_locked, seconds_remaining)."""
    if account["locked_until"] is None:
        return False, 0
    locked_until = datetime.fromisoformat(account["locked_until"])
    now = datetime.now()
    if now < locked_until:
        remaining = int((locked_until - now).total_seconds())
        return True, remaining
    # Lockout expired — reset
    account["failed_attempts"] = 0
    account["locked_until"] = None
    return False, 0


def attempt_login(username: str, password: str, accounts: dict) -> dict:
    """Try to log in; return result dict with status and message."""
    if username not in accounts:
        return {"success": False, "status": "invalid_user", "message": "Username not found."}

    account = accounts[username]

    locked, seconds_left = is_locked(account)
    if locked:
        return {
            "success": False,
            "status": "locked",
            "message": f"Account is locked. Try again in {seconds_left} second(s)."
        }

    if account["password_hash"] == hash_password(password):
        # Successful login — reset counters
        account["failed_attempts"] = 0
        account["locked_until"] = None
        save_accounts(accounts)
        return {"success": True, "status": "ok", "message": f"Welcome, {username}!"}

    # Failed attempt
    account["failed_attempts"] += 1
    remaining_attempts = MAX_ATTEMPTS - account["failed_attempts"]

    if account["failed_attempts"] >= MAX_ATTEMPTS:
        lock_until = datetime.now() + timedelta(seconds=LOCKOUT_SECONDS)
        account["locked_until"] = lock_until.isoformat()
        save_accounts(accounts)
        return {
            "success": False,
            "status": "locked",
            "message": f"Too many failed attempts. Account locked for {LOCKOUT_SECONDS} second(s)."
        }

    save_accounts(accounts)
    return {
        "success": False,
        "status": "wrong_password",
        "message": f"Incorrect password. {remaining_attempts} attempt(s) remaining."
    }


def register_user(accounts: dict):
    """Register a new user account."""
    print("\n--- Register New User ---")
    username = input("New username: ").strip()
    if not username:
        print("Username cannot be empty.")
        return
    if username in accounts:
        print("Username already exists.")
        return

    password = getpass.getpass("Password: ")
    confirm = getpass.getpass("Confirm password: ")

    if password != confirm:
        print("Passwords do not match.")
        return
    if len(password) < 6:
        print("Password must be at least 6 characters.")
        return

    accounts[username] = {
        "password_hash": hash_password(password),
        "failed_attempts": 0,
        "locked_until": None
    }
    save_accounts(accounts)
    print(f"User '{username}' registered successfully.")


def main():
    accounts = load_accounts()

    print("=" * 50)
    print("       Login Attempt Control System")
    print("=" * 50)
    print("\nDemo accounts — username : password")
    print("  admin    : admin123")
    print("  alice    : user@pass")
    print("  testuser : test1234")

    while True:
        print("\nOptions:")
        print("  1. Login")
        print("  2. Register new user")
        print("  3. Quit")

        choice = input("\nChoice: ").strip()

        if choice == "3":
            print("Goodbye!")
            break

        if choice == "2":
            register_user(accounts)
            continue

        if choice != "1":
            print("Invalid choice.")
            continue

        username = input("Username: ").strip()
        password = getpass.getpass("Password: ")

        result = attempt_login(username, password, accounts)

        if result["success"]:
            print(f"\n✔ {result['message']}")
            print("  [Session started — add your protected actions here]")
        else:
            status_icons = {"locked": "🔒", "invalid_user": "✘", "wrong_password": "✘"}
            icon = status_icons.get(result["status"], "✘")
            print(f"\n{icon} {result['message']}")


if __name__ == "__main__":
    main()
