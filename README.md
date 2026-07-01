# Virtual Workspace — Python Security Tools

A collection of five Python programs covering core cybersecurity concepts.

---

## 1. Password Strength Checker
**File:** `password_strength_checker.py`

Evaluates password strength based on length, uppercase/lowercase letters, digits, special characters, and common patterns. Returns a score and actionable feedback.

```bash
python password_strength_checker.py
```

---

## 2. Port Status Checker
**File:** `port_status_checker.py`

Checks whether a TCP port on a given host is open, closed, or filtered. Identifies common services (HTTP, SSH, MySQL, etc.).

```bash
python port_status_checker.py
```

---

## 3. Email Risk Analyzer
**File:** `email_risk_analyzer.py`

Scans email subject and body for phishing indicators: urgency tactics, sensitive data requests, financial lures, suspicious URLs, and spoofed domains. Assigns a risk level from Safe to Critical.

```bash
python email_risk_analyzer.py
```

---

## 4. File Protection Utility
**File:** `file_protection_utility.py`

Encrypts files using AES-128 (via the `cryptography` library) with a password-derived key. Falls back to XOR obfuscation if the library is not installed. Supports both protect (encrypt) and restore (decrypt) operations.

```bash
pip install cryptography   # optional but recommended
python file_protection_utility.py
```

---

## 5. Login Attempt Control System
**File:** `login_attempt_control.py`

Simulates a login system with brute-force protection. Locks an account for 30 seconds after 3 failed attempts. Supports user registration and stores accounts in a local JSON file with hashed passwords.

```bash
python login_attempt_control.py
```

Demo credentials:
| Username  | Password  |
|-----------|-----------|
| admin     | admin123  |
| alice     | user@pass |
| testuser  | test1234  |

---

## Requirements

- Python 3.10+
- `cryptography` (optional, for File Protection Utility): `pip install cryptography`
