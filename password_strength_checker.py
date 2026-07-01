"""
Password Strength Checker
Evaluates password strength based on length, character variety, and patterns.
"""

import re


def check_password_strength(password: str) -> dict:
    score = 0
    feedback = []

    # Length checks
    length = len(password)
    if length < 8:
        feedback.append("Use at least 8 characters (currently {}).".format(length))
    elif length < 12:
        score += 1
        feedback.append("Good length, but 12+ characters is stronger.")
    else:
        score += 2

    # Uppercase letters
    if re.search(r'[A-Z]', password):
        score += 1
    else:
        feedback.append("Add uppercase letters (A-Z).")

    # Lowercase letters
    if re.search(r'[a-z]', password):
        score += 1
    else:
        feedback.append("Add lowercase letters (a-z).")

    # Digits
    if re.search(r'\d', password):
        score += 1
    else:
        feedback.append("Add at least one number (0-9).")

    # Special characters
    if re.search(r'[!@#$%^&*()_+\-=\[\]{};\'\\:"|,.<>\/?`~]', password):
        score += 2
    else:
        feedback.append("Add special characters (e.g. !, @, #, $).")

    # Common patterns to avoid
    common_patterns = ["password", "123456", "qwerty", "abc123", "letmein", "admin"]
    if any(p in password.lower() for p in common_patterns):
        score -= 2
        feedback.append("Avoid common words or patterns like 'password' or '123456'.")

    # Repeated characters
    if re.search(r'(.)\1{2,}', password):
        score -= 1
        feedback.append("Avoid repeated characters (e.g. 'aaa', '111').")

    # Classify
    if score <= 1:
        strength = "Very Weak"
    elif score <= 3:
        strength = "Weak"
    elif score <= 5:
        strength = "Moderate"
    elif score <= 6:
        strength = "Strong"
    else:
        strength = "Very Strong"

    return {
        "password": password,
        "score": max(score, 0),
        "strength": strength,
        "feedback": feedback if feedback else ["Great password! No improvements needed."]
    }


def main():
    print("=" * 45)
    print("        Password Strength Checker")
    print("=" * 45)

    while True:
        password = input("\nEnter a password to evaluate (or 'quit' to exit): ")
        if password.lower() == "quit":
            print("Goodbye!")
            break

        result = check_password_strength(password)

        print("\n--- Results ---")
        print(f"Strength : {result['strength']}")
        print(f"Score    : {result['score']}/7")
        print("\nFeedback:")
        for tip in result["feedback"]:
            print(f"  • {tip}")


if __name__ == "__main__":
    main()
