"""
Email Risk Analyzer
Scans email content for suspicious patterns and flags potential threats.
"""

import re
from urllib.parse import urlparse


# --- Risk pattern definitions ---

URGENT_PHRASES = [
    r"act now", r"urgent", r"immediate(ly)?", r"within \d+ hours?",
    r"account (will be|has been) (suspended|terminated|closed|locked)",
    r"verify (your|account)", r"confirm (your|account|identity)",
    r"limited time", r"expire[sd]?", r"last chance", r"don'?t ignore"
]

SENSITIVE_DATA_PHRASES = [
    r"(enter|provide|send|confirm|update).{0,20}(password|ssn|social security|credit card|bank account|pin)",
    r"(your )?(password|credentials) (is|are|was|were)",
    r"(click|follow).{0,20}(link|button).{0,20}(log ?in|sign ?in|verify)"
]

FINANCIAL_PHRASES = [
    r"you('ve| have) won", r"lottery", r"prize", r"free (gift|money|cash)",
    r"wire transfer", r"send money", r"western union", r"bitcoin",
    r"inheritance", r"million dollars?", r"\$[\d,]+\s*(reward|prize|offer)"
]

SUSPICIOUS_LINK_PATTERNS = [
    r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",   # IP-based URL
    r"bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly",             # URL shorteners
    r"@",                                                  # @ in URL
]

SPOOFED_DOMAINS = [
    r"paypa[l1]", r"g[o0]{2}g[l1]e", r"amaz[o0]n", r"micros[o0]ft",
    r"app[l1]e", r"netf[l1]ix", r"bank[o0]f", r"wellsfarg[o0]"
]


def extract_urls(text: str) -> list:
    url_pattern = re.compile(r'https?://[^\s<>"]+|www\.[^\s<>"]+')
    return url_pattern.findall(text)


def analyze_email(subject: str, body: str) -> dict:
    full_text = (subject + " " + body).lower()
    risks = []
    risk_score = 0

    # Check urgent language
    for pattern in URGENT_PHRASES:
        if re.search(pattern, full_text):
            risks.append({"category": "Urgency Tactic", "detail": f"Matched: '{pattern}'"})
            risk_score += 2
            break

    # Check sensitive data requests
    for pattern in SENSITIVE_DATA_PHRASES:
        if re.search(pattern, full_text):
            risks.append({"category": "Sensitive Data Request", "detail": "Asking for credentials or personal info."})
            risk_score += 3
            break

    # Check financial lures
    for pattern in FINANCIAL_PHRASES:
        if re.search(pattern, full_text):
            risks.append({"category": "Financial Lure", "detail": "Contains prize, money, or financial bait language."})
            risk_score += 2
            break

    # Check URLs
    urls = extract_urls(subject + " " + body)
    for url in urls:
        for pattern in SUSPICIOUS_LINK_PATTERNS:
            if re.search(pattern, url):
                risks.append({"category": "Suspicious Link", "detail": f"Potentially unsafe URL detected: {url[:60]}"})
                risk_score += 3
                break

        # Check for spoofed brand domains
        try:
            domain = urlparse(url if url.startswith("http") else "http://" + url).netloc.lower()
            for pattern in SPOOFED_DOMAINS:
                if re.search(pattern, domain):
                    risks.append({"category": "Spoofed Domain", "detail": f"Domain may impersonate a known brand: {domain}"})
                    risk_score += 4
                    break
        except Exception:
            pass

    if not urls and re.search(r'click (here|below|this link)', full_text):
        risks.append({"category": "Hidden Link", "detail": "Asks to click a link but no URL is visible."})
        risk_score += 2

    # Classify overall risk
    if risk_score == 0:
        level = "Safe"
    elif risk_score <= 3:
        level = "Low Risk"
    elif risk_score <= 6:
        level = "Moderate Risk"
    elif risk_score <= 9:
        level = "High Risk"
    else:
        level = "Critical — Likely Phishing/Scam"

    return {
        "risk_level": level,
        "risk_score": risk_score,
        "flags": risks,
        "urls_found": urls
    }


def main():
    print("=" * 50)
    print("           Email Risk Analyzer")
    print("=" * 50)

    while True:
        print("\nEnter 'quit' as subject to exit.")
        subject = input("\nEmail Subject: ").strip()
        if subject.lower() == "quit":
            print("Goodbye!")
            break

        print("Email Body (paste content, then press Enter twice):")
        lines = []
        while True:
            line = input()
            if line == "":
                break
            lines.append(line)
        body = "\n".join(lines)

        result = analyze_email(subject, body)

        print("\n" + "=" * 50)
        print(f"  Risk Level : {result['risk_level']}")
        print(f"  Risk Score : {result['risk_score']}")
        print("=" * 50)

        if result["flags"]:
            print("\nFlags Detected:")
            for flag in result["flags"]:
                print(f"  [{flag['category']}] {flag['detail']}")
        else:
            print("\nNo suspicious patterns detected.")

        if result["urls_found"]:
            print(f"\nURLs found ({len(result['urls_found'])}):")
            for url in result["urls_found"]:
                print(f"  • {url}")


if __name__ == "__main__":
    main()
