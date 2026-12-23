"""Email Risk Analyzer (VirtualWorks Task 3). It only reads text; links are never opened.

Usage: python analyzer.py practice_emails.csv results.csv
"""
import csv
import ipaddress
import re
import sys
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import urlparse

RISKY_FILES = (".zip", ".docm", ".xlsm", ".exe", ".js", ".html", ".iso")
URGENCY = r"\b(immediately|urgent|suspended|blocked|today|within 24 hours|final notice|deleted)\b"
SECRETS = r"\b(password|otp|pin|cvv|card details|bank account number|ifsc|kyc)\b"
ASKING = r"\b(enter|reply|submit|confirm|update|send|share|provide|verify)\b"
MONEY = r"\b(pay|fee|deposit|gift cards?)\b"
BAIT = r"\b(prize|won|cashback|refund|lottery|earn)\b"


def load_lists():
    """Read brands (name|domain) and shortener domains."""
    brands, shorteners = {}, set()
    path = Path(__file__).with_name("brands_and_shorteners.txt")
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        if "|" in line:
            name, domain = line.split("|")
            brands[name] = domain
        else:
            shorteners.add(line)
    return brands, shorteners


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_lookalike(host, brands):
    """True if a domain imitates a brand but is not that brand's official domain."""
    if any(host == d or host.endswith("." + d) for d in brands.values()):
        return False
    for label in host.split("."):
        plain = label.replace("rn", "m").translate(str.maketrans("0135", "oles"))
        for brand in brands:
            if brand in plain or SequenceMatcher(None, plain, brand).ratio() > 0.8:
                return True
    return False


def analyze(email, brands, shorteners):
    """Return (label, score, reasons) for one email."""
    text = f"{email['subject']}. {email['body']}".lower()
    found = {}  # reason -> points, so each sign counts once

    for link in re.findall(r"https?://[^\s<>\"']+", email["body"]):
        try:
            host = (urlparse(link).hostname or "").rstrip(".")
        except ValueError:
            found["Malformed link"] = 3
            continue
        if is_ip(host):
            found["Link to a raw IP address"] = 4
        elif host in shorteners:
            found["Shortened link"] = 3
        elif is_lookalike(host, brands):
            found["Link imitates a brand"] = 3

    if is_lookalike(email["sender"].split("@")[-1].lower(), brands):
        found["Sender domain imitates a brand"] = 3
    if email["attachment"].strip().lower().endswith(RISKY_FILES):
        found["Risky attachment type"] = 4
    if "enable macros" in text:
        found["Asks you to enable macros"] = 3

    for sentence in re.split(r"(?<=[.!?])\s+", text):
        if "never ask" in sentence or "never share" in sentence:
            continue  # a safety warning, not a request
        if re.search(SECRETS, sentence) and re.search(ASKING, sentence):
            found["Asks for secret information"] = 4

    if re.search(URGENCY, text):
        found["Urgency or threat"] = 2
    if re.search(MONEY, text):
        found["Asks about payment or gift cards"] = 3
    if re.search(BAIT, text):
        found["Too good to be true"] = 2

    score = sum(found.values())
    label = "High" if score >= 6 else "Medium" if score >= 3 else "Low"
    return label, score, list(found)


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: python analyzer.py emails.csv results.csv")
    brands, shorteners = load_lists()
    try:
        with open(sys.argv[1], newline="", encoding="utf-8") as source:
            emails = list(csv.DictReader(source))
        with open(sys.argv[2], "w", newline="", encoding="utf-8") as target:
            writer = csv.writer(target)
            writer.writerow(["id", "label", "score", "reasons"])
            for email in emails:
                label, score, reasons = analyze(email, brands, shorteners)
                writer.writerow([email["id"], label, score, "; ".join(reasons)])
                print(f"#{email['id']:3} {label:6} {score:2}  {'; '.join(reasons) or 'no warning signs'}")
    except (OSError, KeyError, csv.Error) as error:
        sys.exit(f"Error: {error}")


if __name__ == "__main__":
    main()
