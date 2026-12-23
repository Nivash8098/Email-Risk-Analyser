# Warning signs in emails

| Sign | Examples | Why it matters |
|---|---|---|
| Urgency or threats | immediately, suspended, blocked, today, within 24 hours, final notice | Pressure stops people from thinking |
| Requests for secrets | password, OTP, PIN, CVV, card details, bank account number, IFSC, KYC | Real organisations never ask for these by email |
| Risky attachments | .zip, .docm, .xlsm, .exe, .js, .html, .iso | Can run code or hide malware; "enable macros" is a classic trick |
| Shortened links | bit.ly, tinyurl.com and similar | Hide the real destination |
| Links to raw IP addresses | http://198.51.100.7/login | Real companies use domain names |
| Lookalike domains | examp1ebank (1 for l), cloudb0x (0 for o), quickpay-verify (extra words) | Imitate a brand the reader trusts |
| Brand in a subdomain | shopkart.example.secure-login.example | The real domain is secure-login.example |
| Too good to be true | prizes, cashback, easy money | Bait |

## Extracting links
```python
import re
from urllib.parse import urlparse

links = re.findall(r"https?://[^\s<>\"']+", body)
host = urlparse(link).hostname          # 'shopkart.example.secure-login.example'
registered = ".".join(host.split(".")[-2:])  # 'secure-login.example'
```
Taking the last two labels is a simplification: for domains like .co.in you need the last three (the full rule is
called the Public Suffix List).

## Lookalike domains
- Replace look-alike characters (0->o, 1->l, 3->e, 5->s, rn->m) and compare with the brand name.
- Or measure similarity: difflib.SequenceMatcher(None, label, brand).ratio() > 0.8 but not equal.
- A brand name inside a domain that is not the brand's official domain is suspicious.

## Scoring
Give each sign points, add them up, and set thresholds for Low, Medium and High. Keep the reasons in a list so every
label can be explained. Test on emails you did not use to design the rules, then look at the mistakes: a false alarm
(a safe email marked High) and a miss (a suspicious email marked Low) teach you the most.
