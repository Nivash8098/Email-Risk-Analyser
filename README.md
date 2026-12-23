# Email Risk Analyzer

VirtualWorks Cyber Security Internship, Task 3. Rates emails Low, Medium or High and lists the reasons. It uses only the Python standard library and never opens links.

## How to run
```
python analyzer.py my_emails.csv my_emails_results.csv
python analyzer.py practice_emails.csv practice_emails_results.csv
python evaluate.py practice_emails_results.csv
python analyzer.py hard_cases.csv hard_cases_results.csv
```

## Scoring
| Sign | Points |
|---|---|
| Raw IP link, risky attachment, request for secrets | 4 |
| Shortened link, lookalike link, lookalike sender, enable macros, payment or gift cards | 3 |
| Urgency or threat, prize or easy money | 2 |

Low: 0-2. Medium: 3-5. High: 6 or more. Each sign counts once.

## Results on my 10 emails
All 5 safe emails are Low. Of the 5 suspicious emails, 4 are High and 1 is Medium (#9, a risky attachment with no other sign).

## Results on practice_emails.csv
```
               Low  Medium  High
safe            15       0     0
suspicious       0       1    14

False alarms (safe but High):
Misses (suspicious but Low):
```
There are no false alarms and no misses. The one suspicious email not rated High is #23 (gift-card scam), rated Medium.

The rules and points were written after reading the practice set, so this result is optimistic and does not show how well they work on new emails.

## A false alarm and a miss
The practice set produced neither, so I wrote two difficult emails (hard_cases.csv) to show the limits.
- **False alarm (#1):** a genuine college password drill is rated High. It asks to update a password, says "today" and contains "No fee". The rules match words and cannot understand "no".
- **Miss (#2):** a "discreet favour" message asking for a phone number is rated Low. It has no link, attachment or listed keyword.

## Limitations
- Only English keywords are checked.
- Any non-official domain containing or closely resembling a brand is flagged, which can catch unrelated names.
- Real sender addresses can be forged; headers (SPF, DKIM, DMARC) are not checked.
- A Low result does not prove an email is safe.

All sample emails are fictional. Never open links in real suspicious emails.
