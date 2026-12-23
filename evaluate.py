"""Compare your labels with the expected answers.
Usage: python evaluate.py your_results.csv
your_results.csv needs the columns: id,label   (label = Low, Medium or High), for the emails in practice_emails.csv.
"""
import csv
import sys
from collections import Counter


def main(path):
    with open("practice_emails.csv", newline="", encoding="utf-8") as f:
        expected = {row["id"]: row for row in csv.DictReader(f)}
    with open(path, newline="", encoding="utf-8") as f:
        mine = {row["id"]: row["label"].strip().title() for row in csv.DictReader(f)}
    table = Counter((expected[i]["expected"], mine[i]) for i in mine if i in expected)
    print(f"{'':12}{'Low':>6}{'Medium':>8}{'High':>6}")
    for exp in ("safe", "suspicious"):
        print(f"{exp:12}" + "".join(f"{table[(exp, lab)]:>{w}}" for lab, w in (("Low", 6), ("Medium", 8), ("High", 6))))
    print("\nFalse alarms (safe but High):")
    for i, lab in mine.items():
        if i in expected and expected[i]["expected"] == "safe" and lab == "High":
            print(f"  #{i}: {expected[i]['subject']}")
    print("Misses (suspicious but Low):")
    for i, lab in mine.items():
        if i in expected and expected[i]["expected"] == "suspicious" and lab == "Low":
            print(f"  #{i}: {expected[i]['subject']}")
    missing = set(expected) - set(mine)
    if missing:
        print(f"\n{len(missing)} emails have no label in {path}.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python evaluate.py your_results.csv")
    main(sys.argv[1])
