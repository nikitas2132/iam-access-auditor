"""Audit user accounts against HR records and an access policy (synthetic data)."""
import argparse
import csv
import json
from datetime import date


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def audit(employees, accounts, policy, today):
    """Return a list of findings as (severity, user, issue) tuples."""
    findings = []
    hr = {e["emp_id"]: e for e in employees}

    for acc in accounts:
        if acc["enabled"] != "true":
            continue  # disabled accounts cannot be used
        user = acc["username"]
        groups = set(acc["groups"].split(";")) - {""}
        person = hr.get(acc["emp_id"])

        # Leavers and orphans
        if user.startswith("svc_"):
            # Service accounts have no HR record, but need an active employee as owner
            owner = hr.get(acc.get("owner"))
            if owner is None or owner["status"] != "active":
                findings.append(("HIGH", user, "Service account without an active owner"))
        elif person is None:
            findings.append(("HIGH", user, "Orphan account: no HR record"))
        elif person["status"] == "terminated":
            findings.append(("CRITICAL", user, "Leaver still has an enabled account"))
        else:
            # Role-based access control: compare actual vs expected groups
            expected = set(policy["roles"].get(person["department"], []))
            for g in sorted(groups - expected):
                findings.append(("MEDIUM", user, f"Access outside role: {g}"))
            for g in sorted(expected - groups):
                findings.append(("LOW", user, f"Missing role group: {g}"))

        # Segregation of duties
        for a, b in policy["sod_conflicts"]:
            if a in groups and b in groups:
                findings.append(("HIGH", user, f"SoD conflict: {a} + {b}"))

        # Privileged access without MFA
        if groups & set(policy["privileged_groups"]) and acc["mfa"] != "true":
            findings.append(("CRITICAL", user, "Privileged account without MFA"))

        # Stale accounts
        idle = (today - date.fromisoformat(acc["last_login"])).days
        if idle > policy["stale_days"]:
            findings.append(("MEDIUM", user, f"Stale account: {idle} days inactive"))

    # Joiners: active employees with no account
    with_account = {a["emp_id"] for a in accounts}
    for e in employees:
        if e["status"] == "active" and e["emp_id"] not in with_account:
            findings.append(("LOW", e["name"], "Joiner without an account"))

    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    return sorted(findings, key=lambda f: (order.index(f[0]), f[1]))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--today", type=date.fromisoformat, default=date.today())
    p.add_argument("--out", default="report.csv")
    args = p.parse_args()

    with open("data/policy.json", encoding="utf-8") as f:
        policy = json.load(f)
    findings = audit(read_csv("data/hr.csv"), read_csv("data/accounts.csv"), policy, args.today)

    with open(args.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["severity", "user", "issue"])
        w.writerows(findings)
    for sev, user, issue in findings:
        print(f"{sev:<9} {user:<12} {issue}")
    print(f"\n{len(findings)} findings written to {args.out}")


if __name__ == "__main__":
    main()
