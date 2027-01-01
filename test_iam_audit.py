import unittest
from datetime import date

from iam_audit import audit

POLICY = {"roles": {"IT": ["IT-Users"]}, "privileged_groups": ["Admins"],
          "sod_conflicts": [], "stale_days": 90}


def account(**changes):
    base = {"username": "u", "emp_id": "1", "enabled": "true",
            "groups": "IT-Users", "mfa": "true", "last_login": "2026-12-30"}
    return {**base, **changes}


def run(status, acc):
    hr = [{"emp_id": "1", "name": "U", "department": "IT", "status": status}]
    return [f[2] for f in audit(hr, [acc], POLICY, date(2027, 1, 1))]


class AuditTests(unittest.TestCase):
    def test_clean_account(self):
        self.assertEqual(run("active", account()), [])

    def test_leaver(self):
        self.assertIn("Leaver still has an enabled account", run("terminated", account()))

    def test_admin_without_mfa(self):
        issues = run("active", account(groups="IT-Users;Admins", mfa="false"))
        self.assertIn("Privileged account without MFA", issues)


if __name__ == "__main__":
    unittest.main()
