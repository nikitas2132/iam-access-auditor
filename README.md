# IAM Access Auditor

A small Python tool that compares user accounts with HR records and an access policy, and reports access risks. All data is synthetic.

## Checks
| Check | IAM concept |
|---|---|
| Leaver with an enabled account, joiner without one | Joiner-Mover-Leaver lifecycle |
| Groups outside or missing from the department role | RBAC, least privilege |
| Conflicting permissions | Segregation of Duties |
| Admin without MFA | Privileged access |
| Service account without an active owner | Non-human identities |
| Orphan and stale accounts | Access review |

## Run
Requires Python 3.8+, no external packages.

    python iam_audit.py --today 2027-01-01
    python -m unittest

## Limitations and next steps
- Reads CSV files; a next step is reading from Microsoft Entra ID through Microsoft Graph.
- Reports only; it does not change any account.
