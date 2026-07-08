# CodeAlpha_SecureCodingReview

**CodeAlpha Cyber Security Internship — Task 3: Secure Coding Review**

## Contents

- **`vulnerable_app/app.py`** — the audited application, a small Flask notes/login
  app containing intentional, realistic vulnerabilities.
- **`SECURITY_REVIEW.md`** — the full audit report: 9 findings, severity ratings,
  OWASP mapping, and remediation for each.
- **`fixed_app/`** — the remediated version of the app with every finding fixed,
  plus Jinja2 templates that autoescape user content.

## How the review was done

1. Manual line-by-line review of data flow (user input → database / HTML / files).
2. Static analysis with **Bandit** (`bandit -r vulnerable_app/app.py`) to cross-check
   manual findings.
3. Each issue rated by severity and mapped to an OWASP Top 10 (2021) category.
4. Fixes implemented and verified in `fixed_app/`.

## Quick start (fixed version)

```bash
cd fixed_app
pip install flask werkzeug
export FLASK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python app.py
```

## Key vulnerability classes covered

- SQL Injection (login + notes insert)
- Stored XSS
- Weak/unsalted password hashing
- Hardcoded secret key
- Path traversal
- Debug mode / insecure configuration
- Information disclosure via verbose errors

See `SECURITY_REVIEW.md` for full details, code snippets, and fixes.

## Disclaimer

`vulnerable_app/app.py` is intentionally insecure and exists only for this
educational audit. Do not deploy it.
