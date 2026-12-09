# Security Policy

## Supported Versions

Only the latest code on the `main` branch receives security fixes.

## Reporting a Vulnerability

**Please do not report security vulnerabilities in public issues, pull requests or discussions.**

Report them privately through GitHub instead:

1. Go to the [Security tab](https://github.com/Kuldeeep18/Smart-Link-Intelligence/security) of this repository.
2. Click **Report a vulnerability**.
3. Describe the issue, the affected files or endpoints, and the steps to reproduce it.

You should get a first response within 5 days. Once the issue is confirmed, we will work on a fix and credit you in the release notes unless you prefer to stay anonymous.

## Secrets

Never commit API keys, passwords or a `.env` file. Copy `.env.example` to `.env` and keep your own values there; `.env` is already in `.gitignore`. Secret scanning and push protection are enabled on this repository.

## Already-public security issues

Security hardening work that is already public is tracked with the [`security`](https://github.com/Kuldeeep18/Smart-Link-Intelligence/labels/security) label and is open to WOCS contributors.
