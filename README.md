# Secure Incident Portal

## Overview
Secure Incident Portal is a web portal for employees to report any security incidents. Employees use this portal to report any incidents and analysts to review the reported incidents, investigate and resolve them. Sensitive data like reported incidents is protected and can only be accessed based on roles like analysts and admin. Employees are restricted to their own data and cannot view other reported incidents.

## Features

CRUD on incidents are split between roles (separation of duties):

| Role | Can do | Cannot do |
|------|--------|-----------|
| Employee | Create incidents: view and edit only their own incidents while open | View other people's incidents, change status or severity, delete |
| Analyst | View all incidents, change status and severity, add notes | Create or edit incident content, delete, manage users |
| Admin | View all incidents and delete incidents without notes, manage Employee and Analyst accounts (deactivation only), read the audit log | Triage, add notes, create incidents or assign the Admin role |

All roles: login and logout, public home page with no database data and audit log of every change and every denied access.

Notes are append only there is no edit or delete path for them.

## Security objectives

| ID | Requirement | Main controls | STRIDE |
|----|-------------|---------------|--------|
| SR1 | Only authenticated, active users reach the portal and sessions are protected | Login required by default, one generic login error, inactive users refused, open redirect blocked, session key changed at login, POST only logout, 8 hour sessions and Secure cookies in production | S, I |
| SR2 | Users do only what their single role allows | Django Groups as role labels, `get_role` denies by default, allow lists in views, restricted user admin, one role admin form | E, T |
| SR3 | Users cannot read or change other users' data (IDOR) | Ownership is checked in the database query, 404 for other users' ids, 403 only where user may already see the incident | I, E |
| SR4 | Untrusted input cannot change data, run script or forge requests | ORM parameterised queries, form field allow lists, server side validation, template auto escaping, CSRF tokens | T, I |
| SR5 | Every change and denied access is recorded and system is configured and maintained securely | Audit log is written in the same transaction as the change, secrets in `.env`, DEBUG off by default, production settings block, Bandit, pip-audit, `check --deploy` | R, I |

## Project structure

```
secure-incident-portal/
  manage.py
  requirements.txt
  .env.example            template for local settings
  incident_portal/        project package
    settings.py
    urls.py               admin, login, logout, include of incidents.urls
  incidents/              the application
    models.py             Incident, Note, AuditLog
    views.py              views, visibility and permission helpers
    forms.py              IncidentForm, IncidentTriageForm, NoteForm
    urls.py
    roles.py              role names and get_role
    audit.py              log_event helper and action constants
    admin.py              restricted user admin and one-role form
    tests.py              automated tests
    templates/incidents/  base, home, login, list, detail, form, confirm-delete
    management/commands/setup_roles.py   creates the groups and their permissions
    migrations/
```

## Setup

Tested on Windows (Git Bash)

1. Clone the repository and enter it:
   ```
   git clone https://github.com/abhishek-uppin/secure-incident-portal.git
   cd secure-incident-portal
   ```
2. Create and activate a virtual environment:
   ```
   python -m venv venv
   source venv/Scripts/activate
   ```
   On Windows cmd use `venv\Scripts\activate`; on Linux or macOS use `source venv/bin/activate`.
3. Install the dependencies:
   ```
   python -m pip install -r requirements.txt
   ```
4. Create your local settings file from the template:
   ```
   cp .env.example .env
   ```
5. Generate secret key and add it in `.env` as `DJANGO_SECRET_KEY`:
   ```
   python -c "from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())"
   ```
6. In `.env` set `DJANGO_DEBUG=True` for local development only. It is set to False by default (fail safe). With DEBUG off the app enforces HTTPS and Secure cookies: the development server cannot log in using plain HTTP and every test request is redirected (status 301) so the test will fail. This behaviour is intended for production.
7. Create database tables:
   ```
   python manage.py migrate
   ```
8. Create three roles and permissions:
   ```
   python manage.py setup_roles
   ```
9. Create maintenance superuser:
   ```
   python manage.py createsuperuser
   ```
10. Start the server:
    ```
    python manage.py runserver
    ```
    Open http://localhost:8000/

## Usage

Accounts are created only by administrator. There is no public registration.

1. Sign in at http://localhost:8000/admin/ as the superuser.
2. Add user for the Admin role: create the user then on the change page tick "Staff status" and select the group `Admin`. Do not tick "Superuser".
3. Sign out and then Sign in at http://localhost:8000/admin/ as that Admin user and add Employee and Analyst accounts. Django creates a user in two steps (add, then change) and on the second step choose exactly one group. Each user must have exactly one role.
4. Sign in at http://localhost:8000/login/ as an Employee to create an incident, as an Analyst to triage it and add notes and as the Admin to review or delete incidents.

The superuser is a maintenance account for `/admin/` only. It has no portal role so portal pages show "Your account has no role yet" for it by design (least privilege).

## Security improvements

- Role checks are made on the server for each view. Allow lists are used and if role is missing or not a specific role then it gets no access.
- Ownership is checked in the query so another employee's incident returns 404 and same as a nonexistent id.
- Forms list their allowed fields like reporter, author, status on create and timestamps are set by server. Forged values in a POST are ignored.
- Deleting is a two step POST process with confirmation page and GET requests do not modify the data. Incidents with notes cannot be deleted as they are evidence.
- The audit log row and the change it records are written in one database transaction so there is no change without a record.
- Settings: `SECRET_KEY` read from the environment, DEBUG is set to default which is off, `TIME_ZONE = Europe/Dublin`, 8-hour session lifetime and production block (HTTPS redirect, Secure cookies, HSTS) is enabled only when DEBUG is off.
- `python manage.py check --deploy` (with `DJANGO_DEBUG=False`) reports three accepted items: `mail.E001`, `security.W005` and `security.W021`.

## Testing

Run from the project root with the virtual environment active.

| What | Command | Expected |
|------|---------|----------|
| Automated tests (functional and security) | `python manage.py test incidents` | `Ran 88 tests ... OK` |
| SAST (Bandit) | `bandit -r . -x ./venv,./.git -f txt -o bandit_report.txt` | No issues identified |
| Dependency advisories | `pip-audit -r requirements.txt` | No known vulnerabilities found |
| Django system check | `python manage.py check` | No issues |
| Deployment check | `DJANGO_DEBUG=False python manage.py check --deploy` | Only the three accepted items above |
| Style | `pycodestyle incidents incident_portal --exclude=migrations --max-line-length=120` | No output |

The development tools (bandit, pip-audit, pycodestyle) are not in `requirements.txt`. Install them with `pip install bandit pip-audit pycodestyle`.

The automated tests include visibility and ownership (IDOR), create and edit and triage rules, notes and delete rules, audit logging including no logging of message text, role resolution (`get_role`), one role admin form, login and logout behaviour and the `setup_roles` command. CSRF is tested with a client that enforces CSRF checks.

To check that tests can actually fail each protection was temporarily removed and the suite re run that is 14 checks on the incident views and audit log and checks on `get_role`, the one role form, login and `setup_roles`. Bandit cannot find logic flaws such as missing role check which is why the tests cover those.

## Known limitations and future work

- No brute-force lockout and no two-factor authentication.
- The audit log can be modified by anyone with database access and real systems send logs to write once storage. Reads of incidents are not logged, login, logout and failed login events are not yet audited.
- Race condition between an employee edit and an analyst closing the same incident is not prevented.
- Administrator can reset Employee and Analyst passwords.
- SQLite is for development and for production use server database such as PostgreSQL and a database level constraint for status values.
- No automated tests yet for the customised user admin rules.

## References

- Django 6.1 documentation: https://docs.djangoproject.com/en/6.1/ (authentication, sessions, CSRF, deployment checklist, testing)
- Django official tutorial: https://docs.djangoproject.com/en/6.1/intro/tutorial01/
- Schafer, C. "Python Django Tutorial: Full-Featured Web App" (YouTube playlist), https://www.youtube.com/playlist?list=PL-osiE80TeTtoQCKZ03TU5fNfx2UY6U4p
- OWASP Top 10: https://owasp.org/Top10/2025/
- OWASP Application Security Verification Standard (ASVS): https://owasp.org/projects/asvs
- Bandit: https://bandit.readthedocs.io/
- pip-audit: https://github.com/pypa/pip-audit
- Net Ninja, "Testing in Django" (YouTube playlist), https://www.youtube.com/playlist?list=PL4cUxeGkcC9ic9O6xDW2d1qMp3rMOb0Nu

## Author

Abhishek Uppin
