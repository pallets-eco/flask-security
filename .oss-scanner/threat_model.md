
# Threat model

## What this project does and where untrusted input enters
- Flask-Security is part of the Flask ecosystem, and provides applications with
 account management, authentication endpoints, and decorators applications can use to protect their endpoints.
- Flask-Security is part of the pallets-eco umbrella and is guided by the Pallets Project's [Security Policy](https://palletsprojects.com/security)
- It is assumed that HTTP requests are valid (in that they have been processes via Werkzeug and Flask) and in particular the Host header has been validated.
- Flask-Security accepts either form or JSON input. Flask-Security (in conjunction with WTForms) is responsible for all data input validation.

## Components that matter most / least
- Flask-Security consists of mostly optional features - all of those optional features are important to exercise.
- The 'freshness' feature - which requires a 'fresh' authentication for critical account changing endpoints (and for application use) is important - especially considering the many ways to authenticate, the remember_token cookie, etc.
- Flask-Security's features try to satisfy OWASP's best practices - gaps should not be considered security flaws but should be reported as documentation gaps.
- There are many configuration options, and applications are free to use them to either increase or decrease their security profile. Flask-Security does not attempt or advise applications on their choices.
- Flask-Security requires a database - the application is responsible for DB setup and configuration. The standard tests use SQLite - substantive differences between SQLite and production systems such as Postgres and Mysql that might alter account consistency should be considered.

## How to exercise it
- The unit tests exercise all the different options and is a good start.

## How you rate severity
- High - Any set of requests that produce an inconsistent DB entry.
- High - Lack of identity binding for multi-step requests - such as WebAuthn, OAuth, MFA setup.
- Configurations that an application sets that invites vulnerabilities should not be considered vulnerabilities in Flask-Security - for example - an application can turn off CSRF.

## Check the documentation first

Documented behaviour is not a vulnerability. Before reporting, read the docs
for the API/feature involved and look for security considerations or disclaimers. If
the docs explicitly disclaim the behaviour, it is not a vulnerability. Do not
report it.

## Anything to leave alone
- /examples and /tests
- Input that causes an exception and a 500 server routine are considered bugs unless they cause corruption in the DB/account.

## Examples of Non-Vulnerabilities

### Concurrent access with one-time tokens
- Various Flask-Security endpoints provide a one-time (timed) token out-of-band (usually via email) that is used to complete an account operation (e.g. forgot/reset password). If an attacker gets access to the token AND races with the victim - they both could get a 200 response - but the second request would win. This is NOT considered a vulnerability - the fact that an attacker gained access to the token in the first place is the vulnerability.
