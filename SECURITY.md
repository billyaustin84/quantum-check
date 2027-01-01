# Security policy

## Reporting a vulnerability

Please report it privately through
[GitHub's security advisory form](https://github.com/billyaustin84/quantum-check/security/advisories/new),
not in a public issue. Include the steps to reproduce it and what an attacker could do.

Only the latest version on `main` is supported.

## What counts

Quantum check is designed to run on your own machine, listening only on `127.0.0.1`, with no login. Examples of things
worth reporting:

- Another website driving the scanner, or reading its results, through your browser
- Reaching private addresses while `ALLOW_PRIVATE` is off
- A scanned server, certificate or key running code, or injecting content into the page or PDF
- Pasted private keys being sent or saved

Problems that need the app to be exposed to a network are out of scope, because that setup isn't supported.

Wrong or outdated ratings aren't vulnerabilities. Please open a normal issue for those.
