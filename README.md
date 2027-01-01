# Quantum check

Find out which of your keys and connections are ready for post-quantum cryptography, and which to replace first.

Give it a list of domains, GitHub or GitLab usernames, or some public keys. It tests them, rates what it finds, explains
what to do, and turns the results into a PDF report. It runs in one container on your own machine.

![A report for cloudflare.com](docs/screenshot.png)

> **Only scan systems you own or are authorised to test.** Quantum check opens real connections to every host you enter.

## Quick start

You need [Docker](https://docs.docker.com/get-docker/) with Compose.

```sh
git clone https://github.com/billyaustin84/quantum-check.git
cd quantum-check
docker compose up -d --build
```

Open <http://localhost:8080>. To use another port, run `PORT=9000 docker compose up -d`.

| To | Run |
|---|---|
| Stop it, keeping your history | `docker compose down` |
| Update it | `git pull && docker compose up -d --build` |
| See the logs | `docker compose logs -f` |
| Remove it **and erase your history** | `docker compose down -v` |

## What it checks

| Tab | What you enter | What is checked |
|---|---|---|
| Domain | `example.com` | HTTPS key exchange and the whole certificate chain (also for `www.`), mail servers, DKIM keys, SSH on port 22, DNSSEC keys |
| Domain | `mail.example.com:993` | TLS key exchange and certificate chain on that port. The port must speak TLS from the start, not STARTTLS |
| Git account | GitHub or GitLab.com username | Published SSH login keys and GPG keys, plus SSH signing keys on GitHub |
| Paste keys | Public keys | `authorized_keys`, `known_hosts`, `*.pub` files, PEM certificates and public keys, and PGP public keys |
| This browser | Nothing | The key exchange your browser negotiates with www.cloudflare.com |

Separate several domains or usernames with commas, spaces or new lines, up to 50 at a time. They become one combined
report. Press Enter to run the check, or Shift+Enter for a new line.

TLS results come from real handshakes made with OpenSSL 3.5, one for each post-quantum group, and not from guessing by
server version.

## Understanding the results

Each report answers two questions:

- **Can recorded data be decrypted later?** This is about key exchange, and GPG keys used for encryption. Traffic
  captured today can be stored until the encryption breaks, so fix these first.
- **Can someone be impersonated?** This is about certificates, host keys and signatures. They only fail once an attack is
  practical, but they take longer to replace.

| Rating | Meaning |
|---|---|
| **Ready** | Post-quantum: ML-KEM key exchange (or `sntrup761` for SSH), or ML-DSA / SLH-DSA signatures |
| **Stopgap** | RSA-2048 or longer, P-384 or P-521. Acceptable for now |
| **Act now** | No post-quantum key exchange, any elliptic curve other than P-384 or P-521 (such as P-256, X25519, Ed25519 or Ed448), RSA under 2048 bits, DSA or ElGamal. Also mail servers that don't offer encryption, and certificates that aren't trusted |
| **Not rated** | Nothing to assess, for example when DNSSEC isn't enabled or a key is revoked or expired |
| **Not tested** | Something couldn't be checked or recognised, so the report may be incomplete |

### Why are Ed25519 and P-256 marked "Act now"?

In December 2026 the NSA advised an immediate move to post-quantum cryptography. It listed elliptic curves other than
P-384 and P-521 among the algorithms to find. Chrome and OpenSSH then moved away from P-256 or Ed25519, and Let's
Encrypt recommended 384-bit keys for ECDSA certificates. No attack has been published, and the official line is that
there is no immediate, widespread threat.

Two dates to know:

- **15 March 2027:** Chrome intends to stop trusting public certificate chains that contain a P-256 CA key.
- **2030 and 2035:** NIST deprecates RSA and all elliptic curves after 2030, and disallows them after 2035.

### Why isn't my website fully "Ready"?

Public post-quantum certificates weren't available when this was written. Let's Encrypt was aiming for early February
2027. Until then, post-quantum key exchange with a P-384 or RSA-3072 certificate is the best a public website can do.

### Common fixes

| Problem | Fix |
|---|---|
| Website has no post-quantum key exchange | Enable TLS 1.3 and `X25519MLKEM768`. With nginx and OpenSSL 3.5+: `ssl_ecdh_curve X25519MLKEM768:secp384r1:X25519;` |
| P-256 certificate | Reissue with a P-384 or RSA-3072 key, from a chain without P-256 CAs |
| Mail server doesn't offer encryption | Enable STARTTLS, then `X25519MLKEM768`. Confirm from another network first, because some strip STARTTLS |
| SSH server | OpenSSH 10.6+, then add a host key with `ssh-keygen -t mldsa44-ed25519` |
| GitHub SSH key | `ssh-keygen -t ecdsa -b 384`. GitHub didn't accept post-quantum keys as of mid-December 2026 |
| GitLab.com SSH key | `ssh-keygen -t mldsa44-ed25519`, using OpenSSH 10.6+ |

## History and PDF reports

Completed checks are saved in a SQLite file in the `history` Docker volume, except for "This browser". Use the History tab
to reopen, delete or download them as PDFs. Checks that fail completely aren't saved.

To back up the history:

```sh
docker compose cp quantum-check:/data/history.db ./history-backup.db
```

## Settings

Set these in your shell, or in a `.env` file next to `compose.yaml`:

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8080` | Port on your machine |
| `GITHUB_TOKEN` | none | Raises GitHub's limit of 60 requests an hour. Each account check uses three. The token needs no permissions |
| `ALLOW_PRIVATE` | off | Set to `1` to scan private and internal addresses |
| `DNS_SERVERS` | `1.1.1.1,8.8.8.8` | DNS servers to use, as IP addresses. Set your own to look up internal names |

## Privacy and security

- There is no login, so it only listens on `127.0.0.1`. Don't expose it to a network as it is.
- There is no telemetry. It contacts the hosts you scan, your DNS servers, and GitHub, GitLab.com or Cloudflare when you
  use those checks.
- Pasted keys stay on your machine. Only names, comments, host names from `known_hosts`, fingerprints, types and
  ratings are saved. `authorized_keys` options are never shown or saved. Private keys are refused before they leave the
  browser.
- Private addresses are blocked by default, and other websites can't drive the scanner through your browser.
- The container runs as an unprivileged user with a read-only filesystem and no capabilities.

## Limits

This is a quick outside view, not a full audit.

- Subdomains other than `www.` aren't discovered. List the ones you care about.
- Certificate chains are built with Debian's trust store, so Chrome may pick a different chain.
- If a server has both RSA and ECDSA certificates, only the one it gives this client is checked.
- Only the three highest-priority mail servers and common DKIM selector names are checked.
- SSH host keys are rated by type. The size of RSA host keys isn't measured.
- Up to 200 PEM blocks, 2,000 PGP keys and 2,000 SSH keys can be pasted at once, in up to 2 MB of text. The report says
  if any were left out.
- HTTP/3 isn't tested separately.

## Troubleshooting

- **Mail servers could not be tested:** many home and cloud networks block outbound port 25. Try another network.
- **GitHub's hourly request limit is used up:** wait an hour, or set `GITHUB_TOKEN`.
- **Could not check DNSSEC or DKIM keys:** your network may block direct DNS. Set `DNS_SERVERS` to a resolver you can reach. Docker
  Desktop's built-in one mishandles DNSSEC lookups.
- **Port is already allocated:** choose another with `PORT`.
- **"Unexpected Host header":** open the app as `localhost` or `127.0.0.1`.

## Development

```
app/keys.py       recognises and rates public keys
app/checks.py     TLS, mail, DKIM, SSH and DNSSEC checks
app/accounts.py   GitHub, GitLab.com and pasted keys
app/pdf.py        PDF report
app/store.py      SQLite history
app/main.py       web server and API
app/static/       the page itself: plain HTML, CSS and JavaScript, no build step
```

Rebuild and run the tests, which don't need network access:

```sh
docker compose up -d --build
docker compose exec quantum-check python -m unittest
```

Dependencies are pinned by hash. To change one, edit `requirements.in` and regenerate `requirements.txt`:

```sh
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/w" -w /w python:3.15-slim-trixie sh -c \
  "pip install -q pip-tools && python -m piptools compile --generate-hashes --strip-extras requirements.in"
```

`main` is protected, so changes go through a pull request, with signed commits and passing tests. To report a security
problem, see [SECURITY.md](SECURITY.md).

The advice here was written on **1 January 2027** and will date quickly. When guidance changes, update the ratings in
`app/keys.py`, and the advice text in `app/checks.py`, `app/accounts.py`, `app/pdf.py` and `app/static/index.html`.

## Sources

- [What to make of the NSA advisory](https://words.filippo.io/nsa-advisory/), Filippo Valsorda
- [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
- [Let's Encrypt algorithm plans](https://letsencrypt.org/2026/12/03/crypto-algorithms)
- [OpenSSH release notes](https://www.openssh.org/releasenotes.html), 10.6 and 10.7
- [GitLab.com post-quantum SSH](https://about.gitlab.com/blog/gitlabcom-now-supports-post-quantum-ssh/)
- [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547)
- [UK NCSC migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)

## License

[MIT](LICENSE) © [billyaustin84](https://github.com/billyaustin84)
