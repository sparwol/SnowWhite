# SnowWhite

A single-file, menu-driven Python web scanner for pre-engagement reconnaissance and a handful of
common, easily-automatable web checks. It is not a comprehensive vulnerability scanner — see
Scope and limitations below before relying on its output for a client-facing finding.

## Requirements

```bash
pip install requests beautifulsoup4 validators textblob
```

## Run

```bash
python3 snowwhite.py <url> <port>
```

You'll get an interactive menu (`[s]`, `[i]`, `[x]`, `[p]`, `[v]`, `[f]`, `[q]`). `<port>` is
accepted and stored but not currently used by any check — scans run against `<url>` as given, so
include the port in the URL itself (e.g. `https://target.example:8443/`) if it isn't the default
for the scheme.

## What each menu option actually does

| Option | Name | What it checks |
|---|---|---|
| `s` | Scraper | Fetches the page and: lists `<input name="password">` fields, lists HTML comments, and counts occurrences of each line in `plaintext.txt` (default usernames/creds like `admin`, `root`, `P@ssw0rd`) against the page's visible text — a crude check for leaked default-credential strings or exposed internal hostnames in page content |
| `i` | SQL Injection | Appends `"` and `'` to the URL and checks the response for a short list of DB-error strings (MySQL/MSSQL-style syntax errors); separately, finds every `<form>` on the page and resubmits each field with a `"`/`'` payload, checking the same error strings |
| `x` | XSS | Finds every `<form>` on the page, submits `<script>alert('This is a test.')</script>` into text/search fields, and checks whether that literal string is reflected unescaped in the response |
| `p` | PHP | Counts literal occurrences of the strings `php?include=` and `php?redir=` in the page text — a heuristic for LFI/open-redirect-style parameter names, not an active test |
| `v` | Verb Tampering | Sends `GET/POST/PUT/DELETE/OPTIONS/TRACE/CONNECT/PATCH` to the URL and prints the status code for each |
| `f` | Form Field Fuzzer | Finds every `<form>`, submits the literal string `FUZZ` into each input one at a time, and prints the resulting status code (no response-diffing or anomaly detection — you read the output yourself) |

Each option can optionally save its raw output to `<host>_<letter>.txt` in the working directory.

## Scope and limitations

- **Unauthenticated, single-page checks.** Nothing here crawls a site, follows links, or handles
  a login flow — point it at one URL at a time.
- **Error-based detection only.** SQLi detection relies entirely on matching known DB error
  strings in the HTTP response; blind/time-based/out-of-band SQLi, and any WAF that returns a
  generic error page, will read as "not vulnerable" when it may not be.
- **Reflection-only XSS.** It only tests whether its one fixed payload string comes back
  unescaped; it does not test stored XSS, DOM XSS, or any payload variation (no encoding bypass,
  no event-handler/attribute-based payloads).
- **The PHP check is a keyword count, not a test.** Finding `php?include=` in page text does not
  confirm an LFI, and its absence does not rule one out.
- **No rate limiting or stealth.** Verb-tampering and fuzzer checks fire requests back-to-back
  with no delay; be mindful of this against production or WAF-fronted targets.
- **No auth, no cookies/session handling, no proxy support** (e.g. routing through Burp) is
  built in today.

Treat SnowWhite as a quick triage pass during pre-engagement recon — useful for a fast first look
at a target — not as a substitute for manual testing or a dedicated scanner (Burp, sqlmap,
nuclei) for anything you intend to report as a confirmed finding.

## License

No license file is currently included; treat as all-rights-reserved until one is added.
