# ioc-extractor

A small command-line tool that extracts **Indicators of Compromise (IOCs)** from logs, emails and threat reports.

When investigating a phishing email or a suspicious log, the first step is usually to pull out every URL, IP, domain and file hash so they can be checked against threat intelligence sources (VirusTotal, AbuseIPDB, MISP...). Doing that by hand is slow and error-prone. This tool does it in one command.

## Features

- Extracts **URLs, IPv4 addresses, domains, email addresses, MD5, SHA1 and SHA256 hashes**
- Understands **defanged** indicators used in threat reports (`hxxp://`, `[.]`, `[at]`...)
- Validates IP addresses (ignores things like `999.300.1.1`)
- `--public-only` to skip private/reserved IPs (`192.168.x.x`, `10.x.x.x`...)
- Filters out file names that look like domains (`invoice.pdf`, `setup.exe`)
- Output as **text, JSON or CSV**
- `--defang` output, safe to paste into reports or chats
- No external dependencies, only the Python standard library

## Usage

```bash
# Analyse a file
python3 ioc_extractor.py samples/phishing_email.txt

# JSON output (useful for scripts and SIEMs)
python3 ioc_extractor.py samples/phishing_email.txt --format json

# Read from stdin, only public IPs, CSV output
cat /var/log/auth.log | python3 ioc_extractor.py --public-only --format csv

# Safe-to-share output
python3 ioc_extractor.py samples/phishing_email.txt --defang
```

### Example

Input: [`samples/phishing_email.txt`](samples/phishing_email.txt), a fictional phishing email.

```
[URL] (1)
  https://login-micros0ft-help.com/verify?id=88213
[IPV4] (3)
  192.168.1.20
  198.51.100.23
  203.0.113.45
[DOMAIN] (5)
  example.org
  login-micros0ft-help.com
  mail.micros0ft-help.com
  micros0ft-help.com
  mx.example.org
[EMAIL] (2)
  support@micros0ft-help.com
  victim@example.org
[MD5] (1)
  44d88612fea8a8f36de82e1278abb02f
[SHA256] (1)
  275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
```

> The sample uses reserved documentation IP ranges and the harmless EICAR test hashes. No real malicious infrastructure is included.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## How it works

1. **Refang:** defanged notation is converted back (`hxxp` → `http`, `[.]` → `.`).
2. **Match:** a regular expression for each IOC type scans the text.
3. **Validate and filter:** IPs are validated with Python's `ipaddress` module, file extensions are discarded from domains, and duplicates are removed.
4. **Output:** results are grouped by type and printed in the chosen format.

## Roadmap

- [ ] IPv6 support
- [ ] Enrich results with the VirusTotal / AbuseIPDB APIs
- [ ] Parse `.eml` files directly (headers + attachments)
- [ ] Export to STIX / MISP format

## License

MIT
