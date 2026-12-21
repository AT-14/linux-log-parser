# Linux Security Log Parser

A lightweight Bash command-line utility for offline SOC triage of traditional Linux OpenSSH authentication logs and common/combined-style web access logs. It extracts failed SSH attempts, ranks source IP addresses, identifies suspicious authentication sequences, and summarizes web request activity. Results can be displayed in the terminal or exported as JSON or CSV.

## Features

- Recognizes supported log content rather than relying on filename extensions; rejects unsupported and mixed-format inputs.
- Extracts failed SSH password events and their usernames and source IPs, including IPv6; aggregates failures by distinct source IP.
- Correlates repeated failed password/public-key attempts with subsequent accepted password/public-key authentication.
- Counts web requests, unique client IPs, and requested paths, including query strings; ranks paths by frequency.
- Validates input and output paths, prevents overwriting the source log, and uses temporary files and atomic replacement for exports.
- Includes reproducible automated functional, robustness, and regression tests.

## Requirements

GNU/Linux with Bash 4+ (tested on Bash 5.2), GNU coreutils (`date`, `sort`, `uniq`, `wc`, `tr`, `dirname`, `mktemp`, `mv`, `rm`), and timezone data if using named timezones. The test suite requires Python 3.8+ and uses only the standard library. The parser itself runs in Bash.

## Usage

From the repository root:

```bash
bash scripts/log_parser.sh examples/ssh.log
bash scripts/log_parser.sh examples/web.log
bash scripts/log_parser.sh --help
```

To export results, provide both options and an existing writable destination directory. Export mode suppresses the terminal report; check the exit status and output file. An existing writable regular output file may be replaced.

```bash
mkdir -p output
bash scripts/log_parser.sh examples/ssh.log --format json --output output/auth.json
bash scripts/log_parser.sh examples/web.log --format csv --output output/web.csv
```

Traditional SSH syslog timestamps omit the year and timezone. Set the starting year and source timezone explicitly when known:

```bash
LOG_YEAR=2025 LOG_TZ=UTC bash scripts/log_parser.sh /path/to/auth.log
```

Defaults are the current year and UTC. Use the source system's actual timezone, not necessarily the analyst's timezone. A December-to-January transition advances the inferred year by one. Exit code `0` indicates successful processing, `1` indicates input, dependency, or processing/export errors, and `2` indicates invalid command-line arguments. Error diagnostics go to standard error.

## Supported log formats

**SSH:** traditional syslog-style records containing a month, day, time, host, `sshd[PID]`, and a recognized authentication message. Example (synthetic):

```text
Dec 18 10:00:00 server sshd[1234]: Failed password for admin from 192.0.2.10 port 50000 ssh2
```

**Web:** common/combined-style access records with client IP, timestamp, request method/path/protocol, status and byte count. Recognized methods: GET, POST, HEAD, PUT, DELETE, OPTIONS, PATCH. Example (synthetic):

```text
192.0.2.10 - - [18/Dec/2026:10:00:00 +0000] "GET /login HTTP/1.1" 200 123 "-" "Mozilla/5.0"
```

## Detection logic and analyst interpretation

The SSH correlation groups events by the same username and source IP, sorts them by inferred epoch time (retaining source order for identical timestamps), and evaluates each accepted authentication independently. It flags a sequence when at least **five failures** occur before that success within an inclusive **300-second** window. The reported duration is the elapsed time from the earliest qualifying failure to the success. Overlapping windows may reuse earlier failures.

This is a triage heuristic, not a confirmed compromise verdict. Legitimate password mistakes followed by success, shared network addresses, and expected key-based authentication can produce similar patterns. Investigate account ownership, source reputation and network context, authorized access, session activity, and endpoint evidence before escalating. High web request frequency alone does not establish malicious activity.

## Example results

| Input | JSON report | CSV report |
|---|---|---|
| [SSH](examples/ssh.log) | [ssh_result.json](examples/ssh_result.json) | [ssh_result.csv](examples/ssh_result.csv) |
| [Web](examples/web.log) | [web_result.json](examples/web_result.json) | [web_result.csv](examples/web_result.csv) |

The reports were generated with `LOG_YEAR=2026` and `LOG_TZ=UTC`.

| Sample | Expected results |
|---|---|
| [SSH](examples/ssh.log) | 38 failed passwords from 6 IPs, 7 flagged sequences |
| [Web](examples/web.log) | 22 requests from 4 clients, 8 distinct request paths, 10 requests to `/login` |

The SSH sample starts in December 2026 (UTC) and crosses into January 2027. It includes overlapping windows, so seven flagged sequences do not imply seven incidents. The web sample combines four local Nginx requests with synthetic records. Both samples deliberately include malformed lines.

CSV uses the six-column schema `section,key,secondary,metric_1,metric_2,timestamp`:

| Section | Key | Secondary | Metric 1 | Metric 2 | Timestamp |
|---|---|---|---|---|---|
| summary | Metric name | — | Count | — | — |
| ssh_failed_by_ip | Source IP | — | Password failures | — | — |
| suspicious_sequence | Source IP | Username | Qualifying failures | Duration (seconds) | Original success timestamp |
| web_url | Requested path | — | Requests | — | — |

CSV summary names are `total_failed_logins`, `total_requests`, and `unique_client_ips`, as applicable. JSON SSH failure totals count password failures only; the correlation also recognizes public-key failures, so its counts may differ. JSON arrays are not guaranteed to be ordered by failure frequency. Terminal IP and URL rankings are sorted by count.

## Testing and evidence

Run the full suite as a non-root user so the file permission checks are meaningful.

```bash
python3 tests/test_parser.py
```

The suite checks terminal output, JSON, CSV, command-line errors and file safety. It uses temporary copies of the two samples for isolated edge cases. See [validation notes](docs/validation.md) and [test results](docs/test-results.txt).

## Known limitations

- Supports specific traditional log formats, not arbitrary Linux journal exports, ISO-formatted SSH records, custom access formats, or compressed files.
- Timestamp reconstruction requires a correct starting year and timezone and roughly chronological records across December/January. Arbitrarily reordered records, missing rollover months, and ambiguous daylight-saving times can yield incorrect chronology. Equal-time order is inferred from file order.
- Analyzes matching records, not all authentication telemetry. Failed-password totals exclude other methods, PAM summaries and compressed/repeated-message records. Malformed records may be skipped without a count; pattern matching is not strict validation of every IP address or log field.
- Intended for single-source logs: SSH correlation does not include destination host in its grouping key. Avoid merging multiple hosts into one input.
- Detects failures followed by success, not all brute-force or password-spraying behavior; no success means no sequence alert. No dedicated unique-username summary is exported; usernames are available in matching terminal rows and flagged sequences.
- Processes files multiple times and retains events in memory; not benchmarked for large files or continuous production ingestion. Input should be a stable snapshot, not an actively changing log.
- Output can contain usernames, IPs and sensitive URLs. Use authorized logs, protect reports, and sanitize data before sharing. CSV export includes a basic spreadsheet formula-prefix safeguard, not comprehensive spreadsheet security.

## Repository layout

```text
scripts/log_parser.sh       Parser implementation
tests/test_parser.py        Unified regression suite
examples/ssh.log            Synthetic SSH events
examples/web.log            Local Nginx and synthetic web requests
examples/ssh_result.{json,csv}  SSH reports
examples/web_result.{json,csv}  Web reports
docs/validation.md          Validation scope, results, and reproduction steps
docs/test-results.txt       Captured regression summaries
README.md                  Usage, detection logic, and limitations
```

This is a learning-oriented SOC automation project, not a production SIEM or a substitute for analyst investigation.
