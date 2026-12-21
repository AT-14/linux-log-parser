# Validation

Run `bash -n scripts/log_parser.sh` and `python3 tests/test_parser.py` from the repository root as a regular Linux user. The [recorded run](test-results.txt) lists test methods. Several methods check multiple inputs.

## SSH sample

The suite sets `LOG_YEAR=2026` and `LOG_TZ=UTC`. The expected 38 password failures include repeated records, invalid users, IPv6 and a literal wildcard username. Public-key failures count toward correlation only.

| Account | Expected sequences | Reason |
|---|---:|---|
| admin | 3 | Five recent failures precede successes at 60, 70 and 300 seconds. An older failure is excluded. At 301 seconds only four remain. |
| test-user | 0 | Four failures, despite sharing an IP with admin. |
| deploy_bot | 1 | An IPv6 public-key success appears before its earlier password failures in file order. |
| root, guest | 0 | The first success is too early. Later successes have a different user or IP. |
| early, late | 0, 1 | The fifth failure shares a timestamp with success. File order determines whether it counts. |
| ops | 1 | Five public-key failures precede a password success. |
| backup | 1 | Five December failures precede a January success by at most 60 seconds. |
| visitor, glob-* | 0 | No matching success. |

## Web sample

The first four rows are from a loopback Nginx lab. The suite checks those rows independently and then the complete sample. Synthetic rows cover all seven supported HTTP methods, IPv4 and IPv6, common and combined formats, HTTP errors, a missing byte count, query strings, and a comma in a URL. Two unrelated or incomplete lines are ignored.

Expected paths are `/login` (10), `/item` (4), `/index.html` (2), `/search?q=a` (2), and one each for `/`, `/missing`, `/search?q=b` and `/tags?a=1,2`.

## Additional checks

The suite creates temporary inputs for empty, unreadable, mixed, unsupported and truncated files, missing final newlines and isolated correlation boundaries. It checks exit codes, error routing, missing dependencies, paths containing spaces, and protection against overwriting input through direct paths, symbolic links or hard links. Terminal rankings must be numeric and descending. Ties may appear in either order. JSON and CSV rows are compared against fixed expectations.

## Scope

The suite runs offline. It does not benchmark large files or validate live SSH sessions. The previous manual OpenSSH check used six transcribed Loghub records, including three failed passwords and no successful authentication. That excerpt is excluded from this repository and the automated results. [Loghub OpenSSH source](https://github.com/logpai/loghub/tree/master/OpenSSH).
