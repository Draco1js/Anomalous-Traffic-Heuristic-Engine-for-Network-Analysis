# Zeek btest PCAP test pack

These small captures are copied from the upstream
[`zeek/zeek` btest trace corpus](https://github.com/zeek/zeek/tree/master/testing/btest/Traces)
and are committed so the dashboard can be tested without downloading a large
dataset. Zeek is distributed under the BSD 3-Clause license; see the upstream
repository for its license and capture-specific history.

## Benign protocol fixtures

- `benign/dns53.pcap`
- `benign/http-get.pcap`
- `benign/tls1.2.pcap`

These are protocol parser fixtures, not a statistically representative benign
training corpus. A tiny fixture may still score as unusual because it lacks the
context of normal production traffic.

## Attack/security fixtures

- `attack/ftp-bruteforce.pcap` — repeated FTP authentication attempts; expected
  to produce critical behavioral alerts.
- `attack/ssh-guessing.pcap` — SSH credential guessing; expected to produce
  trained-model and behavioral alerts.
- `attack/nmap-version-scan.pcap` — service/version scan; expected to produce a
  trained-model alert.
- `attack/tls-heartbleed.pcap` — Heartbleed test; expected to surface model
  and/or Zeek evidence.
- `attack/vnc-scanner.pcap`
- `attack/http-request-smuggling.pcap`
- `attack/smbghost.pcap`

The last three are useful negative regression cases: they are payload-specific,
very small captures and may not trigger a traffic-shape anomaly. They demonstrate
where a dedicated Zeek signature or payload-aware detector is required.

Upload any file through the PCAP panel or call the API directly:

```bash
curl -F file=@tests/fixtures/pcaps/zeek_btest/attack/ftp-bruteforce.pcap \
  http://localhost:8000/pcaps/upload
```
