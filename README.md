# NuSecurity

A single [Nushell configuration](configs/config.nu) for indicator lookups,
public sandbox reports, file analysis and host triage. Tested with Nu 0.116.1 on Linux.

## Try it without installing

From the repository root, run:

```sh
nu -n -c 'nu-check --debug configs/config.nu'
nu --config configs/config.nu -c 'hlp'
```

Use `hlp <command>` for parameters and examples. The following checks use
local data only:

```sh
nu --config configs/config.nu -c 'hlp triage'
nu --config configs/config.nu -c 'ioc-type httpbin.org'
nu --config configs/config.nu -c 'ioc-host "https://example.org#fragment"'
```

The last two commands should return `domain` and `example.org`.

## Install or recover

If an older config fails to load because `ans` is reserved, open `nu -n`.
Run this block in Nushell from the repository root. It backs up an existing
config with a unique name before replacing it.

```nu
if (nu-check --debug configs/config.nu) {
    let dir = ($nu.config-path | path dirname)
    mkdir $dir
    if ($nu.config-path | path exists) {
        let backup = (mktemp -p $dir --suffix .backup 'config.nu.XXXXXXXX')
        cp -f $nu.config-path $backup
        print $"Backup: ($backup)"
    }
    cp -f configs/config.nu $nu.config-path
}
```

Restart Nu, then run `hlp`. To restore your previous configuration, open
`nu -n` and copy the printed backup path to `$nu.config-path`.

## Requirements
- Nushell; online lookups also need network access
- `git` for rule downloads and `curl` for the optional Triage retry
- Optional: `go` for auto-installing some tools (`httpx`, `hednsextractor`)
- Optional: `yara` for local rule scanning with `yrs`
- Optional: `dig` (or `nslookup`) for `vt` hash lookups via Team Cymru MHR
- Python 3 for the full ThreatFox ZIP and URLhaus CSV exports (standard library)
- Optional on Linux: `apt` + `sudo` for package helper commands
- Optional on Linux: `journalctl` for richer `log-hunt` output
- Optional on Windows: `winget` for package helper commands
- Optional on Windows: `powershell` for `windows-evt-hunt` / `log-hunt` / `persist-hunt`
- Optional on Windows: `procdump` (Sysinternals) for `proc-dump`

### Provider access

The old ThreatFox and URLhaus exports return HTTP 410. Since October 21, 2026,
abuse.ch requires an [Auth-Key](https://auth.abuse.ch/) for these downloads.
To use `tfox`, `otx` or `haus` online, enter the key at the hidden prompt in Nu:

```nu
$env.ABUSECH_AUTH_KEY = (input --suppress-output "abuse.ch Auth-Key: ")
```

This sets the key for the current session. For persistent access, inject it
from your secret manager. Keep it out of `config.nu` and shell history.
`vt` and `iocall` still use other sources when ThreatFox is unavailable.
`abuse`, `chkbgp` and public `triage` searches require no key. `rip` / `dchr`
use a separate WHOISXMLAPI key stored in `~/.whoisxmlkey.txt`.

## Optional Startup Sysinfo
System info output (`neofetch`) is disabled by default.

To enable it at startup, add this to `env.nu`:

```nu
$env.NUSECURITY_SHOW_SYSINFO = true
```

## One-shot IOC report (`iocall`)
`iocall <ioc>` classifies a URL, domain, IPv4 address or hash and combines
the available results into a report with a heuristic score from 0 to 100.
For an IP, use `--skip-ports` unless you have permission to scan the system.
```nu
iocall 192.0.2.10 --skip-ports    # IP reputation without a port scan
iocall example.org                # domain reputation, DNS and RDAP
iocall https://example.org/path   # URL and host reputation
iocall <sha256>                   # hash: ThreatFox + Cymru MHR + CIRCL + VT engines
iocall example.org --json         # structured record for piping/export
```
Sources: optional ThreatFox export, RIPEstat, Team Cymru MHR, CIRCL hashlookup,
ISC SANS DShield, ip-api, urlscan.io, RDAP, `dig`, HackerTarget + crt.sh +
VirusTotal passive resolutions (related domains), a curated DNSBL set, and the
VirusTotal UI endpoint for multi-engine verdicts. The VT endpoint is best-effort
and may rate-limit requests (shown as `available: false` when blocked).
`--json` changes the output format and does not disable network checks.
The summary flags missing ThreatFox or VirusTotal coverage. With either
source unavailable, a score of 0–10 is labeled `UNKNOWN` in the report.

## Threat Intelligence
```nu
vt aadfc11ee472ecd3e8dae7acde9233dac75acfa7  # hash reputation (ThreatFox + Cymru MHR + CIRCL)
vt 160.20.109.75            # IP reputation (ThreatFox + DShield + ip-api geo/hosting)
vt evil.example.com         # domain reputation (ThreatFox + urlscan.io)
abuse 45.83.12.9            # IP reputation via ISC SANS DShield
ipinfo 8.8.8.8             # geo + ISP/ASN + reverse DNS enrichment
otx agenttesla             # search ThreatFox full export by malware family
otx 45.83.12.9             # search by IP/domain/URL substring
otx --refresh              # refresh the cached ThreatFox export (auto every 6h)
otx agenttesla --offline   # search the last local snapshot, even when expired
tfox --days 7 --limit 20   # newest IOCs from the past week
tfox --offline --limit 5   # inspect the local snapshot without network access
defang https://evil.example.com/x   # -> hxxps://evil[.]example[.]com/x
refang hxxps://evil[.]example[.]com # reverse of defang
hashf suspicious.bin        # md5 + sha1 + sha256 + size
```

`vt` aggregates a single verdict (`MALICIOUS` / `suspicious` / `no known reports` /
`unknown`) by IOC type. Check `threatfox_status` for `matched`, `no_match`
or `unavailable`. Missing coverage or a low score does not establish safety.

- `tfox` uses the [ThreatFox Community API](https://threatfox.abuse.ch/api/)
  for 1–7 days (`--days`, default 3). `--dtype all` is the default and now
  includes all IOC types. `domain`, `ip` and `hash` return filtered records;
  `url` returns a list of URL strings. `--limit 0` returns all matches.
- `otx` caches the [full export](https://threatfox.abuse.ch/export/) as
  `~/.nusecurity/cache/threatfox_full.json` for six hours. `--refresh` replaces
  it only after conversion. `otx --recent` with a search term uses the three-day API.
- `tfox --offline` and `otx <term> --offline` read the full local snapshot,
  including older JSON caches. Check `first_seen` before relying on these results.
  Offline `--cc` matches domain suffixes only; IP geolocation needs the network.
- `haus` downloads the [full URLhaus CSV export](https://urlhaus.abuse.ch/api/)
  on first use and caches it for one hour. The initial download can be large.
  `online` filters the URL status, `normal` includes all rows, and `--raw`
  returns the URL column before other filters. Results follow export order.

### Country focus (`--cc`)
Filter feed commands to a single country — IPs are geolocated via ip-api and
domains matched by ccTLD:
```nu
otx cobaltstrike --cc TR    # only Turkey-based C2s
vrb --cc TR                 # only Turkey-based C2 panels (Viriback)
tfox --dtype all --cc TR    # only Turkey-based ThreatFox IOCs
haus online --cc TR --host-only  # only Turkey-based URLHaus hosts
pls --cc TR                 # only Turkish proxies (uses native geo field)
```

## Quick Examples
```nu
hlp                         # compact command list with summary + sample
hlp -v                      # verbose command list
hlp triage                  # show detailed usage/examples for one command
chkbgp 8.8.8.8              # RIPEstat: prefix and announcing ASNs
bdc SGVsbG8=               # base64 decode  (bdc -e "text" to encode)
haus                        # URLHaus online feed (default)
haus normal --limit 20      # full feed, first 20 URLs
haus --host-only --contains "in.net" --limit 10  # unique hosts filtered by keyword
haus --host-ends-with ".tr" --host-only --limit 20 # hosts ending with .tr
rware TR --limit 20          # country-specific ransomware victims
rware --limit 20             # global recent ransomware victims
rware TR --monitor --interval 30  # live monitor mode for newly added entries
tfox --dtype url            # ThreatFox URL-only output
triage --family agenttesla --limit 5      # fetch reports + C2 candidates
triage --family remcos --limit 3          # includes C2 + MalwareConfig
triage --query "sha1:..." --limit 3 --no-c2 --no-config # fastest report listing
triage --query "sha256:..." --limit 1 | get 0.MalwareConfig  # expand parsed config fields
hx subdomains.txt           # httpx scan over a file
shx example.com             # subfinder + httpx
yrs suspicious.bin          # YARA scan using ~/rules
persist-hunt --contains cron --limit 50 # Linux/Windows persistence artifacts
proc-hunt --min-score 2 --limit 50      # heuristic suspicious process scoring
proc-dump ollama.exe --out-dir C:\dumps --mini # mini dump
proc-dump notepad.exe --out-dir C:\dumps --full # full dump
log-hunt "failed password" --since-hours 24 --limit 100 # suspicious log lines
timeline-lite /var/tmp --with-hash --limit 100 # quick file timeline + optional SHA256
windows-evt-hunt --log Security --event-id 4625 --since-hours 24 # Windows event triage
```

`vt` combines optional ThreatFox data, Team Cymru MHR (md5/sha1 via DNS), CIRCL hashlookup, ISC SANS DShield, ip-api, and urlscan.io depending on IOC type; `abuse` uses DShield.
`otx` matches malware family names with normalization (e.g. `agenttesla` matches `win.agent_tesla` / `Agent Tesla`); use `--recent` for the small live feed or `--refresh` to rebuild the cache.
`--cc <CC>` filters `otx`, `vrb`, `tfox`, `haus`, and `pls` to a country (IPs geolocated via ip-api, domains matched by ccTLD; `pls` uses its native geo field).
`triage` reads the first page of public tria.ge search results (`--limit 0`
for the entire page). It returns `Created`, `SHA256` and `ReportURL` with
each report. A missing score stays null. `DetailStatus: unavailable` means
the `behavioral1` page could not be read or recognized; see `DetailError?`.
For timeouts and broken chunked transfers, the command retries once with
`curl` when installed, otherwise with Nu. By default, `C2`
prefers extracted configuration entries and falls back to heuristic candidates
from behavioral requests. `--no-c2 --no-config` skips detail requests.
`MalwareConfig` is now a structured record (`family/version/botnet/c2/URLs/Deobfuscated/credentials/mutex`) for cleaner table output.
`haus` supports `--limit`, `--host-only`, `--contains`, `--host-contains`, `--host-ends-with`, `--https-only`, `--cc`, and `--raw`.
`rware` supports `--monitor`, `--interval`, `--limit`, and `--max-cycles` (test/debug loop count).
`windows-evt-hunt` is Windows-only and uses PowerShell `Get-WinEvent`.
`persist-hunt` checks common persistence points (Linux cron/systemd/autostart/shell init, Windows Run keys/startup/scheduled tasks).
`proc-hunt` is heuristic scoring and may include false positives; tune with `--min-score` and `--contains`.
`proc-dump` is Windows-only and wraps Sysinternals ProcDump (`-ma` full dump by default, `--mini` for `-mp`); it auto-downloads ProcDump on first use and passes `-accepteula`.
`log-hunt` reads Linux log files + `journalctl` (if available) or Windows Event Logs.
`timeline-lite` supports `--with-hash` for SHA256 at extra runtime cost.

## Safety Notes
- `fixu` formats a disk. Double-check target device before running.
- `clean`, `aget`, `arem` run privileged operations.
- `upc` downloads GitHub `main`, checks Nu syntax and the presence of core
  commands, then saves a uniquely named backup beside your configuration
  before replacement. These checks cannot establish that remote code is
  trustworthy. Local modifications may be lost.
- Online lookups can disclose indicators to third parties, including tria.ge,
  RIPEstat, urlscan.io, ip-api, ISC SANS DShield, Team Cymru and CIRCL.
  `otx` searches locally; online `--cc` filters can send IPs to ip-api over HTTP.
  The abuse.ch export URLs contain your key; protect logs that record request URLs.

## Update Config
After setup, you can pull the latest upstream config from inside Nu:

```nu
upc
```

Restart Nu after updating. If the update fails, keep the current file and
review the upstream changes before retrying.
