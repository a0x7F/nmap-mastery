# nmap-mastery

A guided nmap wrapper for lab work (Hack The Box and similar). It asks a short series of questions, explains each option before you answer, shows a live progress bar while nmap runs, keeps one folder per machine, and logs every command it runs.

Only scan targets you are authorized to test. The tool asks for this confirmation before anything else.

## Features

- No presets. Every option is a question with its description printed first, based on the [nmap reference guide](https://nmap.org/book/man.html). Enter keeps the default, `?` prints the documentation link.
- Follow-up questions only when they apply: version intensity only with `-sV`, the number of UDP ports only with UDP.
- Live progress bar per stage: scan phase, percent done and time left, from nmap's own estimates (`--stats-every 5s`). nmap runs under `stdbuf -oL` so the estimates arrive live. Each stage ends with its duration.
- If nmap reports the host as down (no ping reply), the tool explains why and offers to repeat stage 1 with `-Pn`. If the host is up but no port is open, it says what to check.
- Staged scanning: open TCP ports first, then version detection and scripts on those ports only, then UDP.
- One folder per machine under a base folder chosen on the first run. A missing folder is created after confirmation.
- Results saved with `-oA` (normal, XML, grepable) and a timestamp, so nothing is overwritten. A second run in the same minute gets a `-2`, `-3`, ... suffix.
- `session.md` in each machine folder records every command with date and result (`ok`, `exit <code>`, `interrupted`).
- Port summary tables parsed from the XML output. UDP shows `open` and `open|filtered`.
- Ctrl+C during a scan prints the exact `sudo nmap --resume` command for the interrupted stage.

## Questions

| Question | Choices | Default |
| --- | --- | --- |
| Skip host discovery | `-Pn` yes / no | yes |
| All TCP ports | `-p-` / top 1000 | all |
| Timing | `-T3` / `-T4` | `-T4` |
| Limit retransmissions | `--max-retries 3` yes / no | no |
| Service and version detection | `-sV` yes / no | yes |
| Version intensity (only with `-sV`) | 2 / 7 / 9 | 7 |
| NSE scripts | none / `default and safe` / `default` (= `-sC`) / `default or vuln` | `default` |
| OS detection | `-O` yes / no | no |
| Traceroute | `--traceroute` yes / no | no |
| UDP | `-sU` yes / no | yes |
| UDP ports (only with UDP) | top 20 / 100 / 1000 | 100 |

Pressing Enter on every question gives a solid HTB scan. Why these defaults, from the nmap documentation:

- `-T4` is recommended for reasonably modern and reliable networks. `-T5` is described as too aggressive, so it is not offered.
- Skipping `-sV` lowers the risk of crashing a service more than slower timing does.
- `--min-rate` is not used. Sending faster than the network supports can make a scan take longer.
- The `vuln` script category includes intrusive scripts. NSE scripts are not sandboxed.

## Progress bar

```text
Stage 2/3 TCP details | Service scan [##########--------------]  41.7% ~0:00:35 left
```

The bar redraws in place. Each scan phase (port scan, service scan, NSE) counts from 0% again, so the stage number shows where you are in the whole scan. When output is redirected to a file, every update is a new line instead.

## Requirements

- Linux with nmap installed and `sudo` rights (SYN scan, OS detection and traceroute need root).
- Python 3.10 or newer. Standard library only.

## Usage

```bash
git clone https://github.com/a0x7F/nmap-mastery.git
cd nmap-mastery
chmod +x nmap-mastery
./nmap-mastery 10.129.x.y --name lame
```

Choosing the machine folder:

```bash
./nmap-mastery <ip> --name lame               # <base>/lame
./nmap-mastery <ip> --dir ~/htb/active/lame   # any path, ~ and $VARS are expanded
./nmap-mastery <ip>                           # prompts, suggests <base>/<ip>
```

`python3 -m nmap_mastery` works as well.

## Base folder

The first run asks once where machine folders should go (suggested: `~/Desktop/labshtb`), creates it and saves the answer in `~/.config/nmap-mastery/config.json` (`$XDG_CONFIG_HOME` is respected). Every run prints the base folder it uses.

```bash
./nmap-mastery --setup                        # choose it again
NMAP_MASTERY_BASE=~/pg ./nmap-mastery <ip> --name box   # one-off override
```

Order: `NMAP_MASTERY_BASE` over the config file over the first-run question. The environment variable wins so a single run can go elsewhere without changing the saved setting. `--dir` does not use the base folder at all.

Run the tool as a normal user. It calls `sudo nmap` itself.

## Output layout

```text
lame/
├── session.md
└── scans/
    ├── tcp-ports-2026-12-03_2130.{nmap,xml,gnmap}
    ├── tcp-detail-2026-12-03_2130.{nmap,xml,gnmap}
    └── udp-2026-12-03_2130.{nmap,xml,gnmap}
```

## Limitations

- `open|filtered` on UDP means nmap got no answer. The port may be open or dropped by a firewall. `-sV` on that port can tell them apart.
- OS detection works best with at least one open and one closed port. The detail stage adds one closed port from stage 1. Older nmap versions do not list collapsed closed ports in XML. Then only open ports are scanned and nmap may warn that the OS guess is unreliable.
- NSE script output is not in the table. Read `tcp-detail-*.nmap`.
- Stages shorter than 5 seconds show no bar, only the duration.
- Time left is nmap's estimate. It is rough in the first seconds of a phase and on UDP.
- `--resume` continues only the interrupted stage. Later stages have to be run again.
- After Ctrl+C nmap gets 10 seconds to save partial output. A second Ctrl+C stops it at once.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

## References

- [Legal Issues](https://nmap.org/book/legal-issues.html)
- [Host Discovery](https://nmap.org/book/man-host-discovery.html)
- [Port Scanning Techniques](https://nmap.org/book/man-port-scanning-techniques.html)
- [Port Specification](https://nmap.org/book/man-port-specification.html)
- [Service and Version Detection](https://nmap.org/book/man-version-detection.html)
- [Nmap Scripting Engine](https://nmap.org/book/man-nse.html)
- [Timing and Performance](https://nmap.org/book/man-performance.html)
- [Output](https://nmap.org/book/man-output.html)
