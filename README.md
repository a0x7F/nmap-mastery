# nmap-mastery

A guided nmap wrapper for lab work (Hack The Box and similar). It asks before every scan step, explains each one with a link to the official nmap documentation, keeps one folder per machine, and logs every command it runs.

Only scan targets you are authorized to test. The tool asks for this confirmation before anything else.

## Features

- Three presets based on the [nmap reference guide](https://nmap.org/book/man.html): `safe`, `balanced`, `aggressive`.
- Every step is confirmed with y/n. Enter keeps the preset default, `?` prints help and the documentation link.
- Staged scanning: open TCP ports first, then version detection and scripts on those ports only, then UDP.
- One folder per machine. A missing folder is created after confirmation.
- Results saved with `-oA` (normal, XML, grepable) and a timestamp, so nothing is overwritten.
- `session.md` in each machine folder records every command with date and preset.
- Open-port summary table parsed from the XML output.

## Presets

| | safe | balanced | aggressive |
| --- | --- | --- | --- |
| Timing | `-T3` | `-T4` | `-T4` + `--max-retries 3` |
| TCP ports | top 1000 | all (`-p-`) | all (`-p-`) |
| `-sV` | off by default, intensity 2 | intensity 7 | intensity 9 |
| NSE scripts | `default and safe` | `default` (= `-sC`) | `default or vuln` |
| `-O`, traceroute | off | off | on |
| UDP | off (top 20 if enabled) | top 100 | top 100 |

Why these values, from the nmap documentation:

- `-T3` is the default timing, recommended for cautious scanning. Skipping `-sV` lowers the risk of crashing a service more than slower timing does, so `safe` leaves it off by default.
- `-T4` is recommended for reasonably modern and reliable networks. `-T5` is described as too aggressive, so `aggressive` lowers `--max-retries` instead.
- `--min-rate` is not used. Sending faster than the network supports can make a scan take longer.
- The `vuln` script category includes intrusive scripts. NSE scripts are not sandboxed.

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
./nmap-mastery <ip> --name lame               # ~/Desktop/labshtb/lame
./nmap-mastery <ip> --dir ~/htb/active/lame   # any path, ~ and $VARS are expanded
./nmap-mastery <ip>                           # prompts, suggests ~/Desktop/labshtb/<ip>
./nmap-mastery <ip> --name lame --preset aggressive
```

Set `NMAP_MASTERY_BASE` to change the base directory used by `--name`. `python3 -m nmap_mastery` works as well.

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

- The summary table lists ports in the `open` state. UDP ports often end up `open|filtered`. Those are only in the `udp-*.nmap` files.
- OS detection works best with at least one open and one closed port. The detail stage scans open ports only, so nmap may warn that the OS guess is unreliable.
- NSE script output is not in the table. Read `tcp-detail-*.nmap`.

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
