<div align="center">

# 🛰️ Skopos

**A modular, profile-driven reconnaissance orchestrator for pentesters, CTF players and bug bounty hunters.**

*Stop typing the same nmap / ffuf / nuclei flags by hand. Point it at a target and Skopos maps the whole attack surface — ports, web apps, API endpoints, virtual hosts, services, databases and exploit leads — in one parallel, zero-setup run.*

![Python](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux%20only-333)
![Tests](https://img.shields.io/badge/tests-147%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-alpha-orange)
![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen)

</div>

---

## What is Skopos?

Skopos (Greek *σκοπός* — "watcher, lookout") wraps the tools you already run by
hand — **nmap, ffuf/gobuster, subfinder, whatweb, nikto, nuclei, BloodHound**,
plus a lot of built-in pure-Python recon (crt.sh, DNS, live HTTP probing,
OpenAPI/JSON-API discovery, virtual-host discovery, service fingerprinting,
database enumeration, exploit-lead generation) — behind a single command.

You point it at a target; Skopos picks the right flags, **chains results between
modules** (nmap's open web ports → live probe → vhost/API/fuzzing/nuclei), runs
independent modules **in parallel**, and produces a terminal summary, a curated
`ozet.txt`, a self-contained `report.html` and a machine-readable `summary.json`
— plus an optional **live web viewer**.

The whole thing is built around one idea: **adding a new tool should be writing
a single file.** Every module shares the same profiles, parallel scheduler,
output pipeline, credential redaction, unified findings model and resource
auto-download for free.

```bash
# One line: full parallel recon on a target, then open the live viewer
python3 -m skopos -t 10.10.11.5 -p aggressive --serve --open
```

> **Platform: Linux only (for now).** Skopos runs the real pentest tooling
> (nmap/ffuf/nuclei) via subprocess and assumes a POSIX environment. It is
> developed and tested on Debian/Kali/Parrot. Windows support is on the roadmap
> but **not** supported yet.

## ✨ Features

- 🧭 **Full attack-surface recon, zero setup** — from a bare IP, Skopos finds open ports, live web apps, **API endpoints (OpenAPI *and* spec-less JSON APIs)**, **virtual hosts** (redirect + content-harvest + brute), **categorised services** (ClickHouse, Elasticsearch, Grafana, Uvicorn/FastAPI…), **weak DB credentials**, and **exploit leads** — then tells you the concrete next step for each.
- ⚡ **Parallel DAG orchestrator** — independent modules run concurrently in dependency "waves" (`nmap → probe → vhost/api/web → svcenum → nuclei/exploits`), so wall-clock time drops without breaking the chain. Output stays clean (per-module buffering); `stealth` stays sequential. Toggle with `--parallel` / `--no-parallel`.
- 🔎 **API endpoint discovery (`apienum`)** — detects OpenAPI/Swagger specs and enumerates every endpoint (method + path), flagging the interesting ones (ingest/upload/auth/admin). No spec? It probes common `/api` bases and recognises a JSON API even from a `401`/`404` JSON error, then tells you to enumerate it.
- 🏠 **Virtual-host auto-pivot (`vhost`)** — harvests vhost names from HTTP redirects **and page/JS content** (`.htb/.local/.internal/…`), brute-forces `FUZZ.<domain>`, probes each with a `Host` header, fingerprints it, and flags interesting ones (`db`, `admin`, `console`, …). No DNS needed; redirects are never followed (no `.htb` DNS hangs).
- 🔬 **Service fingerprinting (`core/fingerprint`)** — header + body signatures (e.g. `X-ClickHouse-*` → ClickHouse, `Server: uvicorn` → FastAPI) map every web asset to a **category** (`db`, `broker`, `monitor`, `ci`, `auth`, `storage`, …) that downstream modules act on.
- 🗄️ **DB / service enum (`svcenum`)** — for detected databases (ClickHouse, Elasticsearch…) it checks for no-auth access, then tries a bounded contextual + common credential spray; on success it dumps databases/tables/users. Profile-gated (`stealth` = off).
- 📡 **OOB / egress pre-check (`core/oob`)** — auto-detects the callback IP from the route to the target (no guessing your VPN/tun address) and warns up front if a local `ufw` could silently drop inbound callbacks — the exact thing that wastes hours on XXE/SSRF/SQLi-OOB.
- 🧨 **Exploit bridge (`exploits`)** — turns detected product+versions into real `searchsploit` leads (or the exact commands to run if searchsploit isn't installed). No fabricated CVEs.
- 🛡️ **Scope guard** — `--scope 10.129.0.0/16,target.htb` (or `--scope-file`) refuses out-of-scope targets before any packet is sent.
- 🖥️ **Live web viewer** — `skopos serve` turns the whole `output/` tree into a dependency-free, filterable localhost page (severity badges, category chips, search, live refresh).
- 🎚️ **Aggressiveness profiles** — `stealth` / `normal` / `aggressive` tune timing, threads, wordlist size, port range, NSE scripts, nuclei severity, cred-spray and parallelism across *every* module from one place.
- 🧩 **Plugin architecture** — a new tool is one file + `@register`, auto-discovered at runtime. Shell-out *or* pure-Python (`native`).
- 🎛️ **Escape hatch** — pass *any* raw tool flag with `-x 'nmap=-sU --min-rate 5000'`.
- 📦 **Zero-setup wordlists** — ships a bundled dir/vhost wordlist, so fuzzing/vhost work with no SecLists install; `--auto-fetch` pulls bigger lists from SecLists (HTTPS only) on demand.
- 🔒 **Safe by design** — `shell=False` everywhere, real wall-clock command timeouts, passwords redacted from logs, downloads restricted to `https`, the viewer binds `127.0.0.1` by default.

## 🚀 Install (Linux)

```bash
# 1. Clone
git clone https://github.com/trimaticthread/Skopos.git && cd Skopos

# 2. Install the only Python dependency (PyYAML).
#    On Kali/Debian the environment is externally managed (PEP 668):
sudo apt install -y python3-yaml
#    …or keep it isolated in a virtualenv:
#    python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt

# 3. Check your environment: which wrapped tools are installed / missing
python3 -m skopos --setup

# 4. First scan (scanme.nmap.org is Nmap's official legal test host)
python3 -m skopos -t scanme.nmap.org -m nmap
```

The wrapped tools (`nmap`, `ffuf`/`gobuster`, `subfinder`, `nuclei`, `nikto`,
`whatweb`, `dig`, optionally `searchsploit`, `bloodhound-python`) are what you
install per-need — `--setup` prints the exact command for anything missing.
Core recon (ports parsing, probe, vhost, apienum, fingerprint, svcenum, oob,
scope, exploit leads) is **pure Python** and needs no extra binary.

Prefer a real `skopos` command? Install with
[pipx](https://pipx.pypa.io/) (clean on externally-managed Kali):

```bash
pipx install -e .    # now just run:  skopos -t <target> ...
```

## ⌨️ Command reference

```bash
python3 -m skopos -t <target> [options]
python3 -m skopos serve [--host H --port P --open]   # live results viewer
```

<details>
<summary>Full flag list — <code>python3 -m skopos --help</code></summary>

```text
usage: skopos [-h] [-t TARGET] [-tL TARGET_LIST] [-p PROFILE] [-m MODULES] [-c CONFIG]
              [-o OUTPUT] [-x MOD=ARGS] [-i] [--setup] [--auto-fetch] [-y] [--wait SN]
              [--scope SCOPE] [--scope-file SCOPE_FILE] [--parallel] [--no-parallel]
              [--max-parallel N] [--list-modules] [--list-profiles] [--history]
              [--dry-run] [--serve] [--serve-host SERVE_HOST] [--serve-port SERVE_PORT]
              [--open]

Skopos — modüler, profil bazlı pentest/recon orkestratörü.

options:
  -h, --help            show this help message and exit
  -t, --target TARGET   Hedef: IP, domain veya URL
  -tL, --target-list TARGET_LIST
                        Hedef listesi dosyası (her satır bir hedef)
  -p, --profile PROFILE
                        Agresiflik profili (stealth|normal|aggressive). Varsayılan:
                        config'teki default_profile
  -m, --modules MODULES
                        Virgülle ayrılmış modül listesi ya da 'all' (varsayılan: all)
  -c, --config CONFIG   Ek YAML config dosyası (default üstüne birleşir)
  -o, --output OUTPUT   Çıktı klasörü (config'teki output_dir'i override eder)
  -x, --extra MOD=ARGS  Bir modüle ham ekstra parametre geçir (kaçış kapısı).
                        Tekrarlanabilir. Ör: -x 'nmap=-sU --top-ports 50' -x
                        'fuzzing=-recursion -mc 200,301'
  -i, --interactive     İnteraktif sihirbaz: parametreleri menüden seç, değerleri gir,
                        taramayı başlat (isteğe bağlı kaydet)
  --setup               Ortam kontrolü: eksik araçları raporla + wordlist indir
  --auto-fetch          Tarama sırasında eksik wordlist'leri otomatik indir
  -y, --yes             İndirme onaylarını atla (otomatik evet)
  --wait SN             Hedef erişilemezse (makine boot halindeyse) en fazla N saniye
                        bekleyip tekrar dene (varsayılan 0 = bekleme)
  --scope SCOPE         İzin verilen kapsam: virgülle ayrılmış IP/CIDR/host (ör.
                        10.129.0.0/16,target.htb). Dışındakiler reddedilir.
  --scope-file SCOPE_FILE
                        Kapsam dosyası (her satır bir IP/CIDR/host; # yorum)
  --parallel            Modülleri bağımlılık dalgalarında paralel çalıştır
  --no-parallel         Paralel çalıştırmayı kapat (modüller sıralı)
  --max-parallel N      Aynı anda en fazla N modül (varsayılan config: 4)
  --list-modules        Mevcut modülleri listele ve çık
  --list-profiles       Mevcut profilleri listele ve çık
  --history             Geçmiş taramaları listele (tarih/profil/hedef/port)
  --dry-run             Komutları üret ama çalıştırma (ne yapacağını göster)
  --serve               Taramalar bitince sonuçları canlı web arayüzünde aç
  --serve-host SERVE_HOST
                        Arayüzün dinleyeceği adres (varsayılan 127.0.0.1; uzaktan
                        erişim için ör. Tailscale IP'si)
  --serve-port SERVE_PORT
                        Arayüz portu (varsayılan 8777)
  --open                Arayüzü tarayıcıda otomatik aç (yalnızca localhost)

Örnekler:
  python -m skopos -t 10.10.10.5 --profile aggressive
  python -m skopos -t example.com -m nmap,subdomain,web
  python -m skopos -t site.com -p stealth -m fuzzing
  python -m skopos --setup
  python -m skopos --list-modules
```

</details>

| Flag | Meaning |
| --- | --- |
| `-t, --target <t>` | Target: IP, domain or URL |
| `-tL, --target-list <file>` | One target per line |
| `-p, --profile <name>` | `stealth` \| `normal` \| `aggressive` (default: `normal`) |
| `-m, --modules <list>` | Comma-separated modules, or `all` (default: `all`) |
| `--scope <list>` | Allowed IP/CIDR/host(s); out-of-scope targets are refused |
| `--scope-file <file>` | Same, one entry per line |
| `--parallel` / `--no-parallel` | Force parallel / sequential module execution |
| `--max-parallel <n>` | Max concurrent modules (default 4) |
| `--wait <sec>` | If target is unreachable (booting), wait up to N seconds and retry |
| `-x, --extra 'MOD=ARGS'` | Pass raw flags to a module (repeatable escape hatch) |
| `-i, --interactive` | Build the scan by picking parameters from a menu |
| `--auto-fetch` / `-y` | Download missing wordlists on demand / assume "yes" |
| `--serve` / `--serve-host` / `--serve-port` / `--open` | Open the live viewer after the scan |
| `--dry-run` | Show the commands that *would* run, without running them |
| `--list-modules` / `--list-profiles` / `--history` | Introspection |
| `--setup` | Environment doctor: report missing tools, fetch wordlists |

## 🧩 Modules

Run order is a dependency DAG; in parallel mode independent modules share a wave.

| Module       | Wraps                    | Purpose                                                         |
| ------------ | ------------------------ | -------------------------------------------------------------- |
| `dns`        | dig                      | DNS records (A/AAAA/MX/NS/TXT/CNAME/SOA)                        |
| `nmap`       | nmap                     | Port + service/version scan, deep XML parse, web/OS detection  |
| `subdomain`  | subfinder                | Subdomain enumeration (active)                                 |
| `crtsh`      | *(pure Python)*          | Passive subdomains from crt.sh certificate logs                |
| `probe`      | *(pure Python)*          | Threaded live-HTTP probe + fingerprint; feeds the chain        |
| `vhost`      | *(pure Python)*          | Virtual-host discovery (redirect + content-harvest + brute)    |
| `svcenum`    | *(pure Python)*          | DB/service enum: no-auth + weak-credential checks              |
| `fuzzing`    | ffuf / gobuster          | Web content (directory/file) discovery                         |
| `web`        | whatweb + nikto          | Tech fingerprinting + web vuln scan (nikto off in `normal`)    |
| `apienum`    | *(pure Python)*          | API discovery: OpenAPI/Swagger **and** spec-less JSON APIs     |
| `nuclei`     | nuclei                   | Template-based vulnerability scan (real severities)            |
| `exploits`   | searchsploit *(opt.)*    | Exploit leads from detected product+versions                   |
| `bloodhound` | bloodhound-python        | Active Directory data collection *(authenticated)*             |

Shared core libraries used across modules: **`fingerprint`** (service detection
+ categories), **`oob`** (callback/egress pre-check), **`scope`** (scope guard),
and the **parallel orchestrator** in `runner`.

```bash
python3 -m skopos --list-modules    # everything registered, with requirements
```

## 🧪 Usage examples

```bash
# Full parallel recon on a box (all modules, normal profile)
python3 -m skopos -t 10.129.1.5

# Keep it in scope and sequential (quieter, deterministic output)
python3 -m skopos -t 10.129.1.5 --scope 10.129.0.0/16 --no-parallel

# Just the web/API surface of a domain
python3 -m skopos -t example.com -m nmap,probe,vhost,apienum,web

# Quiet, low-noise port scan only
python3 -m skopos -t 10.10.10.5 -p stealth -m nmap

# A machine that's still booting — wait for it, then scan
python3 -m skopos -t 10.129.1.5 --wait 120

# See exactly what would run, without running anything
python3 -m skopos -t example.com --dry-run

# Many targets from a file, auto-download any missing wordlists
python3 -m skopos -tL targets.txt -p normal --auto-fetch -y

# Scan, then open the live viewer
python3 -m skopos -t 10.129.1.5 --serve --open
```

## 🎚️ Profiles

Per-module knobs live in [`config/default.yaml`](config/default.yaml). Copy it
and pass `-c my.yaml` to override anything.

| Profile        | nmap                         | fuzzing              | nikto | nuclei   | svcenum cred-spray | parallel |
| -------------- | ---------------------------- | -------------------- | ----- | -------- | ------------------ | -------- |
| **stealth**    | `-T2`, top-100               | 10 threads, small WL | off   | high+    | off                | off (sequential) |
| **normal**     | `-T4`, top-1000, `-sC`       | 40 threads, med WL   | off   | medium+  | on                 | on       |
| **aggressive** | `-T4 -p- -A`, `vuln` scripts | 100 threads, big WL  | on    | all sev. | on                 | on       |

## 🖥️ Live results viewer

Skopos writes a `summary.json` for every run; `skopos serve` turns the whole
`output/` tree into a single filterable page — no database, no build step, pure
stdlib `http.server`.

```bash
python3 -m skopos serve                 # http://127.0.0.1:8777
python3 -m skopos serve --host 0.0.0.0 --port 8777   # reachable from your LAN/VPN
```

> The viewer binds `127.0.0.1` by default (local only), is read-only, and never
> triggers scans. Pass `--host` to expose it (e.g. a Tailscale IP).

## 🧙 Interactive mode

Don't remember every flag? `-i` shows each tool's parameters grouped by intent,
with plain-language explanations and context tags (`[CTF]`, `[root]`,
`[sessiz]`, …). You pick numbers, it asks for values, then runs the scan and can
save your selection as a reusable profile.

```bash
python3 -m skopos -t 10.10.11.5 -m nmap -i
```

## 🔌 Adding a new tool (the whole point)

Drop one file in `skopos/modules/`:

```python
from ..module_base import BaseModule, Command, register

@register
class MyToolModule(BaseModule):
    name = "mytool"
    description = "What it does"
    requires = ["mytool"]              # external binary, checked at runtime

    def build_commands(self):
        p = self.pcfg                   # this module's profile settings
        url = self.ctx.get("web_targets", [self.target])[0]
        argv = ["mytool", "-u", url, "-t", str(p.get("threads", 25))]
        argv += self.extra_args()       # inherits the -x escape hatch for free
        return [Command(label="scan", argv=argv)]
```

Auto-discovered; inherits profiles, redaction, `--dry-run`, the parallel
scheduler and the `-x` escape hatch. Read from `self.ctx` to consume what
earlier modules found; write to it to share with later ones. Pure-Python modules
set `native = True` and implement `native_run()` instead.

## 📂 Output layout

```
output/[<profile>/]<target>/<timestamp>/
├── nmap_portscan.log / nmap.xml   # raw + parsed nmap
├── vhost.log / apienum.log        # per-module logs
├── nuclei.jsonl                   # structured nuclei results
├── ozet.txt                       # curated, human-readable summary
├── report.html                    # self-contained static report
└── summary.json                   # ports, web assets, vhosts, services,
                                    # api endpoints, svc_enum, exploit leads,
                                    # findings[], severity_counts
```

## 🗺️ Roadmap

- [x] Test suite (stdlib `unittest`) + **CI on every push** (3.9 / 3.11 / 3.13)
- [x] Unified, severity-rated findings model
- [x] Live, filterable web viewer (`skopos serve`)
- [x] Built-in OSINT: crt.sh, DNS, live HTTP probe
- [x] API discovery (`apienum`) — OpenAPI + spec-less JSON APIs
- [x] Virtual-host auto-pivot (`vhost`) — redirect + content + brute
- [x] Service fingerprinting + categories (`fingerprint`)
- [x] DB/service enum (`svcenum`) — no-auth + weak credentials
- [x] OOB / egress pre-check (`oob`)
- [x] Exploit bridge (`exploits`) — searchsploit leads
- [x] Scope guard (`--scope` / `--scope-file`)
- [x] **Parallel execution** across independent modules (DAG orchestrator)
- [ ] TLS certificate SAN extraction → vhost/domain discovery
- [ ] Auto-enumerate detected spec-less JSON APIs
- [ ] More service enum: `netexec`/`crackmapexec`, `enum4linux`, Redis/Mongo
- [ ] Two-stage nmap (fast `-p-` → `-sV` on open) + optional UDP
- [ ] Shodan / Censys OSINT (optional, API-key)
- [ ] Windows support

## ⚖️ Disclaimer & legal use

Skopos is provided strictly for **authorized security testing and educational
purposes**.

- Use it **only** against systems you **own** or have **explicit, written
  permission** to test — your own lab, contracted engagements, CTFs, or bug
  bounty programs within their defined scope.
- Running these scans against systems without authorization is **illegal** in
  most jurisdictions and may carry criminal penalties.
- The `bloodhound` module requires valid Active Directory credentials and is
  intended for authorized AD assessments only. `svcenum`'s credential spray is
  for authorized lab/engagement use only.

> **The author assumes no responsibility or liability for any misuse, damage, or
> illegal activity carried out with this tool — including use by third parties
> into whose hands it may fall.** Skopos is distributed "as is", without warranty
> of any kind (see [LICENSE](LICENSE)). By downloading or using it you accept
> full responsibility for your own actions and agree to comply with all
> applicable laws. If you do not agree, do not use this software.

## 📜 License

MIT — see [LICENSE](LICENSE).
