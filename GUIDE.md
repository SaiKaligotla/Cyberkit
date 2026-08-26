# 📖 CyberKit — User Guide & Full Manual

> This is the **complete manual** for CyberKit. For the quick overview,
> see the main [README](README.md).

A **single-file, zero-dependency Python CLI** for learning cybersecurity by doing —
**even if you have never written a line of code.**
Everything lives in `cyberkit.py` — copy it to Kali, a Raspberry Pi, a Windows
laptop, anywhere with **Python 3.8+** (no `pip install` needed, works offline).
Licensed under the [MIT License](LICENSE).

```
   ____ _   _  ___  ____  _____ _   _ ____    _    ____ ___
  / ___| | | |/ _ \|  _ \| ____| \ | |  _ \  / \  |  _ \_ _|
 | |   | |_| | | | | |_) |  _| |  \| | |_) / _ \ | |_) | |
 | |___|  _  | |_| |  _ <| |___| |\  |  __ / ___ \|  __/| |
  \____|_| |_|\___/|_| \_\_____|_| \_|_|  /_/   \_\_|  |___|
```

## The four pillars

| Pillar | What you get |
|---|---|
| 🎓 **Learn** — 8 guided lessons | Python from absolute zero, taught through security tasks (recon reports, port classification, log parsing) with **auto-graded exercises**: `cyberkit learn show 1` → `learn new 1` → solve the TODOs → `learn check` — the tool tells you exactly what passes and what doesn't. Lesson 8 = you write your own brute-force detector. |
| 🔧 **Toolkit** — 20 working tools | encode/decode (base64, hex, URL, binary, base58…), auto-decoder, hashing, dictionary hash-cracking, Caesar/Vigenère/XOR/Atbash ciphers, password auditor & generator, TCP port scanner, banner grabber, HTTP security-header audit, subnet calculator, SSH log brute-force detector, Shannon-entropy analyzer, strings extractor, payload cheat-sheets |
| 🚩 **Challenges** — 14 CTF-style puzzles | crypto, web, forensics, defensive, secure-coding & coding challenges with progressive **hints**, full **solutions**, and saved **progress** |
| 🐍 **Playground** — 8 Python templates | generate complete, commented scripts (port scanner, hash cracker, log analyzer, banner grabber, password auditor, subdomain enumerator, encoder, Caesar cracker), then read, modify and run them |

## Quick start

```bash
# grab cyberkit.py from this folder and run:
python3 cyberkit.py                 # interactive menus (in a terminal)
python3 cyberkit.py -i              # force interactive mode
python3 cyberkit.py about           # overview
python3 cyberkit.py --help          # every command listed
```

## Interactive mode (great for beginners)

Run with no arguments and steer with numbers:

```
CYBERKIT -- main menu
    1) Toolkit (20 tools)
    2) Learn Python for cyber (8 guided lessons, zero experience needed)
    3) Challenges (14 CTF-style, with hints)
    4) Playground (Python script templates)
    5) About
```

## 🎓 Never coded before? Start here

```bash
cyberkit learn            # the course overview
cyberkit learn show 1     # read lesson 1 (short, plain English)
cyberkit learn new 1      # creates lesson1_hello_hacker.py with TODOs
# ...open the file, do the TODOs, save...
cyberkit learn check lesson1_hello_hacker.py
#   [PASS] variable ip is "192.168.1.10"
#   [PASS] variable port is the number 22 (no quotes)
#   [FAIL] prints: Scanning 192.168.1.10 on port 22 (ssh)
# fix the FAILs, re-check, move on. Stuck? Every lesson has a hint.
```

The 8 lessons, in order:

1. **Hello, hacker** — variables, print, f-strings (your first recon report)
2. **Decisions** — if/elif/else (classify ports like a scanner)
3. **Loops & lists** — for, range, append (scan ranges, filter hits)
4. **Functions** — def/return (build a real Caesar cipher)
5. **Dictionaries & parsing** — counting failed logins per IP (blue-team core)
6. **Files & errors** — read logs safely, never crash
7. **Standard library** — hashlib & base64 (your CTF toolbox)
8. **Capstone** — combine everything: **your own brute-force detector**, auto-graded

The checker is beginner-proof: syntax errors get plain-English explanations
with line numbers, infinite loops are caught by a 15-second timeout with a
hint, and progress is saved per lesson.

Then see `cyberkit roadmap` — a stage-by-stage path from zero to writing
your own tools, including which free platforms (picoCTF, OverTheWire,
TryHackMe, PortSwigger Academy) to graduate to.

## Command reference

### Encoding & CTF decoding
```bash
cyberkit encode b64 "hello"            # base64 / b32 / hex / bin / dec /
cyberkit decode hex "68656c6c6f"       # url / rot13 / reverse / b58
cyberkit auto "ZmxhZ3s..."             # tries EVERY decoder, ranks results,
                                       # flags anything that looks like flag{...}
```

### Hashing & cracking
```bash
cyberkit hash "text" --algo sha256     # md5 sha1 sha256 sha512 sha3_256 blake2b / all
cyberkit hash --file suspicious.bin    # hash a file (malware triage)
cyberkit crack 5f4dcc3b...             # auto-detects algo, built-in wordlist
cyberkit crack <hash> -w /usr/share/wordlists/rockyou.txt
```

### Ciphers
```bash
cyberkit caesar "Khoor Zruog"          # brute-forces all 25 shifts
cyberkit caesar "text" --shift 3       # explicit shift (negative to decrypt)
cyberkit rot13 "text"
cyberkit vigenere SECRET "ciphertext" -d
cyberkit xor cyber "plaintext"         # outputs hex; -d to decrypt, --b64 for base64
cyberkit atbash "Sgzmw"
```

### Passwords
```bash
cyberkit passwd "P@ssw0rd!"            # entropy, pattern flaws, crack-time estimates
cyberkit genpass --len 20 --count 5    # crypto-secure generation
```

### Network recon (⚠️ authorized targets only)
```bash
cyberkit scan scanme.nmap.org          # top ports, threaded, grabs banners
cyberkit scan 127.0.0.1 -p 1-1024 --timeout 0.5
cyberkit banner example.com 443
cyberkit headers https://yoursite.com  # audits 6 security headers + cookie flags
cyberkit subnet 192.168.1.0/26 --ip 192.168.1.70
```

### Defensive / blue team
```bash
cyberkit logparse samples/auth.log --threshold 5   # brute-force suspects,
                                                   # targeted accounts, CRITICAL
                                                   # success-from-suspect alerts
cyberkit entropy --file packed.bin     # high entropy = packed/encrypted indicator
cyberkit strings --file.bin --min 6    # printable strings + flag/secret highlights
```

### Payload cheat-sheets (labs & CTFs)
```bash
cyberkit payloads xss      # xss | sqli | cmdi | ssti | lfi | nosql
```

### Learning & navigation
```bash
cyberkit learn                        # lesson list + progress
cyberkit learn show N | new N | check FILE [--lesson N]
cyberkit roadmap                      # zero -> security-coder path
```

### Challenges
```bash
cyberkit challenge list                # progress table
cyberkit challenge show c1             # read the challenge
cyberkit challenge hint c1             # progressive hints (tracked)
cyberkit challenge submit c1 flag{...} # instant checking
cyberkit challenge solution c1         # full explanation
cyberkit challenge stats               # your progress
```
Challenge categories: `crypto` (8) · `web` (2) · `forensics` (2) ·
`defensive` (1) · `coding` (2) — Easy → Medium difficulty.

### Playground
```bash
cyberkit templates                                  # see all 8 templates
cyberkit new my_scanner.py --from port_scanner      # generate a script
python3 my_scanner.py --help                        # then read + hack on it
cyberkit run my_scanner.py 127.0.0.1 -p 1-1000      # or run via cyberkit
```

## Sample files

- `samples/auth.log` — a ready-made SSH log with a real brute-force pattern;
  perfect first target: `cyberkit logparse samples/auth.log`

## Extending CyberKit

Everything is plain Python in one file, organized in labeled sections:

- **Add a lesson** → append a dict to `LESSONS` (teach text, task, starter
  file, and a list of auto-graded checks).
- **Add a challenge** → append a dict to `CHALLENGES` (id, title, cat, diff,
  body, accept-list, hints, solution). Answers are matched after
  normalization, so simple variants just work.
- **Add a template** → append an entry to the `TEMPLATES` dict in Section 9.
- **Add a tool** → write a `cmd_*` function, wire it into `build_parser()`,
  `HANDLERS`, and the interactive `TOOL_MENU`.

Progress is saved to `~/.cyberkit_progress.json`; reset any time with
`cyberkit challenge reset`.

## Ethics & legality

CyberKit is for **learning**: CTFs, labs (TryHackMe, HackTheBox, DVWA,
PortSwigger Web Security Academy), and systems **you own**. Scanning,
cracking, or probing systems without explicit written permission is illegal
in most jurisdictions. The tool prints this reminder wherever it matters —
the habit of staying in scope is itself a security skill.

## Requirements

- Python **3.8+** (standard library only — zero dependencies)
- Any OS: Linux/Kali, macOS, Windows
