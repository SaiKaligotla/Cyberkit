# 📖 CyberKit — Complete User Guide

> The full manual. For a quick overview see the [README](README.md).
> Everything below works offline with Python **3.8+** — zero dependencies.

**Contents**
1. [Getting started](#1-getting-started)
2. [Interactive mode](#2-interactive-mode)
3. [Command reference](#3-command-reference)
4. [The 8-lesson curriculum](#4-the-8-lesson-curriculum)
5. [Challenges](#5-challenges)
6. [Playground templates](#6-playground-templates)
7. [Your progress & files](#7-your-progress--files)
8. [Extending CyberKit](#8-extending-cyberkit)
9. [Troubleshooting & FAQ](#9-troubleshooting--faq)
10. [Ethics & legality](#10-ethics--legality)

---

## 1. Getting started

```bash
python3 cyberkit.py          # interactive menus (best for beginners)
python3 cyberkit.py -i       # force interactive mode
python3 cyberkit.py about    # overview of everything inside
python3 cyberkit.py roadmap  # the beginner → security-coder path
python3 cyberkit.py --help   # list every command
```

Any command also works directly — the whole tool is scriptable:

```bash
python3 cyberkit.py auto "ZmxhZ3tiYXNlNjR9"
python3 cyberkit.py learn show 1
python3 cyberkit.py challenge submit c1 flag{...}
```

## 2. Interactive mode

Run with no arguments and steer with numbers:

```
CYBERKIT -- main menu
    1) Toolkit (20 tools)
    2) Learn Python for cyber (8 guided lessons, zero experience needed)
    3) Challenges (14 CTF-style, with hints)
    4) Playground (Python script templates)
    5) About
```

Menus walk you through every input, so you never need to memorize syntax.

## 3. Command reference

### 3.1 Encoding & decoding (CTF bread and butter)

| Command | What it does |
|---|---|
| `encode <fmt> <text>` | Encode text. Formats: `b64` `b32` `hex` `bin` `dec` `url` `rot13` `reverse` `b58` |
| `decode <fmt> <data>` | Decode data in any of those formats |
| `auto <data>` | **Tries every decoder**, ranks results by readability and flags anything containing `flag{...}` / `CTF{...}` |

```bash
cyberkit encode b64 "hello"            # aGVsbG8=
cyberkit decode hex "68656c6c6f"       # hello
cyberkit auto "c3ludHt9"               # candidates ranked, flag detected
```

### 3.2 Hashing & cracking

| Command | What it does |
|---|---|
| `hash [text] --algo A` | Hash text or a file (`--file`). Algorithms: `md5` `sha1` `sha256` `sha512` `sha3_256` `blake2b` or `all` |
| `crack <hash> [-w FILE]` | Dictionary attack. Auto-detects the algorithm, tries common-password mutations; `-w` adds any wordlist (e.g. rockyou.txt) |

```bash
cyberkit hash "text" --algo sha256
cyberkit hash --file suspicious.bin
cyberkit crack 5f4dcc3b5aa765d61d8327deb882cf99
cyberkit crack <hash> -w /usr/share/wordlists/rockyou.txt
```

### 3.3 Classical ciphers

| Command | What it does |
|---|---|
| `caesar <text> [--shift N]` | Shift by N (negative decrypts). No shift = **brute force all 25** |
| `rot13 <text>` | ROT13 (its own inverse) |
| `vigenere KEY <text> [-d]` | Vigenère encrypt/decrypt with a key |
| `xor KEY <data> [-d] [--b64]` | XOR encrypt (hex out) / decrypt (hex in) |
| `atbash <text>` | Atbash (A↔Z) |

### 3.4 Passwords

| Command | What it does |
|---|---|
| `passwd <password>` | Full audit: entropy, pattern flaws (common words, keyboard runs, sequences, repeats), verdict, crack-time estimates at two attack rates |
| `genpass [--len N] [--count N] [--no-symbols] [--no-ambiguous]` | Crypto-secure password generation |

### 3.5 Network recon — authorized targets only

| Command | What it does |
|---|---|
| `scan <host> [-p SPEC] [--timeout T]` | Threaded TCP connect scan + banner grab. Ports: `80,443` or `1-1024` or `top` |
| `banner <host> <port>` | Fingerprint the service greeting |
| `headers <url> [--nosslcheck]` | Audit 6 security headers (CSP, HSTS, X-Frame-Options…) + cookie flags |
| `subnet <cidr> [--ip X]` | Network/broadcast/mask/hosts math + membership check |

```bash
cyberkit scan scanme.nmap.org                # the polite scan target
cyberkit headers https://yoursite.com
cyberkit subnet 192.168.1.0/26 --ip 192.168.1.70
```

### 3.6 Defensive / blue team

| Command | What it does |
|---|---|
| `logparse <file> [--threshold N]` | SSH log triage: failed attempts per IP, brute-force suspects, targeted accounts, **CRITICAL** alerts when a suspect logs in, response checklist |
| `entropy [text] --file F` | Shannon entropy — high entropy = packed/encrypted indicator |
| `strings <file> [--min N] [--limit N]` | Extract printable strings; highlights `flag{`, `password=` etc. |

Try it immediately: `cyberkit logparse samples/auth.log` (a ready-made log with a real brute-force pattern).

### 3.7 Payload reference (labs & CTFs only)

`cyberkit payloads [xss|sqli|cmdi|ssti|lfi|nosql]` — annotated cheat-sheets of
classic payloads with what each one does and why.

### 3.8 Lessons — learn Python from zero

| Command | What it does |
|---|---|
| `learn` | Course overview + your progress |
| `learn show N` | Read lesson N: why it matters, step-by-step syntax explanations, code anatomy, common mistakes |
| `learn new N [file]` | Generate the exercise file with TODOs |
| `learn check FILE [--lesson N]` | **Auto-grade your Python code** — PASS/FAIL per requirement + hints |

Every lesson follows the same loop: *read → generate → solve the TODOs →
check → next*. The checker is beginner-proof: syntax errors get plain-English
explanations, infinite loops are caught by a 15s timeout, progress is saved.

### 3.9 Challenges

```bash
cyberkit challenge list              # progress table
cyberkit challenge show c1           # read the challenge
cyberkit challenge hint c1           # progressive hints (tracked)
cyberkit challenge submit c1 <answer>
cyberkit challenge solution c1       # full explanation
cyberkit challenge stats | reset
```

### 3.10 Playground

```bash
cyberkit templates                              # browse the 8 templates
cyberkit new my_scanner.py --from port_scanner  # generate real code
cyberkit run my_scanner.py 127.0.0.1 -p 1-1000  # run it
```

### 3.11 Utility

`about` · `roadmap` · `--version` · `-i` (force menus) · `--no-color`

## 4. The 8-lesson curriculum

| # | Lesson | You learn | The exercise |
|---|---|---|---|
| 1 | Hello, hacker | variables, print, f-strings, comments | Print a recon report about an IP/port |
| 2 | Decisions | `if/elif/else`, `==`, `in`, `return` | Classify ports as risky/web/unknown |
| 3 | Loops & lists | lists, `for`, `range`, `append`, filtering | Build a port range + blocklist filter |
| 4 | Functions | `def`, parameters, `ord`/`chr`, `%` | Implement the Caesar cipher (wraps, keeps case) |
| 5 | Dictionaries & parsing | dicts, `.get`, counting, `.split` | Count failed logins per IP from log lines |
| 6 | Files & errors | `with open`, streaming lines, `try/except` | Read a log safely; missing file ≠ crash |
| 7 | Standard library | `import`, `hashlib`, `base64`, slicing | `sha256_short()` + `decode_b64()` |
| 8 | **Capstone** | everything combined | Write `suspect_ips()` — your own brute-force detector |

Each lesson ships with: *why it matters*, *step-by-step syntax explanations*,
*line-by-line code anatomy*, *common mistakes*, hints, and a fully graded
exercise. Read more with `cyberkit learn show N`.

## 5. Challenges

| ID | Title | Category | Difficulty |
|---|---|---|---|
| c1 | Base Camp | crypto | Easy |
| c2 | Hex Hotel | crypto | Easy |
| c3 | Round and Round | crypto | Easy |
| c4 | Machine Language | misc | Easy |
| c5 | Thirteen Again | crypto | Easy |
| c6 | Exclusive Or Else | crypto | Medium |
| c7 | Keyword Shuffle | crypto | Medium |
| c8 | Peeling the Onion | forensics | Medium |
| w1 | View Source | web | Easy |
| w2 | One Tautology Please | web | Medium |
| d1 | Midnight Bruteforce | defensive | Medium |
| f1 | Recover the Artifact | forensics | Easy |
| k1 | Write Some Code | coding | Medium |
| k2 | Secure Coding 101 | coding | Easy |

Every challenge is solvable with the toolkit itself. Hints are progressive
(you choose when to spend them) and solutions explain the *why*, not just the
answer.

## 6. Playground templates

| Template | Teaches |
|---|---|
| `port_scanner` | sockets + `ThreadPoolExecutor` |
| `hash_cracker` | `hashlib`, wordlist attacks, why salting matters |
| `log_analyzer` | defensive regex, `Counter`, triage |
| `banner_grabber` | raw sockets, timeouts, version leakage |
| `password_auditor` | entropy math, pattern rules |
| `subdomain_enum` | DNS resolution, threaded IO |
| `encoder_tool` | the codec swiss-army knife |
| `caesar_cracker` | letter-frequency analysis (chi-squared scoring) |

Generate one, read it top to bottom, change one thing, break it, fix it.
The real exam: rebuild one from memory without looking.

## 7. Your progress & files

- Lesson completions, challenge solves and revealed hints are saved to
  `~/.cyberkit_progress.json` (create/reset: `cyberkit challenge reset`).
- `samples/auth.log` — practice log for `logparse`.
- CyberKit is **one file** (`cyberkit.py`): copy it anywhere, no venv needed.

## 8. Extending CyberKit

Everything is plain Python in one file, organized in labeled sections:

- **Add a lesson** — append a dict to `LESSONS` (exercise) and
  `LESSON_CONTENT` (teaching text). Write `checks` as a list of
  `(description, function)` pairs; each function receives the runner's
  namespace and printed output and returns True/False.
- **Add a challenge** — append a dict to `CHALLENGES`: `id`, `title`, `cat`,
  `diff`, `body`, `accept` (accepted answers), `hints`, `solution`. Answers
  are matched after normalization, so simple variants just work.
- **Add a template** — append to the `TEMPLATES` dict (title, description, code).
- **Add a tool** — write a `cmd_*` function, register it in `build_parser()`,
  `HANDLERS` and the interactive `TOOL_MENU`.

## 9. Troubleshooting & FAQ

**`cyberkit: command not found`** — use `python3 cyberkit.py …` from the
folder containing the file (or add the folder to your PATH).

**`learn check` says my code never finished** — you likely have an infinite
loop (a condition that can never become False). The checker kills it after 15
seconds on purpose.

**Cracking fails on a known password** — the built-in list is a demo. Real
work needs a real wordlist: `-w /usr/share/wordlists/rockyou.txt`.

**`scan`/`headers` get no response** — check you're allowed to test the target,
the host resolves, and the port is open. `scanme.nmap.org` is the friendly
practice target.

**Is cracking/decoding here "hacking"?** These are the same techniques
defenders use to test their own systems. Practice only on what you own or have
permission to test.

## 10. Ethics & legality

CyberKit exists for education: CTFs, labs (TryHackMe, HackTheBox, DVWA,
PortSwigger Academy) and systems **you own or have explicit written permission
to test**. Unauthorized access to computer systems is illegal almost
everywhere. The tool prints that reminder wherever it matters — staying in
scope is itself a professional skill.

---

CyberKit is MIT-licensed © [Sai Kaligotla](https://github.com/SaiKaligotla).
Improvements welcome — see [Extending CyberKit](#8-extending-cyberkit).
