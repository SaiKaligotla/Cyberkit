<div align="center">

# 🛡️ CyberKit

### Learn cybersecurity and Python — one file, zero dependencies, no experience needed.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-zero-success)
![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

```
  ____ _   _  ___  ____  _____ _   _ ____    _    ____ ___
 / ___| | | |/ _ \|  _ \| ____| \ | |  _ \  / \  |  _ \_ _|
| |   | |_| | | | | |_) |  _| |  \| | |_) / _ \ | |_) | |
| |___|  _  | |_| |  _ <| |___| |\  |  __ / ___ \|  __/| |
 \____|_| |_|\___/|_| \_\_____|_| \_|_|  /_/   \_\_|  |___|
```

**20 security tools · 8 auto-graded Python lessons · 14 CTF challenges · 8 script templates**
—all in a single `cyberkit.py` you can drop on any machine.

</div>

---

## Why CyberKit?

Most security tools assume you already know how to code. Most coding courses
never touch security. **CyberKit closes that gap**: it takes you from
*never having written a line of Python* to *running security tools, solving
CTF challenges, and writing your own* — entirely offline, with nothing to
install but Python itself.

- 🔌 **Zero dependencies** — pure Python standard library. One file, works offline.
- 🎓 **Truly beginner-first** — a guided Python course where every exercise is a security task, auto-graded by the tool itself.
- 🧰 **Real, working tools** — not simulations: a port scanner, hash cracker, log analyzer, and more.
- 🚩 **CTF-style challenges** — with progressive hints, full solutions, and saved progress.
- 🐍 **Learn by reading real code** — generate 8 commented tool templates, then hack on them.
- ⚖️ **Ethics built in** — authorization reminders everywhere it matters.

## 🚀 Quick start

```bash
git clone https://github.com/SaiKaligotla/cyberkit.git
cd cyberkit
python3 cyberkit.py            # interactive menus — that's it
```

or grab just [`cyberkit.py`](cyberkit.py) and run it anywhere:

```bash
python3 cyberkit.py            # no arguments = interactive mode
python3 cyberkit.py about      # overview of everything inside
python3 cyberkit.py --help     # every command
```

Requires **Python 3.8+**. No `pip install`. Works on Kali, any Linux, macOS, Windows.

## 🎓 Never coded before? Start here.

```bash
cyberkit learn                          # 8-lesson Python course, from zero
cyberkit learn show 1                   # read lesson 1 (short, plain English)
cyberkit learn new 1                    # creates the exercise file with TODOs
# ...open the file, do the TODOs, save...
cyberkit learn check lesson1_hello_hacker.py
```

```text
[*] running lesson 1 checks on lesson1_hello_hacker.py ...
  [PASS] variable ip is "192.168.1.10"
  [PASS] variable port is the number 22 (no quotes)
  [FAIL] prints: Scanning 192.168.1.10 on port 22 (ssh)
[-] not passing yet -- fix the [FAIL] items and re-run the check
[*] hint: An f-string looks like: print(f"Scanning {ip} ...")
```

The checker is beginner-proof: syntax errors get plain-English explanations,
infinite loops are caught with a hint, and progress is saved per lesson.
By lesson 8 you've written a working brute-force detector with your own hands.

Then follow the full path with `cyberkit roadmap` — from zero to writing your
own tools, and onward to picoCTF, OverTheWire, TryHackMe, and PortSwigger Academy.

## 🧰 What's inside

| Category | Tools |
|---|---|
| **CTF decoding** | base64 · base32 · hex · binary · decimal · URL · rot13 · reverse · base58 · **auto-detect** (tries everything, spots `flag{...}`) |
| **Hashing** | md5 · sha1 · sha256 · sha512 · sha3 · blake2b · file hashing · **dictionary cracker** (rockyou-ready) |
| **Ciphers** | Caesar (brute-forces all shifts) · Vigenère · XOR · Atbash · ROT13 |
| **Passwords** | entropy auditor with crack-time estimates · crypto-secure generator |
| **Recon** | threaded TCP port scanner with banners · HTTP security-header audit · subnet calculator |
| **Blue team** | SSH log brute-force detector · Shannon-entropy analyzer (packed/encrypted indicator) · strings extractor |
| **Reference** | payload cheat-sheets: XSS, SQLi, command injection, SSTI, LFI, NoSQL (labs & CTFs only) |

```bash
cyberkit auto "ZmxhZ3tiYXNlNjR9"          # decode anything, ranked + flagged
cyberkit crack 5f4dcc3b5aa765d61d8327deb882cf99
cyberkit scan scanme.nmap.org              # authorized targets only!
cyberkit logparse samples/auth.log         # full incident-style report
cyberkit challenge list                    # 14 CTF challenges with hints
cyberkit new my_scanner.py --from port_scanner   # generate real tool code
```

## 📖 Documentation

The **[full user guide](GUIDE.md)** covers every command with examples, the
8-lesson curriculum, challenge walkthroughs, and how to extend CyberKit with
your own lessons, challenges, and templates.

## ⚠️ Legal & ethical use

CyberKit is an **educational** toolkit for CTFs, labs, and systems **you own**
or have explicit written permission to test (e.g. HackTheBox, TryHackMe,
DVWA, `scanme.nmap.org`). Unauthorized access to computer systems is illegal
almost everywhere. The tool prints this reminder wherever it matters —
staying in scope is itself a security skill.

## 🤝 Contributing

Contributions are welcome! Great first contributions:

- 🎓 a new **lesson** (append a dict to `LESSONS` — teaching text + auto-graded checks)
- 🚩 a new **challenge** (append a dict to `CHALLENGES` — supports hints & solutions)
- 🐍 a new **script template** (append to `TEMPLATES`)
- 🔧 a new **tool** (one `cmd_*` function + parser entry)

Open an issue first for big ideas. Keep additions dependency-free and
educational — see [GUIDE.md → Extending CyberKit](GUIDE.md#extending-cyberkit).

## 📜 License

[MIT](LICENSE) © **Sai Kaligotla** — free to use, modify, and share.
The MIT license keeps this notice attached wherever the code goes, so the
project stays open while crediting its author. If it helps you land your
first CTF flag or security skill, consider starring the repo ⭐.

---

<div align="center">

**Built with 🧡 by [Sai Kaligotla](https://github.com/SaiKaligotla)**

*Cybersecurity Analyst — India*

**Stay curious. Stay ethical.**

</div>
