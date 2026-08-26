<div align="center">

# 🛡️ CyberKit

### Learn cybersecurity and Python — one file, zero dependencies, no experience needed.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-zero-success)
![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

**20 security tools · 8 auto-graded Python lessons · 14 CTF challenges · 8 script templates**

</div>

---

**CyberKit** is a single-file Python CLI that takes you from *never having
written a line of code* to *writing your own security tools* — entirely
offline, with nothing to install but Python.

| | |
|---|---|
| 🎓 **Learn** | A Python course for absolute beginners where every exercise is a security task — and the CLI **auto-grades your actual code**. Lesson 8: you write your own brute-force detector. |
| 🧰 **Toolkit** | Working tools, not simulations: decoder lab, hash cracker, ciphers, password auditor, port scanner, HTTP header audit, log analyzer, entropy/strings forensics. |
| 🚩 **Challenges** | 14 CTF-style puzzles (crypto · web · forensics · defensive · coding) with progressive hints, solutions and saved progress. |
| 🐍 **Playground** | Generate 8 fully-commented Python tool templates — read them, break them, rebuild them. |

## 🚀 Quick start

```bash
git clone https://github.com/SaiKaligotla/cyberkit.git
cd cyberkit
python3 cyberkit.py                 # interactive menus — that's it
```

```bash
# or drive it directly:
python3 cyberkit.py auto "ZmxhZ3tiYXNlNjR9"       # decode anything
python3 cyberkit.py learn show 1                  # start lesson 1
python3 cyberkit.py challenge list                # see the challenges
python3 cyberkit.py logparse samples/auth.log     # catch the brute-forcer
```

Requires **Python 3.8+**. No `pip install`. Kali, Linux, macOS, Windows.

## 📖 Documentation

**Everything you can do, step by step, is in the
[complete user guide →](GUIDE.md)** — full command reference, the lesson
curriculum, challenge list, template guide, extension tutorials and FAQ.

New to coding? Run `python3 cyberkit.py roadmap` — a stage-by-stage path from
zero to writing your own tools (and on to picoCTF, OverTheWire, TryHackMe).

## ⚠️ Ethics

Educational use only: CTFs, labs (TryHackMe, HackTheBox, DVWA) and systems
**you own or have written permission to test**. Unauthorized access is illegal
almost everywhere. The tool reminds you wherever it matters — staying in scope
is itself a security skill.

## 🤝 Contributing

PRs welcome — new lessons, challenges, templates and tools are all single-dict
additions. See [GUIDE.md → Extending CyberKit](GUIDE.md#9-extending-cyberkit).

## 📜 License

[MIT](LICENSE) © **Sai Kaligotla** — free to use, modify, share. The license
keeps the copyright notice attached, so the project stays open while crediting
its author. If CyberKit helps you, ⭐ the repo.

---

<div align="center">

**Built with 🧡 by [Sai Kaligotla](https://github.com/SaiKaligotla)**
*Cybersecurity Analyst — India* · **Stay curious. Stay ethical.**

</div>
