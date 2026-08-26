#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================
 CYBERKIT -- All-in-one cybersecurity coding toolkit
================================================================
A zero-dependency, single-file Python CLI that bundles:

  Toolkit    : encoding/decoding, hashing, cipher work, password
               analysis, network recon (port scan, banners, HTTP
               headers), subnet math, log analysis, forensics
               helpers and payload cheat-sheets.
  Challenges : 11 hands-on, CTF-style challenges (crypto, web,
               defensive, forensics, coding) with hints and
               full solutions, plus progress tracking.
  Playground : ready-made Python script templates you can
               generate, read, modify and run to learn security
               scripting.

Requires : Python 3.8+ (standard library only -- no pip installs)
License  : MIT (see LICENSE) -- (c) Sai Kaligotla, github.com/SaiKaligotla
Ethics   : Use every tool ONLY on systems you own or have explicit
           written permission to test. Unauthorized access to
           computer systems is illegal almost everywhere.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import secrets
import socket
import string
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib import parse as urlparse
from urllib.request import Request, urlopen

try:
    import ssl  # used by the HTTP header inspector
except ImportError:  # pragma: no cover
    ssl = None

__version__ = "1.0.0"
__appname__ = "CyberKit"
PROGRESS_FILE = os.path.join(os.path.expanduser("~"), ".cyberkit_progress.json")

# ----------------------------------------------------------------
# Pretty printing helpers
# ----------------------------------------------------------------
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
if platform.system() == "Windows":
    os.system("")  # enables ANSI escape sequences on Windows 10+

def _p(text, code):
    return "\033[{}m{}\033[0m".format(code, text) if USE_COLOR else str(text)

def red(s):    return _p(s, "91")
def green(s):  return _p(s, "92")
def yellow(s): return _p(s, "93")
def blue(s):   return _p(s, "94")
def magenta(s):return _p(s, "95")
def cyan(s):   return _p(s, "96")
def bold(s):   return _p(s, "1")
def dim(s):    return _p(s, "90")

def ok(msg):    print(green("[+] ") + msg)
def fail(msg):  print(red("[-] ") + msg)
def info(msg):  print(cyan("[*] ") + msg)
def warn(msg):  print(yellow("[!] ") + msg)

BANNER = r"""
  ____ _   _  ___  ____  _____ _   _ ____    _    ____ ___
 / ___| | | |/ _ \|  _ \| ____| \ | |  _ \  / \  |  _ \_ _|
| |   | |_| | | | | |_) |  _| |  \| | |_) |/ _ \ | |_) | |
| |___|  _  | |_| |  _ <| |___| |\  |  __ / ___ \|  __/| |
 \____|_| |_|\___/|_| \_\_____|_| \_|_|  /_/   \_\_|  |___|
"""
SUBTITLE = "   Learn Python | Hacker's toolbox | Challenges | Playground"

def header(text):
    print("\n" + bold(cyan("=== " + text + " " + "=" * max(3, 60 - len(text)))))

def show_banner():
    print(cyan(BANNER))
    print(yellow(SUBTITLE))
    print(dim("  v{} | {} | educational use only\n".format(
        __version__, datetime.now().strftime("%Y-%m-%d %H:%M"))))

LEGAL_NOTE = ("[!] Reminder: only scan / test systems you own or have "
              "written permission to test (e.g. 127.0.0.1, your lab VM, "
              "scanme.nmap.org). Unauthorized access is illegal.")

# ----------------------------------------------------------------
# Small generic utilities
# ----------------------------------------------------------------
def printable_ratio(raw_bytes):
    """Fraction of bytes that are printable ASCII / whitespace."""
    if not raw_bytes:
        return 0.0
    good = sum(1 for b in raw_bytes if 32 <= b < 127 or b in (9, 10, 13))
    return good / len(raw_bytes)

def looks_like_flag(raw_bytes):
    try:
        t = raw_bytes.decode("utf-8", "ignore").lower()
        return ("flag{" in t) or ("ctf{" in t) or ("key{" in t)
    except Exception:
        return False

def clip(text, n=300):
    text = str(text).replace("\n", "\\n")
    return text if len(text) <= n else text[:n] + "..."

def shannon_entropy(data):
    """Shannon entropy (0..8 bits/byte for bytes input)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())

def human_time(seconds):
    if seconds < 1:
        return "instantly"
    units = [("second", "seconds", 60), ("minute", "minutes", 60),
             ("hour", "hours", 24), ("day", "days", 365),
             ("year", "years", 1000), ("century", "centuries", None)]
    value = seconds
    for singular, plural, limit in units:
        if limit is None or value < limit:
            if value < 10:
                label = singular if 0.9 <= value < 1.1 else plural
                return "{:.1f} {}".format(value, label)
            return "{:,.0f} {}".format(value, plural)
        value /= limit
    return "billions of years"

def norm(s):
    """Default answer normalization: trim + collapse whitespace."""
    return re.sub(r"\s+", " ", s.strip().casefold())

def aggressive_norm(s):
    """For 'type the payload' answers: ignore case, spaces and quotes."""
    return re.sub(r"[\s'\"]+", "", s).casefold()

# ----------------------------------------------------------------
# Built-in wordlist (small demo list -- use rockyou.txt for real)
# ----------------------------------------------------------------
COMMON_PASSWORDS = [
    "123456", "password", "123456789", "12345678", "12345", "1234567",
    "qwerty", "abc123", "football", "monkey", "letmein", "dragon",
    "111111", "iloveyou", "admin", "welcome", "login", "princess",
    "solo", "master", "hello", "freedom", "whatever", "qazwsx",
    "trustno1", "batman", "superman", "sunshine", "jordan23", "harley",
    "ranger", "buster", "hunter", "thomas", "robert", "soccer",
    "hockey", "killer", "george", "sexy", "andrew", "charlie",
    "jordan", "jennifer", "123qwe", "asdfgh", "zxcvbnm", "hacker",
    "security", "cyber", "pentest", "root", "toor", "kalilinux",
    "changeme", "secret", "summer", "winter", "spring", "autumn",
    "password1", "password123", "p@ssw0rd", "passw0rd", "test123",
    "guest", "user", "default", "administrator", "letmein123",
    "starwars", "cheese", "ninja", "mustang", "access", "michael",
    "shadow", "ashley", "bailey", "passwrd", "matrix", "internet",
    "service", "canada", "hello123", "ranger1", "purple", "angel",
    "pepper", "zaq12wsx", "1q2w3e4r", "qwer1234", "temp", "oracle",
    "mysql", "postgres", "raspberry", "diamond", "samsung", "google",
    "computer", "whatever1", "chocolate", "cookie", "flower", "ferrari",
    "mercedes", "corvette", "banana", "beer", "coffee", "money",
    "freedom1", "america", "dallas", "boston", "london", "paris",
]

# =================================================================
# SECTION 1 -- ENCODING / DECODING
# =================================================================
FORMATS = ["b64", "b32", "hex", "bin", "dec", "url", "rot13", "reverse", "b58"]
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58decode(s):
    n = 0
    for ch in s:
        if ch not in B58_ALPHABET:
            raise ValueError("invalid base58 character: " + repr(ch))
        n = n * 58 + B58_ALPHABET.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw

def b58encode(b):
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, rem = divmod(n, 58)
        out = B58_ALPHABET[rem] + out
    pad = len(b) - len(b.lstrip(b"\x00"))
    return "1" * pad + out

def do_encode(fmt, text):
    data = text.encode("utf-8")
    if fmt == "b64":   return base64.b64encode(data).decode()
    if fmt == "b32":   return base64.b32encode(data).decode()
    if fmt == "hex":   return data.hex()
    if fmt == "bin":   return " ".join(format(b, "08b") for b in data)
    if fmt == "dec":   return " ".join(str(b) for b in data)
    if fmt == "url":   return urlparse.quote(text, safe="")
    if fmt == "rot13": return codecs_rot13(text)
    if fmt == "reverse": return text[::-1]
    if fmt == "b58":   return b58encode(data)
    raise ValueError("unknown format: " + fmt)

def codecs_rot13(text):
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - ord("a") + 13) % 26 + ord("a")))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - ord("A") + 13) % 26 + ord("A")))
        else:
            out.append(ch)
    return "".join(out)

def do_decode(fmt, data):
    data = data.strip()
    if fmt == "b64":
        padded = data.replace("\n", "").replace(" ", "")
        padded += "=" * (-len(padded) % 4)
        return base64.b64decode(padded, validate=True).decode("utf-8", "replace")
    if fmt == "b32":
        padded = data.replace(" ", "") + "=" * (-len(data.replace(" ", "")) % 8)
        return base64.b32decode(padded.upper()).decode("utf-8", "replace")
    if fmt == "hex":
        return bytes.fromhex(re.sub(r"\s+", "", data)).decode("utf-8", "replace")
    if fmt == "bin":
        bits = re.sub(r"[^01]", "", data)
        return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8)
                     ).decode("utf-8", "replace")
    if fmt == "dec":
        nums = [int(x) for x in re.split(r"[^0-9]+", data) if x != ""]
        return bytes(nums).decode("utf-8", "replace")
    if fmt == "url":
        return urlparse.unquote(data)
    if fmt == "rot13":
        return codecs_rot13(data)
    if fmt == "reverse":
        return data[::-1]
    if fmt == "b58":
        return b58decode(re.sub(r"\s+", "", data)).decode("utf-8", "replace")
    raise ValueError("unknown format: " + fmt)

def cmd_encode(args):
    try:
        result = do_encode(args.format, args.text)
    except Exception as exc:
        return fail("could not encode: {}".format(exc))
    header("Encoded ({})".format(args.format))
    print(green(result))

def cmd_decode(args):
    try:
        result = do_decode(args.format, args.data)
    except Exception as exc:
        return fail("could not decode: {}".format(exc))
    header("Decoded ({})".format(args.format))
    print(green(result))

def cmd_auto(args):
    """Try every decoder and rank the outputs by how 'readable' they look."""
    data = args.data.strip()
    candidates = []
    trials = [
        ("base64", lambda d: do_decode("b64", d)),
        ("base32", lambda d: do_decode("b32", d)),
        ("hex",    lambda d: do_decode("hex", d)),
        ("binary", lambda d: do_decode("bin", d)),
        ("decimal",lambda d: do_decode("dec", d)),
        ("url",    lambda d: do_decode("url", d) if "%" in d else (_ for _ in ()).throw(ValueError)),
        ("base58", lambda d: do_decode("b58", d)),
        ("rot13",  lambda d: do_decode("rot13", d)),
        ("reverse",lambda d: do_decode("reverse", d)),
    ]
    for name, fn in trials:
        try:
            out = fn(data)
            raw = out.encode("utf-8", "ignore")
            score = printable_ratio(raw) + (1.0 if looks_like_flag(raw) else 0.0)
            candidates.append((score, name, out))
        except Exception:
            continue
    candidates.sort(reverse=True)
    if not candidates:
        return fail("every decoder failed -- is it encrypted rather than encoded?")
    header("Auto-decode candidates (best first)")
    for score, name, out in candidates:
        flag_hit = "  <-- looks like a flag!" if looks_like_flag(out.encode()) else ""
        mark = green("[{}]".format(name.ljust(7)))
        print("  {} {}{}".format(mark, clip(out, 200), yellow(flag_hit)))
    info("Re-run with: cyberkit decode <format> <data> to decode cleanly.")

# =================================================================
# SECTION 2 -- HASHING
# =================================================================
HASH_ALGOS = ["md5", "sha1", "sha256", "sha512", "sha3_256", "blake2b"]

def hash_bytes(data, algo):
    return hashlib.new(algo, data).hexdigest()

def cmd_hash(args):
    if args.file:
        try:
            with open(args.file, "rb") as fh:
                data = fh.read()
            label = os.path.basename(args.file)
        except OSError as exc:
            return fail("cannot read file: {}".format(exc))
    else:
        if args.text is None:
            return fail("give me text or --file PATH")
        data = args.text.encode("utf-8")
        label = clip(args.text, 60)
    algos = HASH_ALGOS if args.algo == "all" else [args.algo]
    header("Hashes of: {}".format(label))
    print(dim("  (file size: {} bytes)".format(len(data))) if args.file else "")
    for algo in algos:
        try:
            digest = hash_bytes(data, algo)
        except Exception as exc:
            fail("{}: {}".format(algo, exc))
            continue
        print("  {:9} {}".format(cyan(algo), green(digest)))
    if args.algo == "md5" or args.algo == "sha1":
        warn("MD5/SHA-1 are broken for security purposes -- fine for CTFs, "
             "use SHA-256+ for real systems.")

HASH_LEN_TO_ALGO = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256",
                    96: "sha384", 128: "sha512"}

def mutations(word):
    """Common human tweaks to try on top of the raw wordlist entry."""
    yield word
    yield word.lower()
    yield word.upper()
    yield word.capitalize()
    yield word + "1"
    yield word + "123"
    yield word + "!"
    yield word.capitalize() + "!"

def cmd_crack(args):
    h = args.hash.strip().lower()
    algo = HASH_LEN_TO_ALGO.get(len(h))
    if not algo or not re.fullmatch(r"[0-9a-f]+", h):
        return fail("that does not look like a supported hex digest "
                    "(md5/sha1/sha256/sha512 supported)")
    info("Detected algorithm: " + bold(algo))
    print(dim(LEGAL_NOTE))
    if args.wordlist:
        try:
            fh = open(args.wordlist, "r", encoding="utf-8", errors="ignore")
        except OSError as exc:
            return fail("cannot open wordlist: {}".format(exc))
        info("Loading wordlist: {} (this streams line by line)".format(args.wordlist))
    else:
        fh = COMMON_PASSWORDS
        info("Using built-in list of {} common passwords (use -w rockyou.txt "
             "for real wordlists)".format(len(COMMON_PASSWORDS)))
    start = time.time()
    attempts = 0
    found = None
    try:
        for line in fh:
            word = line.rstrip("\r\n")
            if not word:
                continue
            for candidate in mutations(word):
                attempts += 1
                if hash_bytes(candidate.encode("utf-8"), algo) == h:
                    found = candidate
                    break
            if found:
                break
    finally:
        if hasattr(fh, "close"):
            fh.close()
    elapsed = time.time() - start
    if found:
        ok("CRACKED!  {}  =  {}".format(bold(found), algo))
        print("     hash : " + h)
        print("     attempts : {} in {:.2f}s".format(attempts, elapsed))
    else:
        fail("not cracked ({} attempts in {:.2f}s). Try a bigger wordlist, "
             "e.g. -w /usr/share/wordlists/rockyou.txt".format(attempts, elapsed))

# =================================================================
# SECTION 3 -- CLASSICAL CIPHERS
# =================================================================
def caesar_shift(text, shift):
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - ord("a") + shift) % 26 + ord("a")))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - ord("A") + shift) % 26 + ord("A")))
        else:
            out.append(ch)
    return "".join(out)

def cmd_caesar(args):
    if args.brute or args.shift is None:
        header("Caesar brute force (all 25 shifts)")
        for shift in range(1, 26):
            print("  {:2}: {}".format(shift, caesar_shift(args.text, -shift)))
        info("Look for the readable line, then use --shift N to confirm.")
    else:
        header("Caesar shift = {}".format(args.shift))
        print(green(caesar_shift(args.text, args.shift)))

def cmd_rot13(args):
    header("ROT13")
    print(green(codecs_rot13(args.text)))

def vigenere(text, key, decrypt=False):
    keystream = [ord(c.upper()) - 65 for c in key if c.isalpha()]
    if not keystream:
        raise ValueError("key needs at least one letter")
    out, i = [], 0
    for ch in text:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            shift = keystream[i % len(keystream)]
            if decrypt:
                shift = -shift
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            i += 1
        else:
            out.append(ch)
    return "".join(out)

def cmd_vigenere(args):
    try:
        result = vigenere(args.text, args.key, decrypt=args.decrypt)
    except ValueError as exc:
        return fail(str(exc))
    header("Vigenere {} (key: {})".format("decrypt" if args.decrypt else "encrypt", args.key))
    print(green(result))

def xor_bytes(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def cmd_xor(args):
    if args.decrypt:
        try:
            if args.b64:
                raw = base64.b64decode(args.data + "=" * (-len(args.data) % 4))
            else:
                raw = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", args.data))
        except Exception as exc:
            return fail("bad ciphertext (expect hex, or --b64): {}".format(exc))
    else:
        raw = args.data.encode("utf-8")
    key = args.key.encode("utf-8")
    out = xor_bytes(raw, key)
    header("XOR key={!r}".format(args.key))
    if args.decrypt:
        print(green(out.decode("utf-8", "replace")))
    else:
        chosen = base64.b64encode(out).decode() if args.b64 else out.hex()
        print(green(chosen))
    info("XOR is symmetric: encrypting twice with the same key restores the original.")

def cmd_atbash(args):
    table = str.maketrans(string.ascii_lowercase + string.ascii_uppercase,
                          string.ascii_lowercase[::-1] + string.ascii_uppercase[::-1])
    header("Atbash (A<->Z)")
    print(green(args.text.translate(table)))

# =================================================================
# SECTION 4 -- PASSWORD ANALYSIS
# =================================================================
LEET = str.maketrans("4@8!1032$7+", "aabiloezstt")  # de-leet: 4,@->a 8->b !->i 1->l 0->o 3->e 2->z $->s 7,+->t
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]

def password_issues(pw):
    issues = []
    lower = pw.lower()
    deleet = lower.translate(LEET)
    if lower in COMMON_PASSWORDS or deleet in COMMON_PASSWORDS:
        issues.append("appears in the common-password list (cracked in the first second)")
    for row in KEYBOARD_ROWS:
        if row in lower or row[::-1] in lower:
            issues.append("contains a keyboard run ('{}')".format(row))
            break
    for i in range(len(lower) - 3):
        chunk = lower[i:i + 4]
        if chunk.isalpha() and all(ord(b) - ord(a) == 1 for a, b in zip(chunk, chunk[1:])):
            issues.append("contains an alphabet sequence ('{}')".format(chunk))
            break
        if chunk.isdigit() and all(int(b) - int(a) == 1 for a, b in zip(chunk, chunk[1:])):
            issues.append("contains a digit sequence ('{}')".format(chunk))
            break
    if re.search(r"(.)\1{2,}", pw):
        issues.append("contains repeated characters")
    if re.fullmatch(r".*(19|20)\d{2}", pw):
        issues.append("ends with what looks like a year")
    return issues

def cmd_passwd(args):
    pw = args.password
    classes = {
        "lowercase": any(c in string.ascii_lowercase for c in pw),
        "uppercase": any(c in string.ascii_uppercase for c in pw),
        "digits":    any(c in string.digits for c in pw),
        "symbols":   any(c not in string.ascii_letters + string.digits for c in pw),
    }
    pool = 0
    if classes["lowercase"]: pool += 26
    if classes["uppercase"]: pool += 26
    if classes["digits"]:    pool += 10
    if classes["symbols"]:   pool += 33
    entropy = len(pw) * math.log2(pool) if pool else 0.0

    header("Password audit (never sent anywhere -- runs locally)")
    print("  length       : {}".format(len(pw)))
    print("  character set: " + ", ".join(k for k, v in classes.items() if v))
    print("  pool size    : {} chars -> entropy ~ {:.1f} bits".format(pool, entropy))

    issues = password_issues(pw)
    for issue in issues:
        warn(issue)

    common = any("common-password" in i for i in issues)
    if common or entropy < 28:
        verdict, color = "VERY WEAK", red
    elif entropy < 36:
        verdict, color = "WEAK", red
    elif entropy < 60:
        verdict, color = "FAIR", yellow
    elif entropy < 80:
        verdict, color = "STRONG", green
    else:
        verdict, color = "VERY STRONG", green
    if issues and verdict in ("STRONG", "VERY STRONG"):
        verdict, color = "WEAKENED BY PATTERNS", yellow
    print("  verdict      : " + bold(color(verdict)))

    print("\n  estimated time to brute force:")
    for label, rate in (("offline GPU (~100 billion/sec)", 1e11),
                        ("online, throttled (~10k/sec)", 1e4)):
        seconds = (2 ** entropy) / rate
        print("    {:36} {}".format(label + ":", human_time(seconds)))
    tips = []
    if len(pw) < 12: tips.append("use 12+ characters")
    if not all(classes.values()): tips.append("mix upper/lower/digits/symbols")
    if issues: tips.append("avoid dictionary words, sequences and repeats")
    if tips:
        info("Tips: " + "; ".join(tips))

def cmd_genpass(args):
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if not args.no_symbols:
        pools.append("!@#$%^&*()-_=+[]{};:,.<>?/")
    if args.no_ambiguous:
        ambiguous = set("O0oIl1|`'\";:,.")
        pools = ["".join(c for c in pool if c not in ambiguous) for pool in pools]
    alphabet = "".join(pools)
    rng = secrets.SystemRandom()
    header("Generated passwords (entropy ~{:.0f} bits)".format(
        args.length * math.log2(len(alphabet))))
    for _ in range(args.count):
        # guarantee one char from each class, then fill and shuffle
        pw_chars = [rng.choice(pool) for pool in pools]
        pw_chars += [rng.choice(alphabet) for _ in range(args.length - len(pw_chars))]
        rng.shuffle(pw_chars)
        print("  " + green("".join(pw_chars)))
    dim_note = dim("  generated with the 'secrets' module (cryptographically secure)")
    print(dim_note)

# =================================================================
# SECTION 5 -- NETWORK RECON (use only on authorized targets!)
# =================================================================
TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 123, 135, 139, 143, 161,
             389, 443, 445, 465, 587, 631, 993, 995, 1433, 1723, 3306,
             3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017]

SERVICES = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
            53: "domain/dns", 67: "dhcp", 69: "tftp", 80: "http",
            88: "kerberos", 110: "pop3", 111: "rpcbind", 123: "ntp",
            135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp",
            389: "ldap", 443: "https", 445: "smb", 465: "smtps",
            514: "syslog", 587: "submission", 631: "ipp/cups",
            993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
            1723: "pptp", 2049: "nfs", 3306: "mysql", 3389: "rdp",
            5432: "postgresql", 5555: "adb", 5900: "vnc", 6379: "redis",
            8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
            8888: "http-alt", 9200: "elasticsearch", 27017: "mongodb"}

def parse_ports(spec):
    """'80,443' or '1-1024' or 'top' -> sorted list of ints."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            if not (lo.isdigit() and hi.isdigit()):
                raise ValueError("bad range: " + part)
            if not (1 <= int(lo) <= 65535 and 1 <= int(hi) <= 65535):
                raise ValueError("ports must be 1-65535")
            ports.update(range(int(lo), int(hi) + 1))
        elif part.isdigit():
            if not 1 <= int(part) <= 65535:
                raise ValueError("ports must be 1-65535")
            ports.add(int(part))
        elif part == "top":
            ports.update(TOP_PORTS)
        else:
            raise ValueError("bad port spec: " + part)
    return sorted(ports)

def tcp_connect_scan(host, port, timeout):
    """Returns (port, open?, banner-or-None). Single TCP connect probe."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = None
            try:
                sock.settimeout(1.0)
                first = sock.recv(256)
                if not first:
                    # nothing sent -> nudge with a benign HTTP probe
                    sock.sendall(b"HEAD / HTTP/1.1\r\nHost: {h}\r\n\r\n"
                                 .replace(b"{h}", host.encode()))
                    first = sock.recv(256)
                if first:
                    banner = first.decode("utf-8", "replace").strip().splitlines()[0][:120]
            except (socket.timeout, ConnectionError, OSError):
                pass
            return port, True, banner
    except (socket.timeout, ConnectionRefusedError, PermissionError, OSError):
        return port, False, None

def cmd_scan(args):
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        return fail(str(exc))
    try:
        ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        return fail("could not resolve host: " + args.host)
    header("TCP connect scan: {} ({})".format(args.host, ip))
    print("  ports: {} | timeout: {}s | workers: 200".format(
        len(ports), args.timeout))
    print(dim("  " + LEGAL_NOTE))
    open_ports = []
    start = time.time()
    with ThreadPoolExecutor(max_workers=200) as pool:
        futures = {pool.submit(tcp_connect_scan, ip, p, args.timeout): p
                   for p in ports}
        for fut in as_completed(futures):
            port, is_open, banner = fut.result()
            if is_open:
                svc = SERVICES.get(port, "unknown")
                line = "  {:6} {} {}".format(port, green("OPEN"), cyan(svc))
                if banner:
                    line += dim("  | " + clip(banner, 80))
                print(line)
                open_ports.append(port)
    elapsed = time.time() - start
    print("\n  {} open / {} scanned in {:.1f}s".format(
        green(str(len(open_ports))), len(ports), elapsed))
    if open_ports:
        info("Each open port is a potential attack surface -- check the "
             "service versions next (banner grab above).")

def cmd_banner(args):
    header("Banner grab: {}:{}".format(args.host, args.port))
    print(dim("  " + LEGAL_NOTE))
    try:
        with socket.create_connection((args.host, args.port), timeout=args.timeout) as s:
            s.settimeout(args.timeout)
            try:
                data = s.recv(1024)
            except socket.timeout:
                s.sendall("HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n"
                          .format(args.host).encode())
                data = s.recv(1024)
        if data:
            print(green(data.decode("utf-8", "replace").strip()))
        else:
            warn("no banner returned (port open but silent)")
    except (socket.timeout, OSError) as exc:
        fail("could not grab banner: {}".format(exc))

def cmd_subnet(args):
    try:
        net = ipaddress.ip_network(args.cidr, strict=False)
    except ValueError as exc:
        return fail("bad CIDR: {}".format(exc))
    # first/last usable host computed arithmetically (a /8 has 16M+ hosts --
    # never materialize the list!)
    step = 1 if net.num_addresses > 2 else 0
    first = str(ipaddress.ip_address(int(net.network_address) + step))
    last = str(ipaddress.ip_address(int(net.broadcast_address) - step))
    header("Subnet: {}".format(net))
    rows = [
        ("Network",   str(net.network_address)),
        ("Broadcast", str(net.broadcast_address)),
        ("Netmask",   str(net.netmask)),
        ("Wildcard",  str(net.hostmask)),
        ("First host", first),
        ("Last host", last),
        ("Total addresses", "{:,}".format(net.num_addresses)),
        ("Usable hosts", "{:,}".format(max(0, net.num_addresses - 2))),
        ("Type", "private" if net.is_private else "public"),
    ]
    for label, value in rows:
        print("  {:18} {}".format(label + ":", green(value)))
    if args.ip:
        try:
            addr = ipaddress.ip_address(args.ip)
        except ValueError as exc:
            return fail("bad ip: {}".format(exc))
        inside = addr in net
        print("  {:18} {}".format(args.ip + " in subnet:",
                                  green("YES") if inside else red("NO")))

SECURITY_HEADERS = {
    "Content-Security-Policy": "strongly recommended: mitigates XSS",
    "Strict-Transport-Security": "forces HTTPS (HSTS)",
    "X-Content-Type-Options": "stops MIME sniffing (nosniff)",
    "X-Frame-Options": "prevents clickjacking framing",
    "Referrer-Policy": "limits referrer data leakage",
    "Permissions-Policy": "restricts browser features",
}

def cmd_headers(args):
    url = args.url
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    header("HTTP response headers: " + url)
    print(dim("  " + LEGAL_NOTE))
    req = Request(url, headers={"User-Agent": "CyberKit/1.0 (educational)"})
    try:
        if ssl is not None and args.nosslcheck:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            resp = urlopen(req, timeout=10, context=ctx)
        else:
            resp = urlopen(req, timeout=10)
    except Exception as exc:
        return fail("request failed: {}".format(exc))
    with resp:
        status = getattr(resp, "status", resp.getcode())
        print("  status: {} {}".format(
            green(str(status)) if status < 400 else red(str(status)),
            resp.headers.get("Server", "")))
        print()
        present = {}
        for key, value in resp.headers.items():
            print("  {}: {}".format(cyan(key), value))
            present[key.lower()] = value
        # cookie flags
        cookies = resp.headers.get_all("Set-Cookie") or []
        for cookie in cookies:
            missing = [f for f in ("HttpOnly", "Secure", "SameSite")
                       if f.lower() not in cookie.lower()]
            if missing:
                warn("cookie missing flags: {} -> {!r}".format(
                    "/".join(missing), clip(cookie, 90)))
    print()
    missing = 0
    for name, why in SECURITY_HEADERS.items():
        if name.lower() in present:
            ok("has {}: {}".format(name, why))
        else:
            fail("MISSING {}: {}".format(name, why))
            missing += 1
    print("\n  security headers present: {}/{}".format(
        len(SECURITY_HEADERS) - missing, len(SECURITY_HEADERS)))
    if status == 200 and url.startswith("http://"):
        warn("site served over plain HTTP")

# =================================================================
# SECTION 6 -- DEFENSIVE / BLUE-TEAM TOOLS
# =================================================================
FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from "
                     r"(\d{1,3}(?:\.\d{1,3}){3})")
INVALID_RE = re.compile(r"Invalid user (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")
OK_RE = re.compile(r"Accepted \S+ for (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")
BREAKIN_RE = re.compile(r"maximum authentication attempts exceeded.*from "
                        r"(\d{1,3}(?:\.\d{1,3}){3})")

def cmd_logparse(args):
    path = args.file
    try:
        fh = open(path, "r", encoding="utf-8", errors="replace")
    except OSError as exc:
        return fail("cannot read log: {}".format(exc))
    fails = Counter()          # ip -> failed count
    users = Counter()          # username -> targeted count
    success = []               # (ip, user)
    breaks = Counter()
    total = 0
    first_ts, last_ts = None, None
    with fh:
        for line in fh:
            total += 1
            ts = line[:15] if re.match(r"^[A-Z][a-z]{2} [ 0-9]\d", line) else None
            if ts and first_ts is None:
                first_ts = ts
            if ts:
                last_ts = ts
            m = FAIL_RE.search(line)
            if m:
                users[m.group(1)] += 1
                fails[m.group(2)] += 1
                continue
            m = INVALID_RE.search(line)
            if m:
                users[m.group(1)] += 1
                fails[m.group(2)] += 1
                continue
            m = BREAKIN_RE.search(line)
            if m:
                breaks[m.group(1)] += 1
                continue
            m = OK_RE.search(line)
            if m:
                success.append((m.group(2), m.group(1)))
    suspects = {ip: n for ip, n in fails.items() if n >= args.threshold}
    header("Log analysis: " + path)
    print("  lines parsed      : {}".format(total))
    print("  failed attempts   : {}".format(red(str(sum(fails.values())))))
    print("  successful logins : {}".format(green(str(len(success)))))
    print("  unique source IPs : {}".format(len(fails) + len({ip for ip, _ in success})))
    if first_ts:
        print("  time span         : {} .. {}".format(first_ts.strip(), last_ts.strip()))

    if fails:
        print("\n  " + bold("Top source IPs by failed attempts:"))
        for ip, n in fails.most_common(10):
            flag = red("  <-- BRUTE-FORCE SUSPECT" if ip in suspects else "")
            print("    {:16} {:>4} failed{}".format(ip, n, flag))
    if users:
        print("\n  " + bold("Most targeted accounts:"))
        for user, n in users.most_common(5):
            print("    {:20} {:>4} attempts".format(user, n))
    hits = [(ip, u) for ip, u in success if ip in suspects]
    if hits:
        print("\n  " + bold(red("CRITICAL -- successful login from suspect IP:")))
        for ip, u in hits:
            print("    {} logged in as {!r}".format(red(ip), u))
    if suspects:
        print("\n  " + bold("Suggested response:"))
        print("    1. block {} at the firewall".format(
            ", ".join(sorted(suspects))))
        print("    2. rotate credentials for targeted accounts")
        print("    3. enable key-only SSH auth + fail2ban")
    else:
        info("no source IP reached the brute-force threshold ({})".format(
            args.threshold))

def cmd_entropy(args):
    if args.file:
        try:
            with open(args.file, "rb") as fh:
                data = fh.read(2_000_000)
            label = "file: {} ({} bytes)".format(args.file, len(data))
        except OSError as exc:
            return fail("cannot read file: {}".format(exc))
    else:
        data = (args.text or "").encode("utf-8")
        label = "text ({} bytes)".format(len(data))
    h = shannon_entropy(data)
    printable = printable_ratio(data)
    header("Shannon entropy")
    print("  " + label)
    print("  entropy        : {:.3f} bits/byte (max 8.0)".format(h))
    print("  unique bytes   : {}".format(len(set(data))))
    print("  printable ratio: {:.1%}".format(printable))
    if printable > 0.95 and h < 5.0:
        verdict = "plain text / source code"
    elif h < 3:
        verdict = "very repetitive data"
    elif h < 6.5:
        verdict = "mixed / binary data"
    elif h < 7.5:
        verdict = "compressed data?"
    else:
        verdict = "high -- likely encrypted or compressed (malware/packing indicator)"
    print("  verdict        : " + yellow(verdict))

def cmd_strings(args):
    try:
        with open(args.file, "rb") as fh:
            data = fh.read(8_000_000)
    except OSError as exc:
        return fail("cannot read file: {}".format(exc))
    header("Strings >= {} chars: {}".format(args.min, args.file))
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % args.min)
    found_flags = []
    count = 0
    limit = getattr(args, "limit", 100)
    for m in pattern.finditer(data):
        s = m.group().decode("ascii")
        count += 1
        if re.search(r"flag\{|ctf\{|key\{|password\s*=", s, re.I):
            found_flags.append((m.start(), s))
        if count <= limit:
            print("  {:08x}  {}".format(m.start(), s))
    print(dim("\n  {} strings total".format(count)))
    if found_flags:
        print(green("  interesting matches:"))
        for off, s in found_flags[:10]:
            print("    {:08x}  {}".format(off, yellow(clip(s, 120))))

# =================================================================
# SECTION 7 -- PAYLOAD CHEAT-SHEETS (educational reference)
# =================================================================
PAYLOADS = {
    "xss": ("Cross-Site Scripting -- inject script into pages others view", [
        ("<script>alert(1)</script>", "classic script tag -- first thing to test"),
        ("<img src=x onerror=alert(1)>", "event handler on a broken image (script tags often filtered)"),
        ("<svg onload=alert(1)>", "SVG vector, evades naive filters"),
        ('"><script>alert(1)</script>', "escapes out of an input attribute first"),
        ("javascript:alert(1)", "for href/src attributes"),
        ("<body onload=alert(1)>", "tag-based event handler"),
        ("'-alert(1)-'", "context: inside a JS string in the page"),
        ("<iframe src=javascript:alert(1)>", "iframe vector (legacy)"),
    ]),
    "sqli": ("SQL Injection -- manipulate database queries", [
        ("' OR '1'='1", "tautology -- classic auth bypass"),
        ("' OR 1=1 -- -", "auth bypass with comment"),
        ("admin'--", "comment out the password check"),
        ("' UNION SELECT NULL, version()-- -", "UNION attack to read data"),
        ("1' AND SLEEP(5)-- -", "time-based blind SQLi (page delays = true)"),
        ("1' AND 1=CAST((SELECT table_name FROM information_schema.tables LIMIT 1) AS int)-- -", "error-based enumeration"),
        ("'; DROP TABLE users-- -", "stacked query (destructive! labs only)"),
    ]),
    "cmdi": ("Command Injection -- execute OS commands via app input", [
        ("; id", "append command (semicolon)"),
        ("&& id", "run if the first command succeeds"),
        ("| id", "pipe output into a second command"),
        ("`id`", "backtick substitution"),
        ("$(id)", "command substitution (often unfiltered)"),
        ("%0aid", "newline trick when ; is blocked"),
        ("|| id #", "run only if first fails; # comments out the rest"),
    ]),
    "ssti": ("Server-Side Template Injection -- code execution via templates", [
        ("{{7*7}}", "Jinja2/Twig probe -- page shows 49 if vulnerable"),
        ("${7*7}", "Freemarker/Thymeleaf probe"),
        ("<%= 7*7 %>", "ERB (Ruby) probe"),
        ("{{config}}", "Jinja2 -- dump app configuration/secrets"),
        ("{{''.__class__.__mro__[1].__subclasses__()}}", "Jinja2 gadget chain hunting"),
    ]),
    "lfi": ("Local File Inclusion / Path Traversal -- read arbitrary files", [
        ("../../etc/passwd", "unix classic"),
        ("....//....//....//etc/passwd", "filter that strips one ../ per pass"),
        ("/var/log/apache2/access.log", "log poisoning target"),
        ("php://filter/convert.base64-encode/resource=index", "PHP wrapper to read source"),
        ("..\\..\\..\\windows\\win.ini", "windows variant"),
        ("/proc/self/environ", "environment variables via procfs"),
    ]),
    "nosql": ("NoSQL Injection -- MongoDB-style operator abuse", [
        ('{"$ne": ""}', "matches anything -- auth bypass"),
        ('{"$gt": ""}', "greater-than-empty also matches everything"),
        ('{"$regex": "^a"}', "character-by-character extraction"),
        ("admin'||''=='", "MongoDB string concatenation bypass"),
    ]),
}

def cmd_payloads(args):
    header("Payload cheat-sheet (CTF / authorized labs ONLY)")
    warn("Use these only in labs you own: HackTheBox, TryHackMe, DVWA, "
         "portswigger.net/web-security ...")
    if not args.category or args.category not in PAYLOADS:
        print("\n  categories: " + ", ".join(sorted(PAYLOADS)))
        if args.category:
            fail("unknown category: " + args.category)
        return
    title, items = PAYLOADS[args.category]
    print("\n  " + bold(magenta(title)) + "\n")
    width = max(len(p) for p, _ in items) + 2
    for payload, desc in items:
        print("    {} {}".format(green(payload.ljust(width)), dim(desc)))
    print()

# =================================================================
# SECTION 7.5 -- LEARN: Python for cybersecurity, from absolute zero
# =================================================================
import contextlib
import io as _io
import runpy

def run_user_script(path):
    """Run the user's script safely, capturing prints and final variables."""
    buf = _io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            ns = runpy.run_path(path, run_name="cyberkit_check")
        return ns, buf.getvalue(), None
    except SyntaxError as exc:
        return {}, "", "SyntaxError on line {}: {}".format(exc.lineno, exc.msg)
    except SystemExit:
        return {}, buf.getvalue(), "your code called exit()/quit() -- remove that"
    except Exception as exc:
        return {}, buf.getvalue(), "{}: {}".format(type(exc).__name__, exc)

def _make_temp_log(lines):
    import tempfile
    fd, path = tempfile.mkstemp(suffix=".log")
    os.write(fd, ("\n".join(lines) + "\n").encode())
    os.close(fd)
    return path

L5_SAMPLE = [
    "Mar 12 09:41:02 web sshd[2211]: Failed password for root from 203.0.113.7 port 41234 ssh2",
    "Mar 12 09:41:05 web sshd[2211]: Failed password for admin from 203.0.113.7 port 41236 ssh2",
    "Mar 12 09:41:09 web sshd[2233]: Failed password for root from 198.51.100.9 port 41240 ssh2",
]
L5_EXPECT = {"203.0.113.7": 2, "198.51.100.9": 1}

L8_LOG_LINES = [
    "Mar 1 10:00:01 srv sshd[101]: Failed password for root from 192.0.2.10 port 5001 ssh2",
    "Mar 1 10:00:04 srv sshd[101]: Failed password for root from 192.0.2.10 port 5002 ssh2",
    "Mar 1 10:00:08 srv sshd[101]: Failed password for admin from 192.0.2.10 port 5003 ssh2",
    "Mar 1 10:01:11 srv sshd[102]: Failed password for oracle from 198.51.100.77 port 6001 ssh2",
    "Mar 1 10:01:14 srv sshd[102]: Failed password for oracle from 198.51.100.77 port 6002 ssh2",
    "Mar 1 10:01:17 srv sshd[102]: Failed password for oracle from 198.51.100.77 port 6003 ssh2",
    "Mar 1 10:01:20 srv sshd[102]: Failed password for oracle from 198.51.100.77 port 6004 ssh2",
    "Mar 1 10:01:23 srv sshd[102]: Failed password for oracle from 198.51.100.77 port 6005 ssh2",
    "Mar 1 10:02:00 srv sshd[103]: Failed password for postgres from 203.0.113.5 port 7001 ssh2",
    "Mar 1 10:02:30 srv sshd[104]: Accepted password for alice from 203.0.113.5 port 7002 ssh2",
]
L8_EXPECT = ["192.0.2.10", "198.51.100.77"]

def _l5_count_check(ns, out):
    return ns["count_failed_ips"](L5_SAMPLE) == L5_EXPECT

def _l5_empty_check(ns, out):
    return ns["count_failed_ips"]([]) == {}

def _l6_read_check(ns, out):
    path = _make_temp_log(["alpha", "beta"])
    try:
        return ns["read_lines"](path) == ["alpha", "beta"]
    finally:
        os.unlink(path)

def _l6_missing_check(ns, out):
    return ns["read_lines"]("/tmp/no_such_log_cyberkit_xyz.log") == []

def _l8_find_check(ns, out):
    path = _make_temp_log(L8_LOG_LINES)
    try:
        return ns["suspect_ips"](path, 3) == L8_EXPECT
    finally:
        os.unlink(path)

def _l8_default_check(ns, out):
    path = _make_temp_log(L8_LOG_LINES)
    try:
        return ns["suspect_ips"](path) == L8_EXPECT
    finally:
        os.unlink(path)

def _l8_missing_check(ns, out):
    return ns["suspect_ips"]("/tmp/no_such_log_cyberkit_xyz.log", 3) == []

def _call(fn, ns, out):
    try:
        return bool(fn(ns, out))
    except Exception:
        return False

LESSONS = [
    {
        "n": 1, "title": "Hello, hacker", "slug": "hello_hacker",
        "concepts": ["print", "variables", "f-strings", "comments"],
        "teach": "Programs are recipes: steps the computer follows.\n"
                 "A VARIABLE is a labeled box that stores a value:\n\n"
                 "    target = \"10.10.10.5\"     # text (a string)\n"
                 "    port = 22                  # a whole number (an int)\n\n"
                 "print(...) shows things on screen. An F-STRING builds text\n"
                 "around variables -- put f before the quote and {var} inside:\n\n"
                 "    print(f\"Scanning {target} on port {port}\")\n\n"
                 "Lines starting with # are COMMENTS -- notes for humans,\n"
                 "ignored by Python. Write them constantly.",
        "example": 'target = "10.10.10.5"\n'
                   "port = 22\n"
                   "print(\"Scanning\", target, \"on port\", port)   # commas work\n"
                   "print(f\"Scanning {target} on port {port}\")    # f-string: cleaner\n"
                   "# TODO: write your recon report below",
        "task": "In your file:\n"
                "  1. create a variable ip with the text \"192.168.1.10\"\n"
                "  2. create a variable port with the NUMBER 22 (no quotes!)\n"
                "  3. create a variable service with the text \"ssh\"\n"
                "  4. print EXACTLY this line using ONE print and an f-string:\n"
                "     Scanning 192.168.1.10 on port 22 (ssh)",
        "starter": '# LESSON 1 -- your first recon report\n'
                   '# TODO 1: make a variable called ip with the text "192.168.1.10"\n'
                   '# TODO 2: make a variable called port with the number 22\n'
                   '# TODO 3: make a variable called service with the text "ssh"\n'
                   '# TODO 4: print EXACTLY: Scanning 192.168.1.10 on port 22 (ssh)\n'
                   '#         using one print with an f-string: print(f"...")\n'
                   '\n',
        "checks": [
            ("variable ip is \"192.168.1.10\"", lambda ns, out: ns.get("ip") == "192.168.1.10"),
            ("variable port is the number 22 (no quotes)", lambda ns, out: isinstance(ns.get("port"), int) and ns.get("port") == 22),
            ("variable service is \"ssh\"", lambda ns, out: ns.get("service") == "ssh"),
            ("prints: Scanning 192.168.1.10 on port 22 (ssh)", lambda ns, out: "Scanning 192.168.1.10 on port 22 (ssh)" in out),
        ],
        "hint": "An f-string looks like: print(f\"Scanning {ip} on port {port} ({service})\") -- "
                "the {curly braces} put your variables INTO the text.",
    },
    {
        "n": 2, "title": "Decisions", "slug": "decisions",
        "concepts": ["if / elif / else", "==", "in", "booleans"],
        "teach": "Programs make DECISIONS with if / elif (else-if) / else:\n\n"
                 "    if port == 443:          # == compares (single = assigns!)\n"
                 "        print(\"encrypted\")\n"
                 "    elif port in (21, 23):   # 'in' checks a whole group at once\n"
                 "        print(\"plaintext -- risky\")\n"
                 "    else:\n"
                 "        print(\"unknown\")\n\n"
                 "Indentation (4 spaces) is NOT decoration in Python -- it defines\n"
                 "which lines belong to the if. This trips up every beginner once.\n\n"
                 "Real security tools are full of decisions: classify a port,\n"
                 "flag a suspicious line, decide alert vs ignore.",
        "example": "port = 23\n"
                   "if port in (21, 23, 445):\n"
                   "    verdict = \"risky\"        # old, plaintext, or worm-spreaders\n"
                   "elif port in (80, 443):\n"
                   "    verdict = \"web\"\n"
                   "else:\n"
                   "    verdict = \"unknown\"\n"
                   "print(verdict)",
        "task": "Write a function risk(port) that RETURNS:\n"
                "  \"risky\"   for ports 21, 23, 445\n"
                "  \"web\"     for ports 80 and 443\n"
                "  \"unknown\" for everything else (including 22!)\n\n"
                "Functions are covered in depth next lesson -- for now copy\n"
                "this skeleton and put your if/elif/else inside:\n\n"
                "    def risk(port):\n"
                "        # your decision here\n"
                "        return ...",
        "starter": "# LESSON 2 -- classify ports like a scanner would\n"
                   "def risk(port):\n"
                   "    # TODO: if port is 21, 23 or 445  -> return \"risky\"\n"
                   "    # TODO: elif port is 80 or 443    -> return \"web\"\n"
                   "    # TODO: else                      -> return \"unknown\"\n"
                   "    pass  # replace this\n"
                   "\n"
                   "# quick self-test (optional):\n"
                   "# print(risk(23))    # should show: risky\n"
                   "# print(risk(443))   # should show: web\n"
                   "# print(risk(22))    # should show: unknown\n",
        "checks": [
            ("risk(23) == \"risky\"", lambda ns, out: "risk" in ns and ns["risk"](23) == "risky"),
            ("risk(445) == \"risky\"", lambda ns, out: ns["risk"](445) == "risky"),
            ("risk(80) == \"web\"", lambda ns, out: ns["risk"](80) == "web"),
            ("risk(443) == \"web\"", lambda ns, out: ns["risk"](443) == "web"),
            ("risk(22) == \"unknown\" (22 is fine, not in the risky list!)", lambda ns, out: ns["risk"](22) == "unknown"),
            ("risk(9999) == \"unknown\"", lambda ns, out: ns["risk"](9999) == "unknown"),
        ],
        "hint": "Group with 'in': if port in (21, 23, 445): return \"risky\". "
                "Remember: one = puts a value in, two == asks 'are these equal?'",
    },
    {
        "n": 3, "title": "Loops & lists", "slug": "loops",
        "concepts": ["lists", "for loops", "range", "append", "filtering"],
        "teach": "A LIST holds many values in order: ports = [22, 80, 443]\n"
                 "A FOR LOOP repeats steps once per item:\n\n"
                 "    for p in ports:\n"
                 "        print(p)\n\n"
                 "range(a, b) counts from a up to (NOT including) b.\n"
                 "Build lists with .append(): results.append(p)\n\n"
                 "The most useful pattern in security scripting is FILTER --\n"
                 "walk a list, keep only what matches, return the new list:\n\n"
                 "    suspicious = []\n"
                 "    for p in all_ports:\n"
                 "        if p in known_bad:\n"
                 "            suspicious.append(p)",
        "example": "ports = [22, 23, 80, 443, 8080]\n"
                   "for p in ports:                 # runs once per item\n"
                   "    if p < 100:                 # filter: keep small ports\n"
                   "        print(p, \"is a low port\")\n"
                   "\n"
                   "numbers = list(range(1, 4))     # [1, 2, 3] -- end excluded!\n"
                   "print(numbers)",
        "task": "Write two functions:\n"
                "  1. port_range(start, end) -- RETURNS the list of ports from\n"
                "     start to end INCLUSIVE. port_range(20, 23) -> [20, 21, 22, 23]\n"
                "     (careful: range() itself excludes the end!)\n"
                "  2. blocklisted(ports, blocklist) -- RETURNS a new list holding\n"
                "     only the ports that appear in blocklist, same order.\n"
                "     blocklisted([21, 22, 80, 445, 23], {23, 445}) -> [445, 23]\n"
                "     Use a for loop + append -- no shortcuts yet, build the habit.",
        "starter": "# LESSON 3 -- scanning ranges and filtering hits\n"
                   "def port_range(start, end):\n"
                   "    # TODO: return a list of every port from start to end INCLUSIVE\n"
                   "    # hint: range(start, end + 1) -- why the +1?\n"
                   "    pass\n"
                   "\n"
                   "def blocklisted(ports, blocklist):\n"
                   "    # TODO: start with result = []\n"
                   "    # TODO: for each port, if it is in blocklist, append it\n"
                   "    # TODO: return the result\n"
                   "    pass\n"
                   "\n"
                   "# print(port_range(20, 23))\n"
                   "# print(blocklisted([21, 22, 80, 445, 23], {23, 445}))\n",
        "checks": [
            ("port_range(20, 23) == [20, 21, 22, 23]", lambda ns, out: "port_range" in ns and ns["port_range"](20, 23) == [20, 21, 22, 23]),
            ("port_range(7, 7) == [7]", lambda ns, out: ns["port_range"](7, 7) == [7]),
            ("blocklisted([21,22,80,445,23], {23,445}) == [445, 23]", lambda ns, out: "blocklisted" in ns and ns["blocklisted"]([21, 22, 80, 445, 23], {23, 445}) == [445, 23]),
            ("blocklisted([22], {23}) == [] (nothing to keep)", lambda ns, out: ns["blocklisted"]([22], {23}) == []),
        ],
        "hint": "range(20, 23) gives [20, 21, 22] -- it stops BEFORE 23, so add 1. "
                "For filtering: create result = [] BEFORE the loop, append inside, return after.",
    },
    {
        "n": 4, "title": "Functions", "slug": "functions",
        "concepts": ["def", "return", "parameters", "reuse"],
        "teach": "A FUNCTION is a named, reusable block of code:\n\n"
                 "    def caesar_shift(text, shift):\n"
                 "        ...do the work...\n"
                 "        return result      # send the answer back to the caller\n\n"
                 "Everything indented under the def belongs to the function.\n"
                 "return is not print: return HANDS the value back so other code\n"
                 "can use it; print just shows it on screen.\n\n"
                 "Every real security tool is a pile of small functions:\n"
                 "parse(), score(), report(). Small and named beats long and scary.",
        "example": "def is_valid_port(n):\n"
                   "    return 1 <= n <= 65535      # comparisons chain in Python!\n"
                   "\n"
                   "print(is_valid_port(80))        # True\n"
                   "print(is_valid_port(99999))     # False\n"
                   "answer = is_valid_port(22)      # ...and can be stored",
        "task": "Your first REAL security function: caesar_shift(text, shift).\n"
                "Shift letters by 'shift' positions (wrap around z->a), keep\n"
                "uppercase as uppercase, and leave everything else untouched.\n"
                "Negative shifts must decrypt. Tests it must pass:\n"
                "  caesar_shift(\"abc\", 1)  -> \"bcd\"\n"
                "  caesar_shift(\"xyz\", 3)  -> \"abc\"   (wraps!)\n"
                "  caesar_shift(\"bcd\", -1) -> \"abc\"   (decrypts!)\n"
                "  caesar_shift(\"Ab Z!\", 1) -> \"Bc A!\" (case kept, ! untouched)\n\n"
                "Useful: ord(ch) gives a letter's number, chr(n) turns it back.\n"
                "For lowercase: chr((ord(ch) - ord('a') + shift) % 26 + ord('a'))",
        "starter": "# LESSON 4 -- build the Caesar cipher, like the pros' tools do\n"
                   "def caesar_shift(text, shift):\n"
                   "    \"\"\"Shift letters by 'shift'. Wraps z->a. Keeps case.\n"
                   "    Leaves spaces, digits and punctuation unchanged.\"\"\"\n"
                   "    result = \"\"\n"
                   "    for ch in text:\n"
                   "        # TODO: if 'a' <= ch <= 'z': shift within lowercase\n"
                   "        # TODO: elif 'A' <= ch <= 'Z': shift within uppercase\n"
                   "        # TODO: else: keep the character as-is\n"
                   "        result = result + new_char   # build the answer piece by piece\n"
                   "    return result\n"
                   "\n"
                   "# print(caesar_shift(\"abc\", 1))    # bcd\n"
                   "# print(caesar_shift(\"xyz\", 3))    # abc\n"
                   "# print(caesar_shift(\"Khoor\", -3)) # Hello\n",
        "checks": [
            ("caesar_shift(\"abc\", 1) == \"bcd\"", lambda ns, out: "caesar_shift" in ns and ns["caesar_shift"]("abc", 1) == "bcd"),
            ("caesar_shift(\"xyz\", 3) == \"abc\" (wraps around)", lambda ns, out: ns["caesar_shift"]("xyz", 3) == "abc"),
            ("caesar_shift(\"bcd\", -1) == \"abc\" (negative = decrypt)", lambda ns, out: ns["caesar_shift"]("bcd", -1) == "abc"),
            ("caesar_shift(\"Ab Z!\", 1) == \"Bc A!\" (case + symbols kept)", lambda ns, out: ns["caesar_shift"]("Ab Z!", 1) == "Bc A!"),
        ],
        "hint": "Inside the loop: if 'a' <= ch <= 'z': new_char = chr((ord(ch) - ord('a') + shift) % 26 + ord('a')). "
                "The % 26 makes it wrap. Copy that line and adapt it for uppercase.",
    },
    {
        "n": 5, "title": "Dictionaries & parsing", "slug": "dictionaries",
        "concepts": ["dicts", ".get", "counting", ".split", "strings"],
        "teach": "A DICTIONARY maps keys to values -- perfect for counting:\n\n"
                 "    counts = {}\n"
                 "    counts[ip] = counts.get(ip, 0) + 1   # .get = default 0 if new\n\n"
                 "Strings come with superpowers:\n"
                 "    line.split(\" from \")     # cut text into pieces\n"
                 "    piece.strip()             # trim spaces/newlines\n"
                 "    \"Failed\" in line          # substring check -> True/False\n\n"
                 "This lesson is the heart of blue-team scripting: read messy\n"
                 "text, extract the field you need, count it, act on it.",
        "example": "line = \"Failed password for root from 203.0.113.7 port 41234\"\n"
                   "after = line.split(\" from \")[1]   # '203.0.113.7 port 41234'\n"
                   "ip = after.split()[0]              # first word: the IP\n"
                   "print(ip)",
        "task": "Write count_failed_ips(lines) -- given a list of log lines,\n"
                "RETURN a dict {ip: failed_count} counting only lines that\n"
                "contain \"Failed password\". Example input:\n"
                "  \"... Failed password for root from 203.0.113.7 port 41234 ssh2\"\n"
                "Example output: {\"203.0.113.7\": 2, \"198.51.100.9\": 1}\n"
                "An empty input list must return {}.",
        "starter": "# LESSON 5 -- count brute-force attempts per IP (blue-team basics)\n"
                   "def count_failed_ips(lines):\n"
                   "    counts = {}\n"
                   "    for line in lines:\n"
                   "        # TODO 1: skip lines without \"Failed password\" (use 'in')\n"
                   "        # TODO 2: extract the IP: line.split(\" from \")[1].split()[0]\n"
                   "        # TODO 3: counts[ip] = counts.get(ip, 0) + 1\n"
                   "        pass\n"
                   "    return counts\n"
                   "\n"
                   "# demo = [\"Mar 12 09:41:02 web sshd[1]: Failed password for root from 203.0.113.7 port 41234 ssh2\"]\n"
                   "# print(count_failed_ips(demo))\n",
        "checks": [
            ("counts each IP from a real-looking log", _l5_count_check),
            ("empty list -> {} (empty dict)", _l5_empty_check),
        ],
        "hint": "Inside the loop: if \"Failed password\" not in line: continue. "
                "Then ip = line.split(\" from \")[1].split()[0]. Then the counting line from the lesson text.",
    },
    {
        "n": 6, "title": "Files & when things go wrong", "slug": "files",
        "concepts": ["open/with", "reading lines", "try/except"],
        "teach": "Real data lives in files. The safe Python way:\n\n"
                 "    with open(path) as f:          # closes the file for you\n"
                 "        for line in f:\n"
                 "            print(line.rstrip())   # strip the trailing newline\n\n"
                 "Files go missing, networks fail, users type nonsense. Handle it:\n\n"
                 "    try:\n"
                 "        risky_thing()\n"
                 "    except OSError:                # catch the failure\n"
                 "        print(\"could not read\")    # recover instead of crash\n\n"
                 "A tool that crashes on the first missing file is a toy.\n"
                 "A tool that degrades gracefully is a professional tool.",
        "example": "try:\n"
                   "    with open(\"auth.log\") as f:\n"
                   "        lines = [ln.rstrip() for ln in f]\n"
                   "except OSError:\n"
                   "    lines = []          # no file? no crash -- empty result\n"
                   "print(len(lines), \"lines\")",
        "task": "Write read_lines(path) that RETURNS a list of the file's\n"
                "lines with newline characters stripped:\n"
                "  file containing \"alpha\\nbeta\\n\"  ->  [\"alpha\", \"beta\"]\n"
                "If the file does not exist, RETURN [] instead of crashing.\n"
                "(Hint: wrap the open in try/except OSError.)",
        "starter": "# LESSON 6 -- read files without crashing\n"
                   "def read_lines(path):\n"
                   "    # TODO: try to open the file, collect stripped lines into a list\n"
                   "    # TODO: except OSError: return []\n"
                   "    pass\n",
        "checks": [
            ("reads a real file into a stripped list", _l6_read_check),
            ("missing file returns [] instead of crashing", _l6_missing_check),
        ],
        "hint": "lines = [] ... with open(path) as f: for line in f: lines.append(line.rstrip()) ... return lines. "
                "Wrap it all in try/except OSError and return [] in the except.",
    },
    {
        "n": 7, "title": "The standard library is your arsenal", "slug": "stdlib",
        "concepts": ["import", "hashlib", "base64", "batteries included"],
        "teach": "Python ships with hundreds of modules ready to import:\n\n"
                 "    import hashlib                    # hashing\n"
                 "    hashlib.sha256(b\"text\").hexdigest()   # note the b = bytes\n"
                 "\n"
                 "    import base64                     # encodings\n"
                 "    base64.b64decode(\"aGVsbG8=\").decode()\n\n"
                 "This is the secret of why Python rules cybersecurity: instead\n"
                 "of writing crypto or networking from scratch, you import it\n"
                 "and glue it to YOUR logic. Also meet the str/bytes divide:\n"
                 "hashlib wants BYTES (prefix b\"...\" or .encode()), and returns\n"
                 "hex you decode back with .decode() when needed.",
        "example": "import hashlib\n"
                   "digest = hashlib.sha256(b\"password\").hexdigest()\n"
                   "print(digest[:8])          # first 8 hex chars\n"
                   "\n"
                   "import base64\n"
                   "print(base64.b64decode(\"aGFja2Vy\").decode())   # hacker",
        "task": "Two functions, straight from the CTF toolbox:\n"
                "  1. sha256_short(text) -- RETURNS the first 8 hex characters\n"
                "     of the SHA-256 of the text. sha256_short(\"cyberkit\")\n"
                "     -> \"2694cc1e\"\n"
                "  2. decode_b64(text) -- RETURNS the decoded string.\n"
                "     decode_b64(\"aGFja2Vy\") -> \"hacker\"",
        "starter": "# LESSON 7 -- import your way to CTF power\n"
                   "import hashlib\n"
                   "import base64\n"
                   "\n"
                   "def sha256_short(text):\n"
                   "    # TODO: hashlib.sha256(...) wants BYTES: text.encode()\n"
                   "    # TODO: return the first 8 characters of .hexdigest()\n"
                   "    pass\n"
                   "\n"
                   "def decode_b64(text):\n"
                   "    # TODO: base64.b64decode(text).decode(\"utf-8\")\n"
                   "    pass\n",
        "checks": [
            ("sha256_short(\"cyberkit\") == \"2694cc1e\"", lambda ns, out: "sha256_short" in ns and ns["sha256_short"]("cyberkit") == "2694cc1e"),
            ("sha256_short(\"abc\") returns 8 lowercase hex chars", lambda ns, out: len(ns["sha256_short"]("abc")) == 8 and all(c in "0123456789abcdef" for c in ns["sha256_short"]("abc"))),
            ("decode_b64(\"aGFja2Vy\") == \"hacker\"", lambda ns, out: "decode_b64" in ns and ns["decode_b64"]("aGFja2Vy") == "hacker"),
        ],
        "hint": "return hashlib.sha256(text.encode()).hexdigest()[:8]  and  "
                "return base64.b64decode(text).decode(\"utf-8\")",
    },
    {
        "n": 8, "title": "Capstone: your own log analyzer", "slug": "capstone",
        "concepts": ["everything combined", "real tool design"],
        "teach": "Time to combine ALL eight lessons into one real function --\n"
                 "a mini version of what CyberKit's own `logparse` does:\n\n"
                 "    read the log file safely        (lesson 6)\n"
                 "    loop over the lines             (lesson 3)\n"
                 "    pick out the Failed lines       (lesson 2, 5)\n"
                 "    count attempts per IP           (lesson 5)\n"
                 "    filter by threshold, sort       (lesson 3)\n"
                 "    return the answer               (lesson 4)\n\n"
                 "When this passes, you will have written -- with your own\n"
                 "hands -- the core of a genuine detection tool. That is the\n"
                 "moment 'I can't code' becomes 'I write security tools'.",
        "example": "(no example this time -- you have every piece already;\n"
                   " re-read lesson 5 for the parsing pattern and lesson 6 for\n"
                   " safe file reading. Struggling here is the learning.)",
        "task": "Write suspect_ips(path, threshold=3):\n"
                "  - reads the log file at path (missing file -> [])\n"
                "  - counts \"Failed password\" lines per source IP\n"
                "  - RETURNS a SORTED list of IPs with at least 'threshold' fails\n"
                "Test data it must pass:\n"
                "  - a log with 3 fails from 192.0.2.10, 5 from 198.51.100.77,\n"
                "    1 from 203.0.113.5 -> suspect_ips(path, 3)\n"
                "       -> [\"192.0.2.10\", \"198.51.100.77\"]\n"
                "  - calling suspect_ips(path) uses the default threshold 3\n"
                "  - suspect_ips(\"missing-file.log\", 3) -> []",
        "starter": "# LESSON 8 CAPSTONE -- your own brute-force detector\n"
                   "def suspect_ips(path, threshold=3):\n"
                   "    # step 1: get the lines safely (lesson 6 -- reuse read_lines!)\n"
                   "    # step 2: count failed attempts per IP (lesson 5)\n"
                   "    # step 3: keep IPs with count >= threshold (lesson 2+3)\n"
                   "    # step 4: return sorted(keep)\n"
                   "    pass\n"
                   "\n"
                   "# try it on CyberKit's sample log:\n"
                   "# print(suspect_ips(\"samples/auth.log\"))\n",
        "checks": [
            ("finds both brute-force IPs at threshold 3, sorted", _l8_find_check),
            ("default threshold works: suspect_ips(path) == suspect_ips(path, 3)", _l8_default_check),
            ("missing file returns [] without crashing", _l8_missing_check),
        ],
        "hint": "Skeleton: counts = {} ; lines = read_lines(path) (or the lesson-6 pattern) ; "
                "for line in lines: if \"Failed password\" in line: count the IP. "
                "Then return sorted(ip for ip, n in counts.items() if n >= threshold) -- "
                "or build the list with a loop if comprehensions feel heavy.",
    },
]

# ---------------------------------------------------------------
# Expanded teaching content for each lesson (display only -- the
# exercises/checks live in LESSONS above). Pure data, one entry per
# lesson, aligned by lesson number.
# ---------------------------------------------------------------
LESSON_CONTENT = [
 {
  "n": 1,
  "title": "Hello, hacker",
  "concepts": [
   "print",
   "variables",
   "f-strings",
   "comments"
  ],
  "task": "In your file:\n  1. create a variable ip with the text \"192.168.1.10\"\n  2. create a variable port with the NUMBER 22 (no quotes!)\n  3. create a variable service with the text \"ssh\"\n  4. print EXACTLY this line using ONE print and an f-string:\n     Scanning 192.168.1.10 on port 22 (ssh)",
  "why": "Every security tool starts the same way: store some data (an IP, a port) and report what you found. This lesson is your first recon report — and the foundation every other lesson stands on.",
  "steps": [
   "A VARIABLE is a labeled box that stores data.\n    ip = \"192.168.1.10\"\n    • ip — the NAME, which you choose (letters/numbers, no spaces). Pick names that say what's inside.\n    • = — means \"store the right side INTO the left side\". It is NOT math \"equals\". Read it as \"gets\".\n    • \"192.168.1.10\" — the VALUE. The QUOTES tell Python \"this is text\". Without quotes, Python tries to read it as code and crashes.",
   "Data comes in TYPES, and the type changes what you can do:\n    • Text = a STRING — always inside quotes: \"ssh\"\n    • Whole numbers = an INT — NO quotes: 22\n    Why care? \"22\" (with quotes) is text — you cannot do math with it. 22 is a number. Python behaves differently depending on the type, so choose on purpose.",
   "print(...) shows things on the screen.\n    • print is a built-in FUNCTION — a ready-made command. The ( ) means \"run it now, with this inside\".\n    • print(\"hello\") — quotes → shows the literal text: hello\n    • print(port) — no quotes → looks UP the variable and shows what's inside the box.\n    Quotes = literal text. No quotes = fetch the variable. That difference is the whole game.",
   "An f-string injects variables INTO text.\n    f\"Scanning {ip} on port {port}\"\n    • The f BEFORE the opening quote switches on \"format mode\".\n    • Each {name} is replaced by that variable's value.\n    Why: you control exact spacing and word order — much cleaner than print(a, b, c) with commas.",
   "Comments (#) are notes for humans.\n    • Python ignores everything from # to the end of the line.\n    • Write WHY you did something, not what — the code already shows what."
  ],
  "anatomy": "ip = \"192.168.1.10\"      # store TEXT in a box named ip\nport = 22                 # store a NUMBER in a box named port\nservice = \"ssh\"           # store TEXT in a box named service\n\nprint(f\"Scanning {ip} on port {port} ({service})\")\n#    ↑ the f-string becomes:\n#      \"Scanning 192.168.1.10 on port 22 (ssh)\"\n#      each {name} is swapped for the contents of that box",
  "mistakes": [
   "print(Scanning ...) without quotes → NameError. Python thought Scanning was a variable name.",
   "ip = 192.168.1.10 with no quotes → SyntaxError: it is neither a valid number nor code.",
   "Writing {port} but forgetting the f → the braces print literally. The f is what activates {replacement}."
  ]
 },
 {
  "n": 2,
  "title": "Decisions",
  "concepts": [
   "if / elif / else",
   "==",
   "in",
   "booleans"
  ],
  "task": "Write a function risk(port) that RETURNS:\n  \"risky\"   for ports 21, 23, 445\n  \"web\"     for ports 80 and 443\n  \"unknown\" for everything else (including 22!)\n\nFunctions are covered in depth next lesson -- for now copy\nthis skeleton and put your if/elif/else inside:\n\n    def risk(port):\n        # your decision here\n        return ...",
  "why": "Security tools make decisions thousands of times per run: is this port risky? should this log line raise an alert? This lesson teaches your code to choose.",
  "steps": [
   "COMPARISONS ask questions and answer True or False.\n    • ==   \"are these equal?\"  (TWO signs!)\n    • !=   \"not equal\"      • <  >  <=  >=   smaller / bigger\n    THE #1 BEGINNER BUG: = stores a value, == asks a question. Mixing them up is the classic error.",
   "The colon ( : ) announces a BLOCK.\n    Every if / elif / else line ends with : — it means \"the next indented lines belong to me\".\n    Forgetting it is the classic error in this lesson.",
   "INDENTATION is grammar, not decoration.\n    Lines indented 4 spaces UNDER the if run only when the condition is True.\n    Un-indenting \"closes\" the block. Never mix tabs and spaces — always 4 spaces.",
   "if / elif / else — the decision ladder:\n    if cond1:      → checked first\n    elif cond2:    → checked only if everything above was False (\"elif\" = else-if; use as many as you need)\n    else:          → runs when nothing matched (optional)\n    Python runs the FIRST matching branch only, then skips the rest of the ladder.",
   "in checks membership in a whole group at once.\n    port in (21, 23, 445)   →  True if port is ANY of those numbers.\n    Why: one clean line instead of three chained or-checks. The ( ... ) groups the values.",
   "return sends the answer back.\n    Inside a function, return X hands X to whoever called it AND stops the function — lines after return never run. print only SHOWS text; return DELIVERS a value other code can use. That is why the exercise says return, not print."
  ],
  "anatomy": "def risk(port):                 # def makes a function; port is the input slot\n    if port in (21, 23, 445):   # ask: is port one of the risky ones?\n        return \"risky\"          # yes → hand back this answer, stop here\n    elif port in (80, 443):     # only reached if the first question was False\n        return \"web\"            # hand back a different answer\n    else:                       # nothing matched — the safety net\n        return \"unknown\"        # every possible port gets SOME answer",
  "mistakes": [
   "Using = instead of == inside a condition → SyntaxError.",
   "Forgetting the : after if / elif / else → \"expected :\" error.",
   "Leaving out the else/return for unknown ports → the function gives back None instead of \"unknown\"."
  ]
 },
 {
  "n": 3,
  "title": "Loops & lists",
  "concepts": [
   "lists",
   "for loops",
   "range",
   "append",
   "filtering"
  ],
  "task": "Write two functions:\n  1. port_range(start, end) -- RETURNS the list of ports from\n     start to end INCLUSIVE. port_range(20, 23) -> [20, 21, 22, 23]\n     (careful: range() itself excludes the end!)\n  2. blocklisted(ports, blocklist) -- RETURNS a new list holding\n     only the ports that appear in blocklist, same order.\n     blocklisted([21, 22, 80, 445, 23], {23, 445}) -> [445, 23]\n     Use a for loop + append -- no shortcuts yet, build the habit.",
  "why": "A scanner checks thousands of ports; nobody writes those lines by hand. Loops repeat work and lists carry the results — together they turn one line of logic into a thousand checks.",
  "steps": [
   "A LIST stores many values in order.\n    ports = [22, 80, 443]\n    • Square brackets, comma-separated. Order is kept.\n    • ports[0] is the FIRST item — computers count from 0!\n    • len(ports) tells you how many items there are.",
   "A for loop repeats work once per item.\n    for p in ports:\n        print(p)\n    Read it aloud: \"for each p in ports: print p\".\n    • p is a fresh variable holding the CURRENT item; it changes every round.\n    • The indented body runs once per item — same colon + indentation rules as lesson 2.",
   "range(a, b) generates number sequences.\n    range(20, 24) → 20, 21, 22, 23 — it STOPS BEFORE the end (24 is NOT included!).\n    Why excluded? Python uses this rule everywhere, so just memorize: \"end = stop before\".\n    To include the end, add 1: list(range(20, 23 + 1)).\n    list(...) turns the generated sequence into a real list.",
   "append adds an item to a list.\n    result.append(p)\n    The dot means \"do this action ON that list\" — p is placed at the end.",
   "THE FILTER PATTERN — the most reused pattern in security code:\n    1. result = []             start with an empty basket\n    2. for item in items:      visit everything\n    3.     if keep_condition:  is this one interesting?\n    4.         result.append(item)\n    5. return result           AFTER the loop — aligned with for!\n    Why create result BEFORE the loop? Inside, it would be wiped empty every round."
  ],
  "anatomy": "def blocklisted(ports, blocklist):\n    result = []                # 1. empty basket — created ONCE, before looping\n    for p in ports:            # 2. visit each port; one round per port\n        if p in blocklist:     # 3. is this port flagged? (deeper indent = inside the if)\n            result.append(p)   # 4. yes → into the basket\n    return result              # 5. aligned with `for` → runs ONCE, after ALL rounds\n                               #    (one more indent here = a classic bug: returning early)",
  "mistakes": [
   "port_range(20, 23) returning [20, 21] — you forgot range stops BEFORE the end. Use end + 1.",
   "return inside the loop → you return after the FIRST item. return must line up with the for.",
   "Creating result = [] inside the loop → the basket empties every round; you end up with one item."
  ]
 },
 {
  "n": 4,
  "title": "Functions",
  "concepts": [
   "def",
   "return",
   "parameters",
   "reuse"
  ],
  "task": "Your first REAL security function: caesar_shift(text, shift).\nShift letters by 'shift' positions (wrap around z->a), keep\nuppercase as uppercase, and leave everything else untouched.\nNegative shifts must decrypt. Tests it must pass:\n  caesar_shift(\"abc\", 1)  -> \"bcd\"\n  caesar_shift(\"xyz\", 3)  -> \"abc\"   (wraps!)\n  caesar_shift(\"bcd\", -1) -> \"abc\"   (decrypts!)\n  caesar_shift(\"Ab Z!\", 1) -> \"Bc A!\" (case kept, ! untouched)\n\nUseful: ord(ch) gives a letter's number, chr(n) turns it back.\nFor lowercase: chr((ord(ch) - ord('a') + shift) % 26 + ord('a'))",
  "why": "Functions turn code you already wrote into reusable, named tools. You will build the very Caesar cipher that challenge c3 needed — write once, use forever.",
  "steps": [
   "def DEFINES a function — a named recipe.\n    def caesar_shift(text, shift):\n        ...body indented under it...\n    • def — keyword meaning \"define\"; the name after it is yours to choose.\n    • (text, shift) — PARAMETERS: labeled input slots. When someone calls caesar_shift(\"abc\", 1), \"abc\" lands in text and 1 lands in shift, in order.\n    • Defining does NOT run it — it only teaches Python the recipe. You RUN it by calling: caesar_shift(\"abc\", 1).",
   "return hands the result back.\n    • return result ends the function immediately and gives result to the caller.\n    • No return = the function gives back None (Python's \"nothing\").\n    • print shows text on screen but delivers nothing usable — tools need return.",
   "Letters are secretly numbers.\n    • ord(\"a\") → 97 and chr(97) → \"a\". Computers store characters as numbers (the ASCII/Unicode tables).\n    That is what makes shifting possible: shifting a letter = shifting its number.",
   "The shift formula, piece by piece:\n    chr((ord(ch) - ord('a') + shift) % 26 + ord('a'))\n    • ord(ch) - ord('a')  → position in the alphabet: a→0, b→1, ... z→25\n    • + shift             → move along the alphabet\n    • % 26                → wrap around: 26 % 26 = 0, 27 % 26 = 1, so z+1 lands on a. % is the REMAINDER after division.\n    • + ord('a') then chr(...) → back from a position to a real letter.\n    Uppercase is the same with ord('A') — that is WHY there are two branches: 'a' and 'A' live at different number ranges.",
   "Negative shifts decrypt for free.\n    In Python, (0 - 1) % 26 = 25 (the remainder is never negative), so shifting 'a' by -1 lands on 'z' automatically. No extra code — that is exactly why the checker can test caesar_shift(\"bcd\", -1).",
   "Build the answer piece by piece.\n    result = result + new_char  → take what you have, glue on the next character, store it back.\n    Non-letters (spaces, !, digits) hit the else branch and are appended UNCHANGED — that is why flag{ } stays readable in the output."
  ],
  "anatomy": "def caesar_shift(text, shift):\n    result = \"\"                       # empty answer, grows letter by letter\n    for ch in text:                   # visit every character (loop, lesson 3)\n        if \"a\" <= ch <= \"z\":          # lowercase? (chained comparison: between a and z)\n            new_char = chr((ord(ch) - ord(\"a\") + shift) % 26 + ord(\"a\"))\n        elif \"A\" <= ch <= \"Z\":        # uppercase? same math, different base letter\n            new_char = chr((ord(ch) - ord(\"A\") + shift) % 26 + ord(\"A\"))\n        else:                         # space, digit, {, ! ...\n            new_char = ch             # ... leave untouched (keeps flag{ } readable)\n        result = result + new_char    # glue the piece onto the answer\n    return result                     # loop finished → hand back the full string",
  "mistakes": [
   "print(result) instead of return result → the function gives back None and the checker fails.",
   "Forgetting the else branch → non-letters vanish. Keep them!",
   "Applying % 26 to the raw character code instead of the alphabet position → wrong letters. Subtract ord('a') FIRST."
  ]
 },
 {
  "n": 5,
  "title": "Dictionaries & parsing",
  "concepts": [
   "dicts",
   ".get",
   "counting",
   ".split",
   "strings"
  ],
  "task": "Write count_failed_ips(lines) -- given a list of log lines,\nRETURN a dict {ip: failed_count} counting only lines that\ncontain \"Failed password\". Example input:\n  \"... Failed password for root from 203.0.113.7 port 41234 ssh2\"\nExample output: {\"203.0.113.7\": 2, \"198.51.100.9\": 1}\nAn empty input list must return {}.",
  "why": "Logs are messy text; blue-team work is extracting structure from the mess. Counting failures per IP is THE core detection skill — this lesson is real security analysis, not a toy exercise.",
  "steps": [
   "A DICTIONARY maps keys to values — like a real dictionary: word → meaning.\n    counts = {}                       # { } = empty dict\n    counts[\"203.0.113.7\"] = 1         # store: key → value\n    counts[\"203.0.113.7\"]             # look up → 1\n    Lookups are instant no matter how many keys. IPs as keys + counts as values is the natural shape of \"how many attempts came from where\".",
   "THE counting pattern — memorize this line, you will use it weekly:\n    counts[ip] = counts.get(ip, 0) + 1\n    • .get(ip, 0) — look up ip, but give me 0 if it is not there yet (avoids a KeyError crash the first time an IP appears).\n    • + 1 — bump the count.\n    • counts[ip] = ... — store the new number back.",
   "split() cuts a string into pieces.\n    \"root from 203.0.113.7 port 22\".split(\" from \")\n      → [\"root\", \"203.0.113.7 port 22\"]\n    • Cuts at EVERY occurrence of the separator and returns a LIST (lesson 3!).\n    • [1] grabs the second piece. Calls chain left-to-right.",
   "split() with NO argument cuts on any whitespace.\n    \"203.0.113.7 port 41234\".split()  →  [\"203.0.113.7\", \"port\", \"41234\"]\n    • [0] → the IP.\n    Why two splits? The first isolates everything after \" from \"; the second takes the first word of what remains.",
   "\"Failed password\" in line — substring check.\n    • in also works on strings: True if that text appears anywhere inside.\n    • not in is the reverse. This is your filter gate: only count interesting lines.",
   "continue skips to the next round of a loop.\n    if \"Failed password\" not in line:\n        continue        # not interesting → jump straight to the next line\n    Everything AFTER continue in the loop body is skipped for this round only."
  ],
  "anatomy": "def count_failed_ips(lines):\n    counts = {}                                  # empty dict: ip → count\n    for line in lines:                           # every log line (lesson 3 loop)\n        if \"Failed password\" not in line:        # substring gate (only failures pass)\n            continue                             # skip the rest of THIS round\n        ip = line.split(\" from \")[1].split()[0]  # cut at \" from \", take piece 1,\n                                                 # then the first word of that = the IP\n        counts[ip] = counts.get(ip, 0) + 1       # THE counting line (step 2)\n    return counts                                # hand back the whole tally",
  "mistakes": [
   "counts[ip] += 1 on a brand-new ip → KeyError crash. counts.get(ip, 0) is the fix.",
   "Splitting on \"from\" instead of \" from \" → pieces come out with stray spaces. Include the spaces.",
   "Forgetting the gate → \"Accepted password\" lines get counted too → innocent IPs flagged."
  ]
 },
 {
  "n": 6,
  "title": "Files & when things go wrong",
  "concepts": [
   "open/with",
   "reading lines",
   "try/except"
  ],
  "task": "Write read_lines(path) that RETURNS a list of the file's\nlines with newline characters stripped:\n  file containing \"alpha\\nbeta\\n\"  ->  [\"alpha\", \"beta\"]\nIf the file does not exist, RETURN [] instead of crashing.\n(Hint: wrap the open in try/except OSError.)",
  "why": "Real data lives in files, and files go missing. A tool that crashes on a bad path is a toy; one that degrades gracefully is professional. This lesson makes your code survive reality.",
  "steps": [
   "open(path) opens a file; with cleans up after.\n    with open(path) as f:\n        ...\n    • open(path) — asks the operating system for the file (read mode is the default).\n    • with ... as f: — WITH guarantees the file is closed when the block ends, EVEN IF a crash happens halfway. Always use with for files. f is just the name for the open file.",
   "Looping over a file gives you one LINE per round.\n    for line in f:\n        ...\n    • Memory-friendly: the file streams instead of loading all at once — works on gigantic logs.\n    • Lines arrive in order, top to bottom.",
   "Every line still carries its invisible newline character (\\n) at the end.\n    line.rstrip() trims trailing whitespace and newlines.\n    Why: \"alice\\n\" is NOT \"alice\" — invisible characters break comparisons and make prints jump lines.",
   "try / except = planned failure.\n    try:\n        risky_move()        # Python attempts this\n    except OSError:\n        plan_b()            # runs ONLY if the try part crashed\n    • No crash → the except block is skipped entirely.\n    • Crash → Python jumps straight into except, and your program keeps running.",
   "Why catch OSError specifically?\n    • OSError is the family of file/input-output errors (includes FileNotFoundError — a missing path).\n    • A bare except: hides EVERY bug, even typos, making tools impossible to debug. Catching the family you expect = professional: handle the failure you predicted, let real bugs still scream.",
   "Collect lines with the basket pattern from lesson 3.\n    lines = []\n    for line in f:\n        lines.append(line.rstrip())\n    (Later you will meet the one-line shortcut [l.rstrip() for l in f] — a \"list comprehension\". Same idea, denser syntax.)"
  ],
  "anatomy": "def read_lines(path):\n    try:                             # attempt the risky part\n        lines = []                   # basket (lesson 3)\n        with open(path) as f:        # open + guaranteed close, even on error\n            for line in f:           # stream one line per round\n                lines.append(line.rstrip())   # trim the invisible \\n, store\n        return lines                 # all good → hand back the list\n    except OSError:                  # file missing / unreadable →\n        return []                    # degrade gracefully: empty result, no crash",
  "mistakes": [
   "Forgetting rstrip() → every line secretly ends with \\n; later checks and prints misbehave.",
   "Writing a bare except: with nothing after it → swallows even your typos. Catch OSError.",
   "open() without with → the file may never be properly closed. with, always."
  ]
 },
 {
  "n": 7,
  "title": "The standard library is your arsenal",
  "concepts": [
   "import",
   "hashlib",
   "base64",
   "batteries included"
  ],
  "task": "Two functions, straight from the CTF toolbox:\n  1. sha256_short(text) -- RETURNS the first 8 hex characters\n     of the SHA-256 of the text. sha256_short(\"cyberkit\")\n     -> \"2694cc1e\"\n  2. decode_b64(text) -- RETURNS the decoded string.\n     decode_b64(\"aGFja2Vy\") -> \"hacker\"",
  "why": "Python's superpower: hashing, encoding, networking — already written by experts. You do not reinvent crypto; you import it and glue YOUR logic around it. This lesson unlocks the standard library.",
  "steps": [
   "import loads a ready-made toolbox.\n    import hashlib\n    • hashlib is a MODULE — a file full of expert-written code that ships with Python.\n    • After importing, its tools live \"inside\" it: hashlib.sha256(...). The DOT means \"reach inside\".\n    Why this matters: professional security code is mostly gluing trusted building blocks.",
   "Hashing = a one-way fingerprint.\n    hashlib.sha256(b\"cyberkit\").hexdigest()\n    • .sha256(...) — choose the algorithm.\n    • b\"cyberkit\" — the b makes it BYTES. Hashers work on raw bytes, not text. (\"cyberkit\".encode() is the same thing.)\n    • .hexdigest() — the fingerprint as a hex string (64 characters for sha256).\n    • One-way: you can NEVER get \"cyberkit\" back from the hash. That is the point — systems store password hashes so nobody can read them.",
   "Slicing: [:8] takes the first 8 characters.\n    digest[:8]   → characters 0,1,...,7 (the end is EXCLUDED — same rule as range!).\n    Works on strings AND lists. digest[8:] would take everything AFTER position 8.",
   "base64 decoding is two steps.\n    base64.b64decode(\"aGFja2Vy\").decode(\"utf-8\")\n    • .b64decode(...) → BYTES (b\"hacker\")\n    • .decode(\"utf-8\") → bytes → human-readable text.\n    Two steps because machines speak bytes and humans speak text. And remember challenge c1: base64 is ENCODING, not encryption — anyone can decode it.",
   "str vs bytes — the two costumes of data.\n    • str: text for humans (\"hacker\")\n    • bytes: raw numbers for machines (b\"hacker\")\n    • .encode() turns str → bytes; .decode() turns bytes → str.\n    If you ever meet UnicodeDecodeError: it means \"these bytes are not valid text in this encoding\" — a costume mismatch, not a catastrophe."
  ],
  "anatomy": "import hashlib                      # bring in the hashing toolbox\nimport base64                       # bring in the encoding toolbox\n\ndef sha256_short(text):\n    return hashlib.sha256(text.encode()).hexdigest()[:8]\n    #                     └─ str → bytes (hashers demand bytes)\n    #            └─ fingerprint: 64 hex characters\n    #        └────────────── slice: keep only the first 8\n\ndef decode_b64(text):\n    return base64.b64decode(text).decode(\"utf-8\")\n    #                            └─ bytes → text (utf-8 is THE standard encoding)",
  "mistakes": [
   "hashlib.sha256(\"text\") without .encode() → TypeError: hashers want bytes. Add .encode().",
   "Trying to \"decrypt\" a hash → impossible by design. Cracking means GUESSING (the Hash tab, or cyberkit crack).",
   "hexdigest()[:8] vs hexdigest()[8:] — the first keeps the START, the second skips it. Easy to flip."
  ]
 },
 {
  "n": 8,
  "title": "Capstone: your own log analyzer",
  "concepts": [
   "everything combined",
   "real tool design"
  ],
  "task": "Write suspect_ips(path, threshold=3):\n  - reads the log file at path (missing file -> [])\n  - counts \"Failed password\" lines per source IP\n  - RETURNS a SORTED list of IPs with at least 'threshold' fails\nTest data it must pass:\n  - a log with 3 fails from 192.0.2.10, 5 from 198.51.100.77,\n    1 from 203.0.113.5 -> suspect_ips(path, 3)\n       -> [\"192.0.2.10\", \"198.51.100.77\"]\n  - calling suspect_ips(path) uses the default threshold 3\n  - suspect_ips(\"missing-file.log\", 3) -> []",
  "why": "Everything you have learned assembles into a genuine brute-force detector — a mini version of CyberKit's own logparse. When this passes, \"I can't code\" becomes \"I write security tools\".",
  "steps": [
   "Professionals PLAN before typing. Write the recipe in plain words first (\"pseudocode\"):\n    1. read the log safely            → lesson 6\n    2. count failed logins per IP     → lesson 5\n    3. keep IPs with count >= threshold → lesson 2 + 3\n    4. return them sorted\n    Every line maps to code you have ALREADY written. The capstone is assembly, not invention.",
   "Default parameters make functions friendly.\n    def suspect_ips(path, threshold=3):\n    • threshold=3 in the ( ) means: if the caller skips it, use 3.\n    • That is why suspect_ips(path) AND suspect_ips(path, 5) both work — the checker tests both.",
   "Reuse your own code.\n    Inside suspect_ips you can simply call read_lines(path) from lesson 6 — that is what functions are FOR. (Inlining the same pattern also passes; both are correct.)",
   "The comparison: if count >= threshold — \"at least\".\n    Careful: >= keeps an IP with exactly `threshold` fails; > would wrongly drop it. The tests include exactly this edge case.",
   "sorted(...) returns a NEW sorted list.\n    sorted([\"b\", \"a\"]) → [\"a\", \"b\"] — it does not change the original, it hands back a copy.\n    Sorting IPs alphabetically is fine here.",
   "Debug like a professional (the beginner toolkit):\n    • print(counts) inside the function — see the state mid-run (\"print debugging\").\n    • Read the LAST line of an error first — it names the problem and the line number.\n    • Test on a tiny 3-line log before the big one."
  ],
  "anatomy": "def suspect_ips(path, threshold=3):      # default: callers may skip threshold\n    counts = {}                          # lesson 5: ip → failed count\n    try:\n        with open(path) as f:            # lesson 6: safe file reading\n            for line in f:\n                if \"Failed password\" in line:          # gate: failures only\n                    ip = line.split(\" from \")[1].split()[0]\n                    counts[ip] = counts.get(ip, 0) + 1\n    except OSError:\n        return []                        # missing file → empty answer, no crash\n    keep = []\n    for ip, n in counts.items():         # .items() yields (key, value) pairs\n        if n >= threshold:               # \"at least\" — note >=, not >\n            keep.append(ip)\n    return sorted(keep)                  # new sorted list; original untouched",
  "mistakes": [
   "Using > instead of >= → an IP with exactly `threshold` failures vanishes. The tests catch this.",
   "Counting without the \"Failed password\" gate → Accepted logins count too → innocent IPs get flagged.",
   "Returning the counts dict instead of a sorted LIST of IPs — re-read the task: it wants a list."
  ]
 }
]

def _learn_check_child(path, lesson_n):
    """Internal: run in a subprocess (killable if user code loops forever)."""
    lesson = LESSONS[lesson_n - 1]
    ns, out, err = run_user_script(path)
    if err:
        print(json.dumps({"error": err, "results": []}))
        return
    results = [[desc, _call(fn, ns, out)] for desc, fn in lesson["checks"]]
    print(json.dumps({"error": None, "results": results}))

def learn_list():
    progress = load_progress()
    header("Learn Python for cybersecurity -- from zero")
    print(dim("  8 lessons. Each = short explanation + exercise that is\n"
              "  auto-graded by cyberkit learn check. By lesson 8 you will\n"
              "  have written a real brute-force detector with your own hands.\n"))
    done = progress.get("lessons", [])
    for lesson in LESSONS:
        mark = green("[done]    ") if lesson["n"] in done else yellow("[waiting] ")
        print("  {:2} {}{:18} {}".format(
            lesson["n"], mark, lesson["title"], dim(", ".join(lesson["concepts"][:3]))))
    print(dim("\n  start:  cyberkit learn show 1        (read the lesson)"))
    print(dim("  then:   cyberkit learn new 1         (create the exercise file)"))
    print(dim("  solve:  edit the file, then: cyberkit learn check lesson1_hello_hacker.py"))

def _print_indented(text, indent):
    pad = " " * indent
    for line in text.splitlines():
        print(pad + line if line else "")

def learn_show(n):
    lesson = _lesson_by_n(n)
    if not lesson:
        return fail("lesson {} does not exist (1-{})".format(n, len(LESSONS)))
    try:
        c = LESSON_CONTENT[lesson["n"] - 1]
    except (IndexError, NameError):
        c = None
    header("Lesson {} -- {} [{}]".format(
        lesson["n"], lesson["title"], ", ".join(lesson["concepts"])))
    if c:
        print(bold(cyan("WHY THIS LESSON")))
        print("  " + c["why"])
        print("\n" + bold(cyan("STEP BY STEP")))
        for i, step in enumerate(c["steps"], 1):
            lines = step.splitlines()
            print(green("  {}. ".format(i)) + lines[0])
            for extra in lines[1:]:
                print("     " + extra)
        print("\n" + bold(cyan("CODE ANATOMY -- what every piece does & why")))
        _print_indented(c["anatomy"], 2)
        print("\n" + bold(cyan("COMMON MISTAKES")))
        for m in c["mistakes"]:
            print(red("  x ") + m)
    print("\n" + bold(cyan("YOUR TASK")))
    print(lesson["task"])
    print(dim("\ncreate the file:  cyberkit learn new {}".format(lesson["n"])))
    print(dim("solve the TODOs, then:  cyberkit learn check <yourfile.py>"))

def learn_new(n, filename=None):
    lesson = _lesson_by_n(n)
    if not lesson:
        return fail("lesson {} does not exist (1-{})".format(n, len(LESSONS)))
    filename = filename or "lesson{}_{}.py".format(lesson["n"], lesson["slug"])
    if os.path.exists(filename) and not _learn_force:
        return fail("{} already exists -- edit it, or pick another name: "
                    "cyberkit learn new {} mytry.py".format(filename, n))
    with open(filename, "w", encoding="utf-8") as fh:
        fh.write(lesson["starter"])
    ok("created {}".format(bold(filename)))
    info("open the file, do the TODOs, then: cyberkit learn check {}".format(filename))

_learn_force = False

def learn_check(path, n=None):
    global _learn_force
    if not os.path.exists(path):
        return fail("no such file: " + path)
    if n is None:
        m = re.search(r"(\d+)", os.path.basename(path))
        n = int(m.group(1)) if m else None
    lesson = _lesson_by_n(n) if n else None
    if not lesson:
        return fail("could not tell which lesson this file is for -- "
                    "use: cyberkit learn check {} --lesson N".format(path))
    info("running lesson {} checks on {} ...".format(n, path))
    try:
        proc = subprocess.run(
            [sys.executable, os.path.abspath(__file__), "_checkchild",
             os.path.abspath(path), str(n)],
            capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        fail("your code never finished (15s timeout) -- infinite loop?")
        info("look for a condition that can never become False (usually a while loop)")
        return
    if proc.returncode != 0:
        fail("checker could not run your file:")
        print(dim((proc.stderr or "").strip()[-600:]))
        return
    try:
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        fail("unexpected checker output -- try again")
        return
    if payload.get("error"):
        fail("your script could not run: " + payload["error"])
        if "SyntaxError" in payload["error"]:
            info("most common causes: missing : at the end of if/def/for, "
                 "unclosed \" quote, mixing tabs and spaces")
        return
    all_pass = True
    for desc, passed in payload["results"]:
        all_pass = all_pass and passed
        print(("  " + green("[PASS] ") if passed else "  " + red("[FAIL] ")) + desc)
    if all_pass:
        progress = load_progress()
        progress.setdefault("lessons", [])
        if n not in progress["lessons"]:
            progress["lessons"].append(n)
            save_progress(progress)
        ok("Lesson {} complete -- {}! ".format(n, lesson["title"]) +
           ("all lessons done, you can code! see: cyberkit roadmap"
            if n == len(LESSONS) else "next: cyberkit learn show {}".format(n + 1)))
    else:
        fail("not passing yet -- fix the [FAIL] items and re-run the check")
        info("hint: " + lesson["hint"])

def _lesson_by_n(n):
    try:
        n = int(n)
    except (TypeError, ValueError):
        return None
    for lesson in LESSONS:
        if lesson["n"] == n:
            return lesson
    return None

def cmd_learn(args):
    action = args.action or "list"
    if action == "list":
        return learn_list()
    if action == "show":
        return learn_show(args.what)
    if action == "new":
        if args.what is None:
            return fail("usage: cyberkit learn new <lesson-number> [filename]")
        return learn_new(args.what, args.extra)
    if action == "check":
        if args.what is None:
            return fail("usage: cyberkit learn check <file> [--lesson N]")
        global _learn_force
        _learn_force = False
        return learn_check(args.what, args.lesson)

def cmd_roadmap(args):
    header("Roadmap: zero coding -> writing real security tools")
    stages = [
        ("Stage 0 -- Python survival skills (1-2 weeks)",
         "cyberkit learn 1-4: variables, decisions, loops, functions.\n"
         "Type every exercise by hand. No copy-paste: your fingers learn too."),
        ("Stage 1 -- Think like a defender & breaker (1-2 weeks)",
         "Solve all 14 challenges: cyberkit challenge list.\n"
         "They teach encodings, ciphers, web basics and log triage hands-on."),
        ("Stage 2 -- Read real tools (1 week)",
         "cyberkit new study_encoder.py --from encoder_tool  (and caesar_cracker)\n"
         "Read every line. Change one thing. Break it. Fix it. Repeat."),
        ("Stage 3 -- Build your own tools (2-4 weeks)",
         "Generate the port_scanner, hash_cracker, log_analyzer templates.\n"
         "Then rewrite them from scratch WITHOUT looking. That is the exam."),
        ("Stage 4 -- Practice on purpose-built playgrounds (ongoing)",
         "picoCTF (beginner CTFs) | OverTheWire: Bandit (Linux+scripting)\n"
         "TryHackMe: Pre-Security + Complete Beginner | PortSwigger Web Academy"),
        ("Stage 5 -- Pick a lane (when you're hooked)",
         "offensive: Python + networking + web exploits | defensive: logs,\n"
         "detection engineering, automation | appsec: code review + secure coding"),
    ]
    for title, body in stages:
        print("\n  " + bold(magenta(title)))
        for line in body.splitlines():
            print("    " + line)
    print("\n" + yellow("  Honest truth: tools like CyberKit make learning faster, but\n"
                         "  typing your own code -- badly, then less badly -- is the only\n"
                         "  path. 30 focused minutes a day beats 5 hours once a week."))


# =================================================================
# SECTION 8 -- CHALLENGES (CTF-style, with hints and solutions)
# =================================================================
def load_progress():
    try:
        with open(PROGRESS_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("solved", [])
        data.setdefault("hints", {})
        data.setdefault("lessons", [])
        return data
    except Exception:
        return {"solved": [], "hints": {}}

def save_progress(progress):
    try:
        with open(PROGRESS_FILE, "w", encoding="utf-8") as fh:
            json.dump(progress, fh, indent=2)
    except OSError as exc:
        warn("could not save progress: {}".format(exc))

def _flag(s):
    return s

# ----- pre-computed challenge material (deterministic) -----------
C_B64_DATA = do_encode("b64", _flag("flag{base64_is_not_encryption}"))
C_HEX_DATA = do_encode("hex", _flag("flag{hex_decoders_are_handy}"))
C_CAESAR_CT = caesar_shift(_flag("flag{rotation_is_easy}"), 7)
C_BIN_DATA = do_encode("bin", _flag("flag{binary_rules}"))
C_ROT13_DATA = codecs_rot13(_flag("flag{rot13_undo_me}"))
C_XOR_CT = xor_bytes(_flag("flag{xor_is_reversible}").encode(), b"cyber").hex()
C_VIG_CT = vigenere(_flag("flag{vigenere_cracked}"), "SECRET")
C_LAYERS_DATA = do_encode("b64", codecs_rot13(_flag("flag{layers_on_layers}")))
C_HASH_ANSWER = hash_bytes(b"cyberkit", "sha256")[:8]

C_LOG_SAMPLE = """Mar 12 09:41:02 web01 sshd[2211]: Failed password for root from 198.51.100.23 port 41234 ssh2
Mar 12 09:41:05 web01 sshd[2211]: Failed password for root from 198.51.100.23 port 41236 ssh2
Mar 12 09:41:09 web01 sshd[2233]: Invalid user oracle from 198.51.100.23 port 41240
Mar 12 09:41:13 web01 sshd[2233]: Failed password for invalid user oracle from 198.51.100.23 port 41242 ssh2
Mar 12 09:41:17 web01 sshd[2250]: Accepted password for alice from 10.0.0.5 port 55012 ssh2
Mar 12 09:41:21 web01 sshd[2255]: Failed password for admin from 198.51.100.23 port 41250 ssh2
Mar 12 09:41:26 web01 sshd[2255]: Failed password for admin from 198.51.100.23 port 41252 ssh2
Mar 12 09:41:31 web01 sshd[2261]: Failed password for admin from 198.51.100.23 port 41255 ssh2
Mar 12 09:41:36 web01 sshd[2261]: Failed password for admin from 198.51.100.23 port 41258 ssh2
Mar 12 09:41:40 web01 sshd[2261]: Failed password for admin from 198.51.100.23 port 41260 ssh2
Mar 12 09:41:44 web01 sshd[2261]: Failed password for admin from 198.51.100.23 port 41261 ssh2
Mar 12 09:41:49 web01 sshd[2261]: Failed password for admin from 198.51.100.23 port 41263 ssh2
Mar 12 09:41:52 web01 sshd[2270]: Failed password for root from 198.51.100.23 port 41266 ssh2
Mar 12 09:42:04 web01 sshd[2280]: Accepted password for deploy from 198.51.100.23 port 41270 ssh2
Mar 12 09:42:40 web01 sshd[2291]: Failed password for postgres from 203.0.113.99 port 60122 ssh2
"""

CHALLENGES = [
    {
        "id": "c1", "title": "Base Camp", "cat": "crypto", "diff": "Easy",
        "body": "You intercepted this string. It uses the most common\n"
                "encoding on the internet. Decode it and submit the flag:\n\n"
                "    " + C_B64_DATA + "\n\n"
                "Tool:  cyberkit decode b64 <data>   (or use: auto)",
        "accept": ["flag{base64_is_not_encryption}"],
        "hints": ["Base64 output uses A-Z, a-z, 0-9 and +/= -- that is a giveaway.",
                  "cyberkit decode b64 " + C_B64_DATA],
        "solution": "Base64 is an ENCODING (reversible, no key), not encryption.\n"
                    "Run: cyberkit decode b64 <data> -> flag{base64_is_not_encryption}",
    },
    {
        "id": "c2", "title": "Hex Hotel", "cat": "crypto", "diff": "Easy",
        "body": "Two hex digits per character. Decode this:\n\n"
                "    " + C_HEX_DATA + "\n\n"
                "Tool:  cyberkit decode hex <data>",
        "accept": ["flag{hex_decoders_are_handy}"],
        "hints": ["Each pair of hex digits is one ASCII byte. 66 = 'f'.",
                  "cyberkit decode hex " + C_HEX_DATA],
        "solution": "cyberkit decode hex <data> -> flag{hex_decoders_are_handy}",
    },
    {
        "id": "c3", "title": "Round and Round", "cat": "crypto", "diff": "Easy",
        "body": "A Caesar cipher with an unknown shift encrypted this:\n\n"
                "    " + C_CAESAR_CT + "\n\n"
                "Brute force all shifts and submit the flag.\n"
                "Tool:  cyberkit caesar <text>   (brute force is the default)",
        "accept": ["flag{rotation_is_easy}"],
        "hints": ["Only letters moved; braces and the flag{ } wrapper survived.",
                  "The shift was 7 (decrypt with -7). Try: cyberkit caesar <ct> --shift -7"],
        "solution": "cyberkit caesar <ciphertext> prints all 25 shifts.\n"
                    "The readable one (shift -7) gives flag{rotation_is_easy}.",
    },
    {
        "id": "c4", "title": "Machine Language", "cat": "misc", "diff": "Easy",
        "body": "Computers only see bits. What does this say?\n\n"
                "    " + C_BIN_DATA + "\n\n"
                "Tool:  cyberkit decode bin <data>",
        "accept": ["flag{binary_rules}"],
        "hints": ["Groups of 8 bits are bytes; each byte is one character.",
                  "cyberkit decode bin <data>"],
        "solution": "cyberkit decode bin <data> -> flag{binary_rules}",
    },
    {
        "id": "c5", "title": "Thirteen Again", "cat": "crypto", "diff": "Easy",
        "body": "The 'nice' cipher: it is its own inverse.\n\n"
                "    " + C_ROT13_DATA + "\n\n"
                "Tool:  cyberkit rot13 <text>",
        "accept": ["flag{rot13_undo_me}"],
        "hints": ["ROT13 shifts letters by exactly half the alphabet.",
                  "Applying ROT13 twice returns the original text."],
        "solution": "cyberkit rot13 <text> -> flag{rot13_undo_me}",
    },
    {
        "id": "c6", "title": "Exclusive Or Else", "cat": "crypto", "diff": "Medium",
        "body": "This ciphertext was XOR-encrypted with the key 'cyber'\n"
                "and stored as hex:\n\n"
                "    " + C_XOR_CT + "\n\n"
                "Recover the flag.\n"
                "Tool:  cyberkit xor -d cyber <hex>",
        "accept": ["flag{xor_is_reversible}"],
        "hints": ["XOR is symmetric: cipher XOR key = plaintext.",
                  "cyberkit xor -d cyber " + C_XOR_CT],
        "solution": "cyberkit xor -d cyber <hexdata> -> flag{xor_is_reversible}\n"
                    "X underlines why reusing keystreams is fatal (many-time pad).",
    },
    {
        "id": "c7", "title": "Keyword Shuffle", "cat": "crypto", "diff": "Medium",
        "body": "Vigenere ciphertext (key was leaked: SECRET):\n\n"
                "    " + C_VIG_CT + "\n\n"
                "Tool:  cyberkit vigenere -d SECRET <text>",
        "accept": ["flag{vigenere_cracked}"],
        "hints": ["Vigenere = Caesar with a shifting key letter per position.",
                  "cyberkit vigenere -d SECRET <ciphertext>"],
        "solution": "cyberkit vigenere -d SECRET <ct> -> flag{vigenere_cracked}",
    },
    {
        "id": "c8", "title": "Peeling the Onion", "cat": "forensics", "diff": "Medium",
        "body": "Recovered from an attacker's paste site:\n\n"
                "    " + C_LAYERS_DATA + "\n\n"
                "It has been encoded MORE THAN ONCE. Unwrap every layer.",
        "accept": ["flag{layers_on_layers}"],
        "hints": ["Run cyberkit auto <data> -- it will try every decoder and rank the results.",
                  "Base64 first, and the result still looks scrambled -> apply ROT13 to that."],
        "solution": "auto shows base64 decodes to gibberish; that gibberish is ROT13.\n"
                    "b64 -> rot13 -> flag{layers_on_layers}. Real CTFs chain like this.",
    },
    {
        "id": "w1", "title": "View Source", "cat": "web", "diff": "Easy",
        "body": "This is the HTML of a login page:\n\n"
                "    <html><head><title>Login</title></head>\n"
                "    <body>\n"
                "      <form action=\"/login\" method=\"post\">\n"
                "        <input name=\"user\"><input name=\"pass\" type=\"password\">\n"
                "        <!-- TODO: remove debug backdoor before prod. admin:flag{html_comments_leak} -->\n"
                "        <button>Login</button>\n"
                "      </form>\n"
                "    </body></html>\n\n"
                "What secret leaked? Submit the flag.",
        "accept": ["flag{html_comments_leak}"],
        "hints": ["Browsers hide them, but HTTP responses still carry HTML comments to everyone.",
                  "Read the <!-- ... --> comment."],
        "solution": "HTML comments ship to every visitor -- never keep secrets in them.\n"
                    "Flag: flag{html_comments_leak}",
    },
    {
        "id": "w2", "title": "One Tautology Please", "cat": "web", "diff": "Medium",
        "body": "The backend runs:\n\n"
                "    SELECT * FROM users WHERE user='[INPUT]' AND pass='...'\n\n"
                "Type the classic tautology payload that makes the WHERE\n"
                "clause always true and logs you in (end it with a comment\n"
                "so the password check disappears).",
        "accept": ["' or 1=1 --", "' or 1=1 -- -", "' or '1'='1", "' or '1'='1' --",
                   "1' or 1=1 --", "' or 1=1#", "admin'--"],
        "norm": aggressive_norm,
        "hints": ["You want WHERE user='x' OR 1=1 -- ...  to be TRUE for every row.",
                  "Something like: ' or 1=1 --    (case/spacing does not matter here)",
                  "cyberkit payloads sqli shows the family of payloads."],
        "solution": "' OR 1=1 -- closes the quote, adds an always-true OR, and comments\n"
                    "out the rest of the query. Defend with parameterized queries,\n"
                    "never string concatenation. (cyberkit payloads sqli)",
    },
    {
        "id": "d1", "title": "Midnight Bruteforce", "cat": "defensive", "diff": "Medium",
        "body": "You are on call. Here is an SSH log excerpt:\n\n" +
                "\n".join("    " + ln for ln in C_LOG_SAMPLE.strip().splitlines()) +
                "\n\nWhich IP address brute-forced its way IN?\n"
                "(HINT: it both failed many times AND eventually succeeded.)\n"
                "Submit that IP. You can paste the log to a file and run\n"
                "cyberkit logparse <file> -- or read it like an analyst.",
        "accept": ["198.51.100.23"],
        "hints": ["Count 'Failed password' lines per source IP.",
                  "One IP failed 10+ times and then got an 'Accepted password'."],
        "solution": "198.51.100.23 hammered root/admin/oracle, then succeeded as\n"
                    "'deploy'. Response: block the IP, rotate creds, investigate\n"
                    "the deploy account, enable fail2ban + key-only SSH.",
    },
    {
        "id": "f1", "title": "Recover the Artifact", "cat": "forensics", "diff": "Easy",
        "body": "A damaged USB stick yields this fragment. Recovery tools\n"
                "read files byte by byte -- what was hidden here?\n\n"
                "    " + C_BIN_DATA + "\n\n"
                "(Yes, sometimes forensics is just decoding what machines see.)",
        "accept": ["flag{binary_rules}"],
        "hints": ["Bytes again: 8 bits each.",
                  "Same trick as challenge c4: cyberkit decode bin ..."],
        "solution": "cyberkit decode bin <data> -> flag{binary_rules}",
    },
    {
        "id": "k1", "title": "Write Some Code", "cat": "coding", "diff": "Medium",
        "body": "Time to actually script it yourself. Write a few lines of\n"
                "Python (or use: cyberkit hash --algo sha256 <text>) to compute\n"
                "the SHA-256 of the string 'cyberkit' and submit the FIRST 8\n"
                "hex characters of the digest.\n\n"
                "  import hashlib\n"
                "  print(hashlib.sha256(b'cyberkit').hexdigest()[:8])",
        "accept": [C_HASH_ANSWER],
        "hints": ["The answer is 8 lowercase hex characters.",
                  "Or just run: cyberkit hash --algo sha256 cyberkit"],
        "solution": "hashlib.sha256(b'cyberkit').hexdigest()[:8] = " + C_HASH_ANSWER,
    },
    {
        "id": "k2", "title": "Secure Coding 101", "cat": "coding", "diff": "Easy",
        "body": "Defense time. Which single HTTP response header tells\n"
                "browsers 'do NOT allow this page to be framed in an\n"
                "iframe' (mitigating clickjacking)?\n"
                "Submit the exact header name.",
        "accept": ["X-Frame-Options", "x-frame-options", "Content-Security-Policy frame-ancestors"],
        "hints": ["It starts with X- and mentions frames.",
                  "Modern alternative: CSP frame-ancestors -- but the classic answer starts with X-Frame."],
        "solution": "X-Frame-Options: DENY (or SAMEORIGIN) blocks framing;\n"
                    "the modern CSP 'frame-ancestors' directive supersedes it.\n"
                    "Check any site with: cyberkit headers <url>",
    },
]

def find_challenge(cid):
    for ch in CHALLENGES:
        if ch["id"] == cid:
            return ch
    return None

def challenge_check(ch, answer):
    normfn = ch.get("norm", norm)
    given = normfn(answer)
    return any(normfn(acc) == given for acc in ch["accept"])

def print_challenge_row(ch, progress):
    solved = ch["id"] in progress["solved"]
    mark = green("[solved]  ") if solved else yellow("[unsolved]")
    print("  {:3} {:22} {:10} {:6} {}".format(
        ch["id"], ch["title"], ch["cat"], ch["diff"], mark))

def cmd_challenge(args):
    progress = load_progress()
    action = args.action or "list"

    if action == "reset":
        if args.yes or input("Forget all progress? type YES: ").strip().upper() == "YES":
            save_progress({"solved": [], "hints": {}})
            ok("progress reset")
        return

    if action == "stats" or (action == "list" and not args.id and False):
        pass

    if action == "list":
        header("Challenges ({} / {} solved)".format(
            len(progress["solved"]), len(CHALLENGES)))
        for ch in CHALLENGES:
            print_challenge_row(ch, progress)
        print(dim("\n  next: cyberkit challenge show <id> | hint <id> | "
                  "submit <id> <answer> | solution <id>"))
        return

    if action == "stats":
        header("Your progress")
        for ch in CHALLENGES:
            print_challenge_row(ch, progress)
        return

    ch = find_challenge(args.id or "")
    if not ch:
        return fail("unknown challenge id (see: cyberkit challenge list)")
    title = "{} -- {} [{} / {}]".format(ch["id"], ch["title"], ch["cat"], ch["diff"])
    header(title)

    if action == "show":
        if ch["id"] in progress["solved"]:
            print(green("  ALREADY SOLVED -- nice!\n"))
        print(ch["body"])
        revealed = progress["hints"].get(ch["id"], 0)
        if revealed:
            print(dim("\n  ({}/{} hints revealed -- cyberkit challenge hint {})"
                      .format(revealed, len(ch["hints"]), ch["id"])))
        return

    if action == "hint":
        revealed = progress["hints"].get(ch["id"], 0)
        if revealed >= len(ch["hints"]):
            return info("all hints already revealed:\n   - " +
                        "\n   - ".join(ch["hints"]))
        hint = ch["hints"][revealed]
        progress["hints"][ch["id"]] = revealed + 1
        save_progress(progress)
        print(yellow("  hint {}/{}: ".format(revealed + 1, len(ch["hints"]))) + hint)
        return

    if action == "submit":
        if not args.answer:
            return fail("usage: cyberkit challenge submit <id> <answer ...>")
        answer = " ".join(args.answer)
        if challenge_check(ch, answer):
            if ch["id"] not in progress["solved"]:
                progress["solved"].append(ch["id"])
                save_progress(progress)
            ok("CORRECT! {} solved. ({} / {} done)".format(
                bold(ch["title"]), len(progress["solved"]), len(CHALLENGES)))
        else:
            fail("not quite -- try again, or ask for a hint: "
                 "cyberkit challenge hint " + ch["id"])
        return

    if action == "solution":
        solved = ch["id"] in progress["solved"]
        if not solved and not args.yes:
            confirm = input("Revealing the solution marks the challenge as "
                            "seen. Continue? [y/N]: ").strip().lower()
            if confirm != "y":
                return info("cancelled -- try a hint instead")
        print(ch["solution"])
        return

# =================================================================
# SECTION 9 -- PLAYGROUND (Python script templates)
# =================================================================
TEMPLATES = {
    "port_scanner": {
        "title": "Threaded TCP port scanner",
        "desc": "sockets + threads: the 'hello world' of offensive tooling",
        "code": r'''#!/usr/bin/env python3
# port_scanner.py -- threaded TCP connect scanner (beginner friendly)
#
# WHAT YOU LEARN: sockets, ThreadPoolExecutor, how port scanning works.
# USAGE:  python3 port_scanner.py scanme.nmap.org --ports 20-100
#         python3 port_scanner.py 127.0.0.1 --ports 1-1024 --timeout 0.3
# ETHICS: only scan systems you own or have permission to test.

import argparse
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


def scan_port(host, port, timeout):
    """Return the port number if a TCP connection succeeds, else None."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return port
    except OSError:
        return None


def parse_ports(spec):
    """'80,443' or '1-1024' -> sorted list."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-")
            ports.update(range(int(lo), int(hi) + 1))
        elif part:
            ports.add(int(part))
    return sorted(ports)


def main():
    ap = argparse.ArgumentParser(description="Simple threaded TCP port scanner")
    ap.add_argument("host", help="target host (must be yours / authorized)")
    ap.add_argument("--ports", default="22,80,443,3306,8080")
    ap.add_argument("--timeout", type=float, default=0.8)
    ap.add_argument("--workers", type=int, default=100)
    args = ap.parse_args()

    ip = socket.gethostbyname(args.host)
    print("[*] scanning %s (%s), ports: %s" % (args.host, ip, args.ports))
    open_ports = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(scan_port, ip, p, args.timeout): p
                   for p in parse_ports(args.ports)}
        for fut in as_completed(futures):
            port = fut.result()
            if port:
                print("[+] %-5d open" % port)
                open_ports.append(port)
    print("[*] done: %d open port(s)" % len(open_ports))


if __name__ == "__main__":
    main()
''',
    },
    "hash_cracker": {
        "title": "Dictionary hash cracker",
        "desc": "hashlib + wordlists: how password databases really get popped",
        "code": r'''#!/usr/bin/env python3
# hash_cracker.py -- offline dictionary attack against unsalted hashes
#
# WHAT YOU LEARN: hashlib, wordlist attacks, why salted+slow hashes
#                 (bcrypt/argon2) matter.
# USAGE:  python3 hash_cracker.py 5f4dcc3b5aa765d61d8327deb882cf99
#         python3 hash_cracker.py <sha256> --wordlist rockyou.txt
# ETHICS: crack only hashes you own (your lab, your CTF).

import argparse
import hashlib
import time

HASH_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


def mutations(word):
    """Try the word plus the tweaks humans actually make."""
    for w in (word, word.lower(), word.upper(), word.capitalize()):
        yield w
    yield word + "1"
    yield word + "123"
    yield word + "!"
    yield word.capitalize() + "!"


def main():
    ap = argparse.ArgumentParser(description="Dictionary hash cracker")
    ap.add_argument("hash", help="target digest (md5/sha1/sha256/sha512)")
    ap.add_argument("--wordlist", default=None,
                    help="path to wordlist (default: small built-in list)")
    args = ap.parse_args()

    target = args.hash.strip().lower()
    algo = HASH_BY_LEN.get(len(target))
    if not algo:
        raise SystemExit("[-] unsupported hash length (%d chars)" % len(target))
    print("[*] algorithm: %s" % algo)

    if args.wordlist:
        fh = open(args.wordlist, "r", encoding="utf-8", errors="ignore")
    else:
        fh = ["password", "123456", "letmein", "qwerty", "monkey", "dragon",
              "football", "iloveyou", "admin", "welcome", "password1",
              "p@ssw0rd", "sunshine", "master", "hello", "freedom"]
        print("[*] using built-in demo list (pass --wordlist rockyou.txt)")

    start, tries, found = time.time(), 0, None
    for line in fh:
        base = line.rstrip("\r\n")
        if not base:
            continue
        for candidate in mutations(base):
            tries += 1
            if hashlib.new(algo, candidate.encode()).hexdigest() == target:
                found = candidate
                break
        if found:
            break
    if hasattr(fh, "close"):
        fh.close()

    if found:
        print("[+] CRACKED: %s  (%d tries, %.2fs)" % (found, tries, time.time() - start))
    else:
        print("[-] not found (%d tries) -- bigger wordlist needed" % tries)


if __name__ == "__main__":
    main()
''',
    },
    "log_analyzer": {
        "title": "SSH log brute-force detector",
        "desc": "regex + Counter: blue-team log triage in 50 lines",
        "code": r'''#!/usr/bin/env python3
# log_analyzer.py -- flag brute-force attacks in SSH auth logs
#
# WHAT YOU LEARN: defensive regex parsing, Counter, incident triage.
# USAGE:  python3 log_analyzer.py /var/log/auth.log --threshold 5
# TRY:    create a fake log and feed it in, or parse your own VM's log.

import argparse
import re
from collections import Counter

FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from "
                     r"(\d{1,3}(?:\.\d{1,3}){3})")
OK_RE = re.compile(r"Accepted \S+ for (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")


def main():
    ap = argparse.ArgumentParser(description="SSH brute-force detector")
    ap.add_argument("logfile", help="auth.log style file")
    ap.add_argument("--threshold", type=int, default=5,
                    help="failures per IP before it is flagged")
    args = ap.parse_args()

    fails = Counter()
    success_from = []
    with open(args.logfile, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = FAIL_RE.search(line)
            if m:
                fails[m.group(2)] += 1
                continue
            m = OK_RE.search(line)
            if m:
                success_from.append((m.group(2), m.group(1)))

    print("[*] parsed %s" % args.logfile)
    print("[*] %d failed attempts, %d successful logins"
          % (sum(fails.values()), len(success_from)))

    suspects = {ip for ip, n in fails.items() if n >= args.threshold}
    for ip, n in fails.most_common(10):
        flag = "  <-- SUSPECT" if ip in suspects else ""
        print("    %-16s %4d failed%s" % (ip, n, flag))

    for ip, user in success_from:
        if ip in suspects:
            print("[!] CRITICAL: suspect %s logged in as %r" % (ip, user))


if __name__ == "__main__":
    main()
''',
    },
    "banner_grabber": {
        "title": "Service banner grabber",
        "desc": "raw sockets: fingerprint what is really listening on a port",
        "code": r'''#!/usr/bin/env python3
# banner_grabber.py -- read the greeting a service sends on connect
#
# WHAT YOU LEARN: raw sockets, timeouts, why old services leak versions
#                 (banner: "SSH-2.0-OpenSSH_7.4" -> version attacks).
# USAGE:  python3 banner_grabber.py scanme.nmap.org 22
# ETHICS: authorized targets only.

import argparse
import socket


def grab(host, port, timeout=3.0):
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        try:
            data = s.recv(1024)          # many services greet immediately
        except socket.timeout:
            data = b""
        if not data:                     # shy service: send a benign probe
            s.sendall(b"HEAD / HTTP/1.1\r\nHost: %s\r\n\r\n" % host.encode())
            try:
                data = s.recv(1024)
            except socket.timeout:
                data = b""
    return data.decode("utf-8", "replace").strip()


def main():
    ap = argparse.ArgumentParser(description="TCP banner grabber")
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--timeout", type=float, default=3.0)
    args = ap.parse_args()

    try:
        banner = grab(args.host, args.port, args.timeout)
    except OSError as exc:
        raise SystemExit("[-] failed: %s" % exc)
    if banner:
        print("[+] %s:%d says: %s" % (args.host, args.port, banner.splitlines()[0]))
        for line in banner.splitlines()[1:6]:
            print("    " + line)
    else:
        print("[-] no banner (port open but silent)")


if __name__ == "__main__":
    main()
''',
    },
    "password_auditor": {
        "title": "Password strength auditor",
        "desc": "math.log2 + pattern rules: quantify what makes passwords weak",
        "code": r'''#!/usr/bin/env python3
# password_auditor.py -- estimate password strength with entropy math
#
# WHAT YOU LEARN: Shannon-style entropy, character pools, why length
#                 beats complexity, common-pattern detection.
# USAGE:  python3 password_auditor.py "hunter2"
#         python3 password_auditor.py            (hidden prompt)

import argparse
import getpass
import math
import re
import string

COMMON = {"password", "123456", "qwerty", "letmein", "iloveyou", "admin",
          "welcome", "monkey", "dragon", "master", "sunshine", "princess",
          "football", "abc123", "password1", "password123", "p@ssw0rd"}


def audit(pw):
    pool = 0
    if re.search(r"[a-z]", pw): pool += 26
    if re.search(r"[A-Z]", pw): pool += 26
    if re.search(r"[0-9]", pw): pool += 10
    if re.search(r"[^a-zA-Z0-9]", pw): pool += 33
    entropy = len(pw) * math.log2(pool) if pool else 0

    problems = []
    if pw.lower() in COMMON:
        problems.append("it is a top common password")
    if re.search(r"(.)\1\1", pw):
        problems.append("repeated characters")
    if re.search(r"(012|123|234|345|456|678|789|abc|bcd|cde|qwer|asdf)", pw.lower()):
        problems.append("predictable sequence")
    if len(pw) < 12:
        problems.append("shorter than 12 chars")
    return entropy, problems


def main():
    ap = argparse.ArgumentParser(description="Password strength auditor")
    ap.add_argument("password", nargs="?", help="omit to be prompted (hidden)")
    args = ap.parse_args()
    pw = args.password or getpass.getpass("password to audit: ")

    entropy, problems = audit(pw)
    print("[*] length: %d   entropy ~ %.1f bits" % (len(pw), entropy))
    for problem in problems:
        print("[-] " + problem)
    for label, rate in (("offline GPU (1e11 guesses/s)", 1e11),
                        ("online throttled (1e4/s)", 1e4)):
        seconds = (2 ** entropy) / rate
        print("    %-32s %s" % (label + ":", human(seconds)))
    verdict = ("VERY WEAK" if entropy < 28 else "WEAK" if entropy < 36 else
               "FAIR" if entropy < 60 else "STRONG" if entropy < 80 else
               "VERY STRONG")
    if problems and entropy >= 36:
        verdict = "WEAKENED BY PATTERNS"
    print("[=] verdict: %s" % verdict)


def human(seconds):
    if seconds < 1:
        return "instantly"
    for unit, size in (("second", 60), ("minute", 60), ("hour", 24),
                       ("day", 365), ("year", 1000)):
        if seconds < size:
            return "%.1f %ss" % (seconds, unit)
        seconds /= size
    return "billions of years"


if __name__ == "__main__":
    main()
''',
    },
    "subdomain_enum": {
        "title": "Subdomain enumerator",
        "desc": "DNS resolution in threads: the classic recon first script",
        "code": r'''#!/usr/bin/env python3
# subdomain_enum.py -- discover subdomains by resolving common prefixes
#
# WHAT YOU LEARN: DNS basics, socket.gethostbyname, threading IO.
# USAGE:  python3 subdomain_enum.py example.com
# ETHICS: passive recon is polite; hammering DNS is not. Sleep nicely.

import argparse
import socket
from concurrent.futures import ThreadPoolExecutor

PREFIXES = ["www", "mail", "ftp", "vpn", "admin", "portal", "dev", "test",
            "staging", "api", "ns1", "ns2", "git", "jenkins", "intranet",
            "blog", "shop", "cloud", "remote", "sso"]


def resolve(prefix, domain):
    sub = "%s.%s" % (prefix, domain)
    try:
        ip = socket.gethostbyname(sub)
        return sub, ip
    except socket.gaierror:
        return None


def main():
    ap = argparse.ArgumentParser(description="Tiny subdomain enumerator")
    ap.add_argument("domain")
    ap.add_argument("--prefixes", default=",".join(PREFIXES))
    ap.add_argument("--workers", type=int, default=10)
    args = ap.parse_args()

    prefixes = [p.strip() for p in args.prefixes.split(",") if p.strip()]
    print("[*] checking %d prefixes under %s" % (len(prefixes), args.domain))
    found = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for result in pool.map(lambda p: resolve(p, args.domain), prefixes):
            if result:
                sub, ip = result
                print("[+] %-28s %s" % (sub, ip))
                found += 1
    print("[*] %d subdomain(s) resolved" % found)


if __name__ == "__main__":
    main()
''',
    },
    "encoder_tool": {
        "title": "Multi-format encoder/decoder",
        "desc": "base64/hex/url/binary codecs: the CTF swiss-army knife",
        "code": r'''#!/usr/bin/env python3
# encoder_tool.py -- encode/decode text in the formats CTFs love
#
# WHAT YOU LEARN: base64/hex/url/binary encodings and how to spot them.
# USAGE:  python3 encoder_tool.py -e b64 "hello"
#         python3 encoder_tool.py -d hex "68656c6c6f"
# IDEA:   add auto-detection (try every format, score printable output).

import argparse
import base64
import urllib.parse


def encode(fmt, text):
    data = text.encode()
    if fmt == "b64":
        return base64.b64encode(data).decode()
    if fmt == "hex":
        return data.hex()
    if fmt == "url":
        return urllib.parse.quote(text, safe="")
    if fmt == "bin":
        return " ".join(format(b, "08b") for b in data)
    if fmt == "rot13":
        return text.encode().decode("rot13") if False else rot13(text)
    raise SystemExit("unknown format: %s" % fmt)


def decode(fmt, text):
    if fmt == "b64":
        return base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "replace")
    if fmt == "hex":
        return bytes.fromhex(text.strip()).decode("utf-8", "replace")
    if fmt == "url":
        return urllib.parse.unquote(text)
    if fmt == "bin":
        bits = "".join(text.split())
        return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)
                     ).decode("utf-8", "replace")
    if fmt == "rot13":
        return rot13(text)
    raise SystemExit("unknown format: %s" % fmt)


def rot13(text):
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + 13) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + 13) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def main():
    ap = argparse.ArgumentParser(description="CTF codec tool")
    ap.add_argument("-e", "--encode", choices=["b64", "hex", "url", "bin", "rot13"])
    ap.add_argument("-d", "--decode", choices=["b64", "hex", "url", "bin", "rot13"])
    ap.add_argument("text")
    args = ap.parse_args()
    if args.encode:
        print(encode(args.encode, args.text))
    elif args.decode:
        print(decode(args.decode, args.text))
    else:
        ap.error("choose -e or -d")


if __name__ == "__main__":
    main()
''',
    },
    "caesar_cracker": {
        "title": "Caesar cipher cracker",
        "desc": "letter-frequency scoring: crack ciphers without the key",
        "code": r'''#!/usr/bin/env python3
# caesar_cracker.py -- brute force Caesar shifts, rank by English-likeness
#
# WHAT YOU LEARN: frequency analysis -- the attack that broke classical
#                 cryptography. 'E' is the most common English letter.
# USAGE:  python3 caesar_cracker.py "Wlsj gwcn wjmnja"

import argparse
import string

ENGLISH_FREQ = {  # relative frequency of letters in English text (%)
    "e": 12.7, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7,
    "s": 6.3, "h": 6.1, "r": 6.0, "d": 4.3, "l": 4.0, "c": 2.8,
    "u": 2.8, "m": 2.4, "w": 2.4, "f": 2.2, "g": 2.0, "y": 2.0,
    "p": 1.9, "b": 1.5, "v": 1.0, "k": 0.8, "j": 0.15, "x": 0.15,
    "q": 0.1, "z": 0.07,
}


def shift_text(text, k):
    out = []
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base + k) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def english_score(text):
    """Higher = more English-like (chi-squared against letter freqs)."""
    letters = [c.lower() for c in text if c.isalpha()]
    if not letters:
        return -999
    total = len(letters)
    score = 0.0
    for ch, expect in ENGLISH_FREQ.items():
        observed = 100.0 * letters.count(ch) / total
        score -= (observed - expect) ** 2 / expect
    return score


def main():
    ap = argparse.ArgumentParser(description="Caesar brute forcer")
    ap.add_argument("ciphertext")
    args = ap.parse_args()

    results = []
    for k in range(26):
        candidate = shift_text(args.ciphertext, -k)
        results.append((english_score(candidate), k, candidate))
    results.sort(reverse=True)

    score, k, text = results[0]
    print("[+] best guess (shift=%d): %s" % (k, text))
    print("[*] runners-up:")
    for score, k, text in results[1:4]:
        print("    shift=%-2d %s" % (k, text))


if __name__ == "__main__":
    main()
''',
    },
}

def cmd_templates(args):
    header("Playground templates")
    for name, tpl in TEMPLATES.items():
        print("  {:18} {}".format(green(name), tpl["title"]))
        print("  {:18} {}".format("", dim(tpl["desc"])))
    print(dim("\n  generate: cyberkit new my_scanner.py --from port_scanner"))
    print(dim("  then edit it, break it, improve it -- that is the point."))

def cmd_new(args):
    tpl = TEMPLATES.get(args.template)
    if not tpl:
        return fail("unknown template '{}'. see: cyberkit templates".format(args.template))
    if os.path.exists(args.outfile) and not args.force:
        return fail("{} exists (use --force to overwrite)".format(args.outfile))
    with open(args.outfile, "w", encoding="utf-8") as fh:
        fh.write(tpl["code"])
    os.chmod(args.outfile, 0o755)
    ok("created {}".format(bold(args.outfile)))
    info("read it top to bottom -- every line is commented")
    info("run it: python3 {} --help".format(args.outfile))

def cmd_run(args):
    if not os.path.exists(args.script):
        return fail("no such file: " + args.script)
    try:
        code = subprocess.call([sys.executable, args.script] + (args.extra or []))
    except KeyboardInterrupt:
        code = 130
    sys.exit(code)

def cmd_about(args):
    show_banner()
    print("  {} is a single-file, zero-dependency Python toolkit for\n"
          "  learning cybersecurity by DOING:\n".format(bold("CyberKit")))
    print("    {}  encode/decode, hashes & cracking, ciphers, password\n"
          "                  audits, port scan, banner grab, HTTP header audit,\n"
          "                  subnet math, log triage, entropy, strings, payloads".format(cyan("Toolkit   ")))
    print("    {}  {} guided Python lessons from absolute zero, auto-graded".format(
        cyan("Learn      "), len(LESSONS)))
    print("    {}  {} CTF-style challenges with hints, solutions, progress".format(
        cyan("Challenges"), len(CHALLENGES)))
    print("    {}  {} Python script templates to generate & hack on".format(
        cyan("Playground"), len(TEMPLATES)))
    print("\n  version {} | progress file: {}".format(__version__, PROGRESS_FILE))
    print(yellow("\n  " + LEGAL_NOTE))

# =================================================================
# SECTION 10 -- INTERACTIVE MODE (REPL)
# =================================================================
def menu(title, options, exit_label="Back"):
    """Numbered menu. options: list of (label). Returns index or None."""
    print("\n" + bold(title))
    for i, label in enumerate(options, 1):
        print("   {:2}) {}".format(i, label))
    print("    0) " + dim(exit_label))
    try:
        choice = input(bold("  choice> ")).strip()
    except (EOFError, KeyboardInterrupt):
        return None
    if not choice or choice == "0":
        return None
    try:
        idx = int(choice) - 1
        if 0 <= idx < len(options):
            return idx
    except ValueError:
        pass
    fail("pick a number from the menu")
    return menu(title, options, exit_label)

def ask(prompt, default=None):
    suffix = dim(" [{}]".format(default)) if default not in (None, "") else ""
    try:
        val = input("  {}{}: ".format(prompt, suffix)).strip()
    except (EOFError, KeyboardInterrupt):
        return None
    return val or default

TOOL_MENU = [
    ("encode",   "Encode text (base64, hex, url, binary...)"),
    ("decode",   "Decode text"),
    ("auto",     "Auto-detect & decode (CTF favorite)"),
    ("hash",     "Compute hashes (md5/sha1/sha256/...)"),
    ("crack",    "Crack a hash with a wordlist"),
    ("caesar",   "Caesar cipher (brute force all shifts)"),
    ("rot13",    "ROT13"),
    ("vigenere", "Vigenere cipher"),
    ("xor",      "XOR encrypt/decrypt"),
    ("atbash",   "Atbash cipher"),
    ("passwd",   "Audit a password's strength"),
    ("genpass",  "Generate strong passwords"),
    ("scan",     "TCP port scan (authorized targets!)"),
    ("banner",   "Grab a service banner"),
    ("subnet",   "IPv4 subnet calculator"),
    ("headers",  "Audit HTTP security headers"),
    ("logparse", "Analyze SSH logs for brute force"),
    ("entropy",  "Shannon entropy (text or file)"),
    ("strings",  "Extract strings from a file"),
    ("payloads", "Payload cheat-sheets (labs only)"),
]

def repl_prompt_tool(name):
    from types import SimpleNamespace
    ns = SimpleNamespace()
    if name in ("encode", "decode"):
        ns.format = ask("Format ({})".format("/".join(FORMATS)), "b64")
        if ns.format is None: return None
        field = "text" if name == "encode" else "data"
        setattr(ns, field, ask("Text"))
    elif name == "auto":
        ns.data = ask("String to identify")
    elif name == "hash":
        ns.text = ask("Text to hash")
        ns.file = None
        ns.algo = ask("Algorithm (all/md5/sha1/sha256/sha512)", "all")
    elif name == "crack":
        ns.hash = ask("Hash")
        ns.wordlist = ask("Wordlist path (blank = built-in)", None)
    elif name == "caesar":
        ns.text = ask("Ciphertext")
        ns.shift = ask("Shift (blank = brute force)", None)
        ns.brute = ns.shift is None
        if ns.shift is not None:
            ns.shift = int(ns.shift)
    elif name == "rot13":
        ns.text = ask("Text")
    elif name == "vigenere":
        ns.decrypt = (ask("e or d", "e").lower() == "d")
        ns.key = ask("Key")
        ns.text = ask("Text")
    elif name == "xor":
        ns.decrypt = (ask("e or d", "e").lower() == "d")
        ns.key = ask("Key")
        ns.data = ask("Text or hex")
        ns.b64 = False
    elif name == "atbash":
        ns.text = ask("Text")
    elif name == "passwd":
        ns.password = ask("Password to audit")
    elif name == "genpass":
        ns.length = int(ask("Length", "20"))
        ns.count = int(ask("How many", "5"))
        ns.no_symbols = False
        ns.no_ambiguous = True
    elif name == "scan":
        print(dim("  " + LEGAL_NOTE))
        ns.host = ask("Host (e.g. scanme.nmap.org)")
        ns.ports = ask("Ports (e.g. 1-1000, 80,443 or 'top')", "top")
        ns.timeout = float(ask("Timeout seconds", "1.0"))
    elif name == "banner":
        print(dim("  " + LEGAL_NOTE))
        ns.host = ask("Host")
        ns.port = int(ask("Port"))
        ns.timeout = 3.0
    elif name == "subnet":
        ns.cidr = ask("CIDR (e.g. 192.168.1.0/24)")
        ns.ip = ask("Check an IP inside it? (blank = skip)", None)
    elif name == "headers":
        print(dim("  " + LEGAL_NOTE))
        ns.url = ask("URL")
        ns.nosslcheck = False
    elif name == "logparse":
        ns.file = ask("Path to auth log")
        ns.threshold = int(ask("Brute-force threshold", "5"))
    elif name == "entropy":
        ns.text = ask("Text (blank = analyze a file instead)", None)
        ns.file = None if ns.text else ask("File path")
    elif name == "strings":
        ns.file = ask("File path")
        ns.min = int(ask("Minimum length", "4"))
    elif name == "payloads":
        ns.category = ask("Category ({})".format("/".join(sorted(PAYLOADS))), None)
    else:
        fail("not available in interactive mode")
        return None
    if getattr(ns, "text", None) in (None, "") and name not in (
            "scan", "headers", "logparse", "strings", "payloads", "entropy",
            "subnet", "genpass"):
        fail("text required")
        return None
    return ns

def repl():
    show_banner()
    handlers = {"encode": cmd_encode, "decode": cmd_decode, "auto": cmd_auto,
                "hash": cmd_hash, "crack": cmd_crack, "caesar": cmd_caesar,
                "rot13": cmd_rot13, "vigenere": cmd_vigenere, "xor": cmd_xor,
                "atbash": cmd_atbash, "passwd": cmd_passwd, "genpass": cmd_genpass,
                "scan": cmd_scan, "banner": cmd_banner, "subnet": cmd_subnet,
                "headers": cmd_headers, "logparse": cmd_logparse,
                "entropy": cmd_entropy, "strings": cmd_strings,
                "payloads": cmd_payloads}
    from types import SimpleNamespace
    while True:
        choice = menu(bold("CYBERKIT -- main menu"),
                      ["Toolkit (20 tools)",
                       "Learn Python for cyber ({} guided lessons, zero experience needed)".format(len(LESSONS)),
                       "Challenges ({} CTF-style, with hints)".format(len(CHALLENGES)),
                       "Playground (Python script templates)",
                       "About"])
        if choice is None:
            print(dim("\n  stay curious. stay ethical. bye!"))
            return
        if choice == 0:
            while True:
                tchoice = menu(bold("Toolkit"), [lbl for _, lbl in TOOL_MENU])
                if tchoice is None:
                    break
                name = TOOL_MENU[tchoice][0]
                ns = repl_prompt_tool(name)
                if ns is None:
                    continue
                try:
                    handlers[name](ns)
                except (ValueError, OSError) as exc:
                    fail(str(exc))
        elif choice == 1:
            while True:
                progress = load_progress()
                done = progress.get("lessons", [])
                labels = ["{} {} -- {}".format(
                    green("[done]") if lesson["n"] in done else "       ",
                    lesson["title"], lesson["concepts"][0]) for lesson in LESSONS]
                lchoice = menu(bold("Python lessons (start at 1, do them in order)"),
                               labels)
                if lchoice is None:
                    break
                lesson = LESSONS[lchoice]
                while True:
                    achoice = menu("Lesson {} -- {}".format(lesson["n"], lesson["title"]),
                                   ["Show the lesson", "Create my exercise file",
                                    "Check my solution"])
                    if achoice is None:
                        break
                    if achoice == 0:
                        learn_show(lesson["n"])
                    elif achoice == 1:
                        default = "lesson{}_{}.py".format(lesson["n"], lesson["slug"])
                        fname = ask("Save exercise file as", default)
                        if fname:
                            learn_new(lesson["n"], fname)
                    else:
                        fname = ask("Which file should I check?",
                                    "lesson{}_{}.py".format(lesson["n"], lesson["slug"]))
                        if fname:
                            learn_check(fname, lesson["n"])
        elif choice == 2:
            while True:
                progress = load_progress()
                labels = ["{} {} [{}]".format(
                    "*" if ch["id"] in progress["solved"] else " ",
                    ch["title"], ch["diff"]) for ch in CHALLENGES]
                cchoice = menu(bold("Challenges (* = solved)"), labels)
                if cchoice is None:
                    break
                ch = CHALLENGES[cchoice]
                while True:
                    achoice = menu("Challenge: {} ({})".format(ch["title"], ch["id"]),
                                   ["Show challenge", "Reveal next hint",
                                    "Submit answer", "View solution"])
                    if achoice is None:
                        break
                    if achoice == 0:
                        cmd_challenge(SimpleNamespace(action="show", id=ch["id"],
                                                      answer=[], yes=False))
                    elif achoice == 1:
                        cmd_challenge(SimpleNamespace(action="hint", id=ch["id"],
                                                      answer=[], yes=False))
                    elif achoice == 2:
                        answer = ask("Your answer")
                        if answer:
                            cmd_challenge(SimpleNamespace(
                                action="submit", id=ch["id"], answer=[answer],
                                yes=False))
                    else:
                        cmd_challenge(SimpleNamespace(
                            action="solution", id=ch["id"], answer=[], yes=True))
        elif choice == 3:
            while True:
                pchoice = menu(bold("Playground templates"),
                               ["{} -- {}".format(t["title"], dim(t["desc"]))
                                for t in TEMPLATES.values()])
                if pchoice is None:
                    break
                name = list(TEMPLATES)[pchoice]
                outfile = ask("Save as", name + ".py")
                if not outfile:
                    continue
                cmd_challenge_ns = None
                cmd_new(SimpleNamespace(outfile=outfile, template=name, force=False))
                run_now = ask("Run it with --help now? (y/N)", "N").lower() == "y"
                if run_now:
                    cmd_run(SimpleNamespace(script=outfile, extra=["--help"]))
        else:
            cmd_about(SimpleNamespace())

# =================================================================
# SECTION 11 -- COMMAND LINE PARSER
# =================================================================
def build_parser():
    parser = argparse.ArgumentParser(
        prog="cyberkit",
        description="CyberKit -- all-in-one cybersecurity coding toolkit "
                    "(tools + challenges + playground). Run with no "
                    "arguments for interactive mode.")
    parser.add_argument("--version", action="version",
                        version="cyberkit {}".format(__version__))
    parser.add_argument("-i", "--interactive", action="store_true",
                        help="force the interactive menu (default when no "
                             "arguments are given in a terminal)")
    parser.add_argument("--no-color", action="store_true", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="cmd")

    p = sub.add_parser("encode", help="encode text")
    p.add_argument("format", choices=FORMATS)
    p.add_argument("text", nargs="+")
    p = sub.add_parser("decode", help="decode data")
    p.add_argument("format", choices=FORMATS)
    p.add_argument("data", nargs="+")
    p = sub.add_parser("auto", help="auto-detect encoding (CTF favorite)")
    p.add_argument("data", nargs="+")
    p = sub.add_parser("hash", help="compute hashes")
    p.add_argument("text", nargs="*")
    p.add_argument("--file")
    p.add_argument("--algo", default="all", choices=HASH_ALGOS + ["all"])
    p = sub.add_parser("crack", help="wordlist attack on a hash")
    p.add_argument("hash")
    p.add_argument("-w", "--wordlist")
    p = sub.add_parser("caesar", help="Caesar cipher (default: brute force)")
    p.add_argument("text", nargs="+")
    p.add_argument("--shift", type=int)
    p.add_argument("--brute", action="store_true")
    p = sub.add_parser("rot13", help="ROT13")
    p.add_argument("text", nargs="+")
    p = sub.add_parser("vigenere", help="Vigenere cipher")
    p.add_argument("key")
    p.add_argument("text", nargs="+")
    p.add_argument("-d", "--decrypt", action="store_true")
    p = sub.add_parser("xor", help="XOR encrypt/decrypt (hex I/O)")
    p.add_argument("key")
    p.add_argument("data", nargs="+")
    p.add_argument("-d", "--decrypt", action="store_true")
    p.add_argument("--b64", action="store_true", help="base64 I/O instead of hex")
    p = sub.add_parser("atbash", help="Atbash cipher")
    p.add_argument("text", nargs="+")
    p = sub.add_parser("passwd", help="audit password strength")
    p.add_argument("password")
    p = sub.add_parser("genpass", help="generate strong passwords")
    p.add_argument("--len", dest="length", type=int, default=20)
    p.add_argument("--count", type=int, default=5)
    p.add_argument("--no-symbols", action="store_true")
    p.add_argument("--no-ambiguous", action="store_true")
    p = sub.add_parser("scan", help="TCP connect scan (authorized targets only)")
    p.add_argument("host")
    p.add_argument("-p", "--ports", default="top",
                   help="e.g. 22,80,443 | 1-1024 | top")
    p.add_argument("--timeout", type=float, default=1.0)
    p = sub.add_parser("banner", help="grab a service banner")
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("--timeout", type=float, default=3.0)
    p = sub.add_parser("subnet", help="IPv4 subnet calculator")
    p.add_argument("cidr")
    p.add_argument("--ip", help="check membership of this IP")
    p = sub.add_parser("headers", help="audit HTTP security headers")
    p.add_argument("url")
    p.add_argument("--nosslcheck", action="store_true")
    p = sub.add_parser("logparse", help="detect brute force in SSH logs")
    p.add_argument("file")
    p.add_argument("--threshold", type=int, default=5)
    p = sub.add_parser("entropy", help="Shannon entropy of text or file")
    p.add_argument("text", nargs="*")
    p.add_argument("--file")
    p = sub.add_parser("strings", help="extract printable strings from a file")
    p.add_argument("file")
    p.add_argument("--min", type=int, default=4)
    p.add_argument("--limit", type=int, default=100)
    p = sub.add_parser("payloads", help="payload cheat-sheets (labs only)")
    p.add_argument("category", nargs="?", default=None)
    p = sub.add_parser("learn", help="guided Python lessons from zero, auto-graded")
    p.add_argument("action", nargs="?", default="list",
                   choices=["list", "show", "new", "check"])
    p.add_argument("what", nargs="?")
    p.add_argument("extra", nargs="?")
    p.add_argument("--lesson", type=int)
    p = sub.add_parser("roadmap", help="beginner -> security-coder path")
    p = sub.add_parser("challenge", help="CTF-style challenges")
    p.add_argument("action", nargs="?", default="list",
                   choices=["list", "show", "hint", "submit", "solution",
                            "stats", "reset"])
    p.add_argument("id", nargs="?")
    p.add_argument("answer", nargs="*")
    p.add_argument("--yes", action="store_true")
    p = sub.add_parser("templates", help="list playground templates")
    p = sub.add_parser("new", help="generate a script from a template")
    p.add_argument("outfile")
    p.add_argument("--from", dest="template", required=True)
    p.add_argument("--force", action="store_true")
    p = sub.add_parser("run", help="run a python script")
    p.add_argument("script")
    p.add_argument("extra", nargs=argparse.REMAINDER)
    p = sub.add_parser("about", help="about CyberKit")
    return parser

HANDLERS = {
    "encode": cmd_encode, "decode": cmd_decode, "auto": cmd_auto,
    "hash": cmd_hash, "crack": cmd_crack, "caesar": cmd_caesar,
    "rot13": cmd_rot13, "vigenere": cmd_vigenere, "xor": cmd_xor,
    "atbash": cmd_atbash, "passwd": cmd_passwd, "genpass": cmd_genpass,
    "scan": cmd_scan, "banner": cmd_banner, "subnet": cmd_subnet,
    "headers": cmd_headers, "logparse": cmd_logparse, "entropy": cmd_entropy,
    "strings": cmd_strings, "payloads": cmd_payloads,
    "learn": cmd_learn, "roadmap": cmd_roadmap,
    "challenge": cmd_challenge, "templates": cmd_templates,
    "new": cmd_new, "run": cmd_run, "about": cmd_about,
}

def cli_join(seq):
    return " ".join(seq) if seq else ""

def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) == 3 and argv[0] == "_checkchild":
        _learn_check_child(argv[1], int(argv[2]))
        return 0
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "no_color", False):
        global USE_COLOR
        USE_COLOR = False
    forced = getattr(args, "interactive", False)
    if args.cmd is None or forced:
        if forced or sys.stdin.isatty():
            try:
                repl()
            except (KeyboardInterrupt, EOFError):
                print(dim("\n  bye!"))
                return 0
        else:
            parser.print_help()
            return 0
        return 0
    if args.cmd in ("encode", "decode", "auto", "caesar", "rot13", "vigenere",
                    "xor", "atbash", "hash", "entropy"):
        if getattr(args, "text", None) and isinstance(args.text, list):
            args.text = cli_join(args.text)
        if getattr(args, "data", None) and isinstance(args.data, list):
            args.data = cli_join(args.data)
    try:
        HANDLERS[args.cmd](args)
    except (KeyboardInterrupt, EOFError):
        print(dim("\n  interrupted."))
        return 130
    except SystemExit:
        raise
    except Exception as exc:  # friendly top-level guard
        fail("unexpected error: {}: {}".format(type(exc).__name__, exc))
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
