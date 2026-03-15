# 🎣 Phishing URL Detector

A Python cybersecurity tool that analyzes URLs for phishing indicators, assigns a threat score, and gives clear safety advice — built to protect users from malicious links.

---

## 📌 Features

- ✅ **11 security checks** per URL
- ✅ **Threat scoring system** (0–20 scale)
- ✅ **Visual threat bar** with colour coding
- ✅ **Brand impersonation detection** (PayPal, Google, Amazon etc.)
- ✅ **Batch scanning** — analyze multiple URLs at once
- ✅ **Education mode** — learn how to spot phishing URLs
- ✅ **Safety advice** — actionable recommendations per result
- ✅ **URL shortener detection**
- ✅ **No external libraries** — uses Python built-ins only

---

## 🖥️ Demo

```
ANALYZING URL
────────────────────────────────────────────────────────────
URL     : http://paypa1.login-verify.tk/account/confirm
Domain  : paypa1.login-verify.tk
Protocol: HTTP

CHECK                     RESULT
───────────────────────── ────────────────────────────────────
HTTPS Check               ⚠ Uses HTTP (not encrypted)
IP Address Check          ✓ Uses domain name
URL Length                ✓ URL length normal (47 chars)
Phishing Keywords         ✗ Multiple phishing keywords: login, verify, account, confirm
Suspicious TLD            ✗ Suspicious TLD detected: .tk
Subdomain Check           ✗ Too many subdomains (2) — suspicious
Brand Impersonation       ✗ BRAND IMPERSONATION detected: paypal
Special Characters        ✓ No suspicious special characters
Numbers in Domain         ⚠ Numbers in domain name: 1
Port Check                ✓ Standard port used
URL Shortener             ✓ Not a shortened URL

THREAT SCORE  : 19/20
THREAT LEVEL  : ████████████████████████████████████████  19/20
VERDICT       : ☠️  DANGEROUS — DO NOT VISIT
```

---

## 🔬 Security Checks Explained

| Check | What it looks for |
|-------|------------------|
| HTTPS | Is the connection encrypted? |
| IP Address | Does URL use raw IP instead of domain? |
| URL Length | Is the URL suspiciously long? |
| Phishing Keywords | Login, verify, account, confirm etc. |
| Suspicious TLD | .tk, .ml, .ga, .xyz (free/abused domains) |
| Subdomain Check | Too many subdomains = suspicious |
| Brand Impersonation | Fake PayPal, Google, Amazon domains |
| Special Characters | @, //, .., %00 in URL |
| Numbers in Domain | Unusual numbers like paypa1, g00gle |
| Port Check | Non-standard ports |
| URL Shortener | bit.ly, tinyurl etc. |

---

## 🚀 Getting Started

```bash
git clone https://github.com/feliue/phishing-url-detector.git
cd phishing-url-detector
python phishing_detector.py
```

---

## 📊 Threat Score Guide

| Score | Verdict |
|-------|---------|
| 0 | ✅ Safe |
| 1–3 | ✅ Likely Safe |
| 4–6 | ⚠️ Suspicious |
| 7–10 | 🚨 Likely Phishing |
| 11+ | ☠️ Dangerous |

---

## 📚 What I Learned

- URL parsing with Python's `urllib.parse`
- Regular expressions for pattern matching
- Phishing attack techniques and indicators
- How brand impersonation works
- Building threat scoring systems
- Cybersecurity awareness and education

---

## ⚠️ Disclaimer

This tool is for **educational purposes**. Always verify URLs through multiple sources before visiting. No tool can guarantee 100% detection accuracy.

---

## 📜 License

MIT License — free to use and modify.

---

## 👤 Author

**Abdulhakeem Umar Toyin**
Cybersecurity Student
GitHub: [@feliue](https://github.com/feliue)
Email: abdulhakeemumar616@gmail.com
