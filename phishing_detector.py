"""
==============================================
  Phishing URL Detector
  Author: Abdulhakeem Umar Toyin
  GitHub: github.com/feliue
  Description: A cybersecurity tool that analyzes
               URLs for phishing indicators and
               assigns a threat score
==============================================
"""

import re
import urllib.parse
import time
from datetime import datetime


# ── COLOUR CODES ──────────────────────────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
PURPLE = "\033[95m"
WHITE  = "\033[97m"
BOLD   = "\033[1m"
RESET  = "\033[0m"


# ── BANNER ────────────────────────────────────────────────────────────────────
def banner():
    print(f"""
{RED}{BOLD}
  ██████╗ ██╗  ██╗██╗███████╗██╗  ██╗██╗███╗   ██╗ ██████╗
  ██╔══██╗██║  ██║██║██╔════╝██║  ██║██║████╗  ██║██╔════╝
  ██████╔╝███████║██║███████╗███████║██║██╔██╗ ██║██║  ███╗
  ██╔═══╝ ██╔══██║██║╚════██║██╔══██║██║██║╚██╗██║██║   ██║
  ██║     ██║  ██║██║███████║██║  ██║██║██║ ╚████║╚██████╔╝
  ╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝
{RESET}
{WHITE}  Author : {GREEN}Abdulhakeem Umar Toyin{RESET}
{WHITE}  GitHub : {CYAN}github.com/feliue{RESET}
{WHITE}  Tool   : {YELLOW}Phishing URL Detector v1.0{RESET}
  {'─'*60}
""")


# ── KNOWN PHISHING KEYWORDS ───────────────────────────────────────────────────
PHISHING_KEYWORDS = [
    'login', 'signin', 'sign-in', 'log-in', 'verify', 'verification',
    'account', 'update', 'confirm', 'secure', 'security', 'banking',
    'paypal', 'amazon', 'google', 'facebook', 'apple', 'microsoft',
    'netflix', 'instagram', 'twitter', 'whatsapp', 'bank', 'wallet',
    'password', 'credential', 'urgent', 'suspended', 'locked',
    'limited', 'expire', 'click', 'free', 'winner', 'prize',
    'lucky', 'congratulations', 'reward', 'bonus', 'gift',
]

# ── SUSPICIOUS TLDS ───────────────────────────────────────────────────────────
SUSPICIOUS_TLDS = [
    '.tk', '.ml', '.ga', '.cf', '.gq',  # Free domains often used for phishing
    '.xyz', '.top', '.club', '.online', '.site',
    '.info', '.biz', '.ws', '.cc', '.pw',
]

# ── TRUSTED DOMAINS ───────────────────────────────────────────────────────────
TRUSTED_DOMAINS = [
    'google.com', 'facebook.com', 'amazon.com', 'apple.com',
    'microsoft.com', 'paypal.com', 'netflix.com', 'twitter.com',
    'instagram.com', 'linkedin.com', 'github.com', 'youtube.com',
    'wikipedia.org', 'stackoverflow.com',
]


# ── URL PARSER ────────────────────────────────────────────────────────────────
def parse_url(url):
    """Parse a URL into its components."""
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    try:
        parsed = urllib.parse.urlparse(url)
        return parsed
    except Exception:
        return None


# ── CHECK FUNCTIONS ───────────────────────────────────────────────────────────

def check_https(parsed):
    """Check if URL uses HTTPS."""
    if parsed.scheme == 'https':
        return 0, f"{GREEN}✓ Uses HTTPS (secure connection){RESET}"
    return 2, f"{YELLOW}⚠ Uses HTTP (not encrypted){RESET}"


def check_ip_address(parsed):
    """Check if URL uses IP address instead of domain name."""
    host = parsed.netloc.split(':')[0]
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    if re.match(ip_pattern, host):
        return 4, f"{RED}✗ Uses IP address instead of domain — HIGH RISK{RESET}"
    return 0, f"{GREEN}✓ Uses domain name (not IP address){RESET}"


def check_url_length(url):
    """Check if URL is suspiciously long."""
    length = len(url)
    if length > 100:
        return 3, f"{RED}✗ URL very long ({length} chars) — suspicious{RESET}"
    elif length > 75:
        return 1, f"{YELLOW}⚠ URL moderately long ({length} chars){RESET}"
    return 0, f"{GREEN}✓ URL length normal ({length} chars){RESET}"


def check_suspicious_keywords(url):
    """Check for phishing keywords in URL."""
    url_lower = url.lower()
    found = [kw for kw in PHISHING_KEYWORDS if kw in url_lower]
    if len(found) >= 3:
        return 4, f"{RED}✗ Multiple phishing keywords: {', '.join(found[:5])}{RESET}"
    elif len(found) > 0:
        return 2, f"{YELLOW}⚠ Phishing keywords found: {', '.join(found[:3])}{RESET}"
    return 0, f"{GREEN}✓ No phishing keywords detected{RESET}"


def check_suspicious_tld(parsed):
    """Check for suspicious top-level domains."""
    host = parsed.netloc.lower()
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            return 3, f"{RED}✗ Suspicious TLD detected: {tld}{RESET}"
    return 0, f"{GREEN}✓ TLD appears normal{RESET}"


def check_subdomains(parsed):
    """Check for excessive subdomains (common phishing trick)."""
    host = parsed.netloc.split(':')[0]
    parts = host.split('.')
    subdomain_count = len(parts) - 2
    if subdomain_count >= 3:
        return 3, f"{RED}✗ Too many subdomains ({subdomain_count}) — suspicious{RESET}"
    elif subdomain_count == 2:
        return 1, f"{YELLOW}⚠ Multiple subdomains detected{RESET}"
    return 0, f"{GREEN}✓ Normal subdomain structure{RESET}"


def check_brand_impersonation(parsed):
    """Check if URL tries to impersonate a trusted brand."""
    host = parsed.netloc.lower()
    findings = []
    for brand in TRUSTED_DOMAINS:
        brand_name = brand.split('.')[0]
        if brand_name in host and brand not in host:
            findings.append(brand_name)
    if findings:
        return 5, f"{RED}✗ BRAND IMPERSONATION detected: {', '.join(findings)}{RESET}"
    return 0, f"{GREEN}✓ No brand impersonation detected{RESET}"


def check_special_characters(url):
    """Check for suspicious special characters in URL."""
    suspicious_chars = ['@', '//', '..', '%20', '%00', 'javascript:']
    found = [c for c in suspicious_chars if c in url]
    if found:
        return 3, f"{RED}✗ Suspicious characters found: {', '.join(found)}{RESET}"
    return 0, f"{GREEN}✓ No suspicious special characters{RESET}"


def check_numbers_in_domain(parsed):
    """Check if domain has unusual numbers."""
    host = parsed.netloc.split(':')[0]
    domain = host.split('.')[-2] if len(host.split('.')) >= 2 else host
    numbers = re.findall(r'\d+', domain)
    if numbers:
        return 1, f"{YELLOW}⚠ Numbers in domain name: {', '.join(numbers)}{RESET}"
    return 0, f"{GREEN}✓ No suspicious numbers in domain{RESET}"


def check_port(parsed):
    """Check if URL uses a non-standard port."""
    if ':' in parsed.netloc:
        port = parsed.netloc.split(':')[-1]
        if port not in ['80', '443', '8080', '8443']:
            return 2, f"{YELLOW}⚠ Non-standard port detected: {port}{RESET}"
    return 0, f"{GREEN}✓ Standard port used{RESET}"


def check_url_shortener(url):
    """Check if URL is a shortened URL."""
    shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly',
                  'short.link', 'tiny.cc', 'is.gd', 'buff.ly']
    for shortener in shorteners:
        if shortener in url.lower():
            return 3, f"{YELLOW}⚠ URL shortener detected ({shortener}) — destination unknown{RESET}"
    return 0, f"{GREEN}✓ Not a shortened URL{RESET}"


# ── THREAT SCORE → VERDICT ────────────────────────────────────────────────────
def get_verdict(score):
    if score == 0:
        return f"{GREEN}{BOLD}✅ SAFE{RESET}", GREEN
    elif score <= 3:
        return f"{GREEN}{BOLD}✅ LIKELY SAFE{RESET}", GREEN
    elif score <= 6:
        return f"{YELLOW}{BOLD}⚠️  SUSPICIOUS{RESET}", YELLOW
    elif score <= 10:
        return f"{RED}{BOLD}🚨 LIKELY PHISHING{RESET}", RED
    else:
        return f"{RED}{BOLD}☠️  DANGEROUS — DO NOT VISIT{RESET}", RED


def threat_bar(score, max_score=20):
    """Visual threat level bar."""
    filled   = min(int(40 * score / max_score), 40)
    empty    = 40 - filled
    if score <= 3:
        color = GREEN
    elif score <= 8:
        color = YELLOW
    else:
        color = RED
    return f"{color}{'█' * filled}{RESET}{'░' * empty}"


# ── MAIN ANALYZER ─────────────────────────────────────────────────────────────
def analyze_url(url):
    """Run all checks on a URL and display results."""
    parsed = parse_url(url)
    if not parsed:
        print(f"\n  {RED}[ERROR] Invalid URL format.{RESET}\n")
        return

    print(f"\n  {'─'*60}")
    print(f"  {BOLD}{WHITE}ANALYZING URL{RESET}")
    print(f"  {'─'*60}")
    print(f"  {WHITE}URL     :{RESET} {CYAN}{url}{RESET}")
    print(f"  {WHITE}Domain  :{RESET} {parsed.netloc}")
    print(f"  {WHITE}Protocol:{RESET} {parsed.scheme.upper()}")
    print(f"  {WHITE}Time    :{RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"\n  {YELLOW}Running security checks...{RESET}\n")
    time.sleep(0.5)

    # Run all checks
    checks = [
        ("HTTPS Check",           check_https(parsed)),
        ("IP Address Check",      check_ip_address(parsed)),
        ("URL Length",            check_url_length(url)),
        ("Phishing Keywords",     check_suspicious_keywords(url)),
        ("Suspicious TLD",        check_suspicious_tld(parsed)),
        ("Subdomain Check",       check_subdomains(parsed)),
        ("Brand Impersonation",   check_brand_impersonation(parsed)),
        ("Special Characters",    check_special_characters(url)),
        ("Numbers in Domain",     check_numbers_in_domain(parsed)),
        ("Port Check",            check_port(parsed)),
        ("URL Shortener",         check_url_shortener(url)),
    ]

    total_score = 0
    print(f"  {'CHECK':<25} RESULT")
    print(f"  {'─'*25} {'─'*40}")

    for check_name, (score, message) in checks:
        print(f"  {WHITE}{check_name:<25}{RESET} {message}")
        total_score += score
        time.sleep(0.1)

    # Verdict
    verdict, color = get_verdict(total_score)
    bar = threat_bar(total_score)

    print(f"\n  {'─'*60}")
    print(f"\n  {BOLD}THREAT SCORE  :{RESET} {color}{total_score}/20{RESET}")
    print(f"  {BOLD}THREAT LEVEL  :{RESET} {bar}  {color}{total_score}/20{RESET}")
    print(f"  {BOLD}VERDICT       :{RESET} {verdict}")

    # Safety advice
    print(f"\n  {'─'*60}")
    print(f"\n  {YELLOW}{BOLD}SAFETY ADVICE:{RESET}")
    if total_score == 0:
        print(f"  {GREEN}✓ This URL appears safe to visit.{RESET}")
    elif total_score <= 3:
        print(f"  {GREEN}✓ URL looks mostly safe but stay cautious.{RESET}")
    elif total_score <= 6:
        print(f"  {YELLOW}⚠ Be careful — verify this URL before entering any details.{RESET}")
        print(f"  {YELLOW}⚠ Never enter passwords or personal info on suspicious sites.{RESET}")
    elif total_score <= 10:
        print(f"  {RED}✗ This URL shows multiple phishing signs.{RESET}")
        print(f"  {RED}✗ Do NOT enter any personal information.{RESET}")
        print(f"  {RED}✗ Report this URL to your email provider.{RESET}")
    else:
        print(f"  {RED}✗ DANGER — This URL is almost certainly malicious!{RESET}")
        print(f"  {RED}✗ Do NOT visit this link.{RESET}")
        print(f"  {RED}✗ Do NOT enter ANY information.{RESET}")
        print(f"  {RED}✗ Report to: phishing-report.us-cert.gov{RESET}")

    print(f"\n  {'─'*60}\n")
    return total_score


# ── BATCH SCANNER ─────────────────────────────────────────────────────────────
def batch_scan():
    """Scan multiple URLs at once."""
    print(f"\n  {CYAN}Enter URLs to scan (one per line).{RESET}")
    print(f"  {CYAN}Type 'done' when finished:{RESET}\n")

    urls     = []
    results  = []

    while True:
        url = input(f"  URL {len(urls)+1}: ").strip()
        if url.lower() == 'done':
            break
        if url:
            urls.append(url)

    if not urls:
        print(f"  {RED}No URLs entered.{RESET}")
        return

    print(f"\n  {YELLOW}Scanning {len(urls)} URL(s)...{RESET}\n")

    for url in urls:
        score = analyze_url(url)
        verdict, _ = get_verdict(score or 0)
        results.append((url, score or 0, verdict))

    # Summary table
    print(f"\n  {'─'*60}")
    print(f"  {BOLD}{WHITE}BATCH SCAN SUMMARY{RESET}")
    print(f"  {'─'*60}")
    print(f"  {'URL':<45} {'SCORE':<8} VERDICT")
    print(f"  {'─'*45} {'─'*8} {'─'*20}")

    for url, score, verdict in results:
        short_url = url[:42] + '...' if len(url) > 45 else url
        print(f"  {CYAN}{short_url:<45}{RESET} {score:<8} {verdict}")
    print()


# ── EDUCATION MODE ────────────────────────────────────────────────────────────
def education_mode():
    print(f"""
  {YELLOW}{BOLD}📚 HOW TO SPOT PHISHING URLS{RESET}

  {WHITE}Phishing is when attackers create fake websites that look
  like real ones to steal your passwords and personal info.{RESET}

  {RED}{BOLD}Red Flags to watch for:{RESET}

  {RED}1. IP address instead of domain name{RESET}
     Bad:  http://192.168.1.1/paypal/login
     Good: https://paypal.com/login

  {RED}2. Misspelled brand names{RESET}
     Bad:  paypa1.com  |  g00gle.com  |  arnazon.com
     Good: paypal.com  |  google.com  |  amazon.com

  {RED}3. Too many subdomains{RESET}
     Bad:  paypal.login.verify.account.tk
     Good: paypal.com

  {RED}4. Suspicious TLDs (free domains){RESET}
     Bad:  amazon-login.tk  |  google.ml
     Good: amazon.com       |  google.com

  {RED}5. HTTP instead of HTTPS{RESET}
     Bad:  http://bank.com/login
     Good: https://bank.com/login

  {RED}6. Overly long URLs{RESET}
     Bad:  http://secure-login-verify-account-update.com/amazon/login/verify
     Good: https://amazon.com/login

  {RED}7. URL shorteners in emails{RESET}
     Bad:  bit.ly/3xK9mP2  (destination unknown!)
     Good: https://netflix.com/account

  {YELLOW}{BOLD}Golden Rules:{RESET}
  {GREEN}✓{WHITE} Always check the domain name carefully{RESET}
  {GREEN}✓{WHITE} Never click links in suspicious emails{RESET}
  {GREEN}✓{WHITE} Always look for HTTPS padlock{RESET}
  {GREEN}✓{WHITE} When in doubt — type the URL manually{RESET}
  {GREEN}✓{WHITE} Use this tool to check suspicious links!{RESET}
""")


# ── MAIN MENU ─────────────────────────────────────────────────────────────────
def main():
    banner()

    while True:
        print(f"  {BOLD}{WHITE}MAIN MENU{RESET}")
        print(f"  {'─'*40}")
        print(f"  {WHITE}[1]{RESET} 🔍 Analyze a single URL")
        print(f"  {WHITE}[2]{RESET} 📋 Batch scan multiple URLs")
        print(f"  {WHITE}[3]{RESET} 📚 How to spot phishing URLs")
        print(f"  {WHITE}[4]{RESET} ❌ Exit")
        print(f"  {'─'*40}")

        choice = input(f"\n  {CYAN}Choose option (1-4):{RESET} ").strip()

        if choice == '1':
            url = input(f"\n  {CYAN}Enter URL to analyze:{RESET} ").strip()
            if url:
                analyze_url(url)
            else:
                print(f"  {RED}No URL entered.{RESET}\n")

        elif choice == '2':
            batch_scan()

        elif choice == '3':
            education_mode()

        elif choice == '4':
            print(f"\n  {GREEN}Stay safe online! Never click suspicious links. 🛡{RESET}\n")
            break

        else:
            print(f"\n  {RED}Invalid option. Please choose 1-4.{RESET}\n")


if __name__ == "__main__":
    main()
