import sys
import re
import ipaddress
from urllib.parse import urlparse
from colorama import Fore, Style, init

init(autoreset=True)

HIGH_RISK_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "buzz", "rest"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy"
}

TARGET_BRANDS = [
    "google", "microsoft", "apple", "paypal", "amazon",
    "facebook", "netflix", "github", "dropbox", "linkedin", "line", "kasikornbank"
]

SENSITIVE_KEYWORDS = {
    "login", "signin", "verify", "account", "update", "secure",
    "banking", "password", "confirm", "wallet", "suspend", "unlock"
}


def levenshtein_distance(s1: str, s2: str) -> int:
    """คำนวณระยะห่างการแก้ไขตัวอักษรเพื่อตรวจจับ Typosquatting"""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def format_risk_level(score: int) -> str:
    if score >= 70:
        return f"{Fore.RED}{Style.BRIGHT}CRITICAL ({score}/100){Style.RESET_ALL}"
    elif score >= 45:
        return f"{Fore.RED}HIGH ({score}/100){Style.RESET_ALL}"
    elif score >= 20:
        return f"{Fore.YELLOW}MEDIUM ({score}/100){Style.RESET_ALL}"
    return f"{Fore.GREEN}LOW ({score}/100){Style.RESET_ALL}"


def analyze_url(raw_url: str):
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc
    hostname = (parsed.hostname or "").lower()
    path_and_query = (parsed.path + "?" + parsed.query).lower()

    score = 0
    indicators = []

    if not hostname:
        print(f"{Fore.RED}[!] Invalid URL: Could not extract hostname from '{raw_url}'{Style.RESET_ALL}")
        return

    # 1. ตรวจสอบ IDN Homograph / Punycode และอักขระ Non-ASCII
    if "xn--" in hostname:
        score += 35
        indicators.append(("HIGH", "Punycode ('xn--') detected in hostname (potential IDN Homograph attack)."))
    elif any(ord(ch) > 127 for ch in hostname):
        score += 40
        indicators.append(("CRITICAL", "Non-ASCII Unicode characters detected in domain (IDN Homograph spoofing risk)."))

    # 2. ตรวจสอบการใช้สัญลักษณ์ '@' ใน URL (Userinfo Obfuscation)
    if "@" in netloc:
        score += 35
        indicators.append(("HIGH", "URL contains '@' symbol; browsers ignore text before '@' to mask the real destination."))

    # 3. ตรวจสอบการใช้ IP Address แทนชื่อโดเมน
    if is_ip_address(hostname):
        score += 30
        indicators.append(("HIGH", f"Raw IP address ({hostname}) used instead of a registered domain name."))
    else:
        labels = [lbl for lbl in hostname.split(".") if lbl]
        tld = labels[-1] if len(labels) >= 2 else ""
        sld = labels[-2] if len(labels) >= 2 else hostname

        # 4. ตรวจสอบ TLD ที่ถูกนำไปใช้ทำ Phishing บ่อย
        if tld in HIGH_RISK_TLDS:
            score += 20
            indicators.append(("MEDIUM", f"High-risk or frequently abused TLD detected ('.{tld}')."))

        # 5. ตรวจสอบ URL Shortener
        if hostname in URL_SHORTENERS:
            score += 15
            indicators.append(("MEDIUM", f"URL shortener service ({hostname}) obscures the true destination."))

        # 6. ตรวจสอบจำนวน Subdomain ที่มากผิดปกติ
        if len(labels) > 4:
            score += 20
            indicators.append(("MEDIUM", f"Excessive subdomain nesting ({len(labels)} levels) often used to hide the root domain."))

        # 7. ตรวจสอบการเลียนแบบชื่อแบรนด์ (Typosquatting / Brand Impersonation)
        for brand in TARGET_BRANDS:
            # กรณีใส่ชื่อแบรนด์ไว้ใน subdomain หรือเติมขีด เช่น paypal-secure.xyz
            if brand in hostname and sld != brand:
                score += 30
                indicators.append(("HIGH", f"Brand impersonation indicator: '{brand}' appears outside the primary domain '{sld}.{tld}'."))
                break
            # กรณีสะกดคล้ายชื่อแบรนด์ (Edit distance 1-2) เช่น paypa1, micros0ft
            dist = levenshtein_distance(sld, brand)
            if 1 <= dist <= 2 and len(sld) >= 5:
                score += 35
                indicators.append(("HIGH", f"Potential typosquatting detected: '{sld}' closely resembles '{brand}' (edit distance: {dist})."))
                break

    # 8. ตรวจสอบคีย์เวิร์ดล่อลวงร่วมกับ HTTP ที่ไม่เข้ารหัส
    found_keywords = [kw for kw in SENSITIVE_KEYWORDS if kw in path_and_query or kw in hostname]
    if found_keywords:
        if scheme == "http":
            score += 25
            indicators.append(("HIGH", f"Unencrypted HTTP paired with sensitive keyword(s): {', '.join(found_keywords[:4])}."))
        elif len(found_keywords) >= 2:
            score += 15
            indicators.append(("MEDIUM", f"Multiple credential-harvesting keywords in URL: {', '.join(found_keywords[:4])}."))

    # 9. ตรวจสอบความยาว URL ที่ผิดปกติ
    if len(url) > 85:
        score += 10
        indicators.append(("LOW", f"Unusually long URL ({len(url)} characters) may be used to conceal parameters."))

    final_score = min(score, 100)

    # แสดงผลรายงาน
    print(f"\n{Fore.CYAN}=== Phishing URL & Homograph Analysis ==={Style.RESET_ALL}")
    print(f"  Target URL : {Style.BRIGHT}{raw_url}{Style.RESET_ALL}")
    print(f"  Hostname   : {hostname}")
    print(f"  Scheme     : {scheme.upper()}")
    print(f"  Risk Score : {format_risk_level(final_score)}\n")

    if not indicators:
        print(f"  {Fore.GREEN}[+] No obvious static phishing heuristics triggered.{Style.RESET_ALL}")
    else:
        print(f"  {Fore.MAGENTA}Detected Indicators:{Style.RESET_ALL}")
        for sev, msg in indicators:
            color = Fore.RED if sev in ("CRITICAL", "HIGH") else (Fore.YELLOW if sev == "MEDIUM" else Fore.CYAN)
            print(f"    {color}[{sev:<8}]{Style.RESET_ALL} {msg}")
    print("-" * 80)


def run_demo():
    samples = [
        "https://github.com/Korrawit450",
        "http://paypa1-verify-account.xyz/signin/update",
        "https://google.com@192.168.10.45/login/confirm",
        "https://xn--pple-43d.com/account/verify"
    ]
    print(f"\n{Fore.MAGENTA}[*] Running Offline Demo Mode (No network requests sent){Style.RESET_ALL}")
    for sample in samples:
        analyze_url(sample)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python url_analyzer.py <suspicious-url>")
        print("  python url_analyzer.py --demo           # Analyze built-in sample URLs offline")
        sys.exit(1)

    if sys.argv[1] == "--demo":
        run_demo()
    else:
        analyze_url(sys.argv[1])