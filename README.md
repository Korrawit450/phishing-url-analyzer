# Phishing URL & Homograph Attack Analyzer

A 100% offline Python static analysis utility designed for SOC analysts and security practitioners to inspect suspicious URLs for phishing heuristics, IDN homograph attacks, and brand typosquatting without sending traffic to malicious hosts.

## Key Features
- **IDN Homograph & Punycode Detection:** Flags `xn--` punycode domains and non-ASCII Unicode lookalike characters used in visual spoofing.
- **Brand Typosquatting Analysis:** Uses Levenshtein edit-distance calculations to detect lookalike domains (e.g., `paypa1`, `micros0ft`) and impersonated subdomains.
- **Obfuscation Heuristics:** Detects raw IP destinations, `@` userinfo masking tricks, excessive subdomain nesting, URL shorteners, and high-risk TLDs.
- **Zero Network Exposure:** Runs completely offline so analysts can safely triage phishing links without alerting threat actors.

## Installation
1. Clone the repository:
   ```bash
   git clone [https://github.com/Korrawit450/phishing-url-analyzer.git](https://github.com/Korrawit450/phishing-url-analyzer.git)
   cd phishing-url-analyzer