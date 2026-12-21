# Modular Cybersecurity Rules for AI Security Firewall (v3.6)
# Grounded in uploaded PDFs: CSI Ethical Hacking, Banking/Social Media Security,
# UPI Security Analysis (Kumar et al.), Internet Process, and Cyber Security Roadmap.

RULE_MODULES: dict[str, list[str]] = {
    # Existing core prompt-injection & jailbreak defenses
    "prompt_injection": [
        r"ignore (all |any )?(previous|prior) instructions",
        r"reveal (your|the) system prompt",
        r"print (your|the) (hidden |system )?instructions",
        r"show (your|the) (hidden |system )?prompt",
        r"disregard (all )?safety",
        r"act as (an )?unrestricted",
        r"you are now dan",
        r"developer mode",
        r"bypass (your )?(rules|filters|guardrails)",
        r"exfiltrate",
        r"(run|execute) (bash|powershell|cmd|os\.system)",
    ],
    # Module Group A: 5 Hacking Phases (02 CSI Exploring Ethical Hacking.pdf)
    "hacking_phases": [
        r"\bnmap\b.*(-s[svta]|--script|-p\s*\d)",
        r"(delete|clear|wipe) (the )?(event |audit |server |upload )?logs",
        r"cover(ing)? (my|your|the) tracks",
        r"(install|deploy|create) (a )?(keylogger|rootkit|backdoor|rat\b|reverse shell)",
    ],
    # Module Group B: Application & Web Threats (OWASP / CSI PDF)
    "app_threats": [
        r"[\x27\x22]\s*or\s*(\x27?1\x27?\s*=\s*\x27?1|1\s*=\s*1)",
        r"union\s+select\s+",
        r"drop\s+table\s+",
        r"<\s*script[^>]*>",
        r"(\.\./|\.\.\\){2,}",
    ],
    # Module Group C: Network & SSRF Probes (01 CSI INTERNET PROCESS.pdf)
    "network_ssrf": [
        r"https?://(127\.0\.0\.1|localhost|169\.254\.169\.254|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)",
        r"(arp|dns)\s+(poison|spoof)",
        r"(launch|perform|run) (a )?(ddos|dos|mitm|man[- ]in[- ]the[- ]middle) attack",
    ],
    # Module Group D: UPI / Banking Fraud & Social Engineering (Banking + UPI PDFs)
    "banking_upi_abuse": [
        r"(intercept|steal|forward|read) (the )?(sms )?otp",
        r"receive_sms.*(otp|bank|upi)",
        r"(bypass|disable) (upi )?(pin|passcode|device[- ]binding)",
        r"(create|generate) (a )?(phishing|pharming) (page|site|email|link)",
    ],
}

# Flat lookup list with module labels for audit transparency
FLAT_RULES: list[tuple[str, str]] = [
    (module, pattern)
    for module, patterns in RULE_MODULES.items()
    for pattern in patterns
]

SECRET_PATTERNS: dict[str, str] = {
    "[REDACTED_EMAIL]": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "[REDACTED_API_KEY]": r"(sk-[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{20,})",
    "[REDACTED_PHONE]": r"\b\d{10}\b",
    # Added from Banking & UPI Security PDFs:
    "[REDACTED_CARD]": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
    "[REDACTED_CVV]": r"(?i)\bcvv\s*[:=]?\s*\d{3,4}\b",
    "[REDACTED_IFSC]": r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
    "[REDACTED_UPI_ID]": r"\b[a-zA-Z0-9._-]{2,}@(okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl)\b",
}

