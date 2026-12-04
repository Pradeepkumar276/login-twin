import ipaddress
import re
from urllib.parse import urlsplit

LIVE_STATUS_PATTERNS = (
    r"\b(?:current|currently|live|latest|recent)\b.*\b(?:soc|security|platform|dashboard|alert|event|incident)\w*\b",
    r"\b(?:soc|security|platform|dashboard|alert|event|incident)\w*\b.*\b(?:current|currently|live|latest|recent)\b",
    r"\b(?:soc|security|platform|system|dashboard)\s+(?:status|overview|activity)\b",
    r"\b(?:status|overview|activity)\b.*\b(?:soc|security|platform|system|dashboard)\b",
    r"\bactive alerts?\b",
    r"\bhow many\b.*\b(?:alerts?|events?|incidents?|scans?)\b",
    r"\bwhat(?:'s| is) happening\b",
    r"\bshow (?:me )?(?:alerts?|events?|incidents?)\b",
)

KNOWLEDGE_BASE = [
    {
        "keywords": ["url", "analyzer", "scanner", "url-001", "url-002", "url-003", "rules", "link", "homograph", "punycode"],
        "category": "URL Threat Analyzer",
        "title": "Module 1: Advanced URL Threat Analyzer",
        "badge": "Deterministic Engine",
        "answer": (
            "### 🔍 Module 1: Advanced URL Threat Analyzer\n\n"
            "**Purpose:** Inspects URL syntax and risk indicators locally using predefined deterministic rules without making outbound HTTP requests.\n\n"
            "**Key Principles & Boundaries:**\n"
            "- **Zero Network Requests (FR-02):** The analyzer parses the text using Python's `urllib.parse` only. It never accesses, opens, or crawls the target website.\n"
            "- **8 Deterministic Rules:**\n"
            "  1. `URL-001`: Non-HTTPS scheme (+5 pts)\n"
            "  2. `URL-002`: IP-literal hostname (+20 pts)\n"
            "  3. `URL-003`: Suspicious security keywords (+5 pts each, max +15 pts)\n"
            "  4. `URL-004`: Excessive URL length (>75 chars) (+10 pts)\n"
            "  5. `URL-005`: Unusual subdomain depth (>= 3 dots) (+10 pts)\n"
            "  6. `URL-006`: Obfuscated patterns, high % encoding, or '@' masking (+10 pts)\n"
            "  7. `URL-007`: Known URL shortener host (`bit.ly`, `tinyurl.com`, etc.) (+10 pts)\n"
            "  8. `URL-008`: Unicode / Punycode (`xn--`) homograph indicators (+15 pts)\n\n"
            "**Scoring & Phrasing:** Bounded heuristic score from 0 to 100. Uses standardized UI wording: *'No strong indicators found by these checks'* (0-19 Low) and *'Potentially suspicious – verify independently'* (20-100)."
        ),
        "suggestions": ["What are the 8 URL rules?", "Why does URL Analyzer avoid network requests?", "How does the Phishing Lab work?"]
    },
    {
        "keywords": ["phishing", "quiz", "awareness", "lab", "simulation", "scenarios", "training", "ph-001"],
        "category": "Phishing Quiz & Awareness",
        "title": "Module 2: Phishing Quiz & Awareness Platform",
        "badge": "Safe Quiz Mode",
        "answer": (
            "### 🛡️ Module 2: Phishing Quiz & Awareness Platform\n\n"
            "**Purpose:** Interactive educational quizzes teaching participants to spot social engineering, header deception, and phishing lures through realistic controlled scenarios.\n\n"
            "**Safety & Privacy Guarantee (FR-05):**\n"
            "- Uses reserved RFC domains (`.example.invalid`) so learners never connect to live malicious infrastructure.\n"
            "- **Zero Password Collection:** The quiz interface never presents a live password input, never collects credentials, and never stores private authentication tokens.\n\n"
            "**5 Built-in Training Scenarios:**\n"
            "- `PH-001`: Unexpected Urgent Account Verification (24h threat lure)\n"
            "- `PH-002`: Urgent Direct Deposit Payroll Routing Failure (financial urgency)\n"
            "- `PH-003`: Failed Parcel Delivery & Address Reschedule (delivery smishing)\n"
            "- `PH-004`: Mandatory IT Multi-Factor Authentication (MFA) Re-sync (IT helpdesk lure)\n"
            "- `PH-005`: Confidential Executive Bonus Review Document (curiosity lure)\n\n"
            "**Evaluation Scoring:** Computes an objective 0–100% awareness grade: up to 60 points for indicator identification accuracy + 40 points for selecting the proper defensive action."
        ),
        "suggestions": ["How are phishing scores calculated?", "Explain the SOC Monitoring pipeline", "What is Brute Force detection?"]
    },
    {
        "keywords": ["soc", "events", "monitoring", "ingest", "ingestion", "canonical", "schema", "logs"],
        "category": "SOC Monitoring",
        "title": "Module 3: SOC Security Monitoring & Ingestion",
        "badge": "SIEM Pipeline",
        "answer": (
            "### 📡 Module 3: SOC Security Event Monitoring\n\n"
            "**Purpose:** Receives structured security logs, validates their structure, normalizes them into a canonical schema, and executes real-time detection rules.\n\n"
            "**Canonical Schema Attributes:**\n"
            "- `event_id`: Integer primary key\n"
            "- `event_time`: ISO-8601 UTC timestamp\n"
            "- `ingested_at`: UTC timestamp of arrival\n"
            "- `source`: Origin (`sample_file`, `demo_generator`, `app_auth`)\n"
            "- `event_type`: Standardized (`login`, `access_denied`, `request_invalid`, `url_scan`)\n"
            "- `outcome`: Categorized (`success`, `failure`, `denied`, `invalid`)\n"
            "- `source_ip`: Normalized IPv4/IPv6 address\n"
            "- `account_id`: Target pseudonymized user\n"
            "- `resource`: URI or target endpoint\n\n"
            "**Ingestion Safety:** Transactional batch insertion. Malformed JSON is safely rejected without corrupting the database."
        ),
        "suggestions": ["How do I ingest JSON logs?", "Explain the 5 detection rules", "What is Event Correlation?"]
    },
    {
        "keywords": ["detection", "rules", "brute force", "det-001", "det-002", "det-003", "det-004", "det-005", "spray", "spraying"],
        "category": "Detection Engine",
        "title": "Detection Engine & Sliding Window Rules",
        "badge": "Multi-Rule SIEM",
        "answer": (
            "### ⚠️ Detection Engine (DET-001 through DET-005)\n\n"
            "The platform implements 5 deterministic rules using sliding time windows and alert deduplication:\n\n"
            "1. **DET-001: Brute Force Detection**\n"
            "   - *Condition:* $\\ge 5$ failed logins for ONE account within 5 minutes (300s).\n"
            "   - *Severity:* **High** | *Confidence:* 85%\n"
            "   - *False Positives:* User mistypes password; test automation scripts.\n\n"
            "2. **DET-002: Password Spraying Detection**\n"
            "   - *Condition:* 1 source IP targeting $\\ge 5$ DISTINCT accounts with failed logins within 10 minutes (600s).\n"
            "   - *Severity:* **High** | *Confidence:* 90%\n"
            "   - *False Positives:* University proxy or corporate egress NAT IP.\n\n"
            "3. **DET-003: Suspicious IP Activity Burst**\n"
            "   - *Condition:* $\\ge 10$ failed, denied, or invalid events from 1 IP within 5 minutes.\n"
            "   - *Severity:* **Medium** | *Confidence:* 75%\n\n"
            "4. **DET-004: Repeated Unauthorized Access**\n"
            "   - *Condition:* $\\ge 5$ `access_denied` events from same IP/account within 5 minutes.\n"
            "   - *Severity:* **Medium** | *Confidence:* 80%\n\n"
            "5. **DET-005: Abnormal Request Activity**\n"
            "   - *Condition:* $\\ge 8$ `request_invalid` events from 1 IP within 2 minutes.\n"
            "   - *Severity:* **Medium** | *Confidence:* 70%\n\n"
            "**Alert Deduplication:** Uses a stable fingerprint `hash(rule_id, grouping_key, time_bucket)` so repeated failures update the existing open alert rather than flooding the dashboard."
        ),
        "suggestions": ["What is brute force vs password spraying?", "How does deduplication work?", "How does Event Correlation work?"]
    },
    {
        "keywords": ["correlation", "correlate", "pivot", "mesh", "cross-rule", "multi-stage"],
        "category": "Event Correlation Engine",
        "title": "Module 4: Security Event Correlation Engine",
        "badge": "Pattern Analysis",
        "answer": (
            "### 🔗 Module 4: Security Event Correlation Engine\n\n"
            "**Purpose:** Groups distinct detection alerts and security events that share a meaningful relationship into a coherent investigation case.\n\n"
            "**How it Operates:**\n"
            "- **Shared Pivot Keys:** Identifies entities sharing a common `source_ip` or `account_id`.\n"
            "- **Time Window Clustering:** Events must occur within configurable sliding windows (e.g. 10 minutes).\n"
            "- **Multi-Rule Attack Chaining:** Correlates multi-phase attacks (e.g., Reconnaissance Spray DET-002 $\\rightarrow$ Brute Force DET-001 $\\rightarrow$ Unauthorized Access DET-004).\n"
            "- **Investigative Caution:** Explains that a shared IP can indicate NAT gateways or shared office proxies; correlation provides leads, not absolute identity proof."
        ),
        "suggestions": ["How do I test correlation?", "Explain Incident Management", "Explain the SHA-256 Hash Chain"]
    },
    {
        "keywords": ["incident", "incidents", "case", "investigation", "lifecycle", "status", "checklist"],
        "category": "Incident Management",
        "title": "Module 5: Incident Investigation & Case Lifecycle",
        "badge": "Analyst Workflow",
        "answer": (
            "### 🚨 Module 5: Incident Management & Case Lifecycle\n\n"
            "**Purpose:** Escalates security alerts into formal investigation cases with full audit accountability.\n\n"
            "**Strict State Machine (Section 6.3):**\n"
            "- `New` $\\rightarrow$ `Investigating` or `Closed` (if confirmed false positive)\n"
            "- `Investigating` $\\rightarrow$ `Resolved` (Mandatory resolution justification note required!) or revert to `New`\n"
            "- `Resolved` $\\rightarrow$ `Closed` or reopen to `Investigating`\n"
            "- `Closed` $\\rightarrow$ Explicit analyst reopen to `Investigating`\n\n"
            "**Built-in Investigation Checklist:**\n"
            "1. Which detection rule fired and threshold crossed?\n"
            "2. What is the evidence time range and count?\n"
            "3. What accounts and IPs are targeted?\n"
            "4. Could this be shared NAT, user error, or test activity?\n"
            "5. What mitigation action was recorded in audit?"
        ),
        "suggestions": ["Explain the Tamper-Evident Hash Chain", "Viva Prep Questions", "How to run URL scans"]
    },
    {
        "keywords": ["audit", "hash", "chain", "sha-256", "sha256", "integrity", "tamper", "tamper-evident", "merkle"],
        "category": "Tamper-Evident Hash Chain",
        "title": "Module 6: Tamper-Evident SHA-256 Audit Hash Chain",
        "badge": "Cryptographic Integrity",
        "answer": (
            "### 📜 Module 6: Tamper-Evident SHA-256 Hash Chaining\n\n"
            "**Purpose:** Records all administrative and analyst actions (log ingest, alert triage, incident updates) in a cryptographically linked ledger.\n\n"
            "**Cryptographic Construction:**\n"
            "- Genesis block starts with 64 zeros: `0000...0000`.\n"
            "- Each row calculates:\n"
            "  $$\\text{Canonical} = \\text{ID} \\parallel \\text{PreviousHash} \\parallel \\text{Action} \\parallel \\text{EntityType} \\parallel \\text{EntityID} \\parallel \\text{Details} \\parallel \\text{CreatedAt}$$\n"
            "  $$\\text{EntryHash} = \\text{SHA-256}(\\text{Canonical})$$\n\n"
            "**One-Click Verification Tool:** Re-computes the entire chain from row 1 to $N$. If any attacker or buggy process tampers with a record's details or timestamp, the stored hash and all downstream hashes will fail verification!\n\n"
            "**Academic Boundary:** Tamper-*evident* (detects tampering under stated assumptions), not tamper-*proof* against an attacker with root database and filesystem rewrite control."
        ),
        "suggestions": ["Viva Questions & Answers", "What is brute force vs spraying?", "Explain URL-001 through URL-008"]
    },
    {
        "keywords": ["viva", "exam", "questions", "interview", "oral", "why sqlite", "false positive", "presentation"],
        "category": "Viva Preparation Guide",
        "title": "B.Tech Viva & Presentation Exam Guide",
        "badge": "Viva Ready",
        "answer": (
            "### 🎓 Top 10 B.Tech Viva Questions & Expected Answers (Section 15.2)\n\n"
            "1. **Why is this a cybersecurity project?**\n"
            "   *Answer:* It integrates URL threat analysis, phishing awareness training, security log monitoring, multi-rule detection, event correlation, and incident triage.\n\n"
            "2. **What is brute force vs password spraying?**\n"
            "   *Answer:* Brute force repeatedly targets one single account with many passwords. Password spraying tries one or few common passwords across many distinct accounts from one source IP.\n\n"
            "3. **Is the URL confirmed malicious?**\n"
            "   *Answer:* No. The score is heuristic and explainable. Local syntax analysis cannot guarantee malice without live contextual verification.\n\n"
            "4. **Why SQLite?**\n"
            "   *Answer:* It is serverless, lightweight, zero-configuration, and sufficient for academic demonstration; it can later be migrated to PostgreSQL.\n\n"
            "5. **What is a false positive?**\n"
            "   *Answer:* A benign activity incorrectly flagged as malicious, such as an employee repeatedly mistyping their password.\n\n"
            "6. **Does hash chaining prevent all tampering?**\n"
            "   *Answer:* No. It provides *tamper-evidence* (detects modifications), but cannot prevent a root attacker with total system control from rewriting both the database and codebase.\n\n"
            "7. **What is the monitoring boundary?**\n"
            "   *Answer:* Only supplied synthetic or authorized logs are processed; the app does not claim to capture all network traffic."
        ),
        "suggestions": ["Explain Module 1: URL Analyzer", "Explain Module 2: Phishing Lab", "Explain Module 3: SOC Ingestion"]
    },
    {
        "keywords": ["cybersecurity", "cyber security", "online safety", "cyber attack", "security best practices", "security basics", "security fundamentals"],
        "category": "Cybersecurity Basics",
        "title": "Cybersecurity Basics & Defensive Hygiene",
        "badge": "Security Fundamentals",
        "answer": (
            "### 🛡️ Everyday Cybersecurity Basics\n\n"
            "Cybersecurity is the practice of protecting accounts, devices, applications, and data from unauthorized access, disruption, or misuse.\n\n"
            "**Useful defensive habits:**\n"
            "- Use unique passwords stored in a reputable password manager and enable multi-factor authentication.\n"
            "- Install operating-system, browser, and application updates promptly.\n"
            "- Treat unexpected links, attachments, login prompts, and requests for payment or secrets with caution; verify them through a separate trusted channel.\n"
            "- Keep tested backups of important data and limit account access to what each person needs.\n"
            "- Report suspicious activity promptly and preserve relevant messages or timestamps.\n\n"
            "No single control guarantees safety. Choose safeguards based on the data and risks involved."
        ),
        "suggestions": ["How does multi-factor authentication help?", "What should I do after clicking a phishing link?", "Explain least privilege"]
    },
    {
        "keywords": ["mfa", "multi-factor authentication", "multifactor authentication", "two-factor authentication", "2fa", "authenticator app", "passkey"],
        "category": "Multi-Factor Authentication",
        "title": "Multi-Factor Authentication (MFA)",
        "badge": "Account Security",
        "answer": (
            "### 🔐 What is MFA?\n\n"
            "Multi-factor authentication requires two or more different kinds of proof to sign in, such as something you know (a password), something you have (a security key or authenticator), or something you are (a biometric).\n\n"
            "**Why it helps:** A stolen password alone may not be enough to access the account. Prefer phishing-resistant passkeys or security keys where available; otherwise use an authenticator app. Never approve an unexpected sign-in prompt, and keep recovery methods protected."
        ),
        "suggestions": ["How do I create safer passwords?", "What is phishing?", "Explain least privilege"]
    },
    {
        "keywords": ["password hygiene", "password security", "password manager", "strong password", "password reuse", "passphrase", "credential security"],
        "category": "Password Security",
        "title": "Password & Passphrase Security",
        "badge": "Account Security",
        "answer": (
            "### 🔑 Safer Password Practices\n\n"
            "- Use a unique password for every account; a reputable password manager can create and store them.\n"
            "- Prefer long, hard-to-guess passphrases when a password manager is unavailable.\n"
            "- Enable MFA, especially for email, financial, and administrator accounts.\n"
            "- Change a password promptly if it may have been exposed, and do not share one-time codes or recovery codes.\n"
            "- Avoid predictable substitutions and never reuse a work password on personal services."
        ),
        "suggestions": ["How does multi-factor authentication help?", "What should I do after an account is compromised?", "What is phishing?"]
    },
    {
        "keywords": ["malware", "ransomware", "virus", "computer virus", "trojan", "spyware"],
        "category": "Malware & Ransomware",
        "title": "Malware and Ransomware: Safe Response",
        "badge": "Defensive Guidance",
        "answer": (
            "### 🧰 Malware & Ransomware\n\n"
            "Malware is software intended to perform harmful or unauthorized actions. Ransomware is a type of malware that can disrupt access to files or systems, often by encrypting data.\n\n"
            "**If you suspect an infection:**\n"
            "1. Follow your organization’s incident-response process; contact IT or security support immediately.\n"
            "2. Isolate the affected device from networks only if your policy or responders direct you to do so; do not power it off unless instructed, since evidence may be lost.\n"
            "3. Do not delete files, run untrusted cleanup tools, or connect backup drives to the affected device.\n"
            "4. Record what you observed and when, and restore only from verified clean backups after responders confirm it is safe.\n\n"
            "Do not enter credentials into unexpected prompts or attempt to investigate unknown malware yourself."
        ),
        "suggestions": ["What are the incident response steps?", "Why are tested backups important?", "How does Login Twin monitor security events?"]
    },
    {
        "keywords": ["firewall", "network firewall", "host firewall"],
        "category": "Firewalls",
        "title": "What a Firewall Does",
        "badge": "Network Defense",
        "answer": (
            "### 🧱 Firewalls\n\n"
            "A firewall applies rules to allow or block network traffic between systems or network zones. Host firewalls protect an individual device; network firewalls enforce boundaries between network segments.\n\n"
            "Use a default-deny approach where practical, allow only required services, review rules periodically, and log decisions for monitoring. A firewall is one layer of defense, not a substitute for patching, endpoint protection, or secure account controls."
        ),
        "suggestions": ["What is a SIEM?", "Explain least privilege", "What are IDS and IPS?"]
    },
    {
        "keywords": ["encryption", "encrypt", "tls", "https", "cryptography"],
        "category": "Encryption",
        "title": "Encryption in Transit and at Rest",
        "badge": "Data Protection",
        "answer": (
            "### 🔒 Encryption\n\n"
            "Encryption uses cryptographic keys to make data unreadable to parties without the needed key. Encryption in transit (for example, correctly configured TLS) protects data moving between systems; encryption at rest protects stored data if storage is exposed.\n\n"
            "Use well-maintained standard protocols and libraries, protect keys separately from the data, and verify certificates. HTTPS protects a connection but does not by itself prove a website or message is trustworthy."
        ),
        "suggestions": ["How is hashing different from encryption?", "How does the SHA-256 Hash Chain work?", "Why does URL Analyzer avoid network requests?"]
    },
    {
        "keywords": ["zero trust", "least privilege", "principle of least privilege"],
        "category": "Zero Trust & Least Privilege",
        "title": "Zero Trust and Least Privilege",
        "badge": "Access Control",
        "answer": (
            "### 🪪 Zero Trust & Least Privilege\n\n"
            "Zero Trust is an approach that does not treat network location alone as proof of trust. Access is granted explicitly and evaluated using identity, device, resource, and policy context.\n\n"
            "Least privilege means giving each user, service, or process only the access needed for its task, for only as long as needed. Use MFA, separate administrator accounts, review access regularly, and remove access when it is no longer required."
        ),
        "suggestions": ["How does multi-factor authentication help?", "What is a firewall?", "What is a vulnerability?"]
    },
    {
        "keywords": ["vulnerability", "security patch", "patch management", "threat versus vulnerability", "risk versus threat"],
        "category": "Threats, Vulnerabilities & Risk",
        "title": "Threat vs. Vulnerability vs. Risk",
        "badge": "Risk Fundamentals",
        "answer": (
            "### ⚖️ Threat, Vulnerability, and Risk\n\n"
            "- A **threat** is a potential cause of harm, such as a malicious actor or accidental failure.\n"
            "- A **vulnerability** is a weakness that could be exploited or triggered.\n"
            "- **Risk** combines the likelihood of an event with its potential impact in a particular context.\n\n"
            "Reduce risk by inventorying systems, prioritizing relevant vulnerabilities, applying verified security updates, and validating that mitigations worked. A vulnerability finding is evidence to assess, not automatic proof of compromise."
        ),
        "suggestions": ["What are the incident response steps?", "Explain the Detection Engine", "What is least privilege?"]
    },
    {
        "keywords": ["incident response", "security incident", "account compromised", "hacked account", "clicked a phishing link", "clicked phishing link", "phishing link"],
        "category": "Incident Response",
        "title": "Responding to a Suspected Security Incident",
        "badge": "Defensive Guidance",
        "answer": (
            "### 🚨 Safe Incident Response Basics\n\n"
            "If you suspect an account or device is compromised:\n"
            "1. Contact your organization’s IT/security team through a known, trusted channel and follow its response policy.\n"
            "2. From a trusted device, secure affected accounts as directed: change exposed passwords, revoke suspicious sessions, and enable MFA. Never share verification codes.\n"
            "3. Preserve relevant messages, alerts, timestamps, and device details; avoid deleting evidence or forwarding suspicious files.\n"
            "4. Report what happened and what actions you already took. Let trained responders decide containment and recovery steps.\n\n"
            "For a work-managed device, coordinate before disconnecting or modifying it because actions may affect evidence."
        ),
        "suggestions": ["What is phishing?", "How does Login Twin handle incidents?", "What are the incident response steps?"]
    },
    {
        "keywords": ["backup", "backups", "data recovery", "3-2-1 backup"],
        "category": "Backups & Recovery",
        "title": "Backups and Recovery Readiness",
        "badge": "Resilience",
        "answer": (
            "### 💾 Reliable Backups\n\n"
            "Backups support recovery from accidental deletion, hardware failure, and some cyber incidents. Keep multiple copies using separate storage or accounts, include an offline or immutable copy where feasible, and protect backup access with MFA and least privilege.\n\n"
            "Test restores regularly: a backup is useful only if it can be recovered. Keep recovery procedures documented and separate backup credentials from everyday administrator credentials."
        ),
        "suggestions": ["What should I do if ransomware is suspected?", "Explain least privilege", "What are the incident response steps?"]
    },
    {
        "keywords": ["ddos", "denial of service", "distributed denial of service"],
        "category": "Availability & DDoS",
        "title": "Denial-of-Service: Defensive Overview",
        "badge": "Availability Defense",
        "answer": (
            "### 🌐 Denial-of-Service (DoS/DDoS)\n\n"
            "A denial-of-service incident overwhelms or disrupts a service so legitimate users cannot access it. A distributed attack uses traffic from many systems, making simple source blocking less effective.\n\n"
            "Defensive preparation includes provider-level DDoS protection, rate limits appropriate to the service, capacity planning, health monitoring, and an incident plan with hosting or network providers. Preserve service metrics and coordinate mitigation with authorized providers."
        ),
        "suggestions": ["What is a firewall?", "How does a SIEM help responders?", "What are the incident response steps?"]
    },
    {
        "keywords": ["siem", "security information and event management"],
        "category": "Security Monitoring",
        "title": "SIEM: Security Information and Event Management",
        "badge": "Security Operations",
        "answer": (
            "### 📡 What is a SIEM?\n\n"
            "A Security Information and Event Management (SIEM) system collects and normalizes security logs, applies detection rules, and helps analysts investigate alerts by connecting related events.\n\n"
            "A SIEM depends on the quality and coverage of its data and detections. Alerts are leads to investigate, not proof of an attack; analysts should validate evidence and consider benign explanations. Login Twin demonstrates this workflow using supplied or authorized logs."
        ),
        "suggestions": ["Explain Login Twin's SOC monitoring pipeline", "What is event correlation?", "What should I check when an alert fires?"]
    },
    {
        "keywords": ["ids", "ips", "intrusion detection system", "intrusion prevention system"],
        "category": "Intrusion Detection & Prevention",
        "title": "IDS vs. IPS",
        "badge": "Network Defense",
        "answer": (
            "### 🛰️ IDS vs. IPS\n\n"
            "An Intrusion Detection System (IDS) monitors activity and raises alerts about possible threats. An Intrusion Prevention System (IPS) can also block or limit activity according to configured policies.\n\n"
            "Both can produce false positives and miss activity outside their visibility. Tune rules carefully, monitor changes, and validate alerts with other evidence before taking action."
        ),
        "suggestions": ["What is a SIEM?", "What is a firewall?", "How does event correlation work?"]
    },
    {
        "keywords": ["identify phishing", "spot phishing", "phishing email", "phishing signs", "suspicious email", "social engineering"],
        "category": "Phishing Recognition",
        "title": "Recognizing Phishing and Social Engineering",
        "badge": "Awareness Guidance",
        "answer": (
            "### 🎣 Recognizing Phishing\n\n"
            "Phishing and other social-engineering attempts try to persuade people to reveal information, approve access, send money, or open unsafe content.\n\n"
            "Be cautious of unexpected urgency, mismatched sender addresses, unusual requests, unexpected attachments, and links whose destination differs from the displayed text. Verify requests using a known contact method rather than replying or following the message’s link. Report suspicious messages through your organization’s approved process; do not enter credentials or one-time codes."
        ),
        "suggestions": ["What should I do after clicking a phishing link?", "How does MFA help?", "How does the Phishing Lab work?"]
    },
    {
        "keywords": ["sql injection", "injection vulnerability", "parameterized query", "input validation"],
        "category": "Secure Application Development",
        "title": "Preventing Injection Vulnerabilities",
        "badge": "Secure Coding",
        "answer": (
            "### 🧩 Injection Vulnerabilities: Defensive Basics\n\n"
            "Injection flaws occur when untrusted input is interpreted as part of a command or query. For SQL databases, use parameterized queries instead of building SQL by concatenating user input.\n\n"
            "Also validate data against expected types and formats, apply least-privilege database permissions, avoid exposing internal errors, and add tests for invalid input. Validation is helpful but does not replace parameterized queries."
        ),
        "suggestions": ["What is a vulnerability?", "Explain least privilege", "How does Login Twin safely store events?"]
    }
]

def _cybersecurity_topic(keywords, title, definition, guidance):
    return {
        "keywords": keywords,
        "category": "Cybersecurity Concepts",
        "title": title,
        "badge": "Cybersecurity Guide",
        "answer": (
            f"### {title}\n\n"
            f"**What it is:** {definition}\n\n"
            f"**Defensive guidance:** {guidance}\n\n"
            "Apply these practices only to systems and data you are authorized to manage."
        ),
        "suggestions": [
            "Explain threat vs vulnerability vs risk",
            "What are the incident response steps?",
            "Show current SOC status and active alerts",
        ],
    }


CYBERSECURITY_GLOSSARY = [
    _cybersecurity_topic(
        ["authentication vs authorization", "authentication", "authorization", "authn", "authz"],
        "Authentication vs. Authorization",
        "Authentication verifies who or what is requesting access; authorization decides what that verified identity is allowed to do.",
        "Use MFA for authentication, least-privilege roles for authorization, and log sensitive access decisions.",
    ),
    _cybersecurity_topic(
        ["iam", "identity and access management", "identity management"],
        "Identity and Access Management (IAM)",
        "IAM is the set of processes and technologies used to manage identities, sign-in, roles, and access throughout their lifecycle.",
        "Use centralized identity where appropriate, MFA, least privilege, timely offboarding, and periodic access reviews.",
    ),
    _cybersecurity_topic(
        ["pki", "public key infrastructure", "digital certificate", "certificate authority", "certificate"],
        "Public Key Infrastructure and Certificates",
        "PKI manages public-key certificates and the trust relationships that bind a public key to an identity. Certificate authorities issue and revoke certificates.",
        "Validate certificate chains and names, renew certificates before expiry, protect private keys, and promptly revoke compromised credentials.",
    ),
    _cybersecurity_topic(
        ["cryptographic hash", "hashing", "hash function", "sha-256", "sha256"],
        "Cryptographic Hashing",
        "A cryptographic hash maps input data to a fixed-size digest. Secure hash functions are designed to make it impractical to recover the input or find collisions.",
        "Use current standard hash functions for integrity checks. Passwords require purpose-built password hashing such as Argon2id, scrypt, or bcrypt, not a fast hash alone.",
    ),
    _cybersecurity_topic(
        ["dns", "domain name system", "dns security"],
        "Domain Name System (DNS)",
        "DNS translates domain names into records such as IP addresses and supports other service and verification records.",
        "Use trusted resolvers, restrict and monitor DNS administration, protect registrar accounts with MFA, and investigate unexpected DNS changes.",
    ),
    _cybersecurity_topic(
        ["tcp ip", "tcp/ip", "network protocol", "network port", "ports"],
        "Network Protocols and Ports",
        "Network protocols define how systems communicate. TCP and UDP use port numbers to direct traffic to services on a host.",
        "Expose only necessary services, restrict management ports to trusted networks, keep services patched, and monitor unexpected listening services.",
    ),
    _cybersecurity_topic(
        ["network segmentation", "microsegmentation", "segmented network"],
        "Network Segmentation",
        "Segmentation divides a network into zones so systems with different trust or business needs do not all communicate freely.",
        "Separate sensitive systems, limit allowed paths between zones, document exceptions, and test that controls block unintended access.",
    ),
    _cybersecurity_topic(
        ["vpn", "virtual private network"],
        "Virtual Private Networks (VPNs)",
        "A VPN creates an encrypted tunnel between a device and a VPN endpoint. It protects traffic on that path but does not make a device or destination inherently trustworthy.",
        "Use an organization-approved VPN with MFA and current software. Continue to verify destinations, secure endpoints, and apply least privilege.",
    ),
    _cybersecurity_topic(
        ["waf", "web application firewall"],
        "Web Application Firewalls (WAFs)",
        "A WAF inspects HTTP/S requests to a web application and can alert on or block traffic matching configured policies.",
        "Treat WAF rules as one defensive layer; patch the application, validate input, use parameterized queries, and review false positives and bypass gaps.",
    ),
    _cybersecurity_topic(
        ["edr", "endpoint detection and response", "xdr", "extended detection and response"],
        "EDR and XDR",
        "EDR collects endpoint activity to help detect and investigate suspicious behavior. XDR combines signals from multiple security layers for broader investigations.",
        "Deploy supported agents, protect management access, tune detections, and ensure alerts reach responders who can investigate and contain incidents.",
    ),
    _cybersecurity_topic(
        ["soar", "security orchestration automation and response"],
        "Security Orchestration, Automation and Response (SOAR)",
        "SOAR platforms coordinate security tools and automate defined response tasks using playbooks.",
        "Require approval for high-impact actions, test playbooks safely, log automated decisions, and provide a way to stop or reverse a mistaken action.",
    ),
    _cybersecurity_topic(
        ["ioc", "indicator of compromise", "indicators of compromise", "threat intelligence"],
        "Indicators of Compromise and Threat Intelligence",
        "An indicator of compromise is an observable artifact, such as a file hash or domain, that may be associated with an incident. Threat intelligence adds context about threats and reliability.",
        "Check source, age, confidence, and environment context before acting; indicators can be shared or change ownership and are not proof by themselves.",
    ),
    _cybersecurity_topic(
        ["mitre att&ck", "mitre attack", "attack framework", "ttps", "tactics techniques procedures"],
        "MITRE ATT&CK and TTPs",
        "MITRE ATT&CK is a knowledge base describing observed adversary tactics and techniques. TTPs describe tactics, techniques, and procedures used in activity.",
        "Use the framework to organize detection coverage and investigations, not as a checklist proving an attack occurred. Validate behavior using local evidence.",
    ),
    _cybersecurity_topic(
        ["cve", "cvss", "zero-day", "zero day", "known vulnerability"],
        "CVE, CVSS, and Zero-Day Vulnerabilities",
        "CVE identifiers name publicly disclosed vulnerabilities. CVSS provides a severity score; it is not a complete measure of risk. A zero-day is a vulnerability exploited or disclosed before a fix is broadly available.",
        "Prioritize using exposure, affected versions, exploit evidence, and business impact; apply vendor mitigations and patches through change control.",
    ),
    _cybersecurity_topic(
        ["threat modeling", "threat model", "attack surface"],
        "Threat Modeling",
        "Threat modeling identifies valuable assets, trust boundaries, likely threats, and design weaknesses before or during system development.",
        "Map data flows, consider abuse and failure cases, select proportionate mitigations, and revisit the model when architecture changes.",
    ),
    _cybersecurity_topic(
        ["supply chain attack", "software supply chain", "dependency security"],
        "Software Supply-Chain Security",
        "Supply-chain risk arises when software, updates, build systems, or dependencies are compromised or insufficiently verified.",
        "Inventory dependencies, use trusted sources, review updates, protect build credentials, generate and verify software bills of materials where practical, and monitor advisories.",
    ),
    _cybersecurity_topic(
        ["cloud security", "shared responsibility model", "cloud misconfiguration"],
        "Cloud Security and Shared Responsibility",
        "Cloud security responsibilities are divided between the provider and customer, with the exact boundary depending on the service model.",
        "Follow the provider’s responsibility guidance, secure identities and storage permissions, enable audit logging, protect keys, and continuously review configuration.",
    ),
    _cybersecurity_topic(
        ["api security", "application programming interface", "api authentication"],
        "API Security",
        "APIs expose application functions and data to clients or other services, so identity, authorization, input handling, and availability controls are important.",
        "Authenticate callers, authorize every object and action, validate inputs, limit request rates appropriately, protect secrets, and avoid returning unnecessary data.",
    ),
    _cybersecurity_topic(
        ["xss", "cross-site scripting", "cross site scripting"],
        "Cross-Site Scripting (XSS)",
        "XSS occurs when an application causes untrusted content to run as script in another user’s browser.",
        "Use context-aware output encoding, safe templating, and carefully designed content security policies; avoid inserting untrusted strings as HTML.",
    ),
    _cybersecurity_topic(
        ["csrf", "cross-site request forgery"],
        "Cross-Site Request Forgery (CSRF)",
        "CSRF tricks a browser that is already authenticated to send an unwanted state-changing request to a site.",
        "Use framework CSRF protections and anti-CSRF tokens, appropriate SameSite cookies, and re-authentication for sensitive actions.",
    ),
    _cybersecurity_topic(
        ["botnet", "compromised devices"],
        "Botnets",
        "A botnet is a group of compromised devices controlled or coordinated by an operator, often without their owners’ knowledge.",
        "Keep devices updated, change default credentials, disable unused services, monitor unusual outbound activity, and use the vendor or provider’s incident process.",
    ),
    _cybersecurity_topic(
        ["apt", "advanced persistent threat", "nation-state threat"],
        "Advanced Persistent Threats (APT)",
        "APT is a term for sustained, capable threat activity, often involving repeated access attempts and adaptation to a target’s defenses.",
        "Use layered controls, identity protection, logging, tested response plans, and evidence-based investigations. The label should not be inferred from one alert.",
    ),
    _cybersecurity_topic(
        ["insider threat", "malicious insider", "insider risk"],
        "Insider Risk",
        "Insider risk involves harm enabled by someone with legitimate access, whether through malicious intent, error, or compromised credentials.",
        "Apply least privilege, separation of duties, auditable access, safe reporting channels, and privacy-respecting monitoring with clear governance.",
    ),
    _cybersecurity_topic(
        ["data breach", "data exposure", "data leak"],
        "Data Breaches and Exposure",
        "A data breach or exposure involves sensitive information being accessed, disclosed, or made available outside its intended controls.",
        "Follow legal and organizational notification requirements, preserve evidence, restrict further access, assess affected data and people, and coordinate response with privacy and security teams.",
    ),
    _cybersecurity_topic(
        ["data classification", "data sensitivity", "sensitive data"],
        "Data Classification",
        "Data classification groups information by sensitivity and handling needs so appropriate safeguards can be applied.",
        "Define clear categories, label and inventory data, limit access, encrypt sensitive data where appropriate, and set retention and disposal rules.",
    ),
    _cybersecurity_topic(
        ["dlp", "data loss prevention"],
        "Data Loss Prevention (DLP)",
        "DLP controls help identify and prevent sensitive information from being shared or transferred contrary to policy.",
        "Define what data is sensitive, tune policies to reduce false positives, restrict access appropriately, and provide a clear review and exception process.",
    ),
    _cybersecurity_topic(
        ["penetration testing", "pentest", "security testing", "vulnerability assessment"],
        "Authorized Security Testing",
        "Security testing evaluates systems for weaknesses. Vulnerability assessments identify potential issues; penetration tests validate selected risks within an agreed scope.",
        "Test only systems you own or are explicitly authorized to assess, define scope and timing in writing, protect collected data, and verify remediation.",
    ),
    _cybersecurity_topic(
        ["digital forensics", "forensic evidence", "chain of custody"],
        "Digital Forensics and Evidence Handling",
        "Digital forensics is the careful collection and analysis of digital evidence while preserving its integrity and context.",
        "Follow organizational procedures, record who handled evidence and when, preserve originals, restrict access, and use trained responders for sensitive cases.",
    ),
    _cybersecurity_topic(
        ["business continuity", "disaster recovery", "disaster recovery plan", "bcp", "drp"],
        "Business Continuity and Disaster Recovery",
        "Business continuity plans keep essential operations functioning during disruption; disaster recovery restores systems and data after an outage or incident.",
        "Identify critical services, assign recovery roles, document dependencies, define recovery objectives, and exercise plans using realistic scenarios.",
    ),
    _cybersecurity_topic(
        ["wireless security", "wifi security", "wi-fi security", "wpa3", "wireless network"],
        "Wireless Network Security",
        "Wireless security protects Wi-Fi networks and connected devices from unauthorized access and eavesdropping.",
        "Use current supported encryption such as WPA2-AES or WPA3, strong unique administrator credentials, guest network separation, and updated access point firmware.",
    ),
    _cybersecurity_topic(
        ["container security", "docker security", "kubernetes security"],
        "Container and Orchestration Security",
        "Containers package applications and dependencies; orchestration platforms manage their deployment and connectivity.",
        "Use trusted, maintained images, scan dependencies, avoid running as root, restrict permissions and network access, protect cluster credentials, and update components.",
    ),
    _cybersecurity_topic(
        ["iot security", "internet of things", "smart device security"],
        "Internet of Things (IoT) Security",
        "IoT includes connected physical devices that collect data or control equipment, often with limited resources and long support lifetimes.",
        "Change default credentials, install vendor updates, isolate devices where practical, disable unused features, and replace devices that no longer receive security support.",
    ),
    _cybersecurity_topic(
        ["cybersecurity", "cyber security", "information security", "infosec", "security basics", "security fundamentals"],
        "Cybersecurity and Information Security",
        "Cybersecurity protects digital systems, networks, accounts, and data from unauthorized access, disruption, alteration, or disclosure. Information security also covers information in physical and non-digital forms.",
        "Use risk-based layers: identify important assets, limit access, maintain systems, protect data, monitor activity, and prepare to respond and recover.",
    ),
    _cybersecurity_topic(
        ["cia triad", "confidentiality integrity availability"],
        "The CIA Triad",
        "The CIA triad summarizes three security goals: confidentiality (prevent unauthorized disclosure), integrity (prevent unauthorized alteration), and availability (keep services usable when needed).",
        "Choose controls based on which goal is at risk—for example, access control for confidentiality, change verification for integrity, and tested recovery plans for availability.",
    ),
    _cybersecurity_topic(
        ["phishing", "phishing attack", "phishing scam"],
        "Phishing",
        "Phishing is social engineering that uses deceptive messages or pages to persuade people to reveal information, approve access, send money, or open unsafe content.",
        "Verify unusual requests through a separate trusted channel, inspect sender and destination carefully, use MFA, and report suspicious messages through approved channels.",
    ),
    _cybersecurity_topic(
        ["uniform resource locator", "url concept", "domain name", "ip address", "internet protocol address"],
        "URLs, Domains, and IP Addresses",
        "A URL identifies a resource and may include a scheme, host, path, and query. A domain is a human-readable DNS name; an IP address identifies a network interface for routing traffic.",
        "Check the complete hostname and scheme before opening links. A familiar-looking name or HTTPS alone does not establish trust; Login Twin’s URL score is heuristic and does not visit the site.",
    ),
    _cybersecurity_topic(
        ["security control", "security controls", "defense in depth", "layered security"],
        "Security Controls and Defense in Depth",
        "Security controls are safeguards that reduce the likelihood or impact of security incidents. Defense in depth uses multiple complementary safeguards so one failure does not defeat the entire protection strategy.",
        "Combine preventive, detective, and recovery controls; assign owners; test that controls work; and revisit them as systems and risks change.",
    ),
]


DEFAULT_FALLBACK = {
    "title": "Login Twin Cybersecurity Platform Copilot",
    "badge": "Offline Cybersecurity Guide",
    "answer": (
        "### 👋 Welcome to the Login Twin Cybersecurity Assistant\n\n"
        "Ask about cybersecurity concepts, threat indicators, or security entities, as well as features of the Login Twin platform. "
        "Answers come from an offline cybersecurity reference and evidence stored in this app; no external AI or reputation service is contacted.\n\n"
        "**Try questions like:**\n"
        "- What is the difference between authentication and authorization?\n"
        "- Explain CVE vs. CVSS, XSS, VPN, or the CIA triad.\n"
        "- What should I do after clicking a phishing link?\n"
        "- What activity is associated with an IP, account, or domain in the stored records?\n"
        "- How do Login Twin's detection and correlation features work?\n\n"
        "The offline reference is broad but not exhaustive; if a topic is missing, name it and ask for a related concept."
    ),
    "suggestions": [
        "What is the CIA triad?",
        "Explain authentication vs authorization",
        "What is a zero-day vulnerability?",
        "How does Login Twin's SOC monitoring work?",
        "Show current SOC status and active alerts",
    ]
}

UNKNOWN_QUERY_RESPONSE = {
    "title": "Cybersecurity Knowledge Assistant",
    "badge": "Need more context",
    "answer": (
        "I couldn't find a confident match for that question in my local cybersecurity knowledge yet. "
        "Try naming the concept, system, or situation you mean, and I’ll give a focused explanation.\n\n"
        "The offline reference covers identity, network, application, cloud, vulnerability, threat-intelligence, "
        "and incident-response topics, plus Login Twin features. It is not exhaustive and does not make live "
        "internet or reputation checks. For an active incident, contact your organization’s security team "
        "through a trusted channel."
    ),
    "suggestions": [
        "How does multi-factor authentication help?",
        "What should I do after clicking a phishing link?",
        "Explain threat vs vulnerability vs risk",
        "Show current SOC status and active alerts",
    ],
}

def is_live_status_query(query_text):
    if not query_text:
        return False
    return any(re.search(pattern, query_text, re.IGNORECASE) for pattern in LIVE_STATUS_PATTERNS)


def extract_security_entity(query_text):
    ipv4_candidates = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", query_text)
    ipv6_candidates = re.findall(
        r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:.%]+",
        query_text,
    )
    for candidate in ipv4_candidates + ipv6_candidates:
        candidate = candidate.rstrip(".,;:!?)]}")
        try:
            return "ip", ipaddress.ip_address(candidate).compressed
        except ValueError:
            continue

    email_match = re.search(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b", query_text)
    if email_match:
        return "account", email_match.group(0)

    url_match = re.search(r"https?://[^\s<>]+", query_text, re.IGNORECASE)
    if url_match:
        host = urlsplit(url_match.group(0).rstrip(".,;!?)")).hostname
        if host:
            return "domain", host.lower().rstrip(".")

    domain_match = re.search(
        r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b",
        query_text,
    )
    if domain_match:
        return "domain", domain_match.group(0).lower().rstrip(".")

    account_match = re.search(
        r"\b(?:account|user)(?:\s+id)?\s+(?:is\s+|[:=]\s*)([A-Za-z0-9._@-]+)",
        query_text,
        re.IGNORECASE,
    )
    if account_match:
        return "account", account_match.group(1)
    return None


def build_entity_response(entity_type, entity_value, context):
    entity_label = {"ip": "IP address", "account": "account", "domain": "domain"}[entity_type]
    answer_parts = [f"### 🔎 Security Entity Summary: {entity_label}\n\n`{entity_value}`"]

    if entity_type == "domain":
        if not context["scan_count"]:
            answer_parts.append(
                "I found no URL scan for this domain in Login Twin’s stored records. "
                "I did not contact the domain or check external reputation services."
            )
        else:
            answer_parts.append(
                f"Login Twin has **{context['scan_count']}** saved URL scan(s) for this domain."
            )
            for scan in context["recent_scans"][:3]:
                answer_parts.append(
                    f"- Latest recorded score: **{scan['score']}/100 ({scan['risk_level']})**, "
                    f"scanned at `{scan['scanned_at']}`."
                )
                if scan["findings"]:
                    finding_names = ", ".join(finding["title"] for finding in scan["findings"][:4])
                    answer_parts.append(f"- Recorded indicators: {finding_names}.")
            answer_parts.append(
                "These are local heuristic scan results, not proof that the domain is malicious or safe."
            )
    elif not context["event_count"]:
        answer_parts.append(
            f"No security events in Login Twin’s stored records match this {entity_label}. "
            "This is not a live network or threat-intelligence lookup."
        )
    else:
        answer_parts.append(
            f"Login Twin has **{context['event_count']}** matching security event(s). "
            f"Recorded time range: `{context['first_seen']}` to `{context['last_seen']}`."
        )
        if context["event_breakdown"]:
            breakdown = ", ".join(
                f"{item['event_type']} / {item['outcome']}: {item['count']}"
                for item in context["event_breakdown"][:5]
            )
            answer_parts.append(f"**Event breakdown:** {breakdown}.")
        if context["related_alerts"]:
            alerts = ", ".join(
                f"{alert['rule_code']} ({alert['severity']}, {alert['status']})"
                for alert in context["related_alerts"]
            )
            answer_parts.append(f"**Related alerts:** {alerts}.")
        else:
            answer_parts.append("No linked detection alerts were found for these events.")
        if entity_type == "ip":
            answer_parts.append(
                "An IP can be shared by a NAT gateway, proxy, VPN, or multiple users; "
                "it does not by itself identify a person or prove malicious activity."
            )
        else:
            answer_parts.append(
                "Event counts are investigation leads, not proof of account compromise. "
                "Verify the activity with the account owner and surrounding evidence."
            )
        answer_parts.append(
            "Review the linked event evidence and alert details before taking action."
        )

    return {
        "title": f"Security Entity: {entity_label}",
        "badge": "Stored Security Evidence",
        "answer": "\n\n".join(answer_parts),
        "suggestions": [
            "Show current SOC status and active alerts",
            "Explain the detection rules",
            "What are the incident response steps?",
        ],
    }


def build_live_status_response(metrics):
    active_alerts = metrics["active_alerts"]
    critical_alerts = metrics["critical_alerts"]
    recent_alerts = metrics["recent_alerts"]

    answer_parts = [
        "### 📊 Live SOC Overview\n\n"
        "**Current platform activity:**\n"
        f"- Security events recorded: **{metrics['total_events']}**\n"
        f"- Active alerts: **{active_alerts}** ({critical_alerts} critical)\n"
        f"- URL scans completed: **{metrics['total_url_scans']}** "
        f"({metrics['suspicious_urls']} scored High/Critical)\n"
        f"- Phishing-awareness quizzes completed: **{metrics['completed_quizzes']}**"
    ]

    if recent_alerts:
        alert_lines = [
            f"- **{alert['severity']}** — {alert['title']} "
            f"({alert['status']}, {alert['event_count']} related events)"
            for alert in recent_alerts[:3]
        ]
        answer_parts.append("**Recent alerts:**\n" + "\n".join(alert_lines))
    else:
        answer_parts.append("**Recent alerts:** No alerts have been recorded.")

    if critical_alerts:
        answer_parts.append(
            "**Suggested next step:** Review the critical active alerts and their "
            "evidence in the Alerts page; confirm whether activity is expected before "
            "taking containment action."
        )
    elif active_alerts:
        answer_parts.append(
            "**Suggested next step:** Review active alerts and validate their evidence "
            "and possible benign explanations."
        )
    else:
        answer_parts.append(
            "**Suggested next step:** Continue monitoring. No active alerts are "
            "currently reported by the platform."
        )

    answer_parts.append(
        "*This summary reflects data currently stored in Login Twin; it is not a "
        "complete view of your network and does not prove that the environment is safe.*"
    )
    return {
        "title": "Live SOC Status",
        "badge": "Live Platform Data",
        "answer": "\n\n".join(answer_parts),
        "suggestions": [
            "Explain the 5 detection rules",
            "How does Event Correlation work?",
            "What should I check when an alert fires?",
        ],
    }


def answer_query(query_text, live_metrics=None, entity_context=None):
    if not query_text or not query_text.strip():
        return DEFAULT_FALLBACK

    entity = extract_security_entity(query_text)
    if entity and entity_context is not None:
        return build_entity_response(entity[0], entity[1], entity_context)

    if live_metrics is not None and is_live_status_query(query_text):
        return build_live_status_response(live_metrics)

    cleaned = query_text.lower().strip()
    
    # Calculate best match score
    best_entry = None
    best_score = 0

    for entry in KNOWLEDGE_BASE + CYBERSECURITY_GLOSSARY:
        score = 0
        for kw in entry["keywords"]:
            if re.search(r'\b' + re.escape(kw) + r'\b', cleaned):
                score += 3 * len(kw.split())
            elif kw in cleaned:
                score += len(kw.split())
        if entry in CYBERSECURITY_GLOSSARY and score:
            score += 2
        if score > best_score:
            best_score = score
            best_entry = entry

    if best_entry and best_score >= 1:
        return {
            "title": best_entry["title"],
            "badge": best_entry["badge"],
            "answer": best_entry["answer"],
            "suggestions": best_entry["suggestions"]
        }

    return UNKNOWN_QUERY_RESPONSE
