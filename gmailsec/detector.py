"""E-mail risk analysis (heuristics). Input: ONE parsed e-mail (a dict). Output: a verdict with reasons.
Nothing here opens a link, downloads an attachment or contacts any server.
A verdict is a risk estimate from visible signs, not proof that an e-mail is malicious."""
import re
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# ---- editable knowledge (brand -> official registered domains) ----
# Known infrastructure domains (for example amazonses.com) are listed so they are not called lookalikes.
BRANDS = {
    "google": {"google.com", "gmail.com", "googlemail.com", "youtube.com", "googleusercontent.com",
               "googleapis.com", "googlegroups.com", "gstatic.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com",
                  "sharepoint.com", "onmicrosoft.com", "office365.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazonses.com", "amazonaws.com"},
    "paypal": {"paypal.com"},
    "facebook": {"facebook.com", "facebookmail.com", "meta.com", "fb.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com", "licdn.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "easypaisa": {"easypaisa.com.pk"},
    "jazzcash": {"jazzcash.com.pk"},
    "meezan": {"meezanbank.com"},
    "daraz": {"daraz.pk"},
    "nadra": {"nadra.gov.pk"},
    "hbl": {"hbl.com"},
    "ubl": {"ubl.com.pk"},
    "fbr": {"fbr.gov.pk"},
}
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "proton.me", "icloud.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly"}
RISKY_TLDS = {"xyz", "top", "click", "tk", "gq", "ml", "cf", "ga", "zip", "mov", "work", "loan", "kim"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac"}

DANGEROUS_EXT = {"exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "ps1", "jar", "msi", "lnk", "iso",
                 "img", "hta", "com", "pif", "cpl", "wsf", "reg", "dll"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar"}
EXECUTABLE_MIME = {"application/x-msdownload", "application/x-dosexec", "application/x-msdos-program",
                   "application/vnd.microsoft.portable-executable"}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\.(exe|scr|js|bat|cmd|vbs|lnk|jar|ps1|com)$", re.I)

PHRASES = {   # category -> (points, words)
    "urgency": (10, ["urgent", "immediately", "act now", "final notice", "within 24 hours", "account will be suspended",
                     "account will be closed", "your account has been suspended", "your account has been locked",
                     "last warning", "expires today"]),
    "credentials": (15, ["verify your account", "confirm your password", "reset your password", "verify your identity",
                         "login to verify", "update your billing", "confirm your account", "unusual sign-in",
                         "validate your account", "re-enter your password"]),
    "payment": (10, ["wire transfer", "gift card", "bank details", "payment overdue", "outstanding invoice",
                     "update your payment", "refund", "unpaid invoice"]),
    "sensitive": (20, ["social security", "cnic", "credit card number", "card number", "cvv", "pin code",
                       "one-time password", "otp", "send your password", "your password and"]),
    "threat": (10, ["legal action", "will be arrested", "police", "penalty", "court notice"]),
    "prize": (10, ["you have won", "claim your prize", "lottery", "congratulations you", "free gift"]),
}
CONTENT_CAP, URL_CAP, ATTACH_CAP, HEADER_CAP = 40, 50, 60, 45


# ------------------------------------------------------------------ helpers
def registered_domain(host):
    labels = host.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def levenshtein(a, b):
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def normalise_label(text):
    for old, new in [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("-", ""), ("_", "")]:
        text = text.replace(old, new)
    return text


def brand_problem(domain):
    """Return the brand a domain pretends to be (lookalike), or None. Official domains return None."""
    domain = registered_domain(domain)
    for brand, official in BRANDS.items():
        if domain in official:
            return None
    label = domain.split(".")[0]
    flat = normalise_label(label)
    for brand in BRANDS:
        if flat == brand and label != brand:
            return brand                                   # paypa1.com, rnicrosoft.com
        if len(brand) >= 5 and (levenshtein(flat, brand) <= 1 or brand in flat):
            return brand                                   # paypal-secure.com, micros0ft.com
    return None


def split_sender(from_header):
    name, address = parseaddr(from_header or "")
    address = address.lower()
    domain = address.rsplit("@", 1)[1] if "@" in address else ""
    return name, address, domain


def domain_of_header(value):
    _name, address = parseaddr(value or "")
    return address.rsplit("@", 1)[1].lower() if "@" in address else ""


class LinkParser(HTMLParser):
    """Collects <a href> targets with their visible text. Nothing is fetched or rendered."""
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


def extract_links(message):
    links = []
    if message.get("html"):
        parser = LinkParser()
        try:
            parser.feed(message["html"][:300000])
        except Exception:
            pass
        links += parser.links
    for url in URL_RE.findall(message.get("text") or ""):
        links.append((url.rstrip(".,;"), ""))
    return links[:60]


# ------------------------------------------------------------------ the four checks
def check_sender(message, add):
    name, address, domain = split_sender(message.get("from", ""))
    if not domain:
        add("G1", "No readable sender address", "The From header has no valid address.", 10)
        return address
    reg = registered_domain(domain)
    lowered = name.lower()
    for brand, official in BRANDS.items():
        if re.search(r"\b%s\b" % re.escape(brand), lowered) and reg not in official:
            add("G1", "Possible impersonation",
                "The display name mentions '%s' but the address is from %s." % (brand, reg), 25)
            break
    shown = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", name)
    if shown and registered_domain(shown.group(1)) != reg:
        add("G1", "Display name shows another address",
            "The display name shows %s but the real address is %s." % (shown.group(0), address), 20)
    lookalike = brand_problem(domain)
    if lookalike:
        add("G1", "Lookalike sender domain", "%s looks like the '%s' brand but is not its official domain." % (reg, lookalike), 30)
    if "xn--" in domain:
        add("G1", "Punycode sender domain", "%s uses an encoded (punycode) domain, which can hide lookalike characters." % domain, 20)
    if reg.rsplit(".", 1)[-1] in RISKY_TLDS:
        add("G1", "Unusual domain ending", "The sender domain ends in .%s, which is often abused." % reg.rsplit(".", 1)[-1], 8)
    reply_domain = domain_of_header(message.get("reply_to"))
    if reply_domain and registered_domain(reply_domain) != reg:
        add("G1", "Reply-To differs from From",
            "Replies would go to %s, not to %s." % (reply_domain, domain), 15)
    return_domain = domain_of_header(message.get("return_path"))
    if return_domain and registered_domain(return_domain) != reg:
        add("G1", "Return-Path differs from From",
            "Bounce address domain is %s, sender domain is %s (mailing services also do this)." % (return_domain, domain), 8)
    return address


AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)=(\w+)", re.I)


def read_authentication(message):
    """Return {"spf": "pass", "dkim": "fail", ...} from Authentication-Results (first header = added by Gmail)."""
    result = {}
    for key, word in AUTH_RE.findall(message.get("authentication_results") or ""):
        result.setdefault(key.lower(), word.lower())
    if "spf" not in result:
        spf = (message.get("received_spf") or "").split(" ", 1)[0].lower()
        if spf:
            result["spf"] = spf
    return result


def check_headers(message, add):
    auth = read_authentication(message)
    if not auth:
        return auth
    points = {"spf": {"fail": 15, "softfail": 10, "permerror": 8, "temperror": 3},
              "dkim": {"fail": 15, "permerror": 8},
              "dmarc": {"fail": 20}}
    for key in ("spf", "dkim", "dmarc"):
        verdict = auth.get(key)
        if verdict in points[key]:
            add("G4", "%s check: %s" % (key.upper(), verdict),
                "Authentication-Results reports %s=%s, so the sender may not be who it claims." % (key, verdict),
                points[key][verdict])
    return auth


def check_content(message, add):
    text = ((message.get("subject") or "") + " \n " + (message.get("text") or "")).lower()
    if not text.strip() and message.get("html"):
        text = re.sub(r"<[^>]+>", " ", message["html"]).lower()
    found = 0
    for category, (points, words) in PHRASES.items():
        hits = [w for w in words if re.search(r"\b%s\b" % re.escape(w), text)]
        if hits:
            found += 1
            add("G2", "Wording: " + category, "Contains phrases typical for %s pressure: %s." % (
                category, ", ".join("'%s'" % h for h in hits[:3])), points, category=category)
    subject = message.get("subject") or ""
    if len(subject) > 8 and subject.isupper():
        add("G2", "Subject in capital letters", "The whole subject line is in capital letters.", 5)


def check_links(message, add):
    seen = set()
    for href, shown in extract_links(message):
        parsed = urlparse(href)
        host = (parsed.hostname or "").lower()
        if not host or (host, parsed.path) in seen:
            continue
        seen.add((host, parsed.path))
        reg = registered_domain(host)
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            add("G3", "Link to an IP address", "A link points straight to %s instead of a domain name." % host, 25)
        if "xn--" in host:
            add("G3", "Punycode link", "The link domain %s is encoded and may imitate another domain." % host, 20)
        if "@" in (parsed.netloc or ""):
            add("G3", "Link with '@' trick", "The link contains '@' so the real host differs from what it looks like.", 20)
        if reg in SHORTENERS:
            add("G3", "Shortened link", "%s hides the real destination." % reg, 10)
        if reg.rsplit(".", 1)[-1] in RISKY_TLDS:
            add("G3", "Unusual link domain ending", "%s ends in .%s, often abused." % (reg, reg.rsplit(".", 1)[-1]), 8)
        brand = brand_problem(host)
        if brand:
            add("G3", "Lookalike link domain", "%s imitates the '%s' brand." % (reg, brand), 30)
        else:
            for name, official in BRANDS.items():
                if len(name) >= 5 and name in host.replace(reg, "") and reg not in official:
                    add("G3", "Brand name inside another domain",
                        "%s contains '%s' but belongs to %s." % (host, name, reg), 25)
                    break
        if len(host.split(".")) - len(reg.split(".")) >= 3:
            add("G3", "Very long subdomain chain", "%s has many subdomains, a common disguise." % host, 5)
        if shown and URL_RE.match(shown):
            shown_host = (urlparse(shown).hostname or "").lower()
            if shown_host and registered_domain(shown_host) != reg:
                add("G3", "Misleading link text",
                    "The link text shows %s but it leads to %s." % (shown_host, host), 30)


def check_attachments(message, add):
    for item in message.get("attachments") or []:
        name = (item.get("filename") or "")[:150]
        lower = name.lower()
        ext = lower.rsplit(".", 1)[-1] if "." in lower else ""
        if ext in DANGEROUS_EXT:
            add("G5", "Dangerous attachment type", "Attachment '%s' is a program or script type (.%s)." % (name, ext), 45)
        elif ext in MACRO_EXT:
            add("G5", "Macro-enabled document", "Attachment '%s' can run macros (.%s)." % (name, ext), 25)
        elif ext in ARCHIVE_EXT:
            add("G5", "Archive attachment", "Attachment '%s' is an archive, which can hide other files." % name, 10)
        elif ext in ("html", "htm"):
            add("G5", "HTML attachment", "Attachment '%s' is a web page file, sometimes used for fake login forms." % name, 20)
        if DOUBLE_EXT.search(lower):
            add("G5", "Double file extension", "'%s' pretends to be a document but ends with a program type." % name, 15)
        if (item.get("mime") or "").lower() in EXECUTABLE_MIME and ext not in DANGEROUS_EXT:
            add("G5", "File type mismatch", "'%s' is declared as a program although the name suggests otherwise." % name, 25)


# ------------------------------------------------------------------ verdict
CLASS_SEVERITY = {"Safe": "Informational", "Suspicious": "Medium", "Phishing": "High",
                  "Potentially Malicious": "Critical"}
ACTIONS = {
    "Safe": "No action needed. Stay careful with unexpected requests.",
    "Suspicious": "Do not click links or open attachments until you have checked the sender through another channel.",
    "Phishing": "Do not click links, open attachments or reply. Report the message as phishing in Gmail and delete it. "
                "If you already entered a password, change it now and enable 2-step verification.",
    "Potentially Malicious": "Do not open the attachment or any link. Report the message as phishing in Gmail and delete it. "
                             "If you opened the attachment, disconnect from the network and ask IT or a security expert for help.",
}
DISCLAIMER = "This is a risk estimate based on visible signs. It is not proof that the e-mail is harmful."


def analyze_email(message):
    """Return a verdict dict for one parsed e-mail."""
    indicators, totals = [], {"G1": 0, "G2": 0, "G3": 0, "G4": 0, "G5": 0}
    caps = {"G1": 60, "G2": CONTENT_CAP, "G3": URL_CAP, "G4": HEADER_CAP, "G5": ATTACH_CAP}
    flags = set()

    def add(code, label, detail, points, category=None):
        room = caps[code] - totals[code]
        if room <= 0:
            return
        given = min(points, room)
        totals[code] += given
        indicators.append({"code": code, "label": label, "detail": detail, "points": given})
        if category:
            flags.add(category)

    sender = check_sender(message, add)
    auth = check_headers(message, add)
    check_content(message, add)
    check_links(message, add)
    check_attachments(message, add)

    score = sum(totals.values())
    if auth.get("spf") == "pass" and auth.get("dkim") == "pass" and auth.get("dmarc") == "pass":
        score = max(0, score - 10)          # fully authenticated senders get a small bonus
    score = min(score, 100)

    labels = {i["label"] for i in indicators}
    malware_vector = bool(labels & {"Dangerous attachment type", "Macro-enabled document",
                                    "Double file extension", "File type mismatch"})
    phishing_signs = totals["G2"] + totals["G3"] > 0 or any(
        l in labels for l in ("Possible impersonation", "Lookalike sender domain", "Display name shows another address"))

    if score < 20:
        classification = "Safe"
    elif malware_vector and score >= 45:
        classification = "Potentially Malicious"
    elif score >= 45 and phishing_signs:
        classification = "Phishing"
    else:
        classification = "Suspicious"

    techniques = techniques_for(classification, indicators, flags)
    return {
        "classification": classification, "score": score, "severity": CLASS_SEVERITY[classification],
        "reasons": [i["detail"] for i in indicators], "indicators": indicators,
        "recommendation": ACTIONS[classification] + " " + DISCLAIMER,
        "techniques": techniques, "authentication": auth, "sender": sender,
    }


def techniques_for(classification, indicators, flags):
    """MITRE ATT&CK techniques that really fit the signs found. Empty when there is no phishing sign."""
    if classification == "Safe":
        return []
    labels = {i["label"] for i in indicators}
    found = []
    if "Dangerous attachment type" in labels or "Macro-enabled document" in labels or "HTML attachment" in labels:
        found.append("T1566.001")
    if any(i["code"] == "G3" for i in indicators):
        found.append("T1566.002")
    if "sensitive" in flags or "credentials" in flags:
        found.append("T1598")
    if labels & {"Possible impersonation", "Lookalike sender domain", "Display name shows another address"}:
        found.append("T1656")
    if not found and any(i["code"] in ("G2", "G3", "G5") for i in indicators):
        found.append("T1566")
    return found
