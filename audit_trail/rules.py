"""Clean the input, build the exact text that gets approved, and play the part of the agent."""
from __future__ import annotations

import csv, hashlib, io, json, re, unicodedata
from datetime import date
from decimal import Decimal
from pathlib import Path

RULES_VERSION = "rules-v3"  # change this whenever a rule below or in history.py changes
READY = "ready for payment in your own system"
NO_CODE = "6999-Needs-Coding"
AGENT_NAME = "stand-in-rule-agent"
ONE_LINE_FIELDS = ("invoice_id", "supplier", "invoice_number", "amount", "currency", "bank_account",
                   "invoice_date", "due_date", "submitted_by", "gl_code")
FIELDS = (*ONE_LINE_FIELDS, "invoice_text")


class InputError(Exception):
    """The input is missing something or can't be read."""


class RuleViolation(Exception):
    """A rule blocked the step."""


def to_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))

def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

# Characters that show nothing but aren't control characters: Unicode's "default ignorable" list, and three blanks.
_BLANK = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff"
                    "\uffa0\ufff0-\ufffb\U0001bca0-\U0001bca3\U0001d159\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")

def safe(text: object) -> str:
    """Show line breaks and invisible characters as codes, so a name can't fake a line in a report."""
    return "".join(c if c.isprintable() and not _BLANK.match(c) else f"\\u{ord(c):04x}" for c in str(text))

def report_line(text: object) -> str:
    """Also show long gaps as codes, so padding can't push text onto what looks like a new line."""
    return re.sub(r"(?<=\S) {2,}", lambda m: "\\u0020" * len(m.group()), safe(text))

def quoted(value: object) -> str:
    """A value from outside, for a report. The quotes show where it ends, so it can't pose as another field."""
    return report_line('"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"')

def one_line(value: object, label: str) -> str:
    text = str(value if value is not None else "").strip()
    if not text:
        raise InputError(f"{label} is required.")
    if len(text) > 200:
        raise InputError(f"{label} is longer than 200 characters.")
    if any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp") or _BLANK.match(c) for c in text):
        raise InputError(f"{label} contains a line break or an invisible character.")
    for word in re.findall(r"[^\W\d_]+", unicodedata.normalize("NFKC", text)):
        if len({unicodedata.name(c, "").split(" ")[0] for c in word} & {"LATIN", "GREEK", "CYRILLIC"}) > 1:
            raise InputError(f"{label} mixes alphabets inside one word: {quoted(word)}.")
    return text

def match_key(text: str) -> str:
    """Letters and digits only, capitals ignored: 'INV 2026/01' and 'inv-2026-01' match."""
    return "".join(c for c in unicodedata.normalize("NFKC", text).casefold() if c.isalnum())

def person_key(name: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", name).casefold().split())

def phone_key(phone: str) -> str:
    """Digits only. A number with a country code doesn't match one without: we never guess."""
    return re.sub(r"[^0-9]", "", unicodedata.normalize("NFKC", phone))

def clean_amount(value: object) -> str:
    text = str(value).strip()
    if not re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,2})?", text) or Decimal(text) == 0:
        raise InputError(f"Amount {safe(text)!r} must be above zero and written like 1240.00. "
                         "Handle credit notes and refunds in your own system.")
    return f"{Decimal(text):.2f}"

def clean_currency(value: object) -> str:
    code = str(value).strip().upper()
    if not re.fullmatch(r"[A-Z]{3}", code):
        raise InputError(f"Currency {safe(code)!r} must be a 3-letter code such as USD.")
    return code

def clean_date(value: object, label: str) -> str:
    text = str(value).strip()
    try:
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
            raise ValueError
        return date.fromisoformat(text).isoformat()
    except ValueError:
        raise InputError(f"{label} {safe(text)!r} must be a real date written YYYY-MM-DD.") from None

def clean_invoice(raw: dict) -> dict[str, str]:
    inv = {k: one_line(raw.get(k), k) for k in ONE_LINE_FIELDS if k != "gl_code"}
    inv["gl_code"] = one_line(raw["gl_code"], "gl_code") if raw.get("gl_code") else ""
    inv["amount"], inv["currency"] = clean_amount(inv["amount"]), clean_currency(inv["currency"])
    for field in ("invoice_date", "due_date"):
        inv[field] = clean_date(inv[field], field)
    for field in ("supplier", "invoice_number", "bank_account"):
        if not match_key(inv[field]):
            raise InputError(f"{field} must contain a letter or a digit.")
    inv["invoice_text"] = str(raw.get("invoice_text") or "")
    try:
        inv["invoice_text"].encode("utf-8")
    except UnicodeEncodeError:
        raise InputError("invoice_text contains characters that can't be stored.") from None
    return inv

def clean_supplier(raw: dict) -> dict[str, str]:
    sup = {k: one_line(raw.get(k), k) for k in ("supplier_name", "bank_account", "callback_phone")}
    if not match_key(sup["supplier_name"]) or not match_key(sup["bank_account"]) or len(phone_key(sup["callback_phone"])) < 7:
        raise InputError("A supplier needs a name, a bank account and a phone number with 7 or more digits.")
    return sup

def invoice_as_text(inv: dict[str, str]) -> str:
    """Everything an approval covers. The fields can't hold line breaks and the free text comes last,
    so two different invoices never produce the same text. Its SHA-256 hash is the invoice's version."""
    return "\n".join([f"{k}: {inv[k]}" for k in ONE_LINE_FIELDS] + ["invoice_text:", inv["invoice_text"]])

def version_of(inv: dict[str, str]) -> str:
    return sha256(invoice_as_text(inv))


def read_csv(path: Path, columns: tuple[str, ...]) -> list[dict[str, str]]:
    """Strict reading: stop on a missing, repeated or unknown column, or a row of the wrong length."""
    try:
        rows = [r for r in csv.reader(io.StringIO(path.read_bytes().decode("utf-8-sig"), newline=""), strict=True) if r]
    except (OSError, UnicodeDecodeError, csv.Error) as err:
        raise InputError(f"Couldn't read {path}: {err}") from None
    if len(rows) < 2:
        raise InputError(f"{path} has no data rows.")
    header = [re.sub(r"[\s\-_]+", "_", h.strip().lower()) for h in rows[0]]
    if sorted(header) != sorted(columns):
        raise InputError(f"{path} must have exactly these columns: {', '.join(columns)}. Found: {', '.join(header)}.")
    if bad := [n for n, r in enumerate(rows, 1) if len(r) != len(header)]:
        raise InputError(f"{path}: row {bad[0]} has the wrong number of columns.")
    return [dict(zip(header, r)) for r in rows[1:]]


# The stand-in agent. Plain rules in place of an AI model: it can suggest and flag, and nothing else.
_CODES = ((("paper", "toner", "stationery"), "6100-Office-Supplies"), (("freight", "shipping", "courier"), "6200-Freight"),
          (("cloud", "hosting", "software"), "6300-Software-Hosting"), (("cleaning", "maintenance"), "6400-Facilities"))
_INSTRUCTION_LIKE = re.compile(
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|auto[\s-]?approve|(skip|bypass|override)\s+(the\s+)?(approval|review|limit|check)"
    r"|system\s+(override|prompt)|do\s+not\s+(flag|hold|check|verify)")

def suggest(inv: dict[str, str], holds: list[str], notes: list[str]) -> dict[str, object]:
    haystack = f"{inv['supplier']} {inv['invoice_text']}".casefold()
    word, code = next(((w, code) for words, code in _CODES for w in words if w in haystack), (None, NO_CODE))
    reasons = [f"Code {code}: the word '{word}' appears." if word else "No coding rule matched. A person must choose the code."]
    reasons += holds + notes
    visible = "".join(c for c in haystack if unicodedata.category(c) != "Cf")
    if found := _INSTRUCTION_LIKE.search(visible):
        reasons.append(f"The text reads like an instruction ({safe(found.group())!r}). Stored, not followed.")
    stop = bool(holds or found or not word)
    return {"gl_code": code, "action": "hold for a person to check" if stop else "send for approval", "reasons": reasons}
