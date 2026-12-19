"""Read an audit database without changing it, check it, and write the auditor's files."""
from __future__ import annotations

import csv, json, re, sqlite3, urllib.parse
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from .history import History
from .rules import RULES_VERSION, InputError, quoted, report_line, sha256, to_json

OK, FAILED, PARTIAL, NOT_CHECKED = 0, 1, 3, 4  # exit codes; 2 is a mistyped command
FIRST_LINK = "0" * 64
COLUMNS = ("seq", "recorded_at", "invoice_id", "event_type", "actor_type", "actor_id", "rules_version",
           "text_held", "text_sha256", "details_json", "prev_hash", "entry_hash")
TABLE_COLUMNS = {
    "suppliers": ("supplier_name", "bank_account", "callback_phone"), "limits": ("currency", "amount"),
    "invoices": ("invoice_id", "supplier", "invoice_number", "amount", "currency", "bank_account", "invoice_date",
                 "due_date", "submitted_by", "gl_code", "invoice_text", "status")}
SCHEMA = [f"CREATE TABLE audit_events (seq INTEGER PRIMARY KEY, {', '.join(c + ' TEXT NOT NULL' for c in COLUMNS[1:])})",
          *(f"CREATE TABLE {t} (key TEXT PRIMARY KEY, {', '.join(c + ' TEXT NOT NULL' for c in cols)})" for t, cols in TABLE_COLUMNS.items()),
          "CREATE TRIGGER only_add BEFORE INSERT ON audit_events WHEN NEW.seq IS NOT (SELECT COALESCE(MAX(seq), 0) + 1 FROM audit_events)"
          " BEGIN SELECT RAISE(ABORT, 'records can only be added at the end'); END",
          "CREATE TRIGGER no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'records cannot be changed'); END",
          "CREATE TRIGGER no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'records cannot be removed'); END"]


def entry_hash(record: dict) -> str:
    return sha256(to_json({c: record[c] for c in COLUMNS if c != "entry_hash"}))

@contextmanager
def reading(path: Path) -> Iterator[sqlite3.Connection]:
    if not path.is_file():
        raise InputError(f"There is no database at {path}.")
    conn = sqlite3.connect(f"file:{urllib.parse.quote(str(path.resolve()))}?mode=ro", uri=True, isolation_level=None)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")  # one consistent view, even while someone else is writing
        yield conn
    finally:
        conn.close()

def _objects(conn: sqlite3.Connection) -> dict:
    found: dict[str, list] = {}
    for kind, name, sql in conn.execute("SELECT type, name, sql FROM sqlite_master"):
        found.setdefault(f"{kind} {name}", []).append(sql)
    return found


@dataclass
class Report:
    path: str
    records: list[dict] = field(default_factory=list)
    history: History = field(default_factory=History)
    chain: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)
    saved: str = "none given"
    covered: int | None = None

    @property
    def verdict(self) -> tuple[int, str]:
        total = len(self.records)
        if self.chain or self.rules:
            return FAILED, "FAILED: problems were found. Don't rely on this record until they are explained."
        if self.unchecked:
            return NOT_CHECKED, "COULDN'T CHECK: see the reasons below."
        if self.covered is None:
            return PARTIAL, "PARTIAL: the chain is consistent, but we can't rule out a full rewrite. No saved hash was given."
        if self.covered < total:
            return PARTIAL, (f"PARTIAL: records 1 to {self.covered} match the saved hash. {total - self.covered} newer "
                             f"record(s), {self.covered + 1} to {total}, are not covered by it.")
        return OK, f"OK: the chain is consistent, the recorded steps follow the rules, and all {total} records match the saved hash."

    def text(self) -> str:
        last = self.records[-1] if self.records else None
        lines = ["Audit trail check", f"Database: {self.path}", f"Records read: {len(self.records)}",
                 f"Latest record: {last['seq']}, hash {last['entry_hash']}" if last else "Latest record: none",
                 f"Chain problems: {len(self.chain)}", f"Rule and table problems: {len(self.rules)}",
                 f"Couldn't check: {len(self.unchecked)}", f"Saved hash: {self.saved}", f"Verdict: {self.verdict[1]}"]
        for label, items in (("Chain", self.chain), ("Rule or table", self.rules), ("Couldn't check", self.unchecked)):
            lines += [f"  - {label}: {item}" for item in items]
        lines.append(f"Open requests to change a supplier or limit: {len(self.history.requests)}")
        for seq, r in self.history.requests.items():
            changes = ", ".join(f"{k} from {quoted(r['from'][k]) if r['from'] else 'nothing'} to {quoted(v)}" for k, v in r["to"].items()
                                if not r["from"] or r["from"][k] != v)
            lines.append(f"  - Request {seq}, {r['kind']} {quoted(r['key'])}, asked for by {quoted(r['by'])}: {changes}")
        again = [i for i, state in self.history.invoices.items() if state["supplier_changed"]]
        lines.append(f"Ready invoices to look at again, because the supplier's details changed: {len(again)}")
        lines += [f"  - Invoice {quoted(i)}, supplier {quoted(self.history.invoices[i]['fields']['supplier'])}" for i in again]
        lines.append("Outside this check: whether the names are the real people, and whether anyone read the text.")
        return "\n".join(report_line(line) for line in lines)


def examine(conn: sqlite3.Connection, path: str) -> Report:
    """The chain, then every rule replayed, then the ordinary tables compared with the history."""
    report = Report(path)
    blank = sqlite3.connect(":memory:")
    for sql in SCHEMA:
        blank.execute(sql)
    expected, actual = _objects(blank), _objects(conn)
    blank.close()
    report.rules += [f"Database structure: {quoted(name)} is missing, added or changed."
                     for name in sorted(expected.keys() | actual.keys()) if expected.get(name) != actual.get(name)]
    report.rules += [f"Database file: {quoted(r[0])}" for r in conn.execute("PRAGMA integrity_check") if r[0] != "ok"]
    if "table audit_events" not in actual:
        raise InputError("This isn't an audit trail database: it has no audit_events table.")
    report.records = [dict(r) for r in conn.execute("SELECT * FROM audit_events ORDER BY seq")]
    link, seq = FIRST_LINK, 1
    for r in report.records:
        name = f"Record {r['seq']}"
        if r["seq"] != seq:
            report.chain.append(f"{name}: expected record {seq} here. Records are missing or out of order.")
        if r["prev_hash"] != link:
            report.chain.append(f"{name}: doesn't link to the record before it.")
        try:
            if r["entry_hash"] != entry_hash(r):
                report.chain.append(f"{name}: its content doesn't match its own hash.")
            if r["text_sha256"] != sha256(r["text_held"]):
                report.chain.append(f"{name}: the stored text doesn't match its hash.")
            if r["rules_version"] != RULES_VERSION:
                report.unchecked.append(f"{name}: made under {quoted(r['rules_version'])}, but this program only knows {RULES_VERSION}.")
            else:
                report.history.apply(r, json.loads(r["details_json"]))
        except Exception as err:  # a damaged record can fail in any way: report it and go on
            report.rules.append(f"{name}, {quoted(r['event_type'])}: {err if str(err) else type(err).__name__}")
        link, seq = r["entry_hash"], (r["seq"] + 1 if isinstance(r["seq"], int) else seq + 1)
    for table, rows in report.history.tables().items():
        if f"table {table}" in actual:
            _compare(table, rows, conn, report)
    return report

def _compare(table: str, rows: dict, conn: sqlite3.Connection, report: Report) -> None:
    stored: dict[str, dict] = {}
    for r in conn.execute(f"SELECT * FROM {table}"):
        if r["key"] in stored:
            report.rules.append(f"Table {table}: {quoted(r['key'])} is there more than once.")
        stored[r["key"]] = dict(r)
    for key in sorted(rows.keys() | stored.keys(), key=str):
        if key not in stored or key not in rows:
            report.rules.append(f"Table {table}: {quoted(key)} is {'missing' if key in rows else 'there, but not in the history'}.")
            continue
        report.rules += [f"Table {table}: {quoted(key)} has {c} {quoted(stored[key].get(c))}, but the history says {quoted(rows[key][c])}."
                         for c in TABLE_COLUMNS[table] if stored[key].get(c) != rows[key][c]]


def verify(db: Path, saved_hash: Path | None = None) -> Report:
    report = Report(str(db))
    try:
        with reading(db) as conn:
            report = examine(conn, str(db))
        if not report.records:
            report.unchecked.append("The database holds 0 records.")
    except (InputError, sqlite3.Error, OSError) as err:
        report.unchecked.append(f"Couldn't read the database: {err}")
    if saved_hash:
        _check_saved_hash(report, saved_hash)
    return report

def _check_saved_hash(report: Report, path: Path) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        count, value = data["records"], data["latest_hash"]
        if type(count) is not int or count < 1 or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("it needs a record count and a 64-character hash")
    except Exception as err:
        report.saved = f"couldn't use {path}"
        report.unchecked.append(f"Couldn't use the saved hash in {path}: {err if str(err) else type(err).__name__}")
        return
    report.saved = f"{path}, saved at record {count}"
    if not report.records:
        return
    match = next((r for r in report.records if r["seq"] == count), None)
    if not match:
        report.chain.append(f"The saved hash was taken at record {count}, but the database stops at {report.records[-1]['seq']}. Records were cut off.")
    elif match["entry_hash"] != value:
        report.chain.append(f"Record {count} doesn't match the saved hash. The history was rewritten, or this is another database.")
    else:
        report.covered = count

def save_hash(db: Path, out: Path) -> dict:
    """Write the latest hash to a new file. Refused when the record has problems."""
    report = verify(db)
    if report.verdict[0] != PARTIAL:
        raise InputError("The hash wasn't saved, because the record didn't pass its own check. Run verify.")
    latest = {"records": report.records[-1]["seq"], "latest_hash": report.records[-1]["entry_hash"]}
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "x", encoding="utf-8") as f:
        f.write(json.dumps(latest, indent=2) + "\n")
    return latest


def new_folder(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise InputError(f"{folder} isn't empty. Choose a new folder, so nothing is overwritten.")

def _cell(value: object) -> str:
    """Put ' before anything a spreadsheet could run as a formula, also after a ; or a line break inside the text."""
    return re.sub(r"(^|[;\t\r\n])(\s*)(?=[=+\-@\uff1d\uff0b\uff0d\uff20])", r"\1\2'", str(value))

def summary(report: Report) -> str:
    lines = [report.text(), "", "Who was named as approving the current version"]
    for invoice_id, state in report.history.invoices.items():
        inv = state["fields"]
        lines += ["", f"Invoice {quoted(invoice_id)}", f"  status: {state['status']}", f"  approvals recorded: {len(state['approvals'])}"]
        lines += [f"  approval {n}: {quoted(name)} at {quoted(when)}" for n, (name, when) in enumerate(state["approvals"].values(), 1)]
        lines += [f"  {k}: {quoted(inv[k])}" for k in ("supplier", "invoice_number", "amount", "currency", "bank_account", "gl_code")]
        lines += [f"  note: {note}" for note in report.history.notes(invoice_id)]
    return "\n".join(lines) + "\n"

def export(db: Path, folder: Path, saved_hash: Path | None = None) -> Report:
    report = verify(db, saved_hash)
    if not report.records:
        return report
    new_folder(folder)
    with open(folder / "audit_trail.csv", "x", encoding="utf-8", newline="") as f:
        csv.writer(f).writerows([COLUMNS, *([_cell(r[c]) for c in COLUMNS] for r in report.records)])
    with open(folder / "audit_trail.json", "x", encoding="utf-8") as f:
        json.dump({"check": report.text().splitlines(), "records": report.records}, f, indent=2, default=repr)
    with open(folder / "summary.txt", "x", encoding="utf-8") as f:
        f.write(summary(report))
    return report
