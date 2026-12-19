"""Write to the audit trail. Each step is one database transaction: all of it is saved, or none of it."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

from .history import changes_between, clean_reference
from .rules import (AGENT_NAME, RULES_VERSION, InputError, RuleViolation, clean_invoice, invoice_as_text, match_key, one_line, quoted, sha256,
                    suggest, to_json, version_of)
from .verify import COLUMNS, FIRST_LINK, SCHEMA, TABLE_COLUMNS, Report, entry_hash, examine


class Ledger:
    """Names are whatever the caller passes in. Pass the signed-in user from your own system, never a typed name."""

    def __init__(self, path: Path, create: bool = False, wait_seconds: float = 10,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        if path.exists() == create:
            raise InputError(f"{path} already exists." if create else f"There is no database at {path}.")
        self.path, self.clock = path, clock
        self.conn = sqlite3.connect(str(path), timeout=wait_seconds, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        if create:
            with self._transaction():
                for sql in SCHEMA:
                    self.conn.execute(sql)

    def close(self) -> None:
        self.conn.close()

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        self.conn.execute("BEGIN IMMEDIATE")  # only one writer at a time, across all processes
        try:
            yield
            self.conn.execute("COMMIT")
        except BaseException:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise

    @contextmanager
    def _step(self) -> Iterator[Report]:
        """Check the whole stored record first. Nothing is added to a record that has problems."""
        with self._transaction():
            report = examine(self.conn, str(self.path))
            if problems := report.chain + report.rules + report.unchecked:
                raise RuleViolation(f"The stored record has {len(problems)} problem(s), so nothing was added. Run verify. First: {problems[0]}")
            yield report

    def _add(self, report: Report, kind: str, actor: str, details: dict, invoice_id: str = "", text: str = "", actor_type: str = "person") -> int:
        last = report.records[-1] if report.records else {"seq": 0, "entry_hash": FIRST_LINK}
        record = {"seq": last["seq"] + 1, "recorded_at": self.clock().isoformat(timespec="seconds"), "invoice_id": invoice_id,
                  "event_type": kind, "actor_type": actor_type, "actor_id": one_line(actor, "name"), "rules_version": RULES_VERSION,
                  "text_held": text, "text_sha256": sha256(text), "details_json": to_json(details), "prev_hash": last["entry_hash"]}
        record["entry_hash"] = entry_hash(record)
        report.history.apply(record, details)  # raises if a rule blocks the step
        self.conn.execute(f"INSERT INTO audit_events VALUES ({','.join('?' * len(COLUMNS))})", [record[c] for c in COLUMNS])
        report.records.append(record)
        for table, rows in report.history.tables().items():
            columns = TABLE_COLUMNS[table]
            self.conn.executemany(f"INSERT OR REPLACE INTO {table} VALUES ({','.join('?' * (len(columns) + 1))})",
                                  [[key, *(row[c] for c in columns)] for key, row in rows.items()])
        return record["seq"]

    @staticmethod
    def _invoice(report: Report, invoice_id: str) -> dict:
        if invoice_id not in report.history.invoices:
            raise InputError(f"Unknown invoice {quoted(invoice_id)}.")
        return report.history.invoices[invoice_id]["fields"]

    def _ask_agent(self, report: Report, invoice_id: str) -> str:
        inv = self._invoice(report, invoice_id)
        advice = suggest(inv, report.history.holds(invoice_id), report.history.notes(invoice_id))
        self._add(report, "agent_suggested", AGENT_NAME, advice, invoice_id, invoice_as_text(inv), "agent")
        return version_of(self._invoice(report, invoice_id))

    def submit(self, raw: dict) -> str:
        """Record the invoice, then what the agent was given and what it suggested. Returns the version to approve."""
        inv = clean_invoice({**raw, "gl_code": ""})
        with self._step() as report:
            self._add(report, "invoice_submitted", inv["submitted_by"], {"invoice": inv}, inv["invoice_id"], invoice_as_text(inv))
            return self._ask_agent(report, inv["invoice_id"])

    def change(self, invoice_id: str, who: str, updates: dict, reason: str) -> str:
        """Change any field, the expense code included. Earlier approvals and phone checks stop counting."""
        with self._step() as report:
            old = self._invoice(report, invoice_id)
            if unknown := sorted(updates.keys() - old.keys()):
                raise InputError(f"Unknown field(s): {', '.join(unknown)}.")
            new = clean_invoice({**old, **updates})
            details = {"invoice": new, "changes": changes_between(old, new), "reason": reason}
            self._add(report, "invoice_changed", who, details, invoice_id, invoice_as_text(new))
            return self._ask_agent(report, invoice_id)

    def phone_check(self, invoice_id: str, who: str, version: str, phone_called: str, spoke_to: str) -> None:
        with self._step() as report:
            inv = self._invoice(report, invoice_id)
            on_file = report.history.suppliers.get(match_key(inv["supplier"]), {})
            details = {"version_shown": version, "bank_account": inv["bank_account"], "phone_called": phone_called, "spoke_to": spoke_to,
                       "account_on_file": on_file.get("bank_account"), "number_on_file": on_file.get("callback_phone")}
            self._add(report, "bank_phone_check", who, details, invoice_id, invoice_as_text(inv))

    def approve(self, invoice_id: str, who: str, version: str, note: str = "") -> dict:
        with self._step() as report:
            inv = self._invoice(report, invoice_id)
            outcome = report.history.outcome(invoice_id)
            self._add(report, "approved", who, {"version_shown": version, "note": note, **outcome}, invoice_id, invoice_as_text(inv))
            return outcome

    def reject(self, invoice_id: str, who: str, reason: str) -> None:
        with self._step() as report:
            self._add(report, "rejected", who, {"reason": reason}, invoice_id, invoice_as_text(self._invoice(report, invoice_id)))

    def request_change(self, kind: str, who: str, values: dict) -> int:
        """Ask to add or change a 'supplier' or a 'limit'. Nothing changes until someone else confirms."""
        key, new = clean_reference(kind, values)
        with self._step() as report:
            old = (report.history.suppliers if kind == "supplier" else report.history.limits).get(key)
            return self._add(report, f"{kind}_change_requested", who, {"from": old, "to": new})

    def confirm_change(self, kind: str, who: str, request: int) -> None:
        with self._step() as report:
            self._add(report, f"{kind}_change_confirmed", who, {"request": request})

    def decline_change(self, kind: str, who: str, request: int, reason: str) -> None:
        """Close an open request. The person who asked can do this too, to take it back."""
        with self._step() as report:
            self._add(report, f"{kind}_change_declined", who, {"request": request, "reason": reason})
