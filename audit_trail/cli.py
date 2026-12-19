"""The command line: demo, show, approve, verify, export and save-hash."""
from __future__ import annotations

import argparse, json, sqlite3, sys
from pathlib import Path

from .demo import run_demo
from .history import SECOND, WAITING
from .ledger import Ledger
from .rules import ONE_LINE_FIELDS, InputError, RuleViolation, quoted, report_line, safe, version_of
from .verify import examine, export, reading, save_hash, verify


def show(db: Path, invoice_id: str) -> str:
    """What an approver needs to see, read from the history and not from the ordinary tables."""
    with reading(db) as conn:
        report = examine(conn, str(db))
    if report.chain or report.rules or report.unchecked:
        raise InputError("The stored record has problems, so it isn't shown for approval. Run verify.")
    history = report.history
    if invoice_id not in history.invoices:
        raise InputError(f"Unknown invoice {quoted(invoice_id)}.")
    state = history.invoices[invoice_id]
    lines = [f"Invoice {quoted(invoice_id)}: {state['status']}"] + [f"  {k}: {quoted(state['fields'][k])}" for k in ONE_LINE_FIELDS]
    lines.append("  invoice_text, cut into pieces of 70 characters:")
    for line in map(safe, state["fields"]["invoice_text"].split("\n")):  # short pieces, so a padded line can't wrap into a fake one
        lines += [f"  | {line[i:i + 70]}" for i in range(0, max(len(line), 1), 70)]
    advice = [json.loads(r["details_json"]) for r in report.records if r["invoice_id"] == invoice_id and r["event_type"] == "agent_suggested"]
    lines += [f"Agent suggested: {quoted(advice[-1]['gl_code'])}, {quoted(advice[-1]['action'])}"] if advice else ["Agent suggested: nothing recorded"]
    lines += [f"  - {quoted(reason)}" for reason in advice[-1]["reasons"]] if advice else []
    lines += [f"Stops an approval: {h}" for h in history.holds(invoice_id) if state["status"] in (WAITING, SECOND)] + [f"Note: {n}" for n in history.notes(invoice_id)]
    lines += [f"Approval recorded for this version: {quoted(name)} at {quoted(when)}" for name, when in state["approvals"].values()]
    lines.append(f"Version: {version_of(state['fields'])}")
    return "\n".join(safe(line) for line in lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m audit_trail", description="An audit trail for invoices an AI agent helps to handle.")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="run the made-up example")
    demo.add_argument("--out", type=Path, help="a new or empty folder")
    for name, text in (("show", "print an invoice and its version"), ("approve", "record an approval of one exact version"),
                       ("verify", "check a database without changing it"), ("export", "check it and write files for an auditor"),
                       ("save-hash", "write the latest hash to a new file")):
        command = commands.add_parser(name, help=text)
        command.add_argument("--db", type=Path, required=True)
        if name in ("show", "approve"):
            command.add_argument("--invoice", required=True)
        if name == "approve":
            command.add_argument("--name", required=True, help="who approves. This is typed in, not proven")
            command.add_argument("--version", required=True, help="the version printed by show")
            command.add_argument("--note", default="")
        if name in ("export", "save-hash"):
            command.add_argument("--out", type=Path, required=True)
        if name in ("verify", "export"):
            command.add_argument("--saved-hash", type=Path, help="a hash file you kept somewhere else")
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            run_demo(args.out)
        elif args.command == "show":
            print(show(args.db, args.invoice))
        elif args.command == "approve":
            ledger = Ledger(args.db)
            try:
                result = ledger.approve(args.invoice, args.name, args.version, args.note)
            finally:
                ledger.close()
            print(safe(f"Recorded: {quoted(args.name)} approved {quoted(args.invoice)}. {result['approvals']} of {result['needed']}: {result['result']}."))
        elif args.command == "verify":
            report = verify(args.db, args.saved_hash)
            print(report.text())
            return report.verdict[0]
        elif args.command == "export":
            report = export(args.db, args.out, args.saved_hash)
            print(report.text())
            print(f"Files written to {args.out}" if report.records else "No files were written.")
            return report.verdict[0]
        else:
            latest = save_hash(args.db, args.out)
            print(f"Saved the hash of record {latest['records']} to {args.out}. Keep it where the people who run this database can't change it.")
        return 0
    except (InputError, RuleViolation, sqlite3.Error, OSError) as err:
        print(f"Not done: {report_line(err)}", file=sys.stderr)
        return 1
