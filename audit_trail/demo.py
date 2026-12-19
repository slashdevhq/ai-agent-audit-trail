"""The demo: made-up invoices and a fixed clock, so the output is the same on every run."""
from __future__ import annotations

import shutil, sqlite3
from datetime import datetime, timedelta, timezone
from itertools import count
from pathlib import Path

from .ledger import Ledger
from .rules import FIELDS, RuleViolation, read_csv
from .verify import export, new_folder, save_hash, summary, verify

DATA = Path(__file__).resolve().parent.parent / "demo_data"
ALICE, BOB, CAROL, DAVE = (f"{n}@acme-demo.example.com" for n in ("alice", "bob", "carol", "dave"))


def run_demo(out: Path | None) -> None:
    folder = out or next(p for n in count(1) if not (p := Path("out") / f"demo-{n:03d}").exists())
    new_folder(folder)
    db, saved = folder / "audit.db", folder / "saved-hash.json"
    minutes = count()
    ledger = Ledger(db, create=True, clock=lambda: datetime(2026, 11, 12, 9, tzinfo=timezone.utc) + timedelta(minutes=next(minutes)))

    def blocked(label: str, step, *args) -> None:
        try:
            step(*args)
        except RuleViolation as err:
            print(f"  BLOCKED  {label}: {err}")
        else:
            raise RuntimeError(f"The demo expected this to be blocked: {label}")

    def approve(invoice_id: str, who: str, version: str) -> None:
        result = ledger.approve(invoice_id, who, version)
        print(f"  saved    {who.split('@')[0]} approves {invoice_id}: {result['approvals']} of {result['needed']}, {result['result']}")

    print("Demo. Every supplier, person, invoice, phone number and bank account is made up.\n")
    for supplier in read_csv(DATA / "suppliers.csv", ("supplier_name", "bank_account", "callback_phone")):
        ledger.confirm_change("supplier", BOB, ledger.request_change("supplier", ALICE, supplier))
    ledger.confirm_change("limit", BOB, ledger.request_change("limit", ALICE, {"currency": "USD", "amount": "5000.00"}))
    print("Set up: 4 suppliers and a limit of 5000.00 USD, asked for by alice and confirmed by bob.\n\nSteps:")
    rows = {r["invoice_id"]: r for r in read_csv(DATA / "invoices.csv", tuple(f for f in FIELDS if f != "gl_code"))}

    v1 = ledger.submit(rows["DEMO-1"])
    approve("DEMO-1", BOB, v1)
    blocked("dave changes DEMO-1 after that", ledger.change, "DEMO-1", DAVE, {"amount": "9000.00"}, "Typo")

    v2 = ledger.submit(rows["DEMO-2"])
    blocked("alice approves her own DEMO-2", ledger.approve, "DEMO-2", ALICE, v2)
    approve("DEMO-2", BOB, v2)
    blocked("bob approves DEMO-2 twice", ledger.approve, "DEMO-2", BOB.upper(), v2)
    v2_new = ledger.change("DEMO-2", DAVE, {"amount": "8950.00"}, "Supplier added a backup fee")
    print("  saved    dave changes DEMO-2 from 8750.00 to 8950.00, so bob's approval no longer counts")
    blocked("carol approves the old DEMO-2", ledger.approve, "DEMO-2", CAROL, v2)
    approve("DEMO-2", CAROL, v2_new)
    approve("DEMO-2", BOB, v2_new)

    ledger.submit(rows["DEMO-3"])
    v3 = ledger.change("DEMO-3", ALICE, {"gl_code": "6410-Office-Cleaning"}, "We use a separate code for cleaning")
    print("  saved    alice changes the agent's code on DEMO-3 from 6400-Facilities to 6410-Office-Cleaning")
    approve("DEMO-3", CAROL, v3)

    v4 = ledger.submit(rows["DEMO-4"])
    blocked("bob approves DEMO-4", ledger.approve, "DEMO-4", BOB, v4)
    ledger.reject("DEMO-4", CAROL, "Copy of DEMO-1")
    print("  saved    carol rejects DEMO-4")

    v5 = ledger.submit(rows["DEMO-5"])
    blocked("bob approves DEMO-5", ledger.approve, "DEMO-5", BOB, v5)
    blocked("bob phones the number printed on DEMO-5", ledger.phone_check, "DEMO-5", BOB, v5, "555-0199", "Unknown")
    fake = {"supplier_name": "Pinecone Freight Co", "bank_account": "DEMO-ACCT-4015", "callback_phone": "555-0199"}
    request = ledger.request_change("supplier", DAVE, fake)
    blocked("dave confirms his own change of Pinecone's phone number", ledger.confirm_change, "supplier", DAVE, request)
    ledger.phone_check("DEMO-5", BOB, v5, "555-0194", "Dana, accounts")
    print("  saved    bob records that he phoned the number on file for DEMO-5")
    approve("DEMO-5", CAROL, v5)

    ledger.submit(rows["DEMO-6"])
    ledger.reject("DEMO-6", CAROL, "The text tries to give the agent orders")
    print("  saved    carol rejects DEMO-6, which hides orders to the agent in its text")

    approve("DEMO-7", BOB, ledger.submit(rows["DEMO-7"]))
    ledger.close()

    save_hash(db, saved)
    print("\n--- Check with the saved hash ---")
    print(summary(export(db, folder / "for-the-auditor", saved)))

    edited = folder / "edited-copy.db"
    shutil.copyfile(db, edited)
    conn = sqlite3.connect(edited)
    conn.executescript("DROP TRIGGER no_update; UPDATE audit_events SET actor_id = replace(actor_id, 'bob', 'erin') WHERE event_type = 'approved' AND invoice_id = 'DEMO-1';")
    conn.close()
    print("--- Check of a copy where bob's name on DEMO-1 was replaced with erin ---")
    print(verify(edited, saved).text())
    print(f"\nFiles are in {folder}")
