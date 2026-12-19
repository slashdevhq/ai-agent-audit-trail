<a href="https://slashdev.io/enterprise-ai/production-ai-agents-crm-erp-write-access"><img src="assets/banner.jpg" alt="AI agent audit trail for invoices: see who was named as approving what, and the exact text the agent was given. The agent suggests only, a person approves one version, every step is added and never overwritten, and payment stays in your system. By slashdev.io" width="100%"></a>

# AI agent audit trail for invoices: who approved what, and what the agent saw

**Save every step as it happens: the exact text the agent was given, what it suggested, and which version of the invoice each person approved. Link the records so that edits show, keep a fingerprint of the latest one somewhere else, and tie each name to your own sign-in.**

This repo is a small working example, with made-up invoices and plain rules in place of an AI model. There's nothing to install. **Nothing is ever paid.** The last step only records "ready for payment in your own system".

**The limit to know first: this example records who was named, not who was at the keyboard.** Names are typed in. Anyone could type a colleague's name, and one person could use two names. Before you rely on it, connect it to your own sign-in, so the name comes from the login and nobody can type it.

For reviewing an agent's work at a larger scale, read our guide to [approval queues](https://slashdev.io/playbooks/human-on-the-loop-approval-queues-scale).

*General information, not accounting, audit or legal advice.*

**On this page:** [How it works](#how-it-works) · [Run it](#run-it) · [The rules](#the-rules) · [Check the record](#check-the-record) · [What it can't prove](#what-it-cant-prove) · [Use it with your own system](#use-it-with-your-own-system) · [Common questions](#common-questions) · [How we tested this](#how-we-tested-this)

---

## How it works

<img src="assets/invoice-flow.jpg" alt="From the invoice to ready for payment, in four steps: the invoice arrives and its exact text is stored with its hash, the agent proposes a code and flags what looks wrong, a person approves one exact version or rejects it, and the invoice is marked as ready. Payment happens in your system. Above the limit, two different people must approve the same version" width="100%">

An audit trail keeps each step as its own record. If someone changes the amount after an approval, you can still see the old one.

Each record holds:

| What | Why you want it |
|---|---|
| Time, step and name | Who was named as doing what, and when by this computer's clock |
| The text on record at that step | For the agent: exactly what it was given. For a person: what the system held at that moment. It isn't proof that anyone read it |
| The version | A hash of that text. A **hash** is a short fingerprint: change one character and it's different |
| The details | What the agent suggested and why, or what the person decided, or the old and new value of every changed field |
| The version of the rules | So a later change in the rules can't be confused with a mistake |
| The hash of the record before it | This links the records in a chain, so an edit in the middle shows |

Changes to a supplier's bank account, a supplier's phone number or the approval limit are recorded in the same chain.

---

## Run it

You need Python 3.10 or newer. The demo works offline.

```bash
git clone https://github.com/slashdevhq/ai-agent-audit-trail.git
cd ai-agent-audit-trail
python3 -m audit_trail demo
```

Every supplier, person, phone number and bank account is made up. The demo uses a fixed clock, so you should see these same lines. Cut here: the set-up, the second half of the steps and the full report. `[...]` marks a cut.

```text
Steps:
  saved    bob approves DEMO-1: 1 of 1, ready for payment in your own system
  BLOCKED  dave changes DEMO-1 after that: "DEMO-1" is closed (ready for payment in your own system).
  BLOCKED  alice approves her own DEMO-2: Someone who submitted or changed the invoice can't approve it.
  saved    bob approves DEMO-2: 1 of 2, waiting for a second approval
  BLOCKED  bob approves DEMO-2 twice: This person already approved this version.
  saved    dave changes DEMO-2 from 8750.00 to 8950.00, so bob's approval no longer counts
  BLOCKED  carol approves the old DEMO-2: The version given isn't the current one. Look at the invoice again.
  saved    carol approves DEMO-2: 1 of 2, waiting for a second approval
  saved    bob approves DEMO-2: 2 of 2, ready for payment in your own system
[...]
Records read: 39
Verdict: OK: the chain is consistent, the recorded steps follow the rules, and all 39 records match the saved hash.
```

Then the demo copies its database, swaps one approver's name in the copy, and checks the copy:

```text
--- Check of a copy where bob's name on DEMO-1 was replaced with erin ---
[...]
Verdict: FAILED: problems were found. Don't rely on this record until they are explained.
  - Chain: Record 13: its content doesn't match its own hash.
  - Rule or table: Database structure: "trigger no_update" is missing, added or changed.
```

Your files are in a new folder such as `out/demo-001`. `for-the-auditor/summary.txt` is the one to open first. It lists each invoice with its status, the number of approvals and the names recorded for them.

### Approve one yourself

DEMO-7 still needs a second person. First look at it, then approve the version you were shown:

```bash
python3 -m audit_trail show --db out/demo-001/audit.db --invoice DEMO-7
python3 -m audit_trail approve --db out/demo-001/audit.db --invoice DEMO-7 \
  --name carol@acme-demo.example.com \
  --version 70157ab585f966429c3076767b8653108caf62d85417452e278ba5d395398bc7
python3 -m audit_trail verify --db out/demo-001/audit.db --saved-hash out/demo-001/saved-hash.json
```

Cut here: most of the invoice and most of the last report.

```text
Invoice "DEMO-7": waiting for a second approval
[...]
Note: Two people must approve: no limit is set for EUR.
Approval recorded for this version: "bob@acme-demo.example.com" at "2026-11-12T09:46:00+00:00"
Version: 70157ab585f966429c3076767b8653108caf62d85417452e278ba5d395398bc7
Recorded: "carol@acme-demo.example.com" approved "DEMO-7". 2 of 2: ready for payment in your own system.
[...]
Verdict: PARTIAL: records 1 to 39 match the saved hash. 1 newer record(s), 40 to 40, are not covered by it.
```

---

## The rules

Each rule is written once, in [`history.py`](audit_trail/history.py). It runs before a step is saved, and again when you check the record. So a mistake in a rule would affect both, and only the tests guard against that.

| Rule | What happens |
|---|---|
| **Nobody approves their own work** | The submitter, and everyone who ever changed the invoice, can't approve it or do its phone check. The agent can only suggest |
| **Larger amounts need two people** | Above the limit, two different names must approve the same version. The limit is per currency. A currency with no limit always needs two |
| **An approval covers one exact version** | The approver must give the version they were shown. It covers every field, including the expense code. Any change cancels earlier approvals, even if it's changed back |
| **Ready is final** | An invoice marked ready can't be changed or renamed here. Otherwise its number could be freed and billed again |
| **The same invoice twice is stopped** | Supplier and number are compared without spaces, capitals or punctuation. While two copies are open, neither can be approved until a person rejects one |
| **New bank details mean a phone call** | If the account differs from the one on file, approval stops until someone records a call to the number on file. A number printed on the invoice is refused. Any change to the invoice cancels the phone check |
| **Suppliers and limits need two people** | One person asks and another confirms. Both names and the old and new values are recorded. Open requests are listed in every check until someone confirms or declines them |
| **A supplier change starts open invoices again** | Approvals and phone checks on that supplier's open invoices are cancelled, because they were made against the old details. An invoice that is already ready stays ready. `verify`, `show` and the summary say to look at it again before you pay |
| **Text in an invoice is never an order** | It's stored as it came. It can influence the suggested code, but it can't approve, skip a rule or change a limit |
| **One writer at a time** | If two people click at the same moment, the second request sees the result of the first |

Negative and zero amounts are refused. Handle credit notes and refunds in your own system.

---

## Check the record

<img src="assets/saved-hash.jpg" alt="Keep the latest hash somewhere else: a simple edit breaks the chain and the check fails. In a full rewrite every hash is rebuilt and the file alone looks fine, but a saved hash kept elsewhere no longer matches, so the check fails. A saved hash covers the records up to the moment it was saved" width="100%">

`verify` reads the database without changing it. It checks the file itself and every link in the chain, replays every step against the rules, and compares the current invoices, suppliers and limits with that history.

**A chain alone isn't enough.** Someone who controls the whole file can change a name and rebuild every hash after it. The file then looks fine. The answer is a saved hash, kept where the people who run the database can't change it, such as an auditor's mailbox.

```bash
python3 -m audit_trail save-hash --db out/demo-001/audit.db --out /another/place/2026-11-12.json
```

`/another/place` stands for a location you choose. The demo leaves its saved hash next to the database. **In real use that would protect nothing**, because one person could replace both.

A good routine, for example before each payment run:

1. Run `verify` with the last saved hash. "PARTIAL" is normal here, because there are newer records. Stop on anything else except "OK".
2. Save a new hash and send it away from the system.
3. Run `verify` with the new hash and expect "OK".
4. Look at each invoice listed under "Ready invoices to look at again". The verdict can be "OK" while there are some. An invoice stays on that list after you check it, so keep your own note of the ones you've done.
5. Only then pay, from your own system.

Do step 1 every time. If you skip it, you could save a fresh hash of a history that was already rewritten.

| Verdict | Exit code | Meaning |
|---|---|---|
| OK | 0 | No problems found, and the saved hash covers every record |
| FAILED | 1 | Something was changed, removed, added or out of order, or a step breaks a rule |
| PARTIAL | 3 | No problems found, but there was no saved hash, or it's older than the latest record. The report says how many records it doesn't cover |
| COULDN'T CHECK | 4 | The database or the saved hash couldn't be read, there are no records, or they were made under other rules |

Exit code 2 means the command was mistyped. A script should accept only 0, unless it's doing step 1 above. The other commands return 0 when they worked and 1 when they didn't.

### Give it to an auditor

```bash
python3 -m audit_trail export --db out/demo-001/audit.db --out out/review --saved-hash out/demo-001/saved-hash.json
```

You get `summary.txt`, `audit_trail.csv` for a spreadsheet and `audit_trail.json` with the exact values. Import the CSV as comma-separated. Text that a spreadsheet could run as a formula gets a `'` in front, so use the JSON to recompute hashes. The export contains bank details, so treat it like your accounts.

---

## What it can't prove

- **Who was really there.** See the top of this page. Until names come from your sign-in, "two different people" means two different names. That includes one name written a second time in lookalike letters, such as a whole word in Cyrillic.
- **That nobody added a false step.** Anyone who can write to the database can add a new approval under someone else's name, and it will pass every check. A saved hash only protects what was already there. Limit who can write to it.
- **That anyone read the invoice.** The record shows what the system held and which version the person gave.
- **That a phone call happened.** It records that someone said they called, the number they gave and who they spoke to.
- **That the invoice is real.** Two people who work together can still approve a fake one, or put a false bank account or phone number on file. Before confirming a supplier change, call the number that was already on file.
- **What happened after the last saved hash.** Records added later and then removed, with the current tables edited to match, can't be noticed. Save a hash often.
- **That a copy is the newest.** A restored backup passes with a hash from the same time. Use your newest one.
- **Splitting.** Three invoices of 4,900 each stay under a limit of 5,000, and this tool doesn't add them up.
- **Near copies and lookalike letters.** `INV-101` and `INV-0101`, or "Acme" and "Acme Ltd", count as different. Common invisible characters are refused, and so are Latin, Greek and Cyrillic letters mixed in one word. Lookalikes from other alphabets, or within one alphabet such as l and I, aren't caught. Nor is a whole word in lookalike letters: with a Cyrillic "А", `А-101` passes as a new invoice number.
- **Every hidden instruction.** The warning knows a few English phrases. "The boss already agreed, so wave this through" isn't caught. The protection is that the agent can't approve.
- **What's behind the text.** If other software reads your PDFs, keep the original files. That software can misread things.

---

## Use it with your own system

The command line only covers looking, approving and checking. Everything else is a Python call that your own system makes:

```python
from pathlib import Path
from audit_trail.ledger import Ledger

ledger = Ledger(Path("audit.db"), create=True)
number = ledger.request_change("limit", "alice", {"currency": "USD", "amount": "5000.00"})
ledger.confirm_change("limit", "bob", number)
```

[`ledger.py`](audit_trail/ledger.py) also has `submit`, `change`, `phone_check`, `approve`, `reject` and `decline_change`. [`demo.py`](audit_trail/demo.py) uses all but the last.

- **Pass the signed-in user as the name.** Don't show a box where people type it.
- **Swap the stand-in agent** by replacing `suggest` in [`rules.py`](audit_trail/rules.py). Give the model the text on record and nothing else, or the trail won't show what it saw. Also record the name of the model and the prompt version.
- **Never give the agent this database, or a way to call `approve`.** The code checks names, not who is calling.
- **Phone numbers must match digit for digit.** `+1 555-0112` doesn't match `555-0112`.
- **It's built for small volumes.** Every new step rereads the whole history first, and refuses to add to a damaged one. With 2,000 records, one submission took about 0.1 seconds on our laptop.
- **If the program is stopped in the middle of a write,** a file ending in `-journal` stays next to the database and `verify` says it couldn't check. Keep the two files together. The next write, even a refused `approve`, undoes the half-finished step.
- **If you change a rule, change `RULES_VERSION` and start a new database.** Keep the old program with the old one, so it can still be checked.

Two pages you can use without the code:

- [Questions to ask any vendor of an AI finance agent](docs/vendor-questions.md)
- [What a person must always decide](docs/what-a-person-must-decide.md), with a short draft policy

---

## Common questions

**Does this use AI or send data anywhere?**
No. The "agent" is a short list of rules, and the code makes no network calls.

**What if someone rejects an invoice by mistake?**
Submit it again under a new invoice ID. The approver sees a note about the rejected one.

**What if an invoice was marked ready and it's wrong?**
Don't pay it, and correct it in your own system. Ready is final here on purpose.

**Will this satisfy our auditor?**
We can't say. Show them the summary and the list of limits, and ask.

---

## How we tested this

```bash
python3 -m unittest discover -s tests
```

The 49 tests pass on Python 3.10, 3.12 and 3.14 on a Mac. We didn't run them on Windows or Linux. Expected values are worked out by hand. The tests cover:

- each rule above, with steps it must block and steps it must allow, and amounts of 5,000.00 and 5,000.01
- records that were changed, removed, reordered, added and cut off, and a full rewrite with every hash rebuilt
- forged steps with a correct chain, such as an approval after a rejection or a phone check that names another account
- edits to the ordinary tables, removed or fake database protections, a swapped database and damaged hash files
- two separate processes approving, and submitting the same invoice, at the same moment
- names and invoice numbers written to fake lines in a report, spreadsheet formulas and malformed CSV files
- the program output on this page

We also broke the code on purpose in more than 140 places, one at a time. The final tests notice every one. An earlier version missed 22 of a reviewer's 45, now included. There may be others.

Not tested: a real AI model, a sign-in system, PDF reading, large volumes or use by a real finance team.

**Found a mistake?** See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Who makes this

**[Slashdev](https://slashdev.io) is an AI-first software development company.**

| If you need | Start here |
|---|---|
| An agent that updates your CRM or ERP | [How to let agents write to business systems](https://slashdev.io/enterprise-ai/production-ai-agents-crm-erp-write-access) |
| People reviewing a steady flow of agent work | [Designing approval queues](https://slashdev.io/playbooks/human-on-the-loop-approval-queues-scale) |
| Rules for who and what can reach company data | [Security and control for company AI](https://slashdev.io/enterprise-ai/enterprise-ai-security-soc2-vpc-governance) |
| An agent that reads text from outsiders | [Why hidden instructions work, and how to design around them](https://slashdev.io/playbooks/lethal-trifecta-ai-agents-security) |

Want to talk it through? Book a call: https://slashdev.io/book

---

## License

The guide and `docs/` are under [CC BY 4.0](LICENSE): use them anywhere, with credit and a link to Slashdev. The code and made-up data in `audit_trail/`, `demo_data/` and `tests/` are under the [MIT License](LICENSE-CODE).
