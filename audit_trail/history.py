"""Every approval rule, written once.

History.apply() takes the recorded steps in order. The ledger calls it before a step is saved, so a step that
breaks a rule is never saved. `verify` calls it again on the stored steps, so a forged step is reported.
"""
from __future__ import annotations

from decimal import Decimal

from .rules import (AGENT_NAME, NO_CODE, READY, InputError, RuleViolation, clean_amount, clean_currency, clean_invoice,
                    clean_supplier, invoice_as_text, match_key, one_line, person_key, phone_key, quoted, sha256, version_of)

WAITING, SECOND, REJECTED = "waiting for approval", "waiting for a second approval", "rejected"


def require(condition: object, message: str) -> None:
    if not condition:
        raise RuleViolation(message)


class History:
    def __init__(self) -> None:
        self.suppliers: dict[str, dict] = {}
        self.limits: dict[str, dict] = {}
        self.invoices: dict[str, dict] = {}
        self.requests: dict[int, dict] = {}  # asked for, not yet confirmed or declined

    # What the rules say about an invoice right now

    def _same_number(self, inv: dict, rejected: bool) -> list[str]:
        key = (match_key(inv["supplier"]), match_key(inv["invoice_number"]))
        return [i for i, other in self.invoices.items() if i != inv["invoice_id"] and (other["status"] == REJECTED) == rejected
                and (match_key(other["fields"]["supplier"]), match_key(other["fields"]["invoice_number"])) == key]

    def holds(self, invoice_id: str) -> list[str]:
        """Reasons nobody can approve this invoice yet, except a missing expense code."""
        state = self.invoices[invoice_id]
        inv, found = state["fields"], []
        if same := self._same_number(state["fields"], rejected=False):
            found.append(f"Same supplier and invoice number as {', '.join(map(quoted, same))}. Reject the copy first.")
        supplier = self.suppliers.get(match_key(inv["supplier"]))
        if not supplier:
            found.append("The supplier isn't on file. Two people must add it first.")
        elif match_key(supplier["bank_account"]) != match_key(inv["bank_account"]) and not state["phoned"]:
            found.append("The bank account differs from the one on file. Phone the number on file first.")
        return found

    def notes(self, invoice_id: str) -> list[str]:
        """Things an approver should know that don't block an approval."""
        state, found = self.invoices[invoice_id], []
        inv = state["fields"]
        if same := self._same_number(inv, rejected=True):
            found.append(f"Same supplier and invoice number as {', '.join(map(quoted, same))}, which was rejected.")
        if check := state["phoned"]:
            same_account = match_key(check["account_on_file"]) == match_key(inv["bank_account"])
            found.append(f"The bank account {'matched' if same_account else 'differed from'} the one on file at the time, {quoted(check['account_on_file'])}. "
                         f"{quoted(check['by'])} recorded a call to {quoted(check['phone_called'])}.")
        if state["supplier_changed"]:
            found.append("The supplier's details on file were changed after this invoice was marked ready. Look again before you pay.")
        if state["status"] in (WAITING, SECOND) and self.needed(inv) == 2:
            limit = self.limits.get(inv["currency"])
            found.append(f"Two people must approve: above the limit of {limit['amount']} {inv['currency']}." if limit
                         else f"Two people must approve: no limit is set for {inv['currency']}.")
        return found

    def needed(self, inv: dict) -> int:
        limit = self.limits.get(inv["currency"])
        return 1 if limit and Decimal(inv["amount"]) <= Decimal(limit["amount"]) else 2

    def outcome(self, invoice_id: str) -> dict[str, object]:
        """What one more approval would lead to."""
        state = self.invoices[invoice_id]
        count, needed = len(state["approvals"]) + 1, self.needed(state["fields"])
        return {"approvals": count, "needed": needed, "result": READY if count >= needed else SECOND}

    def tables(self) -> dict[str, dict]:
        """The current state, in the shape of the three ordinary tables in the database."""
        return {"suppliers": self.suppliers, "limits": self.limits,
                "invoices": {i: {**s["fields"], "status": s["status"]} for i, s in self.invoices.items()}}

    # One recorded step

    def apply(self, record: dict, details: dict) -> None:
        kind, who, invoice_id = record["event_type"], person_key(one_line(record["actor_id"], "name")), record["invoice_id"]
        step = {"invoice_submitted": self._submitted, "agent_suggested": self._suggested, "invoice_changed": self._changed,
                "bank_phone_check": self._phoned, "approved": self._approved, "rejected": self._rejected}.get(kind)
        agent = kind == "agent_suggested"
        require(record["actor_type"] == ("agent" if agent else "person"), f"{quoted(kind)} was recorded for this kind of actor: {quoted(record['actor_type'])}.")
        require((who == AGENT_NAME) == agent, "The agent can only suggest, and a person can't use its name.")
        if step and kind != "invoice_submitted":
            require(invoice_id in self.invoices, f"Unknown invoice {quoted(invoice_id)}.")
            status = self.invoices[invoice_id]["status"]
            require(status not in (READY, REJECTED), f"{quoted(invoice_id)} is closed ({status}).")
        if step:
            step(record, who, details)
        elif kind in ("supplier_change_requested", "limit_change_requested"):
            self._requested(record, who, details, kind.split("_")[0])
        elif kind in ("supplier_change_confirmed", "limit_change_confirmed"):
            self._confirmed(who, details, kind.split("_")[0])
        elif kind in ("supplier_change_declined", "limit_change_declined"):
            self._open_request(details, kind.split("_")[0])
            one_line(details["reason"], "A reason")
            del self.requests[details["request"]]
        else:
            raise RuleViolation(f"Unknown kind of step {quoted(kind)}.")

    def _submitted(self, record: dict, who: str, details: dict) -> None:
        inv = details["invoice"]
        require(record["invoice_id"] not in self.invoices, f"{quoted(record['invoice_id'])} was already submitted.")
        require(clean_invoice(inv) == inv and not inv["gl_code"], "The stored invoice isn't in the expected form.")
        require(inv["invoice_id"] == record["invoice_id"] and person_key(inv["submitted_by"]) == who, "The invoice names someone else.")
        require(record["text_held"] == invoice_as_text(inv), "The stored text doesn't match the invoice.")
        self.invoices[record["invoice_id"]] = {"fields": inv, "status": WAITING, "writers": {who}, "approvals": {}, "phoned": None,
                                               "supplier_changed": False}

    def _suggested(self, record: dict, who: str, details: dict) -> None:
        state = self.invoices[record["invoice_id"]]
        require(record["text_held"] == invoice_as_text(state["fields"]), "The agent was given a different text.")
        require(isinstance(details["action"], str) and isinstance(details["reasons"], list), "The suggestion has no action or reasons.")
        if not state["fields"]["gl_code"]:  # a code that is already there is only changed by a person
            state["fields"] = {**state["fields"], "gl_code": one_line(details["gl_code"], "gl_code")}

    def _changed(self, record: dict, who: str, details: dict) -> None:
        state, new = self.invoices[record["invoice_id"]], details["invoice"]
        old = state["fields"]
        require(clean_invoice(new) == new, "The stored invoice isn't in the expected form.")
        require(new["invoice_id"] == old["invoice_id"] and new["submitted_by"] == old["submitted_by"], "The invoice ID and submitter can't change.")
        require(new != old, "Nothing was changed.")
        require(details["changes"] == changes_between(old, new), "The listed changes don't match the invoice.")
        one_line(details["reason"], "A reason")
        require(record["text_held"] == invoice_as_text(new), "The stored text doesn't match the invoice.")
        state.update(fields=new, status=WAITING, approvals={}, phoned=None)
        state["writers"].add(who)

    def _phoned(self, record: dict, who: str, details: dict) -> None:
        state = self.invoices[record["invoice_id"]]
        self._same_version(state, record, details)
        require(who not in state["writers"], "Someone who submitted or changed the invoice can't do the phone check.")
        supplier = self.suppliers.get(match_key(state["fields"]["supplier"]))
        require(supplier, "The supplier isn't on file, so there is no number to phone.")
        require(details["bank_account"] == state["fields"]["bank_account"], "The phone check names another bank account.")
        require(details["account_on_file"] == supplier["bank_account"] and details["number_on_file"] == supplier["callback_phone"],
                "The phone check lists other supplier details than the ones on file.")
        require(phone_key(details["phone_called"]) == phone_key(supplier["callback_phone"]),
                "That isn't the phone number on file. Type it as it is on file, with or without the country code.")
        one_line(details["spoke_to"], "The person you spoke to")
        state["phoned"] = {"by": record["actor_id"], "phone_called": details["phone_called"], "account_on_file": details["account_on_file"]}

    def _approved(self, record: dict, who: str, details: dict) -> None:
        invoice_id = record["invoice_id"]
        state = self.invoices[invoice_id]
        self._same_version(state, record, details)
        require(who not in state["writers"], "Someone who submitted or changed the invoice can't approve it.")
        require(who not in state["approvals"], "This person already approved this version.")
        holds = self.holds(invoice_id)
        require(not holds, " ".join(holds))
        require(state["fields"]["gl_code"] not in ("", NO_CODE), "A person must choose an expense code first.")
        outcome = self.outcome(invoice_id)
        require({k: details[k] for k in outcome} == outcome, f"The stored result should be {outcome}.")
        state["approvals"][who] = (record["actor_id"], record["recorded_at"])
        state["status"] = outcome["result"]

    def _rejected(self, record: dict, who: str, details: dict) -> None:
        state = self.invoices[record["invoice_id"]]
        one_line(details["reason"], "A reason")
        require(record["text_held"] == invoice_as_text(state["fields"]), "The stored text doesn't match the invoice.")
        state["status"] = REJECTED

    def _same_version(self, state: dict, record: dict, details: dict) -> None:
        current = version_of(state["fields"])
        require(details["version_shown"] == current and sha256(record["text_held"]) == current,
                "The version given isn't the current one. Look at the invoice again.")

    # Supplier details and approval limits: one person asks, another confirms. Anyone can decline

    def _requested(self, record: dict, who: str, details: dict, kind: str) -> None:
        key, new = clean_reference(kind, details["to"])
        table = self.suppliers if kind == "supplier" else self.limits
        require(new == details["to"], "The stored values aren't in the expected form.")
        require(details["from"] == table.get(key), "The listed old values aren't the ones on file.")
        require(new != details["from"], "Nothing would change.")
        self.requests[record["seq"]] = {"kind": kind, "key": key, "from": details["from"], "to": new, "who": who, "by": record["actor_id"]}

    def _confirmed(self, who: str, details: dict, kind: str) -> None:
        request = self._open_request(details, kind)
        table = self.suppliers if kind == "supplier" else self.limits
        require(who != request["who"], "The person who asked for a change can't confirm it.")
        require(table.get(request["key"]) == request["from"], "The details on file changed after this request. Ask again.")
        table[request["key"]] = request["to"]
        del self.requests[details["request"]]
        if kind == "supplier":  # what people checked is no longer what is on file, so open invoices start again
            for state in self.invoices.values():
                if match_key(state["fields"]["supplier"]) == request["key"]:
                    if state["status"] in (WAITING, SECOND):
                        state.update(status=WAITING, approvals={}, phoned=None)
                    elif state["status"] == READY:
                        state["supplier_changed"] = True

    def _open_request(self, details: dict, kind: str) -> dict:
        request = self.requests.get(details["request"])
        require(request and request["kind"] == kind, f"There is no open {kind} request with number {quoted(details['request'])}.")
        return request


def changes_between(old: dict, new: dict) -> dict[str, dict]:
    return {k: {"from": old[k], "to": new[k]} for k in new if old[k] != new[k]}

def clean_reference(kind: str, raw: dict) -> tuple[str, dict]:
    if kind == "supplier":
        supplier = clean_supplier(raw)
        return match_key(supplier["supplier_name"]), supplier
    if kind == "limit":
        limit = {"currency": clean_currency(raw.get("currency")), "amount": clean_amount(raw.get("amount"))}
        return limit["currency"], limit
    raise InputError(f"Unknown kind of change {kind!r}.")
