# Suggest a change

Corrections, questions and bug reports are welcome. The most useful report is a record that `verify` accepts and shouldn't, or a way to reach "ready for payment" without the required people.

Open an issue with:

1. What you did, with made-up data
2. What happened
3. What you expected

**Never post real invoices, bank details, phone numbers or audit databases in an issue.**

If you change the code:

- Use only the Python standard library, and keep it offline. It must never send money.
- Put each approval rule in `audit_trail/history.py`, so it runs both when a step is saved and when the record is checked.
- Change `RULES_VERSION` when a rule changes.
- Work out expected test values by hand. Then break your code on purpose and make sure a test fails.
- Run the tests:

```bash
python3 -m unittest discover -s tests
```
