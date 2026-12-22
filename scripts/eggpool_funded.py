"""Loopback-only prepaid accounting witnesses for qualify-eggpool-edge.py."""
import contextlib
import http.client
import json
import sqlite3
from http.cookies import SimpleCookie
from urllib.parse import urlencode

SEED = 1_000_000
EXPECTED_DEBIT = 3


def _query(path, sql, params=()):
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        return db.execute(sql, params).fetchall()


def configure(path):
    with path.open("a") as stream:
        stream.write("\n[billing]\nallowance_accounting = true\n"
                     "[dashboard]\nenabled = true\npublic = false\n"
                     "store_request_content = false\n")


def _post(port, path, values, cookies=None):
    origin = f"http://127.0.0.1:{port}"
    headers = {"Content-Type": "application/x-www-form-urlencoded",
               "Origin": origin, "Referer": origin + path}
    if cookies is not None:
        headers["Cookie"] = cookies
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    try:
        connection.request("POST", path, urlencode(values), headers)
        with connection.getresponse() as response:
            assert response.status == 303, f"funding fixture {path}: HTTP {response.status}"
            if path == "/login":
                jar = SimpleCookie()
                for header, value in response.getheaders():
                    if header.lower() == "set-cookie":
                        jar.load(value)
                assert {"eggpool_session", "eggpool_csrf"} <= jar.keys(), "missing login cookies"
                return (jar["eggpool_csrf"].value,
                        "; ".join(f"{name}={jar[name].value}" for name in ("eggpool_session", "eggpool_csrf")))
    finally:
        connection.close()


class Accounting:
    def __init__(self, db, port, password, model):
        self.db = db
        [(self.account,)] = _query(db, "SELECT id FROM users WHERE username='paced-fixture'")
        self.port = port
        self.csrf, self.cookies = _post(port, "/login", {"username": "paced-fixture", "password": password})
        _post(port, "/admin/billing/tariff",
              {"csrf": self.csrf, "provider_id": "fixture", "model_id": model,
               "input_price": SEED, "output_price": SEED,
               "cache_read_price": 0, "cache_write_price": 0}, self.cookies)
        assert self.balance() == 0
        self.balance_expected = SEED

    def credit(self):
        _post(self.port, "/admin/billing/adjustment",
              {"csrf": self.csrf, "account_id": self.account, "bucket": "prepaid",
               "amount_dollars": 1, "reason": "Local synthetic qualification"}, self.cookies)
        assert self.balance() == SEED, "adjustment must post exactly one synthetic dollar"

    def balance(self):
        [(amount,)] = _query(self.db, "SELECT coalesce(sum(amount_microdollars), 0) "
                             "FROM billing_ledger_postings WHERE account_id=? AND bucket='prepaid'",
                             (self.account,))
        return amount

    def max_id(self):
        return _query(self.db, "SELECT coalesce(max(id), 0) FROM requests")[0][0]

    def refused(self, connection, path, model, headers):
        before = self.max_id()
        connection.request("POST", path, json.dumps({
            "model": model, "input": "paced-fixture-funded-refused", "stream": True,
            "max_output_tokens": 16,
        }), headers=headers)
        with connection.getresponse() as response:
            assert response.status == 402, f"zero balance: HTTP {response.status}"
            data = json.loads(response.read(65536))
            assert data.get("error", {}).get("code") == "insufficient_balance", "wrong refusal"
        assert self.max_id() == before, "unfunded request inserted a request row"
        assert self.balance() == 0

    def in_flight(self, before):
        rows = _query(self.db, "SELECT s.request_id, s.plan_microdollars, s.prepaid_microdollars, s.state "
                      "FROM billing_reservation_splits s JOIN requests r ON r.id=s.request_id "
                      "WHERE r.id>? AND r.user_id=?", (before, self.account))
        if not rows:
            return False
        [(request_id, plan, prepaid, state)] = rows
        assert plan == 0 and prepaid > 0 and state == "active", "no positive active prepaid hold"
        return request_id

    def finalized(self, request_id, mode):
        [(state, shortfall)] = _query(self.db, "SELECT state, shortfall_microdollars "
                                      "FROM billing_reservation_splits WHERE request_id=?", (request_id,))
        postings = _query(self.db, "SELECT bucket, amount_microdollars FROM billing_ledger_postings "
                          "WHERE account_id=? AND kind='usage' AND source_kind='request' AND source_id=?",
                          (self.account, str(request_id)))
        expected_state = "settled" if mode == "normal" else "released"
        expected_postings = [("prepaid", -EXPECTED_DEBIT)] if mode == "normal" else []
        assert state == expected_state and shortfall == 0, (mode, state, shortfall)
        assert postings == expected_postings, (mode, postings)
        if mode == "normal":
            self.balance_expected -= EXPECTED_DEBIT
        assert self.balance() == self.balance_expected, f"{mode}: prepaid balance mismatch"
        return {"billing_split": state, "debited_microdollars": -sum(amount for _, amount in postings),
                "balance_microdollars": self.balance_expected}
