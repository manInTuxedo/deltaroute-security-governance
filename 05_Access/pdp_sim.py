"""DeltaRoute - SIMULATED Policy Decision Point (PDP) for the course project.
Evaluates RULE-1..RULE-3 against fictional attributes (PIP data) and runs the access tests.
No real system is used. Run:  python pdp_sim.py  -> prints results and writes access_test_results.csv
"""
import csv, sys, datetime

# ---------- PIP: fictional attribute stores ----------
USERS = {
    "D-014":  {"role": "Driver", "hub": "Cairo", "active": True, "device_active": True, "session_valid": True},
    "D-027":  {"role": "Driver", "hub": "Mansoura", "active": False, "device_active": False, "session_valid": False},  # suspended after lost phone
    "DSP-05": {"role": "Dispatcher", "hub": "Mansoura", "active": True},
    "FIN-02": {"role": "FinanceOfficer", "hub": "Cairo", "active": True},
    "HM-01":  {"role": "CustomerService", "hub": "Mansoura", "active": True},  # was HubManager until 2026-12-10 (role removed)
    "HM-02":  {"role": "HubManager", "hub": "Mansoura", "active": True},
    "CS-03":  {"role": "CustomerService", "hub": "Cairo", "active": True},
}
SHIPMENTS = {
    "SHP-C-10231": {"assigned": "D-014", "hub": "Cairo", "status": "OutForDelivery"},
    "SHP-C-10388": {"assigned": "D-022", "hub": "Cairo", "status": "OutForDelivery"},
    "SHP-C-10190": {"assigned": "D-014", "hub": "Cairo", "status": "Delivered"},
    "SHP-M-20418": {"assigned": "D-027", "hub": "Mansoura", "status": "OutForDelivery"},
}
ADJUSTMENTS = {
    "ADJ-0917": {"creator": "FIN-02", "hub": "Cairo", "amount": 1200},
    "ADJ-0921": {"creator": "FIN-03", "hub": "Mansoura", "amount": 900},
    "ADJ-0925": {"creator": "FIN-03", "hub": "Mansoura", "amount": 7500},
}
CODS = {"COD-C-55102": {"hub": "Cairo"}}

def pdp(user_id, action, obj):
    """Return (decision, reason). Default deny."""
    u = USERS.get(user_id)
    if not u or not u["active"]:
        return "DENY", "account not active"
    if action == "update_status":                          # RULE-1
        s = SHIPMENTS[obj]
        if u["role"] != "Driver": return "DENY", "RULE-1: role is not Driver"
        if not (u.get("device_active") and u.get("session_valid")): return "DENY", "RULE-1: device/session not valid"
        if s["assigned"] != user_id: return "DENY", "RULE-1: shipment not assigned to user"
        if s["hub"] != u["hub"]: return "DENY", "RULE-1: other hub"
        return "ALLOW", "RULE-1 satisfied"
    if action == "approve_adj":                            # RULE-2
        a = ADJUSTMENTS[obj]
        if a["creator"] == user_id: return "DENY", "RULE-2: creator cannot approve (SoD)"
        if u["role"] == "HubManager" and a["hub"] == u["hub"] and a["amount"] <= 5000: return "ALLOW", "RULE-2: Hub Manager, own hub, <= 5,000"
        if u["role"] == "FinanceManager": return "ALLOW", "RULE-2: Finance Manager"
        return "DENY", "RULE-2: role/hub/amount not allowed (current role = %s)" % u["role"]
    if action == "read_pii":                               # RULE-3
        s = SHIPMENTS[obj]
        if u["role"] == "Driver" and s["assigned"] == user_id and s["status"] != "Delivered" and u.get("session_valid"):
            return "ALLOW", "RULE-3: driver, assigned, not delivered"
        if u["role"] in ("Dispatcher", "HubManager") and s["hub"] == u["hub"]:
            return "ALLOW", "RULE-3: own hub"
        return "DENY", "RULE-3: no business need"
    if action == "update_cod_amount":
        if u["role"] in ("FinanceOfficer",) and CODS[obj]["hub"] == u["hub"]:
            return "ALLOW", "Matrix: Finance Officer may create/update COD entries"
        return "DENY", "Matrix: role %s has no update right on COD ledger" % u["role"]
    return "DENY", "default deny"

TESTS = [
 ("T1", "Valid request", "D-014", "update_status", "SHP-C-10231", "ALLOW", "Driver updates own assigned parcel, device active"),
 ("T2", "Unassigned item", "D-014", "update_status", "SHP-C-10388", "DENY", "Parcel belongs to D-022"),
 ("T3", "Inactive account", "D-027", "update_status", "SHP-M-20418", "DENY", "Account suspended after lost phone (incident case)"),
 ("T4", "Forbidden change", "CS-03", "update_cod_amount", "COD-C-55102", "DENY", "Customer Service tries to change a COD amount"),
 ("T5", "Conflict of duties (SoD)", "FIN-02", "approve_adj", "ADJ-0917", "DENY", "Creator tries to approve own adjustment"),
 ("T6", "Approval after permission removal", "HM-01", "approve_adj", "ADJ-0921", "DENY", "Hub Manager role removed 2026-12-10; old session still open"),
 ("T7", "Cross-hub data view", "DSP-05", "read_pii", "SHP-C-10388", "DENY", "Mansoura dispatcher opens Cairo recipient data"),
 ("T8", "PII after delivery", "D-014", "read_pii", "SHP-C-10190", "DENY", "Driver opens address of a delivered parcel"),
 ("T9", "Amount above hub limit", "HM-02", "approve_adj", "ADJ-0925", "DENY", "EGP 7,500 needs the Finance Manager"),
 ("T10", "Valid approval (control)", "HM-02", "approve_adj", "ADJ-0921", "ALLOW", "Different person, own hub, EGP 900"),
]

def main(out="access_test_results.csv"):
    run_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    rows = []
    for tid, case, user, action, obj, expected, note in TESTS:
        actual, reason = pdp(user, action, obj)
        result = "PASS" if actual == expected else "FAIL"
        rows.append([tid, case, user, action, obj, note, expected, actual, reason, result])
        print(f"{tid:4} {case:34} {user:7} {action:18} {obj:12} exp={expected:5} act={actual:5} {result}  ({reason})")
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Test", "Case", "User", "Action", "Object", "Input note", "Expected", "Actual", "PDP reason", "Result"])
        w.writerows(rows)
    print(f"\n{sum(r[-1]=='PASS' for r in rows)}/{len(rows)} PASS  (SIMULATED run {run_at})")
    return rows

if __name__ == "__main__":
    main(*(sys.argv[1:2]))
