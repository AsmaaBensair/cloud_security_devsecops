def decide_action(scan_result):
    if scan_result["severity"] == "HIGH":
        return {"action": "AUTO_REMEDIATE", "reason": "High risk detected"}
    else:
        return {"action": "MONITOR", "reason": "Low risk"}
