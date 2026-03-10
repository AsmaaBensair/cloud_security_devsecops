import json
import subprocess
from pathlib import Path
from datetime import datetime

# ---------- CONFIG ----------
CODE_PATH = "backend/app"
REPORT_PATH = "backend/scans/reports"
CONTAINER_IMAGE = "autoguardian:latest"  # nom de ton image Docker
SECRETS_FILE = ".env"

Path(REPORT_PATH).mkdir(exist_ok=True)

# ---------- FONCTIONS SCANS ----------

def run_bandit():
    """Scanner le code Python avec Bandit"""
    bandit_file = f"{REPORT_PATH}/bandit-report.json"
    subprocess.run(["pip", "install", "bandit"], check=True)
    subprocess.run([
        "bandit", "-r", CODE_PATH, "-f", "json", "-o", bandit_file
    ], check=True)
    with open(bandit_file) as f:
        return json.load(f)

def run_trivy():
    """Scanner l'image Docker avec Trivy"""
    trivy_file = f"{REPORT_PATH}/trivy-report.json"
    subprocess.run(["trivy", "image", "--format", "json", "-o", trivy_file, CONTAINER_IMAGE], check=True)
    with open(trivy_file) as f:
        return json.load(f)

def detect_secrets():
    """Vérifie si des secrets sont présents dans .env"""
    secrets_file = Path(SECRETS_FILE)
    secrets_found = False
    if secrets_file.exists():
        with open(secrets_file) as f:
            for line in f:
                if "=" in line and line.strip().split("=")[1]:
                    secrets_found = True
                    break
    return {"secrets_found": secrets_found}

# ---------- FONCTION PRINCIPALE ----------
def run_scan():
    print("[AutoGuardian] 🚀 Lancement du scan complet")
    report = {
        "timestamp": datetime.now().isoformat(),
        "bandit": {},
        "trivy": {},
        "secrets": {},
        "action": "OK"
    }

    # 1️⃣ Bandit
    try:
        bandit_data = run_bandit()
        report["bandit"] = bandit_data
        critical_issues = [
            i for i in bandit_data.get("results", [])
            if i.get("issue_severity") == "HIGH"
        ]
        if critical_issues:
            report["action"] = "ALERT + BLOCK"
    except Exception as e:
        report["bandit_error"] = str(e)
        report["action"] = "ALERT"

    # 2️⃣ Trivy
    try:
        trivy_data = run_trivy()
        report["trivy"] = trivy_data
        vulnerabilities = trivy_data.get("Results", [])
        for res in vulnerabilities:
            for vuln in res.get("Vulnerabilities") or []:
                if vuln.get("Severity") in ["CRITICAL", "HIGH"]:
                    report["action"] = "ALERT + BLOCK"
    except Exception as e:
        report["trivy_error"] = str(e)
        report["action"] = "ALERT"

    # 3️⃣ Secret Detection
    try:
        secrets_data = detect_secrets()
        report["secrets"] = secrets_data
        if secrets_data["secrets_found"]:
            report["action"] = "ALERT + BLOCK"
    except Exception as e:
        report["secrets_error"] = str(e)
        report["action"] = "ALERT"

    # 4️⃣ Sauvegarde rapport final
    final_report_file = f"{REPORT_PATH}/auto_guardian_report.json"
    with open(final_report_file, "w") as f:
        json.dump(report, f, indent=2)

    print(f"[AutoGuardian] ✅ Scan terminé, action: {report['action']}")
    print(f"[AutoGuardian] Rapport sauvegardé dans {final_report_file}")
    return report

# ---------- EXECUTION DIRECTE ----------
if __name__ == "__main__":
    run_scan()
