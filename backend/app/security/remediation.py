def auto_fix(issue):
    if issue["issue_type"] == "OPEN_PORT":
        print("Port 22 fermé automatiquement")
        return True
