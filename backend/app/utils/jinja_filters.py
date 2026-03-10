# backend/app/utils/jinja_filters.py
from datetime import datetime
import json

def time_ago(value):
    if value is None:
        return ""

    now = datetime.utcnow()
    diff = now - value
    seconds = diff.total_seconds()

    if seconds < 60:
        return "just now"
    elif seconds < 3600:
        return f"{int(seconds // 60)} minutes ago"
    elif seconds < 86400:
        return f"{int(seconds // 3600)} hours ago"
    else:
        return f"{int(seconds // 86400)} days ago"


def fromjson(value):
    """Convert JSON string from DB to dict safely"""
    try:
        return json.loads(value) if value else {}
    except Exception:
        return {}

