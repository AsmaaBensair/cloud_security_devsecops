from datetime import datetime

def get_support_stats():
    return {
        "response_time": "15 min",
        "resolution_rate": 99
    }

def get_documentation():
    return {
        "getting_started": [
            {
                "title": "Account Setup",
                "description": "How to set up your account",
                "icon": "user-plus",
                "link": "#"
            },
            {
                "title": "Connect Cloud",
                "description": "Connect AWS / Azure / GCP",
                "icon": "cloud",
                "link": "#"
            }
        ],
        "api": [
            {
                "title": "Authentication API",
                "description": "JWT & API keys",
                "icon": "key",
                "link": "#"
            }
        ]
    }

def get_system_status():
    return [
        {
            "name": "API Service",
            "description": "REST API endpoints",
            "status": "Operational"
        },
        {
            "name": "Database",
            "description": "PostgreSQL cluster",
            "status": "Operational"
        },
        {
            "name": "Notification Service",
            "description": "Email & SMS alerts",
            "status": "Degraded"
        }
    ]

def get_recent_tickets():
    return [
        {
            "id": "AG-1001",
            "subject": "AWS integration issue",
            "status": "Resolved",
            "created_at": datetime.now(),
            "user": {"name": "John Doe"}
        }
    ]
