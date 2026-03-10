# app/utils/sessions.py
from datetime import datetime
from app.database import db
from app.models import UserSession
from flask_login import current_user

def create_session_record(ip_address, user_agent):
    session = UserSession(
        user_id=current_user.id,
        ip_address=ip_address,
        user_agent=user_agent,
        last_activity=datetime.utcnow()
    )
    db.session.add(session)
    db.session.commit()
    return session


def update_session_activity(session):
    session.last_activity = datetime.utcnow()
    db.session.commit()
