import requests
import json
from flask import request
from user_agents import parse
from app.models import UserSession, db


def get_client_ip():
    """Obtenir l'adresse IP du client"""
    if request.headers.get('X-Forwarded-For'):
        ip = request.headers.get('X-Forwarded-For').split(',')[0]
    elif request.headers.get('X-Real-IP'):
        ip = request.headers.get('X-Real-IP')
    else:
        ip = request.remote_addr
    return ip

def get_location_from_ip(ip_address):
    """Obtenir la localisation depuis l'adresse IP"""
    if ip_address == '127.0.0.1' or ip_address.startswith('192.168.') or ip_address.startswith('10.'):
        return {
            'city': 'Local Network',
            'country': 'Local',
            'country_code': 'LOC',
            'region': 'Internal',
            'isp': 'Internal Network',
            'coordinates': None
        }
    
    try:
        # Utiliser ipinfo.io (gratuit pour 50k requêtes/mois)
        response = requests.get(f'https://ipinfo.io/{ip_address}/json', timeout=3)
        if response.status_code == 200:
            data = response.json()
            
            # Extraire les coordonnées si disponibles
            coordinates = None
            if 'loc' in data:
                lat, lon = data['loc'].split(',')
                coordinates = {'latitude': float(lat), 'longitude': float(lon)}
            
            return {
                'city': data.get('city', 'Unknown'),
                'country': data.get('country', 'Unknown'),
                'country_code': data.get('country', '??'),
                'region': data.get('region', 'Unknown'),
                'isp': data.get('org', 'Unknown'),
                'coordinates': coordinates
            }
    except:
        pass
    
    # Fallback
    return {
        'city': 'Unknown',
        'country': 'Unknown',
        'country_code': '??',
        'region': 'Unknown',
        'isp': 'Unknown',
        'coordinates': None
    }

def parse_user_agent(user_agent_string):
    """Parser le user agent pour obtenir des informations détaillées"""
    try:
        ua = parse(user_agent_string)
        return {
            'browser': ua.browser.family,
            'browser_version': ua.browser.version_string,
            'os': ua.os.family,
            'os_version': ua.os.version_string,
            'device': ua.device.family,
            'is_mobile': ua.is_mobile,
            'is_tablet': ua.is_tablet,
            'is_pc': ua.is_pc,
            'is_bot': ua.is_bot
        }
    except:
        # Fallback simple
        return {
            'browser': 'Unknown',
            'os': 'Unknown',
            'device': 'Unknown',
            'is_mobile': False
        }

def create_session_record(user_id, session_id, request):
    """Créer un enregistrement de session"""
    from .models import UserSession, db
    from datetime import datetime, timedelta
    
    ip_address = get_client_ip()
    location_info = get_location_from_ip(ip_address)
    
    # Déterminer le type d'appareil
    user_agent_info = parse_user_agent(request.user_agent.string)
    device_type = 'mobile' if user_agent_info['is_mobile'] else 'desktop'
    
    session = UserSession(
        user_id=user_id,
        session_id=session_id,
        ip_address=ip_address,
        user_agent=request.user_agent.string,
        device_type=device_type,
        location=json.dumps(location_info),
        is_active=True,
        created_at=datetime.utcnow(),
        last_activity=datetime.utcnow(),
        expires_at=datetime.utcnow() + timedelta(days=30)  # Expire après 30 jours
    )
    
    db.session.add(session)
    db.session.commit()
    
    return session

def update_session_activity(session_id):
    """Mettre à jour la dernière activité d'une session"""
    from .models import UserSession, db
    from datetime import datetime
    
    session = UserSession.query.filter_by(session_id=session_id).first()
    if session:
        session.last_activity = datetime.utcnow()
        db.session.commit()
        
        
        
class EncryptionManager:
    def encrypt(self, data):
        # your encryption logic
        return data

    def decrypt(self, data):
        # your decryption logic
        return data