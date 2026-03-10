# backend/app/utils/prometheus_exporter.py
from prometheus_client import Counter, Gauge, Histogram, generate_latest, REGISTRY
from prometheus_client.exposition import make_wsgi_app
from werkzeug.middleware.dispatcher import DispatcherMiddleware
import time
from flask import request

# Définir les métriques
REQUEST_COUNT = Counter(
    'http_requests_total',
    'Total HTTP Requests',
    ['method', 'endpoint', 'status']
)

REQUEST_LATENCY = Histogram(
    'http_request_duration_seconds',
    'HTTP Request latency',
    ['method', 'endpoint']
)

ACTIVE_USERS = Gauge(
    'active_users_total',
    'Number of active users'
)

ALERTS_COUNT = Counter(
    'alerts_total',
    'Total number of alerts',
    ['severity', 'status']
)

RESOURCE_COUNT = Gauge(
    'resources_total',
    'Number of resources by type',
    ['resource_type', 'status']
)

DB_CONNECTIONS = Gauge(
    'database_connections',
    'Number of database connections'
)

def setup_prometheus(app):
    """Configure Prometheus metrics endpoint"""
    app.wsgi_app = DispatcherMiddleware(app.wsgi_app, {
        '/metrics': make_wsgi_app()
    })
    
    # Middleware pour collecter les métriques
    @app.before_request
    def before_request():
        request.start_time = time.time()
    
    @app.after_request
    def after_request(response):
        if hasattr(request, 'start_time'):
            REQUEST_LATENCY.labels(
                request.method, 
                request.path
            ).observe(time.time() - request.start_time)
        
        REQUEST_COUNT.labels(
            request.method, 
            request.path,
            response.status_code
        ).inc()
        
        return response
    
    return app

def update_metrics():
    """Mettre à jour les métriques depuis la base de données"""
    from app.models import User, Alert, Resource, UserSession
    
    # Nombre d'utilisateurs actifs
    active_users = User.query.filter_by(is_active=True).count()
    ACTIVE_USERS.set(active_users)
    
    # Alertes par sévérité
    alerts_by_severity = {
        'critical': Alert.query.filter_by(severity='critical').count(),
        'warning': Alert.query.filter_by(severity='warning').count(),
        'info': Alert.query.filter_by(severity='info').count(),
    }
    
    alerts_by_status = {
        'open': Alert.query.filter_by(status='open').count(),
        'resolved': Alert.query.filter_by(status='resolved').count(),
    }
    
    # Mettre à jour les compteurs d'alertes
    for severity, count in alerts_by_severity.items():
        ALERTS_COUNT.labels(severity=severity, status='total').inc(count)
    
    for status, count in alerts_by_status.items():
        ALERTS_COUNT.labels(severity='total', status=status).inc(count)
    
    # Ressources par type
    resources = Resource.query.all()
    for resource in resources:
        RESOURCE_COUNT.labels(
            resource_type=resource.resource_type,
            status=resource.status or 'unknown'
        ).inc()
    
    # Sessions actives
    active_sessions = UserSession.query.filter_by(is_active=True).count()
    Gauge('active_sessions_total', 'Number of active sessions').set(active_sessions)