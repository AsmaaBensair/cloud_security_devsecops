import os
import sys
import time
from datetime import datetime

from flask import Flask
from flask_login import LoginManager
from flask_migrate import Migrate
from app.extensions import csrf
from app.utils.jinja_filters import time_ago, fromjson


# ✅ Imports absolus corrects
from app.config import config
from app.database import db
from app.models import User

from app.routes.auth_routes import auth_bp
from app.routes.home_routes import home_bp
from app.routes.cloud_routes import cloud_bp
from app.routes.profile_routes import profile_bp
from app.routes.alerts_routes import alerts_bp
from app.routes.dashboard_routes import dashboard_bp

from app.utils.jinja_filters import time_ago
from app.utils.prometheus_exporter import setup_prometheus


migrate = Migrate()


def wait_for_db(app):
    """Wait for database to be ready"""
    import psycopg2
    from sqlalchemy.exc import OperationalError
    
    print("⏳ Waiting for PostgreSQL...")
    for i in range(30):
        try:
            with app.app_context():
                db.engine.connect()
            print("✅ PostgreSQL connected!")
            return True
        except OperationalError as e:
            if i == 29:
                print(f"❌ Failed to connect to PostgreSQL: {e}")
                return False
            print(f"⏳ Attempt {i+1}/30: {e}")
            time.sleep(2)
    return False


def create_app(config_name='default'):
    base_dir = os.path.dirname(os.path.abspath(__file__))
    frontend_dir = os.path.join(base_dir, '..', '..', 'frontend')
    template_dir = os.path.join(frontend_dir, 'templates')
    static_dir = os.path.join(frontend_dir, 'static')

    app = Flask(
        __name__,
        template_folder=template_dir,
        static_folder=static_dir
    )

    # CONFIG
    app.config.from_object(config[config_name])
    app.config['SECRET_KEY'] = 'your-very-secret-key'

    # EXTENSIONS
    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)   # ✅ CSRF AU BON ENDROIT

    # LOGIN
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))
    
    @app.context_processor
    def inject_now():
        return {'now': datetime.utcnow}
    # BLUEPRINTS
    app.register_blueprint(auth_bp, url_prefix='/auth')
    app.register_blueprint(home_bp)
    app.register_blueprint(cloud_bp, url_prefix='/cloud')
    app.register_blueprint(profile_bp, url_prefix='/profile')
    app.register_blueprint(alerts_bp)
    app.register_blueprint(dashboard_bp, url_prefix='/dashboard')
    
    # ROUTES
    @app.route('/health')
    def health():
        return {'status': 'healthy'}

    @app.route('/')
    def index():
        return "AutoGuardian Backend is running!"

    app.jinja_env.filters['time_ago'] = time_ago
    app.jinja_env.filters['fromjson'] = fromjson
    
    if app.config.get('PROMETHEUS_ENABLED'):
        app = setup_prometheus(app)

    return app



def run_app():
    """Run the Flask application"""
    print("🚀 Starting AutoGuardian Backend...")
    
    # Create app
    app = create_app()
    
    # Wait for database
    if not wait_for_db(app):
        sys.exit(1)
    
    # Automatically create all tables if they do not exist
    with app.app_context():
        db.create_all()
        print("✅ All tables created (if not exist)")
    
    # Do NOT create default admin user, registration will handle users
    print("🚀 Flask application is ready to run!")
    
    app.run(host='0.0.0.0', port=5000, debug=True)


if __name__ == '__main__':
    run_app()
