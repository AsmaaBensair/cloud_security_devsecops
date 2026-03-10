#!/usr/bin/env python3
import sys
import os

# Ajoute le chemin
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from app.main import create_app, run_app
    app = create_app()
    
    if __name__ == '__main__':
        run_app()
except ImportError:
    # Fallback: démarre directement
    from app.main import create_app
    app = create_app()
    
    if __name__ == '__main__':
        app.run(host='0.0.0.0', port=5000, debug=True)
