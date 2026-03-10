# test_final.py - Placez-le dans C:\Users\pc\Desktop\AUTOGUARDIAN\AutoGuardian\AutoGuardian\backend\app
import os
import sys

# 🔥 IMPORTANT: On est déjà dans le dossier app, donc pas besoin d'ajouter au path
# Les imports relatifs devraient fonctionner directement

# Import local
from __init__ import create_app

app = create_app()


@app.route("/test-simple")
def test_simple():
    return "<h1>Test Réussi !</h1><p>Flask fonctionne correctement.</p>"


if __name__ == "__main__":
    print("\n" + "=" * 50)
    print("LANCEMENT DE L'APPLICATION FLASK")
    print("=" * 50)
    print(f"URLs disponibles:")
    print(f"- Page d'accueil: http://localhost:5000/")
    print(f"- Page de test: http://localhost:5000/test-simple")
    print(f"- Login: http://localhost:5000/login")
    print(f"- Register: http://localhost:5000/register")
    print("=" * 50 + "\n")

    app.run(debug=True, host="0.0.0.0", port=5000)
