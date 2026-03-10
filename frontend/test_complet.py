# /app/add_azure_resources.py
from app import db
from app.models import Resource, Vulnerability
from datetime import datetime

# Liste de tes comptes et fichiers
files_to_add = [
    ("sandboxstorage1az", "credentials.txt"),
    ("studentstorage123kh", "secret.txt")
]

# Boucle pour ajouter dans la DB
for account_name, file_name in files_to_add:
    # Vérifie si la resource existe
    resource = Resource.query.filter_by(name=account_name).first()
    if not resource:
        # Si user_id est requis, utilise None ou remplace par ton user.id
        resource = Resource(
            user_id=1,  # <-- remplace par un user existant dans ta DB
            provider="azure",
            name=account_name,
            status="running",
            last_discovered=datetime.utcnow(),
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow()
        )
        db.session.add(resource)
        db.session.commit()
        print(f"✅ Resource ajoutée: {account_name}")

    # Ajoute la vulnérabilité si elle n'existe pas déjà
    vuln = Vulnerability.query.filter_by(
        title=f"Exposed file: {file_name}",
        resource_id=resource.id
    ).first()
    if not vuln:
        vuln = Vulnerability(
            title=f"Exposed file: {file_name}",
            description=f"Le fichier '{file_name}' est public dans Azure Blob Storage",
            severity="HIGH",
            resource_id=resource.id,
            detected_at=datetime.utcnow()
        )
        db.session.add(vuln)
        db.session.commit()
        print(f"✅ Vulnérabilité ajoutée pour {file_name} sur {account_name}")
    else:
        print(f"⚠️ Vulnérabilité déjà existante pour {file_name} sur {account_name}")