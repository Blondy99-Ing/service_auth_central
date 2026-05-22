"""
Génère une paire RSA 2048 (private.pem / public.pem)
en utilisant la bibliothèque 'cryptography', compatible avec simplejwt.
"""
import hashlib
from pathlib import Path
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

def file_is_empty(p: Path) -> bool:
    return (not p.exists()) or (p.exists() and p.stat().st_size == 0)

def main():
    base = Path(__file__).resolve().parent
    keys_dir = base / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)

    priv = keys_dir / "private.pem"
    pub = keys_dir / "public.pem"

    force = "--force" in sys.argv

    # Considère "vide" comme non valide
    priv_exists_valid = priv.exists() and priv.stat().st_size > 0
    pub_exists_valid = pub.exists() and pub.stat().st_size > 0

    if (priv_exists_valid or pub_exists_valid) and not force:
        print("⚠️ Clés déjà présentes.")
        print("   Utilise --force pour les écraser (Rotation).")
        print(f"   - {priv}")
        print(f"   - {pub}")
        return

    # 1. Générer la clé privée
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # 2. Obtenir la clé publique
    public_key = private_key.public_key()

    # 3. Sérialiser la clé privée
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    priv.write_bytes(private_pem)

    # 4. Sérialiser la clé publique
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pub.write_bytes(public_pem)

    # 5. Générer le Hash pour le KID
    kid_hash = hashlib.sha256(public_pem).hexdigest()[:10]

    print("-" * 50)
    print("✅ NOUVELLES CLÉS GÉNÉRÉES (Rotation effectuée)")
    print("-" * 50)
    print("⚠️ ACTION REQUISE : Copie ce KID dans ton fichier .env sur le serveur :")
    print(f'\nJWKS_KID="{kid_hash}"')
    print(f'\n(Puis redémarre le service: sudo supervisorctl restart auth-service)')
    print("-" * 50)

if __name__ == "__main__":
    main()