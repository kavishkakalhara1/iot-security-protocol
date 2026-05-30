import json
import os
import sys
import base64

from Crypto.PublicKey import RSA


ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
DEVICE_DIR = os.path.join(ROOT_DIR, "device")
REGISTRY_DIR = os.path.join(ROOT_DIR, "shared_registry")
DEVICE_PRIVATE_KEY_PATH = os.path.join(DEVICE_DIR, "device_private.pem")
APPROVED_KEYS_PATH = os.path.join(REGISTRY_DIR, "approved_keys.json")
ROOT_PRIVATE_PATH = os.path.join(ROOT_DIR, ".root_private.pem")
ROOT_PUBLIC_PATH = os.path.join(REGISTRY_DIR, "root_public.pem")


def ensure_directories() -> None:
    os.makedirs(DEVICE_DIR, exist_ok=True)
    os.makedirs(REGISTRY_DIR, exist_ok=True)


def load_registry() -> dict:
    if not os.path.exists(APPROVED_KEYS_PATH):
        return {}
    with open(APPROVED_KEYS_PATH, "r", encoding="utf-8") as registry_file:
        content = registry_file.read().strip()
        if not content:
            return {}
        return json.loads(content)


def save_registry(registry: dict) -> None:
    with open(APPROVED_KEYS_PATH, "w", encoding="utf-8") as registry_file:
        json.dump(registry, registry_file, indent=2)
        registry_file.write("\n")


def provision_device(device_id: str) -> None:
    keypair = RSA.generate(2048)
    private_key_pem = keypair.export_key()
    public_key_pem = keypair.publickey().export_key().decode("utf-8")

    with open(DEVICE_PRIVATE_KEY_PATH, "wb") as private_key_file:
        private_key_file.write(private_key_pem)

    # Ensure root signing key exists; if absent, create a root keypair.
    if not os.path.exists(ROOT_PRIVATE_PATH):
        root = RSA.generate(3072)
        with open(ROOT_PRIVATE_PATH, "wb") as rp:
            rp.write(root.export_key())
        with open(ROOT_PUBLIC_PATH, "w", encoding="utf-8") as rpub:
            rpub.write(root.publickey().export_key().decode("utf-8"))

    # Sign the device public key using the root private key and store signature in registry
    with open(ROOT_PRIVATE_PATH, "rb") as rp:
        root_priv = RSA.import_key(rp.read())
    from Crypto.Signature import pkcs1_15
    from Crypto.Hash import SHA256
    digest = SHA256.new(public_key_pem.encode("utf-8"))
    signature = pkcs1_15.new(root_priv).sign(digest)

    registry = load_registry()
    registry[device_id] = {"public_key": public_key_pem, "signature": base64.b64encode(signature).decode("ascii")}
    save_registry(registry)

    print(f"Provisioned {device_id}")
    print(f"Private key written to {DEVICE_PRIVATE_KEY_PATH}")
    print(f"Public key registered at {APPROVED_KEYS_PATH}")


def main() -> None:
    device_id = sys.argv[1] if len(sys.argv) > 1 else "device_01"
    ensure_directories()
    provision_device(device_id)


if __name__ == "__main__":
    main()