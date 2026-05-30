import json
import os
import sys

from Crypto.PublicKey import RSA


ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
DEVICE_DIR = os.path.join(ROOT_DIR, "device")
REGISTRY_DIR = os.path.join(ROOT_DIR, "shared_registry")
DEVICE_PRIVATE_KEY_PATH = os.path.join(DEVICE_DIR, "device_private.pem")
APPROVED_KEYS_PATH = os.path.join(REGISTRY_DIR, "approved_keys.json")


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

    registry = load_registry()
    registry[device_id] = {"public_key": public_key_pem}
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