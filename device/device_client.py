import base64
import hashlib
import json
import os
import socket
import time
from datetime import datetime, timezone

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Util.Padding import pad


HUB_HOST = os.environ.get("HUB_HOST", "rpi_hub")
HUB_PORT = int(os.environ.get("HUB_PORT", "5000"))
DEVICE_ID = os.environ.get("DEVICE_ID", "device_01")
PRIVATE_KEY_PATH = os.path.join("/app", "device_private.pem")


def log(message: str) -> None:
	print(f"[DEVICE {DEVICE_ID}] {message}", flush=True)


def send_json(writer, payload: dict) -> None:
	writer.write((json.dumps(payload) + "\n").encode("utf-8"))
	writer.flush()


def recv_json(reader) -> dict:
	line = reader.readline()
	if not line:
		raise ConnectionError("hub disconnected")
	return json.loads(line.decode("utf-8"))


def load_private_key() -> RSA.RsaKey:
	if not os.path.exists(PRIVATE_KEY_PATH):
		raise FileNotFoundError(
			f"missing private key at {PRIVATE_KEY_PATH}; run provision.py first"
		)
	with open(PRIVATE_KEY_PATH, "rb") as private_key_file:
		return RSA.import_key(private_key_file.read())


def build_telemetry(counter: int) -> dict:
	temperature = round(22.0 + (counter % 5) * 0.4, 1)
	humidity = 58 + (counter % 7)
	return {"temperature": temperature, "humidity": humidity}


def encrypt_payload(session_key: bytes, payload: dict) -> tuple[str, str, str]:
	plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
	iv = os.urandom(16)
	cipher = AES.new(session_key, AES.MODE_CBC, iv=iv)
	encrypted_payload = cipher.encrypt(pad(plaintext, AES.block_size))
	encrypted_payload_b64 = base64.b64encode(encrypted_payload).decode("ascii")
	iv_b64 = base64.b64encode(iv).decode("ascii")
	payload_hash = hashlib.sha256(encrypted_payload).hexdigest()
	return encrypted_payload_b64, iv_b64, payload_hash


def connect_with_retry() -> socket.socket:
	while True:
		try:
			return socket.create_connection((HUB_HOST, HUB_PORT), timeout=5)
		except OSError:
			log("Hub not ready yet, retrying connection")
			time.sleep(2)


def main() -> None:
	private_key = load_private_key()
	private_key.publickey()
	log(f"Loaded provisioning key material for {DEVICE_ID}")

	with connect_with_retry() as connection:
		reader = connection.makefile("rb")
		writer = connection.makefile("wb")

		send_json(writer, {"type": "hello", "device_id": DEVICE_ID})
		log("Connection request sent")

		challenge = recv_json(reader)
		if challenge.get("type") != "challenge":
			raise ValueError("expected challenge message from hub")

		nonce = base64.b64decode(challenge["nonce"])
		log("Challenge received from hub")

		digest = SHA256.new(nonce)
		signature = pkcs1_15.new(private_key).sign(digest)
		send_json(
			writer,
			{
				"type": "challenge_response",
				"device_id": DEVICE_ID,
				"signature": base64.b64encode(signature).decode("ascii"),
			},
		)
		log("Signature sent to hub")

		session_message = recv_json(reader)
		if session_message.get("type") != "session_key":
			raise ValueError("expected session key message from hub")

		encrypted_session_key = base64.b64decode(session_message["encrypted_session_key"])
		session_key = PKCS1_OAEP.new(private_key).decrypt(encrypted_session_key)
		log("Session key exchanged successfully")

		counter = 1
		while True:
			telemetry = build_telemetry(counter)
			encrypted_payload_b64, iv_b64, payload_hash = encrypt_payload(session_key, telemetry)
			timestamp_value = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

			packet = {
				"type": "telemetry_packet",
				"device_id": DEVICE_ID,
				"encrypted_payload": encrypted_payload_b64,
				"iv": iv_b64,
				"hash": payload_hash,
				"timestamp": timestamp_value,
				"counter": counter,
			}
			send_json(writer, packet)
			log(f"Encrypted packet transmitted with counter {counter}")
			counter += 1
			time.sleep(5)


if __name__ == "__main__":
	main()
