import base64
import hashlib
import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone, timedelta
from typing import Any

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pkcs1_15
from Crypto.Util.Padding import unpad


HOST = "0.0.0.0"
PORT = 5000
DASHBOARD_HOST = "0.0.0.0"
DASHBOARD_PORT = int(os.environ.get("DASHBOARD_PORT", "8080"))
REGISTRY_PATH = os.path.join("/app", "shared_registry", "approved_keys.json")
MAX_DRIFT_SECONDS = 5

last_counters = {}
last_counters_lock = threading.Lock()
event_log = []
event_log_lock = threading.Lock()
connection_history = {}
connection_history_lock = threading.Lock()
BAN_LIST = {}
BAN_LOCK = threading.Lock()

ROOT_PUBLIC_PATH = os.path.join("/app", "shared_registry", "root_public.pem")
DASHBOARD_TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "dashboard.html")

def load_dashboard_html() -> str:
	with open(DASHBOARD_TEMPLATE_PATH, "r", encoding="utf-8") as template_file:
		return template_file.read()



DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
	<meta charset="utf-8" />
	<meta name="viewport" content="width=device-width, initial-scale=1" />
	<title>Secure IoT Dashboard</title>
	<style>
		:root {
			color-scheme: dark;
			--bg: #07111f;
			--panel: rgba(10, 18, 32, 0.86);
			--panel-border: rgba(124, 177, 255, 0.16);
			--text: #e7eefc;
			--muted: #8ea2c8;
			--accent: #59d6a7;
			--accent-2: #7aa7ff;
			--warn: #ffcb6b;
			--danger: #ff7b72;
			--ok: #59d6a7;
			--shadow: 0 24px 70px rgba(0, 0, 0, 0.38);
		}
		* { box-sizing: border-box; }
		body {
			margin: 0;
			font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
			color: var(--text);
			background:
				radial-gradient(circle at top left, rgba(122, 167, 255, 0.15), transparent 30%),
				radial-gradient(circle at top right, rgba(89, 214, 167, 0.13), transparent 28%),
				linear-gradient(180deg, #08111f, #050913 72%);
			min-height: 100vh;
		}
		.wrap { max-width: 1180px; margin: 0 auto; padding: 32px 20px 40px; }
		.hero {
			display: grid;
			grid-template-columns: 1.5fr 1fr;
			gap: 18px;
			align-items: stretch;
			margin-bottom: 18px;
		}
		.card {
			background: var(--panel);
			border: 1px solid var(--panel-border);
			border-radius: 20px;
			box-shadow: var(--shadow);
			backdrop-filter: blur(10px);
		}
		.hero-copy { padding: 24px; }
		h1 { margin: 0 0 10px; font-size: clamp(30px, 3vw, 46px); line-height: 1.05; }
		.subtitle { color: var(--muted); max-width: 760px; margin: 0; line-height: 1.6; }
		.stats {
			display: grid;
			grid-template-columns: repeat(2, 1fr);
			gap: 14px;
			padding: 18px;
		}
		.stat {
			padding: 16px;
			border-radius: 16px;
			background: rgba(255,255,255,0.03);
			border: 1px solid rgba(255,255,255,0.06);
		}
		.stat-label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.12em; }
		.stat-value { margin-top: 8px; font-size: 28px; font-weight: 700; }
		.grid {
			display: grid;
			grid-template-columns: 1.1fr 0.9fr;
			gap: 18px;
		}
		.section { padding: 20px; }
		.section h2 { margin: 0 0 14px; font-size: 18px; }
		.timeline { display: grid; gap: 12px; }
		.event {
			padding: 14px 16px;
			border-radius: 14px;
			background: rgba(255,255,255,0.035);
			border: 1px solid rgba(255,255,255,0.06);
		}
		.event-top { display: flex; gap: 12px; justify-content: space-between; align-items: baseline; }
		.event-title { font-weight: 650; }
		.event-meta { color: var(--muted); font-size: 12px; }
		.event-body { margin-top: 8px; color: #dce6fb; line-height: 1.5; }
		.pill {
			display: inline-flex;
			align-items: center;
			gap: 6px;
			border-radius: 999px;
			padding: 4px 10px;
			font-size: 12px;
			font-weight: 700;
			letter-spacing: 0.04em;
			text-transform: uppercase;
		}
		.pill.stage1 { background: rgba(122, 167, 255, 0.16); color: #cfe0ff; }
		.pill.stage2 { background: rgba(89, 214, 167, 0.16); color: #cffff0; }
		.pill.system { background: rgba(255, 203, 107, 0.14); color: #ffe6ad; }
		.pill.success { background: rgba(89, 214, 167, 0.16); color: #cffff0; }
		.pill.warning { background: rgba(255, 203, 107, 0.16); color: #ffe6ad; }
		.pill.error { background: rgba(255, 123, 114, 0.16); color: #ffc0bd; }
		.legend { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }
		.legend span { color: var(--muted); font-size: 13px; }
		.legend .key { color: var(--text); }
		.empty {
			padding: 24px;
			border: 1px dashed rgba(255,255,255,0.16);
			border-radius: 16px;
			color: var(--muted);
			text-align: center;
		}
		.footer-note { margin-top: 14px; color: var(--muted); font-size: 13px; }
		@media (max-width: 900px) {
			.hero, .grid { grid-template-columns: 1fr; }
		}
	</style>
</head>
<body>
	<div class="wrap">
		<div class="hero">
			<div class="card hero-copy">
				<h1>Secure IoT Protocol Dashboard</h1>
				<p class="subtitle">Live view of the two-stage handshake and telemetry pipeline between the provisioned IoT device and the Raspberry Pi hub. Refreshes automatically and shows the exact stage activity recorded by the hub.</p>
				<div class="legend">
					<span><span class="pill stage1">Stage 1</span> connection establishment</span>
					<span><span class="pill stage2">Stage 2</span> encrypted telemetry</span>
					<span><span class="pill system">System</span> health and setup</span>
				</div>
			</div>
			<div class="card stats">
				<div class="stat">
					<div class="stat-label">Total events</div>
					<div class="stat-value" id="totalEvents">0</div>
				</div>
				<div class="stat">
					<div class="stat-label">Active device</div>
					<div class="stat-value" id="activeDevice">-</div>
				</div>
				<div class="stat">
					<div class="stat-label">Stage 1 events</div>
					<div class="stat-value" id="stage1Events">0</div>
				</div>
				<div class="stat">
					<div class="stat-label">Stage 2 events</div>
					<div class="stat-value" id="stage2Events">0</div>
				</div>
			</div>
		</div>

		<div class="grid">
			<div class="card section">
				<h2>Activity Timeline</h2>
				<div id="timeline" class="timeline"></div>
			</div>
			<div class="card section">
				<h2>Stage Summary</h2>
				<div id="summary" class="timeline"></div>
				<div class="footer-note">The dashboard polls the hub every second. Close the browser to stop viewing, or restart the stack to clear the event history.</div>
			</div>
		</div>
	</div>

	<script>
		const timeline = document.getElementById('timeline');
		const summary = document.getElementById('summary');
		const totalEvents = document.getElementById('totalEvents');
		const stage1Events = document.getElementById('stage1Events');
		const stage2Events = document.getElementById('stage2Events');
		const activeDevice = document.getElementById('activeDevice');

		function escapeHtml(value) {
			return String(value)
				.replace(/&/g, '&amp;')
				.replace(/</g, '&lt;')
				.replace(/>/g, '&gt;')
				.replace(/"/g, '&quot;')
				.replace(/'/g, '&#39;');
		}

		function stageClass(stage) {
			return stage === 'stage_1' ? 'stage1' : stage === 'stage_2' ? 'stage2' : 'system';
		}

		function statusClass(status) {
			return status === 'success' ? 'success' : status === 'warning' ? 'warning' : status === 'error' ? 'error' : 'system';
		}

		function render(events) {
			totalEvents.textContent = events.length;
			stage1Events.textContent = events.filter(event => event.stage === 'stage_1').length;
			stage2Events.textContent = events.filter(event => event.stage === 'stage_2').length;
			const latestDeviceEvent = events.slice().reverse().find(event => event.device_id);
			activeDevice.textContent = latestDeviceEvent ? latestDeviceEvent.device_id : '-';

			if (!events.length) {
				timeline.innerHTML = '<div class="empty">No activity yet. Start the device container after provisioning.</div>';
				summary.innerHTML = '<div class="empty">Waiting for stage events from the hub.</div>';
				return;
			}

			timeline.innerHTML = events.slice().reverse().map(event => `
				<div class="event">
					<div class="event-top">
						<div class="event-title">${escapeHtml(event.title)}</div>
						<div class="event-meta">${escapeHtml(event.timestamp)}</div>
					</div>
					<div class="event-meta" style="margin-top:8px; display:flex; gap:8px; flex-wrap:wrap;">
						<span class="pill ${stageClass(event.stage)}">${escapeHtml(event.stage.replace('_', ' '))}</span>
						<span class="pill ${statusClass(event.status)}">${escapeHtml(event.status)}</span>
						${event.device_id ? `<span class="pill system">${escapeHtml(event.device_id)}</span>` : ''}
					</div>
					<div class="event-body">${escapeHtml(event.message)}</div>
				</div>
			`).join('');

			const latestByStage = ['stage_1', 'stage_2', 'system'].map(stage => {
				const items = events.filter(event => event.stage === stage);
				const latest = items[items.length - 1];
				return latest ? `
					<div class="event">
						<div class="event-top">
							<div class="event-title">${escapeHtml(stage.replace('_', ' ').toUpperCase())}</div>
							<div class="event-meta">${items.length} events</div>
						</div>
						<div class="event-meta" style="margin-top:8px;">Last update: ${escapeHtml(latest.timestamp)}</div>
						<div class="event-body">${escapeHtml(latest.message)}</div>
					</div>
				` : '';
			}).join('');
			summary.innerHTML = latestByStage || '<div class="empty">No stage summaries available.</div>';
		}

		async function refresh() {
			try {
				const response = await fetch('/api/events');
				render(await response.json());
			} catch (error) {
				timeline.innerHTML = '<div class="empty">Dashboard is temporarily unavailable.</div>';
				summary.innerHTML = '<div class="empty">Waiting for hub events.</div>';
			}
		}

		refresh();
		setInterval(refresh, 1000);
	</script>
</body>
</html>"""


def log(message: str) -> None:
	print(f"[HUB] {message}", flush=True)


def record_event(stage: str, title: str, message: str, device_id: str | None = None, status: str = "info") -> None:
	event = {
		"timestamp": utc_now().isoformat().replace("+00:00", "Z"),
		"stage": stage,
		"title": title,
		"message": message,
		"device_id": device_id,
		"status": status,
	}
	with event_log_lock:
		event_log.append(event)
		if len(event_log) > 300:
			del event_log[:-300]


def snapshot_events() -> list[dict[str, Any]]:
	with event_log_lock:
		return list(event_log)


class DashboardHandler(BaseHTTPRequestHandler):
	def do_GET(self) -> None:
		if self.path in ("/", "/index.html"):
			body = load_dashboard_html().encode("utf-8")
			self.send_response(200)
			self.send_header("Content-Type", "text/html; charset=utf-8")
			self.send_header("Content-Length", str(len(body)))
			self.end_headers()
			self.wfile.write(body)
			return

		if self.path == "/api/events":
			payload = json.dumps(snapshot_events()).encode("utf-8")
			self.send_response(200)
			self.send_header("Content-Type", "application/json")
			self.send_header("Cache-Control", "no-store")
			self.send_header("Content-Length", str(len(payload)))
			self.end_headers()
			self.wfile.write(payload)
			return

		self.send_response(404)
		self.end_headers()

	def log_message(self, format: str, *args: Any) -> None:
		return


def load_registry() -> dict:
	if not os.path.exists(REGISTRY_PATH):
		return {}
	with open(REGISTRY_PATH, "r", encoding="utf-8") as registry_file:
		content = registry_file.read().strip()
		if not content:
			return {}
		return json.loads(content)


def load_root_public() -> bytes | None:
	if not os.path.exists(ROOT_PUBLIC_PATH):
		return None
	with open(ROOT_PUBLIC_PATH, "rb") as f:
		return f.read()


def send_json(writer, payload: dict) -> None:
	writer.write((json.dumps(payload) + "\n").encode("utf-8"))
	writer.flush()


def recv_json(reader) -> dict:
	line = reader.readline()
	if not line:
		raise ConnectionError("client disconnected")
	return json.loads(line.decode("utf-8"))


def utc_now() -> datetime:
	return datetime.now(timezone.utc)


def parse_timestamp(timestamp_value: str) -> datetime:
	normalized = timestamp_value.replace("Z", "+00:00")
	return datetime.fromisoformat(normalized)


def validate_freshness(timestamp_value: str) -> None:
	packet_time = parse_timestamp(timestamp_value)
	drift = abs((utc_now() - packet_time).total_seconds())
	if drift > MAX_DRIFT_SECONDS:
		raise ValueError(f"timestamp drift too large: {drift:.3f}s")


def validate_counter(device_id: str, counter: int) -> None:
	with last_counters_lock:
		previous = last_counters.get(device_id, 0)
		if counter <= previous:
			raise ValueError(f"counter {counter} is not greater than previous {previous}")
		last_counters[device_id] = counter


def decrypt_payload(session_key: bytes, encrypted_payload_b64: str, iv_b64: str) -> dict:
	encrypted_payload = base64.b64decode(encrypted_payload_b64)
	iv = base64.b64decode(iv_b64)
	cipher = AES.new(session_key, AES.MODE_CBC, iv=iv)
	plaintext = unpad(cipher.decrypt(encrypted_payload), AES.block_size)
	return json.loads(plaintext.decode("utf-8"))


def handle_client(connection: socket.socket, address) -> None:
	registry = load_registry()
	session_key = None
	device_id = None
	peer_ip = address[0]

	# Simple connection rate limiting per IP (max 40 connects per 60s)
	now = datetime.now(timezone.utc).timestamp()
	with connection_history_lock:
		history = connection_history.setdefault(peer_ip, [])
		# remove older than 60s
		history[:] = [t for t in history if now - t < 60]
		if len(history) >= 40:
			log(f"Connection from {peer_ip} rate-limited")
			try:
				connection.close()
			except OSError:
				pass
			return
		history.append(now)

	# Check ban list
	with BAN_LOCK:
		ban_until = BAN_LIST.get(peer_ip)
		if ban_until and utc_now().timestamp() < ban_until:
			log(f"Connection from banned IP {peer_ip} rejected")
			try:
				connection.close()
			except OSError:
				pass
			return

	try:
		with connection:
			reader = connection.makefile("rb")
			writer = connection.makefile("wb")

			hello = recv_json(reader)
			if hello.get("type") != "hello":
				raise ValueError("expected hello message")

			device_id = hello.get("device_id")
			if not device_id:
				raise ValueError("missing device_id")

			record_event(
				"stage_1",
				"Connection request received",
				f"Received hello from {device_id}.",
				device_id,
			)

			device_record = registry.get(device_id)
			if not device_record:
				raise ValueError(f"device {device_id} is not approved")


			# Verify the registry entry using root public key to mitigate provisioning tampering
			root_pub_pem = load_root_public()
			if not root_pub_pem:
				raise ValueError("root public key not found; registry cannot be trusted")
			device_public_key = RSA.import_key(device_record["public_key"].encode("utf-8"))
			sig_b64 = device_record.get("signature")
			if not sig_b64:
				raise ValueError("registry entry missing signature")
			try:
				sig = base64.b64decode(sig_b64)
				digest = SHA256.new(device_record["public_key"].encode("utf-8"))
				root_pub = RSA.import_key(root_pub_pem)
				pkcs1_15.new(root_pub).verify(digest, sig)
			except Exception:
				raise ValueError("registry signature verification failed")

			nonce = get_random_bytes(32)
			send_json(
				writer,
				{
					"type": "challenge",
					"nonce": base64.b64encode(nonce).decode("ascii"),
				},
			)
			log(f"Challenge sent to {device_id} at {address[0]}:{address[1]}")
			record_event(
				"stage_1",
				"Challenge sent",
				"A 32-byte nonce was issued to the device for proof-of-possession verification.",
				device_id,
			)

			response = recv_json(reader)
			if response.get("type") != "challenge_response":
				raise ValueError("expected challenge_response message")

			record_event(
				"stage_1",
				"Challenge response received",
				"The device returned a signature over the exact nonce.",
				device_id,
			)

			signature = base64.b64decode(response.get("signature", ""))
			digest = SHA256.new(nonce)
			pkcs1_15.new(device_public_key).verify(digest, signature)
			log(f"Signature verified for {device_id}")
			record_event(
				"stage_1",
				"Signature verified",
				"The hub validated the device signature with the registered RSA public key.",
				device_id,
				status="success",
			)

			session_key = get_random_bytes(32)
			encrypted_session_key = PKCS1_OAEP.new(device_public_key).encrypt(session_key)
			send_json(
				writer,
				{
					"type": "session_key",
					"encrypted_session_key": base64.b64encode(encrypted_session_key).decode("ascii"),
				},
			)
			log(f"Session key exchanged with {device_id}")
			record_event(
				"stage_1",
				"Session key exchanged",
				"A fresh 256-bit AES session key was generated and encrypted to the device.",
				device_id,
				status="success",
			)

			while True:
				packet = recv_json(reader)
				if packet.get("type") != "telemetry_packet":
					raise ValueError("unexpected packet type")

				record_event(
					"stage_2",
					"Encrypted packet received",
					"A telemetry packet arrived from the device and is now entering validation.",
					device_id,
				)

				packet_device_id = packet.get("device_id")
				encrypted_payload_b64 = packet.get("encrypted_payload")
				iv_b64 = packet.get("iv")
				expected_hash = packet.get("hash")
				timestamp_value = packet.get("timestamp")
				counter = int(packet.get("counter", 0))

				if packet_device_id != device_id:
					raise ValueError("packet device_id mismatch")

				validate_freshness(timestamp_value)
				validate_counter(device_id, counter)
				log(f"Encrypted packet received from {device_id} with counter {counter}")
				log(f"Counter validated for {device_id}: {counter}")
				record_event(
					"stage_2",
					"Counter validated",
					f"Counter {counter} is strictly greater than the last recorded value for {device_id}.",
					device_id,
					status="success",
				)

				computed_hash = hashlib.sha256(base64.b64decode(encrypted_payload_b64)).hexdigest()
				if computed_hash != expected_hash:
					raise ValueError("hash verification failed")

				log(f"Integrity check passed for {device_id} counter {counter}")
				record_event(
					"stage_2",
					"Integrity check passed",
					"The SHA-256 hash of the encrypted payload matched the packet metadata.",
					device_id,
					status="success",
				)

				plaintext_payload = decrypt_payload(session_key, encrypted_payload_b64, iv_b64)
				log(f"Decrypted successfully for {device_id}: {plaintext_payload}")
				record_event(
					"stage_2",
					"Decrypted successfully",
					f"Validated telemetry payload: {plaintext_payload}",
					device_id,
					status="success",
				)
	except Exception as exc:
		log(f"Connection with {address[0]}:{address[1]} closed: {exc}")
		record_event(
			"system",
			"Connection closed",
			f"Connection with {address[0]}:{address[1]} closed: {exc}",
			device_id,
			status="warning",
		)
		# on repeated failures, ban IP temporarily
		with BAN_LOCK:
			cnt = sum(1 for e in event_log if e.get("device_id") and e.get("device_id") == device_id and e.get("status") == "warning")
			if cnt > 6:
				BAN_LIST[peer_ip] = utc_now().timestamp() + 300
				log(f"Banned IP {peer_ip} until {utc_now() + timedelta(seconds=300)} due to repeated failures")
	finally:
		try:
			connection.close()
		except OSError:
			pass


def run_dashboard() -> None:
	server = ThreadingHTTPServer((DASHBOARD_HOST, DASHBOARD_PORT), DashboardHandler)
	log(f"Dashboard available on http://{DASHBOARD_HOST}:{DASHBOARD_PORT}")
	server.serve_forever()


def main() -> None:
	log(f"Starting secure IoT hub on {HOST}:{PORT}")
	record_event("system", "Hub starting", "The TCP hub process is booting and preparing to accept device connections.", status="info")
	threading.Thread(target=run_dashboard, daemon=True).start()
	with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
		server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
		server_socket.bind((HOST, PORT))
		server_socket.listen(5)
		log("Hub is listening for device connections")
		record_event("system", "Hub listening", f"TCP server is listening on {HOST}:{PORT}.", status="success")

		while True:
			connection, address = server_socket.accept()
			log(f"Accepted connection from {address[0]}:{address[1]}")
			threading.Thread(target=handle_client, args=(connection, address), daemon=True).start()


if __name__ == "__main__":
	main()
