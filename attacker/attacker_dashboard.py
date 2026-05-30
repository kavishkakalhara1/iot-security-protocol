import base64
import json
import os
import socket
from datetime import datetime, timedelta, timezone

from flask import Flask, redirect, render_template, request, url_for
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Util.Padding import pad


app = Flask(__name__, template_folder=os.path.join(os.path.dirname(__file__), "templates"))

SHARED_REG = os.path.join("/app", "shared_registry", "approved_keys.json")
HUB_HOST = os.environ.get("HUB_HOST", "rpi_hub")
HUB_PORT = int(os.environ.get("HUB_PORT", "5000"))

sessions = {}
attack_log = []


ATTACK_CATALOG = [
  {
    "name": "MITM registry injection",
    "category": "MITM",
    "description": "Attempts to replace a registered device public key with an attacker-controlled key.",
    "attack_type": "mitm",
    "tags": [
      ("key substitution", "attack"),
      ("registry signing", "defended"),
    ],
    "button": "Inject fake key",
  },
    {
        "name": "Replay last packet",
        "category": "Replay",
        "description": "Resends the last accepted packet to test freshness and counter controls.",
        "attack_type": "replay",
        "tags": [
            ("freshness", "stage2"),
            ("counter", "stage2"),
        ],
        "button": "Replay now",
    },
    {
        "name": "Tamper encrypted payload",
        "category": "Integrity",
        "description": "Flips a byte in the encrypted payload to test the SHA-256 integrity check.",
        "attack_type": "tamper",
        "tags": [
            ("hash mismatch", "blocked"),
            ("tamper", "attack"),
        ],
        "button": "Send tampered packet",
    },
    {
        "name": "Stale timestamp",
        "category": "Freshness",
        "description": "Sends a packet with an old UTC timestamp to test the replay window.",
        "attack_type": "stale",
        "tags": [
            ("clock drift", "stage1"),
            ("freshness", "stage2"),
        ],
        "button": "Send stale packet",
    },
    {
        "name": "Counter rollback",
        "category": "Ordering",
        "description": "Sends a packet with a counter lower than the last accepted counter.",
        "attack_type": "lowcounter",
        "tags": [
            ("reordering", "stage2"),
            ("anti-injection", "defended"),
        ],
        "button": "Send low counter",
    },
    {
        "name": "Valid telemetry",
        "category": "Baseline",
        "description": "Sends a clean packet for comparison so you can see the defended outcomes beside valid traffic.",
        "attack_type": "send",
        "tags": [
            ("baseline", "defended"),
            ("accepted", "stage2"),
        ],
        "button": "Send valid packet",
    },
    {
      "name": "Connection storm",
      "category": "DDoS",
      "description": "Spawns a burst of short-lived TCP connections to exercise the hub's per-IP rate limiter.",
      "attack_type": "ddos",
      "tags": [
        ("rate limit", "stage1"),
        ("ban list", "blocked"),
      ],
      "button": "Launch burst",
    },
]


TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Attack Console</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #07111f;
      --panel: rgba(11, 18, 32, 0.88);
      --panel-strong: rgba(16, 26, 46, 0.96);
      --border: rgba(131, 166, 255, 0.16);
      --text: #e7eefc;
      --muted: #8ea2c8;
      --blue: #7aa7ff;
      --green: #4ed3a3;
      --amber: #ffcb6b;
      --red: #ff7b72;
      --shadow: 0 24px 70px rgba(0, 0, 0, 0.38);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background:
        radial-gradient(circle at top left, rgba(122, 167, 255, 0.15), transparent 30%),
        radial-gradient(circle at top right, rgba(78, 211, 163, 0.13), transparent 28%),
        linear-gradient(180deg, #08111f, #050913 72%);
      color: var(--text);
      min-height: 100vh;
    }
    .wrap { max-width: 1320px; margin: 0 auto; padding: 28px 18px 40px; }
    .hero {
      display: grid;
      grid-template-columns: 1.35fr 0.95fr;
      gap: 18px;
      margin-bottom: 18px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 20px;
      box-shadow: var(--shadow);
      backdrop-filter: blur(10px);
    }
    .hero-copy { padding: 24px; }
    .eyebrow {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 10px;
      border-radius: 999px;
      background: rgba(122, 167, 255, 0.12);
      color: #dce8ff;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.14em;
      font-weight: 700;
    }
    h1 { margin: 14px 0 10px; font-size: clamp(30px, 3vw, 52px); line-height: 1.04; }
    .subtitle { margin: 0; color: var(--muted); max-width: 800px; line-height: 1.65; }
    .pillrow { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 16px; }
    .pill {
      display: inline-flex; align-items: center; gap: 8px;
      border-radius: 999px; padding: 6px 12px;
      font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em;
    }
    .pill.stage1 { background: rgba(122, 167, 255, 0.14); color: #cfe0ff; }
    .pill.stage2 { background: rgba(78, 211, 163, 0.14); color: #d9fff0; }
    .pill.attack { background: rgba(255, 203, 107, 0.14); color: #ffe4a6; }
    .pill.defended { background: rgba(78, 211, 163, 0.14); color: #d9fff0; }
    .pill.blocked { background: rgba(255, 123, 114, 0.16); color: #ffc5c0; }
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
    .stat-value { margin-top: 8px; font-size: 28px; font-weight: 800; }
    .grid { display: grid; grid-template-columns: 1.05fr 0.95fr; gap: 18px; }
    .section { padding: 20px; }
    .section h2 { margin: 0 0 14px; font-size: 18px; }
    .attack-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
    .attack-card {
      border-radius: 18px;
      padding: 16px;
      background: var(--panel-strong);
      border: 1px solid rgba(255,255,255,0.06);
      display: flex;
      flex-direction: column;
      gap: 10px;
      min-height: 210px;
    }
    .attack-title { display:flex; align-items:center; justify-content: space-between; gap: 12px; }
    .attack-title strong { font-size: 16px; }
    .attack-desc { color: var(--muted); line-height: 1.55; font-size: 14px; }
    .attack-meta { display:flex; gap: 8px; flex-wrap: wrap; }
    .attack-actions { display:flex; gap: 10px; margin-top: auto; flex-wrap: wrap; }
    .btn, .btn-secondary, .btn-danger {
      border: 0;
      border-radius: 12px;
      padding: 10px 14px;
      font-weight: 700;
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      transition: transform 0.12s ease, opacity 0.12s ease;
    }
    .btn { background: linear-gradient(135deg, #7aa7ff, #4ed3a3); color: #05101b; }
    .btn-danger { background: rgba(255, 123, 114, 0.14); color: #ffc5c0; border: 1px solid rgba(255, 123, 114, 0.24); }
    .btn-secondary { background: rgba(255,255,255,0.06); color: var(--text); border: 1px solid rgba(255,255,255,0.1); }
    .btn:hover, .btn-secondary:hover, .btn-danger:hover { transform: translateY(-1px); }
    .sessions { display: grid; gap: 12px; }
    .session-row {
      border-radius: 16px;
      padding: 14px 16px;
      border: 1px solid rgba(255,255,255,0.07);
      background: rgba(255,255,255,0.03);
      display: grid;
      gap: 10px;
    }
    .session-header { display:flex; justify-content: space-between; gap: 12px; align-items: center; }
    .session-id { font-weight: 800; }
    .session-actions { display:flex; flex-wrap: wrap; gap: 8px; }
    .history { display:grid; gap: 12px; }
    .history-item {
      border-radius: 16px;
      border: 1px solid rgba(255,255,255,0.07);
      background: rgba(255,255,255,0.03);
      padding: 14px 16px;
    }
    .history-top { display:flex; justify-content: space-between; gap: 12px; align-items: center; }
    .history-title { font-weight: 800; }
    .history-body { margin-top: 8px; color: #dce6fb; line-height: 1.55; font-size: 14px; white-space: pre-wrap; }
    .history-meta { color: var(--muted); font-size: 12px; }
    .empty {
      border-radius: 16px;
      border: 1px dashed rgba(255,255,255,0.16);
      color: var(--muted);
      text-align: center;
      padding: 22px;
    }
    .provision-card {
      margin-top: 14px;
      padding: 16px;
      border-radius: 18px;
      background: rgba(255,255,255,0.03);
      border: 1px solid rgba(255,255,255,0.06);
      display: grid;
      gap: 12px;
    }
    .field { display:grid; gap: 8px; }
    .field label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.12em; }
    .field input {
      width: 100%;
      background: rgba(4, 8, 14, 0.8);
      border: 1px solid rgba(255,255,255,0.09);
      border-radius: 12px;
      padding: 12px 14px;
      color: var(--text);
      outline: none;
    }
    .result {
      margin-top: 12px;
      padding: 14px 16px;
      border-radius: 16px;
      border: 1px solid rgba(255,255,255,0.08);
      background: rgba(255,255,255,0.03);
      color: var(--text);
    }
    .result.success { border-color: rgba(78, 211, 163, 0.24); background: rgba(78, 211, 163, 0.08); }
    .result.warning { border-color: rgba(255, 203, 107, 0.24); background: rgba(255, 203, 107, 0.08); }
    .result.error { border-color: rgba(255, 123, 114, 0.24); background: rgba(255, 123, 114, 0.08); }
    .footer-note { color: var(--muted); font-size: 13px; margin-top: 12px; }
    @media (max-width: 1080px) {
      .hero, .grid { grid-template-columns: 1fr; }
      .attack-grid { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <div class="card hero-copy">
        <span class="eyebrow">Attack Console</span>
        <h1>Exercise the network and watch the defenses fire</h1>
        <p class="subtitle">This dashboard is organized from the attacker's perspective. Provision a controlled device, open a session, and launch attacks from the list below. The hub dashboard at <a href="http://localhost:8080" style="color:#cfe0ff;">localhost:8080</a> will show what was blocked and why.</p>
        <div class="pillrow">
          <span class="pill stage1">Stage 1 handshake</span>
          <span class="pill stage2">Stage 2 telemetry</span>
          <span class="pill defended">Defended outcome</span>
          <span class="pill blocked">Blocked outcome</span>
        </div>
        <div class="provision-card">
          <form method="post" action="/provision" style="display:grid; gap:12px;">
            <div class="field">
              <label for="device_id">Attack device ID</label>
              <input id="device_id" name="device_id" value="attacker_01" />
            </div>
            <div style="display:flex; gap:10px; flex-wrap:wrap;">
              <button class="btn" type="submit">Provision attack device</button>
              <a class="btn-secondary" href="/">Refresh console</a>
            </div>
          </form>
          <div class="footer-note">Provisioning attempts are useful for testing registry defenses. If the registry mount is read-only, the hub should reject unauthorized writes.</div>
        </div>
      </div>
      <div class="card stats">
        <div class="stat">
          <div class="stat-label">Active sessions</div>
          <div class="stat-value">{{ sessions|length }}</div>
        </div>
        <div class="stat">
          <div class="stat-label">Attacks tried</div>
          <div class="stat-value">{{ attack_log|length }}</div>
        </div>
        <div class="stat">
          <div class="stat-label">Defended</div>
          <div class="stat-value">{{ defended_count }}</div>
        </div>
        <div class="stat">
          <div class="stat-label">Blocked</div>
          <div class="stat-value">{{ blocked_count }}</div>
        </div>
      </div>
    </div>

    <div class="grid">
      <div class="card section">
        <h2>Attack List</h2>
        <div class="attack-grid">
          {% for attack in attack_catalog %}
          <div class="attack-card">
            <div class="attack-title">
              <strong>{{ attack.name }}</strong>
              <span class="pill attack">{{ attack.category }}</span>
            </div>
            <div class="attack-desc">{{ attack.description }}</div>
            <div class="attack-meta">
              {% for tag, css in attack.tags %}
                <span class="pill {{ css }}">{{ tag }}</span>
              {% endfor %}
            </div>
            <div class="attack-actions">
              <a class="btn-danger" href="/attack/{{ attack.attack_type }}/attacker_01">{{ attack.button }}</a>
            </div>
          </div>
          {% endfor %}
        </div>
      </div>

      <div class="card section">
        <h2>Attack Sessions</h2>
        <div class="sessions">
          {% if sessions %}
            {% for did, session in sessions.items() %}
            <div class="session-row">
              <div class="session-header">
                <div>
                  <div class="session-id">{{ did }}</div>
                  <div class="history-meta">Handshake completed: {{ 'yes' if session.connected else 'no' }}</div>
                </div>
                <span class="pill {{ 'defended' if session.connected else 'blocked' }}">{{ 'session ready' if session.connected else 'not ready' }}</span>
              </div>
              <div class="session-actions">
                <a class="btn" href="/handshake/{{ did }}">Handshake</a>
                <a class="btn-secondary" href="/send/{{ did }}">Valid telemetry</a>
                <a class="btn-danger" href="/attack/replay/{{ did }}">Replay</a>
                <a class="btn-danger" href="/attack/tamper/{{ did }}">Tamper</a>
                <a class="btn-danger" href="/attack/stale/{{ did }}">Stale timestamp</a>
                <a class="btn-danger" href="/attack/lowcounter/{{ did }}">Low counter</a>
              </div>
            </div>
            {% endfor %}
          {% else %}
            <div class="empty">No attack sessions yet. Provision a device and start a handshake.</div>
          {% endif %}
        </div>
      </div>
    </div>

    <div style="margin-top:18px;" class="card section">
      <h2>Attack Outcomes</h2>
      <div class="history">
        {% if attack_log %}
          {% for item in attack_log|reverse %}
          <div class="history-item">
            <div class="history-top">
              <div class="history-title">{{ item.title }}</div>
              <div class="history-meta">{{ item.timestamp }}</div>
            </div>
            <div class="attack-meta" style="margin-top:8px; display:flex; gap:8px; flex-wrap:wrap;">
              <span class="pill attack">{{ item.attack_type }}</span>
              <span class="pill {{ 'defended' if item.outcome == 'defended' else 'blocked' }}">{{ item.outcome }}</span>
              {% if item.device_id %}<span class="pill stage1">{{ item.device_id }}</span>{% endif %}
            </div>
            <div class="history-body">{{ item.message }}</div>
          </div>
          {% endfor %}
        {% else %}
          <div class="empty">Attack results will appear here after you launch one of the tests above.</div>
        {% endif %}
      </div>
    </div>

    {% if flash_message %}
    <div class="result {{ flash_kind }}">{{ flash_message }}</div>
    {% endif %}
  </div>
</body>
</html>
"""


def load_registry() -> dict:
    if not os.path.exists(SHARED_REG):
        return {}
    with open(SHARED_REG, "r", encoding="utf-8") as f:
        content = f.read().strip()
        if not content:
            return {}
        return json.loads(content)


def save_registry(reg: dict) -> None:
    with open(SHARED_REG, "w", encoding="utf-8") as f:
        json.dump(reg, f, indent=2)


def create_keypair(device_id: str) -> tuple[str, str]:
    key = RSA.generate(2048)
    priv = key.export_key()
    pub = key.publickey().export_key().decode("utf-8")
    priv_path = os.path.join("/app", f"{device_id}_private.pem")
    with open(priv_path, "wb") as f:
        f.write(priv)
    return priv_path, pub


def send_json(writer, payload: dict) -> None:
    writer.write((json.dumps(payload) + "\n").encode())
    writer.flush()


def recv_json(reader) -> dict:
    line = reader.readline()
    if not line:
        raise ConnectionError("closed")
    return json.loads(line.decode())


def tcp_handshake(device_id: str, priv_path: str) -> None:
    connection = socket.create_connection((HUB_HOST, HUB_PORT), timeout=5)
    reader = connection.makefile("rb")
    writer = connection.makefile("wb")

    send_json(writer, {"type": "hello", "device_id": device_id})
    challenge = recv_json(reader)
    nonce = base64.b64decode(challenge["nonce"])

    with open(priv_path, "rb") as f:
        private_key = RSA.import_key(f.read())

    signature = pkcs1_15.new(private_key).sign(SHA256.new(nonce))
    send_json(
        writer,
        {
            "type": "challenge_response",
            "device_id": device_id,
            "signature": base64.b64encode(signature).decode(),
        },
    )

    session_message = recv_json(reader)
    encrypted_session_key = base64.b64decode(session_message["encrypted_session_key"])
    session_key = PKCS1_OAEP.new(private_key).decrypt(encrypted_session_key)

    sessions[device_id] = {
        "socket": connection,
        "reader": reader,
        "writer": writer,
        "session_key": session_key,
        "counter": 1,
        "last_packet": None,
        "connected": True,
    }


def log_attack(device_id: str, attack_type: str, title: str, message: str, outcome: str) -> None:
    attack_log.append(
        {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "device_id": device_id,
            "attack_type": attack_type,
            "title": title,
            "message": message,
            "outcome": outcome,
        }
    )
    del attack_log[:-200]


def send_telemetry(device_id: str, tamper: bool = False, stale: bool = False, lowcounter: bool = False) -> dict:
    session = sessions.get(device_id)
    if not session:
        raise RuntimeError("no session")

    session_key = session["session_key"]
    counter = session["counter"]
    if lowcounter:
        counter = max(1, counter - 2)

    payload = {"temperature": 99.9, "humidity": 1}
    plaintext = json.dumps(payload, separators=(",", ":")).encode()
    iv = os.urandom(16)
    cipher = AES.new(session_key, AES.MODE_CBC, iv=iv)
    encrypted = cipher.encrypt(pad(plaintext, AES.block_size))

    if tamper:
        modified = bytearray(encrypted)
        modified[0] ^= 0xFF
        encrypted = bytes(modified)

    timestamp_value = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if stale:
        timestamp_value = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat().replace("+00:00", "Z")

    packet = {
        "type": "telemetry_packet",
        "device_id": device_id,
        "encrypted_payload": base64.b64encode(encrypted).decode(),
        "iv": base64.b64encode(iv).decode(),
        "hash": SHA256.new(encrypted).hexdigest(),
        "timestamp": timestamp_value,
        "counter": counter,
    }

    send_json(session["writer"], packet)
    session["counter"] = session["counter"] + 1
    session["last_packet"] = packet
    return packet


def result_outcome(message: str) -> str:
    lowered = message.lower()
    if any(token in lowered for token in ["error", "failed", "reject", "closed", "blocked"]):
        return "blocked"
    return "defended"


@app.route("/")
def index():
    flash_message = request.args.get("msg")
    flash_kind = request.args.get("kind", "success")

    session_view = {}
    for device_id, session in sessions.items():
        session_view[device_id] = type("SessionView", (), {"connected": bool(session.get("connected"))})()

    defended_count = sum(1 for item in attack_log if item["outcome"] == "defended")
    blocked_count = sum(1 for item in attack_log if item["outcome"] == "blocked")

    return render_template(
      "attack_console.html",
        sessions=session_view,
        attack_log=attack_log,
        defended_count=defended_count,
        blocked_count=blocked_count,
        attack_catalog=ATTACK_CATALOG,
        flash_message=flash_message,
        flash_kind=flash_kind,
    )


@app.route("/provision", methods=["POST"])
def provision():
    device_id = request.form.get("device_id") or "attacker_01"
    _, pub = create_keypair(device_id)

    try:
        reg = load_registry()
        reg[device_id] = {"public_key": pub}
        save_registry(reg)
        msg = f"Provisioned {device_id} and updated the registry."
        kind = "success"
    except Exception as exc:
        msg = f"Provisioned {device_id}, but registry write was blocked as expected: {exc}"
        kind = "warning"

    outcome = result_outcome(msg)
    log_attack(device_id, "provisioning", "Provision attack device", msg, outcome)
    return redirect(url_for("index", msg=msg, kind=kind))


@app.route("/handshake/<device_id>")
def handshake(device_id):
    priv_path = os.path.join("/app", f"{device_id}_private.pem")
    if not os.path.exists(priv_path):
        msg = f"No private key for {device_id}. Provision first."
        log_attack(device_id, "handshake", "Handshake failed", msg, "blocked")
        return redirect(url_for("index", msg=msg, kind="error"))

    try:
        tcp_handshake(device_id, priv_path)
        msg = f"Handshake completed for {device_id}. The hub accepted the nonce challenge and issued a session key."
        log_attack(device_id, "handshake", "Handshake completed", msg, "defended")
        return redirect(url_for("index", msg=msg, kind="success"))
    except Exception as exc:
        msg = f"Handshake failed for {device_id}: {exc}"
        log_attack(device_id, "handshake", "Handshake failed", msg, "blocked")
        return redirect(url_for("index", msg=msg, kind="error"))


def run_attack(device_id: str, attack_type: str):
    if attack_type == "send":
        send_telemetry(device_id)
        msg = f"Valid telemetry sent for {device_id}. Hub should accept and decrypt it."
        title = "Valid telemetry"
        outcome = "defended"
    elif attack_type == "replay":
        session = sessions.get(device_id)
        if not session or not session.get("last_packet"):
            raise RuntimeError("No last packet to replay")
        send_json(session["writer"], session["last_packet"])
        msg = "Replay packet sent. The hub should reject it because the counter is not strictly increasing or the timestamp is stale."
        title = "Replay attack"
        outcome = "defended"
    elif attack_type == "tamper":
        send_telemetry(device_id, tamper=True)
        msg = "Tampered encrypted payload sent. The hub should reject it on hash mismatch."
        title = "Tamper attack"
        outcome = "defended"
    elif attack_type == "stale":
        send_telemetry(device_id, stale=True)
        msg = "Stale timestamp sent. The hub should reject it as outside the freshness window."
        title = "Stale timestamp attack"
        outcome = "defended"
    elif attack_type == "lowcounter":
        send_telemetry(device_id, lowcounter=True)
        msg = "Low counter packet sent. The hub should reject it because the sequence number did not increase."
        title = "Counter rollback attack"
        outcome = "defended"
    elif attack_type == "mitm":
        device_id = device_id or "attacker_01"
        _, pub = create_keypair(device_id)
        try:
            reg = load_registry()
            reg[device_id] = {"public_key": pub}
            save_registry(reg)
            msg = "MITM key substitution unexpectedly wrote to the registry. Hardened setups should prevent this."
            title = "MITM registry injection"
            outcome = "blocked"
        except Exception as exc:
            msg = f"MITM registry injection blocked: {exc}"
            title = "MITM registry injection"
            outcome = "blocked"
    elif attack_type == "ddos":
        # Low-risk burst to exercise hub rate limiting without generating a sustained flood.
        attempts = []
        for _ in range(48):
            try:
                sock = socket.create_connection((HUB_HOST, HUB_PORT), timeout=0.35)
                sock.sendall(b'{"type":"hello","device_id":"attacker_01"}\n')
                attempts.append("connected")
                sock.close()
            except Exception:
                attempts.append("blocked")
        msg = f"Connection storm burst completed with {attempts.count('connected')} successful opens and {attempts.count('blocked')} blocked attempts. The hub rate limiter should record the pressure and defend the service."
        title = "Connection storm"
        outcome = "defended"
    else:
        raise RuntimeError(f"Unknown attack type: {attack_type}")

    return title, msg, outcome


@app.route("/attack/<attack_type>/<device_id>")
def attack(attack_type, device_id):
    try:
        title, msg, outcome = run_attack(device_id, attack_type)
        log_attack(device_id, attack_type, title, msg, outcome)
        kind = "success" if outcome == "defended" else "warning"
        return redirect(url_for("index", msg=msg, kind=kind))
    except Exception as exc:
        msg = f"Attack {attack_type} failed for {device_id}: {exc}"
        log_attack(device_id, attack_type, f"{attack_type} failed", msg, "blocked")
        return redirect(url_for("index", msg=msg, kind="error"))


@app.route("/send/<device_id>")
def send(device_id):
    return redirect(url_for("attack", attack_type="send", device_id=device_id))


@app.route("/replay/<device_id>")
def replay(device_id):
    return redirect(url_for("attack", attack_type="replay", device_id=device_id))


@app.route("/tamper/<device_id>")
def tamper(device_id):
    return redirect(url_for("attack", attack_type="tamper", device_id=device_id))


@app.route("/stale/<device_id>")
def stale(device_id):
    return redirect(url_for("attack", attack_type="stale", device_id=device_id))


@app.route("/lowcounter/<device_id>")
def lowcounter(device_id):
    return redirect(url_for("attack", attack_type="lowcounter", device_id=device_id))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9000)