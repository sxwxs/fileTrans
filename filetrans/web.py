from __future__ import annotations

import hashlib
import re
import threading
import time
import uuid

from .client import ClientConfig, client_get, client_put, remote_hash, remote_list
from .config import append_operation_log, load_host_entries, save_host_entry
from .protocol import MAX_WORKERS
from .transfer import human_size

OP_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_OPERATIONS = 200


def saved_host_id(host: str, port: str | int) -> str:
    """Opaque, stable handle for a saved host.

    The web UI has no authentication and can be bound beyond loopback, so the saved
    tokens must never leave the process. The click-to-fill feature sends this id back
    instead and the token is looked up server-side.
    """
    return hashlib.sha256(f"{host}:{port}".encode("utf-8")).hexdigest()[:16]


def _saved_host_entry(host_id: str) -> dict[str, str] | None:
    for entry in load_host_entries():
        if saved_host_id(entry["host"], entry["port"]) == host_id:
            return entry
    return None


def _check_port(value: int) -> int:
    # Parsing an integer does not make it a port; an out-of-range value would be reported
    # as a background failure instead of the promised 400.
    if not 1 <= value <= 65535:
        raise ValueError(f"port must be between 1 and 65535: {value}")
    return value


def create_app():
    """Build the Flask application; raises RuntimeError when flask is missing."""
    try:
        from flask import Flask, jsonify, redirect, render_template_string, request, url_for
    except ImportError as exc:
        raise RuntimeError("flask is not installed; install it to use `ft web`") from exc

    app = Flask(__name__)
    operations: dict[str, dict] = {}
    operations_lock = threading.Lock()

    def update_operation(op_id: str, payload: dict) -> None:
        with operations_lock:
            current = operations.setdefault(op_id, {})
            current.update(payload)
            current["updated_at"] = time.time()
            while len(operations) > MAX_OPERATIONS:
                oldest = next(iter(operations))
                if oldest == op_id:
                    break
                operations.pop(oldest, None)

    def operation_field(op_id: str, key: str, default=None):
        with operations_lock:
            return operations.get(op_id, {}).get(key, default)

    def start_operation(form) -> str:
        op_id = uuid.uuid4().hex
        try:
            port_value = _check_port(int(form["port"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid port: {exc}") from exc
        host_value = form["host"].strip()
        token = (form.get("token") or "").strip()
        saved_id = (form.get("saved_host") or "").strip()
        if saved_id:
            # The handle selects the whole entry, not just its token: taking the endpoint
            # from the form instead would let a forged POST pair a saved token with an
            # attacker-controlled host and have the client authenticate there.
            entry = _saved_host_entry(saved_id)
            if entry is None:
                raise ValueError("unknown saved host")
            host_value = entry["host"]
            port_value = _check_port(int(entry["port"]))
            token = token or entry["token"]
        if not token:
            raise ValueError("token is required")
        config = ClientConfig(
            host=host_value,
            port=port_value,
            token=token,
            use_tls=not bool(form.get("not_safe")),
            fingerprint=(form.get("fingerprint") or "").strip() or None,
        )
        mode = form["mode"]
        source = form.get("source", "").strip()
        target = form.get("target", "").strip()
        offset = int(form.get("offset") or 0)
        length = form.get("length")
        length = int(length) if length else None
        workers = int(form.get("workers") or 4)
        block_size = int(form.get("block_size") or 4 * 1024 * 1024)
        # One thread and several per-worker lists are allocated per worker, from an
        # unauthenticated request, so the bound has to be enforced before the operation
        # is created rather than by the remote server.
        if workers < 1 or workers > MAX_WORKERS:
            raise ValueError(f"workers must be between 1 and {MAX_WORKERS}")
        if block_size < 1:
            raise ValueError("block size must be positive")
        update_operation(
            op_id,
            {
                "id": op_id,
                "mode": mode,
                "host": config.host,
                "port": config.port,
                "started_at": time.time(),
                "status": "running",
                "blocks": [],
                "done_bytes": 0,
                "file_size": 0,
                "avg_speed": 0,
                "worker_done": [],
                "worker_avg_speeds": [],
                "worker_block_indexes": [],
                "worker_block_totals": [],
                "worker_lengths": [],
                "message": "",
            },
        )

        def runner() -> None:
            try:
                if mode == "get":
                    result = client_get(
                        config,
                        source,
                        target or None,
                        workers=workers,
                        block_size=block_size,
                        reporter=False,
                        snapshot_hook=lambda snap: update_operation(op_id, snap),
                    )
                elif mode == "put":
                    result = client_put(
                        config,
                        source,
                        target or None,
                        workers=workers,
                        block_size=block_size,
                        reporter=False,
                        snapshot_hook=lambda snap: update_operation(op_id, snap),
                    )
                elif mode == "list":
                    result = {"entries": remote_list(config, target or source or ".")}
                elif mode == "hash":
                    result = remote_hash(config, source or target, offset=offset, length=length)
                else:
                    raise RuntimeError(f"unsupported mode: {mode}")
                update_operation(op_id, {"status": "done", "finished_at": time.time(), "result": result, "message": "completed"})
                append_operation_log(
                    {
                        "id": op_id,
                        "mode": mode,
                        "host": config.host,
                        "port": config.port,
                        "source": source,
                        "target": target,
                        "success": True,
                        "started_at": operation_field(op_id, "started_at"),
                        "finished_at": time.time(),
                    }
                )
            except Exception as exc:
                update_operation(op_id, {"status": "error", "finished_at": time.time(), "message": str(exc)})
                append_operation_log(
                    {
                        "id": op_id,
                        "mode": mode,
                        "host": config.host,
                        "port": config.port,
                        "source": source,
                        "target": target,
                        "success": False,
                        "error": str(exc),
                        "started_at": operation_field(op_id, "started_at"),
                        "finished_at": time.time(),
                    }
                )

        threading.Thread(target=runner, daemon=True).start()
        return op_id

    @app.route("/")
    def index():
        with operations_lock:
            ops = [dict(item) for item in reversed(list(operations.values()))]
        return render_template_string(
            TEMPLATE,
            hosts=[dict(entry, id=saved_host_id(entry["host"], entry["port"])) for entry in load_host_entries()],
            operations=ops[:20],
            human_size=human_size,
            time=time,
        )

    @app.post("/hosts")
    def add_host():
        # host and token were read outside the guard before, so a request missing either
        # raised a KeyError and came back as a 500 instead of the intended 400.
        try:
            host_value = request.form["host"]
            token_value = request.form["token"]
            port_value = _check_port(int(request.form["port"]))
            save_host_entry(host_value, port_value, token_value, request.form.get("note", ""))
        except (KeyError, ValueError) as exc:
            return f"invalid request: {exc}", 400
        return redirect(url_for("index"))

    @app.post("/ops")
    def create_operation():
        try:
            op_id = start_operation(request.form)
        except (KeyError, ValueError) as exc:
            return f"invalid request: {exc}", 400
        return redirect(url_for("view_operation", op_id=op_id))

    @app.get("/ops/<op_id>")
    def view_operation(op_id: str):
        if not OP_ID_RE.match(op_id):
            return "invalid operation id", 404
        return render_template_string(OP_TEMPLATE, op_id=op_id)

    @app.get("/api/ops/<op_id>")
    def operation_json(op_id: str):
        if not OP_ID_RE.match(op_id):
            return jsonify({"ok": False, "error": "invalid operation id"}), 404
        with operations_lock:
            payload = operations.get(op_id)
            payload = dict(payload) if payload is not None else None
        if payload is None:
            return jsonify({"ok": False, "error": "operation not found"}), 404
        return jsonify({"ok": True, "operation": payload})

    return app


def run_web(host: str = "127.0.0.1", port: int = 8080) -> None:
    create_app().run(host=host, port=port, debug=False)


TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>filetrans</title>
  <style>
    :root { --bg: #f1eadf; --ink: #1d2430; --card: #fffaf1; --accent: #136f63; --warn: #efb700; --wait: #8d99ae; }
    body { margin: 0; font-family: Georgia, "Noto Serif SC", serif; background: radial-gradient(circle at top, #fffaf1, var(--bg)); color: var(--ink); }
    main { max-width: 1100px; margin: 0 auto; padding: 24px; }
    h1, h2 { margin: 0 0 12px; letter-spacing: 0.04em; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 18px; }
    .card { background: var(--card); border: 1px solid rgba(29,36,48,0.15); border-radius: 18px; padding: 18px; box-shadow: 0 12px 28px rgba(29,36,48,0.08); }
    label { display: block; margin: 10px 0 4px; font-size: 0.92rem; }
    input, select, button { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 10px; border: 1px solid rgba(29,36,48,0.2); background: white; }
    button { background: var(--accent); color: white; border: none; cursor: pointer; margin-top: 14px; }
    table { width: 100%; border-collapse: collapse; }
    td, th { text-align: left; padding: 6px; border-bottom: 1px solid rgba(29,36,48,0.08); }
    a { color: var(--accent); text-decoration: none; }
    tr.host-row { cursor: pointer; }
    tr.host-row:focus { outline: 2px solid var(--accent); outline-offset: -2px; }
    tr.host-row:hover { background: rgba(19,111,99,0.08); }
    tr.host-row.selected { background: rgba(19,111,99,0.16); }
    .hint { font-size: 0.85rem; color: rgba(29,36,48,0.65); margin: 8px 0 0; }
  </style>
</head>
<body>
  <main>
    <h1>filetrans</h1>
    <div class="grid">
      <section class="card">
        <h2>Saved Hosts</h2>
        <form method="post" action="/hosts">
          <label>Host</label><input name="host" value="127.0.0.1" required>
          <label>Port</label><input name="port" value="14605" required>
          <label>Token</label><input name="token" required>
          <label>Note</label><input name="note">
          <button type="submit">Save Host</button>
        </form>
        <table>
          <tr><th>Host</th><th>Port</th><th>Note</th></tr>
          {% for host in hosts %}
          <tr class="host-row"
              tabindex="0"
              role="button"
              aria-label="Use saved host {{ host.host }}:{{ host.port }}"
              data-host="{{ host.host }}"
              data-port="{{ host.port }}"
              data-host-id="{{ host.id }}"
              title="Click or press Enter to fill the operation form">
            <td>{{ host.host }}</td><td>{{ host.port }}</td><td>{{ host.note }}</td>
          </tr>
          {% endfor %}
        </table>
        <p class="hint">Click a row (or focus it and press Enter) to use its saved host and token; the token itself is never sent to the browser.</p>
      </section>
      <section class="card">
        <h2>Operation</h2>
        <form method="post" action="/ops">
          <label>Mode</label>
          <select name="mode">
            <option value="get">get</option>
            <option value="put">put</option>
            <option value="list">list</option>
            <option value="hash">hash</option>
          </select>
          <label>Host</label><input id="op-host" name="host" value="127.0.0.1" required>
          <label>Port</label><input id="op-port" name="port" value="14605" required>
          <label>Token</label><input id="op-token" name="token" placeholder="required, or click a saved host">
          <input type="hidden" id="op-saved-host" name="saved_host" value="">
          <label id="source-label">Remote Source Path</label><input id="source-input" name="source" placeholder="/srv/files/movie.mkv">
          <label id="target-label">Local Target Path</label><input id="target-input" name="target" placeholder="./movie.mkv">
          <label>Offset</label><input name="offset" value="0">
          <label>Length</label><input name="length">
          <label>Workers</label><input name="workers" value="4">
          <label>Block Size</label><input name="block_size" value="4194304">
          <label>TLS Fingerprint (optional, sha256)</label><input name="fingerprint" placeholder="pinned automatically on first use">
          <label><input type="checkbox" name="not_safe" value="1" style="width:auto"> not-safe</label>
          <p id="mode-help" style="margin: 10px 0 0; font-size: 0.9rem; color: rgba(29,36,48,0.72);">For `get`, source is read from the remote server and target is written locally.</p>
          <button type="submit">Start</button>
        </form>
      </section>
    </div>
    <section class="card" style="margin-top: 18px;">
      <h2>Recent Operations</h2>
      <table>
        <tr><th>Mode</th><th>Host</th><th>Status</th><th>View</th></tr>
        {% for op in operations %}
        <tr>
          <td>{{ op.mode }}</td>
          <td>{{ op.host }}:{{ op.port }}</td>
          <td>{{ op.status }}</td>
          <td><a href="/ops/{{ op.id }}">{{ op.id[:8] }}</a></td>
        </tr>
        {% endfor %}
      </table>
    </section>
  </main>
  <script>
    const modeSelect = document.querySelector('select[name="mode"]');
    const sourceLabel = document.getElementById('source-label');
    const targetLabel = document.getElementById('target-label');
    const sourceInput = document.getElementById('source-input');
    const targetInput = document.getElementById('target-input');
    const modeHelp = document.getElementById('mode-help');

    function updateModeHelp() {
      const mode = modeSelect.value;
      if (mode === 'get') {
        sourceLabel.textContent = 'Remote Source Path';
        targetLabel.textContent = 'Local Target Path';
        sourceInput.placeholder = '/srv/files/movie.mkv';
        targetInput.placeholder = './movie.mkv';
        modeHelp.textContent = 'For get, source is read from the remote server and target is written locally.';
      } else if (mode === 'put') {
        sourceLabel.textContent = 'Local Source Path';
        targetLabel.textContent = 'Remote Target Path';
        sourceInput.placeholder = './movie.mkv';
        targetInput.placeholder = '/srv/uploads/movie.mkv';
        modeHelp.textContent = 'For put, source is read locally and target is written on the remote server.';
      } else if (mode === 'list') {
        sourceLabel.textContent = 'Optional Path';
        targetLabel.textContent = 'Remote Directory Path';
        sourceInput.placeholder = '';
        targetInput.placeholder = '/srv/files';
        modeHelp.textContent = 'For list, the remote directory path is taken from target, or source if target is empty.';
      } else {
        sourceLabel.textContent = 'Remote Source Path';
        targetLabel.textContent = 'Fallback Path';
        sourceInput.placeholder = '/srv/files/movie.mkv';
        targetInput.placeholder = '';
        modeHelp.textContent = 'For hash, source is read from the remote server. Target is only used if source is empty.';
      }
    }

    modeSelect.addEventListener('change', updateModeHelp);
    updateModeHelp();

    const hostRows = document.querySelectorAll('tr.host-row');
    const opHost = document.getElementById('op-host');
    const opPort = document.getElementById('op-port');
    const opToken = document.getElementById('op-token');
    const opSavedHost = document.getElementById('op-saved-host');
    opToken.addEventListener('input', () => {
      if (opToken.value) { opSavedHost.value = ''; }
    });

    hostRows.forEach((row) => {
      // Rows are focusable and respond to Enter/Space so the feature is reachable
      // without a pointing device.
      row.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          row.click();
        }
      });
      row.addEventListener('click', () => {
        hostRows.forEach((other) => other.classList.remove('selected'));
        row.classList.add('selected');
        opHost.value = row.dataset.host || '';
        opPort.value = row.dataset.port || '';
        // The token stays on the server; only this opaque handle is sent back.
        opSavedHost.value = row.dataset.hostId || '';
        opToken.value = '';
        opToken.placeholder = 'using the saved token';
        opHost.focus({ preventScroll: true });
        opHost.scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
    });
  </script>
</body>
</html>
"""

OP_TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Operation {{ op_id }}</title>
  <style>
    :root { --done: #2a9d8f; --active: #efb700; --pending: #ffffff; --wait: #8d99ae; --ink: #1d2430; --line: rgba(29,36,48,0.15); }
    body { margin: 0; padding: 24px; background: #f1eadf; color: var(--ink); font-family: Georgia, "Noto Serif SC", serif; }
    .card { max-width: 1100px; margin: 0 auto; background: #fffaf1; border-radius: 18px; padding: 18px; border: 1px solid var(--line); box-shadow: 0 12px 28px rgba(29,36,48,0.08); }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-top: 18px; }
    .stat { background: rgba(29,36,48,0.04); border: 1px solid var(--line); border-radius: 14px; padding: 12px; }
    .stat strong { display: block; font-size: 0.82rem; letter-spacing: 0.04em; text-transform: uppercase; color: rgba(29,36,48,0.7); margin-bottom: 6px; }
    .workers { width: 100%; margin-top: 18px; }
    #blocks { display: grid; grid-template-columns: repeat(auto-fill, minmax(12px, 12px)); gap: 4px; margin-top: 18px; }
    .block { width: 12px; height: 12px; border: 1px solid var(--line); background: var(--pending); }
    .done { background: var(--done); }
    .active { background: var(--active); }
    .wait { background: var(--wait); }
    .details-toggle { width: auto; margin-top: 18px; padding: 10px 14px; border-radius: 999px; border: 1px solid var(--line); background: white; color: var(--ink); cursor: pointer; font-family: inherit; }
    .hidden { display: none; }
    pre { white-space: pre-wrap; background: rgba(29,36,48,0.04); padding: 12px; border-radius: 12px; }
  </style>
</head>
<body>
  <section class="card">
    <h1>Operation {{ op_id }}</h1>
    <div id="summary">loading...</div>
    <div id="stats" class="stats"></div>
    <table class="workers">
      <thead>
        <tr><th>Worker</th><th>Downloaded</th><th>Avg speed</th><th>Current speed</th><th>Block ID</th><th>Block progress</th><th>Block ETA</th><th>State</th></tr>
      </thead>
      <tbody id="workers"></tbody>
    </table>
    <div id="blocks"></div>
    <button id="toggle-details" class="details-toggle" type="button">Show details</button>
    <pre id="result" class="hidden"></pre>
  </section>
  <script>
    let previousOp = null;
    let detailsVisible = false;

    function formatBytes(value) {
      const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
      let current = Number(value || 0);
      let unit = units[0];
      for (const candidate of units) {
        unit = candidate;
        if (current < 1024 || candidate === units[units.length - 1]) break;
        current /= 1024;
      }
      return `${current.toFixed(1)}${unit}`;
    }

    function formatRate(value) {
      return `${formatBytes(value)}/s`;
    }

    function formatEta(seconds) {
      if (!Number.isFinite(seconds) || seconds < 0) return 'n/a';
      const total = Math.ceil(seconds);
      const hours = Math.floor(total / 3600);
      const minutes = Math.floor((total % 3600) / 60);
      const secs = total % 60;
      if (hours > 0) return `${hours}h ${minutes}m ${secs}s`;
      if (minutes > 0) return `${minutes}m ${secs}s`;
      return `${secs}s`;
    }

    function formatPercent(done, total) {
      if (!total) return '0.00';
      return ((done || 0) * 100 / total).toFixed(2);
    }

    function workerState(op, index) {
      const total = (op.worker_block_totals || [])[index] || 0;
      if (total > 0) return 'active';
      return op.status === 'done' ? 'done' : 'idle';
    }

    function formatBlockProgress(op, index) {
      const current = (op.worker_lengths || [])[index] || 0;
      const total = (op.worker_block_totals || [])[index] || 0;
      if (!total) return '-';
      return `${formatBytes(current)} / ${formatBytes(total)}`;
    }

    function blockEta(op, index, speed) {
      const current = (op.worker_lengths || [])[index] || 0;
      const total = (op.worker_block_totals || [])[index] || 0;
      if (!total || speed <= 0) return 'n/a';
      return formatEta((total - current) / speed);
    }

    function renderStats(op, overallSpeed) {
      const remaining = Math.max((op.file_size || 0) - (op.done_bytes || 0), 0);
      const avgSpeed = Number(op.avg_speed || 0);
      const overallEta = overallSpeed > 0 ? formatEta(remaining / overallSpeed) : 'n/a';
      const avgEta = avgSpeed > 0 ? formatEta(remaining / avgSpeed) : 'n/a';
      const stats = [
        ['Progress', `${formatPercent(op.done_bytes, op.file_size)}%`],
        ['Downloaded', `${formatBytes(op.done_bytes || 0)} / ${formatBytes(op.file_size || 0)}`],
        ['Current speed', formatRate(overallSpeed)],
        ['Current ETA', overallEta],
        ['Average speed', formatRate(avgSpeed)],
        ['Average ETA', avgEta],
      ];
      document.getElementById('stats').innerHTML = stats
        .map(([label, value]) => `<div class="stat"><strong>${label}</strong><span>${value}</span></div>`)
        .join('');
    }

    function renderWorkers(op, workerSpeeds) {
      const workerDone = op.worker_done || [];
      const workerAvgSpeeds = op.worker_avg_speeds || [];
      const workerBlocks = op.worker_block_indexes || [];
      const rows = workerDone.map((done, index) => {
        const currentSpeed = workerSpeeds[index] || 0;
        const avgSpeed = workerAvgSpeeds[index] || 0;
        const block = workerBlocks[index];
        const blockText = block === null || block === undefined ? '-' : block;
        return `<tr><td>${index}</td><td>${formatBytes(done)}</td><td>${formatRate(avgSpeed)}</td><td>${formatRate(currentSpeed)}</td><td>${blockText}</td><td>${formatBlockProgress(op, index)}</td><td>${blockEta(op, index, currentSpeed)}</td><td>${workerState(op, index)}</td></tr>`;
      });
      document.getElementById('workers').innerHTML = rows.join('') || '<tr><td colspan="8">No worker data</td></tr>';
    }

    document.getElementById('toggle-details').addEventListener('click', () => {
      detailsVisible = !detailsVisible;
      document.getElementById('result').classList.toggle('hidden', !detailsVisible);
      document.getElementById('toggle-details').textContent = detailsVisible ? 'Hide details' : 'Show details';
    });

    async function refresh() {
      const response = await fetch('/api/ops/{{ op_id }}');
      const payload = await response.json();
      if (!payload.ok) {
        document.getElementById('summary').textContent = payload.error;
        return;
      }
      const op = payload.operation;
      const dt = previousOp && op.updated_at && previousOp.updated_at ? Math.max(op.updated_at - previousOp.updated_at, 0) : 0;
      const overallSpeed = dt > 0 ? Math.max((op.done_bytes || 0) - (previousOp.done_bytes || 0), 0) / dt : 0;
      const workerSpeeds = (op.worker_done || []).map((done, index) => {
        if (dt <= 0 || !previousOp || !previousOp.worker_done) return 0;
        return Math.max(done - (previousOp.worker_done[index] || 0), 0) / dt;
      });
      const pct = formatPercent(op.done_bytes, op.file_size);
      document.getElementById('summary').textContent = `${op.mode} ${op.status} ${pct}% ${op.done_bytes || 0}/${op.file_size || 0} bytes ${op.message || ''}`;
      renderStats(op, overallSpeed);
      renderWorkers(op, workerSpeeds);
      const blocks = document.getElementById('blocks');
      blocks.innerHTML = '';
      (op.blocks || []).forEach((value) => {
        const div = document.createElement('div');
        div.className = 'block';
        if (value === 3) div.classList.add('done');
        else if (value === 2) div.classList.add('active');
        else if (value === 1) div.classList.add('wait');
        blocks.appendChild(div);
      });
      document.getElementById('result').textContent = JSON.stringify(op.result || op, null, 2);
      previousOp = op;
      if (op.status === 'running') {
        setTimeout(refresh, 1000);
      }
    }
    refresh();
  </script>
</body>
</html>
"""
