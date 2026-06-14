import json
import threading
from flask import Flask, jsonify, render_template_string

from .sniffer import PacketSniffer


def create_dashboard_app(sniffer: PacketSniffer) -> Flask:
    app = Flask(__name__)

    @app.route("/")
    def index():
        return render_template_string(
            """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Packet Sniffer Dashboard</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 0; padding: 1rem; background: #f8f9fb; }
    header { margin-bottom: 1rem; }
    .card { background: white; border-radius: 8px; box-shadow: 0 1px 4px rgba(0,0,0,0.12); margin-bottom: 1rem; padding: 1rem; }
    .grid { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); }
    pre { white-space: pre-wrap; word-break: break-word; }
  </style>
</head>
<body>
  <header>
    <h1>Packet Sniffer Dashboard</h1>
    <p>Live capture stats, protocol counts, top IP hosts, and alerts.</p>
  </header>
  <div class="grid">
    <section class="card">
      <h2>Capture Summary</h2>
      <pre id="summary">Loading...</pre>
    </section>
    <section class="card">
      <h2>Top IPs</h2>
      <pre id="top_ips">Loading...</pre>
    </section>
    <section class="card">
      <h2>Protocol Counts</h2>
      <pre id="protocol_counts">Loading...</pre>
    </section>
    <section class="card">
      <h2>Alerts</h2>
      <pre id="alerts">Loading...</pre>
    </section>
  </div>
  <script>
    async function refresh() {
      const [summaryRes, alertsRes] = await Promise.all([
        fetch('/api/summary'),
        fetch('/api/alerts'),
      ]);
      const summary = await summaryRes.json();
      const alerts = await alertsRes.json();
      document.getElementById('summary').textContent = JSON.stringify(summary, null, 2);
      document.getElementById('protocol_counts').textContent = JSON.stringify(summary.protocol_counts, null, 2);
      document.getElementById('top_ips').textContent = JSON.stringify(summary.top_ips, null, 2);
      document.getElementById('alerts').textContent = JSON.stringify(alerts, null, 2);
    }
    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>
""",
        )

    @app.route("/api/summary")
    def summary():
        return jsonify(sniffer.get_summary())

    @app.route("/api/alerts")
    def alerts():
        return jsonify(sniffer.detector.get_recent_alerts(50))

    def run_app(port: int) -> None:
        app.run(host="0.0.0.0", port=port, debug=False, threaded=True)

    app.run_app = run_app  # type: ignore[attr-defined]
    return app
