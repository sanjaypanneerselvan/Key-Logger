from flask import Flask, render_template, jsonify, send_file, request
import scanner, os, json, time, logging, io, datetime
from apscheduler.schedulers.background import BackgroundScheduler
from datetime import datetime as dt
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from datetime import datetime, timezone

app = Flask(__name__)
LOG_DIR = os.path.join(os.path.dirname(__file__), 'logs')
os.makedirs(LOG_DIR, exist_ok=True)
LOG_JSON = os.path.join(LOG_DIR, 'scans.json')
LOG_TXT = os.path.join(LOG_DIR, 'scans.log')

logging.basicConfig(filename=LOG_TXT, level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

def load_history():
    if os.path.exists(LOG_JSON):
        with open(LOG_JSON, 'r') as f:
            try:
                return json.load(f)
            except Exception:
                return []
    return []

def save_history(entry):
    history = load_history()
    history.insert(0, entry)
    history = history[:100]
    with open(LOG_JSON, 'w') as f:
        json.dump(history, f, indent=2, default=str)

def run_scan():
    results = scanner.scan_processes()
    suspicious = [r for r in results if r['score'] >= 3]
    summary = {
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'total_scanned': len(results),
        'suspicious_count': len(suspicious),
        'top_suspicious': suspicious[:10]
    }
    save_history(summary)
    logging.info(f"Scan done. Suspicious: {len(suspicious)}")
    return summary

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST','GET'])
def api_scan():
    try:
        summary = run_scan()
        return jsonify({'ok': True, 'summary': summary})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/history')
def api_history():
    return jsonify(load_history())

@app.route('/api/export_report')
def api_export():
    path = LOG_JSON
    if os.path.exists(path):
        return send_file(path, as_attachment=True, download_name='scan_history.json')
    return jsonify({'ok': False, 'error':'No history'}), 404

# ✅ NEW: Export scan history as PDF
@app.route('/api/export_pdf')
def api_export_pdf():
    history = load_history()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("Keylogger Detection Tool — Scan History Report", styles['Title']))
    story.append(Spacer(1, 8))
    story.append(Paragraph(f"Generated: {dt.utcnow().isoformat()}Z", styles['Normal']))
    story.append(Spacer(1, 12))

    if not history:
        story.append(Paragraph("No scan history found.", styles['Normal']))
    else:
        data = [["#", "Timestamp", "Scanned", "Suspicious"]]
        for i, entry in enumerate(history[:100], start=1):
            data.append([
                str(i),
                entry.get('timestamp', 'N/A'),
                str(entry.get('total_scanned', '')),
                str(entry.get('suspicious_count', ''))
            ])
        table = Table(data, colWidths=[30, 220, 80, 80])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0b84ff')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0,0), (-1,0), 8),
            ('GRID', (0,0), (-1,-1), 0.25, colors.grey)
        ]))
        story.append(table)
        story.append(Spacer(1, 14))

        latest = history[0]
        story.append(Paragraph("Latest Scan — Suspicious Processes:", styles['Heading3']))
        top = latest.get('top_suspicious', [])
        if not top:
            story.append(Paragraph("No suspicious processes found.", styles['Normal']))
        else:
            for idx, proc in enumerate(top, start=1):
                name = proc.get('name', 'N/A')
                pid = proc.get('pid', '')
                score = proc.get('score', '')
                reasons = "; ".join(proc.get('reasons', []))
                exe = proc.get('exe', '')
                story.append(Paragraph(f"{idx}. {name} (PID: {pid}) — Score: {score}", styles['Normal']))
                story.append(Paragraph(f"<b>Reasons:</b> {reasons}", styles['Normal']))
                story.append(Paragraph(f"<b>Path:</b> {exe}", styles['Code']))
                story.append(Spacer(1, 6))

    doc.build(story)
    buf.seek(0)
    filename = f"scan_history_{dt.utcnow().strftime('%Y%m%dT%H%M%SZ')}.pdf"
    return send_file(buf, as_attachment=True, download_name=filename, mimetype='application/pdf')

if __name__ == '__main__':
    scheduler = BackgroundScheduler()
    scheduler.add_job(run_scan, 'interval', minutes=30, id='auto_scan', replace_existing=True)
    scheduler.start()
    try:
        app.run(debug=True, host='0.0.0.0', port=5000)
    finally:
        scheduler.shutdown()
