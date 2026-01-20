from flask import Flask, render_template, request, send_file
import requests, re, csv, io, json, subprocess, os
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from datetime import datetime

from dotenv import load_dotenv
load_dotenv()

from groq import Groq
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

# ================= CONFIG =================
GROQ_API_KEY = os.getenv("GROQ_API_KEY")
if not GROQ_API_KEY:
    raise RuntimeError("GROQ_API_KEY missing")

client = Groq(api_key=GROQ_API_KEY)

app = Flask(__name__, static_folder="static")

# 🔐 In-memory scan cache (VERY IMPORTANT FIX)
SCAN_CACHE = {}

# ================= URL DISCOVERY =================
def discover_urls(base_url):
    urls = set()
    try:
        res = requests.get(base_url, timeout=10)
        soup = BeautifulSoup(res.text, "html.parser")
        for a in soup.find_all("a", href=True):
            full = urljoin(base_url, a["href"])
            if full.startswith(base_url):
                urls.add(full)
    except:
        pass
    return list(urls)[:10]

# ================= LOCAL SCAN =================
def scan_url(url):
    findings = {}
    try:
        r = requests.get(url, timeout=5)

        if re.search(r"sql|mysql|syntax error", r.text, re.I):
            findings["SQL Injection"] = "SQL error patterns detected"

        if "<script>" in r.text.lower():
            findings["XSS"] = "Script reflected in response"

        if not url.startswith("https"):
            findings["Insecure Configuration"] = "HTTPS not enforced"

        if "Strict-Transport-Security" not in r.headers:
            findings["Cryptographic Failures"] = "HSTS missing"

        if requests.get(urljoin(url, "/admin"), timeout=5).status_code == 200:
            findings["Broken Access Control"] = "Admin page accessible"

    except:
        pass

    return findings

# ================= AI ANALYSIS (GROQ) =================
def ai_analyze_site(findings):
    if not findings:
        return {}

    prompt = f"""
You are a cybersecurity expert.

Return ONLY valid JSON.
Do not add explanations.

Format:
{{
  "URL": {{
    "Vulnerability": {{
      "ranking": 1-10,
      "risk": "Critical | High | Medium | Low",
      "owasp": "OWASP Top 10 category",
      "mitigation": "Fix recommendation"
    }}
  }}
}}

Input:
{json.dumps(findings, indent=2)}
"""

    res = client.chat.completions.create(
        model="llama-3.1-8b-instant",
        messages=[{"role": "user", "content": prompt}],
        temperature=0
    )

    text = res.choices[0].message.content
    start, end = text.find("{"), text.rfind("}") + 1
    return json.loads(text[start:end])

# ================= ROUTES =================
@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    target = request.form.get("url").strip()

    urls = discover_urls(target)
    raw = {u: scan_url(u) for u in urls if scan_url(u)}

    ai_results = ai_analyze_site(raw)

    # ✅ CACHE RESULTS
    SCAN_CACHE[target] = {
        "urls": urls,
        "results": ai_results
    }

    return render_template("index.html", results={
        "target": target,
        "urls": urls,
        "vulnerabilities": ai_results
    })

# ================= PDF =================
@app.route("/download/pdf", methods=["POST"])
def download_pdf():
    target = request.form.get("url")
    data = SCAN_CACHE.get(target)

    if not data:
        return "No scan data found", 400

    ai_results = data["results"]

    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter
    y = height - 50

    pdf.setFont("Helvetica-Bold", 16)
    pdf.drawString(40, y, "AI Vulnerability Scan Report")
    y -= 30

    pdf.setFont("Helvetica", 12)
    pdf.drawString(40, y, f"Target: {target}")
    y -= 20
    pdf.drawString(40, y, f"Date: {datetime.now()}")
    y -= 30

    for url, vulns in ai_results.items():
        pdf.setFont("Helvetica-Bold", 12)
        pdf.drawString(40, y, f"URL: {url}")
        y -= 15

        for v, d in vulns.items():
            pdf.setFont("Helvetica", 11)
            pdf.drawString(60, y, f"{v}")
            y -= 15
            pdf.drawString(80, y, f"Rank: {d['ranking']} | Risk: {d['risk']}")
            y -= 15
            pdf.drawString(80, y, f"OWASP: {d['owasp']}")
            y -= 15
            pdf.drawString(80, y, f"Mitigation: {d['mitigation']}")
            y -= 25

        y -= 10
        if y < 100:
            pdf.showPage()
            y = height - 50

    pdf.save()
    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="VulneraLens_Report.pdf",
        mimetype="application/pdf"
    )

# ================= CSV =================
@app.route("/download/csv", methods=["POST"])
def download_csv():
    target = request.form.get("url")
    data = SCAN_CACHE.get(target)

    if not data:
        return "No scan data found", 400

    ai_results = data["results"]

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["URL","Vulnerability","Rank","Risk","OWASP","Mitigation"])

    for url, vulns in ai_results.items():
        for v, d in vulns.items():
            writer.writerow([url, v, d["ranking"], d["risk"], d["owasp"], d["mitigation"]])

    return send_file(
        io.BytesIO(buf.getvalue().encode()),
        as_attachment=True,
        download_name="VulneraLens_Report.csv",
        mimetype="text/csv"
    )

# ================= RUN =================
if __name__ == "__main__":
    app.run(debug=True)
