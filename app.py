from flask import Flask, render_template, request, send_file
import requests
import re
import time
import csv
import io
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options
import google.generativeai as genai
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import json
import subprocess
import matplotlib.pyplot as plt
from reportlab.lib.utils import ImageReader
from datetime import datetime

# === Configuration ===
API_KEY ="AIzaSyBeomADbFy7pqjTzKzsnd-CLlyUWuCr3a4"  # Replace with your Gemini API key
genai.configure(api_key=API_KEY)

OWASP_CATEGORIES = {
    "SQL Injection": "A03:2021 - Injection",
    "XSS": "A07:2021 - Cross-Site Scripting (XSS)",
    "Insecure Configuration": "A05:2021 - Security Misconfiguration",
    "Broken Access Control": "A01:2021 - Broken Access Control",
    "Cryptographic Failures": "A02:2021 - Cryptographic Failures",
    "Vulnerable Components": "A06:2021 - Vulnerable and Outdated Components",
    "Security Logging": "A09:2021 - Security Logging and Monitoring Failures"
}

app = Flask(__name__, static_folder="static")

# === Selenium Setup ===
def setup_selenium():
    options = Options()
    options.add_argument("--headless")
    options.add_argument("--disable-gpu")
    options.add_argument("--no-sandbox")
    service = Service("chromedriver.exe")
    driver = webdriver.Chrome(service=service, options=options)
    return driver

# === URL Discovery ===
def discover_urls(url):
    discovered_urls = set()
    headers = {"User-Agent": "Mozilla/5.0"}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            soup = BeautifulSoup(response.text, "html.parser")
            for anchor in soup.find_all("a", href=True):
                discovered_urls.add(urljoin(url, anchor["href"]))
    except requests.exceptions.RequestException:
        pass

    if not discovered_urls:
        try:
            driver = setup_selenium()
            driver.get(url)
            time.sleep(3)
            soup = BeautifulSoup(driver.page_source, "html.parser")
            for anchor in soup.find_all("a", href=True):
                discovered_urls.add(urljoin(url, anchor["href"]))
            driver.quit()
        except:
            pass

    return list(discovered_urls)

# === Vulnerability Scanning ===
def scan_url(url):
    vulnerabilities = {}

    if is_sql_injection_vulnerable(url):
        vulnerabilities["SQL Injection"] = "Possible SQL injection vulnerability detected"
    if is_xss_vulnerable(url):
        vulnerabilities["XSS"] = "Possible XSS vulnerability detected"
    if has_insecure_configuration(url):
        vulnerabilities["Insecure Configuration"] = "Insecure server configuration (HTTP detected)"
    if is_admin_accessible(url):
        vulnerabilities["Broken Access Control"] = "Admin pages accessible without login"
    if has_no_https_headers(url):
        vulnerabilities["Cryptographic Failures"] = "No HTTPS headers or HSTS not enforced"
    if has_vulnerable_components(url):
        vulnerabilities["Vulnerable Components"] = "Potential outdated components detected"
    if logs_exposed(url):
        vulnerabilities["Security Logging"] = "Public access to logs or debug info"

    return rank_exploitability(vulnerabilities) if vulnerabilities else {}

# === Vulnerability Checks ===
def is_sql_injection_vulnerable(url):
    try:
        payload = "' OR '1'='1"
        response = requests.get(url + "?id=" + payload, timeout=5)
        return bool(re.search(r"error|warning", response.text, re.IGNORECASE))
    except:
        return False

def is_xss_vulnerable(url):
    try:
        payload = "<script>alert('XSS')</script>"
        response = requests.get(url + "?input=" + payload, timeout=5)
        return payload in response.text
    except:
        return False

def has_insecure_configuration(url):
    return not url.startswith("https")

def is_admin_accessible(url):
    try:
        response = requests.get(urljoin(url, "/admin"), timeout=5)
        return response.status_code == 200
    except:
        return False

def has_no_https_headers(url):
    try:
        response = requests.get(url, timeout=5)
        return "Strict-Transport-Security" not in response.headers
    except:
        return True

def has_vulnerable_components(url):
    try:
        result = subprocess.run(["whatweb", url], capture_output=True, text=True, timeout=10)
        return "outdated" in result.stdout.lower() or "vulnerable" in result.stdout.lower()
    except:
        return False

def logs_exposed(url):
    try:
        for path in ["/logs", "/debug"]:
            res = requests.get(urljoin(url, path), timeout=5)
            if res.status_code == 200:
                return True
    except:
        pass
    return False

# === AI Ranking with Gemini ===
def rank_exploitability(vulnerabilities):
    model = genai.GenerativeModel("models/gemini-1.5-flash")
    prompt = f"""
You are a cybersecurity expert. For each vulnerability, return a pure JSON dictionary with:
- ranking (1 to 10)
- risk (Critical, High, Medium, Low)
- owasp (match OWASP Top 10 category)
- mitigation (recommended fix)

Input vulnerabilities:
{json.dumps(vulnerabilities, indent=2)}
"""
    try:
        response = model.generate_content(prompt)
        ai_output = "".join([part.text for part in response.parts])
        json_str = re.search(r"\{.*\}", ai_output, re.DOTALL).group()
        return json.loads(json_str)
    except Exception as e:
        print("Gemini fallback due to error:", e)
        return {
            vuln: {
                "ranking": 5,
                "risk": "Medium",
                "owasp": OWASP_CATEGORIES.get(vuln, "N/A"),
                "mitigation": "Apply general security best practices"
            } for vuln in vulnerabilities
        }

# === Routes ===
@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        target_url = request.form.get("url").strip()
        return render_template("loading.html", target_url=target_url)
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    target_url = request.form.get("url").strip()
    discovered_urls = discover_urls(target_url)
    vulnerabilities = {url: scan_url(url) for url in discovered_urls}
    return render_template("index.html", results={
        "target": target_url,
        "urls": discovered_urls,
        "vulnerabilities": vulnerabilities
    })

@app.route("/download/pdf", methods=["POST"])
def download_pdf():
    target_url = request.form.get("url").strip()
    discovered_urls = discover_urls(target_url)
    vulnerabilities = {url: scan_url(url) for url in discovered_urls}
    total_urls = len(discovered_urls)
    risk_count = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    for vulns in vulnerabilities.values():
        for data in vulns.values():
            risk = data.get("risk", "Medium")
            if risk in risk_count:
                risk_count[risk] += 1

    fig, ax = plt.subplots()
    ax.pie(risk_count.values(), labels=risk_count.keys(), autopct='%1.1f%%', startangle=90, colors=['#ff4c4c', '#ff9933', '#ffcc00', '#66cc66'])
    ax.axis('equal')
    pie_buffer = io.BytesIO()
    plt.savefig(pie_buffer, format='png')
    pie_buffer.seek(0)
    pie_image = ImageReader(pie_buffer)
    plt.close()

    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter
    y = height - 50
    pdf.setFont("Helvetica-Bold", 16)
    pdf.drawString(50, y, "AI Vulnerability Scan Report")
    y -= 20
    pdf.setFont("Helvetica", 12)
    pdf.drawString(50, y, f"Project: {target_url}")
    y -= 15
    pdf.drawString(50, y, f"Date/Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    y -= 30
    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(50, y, "Summary:")
    y -= 20
    pdf.setFont("Helvetica", 12)
    pdf.drawString(60, y, f"URLs Scanned: {total_urls}")
    y -= 15
    pdf.drawString(60, y, f"Total Vulnerabilities: {sum(risk_count.values())}")
    y -= 15
    pdf.drawString(60, y, f"Risk Breakdown - Critical: {risk_count['Critical']}, High: {risk_count['High']}, Medium: {risk_count['Medium']}, Low: {risk_count['Low']}")
    y -= 30
    pdf.drawImage(pie_image, 50, y - 300, width=300, height=300)
    y -= 330
    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(50, y, "Details:")
    y -= 20
    pdf.setFont("Helvetica", 11)
    for url, vulns in vulnerabilities.items():
        if y < 100:
            pdf.showPage()
            y = height - 50
        pdf.drawString(50, y, f"URL: {url}")
        y -= 15
        for vuln, detail in vulns.items():
            pdf.drawString(70, y, f"→ {vuln} | Rank: {detail.get('ranking')} | Risk: {detail.get('risk')}")
            y -= 15
            pdf.drawString(90, y, f"OWASP: {detail.get('owasp')}")
            y -= 15
            pdf.drawString(90, y, f"Fix: {detail.get('mitigation')}")
            y -= 25

    pdf.save()
    buffer.seek(0)
    return send_file(buffer, as_attachment=True, download_name="Vulnerability_Report.pdf", mimetype='application/pdf')

@app.route("/download/csv", methods=["POST"])
def download_csv():
    target_url = request.form.get("url").strip()
    discovered_urls = discover_urls(target_url)
    vulnerabilities = {url: scan_url(url) for url in discovered_urls}
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["URL", "Vulnerability", "Ranking", "Risk", "OWASP Category", "Mitigation"])
    for url, vulns in vulnerabilities.items():
        for vuln, details in vulns.items():
            writer.writerow([url, vuln, details.get("ranking"), details.get("risk"), details.get("owasp", "N/A"), details.get("mitigation")])
    buffer.seek(0)
    return send_file(io.BytesIO(buffer.getvalue().encode()), as_attachment=True, download_name="Vulnerability_Report.csv", mimetype="text/csv")

# === Run App ===
if __name__ == "__main__":
    app.run(debug=True)
