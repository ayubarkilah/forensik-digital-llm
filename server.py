from flask import Flask, request, jsonify, render_template, send_file
import scapy.all as scapy
from groq import Groq
import json
from datetime import datetime
import os
import io
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
GROQ_API_KEY = os.environ.get("GROQ_API_KEY")
client = Groq(api_key=GROQ_API_KEY)
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ATTACK_KEYWORDS = {
    "SQL Injection": [
        "SELECT", "UNION", "DROP", "INSERT", "UPDATE", "DELETE",
        "OR '1'='1", "1=1", "sqlmap", "' OR", "\" OR",
        "SLEEP(", "BENCHMARK(", "HAVING", "GROUP BY",
        "1%3D1", "OR+1", "%27", "sql"
    ],
    "XSS (Cross-Site Scripting)": [
        "<script", "</script>", "alert(", "onerror=", "onload=",
        "javascript:", "document.cookie", "eval(", "innerHTML",
        "%3Cscript", "XSS", "<img", "onmouseover=", "onfocus=",
        "onchange=", "<svg", "<iframe", "prompt(", "confirm(",
        "script", "alert"
    ],
    "Brute Force": [
        "username=admin", "password=", "login_user", "user_token",
        "Login failed", "invalid password", "wrong password",
        "passwd=", "pass=", "pwd=", "credential", "authenticate"
    ],
    "Directory Traversal": [
        "../..", "..%2F", "%2Fetc%2Fpasswd", "/etc/passwd",
        "..%252F", "....//", "%c0%af", "..\\", "%5C..",
        "traversal", "/etc/shadow", "/proc/", "....\\\\",
        "%2e%2e", "path=../", "file=../", "../", "%2F%2F"
    ],
    "Command Injection": [
        "cmd=", ";ls", ";cat", "whoami", "/bin/sh", "|id",
        "exec(", "system(", "passthru(", "popen(", "shell_exec(",
        "`id`", "$(id)", "&whoami", "|whoami", ";whoami",
        "/bin/bash", "ping -c", "nmap"
    ],
    "File Inclusion": [
        "include=", "file=http", "php://input", "ftp://",
        "page=http", "url=http", "path=http", "load=http",
        "php://filter", "data://", "expect://", "zip://"
    ]
}

def baca_pcap(file_path):
    packets = scapy.rdpcap(file_path)
    artefak = []
    for pkt in packets:
        if pkt.haslayer(scapy.TCP) and pkt.haslayer(scapy.Raw):
            try:
                payload = pkt[scapy.Raw].load.decode(errors="ignore")
                for jenis, keywords in ATTACK_KEYWORDS.items():
                    if any(kw.lower() in payload.lower() for kw in keywords):
                        artefak.append({
                            "waktu": datetime.fromtimestamp(float(pkt.time)).strftime("%Y-%m-%d %H:%M:%S"),
                            "src": pkt[scapy.IP].src if pkt.haslayer(scapy.IP) else "unknown",
                            "dst": pkt[scapy.IP].dst if pkt.haslayer(scapy.IP) else "unknown",
                            "payload": payload[:300]
                        })
                        break
            except Exception:
                continue
    return artefak

def analisis_llm(artefak):
    jenis_terdeteksi = set()
    for item in artefak:
        payload = item["payload"].lower()
        for jenis, keywords in ATTACK_KEYWORDS.items():
            if any(kw.lower() in payload for kw in keywords):
                jenis_terdeteksi.add(jenis)

    prompt = f"""
Kamu adalah ahli digital forensik senior. Analisis artefak PCAP berikut:
{json.dumps(artefak[:15], indent=2)}

Jenis serangan yang teridentifikasi: {json.dumps(list(jenis_terdeteksi))}

Berikan dalam format JSON dengan struktur:
{{
  "jenis_serangan": ["list lengkap jenis serangan yang terdeteksi"],
  "timeline": ["list kejadian dengan waktu"],
  "ioc": ["list indikator kompromi"],
  "kesimpulan": "kesimpulan forensik",
  "rekomendasi": ["list rekomendasi"],
  "tingkat_risiko": "TINGGI/SEDANG/RENDAH"
}}
Jawab HANYA dengan JSON valid, tidak ada teks lain.
"""
    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=2000
    )
    text = response.choices[0].message.content.strip()
    if "```" in text:
        parts = text.split("```")
        for part in parts:
            part = part.strip()
            if part.startswith("json"):
                part = part[4:].strip()
            if part.startswith("{"):
                text = part
                break
    return json.loads(text.strip())

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/download", methods=["POST"])
def download():
    data = request.json
    timestamp = datetime.now().strftime("%d-%m-%Y %H:%M:%S")
    laporan = f"""
=====================================
   LAPORAN FORENSIK DIGITAL
   Framework Berbasis LLM
   {timestamp}
=====================================

JENIS SERANGAN TERDETEKSI:
{chr(10).join(['- ' + s for s in data.get('jenis_serangan', [])])}

TIMELINE KEJADIAN:
{chr(10).join(['- ' + t for t in data.get('timeline', [])])}

INDIKATOR KOMPROMI (IOC):
{chr(10).join(['- ' + i for i in data.get('ioc', [])])}

KESIMPULAN:
{data.get('kesimpulan', '-')}

REKOMENDASI:
{chr(10).join([f"{i+1}. {r}" for i, r in enumerate(data.get('rekomendasi', []))])}

TINGKAT RISIKO  : {data.get('tingkat_risiko', '-')}
TOTAL ARTEFAK   : {data.get('total_artefak', 0)}

=====================================
   Dibuat otomatis oleh ForensikAI
   Framework Forensik Digital LLM
=====================================
"""
    buf = io.BytesIO(laporan.encode('utf-8'))
    buf.seek(0)
    return send_file(
        buf,
        as_attachment=True,
        download_name=f"laporan_forensik_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
        mimetype='text/plain'
    )

@app.route("/analyze", methods=["POST"])
def analyze():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400
    file_path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(file_path)
    try:
        artefak = baca_pcap(file_path)
        if not artefak:
            return jsonify({"error": "Tidak ditemukan artefak mencurigakan"}), 400
        hasil = analisis_llm(artefak)
        hasil["total_artefak"] = len(artefak)
        hasil["artefak"] = artefak[:5]
        return jsonify(hasil)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/dokumentasi')
def dokumentasi():
    return render_template('dokumentasi.html')

@app.route('/tentang')
def tentang():
    return render_template('tentang.html')

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)