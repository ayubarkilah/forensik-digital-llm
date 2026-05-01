from groq import Groq
import json
from datetime import datetime
import scapy.all as scapy
import os
from dotenv import load_dotenv

load_dotenv()

GROQ_API_KEY = os.environ.get("GROQ_API_KEY")
client = Groq(api_key=GROQ_API_KEY)

# ============================================================
# KEYWORD DETECTION - Diperluas untuk akurasi lebih tinggi
# ============================================================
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
        "onchange=", "<svg", "<iframe", "prompt(", "confirm("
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
        "%2e%2e", "path=../", "file=../"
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

                # Cek semua jenis serangan
                terdeteksi = False
                for jenis, keywords in ATTACK_KEYWORDS.items():
                    if any(kw.lower() in payload.lower() for kw in keywords):
                        terdeteksi = True
                        break

                if terdeteksi:
                    artefak.append({
                        "waktu": datetime.fromtimestamp(float(pkt.time)).strftime("%Y-%m-%d %H:%M:%S"),
                        "src": pkt[scapy.IP].src if pkt.haslayer(scapy.IP) else "unknown",
                        "dst": pkt[scapy.IP].dst if pkt.haslayer(scapy.IP) else "unknown",
                        "payload": payload[:300]
                    })
            except Exception:
                continue

    return artefak


def hitung_akurasi(artefak):
    """Hitung jenis serangan yang terdeteksi dari artefak"""
    terdeteksi = set()
    for item in artefak:
        payload = item["payload"].lower()
        for jenis, keywords in ATTACK_KEYWORDS.items():
            if any(kw.lower() in payload for kw in keywords):
                terdeteksi.add(jenis)
    return list(terdeteksi)


def analisis_llm(artefak):
    jenis_terdeteksi = hitung_akurasi(artefak)

    prompt = f"""
Kamu adalah ahli digital forensik senior. Analisis artefak PCAP berikut secara mendalam:

{json.dumps(artefak[:15], indent=2)}

Jenis serangan yang telah teridentifikasi secara otomatis: {json.dumps(jenis_terdeteksi)}

Berikan analisis forensik lengkap dalam format JSON dengan struktur PERSIS seperti ini:
{{
  "jenis_serangan": ["list lengkap jenis serangan yang terdeteksi"],
  "timeline": [
    "Fase 1 - Waktu XX:XX - Deskripsi kejadian",
    "Fase 2 - Waktu XX:XX - Deskripsi kejadian"
  ],
  "ioc": [
    "IP Address: xxx.xxx.xxx.xxx",
    "Payload: ...",
    "URL: ..."
  ],
  "kesimpulan": "Kesimpulan forensik lengkap menjelaskan apa yang terjadi, siapa menyerang siapa, dan dampaknya",
  "rekomendasi": [
    "Rekomendasi mitigasi 1",
    "Rekomendasi mitigasi 2",
    "Rekomendasi mitigasi 3"
  ],
  "tingkat_risiko": "TINGGI"
}}

Jawab HANYA dengan JSON valid, tidak ada teks lain di luar JSON.
"""

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=2000
    )

    text = response.choices[0].message.content.strip()

    # Bersihkan markdown code block jika ada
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