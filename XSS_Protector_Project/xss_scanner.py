import re
import argparse
from urllib.parse import urlparse, parse_qs
import requests 

SCRIPT_TAG_PATTERN = re.compile(r'<\s*script\b[^>]*>', re.IGNORECASE)
EVENT_HANDLER_PATTERN = re.compile(r'on\w+\s*=\s*[\'"]?', re.IGNORECASE)
JS_URI_PATTERN = re.compile(r'(javascript|data)\s*:\s*', re.IGNORECASE)

def detect_xss_pattern(input_string):
    """
    Menganalisis string input terhadap pola XSS yang diketahui.
    """
    if SCRIPT_TAG_PATTERN.search(input_string):
        return True, "Tag <script> terdeteksi."
    
    if re.search(r'<[a-z/]*\s', input_string, re.IGNORECASE) and EVENT_HANDLER_PATTERN.search(input_string):
        return True, "Event handler (misalnya, onload/onerror) terdeteksi."

    if JS_URI_PATTERN.search(input_string):
        return True, "URI berbahaya (javascript: atau data:) terdeteksi."

    return False, "Bersih"

def sanitize_input(input_string):
    """
    Membersihkan string input dengan mengubah karakter kritis menjadi entitas HTML.
    Ini adalah implementasi Output Encoding.
    """
    cleaned_string = input_string
    cleaned_string = cleaned_string.replace('<', '&lt;')
    cleaned_string = cleaned_string.replace('>', '&gt;')
    cleaned_string = cleaned_string.replace('"', '&quot;')
    cleaned_string = cleaned_string.replace("'", '&#x27;')
    
    cleaned_string = re.sub(r'javascript:', '', cleaned_string, flags=re.IGNORECASE)
    
    return cleaned_string

def process_url_parameters(url, check_content=False):
    """
    Mengurai URL, mengekstrak parameter query, dan mengujinya.
    Parameter Query (URL) adalah fokus utama potensi kerentanan Reflected XSS.
    """
    
    parsed_url = urlparse(url)
    query_params = parse_qs(parsed_url.query)
    
    print("-" * 50)
    print(f"[+] URL Target: {url}")
    print(f"[+] Total Parameter Query Ditemukan: {len(query_params)}")
    print("-" * 50)
    
    if not query_params:
        print("[-] Tidak ada parameter query yang ditemukan di URL. (Fokus: Reflected XSS)")
    
    for key, values in query_params.items():
        for value in values:
            print(f"-> PARAMETER '{key}' dengan Nilai: '{value}'")
            
            is_xss, reason = detect_xss_pattern(value)
            
            sanitized = sanitize_input(value)
            

            if is_xss:
                print(f"  [🚨 DETEKSI BERBAHAYA] Ditemukan pola XSS. Alasan: {reason}")
            else:
                print("  [✅ AMAN] Lulus pemeriksaan pola deteksi.")
                
            print(f"  [CLEAN] Hasil Sanitasi (Output Encoding): {sanitized}")
            print("-" * 30)
            

    if check_content:
        print("\n[INFO] Melakukan pemeriksaan konten HTML halaman...")
        try:
            response = requests.get(url, timeout=10)
            response.raise_for_status() # Cek error HTTP
            
            content = response.text
            
            content_sample = content[:500] 
            
            is_xss_content, reason_content = detect_xss_pattern(content_sample)
            
            if is_xss_content:
                print(f"  [⚠️ PERINGATAN] Pola XSS terdeteksi di 500 karakter pertama konten HTML!")
                print(f"  Alasan: {reason_content}")
            else:
                print("  [✅ AMAN] Tidak ada pola XSS yang terdeteksi di sampel konten.")
                
        except requests.exceptions.RequestException as e:
            print(f"  [ERROR] Gagal mengambil URL: {e}")
        
    print("\n[+] Analisis Selesai.")


if __name__ == "__main__":
    
    parser = argparse.ArgumentParser(
        description="XSS Detector & Sanitizer CLI Tool. PoC untuk Blue Team/DevSecOps.",
        epilog="""
        Contoh penggunaan: 
        python xss_scanner.py -u 'http://tes.com/halaman?name=<script>alert(1)</script>'
        python xss_scanner.py -u 'https://website.com/index.html' -c 
        """
    )
    parser.add_argument(
        '-u', '--url', 
        type=str, 
        help='URL yang mengandung parameter query yang akan diuji.', 
        required=True
    )
    parser.add_argument(
        '-c', '--check-content',
        action='store_true',
        help='Tambahkan pengecekan 500 karakter pertama konten HTML halaman (Simulasi Stored XSS).',
        default=False
    )
    
    args = parser.parse_args()
    
    process_url_parameters(args.url, args.check_content)