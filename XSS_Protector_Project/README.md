Deteksi Pola XSS: Menggunakan Regular Expressions yang case-insensitive untuk mengidentifikasi payload yang disamarkan (obfuscated) seperti script tags, event handlers (onerror), dan javascript URIs.

Sanitasi Output (Mitigasi): Secara otomatis mengubah karakter berbahaya (<, >, ", ') menjadi entitas HTML (&lt;, &gt;, dll.) sebagai bentuk Output Encoding yang efektif.

CLI Fungsional: Menggunakan pustaka argparse untuk menerima URL sebagai input dari command line, menjadikannya tool yang dapat digunakan secara praktis.

Analisis Parameter URL: Mengurai parameter query URL untuk menargetkan potensi kerentanan Reflected XSS.
1.Kloning Repositori:
git clone https://github.com/wildandaffabdillah/XSS_Protector
cd ./XSS_Protector_Project
2.Instalasi Pustaka (Dependencies):pip install requests
##
1.Menguji Parameter URL (Fokus Reflected XSS)
python xss_scanner.py -u 'http://tes.com/halaman?user_input=<script>alert(1)</script>&id=123'
2.Menguji Konten Halaman (Opsi Stored/DOM XSS)
Tambahkan flag -c atau --check-content untuk mengambil konten HTML halaman dan menguji 500 karakter pertamanya terhadap pola XSS.

Contoh Input:

python xss_scanner.py -u 'https://www.website.com/index' -c
