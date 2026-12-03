# Security Policy & Ethical Usage

## Kebijakan Penggunaan Etis (Authorized Use Only)

**TelYourLeaks** dirancang secara eksklusif sebagai alat audit keamanan defensif yang bersifat pasif dan non-destruktif (*read-only*) untuk membantu pengembang memeriksa postur keamanan aplikasi web mereka sendiri.

Dengan menggunakan perangkat lunak ini, Anda menyetujui bahwa:
1. Anda hanya memindai domain, aplikasi, atau infrastruktur yang **Anda miliki sendiri** atau memiliki **izin tertulis eksplisit** dari pemilik sistem.
2. Alat ini **tidak** dirancang untuk eksploitasi, *brute-force*, maupun pemindaian massal tanpa izin.
3. Seluruh pengujian dilakukan dengan menghormati *rate limit* dan batasan teknis target.

## Sifat Non-Intrusif Alat

TelYourLeaks hanya melakukan permintaan HTTP `GET` standar terhadap aset publik, memeriksa header respons, menganalisis bundel JavaScript sisi klien secara lokal, serta memvalidasi status metadata publik BaaS secara pasif tanpa memodifikasi data atau mengirim *payload* serangan.

## Pelaporan Kerentanan (Responsible Disclosure)

Jika Anda menemukan celah keamanan pada kode sumber **TelYourLeaks** sendiri:
1. **Jangan** membuka *issue* publik untuk kerentanan yang belum ditambal.
2. Laporkan detail temuan (langkah reproduksi, versi Go/OS, dan dampak) melalui fitur **GitHub Security Advisories** (*Private Vulnerability Reporting*) pada repositori ini.
3. Kami akan meninjau laporan dan memberikan respons awal secepat mungkin.
