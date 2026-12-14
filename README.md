# Penjelas Dokumen

Website Penjelas Dokumen dengan akun pengguna (verifikasi OTP email), penyimpanan dokumen/riwayat di SQLite, pembacaan PDF, DOCX, TXT, foto, dan PDF scan, rangkuman, penandaan bagian penting, tanya jawab, serta unduhan hasil analisis dalam PDF.

## Menjalankan di Mac ini

```bash
cd "/Users/acun/Documents/Tugas teknik pemograman/Penjelas Dokumen"
PYTHONPYCACHEPREFIX=/private/tmp/penjelas-pycache PYTHONPATH="$PWD/.venv/lib/python3.9/site-packages" PORT=5001 /usr/bin/python3 app.py
```

Buka http://127.0.0.1:5001. Buat akun dari tombol **Mulai gratis** atau menu **Daftar**. Password minimal 8 karakter. Akun disimpan di SQLite dan password tidak disimpan sebagai teks biasa. Pendaftaran akun baru memerlukan layanan email (lihat bagian **Email dan kode OTP**); akun lama yang sudah aktif tetap bisa masuk seperti biasa.

## Yang sudah terhubung

- Daftar akun dengan kode OTP 6 digit yang dikirim ke email. Akun baru baru bisa masuk setelah kode benar.
- Login dan logout melalui backend Flask.
- Email unik dan validasi password.
- Password disimpan sebagai hash.
- Session cookie HttpOnly dan token CSRF untuk permintaan perubahan data.
- Dokumen PDF, DOCX, TXT, foto, dan PDF scan dibaca lalu teksnya disimpan di SQLite sesuai akun. Beberapa berkas bisa dipilih atau ditarik sekaligus; tiap berkas diproses satu per satu dengan status antre, diproses, berhasil, atau gagal beserta alasannya.
- Dokumen bisa dicari (nama atau isi), diganti namanya, dan hasil analisisnya diunduh sebagai PDF (ringkasan, poin penting, klausul yang perlu ditinjau beserta kutipan, pertanyaan, dan tautan hukum resmi bila ada).
- Lupa password: masukkan email → masukkan OTP dari email → buat password baru dua kali → masuk dengan password baru. Respons tidak membocorkan apakah email terdaftar. Kode pemulihan lama sudah tidak dipakai.
- Login dibatasi setelah 10 percobaan gagal dalam 15 menit.
- Pengguna bisa menghapus akunnya sendiri dari halaman **Akun** dengan kata sandi saat ini dan konfirmasi. Dokumen dan riwayatnya ikut terhapus. Akun owner tidak bisa dihapus lewat alur ini.
- Chatbot menandai apakah jawaban berasal dari isi dokumen (dengan kutipan) atau penjelasan umum AI. Sapaan tidak mengirim isi dokumen ke AI.
- Rujukan hukum hanya menampilkan tautan dari situs resmi (`.go.id` atau `mkri.id`). Jika tidak ada, ditulis bahwa rujukan belum tersedia.
- Daftar dokumen dan riwayat percakapan disimpan di server, bukan hanya browser.
- Analisis dasar dan jawaban pertanyaan memakai aturan lokal serta kutipan dari dokumen.
- Owner dapat memilih Gemini atau Groq dan menyimpan API key dari dashboard. Setiap pengguna diminta menyetujui pengiriman dokumen sebelum isinya dikirim untuk analisis.
- Dashboard owner menampilkan akun, dokumen, dan riwayat chat, serta dapat menghapus dokumen atau akun pengguna.
- Owner dapat membuat password sementara baru untuk akun pengguna; password yang sudah ada tidak pernah ditampilkan.
- Pengguna yang masuk dapat mengganti password sendiri dengan memverifikasi password saat ini dan mengonfirmasi password baru.
- Semua akun menggunakan akses gratis. Pilihan langganan dan pembayaran tidak ditampilkan.
- Akun `a.tanata@yahoo.com` otomatis diberi akses owner. Alamat ini dapat diganti lewat variabel `OWNER_EMAIL` sebelum server dijalankan.

## Batasan versi ini

Jalankan `pip install -r requirements.txt` agar semua pembaca dokumen tersedia (`python-docx` untuk DOCX, `reportlab` untuk unduhan PDF). Batas ukuran 10 MB per berkas. Format `.doc` versi lama tidak didukung; simpan ulang sebagai DOCX atau PDF. Foto dan PDF scan dibaca model vision Gemini/Groq yang dipilih owner kalau pengguna setuju, atau Tesseract di server kalau pengguna menolak atau AI gagal, maksimal 8 halaman per PDF. Model Gemini bawaan adalah `gemini-3.5-flash-lite`; model dapat diubah dengan variabel `GEMINI_MODEL`.

Di website lokal, buka **Dashboard owner → Pengaturan AI**, pilih **Gemini**, tempel API key dari Google AI Studio, lalu simpan. Model bawaan `gemini-3.5-flash-lite` dipilih agar hemat untuk penjelasan dokumen; model bisa diubah dengan `GEMINI_MODEL`. Kunci disimpan di `instance/gemini_api_key` dengan izin file privat dan folder `instance/` tidak diunggah ke Git. Di hosting, gunakan rahasia environment `AI_PROVIDER=gemini` dan `GEMINI_API_KEY`; jangan memasukkan API key ke HTML atau Git.

Penyedia AI juga dapat dipilih sebagai Groq. Kuncinya disimpan terpisah di `instance/groq_api_key`, atau disediakan lewat `GROQ_API_KEY`. Pemilihan penyedia aktif tersimpan di `instance/ai_provider`.

## Email dan kode OTP

Pendaftaran dan lupa password mengirim kode OTP lewat Brevo. Isi variabel environment berikut di server (jangan di HTML atau Git):

- `BREVO_API_KEY`: API key Brevo (menu SMTP & API).
- `EMAIL_FROM`: alamat pengirim yang sudah diverifikasi di Brevo.
- `EMAIL_FROM_NAME` (opsional): nama pengirim, bawaan `Penjelas Dokumen`.

Tanpa `BREVO_API_KEY` dan `EMAIL_FROM`, pendaftaran akun baru dan lupa password menampilkan pesan bahwa layanan email belum disiapkan, dan tidak ada akun yang dibuat aktif tanpa verifikasi. Akun lama tetap dianggap terverifikasi dan bisa masuk seperti biasa. `PUBLIC_URL` tidak lagi diperlukan untuk email.

Aturan OTP: 6 digit, berlaku 10 menit, sekali pakai, maksimal 5 kali salah per kode, kirim ulang paling cepat setiap 60 detik dan maksimal 5 kali per jam per email. Kode disimpan sebagai HMAC (bukan teks biasa) dan tidak pernah ditulis ke log.

## Unduhan PDF

PDF dibuat dengan `reportlab`. Untuk huruf Unicode yang lengkap, server memakai font DejaVu Sans atau Arial bila tersedia. Font lain bisa dipilih dengan `PDF_FONT_PATH` dan `PDF_FONT_BOLD_PATH` (berkas `.ttf`).

## Test

```bash
PYTHONPATH="$PWD/.venv/lib/python3.9/site-packages" /usr/bin/python3 -m unittest discover -s tests -v
```

Test memakai database sementara serta tiruan penyedia AI dan pengirim email, jadi tidak menyentuh data asli maupun internet. `tests/test_akun_dokumen.py` mencakup OTP pendaftaran, lupa password, unggah banyak berkas dan DOCX, hapus akun, pengelolaan dokumen, unduhan PDF, chatbot, dan penyaringan rujukan hukum.

## Lupa password (owner lokal)

Jalankan perintah ini dari folder proyek:

```bash
PYTHONPYCACHEPREFIX=/private/tmp/penjelas-pycache PYTHONPATH="$PWD/.venv/lib/python3.9/site-packages" /usr/bin/python3 app.py --reset-password
```

Masukkan email akun, lalu masukkan password baru dua kali. Password tidak akan tampil saat diketik dan hanya pemilik Mac yang menjalankan perintah ini dapat mereset akun.

## Hosting gratis di PythonAnywhere

Paket gratis mengizinkan koneksi ke Brevo, Groq, dan Gemini, dan database SQLite tetap tersimpan.

1. Daftar di pythonanywhere.com (paket Beginner, gratis).
2. Buka **Consoles → Bash**, lalu jalankan:
   ```bash
   git clone https://github.com/PIKACUN/FIle-Document-Web.git
   cd FIle-Document-Web
   mkvirtualenv penjelas --python=python3.11
   pip install -r requirements.txt
   ```
3. Buka tab **Web → Add a new web app → Manual configuration → Python 3.11**.
4. Di bagian **Virtualenv**, isi `/home/USERNAME/.virtualenvs/penjelas`.
5. Di bagian **Static files**, tambahkan URL `/static/` dengan folder `/home/USERNAME/FIle-Document-Web/static`.
6. Klik tautan **WSGI configuration file**, hapus semua isinya, tempel isi `pythonanywhere_wsgi.py`, ganti `USERNAME`, lalu isi `BREVO_API_KEY`. Simpan.
7. Klik **Reload** di tab Web. Situs ada di `https://USERNAME.pythonanywhere.com`.
8. Daftar dengan email pemilik, masukkan OTP, lalu isi kunci AI di **Dasbor pemilik → Pengaturan AI**.

Untuk memperbarui situs: `cd FIle-Document-Web && git pull`, lalu **Reload**. Paket gratis harus diperpanjang dengan menekan tombol di tab Web setiap 3 bulan, dan foto dibaca lewat AI kalau Tesseract tidak tersedia di server.
