"""Terjemahan bahasa Inggris untuk pesan server.

Server menulis pesan dalam bahasa Indonesia. Bila browser meminta bahasa Inggris
(header X-Lang: en), pesan "error" dan "message" pada jawaban JSON diganti lewat
kamus ini sebelum dikirim.
"""
import re

MESSAGES = {
    "Berkas terlalu besar. Batas ukuran 10 MB per berkas.": "File too large. The limit is 10 MB per file.",
    "Silakan masuk kembali ke akunmu.": "Please sign in to your account again.",
    "Akses khusus pemilik.": "Owner access only.",
    "AI belum disiapkan. Pemilik perlu memasukkan kunci API di dasbor.": "AI is not set up yet. The owner needs to enter an API key in the dashboard.",
    "Kunci API tidak valid. Periksa lagi di dasbor pemilik.": "The API key is not valid. Check it again in the owner dashboard.",
    "Akses layanan AI ditolak. Periksa izin proyek atau model.": "Access to the AI service was denied. Check the project or model permissions.",
    "Batas pemakaian AI tercapai. Coba lagi nanti.": "The AI usage limit was reached. Try again later.",
    "Layanan AI sedang bermasalah. Coba lagi sebentar.": "The AI service is having problems. Try again in a moment.",
    "Tidak dapat terhubung ke layanan AI. Periksa koneksi internet.": "Cannot reach the AI service. Check the internet connection.",
    "Jawaban dari layanan AI tidak terbaca.": "The AI service's reply could not be read.",
    "Jawaban AI tidak dalam format yang diharapkan.": "The AI reply was not in the expected format.",
    "Jawaban AI tidak dapat diproses. Coba sekali lagi.": "The AI reply could not be processed. Try once more.",
    "Jawaban AI tidak dapat diproses. Coba lagi.": "The AI reply could not be processed. Try again.",
    "Sesi keamanan kedaluwarsa. Muat ulang halaman.": "Your security session expired. Reload the page.",
    "Pilihan layanan AI tidak dikenal.": "Unknown AI service option.",
    "Kunci API tidak valid.": "The API key is not valid.",
    "Akun tidak ditemukan.": "Account not found.",
    "Akun pemilik dilindungi dan tidak dapat dihapus dari dasbor.": "The owner account is protected and cannot be deleted from the dashboard.",
    "Kata sandi pemilik tidak dapat diatur ulang dari daftar pengguna.": "The owner's password cannot be reset from the user list.",
    "Persetujuan untuk analisis AI diperlukan.": "Consent for AI analysis is required.",
    "Dokumen tidak ditemukan.": "Document not found.",
    "Teks dokumen belum terbaca. Unggah ulang dokumen dengan teks yang jelas.": "The document text could not be read. Upload the document again with clear text.",
    "AI belum memberi jawaban. Coba kirim pertanyaan sekali lagi.": "The AI did not answer. Try sending the question once more.",
    "Pertanyaan terlalu pendek.": "The question is too short.",
    "Teks dokumen terlalu pendek atau tidak terbaca.": "The document text is too short or unreadable.",
    "Dokumen terlalu besar.": "The document is too large.",
    "Nama dokumen tidak boleh kosong.": "The document name cannot be empty.",
    "Komponen pembuat PDF belum terpasang di server.": "The PDF component is not installed on the server.",
    "Pilih berkas terlebih dahulu.": "Choose a file first.",
    "Riwayat tidak valid.": "Invalid history.",
    "Riwayat sudah tersimpan di server.": "The history is already stored on the server.",
    "Format alamat email tidak valid.": "The email address format is not valid.",
    "Kata sandi minimal 8 karakter.": "The password must be at least 8 characters.",
    "Alamat email sudah terdaftar. Silakan masuk.": "This email address is already registered. Please sign in.",
    "Terlalu banyak percobaan. Coba lagi dalam 15 menit.": "Too many attempts. Try again in 15 minutes.",
    "Email ini sudah terverifikasi. Silakan masuk.": "This email is already verified. Please sign in.",
    "Alamat email atau kata sandi salah.": "Wrong email address or password.",
    "Kode OTP salah atau sudah kedaluwarsa. Periksa lagi, atau minta kode baru.": "The OTP code is wrong or expired. Check it again, or request a new code.",
    "Kata sandi baru minimal 8 karakter.": "The new password must be at least 8 characters.",
    "Konfirmasi kata sandi baru tidak cocok.": "The new password confirmation does not match.",
    "Sesi pemulihan sudah berakhir. Ulangi dari langkah memasukkan email.": "The recovery session has ended. Start again from entering your email.",
    "Akun pemilik dilindungi dan tidak dapat dihapus dari halaman akun.": "The owner account is protected and cannot be deleted from the account page.",
    "Kata sandi saat ini salah.": "The current password is wrong.",
    "Centang konfirmasi bahwa semua dokumen dan riwayat akan terhapus.": "Tick the confirmation that all documents and history will be deleted.",
    "Kata sandi baru harus berbeda dari kata sandi saat ini.": "The new password must be different from the current one.",
    "Akun belum aktif. Masukkan kode OTP dari email, atau kirim ulang kode.": "The account is not active yet. Enter the OTP code from your email, or resend the code.",
    "Akun belum aktif karena email kode OTP gagal dikirim. Tunggu sebentar, lalu tekan Kirim ulang kode.": "The account is not active because the OTP email could not be sent. Wait a moment, then press Resend code.",
    "Email kode OTP gagal dikirim. Coba lagi sebentar lagi.": "The OTP email could not be sent. Try again shortly.",
    "Jika akun ini menunggu verifikasi, kode OTP baru sudah dikirim. Periksa juga folder spam.": "If this account is waiting for verification, a new OTP code has been sent. Check your spam folder too.",
    "Jika email tersebut terdaftar, kode OTP sudah dikirim. Kode berlaku 10 menit. Periksa juga folder spam.": "If that email is registered, an OTP code has been sent. The code is valid for 10 minutes. Check your spam folder too.",
    "Kode OTP salah. Periksa lagi 6 digit kode di email.": "Wrong OTP code. Check the 6-digit code in the email again.",
    "Kode OTP sudah kedaluwarsa atau sudah dipakai. Minta kode baru.": "The OTP code has expired or was already used. Request a new code.",
    "Terlalu banyak kode salah. Minta kode baru.": "Too many wrong codes. Request a new code.",
    "Terlalu banyak permintaan kode. Coba lagi dalam 1 jam.": "Too many code requests. Try again in 1 hour.",
    "Layanan email belum disiapkan oleh pemilik situs, jadi kode OTP belum bisa dikirim. Coba lagi nanti atau hubungi pemilik situs.": "The site owner has not set up the email service yet, so OTP codes cannot be sent. Try again later or contact the site owner.",
    "Pembaca foto belum tersedia di server ini.": "The photo reader is not available on this server.",
    "Komponen pembaca gambar belum tersedia di server.": "The image reader component is not available on the server.",
    "Komponen pembaca PDF hasil pindai belum tersedia di server.": "The scanned PDF reader component is not available on the server.",
    "Berkas tidak dapat dibuka. Pastikan file tidak rusak atau terkunci.": "The file cannot be opened. Make sure it is not damaged or locked.",
    "Isi DOCX terlalu besar untuk diproses.": "The DOCX content is too large to process.",
    "Berkas ini bukan dokumen Word (DOCX) yang valid.": "This file is not a valid Word (DOCX) document.",
    "DOCX tidak bisa dibuka. Pastikan berkas tidak rusak atau terkunci kata sandi.": "The DOCX cannot be opened. Make sure it is not damaged or password-locked.",
    "Komponen pembaca DOCX belum terpasang di server.": "The DOCX reader component is not installed on the server.",
    "DOCX tidak bisa dibaca. Pastikan berkas tidak rusak atau terkunci kata sandi.": "The DOCX cannot be read. Make sure it is not damaged or password-locked.",
    "Komponen pembaca PDF belum tersedia di server.": "The PDF reader component is not available on the server.",
    "PDF tidak bisa dibaca. Pastikan file tidak rusak atau terkunci.": "The PDF cannot be read. Make sure it is not damaged or locked.",
    "Format .doc versi lama belum didukung. Simpan ulang sebagai DOCX atau PDF, lalu unggah lagi.": "The old .doc format is not supported. Save it again as DOCX or PDF, then upload it.",
    "Format berkas belum didukung. Gunakan PDF, DOCX, TXT, PNG, JPG, atau WEBP.": "This file format is not supported. Use PDF, DOCX, TXT, PNG, JPG, or WEBP.",
    "Pilih cara membaca foto atau PDF scan ini.": "Choose how to read this photo or scanned PDF.",
    "Teks tidak ditemukan atau terlalu sedikit (minimal 30 karakter). Pastikan foto jelas dan tulisannya terbaca.": "No text was found or too little (at least 30 characters). Make sure the photo is clear and the writing is readable.",
    "Klausul yang perlu ditinjau": "Clauses to review",
    "Hal yang perlu diperhatikan": "Things to note",
    "Ringkasan belum tersedia.": "No summary yet.",
    "Sumber hukum resmi yang mendukung belum ditemukan, jadi rujukan belum tersedia. AI tidak menebak nomor pasal atau judul peraturan.": "No supporting official legal source was found, so references are not available yet. The AI does not guess article numbers or regulation titles.",
    "Pencarian sumber hukum resmi belum berhasil, jadi rujukan belum tersedia. Klausul tetap ditandai sebagai bahan tinjauan, tanpa menebak pasal.": "The search for official legal sources did not succeed, so references are not available yet. Clauses are still marked for review, without guessing articles.",
    "Penelusuran sumber hukum resmi hanya tersedia dengan layanan AI Gemini. Rujukan belum tersedia.": "Searching official legal sources is only available with the Gemini AI service. References are not available yet.",
}

PATTERNS = [
    (re.compile(r"^Tunggu (\d+) detik sebelum meminta kode baru\.$"), r"Wait \1 seconds before requesting a new code."),
    (re.compile(r"^Batas (\d+) permintaan AI per hari untuk akun ini sudah tercapai\. Coba lagi besok\.$"),
        r"This account has reached its limit of \1 AI requests per day. Try again tomorrow."),
    (re.compile(r"^Kode OTP 6 digit sudah dikirim ke (\S+)\. Kode berlaku 10 menit\.$"),
        r"A 6-digit OTP code was sent to \1. The code is valid for 10 minutes."),
    (re.compile(r"^Pendaftaran akun baru belum tersedia\. (.+)$"), lambda m: "Sign-up is not available yet. " + translate(m.group(1))),
    (re.compile(r"^Pemulihan kata sandi lewat email belum tersedia\. (.+)$"), lambda m: "Password recovery by email is not available yet. " + translate(m.group(1))),
]


def translate(text):
    """Mengembalikan versi Inggris dari pesan server, atau teks aslinya bila belum ada terjemahan."""
    if not isinstance(text, str):
        return text
    if text in MESSAGES:
        return MESSAGES[text]
    for pattern, replacement in PATTERNS:
        if pattern.match(text):
            return pattern.sub(replacement, text)
    return text
