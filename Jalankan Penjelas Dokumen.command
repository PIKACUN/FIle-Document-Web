#!/bin/bash
# Menjalankan Penjelas Dokumen di Mac ini. Kunci Brevo hanya dipakai selama jendela ini terbuka, tidak disimpan ke berkas.
cd "$(dirname "$0")" || exit 1
echo "== Penjelas Dokumen =="
echo "Memeriksa komponen yang dibutuhkan..."
if ! .venv/bin/python -m pip install -q -r requirements.txt; then
  echo "Gagal memasang komponen. Periksa koneksi internet, lalu coba lagi."
  read -r -p "Tekan Enter untuk menutup."
  exit 1
fi
echo
if [ -z "$BREVO_API_KEY" ]; then
  read -r -s -p "Tempel BREVO_API_KEY (xkeysib-...) lalu tekan Enter (tulisan tidak akan terlihat): " BREVO_API_KEY
  echo
fi
case "$BREVO_API_KEY" in
  xkeysib-*) ;;
  "") echo "Kunci kosong: pendaftaran akun baru dan lupa kata sandi tidak akan bisa mengirim OTP." ;;
  *) echo "Peringatan: kunci tidak diawali xkeysib-. Itu mungkin SMTP key, bukan API key, jadi OTP bisa gagal terkirim." ;;
esac
read -r -p "Email pengirim yang sudah Verified di Brevo [tanataacun63@gmail.com]: " EMAIL_FROM
EMAIL_FROM=${EMAIL_FROM:-tanataacun63@gmail.com}
export BREVO_API_KEY EMAIL_FROM
export PORT=5001 PYTHONPYCACHEPREFIX=/private/tmp/penjelas-pycache
echo
echo "Website berjalan di http://127.0.0.1:5001"
echo "Untuk berhenti: tekan Ctrl+C atau tutup jendela ini."
(sleep 3; open "http://127.0.0.1:5001") &
.venv/bin/python app.py
