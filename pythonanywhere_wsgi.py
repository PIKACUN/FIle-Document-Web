# Salin isi berkas ini ke "WSGI configuration file" di tab Web PythonAnywhere.
# Ganti USERNAME dengan nama akun PythonAnywhere-mu, lalu isi kunci di bagian bawah.
# Kunci hanya ditulis di PythonAnywhere, JANGAN di berkas ini di GitHub.
import os
import sys

PROJECT = "/home/USERNAME/FIle-Document-Web"
if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

os.environ.setdefault("COOKIE_SECURE", "1")      # situs memakai https
os.environ.setdefault("TRUST_PROXY", "1")        # baca IP pengunjung asli dari proxy
os.environ.setdefault("OWNER_EMAIL", "a.tanata@yahoo.com")
os.environ.setdefault("EMAIL_FROM", "tanataacun63@gmail.com")
os.environ.setdefault("BREVO_API_KEY", "isi-xkeysib-di-sini")
# Kunci AI bisa juga diisi lewat Dasbor pemilik setelah masuk.
# os.environ.setdefault("GROQ_API_KEY", "isi-di-sini")

from app import app as application  # noqa: E402
