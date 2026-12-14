"""Test otomatis. Jalankan dari folder project: python -m unittest discover -s tests -v

Tidak ada permintaan yang keluar ke internet: penyedia AI diganti tiruan.
"""
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEMP = tempfile.TemporaryDirectory()
os.environ["DATABASE_PATH"] = str(Path(TEMP.name) / "test.db")
os.environ["SECRET_KEY"] = "kunci-khusus-test"
os.environ["OWNER_EMAIL"] = "owner@test.test"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app as web  # noqa: E402

LONG_TEXT = "Pasal 1: Sewa sebesar Rp2.000.000 per bulan. Pasal 2: Denda keterlambatan 2% per hari dari nilai sewa."

class Base(unittest.TestCase):
    counter = 0

    def setUp(self):
        Base.counter += 1
        self.email = "user%d@test.test" % Base.counter
        self.client = web.app.test_client()
        self.csrf = self.client.get("/api/me").get_json()["csrf"]
        self.sent = []
        outer = self

        class Reply:
            status = 201

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        def fake_urlopen(req, timeout=None):
            # Hanya pengiriman email Brevo yang ditiru; permintaan lain ke internet tetap dilarang.
            if getattr(req, "full_url", "") != "https://api.brevo.com/v3/smtp/email":
                raise AssertionError("tidak boleh ke internet")
            outer.sent.append(json.loads(req.data.decode()))
            return Reply()

        patcher = mock.patch.object(web.urllib.request, "urlopen", side_effect=fake_urlopen)
        patcher.start()
        self.addCleanup(patcher.stop)
        env = mock.patch.dict(os.environ, {"BREVO_API_KEY": "k", "EMAIL_FROM": "dari@test.test"})
        env.start()
        self.addCleanup(env.stop)
        ip_limit = mock.patch.object(web, "OTP_MAX_SENDS_PER_IP", 10 ** 6)
        ip_limit.start()
        self.addCleanup(ip_limit.stop)
        # Jangan membaca kunci AI asli di folder instance/ saat test.
        key = mock.patch.object(web, "ai_api_key", return_value="")
        self.key = key.start()
        self.addCleanup(key.stop)

    def post(self, path, payload=None, client=None, csrf=None):
        return (client or self.client).post(path, json=payload or {}, headers={"X-CSRF-Token": csrf or self.csrf})

    def otp(self, email=None):
        email = email or self.email
        mail = [m for m in self.sent if m["to"][0]["email"] == email][-1]
        return re.search(r"Kode: (\d{6})", mail["textContent"]).group(1)

    def register(self, email=None, password="password-uji-1", client=None, csrf=None):
        """Daftar lalu verifikasi OTP dari email tiruan. Mengembalikan data login."""
        email = email or self.email
        response = self.post("/api/register", {"email": email, "password": password}, client, csrf)
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["verify_required"])
        verified = self.post("/api/verify-email", {"email": email, "code": self.otp(email)}, client, csrf)
        self.assertEqual(verified.status_code, 200)
        data = verified.get_json()
        if client is None:
            self.csrf = data["csrf"]
        return data

    def upload(self, name, raw, mode=None):
        data = {"file": (io.BytesIO(raw), name)}
        if mode:
            data["ocr"] = mode
        return self.client.post("/api/extract", data=data, headers={"X-CSRF-Token": self.csrf}, content_type="multipart/form-data")


class SecurityTests(Base):
    def test_security_headers(self):
        headers = self.client.get("/").headers
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_csrf_required(self):
        response = self.client.post("/api/login", json={"email": "a@b.co", "password": "x"})
        self.assertEqual(response.status_code, 400)

    def test_login_locks_after_repeated_failures(self):
        self.register()
        fresh = web.app.test_client()
        token = fresh.get("/api/me").get_json()["csrf"]
        for _ in range(web.LOGIN_MAX_FAILURES):
            self.assertEqual(self.post("/api/login", {"email": self.email, "password": "salah-terus"}, fresh, token).status_code, 401)
        response = self.post("/api/login", {"email": self.email, "password": "password-uji-1"}, fresh, token)
        self.assertEqual(response.status_code, 429)

    def test_documents_are_private_per_user(self):
        self.register()
        doc = self.post("/api/documents", {"name": "a.txt", "text": LONG_TEXT}).get_json()
        other = web.app.test_client()
        token = other.get("/api/me").get_json()["csrf"]
        token = self.register("lain" + self.email, "password-uji-2", other, token)["csrf"]
        response = other.delete("/api/documents/%d" % doc["id"], headers={"X-CSRF-Token": token})
        self.assertEqual(other.get("/api/workspace").get_json()["documents"], [])
        self.assertIn(doc["id"], [d["id"] for d in self.client.get("/api/workspace").get_json()["documents"]], response.status_code)

    def test_large_request_rejected(self):
        self.register()
        response = self.upload("besar.txt", b"a" * (web.app.config["MAX_CONTENT_LENGTH"] + 10))
        self.assertEqual(response.status_code, 413)


class RecoveryTests(Base):
    def test_password_reset_with_email_otp(self):
        self.register()
        fresh = web.app.test_client()
        token = fresh.get("/api/me").get_json()["csrf"]
        self.assertEqual(self.post("/api/password/forgot", {"email": self.email}, fresh, token).status_code, 200)
        wrong = self.post("/api/password/verify", {"email": self.email, "code": "000000" if self.otp() != "000000" else "111111"}, fresh, token)
        self.assertEqual(wrong.status_code, 400)
        verified = self.post("/api/password/verify", {"email": self.email, "code": self.otp()}, fresh, token)
        self.assertEqual(verified.status_code, 200)
        reset_token = verified.get_json()["reset_token"]
        done = self.post("/api/password/reset", {"reset_token": reset_token, "new_password": "password-baru-1",
            "confirmation": "password-baru-1"}, fresh, token)
        self.assertEqual(done.status_code, 200)
        again = self.post("/api/password/reset", {"reset_token": reset_token, "new_password": "password-baru-2",
            "confirmation": "password-baru-2"}, fresh, token)
        self.assertEqual(again.status_code, 400)
        other = web.app.test_client()
        token = other.get("/api/me").get_json()["csrf"]
        self.assertEqual(self.post("/api/login", {"email": self.email, "password": "password-uji-1"}, other, token).status_code, 401)
        self.assertEqual(self.post("/api/login", {"email": self.email, "password": "password-baru-1"}, other, token).status_code, 200)

    def test_old_recovery_endpoints_are_gone(self):
        self.assertEqual(self.post("/api/recover", {"email": self.email, "code": "X", "new_password": "password-baru-1"}).status_code, 404)
        self.assertEqual(self.post("/api/recovery-code", {"password": "x"}).status_code, 404)


class ExtractTests(Base):
    def picture(self):
        from PIL import Image
        buffer = io.BytesIO()
        Image.new("RGB", (60, 40), "white").save(buffer, "PNG")
        return buffer.getvalue()

    def blank_pdf(self):
        from pypdf import PdfWriter
        writer, buffer = PdfWriter(), io.BytesIO()
        writer.add_blank_page(width=200, height=200)
        writer.write(buffer)
        return buffer.getvalue()

    def test_txt(self):
        self.register()
        self.assertEqual(self.upload("a.txt", LONG_TEXT.encode()).get_json()["text"], LONG_TEXT)

    def test_photo_without_any_reader_explains(self):
        self.register()
        with mock.patch.object(web, "local_ocr_text", side_effect=OSError("tidak ada")):
            self.assertEqual(self.upload("a.png", self.picture()).status_code, 503)

    def test_photo_without_ai_key_uses_server_reader(self):
        self.register()
        with mock.patch.object(web, "local_ocr_text", return_value=LONG_TEXT), mock.patch.object(web, "ai_completion") as groq:
            self.assertEqual(self.upload("a.png", self.picture()).get_json()["text"], LONG_TEXT)
        groq.assert_not_called()

    def test_declining_ai_never_contacts_groq(self):
        self.register()
        self.key.return_value = "kunci"
        with mock.patch.object(web, "local_ocr_text", return_value=LONG_TEXT), mock.patch.object(web, "ai_completion") as groq:
            self.assertEqual(self.upload("a.png", self.picture(), mode="local").status_code, 200)
        groq.assert_not_called()

    def test_blocked_ai_falls_back_to_server_reader(self):
        self.register()
        self.key.return_value = "kunci"
        with mock.patch.object(web, "ai_completion", side_effect=RuntimeError("Akses Groq ditolak.")), mock.patch.object(web, "local_ocr_text", return_value=LONG_TEXT):
            self.assertEqual(self.upload("a.png", self.picture(), mode="ai").get_json()["text"], LONG_TEXT)

    def test_blocked_ai_without_fallback_shows_reason(self):
        self.register()
        self.key.return_value = "kunci"
        with mock.patch.object(web, "ai_completion", side_effect=RuntimeError("Akses Groq ditolak.")), mock.patch.object(web, "local_ocr_text", side_effect=OSError("x")):
            response = self.upload("a.png", self.picture(), mode="ai")
        self.assertEqual((response.status_code, response.get_json()["error"]), (503, "Akses Groq ditolak."))

    def test_photo_needs_consent_before_leaving_server(self):
        self.register()
        self.key.return_value = "kunci"
        with mock.patch.object(web, "ai_completion") as groq:
            response = self.upload("a.png", self.picture())
        self.assertEqual(response.status_code, 428)
        self.assertTrue(response.get_json()["needs_consent"])
        groq.assert_not_called()

    def test_photo_is_read_with_consent(self):
        self.register()
        self.key.return_value = "kunci"
        with mock.patch.object(web, "ai_completion", return_value="<think>x</think>" + LONG_TEXT) as groq:
            response = self.upload("a.png", self.picture(), mode="ai")
        self.assertEqual(response.get_json()["text"], LONG_TEXT)
        content = groq.call_args[0][1]
        self.assertTrue(content[1]["image_url"]["url"].startswith("data:image/jpeg;base64,"))

    def test_scanned_pdf_is_rendered_and_read(self):
        self.register()
        self.key.return_value = "kunci"
        raw = self.blank_pdf()
        self.assertEqual(self.upload("scan.pdf", raw).status_code, 428)
        with mock.patch.object(web, "ai_completion", return_value=LONG_TEXT):
            response = self.upload("scan.pdf", raw, mode="ai")
        self.assertEqual(response.get_json()["text"], LONG_TEXT)

    def test_broken_image_is_rejected(self):
        self.register()
        self.key.return_value = "kunci"
        self.assertEqual(self.upload("a.jpg", b"bukan gambar", mode="ai").status_code, 400)

    def test_unknown_format_is_rejected(self):
        self.register()
        self.assertEqual(self.upload("a.exe", b"xx").status_code, 415)


class EmailVerificationTests(Base):
    def signup(self, email=None):
        return self.post("/api/register", {"email": email or self.email, "password": "password-uji-1"})

    def test_login_blocked_until_confirmed(self):
        data = self.signup().get_json()
        self.assertTrue(data["verify_required"])
        self.assertEqual(self.post("/api/login", {"email": self.email, "password": "password-uji-1"}).status_code, 403)
        self.assertEqual(self.post("/api/verify-email", {"email": self.email, "code": self.otp()}).status_code, 200)
        fresh = web.app.test_client()
        token = fresh.get("/api/me").get_json()["csrf"]
        self.assertEqual(self.post("/api/login", {"email": self.email, "password": "password-uji-1"}, fresh, token).status_code, 200)

    def test_code_is_single_use(self):
        self.signup()
        code = self.otp()
        fresh = web.app.test_client()
        token = fresh.get("/api/me").get_json()["csrf"]
        self.assertEqual(self.post("/api/verify-email", {"email": self.email, "code": code}, fresh, token).status_code, 200)
        other = web.app.test_client()
        token = other.get("/api/me").get_json()["csrf"]
        self.assertEqual(self.post("/api/verify-email", {"email": self.email, "code": code}, other, token).status_code, 409)

    def test_no_email_service_means_no_signup(self):
        with mock.patch.dict(os.environ, {"BREVO_API_KEY": "", "EMAIL_FROM": ""}):
            self.assertEqual(self.signup().status_code, 503)
        self.assertEqual(self.post("/api/login", {"email": self.email, "password": "password-uji-1"}).status_code, 401)

    def test_owner_email_gets_role_only_after_confirmation(self):
        email = web.OWNER_EMAIL
        self.signup(email)
        web.init_db()
        role = lambda: web.connect_db().execute("SELECT role FROM users WHERE email=?", (email,)).fetchone()["role"]
        self.assertEqual(role(), "user")
        self.post("/api/verify-email", {"email": email, "code": self.otp(email)})
        self.assertEqual(role(), "owner")

    def test_resend_reveals_nothing_about_accounts(self):
        self.assertEqual(self.post("/api/verify-email/resend", {"email": "tidakada@test.test"}).status_code, 200)
        self.assertEqual(self.sent, [])


if __name__ == "__main__":
    unittest.main()
