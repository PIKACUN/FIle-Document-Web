"""Test OTP email, pemulihan kata sandi, unggah banyak berkas, hapus akun, dan pengelolaan dokumen.

Memakai database sementara dan tiruan pengirim email/AI, jadi tidak menyentuh data asli maupun internet.
"""
import contextlib
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_TMP = tempfile.mkdtemp(prefix="pd-test-")
os.environ.setdefault("DATABASE_PATH", os.path.join(_TMP, "import.db"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app as app_module  # noqa: E402

EMAIL_ENV = {"BREVO_API_KEY": "test-key-not-real", "EMAIL_FROM": "noreply@example.com"}
LONG_TEXT = ("PERJANJIAN SEWA RUMAH. Pasal 1: Sewa sebesar Rp2.000.000 per bulan dibayar paling lambat tanggal 5. "
    "Pasal 3: Keterlambatan pembayaran dikenakan denda 2% per hari dari nilai sewa. "
    "Pasal 4: Pemilik berhak menaikkan harga sewa kapan saja dengan pemberitahuan 7 hari.")


def make_docx(paragraphs, table=None):
    import docx
    document = docx.Document()
    for text in paragraphs:
        document.add_paragraph(text)
    if table:
        grid = document.add_table(rows=len(table), cols=len(table[0]))
        for r, row in enumerate(table):
            for c, value in enumerate(row):
                grid.cell(r, c).text = value
    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()


class BaseCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_patch = mock.patch.object(app_module, "DB_PATH", Path(self.tmp.name) / "app.db")
        self.db_patch.start()
        app_module.init_db()
        self.sent = []
        self.mail_patch = mock.patch.object(app_module, "send_email", side_effect=self._fake_send)
        self.mail_patch.start()
        self.env_patch = mock.patch.dict(os.environ, EMAIL_ENV)
        self.env_patch.start()
        self.client = app_module.app.test_client()
        self.csrf = self.client.get("/api/me").get_json()["csrf"]

    def tearDown(self):
        self.env_patch.stop()
        self.mail_patch.stop()
        self.db_patch.stop()
        self.tmp.cleanup()

    def _fake_send(self, to, subject, html, text):
        self.sent.append({"to": to, "subject": subject, "text": text, "html": html})
        return True

    def last_code(self, email):
        for mail in reversed(self.sent):
            if mail["to"] == email:
                return re.search(r"Kode: (\d{6})", mail["text"]).group(1)
        self.fail("Tidak ada email untuk " + email)

    def post(self, url, body=None, client=None):
        client = client or self.client
        return client.post(url, json=body or {}, headers={"X-CSRF-Token": self.csrf})

    @contextlib.contextmanager
    def db(self):
        conn = sqlite3.connect(app_module.DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def expire_cooldown(self, email, purpose):
        with self.db() as conn:
            conn.execute("UPDATE login_attempts SET first_at=first_at-120 WHERE key=?",
                ("otp-cool:{}:{}".format(purpose, email),))

    def create_verified_user(self, email, password="rahasia123", role="user"):
        with self.db() as conn:
            conn.execute("INSERT INTO users(email,password_hash,role,email_verified) VALUES(?,?,?,1)",
                (email, app_module.generate_password_hash(password, method="pbkdf2:sha256"), role))

    def login(self, email, password="rahasia123", client=None):
        response = self.post("/api/login", {"email": email, "password": password}, client=client)
        self.assertEqual(response.status_code, 200, response.get_json())
        self.csrf = response.get_json()["csrf"]
        return response


class RegistrationOtpTests(BaseCase):
    def test_register_requires_email_service(self):
        with mock.patch.dict(os.environ, {"BREVO_API_KEY": "", "EMAIL_FROM": ""}):
            response = self.post("/api/register", {"email": "a@example.com", "password": "rahasia123"})
        self.assertEqual(response.status_code, 503)
        self.assertIn("email", response.get_json()["error"])
        with self.db() as conn:
            self.assertIsNone(conn.execute("SELECT id FROM users WHERE email='a@example.com'").fetchone())

    def test_register_send_failure_keeps_account_unverified(self):
        self.mail_patch.stop()
        with mock.patch.object(app_module, "send_email", return_value=False):
            response = self.post("/api/register", {"email": "gagal@example.com", "password": "rahasia123"})
        self.mail_patch.start()
        data = response.get_json()
        self.assertEqual(response.status_code, 201)
        self.assertFalse(data["email_sent"])
        self.assertIn("gagal dikirim", data["message"])
        with self.db() as conn:
            self.assertEqual(conn.execute("SELECT email_verified FROM users WHERE email='gagal@example.com'").fetchone()[0], 0)

    def test_full_registration_flow(self):
        email = "baru@example.com"
        response = self.post("/api/register", {"email": email, "password": "rahasia123"})
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["verify_required"])
        self.assertNotIn("recovery_code", response.get_json())
        code = self.last_code(email)

        # Login belum aktif sebelum OTP benar.
        blocked = self.post("/api/login", {"email": email, "password": "rahasia123"})
        self.assertEqual(blocked.status_code, 403)
        self.assertTrue(blocked.get_json()["verify_required"])

        wrong = "000000" if code != "000000" else "111111"
        self.assertEqual(self.post("/api/verify-email", {"email": email, "code": wrong}).status_code, 400)
        ok = self.post("/api/verify-email", {"email": email, "code": code})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["user"]["email"], email)
        self.assertTrue(self.client.get("/api/me").get_json()["authenticated"])
        self.csrf = ok.get_json()["csrf"]

        # Kode sekali pakai.
        self.assertEqual(self.post("/api/verify-email", {"email": email, "code": code}).status_code, 409)

    def test_otp_not_stored_in_plain_text(self):
        email = "hash@example.com"
        self.post("/api/register", {"email": email, "password": "rahasia123"})
        code = self.last_code(email)
        with self.db() as conn:
            dump = "\n".join(conn.iterdump())
        self.assertNotIn(code, re.sub(r"\d+\.\d+", "", dump))

    def test_otp_expires(self):
        email = "lama@example.com"
        self.post("/api/register", {"email": email, "password": "rahasia123"})
        code = self.last_code(email)
        with self.db() as conn:
            conn.execute("UPDATE email_otps SET expires_at=?", (time.time() - 1,))
        response = self.post("/api/verify-email", {"email": email, "code": code})
        self.assertEqual(response.status_code, 400)
        self.assertIn("kedaluwarsa", response.get_json()["error"])

    def test_otp_locked_after_too_many_attempts(self):
        email = "tebak@example.com"
        self.post("/api/register", {"email": email, "password": "rahasia123"})
        code = self.last_code(email)
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(app_module.OTP_MAX_ATTEMPTS):
            self.post("/api/verify-email", {"email": email, "code": wrong})
        response = self.post("/api/verify-email", {"email": email, "code": code})
        self.assertEqual(response.status_code, 400)

    def test_resend_cooldown_and_limit(self):
        email = "ulang@example.com"
        self.post("/api/register", {"email": email, "password": "rahasia123"})
        first = self.last_code(email)
        too_soon = self.post("/api/verify-email/resend", {"email": email})
        self.assertEqual(too_soon.status_code, 429)
        self.assertGreater(too_soon.get_json()["retry_after"], 0)
        self.expire_cooldown(email, "verify")
        again = self.post("/api/verify-email/resend", {"email": email})
        self.assertEqual(again.status_code, 200)
        second = self.last_code(email)
        if first != second:
            self.assertEqual(self.post("/api/verify-email", {"email": email, "code": first}).status_code, 400)
        for _ in range(app_module.OTP_MAX_SENDS_PER_EMAIL):
            self.expire_cooldown(email, "verify")
            last = self.post("/api/verify-email/resend", {"email": email})
        self.assertEqual(last.status_code, 429)

    def test_existing_verified_accounts_unchanged(self):
        self.create_verified_user("lama.aktif@example.com")
        self.login("lama.aktif@example.com")
        response = self.post("/api/register", {"email": "lama.aktif@example.com", "password": "lainlain1"})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.sent, [])

    def test_old_endpoints_removed(self):
        self.assertEqual(self.post("/api/recover", {"email": "x@example.com"}).status_code, 404)
        self.assertEqual(self.post("/api/recovery-code", {}).status_code, 404)
        self.assertEqual(self.client.get("/verify?token=abc").status_code, 404)


class ForgotPasswordTests(BaseCase):
    def test_response_does_not_reveal_registration(self):
        self.create_verified_user("ada@example.com")
        known = self.post("/api/password/forgot", {"email": "ada@example.com"})
        unknown = self.post("/api/password/forgot", {"email": "tidakada@example.com"})
        self.assertEqual(known.status_code, unknown.status_code)
        self.assertEqual(known.get_json(), unknown.get_json())
        self.assertEqual([m["to"] for m in self.sent], ["ada@example.com"])
        bad_known = self.post("/api/password/verify", {"email": "ada@example.com", "code": "123"})
        bad_unknown = self.post("/api/password/verify", {"email": "tidakada@example.com", "code": "123"})
        self.assertEqual(bad_known.get_json(), bad_unknown.get_json())

    def test_reset_flow(self):
        email = "lupa@example.com"
        self.create_verified_user(email, "katasandilama")
        self.post("/api/password/forgot", {"email": email})
        code = self.last_code(email)
        verified = self.post("/api/password/verify", {"email": email, "code": code})
        self.assertEqual(verified.status_code, 200)
        token = verified.get_json()["reset_token"]
        # OTP bukan cara masuk langsung.
        self.assertFalse(self.client.get("/api/me").get_json()["authenticated"])

        mismatch = self.post("/api/password/reset", {"reset_token": token, "new_password": "katasandibaru",
            "confirmation": "berbeda123"})
        self.assertEqual(mismatch.status_code, 400)
        done = self.post("/api/password/reset", {"reset_token": token, "new_password": "katasandibaru",
            "confirmation": "katasandibaru"})
        self.assertEqual(done.status_code, 200)
        self.assertEqual(self.post("/api/login", {"email": email, "password": "katasandilama"}).status_code, 401)
        self.login(email, "katasandibaru")
        reuse = self.post("/api/password/reset", {"reset_token": token, "new_password": "lainlagi99",
            "confirmation": "lainlagi99"})
        self.assertEqual(reuse.status_code, 400)

    def test_reset_otp_cannot_be_reused(self):
        email = "sekali@example.com"
        self.create_verified_user(email)
        self.post("/api/password/forgot", {"email": email})
        code = self.last_code(email)
        self.assertEqual(self.post("/api/password/verify", {"email": email, "code": code}).status_code, 200)
        self.assertEqual(self.post("/api/password/verify", {"email": email, "code": code}).status_code, 400)


class UploadTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.create_verified_user("unggah@example.com")
        self.login("unggah@example.com")

    def extract(self, name, raw):
        return self.client.post("/api/extract", data={"file": (io.BytesIO(raw), name)},
            headers={"X-CSRF-Token": self.csrf}, content_type="multipart/form-data")

    def test_multiple_files_processed_individually(self):
        files = [
            ("kontrak.txt", LONG_TEXT.encode("utf-8")),
            ("laporan.docx", make_docx(["Laporan penjualan kuartal tiga naik dua belas persen dibanding sebelumnya."],
                table=[["Bulan", "Penjualan"], ["Juli", "Rp100 juta"]])),
            ("gambar.exe", b"MZ" + b"0" * 100),
            ("lama.doc", b"\xd0\xcf\x11\xe0" + b"0" * 100),
        ]
        results = {}
        for name, raw in files:
            response = self.extract(name, raw)
            results[name] = response
            if response.status_code == 200:
                data = response.get_json()
                saved = self.post("/api/documents", {"name": data["name"], "text": data["text"],
                    "skipped_pages": data["skipped_pages"]})
                self.assertEqual(saved.status_code, 201)
        self.assertEqual(results["kontrak.txt"].status_code, 200)
        self.assertEqual(results["laporan.docx"].status_code, 200)
        self.assertIn("Rp100 juta", results["laporan.docx"].get_json()["text"])
        self.assertEqual(results["gambar.exe"].status_code, 415)
        self.assertIn("DOCX", results["gambar.exe"].get_json()["error"])
        self.assertEqual(results["lama.doc"].status_code, 415)
        names = [d["name"] for d in self.client.get("/api/workspace").get_json()["documents"]]
        self.assertEqual(sorted(names), ["kontrak.txt", "laporan.docx"])

    def test_size_limit(self):
        response = self.extract("besar.txt", b"a" * (app_module.MAX_UPLOAD_BYTES + 10))
        self.assertEqual(response.status_code, 413)
        self.assertIn("10 MB", response.get_json()["error"])

    def test_broken_docx(self):
        response = self.extract("rusak.docx", b"bukan zip")
        self.assertEqual(response.status_code, 400)

    def test_skipped_pages_saved(self):
        saved = self.post("/api/documents", {"name": "scan.pdf", "text": LONG_TEXT, "skipped_pages": 3})
        self.assertEqual(saved.get_json()["skipped_pages"], 3)
        docs = self.client.get("/api/workspace").get_json()["documents"]
        self.assertEqual(docs[0]["skipped_pages"], 3)


class DocumentManagementTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.create_verified_user("satu@example.com")
        self.create_verified_user("dua@example.com")
        self.login("satu@example.com")
        self.doc_id = self.post("/api/documents", {"name": "kontrak.txt", "text": LONG_TEXT}).get_json()["id"]
        self.other = app_module.app.test_client()
        self.other_csrf = self.other.get("/api/me").get_json()["csrf"]
        r = self.other.post("/api/login", json={"email": "dua@example.com", "password": "rahasia123"},
            headers={"X-CSRF-Token": self.other_csrf})
        self.other_csrf = r.get_json()["csrf"]
        self.other_doc = self.other.post("/api/documents", json={"name": "milik-dua.txt",
            "text": "Dokumen rahasia milik akun kedua yang berisi kata denda juga di dalamnya."},
            headers={"X-CSRF-Token": self.other_csrf}).get_json()["id"]

    def test_rename(self):
        response = self.client.patch("/api/documents/{}".format(self.doc_id), json={"name": "  Sewa   Rumah 2026 "},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["name"], "Sewa Rumah 2026")
        empty = self.client.patch("/api/documents/{}".format(self.doc_id), json={"name": "   "},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(empty.status_code, 400)
        foreign = self.client.patch("/api/documents/{}".format(self.other_doc), json={"name": "curian"},
            headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(foreign.status_code, 404)

    def test_search_is_per_account(self):
        results = self.client.get("/api/documents/search?q=denda").get_json()["results"]
        self.assertEqual([r["id"] for r in results], [self.doc_id])
        self.assertIn("denda", results[0]["snippet"])
        self.assertEqual(self.client.get("/api/documents/search?q=rahasia").get_json()["results"], [])
        by_name = self.client.get("/api/documents/search?q=KONTRAK").get_json()["results"]
        self.assertTrue(by_name[0]["in_name"])

    def test_export_pdf(self):
        response = self.client.get("/api/documents/{}/export.pdf".format(self.doc_id))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertTrue(response.data.startswith(b"%PDF"))
        from pypdf import PdfReader
        text = "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(response.data)).pages)
        self.assertIn("kontrak.txt", text)
        self.assertIn("Ringkasan", text)
        self.assertIn("Klausul yang perlu ditinjau", text)
        self.assertEqual(self.client.get("/api/documents/{}/export.pdf".format(self.other_doc)).status_code, 404)

    def test_export_pdf_with_ai_analysis_and_official_links(self):
        analysis = {"version": 4, "kind": "kontrak", "lbl": "Klausul yang perlu ditinjau", "ring": "Ringkasan AI.",
            "poin": ["Sewa bulanan"], "risk": ["denda 2% per hari — Kemungkinan hal yang perlu dicermati: besarnya denda"],
            "hi": [2], "score": 40, "tanya": ["Apakah denda bisa dinegosiasikan?"], "ai": True,
            "legal_search": {"text": "Penjelasan sumber.", "sources": [
                {"title": "peraturan.bpk.go.id", "url": "https://peraturan.bpk.go.id/Details/1"},
                {"title": "blog-hukum.com", "url": "https://blog-hukum.com/artikel"}], "suggestions_html": ""},
            "legal_search_error": ""}
        with self.db() as conn:
            conn.execute("UPDATE documents SET analysis=? WHERE id=?", (json.dumps(analysis), self.doc_id))
        response = self.client.get("/api/documents/{}/export.pdf".format(self.doc_id))
        self.assertIn(b"peraturan.bpk.go.id", response.data)
        self.assertNotIn(b"blog-hukum.com", response.data)

    def test_delete_document_isolation(self):
        response = self.client.delete("/api/documents/{}".format(self.other_doc), headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(response.status_code, 404)
        with self.db() as conn:
            self.assertIsNotNone(conn.execute("SELECT id FROM documents WHERE id=?", (self.other_doc,)).fetchone())


class AccountDeletionTests(BaseCase):
    def test_user_deletes_own_account(self):
        self.create_verified_user("hapus@example.com")
        self.create_verified_user("tetap@example.com")
        with self.db() as conn:
            keep_id = conn.execute("SELECT id FROM users WHERE email='tetap@example.com'").fetchone()[0]
            conn.execute("INSERT INTO documents(user_id,name,text) VALUES(?,?,?)", (keep_id, "tetap.txt", LONG_TEXT))
        self.login("hapus@example.com")
        self.post("/api/documents", {"name": "a.txt", "text": LONG_TEXT})
        self.client.put("/api/messages", json={"log": [{"r": "u", "t": "halo"}]}, headers={"X-CSRF-Token": self.csrf})

        self.assertEqual(self.post("/api/account/delete", {"password": "salah12345", "confirm": True}).status_code, 401)
        self.assertEqual(self.post("/api/account/delete", {"password": "rahasia123"}).status_code, 400)
        done = self.post("/api/account/delete", {"password": "rahasia123", "confirm": True})
        self.assertEqual(done.status_code, 200)
        self.assertFalse(self.client.get("/api/me").get_json()["authenticated"])
        with self.db() as conn:
            self.assertIsNone(conn.execute("SELECT id FROM users WHERE email='hapus@example.com'").fetchone())
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0], 1)

    def test_owner_cannot_delete_via_user_flow(self):
        self.create_verified_user("pemilik@example.com", role="owner")
        self.login("pemilik@example.com")
        response = self.post("/api/account/delete", {"password": "rahasia123", "confirm": True})
        self.assertEqual(response.status_code, 403)
        with self.db() as conn:
            self.assertIsNotNone(conn.execute("SELECT id FROM users WHERE email='pemilik@example.com'").fetchone())

    def test_requires_login(self):
        self.assertEqual(self.post("/api/account/delete", {"password": "x", "confirm": True}).status_code, 401)


class ChatAndLegalTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.create_verified_user("chat@example.com")
        self.login("chat@example.com")
        self.doc_id = self.post("/api/documents", {"name": "kontrak.txt", "text": LONG_TEXT}).get_json()["id"]

    def test_greeting_does_not_send_document_text(self):
        captured = {}

        def fake(system_text, prompt, **kwargs):
            captured["prompt"] = prompt
            return json.dumps({"answer": "Halo! Ada yang bisa dibantu?", "quote": "", "basis": "umum"})

        with mock.patch.object(app_module, "groq_completion", side_effect=fake):
            response = self.post("/api/documents/{}/ask".format(self.doc_id), {"question": "halo", "consent": True})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["basis"], "umum")
        self.assertNotIn("denda 2%", captured["prompt"])

    def test_document_answer_has_citation(self):
        reply = json.dumps({"answer": "Menurut Pasal 3, dendanya 2% per hari.",
            "quote": "Pasal 3: Keterlambatan pembayaran dikenakan denda 2% per hari dari nilai sewa.", "basis": "dokumen"})
        with mock.patch.object(app_module, "groq_completion", return_value=reply):
            response = self.post("/api/documents/{}/ask".format(self.doc_id),
                {"question": "Berapa dendanya?", "consent": True})
        data = response.get_json()
        self.assertEqual(data["basis"], "dokumen")
        self.assertGreaterEqual(data["sentence_index"], 0)

    def ask_with_reply(self, question="Berapa dendanya?"):
        reply = json.dumps({"answer": "Menurut Pasal 3, dendanya 2% per hari.",
            "quote": "Pasal 3: Keterlambatan pembayaran dikenakan denda 2% per hari dari nilai sewa.", "basis": "dokumen"})
        with mock.patch.object(app_module, "groq_completion", return_value=reply):
            return self.post("/api/documents/{}/ask".format(self.doc_id), {"question": question, "consent": True})

    def test_server_records_chat_history(self):
        data = self.ask_with_reply().get_json()
        self.assertEqual([m["r"] for m in data["log"]], ["u", "a"])
        log = self.client.get("/api/workspace").get_json()["log"]
        self.assertEqual([m["t"] for m in log], ["Berapa dendanya?", "Menurut Pasal 3, dendanya 2% per hari."])
        self.assertTrue(all(m["doc"] == self.doc_id for m in log))

    def test_browser_cannot_overwrite_recorded_history(self):
        self.ask_with_reply()
        fake = {"log": [{"r": "a", "t": "jawaban palsu", "doc": self.doc_id}]}
        response = self.client.put("/api/messages", json=fake, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(response.status_code, 409)
        cleared = self.client.put("/api/messages", json={"log": []}, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(cleared.status_code, 200)
        self.assertEqual(self.client.get("/api/workspace").get_json()["log"], [])

    def test_deleting_document_removes_its_messages(self):
        self.ask_with_reply()
        self.client.delete("/api/documents/{}".format(self.doc_id), headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(self.client.get("/api/workspace").get_json()["log"], [])

    def test_daily_ai_limit(self):
        with mock.patch.object(app_module, "AI_DAILY_LIMIT", 2):
            self.assertEqual(self.ask_with_reply().status_code, 200)
            self.assertEqual(self.ask_with_reply().status_code, 200)
            response = self.ask_with_reply()
        self.assertEqual(response.status_code, 429)

    def test_made_up_quote_is_not_labelled_as_document(self):
        reply = json.dumps({"answer": "Menurut Pasal 9, dendanya 10% per hari.",
            "quote": "Pasal 9: Denda 10% per hari.", "basis": "dokumen"})
        with mock.patch.object(app_module, "groq_completion", return_value=reply):
            data = self.post("/api/documents/{}/ask".format(self.doc_id),
                {"question": "Berapa dendanya?", "consent": True}).get_json()
        self.assertEqual(data["basis"], "belum_terverifikasi")
        self.assertEqual(data["sentence_index"], -1)

    def test_consent_still_required(self):
        with mock.patch.object(app_module, "groq_completion") as fake:
            response = self.post("/api/documents/{}/ask".format(self.doc_id), {"question": "Berapa dendanya?"})
        self.assertEqual(response.status_code, 400)
        fake.assert_not_called()

    def test_official_sources_filter(self):
        sources = app_module.official_sources([
            {"title": "peraturan.bpk.go.id", "url": "https://vertexaisearch.cloud.google.com/grounding-api-redirect/abc"},
            {"title": "hukumonline.com", "url": "https://vertexaisearch.cloud.google.com/grounding-api-redirect/def"},
            {"title": "MK", "url": "https://www.mkri.id/index.php?page=web.Putusan"},
            {"title": "palsu", "url": "https://go.id.contoh.com/"},
            {"title": "http", "url": "http://jdihn.go.id/"},
        ])
        self.assertEqual([s["domain"] for s in sources], ["peraturan.bpk.go.id", "www.mkri.id"])
        cleaned = app_module.sanitize_legal({"legal_search": {"text": "x", "sources": [
            {"title": "blog.com", "url": "https://blog.com/a"}]}})
        self.assertIsNone(cleaned["legal_search"])
        self.assertIn("belum tersedia", cleaned["legal_search_error"])


class UserFacingTextTests(unittest.TestCase):
    def test_no_project_or_simulation_wording(self):
        html = (Path(__file__).resolve().parents[1] / "templates" / "index.html").read_text(encoding="utf-8")
        for phrase in ("Proyek UAS", "proyek UAS", "Teknik Pemrograman", "simulasi", "kode pemulihan"):
            self.assertNotIn(phrase, html)


if __name__ == "__main__":
    unittest.main()


class EnglishLanguageTests(BaseCase):
    def test_error_messages_follow_english_header(self):
        self.create_verified_user("en@example.com")
        response = self.client.post("/api/login", json={"email": "en@example.com", "password": "salahsalah1"},
            headers={"X-CSRF-Token": self.csrf, "X-Lang": "en"})
        self.assertEqual(response.status_code, 401)
        error = response.get_json()["error"]
        self.assertNotIn("sandi", error.lower())

    def test_error_messages_stay_indonesian_by_default(self):
        self.create_verified_user("id@example.com")
        response = self.post("/api/login", {"email": "id@example.com", "password": "salahsalah1"})
        self.assertEqual(response.status_code, 401)
        self.assertIn("sandi", response.get_json()["error"].lower())

    def test_translate_patterns(self):
        import i18n_en
        self.assertEqual(i18n_en.translate("Klausul yang perlu ditinjau"), "Clauses to review")
        self.assertTrue(i18n_en.translate("Tunggu 5 detik sebelum meminta kode baru.").startswith("Wait 5"))
