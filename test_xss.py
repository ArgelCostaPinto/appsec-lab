"""
Testes da falha 3 (XSS armazenado). Rode com:  .venv/bin/python -m unittest -v
Na branch `vulneravel` os testes de XSS FALHAM; na `corrigido` eles PASSAM.
"""
import os
import tempfile
import unittest

import app as lab

PAYLOAD = "<b>oi</b><script>alert(1)</script>"


class TestXSS(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        lab.DB_PATH = self.db_path
        lab.init_db()
        self.alice = lab.app.test_client()
        self.bob = lab.app.test_client()
        self.alice.post("/login", data={"username": "alice", "password": "alice123"})
        self.bob.post("/login", json={"username": "bob", "password": "bob123"})

    def tearDown(self):
        os.remove(self.db_path)

    def test_login_pelo_formulario_redireciona_para_mural(self):
        r = lab.app.test_client().post("/login", data={"username": "bob", "password": "bob123"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/mural")

    def test_mensagem_normal_aparece(self):
        self.alice.post("/mural", data={"msg": "bom dia"})
        self.assertIn("bom dia", self.bob.get("/mural").get_data(as_text=True))

    def test_script_nao_chega_cru_no_navegador_do_bob(self):
        self.alice.post("/mural", data={"msg": PAYLOAD})
        html = self.bob.get("/mural").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)  # aparece como TEXTO, escapado

    def test_mural_envia_content_security_policy(self):
        r = self.bob.get("/mural")
        self.assertIn("script-src", r.headers.get("Content-Security-Policy", ""))


if __name__ == "__main__":
    unittest.main()
