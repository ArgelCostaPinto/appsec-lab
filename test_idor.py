"""
Testes da falha 1 (IDOR). Rode com:  .venv/bin/python -m unittest -v
Na branch `vulneravel` estes testes FALHAM (prova da falha);
na branch `corrigido` eles PASSAM (prova da correção).
"""
import os
import tempfile
import unittest

import app as lab


class TestIDOR(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        lab.DB_PATH = self.db_path
        lab.init_db()
        self.client = lab.app.test_client()
        r = self.client.post("/login", json={"username": "alice", "password": "alice123"})
        self.assertEqual(r.status_code, 200)

    def tearDown(self):
        os.remove(self.db_path)

    def test_alice_le_propria_nota(self):
        r = self.client.get("/notes/1")
        self.assertEqual(r.status_code, 200)

    def test_alice_nao_le_nota_do_bob(self):
        r = self.client.get("/notes/3")
        self.assertEqual(r.status_code, 404)
        self.assertNotIn("bob-wifi", r.get_data(as_text=True))

    def test_alice_nao_altera_nota_do_bob(self):
        r = self.client.put("/notes/3", json={"title": "hackeado", "content": "x"})
        self.assertEqual(r.status_code, 404)
        # confirma direto no banco que a nota do Bob continua intacta
        self.client.post("/logout")
        self.client.post("/login", json={"username": "bob", "password": "bob123"})
        self.assertEqual(self.client.get("/notes/3").get_json()["title"], "Segredo do Bob")

    def test_nota_inexistente_e_alheia_respondem_igual(self):
        """Sem enumeração: nota do Bob e nota que não existe são indistinguíveis."""
        alheia = self.client.get("/notes/3")
        inexistente = self.client.get("/notes/999")
        self.assertEqual(alheia.status_code, inexistente.status_code)
        self.assertEqual(alheia.get_json(), inexistente.get_json())


if __name__ == "__main__":
    unittest.main()
