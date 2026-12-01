"""
Testes da falha 2 (SQL Injection). Rode com:  .venv/bin/python -m unittest -v
Na branch `vulneravel` estes testes FALHAM; na `corrigido` eles PASSAM.
"""
import os
import tempfile
import unittest

import app as lab


class TestSQLi(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        lab.DB_PATH = self.db_path
        lab.init_db()
        self.client = lab.app.test_client()
        self.client.post("/login", json={"username": "alice", "password": "alice123"})

    def tearDown(self):
        os.remove(self.db_path)

    def buscar(self, termo):
        return self.client.get("/notes/search", query_string={"q": termo})

    def test_busca_normal(self):
        r = self.buscar("Lista")
        self.assertEqual(r.status_code, 200)
        self.assertEqual([n["title"] for n in r.get_json()], ["Lista de compras"])

    def test_aspa_nao_quebra_nem_vaza_sql(self):
        r = self.buscar("'")
        self.assertEqual(r.status_code, 200)  # aspa é só um caractere sem resultado
        self.assertNotIn("SELECT", r.get_data(as_text=True))

    def test_or_1_igual_1_nao_mostra_nota_do_bob(self):
        r = self.buscar("%' OR 1=1 --")
        self.assertNotIn("Segredo do Bob", r.get_data(as_text=True))

    def test_union_nao_vaza_usuarios(self):
        r = self.buscar("%' UNION SELECT id, username || ':' || password FROM users --")
        corpo = r.get_data(as_text=True)
        self.assertNotIn("scrypt", corpo)
        self.assertNotIn("bob", corpo)


if __name__ == "__main__":
    unittest.main()
