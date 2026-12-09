"""Tests for the rules added by apply_security_rules.py. Each rule has cases that MUST fire and cases that MUST NOT."""
import ast
import unittest

from agentreview.agents import SecurityAgent
from agentreview.models import Context


def run(code):
    return SecurityAgent().analyze(Context(code, "t.py", "python", ast.parse(code)))


def rules(code):
    return sorted((f.rule, f.line) for f in run(code))


class SecretNames(unittest.TestCase):
    def test_flask_secret_key_subscript(self):
        self.assertIn(("SEC001", 1), rules("app.config['SECRET_KEY'] = 'aaaaaaa'\n"))

    def test_bare_password(self):
        self.assertIn(("SEC001", 1), rules("password = 'hunter22'\n"))

    def test_dict_style(self):
        self.assertIn(("SEC001", 1), rules("cfg = {'api_key': 'abc123def'}\n"))

    def test_not_for_env_lookup(self):
        self.assertEqual(rules("SECRET_KEY = os.environ['SECRET_KEY']\n"), [])

    def test_not_for_placeholder_or_empty(self):
        self.assertEqual(rules("password = 'your_password_here'\npassword = ''\n"), [])

    def test_not_for_names_that_merely_contain_the_word(self):
        self.assertEqual(rules("token_type = 'bearer'\npassword_label = 'Password'\n"), [])

    def test_not_for_comparison(self):
        self.assertEqual(rules("if password == 'hunter22':\n    pass\n"), [])

    def test_one_finding_per_line(self):
        self.assertEqual(len([f for f in run("db_password = 'hunter2222'\n") if f.rule == "SEC001"]), 1)


class InsecureRandom(unittest.TestCase):
    def test_key_from_getrandbits(self):
        self.assertIn(("SEC011", 3), rules("import random, hashlib\n\nkey = hashlib.sha256(str(random.getrandbits(256)).encode()).hexdigest()\n"))

    def test_password_from_choice(self):
        code = "import random\npassword = ''.join(random.choice('abc') for _ in range(8))\n"
        self.assertIn(("SEC011", 2), rules(code))

    def test_not_for_non_security_names(self):
        self.assertEqual(rules("import random\ndice = random.randint(1, 6)\ncolour = random.choice(['red', 'blue'])\n"), [])

    def test_secrets_module_is_fine(self):
        self.assertEqual(rules("import secrets\ntoken = secrets.token_hex(16)\n"), [])


class CleartextHttp(unittest.TestCase):
    def test_http_post(self):
        self.assertIn(("SEC012", 2), rules("import requests\nrequests.post('http://example.com/login', json={})\n"))

    def test_http_with_format(self):
        self.assertIn(("SEC012", 2), rules("import requests\nrequests.get('http://api.example.com/{}'.format(u))\n"))

    def test_https_is_fine(self):
        self.assertEqual(rules("import requests\nrequests.get('https://example.com')\n"), [])

    def test_loopback_is_fine(self):
        code = "import requests\nrequests.get('http://127.0.0.1:5000/x')\nrequests.get('http://localhost/x')\nrequests.get('http://127.0.1.1:5000/x')\n"
        self.assertEqual(rules(code), [])


class CookieFlags(unittest.TestCase):
    def test_missing_both(self):
        f = [x for x in run("response.set_cookie('sid', value)\n") if x.rule == "SEC013"]
        self.assertEqual((len(f), f[0].cwe), (1, "CWE-614"))

    def test_missing_httponly_only(self):
        f = [x for x in run("response.set_cookie('sid', value, secure=True)\n") if x.rule == "SEC013"]
        self.assertEqual((len(f), f[0].cwe), (1, "CWE-1004"))

    def test_both_flags_is_fine(self):
        self.assertEqual(rules("response.set_cookie('sid', value, secure=True, httponly=True)\n"), [])

    def test_clearing_a_cookie_is_ignored(self):
        self.assertEqual(rules("response.set_cookie('sid', '', expires=0)\nresponse.set_cookie('sid', 'x', max_age=0)\n"), [])

    def test_unknown_kwargs_are_not_guessed(self):
        self.assertEqual(rules("response.set_cookie('sid', value, **opts)\n"), [])


if __name__ == "__main__":
    unittest.main()
