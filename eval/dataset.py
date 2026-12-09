"""Hand-labelled evaluation cases: (name, filename, code, expected rule ids).

Positive cases contain exactly the listed issues; negative cases look similar but are safe and
must produce NO findings (they measure false positives).

IMPORTANT: these were written alongside the rules, so treat the scores as a regression suite.
Before quoting numbers on a resume, add 30+ snippets taken from real-world / intentionally
vulnerable Python projects that you did NOT write the rules against.
"""

CASES = [
    # ---- positives: security
    ("sql_concat", "a.py", 'def f(cur, uid):\n    cur.execute("SELECT * FROM t WHERE id=" + uid)\n', {"SEC004"}),
    ("sql_fstring", "a.py", 'def f(cur, uid):\n    cur.execute(f"SELECT * FROM t WHERE id={uid}")\n', {"SEC004"}),
    ("sql_format", "a.py", 'def f(cur, uid):\n    cur.execute("SELECT * FROM t WHERE id={}".format(uid))\n', {"SEC004"}),
    ("sql_percent", "a.py", 'def f(cur, n):\n    cur.execute("SELECT * FROM t WHERE n=\'%s\'" % n)\n', {"SEC004"}),
    ("shell_true_dynamic", "a.py", 'import subprocess\ndef f(p):\n    subprocess.run("ls " + p, shell=True)\n', {"SEC003"}),
    ("os_system_dynamic", "a.py", 'import os\ndef f(p):\n    os.system("rm -rf " + p)\n', {"SEC003"}),
    ("eval_dynamic", "a.py", "def f(s):\n    return eval(s)\n", {"SEC002"}),
    ("exec_dynamic", "a.py", "def f(s):\n    exec(s)\n", {"SEC002"}),
    ("pickle_loads", "a.py", "import pickle\ndef f(b):\n    return pickle.loads(b)\n", {"SEC005"}),
    ("yaml_load", "a.py", "import yaml\ndef f(s):\n    return yaml.load(s)\n", {"SEC005"}),
    ("md5_hash", "a.py", "import hashlib\ndef f(p):\n    return hashlib.md5(p).hexdigest()\n", {"SEC006"}),
    ("verify_false", "a.py", 'import requests\ndef f():\n    return requests.get("https://x.io", verify=False)\n', {"SEC007"}),
    ("flask_debug", "a.py", "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n", {"SEC008"}),
    ("hardcoded_password", "a.py", 'db_password = "correct-horse-battery"\n', {"SEC001"}),
    ("aws_key", "a.py", 'KEY = "AKIAABCDEFGHIJKLMNOP"\n', {"SEC001"}),
    ("js_eval_innerhtml", "a.js", "function f(s, el) {\n  el.innerHTML = s;\n  return eval(s);\n}\n", {"SEC002", "SEC010"}),
    # ---- positives: bugs
    ("mutable_default", "a.py", "def f(x, acc=[]):\n    acc.append(x)\n    return acc\n", {"BUG001"}),
    ("bare_except_pass", "a.py", "def f():\n    try:\n        g()\n    except:\n        pass\n", {"BUG002", "BUG003"}),
    ("is_literal", "a.py", 'def f(x):\n    return x is "a"\n', {"BUG004"}),
    ("eq_none", "a.py", "def f(x):\n    return x == None\n", {"BUG005"}),
    ("open_without_with", "a.py", "def f(p):\n    h = open(p)\n    return h.read()\n", {"BUG006"}),
    ("unreachable", "a.py", "def f():\n    return 1\n    print('never')\n", {"BUG007"}),
    ("div_zero", "a.py", "def f(x):\n    return x / 0\n", {"BUG008"}),
    ("syntax_error", "a.py", "def f(:\n    pass\n", {"BUG009"}),
    # ---- negatives: safe code that resembles the flagged patterns
    ("safe_parameterised_sql", "a.py", 'def f(cur, uid):\n    cur.execute("SELECT * FROM t WHERE id = ?", (uid,))\n', set()),
    ("safe_subprocess_list", "a.py", 'import subprocess\ndef f(p):\n    subprocess.run(["ls", p], check=True)\n', set()),
    ("safe_literal_eval", "a.py", "import ast\ndef f(s):\n    return ast.literal_eval(s)\n", set()),
    ("safe_yaml", "a.py", "import yaml\ndef f(s):\n    return yaml.safe_load(s)\n", set()),
    ("safe_sha256", "a.py", "import hashlib\ndef f(p):\n    return hashlib.sha256(p).hexdigest()\n", set()),
    ("safe_md5_checksum", "a.py", "import hashlib\ndef f(p):\n    return hashlib.md5(p, usedforsecurity=False).hexdigest()\n", set()),
    ("safe_env_secret", "a.py", 'import os\nAPI_KEY = os.environ["API_KEY"]\n', set()),
    ("safe_placeholder_secret", "a.py", 'password = "your-password-here"\n', set()),
    ("safe_constant_shell", "a.py", 'import subprocess\nsubprocess.run("ls -l", shell=True)\n', set()),
    ("safe_with_open", "a.py", "def f(p):\n    with open(p) as h:\n        return h.read()\n", set()),
    ("safe_is_none_true", "a.py", "def f(x, y):\n    return x is None or y is True\n", set()),
    ("safe_none_default", "a.py", "def f(x, acc=None):\n    acc = acc or []\n    acc.append(x)\n    return acc\n", set()),
    ("safe_specific_except", "a.py", "def f(s):\n    try:\n        return int(s)\n    except ValueError:\n        return 0\n", set()),
    ("safe_js_textcontent", "a.js", "function f(s, el) {\n  el.textContent = s;\n}\n", set()),
]
