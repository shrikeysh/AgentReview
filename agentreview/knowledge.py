"""Small knowledge base mapping rule ids to CWE identifiers, rationale and remediation.

Used by the Explainer agent so every finding carries an industry-standard reference even
when no LLM is configured.
"""

KB = {
    "SEC001": {
        "cwe": "CWE-798",
        "why": "Credentials committed to source code leak through version control, logs and shared builds.",
        "fix": "Load the secret from an environment variable or secrets manager, and rotate the exposed value.",
    },
    "SEC002": {
        "cwe": "CWE-95",
        "why": "eval/exec run arbitrary code, so any attacker-influenced input becomes remote code execution.",
        "fix": "Use ast.literal_eval for data, or a dispatch table of allowed operations instead of evaluating text.",
    },
    "SEC003": {
        "cwe": "CWE-78",
        "why": "Building a shell command from variables lets crafted input inject extra commands.",
        "fix": "Pass an argument list to subprocess.run([...]) without shell=True and validate inputs.",
    },
    "SEC004": {
        "cwe": "CWE-89",
        "why": "String-built SQL lets attackers change the query structure (SQL injection).",
        "fix": "Use parameterised queries, e.g. cursor.execute('SELECT ... WHERE id = ?', (user_id,)).",
    },
    "SEC005": {
        "cwe": "CWE-502",
        "why": "Deserialising untrusted data can execute attacker-controlled code during loading.",
        "fix": "Use json for data exchange, or yaml.safe_load; never unpickle data from untrusted sources.",
    },
    "SEC006": {
        "cwe": "CWE-327",
        "why": "MD5 and SHA-1 are broken for security purposes and vulnerable to collisions.",
        "fix": "Use hashlib.sha256 (or bcrypt/argon2 for passwords). Ignore if used only for non-security checksums.",
    },
    "SEC007": {
        "cwe": "CWE-295",
        "why": "Disabling TLS certificate verification allows man-in-the-middle attacks.",
        "fix": "Remove verify=False and trust a proper CA bundle instead.",
    },
    "SEC008": {
        "cwe": "CWE-489",
        "why": "Debug mode exposes an interactive console and stack traces to anyone who can reach the app.",
        "fix": "Drive debug from configuration and keep it off in production.",
    },
    "SEC010": {
        "cwe": "CWE-79",
        "why": "Writing untrusted strings as HTML enables cross-site scripting.",
        "fix": "Use textContent, or sanitise with a vetted library before inserting HTML.",
    },
    "BUG001": {
        "cwe": "CWE-1188",
        "why": "A mutable default is created once and shared across calls, causing surprising state leaks.",
        "fix": "Default to None and create the list/dict inside the function body.",
    },
    "BUG002": {
        "cwe": "CWE-396",
        "why": "A bare except also catches KeyboardInterrupt and SystemExit and hides real bugs.",
        "fix": "Catch the specific exceptions you expect, e.g. except ValueError.",
    },
    "BUG003": {
        "cwe": "CWE-390",
        "why": "Silently swallowing errors hides failures and makes debugging very hard.",
        "fix": "Log the exception or handle it explicitly; re-raise if you cannot recover.",
    },
    "BUG004": {
        "cwe": "CWE-697",
        "why": "'is' compares identity, not value; results with literals are implementation-dependent.",
        "fix": "Use == / != to compare values.",
    },
    "BUG005": {
        "cwe": "CWE-697",
        "why": "Comparing to None with == can be overridden by custom __eq__ methods.",
        "fix": "Use 'is None' / 'is not None'.",
    },
    "BUG006": {
        "cwe": "CWE-772",
        "why": "A file opened without a context manager may stay open if an exception occurs.",
        "fix": "Use 'with open(...) as f:' so the file is always closed.",
    },
    "BUG007": {
        "cwe": "CWE-561",
        "why": "Code after return/raise/break/continue never runs, which usually signals a logic error.",
        "fix": "Remove the dead code or fix the control flow that makes it unreachable.",
    },
    "BUG008": {
        "cwe": "CWE-369",
        "why": "Dividing by a literal zero always raises ZeroDivisionError.",
        "fix": "Correct the divisor or guard the operation.",
    },
    "BUG009": {
        "cwe": "CWE-1079",
        "why": "The file does not parse, so it cannot run and other checks are limited.",
        "fix": "Fix the syntax error reported on this line.",
    },
    "STY001": {"cwe": "", "why": "Very long functions are hard to read, test and review.",
               "fix": "Split the function into smaller, single-purpose helpers."},
    "STY002": {"cwe": "", "why": "Many parameters make a function hard to call correctly.",
               "fix": "Group related arguments into a dataclass or pass a config object."},
    "STY003": {"cwe": "", "why": "Deeply nested blocks are hard to follow.",
               "fix": "Use early returns / guard clauses or extract inner blocks into functions."},
    "STY004": {"cwe": "", "why": "High cyclomatic complexity means many execution paths to test.",
               "fix": "Break the function apart or replace branching with a lookup table."},
    "STY005": {"cwe": "", "why": "Public functions without docstrings are harder for others to use.",
               "fix": "Add a one-line docstring describing what the function does."},
    "STY006": {"cwe": "", "why": "Star imports pollute the namespace and hide where names come from.",
               "fix": "Import only the names you use."},
}


def lookup(rule):
    return KB.get(rule, {})
