
from backend.app.scanners.python_scanner import scan_python_code

def test_eval_detection():
    result = scan_python_code("result = eval(user_input)")
    assert result["status"] == "completed"
    assert result["findings"][0]["rule_id"] == "CG-PY-001"

def test_exec_detection():
    result = scan_python_code("exec(user_input)")
    assert result["findings"][0]["rule_id"] == "CG-PY-002"

def test_multiple_vulnerabilities():
    code = """
import subprocess
import hashlib
eval(user_input)
exec(user_input)
subprocess.run('ls', shell=True)
hashlib.md5(b'password')
"""
    result = scan_python_code(code)

    detected_rules = {
        finding["rule_id"] for finding in result["findings"]
    }

    assert detected_rules == {
        "CG-PY-001", "CG-PY-002",
        "CG-PY-003", "CG-PY-006",
    }

def test_safe_code():
    code = """
name = "Riddhi"
age = 21
print(name, age)
"""
    result = scan_python_code(code)
    assert result["status"] == "completed"
    assert result["total_findings"] == 0

def test_invalid_python():
    result = scan_python_code("def hello(:")
    assert result["status"] == "invalid"
    assert result["total_findings"] == 0

def test_pickle_detection():
    result = scan_python_code("import pickle\ndata = pickle.loads(user_data)")
    assert result["findings"][0]["rule_id"] == "CG-PY-004"

def test_unsafe_yaml_detection():
    result = scan_python_code("import yaml\ndata = yaml.load(user_data)")
    assert result["findings"][0]["rule_id"] == "CG-PY-005"

def test_safe_yaml_detection():
    code = "import yaml\ndata = yaml.load(user_data, Loader=yaml.SafeLoader)"
    assert scan_python_code(code)["total_findings"] == 0

def test_weak_hash_detection():
    result = scan_python_code("import hashlib\nhashlib.md5(b'password')")
    assert result["findings"][0]["rule_id"] == "CG-PY-006"

def test_finding_line_number():
    result = scan_python_code('name = "Riddhi"\nresult = eval(user_input)')
    assert result["findings"][0]["line"] == 2

def test_hardcoded_password_detection():
    result = scan_python_code('password = "admin123"')
    assert result["findings"][0]["rule_id"] == "CG-PY-007"
    assert result["findings"][0]["severity"] == "CRITICAL"

def test_hardcoded_api_key_detection():
    result = scan_python_code('API_KEY = "sk_live_abcdefghijklmnop"')
    assert result["findings"][0]["rule_id"] == "CG-PY-007"

def test_environment_variable_not_flagged():
    code = 'import os\npassword = os.getenv("DB_PASSWORD")'
    assert scan_python_code(code)["total_findings"] == 0

def test_placeholder_password_not_flagged():
    assert scan_python_code('password = "your_password"')["total_findings"] == 0

def test_disabled_ssl_verification_detection():
    code = 'import requests\nrequests.get("https://example.com", verify=False)'
    result = scan_python_code(code)
    assert result["findings"][0]["rule_id"] == "CG-PY-008"
    assert result["findings"][0]["severity"] == "HIGH"

def test_ssl_verification_enabled_not_flagged():
    code = 'import requests\nrequests.get("https://example.com", verify=True)'
    assert scan_python_code(code)["total_findings"] == 0

def test_sql_injection_fstring_detection():
    code = """
import sqlite3
cursor.execute(f"SELECT * FROM users WHERE name = '{username}'")
"""
    result = scan_python_code(code)
    assert any(f["rule_id"] == "CG-PY-009" for f in result["findings"])

def test_sql_injection_concatenation_detection():
    code = """
query = "SELECT * FROM users WHERE name = '" + username
cursor.execute(query)
"""
    result = scan_python_code(code)
    assert any(f["rule_id"] == "CG-PY-009" for f in result["findings"])

def test_parameterized_sql_not_flagged():
    code = """
cursor.execute(
    "SELECT * FROM users WHERE name = ?",
    (username,)
)
"""
    assert scan_python_code(code)["total_findings"] == 0
def test_sql_injection_fstring_detection():
    code = """
import sqlite3
cursor.execute(f"SELECT * FROM users WHERE name = '{username}'")
"""
    result = scan_python_code(code)
    assert any(f["rule_id"] == "CG-PY-009" for f in result["findings"])

def test_sql_injection_concatenation_detection():
    code = """
query = "SELECT * FROM users WHERE name = '" + username
cursor.execute(query)
"""
    result = scan_python_code(code)
    assert any(f["rule_id"] == "CG-PY-009" for f in result["findings"])

def test_parameterized_sql_not_flagged():
    code = """
cursor.execute(
    "SELECT * FROM users WHERE name = ?",
    (username,)
)
"""
    result = scan_python_code(code)
    assert result["total_findings"] == 0