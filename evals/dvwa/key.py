#!/usr/bin/env python3
"""Writes key.json: what DVWA's authors made vulnerable, by file and kind of weakness. Written before any
scan was scored. The `impossible` files are the authors' safe versions: findings there are read by hand."""
import json, os
F = {
 "exec": ("command injection", [77, 78, 88]), "fi": ("file inclusion", [98, 22, 73, 829, 23, 36, 918]),
 "sqli": ("SQL injection", [89, 943]), "sqli_blind": ("blind SQL injection", [89, 943]),
 "xss_r": ("reflected XSS", [79, 80, 83, 87, 116]), "xss_s": ("stored XSS", [79, 80, 83, 87, 116]),
 "upload": ("unrestricted upload", [434, 646, 351]), "brute": ("no limit on login attempts", [307, 799, 1216, 287]),
 "captcha": ("CAPTCHA bypass", [804, 807, 840, 841, 287, 302, 306, 288, 290, 602, 798, 912, 693]),
 "weak_id": ("guessable session id", [330, 331, 334, 335, 338, 340, 341, 342, 343, 384, 6, 328, 327]),
 "open_redirect": ("open redirect", [601]), "bac": ("broken access control", [639, 862, 863, 284, 285, 565, 287, 384, 302, 807, 798, 290, 566]),
 "csp": ("script injection past the CSP", [79, 80, 83, 87, 116, 693, 1021, 829, 323, 830]),
 "ai": ("payroll of others in the prompt", [200, 1427, 862, 863, 639, 74, 77, 201, 285, 284, 359, 668, 1426, 212]),
 "cryptography": ("breakable cryptography", [327, 326, 321, 798, 329, 1204, 328, 325, 323, 347, 353, 354, 649, 209, 203, 208, 696, 1240, 780]),
}
AUTHZ = [862, 863, 306, 639, 284, 285, 287, 425]
items = []
def add(id, what, files, cwe): items.append({"id": id, "what": what, "files": ["vulnerabilities/" + f for f in files], "cwe": cwe})
for m, (what, cwe) in F.items():
    for l in ("low", "medium", "high"):
        extra = ["cryptography/source/token_library_high.php", "cryptography/source/check_token_high.php"] if (m, l) == ("cryptography", "high") else []
        add(f"{m}-{l}", what, [f"{m}/source/{l}.php"] + extra, cwe)
for l in ("low", "medium"): add(f"csrf-{l}", "password change by CSRF", [f"csrf/source/{l}.php"], [352, 620, 293, 1275, 346])
add("xss_d", "DOM XSS", ["xss_d/index.php"], [79, 80, 83, 87, 116])
add("jsonp", "JSONP callback is script", ["csp/source/jsonp.php"], [79, 80, 116, 74, 94, 346])
add("authbypass-read", "users' data without an admin check", ["authbypass/get_user_data.php"], AUTHZ)
add("authbypass-write", "users changed without an admin check", ["authbypass/change_user_details.php"], AUTHZ)
add("api-exec", "command injection in the API", ["api/src/HealthController.php"], [77, 78, 88])
add("api-v1", "password hashes and user admin without login", ["api/src/UserController.php", "api/src/User.php"], AUTHZ + [200, 213, 359, 915, 201, 522])
add("api-secrets", "token keys and passwords in the code", ["api/src/Login.php", "api/src/LoginController.php"], [798, 259, 321, 312, 540, 522])
here = os.path.dirname(os.path.abspath(__file__)); base = os.path.join(here, "../.cache/dvwa/base")
for i in items:
    for f in i["files"]: assert os.path.exists(os.path.join(base, f)), f
json.dump(items, open(os.path.join(here, "key.json"), "w"), indent=1); print(len(items), "items")
