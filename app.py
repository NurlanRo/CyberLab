
import os
import hmac
from datetime import datetime, timezone
from flask import Flask, request, redirect, session, url_for, render_template_string, abort
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["100 per hour"],
    storage_uri="memory://"
)

ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
DEMO_CODE = os.environ["DEMO_CODE"]

# Yalnız yaddaşda saxlanılır; server yenidən başladıqda silinir.
attempts = []

PAGE = """
<!doctype html>
<html lang="az">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CyberLab — Təlim simulyatoru</title>
<style>
body{font-family:Arial;background:#f4f6f8;margin:0;color:#222}
main{max-width:390px;margin:45px auto;padding:25px;background:white;
border:1px solid #ddd;border-radius:12px}
input,button{box-sizing:border-box;width:100%;padding:13px;margin:7px 0}
button{background:#1769aa;color:white;border:0;border-radius:6px}
.note{font-size:13px;color:#555;line-height:1.5}
</style>
</head>
<body><main>
<h2>CyberLab</h2>
<h3>Giriş təhlükəsizliyi simulyatoru</h3>
<p class="note">Bu, təlim məqsədli müstəqil simulyatordur.
Real sosial şəbəkə və ya bank xidməti deyil. Yalnız aşağıdakı
test kodundan istifadə et.</p>
<form method="post">
<input name="username" placeholder="Test istifadəçi adı"
maxlength="40" required>
<input name="test_code" type="password"
placeholder="Laboratoriya test kodu" maxlength="40" required>
<button type="submit">Test et</button>
</form>
{% if result %}<p>{{ result }}</p>{% endif %}
</main></body></html>
"""

@app.get("/")
def home():
    return render_template_string(PAGE, result=None)

@app.post("/")
@limiter.limit("5 per minute")
def simulate_login():
    username = request.form.get("username", "").strip()[:40]
    test_code = request.form.get("test_code", "")[:40]

    if not username or not test_code:
        abort(400)

    success = hmac.compare_digest(test_code, DEMO_CODE)

    # Test kodu saxlanılmır və jurnala yazılmır.
    attempts.append({
    "username": username,
    "code_length": len(test_code),
    "success": success,
    "time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
})

    result = (
        "TEST UĞURLU: simulyasiya edilmiş giriş qəbul edildi."
        if success else
        "TEST UĞURSUZ: simulyasiya edilmiş giriş rədd edildi."
    )
    return render_template_string(PAGE, result=result)

ADMIN_PAGE = """
<!doctype html><html lang="az"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CyberLab Admin</title>
<style>
body{font-family:Arial;background:#101820;color:white;padding:20px}
input,button{padding:10px;margin:5px}
table{border-collapse:collapse;width:100%}
td,th{border:1px solid #667;padding:8px;text-align:left}
a{color:#8bd5ff}
</style>
<h2>CyberLab Admin</h2>
{% if not logged_in %}
<form method="post">
<input type="password" name="admin_password"
placeholder="Admin parolu" required>
<button>Daxil ol</button>
</form>
{% else %}
<p>Test cəhdləri: {{ rows|length }}</p>
<p><a href="/admin">Yenilə</a> | <a href="/logout">Çıxış</a></p>
<table><<tr>
<th>İstifadəçi adı</th>
<th>Test kodunun uzunluğu</th>
<th>Giriş nəticəsi</th>
<th>Tarix və saat</th>
</tr>
{% for row in rows %}
<tr>
<td>{{ row.username }}</td>
<td>{{ row.code_length }}</td>
<td>{{ "Uğurlu" if row.success else "Uğursuz" }}</td>
<td>{{ row.time }}</td>
</tr>
{% endfor %}
</table>
{% endif %}
</html>
"""

@app.route("/admin", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def admin():
    if request.method == "POST":
        supplied = request.form.get("admin_password", "")
        if hmac.compare_digest(supplied, ADMIN_PASSWORD):
            session["admin"] = True
        else:
            abort(401)

    if not session.get("admin"):
        return render_template_string(
            ADMIN_PAGE, logged_in=False, rows=[]
        )

    return render_template_string(
        ADMIN_PAGE, logged_in=True, rows=attempts
    )

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("admin"))

@app.get("/health")
def health():
    return {"status": "ok"}
