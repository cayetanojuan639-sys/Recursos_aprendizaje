
import os
import io
import csv
import secrets
import traceback
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, render_template_string, request, redirect, url_for, flash,
    send_from_directory, jsonify, session, make_response, abort
)
from flask_mysqldb import MySQL
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
import speech_recognition as sr

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET', 'dev_secret_cecytem')

app.config['MYSQL_HOST'] = os.environ.get('MYSQL_HOST', 'localhost')
app.config['MYSQL_USER'] = os.environ.get('MYSQL_USER', 'root')
app.config['MYSQL_PASSWORD'] = os.environ.get('MYSQL_PASSWORD', 'admin')
app.config['MYSQL_DB'] = os.environ.get('MYSQL_DB', 'cecytem_db')
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

# Uploads
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

STATIC_UPLOADS = os.path.join(BASE_DIR, 'static', 'uploads')
os.makedirs(STATIC_UPLOADS, exist_ok=True)

# Behaviour settings
INACTIVITY_TIMEOUT = int(os.environ.get('INACTIVITY_TIMEOUT', 30 * 60))  # seconds
MAX_LOGIN_ATTEMPTS = int(os.environ.get('MAX_LOGIN_ATTEMPTS', 4))
LOCKOUT_MINUTES = int(os.environ.get('LOCKOUT_MINUTES', 15))
PASSWORD_RESET_EXPIRY_MINUTES = int(os.environ.get('PWD_RESET_EXPIRY_MINUTES', 60))

mysql = MySQL(app)

# Subjects visible to students
STUDENT_SUBJECTS = [
    "Lengua y comunicacion",
    "Ingles",
    "Programacion",
    "Biologia",
    "Pensamiento matematico",
    "Humanidades",
    "Orientacion"
]

# Map normalized subject name to a specific template filename (if present in templates/)
SUBJECT_TEMPLATE_MAP = {
    s.lower(): f"materia_{s.lower().replace(' ', '_')}.html" for s in STUDENT_SUBJECTS
}
# The generic fallback template used previously
GENERIC_MATERIA_TEMPLATE = "materia_view.html"

# ---------- Helpers ----------
def fetchall(query, params=()):
    cur = mysql.connection.cursor()
    cur.execute(query, params)
    rows = cur.fetchall()
    cur.close()
    return rows

def fetchone(query, params=()):
    cur = mysql.connection.cursor()
    cur.execute(query, params)
    row = cur.fetchone()
    cur.close()
    return row

def exec_query(query, params=()):
    cur = mysql.connection.cursor()
    cur.execute(query, params)
    mysql.connection.commit()
    cur.close()

# ---------- Ensure auxiliary tables required by the app ----------
def ensure_aux_tables():
    cur = mysql.connection.cursor()
    # login attempts
    cur.execute("""
    CREATE TABLE IF NOT EXISTS login_attempts (
      id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(255),
      ip VARCHAR(45),
      success TINYINT(1) NOT NULL DEFAULT 0,
      ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX (username),
      INDEX (ip),
      INDEX (ts)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)
    # password resets
    cur.execute("""
    CREATE TABLE IF NOT EXISTS password_resets (
      id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(255) NOT NULL,
      token VARCHAR(255) NOT NULL,
      expires_at DATETIME NOT NULL,
      used TINYINT(1) NOT NULL DEFAULT 0,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY ux_token (token),
      INDEX (username)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)
    # private messages
    cur.execute("""
    CREATE TABLE IF NOT EXISTS private_messages (
      id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      emisor_username VARCHAR(255) NOT NULL,
      receptor_username VARCHAR(255) NOT NULL,
      mensaje TEXT,
      hora DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      leido TINYINT(1) NOT NULL DEFAULT 0,
      INDEX (emisor_username),
      INDEX (receptor_username)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)
    # action logs / bitácora
    cur.execute("""
    CREATE TABLE IF NOT EXISTS action_logs (
      id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(255),
      action VARCHAR(255),
      details TEXT,
      ip VARCHAR(45),
      ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX (username),
      INDEX (action),
      INDEX (ts)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)
    # resource downloads log (registro de descargas)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS resource_downloads (
      id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      recurso_id INT UNSIGNED,
      usuario VARCHAR(255),
      archivo VARCHAR(1024),
      ip VARCHAR(45),
      ts DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX (recurso_id),
      INDEX (usuario),
      INDEX (ts)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)
    mysql.connection.commit()
    cur.close()

# ---------- Security helpers ----------
def record_login_attempt(username, success, ip):
    cur = mysql.connection.cursor()
    cur.execute(
        "INSERT INTO login_attempts (username, ip, success, ts) VALUES (%s, %s, %s, %s)",
        (username, ip, 1 if success else 0, datetime.utcnow())
    )
    mysql.connection.commit()
    cur.close()
    # also add to action_logs for better traceability
    try:
        log_action(username or 'unknown', 'login_attempt', f"success={1 if success else 0}", ip)
    except Exception:
        pass

def get_recent_failed_attempts(username, ip, window_minutes=LOCKOUT_MINUTES):
    cur = mysql.connection.cursor()
    cutoff = datetime.utcnow() - timedelta(minutes=window_minutes)
    cur.execute(
        "SELECT COUNT(*) AS cnt, MAX(ts) AS last_fail FROM login_attempts WHERE username=%s AND ip=%s AND success=0 AND ts >= %s",
        (username, ip, cutoff)
    )
    row = cur.fetchone()
    cur.close()
    if not row:
        return 0, None
    return int(row.get('cnt', 0)), row.get('last_fail')

def is_account_locked(username, ip):
    cnt, last_fail = get_recent_failed_attempts(username, ip)
    if cnt >= MAX_LOGIN_ATTEMPTS:
        if last_fail is None:
            return True, datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
        unlock_time = last_fail + timedelta(minutes=LOCKOUT_MINUTES)
        return datetime.utcnow() < unlock_time, unlock_time
    return False, None

def generate_reset_token():
    return secrets.token_urlsafe(32)

def is_hashed(pw):
    # Werkzeug puede usar diferentes métodos: pbkdf2, scrypt, etc.
    return isinstance(pw, str) and (':' in pw) and any(
        pw.startswith(method + ':') for method in ['pbkdf2', 'scrypt', 'argon2', 'bcrypt']
    )

# ---------- Action log helper ----------
def log_action(username, action, details=None, ip=None):
    try:
        cur = mysql.connection.cursor()
        cur.execute("INSERT INTO action_logs (username, action, details, ip, ts) VALUES (%s,%s,%s,%s,%s)",
                    (username, action, details or '', ip or (request.remote_addr if request else None), datetime.utcnow()))
        mysql.connection.commit()
        cur.close()
    except Exception:
        # Never crash the app because of logging
        print("Failed to write action log:", traceback.format_exc())

# ---------- Session timeout ----------
@app.before_request
def check_session_timeout():
    if request.endpoint in ('static',):
        return
    now_ts = datetime.utcnow().timestamp()
    last = session.get('last_active')
    if last:
        try:
            last = float(last)
            if now_ts - last > INACTIVITY_TIMEOUT:
                user = session.get('username')
                session.clear()
                if user:
                    log_action(user, 'session_timeout', 'Sesión cerrada por inactividad', request.remote_addr)
                flash('Sesión cerrada por inactividad', 'warning')
                return redirect(url_for('login'))
        except Exception:
            session.pop('last_active', None)
    session['last_active'] = now_ts

# ---------- Auth decorators ----------
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('username'):
            flash('Inicia sesión para continuar', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def role_required(*allowed_roles):
    """
    Wrapper for route authorization.

    Change: Treat 'directivo' as a super-role: if the current user's role == 'directivo'
    they are allowed to access any route protected by role_required regardless of
    the allowed_roles list. This implements the requested behavior "directivo puede acceder a todo".
    """
    def wrapper(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            role = session.get('role')
            if not role:
                username = session.get('username')
                if username:
                    row = fetchone("SELECT role FROM users WHERE username = %s", (username,))
                    role = row.get('role') if row else None
                    session['role'] = role
            # If user is directivo allow everything
            if role == 'directivo':
                return f(*args, **kwargs)
            # If allowed_roles is empty, allow all logged users
            if allowed_roles and role not in allowed_roles:
                # Students trying to access admin pages go to dashboard
                flash('No tienes permiso para acceder a este recurso', 'danger')
                return redirect(url_for('dashboard') if session.get('role') == 'student' else url_for('menu'))
            return f(*args, **kwargs)
        return decorated
    return wrapper

# ---------- Routes: auth ----------
@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/crear_cuenta', methods=['GET', 'POST'])
def crear_cuenta():
    if request.method == 'POST':
        nombre = request.form.get('nombre', '').strip()
        apellidos = request.form.get('apellidos', '').strip()
        correo = request.form.get('correo', '').strip()
        usuario = request.form.get('usuario', '').strip()
        contrasena = request.form.get('contrasena')
        role = request.form.get('role', 'student')

        if not all([nombre, apellidos, correo, usuario, contrasena]):
            flash('Completa los campos requeridos', 'warning')
            return redirect(url_for('crear_cuenta'))

        if fetchone("SELECT id FROM users WHERE username = %s", (usuario,)):
            flash('El usuario ya existe', 'danger')
            return redirect(url_for('crear_cuenta'))

        hashed = generate_password_hash(contrasena)
        cur = mysql.connection.cursor()
        cur.execute(
            "INSERT INTO users (username, password, nombre, apellidos, email, role, auto_admin) VALUES (%s,%s,%s,%s,%s,%s,%s)",
            (usuario, hashed, nombre, apellidos, correo, role, False)
        )
        mysql.connection.commit()
        cur.close()
        log_action(usuario, 'create_user', f'Cuenta creada role={role}', request.remote_addr)
        flash('Cuenta creada. Inicia sesión.')
        return redirect(url_for('login'))

    return render_template('crear_cuenta.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        usuario = request.form.get('usuario', '').strip()
        contrasena = request.form.get('contrasena')
        ip = request.remote_addr or 'unknown'

        if not usuario or not contrasena:
            flash('Introduce usuario y contraseña', 'warning')
            return redirect(url_for('login'))

        locked, unlock_time = is_account_locked(usuario, ip)
        if locked:
            flash(f'Tu cuenta está bloqueada temporalmente. Intenta de nuevo después de {unlock_time}.', 'danger')
            return redirect(url_for('login'))

        user = fetchone("SELECT * FROM users WHERE username = %s", (usuario,))
        if user:
            stored = user.get('password') or ''
            valid = False
            try:
                if is_hashed(stored):
                    valid = check_password_hash(stored, contrasena)
                else:
                    # legacy plaintext -> accept and upgrade to hash
                    if stored == contrasena:
                        valid = True
                        new_h = generate_password_hash(contrasena)
                        cur = mysql.connection.cursor()
                        cur.execute("UPDATE users SET password = %s WHERE username = %s", (new_h, usuario))
                        mysql.connection.commit()
                        cur.close()
            except Exception:
                valid = False

            if valid:
                session['username'] = usuario
                session['user_id'] = user.get('id')
                session['display_name'] = user.get('nombre') or usuario
                session['role'] = user.get('role') or 'student'
                session['last_active'] = datetime.utcnow().timestamp()
                record_login_attempt(usuario, True, ip)
                log_action(usuario, 'login', 'Inicio de sesión exitoso', ip)
                flash(f"Bienvenido, {session['display_name']}", 'success')
                # Students go directly to dashboard (no full menu)
                if session.get('role') == 'student':
                    return redirect(url_for('dashboard'))
                return redirect(url_for('menu'))
            else:
                record_login_attempt(usuario, False, ip)
                remaining = MAX_LOGIN_ATTEMPTS - get_recent_failed_attempts(usuario, ip)[0]
                if remaining <= 0:
                    flash(f'Tu cuenta ha sido bloqueada temporalmente ({LOCKOUT_MINUTES} minutos) por intentos fallidos.', 'danger')
                else:
                    flash(f'Usuario o contraseña incorrectos. Intentos restantes: {remaining}', 'danger')
                return redirect(url_for('login'))
        else:
            # Usuario no encontrado
            record_login_attempt(usuario, False, ip)

        flash('El usuario no existe o la contraseña es incorrecta', 'danger')
        return redirect(url_for('login'))

    return render_template('login.html')

@app.route('/logout')
def logout():
    user = session.get('username')
    session.clear()
    if user:
        log_action(user, 'logout', 'Sesión cerrada por usuario', request.remote_addr)
    flash('Sesión cerrada', 'info')
    return redirect(url_for('login'))

@app.route('/menu')
@role_required('admin','profesor','orientador','directivo')
def menu():
    return render_template('menu.html')

# ---------- Alumnos CRUD (unchanged behavior except role handling via decorator) ----------
@app.route('/alumno', methods=['GET', 'POST'])
@role_required('admin', 'orientador', 'profesor')
def alumno():
    # Admin/orientador/profesor manage students; directivo allowed by role_required super-role
    if request.method == 'POST':
        numero_control = request.form.get('numero_control') or request.form.get('num_control')
        curp = request.form.get('curp')
        nombre = request.form.get('nombre') or request.form.get('nombres')
        apellido_paterno = request.form.get('apellido_paterno') or request.form.get('apellido_p')
        apellido_materno = request.form.get('apellido_materno') or request.form.get('apellido_m')
        turno = request.form.get('turno')
        grupo = request.form.get('grupo')
        semestre = request.form.get('semestre')

        if not (numero_control and nombre and apellido_paterno):
            flash('Completa los campos obligatorios', 'warning')
            return redirect(url_for('alumno'))

        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                INSERT INTO alumnos (num_control, curp, nombres, apellido_p, apellido_m, turno, grupo, semestre, creado_en)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (numero_control, curp, nombre, apellido_paterno, apellido_materno, turno, grupo, semestre, datetime.utcnow()))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'create_alumno', f'num_control={numero_control}', request.remote_addr)
            flash('Alumno registrado correctamente', 'success')
        except Exception as e:
            flash(f'Error al registrar alumno: {e}', 'danger')
        return redirect(url_for('alumno'))

    # GET -> listar
    q = request.args.get('q', default=None, type=str)
    try:
        cur = mysql.connection.cursor()
        if q:
            cur.execute("""
                SELECT id, num_control, curp, nombres, apellido_p, apellido_m, turno, grupo, semestre, creado_en
                FROM alumnos
                WHERE nombres LIKE %s OR apellido_p LIKE %s OR apellido_m LIKE %s OR num_control LIKE %s
                ORDER BY id DESC
            """, ('%'+q+'%', '%'+q+'%', '%'+q+'%', '%'+q+'%'))
        else:
            cur.execute("""
                SELECT id, num_control, curp, nombres, apellido_p, apellido_m, turno, grupo, semestre, creado_en
                FROM alumnos ORDER BY id DESC
            """)
        rows = cur.fetchall()
        cur.close()

        items = []
        for r in rows:
            items.append({
                'id': r.get('id'),
                'numero_control': r.get('num_control'),
                'curp': r.get('curp'),
                'nombre': r.get('nombres'),
                'apellido_paterno': r.get('apellido_p'),
                'apellido_materno': r.get('apellido_m'),
                'turno': r.get('turno'),
                'grupo': r.get('grupo'),
                'semestre': r.get('semestre'),
                'creado_en': r.get('creado_en')
            })
    except Exception as e:
        items = []
        flash(f'Error al obtener alumnos: {e}', 'danger')

    return render_template('alumno.html', items=items)

# Editing / deleting alumnos - admin/orientador allowed; directivo allowed by super-role
@app.route('/alumno/editar/<int:id>', methods=['GET', 'POST'])
@role_required('admin', 'orientador')
def editar_alumno(id):
    if request.method == 'POST':
        numero_control = request.form.get('numero_control') or request.form.get('num_control')
        curp = request.form.get('curp')
        nombre = request.form.get('nombre')
        apellido_paterno = request.form.get('apellido_paterno')
        apellido_materno = request.form.get('apellido_materno')
        turno = request.form.get('turno')
        grupo = request.form.get('grupo')
        semestre = request.form.get('semestre')

        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                UPDATE alumnos
                SET num_control=%s, curp=%s, nombres=%s, apellido_p=%s, apellido_m=%s, turno=%s, grupo=%s, semestre=%s
                WHERE id=%s
            """, (numero_control, curp, nombre, apellido_paterno, apellido_materno, turno, grupo, semestre, id))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'update_alumno', f'id={id}', request.remote_addr)
            flash('Alumno actualizado correctamente', 'success')
        except Exception as e:
            flash(f'Error al actualizar alumno: {e}', 'danger')
        return redirect(url_for('alumno'))

    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id, num_control, curp, nombres, apellido_p, apellido_m, turno, grupo, semestre FROM alumnos WHERE id = %s", (id,))
        r = cur.fetchone()
        cur.close()
        if r:
            edit_obj = {
                'id': r.get('id'),
                'numero_control': r.get('num_control'),
                'curp': r.get('curp'),
                'nombre': r.get('nombres'),
                'apellido_paterno': r.get('apellido_p'),
                'apellido_materno': r.get('apellido_m'),
                'turno': r.get('turno'),
                'grupo': r.get('grupo'),
                'semestre': r.get('semestre')
            }
        else:
            edit_obj = None
    except Exception as e:
        edit_obj = None
        flash(f'Error al cargar datos: {e}', 'danger')

    items_rows = fetchall("SELECT id, num_control, curp, nombres, apellido_p, apellido_m, turno, grupo, semestre FROM alumnos ORDER BY id DESC")
    items = []
    for r in items_rows:
        items.append({
            'id': r.get('id'),
            'numero_control': r.get('num_control'),
            'curp': r.get('curp'),
            'nombre': r.get('nombres'),
            'apellido_paterno': r.get('apellido_p'),
            'apellido_materno': r.get('apellido_m'),
            'turno': r.get('turno'),
            'grupo': r.get('grupo'),
            'semestre': r.get('semestre')
        })

    return render_template('alumno.html', edit_obj=edit_obj, items=items)

@app.route('/alumno/eliminar/<int:id>', methods=['GET'])
@role_required('admin')
def eliminar_alumno(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("DELETE FROM alumnos WHERE id = %s", (id,))
        mysql.connection.commit()
        cur.close()
        log_action(session.get('username'), 'delete_alumno', f'id={id}', request.remote_addr)
        flash('Alumno eliminado', 'success')
    except Exception as e:
        flash(f'Error al eliminar alumno: {e}', 'danger')
    return redirect(url_for('alumno'))

# ---------- Docentes / Orientadores / Directivos CRUD (kept simple) ----------
@app.route('/docente', methods=['GET', 'POST'])
@role_required('admin')
def docente():
    if request.method == 'POST':
        num_emp = request.form.get('num_emp')
        nombres = request.form.get('nombres')
        apellidos = request.form.get('apellidos')
        asignatura = request.form.get('asignatura')
        correo = request.form.get('correo')
        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                INSERT INTO docentes (num_emp, nombres, apellidos, asignatura, correo, creado_en)
                VALUES (%s,%s,%s,%s,%s,%s)
            """, (num_emp, nombres, apellidos, asignatura, correo, datetime.utcnow()))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'create_docente', f'num_emp={num_emp}', request.remote_addr)
            flash('Docente registrado', 'success')
        except Exception as e:
            flash(f'Error al registrar docente: {e}', 'danger')
        return redirect(url_for('docente'))
    items = fetchall("SELECT * FROM docentes ORDER BY id DESC")
    return render_template('docente.html', items=items)

@app.route('/docente/editar/<int:id>', methods=['GET', 'POST'])
@role_required('admin')
def editar_docente(id):
    if request.method == 'POST':
        num_emp = request.form.get('num_emp')
        nombres = request.form.get('nombres')
        apellidos = request.form.get('apellidos')
        asignatura = request.form.get('asignatura')
        correo = request.form.get('correo')
        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                UPDATE docentes SET num_emp=%s, nombres=%s, apellidos=%s, asignatura=%s, correo=%s WHERE id=%s
            """, (num_emp, nombres, apellidos, asignatura, correo, id))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'update_docente', f'id={id}', request.remote_addr)
            flash('Docente actualizado', 'success')
        except Exception as e:
            flash(f'Error al actualizar docente: {e}', 'danger')
        return redirect(url_for('docente'))
    item = fetchone("SELECT * FROM docentes WHERE id = %s", (id,))
    items = fetchall("SELECT * FROM docentes ORDER BY id DESC")
    return render_template('docente.html', edit_obj=item, items=items)

@app.route('/docente/eliminar/<int:id>', methods=['GET'])
@role_required('admin')
def eliminar_docente(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("DELETE FROM docentes WHERE id = %s", (id,))
        mysql.connection.commit()
        cur.close()
        log_action(session.get('username'), 'delete_docente', f'id={id}', request.remote_addr)
        flash('Docente eliminado', 'success')
    except Exception as e:
        flash(f'Error al eliminar docente: {e}', 'danger')
    return redirect(url_for('docente'))

@app.route('/orientador', methods=['GET', 'POST'])
@role_required('admin')
def orientador():
    if request.method == 'POST':
        num_emp = request.form.get('num_emp')
        nombres = request.form.get('nombres')
        apellidos = request.form.get('apellidos')
        correo = request.form.get('correo')
        turno = request.form.get('turno')
        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                INSERT INTO orientadores (num_emp, nombres, apellidos, correo, turno, creado_en)
                VALUES (%s,%s,%s,%s,%s,%s)
            """, (num_emp, nombres, apellidos, correo, turno, datetime.utcnow()))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'create_orientador', f'num_emp={num_emp}', request.remote_addr)
            flash('Orientador registrado', 'success')
        except Exception as e:
            flash(f'Error al registrar orientador: {e}', 'danger')
        return redirect(url_for('orientador'))
    items = fetchall("SELECT * FROM orientadores ORDER BY id DESC")
    return render_template('orientador.html', items=items)

@app.route('/orientador/editar/<int:id>', methods=['GET', 'POST'])
@role_required('admin')
def editar_orientador(id):
    if request.method == 'POST':
        num_emp = request.form.get('num_emp')
        nombres = request.form.get('nombres')
        apellidos = request.form.get('apellidos')
        correo = request.form.get('correo')
        turno = request.form.get('turno')
        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                UPDATE orientadores SET num_emp=%s, nombres=%s, apellidos=%s, correo=%s, turno=%s WHERE id=%s
            """, (num_emp, nombres, apellidos, correo, turno, id))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'update_orientador', f'id={id}', request.remote_addr)
            flash('Orientador actualizado', 'success')
        except Exception as e:
            flash(f'Error al actualizar orientador: {e}', 'danger')
        return redirect(url_for('orientador'))
    item = fetchone("SELECT * FROM orientadores WHERE id = %s", (id,))
    items = fetchall("SELECT * FROM orientadores ORDER BY id DESC")
    return render_template('orientador.html', edit_obj=item, items=items)

@app.route('/orientador/eliminar/<int:id>', methods=['GET'])
@role_required('admin')
def eliminar_orientador(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("DELETE FROM orientadores WHERE id = %s", (id,))
        mysql.connection.commit()
        cur.close()
        log_action(session.get('username'), 'delete_orientador', f'id={id}', request.remote_addr)
        flash('Orientador eliminado', 'success')
    except Exception as e:
        flash(f'Error al eliminar orientador: {e}', 'danger')
    return redirect(url_for('orientador'))

@app.route('/directivo', methods=['GET', 'POST'])
@role_required('admin')
def directivo():
    if request.method == 'POST':
        num_emp = request.form.get('num_emp')
        nombres = request.form.get('nombres')
        apellidos = request.form.get('apellidos')
        cargo = request.form.get('cargo')
        correo = request.form.get('correo')
        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                INSERT INTO directivos (num_emp, nombres, apellidos, cargo, correo, creado_en)
                VALUES (%s,%s,%s,%s,%s,%s)
            """, (num_emp, nombres, apellidos, cargo, correo, datetime.utcnow()))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'create_directivo', f'num_emp={num_emp}', request.remote_addr)
            flash('Directivo registrado', 'success')
        except Exception as e:
            flash(f'Error al registrar directivo: {e}', 'danger')
        return redirect(url_for('directivo'))
    items = fetchall("SELECT * FROM directivos ORDER BY id DESC")
    return render_template('directivo.html', items=items)

@app.route('/directivo/editar/<int:id>', methods=['GET', 'POST'])
@role_required('admin')
def editar_directivo(id):
    if request.method == 'POST':
        num_emp = request.form.get('num_emp')
        nombres = request.form.get('nombres')
        apellidos = request.form.get('apellidos')
        cargo = request.form.get('cargo')
        correo = request.form.get('correo')
        try:
            cur = mysql.connection.cursor()
            cur.execute("UPDATE directivos SET num_emp=%s, nombres=%s, apellidos=%s, cargo=%s, correo=%s WHERE id=%s",
                        (num_emp, nombres, apellidos, cargo, correo, id))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'update_directivo', f'id={id}', request.remote_addr)
            flash('Directivo actualizado', 'success')
        except Exception as e:
            flash(f'Error al actualizar directivo: {e}', 'danger')
        return redirect(url_for('directivo'))
    item = fetchone("SELECT * FROM directivos WHERE id = %s", (id,))
    items = fetchall("SELECT * FROM directivos ORDER BY id DESC")
    return render_template('directivo.html', edit_obj=item, items=items)

@app.route('/directivo/eliminar/<int:id>', methods=['GET'])
@role_required('admin')
def eliminar_directivo(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("DELETE FROM directivos WHERE id = %s", (id,))
        mysql.connection.commit()
        cur.close()
        log_action(session.get('username'), 'delete_directivo', f'id={id}', request.remote_addr)
        flash('Directivo eliminado', 'success')
    except Exception as e:
        flash(f'Error al eliminar directivo: {e}', 'danger')
    return redirect(url_for('directivo'))

# ---------- Usuarios ----------
@app.route('/usuarios')
@role_required('admin')
def usuarios():
    items = fetchall("SELECT id, username, nombre, apellidos, email, role FROM users ORDER BY id DESC")
    return render_template('usuarios.html', items=items)

@app.route('/usuario/editar/<int:id>', methods=['GET', 'POST'])
@role_required('admin')
def editar_usuario(id):
    if request.method == 'POST':
        nombre = request.form.get('nombre')
        apellidos = request.form.get('apellidos')
        correo = request.form.get('email')
        role = request.form.get('role')
        password = request.form.get('password')
        try:
            cur = mysql.connection.cursor()
            if password:
                hashed = generate_password_hash(password)
                cur.execute("UPDATE users SET nombre=%s, apellidos=%s, email=%s, role=%s, password=%s WHERE id=%s",
                            (nombre, apellidos, correo, role, hashed, id))
            else:
                cur.execute("UPDATE users SET nombre=%s, apellidos=%s, email=%s, role=%s WHERE id=%s",
                            (nombre, apellidos, correo, role, id))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'update_user', f'id={id}', request.remote_addr)
            flash('Usuario actualizado', 'success')
        except Exception as e:
            flash(f'Error al actualizar usuario: {e}', 'danger')
        return redirect(url_for('usuarios'))
    item = fetchone("SELECT id, username, nombre, apellidos, email, role FROM users WHERE id = %s", (id,))
    items = fetchall("SELECT id, username, nombre FROM users ORDER BY nombre LIMIT 50")
    return render_template('usuario_editar.html', edit_obj=item, usuarios=items)

@app.route('/usuario/eliminar/<int:id>', methods=['GET'])
@role_required('admin')
def eliminar_usuario(id):
    current = session.get('user_id')
    if current and current == id:
        flash('No puedes eliminar tu propia cuenta mientras estás conectado', 'warning')
        return redirect(url_for('usuarios'))
    try:
        cur = mysql.connection.cursor()
        cur.execute("DELETE FROM users WHERE id = %s", (id,))
        mysql.connection.commit()
        cur.close()
        log_action(session.get('username'), 'delete_user', f'id={id}', request.remote_addr)
        flash('Usuario eliminado', 'success')
    except Exception as e:
        flash(f'Error al eliminar usuario: {e}', 'danger')
    return redirect(url_for('usuarios'))

# ---------- Materias ----------
@app.route('/materia', methods=['GET', 'POST'])
@role_required('admin', 'profesor')
def materia():
    if request.method == 'POST':
        nombre = request.form.get('nombre') or request.form.get('nombre_materia')
        impartida_por = request.form.get('impartida_por') or request.form.get('docente')
        if not nombre:
            flash('Nombre de la materia obligatorio', 'warning')
            return redirect(url_for('materia'))
        try:
            cur = mysql.connection.cursor()
            cur.execute("INSERT INTO materias (nombre, impartida_por, creado_en) VALUES (%s,%s,%s)", (nombre, impartida_por, datetime.utcnow()))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'create_materia', f'nombre={nombre}', request.remote_addr)
            flash('Materia registrada', 'success')
        except Exception as e:
            flash(f'Error al registrar materia: {e}', 'danger')
        return redirect(url_for('materia'))
    items = fetchall("SELECT * FROM materias ORDER BY id DESC")
    return render_template('materia.html', items=items)

@app.route('/materia/editar/<int:id>', methods=['GET', 'POST'])
@role_required('admin', 'profesor')
def editar_materia(id):
    if request.method == 'POST':
        nombre = request.form.get('nombre')
        impartida_por = request.form.get('impartida_por')
        try:
            cur = mysql.connection.cursor()
            cur.execute("UPDATE materias SET nombre=%s, impartida_por=%s WHERE id=%s", (nombre, impartida_por, id))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'update_materia', f'id={id}', request.remote_addr)
            flash('Materia actualizada', 'success')
        except Exception as e:
            flash(f'Error al actualizar materia: {e}', 'danger')
        return redirect(url_for('materia'))
    item = fetchone("SELECT * FROM materias WHERE id = %s", (id,))
    items = fetchall("SELECT * FROM materias ORDER BY id DESC")
    return render_template('materia.html', edit_obj=item, items=items)

@app.route('/materia/eliminar/<int:id>')
@role_required('admin')
def eliminar_materia(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("DELETE FROM materias WHERE id = %s", (id,))
        mysql.connection.commit()
        cur.close()
        log_action(session.get('username'), 'delete_materia', f'id={id}', request.remote_addr)
        flash('Materia eliminada', 'success')
    except Exception as e:
        flash(f'Error al eliminar materia: {e}', 'danger')
    return redirect(url_for('materia'))

# ---------- Recursos ----------
@app.route('/recursos', methods=['GET', 'POST'])
@role_required('admin', 'profesor')
def recursos_route():
    if request.method == 'POST':
        nombre = request.form.get('nombre')
        tipo = request.form.get('tipo_documento') or request.form.get('tipo')
        docente = request.form.get('docente') or session.get('display_name')
        materia = request.form.get('materia')
        archivo = request.files.get('archivo')
        if not (nombre and tipo and archivo):
            flash('Tipo, nombre y archivo son obligatorios', 'warning')
            return redirect(url_for('recursos_route'))

        # If uploader is a profesor, ensure they can only upload to materias they teach
        role = session.get('role')
        if role == 'profesor':
            cur = mysql.connection.cursor()
            cur.execute("SELECT id FROM materias WHERE LOWER(nombre) = %s AND impartida_por IN (%s,%s)",
                        (materia.lower() if materia else '', session.get('display_name'), session.get('username')))
            m = cur.fetchone()
            cur.close()
            if not m:
                flash('No puedes subir recursos a esa materia: no coinciden con las materias que impartes', 'danger')
                return redirect(url_for('recursos_route'))

        filename = secure_filename(archivo.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        if os.path.exists(filepath):
            filename = datetime.now().strftime("%Y%m%d%H%M%S_") + filename
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        archivo.save(filepath)
        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                INSERT INTO recursos (nombre, tipo_documento, docente, materia, archivo, fecha_subida, created_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s)
            """, (nombre, tipo, docente, materia, filename, datetime.utcnow(), datetime.utcnow()))
            mysql.connection.commit()

            recurso_id = cur.lastrowid

            # optional notifications / chat notice
            try:
                mensaje_texto = f"Nuevo recurso '{nombre}' disponible en {materia or 'General'} - Docente: {docente or session.get('display_name')}"
                cur.execute("INSERT INTO mensajes (materia, quien, mensaje, created_at) VALUES (%s,%s,%s,%s)",
                            (materia, 'Sistema', f"[NOTIFICACIÓN] {mensaje_texto}", datetime.utcnow()))
                mysql.connection.commit()
            except Exception:
                pass

            cur.close()
            log_action(session.get('username'), 'create_recurso', f'id={recurso_id} nombre={nombre}', request.remote_addr)
            flash('Recurso subido correctamente', 'success')
        except Exception as e:
            flash(f'Error al subir recurso: {e}', 'danger')
        return redirect(url_for('recursos_route'))

    items = fetchall("SELECT * FROM recursos ORDER BY created_at DESC")
    return render_template('recursos.html', items=items, usuarios=fetchall("SELECT id, nombre FROM users ORDER BY nombre LIMIT 50"))

@app.route('/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

@app.route('/recursos/eliminar/<int:id>')
@role_required('admin', 'profesor')
def eliminar_recurso(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT archivo FROM recursos WHERE id = %s", (id,))
        r = cur.fetchone()
        if r and r.get('archivo'):
            try:
                os.remove(os.path.join(app.config['UPLOAD_FOLDER'], r['archivo']))
            except Exception:
                pass
        cur.execute("DELETE FROM recursos WHERE id = %s", (id,))
        mysql.connection.commit()
        cur.close()
        log_action(session.get('username'), 'delete_recurso', f'id={id}', request.remote_addr)
        flash('Recurso eliminado', 'success')
    except Exception as e:
        flash(f'Error al eliminar recurso: {e}', 'danger')
    return redirect(url_for('recursos_route'))

# ---------- Descargar recurso (with role-based restrictions) ----------
@app.route('/recursos/descargar/<int:id>')
@login_required
def descargar_recurso(id):
    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT archivo, nombre, materia FROM recursos WHERE id = %s", (id,))
        r = cur.fetchone()
        cur.close()
        if not r or not r.get('archivo'):
            flash('Archivo no encontrado', 'danger')
            return redirect(url_for('dashboard') if session.get('role') == 'student' else url_for('recursos_route'))

        archivo = r['archivo']
        materia = (r.get('materia') or '').strip()
        usuario = session.get('username')
        ip = request.remote_addr or 'unknown'

        # If the downloader is a student, restrict downloads to student-visible subjects only
        if session.get('role') == 'student':
            # allow if materia is one of STUDENT_SUBJECTS (case-insensitive)
            if materia.lower() not in [s.lower() for s in STUDENT_SUBJECTS]:
                flash('No tienes permiso para descargar este recurso', 'danger')
                return redirect(url_for('dashboard'))

        # insert into resource_downloads
        try:
            cur = mysql.connection.cursor()
            cur.execute("INSERT INTO resource_downloads (recurso_id, usuario, archivo, ip, ts) VALUES (%s,%s,%s,%s,%s)",
                        (id, usuario, archivo, ip, datetime.utcnow()))
            mysql.connection.commit()
            cur.close()
        except Exception:
            pass

        log_action(usuario, 'download_recurso', f'id={id} archivo={archivo}', ip)
        return send_from_directory(app.config['UPLOAD_FOLDER'], archivo, as_attachment=True)
    except Exception as e:
        flash(f'Error al descargar recurso: {e}', 'danger')
        return redirect(url_for('dashboard') if session.get('role') == 'student' else url_for('recursos_route'))

# ---------- Mensajes / Chat ----------
@app.route('/chat')
@login_required
def chat():
    return redirect(url_for('mensajes_route'))

@app.route('/chat/privado/<int:receptor_id>', methods=['GET'])
@login_required
def chat_privado(receptor_id):
    cur = mysql.connection.cursor()
    cur.execute("SELECT username FROM users WHERE id = %s", (receptor_id,))
    r = cur.fetchone()
    cur.close()
    if not r:
        flash('Usuario no encontrado', 'danger')
        return redirect(url_for('menu') if session.get('role') != 'student' else url_for('dashboard'))

    receptor_username = r.get('username')
    emisor_username = session.get('username')

    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT emisor_username, receptor_username, mensaje, hora
        FROM private_messages
        WHERE (emisor_username = %s AND receptor_username = %s)
           OR (emisor_username = %s AND receptor_username = %s)
        ORDER BY hora ASC
    """, (emisor_username, receptor_username, receptor_username, emisor_username))
    rows = cur.fetchall()
    cur.close()

    mensajes = []
    for row in rows:
        texto = row.get('mensaje') or ''
        tipo = 'texto'
        contenido = texto
        contenido_url = None
        if texto.startswith('__file__:'):
            tipo = 'archivo'
            fname = texto.split(':', 1)[1]
            contenido = ''
            contenido_url = url_for('uploaded_file', filename=fname)
        fecha = row.get('hora')
        fecha_str = fecha.strftime('%Y-%m-%d %H:%M') if fecha else ''
        mensajes.append({
            'emisor': row.get('emisor_username'),
            'tipo': tipo,
            'contenido': contenido,
            'contenido_url': contenido_url,
            'fecha_str': fecha_str
        })

    return render_template('chat.html', mensajes=mensajes, receptor_id=receptor_id)

@app.route('/enviar_privado', methods=['POST'])
@login_required
def enviar_privado():
    receptor_id = request.form.get('receptor_id')
    if not receptor_id:
        flash('Receptor no especificado', 'warning')
        return redirect(url_for('menu') if session.get('role') != 'student' else url_for('dashboard'))

    cur = mysql.connection.cursor()
    cur.execute("SELECT username FROM users WHERE id = %s", (receptor_id,))
    r = cur.fetchone()
    cur.close()
    if not r:
        flash('Usuario receptor no encontrado', 'danger')
        return redirect(url_for('menu') if session.get('role') != 'student' else url_for('dashboard'))

    receptor_username = r.get('username')
    emisor_username = session.get('username')

    contenido = (request.form.get('contenido') or '').strip()
    archivo = request.files.get('archivo')

    mensaje_a_guardar = ''
    if archivo and archivo.filename:
        filename = secure_filename(archivo.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        if os.path.exists(filepath):
            filename = datetime.now().strftime("%Y%m%d%H%M%S_") + filename
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        try:
            archivo.save(filepath)
            mensaje_a_guardar = f"__file__:{filename}"
        except Exception:
            app.logger.exception("Error guardando archivo privado")
            flash('No se pudo guardar el archivo', 'danger')
            return redirect(url_for('chat_privado', receptor_id=receptor_id))
    else:
        if not contenido:
            flash('Mensaje vacío', 'warning')
            return redirect(url_for('chat_privado', receptor_id=receptor_id))
        mensaje_a_guardar = contenido

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "INSERT INTO private_messages (emisor_username, receptor_username, mensaje, hora) VALUES (%s,%s,%s,%s)",
            (emisor_username, receptor_username, mensaje_a_guardar, datetime.utcnow())
        )
        mysql.connection.commit()
        cur.close()
        log_action(emisor_username, 'send_private', f'to={receptor_username} tipo={"archivo" if mensaje_a_guardar.startswith("__file__:") else "texto"}', request.remote_addr)
    except Exception:
        app.logger.exception("Error insertando mensaje privado")
        flash('Error al enviar el mensaje', 'danger')

    return redirect(url_for('chat_privado', receptor_id=receptor_id))

@app.route('/mensajes', methods=['GET', 'POST'])
@login_required
def mensajes_route():
    if request.method == 'POST':
        materia = request.form.get('materia')
        quien = session.get('display_name') or session.get('username')
        mensaje = request.form.get('mensaje')
        if mensaje:
            cur = mysql.connection.cursor()
            cur.execute(
                "INSERT INTO mensajes (materia, quien, mensaje, created_at) VALUES (%s,%s,%s,%s)",
                (materia, quien, mensaje, datetime.utcnow())
            )
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'create_mensaje', f'materia={materia}', request.remote_addr)
        return redirect(url_for('mensajes_route'))

    materia = request.args.get('materia')
    try:
        cur = mysql.connection.cursor()
        if materia:
            cur.execute("SELECT * FROM mensajes WHERE materia = %s ORDER BY created_at DESC", (materia,))
        else:
            cur.execute("SELECT * FROM mensajes ORDER BY created_at DESC")
        rows = cur.fetchall()
        cur.close()
    except Exception as e:
        rows = []
        flash(f'Error al obtener mensajes: {e}', 'danger')

    return render_template('mensajes.html', mensajes=rows, materia=materia)

# ---------- Buscar alumnos / audio (unchanged) ----------
@app.route('/buscar_alumnos', methods=['GET'])
@login_required
def buscar_alumnos():
    q = request.args.get('q', '')
    cur = mysql.connection.cursor()
    query = """
      SELECT id, num_control, nombres, apellido_p, apellido_m, turno, grupo, semestre
      FROM alumnos
      WHERE nombres LIKE %s OR apellido_p LIKE %s OR apellido_m LIKE %s OR num_control LIKE %s
    """
    cur.execute(query, ('%'+q+'%', '%'+q+'%', '%'+q+'%', '%'+q+'%'))
    rows = cur.fetchall()
    cur.close()
    alumnos = []
    for r in rows:
        alumnos.append({
            'id': r.get('id'),
            'num_control': r.get('num_control'),
            'nombres': r.get('nombres'),
            'apellido_p': r.get('apellido_p'),
            'apellido_m': r.get('apellido_m'),
            'turno': r.get('turno'),
            'grupo': r.get('grupo'),
            'semestre': r.get('semestre')
        })
    return render_template('alumnos_busqueda.html', alumnos=alumnos)

@app.route('/buscar_audio', methods=['POST'])
@login_required
def buscar_audio():
    try:
        file = request.files.get('audio')
        if not file:
            return jsonify({'error': 'No audio file provided'}), 400
        recognizer = sr.Recognizer()
        with sr.AudioFile(file) as source:
            audio = recognizer.record(source)
        texto = recognizer.recognize_google(audio, language="es-MX")
    except sr.UnknownValueError:
        return jsonify({'error': 'No se pudo reconocer el habla'}), 400
    except Exception as e:
        return jsonify({'error': f'Error al procesar audio: {e}'}), 500

    target = request.form.get('target', 'alumnos')
    results = []
    try:
        if target == 'recursos':
            q = texto
            cur = mysql.connection.cursor()
            cur.execute("""SELECT id, nombre, tipo_documento, docente, materia, archivo FROM recursos
                           WHERE nombre LIKE %s OR tipo_documento LIKE %s OR materia LIKE %s OR docente LIKE %s
                           ORDER BY created_at DESC LIMIT 50""", ('%'+q+'%', '%'+q+'%', '%'+q+'%', '%'+q+'%'))
            rows = cur.fetchall()
            cur.close()
            for r in rows:
                results.append({
                    'id': r.get('id'),
                    'nombre': r.get('nombre'),
                    'tipo_documento': r.get('tipo_documento'),
                    'docente': r.get('docente'),
                    'materia': r.get('materia'),
                    'archivo': r.get('archivo')
                })
        else:
            q = texto
            cur = mysql.connection.cursor()
            cur.execute("""
              SELECT id, num_control, nombres, apellido_p, apellido_m, turno, grupo, semestre
              FROM alumnos
              WHERE nombres LIKE %s OR apellido_p LIKE %s OR apellido_m LIKE %s OR num_control LIKE %s
              LIMIT 100
            """, ('%'+q+'%', '%'+q+'%', '%'+q+'%', '%'+q+'%'))
            rows = cur.fetchall()
            cur.close()
            for r in rows:
                results.append({
                    'id': r.get('id'),
                    'num_control': r.get('num_control'),
                    'nombres': r.get('nombres'),
                    'apellido_p': r.get('apellido_p'),
                    'apellido_m': r.get('apellido_m'),
                    'turno': r.get('turno'),
                    'grupo': r.get('grupo'),
                    'semestre': r.get('semestre')
                })
        log_action(session.get('username'), 'voice_search', f"target={target} texto={texto}", request.remote_addr)
    except Exception as e:
        return jsonify({'error': f'Error al buscar: {e}'}), 500

    return jsonify({'texto': texto, 'target': target, 'results': results})

# ---------- Password reset flow ----------
@app.route('/recuperar_contraseña', methods=['GET', 'POST'])
def recuperar_contraseña():
    mensaje = None
    if request.method == 'POST':
        correo = request.form.get('correo') or request.form.get('email')
        if not correo:
            mensaje = "Introduce un correo"
        else:
            row = fetchone("SELECT username FROM users WHERE email = %s", (correo,))
            if row:
                username = row.get('username')
                token = generate_reset_token()
                expires_at = datetime.utcnow() + timedelta(minutes=PASSWORD_RESET_EXPIRY_MINUTES)
                cur = mysql.connection.cursor()
                cur.execute("INSERT INTO password_resets (username, token, expires_at, used) VALUES (%s,%s,%s,%s)",
                            (username, token, expires_at, 0))
                mysql.connection.commit()
                cur.close()
                reset_url = url_for('reset_password', token=token, _external=True)
                mensaje = f'Enlace generado (pruebas): {reset_url}'
                log_action(username, 'password_reset_requested', f'token={token}', request.remote_addr)
            else:
                mensaje = 'No existe cuenta asociada a ese correo'
    return render_template('recuperar_contraseña.html', mensaje=mensaje)

@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM password_resets WHERE token = %s AND used = 0", (token,))
    row = cur.fetchone()
    cur.close()
    if not row:
        flash('Token inválido o usado', 'danger')
        return redirect(url_for('login'))
    if row.get('expires_at') and datetime.utcnow() > row['expires_at']:
        flash('Token expirado', 'danger')
        return redirect(url_for('login'))
    if request.method == 'POST':
        new_pwd = request.form.get('contrasena') or request.form.get('password')
        if not new_pwd:
            flash('Introduce una contraseña', 'warning')
            return redirect(url_for('reset_password', token=token))
        hashed = generate_password_hash(new_pwd)
        cur = mysql.connection.cursor()
        cur.execute("UPDATE users SET password = %s WHERE username = %s", (hashed, row['username']))
        cur.execute("UPDATE password_resets SET used = 1 WHERE id = %s", (row['id'],))
        mysql.connection.commit()
        cur.close()
        log_action(row['username'], 'password_reset', f'token={token}', request.remote_addr)
        flash('Contraseña restablecida. Inicia sesión.', 'success')
        return redirect(url_for('login'))
    return render_template('reset_password.html', token=token)

# ---------- Reports & dashboard ----------
@app.route('/reportes')
@role_required('admin')
def reportes():
    try:
        counts = {}
        for tbl in ['users','alumnos','docentes','orientadores','directivos','materias','recursos','mensajes']:
            try:
                row = fetchone(f"SELECT COUNT(*) AS cnt FROM {tbl}")
                counts[tbl] = row.get('cnt', 0) if row else 0
            except Exception:
                counts[tbl] = 'n/a'
        return jsonify(counts)
    except Exception as e:
        flash(f'Error al generar reportes: {e}', 'danger')
        return redirect(url_for('dashboard'))

def get_dashboard_stats():
    stats = {}
    try:
        tables = {
            'alumnos': "SELECT COUNT(*) AS cnt FROM alumnos",
            'docentes': "SELECT COUNT(*) AS cnt FROM docentes",
            'orientadores': "SELECT COUNT(*) AS cnt FROM orientadores",
            'directivos': "SELECT COUNT(*) AS cnt FROM directivos",
            'materias': "SELECT COUNT(*) AS cnt FROM materias",
            'recursos': "SELECT COUNT(*) AS cnt FROM recursos",
            'usuarios': "SELECT COUNT(*) AS cnt FROM users",
            'mensajes': "SELECT COUNT(*) AS cnt FROM mensajes"
        }
        for key, q in tables.items():
            row = fetchone(q)
            stats[f'count_{key}'] = int(row.get('cnt', 0)) if row else 0

        recent = {}
        recent_alumnos = fetchall("""SELECT id, num_control, nombres, apellido_p, grupo, creado_en
                                     FROM alumnos ORDER BY creado_en DESC LIMIT 8""")
        recent['alumnos'] = recent_alumnos or []

        recent_recursos = fetchall("""SELECT id, nombre, tipo_documento, docente, materia, created_at
                                      FROM recursos ORDER BY created_at DESC LIMIT 8""")
        recent['recursos'] = recent_recursos or []

        recent_docentes = fetchall("""SELECT id, num_emp, nombres, apellidos, asignatura FROM docentes
                                      ORDER BY creado_en DESC LIMIT 8""")
        recent['docentes'] = recent_docentes or []

        recent_orientadores = fetchall("""SELECT id, num_emp, nombres, apellidos, turno FROM orientadores
                                          ORDER BY creado_en DESC LIMIT 8""")
        recent['orientadores'] = recent_orientadores or []

        stats['recent'] = recent

    except Exception as e:
        print("Error get_dashboard_stats:", e)
        stats = {
            'count_alumnos': 0,
            'count_docentes': 0,
            'count_orientadores': 0,
            'count_directivos': 0,
            'count_materias': 0,
            'count_recursos': 0,
            'count_usuarios': 0,
            'count_mensajes': 0,
            'recent': {'alumnos': [], 'recursos': [], 'docentes': [], 'orientadores': []}
        }
    return stats

@app.route('/api/dashboard_data')
@login_required
def api_dashboard_data():
    allowed = ('admin','orientador','profesor','directivo')
    if 'role' in session and session.get('role') not in allowed:
        return jsonify({'error':'no autorizado'}), 403
    data = get_dashboard_stats()
    return jsonify(data)

@app.route('/dashboard')
@role_required('admin','orientador','profesor','directivo','student')
def dashboard():
    data = get_dashboard_stats()
    # Students will see a limited dashboard but the template can hide menu links accordingly.
    return render_template('dashboard.html', stats=data)

# ---------- Directivo printable reports ----------
@app.route('/reportes_directivo')
@role_required('directivo')
def reportes_directivo():
    try:
        counts = {}
        counts['alumnos'] = int(fetchone("SELECT COUNT(*) AS cnt FROM alumnos").get('cnt', 0) or 0)
        counts['docentes'] = int(fetchone("SELECT COUNT(*) AS cnt FROM docentes").get('cnt', 0) or 0)
        counts['orientadores'] = int(fetchone("SELECT COUNT(*) AS cnt FROM orientadores").get('cnt', 0) or 0)
        counts['materias'] = int(fetchone("SELECT COUNT(*) AS cnt FROM materias").get('cnt', 0) or 0)
        counts['recursos'] = int(fetchone("SELECT COUNT(*) AS cnt FROM recursos").get('cnt', 0) or 0)
        counts['directivos'] = int(fetchone("SELECT COUNT(*) AS cnt FROM directivos").get('cnt', 0) or 0)
        counts['usuarios'] = int(fetchone("SELECT COUNT(*) AS cnt FROM users").get('cnt', 0) or 0)
        now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception as e:
        flash(f'Error al obtener datos de reportes: {e}', 'danger')
        return redirect(url_for('dashboard'))

    html = render_template_string("""
    <!doctype html>
    <html lang="es">
    <head>
      <meta charset="utf-8">
      <title>Reporte - Directivo</title>
      <link rel="stylesheet" href="{{ url_for('static', filename='css/cecytem.css') }}">
      <style>
        .report-container { max-width:800px;margin:20px auto;background:#fff;padding:20px;border-radius:10px;border:2px solid #A5D6A7; }
        .report-header { text-align:center; margin-bottom:10px; }
        .report-table { width:100%; border-collapse:collapse; margin-top:12px; }
        .report-table th, .report-table td { padding:10px; border-bottom:1px solid #eee; text-align:left; }
        .print-actions { margin-top:12px; display:flex; gap:8px; justify-content:flex-end; }
        @media print { .print-actions { display:none; } }
      </style>
    </head>
    <body>
      <div class="report-container">
        <div class="report-header">
          <img src="{{ url_for('static', filename='img/logo_cecytem.png') }}" style="width:90px;">
          <h2>Reporte institucional - Resumen cuantitativo</h2>
          <div class="small">Generado por: {{ user }} | {{ now }}</div>
        </div>

        <table class="report-table">
          <thead>
            <tr><th>Entidad</th><th>Cantidad</th></tr>
          </thead>
          <tbody>
            <tr><td>Alumnos</td><td>{{ counts['alumnos'] }}</td></tr>
            <tr><td>Docentes</td><td>{{ counts['docentes'] }}</td></tr>
            <tr><td>Orientadores</td><td>{{ counts['orientadores'] }}</td></tr>
            <tr><td>Materias</td><td>{{ counts['materias'] }}</td></tr>
            <tr><td>Recursos</td><td>{{ counts['recursos'] }}</td></tr>
            <tr><td>Directivos</td><td>{{ counts['directivos'] }}</td></tr>
            <tr><td>Usuarios totales</td><td>{{ counts['usuarios'] }}</td></tr>
          </tbody>
        </table>

        <div class="print-actions">
          <a href="{{ url_for('reportes_directivo_csv') }}" class="btn-guardar" style="background:#1976D2;">Descargar CSV</a>
          <button onclick="window.print();" class="btn-guardar">Imprimir</button>
          <a href="{{ url_for('menu') }}" class="btn-regresar">Volver</a>
        </div>
      </div>
    </body>
    </html>
    """, counts=counts, user=session.get('display_name') or session.get('username'), now=now)

    return html

@app.route('/reportes_directivo/csv')
@role_required('directivo')
def reportes_directivo_csv():
    try:
        rows = []
        rows.append(['Entidad', 'Cantidad'])
        rows.append(['Alumnos', str(int(fetchone("SELECT COUNT(*) AS cnt FROM alumnos").get('cnt', 0) or 0))])
        rows.append(['Docentes', str(int(fetchone("SELECT COUNT(*) AS cnt FROM docentes").get('cnt', 0) or 0))])
        rows.append(['Orientadores', str(int(fetchone("SELECT COUNT(*) AS cnt FROM orientadores").get('cnt', 0) or 0))])
        rows.append(['Materias', str(int(fetchone("SELECT COUNT(*) AS cnt FROM materias").get('cnt', 0) or 0))])
        rows.append(['Recursos', str(int(fetchone("SELECT COUNT(*) AS cnt FROM recursos").get('cnt', 0) or 0))])
        rows.append(['Directivos', str(int(fetchone("SELECT COUNT(*) AS cnt FROM directivos").get('cnt', 0) or 0))])
        rows.append(['Usuarios', str(int(fetchone("SELECT COUNT(*) AS cnt FROM users").get('cnt', 0) or 0))])

        output = io.StringIO()
        writer = csv.writer(output)
        for r in rows:
            writer.writerow(r)
        resp = make_response(output.getvalue())
        resp.headers["Content-Disposition"] = "attachment; filename=reportes_resumen.csv"
        resp.headers["Content-Type"] = "text/csv; charset=utf-8"
        return resp
    except Exception as e:
        flash(f'Error al generar CSV: {e}', 'danger')
        return redirect(url_for('reportes_directivo'))

# ---------- Student-facing materias list & per-subject views ----------
@app.route('/materias_alumno')
@role_required('student')
def materias_alumno():
    return render_template('materias_alumno.html', subjects=STUDENT_SUBJECTS)

def normalize_slug_to_subject(slug):
    # slug expected like "Lengua-y-comunicacion" or "lengua-y-comunicacion"
    # convert '-' -> ' ' and match case-insensitively to STUDENT_SUBJECTS
    candidate = slug.replace('-', ' ').strip().lower()
    for s in STUDENT_SUBJECTS:
        if s.lower() == candidate:
            return s
    return None

@app.route('/materia/subject/<slug>', methods=['GET', 'POST'])
@role_required('student','profesor','orientador','directivo')
def materia_subject(slug):
    matched = normalize_slug_to_subject(slug)
    if not matched:
        flash('Materia no encontrada', 'danger')
        return redirect(url_for('dashboard') if session.get('role') == 'student' else url_for('menu'))

    # POST -> upload allowed for profesores/orientadores/directivo/admin (with checks)
    if request.method == 'POST':
        if session.get('role') not in ('profesor','orientador','directivo','admin'):
            flash('No tienes permiso para subir archivos en esta materia', 'danger')
            return redirect(url_for('materia_subject', slug=slug))

        archivo = request.files.get('archivo')
        nombre = request.form.get('nombre') or (archivo.filename if archivo else None)
        tipo = request.form.get('tipo') or 'Documento'
        if not archivo or not archivo.filename:
            flash('Selecciona un archivo', 'warning')
            return redirect(url_for('materia_subject', slug=slug))

        role = session.get('role')
        if role in ('profesor','orientador'):
            cur = mysql.connection.cursor()
            cur.execute("SELECT id FROM materias WHERE LOWER(nombre) = %s AND impartida_por IN (%s,%s)",
                        (matched.lower(), session.get('display_name'), session.get('username')))
            ok = cur.fetchone()
            cur.close()
            if not ok:
                flash('No puedes subir a esta materia: no coinciden con las materias que impartes', 'danger')
                return redirect(url_for('materia_subject', slug=slug))

        filename = secure_filename(archivo.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        if os.path.exists(filepath):
            filename = datetime.now().strftime("%Y%m%d%H%M%S_") + filename
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        archivo.save(filepath)

        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                INSERT INTO recursos (nombre, tipo_documento, docente, materia, archivo, fecha_subida, created_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s)
            """, (nombre, tipo, session.get('display_name'), matched, filename, datetime.utcnow(), datetime.utcnow()))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'create_recurso_subject', f'materia={matched} archivo={filename}', request.remote_addr)
            flash('Archivo subido correctamente', 'success')
        except Exception as e:
            flash(f'Error al guardar recurso: {e}', 'danger')
        return redirect(url_for('materia_subject', slug=slug))

    # GET -> list resources and chat messages for this subject
    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id, nombre, tipo_documento, docente, materia, archivo, created_at FROM recursos WHERE LOWER(materia)=%s ORDER BY created_at DESC", (matched.lower(),))
        recursos = cur.fetchall()
        cur.execute("SELECT quien, mensaje, created_at FROM mensajes WHERE LOWER(materia)=%s ORDER BY created_at ASC", (matched.lower(),))
        mensajes = cur.fetchall()
        cur.close()
    except Exception as e:
        recursos = []
        mensajes = []
        flash(f'Error al cargar datos: {e}', 'danger')

    # determine upload permission
    can_upload = False
    role = session.get('role')
    if role in ('directivo','admin'):
        can_upload = True
    elif role in ('profesor','orientador'):
        cur = mysql.connection.cursor()
        cur.execute("SELECT id FROM materias WHERE LOWER(nombre) = %s AND impartida_por IN (%s,%s)",
                    (matched.lower(), session.get('display_name'), session.get('username')))
        ok = cur.fetchone()
        cur.close()
        if ok:
            can_upload = True

    # render specific template if exists, otherwise generic
    template_name = SUBJECT_TEMPLATE_MAP.get(matched.lower(), GENERIC_MATERIA_TEMPLATE)
    # pass subject, recursos, mensajes, can_upload to template
    return render_template(template_name, subject=matched, recursos=recursos, mensajes=mensajes, can_upload=can_upload)

@app.route('/materia/subject/<slug>/post_chat', methods=['POST'])
@role_required('student','profesor','orientador','directivo')
def materia_post_chat(slug):
    matched = normalize_slug_to_subject(slug)
    if not matched:
        flash('Materia no encontrada', 'danger')
        return redirect(url_for('dashboard'))
    mensaje = request.form.get('mensaje')
    quien = session.get('display_name') or session.get('username')
    if mensaje:
        try:
            cur = mysql.connection.cursor()
            cur.execute("INSERT INTO mensajes (materia, quien, mensaje, created_at) VALUES (%s,%s,%s,%s)",
                        (matched, quien, mensaje, datetime.utcnow()))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'create_mensaje_subject', f'materia={matched}', request.remote_addr)
        except Exception:
            flash('Error al enviar mensaje', 'danger')
    return redirect(url_for('materia_subject', slug=slug))

# -------- Staff-only shared space ----------
@app.route('/staff_space', methods=['GET','POST'])
@role_required('profesor','orientador','directivo')
def staff_space():
    if request.method == 'POST':
        archivo = request.files.get('archivo')
        nombre = request.form.get('nombre') or (archivo.filename if archivo else None)
        tipo = request.form.get('tipo') or 'General'
        if not archivo or not archivo.filename:
            flash('Selecciona un archivo', 'warning')
            return redirect(url_for('staff_space'))
        filename = secure_filename(archivo.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        if os.path.exists(filepath):
            filename = datetime.now().strftime("%Y%m%d%H%M%S_") + filename
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        archivo.save(filepath)
        try:
            cur = mysql.connection.cursor()
            cur.execute("""
                INSERT INTO recursos (nombre, tipo_documento, docente, materia, archivo, fecha_subida, created_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s)
            """, (nombre, tipo, session.get('display_name'), 'GENERAL_STAFF', filename, datetime.utcnow(), datetime.utcnow()))
            mysql.connection.commit()
            cur.close()
            log_action(session.get('username'), 'create_staff_recurso', f'archivo={filename}', request.remote_addr)
            flash('Archivo subido al espacio del personal', 'success')
        except Exception as e:
            flash(f'Error al guardar archivo: {e}', 'danger')
        return redirect(url_for('staff_space'))

    try:
        cur = mysql.connection.cursor()
        cur.execute("SELECT id, nombre, tipo_documento, docente, archivo, created_at FROM recursos WHERE materia = %s ORDER BY created_at DESC", ('GENERAL_STAFF',))
        recursos = cur.fetchall()
        cur.close()
    except Exception as e:
        recursos = []
        flash(f'Error al cargar recursos del staff: {e}', 'danger')

    return render_template('staff_space.html', recursos=recursos)

# ---------- Run -----------
if __name__ == "__main__":
    with app.app_context():
        ensure_aux_tables()
    app.run(debug=True)