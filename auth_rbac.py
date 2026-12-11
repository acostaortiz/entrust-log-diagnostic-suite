"""Módulo de autenticación local, control de acceso basado en roles (RBAC)
y bitácora inmutable de uso (ISO 27001 / SUDEBAN) para Suite Enterprise.

Implementación 100% stdlib Python:
- Contraseñas con PBKDF2-HMAC-SHA256 (120,000 iteraciones + salt de 16 bytes)
- Sesiones firmadas con HMAC-SHA256 (cookie HttpOnly + header Bearer)
- Compatibilidad retroactiva: authEnabled=False por defecto (opt-in vía UI o
  variable de entorno ENTRUST_AUTH_ENABLED=1)
- Bitácora append-only en DATA_DIR/security_audit.jsonl
"""

import hashlib
import hmac
import http.cookies
import json
import os
import secrets
import threading
import time
import urllib.parse

COOKIE_NAME = 'it_suite_session'
SESSION_TTL_SEC = 8 * 3600
PBKDF2_ITERATIONS = 120000
VALID_ROLES = ('admin', 'specialist', 'viewer')

# Rutas que jamás requieren autenticación (assets estáticos y endpoints de auth/version)
PUBLIC_EXACT_PATHS = frozenset({
    '/api/version',
    '/api/auth/status',
    '/api/auth/login',
    '/api/auth/logout',
})

# Rutas POST administrativas restringidas estrictamente al rol 'admin'
ADMIN_ONLY_PATHS = frozenset({
    '/api/auth/users',
    '/api/auth/config',
    '/api/auth/audit-log',
})

# Rutas POST de solo lectura / exportación permitidas para el rol 'viewer'
VIEWER_ALLOWED_POST_PATHS = frozenset({
    '/api/export-delivery-zip',
    '/api/export-logs-csv',
    '/api/export-users-csv',
    '/api/audit-snapshots/compare',
    '/api/copilot-chat',
})

_AUTH_LOCK = threading.RLock()


def _secret_path(data_dir):
    return os.path.join(data_dir, 'auth_secret.key')


def _config_path(data_dir):
    return os.path.join(data_dir, 'auth_config.json')


def _audit_log_path(data_dir):
    return os.path.join(data_dir, 'security_audit.jsonl')


def hash_password(password, salt_hex=None):
    """Genera un hash PBKDF2-HMAC-SHA256 con salt único."""
    if not isinstance(password, str) or not password:
        raise ValueError('La contraseña no puede estar vacía')
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        PBKDF2_ITERATIONS,
    )
    return f'pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}'


def verify_password(password, encoded_hash):
    """Verifica contraseña contra hash PBKDF2-HMAC-SHA256 en tiempo constante."""
    if not password or not encoded_hash or '$' not in encoded_hash:
        return False
    try:
        scheme, iters_s, salt_hex, expected_hex = encoded_hash.split('$', 3)
        if scheme != 'pbkdf2_sha256':
            return False
        iters = int(iters_s)
        dk = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            bytes.fromhex(salt_hex),
            iters,
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def _get_or_create_secret(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    path = _secret_path(data_dir)
    with _AUTH_LOCK:
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    raw = f.read().strip()
                if len(raw) >= 32:
                    return raw.encode('utf-8')
            except Exception:
                pass
        secret_hex = secrets.token_hex(32)
        tmp = f'{path}.tmp.{os.getpid()}'
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write(secret_hex)
        os.replace(tmp, path)
        try:
            if os.name == 'posix':
                os.chmod(path, 0o600)
        except Exception:
            pass
        return secret_hex.encode('utf-8')


def _default_config():
    env_enabled = os.environ.get('ENTRUST_AUTH_ENABLED', '0').strip().lower() in (
        '1', 'true', 'yes', 'on'
    )
    admin_pwd = os.environ.get('ENTRUST_ADMIN_PASSWORD', 'EntrustSuite2026!')
    viewer_pwd = os.environ.get('ENTRUST_VIEWER_PASSWORD', 'Auditor2026!')
    now_iso = time.strftime('%Y-%m-%d %H:%M:%S')
    return {
        'schemaVersion': 1,
        'authEnabled': env_enabled,
        'users': {
            'admin': {
                'username': 'admin',
                'displayName': 'Administrador Sistema',
                'role': 'admin',
                'active': True,
                'createdAt': now_iso,
                'passwordHash': hash_password(admin_pwd),
            },
            'tomas.acosta': {
                'username': 'tomas.acosta',
                'displayName': 'Tomás Acosta',
                'role': 'specialist',
                'active': True,
                'createdAt': now_iso,
                'passwordHash': hash_password(admin_pwd),
            },
            'auditor.cliente': {
                'username': 'auditor.cliente',
                'displayName': 'Auditor Cliente (Solo Lectura)',
                'role': 'viewer',
                'active': True,
                'createdAt': now_iso,
                'passwordHash': hash_password(viewer_pwd),
            },
        },
    }


def load_config(data_dir):
    """Carga auth_config.json o inicializa usuarios por defecto."""
    os.makedirs(data_dir, exist_ok=True)
    path = _config_path(data_dir)
    with _AUTH_LOCK:
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    cfg = json.load(f)
                if isinstance(cfg, dict) and isinstance(cfg.get('users'), dict):
                    cfg.setdefault('authEnabled', False)
                    return cfg
            except Exception:
                pass
        cfg = _default_config()
        save_config(data_dir, cfg)
        return cfg


def save_config(data_dir, cfg):
    os.makedirs(data_dir, exist_ok=True)
    path = _config_path(data_dir)
    with _AUTH_LOCK:
        tmp = f'{path}.tmp.{os.getpid()}.{threading.get_ident()}'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
        try:
            if os.name == 'posix':
                os.chmod(path, 0o600)
        except Exception:
            pass


def sanitize_user(u):
    if not isinstance(u, dict):
        return None
    return {
        'username': u.get('username', ''),
        'displayName': u.get('displayName', u.get('username', '')),
        'role': u.get('role', 'viewer'),
        'active': bool(u.get('active', True)),
        'createdAt': u.get('createdAt', ''),
        'lastLoginAt': u.get('lastLoginAt', ''),
    }


def list_users(data_dir):
    cfg = load_config(data_dir)
    return [sanitize_user(u) for u in cfg.get('users', {}).values()]


def set_auth_enabled(data_dir, enabled):
    with _AUTH_LOCK:
        cfg = load_config(data_dir)
        cfg['authEnabled'] = bool(enabled)
        save_config(data_dir, cfg)
        return cfg


def upsert_user(data_dir, username, role='viewer', display_name='', password=None, active=True):
    uname = (username or '').strip().lower()
    if not uname or len(uname) < 2 or len(uname) > 48:
        return None, 'Nombre de usuario inválido (2-48 caracteres)'
    if role not in VALID_ROLES:
        return None, f'Rol inválido. Permitidos: {", ".join(VALID_ROLES)}'
    with _AUTH_LOCK:
        cfg = load_config(data_dir)
        users = cfg.setdefault('users', {})
        existing = users.get(uname)
        if existing is None and not password:
            return None, 'La contraseña es requerida al crear un usuario nuevo'
        if existing is None:
            record = {
                'username': uname,
                'displayName': (display_name or uname).strip(),
                'role': role,
                'active': bool(active),
                'createdAt': time.strftime('%Y-%m-%d %H:%M:%S'),
                'passwordHash': hash_password(password),
            }
        else:
            record = dict(existing)
            if display_name:
                record['displayName'] = display_name.strip()
            record['role'] = role
            record['active'] = bool(active)
            if password:
                record['passwordHash'] = hash_password(password)
        users[uname] = record
        save_config(data_dir, cfg)
        return sanitize_user(record), None


def delete_user(data_dir, username):
    uname = (username or '').strip().lower()
    with _AUTH_LOCK:
        cfg = load_config(data_dir)
        users = cfg.get('users', {})
        if uname not in users:
            return False, 'Usuario no encontrado'
        admins_left = [
            u for k, u in users.items()
            if k != uname and u.get('role') == 'admin' and u.get('active', True)
        ]
        if users[uname].get('role') == 'admin' and not admins_left:
            return False, 'No puede eliminarse el único administrador activo'
        del users[uname]
        save_config(data_dir, cfg)
        return True, None


def create_session_token(data_dir, user):
    import base64
    now = int(time.time())
    payload = {
        'u': user['username'],
        'r': user.get('role', 'viewer'),
        'n': user.get('displayName', user['username']),
        'iat': now,
        'exp': now + SESSION_TTL_SEC,
    }
    raw = json.dumps(payload, separators=(',', ':'), sort_keys=True).encode('utf-8')
    b64 = base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')
    sig = hmac.new(_get_or_create_secret(data_dir), b64.encode('ascii'), hashlib.sha256).hexdigest()
    return f'{b64}.{sig}'


def verify_session_token(data_dir, token):
    import base64
    if not token or '.' not in token:
        return None
    try:
        b64, sig = token.split('.', 1)
        expected = hmac.new(
            _get_or_create_secret(data_dir),
            b64.encode('ascii'),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        pad = '=' * ((4 - (len(b64) % 4)) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64 + pad).decode('utf-8'))
        if int(payload.get('exp', 0)) < int(time.time()):
            return None
        cfg = load_config(data_dir)
        user_rec = cfg.get('users', {}).get(payload.get('u', ''))
        if not user_rec or not user_rec.get('active', True):
            return None
        return sanitize_user(user_rec)
    except Exception:
        return None


def authenticate_user(data_dir, username, password):
    uname = (username or '').strip().lower()
    with _AUTH_LOCK:
        cfg = load_config(data_dir)
        user_rec = cfg.get('users', {}).get(uname)
        if not user_rec or not user_rec.get('active', True):
            return None
        if not verify_password(password, user_rec.get('passwordHash', '')):
            return None
        user_rec['lastLoginAt'] = time.strftime('%Y-%m-%d %H:%M:%S')
        save_config(data_dir, cfg)
        return sanitize_user(user_rec)


def extract_token_from_headers(headers):
    if not headers:
        return None
    auth_hdr = headers.get('Authorization', '') if hasattr(headers, 'get') else ''
    if isinstance(auth_hdr, str) and auth_hdr.lower().startswith('bearer '):
        tok = auth_hdr[7:].strip()
        if tok:
            return tok
    cookie_hdr = headers.get('Cookie', '') if hasattr(headers, 'get') else ''
    if cookie_hdr:
        try:
            c = http.cookies.SimpleCookie()
            c.load(cookie_hdr)
            if COOKIE_NAME in c:
                return c[COOKIE_NAME].value
        except Exception:
            pass
    return None


def build_session_cookie_header(token, max_age=SESSION_TTL_SEC, secure=False):
    parts = [
        f'{COOKIE_NAME}={token}',
        'Path=/',
        f'Max-Age={int(max_age)}',
        'HttpOnly',
        'SameSite=Lax',
    ]
    if secure:
        parts.append('Secure')
    return '; '.join(parts)


def check_request_auth(data_dir, method, path, headers):
    """Evalúa autenticación + RBAC para cada petición HTTP.

    Retorna: (allowed: bool, status_code: int, error_msg: str|None, user: dict)
    """
    clean_path = (path or '').split('?', 1)[0]
    token = extract_token_from_headers(headers)
    user = verify_session_token(data_dir, token) if token else None
    cfg = load_config(data_dir)
    auth_enabled = bool(cfg.get('authEnabled', False))

    if method == 'OPTIONS' or not clean_path.startswith('/api/') or clean_path in PUBLIC_EXACT_PATHS:
        return True, 200, None, user or {
            'username': 'anonymous',
            'displayName': 'Sesión Local',
            'role': 'admin' if not auth_enabled else 'anonymous',
            'authBypassed': not auth_enabled,
        }

    if not auth_enabled:
        return True, 200, None, user or {
            'username': 'anonymous-local',
            'displayName': 'Operador Local (Auth Desactivada)',
            'role': 'admin',
            'authBypassed': True,
        }

    if not user:
        return False, 401, 'Autenticación requerida: inicie sesión en Suite Entrust.', None

    role = user.get('role', 'viewer')

    if clean_path in ADMIN_ONLY_PATHS:
        if role != 'admin':
            return (
                False,
                403,
                f'Acceso denegado: el recurso {clean_path} requiere rol admin (actual: {role}).',
                user,
            )
        return True, 200, None, user

    if role == 'viewer':
        if method == 'GET':
            return True, 200, None, user
        if method == 'POST' and clean_path in VIEWER_ALLOWED_POST_PATHS:
            return True, 200, None, user
        return (
            False,
            403,
            f'Permisos insuficientes: el rol viewer es de solo lectura (bloqueado {method} {clean_path}).',
            user,
        )

    return True, 200, None, user


def record_audit_event(data_dir, action, username='system', role='system', ip='127.0.0.1', status='OK', details=None):
    """Registra evento en bitácora append-only security_audit.jsonl."""
    try:
        os.makedirs(data_dir, exist_ok=True)
        path = _audit_log_path(data_dir)
        entry = {
            'ts': time.strftime('%Y-%m-%d %H:%M:%S'),
            'epoch': int(time.time()),
            'action': str(action),
            'user': str(username or 'anonymous'),
            'role': str(role or 'unknown'),
            'ip': str(ip or '127.0.0.1'),
            'status': str(status or 'OK'),
            'details': details if isinstance(details, dict) else ({'info': str(details)} if details else {}),
        }
        line = json.dumps(entry, ensure_ascii=False) + '\n'
        with _AUTH_LOCK:
            if os.path.exists(path) and os.path.getsize(path) > 5 * 1024 * 1024:
                rotated = f'{path}.{int(time.time())}.bak'
                try:
                    os.replace(path, rotated)
                except Exception:
                    pass
            with open(path, 'a', encoding='utf-8') as f:
                f.write(line)
        return entry
    except Exception:
        return None


def read_audit_events(data_dir, limit=200):
    path = _audit_log_path(data_dir)
    if not os.path.exists(path):
        return []
    events = []
    with _AUTH_LOCK:
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        events.append(json.loads(s))
                    except Exception:
                        continue
        except Exception:
            return []
    events.reverse()
    return events[:max(1, min(int(limit or 200), 1000))]
