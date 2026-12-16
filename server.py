"""Giftarino's authenticated API and static app server."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import click

from flask import Flask, abort, jsonify, request, send_from_directory, session
from flask_login import LoginManager, UserMixin, current_user, login_user, logout_user, login_required
from flask_wtf.csrf import CSRFError, CSRFProtect, generate_csrf
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parent
os.umask(0o077)
DB_PATH = Path(os.environ.get("GIFTARINO_DB", "/app/data/giftarino.sqlite3"))
PASSWORD_MIN = 12
PASSWORD_MAX = 256
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
STATUSES = {"Idea", "Plan", "Bought", "Wrapped"}
WRAP_TYPES = {"", "Gift bag", "Wrapped Gift", "Envelope", "Other"}

app = Flask(__name__, static_folder=None)
secret_key = os.environ.get("GIFTARINO_SECRET_KEY", "")
if len(secret_key) < 32:
    raise RuntimeError("GIFTARINO_SECRET_KEY must be set to a random value of at least 32 characters")
app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_NAME="giftarino_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("GIFTARINO_COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    WTF_CSRF_TIME_LIMIT=7200,
    MAX_CONTENT_LENGTH=1024 * 1024,
    ALLOW_SIGNUP=os.environ.get("GIFTARINO_ALLOW_SIGNUP", "false").lower() == "true",
)
# The app has no published host port and is intended to receive one trusted proxy hop from Caddy.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)


def connect_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


@contextmanager
def db_session():
    db = connect_db()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db() -> None:
    with db_session() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                auth_version INTEGER NOT NULL DEFAULT 1,
                is_admin INTEGER NOT NULL DEFAULT 0,
                must_change_password INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS gifts (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                comments TEXT NOT NULL DEFAULT '',
                event TEXT NOT NULL DEFAULT '',
                recipients TEXT NOT NULL DEFAULT '[]',
                givers TEXT NOT NULL DEFAULT '[]',
                shop TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Idea',
                wrap_type TEXT NOT NULL DEFAULT '',
                wrap_size TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS gifts_user_updated ON gifts(user_id, updated_at DESC);
            CREATE TABLE IF NOT EXISTS gift_shares (
                gift_id TEXT NOT NULL REFERENCES gifts(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                PRIMARY KEY (gift_id, user_id)
            );
            CREATE INDEX IF NOT EXISTS gift_shares_user ON gift_shares(user_id, gift_id);
            CREATE TABLE IF NOT EXISTS auth_limits (
                bucket TEXT PRIMARY KEY,
                window_started REAL NOT NULL,
                attempts INTEGER NOT NULL
            );
        """)
        user_columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
        if "auth_version" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 1")
        if "is_admin" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
        if "must_change_password" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")


class User(UserMixin):
    def __init__(self, row: sqlite3.Row):
        self.id = str(row["id"])
        self.username = row["username"]
        self.auth_version = row["auth_version"]
        self.is_admin = bool(row["is_admin"])
        self.must_change_password = bool(row["must_change_password"])

    def get_id(self) -> str:
        return f"{self.id}:{self.auth_version}"


@login_manager.user_loader
def load_user(user_id: str):
    try:
        account_id, version = user_id.split(":", 1)
        version = int(version)
    except (ValueError, AttributeError):
        return None
    with db_session() as db:
        row = db.execute("SELECT id, username, auth_version, is_admin, must_change_password FROM users WHERE id = ?", (account_id,)).fetchone()
    return User(row) if row and row["auth_version"] == version else None


@login_manager.unauthorized_handler
def unauthorized():
    return jsonify(error="Please sign in to continue."), 401


def account_ready_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.must_change_password:
            return jsonify(error="Change your temporary password to continue.", code="password_change_required"), 403
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.must_change_password:
            return jsonify(error="Change your temporary password to continue.", code="password_change_required"), 403
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def json_body() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, description="Send a JSON object.")
    return data


def rate_bucket(action: str, identity: str) -> str:
    raw = f"{action}|{identity}|{request.remote_addr or 'unknown'}"
    return hashlib.sha256(raw.encode()).hexdigest()


def check_rate_limit(bucket: str, maximum: int = 10, window: int = 900) -> bool:
    now = time.time()
    with db_session() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM auth_limits WHERE window_started < ?", (now - 86400,))
        row = db.execute("SELECT window_started, attempts FROM auth_limits WHERE bucket=?", (bucket,)).fetchone()
        if not row or now - row["window_started"] >= window:
            db.execute("INSERT INTO auth_limits(bucket,window_started,attempts) VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET window_started=excluded.window_started, attempts=1", (bucket, now))
            return True
        if row["attempts"] >= maximum:
            return False
        db.execute("UPDATE auth_limits SET attempts=attempts+1 WHERE bucket=?", (bucket,))
    return True


def clear_rate_limit(bucket: str) -> None:
    with db_session() as db:
        db.execute("DELETE FROM auth_limits WHERE bucket=?", (bucket,))


def normalize_gift(data: dict) -> dict:
    def text(key: str, limit: int, required: bool = False) -> str:
        value = data.get(key, "")
        if not isinstance(value, str):
            abort(400, description=f"{key} must be text.")
        value = value.strip()
        if len(value) > limit or (required and not value):
            abort(400, description=f"Check the {key} field.")
        return value

    def names(key: str) -> list[str]:
        values = data.get(key, [])
        if not isinstance(values, list) or len(values) > 30 or any(not isinstance(v, str) for v in values):
            abort(400, description=f"{key} must be a list of up to 30 names.")
        result = []
        for value in values:
            name = value.strip()
            if name and len(name) > 80:
                abort(400, description=f"Each {key} name must be 80 characters or fewer.")
            if name and name not in result:
                result.append(name)
        return result

    status = data.get("status", "Idea")
    if not isinstance(status, str):
        abort(400, description="Choose a valid gift status.")
    if status in {"Planning", "Planned"}:  # migrate local browser versions
        status = "Plan"
    if status not in STATUSES:
        abort(400, description="Choose a valid gift status.")
    wrap_type = data.get("wrapType", "")
    if not isinstance(wrap_type, str):
        abort(400, description="Choose a valid wrapping type.")
    if wrap_type in {"Gift box", "Wrapping paper"}:
        wrap_type = "Wrapped Gift"
    elif wrap_type in {"Gift basket", "Reusable wrap"}:
        wrap_type = "Other"
    if wrap_type not in WRAP_TYPES:
        abort(400, description="Choose a valid wrapping type.")
    gift_id = data.get("id")
    try:
        gift_id = str(uuid.UUID(gift_id)) if gift_id else str(uuid.uuid4())
    except (ValueError, TypeError, AttributeError):
        gift_id = str(uuid.uuid4())
    return {
        "id": gift_id,
        "name": text("name", 100, True),
        "comments": text("comments", 500),
        "event": text("event", 100),
        "recipients": names("recipients"),
        "givers": names("givers"),
        "shop": text("shop", 160),
        "status": status,
        "wrapType": wrap_type,
        "wrapSize": text("wrapSize", 100),
        "updatedAt": text("updatedAt", 40) or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def gift_json(row: sqlite3.Row) -> dict:
    return {"id": row["id"], "name": row["name"], "comments": row["comments"], "event": row["event"],
            "recipients": json.loads(row["recipients"]), "givers": json.loads(row["givers"]), "shop": row["shop"],
            "status": row["status"], "wrapType": row["wrap_type"], "wrapSize": row["wrap_size"], "updatedAt": row["updated_at"],
            "ownerUsername": row["owner_username"], "isOwner": bool(row["is_owner"])}


def save_gift(db: sqlite3.Connection, user_id: int, gift: dict) -> None:
    db.execute("""INSERT INTO gifts(id,user_id,name,comments,event,recipients,givers,shop,status,wrap_type,wrap_size,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
        name=excluded.name,comments=excluded.comments,event=excluded.event,recipients=excluded.recipients,
        givers=excluded.givers,shop=excluded.shop,status=excluded.status,wrap_type=excluded.wrap_type,
        wrap_size=excluded.wrap_size,updated_at=excluded.updated_at WHERE gifts.user_id=excluded.user_id""",
        (gift["id"], user_id, gift["name"], gift["comments"], gift["event"], json.dumps(gift["recipients"]),
         json.dumps(gift["givers"]), gift["shop"], gift["status"], gift["wrapType"], gift["wrapSize"], gift["updatedAt"]))


@app.get("/api/health")
def health():
    with db_session() as db:
        db.execute("SELECT 1").fetchone()
    return jsonify(status="ok")


@app.cli.command("reset-password")
@click.argument("username")
def reset_password_command(username: str) -> None:
    """Set a new password for an existing account from the server console."""
    password = click.prompt("New password", hide_input=True, confirmation_prompt=True)
    if len(password) < PASSWORD_MIN or len(password) > PASSWORD_MAX:
        raise click.ClickException(f"Password must be between {PASSWORD_MIN} and {PASSWORD_MAX} characters.")
    with db_session() as db:
        cursor = db.execute("UPDATE users SET password_hash=?, must_change_password=1, auth_version=auth_version+1 WHERE username=? COLLATE NOCASE", (generate_password_hash(password), username))
    if not cursor.rowcount:
        raise click.ClickException("No account has that username.")
    click.echo("Password updated.")


@app.cli.command("create-admin")
@click.argument("username")
def create_admin_command(username: str) -> None:
    """Create the initial Giftarino administrator from the server console."""
    if not USERNAME_RE.fullmatch(username):
        raise click.ClickException("Username must be 3–32 letters, numbers, dots, dashes, or underscores.")
    password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    if len(password) < PASSWORD_MIN or len(password) > PASSWORD_MAX:
        raise click.ClickException(f"Password must be between {PASSWORD_MIN} and {PASSWORD_MAX} characters.")
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        with db_session() as db:
            db.execute("INSERT INTO users(username,password_hash,created_at,is_admin,must_change_password) VALUES(?,?,?,1,0)",
                       (username, generate_password_hash(password), created_at))
    except sqlite3.IntegrityError as error:
        raise click.ClickException("That username already exists. Use promote-admin for the existing account.") from error
    click.echo(f"Administrator account {username} created.")


@app.cli.command("promote-admin")
@click.argument("username")
def promote_admin_command(username: str) -> None:
    """Grant administrator access to an existing account from the server console."""
    with db_session() as db:
        cursor = db.execute("UPDATE users SET is_admin=1 WHERE username=? COLLATE NOCASE", (username,))
    if not cursor.rowcount:
        raise click.ClickException("No account has that username.")
    click.echo(f"Administrator access granted to {username}.")


@app.cli.command("backup-db")
def backup_db_command() -> None:
    """Create a consistent SQLite snapshot under the persistent data directory."""
    backup_dir = DB_PATH.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = backup_dir / f"giftarino-{stamp}.sqlite3"
    source = connect_db()
    destination = sqlite3.connect(target)
    try:
        source.backup(destination)
        result = destination.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            target.unlink(missing_ok=True)
            raise click.ClickException(f"Backup integrity check failed: {result}")
    finally:
        destination.close()
        source.close()
    click.echo(str(target))


@app.get("/api/csrf")
def csrf_token():
    # Refresh the CSRF secret when the frontend explicitly asks for a new token.
    session.pop(app.config["WTF_CSRF_FIELD_NAME"], None)
    return jsonify(csrfToken=generate_csrf(), allowSignup=app.config["ALLOW_SIGNUP"])


@app.post("/api/register")
def register():
    if not app.config["ALLOW_SIGNUP"]:
        return jsonify(error="Account creation is currently closed."), 403
    data = json_body()
    username = data.get("username", "")
    password = data.get("password", "")
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        return jsonify(error="Use a username with 3–32 letters, numbers, dots, dashes, or underscores."), 400
    if not isinstance(password, str) or len(password) < PASSWORD_MIN or len(password) > PASSWORD_MAX:
        return jsonify(error=f"Choose a password between {PASSWORD_MIN} and {PASSWORD_MAX} characters."), 400
    bucket = rate_bucket("register", "signup")
    if not check_rate_limit(bucket, maximum=5):
        return jsonify(error="Too many account attempts. Try again in 15 minutes."), 429
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        with db_session() as db:
            cursor = db.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)", (username, generate_password_hash(password), now))
            row = db.execute("SELECT id,username,auth_version,is_admin,must_change_password FROM users WHERE id=?", (cursor.lastrowid,)).fetchone()
    except sqlite3.IntegrityError:
        return jsonify(error="That username is already in use."), 409
    session.clear()
    login_user(User(row), fresh=True)
    session.permanent = True
    return jsonify(id=row["id"], username=row["username"]), 201


@app.post("/api/login")
def login():
    data = json_body()
    username = data.get("username", "")
    password = data.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error="Enter your username and password."), 400
    ip_bucket = rate_bucket("login-ip", "all")
    bucket = rate_bucket("login", username.lower())
    if not check_rate_limit(ip_bucket, maximum=50) or not check_rate_limit(bucket):
        return jsonify(error="Too many sign-in attempts. Try again in 15 minutes."), 429
    with db_session() as db:
        row = db.execute("SELECT id,username,password_hash,auth_version,is_admin,must_change_password FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify(error="Username or password is incorrect."), 401
    clear_rate_limit(bucket)
    session.clear()
    login_user(User(row), fresh=True)
    session.permanent = True
    return jsonify(id=row["id"], username=row["username"])


@app.post("/api/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
@login_required
def me():
    return jsonify(id=current_user.id, username=current_user.username, isAdmin=current_user.is_admin,
                   mustChangePassword=current_user.must_change_password)


@app.post("/api/change-password")
@login_required
def change_password():
    data = json_body()
    old_password = data.get("currentPassword", "")
    new_password = data.get("newPassword", "")
    if not isinstance(old_password, str) or not isinstance(new_password, str):
        return jsonify(error="Enter your current and new passwords."), 400
    if len(new_password) < PASSWORD_MIN or len(new_password) > PASSWORD_MAX:
        return jsonify(error=f"Choose a password between {PASSWORD_MIN} and {PASSWORD_MAX} characters."), 400
    with db_session() as db:
        row = db.execute("SELECT id,username,password_hash,auth_version,is_admin,must_change_password FROM users WHERE id=?", (current_user.id,)).fetchone()
        if not row or not check_password_hash(row["password_hash"], old_password):
            return jsonify(error="Current password is incorrect."), 401
        if check_password_hash(row["password_hash"], new_password):
            return jsonify(error="Choose a new password different from your current one."), 400
        db.execute("UPDATE users SET password_hash=?,must_change_password=0,auth_version=auth_version+1 WHERE id=?",
                   (generate_password_hash(new_password), current_user.id))
        updated = db.execute("SELECT id,username,auth_version,is_admin,must_change_password FROM users WHERE id=?", (current_user.id,)).fetchone()
    session.clear()
    login_user(User(updated), fresh=True)
    session.permanent = True
    return jsonify(id=updated["id"], username=updated["username"], isAdmin=bool(updated["is_admin"]), mustChangePassword=False)


@app.get("/api/admin/users")
@admin_required
def admin_list_users():
    with db_session() as db:
        rows = db.execute("SELECT id,username,created_at,is_admin,must_change_password FROM users ORDER BY username COLLATE NOCASE").fetchall()
    return jsonify([{"id": row["id"], "username": row["username"], "createdAt": row["created_at"],
                     "isAdmin": bool(row["is_admin"]), "mustChangePassword": bool(row["must_change_password"])} for row in rows])


@app.post("/api/admin/users")
@admin_required
def admin_create_user():
    data = json_body()
    username = data.get("username", "")
    password = data.get("temporaryPassword", "")
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        return jsonify(error="Use a username with 3–32 letters, numbers, dots, dashes, or underscores."), 400
    if not isinstance(password, str) or len(password) < PASSWORD_MIN or len(password) > PASSWORD_MAX:
        return jsonify(error=f"Choose a temporary password between {PASSWORD_MIN} and {PASSWORD_MAX} characters."), 400
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        with db_session() as db:
            cursor = db.execute("INSERT INTO users(username,password_hash,created_at,is_admin,must_change_password) VALUES(?,?,?,0,1)",
                                (username, generate_password_hash(password), created_at))
    except sqlite3.IntegrityError:
        return jsonify(error="That username is already in use."), 409
    return jsonify(id=cursor.lastrowid, username=username, mustChangePassword=True), 201


@app.get("/api/gifts")
@account_ready_required
def get_gifts():
    with db_session() as db:
        rows = db.execute("""SELECT gifts.*, users.username AS owner_username,
            (gifts.user_id = ?) AS is_owner
            FROM gifts JOIN users ON users.id = gifts.user_id
            WHERE gifts.user_id = ? OR EXISTS (
                SELECT 1 FROM gift_shares
                WHERE gift_shares.gift_id = gifts.id AND gift_shares.user_id = ?
            )
            ORDER BY gifts.updated_at DESC""", (current_user.id, current_user.id, current_user.id)).fetchall()
    return jsonify([gift_json(row) for row in rows])


@app.post("/api/gifts")
@account_ready_required
def create_gift():
    gift = normalize_gift(json_body())
    with db_session() as db:
        if db.execute("SELECT 1 FROM gifts WHERE id=?", (gift["id"],)).fetchone():
            gift["id"] = str(uuid.uuid4())
        save_gift(db, current_user.id, gift)
    return jsonify(gift), 201


@app.put("/api/gifts/<gift_id>")
@account_ready_required
def update_gift(gift_id: str):
    data = json_body()
    data["id"] = gift_id
    gift = normalize_gift(data)
    with db_session() as db:
        cursor = db.execute("""UPDATE gifts SET name=?,comments=?,event=?,recipients=?,givers=?,shop=?,status=?,
            wrap_type=?,wrap_size=?,updated_at=? WHERE id=? AND (
                user_id=? OR EXISTS (
                    SELECT 1 FROM gift_shares WHERE gift_shares.gift_id=gifts.id AND gift_shares.user_id=?
                )
            )""",
            (gift["name"], gift["comments"], gift["event"], json.dumps(gift["recipients"]),
             json.dumps(gift["givers"]), gift["shop"], gift["status"], gift["wrapType"],
             gift["wrapSize"], gift["updatedAt"], gift_id, current_user.id, current_user.id))
        if not cursor.rowcount:
            abort(404)
    return jsonify(gift)


@app.delete("/api/gifts/<gift_id>")
@account_ready_required
def delete_gift(gift_id: str):
    with db_session() as db:
        cursor = db.execute("DELETE FROM gifts WHERE id=? AND user_id=?", (gift_id, current_user.id))
        if cursor.rowcount == 0:
            abort(404)
    return jsonify(ok=True)


@app.get("/api/gifts/<gift_id>/shares")
@account_ready_required
def get_gift_shares(gift_id: str):
    with db_session() as db:
        rows = db.execute("""SELECT users.id, users.username FROM gift_shares
            JOIN users ON users.id = gift_shares.user_id
            JOIN gifts ON gifts.id = gift_shares.gift_id
            WHERE gifts.id=? AND gifts.user_id=? ORDER BY users.username COLLATE NOCASE""",
            (gift_id, current_user.id)).fetchall()
        owned = db.execute("SELECT 1 FROM gifts WHERE id=? AND user_id=?", (gift_id, current_user.id)).fetchone()
    if not owned:
        abort(404)
    return jsonify([{"id": row["id"], "username": row["username"]} for row in rows])


@app.post("/api/gifts/<gift_id>/shares")
@account_ready_required
def add_gift_share(gift_id: str):
    data = json_body()
    username = data.get("username", "")
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username.strip()):
        return jsonify(error="Enter a valid Giftarino username."), 400
    username = username.strip()
    with db_session() as db:
        gift = db.execute("SELECT 1 FROM gifts WHERE id=? AND user_id=?", (gift_id, current_user.id)).fetchone()
        if not gift:
            abort(404)
        target = db.execute("SELECT id,username FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
        if not target:
            return jsonify(error="No account has that username."), 404
        if str(target["id"]) == current_user.id:
            return jsonify(error="You already have access to your gift."), 400
        db.execute("INSERT OR IGNORE INTO gift_shares(gift_id,user_id,created_at) VALUES(?,?,?)",
                   (gift_id, target["id"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    return jsonify({"id": target["id"], "username": target["username"]}), 201


@app.delete("/api/gifts/<gift_id>/shares/<int:shared_user_id>")
@account_ready_required
def remove_gift_share(gift_id: str, shared_user_id: int):
    with db_session() as db:
        owned = db.execute("SELECT 1 FROM gifts WHERE id=? AND user_id=?", (gift_id, current_user.id)).fetchone()
        if not owned:
            abort(404)
        cursor = db.execute("DELETE FROM gift_shares WHERE gift_id=? AND user_id=?", (gift_id, shared_user_id))
        if not cursor.rowcount:
            abort(404)
    return jsonify(ok=True)


@app.post("/api/gifts/shares")
@account_ready_required
def add_bulk_gift_shares():
    data = json_body()
    gift_ids = data.get("giftIds")
    username = data.get("username", "")
    if not isinstance(gift_ids, list) or not gift_ids or len(gift_ids) > 500 or any(not isinstance(gift_id, str) for gift_id in gift_ids):
        return jsonify(error="Select between 1 and 500 gifts to share."), 400
    gift_ids = list(dict.fromkeys(gift_ids))
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username.strip()):
        return jsonify(error="Enter a valid Giftarino username."), 400
    username = username.strip()
    with db_session() as db:
        placeholders = ",".join("?" for _ in gift_ids)
        owned_count = db.execute(f"SELECT COUNT(*) FROM gifts WHERE user_id=? AND id IN ({placeholders})",
                                 [current_user.id, *gift_ids]).fetchone()[0]
        if owned_count != len(gift_ids):
            abort(404)
        target = db.execute("SELECT id,username FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
        if not target:
            return jsonify(error="No account has that username."), 404
        if str(target["id"]) == current_user.id:
            return jsonify(error="You already have access to your gifts."), 400
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        db.executemany("INSERT OR IGNORE INTO gift_shares(gift_id,user_id,created_at) VALUES(?,?,?)",
                       [(gift_id, target["id"], now) for gift_id in gift_ids])
    return jsonify(username=target["username"], shared=len(gift_ids)), 201


@app.post("/api/gifts/import")
@account_ready_required
def import_gifts():
    data = json_body()
    gifts = data.get("gifts")
    if not isinstance(gifts, list) or len(gifts) > 500:
        return jsonify(error="Import a list of up to 500 gifts."), 400
    normalized = [normalize_gift(item) for item in gifts if isinstance(item, dict)]
    if len(normalized) != len(gifts):
        return jsonify(error="Each imported gift must be a JSON object."), 400
    with db_session() as db:
        for gift in normalized:
            # Preserve device IDs where possible; avoid overwriting account data on import.
            if db.execute("SELECT 1 FROM gifts WHERE id=?", (gift["id"],)).fetchone():
                gift["id"] = str(uuid.uuid4())
            save_gift(db, current_user.id, gift)
    return jsonify(imported=len(normalized))


@app.get("/")
def index():
    return send_from_directory(ROOT, "index.html", max_age=0)


@app.get("/<path:filename>")
def assets(filename: str):
    if filename.startswith("api/"):
        abort(404)
    return send_from_directory(ROOT, filename, max_age=0)


@app.errorhandler(CSRFError)
def csrf_error(error):
    return jsonify(error="Your session expired. Refresh the page and try again."), 400


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify(error="That request is too large."), 413


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    response.headers.setdefault("Cache-Control", "no-store")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


init_db()
