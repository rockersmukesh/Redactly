import threading
import uuid

import psycopg2
from psycopg2 import errors as pg_errors
from psycopg2.extras import RealDictCursor
from psycopg2.pool import ThreadedConnectionPool

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT,
    auth_provider VARCHAR(32) NOT NULL DEFAULT 'account',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(32) NOT NULL DEFAULT 'account';
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
"""


class DatabaseNotConfigured(RuntimeError):
    """Raised when DATABASE_URL is missing from environment configuration."""


class DuplicateEmailError(RuntimeError):
    """Raised when attempting to register an email that already exists."""


_POOL_LOCK = threading.Lock()
_POOLS = {}
_INITIALIZED_URLS = set()


def _normalize_url(database_url):
    if not isinstance(database_url, str) or not database_url.strip():
        raise DatabaseNotConfigured(
            "PostgreSQL is not configured. Set DATABASE_URL in .env.local and restart Flask."
        )
    url = database_url.strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    return url


def _get_pool(database_url):
    url = _normalize_url(database_url)
    with _POOL_LOCK:
        pool = _POOLS.get(url)
        if pool is None or pool.closed:
            pool = ThreadedConnectionPool(minconn=1, maxconn=5, dsn=url)
            _POOLS[url] = pool
        return url, pool


def _get_connection(database_url):
    url, pool = _get_pool(database_url)
    conn = pool.getconn()
    try:
        if url not in _INITIALIZED_URLS:
            with conn.cursor() as cur:
                cur.execute(SCHEMA_SQL)
            conn.commit()
            with _POOL_LOCK:
                _INITIALIZED_URLS.add(url)
        return pool, conn
    except Exception:
        conn.rollback()
        pool.putconn(conn, close=True)
        raise


def _release_connection(pool, conn, broken=False):
    if conn is None:
        return
    try:
        if broken:
            pool.putconn(conn, close=True)
        else:
            pool.putconn(conn)
    except Exception:
        pass


def init_db(database_url):
    """Create required tables idempotently."""
    pool, conn = _get_connection(database_url)
    _release_connection(pool, conn)


def check_db_health(database_url):
    """Return non-sensitive PostgreSQL connection status."""
    if not isinstance(database_url, str) or not database_url.strip():
        return "unconfigured"
    pool = None
    conn = None
    broken = False
    try:
        pool, conn = _get_connection(database_url)
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        return "connected"
    except Exception:
        broken = True
        return "unreachable"
    finally:
        if pool is not None:
            _release_connection(pool, conn, broken=broken)


def create_user(database_url, name, email, password_hash):
    """Insert a new user into PostgreSQL and return public user fields."""
    user_id = uuid.uuid4().hex
    clean_name = name.strip()
    clean_email = email.strip().lower()
    pool, conn = _get_connection(database_url)
    broken = False
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO users (id, name, email, password_hash, auth_provider, last_login_at)
                VALUES (%s, %s, %s, %s, 'account', NOW())
                RETURNING id, name, email, auth_provider
                """,
                (user_id, clean_name, clean_email, password_hash),
            )
            row = cur.fetchone()
        conn.commit()
        return dict(row)
    except pg_errors.UniqueViolation as error:
        conn.rollback()
        raise DuplicateEmailError("An account with this email already exists.") from error
    except psycopg2.OperationalError:
        broken = True
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        _release_connection(pool, conn, broken=broken)


def upsert_google_user(database_url, google_id, name, email):
    """Create or update a Google-authenticated user in PostgreSQL."""
    clean_name = (name or email).strip()
    clean_email = email.strip().lower()
    pool, conn = _get_connection(database_url)
    broken = False
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO users (id, name, email, password_hash, auth_provider, last_login_at)
                VALUES (%s, %s, %s, NULL, 'google', NOW())
                ON CONFLICT (email) DO UPDATE SET
                    name = EXCLUDED.name,
                    last_login_at = NOW()
                RETURNING id, name, email, auth_provider
                """,
                (google_id, clean_name, clean_email),
            )
            row = cur.fetchone()
        conn.commit()
        return dict(row)
    except psycopg2.OperationalError:
        broken = True
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        _release_connection(pool, conn, broken=broken)


def touch_user_login(database_url, user_id):
    """Update last_login_at timestamp for an authenticated user."""
    pool, conn = _get_connection(database_url)
    broken = False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET last_login_at = NOW() WHERE id = %s",
                (user_id,),
            )
        conn.commit()
    except psycopg2.OperationalError:
        broken = True
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        _release_connection(pool, conn, broken=broken)


def get_user_by_email(database_url, email):
    """Fetch a user record (including password_hash) by lowercase email."""
    clean_email = email.strip().lower()
    pool, conn = _get_connection(database_url)
    broken = False
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT id, name, email, password_hash, auth_provider
                FROM users
                WHERE email = %s
                """,
                (clean_email,),
            )
            row = cur.fetchone()
        return dict(row) if row else None
    except psycopg2.OperationalError:
        broken = True
        raise
    finally:
        _release_connection(pool, conn, broken=broken)


def close_pools():
    """Close all cached connection pools (useful on shutdown/tests)."""
    with _POOL_LOCK:
        for pool in _POOLS.values():
            if not pool.closed:
                pool.closeall()
        _POOLS.clear()
        _INITIALIZED_URLS.clear()
