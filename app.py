from flask import Flask, send_from_directory, request, jsonify, session, redirect, url_for
from authlib.integrations.flask_client import OAuth
from werkzeug.security import generate_password_hash, check_password_hash
import json, os, threading, sqlite3, time, uuid, mimetypes, secrets, re

try:
    import stripe
except Exception:
    stripe = None

app = Flask(__name__)

DB_PATH = os.environ.get('BLACKDEV_DB', '/tmp/blackdev.db')
os.makedirs(os.path.dirname(DB_PATH) or '.', exist_ok=True)

UPLOAD_DIR = os.environ.get('BLACKDEV_UPLOADS',
                            os.path.join(os.path.dirname(DB_PATH) or '.', 'uploads'))
os.makedirs(UPLOAD_DIR, exist_ok=True)

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_FILE_BYTES = 200 * 1024 * 1024  # product files: до 200 МБ
ALLOWED_EXTS = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico', '.bmp', '.avif'}
FILES_DIR = os.path.join(UPLOAD_DIR, 'files')
os.makedirs(FILES_DIR, exist_ok=True)

EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

CURRENCY = os.environ.get('CURRENCY', 'rub').lower()
MASTER_PASS = 'oearh2026'
CRYPTOBOT_TOKEN = os.environ.get('CRYPTOBOT_TOKEN', '')
CRYPTOBOT_ASSET = os.environ.get('CRYPTOBOT_ASSET', 'USDT')  # USDT/TON/BTC/ETH/BNB/TRX/LTC
CRYPTOBOT_TESTNET = os.environ.get('CRYPTOBOT_TESTNET', '0') == '1'
# Курс рубля -> доллара (для пересчёта суммы пополнения в USDT, и др.)
RUB_PER_USD = float(os.environ.get('RUB_PER_USD', '95'))

# Discord-сервер, на который перебрасываем для ручной оплаты через DS
DISCORD_INVITE_URL = os.environ.get('DISCORD_INVITE_URL', 'https://discord.gg/UqnPsnAzYu')
# Опциональная ссылка на лот FunPay (показывается в модалке)
FUNPAY_URL = os.environ.get('FUNPAY_URL', '')

_lock = threading.Lock()


# ── DB ────────────────────────────────────────────────
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT, updated_at INTEGER)')
    conn.execute('''CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        provider TEXT NOT NULL,
        provider_id TEXT NOT NULL,
        email TEXT,
        name TEXT,
        avatar TEXT,
        password_hash TEXT,
        balance_cents INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER,
        UNIQUE(provider, provider_id)
    )''')
    # store products available for purchase
    conn.execute('''CREATE TABLE IF NOT EXISTS products (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        description TEXT,
        image TEXT,
        price_cents INTEGER NOT NULL DEFAULT 0,
        active INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER
    )''')
    # stock items = the actual deliverable content for a product (one per buyer)
    conn.execute('''CREATE TABLE IF NOT EXISTS stock (
        id TEXT PRIMARY KEY,
        product_id TEXT NOT NULL,
        payload TEXT NOT NULL,
        is_sold INTEGER NOT NULL DEFAULT 0,
        sold_to TEXT,
        sold_at INTEGER,
        created_at INTEGER
    )''')
    # purchases history (what a user got)
    conn.execute('''CREATE TABLE IF NOT EXISTS purchases (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        product_id TEXT,
        title TEXT,
        price_cents INTEGER,
        payload TEXT,
        created_at INTEGER
    )''')
    # top-ups via card
    conn.execute('''CREATE TABLE IF NOT EXISTS topups (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        amount_cents INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        session_id TEXT,
        created_at INTEGER
    )''')
    # manual top-up requests (FunPay / Discord / прочее ручное)
    conn.execute('''CREATE TABLE IF NOT EXISTS topup_requests (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        method TEXT NOT NULL,
        amount_cents INTEGER NOT NULL,
        contact TEXT,
        note TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        admin_note TEXT,
        created_at INTEGER,
        updated_at INTEGER
    )''')
    # ── migrations for older DBs ──
    cols = [r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
    if 'password_hash' not in cols:
        conn.execute('ALTER TABLE users ADD COLUMN password_hash TEXT')
    if 'balance_cents' not in cols:
        conn.execute('ALTER TABLE users ADD COLUMN balance_cents INTEGER NOT NULL DEFAULT 0')
    pcols = [r[1] for r in conn.execute("PRAGMA table_info(products)").fetchall()]
    if 'file_path' not in pcols:
        conn.execute('ALTER TABLE products ADD COLUMN file_path TEXT')
    if 'file_name' not in pcols:
        conn.execute('ALTER TABLE products ADD COLUMN file_name TEXT')
    conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS users_local_email '
                 'ON users(email) WHERE provider="local"')
    return conn


def kv_get(key, default):
    with db() as c:
        row = c.execute('SELECT v FROM kv WHERE k=?', (key,)).fetchone()
    if not row:
        return default
    try:
        return json.loads(row[0])
    except Exception:
        return default


def kv_set(key, value):
    with db() as c:
        c.execute('INSERT INTO kv(k,v,updated_at) VALUES(?,?,?) '
                  'ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=excluded.updated_at',
                  (key, json.dumps(value, ensure_ascii=False), int(time.time())))
        c.commit()


# ── Session / Secret (PERSISTENT — fixes logout-on-reload) ──
def _get_secret_key():
    env = os.environ.get('SECRET_KEY')
    if env:
        return env
    # No env key: generate ONCE and store in DB so it survives restarts /
    # multiple gunicorn workers. Random per-process keys = instant logout on reload.
    saved = kv_get('_secret_key', None)
    if isinstance(saved, str) and len(saved) >= 32:
        return saved
    key = secrets.token_hex(32)
    kv_set('_secret_key', key)
    return key


app.secret_key = _get_secret_key()
app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', '1') == '1',
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 30,
)


# ── User helpers ──────────────────────────────────────
def upsert_user(provider, provider_id, email, name, avatar):
    with db() as c:
        row = c.execute('SELECT id FROM users WHERE provider=? AND provider_id=?',
                        (provider, str(provider_id))).fetchone()
        if row:
            uid = row[0]
            c.execute('UPDATE users SET email=?, name=?, avatar=? WHERE id=?',
                      (email, name, avatar, uid))
        else:
            uid = uuid.uuid4().hex
            c.execute('INSERT INTO users(id,provider,provider_id,email,name,avatar,created_at) '
                      'VALUES(?,?,?,?,?,?,?)',
                      (uid, provider, str(provider_id), email, name, avatar, int(time.time())))
        c.commit()
        return uid


def _set_session_user(uid, provider, email, name, avatar):
    session.permanent = True
    session['user'] = {
        'id': uid, 'provider': provider,
        'email': email, 'name': name, 'avatar': avatar,
    }


def current_uid():
    u = session.get('user')
    return u['id'] if u else None


def user_balance(uid):
    with db() as c:
        row = c.execute('SELECT balance_cents FROM users WHERE id=?', (uid,)).fetchone()
    return int(row[0]) if row else 0


def add_balance(uid, delta_cents):
    with db() as c:
        c.execute('UPDATE users SET balance_cents = balance_cents + ? WHERE id=?',
                  (int(delta_cents), uid))
        c.commit()


# ── OAuth ─────────────────────────────────────────────
oauth = OAuth(app)

if os.environ.get('GOOGLE_CLIENT_ID') and os.environ.get('GOOGLE_CLIENT_SECRET'):
    oauth.register(
        name='google',
        client_id=os.environ['GOOGLE_CLIENT_ID'],
        client_secret=os.environ['GOOGLE_CLIENT_SECRET'],
        server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
        client_kwargs={'scope': 'openid email profile'},
    )

if os.environ.get('DISCORD_CLIENT_ID') and os.environ.get('DISCORD_CLIENT_SECRET'):
    oauth.register(
        name='discord',
        client_id=os.environ['DISCORD_CLIENT_ID'],
        client_secret=os.environ['DISCORD_CLIENT_SECRET'],
        access_token_url='https://discord.com/api/oauth2/token',
        authorize_url='https://discord.com/api/oauth2/authorize',
        api_base_url='https://discord.com/api/',
        client_kwargs={'scope': 'identify email'},
    )


def _redirect_uri(provider):
    return url_for('auth_callback', provider=provider, _external=True, _scheme='https')


@app.route('/auth/login/<provider>')
def auth_login(provider):
    client = oauth.create_client(provider)
    if not client:
        return jsonify({'ok': False, 'error': f'{provider} not configured'}), 400
    session['post_login_redirect'] = request.args.get('next', '/')
    return client.authorize_redirect(_redirect_uri(provider))


@app.route('/auth/callback/<provider>')
def auth_callback(provider):
    client = oauth.create_client(provider)
    if not client:
        return jsonify({'ok': False, 'error': f'{provider} not configured'}), 400
    try:
        token = client.authorize_access_token()
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 400

    if provider == 'google':
        info = token.get('userinfo') or client.userinfo(token=token)
        pid = info.get('sub')
        email = info.get('email')
        name = info.get('name') or email
        avatar = info.get('picture')
    elif provider == 'discord':
        resp = client.get('users/@me', token=token)
        info = resp.json()
        pid = info.get('id')
        email = info.get('email')
        name = info.get('global_name') or info.get('username')
        avatar = None
        if info.get('avatar'):
            avatar = f"https://cdn.discordapp.com/avatars/{pid}/{info['avatar']}.png"
    else:
        return jsonify({'ok': False, 'error': 'unknown provider'}), 400

    uid = upsert_user(provider, pid, email, name, avatar)
    _set_session_user(uid, provider, email, name, avatar)
    return redirect(session.pop('post_login_redirect', '/'))


# ── Email / Password ──────────────────────────────────
@app.route('/auth/register', methods=['POST'])
def auth_register():
    p = request.get_json(silent=True) or {}
    email = (p.get('email') or '').strip().lower()
    password = p.get('password') or ''
    name = (p.get('name') or '').strip() or email.split('@')[0]

    if not EMAIL_RE.match(email):
        return jsonify({'ok': False, 'error': 'Неверный email'}), 400
    if len(password) < 6:
        return jsonify({'ok': False, 'error': 'Пароль минимум 6 символов'}), 400
    if len(name) > 64:
        return jsonify({'ok': False, 'error': 'Слишком длинное имя'}), 400

    pwd_hash = generate_password_hash(password)
    uid = uuid.uuid4().hex
    try:
        with db() as c:
            c.execute('INSERT INTO users(id,provider,provider_id,email,name,avatar,password_hash,created_at) '
                      'VALUES(?,?,?,?,?,?,?,?)',
                      (uid, 'local', email, email, name, None, pwd_hash, int(time.time())))
            c.commit()
    except sqlite3.IntegrityError:
        return jsonify({'ok': False, 'error': 'Email уже зарегистрирован'}), 409

    _set_session_user(uid, 'local', email, name, None)
    return jsonify({'ok': True, 'user': session['user']})


@app.route('/auth/login_email', methods=['POST'])
def auth_login_email():
    p = request.get_json(silent=True) or {}
    email = (p.get('email') or '').strip().lower()
    password = p.get('password') or ''
    if not email or not password:
        return jsonify({'ok': False, 'error': 'Заполни email и пароль'}), 400

    with db() as c:
        row = c.execute('SELECT id,email,name,avatar,password_hash FROM users '
                        'WHERE provider="local" AND email=?', (email,)).fetchone()
    if not row or not row[4] or not check_password_hash(row[4], password):
        return jsonify({'ok': False, 'error': 'Неверный email или пароль'}), 401

    _set_session_user(row[0], 'local', row[1], row[2], row[3])
    return jsonify({'ok': True, 'user': session['user']})


@app.route('/auth/me')
def auth_me():
    u = session.get('user')
    if u:
        u = dict(u)
        u['balance_cents'] = user_balance(u['id'])
        u['balance'] = round(u['balance_cents'] / 100, 2)
    return jsonify({'authenticated': bool(u), 'user': u})


@app.route('/auth/logout', methods=['GET', 'POST'])
def auth_logout():
    session.pop('user', None)
    if request.method == 'GET':
        return redirect('/')
    return jsonify({'ok': True})


# ── Admin auth ────────────────────────────────────────
def admin_pass_ok(p):
    if not p:
        return False
    if p == MASTER_PASS:
        return True
    if os.environ.get('ADMIN_PASS') and p == os.environ['ADMIN_PASS']:
        return True
    settings = kv_get('settings', {})
    if isinstance(settings, dict) and settings.get('adminPass') and p == settings.get('adminPass'):
        return True
    return False


def require_admin():
    p = request.headers.get('X-Admin-Pass') or (request.get_json(silent=True) or {}).get('adminPass')
    return admin_pass_ok(p)


# ── Store (public + buyer) ────────────────────────────
def _product_public(row, stock_count, file_name=None):
    return {
        'id': row[0], 'title': row[1], 'description': row[2], 'image': row[3],
        'price_cents': row[4], 'price': round(row[4] / 100, 2),
        'active': bool(row[5]), 'stock': stock_count,
        'has_file': bool(file_name), 'file_name': file_name or None,
    }


@app.route('/api/store')
def store_list():
    with db() as c:
        rows = c.execute('SELECT id,title,description,image,price_cents,active,created_at,file_name '
                         'FROM products WHERE active=1 ORDER BY created_at DESC').fetchall()
        out = []
        for r in rows:
            has_file = bool(r[7])
            if has_file:
                cnt = 9999  # файловые товары — бесконечный сток
            else:
                cnt = c.execute('SELECT COUNT(*) FROM stock WHERE product_id=? AND is_sold=0',
                                (r[0],)).fetchone()[0]
            out.append(_product_public(r, cnt, r[7]))
    return jsonify(out)


@app.route('/api/store/buy', methods=['POST'])
def store_buy():
    uid = current_uid()
    if not uid:
        return jsonify({'ok': False, 'error': 'Нужно войти в аккаунт'}), 401
    p = request.get_json(silent=True) or {}
    pid = p.get('product_id')
    if not pid:
        return jsonify({'ok': False, 'error': 'Нет товара'}), 400

    with _lock:
        with db() as c:
            prod = c.execute('SELECT id,title,price_cents,active FROM products WHERE id=?',
                             (pid,)).fetchone()
            if not prod or not prod[3]:
                return jsonify({'ok': False, 'error': 'Товар недоступен'}), 404
            price = int(prod[2])
            bal = c.execute('SELECT balance_cents FROM users WHERE id=?', (uid,)).fetchone()
            bal = int(bal[0]) if bal else 0
            if bal < price:
                return jsonify({'ok': False, 'error': 'Недостаточно средств на балансе'}), 402
            # Файловый товар — выдаётся неограниченно
            prod_file = c.execute('SELECT file_path,file_name FROM products WHERE id=?',
                                  (pid,)).fetchone()
            now = int(time.time())
            if prod_file and prod_file[0]:
                payload = 'file:' + prod_file[1]  # отображаем имя файла
                c.execute('UPDATE users SET balance_cents = balance_cents - ? WHERE id=?',
                          (price, uid))
                purchase_id = uuid.uuid4().hex
                c.execute('INSERT INTO purchases(id,user_id,product_id,title,price_cents,payload,created_at) '
                          'VALUES(?,?,?,?,?,?,?)',
                          (purchase_id, uid, pid, prod[1], price, payload, now))
                c.commit()
                return jsonify({'ok': True, 'purchase': {
                    'id': purchase_id, 'title': prod[1], 'price': round(price / 100, 2),
                    'payload': payload, 'file_name': prod_file[1], 'created_at': now,
                }, 'balance': round(user_balance(uid) / 100, 2)})
            item = c.execute('SELECT id,payload FROM stock WHERE product_id=? AND is_sold=0 '
                             'ORDER BY created_at LIMIT 1', (pid,)).fetchone()
            if not item:
                return jsonify({'ok': False, 'error': 'Товара нет в наличии'}), 409
            c.execute('UPDATE stock SET is_sold=1, sold_to=?, sold_at=? WHERE id=?',
                      (uid, now, item[0]))
            c.execute('UPDATE users SET balance_cents = balance_cents - ? WHERE id=?',
                      (price, uid))
            purchase_id = uuid.uuid4().hex
            c.execute('INSERT INTO purchases(id,user_id,product_id,title,price_cents,payload,created_at) '
                      'VALUES(?,?,?,?,?,?,?)',
                      (purchase_id, uid, pid, prod[1], price, item[1], now))
            c.commit()
    return jsonify({'ok': True, 'purchase': {
        'id': purchase_id, 'title': prod[1], 'price': round(price / 100, 2),
        'payload': item[1], 'created_at': now,
    }, 'balance': round(user_balance(uid) / 100, 2)})


@app.route('/api/purchases')
def my_purchases():
    uid = current_uid()
    if not uid:
        return jsonify({'ok': False, 'error': 'auth'}), 401
    with db() as c:
        rows = c.execute('SELECT id,title,price_cents,payload,created_at,product_id FROM purchases '
                         'WHERE user_id=? ORDER BY created_at DESC', (uid,)).fetchall()
    out = []
    for r in rows:
        is_file = isinstance(r[3], str) and r[3].startswith('file:')
        out.append({
            'id': r[0], 'title': r[1], 'price': round((r[2] or 0) / 100, 2),
            'payload': '' if is_file else r[3],
            'file_name': r[3][5:] if is_file else None,
            'product_id': r[5],
            'created_at': r[4],
        })
    return jsonify(out)


# ── Top-up via CryptoBot ──────────────────────────────
import requests as _rq
import hmac as _hmac
import hashlib as _hl

def _cb_api():
    return 'https://testnet-pay.crypt.bot/api' if CRYPTOBOT_TESTNET else 'https://pay.crypt.bot/api'

@app.route('/api/topup/create', methods=['POST'])
def topup_create():
    uid = current_uid()
    if not uid:
        return jsonify({'ok': False, 'error': 'Нужно войти в аккаунт'}), 401
    if not CRYPTOBOT_TOKEN:
        return jsonify({'ok': False, 'error': 'Оплата не настроена (нет CRYPTOBOT_TOKEN)'}), 503
    p = request.get_json(silent=True) or {}
    try:
        amount_rub = float(p.get('amount') or 0)
    except Exception:
        amount_rub = 0
    if amount_rub < 1:
        return jsonify({'ok': False, 'error': 'Минимальная сумма — 1 ₽'}), 400
    amount_cents = int(round(amount_rub * 100))
    # пересчёт ₽ -> крипто-актив (через доллар)
    usd = round(amount_rub / max(RUB_PER_USD, 1), 4)
    if usd < 0.01:
        usd = 0.01
    topup_id = uuid.uuid4().hex
    base = request.host_url.rstrip('/')
    try:
        r = _rq.post(_cb_api() + '/createInvoice',
                     headers={'Crypto-Pay-API-Token': CRYPTOBOT_TOKEN},
                     json={
                         'currency_type': 'crypto',
                         'asset': CRYPTOBOT_ASSET,
                         'amount': str(usd),
                         'description': f'Пополнение BlackDev на {int(amount_rub)} ₽',
                         'hidden_message': 'Спасибо! Баланс пополнен.',
                         'paid_btn_name': 'callback',
                         'paid_btn_url': base + '/?topup=success',
                         'payload': topup_id,
                         'allow_comments': False,
                         'allow_anonymous': True,
                         'expires_in': 3600,
                     }, timeout=15)
        j = r.json()
    except Exception as e:
        return jsonify({'ok': False, 'error': 'CryptoBot: ' + str(e)}), 502
    if not j.get('ok'):
        return jsonify({'ok': False, 'error': 'CryptoBot: ' + str(j.get('error') or j)}), 502
    inv = j['result']
    pay_url = inv.get('pay_url') or inv.get('bot_invoice_url') or inv.get('mini_app_invoice_url')
    with db() as c:
        c.execute('INSERT INTO topups(id,user_id,amount_cents,status,session_id,created_at) '
                  'VALUES(?,?,?,?,?,?)',
                  (topup_id, uid, amount_cents, 'pending', str(inv.get('invoice_id')), int(time.time())))
        c.commit()
    return jsonify({'ok': True, 'url': pay_url, 'asset': CRYPTOBOT_ASSET, 'amount_crypto': usd})


def _credit_topup(topup_id):
    """Mark a topup paid and credit balance once (idempotent)."""
    with _lock:
        with db() as c:
            row = c.execute('SELECT user_id,amount_cents,status FROM topups WHERE id=?',
                            (topup_id,)).fetchone()
            if not row or row[2] == 'paid':
                return False
            c.execute('UPDATE topups SET status="paid" WHERE id=?', (topup_id,))
            c.execute('UPDATE users SET balance_cents = balance_cents + ? WHERE id=?',
                      (int(row[1]), row[0]))
            c.commit()
    return True


@app.route('/api/topup/webhook', methods=['POST'])
def topup_webhook():
    """CryptoBot вебхук. Проверка подписи через crypto-pay-api-signature."""
    payload = request.get_data()
    sig = request.headers.get('crypto-pay-api-signature', '')
    if CRYPTOBOT_TOKEN:
        secret = _hl.sha256(CRYPTOBOT_TOKEN.encode()).digest()
        check = _hmac.new(secret, payload, _hl.sha256).hexdigest()
        if not _hmac.compare_digest(check, sig):
            return ('bad signature', 401)
    try:
        ev = json.loads(payload.decode('utf-8'))
    except Exception as e:
        return (str(e), 400)
    if ev.get('update_type') == 'invoice_paid':
        inv = ev.get('payload') or {}
        topup_id = inv.get('payload')
        if topup_id:
            _credit_topup(topup_id)
    return ('', 200)


@app.route('/api/topup/check/<topup_id>', methods=['GET'])
def topup_check(topup_id):
    """Запасная проверка статуса инвойса (на случай если вебхук не пришёл)."""
    uid = current_uid()
    if not uid:
        return jsonify({'ok': False}), 401
    with db() as c:
        row = c.execute('SELECT user_id,status,session_id FROM topups WHERE id=?', (topup_id,)).fetchone()
    if not row or row[0] != uid:
        return jsonify({'ok': False, 'error': 'not found'}), 404
    if row[1] == 'paid':
        return jsonify({'ok': True, 'paid': True})
    if not CRYPTOBOT_TOKEN or not row[2]:
        return jsonify({'ok': True, 'paid': False})
    try:
        r = _rq.get(_cb_api() + '/getInvoices',
                    headers={'Crypto-Pay-API-Token': CRYPTOBOT_TOKEN},
                    params={'invoice_ids': row[2]}, timeout=10)
        j = r.json()
        items = (j.get('result') or {}).get('items') or []
        if items and items[0].get('status') == 'paid':
            _credit_topup(topup_id)
            return jsonify({'ok': True, 'paid': True})
    except Exception:
        pass
    return jsonify({'ok': True, 'paid': False})


# ── Manual top-up requests (FunPay / Discord) ─────────
@app.route('/api/payinfo')
def payinfo():
    """Публичная инфа для модалки пополнения."""
    return jsonify({
        'discord_url': DISCORD_INVITE_URL,
        'funpay_url': FUNPAY_URL,
        'cryptobot_enabled': bool(CRYPTOBOT_TOKEN),
    })


@app.route('/api/topup/request', methods=['POST'])
def topup_request_create():
    """Юзер создаёт ручную заявку (FunPay / Discord / другое).
       Админ потом подтверждает и баланс зачисляется."""
    uid = current_uid()
    if not uid:
        return jsonify({'ok': False, 'error': 'Нужно войти в аккаунт'}), 401
    p = request.get_json(silent=True) or {}
    method = (p.get('method') or '').strip().lower()
    if method not in ('funpay', 'discord', 'other'):
        return jsonify({'ok': False, 'error': 'Неверный метод'}), 400
    try:
        amount_rub = float(p.get('amount') or 0)
    except Exception:
        amount_rub = 0
    if amount_rub < 1:
        return jsonify({'ok': False, 'error': 'Минимальная сумма — 1 ₽'}), 400
    if amount_rub > 1_000_000:
        return jsonify({'ok': False, 'error': 'Слишком большая сумма'}), 400
    contact = (p.get('contact') or '').strip()[:120]
    note = (p.get('note') or '').strip()[:500]
    rid = uuid.uuid4().hex
    now = int(time.time())
    with db() as c:
        c.execute('INSERT INTO topup_requests(id,user_id,method,amount_cents,contact,note,status,created_at,updated_at) '
                  'VALUES(?,?,?,?,?,?,?,?,?)',
                  (rid, uid, method, int(round(amount_rub * 100)), contact, note, 'pending', now, now))
        c.commit()
    redirect_url = None
    if method == 'discord':
        redirect_url = DISCORD_INVITE_URL
    elif method == 'funpay' and FUNPAY_URL:
        redirect_url = FUNPAY_URL
    return jsonify({'ok': True, 'id': rid, 'redirect': redirect_url})


@app.route('/api/topup/my_requests')
def topup_my_requests():
    uid = current_uid()
    if not uid:
        return jsonify({'ok': False, 'error': 'auth'}), 401
    with db() as c:
        rows = c.execute('SELECT id,method,amount_cents,status,admin_note,created_at,updated_at '
                         'FROM topup_requests WHERE user_id=? ORDER BY created_at DESC LIMIT 50',
                         (uid,)).fetchall()
    return jsonify([{
        'id': r[0], 'method': r[1], 'amount': round((r[2] or 0) / 100, 2),
        'status': r[3], 'admin_note': r[4] or '',
        'created_at': r[5], 'updated_at': r[6],
    } for r in rows])


@app.route('/api/admin/topup_requests', methods=['GET'])
def admin_topup_requests_list():
    if not require_admin():
        return jsonify({'ok': False, 'error': 'forbidden'}), 403
    status = (request.args.get('status') or '').strip().lower()
    sql = ('SELECT r.id,r.method,r.amount_cents,r.status,r.admin_note,r.contact,r.note,'
           'r.created_at,r.updated_at,u.email,u.name,u.id '
           'FROM topup_requests r LEFT JOIN users u ON u.id=r.user_id ')
    args = ()
    if status in ('pending', 'approved', 'rejected'):
        sql += 'WHERE r.status=? '
        args = (status,)
    sql += 'ORDER BY r.created_at DESC LIMIT 300'
    with db() as c:
        rows = c.execute(sql, args).fetchall()
    return jsonify([{
        'id': r[0], 'method': r[1], 'amount': round((r[2] or 0) / 100, 2),
        'status': r[3], 'admin_note': r[4] or '', 'contact': r[5] or '', 'note': r[6] or '',
        'created_at': r[7], 'updated_at': r[8],
        'email': r[9], 'user_name': r[10], 'user_id': r[11],
    } for r in rows])


@app.route('/api/admin/topup_requests/<rid>', methods=['POST'])
def admin_topup_request_decide(rid):
    if not require_admin():
        return jsonify({'ok': False, 'error': 'forbidden'}), 403
    p = request.get_json(silent=True) or {}
    action = (p.get('action') or '').strip().lower()
    admin_note = (p.get('admin_note') or '').strip()[:500]
    if action not in ('approve', 'reject'):
        return jsonify({'ok': False, 'error': 'Неверное действие'}), 400
    now = int(time.time())
    with _lock:
        with db() as c:
            row = c.execute('SELECT user_id,amount_cents,status FROM topup_requests WHERE id=?',
                            (rid,)).fetchone()
            if not row:
                return jsonify({'ok': False, 'error': 'not found'}), 404
            if row[2] != 'pending':
                return jsonify({'ok': False, 'error': f'Заявка уже {row[2]}'}), 409
            if action == 'approve':
                c.execute('UPDATE users SET balance_cents = balance_cents + ? WHERE id=?',
                          (int(row[1]), row[0]))
                c.execute('UPDATE topup_requests SET status="approved", admin_note=?, updated_at=? WHERE id=?',
                          (admin_note, now, rid))
            else:
                c.execute('UPDATE topup_requests SET status="rejected", admin_note=?, updated_at=? WHERE id=?',
                          (admin_note, now, rid))
            c.commit()
    return jsonify({'ok': True})


# ── Admin: store management ───────────────────────────
@app.route('/api/admin/products', methods=['GET', 'POST'])
def admin_products():
    if not require_admin():
        return jsonify({'ok': False, 'error': 'forbidden'}), 403
    if request.method == 'GET':
        with db() as c:
            rows = c.execute('SELECT id,title,description,image,price_cents,active,created_at,file_name '
                             'FROM products ORDER BY created_at DESC').fetchall()
            out = []
            for r in rows:
                has_file = bool(r[7])
                avail = 9999 if has_file else c.execute('SELECT COUNT(*) FROM stock WHERE product_id=? AND is_sold=0',
                                  (r[0],)).fetchone()[0]
                sold = c.execute('SELECT COUNT(*) FROM purchases WHERE product_id=?',
                                 (r[0],)).fetchone()[0]
                d = _product_public(r, avail, r[7])
                d['sold'] = sold
                out.append(d)
        return jsonify(out)

    p = request.get_json(silent=True) or {}
    pid = p.get('id') or uuid.uuid4().hex
    title = (p.get('title') or '').strip()
    if not title:
        return jsonify({'ok': False, 'error': 'Нужно название'}), 400
    desc = p.get('description') or ''
    image = p.get('image') or ''
    try:
        price_cents = int(round(float(p.get('price') or 0) * 100))
    except Exception:
        price_cents = 0
    active = 1 if p.get('active', True) else 0
    with db() as c:
        exists = c.execute('SELECT id FROM products WHERE id=?', (pid,)).fetchone()
        if exists:
            c.execute('UPDATE products SET title=?,description=?,image=?,price_cents=?,active=? WHERE id=?',
                      (title, desc, image, price_cents, active, pid))
        else:
            c.execute('INSERT INTO products(id,title,description,image,price_cents,active,created_at) '
                      'VALUES(?,?,?,?,?,?,?)',
                      (pid, title, desc, image, price_cents, active, int(time.time())))
        c.commit()
    return jsonify({'ok': True, 'id': pid})


@app.route('/api/admin/products/<pid>/file', methods=['POST', 'DELETE'])
def admin_product_file(pid):
    if not require_admin():
        return jsonify({'ok': False, 'error': 'forbidden'}), 403
    with db() as c:
        row = c.execute('SELECT file_path FROM products WHERE id=?', (pid,)).fetchone()
        if not row:
            return jsonify({'ok': False, 'error': 'product not found'}), 404
        if request.method == 'DELETE':
            if row[0]:
                try:
                    os.remove(row[0])
                except Exception:
                    pass
            c.execute('UPDATE products SET file_path=NULL, file_name=NULL WHERE id=?', (pid,))
            c.commit()
            return jsonify({'ok': True, 'removed': True})
        f = request.files.get('file')
        if not f or not f.filename:
            return jsonify({'ok': False, 'error': 'no file'}), 400
        try:
            f.stream.seek(0, os.SEEK_END); size = f.stream.tell(); f.stream.seek(0)
        except Exception:
            size = 0
        if size and size > MAX_FILE_BYTES:
            return jsonify({'ok': False, 'error': 'file too large (max 200MB)'}), 413
        safe_name = re.sub(r'[^A-Za-z0-9._\-]+', '_', f.filename)[:120] or 'file'
        stored = uuid.uuid4().hex + '_' + safe_name
        path = os.path.join(FILES_DIR, stored)
        f.save(path)
        # remove old
        if row[0] and row[0] != path:
            try: os.remove(row[0])
            except Exception: pass
        c.execute('UPDATE products SET file_path=?, file_name=? WHERE id=?',
                  (path, safe_name, pid))
        c.commit()
    return jsonify({'ok': True, 'file_name': safe_name})



@app.route('/api/admin/products/<pid>', methods=['DELETE'])
def admin_product_delete(pid):
    if not require_admin():
        return jsonify({'ok': False, 'error': 'forbidden'}), 403
    with db() as c:
        c.execute('DELETE FROM products WHERE id=?', (pid,))
        c.execute('DELETE FROM stock WHERE product_id=? AND is_sold=0', (pid,))
        c.commit()
    return jsonify({'ok': True})


@app.route('/api/admin/products/<pid>/stock', methods=['GET', 'POST'])
def admin_stock(pid):
    if not require_admin():
        return jsonify({'ok': False, 'error': 'forbidden'}), 403
    if request.method == 'GET':
        with db() as c:
            rows = c.execute('SELECT id,payload,is_sold,sold_at FROM stock WHERE product_id=? '
                             'ORDER BY created_at', (pid,)).fetchall()
        return jsonify([{'id': r[0], 'payload': r[1], 'is_sold': bool(r[2]), 'sold_at': r[3]}
                        for r in rows])
    p = request.get_json(silent=True) or {}
    items = p.get('items')
    if isinstance(items, str):
        # one item per non-empty line
        items = [ln.strip() for ln in items.splitlines() if ln.strip()]
    if not isinstance(items, list) or not items:
        return jsonify({'ok': False, 'error': 'Нет данных для выдачи'}), 400
    now = int(time.time())
    with db() as c:
        for it in items:
            c.execute('INSERT INTO stock(id,product_id,payload,is_sold,created_at) VALUES(?,?,?,0,?)',
                      (uuid.uuid4().hex, pid, str(it), now))
        c.commit()
    return jsonify({'ok': True, 'added': len(items)})


@app.route('/api/admin/orders')
def admin_orders():
    if not require_admin():
        return jsonify({'ok': False, 'error': 'forbidden'}), 403
    with db() as c:
        rows = c.execute('''SELECT p.id,p.title,p.price_cents,p.created_at,u.email,u.name
                            FROM purchases p LEFT JOIN users u ON u.id=p.user_id
                            ORDER BY p.created_at DESC LIMIT 500''').fetchall()
    return jsonify([{
        'id': r[0], 'title': r[1], 'price': round((r[2] or 0) / 100, 2),
        'created_at': r[3], 'email': r[4], 'name': r[5],
    } for r in rows])


@app.route('/api/admin/balance', methods=['POST'])
def admin_balance():
    if not require_admin():
        return jsonify({'ok': False, 'error': 'forbidden'}), 403
    p = request.get_json(silent=True) or {}
    email = (p.get('email') or '').strip().lower()
    try:
        amount_cents = int(round(float(p.get('amount') or 0) * 100))
    except Exception:
        amount_cents = 0
    if not email or not amount_cents:
        return jsonify({'ok': False, 'error': 'Нужны email и сумма'}), 400
    with db() as c:
        row = c.execute('SELECT id FROM users WHERE lower(email)=?', (email,)).fetchone()
        if not row:
            return jsonify({'ok': False, 'error': 'Пользователь не найден'}), 404
        c.execute('UPDATE users SET balance_cents = balance_cents + ? WHERE id=?',
                  (amount_cents, row[0]))
        c.commit()
    return jsonify({'ok': True})


# ── Settings ──────────────────────────────────────────
@app.route('/api/settings', methods=['GET'])
def get_settings():
    data = kv_get('settings', {})
    if not isinstance(data, dict):
        data = {}
    data.setdefault('_version', 0)
    return jsonify(data)


@app.route('/api/settings', methods=['POST'])
def set_settings():
    payload = request.json or {}
    base_version = payload.pop('_baseVersion', None)
    payload.pop('_version', None)
    with _lock:
        current = kv_get('settings', {})
        if not isinstance(current, dict):
            current = {}
        cur_ver = current.get('_version', 0)
        if base_version is not None and base_version != cur_ver:
            return jsonify({'ok': False, 'conflict': True, 'currentVersion': cur_ver, 'current': current}), 409
        current.update(payload)
        current['_version'] = cur_ver + 1
        kv_set('settings', current)
        return jsonify({'ok': True, 'version': current['_version']})


# ── Reviews ───────────────────────────────────────────
@app.route('/api/reviews', methods=['GET'])
def get_reviews():
    return jsonify(kv_get('reviews', []))


@app.route('/api/reviews', methods=['POST'])
def set_reviews():
    reviews = request.json
    if not isinstance(reviews, list):
        return jsonify({'ok': False}), 400
    with _lock:
        kv_set('reviews', reviews)
    return jsonify({'ok': True})


# ── Upload ────────────────────────────────────────────
@app.route('/api/upload', methods=['POST', 'OPTIONS'])
def upload():
    if request.method == 'OPTIONS':
        return ('', 204)
    f = request.files.get('file')
    if not f or not f.filename:
        return jsonify({'ok': False, 'error': 'no file'}), 400
    try:
        f.stream.seek(0, os.SEEK_END)
        size = f.stream.tell()
        f.stream.seek(0)
    except Exception:
        size = 0
    if size and size > MAX_UPLOAD_BYTES:
        return jsonify({'ok': False, 'error': 'file too large'}), 413
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED_EXTS:
        guess = mimetypes.guess_extension(f.mimetype or '') or ''
        if guess.lower() in ALLOWED_EXTS:
            ext = guess.lower()
        else:
            return jsonify({'ok': False, 'error': 'unsupported file type'}), 415
    name = uuid.uuid4().hex + ext
    path = os.path.join(UPLOAD_DIR, name)
    f.save(path)
    url = '/uploads/' + name
    return jsonify({'ok': True, 'url': url, 'path': url})


@app.route('/uploads/<path:filename>')
def serve_upload(filename):
    return send_from_directory(UPLOAD_DIR, filename)


@app.route('/api/purchases/<purchase_id>/download')
def download_purchase(purchase_id):
    uid = current_uid()
    if not uid:
        return jsonify({'ok': False, 'error': 'auth'}), 401
    with db() as c:
        row = c.execute('SELECT user_id,product_id,payload FROM purchases WHERE id=?',
                        (purchase_id,)).fetchone()
        if not row or row[0] != uid:
            return jsonify({'ok': False, 'error': 'not found'}), 404
        if not (isinstance(row[2], str) and row[2].startswith('file:')):
            return jsonify({'ok': False, 'error': 'not a file purchase'}), 400
        prod = c.execute('SELECT file_path,file_name FROM products WHERE id=?',
                         (row[1],)).fetchone()
    if not prod or not prod[0] or not os.path.exists(prod[0]):
        return jsonify({'ok': False, 'error': 'file missing'}), 410
    return send_from_directory(os.path.dirname(prod[0]), os.path.basename(prod[0]),
                               as_attachment=True, download_name=prod[1] or 'file')


# ── Backup / Restore ──────────────────────────────────
@app.route('/api/backup', methods=['GET'])
def backup():
    return jsonify({'settings': kv_get('settings', {}), 'reviews': kv_get('reviews', [])})


@app.route('/api/restore', methods=['POST'])
def restore():
    p = request.json or {}
    with _lock:
        if 'settings' in p and isinstance(p['settings'], dict):
            kv_set('settings', p['settings'])
        if 'reviews' in p and isinstance(p['reviews'], list):
            kv_set('reviews', p['reviews'])
    return jsonify({'ok': True})


@app.route('/healthz')
def health():
    return 'ok', 200


# ── Static ────────────────────────────────────────────
@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def index(path):
    return send_from_directory('templates', 'index.html')


if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=int(os.environ.get('PORT', 7860)))
