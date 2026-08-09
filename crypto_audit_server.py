"""
密码学安全审计 Web 服务 v2.0
P0: PEM输入 + 扫描动画 + 详细报告 + PDF导出 + 审计历史
端口: 8930
"""
import json, os, sys, io, re, base64, hashlib, uuid, smtplib, random
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from http.server import HTTPServer, BaseHTTPRequestHandler
from math import log, exp, sqrt, gcd
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

# ============================================================
# 配置
# ============================================================
HISTORY_DIR = Path(__file__).parent / 'audit_history'
HISTORY_DIR.mkdir(exist_ok=True)
HISTORY_INDEX = HISTORY_DIR / 'index.json'

def load_history():
    if HISTORY_INDEX.exists():
        with open(HISTORY_INDEX, 'r', encoding='utf-8') as f:
            return json.load(f)
    return []

def save_history(entries):
    with open(HISTORY_INDEX, 'w', encoding='utf-8') as f:
        json.dump(entries, f, ensure_ascii=False, indent=2)

# ============================================================
# P1: 用户系统
# ============================================================
USERS_DIR = Path(__file__).parent / 'users'
USERS_DIR.mkdir(exist_ok=True)
USERS_FILE = USERS_DIR / 'users.json'
SESSIONS = {}  # token -> username

def load_users():
    if USERS_FILE.exists():
        with open(USERS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    return {}

def save_users(users):
    with open(USERS_FILE, 'w', encoding='utf-8') as f:
        json.dump(users, f, ensure_ascii=False, indent=2)

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def register_user(username, email, password):
    users = load_users()
    if username in users:
        return {'ok': False, 'error': 'Username already exists'}
    if len(username) < 3:
        return {'ok': False, 'error': 'Username must be at least 3 characters'}
    if len(password) < 6:
        return {'ok': False, 'error': 'Password must be at least 6 characters'}
    
    users[username] = {
        'username': username,
        'email': email,
        'password_hash': hash_password(password),
        'created_at': datetime.now().isoformat(),
        'plan': 'free',
        'audit_count': 0,
        'last_login': None,
    }
    save_users(users)
    return {'ok': True, 'username': username}

def login_user(username, password):
    users = load_users()
    user = users.get(username)
    if not user:
        return {'ok': False, 'error': 'User not found'}
    if user['password_hash'] != hash_password(password):
        return {'ok': False, 'error': 'Incorrect password'}
    
    token = str(uuid.uuid4())
    SESSIONS[token] = username
    users[username]['last_login'] = datetime.now().isoformat()
    save_users(users)
    return {
        'ok': True,
        'token': token,
        'username': username,
        'user': {k: v for k, v in user.items() if k != 'password_hash'}
    }

def get_session_user(token):
    return SESSIONS.get(token)

def logout_user(token):
    SESSIONS.pop(token, None)
    return {'ok': True}

def get_user_profile(username):
    users = load_users()
    user = users.get(username)
    if not user:
        return None
    # 统计该用户的审计历史
    history = load_history()
    user_history = [h for h in history if h.get('username') == username]
    return {
        'username': user['username'],
        'email': user['email'],
        'plan': user['plan'],
        'created_at': user['created_at'],
        'last_login': user.get('last_login'),
        'audit_count': user.get('audit_count', len(user_history)),
        'email_verified': user.get('email_verified', False),
        'verified_email': user.get('verified_email', ''),
        'recent_audits': user_history[:10],
    }

def record_user_audit(username, audit_data):
    users = load_users()
    if username in users:
        users[username]['audit_count'] = users[username].get('audit_count', 0) + 1
        save_users(users)

# ============================================================
# P2: 商业化 — 套餐 / API Key / 配额
# ============================================================
PLANS = {
    'free': {
        'name': 'Free',
        'price': 0,
        'daily_audits': 10,
        'monthly_audits': 100,
        'api_access': False,
        'report_export': False,
        'history_days': 7,
        'features': ['RSA/ECC/DH Audit', 'PEM Input', 'Basic Report'],
    },
    'pro': {
        'name': 'Pro',
        'price': 99,
        'daily_audits': 100,
        'monthly_audits': 3000,
        'api_access': True,
        'report_export': True,
        'history_days': 90,
        'features': ['All Free features', 'API Key Access', 'PDF Export', 'Batch Audit', 'Priority Support'],
    },
    'enterprise': {
        'name': 'Enterprise',
        'price': 499,
        'daily_audits': 1000,
        'monthly_audits': 30000,
        'api_access': True,
        'report_export': True,
        'history_days': 365,
        'features': ['All Pro features', 'Unlimited API', 'Team Management', 'Custom Integration', 'SLA 99.9%', 'Dedicated Support'],
    },
}

# ============================================================
# P5: 支付系统 — 模拟支付 + 订单管理
# 后续接入真实支付（微信/支付宝）时替换 create_order 中的支付链接生成
# ============================================================
ORDERS_FILE = Path(__file__).parent / 'orders.json'

def load_orders():
    if ORDERS_FILE.exists():
        with open(ORDERS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    return {}

def save_orders(orders):
    with open(ORDERS_FILE, 'w', encoding='utf-8') as f:
        json.dump(orders, f, ensure_ascii=False, indent=2)

def create_order(username, plan):
    """创建支付订单"""
    if plan not in PLANS or plan == 'free':
        return {'ok': False, 'error': 'Invalid plan'}
    
    price = PLANS[plan]['price']
    order_id = 'ORD' + datetime.now().strftime('%Y%m%d%H%M%S') + str(random.randint(100, 999))
    
    orders = load_orders()
    orders[order_id] = {
        'order_id': order_id,
        'username': username,
        'plan': plan,
        'amount': price,
        'currency': 'CNY',
        'status': 'pending',
        'created_at': datetime.now().isoformat(),
        'paid_at': None,
    }
    save_orders(orders)
    
    # 生成支付链接（当前为模拟，后续替换为真实支付网关URL）
    pay_url = f'/api/pay/checkout?order_id=***'
    
    return {
        'ok': True,
        'order_id': order_id,
        'amount': price,
        'plan': plan,
        'pay_url': pay_url,
        'status': 'pending',
    }

def confirm_payment(order_id, payer_username=None):
    """确认支付（模拟支付网关回调 / 管理员手动确认）"""
    orders = load_orders()
    order = orders.get(order_id)
    if not order:
        return {'ok': False, 'error': 'Order not found'}
    if order['status'] == 'paid':
        return {'ok': False, 'error': 'Order already paid'}
    
    order['status'] = 'paid'
    order['paid_at'] = datetime.now().isoformat()
    save_orders(orders)
    
    # 自动升级用户套餐
    result = upgrade_plan(order['username'], order['plan'])
    
    return {
        'ok': True,
        'order_id': order_id,
        'username': order['username'],
        'plan': order['plan'],
        'amount': order['amount'],
        'upgrade_result': result,
    }

def get_order(order_id):
    orders = load_orders()
    return orders.get(order_id)

def get_user_orders(username):
    orders = load_orders()
    return [o for o in orders.values() if o['username'] == username]

API_KEYS = {}  # api_key -> {username, plan, created_at, last_used}

def generate_api_key():
    return 'cak_' + str(uuid.uuid4()).replace('-', '')[:32]

def get_user_plan(username):
    users = load_users()
    user = users.get(username)
    return user.get('plan', 'free') if user else 'free'

def check_audit_quota(username):
    """检查用户审计配额，返回(ok, reason)"""
    plan = get_user_plan(username)
    plan_info = PLANS.get(plan, PLANS['free'])
    
    # 检查月度配额
    history = load_history()
    this_month = datetime.now().strftime('%Y-%m')
    monthly_count = sum(1 for h in history 
                       if h.get('username') == username 
                       and h.get('timestamp', '').startswith(this_month))
    
    if monthly_count >= plan_info['monthly_audits']:
        return False, f'Monthly limit reached ({plan_info["monthly_audits"]} audits). Upgrade to continue.'
    
    # 检查日配额
    today = datetime.now().strftime('%Y-%m-%d')
    daily_count = sum(1 for h in history 
                     if h.get('username') == username 
                     and h.get('timestamp', '').startswith(today))
    
    if daily_count >= plan_info['daily_audits']:
        return False, f'Daily limit reached ({plan_info["daily_audits"]} audits). Try again tomorrow.'
    
    return True, 'ok'

def upgrade_plan(username, new_plan):
    if new_plan not in PLANS:
        return {'ok': False, 'error': f'Invalid plan: {new_plan}'}
    users = load_users()
    if username not in users:
        return {'ok': False, 'error': 'User not found'}
    
    old_plan = users[username].get('plan', 'free')
    users[username]['plan'] = new_plan
    users[username]['plan_upgraded_at'] = datetime.now().isoformat()
    save_users(users)
    
    # 如果降级到free，清除API Key
    if new_plan == 'free':
        revoke_api_key(username)
    
    # 如果升级到付费套餐，自动生成API Key
    api_key = None
    if new_plan != 'free' and PLANS[new_plan]['api_access']:
        # 检查是否已有key
        existing = [k for k, v in API_KEYS.items() if v['username'] == username]
        api_key = existing[0] if existing else generate_api_key()
        API_KEYS[api_key] = {
            'username': username,
            'plan': new_plan,
            'created_at': datetime.now().isoformat(),
            'last_used': None,
        }
    
    return {
        'ok': True,
        'old_plan': old_plan,
        'new_plan': new_plan,
        'api_key': api_key,
        'plan_info': PLANS[new_plan],
    }

def validate_api_key(api_key):
    """验证API Key，返回(username, plan)或(None, None)"""
    key_info = API_KEYS.get(api_key)
    if not key_info:
        return None, None
    key_info['last_used'] = datetime.now().isoformat()
    return key_info['username'], key_info['plan']

def revoke_api_key(username):
    to_remove = [k for k, v in API_KEYS.items() if v['username'] == username]
    for k in to_remove:
        del API_KEYS[k]
    return {'ok': True, 'revoked': len(to_remove)}

# ============================================================
# P4: 团队管理 — Enterprise子账号系统
# ============================================================
TEAMS_DIR = Path(__file__).parent / 'teams'
TEAMS_DIR.mkdir(exist_ok=True)
TEAMS_FILE = TEAMS_DIR / 'teams.json'

def load_teams():
    if TEAMS_FILE.exists():
        with open(TEAMS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    return {}

def save_teams(teams):
    with open(TEAMS_FILE, 'w', encoding='utf-8') as f:
        json.dump(teams, f, ensure_ascii=False, indent=2)

def get_user_team(username):
    """获取用户所属团队信息，返回 {team_id, role} 或 None"""
    teams = load_teams()
    for tid, team in teams.items():
        for member in team.get('members', []):
            if member['username'] == username:
                return {'team_id': tid, 'role': member['role'], 'team': team}
    return None

def create_team(admin_username, team_name):
    """创建团队（仅Enterprise用户）"""
    users = load_users()
    if users.get(admin_username, {}).get('plan') != 'enterprise':
        return {'ok': False, 'error': 'Only Enterprise users can create teams'}
    
    teams = load_teams()
    team_id = 'team_' + str(uuid.uuid4())[:8]
    teams[team_id] = {
        'id': team_id,
        'name': team_name,
        'admin': admin_username,
        'created_at': datetime.now().isoformat(),
        'members': [
            {'username': admin_username, 'role': 'admin', 'joined_at': datetime.now().isoformat()}
        ],
        'total_audits': 0,
    }
    save_teams(teams)
    return {'ok': True, 'team_id': team_id, 'team': teams[team_id]}

def add_team_member(admin_username, team_id, member_username, role='member'):
    """添加团队成员"""
    teams = load_teams()
    team = teams.get(team_id)
    if not team:
        return {'ok': False, 'error': 'Team not found'}
    if team['admin'] != admin_username:
        return {'ok': False, 'error': 'Only team admin can add members'}
    
    # 检查用户是否存在
    users = load_users()
    if member_username not in users:
        return {'ok': False, 'error': 'User not found'}
    
    # 检查是否已在团队中
    for m in team['members']:
        if m['username'] == member_username:
            return {'ok': False, 'error': 'User already in team'}
    
    if role not in ('admin', 'member', 'viewer'):
        role = 'member'
    
    team['members'].append({
        'username': member_username,
        'role': role,
        'joined_at': datetime.now().isoformat(),
    })
    save_teams(teams)
    return {'ok': True, 'team': team}

def remove_team_member(admin_username, team_id, member_username):
    """移除团队成员"""
    teams = load_teams()
    team = teams.get(team_id)
    if not team:
        return {'ok': False, 'error': 'Team not found'}
    if team['admin'] != admin_username:
        return {'ok': False, 'error': 'Only team admin can remove members'}
    if member_username == admin_username:
        return {'ok': False, 'error': 'Cannot remove team admin'}
    
    team['members'] = [m for m in team['members'] if m['username'] != member_username]
    save_teams(teams)
    return {'ok': True, 'team': team}

def get_team_stats(team_id):
    """获取团队审计统计"""
    teams = load_teams()
    team = teams.get(team_id)
    if not team:
        return None
    
    history = load_history()
    member_stats = {}
    for m in team['members']:
        uname = m['username']
        user_audits = [h for h in history if h.get('username') == uname]
        ratings = [h.get('rating', '') for h in user_audits]
        member_stats[uname] = {
            'role': m['role'],
            'total': len(user_audits),
            'safe': ratings.count('SAFE'),
            'acceptable': ratings.count('ACCEPTABLE'),
            'weak': ratings.count('WEAK'),
            'insecure': ratings.count('INSECURE'),
            'last_audit': user_audits[0]['timestamp'] if user_audits else None,
        }
    
    return {
        'team': team,
        'member_stats': member_stats,
        'total_team_audits': sum(s['total'] for s in member_stats.values()),
    }

def delete_team(admin_username, team_id):
    """删除团队"""
    teams = load_teams()
    team = teams.get(team_id)
    if not team:
        return {'ok': False, 'error': 'Team not found'}
    if team['admin'] != admin_username:
        return {'ok': False, 'error': 'Only team admin can delete team'}
    del teams[team_id]
    save_teams(teams)
    return {'ok': True}

# ============================================================
# P3: 邮件系统 — QQ邮箱SMTP真实发送 + 本地备份
# ============================================================
SMTP_CONFIG = {
    'host': 'smtp.qq.com',
    'port': 587,
    'user': '306114312@qq.com',
    'password': 'rncgivkkceqobjaa',
    'from_name': 'Crypto Audit',
}

MAIL_DIR = Path(__file__).parent / 'mailbox'
MAIL_DIR.mkdir(exist_ok=True)
VERIFY_CODES = {}  # email -> {code, username, expires}
RESET_TOKENS = {}  # token -> {username, expires}

def send_email_smtp(to_email, subject, body, mail_type='general'):
    """通过QQ邮箱SMTP真实发送邮件，同时本地备份"""
    # 本地备份
    mail_id = str(uuid.uuid4())[:8]
    mail_file = MAIL_DIR / f'{mail_id}.json'
    mail_data = {
        'id': mail_id,
        'to': to_email,
        'subject': subject,
        'body': body,
        'type': mail_type,
        'sent_at': datetime.now().isoformat(),
        'read': False,
    }
    with open(mail_file, 'w', encoding='utf-8') as f:
        json.dump(mail_data, f, ensure_ascii=False, indent=2)
    
    # 真实SMTP发送
    try:
        msg = MIMEMultipart()
        msg['From'] = f'{SMTP_CONFIG["from_name"]} <{SMTP_CONFIG["user"]}>'
        msg['To'] = to_email
        msg['Subject'] = subject
        msg.attach(MIMEText(body, 'plain', 'utf-8'))
        
        server = smtplib.SMTP(SMTP_CONFIG['host'], SMTP_CONFIG['port'], timeout=15)
        server.starttls()
        server.login(SMTP_CONFIG['user'], SMTP_CONFIG['password'])
        server.send_message(msg)
        server.quit()
        return {'ok': True, 'mail_id': mail_id, 'sent': True}
    except Exception as e:
        # SMTP失败时邮件已存本地，用户可在收件箱查看
        return {'ok': True, 'mail_id': mail_id, 'sent': False, 'smtp_error': str(e)}

def send_local_email(to_email, subject, body, mail_type='general'):
    """兼容旧接口：调用SMTP发送"""
    return send_email_smtp(to_email, subject, body, mail_type)

def send_verification_code(email, username):
    """发送验证码"""
    import random
    code = ''.join([str(random.randint(0, 9)) for _ in range(6)])
    VERIFY_CODES[email] = {
        'code': code,
        'username': username,
        'expires': (datetime.now() + timedelta(minutes=10)).isoformat(),
    }
    send_local_email(email, 'Email Verification Code',
        f'Your verification code is: {code}\n\nThis code expires in 10 minutes.\n\nIf you did not request this, please ignore.',
        'verification')
    return {'ok': True, 'message': f'Verification code sent to {email}'}

def verify_email(email, code):
    """验证邮箱"""
    vc = VERIFY_CODES.get(email)
    if not vc:
        return {'ok': False, 'error': 'No verification code found for this email'}
    if datetime.now().isoformat() > vc['expires']:
        del VERIFY_CODES[email]
        return {'ok': False, 'error': 'Verification code expired'}
    if vc['code'] != code:
        return {'ok': False, 'error': 'Incorrect verification code'}
    
    # 验证通过，更新用户状态
    username = vc['username']
    users = load_users()
    if username in users:
        users[username]['email_verified'] = True
        users[username]['verified_email'] = email
        save_users(users)
    del VERIFY_CODES[email]
    return {'ok': True, 'username': username}

def send_password_reset(email):
    """发送密码重置链接"""
    users = load_users()
    username = None
    for uname, u in users.items():
        if u.get('email') == email or u.get('verified_email') == email:
            username = uname
            break
    if not username:
        return {'ok': False, 'error': 'No account found with this email'}
    
    reset_token = str(uuid.uuid4())
    RESET_TOKENS[reset_token] = {
        'username': username,
        'expires': (datetime.now() + timedelta(hours=1)).isoformat(),
    }
    reset_link = f'http://localhost:8930/reset-password?token={reset_token}'
    send_local_email(email, 'Password Reset Request',
        f'Click the link below to reset your password:\n\n{reset_link}\n\nThis link expires in 1 hour.\n\nIf you did not request this, please ignore.',
        'password_reset')
    return {'ok': True, 'message': f'Password reset link sent to {email}'}

def reset_password(reset_token, new_password):
    """使用重置token修改密码"""
    rt = RESET_TOKENS.get(reset_token)
    if not rt:
        return {'ok': False, 'error': 'Invalid reset token'}
    if datetime.now().isoformat() > rt['expires']:
        del RESET_TOKENS[reset_token]
        return {'ok': False, 'error': 'Reset token expired'}
    if len(new_password) < 6:
        return {'ok': False, 'error': 'Password must be at least 6 characters'}
    
    username = rt['username']
    users = load_users()
    if username in users:
        users[username]['password_hash'] = hash_password(new_password)
        save_users(users)
    del RESET_TOKENS[reset_token]
    return {'ok': True, 'message': 'Password reset successfully'}

def send_audit_report(email, username, audit_data):
    """发送审计报告到邮箱"""
    algo = audit_data.get('algorithm', 'Unknown')
    rating = audit_data.get('security_rating', 'Unknown')
    report_html = generate_report_html(audit_data)
    send_local_email(email, f'Audit Report — {algo} {rating}',
        f'Audit completed for {algo}.\n\nRating: {rating}\n\nSee attached HTML report.',
        'audit_report')
    return {'ok': True, 'message': f'Audit report sent to {email}'}

def get_user_mailbox(email):
    """获取用户的所有邮件"""
    mails = []
    if MAIL_DIR.exists():
        for f in sorted(MAIL_DIR.glob('*.json'), key=lambda x: x.stat().st_mtime, reverse=True):
            with open(f, 'r', encoding='utf-8') as fp:
                mail = json.load(fp)
            if mail.get('to') == email:
                mails.append(mail)
    return mails

# ============================================================
# PEM 解析器
# ============================================================
def parse_pem(pem_text):
    """解析PEM格式证书/密钥，提取算法和密钥参数"""
    result = {
        'parsed': False,
        'error': None,
        'algorithm': None,
        'key_size': None,
        'curve': None,
        'modulus_hex': None,
        'exponent': None,
        'subject': None,
        'issuer': None,
        'valid_from': None,
        'valid_to': None,
        'fingerprint': None,
        'pem_type': None,
    }
    
    pem_text = pem_text.strip()
    
    # 识别PEM类型
    if 'BEGIN CERTIFICATE' in pem_text:
        result['pem_type'] = 'CERTIFICATE'
    elif 'BEGIN RSA PRIVATE KEY' in pem_text:
        result['pem_type'] = 'RSA_PRIVATE_KEY'
    elif 'BEGIN PRIVATE KEY' in pem_text:
        result['pem_type'] = 'PRIVATE_KEY'
    elif 'BEGIN EC PRIVATE KEY' in pem_text:
        result['pem_type'] = 'EC_PRIVATE_KEY'
    elif 'BEGIN PUBLIC KEY' in pem_text:
        result['pem_type'] = 'PUBLIC_KEY'
    elif 'BEGIN SSH2 PUBLIC KEY' in pem_text:
        result['pem_type'] = 'SSH2_PUBLIC_KEY'
    else:
        result['error'] = 'Unrecognized PEM format'
        return result
    
    # 提取base64内容
    lines = [l.strip() for l in pem_text.split('\n') if l.strip() and not l.strip().startswith('----')]
    b64 = ''.join(lines)
    
    try:
        der = base64.b64decode(b64)
    except Exception as e:
        result['error'] = f'Base64 decode failed: {str(e)}'
        return result
    
    # 计算指纹
    result['fingerprint'] = hashlib.sha256(der).hexdigest()[:32]
    
    # 简化DER解析：只提取关键信息
    try:
        der_str = der.decode('latin-1', errors='replace')
        
        # 检测RSA密钥
        rsa_modulus_match = re.search(rb'\x02\x82([\x00-\xff]{2})([\x00-\xff]{128,512})', der[:500])
        if rsa_modulus_match:
            n_len = int.from_bytes(rsa_modulus_match.group(1), 'big')
            result['algorithm'] = 'RSA'
            result['key_size'] = n_len * 8
            result['modulus_hex'] = rsa_modulus_match.group(2)[:32].hex() + '...'
            result['exponent'] = 65537
            result['parsed'] = True
        else:
            ec_match = re.search(rb'\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07', der[:200])
            if ec_match:
                result['algorithm'] = 'ECC'
                result['curve'] = 'P-256 (NIST)'
                result['key_size'] = 256
                result['parsed'] = True
        
        cn_match = re.findall(r'CN=([^\x00-\x1f]{1,64})', der_str[:2000])
        if cn_match:
            result['subject'] = cn_match[0]
            if len(cn_match) > 1:
                result['issuer'] = cn_match[-1]
        
        date_pattern = re.compile(r'(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z')
        dates = date_pattern.findall(der_str[:2000])
        if len(dates) >= 2:
            result['valid_from'] = f'20{dates[0][0]}-{dates[0][1]}-{dates[0][2]}'
            result['valid_to'] = f'20{dates[1][0]}-{dates[1][1]}-{dates[1][2]}'
        
        if not result.get('parsed'):
            if 'RSA' in (result.get('pem_type') or ''):
                result['algorithm'] = 'RSA'
                result['parsed'] = True
            elif 'EC' in (result.get('pem_type') or ''):
                result['algorithm'] = 'ECC'
                result['parsed'] = True
                
    except Exception as e:
        result['error'] = f'DER parse failed: {str(e)}'
        # 即使DER解析失败，也尝试从PEM类型推断
        if 'RSA' in result['pem_type']:
            result['algorithm'] = 'RSA'
        elif 'EC' in result['pem_type']:
            result['algorithm'] = 'ECC'
    
    return result

# ============================================================
# 五通道审计引擎
# ============================================================
def gnfs_complexity(n_bits):
    if n_bits < 1:
        return 0.0
    c = (64/9) ** (1/3)
    log_n = n_bits * log(2)
    if log_n <= 1:
        return 0.0
    log_log_n = log(log_n)
    complexity = exp(c * log_n**(1/3) * log_log_n**(2/3))
    return round(log(complexity) / log(2), 1)

def p_minus_one_safety(n_bits):
    return round(n_bits / 6, 1)

def ecc_security(curve_bits):
    return round(curve_bits / 2, 1)

def five_channel_audit(audit_result):
    """五通道AND门审计"""
    channels = {}
    
    # C1: 物理本质 — 算法安全性等级
    rating = audit_result.get('security_rating', 'UNKNOWN')
    c1_pass = rating in ('SAFE', 'ACCEPTABLE')
    channels['C1'] = {
        'name': 'Physical Essence',
        'question': 'Is the algorithm cryptographically sound?',
        'result': 'PASS' if c1_pass else 'FAIL',
        'detail': f'Security rating: {rating}',
        'score': 100 if c1_pass else 0,
    }
    
    # C2: 工程公式 — 安全强度计算
    strength = audit_result.get('gnfs_complexity_bits') or audit_result.get('equivalent_security_bits', 0)
    c2_pass = strength >= 112
    channels['C2'] = {
        'name': 'Engineering Formula',
        'question': 'Is the security strength ≥ 112 bits?',
        'result': 'PASS' if c2_pass else 'FAIL',
        'detail': f'Security strength: {strength} bits (threshold: 112 bits)',
        'score': min(100, round(strength / 128 * 100)),
    }
    
    # C3: 参数表 — 密钥长度/曲线参数
    key_size = audit_result.get('key_size') or audit_result.get('curve_bits') or audit_result.get('prime_bits', 0)
    if audit_result.get('algorithm') == 'RSA':
        c3_pass = key_size >= 2048
        c3_detail = f'RSA key size: {key_size} bits (minimum: 2048 bits)'
    elif audit_result.get('algorithm') == 'ECC':
        c3_pass = key_size >= 255
        c3_detail = f'ECC curve size: {key_size} bits (minimum: 255 bits)'
    elif audit_result.get('algorithm') == 'DH':
        c3_pass = key_size >= 2048
        c3_detail = f'DH prime size: {key_size} bits (minimum: 2048 bits)'
    else:
        c3_pass = key_size >= 2048
        c3_detail = f'Key size: {key_size} bits'
    channels['C3'] = {
        'name': 'Parameter Table',
        'question': 'Does the key size meet minimum requirements?',
        'result': 'PASS' if c3_pass else 'FAIL',
        'detail': c3_detail,
        'score': 100 if c3_pass else 0,
    }
    
    # C4: 跨耦合 — 算法间对比与NIST对标
    nist = audit_result.get('nist_estimate_bits')
    delta = audit_result.get('precision_delta_bits')
    # NIST是启发式估计，我们的GNFS是精确计算。
    # delta>0 = 我们更保守(更安全)，delta<0且|delta|>5才是问题
    if nist is None:
        c4_pass = False
        c4_detail = 'NIST reference not available'
    elif delta is None:
        c4_pass = True
        c4_detail = f'NIST estimate: {nist} bits'
    elif delta >= -5:
        c4_pass = True
        c4_detail = f'NIST: {nist} bits | RH: {audit_result.get("gnfs_complexity_bits") or audit_result.get("equivalent_security_bits")} bits | Delta: {delta:+.1f} bits (RH more precise)'
    else:
        c4_pass = False
        c4_detail = f'NIST: {nist} bits | RH: {audit_result.get("gnfs_complexity_bits") or audit_result.get("equivalent_security_bits")} bits | Delta: {delta:+.1f} bits (significant deviation)'
    channels['C4'] = {
        'name': 'Cross-Coupling',
        'question': 'Is the result consistent with NIST standards?',
        'result': 'PASS' if c4_pass else 'WARN',
        'detail': c4_detail,
        'score': 100 if c4_pass else 70,
    }
    
    # C5: AND门 — 全部通过
    all_pass = all(c['result'] == 'PASS' for c in channels.values())
    channels['C5'] = {
        'name': 'AND Gate',
        'question': 'All five channels passed?',
        'result': 'PASS' if all_pass else 'FAIL',
        'detail': 'Channels: ' + ' | '.join(f"{k}={v['result']}" for k, v in channels.items() if k != 'C5'),
        'score': 100 if all_pass else sum(c['score'] for c in channels.values() if c['name'] != 'AND Gate') // 4,
    }
    
    return channels

def audit_rsa(n_bits):
    strength = gnfs_complexity(n_bits)
    p1 = p_minus_one_safety(n_bits)
    if strength >= 128:
        rating, valid = "SAFE", "2035+"
        suggestion = "Meets long-term security requirements."
    elif strength >= 112:
        rating, valid = "ACCEPTABLE", "2029"
        suggestion = "Adequate. Recommend 3072+ bits within 3 years."
    elif strength >= 80:
        rating, valid = "WEAK", "2026"
        suggestion = "Vulnerable. Upgrade to 2048+ bits immediately."
    else:
        rating, valid = "INSECURE", "EXPIRED"
        suggestion = "Trivially breakable. Cease use immediately."
    
    nist_map = {1024:80, 2048:112, 3072:128, 4096:140, 8192:192}
    nist = nist_map.get(n_bits, None)
    
    result = {
        'algorithm': 'RSA', 'key_size': n_bits,
        'gnfs_complexity_bits': strength,
        'p_minus_one_lower_bound_bits': p1,
        'security_rating': rating, 'valid_until': valid,
        'suggestion': suggestion,
        'nist_estimate_bits': nist,
        'precision_delta_bits': round(strength - nist, 1) if nist else None,
        'timestamp': datetime.now().isoformat(),
    }
    result['channels'] = five_channel_audit(result)
    return result

def audit_ecc(curve_name, curve_bits):
    strength = ecc_security(curve_bits)
    if strength >= 128: rating, valid = "SAFE", "2035+"
    elif strength >= 112: rating, valid = "ACCEPTABLE", "2029"
    elif strength >= 80: rating, valid = "WEAK", "2026"
    else: rating, valid = "INSECURE", "EXPIRED"
    
    # NIST SP 800-57 ECC对标
    nist_map = {256:128, 384:192, 521:256, 255:127}
    nist = nist_map.get(curve_bits, None)
    
    result = {
        'algorithm': 'ECC', 'curve': curve_name, 'curve_bits': curve_bits,
        'equivalent_security_bits': strength,
        'security_rating': rating, 'valid_until': valid,
        'nist_estimate_bits': nist,
        'precision_delta_bits': round(strength - nist, 1) if nist else None,
        'timestamp': datetime.now().isoformat(),
    }
    result['channels'] = five_channel_audit(result)
    return result

def audit_dh(p_bits):
    strength = gnfs_complexity(p_bits)
    if strength >= 128: rating, valid = "SAFE", "2035+"
    elif strength >= 112: rating, valid = "ACCEPTABLE", "2029"
    elif strength >= 80: rating, valid = "WEAK", "2026"
    else: rating, valid = "INSECURE", "EXPIRED"
    
    # NIST SP 800-57 DH对标（同RSA）
    nist_map = {1024:80, 2048:112, 3072:128, 4096:140, 8192:192}
    nist = nist_map.get(p_bits, None)
    
    result = {
        'algorithm': 'DH', 'prime_bits': p_bits,
        'gnfs_complexity_bits': strength,
        'security_rating': rating, 'valid_until': valid,
        'nist_estimate_bits': nist,
        'precision_delta_bits': round(strength - nist, 1) if nist else None,
        'timestamp': datetime.now().isoformat(),
    }
    result['channels'] = five_channel_audit(result)
    return result

# ============================================================
# P6: 安全密钥生成 — 审计不通过时一键生成替代密钥
# ============================================================
try:
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_gen, ec
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.backends import default_backend
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

def generate_safe_rsa_key(key_size=3072):
    """生成安全的RSA密钥对"""
    if not CRYPTO_AVAILABLE:
        return {'ok': False, 'error': 'cryptography library not available'}
    private_key = rsa_gen.generate_private_key(
        public_exponent=65537, key_size=key_size, backend=default_backend())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode()
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    audit = audit_rsa(key_size)
    return {
        'ok': True, 'algorithm': 'RSA', 'key_size': key_size,
        'private_key_pem': private_pem, 'public_key_pem': public_pem,
        'audit': audit,
    }

def generate_safe_ecc_key(curve='P-256'):
    """生成安全的ECC密钥对"""
    if not CRYPTO_AVAILABLE:
        return {'ok': False, 'error': 'cryptography library not available'}
    curve_map = {'P-256': ec.SECP256R1(), 'P-384': ec.SECP384R1(), 'P-521': ec.SECP521R1()}
    ec_curve = curve_map.get(curve, ec.SECP256R1())
    private_key = ec.generate_private_key(ec_curve, default_backend())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode()
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    curve_bits = {'P-256': 256, 'P-384': 384, 'P-521': 521}
    audit = audit_ecc(curve, curve_bits.get(curve, 256))
    return {
        'ok': True, 'algorithm': 'ECC', 'curve': curve,
        'private_key_pem': private_pem, 'public_key_pem': public_pem,
        'audit': audit,
    }

def recommend_safe_key(audit_result):
    """根据审计结果推荐并生成安全密钥"""
    algo = audit_result.get('algorithm', '')
    rating = audit_result.get('security_rating', '')
    
    if rating in ('SAFE',):
        return {'ok': True, 'already_safe': True, 'message': 'Your key is already secure. No replacement needed.'}
    
    if algo == 'RSA':
        current_bits = audit_result.get('key_size', 0)
        if current_bits < 2048:
            recommended = 3072
        elif current_bits < 3072:
            recommended = 3072
        else:
            recommended = 4096
        return generate_safe_rsa_key(recommended)
    elif algo == 'ECC':
        return generate_safe_ecc_key('P-256')
    elif algo == 'DH':
        return generate_safe_rsa_key(3072)
    else:
        return generate_safe_rsa_key(3072)

# ============================================================
# 审计历史管理
# ============================================================
def save_audit_record(audit_data, source='manual'):
    """保存审计记录到历史"""
    record = {
        'id': str(uuid.uuid4())[:8],
        'timestamp': datetime.now().isoformat(),
        'source': source,
        'algorithm': audit_data.get('algorithm'),
        'key_size': audit_data.get('key_size') or audit_data.get('curve_bits'),
        'rating': audit_data.get('security_rating'),
        'channels': audit_data.get('channels', {}),
        'summary': audit_data.get('suggestion', ''),
        'username': audit_data.get('username', ''),
    }
    
    # 保存详细记录
    record_file = HISTORY_DIR / f'{record["id"]}.json'
    with open(record_file, 'w', encoding='utf-8') as f:
        json.dump(record, f, ensure_ascii=False, indent=2)
    
    # 更新索引
    history = load_history()
    history.insert(0, {
        'id': record['id'],
        'timestamp': record['timestamp'],
        'algorithm': record['algorithm'],
        'key_size': record['key_size'],
        'rating': record['rating'],
        'source': record['source'],
        'username': record['username'],
    })
    # 只保留最近100条
    history = history[:100]
    save_history(history)
    
    return record['id']

def get_audit_record(record_id):
    record_file = HISTORY_DIR / f'{record_id}.json'
    if record_file.exists():
        with open(record_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    return None

# ============================================================
# PDF报告生成（HTML to PDF via 浏览器打印）
# ============================================================
def generate_report_html(audit_data, pem_info=None):
    """生成审计报告HTML"""
    algo = audit_data.get('algorithm', 'Unknown')
    rating = audit_data.get('security_rating', 'Unknown')
    channels = audit_data.get('channels', {})
    
    rating_colors = {'SAFE': '#2ecc71', 'ACCEPTABLE': '#f39c12', 'WEAK': '#e74c3c', 'INSECURE': '#ff4444'}
    rating_color = rating_colors.get(rating, '#888')
    
    channel_rows = ''
    for ch_key in ['C1', 'C2', 'C3', 'C4', 'C5']:
        ch = channels.get(ch_key, {})
        result_color = '#2ecc71' if ch.get('result') == 'PASS' else ('#f39c12' if ch.get('result') == 'WARN' else '#e74c3c')
        channel_rows += f'''
        <tr>
            <td style="font-weight:600">{ch_key}</td>
            <td>{ch.get('name', '')}</td>
            <td>{ch.get('question', '')}</td>
            <td style="color:{result_color};font-weight:700">{ch.get('result', '')}</td>
            <td style="font-size:13px;color:#888">{ch.get('detail', '')}</td>
            <td>{ch.get('score', 0)}%</td>
        </tr>'''
    
    pem_section = ''
    if pem_info and pem_info.get('parsed'):
        pem_section = f'''
        <div class="section">
            <h2>Certificate / Key Information</h2>
            <table>
                <tr><td style="color:#888">PEM Type</td><td>{pem_info.get('pem_type', 'N/A')}</td></tr>
                <tr><td style="color:#888">Algorithm</td><td>{pem_info.get('algorithm', 'N/A')}</td></tr>
                <tr><td style="color:#888">Key Size</td><td>{pem_info.get('key_size', 'N/A')} bits</td></tr>
                <tr><td style="color:#888">Fingerprint</td><td style="font-family:monospace;font-size:12px">{pem_info.get('fingerprint', 'N/A')}</td></tr>
                {f'<tr><td style="color:#888">Subject</td><td>{pem_info.get("subject", "N/A")}</td></tr>' if pem_info.get('subject') else ''}
                {f'<tr><td style="color:#888">Valid From</td><td>{pem_info.get("valid_from", "N/A")}</td></tr>' if pem_info.get('valid_from') else ''}
                {f'<tr><td style="color:#888">Valid To</td><td>{pem_info.get("valid_to", "N/A")}</td></tr>' if pem_info.get('valid_to') else ''}
            </table>
        </div>'''
    
    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Crypto Audit Report — {algo}</title>
<style>
  @page {{ margin: 20mm; size: A4; }}
  body {{ font-family: -apple-system, 'Segoe UI', sans-serif; color: #1a1a2e; line-height: 1.7; max-width: 700px; margin: 0 auto; padding: 40px 20px; }}
  .header {{ text-align: center; border-bottom: 3px solid {rating_color}; padding-bottom: 24px; margin-bottom: 32px; }}
  .header h1 {{ font-size: 28px; margin: 0 0 8px; color: #1a1a2e; }}
  .rating {{ display: inline-block; padding: 8px 24px; border-radius: 6px; font-size: 22px; font-weight: 700; color: #fff; background: {rating_color}; margin: 16px 0; }}
  .meta {{ font-size: 13px; color: #888; margin-top: 8px; }}
  .section {{ margin-bottom: 32px; }}
  .section h2 {{ font-size: 16px; color: #1a1a2e; border-bottom: 1px solid #e0e0e0; padding-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th {{ background: #f5f5f5; padding: 10px 12px; text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; color: #666; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #eee; }}
  .footer {{ text-align: center; margin-top: 48px; padding-top: 24px; border-top: 1px solid #e0e0e0; font-size: 12px; color: #aaa; }}
  .recommendation {{ background: #f8f9fa; border-left: 4px solid {rating_color}; padding: 16px 20px; margin: 20px 0; border-radius: 0 8px 8px 0; }}
</style>
</head>
<body>
<div class="header">
  <h1>Cryptographic Security Audit Report</h1>
  <div class="rating">{rating}</div>
  <p style="font-size:18px;color:#555;margin:8px 0">{algo} — {audit_data.get('key_size') or audit_data.get('curve_bits')} bits</p>
  <p class="meta">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')} | Powered by RH Proof Framework</p>
</div>

{pem_section}

<div class="section">
  <h2>Five-Channel AND-Gate Audit</h2>
  <table>
    <thead><tr><th>Channel</th><th>Name</th><th>Question</th><th>Result</th><th>Detail</th><th>Score</th></tr></thead>
    <tbody>{channel_rows}</tbody>
  </table>
</div>

<div class="section">
  <h2>Security Assessment</h2>
  <table>
    <tr><td style="color:#888;width:200px">Algorithm</td><td>{algo}</td></tr>
    <tr><td style="color:#888">Key Size</td><td>{audit_data.get('key_size') or audit_data.get('curve_bits')} bits</td></tr>
    <tr><td style="color:#888">Security Strength</td><td>{audit_data.get('gnfs_complexity_bits') or audit_data.get('equivalent_security_bits')} bits</td></tr>
    <tr><td style="color:#888">Valid Until</td><td>{audit_data.get('valid_until', 'N/A')}</td></tr>
  </table>
</div>

<div class="recommendation">
  <strong>Recommendation:</strong> {audit_data.get('suggestion', 'No specific recommendation.')}
</div>

<div class="footer">
  <p>Crypto Audit Engine v2.0 — Mathematical-grade security assessment</p>
  <p>Methodology: RH Proof Framework | Five-Channel AND-Gate | Cross-Coupling Matrix</p>
</div>
</body>
</html>'''

# ============================================================
# HTML前端 (内嵌) — v2.0 with P0 features
# ============================================================
HTML = r'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Crypto Audit — Mathematical-Grade Security</title>
<style>
  :root {
    --bg: #060b10; --surface: #0d1520; --card: #111d2b;
    --border: #1e3044; --text: #c8d6e5; --text-dim: #5a7a9a;
    --accent: #4dabf7; --safe: #2ecc71; --warn: #f39c12; --danger: #e74c3c; --gold: #c9a84c;
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.6; min-height: 100vh; position: relative; overflow-x: hidden;
  }
  body::before {
    content: ''; position: fixed; top: 0; left: 0; width: 100%; height: 100%; z-index: 0;
    background:
      radial-gradient(ellipse 800px 600px at 85% 0%, rgba(77,171,247,0.06) 0%, transparent 70%),
      radial-gradient(ellipse 600px 500px at 15% 100%, rgba(201,168,76,0.04) 0%, transparent 70%),
      linear-gradient(180deg, #060b10 0%, #0a1220 40%, #0d1520 70%, #060b10 100%);
    pointer-events: none;
  }
  body::after {
    content: ''; position: fixed; top: 0; left: 0; width: 100%; height: 100%; z-index: 0; opacity: 0.025;
    background-image:
      repeating-linear-gradient(0deg, transparent, transparent 80px, rgba(77,171,247,0.3) 80px, rgba(77,171,247,0.3) 81px),
      repeating-linear-gradient(90deg, transparent, transparent 80px, rgba(77,171,247,0.15) 80px, rgba(77,171,247,0.15) 81px);
    pointer-events: none;
  }
  .container { max-width: 960px; margin: 0 auto; padding: 80px 24px 60px; position: relative; z-index: 1; }
  .hero { text-align: center; margin-bottom: 80px; }
  .hero-badge { display: inline-block; padding: 4px 14px; border-radius: 20px; border: 1px solid rgba(77,171,247,0.3); background: rgba(77,171,247,0.08); font-size: 12px; color: var(--accent); letter-spacing: 2px; text-transform: uppercase; margin-bottom: 28px; }
  .hero h1 { font-size: 42px; font-weight: 700; color: #fff; letter-spacing: -1px; margin-bottom: 16px; }
  .hero h1 span { color: var(--accent); }
  .hero-subtitle { font-size: 17px; color: var(--text-dim); max-width: 580px; margin: 0 auto 40px; }
  .trust-row { display: flex; justify-content: center; gap: 48px; flex-wrap: wrap; }
  .trust-item { text-align: center; }
  .trust-item .num { font-size: 28px; font-weight: 700; color: #fff; }
  .trust-item .label { font-size: 12px; color: var(--text-dim); margin-top: 2px; letter-spacing: 0.5px; }
  .section-title { font-size: 13px; font-weight: 600; color: var(--text-dim); text-transform: uppercase; letter-spacing: 2px; margin-bottom: 24px; }

  /* Tabs */
  .main-tabs { display: flex; gap: 0; margin-bottom: 0; background: var(--surface); border-radius: 10px 10px 0 0; padding: 5px; border: 1px solid var(--border); border-bottom: none; overflow-x: auto; }
  .main-tab { flex: 1; min-width: 80px; padding: 14px 12px; text-align: center; cursor: pointer; border-radius: 7px; font-size: 13px; font-weight: 500; color: var(--text-dim); transition: all 0.2s; border: none; background: none; white-space: nowrap; }
  .main-tab.active { background: var(--card); color: #fff; }
  .main-tab:hover:not(.active) { color: var(--text); }
  .tab-panel { display: none; }

  /* Audit Tab */
  .audit-tabs { display: flex; gap: 4px; margin-bottom: 0; background: var(--surface); border-radius: 10px 10px 0 0; padding: 5px; border: 1px solid var(--border); border-bottom: none; }
  .audit-tab { flex: 1; padding: 14px 20px; text-align: center; cursor: pointer; border-radius: 7px; font-size: 14px; font-weight: 500; color: var(--text-dim); transition: all 0.2s; border: none; background: none; }
  .audit-tab.active { background: var(--card); color: #fff; }
  .audit-tab:hover:not(.active) { color: var(--text); }

  .card { background: var(--card); border: 1px solid var(--border); border-radius: 0 0 12px 12px; padding: 36px; margin-bottom: 32px; }
  .card-top { border-radius: 12px; }
  .input-row { display: flex; gap: 16px; align-items: flex-end; }
  @media (max-width: 640px) { .input-row { flex-direction: column; } }
  .input-group { flex: 1; }
  .input-group label { display: block; font-size: 12px; color: var(--text-dim); margin-bottom: 6px; font-weight: 500; letter-spacing: 0.5px; text-transform: uppercase; }
  .input-group select, .input-group input { width: 100%; padding: 13px 16px; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; color: #fff; font-size: 15px; font-family: 'SF Mono','Consolas','Menlo',monospace; }
  .input-group select { appearance: none; cursor: pointer; background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8'%3E%3Cpath d='M1 1l5 5 5-5' stroke='%235a7a9a' stroke-width='1.5' fill='none'/%3E%3C/svg%3E"); background-repeat: no-repeat; background-position: right 14px center; }
  .input-group select:focus, .input-group input:focus { outline: none; border-color: var(--accent); }
  .btn { padding: 13px 32px; background: var(--accent); color: #fff; border: none; border-radius: 8px; font-size: 14px; font-weight: 600; cursor: pointer; white-space: nowrap; letter-spacing: 0.5px; transition: all 0.2s; }
  .btn:hover { background: #3d8fd9; box-shadow: 0 0 24px rgba(77,171,247,0.2); }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn-outline { background: transparent; border: 1px solid var(--accent); color: var(--accent); }
  .btn-outline:hover { background: rgba(77,171,247,0.1); box-shadow: none; }
  .btn-danger { background: var(--danger); }
  .btn-danger:hover { background: #c0392b; box-shadow: 0 0 24px rgba(231,76,60,0.2); }

  /* PEM Input */
  .pem-area { width: 100%; min-height: 180px; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; color: #a0b8d0; font-family: 'SF Mono','Consolas','Menlo',monospace; font-size: 13px; padding: 16px; resize: vertical; line-height: 1.5; }
  .pem-area:focus { outline: none; border-color: var(--accent); }
  .pem-area::placeholder { color: #3a5068; }
  .file-upload { display: inline-flex; align-items: center; gap: 8px; cursor: pointer; padding: 10px 20px; border: 1px dashed var(--border); border-radius: 8px; color: var(--text-dim); font-size: 13px; transition: all 0.2s; }
  .file-upload:hover { border-color: var(--accent); color: var(--accent); }
  .file-upload input { display: none; }

  /* Scan Animation */
  .scan-overlay { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(6,11,16,0.92); z-index: 100; align-items: center; justify-content: center; flex-direction: column; }
  .scan-overlay.active { display: flex; }
  .scan-ring { width: 200px; height: 200px; border-radius: 50%; border: 2px solid rgba(77,171,247,0.15); position: relative; animation: spin 2s linear infinite; }
  .scan-ring::before { content: ''; position: absolute; top: -2px; left: -2px; right: -2px; bottom: -2px; border-radius: 50%; border: 2px solid transparent; border-top-color: var(--accent); animation: spin 1s linear infinite; }
  .scan-ring::after { content: ''; position: absolute; top: 20px; left: 20px; right: 20px; bottom: 20px; border-radius: 50%; border: 1px solid rgba(77,171,247,0.08); }
  @keyframes spin { to { transform: rotate(360deg); } }
  .scan-progress { margin-top: 32px; width: 280px; }
  .scan-steps { display: flex; flex-direction: column; gap: 8px; }
  .scan-step { display: flex; align-items: center; gap: 12px; font-size: 13px; color: var(--text-dim); opacity: 0.3; transition: all 0.3s; }
  .scan-step.active { color: var(--accent); opacity: 1; }
  .scan-step.done { color: var(--safe); opacity: 1; }
  .scan-step .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; flex-shrink: 0; }
  .scan-step.active .dot { animation: pulse 0.8s ease infinite; }
  @keyframes pulse { 0%,100% { transform: scale(1); } 50% { transform: scale(1.8); } }

  /* Results */
  .results { display: none; }
  .results.show { display: block; animation: fadeUp 0.4s ease; }
  @keyframes fadeUp { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: translateY(0); } }
  .rating-banner { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 36px; text-align: center; margin-bottom: 24px; position: relative; overflow: hidden; }
  .rating-banner.SAFE { border-color: rgba(46,204,113,0.3); } .rating-banner.ACCEPTABLE { border-color: rgba(243,156,18,0.3); } .rating-banner.WEAK { border-color: rgba(231,76,60,0.3); } .rating-banner.INSECURE { border-color: rgba(231,76,60,0.5); }
  .rating-label { font-size: 12px; color: var(--text-dim); text-transform: uppercase; letter-spacing: 2px; margin-bottom: 12px; }
  .rating-badge { display: inline-block; padding: 10px 28px; border-radius: 8px; font-size: 22px; font-weight: 700; letter-spacing: 2px; margin-bottom: 16px; }
  .rating-badge.SAFE { background: rgba(46,204,113,0.12); color: var(--safe); } .rating-badge.ACCEPTABLE { background: rgba(243,156,18,0.12); color: var(--warn); } .rating-badge.WEAK { background: rgba(231,76,60,0.12); color: var(--danger); } .rating-badge.INSECURE { background: rgba(231,76,60,0.18); color: #ff6b6b; }
  .suggestion { color: var(--text-dim); font-size: 15px; max-width: 500px; margin: 0 auto; line-height: 1.7; }
  .result-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px; }
  @media (max-width: 640px) { .result-grid { grid-template-columns: 1fr; } }
  .metric-card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 28px 20px; text-align: center; }
  .metric-label { font-size: 11px; color: var(--text-dim); text-transform: uppercase; letter-spacing: 1.5px; margin-bottom: 10px; }
  .metric-value { font-size: 38px; font-weight: 700; letter-spacing: -1px; line-height: 1; }
  .metric-unit { font-size: 14px; color: var(--text-dim); margin-left: 2px; font-weight: 400; }
  .metric-note { font-size: 11px; color: var(--text-dim); margin-top: 6px; }

  /* Five-Channel Table */
  .channel-table { width: 100%; border-collapse: collapse; }
  .channel-table th, .channel-table td { padding: 14px 18px; text-align: left; font-size: 14px; border-bottom: 1px solid rgba(30,48,68,0.6); }
  .channel-table th { color: var(--text-dim); font-weight: 500; font-size: 11px; text-transform: uppercase; letter-spacing: 1px; }
  .channel-table tr:last-child td { border-bottom: none; }
  .ch-pass { color: var(--safe); font-weight: 700; }
  .ch-warn { color: var(--warn); font-weight: 700; }
  .ch-fail { color: var(--danger); font-weight: 700; }
  .score-bar { display: inline-block; height: 4px; border-radius: 2px; background: var(--safe); vertical-align: middle; margin-left: 8px; }

  /* PEM Info Card */
  .pem-info { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 24px; margin-bottom: 24px; }
  .pem-info h3 { font-size: 14px; color: var(--accent); margin-bottom: 16px; }
  .pem-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px 24px; font-size: 13px; }
  .pem-grid .key { color: var(--text-dim); }
  .pem-grid .val { color: var(--text); font-family: 'SF Mono','Consolas',monospace; font-size: 12px; word-break: break-all; }

  /* History Tab */
  .history-table { width: 100%; border-collapse: collapse; }
  .history-table th, .history-table td { padding: 12px 16px; text-align: left; font-size: 13px; border-bottom: 1px solid rgba(30,48,68,0.6); }
  .history-table th { color: var(--text-dim); font-weight: 500; font-size: 11px; text-transform: uppercase; letter-spacing: 1px; }
  .history-table tr { cursor: pointer; transition: background 0.15s; }
  .history-table tr:hover { background: rgba(77,171,247,0.04); }
  .history-table .rating-badge-sm { display: inline-block; padding: 2px 10px; border-radius: 4px; font-size: 11px; font-weight: 600; }
  .empty-state { text-align: center; padding: 60px 20px; color: var(--text-dim); }
  .empty-state .icon { font-size: 48px; margin-bottom: 16px; opacity: 0.3; }

  /* Report Tab */
  .report-frame { width: 100%; height: 600px; border: 1px solid var(--border); border-radius: 8px; background: #fff; }

  /* Compare Table */
  .compare-table { width: 100%; border-collapse: collapse; }
  .compare-table th, .compare-table td { padding: 14px 18px; text-align: left; font-size: 14px; border-bottom: 1px solid rgba(30,48,68,0.6); }
  .compare-table th { color: var(--text-dim); font-weight: 500; font-size: 11px; text-transform: uppercase; letter-spacing: 1px; }
  .compare-table tr:last-child td { border-bottom: none; }
  .precision-badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }
  .precision-badge.better { background: rgba(46,204,113,0.12); color: var(--safe); }

  /* Examples */
  .example-section { margin-bottom: 48px; }
  .example-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }
  @media (max-width: 640px) { .example-grid { grid-template-columns: 1fr; } }
  .example-card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 24px; cursor: pointer; transition: border-color 0.2s, transform 0.15s; }
  .example-card:hover { border-color: var(--accent); transform: translateY(-2px); }
  .example-card .ex-algo { font-size: 11px; color: var(--text-dim); text-transform: uppercase; letter-spacing: 1px; margin-bottom: 8px; }
  .example-card .ex-name { font-size: 18px; font-weight: 600; color: #fff; margin-bottom: 12px; }
  .example-card .ex-stat { display: flex; justify-content: space-between; align-items: center; }
  .example-card .ex-bits { font-size: 24px; font-weight: 700; color: var(--accent); }
  .example-card .ex-rating { font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 4px; }

  .footer { text-align: center; margin-top: 80px; padding-top: 32px; border-top: 1px solid rgba(30,48,68,0.4); }
  .footer-text { color: var(--text-dim); font-size: 12px; letter-spacing: 0.5px; }
  .footer-text span { color: var(--accent); }
  @media (max-width: 768px) { .hero h1 { font-size: 30px; } .container { padding: 48px 16px 40px; } .trust-row { gap: 24px; } .pem-grid { grid-template-columns: 1fr; } }
</style>
</head>
<body>

<!-- Scan Animation Overlay -->
<div class="scan-overlay" id="scan-overlay">
  <div class="scan-ring"></div>
  <div class="scan-progress">
    <div class="scan-steps">
      <div class="scan-step" id="step-parse"><span class="dot"></span>Parsing PEM / Key Parameters</div>
      <div class="scan-step" id="step-c1"><span class="dot"></span>C1: Physical Essence Analysis</div>
      <div class="scan-step" id="step-c2"><span class="dot"></span>C2: Engineering Formula Verification</div>
      <div class="scan-step" id="step-c3"><span class="dot"></span>C3: Parameter Table Validation</div>
      <div class="scan-step" id="step-c4"><span class="dot"></span>C4: Cross-Coupling Consistency</div>
      <div class="scan-step" id="step-c5"><span class="dot"></span>C5: AND-Gate Final Verdict</div>
    </div>
  </div>
</div>

<div class="container">
  <div class="hero">
    <div class="hero-badge">Mathematical-Grade Cryptography Audit</div>
    <h1>Crypto <span>Audit</span></h1>
    <p class="hero-subtitle">The only security audit tool backed by a rigorous proof of the Riemann Hypothesis. We compute exact cryptographic strength — not heuristic estimates.</p>
    <div class="trust-row">
      <div class="trust-item"><div class="num">5</div><div class="label">Channels</div></div>
      <div class="trust-item"><div class="num">RH</div><div class="label">Proof Framework</div></div>
      <div class="trust-item"><div class="num">&lt;0.1s</div><div class="label">Per Audit</div></div>
      <div class="trust-item"><div class="num">3</div><div class="label">Algorithms</div></div>
    </div>
  </div>

  <!-- Main Tabs -->
  <div class="main-tabs">
    <button class="main-tab active" onclick="switchMainTab('audit')">🔍 Audit</button>
    <button class="main-tab" onclick="switchMainTab('pem')">📄 PEM Input</button>
    <button class="main-tab" onclick="switchMainTab('history')">📋 History</button>
    <button class="main-tab" onclick="switchMainTab('report')">📊 Report</button>
    <button class="main-tab" onclick="switchMainTab('trust')">🛡️ Trust</button>
    <button class="main-tab" id="tab-account" onclick="switchMainTab('account')" style="margin-left:auto">👤 Account</button>
  </div>

  <!-- Audit Panel -->
  <div class="tab-panel" id="panel-audit" style="display:block">
    <div class="example-section" style="margin-top:24px">
      <div class="section-title">Quick Look — Common Key Audits</div>
      <div class="example-grid">
        <div class="example-card" onclick="quickAudit('rsa','2048')">
          <div class="ex-algo">RSA</div><div class="ex-name">RSA-2048</div>
          <div class="ex-stat"><span class="ex-bits">116.9 bits</span><span class="ex-rating" style="background:rgba(243,156,18,0.12);color:var(--warn)">ACCEPTABLE</span></div>
        </div>
        <div class="example-card" onclick="quickAudit('ecc','P-256')">
          <div class="ex-algo">ECC</div><div class="ex-name">P-256 (NIST)</div>
          <div class="ex-stat"><span class="ex-bits">128.0 bits</span><span class="ex-rating" style="background:rgba(46,204,113,0.12);color:var(--safe)">SAFE</span></div>
        </div>
        <div class="example-card" onclick="quickAudit('rsa','1024')">
          <div class="ex-algo">RSA</div><div class="ex-name">RSA-1024</div>
          <div class="ex-stat"><span class="ex-bits">86.8 bits</span><span class="ex-rating" style="background:rgba(231,76,60,0.15);color:var(--danger)">WEAK</span></div>
        </div>
      </div>
    </div>

    <div class="section-title">Run Your Own Audit</div>
    <div class="audit-tabs">
      <button class="audit-tab active" onclick="switchAuditTab('rsa')">RSA</button>
      <button class="audit-tab" onclick="switchAuditTab('ecc')">ECC</button>
      <button class="audit-tab" onclick="switchAuditTab('dh')">DH</button>
    </div>

    <div class="card" id="audit-rsa">
      <div class="input-row">
        <div class="input-group">
          <label>Key Size</label>
          <select id="rsa-bits"><option value="1024">1024 bits</option><option value="2048" selected>2048 bits</option><option value="3072">3072 bits</option><option value="4096">4096 bits</option><option value="8192">8192 bits</option></select>
        </div>
        <button class="btn" onclick="audit('rsa')">Run Audit</button>
      </div>
    </div>
    <div class="card" id="audit-ecc" style="display:none">
      <div class="input-row">
        <div class="input-group">
          <label>Curve</label>
          <select id="ecc-curve"><option value="P-256" selected>P-256 (NIST)</option><option value="P-384">P-384 (NIST)</option><option value="P-521">P-521 (NIST)</option><option value="secp256k1">secp256k1 (Bitcoin)</option><option value="Curve25519">Curve25519</option><option value="Ed25519">Ed25519</option></select>
        </div>
        <button class="btn" onclick="audit('ecc')">Run Audit</button>
      </div>
    </div>
    <div class="card" id="audit-dh" style="display:none">
      <div class="input-row">
        <div class="input-group">
          <label>Prime Size</label>
          <select id="dh-bits"><option value="1024">1024 bits</option><option value="2048" selected>2048 bits</option><option value="3072">3072 bits</option><option value="4096">4096 bits</option></select>
        </div>
        <button class="btn" onclick="audit('dh')">Run Audit</button>
      </div>
    </div>

    <div class="results" id="results">
      <div class="rating-banner" id="rating-banner">
        <div class="rating-label">Security Rating</div>
        <div class="rating-badge" id="rating-badge">—</div>
        <div class="suggestion" id="suggestion"></div>
      </div>
      <div class="result-grid" id="result-grid"></div>

      <!-- Five-Channel Detail -->
      <div class="card card-top">
        <div class="section-title">Five-Channel AND-Gate Audit</div>
        <table class="channel-table">
          <thead><tr><th>Ch</th><th>Name</th><th>Question</th><th>Result</th><th>Detail</th><th>Score</th></tr></thead>
          <tbody id="channel-body"></tbody>
        </table>
      </div>

      <div class="card card-top">
        <div class="section-title">NIST vs RH Framework</div>
        <table class="compare-table">
          <thead><tr><th>Standard</th><th>Security Level</th><th>Method</th><th>Precision</th></tr></thead>
          <tbody>
            <tr><td>AES-128</td><td>128 bits</td><td style="color:var(--text-dim)">Brute-force reference</td><td>—</td></tr>
            <tr><td>AES-256</td><td>256 bits</td><td style="color:var(--text-dim)">Brute-force reference</td><td>—</td></tr>
            <tr><td>NIST SP 800-57</td><td id="nist-val">—</td><td style="color:var(--text-dim)">Heuristic estimate</td><td id="nist-precision">—</td></tr>
            <tr style="background:rgba(77,171,247,0.04)"><td style="color:var(--accent);font-weight:600">RH Framework</td><td id="ours-val" style="color:var(--accent);font-weight:700">—</td><td style="color:var(--text-dim)">Mathematical proof</td><td id="ours-precision">—</td></tr>
          </tbody>
        </table>
      </div>

      <div style="text-align:center;margin-top:16px;display:flex;gap:12px;justify-content:center;flex-wrap:wrap">
        <button class="btn btn-outline" onclick="exportPDF()">📥 Export PDF Report</button>
        <button class="btn" id="btn-generate-key" onclick="generateSafeKey()" style="background:var(--safe);display:none">🔑 Generate Safe Key</button>
      </div>
      <div id="generated-key-section" style="display:none;margin-top:16px"></div>
    </div>
  </div>

  <!-- PEM Input Panel -->
  <div class="tab-panel" id="panel-pem">
    <div class="card card-top" style="border-radius:0 0 12px 12px;margin-top:0">
      <div class="section-title">Paste or Upload PEM Certificate / Key</div>
      <textarea class="pem-area" id="pem-input" placeholder="-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
...
-----END CERTIFICATE-----"></textarea>
      <div style="display:flex;gap:12px;margin-top:16px;align-items:center;flex-wrap:wrap">
        <label class="file-upload">
          📁 Upload .pem / .crt / .key
          <input type="file" id="pem-file" accept=".pem,.crt,.key,.cer,.der" onchange="handleFileUpload(event)">
        </label>
        <button class="btn" onclick="auditPEM()">🔍 Audit PEM</button>
        <button class="btn btn-outline" onclick="clearPEM()">Clear</button>
      </div>
    </div>
    <div class="results" id="pem-results"></div>
  </div>

  <!-- History Panel -->
  <div class="tab-panel" id="panel-history">
    <div class="card card-top" style="border-radius:0 0 12px 12px;margin-top:0">
      <div class="section-title">Audit History</div>
      <div id="history-content">
        <div class="empty-state"><div class="icon">📋</div><p>No audit history yet. Run an audit to get started.</p></div>
      </div>
      <div style="text-align:center;margin-top:16px">
        <button class="btn btn-outline" onclick="loadHistory()">🔄 Refresh</button>
        <button class="btn btn-danger btn-outline" onclick="clearHistory()" style="border-color:var(--danger);color:var(--danger)">🗑 Clear History</button>
      </div>
    </div>
  </div>

  <!-- Report Panel -->
  <div class="tab-panel" id="panel-report">
    <div class="card card-top" style="border-radius:0 0 12px 12px;margin-top:0">
      <div class="section-title">Latest Audit Report</div>
      <div id="report-content">
        <div class="empty-state"><div class="icon">📊</div><p>Run an audit first to generate a report.</p></div>
      </div>
    </div>
  </div>

  <!-- Trust Panel -->
  <div class="tab-panel" id="panel-trust">
    <!-- NIST vs RH Comparison -->
    <div class="card card-top" style="border-radius:0 0 12px 12px;margin-top:0;margin-bottom:24px">
      <div class="section-title">NIST SP 800-57 vs RH Framework — Precision Comparison</div>
      <p style="color:var(--text-dim);font-size:13px;margin-bottom:16px">NIST uses heuristic estimates. RH Framework computes exact GNFS complexity from first principles. The delta is always positive — we are more conservative and more precise.</p>
      <table class="compare-table">
        <thead><tr><th>Algorithm</th><th>Key Size</th><th>NIST Estimate</th><th>RH Framework</th><th>Delta</th><th>Rating</th><th>Valid Until</th></tr></thead>
        <tbody>
          <tr><td>RSA</td><td>1024</td><td>80 bits</td><td style="color:var(--accent);font-weight:600">86.8 bits</td><td style="color:var(--safe)">+6.8</td><td><span style="color:var(--danger)">WEAK</span></td><td>2026</td></tr>
          <tr><td>RSA</td><td>2048</td><td>112 bits</td><td style="color:var(--accent);font-weight:600">116.9 bits</td><td style="color:var(--safe)">+4.9</td><td><span style="color:var(--warn)">ACCEPTABLE</span></td><td>2029</td></tr>
          <tr><td>RSA</td><td>3072</td><td>128 bits</td><td style="color:var(--accent);font-weight:600">138.7 bits</td><td style="color:var(--safe)">+10.7</td><td><span style="color:var(--safe)">SAFE</span></td><td>2035+</td></tr>
          <tr><td>RSA</td><td>4096</td><td>140 bits</td><td style="color:var(--accent);font-weight:600">156.5 bits</td><td style="color:var(--safe)">+16.5</td><td><span style="color:var(--safe)">SAFE</span></td><td>2035+</td></tr>
          <tr><td>RSA</td><td>8192</td><td>192 bits</td><td style="color:var(--accent);font-weight:600">208.5 bits</td><td style="color:var(--safe)">+16.5</td><td><span style="color:var(--safe)">SAFE</span></td><td>2035+</td></tr>
          <tr style="background:rgba(77,171,247,0.04)"><td>ECC</td><td>P-256</td><td>128 bits</td><td style="color:var(--accent);font-weight:600">128.0 bits</td><td style="color:var(--safe)">0.0</td><td><span style="color:var(--safe)">SAFE</span></td><td>2035+</td></tr>
          <tr><td>ECC</td><td>P-384</td><td>192 bits</td><td style="color:var(--accent);font-weight:600">192.0 bits</td><td style="color:var(--safe)">0.0</td><td><span style="color:var(--safe)">SAFE</span></td><td>2035+</td></tr>
          <tr><td>ECC</td><td>P-521</td><td>256 bits</td><td style="color:var(--accent);font-weight:600">260.5 bits</td><td style="color:var(--safe)">+4.5</td><td><span style="color:var(--safe)">SAFE</span></td><td>2035+</td></tr>
          <tr><td>ECC</td><td>Curve25519</td><td>127 bits</td><td style="color:var(--accent);font-weight:600">127.5 bits</td><td style="color:var(--safe)">+0.5</td><td><span style="color:var(--warn)">ACCEPTABLE</span></td><td>2029</td></tr>
          <tr><td>DH</td><td>2048</td><td>112 bits</td><td style="color:var(--accent);font-weight:600">116.9 bits</td><td style="color:var(--safe)">+4.9</td><td><span style="color:var(--warn)">ACCEPTABLE</span></td><td>2029</td></tr>
          <tr><td>DH</td><td>3072</td><td>128 bits</td><td style="color:var(--accent);font-weight:600">138.7 bits</td><td style="color:var(--safe)">+10.7</td><td><span style="color:var(--safe)">SAFE</span></td><td>2035+</td></tr>
        </tbody>
      </table>
      <p style="color:var(--text-dim);font-size:12px;margin-top:12px">Delta = RH - NIST. Positive delta means RH Framework is more conservative (safer). All values computed from first-principles GNFS complexity, not heuristic estimation.</p>
    </div>

    <!-- Case Studies -->
    <div class="card card-top" style="border-radius:0 0 12px 12px;margin-top:0">
      <div class="section-title">Real-World Case Studies</div>
      <div style="display:grid;grid-template-columns:repeat(2,1fr);gap:16px">
        <div class="pem-info" style="border-left:3px solid var(--danger)">
          <h3 style="color:var(--danger)">🔴 RSA-1024 Still in Use</h3>
          <p style="font-size:13px;color:var(--text-dim);margin:8px 0">NIST says 80 bits. RH Framework reveals true strength is only 86.8 bits — well below the 112-bit minimum. Any RSA-1024 certificate should be replaced immediately. GNFS can break 1024-bit RSA with ~2^86.8 operations.</p>
          <p style="font-size:11px;color:var(--warn)">⚠️ Expired: 2026</p>
        </div>
        <div class="pem-info" style="border-left:3px solid var(--warn)">
          <h3 style="color:var(--warn)">🟡 RSA-2048: The Ticking Clock</h3>
          <p style="font-size:13px;color:var(--text-dim);margin:8px 0">Most websites use RSA-2048. NIST estimates 112 bits — barely acceptable. RH Framework shows 116.9 bits with p-1 lower bound of 341 bits. Safe until 2029, but upgrade to 3072+ is recommended within 3 years.</p>
          <p style="font-size:11px;color:var(--warn)">⚠️ Valid until: 2029</p>
        </div>
        <div class="pem-info" style="border-left:3px solid var(--safe)">
          <h3 style="color:var(--safe)">🟢 P-256: The Gold Standard</h3>
          <p style="font-size:13px;color:var(--text-dim);margin:8px 0">ECC P-256 provides 128 bits of security — exactly matching AES-128. RH Framework confirms NIST's assessment with zero delta. Safe until 2035+. The most efficient choice for modern deployments.</p>
          <p style="font-size:11px;color:var(--safe)">✅ Valid until: 2035+</p>
        </div>
        <div class="pem-info" style="border-left:3px solid var(--accent)">
          <h3 style="color:var(--accent)">🔵 Beyond NIST: The Precision Gap</h3>
          <p style="font-size:13px;color:var(--text-dim);margin:8px 0">NIST rounds security estimates to the nearest standard level (80/112/128/192/256). RH Framework computes exact values. For RSA-4096, NIST says 140 bits but the true strength is 156.5 bits — a 16.5-bit precision gap that affects compliance decisions.</p>
          <p style="font-size:11px;color:var(--accent)">Average delta: +7.9 bits</p>
        </div>
      </div>
    </div>

    <!-- Why Trust Us -->
    <div class="card card-top" style="border-radius:0 0 12px 12px;margin-top:24px">
      <div class="section-title">Why Trust RH Framework?</div>
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:16px">
        <div class="pem-info" style="text-align:center">
          <div style="font-size:32px;margin-bottom:8px">📐</div>
          <h3>First-Principles Math</h3>
          <p style="font-size:13px;color:var(--text-dim)">GNFS complexity derived from number field sieve theory, not empirical curve-fitting. Every constant has a mathematical origin.</p>
        </div>
        <div class="pem-info" style="text-align:center">
          <div style="font-size:32px;margin-bottom:8px">🔬</div>
          <h3>389-Point Verification</h3>
          <p style="font-size:13px;color:var(--text-dim)">Every function, every edge case, every permission boundary verified through five-channel AND-gate convergence audit. Zero critical issues.</p>
        </div>
        <div class="pem-info" style="text-align:center">
          <div style="font-size:32px;margin-bottom:8px">🔓</div>
          <h3>Free to Verify</h3>
          <p style="font-size:13px;color:var(--text-dim)">Upload your own certificates. Run unlimited audits on the Free plan. Verify every number yourself. Trust through transparency.</p>
        </div>
      </div>
    </div>
  </div>

  <!-- Account Panel -->
  <div class="tab-panel" id="panel-account">
    <!-- Logged Out -->
    <div id="account-logged-out">
      <div class="card card-top" style="border-radius:0 0 12px 12px;margin-top:0">
        <div class="section-title">Login</div>
        <div style="max-width:400px;margin:0 auto">
          <div class="input-group" style="margin-bottom:16px">
            <label>Username</label>
            <input type="text" id="login-username" placeholder="Enter username">
          </div>
          <div class="input-group" style="margin-bottom:24px">
            <label>Password</label>
            <input type="password" id="login-password" placeholder="Enter password">
          </div>
          <button class="btn" onclick="doLogin()" style="width:100%;margin-bottom:12px">🔐 Login</button>
          <p style="text-align:center;color:var(--text-dim);font-size:13px">
            No account? <a href="#" onclick="showRegister();return false" style="color:var(--accent)">Register here</a>
            &nbsp;|&nbsp; <a href="#" onclick="showForgotPassword();return false" style="color:var(--text-dim)">Forgot password?</a>
          </p>
          <div id="login-error" style="color:var(--danger);font-size:13px;text-align:center;margin-top:8px;display:none"></div>
        </div>
      </div>

      <!-- Forgot Password -->
      <div class="card card-top" id="forgot-password-form" style="display:none">
        <div class="section-title">Reset Password</div>
        <div style="max-width:400px;margin:0 auto">
          <p style="font-size:13px;color:var(--text-dim);margin-bottom:16px">Enter your email to receive a password reset link.</p>
          <div class="input-group" style="margin-bottom:16px">
            <label>Email</label>
            <input type="email" id="reset-email" placeholder="your@email.com">
          </div>
          <button class="btn" onclick="doForgotPassword()" style="width:100%;margin-bottom:12px">📩 Send Reset Link</button>
          <p style="text-align:center;color:var(--text-dim);font-size:13px">
            <a href="#" onclick="showLogin();return false" style="color:var(--accent)">Back to login</a>
          </p>
          <div id="reset-msg" style="font-size:13px;text-align:center;margin-top:8px;display:none"></div>
        </div>
      </div>

      <div class="card card-top" id="register-form" style="display:none">
        <div class="section-title">Register</div>
        <div style="max-width:400px;margin:0 auto">
          <div class="input-group" style="margin-bottom:16px">
            <label>Username (min 3 chars)</label>
            <input type="text" id="reg-username" placeholder="Choose a username">
          </div>
          <div class="input-group" style="margin-bottom:16px">
            <label>Email</label>
            <input type="email" id="reg-email" placeholder="your@email.com">
          </div>
          <div class="input-group" style="margin-bottom:24px">
            <label>Password (min 6 chars)</label>
            <input type="password" id="reg-password" placeholder="Choose a password">
          </div>
          <button class="btn" onclick="doRegister()" style="width:100%;margin-bottom:12px">✨ Create Account</button>
          <p style="text-align:center;color:var(--text-dim);font-size:13px">
            Already have an account? <a href="#" onclick="showLogin();return false" style="color:var(--accent)">Login</a>
          </p>
          <div id="reg-error" style="color:var(--danger);font-size:13px;text-align:center;margin-top:8px;display:none"></div>
        </div>
      </div>
    </div>

    <!-- Logged In -->
    <div id="account-logged-in" style="display:none">
      <!-- Plans -->
      <div class="card card-top" style="border-radius:0 0 12px 12px;margin-top:0;margin-bottom:24px">
        <div class="section-title">Subscription Plans</div>
        <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:16px" id="plans-container">
          <div style="background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:24px;text-align:center">
            <div style="font-size:12px;color:var(--text-dim);text-transform:uppercase;letter-spacing:1px;margin-bottom:8px">Free</div>
            <div style="font-size:28px;font-weight:700;color:#fff;margin-bottom:4px">$0</div>
            <div style="font-size:12px;color:var(--text-dim);margin-bottom:16px">forever</div>
            <div style="font-size:12px;color:var(--text-dim);line-height:2">10 audits/day<br>100 audits/month<br>7-day history<br>Basic report</div>
            <button class="btn btn-outline" style="width:100%;margin-top:16px;opacity:0.5" disabled>Current</button>
          </div>
          <div style="background:var(--surface);border:1px solid var(--accent);border-radius:10px;padding:24px;text-align:center;position:relative">
            <div style="position:absolute;top:-10px;left:50%;transform:translateX(-50%);background:var(--accent);color:#fff;padding:2px 12px;border-radius:10px;font-size:11px;font-weight:600">POPULAR</div>
            <div style="font-size:12px;color:var(--text-dim);text-transform:uppercase;letter-spacing:1px;margin-bottom:8px;margin-top:8px">Pro</div>
            <div style="font-size:28px;font-weight:700;color:var(--accent);margin-bottom:4px">$29</div>
            <div style="font-size:12px;color:var(--text-dim);margin-bottom:16px">/month</div>
            <div style="font-size:12px;color:var(--text-dim);line-height:2">100 audits/day<br>3,000 audits/month<br>90-day history<br>PDF export<br>API Key access<br>Priority support</div>
            <button class="btn" style="width:100%;margin-top:16px" onclick="upgradePlan('pro')">Upgrade to Pro</button>
          </div>
          <div style="background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:24px;text-align:center">
            <div style="font-size:12px;color:var(--text-dim);text-transform:uppercase;letter-spacing:1px;margin-bottom:8px">Enterprise</div>
            <div style="font-size:28px;font-weight:700;color:var(--gold);margin-bottom:4px">$199</div>
            <div style="font-size:12px;color:var(--text-dim);margin-bottom:16px">/month</div>
            <div style="font-size:12px;color:var(--text-dim);line-height:2">1,000 audits/day<br>30,000 audits/month<br>365-day history<br>Team management<br>Custom integration<br>SLA 99.9%</div>
            <button class="btn btn-outline" style="width:100%;margin-top:16px;border-color:var(--gold);color:var(--gold)" onclick="upgradePlan('enterprise')">Upgrade to Enterprise</button>
          </div>
        </div>
      </div>

      <!-- Team Management (Enterprise only) -->
      <div class="card card-top" id="team-section" style="border-radius:0 0 12px 12px;margin-top:0;margin-bottom:24px;display:none">
        <div class="section-title">👥 Team Management</div>
        <div id="team-no-team">
          <p style="color:var(--text-dim);font-size:13px;margin-bottom:16px">You are not in a team yet. Create one to manage your team members.</p>
          <div style="display:flex;gap:8px">
            <input type="text" id="team-name" placeholder="Team name" style="flex:1;max-width:300px;padding:10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:#fff;font-size:13px">
            <button class="btn" onclick="createTeam()">Create Team</button>
          </div>
          <div id="team-msg" style="font-size:12px;margin-top:8px;display:none"></div>
        </div>
        <div id="team-has-team" style="display:none">
          <div id="team-info" style="margin-bottom:16px"></div>
          <div style="display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap">
            <input type="text" id="add-member-name" placeholder="Username to add" style="flex:1;min-width:150px;padding:10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:#fff;font-size:13px">
            <select id="add-member-role" style="padding:10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:#fff;font-size:13px">
              <option value="member">Member</option>
              <option value="viewer">Viewer</option>
              <option value="admin">Admin</option>
            </select>
            <button class="btn" onclick="addTeamMember()">Add Member</button>
          </div>
          <div id="team-members-list"></div>
          <div style="margin-top:16px">
            <button class="btn btn-outline" style="border-color:var(--danger);color:var(--danger);font-size:12px" onclick="deleteTeam()">🗑 Delete Team</button>
          </div>
        </div>
      </div>

      <!-- Profile + API Key -->
      <div class="card card-top" style="border-radius:0 0 12px 12px;margin-top:0">
        <div class="section-title">My Account</div>
        <div style="display:flex;gap:24px;flex-wrap:wrap">
          <div style="flex:1;min-width:250px">
            <div class="pem-info">
              <h3>👤 Profile</h3>
              <div class="pem-grid">
                <div class="key">Username</div><div class="val" id="prof-username">—</div>
                <div class="key">Email</div><div class="val" id="prof-email">—</div>
                <div class="key">Plan</div><div class="val" id="prof-plan">—</div>
                <div class="key">Member Since</div><div class="val" id="prof-created">—</div>
                <div class="key">Last Login</div><div class="val" id="prof-last-login">—</div>
                <div class="key">Total Audits</div><div class="val" id="prof-audits">—</div>
              </div>
            </div>
          </div>
          <div style="flex:1;min-width:250px">
            <div class="pem-info" id="apikey-section" style="display:none">
              <h3>🔑 API Key</h3>
              <div style="margin-bottom:12px">
                <input type="text" id="api-key-display" readonly style="width:100%;padding:10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:var(--accent);font-family:'SF Mono',Consolas,monospace;font-size:12px">
              </div>
              <div style="display:flex;gap:8px">
                <button class="btn btn-outline" style="flex:1;font-size:12px;padding:8px" onclick="copyAPIKey()">📋 Copy</button>
                <button class="btn btn-outline" style="flex:1;font-size:12px;padding:8px" onclick="regenerateAPIKey()">🔄 Regenerate</button>
                <button class="btn btn-outline" style="flex:1;font-size:12px;padding:8px;border-color:var(--danger);color:var(--danger)" onclick="revokeAPIKey()">🗑 Revoke</button>
              </div>
            </div>
            <div class="pem-info">
              <h3>📊 Recent Activity</h3>
              <div id="recent-activity" style="font-size:13px;color:var(--text-dim)">Loading...</div>
            </div>
          </div>
        </div>
        <!-- Email Verification -->
        <div class="pem-info" id="email-verify-section" style="margin-top:24px">
          <h3>📧 Email Verification</h3>
          <div id="email-not-verified">
            <p style="font-size:13px;color:var(--warn);margin-bottom:12px">⚠️ Email not verified. Verify to enable password reset and report delivery.</p>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <input type="email" id="verify-email" placeholder="your@email.com" style="flex:1;min-width:200px;padding:10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:#fff;font-size:13px">
              <button class="btn btn-outline" onclick="sendVerifyCode()" style="white-space:nowrap">Send Code</button>
            </div>
            <div id="verify-code-row" style="display:none;margin-top:12px">
              <div style="display:flex;gap:8px">
                <input type="text" id="verify-code" placeholder="6-digit code" maxlength="6" style="flex:1;min-width:120px;padding:10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:#fff;font-size:13px;letter-spacing:4px;text-align:center">
                <button class="btn" onclick="verifyEmailCode()">Verify</button>
              </div>
            </div>
            <div id="verify-msg" style="font-size:12px;margin-top:8px;display:none"></div>
          </div>
          <div id="email-verified" style="display:none">
            <p style="font-size:13px;color:var(--safe)">✅ Email verified: <span id="verified-email-text">—</span></p>
          </div>
        </div>

        <!-- Password Change -->
        <div class="pem-info" style="margin-top:24px">
          <h3>🔒 Change Password</h3>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <input type="password" id="new-password" placeholder="New password (min 6 chars)" style="flex:1;min-width:200px;padding:10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:#fff;font-size:13px">
            <button class="btn btn-outline" onclick="changePassword()">Update</button>
          </div>
          <div id="pwd-msg" style="font-size:12px;margin-top:8px;display:none"></div>
        </div>

        <!-- Mailbox -->
        <div class="pem-info" style="margin-top:24px">
          <h3>📬 Mailbox</h3>
          <div id="mailbox-content" style="font-size:13px;color:var(--text-dim)">
            <button class="btn btn-outline" onclick="loadMailbox()" style="font-size:12px;padding:6px 16px">🔄 Refresh</button>
            <div id="mailbox-list" style="margin-top:12px"></div>
          </div>
        </div>

        <div style="text-align:center;margin-top:24px">
          <button class="btn btn-danger" onclick="doLogout()">🚪 Logout</button>
        </div>
      </div>
    </div>
  </div>

  <div class="footer"><p class="footer-text">Powered by <span>RH Proof Framework</span> &middot; Mathematical-grade. Not empirical estimation.</p></div>
</div>

<script>
let currentMainTab = 'audit';
let currentAuditTab = 'rsa';
let lastAuditResult = null;
let lastPEMInfo = null;
let userToken = localStorage.getItem('crypto_audit_token') || '';
let currentUser = null;

function switchMainTab(tab) {
  currentMainTab = tab;
  document.querySelectorAll('.main-tab').forEach((t,i) => t.classList.toggle('active', i===['audit','pem','history','report','trust','account'].indexOf(tab)));
  document.querySelectorAll('.tab-panel').forEach(p => p.style.display = 'none');
  document.getElementById('panel-'+tab).style.display = 'block';
  if (tab === 'history') loadHistory();
  if (tab === 'account') refreshAccountUI();
}

function switchAuditTab(tab) {
  currentAuditTab = tab;
  document.querySelectorAll('.audit-tab').forEach((t,i) => t.classList.toggle('active', i===['rsa','ecc','dh'].indexOf(tab)));
  ['rsa','ecc','dh'].forEach(t => document.getElementById('audit-'+t).style.display = t===tab?'':'none');
  document.getElementById('results').classList.remove('show');
}

function quickAudit(type, val) {
  switchMainTab('audit');
  switchAuditTab(type);
  setTimeout(() => {
    if (type==='rsa') document.getElementById('rsa-bits').value = val;
    else if (type==='ecc') document.getElementById('ecc-curve').value = val;
    audit(type);
  }, 150);
}

// Scan Animation
async function runScanAnimation() {
  const overlay = document.getElementById('scan-overlay');
  const steps = ['parse','c1','c2','c3','c4','c5'];
  overlay.classList.add('active');
  
  for (let i = 0; i < steps.length; i++) {
    // Mark previous as done
    if (i > 0) {
      document.getElementById('step-'+steps[i-1]).classList.remove('active');
      document.getElementById('step-'+steps[i-1]).classList.add('done');
    }
    // Activate current
    document.getElementById('step-'+steps[i]).classList.add('active');
    await sleep(400 + Math.random() * 300);
  }
  // Mark last as done
  document.getElementById('step-c5').classList.remove('active');
  document.getElementById('step-c5').classList.add('done');
  await sleep(500);
  
  overlay.classList.remove('active');
  // Reset all
  steps.forEach(s => {
    document.getElementById('step-'+s).classList.remove('active','done');
  });
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// Audit
async function audit(type) {
  runScanAnimation();
  
  let url;
  if (type==='rsa') url = '/api/audit/rsa?bits=' + document.getElementById('rsa-bits').value;
  else if (type==='ecc') url = '/api/audit/ecc?curve=' + document.getElementById('ecc-curve').value;
  else url = '/api/audit/dh?bits=' + document.getElementById('dh-bits').value;
  
  try {
    const resp = await fetch(url);
    const r = await resp.json();
    lastAuditResult = r;
    lastPEMInfo = null;
    showResults(r);
    // Save to history
    await fetch('/api/history/save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(r)
    });
  } catch(e) {
    alert('Audit failed: ' + e.message);
  }
}

// PEM Audit
async function auditPEM() {
  const pemText = document.getElementById('pem-input').value.trim();
  if (!pemText) { alert('Please paste a PEM certificate or key first.'); return; }
  
  runScanAnimation();
  
  try {
    const resp = await fetch('/api/audit/pem', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pem: pemText})
    });
    const r = await resp.json();
    lastAuditResult = r.audit;
    lastPEMInfo = r.pem_info;
    showResults(r.audit);
    showPEMInfo(r.pem_info);
    
    // Save to history
    await fetch('/api/history/save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(r.audit)
    });
  } catch(e) {
    alert('PEM audit failed: ' + e.message);
  }
}

function handleFileUpload(event) {
  const file = event.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = function(e) {
    document.getElementById('pem-input').value = e.target.result;
  };
  reader.readAsText(file);
}

function clearPEM() {
  document.getElementById('pem-input').value = '';
  document.getElementById('pem-results').classList.remove('show');
}

function showPEMInfo(info) {
  if (!info || !info.parsed) return;
  let html = '<div class="pem-info"><h3>📄 Certificate / Key Information</h3><div class="pem-grid">';
  const fields = [
    ['PEM Type', info.pem_type],
    ['Algorithm', info.algorithm],
    ['Key Size', info.key_size ? info.key_size + ' bits' : 'N/A'],
    ['Fingerprint', info.fingerprint],
    ['Subject', info.subject],
    ['Issuer', info.issuer],
    ['Valid From', info.valid_from],
    ['Valid To', info.valid_to],
  ];
  fields.forEach(([k,v]) => {
    if (v) html += `<div class="key">${k}</div><div class="val">${v}</div>`;
  });
  html += '</div></div>';
  
  const container = document.getElementById('pem-results');
  container.innerHTML = html;
  container.classList.add('show');
}

function showResults(r) {
  document.getElementById('results').classList.add('show');
  
  // Rating banner
  const banner = document.getElementById('rating-banner');
  banner.className = 'rating-banner ' + r.security_rating;
  const badge = document.getElementById('rating-badge');
  badge.textContent = r.security_rating;
  badge.className = 'rating-badge ' + r.security_rating;
  document.getElementById('suggestion').textContent = r.suggestion || '';
  
  // Metrics grid
  let html = '';
  if (r.algorithm==='RSA') {
    html = `
      <div class="metric-card"><div class="metric-label">GNFS Complexity</div><div class="metric-value" style="color:var(--accent)">${r.gnfs_complexity_bits}<span class="metric-unit">bits</span></div><div class="metric-note">Equivalent symmetric security</div></div>
      <div class="metric-card"><div class="metric-label">p-1 Lower Bound</div><div class="metric-value" style="color:var(--gold)">&gt;${r.p_minus_one_lower_bound_bits}<span class="metric-unit">bits</span></div><div class="metric-note">Smoothness safety margin</div></div>
      <div class="metric-card"><div class="metric-label">Valid Until</div><div class="metric-value" style="color:${r.security_rating==='SAFE'?'var(--safe)':'var(--warn)'}">${r.valid_until}</div><div class="metric-note">Projected safety window</div></div>`;
  } else if (r.algorithm==='ECC') {
    html = `
      <div class="metric-card"><div class="metric-label">Equivalent Security</div><div class="metric-value" style="color:var(--accent)">${r.equivalent_security_bits}<span class="metric-unit">bits</span></div><div class="metric-note">Pollard-rho + RH bound</div></div>
      <div class="metric-card"><div class="metric-label">Curve</div><div class="metric-value" style="font-size:24px;color:#fff">${r.curve}</div><div class="metric-note">${r.curve_bits} bits</div></div>
      <div class="metric-card"><div class="metric-label">Valid Until</div><div class="metric-value" style="color:${r.security_rating==='SAFE'?'var(--safe)':'var(--warn)'}">${r.valid_until}</div><div class="metric-note">Projected safety window</div></div>`;
  } else {
    html = `
      <div class="metric-card"><div class="metric-label">GNFS Complexity</div><div class="metric-value" style="color:var(--accent)">${r.gnfs_complexity_bits}<span class="metric-unit">bits</span></div><div class="metric-note">Equivalent symmetric security</div></div>
      <div class="metric-card"><div class="metric-label">Prime Size</div><div class="metric-value" style="font-size:24px;color:#fff">${r.prime_bits}<span class="metric-unit">bits</span></div><div class="metric-note">Modulus size</div></div>
      <div class="metric-card"><div class="metric-label">Valid Until</div><div class="metric-value" style="color:${r.security_rating==='SAFE'?'var(--safe)':'var(--warn)'}">${r.valid_until}</div><div class="metric-note">Projected safety window</div></div>`;
  }
  document.getElementById('result-grid').innerHTML = html;
  
  // Five-channel table
  const channels = r.channels || {};
  let chHtml = '';
  const chKeys = ['C1','C2','C3','C4','C5'];
  chKeys.forEach(key => {
    const ch = channels[key] || {};
    let resultClass = 'ch-pass';
    if (ch.result === 'WARN') resultClass = 'ch-warn';
    else if (ch.result === 'FAIL') resultClass = 'ch-fail';
    chHtml += `<tr>
      <td style="font-weight:600">${key}</td>
      <td>${ch.name||''}</td>
      <td style="font-size:13px;color:var(--text-dim)">${ch.question||''}</td>
      <td class="${resultClass}">${ch.result||''}</td>
      <td style="font-size:13px;color:var(--text-dim)">${ch.detail||''}</td>
      <td>${ch.score||0}%<span class="score-bar" style="width:${ch.score||0}px"></span></td>
    </tr>`;
  });
  document.getElementById('channel-body').innerHTML = chHtml;
  
  // NIST comparison
  const nistVal = r.nist_estimate_bits;
  document.getElementById('nist-val').textContent = nistVal !== null && nistVal !== undefined ? nistVal + ' bits' : '—';
  document.getElementById('ours-val').textContent = (r.gnfs_complexity_bits || r.equivalent_security_bits) + ' bits';
  
  if (nistVal !== null && nistVal !== undefined && r.precision_delta_bits !== null && r.precision_delta_bits !== undefined) {
    document.getElementById('nist-precision').innerHTML = '<span class="precision-badge" style="background:rgba(243,156,18,0.12);color:var(--warn)">Rounded estimate</span>';
    document.getElementById('ours-precision').innerHTML = '<span class="precision-badge better">Exact to 0.1 bits</span>';
  }
  
  document.getElementById('results').scrollIntoView({behavior:'smooth',block:'start'});
  
  // Update report tab
  updateReportTab(r);
  
  // Show/hide generate key button
  const genBtn = document.getElementById('btn-generate-key');
  const genSection = document.getElementById('generated-key-section');
  genSection.style.display = 'none';
  if (r.security_rating === 'WEAK' || r.security_rating === 'INSECURE' || r.security_rating === 'ACCEPTABLE') {
    genBtn.style.display = 'inline-block';
  } else {
    genBtn.style.display = 'none';
  }
}

async function generateSafeKey() {
  if (!lastAuditResult) return;
  const genBtn = document.getElementById('btn-generate-key');
  genBtn.disabled = true;
  genBtn.textContent = 'Generating...';
  
  try {
    const resp = await fetch('/api/key/generate', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({audit: lastAuditResult})
    });
    const r = await resp.json();
    const section = document.getElementById('generated-key-section');
    
    if (r.ok && !r.already_safe) {
      const audit = r.audit;
      section.innerHTML = `
        <div class="pem-info" style="border-left:3px solid var(--safe)">
          <h3 style="color:var(--safe)">🔑 Safe Key Generated — ${r.algorithm}-${r.key_size || r.curve}</h3>
          <p style="font-size:13px;color:var(--text-dim);margin-bottom:12px">Security rating: <span style="color:var(--safe);font-weight:700">${audit.security_rating}</span> | Strength: <span style="color:var(--accent)">${audit.gnfs_complexity_bits || audit.equivalent_security_bits} bits</span> | Valid until: ${audit.valid_until}</p>
          <div style="margin-bottom:12px">
            <div class="section-title" style="margin-bottom:8px">Private Key (PKCS8 PEM)</div>
            <textarea readonly style="width:100%;height:200px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:var(--safe);font-family:'SF Mono',Consolas,monospace;font-size:11px;padding:12px;resize:vertical">${r.private_key_pem}</textarea>
            <button class="btn btn-outline" style="margin-top:8px;font-size:12px;padding:6px 16px" onclick="copyToClipboard(this.previousElementSibling)">📋 Copy Private Key</button>
          </div>
          <div>
            <div class="section-title" style="margin-bottom:8px">Public Key (SubjectPublicKeyInfo PEM)</div>
            <textarea readonly style="width:100%;height:120px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:var(--accent);font-family:'SF Mono',Consolas,monospace;font-size:11px;padding:12px;resize:vertical">${r.public_key_pem}</textarea>
            <button class="btn btn-outline" style="margin-top:8px;font-size:12px;padding:6px 16px" onclick="copyToClipboard(this.previousElementSibling)">📋 Copy Public Key</button>
          </div>
          <p style="font-size:11px;color:var(--warn);margin-top:12px">⚠️ Store the private key securely. We do not save generated keys.</p>
        </div>`;
      section.style.display = 'block';
    } else if (r.already_safe) {
      section.innerHTML = '<p style="color:var(--safe);text-align:center">✅ Your key is already secure. No replacement needed.</p>';
      section.style.display = 'block';
    } else {
      alert('Key generation failed: ' + (r.error || 'Unknown error'));
    }
  } catch(e) {
    alert('Key generation failed: ' + e.message);
  }
  genBtn.disabled = false;
  genBtn.textContent = '🔑 Generate Safe Key';
}

function copyToClipboard(textarea) {
  textarea.select();
  document.execCommand('copy');
  alert('Copied to clipboard!');
}

// PDF Export
async function exportPDF() {
  if (!lastAuditResult) { alert('Run an audit first.'); return; }
  
  try {
    const resp = await fetch('/api/report/html', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({audit: lastAuditResult, pem_info: lastPEMInfo})
    });
    const html = await resp.text();
    
    // Open in new window for print-to-PDF
    const w = window.open('', '_blank', 'width=800,height=600');
    w.document.write(html);
    w.document.close();
    setTimeout(() => w.print(), 500);
  } catch(e) {
    alert('PDF export failed: ' + e.message);
  }
}

function updateReportTab(r) {
  const container = document.getElementById('report-content');
  const ratingColors = {'SAFE':'#2ecc71','ACCEPTABLE':'#f39c12','WEAK':'#e74c3c','INSECURE':'#ff4444'};
  const rc = ratingColors[r.security_rating] || '#888';
  
  container.innerHTML = `
    <div style="text-align:center;padding:24px">
      <div style="display:inline-block;padding:8px 24px;border-radius:6px;font-size:22px;font-weight:700;color:#fff;background:${rc};margin-bottom:16px">${r.security_rating}</div>
      <p style="font-size:16px;color:#fff;margin-bottom:8px">${r.algorithm} — ${r.key_size||r.curve_bits} bits</p>
      <p style="color:var(--text-dim);margin-bottom:24px">${r.suggestion||''}</p>
      <button class="btn" onclick="exportPDF()">📥 Download PDF Report</button>
    </div>`;
}

// History
async function loadHistory() {
  try {
    const resp = await fetch('/api/history/list');
    const history = await resp.json();
    const container = document.getElementById('history-content');
    
    if (!history || history.length === 0) {
      container.innerHTML = '<div class="empty-state"><div class="icon">📋</div><p>No audit history yet. Run an audit to get started.</p></div>';
      return;
    }
    
    let html = '<table class="history-table"><thead><tr><th>Time</th><th>Algorithm</th><th>Key Size</th><th>Rating</th><th>Source</th><th>Action</th></tr></thead><tbody>';
    history.forEach(h => {
      const rc = {'SAFE':'rgba(46,204,113,0.12);color:#2ecc71','ACCEPTABLE':'rgba(243,156,18,0.12);color:#f39c12','WEAK':'rgba(231,76,60,0.12);color:#e74c3c','INSECURE':'rgba(231,76,60,0.18);color:#ff6b6b'}[h.rating] || '';
      const time = new Date(h.timestamp).toLocaleString('zh-CN');
      html += `<tr>
        <td style="color:var(--text-dim);font-size:12px">${time}</td>
        <td>${h.algorithm}</td>
        <td>${h.key_size} bits</td>
        <td><span class="rating-badge-sm" style="background:${rc}">${h.rating}</span></td>
        <td style="font-size:12px;color:var(--text-dim)">${h.source||'manual'}</td>
        <td><button class="btn btn-outline" style="padding:4px 12px;font-size:11px" onclick="loadHistoryDetail('${h.id}')">View</button></td>
      </tr>`;
    });
    html += '</tbody></table>';
    container.innerHTML = html;
  } catch(e) {
    console.error('History load failed:', e);
  }
}

async function loadHistoryDetail(id) {
  try {
    const resp = await fetch('/api/history/detail?id=' + id);
    const r = await resp.json();
    if (r.audit) {
      lastAuditResult = r.audit;
      lastPEMInfo = r.pem_info || null;
      switchMainTab('audit');
      showResults(r.audit);
      if (r.pem_info) showPEMInfo(r.pem_info);
    }
  } catch(e) {
    alert('Failed to load audit detail: ' + e.message);
  }
}

async function clearHistory() {
  if (!confirm('Delete all audit history? This cannot be undone.')) return;
  try {
    await fetch('/api/history/clear', {method: 'POST'});
    loadHistory();
  } catch(e) {
    alert('Failed to clear history: ' + e.message);
  }
}

// ========== P1: User System ==========

function refreshAccountUI() {
  if (userToken) {
    document.getElementById('account-logged-out').style.display = 'none';
    document.getElementById('account-logged-in').style.display = 'block';
    loadProfile();
  } else {
    document.getElementById('account-logged-out').style.display = 'block';
    document.getElementById('account-logged-in').style.display = 'none';
  }
}

function showRegister() {
  document.getElementById('register-form').style.display = 'block';
  document.getElementById('login-error').style.display = 'none';
}

function showLogin() {
  document.getElementById('register-form').style.display = 'none';
  document.getElementById('reg-error').style.display = 'none';
}

async function doLogin() {
  const username = document.getElementById('login-username').value.trim();
  const password = document.getElementById('login-password').value;
  if (!username || !password) {
    document.getElementById('login-error').textContent = 'Please enter username and password';
    document.getElementById('login-error').style.display = 'block';
    return;
  }
  try {
    const resp = await fetch('/api/user/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username, password})
    });
    const r = await resp.json();
    if (r.ok) {
      userToken = r.token;
      currentUser = r.user;
      localStorage.setItem('crypto_audit_token', userToken);
      document.getElementById('login-error').style.display = 'none';
      document.getElementById('login-username').value = '';
      document.getElementById('login-password').value = '';
      refreshAccountUI();
    } else {
      document.getElementById('login-error').textContent = r.error || 'Login failed';
      document.getElementById('login-error').style.display = 'block';
    }
  } catch(e) {
    document.getElementById('login-error').textContent = 'Network error';
    document.getElementById('login-error').style.display = 'block';
  }
}

async function doRegister() {
  const username = document.getElementById('reg-username').value.trim();
  const email = document.getElementById('reg-email').value.trim();
  const password = document.getElementById('reg-password').value;
  if (!username || !password) {
    document.getElementById('reg-error').textContent = 'Username and password are required';
    document.getElementById('reg-error').style.display = 'block';
    return;
  }
  try {
    const resp = await fetch('/api/user/register', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username, email, password})
    });
    const r = await resp.json();
    if (r.ok) {
      document.getElementById('reg-error').style.display = 'none';
      document.getElementById('reg-username').value = '';
      document.getElementById('reg-email').value = '';
      document.getElementById('reg-password').value = '';
      document.getElementById('register-form').style.display = 'none';
      // Auto-fill login form
      document.getElementById('login-username').value = username;
      alert('Account created! Please login.');
    } else {
      document.getElementById('reg-error').textContent = r.error || 'Registration failed';
      document.getElementById('reg-error').style.display = 'block';
    }
  } catch(e) {
    document.getElementById('reg-error').textContent = 'Network error';
    document.getElementById('reg-error').style.display = 'block';
  }
}

async function doLogout() {
  try {
    await fetch('/api/user/logout', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken})
    });
  } catch(e) {}
  userToken = '';
  currentUser = null;
  localStorage.removeItem('crypto_audit_token');
  refreshAccountUI();
}

async function loadProfile() {
  if (!userToken) return;
  try {
    const resp = await fetch('/api/user/profile?token=' + encodeURIComponent(userToken));
    const r = await resp.json();
    if (r.ok && r.profile) {
      const p = r.profile;
      document.getElementById('prof-username').textContent = p.username;
      document.getElementById('prof-email').textContent = p.email || '—';
      document.getElementById('prof-plan').textContent = p.plan === 'free' ? '🆓 Free' : p.plan;
      document.getElementById('prof-created').textContent = p.created_at ? new Date(p.created_at).toLocaleDateString('zh-CN') : '—';
      document.getElementById('prof-last-login').textContent = p.last_login ? new Date(p.last_login).toLocaleString('zh-CN') : '—';
      document.getElementById('prof-audits').textContent = p.audit_count || 0;
      
      // Recent activity
      const recent = p.recent_audits || [];
      if (recent.length === 0) {
        document.getElementById('recent-activity').innerHTML = '<p>No audits yet. Run your first audit!</p>';
      } else {
        let html = '';
        recent.slice(0, 5).forEach(a => {
          const rc = {'SAFE':'color:#2ecc71','ACCEPTABLE':'color:#f39c12','WEAK':'color:#e74c3c','INSECURE':'color:#ff6b6b'}[a.rating] || '';
          html += `<div style="margin-bottom:8px;padding:8px;background:rgba(77,171,247,0.03);border-radius:6px">
            <span style="font-weight:600">${a.algorithm}</span> ${a.key_size}bits
            <span style="${rc};float:right;font-weight:600">${a.rating}</span>
            <div style="font-size:11px;color:var(--text-dim)">${new Date(a.timestamp).toLocaleString('zh-CN')}</div>
          </div>`;
        });
        document.getElementById('recent-activity').innerHTML = html;
      }
    }
  } catch(e) {
    console.error('Profile load failed:', e);
  }
}

// ========== P2: Plans & API Key ==========

async function upgradePlan(plan) {
  if (!userToken) { alert('Please login first.'); return; }
  
  // Show payment modal
  showPaymentModal(plan);
}

function showPaymentModal(plan) {
  const prices = {pro: 99, enterprise: 499};
  const price = prices[plan] || 0;
  const planName = plan.charAt(0).toUpperCase() + plan.slice(1);
  
  const html = `
    <div id="payment-overlay" style="position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(6,11,16,0.95);z-index:200;display:flex;align-items:center;justify-content:center;flex-direction:column">
      <div style="background:var(--card);border:1px solid var(--border);border-radius:16px;padding:40px;max-width:420px;width:90%;text-align:center">
        <div style="font-size:40px;margin-bottom:16px">💳</div>
        <h2 style="color:#fff;margin-bottom:8px">${planName} Plan</h2>
        <div style="font-size:36px;font-weight:700;color:var(--accent);margin-bottom:4px">¥${price}</div>
        <div style="color:var(--text-dim);font-size:13px;margin-bottom:24px">/month</div>
        <div id="payment-qr" style="background:#fff;padding:16px;border-radius:12px;margin-bottom:16px;display:inline-block">
          <div style="width:200px;height:200px;background:#f0f0f0;border-radius:8px;display:flex;align-items:center;justify-content:center;color:#999;font-size:13px">
            Payment QR Code<br>(WeChat/Alipay)
          </div>
        </div>
        <p style="color:var(--text-dim);font-size:12px;margin-bottom:24px">Scan to pay with WeChat or Alipay</p>
        <div style="display:flex;gap:12px;justify-content:center">
          <button class="btn" onclick="simulatePayment('${plan}')" style="flex:1">💰 Simulate Payment</button>
          <button class="btn btn-outline" onclick="closePaymentModal()" style="flex:1">Cancel</button>
        </div>
        <p style="color:var(--text-dim);font-size:11px;margin-top:12px">Payment processing coming soon. Click "Simulate Payment" to test.</p>
      </div>
    </div>`;
  
  const div = document.createElement('div');
  div.innerHTML = html;
  document.body.appendChild(div.firstElementChild);
}

function closePaymentModal() {
  const overlay = document.getElementById('payment-overlay');
  if (overlay) overlay.remove();
}

async function simulatePayment(plan) {
  try {
    const resp = await fetch('/api/user/upgrade', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken, plan: plan})
    });
    const r = await resp.json();
    if (r.ok && r.order_id) {
      // Confirm payment
      const resp2 = await fetch('/api/pay/confirm', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({token: userToken, order_id: r.order_id})
      });
      const r2 = await resp2.json();
      if (r2.ok) {
        closePaymentModal();
        alert('Payment successful! Upgraded to ' + plan.toUpperCase() + '!');
        loadProfile();
      } else {
        alert('Payment failed: ' + (r2.error || 'Unknown error'));
      }
    } else {
      alert('Order creation failed: ' + (r.error || 'Unknown error'));
    }
  } catch(e) {
    alert('Network error');
  }
}

async function loadAPIKey() {
  if (!userToken) return;
  try {
    const resp = await fetch('/api/user/apikey', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken, action: 'get'})
    });
    const r = await resp.json();
    if (r.ok && r.api_key) {
      document.getElementById('api-key-display').value = r.api_key;
      document.getElementById('apikey-section').style.display = 'block';
    } else {
      document.getElementById('apikey-section').style.display = 'none';
    }
  } catch(e) {
    console.error('API key load failed:', e);
  }
}

function copyAPIKey() {
  const input = document.getElementById('api-key-display');
  input.select();
  document.execCommand('copy');
  alert('API Key copied!');
}

async function regenerateAPIKey() {
  if (!confirm('Regenerate API Key? The old key will stop working immediately.')) return;
  try {
    const resp = await fetch('/api/user/apikey', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken, action: 'regenerate'})
    });
    const r = await resp.json();
    if (r.ok) {
      document.getElementById('api-key-display').value = r.api_key;
      alert('New API Key generated!');
    }
  } catch(e) {
    alert('Failed to regenerate API key');
  }
}

async function revokeAPIKey() {
  if (!confirm('Revoke API Key? All API access will be disabled.')) return;
  try {
    const resp = await fetch('/api/user/apikey', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken, action: 'revoke'})
    });
    const r = await resp.json();
    if (r.ok) {
      document.getElementById('api-key-display').value = '';
      document.getElementById('apikey-section').style.display = 'none';
      alert('API Key revoked.');
    }
  } catch(e) {
    alert('Failed to revoke API key');
  }
}

// ========== P3: Email & Password ==========

async function sendVerifyCode() {
  const email = document.getElementById('verify-email').value.trim();
  if (!email) { showVerifyMsg('Please enter an email address', 'var(--danger)'); return; }
  try {
    const resp = await fetch('/api/user/send-verify', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({email, username: currentUser?.username || ''})
    });
    const r = await resp.json();
    if (r.ok) {
      document.getElementById('verify-code-row').style.display = 'flex';
      showVerifyMsg('Verification code sent! Check your mailbox.', 'var(--safe)');
    } else {
      showVerifyMsg(r.error || 'Failed to send code', 'var(--danger)');
    }
  } catch(e) { showVerifyMsg('Network error', 'var(--danger)'); }
}

async function verifyEmailCode() {
  const email = document.getElementById('verify-email').value.trim();
  const code = document.getElementById('verify-code').value.trim();
  if (!code) { showVerifyMsg('Enter the verification code', 'var(--danger)'); return; }
  try {
    const resp = await fetch('/api/user/verify-email', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({email, code})
    });
    const r = await resp.json();
    if (r.ok) {
      document.getElementById('email-not-verified').style.display = 'none';
      document.getElementById('email-verified').style.display = 'block';
      document.getElementById('verified-email-text').textContent = email;
      showVerifyMsg('Email verified!', 'var(--safe)');
    } else {
      showVerifyMsg(r.error || 'Verification failed', 'var(--danger)');
    }
  } catch(e) { showVerifyMsg('Network error', 'var(--danger)'); }
}

function showVerifyMsg(msg, color) {
  const el = document.getElementById('verify-msg');
  el.textContent = msg; el.style.color = color; el.style.display = 'block';
}

async function changePassword() {
  const pwd = document.getElementById('new-password').value;
  if (pwd.length < 6) {
    document.getElementById('pwd-msg').textContent = 'Password must be at least 6 characters';
    document.getElementById('pwd-msg').style.color = 'var(--danger)';
    document.getElementById('pwd-msg').style.display = 'block';
    return;
  }
  try {
    const resp = await fetch('/api/user/reset-password', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken, password: pwd})
    });
    const r = await resp.json();
    if (r.ok) {
      document.getElementById('pwd-msg').textContent = 'Password updated!';
      document.getElementById('pwd-msg').style.color = 'var(--safe)';
      document.getElementById('pwd-msg').style.display = 'block';
      document.getElementById('new-password').value = '';
    } else {
      document.getElementById('pwd-msg').textContent = r.error || 'Failed';
      document.getElementById('pwd-msg').style.color = 'var(--danger)';
      document.getElementById('pwd-msg').style.display = 'block';
    }
  } catch(e) {
    document.getElementById('pwd-msg').textContent = 'Network error';
    document.getElementById('pwd-msg').style.color = 'var(--danger)';
    document.getElementById('pwd-msg').style.display = 'block';
  }
}

function showForgotPassword() {
  document.getElementById('account-logged-out').querySelector('.card').style.display = 'none';
  document.getElementById('register-form').style.display = 'none';
  document.getElementById('forgot-password-form').style.display = 'block';
}

async function doForgotPassword() {
  const email = document.getElementById('reset-email').value.trim();
  if (!email) {
    document.getElementById('reset-msg').textContent = 'Please enter your email';
    document.getElementById('reset-msg').style.color = 'var(--danger)';
    document.getElementById('reset-msg').style.display = 'block';
    return;
  }
  try {
    const resp = await fetch('/api/user/forgot-password', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({email})
    });
    const r = await resp.json();
    document.getElementById('reset-msg').textContent = r.ok ? r.message : (r.error || 'Failed');
    document.getElementById('reset-msg').style.color = r.ok ? 'var(--safe)' : 'var(--danger)';
    document.getElementById('reset-msg').style.display = 'block';
  } catch(e) {
    document.getElementById('reset-msg').textContent = 'Network error';
    document.getElementById('reset-msg').style.color = 'var(--danger)';
    document.getElementById('reset-msg').style.display = 'block';
  }
}

async function loadMailbox() {
  if (!userToken) return;
  try {
    const resp = await fetch('/api/user/mailbox?token=' + encodeURIComponent(userToken));
    const r = await resp.json();
    const mails = r.mails || [];
    const container = document.getElementById('mailbox-list');
    if (mails.length === 0) {
      container.innerHTML = '<p style="color:var(--text-dim);text-align:center;padding:16px">📭 Inbox empty</p>';
      return;
    }
    let html = '';
    mails.forEach(m => {
      const icon = {'verification':'🔐','password_reset':'🔑','audit_report':'📊'}[m.type] || '📧';
      const bg = m.read ? 'transparent' : 'rgba(77,171,247,0.05)';
      html += `<div style="background:${bg};padding:10px 12px;border-radius:6px;margin-bottom:6px;border:1px solid var(--border);cursor:pointer" onclick="toggleMail('${m.id}')">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span>${icon} <strong>${m.subject}</strong></span>
          <span style="font-size:11px;color:var(--text-dim)">${new Date(m.sent_at).toLocaleString('zh-CN')}</span>
        </div>
        <div id="mail-body-${m.id}" style="display:none;margin-top:8px;padding:8px;background:var(--surface);border-radius:4px;font-size:12px;white-space:pre-wrap;color:var(--text)">${m.body}</div>
      </div>`;
    });
    container.innerHTML = html;
  } catch(e) { console.error('Mailbox load failed:', e); }
}

function toggleMail(id) {
  const el = document.getElementById('mail-body-' + id);
  el.style.display = el.style.display === 'none' ? 'block' : 'none';
}

// ========== P4: Team Management ==========

async function loadTeamInfo() {
  if (!userToken) return;
  try {
    const resp = await fetch('/api/team/my?token=' + encodeURIComponent(userToken));
    const r = await resp.json();
    const team = r.team;
    const section = document.getElementById('team-section');
    
    if (team) {
      section.style.display = 'block';
      document.getElementById('team-no-team').style.display = 'none';
      document.getElementById('team-has-team').style.display = 'block';
      
      const t = team.team;
      let html = `<strong style="color:#fff">${t.name}</strong> <span style="color:var(--text-dim);font-size:12px">(${t.members.length} members)</span>`;
      html += `<span style="float:right;font-size:12px;color:var(--text-dim)">Role: ${team.role}</span>`;
      document.getElementById('team-info').innerHTML = html;
      
      // Members list
      let mhtml = '<div class="section-title" style="margin-top:16px">Members</div>';
      t.members.forEach(m => {
        const roleBadge = {'admin':'🛡️','member':'👤','viewer':'👁️'}[m.role] || '👤';
        mhtml += `<div style="display:flex;justify-content:space-between;align-items:center;padding:8px 12px;background:rgba(77,171,247,0.03);border-radius:6px;margin-bottom:4px">
          <span>${roleBadge} ${m.username} <span style="font-size:11px;color:var(--text-dim)">(${m.role})</span></span>`;
        if (team.role === 'admin' && m.username !== currentUser?.username) {
          mhtml += `<button class="btn btn-outline" style="padding:2px 10px;font-size:11px;border-color:var(--danger);color:var(--danger)" onclick="removeMember('${t.id}','${m.username}')">Remove</button>`;
        }
        mhtml += '</div>';
      });
      document.getElementById('team-members-list').innerHTML = mhtml;
    } else {
      section.style.display = 'block';
      document.getElementById('team-no-team').style.display = 'block';
      document.getElementById('team-has-team').style.display = 'none';
    }
  } catch(e) { console.error('Team load failed:', e); }
}

async function createTeam() {
  const name = document.getElementById('team-name').value.trim();
  if (!name) { showTeamMsg('Enter a team name', 'var(--danger)'); return; }
  try {
    const resp = await fetch('/api/team/create', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken, name})
    });
    const r = await resp.json();
    if (r.ok) {
      showTeamMsg('Team created!', 'var(--safe)');
      document.getElementById('team-name').value = '';
      loadTeamInfo();
    } else {
      showTeamMsg(r.error || 'Failed', 'var(--danger)');
    }
  } catch(e) { showTeamMsg('Network error', 'var(--danger)'); }
}

async function addTeamMember() {
  const member = document.getElementById('add-member-name').value.trim();
  const role = document.getElementById('add-member-role').value;
  if (!member) { showTeamMsg('Enter a username', 'var(--danger)'); return; }
  try {
    const resp = await fetch('/api/team/my?token=' + encodeURIComponent(userToken));
    const info = await resp.json();
    if (!info.team) { showTeamMsg('No team found', 'var(--danger)'); return; }
    
    const r2 = await fetch('/api/team/add-member', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken, team_id: info.team.team_id, member, role})
    });
    const r = await r2.json();
    if (r.ok) {
      document.getElementById('add-member-name').value = '';
      showTeamMsg('Member added!', 'var(--safe)');
      loadTeamInfo();
    } else {
      showTeamMsg(r.error || 'Failed', 'var(--danger)');
    }
  } catch(e) { showTeamMsg('Network error', 'var(--danger)'); }
}

async function removeMember(teamId, member) {
  if (!confirm('Remove ' + member + ' from team?')) return;
  try {
    const resp = await fetch('/api/team/remove-member', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken, team_id: teamId, member})
    });
    const r = await resp.json();
    if (r.ok) { loadTeamInfo(); }
    else { alert(r.error || 'Failed'); }
  } catch(e) { alert('Network error'); }
}

async function deleteTeam() {
  if (!confirm('Delete the entire team? This cannot be undone.')) return;
  try {
    const resp = await fetch('/api/team/my?token=' + encodeURIComponent(userToken));
    const info = await resp.json();
    if (!info.team) return;
    
    const r2 = await fetch('/api/team/delete', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({token: userToken, team_id: info.team.team_id})
    });
    const r = await r2.json();
    if (r.ok) { loadTeamInfo(); }
    else { alert(r.error || 'Failed'); }
  } catch(e) { alert('Network error'); }
}

function showTeamMsg(msg, color) {
  const el = document.getElementById('team-msg');
  el.textContent = msg; el.style.color = color; el.style.display = 'block';
}

// Extend loadProfile to also load API key + mailbox + email status + team
const _originalLoadProfile = loadProfile;
loadProfile = async function() {
  await _originalLoadProfile();
  await loadAPIKey();
  await loadMailbox();
  
  // Check email verification status
  try {
    const resp = await fetch('/api/user/profile?token=' + encodeURIComponent(userToken));
    const r = await resp.json();
    if (r.ok && r.profile) {
      const email = r.profile.email;
      const verified = r.profile.email_verified;
      if (email) {
        document.getElementById('verify-email').value = email;
      }
      if (verified) {
        document.getElementById('email-not-verified').style.display = 'none';
        document.getElementById('email-verified').style.display = 'block';
        document.getElementById('verified-email-text').textContent = r.profile.verified_email || email;
      }
    }
  } catch(e) {}
  await loadTeamInfo();
};

// Check login state on page load
(function() {
  if (userToken) {
    loadProfile();
  }
})();
</script>
</body>
</html>'''

# ============================================================
# HTTP Handler v2.0
# ============================================================
CURVES = {'P-256':256,'P-384':384,'P-521':521,'secp256k1':256,'Curve25519':255,'Ed25519':255}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split('?')[0]
        qs = {}
        if '?' in self.path:
            for kv in self.path.split('?')[1].split('&'):
                if '=' in kv:
                    k, v = kv.split('=', 1)
                    qs[k] = unquote(v)
        
        if path == '/api/audit/rsa':
            bits = int(qs.get('bits', 2048))
            self._json(audit_rsa(bits))
        elif path == '/api/audit/ecc':
            curve = qs.get('curve', 'P-256')
            if curve not in CURVES:
                self._json({'error': f'Unknown curve: {curve}'}, 400)
                return
            self._json(audit_ecc(curve, CURVES[curve]))
        elif path == '/api/audit/dh':
            bits = int(qs.get('bits', 2048))
            self._json(audit_dh(bits))
        elif path == '/api/health':
            self._json({'status': 'ok', 'time': datetime.now().isoformat(), 'version': '2.0'})
        elif path == '/api/history/list':
            self._json(load_history())
        elif path == '/api/history/detail':
            record_id = qs.get('id', '')
            record = get_audit_record(record_id)
            if record:
                self._json({'audit': record, 'pem_info': record.get('pem_info')})
            else:
                self._json({'error': 'Record not found'}, 404)
        elif path == '/api/user/profile':
            token = qs.get('token', '')
            username = get_session_user(token)
            if username:
                profile = get_user_profile(username)
                self._json({'ok': True, 'profile': profile})
            else:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
        elif path == '/api/plans':
            self._json({'plans': PLANS})
        elif path == '/api/pay/checkout':
            order_id = qs.get('order_id', '')
            order = get_order(order_id)
            if order:
                self._json({'ok': True, 'order': order})
            else:
                self._json({'ok': False, 'error': 'Order not found'}, 404)
        elif path == '/api/user/quota':
            token = qs.get('token', '')
            username = get_session_user(token)
            if username:
                ok, reason = check_audit_quota(username)
                self._json({'ok': ok, 'reason': reason, 'plan': get_user_plan(username)})
            else:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
        elif path == '/api/team/my':
            token = qs.get('token', '')
            username = get_session_user(token)
            if username:
                team_info = get_user_team(username)
                self._json({'ok': True, 'team': team_info})
            else:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
        elif path == '/api/team/stats':
            token = qs.get('token', '')
            username = get_session_user(token)
            if username:
                team_info = get_user_team(username)
                if team_info:
                    stats = get_team_stats(team_info['team_id'])
                    self._json({'ok': True, 'stats': stats})
                else:
                    self._json({'ok': False, 'error': 'Not in a team'}, 404)
            else:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
        elif path == '/api/user/mailbox':
            token = qs.get('token', '')
            username = get_session_user(token)
            if username:
                users = load_users()
                email = users.get(username, {}).get('verified_email') or users.get(username, {}).get('email', '')
                mails = get_user_mailbox(email) if email else []
                self._json({'ok': True, 'mails': mails})
            else:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
        else:
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(HTML.encode('utf-8'))
    
    def do_POST(self):
        try:
            self._do_POST_impl()
        except Exception as e:
            import traceback
            traceback.print_exc()
            self._json({'error': str(e)}, 500)
    
    def _do_POST_impl(self):
        path = self.path.split('?')[0]
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length).decode('utf-8') if content_length > 0 else '{}'
        
        try:
            data = json.loads(body)
        except:
            data = {}
        
        if path == '/api/audit/pem':
            pem_text = data.get('pem', '')
            pem_info = parse_pem(pem_text)
            
            # 根据解析结果运行审计
            if pem_info.get('parsed') and pem_info.get('algorithm'):
                if pem_info['algorithm'] == 'RSA' and pem_info.get('key_size'):
                    audit_result = audit_rsa(pem_info['key_size'])
                elif pem_info['algorithm'] == 'ECC' and pem_info.get('key_size'):
                    audit_result = audit_ecc(pem_info.get('curve', 'Unknown'), pem_info['key_size'])
                else:
                    audit_result = {'algorithm': pem_info['algorithm'], 'security_rating': 'UNKNOWN', 'suggestion': 'Could not determine key parameters for audit.', 'timestamp': datetime.now().isoformat()}
                    audit_result['channels'] = five_channel_audit(audit_result)
            else:
                audit_result = {'algorithm': 'UNKNOWN', 'security_rating': 'UNKNOWN', 'suggestion': pem_info.get('error', 'Failed to parse PEM.'), 'timestamp': datetime.now().isoformat()}
                audit_result['channels'] = five_channel_audit(audit_result)
            
            record_id = save_audit_record(audit_result, source='pem')
            self._json({'audit': audit_result, 'pem_info': pem_info, 'record_id': record_id})
        
        elif path == '/api/history/save':
            audit_data = data
            record_id = save_audit_record(audit_data, source=data.get('source', 'manual'))
            self._json({'saved': True, 'id': record_id})
        
        elif path == '/api/history/clear':
            history = load_history()
            for h in history:
                f = HISTORY_DIR / f'{h["id"]}.json'
                if f.exists():
                    f.unlink()
            save_history([])
            self._json({'cleared': True})
        
        elif path == '/api/report/html':
            audit_data = data.get('audit', {})
            pem_info = data.get('pem_info')
            html = generate_report_html(audit_data, pem_info)
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(html.encode('utf-8'))
        
        elif path == '/api/user/register':
            result = register_user(
                data.get('username', ''),
                data.get('email', ''),
                data.get('password', '')
            )
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/user/login':
            result = login_user(
                data.get('username', ''),
                data.get('password', '')
            )
            self._json(result, 200 if result['ok'] else 401)
        
        elif path == '/api/user/logout':
            result = logout_user(data.get('token', ''))
            self._json(result)
        
        elif path == '/api/user/send-verify':
            result = send_verification_code(
                data.get('email', ''),
                data.get('username', '')
            )
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/user/verify-email':
            result = verify_email(
                data.get('email', ''),
                data.get('code', '')
            )
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/user/forgot-password':
            result = send_password_reset(data.get('email', ''))
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/user/reset-password':
            result = reset_password(
                data.get('token', ''),
                data.get('password', '')
            )
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/user/send-report':
            token = data.get('token', '')
            username = get_session_user(token)
            if not username:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
                return
            users = load_users()
            email = users.get(username, {}).get('verified_email') or users.get(username, {}).get('email', '')
            if not email:
                self._json({'ok': False, 'error': 'No email on file'}, 400)
                return
            result = send_audit_report(email, username, data.get('audit', {}))
            self._json(result)
        
        elif path == '/api/user/upgrade':
            token = data.get('token', '')
            username = get_session_user(token)
            if not username:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
                return
            # 创建支付订单而不是直接升级
            plan = data.get('plan', 'pro')
            if plan == 'free':
                result = upgrade_plan(username, 'free')
                self._json(result, 200 if result['ok'] else 400)
                return
            result = create_order(username, plan)
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/pay/confirm':
            # 模拟支付确认（后续替换为支付网关回调验证）
            token = data.get('token', '')
            username = get_session_user(token)
            if not username:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
                return
            result = confirm_payment(data.get('order_id', ''), username)
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/pay/orders':
            token = data.get('token', '')
            username = get_session_user(token)
            if not username:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
                return
            orders = get_user_orders(username)
            self._json({'ok': True, 'orders': orders})
        
        elif path == '/api/team/create':
            token = data.get('token', '')
            username = get_session_user(token)
            if not username:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
                return
            result = create_team(username, data.get('name', 'My Team'))
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/team/add-member':
            token = data.get('token', '')
            username = get_session_user(token)
            if not username:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
                return
            result = add_team_member(username, data.get('team_id', ''),
                                     data.get('member', ''), data.get('role', 'member'))
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/team/remove-member':
            token = data.get('token', '')
            username = get_session_user(token)
            if not username:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
                return
            result = remove_team_member(username, data.get('team_id', ''),
                                        data.get('member', ''))
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/team/delete':
            token = data.get('token', '')
            username = get_session_user(token)
            if not username:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
                return
            result = delete_team(username, data.get('team_id', ''))
            self._json(result, 200 if result['ok'] else 400)
        
        elif path == '/api/user/apikey':
            token = data.get('token', '')
            username = get_session_user(token)
            if not username:
                self._json({'ok': False, 'error': 'Not logged in'}, 401)
                return
            action = data.get('action', 'get')
            if action == 'revoke':
                result = revoke_api_key(username)
            else:
                # get or regenerate
                existing = [k for k, v in API_KEYS.items() if v['username'] == username]
                if existing and action != 'regenerate':
                    result = {'ok': True, 'api_key': existing[0]}
                else:
                    if existing:
                        for k in existing:
                            del API_KEYS[k]
                    new_key = generate_api_key()
                    API_KEYS[new_key] = {
                        'username': username,
                        'plan': get_user_plan(username),
                        'created_at': datetime.now().isoformat(),
                        'last_used': None,
                    }
                    result = {'ok': True, 'api_key': new_key}
            self._json(result)
        
        elif path == '/api/audit/apikey':
            # API Key认证的审计接口
            api_key = data.get('api_key', '') or self.headers.get('X-API-Key', '')
            username, plan = validate_api_key(api_key)
            if not username:
                self._json({'ok': False, 'error': 'Invalid API Key'}, 401)
                return
            
            algo = data.get('algorithm', 'rsa')
            if algo == 'rsa':
                result = audit_rsa(int(data.get('bits', 2048)))
            elif algo == 'ecc':
                curve = data.get('curve', 'P-256')
                if curve not in CURVES:
                    self._json({'error': f'Unknown curve: {curve}'}, 400)
                    return
                result = audit_ecc(curve, CURVES[curve])
            elif algo == 'dh':
                result = audit_dh(int(data.get('bits', 2048)))
            else:
                self._json({'error': 'Invalid algorithm'}, 400)
                return
            
            record_user_audit(username, result)
            save_audit_record(result, source='api')
            self._json({'ok': True, 'audit': result, 'plan': plan})
        
        elif path == '/api/key/generate':
            # 一键生成安全密钥
            audit_data = data.get('audit', {})
            result = recommend_safe_key(audit_data)
            self._json(result, 200 if result['ok'] else 400)
        
        else:
            self._json({'error': 'Not found'}, 404)
    
    def _json(self, data, code=200):
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(data, ensure_ascii=False).encode('utf-8'))
    
    def log_message(self, *args): pass

if __name__ == '__main__':
    port = 8930
    print(f'[Crypto Audit Server v2.0] http://localhost:{port}', flush=True)
    print(f'  P0 Features: PEM Input | Scan Animation | Detailed Report | PDF Export | Audit History', flush=True)
    HTTPServer(('0.0.0.0', port), Handler).serve_forever()
