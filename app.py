#!/usr/bin/env python3
# PanCheck - 网盘分享链接失效检测 (stdlib only)
# 三态保守判定: alive / dead / unknown。只有拿到网盘官方接口的明确信号才判 dead,
# 验证码/限流/超时/未知响应一律 unknown,避免误杀。
import base64, hashlib, http.client, io, json, os, re, ssl, threading, time, urllib.request, urllib.parse, urllib.error, http.cookiejar
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from concurrent.futures import ThreadPoolExecutor, as_completed

UA = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36'}
TIMEOUT = 7  # 单次验活请求的读取超时(秒);盘搜搜索单独用 30s
CONNECT_TIMEOUT = 6  # 建连/握手超时:正常握手 <1s,6s 已留足余量;给太多会让个别坏链接拖住整批尾巴

_CTX = ssl.create_default_context()
_tls = threading.local()
def _conns():
    if not hasattr(_tls, 'conns'): _tls.conns = {}
    return _tls.conns

def http_req(url, data=None, headers=None, opener=None, form=False, timeout=None):
    h = dict(UA); h.update(headers or {})
    body = None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode(); h['Content-Type'] = 'application/x-www-form-urlencoded'
        elif isinstance(data, (dict, list)):
            body = json.dumps(data).encode(); h['Content-Type'] = 'application/json'
        else:
            body = data.encode()
    to = timeout or TIMEOUT
    if opener is not None:
        r = urllib.request.Request(url, data=body, headers=h)
        with opener.open(r, timeout=to) as resp:
            return resp.status, resp.read().decode('utf-8', 'ignore')
    p = urllib.parse.urlparse(url)
    port = p.port or (443 if p.scheme == 'https' else 80)
    key = (p.scheme, p.hostname, port)
    path = p.path or '/'
    if p.query: path += '?' + p.query
    method = 'POST' if data is not None else 'GET'
    conns = _conns()
    for attempt in (1, 2):
        conn = conns.get(key)
        if conn is None:
            if p.scheme == 'https':
                conn = http.client.HTTPSConnection(p.hostname, port, timeout=CONNECT_TIMEOUT, context=_CTX)
            else:
                conn = http.client.HTTPConnection(p.hostname, port, timeout=CONNECT_TIMEOUT)
            conns[key] = conn
        try:
            if conn.sock is None:
                conn.connect()
            conn.sock.settimeout(to)
            conn.request(method, path, body=body, headers=h)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status >= 400:
                raise urllib.error.HTTPError(url, resp.status, resp.reason, resp.headers, io.BytesIO(raw))
            return resp.status, raw.decode('utf-8', 'ignore')
        except urllib.error.HTTPError:
            raise
        except Exception as e:
            try: conn.close()
            except Exception: pass
            conns.pop(key, None)
            if attempt == 2: raise
            if 'handshake' in str(e) or 'timed out' in str(e):
                time.sleep(0.4)

def verdict(status, reason, title=''):
    return {'status': status, 'reason': reason, 'title': title}

# ---------- providers ----------
def check_quark_like(url, pwd, api, pr):
    m = re.search(r'/s/([A-Za-z0-9]+)', url)
    if not m: return verdict('unknown', '链接格式无法识别')
    try:
        s, b = http_req(api, {'pwd_id': m.group(1), 'passcode': pwd or ''})
        d = json.loads(b)
    except urllib.error.HTTPError as e:
        try:
            d = json.loads(e.read().decode('utf-8', 'ignore'))
        except Exception:
            return verdict('unknown', f'接口 HTTP {e.code}')
    except Exception as e:
        return verdict('unknown', f'网络错误: {e}')
    code = d.get('code'); msg = d.get('message', '')
    if code == 0:
        title = (d.get('data') or {}).get('share_name') or (d.get('data') or {}).get('title') or ''
        return verdict('alive', '分享正常', title)
    if code == 41006:
        return verdict('dead', '分享不存在')
    if '提取码' in msg or '密码' in msg:
        return verdict('alive', '链接有效，但提取码不对')
    if any(k in msg for k in ('失效', '过期', '取消', '删除', '违规', '封禁')):
        return verdict('dead', msg)
    return verdict('unknown', f'接口返回 code={code} {msg}')

def check_quark(url, pwd): return check_quark_like(url, pwd, 'https://drive-pc.quark.cn/1/clouddrive/share/sharepage/token?pr=ucpro&fr=pc', 'ucpro')
def check_uc(url, pwd):    return check_quark_like(url, pwd, 'https://pc-api.uc.cn/1/clouddrive/share/sharepage/token?pr=UCBrowser&fr=pc', 'UCBrowser')

def check_aliyun(url, pwd):
    m = re.search(r'/s/([A-Za-z0-9]+)', url)
    if not m: return verdict('unknown', '链接格式无法识别')
    try:
        s, b = http_req('https://api.aliyundrive.com/adrive/v3/share_link/get_share_by_anonymous', {'share_id': m.group(1)})
        d = json.loads(b)
        return verdict('alive', '分享正常', d.get('share_title') or d.get('share_name') or '')
    except urllib.error.HTTPError as e:
        try: d = json.loads(e.read().decode('utf-8', 'ignore'))
        except Exception: return verdict('unknown', f'接口 HTTP {e.code}')
        code = str(d.get('code', '')); msg = d.get('message', '')
        if 'NotFound' in code: return verdict('dead', '分享不存在')
        if 'Cancelled' in code or 'cancelled' in msg: return verdict('dead', '分享已被创建者取消')
        if 'Expire' in code: return verdict('dead', '分享已过期')
        if any(k in msg for k in ('expire', 'Expire', 'not found')) or '过期' in msg: return verdict('dead', msg)
        if 'pwd' in code.lower() or 'Password' in code: return verdict('alive', '链接有效，但提取码不对')
        return verdict('unknown', f'{code} {msg}')
    except Exception as e:
        return verdict('unknown', f'网络错误: {e}')

def check_baidu(url, pwd):
    m = re.search(r'/s/1?([A-Za-z0-9_-]+)', url)
    if m:
        surl = m.group(1)
    else:
        # 另一种常见形态:/share/init?surl=xxxx&pwd=yyyy,surl 已是 verify 接口要的原样
        q0 = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        cand = (q0.get('surl') or [''])[0]
        if not re.fullmatch(r'[A-Za-z0-9_-]+', cand or ''):
            return verdict('unknown', '链接格式无法识别')
        surl = cand
    if not pwd:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        pwd = (q.get('pwd') or [''])[0]
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    try:
        http_req(url, opener=opener)
    except urllib.error.HTTPError as e:
        if e.code == 404: return verdict('dead', '分享页面不存在')
    except Exception:
        pass
    t = int(time.time() * 1000)
    try:
        s, b = http_req(f'https://pan.baidu.com/share/verify?surl={surl}&t={t}&channel=chunlei&web=1&app_id=250528&clienttype=0',
                        {'pwd': pwd or '', 'vcode': '', 'vcode_str': ''}, opener=opener, form=True,
                        headers={'Referer': 'https://pan.baidu.com/'})
        d = json.loads(b); errno = d.get('errno')
    except Exception as e:
        return verdict('unknown', f'检测失败: {e}')
    if errno == 0: return verdict('alive', '分享正常，提取码正确')
    if errno in (-9, -12): return verdict('alive', '链接有效，但提取码不对')
    if errno == 105: return verdict('dead', '分享不存在或已失效')
    if errno == 2: return verdict('unknown', '百度要求验证码，暂时无法判定')
    return verdict('unknown', f'百度返回 errno={errno}')

def check_115(url, pwd):
    m = re.search(r'/s/([A-Za-z0-9]+)', url)
    if not m: return verdict('unknown', '链接格式无法识别')
    if not pwd:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        pwd = (q.get('password') or q.get('pwd') or [''])[0]
    try:
        s, b = http_req(f'https://webapi.115.com/share/snap?share_code={m.group(1)}&receive_code={pwd or ""}')
        d = json.loads(b)
    except Exception as e:
        return verdict('unknown', f'网络错误: {e}')
    if d.get('state'):
        data = d.get('data') or {}
        return verdict('alive', '分享正常', data.get('share_title', '') if isinstance(data, dict) else '')
    errno = d.get('errno'); err = d.get('error', '')
    if errno in (4100009, 4100010): return verdict('dead', err or '链接已失效')
    if errno == 990002: return verdict('dead', '分享不存在')
    if errno == 4100012: return verdict('alive', '链接有效，需要访问码')
    if any(k in str(err) for k in ('失效', '取消', '删除', '不存在')): return verdict('dead', err)
    return verdict('unknown', f'115 返回 errno={errno} {err}')

def check_123(url, pwd):
    m = re.search(r'/s/([A-Za-z0-9_-]+)', url) or re.search(r'123pan/(?:[A-Za-z0-9_-]+/)?([A-Za-z0-9_-]+)', url)
    if not m: return verdict('unknown', '链接格式无法识别')
    key = m.group(1)
    if '123pan/' in url and '/s/' not in url:
        parts = url.rstrip('/').split('/'); key = parts[-1].split('?')[0]
    try:
        s, b = http_req(f'https://api.123pan.cn/api/share/info?shareKey={urllib.parse.quote(key)}')
        d = json.loads(b)
    except Exception as e:
        return verdict('unknown', f'网络错误: {e}')
    if d.get('code') == 0 and d.get('data'):
        return verdict('alive', '分享正常', d['data'].get('ShareName', ''))
    msg = d.get('message', '')
    if d.get('code') == 5104 or '失效' in msg: return verdict('dead', msg or '分享链接已失效')
    return verdict('unknown', f"123 返回 code={d.get('code')} {msg}")

def check_tianyi(url, pwd):
    m = re.search(r'/t/([A-Za-z0-9]+)', url)
    if m:
        code = m.group(1)
    else:
        # 另一种常见形态:/web/share?code=xxxx,code 在查询参数里
        q0 = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        cand = (q0.get('code') or [''])[0]
        if not re.fullmatch(r'[A-Za-z0-9]+', cand or ''):
            return verdict('unknown', '链接格式无法识别')
        code = cand
    try:
        s, b = http_req(f'https://cloud.189.cn/api/open/share/getShareInfoByCodeV2.action?shareCode={code}')
    except urllib.error.HTTPError as e:
        b = e.read().decode('utf-8', 'ignore')
        cm = re.search(r'<code>([^<]+)</code>', b)
        code = cm.group(1) if cm else ''
        if 'NotFound' in code or 'Notfound' in code: return verdict('dead', '分享不存在')
        if code == 'ShareAuditNotPass': return verdict('dead', '分享审核未通过（已被平台封禁）')
        return verdict('unknown', f'天翼返回 {code or e.code}')
    except Exception as e:
        return verdict('unknown', f'网络错误: {e}')
    if '<shareVO>' in b:
        # 有效分享返回的是 XML shareVO(带 fileId/fileName),不是 JSON
        fm = re.search(r'<fileName>([^<]*)</fileName>', b)
        return verdict('alive', '分享正常', fm.group(1) if fm else '')
    if '<error>' in b:
        cm = re.search(r'<code>([^<]+)</code>', b)
        ecode = cm.group(1) if cm else ''
        if 'NotFound' in ecode: return verdict('dead', '分享不存在')
        if ecode == 'ShareAuditNotPass': return verdict('dead', '分享审核未通过（已被平台封禁）')
        return verdict('unknown', f'天翼返回 {ecode}')
    try:
        d = json.loads(b)
        if d.get('res_code') == 0:
            info = d.get('shareInfo') or {}
            return verdict('alive', '分享正常', info.get('shareName', ''))
        msg = str(d.get('res_message', ''))
        if '不存在' in msg or '失效' in msg: return verdict('dead', msg)
        return verdict('unknown', msg or '未知响应')
    except Exception:
        return verdict('unknown', '未知响应格式')

XL_CID, XL_CVER, XL_PKG, XL_DEV = 'ZUBzD9J_XPXfn7f7', '1.10.0.2633', 'com.xunlei.browser', '5505bd0cab8c9469b98e5891d9fb3e0d'
XL_SALTS = ['uWRwO7gPfdPB/0NfPtfQO+71', 'F93x+qPluYy6jdgNpq+lwdH1ap6WOM+nfz8/V', '0HbpxvpXFsBK5CoTKam',
            'dQhzbhzFRcawnsZqRETT9AuPAJ+wTQso82mRv', 'SAH98AmLZLRa6DB2u68sGhyiDh15guJpXhBzI', 'unqfo7Z64Rie9RNHMOB',
            '7yxUdFADp3DOBvXdz0DPuKNVT35wqa5z0DEyEvf', 'RBG', 'ThTWPG5eC0UBqlbQ+04nZAptqGCdpv9o55A']

_xl_cache = {'v': None, 'ts': 0.0}
_xl_lock = threading.Lock()
def xunlei_captcha_token():
    if _xl_cache['v'] and time.time() - _xl_cache['ts'] < 300:
        return _xl_cache['v']
    with _xl_lock:
        if _xl_cache['v'] and time.time() - _xl_cache['ts'] < 300:
            return _xl_cache['v']
        v = _xunlei_token_fresh()
        _xl_cache['v'] = v; _xl_cache['ts'] = time.time()
        return v

def _xunlei_token_fresh():
    """迅雷风控的设备签名流程(参数与签名算法同盘搜 check_service 的公开实现):
    先向 shield/captcha/init 换一个 captcha_token,多数时候直接下发、不弹交互验证。"""
    ts = str(int(time.time() * 1000))
    content = XL_CID + XL_CVER + XL_PKG + XL_DEV + ts
    for part in XL_SALTS:
        content = hashlib.md5((content + part).encode()).hexdigest()
    body = {'action': 'get:/drive/v1/share', 'captcha_token': '', 'client_id': XL_CID, 'device_id': XL_DEV,
            'meta': {'timestamp': ts, 'captcha_sign': '1.' + content, 'client_version': XL_CVER, 'package_name': XL_PKG},
            'redirect_uri': 'xlaccsdk01://xunlei.com/callback?state=harbor'}
    s, b = http_req('https://xluser-ssl.xunlei.com/v1/shield/captcha/init', body,
                    headers={'x-device-id': XL_DEV, 'x-client-id': XL_CID, 'x-client-version': XL_CVER})
    d = json.loads(b)
    if d.get('url'):
        raise ValueError('captcha required')
    return d.get('captcha_token', '')

def check_xunlei(url, pwd):
    m = re.search(r'/s/([A-Za-z0-9_-]+)', url)
    if not m: return verdict('unknown', '链接格式无法识别')
    if not pwd:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        pwd = (q.get('pwd') or [''])[0]
    try:
        token = xunlei_captcha_token()
    except Exception:
        token = ''
    hdr = {'x-client-id': XL_CID, 'x-device-id': XL_DEV, 'Origin': 'https://pan.xunlei.com', 'Referer': 'https://pan.xunlei.com/'}
    if token: hdr['x-captcha-token'] = token
    api = ('https://api-pan.xunlei.com/drive/v1/share?share_id=%s&pass_code=%s&limit=100'
           '&pass_code_token=&page_token=&thumbnail_size=SIZE_SMALL') % (urllib.parse.quote(m.group(1)), urllib.parse.quote(pwd or ''))
    try:
        s, b = http_req(api, headers=hdr)
        d = json.loads(b)
    except urllib.error.HTTPError as e:
        if e.code in (403, 404): return verdict('dead', '链接失效')
        try: d = json.loads(e.read().decode('utf-8', 'ignore'))
        except Exception: return verdict('unknown', f'接口 HTTP {e.code}')
    except Exception as e:
        return verdict('unknown', f'网络错误: {e}')
    status = d.get('share_status', ''); stext = d.get('share_status_text', '')
    err = (d.get('error') or '') + ' ' + (d.get('error_description') or '')
    files = d.get('files') or []
    title = d.get('share_name') or (files[0].get('name', '') if files and isinstance(files[0], dict) else '')
    if status == 'OK':
        return verdict('alive', '分享正常', title)
    if d.get('share_id') or d.get('share_name') or d.get('file_count'):
        return verdict('alive', '分享正常', title)
    low = err.lower()
    if 'pass_code' in low or '提取码' in err or '密码' in err or 'pass_code' in status.lower() or '提取码' in stext or '密码' in stext:
        return verdict('alive', '链接有效，但提取码不对')
    if status:
        if any(k in (stext + status) for k in ('不存在', '失效', '过期', 'deleted', 'not found')):
            return verdict('dead', stext or '分享已失效')
        return verdict('dead', stext or f'分享状态: {status}')
    if d.get('error_code') or d.get('error'):
        if any(k in err for k in ('参数错误', '不存在', '失效', '过期', 'not found')):
            return verdict('dead', err.strip() or '链接失效')
        return verdict('unknown', err.strip() or '无法确认链接状态')
    return verdict('unknown', '无法确认链接状态')

def check_guangya(url, pwd):
    m = re.search(r'/s/([A-Za-z0-9_-]+)', url)
    if not m: return verdict('unknown', '链接格式无法识别')
    api = 'https://api.guangyapan.com/nd.bizuserres.s'
    hdr = {'Origin': 'https://www.guangyapan.com', 'Referer': 'https://www.guangyapan.com/'}
    try:
        s, b = http_req(f'{api}/v1/get_share_access_token', {'shareId': m.group(1)}, headers=hdr)
        d = json.loads(b)
    except Exception as e:
        return verdict('unknown', f'网络错误: {e}')
    data = d.get('data') if isinstance(d.get('data'), dict) else {}
    token = data.get('accessToken') or ''
    msg = d.get('msg', '')
    if not token:
        if any(k in msg for k in ('错误', '失效', '过期', '取消', '不存在', '违规', '删除')):
            return verdict('dead', msg or '分享已失效')
        if any(k in msg for k in ('提取码', '访问码', '密码')):
            return verdict('alive', '链接有效，但需要访问码')
        return verdict('unknown', f'光鸭返回: {msg or d.get("code")}')
    try:
        s, b = http_req(f'{api}/v1/get_share_page_files_list',
                        {'pageSize': 50, 'accessToken': token, 'parentId': '', 'orderBy': 0, 'sortType': 0}, headers=hdr)
        d2 = json.loads(b)
        lst = ((d2.get('data') or {}).get('list')) or []
    except Exception as e:
        return verdict('unknown', f'列表获取失败: {e}')
    if lst:
        return verdict('alive', '分享正常', lst[0].get('fileName', ''))
    return verdict('unknown', '分享存在，但文件列表为空')

# ---------- 移动云盘:接口报文是 AES-128-CBC 加密的,标准库没有 AES,这里带一份纯 Python 实现(已过 FIPS-197 向量) ----------
def _aes_tables():
    exp, log = [0]*512, [0]*256
    x = 1
    for i in range(255):
        exp[i] = x; log[x] = i
        x ^= (((x << 1) & 0xFF) ^ (0x1B if x & 0x80 else 0)); x &= 0xFF
    for i in range(255, 512): exp[i] = exp[i-255]
    sb = []
    for a in range(256):
        iv = 0 if a == 0 else exp[255 - log[a]]
        s = iv ^ ((iv << 1 | iv >> 7) & 0xFF) ^ ((iv << 2 | iv >> 6) & 0xFF) ^ ((iv << 3 | iv >> 5) & 0xFF) ^ ((iv << 4 | iv >> 4) & 0xFF) ^ 0x63
        sb.append(s & 0xFF)
    isb = [0]*256
    for i, v in enumerate(sb): isb[v] = i
    return sb, isb
_AES_SB, _AES_ISB = _aes_tables()
_AES_RCON = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54]
def _aes_xt(a): return ((a << 1) & 0xFF) ^ (0x1B if a & 0x80 else 0)
def _aes_mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a = _aes_xt(a); b >>= 1
    return r
def _aes_rk(key):
    w = list(key)
    for i in range(4, 44):
        t = w[4*(i-1):4*i]
        if i % 4 == 0:
            t = [_AES_SB[t[1]] ^ _AES_RCON[i//4 - 1], _AES_SB[t[2]], _AES_SB[t[3]], _AES_SB[t[0]]]
        w += [w[4*(i-4)+j] ^ t[j] for j in range(4)]
    return [w[16*r:16*r+16] for r in range(11)]
def _aes_shift(s, inv=False):
    o = [0]*16
    for r in range(4):
        for c in range(4):
            src = (c - r) % 4 if inv else (c + r) % 4
            o[r + 4*c] = s[r + 4*src]
    return o
def _aes_mix(s, inv=False):
    o = [0]*16
    for c in range(4):
        a, b, cc, d = s[4*c:4*c+4]
        if not inv:
            o[4*c] = _aes_mul(a,2) ^ _aes_mul(b,3) ^ cc ^ d
            o[4*c+1] = a ^ _aes_mul(b,2) ^ _aes_mul(cc,3) ^ d
            o[4*c+2] = a ^ b ^ _aes_mul(cc,2) ^ _aes_mul(d,3)
            o[4*c+3] = _aes_mul(a,3) ^ b ^ cc ^ _aes_mul(d,2)
        else:
            o[4*c] = _aes_mul(a,14) ^ _aes_mul(b,11) ^ _aes_mul(cc,13) ^ _aes_mul(d,9)
            o[4*c+1] = _aes_mul(a,9) ^ _aes_mul(b,14) ^ _aes_mul(cc,11) ^ _aes_mul(d,13)
            o[4*c+2] = _aes_mul(a,13) ^ _aes_mul(b,9) ^ _aes_mul(cc,14) ^ _aes_mul(d,11)
            o[4*c+3] = _aes_mul(a,11) ^ _aes_mul(b,13) ^ _aes_mul(cc,9) ^ _aes_mul(d,14)
    return o
def _aes_enc(key, blk):
    rk = _aes_rk(key)
    s = [x ^ k for x, k in zip(blk, rk[0])]
    for rnd in range(1, 10):
        s = _aes_mix(_aes_shift([_AES_SB[x] for x in s]))
        s = [x ^ k for x, k in zip(s, rk[rnd])]
    s = _aes_shift([_AES_SB[x] for x in s])
    return bytes(x ^ k for x, k in zip(s, rk[10]))
def _aes_dec(key, blk):
    rk = _aes_rk(key)
    s = [x ^ k for x, k in zip(blk, rk[10])]
    for rnd in range(9, 0, -1):
        s = [_AES_ISB[x] for x in _aes_shift(s, inv=True)]
        s = [x ^ k for x, k in zip(s, rk[rnd])]
        s = _aes_mix(s, inv=True)
    s = [_AES_ISB[x] for x in _aes_shift(s, inv=True)]
    return bytes(x ^ k for x, k in zip(s, rk[0]))
_MOBILE_KEY = b'PVGDwmcvfs1uV3d1'
def _mobile_enc(obj):
    raw = json.dumps(obj, separators=(',', ':')).encode()
    pad = 16 - len(raw) % 16
    raw += bytes([pad]) * pad
    iv = os.urandom(16)
    out, prev = b'', iv
    for i in range(0, len(raw), 16):
        blk = bytes(a ^ b for a, b in zip(raw[i:i+16], prev))
        enc = _aes_enc(_MOBILE_KEY, blk)
        out += enc; prev = enc
    return base64.b64encode(iv + out).decode()
def _mobile_dec(b64):
    data = base64.b64decode(b64)
    iv, body = data[:16], data[16:]
    if len(body) % 16: raise ValueError('bad len')
    out, prev = b'', iv
    for i in range(0, len(body), 16):
        dec = _aes_dec(_MOBILE_KEY, body[i:i+16])
        out += bytes(a ^ b for a, b in zip(dec, prev)); prev = body[i:i+16]
    return out[:-out[-1]].decode('utf-8', 'replace')

def check_mobile(url, pwd):
    m = (re.search(r'yun\.139\.com/shareweb/#/w/i/([^&/?#]+)', url)
         or re.search(r'caiyun\.139\.com/w/i/([^&/?#]+)', url)
         or re.search(r'caiyun\.139\.com/m/i\?([^&/?#]+)', url)
         or re.search(r'caiyun\.feixin\.10086\.cn/([^&/?#]+)', url))
    if not m: return verdict('unknown', '链接格式无法识别')
    payload = {'getOutLinkInfoReq': {'account': '', 'linkID': m.group(1), 'passwd': pwd or '', 'caSrt': 1, 'coSrt': 1, 'srtDr': 0, 'bNum': 1, 'pCaID': 'root', 'eNum': 200},
               'commonAccountInfo': {'account': '', 'accountType': 1}}
    hdr = {'Content-Type': 'application/json', 'hcy-cool-flag': '1', 'x-deviceinfo': '||3|12.27.0|chrome|131.0.0.0|5c7c68368f048245e1ce47f1c0f8f2d0||windows 10|1536X695|zh-CN|||'}
    try:
        s, b = http_req('https://share-kd-njs.yun.139.com/yun-share/richlifeApp/devapp/IOutLink/getOutLinkInfoV6',
                        _mobile_enc(payload), hdr)
        d = json.loads(_mobile_dec(b.strip()))
    except Exception:
        return verdict('unknown', '接口请求失败')
    code, desc = str(d.get('resultCode', '')), str(d.get('desc') or '')
    data = d.get('data')
    if code == '0' and data:
        return verdict('alive', '分享正常', str(data.get('lkName') or ''))
    if any(k in desc for k in ('提取码', '访问码')) or '密码' in desc:
        return verdict('alive', '链接有效,但提取码不对', '', note='locked')
    if any(k in desc for k in ('失效', '不存在', '过期', '取消', '删除')):
        return verdict('dead', desc[:40])
    if code == '200000727':
        return verdict('dead', '外链不存在/已被分享者取消')
    return verdict('unknown', (desc or '未知响应')[:40])

def check_pikpak(url, pwd):
    # PikPak 分享接口强制 captcha 令牌(且令牌签名由其网页端生成),无法匿名判定;识别出来如实报未知
    return verdict('unknown', 'PikPak 需验证码校验,暂无法匿名检测')

PROVIDERS = [
    ('quark',  ('pan.quark.cn', 'pan.qoark.cn'), check_quark),
    ('uc',     ('drive.uc.cn',), check_uc),
    ('aliyun', ('alipan.com', 'aliyundrive.com'), check_aliyun),
    ('baidu',  ('pan.baidu.com', 'yun.baidu.com'), check_baidu),
    ('115',    ('115.com', '115cdn.com', 'anxia.com'), check_115),
    ('123',    ('123pan.com', '123pan.cn', '123684.com', '123865.com'), check_123),
    ('tianyi', ('cloud.189.cn', 'h5.cloud.189.cn'), check_tianyi),
    ('xunlei', ('pan.xunlei.com',), check_xunlei),
    ('guangya', ('guangyapan.com',), check_guangya),
    ('mobile', ('yun.139.com', 'caiyun.139.com', 'caiyun.feixin.10086.cn'), check_mobile),
    ('pikpak', ('mypikpak.com',), check_pikpak),
]
NAMES = {'quark':'夸克','uc':'UC','aliyun':'阿里','baidu':'百度','115':'115','123':'123云盘','tianyi':'天翼','xunlei':'迅雷','guangya':'光鸭','mobile':'移动','pikpak':'PikPak','magnet':'磁力','other':'其他'}

def detect_provider(url):
    if url.startswith('magnet:'): return 'magnet', None
    host = urllib.parse.urlparse(url).netloc.lower()
    for name, hosts, fn in PROVIDERS:
        if any(host == h or host.endswith('.' + h) for h in hosts):
            return name, fn
    return 'other', None

URL_RE = re.compile(r'(?:https?://[^\s<>"\'，。；、）】]+|magnet:\?[^\s<>"\']+)')
PWD_NEAR_RE = re.compile(r'(?:提取码|访问码|密码|pwd|password)\s*[:：]?\s*([A-Za-z0-9]{4,8})', re.I)

def extract_links(text):
    out, seen = [], set()
    for m in URL_RE.finditer(text or ''):
        url = m.group(0).rstrip(').,;')
        if url in seen: continue
        seen.add(url)
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        pwd = (q.get('pwd') or q.get('password') or [''])[0]
        if not pwd:
            window = text[m.end():m.end()+40]
            pm = PWD_NEAR_RE.search(window)
            if pm: pwd = pm.group(1)
        out.append({'url': url, 'password': pwd})
    return out

def check_one(item):
    url = item['url'].strip(); pwd = item.get('password', '') or ''
    provider, fn = detect_provider(url)
    base = {'url': url, 'provider': provider, 'provider_name': NAMES.get(provider, provider)}
    if provider == 'magnet':
        base.update(verdict('unknown', '磁力链接没有失效概念，无法检测')); return base
    if fn is None:
        base.update(verdict('unknown', '暂不支持该网盘')); return base
    try:
        base.update(fn(url, pwd))
    except Exception as e:
        base.update(verdict('unknown', f'检测异常: {e}'))
    return base

PANSOU_ENABLED = os.environ.get('PANCHECK_PANSOU', 'on').lower() != 'off'
_rl_lock = threading.Lock()
_rl_hits = {}
def rl_allow(ip, limit=10, window=3600):
    now = time.time()
    with _rl_lock:
        q = [t for t in _rl_hits.get(ip, []) if now - t < window]
        if len(q) >= limit:
            _rl_hits[ip] = q
            return False
        q.append(now)
        _rl_hits[ip] = q
        return True

def run_checks(items):
    results, _ = run_checks_cached(items)
    return results

# ---------- 结果缓存 + 死链黑名单 ----------
# 键 = scheme://host/path(去掉查询参数,分享的身份在路径里)。
# dead 永久保存(黑名单,永不过期);alive/unknown 缓存 48 小时。
STORE_PATH = os.environ.get('PANCHECK_STORE') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'checkstore.json')
CACHE_TTL = 48 * 3600
# 判定逻辑版本:改任何一家的判定就 +1,旧版存下的非 dead 结果自动作废重验(dead 黑名单不受影响,永久有效)
CHECKS_VERSION = 5
_store = {}
_store_lock = threading.Lock()
_store_dirty_at = 0.0

def store_key(url):
    p = urllib.parse.urlparse(url.strip())
    key = f'{p.scheme}://{p.netloc.lower()}{p.path}'
    # 百度 /share/init?surl=、天翼 /web/share?code= 形态的身份在查询参数里,不并入就会把这类链接全撞成同一条
    tail = p.path.rstrip('/')
    if tail.endswith('/init'):  # /share/init 与 /wap/init 都是这种形态,统一按 surl 归一(同一分享两种形态共用缓存)
        surl = (urllib.parse.parse_qs(p.query).get('surl') or [''])[0]
        if surl:
            key = f'{p.scheme}://{p.netloc.lower()}/init?surl={surl}'
    elif tail.endswith('/web/share'):
        code = (urllib.parse.parse_qs(p.query).get('code') or [''])[0]
        if code:
            key += f'?code={code}'
    return key

def store_load():
    global _store
    try:
        with open(STORE_PATH, encoding='utf-8') as f:
            _store = json.load(f)
    except Exception:
        _store = {}

_flush_lock = threading.Lock()
def store_flush(force=False):
    global _store_dirty_at
    if not _flush_lock.acquire(blocking=False):
        return
    try:
        now = time.time()
        if not force and now - _store_dirty_at < 5:
            return
        _store_dirty_at = now
        try:
            os.makedirs(os.path.dirname(STORE_PATH), exist_ok=True)
            tmp = STORE_PATH + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(_store, f, ensure_ascii=False)
            os.replace(tmp, STORE_PATH)
        except Exception:
            pass
    finally:
        _flush_lock.release()

def store_get(url):
    """命中返回结果 dict(带 cached 标记);dead 永不过期,其余 48h。"""
    e = _store.get(store_key(url))
    if not e:
        return None
    if e['s'] != 'dead':
        if time.time() - e['ts'] > CACHE_TTL:
            return None
        if e.get('v', 1) != CHECKS_VERSION:
            return None
    return {'status': e['s'], 'reason': e['r'], 'title': e.get('t', ''), 'cached': True}

def store_prune():
    """非 dead 条目超过 7 天就清掉(48h 后本来就要重验,留着只占地方);dead 永久保留(黑名单)。"""
    cutoff = time.time() - 7 * 86400
    with _store_lock:
        for k in [k for k, e in _store.items() if e['s'] != 'dead' and e['ts'] < cutoff]:
            del _store[k]

def store_is_dead(url):
    e = _store.get(store_key(url))
    return bool(e and e['s'] == 'dead')

def store_put(url, result):
    with _store_lock:
        _store[store_key(url)] = {'s': result['status'], 'r': result['reason'], 't': result.get('title', ''), 'ts': time.time(), 'v': CHECKS_VERSION}
    store_flush()

PROV_CAPS = {'baidu': 10, 'xunlei': 10, 'guangya': 12, 'quark': 16, 'uc': 16}

def run_checks_cached(items, on_result=None):
    """先查缓存/黑名单,只把没查过的送去实测;返回 (results, from_cache 数)。"""
    items = items[:200]
    results = [None] * len(items)
    todo = []
    from_cache = 0
    for i, it in enumerate(items):
        hit = store_get(it['url'])
        # 自愈:以前某网盘还不支持/某形态还不认时存下的"不支持/无法识别",如今能验了就别再喂缓存
        if hit and hit['reason'] in ('暂不支持该网盘', '链接格式无法识别') and detect_provider(it['url'])[1] is not None:
            hit = None
        if hit:
            provider, _fn = detect_provider(it['url'])
            r = {'url': it['url'], 'provider': provider, 'provider_name': NAMES.get(provider, provider)}
            r.update(hit)
            results[i] = r
            from_cache += 1
            if on_result: on_result(r)
        else:
            todo.append(i)
    if todo:
        # 按网盘分组,每组一个独立线程池按自己的并发上限跑:慢网盘不再堵住快网盘
        groups = {}
        for i in todo:
            groups.setdefault(detect_provider(items[i]['url'])[0], []).append(i)
        emit_lock = threading.Lock()
        def run_group(provider, idxs):
            with ThreadPoolExecutor(max_workers=PROV_CAPS.get(provider, 20)) as ex:
                futs = {ex.submit(check_one, items[i]): i for i in idxs}
                for fut in as_completed(futs):
                    i = futs[fut]
                    r = fut.result()
                    results[i] = r
                    store_put(r['url'], r)
                    if on_result:
                        with emit_lock: on_result(r)
        with ThreadPoolExecutor(max_workers=len(groups)) as gex:
            list(gex.map(lambda kv: run_group(kv[0], kv[1]), groups.items()))
        store_prune()
        store_flush(force=True)
    return results, from_cache

store_load()

# ---------- PanSou bridge ----------
PANSOU = os.environ.get('PANSOU_URL', 'http://host.docker.internal:8085')
_ps_cache = {}
_ps_lock = threading.Lock()
def pansou_search(kw):
    with _ps_lock:
        e = _ps_cache.get(kw)
        if e and time.time() - e[0] < 600:
            return e[1]
    s, b = http_req(f'{PANSOU}/api/search', {'kw': kw, 'res': 'merge'},
                    headers={'Content-Type': 'application/json'}, timeout=30)
    d = json.loads(b)
    with _ps_lock:
        _ps_cache[kw] = (time.time(), d)
        if len(_ps_cache) > 32:
            _ps_cache.pop(next(iter(_ps_cache)))
    return d

# ---------- HTTP server ----------
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def ndjson_open(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ndjson; charset=utf-8')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('X-Accel-Buffering', 'no')
        self.end_headers()
    def ndjson(self, obj):
        try:
            self.wfile.write((json.dumps(obj, ensure_ascii=False) + '\n').encode())
            self.wfile.flush()
        except Exception:
            pass
    def do_GET(self):
        if self.path == '/api/health':
            self.send_json({'status': 'ok', 'providers': list(NAMES.keys()), 'pansou': PANSOU_ENABLED}); return
        if self.path in ('/', '/index.html'):
            body = HTML.encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers(); self.wfile.write(body); return
        self.send_json({'error': 'not found'}, 404)
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        try: payload = json.loads(self.rfile.read(n) or b'{}')
        except Exception: payload = {}
        if self.path == '/api/check':
            items = []
            if payload.get('text'): items = extract_links(payload['text'])
            for it in payload.get('links', []) or []:
                if isinstance(it, str): items.append({'url': it, 'password': ''})
                elif isinstance(it, dict) and it.get('url'): items.append(it)
            if not items: self.send_json({'error': '没有识别到链接'}, 400); return
            if payload.get('stream'):
                self.ndjson_open()
                self.ndjson({'type': 'meta', 'total': min(len(items), 200)})
                stats = {'alive': 0, 'dead': 0, 'unknown': 0}
                def cb(r):
                    stats[r['status']] += 1
                    self.ndjson({'type': 'result', 'result': r})
                _res, from_cache = run_checks_cached(items, on_result=cb)
                self.ndjson({'type': 'done', 'stats': stats, 'from_cache': from_cache})
                return
            results, from_cache = run_checks_cached(items)
            stats = {k: sum(1 for r in results if r['status'] == k) for k in ('alive', 'dead', 'unknown')}
            self.send_json({'total': len(results), 'stats': stats, 'from_cache': from_cache, 'results': results}); return
        if self.path == '/api/pansou-check':
            if not PANSOU_ENABLED:
                self.send_json({'error': '在线体验版不开放关键词检测(保护盘搜服务),请使用粘贴检测,或自部署后开启'}, 403); return
            ip = self.headers.get('CF-Connecting-IP') or (self.headers.get('X-Forwarded-For') or self.client_address[0]).split(',')[0].strip()
            if not rl_allow(ip):
                self.send_json({'error': '关键词检测调用太频繁(每个 IP 每小时上限 10 次),请稍后再试'}, 429); return
            kw = (payload.get('kw') or '').strip()
            if not kw: self.send_json({'error': '缺少关键词'}, 400); return
            try:
                d = pansou_search(kw)
                merged = (d.get('data') or {}).get('merged_by_type') or {}
            except Exception as e:
                self.send_json({'error': f'盘搜调用失败: {e}'}, 502); return
            try:
                days = int(payload.get('days', 90))
            except Exception:
                days = 90
            items, meta = [], {}
            seen_keys = set()
            for t, arr in merged.items():
                for it in arr:
                    k = store_key(it['url'])
                    if k in seen_keys: continue
                    seen_keys.add(k)
                    items.append({'url': it['url'], 'password': it.get('password', ''), 'datetime': it.get('datetime', '')})
                    meta[it['url']] = {'note': it.get('note', ''), 'type': t}
            found = len(items)
            # 1) 时间过滤:默认只验最近 days 天的(无时间戳的保留,不误杀);老链接存活率太低,不陪跑
            filtered_old = 0
            if days and days > 0:
                cutoff = time.time() - days * 86400
                kept = []
                for it in items:
                    ts = None
                    if it.get('datetime'):
                        try:
                            ts = datetime.fromisoformat(str(it['datetime']).replace('Z', '+00:00')).timestamp()
                        except Exception:
                            ts = None
                    if ts is not None and ts < cutoff:
                        filtered_old += 1
                    else:
                        kept.append(it)
                items = kept
            # 2) 死链黑名单:以前验过确认死的,直接剔除,不展示不重验
            before = len(items)
            items = [it for it in items if not store_is_dead(it['url'])]
            filtered_dead = before - len(items)
            # 可检测的网盘排前面,磁力/其他排最后,保证 200 条上限先花在能判定的链接上
            items.sort(key=lambda it: 1 if (it['url'].startswith('magnet:') or detect_provider(it['url'])[1] is None) else 0)
            if payload.get('stream'):
                self.ndjson_open()
                self.ndjson({'type': 'meta', 'total': min(len(items), 200), 'found': found, 'filtered_old': filtered_old, 'filtered_dead': filtered_dead})
                stats = {'alive': 0, 'dead': 0, 'unknown': 0}
                from_cache = 0
                if items:
                    def cb(r):
                        r = dict(r); r['note'] = meta.get(r['url'], {}).get('note', '')
                        stats[r['status']] += 1
                        self.ndjson({'type': 'result', 'result': r})
                    _res, from_cache = run_checks_cached(items, on_result=cb)
                self.ndjson({'type': 'done', 'stats': stats, 'from_cache': from_cache})
                return
            if not items:
                self.send_json({'total': 0, 'found': found, 'filtered_old': filtered_old, 'filtered_dead': filtered_dead, 'from_cache': 0, 'stats': {'alive':0,'dead':0,'unknown':0}, 'results': []}); return
            results, from_cache = run_checks_cached(items)
            for r in results: r['note'] = meta.get(r['url'], {}).get('note', '')
            stats = {k: sum(1 for r in results if r['status'] == k) for k in ('alive', 'dead', 'unknown')}
            self.send_json({'total': len(results), 'found': found, 'filtered_old': filtered_old, 'filtered_dead': filtered_dead, 'from_cache': from_cache, 'stats': stats, 'results': results}); return
        self.send_json({'error': 'not found'}, 404)

HTML = r'''<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>PanCheck 网盘失效检测</title>
<style>
:root{
  --ink:#0b1526; --ink2:#12233d; --paper:#f4f5f7; --card:#ffffff; --line:#e2e6ec; --line2:#eef1f5;
  --txt:#182230; --mut:#68707c; --cyan:#0e7490; --cyan-b:#22d3ee;
  --alive:#177245; --alive-bg:#e9f6ee; --dead:#c62f3b; --dead-bg:#fdeeee; --unk:#9a6a00; --unk-bg:#fdf3e0;
  --radius:14px;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;background:var(--paper);color:var(--txt);font-size:15px;line-height:1.55}
button{font:inherit;cursor:pointer}
:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}
/* ---------- header band ---------- */
.band{background:var(--ink);color:#e8edf4}
.band-in{max-width:960px;margin:0 auto;padding:26px 20px 24px;display:flex;align-items:flex-start;gap:16px}
.mark{flex:none;width:46px;height:46px;margin-top:2px}
.brand h1{margin:0;font-size:clamp(20px,5.4vw,27px);line-height:1.15;font-weight:700;letter-spacing:.2px}
.brand h1 .en{font-weight:800;letter-spacing:.4px}
.brand h1 .zh{white-space:nowrap}
.brand h1 .en em{font-style:normal;color:var(--cyan-b)}
.brand p{margin:5px 0 0;color:#9fb0c6;font-size:13.5px}
.band-actions{margin-left:auto;flex:none;display:flex;gap:10px;align-items:center}
.gh-btn{display:inline-flex;align-items:center;gap:7px;color:#dbe7f3;border:1px solid #2c4258;padding:8px 15px;border-radius:999px;font-size:14px;text-decoration:none;transition:background .15s,border-color .15s}
.gh-btn:hover{background:rgba(56,189,248,.12);border-color:#41648a}
.gh-btn svg{width:16px;height:16px;fill:#dbe7f3}
.donate-btn{flex:none;display:inline-flex;align-items:center;gap:7px;background:transparent;color:#f3c6cd;border:1px solid #4a2432;border-color:#5b3040;padding:8px 15px;border-radius:999px;font-size:14px;transition:background .15s,border-color .15s}
.donate-btn:hover{background:#1a0f18;background:rgba(198,47,59,.14);border-color:#8a4353}
.donate-btn svg{width:16px;height:16px;fill:#f0838f}
/* ---------- layout ---------- */
.wrap{max-width:960px;margin:0 auto;padding:22px 20px 56px}
.scope{color:var(--mut);font-size:13.5px;margin:0 0 18px;max-width:46em}
/* segmented control */
.seg{display:flex;gap:26px;border-bottom:1px solid var(--line);margin-bottom:18px}
.seg button{background:none;border:0;padding:9px 2px;font-size:15.5px;color:var(--mut);border-bottom:2px solid transparent;margin-bottom:-1px}
.seg button.on{color:var(--txt);font-weight:600;border-bottom-color:var(--cyan)}
.panel{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:18px}
textarea{width:100%;height:148px;border:1px solid var(--line);border-radius:10px;padding:12px;font:inherit;font-size:14px;resize:vertical;background:#fbfcfd}
textarea:focus,input[type=text]:focus,select:focus{border-color:var(--cyan);outline:none;box-shadow:0 0 0 3px rgba(14,116,144,.15)}
input[type=text]{width:100%;border:1px solid var(--line);border-radius:10px;padding:12px;font:inherit;font-size:15.5px;background:#fbfcfd}
.hintrow{margin-top:12px;font-size:13.5px;color:var(--mut);display:flex;align-items:center;gap:6px;flex-wrap:wrap}
select{padding:5px 8px;border:1px solid var(--line);border-radius:8px;font:inherit;font-size:13.5px;background:#fff}
.go{margin-top:14px;background:var(--ink);color:#fff;border:0;border-radius:10px;padding:12px 30px;font-size:15.5px;font-weight:600;transition:background .15s}
.go:hover{background:var(--ink2)}
.go:disabled{background:#8fa1b8;cursor:wait}
/* ---------- results ---------- */
.empty{margin-top:26px;border:1px dashed #c9d1dc;border-radius:var(--radius);padding:30px 22px;color:var(--mut);font-size:14.5px;text-align:center}
.funnel{display:flex;flex-wrap:wrap;gap:0;margin-top:24px;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
.funnel div{padding:10px 18px 10px 0;margin-right:18px}
.funnel b{display:block;font-size:19px;font-weight:700;font-variant-numeric:tabular-nums}
.funnel span{font-size:12.5px;color:var(--mut)}
.verdicts{display:flex;gap:34px;flex-wrap:wrap;margin:22px 0 6px}
.verdicts button{background:none;border:0;text-align:left;padding:4px 0 8px;border-bottom:3px solid transparent}
.verdicts b{display:block;font-size:31px;line-height:1.1;font-weight:800;font-variant-numeric:tabular-nums}
.verdicts span{font-size:13px;color:var(--mut)}
.verdicts button.on{border-bottom-color:currentColor}
.verdicts .v-all.on{border-bottom-color:var(--txt)}
.v-alive b{color:var(--alive)} .v-dead b{color:var(--dead)} .v-unknown b{color:var(--unk)}
.toolbar{margin:12px 0}
.toolbar button{background:#fff;border:1px solid var(--line);border-radius:9px;padding:8px 16px;font-size:13.5px}
.toolbar button:hover{border-color:var(--cyan);color:var(--cyan)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);overflow:hidden}
th,td{padding:11px 12px;font-size:13.5px;border-bottom:1px solid var(--line2);text-align:left;vertical-align:top}
th{background:#f8f9fb;color:#55606e;font-weight:600;font-size:12.5px}
tbody tr{border-left:3px solid transparent}
tr.r-alive{border-left-color:var(--alive)} tr.r-dead{border-left-color:var(--dead)} tr.r-unknown{border-left-color:#d9a441}
.badge{white-space:nowrap;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600}
.b-alive{background:var(--alive-bg);color:var(--alive)} .b-dead{background:var(--dead-bg);color:var(--dead)} .b-unknown{background:var(--unk-bg);color:var(--unk)}
.pname{white-space:nowrap;color:#3c4656;font-weight:600}
a{color:var(--cyan);word-break:break-all;text-decoration:none}
a:hover{text-decoration:underline}
.note{color:var(--mut);font-size:12.5px;margin-top:2px}
/* ---------- footer ---------- */
footer{margin-top:44px;padding-top:18px;border-top:1px solid var(--line);color:var(--mut);font-size:13px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}
footer button{background:none;border:0;color:#b03a46;padding:0;font-size:13px}
footer button:hover{text-decoration:underline}
footer a{color:var(--teal);text-decoration:none}
footer a:hover{text-decoration:underline}
/* ---------- donate modal ---------- */
.overlay{position:fixed;inset:0;background:rgba(8,15,28,.62);display:none;align-items:center;justify-content:center;padding:18px;z-index:50}
.overlay.open{display:flex}
.modal{background:#fff;border-radius:18px;max-width:640px;width:100%;padding:26px 26px 22px;position:relative;max-height:92vh;overflow:auto}
.modal h2{margin:0 0 4px;font-size:20px}
.modal .mp{margin:0 0 18px;color:var(--mut);font-size:13.5px}
.qrs{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.qrs figure{margin:0;text-align:center}
.qrs img{width:100%;max-width:250px;height:360px;object-fit:contain;background:#fff;border-radius:12px;border:1px solid var(--line)}
.qrs figcaption{margin-top:9px;font-size:13.5px;color:#3c4656}
.qrs figcaption b{font-weight:600}
.x{position:absolute;top:12px;right:12px;width:34px;height:34px;border-radius:50%;border:1px solid var(--line);background:#fff;font-size:16px;line-height:1;color:var(--mut)}
@media (max-width:640px){
  .band-in{padding:20px 16px;flex-wrap:wrap;gap:10px 12px}
  .mark{width:36px;height:36px}
  .brand{flex:1 1 170px;min-width:0}
  .brand p{font-size:12.5px}
  .donate-btn{padding:7px 12px;font-size:13px}
  .gh-btn{padding:7px 12px;font-size:13px}
  .band-actions{gap:8px}
  .wrap{padding:18px max(14px, env(safe-area-inset-right)) 44px max(14px, env(safe-area-inset-left))}
  .seg{gap:20px}
  .seg button{min-height:44px}
  .panel{padding:14px}
  textarea{font-size:16px}
  input[type=text]{font-size:16px}
  .go{width:100%;padding:13px}
  .funnel{display:grid;grid-template-columns:repeat(5,1fr);gap:0 8px}
  .funnel div{padding:10px 0;margin-right:0}
  .funnel b{font-size:17px}
  .funnel span{font-size:11px;line-height:1.35;display:block}
  .verdicts{gap:clamp(16px,5vw,34px)}
  .verdicts b{font-size:clamp(23px,7vw,31px)}
  .verdicts button{min-height:44px}
  .toolbar button{padding:10px 16px}
  /* 结果表变卡片行:首行 状态+网盘+说明,链接整行在下 */
  table,tbody{display:block}
  thead{display:none}
  tbody tr{display:flex;flex-wrap:wrap;align-items:center;gap:4px 10px;padding:12px 14px}
  tbody td{border:0;padding:0}
  tbody td:nth-child(1){order:1}
  tbody td:nth-child(2){order:2}
  tbody td:nth-child(4){order:3;margin-left:auto;color:var(--mut);font-size:12.5px;text-align:right}
  tbody td:nth-child(4) .note{display:inline;margin:0}
  tbody td:nth-child(4) .note::before{content:" · "}
  tbody td:nth-child(3){order:4;flex:1 1 100%;min-width:0;margin-top:3px}
  /* 赞赏弹窗变底部抽屉 */
  .overlay{align-items:flex-end;padding:0}
  .modal{border-radius:18px 18px 0 0;max-height:88dvh;padding:22px 20px calc(20px + env(safe-area-inset-bottom))}
  .qrs{grid-template-columns:1fr 1fr;gap:12px}
  .qrs img{height:186px}
  .qrs figcaption{font-size:12px;margin-top:8px;line-height:1.45}
  .modal p{font-size:13.5px}
}
@media (prefers-reduced-motion: no-preference){.overlay.open .modal{animation:up .18s ease-out}@keyframes up{from{transform:translateY(8px);opacity:.4}to{transform:none;opacity:1}}}
</style></head><body>
<header class="band"><div class="band-in">
  <svg class="mark" viewBox="0 0 48 48" fill="none" aria-hidden="true"><circle cx="21" cy="21" r="12.5" stroke="#22d3ee" stroke-width="3.4"/><path d="M30.5 30.5 42 42" stroke="#22d3ee" stroke-width="4.4" stroke-linecap="round"/><path d="M17.5 21h7M21 17.5v7" stroke="#e8edf4" stroke-width="2.6" stroke-linecap="round"/></svg>
  <div class="brand">
    <h1><span class="en">Pan<em>Check</em></span> <span class="zh">网盘失效检测</span></h1>
    <p>把搜到的分享链接先验一遍活，只留下能打开的。</p>
  </div>
  <div class="band-actions">
    <a class="gh-btn" href="https://github.com/qianxunbainian/pancheck" target="_blank" rel="noopener"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>GitHub 开源</a>
    <button class="donate-btn" onclick="openDonate()"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></svg>赞赏支持</button>
  </div>
</div></header>

<div class="wrap">
  <p class="scope">支持夸克、UC、阿里、百度、115、123 云盘、天翼、光鸭、迅雷、移动共 10 家网盘的官方接口判定；PikPak 与磁力暂无法匿名检测。判定分三态：只有拿到明确信号才判失效，拿不准的一律算未知，不误杀。</p>

  <div class="seg" role="tablist">
    <button id="tabPaste" class="on" onclick="switchTab('paste')">批量粘贴检测</button>
    <button id="tabSearch" onclick="switchTab('search')">盘搜关键词检测</button>
  </div>

  <div class="panel" id="panePaste">
    <textarea id="text" placeholder="把链接（或带链接的整段文案）粘进来，一行一个或整段都行，提取码会自动识别…"></textarea>
    <button class="go" id="btn1" onclick="runPaste()">开始检测</button>
  </div>

  <div class="panel" id="paneSearch" style="display:none">
    <input type="text" id="kw" placeholder="输入关键词，先从盘搜搜出全部网盘链接，再逐条检测是否失效">
    <div class="hintrow">只检测最近
      <select id="days">
        <option value="30">30 天</option>
        <option value="90" selected>90 天（默认）</option>
        <option value="180">180 天</option>
        <option value="0">全部（慢）</option>
      </select>
      的资源。验过的链接 48 小时内走缓存，确认失效的自动拉黑、下次不再展示。</div>
    <button class="go" id="btn2" onclick="runSearch()">搜索并检测</button>
  </div>

  <div id="out"><div class="empty">还没有检测结果。把链接粘进来，或用关键词从盘搜搜一遍。</div></div>

  <footer>
    <span>PanCheck · © 2026 寻搜科技 · 微信 qxbn22</span>
    <a href="https://github.com/qianxunbainian/pancheck" target="_blank" rel="noopener">GitHub 开源仓库</a>
    <button onclick="openDonate()">觉得好用，请作者喝杯咖啡</button>
  </footer>
</div>

<div class="overlay" id="donateOverlay" onclick="if(event.target===this)closeDonate()">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="donateTitle">
    <button class="x" onclick="closeDonate()" aria-label="关闭">✕</button>
    <h2 id="donateTitle">请作者喝杯咖啡</h2>
    <p class="mp">PanCheck 免费开源、长期维护。你的赞赏会用来续服务器，让验活服务一直跑下去。</p>
    <div class="qrs">
      <figure>
        <img src="data:image/png;base64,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4osv1hb79u2rTxs4fPjwsGHDmiWFCCG0d+/ewGvHMVjX+9+JuYlnWGu+eBbRW09qzpD+JA1rz8pZNe9Pn/JGNNetYREnJpSMZn4TzuJLFZRQ/vtefiaUTCgZp/lONCGUccbmkzHA87w+PmMY00IpNazVh1wsFov5y99ciUentbkMh6rfAixS9O+A+SjPGvv27aupqdEKmlVUVDT6UEePHt22bZs2uoYQ0qtXLy2UUVhYeOzYsQAPVVlZqY1joZSGhobq/WIul2vfvn2ajZObm9uvXz9VHSilycnJeuGwWCz9+vUrKytTrzEkJGT37t25ubmqXelyuUzmJqOU7tq1CyGkOfjat28fFhbWLC2fk5OjNVcTrbzjx49rExYRQrp166bfwOFw9O/fv3E14QkhGRkZrL46E8rznSlTpmiOf70iNIJ33333/fffVwUIIfToo49u2rRJs9feeeede++9N8BDrV+/Xj8U56KLLtKHmPbt23fBBReoVhJCqHPnzn///bfNZlO71QghvV0cGxv722+/qX+nlJaVlfXt2/f48ePaX0wumRBy22236Xvrf/755/Dhw5ul5T/66KM5c+Y03VOJEBo2bNiGDRu09AODjdy2bdv169c3zsngdrs7d+5sPqUagwnlvx9FUZqrpAKlVG+2UEr1ll1QnXqDftW3hmRZ1jZQFIXjOJOerP6n1VE9gZtXhsZpxgiMobmaAiHEvCPfaI/K2XKnMBq+j6wJzhanzz1vOHJTJKb+SerffEN85pTydD5Eb5pRzdk7woSScRq1z2DFNKNuGqITQY31FgThjAmlwRw7fSWaWDCadb0ZZ5OUlJSwsDCtoFlNTc2+ffs0L6TNZuvUqZMWCCosLNTmywaAwsLC/fv3a8NUfD6ftjGlNCQkRDuUOu9NcnJygGdlt9vT09PVfqs6305GRoahhKU/QSkvLzcJTSCEWrdubbfbtRPLzs72eDyNa73jx49rLYAxLi4uPk23SX9f6n9UbDZbWloaE1MmlIzTxf/93/9ddtll2uIdd9xx//33a4uvvfaavtzZzJkz9SNPPv3006+++kp7e2+//Xb9xt98842+5OIVV1yhrzlmTufOnfUjT/bv3z9s2DCT4LVBOEyE0mq1zps3r2vXruqioijDhw83FMcMnOeff/7ll1/WvivmpYubwqZNmwz1K/V06dJlw4YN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t29fhw4dsrKy2rRpY3JFLperrKxMURSe5zmO43neYrEIgqD+w0xNqqqmT5/+8MMPd+rUadq0aaNGjXr22WfNvyter1cURVEUJUkqKSn5/vvvRVF86KGHQkNDIyMjA5kV9u+qzCn7P9rvOi5gi37+A4USAlRAHADQBrrhxq8KASoRWUA8RkjdRSSygLg64xFxCKt/X1K6fUPVodltrr8xYTB7/plQMk7B3r17n3322X379hUUFLjdbp7nQ0JCrrzyyp49e3bt2rV79+4N7oUxvvfee6+++urk5OSEhAS73S4IgizLOTk5b7/99ieffNKlS5fbb7/d0PV7++23H3jgAUmSfv/999dee02W5YkTJ/bv37+mpsbj8SiK0qNHD3/n+dFHHz3xxBOJiYkDBgzYvXv3qFGjbrjhhltuuaVly5b1NyaETJ8+/bffflMVHGPscDgsFovFYlFP9cYbb7z55psb/AA8+OCD69atS0xM3LBhQ0ZGxrhx4zweT33RV/F6vXffffe2bduqq6u9Xi+lVJZlh8Mxb9489SuSlJTUqVOn6dOn9+3b19+lbak+Mmnv28e9pVbOetLJUJJqi47kQ/a6cglQdLJ1iQBp0qlQIlMZKA0XnCOje62q2FciVgJAKO+4LLbn2sqDhb5yQAgjTtVcBMiKhXLZPe3gp4DgxnimlUwoGabk5uaWl5f369eve/fubdq0efPNN3Nycl566SX9jH0NOrx69+6dnZ3tdruLi4sJIcXFxTU1NZIkdejQwel0rlixwiCUAGCz2Tp27LhkyZIPPvjA6XQ+88wz119/fSAn+fbbbz/66KNjx44dNGgQIeTGG2/8+eefX3/99S+//PLmm2+ePn16bGysQccfeuihSy+9NDc3t6ioqLCw8M8//0xPTx84cCClVBTF0NDQBn9ozpw533333dNPPx0XF/faa69hjD/99NM///wzMjLSarVGRka2bt06PT195MiRgiAAgCiKW7duLS0t7d+/v91uV01XQRAopZIkybLs8/nWrFmzZcuWP//8Mz4+vv4vlko10w5+ctxbasWC0Val8qOpl42KTO+5dWYoZ53TYWo4b6eUAiCZKhTgy4I1c/L/wginh6ReGtVNpEorW8xdSRfPyV+5z52HASVZI+9LvuSLgjW7XDlWJGyqzlxVsZ+rc00KiJOofH/m110cSb1DW7N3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BgwY8POf/zwjI4MxtmvXLr4FBi8AHQ5Hp0EpiuKDDz44efJkURQXL14cFxcXeeMMSqlydjptvUY2e/bsIUOG8O3W3333XT4PMRqKoqxatYq3uwVB+NnPfhbNDpKMsbq6Ot6hKYri3XffHRcX125yeDujR4+eM2eOpmmSJB05cuS9996DUxgqyvMhSbIniPYWzRtNhslE3OY8trft5HWxgyPfslFre7F68yu125s1j0xEEznbg08RixUtXc1X7+o83L59+zvvvCOKoqZpU6dObWtrKygoaDcIQCl99913KysrecO8090oDMOYPn362LFj//jHP/7tb3+79dZb4+LiRo0aVVRUVF5eXl5ebrPZKioqMMapqaldDcg6HI7f/OY3hw8fHj169BmffExMzOTJk89mwnl6enp31ynabLZFixY98cQThmG0tLSsWLHi8ccfj2bK5EcffXT48GHefJ46dWqUy9UxxgsWLCgqKiouLl6wYMGECROiuVdeXt7BgwdLSkpkWV63bt2oUaOuueYaOJEhKHu7ojQPMCcf99eiKMo9jHCQKivrv4gQlBoz/t2w+/mqTwp91e1WIp5VUDLaR05IkLoRlPX19cuXL+fjp9nZ2ffdd1/4Drvhebpv375Dhw5JktTxuzynFEXJzs4eO3Zs3759//rXv/LOu2uuuWb16tV+v3/v3r0ZGRk+n48xNmzYsAiTcmw228SJE0OPHCEEMzMzly5dev7fD6NGjZo1a9ZHH31kMpn27t27evXqefPmRb5Lfn7+Bx98wBvdaWlpixYtij6g4+Pj77333k8++eQnP/lJlHex2+333XffH//4R1VVFUVZvnz5s88+GxMTA+cyNL17EUb4Kns39meUsPRx0/5jvs4bZTtcRTcf+fvdxcuL/XUmIp/D64AzRIfb+0jduR5kSkrKnXfeaTKZYmJifv3rXyckJISade0CUZIkvpyGdCAIgizLJpMpVFjFxMTwmnTw4MFZWVkY4+3bt2/cuJFPMIy+uulqCs73bsGCBcOHD1dVlRDy9ttvf/PNNxFuXFFR8dJLLwWDQb5D5cKFCzvteYjg6quv/t3vftetgaPhw4fzBrgoiqWlpW+++SacyFBR9ropcUOfr/qEoag27CUYO3Xvqvovn8v+TglQEqj/r6pP32jY5TeU6BeDR52SiGDhxvgR3bqXIAgzZ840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" alt="微信支付收款码">
        <figcaption><b>微信支付</b> · 千寻百念工作室</figcaption>
      </figure>
      <figure>
        <img src="data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBAUEBAYFBQUGBgYHCQ4JCQgICRINDQoOFRIWFhUSFBQXGiEcFxgfGRQUHScdHyIjJSUlFhwpLCgkKyEkJST/2wBDAQYGBgkICREJCREkGBQYJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCT/wAARCAKAAZsDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDCooor9wPy8KKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKdEokljQnAdgufqaTdlcBtFepeNPg/YeFvDN5rEOq3c8luExHIihTuYLzj61lfDb4Zx+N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" alt="支付宝收款码">
        <figcaption><b>支付宝</b> · 寻搜软件开发</figcaption>
      </figure>
    </div>
  </div>
</div>

<script>
let ALL=[], FILTER='all', LAST=null, PANSOU_OFF=false;
fetch('/api/health').then(r=>r.json()).then(d=>{ if(d.pansou===false){ PANSOU_OFF=true; document.getElementById('tabSearch').style.opacity=.45; } }).catch(()=>{});
function switchTab(t){
  if(t=='search' && PANSOU_OFF){
    document.getElementById('out').innerHTML='<div class="empty">在线体验版不开放盘搜关键词检测 —— 公共盘搜接口扛不住所有人调用。批量粘贴检测照常可用;想要关键词检测,可以按 GitHub 仓库的说明自部署 PanCheck,接上你自己的盘搜。</div>';
    return;
  }
  document.getElementById('tabPaste').classList.toggle('on',t=='paste');
  document.getElementById('tabSearch').classList.toggle('on',t=='search');
  document.getElementById('panePaste').style.display=t=='paste'?'':'none';
  document.getElementById('paneSearch').style.display=t=='search'?'':'none';
}
function openDonate(){document.getElementById('donateOverlay').classList.add('open')}
function closeDonate(){document.getElementById('donateOverlay').classList.remove('open')}
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeDonate()});
let renderTimer=null;
function renderSoon(){ if(renderTimer)return; renderTimer=setTimeout(()=>{renderTimer=null;render()},120); }
async function call(path, body, btn){
  const label=btn.textContent; btn.disabled=true; btn.textContent='检测中…';
  FILTER='all'; ALL=[];
  LAST={total:0,stats:{alive:0,dead:0,unknown:0},from_cache:0};
  if(path.indexOf('pansou')>=0){LAST.found=0;LAST.filtered_old=0;LAST.filtered_dead=0}
  render();
  const progress=()=>{btn.textContent='检测中… '+ALL.length+'/'+(LAST.total||'…')};
  try{
    const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...body,stream:true})});
    if(!r.ok||!r.body){const d=await r.json().catch(()=>({})); if(d.error){alert(d.error);return} throw new Error('HTTP '+r.status)}
    const reader=r.body.getReader(), dec=new TextDecoder(); let buf='';
    for(;;){
      const {done,value}=await reader.read(); if(done)break;
      buf+=dec.decode(value,{stream:true});
      let i; while((i=buf.indexOf('\n'))>=0){
        const line=buf.slice(0,i).trim(); buf=buf.slice(i+1); if(!line)continue;
        const m=JSON.parse(line);
        if(m.type=='meta'){LAST.total=m.total; if(m.found!==undefined){LAST.found=m.found;LAST.filtered_old=m.filtered_old;LAST.filtered_dead=m.filtered_dead} progress(); renderSoon()}
        else if(m.type=='result'){ALL.push(m.result); LAST.stats[m.result.status]++; progress(); renderSoon()}
        else if(m.type=='done'){LAST.stats=m.stats; LAST.from_cache=m.from_cache}
      }
    }
    if(renderTimer){clearTimeout(renderTimer);renderTimer=null}
    render();
  }catch(e){
    try{
      const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      const d=await r.json();
      if(d.error){alert(d.error);return}
      ALL=d.results; LAST=d; FILTER='all'; render();
    }catch(e2){alert('请求失败：'+e2)}
  }
  finally{btn.disabled=false; btn.textContent=label}
}
function runPaste(){call('/api/check',{text:document.getElementById('text').value},document.getElementById('btn1'))}
function runSearch(){call('/api/pansou-check',{kw:document.getElementById('kw').value,days:parseInt(document.getElementById('days').value)},document.getElementById('btn2'))}
function setFilter(f){FILTER=f;render()}
function copyAlive(){
  const alive=ALL.filter(r=>r.status=='alive');
  navigator.clipboard.writeText(alive.map(r=>r.url).join('\n'));
  alert('已复制 '+alive.length+' 条有效链接');
}
function esc(s){return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;')}
function render(){
  if(!LAST)return;
  const s=LAST.stats; let h='';
  if(LAST.found!==undefined){
    h+='<div class="funnel">'
      +'<div><b>'+LAST.found+'</b><span>盘搜共找到</span></div>'
      +'<div><b>'+(LAST.filtered_old||0)+'</b><span>时间过滤掉</span></div>'
      +'<div><b>'+(LAST.filtered_dead||0)+'</b><span>黑名单剔除</span></div>'
      +'<div><b>'+(LAST.from_cache||0)+'</b><span>缓存命中</span></div>'
      +'<div><b>'+(LAST.total-(LAST.from_cache||0))+'</b><span>本次实测</span></div></div>';
  }
  h+='<div class="verdicts">'
    +'<button class="'+(FILTER=='all'?'on':'')+' v-all" onclick="setFilter(\'all\')"><b>'+LAST.total+'</b><span>全部</span></button>'
    +'<button class="'+(FILTER=='alive'?'on':'')+' v-alive" onclick="setFilter(\'alive\')"><b>'+s.alive+'</b><span>有效</span></button>'
    +'<button class="'+(FILTER=='dead'?'on':'')+' v-dead" onclick="setFilter(\'dead\')"><b>'+s.dead+'</b><span>失效</span></button>'
    +'<button class="'+(FILTER=='unknown'?'on':'')+' v-unknown" onclick="setFilter(\'unknown\')"><b>'+s.unknown+'</b><span>未知</span></button></div>';
  h+='<div class="toolbar"><button onclick="copyAlive()">复制全部有效链接</button></div>';
  h+='<table><thead><tr><th>状态</th><th>网盘</th><th>链接</th><th>说明</th></tr></thead><tbody>';
  for(const r of ALL){
    if(FILTER!='all'&&r.status!=FILTER)continue;
    h+='<tr class="r-'+r.status+'"><td><span class="badge b-'+r.status+'">'+({alive:'有效',dead:'失效',unknown:'未知'})[r.status]+'</span></td>'
      +'<td class="pname">'+esc(r.provider_name)+'</td>'
      +'<td><a href="'+esc(r.url)+'" target="_blank" rel="noopener">'+esc(r.url)+'</a>'
      +(r.title?'<div class="note">'+esc(r.title)+'</div>':'')
      +(r.note?'<div class="note">'+esc(r.note)+'</div>':'')+'</td>'
      +'<td>'+esc(r.reason)+(r.cached?'<div class="note">缓存结果</div>':'')+'</td></tr>';
  }
  h+='</tbody></table>';
  document.getElementById('out').innerHTML=h;
}
</script>
</body></html>
'''

class PooledServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True


if __name__ == '__main__':
    PooledServer(('0.0.0.0', int(os.environ.get('PANCHECK_PORT', '8080'))), H).serve_forever()
