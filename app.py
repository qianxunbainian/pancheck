#!/usr/bin/env python3
# PanCheck - 网盘分享链接失效检测 (stdlib only)
# 三态保守判定: alive / dead / unknown。只有拿到网盘官方接口的明确信号才判 dead,
# 验证码/限流/超时/未知响应一律 unknown,避免误杀。
import hashlib, json, os, re, threading, time, urllib.request, urllib.parse, urllib.error, http.cookiejar
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from concurrent.futures import ThreadPoolExecutor

UA = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36'}
TIMEOUT = 12

def http_req(url, data=None, headers=None, opener=None, form=False):
    h = dict(UA); h.update(headers or {})
    body = None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode(); h['Content-Type'] = 'application/x-www-form-urlencoded'
        elif isinstance(data, (dict, list)):
            body = json.dumps(data).encode(); h['Content-Type'] = 'application/json'
        else:
            body = data.encode()
    r = urllib.request.Request(url, data=body, headers=h)
    op = opener or urllib.request.build_opener()
    with op.open(r, timeout=TIMEOUT) as resp:
        return resp.status, resp.read().decode('utf-8', 'ignore')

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

def xunlei_captcha_token():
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

PROVIDERS = [
    ('quark',  ('pan.quark.cn',), check_quark),
    ('uc',     ('drive.uc.cn',), check_uc),
    ('aliyun', ('alipan.com', 'aliyundrive.com'), check_aliyun),
    ('baidu',  ('pan.baidu.com', 'yun.baidu.com'), check_baidu),
    ('115',    ('115.com', '115cdn.com', 'anxia.com'), check_115),
    ('123',    ('123pan.com', '123pan.cn', '123684.com', '123865.com'), check_123),
    ('tianyi', ('cloud.189.cn', 'h5.cloud.189.cn'), check_tianyi),
    ('xunlei', ('pan.xunlei.com',), check_xunlei),
    ('guangya', ('guangyapan.com',), check_guangya),
]
NAMES = {'quark':'夸克','uc':'UC','aliyun':'阿里','baidu':'百度','115':'115','123':'123云盘','tianyi':'天翼','xunlei':'迅雷','guangya':'光鸭','magnet':'磁力','other':'其他'}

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

def run_checks(items):
    results, _ = run_checks_cached(items)
    return results

# ---------- 结果缓存 + 死链黑名单 ----------
# 键 = scheme://host/path(去掉查询参数,分享的身份在路径里)。
# dead 永久保存(黑名单,永不过期);alive/unknown 缓存 48 小时。
STORE_PATH = os.environ.get('PANCHECK_STORE') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'checkstore.json')
CACHE_TTL = 48 * 3600
# 判定逻辑版本:改任何一家的判定就 +1,旧版存下的非 dead 结果自动作废重验(dead 黑名单不受影响,永久有效)
CHECKS_VERSION = 3
_store = {}
_store_lock = threading.Lock()
_store_dirty_at = 0.0

def store_key(url):
    p = urllib.parse.urlparse(url.strip())
    key = f'{p.scheme}://{p.netloc.lower()}{p.path}'
    # 百度 /share/init?surl=、天翼 /web/share?code= 形态的身份在查询参数里,不并入就会把这类链接全撞成同一条
    tail = p.path.rstrip('/')
    if tail.endswith('/share/init'):
        surl = (urllib.parse.parse_qs(p.query).get('surl') or [''])[0]
        if surl:
            key += f'?surl={surl}'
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

def store_flush(force=False):
    global _store_dirty_at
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

def run_checks_cached(items):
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
        else:
            todo.append(i)
    if todo:
        with ThreadPoolExecutor(max_workers=20) as ex:
            fresh = list(ex.map(lambda i: check_one(items[i]), todo))
        for i, r in zip(todo, fresh):
            results[i] = r
            store_put(r['url'], r)
        store_prune()
        store_flush(force=True)
    return results, from_cache

store_load()

# ---------- PanSou bridge ----------
PANSOU = os.environ.get('PANSOU_URL', 'http://host.docker.internal:8085')
def pansou_search(kw):
    s, b = http_req(f'{PANSOU}/api/search', {'kw': kw, 'res': 'merge'},
                    headers={'Content-Type': 'application/json'})
    # http_req already json-encodes dict; the header above is redundant but harmless
    return json.loads(b)

# ---------- HTTP server ----------
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == '/api/health':
            self.send_json({'status': 'ok', 'providers': list(NAMES.keys())}); return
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
            results, from_cache = run_checks_cached(items)
            stats = {k: sum(1 for r in results if r['status'] == k) for k in ('alive', 'dead', 'unknown')}
            self.send_json({'total': len(results), 'stats': stats, 'from_cache': from_cache, 'results': results}); return
        if self.path == '/api/pansou-check':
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
            if not items:
                self.send_json({'total': 0, 'found': found, 'filtered_old': filtered_old, 'filtered_dead': filtered_dead, 'from_cache': 0, 'stats': {'alive':0,'dead':0,'unknown':0}, 'results': []}); return
            results, from_cache = run_checks_cached(items)
            for r in results: r['note'] = meta.get(r['url'], {}).get('note', '')
            stats = {k: sum(1 for r in results if r['status'] == k) for k in ('alive', 'dead', 'unknown')}
            self.send_json({'total': len(results), 'found': found, 'filtered_old': filtered_old, 'filtered_dead': filtered_dead, 'from_cache': from_cache, 'stats': stats, 'results': results}); return
        self.send_json({'error': 'not found'}, 404)

HTML = r'''<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>PanCheck 网盘失效检测</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#f6f7f9;color:#1c2333}
.wrap{max-width:920px;margin:0 auto;padding:28px 16px 60px}
h1{font-size:24px;margin:0 0 4px}.sub{color:#6b7280;font-size:13px;margin-bottom:20px}
.tabs{display:flex;gap:8px;margin-bottom:14px}
.tab{padding:8px 16px;border-radius:999px;border:1px solid #d7dce5;background:#fff;cursor:pointer;font-size:14px}
.tab.on{background:#2563eb;color:#fff;border-color:#2563eb}
.card{background:#fff;border:1px solid #e3e7ee;border-radius:14px;padding:16px}
textarea{width:100%;height:150px;border:1px solid #d7dce5;border-radius:10px;padding:10px;font-size:13px;resize:vertical}
input[type=text]{width:100%;border:1px solid #d7dce5;border-radius:10px;padding:11px;font-size:15px}
button.go{margin-top:12px;background:#2563eb;color:#fff;border:0;border-radius:10px;padding:11px 26px;font-size:15px;cursor:pointer}
button.go:disabled{background:#9db8f5;cursor:wait}
.stats{display:flex;gap:8px;margin:18px 0 10px;flex-wrap:wrap}
.chip{padding:5px 12px;border-radius:999px;font-size:13px;background:#eef1f6;cursor:pointer;border:1px solid transparent}
.chip.on{border-color:#2563eb}
.chip.a{background:#e7f7ee}.chip.d{background:#fdecec}.chip.u{background:#fdf3e0}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:14px;overflow:hidden;border:1px solid #e3e7ee}
td,th{padding:9px 10px;font-size:13px;border-bottom:1px solid #eef1f6;text-align:left;vertical-align:top}
th{background:#f2f4f8;color:#556}
.badge{white-space:nowrap;padding:2px 9px;border-radius:999px;font-size:12px}
.b-alive{background:#e7f7ee;color:#0a7a3d}.b-dead{background:#fdecec;color:#c22626}.b-unknown{background:#fdf3e0;color:#9a6a00}
a{color:#2563eb;word-break:break-all}.note{color:#6b7280;font-size:12px}
.toolbar{margin:10px 0;display:flex;gap:8px}
.toolbar button{background:#fff;border:1px solid #d7dce5;border-radius:8px;padding:6px 14px;cursor:pointer;font-size:13px}
</style></head><body><div class="wrap">
<h1>PanCheck 网盘失效检测</h1>
<div class="sub">支持 夸克 / UC / 阿里 / 百度 / 115 / 123云盘 / 天翼 / 光鸭 / 迅雷 的官方接口判定。判定分三态：只有拿到明确信号才判失效，拿不准的一律“未知”，不误杀。</div>
<div class="tabs"><div class="tab on" id="tabPaste" onclick="switchTab('paste')">批量粘贴检测</div><div class="tab" id="tabSearch" onclick="switchTab('search')">盘搜关键词检测</div></div>
<div class="card" id="panePaste">
<textarea id="text" placeholder="把链接（或带链接的整段文案）粘进来，一行一个或整段都行，提取码会自动识别…"></textarea>
<button class="go" id="btn1" onclick="runPaste()">开始检测</button>
</div>
<div class="card" id="paneSearch" style="display:none">
<input type="text" id="kw" placeholder="输入关键词，先从盘搜搜出全部网盘链接，再逐条检测是否失效">
<div style="margin-top:10px;font-size:13px;color:#556">只检测最近
<select id="days" style="padding:5px 8px;border:1px solid #d7dce5;border-radius:8px;font-size:13px">
<option value="30">30 天</option>
<option value="90" selected>90 天（默认）</option>
<option value="180">180 天</option>
<option value="0">全部（慢）</option>
</select>
的资源 · 验过的链接 48 小时内走缓存 · 确认失效的自动拉黑、下次不再展示</div>
<button class="go" id="btn2" onclick="runSearch()">搜索并检测</button>
</div>
<div id="out"></div>
<script>
let ALL=[], FILTER='all';
function switchTab(t){document.getElementById('tabPaste').classList.toggle('on',t=='paste');document.getElementById('tabSearch').classList.toggle('on',t=='search');document.getElementById('panePaste').style.display=t=='paste'?'':'none';document.getElementById('paneSearch').style.display=t=='search'?'':'none'}
async function call(path, body, btn){btn.disabled=true;btn.textContent='检测中…（链接多时要等一会儿）';try{const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const d=await r.json();if(d.error){alert(d.error);return}ALL=d.results;render(d)}catch(e){alert('请求失败:'+e)}finally{btn.disabled=false;btn.textContent=btn.id=='btn1'?'开始检测':'搜索并检测'}}
function runPaste(){call('/api/check',{text:document.getElementById('text').value},document.getElementById('btn1'))}
function runSearch(){call('/api/pansou-check',{kw:document.getElementById('kw').value,days:parseInt(document.getElementById('days').value)},document.getElementById('btn2'))}
function setFilter(f){FILTER=f;render(null)}
function copyAlive(){const t=ALL.filter(r=>r.status=='alive').map(r=>r.url).join('\n');navigator.clipboard.writeText(t);alert('已复制 '+ALL.filter(r=>r.status=='alive').length+' 条有效链接')}
let LAST=null;
function render(d){if(d)LAST=d;const s=LAST.stats;let h='';
if(LAST.found!==undefined){h+='<div class="note" style="margin-top:14px">盘搜共找到 '+LAST.found+' 条 · 时间过滤掉 '+(LAST.filtered_old||0)+' 条 · 死链黑名单剔除 '+(LAST.filtered_dead||0)+' 条 · 本次实测 '+(LAST.total-(LAST.from_cache||0))+' 条、缓存命中 '+(LAST.from_cache||0)+' 条</div>'}
h+='<div class="stats">'+
'<span class="chip" onclick="setFilter(\'all\')">全部 '+LAST.total+'</span>'+
'<span class="chip a" onclick="setFilter(\'alive\')">✅ 有效 '+s.alive+'</span>'+
'<span class="chip d" onclick="setFilter(\'dead\')">❌ 失效 '+s.dead+'</span>'+
'<span class="chip u" onclick="setFilter(\'unknown\')">❓ 未知 '+s.unknown+'</span></div>';
h+='<div class="toolbar"><button onclick="copyAlive()">复制全部有效链接</button></div>';
h+='<table><tr><th>状态</th><th>网盘</th><th>链接</th><th>说明</th></tr>';
for(const r of ALL){if(FILTER!='all'&&r.status!=FILTER)continue;
h+='<tr><td><span class="badge b-'+r.status+'">'+({alive:'有效',dead:'失效',unknown:'未知'})[r.status]+'</span></td><td>'+r.provider_name+'</td><td><a href="'+r.url+'" target="_blank">'+r.url+'</a>'+(r.title?'<div class="note">'+r.title+'</div>':'')+(r.note?'<div class="note">'+r.note+'</div>':'')+'</td><td>'+r.reason+(r.cached?'<div class="note">（缓存结果）</div>':'')+'</td></tr>'}
h+='</table>';document.getElementById('out').innerHTML=h}
</script></div></body></html>'''

class PooledServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True


if __name__ == '__main__':
    PooledServer(('0.0.0.0', 8080), H).serve_forever()
