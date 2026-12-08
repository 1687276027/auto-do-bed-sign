#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
广州理工学院 学工平台 · 查寝自动签到（修复版 v1.3 · 单文件版）

【本文件可独立运行，不再需要 emailSender.py】

需要配置的环境变量（GitHub Secrets）：
  WEU             学工系统 _WEU 会话（推荐！有它就不走登录、不碰验证码和二次验证）
  USERNAME        学号（WEU 缺失或失效时才走密码登录）
  PASSWORD        学工平台密码
  EMAIL_ADDRESS   收件邮箱（可选，不填则不发邮件）
  PRINCIPAL       密保问题（仅二次验证走密保时需要）
  CREDENTIAL      密保答案
  MAIL_USER       发件邮箱（可选，默认用下面 MAIL_USER_DEFAULT）
  MAIL_PASS       发件邮箱授权码（可选，不填则不发邮件）
  DRY_RUN         设为 1 时只验证会话、不提交签到

【相对原脚本修复了什么】
1. 原脚本 `if 'NOUSER' in login_response` 判断层级错误：响应是
   {"meta": {...}, "data": {"code": "NOUSER"}}，顶层只有 meta / data，
   永远不会命中，三个错误分支（NOUSER / PASSERROR / CODEFALSE）全是死代码。
   真正的错误码在 data.code 里。
2. 因错误分支不命中，程序接着执行 response.json()['ticket']，
   响应里没有 ticket 键 → KeyError: 'ticket'。
   日志只能看到 "'ticket'"，把真正的原因（NOUSER = 账号不存在）完全掩盖。
3. 现在按 data.code 精确判断，并区分「可重试 / 不可重试」：
   - CODEFALSE（验证码被拒）、网络抖动 → 重试，最多 5 次
   - NOUSER（账号不存在）、PASSERROR（密码错）→ 立即邮件报警退出，
     不再空刷 5 遍验证码（反复刷验证码还容易触发风控）
4. 用户名自动去掉首尾空白，并对空白字符告警（Secret 里带空格是 NOUSER 头号原因）。
5. 验证码答案改用正则提取 "a+b"，不再依赖"最后一位一定是 ="。
6. 兼容 ticket 在响应顶层或 data 里两种结构。
7. 换 cookie 用 update 合并，不再整体覆盖会话。
8. 邮件发送失败不影响签到结果，只打印提示。
"""
import base64
import json
import os
import re
import smtplib
import sys
import time
from datetime import datetime
from email.mime.text import MIMEText

import ddddocr
import execjs
import pytz
import requests

# ============================== 配置区 ==============================
# 发件邮箱：优先读 Secrets(MAIL_USER)，没配就用这里
MAIL_USER_DEFAULT = '1687276027@qq.com'
# 授权码：优先读 Secrets(MAIL_PASS)。不想配 Secrets 可直接把 16 位授权码填这里，
# 但注意：填在代码里再 push 就等于公开，强烈建议改用 Secrets。
MAIL_PASS_DEFAULT = ''
# ====================================================================

current_dir = os.path.dirname(os.path.abspath(__file__))

with open(os.path.join(current_dir, 'g5116.js'), 'r', encoding='utf-8') as f:
    ctx = execjs.compile(f.read())

IDS = 'https://ids.gzist.edu.cn/lyuapServer'
SERVICE = 'https://xsfw.gzist.edu.cn/xsfw/sys/swmzncqapp/*default/index.do'
KAPTCHA_URL = IDS + '/kaptcha'
TICKET_URL = IDS + '/v1/tickets'
TWO_VERIFY_URL = IDS + '/login/twoVertify'
SIGN_URL = 'https://xsfw.gzist.edu.cn/xsfw/sys/swmzncqapp/modules/studentCheckController/uniFormSignUp.do'
ROLE_URL = 'https://xsfw.gzist.edu.cn/xsfw/sys/swpubapp/MobileCommon/getSelRoleConfig.do'

MAX_ATTEMPTS = 5


class LoginFatal(Exception):
    """不可重试的失败：账号 / 密码 / 配置问题，重试没有意义"""

    def __init__(self, message, code=''):
        super().__init__(message)
        self.code = code


class LoginRetry(Exception):
    """可重试的失败：验证码被拒、网络抖动、接口返回非预期内容"""


# ------------------------------ 工具函数 ------------------------------
def env(name):
    """读取环境变量并去掉首尾空白（Secret 里的空格/换行是 NOUSER 的头号嫌疑）"""
    return (os.getenv(name) or '').strip()


def mask(value):
    """日志里不打印完整学号/密码，只留能核对的信息"""
    if not value:
        return '<空>'
    if len(value) <= 4:
        return f'{value[:1]}***（长度 {len(value)}）'
    return f'{value[:4]}***{value[-2:]}（长度 {len(value)}）'


def warn_blank(name):
    raw = os.getenv(name) or ''
    if raw != raw.strip():
        print(f'警告：{name} 的首尾有空格/换行等空白字符，已自动去掉；建议到 Secrets 里改正')


def redact(obj):
    """日志里把 11 位手机号打码 —— 仓库是公开的，Actions 日志谁都能看"""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    return re.sub(r'1[3-9]\d{9}', lambda m: m.group(0)[:3] + '****' + m.group(0)[-4:], text)


_ocr = None


def ocr():
    global _ocr
    if _ocr is None:
        _ocr = ddddocr.DdddOcr(show_ad=False)
    return _ocr


_EXPR = re.compile(r'(\d+)\s*([+\-*/xX×÷])\s*(\d+)')
_FIX = {'十': '+', 'o': '0', 'O': '0', 'l': '1', 'I': '1', '三': ''}


def solve_captcha(text):
    t = text
    for k, v in _FIX.items():
        t = t.replace(k, v)
    m = _EXPR.search(t)
    if not m:
        raise LoginRetry(f'验证码表达式无法解析：{text!r}')
    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
    if op == '+':
        return a + b
    if op == '-':
        return a - b
    if op in '*xX×':
        return a * b
    if op in '/÷':
        if b == 0:
            raise LoginRetry(f'验证码出现除零：{text!r}')
        return a // b
    raise LoginRetry(f'验证码运算符不认识：{op!r}（原串 {text!r}）')


# ------------------------------ 邮件 ------------------------------
def get_beijing_time():
    beijing_zone = pytz.timezone('Asia/Shanghai')
    return datetime.now(pytz.utc).astimezone(beijing_zone).strftime('%Y-%m-%d %A %H:%M')


def beijing_now():
    return datetime.now(pytz.utc).astimezone(pytz.timezone('Asia/Shanghai'))


def send_QQ_email_plain(content):
    """发信失败只打印提示，绝不抛出异常影响签到流程"""
    sender = user = env('MAIL_USER') or MAIL_USER_DEFAULT
    passwd = env('MAIL_PASS') or MAIL_PASS_DEFAULT
    receiver = env('EMAIL_ADDRESS')

    if not receiver:
        print('EMAIL_ADDRESS 未配置，跳过发送邮件')
        return
    if not passwd:
        print('MAIL_PASS 未配置，跳过发送邮件（请在 Secrets 配置邮箱授权码）')
        return

    result_status = "✅成功" if "成功" in content else "❌失败"
    msg = MIMEText(f'签到结果：{content}', 'plain', 'utf-8')
    msg['From'] = sender
    msg['To'] = receiver
    msg['Subject'] = f'查寝 {result_status} {get_beijing_time()}'

    try:
        smtp = smtplib.SMTP_SSL('smtp.qq.com', 465, timeout=30)
        smtp.login(user, passwd)
        smtp.sendmail(sender, receiver, msg.as_string())
        smtp.quit()
        print('邮件发送成功')
    except Exception as e:
        print(f'邮件发送失败：{type(e).__name__}: {e}')


# ------------------------------ 登录 ------------------------------
def init():
    session = requests.Session()
    session.headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
    }
    return session


def fetch_captcha(session):
    """取验证码，返回 (uid, 答案或 None)"""
    try:
        response = session.get(KAPTCHA_URL, params={'uid': ''}, timeout=30)
    except requests.RequestException as e:
        raise LoginRetry(f'获取验证码时网络异常：{e}')
    if response.status_code >= 500:
        raise LoginRetry(f'验证码接口返回 HTTP {response.status_code}')
    try:
        payload = response.json()
    except ValueError:
        raise LoginRetry(f'验证码接口返回非 JSON：{response.text[:200]}')

    uid = payload.get('uid')
    answer = None
    content = payload.get('content') or ''
    if content:
        m = re.search(r'base64,(.*)', content, re.S)
        if not m:
            raise LoginRetry('验证码图片不是 base64 格式')
        raw = ocr().classification(base64.b64decode(m.group(1)))
        print(f'验证码识别结果：{raw!r}')
        answer = solve_captcha(raw)
        print(f'计算结果：{answer}')
    return uid, answer


def ensure_code_ok(payload):
    """按 data.code 判断结果，只负责抛错；正常/需要二次验证时返回 (data, code)"""
    data = payload.get('data') or {}
    code = data.get('code')
    if code == 'NOUSER':
        raise LoginFatal(
            '账号不存在（NOUSER）：统一身份认证里查不到这个账号。'
            '请确认 USERNAME 填的是学号、前后没有多余空格/换行，且账号已在平台激活',
            code,
        )
    if code == 'PASSERROR':
        raise LoginFatal('密码错误（PASSERROR）：请核对 PASSWORD', code)
    if code == 'CODEFALSE':
        raise LoginRetry('验证码错误（CODEFALSE）：识别结果未被服务器接受')
    if code in (None, '', 'OK', 'SUCCESS', 'TWOVERIFY'):
        return data, code
    raise LoginFatal(f'登录返回未预期的错误码 {code!r}：{redact(payload)[:300]}', str(code))


def submit_ticket(session, data):
    try:
        response = session.post(TICKET_URL, data=data, timeout=30)
    except requests.RequestException as e:
        raise LoginRetry(f'登录请求网络异常：{e}')
    if response.status_code >= 500:
        raise LoginRetry(f'登录接口返回 HTTP {response.status_code}：{response.text[:200]}')
    try:
        return response.json()
    except ValueError:
        raise LoginRetry(f'登录接口返回非 JSON：{response.text[:200]}')


def pick_ticket(payload):
    data = payload.get('data') or {}
    return payload.get('ticket') or data.get('ticket')


def parse_two_verify(data_obj):
    """解析二次验证信息。响应形如：
    {"code":"TWOVERIFY","uid":"...","data":"{\\"phone\\":\\"157...\\",\\"twoVerifyType\\":\\"1\\"}"}
    twoVerifyType：1=手机短信（需人工输码，无法自动），2=密保问题（可用 PRINCIPAL/CREDENTIAL）
    返回 (twoVerifyType, phone)
    """
    raw = data_obj.get('data')
    info = {}
    if isinstance(raw, str):
        try:
            info = json.loads(raw)
        except ValueError:
            info = {}
    elif isinstance(raw, dict):
        info = raw
    return str(info.get('twoVerifyType') or ''), str(info.get('phone') or '')


def login(session):
    username = env('USERNAME')
    password = env('PASSWORD')
    if not username:
        raise LoginFatal('USERNAME 为空：请配置学工平台学号')
    if not password:
        raise LoginFatal('PASSWORD 为空：请配置学工平台密码')

    warn_blank('USERNAME')
    print(f'登录账号：{mask(username)}')
    psw = ctx.call('G5116', username, password, '')

    uid, answer = fetch_captcha(session)
    data = {
        'username': username,
        'password': str(psw),
        'service': SERVICE,
        'loginType': '',
        'id': uid,
    }
    if answer is not None:
        data['code'] = str(answer)
        print('验证码：', answer)

    payload = submit_ticket(session, data)
    print('登录响应：', redact(payload))
    data_obj, code = ensure_code_ok(payload)

    if code == 'TWOVERIFY':
        vcodes = data_obj.get('uid')
        if not vcodes:
            raise LoginFatal('需要二次验证，但响应里没有 uid', code)

        vtype, phone = parse_two_verify(data_obj)
        if phone:
            print(f'二次验证手机号：{redact(phone)}')

        forced = env('TWO_VERIFY_TYPE')
        if forced:
            # 强制指定时不看服务器报告的类型，直接用密保方式去试，便于确认类型映射
            print(f'已按 TWO_VERIFY_TYPE={forced} 强制指定验证方式（服务器报告 twoVerifyType={vtype or "未知"}）')
            vtype = forced
        elif vtype == '1':
            raise LoginFatal(
                '账号开启了「手机短信」二次验证（twoVerifyType=1），需要人工输入短信验证码，脚本无法自动完成。'
                '解决办法任选其一：'
                '① 到 统一身份认证平台(ids.gzist.edu.cn) 个人中心 → 安全设置，把二次验证方式改为「密保问题」，'
                '再把密保问题和答案分别配置到 Secrets 的 PRINCIPAL / CREDENTIAL；'
                '② 直接关闭二次验证；'
                '③ 若怀疑类型映射相反，可建仓库变量 TWO_VERIFY_TYPE=1 或 2 强制尝试密保。',
                code,
            )
        if vtype not in ('1', '2'):
            raise LoginFatal(f'不认识的二次验证方式 twoVerifyType={vtype!r}：{redact(payload)}', code)
        if not env('PRINCIPAL') or not env('CREDENTIAL'):
            raise LoginFatal('需要二次验证（密保问题）：请配置 PRINCIPAL（密保问题）和 CREDENTIAL（密保答案）', code)

        session.headers['vcodes'] = vcodes
        # 前端请求二次验证时还带一个 token 头：encodePass(TAG + 毫秒时间戳)，
        # TAG = 'lyasp'。g5116.js 的 G5116(e,t,a) 本质就是对 t 做 RSA 加密，
        # 所以这里直接用同一个加密器生成，不需要额外 JS。
        headers = dict(session.headers)
        headers['token'] = ctx.call('G5116', '', 'lyasp' + str(int(time.time() * 1000)), '')
        try:
            res = session.post(TWO_VERIFY_URL, headers=headers, json={
                'userName': username,
                'principal': env('PRINCIPAL'),
                'credential': env('CREDENTIAL'),
                'type': vtype,
                'service': SERVICE,
                'loginType': '',
                'isCommonIP': '',
            }, timeout=30)
            print('二次验证响应：', redact(res.text[:300]))
        except requests.RequestException as e:
            raise LoginRetry(f'二次验证请求失败：{e}')

        # 服务器明确拒绝时立刻报出它的原话，别等到后面"没有 ticket"才发现
        try:
            vres = res.json()
        except ValueError:
            vres = None
        if isinstance(vres, dict) and not (vres.get('meta') or {}).get('success', False):
            reason = (vres.get('meta') or {}).get('message') or redact(res.text[:200])
            raise LoginFatal(
                f'密保验证被拒绝：{reason}。'
                '若是「请选择正确的验证方式」，说明账号只允许手机短信验证；'
                '若是答案错误，请核对 CREDENTIAL（密保答案）与 PRINCIPAL（密保问题）',
                code,
            )

        payload = submit_ticket(session, data)
        print('二次登录响应：', redact(payload))
        data_obj, code = ensure_code_ok(payload)
        if code == 'TWOVERIFY':
            raise LoginFatal(
                '二次验证提交后仍要求验证：密保未能通过，或账号当前只允许手机短信验证。'
                '请到 安全中心 确认二次验证方式已切为「密保问题」并已设置问题/答案',
                code,
            )

    ticket = pick_ticket(payload)
    if not ticket:
        raise LoginFatal(f'登录响应里没有 ticket：{redact(payload)[:300]}')
    return ticket


def UpdateCookie(session, ticket):
    try:
        response = session.get(SERVICE, params={'ticket': ticket}, timeout=30)
    except requests.RequestException as e:
        raise LoginRetry(f'用 ticket 换 cookie 时网络异常：{e}')
    session.cookies.update(response.cookies)
    if not response.cookies:
        print(f'警告：换 cookie 的响应没有 Set-Cookie（HTTP {response.status_code}），ticket 可能已失效')


# ------------------------------ 签到 ------------------------------
CURRENT_WEU = ''   # 运行期保存最新的 _WEU（服务端每次都会下发新的）


def fetch_role_config(session):
    """探活并取最新 _WEU。code 非 0 或返回登录页都视为会话失效。"""
    global CURRENT_WEU
    use_weu = CURRENT_WEU or env('WEU')
    try:
        response = session.post(
            ROLE_URL,
            cookies={'_WEU': use_weu},
            data={'data': '{"APPID":"5405362541914944","APPNAME":"swmzncqapp"}'},
            timeout=30,
        )
    except requests.RequestException as e:
        raise LoginRetry(f'取角色配置时网络异常：{e}')

    text = response.text or ''
    if text.lstrip().startswith('<') or 'cas' in text[:200].lower():
        # 被网关重定向到统一认证登录页 = 会话已失效
        raise LoginFatal(
            '_WEU 会话已失效（请求被重定向到统一认证登录页）。'
            '请重新在浏览器登录学工系统，从开发者工具 Application → Cookie → xsfw.gzist.edu.cn '
            '复制最新的 _WEU 值，更新到仓库 Secrets 里的 WEU',
        )
    try:
        payload = response.json()
    except ValueError:
        raise LoginRetry(f'取角色配置返回非 JSON（HTTP {response.status_code}）：{text[:200]}')

    if str(payload.get('code')) != '0':
        raise LoginFatal(
            f'学工系统会话已失效：{payload.get("msg")!r}。请更新 Secrets 里的 WEU',
        )
    _WEU = response.cookies.get('_WEU') or use_weu
    CURRENT_WEU = _WEU
    return payload, _WEU


def doWork(session):
    payload, _WEU = fetch_role_config(session)
    print('角色配置：', payload.get('data'))
    if not _WEU:
        print('警告：没拿到 _WEU，签到大概率会失败')
    cookies = {'_WEU': _WEU}

    if env('DRY_RUN') == '1':
        print('[DRY_RUN] 会话有效，跳过签到提交（未写入学校系统）')
        return '会话有效（DRY_RUN 未签到）'

    data_by = {
        'data': '{"SFFWN":"1","DDDM":"134D3343A40D51AFE0630717000A7549","DDMC":"广州理工学院白云区",'
                '"QDJD":113.46617498988796,"QDWD":23.263957044502487,'
                '"RWBH":"16FC8C91BCDDEC67E0630717000A97E1","QDPL":"2"}',
    }
    data_hz = {
        'data': '{"SFFWN":"1","DDDM":"b2c1441606da4efbb9fe5b2b89226396","DDMC":"广州理工学院(博罗校区)",'
                '"QDJD":114.08675193786623,"QDWD":23.186742693715477,'
                '"RWBH":"16FC8C91BCDDEC67E0630717000A97E1","QDPL":"2"}',
    }

    # 学号前 4 位是入学年份，决定博罗 / 白云校区
    try:
        enroll_year = int(env('USERNAME')[:4])
    except ValueError:
        raise LoginFatal(f'学号前 4 位不是年份，无法判断校区：{env("USERNAME")!r}')

    if enroll_year >= datetime.now().year:
        print('定位hz')
        body = data_hz
    else:
        print('定位by')
        body = data_by

    response = session.post(SIGN_URL, cookies=cookies, data=body, timeout=30)
    try:
        result = response.json()['msg']
        print('签到结果: ' + result)
        return result
    except json.JSONDecodeError as e:
        print(f'签到异常: JSON解析错误 - {e}')
        print(f'服务器响应内容: {response.text[:500] if response.text else "空响应"}')
        return '查寝失败'
    except Exception as e:
        print(f'签到异常: {e}')
        print(f'服务器响应内容: {response.text[:500] if response.text else "空响应"}')
        return '查寝失败'


def main():
    global CURRENT_WEU
    session = init()
    saved_weu = env('WEU')
    if saved_weu:
        # 有 _WEU 就直接用学工系统会话，完全跳过密码登录 / 验证码 / 二次验证
        print(f'使用已保存的 _WEU 会话（长度 {len(saved_weu)}），跳过登录与二次验证')
        CURRENT_WEU = saved_weu
    else:
        ticket = login(session)
        UpdateCookie(session, ticket)

    # 定时任务每 2 小时跑一次，只有目标小时才真正签到，其余时间只探活保活
    sign_hour = env('SIGN_HOUR')
    now = beijing_now()
    if sign_hour and str(now.hour) != sign_hour:
        fetch_role_config(session)
        msg = f'会话有效（北京时间 {now:%H:%M}，非签到时段，仅保活）'
        print(msg)
        return msg
    return doWork(session)


if __name__ == '__main__':
    attempt = 0
    last_error = ''
    while attempt < MAX_ATTEMPTS:
        try:
            result = main()
            print('执行成功！')
            send_QQ_email_plain(result)
            sys.exit(0 if '失败' not in result else 1)

        except LoginFatal as e:
            # 账号/密码/配置问题：重试也是同样结果，直接报警退出
            print(f'[致命错误·不再重试] {e}')
            send_QQ_email_plain(f'登录失败，无需重试：{e}')
            sys.exit(1)

        except LoginRetry as e:
            attempt += 1
            last_error = str(e)
            print(f'尝试 {attempt} 次失败（可重试）：{e}')
            if attempt < MAX_ATTEMPTS:
                time.sleep(3 * attempt)

        except Exception as e:
            attempt += 1
            last_error = f'{type(e).__name__}: {e}'
            print(f'尝试 {attempt} 次失败，错误信息：{last_error}')
            if attempt < MAX_ATTEMPTS:
                time.sleep(3 * attempt)

    print(f'连续 {MAX_ATTEMPTS} 次执行失败，最后一次原因：{last_error}')
    send_QQ_email_plain(f'连续{MAX_ATTEMPTS}次执行失败！请手动查寝！最后一次原因：{last_error}')
    print('已达最大尝试次数，程序结束。')
    sys.exit(1)
