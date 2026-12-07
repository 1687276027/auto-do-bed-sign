# @Time : 15/7/2024 下午9:53
# @Author : G5116
import os
import smtplib
from datetime import datetime
from email.mime.text import MIMEText

import pytz

# 【安全提醒】原文件把发件邮箱和 QQ 邮箱授权码写死在公开仓库里，任何人拿到都能用它发垃圾邮件。
# 现在优先从 Secrets 读取（MAIL_USER / MAIL_PASS），没有配置时才回落到原来的值，
# 保证你现有流程不断，但强烈建议配置自己的发件邮箱并吊销已泄露的授权码。
DEFAULT_SENDER = 'zhangweiluo2005@qq.com'
DEFAULT_PASSWD = 'mlqabdckjdfvbadj'


def get_beijing_time():
    # 设置UTC和北京时间的时区
    utc_zone = pytz.utc
    beijing_zone = pytz.timezone('Asia/Shanghai')
    # 获取当前的UTC时间，并添加UTC时区信息
    utc_time = datetime.now(utc_zone)
    # 将UTC时间转换为北京时间
    beijing_time = utc_time.astimezone(beijing_zone)
    # 格式化北京时间为 "年-月-日 星期几 时:分" 格式
    return beijing_time.strftime('%Y-%m-%d %A %H:%M')


def send_QQ_email_plain(content):
    sender = user = (os.getenv('MAIL_USER') or '').strip() or DEFAULT_SENDER
    passwd = (os.getenv('MAIL_PASS') or '').strip() or DEFAULT_PASSWD
    receiver = (os.getenv('EMAIL_ADDRESS') or '').strip()

    # 格式化北京时间为 "年-月-日 星期几 时:分" 格式
    formatted_date = get_beijing_time()

    # 纯文本内容
    msg = MIMEText(f'签到结果：{content}', 'plain', 'utf-8')

    # 判断签到结果是否成功
    result_status = "✅成功" if "成功" in content else "❌失败"

    # 设置邮件主题为今天的日期和星期以及签到结果状态
    msg['From'] = f'{sender}'
    msg['To'] = receiver
    msg['Subject'] = f'查寝 {result_status} {formatted_date}'  # 设置邮件主题

    if not receiver:
        print('EMAIL_ADDRESS 未配置，跳过发送邮件')
        return

    try:
        # 建立 SMTP 、SSL 的连接，连接发送方的邮箱服务器
        smtp = smtplib.SMTP_SSL('smtp.qq.com', 465, timeout=30)

        # 登录发送方的邮箱账号
        smtp.login(user, passwd)

        # 发送邮件：发送方，接收方，发送的内容
        smtp.sendmail(sender, receiver, msg.as_string())

        print('邮件发送成功')

        smtp.quit()
    except Exception as e:
        print(e)
        print('发送邮件失败')
