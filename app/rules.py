import re
from typing import Dict, List

RULES = [
    ("SQL注入尝试", "high", re.compile(r"union|select|sleep\(|benchmark\(|information_schema|or%201=1", re.I), "检查参数化查询、WAF拦截日志和后端数据库异常"),
    ("XSS尝试", "medium", re.compile(r"<script|javascript:|onerror=|alert\(", re.I), "对输出进行HTML编码，过滤危险标签和事件属性"),
    ("敏感文件探测", "medium", re.compile(r"/\.env|/config|/backup|/\.git", re.I), "确认敏感文件未暴露，检查Web根目录权限"),
    ("后台路径扫描", "low", re.compile(r"/wp-admin|/phpmyadmin|/admin", re.I), "检查管理后台访问控制和日志频率"),
]


def analyze_line(line: str) -> List[Dict]:
    alerts = []
    for name, level, pattern, advice in RULES:
        if pattern.search(line):
            alerts.append({"type": name, "level": level, "raw": line.strip(), "advice": advice})
    if ' 401 ' in line:
        alerts.append({"type": "认证失败", "level": "low", "raw": line.strip(), "advice": "关注同一IP短时间多次失败登录，必要时加入封禁策略"})
    if ' 500 ' in line:
        alerts.append({"type": "服务异常", "level": "medium", "raw": line.strip(), "advice": "检查应用错误日志，确认是否由攻击触发"})
    return alerts
