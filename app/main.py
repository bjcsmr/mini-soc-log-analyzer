import re
import sqlite3
from pathlib import Path

from fastapi import FastAPI
from .rules import analyze_line

APP_DIR = Path(__file__).resolve().parent.parent
DB = APP_DIR / 'reports' / 'alerts.db'
SAMPLE = APP_DIR / 'data' / 'sample_access.log'
app = FastAPI(title='Mini SOC Log Analyzer', version='0.1.0')


def init_db():
    DB.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS alerts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_ip TEXT,
        type TEXT,
        level TEXT,
        raw TEXT,
        advice TEXT
    )""")
    conn.commit()
    conn.close()


def extract_ip(line: str) -> str:
    m = re.match(r'(\S+)', line)
    return m.group(1) if m else 'unknown'


@app.on_event('startup')
def startup():
    init_db()


@app.get('/')
def index():
    return {
        'project': 'Mini SOC Log Analyzer',
        'usage': ['POST /api/import-sample', 'GET /api/alerts', 'GET /api/summary'],
        'note': '仅用于样例日志和授权环境的安全运维学习。'
    }


@app.post('/api/import-sample')
def import_sample():
    init_db()
    conn = sqlite3.connect(DB)
    conn.execute('DELETE FROM alerts')
    count = 0
    for line in SAMPLE.read_text(encoding='utf-8').splitlines():
        for alert in analyze_line(line):
            conn.execute('INSERT INTO alerts(source_ip,type,level,raw,advice) VALUES(?,?,?,?,?)',
                         (extract_ip(line), alert['type'], alert['level'], alert['raw'], alert['advice']))
            count += 1
    conn.commit()
    conn.close()
    return {'imported_alerts': count}


@app.get('/api/alerts')
def alerts():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute('SELECT * FROM alerts ORDER BY id DESC').fetchall()]
    conn.close()
    return rows


@app.get('/api/summary')
def summary():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    by_level = [dict(r) for r in conn.execute('SELECT level, COUNT(*) count FROM alerts GROUP BY level').fetchall()]
    by_type = [dict(r) for r in conn.execute('SELECT type, COUNT(*) count FROM alerts GROUP BY type ORDER BY count DESC').fetchall()]
    top_ip = [dict(r) for r in conn.execute('SELECT source_ip, COUNT(*) count FROM alerts GROUP BY source_ip ORDER BY count DESC LIMIT 5').fetchall()]
    conn.close()
    return {'by_level': by_level, 'by_type': by_type, 'top_ip': top_ip}
