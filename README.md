# Mini SOC Log Analyzer

一个面向 **安全运维 / SOC 初级分析 / 日志分析实习** 的轻量级日志分析与告警分级项目。

> 项目定位：模拟企业安全运维中“日志导入、攻击特征识别、告警分级、日报输出”的基础流程。仅使用样例日志，不针对真实第三方目标。

## 功能

- 导入 Nginx access.log 样例
- 识别 SQL 注入、XSS、目录扫描、敏感路径访问、异常状态码
- 统计攻击 IP、攻击类型、状态码分布
- 按规则生成高/中/低风险告警
- FastAPI 提供接口，SQLite 存储结果
- Docker 一键启动

## 快速开始

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

访问：

- `GET /`：项目说明
- `POST /api/import-sample`：导入样例日志
- `GET /api/alerts`：查看告警
- `GET /api/summary`：查看统计摘要

Docker：

```bash
docker compose up -d --build
```

## 简历描述

> 基于 FastAPI + SQLite 搭建安全日志分析与告警分级平台，导入 Nginx 访问日志样例，通过规则匹配识别 SQL 注入、XSS、目录扫描、敏感路径访问和异常状态码，并按风险等级生成告警与统计摘要，熟悉安全运维中日志分析、告警初筛和事件记录流程。
