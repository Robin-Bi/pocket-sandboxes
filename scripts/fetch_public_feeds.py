#!/usr/bin/env python3
"""Fetch public engineering/security & regulatory policy feeds into PWA live-feed JSONs.

Stdlib only. Strict timeout per source (<=10s), graceful offline degradation,
stable-id deduplication, max 60 items, atomic file writes.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
TC_FEED_PATH = REPO_ROOT / "docs" / "tc-8f3a9c12" / "data" / "live-feed.json"
FR_FEED_PATH = REPO_ROOT / "docs" / "fr-4d9e1b76" / "data" / "live-feed.json"

MAX_ITEMS = 60
TIMEOUT_SEC = 10
USER_AGENT = "PocketSandboxes-FeedSync/1.0 (+public-rss-reader)"

CURATED_FINREG_SPOTLIGHTS = [
    {
        "id": "fr-spot-001",
        "tag": "资本/RWA",
        "source": "公开法规精要 · 资本管理办法",
        "date": "2026-12-25",
        "title": "新资本办法下个人住房按揭 LTV 分档权重自查清单",
        "summary": "2023 年第 4 号令明确按房产是否完工、还款来源与最新抵押率(LTV)精细划分权重（20%–105%），替代旧版一刀切 50%。",
        "action": "核查逻辑层是否区分「期房未封顶」「首套自住」「非自住投资」并保留押品重估时间戳。",
        "url": "https://www.nfra.gov.cn/"
    },
    {
        "id": "fr-spot-002",
        "tag": "风险分类",
        "source": "公开法规精要 · 风险分类办法",
        "date": "2026-12-25",
        "title": "重组资产 1 年观察期不得被二次展期日期重置",
        "summary": "2023 年第 1 号令第 13–14 条要求重组资产设置至少 1 年观察期，期内若再度恶化或发生合同调整应重新评估起始日。",
        "action": "建议数仓持久化首次重组日与观察期截止日，并用 SQL 检核观察期内违规回升正常类的借据。",
        "url": "https://www.nfra.gov.cn/"
    },
    {
        "id": "fr-spot-003",
        "tag": "EAST 5.0",
        "source": "公开数据治理 · 总分核对",
        "date": "2026-12-25",
        "title": "1104 G01 与 EAST 5.0 贷余总分核对常见四大差额因子",
        "summary": "总账与分户差额高频来源：应计利息列示口径差异、贴现未摊销利息调整、核销转表外时点差、以及跨日批处理切片不同步。",
        "action": "搭建「黄金明细层 + 合法口径调节因子表」，每日自动核对并输出调节后残差。",
        "url": "https://www.nfra.gov.cn/"
    },
    {
        "id": "fr-spot-004",
        "tag": "二代征信",
        "source": "公开规范精要 · 征信合规",
        "date": "2026-12-25",
        "title": "征信不良报送事先告知与 20 日异议核查闭环要点",
        "summary": "依据《征信业管理条例》第 15 条及 20 日异议规则，除合同明确约定外应提前通知客户；异议须自收到之日起 20 日内书面答复。",
        "action": "前置「告知回执留痕校验」，对结清(C)、代偿(G)与更正报文建立 T+1 监控队列。",
        "url": "https://www.pbc.gov.cn/"
    },
    {
        "id": "fr-spot-005",
        "tag": "人行统计",
        "source": "公开制度精要 · 金融统计",
        "date": "2026-12-25",
        "title": "严防非银 SPV / 信托计划存放误归一般性企业存款",
        "summary": "国民经济部门分类要求严格区分实体经济企业存款与非存款类金融机构存放，错映射会直接扭曲 M2 与准备金口径。",
        "action": "在 ECIF 主数据层引入金融机构类型枚举白名单，按产品码与主体码定期交叉复核科目。",
        "url": "https://www.pbc.gov.cn/"
    },
    {
        "id": "fr-spot-006",
        "tag": "信贷新规",
        "source": "公开法规精要 · 2024 三个办法",
        "date": "2026-12-25",
        "title": "2024 流贷受托支付与 3/5 年期限红线贷后核验",
        "summary": "国家金融监管总局 2024 年第 2 号令收紧流贷期限并细化受托支付阈值，强化放款后多跳资金流向穿透。",
        "action": "监测同客户放款后 T+7 内经 1–2 户过渡账户流入房地产/证券等受限行业的异常链路。",
        "url": "https://www.nfra.gov.cn/"
    },
]

CURATED_TECH_FALLBACKS = [
    {
        "id": "tc-spot-001",
        "tag": "Linux",
        "severity": "live",
        "source": "内核与容器精要",
        "date": "2026-12-25",
        "title": "Go 1.19+ 在 cgroup v2 容器中建议对齐 GOMEMLIMIT",
        "summary": "默认 GC 目标只感知自身堆增长比例，不知道容器 memory.max；突发分配极易在触发 GC 前先被 OOM Killer Exit 137。",
        "action": "将 GOMEMLIMIT 设为容器内存上限的 75%–85%，并监控 memory.events 中的 high/oom_kill 计数。",
        "cmd": "GOMEMLIMIT=400MiB ./server",
        "url": "https://tip.golang.org/doc/gc-guide"
    },
    {
        "id": "tc-spot-002",
        "tag": "Security",
        "severity": "live",
        "source": "云原生安全基线",
        "date": "2026-12-25",
        "title": "云主机默认强制 IMDSv2 阻断 SSRF 偷凭证链路",
        "summary": "仅依赖 GET 即可读取临时角色凭证的 IMDSv1 已成 SSRF 高危放大器；强制 PUT 获取短期 Token 并设 HopLimit=1 可拦截转发。",
        "action": "同时在应用出网层固定 DNS 解析后校验过的公网 IP 建连，杜绝 DNS Rebinding。",
        "cmd": "curl -s -o /dev/null -w '%{http_code}\\n' http://169.254.169.254/latest/meta-data/",
        "url": "https://owasp.org/Top10/"
    },
]


def now_iso() -> str:
    tz = dt.timezone(dt.timedelta(hours=8))
    return dt.datetime.now(tz).isoformat(timespec="seconds")


def clean_text(raw: str | None, limit: int = 220) -> str:
    if not raw:
        return ""
    txt = html.unescape(raw)
    txt = re.sub(r"<[^>]+>", " ", txt)
    txt = re.sub(r"\s+", " ", txt).strip()
    if len(txt) > limit:
        txt = txt[: limit - 1].rstrip() + "…"
    return txt


def stable_id(prefix: str, key: str) -> str:
    return f"{prefix}-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:12]}"


def http_get_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT_SEC) as resp:
        return resp.read()


def load_existing(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        items = data.get("items", [])
        return items if isinstance(items, list) else []
    except Exception:
        return []


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".feed-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def merge_items(new_items: list[dict[str, Any]], old_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    merged: list[dict[str, Any]] = []
    for item in [*new_items, *old_items]:
        item_id = str(item.get("id") or "").strip()
        if not item_id or item_id in seen:
            continue
        seen.add(item_id)
        merged.append(item)
        if len(merged) >= MAX_ITEMS:
            break
    return merged


def fetch_cisa_kev(limit: int = 8) -> tuple[list[dict[str, Any]], str]:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        raw = http_get_bytes(url)
        data = json.loads(raw.decode("utf-8", errors="replace"))
        vulns = data.get("vulnerabilities", [])
        vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
        out = []
        for v in vulns[:limit]:
            cve = str(v.get("cveID", "")).strip()
            if not cve:
                continue
            vendor = clean_text(v.get("vendorProject", ""), 40)
            product = clean_text(v.get("product", ""), 40)
            name = clean_text(v.get("vulnerabilityName", ""), 90)
            desc = clean_text(v.get("shortDescription", ""), 180)
            action = clean_text(v.get("requiredAction", ""), 160)
            out.append({
                "id": stable_id("cisa", cve),
                "tag": "KEV 实exploit",
                "severity": "crit",
                "source": f"CISA KEV · {vendor}",
                "date": str(v.get("dateAdded", ""))[:10],
                "title": f"{cve}：{name or product}",
                "summary": f"{vendor} {product} — {desc}",
                "action": action or "尽快核对资产版本并按厂商公告升级补丁，阻断非必要公网暴露。",
                "cmd": f"# 资产排查关键词：{vendor} {product} / {cve}",
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
            })
        return out, f"ok:{len(out)}"
    except Exception as exc:
        return [], f"fallback:{type(exc).__name__}"


def parse_rss_items(xml_bytes: bytes, source_label: str, tag: str, limit: int = 5) -> list[dict[str, Any]]:
    root = ET.fromstring(xml_bytes)
    items: list[dict[str, Any]] = []
    # RSS 2.0
    for node in root.findall(".//item")[:limit]:
        title = clean_text(node.findtext("title"), 100)
        link = clean_text(node.findtext("link"), 260)
        desc = clean_text(node.findtext("description"), 190)
        pub = clean_text(node.findtext("pubDate"), 40)
        if not title or not link:
            continue
        date_str = pub[:16]
        items.append({
            "id": stable_id(tag.lower(), link),
            "tag": tag,
            "severity": "live",
            "source": source_label,
            "date": date_str,
            "title": title,
            "summary": desc or title,
            "action": "建议结合痛点 → 解法 → 增量价值拆解，沉淀一条「旧认知 → 新视角」笔记。",
            "cmd": "",
            "url": link if link.startswith(("https://", "http://")) else "",
        })
    return items


def fetch_rss(url: str, source_label: str, tag: str, limit: int = 5) -> tuple[list[dict[str, Any]], str]:
    try:
        raw = http_get_bytes(url)
        items = parse_rss_items(raw, source_label, tag, limit=limit)
        return items, f"ok:{len(items)}"
    except Exception as exc:
        return [], f"fallback:{type(exc).__name__}"


def build_techcraft_feed(offline: bool = False) -> dict[str, Any]:
    old_items = load_existing(TC_FEED_PATH)
    status: dict[str, str] = {}
    new_items: list[dict[str, Any]] = []

    if offline:
        status["mode"] = "offline"
    else:
        cisa_items, status["cisa_kev"] = fetch_cisa_kev(limit=8)
        cf_items, status["cloudflare_blog"] = fetch_rss(
            "https://blog.cloudflare.com/rss/", "Cloudflare Blog", "架构/网络", limit=5
        )
        lwn_items, status["lwn"] = fetch_rss(
            "https://lwn.net/headlines/rss", "LWN.net", "Linux 内核", limit=5
        )
        new_items.extend(cisa_items)
        new_items.extend(cf_items)
        new_items.extend(lwn_items)
        status["mode"] = "online" if new_items else "offline-fallback"

    if not new_items and not old_items:
        new_items = list(CURATED_TECH_FALLBACKS)
    elif not old_items:
        new_items.extend(CURATED_TECH_FALLBACKS)

    merged = merge_items(new_items, old_items)
    return {
        "updated_at": now_iso(),
        "source_status": status,
        "items": merged,
    }


def fetch_gov_cn_finance(limit: int = 6) -> tuple[list[dict[str, Any]], str]:
    """Best-effort fetch of public China State Council / gov.cn policy release RSS/JSON."""
    url = "https://www.gov.cn/zhengce/zuixin/ZUIXINZHENGCE.json"
    keywords = (
        "金融", "银行", "信贷", "征信", "反洗钱", "资本", "支付", "货币",
        "贷款", "票据", "存款", "外汇", "理财", "信托", "证券", "债券",
        "数据安全", "网络安全", "个人信息保护", "保险"
    )
    try:
        raw = http_get_bytes(url)
        data = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(data, list):
            return [], "fallback:unexpected_shape"
        out: list[dict[str, Any]] = []
        for entry in data:
            title = clean_text(str(entry.get("TITLE") or ""), 110)
            if not title or not any(kw in title for kw in keywords):
                continue
            link = str(entry.get("URL") or "").strip()
            pub = str(entry.get("DOCRELPUBTIME") or "")[:10]
            if not link.startswith("http"):
                continue
            out.append({
                "id": stable_id("govcn", link),
                "tag": "公开政策",
                "source": "中国政府网 · 最新政策",
                "date": pub,
                "title": title,
                "summary": "命中金融/银行/数据/安全关键词的公开权威政策发布，建议研读是否影响业务口径或数据采集字段。",
                "action": "关注监管报送（1104 / EAST / 人行统计 / 一表通 / 二代征信）及数据安全合规配套细则。",
                "url": link,
            })
            if len(out) >= limit:
                break
        return out, f"ok:{len(out)}"
    except Exception as exc:
        return [], f"fallback:{type(exc).__name__}"


def build_finreg_feed(offline: bool = False) -> dict[str, Any]:
    old_items = load_existing(FR_FEED_PATH)
    status: dict[str, str] = {}
    new_items: list[dict[str, Any]] = []

    if offline:
        status["mode"] = "offline"
    else:
        gov_items, status["gov_cn"] = fetch_gov_cn_finance(limit=6)
        new_items.extend(gov_items)
        status["mode"] = "online" if gov_items else "curated-spotlight"

    # Deterministic daily spotlight rotation from curated public statutory pool
    day_idx = dt.date.today().toordinal() % len(CURATED_FINREG_SPOTLIGHTS)
    spotlight = dict(CURATED_FINREG_SPOTLIGHTS[day_idx])
    spotlight["date"] = dt.date.today().isoformat()
    # Keep stable id so consecutive runs stay strictly idempotent
    new_items.append(spotlight)

    if not old_items:
        new_items.extend(CURATED_FINREG_SPOTLIGHTS)

    merged = merge_items(new_items, old_items)
    return {
        "updated_at": now_iso(),
        "source_status": status,
        "items": merged,
    }


def main() -> int:
    offline = "--offline" in sys.argv
    tc_payload = build_techcraft_feed(offline=offline)
    fr_payload = build_finreg_feed(offline=offline)
    atomic_write_json(TC_FEED_PATH, tc_payload)
    atomic_write_json(FR_FEED_PATH, fr_payload)
    print(json.dumps({
        "ok": True,
        "techcraft": {"count": len(tc_payload["items"]), "status": tc_payload["source_status"]},
        "finreg": {"count": len(fr_payload["items"]), "status": fr_payload["source_status"]},
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
