"""Zero-config online lookup & optional AI annotation service with local JSON cache."""

from __future__ import annotations

import json
import os
import re
from typing import Optional
from urllib.parse import quote_plus

import requests
from bs4 import BeautifulSoup

_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
}


from core.paths import get_data_dir


def get_app_data_dir() -> str:
    return get_data_dir()


def _cache_file_path() -> str:
    return os.path.join(get_app_data_dir(), "web_cache.json")


def load_web_cache() -> dict[str, dict]:
    fp = _cache_file_path()
    if not os.path.isfile(fp):
        return {}
    try:
        with open(fp, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_web_cache(cache: dict[str, dict]) -> None:
    fp = _cache_file_path()
    try:
        with open(fp, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def clear_web_cache() -> None:
    fp = _cache_file_path()
    if os.path.isfile(fp):
        try:
            os.remove(fp)
        except OSError:
            pass


def _sanitize_query_name(name: str) -> str:
    """Strip any drive letters, paths, or usernames so only a generic item name is sent online."""
    base = os.path.basename(name.strip().rstrip("\\/"))
    return re.sub(r"[\\/:*?\"<>|]+", " ", base).strip()


def _infer_safety_hint(text: str) -> str:
    low = text.lower()
    if any(k in low for k in ("系统核心", "不可删除", "不要删除", "驱动", "system32", "windows核心", "do not delete")):
        return "不建议清理（疑似系统或软件核心组件）"
    if any(k in low for k in ("缓存", "临时文件", "日志", "可以删除", "可安全清理", "cache", "temp")):
        return "通常可安全清理（疑似缓存或临时文件）"
    return "建议人工核对后决定（疑似软件数据或个人目录）"


def _query_openai_compatible(clean_name: str, is_dir: bool, hint: str, api_config: dict) -> Optional[dict]:
    base_url = (api_config.get("base_url") or "").strip().rstrip("/")
    api_key = (api_config.get("api_key") or "").strip()
    model = (api_config.get("model") or "").strip() or "gpt-4o-mini"
    if not base_url or not api_key:
        return None

    endpoint = base_url if base_url.endswith("/chat/completions") else f"{base_url}/chat/completions"
    kind = "文件夹" if is_dir else "文件"
    prompt = (
        f"请用简体中文简要说明 Windows 磁盘中名为「{clean_name}」的{kind}通常属于什么软件或有什么用途，"
        f"并判断清理它是否会影响电脑或软件运行（补充特征：{hint or '无'}）。控制在 80 字以内。"
    )
    try:
        resp = requests.post(
            endpoint,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": "你是 Windows 系统与软件文件分析助手，回答精炼准确。"},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.2,
                "max_tokens": 180,
            },
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            text = data["choices"][0]["message"]["content"].strip()
            if text:
                return {
                    "summary": f"AI 分析：{text}",
                    "safety_hint": _infer_safety_hint(text),
                    "source": "ai_api",
                    "urls": [],
                }
    except Exception:
        return None
    return None


def _search_bing(query: str, timeout: int = 6) -> list[dict[str, str]]:
    url = f"https://cn.bing.com/search?q={quote_plus(query)}"
    resp = requests.get(url, headers=_HEADERS, timeout=timeout)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")
    results: list[dict[str, str]] = []
    for li in soup.select("li.b_algo"):
        a = li.select_one("h2 a")
        p = li.select_one(".b_caption p") or li.select_one("p")
        title = a.get_text(" ", strip=True) if a else ""
        snippet = p.get_text(" ", strip=True) if p else ""
        href = a.get("href", "") if a else ""
        if snippet or title:
            results.append({"title": title, "snippet": snippet, "url": href})
        if len(results) >= 3:
            break
    return results


def _search_ddg(query: str, timeout: int = 6) -> list[dict[str, str]]:
    url = f"https://html.duckduckgo.com/html/?q={quote_plus(query)}"
    resp = requests.get(url, headers=_HEADERS, timeout=timeout)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")
    results: list[dict[str, str]] = []
    for div in soup.select("div.result"):
        a = div.select_one("a.result__a")
        s = div.select_one("a.result__snippet")
        title = a.get_text(" ", strip=True) if a else ""
        snippet = s.get_text(" ", strip=True) if s else ""
        href = a.get("href", "") if a else ""
        if snippet or title:
            results.append({"title": title, "snippet": snippet, "url": href})
        if len(results) >= 3:
            break
    return results


def lookup_online(
    name: str,
    is_dir: bool,
    hint: str = "",
    api_config: Optional[dict] = None,
    use_cache: bool = True,
) -> dict:
    """Query the purpose of a folder or file name online, with persistent caching."""
    clean_name = _sanitize_query_name(name)
    if not clean_name:
        return {
            "summary": "名称为空，无法联网查询",
            "safety_hint": "未知",
            "source": "none",
            "urls": [],
            "error": "empty_name",
        }

    cache_key = f"{'dir' if is_dir else 'file'}:{clean_name.lower()}"
    cache = load_web_cache() if use_cache else {}
    if use_cache and cache_key in cache:
        cached = dict(cache[cache_key])
        cached["from_cache"] = True
        return cached

    if api_config and api_config.get("api_key"):
        ai_res = _query_openai_compatible(clean_name, is_dir, hint, api_config)
        if ai_res:
            if use_cache:
                cache[cache_key] = ai_res
                save_web_cache(cache)
            return ai_res

    kind_kw = "文件夹 是什么 可以删除吗" if is_dir else "文件 是什么 可以删除吗"
    query = f"Windows {clean_name} {kind_kw}"

    hits: list[dict[str, str]] = []
    err_msg = ""
    for search_fn in (_search_bing, _search_ddg):
        try:
            hits = search_fn(query, timeout=6)
            if hits:
                break
        except Exception as exc:
            err_msg = str(exc)
            continue

    if not hits:
        return {
            "summary": "未能从网络获取有效结果（可能处于离线状态或搜索接口暂时受限），请参考本地特征分析。",
            "safety_hint": "建议保留或结合文件后缀人工核对",
            "source": "offline_or_blocked",
            "urls": [],
            "error": err_msg,
        }

    snippets = []
    urls = []
    for h in hits[:2]:
        part = h["snippet"] or h["title"]
        part = re.sub(r"\s+", " ", part).strip()
        if len(part) > 120:
            part = part[:118] + "..."
        if part:
            snippets.append(part)
        if h.get("url"):
            urls.append(h["url"])

    combined = " | ".join(snippets)
    res = {
        "summary": f"联网检索摘要：{combined}",
        "safety_hint": _infer_safety_hint(combined),
        "source": "web_search",
        "urls": urls,
    }
    if use_cache:
        cache[cache_key] = res
        save_web_cache(cache)
    return res
