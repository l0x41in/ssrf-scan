#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
urlscan.py — поиск GET/POST-параметров, в которые передаётся URL,
с опциональной активной проверкой подстановкой canary-URL.

Что делает:
  1. Обходит сайт (BFS) в пределах указанного домена; поддомены можно
     включить через --subdomain-depth, --allow-subdomains,
     --discover-subdomains (crt.sh) или --seed.
  2. На каждой странице анализирует:
       - параметры query string самой страницы;
       - ссылки, iframe, картинки, скрипты и другие URL-атрибуты;
       - HTML-формы (GET и POST), включая скрытые поля.
  3. Находит параметры, значение или имя которых похоже на URL.
  4. С необязательным флагом --active подставляет вместо значения
     canary-URL и сравнивает ответ с baseline-запросом.
  5. Пишет отчёт (JSON), журнал тестов (JSONL) и лог (текст).

Примеры:
  python3 urlscan.py https://example.com --max-pages 50
  python3 urlscan.py https://example.com --active \\
      --canary https://uniquecanary.example/ssrf-test \\
      --out report.json --jsonl results.jsonl --log scan.log

ВАЖНО:
  Запускайте только против сайтов, которые вам принадлежат или на тестирование
  которых у вас есть письменное разрешение. Активная проверка отправляет
  реальные GET/POST-запросы и может изменить состояние приложения
  (создать/удалить запись, отправить письмо и т.п.). Для POST-форм
  используйте тестовый аккаунт и тестовые данные.
"""

from __future__ import annotations

import argparse
import html as html_module
import json
import logging
import re
import shlex
import sys
import threading
import time
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import (
    parse_qsl,
    quote,
    quote_plus,
    unquote,
    urlencode,
    urljoin,
    urlsplit,
    urlunsplit,
)
from urllib.robotparser import RobotFileParser

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

VERSION = "1.0.0"
DEFAULT_UA = f"urlscan/{VERSION} (authorized security testing)"

LOG = logging.getLogger("urlscan")

# ---------------------------------------------------------------------------
# Эвристики поиска URL-параметров
# ---------------------------------------------------------------------------

# Имена параметров/полей, которые обычно принимают URL, ссылку или путь.
URL_NAME_TOKENS = {
    "url", "uri", "link", "href", "redirect", "redirecturi", "redirecturl",
    "next", "target", "dest", "destination", "return", "returnto", "continue",
    "goto", "callback", "callbackurl", "cb", "out", "image", "img", "src",
    "source", "file", "path", "proxy", "fetch", "load", "domain", "host",
    "hostname", "site", "feed", "rss", "avatar", "webhook", "open", "view",
    "reference", "ref", "origin", "endpoint", "location", "to", "u",
}

ABSOLUTE_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
DOMAIN_VALUE_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}"
    r"(?::\d+)?(?:[/?#]\S*)?$",
    re.IGNORECASE,
)

# Ссылки на такие файлы не обходим (но параметры в них всё равно проверяем).
CRAWL_SKIP_EXT = re.compile(
    r"\.(?:jpe?g|png|gif|webp|svg|ico|bmp|tiff?|css|js|mjs|pdf|zip|rar|7z|gz|tar|"
    r"mp3|mp4|avi|mov|mkv|wav|ogg|webm|woff2?|ttf|eot|otf|docx?|xlsx?|pptx?|"
    r"exe|dmg|iso)(?:$|[?#])",
    re.IGNORECASE,
)

DEFAULT_CRAWL_EXCLUDE = (
    r"(?i)(?:/|\b)(?:logout|log-out|signout|sign-out|delete|remove|destroy|"
    r"unsubscribe|deactivate)(?:[/?.]|$)"
)

SCRIPT_URL_RE = re.compile(
    r"""(?:"|')((?:https?:)?//[^"'\s<>]+|/[^"'\s<>]*\?[^"'\s<>]+)(?:"|')""",
    re.IGNORECASE,
)

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)


def name_tokens(name: str) -> List[str]:
    """callbackUrl / callback_url / callback-url -> ['callback', 'url']."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t]


def _is_url_token(token: str) -> bool:
    """Проверяет токен с учётом множественного числа и суффикса-цифры."""
    candidates = {token}
    if len(token) > 4 and token.endswith("ies"):
        candidates.add(token[:-3] + "y")   # proxies -> proxy
    if len(token) > 4 and token.endswith("es"):
        candidates.add(token[:-2])         # fetches -> fetch
    if len(token) > 3 and token.endswith("s"):
        candidates.add(token[:-1])         # urls -> url, links -> link
    if re.search(r"\d+$", token):
        candidates.add(re.sub(r"\d+$", "", token))  # url1 -> url
    return any(c in URL_NAME_TOKENS for c in candidates)


def is_url_param_name(name: str) -> bool:
    tokens = name_tokens(name)
    if any(_is_url_token(t) for t in tokens):
        return True

    joined = "".join(tokens)
    joined = re.sub(r"\d+$", "", joined)
    # Например, "callbackurl", "redirecturi", "imageurl", "pageurls".
    return len(joined) > 5 and joined.endswith(("url", "uri", "urls", "uris"))


def url_value_reason(
    name: str,
    value: str,
    use_name_heuristics: bool = True,
) -> Optional[str]:
    """Возвращает причину, по которой параметр считается URL-параметром."""
    raw = value or ""
    v = raw.strip()
    decoded = unquote(v) if "%" in v else v

    for candidate in (v, decoded):
        if ABSOLUTE_URL_RE.search(candidate):
            return "value: absolute URL"
        if candidate.startswith("//") and len(candidate) > 2:
            return "value: protocol-relative URL"
        if DOMAIN_VALUE_RE.match(candidate):
            # "report.pdf" похоже на домен, но это скорее имя файла.
            if "/" not in candidate and CRAWL_SKIP_EXT.search(candidate):
                continue
            return "value: domain/path"

    if use_name_heuristics and is_url_param_name(name):
        return "name: URL-like parameter" + ("" if v else " (empty value)")
    return None


# ---------------------------------------------------------------------------
# Модели данных
# ---------------------------------------------------------------------------

@dataclass
class Page:
    url: str
    status: int
    content_type: str
    text: str


@dataclass
class Candidate:
    method: str                 # GET / POST
    url: str                    # URL запроса (для query-параметра — с query)
    param: str                  # имя параметра/поля
    location: str               # "query" или "body"
    original_value: str
    found_on: str               # страница, где обнаружен
    reason: str
    data: Optional[Dict[str, str]] = None  # тело POST-формы

    @property
    def key(self) -> Tuple[Any, ...]:
        if self.data:
            data_key: Tuple[Any, ...] = tuple(sorted(self.data.items()))
        else:
            data_key = ()
        return (
            self.method.upper(),
            self.url,
            self.param,
            self.location,
            data_key,
        )

    @property
    def baseline_key(self) -> Tuple[Any, ...]:
        """Одинаковые baseline-запросы не нужно отправлять дважды."""
        data_key = tuple(sorted(self.data.items())) if self.data else ()
        return (self.method.upper(), self.url, data_key)

    def build(self, value: Optional[str] = None) -> Tuple[str, str, Optional[Dict[str, str]]]:
        """Собирает запрос; value=None — оригинальный запрос."""
        method = self.method.upper()
        url = self.url
        data = dict(self.data) if self.data is not None else None

        if value is not None:
            if self.location == "query":
                url = replace_query_param(url, self.param, value)
            elif self.location == "body":
                if data is None:
                    data = {}
                data[self.param] = value

        return method, url, data

    def curl(self, value: Optional[str] = None) -> str:
        method, url, data = self.build(value)
        parts = ["curl", "-i", "-sS", "-X", method, shlex.quote(url)]
        if data:
            for k, v in data.items():
                parts.extend(["--data-urlencode", shlex.quote(f"{k}={v}")])
        return " ".join(parts)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method.upper(),
            "url": self.url,
            "param": self.param,
            "location": self.location,
            "original_value": self.original_value,
            "found_on": self.found_on,
            "reason": self.reason,
            "data": self.data,
            "curl": self.curl(),
        }


@dataclass
class Observation:
    status: Optional[int] = None
    elapsed_ms: int = 0
    location: Optional[str] = None
    body_length: int = 0
    content_type: str = ""
    reflected: bool = False
    reflected_needle: Optional[str] = None
    snippet: Optional[str] = None
    error: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "elapsed_ms": self.elapsed_ms,
            "location": self.location,
            "body_length": self.body_length,
            "content_type": self.content_type,
            "reflected": self.reflected,
            "reflected_needle": self.reflected_needle,
            "snippet": self.snippet,
            "error": self.error,
        }


# ---------------------------------------------------------------------------
# Утилиты URL
# ---------------------------------------------------------------------------

def is_http_url(url: str) -> bool:
    try:
        p = urlsplit(url)
    except ValueError:
        return False
    return p.scheme in ("http", "https") and bool(p.netloc)


def strip_fragment(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path, p.query, ""))


def normalize_target(raw: str, default_scheme: str = "https") -> str:
    raw = raw.strip()
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        raw = f"{default_scheme}://" + raw
    p = urlsplit(raw)
    if p.scheme not in ("http", "https") or not p.netloc:
        raise ValueError(f"Некорректный target: {raw!r}")
    return urlunsplit((p.scheme.lower(), p.netloc, p.path or "/", p.query, ""))


def normalize_key(url: str) -> str:
    """Ключ для дедупликации; порядок query-параметров не важен."""
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    try:
        port = p.port
    except ValueError:
        port = None
    if port and not (
        (p.scheme == "http" and port == 80)
        or (p.scheme == "https" and port == 443)
    ):
        netloc = f"{host}:{port}"
    else:
        netloc = host
    query = urlencode(sorted(parse_qsl(p.query, keep_blank_values=True)), doseq=True)
    return urlunsplit((p.scheme.lower(), netloc, p.path or "/", query, ""))


def replace_query_param(url: str, param: str, value: str) -> str:
    p = urlsplit(url)
    pairs = parse_qsl(p.query, keep_blank_values=True)
    replaced = False
    new_pairs: List[Tuple[str, str]] = []
    for k, v in pairs:
        if k == param:
            new_pairs.append((k, value))
            replaced = True
        else:
            new_pairs.append((k, v))
    if not replaced:
        new_pairs.append((param, value))
    query = urlencode(new_pairs, doseq=True)
    return urlunsplit((p.scheme, p.netloc, p.path, query, ""))


def merge_query(url: str, fields: Dict[str, str]) -> str:
    p = urlsplit(url)
    pairs = parse_qsl(p.query, keep_blank_values=True)
    pairs.extend(fields.items())
    query = urlencode(pairs, doseq=True)
    return urlunsplit((p.scheme, p.netloc, p.path, query, ""))


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def url_variants(value: str, include_host: bool = True) -> List[str]:
    """Варианты записи URL, которые могут встретиться в ответе сервера."""
    variants: List[str] = [value]
    try:
        netloc = urlsplit(value).netloc
    except ValueError:
        netloc = ""
    if include_host and netloc:
        variants.append(netloc)

    for candidate in list(variants):
        encoded = quote(candidate, safe="")
        variants.extend([
            encoded,
            quote_plus(candidate),
            html_module.escape(candidate),
            html_module.escape(encoded),
        ])
    # Убираем пустые и дубликаты, сохраняя порядок.
    return list(dict.fromkeys(v for v in variants if v))


# ---------------------------------------------------------------------------
# Разбор HTML без внешних зависимостей
# ---------------------------------------------------------------------------

class PageParser(HTMLParser):
    """Собирает ссылки, формы и inline-скрипты."""

    CRAWLABLE = {"a", "area", "iframe", "frame"}
    ASSET_ATTRS = {
        "img": ("src",),
        "script": ("src",),
        "link": ("href",),
        "source": ("src", "srcset"),
        "video": ("src", "poster"),
        "audio": ("src",),
        "embed": ("src",),
        "object": ("data",),
        "input": ("src",),
    }
    SKIP_INPUT_TYPES = {
        "submit", "button", "reset", "file", "image",
    }

    def __init__(self, max_script_len: int = 200_000) -> None:
        super().__init__(convert_charrefs=True)
        self.max_script_len = max_script_len
        self.base_href: Optional[str] = None
        self.links: List[Tuple[str, bool]] = []   # (url, можно ли обходить)
        self.forms: List[Dict[str, Any]] = []
        self.scripts: List[str] = []

        self._form: Optional[Dict[str, Any]] = None
        self._textarea: Optional[Dict[str, Any]] = None
        self._select: Optional[Dict[str, Any]] = None
        self._option: Optional[Dict[str, Any]] = None
        self._script_parts: Optional[List[str]] = None

    # -- helpers ---------------------------------------------------------

    def _add_link(self, raw: Optional[str], crawlable: bool) -> None:
        if raw:
            raw = raw.strip()
            if raw:
                self.links.append((raw, crawlable))

    def _add_field(self, name: Optional[str], value: str) -> None:
        if not self._form or not name:
            return
        # Одинаковые имена (checkbox) в dict не помещаются — берём первое.
        if name not in self._form["fields"]:
            self._form["fields"][name] = value

    def _finish_form(self) -> None:
        if self._form is not None:
            self.forms.append(self._form)
            self._form = None

    # -- HTMLParser callbacks -------------------------------------------

    def handle_starttag(self, tag: str, attrs_list: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        attrs = {k.lower(): (v if v is not None else "") for k, v in attrs_list}

        if tag == "base":
            self.base_href = attrs.get("href") or self.base_href
        elif tag in self.CRAWLABLE:
            self._add_link(attrs.get("href") or attrs.get("src"), True)
        elif tag in self.ASSET_ATTRS:
            for attr in self.ASSET_ATTRS[tag]:
                raw = attrs.get(attr)
                if not raw:
                    continue
                if attr == "srcset":
                    # Берём только первый кандидат из srcset.
                    raw = raw.split(",")[0].strip().split(" ")[0]
                self._add_link(raw, False)
        elif tag == "meta":
            if (attrs.get("http-equiv") or "").lower() == "refresh":
                m = re.search(
                    r"url\s*=\s*['\"]?([^'\";]+)",
                    attrs.get("content") or "",
                    re.IGNORECASE,
                )
                if m:
                    self._add_link(m.group(1).strip(), True)

        if tag == "form":
            if self._form is not None:
                self._finish_form()
            self._form = {
                "action": attrs.get("action") or "",
                "method": (attrs.get("method") or "GET").strip().upper(),
                "fields": OrderedDict(),
            }
        elif tag == "input":
            name = attrs.get("name")
            if not self._form or not name:
                return
            typ = (attrs.get("type") or "text").lower()
            if typ in self.SKIP_INPUT_TYPES:
                return
            if typ in ("checkbox", "radio") and "checked" not in attrs:
                return
            value = attrs.get("value")
            if value is None:
                value = "on" if typ in ("checkbox", "radio") else ""
            self._add_field(name, value)
        elif tag == "textarea":
            if self._form and attrs.get("name"):
                self._textarea = {"name": attrs["name"], "parts": []}
        elif tag == "select":
            if self._form and attrs.get("name"):
                self._select = {
                    "name": attrs["name"],
                    "selected": None,
                    "first": None,
                }
        elif tag == "option":
            if self._select is not None:
                self._option = {
                    "value": attrs.get("value"),
                    "selected": "selected" in attrs,
                    "parts": [],
                }
        elif tag == "script":
            if self._script_parts is None:
                self._script_parts = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "form":
            self._finish_form()
        elif tag == "textarea" and self._textarea is not None:
            value = "".join(self._textarea["parts"]).strip()
            self._add_field(self._textarea["name"], value)
            self._textarea = None
        elif tag == "select" and self._select is not None:
            chosen = self._select["selected"]
            if chosen is None:
                chosen = self._select["first"]
            self._add_field(self._select["name"], chosen if chosen is not None else "")
            self._select = None
            self._option = None
        elif tag == "option" and self._option is not None and self._select is not None:
            text = "".join(self._option["parts"]).strip()
            value = self._option["value"]
            if value is None:
                value = text
            if self._select["first"] is None:
                self._select["first"] = value
            if self._option["selected"] and self._select["selected"] is None:
                self._select["selected"] = value
            self._option = None
        elif tag == "script" and self._script_parts is not None:
            text = "".join(self._script_parts)
            if text and len(text) <= self.max_script_len:
                self.scripts.append(text)
            self._script_parts = None

    def handle_data(self, data: str) -> None:
        if self._script_parts is not None:
            self._script_parts.append(data)
        elif self._textarea is not None:
            self._textarea["parts"].append(data)
        elif self._option is not None:
            self._option["parts"].append(data)

    # -- public ----------------------------------------------------------

    def finish(self) -> None:
        self._finish_form()

    def resolved_links(self, page_url: str) -> List[Tuple[str, bool]]:
        base = urljoin(page_url, self.base_href) if self.base_href else page_url
        result: List[Tuple[str, bool]] = []
        for raw, crawlable in self.links:
            try:
                absolute = urljoin(base, raw)
            except ValueError:
                continue
            absolute = strip_fragment(absolute)
            if is_http_url(absolute):
                result.append((absolute, crawlable))
        return result

    def resolved_forms(self, page_url: str) -> List[Dict[str, Any]]:
        base = urljoin(page_url, self.base_href) if self.base_href else page_url
        result: List[Dict[str, Any]] = []
        for form in self.forms:
            action = (form.get("action") or "").strip()
            try:
                absolute = urljoin(base, action) if action else page_url
            except ValueError:
                continue
            absolute = strip_fragment(absolute)
            if not is_http_url(absolute):
                continue
            method = (form.get("method") or "GET").upper()
            if method not in ("GET", "POST"):
                continue
            result.append({
                "action": absolute,
                "method": method,
                "fields": dict(form.get("fields") or {}),
            })
        return result


# ---------------------------------------------------------------------------
# Ограничитель частоты запросов
# ---------------------------------------------------------------------------

class RateLimiter:
    def __init__(self, min_interval: float) -> None:
        self.min_interval = max(0.0, min_interval)
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            delay = self.min_interval - (now - self._last)
            if delay > 0:
                time.sleep(delay)
            self._last = time.monotonic()


# ---------------------------------------------------------------------------
# Сканер
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.start_url = normalize_target(args.target)
        base_host = (urlsplit(self.start_url).hostname or "").lower()
        # Разрешаем пару example.com / www.example.com: сайты часто
        # перенаправляют между ними, и это не должно ломать обход.
        self.scope_hosts = {base_host}
        if base_host.startswith("www."):
            self.scope_hosts.add(base_host[4:])
            self.scope_roots = {base_host[4:]} if base_host[4:] else {base_host}
        elif base_host:
            self.scope_hosts.add("www." + base_host)
            self.scope_roots = {base_host}
        else:
            self.scope_roots = set()

        self.subdomain_depth = max(0, int(args.subdomain_depth))
        self.allow_subdomains = bool(args.allow_subdomains)
        self.timeout = float(args.timeout)
        self.delay = float(args.delay)
        self.max_pages = int(args.max_pages)
        self.max_depth = int(args.max_depth)
        self.insecure = bool(args.insecure)
        self.parse_scripts = bool(args.parse_scripts)
        self.use_name_heuristics = not bool(args.strict_values)
        self.max_html_bytes = int(args.max_html_bytes)
        self.inspect_bytes = int(args.inspect_bytes)

        self.exclude_re = re.compile(args.crawl_exclude, re.IGNORECASE) if args.crawl_exclude else None

        self.pages_scanned = 0
        self.candidates: "OrderedDict[Tuple[Any, ...], Candidate]" = OrderedDict()
        self.baselines: Dict[Tuple[Any, ...], Observation] = {}
        self.tests: List[Dict[str, Any]] = []

        self.limiter = RateLimiter(self.delay)
        self._tls = threading.local()
        self._jsonl_lock = threading.Lock()
        self._jsonl_file = None

        self.session = self._new_session()
        # robots.txt свой для каждого origin (включая поддомены).
        self._robots_cache: Dict[Tuple[str, str], Optional[RobotFileParser]] = {}

    # -- HTTP ------------------------------------------------------------

    def _new_session(self) -> requests.Session:
        s = requests.Session()
        s.headers.update({
            "User-Agent": self.args.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.8,ru;q=0.7",
        })
        if self.args.cookie:
            s.headers["Cookie"] = self.args.cookie
        for header in self.args.header or []:
            if ":" not in header:
                raise SystemExit(f"Некорректный --header (нужно 'Name: value'): {header!r}")
            k, v = header.split(":", 1)
            s.headers[k.strip()] = v.strip()
        s.verify = not self.insecure
        if self.args.proxy:
            s.proxies = {"http": self.args.proxy, "https": self.args.proxy}

        retry = Retry(
            total=1,
            connect=1,
            read=0,
            backoff_factor=0.4,
            status_forcelist=(502, 503, 504),
            allowed_methods=frozenset({"GET", "HEAD", "OPTIONS"}),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        s.mount("http://", adapter)
        s.mount("https://", adapter)
        return s

    def _thread_session(self) -> requests.Session:
        session = getattr(self._tls, "session", None)
        if session is None:
            session = self._new_session()
            # Переносим cookies, полученные при обходе (например, сессию).
            session.cookies.update(self.session.cookies)
            self._tls.session = session
        return session

    def _robots_for(self, url: str) -> Optional[RobotFileParser]:
        """Загружает и кэширует robots.txt для конкретного origin."""
        if self.args.ignore_robots:
            return None

        p = urlsplit(url)
        origin = (p.scheme, p.netloc)
        if origin in self._robots_cache:
            return self._robots_cache[origin]

        robots_url = urlunsplit((p.scheme, p.netloc, "/robots.txt", "", ""))
        parser: Optional[RobotFileParser] = None
        try:
            r = self.session.get(robots_url, timeout=min(self.timeout, 8.0))
            if r.status_code == 200:
                parser = RobotFileParser()
                parser.parse(r.text.splitlines())
                LOG.info("robots.txt загружен: %s", robots_url)
            else:
                LOG.info("robots.txt недоступен (%s): %s", r.status_code, robots_url)
        except requests.RequestException as exc:
            LOG.info("robots.txt не загружен (%s): %s", robots_url, exc)

        self._robots_cache[origin] = parser
        return parser

    def _fetch_page(self, url: str) -> Optional[Page]:
        try:
            r = self.session.get(
                url,
                timeout=self.timeout,
                allow_redirects=True,
                stream=True,
            )
        except requests.RequestException as exc:
            LOG.warning("Ошибка загрузки %s: %s", url, exc)
            return None

        ctype = r.headers.get("Content-Type", "")
        if ctype and "html" not in ctype.lower() and "xml" not in ctype.lower():
            final_url, status = r.url, r.status_code
            r.close()
            LOG.debug("Пропуск не-HTML %s (%s)", final_url, ctype)
            return Page(final_url, status, ctype, "")

        raw = bytearray()
        try:
            for chunk in r.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                raw.extend(chunk)
                if len(raw) >= self.max_html_bytes:
                    break
        except requests.RequestException as exc:
            LOG.warning("Ошибка чтения %s: %s", url, exc)
        finally:
            r.close()

        encoding = r.encoding
        if not encoding or encoding.lower() in ("iso-8859-1", "latin-1"):
            try:
                text = bytes(raw).decode("utf-8")
            except UnicodeDecodeError:
                text = bytes(raw).decode(encoding or "utf-8", errors="replace")
        else:
            text = bytes(raw).decode(encoding, errors="replace")

        return Page(r.url, r.status_code, ctype, text)

    # -- scope / crawl ---------------------------------------------------

    def _host_scope_depth(self, host: str) -> Optional[int]:
        """Сколько дополнительных меток у host относительно scope-корня."""
        host = host.lower().strip(".")
        best: Optional[int] = None
        for root in self.scope_roots:
            if not root:
                continue
            if host == root:
                depth = 0
            elif host.endswith("." + root):
                prefix = host[: -(len(root) + 1)]
                depth = prefix.count(".") + 1
            else:
                continue
            if best is None or depth < best:
                best = depth
        return best

    def in_scope(self, url: str) -> bool:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return False
        if host in self.scope_hosts:
            return True

        depth = self._host_scope_depth(host)
        if depth is None:
            return False
        if self.allow_subdomains:
            return True
        return depth <= self.subdomain_depth

    def _excluded(self, url: str) -> bool:
        return bool(self.exclude_re and self.exclude_re.search(url))

    def _seed_urls(self) -> List[str]:
        """Пользовательские дополнительные стартовые URL (--seed)."""
        urls: List[str] = []
        default_scheme = urlsplit(self.start_url).scheme or "https"
        for raw in self.args.seed or []:
            try:
                url = normalize_target(raw, default_scheme)
            except ValueError as exc:
                LOG.warning("Некорректный --seed %r: %s", raw, exc)
                continue
            urls.append(url)
        return urls

    def _discover_subdomains(self) -> List[str]:
        """Пассивно находит поддомены через certificate transparency (crt.sh)."""
        if not self.args.discover_subdomains:
            return []

        if not self.allow_subdomains and self.subdomain_depth == 0:
            LOG.warning(
                "--discover-subdomains: --subdomain-depth=0, поэтому будут "
                "добавлены только target и www; укажите --subdomain-depth "
                "или --allow-subdomains"
            )

        limit = max(1, int(self.args.discover_limit))
        found = set()
        wildcards = set()
        roots = [
            r for r in sorted(self.scope_roots)
            if r
            and HOSTNAME_RE.match(r)
            and not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", r)
        ]

        proxies = (
            {"http": self.args.proxy, "https": self.args.proxy}
            if self.args.proxy else None
        )
        for root in roots:
            query = "https://crt.sh/?q=" + quote("%." + root, safe="") + "&output=json"
            LOG.info("crt.sh: поиск поддоменов *.%s", root)
            try:
                # Отдельный запрос без cookies/заголовков авторизации target,
                # чтобы не отправлять их стороннему сервису crt.sh.
                r = requests.get(
                    query,
                    timeout=max(30.0, self.timeout),
                    headers={
                        "User-Agent": self.args.user_agent,
                        "Accept": "application/json",
                    },
                    verify=not self.insecure,
                    proxies=proxies,
                )
                if r.status_code != 200:
                    LOG.warning("crt.sh вернул HTTP %s для %s", r.status_code, root)
                    continue
                entries = r.json()
            except (requests.RequestException, ValueError) as exc:
                LOG.warning("crt.sh недоступен для %s: %s", root, exc)
                continue

            if not isinstance(entries, list):
                LOG.warning("crt.sh: неожиданный формат ответа для %s", root)
                continue

            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                for field in ("name_value", "common_name"):
                    raw_names = entry.get(field) or ""
                    for line in str(raw_names).splitlines():
                        host = line.strip().lower().rstrip(".")
                        if host.startswith("*."):
                            wildcards.add(host)
                            host = host[2:]
                        if not HOSTNAME_RE.match(host):
                            continue
                        if not self.in_scope(f"https://{host}/"):
                            continue
                        found.add(host)
                        if len(found) >= limit:
                            break
                    if len(found) >= limit:
                        break
                if len(found) >= limit:
                    break
            if len(found) >= limit:
                LOG.info("crt.sh: достигнут лимит --discover-limit=%d", limit)
                break

        concrete = {
            host for host in found
            if self._host_scope_depth(host) not in (None, 0)
        }
        if wildcards and not concrete:
            sample = ", ".join(sorted(wildcards)[:5])
            LOG.warning(
                "crt.sh: найдены только wildcard-сертификаты (%s), "
                "конкретные имена поддоменов из них не извлекаются. "
                "Добавьте известные хосты через --seed или используйте "
                "DNS-словарь.",
                sample,
            )
        if not found and roots:
            LOG.warning("crt.sh: поддомены для %s не найдены", ", ".join(roots))

        scheme = urlsplit(self.start_url).scheme or "https"
        urls = [f"{scheme}://{host}/" for host in sorted(found)]
        LOG.info("crt.sh: найдено поддоменов: %d", len(urls))
        return urls

    def crawl(self) -> None:
        LOG.info("Старт обхода: %s (глубина=%d, страниц=%d)",
                 self.start_url, self.max_depth, self.max_pages)

        seeds = [self.start_url]
        seeds.extend(self._seed_urls())
        seeds.extend(self._discover_subdomains())

        queue: deque = deque()
        seen = set()
        for seed in seeds:
            if not is_http_url(seed):
                LOG.warning("Пропуск некорректного стартового URL: %s", seed)
                continue
            if not self.in_scope(seed):
                LOG.warning("Стартовый URL вне scope, пропуск: %s", seed)
                continue
            key = normalize_key(seed)
            if key in seen:
                continue
            seen.add(key)
            queue.append((seed, 0))
            self._check_url_params(seed, seed)

        LOG.info("Стартовых URL: %d", len(queue))

        while queue and self.pages_scanned < self.max_pages:
            url, depth = queue.popleft()

            robots = self._robots_for(url)
            if robots and not robots.can_fetch(self.args.user_agent, url):
                LOG.info("robots.txt запрещает: %s", url)
                continue
            if self._excluded(url):
                LOG.info("Исключено по --crawl-exclude: %s", url)
                continue

            if self.delay > 0:
                time.sleep(self.delay)

            page = self._fetch_page(url)
            if page is None:
                continue

            self.pages_scanned += 1
            LOG.info("Страница %d: %s [%s] %s",
                     self.pages_scanned, page.url, page.status, page.content_type)

            self._check_url_params(page.url, page.url)

            if not page.text:
                continue

            parser = PageParser()
            try:
                parser.feed(page.text)
                parser.close()
            except Exception as exc:  # не падаем на битом HTML
                LOG.warning("Ошибка разбора HTML %s: %s", page.url, exc)
                continue
            parser.finish()

            for form in parser.resolved_forms(page.url):
                self._process_form(form, page.url)

            if self.parse_scripts and parser.scripts:
                self._process_scripts(parser.scripts, page.url)

            for link, crawlable in parser.resolved_links(page.url):
                if not self.in_scope(link):
                    continue
                self._check_url_params(link, page.url)

                if not crawlable:
                    continue
                if depth >= self.max_depth:
                    continue
                if self._excluded(link):
                    continue
                if CRAWL_SKIP_EXT.search(urlsplit(link).path):
                    continue

                key = normalize_key(link)
                if key in seen:
                    continue
                seen.add(key)
                queue.append((link, depth + 1))

        LOG.info("Обход завершён: страниц=%d, кандидатов=%d",
                 self.pages_scanned, len(self.candidates))

    # -- candidate detection --------------------------------------------

    def _add_candidate(self, candidate: Candidate) -> None:
        if not self.in_scope(candidate.url):
            return
        key = candidate.key
        if key in self.candidates:
            return
        self.candidates[key] = candidate
        LOG.info(
            "Кандидат [%s %s] param=%s url=%s (%s)",
            candidate.method, candidate.location, candidate.param,
            candidate.url, candidate.reason,
        )

    def _check_url_params(
        self,
        url: str,
        found_on: str,
        method: str = "GET",
        data: Optional[Dict[str, str]] = None,
        prefix: str = "",
    ) -> None:
        if not is_http_url(url) or not self.in_scope(url):
            return
        for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            reason = url_value_reason(name, value, self.use_name_heuristics)
            if reason:
                self._add_candidate(Candidate(
                    method=method,
                    url=url,
                    param=name,
                    location="query",
                    original_value=value,
                    found_on=found_on,
                    reason=prefix + reason,
                    data=dict(data) if data is not None else None,
                ))

    def _process_form(self, form: Dict[str, Any], page_url: str) -> None:
        action: str = form["action"]
        method: str = form["method"]
        fields: Dict[str, str] = form["fields"]

        if method == "GET":
            merged = merge_query(action, fields)
            # Проверяем и параметры action, и поля формы — как единый GET-запрос.
            self._check_url_params(
                merged, page_url, method="GET", prefix="form(GET): ",
            )
        else:
            # Query-параметры action уходят вместе с POST-телом.
            self._check_url_params(
                action, page_url, method="POST",
                data=fields, prefix="form(POST-action): ",
            )
            # Поля тела формы.
            for name, value in fields.items():
                reason = url_value_reason(name, value, self.use_name_heuristics)
                if reason:
                    self._add_candidate(Candidate(
                        method="POST",
                        url=action,
                        param=name,
                        location="body",
                        original_value=value,
                        found_on=page_url,
                        reason="form(POST-body): " + reason,
                        data=dict(fields),
                    ))

    def _process_scripts(self, scripts: Sequence[str], page_url: str) -> None:
        for text in scripts:
            for match in SCRIPT_URL_RE.finditer(text):
                raw = match.group(1).strip()
                try:
                    absolute = urljoin(page_url, raw)
                except ValueError:
                    continue
                absolute = strip_fragment(absolute)
                if is_http_url(absolute):
                    self._check_url_params(
                        absolute, page_url, prefix="script: ",
                    )

    # -- active checking -------------------------------------------------

    def _observe(
        self,
        session: requests.Session,
        candidate: Candidate,
        value: Optional[str],
    ) -> Observation:
        method, url, data = candidate.build(value)
        self.limiter.wait()
        started = time.monotonic()

        try:
            r = session.request(
                method,
                url,
                data=data,
                timeout=self.timeout,
                allow_redirects=False,
                stream=True,
            )
        except requests.exceptions.Timeout:
            return Observation(
                elapsed_ms=int((time.monotonic() - started) * 1000),
                error="timeout",
            )
        except requests.RequestException as exc:
            return Observation(
                elapsed_ms=int((time.monotonic() - started) * 1000),
                error=f"{type(exc).__name__}: {exc}",
            )

        status = r.status_code
        location = r.headers.get("Location")
        content_type = r.headers.get("Content-Type", "")

        raw = bytearray()
        try:
            for chunk in r.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                raw.extend(chunk)
                if len(raw) >= self.inspect_bytes:
                    break
        except requests.RequestException as exc:
            LOG.debug("Ошибка чтения ответа (%s %s): %s", method, url, exc)
        finally:
            r.close()

        try:
            text = bytes(raw).decode("utf-8", errors="replace")
        except Exception:
            text = ""

        # В теле ищем полный URL (в разных кодировках), а не просто хост:
        # это снижает число ложных срабатываний.
        needles: List[str] = url_variants(value, include_host=False) if value else []
        if self.args.marker:
            needles.extend([self.args.marker, html_module.escape(self.args.marker)])

        reflected = False
        reflected_needle: Optional[str] = None
        snippet: Optional[str] = None
        for needle in needles:
            if not needle:
                continue
            idx = text.find(needle)
            if idx >= 0:
                reflected = True
                reflected_needle = needle
                snippet = text[max(0, idx - 100): idx + len(needle) + 100]
                break

        # Для Location тоже ищем canary (open redirect).
        if value and location:
            checks = url_variants(value)
            if self.args.marker:
                checks.append(self.args.marker)
            if any(c and c in location for c in checks):
                reflected = True
                reflected_needle = reflected_needle or value
                if snippet is None:
                    snippet = f"Location: {location}"

        return Observation(
            status=status,
            elapsed_ms=int((time.monotonic() - started) * 1000),
            location=location,
            body_length=len(raw),
            content_type=content_type,
            reflected=reflected,
            reflected_needle=reflected_needle,
            snippet=snippet,
        )

    @staticmethod
    def _classify(
        baseline: Observation,
        test: Observation,
        canary: str,
        marker: Optional[str],
    ) -> Tuple[str, bool]:
        timing_anomaly = (
            test.error is None
            and baseline.error is None
            and test.elapsed_ms > max(1500, baseline.elapsed_ms * 3 + 500)
        )

        if test.error:
            if test.error == "timeout" and baseline.error != "timeout":
                return "TIMEOUT_WITH_CANARY (possible blind SSRF)", timing_anomaly
            return f"REQUEST_ERROR ({test.error})", timing_anomaly

        canary_netloc = ""
        try:
            canary_netloc = urlsplit(canary).netloc
        except ValueError:
            pass

        location = test.location or ""
        if 300 <= (test.status or 0) < 400:
            if canary and (canary in location or (canary_netloc and canary_netloc in location)):
                return "OPEN_REDIRECT", timing_anomaly
            if marker and marker in location:
                return "OPEN_REDIRECT (marker)", timing_anomaly

        if test.reflected:
            if 300 <= (test.status or 0) < 400:
                return "CANARY_REFLECTED_IN_REDIRECT", timing_anomaly
            return "CANARY_REFLECTED", timing_anomaly

        if baseline.status is not None and test.status is not None:
            if baseline.status != test.status:
                if test.status >= 500:
                    return "SERVER_ERROR_WITH_CANARY", timing_anomaly
                return "STATUS_CHANGED", timing_anomaly

        if timing_anomaly:
            return "NO_EVIDENCE (timing anomaly)", timing_anomaly

        return "NO_EVIDENCE", timing_anomaly

    def _test_candidate(self, candidate: Candidate) -> Dict[str, Any]:
        session = self._thread_session()
        baseline = self.baselines.get(candidate.baseline_key)
        if baseline is None:
            baseline = self._observe(session, candidate, None)

        test = self._observe(session, candidate, self.args.canary)
        verdict, timing_anomaly = self._classify(
            baseline, test, self.args.canary, self.args.marker,
        )

        method, test_url, test_data = candidate.build(self.args.canary)
        record = {
            "timestamp": iso_now(),
            "candidate": candidate.as_dict(),
            "canary": self.args.canary,
            "test_request": {
                "method": method,
                "url": test_url,
                "data": test_data,
                "curl": candidate.curl(self.args.canary),
            },
            "baseline": baseline.as_dict(),
            "result": test.as_dict(),
            "verdict": verdict,
            "timing_anomaly": timing_anomaly,
        }
        return record

    def active_scan(self) -> None:
        candidates = list(self.candidates.values())
        if not candidates:
            LOG.warning("Нет кандидатов для активной проверки.")
            return

        # Baseline — последовательно, чтобы не дублировать запросы.
        unique: "OrderedDict[Tuple[Any, ...], Candidate]" = OrderedDict()
        for c in candidates:
            unique.setdefault(c.baseline_key, c)

        LOG.info("Baseline-запросы: %d (кандидатов: %d)", len(unique), len(candidates))
        for c in unique.values():
            self.baselines[c.baseline_key] = self._observe(self.session, c, None)

        jsonl_path = Path(self.args.jsonl).expanduser() if self.args.jsonl else None
        if jsonl_path:
            jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            self._jsonl_file = jsonl_path.open("w", encoding="utf-8")

        LOG.info("Активная проверка canary=%s", self.args.canary)
        try:
            with ThreadPoolExecutor(max_workers=max(1, int(self.args.threads))) as pool:
                futures = {
                    pool.submit(self._test_candidate, c): c
                    for c in candidates
                }
                for future in as_completed(futures):
                    candidate = futures[future]
                    try:
                        record = future.result()
                    except Exception as exc:
                        LOG.exception("Ошибка активной проверки %s: %s",
                                      candidate.url, exc)
                        continue

                    self.tests.append(record)
                    if self._jsonl_file:
                        with self._jsonl_lock:
                            self._jsonl_file.write(
                                json.dumps(record, ensure_ascii=False) + "\n"
                            )
                            self._jsonl_file.flush()

                    verdict = record["verdict"]
                    LOG.info(
                        "TEST [%s] %s %s param=%s -> status=%s verdict=%s",
                        record["candidate"]["method"],
                        record["candidate"]["location"],
                        record["candidate"]["url"],
                        record["candidate"]["param"],
                        record["result"]["status"],
                        verdict,
                    )
                    if verdict != "NO_EVIDENCE" and verdict != "NO_EVIDENCE (timing anomaly)":
                        print(
                            f"[!] {verdict}: {record['candidate']['method']} "
                            f"{record['candidate']['url']} "
                            f"(param={record['candidate']['param']})"
                        )
        finally:
            if self._jsonl_file:
                self._jsonl_file.close()
                self._jsonl_file = None

    # -- reporting -------------------------------------------------------

    def build_report(self) -> Dict[str, Any]:
        findings = [
            t for t in self.tests
            if t["verdict"] not in ("NO_EVIDENCE", "NO_EVIDENCE (timing anomaly)")
        ]
        return {
            "tool": "urlscan.py",
            "version": VERSION,
            "target": self.start_url,
            "generated_at": iso_now(),
            "options": {
                "max_pages": self.max_pages,
                "max_depth": self.max_depth,
                "delay": self.delay,
                "active": bool(self.args.active),
                "canary": self.args.canary if self.args.active else None,
                "marker": self.args.marker,
                "parse_scripts": self.parse_scripts,
                "allow_subdomains": self.allow_subdomains,
                "subdomain_depth": self.subdomain_depth,
                "discover_subdomains": bool(self.args.discover_subdomains),
                "discover_limit": self.args.discover_limit,
                "seeds": list(self.args.seed or []),
                "respect_robots": not self.args.ignore_robots,
            },
            "stats": {
                "pages_scanned": self.pages_scanned,
                "candidates": len(self.candidates),
                "active_tests": len(self.tests),
                "findings": len(findings),
            },
            "candidates": [c.as_dict() for c in self.candidates.values()],
            "tests": self.tests,
            "findings": findings,
        }

    def write_report(self, report: Dict[str, Any]) -> None:
        if not self.args.out:
            LOG.warning("JSON-отчёт не сохранён: --out пуст")
            return
        path = Path(self.args.out).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        LOG.info("Отчёт записан: %s", path)

    def print_summary(self, report: Dict[str, Any]) -> None:
        stats = report["stats"]
        print()
        print(f"Цель:            {self.start_url}")
        print(f"Страниц:         {stats['pages_scanned']}")
        print(f"Кандидатов:      {stats['candidates']}")
        if self.args.active:
            print(f"Активных тестов: {stats['active_tests']}")
            print(f"Находок:         {stats['findings']}")

        if report["candidates"]:
            print("\nНайденные URL-параметры:")
            for c in report["candidates"]:
                print(
                    f"  [{c['method']:<4}] {c['location']:<5} "
                    f"param={c['param']!r:<22} {c['url']}"
                )
                print(f"         причина: {c['reason']}  (на {c['found_on']})")
                print(f"         curl: {c['curl']}")

        if self.args.active and report["findings"]:
            print("\nРезультаты активной проверки:")
            for t in report["findings"]:
                r = t["result"]
                print(
                    f"  {t['verdict']}: {t['candidate']['method']} "
                    f"{t['candidate']['url']} param={t['candidate']['param']!r} "
                    f"status={r['status']} location={r['location']!r}"
                )
                if r.get("snippet"):
                    print(f"    фрагмент: {r['snippet'][:220]!r}")

        if self.args.out:
            print(f"\nJSON-отчёт: {self.args.out}")
        if self.args.active and self.args.jsonl:
            print(f"Журнал тестов: {self.args.jsonl}")
        if self.args.log:
            print(f"Лог: {self.args.log}")

    # -- main ------------------------------------------------------------

    def run(self) -> int:
        self.crawl()
        if self.args.active:
            self.active_scan()
        report = self.build_report()
        self.write_report(report)
        self.print_summary(report)

        if not self.candidates:
            return 2
        if self.args.active and any(
            t["verdict"] not in ("NO_EVIDENCE", "NO_EVIDENCE (timing anomaly)")
            for t in self.tests
        ):
            return 1
        return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="urlscan.py",
        description=(
            "Сканер GET/POST-параметров, содержащих URL. Обходит сайт, "
            "составляет список таких запросов и (опционально) проверяет их "
            "подстановкой canary-URL."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Примеры:\n"
            "  python3 urlscan.py https://example.com --max-pages 50\n"
            "  python3 urlscan.py example.com --active \\\n"
            "      --canary https://unique-id.oast.example/ssrf \\\n"
            "      --out report.json --jsonl tests.jsonl --log scan.log\n\n"
            "Запускайте только те сайты, на которые у вас есть разрешение.\n"
        ),
    )
    p.add_argument("target", help="Домен или URL, например example.com или https://example.com/path")
    p.add_argument("--active", action="store_true",
                   help="Включить активную проверку подстановкой canary-URL")
    p.add_argument("--canary", metavar="URL",
                   help="Подменный URL для активной проверки (обязателен с --active)")
    p.add_argument("--marker", metavar="TEXT",
                   help="Дополнительная строка-маркер для поиска в ответе/Location")
    p.add_argument("--out", default="urlscan-report.json",
                   help="JSON-отчёт (по умолчанию: urlscan-report.json)")
    p.add_argument("--jsonl", default="urlscan-results.jsonl",
                   help="Журнал активных тестов JSONL (по умолчанию: urlscan-results.jsonl)")
    p.add_argument("--log", default="urlscan.log",
                   help="Текстовый лог (по умолчанию: urlscan.log)")

    g = p.add_argument_group("Обход")
    g.add_argument("--max-pages", type=int, default=50, help="Максимум страниц (по умолчанию 50)")
    g.add_argument("--max-depth", "--depth", type=int, default=3,
                   help="Глубина обхода (по умолчанию 3)")
    g.add_argument("--delay", type=float, default=0.25,
                   help="Пауза между запросами, сек (по умолчанию 0.25)")
    g.add_argument("--allow-subdomains", action="store_true",
                   help="Разрешить поддомены любой глубины (переопределяет --subdomain-depth)")
    g.add_argument("--subdomain-depth", type=int, default=0, metavar="N",
                   help="Максимум дополнительных меток ниже target: "
                        "1 = sub.example.com, 2 = a.b.example.com, "
                        "3 = a.b.c.example.com (по умолчанию 0). "
                        "Только разрешает переходы/сиды, но не перечисляет "
                        "поддомены; для поиска используйте "
                        "--discover-subdomains или --seed")
    g.add_argument("--discover-subdomains", action="store_true",
                   help="Пассивно найти поддомены через crt.sh и добавить их в обход")
    g.add_argument("--discover-limit", type=int, default=50, metavar="N",
                   help="Максимум поддоменов из crt.sh (по умолчанию 50)")
    g.add_argument("--seed", action="append", metavar="URL",
                   help="Дополнительный стартовый URL, можно несколько раз")
    g.add_argument("--ignore-robots", action="store_true",
                   help="Игнорировать robots.txt")
    g.add_argument("--crawl-exclude", default=DEFAULT_CRAWL_EXCLUDE,
                   help="Regex URL, которые не обходить (пустая строка — отключить)")
    g.add_argument("--parse-scripts", action="store_true",
                   help="Искать URL с параметрами в inline <script>")
    g.add_argument("--strict-values", action="store_true",
                   help="Не считать параметр URL-параметром только по имени; "
                        "требовать URL/домен в значении")

    g = p.add_argument_group("HTTP")
    g.add_argument("--timeout", type=float, default=10.0, help="Таймаут запроса, сек (10)")
    g.add_argument("--threads", type=int, default=4, help="Потоков для активных тестов (4)")
    g.add_argument("--user-agent", default=DEFAULT_UA, help="User-Agent")
    g.add_argument("--cookie", help="Строка Cookie для авторизованного сканирования")
    g.add_argument("--header", action="append", metavar="'Name: value'",
                   help="Дополнительный HTTP-заголовок (можно несколько раз)")
    g.add_argument("--proxy", metavar="URL", help="HTTP(S)-прокси, например http://127.0.0.1:8080")
    g.add_argument("--insecure", action="store_true", help="Не проверять TLS-сертификат")
    g.add_argument("--max-html-bytes", type=int, default=3_000_000,
                   help="Лимит чтения HTML, байт (3 МБ)")
    g.add_argument("--inspect-bytes", type=int, default=262_144,
                   help="Лимит чтения ответа при активной проверке, байт (256 КБ)")

    p.add_argument("--verbose", action="store_true", help="Подробный вывод в консоль")
    return p


def setup_logging(args: argparse.Namespace) -> None:
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    # Не плодим обработчики при повторном вызове.
    for h in list(root.handlers):
        root.removeHandler(h)

    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s",
                            "%Y-%m-%d %H:%M:%S")

    console = logging.StreamHandler(sys.stderr)
    console.setLevel(logging.INFO if args.verbose else logging.WARNING)
    console.setFormatter(fmt)
    root.addHandler(console)

    if args.log:
        log_path = Path(args.log).expanduser()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(fmt)
        root.addHandler(file_handler)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.subdomain_depth < 0:
        parser.error("--subdomain-depth не может быть отрицательным")
    if args.discover_limit < 1:
        parser.error("--discover-limit должен быть >= 1")

    if args.active:
        if not args.canary:
            parser.error("--active требует --canary URL")
        if not is_http_url(args.canary):
            parser.error("--canary должен быть абсолютным http(s) URL")
    else:
        args.canary = None

    if args.log:
        setup_logging(args)
    else:
        logging.basicConfig(level=logging.WARNING)

    if args.insecure:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    if args.active:
        LOG.warning(
            "АКТИВНАЯ ПРОВЕРКА: будут отправлены реальные GET/POST-запросы. "
            "Используйте только с разрешения владельца и на тестовых данных."
        )

    try:
        scanner = Scanner(args)
    except (ValueError, re.error) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2

    try:
        return scanner.run()
    except KeyboardInterrupt:
        print("\nПрервано пользователем.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
