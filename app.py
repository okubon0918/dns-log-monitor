#!/usr/bin/env python3
"""iPhone DNSログ監視ダッシュボード（単一ファイル・標準ライブラリのみ）。

dnsmasq のログ（既定 /var/log/dnsmasq.log、環境変数 DNS_LOG_PATH で変更可）を
読み、query 行だけを集計して表示する。0.0.0.0:8001 で待ち受ける。
家のLAN内だけで使う前提（認証なし）。インターネットへ公開しないこと。
"""
import json
import os
import re
import threading
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HOST = "0.0.0.0"
PORT = 8001
LOG_PATH = os.environ.get("DNS_LOG_PATH", "/var/log/dnsmasq.log")
MAX_READ_BYTES = 8 * 1024 * 1024  # 末尾最大8MBだけ読む

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DNS_MONITOR_DATA_DIR", APP_DIR)
LIST_CACHE_PATH = os.environ.get(
    "DNS_LIST_CACHE_PATH", os.path.join(DATA_DIR, "list_cache.json"))
CUSTOM_DICT_PATH = os.environ.get(
    "DNS_CUSTOM_DICT_PATH", os.path.join(DATA_DIR, "custom_dictionary.json"))
OBSERVATION_PATH = os.environ.get(
    "DNS_OBSERVATION_PATH", os.path.join(DATA_DIR, "observation.json"))
LIST_UPDATE_INTERVAL = 24 * 60 * 60  # 公開リストは1日1回更新
LIST_CHECK_INTERVAL = 6 * 60 * 60    # 更新要否は6時間ごとに確認

# 公開リスト（2026-12-20に取得できることを確認済み）
PUBLIC_LISTS = [
    {
        "name": "Disconnect simple_ad",
        "url": "https://s3.amazonaws.com/lists.disconnect.me/simple_ad.txt",
        "category": "広告",
        "format": "plain",
    },
    {
        "name": "Disconnect simple_tracking",
        "url": "https://s3.amazonaws.com/lists.disconnect.me/simple_tracking.txt",
        "category": "解析",
        "format": "plain",
    },
    {
        "name": "StevenBlack hosts",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "category": "広告",
        "format": "hosts",
    },
]

_FILE_LOCK = threading.Lock()
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$")

# ブロック済みGoogle広告ドメイン（末尾一致で数える）
BLOCKED_DOMAINS = [
    "googleadservices.com",
    "googlesyndication.com",
    "doubleclick.net",
    "googletagservices.com",
]

# カテゴリ辞書: ドメイン末尾 -> カテゴリ。長い末尾を優先して判定する。
CATEGORY_RULES = {
    # 広告
    "doubleclick.net": "広告",
    "googleadservices.com": "広告",
    "googlesyndication.com": "広告",
    "googletagservices.com": "広告",
    "adservice.google.com": "広告",
    "googleads.g.doubleclick.net": "広告",
    "pagead2.googleadservices.com": "広告",
    "pagead2.googlesyndication.com": "広告",
    "ads.yahoo.com": "広告",
    "adnxs.com": "広告",
    "amazon-adsystem.com": "広告",
    "criteo.com": "広告",
    "taboola.com": "広告",
    "outbrain.com": "広告",
    "applovin.com": "広告",
    "unityads.unity3d.com": "広告",
    "vungle.com": "広告",
    "adcolony.com": "広告",
    "inmobi.com": "広告",
    "smartadserver.com": "広告",
    "adsrvr.org": "広告",
    "adingo.jp": "広告",
    "ad-stir.com": "広告",
    "creativecdn.com": "広告",
    "sparteo.com": "広告",
    "4dex.io": "広告",
    "nexx360.io": "広告",
    "adtrafficquality.google": "広告",
    # 解析
    "mixpanel.com": "解析",
    "google-analytics.com": "解析",
    "app-measurement.com": "解析",
    "firebaseinstallations.googleapis.com": "解析",
    "crashlytics.com": "解析",
    "adjust.com": "解析",
    "appsflyer.com": "解析",
    "branch.io": "解析",
    "amplitude.com": "解析",
    "segment.io": "解析",
    "segment.com": "解析",
    "sentry.io": "解析",
    "newrelic.com": "解析",
    "hotjar.com": "解析",
    "fullstory.com": "解析",
    "loggly.com": "解析",
    "datadoghq.com": "解析",
    "app-analytics-services.com": "解析",
    "app-analytics-services-att.com": "解析",
    "googletagmanager.com": "解析",
    "appsflyersdk.com": "解析",
    # Microsoft Clarityの取り込み先。cloudapp.azure.com全体は汎用すぎるため観測ホストで登録
    "vmss-clarity-ingest-eus2-d.eastus2.cloudapp.azure.com": "解析",
    # 通知・Apple
    "push.apple.com": "通知・Apple",
    "apple.com": "通知・Apple",
    "icloud.com": "通知・Apple",
    "mzstatic.com": "通知・Apple",
    "cdn-apple.com": "通知・Apple",
    "apple-dns.net": "通知・Apple",
    "aaplimg.com": "通知・Apple",
    # データ保存（Googleより優先させるため長い末尾で登録）
    "firebasestorage.googleapis.com": "データ保存",
    "storage.googleapis.com": "データ保存",
    "firestore.googleapis.com": "データ保存",
    "drive.google.com": "データ保存",
    "firebaseapp.com": "データ保存",
    # Google
    "google.com": "Google",
    "googleapis.com": "Google",
    "gstatic.com": "Google",
    "googleusercontent.com": "Google",
    "youtube.com": "Google",
    "ytimg.com": "Google",
    "googlevideo.com": "Google",
    "gmail.com": "Google",
    "gvt1.com": "Google",
    "gvt2.com": "Google",
    "1e100.net": "Google",
    "withgoogle.com": "Google",
    "google.co.jp": "Google",
    # LINE
    "line-scdn.net": "LINE",
    "line-apps.com": "LINE",
    "line.me": "LINE",
    "lin.ee": "LINE",
    # アプリ本体・API
    "burnfit.io": "アプリ本体・API",
    "simeji.me": "アプリ本体・API",
    "snapkit.com": "アプリ本体・API",
    "ipify.org": "アプリ本体・API",
    "facebook.com": "アプリ本体・API",
    # 画像・配信（CDN）
    "akadns.net": "画像・配信",
    "akamai.net": "画像・配信",
    "akamaiedge.net": "画像・配信",
    "cloudfront.net": "画像・配信",
    "fastly.net": "画像・配信",
    "cloudflare.net": "画像・配信",
    "cdn.cloudflare.net": "画像・配信",
    "fbcdn.net": "画像・配信",
    "twimg.com": "画像・配信",
    "imgur.com": "画像・配信",
    "tiktokcdn.com": "画像・配信",
    "byteoversea.net": "画像・配信",
    "byteglb.com": "画像・配信",
}

# 勉強用説明: カテゴリ名 -> 何の通信か
CATEGORY_DESCRIPTIONS = {
    "広告": "広告の依頼・配信・表示回数の計測",
    "解析": "アプリやサイトの利用状況を測る通信",
    "通知・Apple": "iPhoneの通知・App Store・iCloudなどAppleの通信",
    "Google": "Googleのサービス本体や素材配信",
    "LINE": "LINEの画像・プロフィールなどの配信",
    "アプリ本体・API": "アプリそのものがサーバーとやり取りする通信",
    "データ保存": "ファイルやデータの保存・取得",
    "画像・配信": "画像・動画などを速く届けるCDN配信",
    "不明": "まだ仕分けできていない通信",
}

# 勉強用説明: ドメイン末尾 -> 何の通信か（長い末尾優先）
DOMAIN_DESCRIPTIONS = {
    "doubleclick.net": "Google広告配信と計測",
    "googleadservices.com": "Google広告の依頼とクリック計測",
    "googlesyndication.com": "Google広告素材（画像・動画）の配信",
    "googletagservices.com": "Google広告・解析タグの読み込み",
    "googletagmanager.com": "Googleタグ管理（解析・広告タグ）",
    "adservice.google.com": "Googleアプリ広告の配信",
    "adtrafficquality.google": "Google広告の品質・不正検知",
    "mixpanel.com": "アプリ利用解析",
    "google-analytics.com": "Google Analytics（アクセス解析）",
    "app-measurement.com": "Firebaseのアプリ計測",
    "appsflyersdk.com": "広告効果測定（AppsFlyer）",
    "app-analytics-services.com": "Appleのアプリ解析",
    "app-analytics-services-att.com": "Appleのトラッキング許可まわり",
    "aaplimg.com": "Apple配信（App Store素材など）",
    "apple-dns.net": "AppleのDNS関連通信",
    "push.apple.com": "iPhoneのプッシュ通知",
    "icloud.com": "iCloud同期",
    "mzstatic.com": "App Storeなどの素材配信",
    "simeji.me": "Simeji通信（キーボードアプリ）",
    "burnfit.io": "BurnFitアプリ本体の通信",
    "line-scdn.net": "LINEの画像・プロフィール配信",
    "line-apps.com": "LINEアプリの通信",
    "firebasestorage.googleapis.com": "Firebaseのファイル保存",
    "firebaseapp.com": "Firebaseのアプリ配信・保存",
    "gstatic.com": "Googleの静的素材配信",
    "googleusercontent.com": "Googleのユーザー素材配信",
    "youtube.com": "YouTube本体",
    "ytimg.com": "YouTubeサムネイル配信",
    "googlevideo.com": "YouTube動画配信",
    "adingo.jp": "広告配信（adingo）",
    "ad-stir.com": "広告配信（ad-stir）",
    "creativecdn.com": "広告配信（RTB House系）",
    "sparteo.com": "広告配信（Sparteo）",
    "4dex.io": "広告配信（4dex）",
    "nexx360.io": "広告配信（Nexx360）",
    "tiktokcdn.com": "TikTok動画・素材配信",
    "facebook.com": "Facebook本体の通信",
    "fbcdn.net": "Facebook素材配信",
    "akadns.net": "Akamai CDN配信",
    "cloudfront.net": "Amazon CloudFront CDN配信",
    "snapkit.com": "Snapchat連携の通信",
    "ipify.org": "自分のIPアドレス確認",
}

CATEGORY_ORDER = [
    "広告", "解析", "通知・Apple", "Google", "LINE",
    "アプリ本体・API", "データ保存", "画像・配信", "不明",
]

# 例: Dec 20 14:02:13 dnsmasq[3482]: query[A] pagead2.googleadservices.com from 192.168.x.x
QUERY_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"dnsmasq\[\d+\]:\s+query\[(?P<qtype>[^\]]+)\]\s+"
    r"(?P<domain>\S+)\s+from\s+(?P<client>\S+)"
)
# ISO形式にも対応: 2026-12-20T14:02:13 ... query[A] domain from ip
QUERY_ISO_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[T ](?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r".*?query\[(?P<qtype>[^\]]+)\]\s+(?P<domain>\S+)\s+from\s+(?P<client>\S+)"
)


def _load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def _save_json_atomic(path, data):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


def load_custom_dictionary() -> dict:
    data = _load_json(CUSTOM_DICT_PATH, {})
    approved = data.get("approved") if isinstance(data.get("approved"), dict) else {}
    rejected = data.get("rejected") if isinstance(data.get("rejected"), list) else []
    return {
        "approved": {str(k).lower(): str(v) for k, v in approved.items()},
        "rejected": [str(x).lower() for x in rejected],
    }


def save_custom_dictionary(data: dict):
    with _FILE_LOCK:
        _save_json_atomic(CUSTOM_DICT_PATH, data)


def classify(domain: str, custom: dict = None) -> str:
    """ドメイン末尾一致・長い末尾優先。承認済みカスタム辞書を優先する。"""
    d = domain.lower().rstrip(".")
    best_suffix = ""
    best_category = "不明"
    best_priority = -1
    rules = [(suffix, category, 0) for suffix, category in CATEGORY_RULES.items()]
    if custom:
        rules += [(suffix, category, 1)
                  for suffix, category in custom.get("approved", {}).items()]
    for suffix, category, priority in rules:
        if d == suffix or d.endswith("." + suffix):
            if (len(suffix), priority) > (len(best_suffix), best_priority):
                best_suffix = suffix
                best_category = category
                best_priority = priority
    return best_category


def describe(domain: str, category: str = None) -> str:
    """主要ドメインの説明。なければカテゴリ説明を返す。"""
    d = domain.lower().rstrip(".")
    best = ""
    text = ""
    for suffix, desc in DOMAIN_DESCRIPTIONS.items():
        if d == suffix or d.endswith("." + suffix):
            if len(suffix) > len(best):
                best, text = suffix, desc
    if text:
        return text
    return CATEGORY_DESCRIPTIONS.get(category or classify(domain), "")


def parse_list_text(text: str, fmt: str):
    """hosts形式 / 1行1ドメイン形式からドメイン集合を取り出す。"""
    domains = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        parts = line.split()
        if fmt == "hosts":
            if len(parts) < 2 or parts[0] not in ("0.0.0.0", "127.0.0.1", "::1"):
                continue
            candidate = parts[1].rstrip(".")
        else:
            candidate = parts[0].rstrip(".")
        if candidate in ("localhost", "localhost.localdomain", "broadcasthost"):
            continue
        if _DOMAIN_RE.match(candidate):
            domains.add(candidate)
    return sorted(domains)


def load_list_cache() -> dict:
    return _load_json(LIST_CACHE_PATH, {})


def fetch_public_lists(force: bool = False) -> dict:
    """公開リストを取得してキャッシュJSONへ保存。失敗時は旧キャッシュを残す。"""
    with _FILE_LOCK:
        cache = load_list_cache()
        now = int(time.time())
        updated_at = int(cache.get("updated_at") or 0)
        if not force and updated_at and now - updated_at < LIST_UPDATE_INTERVAL:
            return {"ok": True, "skipped": True, "updated_at": updated_at,
                    "error": cache.get("last_error", "")}

        lists = dict(cache.get("lists") or {})
        errors = []
        any_success = False
        for spec in PUBLIC_LISTS:
            try:
                req = urllib.request.Request(
                    spec["url"], headers={"User-Agent": "iphone-dns-monitor/1.0"})
                with urllib.request.urlopen(req, timeout=30) as res:
                    text = res.read().decode("utf-8", errors="replace")
                domains = parse_list_text(text, spec["format"])
                if not domains:
                    raise ValueError("ドメインが取得できませんでした")
                lists[spec["name"]] = {
                    "url": spec["url"],
                    "category": spec["category"],
                    "domains": domains,
                    "count": len(domains),
                    "fetched_at": now,
                    "error": "",
                }
                any_success = True
            except Exception as e:  # 取得失敗時はそのリストの旧キャッシュを保持
                errors.append("%s: %s" % (spec["name"], e))
                old = lists.get(spec["name"]) or {
                    "url": spec["url"], "category": spec["category"],
                    "domains": [], "count": 0, "fetched_at": 0,
                }
                old["error"] = str(e)
                lists[spec["name"]] = old

        new_cache = {
            "updated_at": now if any_success else updated_at,
            "last_attempt_at": now,
            "last_error": "; ".join(errors),
            "lists": lists,
        }
        _save_json_atomic(LIST_CACHE_PATH, new_cache)
        return {"ok": any_success, "skipped": False,
                "updated_at": new_cache["updated_at"],
                "error": new_cache["last_error"]}


def _list_index(cache: dict):
    """照合用索引。DisconnectをStevenBlackより優先する。"""
    ordered = []
    lists = cache.get("lists") or {}
    for spec in PUBLIC_LISTS:
        entry = lists.get(spec["name"]) or {}
        domains = set(entry.get("domains") or [])
        # リスト側がサブドメインで観測側が親ドメインの場合にも当たるよう親索引を作る
        parents = {}
        for listed in domains:
            parts = listed.split(".")
            for i in range(1, len(parts) - 1):
                parent = ".".join(parts[i:])
                parents.setdefault(parent, listed)
        ordered.append((spec, domains, parents))
    return ordered


def find_candidates(unknown_counts, cache: dict, custom: dict):
    rejected = custom.get("rejected", [])
    index = _list_index(cache)
    candidates = []
    for domain, count in unknown_counts.most_common():
        if any(domain == r or domain.endswith("." + r) or r.endswith("." + domain)
               for r in rejected):
            continue
        suffixes = [".".join(domain.split(".")[i:])
                    for i in range(len(domain.split(".")) - 1)]
        matched = None
        for spec, domains, parents in index:
            hit = next((s for s in suffixes if s in domains), None)
            if hit:
                matched = (spec, hit, hit)
                break
            if domain in parents:
                matched = (spec, parents[domain], domain)
                break
        if matched:
            spec, listed, approve_suffix = matched
            candidates.append({
                "domain": domain,
                "count": count,
                "category": spec["category"],
                "source": spec["name"],
                "matched_domain": listed,
                "approve_suffix": approve_suffix,
                "description": describe(domain, spec["category"]),
            })
    return candidates


def dictionary_status(cache: dict, custom: dict, candidates) -> dict:
    lists = cache.get("lists") or {}
    updated_at = int(cache.get("updated_at") or 0)
    return {
        "updated_at": updated_at,
        "updated_at_text": (
            datetime.fromtimestamp(updated_at, timezone.utc).astimezone()
            .strftime("%Y-%m-%d %H:%M") if updated_at else "未取得"),
        "last_error": cache.get("last_error", ""),
        "lists": [
            {
                "name": spec["name"],
                "category": spec["category"],
                "count": int((lists.get(spec["name"]) or {}).get("count") or 0),
                "error": (lists.get(spec["name"]) or {}).get("error", ""),
            }
            for spec in PUBLIC_LISTS
        ],
        "approved_count": len(custom.get("approved", {})),
        "rejected_count": len(custom.get("rejected", [])),
        "candidates": candidates,
    }


def load_observation() -> dict:
    data = _load_json(OBSERVATION_PATH, {})
    start_at = int(data.get("start_at") or 0)
    return {"start_at": start_at}


def save_observation(start_at: int):
    with _FILE_LOCK:
        _save_json_atomic(OBSERVATION_PATH, {"start_at": int(start_at)})


def observation_status(scope: str) -> dict:
    start_at = load_observation()["start_at"]
    return {
        "scope": scope,
        "start_at": start_at,
        "start_text": (
            datetime.fromtimestamp(start_at, timezone.utc).astimezone()
            .strftime("%Y-%m-%d %H:%M:%S") if start_at else "未設定"),
    }


_MONTHS = {name: i + 1 for i, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def _log_epoch(month_name, day, hour, minute, second, now=None):
    """年なしログ時刻をepochへ。未来になる場合は前年として扱う。"""
    now = now or datetime.now().astimezone()
    try:
        dt = datetime(now.year, _MONTHS[month_name], int(day),
                      int(hour), int(minute), int(second), tzinfo=now.tzinfo)
    except (KeyError, ValueError):
        return None
    if dt.timestamp() > now.timestamp() + 86400:
        dt = dt.replace(year=now.year - 1)
    return dt.timestamp()


def _background_list_updater():
    while True:
        try:
            fetch_public_lists(force=False)
        except Exception:
            pass
        time.sleep(LIST_CHECK_INTERVAL)


def blocked_domain(domain: str):
    """ブロック済み広告ドメインに末尾一致したら、そのドメイン名を返す。"""
    d = domain.lower().rstrip(".")
    for suffix in BLOCKED_DOMAINS:
        if d == suffix or d.endswith("." + suffix):
            return suffix
    return None


def read_log_tail(path: str) -> str:
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        if size > MAX_READ_BYTES:
            f.seek(size - MAX_READ_BYTES)
            f.readline()  # 途中で切れた行を捨てる
        data = f.read()
    return data.decode("utf-8", errors="replace")


def analyze(scope: str = "all") -> dict:
    custom = load_custom_dictionary()
    cache = load_list_cache()
    observation_start = load_observation()["start_at"]
    try:
        text = read_log_tail(LOG_PATH)
    except FileNotFoundError:
        return {
            "ok": False,
            "error": "ログファイルが見つかりません: " + LOG_PATH,
            "hint": "dnsmasqが動いているか（systemctl is-active dnsmasq）と、"
                    "設定のlog-facilityがこのパスか確認してください。"
                    "別の場所なら環境変数DNS_LOG_PATHで指定できます。",
        }
    except PermissionError:
        return {
            "ok": False,
            "error": "ログファイルを読む権限がありません: " + LOG_PATH,
            "hint": "SSHで sudo usermod -aG adm okubon を実行してから、"
                    "sudo systemctl restart iphone-dns-monitor で再起動してください。",
        }
    except OSError as e:
        return {"ok": False, "error": "ログを読めませんでした: %s" % e, "hint": ""}

    total = 0
    blocked_counts = Counter()
    hourly = [0] * 24
    category_counts = Counter()
    domain_counts = Counter()
    unknown_counts = Counter()
    recent = []
    raw_logs = []

    for line in text.splitlines():
        m = QUERY_RE.match(line)
        if m:
            when = "%s %s %s:%s:%s" % (
                m.group("month"), m.group("day"),
                m.group("hour"), m.group("minute"), m.group("second"))
            hour = int(m.group("hour"))
            epoch = _log_epoch(m.group("month"), m.group("day"), hour,
                               m.group("minute"), m.group("second"))
        else:
            m = QUERY_ISO_RE.match(line)
            if not m:
                continue
            when = "%s %s:%s:%s" % (
                m.group("date"), m.group("hour"),
                m.group("minute"), m.group("second"))
            hour = int(m.group("hour"))
            try:
                epoch = datetime.fromisoformat(
                    "%sT%s:%s:%s" % (m.group("date"), m.group("hour"),
                                     m.group("minute"), m.group("second"))
                ).astimezone().timestamp()
            except ValueError:
                epoch = None

        if scope == "since":
            if not observation_start or epoch is None or epoch < observation_start:
                continue
        domain = m.group("domain").lower().rstrip(".")
        client = m.group("client")
        qtype = m.group("qtype")
        total += 1
        hourly[hour] += 1
        domain_counts[domain] += 1
        category = classify(domain, custom)
        category_counts[category] += 1
        if category == "不明":
            unknown_counts[domain] += 1
        bd = blocked_domain(domain)
        if bd:
            blocked_counts[bd] += 1
        entry = {
            "time": when, "domain": domain, "client": client,
            "qtype": qtype, "category": category, "raw": line,
            "description": describe(domain, category),
        }
        recent.append(entry)
        raw_logs.append(entry)

    return {
        "ok": True,
        "log_path": LOG_PATH,
        "total": total,
        "blocked_total": sum(blocked_counts.values()),
        "blocked": [
            {"domain": d, "count": blocked_counts.get(d, 0)}
            for d in BLOCKED_DOMAINS
        ],
        "hourly": hourly,
        "categories": [
            {"name": name, "count": category_counts.get(name, 0),
             "description": CATEGORY_DESCRIPTIONS.get(name, "")}
            for name in CATEGORY_ORDER
        ],
        "top_domains": [
            {"domain": d, "count": c, "category": classify(d, custom),
             "description": describe(d, classify(d, custom))}
            for d, c in domain_counts.most_common(20)
        ],
        "unknown_domains": [
            {"domain": d, "count": c, "description": describe(d, "不明")}
            for d, c in unknown_counts.most_common(30)
        ],
        "recent": list(reversed(recent[-30:])),
        "raw_logs": list(reversed(raw_logs[-200:])),
        "dictionary": dictionary_status(
            cache, custom, find_candidates(unknown_counts, cache, custom)),
        "observation": observation_status(scope),
    }


HTML = r"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>iPhone DNS監視</title>
<style>
:root{
  --bg:#0b1220; --surface:#131c2e; --surface2:#1a2740; --border:#263650;
  --text:#e8eef7; --muted:#93a5bd; --accent:#38bdf8; --danger:#f87171;
  --ok:#34d399; --warn:#fbbf24; --radius:14px;
}
@media (prefers-color-scheme: light){
  :root{--bg:#f3f6fb;--surface:#ffffff;--surface2:#eef3fa;--border:#d5dfec;
        --text:#16233a;--muted:#5b6b82;--accent:#0284c7;--danger:#dc2626;
        --ok:#059669;--warn:#d97706;}
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font-family:-apple-system,"Hiragino Sans","Noto Sans JP",sans-serif;
  padding:16px 14px 40px;}
.wrap{max-width:880px;margin:0 auto}
header{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:6px}
h1{font-size:22px;margin:0}
.live{color:var(--ok);font-size:13px;font-weight:700}
.live::before{content:"● ";animation:pulse 1.6s infinite}
@keyframes pulse{50%{opacity:.25}}
button{margin-left:auto;background:var(--accent);color:#fff;border:0;
  border-radius:999px;padding:10px 20px;font-size:15px;font-weight:700;cursor:pointer}
button:active{opacity:.8}
.sub{color:var(--muted);font-size:13px;margin:0 0 16px;word-break:break-all}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:14px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:16px}
.card .label{color:var(--muted);font-size:13px;margin-bottom:6px}
.card .num{font-size:34px;font-weight:800;line-height:1}
.card .num small{font-size:14px;color:var(--muted);font-weight:600}
.card.danger .num{color:var(--danger)}
section{background:var(--surface);border:1px solid var(--border);
  border-radius:var(--radius);padding:16px;margin-bottom:14px}
h2{font-size:16px;margin:0 0 12px}
.row{display:flex;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid var(--border);font-size:14px}
.row:last-child{border-bottom:0}
.row .name{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row .count{font-weight:700;font-variant-numeric:tabular-nums}
.bar{height:8px;background:var(--surface2);border-radius:999px;overflow:hidden;flex:0 0 90px}
.bar i{display:block;height:100%;background:var(--accent);border-radius:999px}
.bar.red i{background:var(--danger)}
.bar.amber i{background:var(--warn)}
.tag{font-size:11px;padding:2px 8px;border-radius:999px;background:var(--surface2);
  color:var(--muted);white-space:nowrap}
.tag.広告{background:rgba(248,113,113,.18);color:var(--danger)}
.tag.解析{background:rgba(251,191,36,.18);color:var(--warn)}
.tag.不明{background:rgba(147,165,189,.2)}
.hours{display:flex;align-items:flex-end;gap:3px;height:110px}
.hour{flex:1;display:flex;flex-direction:column;align-items:center;gap:4px;min-width:0}
.hour i{display:block;width:100%;background:var(--accent);border-radius:4px 4px 0 0;min-height:2px}
.hour span{font-size:10px;color:var(--muted)}
.hour b{font-size:10px;font-variant-numeric:tabular-nums}
.recent .time{color:var(--muted);font-size:12px;white-space:nowrap}
.smallbtn{margin-left:0;padding:6px 12px;font-size:13px}
.smallbtn.ghost{background:var(--surface2);color:var(--text)}
.dictmeta{color:var(--muted);font-size:13px;line-height:1.7;margin-bottom:8px}
.candidate .name{white-space:normal;word-break:break-all}
input[type=search]{width:100%;padding:10px 12px;border-radius:10px;
  border:1px solid var(--border);background:var(--surface2);color:var(--text);
  font-size:15px;margin-bottom:10px}
.rawline{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11px;
  color:var(--muted);word-break:break-all;line-height:1.5}
.empty{color:var(--muted);font-size:14px;padding:8px 0}
.error{background:rgba(248,113,113,.12);border:1px solid var(--danger);
  border-radius:var(--radius);padding:16px;margin-bottom:14px;font-size:14px;line-height:1.7}
.error code{background:var(--surface2);padding:2px 6px;border-radius:6px;word-break:break-all}
@media (max-width:560px){
  .bar{flex-basis:56px}
  .card .num{font-size:28px}
  .recent .time{display:none}
}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>iPhone DNS監視</h1>
    <span class="live">監視中</span>
    <button id="refresh" type="button">更新</button>
  </header>
  <p class="sub" id="sub">読み込み中…</p>
  <div id="error"></div>
  <div class="cards">
    <div class="card"><div class="label">総クエリ数</div>
      <div class="num" id="total">-</div></div>
    <div class="card danger"><div class="label">ブロック済み広告への問い合わせ</div>
      <div class="num" id="blocked">-</div></div>
    <div class="card"><div class="label">不明ドメイン</div>
      <div class="num" id="unknown">-</div></div>
  </div>

  <section><h2>観測範囲</h2>
    <div class="dictmeta" id="obsMeta">読み込み中…</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <button class="smallbtn ghost" id="scopeAll" type="button">全期間</button>
      <button class="smallbtn ghost" id="scopeSince" type="button">今から開始以降</button>
      <button class="smallbtn" id="obsStart" type="button">今から観測開始</button>
      <button class="smallbtn ghost" id="obsReset" type="button">リセット</button>
    </div>
  </section>
  <section><h2>自動辞書更新</h2>
    <div class="dictmeta" id="dictMeta">読み込み中…</div>
    <button class="smallbtn" id="dictUpdate" type="button">公開リストを今すぐ更新</button>
    <div id="candidates" style="margin-top:10px"></div>
  </section>
  <section><h2>ブロック済みGoogle広告ドメイン</h2><div id="blockedList"></div></section>
  <section><h2>時間帯別クエリ数</h2><div class="hours" id="hours"></div></section>
  <section><h2>カテゴリ自動仕分け</h2><div id="categories"></div></section>
  <section><h2>上位ドメイン</h2><div id="top"></div></section>
  <section><h2>不明ドメイン</h2><div id="unknownList"></div></section>
  <section class="recent"><h2>最近の接続先</h2><div id="recent"></div></section>
  <section><h2>生ログ（query行）</h2>
    <input type="search" id="rawSearch" placeholder="ドメインで検索（例: burnfit）">
    <div id="rawLogs"></div>
  </section>
</div>
<script>
function esc(s){return String(s).replace(/[&<>"']/g,function(c){
  return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
function rows(el, items, max, barClass, withTag){
  if(!items.length){el.innerHTML='<div class="empty">まだありません</div>';return;}
  el.innerHTML = items.map(function(it){
    var pct = max ? Math.max(2, Math.round(it.count/max*100)) : 0;
    return '<div class="row"><span class="name">'+esc(it.domain||it.name)
      +(it.description?'<br><small style="color:var(--muted)">'+esc(it.description)+'</small>':'')+'</span>'
      + (withTag && it.category ? '<span class="tag '+esc(it.category)+'">'+esc(it.category)+'</span>' : '')
      + '<span class="bar '+(barClass||'')+'"><i style="width:'+pct+'%"></i></span>'
      + '<span class="count">'+it.count+'</span></div>';
  }).join("");
}
var scope=localStorage.getItem("dnsScope")||"all";
var lastRaw=[];
function renderRaw(){
  var q=document.getElementById("rawSearch").value.trim().toLowerCase();
  var items=lastRaw.filter(function(r){return !q||r.domain.indexOf(q)>=0;});
  document.getElementById("rawLogs").innerHTML=items.length?items.map(function(r){
    return '<div class="row" style="display:block"><div style="display:flex;gap:8px;align-items:center">'
      +'<span class="time" style="color:var(--muted);font-size:12px">'+esc(r.time)+'</span>'
      +'<span class="name">'+esc(r.domain)
      +(r.description?' <small style="color:var(--muted)">'+esc(r.description)+'</small>':'')+'</span>'
      +'<span class="tag '+esc(r.category)+'">'+esc(r.category)+'</span>'
      +'<span class="tag">'+esc(r.qtype)+'</span></div>'
      +'<div class="rawline">'+esc(r.raw)+'</div></div>';
  }).join(""):'<div class="empty">該当するログがありません</div>';
}
async function postJson(url, body){
  var res=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify(body||{})});
  return await res.json();
}
async function load(){
  var btn=document.getElementById("refresh");
  btn.disabled=true; btn.textContent="更新中…";
  try{
    var res=await fetch("/api/dns?scope="+encodeURIComponent(scope),{cache:"no-store"});
    var d=await res.json();
    var err=document.getElementById("error");
    if(!d.ok){
      err.innerHTML='<div class="error"><b>'+esc(d.error)+'</b><br>'+esc(d.hint||"")+'</div>';
      document.getElementById("sub").textContent="ログを読めていません";
      return;
    }
    err.innerHTML="";
    document.getElementById("sub").textContent="ログ: "+d.log_path+"（query行だけ集計）";
    var obs=d.observation||{};
    document.getElementById("obsMeta").textContent=
      "観測開始: "+(obs.start_text||"未設定")+" ／ 表示範囲: "+
      (scope==="since"?"今から開始以降":"全期間");
    document.getElementById("scopeAll").style.outline=scope==="all"?"2px solid var(--accent)":"";
    document.getElementById("scopeSince").style.outline=scope==="since"?"2px solid var(--accent)":"";
    var dict=d.dictionary||{};
    document.getElementById("dictMeta").innerHTML=
      "最終更新: "+esc(dict.updated_at_text||"未取得")
      +" ／ 承認済み "+(dict.approved_count||0)+" 件・却下 "+(dict.rejected_count||0)+" 件<br>"
      +(dict.lists||[]).map(function(l){
          return esc(l.name)+"（"+esc(l.category)+"）: "+l.count+" 件"
            +(l.error?" ※取得失敗: "+esc(l.error):"");}).join("<br>")
      +(dict.last_error?"<br>前回取得エラー: "+esc(dict.last_error)+"（キャッシュ利用中）":"");
    var cands=dict.candidates||[];
    document.getElementById("candidates").innerHTML=cands.length?
      '<h2 style="margin-top:14px">仕分け候補</h2>'+cands.map(function(c,i){
        return '<div class="row candidate"><span class="name">'+esc(c.domain)
          +'<br><small style="color:var(--muted)">'+esc(c.description||"")+" ／ "+esc(c.source)+" 一致: "+esc(c.matched_domain)+'</small></span>'
          +'<span class="tag '+esc(c.category)+'">'+esc(c.category)+'</span>'
          +'<span class="count">'+c.count+'</span>'
          +'<button class="smallbtn" data-approve="'+i+'" type="button">承認</button>'
          +'<button class="smallbtn ghost" data-reject="'+i+'" type="button">却下</button></div>';
      }).join("")
      :'<div class="empty">仕分け候補はありません</div>';
    document.querySelectorAll("[data-approve]").forEach(function(b){
      b.addEventListener("click",async function(){
        var c=cands[Number(b.getAttribute("data-approve"))];
        await postJson("/api/dictionary/approve",
          {domain:c.domain,suffix:c.approve_suffix,category:c.category});
        load();
      });
    });
    document.querySelectorAll("[data-reject]").forEach(function(b){
      b.addEventListener("click",async function(){
        var c=cands[Number(b.getAttribute("data-reject"))];
        await postJson("/api/dictionary/reject",{domain:c.domain});
        load();
      });
    });
    lastRaw=d.raw_logs||[];
    renderRaw();
    document.getElementById("total").innerHTML=d.total+'<small> 件</small>';
    document.getElementById("blocked").innerHTML=d.blocked_total+'<small> 件</small>';
    var unknownCat=d.categories.filter(function(c){return c.name==="不明";})[0];
    document.getElementById("unknown").innerHTML=(unknownCat?unknownCat.count:0)+'<small> 件</small>';

    var bMax=Math.max.apply(null,d.blocked.map(function(x){return x.count;}).concat([1]));
    rows(document.getElementById("blockedList"),d.blocked,bMax,"red",false);

    var hMax=Math.max.apply(null,d.hourly.concat([1]));
    document.getElementById("hours").innerHTML=d.hourly.map(function(c,h){
      return '<div class="hour"><b>'+(c||"")+'</b><i style="height:'
        +Math.max(2,Math.round(c/hMax*72))+'px"></i><span>'+h+'</span></div>';
    }).join("");

    var cats=d.categories.filter(function(c){return c.count>0;})
      .sort(function(a,b){return b.count-a.count;});
    var cMax=cats.length?cats[0].count:1;
    rows(document.getElementById("categories"),
      cats.map(function(c){return {name:c.name,count:c.count,category:c.name,description:c.description};}),
      cMax,"",true);

    rows(document.getElementById("top"),d.top_domains,
      d.top_domains.length?d.top_domains[0].count:1,"",true);
    rows(document.getElementById("unknownList"),d.unknown_domains,
      d.unknown_domains.length?d.unknown_domains[0].count:1,"amber",false);

    var rec=document.getElementById("recent");
    rec.innerHTML=d.recent.length?d.recent.map(function(r){
      return '<div class="row"><span class="time">'+esc(r.time)+'</span>'
        +'<span class="name">'+esc(r.domain)
        +(r.description?'<br><small style="color:var(--muted)">'+esc(r.description)+'</small>':'')+'</span>'
        +'<span class="tag '+esc(r.category)+'">'+esc(r.category)+'</span>'
        +'<span class="tag">'+esc(r.qtype)+'</span></div>';
    }).join(""):'<div class="empty">まだありません</div>';
  }catch(e){
    document.getElementById("error").innerHTML=
      '<div class="error"><b>サーバーに接続できませんでした</b><br>'+esc(e.message)+'</div>';
  }finally{
    btn.disabled=false; btn.textContent="更新";
  }
}
document.getElementById("refresh").addEventListener("click",load);
document.getElementById("rawSearch").addEventListener("input",renderRaw);
document.getElementById("scopeAll").addEventListener("click",function(){
  scope="all";localStorage.setItem("dnsScope",scope);load();});
document.getElementById("scopeSince").addEventListener("click",function(){
  scope="since";localStorage.setItem("dnsScope",scope);load();});
document.getElementById("obsStart").addEventListener("click",async function(){
  await postJson("/api/observation/start",{});
  scope="since";localStorage.setItem("dnsScope",scope);load();});
document.getElementById("obsReset").addEventListener("click",async function(){
  await postJson("/api/observation/reset",{});
  scope="all";localStorage.setItem("dnsScope",scope);load();});
document.getElementById("dictUpdate").addEventListener("click",async function(){
  var b=document.getElementById("dictUpdate");
  b.disabled=true;b.textContent="取得中…";
  try{await postJson("/api/dictionary/update",{});}finally{
    b.disabled=false;b.textContent="公開リストを今すぐ更新";load();}
});
load();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/dns":
            scope = parse_qs(parsed.query).get("scope", ["all"])[0]
            if scope not in ("all", "since"):
                scope = "all"
            self._send_json(analyze(scope))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 65536)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, TypeError):
            payload = {}
        if parsed.path == "/api/dictionary/update":
            self._send_json(fetch_public_lists(force=True))
        elif parsed.path == "/api/dictionary/approve":
            suffix = str(payload.get("suffix") or payload.get("domain") or "").lower().rstrip(".")
            category = str(payload.get("category") or "")
            if not _DOMAIN_RE.match(suffix) or category not in ("広告", "解析"):
                self._send_json({"ok": False, "error": "不正な入力です"}, 400)
                return
            custom = load_custom_dictionary()
            custom["approved"][suffix] = category
            custom["rejected"] = [r for r in custom["rejected"]
                                  if not (r == suffix or r.endswith("." + suffix))]
            save_custom_dictionary(custom)
            self._send_json({"ok": True, "approved": custom["approved"]})
        elif parsed.path == "/api/dictionary/reject":
            domain = str(payload.get("domain") or "").lower().rstrip(".")
            if not _DOMAIN_RE.match(domain):
                self._send_json({"ok": False, "error": "不正な入力です"}, 400)
                return
            custom = load_custom_dictionary()
            if domain not in custom["rejected"]:
                custom["rejected"].append(domain)
            save_custom_dictionary(custom)
            self._send_json({"ok": True, "rejected": custom["rejected"]})
        elif parsed.path == "/api/observation/start":
            start_at = int(time.time())
            save_observation(start_at)
            self._send_json({"ok": True, "observation": observation_status("since")})
        elif parsed.path == "/api/observation/reset":
            save_observation(0)
            self._send_json({"ok": True, "observation": observation_status("all")})
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *args):
        pass  # アクセスログで画面を埋めない


if __name__ == "__main__":
    threading.Thread(target=_background_list_updater, daemon=True).start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("iPhone DNS監視: http://%s:%d  ログ: %s" % (HOST, PORT, LOG_PATH), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
