#!/usr/bin/env python3
"""
tiktok_mcp.py - MCP-сервер (stdio) для прямого подключения TikTok Content Posting API
к OpenClaw / любому MCP-клиенту. Без внешних зависимостей (только stdlib, Python 3.8+).

Режимы:
  python3 tiktok_mcp.py --setup   # ввести client_key / client_secret и сохранить
  python3 tiktok_mcp.py --login   # OAuth-авторизация: открыть URL и поймать callback на localhost
  python3 tiktok_mcp.py --status  # показать состояние токенов
  python3 tiktok_mcp.py           # запуск как MCP-сервер (stdio)
"""

import base64
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

API = os.environ.get("TIKTOK_API_BASE", "https://open.tiktokapis.com/v2")
AUTH_URL = os.environ.get("TIKTOK_AUTH_URL", "https://www.tiktok.com/v2/auth/authorize/")
STATE_DIR = Path(os.environ.get("TIKTOK_MCP_HOME", Path.home() / ".openclaw"))
CONFIG_FILE = STATE_DIR / "tiktok_mcp.json"
TOKEN_FILE = STATE_DIR / "tiktok_tokens.json"
CHUNK_SIZE = 10 * 1024 * 1024  # 10 MB, допустимо 5–64 MB
MIN_CHUNK = 5 * 1024 * 1024
MAX_SINGLE = 64 * 1024 * 1024


def log(*a):
    print(*a, file=sys.stderr, flush=True)


class TikTokError(Exception):
    pass


# ---------------------------------------------------------------- config / tokens

def load_config():
    cfg = {"client_key": "", "client_secret": "", "redirect_uri": "http://localhost:8888/callback",
           "scopes": "user.info.basic,user.info.stats,video.publish,video.upload,video.list", "pkce": True}
    if CONFIG_FILE.exists():
        cfg.update(json.loads(CONFIG_FILE.read_text()))
    # env перекрывает файл
    for k, env in (("client_key", "TIKTOK_CLIENT_KEY"), ("client_secret", "TIKTOK_CLIENT_SECRET"),
                   ("redirect_uri", "TIKTOK_REDIRECT_URI"), ("scopes", "TIKTOK_SCOPES")):
        if os.environ.get(env):
            cfg[k] = os.environ[env]
    return cfg


def save_json(path: Path, data: dict, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    os.chmod(tmp, mode)
    tmp.replace(path)


_tok_lock = threading.Lock()


def load_tokens():
    if not TOKEN_FILE.exists():
        raise TikTokError("TikTok не авторизован. Выполните на машине с OpenClaw: "
                          "python3 tiktok_mcp.py --login")
    return json.loads(TOKEN_FILE.read_text())


def save_tokens(t):
    save_json(TOKEN_FILE, t)


def token_exchange(form: dict) -> dict:
    cfg = load_config()
    form = {"client_key": cfg["client_key"], **form}
    if cfg.get("client_secret"):
        form["client_secret"] = cfg["client_secret"]
    req = urllib.request.Request(API + "/oauth/token/", data=urllib.parse.urlencode(form).encode(),
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "Cache-Control": "no-cache"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise TikTokError(f"OAuth error {e.code}: {e.read().decode(errors='replace')}")
    if "access_token" not in data:
        raise TikTokError(f"OAuth error: {data}")
    now = int(time.time())
    return {
        "access_token": data["access_token"],
        "refresh_token": data["refresh_token"],
        "open_id": data.get("open_id"),
        "scope": data.get("scope"),
        "expires_at": now + int(data.get("expires_in", 7200)),
        "refresh_expires_at": now + int(data.get("refresh_expires_in", 15552000)),
    }


def refresh_tokens():
    with _tok_lock:
        t = load_tokens()
        new = token_exchange({"grant_type": "refresh_token", "refresh_token": t["refresh_token"]})
        save_tokens(new)  # refresh_token ротируется: всегда сохраняем новый
        log("TikTok access token refreshed")
        return new


def access_token() -> str:
    t = load_tokens()
    if t["expires_at"] - int(time.time()) < 300:  # обновляем заранее
        if t.get("refresh_expires_at", 0) < time.time():
            raise TikTokError("Refresh token TikTok истёк. Повторно выполните: python3 tiktok_mcp.py --login")
        t = refresh_tokens()
    return t["access_token"]


# ---------------------------------------------------------------- HTTP helpers

def api(path: str, body: dict = None, params: str = "", method: str = "POST", _retry=True):
    url = API + path + params
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "Bearer " + access_token(), "Content-Type": "application/json; charset=UTF-8"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            out = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        if e.code == 429:
            raise TikTokError("Лимит TikTok API: 6 запросов в минуту на токен. Подождите и повторите.")
        if e.code == 401 and _retry:
            refresh_tokens()
            return api(path, body, params, method, _retry=False)
        raise TikTokError(f"HTTP {e.code}: {raw}")
    err = out.get("error") or {}
    code = err.get("code", "ok")
    if code not in ("ok", "", None):
        hints = {
            "unaudited_client_can_only_post_to_private_accounts":
                "Приложение не прошло аудит TikTok: постить можно только в приватный аккаунт "
                "(или используйте tiktok_upload_draft). Подайте заявку на аудит Content Posting API.",
            "privacy_level_option_mismatch":
                "privacy_level должен быть одним из вариантов tiktok_creator_info (privacy_level_options).",
            "scope_not_authorized":
                "Нет нужного scope. Повторите авторизацию (python3 tiktok_mcp.py --login) со всеми scope.",
            "spam_risk_too_many_posts": "У аккаунта достигнут дневной лимит постов через API.",
            "url_ownership_unverified": "Домен URL не подтверждён в TikTok Developer portal.",
        }
        raise TikTokError(f"TikTok API error '{code}': {err.get('message')} {hints.get(code, '')}".strip())
    return out.get("data", {})


def chunk_params(size: int):
    """Правила TikTok: чанк 5–64 MB, total_chunk_count = floor(size / chunk_size), последний чанк — остаток."""
    if size <= MAX_SINGLE:
        return size, 1
    return CHUNK_SIZE, max(1, size // CHUNK_SIZE)


def upload_file(upload_url: str, path: Path, size: int):
    chunk_size, count = chunk_params(size)
    mime = {"mp4": "video/mp4", "mov": "video/quicktime", "webm": "video/webm"}.get(path.suffix.lower().lstrip("."), "video/mp4")
    offset = 0
    with open(path, "rb") as f:
        for i in range(count):
            last = i == count - 1
            length = (size - offset) if last else chunk_size
            f.seek(offset)
            chunk = f.read(length)
            tries = 0
            while True:
                req = urllib.request.Request(upload_url, data=chunk, method="PUT", headers={
                    "Content-Type": mime, "Content-Length": str(length),
                    "Content-Range": f"bytes {offset}-{offset + length - 1}/{size}"})
                try:
                    with urllib.request.urlopen(req, timeout=300) as r:
                        status = r.status
                    break
                except urllib.error.HTTPError as e:
                    body = e.read().decode(errors="replace")
                    if e.code in (500, 502, 503, 504) and tries < 3:
                        tries += 1
                        time.sleep(2 * tries)
                        continue
                    if e.code == 416:
                        rng = e.headers.get("Content-Range", "")
                        raise TikTokError(f"416: рассинхронизация загрузки ({rng}). Повторите публикацию.")
                    if e.code == 403:
                        raise TikTokError("upload_url истёк (1 час). Повторите публикацию.")
                    raise TikTokError(f"Upload HTTP {e.code}: {body}")
            offset += length
            if status == 201:
                return
            if status != 206:
                raise TikTokError(f"Неожиданный статус загрузки: {status}")
    raise TikTokError("Загрузка завершена без статуса 201")


def wait_status(publish_id: str, timeout=180) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        d = api("/post/publish/status/fetch/", {"publish_id": publish_id})
        st = d.get("status")
        if st in ("PUBLISH_COMPLETE", "FAILED", "SEND_TO_USER_INBOX"):
            return d
        time.sleep(3)
    return {"status": "TIMEOUT", "publish_id": publish_id}


def check_video(path: str) -> Path:
    p = Path(os.path.expanduser(path))
    if not p.is_file():
        raise TikTokError(f"Файл не найден: {p}")
    if p.suffix.lower() not in (".mp4", ".mov", ".webm"):
        raise TikTokError("TikTok принимает только MP4 (H.264 + AAC), MOV или WebM. Перекодируйте файл.")
    if p.stat().st_size > 4 * 1024**3:
        raise TikTokError("Файл больше 4 ГБ")
    return p


# ---------------------------------------------------------------- tools

def tool_account_info(_):
    t = load_tokens()
    info = api("/user/info/", None, params="?fields=open_id,avatar_url,display_name,follower_count,"
                                             "following_count,likes_count,video_count", method="GET")
    info["token_scope"] = t.get("scope")
    info["access_token_expires_at"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t["expires_at"]))
    info["refresh_token_expires_at"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t.get("refresh_expires_at", 0)))
    return info


def tool_creator_info(_):
    return api("/post/publish/creator_info/query/", {})


def tool_post_status(a):
    return api("/post/publish/status/fetch/", {"publish_id": a["publish_id"]})


def tool_refresh(_):
    t = refresh_tokens()
    return {"ok": True, "expires_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t["expires_at"]))}


def tool_upload_draft(a):
    p = check_video(a["video_path"])
    size = p.stat().st_size
    d = api("/post/publish/inbox/video/init/", {"source_info": {
        "source": "FILE_UPLOAD", "video_size": size,
        "chunk_size": chunk_params(size)[0], "total_chunk_count": chunk_params(size)[1]}})
    upload_file(d["upload_url"], p, size)
    res = wait_status(d["publish_id"], timeout=60)
    return {"publish_id": d["publish_id"], "status": res.get("status"),
            "note": "Видео в черновиках (inbox) TikTok. Откройте приложение TikTok, чтобы опубликовать его."}


def tool_post_video(a):
    p = check_video(a["video_path"])
    size = p.stat().st_size
    privacy = a.get("privacy_level", "SELF_ONLY")
    ci = api("/post/publish/creator_info/query/", {})
    opts = ci.get("privacy_level_options", [])
    if privacy not in opts:
        raise TikTokError(f"privacy_level '{privacy}' недоступен. Доступные варианты: {opts}")
    if a.get("duration_ms") and ci.get("max_video_post_duration_sec"):
        if a["duration_ms"] > ci["max_video_post_duration_sec"] * 1000:
            raise TikTokError(f"Видео длиннее {ci['max_video_post_duration_sec']} сек (лимит аккаунта)")
    post_info = {
        "privacy_level": privacy,
        "title": a.get("caption", ""),
        "disable_duet": a.get("disable_duet", False),
        "disable_comment": a.get("disable_comment", False),
        "disable_stitch": a.get("disable_stitch", False),
        "brand_content_toggle": a.get("brand_content", False),
        "brand_organic_toggle": a.get("brand_organic", False),
        "is_aigc": a.get("is_aigc", False),
    }
    if a.get("cover_timestamp_ms") is not None:
        post_info["video_cover_timestamp_ms"] = int(a["cover_timestamp_ms"])
    d = api("/post/publish/video/init/", {"post_info": post_info, "source_info": {
        "source": "FILE_UPLOAD", "video_size": size,
        "chunk_size": chunk_params(size)[0], "total_chunk_count": chunk_params(size)[1]}})
    upload_file(d["upload_url"], p, size)
    out = {"publish_id": d["publish_id"], "privacy_level": privacy}
    if a.get("wait_for_publish", True):
        out.update(wait_status(d["publish_id"]))
    else:
        out["status"] = "отправлено, проверьте через tiktok_post_status"
    return out


def tool_list_videos(a):
    n = max(1, min(int(a.get("max_count", 10)), 20))
    d = api("/video/list/?fields=cover_image_url,share_url,video_description,create_time,view_count,"
            "like_count,comment_count,share_count,duration,title", {"max_count": n})
    return {"count": len(d.get("videos", [])), "videos": d.get("videos", [])}


S = lambda **kw: {"type": "object", "properties": kw, "additionalProperties": False}  # noqa: E731
PRIV = {"type": "string", "enum": ["PUBLIC_TO_EVERYONE", "MUTUAL_FOLLOW_FRIENDS", "FOLLOWER_OF_CREATOR", "SELF_ONLY"]}

TOOLS = [
    {"name": "tiktok_account_info", "description": "Информация о подключённом TikTok-аккаунте и сроке действия токенов.",
     "inputSchema": S(), "fn": tool_account_info},
    {"name": "tiktok_creator_info", "description": "Доступные настройки публикации: уровни приватности, лимит длительности. "
     "Вызывать перед каждой публикацией.",
     "inputSchema": S(), "fn": tool_creator_info},
    {"name": "tiktok_post_video",
     "description": "Прямая публикация видео в TikTok (Content Posting API, Direct Post). Видео: MP4 H.264/AAC, MOV или WebM. "
     "ПЕРЕД ВЫЗОВОМ получи у пользователя явное подтверждение публикации.",
     "inputSchema": S(video_path={"type": "string", "description": "Абсолютный путь к видеофайлу"},
                      caption={"type": "string", "description": "Подпись с #хэштегами (до 2200 симв.)"},
                      privacy_level=PRIV,
                      cover_timestamp_ms={"type": "integer", "description": "Кадр обложки, мс от начала"},
                      disable_comment={"type": "boolean"}, disable_duet={"type": "boolean"},
                      disable_stitch={"type": "boolean"},
                      brand_content={"type": "boolean", "description": "Платное партнёрство (реклама чужого бренда)"},
                      brand_organic={"type": "boolean", "description": "Продвижение своего бизнеса"},
                      is_aigc={"type": "boolean", "description": "Пометить видео как сгенерированное ИИ"},
                      wait_for_publish={"type": "boolean", "default": True}),
     "required": ["video_path"], "fn": tool_post_video},
    {"name": "tiktok_upload_draft",
     "description": "Загрузка видео в черновики (inbox) TikTok. Работает и без аудита приложения; "
     "пользователь публикует вручную из приложения.",
     "inputSchema": S(video_path={"type": "string"}), "required": ["video_path"], "fn": tool_upload_draft},
    {"name": "tiktok_post_status", "description": "Статус публикации по publish_id.",
     "inputSchema": S(publish_id={"type": "string"}), "required": ["publish_id"], "fn": tool_post_status},
    {"name": "tiktok_list_videos", "description": "Список публичных видео аккаунта со статистикой.",
     "inputSchema": S(max_count={"type": "integer", "minimum": 1, "maximum": 20}), "fn": tool_list_videos},
    {"name": "tiktok_refresh_token", "description": "Принудительно обновить access token.",
     "inputSchema": S(), "fn": tool_refresh},
]

INSTRUCTIONS = ("TikTok подключён напрямую через Content Posting API. Перед tiktok_post_video всегда вызывай "
                "tiktok_creator_info и показывай пользователю варианты privacy_level, затем получи явное согласие. "
                "Без аудита приложения разрешён только SELF_ONLY; для публичного поста нужен аудит.")


# ---------------------------------------------------------------- MCP stdio loop

def send(msg):
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle(msg):
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if mid is None:  # notification
        return None
    try:
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "tiktok-direct", "version": "1.0.0"},
                "instructions": INSTRUCTIONS}}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": mid, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
                {k: t[k] for k in ("name", "description", "inputSchema")} for t in TOOLS]}}
        if method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            tool = next((t for t in TOOLS if t["name"] == name), None)
            if not tool:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"Unknown tool {name}"}}
            for r in tool.get("required", []):
                if r not in args:
                    raise TikTokError(f"Нет обязательного аргумента '{r}'")
            try:
                res = tool["fn"](args)
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [
                    {"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}]}}
            except Exception as e:  # ошибка инструмента -> isError, агент увидит текст
                return {"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [
                    {"type": "text", "text": f"Ошибка: {e}"}]}}
        if method in ("resources/list", "prompts/list"):
            return {"jsonrpc": "2.0", "id": mid, "result": {}}
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    except Exception as e:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": str(e)}}


def serve():
    log("tiktok-direct MCP server запущен (stdio)")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(msg)
        if resp:
            send(resp)


# ---------------------------------------------------------------- CLI

def cmd_setup():
    cfg = load_config()
    print("Настройка TikTok API (значения из developers.tiktok.com → Manage apps → Credentials)")
    cfg["client_key"] = input(f"client_key [{cfg['client_key']}]: ").strip() or cfg["client_key"]
    sec = input(f"client_secret [{'сохранён' if cfg['client_secret'] else 'пусто'}]: ").strip()
    if sec:
        cfg["client_secret"] = sec
    r = input(f"redirect_uri [{cfg['redirect_uri']}]: ").strip()
    if r:
        cfg["redirect_uri"] = r
    s = input(f"scopes [{cfg['scopes']}]: ").strip()
    if s:
        cfg["scopes"] = s
    save_json(CONFIG_FILE, cfg)
    print(f"Сохранено в {CONFIG_FILE} (права 600)")


def cmd_status():
    cfg = load_config()
    print(f"config: {CONFIG_FILE} | client_key: {cfg['client_key'][:6]}…")
    if not TOKEN_FILE.exists():
        print("Токенов нет — выполните --login")
        return
    t = load_tokens()
    print(f"open_id: {t.get('open_id')}\nscope: {t.get('scope')}")
    print(f"access token до: {time.strftime('%Y-%m-%d %H:%M', time.localtime(t['expires_at']))}")
    print(f"refresh token до: {time.strftime('%Y-%m-%d', time.localtime(t.get('refresh_expires_at', 0)))}")


def cmd_login():
    cfg = load_config()
    if not cfg["client_key"] or not cfg["client_secret"]:
        sys.exit("Сначала выполните: python3 tiktok_mcp.py --setup")
    ru = urllib.parse.urlparse(cfg["redirect_uri"])
    port = ru.port or 8888
    state = secrets.token_urlsafe(24)
    params = {"client_key": cfg["client_key"], "scope": cfg["scopes"], "response_type": "code",
              "redirect_uri": cfg["redirect_uri"], "state": state}
    verifier = None
    if cfg.get("pkce", True):
        verifier = secrets.token_urlsafe(48)
        ch = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params.update({"code_challenge": ch, "code_challenge_method": "S256"})
    url = AUTH_URL + "?" + urllib.parse.urlencode(params)
    result = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            code, err, st = q.get("code", [None])[0], q.get("error", [None])[0], q.get("state", [None])[0]
            ok = st == state and code
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(("<h2>Готово, можно закрыть вкладку и вернуться в терминал.</h2>"
                              if ok else f"<h2>Ошибка авторизации: {err or 'state mismatch'}</h2>").encode())
            result.update(code=code if ok else None, error=err or (None if ok else "state mismatch"))
            threading.Thread(target=self.server.shutdown, daemon=True).start()

        def log_message(self, *a):
            pass

    class ReuseHTTPServer(HTTPServer):
        allow_reuse_address = True

    try:
        srv = ReuseHTTPServer((ru.hostname or "localhost", port), H)
    except OSError as e:
        sys.exit(f"Не удалось занять порт {port} ({e}). Закройте другой процесс или укажите другой порт в redirect_uri.")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("\nОткройте ссылку и войдите в TikTok-аккаунт:\n\n" + url + "\n")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    print(f"Жду callback на {cfg['redirect_uri']} …")
    while not result:
        time.sleep(0.5)
    srv.shutdown()
    if not result.get("code"):
        sys.exit(f"Авторизация не удалась: {result.get('error')}")
    form = {"grant_type": "authorization_code", "code": result["code"], "redirect_uri": cfg["redirect_uri"]}
    if verifier:
        form["code_verifier"] = verifier
    t = token_exchange(form)
    save_tokens(t)
    print(f"Успешно! open_id: {t['open_id']}, scope: {t['scope']}")


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--setup" in args:
        cmd_setup()
    elif "--login" in args:
        cmd_login()
    elif "--status" in args:
        cmd_status()
    elif "--self-test" in args:
        print(json.dumps([t["name"] for t in TOOLS]))
    else:
        serve()
