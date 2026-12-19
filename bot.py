import asyncio
import hashlib
import ipaddress
import logging
import os
import re
import socket
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
import lxml.html
import trafilatura
from telegram import Message, MessageEntity, Update
from telegram.constants import ChatAction
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters
from telethon import TelegramClient
from telethon.sessions import StringSession

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.INFO,
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger("telegram-link-bot")

URL_RE = re.compile(r"https?://[^\s<>\"']+")
MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_REDIRECTS = 5
TELEGRAM_CHUNK_SIZE = 4000  # Leave headroom below Telegram's 4096-char limit
REQUEST_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
}
ALLOWED_CONTENT_TYPES = ("text/html", "application/xhtml+xml", "text/plain")
TELEGRAM_HOSTS = {"t.me", "www.t.me", "telegram.me", "www.telegram.me", "telegram.dog"}

_http_client: httpx.AsyncClient | None = None
_mtproto_client: TelegramClient | None = None
_mtproto_cfg_active: tuple[int, str, str] | None = None
_mtproto_lock: asyncio.Lock | None = None


def _get_mtproto_lock() -> asyncio.Lock:
    global _mtproto_lock
    if _mtproto_lock is None:
        _mtproto_lock = asyncio.Lock()
    return _mtproto_lock


def get_http_client() -> httpx.AsyncClient:
    """Reuse a single HTTP client with keep-alive connections to avoid repeated TLS handshakes."""
    global _http_client
    if _http_client is None or _http_client.is_closed:
        _http_client = httpx.AsyncClient(
            timeout=httpx.Timeout(15.0),
            headers=REQUEST_HEADERS,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
    return _http_client


async def close_shared_clients(_: Application | None = None) -> None:
    """Close shared HTTP and MTProto clients on shutdown."""
    global _http_client, _mtproto_client, _mtproto_cfg_active
    if _http_client is not None and not _http_client.is_closed:
        await _http_client.aclose()
    _http_client = None
    if _mtproto_client is not None:
        if _mtproto_client.is_connected():
            await _mtproto_client.disconnect()
        _mtproto_client = None
    _mtproto_cfg_active = None


def load_dotenv(path: Path) -> None:
    """Load simple KEY=VALUE pairs from a .env file without overriding existing env vars."""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


def parse_allowed_user_ids(raw: str) -> set[int]:
    """Parse comma-separated Telegram user IDs; invalid tokens are ignored."""
    ids: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if token.isdigit():
            ids.add(int(token))
    return ids


def is_user_allowed(user_id: int | None, allowed_ids: set[int]) -> bool:
    """Fail-closed authorization check."""
    return user_id is not None and bool(allowed_ids) and user_id in allowed_ids


def extract_first_url(message: Message) -> str | None:
    """Return the first HTTP(S) URL from Telegram entities or raw message text."""
    for text, entities in (
        (message.text or "", message.entities or ()),
        (message.caption or "", message.caption_entities or ()),
    ):
        for entity in entities:
            if entity.type == MessageEntity.TEXT_LINK and entity.url:
                if entity.url.startswith(("http://", "https://")):
                    return entity.url
            elif entity.type == MessageEntity.URL:
                candidate = text[entity.offset : entity.offset + entity.length]
                if candidate.startswith(("http://", "https://")):
                    return candidate
        match = URL_RE.search(text)
        if match:
            candidate = match.group(0).rstrip(".,;!?")
            while candidate.endswith(")") and candidate.count(")") > candidate.count("("):
                candidate = candidate[:-1]
            return candidate
    return None


def _is_public_ip(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    return ip.is_global and not ip.is_multicast


async def validate_public_url(url: str) -> str:
    """Validate URL scheme and ensure DNS resolves only to public global IPs (SSRF guard)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL không hợp lệ (chỉ hỗ trợ http/https).")

    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)

    # shortcut: validates DNS before httpx connects (no IP-pinning transport); upgrade if multi-tenant.
    try:
        # Handle raw IP literals immediately without DNS lookup.
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        try:
            infos = await asyncio.to_thread(
                socket.getaddrinfo, host, port, type=socket.SOCK_STREAM
            )
        except socket.gaierror as exc:
            raise ValueError(f"Không phân giải được tên miền: {host}") from exc
        if not infos:
            raise ValueError(f"Không tìm thấy địa chỉ IP cho: {host}")
        for info in infos:
            if not _is_public_ip(info[4][0]):
                raise ValueError("Từ chối truy cập địa chỉ nội bộ hoặc không công khai.")
    else:
        if not _is_public_ip(host):
            raise ValueError("Từ chối truy cập địa chỉ nội bộ hoặc không công khai.")

    return url


async def fetch_page(url: str) -> tuple[str, bytes, str]:
    """Fetch static HTML or plain text with redirect SSRF checks and a 2 MB download cap."""
    current_url = await validate_public_url(url)
    client = get_http_client()
    for _ in range(MAX_REDIRECTS + 1):
        async with client.stream("GET", current_url, follow_redirects=False) as resp:
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location")
                if not location:
                    raise ValueError("Trang chuyển hướng nhưng thiếu đích đến.")
                current_url = await validate_public_url(urljoin(current_url, location))
                continue

            if resp.status_code >= 400:
                raise ValueError(f"Trang trả về lỗi HTTP {resp.status_code}.")

            content_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if content_type and content_type not in ALLOWED_CONTENT_TYPES:
                raise ValueError(
                    f"Chỉ hỗ trợ trang web/text tĩnh, chưa hỗ trợ định dạng: {content_type}"
                )

            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:
                    raise ValueError("Nội dung trang vượt quá giới hạn 2 MB.")
                chunks.append(chunk)

            return current_url, b"".join(chunks), content_type

    raise ValueError("Quá nhiều lần chuyển hướng (redirect).")


def _extract_telegram_post(raw: bytes, widget_only: bool = False) -> tuple[str | None, str]:
    """Extract Telegram post text from widget markup or OpenGraph meta tags on t.me pages."""
    doc = lxml.html.fromstring(raw, parser=lxml.html.HTMLParser(encoding="utf-8"))
    title = doc.xpath('string(//meta[@property="og:title"]/@content)').strip() or None
    widgets = doc.xpath('//*[contains(@class, "tgme_widget_message_text")]')
    if widgets:
        for br in widgets[0].xpath(".//br"):
            br.text = "\n"
        text = widgets[0].text_content().strip()
    elif widget_only:
        return None, ""
    else:
        text = doc.xpath('string(//meta[@property="og:description"]/@content)').strip()
    if not text:
        raise ValueError("Không lấy được nội dung bài viết Telegram (bài có thể ở kênh riêng tư hoặc chỉ chứa media).")
    return title, text


def extract_content(raw: bytes, url: str, content_type: str) -> tuple[str | None, str]:
    """Extract clean readable text (and optional title) from HTML or plain text bytes."""
    if content_type == "text/plain":
        text = raw.decode("utf-8", errors="replace").strip()
        if not text:
            raise ValueError("Trang không có nội dung văn bản.")
        return None, text

    if (urlsplit(url).hostname or "").lower() in TELEGRAM_HOSTS:
        return _extract_telegram_post(raw)

    doc = trafilatura.bare_extraction(
        raw,
        url=url,
        include_comments=False,
        include_tables=True,
        favor_recall=True,
        with_metadata=True,
    )
    text = (doc.text if doc and doc.text else "").strip()
    if not text:
        raise ValueError(
            "Không trích xuất được nội dung chính (trang có thể yêu cầu JavaScript hoặc đăng nhập)."
        )
    title = doc.title.strip() if doc and doc.title else None
    if title and text.startswith(title):
        title = None
    return title, text


def split_message(text: str, limit: int = TELEGRAM_CHUNK_SIZE) -> list[str]:
    """Split long text on paragraph/line/space boundaries so every chunk fits Telegram limits."""
    text = text.strip()
    if len(text) <= limit:
        return [text] if text else []

    chunks: list[str] = []
    while text:
        if len(text) <= limit:
            chunks.append(text)
            break
        cut = -1
        for sep in ("\n\n", "\n", " "):
            pos = text.rfind(sep, 0, limit + 1)
            if pos > limit // 2:
                cut = pos
                break
        if cut == -1:
            cut = limit
        chunks.append(text[:cut].rstrip())
        text = text[cut:].lstrip()
    return chunks


def parse_telegram_post_ref(url: str) -> tuple[str | int, int] | None:
    """Parse public or private t.me post URL into (entity, message_id)."""
    parts = urlsplit(url)
    if (parts.hostname or "").lower() not in TELEGRAM_HOSTS:
        return None
    segs = [s for s in parts.path.split("/") if s]
    if segs and segs[0] == "s":
        segs = segs[1:]
    if len(segs) >= 3 and segs[0] == "c" and segs[1].isdigit() and segs[2].isdigit():
        return int(f"-100{segs[1]}"), int(segs[2])
    if len(segs) >= 2 and segs[1].isdigit():
        return segs[0], int(segs[1])
    return None


async def get_mtproto_client(mtproto_cfg: tuple[int, str, str]) -> TelegramClient:
    """Return a persistent, connected TelegramClient so requests avoid ~1.7s reconnect overhead."""
    global _mtproto_client, _mtproto_cfg_active
    async with _get_mtproto_lock():
        if _mtproto_client is not None and _mtproto_cfg_active == mtproto_cfg and _mtproto_client.is_connected():
            return _mtproto_client

        if _mtproto_client is not None and _mtproto_client.is_connected():
            await _mtproto_client.disconnect()

        api_id, api_hash, session_string = mtproto_cfg
        client = TelegramClient(
            StringSession(session_string),
            api_id,
            api_hash,
            connection_retries=2,
            request_retries=2,
        )
        await asyncio.wait_for(client.connect(), timeout=15.0)
        if not await client.is_user_authorized():
            await client.disconnect()
            raise ValueError("TG_SESSION_STRING không hợp lệ hoặc đã hết hạn.")

        _mtproto_client = client
        _mtproto_cfg_active = mtproto_cfg
        return client


async def fetch_telegram_via_mtproto(
    entity: str | int,
    msg_id: int,
    mtproto_cfg: tuple[int, str, str],
) -> tuple[str | None, str]:
    """Fetch full untruncated Telegram post text using persistent Telethon StringSession."""
    client = await get_mtproto_client(mtproto_cfg)
    msg = await asyncio.wait_for(client.get_messages(entity, ids=msg_id), timeout=15.0)

    text = (getattr(msg, "message", None) or "").strip()
    if not text:
        raise ValueError("Không lấy được nội dung bài viết Telegram (bài chỉ chứa media hoặc đã bị xóa).")
    return None, text


async def fetch_and_extract(
    url: str,
    mtproto_cfg: tuple[int, str, str] | None = None,
) -> tuple[str, str | None, str]:
    """Fetch URL and extract content; use MTProto directly when configured for fast full t.me posts."""
    ref = parse_telegram_post_ref(url)
    if ref is not None:
        if mtproto_cfg is not None:
            title, text = await fetch_telegram_via_mtproto(ref[0], ref[1], mtproto_cfg)
            return url, title, text

        parts = urlsplit(url)
        if "embed=1" not in parts.query and "/c/" not in parts.path:
            embed_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "embed=1", ""))
            try:
                _, embed_raw, embed_ctype = await fetch_page(embed_url)
                if embed_ctype != "text/plain":
                    title, text = await asyncio.to_thread(_extract_telegram_post, embed_raw, True)
                    if text:
                        return url, title, text
            except (ValueError, httpx.HTTPError):
                pass

    final_url, raw, content_type = await fetch_page(url)
    title, body = await asyncio.to_thread(extract_content, raw, final_url, content_type)
    return final_url, title, body


async def append_to_google_doc(
    webhook_url: str,
    title: str | None,
    url: str,
    body: str,
    secret: str = "",
) -> None:
    """Post extracted content to a Google Apps Script Web App to append into a Google Doc."""
    payload = {
        "secret": secret,
        "title": title or "",
        "url": url,
        "content": body,
    }
    resp = await get_http_client().post(webhook_url, json=payload, follow_redirects=True)

    if resp.status_code >= 400:
        raise ValueError(f"Google Apps Script trả về HTTP {resp.status_code}.")
    try:
        result = resp.json()
    except ValueError as exc:
        raise ValueError(
            "Google Apps Script không trả về JSON (hãy kiểm tra quyền truy cập Web App là 'Anyone')."
        ) from exc
    if not result.get("ok"):
        raise ValueError(result.get("error") or "Lỗi không xác định từ Google Apps Script.")


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not update.message or not user:
        return

    allowed_ids: set[int] = context.bot_data.get("allowed_ids", set())
    if not is_user_allowed(user.id, allowed_ids):
        await update.message.reply_text(
            f"Bạn chưa được cấp quyền dùng bot này.\n"
            f"Telegram User ID của bạn: {user.id}"
        )
        return

    get_http_client()
    mtproto_cfg = context.bot_data.get("mtproto_cfg")
    mtproto_note = ""
    if mtproto_cfg is not None:
        try:
            await get_mtproto_client(mtproto_cfg)
        except Exception as exc:
            mtproto_note = f"\nCảnh báo kết nối Telegram MTProto: {exc}"

    gdoc_note = "và tự động lưu vào Google Doc" if context.bot_data.get("gdoc_webhook_url") else ""
    context.bot_data.setdefault("started_users", set()).add(user.id)
    await update.message.reply_text(
        f"Bot đã sẵn sàng! Hãy gửi link (http/https) hoặc Forward bài viết để trích xuất nội dung {gdoc_note}.{mtproto_note}"
    )


async def id_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if update.message and update.effective_user:
        await update.message.reply_text(f"Telegram User ID của bạn: {update.effective_user.id}")


async def handle_link_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.message
    user = update.effective_user
    if not message or not user:
        return

    allowed_ids: set[int] = context.bot_data["allowed_ids"]
    if not is_user_allowed(user.id, allowed_ids):
        await message.reply_text(
            f"Bạn chưa được cấp quyền dùng bot này.\n"
            f"Nếu bạn là chủ bot, hãy thêm ID {user.id} vào ALLOWED_USER_IDS trong file .env."
        )
        return

    if user.id not in context.bot_data.get("started_users", set()):
        await message.reply_text("Bot chưa được kích hoạt. Hãy gửi /start trước để khởi động bot rồi mới gửi link.")
        return

    forwarded_text = (
        (message.text or message.caption or "").strip()
        if getattr(message, "forward_origin", None)
        else ""
    )
    if forwarded_text:
        final_url, title, body = "", None, forwarded_text
        truncated_tg = False
    else:
        url = extract_first_url(message)
        if not url:
            await message.reply_text("Hãy gửi kèm một link http/https hoặc Forward trực tiếp bài viết Telegram vào đây.")
            return

        await context.bot.send_chat_action(chat_id=message.chat_id, action=ChatAction.TYPING)
        try:
            final_url, title, body = await fetch_and_extract(
                url,
                mtproto_cfg=context.bot_data.get("mtproto_cfg"),
            )
        except ValueError as exc:
            await message.reply_text(f"Không lấy được nội dung: {exc}")
            return
        except httpx.TimeoutException:
            await message.reply_text("Không lấy được nội dung: Hết thời gian chờ kết nối tới trang.")
            return
        except httpx.HTTPError as exc:
            await message.reply_text(f"Không lấy được nội dung: Lỗi kết nối ({exc}).")
            return
        truncated_tg = (urlsplit(final_url).hostname or "").lower() in TELEGRAM_HOSTS and body.endswith("…")

    gdoc_url: str = context.bot_data.get("gdoc_webhook_url", "")
    if gdoc_url:
        try:
            await append_to_google_doc(
                gdoc_url,
                title,
                final_url,
                body,
                secret=context.bot_data.get("gdoc_secret", ""),
            )
        except (ValueError, httpx.HTTPError) as exc:
            await message.reply_text(f"Lưu vào Google Doc thất bại: {exc}")
        else:
            if truncated_tg:
                await message.reply_text(
                    "Đã ghi vào Google Doc (lưu ý: kênh Telegram này chặn xem trước web nên bị cắt ở ~1024 ký tự; "
                    "hãy Forward trực tiếp bài viết vào bot để lưu đầy đủ)."
                )
            else:
                await message.reply_text("Đã ghi vào Google Doc.")
            return

    header = f"{title}\n\n" if title else ""
    for chunk in split_message(f"{header}{body}"):
        await message.reply_text(chunk, disable_web_page_preview=True)


def main() -> None:
    load_dotenv(Path(__file__).with_name(".env"))
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        raise SystemExit("Thiếu TELEGRAM_BOT_TOKEN trong biến môi trường hoặc file .env.")

    allowed_ids = parse_allowed_user_ids(os.environ.get("ALLOWED_USER_IDS", ""))
    if not allowed_ids:
        logger.warning("ALLOWED_USER_IDS đang trống: mọi yêu cầu lấy link sẽ bị từ chối cho tới khi cấu hình ID.")

    app = Application.builder().token(token).post_shutdown(close_shared_clients).build()
    app.bot_data["allowed_ids"] = allowed_ids
    app.bot_data["started_users"] = set()
    app.bot_data["gdoc_webhook_url"] = os.environ.get("GDOC_WEBHOOK_URL", "").strip()
    app.bot_data["gdoc_secret"] = os.environ.get("GDOC_SECRET", "").strip()
    api_id_raw = os.environ.get("TG_API_ID", "").strip()
    api_hash = os.environ.get("TG_API_HASH", "").strip()
    session_str = os.environ.get("TG_SESSION_STRING", "").strip()
    app.bot_data["mtproto_cfg"] = (
        (int(api_id_raw), api_hash, session_str)
        if api_id_raw.isdigit() and api_hash and session_str
        else None
    )
    app.add_handler(CommandHandler(["start", "help"], start_command))
    app.add_handler(CommandHandler("id", id_command))
    app.add_handler(MessageHandler((filters.TEXT | filters.CAPTION) & ~filters.COMMAND, handle_link_message))

    webhook_url = (
        os.environ.get("WEBHOOK_URL", "").strip()
        or os.environ.get("RENDER_EXTERNAL_URL", "").strip()
    )
    if webhook_url:
        port = int(os.environ.get("PORT", "8080"))
        secret_token = hashlib.sha256(token.encode("utf-8")).hexdigest()[:32]
        logger.info("Bot đang chạy (webhook) trên cổng %s...", port)
        app.run_webhook(
            listen="0.0.0.0",
            port=port,
            url_path="webhook",
            webhook_url=f"{webhook_url.rstrip('/')}/webhook",
            secret_token=secret_token,
            allowed_updates=Update.ALL_TYPES,
        )
    else:
        logger.info("Bot đang chạy (polling)...")
        app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
