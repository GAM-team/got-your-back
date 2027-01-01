"""Core enums and constant label sets for GYB 2.0."""

from __future__ import annotations

from enum import StrEnum


class TlsVersion(StrEnum):
    """Supported TLS protocol bounds."""

    TLSv1_2 = "TLSv1_2"
    TLSv1_3 = "TLSv1_3"


class AuthMode(StrEnum):
    """Authentication mode selection."""

    AUTO = "auto"
    OAUTH = "oauth"
    ADC = "adc"


class LabelType(StrEnum):
    """Gmail label classification."""

    SYSTEM = "system"
    USER = "user"


class ImportMode(StrEnum):
    """Gmail ``users.messages.import`` transport framing strategy."""

    AUTO = "auto"
    JSON = "json"
    MULTIPART = "multipart"
    RESUMABLE = "resumable"


class UploadCompression(StrEnum):
    """Request body ``Content-Encoding: gzip`` policy for Gmail imports."""

    AUTO = "auto"
    ON = "on"
    OFF = "off"


RESERVED_LABELS: frozenset[str] = frozenset(
    {
        "inbox",
        "spam",
        "trash",
        "unread",
        "starred",
        "important",
        "sent",
        "draft",
        "chat",
        "chats",
        "migrated",
        "todo",
        "todos",
        "buzz",
        "bin",
        "allmail",
        "drafts",
        "archive",
        "archived",
        "archiviert",
        "archivados",
        "archivés",
        "archiviati",
        "gearchiveerd",
        "arquivados",
        "muted",
        "snoozed",
        "scheduled",
        "all e-post",
        "all mail",
        "alle e-mail",
        "alle e-pos",
        "alle mails",
        "alle nachrichten",
        "allur póstur",
        "barcha xatlar",
        "barua zote",
        "bütün poçt",
        "e gjithë posta",
        "gach rud",
        "kaikki viestit",
        "kõik kirjad",
        "lahat ng mail",
        "mezu guztiak",
        "semua email",
        "semua mel",
        "sva pošta",
        "toate mesajele",
        "todo o correio",
        "todo o correo",
        "todos os e-mails",
        "tot el correu",
        "tous les messages",
        "tutti i messaggi",
        "tüm postalar",
        "tất cả thư",
        "visas vēstules",
        "visi laiškai",
        "vsa pošta",
        "všechny zprávy",
        "všetky správy",
        "wszystkie",
        "yonke imeyli",
        "yr holl bost",
        "összes levél",
        "όλα τα μηνύματα",
        "барлық хат",
        "бүх имэйл",
        "вся почта",
        "сва пошта",
        "сите пораки",
        "уся пошта",
        "цялата поща",
        "բոլոր նամակները",
        "تمام پیغامات",
        "كل البريد",
        "همهٔ نامه‌ها",
        "सभी मेल",
        "सर्व मेल",
        "সমস্ত মেল",
        "તમામ મેઇલ",
        "ସବୁ ମେଲ୍",
        "எல்லா அஞ்சலும்",
        "అన్ని మెయిల్స్",
        "ಎಲ್ಲಾ ಮೇಲ್",
        "എല്ലാ മെയിലും",
        "සියලු තැපැල්",
        "อีเมลทั้งหมด",
        "ອີ​ເມວ​ທັງ​ໝົດ",
        "စာအားလုံး",
        "მთელი ფოსტა",
        "ሁሉም ኢሜይል",
        "ᏂᎦᏓ ᎪᏪᎸ",
        "អ៊ីមែល​​ទាំងអស់",
        "すべてのメール",
        "全部郵件",
        "所有邮件",
        "所有郵件",
        "전체보관함",
        "सबै मेल",
        "ਸਭ ਪੱਤਰ",
    }
)

SYSTEM_LABELS: frozenset[str] = frozenset(
    {
        "INBOX",
        "SPAM",
        "TRASH",
        "UNREAD",
        "STARRED",
        "IMPORTANT",
        "SENT",
        "DRAFT",
        "CATEGORY_PERSONAL",
        "CATEGORY_SOCIAL",
        "CATEGORY_PROMOTIONS",
        "CATEGORY_UPDATES",
        "CATEGORY_FORUMS",
    }
)

MBOX_EXTENSIONS: frozenset[str] = frozenset({".mbx", ".mbox", ".eml"})

GITHUB_LATEST_RELEASE_URL = "https://api.github.com/repos/GAM-team/got-your-back/releases/latest"
UPDATE_CHECK_INTERVAL_SECONDS = 604_800  # 7 days
UPDATE_CHECK_TIMEOUT_SECONDS = 2.0

__all__ = [
    "GITHUB_LATEST_RELEASE_URL",
    "MBOX_EXTENSIONS",
    "RESERVED_LABELS",
    "SYSTEM_LABELS",
    "UPDATE_CHECK_INTERVAL_SECONDS",
    "UPDATE_CHECK_TIMEOUT_SECONDS",
    "AuthMode",
    "ImportMode",
    "LabelType",
    "TlsVersion",
    "UploadCompression",
]
