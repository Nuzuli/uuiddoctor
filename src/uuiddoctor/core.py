"""Core logic for uuiddoctor: inspect, diagnose and generate UUIDs plainly."""

from __future__ import annotations

import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

# UUID v1/v6 timestamps count 100-nanosecond ticks since 1582-10-15 (RFC 9562).
_GREGORIAN_EPOCH = datetime(1582, 10, 15, tzinfo=timezone.utc)
_HEX = set("0123456789abcdefABCDEF")
_CANONICAL_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# Fixed Indonesian offsets: WIB UTC+7, WITA UTC+8, WIT UTC+9 (no DST).
_ZONES = [
    ("UTC", timezone.utc),
    ("WIB", timezone(timedelta(hours=7))),
    ("WITA", timezone(timedelta(hours=8))),
    ("WIT", timezone(timedelta(hours=9))),
]

_VERSION_MEANING = {
    1: "time-based (timestamp + clock sequence + node)",
    2: "DCE Security (rare, legacy)",
    3: "name-based, MD5 hash of a namespace + name",
    4: "random",
    5: "name-based, SHA-1 hash of a namespace + name",
    6: "time-based, reordered so it sorts by time (RFC 9562)",
    7: "Unix-epoch milliseconds + random, sorts by time (RFC 9562)",
    8: "custom / vendor-specific layout (RFC 9562)",
}

_VERSION_MEANING_ID = {
    1: "berbasis waktu (timestamp + clock sequence + node)",
    2: "DCE Security (jarang, warisan lama)",
    3: "berbasis nama, hash MD5 dari namespace + nama",
    4: "acak (random)",
    5: "berbasis nama, hash SHA-1 dari namespace + nama",
    6: "berbasis waktu, urutan field diatur ulang agar terurut waktu (RFC 9562)",
    7: "milidetik Unix-epoch + acak, terurut waktu (RFC 9562)",
    8: "layout khusus / vendor (RFC 9562)",
}


@dataclass
class UuidReport:
    """Diagnosis of one input string."""

    raw: str
    valid: bool
    canonical: str | None = None  # normalized lowercase hyphenated form, if recoverable
    version: int | None = None
    variant: str | None = None  # "rfc9562" | "ncs" | "microsoft" | "future"
    kind: str = "standard"  # "standard" | "nil" | "max"
    timestamp: datetime | None = None  # aware, UTC
    clock_seq: int | None = None
    node: str | None = None  # 12 hex digits, v1/v6 only
    node_is_mac: bool | None = None  # False when the multicast bit marks a random node
    problems: list[str] = field(default_factory=list)  # why it is invalid (message keys)
    notes: list[str] = field(default_factory=list)  # quirks worth knowing (message keys)
    problem_args: dict[str, str] = field(default_factory=dict)
    note_args: dict[str, str] = field(default_factory=dict)

    @property
    def upper(self) -> str | None:
        return self.canonical.upper() if self.canonical else None

    @property
    def braced(self) -> str | None:
        return "{" + self.canonical + "}" if self.canonical else None

    @property
    def urn(self) -> str | None:
        return "urn:uuid:" + self.canonical if self.canonical else None

    def to_dict(self) -> dict:
        data: dict = {
            "input": self.raw,
            "valid": self.valid,
            "kind": self.kind,
            "canonical": self.canonical,
            "upper": self.upper,
            "braced": self.braced,
            "urn": self.urn,
            "version": self.version,
            "variant": self.variant,
            "problems": [render_message(p, self.problem_args, "en") for p in self.problems],
            "notes": [render_message(n, self.note_args, "en") for n in self.notes],
        }
        if self.timestamp is not None:
            data["timestamp"] = {
                name: self.timestamp.astimezone(zone).isoformat() for name, zone in _ZONES
            }
        if self.clock_seq is not None:
            data["clock_seq"] = self.clock_seq
        if self.node is not None:
            data["node"] = self.node
            data["node_is_mac"] = self.node_is_mac
        return data


def _canonical(hex32: str) -> str:
    h = hex32.lower()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _variant_of(nibble: int) -> str:
    if nibble < 0x8:
        return "ncs"
    if nibble < 0xC:
        return "rfc9562"
    if nibble < 0xE:
        return "microsoft"
    return "future"


def _ticks_to_datetime(ticks: int) -> datetime:
    return _GREGORIAN_EPOCH + timedelta(microseconds=ticks // 10)


def inspect(raw: str) -> UuidReport:
    """Diagnose one string: is it a UUID, which kind, and what is wrong with it?"""
    report = UuidReport(raw=raw, valid=False)
    text = raw.strip()
    if text != raw:
        report.notes.append("surrounding_whitespace")
    if not text:
        report.problems.append("empty")
        return report

    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        report.notes.append("quoted")
        text = text[1:-1].strip()

    lowered = text.lower()
    if lowered.startswith("urn:uuid:"):
        report.notes.append("urn_prefix")
        text = text[9:]
    elif lowered.startswith("urn:"):
        report.problems.append("urn_not_uuid")
        return report

    if text.startswith("{") or text.endswith("}"):
        if text.startswith("{") and text.endswith("}") and len(text) > 2:
            report.notes.append("braces")
            text = text[1:-1]
        else:
            report.problems.append("unbalanced_braces")
            return report

    if any(c.isupper() for c in text if c in _HEX):
        report.notes.append("uppercase")

    hex_digits = text.replace("-", "")
    bad = sorted({c for c in hex_digits if c not in _HEX})
    if bad:
        report.problems.append("non_hex")
        report.problem_args["chars"] = " ".join(repr(c) for c in bad)
        return report

    if len(hex_digits) != 32:
        report.problems.append("wrong_length")
        report.problem_args["count"] = str(len(hex_digits))
        report.problem_args["missing"] = str(abs(32 - len(hex_digits)))
        report.problem_args["direction"] = "short" if len(hex_digits) < 32 else "long"
        return report

    report.canonical = _canonical(hex_digits)

    if "-" not in text:
        report.notes.append("no_hyphens")
    elif not _CANONICAL_RE.match(text):
        # 32 hex digits but hyphens in the wrong places: most strict parsers
        # reject this, so call it invalid but hand back the fixed form.
        report.problems.append("hyphens_misplaced")
        return report

    report.valid = True
    h = hex_digits.lower()

    if h == "0" * 32:
        report.kind = "nil"
        report.notes.append("nil")
        return report
    if h == "f" * 32:
        report.kind = "max"
        report.notes.append("max")
        return report

    report.version = int(h[12], 16)
    report.variant = _variant_of(int(h[16], 16))

    if report.version == 0:
        report.notes.append("version_zero")
    elif report.version > 8:
        report.notes.append("version_unknown")
        report.note_args["version"] = str(report.version)
    if report.variant != "rfc9562":
        report.notes.append("variant_reserved")
        report.note_args["variant"] = report.variant

    if report.version in (1, 6):
        if report.version == 1:
            ticks = (int(h[13:16], 16) << 48) | (int(h[8:12], 16) << 32) | int(h[0:8], 16)
        else:  # v6 stores the same timestamp most-significant bits first
            ticks = (int(h[0:8], 16) << 28) | (int(h[8:12], 16) << 12) | int(h[13:16], 16)
        report.timestamp = _ticks_to_datetime(ticks)
        report.clock_seq = int(h[16:20], 16) & 0x3FFF
        report.node = h[20:32]
        # Multicast bit (LSB of first node octet) set = random node, not a MAC.
        report.node_is_mac = not (int(h[20:22], 16) & 0x01)
        report.notes.append("node_mac" if report.node_is_mac else "node_random")
        _timestamp_sanity(report)
    elif report.version == 7:
        ms = int(h[0:12], 16)
        report.timestamp = datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
        _timestamp_sanity(report)
    elif report.version in (3, 5):
        report.notes.append("name_based")
    elif report.version == 4:
        report.notes.append("random")
    elif report.version == 8:
        report.notes.append("custom")
    return report


def _timestamp_sanity(report: UuidReport) -> None:
    """Flag timestamps that suggest swapped fields or a wrong version label."""
    assert report.timestamp is not None
    now = datetime.now(timezone.utc)
    if report.timestamp > now + timedelta(days=1):
        report.notes.append("timestamp_future")
    elif report.version == 1 and report.timestamp.year < 1990:
        # A v1 stamped before UUIDs existed is often a v6 read as v1 (the time
        # fields are in the opposite order), or the other way round.
        report.notes.append("timestamp_old_v1")


def generate(version: int = 4) -> str:
    """Generate a fresh UUID of the given version (1, 4, 6 or 7)."""
    if version == 4:
        return str(uuid.uuid4())
    if version == 1:
        return str(uuid.uuid1())
    if version == 6:
        # Reorder a v1 timestamp most-significant bits first (RFC 9562 §5.6).
        u = uuid.uuid1()
        h = u.hex
        ticks = u.time
        reordered = (
            f"{ticks >> 28:08x}{(ticks >> 12) & 0xFFFF:04x}6{ticks & 0xFFF:03x}{h[16:32]}"
        )
        return _canonical(reordered)
    if version == 7:
        # RFC 9562 §5.7: 48-bit Unix ms, version, 12 random bits, variant,
        # 62 random bits. Built by hand: uuid.uuid7 only exists in Python 3.14+.
        ms = int(time.time() * 1000)
        rand_a = secrets.randbits(12)
        rand_b = secrets.randbits(62)
        value = (ms << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
        return _canonical(f"{value:032x}")
    raise ValueError(f"cannot generate version {version}; choose 1, 4, 6 or 7")


_MESSAGES = {
    "en": {
        "empty": "Empty input - nothing to check.",
        "urn_not_uuid": "Starts with 'urn:' but not 'urn:uuid:' - not a UUID URN.",
        "unbalanced_braces": "Braces do not come in a matching { } pair.",
        "non_hex": "Contains characters that are not hex digits (0-9, a-f): {chars}. "
        "A UUID is only hex digits and hyphens.",
        "wrong_length": "Has {count} hex digits, a UUID needs exactly 32 "
        "({missing} too {direction}). Check for a cut-off copy-paste.",
        "hyphens_misplaced": "32 hex digits, but the hyphens are in the wrong places "
        "(must group 8-4-4-4-12). Strict parsers reject this; use the fixed form below.",
        "surrounding_whitespace": "Had spaces around it (trimmed).",
        "quoted": "Was wrapped in quotes (removed).",
        "urn_prefix": "URN form (urn:uuid: prefix) - valid, the prefix is not part of the UUID.",
        "braces": "Braced form { ... } (common from .NET/Windows) - valid.",
        "uppercase": "Contains uppercase hex letters - valid, hex is case-insensitive, "
        "but lowercase is the canonical form.",
        "no_hyphens": "No hyphens (32 hex digits in a row, .NET 'N' format) - valid, "
        "hyphenated form below.",
        "nil": "This is the Nil UUID: all zeros. It means 'no UUID / empty value', "
        "not a real identifier.",
        "max": "This is the Max UUID: all ones (RFC 9562). Used as an upper-bound "
        "sentinel in sorting/range queries, not a real identifier.",
        "version_zero": "Version digit is 0, which no standard defines (only the Nil "
        "UUID uses it). Probably hand-made or corrupted.",
        "version_unknown": "Version digit is {version:x}, beyond the versions RFC 9562 "
        "defines (1-8). Structurally fine, but no standard meaning - check the source.",
        "variant_reserved": "Variant bits say '{variant}', not the standard RFC 9562 "
        "variant (8, 9, a or b). Reserved/legacy - many parsers still accept it.",
        "node_mac": "Node field looks like a real MAC address: this UUID reveals which "
        "machine created it. Prefer v4/v7 for anything public.",
        "node_random": "Node field is randomly generated (multicast bit set), "
        "not a real MAC address.",
        "timestamp_future": "Timestamp is in the future - check the clock of the machine "
        "that made it, or whether v1/v6 time fields were swapped.",
        "timestamp_old_v1": "Timestamp predates practical UUID use. If this was meant "
        "to be a v6 (or the other way round), the time fields are in opposite order "
        "and the date will read wrong.",
        "name_based": "Name-based: a hash of a namespace UUID + a name. The same input "
        "always gives this UUID, and it cannot be reversed back to the name.",
        "random": "Random bits - nothing embedded to extract (no timestamp, no machine).",
        "custom": "Custom layout: only the maker knows what the bits mean.",
    },
    "id": {
        "empty": "Input kosong - tidak ada yang bisa dicek.",
        "urn_not_uuid": "Diawali 'urn:' tapi bukan 'urn:uuid:' - bukan URN UUID.",
        "unbalanced_braces": "Kurung kurawal { } tidak berpasangan.",
        "non_hex": "Mengandung karakter yang bukan digit hex (0-9, a-f): {chars}. "
        "UUID hanya berisi digit hex dan tanda hubung.",
        "wrong_length": "Punya {count} digit hex, UUID harus tepat 32 "
        "({missing} terlalu {direction_id}). Cek hasil copy-paste yang terpotong.",
        "hyphens_misplaced": "32 digit hex, tapi tanda hubungnya di posisi yang salah "
        "(harus berkelompok 8-4-4-4-12). Parser ketat menolak ini; pakai bentuk "
        "yang sudah diperbaiki di bawah.",
        "surrounding_whitespace": "Ada spasi di sekelilingnya (sudah dipangkas).",
        "quoted": "Dibungkus tanda kutip (sudah dilepas).",
        "urn_prefix": "Bentuk URN (awalan urn:uuid:) - valid, awalannya bukan bagian UUID.",
        "braces": "Bentuk kurung kurawal { ... } (umum dari .NET/Windows) - valid.",
        "uppercase": "Mengandung huruf hex kapital - valid, hex tidak peka huruf besar/kecil, "
        "tapi bentuk baku (canonical) adalah huruf kecil.",
        "no_hyphens": "Tanpa tanda hubung (32 digit hex berurutan, format 'N' .NET) - valid, "
        "bentuk bertanda hubung ada di bawah.",
        "nil": "Ini Nil UUID: semua nol. Artinya 'tidak ada UUID / nilai kosong', "
        "bukan identitas asli.",
        "max": "Ini Max UUID: semua satu (RFC 9562). Dipakai sebagai batas atas "
        "dalam pengurutan/query rentang, bukan identitas asli.",
        "version_zero": "Digit versi 0, tidak didefinisikan standar mana pun (hanya Nil "
        "UUID yang memakainya). Kemungkinan dibuat manual atau rusak.",
        "version_unknown": "Digit versi {version:x}, di luar versi yang didefinisikan "
        "RFC 9562 (1-8). Secara struktur oke, tapi tidak ada makna standarnya - cek sumbernya.",
        "variant_reserved": "Bit variant menunjukkan '{variant}', bukan variant standar "
        "RFC 9562 (8, 9, a, atau b). Cadangan/warisan lama - banyak parser tetap menerimanya.",
        "node_mac": "Field node terlihat seperti alamat MAC asli: UUID ini membocorkan "
        "mesin mana yang membuatnya. Untuk yang publik, lebih aman v4/v7.",
        "node_random": "Field node dibuat acak (bit multicast menyala), "
        "bukan alamat MAC asli.",
        "timestamp_future": "Timestamp-nya di masa depan - cek jam mesin yang membuatnya, "
        "atau apakah field waktu v1/v6 tertukar.",
        "timestamp_old_v1": "Timestamp-nya sebelum UUID dipakai secara praktis. Kalau ini "
        "seharusnya v6 (atau sebaliknya), urutan field waktunya terbalik dan tanggalnya "
        "akan terbaca salah.",
        "name_based": "Berbasis nama: hash dari namespace UUID + sebuah nama. Input yang "
        "sama selalu menghasilkan UUID ini, dan tidak bisa dibalik ke nama asalnya.",
        "random": "Bit acak - tidak ada yang tertanam untuk diambil (tanpa timestamp, "
        "tanpa info mesin).",
        "custom": "Layout khusus: hanya pembuatnya yang tahu arti bit-bitnya.",
    },
}


def render_message(key: str, args: dict[str, str], lang: str = "en") -> str:
    template = _MESSAGES.get(lang, _MESSAGES["en"]).get(key, key)
    filled: dict[str, object] = dict(args)
    if "direction" in filled:
        filled["direction_id"] = "pendek" if filled["direction"] == "short" else "panjang"
    if "version" in args:
        filled["version"] = int(args["version"])
    try:
        return template.format(**filled)
    except (KeyError, IndexError, ValueError):
        return template


_STRINGS = {
    "en": {
        "valid": "VALID",
        "invalid": "INVALID",
        "version": "Version {version} - {meaning}",
        "variant": "Variant: {variant}",
        "variant_rfc9562": "RFC 9562 (standard)",
        "variant_ncs": "NCS (reserved, legacy)",
        "variant_microsoft": "Microsoft (reserved)",
        "variant_future": "future (reserved)",
        "canonical": "Canonical: {value}",
        "fixed": "Fixed form: {value}",
        "forms": "Upper: {upper} | Braced: {braced} | URN: {urn}",
        "timestamp": "Created: {utc} UTC | {wib} WIB | {wita} WITA | {wit} WIT",
        "clock_node": "Clock sequence: {clock} | Node: {node}",
        "problem": "Problem: {text}",
        "note": "Note: {text}",
        "summary": "Summary: {valid} valid, {invalid} invalid, {total} checked.",
    },
    "id": {
        "valid": "VALID",
        "invalid": "TIDAK VALID",
        "version": "Versi {version} - {meaning}",
        "variant": "Variant: {variant}",
        "variant_rfc9562": "RFC 9562 (standar)",
        "variant_ncs": "NCS (cadangan, warisan lama)",
        "variant_microsoft": "Microsoft (cadangan)",
        "variant_future": "masa depan (cadangan)",
        "canonical": "Bentuk baku: {value}",
        "fixed": "Bentuk perbaikan: {value}",
        "forms": "Kapital: {upper} | Kurung: {braced} | URN: {urn}",
        "timestamp": "Dibuat: {utc} UTC | {wib} WIB | {wita} WITA | {wit} WIT",
        "clock_node": "Clock sequence: {clock} | Node: {node}",
        "problem": "Masalah: {text}",
        "note": "Catatan: {text}",
        "summary": "Ringkasan: {valid} valid, {invalid} tidak valid, {total} dicek.",
    },
}


def _format_timestamp(report: UuidReport, s: dict[str, str]) -> str:
    assert report.timestamp is not None
    parts = {
        name.lower(): report.timestamp.astimezone(zone).strftime("%Y-%m-%d %H:%M:%S")
        for name, zone in _ZONES
    }
    return s["timestamp"].format(**parts)


def render(report: UuidReport, lang: str = "en") -> str:
    """Render one report as plain-language text."""
    s = _STRINGS.get(lang, _STRINGS["en"])
    lines = [f"{report.raw}"]
    lines.append(f"  {s['valid'] if report.valid else s['invalid']}")
    for problem in report.problems:
        lines.append("  " + s["problem"].format(text=render_message(problem, report.problem_args, lang)))
    if report.canonical:
        key = "canonical" if report.valid else "fixed"
        lines.append("  " + s[key].format(value=report.canonical))
    if report.valid and report.kind == "standard":
        if report.version is not None:
            meanings = _VERSION_MEANING_ID if lang == "id" else _VERSION_MEANING
            meaning = meanings.get(report.version, "?")
            lines.append("  " + s["version"].format(version=report.version, meaning=meaning))
        if report.variant is not None:
            variant_text = s.get(f"variant_{report.variant}", report.variant)
            lines.append("  " + s["variant"].format(variant=variant_text))
        lines.append(
            "  "
            + s["forms"].format(upper=report.upper, braced=report.braced, urn=report.urn)
        )
    if report.timestamp is not None:
        lines.append("  " + _format_timestamp(report, s))
    if report.clock_seq is not None and report.node is not None:
        lines.append("  " + s["clock_node"].format(clock=report.clock_seq, node=report.node))
    for note in report.notes:
        lines.append("  " + s["note"].format(text=render_message(note, report.note_args, lang)))
    return "\n".join(lines)


def render_batch(reports: list[UuidReport], lang: str = "en") -> str:
    """Render several reports, with a summary line when there is more than one."""
    s = _STRINGS.get(lang, _STRINGS["en"])
    blocks = [render(r, lang=lang) for r in reports]
    if len(reports) > 1:
        valid = sum(1 for r in reports if r.valid)
        blocks.append(
            s["summary"].format(valid=valid, invalid=len(reports) - valid, total=len(reports))
        )
    return "\n\n".join(blocks)
