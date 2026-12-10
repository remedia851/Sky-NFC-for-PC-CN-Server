"""links - Local badge link library (no NFC reader / no phone needed)

The game only ever receives the NDEF URL string; the reader is just one way to
obtain it. This module loads badge URLs that were captured in advance from a
plain text file, so the injector can feed them straight to the hook.

File format (UTF-8, auto-detected per entry):

    # 井号开头是注释，空行忽略
    巫师帽
    https://sky.thatg.co/?s=...&c=...

    绊爱 | https://sky.thatg.co/?s=...&c=...
    大伞<TAB>https://sky.thatg.co/?s=...&c=...

Three shapes are accepted: name line followed by URL line, "name | url" on one
line, and "name<TAB>url" on one line. The first URL that follows a name line
belongs to that name; a URL with no preceding name gets an auto number.
"""
import os
import re

DEFAULT_FILE = "badges.txt"
URL_PREFIXES = ("http://", "https://")
# Expected host of a Sky badge link; a different host is only a warning.
SKY_HOST = "sky.thatg.co"

# Characters that may separate a name from its URL on a single line. Only '|'
# and tab are used: ',' and '=' occur inside real URLs, so they must not split.
_PAIR_SPLIT = re.compile(r"\s*[\t|｜]\s*")
_TRAILING_JUNK = " \t\r\n，。；;、'\"“”‘’<>《》"
# Separators a hand-written name may trail before its URL ("大伞 - http://...").
_NAME_TRIM = _TRAILING_JUNK + "-—–~:："


def _clean(line):
    return line.replace("\ufeff", "").strip()


def is_url(text):
    return text.lower().startswith(URL_PREFIXES)


def normalise_url(url):
    """Trim stray punctuation a copy/paste may have carried along."""
    return url.strip().strip(_TRAILING_JUNK)


def _split_pair(line):
    """Return (name, url) for a single-line 'name | url' entry, else ('', None)."""
    parts = _PAIR_SPLIT.split(line, 1)
    if len(parts) == 2 and is_url(parts[1]):
        return parts[0].strip(_NAME_TRIM), normalise_url(parts[1])
    # Fallback: cut at the first http(s):// and trim separators off the name.
    low = line.lower()
    for prefix in URL_PREFIXES:
        idx = low.find(prefix)
        if idx > 0:
            name = line[:idx].strip(_NAME_TRIM)
            return name, normalise_url(line[idx:])
    return "", None


def parse_text(text):
    """Parse the badge list; returns [(name, url)] preserving file order."""
    entries = []
    pending = None
    for raw in text.splitlines():
        line = _clean(raw)
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if is_url(line):
            name = pending if pending else "徽章 %d" % (len(entries) + 1)
            entries.append((name, normalise_url(line)))
            pending = None
            continue
        name, url = _split_pair(line)
        if url:
            entries.append((name or "徽章 %d" % (len(entries) + 1), url))
            pending = None
        else:
            pending = line.strip(_NAME_TRIM)
    return entries


class LinkBook(object):
    """An ordered, de-duplicated badge list loaded from one file."""

    def __init__(self, entries, path=None):
        self.path = path
        self._entries = []
        seen = set()
        for name, url in entries:
            if url in seen:          # same link listed twice: keep the first name
                continue
            seen.add(url)
            self._entries.append((name, url))

    def __len__(self):
        return len(self._entries)

    def __iter__(self):
        return iter(self._entries)

    def __getitem__(self, index):
        return self._entries[index]

    def names(self):
        return [name for name, _url in self._entries]

    def find(self, query):
        """Resolve a user query to one entry.

        Accepts a 1-based index ("3"), an exact name, or a unique substring.
        Returns (index, name, url) with a 0-based index, or None.
        """
        q = (query or "").strip()
        if not q:
            return None
        if q.isdigit():
            i = int(q) - 1
            if 0 <= i < len(self._entries):
                name, url = self._entries[i]
                return i, name, url
            return None
        for i, (name, url) in enumerate(self._entries):
            if name == q:
                return i, name, url
        low = q.lower()
        hits = [(i, n, u) for i, (n, u) in enumerate(self._entries) if low in n.lower()]
        if len(hits) == 1:
            return hits[0]
        if hits:
            # Ambiguous substring: prefer the shortest name (closest match).
            hits.sort(key=lambda h: len(h[1]))
            if len(hits) > 1 and len(hits[0][1]) < len(hits[1][1]):
                return hits[0]
        return None

    def search(self, query):
        """All substring matches, for an ambiguity hint."""
        low = (query or "").lower()
        return [(i, n, u) for i, (n, u) in enumerate(self._entries) if low in n.lower()]


def candidate_paths(explicit=None):
    """Where to look for the badge list, in priority order."""
    if explicit:
        return [explicit]
    paths = []
    try:
        from runtime import app_dir
        paths.append(os.path.join(app_dir(), DEFAULT_FILE))
    except Exception:
        pass
    paths.append(os.path.join(os.getcwd(), DEFAULT_FILE))
    out = []
    for p in paths:
        if p not in out:
            out.append(p)
    return out


def load(path=None):
    """Load the badge list; returns (LinkBook, actual_path). Empty book if missing.

    `path` may be a bare file name (searched next to the tool) or a full path.
    """
    for candidate in candidate_paths(path):
        if not os.path.isfile(candidate):
            continue
        try:
            with open(candidate, encoding="utf-8-sig") as f:
                text = f.read()
        except OSError:
            continue
        return LinkBook(parse_text(text), candidate), candidate
    return LinkBook([], None), (path or candidate_paths()[0])


def describe(entry):
    """Short one-line tag id for the badge list UI (u=... from the URL)."""
    _name, url = entry
    m = re.search(r"[?&]u=([0-9a-fA-F]+)", url)
    if m:
        return "UID " + m.group(1).upper()
    m = re.search(r"[?&]c=([0-9a-fA-F]+)", url)
    if m:
        return "标签 " + m.group(1).upper()
    return url[:24] + "..."


def check_url(url):
    """Return (ok, message) for a stored link before injecting it."""
    if not url:
        return False, "链接为空"
    if not is_url(url):
        return False, "不是 http/https 链接"
    if any(ch.isspace() for ch in url):
        return False, "链接中包含空格或换行"
    if SKY_HOST not in url:
        return True, "主机不是 %s，确认这是光遇徽章链接" % SKY_HOST
    if "?s=" not in url:
        return False, "缺少 s= 参数，可能不是完整的徽章链接"
    return True, ""
