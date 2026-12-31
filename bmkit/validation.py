"""입력 원문을 오류 메시지나 공개 계획에 넣지 않는다."""

import json
import os
from pathlib import Path
import re
import stat

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 65536
SECRET = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
    r"(?:gh[pousr]_|github_pat_|sk-|tskey-|xox[baprs]-)[A-Za-z0-9_-]{10,}|"
    r"AKIA[A-Z0-9]{16}|(?:ssh-ed25519|ssh-rsa)\s+[A-Za-z0-9+/]{16,}|"
    r"(?i:bearer\s+\S{8,}|https?://[^/\s]+:[^/\s]+@)"
)
SENSITIVE = re.compile(
    r"(?i)password|passwd|secret|token|api[-_]?key|auth[-_]?key|private[-_]?key|cookie"
)


class Invalid(ValueError):
    """공개 가능한 고정 오류 코드."""


def require(ok, code):
    if not ok:
        raise Invalid(code)


def evidence(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
            and 0 < info.st_size <= limit and path.resolve() == path, "PROVENANCE")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as file:
        current = os.fstat(file.fileno())
        require(os.path.samestat(info, current) and current.st_nlink == 1, "PROVENANCE")
        data = file.read(limit + 1)
        require(len(data) == info.st_size, "PROVENANCE")
        return data


def _unique(pairs):
    data = {}
    for key, value in pairs:
        require(key not in data, "DUPLICATE_KEY")
        data[key] = value
    return data


def _reject_number(_):
    raise Invalid("JSON")


def _inspect(value):
    if isinstance(value, dict):
        for key, item in value.items():
            require(not SENSITIVE.search(key), "SECRET")
            _inspect(key)
            _inspect(item)
    elif isinstance(value, list):
        for item in value:
            _inspect(item)
    elif isinstance(value, str):
        require(not SECRET.search(value), "SECRET")


def load(path, *, outside=False):
    path = Path(path).absolute()
    require(not path.is_symlink(), "UNSAFE_FILE")
    resolved = path.resolve(strict=True)
    if outside:
        # APFS에서는 대소문자만 다른 경로가 같은 디렉터리를 가리킬 수 있다.
        require(not any(parent.samefile(ROOT) for parent in resolved.parents), "OUTSIDE_ONLY")
    else:
        require(path == resolved and resolved.is_relative_to(ROOT), "UNSAFE_FILE")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    before = resolved.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "UNSAFE_FILE")
    with os.fdopen(os.open(resolved, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(os.path.samestat(before, info) and info.st_nlink == 1, "UNSAFE_FILE")
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "TOO_LARGE")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_float=_reject_number, parse_constant=_reject_number)
    except Invalid:
        raise
    except (ValueError, RecursionError) as exc:
        raise Invalid("JSON") from exc
    _inspect(data)
    return data


def valid(x, s):
    """이 저장소에서 사용하는 JSON Schema 부분집합. 새 키워드는 명시적으로 추가한다."""
    require(set(s) <= {"$schema", "type", "const", "enum", "anyOf", "properties",
                       "required", "additionalProperties", "uniqueItems", "items",
                       "minItems", "maxItems", "minimum", "maximum", "pattern"}, "SCHEMA_KEYWORD")
    if "anyOf" in s:
        return any(valid(x, alt) for alt in s["anyOf"])
    kind = {"object": dict, "array": list, "integer": int, "boolean": bool,
            "string": str, "null": type(None)}[s["type"]]
    if type(x) is not kind or ("const" in s and x != s["const"]):
        return False
    if "enum" in s and x not in s["enum"]:
        return False
    if kind is dict:
        require(s["additionalProperties"] is False, "SCHEMA")
        return (set(s["required"]) <= x.keys() <= s["properties"].keys()
                and all(valid(v, s["properties"][k]) for k, v in x.items()))
    if kind is list:
        return (s.get("minItems", 0) <= len(x) <= s["maxItems"]
                and all(valid(v, s["items"]) for v in x)
                and (not s.get("uniqueItems") or all(x.count(v) == 1 for v in x)))
    if kind is int:
        return s.get("minimum", x) <= x <= s.get("maximum", x)
    if kind is str and "pattern" in s:
        return re.fullmatch(s["pattern"], x) is not None
    return True


def read(kind, path, *, outside=False):
    data = load(path, outside=outside)
    require(valid(data, load(ROOT / "schema" / f"{kind}.json")), "SCHEMA")
    return data
