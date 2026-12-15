"""作業台帳: 1作業 = 1行の JSONL、ハッシュチェーン付き。

RadarJudge (local-llm/radar-judge/judge_log.py) の方式を汎用化したもの。
入力の生文は残さず、sha256 ハッシュだけを残す。
全段階 (light / team / enterprise) で同じ形式を使う。
"""
from __future__ import annotations

try:
    import fcntl
except ImportError:  # Windows には無い。ロックは msvcrt で代用する
    fcntl = None
try:
    import msvcrt
except ImportError:  # Unix には無い
    msvcrt = None
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import threading
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone

JST = timezone(timedelta(hours=9))
SCHEMA_VERSION = 1
# 端末時計が数分進んだ状態で書かれた行は、時計が補正された直後に
# 未来扱いになる。許容範囲内は壊れた台帳とせず、weekly・report・
# 通知下書きも同じ範囲で数える (各モジュールはこの定数を参照)。
# 範囲を超えた未来の行は従来どおり止める (fail-closed)。
CLOCK_SKEW_TOLERANCE_SECONDS = 300

_WINDOWS = os.name == "nt"


class HeadChangedError(ValueError):
    """expected_prev_hash と現在の末尾が違うため書かなかった。

    確認した台帳の姿を前提に追記する呼び出し側が、競合で
    別の行が継がれた場合だけを他の不正と分けて再確認できる
    ようにする。行は書かれていない。
    """


def locking_available() -> bool:
    """プロセス間ロックを使える環境か (flock か msvcrt)。"""
    return fcntl is not None or msvcrt is not None


def posix_permissions_meaningful() -> bool:
    """st_mode の権限ビットで露出を判定できる環境か。

    Windows の st_mode は実ACLではなく 0666/0444 程度の
    合成値のため、0600判定に使うと通常ファイルが常に
    「権限が広すぎる」になる。Windows では権限ビットを
    判定材料にせず不明として扱う (ACL確認は未実施で、
    その分だけ保証は弱い)。
    """
    return not _WINDOWS

def system_load_average():
    """1/5/15分の負荷平均。Windows には os.getloadavg が無い。

    既定引数に os.getloadavg を直接書くと、関数定義の時点で
    AttributeError になりモジュール自体が読み込めない。
    ここを経由すれば読み込みは通り、呼び出し時に例外となる
    ため、呼び出し側は従来どおり「負荷は不明」として扱える
    (0 として扱わない)。
    """
    getloadavg = getattr(os, "getloadavg", None)
    if getloadavg is None:
        raise AttributeError("os.getloadavg はこの環境に無い")
    return getloadavg()



def lock_exclusive(fd: int) -> None:
    """プロセス間排他ロック。Unix は flock、Windows は msvcrt。

    どちらも無い環境では、ロックなしで書かずに止める
    (fail-closed)。Windows の msvcrt は範囲ロックのため、
    先頭1バイトを対象にそろえる。
    """
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX)
    elif msvcrt is not None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
    else:
        raise OSError("プロセス間ロックを使えない環境")


def lock_shared(fd: int) -> None:
    """プロセス間共有ロック。Windows には共有形が無いため排他で代用する。"""
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_SH)
    elif msvcrt is not None:
        lock_exclusive(fd)
    else:
        raise OSError("プロセス間ロックを使えない環境")


def unlock(fd: int) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN)
    elif msvcrt is not None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        raise OSError("プロセス間ロックを使えない環境")


def fsync_directory(directory: str) -> None:
    """ディレクトリのエントリ自体を固定する。

    Windows はディレクトリを fd で開けないため何もしない。
    その分、新規ファイルの登録がクラッシュで消える保証は
    Unix より弱い (ファイル本体の fsync は別途行う)。
    """
    if _WINDOWS:
        return
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def restrict_file_mode(fd: int, mode: int) -> None:
    """ファイル権限を mode へ締める。Windows の mode ビットは
    ACL を表さないため何もしない (締めたことにはしない)。"""
    if _WINDOWS or not hasattr(os, "fchmod"):
        return
    os.fchmod(fd, mode)


def _pread(fd: int, count: int, offset: int) -> bytes:
    """offset から読む。os.pread の無い Windows では seek して読む
    (呼び出し側はロックの中で読むため、位置の移動は競合しない)。"""
    if hasattr(os, "pread"):
        return os.pread(fd, count, offset)
    os.lseek(fd, offset, os.SEEK_SET)
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


DEFAULT_LEDGER = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "ledger.jsonl")
DEFAULT_CHECKPOINTS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "ledger-checkpoints.jsonl")
DEFAULT_VERIFIED_CHECKPOINT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "ledger-verified-checkpoint.json")
DEFAULT_CHECKPOINT_KEY = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "checkpoint.key")


def input_hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def hash_matches(record) -> bool:
    """行の hash が中身と合うか。書いた後の改変を検知する。

    署名ではないので、hash を計算し直した偽造までは防げない。
    台帳全体の真正性は verify() のチェーン検証と checkpoint の
    外部固定で見る。ここでは、台帳を通さず組み立てた行や、
    書いた後に値だけ差し替えた行を弾く材料にする。
    """
    if not isinstance(record, dict):
        return False
    try:
        return record.get("hash") == _record_hash(record)
    except (TypeError, ValueError):
        return False


# append が書く1行は欄の上限から数KB程度に収まる。追記前の
# 確認で際限なく読み込まないよう、影比較の事前確認と同じ
# 1MiB を上限にする (超える既存行は append の書いた行ではない)
_MAX_LINE_BYTES = 1024 * 1024


def _parse_chain_line(line: bytes) -> dict:
    """追記前確認用の1行を厳密に読み、hash が中身と合う行だけ返す。"""
    if not line.strip() or len(line) > _MAX_LINE_BYTES:
        raise ValueError("台帳が壊れている")

    def no_duplicates(pairs):
        record = {}
        for key, value in pairs:
            if key in record:
                raise ValueError("台帳が壊れている")
            record[key] = value
        return record

    def no_constants(_name):
        raise ValueError("台帳が壊れている")

    try:
        record = json.loads(
            line.decode("utf-8"),
            object_pairs_hook=no_duplicates,
            parse_constant=no_constants)
    except (UnicodeDecodeError, RecursionError):
        raise ValueError("台帳が壊れている") from None
    except ValueError:
        raise ValueError("台帳が壊れている") from None
    digest = record.get("hash") if isinstance(record, dict) else None
    if not isinstance(digest, str) or len(digest) != 64 \
            or any(c not in "0123456789abcdef" for c in digest) \
            or not hash_matches(record):
        raise ValueError("台帳が壊れている")
    _check_chain_shape(record)
    # キー順・空白・文字エスケープ・数値表記が append の書き方
    # (detail は hash の直前、ensure_ascii=False の既定区切り) と
    # 違う行は、hash は sort_keys で計算するため中身と合って
    # いても append が書いた行そのものとは言えない。整形し直した
    # 台帳へ intent を継がないよう、読み直した行を append と
    # 同じ形で書き直して元の行と一致するかまで確かめる
    # (キー順は読み直しで保たれるため、順序は別に比べる)
    if list(record) != _chain_field_order("detail" in record) \
            or json.dumps(record, ensure_ascii=False).encode(
                "utf-8") != line:
        raise ValueError("台帳が壊れている")
    return record


def _chain_ts(record: dict) -> datetime:
    """既存行の ts が append の書く形 (JST・秒精度) か確かめる。"""
    ts = record.get("ts")
    if not isinstance(ts, str):
        raise ValueError("台帳が壊れている")
    try:
        parsed = datetime.fromisoformat(ts)
    except ValueError:
        raise ValueError("台帳が壊れている") from None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(hours=9) \
            or parsed.isoformat(timespec="seconds") != ts:
        raise ValueError("台帳が壊れている")
    return parsed


class _BrokenChain(ValueError):
    """壊れた行の位置 (0始まり) を持つ。文面に中身は出さない。"""

    def __init__(self, index: int):
        super().__init__("台帳が壊れている")
        self.index = index


def _scan_chain_from(fd: int, now: datetime, records: list = None, *,
                     start_offset: int = 0, start_rows: int = 0,
                     start_prev_hash: str = "genesis:empty",
                     start_prev_ts: datetime = None) -> tuple:
    """start_offset 以降を確かめ、(行数, head, 終端位置, 末尾ts) を返す。

    既定 (start_offset=0) は台帳全体の厳密走査で、空の台帳は
    genesis:empty。末尾2行だけを見ると、それより前の行の
    改変・空行・整形し直し・時刻の巻き戻りがあってもチェーン
    検証を通らない台帳へ intent を継いで handler が実行されて
    しまうため、通常は先頭から全行を確かめる。各行は改行で
    終わり、JSON・hash・欄の集合/型/上限・キー順/整形が
    append の書く形で、prev_hash が前行の hash (先頭行なら
    genesis:empty) を指し、ts が書式どおりで未来でなく前行
    より古くないこと (同じ秒は通す)。未来は時計ずれ許容
    (CLOCK_SKEW_TOLERANCE_SECONDS) の範囲内だけ通す。壊れた行を見つけたら
    そこで読み取りを止め、書かずに止める (fail-closed)。
    中身・記録先は例外文に出さない。ロックを取った同じ fd
    から読む (別に開き直すと確認と追記の間に記録先が
    差し替わりうるため)。1行上限を超える行は append の
    書いた行ではないため、読み取り自体を上限で区切って
    丸ごとメモリへ読み込まない。

    start_offset > 0 は検証済みチェックポイント経由専用で、
    呼び出し側が境界行 (チェックポイント位置で終わる行) の
    hash が固定済み head と一致することまで確かめた前提で
    使う。接頭辞自体の真正性は、その境界行の prev_hash が
    指す前行 hash への原像計算が要る形で束縛される。
    """
    size = os.fstat(fd).st_size
    if start_offset > size:
        raise _BrokenChain(start_rows)
    if size == start_offset:
        return start_rows, start_prev_hash, size, start_prev_ts
    prev_hash = start_prev_hash
    prev_ts = start_prev_ts
    rows = start_rows
    offset = start_offset
    buffer = b""
    while offset < size:
        chunk = _pread(fd, min(65536, size - offset), offset)
        if not chunk:
            raise _BrokenChain(rows)
        offset += len(chunk)
        buffer += chunk
        while True:
            idx = buffer.find(b"\n")
            if idx < 0:
                break
            line, buffer = buffer[:idx], buffer[idx + 1:]
            try:
                record = _parse_chain_line(line)
                record_ts = _chain_ts(record)
            except ValueError:
                raise _BrokenChain(rows) from None
            if record_ts > now + timedelta(
                    seconds=CLOCK_SKEW_TOLERANCE_SECONDS) \
                    or (prev_ts is not None and record_ts < prev_ts) \
                    or record.get("prev_hash") != prev_hash:
                raise _BrokenChain(rows)
            prev_hash = record["hash"]
            prev_ts = record_ts
            rows += 1
            if records is not None:
                records.append(record)
        if len(buffer) > _MAX_LINE_BYTES:
            raise _BrokenChain(rows)
    if buffer:
        # 改行で終わらない末尾へ追記すると前の行とくっつく
        raise _BrokenChain(rows)
    return rows, prev_hash, size, prev_ts


def _scan_chain(fd: int, now: datetime, records: list = None) -> tuple:
    """台帳全体を確かめ、(行数, head_hash) を返す。"""
    rows, head, _end, _ts = _scan_chain_from(fd, now, records)
    return rows, head


def _chain_prev_hash(fd: int, now: datetime) -> tuple:
    """(head, 末尾ts) を返す。末尾tsは追記時刻の巻き戻り防止用。"""
    _rows, head, _end, last_ts = _scan_chain_from(fd, now)
    return head, last_ts


# append 自体が書く行の欄の上限。gate 経由の行は gate 側でも
# 同じ上限で区切るが、engine / shadow のような直接の呼び出しで
# 上限のない欄を書くと、1行上限を超えた行が末尾に残って以後の
# 追記が追記前確認で止まり続け、台帳全体が使えなくなる。書く前に
# append 自身で確かめ、自分の追記前確認で読めない行は書かない
_MAX_FIELD_CHARS = 4096
_MAX_ATTRIBUTION_CHARS = 256
_MAX_INPUT_BYTES = 1024 * 1024
_MAX_LEDGER_PATH_BYTES = 4095
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _plain_str(value) -> str:
    """str サブクラスの差し替えを通さず本体の素の文字列を写す。"""
    return str.encode(value, "utf-16-le", "surrogatepass").decode(
        "utf-16-le", "surrogatepass")


def _recordable_field(name, value, max_chars) -> str:
    """台帳へそのまま書ける素の文字列だけ返し、他は止める。

    上限超えは素の写しを取る前に本体の長さで測る。例外文には
    欄名と型名だけ出し、値 (入力の写し等) は写さない。
    """
    if not isinstance(value, str) or str.__len__(value) > max_chars:
        raise ValueError(
            f"台帳の欄が不正: {name} ({type(value).__name__})")
    plain = _plain_str(value)
    if _SURROGATE_RE.search(plain):
        raise ValueError(f"台帳の欄が不正: {name} (str)")
    return plain


def _recordable_path(path) -> str:
    """記録先を一度だけ読んだ素の文字列にし、形を確かめる。

    相対パスのままでは、親の確認は入口の cwd で絶対化した
    場所を見るのに開く・実体確認はその時点の cwd で解決する
    ため、追記中の chdir (別スレッド等) で確認した親とは別の
    場所へ書いたり、書けた行を差し替えと誤認して切り戻したり
    する。gate を通らない直接の呼び出しでも入口の cwd で
    絶対パスへ固定する (.. 等の成分は畳まず、入口時点の
    解決先をそのまま保つ)。
    """
    try:
        raw = os.fspath(path)
    except Exception:
        raise ValueError(
            f"台帳の記録先が不正 ({type(path).__name__})") from None
    if not isinstance(raw, str) or not raw \
            or str.__len__(raw) > _MAX_LEDGER_PATH_BYTES \
            or "\x00" in _plain_str(raw):
        raise ValueError(
            f"台帳の記録先が不正 ({type(path).__name__})")
    plain = _plain_str(raw)
    if not os.path.isabs(plain):
        try:
            plain = os.path.join(os.getcwd(), plain)
        except OSError:
            raise ValueError(
                f"台帳の記録先が不正 ({type(path).__name__})") from None
    # 非 UTF-8 バイト由来の surrogateescape は戻せるため通すが、
    # 符号化後の長さが PATH_MAX を超える記録先は必ず失敗する
    if len(plain.encode("utf-8", "surrogateescape")) \
            > _MAX_LEDGER_PATH_BYTES:
        raise ValueError(
            f"台帳の記録先が不正 ({type(path).__name__})")
    return plain


def _recordable_duration(duration_ms):
    """duration_ms は None か有限の非負の素の数値だけ通す。"""
    if duration_ms is None:
        return None
    if isinstance(duration_ms, bool):
        raise ValueError("台帳の欄が不正: duration_ms (bool)")
    if isinstance(duration_ms, int):
        if duration_ms < 0 or int.bit_length(duration_ms) > 63:
            raise ValueError("台帳の欄が不正: duration_ms (int)")
        return int(duration_ms)
    if isinstance(duration_ms, float):
        plain = float(duration_ms)
        if not math.isfinite(plain) or plain < 0:
            raise ValueError("台帳の欄が不正: duration_ms (float)")
        return plain
    raise ValueError(
        f"台帳の欄が不正: duration_ms ({type(duration_ms).__name__})")


def _check_detail(detail) -> dict:
    """detail は短い分類値だけ。入力の生文を台帳へ持ち込ませない。

    キー・値は素の写しで記録する (__eq__ を差し替えた str
    サブクラスのキーで台帳 JSON に重複キーを作らない)。例外文
    には値を写さない。
    """
    if not isinstance(detail, dict) \
            or not 1 <= dict.__len__(detail) <= 8:
        raise ValueError(
            f"detail が不正 ({type(detail).__name__})")
    plain_detail = {}
    for key, value in dict.items(detail):
        plain_key = _recordable_field("detail key", key, 32)
        if not plain_key or plain_key in plain_detail:
            raise ValueError("detail のキーが不正")
        if isinstance(value, bool) or value is None:
            plain_detail[plain_key] = value
        elif isinstance(value, str):
            plain_detail[plain_key] = _recordable_field(
                "detail value", value, 64)
        elif isinstance(value, int):
            if int.bit_length(value) > 63:
                raise ValueError("detail の値が不正 (int)")
            plain_detail[plain_key] = int(value)
        elif isinstance(value, float):
            plain_value = float(value)
            if not math.isfinite(plain_value):
                raise ValueError("detail の値が不正 (float)")
            plain_detail[plain_key] = plain_value
        else:
            raise ValueError(
                f"detail の値が不正 ({type(value).__name__})")
    return plain_detail


# append が書く行の欄 (detail は渡したときだけ hash の直前に入る)
_CHAIN_FIELDS = frozenset({
    "schema", "task_id", "ts", "tier", "source", "actor", "action",
    "target", "input_hash", "decision", "rule_id", "rule_quote",
    "decision_reason", "executor", "ai_called", "result",
    "duration_ms", "policy_version", "effect_digest", "scope",
    "prev_hash", "hash",
})
_CHAIN_ATTRIBUTION_FIELDS = (
    "task_id", "tier", "source", "actor", "decision", "rule_id",
    "executor", "policy_version", "effect_digest")
_CHAIN_TEXT_FIELDS = (
    "action", "target", "rule_quote", "decision_reason", "result",
    "scope")
# append が書く欄の順 (detail は渡したときだけ hash の直前)
_CHAIN_FIELD_ORDER = (
    "schema", "task_id", "ts", "tier", "source", "actor", "action",
    "target", "input_hash", "decision", "rule_id", "rule_quote",
    "decision_reason", "executor", "ai_called", "result",
    "duration_ms", "policy_version", "effect_digest", "scope",
    "prev_hash")


def _chain_field_order(with_detail: bool) -> list:
    order = list(_CHAIN_FIELD_ORDER)
    if with_detail:
        order.append("detail")
    order.append("hash")
    return order


def _check_chain_shape(record: dict) -> None:
    """既存行の欄の集合・型・上限が append の書く形か確かめる。

    hash・チェーン接続・ts が合っていても、schema が現行版で
    ない・文字列欄に数値や入れ子が入る・ai_called が bool で
    ない・duration_ms が負・input_hash が sha256 の形でない・
    detail が短い分類値でない行は append を通っていない
    組み立てであり、その台帳へ intent を継ぐと、集計や影比較の
    事前確認が止める台帳のまま handler が実行されてしまう。
    欄の上限は append が書く前に確かめる上限と同じにし、
    中身は例外文に出さない。
    """
    keys = frozenset(record)
    if keys != _CHAIN_FIELDS and keys != _CHAIN_FIELDS | {"detail"}:
        raise ValueError("台帳が壊れている")
    if type(record["schema"]) is not int \
            or record["schema"] != SCHEMA_VERSION:
        raise ValueError("台帳が壊れている")
    try:
        for name in _CHAIN_ATTRIBUTION_FIELDS:
            _recordable_field(name, record[name],
                              _MAX_ATTRIBUTION_CHARS)
        for name in _CHAIN_TEXT_FIELDS:
            _recordable_field(name, record[name], _MAX_FIELD_CHARS)
        _recordable_duration(record["duration_ms"])
        if "detail" in record:
            _check_detail(record["detail"])
    except ValueError:
        raise ValueError("台帳が壊れている") from None
    if type(record["ai_called"]) is not bool:
        raise ValueError("台帳が壊れている")
    for name in ("input_hash", "prev_hash"):
        value = record[name]
        if name == "prev_hash" and value == "genesis:empty":
            continue
        if not isinstance(value, str) or len(value) != 64 \
                or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("台帳が壊れている")


def _fsync_dirs(dirs) -> None:
    """ディレクトリのエントリ自体を固定する。

    ファイル本体の fsync だけでは、新規作成した台帳ファイルの
    ディレクトリ登録が停電・クラッシュで消え、intent を確認
    して handler が実行されたのに記録が残らないことがある。
    記録先・中身は例外文に出さない。
    """
    seen = set()
    for directory in dirs:
        if directory in seen:
            continue
        seen.add(directory)
        try:
            fsync_directory(directory)
        except OSError:
            raise OSError("台帳の記録先を固定できない") from None


def _path_is_open_file(path: str, fd: int) -> bool:
    """記録先パスが今も開いた fd と同じ通常ファイルを指すか。

    開いた後にパスが別ファイルへ差し替わると、書き込みは
    パスから外れた旧ファイルへ入り、記録先には何も残らない
    まま「書けた」ことになって gate の intent 確認を通る。
    シンボリックリンクの付け替えも、指す先が変われば別物と
    して扱う (同じ実体への付け替えは記録が残るため通す)。
    """
    try:
        at_path = os.stat(path)
    except OSError:
        return False
    opened = os.fstat(fd)
    return stat.S_ISREG(at_path.st_mode) \
        and (at_path.st_dev, at_path.st_ino) \
        == (opened.st_dev, opened.st_ino)


def _ancestor_dirs(directory: str) -> list:
    """directory 自身からルートまでの祖先を全て返す。"""
    dirs = []
    current = directory
    while True:
        dirs.append(current)
        up = os.path.dirname(current)
        if up == current:
            return dirs
        current = up


def _check_dirs_not_other_writable(dirs) -> None:
    """記録先を差し替えられる親・祖先では書かずに止める。

    ファイル自体の権限を落としても、親が他者書き込み可で
    sticky bit が無ければ第三者が台帳ファイルを別ファイルへ
    差し替え・削除でき、intent の記録が記録先から消える。
    親自体が安全でも、その上の祖先が同じ形なら親ディレクトリ
    ごと差し替え・削除できるため、祖先まで全て確かめる
    (シンボリックリンク越しの実パス側の祖先も含める)。
    sticky bit 付き (/tmp 等) は所有者以外が他人のファイルを
    消せないため通す。既存の親の権限は変えず、記録先は
    例外文に出さない。
    """
    if _WINDOWS:
        # Windows の mode ビットは ACL を表さず、通常の
        # ディレクトリでも他者書き込み可に見える。ACL の
        # 確認は未実装で、ここでは判定しない (弱い保証)。
        return
    seen=set()
    for directory in dirs:
        if directory in seen:
            continue
        seen.add(directory)
        try:
            st=os.stat(directory)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode) and st.st_mode & 0o002 \
                and not st.st_mode & stat.S_ISVTX:
            raise OSError("台帳の記録先の親または祖先が他者書き込み可")


def assert_appendable(path: str = DEFAULT_LEDGER, *,
                      verified_checkpoint_path: str = None,
                      checkpoint_key=None) -> None:
    """append が intent 行を書ける状態か、書かずに確かめる。

    承認カードの消費前に呼ぶための確認 (実作用配線90)。台帳が
    壊れている・開けない・固定できない状態で先にカードを消費
    すると、handler 未実行でも承認が焼けて consumed_no_intent
    の人の確認待ちになる。append の追記前確認 (親・祖先の権限、
    通常ファイル、ロック、権限固定、チェーン走査、fsync、
    差し替え確認) を同じ順で通し、失敗は append と同じ型で
    上げる。行は書かない (記録先が無ければ append と同じく
    空ファイルと親だけ作って固定する)。確認後に状態が変わる
    競合までは防げず、その場合の intent 失敗は従来どおり
    consumed_no_intent として人の確認へ回る。
    """
    path = _recordable_path(path)
    if (verified_checkpoint_path is None) != (checkpoint_key is None):
        raise ValueError(
            "検証済みチェックポイントの記録先と鍵は両方渡す")
    if verified_checkpoint_path is not None:
        verified_checkpoint_path = _recordable_path(
            verified_checkpoint_path)
        checkpoint_key = _checkpoint_key_bytes(checkpoint_key)
    parent = os.path.dirname(path)
    missing = []
    ancestor = parent
    while not os.path.lexists(ancestor):
        missing.append(ancestor)
        up = os.path.dirname(ancestor)
        if up == ancestor:
            break
        ancestor = up
    _check_dirs_not_other_writable(
        _ancestor_dirs(parent)
        + _ancestor_dirs(os.path.realpath(parent)))
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    except OSError as exc:
        raise type(exc)(
            f"台帳の記録先の親を作れない ({type(exc).__name__})"
        ) from None
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_NONBLOCK", 0), 0o600)
    except OSError as exc:
        raise type(exc)(
            f"台帳の記録先を開けない ({type(exc).__name__})"
        ) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("台帳の記録先が通常ファイルでない")
        lock_exclusive(fd)
        try:
            mode = stat.S_IMODE(os.fstat(fd).st_mode)
            if not _WINDOWS and mode & 0o022:
                try:
                    restrict_file_mode(fd, mode & ~0o022)
                except OSError:
                    raise OSError(
                        "台帳の記録先の権限を固定できない") from None
            now = datetime.now(JST).replace(microsecond=0)
            if verified_checkpoint_path is not None:
                _prev_hash_with_checkpoint(
                    fd, verified_checkpoint_path, checkpoint_key, now)
            else:
                _chain_prev_hash(fd, now)
            os.fsync(fd)
            _fsync_dirs(
                [os.path.dirname(os.path.realpath(path)), parent]
                + [os.path.dirname(d) for d in missing])
            if not _path_is_open_file(path, fd):
                raise OSError("台帳の記録先が差し替わっている")
            _check_dirs_not_other_writable(
                _ancestor_dirs(parent)
                + _ancestor_dirs(
                    os.path.dirname(os.path.realpath(path))))
        finally:
            unlock(fd)
    finally:
        os.close(fd)


def append(path: str = DEFAULT_LEDGER, *, tier: str, source: str,
           actor: str, action: str, decision, input_text: str = "",
           target: str = "", executor: str = "", ai_called: bool = False,
           result: str = "", duration_ms=None, task_id: str = "",
           policy_version: str = "", effect_digest: str = "",
           scope: str = "", detail: dict = None,
           expected_prev_hash: str = "",
           verified_checkpoint_path: str = None,
           checkpoint_key=None) -> dict:
    """判定と結果を1行追記し、書いたレコードを返す。

    detail は任意の短い分類値 (ラベル等)。渡したときだけ行に
    入るので、既存の行と呼び出し側の形は変わらない。

    expected_prev_hash を渡すと、記録前の検証チェックポイント
    (pre_record_checkpoint) で確認した head と現在の末尾が
    ロックの中で一致するときだけ書く。確認後に別の行が継がれて
    いたら、検証した状態を前提にした記録にはならないため
    書かずに止める (ImmutableLedger 型の記録前チェックポイント)。

    verified_checkpoint_path と checkpoint_key を渡すと、追記前
    確認は MAC 検証を通った検証済みチェックポイント以降の尾部
    だけを厳密走査する (write_verified_checkpoint 参照)。
    チェックポイントが無い・壊れている・MAC が合わない場合は
    従来の全走査へ落ち、検証を省略して通すことはしない。
    MAC が正しいのに台帳と食い違う (末尾削除・固定後の末尾
    改変) 場合は全走査で正当化せず書かずに止める。

    欄の形は記録先や親ディレクトリを作る前に全て確かめる。
    自分の追記前確認で読めない行 (上限超え・文字列でない欄・
    単独サロゲート等) を書くと、その行が末尾に残って以後の
    追記が止まり続けるため、gate を通らない直接の呼び出し
    (engine / shadow) でも同じ上限で止める。
    """
    path = _recordable_path(path)
    if (verified_checkpoint_path is None) != (checkpoint_key is None):
        raise ValueError(
            "検証済みチェックポイントの記録先と鍵は両方渡す")
    if verified_checkpoint_path is not None:
        verified_checkpoint_path = _recordable_path(
            verified_checkpoint_path)
        checkpoint_key = _checkpoint_key_bytes(checkpoint_key)
    tier = _recordable_field("tier", tier, _MAX_ATTRIBUTION_CHARS)
    source = _recordable_field("source", source, _MAX_ATTRIBUTION_CHARS)
    actor = _recordable_field("actor", actor, _MAX_ATTRIBUTION_CHARS)
    action = _recordable_field("action", action, _MAX_FIELD_CHARS)
    target = _recordable_field("target", target, _MAX_FIELD_CHARS)
    executor = _recordable_field(
        "executor", executor, _MAX_ATTRIBUTION_CHARS)
    result = _recordable_field("result", result, _MAX_FIELD_CHARS)
    task_id = _recordable_field(
        "task_id", task_id, _MAX_ATTRIBUTION_CHARS)
    policy_version = _recordable_field(
        "policy_version", policy_version, _MAX_ATTRIBUTION_CHARS)
    effect_digest = _recordable_field(
        "effect_digest", effect_digest, _MAX_ATTRIBUTION_CHARS)
    scope = _recordable_field("scope", scope, _MAX_FIELD_CHARS)
    if ai_called is not True and ai_called is not False:
        raise ValueError(
            f"台帳の欄が不正: ai_called ({type(ai_called).__name__})")
    duration_ms = _recordable_duration(duration_ms)
    # 判定は一度だけ読んだ写しで記録する (読むたびに値が変わる
    # decision で判定と記録を食い違わせない)
    try:
        verdict = decision.verdict
        rule_id = decision.rule_id
        rule_quote = decision.rule_quote
        decision_reason = decision.reason
    except Exception:
        raise ValueError(
            f"台帳の判定が不正 ({type(decision).__name__})") from None
    verdict = _recordable_field(
        "decision", verdict, _MAX_ATTRIBUTION_CHARS)
    rule_id = _recordable_field(
        "rule_id", rule_id, _MAX_ATTRIBUTION_CHARS)
    rule_quote = _recordable_field(
        "rule_quote", rule_quote, _MAX_FIELD_CHARS)
    decision_reason = _recordable_field(
        "decision_reason", decision_reason, _MAX_FIELD_CHARS)
    # 入力はハッシュだけ残るが、上限なしでは巨大な本文の符号化
    # が追記のたびに資源を食う。上限超えは写し・符号化の前に
    # 本体の長さで止め、多バイト文字は符号化後の長さで測る
    if not isinstance(input_text, str) \
            or str.__len__(input_text) > _MAX_INPUT_BYTES:
        raise ValueError(
            f"台帳の欄が不正: input_text ({type(input_text).__name__})")
    try:
        input_bytes = _plain_str(input_text).encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("台帳の欄が不正: input_text (str)") from None
    if len(input_bytes) > _MAX_INPUT_BYTES:
        raise ValueError("台帳の欄が不正: input_text (str)")
    input_digest = hashlib.sha256(input_bytes).hexdigest()
    detail = _check_detail(detail) if detail is not None else None
    if not isinstance(expected_prev_hash, str):
        raise ValueError(
            "台帳の欄が不正: expected_prev_hash "
            f"({type(expected_prev_hash).__name__})")
    if str.__len__(expected_prev_hash):
        expected_prev_hash = _recordable_field(
            "expected_prev_hash", expected_prev_hash, 64)
        if expected_prev_hash != "genesis:empty" and (
                len(expected_prev_hash) != 64 or any(
                    c not in "0123456789abcdef"
                    for c in expected_prev_hash)):
            raise ValueError(
                "台帳の欄が不正: expected_prev_hash (str)")
    # path は入口で絶対化済み。abspath で .. を畳むと、途中に
    # シンボリックリンクがある場合に実際に開く親とは別の場所を
    # 確認・固定してしまうため、固定したパスの親をそのまま使う
    parent = os.path.dirname(path)
    # makedirs で新規作成する祖先は、後でその親まで fsync して
    # ディレクトリ登録の連なり自体を固定する
    missing = []
    ancestor = parent
    while not os.path.lexists(ancestor):
        missing.append(ancestor)
        up = os.path.dirname(ancestor)
        if up == ancestor:
            break
        ancestor = up
    # 台帳には宛先・判定理由等が残る。新規作成する親は所有者
    # だけが辿れる形にし、umask が緩くても他者へ開かない
    # (既存の親の権限は変えない)
    # 親自体が安全でも祖先が他者書き込み可 (sticky 無し) なら
    # 親ごと差し替えられる。まだ無い親は 0700 で作るため stat
    # できない分は飛ばし、論理パス側と実パス側 (親への
    # シンボリックリンク越し) の祖先を全て確かめる
    _check_dirs_not_other_writable(
        _ancestor_dirs(parent)
        + _ancestor_dirs(os.path.realpath(parent)))
    # makedirs / open の OSError の文面には記録先パスがそのまま
    # 入る。gate 経由では型名だけに寄せられるが、gate を通らない
    # 直接の呼び出し (engine / shadow) では例外文・ログへ記録先が
    # 写るため、ここでも型名だけ出して連鎖でも写さない
    # (例外の型自体は呼び出し側の分岐のため保つ)
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    except OSError as exc:
        raise type(exc)(
            f"台帳の記録先の親を作れない ({type(exc).__name__})"
        ) from None
    # 開いた fd 自体が通常ファイルか確かめる。呼び出し側の事前
    # 確認の後に記録先が /dev/null 等へ差し替わると、書けた形で
    # 記録が残らないまま gate の intent 確認を通ってしまう。
    # FIFO は開く時点で止まらないよう O_NONBLOCK で開いてから
    # 弾く (通常ファイルへの追記には影響しない)。通常ファイル
    # へのシンボリックリンクは従来どおり通す
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_NONBLOCK", 0), 0o600)
    except OSError as exc:
        raise type(exc)(
            f"台帳の記録先を開けない ({type(exc).__name__})"
        ) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("台帳の記録先が通常ファイルでない")
        lock_exclusive(fd)
        # 既存の台帳がグループ・他者書き込み可のままだと、intent
        # を確認した後に第三者が行を書き換え・切り捨てできる。
        # ロックの中で書き込み権限だけ落としてから追記し、
        # 落とせなければ書かずに止める (読み取り権限は変えない)
        mode = stat.S_IMODE(os.fstat(fd).st_mode)
        if not _WINDOWS and mode & 0o022:
            try:
                restrict_file_mode(fd, mode & ~0o022)
            except OSError:
                raise OSError(
                    "台帳の記録先の権限を固定できない") from None
        # 追記前の大きさ。書き込み・fsync・親の固定のどれかで
        # 失敗したら、ロックを持ったままここまで切り戻す。
        # 部分行が残ると追記前確認が以後ずっと止めて台帳全体が
        # 使えなくなり、書き切れた行が残ると intent が書けた
        # のか書けなかったのか呼び出し側と食い違うため
        original_size = os.fstat(fd).st_size
        write_attempted = False
        try:
            now = datetime.now(JST).replace(microsecond=0)
            if verified_checkpoint_path is not None:
                prev_hash, last_ts = _prev_hash_with_checkpoint(
                    fd, verified_checkpoint_path, checkpoint_key, now)
            else:
                prev_hash, last_ts = _chain_prev_hash(fd, now)
            # 時計補正直後は末尾行が許容範囲内の未来にあることが
            # ある。新しい行の時刻を末尾より古く書くと次の走査で
            # 巻き戻りとして壊れるため、末尾時刻へ寄せる
            record_ts = max(now, last_ts) if last_ts else now
            if expected_prev_hash and prev_hash != expected_prev_hash:
                raise HeadChangedError(
                    "台帳が検証チェックポイントから変化している")
            record = {
                "schema": SCHEMA_VERSION,
                "task_id": task_id or uuid.uuid4().hex,
                "ts": record_ts.isoformat(timespec="seconds"),
                "tier": tier,
                "source": source,
                "actor": actor,
                "action": action,
                "target": target,
                "input_hash": input_digest,
                "decision": verdict,
                "rule_id": rule_id,
                "rule_quote": rule_quote,
                "decision_reason": decision_reason,
                "executor": executor,
                "ai_called": ai_called,
                "result": result,
                "duration_ms": duration_ms,
                "policy_version": policy_version,
                "effect_digest": effect_digest,
                "scope": scope,
                "prev_hash": prev_hash,
            }
            if detail is not None:
                record["detail"] = detail
            record["hash"] = _record_hash(record)
            # バッファ付き書き込みでは失敗時に残りのバッファが
            # 閉じる際へ流れ、切り戻しの後ろへ部分行を継ぎかね
            # ないため、符号化した1行を fd へ直接書く
            line = (json.dumps(record, ensure_ascii=False)
                    + "\n").encode("utf-8")
            if len(line) - 1 > _MAX_LINE_BYTES:
                # 自分の追記前確認で読めない行を書くと台帳全体が
                # 以後使えなくなるため、書く前に止める
                raise ValueError("台帳の1行が上限を超えている")
            write_attempted = True
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("台帳へ書き込めない")
                view = view[written:]
            os.fsync(fd)
            # 本体だけでなく記録先の登録も固定してから返す。
            # シンボリックリンク越しでは実ファイルのある
            # ディレクトリも対象にする。ここで失敗すれば
            # intent 確認は通らず handler は実行されない
            _fsync_dirs(
                [os.path.dirname(os.path.realpath(path)), parent]
                + [os.path.dirname(d) for d in missing])
            # 固定までの間に記録先が別ファイルへ差し替わって
            # いれば、書いた行はパスから外れた旧ファイルに
            # しか無い。書けたことにせず、切り戻して止める
            # (記録先は例外文に出さない)。確認後の差し替え
            # までは防げないため、親の権限側の話は残る
            if not _path_is_open_file(path, fd):
                raise OSError("台帳の記録先が差し替わっている")
            # 追記中に親・祖先が他者書き込み可へ変わっていれば、
            # 戻った直後に差し替えられうるため書けたことに
            # せず切り戻す (確認後の変更までは防げない)
            _check_dirs_not_other_writable(
                _ancestor_dirs(parent)
                + _ancestor_dirs(
                    os.path.dirname(os.path.realpath(path))))
            return record
        except BaseException:
            if write_attempted:
                # 切り戻し自体の失敗で元の失敗を差し替えない。
                # 一時的な失敗で部分行が残ると台帳全体が以後
                # 使えなくなり、消費済みカードの分類も
                # consumed_no_intent から mismatch へ落ちるため、
                # ロックを持ったまま切り戻しと固定を数回試す
                # (どちらも同じ大きさへの操作で冪等)。最後まで
                # 切り戻せなければ追記前確認が以後を止める
                # (fail-closed) ため、記録なしの実行にはならない
                for _attempt in range(3):
                    try:
                        os.ftruncate(fd, original_size)
                        os.fsync(fd)
                        break
                    except OSError:
                        continue
            raise
        finally:
            unlock(fd)
    finally:
        os.close(fd)


def _parse_loose_line(line: bytes):
    try:
        return json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("台帳が壊れている") from None


def read_all(path: str = DEFAULT_LEDGER) -> list:
    """台帳の全行を緩く読む。まだ無ければ空。

    置き場が FIFO・デバイスへ差し替わっていると素の open は
    書き手待ちで止まる (合成で実測: 5秒で戻らない)。止まら
    ない開き方で通常ファイルか確かめてから読む。壊れたリンク
    は「まだ無い」として空にしない (記録が消えた姿を空の台帳
    として集計・確認へ渡さないため)。追記途中の姿を読まない
    よう append の排他ロックと対になる共有ロックの中で読む。
    1行は厳密走査と同じ _MAX_LINE_BYTES で区切る。素の行反復は
    改行の無い巨大な1行を全部メモリへ溜めてから返すため (合成
    8MiB行がそのまま通り、ピーク約17MB)、上限を超えた時点で
    壊れているとして止める。不正な UTF-8・JSON も中身を出さず
    同じ ValueError に寄せる。パス・中身は例外文に出さない。
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if os.path.lexists(path):
            raise ValueError("台帳が壊れている") from None
        return []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("台帳が壊れている")
        lock_shared(fd)
        try:
            rows = []
            buffer = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                buffer += chunk
                while True:
                    idx = buffer.find(b"\n")
                    if idx < 0:
                        break
                    line, buffer = buffer[:idx], buffer[idx + 1:]
                    if len(line) > _MAX_LINE_BYTES:
                        raise ValueError("台帳が壊れている")
                    if line.strip():
                        rows.append(_parse_loose_line(line))
                if len(buffer) > _MAX_LINE_BYTES:
                    raise ValueError("台帳が壊れている")
            if buffer.strip():
                rows.append(_parse_loose_line(buffer))
            return rows
        finally:
            unlock(fd)
    finally:
        os.close(fd)


def _strict_chain(path, now: datetime, collect: bool = False) -> tuple:
    """記録先を厳密に確かめ、(ok, rows, head_hash, broken_at, reason, records)。

    verify と checkpoint で共有する。確認と先頭ハッシュの取り出しを
    別々に開いて行うと、その間に追記・差し替えが入って、確認した
    台帳とは別の行数・ハッシュを外部固定用に渡しかねないため、
    共有ロックを取った同じ fd の走査結果だけを使う。
    """
    try:
        plain = _recordable_path(path)
    except ValueError:
        return False, 0, None, None, "台帳の記録先が不正", []
    if not os.path.lexists(plain):
        return True, 0, "genesis:empty", None, "", []
    try:
        fd = os.open(plain, os.O_RDONLY
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        return (False, 0, None, None,
                f"台帳を読めない ({type(exc).__name__})", [])
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return (False, 0, None, None,
                    "台帳の記録先が通常ファイルでない", [])
        # 追記中 (intent の書き込み途中) の姿を読んで壊れている
        # と答えないよう、append の排他ロックと対になる共有
        # ロックの中で確かめる
        lock_shared(fd)
        records = [] if collect else None
        try:
            rows, head = _scan_chain(fd, now, records)
        except _BrokenChain as exc:
            # 壊れた行より前の確認済みの行だけ返す (collect 時)。
            # 壊れた行以降は走査自体が止まるため混ざらない
            return (False, exc.index, None, exc.index,
                    "台帳が壊れている", records or [])
        finally:
            unlock(fd)
        return True, rows, head, None, "", records or []
    except OSError as exc:
        return (False, 0, None, None,
                f"台帳を読めない ({type(exc).__name__})", [])
    finally:
        os.close(fd)


def verify(path: str = DEFAULT_LEDGER) -> dict:
    """チェーンが切れていないか検証する。

    append の追記前確認と同じ厳密さで先頭から全行を確かめる。
    read_all の緩い読み (空行を飛ばす、重複キーは後勝ち、
    整形・欄の形・ts を見ない) では、hash を計算し直した
    組み立て行や整形し直し・空行の挿入があっても正常と
    答えてしまい、評価レポートや自己監査がその数字を
    信頼してしまうため。まだ無い記録先と空の既存ファイルは
    正常 (0行)。ディレクトリ・FIFO・壊れたリンク等の通常
    ファイルでない記録先や読めない記録先は正常とは答えず、
    記録先・中身は理由に出さない。壊れた場合は rows に
    壊れた行より前に確認できた行数、broken_at に壊れた行の
    位置 (0始まり) を入れる。
    """
    ok, rows, _head, broken_at, reason, _records = _strict_chain(
        path, datetime.now(JST).replace(microsecond=0))
    return {"ok": ok, "rows": rows, "broken_at": broken_at,
            "reason": reason}


def verified_rows(path: str = DEFAULT_LEDGER) -> tuple:
    """厳密な走査の結果を (ok, 確認済みの行, 理由) で返す。

    自己監査のように、壊れた台帳でも例外で落とさず全体を
    厳格化する側が使う。read_all の緩い読みと verify を
    別々に開くと、監査した行と検証した台帳が差し替えで
    食い違ったり、JSON でない行・ディレクトリで監査自体が
    生の例外で落ちて厳格化が残らなかったりする。共有ロックを
    取った同じ fd の走査で集めた行だけを返し、壊れた場合は
    壊れた行より前の確認済みの行までで止める (以降の行は
    信頼しない)。まだ無い記録先と空の既存ファイルは
    (True, [], "")。記録先・中身は理由に出さない。
    """
    ok, _rows, _head, _broken_at, reason, records = _strict_chain(
        path, datetime.now(JST).replace(microsecond=0), collect=True)
    return ok, records, reason


def _strict_rows(path) -> list:
    """厳密な走査を通った台帳の行だけを返す。通らなければ止める。

    集計が read_all の緩い読みのままだと、空行・重複キー・
    整形し直し・hash を計算し直した組み立て行や、壊れた
    リンク (存在しない扱い) でも数字を出してしまい、評価や
    自己監査が改変された台帳の数字を信頼してしまう。確認と
    集計を別々に開くとその間に差し替えが入るため、共有
    ロックを取った同じ fd の走査で集めた行だけを使う。
    まだ無い記録先と空の既存ファイルは0行。記録先・中身は
    例外文に出さない。
    """
    ok, _rows, _head, _broken_at, reason, records = _strict_chain(
        path, datetime.now(JST).replace(microsecond=0), collect=True)
    if not ok:
        raise ValueError(reason)
    return records


# snapshot の解析キャッシュ。台帳全バイトの SHA-256 が、厳密走査を
# 通したときのバイト列と一致するときだけ解析済みの行を再利用する。
# 同長改変・mtime 偽装でもバイト列が違えば必ず再走査になるため、
# 改ざん検知は弱まらない。壊れた結果はキャッシュしない (未来 ts で
# 壊れた台帳が時刻の経過で正常になる形を古い答えで固定しないため)。
_SNAPSHOT_CACHE = {}
_SNAPSHOT_CACHE_LOCK = threading.Lock()
_SNAPSHOT_CACHE_MAX_ENTRIES = 4
_SNAPSHOT_CACHE_MAX_BYTES = 64 * 1024 * 1024


def _copy_records(records):
    """厳密走査を通った行の写し。欄は不変のスカラーと detail
    (スカラー値の dict) だけなので、この深さで十分に切り離せる。"""
    copied = []
    for record in records:
        row = dict(record)
        if isinstance(row.get("detail"), dict):
            row["detail"] = dict(row["detail"])
        copied.append(row)
    return copied


def snapshot(path: str = DEFAULT_LEDGER) -> dict:
    """厳密な走査1回の結果を {ok, rows, broken_at, reason} で返す。

    UI 表示のように、行・集計・検証結果を同じ台帳の姿で
    揃えたい側が使う。read_all の緩い読みと stats / verify を
    別々に開くと、空行の後ろに隠した偽造行を表示・集計したり、
    壊れた台帳で集計の例外により表示自体が落ちたり、確認した
    台帳と表示した行が差し替えで食い違ったりする。壊れた
    場合は壊れた行より前の確認済みの行だけを rows に入れ、
    記録先・中身は理由に出さない。まだ無い記録先と空の
    既存ファイルは ok で0行。

    同じバイト列の再読は解析キャッシュで返す (上記コメント参照)。
    共有ロックの中でバイト列のハッシュと厳密走査を同じ fd に対して
    行うため、確認した姿とキャッシュへ入れる姿は食い違わない。
    返す行は写しで、呼び出し側の書き換えはキャッシュへ届かない。
    """
    now = datetime.now(JST).replace(microsecond=0)
    try:
        plain = _recordable_path(path)
    except ValueError:
        return {"ok": False, "rows": [], "broken_at": None,
                "reason": "台帳の記録先が不正"}
    if not os.path.lexists(plain):
        return {"ok": True, "rows": [], "broken_at": None, "reason": ""}
    try:
        fd = os.open(plain, os.O_RDONLY
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        return {"ok": False, "rows": [], "broken_at": None,
                "reason": f"台帳を読めない ({type(exc).__name__})"}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {"ok": False, "rows": [], "broken_at": None,
                    "reason": "台帳の記録先が通常ファイルでない"}
        lock_shared(fd)
        try:
            cache_key = None
            if st.st_size <= _SNAPSHOT_CACHE_MAX_BYTES:
                digest = hashlib.sha256()
                offset = 0
                while offset < st.st_size:
                    chunk = _pread(
                        fd, min(262144, st.st_size - offset), offset)
                    if not chunk:
                        break
                    digest.update(chunk)
                    offset += len(chunk)
                if offset == st.st_size:
                    cache_key = (plain, st.st_dev, st.st_ino,
                                 st.st_size, digest.hexdigest())
                    with _SNAPSHOT_CACHE_LOCK:
                        cached = _SNAPSHOT_CACHE.get(cache_key)
                    if cached is not None:
                        return {"ok": True,
                                "rows": _copy_records(cached),
                                "broken_at": None, "reason": ""}
            records = []
            try:
                _scan_chain(fd, now, records)
            except _BrokenChain as exc:
                return {"ok": False, "rows": records,
                        "broken_at": exc.index,
                        "reason": "台帳が壊れている"}
            if cache_key is not None:
                with _SNAPSHOT_CACHE_LOCK:
                    _SNAPSHOT_CACHE[cache_key] = _copy_records(records)
                    while len(_SNAPSHOT_CACHE) \
                            > _SNAPSHOT_CACHE_MAX_ENTRIES:
                        _SNAPSHOT_CACHE.pop(
                            next(iter(_SNAPSHOT_CACHE)))
            return {"ok": True, "rows": records, "broken_at": None,
                    "reason": ""}
        finally:
            unlock(fd)
    except OSError as exc:
        return {"ok": False, "rows": [], "broken_at": None,
                "reason": f"台帳を読めない ({type(exc).__name__})"}
    finally:
        os.close(fd)


def stats_from_rows(rows: list) -> dict:
    """確認済みの行だけから stats と同じ集計を作る。"""
    inputs = Counter(r["input_hash"] for r in rows if r.get("input_hash"))
    repeats = sum(c - 1 for c in inputs.values() if c > 1)
    return {
        "rows": len(rows),
        "ai_calls": sum(1 for r in rows if r.get("ai_called")),
        "decisions": dict(Counter(r.get("decision") for r in rows)),
        "actions": dict(Counter(r.get("action") for r in rows)),
        "repeat_inputs": repeats,  # キャッシュ候補の上限
        "results": dict(Counter(r.get("result") for r in rows)),
    }


def stats(path: str = DEFAULT_LEDGER) -> dict:
    """基準値: AI呼び出し回数、判定の内訳、繰り返し入力の件数。

    厳密な走査を通った台帳だけを集計し、壊れた台帳では
    数字を出さずに止める (まだ無い記録先は0件)。
    """
    return stats_from_rows(_strict_rows(path))


def checkpoint(path: str = DEFAULT_LEDGER) -> dict:
    """台帳の先頭ハッシュを外部へ固定するためのチェックポイント。

    これを別権限の保存先 (別リポジトリ、メール等) に定期的に出すと、
    台帳全体の再生成や末尾削除を検知できる。read_all の緩い読みで
    末尾行の hash を拾うだけでは、途中の改変・空行・重複キー・
    整形し直しがある台帳や、壊れたリンク (存在しない扱い)・
    ディレクトリでも正常な固定値のように渡してしまい、外部固定
    自体が壊れた台帳を正当化する材料になるため、verify と同じ
    厳密な走査を通った台帳だけを返し、通らなければ記録先・中身を
    出さずに止める。まだ無い記録先と空の既存ファイルは0行の
    genesis として返す。
    """
    now = datetime.now(JST).replace(microsecond=0)
    ok, rows, head, _broken_at, reason, _records = _strict_chain(path, now)
    if not ok:
        raise ValueError(reason)
    return {
        "rows": rows,
        "head_hash": head,
        "ts": now.isoformat(timespec="seconds"),
    }


def _parse_checkpoint_line(line: bytes, now: datetime) -> dict:
    """チェックポイント1行が record_checkpoint の書く形か確かめる。"""
    if not line.strip() or len(line) > 4096:
        raise ValueError("チェックポイント記録が壊れている")

    def no_duplicates(pairs):
        record = {}
        for key, value in pairs:
            if key in record:
                raise ValueError("チェックポイント記録が壊れている")
            record[key] = value
        return record

    def no_constants(_name):
        raise ValueError("チェックポイント記録が壊れている")

    try:
        record = json.loads(
            line.decode("utf-8"), object_pairs_hook=no_duplicates,
            parse_constant=no_constants)
    except (UnicodeDecodeError, RecursionError, ValueError):
        raise ValueError("チェックポイント記録が壊れている") from None
    if not isinstance(record, dict) \
            or list(record) != ["rows", "head_hash", "ts"] \
            or json.dumps(record, ensure_ascii=False).encode(
                "utf-8") != line:
        raise ValueError("チェックポイント記録が壊れている")
    rows, head = record["rows"], record["head_hash"]
    if type(rows) is not int or rows < 0 or int.bit_length(rows) > 63 \
            or not isinstance(head, str) \
            or (rows == 0) != (head == "genesis:empty") \
            or (rows > 0 and (len(head) != 64 or any(
                c not in "0123456789abcdef" for c in head))):
        raise ValueError("チェックポイント記録が壊れている")
    try:
        ts = _chain_ts(record)
    except ValueError:
        raise ValueError("チェックポイント記録が壊れている") from None
    if ts > now + timedelta(seconds=CLOCK_SKEW_TOLERANCE_SECONDS):
        raise ValueError("チェックポイント記録が壊れている")
    return record


def _read_checkpoints(fd: int, now: datetime) -> list:
    """ロックを取った fd から既存チェックポイントを厳密に読む。

    行数は厳密に増え、日時は巻き戻らない形だけを通す (writer は
    変化したときだけ追記するため、同じ行数の重複や減少は
    手を加えた記録として扱う)。中身・記録先は例外文に出さない。
    """
    size = os.fstat(fd).st_size
    points, offset, buffer = [], 0, b""
    while offset < size:
        chunk = _pread(fd, min(65536, size - offset), offset)
        if not chunk:
            raise ValueError("チェックポイント記録が壊れている")
        offset += len(chunk)
        buffer += chunk
        while True:
            idx = buffer.find(b"\n")
            if idx < 0:
                break
            line, buffer = buffer[:idx], buffer[idx + 1:]
            point = _parse_checkpoint_line(line, now)
            if points and (point["rows"] <= points[-1]["rows"]
                           or point["ts"] < points[-1]["ts"]):
                raise ValueError("チェックポイント記録が壊れている")
            points.append(point)
        if len(buffer) > 4096:
            raise ValueError("チェックポイント記録が壊れている")
    if buffer:
        raise ValueError("チェックポイント記録が壊れている")
    return points


def record_checkpoint(path: str = DEFAULT_LEDGER,
                      checkpoint_path: str = DEFAULT_CHECKPOINTS,
                      *, now: datetime = None) -> dict:
    """厳密検証を通った台帳の checkpoint を別ファイルへ定期記録する。

    定期実行側が繰り返し呼ぶ前提で、行数・head hash が前回と
    同じなら追記せず recorded=False を返す (変化なしで記録を
    膨らませない)。追記前に既存チェックポイント全件と現在の
    台帳を突き合わせ、記録済みの行数より台帳が短い (末尾削除)、
    または記録済み行数時点の hash が現在の台帳の同じ位置と
    違う (全体の作り直し・継ぎ接ぎ) 場合は、新しい checkpoint
    で上書き正当化せず記録先・中身を出さずに止める。台帳自体が
    厳密な走査を通らなければ記録しない。外部への公開・送信は
    ここでは行わず、人の承認後に別途行う。
    """
    if now is None:
        now = datetime.now(JST).replace(microsecond=0)
    elif not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError(
            f"チェックポイントの日時が不正 ({type(now).__name__})")
    else:
        now = now.astimezone(JST).replace(microsecond=0)
    ledger_plain = _recordable_path(path)
    try:
        plain = _recordable_path(checkpoint_path)
    except ValueError:
        raise ValueError("チェックポイントの記録先が不正") from None
    # 台帳そのものへ checkpoint を継ぐと台帳を壊すため止める
    # (シンボリックリンク越しの同一実体も含む)
    if plain == ledger_plain \
            or os.path.realpath(plain) == os.path.realpath(ledger_plain):
        raise ValueError("チェックポイントの記録先が不正")
    if os.path.lexists(plain) and os.path.lexists(ledger_plain):
        try:
            here, there = os.stat(plain), os.stat(ledger_plain)
        except OSError:
            here = there = None
        if here is not None and (here.st_dev, here.st_ino) \
                == (there.st_dev, there.st_ino):
            raise ValueError("チェックポイントの記録先が不正")
    parent = os.path.dirname(plain)
    missing, ancestor = [], parent
    while not os.path.lexists(ancestor):
        missing.append(ancestor)
        up = os.path.dirname(ancestor)
        if up == ancestor:
            break
        ancestor = up
    _check_dirs_not_other_writable(
        _ancestor_dirs(parent)
        + _ancestor_dirs(os.path.realpath(parent)))
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    except OSError as exc:
        raise type(exc)(
            f"チェックポイントの記録先の親を作れない "
            f"({type(exc).__name__})") from None
    try:
        fd = os.open(plain, os.O_RDWR | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_NONBLOCK", 0), 0o600)
    except OSError as exc:
        raise type(exc)(
            f"チェックポイントの記録先を開けない "
            f"({type(exc).__name__})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(
                "チェックポイントの記録先が通常ファイルでない")
        lock_exclusive(fd)
        try:
            mode = stat.S_IMODE(os.fstat(fd).st_mode)
            if not _WINDOWS and mode & 0o022:
                try:
                    restrict_file_mode(fd, mode & ~0o022)
                except OSError:
                    raise OSError(
                        "チェックポイントの記録先の権限を"
                        "固定できない") from None
            points = _read_checkpoints(fd, now)
            if points and now.isoformat(timespec="seconds") \
                    < points[-1]["ts"]:
                raise ValueError("チェックポイント記録が壊れている")
            # 既存記録の確認と台帳の走査を checkpoint のロックの
            # 中で行い、並行した定期記録同士で二重追記しない
            ok, rows, head, _broken, reason, records = _strict_chain(
                ledger_plain, now, collect=True)
            if not ok:
                raise ValueError(reason)
            for point in points:
                if point["rows"] > rows or (
                        point["rows"] > 0 and records[
                            point["rows"] - 1]["hash"]
                        != point["head_hash"]):
                    raise ValueError(
                        "台帳がチェックポイントと一致しない")
            if points and points[-1]["rows"] == rows \
                    and points[-1]["head_hash"] == head:
                return {"recorded": False, "rows": rows,
                        "head_hash": head, "ts": points[-1]["ts"],
                        "checkpoints": len(points)}
            point = {"rows": rows, "head_hash": head,
                     "ts": now.isoformat(timespec="seconds")}
            line = (json.dumps(point, ensure_ascii=False)
                    + "\n").encode("utf-8")
            original_size = os.fstat(fd).st_size
            try:
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError(
                            "チェックポイントへ書き込めない")
                    view = view[written:]
                os.fsync(fd)
                _fsync_dirs(
                    [os.path.dirname(os.path.realpath(plain)), parent]
                    + [os.path.dirname(d) for d in missing])
                if not _path_is_open_file(plain, fd):
                    raise OSError(
                        "チェックポイントの記録先が差し替わっている")
                _check_dirs_not_other_writable(
                    _ancestor_dirs(parent) + _ancestor_dirs(
                        os.path.dirname(os.path.realpath(plain))))
            except BaseException:
                try:
                    os.ftruncate(fd, original_size)
                    os.fsync(fd)
                except OSError:
                    pass
                raise
            return {"recorded": True, "rows": rows, "head_hash": head,
                    "ts": point["ts"],
                    "checkpoints": len(points) + 1}
        finally:
            unlock(fd)
    finally:
        os.close(fd)


# ImmutableLedger 型の差分。hash チェーン・厳密な追記前確認・
# checkpoint の定期記録は既存が担うため、ここでは記録前の検証
# チェックポイントを前提にした記録、保証レベルの明示、消去なし
# 訂正だけを足す。保証レベルは証拠の強さの表示であり、許可範囲
# や gate の判定を緩める材料にはしない
ASSURANCE_BROKEN = "broken"
ASSURANCE_CHAIN = "chain"
ASSURANCE_CHECKPOINTED = "checkpointed"
ASSURANCE_ANCHORED = "anchored"
_ASSURANCE_LEVELS = {
    ASSURANCE_BROKEN: 0,
    ASSURANCE_CHAIN: 1,
    ASSURANCE_CHECKPOINTED: 2,
    ASSURANCE_ANCHORED: 3,
}
_CORRECTION_REASON_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")


def _is_hash(value) -> bool:
    return isinstance(value, str) and str.__len__(value) == 64 \
        and all(c in "0123456789abcdef" for c in _plain_str(value))


def pre_record_checkpoint(path: str = DEFAULT_LEDGER) -> dict:
    """記録前に台帳全体を検証し、その時点の head を固定して返す。

    返した head_hash を append の expected_prev_hash へ渡すと、
    検証した状態から末尾が変わっていた場合に書かずに止まる。
    壊れた台帳では head を渡さずに止める (checkpoint と同じ走査)。
    """
    point = checkpoint(path)
    point["assurance"] = ASSURANCE_CHAIN
    point["assurance_level"] = _ASSURANCE_LEVELS[ASSURANCE_CHAIN]
    return point


def _checkpoint_points(checkpoint_path, now) -> list:
    """定期記録済み checkpoint を厳密に読む。まだ無ければ空。

    壊れたリンク・通常ファイルでない記録先・壊れた行は、無い
    ことにはせず例外にする (保証レベルを静かに下げないため
    呼び出し側で明示する)。記録先・中身は例外文に出さない。
    """
    plain = _recordable_path(checkpoint_path)
    if not os.path.lexists(plain):
        return []
    try:
        fd = os.open(plain, os.O_RDONLY
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        raise ValueError("チェックポイント記録が壊れている") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("チェックポイント記録が壊れている")
        lock_shared(fd)
        try:
            return _read_checkpoints(fd, now)
        finally:
            unlock(fd)
    finally:
        os.close(fd)


def _point_matches_prefix(point, records) -> bool:
    """checkpoint / anchor が現在の台帳の接頭辞と一致するか。"""
    rows = point["rows"]
    if rows > len(records):
        return False
    if rows == 0:
        return point["head_hash"] == "genesis:empty"
    return records[rows - 1]["hash"] == point["head_hash"]


def assurance(path: str = DEFAULT_LEDGER, *,
              checkpoint_path: str = None,
              anchor: dict = None) -> dict:
    """台帳の保証レベルを証拠つきで返す。読み取り専用。

    level 0 broken: チェーンが壊れている、または checkpoint /
    anchor が台帳と食い違う (末尾削除・作り直しの疑い)。
    level 1 chain: 厳密な走査を通っただけ。全体を作り直して
    hash を計算し直した台帳とは区別できない。
    level 2 checkpointed: 別ファイルの定期記録の最新が現在の
    head と一致する。記録より後の行が増えていれば、その尾部は
    未固定のため level 1 のまま checkpoint_rows を併記する。
    level 3 anchored: 呼び出し側が外部固定済みとして渡した
    anchor が現在の head と一致する。外部固定そのもの (公開先・
    送信) はここでは検証できないため anchor_source を明記し、
    過大に主張しない。外部への公開・送信は人の承認後に別途行う。
    """
    now = datetime.now(JST).replace(microsecond=0)
    ok, rows, head, broken_at, reason, records = _strict_chain(
        path, now, collect=True)
    result = {"rows": rows, "head_hash": head,
              "checkpoint_rows": None, "anchor_rows": None}
    if not ok:
        result.update(assurance=ASSURANCE_BROKEN, assurance_level=0,
                      broken_at=broken_at, reason=reason)
        return result
    level = ASSURANCE_CHAIN
    if checkpoint_path is not None:
        try:
            points = _checkpoint_points(checkpoint_path, now)
        except ValueError:
            result.update(assurance=ASSURANCE_BROKEN,
                          assurance_level=0, broken_at=None,
                          reason="チェックポイント記録が壊れている")
            return result
        if points:
            result["checkpoint_rows"] = points[-1]["rows"]
            if not all(_point_matches_prefix(p, records)
                       for p in points):
                result.update(
                    assurance=ASSURANCE_BROKEN, assurance_level=0,
                    broken_at=None,
                    reason="台帳がチェックポイントと一致しない")
                return result
            if points[-1]["rows"] == rows \
                    and points[-1]["head_hash"] == head:
                level = ASSURANCE_CHECKPOINTED
    if anchor is not None:
        if not isinstance(anchor, dict) \
                or not set(anchor) <= {"rows", "head_hash", "ts"} \
                or type(anchor.get("rows")) is not int \
                or anchor["rows"] < 0 \
                or not (anchor.get("head_hash") == "genesis:empty"
                        or _is_hash(anchor.get("head_hash"))) \
                or (anchor.get("rows") == 0) != (
                    anchor.get("head_hash") == "genesis:empty"):
            raise ValueError(
                f"anchor が不正 ({type(anchor).__name__})")
        result["anchor_rows"] = anchor["rows"]
        result["anchor_source"] = "caller_supplied"
        if not _point_matches_prefix(anchor, records):
            result.update(assurance=ASSURANCE_BROKEN,
                          assurance_level=0, broken_at=None,
                          reason="台帳が anchor と一致しない")
            return result
        if anchor["rows"] == rows and anchor["head_hash"] == head:
            level = ASSURANCE_ANCHORED
    result.update(assurance=level,
                  assurance_level=_ASSURANCE_LEVELS[level],
                  broken_at=None, reason="")
    return result


def append_correction(path: str = DEFAULT_LEDGER, *,
                      corrects_hash: str, reason_code: str,
                      tier: str, source: str, actor: str, decision,
                      corrected_result: str = "corrected",
                      expected_prev_hash: str = "") -> dict:
    """既存行を消さず・書き換えず、訂正行を1行追記する。

    対象は hash で指し、detail に corrects / reason の分類だけを
    残す (生文は残さない)。対象が厳密な走査を通った台帳に無い、
    理由が分類の形でない、判定が internal_write の allow でない
    場合は書かずに止める。expected_prev_hash を渡さなければ、
    対象を確認した時点の head を前提にして追記するため、確認と
    追記の間に別の行が入れば書かずに止まる。訂正は記録だけで
    外部作用は行わず、作用のやり直しは別途 gate を通す。
    """
    if not _is_hash(corrects_hash):
        raise ValueError(
            f"訂正対象が不正 ({type(corrects_hash).__name__})")
    corrects_hash = _plain_str(corrects_hash)
    if not isinstance(reason_code, str) \
            or not _CORRECTION_REASON_RE.fullmatch(
                _plain_str(reason_code)
                if str.__len__(reason_code) <= 32 else ""):
        raise ValueError(
            f"訂正理由が不正 ({type(reason_code).__name__})")
    reason_code = _plain_str(reason_code)
    corrected_result = _recordable_field(
        "corrected_result", corrected_result, 64)
    if not corrected_result:
        raise ValueError("訂正結果が不正 (str)")
    try:
        verdict = _plain_str(decision.verdict)
        rule_id = _plain_str(decision.rule_id)
    except Exception:
        raise ValueError(
            f"台帳の判定が不正 ({type(decision).__name__})") from None
    if verdict != "allow" or rule_id != "R-INTERNAL":
        raise ValueError("訂正には internal_write の allow が必要")
    snap = snapshot(path)
    if not snap["ok"]:
        raise ValueError(snap["reason"])
    if not any(r["hash"] == corrects_hash for r in snap["rows"]):
        raise ValueError("訂正対象が台帳に無い")
    head = snap["rows"][-1]["hash"] if snap["rows"] \
        else "genesis:empty"
    return append(
        path, tier=tier, source=source, actor=actor,
        action="ledger_correction", decision=decision,
        result=corrected_result,
        detail={"corrects": corrects_hash, "reason": reason_code},
        expected_prev_hash=expected_prev_hash or head)


def corrections_for(path: str = DEFAULT_LEDGER,
                    corrects_hash: str = "") -> list:
    """対象行への訂正行を追記順に返す。元の行はそのまま残る。

    読み手は最後の訂正を現在の値として扱い、経緯は元の行と
    訂正行の両方から辿れる。壊れた台帳では止める。
    """
    if not _is_hash(corrects_hash):
        raise ValueError(
            f"訂正対象が不正 ({type(corrects_hash).__name__})")
    corrects_hash = _plain_str(corrects_hash)
    snap = snapshot(path)
    if not snap["ok"]:
        raise ValueError(snap["reason"])
    return [r for r in snap["rows"]
            if r.get("action") == "ledger_correction"
            and (r.get("detail") or {}).get("corrects")
            == corrects_hash]


def concentration_from_rows(rows: list) -> dict:
    """確認済みの行だけから rule_concentration と同じ集計を作る。"""
    rows = [r for r in rows if r.get("decision") == "allow"]
    if not rows:
        return {"allow_rows": 0, "top_rule": None, "top_share": 0.0}
    top_rule, top_count = Counter(r.get("rule_id") for r in rows).most_common(1)[0]
    return {"allow_rows": len(rows), "top_rule": top_rule,
            "top_share": round(top_count / len(rows), 3)}


def rule_concentration(path: str = DEFAULT_LEDGER) -> dict:
    """引用ルールの集中度。汎用ルール1つが allow の大半を占めたら
    ルールが制約として機能していない兆候 (引用の形骸化)。
    stats と同じく厳密な走査を通った台帳だけを集計する。
    """
    return concentration_from_rows(_strict_rows(path))


# --- 検証済みチェックポイント (厳密走査のキャッシュ) -------------------
# 実測 (2026-12-11): 台帳 verify は約280〜304µs/行で、記憶検索・
# 反応集計・evaluation の遅延はいずれも厳密走査が支配的だった。
# ここでは全走査を通った時点の (行数, head_hash, バイト位置,
# 末尾ts, ファイル実体) を MAC 付きで台帳とは別ファイルへ固定し、
# 以後の検証・追記前確認は境界行の一致確認 + チェックポイント
# 以降の尾部だけの厳密走査で済ませる。
#
# 鍵は承認証明 (approval_cards.build_proof) と同じく呼び出し側が
# 渡す方式で、鍵の保管場所はここでは決めない。鍵を持つ側が
# チェックポイントを偽造できるため、鍵は台帳・チェックポイントと
# 同じ権限の場所へ置かないことが前提になる。
#
# 末尾改変対策: 固定後に末尾行を改変して hash を再計算しても、
# 境界行の hash が固定済み head と食い違うため検知できる。
# 逆に固定前に行われた末尾改変は、固定時点の全走査でも
# verify 単体では検知できない (hash 再計算済みの末尾行は
# チェーン上正常) ため、検知できるのは固定後の変化だけであり、
# 固定の頻度が検知の窓になる。接頭辞の途中改変は、境界行の
# 一致だけでは同長の書き換えが素通りするため、接頭辞全体の
# バイト列 SHA-256 (prefix_sha256) も固定し、検証時に
# JSON 解析なしのハッシュ照合で検知する。
#
# チェックポイントが無い・壊れている・MAC が合わない場合は
# 従来の全走査へ落ちる (fail-closed: 検証を省略して通さない)。
# MAC が正しいのに台帳と食い違う場合は、改変・末尾削除の証拠
# として全走査で正当化せず壊れていると答える。

VERIFIED_CHECKPOINT_SCHEMA = "orin.ledger-verified-checkpoint.v1"
_VERIFIED_CHECKPOINT_FIELDS = (
    "schema", "rows", "head_hash", "byte_offset", "prefix_sha256",
    "last_ts", "ledger_dev", "ledger_ino", "created_at")
_MIN_CHECKPOINT_KEY_BYTES = 16
_MAX_VERIFIED_CHECKPOINT_BYTES = 4096


class _CheckpointMismatch(ValueError):
    """MAC の正しいチェックポイントと台帳が食い違う。"""


def _checkpoint_key_bytes(key) -> bytes:
    if isinstance(key, str):
        raw = key.encode("utf-8")
    elif isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    else:
        raise ValueError("チェックポイントの鍵は文字列かバイト列で渡す")
    if len(raw) < _MIN_CHECKPOINT_KEY_BYTES:
        raise ValueError(
            f"チェックポイントの鍵は "
            f"{_MIN_CHECKPOINT_KEY_BYTES} バイト以上にする")
    return raw


def _verified_checkpoint_mac(fields: dict, key: bytes) -> str:
    canonical = json.dumps(
        fields, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")
    return hmac.new(
        key,
        VERIFIED_CHECKPOINT_SCHEMA.encode("ascii") + b"\n" + canonical,
        hashlib.sha256).hexdigest()


def _check_checkpoint_path_distinct(ledger_plain, plain) -> None:
    if plain == ledger_plain \
            or os.path.realpath(plain) == os.path.realpath(ledger_plain):
        raise ValueError("チェックポイントの記録先が不正")
    if os.path.lexists(plain) and os.path.lexists(ledger_plain):
        try:
            here, there = os.stat(plain), os.stat(ledger_plain)
        except OSError:
            here = there = None
        if here is not None and (here.st_dev, here.st_ino) \
                == (there.st_dev, there.st_ino):
            raise ValueError("チェックポイントの記録先が不正")


def write_verified_checkpoint(path: str = DEFAULT_LEDGER,
                              checkpoint_path: str =
                              DEFAULT_VERIFIED_CHECKPOINT,
                              *, key, now: datetime = None) -> dict:
    """全走査を通った台帳の現在位置を MAC 付きで別ファイルへ固定する。

    固定自体は従来どおり全走査1回が要る。定期実行側が適当な
    間隔で呼び、verify_fast / append の追記前確認が尾部だけの
    走査で済むようにする。壊れた台帳では固定せず止める
    (壊れた姿を正当化する材料にしない)。書き込みは一時ファイル
    + os.replace の原子的な差し替えで、読み手は古いか新しい
    どちらかの完全な姿だけを見る。外部送信は行わない。
    """
    raw_key = _checkpoint_key_bytes(key)
    if now is None:
        now = datetime.now(JST).replace(microsecond=0)
    elif not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError(
            f"チェックポイントの日時が不正 ({type(now).__name__})")
    else:
        now = now.astimezone(JST).replace(microsecond=0)
    ledger_plain = _recordable_path(path)
    try:
        plain = _recordable_path(checkpoint_path)
    except ValueError:
        raise ValueError("チェックポイントの記録先が不正") from None
    _check_checkpoint_path_distinct(ledger_plain, plain)
    # 台帳の走査と実体 (dev/ino) の取り出しを共有ロックの
    # 同じ fd で行い、走査した台帳と別の実体を固定しない
    dev = ino = 0
    prefix_sha256 = hashlib.sha256(b"").hexdigest()
    if not os.path.lexists(ledger_plain):
        rows, head, end, last_ts = 0, "genesis:empty", 0, None
    else:
        try:
            fd = os.open(ledger_plain, os.O_RDONLY
                         | getattr(os, "O_NONBLOCK", 0))
        except OSError as exc:
            raise type(exc)(
                f"台帳を読めない ({type(exc).__name__})") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("台帳の記録先が通常ファイルでない")
            dev, ino = st.st_dev, st.st_ino
            lock_shared(fd)
            try:
                rows, head, end, last_ts = _scan_chain_from(fd, now)
                # 走査した姿と接頭辞ハッシュがずれないよう、
                # 共有ロックの中でバイト列も読む (append の
                # 排他ロックと対になるため追記は割り込まない)
                prefix_sha256 = _prefix_sha256(fd, end)
            except _BrokenChain:
                raise ValueError("台帳が壊れている") from None
            finally:
                unlock(fd)
        finally:
            os.close(fd)
    fields = {
        "schema": VERIFIED_CHECKPOINT_SCHEMA,
        "rows": rows,
        "head_hash": head,
        "byte_offset": end,
        "prefix_sha256": prefix_sha256,
        "last_ts": (last_ts.isoformat(timespec="seconds")
                    if last_ts is not None else None),
        "ledger_dev": dev,
        "ledger_ino": ino,
        "created_at": now.isoformat(timespec="seconds"),
    }
    record = {**fields, "mac": _verified_checkpoint_mac(fields, raw_key)}
    parent = os.path.dirname(plain)
    missing, ancestor = [], parent
    while not os.path.lexists(ancestor):
        missing.append(ancestor)
        up = os.path.dirname(ancestor)
        if up == ancestor:
            break
        ancestor = up
    _check_dirs_not_other_writable(
        _ancestor_dirs(parent)
        + _ancestor_dirs(os.path.realpath(parent)))
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    except OSError as exc:
        raise type(exc)(
            f"チェックポイントの記録先の親を作れない "
            f"({type(exc).__name__})") from None
    line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    tmp = plain + ".tmp-" + uuid.uuid4().hex
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("チェックポイントへ書き込めない")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, plain)
        _fsync_dirs(
            [os.path.dirname(os.path.realpath(plain)), parent]
            + [os.path.dirname(d) for d in missing])
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return record


def _read_verified_checkpoint(checkpoint_path, raw_key, now) -> tuple:
    """チェックポイントを厳密に読み、(fields, status) を返す。

    status は ok / missing / malformed / bad_mac。ok 以外は
    呼び出し側が全走査へ落ちる材料で、ここでは例外にしない。
    記録先・中身は返さない。
    """
    try:
        plain = _recordable_path(checkpoint_path)
    except ValueError:
        return None, "malformed"
    if not os.path.lexists(plain):
        return None, "missing"
    try:
        fd = os.open(plain, os.O_RDONLY
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None, "malformed"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) \
                or st.st_size > _MAX_VERIFIED_CHECKPOINT_BYTES:
            return None, "malformed"
        data = b""
        while len(data) <= _MAX_VERIFIED_CHECKPOINT_BYTES:
            chunk = os.read(
                fd, _MAX_VERIFIED_CHECKPOINT_BYTES + 1 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError:
        return None, "malformed"
    finally:
        os.close(fd)
    if not data.endswith(b"\n") or data.count(b"\n") != 1:
        return None, "malformed"

    def no_duplicates(pairs):
        record = {}
        for name, value in pairs:
            if name in record:
                raise ValueError
            record[name] = value
        return record

    def no_constants(_name):
        raise ValueError

    try:
        record = json.loads(
            data[:-1].decode("utf-8"),
            object_pairs_hook=no_duplicates,
            parse_constant=no_constants)
    except (UnicodeDecodeError, RecursionError, ValueError):
        return None, "malformed"
    if not isinstance(record, dict) \
            or list(record) != [*_VERIFIED_CHECKPOINT_FIELDS, "mac"] \
            or json.dumps(record, ensure_ascii=False).encode(
                "utf-8") != data[:-1] \
            or record["schema"] != VERIFIED_CHECKPOINT_SCHEMA:
        return None, "malformed"
    rows, head = record["rows"], record["head_hash"]
    offset, last_ts = record["byte_offset"], record["last_ts"]
    if type(rows) is not int or rows < 0 or int.bit_length(rows) > 63 \
            or type(offset) is not int or offset < 0 \
            or int.bit_length(offset) > 63 \
            or type(record["ledger_dev"]) is not int \
            or record["ledger_dev"] < 0 \
            or type(record["ledger_ino"]) is not int \
            or record["ledger_ino"] < 0 \
            or (rows == 0) != (head == "genesis:empty") \
            or (rows == 0) != (offset == 0) \
            or (rows == 0) != (last_ts is None) \
            or (rows > 0 and not _is_hash(head)) \
            or not _is_hash(record["prefix_sha256"]) \
            or not isinstance(record["mac"], str):
        return None, "malformed"
    try:
        if last_ts is not None:
            _chain_ts({"ts": last_ts})
        created = _chain_ts({"ts": record["created_at"]})
    except ValueError:
        return None, "malformed"
    if created > now + timedelta(
            seconds=CLOCK_SKEW_TOLERANCE_SECONDS):
        return None, "malformed"
    fields = {name: record[name]
              for name in _VERIFIED_CHECKPOINT_FIELDS}
    if not hmac.compare_digest(
            record["mac"],
            _verified_checkpoint_mac(fields, raw_key)):
        return None, "bad_mac"
    return fields, "ok"


def _prefix_sha256(fd: int, byte_offset: int) -> str:
    """先頭 byte_offset バイトの SHA-256。JSON 解析はしない。"""
    digest = hashlib.sha256()
    offset = 0
    while offset < byte_offset:
        chunk = _pread(fd, min(262144, byte_offset - offset), offset)
        if not chunk:
            raise _CheckpointMismatch(
                "台帳がチェックポイントと一致しない")
        digest.update(chunk)
        offset += len(chunk)
    return digest.hexdigest()


def _boundary_line(fd: int, byte_offset: int) -> bytes:
    """byte_offset で終わる行 (改行を除く) を後ろ向きに読む。"""
    end = byte_offset - 1  # 末尾の改行の位置
    if _pread(fd, 1, end) != b"\n":
        raise _CheckpointMismatch("台帳がチェックポイントと一致しない")
    floor = max(0, end - _MAX_LINE_BYTES - 1)
    pos = end
    buffer = b""
    while pos > floor:
        start = max(floor, pos - 65536)
        chunk = _pread(fd, pos - start, start)
        if not chunk:
            raise _CheckpointMismatch(
                "台帳がチェックポイントと一致しない")
        buffer = chunk + buffer
        idx = buffer.rfind(b"\n")
        # buffer の末尾は境界行の末尾 (改行の手前) なので、
        # 中の改行があればその次からが境界行
        if idx >= 0:
            return buffer[idx + 1:]
        pos = start
    if floor > 0:
        # 1行上限を超える境界行は append の書いた行ではない
        raise _CheckpointMismatch("台帳がチェックポイントと一致しない")
    return buffer


def _verify_tail_from_checkpoint(fd: int, fields: dict,
                                 now: datetime) -> tuple:
    """境界行の一致を確かめ、尾部だけ厳密走査して (行数, head) を返す。

    MAC の正しいチェックポイントと台帳が食い違う場合は
    _CheckpointMismatch、尾部自体が壊れている場合は
    _BrokenChain。接頭辞は走査しない代わりに、境界行の
    hash・ts・ファイル実体・バイト位置が固定値と一致する
    ことまで確かめる。
    """
    st = os.fstat(fd)
    if fields["rows"] > 0 and (st.st_dev, st.st_ino) != (
            fields["ledger_dev"], fields["ledger_ino"]):
        raise _CheckpointMismatch("台帳がチェックポイントと一致しない")
    if st.st_size < fields["byte_offset"]:
        raise _CheckpointMismatch("台帳がチェックポイントと一致しない")
    # 接頭辞の同長改変は境界行の一致だけでは素通りするため、
    # バイト列全体のハッシュで照合する (解析なしで安い)
    if not hmac.compare_digest(
            _prefix_sha256(fd, fields["byte_offset"]),
            fields["prefix_sha256"]):
        raise _CheckpointMismatch("台帳がチェックポイントと一致しない")
    last_ts = None
    if fields["rows"] > 0:
        line = _boundary_line(fd, fields["byte_offset"])
        try:
            record = _parse_chain_line(line)
            last_ts = _chain_ts(record)
        except ValueError:
            raise _CheckpointMismatch(
                "台帳がチェックポイントと一致しない") from None
        if record["hash"] != fields["head_hash"] \
                or record["ts"] != fields["last_ts"] \
                or last_ts > now + timedelta(
                    seconds=CLOCK_SKEW_TOLERANCE_SECONDS):
            raise _CheckpointMismatch(
                "台帳がチェックポイントと一致しない")
    rows, head, _end, tail_ts = _scan_chain_from(
        fd, now, start_offset=fields["byte_offset"],
        start_rows=fields["rows"],
        start_prev_hash=fields["head_hash"],
        start_prev_ts=last_ts)
    return rows, head, tail_ts if tail_ts is not None else last_ts


def _prev_hash_with_checkpoint(fd: int, checkpoint_path, raw_key,
                               now: datetime) -> tuple:
    """append の追記前確認。使えるチェックポイントが無ければ全走査。

    (head, 末尾ts) を返す。
    """
    fields, status = _read_verified_checkpoint(
        checkpoint_path, raw_key, now)
    if status != "ok":
        return _chain_prev_hash(fd, now)
    _rows, head, last_ts = _verify_tail_from_checkpoint(
        fd, fields, now)
    return head, last_ts


def verify_fast(path: str = DEFAULT_LEDGER,
                checkpoint_path: str = DEFAULT_VERIFIED_CHECKPOINT,
                *, key, now: datetime = None) -> dict:
    """検証済みチェックポイント経由で台帳を検証する。読み取り専用。

    MAC の正しいチェックポイントがあれば境界行の一致確認と
    尾部の厳密走査だけで答え、mode="checkpoint" と実際に
    走査した行数 scanned_rows を返す。チェックポイントが
    無い・壊れている・MAC が合わない場合は従来の全走査へ
    落ち、mode="full_scan" と checkpoint_status を返す
    (検証を省略して通すことはしない)。MAC が正しいのに
    台帳と食い違う場合 (末尾削除・固定後の末尾改変・実体の
    差し替え) は ok=False で、全走査の結果で上書きしない。
    """
    raw_key = _checkpoint_key_bytes(key)
    if now is None:
        now = datetime.now(JST).replace(microsecond=0)
    elif not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError(
            f"検証の日時が不正 ({type(now).__name__})")
    else:
        now = now.astimezone(JST).replace(microsecond=0)
    fields, status = _read_verified_checkpoint(
        checkpoint_path, raw_key, now)
    if status != "ok":
        ok, rows, head, broken_at, reason, _records = _strict_chain(
            path, now)
        return {"ok": ok, "rows": rows, "head_hash": head,
                "broken_at": broken_at, "reason": reason,
                "mode": "full_scan", "checkpoint_status": status,
                "checkpoint_rows": None,
                "scanned_rows": rows if ok else broken_at}
    result = {"mode": "checkpoint", "checkpoint_status": "ok",
              "checkpoint_rows": fields["rows"]}
    try:
        plain = _recordable_path(path)
    except ValueError:
        return {**result, "ok": False, "rows": 0, "head_hash": None,
                "broken_at": None, "reason": "台帳の記録先が不正",
                "scanned_rows": 0}
    if not os.path.lexists(plain):
        if fields["rows"] == 0:
            return {**result, "ok": True, "rows": 0,
                    "head_hash": "genesis:empty", "broken_at": None,
                    "reason": "", "scanned_rows": 0}
        return {**result, "ok": False, "rows": 0, "head_hash": None,
                "broken_at": None,
                "reason": "台帳がチェックポイントと一致しない",
                "scanned_rows": 0}
    try:
        fd = os.open(plain, os.O_RDONLY
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        return {**result, "ok": False, "rows": 0, "head_hash": None,
                "broken_at": None,
                "reason": f"台帳を読めない ({type(exc).__name__})",
                "scanned_rows": 0}
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return {**result, "ok": False, "rows": 0,
                    "head_hash": None, "broken_at": None,
                    "reason": "台帳の記録先が通常ファイルでない",
                    "scanned_rows": 0}
        lock_shared(fd)
        try:
            rows, head, _last_ts = _verify_tail_from_checkpoint(
            fd, fields, now)
        except _CheckpointMismatch:
            return {**result, "ok": False, "rows": fields["rows"],
                    "head_hash": None, "broken_at": None,
                    "reason": "台帳がチェックポイントと一致しない",
                    "scanned_rows": 0}
        except _BrokenChain as exc:
            return {**result, "ok": False, "rows": exc.index,
                    "head_hash": None, "broken_at": exc.index,
                    "reason": "台帳が壊れている",
                    "scanned_rows": exc.index - fields["rows"]}
        finally:
            unlock(fd)
        return {**result, "ok": True, "rows": rows,
                "head_hash": head, "broken_at": None, "reason": "",
                "scanned_rows": rows - fields["rows"]}
    except OSError as exc:
        return {**result, "ok": False, "rows": 0, "head_hash": None,
                "broken_at": None,
                "reason": f"台帳を読めない ({type(exc).__name__})",
                "scanned_rows": 0}
    finally:
        os.close(fd)


def _read_checkpoint_key_file(plain: str, *, tighten: bool = True) -> bytes:
    """既存の鍵ファイルを読む。緩い権限は 0600 へ締めてから読む。

    tighten=False は読み取り専用の状態確認用で、権限も含め
    何も書き換えない。

    鍵の中身は例外文にも戻り値以外にも出さない。シンボリック
    リンク越し・通常ファイルでない・短い/形が違う鍵は止める
    (黙って新しい鍵を作ると既存 checkpoint が検証できなくなる)。
    """
    fd = os.open(plain, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("チェックポイントの鍵が通常ファイルでない")
        if tighten and not _WINDOWS and stat.S_IMODE(st.st_mode) != 0o600:
            restrict_file_mode(fd, 0o600)
        raw = os.read(fd, 4096)
    finally:
        os.close(fd)
    try:
        key = bytes.fromhex(raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError):
        raise ValueError("チェックポイントの鍵の形が不正") from None
    return _checkpoint_key_bytes(key)


def load_or_create_checkpoint_key(path: str = DEFAULT_CHECKPOINT_KEY):
    """鍵ファイル (既定 data/checkpoint.key、0600) を読む/作る。

    戻り値は (key_bytes, created)。新規作成は排他作成で 32 バイト
    乱数を hex で置き、親は 0700 で作る。既存があれば作り直さない。
    鍵そのものは呼び出し側が台帳・ログへ残してはならない。
    """
    try:
        plain = _recordable_path(path)
    except ValueError:
        raise ValueError("チェックポイントの鍵の置き場が不正") from None
    if os.path.lexists(plain):
        return _read_checkpoint_key_file(plain), False
    parent = os.path.dirname(plain)
    _check_dirs_not_other_writable(
        _ancestor_dirs(parent)
        + _ancestor_dirs(os.path.realpath(parent)))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    key = secrets.token_bytes(32)
    try:
        fd = os.open(plain, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return _read_checkpoint_key_file(plain), False
    try:
        restrict_file_mode(fd, 0o600)
        view = memoryview((key.hex() + "\n").encode("ascii"))
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dirs([parent])
    return key, True


def checkpoint_paths_for(path: str = DEFAULT_LEDGER) -> tuple:
    """台帳ごとの (検証済みチェックポイント, 鍵) の置き場を返す。

    既定台帳は従来の data/ 配下の固定名。それ以外の台帳は台帳名へ
    接尾辞を付けた隣のファイルにし、同じディレクトリの別台帳の
    チェックポイントを取り違えて追記を止める形を作らない。
    """
    plain = _recordable_path(path)
    if plain == _recordable_path(DEFAULT_LEDGER):
        return DEFAULT_VERIFIED_CHECKPOINT, DEFAULT_CHECKPOINT_KEY
    return (plain + ".verified-checkpoint.json",
            plain + ".checkpoint.key")


def checkpoint_kwargs_for(path: str = DEFAULT_LEDGER) -> dict:
    """append へ渡すチェックポイント引数を、使える場合だけ返す。

    チェックポイントと鍵の両方が既にあるときだけ
    {verified_checkpoint_path, checkpoint_key} を返し、無ければ
    空 dict (append は従来の全走査)。ここでは何も作らない:
    鍵やチェックポイントの新規作成は定期固定側の明示実行に限る。
    鍵が読めない・形が違う場合も空 dict で全走査へ落ちるため、
    検証を省略して通すことはない。MAC が正しいのに台帳と
    食い違う場合は append 側が書かずに止める (fail-closed)。
    鍵の中身は戻り値以外に出さない。
    """
    try:
        checkpoint_path, key_path = checkpoint_paths_for(path)
        if not os.path.lexists(checkpoint_path) \
                or not os.path.lexists(key_path):
            return {}
        key = _read_checkpoint_key_file(key_path, tighten=False)
    except Exception:
        return {}
    return {"verified_checkpoint_path": checkpoint_path,
            "checkpoint_key": key}


def run_periodic_checkpoint(path: str = DEFAULT_LEDGER,
                            checkpoint_path: str = DEFAULT_CHECKPOINTS,
                            verified_checkpoint_path: str =
                            DEFAULT_VERIFIED_CHECKPOINT,
                            key_path: str = DEFAULT_CHECKPOINT_KEY,
                            *, min_interval_seconds: float = 3600,
                            now: datetime = None) -> dict:
    """定期実行から呼ぶ1回分。間隔内なら何も書かず due=False。

    due の条件は verified checkpoint が無い/読めない/鍵で確かめ
    られない、または前回固定から min_interval_seconds 以上。
    due なら record_checkpoint (履歴) と write_verified_checkpoint
    (MAC 付き固定) の両方を回す。壊れた台帳ではどちらも進めず
    止める (鍵の新規作成も台帳確認の後)。外部送信はしない。
    実台帳への適用は、呼び出し側 (CLI の明示実行や定期登録) が
    本人の承認を得てから行う。
    """
    if isinstance(min_interval_seconds, bool) or not isinstance(
            min_interval_seconds, (int, float)) or not math.isfinite(
            float(min_interval_seconds)) or min_interval_seconds < 0:
        raise ValueError("チェックポイントの間隔が不正")
    if now is None:
        now = datetime.now(JST).replace(microsecond=0)
    elif not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError(
            f"チェックポイントの日時が不正 ({type(now).__name__})")
    else:
        now = now.astimezone(JST).replace(microsecond=0)
    key = None
    try:
        key_plain = _recordable_path(key_path)
    except ValueError:
        raise ValueError("チェックポイントの鍵の置き場が不正") from None
    if os.path.lexists(key_plain):
        key = _read_checkpoint_key_file(key_plain)
    fields, status = (None, "missing") if key is None else \
        _read_verified_checkpoint(verified_checkpoint_path, key, now)
    if fields is not None:
        created = datetime.fromisoformat(fields["created_at"])
        age = (now - created).total_seconds()
        if age < float(min_interval_seconds):
            return {"due": False, "recorded": False,
                    "rows": fields["rows"],
                    "checkpoint_status": status,
                    "age_seconds": age, "key_created": False}
    history = record_checkpoint(path, checkpoint_path, now=now)
    key_created = False
    if key is None:
        key, key_created = load_or_create_checkpoint_key(key_path)
    verified = write_verified_checkpoint(
        path, verified_checkpoint_path, key=key, now=now)
    return {"due": True, "recorded": history["recorded"],
            "rows": verified["rows"],
            "checkpoints": history["checkpoints"],
            "checkpoint_status": status,
            "age_seconds": None, "key_created": key_created}


def _key_permission_material(status: dict) -> dict:
    """鍵権限の判断材料。読み取り専用で、変更は承認後に限る。

    0600 でない鍵は、グループ・他者への露出の有無と実モードを
    分けて示す。固定を実行すると締め直しも起きるため、その作用を
    含む承認が無い間は固定を止める理由になる。due でない間も
    次回固定の承認へ含める判断が要ることを示し、ここでは締めない。
    鍵の中身・置き場は含めない。
    """
    present = bool(status.get("key_present"))
    mode_octal = status.get("key_mode_octal")
    mode = int(mode_octal, 8) if mode_octal else None
    loose = bool(mode is not None and mode & 0o077)
    tightening_needed = bool(present and mode is not None
                             and mode != 0o600)
    exposure = []
    for bit, label in ((0o040, "グループ読み取り"),
                       (0o020, "グループ書き込み"),
                       (0o010, "グループ実行"),
                       (0o004, "他者読み取り"),
                       (0o002, "他者書き込み"),
                       (0o001, "他者実行")):
        if mode is not None and mode & bit:
            exposure.append(label)
    if not present:
        decision = "鍵が無いため、固定の承認には0600での新規作成を含める判断が要る"
        if status.get("checkpoint_status") == "key_missing":
            decision += ("。既存の固定は元の鍵が無いため検証できず、"
                         "新しい鍵の固定で置き換わる点も含める")
        held_reason = ("固定を実行すると鍵ファイルの新規作成も起きるため、"
                       "その作用を含む承認が無い間は固定を止める")
    elif mode is None and _WINDOWS:
        decision = ("Windowsでは鍵の権限ビットを判定材料にしないため、"
                    "0600へ締め直す判断は要らない (ACLは未確認)")
        held_reason = None
    elif mode is None:
        decision = "鍵の権限を測れないため、通常ファイルかどうかを含む切り分けが先"
        held_reason = "鍵の状態が確定しない間は固定を止める"
    elif tightening_needed and loose:
        decision = (f"鍵権限{mode_octal}は0600でなく"
                    f"{'・'.join(exposure)}が開いているため、"
                    "0600へ締め直す判断が要る")
        held_reason = ("固定を実行すると鍵権限の締め直しも起きるため、"
                       "その作用を含む承認が無い間は固定を止める")
    elif tightening_needed:
        decision = (f"鍵権限{mode_octal}はグループ・他者へ開いていないが"
                    "0600でないため、0600へそろえる判断が要る")
        held_reason = ("固定を実行すると鍵権限の0600化も起きるため、"
                       "その作用を含む承認が無い間は固定を止める")
    else:
        decision = "鍵権限は0600で、締め直しの判断は要らない"
        held_reason = None
    if tightening_needed and not status.get("due"):
        decision += "。次回dueの固定承認へ含めるか、それより前に単独で締めるかは本人の判断"
    return {"present": present, "mode_octal": mode_octal,
            "required_mode_octal": "0600",
            "is_required_mode": bool(present and mode == 0o600),
            "loose": loose, "exposure": exposure,
            "tightening_needed": tightening_needed,
            "approval_required_for_tightening": tightening_needed,
            "creation_needed": not present,
            "approval_required_for_creation": not present,
            "created": False,
            "decision": decision, "fix_held_reason": held_reason,
            "read_only": True, "changed": False}


def _checkpoint_approval_draft(status: dict) -> dict:
    """due の固定を本人が判断するための材料と承認文の形。

    実行はしない。固定できない状態 (鍵が壊れている・台帳の
    チェーン不一致) では承認文を出さず、先に要る判断を示す。
    鍵の中身・置き場・台帳の中身は含めない。
    """
    material = {
        "checkpoint_status": status["checkpoint_status"],
        "previous_rows": status["rows"],
        "current_rows": status["current_rows"],
        "ledger_ok": status["ledger_ok"],
        "created_at": status["created_at"],
        "age_seconds": status["age_seconds"],
        "min_interval_seconds": status["min_interval_seconds"],
        "key_present": status["key_present"],
        "key_permissions_loose": status["key_permissions_loose"],
        "key_mode_octal": status.get("key_mode_octal"),
        "key_permission": status.get("key_permission")
        or _key_permission_material(status),
        "fixable": status["fixable"],
        "unpinned_rows": (status.get("unpinned_tail") or {}).get("rows"),
        "unpinned_reason": (status.get("unpinned_tail") or {}).get(
            "reason"),
    }
    effects = ["台帳を厳密検証してから履歴チェックポイントと"
               "MAC付き固定を1回だけ書く",
               "台帳自体は変更せず、外部送信・定期登録はしない"]
    if not status["key_present"]:
        effects.append("鍵ファイルが無いため0600で新規作成する")
        if status["checkpoint_status"] == "key_missing":
            effects.append("既存の固定は元の鍵が無いため検証できず、"
                           "新しい鍵の固定で置き換わる")
    elif material["key_permission"]["tightening_needed"]:
        effects.append(
            f"鍵ファイル権限{material['key_mode_octal']}を"
            "0600へ締め直す")
    if status["checkpoint_status"] in ("malformed", "bad_mac"):
        effects.append("読めない・鍵で確かめられない既存の固定は"
                       "新しい固定で置き換わる")
    blocker = None
    if not status["fixable"]:
        blocker = ("鍵ファイルが壊れているため、承認しても固定は"
                   "止まる。鍵の復旧か作り直しの判断が先")
    elif status["ledger_ok"] is False:
        blocker = ("台帳のチェーンが一致しないため、承認しても固定は"
                   "止まる。台帳の不一致の切り分けが先")
    # 未固定尾部と前回固定からの経過を、判断材料・承認文・
    # 1画面要約の3か所で同じ言い方にそろえる。差や経過が
    # 測れないときは数字を作らず未測定と明記する (有効な
    # 前回固定が無い場合の全行未固定だけは数として出す)。
    unpinned = material["unpinned_rows"]
    if unpinned is not None:
        tail_part = f"未固定の尾部{unpinned}行"
    else:
        tail_part = "未固定の尾部は未測定"
    age = status["age_seconds"]
    if age is not None:
        age_part = (f"前回固定{status['rows']}行から"
                    f"{age:.0f}秒経過")
    elif status["checkpoint_status"] == "missing":
        age_part = "前回固定なし"
    else:
        age_part = "前回固定からの経過は未測定"
    current = status["current_rows"]
    one_screen_summary = (
        "固定の判断材料 (1画面): "
        + (f"現在の台帳{current}行" if current is not None
           else "現在の台帳は行数未測定")
        + f"、{tail_part}、{age_part}"
        + "、チェーン" + ("一致" if status["ledger_ok"]
                           else "不一致" if status["ledger_ok"] is False
                           else "未測定")
        + "、鍵" + ("あり" if status["key_present"]
                    else "なし (0600で新規作成要)")
        + (f" (権限{material['key_mode_octal']}、0600へ締め直し要)"
           if material["key_permission"]["tightening_needed"] else
           f" (権限{material['key_mode_octal']})"
           if material["key_mode_octal"] else "")
        + ("、鍵作成と固定は1回の承認で判断"
           + ("し、検証できない既存の固定は新しい鍵の固定で置き換わる"
              if status["checkpoint_status"] == "key_missing" else "")
           if not status["key_present"] else "")
        + "。")
    approval_text = None
    if blocker is None:
        rows = status["current_rows"]
        rows_part = (f"現在の台帳{rows}行" if rows is not None
                     else "現在の台帳")
        approval_text = (
            f"台帳チェックポイントを1回だけ固定してよい。"
            f"{rows_part} ({tail_part}、{age_part}) を"
            "厳密検証した上で履歴とMAC付き固定を書き、"
            + ("鍵作成と固定を1回の承認とし、鍵は0600で新規作成してよい。"
               + ("検証できない既存の固定が新しい鍵の固定で"
                  "置き換わる点も含める。"
                  if status["checkpoint_status"] == "key_missing"
                  else "")
               if not status["key_present"] else
               f"鍵権限{material['key_mode_octal']}を"
               "0600へ締め直してよい。"
               if material["key_permission"]["tightening_needed"]
               else
               "既存の鍵をそのまま使う。")
            + "外部送信と定期登録はしない。")
    # 鍵不在かつ due では、鍵作成だけ・固定だけの承認に割らず、
    # 1回の承認で判断する範囲を機械可読にも1つに束ねる。
    # チェーン不一致等で承認文を出せない間は can_approve=False
    # とし、範囲の提示だけで作成・固定へ進めない。
    combined_approval = None
    if not status["key_present"]:
        replaces = status["checkpoint_status"] == "key_missing"
        combined_approval = {
            "single_approval": True,
            "covers": ["checkpoint_key_creation_0600",
                       "checkpoint_fix"]
            + (["replace_unverifiable_checkpoint"] if replaces
               else []),
            "key_creation": {"needed": True,
                             "required_mode_octal": "0600",
                             "created": False},
            "checkpoint_fix": {"due": True, "executed": False,
                               "current_rows": status["current_rows"],
                               "unpinned_rows": unpinned},
            "replaces_unverifiable_checkpoint": replaces,
            "can_approve": blocker is None,
            "blocker": blocker,
            "approval_text": approval_text,
            "decision": ("鍵の0600新規作成と台帳固定"
                         + ("、検証できない既存固定の置き換え"
                            if replaces else "")
                         + "を1回の承認で判断する"),
            "read_only": True, "executed": False}
    return {"approval_required": True, "executed": False,
            "combined_approval": combined_approval,
            "decision_material": material,
            "one_screen_summary": one_screen_summary,
            "effects": effects,
            "blocker": blocker, "approval_text": approval_text,
            "not_doing": ["この表示だけでは固定しない",
                          "承認文を送る・定期登録する"]}


def _unpinned_tail(result: dict, ledger_path, fields) -> dict:
    """現在行数と前回固定行数の差 (未固定の尾部)。読み取り専用。

    差が意味を持つときだけ rows を出す。台帳未指定・チェーン
    不一致・台帳が固定より短い・固定した接頭辞と現在の台帳が
    合わない場合は rows=None で理由だけを返す (負の差や、別の
    台帳に対する差を未固定行数として見せない)。有効な前回固定
    が無い場合は現在の全行が未固定として数える。
    """
    tail = {"rows": None, "current_rows": result["current_rows"],
            "previous_rows": result["rows"], "reason": None,
            "read_only": True}
    if ledger_path is None:
        return {**tail, "reason": "ledger_not_specified"}
    if result["ledger_ok"] is not True:
        return {**tail, "current_rows": None,
                "reason": "chain_mismatch"}
    current = result["current_rows"]
    if result["rows"] is None:
        return {**tail, "rows": current,
                "reason": "no_valid_checkpoint"}
    if current < result["rows"]:
        return {**tail, "reason": "ledger_shorter_than_checkpoint"}
    if fields is not None and fields["byte_offset"] > 0:
        try:
            # 確認後に台帳が FIFO へ差し替えられると素の open は
            # 書き手待ちで戻らないため、O_NONBLOCK で開いて
            # 通常ファイルか確かめてから接頭辞を読む
            fd = os.open(ledger_path, os.O_RDONLY
                         | getattr(os, "O_NONBLOCK", 0))
            try:
                info = os.fstat(fd)
                matches = stat.S_ISREG(info.st_mode) and \
                    info.st_size >= \
                    fields["byte_offset"] and hmac.compare_digest(
                        _prefix_sha256(fd, fields["byte_offset"]),
                        fields["prefix_sha256"])
            finally:
                os.close(fd)
        except (OSError, ValueError, TypeError, _CheckpointMismatch):
            matches = False
        if not matches:
            return {**tail, "reason": "checkpoint_prefix_mismatch"}
    return {**tail, "rows": current - result["rows"]}


def checkpoint_status(verified_checkpoint_path: str =
                      DEFAULT_VERIFIED_CHECKPOINT,
                      key_path: str = DEFAULT_CHECKPOINT_KEY,
                      *, min_interval_seconds: float = 3600,
                      now: datetime = None,
                      ledger_path: str = None) -> dict:
    """前回固定の状態を読み取り専用で返す。何も書かない。

    鍵・checkpoint の新規作成も、緩い鍵権限の締め直しもしない
    (締め直しは固定を実行する側の仕事)。due は run_periodic_
    checkpoint と同じ条件 (有効な固定が無い、または間隔経過)。
    鍵が壊れている場合は due でも fixable=False で、固定を実行
    しても止まることを先に示す。鍵の中身・記録先は返さない。
    due のときは判断材料と承認文の形 (approval_draft) を付け、
    ledger_path を渡せば現在の台帳行数とチェーン一致も材料に
    入れる (どちらも未指定なら未測定)。未固定の尾部
    (unpinned_tail) は現在行数と前回固定行数の差で、台帳が
    固定より短い・チェーン不一致・接頭辞不一致では差を出さず
    理由だけを返す。鍵権限 (key_permission) は実モード・露出・
    締め直しの判断・その作用を含む承認が無い間は固定を止める
    理由を due でない間も読み取り専用で示す。due でないときは
    次に固定判断が要る時刻 (next_due_at / next_due) と残り秒数
    も示す。due のとき・有効な前回固定が無いときは時刻を作らず
    None にする。実台帳の固定そのものは本人の承認後に別途行う。
    """
    if isinstance(min_interval_seconds, bool) or not isinstance(
            min_interval_seconds, (int, float)):
        raise ValueError("チェックポイントの間隔が不正")
    try:
        interval = float(min_interval_seconds)
    except OverflowError:
        raise ValueError("チェックポイントの間隔が不正") from None
    if not math.isfinite(interval) or interval < 0:
        raise ValueError("チェックポイントの間隔が不正")
    if now is None:
        now = datetime.now(JST).replace(microsecond=0)
    elif not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError(
            f"チェックポイントの日時が不正 ({type(now).__name__})")
    else:
        now = now.astimezone(JST).replace(microsecond=0)
    try:
        key_plain = _recordable_path(key_path)
    except ValueError:
        raise ValueError("チェックポイントの鍵の置き場が不正") from None
    base = {"rows": None, "created_at": None, "age_seconds": None,
            "min_interval_seconds": interval, "due": True,
            "next_due_in_seconds": 0.0, "next_due_at": None,
            "next_due": None, "fixable": True,
            "key_present": False, "key_permissions_loose": False,
            "key_mode_octal": None, "key_permission": None,
            "current_rows": None, "ledger_ok": None,
            "unpinned_tail": None, "approval_draft": None}
    if ledger_path is not None:
        ok, rows, _head, _broken, _reason, _records = \
            _strict_chain(ledger_path, now)
        base["ledger_ok"] = ok
        base["current_rows"] = rows if ok else None

    def finish(result, fields=None):
        result = {**result, "unpinned_tail": _unpinned_tail(
            result, ledger_path, fields)}
        result = {**result,
                  "key_permission": _key_permission_material(result)}
        if result["due"]:
            result = {**result,
                      "approval_draft": _checkpoint_approval_draft(result)}
        return result
    if not os.path.lexists(key_plain):
        try:
            cp_plain = _recordable_path(verified_checkpoint_path)
            cp_present = os.path.lexists(cp_plain)
        except ValueError:
            cp_present = True
        return finish({**base, "checkpoint_status":
                "key_missing" if cp_present else "missing"})
    base["key_present"] = True
    try:
        key_stat = os.lstat(key_plain)
        if stat.S_ISREG(key_stat.st_mode) and not _WINDOWS:
            key_mode = stat.S_IMODE(key_stat.st_mode)
            base["key_mode_octal"] = f"{key_mode:04o}"
            base["key_permissions_loose"] = bool(key_mode & 0o077)
        key = _read_checkpoint_key_file(key_plain, tighten=False)
    except (ValueError, OSError):
        return finish({**base, "checkpoint_status": "key_invalid",
                "fixable": False})
    fields, status = _read_verified_checkpoint(
        verified_checkpoint_path, key, now)
    if fields is None:
        return finish({**base, "checkpoint_status": status})
    created = datetime.fromisoformat(fields["created_at"])
    age = (now - created).total_seconds()
    due = age >= interval
    next_due_at = None
    next_due = None
    if not due:
        # 次回判断時刻は前回固定 + 間隔。残りは now との差で、
        # interval - age と一致する。ここでは固定も鍵変更もしない。
        at = (created + timedelta(seconds=interval)).astimezone(JST)
        next_due_at = at.isoformat()
        next_due = {
            "at": next_due_at,
            "in_seconds": interval - age,
            "read_only": True,
            "approval_required_for_fix": True,
            "executed": False,
            "note": ("この時刻までは固定判断は不要。時刻を過ぎたら "
                     "--status で読み直して判断し、固定は承認後に"
                     "本人が行う"),
        }
    return finish({**base, "checkpoint_status": status,
            "rows": fields["rows"],
            "created_at": fields["created_at"],
            "age_seconds": age, "due": due,
            "next_due_in_seconds": 0.0 if due else interval - age,
            "next_due_at": next_due_at, "next_due": next_due},
            fields=fields)
