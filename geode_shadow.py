"""Pure-C GEODE shadow embedder + int8 shadow vector index.

Zero PyTorch / transformers dependency: drives `libgeode_embed_judge.so` via
`ctypes` and `tokenizer.json` via `tokenizers.Tokenizer`.
Maintains an isolated `int8` shadow index outside the live MiniLM
`vector_index/` files, which are never modified.
"""
from __future__ import annotations

import ctypes
import datetime as _dt
import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import numpy as np

GEODE_MODEL_ID = "geode-embed-v2"
GEODE_BUNDLE_ENV = "ASTHENOS_GEODE_BUNDLE"
GEODE_MODE_ENV = "ASTHENOS_GEODE_MODE"
GEODE_SHADOW_DIR_ENV = "ASTHENOS_GEODE_SHADOW_DIR"

DEFAULT_GEODE_BUNDLE = Path.home() / ".local" / "share" / "asthenos" / "geode_embed_v2_cand"
DEFAULT_SHADOW_INDEX_DIR = Path.home() / ".local" / "share" / "asthenos" / "geode_shadow_index"

QUERY_PREFIX = "<|qry|>"
DOC_PREFIX = "<|emb|>"
EOT_TOKEN = "<|eot|>"
MAX_QUERY_TOKENS = 96
MAX_DOC_TOKENS = 192
VALID_GEODE_MODES = ("off", "shadow", "primary")

_ENGINE_LOCK = threading.Lock()
_ENGINE: Optional["_GeodeCEngine"] = None

_MATRIX_LOCK = threading.Lock()
_MATRIX_CACHE: Dict[str, Tuple[int, np.ndarray, Dict[int, Tuple[str, str]]]] = {}


def geode_mode() -> str:
    val = os.environ.get(GEODE_MODE_ENV, "off").strip().lower()
    return val if val in VALID_GEODE_MODES else "off"


def resolve_bundle_dir(bundle_dir: str | Path | None = None) -> Path:
    if bundle_dir is not None:
        return Path(bundle_dir)
    env_val = os.environ.get(GEODE_BUNDLE_ENV, "").strip()
    return Path(env_val) if env_val else DEFAULT_GEODE_BUNDLE


def resolve_shadow_index_dir(index_dir: str | Path | None = None) -> Path:
    if index_dir is not None:
        return Path(index_dir)
    env_val = os.environ.get(GEODE_SHADOW_DIR_ENV, "").strip()
    return Path(env_val) if env_val else DEFAULT_SHADOW_INDEX_DIR


def is_available(bundle_dir: str | Path | None = None) -> bool:
    bdir = resolve_bundle_dir(bundle_dir)
    required = ("libgeode_embed_judge.so", "weights_v2.bin", "geode_extras.bin", "tokenizer.json")
    return all((bdir / name).is_file() for name in required)


class _GeodeCEngine:
    def __init__(self, bundle_dir: Path) -> None:
        from tokenizers import Tokenizer

        so_path = bundle_dir / "libgeode_embed_judge.so"
        tok_path = bundle_dir / "tokenizer.json"
        if not so_path.is_file():
            raise FileNotFoundError(f"missing C runtime library: {so_path}")
        if not tok_path.is_file():
            raise FileNotFoundError(f"missing tokenizer: {tok_path}")

        self.bundle_dir = bundle_dir
        self._lib = ctypes.CDLL(str(so_path))
        self._lib.geode_ej_load.argtypes = [ctypes.c_char_p]
        self._lib.geode_ej_load.restype = ctypes.c_void_p
        self._lib.geode_ej_free.argtypes = [ctypes.c_void_p]
        self._lib.geode_ej_d_model.argtypes = [ctypes.c_void_p]
        self._lib.geode_ej_d_model.restype = ctypes.c_int
        self._lib.geode_ej_forward.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_int32),
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_float),
            ctypes.POINTER(ctypes.c_float),
        ]
        self._lib.geode_ej_forward.restype = ctypes.c_int

        self._ctx = self._lib.geode_ej_load(str(bundle_dir).encode("utf-8"))
        if not self._ctx:
            raise RuntimeError(f"geode_ej_load failed for bundle {bundle_dir}")

        self.dim = int(self._lib.geode_ej_d_model(self._ctx))
        self._tok = Tokenizer.from_file(str(tok_path))
        self._qry_pid = self._tok.token_to_id(QUERY_PREFIX)
        self._doc_pid = self._tok.token_to_id(DOC_PREFIX)
        self._eot_id = self._tok.token_to_id(EOT_TOKEN)
        if self._eot_id is None:
            self._eot_id = int(self._tok.get_vocab_size()) - 1
        self._fwd_lock = threading.Lock()

    def encode_one(self, text: str, *, is_query: bool) -> np.ndarray:
        pid = self._qry_pid if is_query else self._doc_pid
        max_seq = MAX_QUERY_TOKENS if is_query else MAX_DOC_TOKENS
        body_ids = list(self._tok.encode(text).ids)[: max(1, max_seq - 2)]
        ids = ([pid] if pid is not None else []) + body_ids + [int(self._eot_id)]
        c_ids = (ctypes.c_int32 * len(ids))(*ids)
        out_buf = (ctypes.c_float * self.dim)()
        with self._fwd_lock:
            rc = self._lib.geode_ej_forward(self._ctx, c_ids, len(ids), out_buf, None)
        if rc != 0:
            raise RuntimeError(f"geode_ej_forward returned {rc}")
        return np.ctypeslib.as_array(out_buf).copy()

    def close(self) -> None:
        if getattr(self, "_ctx", None):
            self._lib.geode_ej_free(self._ctx)
            self._ctx = None


def _get_engine(bundle_dir: str | Path | None = None) -> _GeodeCEngine:
    global _ENGINE
    bdir = resolve_bundle_dir(bundle_dir)
    if _ENGINE is not None and _ENGINE.bundle_dir == bdir:
        return _ENGINE
    with _ENGINE_LOCK:
        if _ENGINE is not None and _ENGINE.bundle_dir == bdir:
            return _ENGINE
        if _ENGINE is not None:
            _ENGINE.close()
        _ENGINE = _GeodeCEngine(bdir)
        return _ENGINE


def warm(bundle_dir: str | Path | None = None) -> bool:
    if not is_available(bundle_dir):
        return False
    try:
        _get_engine(bundle_dir)
        return True
    except Exception:
        return False


def embed_texts(
    texts: Iterable[str],
    *,
    is_query: bool = False,
    bundle_dir: str | Path | None = None,
) -> np.ndarray:
    eng = _get_engine(bundle_dir)
    items = list(texts)
    if not items:
        return np.zeros((0, eng.dim), dtype=np.float32)
    out = np.empty((len(items), eng.dim), dtype=np.float32)
    for idx, txt in enumerate(items):
        out[idx] = eng.encode_one(txt, is_query=is_query)
    return out


def quantize_i8(vecs: np.ndarray) -> np.ndarray:
    return np.clip(np.round(vecs * 127.0), -128, 127).astype(np.int8)


def dequantize_i8_renorm(vecs: np.ndarray) -> np.ndarray:
    if vecs.dtype != np.int8:
        return vecs.astype(np.float32, copy=False)
    arr = vecs.astype(np.float32) / 127.0
    norms = np.linalg.norm(arr, axis=1, keepdims=True)
    return arr / np.maximum(norms, 1e-8)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _load_node_text(path: Path) -> Tuple[str, str]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    title = path.stem
    desc = ""
    body = raw
    if raw.startswith("---"):
        end = raw.find("\n---", 3)
        if end != -1:
            fm = raw[3:end]
            body = raw[end + 4 :].lstrip()
            for line in fm.splitlines():
                if line.startswith("name:"):
                    title = line.split(":", 1)[1].strip()
                elif line.startswith("description:"):
                    desc = line.split(":", 1)[1].strip()
    doc_text = f"{title}\n{desc}\n{body[:900]}".strip()
    return title, doc_text


def _live_tombstones(memory_dir: Path) -> set[str]:
    man_p = memory_dir / "vector_index" / "manifest.json"
    if not man_p.is_file():
        return set()
    try:
        entries = json.loads(man_p.read_text(encoding="utf-8")).get("entries", {})
        return {k for k, v in entries.items() if isinstance(v, dict) and v.get("tombstoned")}
    except Exception:
        return set()


def shadow_index_ready(index_dir: str | Path | None = None) -> bool:
    idir = resolve_shadow_index_dir(index_dir)
    return (idir / "embeddings_i8.npy").is_file() and (idir / "manifest.json").is_file()


def build_shadow_index(
    memory_dir: Path,
    *,
    index_dir: str | Path | None = None,
    bundle_dir: str | Path | None = None,
    rebuild: bool = False,
) -> Dict[str, Any]:
    """Build or incrementally update the int8 pure-C GEODE shadow index."""
    t0 = time.perf_counter()
    nodes_dir = memory_dir / "nodes"
    idir = resolve_shadow_index_dir(index_dir)
    idir.mkdir(parents=True, exist_ok=True)
    emb_path = idir / "embeddings_i8.npy"
    man_path = idir / "manifest.json"

    bdir = resolve_bundle_dir(bundle_dir)
    prev_entries: Dict[str, Any] = {}
    prev_emb: Optional[np.ndarray] = None
    if not rebuild and man_path.is_file() and emb_path.is_file():
        try:
            prev_man = json.loads(man_path.read_text(encoding="utf-8"))
            if (
                prev_man.get("model_id") == GEODE_MODEL_ID
                and prev_man.get("bundle_dir") == str(bdir)
            ):
                prev_entries = prev_man.get("entries", {})
                prev_emb = np.load(emb_path)
        except Exception:
            prev_entries = {}
            prev_emb = None

    nodes = sorted(nodes_dir.glob("*.md"))
    loaded: List[Tuple[Path, str, str]] = []
    for p in nodes:
        try:
            loaded.append((p, *_load_node_text(p)))
        except FileNotFoundError:
            continue

    eng = _get_engine(bdir)
    n = len(loaded)
    out_i8 = np.empty((n, eng.dim), dtype=np.int8)
    new_entries: Dict[str, Dict[str, Any]] = {}
    embedded_count = 0
    cached_count = 0

    for i, (p, title, content) in enumerate(loaded):
        rel = p.name
        sig = _sha256(content)
        new_entries[rel] = {"sha256": sig, "title": title, "row": i}
        prev = prev_entries.get(rel)
        if (
            prev is not None
            and prev.get("sha256") == sig
            and prev_emb is not None
            and isinstance(prev.get("row"), int)
            and 0 <= prev["row"] < prev_emb.shape[0]
        ):
            out_i8[i] = prev_emb[prev["row"]]
            cached_count += 1
        else:
            vec = eng.encode_one(content, is_query=False)
            out_i8[i] = quantize_i8(vec)
            embedded_count += 1

    tmp_emb = idir / "embeddings_i8.tmp.npy"
    np.save(tmp_emb, out_i8)
    tmp_emb.replace(emb_path)

    man_out = {
        "model_id": GEODE_MODEL_ID,
        "embed_model": GEODE_MODEL_ID,
        "bundle_dir": str(bdir),
        "storage_dtype": "int8",
        "dim": int(eng.dim),
        "built_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "build_s": round(time.perf_counter() - t0, 3),
        "node_count": n,
        "embedded_count": embedded_count,
        "cached_count": cached_count,
        "entries": new_entries,
    }
    tmp_man = idir / "manifest.tmp.json"
    tmp_man.write_text(json.dumps(man_out, indent=2), encoding="utf-8")
    tmp_man.replace(man_path)

    with _MATRIX_LOCK:
        _MATRIX_CACHE.pop(str(idir), None)

    return man_out


def _load_cached_matrix(
    index_dir: Path,
) -> Tuple[np.ndarray, Dict[int, Tuple[str, str]]]:
    man_path = index_dir / "manifest.json"
    emb_path = index_dir / "embeddings_i8.npy"
    if not man_path.is_file() or not emb_path.is_file():
        raise FileNotFoundError(f"shadow geode index missing at {index_dir}")

    mtime_ns = man_path.stat().st_mtime_ns
    cache_key = str(index_dir)
    with _MATRIX_LOCK:
        hit = _MATRIX_CACHE.get(cache_key)
        if hit is not None and hit[0] == mtime_ns:
            return hit[1], hit[2]

    man = json.loads(man_path.read_text(encoding="utf-8"))
    if man.get("model_id") != GEODE_MODEL_ID:
        raise RuntimeError(f"shadow index model mismatch: {man.get('model_id')}")
    raw_emb = np.load(emb_path)
    mat = dequantize_i8_renorm(raw_emb)
    by_row = {
        int(meta["row"]): (rel, str(meta.get("title", rel)))
        for rel, meta in man.get("entries", {}).items()
        if isinstance(meta, dict) and not meta.get("tombstoned")
    }
    with _MATRIX_LOCK:
        _MATRIX_CACHE[cache_key] = (mtime_ns, mat, by_row)
    return mat, by_row


def query_shadow_index(
    memory_dir: Path,
    query: str,
    *,
    top_k: int = 8,
    index_dir: str | Path | None = None,
    bundle_dir: str | Path | None = None,
) -> List[Dict[str, Any]]:
    idir = resolve_shadow_index_dir(index_dir)
    mat, by_row = _load_cached_matrix(idir)
    tombstones = _live_tombstones(memory_dir)

    q_vec = embed_texts([query], is_query=True, bundle_dir=bundle_dir)[0]
    sims = mat @ q_vec
    out: List[Dict[str, Any]] = []
    # Top-k selection using argpartition when corpus >> top_k
    k_cand = min(len(sims), max(top_k * 3, 24))
    if k_cand < len(sims):
        cand_idx = np.argpartition(-sims, k_cand)[:k_cand]
        order = cand_idx[np.argsort(-sims[cand_idx])]
    else:
        order = np.argsort(-sims)

    for r in order:
        if len(out) >= top_k:
            break
        info = by_row.get(int(r))
        if info is None:
            continue
        rel, title = info
        if rel in tombstones:
            continue
        out.append({"score": float(sims[r]), "node": rel, "title": title, "via": "geode_c"})
    return out


def main() -> None:
    import sys

    mem_dir = Path(
        os.environ.get(
            "ASTHENOS_MEMORY_DIR",
            str(Path.home() / ".local/share/asthenos"),
        )
    )
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "build":
        rebuild = "--rebuild" in sys.argv[2:]
        man = build_shadow_index(mem_dir, rebuild=rebuild)
        summary = {k: v for k, v in man.items() if k != "entries"}
        print(json.dumps(summary, indent=2))
    elif cmd == "query":
        q = " ".join(sys.argv[2:]) or "verification"
        t0 = time.perf_counter()
        hits = query_shadow_index(mem_dir, q, top_k=5)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        print(json.dumps({"ms": ms, "hits": hits}, indent=2))
    else:
        idir = resolve_shadow_index_dir()
        info = {
            "geode_mode": geode_mode(),
            "bundle_available": is_available(),
            "bundle_dir": str(resolve_bundle_dir()),
            "shadow_index_ready": shadow_index_ready(idir),
            "shadow_index_dir": str(idir),
        }
        if (idir / "manifest.json").is_file():
            m = json.loads((idir / "manifest.json").read_text(encoding="utf-8"))
            for k in ("model_id", "storage_dtype", "dim", "built_at", "build_s", "node_count"):
                info[k] = m.get(k)
        print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
