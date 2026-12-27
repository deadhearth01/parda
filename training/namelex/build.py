"""Build parda's built-in name lexicon and name-shape classifier.

Outputs (committed, so building parda needs neither Python nor the network):

* ``crates/parda-detect/data/lexicon.bin``  word -> flags, a perfect-hash table
* ``crates/parda-detect/data/name_shape.bin``  int8 weights of a hashed
  character n-gram logistic regression ("does this word look like a name?")

Sources, all permissive or public domain:

* ``training/datagen/data``: parda's own curated lists (Apache-2.0 OR MIT)
* Faker (MIT): given and family names of ~80 locales, place names
* ``names`` (MIT) with the 1990 US Census name files (public domain)
* SCOWL word lists via Debian ``wamerican`` / ``wbritish`` (permissive), to
  tell names that are also everyday words from names that are not

Usage::

    pip install Faker names scikit-learn numpy
    python training/namelex/build.py [--text DIR]

``--text DIR`` points at plain-text files used only to count how common each
lower-case word is; no text from them is written to the outputs.
"""

from __future__ import annotations

import argparse
import collections
import importlib
import json
import os
import re
import unicodedata
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "training/datagen/data"
OUT = ROOT / "crates/parda-detect/data"
HERE = Path(__file__).resolve().parent

FIRST, LAST, AMBIG, LOWER, WORD, OTHER = 1, 2, 4, 8, 16, 32
BUCKETS = 1 << 14

EXTRA_FOLD = {"ł": "l", "ø": "o", "đ": "d", "ð": "d", "ı": "i", "ß": "s", "æ": "a", "œ": "o", "þ": "t", "ħ": "h",
              "ŋ": "n", "ŧ": "t", "ə": "e", "ɛ": "e", "ɔ": "o", "ĸ": "k", "ŀ": "l", "ƙ": "k", "ɗ": "d", "ɓ": "b", "ƴ": "y", "ơ": "o", "ư": "u"}


def fold(s: str) -> str:
    """Lower-case and strip Latin diacritics (mirrors `fold` in Rust)."""
    out = []
    for c in s.lower():
        if c in EXTRA_FOLD:
            out.append(EXTRA_FOLD[c])
            continue
        d = unicodedata.normalize("NFKD", c)
        base = d[0]
        if base.isascii() and base.isalpha():
            out.append(base)
        elif not unicodedata.combining(c) or not ("\u0300" <= c <= "\u036f"):
            out.append(c)
    return "".join(out)


def is_latin(w: str) -> bool:
    return bool(re.fullmatch(r"[a-z]+", w))


def curated(name: str) -> list[str]:
    rows = []
    for line in (DATA / name).read_text(encoding="utf8").splitlines():
        line = line.split("#")[0].strip().lstrip("!")
        if line and not line.startswith("@"):
            rows.append(line)
    return rows


def extra(section: str) -> set[str]:
    """Names from extra_names.txt and the vault's stand-in lists."""
    out, on = set(), False
    for line in (HERE / "extra_names.txt").read_text(encoding="utf8").splitlines():
        line = line.split("#")[0].strip()
        if line.startswith("@"):
            on = line[1:].strip() == section
        elif on:
            out.update(fold(w) for w in line.split())
    for f in ("indian", "western"):
        for line in (ROOT / f"crates/parda-vault/data/{f}_{section}.txt").read_text(encoding="utf8").splitlines():
            out.update(fold(w) for w in line.split("#")[0].split())
    return out


def words_of(entries) -> set[str]:
    out = set()
    for e in entries:
        for w in re.split(r"[\s\-'’`ʻ.]+", e):
            w = fold(w)
            if w:
                out.add(w)
    return out


def faker_names():
    import faker

    base = Path(faker.__file__).parent / "providers/person"
    first, last = collections.defaultdict(set), collections.defaultdict(set)
    for loc in sorted(os.listdir(base)):
        if loc.startswith("__") or not (base / loc).is_dir():
            continue
        prov = importlib.import_module(f"faker.providers.person.{loc}").Provider
        for a in dir(prov):
            if any(k in a for k in ("format", "prefix", "suffix", "language", "romanized_formats")):
                continue
            v = getattr(prov, a)
            if not isinstance(v, (list, tuple, dict, set)):
                continue
            vals = [x for x in v if isinstance(x, str)]
            for x in v:
                if isinstance(x, (tuple, list)):
                    vals += [y for y in x if isinstance(y, str)]
            if any(k in a for k in ("last", "surname", "family", "parental", "middle")):
                last[loc].update(vals)
            elif any(k in a for k in ("first", "given", "name")):
                first[loc].update(vals)
    return first, last


def faker_places() -> set[str]:
    import faker

    base = Path(faker.__file__).parent / "providers/address"
    keys = ("cities", "countries", "states", "city_names", "prefectures", "regions", "counties", "provinces",
            "municipalities", "town", "departments", "cantons", "union_territories")
    out = set()
    for loc in ("en_US", "en_GB", "en_IN", "en", "en_CA", "en_AU", "en_IE", "en_NZ", "en_PH", "de_DE", "fr_FR",
                "es_ES", "es_MX", "it_IT", "pt_BR", "nl_NL", "pl_PL", "ja_JP", "id_ID", "tr_TR"):
        try:
            prov = importlib.import_module(f"faker.providers.address.{loc}").Provider
        except ModuleNotFoundError:
            continue
        for a in dir(prov):
            if not any(k in a for k in keys) or any(k in a for k in ("suffix", "prefix", "format")):
                continue
            v = getattr(prov, a)
            items = v.values() if isinstance(v, dict) else v if isinstance(v, (list, tuple)) else ()
            for x in items:
                if isinstance(x, str):
                    out.add(x)
                elif isinstance(x, (list, tuple)):
                    out.update(y for y in x if isinstance(y, str))
    return out


def fnv(b: bytes) -> int:
    h = 0x811C9DC5
    for x in b:
        h = ((h ^ x) * 0x01000193) & 0xFFFFFFFF
    return h


def grams(w: str) -> list[int]:
    """Hashed 2-, 3- and 4-grams of ^w$ (mirrors `shape_score` in Rust)."""
    s = f"^{w}$".encode()
    out = []
    for n in (2, 3, 4):
        for i in range(len(s) - n + 1):
            h = fnv(bytes([n]) + s[i : i + n])
            out.append((h ^ (h >> 15)) % BUCKETS)
    return out


MASK = 0xFFFFFFFFFFFFFFFF


def hash64(b: bytes, seed: int) -> int:
    """FNV-1a with a splitmix finaliser (mirrors `hash64` in Rust)."""
    h = 0xCBF29CE484222325 ^ seed
    for x in b:
        h = ((h ^ x) * 0x100000001B3) & MASK
    h ^= h >> 30
    h = (h * 0xBF58476D1CE4E5B9) & MASK
    h ^= h >> 27
    h = (h * 0x94D049BB133111EB) & MASK
    return h ^ (h >> 31)


def slots(h: int, seg: int) -> tuple[int, int, int]:
    return (((h & 0x1FFFFF) * seg) >> 21,
            seg + ((((h >> 21) & 0x1FFFFF) * seg) >> 21),
            2 * seg + (((h >> 42) & 0x1FFFFF) * seg >> 21))


def pack(entries: dict[str, int]) -> bytes:
    """An xor-retrieval table: each word's 24-bit value (18 fingerprint bits,
    6 flag bits) is the xor of three slots. Lookups touch 9 bytes; an unknown
    word passes for a known one with probability 2^-18."""
    keys = [(w.encode(), f) for w, f in sorted(entries.items())]
    seg = len(keys) * 123 // 300 + 32
    for seed in range(64):
        hs = [hash64(k, seed) for k, _ in keys]
        count, acc = [0] * (3 * seg), [0] * (3 * seg)
        sl = [slots(h, seg) for h in hs]
        for i, s in enumerate(sl):
            for x in s:
                count[x] += 1
                acc[x] ^= i
        stack, queue = [], [x for x in range(3 * seg) if count[x] == 1]
        while queue:
            x = queue.pop()
            if count[x] != 1:
                continue
            i = acc[x]
            stack.append((i, x))
            for y in sl[i]:
                count[y] -= 1
                acc[y] ^= i
                if count[y] == 1:
                    queue.append(y)
        if len(stack) == len(keys):
            break
    else:
        raise SystemExit("could not build the table")
    table = [0] * (3 * seg)
    for i, x in reversed(stack):
        value = (((hs[i] >> 7) ^ (hs[i] >> 45)) & 0x3FFFF) << 6 | keys[i][1]
        a, b, c = sl[i]
        table[x] = value ^ table[a] ^ table[b] ^ table[c] ^ table[x]
    out = bytearray(np.uint32([seed, seg]).tobytes())
    for v in table:
        out += v.to_bytes(3, "little")
    return bytes(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--text", type=Path)
    ap.add_argument("--no-shape", action="store_true", help="only rebuild lexicon.bin (seconds)")
    args = ap.parse_args()

    ff, fl = faker_names()
    cur_first = words_of(curated("india_first.txt")) | words_of(curated("global_first.txt")) | extra("first")
    cur_last = words_of(curated("india_last.txt")) | words_of(curated("global_last.txt")) | extra("last")
    curated_all = cur_first | cur_last

    import names as census

    cdir = Path(census.__file__).parent

    def dist(f, n):
        return {fold(l.split()[0]) for l in (cdir / f).read_text().splitlines()[:n]}

    census_first = dist("dist.female.first", 2500) | dist("dist.male.first", 1219)
    top_names = dist("dist.male.first", 400) | dist("dist.female.first", 700)
    census_last = dist("dist.all.last", 12000)

    first = words_of(x for v in ff.values() for x in v) | cur_first | census_first
    last = words_of(x for v in fl.values() for x in v) | cur_last | census_last

    # Everyday words: lower-case dictionary entries.
    dict_lower, dict_cap = set(), set()
    for f in ("/usr/share/dict/american-english", "/usr/share/dict/british-english"):
        for w in Path(f).read_text(encoding="utf8").splitlines():
            if w.endswith("'s"):
                continue
            (dict_lower if w[0].islower() else dict_cap).add(fold(w))

    freq = collections.Counter()
    if args.text:
        for f in sorted(args.text.iterdir()):
            freq.update(re.findall(r"(?<![\w./@-])[a-z]{2,}(?![\w/@-])", f.read_text(encoding="utf8", errors="ignore")))

    def listfile(n):
        rows = set()
        for l in (HERE / n).read_text(encoding="utf8").splitlines():
            rows.update(l.split("#")[0].split())
        return rows

    not_names = listfile("not_names.txt")      # never a name on its own
    hinglish = listfile("hinglish.txt")        # everyday Hindi words, romanised
    tech = listfile("tech.txt")                # tools, products, languages
    mostly = listfile("mostly_names.txt")      # dictionary words that are really names
    place_words = set()
    for p in faker_places():
        ws = p.split()
        if len(ws) == 1:
            place_words.add(fold(p))
    # A town that shares a common name does not make the name ambiguous.
    places = (place_words - curated_all - census_first) | listfile("places.txt")
    brands = words_of(curated("brands.txt")) | words_of(curated("organizations.txt"))

    vocab: dict[str, int] = {}
    for w in first | last:
        if len(w) < 2 or not all(c.isalpha() or unicodedata.combining(c) or unicodedata.category(c) in ("Mc", "Mn") for c in w):
            continue
        if w in not_names:
            continue
        # CJK and Thai have no word boundaries; they are matched by cues.
        if re.search(r"[\u0e00-\u0e7f\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]", w):
            continue
        f = (FIRST if w in first else 0) | (LAST if w in last else 0)
        latin = is_latin(w)
        # Technical text is full of user names, so a top name is not made an
        # everyday word by being frequent there.
        frequent = freq[w] >= (400 if w in top_names else 12)
        everyday = w in dict_lower or w in hinglish or w in tech or w in brands or frequent
        place = w in places
        ambig = (everyday or place or (w in dict_cap and w not in first and w not in cur_last)) and w not in mostly
        if latin and len(w) <= 2:
            ambig = True
        if not latin and len(w) <= 2:
            ambig = True
        if ambig:
            f |= AMBIG
        # Safe to match when written all in lower case, without any cue:
        # a well-attested name that is no word of English, Hindi or tech.
        known = w in curated_all or w in top_names
        if latin and not ambig and known and len(w) >= 4 and not frequent and w not in dict_lower:
            f |= LOWER
        vocab[w] = f

    n = collections.Counter()
    for f in vocab.values():
        for b in (1, 2, 4, 8):
            n[b] += bool(f & b)
    print("names", len(vocab), dict(n))

    # Capitalised words that are not people (places, brands, languages …) and
    # everyday words, so an unknown word can be told from an ordinary one.
    others = {w for w in (dict_cap | places | brands | tech | not_names) if is_latin(w) and len(w) >= 3}
    others -= {w for w, f in vocab.items() if not f & AMBIG}
    # A name the dictionary lists ("Mark") is no place for that.
    others -= (set(vocab) | curated_all) - places - brands - tech - not_names
    common = {w for w in dict_lower if is_latin(w)} | {w for w in hinglish if is_latin(w)}
    common |= {w for w, c in freq.items() if c >= 25}
    common -= {w for w, f in vocab.items() if not f & AMBIG}
    print("not people", len(others), "everyday words", len(common))

    entries = dict(vocab)
    for w in others:
        entries[w] = entries.get(w, 0) | OTHER
    for w in common:
        entries[w] = entries.get(w, 0) | WORD
    OUT.mkdir(parents=True, exist_ok=True)
    blob = pack(entries)
    (OUT / "lexicon.bin").write_bytes(blob)
    print("lexicon", len(entries), "words,", len(blob), "bytes")
    if args.no_shape:
        return

    # --- name-shape classifier ----------------------------------------------
    from scipy.sparse import csr_matrix
    from sklearn.linear_model import LogisticRegression

    rng = np.random.default_rng(7)
    pos = sorted(w for w, f in vocab.items() if is_latin(w) and not f & AMBIG and len(w) >= 3)
    neg = sorted({w for w in common | others if is_latin(w) and len(w) >= 3} - set(pos))
    x = pos + neg
    y = np.array([1] * len(pos) + [0] * len(neg))
    # Curated names weigh more: they are what people here are called.
    weight = np.array([3.0 if w in curated_all else 1.0 for w in pos] + [0.8] * len(neg))
    order = rng.permutation(len(x))
    cut = int(len(x) * 0.95)

    def matrix(ws):
        idx, ptr = [], [0]
        for w in ws:
            idx += grams(w)
            ptr.append(len(idx))
        return csr_matrix((np.ones(len(idx)), idx, ptr), shape=(len(ws), BUCKETS))

    m = matrix(x)
    tr, te = order[:cut], order[cut:]
    clf = LogisticRegression(C=0.6, max_iter=400)
    clf.fit(m[tr], y[tr], sample_weight=weight[tr])
    p = clf.decision_function(m[te])
    for t in (0.0, 1.0, 2.0):
        tp = ((p > t) & (y[te] == 1)).sum()
        print(f"shape > {t}: recall {tp / (y[te] == 1).sum():.3f} precision {tp / max(1, (p > t).sum()):.3f}")
    w = clf.coef_[0]
    scale = 32.0
    q = np.clip(np.round(w * scale), -127, 127).astype(np.int8)
    bias = int(round(float(clf.intercept_[0]) * scale))
    blob = np.int32(bias).tobytes() + q.tobytes()
    (OUT / "name_shape.bin").write_bytes(blob)
    print("shape model", len(blob), "bytes, bias", bias)


if __name__ == "__main__":
    main()
