#!/usr/bin/env python3
"""ngdp.py - download WoW builds (or single files) from Blizzard's CDN.

This is a small, dependency-free NGDP/TACT client.  It talks to the same
patch/version service and CDN that the Battle.net app uses, but it does not
need Battle.net, an installation, or any account.

Typical use:

    # show the current build for each region
    ./ngdp.py versions --product wow

    # list every install-manifest entry whose name contains "Wow"
    ./ngdp.py list --product wow --name Wow

    # download the global x64 executable and the CN one
    ./ngdp.py download --product wow --name Wow.exe --tag Windows --tag x86_64 -o Wow.exe
    ./ngdp.py download --product wow --name Wow.exe --tag Windows --tag x86_64 --tag cn -o WowCN.exe

    # list entries for a specific build (build config hash)
    ./ngdp.py list --build-config b4ffa2b837987b0fd448e0fcf2c1174b --name Wow

    # download every file that the install manifest says belongs to the tags
    ./ngdp.py download-all --product wow --tag Windows --tag x86_64 -o ./Warcraft

Files are cached under ~/.cache/wowlaunch-ngdp by default.  Downloads are
verified against the content MD5 from the manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys
import time
import urllib.error
import urllib.request
import zlib
from pathlib import Path

USER_AGENT = "wowlaunch-ngdp/1.0 (+https://github.com/trcrsired/wowlaunch)"
DEFAULT_CACHE = Path(os.environ.get("NGDP_CACHE", Path.home() / ".cache" / "wowlaunch-ngdp"))
DEFAULT_PRODUCT = "wow"
DEFAULT_REGION = "us"
DEFAULT_CDN_PATH = "tpr/wow"

# ---------------------------------------------------------------------------
# HTTP


def _request(url: str, timeout: float = 60.0, retries: int = 4) -> bytes:
    last = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            last = e
        except Exception as e:  # network hiccup, DNS, timeout, ...
            last = e
        time.sleep(0.5 * (2**attempt))
    raise RuntimeError(f"GET {url} failed: {last}")


def _text(url: str, timeout: float = 30.0) -> str:
    return _request(url, timeout=timeout).decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# Version / CDN tables (the old :1119 endpoints are a thin wrapper over Ribbit)


def _parse_table(text: str) -> list[dict[str, str]]:
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines:
        return []
    # Headers look like "Region!STRING:0|BuildConfig!HEX:16|...".  The type
    # suffix is metadata; keep only the field name.
    header = [h.split("!", 1)[0] for h in lines[0].split("|")]
    rows = []
    for line in lines[1:]:
        values = line.split("|")
        if len(values) < len(header):
            values += [""] * (len(header) - len(values))
        rows.append(dict(zip(header, values)))
    return rows


def _fetch_table(product: str, kind: str) -> list[dict[str, str]]:
    """Fetch /versions or /cdns.

    The regional :1119 endpoints proxy Ribbit, but some (notably cn) redirect
    to a host that is slow or blocked from outside the region.  The us table
    already lists every region, so try us/eu and let the caller filter.
    """
    errors = []
    for host_region in ("us", "eu"):
        url = f"http://{host_region}.patch.battle.net:1119/{product}/{kind}"
        try:
            rows = _parse_table(_text(url))
            if rows and ("Region" in rows[0] or "Name" in rows[0]):
                return rows
        except Exception as e:  # network, redirect loop, HTML ...
            errors.append(e)
    raise RuntimeError(f"could not fetch {kind} table for {product}: {errors}")


def fetch_versions(product: str = DEFAULT_PRODUCT, region: str = DEFAULT_REGION) -> list[dict[str, str]]:
    # `region` only selects a row below; the table itself comes from us/eu.
    return _fetch_table(product, "versions")


def fetch_cdns(product: str = DEFAULT_PRODUCT, region: str = DEFAULT_REGION) -> dict[str, str]:
    rows = _fetch_table(product, "cdns")
    chosen = None
    for row in rows:
        if row.get("Name", "").lower() == region.lower():
            chosen = row
            break
    if chosen is None and rows:
        chosen = rows[0]
    if not chosen:
        return {"path": DEFAULT_CDN_PATH, "hosts": "level3.blizzard.com us.cdn.blizzard.com"}
    return chosen


def cdn_bases(cdns: dict[str, str], extra_hosts: list[str] | None = None) -> list[str]:
    hosts = []
    if extra_hosts:
        hosts.extend(extra_hosts)
    for h in (cdns.get("Hosts") or "").split():
        if h and h not in hosts:
            hosts.append(h)
    # Fallbacks that have served WoW data for years.
    for h in ("level3.blizzard.com", "us.cdn.blizzard.com", "cdn.blizzard.com"):
        if h not in hosts:
            hosts.append(h)
    # https first, then http (some old hosts only speak http)
    bases = []
    for h in hosts:
        if h.startswith("http://") or h.startswith("https://"):
            bases.append(h.rstrip("/"))
        else:
            bases.append("https://" + h)
            bases.append("http://" + h)
    return bases


def pick_build(rows: list[dict[str, str]], region: str, build_id: str | None, version: str | None):
    for row in rows:
        if region and row.get("Region", "").lower() != region.lower():
            continue
        if build_id and row.get("BuildId") != build_id:
            continue
        if version and row.get("VersionsName") != version:
            continue
        return row
    # If an explicit selector was given, retry without the region filter.
    for row in rows:
        if build_id and row.get("BuildId") == build_id:
            return row
        if version and row.get("VersionsName") == version:
            return row
    return None


# ---------------------------------------------------------------------------
# Config files


def _config_urls(bases: list[str], path: str, hash_hex: str) -> list[str]:
    h = hash_hex.lower()
    return [f"{b}/{path}/config/{h[:2]}/{h[2:4]}/{h}" for b in bases]


def _data_urls(bases: list[str], path: str, hash_hex: str, suffix: str = "") -> list[str]:
    h = hash_hex.lower()
    return [f"{b}/{path}/data/{h[:2]}/{h[2:4]}/{h}{suffix}" for b in bases]


def fetch_first(urls: list[str], timeout: float = 60.0, allow_404: bool = False) -> bytes | None:
    last = None
    for url in urls:
        try:
            return _request(url, timeout=timeout)
        except urllib.error.HTTPError as e:
            last = e
            if e.code == 404:
                continue
            continue
        except Exception as e:
            last = e
            continue
    if allow_404:
        return None
    raise RuntimeError(f"all URLs failed (last: {last})")


def parse_config(data: bytes) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for raw in data.decode("utf-8", "replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        out[key.strip()] = value.split()
    return out


# ---------------------------------------------------------------------------
# BLTE


def _lz4_block(src: bytes, expected: int | None = None) -> bytes:
    """Decode one raw LZ4 block (the format used inside BLTE '4' chunks)."""
    dst = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        if i + lit > n:
            raise ValueError("truncated LZ4 literals")
        dst += src[i : i + lit]
        i += lit
        if i >= n:
            break
        if i + 2 > n:
            raise ValueError("truncated LZ4 offset")
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(dst):
            raise ValueError("bad LZ4 offset")
        mlen = token & 0x0F
        if mlen == 15:
            while True:
                b = src[i]
                i += 1
                mlen += b
                if b != 255:
                    break
        mlen += 4
        start = len(dst) - offset
        for k in range(mlen):
            dst.append(dst[start + k])
    if expected is not None and len(dst) != expected:
        raise ValueError(f"LZ4 size mismatch: got {len(dst)}, want {expected}")
    return bytes(dst)


def _blte_chunk(chunk: bytes, logical: int | None) -> bytes:
    if not chunk:
        return b""
    mode = chunk[0:1]
    body = chunk[1:]
    if mode == b"N":
        return body
    if mode == b"Z":
        return zlib.decompress(body)
    if mode == b"4":
        if len(body) < 10:
            raise ValueError("truncated LZ4 BLTE header")
        version = body[0]
        total = int.from_bytes(body[1:9], "big")
        block_shift = body[9]
        if version != 1:
            raise ValueError(f"unsupported LZ4 BLTE version {version}")
        sub_size = 1 << block_shift
        out = bytearray()
        pos = 10
        while pos + 4 <= len(body):
            csize = int.from_bytes(body[pos : pos + 4], "big")
            pos += 4
            comp = body[pos : pos + csize]
            pos += csize
            want = min(sub_size, total - len(out))
            out += _lz4_block(comp, want)
        if len(out) != total:
            raise ValueError(f"LZ4 BLTE size mismatch: got {len(out)}, want {total}")
        return bytes(out)
    if mode == b"F":
        return blte_decode(body)
    if mode == b"E":
        raise ValueError("encrypted BLTE (mode E) is not supported")
    raise ValueError(f"unknown BLTE chunk mode {mode!r}")


def blte_decode(data: bytes) -> bytes:
    if data[:4] != b"BLTE":
        return data
    header_size = struct.unpack_from(">I", data, 4)[0]
    if header_size == 0:
        return _blte_chunk(data[8:], None)
    if header_size < 8 or header_size > len(data):
        raise ValueError("bad BLTE header size")
    ci = data[8:header_size]
    table_format = ci[0]
    num_blocks = int.from_bytes(ci[1:4], "big")
    if table_format == 0x0F:
        entry_size = 24
    elif table_format == 0x10:
        entry_size = 40
    else:
        raise ValueError(f"unsupported BLTE chunk table format {table_format:#x}")
    if 4 + num_blocks * entry_size > len(ci):
        raise ValueError("truncated BLTE chunk table")
    blocks = []
    pos = 4
    for _ in range(num_blocks):
        raw, logical = struct.unpack_from(">II", ci, pos)
        digest = ci[pos + 8 : pos + 8 + 16]
        blocks.append((raw, logical, digest))
        pos += entry_size
    out = bytearray()
    dpos = header_size
    for raw, logical, digest in blocks:
        chunk = data[dpos : dpos + raw]
        dpos += raw
        if len(chunk) != raw:
            raise ValueError("truncated BLTE data")
        if hashlib.md5(chunk).digest() != digest:
            raise ValueError("BLTE chunk hash mismatch")
        out += _blte_chunk(chunk, logical)
    return bytes(out)


# ---------------------------------------------------------------------------
# Install manifest


def parse_install(blob: bytes):
    if blob[:2] != b"IN":
        raise ValueError("not an install manifest")
    version = blob[2]
    hash_size = blob[3]
    num_tags = struct.unpack_from(">H", blob, 4)[0]
    num_entries = struct.unpack_from(">I", blob, 6)[0]
    pos = 10
    flag_bytes = (num_entries + 7) // 8
    tags = []
    for _ in range(num_tags):
        end = blob.index(0, pos)
        name = blob[pos:end].decode("utf-8", "replace")
        pos = end + 1
        typ = struct.unpack_from(">H", blob, pos)[0]
        pos += 2
        flags = blob[pos : pos + flag_bytes]
        pos += flag_bytes
        tags.append({"name": name, "type": typ, "flags": flags})
    entries = []
    for _ in range(num_entries):
        end = blob.index(0, pos)
        name = blob[pos:end].decode("utf-8", "replace")
        pos = end + 1
        ckey = blob[pos : pos + hash_size]
        pos += hash_size
        size = struct.unpack_from(">I", blob, pos)[0]
        pos += 4
        entries.append({"name": name, "ckey": ckey, "size": size})
    return {
        "version": version,
        "hash_size": hash_size,
        "tags": tags,
        "entries": entries,
    }


def _bit(flags: bytes, index: int, msb_first: bool) -> bool:
    byte = flags[index >> 3]
    if msb_first:
        return bool(byte & (0x80 >> (index & 7)))
    return bool(byte & (1 << (index & 7)))


def entry_tags(install, index: int, msb_first: bool = True) -> list[str]:
    return [t["name"] for t in install["tags"] if _bit(t["flags"], index, msb_first)]


def _tags_match(tags: list[str], wanted: list[str]) -> bool:
    present = {t.lower() for t in tags}
    return all(w in present for w in wanted)


def select_entries(install, name: str, wanted_tags: list[str], name_exact: bool = False):
    """Return (entry, tags, index) tuples matching name and all wanted tags."""
    wanted = [t.lower() for t in wanted_tags]
    out = []
    for idx, e in enumerate(install["entries"]):
        if name_exact:
            if e["name"].lower() != name.lower():
                continue
        elif name.lower() not in e["name"].lower():
            continue
        # The install manifest stores the tag bitfield reversed within each
        # byte (bit 7 first), which is entry_tags(..., True).
        tags = entry_tags(install, idx, True)
        if wanted and not _tags_match(tags, wanted):
            continue
        out.append((e, tags, idx))
    return out


# ---------------------------------------------------------------------------
# Encoding table


class Encoding:
    def __init__(self, blob: bytes):
        if blob[:2] != b"EN":
            raise ValueError("not an encoding table")
        self.blob = blob
        self.version = blob[2]
        self.hck = blob[3]
        self.hek = blob[4]
        self.cek_page_kb = struct.unpack_from(">H", blob, 5)[0]
        self.ekey_page_kb = struct.unpack_from(">H", blob, 7)[0]
        self.cek_pages = struct.unpack_from(">I", blob, 9)[0]
        self.ekey_pages = struct.unpack_from(">I", blob, 0x0D)[0]
        self.espec_size = struct.unpack_from(">I", blob, 0x12)[0]
        # Layout: header, ESpec strings, CEKey page index, CEKey pages,
        # EKeySpec page index, EKeySpec pages.
        pos = 0x16 + self.espec_size
        self.cek_index = []
        for _ in range(self.cek_pages):
            key = blob[pos : pos + self.hck]
            pos += self.hck + 16
            self.cek_index.append(key)
        self.cek_data = pos
        self.cek_page_size = self.cek_page_kb * 1024

    def lookup(self, ckey: bytes):
        import bisect

        idx = bisect.bisect_right(self.cek_index, ckey) - 1
        if idx < 0:
            return None
        start = self.cek_data + idx * self.cek_page_size
        end = min(start + self.cek_page_size, len(self.blob))
        pos = start
        while pos + 6 + self.hck <= end:
            count = self.blob[pos]
            if count == 0:
                break
            size = int.from_bytes(self.blob[pos + 1 : pos + 6], "big")
            key = self.blob[pos + 6 : pos + 6 + self.hck]
            ekeys = []
            ep = pos + 6 + self.hck
            for _ in range(count):
                ekeys.append(self.blob[ep : ep + self.hek])
                ep += self.hek
            if key == ckey:
                return {"size": size, "ekeys": ekeys}
            pos = ep
        return None


# ---------------------------------------------------------------------------
# Archive index (fallback for files that are not stored loose)


def _parse_index(blob: bytes):
    """Parse an archive .index.  Returns (entries, footer) where entries map
    EKey -> (offset, size, archive_index_or_None)."""
    if len(blob) < 0x1C:
        raise ValueError("index too small")
    footer = blob[-0x1C:]
    toc_hash = footer[0:8]
    rev, f0, f1, bkb, offb, sizeb, keyb, hashb = footer[8:16]
    num = struct.unpack_from(">I", footer, 16)[0]
    if rev != 1 or keyb != 16 or hashb not in (8, 16) or bkb == 0:
        # Try a 16-byte-toc footer.
        footer = blob[-(0x1C + 16) :]
        toc_hash = footer[0:16]
        rev, f0, f1, bkb, offb, sizeb, keyb, hashb = footer[16:24]
        num = struct.unpack_from(">I", footer, 24)[0]
    entry_size = keyb + sizeb + offb
    block_size = bkb << 10
    per_block = block_size // entry_size
    num_blocks = (num + per_block - 1) // per_block
    toc_start = len(blob) - len(footer) - num_blocks * (keyb + hashb)
    entries = []
    for b in range(num_blocks):
        block = blob[b * block_size : (b + 1) * block_size]
        for i in range(per_block):
            p = i * entry_size
            if p + entry_size > len(block):
                break
            ekey = block[p : p + keyb]
            if not any(ekey):
                continue
            size = int.from_bytes(block[p + keyb : p + keyb + sizeb], "big")
            off_raw = block[p + keyb + sizeb : p + keyb + sizeb + offb]
            if offb == 6:
                archive_index = int.from_bytes(off_raw[:2], "big")
                offset = int.from_bytes(off_raw[2:], "big")
            elif offb == 5:
                archive_index = None
                offset = int.from_bytes(off_raw, "big")
            else:
                archive_index = None
                offset = int.from_bytes(off_raw, "big")
            entries.append((ekey, offset, size, archive_index))
    return entries


# ---------------------------------------------------------------------------
# Downloader


class NGDP:
    def __init__(
        self,
        product: str,
        region: str,
        build_config: str | None = None,
        cdn_config: str | None = None,
        cache: Path = DEFAULT_CACHE,
        extra_hosts: list[str] | None = None,
        timeout: float = 60.0,
        verbose: bool = False,
    ):
        self.product = product
        self.region = region
        self.timeout = timeout
        self.verbose = verbose
        self.cache = Path(cache)
        self.cache.mkdir(parents=True, exist_ok=True)

        self.cdns = fetch_cdns(product, region)
        self.path = self.cdns.get("Path") or DEFAULT_CDN_PATH
        self.bases = cdn_bases(self.cdns, extra_hosts)

        build_row = None
        if build_config is None:
            rows = fetch_versions(product, region)
            build_row = pick_build(rows, region, None, None)
            if not build_row:
                raise RuntimeError(f"no build for product={product} region={region}")
            build_config = build_row["BuildConfig"]
            cdn_config = cdn_config or build_row.get("CDNConfig")
        self.build_config = build_config
        self.cdn_config = cdn_config
        self.build_row = build_row

        self.build = parse_config(self._fetch_config(build_config))
        if cdn_config:
            self.cdn = parse_config(self._fetch_config(cdn_config))
        else:
            self.cdn = {}

        self._install = None
        self._encoding = None
        self._index_cache: dict[str, list] = {}

    # -- low level ---------------------------------------------------------

    def log(self, *a):
        if self.verbose:
            print(*a, file=sys.stderr)

    def _fetch_config(self, hash_hex: str) -> bytes:
        return fetch_first(_config_urls(self.bases, self.path, hash_hex), timeout=self.timeout)

    def _cache_path(self, key: str, suffix: str = "") -> Path:
        return self.cache / (key.lower() + suffix)

    def _fetch_data(self, hash_hex: str, suffix: str = "", allow_404: bool = False) -> bytes | None:
        return fetch_first(
            _data_urls(self.bases, self.path, hash_hex, suffix),
            timeout=self.timeout,
            allow_404=allow_404,
        )

    def fetch_blte(self, hash_hex: str, suffix: str = "", use_cache: bool = True) -> bytes:
        """Fetch and decode a data file by its EKey (or CKey for loose data)."""
        cp = self._cache_path(hash_hex, ".decoded")
        if use_cache and cp.exists() and cp.stat().st_size > 0:
            return cp.read_bytes()
        raw = self._fetch_data(hash_hex, suffix)
        if raw is None:
            raise RuntimeError(f"missing data {hash_hex}{suffix}")
        rawp = self._cache_path(hash_hex, ".encoded")
        rawp.write_bytes(raw)
        dec = blte_decode(raw)
        cp.write_bytes(dec)
        return dec

    # -- manifests ---------------------------------------------------------

    def install(self):
        if self._install is None:
            tokens = self.build.get("install", [])
            if not tokens:
                raise RuntimeError("build config has no install hash")
            ekey = tokens[1] if len(tokens) > 1 else self.ckey_to_ekey(bytes.fromhex(tokens[0]))
            blob = self.fetch_blte(ekey.hex() if isinstance(ekey, bytes) else ekey)
            self._install = parse_install(blob)
        return self._install

    def encoding(self) -> Encoding:
        if self._encoding is None:
            tokens = self.build.get("encoding", [])
            if not tokens:
                raise RuntimeError("build config has no encoding hash")
            ekey = tokens[1] if len(tokens) > 1 else self.ckey_to_ekey(bytes.fromhex(tokens[0]))
            blob = self.fetch_blte(ekey.hex() if isinstance(ekey, bytes) else ekey)
            self._encoding = Encoding(blob)
        return self._encoding

    def ckey_to_ekey(self, ckey: bytes) -> bytes:
        res = self.encoding().lookup(ckey)
        if not res or not res["ekeys"]:
            raise RuntimeError(f"content key {ckey.hex()} not in encoding table")
        return res["ekeys"][0]

    def resolve(self, entry: dict) -> tuple[bytes, int]:
        """Return (ekey, content_size) for an install entry."""
        ckey = entry["ckey"]
        res = self.encoding().lookup(ckey)
        if not res:
            raise RuntimeError(f"{entry['name']}: content key {ckey.hex()} not found")
        return res["ekeys"][0], res["size"] or entry["size"]

    # -- archives ----------------------------------------------------------

    def _archives(self) -> list[str]:
        return [h for h in self.cdn.get("archives", []) if h]

    def _index_bytes(self, ah: str) -> bytes:
        cp = self._cache_path(ah, ".index")
        if cp.exists() and cp.stat().st_size > 0:
            return cp.read_bytes()
        raw = self._fetch_data(ah, ".index")
        cp.write_bytes(raw)
        return raw

    def _scan_index(self, ah: str, wanted: set[bytes]):
        idx = _parse_index(self._index_bytes(ah))
        return [(k, off, size) for (k, off, size, _ai) in idx if k in wanted]

    def locate(self, ekeys: set[bytes], jobs: int = 24) -> dict[bytes, tuple[str, int, int]]:
        """Map EKeys to (archive hash, offset, size).

        There is no combined index on the CDN (archive-group is assembled
        client-side), so the per-archive .index files have to be scanned.  Do
        it in parallel and stop as soon as every requested key is found.  The
        indexes are cached under the cache directory.
        """
        wanted = set(ekeys)
        if not wanted:
            return {}
        arch = self._archives()
        if not arch:
            return {}
        import concurrent.futures as cf

        found: dict[bytes, tuple[str, int, int]] = {}
        with cf.ThreadPoolExecutor(max_workers=jobs) as ex:
            futs = {ex.submit(self._scan_index, ah, wanted): ah for ah in arch}
            try:
                for fut in cf.as_completed(futs):
                    ah = futs[fut]
                    try:
                        hits = fut.result()
                    except Exception as e:
                        self.log(f"index {ah}: {e}")
                        continue
                    for k, off, size in hits:
                        found.setdefault(k, (ah, off, size))
                    if len(found) >= len(wanted):
                        break
            finally:
                for f in futs:
                    f.cancel()
        return found

    def _get_archive(self, ah: str) -> bytes:
        cp = self._cache_path(ah, ".archive")
        if cp.exists() and cp.stat().st_size > 0:
            return cp.read_bytes()
        raw = self._fetch_data(ah)
        cp.write_bytes(raw)
        return raw

    def fetch_loose(self, ekey: bytes) -> bytes | None:
        return self._fetch_data(ekey.hex(), allow_404=True)

    def _write(
        self,
        entry: dict,
        ekey: bytes,
        output: Path,
        loose: bytes | None = None,
        located: dict[bytes, tuple[str, int, int]] | None = None,
    ) -> None:
        if loose is not None:
            dec = blte_decode(loose)
        else:
            loc = (located or {}).get(ekey)
            if loc is None:
                raise RuntimeError(f"{entry['name']}: not loose and not in any archive")
            ah, off, frag_size = loc
            arch = self._get_archive(ah)
            dec = blte_decode(arch[off : off + frag_size])
        if hashlib.md5(dec).digest() != entry["ckey"]:
            raise RuntimeError(f"{entry['name']}: MD5 mismatch")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(dec)

    # -- public ------------------------------------------------------------

    def download_entry(self, entry: dict, output: Path) -> bool:
        ekey, _size = self.resolve(entry)
        loose = self.fetch_loose(ekey)
        loc = None
        if loose is None:
            loc = self.locate({ekey})
        self._write(entry, ekey, output, loose, loc)
        return True


# ---------------------------------------------------------------------------
# CLI


def _add_common(p: argparse.ArgumentParser):
    p.add_argument("--product", default=DEFAULT_PRODUCT)
    p.add_argument("--region", default=DEFAULT_REGION)
    p.add_argument("--build-config", help="build config hash (skips the version lookup)")
    p.add_argument("--cdn-config", help="CDN config hash")
    p.add_argument("--build-id", help="BuildId, e.g. 71319")
    p.add_argument("--version-name", help="VersionsName, e.g. 12.1.7.71319")
    p.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    p.add_argument("--cdn", action="append", default=[], help="extra CDN host (repeatable)")
    p.add_argument("--timeout", type=float, default=60.0)
    p.add_argument("-v", "--verbose", action="store_true")


def _make(args) -> NGDP:
    build_config = args.build_config
    cdn_config = getattr(args, "cdn_config", None)
    if build_config is None and (args.build_id or args.version_name):
        rows = fetch_versions(args.product, args.region)
        row = pick_build(rows, args.region, args.build_id, args.version_name)
        if not row:
            raise SystemExit("build not found in versions table")
        build_config = row["BuildConfig"]
        cdn_config = cdn_config or row.get("CDNConfig")
    return NGDP(
        args.product,
        args.region,
        build_config=build_config,
        cdn_config=cdn_config,
        cache=args.cache,
        extra_hosts=args.cdn,
        timeout=args.timeout,
        verbose=args.verbose,
    )


def cmd_versions(args):
    rows = fetch_versions(args.product, args.region)
    if not rows:
        print("no rows", file=sys.stderr)
        return 1
    keys = ["Region", "BuildId", "VersionsName", "BuildConfig", "CDNConfig", "ProductConfig"]
    widths = {k: max(len(k), *(len(r.get(k, "")) for r in rows)) for k in keys}
    print("  ".join(k.ljust(widths[k]) for k in keys))
    for r in rows:
        print("  ".join(r.get(k, "").ljust(widths[k]) for k in keys))
    return 0


def cmd_list(args):
    ng = _make(args)
    install = ng.install()
    matches = select_entries(install, args.name or "", args.tag, args.exact)
    if not matches:
        print(f"no entry matching {args.name!r} with tags {args.tag}", file=sys.stderr)
        return 1
    for e, tags, idx in matches:
        print(f"{e['name']}\t{e['ckey'].hex()}\t{e['size']}\t[{idx}]\t{', '.join(tags)}")
    return 0


def cmd_download(args):
    ng = _make(args)
    install = ng.install()
    matches = select_entries(install, args.name, args.tag, args.exact)
    if not matches:
        print(f"no entry matching {args.name!r} with tags {args.tag}", file=sys.stderr)
        return 1
    if len(matches) > 1 and not args.all:
        print(f"{len(matches)} entries match; showing them:", file=sys.stderr)
        for e, tags, idx in matches:
            print(f"  {e['name']}\t{e['ckey'].hex()}\t{e['size']}\t{', '.join(tags)}", file=sys.stderr)
        print("re-run with --all or add tags/--exact", file=sys.stderr)
        return 2
    outputs = []
    for n, (e, tags, idx) in enumerate(matches):
        if args.output:
            out = Path(args.output)
            if len(matches) > 1:
                out = out / Path(e["name"]).name
        else:
            out = Path(Path(e["name"]).name)
        print(f"downloading {e['name']} ({e['size']} bytes) -> {out}", file=sys.stderr)
        ng.download_entry(e, out)
        outputs.append(out)
    return 0


def cmd_download_all(args):
    ng = _make(args)
    install = ng.install()
    selected = []
    seen = set()
    for idx, e in enumerate(install["entries"]):
        tags = entry_tags(install, idx, True)
        if args.tag and not _tags_match(tags, [w.lower() for w in args.tag]):
            continue
        if args.name and args.name.lower() not in e["name"].lower():
            continue
        key = e["name"].lower()
        if key in seen:
            continue
        seen.add(key)
        selected.append(e)
    print(f"{len(selected)} files selected", file=sys.stderr)

    # Resolve everything first so the archive indexes only have to be scanned
    # once for the whole selection.
    resolved = []
    for e in selected:
        try:
            ekey, _size = ng.resolve(e)
            resolved.append((e, ekey))
        except Exception as ex:
            print(f"FAILED {e['name']}: {ex}", file=sys.stderr)

    loose: dict[bytes, bytes] = {}
    missing: set[bytes] = set()
    for e, ekey in resolved:
        blob = ng.fetch_loose(ekey)
        if blob is None:
            missing.add(ekey)
        else:
            loose[ekey] = blob
    if missing:
        print(f"locating {len(missing)} archived file(s) in {len(ng._archives())} indexes", file=sys.stderr)
    located = ng.locate(missing) if missing else {}

    ok = 0
    for e, ekey in resolved:
        out = Path(args.output) / e["name"].replace("\\", "/")
        try:
            ng._write(e, ekey, out, loose.get(ekey), located)
            ok += 1
        except Exception as ex:
            print(f"FAILED {e['name']}: {ex}", file=sys.stderr)
    print(f"{ok}/{len(resolved)} files downloaded", file=sys.stderr)
    return 0 if ok == len(resolved) else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="Download WoW builds/files from Blizzard's CDN without Battle.net")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("versions", help="show the versions table")
    _add_common(p)
    p.set_defaults(func=cmd_versions)

    p = sub.add_parser("list", help="list install-manifest entries")
    _add_common(p)
    p.add_argument("--name", default="", help="substring of the file name")
    p.add_argument("--tag", action="append", default=[], help="required tag (repeatable)")
    p.add_argument("--exact", action="store_true", help="exact name match")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("download", help="download one file")
    _add_common(p)
    p.add_argument("--name", required=True, help="file name (substring unless --exact)")
    p.add_argument("--tag", action="append", default=[], help="required tag (repeatable)")
    p.add_argument("--exact", action="store_true")
    p.add_argument("-o", "--output", help="output file or directory")
    p.add_argument("--all", action="store_true", help="download every match")
    p.set_defaults(func=cmd_download)

    p = sub.add_parser("download-all", help="download every install-manifest file for the tags")
    _add_common(p)
    p.add_argument("--name", default="", help="only names containing this substring")
    p.add_argument("--tag", action="append", default=[], help="required tag (repeatable)")
    p.add_argument("-o", "--output", required=True)
    p.set_defaults(func=cmd_download_all)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
