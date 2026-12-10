"""
Threat Intelligence, SSL Certificate, Domain Age, Redirect Inspection,
and TTL Caching Engine for the OminiShield Extension Backend.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

try:
    import whois  # type: ignore
except ImportError:  # pragma: no cover
    whois = None

logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OPENPHISH_FEED_PATH = os.path.join(BASE_DIR, "openphish_feed.txt")


class TTLCache:
    """Bounded thread-safe LRU + TTL in-memory cache."""

    def __init__(self, max_size: int = 2000, default_ttl_seconds: int = 900) -> None:
        self.max_size = max_size
        self.default_ttl = default_ttl_seconds
        self._store: OrderedDict[str, Tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[Any]:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if now > expires_at:
                del self._store[key]
                return None
            self._store.move_to_end(key)
            return value

    def set(self, key: str, value: Any, ttl_seconds: Optional[int] = None) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl
        expires_at = time.monotonic() + ttl
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (expires_at, value)
            while len(self._store) > self.max_size:
                self._store.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()

    def size(self) -> int:
        with self._lock:
            return len(self._store)


def _extract_registrable_domain(hostname: str) -> str:
    parts = [p for p in hostname.lower().split(".") if p]
    if len(parts) <= 2:
        return hostname.lower()
    # Handle common two-level public suffixes like .co.uk, .co.in, .com.au
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "edu", "gov", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class ThreatIntelService:
    """Coordinates cached threat-feed matching, SSL checks, WHOIS age, and redirect inspection."""

    def __init__(self) -> None:
        self.url_cache = TTLCache(max_size=2500, default_ttl_seconds=600)
        self.domain_cache = TTLCache(max_size=1500, default_ttl_seconds=3600)
        self._openphish_urls: Set[str] = set()
        self._openphish_hosts: Set[str] = set()
        self._last_feed_refresh: float = 0.0
        self._feed_lock = threading.Lock()
        self._inflight: Dict[str, asyncio.Future] = {}
        self._load_local_feed()

    def _load_local_feed(self) -> None:
        if not os.path.exists(OPENPHISH_FEED_PATH):
            return
        try:
            with open(OPENPHISH_FEED_PATH, "r", encoding="utf-8") as f:
                urls = {ln.strip().rstrip("/") for ln in f if ln.strip() and not ln.startswith("#")}
            hosts = set()
            for u in urls:
                h = (urlparse(u).hostname or "").lower()
                if h:
                    hosts.add(h)
            with self._feed_lock:
                self._openphish_urls = urls
                self._openphish_hosts = hosts
            logger.info(f"Loaded {len(urls)} OpenPhish threat feed entries.")
        except Exception as exc:
            logger.warning(f"Failed to load OpenPhish feed: {exc}")

    def refresh_feed_async(self) -> None:
        now = time.monotonic()
        if now - self._last_feed_refresh < 3600:
            return
        self._last_feed_refresh = now

        def _worker() -> None:
            try:
                req = urllib.request.Request(
                    "https://openphish.com/feed.txt",
                    headers={"User-Agent": "OminiShield-Extension/2.0"},
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    lines = [
                        ln.strip()
                        for ln in resp.read().decode("utf-8", errors="ignore").splitlines()
                        if ln.strip() and not ln.startswith("#")
                    ]
                if lines:
                    with open(OPENPHISH_FEED_PATH, "w", encoding="utf-8") as f:
                        f.write("\n".join(lines) + "\n")
                    self._load_local_feed()
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def check_openphish(self, url: str, hostname: str) -> Dict[str, Any]:
        normalized = url.strip().rstrip("/")
        with self._feed_lock:
            exact_hit = normalized in self._openphish_urls
            host_hit = hostname.lower() in self._openphish_hosts
            feed_size = len(self._openphish_urls)
        return {
            "feed": "OpenPhish",
            "feed_entries": feed_size,
            "exact_match": exact_hit,
            "host_match": host_hit,
            "matched": exact_hit or host_hit,
        }

    def check_ssl_sync(self, hostname: str, port: int = 443) -> Dict[str, Any]:
        if not hostname:
            return {"checked": False, "ssl_valid": None, "reason": "No hostname"}
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((hostname, port), timeout=1.2) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
            not_after = cert.get("notAfter") if cert else None
            days_remaining = None
            expired = False
            if not_after:
                exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_remaining = int((exp_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
                expired = days_remaining < 0
            issuer_tuples = cert.get("issuer", ()) if cert else ()
            issuer_cn = None
            for rdn in issuer_tuples:
                for k, v in rdn:
                    if k in ("organizationName", "commonName"):
                        issuer_cn = v
            return {
                "checked": True,
                "ssl_valid": not expired,
                "expired": expired,
                "days_to_expiry": days_remaining,
                "issuer": issuer_cn,
                "self_signed_or_untrusted": False,
            }
        except ssl.SSLCertVerificationError as exc:
            return {
                "checked": True,
                "ssl_valid": False,
                "expired": False,
                "days_to_expiry": None,
                "issuer": None,
                "self_signed_or_untrusted": True,
                "error": str(exc.verify_message if hasattr(exc, "verify_message") else exc),
            }
        except Exception:
            return {
                "checked": False,
                "ssl_valid": None,
                "expired": None,
                "days_to_expiry": None,
                "issuer": None,
                "self_signed_or_untrusted": False,
            }

    def check_domain_age_sync(self, hostname: str) -> Dict[str, Any]:
        if whois is None or not hostname:
            return {"checked": False, "domain_age_days": None, "registrar": None}
        reg_domain = _extract_registrable_domain(hostname)
        try:
            w = whois.whois(reg_domain)
            creation = getattr(w, "creation_date", None)
            if isinstance(creation, list):
                creation = creation[0] if creation else None
            age_days = None
            if isinstance(creation, datetime):
                if creation.tzinfo is None:
                    creation = creation.replace(tzinfo=timezone.utc)
                age_days = max(0, int((datetime.now(timezone.utc) - creation).total_seconds() // 86400))
            registrar = getattr(w, "registrar", None)
            if isinstance(registrar, list):
                registrar = registrar[0] if registrar else None
            return {
                "checked": True,
                "registrable_domain": reg_domain,
                "domain_age_days": age_days,
                "registrar": str(registrar) if registrar else None,
            }
        except Exception:
            return {
                "checked": False,
                "registrable_domain": reg_domain,
                "domain_age_days": None,
                "registrar": None,
            }

    def inspect_redirects_sync(self, url: str, max_hops: int = 3) -> Dict[str, Any]:
        hops: List[str] = []
        current = url
        cross_domain_redirect = False
        orig_host = (urlparse(url).hostname or "").lower()

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(_NoRedirect)
        try:
            for _ in range(max_hops):
                req = urllib.request.Request(
                    current,
                    method="HEAD",
                    headers={"User-Agent": "OminiShield-RedirectInspector/2.0"},
                )
                try:
                    with opener.open(req, timeout=1.1) as resp:
                        break
                except urllib.error.HTTPError as exc:
                    if exc.code in (301, 302, 303, 307, 308):
                        loc = exc.headers.get("Location")
                        if not loc:
                            break
                        next_url = urllib.request.urljoin(current, loc)
                        hops.append(next_url)
                        next_host = (urlparse(next_url).hostname or "").lower()
                        if next_host and next_host != orig_host and not next_host.endswith(f".{orig_host}"):
                            cross_domain_redirect = True
                        current = next_url
                    else:
                        break
        except Exception:
            pass

        return {
            "checked": True,
            "redirect_count": len(hops),
            "cross_domain_redirect": cross_domain_redirect,
            "redirect_chain": hops,
        }

    def check_external_apis_sync(self, url: str) -> Dict[str, Any]:
        """Optional Google Safe Browsing v4 & VirusTotal checks if API keys exist in env."""
        gsb_key = (os.getenv("GOOGLE_SAFE_BROWSING_API_KEY") or "").strip()
        vt_key = (os.getenv("VIRUSTOTAL_API_KEY") or "").strip()

        results: Dict[str, Any] = {
            "google_safe_browsing": {"status": "unconfigured", "flagged": False},
            "virustotal": {"status": "unconfigured", "malicious": 0},
        }

        if gsb_key:
            try:
                endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={gsb_key}"
                body = json.dumps({
                    "client": {"clientId": "ominishield", "clientVersion": "2.0"},
                    "threatInfo": {
                        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": url}],
                    },
                }).encode("utf-8")
                req = urllib.request.Request(endpoint, data=body, headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=1.5) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                matches = data.get("matches", [])
                results["google_safe_browsing"] = {
                    "status": "checked",
                    "flagged": len(matches) > 0,
                    "matches": [m.get("threatType") for m in matches],
                }
            except Exception as exc:
                results["google_safe_browsing"] = {"status": "error", "flagged": False, "error": str(exc)}

        if vt_key:
            try:
                url_id = hashlib.sha256(url.encode("utf-8")).hexdigest()
                # Check VT URL report via base64 URL id (v3 standard)
                import base64
                b64_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
                req = urllib.request.Request(
                    f"https://www.virustotal.com/api/v3/urls/{b64_id}",
                    headers={"x-apikey": vt_key, "accept": "application/json"},
                    method="GET",
                )
                with urllib.request.urlopen(req, timeout=1.5) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                results["virustotal"] = {
                    "status": "checked",
                    "malicious": int(stats.get("malicious", 0)),
                    "suspicious": int(stats.get("suspicious", 0)),
                    "url_sha256": url_id,
                }
            except urllib.error.HTTPError as exc:
                results["virustotal"] = {
                    "status": "not_found" if exc.code == 404 else "error",
                    "malicious": 0,
                }
            except Exception:
                results["virustotal"] = {"status": "error", "malicious": 0}

        return results

    async def get_domain_intel(
        self,
        url: str,
        hostname: str,
        is_https: bool,
        should_check_redirects: bool = False,
        fast_mode: bool = False,
    ) -> Dict[str, Any]:
        """Fetch cached domain intel (SSL, WHOIS age, external APIs, optional redirects) with hard timeout."""
        openphish = self.check_openphish(url, hostname)
        if fast_mode or not hostname:
            return {
                "openphish": openphish,
                "ssl": {"checked": False, "ssl_valid": None},
                "whois": {"checked": False, "domain_age_days": None},
                "redirects": {"checked": False, "redirect_count": 0, "cross_domain_redirect": False},
                "external_apis": {
                    "google_safe_browsing": {"status": "skipped_fast_mode", "flagged": False},
                    "virustotal": {"status": "skipped_fast_mode", "malicious": 0},
                },
            }

        reg_domain = _extract_registrable_domain(hostname)
        cached_domain = self.domain_cache.get(reg_domain)

        if cached_domain is None:
            loop = asyncio.get_running_loop()
            ssl_future = loop.run_in_executor(None, self.check_ssl_sync, hostname) if is_https else None
            whois_future = loop.run_in_executor(None, self.check_domain_age_sync, hostname)

            ssl_res = {"checked": False, "ssl_valid": None, "reason": "Non-HTTPS URL"}
            whois_res = {"checked": False, "domain_age_days": None}

            try:
                if ssl_future:
                    ssl_res = await asyncio.wait_for(ssl_future, timeout=1.4)
            except Exception:
                pass
            try:
                whois_res = await asyncio.wait_for(whois_future, timeout=1.6)
            except Exception:
                pass

            cached_domain = {"ssl": ssl_res, "whois": whois_res}
            self.domain_cache.set(reg_domain, cached_domain)

        redir_res = {"checked": False, "redirect_count": 0, "cross_domain_redirect": False, "redirect_chain": []}
        if should_check_redirects:
            try:
                loop = asyncio.get_running_loop()
                redir_res = await asyncio.wait_for(
                    loop.run_in_executor(None, self.inspect_redirects_sync, url),
                    timeout=1.6,
                )
            except Exception:
                pass

        ext_apis = self.check_external_apis_sync(url)

        return {
            "openphish": openphish,
            "ssl": cached_domain["ssl"],
            "whois": cached_domain["whois"],
            "redirects": redir_res,
            "external_apis": ext_apis,
        }
