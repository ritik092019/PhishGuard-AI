"""
Static File & Malware Analyzer for OminiShield.
Performs strictly static analysis (never executes uploaded files):
- SHA-256 hashing & magic-byte file type verification
- Shannon entropy analysis (whole-file, chunked, and PE sections)
- YARA signature matching (on file and bounded in-memory archive entries)
- Format-specific metadata extraction (PDF, PE/EXE, APK, ZIP, Office OLE2/OOXML)
- Optional hash-only VirusTotal v3 reputation lookup with explicit user consent
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import struct
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

try:
    import yara  # type: ignore
except ImportError:  # pragma: no cover
    yara = None

from config.settings import get_settings

logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
YARA_RULES_PATH = os.path.join(BASE_DIR, "yara_rules", "malware_rules.yar")

MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB secure upload limit
MAX_INNER_ENTRY_SCAN_BYTES = 5 * 1024 * 1024  # 5 MB per archive entry
MAX_TOTAL_ARCHIVE_SCAN_BYTES = 15 * 1024 * 1024  # 15 MB total decompressed scan budget

SUPPORTED_EXTENSIONS = {
    ".pdf",
    ".exe",
    ".dll",
    ".apk",
    ".zip",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".docm",
    ".xlsm",
    ".pptm",
}

EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi", ".apk"}

SUSPICIOUS_PE_APIS = (
    b"VirtualAllocEx",
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"NtUnmapViewOfSection",
    b"VirtualProtect",
    b"URLDownloadToFile",
    b"WinHttpOpen",
    b"InternetOpenUrl",
    b"ShellExecute",
    b"WinExec",
    b"CreateProcess",
    b"RegSetValueEx",
    b"IsDebuggerPresent",
    b"GetAsyncKeyState",
)

APK_DANGEROUS_PERMISSIONS = (
    "RECEIVE_SMS",
    "READ_SMS",
    "SEND_SMS",
    "REQUEST_INSTALL_PACKAGES",
    "SYSTEM_ALERT_WINDOW",
    "BIND_ACCESSIBILITY_SERVICE",
    "READ_CONTACTS",
    "RECORD_AUDIO",
    "READ_CALL_LOG",
)


def calculate_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def compute_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class StaticFileAnalyzer:
    """Thread-safe static malware analysis engine."""

    def __init__(self, rules_path: str = YARA_RULES_PATH) -> None:
        self.rules_path = rules_path
        self.yara_rules = None
        self.yara_rule_count = 0
        self._load_yara_rules()

    def _load_yara_rules(self) -> None:
        if yara is None:
            logger.warning("yara-python is not installed; YARA scanning unavailable.")
            return
        if not os.path.exists(self.rules_path):
            logger.warning(f"YARA rules file not found: {self.rules_path}")
            return
        try:
            self.yara_rules = yara.compile(filepath=self.rules_path)
            with open(self.rules_path, "r", encoding="utf-8") as f:
                self.yara_rule_count = len(re.findall(r"^\s*rule\s+\w+", f.read(), flags=re.MULTILINE))
            logger.info(f"Compiled {self.yara_rule_count} YARA rules from {self.rules_path}")
        except Exception as exc:
            logger.error(f"Failed to compile YARA rules: {exc}")
            self.yara_rules = None

    def get_capabilities(self) -> Dict[str, Any]:
        settings = get_settings()
        vt_key = (os.getenv("VIRUSTOTAL_API_KEY") or settings.VIRUSTOTAL_API_KEY or "").strip()
        return {
            "max_file_size_mb": round(MAX_FILE_SIZE_BYTES / (1024 * 1024), 1),
            "max_file_size_bytes": MAX_FILE_SIZE_BYTES,
            "supported_extensions": sorted(SUPPORTED_EXTENSIONS),
            "yara_enabled": self.yara_rules is not None,
            "yara_rule_count": self.yara_rule_count,
            "virustotal_configured": bool(vt_key),
            "static_only": True,
        }

    def analyze_file(
        self,
        file_path: str,
        original_filename: str,
        virustotal_consent: bool = False,
    ) -> Dict[str, Any]:
        file_size = os.path.getsize(file_path)
        sha256 = compute_sha256(file_path)
        _, declared_ext = os.path.splitext(original_filename.lower())

        with open(file_path, "rb") as f:
            raw_bytes = f.read()

        entropy_info = self._analyze_entropy(raw_bytes)
        type_info = self._verify_file_type(file_path, raw_bytes, declared_ext)

        # Format-specific static metadata extraction
        detected_category = type_info["detected_category"]
        format_metadata: Dict[str, Any] = {}
        suspicious_indicators: List[str] = []
        extra_yara_targets: List[Tuple[str, bytes]] = []

        if type_info["extension_mismatch"]:
            suspicious_indicators.append(
                f"Extension mismatch: file extension '{declared_ext or 'none'}' does not match detected {type_info['detected_label']} header"
            )

        if detected_category == "pdf":
            pdf_meta, pdf_flags = self._extract_pdf_metadata(raw_bytes)
            format_metadata = pdf_meta
            suspicious_indicators.extend(pdf_flags)
        elif detected_category == "pe":
            pe_meta, pe_flags = self._extract_pe_metadata(raw_bytes)
            format_metadata = pe_meta
            suspicious_indicators.extend(pe_flags)
        elif detected_category in ("zip", "apk", "ooxml"):
            zip_meta, zip_flags, extra_yara_targets = self._extract_zip_metadata(file_path, detected_category)
            format_metadata = zip_meta
            suspicious_indicators.extend(zip_flags)
        elif detected_category == "ole_office":
            ole_meta, ole_flags = self._extract_ole_metadata(raw_bytes)
            format_metadata = ole_meta
            suspicious_indicators.extend(ole_flags)
        else:
            suspicious_indicators.append("File header does not match a known PDF, PE, APK, ZIP, or Office signature")

        # Entropy anomaly assessment (avoid false-flagging normal deflate containers)
        is_compressed_container = detected_category in ("zip", "apk", "ooxml")
        if not is_compressed_container:
            if entropy_info["overall_entropy"] >= 7.2:
                suspicious_indicators.append(
                    f"High file entropy ({entropy_info['overall_entropy']}/8.0) indicates possible packing or encryption"
                )
            elif entropy_info["high_entropy_chunk_ratio"] >= 0.45:
                suspicious_indicators.append(
                    f"{round(entropy_info['high_entropy_chunk_ratio'] * 100)}% of 4KB blocks have high entropy (>7.2), suggesting obfuscated sections"
                )

        # YARA scan on main file + bounded archive entries
        yara_matches = self._run_yara_scans(file_path, extra_yara_targets)
        detected_threats: List[Dict[str, Any]] = []
        for m in yara_matches:
            detected_threats.append({
                "rule": m["rule"],
                "severity": m["severity"],
                "category": m["category"],
                "description": m["description"],
                "location": m["location"],
            })

        # Optional hash-only VirusTotal reputation check (requires explicit consent)
        virustotal = self._query_virustotal_hash(sha256, virustotal_consent)
        if virustotal["status"] == "checked":
            if virustotal["malicious"] > 0:
                detected_threats.append({
                    "rule": "VirusTotal_Hash_Reputation",
                    "severity": "critical" if virustotal["malicious"] >= 5 else "high",
                    "category": "Threat Intelligence",
                    "description": f"{virustotal['malicious']} of {virustotal['total_engines']} security vendors flagged this SHA-256 hash as malicious.",
                    "location": "VirusTotal v3",
                })
            elif virustotal["suspicious"] > 0:
                suspicious_indicators.append(
                    f"VirusTotal reported {virustotal['suspicious']} suspicious vendor verdict(s) for this SHA-256 hash"
                )

        # Compute deterministic 0-100 risk score and verdict
        risk_score, verdict = self._calculate_risk_and_verdict(
            detected_category=detected_category,
            type_info=type_info,
            entropy_info=entropy_info,
            yara_matches=yara_matches,
            suspicious_indicators=suspicious_indicators,
            virustotal=virustotal,
            format_metadata=format_metadata,
        )

        # Deduplicate indicators while preserving order
        unique_indicators = list(dict.fromkeys(suspicious_indicators))
        recommended_actions = self._build_recommendations(verdict, type_info, detected_threats, unique_indicators)

        return {
            "filename": os.path.basename(original_filename),
            "file_size_bytes": file_size,
            "sha256": sha256,
            "declared_extension": declared_ext or "none",
            "file_verification": type_info,
            "entropy": entropy_info,
            "metadata": format_metadata,
            "yara_enabled": self.yara_rules is not None,
            "yara_matches": yara_matches,
            "virustotal": virustotal,
            "risk_score": risk_score,
            "verdict": verdict,
            "detected_threats": detected_threats,
            "suspicious_indicators": unique_indicators,
            "recommended_actions": recommended_actions,
            "static_analysis_only": True,
            "temp_file_deleted": True,
        }

    def _analyze_entropy(self, raw_bytes: bytes) -> Dict[str, Any]:
        overall = calculate_shannon_entropy(raw_bytes)
        chunk_size = 4096
        chunks = [raw_bytes[i:i + chunk_size] for i in range(0, len(raw_bytes), chunk_size)] if raw_bytes else []
        chunk_entropies = [calculate_shannon_entropy(c) for c in chunks]
        high_chunks = sum(1 for e in chunk_entropies if e >= 7.2)
        max_chunk = max(chunk_entropies) if chunk_entropies else 0.0
        ratio = round(high_chunks / len(chunk_entropies), 3) if chunk_entropies else 0.0

        classification = "normal"
        if overall >= 7.2:
            classification = "high"
        elif overall >= 6.4:
            classification = "elevated"

        return {
            "overall_entropy": overall,
            "max_chunk_entropy": round(max_chunk, 3),
            "high_entropy_chunk_ratio": ratio,
            "classification": classification,
        }

    def _verify_file_type(self, file_path: str, raw_bytes: bytes, declared_ext: str) -> Dict[str, Any]:
        header = raw_bytes[:16]
        detected_category = "unknown"
        detected_label = "Unknown Binary / Unrecognized Format"
        mime_type = "application/octet-stream"
        expected_exts: set[str] = set()

        if header.startswith(b"%PDF-"):
            detected_category = "pdf"
            detected_label = "PDF Document"
            mime_type = "application/pdf"
            expected_exts = {".pdf"}
        elif header.startswith(b"MZ"):
            detected_category = "pe"
            detected_label = "Windows PE Executable / DLL"
            mime_type = "application/vnd.microsoft.portable-executable"
            expected_exts = {".exe", ".dll"}
        elif header.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"):
            detected_category = "ole_office"
            detected_label = "Legacy Microsoft Office (OLE2)"
            mime_type = "application/x-ole-storage"
            expected_exts = {".doc", ".xls", ".ppt"}
        elif header[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
            detected_category = "zip"
            detected_label = "ZIP Archive"
            mime_type = "application/zip"
            expected_exts = {".zip"}
            try:
                with zipfile.ZipFile(file_path, "r") as zf:
                    names = set(zf.namelist())
                    if "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names):
                        detected_category = "apk"
                        detected_label = "Android Package (APK)"
                        mime_type = "application/vnd.android.package-archive"
                        expected_exts = {".apk"}
                    elif "[Content_Types].xml" in names:
                        detected_category = "ooxml"
                        if any(n.startswith("word/") for n in names):
                            detected_label = "Microsoft Word (OOXML)"
                            mime_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                            expected_exts = {".docx", ".docm"}
                        elif any(n.startswith("xl/") for n in names):
                            detected_label = "Microsoft Excel (OOXML)"
                            mime_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                            expected_exts = {".xlsx", ".xlsm"}
                        elif any(n.startswith("ppt/") for n in names):
                            detected_label = "Microsoft PowerPoint (OOXML)"
                            mime_type = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                            expected_exts = {".pptx", ".pptm"}
                        else:
                            detected_label = "Office OOXML Document"
                            expected_exts = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm"}
            except zipfile.BadZipFile:
                detected_category = "unknown"
                detected_label = "Corrupted ZIP Container"

        extension_mismatch = bool(
            declared_ext and expected_exts and declared_ext not in expected_exts
        )
        verified = detected_category != "unknown" and not extension_mismatch

        return {
            "detected_category": detected_category,
            "detected_label": detected_label,
            "mime_type": mime_type,
            "magic_hex": header[:8].hex().upper(),
            "extension_mismatch": extension_mismatch,
            "verified": verified,
        }

    def _extract_pdf_metadata(self, raw_bytes: bytes) -> Tuple[Dict[str, Any], List[str]]:
        flags: List[str] = []
        text = raw_bytes[:2 * 1024 * 1024].decode("latin-1", errors="ignore")

        version_match = re.match(r"%PDF-(\d\.\d)", text)
        pdf_version = version_match.group(1) if version_match else "Unknown"

        def _extract_pdf_tag(tag: str) -> Optional[str]:
            m = re.search(rf"/{tag}\s*\(([^){{}}]{{1,120}})\)", text)
            return m.group(1).strip() if m else None

        js_count = len(re.findall(r"/(?:JavaScript|JS)\b", text))
        open_action_count = len(re.findall(r"/(?:OpenAction|AA)\b", text))
        launch_count = len(re.findall(r"/Launch\b", text))
        embedded_count = len(re.findall(r"/EmbeddedFile\b", text))
        objstm_count = len(re.findall(r"/ObjStm\b", text))
        uris = list(dict.fromkeys(re.findall(r"https?://[^\s\)<>\"']{4,120}", text)))[:15]

        if js_count > 0:
            flags.append(f"PDF contains {js_count} embedded JavaScript marker(s)")
        if open_action_count > 0 and js_count > 0:
            flags.append("PDF triggers JavaScript automatically via /OpenAction or /AA")
        elif open_action_count > 0:
            flags.append("PDF specifies automatic /OpenAction or /AA trigger")
        if launch_count > 0:
            flags.append("PDF contains /Launch action capable of invoking external commands")
        if embedded_count > 0:
            flags.append(f"PDF embeds {embedded_count} attached file stream(s)")

        metadata = {
            "format": "PDF",
            "pdf_version": pdf_version,
            "author": _extract_pdf_tag("Author"),
            "creator": _extract_pdf_tag("Creator"),
            "producer": _extract_pdf_tag("Producer"),
            "title": _extract_pdf_tag("Title"),
            "javascript_markers": js_count,
            "auto_action_markers": open_action_count,
            "launch_markers": launch_count,
            "embedded_files": embedded_count,
            "object_streams": objstm_count,
            "extracted_uris": uris,
        }
        return metadata, flags

    def _extract_pe_metadata(self, raw_bytes: bytes) -> Tuple[Dict[str, Any], List[str]]:
        flags: List[str] = []
        metadata: Dict[str, Any] = {"format": "PE", "valid_pe_header": False}

        if len(raw_bytes) < 64:
            flags.append("Truncated PE/MZ header")
            return metadata, flags

        e_lfanew = struct.unpack_from("<I", raw_bytes, 0x3C)[0]
        if e_lfanew + 24 > len(raw_bytes) or raw_bytes[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            flags.append("Invalid or malformed PE signature after MZ header")
            return metadata, flags

        machine, num_sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", raw_bytes, e_lfanew + 4
        )
        arch_map = {0x014C: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xAA64: "ARM64"}
        arch = arch_map.get(machine, f"0x{machine:04X}")
        is_dll = bool(characteristics & 0x2000)

        compile_time = None
        if timestamp > 0:
            try:
                compile_time = datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
            except (OverflowError, OSError, ValueError):
                compile_time = None

        opt_offset = e_lfanew + 24
        subsystem_label = "Unknown"
        if opt_offset + opt_size <= len(raw_bytes) and opt_size >= 70:
            magic = struct.unpack_from("<H", raw_bytes, opt_offset)[0]
            subsys_offset = opt_offset + 68
            if magic in (0x10B, 0x20B) and subsys_offset + 2 <= len(raw_bytes):
                subsys = struct.unpack_from("<H", raw_bytes, subsys_offset)[0]
                subsystem_label = {2: "Windows GUI", 3: "Windows Console", 1: "Native"}.get(
                    subsys, f"Subsystem {subsys}"
                )

        sections_offset = opt_offset + opt_size
        sections: List[Dict[str, Any]] = []
        suspicious_sections: List[str] = []

        for idx in range(min(num_sections, 32)):
            sec_off = sections_offset + idx * 40
            if sec_off + 40 > len(raw_bytes):
                break
            raw_name = raw_bytes[sec_off:sec_off + 8].split(b"\x00", 1)[0]
            sec_name = raw_name.decode("ascii", errors="replace") or f"sec_{idx}"
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", raw_bytes, sec_off + 8)
            sec_data = raw_bytes[raw_ptr:raw_ptr + raw_size] if raw_ptr < len(raw_bytes) else b""
            sec_entropy = calculate_shannon_entropy(sec_data)
            sections.append({
                "name": sec_name,
                "virtual_size": vsize,
                "raw_size": raw_size,
                "entropy": sec_entropy,
            })
            if sec_entropy >= 7.2:
                suspicious_sections.append(f"{sec_name} ({sec_entropy})")
            if sec_name.upper().startswith("UPX"):
                flags.append(f"UPX packer section detected ({sec_name})")

        if suspicious_sections:
            flags.append(f"High-entropy PE section(s) detected: {', '.join(suspicious_sections[:4])}")

        found_apis = [api.decode("ascii") for api in SUSPICIOUS_PE_APIS if api in raw_bytes]
        if len(found_apis) >= 3:
            flags.append(f"References sensitive Windows APIs: {', '.join(found_apis[:5])}")

        metadata.update({
            "valid_pe_header": True,
            "architecture": arch,
            "is_dll": is_dll,
            "subsystem": subsystem_label,
            "compile_timestamp": compile_time,
            "section_count": num_sections,
            "sections": sections,
            "suspicious_api_strings": found_apis,
        })
        return metadata, flags

    def _extract_zip_metadata(
        self, file_path: str, category: str
    ) -> Tuple[Dict[str, Any], List[str], List[Tuple[str, bytes]]]:
        flags: List[str] = []
        inner_targets: List[Tuple[str, bytes]] = []
        metadata: Dict[str, Any] = {"format": category.upper()}

        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                infos = zf.infolist()
                total_compressed = sum(max(0, i.compress_size) for i in infos)
                total_uncompressed = sum(max(0, i.file_size) for i in infos)
                ratio = round(total_uncompressed / max(1, total_compressed), 2)

                if ratio > 100 or total_uncompressed > 500 * 1024 * 1024:
                    flags.append(f"Abnormal compression ratio ({ratio}x) — potential zip bomb")

                embedded_execs: List[str] = []
                macro_files: List[str] = []
                external_rels = False
                apk_permissions: List[str] = []
                has_classes_dex = False

                scan_budget = MAX_TOTAL_ARCHIVE_SCAN_BYTES
                for info in infos:
                    if info.is_dir():
                        continue
                    lower_name = info.filename.lower()
                    _, ext = os.path.splitext(lower_name)

                    if category == "zip" and ext in EXECUTABLE_EXTENSIONS:
                        embedded_execs.append(info.filename)
                    if "vbaproject.bin" in lower_name or "macrosheets" in lower_name:
                        macro_files.append(info.filename)
                    if lower_name.endswith("classes.dex"):
                        has_classes_dex = True

                    # Read bounded entry safely into memory for static inspection only
                    if info.file_size <= MAX_INNER_ENTRY_SCAN_BYTES and scan_budget >= info.file_size:
                        try:
                            data = zf.read(info.filename)
                            scan_budget -= len(data)
                        except Exception:
                            continue

                        if category in ("zip", "ooxml", "apk") and (
                            "vbaproject" in lower_name
                            or ext in EXECUTABLE_EXTENSIONS
                            or lower_name.endswith((".xml", ".rels", ".dex"))
                        ):
                            inner_targets.append((info.filename, data))

                        if category == "ooxml" and lower_name.endswith(".rels"):
                            rel_text = data.decode("utf-8", errors="ignore")
                            if 'TargetMode="External"' in rel_text and re.search(r"https?://", rel_text, re.I):
                                external_rels = True

                        if category == "apk" and lower_name == "androidmanifest.xml":
                            manifest_text = data.decode("latin-1", errors="ignore")
                            for perm in APK_DANGEROUS_PERMISSIONS:
                                if perm in manifest_text and perm not in apk_permissions:
                                    apk_permissions.append(perm)

                if embedded_execs:
                    flags.append(
                        f"Archive contains executable/script file(s): {', '.join(embedded_execs[:5])}"
                    )
                if macro_files:
                    flags.append(f"Office document contains VBA macro stream(s): {', '.join(macro_files)}")
                if external_rels:
                    flags.append("Office OOXML relationship references external remote URL (possible template injection)")
                if len(apk_permissions) >= 3:
                    flags.append(
                        f"APK requests sensitive permissions: {', '.join(apk_permissions[:5])}"
                    )

                metadata.update({
                    "entry_count": len(infos),
                    "total_compressed_bytes": total_compressed,
                    "total_uncompressed_bytes": total_uncompressed,
                    "compression_ratio": ratio,
                    "sample_entries": [i.filename for i in infos[:20]],
                    "embedded_executables": embedded_execs,
                    "macro_streams": macro_files,
                    "external_relationships": external_rels,
                    "has_classes_dex": has_classes_dex if category == "apk" else None,
                    "detected_permissions": apk_permissions if category == "apk" else None,
                })
        except zipfile.BadZipFile:
            flags.append("Archive structure is malformed or corrupted")

        return metadata, flags, inner_targets

    def _extract_ole_metadata(self, raw_bytes: bytes) -> Tuple[Dict[str, Any], List[str]]:
        flags: List[str] = []
        text = raw_bytes[:5 * 1024 * 1024].decode("latin-1", errors="ignore")
        has_vba = "_VBA_PROJECT" in text or "Macros" in text or "VBA" in text
        auto_markers = [
            kw for kw in ("AutoOpen", "Auto_Open", "Document_Open", "Workbook_Open")
            if kw.lower() in text.lower()
        ]
        exec_markers = [
            kw for kw in ("WScript.Shell", "PowerShell", "URLDownloadToFile", "CreateObject", "Shell")
            if kw.lower() in text.lower()
        ]

        if has_vba:
            flags.append("Legacy Office document contains embedded VBA macro storage")
        if auto_markers:
            flags.append(f"Auto-execution macro trigger(s) found: {', '.join(auto_markers)}")
        if exec_markers and has_vba:
            flags.append(f"Macro references shell/download primitive(s): {', '.join(exec_markers)}")

        metadata = {
            "format": "OLE2 Office",
            "has_vba_macros": has_vba,
            "auto_exec_markers": auto_markers,
            "suspicious_macro_strings": exec_markers,
        }
        return metadata, flags

    def _run_yara_scans(
        self, file_path: str, extra_targets: List[Tuple[str, bytes]]
    ) -> List[Dict[str, Any]]:
        if self.yara_rules is None:
            return []

        matches: List[Dict[str, Any]] = []
        seen: set[Tuple[str, str]] = set()

        def _collect(raw_matches: Any, location: str) -> None:
            for m in raw_matches:
                key = (m.rule, location)
                if key in seen:
                    continue
                seen.add(key)
                meta = getattr(m, "meta", {}) or {}
                matched_strings = []
                for s in getattr(m, "strings", [])[:5]:
                    ident = getattr(s, "identifier", None)
                    if ident:
                        matched_strings.append(str(ident))
                matches.append({
                    "rule": m.rule,
                    "severity": str(meta.get("severity", "medium")).lower(),
                    "category": str(meta.get("category", "YARA Signature")),
                    "description": str(meta.get("description", f"Matched YARA rule {m.rule}")),
                    "score": int(meta.get("score", 25)),
                    "location": location,
                    "matched_identifiers": list(dict.fromkeys(matched_strings)),
                })

        try:
            _collect(self.yara_rules.match(filepath=file_path, timeout=10), "file")
            for entry_name, entry_bytes in extra_targets:
                _collect(self.yara_rules.match(data=entry_bytes, timeout=5), entry_name)
        except Exception as exc:
            logger.warning(f"YARA scan error: {exc}")

        return matches

    def _query_virustotal_hash(self, sha256: str, user_consent: bool) -> Dict[str, Any]:
        if not user_consent:
            return {
                "status": "skipped_no_consent",
                "message": "Skipped — user consent not granted for third-party SHA-256 hash lookup.",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "total_engines": 0,
                "permalink": None,
            }

        settings = get_settings()
        api_key = (os.getenv("VIRUSTOTAL_API_KEY") or settings.VIRUSTOTAL_API_KEY or "").strip()
        if not api_key:
            return {
                "status": "unavailable_no_key",
                "message": "Unavailable — VIRUSTOTAL_API_KEY is not configured on the backend.",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "total_engines": 0,
                "permalink": None,
            }

        url = f"https://www.virustotal.com/api/v3/files/{sha256}"
        req = urllib.request.Request(
            url,
            headers={"x-apikey": api_key, "accept": "application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                attrs = body.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                harmless = int(stats.get("harmless", 0))
                undetected = int(stats.get("undetected", 0))
                total = malicious + suspicious + harmless + undetected
                return {
                    "status": "checked",
                    "message": f"Checked SHA-256 against {total} engines on VirusTotal.",
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "total_engines": total,
                    "reputation": attrs.get("reputation"),
                    "meaningful_name": attrs.get("meaningful_name"),
                    "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
                }
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return {
                    "status": "not_found",
                    "message": "Hash not found in VirusTotal database (no prior submissions).",
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0,
                    "total_engines": 0,
                    "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
                }
            return {
                "status": "error",
                "message": f"VirusTotal API error (HTTP {exc.code}).",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "total_engines": 0,
                "permalink": None,
            }
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return {
                "status": "error",
                "message": f"VirusTotal lookup failed: {exc}",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "total_engines": 0,
                "permalink": None,
            }

    def _calculate_risk_and_verdict(
        self,
        detected_category: str,
        type_info: Dict[str, Any],
        entropy_info: Dict[str, Any],
        yara_matches: List[Dict[str, Any]],
        suspicious_indicators: List[str],
        virustotal: Dict[str, Any],
        format_metadata: Dict[str, Any],
    ) -> Tuple[int, str]:
        score = 0.0

        for m in yara_matches:
            score += float(m.get("score", 25))

        if type_info["extension_mismatch"]:
            score += 35.0

        if detected_category not in ("zip", "apk", "ooxml"):
            if entropy_info["overall_entropy"] >= 7.2:
                score += 20.0
            elif entropy_info["high_entropy_chunk_ratio"] >= 0.45:
                score += 12.0

        if detected_category == "pe":
            high_sec = [s for s in format_metadata.get("sections", []) if s.get("entropy", 0) >= 7.2]
            if high_sec:
                score += 15.0
            apis = format_metadata.get("suspicious_api_strings", [])
            if len(apis) >= 3:
                score += 15.0
        elif detected_category == "pdf":
            if format_metadata.get("launch_markers", 0) > 0:
                score += 35.0
            if format_metadata.get("javascript_markers", 0) > 0:
                score += 15.0
            if format_metadata.get("auto_action_markers", 0) > 0:
                score += 15.0
            if format_metadata.get("embedded_files", 0) > 0:
                score += 10.0
        elif detected_category in ("zip", "apk", "ooxml"):
            if format_metadata.get("embedded_executables"):
                score += 25.0
            if format_metadata.get("macro_streams"):
                score += 20.0
            if format_metadata.get("external_relationships"):
                score += 25.0
            if format_metadata.get("compression_ratio", 0) > 100:
                score += 35.0
            perms = format_metadata.get("detected_permissions") or []
            if len(perms) >= 3:
                score += 15.0
        elif detected_category == "ole_office":
            if format_metadata.get("has_vba_macros"):
                score += 15.0
            if format_metadata.get("auto_exec_markers"):
                score += 20.0
            if format_metadata.get("suspicious_macro_strings"):
                score += 20.0

        vt_mal = virustotal.get("malicious", 0)
        vt_susp = virustotal.get("suspicious", 0)
        if vt_mal >= 5:
            score = max(score + 40.0, 85.0)
        elif vt_mal >= 1:
            score += 30.0
        elif vt_susp >= 1:
            score += 15.0

        final_score = int(round(max(0.0, min(100.0, score))))

        has_critical_yara = any(m.get("severity") == "critical" for m in yara_matches)
        if final_score >= 70 or vt_mal >= 5 or has_critical_yara:
            verdict = "Malicious"
        elif final_score >= 30 or vt_mal >= 1 or type_info["extension_mismatch"] or len(yara_matches) > 0:
            verdict = "Suspicious"
        elif detected_category == "unknown":
            verdict = "Unknown"
        else:
            verdict = "Safe"

        return final_score, verdict

    def _build_recommendations(
        self,
        verdict: str,
        type_info: Dict[str, Any],
        detected_threats: List[Dict[str, Any]],
        indicators: List[str],
    ) -> List[str]:
        if verdict == "Malicious":
            recs = [
                "Do not open, execute, or extract this file on a host system.",
                "Quarantine or permanently delete the file and notify your security team if received via email or chat.",
            ]
            if type_info["extension_mismatch"]:
                recs.append("File masquerades under a mismatched extension — treat as an intentional evasion attempt.")
            return recs

        if verdict == "Suspicious":
            recs = [
                "Inspect the file in an isolated sandbox or viewer before trusting its contents.",
                "Disable macros, active JavaScript, and automatic actions before opening documents.",
            ]
            if detected_threats or indicators:
                recs.append("Verify the file's SHA-256 hash and origin directly with the sender through an out-of-band channel.")
            return recs

        if verdict == "Unknown":
            return [
                "File signature could not be positively verified against supported formats.",
                "Avoid executing or opening unrecognized binaries unless obtained from a verified source.",
            ]

        return [
            "No static malware signatures or high-risk structural anomalies were detected.",
            "Static analysis alone cannot guarantee safety — keep endpoint protection active and verify trusted origin.",
        ]
