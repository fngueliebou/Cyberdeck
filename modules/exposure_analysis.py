# pyre-ignore-all-errors
import os
import sys
import glob
import json
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from utils.logger import get_logger  # type: ignore
from utils.result_handler import create_result  # type: ignore

logger = get_logger()


def _results_dir_from_config(config: dict) -> str:
    rel_path = config.get("system", {}).get("results_dir", "results")
    if os.path.isabs(rel_path):
        return rel_path
    return os.path.join(PROJECT_ROOT, rel_path)


def _load_latest_result(results_dir: str, module_prefix: str) -> Optional[dict]:
    pattern = os.path.join(results_dir, f"{module_prefix}_*.json")
    candidates = sorted(glob.glob(pattern), key=os.path.getmtime, reverse=True)

    for path in candidates:
        try:
            with open(path, "r", encoding="utf-8") as f:
                payload = json.load(f)
            if isinstance(payload, dict):
                payload["_source_file"] = os.path.basename(path)
                return payload
        except Exception as exc:
            logger.warning(f"Could not read result file {path}: {exc}")
    return None


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _normalize_level(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def _severity_from_score(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def _parse_high_risk_ports(mod_config: dict) -> List[int]:
    raw = mod_config.get("high_risk_ports", [21, 23, 445, 3389, 5900, 3306])
    parsed = []
    for item in raw:
        try:
            parsed.append(int(item))
        except Exception:
            continue
    return parsed


def _parse_port_weights(mod_config: dict) -> Dict[int, int]:
    raw = mod_config.get("port_weights", {
        "21": 20,
        "23": 20,
        "445": 25,
        "3389": 20,
        "5900": 18,
        "3306": 15,
        "5432": 15,
        "6379": 18,
        "8080": 8
    })
    parsed = {}
    for key, value in raw.items():
        try:
            parsed[int(key)] = int(value)
        except Exception:
            continue
    return parsed


def _empty_asset(ip: str) -> Dict[str, Any]:
    return {
        "ip": ip,
        "hostname": "",
        "mac": "",
        "vendor": "Unknown",
        "open_ports": [],
        "services": [],
        "service_count": 0,
        "risk_ports": [],
        "tls_findings": [],
        "arp_findings": [],
        "traffic_findings": [],
        "anomaly_findings": [],
        "category_scores": {
            "service": 0,
            "tls": 0,
            "arp": 0,
            "traffic": 0,
            "anomaly": 0
        },
        "risk_factors": [],
        "source_modules": [],
        "score": 0,
        "level": "LOW"
    }


def _add_factor(asset: Dict[str, Any], factor: str) -> None:
    if factor and factor not in asset["risk_factors"]:
        asset["risk_factors"].append(factor)


def _bump(asset: Dict[str, Any], category: str, points: int, factor: str = "") -> None:
    if points <= 0:
        return
    asset["category_scores"][category] = asset["category_scores"].get(category, 0) + points
    asset["score"] += points
    if factor:
        _add_factor(asset, factor)


def _extract_lan_assets(
    lan_result: dict,
    assets: Dict[str, Dict[str, Any]],
    mod_config: dict,
    callback=None
) -> None:
    if not lan_result:
        return

    payload = lan_result.get("data", {})
    scan_results = payload.get("scan_results", {})
    high_risk_ports = set(_parse_high_risk_ports(mod_config))
    port_weights = _parse_port_weights(mod_config)
    max_service_bonus = _safe_int(mod_config.get("max_service_bonus", 20), 20)

    if callback:
        callback(f"[*] Correlating LAN exposure from {lan_result.get('_source_file', 'latest lan scan')}...")

    if not isinstance(scan_results, dict):
        return

    for ip, host_info in scan_results.items():
        if ip not in assets:
            assets[ip] = _empty_asset(ip)
        asset = assets[ip]

        asset["hostname"] = host_info.get("hostname", "") or asset["hostname"]
        asset["mac"] = host_info.get("mac", "") or asset["mac"]
        asset["vendor"] = host_info.get("vendor", "Unknown") or asset["vendor"]

        if "lan_scan" not in asset["source_modules"]:
            asset["source_modules"].append("lan_scan")

        ports = host_info.get("ports", []) if isinstance(host_info, dict) else []
        for port_info in ports:
            port = _safe_int(port_info.get("port"))
            service_name = str(port_info.get("name", "unknown")).strip() or "unknown"

            entry = {
                "port": port,
                "name": service_name,
                "product": port_info.get("product", ""),
                "version": port_info.get("version", ""),
                "state": port_info.get("state", "open")
            }
            asset["open_ports"].append(entry)
            asset["services"].append(service_name)

            if port in high_risk_ports:
                asset["risk_ports"].append(port)
                _bump(asset, "service", port_weights.get(port, 10), f"High-risk port exposed: {port}/{service_name}")
            elif service_name in {"ftp", "telnet", "mysql", "microsoft-ds", "msrpc", "http-proxy"}:
                _bump(asset, "service", 6, f"Sensitive service exposed: {service_name}")

        asset["open_ports"] = sorted(asset["open_ports"], key=lambda x: x["port"])
        asset["risk_ports"] = sorted(list(set(asset["risk_ports"])))
        asset["services"] = sorted(list(set(asset["services"])))
        asset["service_count"] = len(asset["open_ports"])

        if asset["service_count"] >= 8:
            _bump(asset, "service", max_service_bonus, "Broad attack surface: many services exposed")
        elif asset["service_count"] >= 5:
            _bump(asset, "service", min(15, max_service_bonus), "Elevated attack surface: multiple services exposed")

        if asset["vendor"] in {"", "Unknown"}:
            _bump(asset, "service", 5, "Unknown vendor / fingerprint")


def _extract_tls_findings(
    tls_result: dict,
    assets: Dict[str, Dict[str, Any]],
    mod_config: dict,
    callback=None
) -> None:
    if not tls_result:
        return

    payload = tls_result.get("data", {})
    tls_results = payload.get("tls_results", [])
    issue_weight = _safe_int(mod_config.get("tls_issue_weight", 12), 12)

    if callback:
        callback(f"[*] Correlating TLS posture from {tls_result.get('_source_file', 'latest tls audit')}...")

    for item in tls_results if isinstance(tls_results, list) else []:
        host = item.get("host")
        if not host:
            continue

        if host not in assets:
            assets[host] = _empty_asset(host)
        asset = assets[host]

        if "tls_audit" not in asset["source_modules"]:
            asset["source_modules"].append("tls_audit")

        vulnerabilities = item.get("vulnerabilities", []) or []

        if item.get("reachable"):
            if not vulnerabilities:
                asset["tls_findings"].append("TLS reachable with no detected certificate issues")
            for vuln in vulnerabilities:
                asset["tls_findings"].append(vuln)
                _bump(asset, "tls", issue_weight, f"TLS issue: {vuln}")
        else:
            asset["tls_findings"].append("Port 443 not reachable / no TLS service detected")


def _extract_wifi_findings(
    wifi_result: dict,
    mod_config: dict,
    callback=None
) -> Tuple[List[Dict[str, Any]], int]:
    findings: List[Dict[str, Any]] = []
    total_score = 0

    if not wifi_result:
        return findings, total_score

    payload = wifi_result.get("data", {})
    networks = payload.get("scan_results", [])
    open_weight = _safe_int(mod_config.get("wifi_open_weight", 12), 12)
    weak_weight = _safe_int(mod_config.get("wifi_weak_weight", 8), 8)

    if callback:
        callback(f"[*] Correlating wireless exposure from {wifi_result.get('_source_file', 'latest wifi audit')}...")

    for ap in networks if isinstance(networks, list) else []:
        flags = ap.get("flags", []) or []
        severity = "LOW"
        score = 0

        if "OPEN_NETWORK" in flags:
            severity = "HIGH"
            score += open_weight
        if "WEAK_CRYPTO" in flags:
            if severity == "LOW":
                severity = "MEDIUM"
            score += weak_weight

        if score:
            findings.append({
                "ssid": ap.get("ssid", "Hidden"),
                "bssid": ap.get("bssid", "-"),
                "crypto": ap.get("crypto", "-"),
                "flags": flags,
                "severity": severity,
                "score": score
            })
            total_score += score

    return findings, total_score


def _extract_bluetooth_findings(
    bt_result: dict,
    mod_config: dict,
    callback=None
) -> Tuple[List[Dict[str, Any]], int]:
    findings: List[Dict[str, Any]] = []
    total_score = 0

    if not bt_result:
        return findings, total_score

    payload = bt_result.get("data", {})
    devices = payload.get("scan_results", [])
    unknown_weight = _safe_int(mod_config.get("bluetooth_unknown_weight", 5), 5)

    if callback:
        callback(f"[*] Correlating Bluetooth exposure from {bt_result.get('_source_file', 'latest bluetooth recon')}...")

    for dev in devices if isinstance(devices, list) else []:
        name = str(dev.get("name", "")).strip()
        if not name or name.lower() in {"unknown", "(unknown)"}:
            total_score += unknown_weight
            findings.append({
                "name": name or "Unknown",
                "mac": dev.get("mac", "-"),
                "severity": "LOW",
                "score": unknown_weight
            })

    return findings, total_score


def _extract_arp_findings(
    arp_result: dict,
    assets: Dict[str, Dict[str, Any]],
    mod_config: dict,
    callback=None
) -> Tuple[List[Dict[str, Any]], int]:
    findings: List[Dict[str, Any]] = []
    total_score = 0

    if not arp_result:
        return findings, total_score

    payload = arp_result.get("data", {})
    conflicts = payload.get("conflict_events", []) or []
    arp_weight = _safe_int(mod_config.get("arp_conflict_weight", 18), 18)

    if callback:
        callback(f"[*] Correlating ARP exposure from {arp_result.get('_source_file', 'latest arp monitor')}...")

    for event in conflicts:
        ip = event.get("ip")
        detail = f"ARP conflict on {ip}: {event.get('trusted_mac')} -> {event.get('new_mac')}"
        findings.append({
            "ip": ip,
            "detail": detail,
            "severity": "HIGH",
            "score": arp_weight
        })
        total_score += arp_weight

        if ip:
            if ip not in assets:
                assets[ip] = _empty_asset(ip)
            asset = assets[ip]
            if "arp_monitor" not in asset["source_modules"]:
                asset["source_modules"].append("arp_monitor")
            asset["arp_findings"].append(detail)
            _bump(asset, "arp", arp_weight, detail)

    return findings, total_score


def _extract_passive_findings(
    passive_result: dict,
    assets: Dict[str, Dict[str, Any]],
    mod_config: dict,
    callback=None
) -> Tuple[List[Dict[str, Any]], int]:
    findings: List[Dict[str, Any]] = []
    total_score = 0

    if not passive_result:
        return findings, total_score

    payload = passive_result.get("data", {})
    anomalous_packets = payload.get("anomalous_packets", []) or []
    scanners = payload.get("scanners_detected", []) or []
    traffic_weight = _safe_int(mod_config.get("traffic_anomaly_weight", 10), 10)
    scanner_weight = _safe_int(mod_config.get("scanner_detected_weight", 12), 12)

    if callback:
        callback(f"[*] Correlating traffic exposure from {passive_result.get('_source_file', 'latest passive monitor')}...")

    ip_regex = re.compile(r"(\\d{1,3}(?:\\.\\d{1,3}){3})")

    for entry in anomalous_packets:
        detail = entry.get("reason", "Traffic anomaly")
        proto = entry.get("proto", "UNKNOWN")
        findings.append({
            "detail": detail,
            "proto": proto,
            "severity": "MEDIUM",
            "score": traffic_weight
        })
        total_score += traffic_weight

        match = ip_regex.search(detail or "")
        if match:
            ip = match.group(1)
            if ip not in assets:
                assets[ip] = _empty_asset(ip)
            asset = assets[ip]
            if "passive_monitor" not in asset["source_modules"]:
                asset["source_modules"].append("passive_monitor")
            asset["traffic_findings"].append(f"{proto}: {detail}")
            _bump(asset, "traffic", traffic_weight, f"Traffic anomaly: {proto}")

    for scanner_ip in scanners:
        findings.append({
            "detail": f"Port scan behavior detected from {scanner_ip}",
            "proto": "TCP",
            "severity": "HIGH",
            "score": scanner_weight
        })
        total_score += scanner_weight

        if scanner_ip not in assets:
            assets[scanner_ip] = _empty_asset(scanner_ip)
        asset = assets[scanner_ip]
        if "passive_monitor" not in asset["source_modules"]:
            asset["source_modules"].append("passive_monitor")
        asset["traffic_findings"].append("Port scan behavior detected")
        _bump(asset, "traffic", scanner_weight, "Port scan behavior detected")

    return findings, total_score


def _extract_anomaly_findings(
    anomaly_result: dict,
    assets: Dict[str, Dict[str, Any]],
    mod_config: dict,
    callback=None
) -> Tuple[List[Dict[str, Any]], int]:
    findings: List[Dict[str, Any]] = []
    total_score = 0

    if not anomaly_result:
        return findings, total_score

    payload = anomaly_result.get("data", {})
    flags = payload.get("anomaly_flags", []) or []
    weight_map = mod_config.get("anomaly_weight_map", {
        "CRITICAL": 25,
        "HIGH": 15,
        "MEDIUM": 8,
        "LOW": 4
    })

    if callback:
        callback(f"[*] Correlating anomaly context from {anomaly_result.get('_source_file', 'latest anomaly analysis')}...")

    ip_regex = re.compile(r"(\\d{1,3}(?:\\.\\d{1,3}){3})")

    for flag in flags:
        severity = str(flag.get("severity", "LOW")).upper()
        detail = flag.get("detail", "")
        rule = flag.get("rule", "UNKNOWN")
        score = _safe_int(weight_map.get(severity, 5), 5)

        findings.append({
            "rule": rule,
            "detail": detail,
            "severity": severity,
            "score": score
        })
        total_score += score

        matched_ips = ip_regex.findall(detail or "")
        if matched_ips:
            for ip in matched_ips:
                if ip not in assets:
                    assets[ip] = _empty_asset(ip)
                asset = assets[ip]
                if "anomaly_detect" not in asset["source_modules"]:
                    asset["source_modules"].append("anomaly_detect")
                asset["anomaly_findings"].append(f"{rule}: {detail}")
                _bump(asset, "anomaly", score, f"Anomaly flag: {rule}")
        else:
            for asset in assets.values():
                asset["anomaly_findings"].append(f"{rule}: {detail}")
                _bump(asset, "anomaly", max(1, score // 2), f"Global anomaly context: {rule}")

    return findings, total_score


def _finalize_assets(assets: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    finalized = []
    for asset in assets.values():
        asset["score"] = min(100, int(asset["score"]))
        asset["level"] = _normalize_level(asset["score"])
        finalized.append(asset)

    finalized.sort(key=lambda x: (-x["score"], x["ip"]))
    return finalized


def _build_service_distribution(assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    counter = Counter()

    for asset in assets:
        for port_info in asset.get("open_ports", []):
            name = str(port_info.get("name", "unknown")).lower()

            if name in {"http", "https", "http-proxy"}:
                counter["Web"] += 1
            elif name in {"ftp", "smb", "microsoft-ds"}:
                counter["File Transfer / Sharing"] += 1
            elif name in {"mysql", "postgresql", "mongodb", "redis"}:
                counter["Database"] += 1
            elif name in {"msrpc", "ssh", "rdp", "telnet"}:
                counter["Remote / System"] += 1
            else:
                counter["Other"] += 1

    return [{"label": k, "count": v} for k, v in counter.items()]


def _aggregate_category_scores(
    assets: List[Dict[str, Any]],
    wifi_score: int,
    bt_score: int,
    arp_score: int,
    passive_score: int,
    anomaly_score: int
) -> Dict[str, int]:
    scores = {
        "service": 0,
        "tls": 0,
        "wifi": wifi_score,
        "bluetooth": bt_score,
        "arp": arp_score,
        "traffic": passive_score,
        "anomaly": anomaly_score
    }

    for asset in assets:
        for category, value in asset.get("category_scores", {}).items():
            if category in scores:
                scores[category] += _safe_int(value)

    for key in scores:
        scores[key] = min(100, scores[key])

    return scores


def _build_heatmap(assets: List[Dict[str, Any]]) -> Dict[str, Any]:
    dimensions = ["service", "tls", "arp", "traffic", "anomaly"]
    rows = []

    for asset in assets:
        row = {"asset": asset["ip"], "values": {}}
        for dim in dimensions:
            score = _safe_int(asset.get("category_scores", {}).get(dim, 0))
            row["values"][dim] = _severity_from_score(score)
        rows.append(row)

    return {"dimensions": dimensions, "rows": rows}


def run(config: dict, callback=None, target=None, **kwargs) -> dict:
    module_name = "exposure_analysis"
    logger.info(f"Running {module_name} module...")

    mod_config = config.get("modules", {}).get(module_name, {})
    if not mod_config.get("enabled", False):
        if callback:
            callback(f"[!] Module {module_name} is disabled in config.")
        return create_result(module_name, "error", errors=["Module disabled in config."])

    results_dir = _results_dir_from_config(config)
    if callback:
        callback("[*] Initializing multi-source Exposure Analysis Engine...")
        callback(f"[*] Reading result files from: {results_dir}")

    if not os.path.isdir(results_dir):
        msg = f"Results directory not found: {results_dir}"
        if callback:
            callback(f"[!] {msg}")
        return create_result(module_name, "error", errors=[msg])

    lan_result = _load_latest_result(results_dir, "lan_scan")
    tls_result = _load_latest_result(results_dir, "tls_audit")
    wifi_result = _load_latest_result(results_dir, "wifi_audit")
    bt_result = _load_latest_result(results_dir, "bluetooth_recon")
    arp_result = _load_latest_result(results_dir, "arp_monitor")
    passive_result = _load_latest_result(results_dir, "passive_monitor")
    anomaly_result = _load_latest_result(results_dir, "anomaly_detect")

    if not any([lan_result, tls_result, wifi_result, bt_result, arp_result, passive_result, anomaly_result]):
        msg = "No prior result JSON files found. Run at least one reconnaissance module first."
        if callback:
            callback(f"[!] {msg}")
        return create_result(module_name, "error", errors=[msg])

    assets: Dict[str, Dict[str, Any]] = {}

    _extract_lan_assets(lan_result, assets, mod_config, callback=callback)
    _extract_tls_findings(tls_result, assets, mod_config, callback=callback)
    wifi_findings, wifi_score = _extract_wifi_findings(wifi_result, mod_config, callback=callback)
    bt_findings, bt_score = _extract_bluetooth_findings(bt_result, mod_config, callback=callback)
    arp_findings, arp_score = _extract_arp_findings(arp_result, assets, mod_config, callback=callback)
    passive_findings, passive_score = _extract_passive_findings(passive_result, assets, mod_config, callback=callback)
    anomaly_findings, anomaly_score = _extract_anomaly_findings(anomaly_result, assets, mod_config, callback=callback)

    assets_list = _finalize_assets(assets)
    service_distribution = _build_service_distribution(assets_list)
    category_scores = _aggregate_category_scores(
        assets_list,
        wifi_score=wifi_score,
        bt_score=bt_score,
        arp_score=arp_score,
        passive_score=passive_score,
        anomaly_score=anomaly_score
    )

    non_zero_categories = [v for v in category_scores.values() if v > 0]
    overall_score = min(100, sum(non_zero_categories) // len(non_zero_categories)) if non_zero_categories else 0
    overall_level = _normalize_level(overall_score)

    summary = {
        "total_assets": len(assets_list),
        "critical_assets": sum(1 for a in assets_list if a["level"] == "CRITICAL"),
        "high_assets": sum(1 for a in assets_list if a["level"] == "HIGH"),
        "total_open_ports": sum(len(a.get("open_ports", [])) for a in assets_list),
        "high_risk_ports": sum(len(a.get("risk_ports", [])) for a in assets_list),
        "wireless_findings": len(wifi_findings),
        "bluetooth_findings": len(bt_findings),
        "arp_conflicts": len(arp_findings),
        "traffic_anomalies": len(passive_findings),
        "anomaly_flags": len(anomaly_findings),
        "overall_score": overall_score,
        "overall_level": overall_level,
        "sources_loaded": {
            "lan_scan": bool(lan_result),
            "tls_audit": bool(tls_result),
            "wifi_audit": bool(wifi_result),
            "bluetooth_recon": bool(bt_result),
            "arp_monitor": bool(arp_result),
            "passive_monitor": bool(passive_result),
            "anomaly_detect": bool(anomaly_result)
        }
    }

    if callback:
        callback(f"[+] Exposure correlation complete. Assets profiled: {summary['total_assets']}")
        callback(f"[+] Overall exposure posture: {overall_level} ({overall_score}/100)")
        if assets_list:
            callback("[*] Highest-risk assets:")
            for asset in assets_list[:5]:
                callback(f"    - {asset['ip']} | Score {asset['score']} | {asset['level']}")

    return create_result(
        module_name=module_name,
        status="success",
        data={
            "summary": summary,
            "assets": assets_list,
            "service_distribution": service_distribution,
            "category_scores": category_scores,
            "heatmap": _build_heatmap(assets_list),
            "wireless_findings": wifi_findings,
            "bluetooth_findings": bt_findings,
            "arp_findings": arp_findings,
            "traffic_findings": passive_findings,
            "anomaly_findings": anomaly_findings
        }
    )