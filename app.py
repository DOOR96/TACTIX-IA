import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import requests
from flask import Flask, jsonify, render_template

app = Flask(__name__)
COLOMBIA_TZ = ZoneInfo("America/Bogota")
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_KEY = os.getenv("NVD_API_KEY")
HEADERS = {"Accept": "application/json", "User-Agent": "TACTIX-AI-Vulnerability-Intel/2.1"}
if API_KEY:
    HEADERS["apiKey"] = API_KEY

DATA_FILE = Path(__file__).with_name("tactix_nvd_24h.json")
HISTORY_FILE = Path(__file__).with_name("tactix_scan_history.json")
SOURCES = [
    {"id": "nvd", "name": "NIST National Vulnerability Database", "type": "API REST", "url": NVD_API, "role": "CVE, CVSS, CPE y productos afectados"},
    {"id": "cisa_kev", "name": "CISA Known Exploited Vulnerabilities", "type": "JSON", "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "role": "Explotación conocida y fecha límite"},
    {"id": "epss", "name": "FIRST EPSS", "type": "API REST", "url": "https://api.first.org/data/v1/epss", "role": "Probabilidad estimada de explotación"},
    {"id": "osv", "name": "Google OSV", "type": "API REST", "url": "https://api.osv.dev/v1/querybatch", "role": "Paquetes y rangos de versiones afectados"},
    {"id": "github", "name": "GitHub Advisory Database", "type": "API REST", "url": "https://api.github.com/advisories", "role": "Avisos de seguridad y paquetes afectados"},
    {"id": "redhat", "name": "Red Hat Security Data", "type": "API REST", "url": "https://access.redhat.com/hydra/rest/securitydata/cve.json", "role": "Avisos y productos Red Hat"},
    {"id": "ubuntu", "name": "Ubuntu Security", "type": "JSON", "url": "https://ubuntu.com/security/cves.json", "role": "CVE y paquetes Ubuntu afectados"},
    {"id": "debian", "name": "Debian Security Tracker", "type": "JSON", "url": "https://security-tracker.debian.org/tracker/data/json", "role": "Estado de seguridad de paquetes Debian"},
    {"id": "circl", "name": "CIRCL Vulnerability-Lookup", "type": "API REST", "url": "https://vulnerability.circl.lu/api", "role": "Enriquecimiento y referencias CVE"},
    {"id": "cve_org", "name": "CVE Program (CVE.org)", "type": "API REST", "url": "https://cveawg.mitre.org/api/cve/{CVE-ID}", "role": "Registro CVE JSON 5 y productos declarados por la CNA"},
]
SOURCE_STATE = {s["id"]: {"id": s["id"], "name": s["name"], "type": s["type"], "url": s["url"], "role": s["role"], "status": "Pendiente", "count": 0, "last_sync": None, "message": "Aún no consultada"} for s in SOURCES}
scan_lock = threading.Lock()
scan_status = {"running": False, "message": "Listo para consultar fuentes", "count": 0, "started_at": None, "finished_at": None, "error": None, "source": "10 fuentes de inteligencia", "endpoint": NVD_API}


def now_utc():
    return datetime.now(timezone.utc)


def hora_colombia(value=None):
    value = value or now_utc()
    return value.astimezone(COLOMBIA_TZ).isoformat(timespec="seconds")


def iso_utc(value):
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def cargar_json(ruta, default):
    if not ruta.exists():
        return default
    try:
        with ruta.open("r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


def guardar_json(ruta, contenido):
    tmp = ruta.with_suffix(ruta.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(contenido, f, indent=2, ensure_ascii=False)
    tmp.replace(ruta)


def registrar_historial(entrada):
    historial = cargar_json(HISTORY_FILE, [])
    historial.insert(0, entrada)
    guardar_json(HISTORY_FILE, historial[:100])


def request_json(url, params=None, timeout=35, headers=None):
    response = requests.get(url, params=params, headers=headers or HEADERS, timeout=timeout)
    response.raise_for_status()
    return response.json()


def obtener_cvss(cve):
    metrics = cve.get("metrics", {})
    for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        records = metrics.get(version, [])
        if records:
            metric = next((x for x in records if x.get("type") == "Primary"), records[0])
            data = metric.get("cvssData", {})
            return {"score": data.get("baseScore"), "severity": (data.get("baseSeverity") or metric.get("baseSeverity") or "UNKNOWN").upper(), "version": data.get("version")}
    return {"score": None, "severity": "UNKNOWN", "version": None}


def add_product(products, vendor, product):
    vendor = str(vendor or "").strip()
    product = str(product or "").strip()
    if vendor.lower() in ("", "*", "n/a", "unknown"):
        return
    label = vendor.replace("_", " ")
    if product and product not in ("*", "-"):
        label += " / " + product.replace("_", " ")
    if label not in products:
        products.append(label)


def extraer_fabricantes(cve):
    products = []
    # CVE Record Format 5.x affected entries (including NVD's affected enrichment).
    for affected in cve.get("affected", []) or []:
        add_product(products, affected.get("vendor"), affected.get("product"))
    # NVD CPE configurations.
    def walk(nodes):
        for node in nodes or []:
            for match in node.get("cpeMatch", []) or []:
                criteria = match.get("criteria") or match.get("cpe23Uri") or ""
                parts = criteria.split(":")
                if len(parts) > 4 and parts[0] == "cpe":
                    add_product(products, parts[3], parts[4])
            walk(node.get("children", []))
    for config in cve.get("configurations", []) or []:
        walk(config.get("nodes", []))
    # Some CNA records expose product information under vendorComments / adp.
    for container in cve.get("containers", {}).values():
        for affected in container.get("affected", []) or []:
            add_product(products, affected.get("vendor"), affected.get("product"))
    return products


def normalizar_nvd(registros):
    result = []
    for item in registros:
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue
        descriptions = cve.get("descriptions", [])
        description = next((d.get("value") for d in descriptions if d.get("lang") == "en"), None)
        if not description and descriptions:
            description = descriptions[0].get("value")
        cvss = obtener_cvss(cve)
        result.append({
            "cve": cve_id, "published": cve.get("published"), "lastModified": cve.get("lastModified"),
            "description": description or "Descripción no disponible", "cvss": cvss["score"],
            "severity": cvss["severity"], "cvss_version": cvss["version"],
            "manufacturer": extraer_fabricantes(cve), "source": ["NIST NVD"],
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "epss": None,
            "known_exploited": False, "kev_date": None, "affected_packages": []
        })
    return result


def collect_nvd(start, end):
    params = {"pubStartDate": iso_utc(start), "pubEndDate": iso_utc(end), "resultsPerPage": 2000, "startIndex": 0}
    records = []
    while True:
        data = request_json(NVD_API, params=params, timeout=60)
        batch = data.get("vulnerabilities", [])
        records.extend(batch)
        params["startIndex"] += len(batch)
        if not batch or params["startIndex"] >= data.get("totalResults", 0):
            break
        time.sleep(6 if API_KEY else 6)
    return normalizar_nvd(records)


def collect_kev():
    data = request_json(SOURCE_STATE["cisa_kev"]["url"], timeout=45)
    return {x.get("cveID"): x for x in data.get("vulnerabilities", []) if x.get("cveID")}


def enrich_epss(items):
    ids = [x["cve"] for x in items]
    for offset in range(0, len(ids), 100):
        batch = ids[offset:offset + 100]
        if not batch:
            continue
        data = request_json(SOURCE_STATE["epss"]["url"], params={"cve": ",".join(batch)}, timeout=45)
        for row in data.get("data", []):
            by_id = {x["cve"]: x for x in items}
            if row.get("cve") in by_id:
                by_id[row["cve"]]["epss"] = row.get("epss")


def enrich_osv(items):
    # OSV querybatch accepts CVE aliases. Keep batches conservative for public service limits.
    by_id = {x["cve"]: x for x in items}
    for offset in range(0, len(items), 100):
        batch = items[offset:offset + 100]
        payload = {"queries": [{"vulnerability": {"id": x["cve"]}} for x in batch]}
        response = requests.post(SOURCE_STATE["osv"]["url"], json=payload, headers=HEADERS, timeout=50)
        response.raise_for_status()
        for original, result in zip(batch, response.json().get("results", [])):
            for vuln in result.get("vulns", []) or []:
                aliases = [vuln.get("id")] + vuln.get("aliases", [])
                if original["cve"] not in aliases:
                    continue
                for affected in vuln.get("affected", []) or []:
                    package = affected.get("package", {})
                    name = package.get("name")
                    ecosystem = package.get("ecosystem")
                    if name:
                        label = f"{ecosystem}: {name}" if ecosystem else name
                        if label not in original["affected_packages"]:
                            original["affected_packages"].append(label)
                        add_product(original["manufacturer"], ecosystem or "Open Source", name)


def enrich_github(items):
    # Public GitHub REST endpoint; unauthenticated requests have a low rate limit.
    by_id = {x["cve"]: x for x in items}
    headers = dict(HEADERS)
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for offset in range(0, len(items), 50):
        ids = [x["cve"] for x in items[offset:offset + 50]]
        if not ids:
            continue
        data = request_json(SOURCE_STATE["github"]["url"], params={"per_page": 100}, timeout=40, headers=headers)
        for advisory in data if isinstance(data, list) else []:
            cve_id = advisory.get("cve_id")
            if cve_id in by_id:
                target = by_id[cve_id]
                for vuln in advisory.get("vulnerabilities", []) or []:
                    pkg = vuln.get("package", {})
                    name = pkg.get("name")
                    ecosystem = pkg.get("ecosystem")
                    if name:
                        add_product(target["manufacturer"], ecosystem or "GitHub ecosystem", name)
                        target["affected_packages"].append(f"{ecosystem or 'Package'}: {name}")


def mark_source(source_id, status, count=0, message="OK"):
    SOURCE_STATE[source_id].update({"status": status, "count": count, "last_sync": hora_colombia(), "message": str(message)[:350]})


def optional_source(source_id, fn, items):
    try:
        value = fn(items) if items is not None else fn()
        count = len(value) if isinstance(value, (list, dict, set)) else len(items or [])
        mark_source(source_id, "OK", count, "Consulta completada")
        return value
    except Exception as exc:
        mark_source(source_id, "ERROR", 0, f"{type(exc).__name__}: {exc}")
        return None


def execute_scan():
    started = hora_colombia()
    start_utc, end_utc = now_utc() - timedelta(hours=24), now_utc()
    for source in SOURCES:
        SOURCE_STATE[source["id"]].update({"status": "Consultando" if source["id"] == "nvd" else "Pendiente", "message": "En espera"})
    try:
        scan_status.update({"running": True, "message": "Consultando NIST NVD...", "count": 0, "started_at": started, "finished_at": None, "error": None})
        items = collect_nvd(start_utc, end_utc)
        mark_source("nvd", "OK", len(items), "Consulta de CVE publicados en las últimas 24 horas")
        scan_status["message"] = "Enriqueciendo registros con fuentes adicionales..."
        # KEV catalog
        kev = optional_source("cisa_kev", collect_kev, None)
        if isinstance(kev, dict):
            for item in items:
                entry = kev.get(item["cve"])
                if entry:
                    item.update({"known_exploited": True, "kev_date": entry.get("dateAdded"), "kev_due_date": entry.get("dueDate"), "kev_name": entry.get("vulnerabilityName"), "kev_action": entry.get("requiredAction")})
                    if "CISA KEV" not in item["source"]:
                        item["source"].append("CISA KEV")
        optional_source("epss", enrich_epss, items)
        optional_source("osv", enrich_osv, items)
        optional_source("github", enrich_github, items)
        # Vendor / CNA enrichment: map package and product metadata back to NVD CVE IDs.
        by_id = {x["cve"]: x for x in items}
        try:
            rh = request_json(SOURCE_STATE["redhat"]["url"], params={"after": start_utc.date().isoformat(), "per_page": 1000, "isCompressed": "false"}, timeout=60)
            rh_count = 0
            for record in rh if isinstance(rh, list) else []:
                target = by_id.get(record.get("CVE"))
                if not target:
                    continue
                before_products = len(target["manufacturer"])
                for rel in record.get("AffectedRelease", []) or []:
                    add_product(target["manufacturer"], "Red Hat", rel.get("product_name") or rel.get("product"))
                for state in record.get("PackageState", []) or []:
                    add_product(target["manufacturer"], "Red Hat", state.get("package_name") or state.get("package"))
                if len(target["manufacturer"]) > before_products:
                    if "Red Hat Security Data" not in target["source"]: target["source"].append("Red Hat Security Data")
                    rh_count += 1
            mark_source("redhat", "OK", rh_count, f"{len(rh) if isinstance(rh,list) else 0} avisos recibidos; {rh_count} CVE relacionados")
        except Exception as exc:
            mark_source("redhat", "ERROR", 0, exc)

        try:
            ubuntu = request_json(SOURCE_STATE["ubuntu"]["url"], timeout=75)
            ubuntu_count = 0
            if isinstance(ubuntu, dict):
                for cve_id, record in ubuntu.items():
                    target = by_id.get(cve_id)
                    if not target or not isinstance(record, dict): continue
                    before_products = len(target["manufacturer"])
                    packages = record.get("packages", []) or []
                    if isinstance(packages, dict): packages = [{"name": k} for k in packages.keys()]
                    for pkg in packages:
                        if isinstance(pkg, dict):
                            add_product(target["manufacturer"], "Canonical Ubuntu", pkg.get("name") or pkg.get("package"))
                    if len(target["manufacturer"]) > before_products:
                        if "Ubuntu Security" not in target["source"]: target["source"].append("Ubuntu Security")
                        ubuntu_count += 1
            mark_source("ubuntu", "OK", ubuntu_count, f"Feed consultado; {ubuntu_count} CVE relacionados")
        except Exception as exc:
            mark_source("ubuntu", "ERROR", 0, exc)

        try:
            debian = request_json(SOURCE_STATE["debian"]["url"], timeout=75)
            debian_count = 0
            if isinstance(debian, dict):
                for cve_id, record in debian.items():
                    target = by_id.get(cve_id)
                    if not target or not isinstance(record, dict): continue
                    before_products = len(target["manufacturer"])
                    for release in (record.get("releases") or {}).values():
                        if not isinstance(release, dict): continue
                        packages = release.get("packages") or {}
                        for package in packages.keys():
                            add_product(target["manufacturer"], "Debian", package)
                        for repo in (release.get("repositories") or {}).values():
                            if isinstance(repo, dict):
                                for package in (repo.get("packages") or {}).keys():
                                    add_product(target["manufacturer"], "Debian", package)
                    if len(target["manufacturer"]) > before_products:
                        if "Debian Security Tracker" not in target["source"]: target["source"].append("Debian Security Tracker")
                        debian_count += 1
            mark_source("debian", "OK", debian_count, f"Feed consultado; {debian_count} CVE relacionados")
        except Exception as exc:
            mark_source("debian", "ERROR", 0, exc)

        circl = optional_source("circl", lambda: request_json("https://vulnerability.circl.lu/api/last", timeout=45), None)
        if isinstance(circl, list):
            circl_count = 0
            for record in circl:
                cve_id = record.get("id") or record.get("cve")
                target = by_id.get(cve_id)
                if target:
                    for vendor in record.get("vulnerable_configuration", []) or []:
                        add_product(target["manufacturer"], "CIRCL", vendor)
                    if "CIRCL Vulnerability-Lookup" not in target["source"]: target["source"].append("CIRCL Vulnerability-Lookup")
                    circl_count += 1
            mark_source("circl", "OK", circl_count, f"Últimos registros consultados; {circl_count} coincidencias")

        # CVE Services public read-only endpoint. Limit per scan to 20 records to
        # respect the upstream service and keep the background job bounded.
        cveorg_count = 0
        cveorg_errors = []
        for item in items[:20]:
            try:
                record = request_json("https://cveawg.mitre.org/api/cve/" + item["cve"], timeout=20)
                containers = record.get("containers", {})
                for affected in (containers.get("cna", {}).get("affected", []) or []):
                    add_product(item["manufacturer"], affected.get("vendor"), affected.get("product"))
                for adp in containers.get("adp", []) or []:
                    for affected in adp.get("affected", []) or []:
                        add_product(item["manufacturer"], affected.get("vendor"), affected.get("product"))
                if item["manufacturer"]:
                    if "CVE Program (CVE.org)" not in item["source"]: item["source"].append("CVE Program (CVE.org)")
                    cveorg_count += 1
            except Exception as exc:
                cveorg_errors.append(str(exc))
        mark_source("cve_org", "OK" if not cveorg_errors else ("PARTIAL" if cveorg_count else "ERROR"), cveorg_count,
                    f"{cveorg_count}/ {min(20, len(items))} registros consultados" + (f"; {cveorg_errors[0]}" if cveorg_errors else ""))
        for item in items:
            item["manufacturer"] = item["manufacturer"] or ["No identificado en la fuente"]
            item["manufacturer_display"] = "; ".join(item["manufacturer"])
            item["source_display"] = ", ".join(item["source"])
        guardar_json(DATA_FILE, items)
        finished = hora_colombia()
        scan_status.update({"running": False, "message": "Consulta finalizada. Revisa el estado individual de cada fuente.", "count": len(items), "finished_at": finished, "error": None})
        registrar_historial({"started_at": started, "finished_at": finished, "count": len(items), "status": "SUCCESS", "source": "10 fuentes configuradas", "endpoint": NVD_API, "message": "Consulta NVD y enriquecimiento multi-fuente completados; consulta el panel de fuentes para ver resultados individuales."})
    except Exception as exc:
        finished = hora_colombia()
        scan_status.update({"running": False, "message": "No fue posible completar la consulta principal NVD", "error": str(exc), "finished_at": finished})
        mark_source("nvd", "ERROR", 0, str(exc))
        registrar_historial({"started_at": started, "finished_at": finished, "count": 0, "status": "ERROR", "source": "NIST NVD", "endpoint": NVD_API, "message": str(exc)})


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/vulnerabilities")
def api_vulnerabilities():
    return jsonify(cargar_json(DATA_FILE, []))


@app.get("/api/status")
def api_status():
    return jsonify(scan_status)


@app.get("/api/history")
def api_history():
    return jsonify(cargar_json(HISTORY_FILE, []))


@app.get("/api/sources")
def api_sources():
    return jsonify(list(SOURCE_STATE.values()))


@app.post("/api/scan")
def api_scan():
    if not scan_lock.acquire(blocking=False):
        return jsonify({"started": False, "message": "Ya existe una consulta en ejecución."}), 409
    def worker():
        try:
            execute_scan()
        finally:
            scan_lock.release()
    threading.Thread(target=worker, daemon=True).start()
    return jsonify({"started": True, "message": "Consulta iniciada."}), 202


if __name__ == "__main__":
    print("=" * 58)
    print("TACTIX AI - Vulnerability Intelligence | Esteban Martinez")
    print(f"Hora local: {hora_colombia()} (America/Bogota)")
    print("http://127.0.0.1:5000")
    print("=" * 58)
    app.run(host="127.0.0.1", port=5000, debug=False)
