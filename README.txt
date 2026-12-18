TACTIX AI WEB v2.1 — Vulnerability Intelligence
Desarrollado por Esteban Martinez

CAMBIOS
- 10 fuentes / conectores configurados: NIST NVD, CISA KEV, FIRST EPSS, Google OSV,
  GitHub Advisory Database, Red Hat Security Data, Ubuntu Security, Debian Security Tracker,
  CIRCL Vulnerability-Lookup y CVE Program (CVE.org).
- Enriquecimiento de registros con fabricante/producto y paquetes afectados cuando la fuente
  proporciona esa información y existe coincidencia por CVE.
- CISA KEV: marca de explotación conocida y fechas/acciones asociadas.
- FIRST EPSS: probabilidad estimada de explotación.
- La interfaz incluye una tabla de estado de fuentes (/api/sources).
- Fechas enviadas a NVD en ISO-8601 UTC y fechas mostradas en America/Bogota (UTC-05:00),
  con reloj de 24 horas.
- Nombre del desarrollador en el pie de página.

IMPORTANTE SOBRE LA COBERTURA
NVD es la fuente primaria para el listado de CVE de las últimas 24 horas. Las otras fuentes
enriquecen los registros que coinciden con ese conjunto; no todas publican un feed completo
de CVE de las últimas 24 horas. OSV y GitHub tienen límites de uso; GitHub recomienda token.
CVE.org se consulta para un máximo de 20 registros por ejecución para limitar la carga.
Las fuentes Ubuntu y Debian pueden devolver catálogos amplios y tardar más.
El fabricante se muestra como "No identificado en la fuente" cuando el registro no incluye
datos de fabricante/producto; no se infiere un fabricante a partir de la descripción.

VARIABLES DE ENTORNO OPCIONALES
- NVD_API_KEY: aumenta el límite de consultas de NVD.
- GITHUB_TOKEN: token personal de GitHub para ampliar el límite de API pública.
No escribas tokens directamente en app.py ni los publiques.

INSTALACIÓN (Windows)
  py -3 -m venv .venv
  .venv\\Scripts\\activate
  py -m pip install -r requirements.txt

EJECUCIÓN
  py app.py
Abrir en el navegador:
  http://127.0.0.1:5000

DEPENDENCIAS
  Flask >= 3.0, < 4.0
  requests >= 2.31

ENDPOINTS LOCALES
  GET  /api/vulnerabilities
  GET  /api/status
  GET  /api/history
  GET  /api/sources
  POST /api/scan

SEGURIDAD
La aplicación se enlaza a 127.0.0.1 por defecto. Si se despliega en una red interna/VMware,
añade autenticación, HTTPS detrás de un proxy inverso, reglas de firewall, gestión de secretos,
control de acceso y límites de solicitudes antes de exponerla a otros usuarios.
Los datos se guardan localmente en tactix_nvd_24h.json y tactix_scan_history.json.

FUENTES OFICIALES / DOCUMENTACIÓN
NVD API: https://nvd.nist.gov/developers/vulnerabilities
CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
FIRST EPSS: https://www.first.org/epss/api
OSV API: https://google.github.io/osv.dev/api/
GitHub Advisories: https://docs.github.com/en/rest/security-advisories/global-advisories
Red Hat Security Data API: https://docs.redhat.com/en/documentation/red_hat_security_data_api/1.0/html-single/red_hat_security_data_api/index
Ubuntu Security API: https://ubuntu.com/security/cves/about
Debian Security Tracker: https://security-tracker.debian.org/tracker/
CIRCL Vulnerability-Lookup: https://www.circl.lu/services/cve-search/
CVE Services API: https://cveawg.mitre.org/api-docs/

TACTIX AI — Desarrollado por Esteban Martinez
