"""Arma, revisa y firma el paquete semanal de recursos del SAT para el Actualizador del Visor CFDI.

Corre en GitHub Actions del repositorio público de datos (visor-cfdi-recursos). Es autónomo: solo
usa la biblioteca estándar y ``cryptography``. Las revisiones de aquí son de sentido común; la
barrera fuerte (P14 completo) la vuelve a pasar el Actualizador en la PC de cada usuario.

Fuentes:
- Lista 69-B: datos abiertos del SAT.
- Catálogos: última publicación de phpcfdi/resources-sat-catalogs (catalogs.db.bz2).
- XSD y XSLT: phpcfdi/resources-sat-xml (último commit de la rama principal).
- Certificados de timbrado: carpeta ``certificados_sat`` del propio repo, que Manuel actualiza a mano
  porque la lista del portal del SAT tiene captcha.

Uso (auditoría de seguridad S-3: armar y firmar son pasos separados; la firma la aprueba Manuel):
  python armar_paquete.py --certificados certificados_sat --salida salida --sin-firma
  python armar_paquete.py --firmar salida
Sin opciones arma y firma de una vez (uso local). La llave privada se lee de la variable de entorno
FIRMA_RECURSOS_ED25519 (base64 de 32 bytes) y solo la necesita el paso de firmar.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

URL_LISTA_69B_SAT = (
    "https://wu1agsprosta001.blob.core.windows.net/agsc-publicaciones/Datos_abiertos/Documents_AGAFF/"
    "Listado_completo_69-B.csv"
)
REPO_CATALOGOS = "phpcfdi/resources-sat-catalogs"
REPO_ESQUEMAS = "phpcfdi/resources-sat-xml"
RAMA_ESQUEMAS = "master"
REPO_DATOS = "manusway77-bot/visor-cfdi-recursos"
URL_MANIFIESTO_PREVIO = f"https://github.com/{REPO_DATOS}/releases/latest/download/manifest.json"

_HOSTS_PERMITIDOS = (
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "wu1agsprosta001.blob.core.windows.net",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)
_FECHA_ZIP = (1980, 1, 1, 0, 0, 0)
_TABLAS_CRITICAS = ("cfdi_40_formas_pago", "cfdi_40_usos_cfdi", "cfdi_40_regimenes_fiscales", "ret_20_claves_retencion")
_RE_SERIE = re.compile(r"^\d{20}$")
# S-3: mismo formato que acepta el Actualizador (importar_local._RE_VERSION_CATALOGOS).
_RE_VERSION_CATALOGOS = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{8}$")
# S-3: solo esto puede ir en el paquete de esquemas (antes entraba cualquier archivo de resources/).
_EXTENSIONES_ESQUEMAS = (".xsd", ".xslt", ".xsl")
_HOSTS_ESQUEMAS = ("www.sat.gob.mx",)
# S-3: caída máxima permitida contra el paquete anterior (fracción que debe conservarse).
_MINIMO_CONTRA_PREVIO = {"lista_69b_filas": 0.8, "certificados": 0.9, "catalogos_filas": 0.8}
MB = 1024 * 1024
# S-74: vigencia del manifiesto. Si en 120 días no se publica nada nuevo, el Actualizador lo rechaza y avisa
# (alguien podría estar sirviendo un paquete viejo). Igual que DIAS_AVISO_CONGELAMIENTO del Actualizador.
DIAS_VIGENCIA_MANIFIESTO = 120
# S-77: llaves públicas con las que se comprueba el manifiesto publicado antes (las mismas que trae el
# Actualizador en actualizador/fuentes.py; una prueba lo verifica).
_LLAVES_PUBLICAS_B64 = ("0MDmyWKdC4Y3k31XRwUFhty/S8qMeAiC1EfaNOrgiwE=", "SFGPdAhsljTt5l9SpI5GsdVmRU+QB4awoMpUuN4QEAo=")
MAX_ARCHIVOS_ESQUEMAS = 5000  # S-76


def llaves_publicas() -> list[bytes]:
    return [base64.b64decode(k) for k in _LLAVES_PUBLICAS_B64]


class ErrorPublicador(Exception):
    """Cualquier falla que impide publicar: no se publica nada."""


@dataclass
class Artefacto:
    archivo: str
    tipo: str
    subcarpeta: str


# ---------------------------------------------------------------- descargas


def validar_url(url: str) -> None:
    partes = urllib.parse.urlsplit(url)
    host = (partes.hostname or "").lower()
    if partes.scheme != "https":
        raise ErrorPublicador(f"Solo HTTPS: {url}")
    try:
        puerto = partes.port
    except ValueError as exc:
        raise ErrorPublicador(f"Puerto inválido: {url}") from exc
    # Revisión de Neon (R-25): igual que el Actualizador: hosts exactos, sin usuario ni puerto raro.
    if partes.username is not None or partes.password is not None or puerto not in (None, 443):
        raise ErrorPublicador(f"URL con usuario o puerto no permitido: {host}")
    if host in _HOSTS_PERMITIDOS:
        return
    raise ErrorPublicador(f"Host no permitido: {host}")


class _Redireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validar_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def descargar(url: str, max_bytes: int, *, cabeceras: Optional[dict] = None) -> bytes:
    validar_url(url)
    opener = urllib.request.build_opener(_Redireccion())
    req = urllib.request.Request(url, headers={"User-Agent": "visor-cfdi-publicador/1.0", **(cabeceras or {})})
    with opener.open(req, timeout=300) as resp:
        anunciado = (getattr(resp, "headers", None) or {}).get("Content-Length")
        datos = resp.read(max_bytes + 1)
    if len(datos) > max_bytes:
        raise ErrorPublicador(f"{url} pasa de {max_bytes} bytes")
    if anunciado is not None and str(anunciado).strip().isdigit() and int(anunciado) != len(datos):
        # Revisión de Neon (S-73): una lista 69-B truncada se firmaría como si estuviera completa.
        raise ErrorPublicador(f"{url} llegó incompleto ({len(datos)} de {anunciado} bytes)")
    return datos


def _api_github(ruta: str) -> dict:
    cab = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        cab["Authorization"] = f"Bearer {token}"
    return json.loads(descargar(f"https://api.github.com/{ruta}", 2 * MB, cabeceras=cab))


# ---------------------------------------------------------------- zip y manifiesto


def zip_determinista(origen: Path, destino: Path, *, extensiones: Optional[set[str]] = None) -> Path:
    """Zip con fechas y permisos fijos y orden alfabético: mismo contenido, mismo SHA-256.

    Así el Actualizador solo baja una pieza cuando de verdad cambió.
    """
    origen = Path(origen)
    archivos = []
    for p in origen.rglob("*"):
        rel = p.relative_to(origen)
        if any(parte.startswith(".") for parte in rel.parts) or p.is_symlink() or not p.is_file():
            continue  # S-112: un enlace simbólico podría meter al paquete un archivo de otra parte
        if extensiones is not None and p.suffix.lower() not in extensiones:
            continue
        archivos.append((rel.as_posix(), p))
    archivos.sort()
    destino = Path(destino)
    destino.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(destino, "w") as zf:
        for nombre, p in archivos:
            info = zipfile.ZipInfo(nombre, date_time=_FECHA_ZIP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 0
            zf.writestr(info, p.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return destino


def _sha256(ruta: Path) -> str:
    h = hashlib.sha256()
    with Path(ruta).open("rb") as f:
        for bloque in iter(lambda: f.read(MB), b""):
            h.update(bloque)
    return h.hexdigest()


def _llave_privada(llave_b64: str):
    from cryptography.hazmat.primitives.asymmetric import ed25519

    try:
        crudo = base64.b64decode((llave_b64 or "").strip(), validate=True)
        return ed25519.Ed25519PrivateKey.from_private_bytes(crudo)
    except Exception as exc:  # noqa: BLE001 - cualquier problema con la llave detiene la publicación
        raise ErrorPublicador("La llave privada de firma no es válida (base64 de 32 bytes)") from exc


def escribir_manifiesto(
    salida: Path,
    artefactos: list[Artefacto],
    *,
    version: int,
    fecha: str,
    llave_privada_b64: str,
    fuentes: Optional[dict] = None,
) -> tuple[Path, Path]:
    """Escribe ``manifest.json`` (serialización canónica) y ``manifest.json.sig`` (Ed25519, base64)."""
    _llave_privada(llave_privada_b64)  # falla antes de escribir nada si la llave no sirve
    m_path = escribir_manifiesto_sin_firma(salida, artefactos, version=version, fecha=fecha, fuentes=fuentes)
    return m_path, firmar_paquete(salida, llave_privada_b64)


def _bytes_canonicos(manifiesto: dict) -> bytes:
    return json.dumps(manifiesto, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def escribir_manifiesto_sin_firma(
    salida: Path,
    artefactos: list[Artefacto],
    *,
    version: int,
    fecha: str,
    fuentes: Optional[dict] = None,
) -> Path:
    """S-3: ``manifest.json`` sin firma; lo firma después ``firmar_paquete`` con aprobación de Manuel."""
    salida = Path(salida)
    lista = []
    for a in artefactos:
        ruta = salida / a.archivo
        if not ruta.is_file():
            raise ErrorPublicador(f"Falta el artefacto {a.archivo}")
        lista.append({
            "archivo": a.archivo,
            "tipo": a.tipo,
            "subcarpeta": a.subcarpeta,
            "sha256": _sha256(ruta),
            "bytes": ruta.stat().st_size,
        })
    expira = datetime.date.fromisoformat(str(fecha)[:10]) + datetime.timedelta(days=DIAS_VIGENCIA_MANIFIESTO)
    manifiesto = {
        "esquema": "visor-cfdi-recursos-v1",
        "version_monotonica": int(version),
        "fecha_emision": fecha,
        "expira_el": expira.isoformat(),  # S-74
        "fuentes": fuentes or {},
        "artefactos": lista,
    }
    m_path = salida / "manifest.json"
    m_path.write_bytes(_bytes_canonicos(manifiesto))
    (salida / "manifest.json.sig").unlink(missing_ok=True)
    return m_path


def firmar_paquete(salida: Path, llave_privada_b64: str) -> Path:
    """S-3: firma un paquete ya armado tras comprobar que cada archivo es el del manifiesto.

    Corre en un trabajo aparte de GitHub Actions que pide la aprobación de Manuel; el trabajo que
    baja de terceros nunca ve la llave.
    """
    llave = _llave_privada(llave_privada_b64)
    salida = Path(salida)
    m_path = salida / "manifest.json"
    try:
        m_bytes = m_path.read_bytes()
        manifiesto = json.loads(m_bytes)
    except (OSError, ValueError) as exc:
        raise ErrorPublicador("No hay un manifest.json legible para firmar") from exc
    if not isinstance(manifiesto, dict) or manifiesto.get("esquema") != "visor-cfdi-recursos-v1":
        raise ErrorPublicador("manifest.json con esquema inesperado")
    if _bytes_canonicos(manifiesto) != m_bytes:
        raise ErrorPublicador("manifest.json no está en forma canónica")
    if not manifiesto.get("artefactos"):  # revisión de Neon (S-3): nunca se firma un paquete vacío
        raise ErrorPublicador("manifest.json no trae artefactos; no hay nada que firmar")
    esperados = {"manifest.json", "manifest.json.sig"}
    for a in manifiesto.get("artefactos") or []:
        nombre = str(a.get("archivo") or "")
        ruta = salida / nombre
        if "/" in nombre or "\\" in nombre or not ruta.is_file():
            raise ErrorPublicador(f"Falta el artefacto {nombre!r}")
        if _sha256(ruta) != a.get("sha256") or ruta.stat().st_size != a.get("bytes"):
            raise ErrorPublicador(f"El artefacto {nombre} no coincide con el manifiesto")
        esperados.add(nombre)
    sobran = sorted(p.name for p in salida.iterdir() if p.name not in esperados)
    if sobran:
        raise ErrorPublicador(f"Archivos que no están en el manifiesto: {sobran[:5]}")
    s_path = salida / "manifest.json.sig"
    s_path.write_text(base64.b64encode(llave.sign(m_bytes)).decode("ascii"), encoding="ascii")
    return s_path


def resumen_cambios(nuevo: dict, previo: Optional[dict]) -> str:
    """S-3: texto corto para que Manuel decida si aprueba la firma."""
    lineas = [f"## Paquete de recursos {nuevo.get('version_monotonica', '')}", ""]
    ant = {a.get("archivo"): a.get("sha256") for a in (previo or {}).get("artefactos", []) if isinstance(a, dict)}
    cambiaron = [a.get("archivo") for a in nuevo.get("artefactos", [])
                 if isinstance(a, dict) and ant.get(a.get("archivo")) != a.get("sha256")]
    iguales = [a.get("archivo") for a in nuevo.get("artefactos", [])
               if isinstance(a, dict) and a.get("archivo") not in cambiaron]
    lineas.append("Cambiaron: " + (", ".join(cambiaron) if cambiaron else "nada"))
    if iguales:
        lineas.append("Sin cambios: " + ", ".join(iguales))
    lineas += ["", "| Dato | Anterior | Nuevo |", "|---|---|---|"]
    f_ant = (previo or {}).get("fuentes") or {}
    f_new = nuevo.get("fuentes") or {}
    for clave in sorted(set(f_ant) | set(f_new)):
        lineas.append(f"| {clave} | {f_ant.get(clave, '—')} | {f_new.get(clave, '—')} |")
    return "\n".join(lineas) + "\n"


def hay_cambios(nuevo: dict, previo: Optional[dict]) -> bool:
    if not previo:
        return True

    def firma(m):
        return sorted((a.get("archivo"), a.get("sha256")) for a in m.get("artefactos", []) if isinstance(a, dict))

    return firma(nuevo) != firma(previo)


# ---------------------------------------------------------------- revisiones de sentido común


def revisar_69b(ruta: Path, *, minimo_filas: int = 5000) -> int:
    lineas = Path(ruta).read_bytes().decode("latin-1").splitlines()
    inicio = next((i for i, l in enumerate(lineas) if "RFC" in l.upper()), None)
    filas = 0 if inicio is None else sum(1 for l in lineas[inicio + 1:] if l.strip())
    if filas < minimo_filas:
        raise ErrorPublicador(f"Lista 69-B sospechosamente pequeña: {filas} filas")
    return filas


_RE_COMENTARIO_SQL = re.compile(r"/\*.*?\*/|--[^\n]*", re.DOTALL)


def _es_objeto_sqlite_prohibido(tipo, sql, rootpage) -> bool:
    """S-25 y revisión de Neon (R-22): solo tablas e índices normales. Una tabla virtual tiene rootpage 0 y su
    SQL dice VIRTUAL (se quitan los comentarios antes de buscarlo)."""
    if tipo not in ("table", "index"):
        return True
    if tipo == "table" and not rootpage:
        return True
    return bool(re.search(r"\bvirtual\b", _RE_COMENTARIO_SQL.sub(" ", str(sql or "")), re.IGNORECASE))


def revisar_catalogos(ruta_db: Path) -> int:
    ruta_uri = Path(ruta_db).resolve().as_posix().replace("%", "%25").replace("#", "%23").replace("?", "%3F")
    con = sqlite3.connect(f"file:{ruta_uri}?mode=ro", uri=True)
    try:
        # S-25: sin confiar en el esquema; integrity_check completo; solo tablas e índices.
        for pragma in ("PRAGMA trusted_schema = OFF", "PRAGMA query_only = ON", "PRAGMA cell_size_check = ON"):
            con.execute(pragma)
        for tipo, nombre, sql, raiz in con.execute("SELECT type, name, sql, rootpage FROM sqlite_master").fetchall():
            if _es_objeto_sqlite_prohibido(tipo, sql, raiz):  # R-22: antes del integrity_check
                raise ErrorPublicador(f"catalogs.db trae un objeto no permitido: {tipo} {nombre}")
        if str(con.execute("PRAGMA integrity_check").fetchone()[0]).lower() != "ok":
            raise ErrorPublicador("catalogs.db no pasa integrity_check")
        total = 0
        for t in _TABLAS_CRITICAS:
            try:
                n = con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except sqlite3.OperationalError as exc:
                raise ErrorPublicador(f"Falta la tabla {t} en catalogs.db") from exc
            if not n:
                raise ErrorPublicador(f"Tabla {t} vacía en catalogs.db")
            total += int(n)
        return total
    finally:
        con.close()


def revisar_certificados(carpeta: Path, *, minimo: int = 300) -> int:
    # T-113: sin distinguir mayúsculas, igual que zip_determinista() (Linux en GitHub Actions).
    cers = [p for p in Path(carpeta).iterdir() if p.is_file() and p.suffix.lower() == ".cer"] \
        if Path(carpeta).is_dir() else []
    malos = [p.name for p in cers if not _RE_SERIE.fullmatch(p.stem)]
    if malos:
        raise ErrorPublicador(f"Certificados con nombre inesperado: {malos[:5]}")
    if len(cers) < minimo:
        raise ErrorPublicador(f"Muy pocos certificados: {len(cers)} (< {minimo})")
    # Auditoría 2026-12-05 (A-2): sin las raíces del SAT el Visor no puede validar la cadena.
    raices = Path(carpeta) / "raices_sat"
    if not (raices.is_dir() and any(p.is_file() and p.suffix.lower() == ".cer" for p in raices.iterdir())):
        raise ErrorPublicador("Faltan los certificados raíz del SAT (certificados_sat/raices_sat)")
    return len(cers)


def revisar_esquemas(carpeta: Path) -> int:
    hojas = [p for p in (Path(carpeta) / "resources").rglob("*") if p.suffix.lower() in _EXTENSIONES_ESQUEMAS]
    if not any(p.suffix.lower() in (".xslt", ".xsl") for p in hojas):
        raise ErrorPublicador("El paquete de esquemas no trae hojas XSLT")
    revisar_contenido_esquemas(carpeta)
    return len(hojas)


_RE_REFERENCIA = re.compile(
    r"<\s*(?:xsl|xs|xsd):(?:include|import|redefine)\b[^>]*?\b(?:href|schemaLocation)\s*=\s*([\"'])(.*?)\1",
    re.IGNORECASE | re.DOTALL,
)
_RE_PELIGROSO_XSLT = re.compile(r"document\s*\(|<!DOCTYPE|<\s*[\w.-]*:?script\b", re.IGNORECASE)
_RE_ENTIDAD_EXTERNA = re.compile(r"<!ENTITY[^>]*\b(?:SYSTEM|PUBLIC)\b", re.IGNORECASE)
# Revisión de Neon (R-5): además del texto crudo, se revisa el XML ya interpretado (namespaces reales y
# atributos con las entidades &#..; decodificadas): un prefijo inventado o «doc&#117;ment(» no pasan.
_NS_XSL = "{http://www.w3.org/1999/XSL/Transform}"
_NS_XSD = "{http://www.w3.org/2001/XMLSchema}"
_RE_FUNCION_PELIGROSA = re.compile(r"\b(?:document|unparsed-text(?:-lines|-available)?|doc|doc-available|collection)"
                                   r"\s*\(", re.IGNORECASE)
_RE_DTD = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)


def revisar_contenido_esquemas(carpeta: Path) -> None:
    """S-3: las hojas XSLT deciden la cadena original con que se verifican los sellos.

    Se rechaza lo que pueda leer otros archivos o la red (document(), DOCTYPE, entidades externas,
    scripts) y los include/import que apunten fuera de resources/ o a un host que no sea el del SAT.
    """
    raiz = (Path(carpeta) / "resources").resolve()
    for archivo in sorted(raiz.rglob("*")):
        if not archivo.is_file() or archivo.suffix.lower() not in _EXTENSIONES_ESQUEMAS:
            continue
        texto = archivo.read_bytes().decode("utf-8", errors="replace")
        rel = archivo.relative_to(raiz).as_posix()
        if _RE_ENTIDAD_EXTERNA.search(texto) or _RE_DTD.search(texto):  # R-5: también en .xsd
            raise ErrorPublicador(f"DOCTYPE o entidad en {rel}")
        if archivo.suffix.lower() != ".xsd" and _RE_PELIGROSO_XSLT.search(texto):
            raise ErrorPublicador(f"Hoja XSLT con document(), DOCTYPE o script: {rel}")
        refs = [r for _, r in _RE_REFERENCIA.findall(texto)]
        try:
            import xml.etree.ElementTree as ET

            arbol = ET.fromstring(archivo.read_bytes())
        except ET.ParseError as exc:
            raise ErrorPublicador(f"{rel} no es XML válido") from exc
        for el in arbol.iter():
            etiqueta = el.tag if isinstance(el.tag, str) else ""
            local = etiqueta.rsplit("}", 1)[-1]
            if local.lower() == "script":
                raise ErrorPublicador(f"{rel} trae un elemento script")
            if etiqueta.startswith((_NS_XSL, _NS_XSD)) and local in ("include", "import", "redefine", "override"):
                ref = el.get("href") or el.get("schemaLocation")
                if ref:
                    refs.append(ref)
            if archivo.suffix.lower() != ".xsd":
                for valor in el.attrib.values():
                    if _RE_FUNCION_PELIGROSA.search(valor):
                        raise ErrorPublicador(f"Hoja XSLT que lee otros archivos (document()/doc()): {rel}")
        for ref in refs:
            ref = ref.strip()
            if ref.lower().startswith(("http://", "https://")):
                host = urllib.parse.urlsplit(ref).hostname or ""
                if host.lower() not in _HOSTS_ESQUEMAS:
                    raise ErrorPublicador(f"{rel} incluye un archivo de otro sitio: {host}")
                continue
            if ":" in ref or "\\" in ref or ref.startswith("/"):
                raise ErrorPublicador(f"{rel} incluye una ruta no relativa: {ref!r}")
            destino = (archivo.parent / ref).resolve()
            if not destino.is_relative_to(raiz):
                raise ErrorPublicador(f"{rel} incluye un archivo fuera de resources/: {ref!r}")


def validar_tag_catalogos(tag: str) -> str:
    """S-3: el tag del API de GitHub se escribe en catalogs_version.txt; debe tener el formato esperado."""
    version = str(tag or "").strip()
    version = version[1:] if version[:1] in ("v", "V") else version
    if not _RE_VERSION_CATALOGOS.fullmatch(version):
        raise ErrorPublicador(f"Versión de catálogos inesperada: {str(tag)[:40]!r}")
    return version


def revisar_caidas(fuentes: dict, previas: Optional[dict]) -> None:
    """S-3: frena si la 69-B, los certificados o los catálogos traen muchas menos filas que el paquete anterior."""
    for clave, minimo in _MINIMO_CONTRA_PREVIO.items():
        try:
            antes = int((previas or {}).get(clave) or 0)
            ahora = int(fuentes.get(clave) or 0)
        except (TypeError, ValueError):
            continue
        if antes and clave in fuentes and ahora < antes * minimo:
            raise ErrorPublicador(f"{clave} bajó de {antes} a {ahora}: se revisa a mano antes de publicar")


# ---------------------------------------------------------------- piezas


def armar_69b(salida: Path) -> tuple[Artefacto, dict]:
    ruta = salida / "Listado_Completo_69-B.csv"
    ruta.write_bytes(descargar(URL_LISTA_69B_SAT, 150 * MB))
    filas = revisar_69b(ruta)
    return Artefacto(ruta.name, "lista_69b", "lista_69b"), {"lista_69b_filas": filas}


def armar_catalogos(salida: Path, tmp: Path) -> tuple[Artefacto, dict]:
    rel = _api_github(f"repos/{REPO_CATALOGOS}/releases/latest")
    tag = str(rel.get("tag_name") or "")
    version_cat = validar_tag_catalogos(tag)  # S-3
    asset = next((a for a in rel.get("assets", []) if a.get("name") == "catalogs.db.bz2"), None)
    if not tag or asset is None:
        raise ErrorPublicador("La última publicación de catálogos no trae catalogs.db.bz2")
    comprimido = descargar(str(asset["browser_download_url"]), 200 * MB)
    carpeta = tmp / "catalogos"
    carpeta.mkdir()
    db = carpeta / "catalogs.db"
    with bz2.BZ2File(io.BytesIO(comprimido)) as src, db.open("wb") as dst:
        total = 0
        for bloque in iter(lambda: src.read(MB), b""):
            total += len(bloque)
            if total > 800 * MB:
                raise ErrorPublicador("catalogs.db descomprimido demasiado grande")
            dst.write(bloque)
    filas = revisar_catalogos(db)
    (carpeta / "catalogs_version.txt").write_text(version_cat, encoding="utf-8")
    zip_determinista(carpeta, salida / "catalogos.zip")
    return Artefacto("catalogos.zip", "catalogos_zip", "catalogos"), {"catalogos": tag, "catalogos_filas": filas}


def extraer_esquemas(datos: bytes, carpeta: Path, *, max_bytes: int = 300 * MB,
                     max_archivos: int = MAX_ARCHIVOS_ESQUEMAS) -> None:
    """Saca ``resources/`` y ``LICENSE`` del zip de GitHub, sin enlaces simbólicos y con tope de tamaño."""
    total = 0
    base = Path(carpeta).resolve()
    with zipfile.ZipFile(io.BytesIO(datos)) as zf:
        if len(zf.infolist()) > max_archivos:  # S-76
            raise ErrorPublicador(f"El zip de esquemas trae demasiados archivos ({len(zf.infolist())})")
        for info in zf.infolist():
            partes = info.filename.replace("\\", "/").split("/")
            if len(partes) < 2 or info.is_dir() or ".." in partes or any(":" in p for p in partes):
                continue
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                continue  # enlace simbólico
            rel = partes[1:]
            if not (rel == ["LICENSE"] or (rel[0] == "resources" and rel[-1].lower().endswith(_EXTENSIONES_ESQUEMAS))):
                continue  # S-3: solo XSD/XSLT y la licencia
            total += info.file_size
            if total > max_bytes:
                raise ErrorPublicador("El zip de esquemas descomprimido pasa del tamaño permitido")
            dst = Path(carpeta).joinpath(*rel)
            if not dst.resolve().is_relative_to(base):
                raise ErrorPublicador(f"Ruta fuera de la carpeta en el zip de esquemas: {info.filename}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            # S-76: lectura por bloques; se corta en cuanto pasa de lo anunciado (sin cargar todo en memoria).
            leidos = 0
            try:
                with zf.open(info) as src, open(dst, "wb") as out:
                    while bloque := src.read(MB):
                        leidos += len(bloque)
                        if leidos > info.file_size:
                            raise ErrorPublicador(f"Tamaño inesperado en {info.filename}")
                        out.write(bloque)
            except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
                # Revisión de Neon (T-112): tamaño anunciado falso o datos dañados: error claro, sin seguir.
                dst.unlink(missing_ok=True)
                raise ErrorPublicador(f"Entrada dañada o con tamaño falso en el zip de esquemas: "
                                      f"{info.filename}") from exc
            if leidos != info.file_size:
                raise ErrorPublicador(f"Tamaño inesperado en {info.filename}")


def version_siguiente(ahora: datetime.datetime, previo: Optional[dict]) -> int:
    """Versión por minuto, pero siempre mayor que la publicada (re-ejecución en el mismo minuto)."""
    v = int(ahora.strftime("%Y%m%d%H%M"))
    try:
        anterior = int((previo or {}).get("version_monotonica") or 0)
    except (TypeError, ValueError):
        anterior = 0
    tope = int((ahora + datetime.timedelta(days=2)).strftime("%Y%m%d%H%M"))
    if anterior > tope:  # S-77: una versión «del futuro» dejaría al Actualizador sin poder avanzar
        raise ErrorPublicador(f"La versión publicada ({anterior}) es posterior a hoy; revise el release")
    return max(v, anterior + 1)


def armar_esquemas(salida: Path, tmp: Path) -> tuple[Artefacto, dict]:
    commit = _api_github(f"repos/{REPO_ESQUEMAS}/commits/{RAMA_ESQUEMAS}")
    sha = str(commit.get("sha") or "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ErrorPublicador("No se pudo leer el commit de resources-sat-xml")
    datos = descargar(f"https://codeload.github.com/{REPO_ESQUEMAS}/zip/{sha}", 200 * MB)
    carpeta = tmp / "resources-sat-xml"
    carpeta.mkdir()
    extraer_esquemas(datos, carpeta)
    revisar_esquemas(carpeta)
    zip_determinista(carpeta, salida / "resources-sat-xml.zip", extensiones=set(_EXTENSIONES_ESQUEMAS) | {""})
    return Artefacto("resources-sat-xml.zip", "esquemas_zip", "resources-sat-xml"), {"esquemas_commit": sha}


def armar_certificados(salida: Path, carpeta_certs: Path) -> tuple[Artefacto, dict]:
    n = revisar_certificados(carpeta_certs)
    zip_determinista(carpeta_certs, salida / "certificados_sat.zip", extensiones={".cer", ".csv", ".json", ".txt"})
    return Artefacto("certificados_sat.zip", "certificados_zip", "certificados_sat"), {"certificados": n}


def _manifiesto_previo(url: str, *, llaves: Optional[list] = None) -> Optional[dict]:
    """S-77: el manifiesto publicado solo se usa si su firma Ed25519 es válida (decide versión y caídas)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    try:
        m_bytes = descargar(url, 256 * 1024)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            exc.close()  # R-68: la respuesta de error también es un archivo abierto
            return None  # todavía no hay nada publicado
        raise
    try:
        firma_txt = descargar(url + ".sig", 4096)
    except urllib.error.HTTPError as exc:
        # Revisión de Neon (R-6): hay manifiesto pero no su firma: no se usa como si no hubiera nada.
        exc.close()  # R-68
        raise ErrorPublicador("El manifiesto publicado no trae su firma (manifest.json.sig)") from exc
    try:
        firma = base64.b64decode(firma_txt.strip(), validate=True)
    except ValueError as exc:
        raise ErrorPublicador("La firma del manifiesto publicado es ilegible") from exc
    for pub in (llaves if llaves is not None else llaves_publicas()):
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(firma, m_bytes)
            break
        except (InvalidSignature, ValueError):
            continue
    else:
        raise ErrorPublicador("El manifiesto publicado no tiene una firma válida; no se usa como referencia")
    datos = json.loads(m_bytes)
    if not isinstance(datos, dict):
        raise ErrorPublicador("El manifiesto publicado no es un objeto JSON")
    return datos


def _salida_github(**valores) -> None:
    ruta = os.environ.get("GITHUB_OUTPUT", "").strip()
    if ruta:
        with open(ruta, "a", encoding="utf-8") as f:
            for k, v in valores.items():
                f.write(f"{k}={v}\n")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--certificados", type=Path)
    parser.add_argument("--salida", type=Path)
    parser.add_argument("--previo-url", default=URL_MANIFIESTO_PREVIO)
    parser.add_argument("--llave-env", default="FIRMA_RECURSOS_ED25519")
    parser.add_argument("--sin-firma", action="store_true", help="arma y revisa, pero no firma (S-3)")
    parser.add_argument("--firmar", type=Path, metavar="CARPETA", help="solo firma un paquete ya armado (S-3)")
    args = parser.parse_args(argv)

    if args.firmar is not None:
        firmar_paquete(args.firmar, os.environ.get(args.llave_env, ""))
        print(f"Paquete firmado: {args.firmar / 'manifest.json.sig'}")
        return 0
    if args.certificados is None or args.salida is None:
        parser.error("indique --certificados y --salida (o --firmar CARPETA)")
    llave = "" if args.sin_firma else os.environ.get(args.llave_env, "")
    if not args.sin_firma:
        _llave_privada(llave)  # falla antes de bajar nada si la llave no sirve
    salida = args.salida
    if salida.exists():
        shutil.rmtree(salida)
    salida.mkdir(parents=True)
    ahora = datetime.datetime.now(datetime.timezone.utc)
    fuentes: dict = {}
    artefactos: list[Artefacto] = []
    with tempfile.TemporaryDirectory() as tmp:
        for paso in (
            lambda: armar_69b(salida),
            lambda: armar_catalogos(salida, Path(tmp)),
            lambda: armar_esquemas(salida, Path(tmp)),
            lambda: armar_certificados(salida, args.certificados),
        ):
            art, info = paso()
            artefactos.append(art)
            fuentes.update(info)
    previo = _manifiesto_previo(args.previo_url)
    revisar_caidas(fuentes, (previo or {}).get("fuentes"))  # S-3
    datos_m = dict(version=version_siguiente(ahora, previo), fecha=ahora.date().isoformat(), fuentes=fuentes)
    if args.sin_firma:
        m_path = escribir_manifiesto_sin_firma(salida, artefactos, **datos_m)
    else:
        m_path, _ = escribir_manifiesto(salida, artefactos, llave_privada_b64=llave, **datos_m)
    nuevo = json.loads(m_path.read_text(encoding="utf-8"))
    cambios = hay_cambios(nuevo, previo)
    _salida_github(cambios=str(cambios).lower(), version=nuevo["version_monotonica"])
    resumen = resumen_cambios(nuevo, previo)
    ruta_resumen = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if ruta_resumen:
        with open(ruta_resumen, "a", encoding="utf-8") as f:
            f.write(resumen)
    print(json.dumps({"cambios": cambios, "version": nuevo["version_monotonica"], "fuentes": fuentes}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ErrorPublicador as exc:
        print(f"No se publica: {exc}", file=sys.stderr)
        sys.exit(1)
