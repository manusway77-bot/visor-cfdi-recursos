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

Uso:
  python armar_paquete.py --certificados certificados_sat --salida salida
La llave privada se lee de la variable de entorno FIRMA_RECURSOS_ED25519 (base64 de 32 bytes).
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
)
_FECHA_ZIP = (1980, 1, 1, 0, 0, 0)
_TABLAS_CRITICAS = ("cfdi_40_formas_pago", "cfdi_40_usos_cfdi", "cfdi_40_regimenes_fiscales", "ret_20_claves_retencion")
_RE_SERIE = re.compile(r"^\d{20}$")
MB = 1024 * 1024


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
    if host in _HOSTS_PERMITIDOS or (host.endswith(".githubusercontent.com") and host.count(".") >= 2):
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
        datos = resp.read(max_bytes + 1)
    if len(datos) > max_bytes:
        raise ErrorPublicador(f"{url} pasa de {max_bytes} bytes")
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
        if any(parte.startswith(".") for parte in rel.parts) or not p.is_file():
            continue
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
    llave = _llave_privada(llave_privada_b64)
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
    manifiesto = {
        "esquema": "visor-cfdi-recursos-v1",
        "version_monotonica": int(version),
        "fecha_emision": fecha,
        "fuentes": fuentes or {},
        "artefactos": lista,
    }
    m_bytes = json.dumps(manifiesto, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    firma = base64.b64encode(llave.sign(m_bytes)).decode("ascii")
    m_path, s_path = salida / "manifest.json", salida / "manifest.json.sig"
    m_path.write_bytes(m_bytes)
    s_path.write_text(firma, encoding="ascii")
    return m_path, s_path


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


def revisar_catalogos(ruta_db: Path) -> None:
    ruta_uri = Path(ruta_db).resolve().as_posix().replace("%", "%25").replace("#", "%23").replace("?", "%3F")
    con = sqlite3.connect(f"file:{ruta_uri}?mode=ro", uri=True)
    try:
        if str(con.execute("PRAGMA quick_check").fetchone()[0]).lower() != "ok":
            raise ErrorPublicador("catalogs.db no pasa quick_check")
        for t in _TABLAS_CRITICAS:
            try:
                n = con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except sqlite3.OperationalError as exc:
                raise ErrorPublicador(f"Falta la tabla {t} en catalogs.db") from exc
            if not n:
                raise ErrorPublicador(f"Tabla {t} vacía en catalogs.db")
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
    hojas = [p for p in (Path(carpeta) / "resources").rglob("*") if p.suffix.lower() in (".xsd", ".xslt", ".xsl")]
    if not any(p.suffix.lower() in (".xslt", ".xsl") for p in hojas):
        raise ErrorPublicador("El paquete de esquemas no trae hojas XSLT")
    return len(hojas)


# ---------------------------------------------------------------- piezas


def armar_69b(salida: Path) -> tuple[Artefacto, dict]:
    ruta = salida / "Listado_Completo_69-B.csv"
    ruta.write_bytes(descargar(URL_LISTA_69B_SAT, 150 * MB))
    filas = revisar_69b(ruta)
    return Artefacto(ruta.name, "lista_69b", "lista_69b"), {"lista_69b_filas": filas}


def armar_catalogos(salida: Path, tmp: Path) -> tuple[Artefacto, dict]:
    rel = _api_github(f"repos/{REPO_CATALOGOS}/releases/latest")
    tag = str(rel.get("tag_name") or "")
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
    revisar_catalogos(db)
    (carpeta / "catalogs_version.txt").write_text(tag.lstrip("vV"), encoding="utf-8")
    zip_determinista(carpeta, salida / "catalogos.zip")
    return Artefacto("catalogos.zip", "catalogos_zip", "catalogos"), {"catalogos": tag}


def extraer_esquemas(datos: bytes, carpeta: Path, *, max_bytes: int = 300 * MB) -> None:
    """Saca ``resources/`` y ``LICENSE`` del zip de GitHub, sin enlaces simbólicos y con tope de tamaño."""
    total = 0
    with zipfile.ZipFile(io.BytesIO(datos)) as zf:
        for info in zf.infolist():
            partes = info.filename.replace("\\", "/").split("/")
            if len(partes) < 2 or info.is_dir() or ".." in partes or any(":" in p for p in partes):
                continue
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                continue  # enlace simbólico
            rel = partes[1:]
            if not (rel[0] == "resources" or rel == ["LICENSE"]):
                continue
            total += info.file_size
            if total > max_bytes:
                raise ErrorPublicador("El zip de esquemas descomprimido pasa del tamaño permitido")
            dst = Path(carpeta).joinpath(*rel)
            dst.parent.mkdir(parents=True, exist_ok=True)
            contenido = zf.read(info)
            if len(contenido) != info.file_size:
                raise ErrorPublicador(f"Tamaño inesperado en {info.filename}")
            dst.write_bytes(contenido)


def version_siguiente(ahora: datetime.datetime, previo: Optional[dict]) -> int:
    """Versión por minuto, pero siempre mayor que la publicada (re-ejecución en el mismo minuto)."""
    v = int(ahora.strftime("%Y%m%d%H%M"))
    try:
        anterior = int((previo or {}).get("version_monotonica") or 0)
    except (TypeError, ValueError):
        anterior = 0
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
    zip_determinista(carpeta, salida / "resources-sat-xml.zip")
    return Artefacto("resources-sat-xml.zip", "esquemas_zip", "resources-sat-xml"), {"esquemas_commit": sha}


def armar_certificados(salida: Path, carpeta_certs: Path) -> tuple[Artefacto, dict]:
    n = revisar_certificados(carpeta_certs)
    zip_determinista(carpeta_certs, salida / "certificados_sat.zip", extensiones={".cer", ".csv", ".json", ".txt"})
    return Artefacto("certificados_sat.zip", "certificados_zip", "certificados_sat"), {"certificados": n}


def _manifiesto_previo(url: str) -> Optional[dict]:
    try:
        return json.loads(descargar(url, 256 * 1024))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def _salida_github(**valores) -> None:
    ruta = os.environ.get("GITHUB_OUTPUT", "").strip()
    if ruta:
        with open(ruta, "a", encoding="utf-8") as f:
            for k, v in valores.items():
                f.write(f"{k}={v}\n")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--certificados", type=Path, required=True)
    parser.add_argument("--salida", type=Path, required=True)
    parser.add_argument("--previo-url", default=URL_MANIFIESTO_PREVIO)
    parser.add_argument("--llave-env", default="FIRMA_RECURSOS_ED25519")
    args = parser.parse_args(argv)

    llave = os.environ.get(args.llave_env, "")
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
    m_path, _ = escribir_manifiesto(
        salida, artefactos, version=version_siguiente(ahora, previo), fecha=ahora.date().isoformat(),
        llave_privada_b64=llave, fuentes=fuentes,
    )
    nuevo = json.loads(m_path.read_text(encoding="utf-8"))
    cambios = hay_cambios(nuevo, previo)
    _salida_github(cambios=str(cambios).lower(), version=nuevo["version_monotonica"])
    print(json.dumps({"cambios": cambios, "version": nuevo["version_monotonica"], "fuentes": fuentes}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ErrorPublicador as exc:
        print(f"No se publica: {exc}", file=sys.stderr)
        sys.exit(1)
