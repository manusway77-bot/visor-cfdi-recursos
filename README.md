# Recursos del SAT para el Visor CFDI

Este repositorio solo contiene **datos públicos del SAT** empaquetados para el Actualizador del
Visor CFDI. No contiene facturas ni datos de nadie.

Cada domingo un proceso de GitHub Actions:

1. Baja la **lista 69-B** de los datos abiertos del SAT.
2. Baja los **catálogos** de la última publicación de
   [phpcfdi/resources-sat-catalogs](https://github.com/phpcfdi/resources-sat-catalogs).
3. Baja los **esquemas XSD y hojas XSLT** de
   [phpcfdi/resources-sat-xml](https://github.com/phpcfdi/resources-sat-xml).
4. Toma los **certificados de timbrado** de la carpeta `certificados_sat` de este repositorio.
5. Revisa cada pieza, escribe `manifest.json` con el SHA-256 de cada archivo, lo firma con
   Ed25519 (`manifest.json.sig`) y publica una versión nueva solo si algo cambió.

Cada lunes, el Actualizador instalado en la PC del usuario baja el manifiesto, comprueba la firma con
la llave pública que trae incluida, descarga solo las piezas que cambiaron, las revisa otra vez y las
aplica. Si la firma o cualquier revisión falla, no cambia nada.

## Certificados de timbrado

La lista del portal del SAT (estado y fecha de revocación de cada certificado) tiene captcha, así que
no se puede bajar de forma automática. Cada ~100 días se actualiza a mano con
`publicador/actualizar_certificados.py` del proyecto del Visor y se sube a `certificados_sat/`.

## Licencias

- El script `scripts/armar_paquete.py` y el proceso de publicación: GPL-3.0 (ver `LICENSE`).
- Lista 69-B y certificados: información pública del SAT.
- Catálogos y esquemas: de los proyectos de PhpCfdi, en dominio público (Unlicense).
