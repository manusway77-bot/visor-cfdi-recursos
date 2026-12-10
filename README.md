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
5. Revisa cada pieza (solo XSD/XSLT en los esquemas, sin hojas que lean otros archivos o la red,
   sin caídas grandes de filas contra el paquete anterior) y escribe `manifest.json` con el SHA-256
   de cada archivo, **sin firmar**. En el resumen del proceso queda qué cambió.
6. Si algo cambió, el trabajo «firmar_y_publicar» espera en el entorno protegido `produccion` a que
   Manuel revise el resumen y apruebe. Solo entonces firma con Ed25519 (`manifest.json.sig`) y publica.
   El trabajo que baja de terceros nunca ve la llave (auditoría de seguridad S-3).

Si una semana no se aprueba, no pasa nada grave: los equipos siguen con el paquete anterior.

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
