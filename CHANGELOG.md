# Changelog

## v1.1.0 — 2026-12-06
- Nuevas columnas al final del CSV: `cadena_n`, `cadena_claves`, `raiz_cn`, `raiz_clave`, `raiz_fuente` (tipo de clave de intermedios y raíz de la cadena).
- `pipeline.py informe`: sección «Cadena de certificados (CA)»; sigue leyendo CSV de v1.0.
- `testserver`: puerto 9449 con cadena raíz P-256 > intermedio P-384 > hoja P-256 (validar con `SSL_CERT_FILE=testpki-root.pem` en Linux).
- User-Agent pasa a `pqscan/1.1.0`.

## v1.0.0 — 2026-12-05
- Primera versión pública. Escáner `pqscan` (Go 1.24), orquestador `pipeline.py`, servidores de prueba `testserver`.
- Medición inicial: top 1000 de Chile (CrUX 202610), 997 hosts escaneados el 2026-12-05.
