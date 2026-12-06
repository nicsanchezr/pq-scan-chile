# pq-scan-chile

Mide cuántos de los sitios más visitados de un país aceptan el intercambio de claves
post-cuántico híbrido **X25519MLKEM768** (TLS 1.3). Por defecto: Chile, top 1000 de CrUX.

## Qué necesitas

| Necesidad | Detalle |
|---|---|
| Python 3.8+ | Solo para el orquestador y el informe (sin librerías extra). |
| Binario `pqscan` | Descárgalo de Releases a `bin/` (o `make`); para Windows, Mac (Intel/Apple Silicon) y Linux (amd64/arm64). No requiere OpenSSL. |
| Lista de dominios | Opción A: `bq` (Google Cloud SDK) con cuenta Google gratis. Opción B: ejecutar el SQL en la consola web de BigQuery y exportar CSV. Opción C: tu propia lista. |
| Red | Salida TCP 443 libre hacia internet (sin proxy que intercepte TLS). ~1.000 sitios tardan unos 2-5 min con los valores por defecto. |

## Ejecución rápida

```
python3 pipeline.py dominios --pais cl --top 1000 --proyecto TU_PROYECTO_GCP
python3 pipeline.py escanear --contact https://tu-sitio/contacto/
python3 pipeline.py informe
```

Sin `bq`: `python3 pipeline.py dominios --imprimir-sql`, pega el SQL en
https://console.cloud.google.com/bigquery , descarga el CSV y usa
`python3 pipeline.py dominios --origenes-csv resultado.csv`.

Con lista propia: `python3 pipeline.py dominios --lista mis_dominios.txt`.

Todo en uno: `python3 pipeline.py todo --proyecto TU_PROYECTO_GCP --contact https://tu-sitio/contacto/`

Windows: usa `python` en vez de `python3`.
Mac: la primera vez quita la cuarentena: `xattr -d com.apple.quarantine bin/pqscan-darwin-*`

## Salidas (carpeta `salida/AAAAMMDD/`)

- `resultados.csv`: un registro por dominio (categoría, CDN, certificado, redirección...).
- `resultados.meta.json`: versión del escáner, fechas, parámetros (reproducibilidad).
- `informe.html`: informe para proyectar (cortes, CDN, certificados, sectores, sitios sin PQ).
- `resumen.md`: texto listo para copiar a un post, con denominadores explícitos.
- `fuente_dominios.json` y `dominios_usados.txt`: qué lista se usó y cuándo.

## Categorías

`PQ` acepta X25519MLKEM768 · `CLASICO` TLS 1.3 solo X25519 · `TLS12_SOLO` / `TLS_LEGADO`
no puede usar PQ · `ERROR_RED` / `ERROR_TLS` sin clasificar (DNS, timeout, rechazo, sin TLS).

## Validar el escáner antes de usarlo

```
go run ./cmd/testserver        # terminal 1: servidores locales PQ/clásico/TLS1.2/legado/no-TLS
printf 'localhost:9443\nlocalhost:9444\nlocalhost:9445\nlocalhost:9446\nlocalhost:9447\nlocalhost:9448\n' > t.txt
bin/pqscan-<tu-plataforma> -in t.txt -out t.csv -rate 0     # terminal 2
```
Esperado: PQ, CLASICO, TLS12_SOLO, TLS_LEGADO, ERROR_TLS, ERROR_RED (y PQ con `raiz_clave` ECDSA-P-256 en localhost:9449 si usas `SSL_CERT_FILE=testpki-root.pem`, solo Linux). Requiere Go 1.24+ solo para esto.
Para recompilar: `go build -o bin/pqscan-linux-amd64 ./cmd/pqscan` (Go 1.24+).

## Límites a declarar al publicar

- Mide **soporte**, no preferencia del servidor.
- Mide intercambio de claves; los certificados y firmas observados son clásicos (RSA/ECDSA).
- Detrás de un CDN el PQ lo ofrece el proveedor; el informe separa con/sin CDN (detección heurística).
- CrUX entrega *buckets* de rank (1000, 10000...): dentro del top 1000 no hay orden.
- Un solo punto de escaneo; repetir desde otra red/ubicación si importa la geografía.
- Escanear tus propios 1000 sitios con handshakes normales es de bajo impacto; el escáner usa límite de tasa (10 hosts/s) y se identifica en el User-Agent.
