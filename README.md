# pq-scan-chile

Escáner y pipeline abiertos para medir cuántos de los sitios más visitados de un país aceptan el
intercambio de claves post-cuántico híbrido **X25519MLKEM768** en TLS 1.3. Medición inicial: top 1000 de Chile.

- Investigación y resultados: https://cybervaras.xyz/investigacion/
- Identificación del escáner y exclusión de dominios: https://cybervaras.xyz/contacto/
- Autor: Nicolás Sánchez Rodríguez · https://www.linkedin.com/in/nsanrod/

## Qué mide (y qué no)

Por cada host hace hasta 3 handshakes TLS: uno ofreciendo **solo** X25519MLKEM768, otro **solo** X25519 y,
si fallan, uno con TLS 1.0–1.2. Clasifica en `PQ`, `CLASICO`, `TLS12_SOLO`, `TLS_LEGADO`, `ERROR_RED` o `ERROR_TLS`.

- Mide **soporte**, no la preferencia del servidor cuando el cliente ofrece varios grupos.
- Mide el intercambio de claves. Los certificados y firmas observados siguen siendo clásicos (RSA/ECDSA).
- Desde v1.1 registra la cadena de certificados: claves de los intermedios enviados y de la raíz (`cadena_n`, `cadena_claves`, `raiz_cn`, `raiz_clave`). La raíz sale de la cadena verificada con el almacén de confianza del sistema donde corre el escáner (puede diferir del de Chrome) y queda vacía si la verificación falla.
- La detección de CDN es heurística (cabeceras y CNAME).
- Se escanean orígenes, no sitios: un mismo sitio puede aportar varios hosts.
- La verificación de certificados se desactiva solo para sondear; la validez se registra aparte (`cert_valido`).

## Escaneo responsable

Por host: una resolución DNS, hasta 3 handshakes y un `GET /` (solo cabeceras, sin seguir redirecciones).
Concurrencia y tasa limitadas por defecto (20 workers, 10 hosts/s). El User-Agent identifica la medición:
`pqscan/1.1.0 (medicion academica TLS post-cuantico; contacto: <tu contacto>)`.
**Pasa siempre tu propio `--contact`** y escanea solo desde redes donde tengas permiso. Para pedir la
exclusión de un dominio de las mediciones del autor, ver la página de contacto indicada arriba.

## Uso

Necesitas Python 3.8+ (sin librerías extra) y el binario de tu plataforma desde la sección
[Releases](../../releases) (copiarlo en `bin/`), o compilarlo con `make` (Go 1.24+). Verifica con `SHA256SUMS`.

```
python3 pipeline.py dominios --pais cl --top 1000 --proyecto TU_PROYECTO_GCP
python3 pipeline.py escanear --contact https://tu-sitio/contacto/
python3 pipeline.py informe
```

Más detalle (sin `bq`, lista propia, Windows/Mac, validación con servidores locales): [GUIA_RAPIDA.md](GUIA_RAPIDA.md).

## Reproducibilidad

Cada corrida escribe `resultados.csv` y `resultados.meta.json` (versión, fechas, parámetros) y la fuente de la
lista de dominios (`mes CrUX`). La lista CrUX es un top por *buckets* de 1000: no hay orden dentro del bucket.
Los resultados por sitio no se versionan en este repositorio; se publican agregados en el sitio de la investigación.

## Estructura

- `cmd/pqscan`: escáner (Go, solo biblioteca estándar).
- `cmd/testserver`: servidores TLS locales (PQ, clásico, TLS 1.2, legado, sin TLS) para validar el escáner.
- `pipeline.py`: orquestador (`dominios`, `escanear`, `informe`, `todo`).
- `datos/sectores.csv`: clasificación sectorial semilla (incompleta, en revisión; no usar para conclusiones).

## Cómo citar

Sánchez Rodríguez, N. (2026). *pq-scan-chile* (v1.1.0). https://github.com/nicsanchezr/pq-scan-chile

## Licencia

MIT. Uso con fines de investigación y defensa; respeta las políticas de las redes y los dominios que midas.
