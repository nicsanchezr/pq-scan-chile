#!/usr/bin/env python3
"""
Pipeline: ¿cuántos sitios populares de un país aceptan TLS post-cuántico (X25519MLKEM768)?

  python3 pipeline.py dominios   --pais cl --top 1000 --proyecto MI_PROYECTO_GCP
  python3 pipeline.py escanear   --contact tu@correo.cl
  python3 pipeline.py informe
  python3 pipeline.py todo       --proyecto MI_PROYECTO_GCP --contact tu@correo.cl

Solo usa la biblioteca estándar de Python 3.8+. El escaneo lo hace el binario
`pqscan` (carpeta bin/), que no necesita OpenSSL ni dependencias.
"""
import argparse, collections, csv, datetime, html, io, json, os, pathlib, platform
import shutil, subprocess, sys

RAIZ = pathlib.Path(__file__).resolve().parent
CLASIF = ("PQ", "CLASICO", "TLS12_SOLO", "TLS_LEGADO")
HOY = datetime.date.today()

SQL = """SELECT DISTINCT origin, experimental.popularity.rank AS rank
FROM `chrome-ux-report.experimental.country`
WHERE yyyymm = {yyyymm} AND country_code = '{pais}'
  AND experimental.popularity.rank <= {top}
ORDER BY rank, origin"""


# ----------------------------------------------------------------- utilidades
def yyyymm_defecto():
    """CrUX publica el mes M el 2º martes de M+1: antes del día 15 usamos M-2."""
    m = HOY.year * 12 + HOY.month - 1 - (1 if HOY.day >= 15 else 2)
    return f"{m // 12}{m % 12 + 1:02d}"


def normalizar_host(s):
    s = s.strip().lower()
    for p in ("https://", "http://"):
        if s.startswith(p):
            s = s[len(p):]
    s = s.split("/")[0].split("?")[0].split("#")[0]
    if s.endswith(":443"):
        s = s[:-4]
    return s


def pct(a, b):
    return f"{100 * a / b:.1f}%" if b else "n/d"


# ----------------------------------------------------------------- 1. dominios
def cmd_dominios(a):
    salida = pathlib.Path(a.salida_dominios)
    salida.parent.mkdir(parents=True, exist_ok=True)
    filas, fuente = [], {}
    if a.lista:
        for l in open(a.lista, encoding="utf-8"):
            l = l.strip()
            if l and not l.startswith("#"):
                partes = l.split(",", 1)
                filas.append((partes[0], partes[1] if len(partes) > 1 else ""))
        fuente = {"tipo": "lista manual", "archivo": a.lista}
    else:
        if a.origenes_csv:
            texto = open(a.origenes_csv, encoding="utf-8").read()
            fuente = {"tipo": "CSV exportado de BigQuery/CrUX", "archivo": a.origenes_csv}
        else:
            yyyymm = a.yyyymm or yyyymm_defecto()
            sql = SQL.format(yyyymm=yyyymm, pais=a.pais.lower(), top=a.top)
            if a.imprimir_sql or not shutil.which("bq"):
                print("-- Ejecuta esta consulta en https://console.cloud.google.com/bigquery")
                print("-- (cuenta Google gratis), descarga el resultado como CSV y luego:")
                print("--   python3 pipeline.py dominios --origenes-csv resultado.csv\n")
                print(sql)
                if not a.imprimir_sql:
                    print("\n[!] No encontré la CLI 'bq' (Google Cloud SDK). Usa la consola web o instálala.")
                    sys.exit(2)
                return
            cmd = ["bq", "query", "--use_legacy_sql=false", "--format=csv", "--max_rows=100000"]
            if a.proyecto:
                cmd.append(f"--project_id={a.proyecto}")
            r = subprocess.run(cmd + [sql], capture_output=True, text=True)
            if r.returncode != 0:
                sys.exit("bq falló:\n" + r.stderr)
            texto = r.stdout
            fuente = {"tipo": "CrUX BigQuery experimental.country", "yyyymm": yyyymm,
                      "pais": a.pais.lower(), "top": a.top}
        rd = csv.reader(io.StringIO(texto))
        cab = next(rd, [])
        cab_l = [c.strip().lower() for c in cab]
        io_ = cab_l.index("origin") if "origin" in cab_l else 0
        ir_ = cab_l.index("rank") if "rank" in cab_l else None
        if "origin" not in cab_l:  # sin cabecera: la primera fila ya es dato
            filas.append((cab[0], cab[1] if len(cab) > 1 else ""))
        for f in rd:
            if f:
                filas.append((f[io_], f[ir_] if ir_ is not None and len(f) > ir_ else ""))
    vistos, limpio = set(), []
    for o, rank in filas:
        h = normalizar_host(o)
        if h and h not in vistos:
            vistos.add(h)
            limpio.append((h, rank))
    if not a.mantener_www:
        antes = len(limpio)
        limpio = [(h, r) for h, r in limpio if not (h.startswith("www.") and h[4:] in vistos)]
        print(f"[i] colapsados {antes - len(limpio)} 'www.' duplicados con su dominio base")
    with open(salida, "w", encoding="utf-8") as f:
        for h, r in limpio:
            f.write(f"{h},{r}\n")
    fuente.update({"fecha_obtencion": HOY.isoformat(), "dominios": len(limpio)})
    json.dump(fuente, open(salida.with_suffix(".fuente.json"), "w"), indent=2, ensure_ascii=False)
    print(f"[ok] {len(limpio)} dominios -> {salida}")


# ----------------------------------------------------------------- 2. escanear
def binario():
    s, m = platform.system().lower(), platform.machine().lower()
    arch = "arm64" if m in ("arm64", "aarch64") else "amd64"
    nombre = f"pqscan-{s}-{arch}" + (".exe" if s == "windows" else "")
    p = RAIZ / "bin" / nombre
    if p.exists():
        return str(p)
    if shutil.which("go"):
        print("[i] sin binario precompilado; compilando con Go...")
        out = RAIZ / "bin" / nombre
        subprocess.run(["go", "build", "-o", str(out), "./cmd/pqscan"], cwd=RAIZ, check=True)
        return str(out)
    sys.exit(f"No existe {p}. Compila con: go build -o bin/{nombre} ./cmd/pqscan")


def dir_salida(a):
    d = pathlib.Path(a.salida) if a.salida else RAIZ / "salida" / HOY.strftime("%Y%m%d")
    d.mkdir(parents=True, exist_ok=True)
    return d


def cmd_escanear(a):
    d = dir_salida(a)
    if not a.contact:
        print("[!] Recomendado: --contact tu@correo (queda en el User-Agent para transparencia)")
    dom = pathlib.Path(a.salida_dominios)
    if not dom.exists():
        sys.exit(f"Falta {dom}. Ejecuta primero el paso 'dominios'.")
    cmd = [binario(), "-in", str(dom), "-out", str(d / "resultados.csv"), "-workers", str(a.workers),
           "-rate", str(a.rate), "-timeout", a.timeout]
    if a.contact:
        cmd += ["-contact", a.contact]
    if a.sin_http:
        cmd.append("-no-http")
    subprocess.run(cmd, check=True)
    fuente = dom.with_suffix(".fuente.json")
    if fuente.exists():
        shutil.copy(fuente, d / "fuente_dominios.json")
    shutil.copy(dom, d / "dominios_usados.txt")
    print(f"[ok] resultados en {d}")


# ----------------------------------------------------------------- 3. informe
def leer_sectores(path):
    s = []
    if path.exists():
        for r in csv.DictReader(open(path, encoding="utf-8")):
            s.append((r["dominio"].strip().lower(), r["sector"].strip()))
    return s


def sector_de(host, sectores):
    h = host.split(":")[0]
    for d, sec in sectores:
        if h == d or h.endswith("." + d):
            return sec
    return None


def stats(rows):
    c = collections.Counter(r["categoria"] for r in rows)
    return {"n": len(rows), "pq": c["PQ"], "cl": c["CLASICO"], "t12": c["TLS12_SOLO"] + c["TLS_LEGADO"],
            "err": c["ERROR_RED"] + c["ERROR_TLS"], "clas": sum(c[k] for k in CLASIF)}


def barra(s):
    n = s["n"] or 1
    seg = [("PQ", s["pq"], "#0B7D4F"), ("CLÁSICO", s["cl"], "#B5530F"),
           ("≤TLS1.2", s["t12"], "#0B2545"), ("SIN CLASIFICAR", s["err"], "#9AA5B1")]
    out = '<div class="bar">'
    for nom, v, col in seg:
        if v:
            w = 100 * v / n
            txt = f"{v}" if w > 6 else ""
            out += f'<div style="width:{w:.2f}%;background:{col}" title="{nom}: {v}">{txt}</div>'
    return out + "</div>"


def tabla(cab, filas, clase=""):
    h = f'<table class="{clase}"><thead><tr>' + "".join(f"<th>{html.escape(c)}</th>" for c in cab) + "</tr></thead><tbody>"
    for f in filas:
        h += "<tr>" + "".join(f"<td>{html.escape(str(x))}</td>" for x in f) + "</tr>"
    return h + "</tbody></table>"


def cmd_informe(a):
    d = dir_salida(a)
    rows = list(csv.DictReader(open(d / "resultados.csv", encoding="utf-8")))
    if not rows:
        sys.exit("resultados.csv vacío")
    meta = json.load(open(d / "resultados.meta.json")) if (d / "resultados.meta.json").exists() else {}
    fuente = json.load(open(d / "fuente_dominios.json")) if (d / "fuente_dominios.json").exists() else {}
    sectores = leer_sectores(RAIZ / "datos" / "sectores.csv")
    pais = a.pais_suffix

    es_cl = [r for r in rows if r["host"].split(":")[0].endswith("." + pais)]
    no_cl = [r for r in rows if r not in es_cl]
    cortes = [("Top completo", rows), (f"Solo .{pais}", es_cl), (f"Resto (no .{pais})", no_cl)]
    S = stats(rows)

    # CDN
    clasif = [r for r in rows if r["categoria"] in CLASIF]
    con = [r for r in clasif if r["cdn"]]
    sin = [r for r in clasif if not r["cdn"]]
    prov = collections.defaultdict(list)
    for r in con:
        prov[r["cdn"]].append(r)
    filas_cdn = [(k, len(v), sum(x["categoria"] == "PQ" for x in v), pct(sum(x["categoria"] == "PQ" for x in v), len(v)))
                 for k, v in sorted(prov.items(), key=lambda kv: -len(kv[1]))]

    # certificados
    fam = collections.Counter()
    for r in clasif:
        fam[r["cert_clave"] or "n/d"] += 1
    filas_cert = [(k, v, pct(v, len(clasif))) for k, v in fam.most_common()]
    n_rsa = sum(v for k, v in fam.items() if k.startswith("RSA"))

    # cadena de certificados (v1.1+; CSV antiguos no traen las columnas)
    con_raiz = [r for r in clasif if r.get("raiz_clave")]
    raiz_k = collections.Counter(r["raiz_clave"] for r in con_raiz)
    int_k = collections.Counter()
    for r in clasif:
        for k in (r.get("cadena_claves") or "").split("|"):
            if k:
                int_k[k.replace("(autofirmado)", "")] += 1
    n_raiz_p256 = raiz_k.get("ECDSA-P-256", 0)
    filas_raiz = [(k, v, pct(v, len(con_raiz))) for k, v in raiz_k.most_common()]
    filas_int = [(k, v) for k, v in int_k.most_common()]

    # sectores
    por_sec = collections.defaultdict(list)
    for r in rows:
        sec = sector_de(r["host"], sectores)
        if sec:
            por_sec[sec].append(r)
    filas_sec = []
    for sec, v in sorted(por_sec.items(), key=lambda kv: -len(kv[1])):
        s = stats(v)
        filas_sec.append((sec, s["n"], s["pq"], pct(s["pq"], s["clas"]), s["cl"] + s["t12"], s["err"]))

    # redirecciones a otro dominio
    redir = []
    for r in rows:
        u = r["redirige_a"]
        if u.startswith("http"):
            h = normalizar_host(u)
            base = r["host"].split(":")[0].replace("www.", "", 1)
            if base not in h:
                redir.append((r["host"], h))

    no_pq = [r for r in rows if r["categoria"] != "PQ"]
    orden = {"CLASICO": 0, "TLS12_SOLO": 1, "TLS_LEGADO": 2, "ERROR_TLS": 3, "ERROR_RED": 4}
    no_pq.sort(key=lambda r: (orden.get(r["categoria"], 9), r["host"]))
    filas_nopq = [(r["host"], r["categoria"], r["cdn"] or "-", r["cert_clave"] or "-",
                   (r["error"] or r["pq_error_tipo"])[:50]) for r in no_pq[:400]]

    fecha_escaneo = (meta.get("inicio_utc") or "")[:10] or HOY.isoformat()
    desc_fuente = fuente.get("tipo", "lista de dominios")
    if fuente.get("yyyymm"):
        desc_fuente += f" · mes CrUX {fuente['yyyymm']} · bucket rank ≤ {fuente.get('top')}"

    # ----- resumen (texto listo para copiar)
    res = f"""# Resultados: TLS post-cuántico (X25519MLKEM768) · {a.pais_nombre}

Fuente de dominios: {desc_fuente}. Escaneo: {fecha_escaneo}. Escáner: {meta.get('scanner', 'pqscan')}.

- Dominios escaneados: **{S['n']}**
- Aceptan X25519MLKEM768 (PQ): **{S['pq']}** ({pct(S['pq'], S['n'])} del total; {pct(S['pq'], S['clas'])} de los {S['clas']} clasificables)
- Solo intercambio clásico en TLS 1.3: **{S['cl']}**
- Solo TLS 1.2 o inferior (no pueden usar PQ): **{S['t12']}**
- Sin clasificar (DNS, timeout, sin TLS, bloqueo): **{S['err']}**

Con CDN detectado: {pct(sum(r['categoria']=='PQ' for r in con), len(con))} PQ ({len(con)} sitios) · sin CDN detectado: {pct(sum(r['categoria']=='PQ' for r in sin), len(sin))} PQ ({len(sin)} sitios).

Aclaraciones: mide soporte del intercambio de claves híbrido en TLS 1.3, no la preferencia del servidor ni firmas/certificados post-cuánticos
(los {len(clasif)} certificados observados son clásicos: RSA {pct(n_rsa, len(clasif))}). La detección de CDN es heurística (cabeceras + CNAME).
"""
    (d / "resumen.md").write_text(res, encoding="utf-8")
    json.dump({"fecha": fecha_escaneo, "total": S, "cortes": {n: stats(v) for n, v in cortes},
               "cdn": {"con": len(con), "sin": len(sin)}}, open(d / "resumen.json", "w"), indent=2, ensure_ascii=False)

    css = """
:root{--navy:#0B2545;--ok:#0B7D4F;--teal:#0A6E78;--warn:#B5530F;--bg:#F7F9FB;--line:#C9D3DD}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--navy);font:16px/1.5 ui-monospace,Consolas,Menlo,monospace}
main{max-width:1100px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:28px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 10px;color:var(--teal)}
h2::before{content:"// ";color:var(--warn)}.sub{color:#456}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:20px 0}
.card{background:#fff;border:2px solid var(--navy);padding:12px 14px}.card b{display:block;font-size:30px}
.card.ok{border-color:var(--ok)}.card.ok b{color:var(--ok)}.card.warn{border-color:var(--warn)}.card.warn b{color:var(--warn)}
.bar{display:flex;height:30px;border:2px solid var(--navy);background:#fff;margin:6px 0 2px}
.bar div{color:#fff;font-weight:700;text-align:center;line-height:26px;overflow:hidden}
.leg span{display:inline-block;margin-right:16px}.leg i{display:inline-block;width:12px;height:12px;margin-right:4px;border:1px solid var(--navy)}
table{border-collapse:collapse;width:100%;background:#fff;font-size:14px;margin:8px 0}
th,td{border:1px solid var(--line);padding:5px 8px;text-align:left}th{background:#E8EEF4}
.note{border-left:4px solid var(--warn);background:#fff;padding:10px 14px;margin:12px 0}
.corte{margin:14px 0}.corte b{display:inline-block;min-width:170px}
"""
    leg = ('<div class="leg"><span><i style="background:#0B7D4F"></i>PQ</span><span><i style="background:#B5530F"></i>Clásico TLS1.3</span>'
           '<span><i style="background:#0B2545"></i>≤TLS1.2</span><span><i style="background:#9AA5B1"></i>Sin clasificar</span></div>')
    H = f"""<!doctype html><html lang="es"><meta charset="utf-8"><title>PQ TLS · {html.escape(a.pais_nombre)}</title>
<style>{css}</style><main>
<h1>&gt; PQ-SCAN // {html.escape(a.pais_nombre)}</h1>
<div class="sub">STATUS: completado · escaneo {fecha_escaneo} · {html.escape(desc_fuente)}</div>
<div class="cards">
<div class="card"><span>DOMINIOS</span><b>{S['n']}</b></div>
<div class="card ok"><span>PQ (X25519MLKEM768)</span><b>{S['pq']}</b>{pct(S['pq'], S['n'])} del total · {pct(S['pq'], S['clas'])} de clasificables</div>
<div class="card warn"><span>SOLO CLÁSICO TLS1.3</span><b>{S['cl']}</b>{pct(S['cl'], S['n'])}</div>
<div class="card"><span>≤ TLS 1.2</span><b>{S['t12']}</b>{pct(S['t12'], S['n'])}</div>
<div class="card"><span>SIN CLASIFICAR</span><b>{S['err']}</b>{pct(S['err'], S['n'])}</div></div>
<h2>RESULTADO POR CORTE</h2>{leg}"""
    for nom, v in cortes:
        s = stats(v)
        H += f'<div class="corte"><b>{html.escape(nom)} (n={s["n"]})</b> PQ {pct(s["pq"], s["n"])} del total · {pct(s["pq"], s["clas"])} de clasificables{barra(s)}</div>'
    H += "<h2>EFECTO CDN</h2>"
    H += tabla(["Grupo", "Sitios clasificables", "PQ", "% PQ"],
               [("Con CDN detectado", len(con), sum(r["categoria"] == "PQ" for r in con), pct(sum(r["categoria"] == "PQ" for r in con), len(con))),
                ("Sin CDN detectado", len(sin), sum(r["categoria"] == "PQ" for r in sin), pct(sum(r["categoria"] == "PQ" for r in sin), len(sin)))])
    H += tabla(["Proveedor", "Sitios", "PQ", "% PQ"], filas_cdn)
    H += '<div class="note">Si un sitio está detrás de un CDN, el PQ lo ofrece el borde del proveedor aunque el servidor de origen no lo soporte. Detección heurística (cabeceras HTTP y CNAME).</div>'
    H += "<h2>CERTIFICADOS (clave pública del sitio)</h2>" + tabla(["Clave", "Sitios", "%"], filas_cert)
    H += f'<div class="note">RSA = {pct(n_rsa, len(clasif))} de los sitios clasificables. Este estudio mide el <b>intercambio de claves</b>; los certificados y firmas siguen siendo clásicos (RSA/ECDSA/Ed25519) y no se evalúan como post-cuánticos.</div>'
    if con_raiz:
        H += "<h2>CADENA DE CERTIFICADOS (CA)</h2>"
        H += tabla(["Clave de la raíz de la cadena", "Sitios", f"% (de {len(con_raiz)} con cadena verificada)"], filas_raiz)
        H += tabla(["Clave de intermedios enviados", "Apariciones"], filas_int)
        H += f'<div class="note">Raíz = última de la cadena verificada con el almacén de confianza del sistema donde corre el escáner (puede diferir del de Chrome); se informa solo cuando la verificación fue exitosa ({pct(len(con_raiz), len(clasif))} de los clasificables). Raíces ECDSA P-256: {pct(n_raiz_p256, len(con_raiz))}. Un mismo sitio puede encadenar por varias rutas.</div>'
    if filas_sec:
        H += "<h2>POR SECTOR</h2>" + tabla(["Sector", "Sitios", "PQ", "% PQ (clasif.)", "No PQ", "Sin clasif."], filas_sec)
        H += '<div class="note">Solo incluye dominios presentes en datos/sectores.csv (lista semilla, ampliable).</div>'
    if redir:
        H += f"<h2>REDIRIGEN A OTRO DOMINIO ({len(redir)})</h2>" + tabla(["Host", "Redirige a"], redir[:100])
    H += f"<h2>SITIOS SIN PQ ({len(no_pq)}; se muestran {len(filas_nopq)})</h2>"
    H += tabla(["Host", "Categoría", "CDN", "Clave cert.", "Detalle"], filas_nopq)
    H += f"""<h2>METODOLOGÍA Y LÍMITES</h2><div class="note">
Sonda 1: TLS 1.3 ofreciendo solo X25519MLKEM768 (si completa → PQ). Sonda 2: solo X25519 (→ CLÁSICO). Sonda 3: TLS 1.0–1.2.
Mide <b>soporte</b>, no preferencia del servidor. “Sin clasificar” = DNS, timeout, rechazo, sin TLS o bloqueo desde el punto de escaneo.
Escaneado desde una sola ubicación; algunos sitios responden distinto según geografía. Escáner: {html.escape(str(meta.get('scanner','pqscan')))} · {html.escape(str(meta.get('go','')))}.
</div></main></html>"""
    (d / "informe.html").write_text(H, encoding="utf-8")
    print(res)
    print(f"[ok] informe: {d / 'informe.html'}")


# ----------------------------------------------------------------- CLI
def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def comunes(sp):
        sp.add_argument("--salida", help="carpeta de salida (por defecto salida/AAAAMMDD)")
        sp.add_argument("--salida-dominios", default=str(RAIZ / "datos" / "dominios.txt"))

    d = sub.add_parser("dominios", help="obtener y limpiar la lista de dominios")
    comunes(d)
    d.add_argument("--pais", default="cl")
    d.add_argument("--top", type=int, default=1000, help="bucket de rank CrUX: 1000, 10000...")
    d.add_argument("--yyyymm", help="mes CrUX, ej. 202610 (por defecto el último publicado)")
    d.add_argument("--proyecto", help="proyecto de Google Cloud para 'bq'")
    d.add_argument("--origenes-csv", help="CSV exportado a mano de BigQuery (columnas origin,rank)")
    d.add_argument("--lista", help="lista propia de dominios (uno por línea) en vez de CrUX")
    d.add_argument("--imprimir-sql", action="store_true")
    d.add_argument("--mantener-www", action="store_true", help="no colapsar www.x con x")

    e = sub.add_parser("escanear", help="ejecutar el escáner TLS")
    comunes(e)
    e.add_argument("--contact", help="correo o URL de contacto (User-Agent)")
    e.add_argument("--workers", type=int, default=20)
    e.add_argument("--rate", type=float, default=10, help="hosts nuevos por segundo")
    e.add_argument("--timeout", default="10s")
    e.add_argument("--sin-http", action="store_true")

    i = sub.add_parser("informe", help="generar informe HTML + resumen")
    comunes(i)
    i.add_argument("--pais-suffix", default="cl", help="TLD para el corte 'solo país'")
    i.add_argument("--pais-nombre", default="Chile")

    t = sub.add_parser("todo", help="dominios + escanear + informe")
    comunes(t)
    for sp_args in (d, e, i):  # reutiliza opciones
        for act in sp_args._actions:
            if act.dest in ("help", "salida", "salida_dominios"):
                continue
            if not any(x.dest == act.dest for x in t._actions):
                t._add_action(act)
    a = p.parse_args()
    if a.cmd == "dominios":
        cmd_dominios(a)
    elif a.cmd == "escanear":
        cmd_escanear(a)
    elif a.cmd == "informe":
        cmd_informe(a)
    else:
        cmd_dominios(a); cmd_escanear(a); cmd_informe(a)


if __name__ == "__main__":
    main()
