// pqscan: mide si un host HTTPS acepta el intercambio de claves post-cuantico
// hibrido X25519MLKEM768 (TLS 1.3). Un solo binario, sin dependencias.
//
// Metodo (3 sondas independientes por host, todas handshakes TLS normales):
//  1. PQ      : TLS1.3 ofreciendo SOLO X25519MLKEM768. Si completa -> PQ.
//  2. CLASICO : TLS1.3 ofreciendo SOLO X25519.          Si completa -> CLASICO.
//  3. LEGADO  : TLS1.0-1.2.                              Si completa -> TLS12_SOLO / TLS_LEGADO.
//
// Mide SOPORTE, no preferencia del servidor (igual que el escaner de Cloudflare Radar).
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const version = "1.1.0"

type Row struct {
	Host, Meta, Category      string
	PQErrKind, PQErr          string
	TLSMax, ALPN              string
	IPs, CNAME                string
	CDN, CDNEvid, Server      string
	HTTPStatus, RedirectTo    string
	CertKey, CertSig          string
	CertIssuer, CertNotAfter  string
	CertValid, Err, ScannedAt string
	// v1.1: cadena de certificados
	ChainLen, ChainKeys      string // certs enviados por el servidor; claves de intermedios/raiz enviados
	RootCN, RootKey, RootSrc string // raiz de la cadena verificada (almacen de confianza del SO)
}

var header = []string{"host", "meta", "categoria", "pq_error_tipo", "pq_error", "tls_max", "alpn",
	"ips", "cname", "cdn", "cdn_evidencia", "server_header", "http_status", "redirige_a",
	"cert_clave", "cert_firma", "cert_emisor", "cert_vence", "cert_valido", "error", "escaneado_utc",
	"cadena_n", "cadena_claves", "raiz_cn", "raiz_clave", "raiz_fuente"}

func (r Row) record() []string {
	return []string{r.Host, r.Meta, r.Category, r.PQErrKind, r.PQErr, r.TLSMax, r.ALPN,
		r.IPs, r.CNAME, r.CDN, r.CDNEvid, r.Server, r.HTTPStatus, r.RedirectTo,
		r.CertKey, r.CertSig, r.CertIssuer, r.CertNotAfter, r.CertValid, r.Err, r.ScannedAt,
		r.ChainLen, r.ChainKeys, r.RootCN, r.RootKey, r.RootSrc}
}

// ---------- clasificacion de errores ----------

func classify(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	var ne net.Error
	switch {
	case strings.Contains(s, "no such host") || strings.Contains(s, "server misbehaving"):
		return "dns"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) || strings.Contains(s, "timeout"):
		return "timeout"
	case strings.Contains(s, "connection refused"):
		return "refused"
	case strings.Contains(s, "no route") || strings.Contains(s, "network is unreachable"):
		return "noroute"
	case strings.Contains(s, "reset"):
		return "reset"
	case strings.Contains(s, "remote error: tls") || strings.Contains(s, "alert"):
		return "alert"
	case strings.Contains(s, "does not look like a tls handshake"):
		return "no_tls"
	case strings.Contains(s, "eof"):
		return "eof"
	}
	return "otro"
}

// errores de red/transitorios: no se pueden atribuir a TLS.
func isNetKind(k string) bool {
	switch k {
	case "dns", "timeout", "refused", "noroute", "reset", "eof":
		return true
	}
	return false
}

// ---------- handshake ----------

func handshake(ctx context.Context, addr string, timeout time.Duration, cfg *tls.Config) (*tls.ConnectionState, error) {
	d := net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := c.ConnectionState()
	_ = c.Close()
	return &st, nil
}

func tlsVer(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

func baseCfg(sni string) *tls.Config {
	// InsecureSkipVerify: medimos la negociacion de claves, no la confianza del
	// certificado (un cert vencido no debe contar como "sin PQ"). La validez de la
	// cadena se evalua aparte (cert_valido).
	return &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}
}

// ---------- certificado ----------

func keyString(c *x509.Certificate) string {
	switch pk := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", pk.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + pk.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func certInfo(st *tls.ConnectionState, sni string, r *Row) {
	if st == nil || len(st.PeerCertificates) == 0 {
		return
	}
	leaf := st.PeerCertificates[0]
	r.CertKey = keyString(leaf)
	r.CertSig = leaf.SignatureAlgorithm.String()
	r.CertIssuer = leaf.Issuer.CommonName
	if r.CertIssuer == "" && len(leaf.Issuer.Organization) > 0 {
		r.CertIssuer = leaf.Issuer.Organization[0]
	}
	r.CertNotAfter = leaf.NotAfter.UTC().Format("2006-01-02")
	inter := x509.NewCertPool()
	var chainKeys []string
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
		k := keyString(c)
		if c.Subject.String() == c.Issuer.String() {
			k += "(autofirmado)"
		}
		chainKeys = append(chainKeys, k)
	}
	r.ChainLen = fmt.Sprint(len(st.PeerCertificates))
	r.ChainKeys = strings.Join(chainKeys, "|")
	opts := x509.VerifyOptions{Intermediates: inter}
	if net.ParseIP(sni) == nil {
		opts.DNSName = sni
	}
	chains, err := leaf.Verify(opts)
	if err == nil && len(chains) > 0 {
		root := chains[0][len(chains[0])-1]
		r.RootCN = root.Subject.CommonName
		if r.RootCN == "" && len(root.Subject.Organization) > 0 {
			r.RootCN = root.Subject.Organization[0]
		}
		r.RootKey = keyString(root)
		r.RootSrc = "verificada-almacen-" + runtime.GOOS
	}
	if err != nil {
		msg := err.Error()
		if len(msg) > 80 {
			msg = msg[:80]
		}
		r.CertValid = "no: " + msg
	} else {
		r.CertValid = "si"
	}
}

// ---------- CDN (heuristica: cabeceras + CNAME) ----------

func detectCDN(h http.Header, cname string) (string, string) {
	g := func(k string) string { return strings.ToLower(h.Get(k)) }
	server, via, cn := g("Server"), g("Via"), strings.ToLower(cname)
	switch {
	case h.Get("Cf-Ray") != "" || strings.Contains(server, "cloudflare"):
		return "Cloudflare", "cf-ray/server"
	case h.Get("X-Amz-Cf-Id") != "" || strings.Contains(via, "cloudfront") || strings.Contains(cn, "cloudfront.net"):
		return "CloudFront", "x-amz-cf-id/via/cname"
	case strings.Contains(server, "akamai") || h.Get("X-Akamai-Transformed") != "" || strings.Contains(cn, "akamai") ||
		strings.Contains(cn, "edgekey.net") || strings.Contains(cn, "edgesuite.net"):
		return "Akamai", "server/header/cname"
	case h.Get("X-Fastly-Request-Id") != "" || strings.Contains(cn, "fastly") ||
		(strings.HasPrefix(g("X-Served-By"), "cache-") && h.Get("X-Timer") != ""):
		return "Fastly", "header/cname"
	case h.Get("X-Azure-Ref") != "" || strings.Contains(cn, "azurefd.net") || strings.Contains(cn, "azureedge.net"):
		return "Azure", "x-azure-ref/cname"
	case strings.Contains(via, "google") || server == "gws" || server == "esf" || server == "gse" || strings.Contains(server, "google frontend") ||
		strings.Contains(cn, "googlehosted") || strings.Contains(cn, "googleusercontent"):
		return "Google", "server/via/cname"
	case h.Get("X-Iinfo") != "" || strings.Contains(g("X-Cdn"), "imperva") || strings.Contains(g("Set-Cookie"), "incap_ses"):
		return "Imperva", "x-iinfo/cookie"
	case h.Get("X-Sucuri-Id") != "" || strings.Contains(server, "sucuri"):
		return "Sucuri", "header"
	case h.Get("X-Vercel-Id") != "":
		return "Vercel", "x-vercel-id"
	case h.Get("X-Nf-Request-Id") != "":
		return "Netlify", "x-nf-request-id"
	case h.Get("X-Github-Request-Id") != "":
		return "GitHubPages", "x-github-request-id"
	}
	return "", ""
}

// ---------- escaneo de un host ----------

type cfg struct {
	port    string
	timeout time.Duration
	retries int
	ua      string
	noHTTP  bool
}

func splitHost(line, defPort string) (host, port string) {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(strings.TrimPrefix(line, "https://"), "http://")
	if i := strings.IndexAny(line, "/?#"); i >= 0 {
		line = line[:i]
	}
	if h, p, err := net.SplitHostPort(line); err == nil {
		return strings.ToLower(h), p
	}
	return strings.ToLower(strings.Trim(line, "[]")), defPort
}

func scanOnce(host, port, meta string, c cfg) Row {
	r := Row{Host: host, Meta: meta, ScannedAt: time.Now().UTC().Format(time.RFC3339)}
	if port != "443" {
		r.Host = net.JoinHostPort(host, port)
	}
	addr := net.JoinHostPort(host, port)
	sni := host
	if net.ParseIP(host) != nil {
		sni = ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), c.timeout*4)
	defer cancel()

	// DNS
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		r.Category, r.Err = "ERROR_RED", "dns: "+err.Error()
		return r
	}
	if len(ips) > 3 {
		ips = ips[:3]
	}
	r.IPs = strings.Join(ips, " ")
	if net.ParseIP(host) == nil {
		if cn, err := net.DefaultResolver.LookupCNAME(ctx, host); err == nil {
			cn = strings.TrimSuffix(strings.ToLower(cn), ".")
			if cn != host {
				r.CNAME = cn
			}
		}
	}

	var st *tls.ConnectionState

	// Sonda 1: solo PQ
	pq := baseCfg(sni)
	pq.MinVersion, pq.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	pq.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	pqSt, pqErr := handshake(ctx, addr, c.timeout, pq)
	if pqErr == nil {
		r.Category, st = "PQ", pqSt
		r.TLSMax = "TLS1.3"
	} else {
		r.PQErrKind = classify(pqErr)
		r.PQErr = trim(pqErr.Error(), 120)
		if r.PQErrKind == "refused" || r.PQErrKind == "noroute" {
			r.Category, r.Err = "ERROR_RED", r.PQErrKind
			return r
		}
		// Sonda 2: solo X25519 en TLS1.3
		cl := baseCfg(sni)
		cl.MinVersion, cl.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
		cl.CurvePreferences = []tls.CurveID{tls.X25519}
		clSt, clErr := handshake(ctx, addr, c.timeout, cl)
		if clErr == nil {
			r.Category, st = "CLASICO", clSt
			r.TLSMax = "TLS1.3"
		} else {
			// Sonda 3: TLS 1.0-1.2
			lg := baseCfg(sni)
			lg.MinVersion, lg.MaxVersion = tls.VersionTLS10, tls.VersionTLS12
			lgSt, lgErr := handshake(ctx, addr, c.timeout, lg)
			if lgErr == nil {
				st = lgSt
				r.TLSMax = tlsVer(lgSt.Version)
				if lgSt.Version == tls.VersionTLS12 {
					r.Category = "TLS12_SOLO"
				} else {
					r.Category = "TLS_LEGADO"
				}
			} else {
				k := classify(lgErr)
				r.Err = trim(k+": "+lgErr.Error(), 120)
				if isNetKind(k) && isNetKind(classify(clErr)) {
					r.Category = "ERROR_RED"
				} else {
					r.Category = "ERROR_TLS"
				}
				return r
			}
		}
	}
	r.ALPN = st.NegotiatedProtocol
	certInfo(st, sni, &r)

	if !c.noHTTP {
		httpProbe(ctx, host, port, sni, c, &r)
	}
	return r
}

func httpProbe(ctx context.Context, host, port, sni string, c cfg, r *Row) {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: c.timeout}).DialContext,
		TLSClientConfig:     &tls.Config{ServerName: sni, InsecureSkipVerify: true},
		TLSHandshakeTimeout: c.timeout,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
	}
	cli := &http.Client{Transport: tr, Timeout: c.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u := "https://" + net.JoinHostPort(host, port)
	if port == "443" {
		u = "https://" + host
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u+"/", nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", c.ua)
	resp, err := cli.Do(req)
	if err != nil {
		r.HTTPStatus = "err:" + classify(err)
		return
	}
	resp.Body.Close()
	r.HTTPStatus = fmt.Sprint(resp.StatusCode)
	r.Server = trim(resp.Header.Get("Server"), 60)
	if loc := resp.Header.Get("Location"); loc != "" {
		r.RedirectTo = trim(loc, 100)
	}
	r.CDN, r.CDNEvid = detectCDN(resp.Header, r.CNAME)
}

func trim(s string, n int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " ")
	if len(s) > n {
		return s[:n]
	}
	return s
}

func scan(host, port, meta string, c cfg) Row {
	var r Row
	for a := 0; a <= c.retries; a++ {
		r = scanOnce(host, port, meta, c)
		if r.Category != "ERROR_RED" || strings.HasPrefix(r.Err, "dns: ") && strings.Contains(r.Err, "no such host") {
			break
		}
		time.Sleep(time.Second)
	}
	return r
}

// ---------- main ----------

func main() {
	in := flag.String("in", "", "archivo con dominios (uno por linea; 2a columna opcional = meta, ej. rank). '-' = stdin")
	out := flag.String("out", "resultados.csv", "CSV de salida")
	workers := flag.Int("workers", 20, "hosts en paralelo")
	rate := flag.Float64("rate", 10, "maximo de hosts nuevos por segundo (0 = sin limite)")
	timeout := flag.Duration("timeout", 10*time.Second, "timeout por sonda")
	port := flag.String("port", "443", "puerto por defecto")
	retries := flag.Int("retries", 1, "reintentos si hay error de red")
	contact := flag.String("contact", "", "correo/URL de contacto para el User-Agent (recomendado)")
	noHTTP := flag.Bool("no-http", false, "omitir la peticion HTTP (sin deteccion de CDN por cabeceras)")
	showVer := flag.Bool("version", false, "mostrar version")
	flag.Parse()
	if *showVer {
		fmt.Println("pqscan", version, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
		return
	}
	if *in == "" {
		fmt.Fprintln(os.Stderr, "uso: pqscan -in dominios.txt -out resultados.csv [-contact tu@correo]")
		os.Exit(2)
	}

	var rd *os.File
	if *in == "-" {
		rd = os.Stdin
	} else {
		f, err := os.Open(*in)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		defer f.Close()
		rd = f
	}
	type job struct{ host, port, meta string }
	var jobs []job
	seen := map[string]bool{}
	sc := bufio.NewScanner(rd)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		meta := ""
		if i := strings.IndexAny(line, ", \t"); i >= 0 {
			meta = strings.TrimSpace(line[i+1:])
			line = line[:i]
		}
		h, p := splitHost(line, *port)
		if h == "" || seen[h+":"+p] {
			continue
		}
		seen[h+":"+p] = true
		jobs = append(jobs, job{h, p, meta})
	}

	ua := "pqscan/" + version + " (medicion academica TLS post-cuantico"
	if *contact != "" {
		ua += "; contacto: " + *contact
	}
	ua += ")"
	c := cfg{port: *port, timeout: *timeout, retries: *retries, ua: ua, noHTTP: *noHTTP}

	of, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	defer of.Close()
	w := csv.NewWriter(of)
	_ = w.Write(header)

	start := time.Now()
	ch := make(chan job)
	var wg, mu = sync.WaitGroup{}, sync.Mutex{}
	counts := map[string]int{}
	done := 0
	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				r := scan(j.host, j.port, j.meta, c)
				mu.Lock()
				_ = w.Write(r.record())
				counts[r.Category]++
				done++
				if done%25 == 0 || done == len(jobs) {
					w.Flush()
					fmt.Fprintf(os.Stderr, "\r[%d/%d] PQ=%d CLASICO=%d TLS12=%d ERR=%d   ", done, len(jobs),
						counts["PQ"], counts["CLASICO"], counts["TLS12_SOLO"]+counts["TLS_LEGADO"], counts["ERROR_RED"]+counts["ERROR_TLS"])
				}
				mu.Unlock()
			}
		}()
	}
	var tick <-chan time.Time
	if *rate > 0 {
		t := time.NewTicker(time.Duration(float64(time.Second) / *rate))
		defer t.Stop()
		tick = t.C
	}
	for _, j := range jobs {
		if tick != nil {
			<-tick
		}
		ch <- j
	}
	close(ch)
	wg.Wait()
	w.Flush()
	fmt.Fprintln(os.Stderr)

	meta := map[string]any{
		"scanner": "pqscan " + version, "go": runtime.Version(), "os_arch": runtime.GOOS + "/" + runtime.GOARCH,
		"inicio_utc": start.UTC().Format(time.RFC3339), "fin_utc": time.Now().UTC().Format(time.RFC3339),
		"hosts": len(jobs), "workers": *workers, "rate": *rate, "timeout": timeout.String(),
		"entrada": *in, "user_agent": ua, "conteo": counts,
		"cadena": "raiz = ultima de la cadena verificada con el almacen de confianza del SO donde corre el escaner (puede diferir del almacen de Chrome)",
		"metodo": "TLS1.3 solo X25519MLKEM768 -> PQ; solo X25519 -> CLASICO; TLS1.0-1.2 -> TLS12_SOLO/TLS_LEGADO",
	}
	b, _ := json.MarshalIndent(meta, "", "  ")
	_ = os.WriteFile(strings.TrimSuffix(*out, ".csv")+".meta.json", b, 0o644)
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("%-12s %d\n", k, counts[k])
	}
}
