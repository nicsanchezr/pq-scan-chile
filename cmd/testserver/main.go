// testserver: servidores TLS locales para validar la clasificacion de pqscan.
//
//	9443 PQ+clasico (Go por defecto), cabeceras tipo Cloudflare, cert ECDSA
//	9444 solo X25519 (clasico), cert RSA-2048, redirige a otro dominio
//	9445 TLS 1.2 maximo
//	9446 TLS 1.0-1.1 (legado)
//	9447 TCP plano (no TLS)
//	(9448 queda cerrado a proposito)
//	9449 cadena PKI: raiz ECDSA-P-256 > intermedio ECDSA-P-384 > hoja ECDSA-P-256 (el servidor envia hoja+intermedio).
//	     Escribe testpki-root.pem; escanear con SSL_CERT_FILE=testpki-root.pem para validar raiz_cn/raiz_clave (Linux).
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

func selfSigned(key crypto.Signer) tls.Certificate {
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func mkCert(cn string, isCA bool, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, []byte) {
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
		tpl.DNSNames = []string{"localhost"}
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	signer, signKey := tpl, key
	if parent != nil {
		signer, signKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, key.Public(), signKey)
	if err != nil {
		panic(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, der
}

func serve(addr string, cfg *tls.Config, h http.Handler) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	go srv.ServeTLS(ln, "", "")
}

func main() {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecCert, rsaCert := selfSigned(ec), selfSigned(rk)

	cf := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("Cf-Ray", "test-SCL")
		fmt.Fprint(w, "ok")
	})
	redir := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://otro.example.org/", http.StatusMovedPermanently)
	})
	plain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })

	serve("127.0.0.1:9443", &tls.Config{Certificates: []tls.Certificate{ecCert}}, cf)
	serve("127.0.0.1:9444", &tls.Config{Certificates: []tls.Certificate{rsaCert},
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}, redir)
	serve("127.0.0.1:9445", &tls.Config{Certificates: []tls.Certificate{ecCert}, MaxVersion: tls.VersionTLS12}, plain)
	serve("127.0.0.1:9446", &tls.Config{Certificates: []tls.Certificate{ecCert},
		MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}, plain)

	rootK, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	intK, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	leafK, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootC, rootDER := mkCert("Test Root P256", true, rootK, nil, nil)
	intC, intDER := mkCert("Test Intermediate P384", true, intK, rootC, rootK)
	_, leafDER := mkCert("localhost", false, leafK, intC, intK)
	_ = os.WriteFile("testpki-root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0o644)
	serve("127.0.0.1:9449", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, intDER}, PrivateKey: leafK}}}, plain)

	ln, _ := net.Listen("tcp", "127.0.0.1:9447")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			c.Close()
		}
	}()
	fmt.Println("testserver listo (9443-9447, 9449)")
	select {}
}
