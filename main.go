package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	listenAddr := flag.String("l", ":8443", "proxy listen address")
	targetAddr := flag.String("t", "", "upstream target address (host:port)")
	useTls := flag.Bool("tls", false, "use tls")
	flag.Parse()

	if *targetAddr == "" {
		log.Fatal("target is required")
	}

	var ln net.Listener
	var err error

	if *useTls {
		ln, err = tls.Listen("tcp", *listenAddr, getConf())
	} else {
		ln, err = net.Listen("tcp", *listenAddr)
	}
	if err != nil {
		log.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	log.Printf("proxy listening on %s → %s", *listenAddr, *targetAddr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Println("accept error:", err)
			continue
		}
		go handleConn(conn, *targetAddr)
	}
}

func handleConn(client net.Conn, target string) {
	defer client.Close()

	upstream, err := net.Dial("tcp", target)
	if err != nil {
		log.Println("upstream dial error:", err)
		return
	}
	defer upstream.Close()

	go io.Copy(upstream, client)
	io.Copy(client, upstream)
}

func getConf() *tls.Config {
	certFile, keyFile := certPaths()
	if _, err := os.Stat(certFile); os.IsNotExist(err) {
		log.Println("Generating new TLS certificate")
		if err := generateCert(certFile, keyFile); err != nil {
			log.Fatalf("cert generation failed: %v", err)
		}
	}

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Fatalf("failed to load cert: %v", err)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
}

func certPaths() (certFile, keyFile string) {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	dir = filepath.Join(dir, "gpx-go-simple-proxy")
	_ = os.MkdirAll(dir, 0700)

	return filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
}

func generateCert(certFile, keyFile string) error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))

	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"TLS Proxy"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return err
	}

	certOut, _ := os.Create(certFile)
	pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	certOut.Close()

	keyOut, _ := os.Create(keyFile)
	pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	keyOut.Close()

	return nil
}
