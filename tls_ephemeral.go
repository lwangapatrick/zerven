package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const localRootCAMaxLifetime = 825 * 24 * time.Hour

var errUnsafeCAKeyPermissions = errors.New("unsafe local CA private key permissions")

// EphemeralCertInfo summarizes the development certificate served by `-https`.
// When `~/.zerven` (or `$ZERVEN_CA_DIR`) is writable, the leaf cert is minted
// purely in RAM at boot and signed by the machine's local Root CA (`zerven trust`);
// inside read-only `FROM scratch` containers it falls back seamlessly to a RAM-only CA.
type EphemeralCertInfo struct {
	FingerprintSHA256 string
	CACertPath        string
	CAPersisted       bool
	DNSNames          []string
	IPAddresses       []net.IP
	LANIPs            []string
}

type localCA struct {
	Cert       *x509.Certificate
	Key        *ecdsa.PrivateKey
	CertPEM    []byte
	CertPath   string
	KeyPath    string
	Persisted  bool
	CommonName string
}

func resolveCADir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("ZERVEN_CA_DIR")); custom != "" {
		return custom, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", errors.New("cannot resolve user home directory for local CA")
	}
	return filepath.Join(home, ".zerven"), nil
}

func localCACommonName() string {
	uname := "dev"
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.Username) != "" {
		uname = strings.TrimSpace(u.Username)
	}
	host := "localhost"
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		host = strings.TrimSpace(h)
	}
	return fmt.Sprintf("zerven Local Development CA (%s@%s)", uname, host)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}

func generateRootCAInMemory() (*localCA, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA ECDSA P-256 key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, fmt.Errorf("generate CA serial: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&caKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal CA public key: %w", err)
	}
	pubHash := sha256.Sum256(pubDER)
	cn := localCACommonName()
	now := time.Now().UTC()

	caTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"zerven local dev CA"},
			CommonName:   cn,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(localRootCAMaxLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          pubHash[:20],
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create Root CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("parse Root CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return &localCA{
		Cert:       caCert,
		Key:        caKey,
		CertPEM:    certPEM,
		CommonName: cn,
	}, nil
}

func loadCAFromDisk(certPath, keyPath string) (*localCA, error) {
	keyInfo, err := os.Lstat(keyPath)
	if err != nil {
		return nil, err
	}
	if !keyInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", errUnsafeCAKeyPermissions, keyPath)
	}
	if runtime.GOOS != "windows" && keyInfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %q has mode %04o (must not be group- or world-readable; fix with 'chmod 0600 %s')",
			errUnsafeCAKeyPermissions, keyPath, keyInfo.Mode().Perm(), keyPath)
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, errors.New("invalid CA certificate PEM")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	if !caCert.IsCA || time.Now().UTC().After(caCert.NotAfter.Add(-24*time.Hour)) {
		return nil, errors.New("CA certificate expired or not a CA")
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("invalid CA private key PEM")
	}
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	return &localCA{
		Cert:       caCert,
		Key:        caKey,
		CertPEM:    certPEM,
		CertPath:   certPath,
		KeyPath:    keyPath,
		Persisted:  true,
		CommonName: caCert.Subject.CommonName,
	}, nil
}

// loadOrCreateLocalCA loads `~/.zerven/ca-cert.pem` + `ca-key.pem` if present,
// creates them (`0700` dir, `0600` private key) when writable, or falls back to
// a 100% in-memory CA when `requirePersist` is false (e.g. read-only containers).
func loadOrCreateLocalCA(requirePersist bool) (*localCA, error) {
	dir, dirErr := resolveCADir()
	if dirErr == nil {
		certPath := filepath.Join(dir, "ca-cert.pem")
		keyPath := filepath.Join(dir, "ca-key.pem")
		existing, loadErr := loadCAFromDisk(certPath, keyPath)
		if loadErr == nil {
			return existing, nil
		}
		if errors.Is(loadErr, errUnsafeCAKeyPermissions) {
			return nil, loadErr
		}

		ca, genErr := generateRootCAInMemory()
		if genErr != nil {
			return nil, genErr
		}
		if mkErr := os.MkdirAll(dir, 0o700); mkErr == nil {
			keyDER, mErr := x509.MarshalECPrivateKey(ca.Key)
			if mErr == nil {
				keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
				if writeErr := writePrivateFile(keyPath, keyPEM, 0o600); writeErr == nil {
					if certErr := writePrivateFile(certPath, ca.CertPEM, 0o644); certErr == nil {
						ca.CertPath = certPath
						ca.KeyPath = keyPath
						ca.Persisted = true
						return ca, nil
					}
					_ = os.Remove(keyPath)
				}
			}
		}
		if !requirePersist {
			return ca, nil
		}
	}

	if requirePersist {
		return nil, fmt.Errorf("unable to persist local Root CA under ~/.zerven (check HOME or ZERVEN_CA_DIR permissions)")
	}
	return generateRootCAInMemory()
}

func writePrivateFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	return cErr
}

func isValidSANHostname(h string) bool {
	if h == "" || len(h) > 253 || net.ParseIP(h) != nil {
		return false
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.HasPrefix(h, "-") || strings.HasSuffix(h, "-") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func detectLocalIPs() (allIPs []net.IP, lanIPv4s []string) {
	seen := make(map[string]bool)
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		key := ip.String()
		if seen[key] {
			return
		}
		seen[key] = true
		allIPs = append(allIPs, ip)
		if v4 := ip.To4(); v4 != nil && !v4.IsLoopback() {
			lanIPv4s = append(lanIPv4s, v4.String())
		}
	}

	addIP(net.ParseIP("127.0.0.1"))
	addIP(net.ParseIP("::1"))

	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return allIPs, lanIPv4s
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
			continue
		}
		addIP(ipNet.IP)
	}
	return allIPs, lanIPv4s
}

// GenerateEphemeralTLSConfig mints a fresh 30-day in-memory ECDSA P-256 leaf
// certificate covering `localhost`, `*.localhost`, `127.0.0.1`, `::1`, the valid
// machine hostname, and active LAN IPs, signed by the machine's local Root CA.
func GenerateEphemeralTLSConfig() (*tls.Config, EphemeralCertInfo, error) {
	ca, err := loadOrCreateLocalCA(false)
	if err != nil {
		return nil, EphemeralCertInfo{}, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, EphemeralCertInfo{}, fmt.Errorf("generate leaf ECDSA P-256 key: %w", err)
	}
	serialNumber, err := randomSerial()
	if err != nil {
		return nil, EphemeralCertInfo{}, fmt.Errorf("generate leaf certificate serial: %w", err)
	}

	dnsNames := []string{"localhost", "*.localhost"}
	if host, hostErr := os.Hostname(); hostErr == nil {
		host = strings.TrimSpace(host)
		if !strings.EqualFold(host, "localhost") && isValidSANHostname(host) {
			dnsNames = append(dnsNames, host)
		}
	}
	ips, lanIPs := detectLocalIPs()

	now := time.Now().UTC()
	leafTmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"zerven local dev"},
			CommonName:   "localhost",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca.Cert, &leafKey.PublicKey, ca.Key)
	if err != nil {
		return nil, EphemeralCertInfo{}, fmt.Errorf("sign leaf X.509 certificate: %w", err)
	}

	sum := sha256.Sum256(leafDER)
	var fpParts [16]string
	for i := 0; i < 16; i++ {
		fpParts[i] = fmt.Sprintf("%02X", sum[i])
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, ca.Cert.Raw},
		PrivateKey:  leafKey,
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}

	info := EphemeralCertInfo{
		FingerprintSHA256: strings.Join(fpParts[:], ":"),
		CACertPath:        ca.CertPath,
		CAPersisted:       ca.Persisted,
		DNSNames:          dnsNames,
		IPAddresses:       ips,
		LANIPs:            lanIPs,
	}
	return tlsCfg, info, nil
}
