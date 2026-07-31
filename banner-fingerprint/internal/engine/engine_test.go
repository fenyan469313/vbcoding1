package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/banner-fingerprint/pkg/models"
)

// loadTestEngine loads the engine from the rules/rules.yaml file.
func loadTestEngine(t *testing.T) *Engine {
	t.Helper()

	// Find the project root (go up from internal/engine to the root)
	_, thisFile, _, _ := runtime.Caller(0)
	engineDir := filepath.Dir(thisFile)
	projectRoot := filepath.Join(engineDir, "..", "..")
	rulesPath := filepath.Join(projectRoot, "rules", "rules.yaml")

	f, err := os.Open(rulesPath)
	if err != nil {
		t.Fatalf("failed to open rules file %s: %v", rulesPath, err)
	}
	defer f.Close()

	engine, err := New(f)
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	return engine
}

// assertResult checks the key fields of a FingerprintResult.
func assertResult(t *testing.T, result models.FingerprintResult, protocol, product, version, osHint string, minConfidence float64) {
	t.Helper()
	if result.Protocol != protocol {
		t.Errorf("Protocol: expected %q, got %q", protocol, result.Protocol)
	}
	if result.Product != product {
		t.Errorf("Product: expected %q, got %q", product, result.Product)
	}
	if version != "" && result.Version != version {
		t.Errorf("Version: expected %q, got %q", version, result.Version)
	}
	if osHint != "" && result.OSHint != osHint {
		t.Errorf("OSHint: expected %q, got %q", osHint, result.OSHint)
	}
	if result.Confidence < minConfidence {
		t.Errorf("Confidence: expected >= %.4f, got %.4f", minConfidence, result.Confidence)
	}
}

func TestSSHOpenSSH_Ubuntu(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "192.168.1.1",
		Port:   22,
		Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4",
	})

	assertResult(t, result, "SSH", "OpenSSH", "8.9p1", "Ubuntu", 0.8)
}

func TestSSHOpenSSH_Debian(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "192.168.1.2",
		Port:   22,
		Banner: "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7",
	})

	assertResult(t, result, "SSH", "OpenSSH", "7.4p1", "Debian", 0.8)
}

func TestSSHOldProtocol(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.1",
		Port:   22,
		Banner: "SSH-1.99-OpenSSH_3.6.1p2",
	})

	assertResult(t, result, "SSH", "OpenSSH", "3.6.1p2", "", 0.8)
}

func TestHTTPNginx(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.10",
		Port:   80,
		Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html",
	})

	assertResult(t, result, "HTTP", "nginx", "1.18.0", "", 0.8)
}

func TestHTTPNginx_Ubuntu(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.11",
		Port:   80,
		Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.14.0 (Ubuntu)\r\n",
	})

	assertResult(t, result, "HTTP", "nginx", "1.14.0", "Ubuntu", 0.8)
}

func TestHTTPApache(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.20",
		Port:   80,
		Banner: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\n",
	})

	assertResult(t, result, "HTTP", "Apache", "2.4.41", "Ubuntu", 0.8)
}

func TestHTTPJetty(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.30",
		Port:   8080,
		Banner: "HTTP/1.1 200 OK\r\nServer: Jetty/9.4.44.v20210927\r\n",
	})

	assertResult(t, result, "HTTP", "Jetty", "9.4.44.v20210927", "", 0.8)
}

func TestHTTPIIS(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.40",
		Port:   80,
		Banner: "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n",
	})

	assertResult(t, result, "HTTP", "Microsoft-IIS", "10.0", "", 0.8)
}

func TestMySQL8Binary(t *testing.T) {
	engine := loadTestEngine(t)

	// Simulated MySQL 8.0 handshake packet
	banner := string([]byte{
		0x4a, 0x00, 0x00, 0x00, 0x0a, 0x38, 0x2e, 0x30,
		0x2e, 0x33, 0x32, 0x00,
	}) // J\x00\x00\x00\n8.0.32\x00

	// Append random binary data to make it a realistic handshake
	moreData := make([]byte, 60)
	for i := range moreData {
		moreData[i] = byte(i)
	}
	banner += string(moreData)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.50",
		Port:   3306,
		Banner: banner,
	})

	if result.Protocol != "MySQL" {
		t.Errorf("expected MySQL, got %q (version=%q)", result.Protocol, result.Version)
	}
	if result.Version != "8.0.32" {
		t.Errorf("expected version 8.0.32, got %q", result.Version)
	}
	if result.Confidence <= 0 {
		t.Errorf("expected positive confidence, got %.4f", result.Confidence)
	}
}

func TestMySQL57Binary(t *testing.T) {
	engine := loadTestEngine(t)

	// Simulated MySQL 5.7 handshake packet
	banner := string([]byte{
		0x4a, 0x00, 0x00, 0x00, 0x0a, 0x35, 0x2e, 0x37,
		0x2e, 0x33, 0x30, 0x00,
	}) // J\x00\x00\x00\n5.7.30\x00

	moreData := make([]byte, 60)
	for i := range moreData {
		moreData[i] = byte(i)
	}
	banner += string(moreData)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.51",
		Port:   3306,
		Banner: banner,
	})

	if result.Protocol != "MySQL" {
		t.Errorf("expected MySQL, got %q (version=%q)", result.Protocol, result.Version)
	}
	if result.Version != "5.7.30" {
		t.Errorf("expected version 5.7.30, got %q", result.Version)
	}
	if result.Confidence <= 0 {
		t.Errorf("expected positive confidence, got %.4f", result.Confidence)
	}
}

func TestRedisERR(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.60",
		Port:   6379,
		Banner: "-ERR wrong number of arguments for 'get' command",
	})

	assertResult(t, result, "Redis", "Redis", "", "", 0.7)
}

func TestRedisPONG(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.61",
		Port:   6379,
		Banner: "+PONG",
	})

	assertResult(t, result, "Redis", "Redis", "", "", 0.7)
}

func TestRedisNOAUTH(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.62",
		Port:   6379,
		Banner: "-NOAUTH Authentication required.",
	})

	assertResult(t, result, "Redis", "Redis", "", "", 0.7)
}

func TestFTPProFTPD(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.70",
		Port:   21,
		Banner: "220 ProFTPD 1.3.5 Server (Debian)",
	})

	assertResult(t, result, "FTP", "ProFTPD", "1.3.5", "", 0.8)
}

func TestFTPvsFTPd(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.71",
		Port:   21,
		Banner: "220 (vsFTPd 3.0.3)",
	})

	assertResult(t, result, "FTP", "vsFTPd", "3.0.3", "", 0.8)
}

func TestFTPPureFTPd(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.72",
		Port:   21,
		Banner: "220 Welcome to Pure-FTPd [privsep] [TLS]",
	})

	assertResult(t, result, "FTP", "Pure-FTPd", "", "", 0.7)
}

func TestTLSClientHello(t *testing.T) {
	engine := loadTestEngine(t)

	// TLS 1.2 ClientHello
	banner := string([]byte{0x16, 0x03, 0x01})
	banner += "AAAAAAAA" // extra data

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.80",
		Port:   443,
		Banner: banner,
	})

	assertResult(t, result, "TLS", "TLS", "", "", 0.7)
}

func TestTLSClientHello_v1_3(t *testing.T) {
	engine := loadTestEngine(t)

	// TLS 1.3 ClientHello
	banner := string([]byte{0x16, 0x03, 0x03})
	banner += "BBBBBBBB"

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.81",
		Port:   8443,
		Banner: banner,
	})

	assertResult(t, result, "TLS", "TLS", "", "", 0.7)
}

func TestUnrecognizedQUIT(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.90",
		Port:   12345,
		Banner: "QUIT\r\n",
	})

	if result.Protocol != "unknown" {
		t.Errorf("expected 'unknown', got %q", result.Protocol)
	}
	if result.Confidence != 0 {
		t.Errorf("expected confidence 0, got %.4f", result.Confidence)
	}
}

func TestEmptyBanner(t *testing.T) {
	engine := loadTestEngine(t)

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.100",
		Port:   80,
		Banner: "",
	})

	if result.Protocol != "unknown" {
		t.Errorf("expected 'unknown', got %q", result.Protocol)
	}
	if result.Confidence != 0 {
		t.Errorf("expected confidence 0, got %.4f", result.Confidence)
	}
}

func TestConcurrency(t *testing.T) {
	engine := loadTestEngine(t)

	var wg sync.WaitGroup
	numGoroutines := 50
	scansPerGoroutine := 20

	errCh := make(chan string, numGoroutines*scansPerGoroutine)

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < scansPerGoroutine; j++ {
				scan := models.ScanRequest{
					IP:     fmt.Sprintf("10.%d.%d.%d", id, j, id%256),
					Port:   22,
					Banner: fmt.Sprintf("SSH-2.0-OpenSSH_8.%d", j%10),
				}
				result := engine.Identify(scan)
				if result.Protocol != "SSH" {
					errCh <- fmt.Sprintf("goroutine %d: expected SSH, got %s", id, result.Protocol)
				}
			}
		}(i)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}
}

func TestRulesCount(t *testing.T) {
	engine := loadTestEngine(t)
	count := engine.RulesCount()
	if count < 10 {
		t.Errorf("expected at least 10 rules, got %d", count)
	}
}

func TestConfidenceClamp(t *testing.T) {
	engine := loadTestEngine(t)

	// Test that confidence is clamped to [0, 1]
	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.200",
		Port:   22,
		Banner: "SSH-2.0-OpenSSH_9.0",
	})

	if result.Confidence < 0 || result.Confidence > 1.0 {
		t.Errorf("confidence %.4f out of range [0, 1]", result.Confidence)
	}
}

func TestTruncateLongBanner(t *testing.T) {
	engine := loadTestEngine(t)

	// Create a banner larger than 64KB
	longBanner := make([]byte, 70000)
	for i := range longBanner {
		longBanner[i] = 'A'
	}
	// Put a valid SSH banner at the start
	copy(longBanner, []byte("SSH-2.0-OpenSSH_8.0"))

	result := engine.Identify(models.ScanRequest{
		IP:     "10.0.0.250",
		Port:   22,
		Banner: string(longBanner),
	})

	if result.Protocol != "SSH" {
		t.Errorf("expected SSH, got %q", result.Protocol)
	}
}
