// Package engine supervises the pinned Xray CLI. Configurations cross the
// process boundary on stdin only (never in process arguments or a temp file).
package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var ErrStartup = errors.New("Xray شروع نشد؛ کانفیگ، پورت و فایل xray.exe را بررسی کنید")

// Port returns an ephemeral loopback port. A later bind is still checked by Xray.
func Port() (uint16, error) {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port), nil
}

func address(port uint16) string { return "127.0.0.1:" + strconv.Itoa(int(port)) }

type Session struct {
	Port uint16
	Done <-chan struct{}
	stop func()
}

// Stop terminates the child and waits for it (including its logging pipe).
func (s *Session) Stop() { s.stop(); <-s.Done }

// Start waits for Xray's started message after successful inbound binding.
// Connecting to a potentially unrelated listener is not a readiness signal.
// The context bounds startup, not the lifetime of the established session.
func Start(ctx context.Context, exe string, port uint16, config []byte, log func(string)) (*Session, error) {
	cmd := exec.Command(exe, "run", "-format", "json", "-c", "stdin:")
	cmd.Dir = filepath.Dir(exe)
	// Xray otherwise merges configuration from XRAY_LOCATION_CONFDIR.
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		key = strings.ToLower(key)
		if !strings.HasPrefix(key, "xray_") && !strings.HasPrefix(key, "xray.") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	r, w := io.Pipe()
	cmd.Stdout, cmd.Stderr = w, w
	start, err := startOwned(cmd)
	if err != nil {
		_ = in.Close()
		_ = r.Close()
		_ = w.Close()
		if cmd.Process != nil {
			_ = cmd.Wait()
		}
		return nil, fmt.Errorf("%w (%v)", ErrStartup, err)
	}
	seen, done, readDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(readDone)
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.Contains(line, "[Warning] core: Xray ") && strings.HasSuffix(line, " started") {
				select {
				case <-seen:
				default:
					close(seen)
				}
			} else if msg := diagnostic(line); msg != "" {
				log(msg)
			}
		}
		// Continue to drain after any oversize line; never stall the child on logs.
		_, _ = io.Copy(io.Discard, r)
	}()
	go func() { _, _ = in.Write(config); _ = in.Close() }()
	go func() {
		_ = cmd.Wait()
		start()
		_ = w.Close()
		<-readDone
		_ = r.Close()
		close(done)
	}()
	s := &Session{port, done, start}
	select {
	case <-ctx.Done():
		s.Stop()
		return nil, fmt.Errorf("%w: %v", ErrStartup, ctx.Err())
	case <-done:
		return nil, ErrStartup
	case <-seen:
		select {
		case <-done:
			return nil, ErrStartup
		default:
			return s, nil
		}
	}
}

// Xray's diagnostics can quote an entire encryption string or a URL. Never
// forward arbitrary child text to the UI, clipboard or disk.
func diagnostic(line string) string {
	switch l := strings.ToLower(line); {
	case strings.Contains(l, "address already in use") || strings.Contains(l, "only one usage of each socket address"):
		return "Xray: پورت محلی اشغال است"
	case strings.Contains(l, "unsupported \"encryption\"") || strings.Contains(l, "ml-kem-768 handshake failed"):
		return "Xray: پارامتر رمزنگاری یا دست‌دهی ML-KEM پذیرفته نشد"
	case strings.Contains(l, "x509:") || strings.Contains(l, "certificate") && strings.Contains(l, "failed"):
		return "Xray: خطای اعتبارسنجی گواهی؛ زمان سیستم و زنجیرهٔ اعتماد را بررسی کنید"
	case strings.Contains(l, "failed to start:"):
		return "Xray: راه‌اندازی ناموفق؛ کانفیگ یا فایل‌های برنامه را بررسی کنید"
	case strings.Contains(l, "no such host"):
		return "Xray: خطای یافتن نام سرور (DNS)"
	case strings.Contains(l, "i/o timeout"):
		return "Xray: مهلت اتصال پایان یافت"
	case strings.Contains(l, "connection refused"):
		return "Xray: اتصال از مقصد رد شد"
	case strings.Contains(l, "[error]") || strings.Contains(l, "[warning]"):
		return "Xray: هشدار هسته (جزئیات حاوی دادهٔ احتمالی حساب حذف شد)"
	default:
		return ""
	}
}

// Probe verifies an HTTPS response via the local HTTP proxy. Redirects are not
// followed; the caller explicitly chooses the one destination to contact.
func Probe(ctx context.Context, port uint16, target string) (time.Duration, int, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return 0, 0, errors.New("برای آزمون یک نشانی HTTPS بدون نام کاربری یا رمز وارد کنید")
	}
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: address(port)})}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, 0, errors.New("نشانی آزمون معتبر نیست")
	}
	begin := time.Now()
	res, err := c.Do(req)
	if err != nil {
		// url.Error includes the user-entered URL; don't surface it in logs.
		detail := diagnostic(err.Error())
		if detail == "" {
			detail = "سرور، اینترنت و زمان سیستم را بررسی کنید"
		}
		return 0, 0, fmt.Errorf("آزمون HTTPS ناموفق: %s", detail)
	}
	_ = res.Body.Close()
	return time.Since(begin), res.StatusCode, nil
}
