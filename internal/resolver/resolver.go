package resolver

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28

	RcodeNoError  = 0
	RcodeServFail = 2
	RcodeNXDomain = 3
)

type Status string

const (
	StatusOK          Status = "OK"
	StatusNXDomain    Status = "NXDOMAIN"
	StatusServFail    Status = "SERVFAIL"
	StatusTimeout     Status = "TIMEOUT"
	StatusSSRFBlocked Status = "SSRF_BLOCKED"
	StatusError       Status = "ERROR"
)

type Result struct {
	FQDN     string
	IPs      []net.IP
	CNAMEs   []string
	Status   Status
	Rcode    int
	Reason   string
	Duration time.Duration
}

// Resolver performs independent real-IP DNS resolution (DoH or UDP/TCP)
// and enforces SSRF/DNS-rebinding/Fake-IP filtering on every CNAME and IP (§5.3).
type Resolver struct {
	mode        string // "doh", "udp", "tcp"
	endpoint    string
	bootstrapIP string
	timeout     time.Duration
	fakeIPNet   *net.IPNet
	httpClient  *http.Client
}

func New(mode, endpoint, bootstrapIP, fakeIPCIDR string, timeout time.Duration) (*Resolver, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	var fakeNet *net.IPNet
	if fakeIPCIDR != "" {
		_, parsed, err := net.ParseCIDR(fakeIPCIDR)
		if err != nil {
			return nil, fmt.Errorf("invalid fake_ip_cidr: %w", err)
		}
		fakeNet = parsed
	}
	r := &Resolver{
		mode:        strings.ToLower(mode),
		endpoint:    endpoint,
		bootstrapIP: bootstrapIP,
		timeout:     timeout,
		fakeIPNet:   fakeNet,
	}
	if r.mode == "doh" {
		dialer := &net.Dialer{Timeout: timeout}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if r.bootstrapIP != "" {
					_, port, err := net.SplitHostPort(addr)
					if err == nil {
						addr = net.JoinHostPort(r.bootstrapIP, port)
					}
				}
				return dialer.DialContext(ctx, network, addr)
			},
			ForceAttemptHTTP2: true,
		}
		r.httpClient = &http.Client{Transport: tr, Timeout: timeout}
	}
	return r, nil
}

// Resolve queries real A and/or AAAA records and filters out any non-public, Fake-IP, or SSRF targets.
func (r *Resolver) Resolve(ctx context.Context, fqdn string, wantV4, wantV6 bool) Result {
	start := time.Now()
	res := Result{FQDN: fqdn, Status: StatusError}

	var qtypes []uint16
	if wantV4 {
		qtypes = append(qtypes, TypeA)
	}
	if wantV6 {
		qtypes = append(qtypes, TypeAAAA)
	}
	if len(qtypes) == 0 {
		res.Reason = "no address family enabled"
		res.Duration = time.Since(start)
		return res
	}

	var allIPs []net.IP
	var allCNAMEs []string
	var lastErr error
	sawNX := false
	sawServFail := false
	sawNoError := false

	for _, qt := range qtypes {
		wireReq, reqID, err := BuildDNSQuery(fqdn, qt)
		if err != nil {
			res.Reason = err.Error()
			res.Duration = time.Since(start)
			return res
		}
		wireResp, err := r.exchange(ctx, wireReq)
		if err != nil {
			lastErr = err
			continue
		}
		parsed, err := ParseDNSResponse(wireResp, reqID)
		if err != nil {
			lastErr = err
			continue
		}
		if parsed.Rcode == RcodeNXDomain {
			sawNX = true
			continue
		}
		if parsed.Rcode == RcodeServFail {
			sawServFail = true
			continue
		}
		if parsed.Rcode == RcodeNoError {
			sawNoError = true
		}

		// Inspect CNAME chain for local/reserved targets (SSRF/rebinding defense)
		for _, cn := range parsed.CNAMEs {
			if isBlockedCNAME(cn) {
				res.Status = StatusSSRFBlocked
				res.CNAMEs = append(allCNAMEs, cn)
				res.Reason = fmt.Sprintf("CNAME target %q points to local/reserved namespace", cn)
				res.Duration = time.Since(start)
				return res
			}
			allCNAMEs = append(allCNAMEs, cn)
		}

		// Inspect EVERY resolved IP for loopback, private, link-local, CGNAT, multicast, Fake-IP (§5.3)
		for _, ip := range parsed.IPs {
			if reason := r.checkBlockedIP(ip); reason != "" {
				res.Status = StatusSSRFBlocked
				res.Reason = fmt.Sprintf("resolved IP %s blocked (%s)", ip.String(), reason)
				res.Duration = time.Since(start)
				return res
			}
			allIPs = append(allIPs, ip)
		}
	}

	res.CNAMEs = allCNAMEs
	res.IPs = allIPs
	res.Duration = time.Since(start)

	if len(allIPs) > 0 {
		res.Status = StatusOK
		return res
	}
	if sawNX {
		res.Status = StatusNXDomain
		res.Rcode = RcodeNXDomain
		res.Reason = "NXDOMAIN"
		return res
	}
	if sawServFail {
		res.Status = StatusServFail
		res.Rcode = RcodeServFail
		res.Reason = "SERVFAIL"
		return res
	}
	if lastErr != nil {
		if errors.Is(lastErr, context.DeadlineExceeded) || isTimeoutErr(lastErr) {
			res.Status = StatusTimeout
		} else {
			res.Status = StatusError
		}
		res.Reason = lastErr.Error()
		return res
	}
	if sawNoError {
		res.Status = StatusError
		res.Reason = "NOERROR with zero A/AAAA records"
		return res
	}
	return res
}

func (r *Resolver) checkBlockedIP(ip net.IP) string {
	if ip == nil {
		return "nil ip"
	}
	if ip.IsLoopback() {
		return "loopback"
	}
	if ip.IsPrivate() {
		return "private"
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return "link-local"
	}
	if ip.IsMulticast() || ip.IsUnspecified() {
		return "multicast-or-unspecified"
	}
	if r.fakeIPNet != nil && r.fakeIPNet.Contains(ip) {
		return "fake-ip-range"
	}
	// Extra RFC reserved ranges (CGNAT 100.64.0.0/10, Benchmarking 198.18.0.0/15, TEST-NETs, 0.0.0.0/8)
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 {
			return "this-network"
		}
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return "cgnat"
		}
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return "benchmark-or-fakeip"
		}
		if (v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
			(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
			(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) {
			return "documentation-range"
		}
		if v4[0] >= 240 {
			return "reserved-class-e"
		}
	}
	return ""
}

func isBlockedCNAME(cname string) bool {
	c := strings.ToLower(strings.TrimSuffix(cname, "."))
	if c == "localhost" || !strings.Contains(c, ".") {
		return true
	}
	for _, suf := range []string{".local", ".lan", ".internal", ".home.arpa", ".invalid", ".localhost", ".arpa"} {
		if strings.HasSuffix(c, suf) {
			return true
		}
	}
	return false
}

func (r *Resolver) exchange(ctx context.Context, wireReq []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	switch r.mode {
	case "doh":
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(wireReq))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := r.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 65535))

	case "udp":
		d := net.Dialer{Timeout: r.timeout}
		conn, err := d.DialContext(ctx, "udp", r.endpoint)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		if _, err := conn.Write(wireReq); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil

	case "tcp":
		d := net.Dialer{Timeout: r.timeout}
		conn, err := d.DialContext(ctx, "tcp", r.endpoint)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		lenBuf := make([]byte, 2)
		binary.BigEndian.PutUint16(lenBuf, uint16(len(wireReq)))
		if _, err := conn.Write(append(lenBuf, wireReq...)); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return nil, err
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf))
		respBuf := make([]byte, respLen)
		if _, err := io.ReadFull(conn, respBuf); err != nil {
			return nil, err
		}
		return respBuf, nil

	default:
		return nil, fmt.Errorf("unsupported resolver mode %q", r.mode)
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// --- Minimal zero-dependency RFC 1035 DNS wire codec ---

type ParsedDNS struct {
	ID     uint16
	Rcode  int
	IPs    []net.IP
	CNAMEs []string
}

func BuildDNSQuery(fqdn string, qtype uint16) ([]byte, uint16, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idBytes[:])

	var buf bytes.Buffer
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], id)
	binary.BigEndian.PutUint16(header[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(header[4:6], 1)      // QDCOUNT=1
	buf.Write(header)

	clean := strings.TrimSuffix(fqdn, ".")
	for _, lbl := range strings.Split(clean, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, 0, fmt.Errorf("invalid DNS label %q", lbl)
		}
		buf.WriteByte(byte(len(lbl)))
		buf.WriteString(lbl)
	}
	buf.WriteByte(0)

	qTail := make([]byte, 4)
	binary.BigEndian.PutUint16(qTail[0:2], qtype)
	binary.BigEndian.PutUint16(qTail[2:4], 1) // IN
	buf.Write(qTail)

	return buf.Bytes(), id, nil
}

func ParseDNSResponse(msg []byte, expectedID uint16) (ParsedDNS, error) {
	if len(msg) < 12 {
		return ParsedDNS{}, errors.New("DNS response too short")
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	if expectedID != 0 && id != expectedID {
		return ParsedDNS{}, fmt.Errorf("DNS transaction ID mismatch: got %d want %d", id, expectedID)
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	rcode := int(flags & 0x000F)
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	offset := 12
	for i := 0; i < qdCount; i++ {
		var err error
		_, offset, err = readDNSName(msg, offset)
		if err != nil {
			return ParsedDNS{}, err
		}
		if offset+4 > len(msg) {
			return ParsedDNS{}, errors.New("truncated question section")
		}
		offset += 4
	}

	out := ParsedDNS{ID: id, Rcode: rcode}
	for i := 0; i < anCount; i++ {
		var err error
		_, offset, err = readDNSName(msg, offset)
		if err != nil {
			return ParsedDNS{}, err
		}
		if offset+10 > len(msg) {
			return ParsedDNS{}, errors.New("truncated answer header")
		}
		rtype := binary.BigEndian.Uint16(msg[offset : offset+2])
		rdLen := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
		offset += 10
		if offset+rdLen > len(msg) {
			return ParsedDNS{}, errors.New("truncated answer rdata")
		}
		rdata := msg[offset : offset+rdLen]
		switch rtype {
		case TypeA:
			if rdLen == 4 {
				ip := make(net.IP, 4)
				copy(ip, rdata)
				out.IPs = append(out.IPs, ip)
			}
		case TypeAAAA:
			if rdLen == 16 {
				ip := make(net.IP, 16)
				copy(ip, rdata)
				out.IPs = append(out.IPs, ip)
			}
		case TypeCNAME:
			cname, _, err := readDNSName(msg, offset)
			if err == nil {
				out.CNAMEs = append(out.CNAMEs, cname)
			}
		}
		offset += rdLen
	}
	return out, nil
}

func readDNSName(msg []byte, offset int) (string, int, error) {
	var labels []string
	origOffset := offset
	jumped := false
	seen := 0

	for {
		if offset >= len(msg) {
			return "", 0, errors.New("DNS name out of bounds")
		}
		seen++
		if seen > 64 {
			return "", 0, errors.New("DNS name compression loop")
		}
		length := int(msg[offset])
		if length == 0 {
			if !jumped {
				origOffset = offset + 1
			}
			break
		}
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(msg) {
				return "", 0, errors.New("truncated DNS pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			if !jumped {
				origOffset = offset + 2
				jumped = true
			}
			offset = ptr
			continue
		}
		offset++
		if offset+length > len(msg) {
			return "", 0, errors.New("truncated DNS label")
		}
		labels = append(labels, string(msg[offset:offset+length]))
		offset += length
	}
	return strings.Join(labels, "."), origOffset, nil
}
