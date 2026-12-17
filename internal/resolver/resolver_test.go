package resolver

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func startFakeUDPServer(t *testing.T, handler func(qname string, qtype uint16) (rcode int, cnames []string, ips []net.IP)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			req := buf[:n]
			id := binary.BigEndian.Uint16(req[0:2])
			qname, nextOff, err := readDNSName(req, 12)
			if err != nil || nextOff+4 > len(req) {
				continue
			}
			qtype := binary.BigEndian.Uint16(req[nextOff : nextOff+2])
			rcode, cnames, ips := handler(strings.ToLower(qname), qtype)
			resp := buildFakeDNSResp(id, req[12:nextOff+4], rcode, cnames, ips)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func buildFakeDNSResp(id uint16, question []byte, rcode int, cnames []string, ips []net.IP) []byte {
	var buf bytes.Buffer
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], id)
	flags := uint16(0x8180) | uint16(rcode&0x0F)
	binary.BigEndian.PutUint16(header[2:4], flags)
	binary.BigEndian.PutUint16(header[4:6], 1)
	anCount := len(cnames) + len(ips)
	binary.BigEndian.PutUint16(header[6:8], uint16(anCount))
	buf.Write(header)
	buf.Write(question)

	for _, cn := range cnames {
		buf.Write([]byte{0xC0, 0x0C}) // pointer to qname
		var rdata bytes.Buffer
		for _, lbl := range strings.Split(strings.TrimSuffix(cn, "."), ".") {
			rdata.WriteByte(byte(len(lbl)))
			rdata.WriteString(lbl)
		}
		rdata.WriteByte(0)
		rr := make([]byte, 10)
		binary.BigEndian.PutUint16(rr[0:2], TypeCNAME)
		binary.BigEndian.PutUint16(rr[2:4], 1)
		binary.BigEndian.PutUint32(rr[4:8], 60)
		binary.BigEndian.PutUint16(rr[8:10], uint16(rdata.Len()))
		buf.Write(rr)
		buf.Write(rdata.Bytes())
	}

	for _, ip := range ips {
		buf.Write([]byte{0xC0, 0x0C})
		rr := make([]byte, 10)
		if v4 := ip.To4(); v4 != nil {
			binary.BigEndian.PutUint16(rr[0:2], TypeA)
			binary.BigEndian.PutUint16(rr[2:4], 1)
			binary.BigEndian.PutUint32(rr[4:8], 60)
			binary.BigEndian.PutUint16(rr[8:10], 4)
			buf.Write(rr)
			buf.Write(v4)
		} else {
			binary.BigEndian.PutUint16(rr[0:2], TypeAAAA)
			binary.BigEndian.PutUint16(rr[2:4], 1)
			binary.BigEndian.PutUint32(rr[4:8], 60)
			binary.BigEndian.PutUint16(rr[8:10], 16)
			buf.Write(rr)
			buf.Write(ip.To16())
		}
	}
	return buf.Bytes()
}

func TestResolverSSRFAndFakeIPFiltering(t *testing.T) {
	addr := startFakeUDPServer(t, func(qname string, qtype uint16) (int, []string, []net.IP) {
		switch qname {
		case "public.example.com":
			return RcodeNoError, nil, []net.IP{net.ParseIP("93.184.216.34")}
		case "fakeip.example.com":
			return RcodeNoError, nil, []net.IP{net.ParseIP("198.18.0.42")}
		case "private.example.com":
			return RcodeNoError, nil, []net.IP{net.ParseIP("192.168.1.1")}
		case "loopback.example.com":
			return RcodeNoError, nil, []net.IP{net.ParseIP("127.0.0.1")}
		case "cname-ssrf.example.com":
			return RcodeNoError, []string{"router.local"}, []net.IP{net.ParseIP("93.184.216.34")}
		case "missing.example.com":
			return RcodeNXDomain, nil, nil
		default:
			return RcodeServFail, nil, nil
		}
	})

	r, err := New("udp", addr, "", "198.18.0.0/15", time.Second)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	resOK := r.Resolve(ctx, "public.example.com", true, false)
	if resOK.Status != StatusOK || len(resOK.IPs) != 1 || resOK.IPs[0].String() != "93.184.216.34" {
		t.Fatalf("expected OK public IP, got %+v", resOK)
	}

	for _, blocked := range []string{"fakeip.example.com", "private.example.com", "loopback.example.com", "cname-ssrf.example.com"} {
		res := r.Resolve(ctx, blocked, true, false)
		if res.Status != StatusSSRFBlocked {
			t.Fatalf("expected SSRF_BLOCKED for %s, got %+v", blocked, res)
		}
	}

	resNX := r.Resolve(ctx, "missing.example.com", true, false)
	if resNX.Status != StatusNXDomain {
		t.Fatalf("expected NXDOMAIN, got %+v", resNX)
	}
}
