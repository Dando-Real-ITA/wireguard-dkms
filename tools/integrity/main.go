// Full-duplex TCP echo integrity test (plan: "Final integrity test").
//
//	server: wg-integrity -server -listen 192.168.78.1:7000 [-mss 1300] [-conns 8]
//	client: wg-integrity -connect 192.168.78.1:7000 [-streams 8 -ring 1G -prefill 100M -duration 60s -chunk 1300 -mss 1300]
//
// Each stream sends AES-128-CTR keystream (key = SHA-256(seed || stream id), counter = offset/16), so any 16-byte-aligned run of
// received bytes can be traced back to its source stream and offset.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	fServer   = flag.Bool("server", false, "run the echo server")
	fListen   = flag.String("listen", ":7000", "server listen address")
	fConns    = flag.Int("conns", 0, "server: exit after this many connections finish (0 = run forever)")
	fConnect  = flag.String("connect", "", "client: server address")
	fStreams  = flag.Int("streams", 8, "client: parallel TCP connections")
	fRing     = flag.String("ring", "1G", "client: ring size per stream (K/M/G = KiB/MiB/GiB)")
	fPrefill  = flag.String("prefill", "100M", "client: data generated per stream before starting")
	fDuration = flag.Duration("duration", 60*time.Second, "client: send duration")
	fChunk    = flag.Int("chunk", 1300, "client: bytes per write() call")
	fMSS      = flag.Int("mss", 1300, "TCP_MAXSEG to request (0 = leave default)")
	fStall    = flag.Duration("stall", 10*time.Second, "fail if a stream verifies nothing for this long")
	fDrain    = flag.Duration("drain", 60*time.Second, "client: max time to drain echoes after sending stops")
	fSeed     = flag.String("seed", "", "client: hex seed (random if empty)")
	fProgress = flag.Duration("progress", 5*time.Second, "client: progress print interval (0 = off)")
	fCorrupt  = flag.Int64("corrupt", -1, "server self-check: flip the byte at this echoed offset on the first connection")
)

const genStep = 4 << 20

var zeros = make([]byte, genStep)

func parseSize(s string) uint64 {
	mult := uint64(1)
	switch {
	case strings.HasSuffix(s, "K"):
		mult = 1 << 10
	case strings.HasSuffix(s, "M"):
		mult = 1 << 20
	case strings.HasSuffix(s, "G"):
		mult = 1 << 30
	}
	v, err := strconv.ParseFloat(strings.TrimRight(s, "KMG"), 64)
	if err != nil || v <= 0 {
		fmt.Fprintf(os.Stderr, "bad size %q\n", s)
		os.Exit(2)
	}
	return uint64(v * float64(mult))
}

func setMSS(c syscall.RawConn) {
	if *fMSS <= 0 {
		return
	}
	c.Control(func(fd uintptr) {
		if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, *fMSS); err != nil {
			fmt.Fprintf(os.Stderr, "TCP_MAXSEG %d: %v\n", *fMSS, err)
		}
	})
}

func getMSS(conn *net.TCPConn) int {
	rc, err := conn.SyscallConn()
	if err != nil {
		return -1
	}
	mss := -1
	rc.Control(func(fd uintptr) {
		mss, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG)
	})
	return mss
}

func cpuSeconds() float64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Utime.Nano()+ru.Stime.Nano()) / 1e9
}

// ---------------------------------------------------------------- server

func server() {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { setMSS(c); return nil }}
	ln, err := lc.Listen(nil, "tcp", *fListen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("echo server on %s (mss request %d)\n", ln.Addr(), *fMSS)
	var wg sync.WaitGroup
	var total atomic.Uint64
	t0, c0 := time.Now(), cpuSeconds()
	for i := 0; *fConns == 0 || i < *fConns; i++ {
		c, err := ln.Accept()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		conn := c.(*net.TCPConn)
		corrupt := int64(-1)
		if i == 0 {
			corrupt = *fCorrupt
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			buf := make([]byte, 256<<10)
			var n uint64
			var err error
			for {
				r, rerr := conn.Read(buf)
				if r > 0 {
					if corrupt >= int64(n) && corrupt < int64(n)+int64(r) {
						buf[corrupt-int64(n)] ^= 0x5a
					}
					if _, werr := conn.Write(buf[:r]); werr != nil {
						err = werr
						break
					}
					n += uint64(r)
				}
				if rerr != nil {
					if rerr != io.EOF {
						err = rerr
					}
					break
				}
			}
			conn.CloseWrite()
			total.Add(n)
			fmt.Printf("server: %s -> %s mss=%d echoed=%d err=%v\n", conn.RemoteAddr(), conn.LocalAddr(), getMSS(conn), n, err)
		}()
	}
	wg.Wait()
	el := time.Since(t0).Seconds()
	fmt.Printf("server: total echoed %d bytes, CPU %.2f cores\n", total.Load(), (cpuSeconds()-c0)/el)
}

// ---------------------------------------------------------------- client

type stream struct {
	id     int
	conn   *net.TCPConn
	ring   []byte
	rsize  uint64
	gen    atomic.Uint64 // bytes generated into the ring
	sent   atomic.Uint64 // bytes written to the socket
	ver    atomic.Uint64 // bytes received and verified; the ring may reuse everything below this
	rxDone atomic.Bool
	ctr    cipher.Stream
	notify chan struct{}
	mss    int
	txDur  time.Duration
	rxDur  time.Duration
	err    error
	errMu  sync.Mutex
}

var (
	blocks  []cipher.Block
	stopAll atomic.Bool
	streams []*stream
	failMu  sync.Mutex
	failed  []string
)

func fail(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	failMu.Lock()
	failed = append(failed, msg)
	failMu.Unlock()
	fmt.Println("FAIL:", msg)
	if !stopAll.Swap(true) {
		for _, s := range streams {
			s.conn.Close()
		}
	}
}

func (s *stream) setErr(err error) {
	s.errMu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.errMu.Unlock()
}

func (s *stream) generate(limit uint64) {
	g := s.gen.Load()
	pos := g % s.rsize
	n := min(limit, s.rsize-pos, genStep)
	s.ctr.XORKeyStream(s.ring[pos:pos+n], zeros[:n])
	s.gen.Store(g + n)
}

// identify finds which stream and offset produced got[p], by AES-decrypting each 16-byte window covering p with every stream key and
// looking for a valid counter block (8 zero bytes followed by the block index).
func identify(got []byte, p int) string {
	var out [16]byte
	for q := max(0, p-15); q <= p && q+16 <= len(got); q++ {
		for sid, b := range blocks {
			b.Decrypt(out[:], got[q:q+16])
			if binary.BigEndian.Uint64(out[:8]) == 0 && binary.BigEndian.Uint64(out[8:]) < 1<<40 {
				return fmt.Sprintf("stream %d offset %d", sid, binary.BigEndian.Uint64(out[8:])*16+uint64(p-q))
			}
		}
	}
	return "unidentified (not keystream of any stream)"
}

func (s *stream) sender(deadline time.Time) {
	start := time.Now()
	chunk := uint64(*fChunk)
	for !stopAll.Load() && time.Now().Before(deadline) {
		sent, gen := s.sent.Load(), s.gen.Load()
		if sent == gen {
			free := s.ver.Load() + s.rsize - gen
			if free == 0 {
				select {
				case <-s.notify:
				case <-time.After(100 * time.Millisecond):
				}
				continue
			}
			s.generate(free)
			continue
		}
		pos := sent % s.rsize
		n := min(gen-sent, s.rsize-pos, chunk)
		w, err := s.conn.Write(s.ring[pos : pos+n])
		s.sent.Store(sent + uint64(w))
		if err != nil {
			if !stopAll.Load() {
				s.setErr(err)
				fail("stream %d: write at offset %d: %v", s.id, sent+uint64(w), err)
			}
			return
		}
	}
	s.txDur = time.Since(start)
	s.conn.CloseWrite()
}

func (s *stream) verifier(start time.Time) {
	defer s.rxDone.Store(true)
	buf := make([]byte, 256<<10)
	for {
		n, err := s.conn.Read(buf)
		if n > 0 {
			off := s.ver.Load()
			got := buf[:n]
			if off+uint64(n) > s.gen.Load() {
				s.setErr(errors.New("extra bytes"))
				fail("stream %d: received %d bytes at offset %d, beyond the %d generated (extra data is %s)",
					s.id, n, off, s.gen.Load(), identify(got, 0))
				return
			}
			for done := 0; done < n; {
				pos := (off + uint64(done)) % s.rsize
				m := min(n-done, int(s.rsize-pos))
				want, have := s.ring[pos:pos+uint64(m)], got[done:done+m]
				if !bytes.Equal(want, have) {
					i := 0
					for want[i] == have[i] {
						i++
					}
					bad := 0
					for j := i; j < m; j++ {
						if want[j] != have[j] {
							bad++
						}
					}
					s.setErr(errors.New("mismatch"))
					fail("stream %d: MISMATCH at offset %d: expected 0x%02x got 0x%02x; %d of the next %d bytes differ; actual bytes are %s",
						s.id, off+uint64(done+i), want[i], have[i], bad, m-i, identify(got, done+i))
					return
				}
				done += m
			}
			s.ver.Store(off + uint64(n))
			select {
			case s.notify <- struct{}{}:
			default:
			}
		}
		if err != nil {
			if err != io.EOF && !stopAll.Load() {
				s.setErr(err)
				fail("stream %d: read at offset %d: %v", s.id, s.ver.Load(), err)
			}
			s.rxDur = time.Since(start)
			return
		}
	}
}

func gbps(b uint64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(b) * 8 / d.Seconds() / 1e9
}

func client() {
	if *fStreams <= 0 || *fDuration <= 0 || *fChunk <= 0 {
		fmt.Fprintln(os.Stderr, "streams, duration and chunk must be positive")
		os.Exit(2)
	}
	rsize, prefill := parseSize(*fRing), parseSize(*fPrefill)
	prefill = min(prefill, rsize)
	seed := make([]byte, 16)
	if *fSeed != "" {
		var err error
		if seed, err = hex.DecodeString(*fSeed); err != nil {
			fmt.Fprintln(os.Stderr, "bad seed:", err)
			os.Exit(2)
		}
	} else {
		rand.Read(seed)
	}
	fmt.Printf("config: streams=%d ring=%d prefill=%d duration=%s chunk=%d mss=%d seed=%x\n",
		*fStreams, rsize, prefill, *fDuration, *fChunk, *fMSS, seed)

	for i := 0; i < *fStreams; i++ {
		k := sha256.Sum256(append(append([]byte{}, seed...), byte(i), byte(i>>8)))
		b, _ := aes.NewCipher(k[:16])
		blocks = append(blocks, b)
		s := &stream{id: i, rsize: rsize, ring: make([]byte, rsize), notify: make(chan struct{}, 1),
			ctr: cipher.NewCTR(b, make([]byte, 16))}
		for s.gen.Load() < prefill {
			s.generate(prefill - s.gen.Load())
		}
		streams = append(streams, s)
	}
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error { setMSS(c); return nil }}
	for _, s := range streams {
		c, err := d.Dial("tcp", *fConnect)
		if err != nil {
			fmt.Fprintln(os.Stderr, "dial:", err)
			os.Exit(1)
		}
		s.conn = c.(*net.TCPConn)
		s.mss = getMSS(s.conn)
		fmt.Printf("stream %d: %s -> %s mss=%d\n", s.id, s.conn.LocalAddr(), s.conn.RemoteAddr(), s.mss)
	}

	start, c0 := time.Now(), cpuSeconds()
	deadline := start.Add(*fDuration)
	var wg sync.WaitGroup
	for _, s := range streams {
		wg.Add(2)
		go func() { defer wg.Done(); s.sender(deadline) }()
		go func() { defer wg.Done(); s.verifier(start) }()
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()

	last := make([]uint64, len(streams))
	lastChange := make([]time.Time, len(streams))
	for i := range lastChange {
		lastChange[i] = start
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	nextProgress := start.Add(*fProgress)
loop:
	for {
		select {
		case <-finished:
			break loop
		case now := <-tick.C:
			for i, s := range streams {
				v := s.ver.Load()
				if v != last[i] {
					last[i], lastChange[i] = v, now
				} else if !s.rxDone.Load() && now.Sub(lastChange[i]) > *fStall && !stopAll.Load() {
					fail("stream %d: STALL, no verified progress for %s at offset %d (sent %d)", s.id, *fStall, v, s.sent.Load())
				}
			}
			if now.After(deadline.Add(*fDrain)) && !stopAll.Load() {
				fail("drain timeout: echoes not complete %s after sending stopped", *fDrain)
			}
			if *fProgress > 0 && now.After(nextProgress) {
				nextProgress = now.Add(*fProgress)
				var tot uint64
				for _, s := range streams {
					tot += s.ver.Load()
				}
				fmt.Printf("  t=%3.0fs verified %.2f GB (%.2f Gbit/s avg)\n", now.Sub(start).Seconds(), float64(tot)/1e9,
					gbps(tot, now.Sub(start)))
			}
		}
	}
	cpu := (cpuSeconds() - c0) / time.Since(start).Seconds()

	fmt.Println("stream          sent      verified  wraps  tx Gbit/s  rx Gbit/s   mss  status")
	var totS, totV uint64
	minRx, maxRx := 1e18, 0.0
	var maxTx, maxRxD time.Duration
	for _, s := range streams {
		sent, ver := s.sent.Load(), s.ver.Load()
		totS += sent
		totV += ver
		maxTx, maxRxD = max(maxTx, s.txDur), max(maxRxD, s.rxDur)
		rx := gbps(ver, s.rxDur)
		minRx, maxRx = min(minRx, rx), max(maxRx, rx)
		status := "ok"
		if s.err != nil {
			status = s.err.Error()
		} else if sent == 0 {
			status = "NO DATA"
			failed = append(failed, fmt.Sprintf("stream %d: %s", s.id, status))
		} else if ver != sent {
			status = fmt.Sprintf("MISSING %d bytes", sent-ver)
			failed = append(failed, fmt.Sprintf("stream %d: %s", s.id, status))
		}
		fmt.Printf("%6d  %12d  %12d  %5.2f  %9.3f  %9.3f  %4d  %s\n", s.id, sent, ver, float64(sent)/float64(rsize),
			gbps(sent, s.txDur), rx, s.mss, status)
	}
	fmt.Printf("total: sent %d verified %d; tx %.3f Gbit/s, rx %.3f Gbit/s; per-stream rx min/max %.3f/%.3f Gbit/s; client CPU %.2f cores\n",
		totS, totV, gbps(totS, maxTx), gbps(totV, maxRxD), minRx, maxRx, cpu)
	if len(failed) == 0 {
		for _, s := range streams {
			if s.sent.Load() < rsize {
				fmt.Printf("note: stream %d did not wrap its ring (sent %d < ring %d)\n", s.id, s.sent.Load(), rsize)
			}
		}
	}
	if len(failed) > 0 {
		fmt.Printf("INTEGRITY: FAIL (%d errors)\n", len(failed))
		os.Exit(1)
	}
	fmt.Println("INTEGRITY: PASS")
}

func main() {
	flag.Parse()
	switch {
	case *fServer:
		server()
	case *fConnect != "":
		client()
	default:
		flag.Usage()
		os.Exit(2)
	}
}
