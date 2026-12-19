// Pebble side of the TalusDB head-to-head race (DESIGN.md 15.1).
//
//	go run . <data.bin> <dir> <threads>
//
// Same dataset, batch size, thread layout, key layout and queries as the
// Rust harness in ../src/main.rs. Prints one JSON line.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/pebble/v2"
)

const batchRows = 1000

type row struct {
	ts       uint64
	severity byte
	source   []byte
	body     []byte
}

func parse(data []byte) []row {
	var out []row
	for p := 0; p < len(data); {
		ts := binary.LittleEndian.Uint64(data[p:])
		sev := data[p+8]
		sl := int(binary.LittleEndian.Uint16(data[p+9:]))
		bl := int(binary.LittleEndian.Uint32(data[p+11:]))
		out = append(out, row{ts, sev, data[p+15 : p+15+sl], data[p+15+sl : p+15+sl+bl]})
		p += 15 + sl + bl
	}
	return out
}

func cpuSecs() float64 {
	b, _ := os.ReadFile("/proc/self/stat")
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+2:])
	u, _ := strconv.ParseFloat(f[11], 64)
	k, _ := strconv.ParseFloat(f[12], 64)
	return (u + k) / 100
}

func dirBytes(dir, ext string) int64 {
	var total int64
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && (ext == "" || filepath.Ext(p) == ext) {
			total += info.Size()
		}
		return nil
	})
	return total
}

type quietLogger struct{}

func (quietLogger) Infof(string, ...interface{})      {}
func (quietLogger) Errorf(f string, a ...interface{}) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
func (quietLogger) Fatalf(f string, a ...interface{}) { panic(fmt.Sprintf(f, a...)) }

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	must(err)
	rows := parse(data)
	dir := os.Args[2]
	threads, _ := strconv.Atoi(os.Args[3])
	os.RemoveAll(dir)

	c0 := cpuSecs()
	// Tuned for heavy ingest: the default 4 MiB memtable stalls writers.
	opts := &pebble.Options{
		MemTableSize:                64 << 20,
		MemTableStopWritesThreshold: 4,
		L0CompactionThreshold:       4,
		L0StopWritesThreshold:       64,
		Logger:                      quietLogger{},
	}
	opts.CompactionConcurrencyRange = func() (int, int) { return 1, 4 }
	opts.EnsureDefaults()
	db, err := pebble.Open(dir, opts)
	must(err)

	// RACE_SYNC=1: every write waits for fsync (power-loss safe).
	syncMode := os.Getenv("RACE_SYNC") == "1"
	wo := pebble.NoSync
	if syncMode {
		wo = pebble.Sync
	}
	nb := (len(rows) + batchRows - 1) / batchRows
	t0 := time.Now()
	var wg sync.WaitGroup
	for t := 0; t < threads; t++ {
		wg.Add(1)
		go func(t int) {
			defer wg.Done()
			key := make([]byte, 12)
			val := make([]byte, 0, 512)
			for i := t; i < nb; i += threads {
				b := db.NewBatch()
				end := min((i+1)*batchRows, len(rows))
				for j := i * batchRows; j < end; j++ {
					r := &rows[j]
					binary.BigEndian.PutUint64(key, r.ts)
					binary.BigEndian.PutUint32(key[8:], uint32(j))
					val = val[:0]
					val = append(val, r.severity)
					val = binary.LittleEndian.AppendUint16(val, uint16(len(r.source)))
					val = append(val, r.source...)
					val = append(val, r.body...)
					must(b.Set(key, val, nil))
				}
				must(b.Commit(wo))
				b.Close()
			}
		}(t)
	}
	wg.Wait()
	ingest := time.Since(t0).Seconds()
	ingestCPU := cpuSecs() - c0
	t1 := time.Now()
	must(db.Flush())
	flush := time.Since(t1).Seconds()
	totalCPU := cpuSecs() - c0

	lo, hi := rows[0].ts, rows[len(rows)-1].ts
	span := hi - lo
	mid := lo + span/2
	be := func(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }
	scan := func(start, end uint64, source []byte) (uint64, uint64) {
		it, err := db.NewIter(&pebble.IterOptions{LowerBound: be(start), UpperBound: be(end)})
		must(err)
		var n, sum uint64
		for it.First(); it.Valid(); it.Next() {
			v := it.Value()
			sl := int(binary.LittleEndian.Uint16(v[1:]))
			if source != nil && string(v[3:3+sl]) != string(source) {
				continue
			}
			n++
			sum += uint64(len(v) - 3 - sl)
		}
		must(it.Close())
		return n, sum
	}
	best := func(f func() (uint64, uint64)) (float64, uint64, uint64) {
		b := math.MaxFloat64
		var n, s uint64
		for k := 0; k < 3; k++ {
			t := time.Now()
			n, s = f()
			b = math.Min(b, time.Since(t).Seconds())
		}
		return b, n, s
	}
	s1, n1, u1 := best(func() (uint64, uint64) { return scan(mid, mid+span/100, nil) })
	s2, n2, u2 := best(func() (uint64, uint64) { return scan(mid, mid+span/10, []byte("svc-07")) })
	s3, n3, u3 := best(func() (uint64, uint64) { return scan(0, math.MaxUint64, nil) })

	// Aggregations (see ../src/main.rs): Pebble has none, so iterate and
	// aggregate in the application.
	each := func(start, end uint64, f func(ts uint64, sev byte, src, body []byte)) {
		it, err := db.NewIter(&pebble.IterOptions{LowerBound: be(start), UpperBound: be(end)})
		must(err)
		for it.First(); it.Valid(); it.Next() {
			k, v := it.Key(), it.Value()
			sl := int(binary.LittleEndian.Uint16(v[1:]))
			f(binary.BigEndian.Uint64(k), v[0], v[3:3+sl], v[3+sl:])
		}
		must(it.Close())
	}
	const sec = uint64(1_000_000_000)
	needle := []byte("\"GET /api/v1/users HTTP/1.1\" 200 ")
	latencyOf := func(body []byte) (uint64, bool) {
		if !bytes.HasPrefix(body, []byte("10.0.")) {
			return 0, false
		}
		at := bytes.Index(body, needle)
		if at < 0 {
			return 0, false
		}
		rest := body[at+len(needle):]
		sp := bytes.IndexByte(rest, ' ')
		if sp < 0 || !bytes.HasSuffix(rest, []byte("ms")) {
			return 0, false
		}
		ms := rest[sp+1 : len(rest)-2]
		if len(ms) == 0 {
			return 0, false
		}
		var v uint64
		for _, c := range ms {
			if c < '0' || c > '9' {
				return 0, false
			}
			v = v*10 + uint64(c-'0')
		}
		return v, true
	}
	sc, nc, uc := best(func() (uint64, uint64) {
		var n uint64
		each(mid, mid+span/10, func(uint64, byte, []byte, []byte) { n++ })
		return n, 0
	})
	sh, nh, uh := best(func() (uint64, uint64) {
		m := map[uint64]uint64{}
		each(0, math.MaxUint64, func(ts uint64, _ byte, _, _ []byte) { m[ts-ts%sec]++ })
		var total uint64
		for _, c := range m {
			total += c
		}
		return uint64(len(m)), total
	})
	se, ne, ue := best(func() (uint64, uint64) {
		m := map[uint64]map[string]uint64{}
		each(0, math.MaxUint64, func(ts uint64, sev byte, src, _ []byte) {
			if sev < 5 {
				return
			}
			w := ts - ts%(10*sec)
			inner := m[w]
			if inner == nil {
				inner = map[string]uint64{}
				m[w] = inner
			}
			inner[string(src)]++
		})
		var buckets, total uint64
		for _, inner := range m {
			buckets += uint64(len(inner))
			for _, c := range inner {
				total += c
			}
		}
		return buckets, total
	})
	sl, nl, ul := best(func() (uint64, uint64) {
		type acc struct{ n, sum uint64 }
		m := map[uint64]*acc{}
		each(0, math.MaxUint64, func(ts uint64, _ byte, _, body []byte) {
			ms, ok := latencyOf(body)
			if !ok {
				return
			}
			w := ts - ts%(60*sec)
			a := m[w]
			if a == nil {
				a = &acc{}
				m[w] = a
			}
			a.n++
			a.sum += ms
		})
		var n, sum uint64
		for _, a := range m {
			n += a.n
			sum += a.sum
		}
		return n, sum
	})
	fmt.Printf(`{"engine":"pebble","sync":%t,"threads":%d,"rows":%d,"raw_bytes":%d,"ingest_s":%.3f,"ingest_rows_per_s":%.0f,"ingest_cpu_s":%.2f,"flush_s":%.3f,"total_cpu_s":%.2f,"data_bytes":%d,"dir_bytes":%d,"bytes_per_row":%.2f,"narrow_s":%.4f,"narrow_rows":%d,"narrow_sum":%d,"source_s":%.4f,"source_rows":%d,"source_sum":%d,"full_s":%.4f,"full_rows":%d,"full_sum":%d,"count_s":%.4f,"count_rows":%d,"count_sum":%d,"hist_s":%.4f,"hist_rows":%d,"hist_sum":%d,"errors_s":%.4f,"errors_rows":%d,"errors_sum":%d,"latency_s":%.4f,"latency_rows":%d,"latency_sum":%d}`+"\n",
		syncMode, threads, len(rows), len(data), ingest, float64(len(rows))/ingest, ingestCPU, flush, totalCPU,
		dirBytes(dir, ".sst"), dirBytes(dir, ""), float64(dirBytes(dir, ".sst"))/float64(len(rows)),
		s1, n1, u1, s2, n2, u2, s3, n3, u3, sc, nc, uc, sh, nh, uh, se, ne, ue, sl, nl, ul)
	must(db.Close())
}
