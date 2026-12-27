// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// product is the field's product by logarithms: what the table and the
// kernels are checked against, and neither of them.
func product(c, x byte) byte {
	if c == 0 || x == 0 {
		return 0
	}
	return gfExp[int(gfLog[c])+int(gfLog[x])]
}

func TestTheTableHoldsTheFieldsProducts(t *testing.T) {
	// The field itself, by the long way: shift and add, reduced by 0x11D.
	slow := func(a, b byte) byte {
		var p byte
		for i := 0; i < 8; i++ {
			if b>>i&1 == 1 {
				p ^= a
			}
			hi := a & 0x80
			a <<= 1
			if hi != 0 {
				a ^= 0x1D
			}
		}
		return p
	}
	for c := 0; c < 256; c++ {
		for x := 0; x < 256; x++ {
			want := slow(byte(c), byte(x))
			if got := product(byte(c), byte(x)); got != want {
				t.Fatalf("by logarithms %d * %d = %d, want %d", c, x, got, want)
			}
			if got := gfMul[c][x]; got != want {
				t.Fatalf("the table has %d * %d = %d, want %d", c, x, got, want)
			}
		}
	}
}

// everyByte is n bytes in which each of the 256 values occurs, in an order of
// no use to anyone.
func everyByte(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	rng.Shuffle(n, func(i, j int) { b[i], b[j] = b[j], b[i] })
	return b
}

// Each kernel, for each of the 256 coefficients, gives what the field does:
// over runs of several lengths, at addresses that are and are not aligned,
// writing nothing outside the run it was given.
//
// A kernel this processor cannot run is not checked here, and the test says
// so. TSUBASA_FEC_KERNELS names the kernels that must have been checked
// (comma-separated, or "all" for every one of this architecture): where it is
// set, a kernel named and not run fails the test.
func TestEveryKernelMultipliesAsTheFieldDoes(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	const guard = 64
	var ran, notRun []string
	for ki := range kernels {
		k := &kernels[ki]
		if !k.usable {
			notRun = append(notRun, fmt.Sprintf("%s (%s)", k.name, k.why))
			continue
		}
		ran = append(ran, k.name)
		lengths := []int{k.block, 2 * k.block, 3 * k.block, 8 * k.block, 41 * k.block}
		if k.block == 1 { // takes any length: around its own steps as well
			lengths = append(lengths, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 191, 1200, 1337)
		}
		both := len(lengths)
		if k.tail { // mulAdd alone takes the bytes past the last block as well
			for _, n := range []int{1, 7, k.block - 1} {
				lengths = append(lengths, k.block+n, 2*k.block+n, 5*k.block+n)
			}
		}
		for c := 0; c < 256; c++ {
			for i, n := range lengths {
				for _, off := range []int{0, 1, 7} {
					src := everyByte(rng, guard+off+n+guard)
					before := everyByte(rng, len(src))
					lo, hi := guard+off, guard+off+n

					// dst ^= c*src
					dst := bytes.Clone(before)
					k.mulAdd(dst[lo:hi], src[lo:hi], byte(c))
					for i := range dst {
						want := before[i]
						if i >= lo && i < hi {
							want ^= product(byte(c), src[i])
						}
						if dst[i] != want {
							t.Fatalf("%s mulAdd, coefficient %d, %d bytes at offset %d: byte %d is %#02x, want %#02x", k.name, c, n, off, i-lo, dst[i], want)
						}
					}
					if i >= both {
						continue
					}
					// dst = c*src
					dst = bytes.Clone(before)
					k.mul(dst[lo:hi], src[lo:hi], byte(c))
					for i := range dst {
						want := before[i]
						if i >= lo && i < hi {
							want = product(byte(c), src[i])
						}
						if dst[i] != want {
							t.Fatalf("%s mul, coefficient %d, %d bytes at offset %d: byte %d is %#02x, want %#02x", k.name, c, n, off, i-lo, dst[i], want)
						}
					}
					// in place
					dst = bytes.Clone(src)
					k.mul(dst[lo:hi], dst[lo:hi], byte(c))
					for i := range dst {
						want := src[i]
						if i >= lo && i < hi {
							want = product(byte(c), src[i])
						}
						if dst[i] != want {
							t.Fatalf("%s mul in place, coefficient %d, %d bytes at offset %d: byte %d is %#02x, want %#02x", k.name, c, n, off, i-lo, dst[i], want)
						}
					}
				}
			}
		}
	}
	t.Logf("kernels checked on this processor: %v; in use: %s", ran, Kernel())
	if len(notRun) > 0 {
		t.Logf("KERNELS NOT RUN ON THIS PROCESSOR: %v", notRun)
	}
	if want := os.Getenv("TSUBASA_FEC_KERNELS"); want != "" {
		names := strings.Split(want, ",")
		if want == "all" {
			names = names[:0]
			for _, k := range kernels {
				names = append(names, k.name)
			}
		}
		for _, name := range names {
			found := false
			for _, r := range ran {
				found = found || r == strings.TrimSpace(name)
			}
			if !found {
				t.Errorf("kernel %q was to be checked and was not run (checked: %v; not run: %v)", name, ran, notRun)
			}
		}
	}
}

// with runs f with each kernel in use in turn, and with none.
func with(t *testing.T, f func(name string)) {
	t.Helper()
	old := best
	defer func() { best = old }()
	best = nil
	f("table")
	for _, k := range kernels {
		if !k.usable {
			continue
		}
		best = &k
		f(k.name)
		if k.many != nil { // that as well where it does not pay
			k.from = 0
			f(k.name + " for any number")
		}
	}
}

// The two operations the code uses, with each kernel in use: every
// coefficient, every length from nothing to past four blocks, the tail a
// kernel leaves included.
func TestAddMulAndScaleAtEveryLength(t *testing.T) {
	rng := rand.New(rand.NewSource(12))
	with(t, func(name string) {
		for c := 0; c < 256; c++ {
			for n := 0; n <= 140; n++ {
				src := everyByte(rng, n)
				dst := everyByte(rng, n)
				want := make([]byte, n)
				for i := range want {
					want[i] = dst[i] ^ product(byte(c), src[i])
				}
				addMul(dst, src, byte(c))
				if !bytes.Equal(dst, want) {
					t.Fatalf("%s: addMul by %d over %d bytes differs from the field", name, c, n)
				}
				for i := range want {
					want[i] = product(byte(c), src[i])
				}
				scale(src, byte(c))
				if !bytes.Equal(src, want) {
					t.Fatalf("%s: scale by %d over %d bytes differs from the field", name, c, n)
				}
			}
		}
	})
}

// A generation coded with one kernel is the generation coded with any other,
// byte for byte, and decodes with any other.
func TestCodingIsTheSameWithEveryKernel(t *testing.T) {
	rng := rand.New(rand.NewSource(13))
	srcs := make([][]byte, 24)
	for i := range srcs {
		srcs[i] = make([]byte, 1+rng.Intn(1300))
		rng.Read(srcs[i])
	}
	encode := func() [][]byte {
		enc := NewEncoder()
		for _, s := range srcs {
			enc.AddSource(s)
		}
		_, coded := enc.Seal(12)
		return coded
	}
	var first [][]byte
	var firstName string
	with(t, func(name string) {
		coded := encode()
		if first == nil {
			first, firstName = coded, name
			return
		}
		for i := range coded {
			if !bytes.Equal(coded[i], first[i]) {
				t.Fatalf("repair %d coded with %s differs from the one coded with %s", i, name, firstName)
			}
		}
	})
	// Lose twelve sources; decode with each kernel what the table coded.
	with(t, func(name string) {
		enc := NewEncoder()
		for _, s := range srcs {
			enc.AddSource(s)
		}
		metas, _ := enc.Seal(12)
		dec := NewDecoder(4)
		got := make(map[int][]byte)
		for i := 12; i < len(srcs); i++ {
			dec.AddSource(metas[0].Gen, i, srcs[i])
		}
		for i := range metas {
			for _, r := range dec.AddRepair(metas[i], first[i]) {
				got[r.Idx] = r.Payload
			}
		}
		for i := 0; i < 12; i++ {
			if !bytes.Equal(got[i], srcs[i]) {
				t.Fatalf("decoding with %s: source %d not recovered", name, i)
			}
		}
	})
}

func benchSizes(b *testing.B, f func(b *testing.B, n int)) {
	for _, n := range []int{64, 1200} {
		b.Run(fmt.Sprintf("%dB", n), func(b *testing.B) { f(b, n) })
	}
}

// BenchmarkAddMul is a symbol times a coefficient added to another, with
// each kernel and with the table.
func BenchmarkAddMul(b *testing.B) {
	old := best
	defer func() { best = old }()
	choices := []*kernel{nil}
	for i := range kernels {
		if kernels[i].usable {
			choices = append(choices, &kernels[i])
		}
	}
	for _, k := range choices {
		name := "table"
		if k != nil {
			name = k.name
		}
		b.Run(name, func(b *testing.B) {
			benchSizes(b, func(b *testing.B, n int) {
				best = k
				src, dst := make([]byte, n), make([]byte, n)
				rand.New(rand.NewSource(1)).Read(src)
				b.SetBytes(int64(n))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					addMul(dst, src, byte(i)|1)
				}
			})
		})
	}
}

// BenchmarkSeal is a generation's repairs: k sources of 1200 bytes, r repairs.
func BenchmarkSeal(b *testing.B) { benchSeal(b, false) }

// BenchmarkSealReuse is BenchmarkSeal reusing one Encoder across generations
// (steady-state non-HARQ path).
func BenchmarkSealReuse(b *testing.B) { benchSeal(b, true) }

func benchSeal(b *testing.B, reuse bool) {
	old := best
	defer func() { best = old }()
	choices := []*kernel{nil}
	for i := range kernels {
		if kernels[i].usable {
			choices = append(choices, &kernels[i])
		}
	}
	for _, k := range choices {
		name := "table"
		if k != nil {
			name = k.name
		}
		for _, kr := range [][2]int{{16, 1}, {16, 4}, {32, 12}} {
			b.Run(fmt.Sprintf("%s/K%dR%d", name, kr[0], kr[1]), func(b *testing.B) {
				best = k
				srcs := make([][]byte, kr[0])
				rng := rand.New(rand.NewSource(1))
				for i := range srcs {
					srcs[i] = make([]byte, 1200)
					rng.Read(srcs[i])
				}
				var enc *Encoder
				if reuse {
					enc = NewEncoder()
				}
				b.SetBytes(int64(kr[0] * 1200))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					e := enc
					if e == nil {
						e = NewEncoder()
					}
					for _, s := range srcs {
						e.AddSource(s)
					}
					e.Seal(kr[1])
				}
			})
		}
	}
}

// Every source added into every destination at once gives what the field
// does, with each kernel: for every count of destinations the kernels group
// them by (as many as the kernel takes, two, one), for lengths on and around every step of theirs (a
// run of 64 bytes; the runs of a pass), coefficients of 0 among them. What
// the room after the sources holds changes nothing, and nothing is written
// past the room after the destinations.
func TestSumsAddAsTheFieldDoes(t *testing.T) {
	rng := rand.New(rand.NewSource(12))
	const guard = 64
	// room is n bytes with room after them and guard bytes past that, the
	// first at a multiple of 64.
	room := func(n int) (b, all []byte) {
		all = everyByte(rng, guard+wide(n)+guard+63)
		off := guard + int(-uintptr(unsafe.Pointer(&all[guard]))&63)
		return all[off : off+n : off+wide(n)], all
	}
	var lengths []int
	for _, step := range []int{64, 128, 384, 768, 1024, 2048} {
		lengths = append(lengths, step-1, step, step+1)
	}
	lengths = append(lengths, 1, 33, 602, 1454)
	with(t, func(name string) {
		for _, n := range lengths {
			for _, ndst := range []int{1, 2, 3, 4, 5, 7} {
				nsrc := []int{1, 2, 3, 17}[rng.Intn(4)]
				srcs := make([][]byte, nsrc)
				for i := range srcs {
					srcs[i], _ = room(n)
				}
				dsts, alls, coeffs := make([][]byte, ndst), make([][]byte, ndst), make([][]byte, ndst)
				befores := make([][]byte, ndst)
				for j := range dsts {
					dsts[j], alls[j] = room(n)
					befores[j] = bytes.Clone(alls[j])
					coeffs[j] = make([]byte, nsrc)
					rng.Read(coeffs[j])
				}
				addSum(dsts, srcs, coeffs)
				for j := range dsts {
					start := int(uintptr(unsafe.Pointer(&dsts[j][0])) - uintptr(unsafe.Pointer(&alls[j][0])))
					for i, got := range alls[j] {
						want := befores[j][i]
						switch {
						case i >= start && i < start+n:
							for s := range srcs {
								want ^= product(coeffs[j][s], srcs[s][i-start])
							}
						case i >= start+n && i < start+wide(n):
							continue // room the kernel may use
						}
						if got != want {
							t.Fatalf("%s, %d destinations of %d bytes from %d sources: destination %d, byte %d is %#02x, want %#02x", name, ndst, n, nsrc, j, i-start, got, want)
						}
					}
				}
			}
		}
	})
}

// The kernel that has sum adds the sources of one length where they are as
// it adds them laid out: for lengths around the steps of its runs and passes,
// with sources missing, empty and of other lengths among them, each starting
// anywhere, between bytes that are not theirs (which change nothing), and
// nothing written past the runs of their symbols.
func TestSumsWhereTheSourcesAre(t *testing.T) {
	if best == nil || best.group == 0 {
		t.Skipf("%s has no kernel that adds many sources", Kernel())
	}
	rng := rand.New(rand.NewSource(14))
	const e = 1500
	for _, l := range []int{1, 2, 61, 62, 63, 64, 65, 125, 126, 127, 190, 382, 383, 384, 446, 600, 1022, 1023, 1086, e - symLenHdr} {
		for _, ndst := range []int{1, 2, 4, 7} {
			have := make([][]byte, 3+rng.Intn(40))
			for i := range have {
				switch rng.Intn(6) {
				case 0: // missing
				case 1:
					have[i] = []byte{}
				case 2:
					n := 1 + rng.Intn(e-symLenHdr)
					have[i] = everyByte(rng, n)
				default:
					b := everyByte(rng, l+130)
					off := rng.Intn(65)
					have[i] = b[off : off+l : off+l]
				}
			}
			n := wide(l + symLenHdr)
			dsts, rows, want := make([][]byte, ndst), make([][]byte, ndst), make([][]byte, ndst)
			for j := range dsts {
				dsts[j] = wideBuf(e)
				rng.Read(dsts[j][:cap(dsts[j])])
				want[j] = bytes.Clone(dsts[j][:cap(dsts[j])])
				rows[j] = make([]byte, len(have))
				rng.Read(rows[j])
				for i, src := range have {
					if len(src) != l {
						continue
					}
					sym := padded([][]byte{src}, l+symLenHdr)[0]
					for x, v := range sym {
						want[j][x] ^= product(rows[j][i], v)
					}
				}
			}
			sumBy(dsts, have, rows, n, l)
			for j := range dsts {
				if got := dsts[j][:cap(dsts[j])]; !bytes.Equal(got, want[j]) {
					x := 0
					for got[x] == want[j][x] {
						x++
					}
					t.Fatalf("%s, sources of %d bytes, %d destinations: destination %d, byte %d is %#02x, want %#02x", Kernel(), l, ndst, j, x, got[x], want[j][x])
				}
			}
		}
	}
}

// The coefficients of a seed are what the plain loop makes of it, byte for
// byte: both ends derive them, and a change here is a change of the wire.
func TestMixedCoefficientsAreTheLoopsOwn(t *testing.T) {
	loop := func(seed uint32, n int) []byte {
		x := uint64(seed) * 0x9e3779b97f4a7c15
		out := make([]byte, n)
		for i := 0; i < n; i += 8 {
			x += 0x9e3779b97f4a7c15
			z := x
			z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
			z = (z ^ z>>27) * 0x94d049bb133111eb
			z ^= z >> 31
			for j := 0; j < 8 && i+j < n; j++ {
				c := byte(z >> (8 * j))
				if c == 0 {
					c = 1
				}
				out[i+j] = c
			}
		}
		return out
	}
	zeros := 0
	for seed := uint32(0); seed < 20000; seed++ {
		n := int(seed%600) + 1
		want, got := loop(seed, n), genCoeffsMixed(seed, n)
		if !bytes.Equal(got, want) {
			t.Fatalf("seed %d, %d coefficients: %x, want %x", seed, n, got, want)
		}
		buf := make([]byte, n)
		fillCoeffsMixed(buf, seed)
		if !bytes.Equal(buf, want) {
			t.Fatalf("seed %d, fillCoeffsMixed %d coefficients: %x, want %x", seed, n, buf, want)
		}
		zeros += bytes.Count(want, []byte{1})
	}
	if zeros == 0 {
		t.Fatal("no coefficient of 1 came up: the replacement of 0 went untried")
	}
}

// Many sources at once, as a stripe has them, laid out and where they are,
// among sources of other lengths: for every count of destinations, and
// lengths around the steps of a block of 64 and the shortest a kernel reads
// whole, the kernel that has sum gives what the field does.
func TestManySourcesAddAsTheFieldDoes(t *testing.T) {
	rng := rand.New(rand.NewSource(16))
	const e = 1500
	with(t, func(name string) {
		if best == nil || best.group == 0 {
			return
		}
		for _, k := range []int{1, 4, 5, 6, 7, 15, 16, 17, 32, 33, 42, 64, 65, 255, 300} {
			for _, l := range []int{1, 62, 63, 64, 65, 126, 127, 128, 190, 600, 601, e - symLenHdr} {
				ndst := 1 + rng.Intn(5)
				have := make([][]byte, k)
				for i := range have {
					n := l
					if rng.Intn(8) == 0 {
						n = rng.Intn(e - symLenHdr)
					}
					b := everyByte(rng, n+64)
					off := rng.Intn(64)
					have[i] = b[off : off+n : off+n]
				}
				n := wide(l + symLenHdr)
				dsts, rows, want := make([][]byte, ndst), make([][]byte, ndst), make([][]byte, ndst)
				for j := range dsts {
					dsts[j] = wideBuf(e)
					rng.Read(dsts[j][:cap(dsts[j])])
					want[j] = bytes.Clone(dsts[j][:cap(dsts[j])])
					rows[j] = make([]byte, k)
					rng.Read(rows[j])
					for i, src := range have {
						if len(src) != l {
							continue
						}
						for x, v := range padded([][]byte{src}, l+symLenHdr)[0] {
							want[j][x] ^= product(rows[j][i], v)
						}
					}
				}
				laid := make([][]byte, ndst)
				for j := range laid {
					laid[j] = bytes.Clone(dsts[j][:cap(dsts[j])])[:n]
				}
				var same [][]byte
				var cs [][]byte = make([][]byte, ndst)
				for i, src := range have {
					if len(src) == l {
						same = append(same, src)
						for j := range cs {
							cs[j] = append(cs[j], rows[j][i])
						}
					}
				}
				sumBy(dsts, have, rows, n, l)
				addSum(laid, padded(same, n), cs)
				for j := range dsts {
					for what, got := range map[string][]byte{"where they are": dsts[j][:cap(dsts[j])], "laid out": laid[j][:n]} {
						w := want[j][:len(got)]
						if !bytes.Equal(got, w) {
							x := 0
							for got[x] == w[x] {
								x++
							}
							t.Fatalf("%s, %d sources of %d bytes %s, %d destinations: destination %d, byte %d is %#02x, want %#02x", name, len(same), l, what, ndst, j, x, got[x], w[x])
						}
					}
				}
			}
		}
	})
}

// The kernel that has sum gives the same sums on many goroutines at once
// while the collector runs and the scheduler preempts them: a kernel that
// keeps state of its own on the processor (AMX) keeps it across all that.
func TestSumsHoldOnManyGoroutines(t *testing.T) {
	if best == nil || best.group == 0 {
		t.Skipf("%s has no kernel that adds many sources", Kernel())
	}
	rng := rand.New(rand.NewSource(17))
	src := make([][]byte, 200)
	for i := range src {
		src[i] = everyByte(rng, 600)
	}
	rows := make([][]byte, best.group)
	for j := range rows {
		rows[j] = make([]byte, len(src))
		rng.Read(rows[j])
	}
	sum := func() [][]byte {
		d := make([][]byte, len(rows))
		for j := range d {
			d[j] = wideBuf(wide(600 + symLenHdr))
		}
		sumBy(d, src, rows, wide(600+symLenHdr), 600)
		return d
	}
	want := sum()
	stop := time.Now().Add(time.Second)
	errs := make(chan error, 8)
	for g := 0; g < cap(errs); g++ {
		go func() {
			for time.Now().Before(stop) {
				for j, d := range sum() {
					if !bytes.Equal(d, want[j]) {
						errs <- fmt.Errorf("destination %d differs", j)
						return
					}
				}
			}
			errs <- nil
		}()
	}
	for time.Now().Before(stop) {
		runtime.GC()
	}
	for g := 0; g < cap(errs); g++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// BenchmarkBlockRepairs is a stripe's repairs as many at once as the kernel
// makes them, and one, with each kernel: the halves of 256 packets of 1200
// bytes, and 64 and 256 sources of 1398.
func BenchmarkBlockRepairs(b *testing.B) {
	old := best
	defer func() { best = old }()
	for i := range kernels {
		k := &kernels[i]
		if !k.usable {
			continue
		}
		for _, shape := range []struct {
			name   string
			n, l   int
			halves bool
		}{{"256x1200-halves", 256, 1200, true}, {"256x1398", 256, 1398, false}, {"64x1398", 64, 1398, false}} {
			best = k
			for _, r := range []int{Together(), 1} {
				b.Run(fmt.Sprintf("%s/%s/R%d", k.name, shape.name, r), func(b *testing.B) {
					best = k
					rng := rand.New(rand.NewSource(1))
					var src [][]byte
					for p := 0; p < shape.n; p++ {
						pkt := make([]byte, shape.l)
						rng.Read(pkt)
						if shape.halves {
							h := (len(pkt) + 1) / 2
							src = append(src, pkt[:h], pkt[h:])
						} else {
							src = append(src, pkt)
						}
					}
					blk := NewBlock(src)
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						blk.Repairs(0, r)
					}
				})
			}
		}
	}
}
