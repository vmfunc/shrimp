// noise-chachapoly shows what a faulty ChaCha20-Poly1305 does to the Noise
// handshakes built on it, and which Wycheproof vectors catch each fault
// before it gets there.
//
//	go run . [-o dir] [wycheproof checkout or testvectors_v1 directory]
package main

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/flynn/noise"
)

const (
	vectorsName = "chacha20_poly1305_test.json"
	craftedName = "chacha20_poly1305_final_sum_test.json"
)

func findVectors(arg string) (string, error) {
	var tried []string
	for _, dir := range []string{arg, os.Getenv("WYCHEPROOF_DIR"), ".", "wycheproof", "../../wycheproof"} {
		if dir == "" {
			continue
		}
		for _, sub := range []string{"", "testvectors_v1"} {
			p := filepath.Join(dir, sub, vectorsName)
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
			tried = append(tried, p)
		}
	}
	return "", fmt.Errorf("cannot find %s; pass a Wycheproof checkout or set WYCHEPROOF_DIR (tried %s)", vectorsName, strings.Join(tried, ", "))
}

// rng returns the same stream on every run, so the numbers printed are
// reproducible. Not for real keys.
func rng(seed byte) *rand.ChaCha8 {
	return rand.NewChaCha8([32]byte{seed, 's', 'h', 'r', 'i', 'm', 'p'})
}

const (
	sessions    = 200  // per interoperability measurement
	connections = 4000 // the attacker's budget against XX
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, "noise-chachapoly:", err)
	os.Exit(1)
}

// listFlags prints a report's findings, one flag per line.
func listFlags(rep *Report) {
	flags := make([]string, 0, len(rep.ByFlag))
	for f := range rep.ByFlag {
		flags = append(flags, f)
	}
	sort.Strings(flags)
	for _, f := range flags {
		var ids []string
		what := ""
		for _, x := range rep.Findings {
			if x.Flag == f {
				ids = append(ids, fmt.Sprint(x.TcID))
				what = x.What
			}
		}
		if len(ids) > 8 {
			ids = append(ids[:8:8], "…")
		}
		fmt.Printf("     %-18s %-13s %3d  %s\n       tcId %s\n", f, rep.Notes[f], rep.ByFlag[f], what, strings.Join(ids, " "))
	}
}

func main() {
	out := flag.String("o", "", "also write the new vectors to this directory, as a Wycheproof file that shrimp can browse")
	judge := flag.String("judge", "", "judge a file of vectors in Wycheproof's AEAD format: say which faults it catches, and stop")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: noise-chachapoly [-o dir] [wycheproof checkout]\n       noise-chachapoly -judge vectors.json")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *judge != "" {
		if !Judge(*judge) {
			os.Exit(1)
		}
		return
	}
	path, err := findVectors(flag.Arg(0))
	if err != nil {
		fail(err)
	}
	crafted, err := FinalSumVectors()
	if err != nil {
		fail(err)
	}
	craftedJSON, err := VectorFile(crafted)
	if err != nil {
		fail(err)
	}
	fmt.Printf("vectors: %s\n", path)

	type row struct{ fault, wycheproof, crafted, interop, forgery string }
	var table []row
	for _, fault := range Faults {
		peer := Peer{Fault: fault}
		fmt.Printf("\n━━ ChaCha20-Poly1305: %s ━━\n   %s\n", fault, fault.Describe())

		rep, err := RunFile(path, fault)
		if err != nil {
			fail(err)
		}
		fmt.Printf("\n   Wycheproof: %d of %d vectors fail\n", len(rep.Findings), rep.Tests)
		listFlags(rep)
		extra, err := RunJSON(craftedJSON, fault)
		if err != nil {
			fail(err)
		}
		fmt.Printf("   New vectors, final Poly1305 sum 0 to 4: %d of %d fail\n", len(extra.Findings), extra.Tests)
		listFlags(extra)

		fmt.Printf("\n   Noise sessions that fail, of %d: a handshake, then a message each way\n", sessions)
		worst := 0
		for _, other := range []struct {
			name string
			peer Peer
		}{{"against a correct peer", Reference}, {"against a peer with the same fault", peer}} {
			line := fmt.Sprintf("     %-36s", other.name)
			for _, p := range []noise.HandshakePattern{noise.HandshakeXX, noise.HandshakeXK} {
				failed, first := Interop(p, peer, other.peer, sessions, rng(1))
				line += fmt.Sprintf("  %s %3d", p.Name, failed)
				if first != nil && other.peer.Reference {
					worst = max(worst, failed)
					line += fmt.Sprintf(" (%v)", first)
				}
			}
			fmt.Println(line)
		}

		fmt.Println("\n   Noise with an attacker rewriting \"role=user\" to \"role=root\" on the wire")
		xx, err := ForgeXX(peer, connections, rng(2))
		if err != nil {
			fail(err)
		}
		xk, err := ForgeXK(peer, rng(3))
		if err != nil {
			fail(err)
		}
		show := func(name, how string, f Forgery) {
			if f.Accepted {
				fmt.Printf("     %s  FORGED after %d %s: the responder accepted %q\n", name, f.Tries, how, f.Payload)
			} else {
				fmt.Printf("     %s  all %d forgeries rejected\n", name, f.Tries)
			}
		}
		show("XX message 3", "connections", xx)
		show("XK message 1", "replays of one captured message", xk)

		interop := "works"
		if worst > 0 {
			interop = fmt.Sprintf("%d of %d sessions fail", worst, sessions)
		}
		if fault == Correct || fault == EdgeCarry {
			ok, err := UnluckyMessage(peer, rng(4))
			if err != nil {
				fail(err)
			}
			verdict := "accepted"
			if !ok {
				verdict = "REJECTED, and the session is over"
				interop = "works, until a ciphertext holds ffffffff"
			}
			fmt.Printf("\n   A valid 32-byte message whose ciphertext holds ffffffff ffffffff: %s\n", verdict)
		}
		forgery := "rejected"
		if xx.Accepted || xk.Accepted {
			forgery = fmt.Sprintf("accepted (XX in %d tries, XK in %d)", xx.Tries, xk.Tries)
		}
		table = append(table, row{fault.String(), fmt.Sprintf("%d of %d", len(rep.Findings), rep.Tests), fmt.Sprintf("%d of %d", len(extra.Findings), extra.Tests), interop, forgery})
	}

	fmt.Printf("\n%-22s  %-11s  %-11s  %-38s  %s\n", "fault", "Wycheproof", "new vectors", "Noise XX and XK with a correct peer", "forged payloads")
	var loose []string
	for _, r := range table {
		fmt.Printf("%-22s  %-11s  %-11s  %-38s  %s\n", r.fault, r.wycheproof, r.crafted, r.interop, r.forgery)
		if r.fault != Correct.String() && strings.HasPrefix(r.wycheproof, "0 of") && strings.HasPrefix(r.crafted, "0 of") {
			loose = append(loose, r.fault)
		}
	}
	if len(loose) > 0 {
		fmt.Printf("\ncaught by no vector here: %s\n", strings.Join(loose, ", "))
	}

	if *out != "" {
		if err := os.MkdirAll(*out, 0o755); err != nil {
			fail(err)
		}
		p := filepath.Join(*out, craftedName)
		if err := os.WriteFile(p, append(craftedJSON, '\n'), 0o644); err != nil {
			fail(err)
		}
		fmt.Printf("\nwrote %s\n", p)
	}
}
