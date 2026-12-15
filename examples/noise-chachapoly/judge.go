package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// Judge reads a file of vectors and says which faults they catch. A vector
// counts only if an independent implementation agrees with the result it
// claims: a wrong vector would "catch" everything. It reports whether the
// file was sound.
func Judge(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "noise-chachapoly:", err)
		return false
	}
	var f vectorFile
	if err := json.Unmarshal(b, &f); err != nil {
		fmt.Fprintf(os.Stderr, "noise-chachapoly: %s: %v\n", path, err)
		return false
	}
	var vectors []Vector
	for _, g := range f.TestGroups {
		vectors = append(vectors, g.Tests...)
	}
	sound := len(vectors) > 0
	if !sound {
		fmt.Println("no vectors in the file")
	}
	for _, v := range vectors {
		if why := unsound(v); why != "" {
			fmt.Printf("tcId %d is not a sound vector: %s\n", v.TcID, why)
			sound = false
		}
	}
	if !sound {
		return false
	}
	fmt.Printf("%d vectors, each confirmed by golang.org/x/crypto\n\n", len(vectors))
	for _, fault := range Faults {
		var ids []string
		for _, v := range vectors {
			if Check(v, fault) != "" {
				ids = append(ids, fmt.Sprint(v.TcID))
			}
		}
		switch {
		case fault == Correct && len(ids) > 0:
			fmt.Printf("  %-22s WRONG on tcId %s: this is a bug in the example, please report it\n", fault, strings.Join(ids, " "))
			sound = false
		case fault == Correct:
			fmt.Printf("  %-22s passes all\n", fault)
		case len(ids) > 0:
			sort.Strings(ids)
			fmt.Printf("  %-22s CAUGHT by tcId %s\n", fault, strings.Join(ids, " "))
		default:
			fmt.Printf("  %-22s not caught\n", fault)
		}
	}
	return sound
}

// unsound checks a vector against golang.org/x/crypto and returns what is
// wrong with it, or "".
func unsound(v Vector) (why string) {
	defer func() {
		if recover() != nil {
			why = "a field is not hex"
		}
	}()
	key, nonce, ad, msg := unhex(v.Key), unhex(v.IV), unhex(v.AAD), unhex(v.Msg)
	sealed := append(unhex(v.CT), unhex(v.Tag)...)
	if len(nonce) != 12 { // RFC 8439 has one nonce size; any other is invalid by rule
		if v.Result != "invalid" {
			return "a nonce that is not 12 bytes can only be invalid"
		}
		return ""
	}
	if len(key) != 32 || len(unhex(v.Tag)) != 16 {
		return "the key must be 32 bytes and the tag 16"
	}
	ref, err := chacha20poly1305.New(key)
	if err != nil {
		return err.Error()
	}
	pt, err := ref.Open(nil, nonce, sealed, ad)
	switch v.Result {
	case "valid":
		if err != nil {
			return "it says valid, and the reference rejects it"
		}
		if !bytes.Equal(pt, msg) {
			return "it says valid, and the reference decrypts it to another message"
		}
	case "invalid":
		if err == nil {
			return "it says invalid, and the reference accepts it"
		}
	default:
		return fmt.Sprintf("result %q is neither valid nor invalid", v.Result)
	}
	return ""
}
