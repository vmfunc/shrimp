// Package vmaddr defines vm:// addresses: names for the machine a recording
// was captured on, and for every recording, capture layer and frame on it.
//
//	vm://<host>[/<recording>[/<layer>[/<seq>]]]
//
//	host       [<instance>.]<driver>, most specific label first, as in DNS.
//	           The driver is the last label; the instance is the rest.
//	           vm://local                 this machine
//	           vm://colima                the default colima profile
//	           vm://build.colima          the colima profile "build"
//	           vm://desktop-linux.docker  a docker context
//	           vm://lab.example.com.ssh   a Linux host over ssh
//	           vm://guest.boxxy           a boxxy (Virtualization.framework) guest
//	recording  an id, unique on its host: lower-case letters, digits, "-"
//	layer      how deep the capture was taken:
//	           app   what the program drew (its own screens)
//	           vhs   what the terminal showed (rendered frames)
//	           ebpf  what the kernel carried (write(2) payloads on the tty)
//	seq        the frame's index within its layer, from 0
//
// An address with fewer segments names the enclosing thing, so a prefix
// match on the string selects everything inside it.
package vmaddr

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Scheme is the URL scheme of an address.
const Scheme = "vm"

// Drivers are the kinds of machine an address can name.
var Drivers = []string{"local", "colima", "docker", "ssh", "boxxy"}

// Capture layers, shallowest first.
const (
	App  = "app"
	VHS  = "vhs"
	EBPF = "ebpf"
)

// Layers lists the capture layers, shallowest first.
var Layers = []string{App, VHS, EBPF}

// DefaultInstance is the instance a bare driver names.
const DefaultInstance = "default"

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// instanceRE keeps an instance to a plain name. It is handed to docker,
// colima and ssh as an argument, so it must never start with a dash or hold
// anything a shell or an option parser would read.
var instanceRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)

// Addr is a parsed address. Recording, Layer and Seq are set as far as the
// address goes; Seq is -1 when it names no frame.
type Addr struct {
	Driver    string
	Instance  string
	Recording string
	Layer     string
	Seq       int
}

// Host returns the address of a machine.
func Host(driver, instance string) Addr {
	if instance == "" {
		instance = DefaultInstance
	}
	return Addr{Driver: driver, Instance: instance, Seq: -1}
}

// Parse reads an address.
func Parse(s string) (Addr, error) {
	a := Addr{Seq: -1}
	u, err := url.Parse(s)
	if err != nil {
		return a, fmt.Errorf("%q: %w", s, err)
	}
	if u.Scheme != Scheme {
		return a, fmt.Errorf("%q: not a vm:// address", s)
	}
	if u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" {
		return a, fmt.Errorf("%q: a vm:// address has only a host and a path", s)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return a, fmt.Errorf("%q: no host; want vm://[<instance>.]<driver>", s)
	}
	a.Instance, a.Driver = DefaultInstance, host
	if i := strings.LastIndex(host, "."); i >= 0 {
		a.Instance, a.Driver = host[:i], host[i+1:]
	}
	if !contains(Drivers, a.Driver) {
		return a, fmt.Errorf("%q: unknown driver %q; one of %s", s, a.Driver, strings.Join(Drivers, ", "))
	}
	if a.Instance == "" {
		return a, fmt.Errorf("%q: empty instance", s)
	}
	if !instanceRE.MatchString(a.Instance) {
		return a, fmt.Errorf("%q: instance %q must be letters, digits, dots, dashes and underscores, starting and ending with a letter or digit", s, a.Instance)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 1 && parts[0] == "" {
		return a, nil
	}
	if len(parts) > 3 {
		return a, fmt.Errorf("%q: too many segments; want /<recording>/<layer>/<seq>", s)
	}
	if !idRE.MatchString(parts[0]) {
		return a, fmt.Errorf("%q: recording id %q must be lower-case letters, digits and dashes", s, parts[0])
	}
	a.Recording = parts[0]
	if len(parts) > 1 {
		if !contains(Layers, parts[1]) {
			return a, fmt.Errorf("%q: unknown layer %q; one of %s", s, parts[1], strings.Join(Layers, ", "))
		}
		a.Layer = parts[1]
	}
	if len(parts) > 2 {
		n, err := strconv.Atoi(parts[2])
		if err != nil || n < 0 {
			return a, fmt.Errorf("%q: frame %q is not a number from 0", s, parts[2])
		}
		a.Seq = n
	}
	return a, nil
}

// String formats the address in its canonical form: the default instance is
// left out, so vm://default.colima is written vm://colima.
func (a Addr) String() string {
	host := a.Driver
	if a.Instance != "" && a.Instance != DefaultInstance {
		host = a.Instance + "." + a.Driver
	}
	s := Scheme + "://" + host
	if a.Recording == "" {
		return s
	}
	s += "/" + a.Recording
	if a.Layer == "" {
		return s
	}
	s += "/" + a.Layer
	if a.Seq < 0 {
		return s
	}
	return s + "/" + strconv.Itoa(a.Seq)
}

// In returns the address of a recording on a's machine.
func (a Addr) In(recording string) Addr {
	return Addr{Driver: a.Driver, Instance: a.Instance, Recording: recording, Seq: -1}
}

// Frame returns the address of one frame of a's recording.
func (a Addr) Frame(layer string, seq int) Addr {
	a.Layer, a.Seq = layer, seq
	return a
}

// Kind says what the address names: "host", "recording", "layer" or "frame".
func (a Addr) Kind() string {
	switch {
	case a.Recording == "":
		return "host"
	case a.Layer == "":
		return "recording"
	case a.Seq < 0:
		return "layer"
	}
	return "frame"
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
