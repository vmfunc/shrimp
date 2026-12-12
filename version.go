package main

import (
	"fmt"
	"runtime/debug"
	"strings"
)

// version is set at release time with -ldflags "-X main.version=v1.2.3".
var version = ""

// versionString says which shrimp this is: the release version, else the
// module version go install recorded, else the commit a source build came from.
func versionString() string {
	v := version
	info, ok := debug.ReadBuildInfo()
	if v == "" && ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		v = info.Main.Version
	}
	if v == "" {
		v = "devel"
		if ok {
			var rev, dirty string
			for _, s := range info.Settings {
				switch s.Key {
				case "vcs.revision":
					rev = s.Value
				case "vcs.modified":
					if s.Value == "true" {
						dirty = "+dirty"
					}
				}
			}
			if len(rev) > 12 {
				rev = rev[:12]
			}
			if rev != "" {
				v += " " + rev + dirty
			}
		}
	}
	db := "with DuckDB"
	if !storeAvailable {
		db = "without DuckDB (nostore)"
	}
	goVersion := "go"
	if ok {
		goVersion = info.GoVersion
	}
	return fmt.Sprintf("shrimp %s, %s, %s", v, goVersion, db)
}

// releaseVersion is the version this binary was released or installed as,
// or "" for a development build. A build inside a checkout also carries a
// version (Go stamps a pseudo-version from the commit), but that commit may
// exist nowhere else; such builds carry VCS settings, and module builds
// (go install module@version) do not.
func releaseVersion() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return ""
	}
	for _, s := range info.Settings {
		if strings.HasPrefix(s.Key, "vcs") {
			return ""
		}
	}
	return info.Main.Version
}
