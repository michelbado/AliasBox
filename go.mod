module aliasbox

// Go 1.26 is the minimum supported version because the dependency versions in use require it (golang.org/x/crypto, x/sys,
// modernc.org/sqlite and libc all say go 1.26.0): `go list -m -f '{{.Path}} go{{.GoVersion}}' all`. Supporting an older Go would mean
// downgrading those. A Go 1.21 or newer on the build host fetches the 1.26 toolchain by itself (GOTOOLCHAIN=auto, needs internet).
go 1.26.0

require (
	github.com/emersion/go-sasl v0.0.0-20241020182733-b788ff22d5a6
	github.com/emersion/go-smtp v0.26.0
	golang.org/x/crypto v0.61.0
	modernc.org/sqlite v1.64.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/sys v0.51.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
