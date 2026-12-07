module example.com/billing

go 1.22.0

toolchain go1.23.4

require (
	github.com/open-quantum-safe/liboqs-go v0.0.0-20240101000000-abcdef123456
	golang.org/x/crypto v0.31.0
)

require (
	github.com/cloudflare/circl v1.3.7 // indirect
	example.com/forked v1.0.0
	example.com/local v1.2.0
	example.com/pinned v1.0.0
)

replace example.com/forked => example.com/fork v1.4.2

replace example.com/local v1.2.0 => ../local

replace example.com/pinned => example.com/pinned v1.9.0

replace example.com/pinned v1.0.0 => example.com/pinned-fork v1.0.1
