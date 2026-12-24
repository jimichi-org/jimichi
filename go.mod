module github.com/jimichi-org/jimichi

go 1.27.0

toolchain go1.27.5

require (
	filippo.io/edwards25519 v1.2.0
	github.com/pedroalbanese/gogost v0.0.0-20250117160715-44a1f1ec2524
	golang.org/x/crypto v0.59.0
	golang.org/x/sys v0.50.0
)

replace github.com/pedroalbanese/gogost => ./crypto/gost/gogost
