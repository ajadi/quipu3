module github.com/ajadi/quipu3/server

go 1.27.0

require (
	github.com/Microsoft/go-winio v0.6.2
	github.com/ajadi/quipu3 v0.0.0
	github.com/mattn/go-sqlite3 v1.14.52
	github.com/modelcontextprotocol/go-sdk v1.8.0
	golang.org/x/sys v0.41.0
)

require (
	github.com/asg017/sqlite-vec-go-bindings v0.1.6 // indirect
	github.com/google/jsonschema-go v0.4.3 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	github.com/segmentio/asm v1.1.3 // indirect
	github.com/segmentio/encoding v0.5.4 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	golang.org/x/oauth2 v0.35.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/time v0.15.0 // indirect
)

replace github.com/ajadi/quipu3 => ..

replace github.com/mattn/go-sqlite3 v1.14.52 => ../third_party/go-sqlite3

replace github.com/Microsoft/go-winio v0.6.2 => ../third_party/go-winio
