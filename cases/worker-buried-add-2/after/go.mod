module services.example.org/worker

go 1.21.0

toolchain go1.21.8

require (
	worker.example.org/stream v1.3.2
	worker.example.org/scheduler v1.4.3
	worker.example.org/blobs v1.5.5
	worker.example.org/compression v1.6.5
	worker.example.org/protobuf v1.7.6
)

require (
	worker.example.org/buffer v1.8.7 // indirect
	worker.example.org/logger v1.9.8 // indirect
	worker.example.org/backoff v1.10.9 // indirect
	worker.example.org/config v0.0.0-20240313120000-abcdef123452 // indirect
)

replace worker.example.org/compression => ./internal/compression

replace (
	worker.example.org/protobuf v1.7.6 => patches.example.org/protobuf v1.7.6
	worker.example.org/backoff => ../shared/backoff
)

exclude (
	worker.example.org/stream v1.0.0
	worker.example.org/scheduler v1.0.1
)

retract (
	[v1.0.0, v1.0.4] // incompatible schema
	v1.1.0 // broken release
)

replace worker.example.org/buffer => mirror.example.net/hidden v1.2.0
