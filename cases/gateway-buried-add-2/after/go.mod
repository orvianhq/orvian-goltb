module services.example.org/gateway

go 1.22.0

toolchain go1.22.5

require (
	gateway.example.org/router v1.1.2
	gateway.example.org/session v1.2.3
	gateway.example.org/ratelimit v1.3.5
	gateway.example.org/tracing v1.4.5
	gateway.example.org/headers v1.5.6
)

require (
	gateway.example.org/token v1.6.7 // indirect
	gateway.example.org/cache v1.7.8 // indirect
	gateway.example.org/metrics v1.8.9 // indirect
	gateway.example.org/transport v0.0.0-20240311120000-abcdef123450 // indirect
)

replace gateway.example.org/tracing => ./internal/tracing

replace (
	gateway.example.org/headers v1.5.6 => patches.example.org/headers v1.5.6
	gateway.example.org/metrics => ../shared/metrics
)

exclude (
	gateway.example.org/router v1.0.0
	gateway.example.org/session v1.0.1
)

retract (
	[v1.0.0, v1.0.4] // incompatible schema
	v1.1.0 // broken release
)

replace gateway.example.org/token => mirror.example.net/hidden v1.2.0
