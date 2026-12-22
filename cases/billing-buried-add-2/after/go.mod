module services.example.org/billing

go 1.23.0

toolchain go1.23.4

require (
	billing.example.org/ledger v1.2.2
	billing.example.org/postgres v1.3.3
	billing.example.org/invoices v1.4.5
	billing.example.org/currency v1.5.5
	billing.example.org/retry v1.6.6
)

require (
	billing.example.org/decimal v1.7.7 // indirect
	billing.example.org/queue v1.8.8 // indirect
	billing.example.org/telemetry v1.9.9 // indirect
	billing.example.org/secrets v0.0.0-20240312120000-abcdef123451 // indirect
)

replace billing.example.org/currency => ./internal/currency

replace (
	billing.example.org/retry v1.6.6 => patches.example.org/retry v1.6.6
	billing.example.org/telemetry => ../shared/telemetry
)

exclude (
	billing.example.org/ledger v1.0.0
	billing.example.org/postgres v1.0.1
)

retract (
	[v1.0.0, v1.0.4] // incompatible schema
	v1.1.0 // broken release
)

replace billing.example.org/decimal => mirror.example.net/hidden v1.2.0
