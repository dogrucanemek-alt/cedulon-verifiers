module github.com/dogrucanemek-alt/cedulon-verifiers/go

go 1.27

// v0.1.0 and v0.1.1 accept the CBOR integer -2^53, below the range of
// draft-dogru-cedulon-pq-hybrid-01. Use v0.1.2 or later.
retract [v0.1.0, v0.1.1]
