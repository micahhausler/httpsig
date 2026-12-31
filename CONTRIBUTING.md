# Contributing

## Conformance

The test suite includes the request vectors from [Appendix B](https://www.rfc-editor.org/rfc/rfc9421#appendix-B) of RFC 9421:

- Signature bases are compared byte for byte with the strings printed in the RFC.
- The RFC's signature values are verified with the RFC's keys.
- The deterministic `hmac-sha256` and `ed25519` vectors reproduce the exact `Signature-Input` and `Signature` fields.

To run the tests and benchmarks:

```sh
go test ./...
go test -bench . ./...
```
