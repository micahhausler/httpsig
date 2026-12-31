# httpsig

[![Go Reference](https://pkg.go.dev/badge/github.com/micahhausler/httpsig.svg)](https://pkg.go.dev/github.com/micahhausler/httpsig)

*Go packages that sign and verify HTTP requests with HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)).*

`httpsig` signs the parts of a request you choose, such as its method, URL, headers, and body, from an `http.Client`.
On the server, `http.Handler` middleware verifies the signature and passes the handler the identity behind the key.
Programs that need more control can call the lower-level sign, parse, and verify functions.
The packages cover requests only, and don't support signed responses or the RFC's `Accept-Signature` field.

What the packages take care of:

- **Request bodies.** The client signs a digest of the body, and the server rejects a body that doesn't match its digest or whose digest isn't signed.
- **Algorithm confusion.** The algorithm always comes from the verifier's key, and a signature that names a different one is rejected.
- **Tested against the RFC.** The test suite includes the request vectors from [Appendix B](https://www.rfc-editor.org/rfc/rfc9421#appendix-B) of RFC 9421.

## Packages

| Package | Use |
| --- | --- |
| [`client`](https://pkg.go.dev/github.com/micahhausler/httpsig/client) | Signs outgoing requests, as an `http.RoundTripper` |
| [`server`](https://pkg.go.dev/github.com/micahhausler/httpsig/server) | Verifies incoming requests, as middleware |
| [`sigconfig`](https://pkg.go.dev/github.com/micahhausler/httpsig/sigconfig) | Client and server settings, which can be loaded from JSON or YAML |
| [`keyscope`](https://pkg.go.dev/github.com/micahhausler/httpsig/keyscope) | Derives HMAC keys limited to a scope such as a day or region, as AWS SigV4 does, so a verifier never holds the long-term secret |
| [`httpsig`](https://pkg.go.dev/github.com/micahhausler/httpsig) | Lower-level sign, parse, and verify functions |
| [`contentdigest`](https://pkg.go.dev/github.com/micahhausler/httpsig/contentdigest) | Body digests, for programs that use `httpsig` directly |

## Examples

These examples use the `httpsig` package directly.
The [`client` and `server`](#client-and-server) packages do the same work from configuration.

### Signing

```go
signer, err := httpsig.NewSigner(httpsig.ECDSAP384SHA384, privateKey)
if err != nil {
	return err
}
err = httpsig.Sign(req, signer, httpsig.SignOptions{
	Components: []httpsig.Component{
		{Name: "@method"}, {Name: "@target-uri"}, {Name: "content-digest"},
	},
	KeyID: "my-key",
})
```

Components are the parts of the request the signature covers.
`content-digest` covers the body, and [that field](#content-digest) has to be set before signing.

`Sign` adds the `Signature-Input` and `Signature` fields to the request, and keeps any signatures already there.

### Verifying

```go
sigs, err := httpsig.ParseSignatures(req, nil)
if err != nil {
	return err
}
policy := httpsig.Policy{
	RequiredComponents: []httpsig.Component{
		{Name: "@method"}, {Name: "@target-uri"}, {Name: "content-digest"},
	},
	MaxAge: 5 * time.Minute,
}
for _, sig := range sigs {
	verifier, err := lookupKey(sig.KeyID()) // Your own lookup, using httpsig.NewVerifier.
	if err != nil {
		continue
	}
	if err := sig.Verify(verifier, policy); err == nil {
		return nil // Verified.
	}
}
return errors.New("no valid signature")
```

`KeyID` and the other values read from a signature are unverified until `Verify` succeeds.

One valid signature from an expected key is enough to accept a request.
Anyone can add a signature to a request, so a server that requires every signature to be valid can be made to reject good requests.

A `*SyntaxError` means the request or signature is malformed, and servers usually answer it with 400.
A `*VerificationError` means the signature isn't valid for the request, key, or policy, and the usual answer is 401.

## Content-Digest

The `httpsig` package never reads a body.
A signature that covers `content-digest` protects only the value of the `Content-Digest` field ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)), and the `contentdigest` package ties that value to the body.

The signing side sets the field before it calls `Sign`:

```go
value, err := contentdigest.Value(contentdigest.SHA256, body)
if err != nil {
	return err
}
req.Header.Set("Content-Digest", value)
```

The verifying side checks the body in addition to calling `sig.Verify`:

```go
err := contentdigest.Verify(req.Header.Values("Content-Digest"), body, contentdigest.Supported())
```

A server that skips this check accepts any body, and the signature still verifies.
The `client` and `server` packages do both steps.

## Client and server

The client's signing profile lists the components to sign, and the server's verify policy lists the components a signature must cover.
The two are configured separately, and the profile has to list at least what the policy requires.
Both can live in a config file, where component names are quoted as they are in the `Signature-Input` field:

```yaml
# profile.yaml, on the client
components:
  - '"@method"'
  - '"@authority"'
  - '"@path"'
  - '"@query"'
keyId: my-key
ttl: 30s
```

```yaml
# policy.yaml, on the server
components:
  - '"@method"'
  - '"@authority"'
  - '"@path"'
  - '"@query"'
maxAge: 5m
algorithms: [ecdsa-p384-sha384]
```

These load into `sigconfig.SigningProfile` and `sigconfig.VerifyPolicy`, which have JSON tags.
For YAML, use a decoder that honors those tags, such as [`sigs.k8s.io/yaml`](https://pkg.go.dev/sigs.k8s.io/yaml).

Neither file lists the body.
By default, the client adds and signs a digest when a request has a body, and the server rejects a body without one, so one profile works for both a GET and a POST.

The client wraps an `http.Client` transport:

```go
transport, err := client.NewTransport(nil, signer, profile)
if err != nil {
	return err
}
httpClient := &http.Client{Transport: transport} // Signs every request.
```

The server wraps a handler, and your key lookup returns the identity that goes with each key:

```go
keys := server.KeyDirectoryFunc[User](
	func(r *http.Request, sig *httpsig.Signature) (httpsig.Verifier, User, error) {
		return lookupUser(sig.KeyID()) // Your own lookup.
	})
middleware, err := server.New(keys, policy)
if err != nil {
	return err
}
mux.Handle("/", middleware.Wrap(handler))
```

The handler reads that identity from the request:

```go
verified, ok := server.FromRequest[User](r) // verified.Identity is the User.
```

## Algorithms

| Name | Key types |
| --- | --- |
| `ecdsa-p384-sha384` | `*ecdsa.PrivateKey`, `*ecdsa.PublicKey` |
| `ecdsa-p256-sha256` | `*ecdsa.PrivateKey`, `*ecdsa.PublicKey` |
| `rsa-pss-sha512` | `*rsa.PrivateKey`, `*rsa.PublicKey` |
| `rsa-v1_5-sha256` | `*rsa.PrivateKey`, `*rsa.PublicKey` |
| `ed25519` | `ed25519.PrivateKey`, `ed25519.PublicKey` |
| `hmac-sha256` | `[]byte` |

JSON Web Signature algorithms aren't supported.
`Content-Digest` supports `sha-256` and `sha-512`.

## Security

- **Coverage.** A policy with no components accepts a signature no matter what it covers, so list every part the handler relies on.
- **Replay.** A captured request can be sent again until its signature expires or is older than the policy's `MaxAge`. An application that can't accept a repeat has to track nonces itself.
- **Redirects.** The client signs for any host by default, including one a server redirects it to. With `Authorities` set in the profile, it refuses to send to other hosts.
- **Proxies.** Behind a proxy that terminates TLS, set `Scheme` and `Authority` to the values clients use, in the policy or in `httpsig.ParseOptions`, or valid signatures can fail. `X-Forwarded-*` headers are never trusted.

## License

[Apache-2.0](LICENSE)
