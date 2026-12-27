# Pinned RGB v0.12 RGB20 issuer

`RGB20-FNA.issuer.b64` is the Base64 encoding of the binary
`examples/RGB20-FNA.issuer` fixture shipped by the pinned
`rgb-runtime 0.12.0-rc.3` crate.

- Upstream repository: <https://github.com/RGB-WG/rgb>
- Upstream crate license: Apache-2.0
- Decoded size: 6,160 bytes
- Decoded SHA-256: `98fc1890d8514c27ca1fb50337c77644d72a57079b17c5f86a0c85621a953449`
- Canonical Codex ID: `7C15w3W1-L0T~zXw-Aeh5~kV-Zquz729-HXQFKQW-_5lX9O8#heavy-cactus-quiet`

VOUT's Explore issuance path uses this fixed generic RGB20 definition, checking
both the decoded SHA-256 and Codex ID before use. It creates a new user-defined
NIA contract; this file is not an existing token, registry endorsement, or proof
of compatibility with an external wallet. The same bytes remain the adapter's
deterministic regression fixture. Issuance requires an authenticated owner,
a confirmed unspent genesis seal, a durable reservation and isolated SDK state.
