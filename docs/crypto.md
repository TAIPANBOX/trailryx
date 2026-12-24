# Cryptography and keys

Part of the [Trailryx README](../README.md).

## The cipher, the provider and the keys

### Three states, not two, once the cipher is real

The seam asks one question, `is_validated()`, and until today the answer was always
`false` because the only implementation in the tree was `Sha384Ctr`, a stand-in built
out of a hash. Now there are three states worth telling apart, and only the middle
one is new:

- **A hand-rolled stand-in.** Never in a deployment. `Vault::new` refuses it and
  always did.
- **A real cipher without the certificate.** `trailryx-crypto-aws` built without the
  `fips` feature is AES-256-GCM from AWS-LC: reviewed, deployed everywhere, and not
  the validated module. It reports `false`, because the certificate is part of what
  an auditor buys, and a deployment that does not need one reaches it through
  `Vault::unvalidated` knowingly.
- **The validated module.** The same crate with `fips`, which links AWS-LC's FIPS
  140-3 build and reports `true`.

The distinction is the whole point of the seam. A provider that answered `true`
because the algorithm name was right would be worse than the stand-in it replaced.

### The cryptographic provider

The second exception is the cryptographic provider, and it is the reason the policy
was written down. The AEAD seam used to hold only an unvalidated stand-in, which
`Vault::new` refuses, so crypto-erasure, the thing this store is bought for, did not
run in a deployment at all. `trailryx-crypto-aws` closes that with AES-256-GCM from
AWS-LC, performs the hybrid key exchange this format has carried an identifier for
since day one, and carries the TLS answer with it because `rustls` uses the same
backend. One dependency, three open questions, in an adapter crate that the core builds
and tests without.

### TLS prefers the post-quantum hybrid, and the order is written in code

Both TLS endpoints here, the outbound HTTP client (`--features tls`) and the
federation transport on both of its ends, offer the same key exchange groups in the
same order: **X25519MLKEM768, then X25519, then P-256**. The hybrid comes first because
traffic recorded today can be decrypted whenever its recorder gets the means, which is
the same argument that made the payload KEM hybrid. The two classical groups follow,
so a peer with no post-quantum support still connects.

The order used to be left to rustls, which puts the hybrid first only when its
`prefer-post-quantum` feature is on. Nothing in this workspace turned it on, so the
client offered X25519 first and, since a TLS 1.3 server takes the first group on the
client's list that it supports, never negotiated the hybrid even with a server that
had it. The list now lives in one place, `trailryx_http::KEY_EXCHANGE_GROUPS`, and
the federation transport imports it. tonic builds its TLS from the process-wide rustls
provider, so the federation transport installs this one as that default, and
`serve` and `GrpcPeer::connect` refuse to run if something else in the process
installed a different provider first.

What holds it: handshake tests against a real rustls peer on loopback, one per
endpoint, each checking that a peer offering the hybrid gets it and that a peer
offering only X25519 still connects over X25519. What they do not cover: a TLS 1.2
peer gets a classical group, because the hybrid exists only in TLS 1.3, and a client
that puts X25519 ahead of the hybrid on its own list gets X25519 from our server,
because the server follows the client's order. P-384 is no longer offered.

### The KEM, and what it was until 7 August 2026

The identifier `x25519-ml-kem-768` names a hybrid and, until that date, nothing
performed one. The ML-KEM-768 half existed and was called by nothing outside its own
tests; there was no X25519 in the workspace at all; and payload key wrapping went
through `KeyProvider::wrap`, which had no key exchange in it and whose every
implementation was a fake. The crate's own module documentation said so, in those
terms. This page and `CLAUDE.md` said the opposite, in the present tense.

What is there now, and both halves come from AWS-LC so that no second cryptographic
supplier arrives for the sake of one curve:

- **X25519**, from `aws-lc-rs`'s `agreement` module, ephemeral on the sending side.
- **ML-KEM-768**, from the same module, which was already here.
- **A combiner, which is the part that is not a free choice.** Concatenating two shared
  secrets and using the result as a key hands an attacker who breaks one half a key
  with a known half, and binds nothing about which ciphertexts produced it. What is
  used instead is the `UniversalCombiner` of
  [draft-irtf-cfrg-hybrid-kems-12](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/),
  `KDF(ss_PQ || ss_T || ct_PQ || ct_T || ek_PQ || ek_T || label)`, whose own claim is
  the one the design needs: secure as long as either component is, with no further
  assumptions on the components. It is the conservative of the two frameworks in that
  draft; the tailored one, and X-Wing with it, drops the post-quantum ciphertext from
  the preimage on the strength of proved properties of ML-KEM-768, which makes it a
  construction to adopt whole or not to cite at all. Instantiated here with
  HKDF-SHA-384 and the label `trailryx.kem.x25519-ml-kem-768.v1`.
- **`HybridKeyProvider`**, which puts it on the wrap path: one encapsulation per
  key-encryption key, the payload key sealed under the secret it produces, and
  destroying the key pair is what makes erasure real. It keeps those key pairs in
  memory and writes them nowhere, so a restart makes every payload the previous
  process wrapped unreadable. That is safe in the direction erasure cares about and
  useless in the direction durability cares about, and it is kept, because a
  custodian that writes nothing down is the only kind whose `destroy` needs no
  argument at all.
- **`PersistedKeyProvider`**, which is the same KEM with the keys kept, and is what a
  deployment runs. One directory, one file per key-encryption key, and a payload
  sealed by one process opens in the next.

### What protects the key files, and what it does not

**A custodian's directory is the whole secret.** Private keys sitting in the clear
beside the sealed segments would mean that anyone who takes the disk takes everything,
and crypto-erasure would become theatre: destroying a key means nothing if somebody
copied it yesterday. A backup, a snapshot, a replica and a stolen laptop are all that
copy.

So `PersistedKeyProvider` **refuses to open without a 32-byte root key it did not
generate**, supplied by the operator from an environment variable, a file, or a secret
manager. Each key file is sealed with AES-256-GCM under a key derived from that root
by HKDF-SHA-384 and bound to the key id. There is deliberately no "make one if it is
missing", because a custodian that mints its own root key and writes it beside the data
is plaintext with extra steps.

Four things follow, and an operator needs all four before deploying this:

- **It protects the offline case, which is the one that happens.** A copied disk, a
  backup, an object-store snapshot, a decommissioned drive: none of them yields a
  payload without the root key.
- **It does not protect against an attacker who has the running process.** They have
  the root key in memory and every key that process can read. Nothing at this layer
  can change that; a key management service can, because the private key then never
  enters this address space.
- **It does not make erasure retroactive.** Destroying a key destroys this custodian's
  copy. A copy somebody took while the key was live is beyond the reach of anything
  here, and the honest statement of what crypto-erasure is includes that sentence.
- **The root key becomes the single point of failure in both directions.** Lose it and
  every payload is unreadable, which is an accidental erasure of the whole store.
  Destroy it deliberately and that is the same operation on purpose, which is a
  capability worth knowing you have.

**Destroying a key is durable before it is reported.** The commit is one atomic rename
of a tombstone over the key file, so the destruction and the removal of the material
happen together, and the answer comes back after the directory is flushed. Measured
with `trailryx-kill custody 25`: 615 destructions reported across 25 `SIGKILL`s, none
undone, and 937 wraps reported, none lost. What that run does not measure, and
[`VALIDATION.md`](../VALIDATION.md) says so beside the number, is the flushing itself: a
kill ends a process and not a kernel, so only a power cut would separate a durable
write from a buffered one. The cost is about 10 ms per key wrapped and per key
destroyed on APFS.

**One limit remains, stated because it is the sort that gets discovered instead.** The
acceptance demo uses neither custodian, because the demo has to reproduce byte for byte
and a real KEM cannot. Persisting the keys does not change that: a fresh key pair per
key id from system entropy is no more reproducible than one held in memory.

The acceptance demo seals its payloads with that cipher now. Its keys stay
deliberately predictable, because the run has to be reproducible, and the eighth step
prints which cipher did the work next to which primitives the records declare. Those
are different questions, and until this week that step answered only the second.
