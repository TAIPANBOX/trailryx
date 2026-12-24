# Erasure, auditors and history

Part of the [Trailryx README](../README.md).

## Erasing one person without breaking the audit trail

<div align="center">

<img src="assets/erasure.svg" alt="A record commits to four fields about its payload and does not contain it: hash, size, class and key id. The payload is sealed under a key of its own, forgetting destroys every key in the subject's row before dropping the row, and none of the four fields moves, so every chain, root and proof still verifies" width="1022">

<sub>The banner is the property the product turns on, and it is a test rather than a claim: seal, prove, erase, prove again.</sub>

</div>

These two usually pull against each other. An audit trail defends itself by
being unchangeable; erasure means changing it. `trailryx-erasure` is where they
stop pulling.

A record commits to its payload by hash, size, class and key id, and does not
contain it. Payloads are encrypted, and erasure destroys the key. None of the
four committed fields change, so **every chain, root and proof issued before an
erasure still verifies after it**, unchanged. That is a test, not a claim: seal,
prove, erase, prove again.

Nothing is deleted. The object-store contract has no delete method and that is
deliberate: the payload surface is the large, replicated, backed-up, often
write-once one, and a design that needs to delete from it fails quietly the
first time a backup is restored. After an erasure the ciphertext is still in
every replica and still unreadable in all of them.

That constraint killed the mechanic the roadmap had planned. It said a payload
whose subject is unknown should be wrapped under a tenant key and re-wrapped
under the subject's key once identified, destroying the old wrapping. But
"destroy the old wrapping" means delete an object, which is exactly what
crypto-erasure exists to avoid needing. Leave it and the tenant key still opens
it. So attribution here re-wraps nothing: an unattributed payload gets a key of
its own belonging to nobody, and attribution adds that key to the subject's set.
The cost is more keys. The benefit is an erasure that survives a restored
backup.

An erasure is itself a record, and it does not name the person. It carries the
subject's key id, which is a hash of an operator-supplied pseudonym: whoever
holds the handle can confirm their erasure happened, and whoever does not learns
nothing. The manifest works the same way, and for a sharper reason. Listing the
destroyed key ids would let anyone with metadata access intersect the manifest
with the records and learn precisely which records belonged to the person who
asked to be forgotten. Each entry is hashed together with the subject's key id
instead.

The cipher and the key generator are the two things this crate does not
implement. They sit behind a trait, the stand-ins answer `false` to
`is_validated()`, and the constructor refuses them. `trailryx-crypto-aws` fills the
trait with AES-256-GCM from AWS-LC, and answers `true` only in the build that links
the FIPS 140-3 module, so the seam still refuses to be told what it wants to hear.

## Handing an auditor something they can check without us

`trailryx-verify` is a separate crate with **no dependencies at all**, not even
on the rest of Trailryx, about 6,500 lines including its tests. It reads an
evidence pack and says whether it holds. Part of that is ECDSA P-256 with its own
SHA-256, which no pack is signed with: the ingest door checks agents' tokens with
it, and keeping it here is what lets the door do that without a cryptography
crate. Nothing in the pack verifier calls it. It exists because the question an
auditor actually asks is not "is your code good" but "who checked it", and the
answer has to be something they can run.

It has its own SHA-384. Sharing ours would mean a bug in the hash produces a
wrong root and a verifier that cheerfully agrees. Two implementations by one
author are not an independent audit and the crate says so: they mean the same
mistake has to be made twice and still match the published NIST vectors. The
format notes are written down so a third implementation by somebody else is a
day's work.

The pack carries the record bytes as the journal wrote them, and the segment
manifests. Nothing else. No chain links, no index keys, no extracted fields:
a value the pack states is a value the pack can lie about, so every one of them
is derived instead. The verifier recomputes the chain from each record's own
bytes, the history tree from those links, **each index by sorting the records
itself**, the segment manifest roots, the shard roots and the store root.

Nothing in the file goes unread either. A pack has one header, one signature and
nothing after its end, and a record has one spelling and stops where its last field
does; until 22 December 2026 a pack could carry bytes past any of those and still say
VERIFIED. Both verifiers, this one and the Python one, are now judged by a reference
model that writes random packs, breaks them, covers the fault the way a careful forger
would and knows from the rules which checks have to fire.

That index rebuild discharges something the store had been assuming about
itself. Inside the store an index is sorted because the code that built it
sorted it, and no completeness proof means anything over an index that is not.
Now other code, sharing nothing, sorts the same records and has to arrive at the
same root.

```
$ trailryx-verify sample.trxevid
[weak] root-signature: the store root carries no signature, so this pack proves
       it is self-consistent and not who published it
7 records in 3 segments
VERIFIED
```

One letter changed in one agent id, in one record. The report, abbreviated:

```
[BROKEN] chain-within-segment: segment 1 ends at cf535f9ad9e774a3 and its records give 390f2d0d24342a46
[BROKEN] history-root: segment 1 declares 65bc99ffc09ea388 and its records give df37aa1511d5219c
[BROKEN] index-root: segment 1 declares 62e86d4c9de176fc for agent_id and its records give 1088ab314e6fa3b3
... five more
NOT VERIFIED
```

Two things it refuses to do. It never drops support for an algorithm, only
marks it weak: the day SHA-384 is retired, every pack issued before that day
must still verify, because evidence with an expiry date is not evidence. And it
never reports a clean bill on a pack that is unsigned or unwitnessed.

## Whose history, and when

Those are two questions, and a signature only answers the first.

**A signature says whose.** The store root is signed with ECDSA P-384 over
SHA-384, one hash across the whole system. The private key never touches this
code: `trailryx-sign` is a seam for a cloud key store or an HSM, and there is
deliberately no implementation of it in the repository. The tests drive OpenSSL
instead, so every signature the verifier accepts was produced by somebody else's
code.

**Verification is ours, and it has to be.** The verifier carries its own P-384:
about 500 lines of modular arithmetic, reduction by binary long division because
that is the version a person can check by eye. Signing handles a private key and
a nonce and belongs behind a validated module; verification handles only public
values, so nothing it does can leak a secret. Without it the one binary an
auditor runs would say "there is a signature, I did not look at it", which
answers a different question from the one they asked.

It is checked against signatures with no shared ancestry: OpenSSL signs twelve
keys, we agree on all twelve and on all thirty-six rejections, and every one of
the 768 bits of a real signature is flipped in turn and must be refused.

**A witness says when.** The publisher chooses the timestamp they sign, so a
history can be reconstructed today, signed today and dated last year, and the
signature will verify perfectly. Only somebody independent saying they saw the
root rules that out. A witness attestation is the same kind of signature over a
different statement, so the verifier learns nothing new to check one, and
several independent witnesses beat one authority.

**An RFC 3161 anchor says the same thing in the form an auditor asks for by
name**, and it is the other half of that answer. A timestamp token from a public
authority is obtainable today, comes from an organisation with a published policy
and a commercial reason not to backdate, and can be checked by anyone with
OpenSSL. `trailryx-anchor` obtains one, verifies its CMS signature against a
**pinned key**, and stores the token in the pack as the exact bytes the authority
delivered.

Where the work is split matters. Full verification needs ASN.1, CMS and RSA, and
none of that belongs in a crate whose value is that it can be read in a sitting,
so it lives outside the verifier. What the verifier does carry is ninety lines
that read the token's own imprint and check it commits to **this** root, because
that is the part an auditor cannot do without the pack. It then says out loud that
it did not check the authority's signature, and prints the command that does:

```
[note]  anchor: "digicert" stamped this root at 1785421800, token 738 bytes, nonce 1031344827
[weak]  anchor-signature: this verifier checked that "digicert"'s token is over this
        root and did not check the authority's signature; verify it with
        `openssl ts -verify` against their published certificate
```

A store must not be the thing that declares its own third-party evidence valid.
What it can do, and what the verifier does, is refuse to let the pack describe
that evidence: a token whose imprint is some other root is **BROKEN**, not a note,
because the pack's own account of it is false.

The trust model is a pinned key on purpose: no chain building, no revocation, no
extended key usage, no validity windows. Pinning decides which key to believe
once, out of band, where a human can look at it, which is what transparency logs
settled on for witnesses. What it costs is stated rather than hidden: this cannot
be pointed at an arbitrary authority and asked to work it out.

The pack section takes **three kinds** of anchor, not one: a timestamp token, a
transparency-log checkpoint, and a signature by a build identity, which is also
where an SLH-DSA epoch anchor will land when there is an audited implementation to
put behind it. Only the first is implemented, and the other two exist in the format
because the design called for three from the start. The first version of that
section carried a nonce and a token, which is the shape of exactly one of them; it
was caught by reading the plan rather than by a test, before a format version had
been spent on it. An anchor of a kind this build cannot read is reported as
**unread**, never as broken: a pack anchored by something newer must not be
condemned by an older verifier.

## Nobody here will tell you that you are compliant

Article 12 of the EU AI Act was due to bite on 2 August 2026 and the Digital Omnibus
on AI moved it to **2 December 2027** for stand-alone Annex III systems, with AI inside
Annex I products following on 2 August 2028. As of July 2026 no JTC 21 document is
cited in the Official Journal. No harmonised standard confers a
presumption of conformity on anybody, for any product. So the obligation arrives
before the instruction manual, which is the whole reason there is a layer for this
and the whole reason it must not overstate itself.

`trailryx-coverage` prints what a pack proves next to what each obligation asks
for, and every obligation gets one of four answers, two of which are no: **shown**,
**not in this pack**, **not addressed**, **operator**. Retention is the clearest of
the last kind: Article 19(1) wants six months and nothing in a pack can show how
long anything was kept.

Every answer is **derived from the verifier's own findings** about a specific pack,
never declared. Nothing is written into a pack either: a pack carrying its own
compliance assertion would be the store describing its own evidence, which is the
failure mode the verifier exists to catch. And the exit code follows the pack's
verdict, not the table, because a table of obligations means nothing about a pack
that does not verify.

The mapping covers the AI Act, **prEN ISO/IEC 24970** (the profile document for AI
system logging, still a draft, so its clauses are quoted nowhere), SR 11-7 and the
SOC 2 criteria. It lists the obligations this store does nothing for, by name,
because a mapping that shows only its wins reads as complete. `docs/compliance.md`
is the long form, including which source each quotation was read from and on what
date.

A pack with a valid signature and no witness still gets a finding, and it is the
one that reads as pedantry until somebody tries it.

```
$ trailryx-verify signed.trxevid
[note] root-signature: es384 by key 9fdfd31ec3a829ef
[note] witness: auditor.example saw this root at 1700000060000000000, key a996cda2b03d5d76
3 records in 1 segments
VERIFIED
```

Change one letter of one agent id and the signature still verifies, because the
publisher did sign that root. What fails is everything underneath it:

```
[BROKEN] chain-within-segment: segment 1 ends at 8abbf52e47c5b4de and its records give c75ec1d1585eed4d
[BROKEN] history-root: ...
[BROKEN] index-root: ... for agent_id ...
```

Change the root instead, so the arithmetic is "fixed up" the way a forger would:

```
[BROKEN] root-signature: the signature over this root does not verify: the arithmetic does not come out
[BROKEN] store-root: the pack declares 1df3f17b71b14e99 and its shards give 1cf3f17b71b14e99
```

## Columns for the tools everyone already has

`trailryx-projection` writes Parquet. Hand-written, like everything else: a
Thrift compact-protocol writer and a restricted Parquet encoder (PLAIN, no
compression, one row group). Hand-writing an interchange format would be a poor
trade if the result were merely Parquet-shaped, so correctness is delegated to
somebody else's reader. The test suite writes a file and has **pyarrow** read
every cell back:

```
pyarrow read 3 rows, 42 columns, 126 cells, all matching
```

Two rules govern what a projection is.

**It is never evidence.** A Parquet file here is derived: delete it and it
rebuilds from the journal, byte for byte. `Projection::provable()` returns
false, as a method rather than as a paragraph, because the temptation is real:
the projection is fast, it is what SQL wants, and its rows look exactly like the
records they came from. Every row carries its `chain_link`, which is what keeps
it useful without making it authoritative: a row traces back to the journal, and
the proof comes from the segment.

**It holds no payload and no free text.** A projection lands in object storage,
gets copied into a lake, replicated, backed up: precisely the surface a key
destruction cannot reach. So every column is a typed field, a validated token,
an enum name or a hash, and a test walks every cell to confirm no value could be
a sentence. `payload_hash` and `payload_key_id` connect a row to its payload;
the payload stays behind its key, where erasure can still find it.

Timestamps are nanoseconds, in columns named `_nanos`. They are plain 64-bit
integers with no Parquet timestamp annotation, so a reader sees a count, not a
time. No Parquet converted type carries nanosecond precision, and an export that
rounds a timestamp on the way out is not the lossless export the roadmap asked for.
