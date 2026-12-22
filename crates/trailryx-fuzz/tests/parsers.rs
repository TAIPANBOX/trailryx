//! The suite: every parser in the workspace that reads bytes somebody else wrote.
//!
//! A parser here is not a convenience. Each one is a place where the process takes
//! input from outside its own trust boundary: an agent's telemetry, a timestamp
//! authority's answer, an object fetched from a bucket, a pack handed to a verifier.
//! Somebody who wants this store to lose records will send it bytes, and the first
//! thing those bytes reach is one of these functions.
//!
//! The property is the same for every one of them and deliberately weak: **whatever
//! the input, return.** No panic, no hang. A parser that refuses everything would
//! pass this suite and fail the oracle tests, which is the right division of labour.

use trailryx_fuzz::{Report, Target, run};
use trailryx_record::{
    AgentId, Algorithms, Basis, EventType, Hash, MapperVersion, Outcome, Record, RecordId, RunId,
    SegmentId, Severity, ShardIx, TenantId, Timestamp, Untrusted,
};
use trailryx_sim::{Rng, SimRng};

/// A real record, so the corpus for the wire format is something the wire format
/// accepts. Five targets started out with corpora made of zero bytes, and the
/// acceptance counter caught it: they were exercising the first rejection and
/// nothing else.
fn record() -> Record {
    Record {
        id: RecordId(1),
        tenant: TenantId::parse("acme").expect("a tenant"),
        shard: ShardIx(0),
        agent_id: AgentId::parse("agent://acme.example/support").expect("an agent"),
        run_id: RunId::parse("run-1").expect("a run"),
        parent_run_id: None,
        on_behalf_of: Vec::new(),
        occurred_at: Untrusted::new(Timestamp(1_000)),
        decided_at: None,
        recorded_at: Timestamp(1_000),
        knowledge_as_of: None,
        clock_skew_nanos: None,
        event_type: EventType::ModelCall,
        severity: Severity::Info,
        basis: Basis::default(),
        caused_by: Vec::new(),
        outcome: Outcome::default(),
        payload: None,
        seq: 0,
        prev_hash: Hash::ZERO,
        segment_id: SegmentId(1),
        algorithms: Algorithms::default(),
        mapper: MapperVersion(1),
    }
}

/// A record with every optional field there or not, and numbers of every length.
fn any_record(rng: &mut SimRng) -> Record {
    use trailryx_record::{
        DelegationProof, ErrorCode, IssuerId, KeyThumbprint, ModelId, PayloadClass, PayloadRef,
        PolicyVersion, PrincipalId, SigAlg, TokenId, ToolName, Verdict,
    };
    fn pick<T: Copy>(rng: &mut SimRng, from: &[T]) -> T {
        from[(rng.next_u64() % from.len() as u64) as usize]
    }
    fn some<T>(rng: &mut SimRng, value: impl FnOnce(&mut SimRng) -> T) -> Option<T> {
        (rng.next_u64() & 1 == 1).then(|| value(rng))
    }
    let number = |rng: &mut SimRng| rng.next_u64() >> (rng.next_u64() % 64);
    let hash = |rng: &mut SimRng| Hash([0u8; 48].map(|_| rng.next_u64() as u8));
    let who = |n: u64| {
        (0..n % 3)
            .map(|i| PrincipalId::parse(format!("user://acme.example/{i}")).expect("a principal"))
            .collect::<Vec<_>>()
    };
    let mut r = record();
    r.id = RecordId((u128::from(rng.next_u64()) << 64) | u128::from(rng.next_u64()));
    r.shard = ShardIx(rng.next_u64() as u16);
    r.agent_id = AgentId::parse(format!("agent://acme.example/{}", number(rng))).expect("an agent");
    r.run_id = RunId::parse(format!("run-{}", number(rng))).expect("a run");
    r.parent_run_id = some(rng, |_| RunId::parse("run-0").expect("a run"));
    r.on_behalf_of = who(rng.next_u64());
    r.occurred_at = Untrusted::new(Timestamp(number(rng)));
    r.decided_at = some(rng, |rng| Untrusted::new(Timestamp(number(rng))));
    r.recorded_at = Timestamp(number(rng));
    r.knowledge_as_of = some(rng, |rng| Timestamp(number(rng)));
    r.clock_skew_nanos = some(rng, number);
    r.event_type = pick(rng, EventType::ALL);
    r.severity = pick(rng, Severity::ALL);
    r.basis = Basis {
        policy_version: some(rng, |_| PolicyVersion::parse("p-7").expect("a policy")),
        budget_remaining_micros: some(rng, |rng| number(rng) as i64),
        memory_ref: some(rng, hash),
        model: some(rng, |_| ModelId::parse("a-model").expect("a model")),
        temperature_milli: some(rng, |rng| rng.next_u64() as u16),
        max_tokens: some(rng, |rng| rng.next_u64() as u32),
        prompt_hash: some(rng, hash),
        tool_manifest: (0..rng.next_u64() % 3)
            .map(|i| ToolName::parse(format!("tool-{i}")).expect("a tool"))
            .collect(),
        identity_chain: who(rng.next_u64()),
        delegation_proof: some(rng, |rng| DelegationProof {
            jti: TokenId::parse("jti-1").expect("a token"),
            jkt: KeyThumbprint::parse("thumbprint").expect("a thumbprint"),
            iss: IssuerId::parse("https://issuer.example").expect("an issuer"),
            exp: Timestamp(number(rng)),
        }),
    };
    r.caused_by = (0..rng.next_u64() % 3)
        .map(|_| RecordId(u128::from(rng.next_u64())))
        .collect();
    r.outcome = Outcome {
        verdict: some(rng, |rng| pick(rng, Verdict::ALL)),
        error: some(rng, |rng| pick(rng, ErrorCode::ALL)),
        latency_micros: some(rng, number),
        tokens_in: some(rng, |rng| rng.next_u64() as u32),
        tokens_out: some(rng, |rng| rng.next_u64() as u32),
        cost_micros: some(rng, |rng| number(rng) as i64),
    };
    r.payload = some(rng, |rng| PayloadRef {
        hash: hash(rng),
        size_bytes: number(rng),
        class: pick(rng, PayloadClass::ALL),
        key_id: hash(rng),
    });
    r.seq = number(rng);
    r.prev_hash = hash(rng);
    r.segment_id = SegmentId(number(rng));
    r.algorithms.signature = pick(rng, SigAlg::ALL);
    r.mapper = MapperVersion(rng.next_u64() as _);
    r
}

/// The offline verifier walks a record by a transcription of the journal's writing
/// order. Here the two are the real ones: what the journal writes, in either body
/// version, the verifier reads as the same record, and bytes the journal's own reader
/// takes, the verifier takes too.
#[test]
fn the_verifier_reads_a_record_as_the_journal_wrote_it() {
    use trailryx_journal::wire::{decode_record_at, encode_record};
    use trailryx_verify::record::fields;
    let mut rng = SimRng::new(58);
    let (mut first, mut altered) = (0, 0);
    for _ in 0..4_000 {
        let r = any_record(&mut rng);
        let bytes = encode_record(&r);
        let mut bodies = vec![(2, bytes.clone())];
        if r.basis.delegation_proof.is_none() {
            // The first body version is the second without its last, absent, field.
            bodies.push((1, bytes[..bytes.len() - 1].to_vec()));
            first += 1;
        }
        for (version, body) in bodies {
            assert_eq!(decode_record_at(&body, version).as_ref(), Ok(&r));
            let f = fields(&body).expect("the verifier reads what the journal wrote");
            assert_eq!(
                (f.id, f.recorded_at, f.seq),
                (r.id.0, r.recorded_at.as_nanos(), r.seq)
            );
            assert_eq!(
                (f.agent_id.as_str(), f.run_id.as_str()),
                (r.agent_id.as_str(), r.run_id.as_str())
            );
            assert_eq!(
                (f.tenant.as_str(), f.shard, f.segment_id, f.prev_hash),
                (
                    r.tenant.as_str(),
                    u64::from(r.shard.0),
                    r.segment_id.0,
                    r.prev_hash.0
                )
            );
            for _ in 0..8 {
                let mut b = body.clone();
                let at = (rng.next_u64() % b.len() as u64) as usize;
                b[at] = rng.next_u64() as u8;
                if decode_record_at(&b, version).is_ok() {
                    altered += 1;
                    assert!(
                        fields(&b).is_ok(),
                        "the journal reads byte {at} and it does not"
                    );
                }
            }
        }
    }
    assert!(first > 1_000 && altered > 1_000, "{first} {altered}");
}

fn manifest() -> trailryx_index::SegmentManifest {
    use trailryx_index::completeness::Dimension;
    trailryx_index::SegmentManifest {
        format_version: 1,
        segment: SegmentId(1),
        shard: ShardIx(0),
        records: 2,
        history_root: Hash([7u8; 48]),
        index_roots: Dimension::ALL
            .iter()
            .map(|d| (*d, Hash([9u8; 48])))
            .collect(),
        chain_before: Hash::ZERO,
        chain_after: Hash([2u8; 48]),
        first_recorded_at: Timestamp(1),
        last_recorded_at: Timestamp(9),
        algorithms: Algorithms::default(),
    }
}

/// Enough cases to be worth running in the gate on every push. The long run is the
/// same suite with a bigger number, which is what `TRAILRYX_FUZZ_CASES` is for.
fn cases() -> u64 {
    std::env::var("TRAILRYX_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300)
}

fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "json::validate",
            corpus: vec![
                br#"{"a":1,"b":[true,null,"x"],"c":{"d":1.5e3}}"#.to_vec(),
                br#"[1,2,3]"#.to_vec(),
                br#""a string with A escapes""#.to_vec(),
            ],
            run: |bytes| {
                trailryx_json::validate(bytes, trailryx_json::Limits::default(), 1).is_ok()
            },
        },
        Target {
            name: "json::Framer",
            corpus: vec![b"{\"a\":1}\n{\"b\":2}\n".to_vec(), b"{}\n".to_vec()],
            run: |bytes| {
                let mut framer = trailryx_json::Framer::new(trailryx_json::Limits::default());
                framer.push(bytes, |_line| Ok(())).is_ok()
            },
        },
        Target {
            name: "otlp::decode_trace_request",
            corpus: vec![Vec::new(), vec![0x0a, 0x02, 0x08, 0x01], vec![0x0a, 0x00]],
            run: |bytes| {
                trailryx_otlp::otlp::decode_trace_request(
                    bytes,
                    trailryx_otlp::otlp::Limits::default(),
                )
                .is_ok()
            },
        },
        Target {
            name: "asn1::Reader",
            corpus: vec![
                vec![0x30, 0x03, 0x02, 0x01, 0x2a],
                vec![0x02, 0x01, 0x01],
                vec![0x30, 0x80],
            ],
            run: |bytes| {
                let mut der = trailryx_asn1::Der::new(bytes);
                // Walked the way a real caller does, until it refuses.
                let mut any = false;
                while der.take_any().is_ok() {
                    any = true;
                }
                any
            },
        },
        Target {
            name: "verify::tsp::read",
            corpus: vec![der_token()],
            run: |bytes| trailryx_verify::tsp::read(bytes).is_ok(),
        },
        Target {
            name: "http::parse_response",
            corpus: vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc".to_vec(),
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
                    .to_vec(),
                b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec(),
            ],
            run: |bytes| trailryx_http::parse_response(bytes, 1 << 16).is_ok(),
        },
        Target {
            name: "journal::wire::decode_record",
            corpus: vec![trailryx_journal::wire::encode_record(&record())],
            run: |bytes| trailryx_journal::wire::decode_record(bytes).is_ok(),
        },
        Target {
            name: "store::cold::decode_body",
            corpus: vec![
                trailryx_store::cold::encode_body(&[b"one".to_vec(), b"two".to_vec()]),
                trailryx_store::cold::encode_body(&[]),
            ],
            run: |bytes| trailryx_store::cold::decode_body(bytes).is_ok(),
        },
        Target {
            name: "store::cold::decode_envelope",
            corpus: vec![trailryx_store::cold::encode_envelope(
                &Hash([3u8; 48]),
                &manifest(),
            )],
            run: |bytes| trailryx_store::cold::decode_envelope(bytes).is_ok(),
        },
        Target {
            name: "store::evidence::decode_manifest",
            corpus: vec![trailryx_store::evidence::encode_manifest(&manifest())],
            run: |bytes| trailryx_store::evidence::decode_manifest(bytes).is_some(),
        },
        Target {
            name: "verify::Pack",
            corpus: vec![b"TRAILRYX".to_vec(), vec![0; 64]],
            run: |bytes| trailryx_verify::Pack::parse(bytes).is_ok(),
        },
        Target {
            name: "azure::base64_decode",
            corpus: vec![b"Zm9vYmFy".to_vec(), b"Zm8=".to_vec(), b"====".to_vec()],
            run: |bytes| {
                std::str::from_utf8(bytes)
                    .ok()
                    .and_then(trailryx_azure::sharedkey::base64_decode)
                    .is_some()
            },
        },
        Target {
            name: "verify::p256::verify",
            corpus: vec![p256_case()],
            run: |bytes| {
                // A public key, a signature, and the message is the rest.
                if bytes.len() < 129 {
                    return false;
                }
                let (key, rest) = bytes.split_at(65);
                let (sig, msg) = rest.split_at(64);
                let ok = trailryx_verify::p256::verify(key, msg, sig).is_ok();
                // The property that matters more than not panicking: nothing but
                // the exact bytes a signer produced verifies.
                assert!(!ok || bytes == p256_case(), "a mutated signature verified");
                ok
            },
        },
        Target {
            name: "ingest::agent_token::verify",
            corpus: vec![agent_presentation()],
            run: |bytes| {
                use trailryx_ingest::agent_token::{self, KeySet, Policy, ReplayCache, Request};
                // A token and its proof, one line each, as two header fields
                // would carry them.
                let Ok(text) = std::str::from_utf8(bytes) else {
                    return false;
                };
                let (token, proof) = text.split_once('\n').unwrap_or((text, ""));
                let policy = Policy {
                    keys: KeySet::from_jwks(AGENT_JWKS.as_bytes()).expect("a key set"),
                    issuer: "https://vouchryx.acme.example".to_owned(),
                    audience: "https://tokenfuse.acme.example".to_owned(),
                };
                let request = Request {
                    token,
                    proof: (!proof.is_empty()).then_some(proof),
                    method: "POST",
                    url: "https://tokenfuse.acme.example/v1/messages",
                    now: 1_800_000_000,
                };
                let ok = agent_token::verify(
                    &policy,
                    &request,
                    &mut ReplayCache::new(16),
                    &|_, _, _| false,
                )
                .is_ok();
                assert!(
                    !ok || bytes == agent_presentation(),
                    "a mutated token or proof verified"
                );
                ok
            },
        },
        Target {
            name: "ingest::agent_token::KeySet",
            corpus: vec![AGENT_JWKS.as_bytes().to_vec()],
            run: |bytes| trailryx_ingest::agent_token::KeySet::from_jwks(bytes).is_ok(),
        },
        Target {
            name: "s3::xml",
            corpus: vec![
                b"<ListBucketResult><Contents><Key>a</Key></Contents></ListBucketResult>".to_vec(),
                b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
            ],
            run: |bytes| {
                let Ok(text) = std::str::from_utf8(bytes) else {
                    return false;
                };
                let mut found = trailryx_s3::xml::text_of(text, "Key").is_some();
                for block in trailryx_s3::xml::blocks(text, "Contents") {
                    found |= trailryx_s3::xml::text_of(block, "Key").is_some();
                }
                found
            },
        },
    ]
}

/// Wycheproof's ECDSA P-256 case 1, a plain valid signature, laid out the way
/// the target above reads it: key, then signature, then message.
fn p256_case() -> Vec<u8> {
    let hex = concat!(
        "042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838",
        "c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
        "2ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18",
        "4cd60b855d442f5b3c7b11eb6c4e0ae7525fe710fab9aa7c77a67f79e6fadd76",
        "313233343030",
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The issuer keys of the estate's shared agent-token table (public halves,
/// TEST-ONLY), which `crates/trailryx-ingest/tests/vectors/` vendors.
const AGENT_JWKS: &str = r#"{"keys":[{"kid":"v-1","kty":"EC","crv":"P-256","x":"gMC-krcdA4Sf3PAKbQmV7932Yz-ld_OaQOFkiJjoMD8","y":"iLBNXvD8azso5GnNU_MKdpOyxYxLkJ0yzgkCME9Ijzk"},{"kid":"v-2","kty":"EC","crv":"P-256","x":"wUWcuRk-nomNkMBd3GAPtQyLLpwIppaRga1Ydaxevls","y":"YtwdBh4Ae2Im291EgS98KlXY7Mo7YGQuC-Uv-YYFLXs"}]}"#;

/// The first case of that table, a good token and its holder's proof, as one
/// token line and one proof line.
fn agent_presentation() -> Vec<u8> {
    use std::sync::OnceLock;
    static CASE: OnceLock<Vec<u8>> = OnceLock::new();
    CASE.get_or_init(|| {
        let table = include_str!("../../trailryx-ingest/tests/vectors/agent-token-vectors.json");
        let member = |name: &str| -> String {
            let at = table.find(&format!("\"{name}\": \"")).expect("a member") + name.len() + 5;
            table[at..at + table[at..].find('"').expect("a closing quote")].to_owned()
        };
        format!("{}\n{}", member("jws"), member("dpop")).into_bytes()
    })
    .clone()
}

/// The suite, at the size the gate runs it.
///
/// A failure prints the seed and the case, so reproducing it is a command rather
/// than an archaeology exercise.
#[test]
fn no_parser_panics_on_anything() {
    let report: Report = run(&targets(), 20260731, cases());
    assert!(
        report.failures.is_empty(),
        "{} of {} cases panicked:\n{}",
        report.failures.len(),
        report.cases,
        report
            .failures
            .iter()
            .map(|f| format!("  {}", f.reproduce()))
            .collect::<Vec<_>>()
            .join("\n")
    );
    // A suite that ran nothing passes vacuously, which is the failure mode of every
    // test harness that stops finding its own inputs.
    assert!(report.targets >= 16, "targets: {}", report.targets);
    assert!(report.cases >= 16 * 300, "cases: {}", report.cases);

    // The measurement that keeps this suite honest. Random bytes die at byte one,
    // so if nothing is accepted anywhere, the mutations are not reaching past the
    // first check and the run proves only that a rejection does not panic.
    let reaching: Vec<&(&str, u64)> = report.accepted.iter().filter(|(_, n)| *n > 0).collect();
    println!("accepted per target: {:?}", report.accepted);
    // Fourteen of the sixteen reach past the first check. The two that do not are
    // `verify::tsp::read` and `verify::Pack`, whose valid inputs are a real CMS
    // token and a real evidence pack: one needs an authority and the other needs
    // the trees that only exist at sealing time. Both are exercised for their
    // rejection path, which is worth something and is not the same thing, and this
    // number is here so that fact stays visible rather than being discovered later.
    assert!(
        reaching.len() >= 14,
        "only {} of {} targets ever accepted an input, so this suite is testing \
         first rejections rather than parsers: {:?}",
        reaching.len(),
        report.targets,
        report.accepted
    );
}

/// A second seed, because one seed is one path through the generator and the point
/// of seeding is that another is a different path rather than a different day.
#[test]
fn a_second_seed_finds_nothing_either() {
    let report = run(&targets(), 7, cases() / 2);
    assert!(
        report.failures.is_empty(),
        "{}",
        report
            .failures
            .iter()
            .map(Failure::reproduce)
            .collect::<Vec<_>>()
            .join("\n")
    );
}

use trailryx_fuzz::Failure;

/// A DER structure shaped like a timestamp token: nested sequences, an integer, an
/// octet string. Not a token any authority would issue, and that is the point: it
/// has to be valid enough that the reader walks into it rather than refusing at the
/// first tag, which is where the interesting failures live.
fn der_token() -> Vec<u8> {
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if contents.len() < 128 {
            out.push(contents.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(contents);
        out
    }
    let imprint = tlv(0x04, &[7u8; 48]);
    let algorithm = tlv(
        0x30,
        &tlv(
            0x06,
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
        ),
    );
    let message = tlv(0x30, &[algorithm.clone(), imprint].concat());
    let info = tlv(
        0x30,
        &[
            tlv(0x02, &[1]),
            tlv(0x06, &[0x2a, 0x03]),
            message,
            tlv(0x02, &[42]),
            tlv(0x18, b"20260731120000Z"),
        ]
        .concat(),
    );
    tlv(0x30, &[tlv(0x06, &[0x2a, 0x04]), tlv(0xa0, &info)].concat())
}
