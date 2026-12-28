// SPDX-License-Identifier: GPL-3.0-or-later
use crate::quic::testing::{crypto, frames, seal};
use crate::*;
use std::sync::Arc;

const KEY: [u8; 16] = *b"0123456789abcdef";

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u32> = text.chars().filter_map(|c| c.to_digit(16)).collect();
    digits.chunks(2).map(|c| (c[0] << 4 | c[1]) as u8).collect()
}

fn list(text: &str) -> BlockList {
    let mut parser = ListParser::new(KEY, &is_public_suffix);
    parser.feed(text.as_bytes());
    parser.finish()
}

fn site(name: &str) -> Domain {
    Domain::from_user(name, &is_public_suffix).unwrap()
}

/// A query with one question. `edns` adds an OPT record with the DO bit.
fn query(name: &str, qtype: u16, edns: bool) -> Vec<u8> {
    let mut out = vec![0x12, 0x34, 1, 0x10, 0, 1, 0, 0, 0, 0, 0, edns as u8];
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out.extend(qtype.to_be_bytes());
    out.extend([0, 1]);
    if edns {
        out.extend([0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
    }
    out
}

/// A ClientHello with some other extension of `filler` bytes before the name.
fn hello(name: &str, filler: usize, ech: bool) -> Vec<u8> {
    let mut extensions = vec![0, 51];
    extensions.extend((filler as u16).to_be_bytes());
    extensions.resize(4 + filler, 7);
    let len = name.len() as u16;
    extensions.extend([0, 0]);
    extensions.extend((len + 5).to_be_bytes());
    extensions.extend((len + 3).to_be_bytes());
    extensions.push(0);
    extensions.extend(len.to_be_bytes());
    extensions.extend(name.as_bytes());
    if ech {
        extensions.extend([0xfe, 0x0d, 0, 2, 1, 2]);
    }
    let mut body = vec![3, 3];
    body.resize(34, 9);
    body.extend([0, 0, 2, 0x13, 1, 1, 0]);
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut out = (1 << 24 | body.len() as u32).to_be_bytes().to_vec();
    out.extend(body);
    out
}

fn records(message: &[u8], size: usize) -> Vec<u8> {
    let record = |part: &[u8]| [&[22, 3, 1], &(part.len() as u16).to_be_bytes()[..], part].concat();
    message.chunks(size).flat_map(record).collect()
}

fn name_of(parsed: Parse<tls::Hello>) -> String {
    match parsed {
        Parse::Done(hello) => hello.name.unwrap(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn what_people_type_becomes_a_domain() {
    for (input, name) in [
        ("  https://www.Example.com/path?q=a@b#c ", "example.com"),
        ("*.example.com", "example.com"),
        ("http://user:pw@news.example.co.uk:8080", "news.example.co.uk"),
        ("example.com.", "example.com"),
        ("www.co.uk", "www.co.uk"),
        ("xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
    ] {
        assert_eq!(site(input).as_str(), name);
    }
    use BadDomain::*;
    for (input, error) in [
        ("", Empty),
        ("https://", Empty),
        ("192.168.1.1/admin", IpAddress),
        ("127.1", IpAddress),
        ("2001:db8::1", IpAddress),
        ("https://[::1]:80/", IpAddress),
        ("localhost:3000", Localhost),
        ("a.localhost", Localhost),
        ("com", PublicSuffix),
        ("*.co.uk", PublicSuffix),
        ("münchen.de", NotAscii),
        ("a..com", Invalid),
        ("exa mple.com", Invalid),
        ("mailto:me", Invalid),
    ] {
        assert_eq!(Domain::from_user(input, &is_public_suffix), Err(error), "{input}");
    }
    assert_eq!(Domain::from_user(&"a.".repeat(200), &is_public_suffix), Err(TooLong));
}

#[test]
fn lists_in_all_formats() {
    let list = list(
        "\u{feff}# Title\r\n127.0.0.1 localhost\r\n0.0.0.0 Ads.example.com two.example.com # note\n\
         ! comment\n[Adblock Plus 2.0]\n\nplain.example.org\n*.wild.example.org\n\
         ||adblock.example.net^\n@@||good.adblock.example.net^\n\
         example.com##.banner\n##.banner\n||options.com^$third-party\n||part.com\n||a.com/path^\n\
         http://page.com/bad\n1.2.3.4 redirect.com\ncom\n||co.uk^\ntwo words.com\n/regex/\nlast.example.org",
    );
    assert_eq!(list.counts, Counts { used: 6, skipped: 12, truncated: false });
    assert_eq!(list.len(), 6);
    for name in ["ads.example.com", "x.y.two.example.com", "wild.example.org", "adblock.example.net", "last.example.org"] {
        assert!(list.blocks(name), "{name}");
    }
    for name in ["example.com", "com", "myads.example.com", "good.adblock.example.net", "x.good.adblock.example.net", "page.com", "a.com"] {
        assert!(!list.blocks(name), "{name}");
    }
}

#[test]
fn a_list_can_arrive_in_pieces_and_has_limits() {
    let text = format!("one.example.com\n{}\ntwo.example.com\n", "x".repeat(5000));
    let mut parser = ListParser::new(KEY, &is_public_suffix);
    for byte in text.bytes() {
        assert!(parser.feed(&[byte]));
    }
    let list = parser.finish();
    assert_eq!(list.counts, Counts { used: 2, skipped: 1, truncated: false });
    assert!(list.blocks("two.example.com"));

    let mut parser = ListParser::new(KEY, &is_public_suffix);
    let zeros = vec![0; 1 << 20];
    let fed = (0..200).take_while(|_| parser.feed(&zeros)).count();
    assert_eq!(fed as u64, MAX_LIST_BYTES >> 20);
    assert!(parser.finish().counts.truncated);
}

#[test]
fn the_user_wins_over_lists_and_the_most_specific_entry_wins() {
    let lists = vec![
        ("ads".to_string(), Arc::new(list("ads.com\nshop.example.com\n@@||cdn.bad.com^"))),
        ("malware".to_string(), Arc::new(list("bad.com"))),
    ];
    let rules = Rules::new(
        ["example.com", "deep.ok.example.com", "both.org"].map(site),
        ["ok.example.com", "good.ads.com", "both.org", "dns.google"].map(site),
        lists,
        true,
    );
    use Decision::*;
    for (name, decision) in [
        ("WWW.Example.com.", BlockedByUser("example.com")),
        ("a.ok.example.com", AllowedByUser("ok.example.com")),
        ("x.deep.ok.example.com", BlockedByUser("deep.ok.example.com")),
        ("both.org", AllowedByUser("both.org")),
        ("x.good.ads.com", AllowedByUser("good.ads.com")),
        ("ads.com", BlockedByList("ads")),
        // An exception of one list does not open what another one blocks.
        ("cdn.bad.com", BlockedByList("malware")),
        ("dns.google", AllowedByUser("dns.google")),
        ("abc123.dns.nextdns.io", BlockedEncryptedDns),
        (dns::FIREFOX_CANARY, BlockedEncryptedDns),
        ("notexample.com", NotListed),
        ("", NotListed),
    ] {
        assert_eq!(rules.decide(name), decision, "{name}");
    }
    let rules = Rules::new([], [], vec![], false);
    assert!(rules.decide(dns::FIREFOX_CANARY).is_blocked());
    assert!(!rules.decide("dns.google").is_blocked());
}

#[test]
fn a_blocked_dns_query_gets_an_answer() {
    let refusal = |message: &[u8]| dns::parse_query(message).unwrap().refusal();
    let question = hex("03 777777 07 4578616d706c65 03 636f6d 00");
    let asked = query("www.Example.com", dns::A, true);
    let parsed = dns::parse_query(&asked).unwrap();
    assert_eq!((parsed.id, parsed.name.as_str(), parsed.qtype, parsed.edns), (0x1234, "www.example.com", dns::A, true));
    // The question comes back with its capital letter, which some programs check.
    let expected = [
        hex("1234 8190 0001 0001 0000 0001"),
        question.clone(),
        hex("0001 0001 c00c 0001 0001 0000000a 0004 00000000 00 0029 04d0 0000 8000 0000"),
    ];
    assert_eq!(refusal(&asked), expected.concat());
    let expected = [
        hex("1234 8190 0001 0001 0000 0000"),
        question.clone(),
        hex("001c 0001 c00c 001c 0001 0000000a 0010 00000000000000000000000000000000"),
    ];
    assert_eq!(refusal(&query("www.Example.com", dns::AAAA, false)), expected.concat());
    let expected = [hex("1234 8190 0001 0000 0000 0000"), question, hex("0041 0001")];
    assert_eq!(refusal(&query("www.Example.com", dns::HTTPS, false)), expected.concat());
    let canary = refusal(&query(dns::FIREFOX_CANARY, dns::A, false));
    assert_eq!(canary[2..8], [0x81, 0x93, 0, 1, 0, 0]);

    let framed = dns::tcp_frame(&asked);
    assert_eq!(dns::parse_tcp(&framed), Parse::Done((parsed, framed.len())));
    assert_eq!(dns::parse_tcp(&framed[..framed.len() - 1]), Parse::NeedMore);
}

#[test]
fn odd_dns_messages_are_refused() {
    let good = query("example.com", dns::A, false);
    let with = |at: usize, byte: u8| {
        let mut message = good.clone();
        message[at] = byte;
        message
    };
    // An answer, another opcode, two questions, a pointer in the name, a cut message.
    for message in [with(2, 0x81), with(2, 0x29), with(5, 2), with(12, 0xc0), good[..20].to_vec()] {
        assert_eq!(dns::parse_query(&message), None);
    }
    let long = vec!["a".repeat(63); 4].join(".");
    assert_eq!(dns::parse_query(&query(&long, dns::A, false)), None);
    // A dot inside a label must not look like a border between labels.
    assert_eq!(dns::parse_query(&with(15, b'.')).unwrap().name, "ex\\046mple.com");
}

#[test]
fn the_server_name_in_tls() {
    let message = hello("Shop.Example.com", 20, true);
    let stream = records(&message, 1 << 14);
    let done = Parse::Done(tls::Hello { name: Some("shop.example.com".into()), ech: true });
    assert_eq!(tls::parse(&stream), done);
    // Split over records of 10 bytes, and with the next message behind it.
    assert_eq!(tls::parse(&[records(&message, 10), vec![23, 3, 3]].concat()), done);
    // Every cut is either not enough or gives the right name.
    for end in 0..stream.len() {
        match tls::parse(&stream[..end]) {
            Parse::NeedMore => assert!(end < stream.len() - 6, "{end}"),
            parsed => assert_eq!(name_of(parsed), "shop.example.com"),
        }
    }
    // The name is in the second segment.
    let stream = records(&hello("example.com", 1700, false), 1 << 14);
    assert_eq!(tls::parse(&stream[..1460]), Parse::NeedMore);
    assert_eq!(name_of(tls::parse(&stream)), "example.com");

    for stream in [&b"GET / HTTP/1.1"[..], &[23, 3, 3, 0, 9], &[22, 3, 3, 0, 4, 2, 0, 0, 0], &[22, 3, 1, 0, 4, 1, 1, 0, 0]] {
        assert_eq!(tls::parse(stream), Parse::Invalid);
    }
}

#[test]
fn quic_packets_of_the_standards() {
    // RFC 9001 appendix A.2 and RFC 9369 appendix A.2. A wrong byte would fail the decryption.
    for packet in [include_str!("quic-v1.hex"), include_str!("quic-v2.hex")] {
        let packet = hex(packet);
        assert_eq!(packet.len(), 1200);
        assert_eq!(name_of(quic::Initials::new().push(&packet)), "example.com");
        let mut wrong = packet.clone();
        wrong[600] ^= 1;
        assert_eq!(quic::Initials::new().push(&wrong), Parse::Invalid);
        assert_eq!(quic::Initials::new().push(&packet[..1199]), Parse::Invalid);
    }
}

#[test]
fn a_name_spread_over_quic_packets() {
    let message = hello("video.example.com", 1200, true);
    let (first, second) = message.split_at(1000);
    // Like Chrome: pieces in any order, with ping and padding between them.
    let plain = [crypto(500, &first[500..]), vec![1, 0, 0], crypto(0, &first[..500])].concat();
    let mut initials = quic::Initials::new();
    assert_eq!(initials.push(&seal(b"first id", 0, &plain)), Parse::NeedMore);
    // Later packets have the id that the server chose, but the same key. This one starts with an
    // acknowledgement and is behind a packet that cannot be read.
    let plain = [vec![2, 0, 0, 0, 0], crypto(1000, second)].concat();
    let mut other = seal(b"first id", 1, &plain);
    other[6..14].copy_from_slice(b"other id");
    assert_eq!(initials.push(&other), Parse::NeedMore);
    let datagram = [other, seal(b"first id", 1, &plain)].concat();
    assert_eq!(name_of(initials.push(&datagram)), "video.example.com");

    // After a Retry the key changes and the message starts again.
    let mut initials = quic::Initials::new();
    assert_eq!(initials.push(&seal(b"first id", 0, &crypto(0, first))), Parse::NeedMore);
    assert_eq!(name_of(initials.push(&seal(b"retry id", 1, &crypto(0, &message)))), "video.example.com");

    // It does not wait for ever.
    let mut initials = quic::Initials::new();
    initials.push(&seal(b"first id", 0, &crypto(0, first)));
    let tries = (0..1000).take_while(|_| initials.push(&[0x40; 50]) == Parse::NeedMore).count();
    assert!(tries < 40);
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n
    }
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut data = seed.to_vec();
        for _ in 0..=self.below(4) {
            let at = self.below(data.len().max(1));
            match self.below(5) {
                0 => data.truncate(at),
                1 => data.insert(at.min(data.len()), self.below(256) as u8),
                2 if !data.is_empty() => data[at] = [0, 1, 0x3f, 0x40, 0x7f, 0x80, 0xc0, 0xff][self.below(8)],
                3 if !data.is_empty() => data[at] ^= 1 << self.below(8),
                _ => {
                    let part = data[at.min(data.len())..].to_vec();
                    data.extend(&part[..part.len().min(100)]);
                }
            }
        }
        data
    }
}

#[test]
fn damaged_input_never_panics() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let message = hello("shop.example.com", 30, true);
    let plain = [vec![3, 0, 0, 1, 0, 0, 0, 1, 1, 1], crypto(40, &message[40..]), crypto(0, &message[..40])].concat();
    let rules = Rules::new([site("example.com")], [], vec![("a".into(), Arc::new(list("b.com")))], true);
    let text = b"0.0.0.0 a.example.com b.com\n||c.com^\n@@||d.com^\nhttps://www.example.com:80/x\n*.e.com #\n";
    let (dns, stream) = (dns::tcp_frame(&query("www.example.com", dns::HTTPS, true)), records(&message, 50));
    let packet = seal(b"an id", 0, &plain);
    let mut named = 0;
    for round in 0..60_000 {
        let data = random.mutate(&dns);
        for query in [dns::parse_query(data.get(2..).unwrap_or_default()), match dns::parse_tcp(&data) {
            Parse::Done((query, used)) => { assert!(used <= data.len()); Some(query) }
            _ => None,
        }].into_iter().flatten() {
            assert!(query.name.len() <= 1016 && query.refusal().len() <= 310);
            rules.decide(&query.name);
        }
        for parsed in [tls::parse(&random.mutate(&stream)), frames(&random.mutate(&plain))] {
            if let Parse::Done(tls::Hello { name: Some(name), .. }) = parsed {
                assert!(name.len() <= 253);
                named += 1;
            }
        }
        // Decryption is slow without optimisation.
        if round % 30 == 0 {
            let mut initials = quic::Initials::new();
            initials.push(&random.mutate(&packet));
            initials.push(&seal(b"an id", 1, &random.mutate(&plain)));
        }
        let text = random.mutate(text);
        let mut parser = ListParser::new(KEY, &is_public_suffix);
        parser.feed(&text);
        parser.finish();
        let _ = Domain::from_user(&String::from_utf8_lossy(&text), &is_public_suffix);
    }
    // The damage is small enough to reach the inner parts.
    assert!(named > 10_000, "{named}");
}

/// `cargo test --release -- --ignored --nocapture`
#[test]
#[ignore]
fn benchmark() {
    use std::hint::black_box;
    use std::time::Instant;
    const N: usize = MAX_DOMAINS;
    let name = |i: usize| format!("host{i}.tracker{}.example{}.com", i % 1000, i % 77);
    let text: String = (0..N).map(|i| name(i) + "\n").collect();
    let start = Instant::now();
    let mut parser = ListParser::new(KEY, &is_public_suffix);
    text.as_bytes().chunks(65536).for_each(|part| assert!(parser.feed(part)));
    let list = parser.finish();
    println!("read {} domains in {:?}, {:.2} bytes each", list.len(), start.elapsed(), list.memory() as f64 / N as f64);
    assert_eq!(list.len(), N);
    assert!(list.memory() <= N * 9 + 100);

    let mut random = Random(1);
    for (what, tail) in [("listed", ""), ("not listed", "x")] {
        let names: Vec<String> = (0..500_000).map(|_| name(random.below(N)) + tail).collect();
        let start = Instant::now();
        let found = names.iter().filter(|name| list.blocks(black_box(name))).count();
        println!("{what}: {:?} for each lookup", start.elapsed() / names.len() as u32);
        assert_eq!(found, if tail.is_empty() { names.len() } else { 0 });
    }
    let time = |what: &str, run: &dyn Fn()| {
        let start = Instant::now();
        (0..20_000).for_each(|_| run());
        println!("{what}: {:?}", start.elapsed() / 20_000);
    };
    let question = query("www.example.com", dns::A, true);
    let (stream, packet) = (records(&hello("a.example.com", 1700, true), 1 << 14), hex(include_str!("quic-v1.hex")));
    time("DNS question and refusal", &|| { black_box(dns::parse_query(&question).unwrap().refusal()); });
    time("TLS", &|| { black_box(tls::parse(&stream)); });
    time("QUIC", &|| { black_box(quic::Initials::new().push(&packet)); });
}
