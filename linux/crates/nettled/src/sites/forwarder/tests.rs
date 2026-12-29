// SPDX-License-Identifier: GPL-3.0-or-later
// The DNS server of these tests is on 127.0.0.1. The kernel is made up.

use super::super::tests::policy;
use super::*;

const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

struct Fake {
    server: SocketAddr,
    led: Mutex<HashMap<IpAddr, Ports>>,
    origins: Mutex<Vec<(IpAddr, Ports)>>,
    beats: Mutex<Vec<bool>>,
    refuses: AtomicBool,
}

impl Fake {
    fn new(server: SocketAddr) -> Arc<Self> {
        let refuses = AtomicBool::new(false);
        Arc::new(Self { server, led: Mutex::default(), origins: Mutex::default(), beats: Mutex::default(), refuses })
    }

    fn last_beat(&self) -> Option<bool> {
        hold(&self.beats).pop()
    }
}

impl Kernel for Fake {
    fn add_origin(&self, server: IpAddr, ports: Ports) -> Result<(), String> {
        hold(&self.origins).push((server, ports));
        Ok(())
    }

    fn remove_origin(&self, server: IpAddr, ports: Ports) {
        hold(&self.origins).retain(|known| *known != (server, ports));
    }

    fn lead(&self, server: IpAddr, ports: Option<Ports>) -> Result<(), String> {
        match ports {
            Some(ports) => {
                assert!(hold(&self.origins).contains(&(server, ports)), "answers would come from the wrong address");
                hold(&self.led).insert(server, ports)
            }
            None => hold(&self.led).remove(&server),
        };
        Ok(())
    }

    fn beat(&self, alive: bool) -> Result<(), String> {
        hold(&self.beats).push(alive);
        Ok(())
    }

    fn udp(&self, _: IpAddr, asker: SocketAddr) -> io::Result<UdpSocket> {
        if self.refuses.load(Ordering::SeqCst) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        assert_ne!(socket.local_addr()?, asker);
        socket.connect(self.server)?;
        Ok(socket)
    }

    fn tcp(&self, _: IpAddr, _: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect(self.server)
    }
}

fn query(id: u16, name: &str) -> Vec<u8> {
    let mut message = [&id.to_be_bytes()[..], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]].concat();
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend(label.as_bytes());
    }
    message.extend([0, 0, 1, 0, 1]);
    message
}

/// With something after the question, by which the tests know it.
fn answer(query: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut answer = [query, extra].concat();
    answer[2] |= 0x80;
    answer
}

/// Answers over UDP and TCP on the same port, slowly or with false answers first for some names.
fn dns_server() -> SocketAddr {
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()) {
            break (tcp, udp);
        }
    };
    let address = tcp.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0; 2048];
        while let Ok((len, from)) = udp.recv_from(&mut buffer) {
            let query = &buffer[..len];
            let name = dns::parse_query(query).map(|q| q.name).unwrap_or_default();
            if name == "silent.com" {
                continue;
            }
            if name == "false.com" {
                let mut wrong_id = answer(query, b"false");
                wrong_id[0] ^= 1;
                let mut wrong_name = answer(query, b"false");
                wrong_name[14] ^= 1;
                let not_an_answer = [query, b"false"].concat();
                [wrong_id, wrong_name, not_an_answer].iter().for_each(|m| _ = udp.send_to(m, from));
            }
            let extra = if name == "big.com" { vec![7; 4000] } else { b"true".to_vec() };
            let _ = udp.send_to(&answer(query, &extra), from);
        }
    });
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut start = [0; 2];
                while stream.read_exact(&mut start).is_ok() {
                    if &start == b"SS" {
                        stream.write_all(b"hello").unwrap();
                        continue;
                    }
                    let mut query = vec![0; usize::from(u16::from_be_bytes(start))];
                    stream.read_exact(&mut query).unwrap();
                    let answer = dns::tcp_frame(&answer(&query, b"true"));
                    // In two parts.
                    stream.write_all(&answer[..5]).unwrap();
                    std::thread::sleep(Duration::from_millis(20));
                    stream.write_all(&answer[5..]).unwrap();
                }
            });
        }
    });
    address
}

fn forwarder(servers: fn() -> Vec<IpAddr>) -> (Forwarder, Arc<Fake>, Arc<Mutex<Vec<String>>>) {
    let blocked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&blocked);
    let forwarder = Forwarder::new(Arc::new(move |name: &str, _, _| hold(&seen).push(name.into())), servers);
    let fake = Fake::new(dns_server());
    forwarder.connect(Ok(fake.clone()));
    (forwarder, fake, blocked)
}

fn receive(socket: &UdpSocket) -> Vec<u8> {
    let mut buffer = vec![0; 8192];
    let len = socket.recv(&mut buffer).expect("an answer");
    buffer.truncate(len);
    buffer
}

fn client(port: u16) -> UdpSocket {
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(("127.0.0.1", port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    client
}

#[test]
fn passes_questions_on_and_answers_those_about_blocked_names() {
    let (forwarder, fake, blocked) = forwarder(|| vec![SERVER]);
    forwarder.set_policy(Some(policy(&["bad.com"])));
    let client = client(hold(&fake.led)[&SERVER].udp);
    // One that is never answered does not hold up the others.
    client.send(&query(1, "silent.com")).unwrap();
    for (id, name, extra) in [(2, "good.com", b"true".to_vec()), (3, "false.com", b"true".to_vec()), (4, "big.com", vec![7; 4000])] {
        client.send(&query(id, name)).unwrap();
        assert!(receive(&client) == answer(&query(id, name), &extra), "{name}");
    }
    client.send(&query(5, "www.Bad.com")).unwrap();
    assert_eq!(receive(&client), dns::parse_query(&query(5, "www.Bad.com")).unwrap().refusal());
    assert_eq!(*hold(&blocked), ["www.bad.com"]);
    // Something that is not a normal question passes too.
    let mut update = query(6, "good.com");
    update[2] = 0x28;
    client.send(&update).unwrap();
    assert_eq!(receive(&client), answer(&update, b"true"));

    // The guard or a block stops the question of this program.
    fake.refuses.store(true, Ordering::SeqCst);
    client.send(&query(7, "good.com")).unwrap();
    let failed = receive(&client);
    assert_eq!((&failed[..4], &failed[12..]), (&[0, 7, 0x81, 0x82][..], &query(7, "good.com")[12..]));
}

#[test]
fn tcp_connections_carry_many_questions_and_other_things() {
    let (forwarder, fake, blocked) = forwarder(|| vec![SERVER]);
    forwarder.set_policy(Some(policy(&["bad.com"])));
    let port = hold(&fake.led)[&SERVER].tcp;
    let connect = || {
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        stream
    };
    let mut stream = connect();
    let frames = [(1, "good.com"), (2, "bad.com"), (3, "other.com")].map(|(id, name)| dns::tcp_frame(&query(id, name)));
    let all = frames.concat();
    stream.write_all(&all[..7]).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    stream.write_all(&all[7..]).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut received = Vec::new();
    stream.read_to_end(&mut received).unwrap();
    let mut answers = Vec::new();
    let mut rest = &received[..];
    while !rest.is_empty() {
        let (one, next) = rest[2..].split_at(usize::from(u16::from_be_bytes([rest[0], rest[1]])));
        answers.push(one.to_vec());
        rest = next;
    }
    answers.sort();
    let refusal = dns::parse_query(&query(2, "bad.com")).unwrap().refusal();
    assert_eq!(answers, [answer(&query(1, "good.com"), b"true"), refusal, answer(&query(3, "other.com"), b"true")]);
    assert_eq!(*hold(&blocked), ["bad.com"]);

    let mut stream = connect();
    stream.write_all(b"SSSSSSSS").unwrap();
    let mut hello = [0; 20];
    stream.read_exact(&mut hello).unwrap();
    assert_eq!(&hello, b"hellohellohellohello");
}

#[test]
fn resumes_blocking_on_a_discovered_server_without_another_kernel_notification() {
    let (forwarder, fake, _) = forwarder(Vec::new);
    forwarder.set_policy(Some(policy(&["first.com"])));
    forwarder.found(SERVER);
    forwarder.step();
    let ports = hold(&fake.led)[&SERVER];
    forwarder.set_policy(None);
    assert!(hold(&fake.led).is_empty());
    forwarder.set_policy(Some(policy(&["second.com"])));
    assert_eq!(hold(&fake.led)[&SERVER], ports);
    assert_eq!(hold(&fake.origins).len(), 1);
    let client = client(ports.udp);
    let message = query(1, "second.com");
    client.send(&message).unwrap();
    assert_eq!(receive(&client), dns::parse_query(&message).unwrap().refusal());
}

#[test]
fn leads_questions_only_while_it_is_on_and_well() {
    let (forwarder, fake, _) = forwarder(|| vec![SERVER, "fe80::1".parse().unwrap(), "0.0.0.0".parse().unwrap()]);
    assert_eq!((hold(&fake.led).len(), fake.last_beat()), (0, None));
    forwarder.set_policy(Some(policy(&["bad.com"])));
    assert_eq!((hold(&fake.led).len(), fake.last_beat(), forwarder.error()), (1, Some(true), None));

    // Servers that programs name themselves, up to a limit.
    (0..40).for_each(|i| forwarder.found(Ipv4Addr::new(192, 0, 2, 100 + i).into()));
    forwarder.found(SERVER);
    forwarder.step();
    assert_eq!(hold(&fake.led).len(), MAX_SERVERS);

    hold(&fake.beats).clear();
    let stopped = Arc::clone(&hold(&forwarder.servers).open[&SERVER].stop);
    stopped.store(true, Ordering::SeqCst);
    std::thread::sleep(MAX_SILENCE + BEAT + Duration::from_millis(500));
    forwarder.step();
    assert_eq!(fake.last_beat(), None, "a listener hangs");
    assert!(forwarder.error().is_some());

    forwarder.set_policy(None);
    assert_eq!((hold(&fake.led).len(), fake.last_beat(), forwarder.error()), (0, Some(false), None));
    // Answers that are on their way still need these.
    assert_eq!(hold(&fake.origins).len(), MAX_SERVERS);
    forwarder.step();
    assert_eq!(fake.last_beat(), None);
}

#[test]
fn knows_an_answer_to_a_question() {
    let sent = query(9, "good.com");
    let mut error = sent[..12].to_vec();
    (error[2], error[3], error[5]) = (0x80, 2, 0);
    assert!(is_answer(&sent, &error));
    error[3] = 0;
    assert!(!is_answer(&sent, &error));
    let mut upper = answer(&sent, b"");
    upper[13] = b'G';
    assert!(is_answer(&sent, &upper));
    assert!(!is_answer(&sent, &sent[..5]) && !is_answer(&[], &[]) && !is_answer(&sent, &answer(&query(9, "good.org"), b"")));
    for cut in 0..sent.len() {
        let _ = (failure(&sent[..cut]), question(&sent[..cut]), is_dns(&sent[..cut]));
        assert!(!is_answer(&sent, &answer(&sent, b"")[..cut]) || cut >= sent.len());
    }
}
