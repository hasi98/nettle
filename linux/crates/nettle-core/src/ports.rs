// SPDX-License-Identifier: GPL-3.0-or-later

//! Static IANA well-known port -> service name lookup and "usually encrypted" heuristic.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortInfo {
    pub service: Option<&'static str>,
    pub likely_encrypted: bool,
}

const EPHEMERAL_PORT_START: u16 = 49_152;

pub fn lookup_port(proto: &str, port: u16) -> PortInfo {
    let likely_encrypted = is_likely_encrypted(port);
    if port == 0 || port >= EPHEMERAL_PORT_START {
        return PortInfo {
            service: None,
            likely_encrypted,
        };
    }

    let service = match (proto, port) {
        ("tcp", 20) | ("tcp", 21) => Some("ftp"),
        ("tcp", 22) => Some("ssh"),
        ("tcp", 23) => Some("telnet"),
        ("tcp", 25) => Some("smtp"),
        ("tcp", 53) | ("udp", 53) => Some("domain"),
        ("udp", 67) | ("udp", 68) => Some("dhcp"),
        ("tcp", 80) => Some("http"),
        ("tcp", 110) => Some("pop3"),
        ("udp", 123) => Some("ntp"),
        ("tcp", 143) => Some("imap"),
        ("udp", 161) => Some("snmp"),
        ("tcp", 389) => Some("ldap"),
        ("tcp", 443) | ("udp", 443) => Some("https"),
        ("tcp", 445) => Some("microsoft-ds"),
        ("tcp", 465) => Some("smtps"),
        ("tcp", 587) => Some("submission"),
        ("tcp", 636) => Some("ldaps"),
        ("tcp", 853) | ("udp", 853) => Some("domain-s"),
        ("tcp", 993) => Some("imaps"),
        ("tcp", 995) => Some("pop3s"),
        ("tcp", 1433) => Some("ms-sql-s"),
        ("udp", 1900) => Some("ssdp"),
        ("tcp", 3306) => Some("mysql"),
        ("tcp", 3389) => Some("ms-wbt-server"),
        ("tcp", 5222) => Some("xmpp-client"),
        ("udp", 5353) => Some("mdns"),
        ("tcp", 5432) => Some("postgresql"),
        ("tcp", 6379) => Some("redis"),
        ("tcp", 8080) => Some("http-alt"),
        ("tcp", 8443) | ("udp", 8443) => Some("https-alt"),
        _ => None,
    };

    PortInfo {
        service,
        likely_encrypted,
    }
}

pub fn is_likely_encrypted(port: u16) -> bool {
    matches!(port, 22 | 443 | 465 | 636 | 853 | 993 | 995 | 8443)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_well_known_ports_and_skips_ephemeral() {
        assert_eq!(
            lookup_port("tcp", 443),
            PortInfo {
                service: Some("https"),
                likely_encrypted: true
            }
        );
        assert_eq!(
            lookup_port("udp", 53),
            PortInfo {
                service: Some("domain"),
                likely_encrypted: false
            }
        );
        assert_eq!(
            lookup_port("tcp", 55000),
            PortInfo {
                service: None,
                likely_encrypted: false
            }
        );
    }
}
