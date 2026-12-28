use crate::hooks::{RefOutcome, RefUpdate};
use std::collections::{HashMap, HashSet};

const MAX_LINE_LENGTH: usize = 65_520;
const MAX_RECORDED_COMMANDS: usize = 1024;

/// One decoded pkt-line packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PktLine {
    /// Length 0000.
    Flush,
    /// Length 0001.
    Delim,
    /// Length 0002.
    ResponseEnd,
    /// Length >= 4 with payload.
    Data(Vec<u8>),
}

/// Incremental pkt-line parser that stops at the first flush/delimiter/malformed packet.
#[derive(Debug, Default)]
pub struct PktLineParser {
    buffer: Vec<u8>,
    start: usize,
    stopped: bool,
}

impl PktLineParser {
    /// Create an empty parser.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the parser has reached a terminator or malformed input.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Stop parsing and discard buffered bytes.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.buffer.clear();
        self.start = 0;
    }

    /// Feed bytes and return every complete packet parsed from them.
    pub fn feed(&mut self, data: &[u8]) -> Vec<PktLine> {
        let mut packets = Vec::new();
        if self.stopped {
            return packets;
        }
        self.buffer.extend_from_slice(data);
        loop {
            let remaining = &self.buffer[self.start..];
            if remaining.len() < 4 {
                break;
            }
            let Some(length) = parse_hex4(&remaining[..4]) else {
                self.stop();
                break;
            };
            match length {
                0 => {
                    self.start += 4;
                    self.stop();
                    packets.push(PktLine::Flush);
                    break;
                }
                1 => {
                    self.start += 4;
                    self.stop();
                    packets.push(PktLine::Delim);
                    break;
                }
                2 => {
                    self.start += 4;
                    self.stop();
                    packets.push(PktLine::ResponseEnd);
                    break;
                }
                3 => {
                    self.stop();
                    break;
                }
                length if usize::from(length) > MAX_LINE_LENGTH => {
                    self.stop();
                    break;
                }
                length => {
                    let length = usize::from(length);
                    if remaining.len() < length {
                        break;
                    }
                    let payload = remaining[4..length].to_vec();
                    self.start += length;
                    packets.push(PktLine::Data(payload));
                }
            }
        }
        if self.stopped {
            self.buffer.clear();
            self.start = 0;
        } else if self.start >= 65_536 || self.start.saturating_mul(2) >= self.buffer.len() {
            self.buffer.drain(..self.start);
            self.start = 0;
        }
        packets
    }
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 4 {
        return None;
    }
    let mut value = 0_u16;
    for &byte in bytes {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return None,
        };
        value = (value << 4) | u16::from(digit);
    }
    Some(value)
}

/// One receive-pack command line, without capabilities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefCommand {
    /// Previous object id.
    pub old_oid: String,
    /// New object id.
    pub new_oid: String,
    /// Full ref name.
    pub ref_name: String,
}

/// Incremental observer for receive-pack input commands.
#[derive(Debug, Default)]
pub struct PushInputObserver {
    parser: PktLineParser,
    commands: Vec<RefCommand>,
    done: bool,
}

impl PushInputObserver {
    /// Create an empty observer.
    pub fn new() -> Self {
        Self {
            parser: PktLineParser::new(),
            ..Self::default()
        }
    }

    /// Observe forwarded input bytes without changing them.
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.done {
            return;
        }
        let packets = self.parser.feed(bytes);
        for packet in packets {
            match packet {
                PktLine::Data(payload) => {
                    if !self.record(&payload) {
                        self.done = true;
                        self.parser.stop();
                        break;
                    }
                }
                PktLine::Flush | PktLine::Delim | PktLine::ResponseEnd => {
                    self.done = true;
                    break;
                }
            }
        }
        if self.parser.is_stopped() {
            self.done = true;
        }
    }

    fn record(&mut self, payload: &[u8]) -> bool {
        if self.commands.len() >= MAX_RECORDED_COMMANDS {
            return true;
        }
        let before_nul = payload.split(|&b| b == 0).next().unwrap_or(&[]);
        let Ok(line) = std::str::from_utf8(before_nul) else {
            return false;
        };
        let mut parts = line.split_ascii_whitespace();
        let Some(old_oid) = parts.next() else {
            return false;
        };
        let Some(new_oid) = parts.next() else {
            return false;
        };
        let Some(ref_name) = parts.next() else {
            return false;
        };
        if !valid_oid(old_oid) || !valid_oid(new_oid) {
            return false;
        }
        if ref_name.is_empty()
            || ref_name
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return false;
        }
        self.commands.push(RefCommand {
            old_oid: old_oid.to_owned(),
            new_oid: new_oid.to_owned(),
            ref_name: ref_name.to_owned(),
        });
        true
    }

    /// Recorded commands in input order.
    pub fn commands(&self) -> &[RefCommand] {
        &self.commands
    }
}

fn valid_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Incremental parser for plain and sideband receive-pack report-status output.
#[derive(Debug, Default)]
pub struct ReportStatus {
    outer: PktLineParser,
    inner: PktLineParser,
    advertisement: Option<Vec<u8>>,
    saw_report: bool,
    unpack_failed: bool,
    unpack_error: Option<String>,
    accepted: HashSet<String>,
    rejected: HashMap<String, String>,
    sideband_errors: Vec<String>,
}

impl ReportStatus {
    /// Create an empty report accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an accumulator for stateful SSH stdout that starts with a ref advertisement.
    pub fn new_ssh() -> Self {
        Self {
            advertisement: Some(Vec::new()),
            ..Self::default()
        }
    }

    /// Observe receive-pack stdout bytes without changing them.
    pub fn feed(&mut self, bytes: &[u8]) {
        if let Some(mut advertisement) = self.advertisement.take() {
            advertisement.extend_from_slice(bytes);
            let mut start = 0;
            let mut done = false;
            let mut malformed = false;
            while advertisement.len() - start >= 4 {
                let Some(length) = parse_hex4(&advertisement[start..start + 4]) else {
                    malformed = true;
                    break;
                };
                match length {
                    0 => {
                        start += 4;
                        done = true;
                        break;
                    }
                    1..=3 => {
                        malformed = true;
                        break;
                    }
                    length if usize::from(length) > MAX_LINE_LENGTH => {
                        malformed = true;
                        break;
                    }
                    length => {
                        let length = usize::from(length);
                        if advertisement.len() - start < length {
                            break;
                        }
                        start += length;
                    }
                }
            }
            if !done && !malformed {
                self.advertisement = Some(advertisement);
                return;
            }
            if malformed {
                return;
            }
            self.feed_packets(&advertisement[start..]);
            return;
        }
        self.feed_packets(bytes);
    }

    fn feed_packets(&mut self, bytes: &[u8]) {
        let packets = self.outer.feed(bytes);
        for packet in packets {
            match packet {
                PktLine::Data(payload) => {
                    let Some((&band, body)) = payload.split_first() else {
                        continue;
                    };
                    match band {
                        1 => {
                            let inner_packets = self.inner.feed(body);
                            for inner in inner_packets {
                                if let PktLine::Data(line) = inner {
                                    self.process_line(&line);
                                }
                            }
                        }
                        2 => {}
                        3 => {
                            let message = String::from_utf8_lossy(body)
                                .trim_end_matches(['\r', '\n'])
                                .to_owned();
                            if self.sideband_errors.len() < 16 {
                                self.sideband_errors.push(message);
                            }
                        }
                        _ => self.process_line(&payload),
                    }
                }
                PktLine::Flush | PktLine::Delim | PktLine::ResponseEnd => break,
            }
        }
    }

    fn process_line(&mut self, payload: &[u8]) {
        let Ok(text) = std::str::from_utf8(payload) else {
            return;
        };
        let line = text.trim_end_matches(['\r', '\n']);
        if line == "unpack ok" {
            self.saw_report = true;
            self.unpack_failed = false;
            self.unpack_error = None;
        } else if let Some(reason) = line.strip_prefix("unpack ") {
            self.saw_report = true;
            self.unpack_failed = true;
            self.unpack_error = Some(reason.to_owned());
            self.accepted.clear();
        } else if let Some(ref_name) = line.strip_prefix("ok ") {
            self.saw_report = true;
            if !self.unpack_failed && !ref_name.is_empty() {
                self.accepted.insert(ref_name.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("ng ") {
            self.saw_report = true;
            let (ref_name, reason) = rest.split_once(' ').unwrap_or((rest, ""));
            if !ref_name.is_empty() {
                self.rejected.insert(ref_name.to_owned(), reason.to_owned());
                self.accepted.remove(ref_name);
            }
        }
    }

    /// Whether unpack failed.
    pub fn unpack_failed(&self) -> bool {
        self.unpack_failed
    }

    /// Sideband error messages captured from band 3.
    pub fn sideband_errors(&self) -> &[String] {
        &self.sideband_errors
    }

    /// Merge observed report status with input commands.
    pub fn updates(&self, commands: &[RefCommand]) -> Vec<RefUpdate> {
        commands
            .iter()
            .map(|command| {
                let outcome = if self.unpack_failed {
                    RefOutcome::Rejected(
                        self.unpack_error
                            .clone()
                            .unwrap_or_else(|| "unpack failed".to_owned()),
                    )
                } else if self.saw_report {
                    if self.accepted.contains(&command.ref_name) {
                        RefOutcome::Accepted
                    } else if let Some(reason) = self.rejected.get(&command.ref_name) {
                        RefOutcome::Rejected(reason.clone())
                    } else {
                        RefOutcome::Unconfirmed
                    }
                } else {
                    RefOutcome::Unconfirmed
                };
                RefUpdate {
                    ref_name: command.ref_name.clone(),
                    old_oid: command.old_oid.clone(),
                    new_oid: command.new_oid.clone(),
                    outcome,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(payload: &[u8]) -> Vec<u8> {
        let mut out = format!("{:04x}", payload.len() + 4).into_bytes();
        out.extend_from_slice(payload);
        out
    }

    fn command(ref_name: &str) -> RefCommand {
        RefCommand {
            old_oid: "a".repeat(40),
            new_oid: "b".repeat(40),
            ref_name: ref_name.to_owned(),
        }
    }

    #[test]
    fn parser_handles_split_headers_and_stops_on_terminators() {
        let data = pkt(b"hello");
        let mut parser = PktLineParser::new();
        assert!(parser.feed(&data[..2]).is_empty());
        assert!(parser.feed(&data[2..4]).is_empty());
        assert!(parser.feed(&data[4..7]).is_empty());
        assert_eq!(
            parser.feed(&data[7..]),
            vec![PktLine::Data(b"hello".to_vec())]
        );

        let mut parser = PktLineParser::new();
        assert_eq!(parser.feed(b"0000"), vec![PktLine::Flush]);
        assert!(parser.is_stopped());
        assert!(parser.feed(b"0009hello").is_empty());
        let mut parser = PktLineParser::new();
        assert_eq!(parser.feed(b"0001"), vec![PktLine::Delim]);
        let mut parser = PktLineParser::new();
        assert_eq!(parser.feed(b"0002"), vec![PktLine::ResponseEnd]);
        let mut parser = PktLineParser::new();
        assert!(parser.feed(b"0003").is_empty());
        assert!(parser.is_stopped());
        let mut parser = PktLineParser::new();
        assert!(parser.feed(b"ffff").is_empty());
        assert!(parser.is_stopped());
    }

    #[test]
    fn input_observer_records_commands_capabilities_and_terminates() {
        let old_a = "a".repeat(40);
        let new_b = "b".repeat(40);
        let zero = "0".repeat(40);
        let mut input = Vec::new();
        input.extend(pkt(format!(
            "{old_a} {new_b} refs/heads/main\0report-status side-band-64k\n"
        )
        .as_bytes()));
        input.extend(pkt(format!("{zero} {new_b} refs/heads/new").as_bytes()));
        input.extend_from_slice(b"0000");
        input.extend(pkt(b"PACK-garbage"));

        let mut observer = PushInputObserver::new();
        for chunk in input.chunks(5) {
            observer.feed(chunk);
        }
        assert_eq!(
            observer.commands(),
            &[
                RefCommand {
                    old_oid: old_a.clone(),
                    new_oid: new_b.clone(),
                    ref_name: "refs/heads/main".to_owned(),
                },
                RefCommand {
                    old_oid: zero.clone(),
                    new_oid: new_b.clone(),
                    ref_name: "refs/heads/new".to_owned(),
                },
            ]
        );

        let mut malformed = PushInputObserver::new();
        let mut bad_input = pkt(b"not-a-command\n");
        bad_input.extend_from_slice(b"0000");
        malformed.feed(&bad_input);
        assert!(malformed.commands().is_empty());
    }

    #[test]
    fn report_status_handles_sideband_across_chunks() {
        let mut inner = Vec::new();
        inner.extend(pkt(b"unpack ok\n"));
        inner.extend(pkt(b"ok refs/heads/main\n"));
        inner.extend(pkt(b"ng refs/heads/new locked by other\n"));
        inner.extend_from_slice(b"0000");
        let (left, right) = inner.split_at(7);
        let mut sideband = Vec::new();
        let mut first = vec![1_u8];
        first.extend_from_slice(left);
        sideband.extend(pkt(&first));
        let mut second = vec![1_u8];
        second.extend_from_slice(right);
        sideband.extend(pkt(&second));
        sideband.extend(pkt(b"\x02progress text"));
        sideband.extend(pkt(b"\x03sideband error"));
        sideband.extend_from_slice(b"0000");

        let mut report = ReportStatus::new();
        for chunk in sideband.chunks(3) {
            report.feed(chunk);
        }
        assert!(!report.unpack_failed());
        assert_eq!(report.sideband_errors(), &["sideband error".to_owned()]);
        let commands = [command("refs/heads/main"), command("refs/heads/new")];
        let updates = report.updates(&commands);
        assert_eq!(updates[0].outcome, RefOutcome::Accepted);
        assert_eq!(
            updates[1].outcome,
            RefOutcome::Rejected("locked by other".to_owned())
        );
    }

    #[test]
    fn ssh_report_status_skips_ref_advertisement_across_chunks() {
        let commands = [command("refs/heads/main")];
        let mut stream = Vec::new();
        stream.extend(pkt(
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/heads/main\0report-status side-band-64k\n",
        ));
        stream.extend_from_slice(b"0000");
        let mut inner = Vec::new();
        inner.extend(pkt(b"unpack ok\n"));
        inner.extend(pkt(b"ok refs/heads/main\n"));
        inner.extend_from_slice(b"0000");
        let mut band = vec![1_u8];
        band.extend_from_slice(&inner);
        stream.extend(pkt(&band));
        stream.extend_from_slice(b"0000");

        let mut report = ReportStatus::new_ssh();
        for chunk in stream.chunks(2) {
            report.feed(chunk);
        }
        assert!(!report.unpack_failed());
        assert_eq!(report.updates(&commands)[0].outcome, RefOutcome::Accepted);
    }

    #[test]
    fn report_status_handles_plain_and_failure_and_missing_reports() {
        let commands = [command("refs/heads/main")];
        let mut plain = Vec::new();
        plain.extend(pkt(b"unpack ok\n"));
        plain.extend(pkt(b"ok refs/heads/main\n"));
        plain.extend_from_slice(b"0000");
        let mut report = ReportStatus::new();
        report.feed(&plain);
        assert_eq!(report.updates(&commands)[0].outcome, RefOutcome::Accepted);

        let mut failed = Vec::new();
        failed.extend(pkt(b"unpack index failed\n"));
        failed.extend(pkt(b"ok refs/heads/main\n"));
        failed.extend_from_slice(b"0000");
        let mut report = ReportStatus::new();
        report.feed(&failed);
        assert!(report.unpack_failed());
        assert_eq!(
            report.updates(&commands)[0].outcome,
            RefOutcome::Rejected("index failed".to_owned())
        );

        let report = ReportStatus::new();
        assert_eq!(
            report.updates(&commands)[0].outcome,
            RefOutcome::Unconfirmed
        );

        let mut crlf = Vec::new();
        crlf.extend(pkt(b"unpack ok\r\n"));
        crlf.extend(pkt(b"ok refs/heads/main\r\n"));
        crlf.extend_from_slice(b"0000");
        let mut report = ReportStatus::new();
        report.feed(&crlf);
        assert_eq!(report.updates(&commands)[0].outcome, RefOutcome::Accepted);
    }
}
