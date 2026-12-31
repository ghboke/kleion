//! YubiKey `HMAC-SHA1` challenge-response protocol over USB HID (`spec/format.md §3`).
//!
//! Implements the Yubico 70-byte command frame, ISO/IEC 13239 CRC-16 FCS, 8-byte HID
//! feature-report framing, touch-wait polling with cooperative [`AtomicBool`]
//! cancellation, and a pluggable [`YubiKeyTransport`] trait.
//!
//! On Windows 10 LTSC 2021 (`webauthn.dll` API v2), this HID interface works for
//! non-administrator processes without requiring WinUSB/Zadig drivers. Enable the
//! `yubikey-hid` Cargo feature to attach [`HidApiTransport`].

use std::thread;
use std::time::{Duration, Instant};

use kleion_crypto::{SlotType, random_bytes};
use zeroize::Zeroizing;

use crate::{
    EnrolledFactor, FactorChallenge, FactorContext, FactorError, FactorEvent, FactorProvider,
    Result,
};

/// Yubico USB Vendor ID.
pub const YUBICO_VENDOR_ID: u16 = 0x1050;
/// YubiKey OTP/Challenge-Response HID usage page.
pub const YUBIKEY_HID_USAGE_PAGE: u16 = 0x0001;
/// YubiKey HMAC-SHA1 output length (160-bit).
pub const YUBIKEY_HMAC_LEN: usize = 20;

const FRAME_PAYLOAD_LEN: usize = 64;
const FRAME_TOTAL_LEN: usize = 70;
const HID_REPORT_LEN: usize = 8;
const HID_DATA_PER_REPORT: usize = 7;

const SLOT_WRITE_FLAG: u8 = 0x80;
const RESP_PENDING_FLAG: u8 = 0x40;
const RESP_TIMEOUT_WAIT_FLAG: u8 = 0x20;
const RESP_SEQ_MASK: u8 = 0x1F;
const CRC_OK_RESIDUAL: u16 = 0xF0B8;

/// YubiKey programmable configuration slot for HMAC-SHA1 challenge-response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YubiKeySlot {
    /// Slot 1 (`0x30`).
    Slot1,
    /// Slot 2 (`0x38`, standard default for password managers).
    Slot2,
}

impl YubiKeySlot {
    pub const fn command_byte(self) -> u8 {
        match self {
            Self::Slot1 => 0x30,
            Self::Slot2 => 0x38,
        }
    }
}

/// Compute ISO/IEC 13239 (Yubico) CRC-16 over `data`.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            let lsb = crc & 1;
            crc >>= 1;
            if lsb != 0 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

/// Compute the 2-byte little-endian inverted CRC-16 FCS appended by YubiKey frames.
pub fn crc16_fcs(data: &[u8]) -> [u8; 2] {
    (!crc16(data)).to_le_bytes()
}

/// Verify that `data_with_fcs` ends with a valid Yubico CRC-16 FCS (residual `0xF0B8`).
pub fn crc16_verify(data_with_fcs: &[u8]) -> bool {
    crc16(data_with_fcs) == CRC_OK_RESIDUAL
}

/// Build the 70-byte YubiKey HMAC-SHA1 challenge-response command frame.
pub fn build_challenge_frame(slot: YubiKeySlot, challenge: &[u8; 32]) -> [u8; FRAME_TOTAL_LEN] {
    let mut frame = [0u8; FRAME_TOTAL_LEN];
    frame[..32].copy_from_slice(challenge);
    frame[FRAME_PAYLOAD_LEN] = slot.command_byte();
    let fcs = crc16_fcs(&frame[..FRAME_PAYLOAD_LEN]);
    frame[FRAME_PAYLOAD_LEN + 1] = fcs[0];
    frame[FRAME_PAYLOAD_LEN + 2] = fcs[1];
    frame
}

/// Split a 70-byte command frame into 8-byte HID feature reports (`ykpers` framing).
///
/// Always emits the first (`seq=0`) and last (`seq=9`) packets; skips all-zero
/// intermediate packets per Yubico HID protocol optimization.
pub fn encode_hid_reports(frame: &[u8; FRAME_TOTAL_LEN]) -> Vec<[u8; HID_REPORT_LEN]> {
    let mut reports = Vec::with_capacity(10);
    for (seq, chunk) in frame.chunks_exact(HID_DATA_PER_REPORT).enumerate() {
        let is_edge = seq == 0 || seq == 9;
        let all_zero = chunk.iter().all(|&b| b == 0);
        if !is_edge && all_zero {
            continue;
        }
        let mut report = [0u8; HID_REPORT_LEN];
        report[..HID_DATA_PER_REPORT].copy_from_slice(chunk);
        report[HID_DATA_PER_REPORT] = SLOT_WRITE_FLAG | (seq as u8);
        reports.push(report);
    }
    reports
}

/// Low-level 8-byte HID feature-report transport for a connected YubiKey.
pub trait YubiKeyTransport: Send + Sync {
    /// Send a single 8-byte HID feature report to the YubiKey.
    fn write_feature_report(&self, report: &[u8; HID_REPORT_LEN]) -> Result<()>;

    /// Read a single 8-byte HID feature report from the YubiKey.
    fn read_feature_report(&self) -> Result<[u8; HID_REPORT_LEN]>;
}

/// Tier 2 `FactorProvider` for YubiKey `HMAC-SHA1` challenge-response (20-byte / 160-bit output).
pub struct YubiKeyHmacProvider<T: YubiKeyTransport> {
    transport: T,
    slot: YubiKeySlot,
    timeout: Duration,
    poll_interval: Duration,
}

impl<T: YubiKeyTransport> YubiKeyHmacProvider<T> {
    /// Create a provider targeting `slot` (normally [`YubiKeySlot::Slot2`]) with a 15s touch timeout.
    pub fn new(transport: T, slot: YubiKeySlot) -> Self {
        Self {
            transport,
            slot,
            timeout: Duration::from_secs(15),
            poll_interval: Duration::from_millis(25),
        }
    }

    /// Override timeout and poll interval (useful for tests or custom UX).
    pub fn with_timing(mut self, timeout: Duration, poll_interval: Duration) -> Self {
        self.timeout = timeout;
        self.poll_interval = poll_interval;
        self
    }

    fn execute_challenge(
        &self,
        label: &str,
        challenge: &[u8; 32],
        ctx: &FactorContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        ctx.check_cancelled()?;
        let frame = build_challenge_frame(self.slot, challenge);
        let reports = encode_hid_reports(&frame);

        let deadline = Instant::now() + self.timeout;
        // Wait for device ready (SLOT_WRITE_FLAG clear) before writing each packet.
        for report in &reports {
            self.wait_ready_to_write(deadline, ctx)?;
            self.transport.write_feature_report(report)?;
        }

        // Read 4 packets (28 bytes; first 20 bytes = HMAC-SHA1, bytes 20..22 = CRC-16 FCS).
        let mut resp_buf = Zeroizing::new([0u8; 28]);
        let mut expected_seq = 0u8;
        let mut emitted_touch = false;

        while expected_seq < 4 {
            ctx.check_cancelled()?;
            if Instant::now() >= deadline {
                return Err(FactorError::Timeout);
            }

            let pkt = self.transport.read_feature_report()?;
            let flags = pkt[HID_DATA_PER_REPORT];

            if (flags & RESP_PENDING_FLAG) != 0 {
                let seq = flags & RESP_SEQ_MASK;
                if seq == expected_seq {
                    let offset = usize::from(expected_seq) * HID_DATA_PER_REPORT;
                    resp_buf[offset..offset + HID_DATA_PER_REPORT]
                        .copy_from_slice(&pkt[..HID_DATA_PER_REPORT]);
                    expected_seq += 1;
                }
            } else {
                if (flags & RESP_TIMEOUT_WAIT_FLAG) != 0 && !emitted_touch {
                    emitted_touch = true;
                    ctx.emit(FactorEvent::WaitingForTouch {
                        label: label.to_owned(),
                    });
                }
                if !self.poll_interval.is_zero() {
                    thread::sleep(self.poll_interval);
                }
            }
        }

        if !crc16_verify(&resp_buf[..YUBIKEY_HMAC_LEN + 2]) {
            return Err(FactorError::InvalidRequest(
                "YubiKey HMAC-SHA1 response failed CRC-16 verification",
            ));
        }

        ctx.emit(FactorEvent::Completed);
        Ok(Zeroizing::new(resp_buf[..YUBIKEY_HMAC_LEN].to_vec()))
    }

    fn wait_ready_to_write(&self, deadline: Instant, ctx: &FactorContext<'_>) -> Result<()> {
        loop {
            ctx.check_cancelled()?;
            if Instant::now() >= deadline {
                return Err(FactorError::Timeout);
            }
            let status = self.transport.read_feature_report()?;
            if (status[HID_DATA_PER_REPORT] & SLOT_WRITE_FLAG) == 0 {
                return Ok(());
            }
            if !self.poll_interval.is_zero() {
                thread::sleep(self.poll_interval);
            }
        }
    }
}

impl<T: YubiKeyTransport> FactorProvider for YubiKeyHmacProvider<T> {
    fn slot_type(&self) -> SlotType {
        SlotType::YubiKeyHmacSha1
    }

    fn enroll(&self, label: &str, ctx: &FactorContext<'_>) -> Result<EnrolledFactor> {
        let challenge = random_bytes::<32>()?;
        let raw_output = self.execute_challenge(label, &challenge, ctx)?;
        Ok(EnrolledFactor {
            slot_type: SlotType::YubiKeyHmacSha1,
            label: label.to_owned(),
            credential_id: None,
            rp_id: None,
            challenge: Some(challenge),
            raw_output,
        })
    }

    fn evaluate(
        &self,
        request: &FactorChallenge<'_>,
        ctx: &FactorContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if request.slot_type != SlotType::YubiKeyHmacSha1 {
            return Err(FactorError::InvalidRequest(
                "YubiKeyHmacProvider can only evaluate SlotType::YubiKeyHmacSha1",
            ));
        }
        let challenge = request.challenge.ok_or(FactorError::InvalidRequest(
            "YubiKey slot missing 32-byte challenge",
        ))?;
        self.execute_challenge(request.label, challenge, ctx)
    }
}

#[cfg(feature = "yubikey-hid")]
pub mod hid_backend {
    //! Direct USB HID transport backed by `hidapi` (non-admin on Windows/macOS/Linux).

    use std::sync::Mutex;

    use hidapi::{HidApi, HidDevice};

    use super::{HID_REPORT_LEN, YUBICO_VENDOR_ID, YubiKeyTransport};
    use crate::{FactorError, Result};

    /// Real USB HID transport for a physical YubiKey.
    pub struct HidApiTransport {
        device: Mutex<HidDevice>,
    }

    impl HidApiTransport {
        /// Open the first connected YubiKey exposing the OTP/Challenge-Response HID interface.
        pub fn open_first() -> Result<Self> {
            let api = HidApi::new().map_err(|_| FactorError::DeviceNotFound)?;
            let info = api
                .device_list()
                .find(|d| d.vendor_id() == YUBICO_VENDOR_ID && d.interface_number() == 0)
                .ok_or(FactorError::DeviceNotFound)?;
            let device = info
                .open_device(&api)
                .map_err(|_| FactorError::DeviceNotFound)?;
            Ok(Self {
                device: Mutex::new(device),
            })
        }
    }

    impl YubiKeyTransport for HidApiTransport {
        fn write_feature_report(&self, report: &[u8; HID_REPORT_LEN]) -> Result<()> {
            let mut buf = [0u8; HID_REPORT_LEN + 1];
            buf[1..].copy_from_slice(report);
            let dev = self
                .device
                .lock()
                .map_err(|_| FactorError::InvalidRequest("HID mutex poisoned"))?;
            dev.send_feature_report(&buf)
                .map_err(|_| FactorError::UserVerificationFailed)
        }

        fn read_feature_report(&self) -> Result<[u8; HID_REPORT_LEN]> {
            let mut buf = [0u8; HID_REPORT_LEN + 1];
            let dev = self
                .device
                .lock()
                .map_err(|_| FactorError::InvalidRequest("HID mutex poisoned"))?;
            let n = dev
                .get_feature_report(&mut buf)
                .map_err(|_| FactorError::UserVerificationFailed)?;
            if n < HID_REPORT_LEN {
                return Err(FactorError::UserVerificationFailed);
            }
            let mut out = [0u8; HID_REPORT_LEN];
            if n == HID_REPORT_LEN + 1 {
                out.copy_from_slice(&buf[1..]);
            } else {
                out.copy_from_slice(&buf[..HID_REPORT_LEN]);
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    use kleion_crypto::{SecretKey, hmac_sha256};

    use super::*;

    /// In-memory simulated YubiKey HID state machine.
    struct SimYubiKeyTransport {
        secret: SecretKey,
        state: Mutex<SimState>,
    }

    struct SimState {
        rx_frame: [u8; FRAME_TOTAL_LEN],
        response_queue: VecDeque<[u8; HID_REPORT_LEN]>,
        touch_wait_polls: usize,
        corrupt_crc: bool,
    }

    impl SimYubiKeyTransport {
        fn new(secret_byte: u8, touch_wait_polls: usize, corrupt_crc: bool) -> Self {
            Self {
                secret: SecretKey::new([secret_byte; 32]),
                state: Mutex::new(SimState {
                    rx_frame: [0u8; FRAME_TOTAL_LEN],
                    response_queue: VecDeque::new(),
                    touch_wait_polls,
                    corrupt_crc,
                }),
            }
        }
    }

    impl YubiKeyTransport for SimYubiKeyTransport {
        fn write_feature_report(&self, report: &[u8; HID_REPORT_LEN]) -> Result<()> {
            let mut st = self.state.lock().unwrap();
            let seq = usize::from(report[7] & 0x0F);
            let offset = seq * HID_DATA_PER_REPORT;
            st.rx_frame[offset..offset + HID_DATA_PER_REPORT]
                .copy_from_slice(&report[..HID_DATA_PER_REPORT]);

            // Final packet (seq == 9) triggers command processing
            if seq == 9 {
                let mut payload_and_fcs = [0u8; FRAME_PAYLOAD_LEN + 2];
                payload_and_fcs[..FRAME_PAYLOAD_LEN]
                    .copy_from_slice(&st.rx_frame[..FRAME_PAYLOAD_LEN]);
                payload_and_fcs[FRAME_PAYLOAD_LEN] = st.rx_frame[FRAME_PAYLOAD_LEN + 1];
                payload_and_fcs[FRAME_PAYLOAD_LEN + 1] = st.rx_frame[FRAME_PAYLOAD_LEN + 2];
                assert!(crc16_verify(&payload_and_fcs), "host sent invalid CRC-16");

                // Enqueue touch-wait status packets first
                for _ in 0..st.touch_wait_polls {
                    let mut wait_pkt = [0u8; HID_REPORT_LEN];
                    wait_pkt[7] = RESP_TIMEOUT_WAIT_FLAG;
                    st.response_queue.push_back(wait_pkt);
                }

                // Compute 20-byte response + 2-byte CRC-16 FCS
                let full_mac = hmac_sha256(&self.secret, &st.rx_frame[..32]);
                let mut resp = [0u8; 28];
                resp[..20].copy_from_slice(&full_mac[..20]);
                let mut fcs = crc16_fcs(&resp[..20]);
                if st.corrupt_crc {
                    fcs[0] ^= 0xFF;
                }
                resp[20] = fcs[0];
                resp[21] = fcs[1];

                for (i, chunk) in resp.chunks_exact(HID_DATA_PER_REPORT).enumerate() {
                    let mut pkt = [0u8; HID_REPORT_LEN];
                    pkt[..HID_DATA_PER_REPORT].copy_from_slice(chunk);
                    pkt[7] = RESP_PENDING_FLAG | (i as u8);
                    st.response_queue.push_back(pkt);
                }
            }
            Ok(())
        }

        fn read_feature_report(&self) -> Result<[u8; HID_REPORT_LEN]> {
            let mut st = self.state.lock().unwrap();
            Ok(st
                .response_queue
                .pop_front()
                .unwrap_or([0u8; HID_REPORT_LEN]))
        }
    }

    #[test]
    fn crc16_fcs_roundtrip_and_bitflip_detection() {
        let data = b"kleion-yubikey-crc-test";
        let fcs = crc16_fcs(data);
        let mut combined = data.to_vec();
        combined.extend_from_slice(&fcs);
        assert!(crc16_verify(&combined));

        combined[5] ^= 0x01;
        assert!(!crc16_verify(&combined));
    }

    #[test]
    fn hid_protocol_touch_wait_enroll_and_evaluate() {
        let transport = SimYubiKeyTransport::new(0x42, 2, false);
        let provider = YubiKeyHmacProvider::new(transport, YubiKeySlot::Slot2)
            .with_timing(Duration::from_secs(2), Duration::ZERO);

        let events = Arc::new(Mutex::new(Vec::new()));
        let ev_clone = Arc::clone(&events);
        let cb = move |e: FactorEvent| ev_clone.lock().unwrap().push(e);
        let cancel = AtomicBool::new(false);
        let ctx = FactorContext::new(&cancel, Some(&cb));

        let enrolled = provider.enroll("yk-slot2", &ctx).unwrap();
        assert_eq!(enrolled.slot_type, SlotType::YubiKeyHmacSha1);
        assert_eq!(enrolled.raw_output.len(), YUBIKEY_HMAC_LEN);

        // Re-evaluating the same challenge yields identical 20-byte response
        let req = FactorChallenge {
            slot_type: SlotType::YubiKeyHmacSha1,
            label: "yk-slot2",
            credential_id: None,
            rp_id: None,
            challenge: enrolled.challenge.as_ref(),
        };
        let evaluated = provider.evaluate(&req, &ctx).unwrap();
        assert_eq!(evaluated.as_slice(), enrolled.raw_output.as_slice());

        let log = events.lock().unwrap();
        assert!(log.contains(&FactorEvent::WaitingForTouch {
            label: "yk-slot2".into()
        }));
        assert!(log.contains(&FactorEvent::Completed));
    }

    #[test]
    fn hid_protocol_detects_corrupted_crc_and_cancellation() {
        // Corrupted CRC rejected
        let bad_transport = SimYubiKeyTransport::new(0x42, 0, true);
        let bad_provider = YubiKeyHmacProvider::new(bad_transport, YubiKeySlot::Slot2)
            .with_timing(Duration::from_secs(2), Duration::ZERO);
        let cancel = AtomicBool::new(false);
        let ctx = FactorContext::new(&cancel, None);
        assert!(matches!(
            bad_provider.enroll("bad-crc", &ctx),
            Err(FactorError::InvalidRequest(_))
        ));

        // Cancellation aborts during touch wait
        let slow_transport = SimYubiKeyTransport::new(0x42, 10_000, false);
        let slow_provider = YubiKeyHmacProvider::new(slow_transport, YubiKeySlot::Slot2)
            .with_timing(Duration::from_secs(5), Duration::ZERO);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel_flag);
        let cb = move |ev: FactorEvent| {
            if matches!(ev, FactorEvent::WaitingForTouch { .. }) {
                cancel_trigger.store(true, Ordering::Relaxed);
            }
        };
        let ctx = FactorContext::new(&cancel_flag, Some(&cb));
        assert!(matches!(
            slow_provider.enroll("cancel-me", &ctx),
            Err(FactorError::Cancelled)
        ));
    }
}
