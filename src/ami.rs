use std::{net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};
use uuid::Uuid;

use crate::number::validated_number;

const ORIGINATE_SETUP_TIMEOUT: Duration = Duration::from_secs(4);
const ORIGINATE_REPLY_TIMEOUT: Duration = Duration::from_secs(50);
const DTMF_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_FRAME_BYTES: usize = 16 * 1024;

/// One operator-configured AMI socket and one authorized physical line.
#[derive(Clone)]
pub struct Ami {
    address: SocketAddr,
    secret: String,
    inbound_endpoint: String,
    outbound_endpoint: String,
    fxo_sip: SocketAddr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AmiError {
    #[error("invalid Asterisk manager input")]
    InvalidInput,
    #[error("telephone channel is no longer active")]
    InactiveChannel,
    #[error("Asterisk manager action was not submitted")]
    NotSubmitted,
    /// For synchronous Originate, this is not proof that PSTN dialing never began.
    #[error("Asterisk manager rejected the action")]
    Rejected,
    #[error("Asterisk manager action delivery is unknown")]
    DeliveryUnknown,
}

/// Trusted ARI channel snapshot resolved by the controller, never HTTP/client input.
#[derive(Clone, Copy)]
pub struct DtmfChannel<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub state: &'a str,
}

/// The action was written once. Dropping this handle does not cancel or retry it.
#[must_use = "track the acknowledgement or reconcile with the persisted ARI channel ID"]
pub struct PendingOriginate(JoinHandle<Result<(), AmiError>>);

impl PendingOriginate {
    pub async fn acknowledgement(self) -> Result<(), AmiError> {
        self.0.await.unwrap_or(Err(AmiError::DeliveryUnknown))
    }
}

impl Ami {
    pub fn new(
        address: SocketAddr,
        secret: String,
        inbound_endpoint: String,
        outbound_endpoint: String,
        fxo_sip: SocketAddr,
    ) -> Result<Self, AmiError> {
        let valid_endpoint = |value: &str| {
            (1..=80).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        };
        if !address.ip().is_loopback()
            || address.port() == 0
            || fxo_sip.ip().is_unspecified()
            || fxo_sip.port() == 0
            || secret.is_empty()
            || secret.trim() != secret
            || secret.chars().any(char::is_control)
            || !valid_endpoint(&inbound_endpoint)
            || !valid_endpoint(&outbound_endpoint)
        {
            return Err(AmiError::InvalidInput);
        }
        Ok(Self {
            address,
            secret,
            inbound_endpoint,
            outbound_endpoint,
            fxo_sip,
        })
    }

    /// Originate with the dialplan context chosen by the caller. Only contexts
    /// serviced by the shipped dialplan are accepted.
    pub(crate) async fn originate_adapter(
        &self,
        number: &str,
        channel_id: Uuid,
        call_id: Uuid,
        context: &str,
    ) -> Result<PendingOriginate, AmiError> {
        if !matches!(
            context,
            "outbound-ai" | "vcall-rust-manual-outbound" | "vcall-rust-fixture-outbound"
        ) {
            return Err(AmiError::InvalidInput);
        }
        self.originate(number, channel_id, call_id, context).await
    }

    async fn originate(
        &self,
        number: &str,
        channel_id: Uuid,
        call_id: Uuid,
        context: &str,
    ) -> Result<PendingOriginate, AmiError> {
        if !validated_number(number).is_ok_and(|normalized| normalized == number) {
            return Err(AmiError::InvalidInput);
        }
        let dial_number =
            if number.len() == 10 && matches!(number.as_bytes(), [b'0', b'2', b'2'..=b'9', ..]) {
                &number[2..]
            } else {
                number
            };
        let id = Uuid::new_v4();
        // Asterisk 22's Async originate drops PreDialGoSub. Keep the action synchronous
        // inside Asterisk, but let ARI reconciliation start before its reply arrives.
        let action = format!(
            "Action: Originate\r\nActionID: {id}\r\n\
             Channel: PJSIP/{}/sip:{dial_number}@{}\r\nChannelId: {channel_id}\r\n\
             Context: {context}\r\nExten: s\r\nPriority: 1\r\nTimeout: 45000\r\n\
             Codecs: ulaw,alaw\r\nVariable: __CALL_ID={call_id}\r\n\
             PreDialGoSub: vcall-record,s,1({call_id})\r\n\r\n",
            self.outbound_endpoint, self.fxo_sip,
        );
        let mut session = timeout(ORIGINATE_SETUP_TIMEOUT, self.login("telephony-originate"))
            .await
            .map_err(|_| AmiError::NotSubmitted)??;
        timeout(ORIGINATE_SETUP_TIMEOUT, session.write(&action))
            .await
            .map_err(|_| AmiError::DeliveryUnknown)??;
        let deadline = Instant::now() + ORIGINATE_REPLY_TIMEOUT;
        Ok(PendingOriginate(tokio::spawn(async move {
            timeout_at(deadline, session.response(id))
                .await
                .map_err(|_| AmiError::DeliveryUnknown)?
        })))
    }

    /// `still_current` checks active ownership of the same call/channel/mode in the
    /// controller, before login and immediately before write. `Ok` means queued by
    /// Asterisk, not that the remote IVR received the digit. Never retry an unknown result.
    pub async fn send_digit(
        &self,
        channel_id: &str,
        channel: DtmfChannel<'_>,
        digit: char,
        still_current: impl Fn() -> bool,
    ) -> Result<(), AmiError> {
        let bound = channel
            .name
            .strip_prefix("PJSIP/")
            .and_then(|name| name.rsplit_once('-'))
            .is_some_and(|(endpoint, suffix)| {
                (endpoint == self.inbound_endpoint || endpoint == self.outbound_endpoint)
                    && suffix.len() == 8
                    && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
        if !bound
            || channel_id.is_empty()
            || channel.id != channel_id
            || channel.state != "Up"
            || !matches!(digit, '0'..='9' | '*' | '#')
        {
            return Err(AmiError::InvalidInput);
        }
        if !still_current() {
            return Err(AmiError::InactiveChannel);
        }
        let deadline = Instant::now() + DTMF_TIMEOUT;
        let mut session = timeout_at(deadline, self.login("telephony-dtmf"))
            .await
            .map_err(|_| AmiError::NotSubmitted)??;
        let id = Uuid::new_v4();
        let action = format!(
            "Action: PlayDTMF\r\nActionID: {id}\r\nChannel: {}\r\n\
             Digit: {digit}\r\nDuration: 180\r\n\r\n",
            channel.name,
        );
        if !still_current() {
            return Err(AmiError::InactiveChannel);
        }
        // A failed/expired write may be partial; after this point we cannot safely resend.
        timeout_at(deadline, async {
            session.write(&action).await?;
            session.response(id).await
        })
        .await
        .map_err(|_| AmiError::DeliveryUnknown)?
    }

    async fn login(&self, username: &str) -> Result<Session, AmiError> {
        let socket = TcpStream::connect(self.address)
            .await
            .map_err(|_| AmiError::NotSubmitted)?;
        let mut session = Session(BufReader::new(socket));
        if !session
            .line(MAX_FRAME_BYTES)
            .await
            .is_some_and(|line| line.starts_with(b"Asterisk Call Manager/"))
        {
            return Err(AmiError::NotSubmitted);
        }
        let id = Uuid::new_v4();
        session
            .write(&format!(
                "Action: Login\r\nActionID: {id}\r\nUsername: {username}\r\n\
                 Secret: {}\r\nEvents: off\r\n\r\n",
                self.secret,
            ))
            .await
            .map_err(|_| AmiError::NotSubmitted)?;
        session
            .response(id)
            .await
            .map_err(|_| AmiError::NotSubmitted)?;
        Ok(session)
    }
}

struct Session(BufReader<TcpStream>);

impl Session {
    async fn write(&mut self, action: &str) -> Result<(), AmiError> {
        self.0
            .get_mut()
            .write_all(action.as_bytes())
            .await
            .map_err(|_| AmiError::DeliveryUnknown)
    }

    async fn line(&mut self, budget: usize) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        (&mut self.0)
            .take(budget as u64)
            .read_until(b'\n', &mut line)
            .await
            .ok()?;
        line.ends_with(b"\r\n").then_some(line)
    }

    async fn response(&mut self, expected: Uuid) -> Result<(), AmiError> {
        let expected = expected.to_string();
        loop {
            let mut budget = MAX_FRAME_BYTES;
            let mut id = None;
            let mut response = None;
            let mut event = false;
            loop {
                let line = self.line(budget).await.ok_or(AmiError::DeliveryUnknown)?;
                budget -= line.len();
                if line == b"\r\n" {
                    break;
                }
                let line = std::str::from_utf8(&line[..line.len() - 2])
                    .map_err(|_| AmiError::DeliveryUnknown)?;
                let (key, value) = line.split_once(':').ok_or(AmiError::DeliveryUnknown)?;
                let value = value.trim_ascii();
                if key.eq_ignore_ascii_case("ActionID") {
                    if id.replace(value == expected).is_some() {
                        return Err(AmiError::DeliveryUnknown);
                    }
                } else if key.eq_ignore_ascii_case("Response") {
                    let result = match value {
                        "Success" => Ok(()),
                        "Error" => Err(AmiError::Rejected),
                        _ => Err(AmiError::DeliveryUnknown),
                    };
                    if response.replace(result).is_some() {
                        return Err(AmiError::DeliveryUnknown);
                    }
                } else if key.eq_ignore_ascii_case("Event") {
                    event = true;
                }
            }
            if !event && id == Some(true) {
                return response.unwrap_or(Err(AmiError::DeliveryUnknown));
            }
        }
    }
}
