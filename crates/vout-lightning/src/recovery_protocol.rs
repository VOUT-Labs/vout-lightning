
use lightning::ln::msgs::DecodeError;
use lightning::ln::types::ChannelId;
use lightning::ln::wire::Type;
use lightning::util::ser::{BigSize, LengthLimitedRead, Readable, Writeable, Writer};

use bitcoin::Txid;
use bitcoin::hashes::Hash;

use lightning::io;

pub const RGBR_QUERY_CHANNEL_CLOSE: u16 = 60001;
pub const RGBR_CHANNEL_CLOSE_INFO: u16 = 60003;
pub const RGBR_ERROR: u16 = 60005;

pub const RGBR_PROTOCOL_VERSION: u16 = 1;

pub const RGBR_MAX_TEXT_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseStatus {
    Closed,
    Open,
    Unknown,
}

impl CloseStatus {
    fn to_byte(self) -> u8 {
        match self {
            Self::Closed => 0,
            Self::Open => 1,
            Self::Unknown => 2,
        }
    }

    fn from_byte(byte: u8) -> Result<Self, DecodeError> {
        match byte {
            0 => Ok(Self::Closed),
            1 => Ok(Self::Open),
            2 => Ok(Self::Unknown),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerHealth {
    Healthy,
    Recovering,
    Unknown,
}

impl PeerHealth {
    fn to_byte(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Recovering => 1,
            Self::Unknown => 2,
        }
    }

    fn from_byte(byte: u8) -> Result<Self, DecodeError> {
        match byte {
            0 => Ok(Self::Healthy),
            1 => Ok(Self::Recovering),
            2 => Ok(Self::Unknown),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryErrorCode {
    UnsupportedVersion,
    UnknownChannel,
    ChannelNotClosed,
    ConsignmentUnavailable,
    PeerNotAuthorized,
    InternalError,
}

impl RecoveryErrorCode {
    fn to_byte(self) -> u8 {
        match self {
            Self::UnsupportedVersion => 0,
            Self::UnknownChannel => 1,
            Self::ChannelNotClosed => 2,
            Self::ConsignmentUnavailable => 3,
            Self::PeerNotAuthorized => 4,
            Self::InternalError => 5,
        }
    }

    fn from_byte(byte: u8) -> Result<Self, DecodeError> {
        match byte {
            0 => Ok(Self::UnsupportedVersion),
            1 => Ok(Self::UnknownChannel),
            2 => Ok(Self::ChannelNotClosed),
            3 => Ok(Self::ConsignmentUnavailable),
            4 => Ok(Self::PeerNotAuthorized),
            5 => Ok(Self::InternalError),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryChannelClose {
    pub protocol_version: u16,
    pub query_id: u64,
    pub channel_id: ChannelId,
    pub funding_txid: Txid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelCloseInfo {
    pub protocol_version: u16,
    pub query_id: u64,
    pub channel_id: ChannelId,
    pub status: CloseStatus,
    pub close_txid: Option<Txid>,
    pub consignment_url: Option<String>,
    pub rgb_amount: Option<u64>,
    pub peer_health: PeerHealth,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryFailure {
    pub protocol_version: u16,
    pub query_id: u64,
    pub error_code: RecoveryErrorCode,
    pub error_message: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RgbRecoveryMessage {
    Query(QueryChannelClose),
    Info(ChannelCloseInfo),
    Failure(RecoveryFailure),
}

impl RgbRecoveryMessage {
    pub fn query_id(&self) -> u64 {
        match self {
            Self::Query(query) => query.query_id,
            Self::Info(info) => info.query_id,
            Self::Failure(failure) => failure.query_id,
        }
    }
}

impl Type for RgbRecoveryMessage {
    fn type_id(&self) -> u16 {
        match self {
            Self::Query(_) => RGBR_QUERY_CHANNEL_CLOSE,
            Self::Info(_) => RGBR_CHANNEL_CLOSE_INFO,
            Self::Failure(_) => RGBR_ERROR,
        }
    }
}


fn write_record<W: Writer>(writer: &mut W, tlv_type: u64, value: &[u8]) -> Result<(), io::Error> {
    BigSize(tlv_type).write(writer)?;
    BigSize(value.len() as u64).write(writer)?;
    writer.write_all(value)
}

fn write_u16_record<W: Writer>(writer: &mut W, tlv_type: u64, value: u16) -> Result<(), io::Error> {
    write_record(writer, tlv_type, &value.to_be_bytes())
}

fn write_u64_record<W: Writer>(writer: &mut W, tlv_type: u64, value: u64) -> Result<(), io::Error> {
    write_record(writer, tlv_type, &value.to_be_bytes())
}

fn write_byte_record<W: Writer>(writer: &mut W, tlv_type: u64, value: u8) -> Result<(), io::Error> {
    write_record(writer, tlv_type, &[value])
}

fn write_txid_record<W: Writer>(
    writer: &mut W, tlv_type: u64, txid: &Txid,
) -> Result<(), io::Error> {
    write_record(writer, tlv_type, txid.as_raw_hash().as_byte_array())
}

struct Record {
    tlv_type: u64,
    value: Vec<u8>,
}

fn read_stream<R: LengthLimitedRead>(buffer: &mut R) -> Result<Vec<Record>, DecodeError> {
    let mut records: Vec<Record> = Vec::new();
    while buffer.remaining_bytes() > 0 {
        let tlv_type = BigSize::read(buffer)?.0;
        let length = BigSize::read(buffer)?.0;
        if length > buffer.remaining_bytes() {
            return Err(DecodeError::ShortRead);
        }
        if let Some(previous) = records.last() {
            if tlv_type <= previous.tlv_type {
                return Err(DecodeError::InvalidValue);
            }
        }
        let mut value = vec![0u8; length as usize];
        buffer.read_exact(&mut value).map_err(|_| DecodeError::ShortRead)?;
        records.push(Record { tlv_type, value });
    }
    Ok(records)
}

struct Fields(Vec<Record>);

impl Fields {
    fn take(&mut self, tlv_type: u64) -> Option<Vec<u8>> {
        let index = self.0.iter().position(|record| record.tlv_type == tlv_type)?;
        Some(self.0.remove(index).value)
    }

    fn u16(&mut self, tlv_type: u64) -> Result<Option<u16>, DecodeError> {
        match self.take(tlv_type) {
            None => Ok(None),
            Some(value) => {
                let bytes: [u8; 2] = value.try_into().map_err(|_| DecodeError::InvalidValue)?;
                Ok(Some(u16::from_be_bytes(bytes)))
            },
        }
    }

    fn u64(&mut self, tlv_type: u64) -> Result<Option<u64>, DecodeError> {
        match self.take(tlv_type) {
            None => Ok(None),
            Some(value) => {
                let bytes: [u8; 8] = value.try_into().map_err(|_| DecodeError::InvalidValue)?;
                Ok(Some(u64::from_be_bytes(bytes)))
            },
        }
    }

    fn byte(&mut self, tlv_type: u64) -> Result<Option<u8>, DecodeError> {
        match self.take(tlv_type) {
            None => Ok(None),
            Some(value) if value.len() == 1 => Ok(Some(value[0])),
            Some(_) => Err(DecodeError::InvalidValue),
        }
    }

    fn bytes32(&mut self, tlv_type: u64) -> Result<Option<[u8; 32]>, DecodeError> {
        match self.take(tlv_type) {
            None => Ok(None),
            Some(value) => {
                Ok(Some(value.try_into().map_err(|_| DecodeError::InvalidValue)?))
            },
        }
    }

    fn txid(&mut self, tlv_type: u64) -> Result<Option<Txid>, DecodeError> {
        Ok(self.bytes32(tlv_type)?.map(Txid::from_byte_array))
    }

    fn text(&mut self, tlv_type: u64) -> Result<Option<String>, DecodeError> {
        match self.take(tlv_type) {
            None => Ok(None),
            Some(value) if value.len() > RGBR_MAX_TEXT_BYTES => Err(DecodeError::InvalidValue),
            Some(value) => {
                String::from_utf8(value).map(Some).map_err(|_| DecodeError::InvalidValue)
            },
        }
    }

    fn finish(self) -> Result<(), DecodeError> {
        for record in self.0 {
            if record.tlv_type % 2 == 0 {
                return Err(DecodeError::UnknownRequiredFeature);
            }
        }
        Ok(())
    }
}

fn require<T>(field: Option<T>) -> Result<T, DecodeError> {
    field.ok_or(DecodeError::InvalidValue)
}

impl Writeable for RgbRecoveryMessage {
    fn write<W: Writer>(&self, writer: &mut W) -> Result<(), io::Error> {
        match self {
            Self::Query(query) => {
                write_u16_record(writer, 0, query.protocol_version)?;
                write_u64_record(writer, 2, query.query_id)?;
                write_record(writer, 4, &query.channel_id.0)?;
                write_txid_record(writer, 6, &query.funding_txid)
            },
            Self::Info(info) => {
                write_u16_record(writer, 0, info.protocol_version)?;
                write_u64_record(writer, 2, info.query_id)?;
                write_record(writer, 4, &info.channel_id.0)?;
                write_byte_record(writer, 6, info.status.to_byte())?;
                if let Some(txid) = &info.close_txid {
                    write_txid_record(writer, 8, txid)?;
                }
                if let Some(url) = &info.consignment_url {
                    write_record(writer, 10, url.as_bytes())?;
                }
                if let Some(amount) = info.rgb_amount {
                    write_u64_record(writer, 12, amount)?;
                }
                write_byte_record(writer, 14, info.peer_health.to_byte())
            },
            Self::Failure(failure) => {
                write_u16_record(writer, 0, failure.protocol_version)?;
                write_u64_record(writer, 2, failure.query_id)?;
                write_byte_record(writer, 4, failure.error_code.to_byte())?;
                match &failure.error_message {
                    Some(message) => write_record(writer, 6, message.as_bytes()),
                    None => Ok(()),
                }
            },
        }
    }
}

pub fn read_message<R: LengthLimitedRead>(
    message_type: u16, buffer: &mut R,
) -> Result<Option<RgbRecoveryMessage>, DecodeError> {
    if !matches!(
        message_type,
        RGBR_QUERY_CHANNEL_CLOSE | RGBR_CHANNEL_CLOSE_INFO | RGBR_ERROR
    ) {
        return Ok(None);
    }
    let mut fields = Fields(read_stream(buffer)?);
    let protocol_version = require(fields.u16(0)?)?;
    let query_id = require(fields.u64(2)?)?;
    let message = match message_type {
        RGBR_QUERY_CHANNEL_CLOSE => {
            let channel_id = ChannelId(require(fields.bytes32(4)?)?);
            let funding_txid = require(fields.txid(6)?)?;
            fields.finish()?;
            RgbRecoveryMessage::Query(QueryChannelClose {
                protocol_version,
                query_id,
                channel_id,
                funding_txid,
            })
        },
        RGBR_CHANNEL_CLOSE_INFO => {
            let channel_id = ChannelId(require(fields.bytes32(4)?)?);
            let status = CloseStatus::from_byte(require(fields.byte(6)?)?)?;
            let close_txid = fields.txid(8)?;
            let consignment_url = fields.text(10)?;
            let rgb_amount = fields.u64(12)?;
            let peer_health = PeerHealth::from_byte(require(fields.byte(14)?)?)?;
            fields.finish()?;
            match status {
                CloseStatus::Closed => {
                    if close_txid.is_none() || consignment_url.is_none() {
                        return Err(DecodeError::InvalidValue);
                    }
                },
                CloseStatus::Open | CloseStatus::Unknown => {
                    if close_txid.is_some() || consignment_url.is_some() || rgb_amount.is_some() {
                        return Err(DecodeError::InvalidValue);
                    }
                },
            }
            RgbRecoveryMessage::Info(ChannelCloseInfo {
                protocol_version,
                query_id,
                channel_id,
                status,
                close_txid,
                consignment_url,
                rgb_amount,
                peer_health,
            })
        },
        _ => {
            let error_code = RecoveryErrorCode::from_byte(require(fields.byte(4)?)?)?;
            let error_message = fields.text(6)?;
            fields.finish()?;
            RgbRecoveryMessage::Failure(RecoveryFailure {
                protocol_version,
                query_id,
                error_code,
                error_message,
            })
        },
    };
    Ok(Some(message))
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelCloseAnswer {
    pub status: CloseStatus,
    pub close_txid: Option<Txid>,
    pub consignment_url: Option<String>,
    pub rgb_amount: Option<u64>,
}

pub trait RgbRecoveryResponder: Send + Sync {
    fn channel_close(
        &self, peer: bitcoin::secp256k1::PublicKey, channel_id: ChannelId, funding_txid: Txid,
    ) -> Result<ChannelCloseAnswer, RecoveryErrorCode>;

    fn peer_health(&self) -> PeerHealth {
        PeerHealth::Healthy
    }
}

pub struct NoChannelsToRecover;

impl RgbRecoveryResponder for NoChannelsToRecover {
    fn channel_close(
        &self, _peer: bitcoin::secp256k1::PublicKey, _channel_id: ChannelId, _funding_txid: Txid,
    ) -> Result<ChannelCloseAnswer, RecoveryErrorCode> {
        Err(RecoveryErrorCode::UnknownChannel)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryOutcome {
    Answered(ChannelCloseInfo),
    Refused(RecoveryFailure),
    Disconnected,
}

const RGBR_QUEUE_LIMIT: usize = 64;

pub struct RgbRecoveryHandler {
    responder: std::sync::Arc<dyn RgbRecoveryResponder>,
    outbound: std::sync::Mutex<Vec<(bitcoin::secp256k1::PublicKey, RgbRecoveryMessage)>>,
    pending: std::sync::Mutex<
        std::collections::HashMap<u64, (bitcoin::secp256k1::PublicKey, Option<RecoveryOutcome>)>,
    >,
    next_query_id: std::sync::atomic::AtomicU64,
    advertises: bool,
}

impl RgbRecoveryHandler {
    pub fn new(responder: std::sync::Arc<dyn RgbRecoveryResponder>, first_query_id: u64) -> Self {
        Self {
            responder,
            outbound: std::sync::Mutex::new(Vec::new()),
            pending: std::sync::Mutex::new(std::collections::HashMap::new()),
            next_query_id: std::sync::atomic::AtomicU64::new(first_query_id),
            advertises: true,
        }
    }

    pub fn asking_only(first_query_id: u64) -> Self {
        Self { advertises: false, ..Self::new(std::sync::Arc::new(NoChannelsToRecover), first_query_id) }
    }

    pub fn ask(
        &self, peer: bitcoin::secp256k1::PublicKey, channel_id: ChannelId, funding_txid: Txid,
    ) -> u64 {
        let query_id =
            self.next_query_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.pending.lock().unwrap().insert(query_id, (peer, None));
        self.enqueue(
            peer,
            RgbRecoveryMessage::Query(QueryChannelClose {
                protocol_version: RGBR_PROTOCOL_VERSION,
                query_id,
                channel_id,
                funding_txid,
            }),
        );
        query_id
    }

    pub fn take_outcome(&self, query_id: u64) -> Option<RecoveryOutcome> {
        let mut pending = self.pending.lock().unwrap();
        match pending.get(&query_id) {
            Some((_, Some(_))) => pending.remove(&query_id).and_then(|(_, outcome)| outcome),
            _ => None,
        }
    }

    fn enqueue(
        &self, peer: bitcoin::secp256k1::PublicKey, message: RgbRecoveryMessage,
    ) {
        let mut outbound = self.outbound.lock().unwrap();
        if outbound.len() >= RGBR_QUEUE_LIMIT {
            outbound.remove(0);
        }
        outbound.push((peer, message));
    }

    fn info(
        &self, query_id: u64, channel_id: ChannelId, answer: ChannelCloseAnswer,
    ) -> Result<ChannelCloseInfo, RecoveryErrorCode> {
        let ChannelCloseAnswer { status, close_txid, consignment_url, rgb_amount } = answer;
        let (close_txid, consignment_url, rgb_amount) = match status {
            CloseStatus::Closed => {
                if close_txid.is_none() || consignment_url.is_none() {
                    return Err(RecoveryErrorCode::ConsignmentUnavailable);
                }
                (close_txid, consignment_url, rgb_amount)
            },
            CloseStatus::Open | CloseStatus::Unknown => (None, None, None),
        };
        Ok(ChannelCloseInfo {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id,
            channel_id,
            status,
            close_txid,
            consignment_url,
            rgb_amount,
            peer_health: self.responder.peer_health(),
        })
    }

    fn answer(&self, peer: bitcoin::secp256k1::PublicKey, query: QueryChannelClose) {
        if query.protocol_version != RGBR_PROTOCOL_VERSION {
            self.enqueue(peer, self.failure(query.query_id, RecoveryErrorCode::UnsupportedVersion));
            return;
        }
        let reply = match self
            .responder
            .channel_close(peer, query.channel_id, query.funding_txid)
            .and_then(|answer| self.info(query.query_id, query.channel_id, answer))
        {
            Ok(info) => RgbRecoveryMessage::Info(info),
            Err(error_code) => self.failure(query.query_id, error_code),
        };
        self.enqueue(peer, reply);
    }

    fn failure(&self, query_id: u64, error_code: RecoveryErrorCode) -> RgbRecoveryMessage {
        RgbRecoveryMessage::Failure(RecoveryFailure {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id,
            error_code,
            error_message: None,
        })
    }

    fn resolve(
        &self, peer: bitcoin::secp256k1::PublicKey, query_id: u64, outcome: RecoveryOutcome,
    ) {
        let mut pending = self.pending.lock().unwrap();
        if let Some((asked, slot @ None)) = pending.get_mut(&query_id).map(|entry| {
            let (asked, slot) = entry;
            (*asked, slot)
        }) {
            if asked == peer {
                *slot = Some(outcome);
            }
        }
    }
}

impl lightning::ln::wire::CustomMessageReader for RgbRecoveryHandler {
    type CustomMessage = RgbRecoveryMessage;

    fn read<R: LengthLimitedRead>(
        &self, message_type: u16, buffer: &mut R,
    ) -> Result<Option<Self::CustomMessage>, DecodeError> {
        read_message(message_type, buffer)
    }
}

impl lightning::ln::peer_handler::CustomMessageHandler for RgbRecoveryHandler {
    fn handle_custom_message(
        &self, msg: Self::CustomMessage, sender_node_id: bitcoin::secp256k1::PublicKey,
    ) -> Result<(), lightning::ln::msgs::LightningError> {
        match msg {
            RgbRecoveryMessage::Query(query) => self.answer(sender_node_id, query),
            RgbRecoveryMessage::Info(info) => {
                self.resolve(sender_node_id, info.query_id, RecoveryOutcome::Answered(info))
            },
            RgbRecoveryMessage::Failure(failure) => self.resolve(
                sender_node_id,
                failure.query_id,
                RecoveryOutcome::Refused(failure),
            ),
        }
        Ok(())
    }

    fn get_and_clear_pending_msg(
        &self,
    ) -> Vec<(bitcoin::secp256k1::PublicKey, Self::CustomMessage)> {
        std::mem::take(&mut *self.outbound.lock().unwrap())
    }

    fn peer_disconnected(&self, their_node_id: bitcoin::secp256k1::PublicKey) {
        let mut pending = self.pending.lock().unwrap();
        for (asked, outcome) in pending.values_mut() {
            if *asked == their_node_id && outcome.is_none() {
                *outcome = Some(RecoveryOutcome::Disconnected);
            }
        }
        self.outbound.lock().unwrap().retain(|(peer, _)| *peer != their_node_id);
    }

    fn peer_connected(
        &self, _their_node_id: bitcoin::secp256k1::PublicKey,
        _msg: &lightning::ln::msgs::Init, _inbound: bool,
    ) -> Result<(), ()> {
        Ok(())
    }

    fn provided_node_features(&self) -> lightning::types::features::NodeFeatures {
        let mut features = lightning::types::features::NodeFeatures::empty();
        if self.advertises {
            features.set_rgb_recovery_optional();
        }
        features
    }

    fn provided_init_features(
        &self, _their_node_id: bitcoin::secp256k1::PublicKey,
    ) -> lightning::types::features::InitFeatures {
        let mut features = lightning::types::features::InitFeatures::empty();
        if self.advertises {
            features.set_rgb_recovery_optional();
        }
        features
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    use lightning::ln::peer_handler::CustomMessageHandler;
    use lightning::ln::wire::CustomMessageReader;
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use std::sync::Arc;

    fn peer(byte: u8) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
    }

    struct OneClosedChannel {
        counterparty: PublicKey,
        channel_id: ChannelId,
        funding_txid: Txid,
        answer: ChannelCloseAnswer,
        health: PeerHealth,
    }

    impl RgbRecoveryResponder for OneClosedChannel {
        fn channel_close(
            &self, peer: PublicKey, channel_id: ChannelId, funding_txid: Txid,
        ) -> Result<ChannelCloseAnswer, RecoveryErrorCode> {
            if peer != self.counterparty
                || channel_id != self.channel_id
                || funding_txid != self.funding_txid
            {
                return Err(RecoveryErrorCode::UnknownChannel);
            }
            Ok(self.answer.clone())
        }

        fn peer_health(&self) -> PeerHealth {
            self.health
        }
    }

    fn closed_responder(health: PeerHealth) -> Arc<OneClosedChannel> {
        Arc::new(OneClosedChannel {
            counterparty: peer(1),
            channel_id: ChannelId([9; 32]),
            funding_txid: txid(9),
            answer: ChannelCloseAnswer {
                status: CloseStatus::Closed,
                close_txid: Some(txid(10)),
                consignment_url: Some("https://ln.example.invalid/c/tok".to_owned()),
                rgb_amount: Some(5_000),
            },
            health,
        })
    }

    fn query_of(channel: ChannelId, funding: Txid) -> RgbRecoveryMessage {
        RgbRecoveryMessage::Query(QueryChannelClose {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id: 1,
            channel_id: channel,
            funding_txid: funding,
        })
    }

    #[test]
    fn a_counterparty_is_answered_and_a_stranger_is_not() {
        let handler = RgbRecoveryHandler::new(closed_responder(PeerHealth::Healthy), 0);
        handler
            .handle_custom_message(query_of(ChannelId([9; 32]), txid(9)), peer(1))
            .unwrap();
        handler
            .handle_custom_message(query_of(ChannelId([9; 32]), txid(9)), peer(2))
            .unwrap();
        let sent = handler.get_and_clear_pending_msg();
        assert_eq!(sent.len(), 2);
        match &sent[0] {
            (to, RgbRecoveryMessage::Info(info)) => {
                assert_eq!(*to, peer(1));
                assert_eq!(info.status, CloseStatus::Closed);
                assert!(info.consignment_url.is_some());
            },
            other => panic!("{other:?}"),
        }
        match &sent[1] {
            (to, RgbRecoveryMessage::Failure(failure)) => {
                assert_eq!(*to, peer(2));
                assert_eq!(failure.error_code, RecoveryErrorCode::UnknownChannel);
                assert!(failure.error_message.is_none());
            },
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_responder_that_cannot_produce_the_consignment_refuses_rather_than_sending_half_an_answer() {
        struct NoUrl;
        impl RgbRecoveryResponder for NoUrl {
            fn channel_close(
                &self, _peer: PublicKey, _channel: ChannelId, _funding: Txid,
            ) -> Result<ChannelCloseAnswer, RecoveryErrorCode> {
                Ok(ChannelCloseAnswer {
                    status: CloseStatus::Closed,
                    close_txid: Some(txid(1)),
                    consignment_url: None,
                    rgb_amount: Some(1),
                })
            }
        }
        let handler = RgbRecoveryHandler::new(Arc::new(NoUrl), 0);
        handler.handle_custom_message(query_of(ChannelId([1; 32]), txid(1)), peer(1)).unwrap();
        match &handler.get_and_clear_pending_msg()[0] {
            (_, RgbRecoveryMessage::Failure(failure)) => {
                assert_eq!(failure.error_code, RecoveryErrorCode::ConsignmentUnavailable)
            },
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_open_channel_answer_never_carries_close_fields_even_if_a_responder_sets_them() {
        struct Confused;
        impl RgbRecoveryResponder for Confused {
            fn channel_close(
                &self, _peer: PublicKey, _channel: ChannelId, _funding: Txid,
            ) -> Result<ChannelCloseAnswer, RecoveryErrorCode> {
                Ok(ChannelCloseAnswer {
                    status: CloseStatus::Open,
                    close_txid: Some(txid(1)),
                    consignment_url: Some("u".to_owned()),
                    rgb_amount: Some(1),
                })
            }
        }
        let handler = RgbRecoveryHandler::new(Arc::new(Confused), 0);
        handler.handle_custom_message(query_of(ChannelId([1; 32]), txid(1)), peer(1)).unwrap();
        match &handler.get_and_clear_pending_msg()[0] {
            (_, RgbRecoveryMessage::Info(info)) => {
                assert_eq!(info.status, CloseStatus::Open);
                assert!(info.close_txid.is_none());
                assert!(info.consignment_url.is_none());
                assert!(info.rgb_amount.is_none());
            },
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_the_peer_a_query_went_to_can_answer_it() {
        let handler = RgbRecoveryHandler::asking_only(7);
        let query_id = handler.ask(peer(1), ChannelId([3; 32]), txid(3));
        assert_eq!(query_id, 7);
        let forged = ChannelCloseInfo {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id,
            channel_id: ChannelId([3; 32]),
            status: CloseStatus::Closed,
            close_txid: Some(txid(4)),
            consignment_url: Some("https://attacker.invalid/c/x".to_owned()),
            rgb_amount: Some(1),
            peer_health: PeerHealth::Healthy,
        };
        handler
            .handle_custom_message(RgbRecoveryMessage::Info(forged.clone()), peer(2))
            .unwrap();
        assert_eq!(handler.take_outcome(query_id), None);
        handler.handle_custom_message(RgbRecoveryMessage::Info(forged), peer(1)).unwrap();
        assert!(matches!(handler.take_outcome(query_id), Some(RecoveryOutcome::Answered(_))));
        assert_eq!(handler.take_outcome(query_id), None);
    }

    #[test]
    fn the_first_answer_stands_and_a_disconnect_ends_the_wait() {
        let handler = RgbRecoveryHandler::asking_only(0);
        let first = handler.ask(peer(1), ChannelId([1; 32]), txid(1));
        let second = handler.ask(peer(2), ChannelId([2; 32]), txid(2));
        assert_ne!(first, second);
        handler
            .handle_custom_message(
                RgbRecoveryMessage::Failure(RecoveryFailure {
                    protocol_version: RGBR_PROTOCOL_VERSION,
                    query_id: first,
                    error_code: RecoveryErrorCode::ChannelNotClosed,
                    error_message: None,
                }),
                peer(1),
            )
            .unwrap();
        handler
            .handle_custom_message(
                RgbRecoveryMessage::Failure(RecoveryFailure {
                    protocol_version: RGBR_PROTOCOL_VERSION,
                    query_id: first,
                    error_code: RecoveryErrorCode::InternalError,
                    error_message: None,
                }),
                peer(1),
            )
            .unwrap();
        match handler.take_outcome(first) {
            Some(RecoveryOutcome::Refused(failure)) => {
                assert_eq!(failure.error_code, RecoveryErrorCode::ChannelNotClosed)
            },
            other => panic!("{other:?}"),
        }
        assert_eq!(handler.take_outcome(second), None);
        handler.peer_disconnected(peer(2));
        assert_eq!(handler.take_outcome(second), Some(RecoveryOutcome::Disconnected));
        assert!(handler.get_and_clear_pending_msg().iter().all(|(to, _)| *to != peer(2)));
    }

    #[test]
    fn a_version_this_node_does_not_know_is_refused_by_query_id_rather_than_dropped() {
        let handler = RgbRecoveryHandler::new(closed_responder(PeerHealth::Healthy), 0);
        let mut future = Vec::new();
        future.extend_from_slice(&[0x00, 0x02, 0x00, 0x09]);
        future.extend_from_slice(&[0x02, 0x08]);
        future.extend_from_slice(&42u64.to_be_bytes());
        future.extend_from_slice(&[0x04, 0x20]);
        future.extend_from_slice(&[9; 32]);
        future.extend_from_slice(&[0x06, 0x20]);
        future.extend_from_slice(&[9; 32]);
        let mut slice = &future[..];
        let message = handler.read(RGBR_QUERY_CHANNEL_CLOSE, &mut slice).unwrap().unwrap();
        handler.handle_custom_message(message, peer(1)).unwrap();
        match &handler.get_and_clear_pending_msg()[0] {
            (_, RgbRecoveryMessage::Failure(failure)) => {
                assert_eq!(failure.query_id, 42);
                assert_eq!(failure.error_code, RecoveryErrorCode::UnsupportedVersion);
            },
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_a_node_that_answers_advertises_that_it_does() {
        let answering = RgbRecoveryHandler::new(closed_responder(PeerHealth::Healthy), 0);
        assert!(answering.provided_init_features(peer(1)).supports_rgb_recovery());
        assert!(answering.provided_node_features().supports_rgb_recovery());

        let asking = RgbRecoveryHandler::asking_only(0);
        assert!(!asking.provided_init_features(peer(1)).supports_rgb_recovery());
        assert!(!asking.provided_node_features().supports_rgb_recovery());
        asking.handle_custom_message(query_of(ChannelId([1; 32]), txid(1)), peer(1)).unwrap();
        assert!(matches!(
            asking.get_and_clear_pending_msg()[0],
            (_, RgbRecoveryMessage::Failure(_))
        ));
    }

    #[test]
    fn a_recovering_counterparty_says_so_in_every_answer() {
        let handler = RgbRecoveryHandler::new(closed_responder(PeerHealth::Recovering), 0);
        handler.handle_custom_message(query_of(ChannelId([9; 32]), txid(9)), peer(1)).unwrap();
        match &handler.get_and_clear_pending_msg()[0] {
            (_, RgbRecoveryMessage::Info(info)) => {
                assert_eq!(info.peer_health, PeerHealth::Recovering)
            },
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_flood_of_queries_does_not_grow_without_bound() {
        let handler = RgbRecoveryHandler::new(closed_responder(PeerHealth::Healthy), 0);
        for _ in 0..(RGBR_QUEUE_LIMIT * 3) {
            handler.handle_custom_message(query_of(ChannelId([9; 32]), txid(9)), peer(1)).unwrap();
        }
        assert_eq!(handler.get_and_clear_pending_msg().len(), RGBR_QUEUE_LIMIT);
    }

    fn txid(byte: u8) -> Txid {
        Txid::from_byte_array([byte; 32])
    }

    fn encode(message: &RgbRecoveryMessage) -> Vec<u8> {
        let mut bytes = Vec::new();
        message.write(&mut bytes).unwrap();
        bytes
    }

    fn decode(type_id: u16, bytes: &[u8]) -> Result<Option<RgbRecoveryMessage>, DecodeError> {
        let mut slice = bytes;
        read_message(type_id, &mut slice)
    }

    fn roundtrip(message: RgbRecoveryMessage) {
        let bytes = encode(&message);
        assert_eq!(decode(message.type_id(), &bytes).unwrap(), Some(message));
    }

    #[test]
    fn a_query_is_framed_exactly_as_the_blip_spells_it() {
        let message = RgbRecoveryMessage::Query(QueryChannelClose {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id: 0x0102_0304_0506_0708,
            channel_id: ChannelId([0x11; 32]),
            funding_txid: txid(0x22),
        });
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);
        expected.extend_from_slice(&[0x02, 0x08]);
        expected.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        expected.extend_from_slice(&[0x04, 0x20]);
        expected.extend_from_slice(&[0x11; 32]);
        expected.extend_from_slice(&[0x06, 0x20]);
        expected.extend_from_slice(&[0x22; 32]);
        assert_eq!(encode(&message), expected);
        assert_eq!(message.type_id(), 60001);
    }

    #[test]
    fn a_url_is_written_bare_with_no_length_of_its_own() {
        const URL: &str = "https://ln.example.invalid/c/abc";
        let message = RgbRecoveryMessage::Info(ChannelCloseInfo {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id: 7,
            channel_id: ChannelId([0x33; 32]),
            status: CloseStatus::Closed,
            close_txid: Some(txid(0x44)),
            consignment_url: Some(URL.to_owned()),
            rgb_amount: Some(5_000),
            peer_health: PeerHealth::Healthy,
        });
        let bytes = encode(&message);
        let mut expected = vec![0x0a, URL.len() as u8];
        expected.extend_from_slice(URL.as_bytes());
        assert!(
            bytes.windows(expected.len()).any(|window| window == &expected[..]),
            "the URL record carries the TLV length and nothing else"
        );
        roundtrip(message);
    }

    #[test]
    fn every_message_round_trips_including_its_optional_fields() {
        roundtrip(RgbRecoveryMessage::Query(QueryChannelClose {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id: u64::MAX,
            channel_id: ChannelId([0; 32]),
            funding_txid: txid(1),
        }));
        for status in [CloseStatus::Open, CloseStatus::Unknown] {
            roundtrip(RgbRecoveryMessage::Info(ChannelCloseInfo {
                protocol_version: RGBR_PROTOCOL_VERSION,
                query_id: 1,
                channel_id: ChannelId([2; 32]),
                status,
                close_txid: None,
                consignment_url: None,
                rgb_amount: None,
                peer_health: PeerHealth::Recovering,
            }));
        }
        roundtrip(RgbRecoveryMessage::Info(ChannelCloseInfo {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id: 1,
            channel_id: ChannelId([2; 32]),
            status: CloseStatus::Closed,
            close_txid: Some(txid(3)),
            consignment_url: Some("u".to_owned()),
            rgb_amount: None,
            peer_health: PeerHealth::Unknown,
        }));
        for message in [None, Some("no such channel".to_owned())] {
            roundtrip(RgbRecoveryMessage::Failure(RecoveryFailure {
                protocol_version: RGBR_PROTOCOL_VERSION,
                query_id: 9,
                error_code: RecoveryErrorCode::UnknownChannel,
                error_message: message,
            }));
        }
    }

    #[test]
    fn a_message_type_this_does_not_own_is_offered_back_rather_than_refused() {
        assert_eq!(decode(60007, &[]).unwrap(), None);
        assert_eq!(decode(1, &[]).unwrap(), None);
    }

    #[test]
    fn an_unknown_odd_field_is_ignored_and_an_unknown_even_one_is_an_error() {
        let base = encode(&RgbRecoveryMessage::Failure(RecoveryFailure {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id: 4,
            error_code: RecoveryErrorCode::InternalError,
            error_message: None,
        }));
        let mut odd = base.clone();
        odd.extend_from_slice(&[0x09, 0x01, 0xff]);
        assert!(matches!(decode(RGBR_ERROR, &odd), Ok(Some(_))));
        let mut even = base;
        even.extend_from_slice(&[0x08, 0x01, 0xff]);
        assert!(matches!(decode(RGBR_ERROR, &even), Err(DecodeError::UnknownRequiredFeature)));
    }

    #[test]
    fn records_out_of_order_or_repeated_are_refused() {
        let mut descending = Vec::new();
        descending.extend_from_slice(&[0x02, 0x08]);
        descending.extend_from_slice(&1u64.to_be_bytes());
        descending.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);
        assert!(decode(RGBR_ERROR, &descending).is_err());

        let mut repeated = Vec::new();
        repeated.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);
        repeated.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);
        assert!(decode(RGBR_ERROR, &repeated).is_err());
    }

    #[test]
    fn a_missing_required_field_is_invalid_rather_than_defaulted() {
        let full = encode(&RgbRecoveryMessage::Query(QueryChannelClose {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id: 1,
            channel_id: ChannelId([5; 32]),
            funding_txid: txid(6),
        }));
        let without_funding = &full[..full.len() - 34];
        assert!(decode(RGBR_QUERY_CHANNEL_CLOSE, without_funding).is_err());
        assert!(decode(RGBR_QUERY_CHANNEL_CLOSE, &full[..4]).is_err());
    }

    #[test]
    fn a_status_and_its_conditional_fields_have_to_agree() {
        let mut closed_without_url = Vec::new();
        closed_without_url.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);
        closed_without_url.extend_from_slice(&[0x02, 0x08]);
        closed_without_url.extend_from_slice(&1u64.to_be_bytes());
        closed_without_url.extend_from_slice(&[0x04, 0x20]);
        closed_without_url.extend_from_slice(&[7; 32]);
        closed_without_url.extend_from_slice(&[0x06, 0x01, 0x00]);
        closed_without_url.extend_from_slice(&[0x0e, 0x01, 0x00]);
        assert!(decode(RGBR_CHANNEL_CLOSE_INFO, &closed_without_url).is_err());

        let open_with_close = encode(&RgbRecoveryMessage::Info(ChannelCloseInfo {
            protocol_version: RGBR_PROTOCOL_VERSION,
            query_id: 1,
            channel_id: ChannelId([7; 32]),
            status: CloseStatus::Closed,
            close_txid: Some(txid(8)),
            consignment_url: Some("u".to_owned()),
            rgb_amount: None,
            peer_health: PeerHealth::Healthy,
        }));
        let mut flipped = open_with_close;
        let status = flipped.windows(3).position(|w| w == [0x06, 0x01, 0x00]).unwrap();
        flipped[status + 2] = 1;
        assert!(decode(RGBR_CHANNEL_CLOSE_INFO, &flipped).is_err());
    }

    #[test]
    fn an_enumerated_value_this_version_does_not_define_is_refused() {
        assert!(CloseStatus::from_byte(3).is_err());
        assert!(PeerHealth::from_byte(3).is_err());
        assert!(RecoveryErrorCode::from_byte(6).is_err());
    }

    #[test]
    fn oversized_text_is_refused_on_the_way_in_as_well_as_out() {
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);
        oversized.extend_from_slice(&[0x02, 0x08]);
        oversized.extend_from_slice(&1u64.to_be_bytes());
        oversized.extend_from_slice(&[0x04, 0x01, 0x05]);
        let text = vec![b'a'; RGBR_MAX_TEXT_BYTES + 1];
        oversized.push(0x06);
        BigSize(text.len() as u64).write(&mut oversized).unwrap();
        oversized.extend_from_slice(&text);
        assert!(decode(RGBR_ERROR, &oversized).is_err());
    }

    #[test]
    fn a_record_longer_than_the_message_is_a_decode_error_not_a_short_read() {
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);
        truncated.extend_from_slice(&[0x02, 0x40]);
        assert!(matches!(decode(RGBR_ERROR, &truncated), Err(DecodeError::ShortRead)));
    }

    #[test]
    fn an_unknown_version_still_decodes_so_the_handler_can_refuse_it_by_query_id() {
        let mut future = Vec::new();
        future.extend_from_slice(&[0x00, 0x02, 0x00, 0x09]);
        future.extend_from_slice(&[0x02, 0x08]);
        future.extend_from_slice(&77u64.to_be_bytes());
        future.extend_from_slice(&[0x04, 0x20]);
        future.extend_from_slice(&[1; 32]);
        future.extend_from_slice(&[0x06, 0x20]);
        future.extend_from_slice(&[2; 32]);
        let mut slice = &future[..];
        let message = read_message(RGBR_QUERY_CHANNEL_CLOSE, &mut slice).unwrap().unwrap();
        match message {
            RgbRecoveryMessage::Query(query) => {
                assert_eq!(query.protocol_version, 9);
                assert_eq!(query.query_id, 77);
            },
            other => panic!("{other:?}"),
        }
    }
}
