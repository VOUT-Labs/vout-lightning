#[cfg(not(test))]
pub(crate) const FIXED: Option<vout_domain::RgbEndpoints> = None;

pub(crate) fn line(message: &str) {
    eprintln!("{message}");
}

pub(crate) struct RgbRecipientConsignmentPayload(zeroize::Zeroizing<Vec<u8>>);

impl RgbRecipientConsignmentPayload {
    pub(crate) fn from_trusted_rgb_adapter(bytes: Vec<u8>) -> Result<Self, ()> {
        let bytes = zeroize::Zeroizing::new(bytes);
        if bytes.is_empty() || bytes.len() > vout_domain::RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES {
            return Err(());
        }
        Ok(Self(bytes))
    }

    pub(crate) fn bytes_for_trusted_rgb_adapter(&self) -> &[u8] {
        &self.0
    }
}
