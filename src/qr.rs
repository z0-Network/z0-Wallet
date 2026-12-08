//! QR codes of z0 addresses for the Receive page.
//!
//! A dev address is about 2,880 characters. Upper-cased, every Bech32 character is in the QR
//! alphanumeric set (5.5 bits per character instead of 8 in byte mode), so the whole address
//! fits one QR code: version 40 holds 4,296 alphanumeric characters at error correction level L.
//! The encoder picks the smallest version that fits at level L (about 33 for a dev address,
//! 149 x 149 modules) and raises the error correction level when that version has room.
//! Scanners read the upper-case text and `z0_wallet::address::decode` accepts it.

use qrcodegen::{QrCode, QrCodeEcc, QrSegment, Version};

/// Light modules around the code, as the QR specification requires.
pub const QUIET_ZONE: usize = 4;

/// A QR code as a square of modules (`true` = dark).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrMatrix {
    /// Modules per side, without the quiet zone.
    pub size: usize,
    pub version: u8,
    /// "L", "M", "Q" or "H".
    pub ecc: &'static str,
    modules: Vec<bool>,
}

impl QrMatrix {
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.modules[y * self.size + x]
    }

    /// Pixels per side of [`grey_pixels`](Self::grey_pixels): the modules plus the quiet zone.
    pub fn image_size(&self) -> usize {
        self.size + 2 * QUIET_ZONE
    }

    /// One byte per pixel (0 dark, 255 light), one pixel per module, quiet zone included, row
    /// by row. The UI scales it up with nearest-neighbour sampling.
    pub fn grey_pixels(&self) -> Vec<u8> {
        let n = self.image_size();
        let mut px = vec![255u8; n * n];
        for y in 0..self.size {
            for x in 0..self.size {
                if self.is_dark(x, y) {
                    px[(y + QUIET_ZONE) * n + x + QUIET_ZONE] = 0;
                }
            }
        }
        px
    }

    /// For people: "QR version 33-M, 149 x 149 modules".
    pub fn describe(&self) -> String {
        format!("QR version {}-{}, {}x{} modules, alphanumeric", self.version, self.ecc, self.size, self.size)
    }
}

/// The QR code of `address` (encoded upper case, alphanumeric mode).
pub fn address_qr(address: &str) -> Result<QrMatrix, String> {
    let text = z0_wallet::address::qr_text(address);
    if !QrSegment::is_alphanumeric(&text) {
        return Err("the address has characters outside the QR alphanumeric set".into());
    }
    let seg = QrSegment::make_alphanumeric(&text);
    let qr = QrCode::encode_segments_advanced(&[seg], QrCodeEcc::Low, Version::MIN, Version::MAX, None, true)
        .map_err(|_| format!("the address ({} characters) does not fit a QR code", text.len()))?;
    let size = qr.size() as usize;
    let mut modules = Vec::with_capacity(size * size);
    for y in 0..size {
        for x in 0..size {
            modules.push(qr.get_module(x as i32, y as i32));
        }
    }
    let ecc = match qr.error_correction_level() {
        QrCodeEcc::Low => "L",
        QrCodeEcc::Medium => "M",
        QrCodeEcc::Quartile => "Q",
        QrCodeEcc::High => "H",
    };
    Ok(QrMatrix { size, version: qr.version().value(), ecc, modules })
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_wallet::{KdfParams, Wallet};

    fn decode_image(m: &QrMatrix, scale: usize) -> String {
        let n = m.image_size();
        let px = m.grey_pixels();
        let w = n * scale;
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, w, |x, y| px[(y / scale) * n + x / scale]);
        let grids = img.detect_grids();
        assert_eq!(grids.len(), 1, "one QR code in the image");
        grids[0].decode().expect("the QR code decodes").1
    }

    #[test]
    fn address_round_trips_through_a_qr_image() {
        for (net, form) in [("z0-dev", z0_wallet::CapabilityForm::V2), ("z0", z0_wallet::CapabilityForm::main_for_tests())] {
            let w = Wallet::create_with_phrase_as(net, b"qr test passphrase", KdfParams::insecure_for_tests(), form).unwrap().0;
            let address = w.address();
            let m = address_qr(&address).unwrap();
            assert!(m.version <= 40 && m.size == 17 + 4 * m.version as usize);
            assert!(m.describe().contains("alphanumeric"));
            // Render at 3 pixels per module, find and decode it like a camera image.
            let scanned = decode_image(&m, 3);
            assert_eq!(scanned, address.to_uppercase());
            assert_eq!(z0_wallet::address::decode(&scanned, w.chain_id()).unwrap(), w.capability());
        }
    }

    #[test]
    fn dev_address_size() {
        let w = Wallet::create("z0-dev", b"qr test passphrase", KdfParams::insecure_for_tests()).unwrap();
        let m = address_qr(&w.address()).unwrap();
        // 2,876 characters need version 33 at level L or better; well inside version 40.
        assert!((30..=36).contains(&m.version), "{}", m.describe());
        assert_eq!(m.grey_pixels().len(), m.image_size() * m.image_size());
        assert!(m.is_dark(0, 0) && m.is_dark(6, 6) && !m.is_dark(7, 7), "finder pattern corner");
    }

    #[test]
    fn non_alphanumeric_is_refused() {
        assert!(address_qr("z0dev1\u{e9}").is_err());
        assert!(address_qr(&"q".repeat(4400)).is_err());
    }
}
