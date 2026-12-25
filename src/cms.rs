// SPDX-License-Identifier: GPL-3.0-or-later
//! Sertifika alanları ve CAdES-BES (CMS SignedData) üretimi.
use crate::token::{Error, Result, sha256, sha384};
use crate::zaman::parts;
use ::time::OffsetDateTime;
use x509_parser::prelude::*;

pub struct CertInfo {
    pub der: Vec<u8>,
    pub serial_decimal: String,
    pub common_name: String,
    pub subject_serial: String,
    pub issuer: String,
    pub issuer_common_name: String,
    pub issuer_organization: String,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
    pub can_sign: bool,
    pub ec: bool,
    p384: bool,
    issuer_raw: Vec<u8>,
    serial_raw: Vec<u8>,
    key_id: Option<Vec<u8>>,
}

/// CMS kodlama biçimi.
#[derive(Clone, Copy, PartialEq)]
pub enum Profile {
    Standard,
    /// GİB aracının biçimi: imzacı SKI ile gösterilir, algoritmalarda NULL yok, dış liste SHA-256.
    Gib,
    /// Türksat: CAdES-EPES; imza politikası eklenir, algoritmalarda NULL yok, sertifika özeti imza özetiyle aynı.
    Policy,
}

#[derive(Clone, Copy)]
pub struct Format {
    /// İçerik imzanın içine konur.
    pub attached: bool,
    pub signing_time: bool,
    pub profile: Profile,
}

type Hash = fn(&[u8]) -> Vec<u8>;

const DATA: &str = "1.2.840.113549.1.7.1";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA384: &str = "2.16.840.1.101.3.4.2.2";

/// Elektronik İmza Kullanım Profilleri politikası.
const POLICY_OID: &str = "2.16.792.1.61.0.1.5070.3.3.1";
const POLICY_SHA256: [u8; 32] = [
    0xff, 0x39, 0xbd, 0x29, 0x46, 0x33, 0x83, 0xf6, 0x9b, 0x20, 0x52, 0xac, 0x47, 0x43, 0x9e, 0x06, 0xce, 0x7c, 0x3b, 0x86, 0x46,
    0xe8, 0x88, 0xb6, 0xe5, 0xae, 0x3e, 0x46, 0xba, 0x08, 0x11, 0x7a,
];
const POLICY_URL: &str = "http://www.eimza.gov.tr/EimzaPolitikalari/216792161015070321.pdf";

fn policy_attribute() -> Vec<u8> {
    let hash = seq(&[&seq(&[&oid(SHA256)]), &tlv(0x04, &POLICY_SHA256)]);
    let url = seq(&[&oid("1.2.840.113549.1.9.16.5.1"), &tlv(0x16, POLICY_URL.as_bytes())]);
    attribute("1.2.840.113549.1.9.16.2.15", &seq(&[&oid(POLICY_OID), &hash, &seq(&[&url])]))
}

fn decimal(big_endian: &[u8]) -> String {
    let mut digits = vec![0u8]; // en az anlamlı basamak başta
    for &byte in big_endian {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            let v = *d as u32 * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits.iter().rev().map(|d| (b'0' + d) as char).collect()
}

fn attribute_text<'a>(mut it: impl Iterator<Item = &'a AttributeTypeAndValue<'a>>) -> String {
    it.next().and_then(|a| a.as_str().ok()).unwrap_or("").to_string()
}

impl CertInfo {
    pub fn parse(der: Vec<u8>) -> Option<CertInfo> {
        let info = {
            let (_, c) = X509Certificate::from_der(&der).ok()?;
            let usage = c.key_usage().ok().flatten();
            let key = c.public_key();
            let ec = key.algorithm.algorithm.to_id_string() == "1.2.840.10045.2.1";
            let p384 = ec
                && key
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.as_oid().ok())
                    .is_some_and(|o| o.to_id_string() == "1.3.132.0.34");
            let key_id = c.extensions().iter().find_map(|x| match x.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0.to_vec()),
                _ => None,
            });
            CertInfo {
                key_id,
                serial_decimal: decimal(c.raw_serial()),
                common_name: attribute_text(c.subject().iter_common_name()),
                subject_serial: attribute_text(
                    c.subject().iter_attributes().filter(|a| a.attr_type().to_id_string() == "2.5.4.5"),
                ),
                issuer: c.issuer().to_string(),
                issuer_common_name: attribute_text(c.issuer().iter_common_name()),
                issuer_organization: attribute_text(c.issuer().iter_organization()),
                not_before: c.validity().not_before.to_datetime(),
                not_after: c.validity().not_after.to_datetime(),
                can_sign: usage.is_some_and(|u| u.value.digital_signature() || u.value.non_repudiation()),
                ec,
                p384,
                issuer_raw: c.issuer().as_raw().to_vec(),
                serial_raw: c.raw_serial().to_vec(),
                der: Vec::new(),
            }
        };
        Some(CertInfo { der, ..info })
    }

    /// Her sorulduğunda hesaplanır: süre, kart takılıyken de dolabilir.
    pub fn is_expired(&self) -> bool {
        self.not_after < OffsetDateTime::now_utc()
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn integer(value: &[u8]) -> Vec<u8> {
    let start = value.iter().take_while(|&&b| b == 0).count().min(value.len().saturating_sub(1));
    let mut v = value[start..].to_vec();
    if v.first().is_none_or(|b| b & 0x80 != 0) {
        v.insert(0, 0);
    }
    tlv(0x02, &v)
}

fn oid(dotted: &str) -> Vec<u8> {
    let parts: Vec<u64> = dotted.split('.').map(|p| p.parse().expect("sabit OID")).collect();
    let mut out = vec![(parts[0] * 40 + parts[1]) as u8];
    for &part in &parts[2..] {
        let mut chunk = vec![(part & 0x7f) as u8];
        let mut v = part >> 7;
        while v > 0 {
            chunk.insert(0, (v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        out.extend(chunk);
    }
    tlv(0x06, &out)
}

/// PKCS#11 r||s çıktısını DER SEQUENCE{r,s} yapar.
pub fn ecdsa_der(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len() / 2);
    seq(&[&integer(r), &integer(s)])
}

fn attribute(id: &str, value: &[u8]) -> Vec<u8> {
    seq(&[&oid(id), &tlv(0x31, value)])
}

/// İmzalanan öznitelikler: içerik türü, içerik özeti, istenirse imza zamanı, imzacı sertifikası ve politika.
fn signed_attributes(cert: &CertInfo, content: &[u8], format: Format, digest_alg: &[u8], hash: Hash) -> Vec<u8> {
    let policy = format.profile == Profile::Policy;
    let mut attrs =
        vec![attribute("1.2.840.113549.1.9.3", &oid(DATA)), attribute("1.2.840.113549.1.9.4", &tlv(0x04, &hash(content)))];
    if format.signing_time {
        // UTCTime: yılın son iki hanesiyle.
        let text = format!("{}Z", &parts(OffsetDateTime::now_utc()).concat()[2..]);
        attrs.push(attribute("1.2.840.113549.1.9.5", &tlv(0x17, text.as_bytes())));
    }
    let issuer_serial = seq(&[&seq(&[&tlv(0xA4, &cert.issuer_raw)]), &integer(&cert.serial_raw)]);
    // ESSCertIDv2: hashAlgorithm varsayılan (SHA-256) olduğundan DER gereği yazılmaz.
    let ess = if policy && cert.p384 {
        seq(&[digest_alg, &tlv(0x04, &sha384(&cert.der)), &issuer_serial])
    } else {
        seq(&[&tlv(0x04, &sha256(&cert.der)), &issuer_serial])
    };
    attrs.push(attribute("1.2.840.113549.1.9.16.2.47", &seq(&[&seq(&[&ess])])));
    if policy {
        attrs.push(policy_attribute());
    }
    attrs.sort(); // DER SET OF
    attrs.concat()
}

/// `sign`: çıplak özeti imzalar.
pub fn build(cert: &CertInfo, content: &[u8], format: Format, sign: &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    let gib = format.profile == Profile::Gib;
    let null: &[u8] = if format.profile == Profile::Standard { &[0x05, 0x00] } else { &[] };
    let (hash, digest_oid): (Hash, _) = if cert.p384 { (sha384, SHA384) } else { (sha256, SHA256) };
    let digest_alg = seq(&[&oid(digest_oid), null]);
    let sig_alg = seq(&[
        &oid(match (cert.ec, cert.p384) {
            (true, true) => "1.2.840.10045.4.3.3",
            (true, false) => "1.2.840.10045.4.3.2",
            _ => "1.2.840.113549.1.1.1",
        }),
        null,
    ]);
    let attrs = signed_attributes(cert, content, format, &digest_alg, hash);

    // İmza SET (0x31) kodlaması üzerinden alınır; yapıya [0] ile konur.
    let mut signature = sign(&hash(&tlv(0x31, &attrs)))?;
    if cert.ec {
        signature = ecdsa_der(&signature);
    }

    // SKI ile gösterilen imzacıda RFC 5652 sürüm 3 ister; resmi araç da 3 yazar.
    let version = integer(&[if gib { 3 } else { 1 }]);
    let sid = match (&cert.key_id, gib) {
        (Some(id), true) => tlv(0x80, id),
        (None, true) => return Err(Error::Other("Sertifikada anahtar kimliği yok.".into())),
        _ => seq(&[&cert.issuer_raw, &integer(&cert.serial_raw)]),
    };
    let outer_alg = if gib { seq(&[&oid(SHA256)]) } else { digest_alg.clone() };
    let signer = seq(&[&version, &sid, &digest_alg, &tlv(0xA0, &attrs), &sig_alg, &tlv(0x04, &signature)]);
    let body = if format.attached { tlv(0xA0, &tlv(0x04, content)) } else { Vec::new() };
    let encap = seq(&[&oid(DATA), &body]);
    let signed = seq(&[&version, &tlv(0x31, &outer_alg), &encap, &tlv(0xA0, &cert.der), &tlv(0x31, &signer)]);
    Ok(seq(&[&oid("1.2.840.113549.1.7.2"), &tlv(0xA0, &signed)]))
}
