//! Local key utilities from main/commands/all. Invalid input lengths are
//! diagnostics on stdout with status 0, as in the Go commands.

use std::ffi::{OsStr, OsString};

use ml_dsa::{Keypair, MlDsa65, SigningKey};
use ml_kem::{DecapsulationKey768, KeyExport};
use x25519_dalek::{PublicKey, StaticSecret};
use xrustcore_util::{
    base64::{Encoding, STANDARD, URL_SAFE_NO_PAD as RAW},
    fill_random,
};
use zeroize::Zeroizing;

use super::{CliError, CliResult, Flag, write_line};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Command {
    X25519,
    Wg,
    MlKem768,
    MlDsa65,
    VlessEnc,
}

impl Command {
    pub(super) fn parse(name: &OsStr) -> Result<Self, CliError> {
        match name.to_str() {
            Some("x25519") => Ok(Self::X25519),
            Some("wg") => Ok(Self::Wg),
            Some("mlkem768") => Ok(Self::MlKem768),
            Some("mldsa65") => Ok(Self::MlDsa65),
            Some("vlessenc") => Ok(Self::VlessEnc),
            _ => Err(CliError::Usage(super::USAGE.into())),
        }
    }

    pub(super) fn usage(self) -> &'static str {
        match self {
            Self::X25519 => {
                "Usage: xrustcore x25519 [-i private-key] [--std-encoding]\n\
                Generate X25519 keys for REALITY or VLESS. Default: unpadded Base64URL."
            }
            Self::Wg => {
                "Usage: xrustcore wg [-i private-key]\n\
                Generate WireGuard X25519 keys in standard padded Base64."
            }
            Self::MlKem768 => {
                "Usage: xrustcore mlkem768 [-i seed]\n\
                Generate ML-KEM-768 keys for VLESS. Seed: 64 bytes in unpadded Base64URL."
            }
            Self::MlDsa65 => {
                "Usage: xrustcore mldsa65 [-i seed]\n\
                Generate ML-DSA-65 keys for REALITY. Seed: 32 bytes in unpadded Base64URL."
            }
            Self::VlessEnc => {
                "Usage: xrustcore vlessenc\n\
                Generate VLESS decryption/encryption pairs for X25519 and ML-KEM-768."
            }
        }
    }

    pub(super) fn run(self, mut args: &[OsString]) -> CliResult {
        let mut input = "";
        let mut standard = self == Self::Wg;
        while let Some(flag) = Flag::next(&mut args, self.usage())? {
            match flag.name {
                "i" if self != Self::VlessEnc => input = flag.string(&mut args)?,
                "std-encoding" if self == Self::X25519 => standard = flag.boolean()?,
                _ => return Err(flag.unknown()),
            }
        }
        match self {
            Self::X25519 | Self::Wg => {
                let encoding = if standard { &STANDARD } else { &RAW };
                // Go ignores DecodeString's error if it got all 32 bytes
                // before trailing data after the standard padding.
                if standard && let Some(end) = input.find('=') {
                    input = &input[..=end];
                }
                let Some(mut private) = seed(input, encoding)? else {
                    return write_line("Invalid length of X25519 private key.");
                };
                let public = x25519(&mut private);
                write_line(format_args!(
                    "PrivateKey: {}\nPassword (PublicKey): {}\nHash32: {}",
                    encoding.encode(&*private),
                    encoding.encode(&public),
                    encoding.encode(blake3::hash(&public).as_bytes())
                ))
            }
            Self::MlKem768 => {
                let Some(seed) = seed(input, &RAW)? else {
                    return write_line("Invalid length of ML-KEM-768 seed.");
                };
                let public = mlkem768(&seed);
                write_line(format_args!(
                    "Seed: {}\nClient: {}\nHash32: {}",
                    RAW.encode(&*seed),
                    RAW.encode(&public),
                    RAW.encode(blake3::hash(&public).as_bytes())
                ))
            }
            Self::MlDsa65 => {
                let Some(seed) = seed::<32>(input, &RAW)? else {
                    return write_line("Invalid length of ML-DSA-65 seed.");
                };
                let key = SigningKey::<MlDsa65>::from_seed((&*seed).into());
                write_line(format_args!(
                    "Seed: {}\nVerify: {}",
                    RAW.encode(&*seed),
                    RAW.encode(&key.verifying_key().encode())
                ))
            }
            Self::VlessEnc => vlessenc(),
        }
    }
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, CliError> {
    let mut bytes = Zeroizing::new([0; N]);
    fill_random(&mut *bytes)
        .map_err(|err| CliError::Failure(format!("failed to generate key: {err}")))?;
    Ok(bytes)
}

fn seed<const N: usize>(
    input: &str,
    encoding: &Encoding,
) -> Result<Option<Zeroizing<[u8; N]>>, CliError> {
    if input.is_empty() {
        return random().map(Some);
    }
    let Ok(bytes) = encoding.decode(input) else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(bytes);
    Ok(bytes.as_slice().try_into().ok().map(Zeroizing::new))
}

fn x25519(private: &mut [u8; 32]) -> [u8; 32] {
    // Dalek clamps internally, but Xray also prints the clamped private key.
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    PublicKey::from(&StaticSecret::from(*private)).to_bytes()
}

fn mlkem768(seed: &[u8; 64]) -> [u8; 1184] {
    DecapsulationKey768::from_seed((*seed).into())
        .encapsulation_key()
        .to_bytes()
        .into()
}

fn vlessenc() -> CliResult {
    let mut private = random()?;
    let public = x25519(&mut private);
    let seed = random()?;
    let client = mlkem768(&seed);
    write_line(format_args!(
        "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway.\n\n\
         Authentication: X25519, not Post-Quantum\n\
         \"decryption\": \"mlkem768x25519plus.native.600s.{}\"\n\
         \"encryption\": \"mlkem768x25519plus.native.0rtt.{}\"\n\n\
         Authentication: ML-KEM-768, Post-Quantum\n\
         \"decryption\": \"mlkem768x25519plus.native.600s.{}\"\n\
         \"encryption\": \"mlkem768x25519plus.native.0rtt.{}\"",
        RAW.encode(&*private),
        RAW.encode(&public),
        RAW.encode(&*seed),
        RAW.encode(&client)
    ))
}
