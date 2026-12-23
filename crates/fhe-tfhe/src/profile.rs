use crate::FheError;
use std::fmt;
use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
use tfhe::shortint::AtomicPatternParameters;
use tfhe::{Config, ConfigBuilder};

/// A validated, pinned TFHE parameter profile. There is no default: callers choose explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Profile {
    /// CPU integer profile: 2 message bits and 2 carry bits per block, keyswitch-then-PBS,
    /// `TUniform` noise, decryption failure probability at most 2^-128.
    Integer2x2Tuniform128,
}

/// Human-auditable description of what a profile claims and where the claim comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileInfo {
    /// Stable profile name.
    pub name: &'static str,
    /// Wire id used in envelopes.
    pub id: u16,
    /// Security level in bits as **claimed by the backend vendor**.
    pub claimed_security_bits: u16,
    /// Base-2 logarithm of the claimed per-bootstrap failure probability.
    pub failure_probability_log2: i16,
    /// Plaintext bits per block.
    pub message_bits: u8,
    /// Carry bits per block.
    pub carry_bits: u8,
    /// Exact TFHE-rs parameter constant the profile is pinned to.
    pub backend_parameter: &'static str,
    /// Where the security claim comes from.
    pub security_basis: &'static str,
    /// What the profile costs, qualitatively; see docs/BENCHMARKS.md for measurements.
    pub cost_note: &'static str,
}

const INTEGER_2X2_TUNIFORM_128: ProfileInfo = ProfileInfo {
    name: "integer-2x2-tuniform-128",
    id: 1,
    claimed_security_bits: 128,
    failure_probability_log2: -128,
    message_bits: 2,
    carry_bits: 2,
    backend_parameter: "tfhe 1.9.0 PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128",
    security_basis: "Zama's published parameter estimate (lattice estimator); not independently \
                     verified by this SDK",
    cost_note: "CPU only; operations take milliseconds to seconds and server keys are tens to \
                hundreds of megabytes",
};

impl Profile {
    /// Every profile this build supports.
    pub const ALL: [Self; 1] = [Self::Integer2x2Tuniform128];

    /// Security and cost metadata.
    #[must_use]
    pub const fn info(self) -> ProfileInfo {
        match self {
            Self::Integer2x2Tuniform128 => INTEGER_2X2_TUNIFORM_128,
        }
    }

    /// Wire id.
    #[must_use]
    pub const fn id(self) -> u16 {
        self.info().id
    }

    /// Looks a profile up by wire id.
    ///
    /// # Errors
    /// [`FheError::UnknownProfile`] for ids this build does not know.
    pub fn from_id(id: u16) -> Result<Self, FheError> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.id() == id)
            .ok_or(FheError::UnknownProfile(id))
    }

    pub(crate) fn parameters(self) -> AtomicPatternParameters {
        match self {
            Self::Integer2x2Tuniform128 => PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
        }
    }

    pub(crate) fn config(self) -> Config {
        ConfigBuilder::with_custom_parameters(self.parameters()).build()
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.info().name)
    }
}
