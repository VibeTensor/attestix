//! Publisher trait and verification results. Publishing and verifying are kept
//! apart: verifying never needs the writer's keys, account, RPC URL or vendor.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::journal::Journal;
use crate::receipt::{PublicCheckpoint, Receipt};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Verified,
    Pending,
    Invalid,
    Untrusted,
    Unavailable,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Offline,
    Online,
}

#[derive(Clone, Debug, Serialize)]
pub struct Verification {
    pub provider: String,
    pub instance: String,
    pub status: Status,
    /// From the outside party (block time, TSA genTime, witness clock), not ours.
    pub proven_time: Option<String>,
    pub time_source: Option<String>,
    pub mode: Mode,
    pub detail: String,
}

impl Verification {
    pub fn of(r: &Receipt, mode: Mode, status: Status, detail: impl Into<String>) -> Verification {
        Verification {
            provider: r.provider.clone(),
            instance: r.instance.clone(),
            status,
            proven_time: None,
            time_source: None,
            mode,
            detail: detail.into(),
        }
    }

    pub fn at(mut self, time: String, source: String) -> Verification {
        self.proven_time = Some(time);
        self.time_source = Some(source);
        self
    }
}

pub enum Outcome {
    Final(Receipt),
    Pending(Receipt),
}

impl Outcome {
    pub fn receipt(&self) -> &Receipt {
        match self {
            Outcome::Final(r) | Outcome::Pending(r) => r,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum AnchorError {
    /// Nothing was sent, or a resend of the same bytes is safe. Try next tick.
    Retryable(String),
    Permanent(String),
    BudgetExceeded(String),
    /// Ambiguous (sent, no answer). The journal resumes by lookup, never a second send.
    Unknown(String),
}

impl AnchorError {
    pub fn kind(&self) -> &'static str {
        match self {
            AnchorError::Retryable(_) => "retryable",
            AnchorError::Permanent(_) => "permanent",
            AnchorError::BudgetExceeded(_) => "budget_exceeded",
            AnchorError::Unknown(_) => "unknown",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            AnchorError::Retryable(m)
            | AnchorError::Permanent(m)
            | AnchorError::BudgetExceeded(m)
            | AnchorError::Unknown(m) => m,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Needs {
    pub key: bool,
    pub funds: bool,
    pub account: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Description {
    pub provider: String,
    pub instance: String,
    /// Never secrets or RPC URLs.
    pub params: BTreeMap<String, String>,
    pub needs: Needs,
    pub offline_verify: bool,
}

pub trait AnchorPublisher: Send + Sync {
    fn describe(&self) -> Description;
    fn publish(
        &self,
        cp: &PublicCheckpoint,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError>;
    /// Finish a pending receipt (chain finality). Never resubmits.
    fn refresh(
        &self,
        pending: &Receipt,
        _journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        Ok(Outcome::Final(pending.clone()))
    }
}
