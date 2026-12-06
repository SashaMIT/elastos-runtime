//! Plan B POOL-MINT: a Home mints into a pool it uses.
//!
//! A Home that uses a pool (its own, or one added under "Pools this Home
//! uses") seals its own content locally and provisions one share to each
//! node of the pool's epoch. With each share it sends a
//! [`SignedPoolMintShareV1`]: its Runtime issuer's signature over the pool,
//! the epoch, the item's key envelope and its content access id (the KID).
//! A member stores the signed statement with the share, so the share keeps
//! its minter and KID for every later release (ADV-02), and the same signed
//! statement tells every Home that the item was minted through the pool.
//!
//! The statement has no clock: the runtime provisioning statement it travels
//! with keeps the 60 s freshness rule.

use ed25519_dalek::Signature;

use crate::canonical::{CanonicalBody, ContractError, Decoder, Encoder};
use crate::identity::validate_ed25519_public_key;
use crate::{
    CanonicalContract, ContentAccessIdV1, CustodyEpochIdentityV1, KeyEnvelopeIdentityV1,
    PoolContractError, PoolDidV1, RuntimeOperationIssuerKeyV1,
};

const ED25519_SIGNATURE_BYTES: usize = 64;

/// What the minting Home signs, once for all of an item's node shares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolMintShareStatementV1 {
    pool: PoolDidV1,
    epoch: CustodyEpochIdentityV1,
    minter_runtime_issuer: RuntimeOperationIssuerKeyV1,
    key_envelope: KeyEnvelopeIdentityV1,
    content_access_id: ContentAccessIdV1,
}

impl PoolMintShareStatementV1 {
    pub fn new(
        pool: PoolDidV1,
        minter_runtime_issuer: RuntimeOperationIssuerKeyV1,
        key_envelope: KeyEnvelopeIdentityV1,
        content_access_id: ContentAccessIdV1,
    ) -> Result<Self, ContractError> {
        let value = Self {
            pool,
            // The epoch is the one the item's key envelope names (L3).
            epoch: key_envelope.custody_epoch(),
            minter_runtime_issuer,
            key_envelope,
            content_access_id,
        };
        CanonicalBody::validate(&value)?;
        Ok(value)
    }

    pub const fn pool(&self) -> &PoolDidV1 {
        &self.pool
    }

    pub const fn epoch(&self) -> CustodyEpochIdentityV1 {
        self.epoch
    }

    pub const fn minter_runtime_issuer(&self) -> RuntimeOperationIssuerKeyV1 {
        self.minter_runtime_issuer
    }

    pub fn key_envelope(&self) -> &KeyEnvelopeIdentityV1 {
        &self.key_envelope
    }

    pub const fn content_access_id(&self) -> ContentAccessIdV1 {
        self.content_access_id
    }
}

impl CanonicalBody for PoolMintShareStatementV1 {
    const DOMAIN: &'static str = "elastos.protected-content.pool-mint-share-statement/v1";

    fn validate(&self) -> Result<(), ContractError> {
        crate::CustodyEpochIssuerKeyV1::new(*self.pool.issuer().as_bytes())?;
        RuntimeOperationIssuerKeyV1::new(*self.minter_runtime_issuer.as_bytes())?;
        self.key_envelope.canonical_bytes()?;
        ContentAccessIdV1::new(*self.content_access_id.as_bytes())?;
        if self.key_envelope.custody_epoch() != self.epoch {
            return Err(ContractError::InvalidField("pool_mint_share.epoch"));
        }
        Ok(())
    }

    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.fixed(self.pool.issuer().as_bytes());
        encoder.nested(&self.epoch)?;
        encoder.fixed(self.minter_runtime_issuer.as_bytes());
        encoder.nested(&self.key_envelope)?;
        encoder.fixed(self.content_access_id.as_bytes());
        Ok(())
    }

    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        let pool = PoolDidV1::from_issuer(crate::CustodyEpochIssuerKeyV1::new(decoder.fixed()?)?);
        let epoch: CustodyEpochIdentityV1 = decoder.nested("pool_mint_share.epoch")?;
        let value = Self {
            pool,
            epoch,
            minter_runtime_issuer: RuntimeOperationIssuerKeyV1::new(decoder.fixed()?)?,
            key_envelope: decoder.nested("pool_mint_share.key_envelope")?,
            content_access_id: ContentAccessIdV1::new(decoder.fixed()?)?,
        };
        CanonicalBody::validate(&value)?;
        Ok(value)
    }
}

/// The statement with the minting Home's Runtime signature over its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPoolMintShareV1 {
    statement: PoolMintShareStatementV1,
    runtime_signature: Vec<u8>,
}

impl SignedPoolMintShareV1 {
    pub fn new(
        statement: PoolMintShareStatementV1,
        runtime_signature: Vec<u8>,
    ) -> Result<Self, ContractError> {
        let value = Self {
            statement,
            runtime_signature,
        };
        CanonicalBody::validate(&value)?;
        Ok(value)
    }

    pub fn statement(&self) -> &PoolMintShareStatementV1 {
        &self.statement
    }

    pub fn runtime_signature(&self) -> &[u8] {
        &self.runtime_signature
    }

    /// The minting Home's signature over the statement, with no clock.
    pub fn verify_signature(&self) -> Result<&PoolMintShareStatementV1, PoolContractError> {
        let statement_bytes = self.statement.canonical_bytes()?;
        let key = validate_ed25519_public_key(
            *self.statement.minter_runtime_issuer.as_bytes(),
            "minter_runtime_issuer",
        )
        .map_err(|_| PoolContractError::Signature)?;
        let signature = Signature::from_slice(&self.runtime_signature)
            .map_err(|_| PoolContractError::Signature)?;
        key.verify_strict(&statement_bytes, &signature)
            .map_err(|_| PoolContractError::Signature)?;
        Ok(&self.statement)
    }

    /// The signature, and that the statement names exactly this item: its
    /// key envelope (so its epoch) and its KID.
    pub fn verify_for_item(
        &self,
        key_envelope: &KeyEnvelopeIdentityV1,
        content_access_id: ContentAccessIdV1,
    ) -> Result<&PoolMintShareStatementV1, PoolContractError> {
        let statement = self.verify_signature()?;
        if &statement.key_envelope != key_envelope {
            return Err(ContractError::InvalidField("pool_mint_share.key_envelope").into());
        }
        if statement.content_access_id != content_access_id {
            return Err(ContractError::InvalidField("pool_mint_share.content_access_id").into());
        }
        Ok(statement)
    }
}

impl CanonicalBody for SignedPoolMintShareV1 {
    const DOMAIN: &'static str = "elastos.protected-content.pool-mint-share/v1";

    fn validate(&self) -> Result<(), ContractError> {
        self.statement.canonical_bytes()?;
        if self.runtime_signature.len() != ED25519_SIGNATURE_BYTES {
            return Err(ContractError::InvalidField("runtime_signature"));
        }
        Ok(())
    }

    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.nested(&self.statement)?;
        encoder.bytes(&self.runtime_signature)
    }

    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        Self::new(
            decoder.nested("pool_mint_share_statement")?,
            decoder.bytes("runtime_signature", ED25519_SIGNATURE_BYTES)?,
        )
    }
}

/// The mint share statement with the immutable origin that defines the
/// rights check. V1 remains decodable byte-for-byte; new writers use V2 when
/// the origin must travel with the stored share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolMintShareStatementV2 {
    pool: PoolDidV1,
    epoch: CustodyEpochIdentityV1,
    minter_runtime_issuer: RuntimeOperationIssuerKeyV1,
    key_envelope: KeyEnvelopeIdentityV1,
    content_access_id: ContentAccessIdV1,
    origin_chain_id: u64,
    rights_contract: [u8; 20],
}

impl PoolMintShareStatementV2 {
    pub fn new(
        pool: PoolDidV1,
        minter_runtime_issuer: RuntimeOperationIssuerKeyV1,
        key_envelope: KeyEnvelopeIdentityV1,
        content_access_id: ContentAccessIdV1,
        origin_chain_id: u64,
        rights_contract: [u8; 20],
    ) -> Result<Self, ContractError> {
        let value = Self {
            pool,
            epoch: key_envelope.custody_epoch(),
            minter_runtime_issuer,
            key_envelope,
            content_access_id,
            origin_chain_id,
            rights_contract,
        };
        CanonicalBody::validate(&value)?;
        Ok(value)
    }

    pub const fn pool(&self) -> &PoolDidV1 {
        &self.pool
    }

    pub const fn epoch(&self) -> CustodyEpochIdentityV1 {
        self.epoch
    }

    pub const fn minter_runtime_issuer(&self) -> RuntimeOperationIssuerKeyV1 {
        self.minter_runtime_issuer
    }

    pub fn key_envelope(&self) -> &KeyEnvelopeIdentityV1 {
        &self.key_envelope
    }

    pub const fn content_access_id(&self) -> ContentAccessIdV1 {
        self.content_access_id
    }

    pub const fn origin_chain_id(&self) -> u64 {
        self.origin_chain_id
    }

    pub const fn rights_contract(&self) -> &[u8; 20] {
        &self.rights_contract
    }
}

impl CanonicalBody for PoolMintShareStatementV2 {
    const DOMAIN: &'static str = "elastos.protected-content.pool-mint-share-statement/v2";

    fn validate(&self) -> Result<(), ContractError> {
        crate::CustodyEpochIssuerKeyV1::new(*self.pool.issuer().as_bytes())?;
        RuntimeOperationIssuerKeyV1::new(*self.minter_runtime_issuer.as_bytes())?;
        self.key_envelope.canonical_bytes()?;
        ContentAccessIdV1::new(*self.content_access_id.as_bytes())?;
        if self.key_envelope.custody_epoch() != self.epoch {
            return Err(ContractError::InvalidField("pool_mint_share.epoch"));
        }
        if self.origin_chain_id == 0 {
            return Err(ContractError::InvalidField(
                "pool_mint_share.origin_chain_id",
            ));
        }
        if self.rights_contract.iter().all(|byte| *byte == 0) {
            return Err(ContractError::InvalidField(
                "pool_mint_share.rights_contract",
            ));
        }
        Ok(())
    }

    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.fixed(self.pool.issuer().as_bytes());
        encoder.nested(&self.epoch)?;
        encoder.fixed(self.minter_runtime_issuer.as_bytes());
        encoder.nested(&self.key_envelope)?;
        encoder.fixed(self.content_access_id.as_bytes());
        encoder.u64(self.origin_chain_id);
        encoder.fixed(&self.rights_contract);
        Ok(())
    }

    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        let pool = PoolDidV1::from_issuer(crate::CustodyEpochIssuerKeyV1::new(decoder.fixed()?)?);
        let epoch: CustodyEpochIdentityV1 = decoder.nested("pool_mint_share.epoch")?;
        let value = Self {
            pool,
            epoch,
            minter_runtime_issuer: RuntimeOperationIssuerKeyV1::new(decoder.fixed()?)?,
            key_envelope: decoder.nested("pool_mint_share.key_envelope")?,
            content_access_id: ContentAccessIdV1::new(decoder.fixed()?)?,
            origin_chain_id: decoder.u64()?,
            rights_contract: decoder.fixed()?,
        };
        CanonicalBody::validate(&value)?;
        Ok(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPoolMintShareV2 {
    statement: PoolMintShareStatementV2,
    runtime_signature: Vec<u8>,
}

impl SignedPoolMintShareV2 {
    pub fn new(
        statement: PoolMintShareStatementV2,
        runtime_signature: Vec<u8>,
    ) -> Result<Self, ContractError> {
        let value = Self {
            statement,
            runtime_signature,
        };
        CanonicalBody::validate(&value)?;
        Ok(value)
    }

    pub fn statement(&self) -> &PoolMintShareStatementV2 {
        &self.statement
    }

    pub fn runtime_signature(&self) -> &[u8] {
        &self.runtime_signature
    }

    pub fn verify_signature(&self) -> Result<&PoolMintShareStatementV2, PoolContractError> {
        let statement_bytes = self.statement.canonical_bytes()?;
        let key = validate_ed25519_public_key(
            *self.statement.minter_runtime_issuer.as_bytes(),
            "minter_runtime_issuer",
        )
        .map_err(|_| PoolContractError::Signature)?;
        let signature = Signature::from_slice(&self.runtime_signature)
            .map_err(|_| PoolContractError::Signature)?;
        key.verify_strict(&statement_bytes, &signature)
            .map_err(|_| PoolContractError::Signature)?;
        Ok(&self.statement)
    }

    pub fn verify_for_item_on_origin(
        &self,
        key_envelope: &KeyEnvelopeIdentityV1,
        content_access_id: ContentAccessIdV1,
        origin_chain_id: u64,
        rights_contract: [u8; 20],
    ) -> Result<&PoolMintShareStatementV2, PoolContractError> {
        let statement = self.verify_signature()?;
        if &statement.key_envelope != key_envelope {
            return Err(ContractError::InvalidField("pool_mint_share.key_envelope").into());
        }
        if statement.content_access_id != content_access_id {
            return Err(ContractError::InvalidField("pool_mint_share.content_access_id").into());
        }
        if statement.origin_chain_id != origin_chain_id {
            return Err(ContractError::InvalidField("pool_mint_share.origin_chain_id").into());
        }
        if statement.rights_contract != rights_contract {
            return Err(ContractError::InvalidField("pool_mint_share.rights_contract").into());
        }
        Ok(statement)
    }
}

impl CanonicalBody for SignedPoolMintShareV2 {
    const DOMAIN: &'static str = "elastos.protected-content.pool-mint-share/v2";

    fn validate(&self) -> Result<(), ContractError> {
        self.statement.canonical_bytes()?;
        if self.runtime_signature.len() != ED25519_SIGNATURE_BYTES {
            return Err(ContractError::InvalidField("runtime_signature"));
        }
        Ok(())
    }

    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.nested(&self.statement)?;
        encoder.bytes(&self.runtime_signature)
    }

    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        Self::new(
            decoder.nested("pool_mint_share_statement")?,
            decoder.bytes("runtime_signature", ED25519_SIGNATURE_BYTES)?,
        )
    }
}

/// The persisted mint-share formats, decoded without normalizing V1 into V2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedPoolMintShareAnyV1 {
    V1(SignedPoolMintShareV1),
    V2(SignedPoolMintShareV2),
}

impl SignedPoolMintShareAnyV1 {
    pub fn verify_signature(&self) -> Result<(), PoolContractError> {
        match self {
            Self::V1(share) => share.verify_signature().map(|_| ()),
            Self::V2(share) => share.verify_signature().map(|_| ()),
        }
    }

    pub fn verify_for_item(
        &self,
        key_envelope: &KeyEnvelopeIdentityV1,
        content_access_id: ContentAccessIdV1,
    ) -> Result<(), PoolContractError> {
        match self {
            Self::V1(share) => share
                .verify_for_item(key_envelope, content_access_id)
                .map(|_| ()),
            Self::V2(share) => {
                let statement = share.verify_signature()?;
                if statement.key_envelope() != key_envelope {
                    return Err(ContractError::InvalidField("pool_mint_share.key_envelope").into());
                }
                if statement.content_access_id() != content_access_id {
                    return Err(
                        ContractError::InvalidField("pool_mint_share.content_access_id").into(),
                    );
                }
                Ok(())
            }
        }
    }

    pub fn verify_for_item_on_origin(
        &self,
        key_envelope: &KeyEnvelopeIdentityV1,
        content_access_id: ContentAccessIdV1,
        origin_chain_id: u64,
        rights_contract: [u8; 20],
    ) -> Result<(), PoolContractError> {
        match self {
            Self::V1(share) => share
                .verify_for_item(key_envelope, content_access_id)
                .map(|_| ()),
            Self::V2(share) => share
                .verify_for_item_on_origin(
                    key_envelope,
                    content_access_id,
                    origin_chain_id,
                    rights_contract,
                )
                .map(|_| ()),
        }
    }

    pub fn pool(&self) -> &PoolDidV1 {
        match self {
            Self::V1(share) => share.statement().pool(),
            Self::V2(share) => share.statement().pool(),
        }
    }

    pub fn minter_runtime_issuer(&self) -> RuntimeOperationIssuerKeyV1 {
        match self {
            Self::V1(share) => share.statement().minter_runtime_issuer(),
            Self::V2(share) => share.statement().minter_runtime_issuer(),
        }
    }

    pub fn key_envelope(&self) -> &KeyEnvelopeIdentityV1 {
        match self {
            Self::V1(share) => share.statement().key_envelope(),
            Self::V2(share) => share.statement().key_envelope(),
        }
    }

    pub fn content_access_id(&self) -> ContentAccessIdV1 {
        match self {
            Self::V1(share) => share.statement().content_access_id(),
            Self::V2(share) => share.statement().content_access_id(),
        }
    }

    pub fn origin(&self) -> Option<(u64, [u8; 20])> {
        match self {
            Self::V1(_) => None,
            Self::V2(share) => Some((
                share.statement().origin_chain_id(),
                *share.statement().rights_contract(),
            )),
        }
    }
}

impl CanonicalContract for SignedPoolMintShareAnyV1 {
    fn canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        match self {
            Self::V1(share) => share.canonical_bytes(),
            Self::V2(share) => share.canonical_bytes(),
        }
    }

    fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        match SignedPoolMintShareV1::from_canonical_bytes(bytes) {
            Err(ContractError::WrongDomain) => {
                SignedPoolMintShareV2::from_canonical_bytes(bytes).map(Self::V2)
            }
            other => other.map(Self::V1),
        }
    }
}

impl From<SignedPoolMintShareV1> for SignedPoolMintShareAnyV1 {
    fn from(share: SignedPoolMintShareV1) -> Self {
        Self::V1(share)
    }
}

impl From<SignedPoolMintShareV2> for SignedPoolMintShareAnyV1 {
    fn from(share: SignedPoolMintShareV2) -> Self {
        Self::V2(share)
    }
}
