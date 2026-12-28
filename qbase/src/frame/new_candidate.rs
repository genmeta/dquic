use std::net::SocketAddr;

use derive_more::Deref;

use super::{
    EncodeSize, GetFrameType,
    io::{WriteFrame, WriteFrameType},
};
use crate::{
    net::{AddrFamily, Family, NatType, SocketAddrSize, WriteSocketAddr, be_socket_addr},
    varint::{VarInt, WriteVarInt, be_varint},
};

// NEW_CANDIDATE Frame {
//     Type (i) = 0x3d7e98..0x3d7e99,
//     Sequence Number (i),
//     Retire Prior To (i),
//     Port (16),
//     [ IPv4 (32) ],
//     [ IPv6 (128) ],
//     Tire (i),
//     NAT Type (i),
// }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deref)]
pub struct NewCandidateFrame {
    #[deref]
    address: SocketAddr,
    sequence: VarInt,
    retire_prior_to: VarInt,
    tier: VarInt,
    nat_type: NatType,
}

pub(crate) fn be_new_candidate_frame(family: Family) -> impl Fn(&[u8]) -> nom::IResult<&[u8], NewCandidateFrame> {
    move |input| {
        let (remain, sequence) = be_varint(input)?;
        let (remain, retire_prior_to) = be_varint(remain)?;
        // As in NEW_CONNECTION_ID, a frame cannot retire itself.
        if retire_prior_to > sequence {
            return Err(nom::Err::Error(nom::error::Error::new(input, nom::error::ErrorKind::Verify)));
        }
        let (remain, addr) = be_socket_addr(remain, family)?;
        let (remain, tire) = be_varint(remain)?;
        let (remain, nat_type) = be_varint(remain)?;
        let nat_type =
            NatType::try_from(nat_type).map_err(|_| nom::Err::Error(nom::error::Error::new(remain, nom::error::ErrorKind::Verify)))?;
        Ok((remain, NewCandidateFrame::new(sequence, retire_prior_to, addr, tire, nat_type)))
    }
}

impl GetFrameType for NewCandidateFrame {
    fn frame_type(&self) -> super::FrameType {
        super::FrameType::NewCandidate(self.address.family())
    }
}

impl EncodeSize for NewCandidateFrame {
    fn max_encoding_size(&self) -> usize {
        4 + 4 * VarInt::MAX_SIZE + SocketAddr::MAX_SIZE
    }

    fn encoding_size(&self) -> usize {
        VarInt::from(self.frame_type()).encoding_size()
            + self.sequence.encoding_size()
            + self.retire_prior_to.encoding_size()
            + self.address.encoding_size()
            + self.tier.encoding_size()
            + VarInt::from(self.nat_type).encoding_size()
    }
}

impl NewCandidateFrame {
    /// Advertise a candidate and retire all candidates with sequence numbers below `retire_prior_to`.
    pub fn new(sequence: VarInt, retire_prior_to: VarInt, address: SocketAddr, tier: VarInt, nat_type: NatType) -> Self {
        debug_assert!(retire_prior_to <= sequence);
        Self { sequence, retire_prior_to, address, tier, nat_type }
    }

    pub fn sequence(&self) -> VarInt {
        self.sequence
    }

    pub fn retire_prior_to(&self) -> VarInt {
        self.retire_prior_to
    }

    pub fn tier(&self) -> VarInt {
        self.tier
    }

    pub fn nat_type(&self) -> NatType {
        self.nat_type
    }
}

impl<T: bytes::BufMut> WriteFrame<NewCandidateFrame> for T {
    fn put_frame(&mut self, frame: &NewCandidateFrame) {
        self.put_frame_type(frame.frame_type());
        self.put_varint(&frame.sequence);
        self.put_varint(&frame.retire_prior_to);
        self.put_socket_addr(&frame.address);
        self.put_varint(&frame.tier);
        self.put_varint(&VarInt::from(frame.nat_type));
    }
}
