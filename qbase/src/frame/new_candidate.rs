use std::net::{IpAddr, SocketAddr};

use derive_more::Deref;

use super::{
    EncodeSize, GetFrameType,
    io::{WriteFrame, WriteFrameType},
};
use crate::{
    net::{AddrFamily, Family, NatType, WriteSocketAddr, be_socket_addr},
    varint::{VarInt, WriteVarInt, be_varint},
};

// NEW_CANDIDATE Frame {
//     Type (i) = 0x3d7e90..0x3d7e91,
//     Sequence Number (i),
//     Retire Prior To (i),
//     [ IPv4 (32) ],
//     [ IPv6 (128) ],
//     Port (16),
//     Tire (i),
//     NAT Type (i),
// }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deref)]
pub struct NewCandidateFrame {
    #[deref]
    address: SocketAddr,
    seq_num: VarInt,
    retire_prior_to: VarInt,
    tire: VarInt,
    nat_type: NatType,
}

pub(crate) fn be_new_candidate_frame(family: Family) -> impl Fn(&[u8]) -> nom::IResult<&[u8], NewCandidateFrame> {
    move |input| {
        let (remain, seq_num) = be_varint(input)?;
        let (remain, retire_prior_to) = be_varint(remain)?;
        // As in NEW_CONNECTION_ID, a frame cannot retire itself.
        if retire_prior_to > seq_num {
            return Err(nom::Err::Error(nom::error::Error::new(input, nom::error::ErrorKind::Verify)));
        }
        let (remain, addr) = be_socket_addr(remain, family)?;
        let (remain, tire) = be_varint(remain)?;
        let (remain, nat_type) = be_varint(remain)?;
        let nat_type =
            NatType::try_from(nat_type).map_err(|_| nom::Err::Error(nom::error::Error::new(remain, nom::error::ErrorKind::Verify)))?;
        Ok((remain, NewCandidateFrame { seq_num, retire_prior_to, address: addr, tire, nat_type }))
    }
}

impl GetFrameType for NewCandidateFrame {
    fn frame_type(&self) -> super::FrameType {
        super::FrameType::NewCandidate(self.address.family())
    }
}

impl EncodeSize for NewCandidateFrame {
    fn max_encoding_size(&self) -> usize {
        4 // frame type
            + 8 // seq_num
            + 8 // retire_prior_to
            + 2  // port
            + 16 // ipv6 IP
            + 8  // tire
            + 8 // nat_type
    }

    fn encoding_size(&self) -> usize {
        let addr_size = match self.address.ip() {
            IpAddr::V4(_) => 2 + 4,
            IpAddr::V6(_) => 2 + 16,
        };
        VarInt::from(self.frame_type()).encoding_size()
            + self.seq_num.encoding_size()
            + self.retire_prior_to.encoding_size()
            + addr_size
            + self.tire.encoding_size()
            + VarInt::from(self.nat_type).encoding_size()
    }
}

impl NewCandidateFrame {
    pub fn new(seq_num: u32, address: SocketAddr, tire: u32, nat_type: NatType) -> Self {
        let retire_prior_to = VarInt::from_u32(0);
        Self { seq_num: VarInt::from_u32(seq_num), retire_prior_to, address, tire: VarInt::from_u32(tire), nat_type }
    }

    /// Ask the peer to retire all candidates with a sequence number below `retire_prior_to`,
    /// which must not exceed this frame's sequence number.
    pub fn with_retire_prior_to(mut self, retire_prior_to: u32) -> Self {
        debug_assert!(retire_prior_to <= self.seq_num());
        self.retire_prior_to = VarInt::from_u32(retire_prior_to);
        self
    }

    pub fn retire_prior_to(&self) -> u64 {
        self.retire_prior_to.inner()
    }

    pub fn seq_num(&self) -> u32 {
        self.seq_num.inner() as u32
    }

    /// The sequence number as received, without truncation to 32 bits.
    pub fn sequence(&self) -> u64 {
        self.seq_num.inner()
    }

    pub fn tire(&self) -> u32 {
        self.tire.inner() as u32
    }

    pub fn nat_type(&self) -> NatType {
        self.nat_type
    }
}

impl<T: bytes::BufMut> WriteFrame<NewCandidateFrame> for T {
    fn put_frame(&mut self, frame: &NewCandidateFrame) {
        self.put_frame_type(frame.frame_type());
        self.put_varint(&frame.seq_num);
        self.put_varint(&frame.retire_prior_to);
        self.put_socket_addr(&frame.address);
        self.put_varint(&frame.tire);
        self.put_varint(&VarInt::from(frame.nat_type));
    }
}
