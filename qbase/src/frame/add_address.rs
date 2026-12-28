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

// ADD_ADDRESS Frame {
//     Type (i) = 0x3d7e90..0x3d7e91,
//     Sequence Number (i),
//     Port (16),
//     [ IPv4 (32) ],
//     [ IPv6 (128) ],
//     Tire (i),
//     NAT Type (i),
// }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deref)]
pub struct AddAddressFrame {
    #[deref]
    address: SocketAddr,
    seq_num: VarInt,
    tier: VarInt,
    nat_type: NatType,
}

pub(crate) fn be_add_address_frame(family: Family) -> impl Fn(&[u8]) -> nom::IResult<&[u8], AddAddressFrame> {
    move |input| {
        let (remain, seq_num) = be_varint(input)?;
        let (remain, addr) = be_socket_addr(remain, family)?;
        let (remain, tire) = be_varint(remain)?;
        let (remain, nat_type) = be_varint(remain)?;
        let invalid = || nom::Err::Error(nom::error::Error::new(input, nom::error::ErrorKind::Verify));
        let nat_type = u8::try_from(nat_type.inner()).ok().and_then(|n| NatType::try_from(n).ok()).ok_or_else(invalid)?;
        if tire.inner() > u64::from(u32::MAX) {
            return Err(invalid());
        }
        Ok((remain, AddAddressFrame { seq_num, address: addr, tier: tire, nat_type }))
    }
}

impl GetFrameType for AddAddressFrame {
    fn frame_type(&self) -> super::FrameType {
        super::FrameType::AddAddress(self.address.family())
    }
}

impl EncodeSize for AddAddressFrame {
    fn max_encoding_size(&self) -> usize {
        4 + 3 * VarInt::MAX_SIZE + SocketAddr::MAX_SIZE
    }

    fn encoding_size(&self) -> usize {
        VarInt::from(self.frame_type()).encoding_size()
            + self.seq_num.encoding_size()
            + self.address.encoding_size()
            + self.tier.encoding_size()
            + VarInt::from(self.nat_type).encoding_size()
    }
}

impl AddAddressFrame {
    pub fn new(seq_num: u32, address: SocketAddr, tire: u32, nat_type: NatType) -> Self {
        Self { seq_num: VarInt::from_u32(seq_num), address, tier: VarInt::from_u32(tire), nat_type }
    }

    pub fn seq_num(&self) -> u32 {
        self.seq_num.inner() as u32
    }

    /// The sequence number as received, without truncation to 32 bits.
    pub fn sequence(&self) -> u64 {
        self.seq_num.inner()
    }

    pub fn tier(&self) -> u32 {
        self.tier.inner() as u32
    }

    pub fn nat_type(&self) -> NatType {
        self.nat_type
    }
}

impl<T: bytes::BufMut> WriteFrame<AddAddressFrame> for T {
    fn put_frame(&mut self, frame: &AddAddressFrame) {
        self.put_frame_type(frame.frame_type());
        self.put_varint(&frame.seq_num);
        self.put_socket_addr(&frame.address);
        self.put_varint(&frame.tier);
        self.put_varint(&VarInt::from(frame.nat_type));
    }
}
