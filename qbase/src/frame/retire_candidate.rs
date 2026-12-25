use derive_more::Deref;

use super::{
    EncodeSize, GetFrameType,
    io::{WriteFrame, WriteFrameType},
};
use crate::varint::{VarInt, WriteVarInt, be_varint};

/// RETIRE_CANDIDATE Frame {
///     Type (i) = 0x3d7e94,
///     Sequence Number (i),
/// }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deref)]
pub struct RetireCandidateFrame {
    #[deref]
    pub seq_num: VarInt,
}

pub(crate) fn be_retire_candidate_frame(input: &[u8]) -> nom::IResult<&[u8], RetireCandidateFrame> {
    let (input, sequence_number) = be_varint(input)?;
    Ok((input, RetireCandidateFrame { seq_num: sequence_number }))
}

impl GetFrameType for RetireCandidateFrame {
    fn frame_type(&self) -> super::FrameType {
        super::FrameType::RetireCandidate
    }
}

impl EncodeSize for RetireCandidateFrame {
    fn max_encoding_size(&self) -> usize {
        4 + 8
    }

    fn encoding_size(&self) -> usize {
        VarInt::from(self.frame_type()).encoding_size() + self.seq_num.encoding_size()
    }
}

impl<T: bytes::BufMut> WriteFrame<RetireCandidateFrame> for T {
    fn put_frame(&mut self, frame: &RetireCandidateFrame) {
        self.put_frame_type(frame.frame_type());
        self.put_varint(&frame.seq_num);
    }
}
