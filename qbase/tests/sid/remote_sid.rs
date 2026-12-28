use std::sync::{Arc, Mutex};

use qbase::{
    frame::{MaxStreamsFrame, io::SendFrame},
    role::Role,
    sid::{StreamId, handy::ConsistentConcurrency, remote_sid::*},
    varint::VarInt,
};

#[derive(Clone, Default)]
struct MaxStreamsFrameTx(Arc<Mutex<Vec<MaxStreamsFrame>>>);

impl SendFrame<MaxStreamsFrame> for MaxStreamsFrameTx {
    fn send_frame<I: IntoIterator<Item = MaxStreamsFrame>>(&self, iter: I) {
        self.0.lock().unwrap().extend(iter);
    }
}

#[test]
fn test_try_accept_sid() {
    let remote = ArcRemoteStreamIds::new(Role::Server, 10, 5, MaxStreamsFrameTx::default(), Box::new(ConsistentConcurrency::new(10, 5)));

    for (id, expected) in [(21, vec![1, 5, 9, 13, 17, 21]), (25, vec![25]), (41, vec![29, 33, 37, 41])] {
        let AcceptSid::New(range) = remote.try_accept_sid(StreamId::from(VarInt::from_u32(id))).unwrap() else {
            panic!("expected new stream IDs")
        };
        assert_eq!(range.collect::<Vec<_>>(), expected.into_iter().map(|id| StreamId::from(VarInt::from_u32(id))).collect::<Vec<_>>());
    }
    let sid = StreamId::from(VarInt::from_u32(65));
    let error: ExceedLimitError = remote.try_accept_sid(sid).unwrap_err();
    assert_eq!(error.to_string(), format!("{sid} exceed limit: 10"));
}

#[test]
fn last_remote_stream_is_allocated_once() {
    use qbase::sid::{Dir, MAX_STREAMS_LIMIT, handy::DemandConcurrency};

    let remote = ArcRemoteStreamIds::new(Role::Server, 0, MAX_STREAMS_LIMIT, MaxStreamsFrameTx::default(), Box::new(DemandConcurrency));
    let before = StreamId::new(Role::Server, Dir::Uni, MAX_STREAMS_LIMIT - 1);
    assert!(matches!(remote.try_accept_sid(before), Ok(AcceptSid::New(_))));
    let last = StreamId::from(VarInt::MAX);
    let AcceptSid::New(mut range) = remote.try_accept_sid(last).unwrap() else {
        panic!("expected the last stream")
    };
    assert_eq!(range.next(), Some(last));
    assert_eq!(range.next(), None);
    assert_eq!(remote.try_accept_sid(last), Ok(AcceptSid::Old));
}
