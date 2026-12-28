mod streams {
    mod raw;
}

#[test]
fn stream_io_distinguishes_connection_loss_from_a_reset() {
    use std::io;

    use qbase::{error::AppError, frame::ResetStreamError, varint::VarInt};
    use qrecovery::streams::error::StreamError;

    let close = StreamError::Connection(AppError::new(VarInt::MAX, "closed").into());
    let reset = StreamError::Reset(ResetStreamError::new(VarInt::MAX, 42u32.into()));
    for (error, kind) in [(close, io::ErrorKind::ConnectionAborted), (reset, io::ErrorKind::BrokenPipe)] {
        let io = io::Error::from(error.clone());
        assert_eq!(io.kind(), kind);
        let inner = io.get_ref().unwrap();
        assert_eq!(inner.downcast_ref::<StreamError>(), Some(&error));
        if let StreamError::Connection(native) = &error {
            assert_eq!(inner.source().and_then(|e| e.downcast_ref::<qbase::error::Error>()), Some(native));
        }
    }
}
