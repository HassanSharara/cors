use bytes::Bytes;

/// Configuration for `Access-Control-Allow-Headers` on preflight responses.
pub enum AllowHeaders {
    /// Allow any requested header. If credentials are enabled this
    /// automatically downgrades to mirroring the request's
    /// `Access-Control-Request-Headers` value (the literal `*` is invalid
    /// alongside credentials, per spec).
    Any,
    /// Echo back whatever the client asked for in
    /// `Access-Control-Request-Headers`, unconditionally. Convenient, but
    /// means you never actually reject any header.
    Mirror,
    /// A fixed, explicit allow-list. Precomputed into a single
    /// comma-joined byte buffer at build time.
    List(Bytes),
}


impl AllowHeaders {
    pub fn list<I, S>(headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut buf = Vec::new();
        for (i, h) in headers.into_iter().enumerate() {
            if i > 0 {
                buf.push(b',');
            }
            buf.extend_from_slice(h.as_ref());
        }
        AllowHeaders::List(Bytes::from(buf))
    }

    pub fn from_str(s: &'static str) -> AllowHeaders {
        AllowHeaders::List(Bytes::from_static(s.as_bytes()))
    }
}
