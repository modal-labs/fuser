use crate::FilesystemMapping;
use crate::ll;
use crate::ll::fuse_abi::fuse_in_header;

/// FUSE request parameters.
#[derive(Debug)]
pub struct Request {
    header: fuse_in_header,
}

impl Request {
    /// Construct a request for direct filesystem calls with filesystem-side credentials.
    pub fn new(unique: ll::RequestId, uid: u32, gid: u32, pid: u32) -> Self {
        use zerocopy::FromZeros;
        Self {
            header: fuse_in_header {
                unique: unique.0,
                uid,
                gid,
                pid,
                ..fuse_in_header::new_zeroed()
            },
        }
    }

    pub(crate) fn from_header(header: &fuse_in_header, mapping: FilesystemMapping) -> Self {
        Self {
            header: fuse_in_header {
                uid: mapping.uid.to_filesystem(header.uid),
                gid: mapping.gid.to_filesystem(header.gid),
                ..*header
            },
        }
    }

    /// Returns the unique identifier of this request
    #[inline]
    pub fn unique(&self) -> ll::RequestId {
        ll::RequestId(self.header.unique)
    }

    /// Returns the uid of this request
    #[inline]
    pub fn uid(&self) -> u32 {
        self.header.uid
    }

    /// Returns the gid of this request
    #[inline]
    pub fn gid(&self) -> u32 {
        self.header.gid
    }

    /// Returns the pid of this request
    #[inline]
    pub fn pid(&self) -> u32 {
        self.header.pid
    }
}
